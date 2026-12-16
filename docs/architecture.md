# Arsitektur: Planner-Worker + Dual-Graph + Code Mode

## 1. Alur Tingkat Tinggi

```
┌─────────────┐     baca graph      ┌──────────────┐
│ Asset Graph │◄────────────────────│ Planner Agent│
│ Exploration │────────────────────►│              │
│   Graph     │   buat Intent[]     └──────┬───────┘
└─────┬───────┘                            │
      ▲                                    ▼
      │                            ┌───────────────┐
      │  tulis Finding/ActionLog   │ Worker Agent  │
      └─────────────────────────────│  (paralel)    │
                                    └───────┬───────┘
                                            │ tulis & eksekusi skrip Python
                                            ▼
                                    ┌───────────────┐
                                    │ Sandbox Docker│
                                    │ (tools_sdk)   │
                                    └───────────────┘
```

## 2. Planner Agent

**Tanggung jawab**: membaca kondisi terkini Asset Graph & Exploration Graph, mengidentifikasi celah/tugas yang belum selesai, lalu menghasilkan daftar `Intent`.

**Input**: snapshot Asset Graph (node yang sudah ditemukan), ringkasan Exploration Graph (aksi apa saja yang sudah dicoba & hasilnya), `scope.yaml` yang berlaku.

**Output**: daftar `Intent` baru (lihat `state-contract.md`), masing-masing dengan `target_asset_id` yang **sudah ada** di Asset Graph.

**Aturan penting**: Planner **tidak boleh** membuat Intent untuk target yang belum tercatat sebagai node — ini memaksa alur selalu "discover dulu, baru act". Satu-satunya pengecualian adalah hasil dari Seed Node (lihat §4).

## 3. Worker Agent

**Tanggung jawab**: mengambil satu `Intent`, menulis skrip Python yang mengorkestrasi fungsi dari `tools_sdk`, mengeksekusinya di sandbox, menyaring hasil (lewat `output_parser.py`), lalu melaporkan `ActionLog` dan (bila relevan) `Finding` baru ke graph.

**Sebelum menulis skrip**, Worker mengecek:
1. Apakah `target_asset_id` + `IntentType` ini sudah pernah dicoba dengan `script_hash` identik? → jika ya, skip atau modifikasi pendekatan.
2. Apakah `constraints` (snapshot scope) pada Intent mengizinkan aksi ini? → validasi ulang di level guardrails sebelum eksekusi, jangan percaya validasi yang dilakukan Planner saja.

**Setelah eksekusi**, Worker menulis:
- Selalu satu `ActionLog` (sukses maupun gagal)
- `Finding` baru **hanya jika** ada bukti konkret dari output eksekusi (bukan dari asumsi/interpretasi LLM semata)

Worker berjalan **paralel** antar Intent yang independen, tapi setiap instance Worker memproses satu Intent secara sekuensial (tulis skrip → eksekusi → self-healing retry bila perlu → laporkan).

### Self-Healing Loop

```
tulis skrip → eksekusi di sandbox
   │
   ├─ sukses → tulis ActionLog(SUCCESS) → ekstrak Finding bila ada
   │
   └─ error → tulis ActionLog(ERROR, error_signature=...)
              │
              ├─ retry_count < max_retries DAN error_signature baru/bervariasi
              │     → LLM perbaiki skrip berdasarkan stderr (truncated) → ulangi
              │
              └─ retry_count >= max_retries ATAU circuit breaker trip
                    → Intent.status = BLOCKED → eskalasi ke manusia
```

## 4. Dual-Graph Memory

### Asset Graph
Node = entitas yang ditemukan (host, endpoint, service, port, dsb). Edge = relasi antar entitas (mis. `host --has_port--> port`, `endpoint --belongs_to--> host`). Diperbarui oleh `Finding` yang ditulis Worker.

### Exploration Graph
Mencatat riwayat `ActionLog` — aksi apa yang sudah dicoba terhadap target/Intent mana, dengan hasil apa. Dipakai untuk:
- Anti-redundant-loop (cek `script_hash` sebelum eksekusi ulang)
- Bahan evaluasi circuit breaker (lihat `state-contract.md` §2)
- Konteks yang dibaca Planner untuk tahu "apa yang sudah dicoba dan gagal" agar tidak membuat Intent serupa lagi

### Seed Node (mengatasi cold start)
Saat run pertama kali dimulai, Asset Graph kosong — padahal aturan "Intent wajib merujuk `target_asset_id` yang sudah ada" akan membuat Planner tidak bisa membuat Intent apa pun.

**Solusi**: `src/main.py`, sebelum memanggil Planner pertama kali, membaca `config/scope.yaml` (`targets.allowed`) dan secara otomatis membuat node awal di Asset Graph untuk tiap entri target yang diizinkan — dengan `finding_type` khusus seperti `"seed_target"` dan `confidence: "certain"` (karena ini target yang memang diotorisasi, bukan hasil discovery).

```python
# ilustrasi alur di main.py, bukan kode final
def seed_asset_graph_from_scope(scope: ScopeConfig, asset_graph: AssetGraph) -> None:
    for target in scope.targets.allowed:
        asset_graph.upsert_node(
            node_type="seed_target",
            value=target.value,
            metadata={"source": "scope.yaml", "target_type": target.type},
        )
```

Setelah Seed Node selesai, barulah Planner dipanggil untuk run pertama — dan sekarang punya `target_asset_id` valid untuk Intent `RECON` pertama.

## 5. Code Mode (Pengganti MCP)

Alih-alih memberi LLM puluhan skema JSON tool (gaya MCP), Worker Agent diberi:
1. Akses ke environment sandbox yang sudah ter-install `tools_sdk/` sebagai modul Python lokal
2. Prompt (`prompts/worker_prompt.md`) yang menjelaskan cara meng-import dan memakai `tools_sdk`
3. Kebebasan menulis skrip Python lengkap (termasuk loop, filter, kombinasi beberapa tool) dalam satu kali eksekusi

**Kenapa ini lebih hemat token dibanding MCP**: LLM tidak perlu membaca skema tool di setiap giliran — cukup baca docstring sekali (atau sudah "tahu" dari training + prompt), lalu menulis satu skrip yang menjalankan beberapa langkah sekaligus, dibanding bolak-balik tool-call per langkah ala MCP.

**Konsekuensi**: dokumentasi (`docstring` + `type hints`) di `tools_sdk/` **menjadi pengganti skema MCP**. Kualitas docstring = akurasi pemanggilan tool oleh LLM. Ini sebabnya `AGENTS.md` mewajibkan docstring lengkap di semua fungsi `tools_sdk`.

## 6. Guardrails di Level Eksekusi

`src/harness/guardrails.py` memvalidasi skrip/target **sebelum** dieksekusi di sandbox, dengan urutan:
1. Cek `scope.yaml` → `targets.denied` (menang mutlak)
2. Cek `scope.yaml` → `targets.allowed`
3. Cek `scope.yaml` → `actions.denied` (menang mutlak)
4. Cek `scope.yaml` → `actions.allowed`
5. Cek `rate_limits`
6. Jika lolos semua → serahkan ke `sandbox_manager.py` untuk eksekusi dengan timeout & isolasi jaringan sesuai `sandbox_network`

Lihat `docs/scope-schema.md` untuk skema lengkap.
