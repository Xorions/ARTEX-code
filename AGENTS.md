# AGENTS.md — Panduan untuk AI Coding Agent (Codex) di Repo Ini

Dokumen ini adalah instruksi kerja untuk AI agent (mis. Codex) yang membantu membangun **ARTEX-Lite**. Baca ini sebelum menulis atau mengubah kode apa pun di repo.

## 1. Apa yang Sedang Dibangun

Sistem autonomous multi-agent untuk **authorized security testing**, dengan pola:
`Planner Agent` → membuat `Intent` → `Worker Agent` → menulis & eksekusi skrip Python di sandbox Docker → hasil ditulis sebagai `Finding`/`ActionLog` ke Dual-Graph memory (`Asset Graph` + `Exploration Graph`).

Tidak ada MCP di proyek ini. Tool dipanggil langsung sebagai fungsi Python dari `sandbox_env/tools_sdk/`.

Untuk konteks lengkap, baca **dalam urutan ini**:
1. `README.md` — gambaran umum, tech stack, & struktur proyek
2. `docs/architecture.md` — detail Planner-Worker & Dual-Graph
3. `docs/state-contract.md` — skema data **wajib diikuti persis**, jangan improvisasi field baru tanpa alasan kuat
4. `docs/scope-schema.md` — aturan guardrails, **ini prioritas keamanan tertinggi di repo**

## 2. Aturan Kerja Tidak Boleh Dilanggar

1. **Scope adalah hukum.** Setiap kode yang menyentuh eksekusi aksi terhadap target (`harness/`, `agents/worker.py`) **wajib** memvalidasi terhadap `config/scope.yaml` sebelum eksekusi apa pun. `denied` selalu dicek lebih dulu dan selalu menang atas `allowed`.
2. **Tidak ada Finding tanpa `source_action_log_id`.** Jangan membuat jalur kode yang menulis Finding langsung dari output LLM tanpa bukti eksekusi nyata di sandbox.
3. **Tidak ada Intent tanpa `target_asset_id` yang sudah ada di Asset Graph.** Pengecualian satu-satunya: logika Seed Node di `main.py` saat inisialisasi run (lihat `docs/architecture.md` §4).
4. **Jangan hardcode kredensial, target, atau API key** di mana pun. Semua lewat `.env` / `config/settings.py` / `config/scope.yaml`.
5. **Default aksi adalah non-destruktif.** Jangan buat path kode yang memicu `exploit_execute`, `dos`, atau aksi destruktif lain kecuali eksplisit di-allow di `scope.yaml` dan diminta jelas oleh manusia.
6. **`error_signature` bersifat rule-based**, bukan LLM-based. Format: `<ExceptionType>:<tool_name>` untuk error Python, atau kode error CLI yang dinormalisasi (mis. `ConnectionTimeout:nmap`). Jangan panggil LLM tambahan hanya untuk mengklasifikasi error.
7. **Output sandbox wajib dipotong** sebelum masuk konteks LLM (`stdout`/`stderr` maksimal 2.000 karakter terakhir). Implementasikan ini di `harness/output_parser.py`, bukan tersebar di tempat lain.
8. **Retry maksimal 3x per Intent**, dan sirkuit breaker trip jika 3 `ActionLog` berturut-turut punya `error_signature` identik untuk `intent_id`/`target_asset_id` yang sama — set Intent jadi `BLOCKED`, jangan retry ke-4.

## 3. Konvensi Kode

- **Python**: gunakan `dataclasses`/`pydantic` untuk skema di `docs/state-contract.md`, type hints wajib di semua fungsi publik, docstring wajib di semua fungsi dalam `sandbox_env/tools_sdk/` (ini pengganti skema MCP — LLM Worker bergantung penuh pada docstring ini untuk tahu cara memanggil tool dengan benar).
- **Nama file & modul** mengikuti struktur yang sudah ada di `README.md` — jangan membuat struktur folder baru tanpa didiskusikan dulu.
- **Satu skema, satu lokasi.** Skema `Intent`, `ActionLog`, `Finding` didefinisikan sekali di `src/agents/state.py` dan dipakai ulang (import), jangan diduplikasi di `memory/` atau `harness/`.
- **Commit kecil, per komponen.** Jangan gabungkan perubahan `memory/` dan `harness/` dalam satu perubahan besar — keduanya punya batas tanggung jawab yang jelas (lihat `docs/architecture.md`).

## 4. Urutan Implementasi yang Disarankan

Jika diminta "lanjutkan proyek ini" tanpa instruksi spesifik, ikuti urutan ini (lihat juga `docs/roadmap.md`):

1. `src/agents/state.py` — implementasi skema dari `docs/state-contract.md`
2. `src/memory/storage.py` + `asset_graph.py` + `exploration_graph.py` — backend SQLite/NetworkX
3. `config/scope.yaml` (contoh/template) + `src/harness/guardrails.py` — validasi scope
4. `src/harness/sandbox_manager.py` + `output_parser.py`
5. `sandbox_env/tools_sdk/` — mulai dari 1-2 fungsi recon sederhana dengan docstring lengkap, jangan buat seluruh SDK sekaligus
6. `src/agents/planner.py`, `worker.py`, `graph_workflow.py`
7. `src/main.py` — termasuk logika Seed Node
8. `tests/` — ditulis paralel dengan tiap komponen di atas, bukan di akhir

## 5. Saat Ragu

- Kalau sebuah perubahan berpotensi melonggarkan guardrails (scope checking, network isolation, retry limits) — **berhenti dan tanyakan ke manusia**, jangan asumsikan dan lanjut.
- Kalau sebuah skema di `docs/state-contract.md` terasa kurang untuk kebutuhan baru, **usulkan perubahan di dokumen itu dulu**, baru implementasikan — jangan menyimpang diam-diam di kode.
