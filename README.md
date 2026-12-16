# ARTEX-Lite (Code Mode Edition)

Remake ringan dari sistem autonomous multi-agent bergaya **ARTEX**, dibangun untuk kebutuhan **authorized security testing / otomasi**. Berbeda dari ARTEX asli, proyek ini **tidak bergantung pada MCP (Model Context Protocol)** — agen AI menulis dan mengeksekusi skrip Python secara langsung di dalam sandbox (paradigma **Code Mode / CodeAct**), sehingga lebih hemat token, cepat, dan fleksibel.

> ⚠️ **Scope & Legalitas**: Proyek ini dirancang khusus untuk pengujian keamanan yang terotorisasi. Setiap run **wajib** memiliki `config/scope.yaml` yang valid dan dokumen otorisasi yang direferensikan di dalamnya. Lihat [`docs/scope-schema.md`](docs/scope-schema.md).

---

## 1. Konsep Inti

| Konsep | Deskripsi |
|---|---|
| **Planner–Worker Pattern** | `Planner Agent` membaca Asset Graph & Exploration Graph, lalu membuat daftar `Intent` (tugas). `Worker Agent` mengeksekusi satu Intent dengan menulis skrip Python yang memanggil `tools_sdk`. |
| **Dual-Graph Memory** | `Asset Graph` menyimpan target/endpoint/temuan yang berhasil dipetakan. `Exploration Graph` mencatat riwayat aksi (`ActionLog`) agar agen tidak mengulang pekerjaan yang sama. |
| **Code Mode (pengganti MCP)** | AI tidak diberi puluhan skema tool JSON. AI cukup diberi akses ke `tools_sdk.py` (dengan docstring & type hints jelas) dan menulis skrip Python langsung di sandbox. |
| **Seed Node** | Sebelum Planner pertama kali jalan, `main.py` otomatis memasukkan target awal dari `scope.yaml` sebagai node pertama di Asset Graph, agar tidak ada cold-start deadlock (Intent butuh `target_asset_id`, tapi graph masih kosong). |

Detail lengkap arsitektur ada di [`docs/architecture.md`](docs/architecture.md).

---

## 2. Struktur Proyek

```
artex-codex/
├── .env.example
├── CONTEXT.md
├── AGENTS.md                    # Panduan untuk AI coding agent (Codex) yang bekerja di repo ini
├── pyproject.toml
├── docker-compose.yml
├── config/
│   ├── settings.py
│   └── scope.yaml
├── src/
│   ├── main.py                  # Entry point + Seed Node logic
│   ├── agents/                  # Planner, Worker, LangGraph workflow
│   ├── harness/                 # Sandbox manager, output parser, guardrails
│   ├── memory/                  # Dual-Graph (Asset + Exploration), storage backend
│   └── prompts/                 # System prompts Planner & Worker
├── sandbox_env/                 # Isi kontainer Docker (tools_sdk, rust_bins, dll.)
├── workspace/                   # Volume bersama untuk skrip & output sementara
├── tests/
└── docs/                        # Dokumentasi arsitektur & kontrak data (referensi AI agent)
```

---

## 3. Tech Stack

- **Bahasa utama**: Python (orkestrasi agen, harness, SDK tools, parser)
- **Bahasa pelengkap (opsional)**: Rust — untuk CLI scanner/parser performa tinggi, dipanggil dari skrip Python di sandbox
- **Orkestrasi & Code Mode**: LangGraph + [`langgraph-codeact`](https://github.com/langchain-ai/langgraph-codeact)
- **Sandbox**: Docker (jaringan terisolasi, tanpa akses ke host/orchestrator)
- **Memori/Graph**: SQLite + NetworkX (prototyping) → Neo4j/Memgraph (opsional, fase produksi)

---

## 4. Status Proyek

🚧 **Tahap: Scaffolding awal.** Kontrak data (`Intent`, `Finding`, `ActionLog`) dan skema `scope.yaml` sudah dikunci — lihat [`docs/state-contract.md`](docs/state-contract.md) dan [`docs/scope-schema.md`](docs/scope-schema.md). Implementasi kode belum dimulai.

Roadmap tahap berikutnya ada di [`docs/roadmap.md`](docs/roadmap.md).

---

## 5. Setup (akan aktif setelah scaffolding kode selesai)

```bash
cp .env.example .env          # isi API key (Anthropic/OpenAI/Gemini)
cp config/scope.yaml.example config/scope.yaml   # isi target & batasan yang diotorisasi
docker compose build
docker compose up
```

---

## 6. Referensi

- Cetak biru arsitektur: [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX) (referensi konsep Dual-Graph & Planner-Worker, jangan dimodifikasi langsung)
- Fondasi Code Mode: [langchain-ai/langgraph-codeact](https://github.com/langchain-ai/langgraph-codeact)
- Agen pentesting Python serupa: [usestrix/strix](https://github.com/usestrix/strix), [oritera/Cairn](https://github.com/oritera/Cairn), [ahmetdrak/drakben](https://github.com/ahmetdrak/drakben)

## 7. Dokumentasi Lengkap

| Dokumen | Isi |
|---|---|
| [`docs/architecture.md`](docs/architecture.md) | Detail Planner-Worker, Dual-Graph, alur Code Mode |
| [`docs/state-contract.md`](docs/state-contract.md) | Skema `Intent`, `ActionLog`, `Finding` + aturan circuit breaker |
| [`docs/scope-schema.md`](docs/scope-schema.md) | Skema `scope.yaml` + urutan evaluasi guardrails |
| [`docs/roadmap.md`](docs/roadmap.md) | Tahapan implementasi berikutnya |
