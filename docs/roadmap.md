# Roadmap Implementasi

Status per 2026-12-18: Fase 0–8 telah diimplementasikan; desain kontrak data & scope tetap mengacu pada `state-contract.md` dan `scope-schema.md`.

## Fase 0 — Fondasi (saat ini)
- [x] Kunci skema `Intent`, `ActionLog`, `Finding`
- [x] Kunci skema `scope.yaml` + urutan evaluasi guardrails
- [x] `README.md`, `AGENTS.md`, `docs/` awal
- [x] `pyproject.toml` + dependensi dasar (LangGraph, langgraph-codeact, pydantic, networkx)
- [x] `.env.example`

## Fase 1 — Memory Layer
- [x] `src/agents/state.py` — implementasi `Intent`/`ActionLog`/`Finding` sesuai `state-contract.md`
- [x] `src/memory/storage.py` — backend SQLite (schema tabel untuk tiap entitas)
- [x] `src/memory/asset_graph.py` — wrapper NetworkX di atas storage, load/save dari SQLite
- [x] `src/memory/exploration_graph.py` — sama, plus query untuk anti-loop & circuit breaker
- [x] Unit test dasar untuk ketiga modul di atas (`tests/`)

## Fase 2 — Guardrails & Harness
- [x] `config/scope.yaml` (contoh/template, sesuai `scope-schema.md`)
- [x] `src/harness/guardrails.py` — implementasi urutan evaluasi 8 langkah
- [x] `src/harness/output_parser.py` — truncation + `error_signature` rule-based
- [x] `src/harness/sandbox_manager.py` — lifecycle Docker container, timeout, network isolation
- [x] `sandbox_env/Dockerfile` — image dasar dengan Python + 1-2 CLI tool (mis. `nmap`)
- [x] Test: validasi `denied` selalu menang atas `allowed`, validasi isolasi jaringan

## Fase 3 — Tools SDK (minimal viable)
- [x] `sandbox_env/tools_sdk/recon.py` — fungsi `port_scan`, `dns_lookup` dengan docstring lengkap
- [x] `sandbox_env/tools_sdk/web.py` — fungsi HTTP read-only `http_probe`, `fetch_headers`
- [x] `sandbox_env/tools_sdk/utils.py` — helper parsing dan normalisasi input
- [x] Review docstring: parameter, skema return, dan contoh pemanggilan tiap fungsi tersedia
- [x] Unit test mocked untuk Tools SDK (`tests/test_tools_sdk.py`)

## Fase 4 — Agents
- [x] `src/prompts/planner_prompt.md`, `src/prompts/worker_prompt.md`
- [x] `src/agents/planner.py` — hanya mengeluarkan Intent untuk asset yang ada dan memaksa VERIFY untuk critical/unconfirmed
- [x] `src/agents/worker.py` — SDK discovery dinamis, anti-loop, guardrails, self-healing loop & circuit breaker
- [x] `src/agents/graph_workflow.py` — rangkai Planner ↔ Worker via LangGraph fan-out
- [x] Unit test agent dengan mock LLM, sandbox, dan workflow (`tests/test_agents.py`)

## Fase 5 — Entry Point & Seed Node
- [x] `src/main.py` — validasi startup ketat `scope.yaml`, Seed Node, bounded workflow runner, dan `--dry-run`
- [x] `docker-compose.yml` + `Dockerfile` — orkestrator dan sandbox dengan jaringan sandbox `none`
- [x] `config/settings.py` — API key/provider/model, retry, timeout, batas output, database, scope, dan iterasi dari env
- [x] `tests/test_main.py` — startup fail-closed, authorization/date/network, Seed Node, settings, dan dry-run

## Fase 6 — End-to-End & Hardening
- [x] Uji coba end-to-end terhadap target uji lokal (mis. DVWA/Juice Shop di Docker, bukan target eksternal)
- [x] Review ulang semua jalur guardrails dengan skenario adversarial (coba "jailbreak" scope lewat prompt injection di hasil scan)
- [x] Dokumentasi laporan hasil (export Finding ke format laporan Markdown & JSON)
- [x] Lab Docker internal tervalidasi; mode default tetap `network none` dan `deny_host_network: true`

---

**Prinsip pengerjaan**: tiap fase sebaiknya diselesaikan dengan test yang jalan sebelum lanjut ke fase berikutnya — terutama Fase 2 (Guardrails), karena bug di sana berdampak langsung ke keamanan eksekusi.

## Fase 7 — Usability & Extensibility
- [x] Bind-mount `sandbox_env/tools_sdk/` read-only agar modul SDK baru dapat digunakan tanpa rebuild image
- [x] Resolusi path lokal lintas Windows/Linux dan override `HOST_TOOLS_SDK_PATH` untuk Docker-in-Docker
- [x] Profil jaringan `none`, `internal_lab`, dan `scoped_egress` tervalidasi; scoped egress memakai profile Compose `egress` dengan proxy Squid allowlist yang di-generate dari `scope.yaml`
- [x] Onboarding idempotent `--init` dan skrip `setup.ps1`
- [x] Test untuk bind mount, resolusi path, validasi target scoped egress, dan idempotensi init

## Fase 8 — Web GUI
- [x] FastAPI REST API untuk status, scope tervalidasi, run background, reports, dan memory summary
- [x] WebSocket log streaming dan dashboard statis tanpa build step frontend
- [x] CLI `--gui`, `--host`, dan `--port` tanpa mengubah perilaku default `python -m src.main`
- [x] TestClient coverage untuk status, scope PUT, memory, reports, background start/stop, dan streaming
