# Roadmap Implementasi

Status per 2026-12-16: desain kontrak data & scope sudah dikunci (lihat `state-contract.md`, `scope-schema.md`). Belum ada kode.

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
- [ ] `config/scope.yaml` (contoh/template, sesuai `scope-schema.md`)
- [ ] `src/harness/guardrails.py` — implementasi urutan evaluasi 8 langkah
- [ ] `src/harness/output_parser.py` — truncation + `error_signature` rule-based
- [ ] `src/harness/sandbox_manager.py` — lifecycle Docker container, timeout, network isolation
- [ ] `sandbox_env/Dockerfile` — image dasar dengan Python + 1-2 CLI tool (mis. `nmap`)
- [ ] Test: validasi `denied` selalu menang atas `allowed`, validasi isolasi jaringan

## Fase 3 — Tools SDK (minimal viable)
- [ ] `sandbox_env/tools_sdk/recon.py` — mulai dari 1-2 fungsi (mis. `port_scan`, `dns_lookup`) dengan docstring lengkap
- [ ] `sandbox_env/tools_sdk/web.py` — 1-2 fungsi HTTP request/fuzzing dasar
- [ ] `sandbox_env/tools_sdk/utils.py` — helper parsing umum
- [ ] Review docstring: pastikan jelas cukup untuk LLM memanggil tanpa contoh tambahan di prompt

## Fase 4 — Agents
- [ ] `src/prompts/planner_prompt.md`, `src/prompts/worker_prompt.md`
- [ ] `src/agents/planner.py`
- [ ] `src/agents/worker.py` — termasuk self-healing loop & circuit breaker
- [ ] `src/agents/graph_workflow.py` — rangkai Planner ↔ Worker via LangGraph

## Fase 5 — Entry Point & Seed Node
- [ ] `src/main.py` — startup validation `scope.yaml`, Seed Node, panggil Planner pertama
- [ ] `docker-compose.yml` — orkestrator + sandbox container
- [ ] `config/settings.py` — baca batas retry/timeout/max token dari env

## Fase 6 — End-to-End & Hardening
- [ ] Uji coba end-to-end terhadap target uji lokal (mis. DVWA/Juice Shop di Docker, bukan target eksternal)
- [ ] Review ulang semua jalur guardrails dengan skenario adversarial (coba "jailbreak" scope lewat prompt injection di hasil scan)
- [ ] Dokumentasi laporan hasil (export Finding ke format laporan)

---

**Prinsip pengerjaan**: tiap fase sebaiknya diselesaikan dengan test yang jalan sebelum lanjut ke fase berikutnya — terutama Fase 2 (Guardrails), karena bug di sana berdampak langsung ke keamanan eksekusi.
