<div align="center">

<img src="docs/assets/logo.png" alt="ARTEX Code Mode Logo" width="140" />

# ARTEX-code

**Autonomous penetration testing powered by CodeAct & LangGraph.**

Self-hosted, fail-closed multi-agent security framework. A planner strategizes, workers write and execute real Python in isolated Docker sandboxes, and every finding stays bound to the exact `ActionLog` that proves it.

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?style=flat-square&logo=python&logoColor=white)
![LangGraph](https://img.shields.io/badge/LangGraph-0.3.x-1C3C3C?style=flat-square)
![Docker](https://img.shields.io/badge/Docker-Isolated_Sandbox-2496ED?style=flat-square&logo=docker&logoColor=white)
![Tests](https://img.shields.io/badge/Tests-119_Passing-2EA043?style=flat-square&logo=pytest&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-7B2CBF?style=flat-square)

<p>
  <a href="#quick-start">Quick start</a> ·
  <a href="#architecture">Architecture</a> ·
  <a href="#security--guardrails">Security</a> ·
  <a href="#usage">Usage</a> ·
  <a href="#roadmap">Roadmap</a>
</p>

</div>

ARTEX-code is intended only for authorized security assessments. Every run requires a valid `config/scope.yaml` and the authorization document it references. See [`docs/scope-schema.md`](docs/scope-schema.md) before configuring an engagement.

## Quick start

Requirements: Python 3.11+, [`uv`](https://docs.astral.sh/uv/), and Docker.

```powershell
# Windows: .\setup.ps1
# Cross-platform:
uv run python -m src.main --init

# Then review these generated files and configure authorization.
# Set the provider API key and model choices in .env.
uv sync
docker compose build
uv run python -m src.main --dry-run
```

The checked-in `config/scope.yaml` is a template. Replace its engagement data, target list, and `authorization_ref` with valid authorized values before starting a run. The startup validation fails closed if the authorization file, dates, targets, or network policy are invalid.

Run a bounded assessment and export Markdown plus JSON reports:

```powershell
uv run python -m src.main --max-iterations 10 --export-report reports/assessment
```

The optional report path defaults to `reports/artex-report` when `--export-report` is passed without a path. Use `--scope`, `--database`, and `--verbose` to override the corresponding runtime settings.

Start the web dashboard without changing the existing CLI run mode:

```powershell
uv run python -m src.main --gui
```

The dashboard binds to `127.0.0.1:8000` by default. Override the bind address with `--host` and `--port` when needed. The GUI exposes scope controls and report/memory data, so bind it only on a trusted interface.

The **LLM Settings** tab edits Planner/Worker providers (`openrouter`, `openai`,
`anthropic`, `google_genai`, or `ollama`), base URLs, model names, API keys,
`PLANNER_MAX_TOKENS`, and `PLANNER_TIMEOUT_SECONDS`. Keys are masked when read
back and written only to the local `.env`; leaving a key blank keeps the saved
value. Each card includes **Test Connection**, which sends a short `Reply with
OK` prompt with a strict timeout and reports latency, response preview, usage,
or a clear authentication/timeout/connection/model error.

### Hybrid Multi-Agent LLM configuration

Planner and Worker can each use a different provider, model, base URL, and API
key. Any unset `PLANNER_*` or `WORKER_*` variable falls back to the global
`LLM_PROVIDER`, `LLM_MODEL`, `OPENAI_BASE_URL`, and provider API key
(`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, `GOOGLE_API_KEY`, or
`OPENROUTER_API_KEY`). Keep credentials in `.env`; `.env` is git-ignored and
`.env.example` contains only placeholders.

Supported provider names:

- `openrouter`: OpenAI-compatible client, default base URL `https://openrouter.ai/api/v1`.
- `openai`: OpenAI client, using `OPENAI_BASE_URL` when configured.
- `anthropic`: native Anthropic client; `PLANNER_BASE_URL`/`WORKER_BASE_URL` override the endpoint.
- `google_genai`: native Google Generative AI client; base URL overrides the API endpoint.
- `ollama`: OpenAI-compatible client, default base URL `http://localhost:11434/v1`; no real API key is required.

Example: Planner uses an external OpenAI-compatible endpoint (for example
Gemini's OpenAI compatibility endpoint or OpenAI), while Worker stays on local
Ollama:

```dotenv
# Global fallback
LLM_PROVIDER=openai
LLM_MODEL=qwen2.5-coder:7b
OPENAI_BASE_URL=http://localhost:11434/v1
OPENAI_API_KEY=<ollama-placeholder>

# Planner override (external OpenAI-compatible API)
PLANNER_PROVIDER=openai
PLANNER_MODEL=<planner-model-name>
PLANNER_BASE_URL=https://generativelanguage.googleapis.com/v1beta/openai/
PLANNER_API_KEY=<your-planner-api-key>
PLANNER_MAX_TOKENS=4096
PLANNER_TIMEOUT_SECONDS=120

# Worker override (or omit WORKER_* to inherit the global Ollama settings)
WORKER_PROVIDER=openai
WORKER_MODEL=qwen2.5-coder:7b
WORKER_BASE_URL=http://localhost:11434/v1
WORKER_API_KEY=<ollama-placeholder>
```

For local Ollama, set the role provider to `ollama` (or keep the
OpenAI-compatible example with a `/v1` base URL); any non-empty placeholder API
key (such as `ollama`) is accepted. For a native Gemini or Anthropic setup, set
`PLANNER_PROVIDER` to `google_genai` or `anthropic` and use
`GOOGLE_API_KEY`/`ANTHROPIC_API_KEY` or the role-specific
`PLANNER_API_KEY`/`WORKER_API_KEY` override.

Planner LLM calls are bounded by `PLANNER_MAX_TOKENS` (default `4096`) and
`PLANNER_TIMEOUT_SECONDS` (default `120`). Both the provider request and the
Planner invocation wrapper enforce the limits so one cycle cannot produce
runaway output or hang indefinitely.

## Architecture

The orchestration uses a Planner → Intent → Worker loop. The Planner selects existing target nodes from the Asset Graph. Workers receive the documented Python functions in `sandbox_env/tools_sdk/`, validate generated scripts against scope guardrails, and execute them in short-lived Docker containers.

SQLite backs the dual-graph memory:

- **Asset Graph** stores authorized targets, discovered assets, and findings.
- **Exploration Graph** stores intents and action history to support anti-loop checks and the repeated-error circuit breaker.
- Every saved Finding references the `ActionLog` that contains its execution evidence.

See [`docs/architecture.md`](docs/architecture.md), [`docs/state-contract.md`](docs/state-contract.md), and [`docs/roadmap.md`](docs/roadmap.md) for implementation details and data contracts.

## Security & guardrails

- Scope is validated before seeds, models, or sandbox work are initialized. Denied targets and actions always take precedence over allowed rules.
- The default worker network is Docker `none`. Optional local-lab mode requires a named Docker internal network and explicitly listed target services; host networking is rejected.
- `scoped_egress` is enforced only through the opt-in Compose `egress` profile: workers join the internal `artex-egress` network with `HTTP_PROXY`/`HTTPS_PROXY` pointing at the Squid `egress-proxy`. Its allowlist is generated from `config/scope.yaml`; the orchestrator verifies the internal network, running proxy, and exact generated config before launch and fails closed when any check is missing or mismatched instead of using an unrestricted bridge.
- HTTP methods and redirects are constrained by `http_policy`. Each redirect hop is checked against allowed and denied targets.
- Sandbox output is truncated before it enters model context. Retries are bounded, and three identical consecutive error signatures block the Intent.
- Findings require an existing source ActionLog; model output alone cannot create a Finding.

### Local lab mode (default)

The default `config/scope.yaml` and `artex-lab` network stay unchanged: `artex-lab` is `internal: true`, and only the opt-in `juice-shop` service attaches to it. No target ports are published.

```powershell
# Start the isolated local lab target.
docker compose --profile lab up -d juice-shop

# Validate then run against the local lab scope (internal_lab / artex-lab).
uv run python -m src.main --dry-run
uv run python -m src.main --max-iterations 10
```

### External egress mode (`scoped_egress`)

> **Written authorization required.** Only assess external or production targets when you have explicit written authorization covering every target domain and the engagement date window. `scoped_egress` is a network safety control, not legal permission; point `authorization_ref` at the signed authorization file and keep `actions.allowed`/`actions.denied` and `http_policy` conservative.

1. Edit `config/scope.yaml`: set `sandbox_network.mode: scoped_egress`, replace `targets.allowed` with public domain rules only (for example `*.example.com`; private IPs/CIDRs, localhost, `.local`, `.internal`, and metadata addresses are rejected), keep `deny_host_network: true`, and optionally set `egress_allowlist` to exactly the same domain rules.
2. Start the allowlist-enforcing proxy. `egress-config` validates `scope.yaml` and writes `config/generated/squid.conf`; `egress-proxy` (Squid) then runs on the internal `artex-egress` network (reachable by workers) and `artex-egress-outbound` (external egress for the proxy only):

   ```powershell
   docker compose --profile egress up -d egress-proxy
   ```

3. After changing the allowlist in `scope.yaml`, regenerate the generated config and restart the proxy:

   ```powershell
   docker compose --profile egress run --rm egress-config
   docker compose --profile egress restart egress-proxy
   ```

4. Run ARTEX-Lite as usual, for example `uv run python -m src.main --dry-run` followed by a bounded run. Each sandbox worker is launched on `--network artex-egress` with `HTTP_PROXY`/`HTTPS_PROXY=http://egress-proxy:3128`; because `artex-egress` is internal, workers have no direct external route. `SandboxManager` verifies the internal network, running proxy, and exact generated Squid config match the active scope before every launch, failing closed otherwise. Keep running the orchestrator on the host (as in Quick start) so its LLM API calls are not confined to the internal lab network.

## Usage

```text
ARTEX-code/
├── config/       # Runtime settings and engagement scope
├── src/           # Agents, guardrails, sandbox, memory, reporting, CLI
├── sandbox_env/   # Restricted Docker image and Python Tools SDK
├── tests/         # Unit and adversarial integration tests
└── docs/          # Architecture, scope schema, state contract, roadmap
```

Useful CLI options:

| Option | Purpose |
| --- | --- |
| `--dry-run` | Validate scope and seed the graph without initializing LLMs or sandbox work |
| `--max-iterations N` | Bound Planner/Worker orchestration cycles |
| `--export-report [BASE_PATH]` | Export Asset Graph, Exploration Graph, and evidence-linked Findings as Markdown and JSON |
| `--scope PATH` | Select a scope YAML file |
| `--database PATH` | Select the SQLite database path |

Run the test suite with `uv run pytest`.

## Roadmap

Implementation phases 0–8 are complete. See [`docs/roadmap.md`](docs/roadmap.md) for the delivered components and verification coverage.

## References

- [LangGraph CodeAct](https://github.com/langchain-ai/langgraph-codeact)
- [Docker Compose networking](https://docs.docker.com/compose/how-tos/networking/)
