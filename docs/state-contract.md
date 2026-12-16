# Kontrak State: Intent, ActionLog, Finding

Dokumen ini adalah **acuan tunggal** untuk skema data yang dipertukarkan antara Planner Agent, Worker Agent, dan Dual-Graph memory. Diimplementasikan di `src/agents/state.py` dan dipakai ulang (bukan diduplikasi) di `src/memory/` dan `src/harness/`.

> Status: **Terkunci** (2026-12-16). Perubahan skema harus diusulkan di sini dulu sebelum diimplementasikan di kode.

---

## 1. `Intent` — unit tugas dari Planner ke Worker

```python
class IntentType(str, Enum):
    RECON = "recon"
    SCAN = "scan"
    FUZZ = "fuzz"
    ENUM = "enum"
    VERIFY = "verify"                # konfirmasi ulang sebuah Finding
    EXPLOIT_CHECK = "exploit_check"  # non-destructive proof-of-concept only

class IntentStatus(str, Enum):
    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    DONE = "done"
    FAILED = "failed"
    BLOCKED = "blocked"      # gagal scope-check, atau circuit breaker trip
    SKIPPED = "skipped"      # sengaja dilewati (duplikat/redundant)

@dataclass
class Intent:
    id: str                          # uuid4
    type: IntentType
    objective: str                   # deskripsi natural-language untuk LLM Worker
    target_asset_id: str             # FK ke node di Asset Graph — WAJIB sudah ada
    priority: int                    # 1 (tinggi) – 5 (rendah)
    status: IntentStatus
    parent_intent_id: str | None     # untuk dekomposisi tugas besar -> sub-tugas
    created_by: str                  # "planner" atau id planner run
    assigned_worker_id: str | None
    retry_count: int = 0
    max_retries: int = 3
    constraints: dict                # snapshot scope rules relevan saat Intent dibuat
    created_at: datetime
    updated_at: datetime
```

**Invarian wajib:**
- `target_asset_id` harus merujuk node yang **sudah ada** di Asset Graph saat Intent dibuat. Satu-satunya jalur yang membuat node "mendahului" Intent adalah Seed Node di `main.py` (lihat `architecture.md` §4) — bukan Planner.
- `constraints` adalah **snapshot**, bukan referensi live ke `scope.yaml`. Jika `scope.yaml` berubah setelah Intent dibuat, Intent lama tetap dievaluasi dengan aturan saat ia dibuat; Intent baru memakai aturan terbaru.

---

## 2. `ActionLog` — entri Exploration Graph

```python
class ActionStatus(str, Enum):
    SUCCESS = "success"
    ERROR = "error"
    TIMEOUT = "timeout"
    SCOPE_REJECTED = "scope_rejected"   # ditolak guardrails sebelum eksekusi

@dataclass
class ActionLog:
    id: str
    intent_id: str
    script_hash: str          # sha256 dari skrip ter-normalisasi (whitespace-stripped)
    tools_used: list[str]     # nama fungsi tools_sdk yang dipanggil, mis. ["recon.port_scan"]
    status: ActionStatus
    error_signature: str | None   # lihat format di bawah
    stdout_truncated: str     # maks 2.000 karakter TERAKHIR
    stderr_truncated: str     # maks 2.000 karakter TERAKHIR
    duration_ms: int
    attempt_number: int       # ke-berapa dari retry_count di Intent terkait
    executed_at: datetime
```

### Format `error_signature` (rule-based, bukan LLM-based)

Ditentukan oleh keputusan desain: deterministik dan hemat token.

- **Error Python**: `<ExceptionType>:<tool_name>` — contoh: `ConnectionTimeout:nmap`, `ValueError:web.fuzz_endpoint`
- **Error CLI eksternal**: kode/pesan error CLI dinormalisasi ke bentuk pendek & konsisten — contoh: exit code non-nol dari `nmap` dipetakan ke `NmapExitError:<code>`
- Normalisasi ini **tidak** memanggil LLM tambahan — implementasikan sebagai fungsi rule-based (regex/mapping tabel) di `src/harness/output_parser.py`.

### Mekanisme Anti-Loop

Sebelum Worker menulis skrip baru, cek apakah `script_hash` yang identik sudah pernah dijalankan untuk `target_asset_id` yang sama (query ke Exploration Graph) → jika ya, skip atau ubah pendekatan, jangan eksekusi ulang skrip yang sama persis.

### Mekanisme Circuit Breaker

Trip (hentikan retry, set `Intent.status = BLOCKED`, eskalasi ke manusia) jika:

> **3 `ActionLog` berturut-turut** untuk `intent_id` yang sama (atau `target_asset_id` + `IntentType` yang sama) memiliki `error_signature` **identik**.

Ini lebih ketat daripada sekadar "3x retry": kalau error bervariasi (artinya skrip sedang membaik lewat self-healing), retry tetap dilanjutkan sampai `max_retries`. Kalau error **stuck** di pola yang sama, berhenti lebih awal — tidak perlu menunggu sampai `max_retries` habis.

---

## 3. `Finding` — hasil yang ditulis balik ke Asset Graph

```python
class FindingSeverity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

class FindingStatus(str, Enum):
    NEW = "new"
    VERIFIED = "verified"           # dikonfirmasi lewat Intent type VERIFY
    FALSE_POSITIVE = "false_positive"
    DUPLICATE = "duplicate"

@dataclass
class Finding:
    id: str
    source_intent_id: str
    source_action_log_id: str       # WAJIB — bukti eksekusi, bukan klaim LLM semata
    asset_id: str                   # node yang di-update/dibuat di Asset Graph
    finding_type: str               # "open_port" | "endpoint" | "service_version" |
                                     # "potential_vuln" | "seed_target" | ...
    severity: FindingSeverity
    confidence: Literal["certain", "likely", "unconfirmed"]
    data: dict                      # payload terstruktur, bentuk bebas sesuai finding_type
    status: FindingStatus
    created_at: datetime
```

**Invarian wajib:**
- Setiap `Finding` harus punya `source_action_log_id` yang valid — **kecuali** Finding hasil Seed Node (`finding_type = "seed_target"`), yang sumbernya adalah `scope.yaml`, bukan eksekusi sandbox. Untuk kasus ini, `source_action_log_id` boleh kosong/null dan harus ditandai jelas di `data` (mis. `data.source = "scope_seed"`).
- `severity = critical` dengan `confidence = unconfirmed` **wajib** memicu Planner membuat Intent baru bertipe `VERIFY` pada siklus berikutnya — jangan biarkan Finding kritis-tapi-belum-terkonfirmasi diam begitu saja di graph.

---

## 4. Ringkasan Relasi Antar Skema

```
scope.yaml ──(Seed Node, main.py)──► Asset Graph (node awal, finding_type=seed_target)
                                            │
                                            ▼
                                     Planner Agent
                                            │  buat
                                            ▼
                                        Intent ──────────────┐
                                            │                │ constraints = snapshot scope
                                            ▼                │
                                     Worker Agent             │
                                            │  tulis skrip,   │
                                            │  validasi ulang │
                                            │  via guardrails │
                                            ▼                │
                                   eksekusi di sandbox        │
                                            │                 │
                              ┌─────────────┴─────────────┐   │
                              ▼                            ▼  │
                         ActionLog                     Finding│
                      (selalu ditulis)           (hanya jika ada bukti)
                              │                            │
                              ▼                            ▼
                     Exploration Graph                Asset Graph
                  (anti-loop, circuit breaker)    (dibaca Planner berikutnya)
```
