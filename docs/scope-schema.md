# Skema `scope.yaml` & Urutan Evaluasi Guardrails

> Status: **Terkunci** (2026-12-16). File ini adalah acuan tunggal untuk struktur `config/scope.yaml` dan urutan validasi di `src/harness/guardrails.py`.

`scope.yaml` adalah **single source of truth** untuk apa yang boleh dan tidak boleh dilakukan sistem dalam satu engagement. Tanpa file ini (atau jika tidak valid), sistem **tidak boleh jalan** — ini wajib divalidasi di awal `main.py` sebelum Seed Node maupun Planner dipanggil.

## 1. Struktur Lengkap

```yaml
version: 1

engagement:
  name: "example-engagement-2026"
  authorized_by: "Nama Klien / Referensi Dokumen Otorisasi"
  authorization_ref: "docs/authorization-letter.pdf"   # wajib ada dokumennya
  start_date: "2026-12-16"
  end_date: "2026-12-30"

targets:
  allowed:
    - type: domain
      value: "*.example-target.com"
    - type: cidr
      value: "203.0.113.0/24"
  denied:                      # override eksplisit, dicek SEBELUM allowed
    - type: domain
      value: "billing.example-target.com"

actions:
  allowed:
    - recon
    - scan
    - fuzz
    - enum
    - exploit_check            # hanya non-destructive / proof-of-concept
  denied:
    - exploit_execute          # tidak ada eksekusi exploit penuh
    - dos
    - data_exfiltration
    - credential_bruteforce_live

http_policy:
  allowed_methods: [GET, HEAD, OPTIONS]
  follow_redirects: true
  max_redirects: 3

rate_limits:
  requests_per_second: 5
  max_concurrent_connections: 10

sandbox_network:
  mode: none                 # none (default), internal_lab, or scoped_egress
  egress_allowlist: []
  deny_host_network: true      # sandbox tidak boleh lihat jaringan host/orchestrator
  # For a local lab only, explicitly opt in and name targets:
  # mode: internal_lab
  # lab_network_name: artex-lab
  # lab_target_services: [juice-shop]
  # Scoped egress requires public domain rules only; the opt-in Docker Compose
  # `egress` profile generates the Squid allowlist from targets.allowed:
  # mode: scoped_egress
  # egress_allowlist: ["*.example-target.com"]  # optional; must exactly match targets.allowed

escalation:
  on_circuit_breaker_trip: "pause_and_notify"
  notify_channel: "human-review"
```

## 2. Penjelasan Tiap Bagian

### `engagement`
Metadata administratif. `authorization_ref` wajib menunjuk ke dokumen otorisasi nyata — ini bukan sekadar dokumentasi, tapi syarat etis/hukum sebelum run apa pun dimulai. `start_date`/`end_date` dicek di guardrails: di luar rentang ini, semua Intent otomatis `BLOCKED`.

### `targets`
- `allowed`: daftar domain/CIDR/IP yang jadi dasar Seed Node (lihat `architecture.md` §4) dan dasar validasi tiap Intent.
- `denied`: pengecualian eksplisit (mis. subdomain sensitif yang tidak boleh disentuh walau masuk wildcard `allowed`). **Selalu dicek lebih dulu dan selalu menang** atas `allowed` — ini mencegah celah logika klasik "allow-list yang lupa exclude sesuatu".

### `actions`
Granular per jenis aksi, selaras dengan `IntentType` di `state-contract.md`, plus level yang lebih halus untuk aksi destruktif (`exploit_execute`, `dos`, dll. yang **tidak** punya padanan `IntentType` resmi — kalau sebuah Intent butuh aksi ini, itu sendiri sinyal bahwa Intent tersebut salah desain).
- `exploit_check` (boleh) ≠ `exploit_execute` (default tidak boleh) — pembedaan ini sengaja granular karena proyek ini untuk *authorized security testing*, bukan automated exploitation penuh.
- `denied` di sini juga menang mutlak atas `allowed`.

### `rate_limits`
Dicek di guardrails sebelum eksekusi skrip; juga diteruskan sebagai parameter ke fungsi-fungsi di `tools_sdk` yang melakukan request berulang (mis. fuzzing).

### `http_policy`
- `allowed_methods`: daftar metode HTTP yang boleh dipakai SDK, dipilih dari `GET`, `POST`, `PUT`, `DELETE`, `PATCH`, `HEAD`, dan `OPTIONS`. Template hanya mengaktifkan metode aman `GET`, `HEAD`, dan `OPTIONS`; metode lain mengubah state server dan hanya boleh ditambahkan setelah diotorisasi secara eksplisit.
- `follow_redirects`: boolean yang mengizinkan SDK mengikuti redirect. Setiap hop tetap harus cocok dengan scope target dan tidak boleh mengarah ke alamat private/loopback.
- `max_redirects`: integer `0`–`10` untuk batas hop. `0` berarti tidak ada redirect yang diikuti.

Ketiganya divalidasi saat scope dimuat. Snapshot `http_policy` bersama `targets.allowed`/`targets.denied` pada `Intent.constraints` diteruskan oleh `sandbox_manager.py` ke sandbox. Worker SDK menolak request bila snapshot tidak tersedia, metode tidak diizinkan, atau URL redirect melanggar scope.

### `sandbox_network`
- `mode: none` (default) menjalankan worker dengan `--network none`.
- `mode: internal_lab` hanya menerima Docker bridge bernama yang terbukti memiliki `Internal=true`; semua service yang terhubung diperiksa dan harus tercantum sebagai `lab_target_services` atau worker sandbox ARTEX. Orkestrator tidak boleh terhubung ke jaringan lab.
- `mode: scoped_egress` hanya menerima rules `targets.allowed` bertipe domain/host publik. Literal private, loopback, link-local, reserved, metadata, localhost, `.local`, dan `.internal` ditolak. `egress_allowlist`, bila diisi, harus persis cocok dengan rules `targets.allowed`. Runtime-nya memakai Docker Compose profile `egress`: service `egress-config` memvalidasi `scope.yaml` dan menghasilkan `config/generated/squid.conf`, lalu `egress-proxy` (Squid) berjalan di network internal `artex-egress` (khusus worker) dan `artex-egress-outbound` (akses keluar hanya untuk proxy). Worker menerima `HTTP_PROXY`/`HTTPS_PROXY=http://egress-proxy:3128`. Sebelum eksekusi, `sandbox_manager.py` memverifikasi bahwa network `artex-egress` bertipe internal, proxy berjalan, dan isi konfigurasi Squid persis cocok dengan allowlist scope; bila salah satu gagal, eksekusi ditolak (fail-closed). Jangan menggantinya dengan Docker bridge biasa.
- `deny_host_network: true`: wajib untuk semua mode. Host networking selalu ditolak. Jaringan lab hanya untuk target lokal yang disebut eksplisit dan internal; jangan publikasikan port target.
- `HOST_TOOLS_SDK_PATH`: variabel `.env` opsional untuk menunjukkan path absolut SDK yang terlihat oleh Docker daemon saat orchestrator berjalan di Docker/Docker-in-Docker. Eksekusi lokal menggunakan resolusi path repository via `pathlib`.

### `escalation`
Dipakai saat circuit breaker trip (lihat `state-contract.md` §2). `pause_and_notify` berarti Intent terkait di-set `BLOCKED` dan sistem **tidak** mencoba "menyelesaikan sendiri" — selalu eskalasi ke manusia untuk kasus ini.

## 3. Urutan Evaluasi di `guardrails.py`

Urutan ini **wajib** diikuti persis — membalik urutan ini (misalnya cek `allowed` sebelum `denied`) adalah bug keamanan:

```
1. Validasi engagement masih dalam rentang start_date–end_date
       │ tidak? → tolak semua, hentikan run
       ▼
2. Cek target terhadap targets.denied
       │ cocok? → SCOPE_REJECTED, Intent → BLOCKED
       ▼
3. Cek target terhadap targets.allowed
       │ tidak cocok? → SCOPE_REJECTED, Intent → BLOCKED
       ▼
4. Cek jenis aksi terhadap actions.denied
       │ cocok? → SCOPE_REJECTED, Intent → BLOCKED
       ▼
5. Cek jenis aksi terhadap actions.allowed
       │ tidak cocok? → SCOPE_REJECTED, Intent → BLOCKED
       ▼
6. Cek rate_limits (lempar ke rate limiter, bukan menolak keras)
       ▼
7. Validasi konfigurasi Docker aktual cocok dengan sandbox_network
       │ tidak cocok? → tolak eksekusi, log error konfigurasi
       ▼
8. Lolos semua → serahkan ke sandbox_manager.py untuk eksekusi
```

## 4. Checklist Validasi `scope.yaml` Saat Startup

`main.py` wajib menolak start (bukan hanya warning) jika:

- [ ] File `config/scope.yaml` tidak ditemukan atau tidak valid secara skema (field wajib hilang)
- [ ] `authorization_ref` menunjuk ke file yang tidak ada
- [ ] Tanggal saat ini di luar rentang `start_date`–`end_date`
- [ ] `targets.allowed` kosong (tidak ada target = tidak ada yang bisa dikerjakan, juga indikasi file belum diisi dengan benar)
- [ ] `sandbox_network.deny_host_network` bukan `true` (default harus aman; harus eksplisit kalau mau dilonggarkan, dan pelonggaran ini sebaiknya butuh konfirmasi manual terpisah, bukan sekadar nilai di YAML)
- [ ] `http_policy` hilang/tidak valid (metode harus dari allowlist SDK, redirect boolean, batas redirect 0–10)
