# Mock Lock System

- Python
- Flask
- Flask-WTF
- Cryptography (Fernet)
- SQLite
- HTML, CSS, JavaScript

## Persyaratan

Sebelum menjalankan project, instal:

- Python 3.10 atau lebih baru
- Git

## Instalasi Project

### 1. Clone Repository

```bash
git clone URL_REPOSITORY
cd mock_lock_system
```

Ganti `URL_REPOSITORY` dengan URL repository GitHub.

### 2. Membuat Virtual Environment

```bash
python -m venv .venv
```

Aktifkan virtual environment.

Windows PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

### 3. Install Dependencies

```bash
python -m pip install -r requirements.txt
```

### 4. Konfigurasi Environment

Generate SECRET_KEY
```powershell
python -c "import secrets; print(secrets.token_hex(32))"
```

generate FILE_MASTER_KEY
```powershell
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

Salin `.env.example` menjadi `.env`.

Windows PowerShell:

```powershell
Copy-Item .env.example .env
```

Isi nilai SECRET_KEY dan FILE_MASTER_KEY menggunakan key yang dibuat secara lokal.

Jangan mengunggah file `.env` ke repository GitHub.

### 5. Menjalankan Aplikasi

```bash
python run.py
```

Buka aplikasi melalui browser sesuai alamat lokal yang ditampilkan oleh Flask.

### Login Google dan Akses dari Ponsel

Login Google bersifat opsional. Buat OAuth Client ID bertipe **Web application**
di Google Cloud Console, lalu daftarkan URL callback persis
`https://DOMAIN-ANDA/google/callback`. Isi `GOOGLE_CLIENT_ID`,
`GOOGLE_CLIENT_SECRET`, dan `GOOGLE_REDIRECT_URI` di `.env` atau environment
hosting. Jangan simpan client secret di repository. Akun Google baru hanya
dibuat jika emailnya terverifikasi; akun lokal tidak otomatis digabung.

Tampilan aplikasi responsif untuk ponsel. Untuk akses melalui Wi-Fi lokal,
atur `HOST=0.0.0.0`, kemudian buka `http://IP-KOMPUTER:5000` dari ponsel pada
jaringan yang sama. Izinkan port tersebut hanya di jaringan privat. Login
Google dari ponsel membutuhkan domain HTTPS yang dapat dijangkau publik dan
callback yang terdaftar di Google Cloud; akses HTTP lokal bukan pengganti
konfigurasi tersebut.

### Deploy Flask ke Vercel

`pyproject.toml` mengarahkan Vercel ke aplikasi WSGI `app` di `run.py`, dan
dependensi runtime tercantum di `requirements.txt`. Untuk menerbitkan aplikasi:

1. Import repository ini melalui **Vercel → Add New → Project**.
2. Gunakan root repository sebagai **Root Directory**. Biarkan Vercel mendeteksi
   Flask; jangan pilih deployment static/GitHub Pages.
3. Tambahkan environment variables `APP_ENV=production`, `SECRET_KEY` (minimal
   32 karakter), dan `FILE_MASTER_KEY`. Buat kedua key secara lokal dan jangan
   masukkan nilainya ke repository. Login Google bersifat opsional; jika
   digunakan, isi ketiga variabel OAuth dan daftarkan
   `https://DOMAIN-VERCEL/google/callback` sebagai callback.
4. Deploy project. Untuk perubahan selanjutnya, integrasi Git Vercel akan
   membuat deployment dari branch produksi yang dipilih.

Pastikan system environment variables aktif di pengaturan project Vercel agar
`VERCEL=1` tersedia. Di Vercel, SQLite dan file simulasi menggunakan `/tmp`
karena filesystem deployment tidak dapat ditulis.

GitHub Pages tidak dapat menjalankan Flask atau `run.py`. Jika Pages sebelumnya
diaktifkan untuk repository ini, nonaktifkan melalui **GitHub → Settings →
Pages → Build and deployment → Source: None**; URL Pages lama bukan URL aplikasi.

Penyimpanan `/tmp` bersifat sementara dan tidak dibagikan antarfungsi. Data akun,
perangkat, dan file simulasi dapat hilang saat Function dimulai ulang; gunakan
database dan penyimpanan file terkelola sebelum aplikasi dipakai sungguh-sungguh.
Login dan registrasi publik dilindungi rate limit dalam memori per proses; untuk
deployment publik, gunakan rate limit bersama di reverse proxy/WAF.

## Struktur Project

```text
mock_lock_system/
│
├── app/
│   ├── database/
│   ├── routes/
│   ├── security/
│   └── services/
│
├── instance/
│   └── device storage/
│
├── static/
├── templates/
├── tests/
│
├── .env.example
├── .gitignore
├── requirements.txt
├── config.py
├── run.py
└── README.md
```

## Aturan Kolaborasi GitHub

Untuk menjaga kestabilan kode utama, seluruh anggota wajib mengikuti aturan berikut:

1. Jangan mengerjakan fitur langsung pada branch `main`.
2. Buat branch baru untuk setiap fitur.
3. Lakukan commit secara berkala.
4. Push pekerjaan ke branch masing-masing.
5. Ajukan Pull Request ke branch `main`.
6. Tunggu review dan persetujuan pemilik repository sebelum merge.

Contoh membuat branch:

```bash
git checkout main
git pull origin main
git checkout -b fitur/nama-fitur
```

## Catatan Keamanan

- Akses aplikasi tidak dibatasi berdasarkan IP. Login dan registrasi tetap dilindungi rate limit; dashboard memerlukan login. Jika memakai reverse proxy, konfigurasikan `TRUSTED_PROXY_COUNT` dengan benar agar rate limit memakai IP klien asli; jangan percaya header forwarded dari proxy yang tidak tepercaya.
- Proteksi aplikasi berlapis: batas ukuran request 32 MB dan hanya menerima POST form, pembatasan percobaan login/registrasi, perlindungan CSRF serta cookie sesi, dan header keamanan browser. Rate limit bawaan adalah 10 POST login/registrasi per IP setiap 5 menit; atur `AUTH_RATE_LIMIT` dan `AUTH_RATE_WINDOW_SECONDS` bila perlu.
- Rate limit dalam memori berlaku per proses dan akan ter-reset saat aplikasi dimulai ulang. Di deployment multi-worker, pasang rate limit bersama di reverse proxy/WAF; jangan menganggap middleware aplikasi sebagai pengganti firewall jaringan.
- Jika aplikasi berada di belakang reverse proxy, atur `TRUSTED_PROXY_COUNT` ke jumlah proxy tepercaya yang tepat agar rate limit memakai IP klien. Nilai default `0` mengabaikan header forwarded; jangan mengaktifkannya jika server dapat diakses langsung atau jumlah proxy belum diketahui.
- Dari dashboard, pilih beberapa file pada perangkat lalu gunakan **Buat ZIP & Enkripsi**. Maksimal 20 file dengan ukuran total 30 MB akan dibuat sebagai arsip ZIP dan langsung dienkripsi menggunakan kunci device. Arsip `.zip.enc` disimpan di storage device dan akan kembali menjadi file `.zip` saat perangkat dipulihkan.
- Password akun baru harus 12-128 karakter; username maksimal 64 karakter.
- Gunakan `APP_ENV=production` pada hosting. Aplikasi akan menolak secret pendek atau cookie sesi yang tidak aman dan memakai Waitress tanpa debug.
- Pasang HTTPS di reverse proxy/platform hosting sebelum membuka aplikasi ke internet.
- Tetapkan `SECRET_KEY` dan `FILE_MASTER_KEY` sebagai environment variables di hosting; jangan mengunggah `.env`.
- Batasi akses dashboard dan aktifkan rate limit pada reverse proxy/WAF untuk endpoint login.
- Jangan mengunggah `.env` ke GitHub.
- Jangan membagikan SECRET_KEY dan FILE_MASTER_KEY melalui repository.
- Jangan mengunggah database lokal.
- Isi folder `instance/device storage/` merupakan data simulasi lokal dan tidak dibagikan melalui Git.
- Jangan melakukan force push ke branch `main`.

## Laporan Hasil Pemindaian Keamanan (DevSecOps)

Ringkasan hasil audit keamanan otomatis untuk proyek **Mock Lock System** menggunakan **Semgrep** (SAST), **Trivy** (SCA, Misconfig & Container Image), dan **OWASP ZAP** (DAST).

### Ringkasan Eksekutif

| Tool | Jenis Scan | Target | Total Temuan | Keterangan |
| :--- | :--- | :--- | :---: | :--- |
| **Semgrep** | SAST | Source Code & Konfigurasi (43 file) | 1 WARNING | `infra/proxy/default.conf` (`$http_host` / `$host` spoofing) |
| **Trivy FS** | SCA & Misconfig | `requirements.txt`, `Dockerfile`, `infra/proxy/Dockerfile` | 0 | Bersih (0 Vulnerability, 0 Misconfiguration) |
| **Trivy Image** | Container Scan | `website-keamanan-app:latest` (alpine 3.21.3) | 78 | **3 CRITICAL**, **75 HIGH** (fixed available) |
| **Trivy Image** | Container Scan | `website-keamanan-proxy:latest` (alpine 3.21.3) | 78 | **3 CRITICAL**, **75 HIGH** (fixed available) |
| **OWASP ZAP** | DAST (Baseline) | `https://127.0.0.1:5000` | - | Konfigurasi `zap.yaml` selesai (laporan: `zap-report-localhost.html`) |

---

### 1. Detail Temuan Semgrep (`semgrep-report.json`)

* **Versi Semgrep:** `1.189.0`
* **Jumlah file dipindai:** 43 file

| File | Baris | Severity | Rule ID | Deskripsi |
| :--- | :---: | :---: | :--- | :--- |
| `infra/proxy/default.conf` | 33 | `WARNING` | `generic.nginx.security.request-host-used.request-host-used` | Variabel `$http_host` dan `$host` berpotensi dimanipulasi (Host header spoofing / CWE-290). Gunakan allowlist atau nilai host eksplisit. |

---

### 2. Detail Temuan Trivy Filesystem (`trivy-full-report.txt`)

| Target | Tipe | Vulnerabilities | Secrets | Misconfigurations |
| :--- | :--- | :---: | :---: | :---: |
| `requirements.txt` | `pip` | 0 | - | - |
| `Dockerfile` | `dockerfile` | - | - | 0 |
| `infra/proxy/Dockerfile` | `dockerfile` | - | - | 0 |

---

### 3. Ringkasan Trivy Container Image (`app` & `proxy`)

Kedua image berbasis **`alpine 3.21.3`** (`website-keamanan-app:latest` dan `website-keamanan-proxy:latest`) masing-masing memiliki **78 temuan (3 CRITICAL, 75 HIGH)** yang sudah memiliki versi perbaikan (*fixed*).

**Daftar Temuan Kritis (`CRITICAL`):**

| Library | CVE ID | Severity | Versi Terpasang | Versi Perbaikan | Judul |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `brotli-libs` | `CVE-2026-111497` | `CRITICAL` | `1.1.0-r2` | `1.1.1-r0` | Out-of-Bounds Write in Google Brotli Decoder |
| `libcrypto3` | `CVE-2026-31789` | `CRITICAL` | `3.3.3-r0` | `3.3.7-r0` | OpenSSL: Heap buffer overflow on 32-bit systems from large X.509 certificate |
| `libssl3` | `CVE-2026-31789` | `CRITICAL` | `3.3.3-r0` | `3.3.7-r0` | OpenSSL: Heap buffer overflow on 32-bit systems from large X.509 certificate |

> *Rekomendasi:* Perbarui *base image* Alpine dan paket sistem (`apk upgrade`) di `Dockerfile` dan `infra/proxy/Dockerfile`, lalu *build* ulang kedua image.

---

### 4. Konfigurasi OWASP ZAP (`zap.yaml`)

| Parameter | Nilai |
| :--- | :--- |
| **Context** | `baseline` |
| **Target URL** | `https://127.0.0.1:5000` |
| **Jobs** | `passiveScan-config`, `spider`, `passiveScan-wait`, `outputSummary`, `report` |
| **File Laporan** | `zap-report-localhost.html` |
