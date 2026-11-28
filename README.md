# Secure RESTful API - Sistem Data Mahasiswa (Dockerized)

Repositori ini berisi implementasi lengkap sistem **Secure RESTful API** untuk layanan data mahasiswa berbasis kontainer Docker dengan arsitektur pertahanan berlapis (*Defense in Depth*) sesuai dengan spesifikasi [prd.md](file:///C:/Users/Thariq/Kuliah/semester-3/stt/secure-api/prd.md).

---

## 1. Arsitektur & Topologi

```
[Client / VM 2]
       │
       ▼ (HTTPS :443 - TLS 1.2/1.3 Self-Signed SAN IP)
[Nginx Reverse Proxy Container]
  - server_tokens off
  - X-Real-IP & X-Forwarded-For overwrite
  - Security Headers (nosniff, DENY, no-store)
       │
       ▼ (HTTP Internal :5000 - Docker Bridge Network)
[Flask + Gunicorn Container]
  - User non-root (UID 1001)
  - Gunicorn (1 worker)
  - Werkzeug ProxyFix(x_for=1)
  - PyJWT (HS256 enforced)
  - In-memory Rate Limiting (5 login/min, 30 general/min)
       │
       ▼ (Parameterized Queries, PRAGMA WAL & Foreign Keys)
[SQLite Database - Bind Mount ./api/data/app.db]
```

---

## 2. Struktur Direktori Proyek

```text
secure-api/
├── .env.example              # Template variabel lingkungan
├── .env                      # Variabel lingkungan aktif (termasuk SECRET_KEY & seed users)
├── .gitignore                # Pengecualian file sensitif (.env, *.db, *.key)
├── .dockerignore             # Pengecualian file sensitif dari image Docker
├── docker-compose.yml        # Orkestrasi Docker (Flask unexposed, Nginx 443)
├── prd.md                    # Dokumen spesifikasi kebutuhan produk
├── README.md                 # Dokumentasi panduan deployment & pengujian
├── nginx/
│   ├── nginx.conf            # Konfigurasi reverse proxy, TLS, & security headers
│   └── certs/                # Penyimpanan server.crt & server.key (di-mount :ro)
├── api/
│   ├── Dockerfile            # Multi-stage/pinned python:3.11-slim, non-root user
│   ├── requirements.txt      # Dependensi Python pinned
│   ├── app.py                # Entrypoint Flask & Gunicorn WSGI
│   ├── config.py             # Konfigurasi environment & konstanta keamanan
│   ├── database.py           # Koneksi SQLite, PRAGMA WAL, schema, & user seeder
│   ├── auth.py               # JWT helper (HS256), decorator @token_required & @role_required
│   ├── limiter.py            # Thread-safe in-memory sliding window rate limiter
│   ├── validators.py         # Validasi ketat payload (NIM regex, schema, anti mass-assignment)
│   ├── routes.py             # Blueprint endpoint /api/login & CRUD /api/mahasiswa
│   └── data/                 # Folder target bind mount file database SQLite
├── scripts/
│   ├── generate_cert.sh      # Script pembuatan sertifikat self-signed OpenSSL (Linux)
│   ├── generate_cert.py      # Script pembuatan sertifikat cross-platform (OpenSSL / Python)
│   └── test_live_server.py   # Client test runner untuk uji HTTPS E2E
└── tests/
    ├── test_api.py           # Unit test suite Flask test client
    └── verify_acceptance_criteria.py # Test suite ke-8 kriteria penerimaan PRD
```

---

## 3. Matriks Hak Akses (RBAC)

| Endpoint | Method | Tanpa Token | Role: `user` | Role: `admin` |
|---|---|---|---|---|
| `/api/login` | `POST` | Izinkan (200) | Izinkan (200) | Izinkan (200) |
| `/api/mahasiswa` | `GET` | Tolak (401) | Izinkan (200) | Izinkan (200) |
| `/api/mahasiswa/<id>` | `GET` | Tolak (401) | Izinkan (200) | Izinkan (200) |
| `/api/mahasiswa` | `POST` | Tolak (401) | Tolak (403) | Izinkan (201) |
| `/api/mahasiswa/<id>` | `PUT` | Tolak (401) | Tolak (403) | Izinkan (200) |
| `/api/mahasiswa/<id>` | `DELETE` | Tolak (401) | Tolak (403) | Izinkan (200) |

---

## 4. Pipeline Urutan Evaluasi Request

Untuk setiap request pada endpoint mahasiswa, aplikasi menjalankan urutan validasi ketat:
1. **Autentikasi Token** $\rightarrow$ `401 Unauthorized` + Header `WWW-Authenticate: Bearer`
2. **Hak Akses Role (RBAC)** $\rightarrow$ `403 Forbidden`
3. **Content-Type** (`application/json` pada POST/PUT) $\rightarrow$ `415 Unsupported Media Type`
4. **Ukuran Payload** (Maksimal 1 MB) $\rightarrow$ `413 Payload Too Large`
5. **Skema & Sanitasi** (NIM 8-12 digit regex, tolak field `id`, tolak unknown fields) $\rightarrow$ `400 Bad Request`
6. **Keberadaan Resource** $\rightarrow$ `404 Not Found`
7. **Konflik Data (NIM Unik)** $\rightarrow$ `409 Conflict`

---

## 5. Panduan Instalasi & Deployment di VM 1 (AWS)

### Langkah 1: Klon Repositori & Persiapan File `.env`
```bash
git clone <URL_REPO> secure-api
cd secure-api

# Salin template env jika belum ada
cp .env.example .env

# Edit .env dan sesuaikan kredensial serta SECRET_KEY (minimal 32 byte)
nano .env
```

### Langkah 2: Buat Sertifikat TLS Self-Signed dengan SAN IP VM 1
Ganti `<IP_PUBLIC_VM_1>` dengan IP publik instance AWS Anda:
```bash
chmod +x scripts/generate_cert.sh
./scripts/generate_cert.sh <IP_PUBLIC_VM_1>
```
*Atau menggunakan Python:*
```bash
python scripts/generate_cert.py <IP_PUBLIC_VM_1>
```

### Langkah 3: Jalankan Docker Compose
```bash
docker compose up --build -d
```

Verifikasi container berjalan normal:
```bash
docker compose ps
docker logs secure_api_backend
docker logs secure_api_proxy
```

---

## 6. Panduan Pengujian 8 Acceptance Criteria

### 1. Uji Non-Root & Isolasi Jaringan
```bash
# Verifikasi user non-root pada container API
docker exec secure_api_backend whoami
# Output yang diharapkan: appuser

# Verifikasi port 80 dan 5000 tertutup dari publik (coba dari VM 2 / Client)
curl --connect-timeout 3 http://<IP_PUBLIC_VM_1>:80
# Output: Connection refused / timeout

curl --connect-timeout 3 http://<IP_PUBLIC_VM_1>:5000
# Output: Connection refused / timeout
```

### 2. Uji Verifikasi Sertifikat TLS & Header Keamanan
```bash
# Tanpa sertifikat CA (harus ditolak oleh client TLS)
curl https://<IP_PUBLIC_VM_1>/api/mahasiswa
# Output: curl: (60) SSL certificate problem: self-signed certificate

# Dengan menyertakan server.crt (berhasil)
curl --cacert nginx/certs/server.crt -i https://<IP_PUBLIC_VM_1>/api/mahasiswa
# Periksa header:
# Server: nginx (tanpa nomor versi)
# X-Content-Type-Options: nosniff
# X-Frame-Options: DENY
# Cache-Control: no-store
# Status: 401 Unauthorized (karena belum login)
```

### 3. Uji Autentikasi & Keamanan JWT
```bash
# Login Admin Berhasil
curl --cacert nginx/certs/server.crt -X POST https://<IP_PUBLIC_VM_1>/api/login \
  -H "Content-Type: application/json" \
  -d '{"username": "admin_stt", "password": "AdminSecurePass123!"}'

# Login Gagal (Pesan seragam pencegah user enumeration)
curl --cacert nginx/certs/server.crt -X POST https://<IP_PUBLIC_VM_1>/api/login \
  -H "Content-Type: application/json" \
  -d '{"username": "user_salah", "password": "password_salah"}'
# Output: {"error":"Unauthorized","message":"Username atau password salah"} (HTTP 401)
```

### 4. Uji Penyimpanan Password Hash
```bash
# Periksa database SQLite langsung di host
sqlite3 api/data/app.db "SELECT id, username, password_hash, role FROM users;"
# Pastikan password_hash diawali string $2b$... (bcrypt hash), bukan teks asli.
```

### 5. Uji Pembatasan RBAC
```bash
# Login sebagai role 'user'
USER_TOKEN=$(curl -s --cacert nginx/certs/server.crt -X POST https://<IP_PUBLIC_VM_1>/api/login \
  -H "Content-Type: application/json" \
  -d '{"username": "mahasiswa_stt", "password": "UserSecurePass123!"}' | jq -r .access_token)

# GET: Diizinkan (200 OK)
curl --cacert nginx/certs/server.crt -H "Authorization: Bearer $USER_TOKEN" \
  https://<IP_PUBLIC_VM_1>/api/mahasiswa

# POST: Ditolak (403 Forbidden)
curl --cacert nginx/certs/server.crt -X POST https://<IP_PUBLIC_VM_1>/api/mahasiswa \
  -H "Authorization: Bearer $USER_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"nim":"20241001","nama":"Budi","jurusan":"Informatika"}'
# Output: {"error":"Forbidden","message":"Akses ditolak: role tidak memiliki izin untuk operasi ini"}
```

### 6. Uji Validasi Input & SQL Injection
```bash
ADMIN_TOKEN=$(curl -s --cacert nginx/certs/server.crt -X POST https://<IP_PUBLIC_VM_1>/api/login \
  -H "Content-Type: application/json" \
  -d '{"username": "admin_stt", "password": "AdminSecurePass123!"}' | jq -r .access_token)

# Coba Content-Type salah -> 415
curl --cacert nginx/certs/server.crt -X POST https://<IP_PUBLIC_VM_1>/api/mahasiswa \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: text/plain" -d "halo"

# Coba injeksi field 'id' (anti mass-assignment) -> 400
curl --cacert nginx/certs/server.crt -X POST https://<IP_PUBLIC_VM_1>/api/mahasiswa \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"id": 99, "nim":"20241001","nama":"Budi","jurusan":"Informatika"}'

# Coba SQL Injection pada URL ID -> 400
curl --cacert nginx/certs/server.crt -H "Authorization: Bearer $ADMIN_TOKEN" \
  "https://<IP_PUBLIC_VM_1>/api/mahasiswa/1'%20OR%201=1--"
```

### 7. Uji Persistensi Bind Mount SQLite
```bash
# Matikan container
docker compose down

# Nyalakan kembali
docker compose up -d

# Periksa apakah data mahasiswa tetap ada
curl --cacert nginx/certs/server.crt -H "Authorization: Bearer $ADMIN_TOKEN" \
  https://<IP_PUBLIC_VM_1>/api/mahasiswa
```

### 8. Uji Rate Limiting & Anti-Spoofing
```bash
# Jalankan client test otomatis:
python scripts/test_live_server.py --host <IP_PUBLIC_VM_1> --cert nginx/certs/server.crt
```

---

## 7. Menjalankan Automated Verification Suite Lokal
Untuk memverifikasi ke-8 kriteria secara otomatis:
```bash
python tests/verify_acceptance_criteria.py
```
Hasil: `Ran 8 tests in 3.876s -> OK`.
