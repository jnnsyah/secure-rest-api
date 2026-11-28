================================================================================

PRODUCT REQUIREMENTS DOCUMENT (PRD)

PROJECT: SECURE RESTFUL API - SISTEM DATA MAHASISWA (DOCKERIZED)

================================================================================



1\. RINGKASAN PROYEK

\-------------------

Proyek ini merupakan pengembangan lanjutan dari praktikum simulasi RESTful API

untuk layanan data mahasiswa dengan menambahkan lapisan keamanan fundamental

(defense in depth) berbasis kontainer Docker. Sistem dirancang menggunakan

arsitektur client-server terdistribusi melalui protokol HTTPS dengan pertukaran

data berformat JSON.



Tujuan utama proyek adalah mengamankan layanan REST API yang bersifat stateless

agar memiliki mekanisme autentikasi, otorisasi berbasis peran (RBAC), validasi

input ketat, persistensi database yang aman dari injeksi, pembatasan trafik,

isolasi jaringan kontainer, serta enkripsi jalur komunikasi tanpa bergantung

pada domain publik maupun konfigurasi yang terlalu kompleks.





2\. ARSITEKTUR \& INFRASTRUKTUR (DOCKER COMPOSE)

\----------------------------------------------

\- Bahasa Pemrograman : Python 3 (image versi spesifik / pinned, bukan latest)

\- Web Framework      : Flask + WSGI Server Gunicorn (1 worker, debug=False)

\- Database           : SQLite (bind mount ke ./api/data agar persisten)

\- Autentikasi        : JSON Web Token (JWT HS256) + Password Hashing (bcrypt/argon2)

\- Reverse Proxy \& TLS: Nginx (Alpine versi spesifik) sebagai pintu masuk tunggal

\- Sertifikat TLS     : Self-Signed Certificate (RSA 2048-bit) dengan Subject

&#x20;                      Alternative Name (SAN) berbasis IP Publik AWS VM 1

\- Orkestrasi         : Docker \& Docker Compose (internal bridge network)

\- Lingkungan Uji     : VM 1 AWS (Docker Host / API Server) \& VM 2 / Client



Topologi Jaringan:

\[Client] --(HTTPS :443)--> \[Nginx Container] --(HTTP Internal :5000)--> \[Flask/Gunicorn Container] --> \[SQLite Bind Mount]



Catatan Isolasi \& Firewall:

\- Container Flask API hanya dibuka pada internal network Docker (expose 5000)

&#x20; dan tidak pernah di-publish ke host/publik.

\- Port yang dibuka pada AWS Security Group / Firewall VM 1 adalah port 443

&#x20; (HTTPS untuk layanan API) dan port 22 (SSH untuk administrasi VM).

\- Port 80 (HTTP) dan port 5000 tidak dibuka ke publik.

\- Container aplikasi dijalankan dengan user non-root dan kebijakan

&#x20; restart: unless-stopped.





3\. SKEMA DATABASE (SQLITE) \& ENDPOINT

\-------------------------------------

Konfigurasi SQLite:

\- Mengaktifkan PRAGMA journal\_mode=WAL; dan PRAGMA foreign\_keys=ON; saat

&#x20; inisialisasi koneksi.

\- File database disimpan pada host melalui bind mount ./api/data:/app/data.



3.1 Tabel Database

a. Tabel "users" (untuk autentikasi dan RBAC):

&#x20;  - id            : INTEGER PRIMARY KEY AUTOINCREMENT

&#x20;  - username      : TEXT UNIQUE NOT NULL

&#x20;  - password\_hash : TEXT NOT NULL

&#x20;  - role          : TEXT NOT NULL (nilai: "user" atau "admin")

&#x20;  Catatan: Akun awal (admin dan user) di-seed melalui script inisialisasi

&#x20;  yang membaca kredensial dari environment variable (.env), bukan di-hardcode.



b. Tabel "mahasiswa" (data utama CRUD):

&#x20;  - id            : INTEGER PRIMARY KEY AUTOINCREMENT

&#x20;  - nim           : TEXT UNIQUE NOT NULL

&#x20;  - nama          : TEXT NOT NULL

&#x20;  - jurusan       : TEXT NOT NULL



3.2 Daftar Endpoint

\- POST   /api/login                 -> Autentikasi user \& penerbitan JWT

\- GET    /api/mahasiswa             -> Mengambil seluruh data mahasiswa

\- GET    /api/mahasiswa/<id>        -> Mengambil detail satu mahasiswa

\- POST   /api/mahasiswa             -> Menambahkan data mahasiswa baru

\- PUT    /api/mahasiswa/<id>        -> Memperbarui data mahasiswa

\- DELETE /api/mahasiswa/<id>        -> Menghapus data mahasiswa





4\. SPESIFIKASI KEAMANAN (SECURITY REQUIREMENTS)

\-----------------------------------------------

4.1 Autentikasi \& Spesifikasi JWT

\- Endpoint data utama wajib menyertakan header:

&#x20; Authorization: Bearer <access\_token>

\- Password pengguna wajib di-hash menggunakan bcrypt atau argon2id sebelum

&#x20; disimpan ke tabel users (dilarang menyimpan plain text).

\- Pesan error login dibuat seragam ("Username atau password salah") dengan

&#x20; status 401 Unauthorized untuk mencegah user enumeration.

\- Spesifikasi JWT:

&#x20; - Algoritma penandatanganan eksplisit: HS256 (saat verifikasi wajib

&#x20;   mengunci algorithms=\["HS256"] untuk mencegah serangan alg=none).

&#x20; - Secret key acak minimal 32 byte disimpan di file .env.

&#x20; - Klaim minimal di payload: sub (username/user\_id), role, iat, dan exp.

&#x20; - Masa berlaku token singkat (misalnya 15 menit).

\- Respons 401 Unauthorized wajib menyertakan header WWW-Authenticate: Bearer.

\- Known Limitation (Keterbatasan yang Disadari):

&#x20; Karena JWT bersifat stateless, perubahan role atau pencabutan (revoke) token

&#x20; tidak langsung berlaku sebelum token kedaluwarsa; hal ini dimitigasi dengan

&#x20; masa berlaku token yang singkat (15 menit).



4.2 Otorisasi Berbasis Peran (RBAC)

\- Sistem membagi hak akses berdasarkan klaim role di dalam JWT:

&#x20; a. Role "user" (Mahasiswa/Viewer):

&#x20;    - Diizinkan mengakses endpoint baca (GET).

&#x20;    - Dilarang mengakses endpoint tulis/ubah/hapus (POST, PUT, DELETE).

&#x20; b. Role "admin" (Operator):

&#x20;    - Diizinkan mengakses seluruh endpoint (GET, POST, PUT, DELETE).

\- Percobaan akses oleh role yang tidak berwenang ditolak dengan 403 Forbidden.

\- Keputusan Desain (Scope Simulasi):

&#x20; Seluruh pengguna terautentikasi (role "user" maupun "admin") diizinkan

&#x20; melihat daftar mahasiswa pada endpoint GET untuk kebutuhan simulasi. Pada

&#x20; sistem produksi nyata, pembatasan kepemilikan data per objek (anti-IDOR)

&#x20; perlu ditambahkan.



4.3 Validasi Input, Urutan Pengecekan, \& Keamanan Database

\- Urutan evaluasi setiap request terproteksi wajib konsisten:

&#x20; 1. Cek autentikasi token -> 401 Unauthorized

&#x20; 2. Cek hak akses role (RBAC) -> 403 Forbidden

&#x20; 3. Cek Content-Type (wajib application/json untuk POST/PUT) -> 415 Unsupported Media Type

&#x20; 4. Cek ukuran payload (maksimal 1 MB di Nginx \& Flask) -> 413 Payload Too Large

&#x20; 5. Validasi skema payload \& parameter URL -> 400 Bad Request

&#x20; 6. Cek keberadaan resource di database -> 404 Not Found

&#x20; 7. Cek konflik keunikan data (NIM duplikat) -> 409 Conflict

\- Aturan validasi payload mahasiswa:

&#x20; - Melakukan trim whitespace pada input string.

&#x20; - "nim" wajib berupa digit angka dengan panjang 8-12 karakter (regex).

&#x20; - "nama" dan "jurusan" wajib bertipe string non-kosong dengan panjang

&#x20;   maksimal 100 karakter.

&#x20; - Menolak field tak dikenal (unknown fields) dan mengabaikan/menolak field

&#x20;   "id" dari payload client untuk mencegah mass assignment.

\- Parameter <id> pada URL yang bukan bilangan bulat positif mengembalikan

&#x20; 400 Bad Request.

\- Seluruh operasi SQLite wajib menggunakan parameterized query untuk mencegah

&#x20; SQL Injection.



4.4 Rate Limiting \& Anti-Spoofing IP

\- Pembatasan trafik diterapkan per IP asli client (misalnya 5 request/menit

&#x20; untuk POST /api/login dan 30 request/menit untuk endpoint API umum).

\- Pencegahan spoofing header:

&#x20; - Nginx dikonfigurasi menimpa header X-Real-IP dan X-Forwarded-For dengan

&#x20;   nilai $remote\_addr (bukan menambah/append header bawaan dari client).

&#x20; - Aplikasi Flask menggunakan werkzeug ProxyFix(app, x\_for=1) sehingga hanya

&#x20;   mempercayai satu hop reverse proxy Nginx.

&#x20; - Gunicorn dijalankan dengan 1 worker agar counter rate limiter in-memory

&#x20;   konsisten tanpa memerlukan server Redis terpisah.

\- Request yang melebihi batas ditolak dengan 429 Too Many Requests.



4.5 Manajemen Rahasia, Logging Dasar, \& Error Handling

\- File sensitif (.env, \*.db, server.key) wajib dimasukkan ke .gitignore dan

&#x20; .dockerignore agar tidak bocor ke repositori maupun image Docker.

\- Seluruh respons error (400, 401, 403, 404, 405, 409, 413, 415, 429, 500)

&#x20; wajib mengembalikan format JSON yang konsisten (bukan halaman HTML default)

&#x20; tanpa membocorkan stack trace atau detail internal database.

\- Aplikasi mencatat log keamanan dasar (login gagal, akses ditolak 403, dan

&#x20; rate limit 429) ke stdout container tanpa pernah mencatat password atau

&#x20; token JWT.



4.6 Keamanan Jalur Komunikasi \& Reverse Proxy (HTTPS Self-Signed)

\- Karena VM AWS menggunakan IP publik tanpa domain publik, sertifikat TLS

&#x20; dibuat menggunakan OpenSSL (RSA 2048-bit) dengan ekstensi SAN IP VM 1:

&#x20; openssl req -x509 -nodes -days 365 -newkey rsa:2048 \\

&#x20;   -keyout nginx/certs/server.key -out nginx/certs/server.crt \\

&#x20;   -subj "/CN=secure-api" -addext "subjectAltName=IP:<IP\_PUBLIC\_VM\_1>"

&#x20; Catatan: Jika IP publik VM berubah setelah stop/start instance AWS,

&#x20; sertifikat wajib dibuat ulang.

\- File server.key dipasang ke container Nginx secara read-only (:ro) dan

&#x20; tidak disalin ke dalam image Docker.

\- Nginx dikonfigurasi dengan server\_tokens off, TLSv1.2 \& TLSv1.3, serta

&#x20; header keamanan dasar (X-Content-Type-Options: nosniff, X-Frame-Options:

&#x20; DENY, Cache-Control: no-store).

\- Client menguji koneksi HTTPS dengan menyertakan file sertifikat publik

&#x20; server.crt (--cacert server.crt pada cURL atau verify="server.crt" pada

&#x20; Python requests).





5\. MATRIKS AKSES ENDPOINT

\-------------------------

Endpoint                | Method | Tanpa Token | Role: user | Role: admin

\------------------------|--------|-------------|------------|------------

/api/login              | POST   | Izinkan     | Izinkan    | Izinkan

/api/mahasiswa          | GET    | Tolak (401) | Izinkan    | Izinkan

/api/mahasiswa/<id>     | GET    | Tolak (401) | Izinkan    | Izinkan

/api/mahasiswa          | POST   | Tolak (401) | Tolak (403)| Izinkan

/api/mahasiswa/<id>     | PUT    | Tolak (401) | Tolak (403)| Izinkan

/api/mahasiswa/<id>     | DELETE | Tolak (401) | Tolak (403)| Izinkan





6\. SKENARIO PENGUJIAN \& KRITERIA PENERIMAAN (ACCEPTANCE CRITERIA)

\-----------------------------------------------------------------

1\. Uji Deployment, Non-Root, \& Isolasi Jaringan:

&#x20;  Menjalankan "docker compose up --build -d" berhasil menjalankan container;

&#x20;  "docker exec <container\_api> whoami" menghasilkan user non-root; akses ke

&#x20;  http://<IP\_VM\_1>:80 dan http://<IP\_VM\_1>:5000 gagal (timeout/refused).

2\. Uji Verifikasi Sertifikat TLS \& Header Keamanan:

&#x20;  cURL ke https://<IP\_VM\_1>/api/mahasiswa tanpa --cacert gagal verifikasi

&#x20;  sertifikat, sedangkan dengan --cacert server.crt berhasil; header respons

&#x20;  tidak menampilkan versi Nginx dan memuat header keamanan dasar.

3\. Uji Autentikasi \& Keamanan JWT:

&#x20;  Akses tanpa token menghasilkan 401 + header WWW-Authenticate; login salah

&#x20;  menghasilkan 401 dengan pesan seragam; token kedaluwarsa, token yang

&#x20;  diubah payload role-nya tanpa re-sign, atau token alg=none ditolak 401.

4\. Uji Penyimpanan Password Hash:

&#x20;  Pemeriksaan langsung ke tabel users di file SQLite memastikan kolom

&#x20;  password\_hash berisi string hash ($2b$... / $argon2id$...), bukan teks asli.

5\. Uji Pembatasan RBAC \& Urutan Pengecekan:

&#x20;  Token role "user" berhasil melakukan GET (200), namun ditolak 403 Forbidden

&#x20;  saat mencoba POST, PUT, atau DELETE (termasuk ke ID yang tidak ada).

6\. Uji Validasi Input, Status Code, \& SQL Injection:

&#x20;  Payload bukan JSON -> 415; body > 1 MB -> 413; NIM bukan 8-12 digit atau

&#x20;  field ekstra -> 400; NIM duplikat -> 409; ID tidak ditemukan -> 404;

&#x20;  input payload SQLi (' OR 1=1--) pada NIM/ID ditolak 400/404 dan data aman.

7\. Uji Persistensi Bind Mount SQLite:

&#x20;  Data mahasiswa yang ditambahkan admin tetap tersimpan di database setelah

&#x20;  menjalankan "docker compose down" lalu "docker compose up -d".

8\. Uji Rate Limiting \& Anti-Spoofing:

&#x20;  Percobaan login berulang melebihi batas (meski mengirim header palsu

&#x20;  X-Forwarded-For acak) tetap terblokir dengan 429 Too Many Requests.

================================================================================

