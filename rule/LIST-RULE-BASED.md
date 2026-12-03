# Daftar 10 Aturan Rule-Based NGINX (`ngxwarden`)

Dokumen ini merangkum 10 aturan deteksi miskonfigurasi berbasis analisis statis *Abstract Syntax Tree* (AST) menggunakan pustaka `crossplane` untuk modul *rule-based* pada prototipe pemindai keamanan NGINX (`ngxwarden`).

---

## Ringkasan Daftar Aturan

| No. | ID Aturan | Nama Aturan | Tingkat Risiko | Direktif / Konteks Target |
| :--- | :--- | :--- | :--- | :--- |
| 1 | `RULE-01` | Alias Path Traversal | High | `location`, `alias` |
| 2 | `RULE-02` | CRLF Injection | High | `return`, `add_header` |
| 3 | `RULE-03` | `proxy_pass` SSRF | High | `proxy_pass` |
| 4 | `RULE-04` | `add_header` Redefinition | Medium | `add_header` (pewarisan blok) |
| 5 | `RULE-05` | `merge_slashes` Set To Off | Medium | `merge_slashes` |
| 6 | `RULE-06` | Missing `root` Location | Medium | `http`, `server`, `location` |
| 7 | `RULE-07` | Dangerous `root` Locations | High | `root` |
| 8 | `RULE-08` | Missing `map` Default Value | Low | `map` |
| 9 | `RULE-09` | `none` in `valid_referers` | Medium | `valid_referers` |
| 10 | `RULE-10` | Exposed Sensitive Paths | High | `location`, `deny`, `allow` |

---

## Rincian Setiap Aturan

### 1. Alias Path Traversal (`RULE-01`)
* **Deskripsi:** Mendeteksi ketidakkonsistenan tanda garis miring (`/`) di akhir argumen direktif `location` dan `alias`. Jika `location` berakhiran `/` sementara `alias` tidak, penyerang dapat mengakses berkas di luar direktori tujuan.
* **Contoh Rentan:**
  ```nginx
  location /static/ {
      alias /var/www/app/public;
  }
  ```
* **Rekomendasi Perbaikan:** Pastikan keduanya konsisten diakhiri dengan tanda `/` (misalnya `alias /var/www/app/public/;`).

---

### 2. CRLF Injection (`RULE-02`)
* **Deskripsi:** Mendeteksi penggunaan variabel URI ternormalisasi (`$uri`, `$document_uri`) atau input permintaan yang tidak tersanitasi pada direktif `return` maupun `add_header`, yang dapat dimanipulasi untuk menyisipkan karakter *Carriage Return* dan *Line Feed* (`\r\n`).
* **Contoh Rentan:**
  ```nginx
  location /redirect {
      return 302 https://example.com$uri;
  }
  ```
* **Rekomendasi Perbaikan:** Gunakan `$request_uri` alih-alih `$uri` atau `$document_uri`, serta hindari memasukkan input header/parameter mentah langsung ke header respons.

---

### 3. `proxy_pass` SSRF (`RULE-03`)
* **Deskripsi:** Mendeteksi penggunaan variabel dinamis yang berasal dari permintaan klien (seperti `$arg_host` atau `$http_host`) pada direktif `proxy_pass` tanpa validasi ketat, sehingga berpotensi memicu *Server-Side Request Forgery* (SSRF).
* **Contoh Rentan:**
  ```nginx
  location /proxy/ {
      proxy_pass http://$arg_host;
  }
  ```
* **Rekomendasi Perbaikan:** Gunakan daftar *upstream* statis atau validasi variabel tujuan menggunakan blok `map` dengan daftar *whitelist* yang ketat.

---

### 4. `add_header` Redefinition (`RULE-04`)
* **Deskripsi:** Pada NGINX, mendefinisikan direktif `add_header` di dalam blok tingkat lebih dalam (`server` atau `location`) akan menimpa seluruh direktif `add_header` yang didefinisikan pada blok induknya, sehingga header keamanan (seperti `X-Frame-Options` atau `Content-Security-Policy`) hilang.
* **Contoh Rentan:**
  ```nginx
  server {
      add_header X-Frame-Options "DENY";

      location /api/ {
          add_header X-API-Version "1.0";
      }
  }
  ```
* **Rekomendasi Perbaikan:** Definisikan ulang header keamanan wajib pada sub-blok yang memiliki direktif `add_header` tersendiri.

---

### 5. `merge_slashes` Set To Off (`RULE-05`)
* **Deskripsi:** Mendeteksi direktif `merge_slashes off;` yang menonaktifkan penggabungan tanda garis miring ganda (`//`) pada URI, sehingga berisiko memengaruhi pencocokan rute atau melewati pembatasan akses berbasis path.
* **Contoh Rentan:**
  ```nginx
  http {
      merge_slashes off;
  }
  ```
* **Rekomendasi Perbaikan:** Biarkan `merge_slashes` pada nilai bawaannya (`on`) kecuali ada kebutuhan khusus yang sudah divalidasi keamanannya.

---

### 6. Missing `root` Location (`RULE-06`)
* **Deskripsi:** Mendeteksi blok `server` yang tidak mendefinisikan direktif `root` secara eksplisit pada konteks `server` maupun `location /`, sehingga NGINX memakai direktori bawaan instalasi yang dapat membocorkan struktur berkas server.
* **Contoh Rentan:**
  ```nginx
  server {
      listen 80;
      server_name example.local;

      location /images/ {
          root /var/www/assets;
      }
  }
  ```
* **Rekomendasi Perbaikan:** Tetapkan direktif `root` secara eksplisit pada level `server` atau blok `location /`.

---

### 7. Dangerous `root` Locations (`RULE-07`)
* **Deskripsi:** Mendeteksi direktif `root` yang mengarah ke direktori sistem sensitif atau direktori root sistem operasi (seperti `/` atau `/etc`), yang berisiko mengekspos berkas sistem penting.
* **Contoh Rentan:**
  ```nginx
  server {
      root /;
  }
  ```
* **Rekomendasi Perbaikan:** Arahkan direktif `root` khusus ke direktori publik aplikasi (misalnya `/var/www/html/public`).

---

### 8. Missing `map` Default Value (`RULE-08`)
* **Deskripsi:** Mendeteksi blok `map` yang tidak memiliki parameter `default`, sehingga variabel hasil pemetaan bernilai string kosong (`""`) ketika tidak ada pola yang cocok dan dapat menyebabkan perilaku tak terduga pada aturan lanjutan.
* **Contoh Rentan:**
  ```nginx
  map $http_origin $cors_origin {
      "https://app.example.com" $http_origin;
  }
  ```
* **Rekomendasi Perbaikan:** Tambahkan entri `default "";` (atau nilai fallback aman yang eksplisit) di dalam blok `map`.

---

### 9. `none` in `valid_referers` (`RULE-09`)
* **Deskripsi:** Mendeteksi penyertaan kata kunci `none` pada direktif `valid_referers`, yang mengizinkan permintaan tanpa header `Referer` untuk melewati validasi perlindungan *hotlinking* atau CSRF ringan.
* **Contoh Rentan:**
  ```nginx
  location /media/ {
      valid_referers none blocked example.com;
      if ($invalid_referer) {
          return 403;
      }
  }
  ```
* **Rekomendasi Perbaikan:** Hapus kata kunci `none` jika akses langsung tanpa header `Referer` tidak diizinkan.

---

### 10. Exposed Sensitive Paths (`RULE-10`)
* **Deskripsi:** Mendeteksi blok `location` yang mencocokkan path atau berkas sensitif (seperti `/.git`, `/.env`, `/backup`, atau `/admin`) namun tidak dilengkapi pembatasan akses (`deny all;` atau pembatasan IP melalui `allow`/`deny`).
* **Contoh Rentan:**
  ```nginx
  location ~ /\.git {
      autoindex off;
  }
  ```
* **Rekomendasi Perbaikan:** Tambahkan `deny all;` (serta `return 404;` jika diperlukan) pada blok `location` untuk berkas atau direktori sensitif.