# Panduan Uji Coba Lab & Mitigasi: Information Disclosure (`autoindex`) pada NGINX

Dokumen ini berisi panduan praktikum dan referensi dokumentasi riset terkait kerentanan **Information Disclosure** pada web server **NGINX**, khususnya akibat aktivasi direktif `autoindex on` (*Directory Listing*) serta tidak adanya pembatasan akses terhadap berkas tersembunyi (`.env`, `.git`) maupun berkas cadangan (*backup*).

> **Peringatan Etika & Keamanan:** Seluruh konfigurasi rentan dalam panduan ini ditujukan **khusus untuk lingkungan lab terisolasi / lokal** guna kepentingan pembelajaran, audit keamanan, dan penulisan jurnal ilmiah. Jangan terapkan konfigurasi rentan pada server produksi atau jaringan publik.

---

## 1. Deskripsi Kerentanan

Ketika direktif `autoindex on;` diaktifkan pada blok `http`, `server`, atau `location` di NGINX dan direktori yang diminta tidak memiliki berkas indeks bawaan (seperti `index.html` atau `index.php`), NGINX akan menghasilkan halaman HTML yang menampilkan seluruh daftar berkas dan subdirektori di dalamnya.

### Risiko Utama
1. **Directory Listing (`autoindex on`):** Memudahkan pihak luar memetakan struktur direktori, menemukan skrip yang tidak ditautkan secara publik, serta melihat berkas sensitif yang tertinggal di *document root*.
2. **Akses Langsung ke Berkas Sensitif:** Bahkan setelah `autoindex off;` diterapkan, berkas tersembunyi seperti `.env`, direktori repositori `.git/`, atau arsip cadangan (`*.sql`, `*.bak`, `*.zip`) tetap dapat diunduh secara langsung apabila URL-nya diketahui atau ditebak dan tidak diblokir secara eksplisit oleh aturan `location`.

---

## 2. Persiapan Lingkungan Uji Coba (Lab Lokal)

### A. Membuat Struktur Direktori & Berkas Dummy
Buat direktori terpisah di `/var/www/html/lab_exposure` beserta berkas uji coba (termasuk simulasi berkas tersembunyi dan arsip cadangan):

```bash
sudo mkdir -p /var/www/html/lab_exposure/.git
echo "DB_HOST=127.0.0.1" | sudo tee /var/www/html/lab_exposure/.env > /dev/null
echo "DB_PASSWORD=dummy_lab_secret" | sudo tee -a /var/www/html/lab_exposure/.env > /dev/null
echo "ref: refs/heads/main" | sudo tee /var/www/html/lab_exposure/.git/HEAD > /dev/null
echo "SELECT * FROM users;" | sudo tee /var/www/html/lab_exposure/backup.sql > /dev/null
echo "Berkas catatan publik" | sudo tee /var/www/html/lab_exposure/catatan.txt > /dev/null

# Pastikan user worker NGINX memiliki izin baca
sudo chmod -R o+rX /var/www/html/lab_exposure
```

---

## 3. Skenario 1: Konfigurasi Rentan (`autoindex on`)

### A. Konfigurasi NGINX (`/etc/nginx/conf.d/lab-exposure.conf`)
Konfigurasi berikut sengaja mengaktifkan `autoindex on;` pada port `8081` tanpa pembatasan akses berkas sensitif:

```nginx
server {
    listen 8081;
    server_name localhost;
    root /var/www/html/lab_exposure;

    location / {
        autoindex on;
        autoindex_exact_size off;
        autoindex_localtime on;
    }
}
```

### B. Menerapkan Konfigurasi
```bash
sudo nginx -t && sudo systemctl reload nginx
```

### C. Pengujian & Bukti Eksploitasi Lab
Jalankan perintah `curl` berikut untuk mengamati kebocoran informasi:

```bash
# 1. Mengambil daftar isi direktori (Directory Listing)
curl -i "http://127.0.0.1:8081/"

# 2. Mengunduh berkas konfigurasi lingkungan (.env)
curl -i "http://127.0.0.1:8081/.env"

# 3. Mengakses metadata repositori Git (.git/HEAD)
curl -i "http://127.0.0.1:8081/.git/HEAD"

# 4. Mengunduh berkas dump database
curl -i "http://127.0.0.1:8081/backup.sql"
```

**Hasil yang Diamati (Kondisi Rentan):**
- Permintaan ke `/` mengembalikan status `200 OK` beserta halaman HTML `Index of /` yang memaparkan seluruh daftar berkas (`catatan.txt`, `backup.sql`, `.git/`, dan `.env`).
- Permintaan ke `/.env`, `/.git/HEAD`, dan `/backup.sql` mengembalikan status `200 OK` dengan isi berkas yang terbaca penuh.

---

## 4. Skenario 2: Mitigasi Berlapis (`autoindex off` + Blokir Berkas Sensitif)

Mitigasi yang efektif tidak cukup hanya mematikan `autoindex`, melainkan harus dikombinasikan dengan penolakan akses terhadap berkas tersembunyi dan berkas cadangan.

### A. Konfigurasi NGINX Aman (`/etc/nginx/conf.d/lab-exposure.conf`)

```nginx
server {
    listen 8081;
    server_name localhost;
    root /var/www/html/lab_exposure;
    index index.html index.htm;

    location / {
        # 1. Matikan directory listing secara eksplisit
        autoindex off;
        try_files $uri $uri/ =404;
    }

    # 2. Blokir seluruh berkas/direktori tersembunyi (diawali titik), kecuali .well-known
    location ~ /\.(?!well-known) {
        deny all;
        return 404;
    }

    # 3. Blokir ekstensi berkas cadangan, log, atau dump database
    location ~* \.(bak|backup|old|orig|save|swp|sql|tar|gz|zip|env|log)$ {
        deny all;
        return 404;
    }
}
```

### B. Menerapkan Konfigurasi Mitigasi
```bash
sudo nginx -t && sudo systemctl reload nginx
```

### C. Verifikasi Pasca-Mitigasi
Ulangi pengujian dengan `curl` untuk memastikan celah telah tertutup:

```bash
# 1. Akses ke root direktori tanpa index harus ditolak (403/404)
curl -i "http://127.0.0.1:8081/"

# 2. Akses ke berkas tersembunyi dan cadangan harus mengembalikan 404 Not Found
curl -i "http://127.0.0.1:8081/.env"
curl -i "http://127.0.0.1:8081/.git/HEAD"
curl -i "http://127.0.0.1:8081/backup.sql"

# 3. Akses ke berkas publik yang sah tetap berjalan normal (200 OK)
curl -i "http://127.0.0.1:8081/catatan.txt"
```

---

## 5. Matriks Perbandingan untuk Dokumentasi Jurnal

| Aspek Pengujian | Sebelum Mitigasi (`autoindex on`) | Sesudah Mitigasi (`autoindex off` + `deny`) | Keterangan Teknis |
| :--- | :--- | :--- | :--- |
| **`GET /`** | `200 OK` (Menampilkan daftar berkas) | `404 Not Found` | `try_files` tidak menemukan `index.html` dan `autoindex off` mencegah pembuatan daftar direktori. |
| **`GET /.env`** | `200 OK` (Isi kredensial bocor) | `404 Not Found` | Diblokir oleh pola regex `location ~ /\.(?!well-known)`. |
| **`GET /.git/HEAD`** | `200 OK` (Struktur repo bocor) | `404 Not Found` | Diblokir oleh aturan *dotfile* sehingga mencegah ekstraksi repositori Git. |
| **`GET /backup.sql`** | `200 OK` (Isi SQL terunduh) | `404 Not Found` | Diblokir oleh filter ekstensi berkas cadangan/sensitif. |
| **`GET /catatan.txt`** | `200 OK` | `200 OK` | Berkas publik yang sah tetap dapat diakses tanpa gangguan. |

> **Catatan Best Practice:** Mengembalikan kode status `404 Not Found` (alih-alih `403 Forbidden`) pada aturan pemblokiran berkas sensitif membantu menyamarkan keberadaan berkas tersebut dari proses enumerasi otomatis (*directory brute-forcing*).

---

## 6. Pembersihan Lingkungan Lab

Setelah pengujian dan pengambilan bukti selesai dilakukan, hapus berkas uji coba dan konfigurasi sementara agar lingkungan NGINX kembali bersih:

```bash
sudo rm -rf /var/www/html/lab_exposure
sudo rm -f /etc/nginx/conf.d/lab-exposure.conf
sudo nginx -t && sudo systemctl reload nginx
```
