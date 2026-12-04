# CIS Benchmark for NGINX v2.1.0 — Compliance Ruleset (`ngxwarden`)

Dokumentasi ini berisi daftar **55 rekomendasi keamanan** dari standar **CIS Benchmark for NGINX v2.1.0** yang diintegrasikan ke dalam modul *Compliance-Based & OS Parameter Inspector* pada *framework* `ngxwarden`.

Berdasarkan penelitian Lekcharuthas dkk. (2025) dan rancangan arsitektur *hybrid* `ngxwarden`, seluruh rekomendasi dibagi ke dalam dua lapisan pemeriksaan:
1. **Config-Scannable (28 Rekomendasi):** Dapat diperiksa melalui analisis statis pada berkas konfigurasi NGINX (`nginx.conf` dan berkas `include`) menggunakan AST `crossplane` (terdiri dari 17 pemeriksaan *Full* dan 11 pemeriksaan *Partial*).
2. **OS-Level / Non-Scannable Config (27 Rekomendasi):** Memerlukan inspeksi pada lingkungan sistem operasi (*host* atau *container*), seperti hak akses berkas/direktori (`chmod`), kepemilikan (`chown`), akun layanan, serta modul/versi biner terpasang.

---

## Ringkasan Cakupan per Kelompok

| Kelompok | Nama Kelompok | Total Item | Config-Scannable | OS-Level / Lingkungan |
| :--- | :--- | :---: | :---: | :---: |
| **1** | Initial Setup | 4 | 0 | 4 |
| **2** | Basic Configuration | 15 | 6 | 9 |
| **3** | Logging | 7 | 4 | 3 |
| **4** | Encryption | 14 | 11 | 3 |
| **5** | Request Filtering and Restrictions | 11 | 7 | 4 |
| **6** | Mandatory Access Control (MAC) *(Bagian CIS v2.1.0)* | 4 | 0 | 4 |
| **Total** | **Seluruh Rekomendasi CIS v2.1.0** | **55** | **28** | **27** |

---

## Daftar Rinci Rekomendasi (Bagian 1 – 5)

### 1. Initial Setup

| CIS ID | Rekomendasi | Tipe CIS | Lapisan Audit `ngxwarden` | Target / Metode Pemeriksaan |
| :--- | :--- | :---: | :---: | :--- |
| **1.1.1** | Ensure NGINX is installed | Automated | `OS-Level` | Verifikasi biner `nginx` terpasang (`which nginx` / `nginx -v`) |
| **1.1.2** | Ensure NGINX is installed from source | Manual | `OS-Level` | Pemeriksaan parameter kompilasi (`nginx -V`) & paket manajer |
| **1.2.1** | Ensure package manager repositories are properly configured | Manual | `OS-Level` | Pemeriksaan konfigurasi repositori OS (`apt` / `yum` / `dnf`) |
| **1.2.2** | Ensure the latest software package is installed | Manual | `OS-Level` | Pemeriksaan versi paket NGINX terhadap pembaruan repositori |

---

### 2. Basic Configuration

#### 2.1 Minimize NGINX Modules
| CIS ID | Rekomendasi | Tipe CIS | Lapisan Audit `ngxwarden` | Target / Metode Pemeriksaan |
| :--- | :--- | :---: | :---: | :--- |
| **2.1.1** | Ensure only required modules are installed | Manual | `OS-Level` | Audit daftar modul kompilasi melalui `nginx -V` |
| **2.1.2** | Ensure HTTP WebDAV module is not installed | Automated | `OS-Level` | Memastikan tidak ada `http_dav_module` pada `nginx -V` |
| **2.1.3** | Ensure modules with gzip functionality are disabled | Automated | `OS-Level` | Memastikan `http_gzip_module` / `http_gzip_static_module` dinonaktifkan |
| **2.1.4** | Ensure the autoindex module is disabled | Automated | `Config (Full)` | AST: Memastikan tidak ada `autoindex on;` pada blok `http`/`server`/`location` |

#### 2.2 Account Security
| CIS ID | Rekomendasi | Tipe CIS | Lapisan Audit `ngxwarden` | Target / Metode Pemeriksaan |
| :--- | :--- | :---: | :---: | :--- |
| **2.2.1** | Ensure that NGINX is run using a non-privileged, dedicated service account | Automated | `Config (Partial) + OS` | AST: Direktif `user` (bukan `root`); OS: verifikasi UID/GID proses *worker* |
| **2.2.2** | Ensure the NGINX service account is locked | Automated | `OS-Level` | Status kata sandi akun layanan (`passwd -S` / `/etc/shadow`) |
| **2.2.3** | Ensure the NGINX service account has an invalid shell | Automated | `OS-Level` | Field *shell* pada `/etc/passwd` (`/sbin/nologin` atau `/bin/false`) |

#### 2.3 Permissions and Ownership
| CIS ID | Rekomendasi | Tipe CIS | Lapisan Audit `ngxwarden` | Target / Metode Pemeriksaan |
| :--- | :--- | :---: | :---: | :--- |
| **2.3.1** | Ensure NGINX directories and files are owned by root | Automated | `OS-Level` | `os.stat()`: Kepemilikan `uid=0, gid=0` (`root:root`) pada direktori NGINX |
| **2.3.2** | Ensure access to NGINX directories and files is restricted | Automated | `OS-Level` | `os.stat()`: Izin direktori `<= 755` dan berkas konfigurasi `<= 644` |
| **2.3.3** | Ensure the NGINX process ID (PID) file is secured | Automated | `OS-Level` | `os.stat()`: Kepemilikan `root:root` & izin `<= 644` pada berkas `nginx.pid` |
| **2.3.4** | Ensure the core dump directory is secured | Manual | `OS-Level` | Direktif `working_directory` & izin/kepemilikan direktori *core dump* |

#### 2.4 Network Configuration
| CIS ID | Rekomendasi | Tipe CIS | Lapisan Audit `ngxwarden` | Target / Metode Pemeriksaan |
| :--- | :--- | :---: | :---: | :--- |
| **2.4.1** | Ensure NGINX only listens for network connections on authorized ports | Manual | `OS-Level` | Direktif `listen` & verifikasi *socket* aktif (`ss -tulpn`) |
| **2.4.2** | Ensure requests for unknown host names are rejected | Automated | `OS-Level / Config` | Blok `server` dengan `default_server` yang mengembalikan status penolakan (`444`/`403`) |
| **2.4.3** | Ensure `keepalive_timeout` is 10 seconds or less, but not 0 | Automated | `Config (Full)` | AST: `keepalive_timeout` bernilai `1`–`10` detik |
| **2.4.4** | Ensure `send_timeout` is set to 10 seconds or less, but not 0 | Automated | `Config (Full)` | AST: `send_timeout` bernilai `1`–`10` detik |

#### 2.5 Information Disclosure
| CIS ID | Rekomendasi | Tipe CIS | Lapisan Audit `ngxwarden` | Target / Metode Pemeriksaan |
| :--- | :--- | :---: | :---: | :--- |
| **2.5.1** | Ensure `server_tokens` directive is set to `off` | Automated | `Config / OS` | AST: Direktif `server_tokens off;` pada konteks `http`/`server` |
| **2.5.2** | Ensure default error and `index.html` pages do not reference NGINX | Automated | `OS-Level` | Pemindaian teks pada berkas HTML bawaan di direktori web/error |
| **2.5.3** | Ensure hidden file serving is disabled | Manual | `Config (Full)` | AST: Blok `location ~ /\.` dengan direktif `deny all; return 404;` |
| **2.5.4** | Ensure the NGINX reverse proxy does not enable information disclosure | Automated | `Config (Full)` | AST: Direktif `proxy_hide_header` untuk `X-Powered-By` dan `Server` |

---

### 3. Logging

| CIS ID | Rekomendasi | Tipe CIS | Lapisan Audit `ngxwarden` | Target / Metode Pemeriksaan |
| :--- | :--- | :---: | :---: | :--- |
| **3.1** | Ensure detailed logging is enabled | Manual | `OS-Level / Config` | Definisi `log_format` terperinci pada konteks `http` |
| **3.2** | Ensure access logging is enabled | Manual | `OS-Level / Config` | Direktif `access_log` aktif (tidak disetel `off`) |
| **3.3** | Ensure error logging is enabled and set to the `info` logging level | Automated | `Config (Full)` | AST: Direktif `error_log <path> info;` |
| **3.4** | Ensure log files are rotated | Automated | `OS-Level` | Pemeriksaan konfigurasi rotasi log (`/etc/logrotate.d/nginx`) |
| **3.5** | Ensure error logs are sent to a remote syslog server | Manual | `Config (Partial)` | AST: Direktif `error_log syslog:server=...` |
| **3.6** | Ensure access logs are sent to a remote syslog server | Manual | `Config (Partial)` | AST: Direktif `access_log syslog:server=...` |
| **3.7** | Ensure proxies pass source IP information | Manual | `Config (Full)` | AST: `proxy_set_header X-Real-IP` dan `X-Forwarded-For` |

---

### 4. Encryption (TLS / SSL Configuration)

| CIS ID | Rekomendasi | Tipe CIS | Lapisan Audit `ngxwarden` | Target / Metode Pemeriksaan |
| :--- | :--- | :---: | :---: | :--- |
| **4.1.1** | Ensure HTTP is redirected to HTTPS | Manual | `Config (Full)` | AST: Blok `server` port `80` dengan `return 301 https://$host$request_uri;` |
| **4.1.2** | Ensure a trusted certificate and trust chain is installed | Manual | `Config (Partial)` | AST: Keberadaan `ssl_certificate` & `ssl_certificate_key` yang valid |
| **4.1.3** | Ensure private key permissions are restricted | Automated | `OS-Level` | `os.stat()`: Izin berkas `ssl_certificate_key` bernilai `400` atau `600` (`root`) |
| **4.1.4** | Ensure only modern TLS protocols are used | Automated | `Config (Full)` | AST: `ssl_protocols TLSv1.2 TLSv1.3;` (tanpa SSLv3, TLSv1, TLSv1.1) |
| **4.1.5** | Disable weak ciphers | Manual | `OS-Level / Config` | AST: `ssl_ciphers` tidak menggunakan algoritma lemah (NULL, RC4, MD5, DES, 3DES) |
| **4.1.6** | Ensure custom Diffie-Hellman parameters are used | Automated | `Config (Full)` | AST: Direktif `ssl_dhparam` mengarah ke berkas DH parameter (>= 2048-bit) |
| **4.1.7** | Ensure Online Certificate Status Protocol (OCSP) stapling is enabled | Automated | `Config (Full)` | AST: `ssl_stapling on;` dan `ssl_stapling_verify on;` |
| **4.1.8** | Ensure HTTP Strict Transport Security (HSTS) is enabled | Automated | `Config (Full)` | AST: `add_header Strict-Transport-Security` dengan `max-age` memadai |
| **4.1.9** | Ensure upstream server traffic is authenticated with a client certificate | Automated | `Config (Full)` | AST: `proxy_ssl_certificate` dan `proxy_ssl_certificate_key` |
| **4.1.10** | Ensure the upstream traffic server certificate is trusted | Manual | `Config (Partial)` | AST: `proxy_ssl_trusted_certificate` dan `proxy_ssl_verify on;` |
| **4.1.11** | Ensure your domain is preloaded | Manual | `OS-Level / External` | Parameter `preload` pada *header* HSTS & status pendaftaran HSTS Preload |
| **4.1.12** | Ensure session resumption is disabled to enable perfect forward security | Automated | `Config (Full)` | AST: `ssl_session_tickets off;` |
| **4.1.13** | Ensure HTTP/2.0 is used | Automated | `Config (Full)` | AST: Parameter `http2` pada direktif `listen` TLS atau `http2 on;` |
| **4.1.14** | Ensure only Perfect Forward Secrecy Ciphers are Leveraged | Manual | `Config (Full)` | AST: `ssl_ciphers` memprioritaskan `ECDHE` / `DHE` dan `ssl_prefer_server_ciphers on;` |

---

### 5. Request Filtering and Restrictions

#### 5.1 Access Control
| CIS ID | Rekomendasi | Tipe CIS | Lapisan Audit `ngxwarden` | Target / Metode Pemeriksaan |
| :--- | :--- | :---: | :---: | :--- |
| **5.1.1** | Ensure `allow` and `deny` filters limit access to specific IP addresses | Manual | `Config (Partial)` | AST: Penggunaan direktif `allow` dan `deny` pada endpoint terbatas |
| **5.1.2** | Ensure only approved HTTP methods are allowed | Manual | `OS-Level / Config` | AST: Penggunaan `limit_except` atau pembatasan `$request_method` |

#### 5.2 Request Limits
| CIS ID | Rekomendasi | Tipe CIS | Lapisan Audit `ngxwarden` | Target / Metode Pemeriksaan |
| :--- | :--- | :---: | :---: | :--- |
| **5.2.1** | Ensure timeout values for reading the client header and body are set correctly | Automated | `OS-Level / Config` | AST: `client_body_timeout` dan `client_header_timeout` (misal `<= 10s`) |
| **5.2.2** | Ensure the maximum request body size is set correctly | Automated | `OS-Level / Config` | AST: `client_max_body_size` didefinisikan sesuai batas aman (misal `100K`–`10M`) |
| **5.2.3** | Ensure the maximum buffer size for URIs is defined | Automated | `OS-Level / Config` | AST: `large_client_header_buffers` didefinisikan secara eksplisit |
| **5.2.4** | Ensure the number of connections per IP address is limited | Manual | `Config (Partial)` | AST: Definisi `limit_conn_zone` dan penerapan `limit_conn` |
| **5.2.5** | Ensure rate limits by IP address are set | Manual | `Config (Partial)` | AST: Definisi `limit_req_zone` dan penerapan `limit_req` |

#### 5.3 Browser Security
| CIS ID | Rekomendasi | Tipe CIS | Lapisan Audit `ngxwarden` | Target / Metode Pemeriksaan |
| :--- | :--- | :---: | :---: | :--- |
| **5.3.1** | Ensure `X-Frame-Options` header is configured and enabled | Automated | `Config (Partial)` | AST: `add_header X-Frame-Options "SAMEORIGIN" always;` (atau `"DENY"`) |
| **5.3.2** | Ensure `X-Content-Type-Options` header is configured and enabled | Automated | `Config (Full)` | AST: `add_header X-Content-Type-Options "nosniff" always;` |
| **5.3.3** | Ensure that Content Security Policy (CSP) is enabled and configured properly | Manual | `Config (Partial)` | AST: `add_header Content-Security-Policy` didefinisikan secara ketat |
| **5.3.4** | Ensure the Referrer Policy is enabled and configured properly | Manual | `Config (Partial)` | AST: `add_header Referrer-Policy` didefinisikan (misal `no-referrer` / `strict-origin`) |

---

## Format Keluaran Temuan (`ngxwarden` Compliance Schema)

Setiap hasil pemeriksaan rekomendasi CIS Benchmark dikembalikan dalam struktur data seragam agar mudah digabungkan dengan temuan modul *Rule-Based*:

```json
{
  "source": "CIS-BENCHMARK-v2.1.0",
  "cis_id": "2.1.4",
  "title": "Ensure the autoindex module is disabled",
  "layer": "CONFIG",
  "status": "FAIL",
  "severity": "MEDIUM",
  "file": "/etc/nginx/nginx.conf",
  "line": 42,
  "remediation": "Ubah direktif 'autoindex on;' menjadi 'autoindex off;' atau hapus direktif tersebut."
}
```