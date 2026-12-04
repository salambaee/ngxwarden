"""Entry point utama `ngxwarden`.

Jalankan ``python main.py <nginx.conf>`` atau ``python -m ngxwarden``.
Logika pemindaian berada di paket ``ngxwarden``; berkas ini hanya menjaga
kompatibilitas perintah lama.
"""

from ngxwarden.cli import main

__all__ = ["main"]

if __name__ == "__main__":
    raise SystemExit(main())
