import hashlib
import json
import os
from datetime import datetime

# ============================================================
#   SISTEM LOGIN DENGAN HASHING PASSWORD (MD5 & SHA-256)
#   Mata Kuliah : Kriptografi
#   Materi      : MD5 dan SHA-256, Dasar Keamanan Data
# ============================================================

USERS_FILE = os.path.join(os.path.dirname(__file__), "users.json")

# ─────────────────────────────────────────
#  FUNGSI HASHING
# ─────────────────────────────────────────

def hash_md5(password: str) -> str:
    return hashlib.md5(password.encode('utf-8')).hexdigest()

def hash_sha256(password: str) -> str:
    return hashlib.sha256(password.encode('utf-8')).hexdigest()

# ─────────────────────────────────────────
#  MANAJEMEN DATA (JSON)
# ─────────────────────────────────────────

def load_users() -> dict:
    if os.path.exists(USERS_FILE):
        with open(USERS_FILE, 'r', encoding='utf-8') as f:
            return json.load(f)
    return {}

def save_users(users: dict) -> None:
    with open(USERS_FILE, 'w', encoding='utf-8') as f:
        json.dump(users, f, indent=4, ensure_ascii=False)

# ─────────────────────────────────────────
#  HELPER UI
# ─────────────────────────────────────────

def line(char="=", width=62):
    print(char * width)

def header(title: str):
    line()
    print(f"  {title}")
    line()

# ─────────────────────────────────────────
#  FITUR 1 – REGISTRASI
# ─────────────────────────────────────────

def registrasi():
    print()
    header("REGISTRASI AKUN BARU")
    users = load_users()

    username = input("  Masukkan username : ").strip()
    if not username:
        print("\n  [ERROR] Username tidak boleh kosong!")
        return

    if username in users:
        print(f"\n  [ERROR] Username '{username}' sudah terdaftar!")
        return

    password = input("  Masukkan password : ").strip()
    if not password:
        print("\n  [ERROR] Password tidak boleh kosong!")
        return

    md5_hash    = hash_md5(password)
    sha256_hash = hash_sha256(password)

    print()
    line("-")
    print("  PROSES HASHING PASSWORD")
    line("-")
    print(f"  Password Asli     : {password}")
    print(f"  Hash MD5          : {md5_hash}")
    print(f"  Hash SHA-256      : {sha256_hash}")
    line("-")
    print("  >> Password TIDAK disimpan dalam bentuk plaintext.")
    print("  >> Hanya nilai hash yang disimpan ke file JSON.")
    line("-")

    users[username] = {
        "username"       : username,
        "password_md5"   : md5_hash,
        "password_sha256": sha256_hash,
        "registered_at"  : datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }
    save_users(users)

    print(f"\n  [SUKSES] Akun '{username}' berhasil didaftarkan!\n")

# ─────────────────────────────────────────
#  FITUR 2 – LOGIN
# ─────────────────────────────────────────

def login():
    print()
    header("LOGIN PENGGUNA")
    users = load_users()

    username = input("  Username : ").strip()
    password = input("  Password : ").strip()

    print()
    line("-")
    print("  PROSES VERIFIKASI LOGIN")
    line("-")

    if username not in users:
        print(f"  [GAGAL] Username '{username}' tidak ditemukan!\n")
        return

    input_md5    = hash_md5(password)
    input_sha256 = hash_sha256(password)

    stored_md5    = users[username]["password_md5"]
    stored_sha256 = users[username]["password_sha256"]

    print(f"  Password Input         : {password}")
    print()
    print(f"  Hash MD5  (input)      : {input_md5}")
    print(f"  Hash MD5  (tersimpan)  : {stored_md5}")
    match_md5 = "(COCOK ✓)" if input_md5 == stored_md5 else "(TIDAK COCOK ✗)"
    print(f"  Hasil Verifikasi MD5   : {match_md5}")
    print()
    print(f"  Hash SHA-256 (input)      : {input_sha256}")
    print(f"  Hash SHA-256 (tersimpan)  : {stored_sha256}")
    match_sha = "(COCOK ✓)" if input_sha256 == stored_sha256 else "(TIDAK COCOK ✗)"
    print(f"  Hasil Verifikasi SHA-256  : {match_sha}")
    line("-")

    # Otentikasi menggunakan SHA-256 sebagai algoritma utama
    if input_sha256 == stored_sha256:
        print(f"\n  [SUKSES] Login berhasil! Selamat datang, {username}!\n")
    else:
        print("\n  [GAGAL] Password salah! Akses ditolak.\n")

# ─────────────────────────────────────────
#  FITUR 3 – TAMPILKAN DATA USER
# ─────────────────────────────────────────

def lihat_data_user():
    print()
    header("DATA PENGGUNA TERDAFTAR (dari users.json)")
    users = load_users()

    if not users:
        print("  Belum ada pengguna yang terdaftar.\n")
        return

    for i, (uname, data) in enumerate(users.items(), start=1):
        print(f"\n  ── User {i} ──────────────────────────────────────────")
        print(f"  Username         : {data['username']}")
        print(f"  Password MD5     : {data['password_md5']}")
        print(f"  Password SHA-256 : {data['password_sha256']}")
        print(f"  Terdaftar Pada   : {data['registered_at']}")
    print()

# ─────────────────────────────────────────
#  FITUR 4 – ANALISIS KEAMANAN
# ─────────────────────────────────────────

def analisis_keamanan():
    print()
    header("ANALISIS KEAMANAN – MD5 vs SHA-256")

    print("""
  ┌───────────────────────┬──────────────────┬─────────────────────┐
  │ Aspek                 │      MD5         │      SHA-256        │
  ├───────────────────────┼──────────────────┼─────────────────────┤
  │ Panjang Output        │  128 bit (32 hex)│  256 bit (64 hex)   │
  │ Kecepatan             │  Sangat cepat    │  Lebih lambat       │
  │ Tingkat Keamanan      │  RENDAH / Usang  │  TINGGI             │
  │ Collision Resistance  │  Rentan (terbukti│  Sangat kuat        │
  │ Pre-image Resistance  │  Lemah           │  Kuat               │
  │ Rekomendasi Auth      │  TIDAK           │  YA                 │
  │ Standar (NIST)        │  Ditinggalkan    │  Direkomendasikan   │
  └───────────────────────┴──────────────────┴─────────────────────┘

  ─────────────────────────────────────────────────────────────
  RISIKO MENYIMPAN PASSWORD TANPA HASHING (PLAINTEXT)
  ─────────────────────────────────────────────────────────────
  1. Jika database bocor, semua password langsung terbaca.
  2. Admin/pengelola sistem dapat melihat password pengguna.
  3. Melanggar standar privasi (GDPR, PCI-DSS, ISO 27001).
  4. Serangan SQL Injection langsung mengekspos seluruh password.
  5. Pengguna yang menggunakan password yang sama di situs lain
     ikut terekspos (credential stuffing).

  ─────────────────────────────────────────────────────────────
  FUNGSI HASHING DALAM SISTEM AUTENTIKASI
  ─────────────────────────────────────────────────────────────
  1. One-way function  : hash tidak bisa dikembalikan ke plaintext.
  2. Deterministic     : input sama selalu menghasilkan hash sama.
  3. Avalanche effect  : perubahan 1 karakter → hash sangat berbeda.
  4. Saat login        : hash password input dibandingkan dengan
                         hash yang tersimpan. Password asli tidak
                         pernah dibandingkan secara langsung.
  5. Kerahasiaan terjaga bahkan jika file database dapat diakses.

  ─────────────────────────────────────────────────────────────
  REKOMENDASI KEAMANAN LANJUTAN
  ─────────────────────────────────────────────────────────────
  • Tambahkan "salt" unik per-user untuk melawan rainbow table.
  • Gunakan bcrypt / Argon2 untuk sistem produksi nyata.
  • MD5 hanya cocok untuk checksum file, BUKAN otentikasi.
  • SHA-256 lebih aman namun tetap perlu salt untuk password.
""")

# ─────────────────────────────────────────
#  MENU UTAMA
# ─────────────────────────────────────────

def main():
    while True:
        print()
        line()
        print("      SISTEM LOGIN – HASHING PASSWORD (MD5 & SHA-256)")
        print("                    Tugas UTS Kriptografi")
        line()
        print("  1. Registrasi Akun")
        print("  2. Login")
        print("  3. Lihat Data Pengguna (Hashed)")
        print("  4. Analisis Keamanan")
        print("  5. Keluar")
        line()

        pilihan = input("  Pilih menu (1-5): ").strip()

        if pilihan == "1":
            registrasi()
        elif pilihan == "2":
            login()
        elif pilihan == "3":
            lihat_data_user()
        elif pilihan == "4":
            analisis_keamanan()
        elif pilihan == "5":
            print("\n  Terima kasih! Program selesai.\n")
            break
        else:
            print("\n  [ERROR] Pilihan tidak valid. Masukkan angka 1-5.\n")

        input("  Tekan Enter untuk kembali ke menu...")

if __name__ == "__main__":
    main()
