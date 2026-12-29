# TaskFlow — Kelompok Uchimayo (IF-12-05)

Aplikasi web manajemen proyek & tugas berbasis tim untuk memenuhi **Tugas 9, 10, 11, dan 12** mata kuliah **CAK3EAB3 Komputasi Awan dan Terdistribusi** (Telkom University Purwokerto).

## Fitur Utama
- **Tanpa Database:** Data disimpan hardcoded menggunakan **Python `dict` + JSON (`backend/data.json`)**.
- **3 Entitas:** `User`, `Project`, `Task` dengan operasi **CRUD lengkap**.
- **Fitur Multi-Entitas:** Endpoint `GET /api/dashboard` menggabungkan `User`, `Project`, dan `Task`.
- **Komunikasi HTTP:** Frontend berkomunikasi ke Backend via HTTP REST API (`fetch`).
- **Auto Fallback untuk Vercel:** Jika frontend di-deploy standalone di Vercel (tanpa backend lokal berjalan), aplikasi otomatis beralih ke mode JSON lokal (`localStorage`) agar semua fitur CRUD tetap bisa didemokan.
- **Halaman Profil Anggota Kelompok:** `frontend/team.html` *(syarat wajib Tugas 12 No. 2)*.

## Struktur Folder
```text
taskflow-uchimayo/
├── backend/
│   ├── app.py              # Flask REST API (HTTP + JSON/DICT)
│   ├── data.json           # Seed data JSON (tanpa database)
│   └── requirements.txt
└── frontend/
    ├── index.html          # Login & Register
    ├── dashboard.html      # Dashboard, Projects CRUD, Tasks CRUD, User Profile CRUD
    ├── team.html           # Profil Anggota Kelompok Uchimayo (Tugas 12)
    ├── style.css           # Design system (Tugas 11 No. 1)
    ├── app.js              # API Client + JSON fallback
    └── vercel.json         # Konfigurasi deploy Vercel
```

## Cara Menjalankan Lokal
### 1. Jalankan Backend (Python Flask)
```bash
cd backend
pip install -r requirements.txt
python app.py
```
Backend berjalan di `http://localhost:5000`.

### 2. Jalankan Frontend
Buka `frontend/index.html` di browser, atau jalankan server statis:
```bash
cd frontend
python3 -m http.server 3000
```
Lalu buka `http://localhost:3000`.

**Akun demo:** `anggota1@uchimayo.id` / `password123`

## Cara Deploy ke Vercel (Tugas 12)
1. Push folder `taskflow-uchimayo` ke **GitHub** (sekalian memenuhi Tugas 11 No. 2).
2. Buka **vercel.com** → **Add New Project** → import repo GitHub tersebut.
3. Pada **Root Directory**, pilih **`frontend`**.
4. Klik **Deploy** → selesai!
5. Jangan lupa screenshot tab **Deployments** di Vercel + halaman aplikasi + halaman `/team` untuk lampiran Tugas 12.
6. Sebelum deploy final, edit nama & NIM asli di `frontend/team.html`.
# Komputasi-Awan
