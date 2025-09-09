# mitm-check

Alat sederhana untuk mendeteksi indikasi MITM (ARP spoofing, anomali DNS) pada jaringan lokal.

## Persyaratan
- Python 3.9+
- Izin root untuk sniffing paket (gunakan `sudo`)

## Instalasi
```bash
cd /home/rwx/workspace/mitm-check
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Cara Pakai
Jalankan dengan hak akses root agar sniffing paket berjalan.
```bash
sudo /home/rwx/workspace/mitm-check/.venv/bin/python /home/rwx/workspace/mitm-check/mitm_check.py
```

Opsi:
- `--iface IFACE` : Tentukan interface (contoh: `eth0`, `wlan0`).
- `--log PATH` : Path file log (default: `./mitm-check.log`).
- `--no-live` : Nonaktifkan tampilan live (headless).
- `--verbose` : Log lebih detail.

Contoh:
```bash
sudo python mitm_check.py --iface wlan0 --verbose
```

## Cara Kerja Singkat
- Mendeteksi perubahan pemetaan IP->MAC (ARP) yang mencurigakan.
- Memverifikasi MAC gateway default. Jika berubah, tampilkan peringatan.
- Mengamati jawaban DNS; jika domain umum diarahkan ke alamat lokal, beri peringatan.

## Catatan
- Deteksi ini berbasis heuristik dan tidak menjamin 100% akurasi.
- Gunakan di jaringan milik sendiri atau yang Anda kelola.
