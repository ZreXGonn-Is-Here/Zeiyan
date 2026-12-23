# Cakupan Deteksi ZEIYAN

Dokumen ini membedakan fitur yang benar-benar berjalan pada ZEIYAN 0.1 dari target yang belum diimplementasikan.

## Sudah berjalan pada versi 0.1

| Pemeriksaan | Metode | Arti hasil |
|---|---|---|
| Security patch | Membaca tanggal patch yang dilaporkan Android | Mengidentifikasi patch yang tertinggal; bukan bukti malware |
| Kunci layar | KeyguardManager.isDeviceSecure | Melaporkan apakah Android mendeteksi kredensial kunci layar |
| Developer options | Membaca Settings.Global jika tersedia | Informasi konfigurasi; bukan indikator infeksi |
| ADB | Membaca Settings.Global jika tersedia | Mengingatkan jika debugging USB aktif |
| Inventaris aplikasi peluncur | PackageManager dengan filter MAIN/LAUNCHER | Hanya aplikasi yang terlihat melalui filter ini, bukan seluruh paket |
| Izin sensitif | Metadata izin diminta dan status grant pada paket yang terlihat | Membantu audit izin; izin sensitif tidak berarti aplikasi berbahaya |
| Laporan | Membagikan ringkasan dan temuan sebagai teks | Pengguna memilih sendiri ke mana laporan dibagikan |

## Belum tersedia

| Area target | Status |
|---|---|
| Deteksi malware berdasarkan hash/signature | Belum ada threat-intelligence feed atau database signature |
| Pemeriksaan isi APK | Belum diimplementasikan |
| Pemeriksaan file pilihan pengguna | Belum diimplementasikan |
| Analisis perilaku aplikasi lain | Tidak tersedia pada build 0.1 |
| Pemindaian koneksi jaringan | Belum diimplementasikan |
| Pemeriksaan URL phishing | Belum diimplementasikan |
| Sinkronisasi server dan Threat Memory | Belum diimplementasikan |
| Dashboard web | Belum diimplementasikan |
| AI Companion online | Belum diimplementasikan; yang ada saat ini adalah penjelas offline berbasis aturan |

## Mengapa tidak bisa menjanjikan deteksi semua ancaman?

Android memakai application sandbox dan package visibility. Aplikasi biasa tidak memiliki akses bebas ke data privat aplikasi lain, semua proses, atau seluruh traffic perangkat. Beberapa API juga berubah menurut versi Android, izin, kebijakan distribusi, dan konfigurasi produsen.

ZEIYAN tidak akan:
- Meminta akses tersembunyi atau melewati permission Android.
- Mengumpulkan pesan, foto, kata sandi, atau isi pribadi yang tidak diperlukan.
- Menandai aplikasi sebagai malware hanya karena meminta izin sensitif.
- Mengklaim perangkat 100% bersih hanya karena tidak ada temuan.
- Menjalankan tindakan destruktif berdasarkan jawaban AI.

## Format temuan

Setiap temuan idealnya menyertakan kategori, severity, bukti, penjelasan, keterbatasan, dan langkah aman. Severity adalah prioritas pemeriksaan, bukan kepastian bahwa sebuah perangkat telah diserang.
