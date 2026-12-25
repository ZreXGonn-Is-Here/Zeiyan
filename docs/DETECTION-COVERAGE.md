# Cakupan Deteksi ZEIYAN

Dokumen ini menjelaskan fitur yang sudah tersedia pada preview Android/server dan batasnya.

## Pemeriksaan lokal Android

| Pemeriksaan | Metode | Arti hasil |
|---|---|---|
| Security patch | Membaca tanggal patch yang dilaporkan Android | Menilai keterlambatan patch; bukan bukti malware |
| Kunci layar | KeyguardManager.isDeviceSecure | Melaporkan apakah kredensial kunci layar dikonfigurasi |
| Developer options | Membaca Settings.Global jika tersedia | Informasi konfigurasi; bukan indikator infeksi |
| ADB | Membaca Settings.Global jika tersedia | Mengingatkan jika debugging USB aktif |
| Inventaris aplikasi peluncur | PackageManager dengan filter MAIN/LAUNCHER | Hanya aplikasi yang terlihat melalui filter ini, bukan seluruh paket |
| Izin sensitif | Metadata izin dan status grant pada paket yang terlihat | Membantu audit izin; izin sensitif tidak membuktikan aplikasi berbahaya |
| File yang dipilih | Android Storage Access Framework + SHA-256 lokal, maksimum 100 MiB | Menghasilkan sidik jari digital; belum dicocokkan dengan database ancaman |
| Folder yang dipilih pengguna | Android Storage Access Framework dengan izin baca persisten; pemindaian rekursif maksimal 1.500 item, 32 MiB/file dan 256 MiB total | Inventaris, SHA-256 lokal, dan tipe file untuk ditinjau; tidak mengakses folder privat aplikasi lain atau area sistem |
| Penyimpanan bersama (opsional) | `MANAGE_EXTERNAL_STORAGE` yang diaktifkan manual melalui Pengaturan Android 11+; pemindaian hanya-baca, maksimal 1.500 item, 32 MiB/file dan 256 MiB total | Membaca file yang dapat dijangkau pada penyimpanan bersama utama; tidak membuka data privat aplikasi lain atau partisi sistem |
| Laporan lokal | Berbagi ringkasan teks setelah pengguna menekan tombol | Pengguna memilih sendiri tujuan berbagi |

Folder yang dipilih melalui Storage Access Framework menjadi opsi default dengan cakupan terbatas. Mode tambahan `MANAGE_EXTERNAL_STORAGE` hanya tersedia jika pengguna mengaktifkannya sendiri melalui Pengaturan Android 11+; fitur hanya membaca dan tidak memodifikasi file. Akses ini sensitif dan distribusi melalui Google Play memerlukan deklarasi serta persetujuan kebijakan yang berlaku. File yang melewati batas atau tidak dapat dibaca akan dilewati. Hash belum dicocokkan dengan threat-intelligence feed.

## Analisis kode statis melalui server

- Pengguna memilih sendiri file teks .java, .kt, .js, .ts, .smali, atau .xml.
- Batas input 48 KiB.
- Teks hanya dikirim setelah persetujuan eksplisit dan tombol analisis ditekan.
- Server mencari referensi API/kemampuan seperti dynamic code loading, process execution, accessibility service, device admin, SMS, screen capture, package installation, WebView JavaScript bridge, dan reflection.
- Kode tidak dijalankan. Teks tidak disimpan ke report store.
- Hasil adalah indikator berbasis pola teks, bukan verdict malware. Komentar, string, library, framework, dan kode yang sah dapat menghasilkan false positive.
- Pola yang belum dikenal atau kode yang diobfuscate dapat tidak terdeteksi.

## Fitur backend

| Fitur | Status |
|---|---|
| Pendaftaran satu kali dan token perangkat | Tersedia |
| Token disimpan sebagai hash pada server dan terenkripsi di Android Keystore | Tersedia |
| Analisis posture deterministik | Tersedia, aturan awal |
| Analisis teks kode statis | Tersedia, cakupan terbatas |
| Riwayat laporan server | API tersedia; aplikasi Android belum mengunggah laporan posture |
| Threat-intelligence feed bertanda tangan | Belum tersedia |
| Pencocokan hash dengan database ancaman | Belum tersedia |
| Analisis APK binary dan dekompilasi | Belum tersedia |
| Analisis perilaku aplikasi lain | Tidak tersedia |
| Pemindaian seluruh koneksi jaringan | Tidak tersedia |
| AI Companion online | Belum tersedia; Companion saat ini offline berbasis aturan |

## Mengapa tidak bisa menjanjikan deteksi semua ancaman?

Android memakai application sandbox dan package visibility. Aplikasi biasa tidak memiliki akses bebas ke data privat aplikasi lain, semua proses, atau seluruh traffic perangkat. Beberapa API juga berubah menurut versi Android, izin, kebijakan distribusi, dan konfigurasi produsen.

ZEIYAN tidak akan:
- Meminta akses tersembunyi atau melewati permission Android.
- Mengumpulkan pesan, foto, kata sandi, atau isi pribadi yang tidak diperlukan.
- Menandai aplikasi sebagai malware hanya karena meminta izin sensitif atau merujuk satu API.
- Mengklaim perangkat 100% bersih hanya karena tidak ada temuan.
- Menjalankan kode yang dipilih pengguna.
- Menjalankan tindakan destruktif berdasarkan jawaban AI.

Severity adalah prioritas pemeriksaan, bukan kepastian atau probabilitas bahwa perangkat telah diserang.
