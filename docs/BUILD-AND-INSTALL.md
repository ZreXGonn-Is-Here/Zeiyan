# Build dan Instal APK ZEIYAN

## Cara paling mudah: GitHub Actions

Proyek ini disiapkan agar APK debug dibangun oleh GitHub Actions. Termux tidak perlu mengunduh Android SDK dan Gradle untuk cara ini.

1. Buka repository ZEIYAN di GitHub.
2. Masuk ke tab **Actions**.
3. Pilih workflow **ZEIYAN Android APK**.
4. Buka run terbaru yang dipicu oleh push.
5. Tunggu sampai job **Build debug APK** berstatus hijau / Success.
6. Di bagian Artifacts, unduh **zeiyan-debug-apk**. File yang diunduh berbentuk ZIP.
7. Ekstrak ZIP dan temukan APK di dalamnya.
8. Pindahkan APK ke penyimpanan perangkat Android lalu buka file APK.
9. Ikuti konfirmasi instalasi Android.

Nama artifact: \`zeiyan-debug-apk\`.

Artifact debug disimpan selama 14 hari. Setiap push ke branch main atau master akan memicu build baru. Workflow juga dapat dijalankan manual melalui tombol **Run workflow**.

## Mengambil source melalui Termux

Jalankan:

\`\`\`sh
pkg update -y
pkg install -y git
git clone https://github.com/ZreXGonn-Is-Here/Zeiyan.git
cd Zeiyan
git status
\`\`\`

Jika repository bersifat private, autentikasi GitHub harus diselesaikan di perangkat sendiri. Jangan pernah mengirim Personal Access Token, password, atau private key ke chat.

Untuk mengambil perubahan terbaru:

\`\`\`sh
cd ~/Zeiyan
git pull --ff-only
\`\`\`

Termux di sini dipakai untuk mengelola source. Build APK utama dilakukan oleh GitHub Actions, jadi pengguna tidak perlu mengompilasi Android SDK di HP.

## Spesifikasi build saat ini

- Module: \`android-agent\`
- Package ID debug: \`com.zeiyan.security.debug\`
- Version: \`0.1.0-debug\`
- Minimum Android: API 26 (Android 8.0)
- Compile SDK: API 36
- Target SDK: API 36
- Build Tools: 36.0.0
- JDK: 17
- Android Gradle Plugin: 9.5.0
- Gradle: 9.6.0

## Jika workflow gagal

1. Buka run yang merah / Failed.
2. Buka job **Build debug APK**.
3. Baca bagian paling bawah log untuk error pertama yang nyata.
4. Jangan mengubah banyak file sekaligus sebelum penyebab error diketahui.
5. Setelah perbaikan di-push, workflow akan berjalan lagi.

## Catatan keamanan APK

- APK yang dihasilkan adalah debug build dan ditandatangani otomatis untuk pengujian.
- Jangan gunakan debug APK sebagai rilis publik.
- Untuk distribusi release, proyek harus menambahkan signing configuration dengan keystore milik pemilik proyek.
- Keystore dan password signing tidak boleh dimasukkan ke repository.
