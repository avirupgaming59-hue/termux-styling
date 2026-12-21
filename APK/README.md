# Termux:Styling — Security-Hardened APK

## Built APK on build server
- `APK/Termux-Styling-Security-Hardened.apk` (`36,292,625` bytes, debug-signed with upstream `app/testkey_untrusted.jks`)
- `app/build/outputs/apk/debug/termux-styling-app_v0.32.1+debug.apk` (same debug APK)
- `app/build/outputs/apk/release/termux-styling-app_v0.32.1+release.apk` (unsigned R8-optimized release APK, `32M`)

## SHA-256
`3d3d2115b3c86173c167b87fdc95b8d41814031733bb80977d0a26f1b0eb770f  Termux-Styling-Security-Hardened.apk`

## Why the APK may not show in AI Studio's web file explorer
AI Studio's browser file explorer filters out `.apk` binaries and large (~35 MB) binary files, so only `README.md` and `checksums-sha256.txt` appear in the sidebar even though the APK file is built and saved on disk.

## How to download or obtain the APK
1. Open the AI Studio **Settings** menu and use the **Generate APK / AAB** option.
2. Or export the project via **Settings -> Export / Download ZIP**, then build locally with `./gradlew assembleDebug` (or `./gradlew assembleRelease` signed with your own keystore) — or push to your GitHub fork and download the APK artifact produced by `.github/workflows/github_action_build.yml`.
