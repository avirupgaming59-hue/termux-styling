# Built APK Artifacts

This directory holds verified debug APK builds generated locally in the workspace:

- `Termux-Styling-Community-Fixes.apk` — Latest build including Pass 1–3 security
  hardening plus community issue fixes (color theme fixes/additions, active style
  `✓` indicator, zero-permission SAF custom import, workflow retention/pinning,
  and updated documentation).
  - Size: `36,327,032` bytes
  - SHA-256: `d78f7af9b1034947ab15dbc58775270515f91311d9f1bcff11a996a650c5e8a2`
  - Signed with upstream debug keystore (`app/testkey_untrusted.jks`; compatible
    only with GitHub Actions debug builds of `com.termux`, NOT F-Droid or Play
    Store builds).
- `Termux-Styling-Security-Hardened.apk` — Previous Pass 3 security-hardened build
  (`36,299,097` bytes, SHA-256 `fcc71a23595dd529d20436014a0b358935baa429a8ab718bb66b5c49527ca4d9`).
- `checksums-sha256.txt` — SHA-256 checksums for both APKs.

**Visibility note:** AI Studio's web file explorer filters out `.apk` files, and
default `.gitignore` / export rules exclude `*.apk` from ZIP and GitHub exports.
To retrieve a downloadable APK outside this environment, export the build via
AI Studio Settings or run the GitHub Actions workflow (`github_action_build.yml`,
which retains artifacts for 90 days).
