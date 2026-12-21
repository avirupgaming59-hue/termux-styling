# Termux:Styling

[![Build status](https://github.com/termux/termux-styling/workflows/Build/badge.svg)](https://github.com/termux/termux-styling/actions)
[![Join the chat at https://gitter.im/termux/termux](https://badges.gitter.im/termux/termux.svg)](https://gitter.im/termux/termux)

A [Termux](https://termux.org) add-on app to customize the terminal font and
color theme.

When developing (or packaging), note that this app needs to be signed with the
same key as the main Termux app (`android:sharedUserId="com.termux"`) in order
to write `~/.termux/colors.properties` and `~/.termux/font.ttf`.

## Installation & Signature Compatibility

Official Termux:Styling releases are distributed on
[F-Droid](https://f-droid.org/en/packages/com.termux.styling/). Per-commit
debug builds are published via
[GitHub Actions](https://github.com/termux/termux-styling/actions/workflows/github_action_build.yml?query=branch%3Amaster+event%3Apush)
with a 90-day artifact retention window.

**Important signing rule:** Signing keys differ between F-Droid, Google Play,
and GitHub Actions debug builds. Installing a Termux:Styling APK signed with a
different key than your installed `com.termux` app will fail with a package
conflict or signature mismatch error. Before switching sources, back up your
Termux data and uninstall both Termux and all Termux add-ons, then install
matching builds from the same source. See
<https://github.com/termux/termux-app#Installation> for details.

**Android 11 / Play Protect note:** Because Termux add-ons intentionally keep
`targetSdkVersion = 28` for compatibility with Termux's execution model,
Google Play Protect may display a warning when sideloading debug APKs. Only
install APKs whose SHA-256 checksum you verify from a trusted build source.

## How to use

1. Inside Termux, long press anywhere on the terminal.
2. Select `More...`, then `Style`.
3. Tap `CHOOSE COLOR` or `CHOOSE FONT`.
4. The currently active bundled theme or font is marked with a leading `✓`.
5. Long press a bundled entry to view its license file (when available); only
   validated HTTPS links are clickable.
6. Tap `Import file…` in either picker dialog to import a local `.properties`
   color theme or `.ttf`/`.otf` font via Android's Storage Access Framework
   (no storage permissions required). Imported files are strictly validated
   before replacing `~/.termux/colors.properties` or `~/.termux/font.ttf`.

## Asset & Issue Notes

- **GNOME Terminal & Amber themes:** `gnometerm-new`, `gnometerm`, and `rydgel`
  include explicit `foreground`, `background`, and `cursor` values;
  `gnometerm-new-light` provides a high-contrast light variant; `amber` provides
  a classic monochrome amber CRT palette.
- **Missing cursor entries:** `black-on-white`, `white-on-black`, `material`,
  `neon`, and the `gruvbox-*` themes define explicit `cursor` values.
- **256-color palettes:** Some bundled themes (such as `base16-*`, `catppuccin-*`,
  `tokyonight-*`, `black-on-white`, and `white-on-black`) intentionally override
  `color16`..`color255`.
- **Light theme contrast:** Authentic upstream Base16/Solarized/E-Ink palettes
  are preserved as-is; for high contrast on white backgrounds, prefer
  `gnometerm-new-light` or `black-on-white`.
- **Persian/Arabic glyphs:** `DejaVu-Sans-Mono.ttf` omits Unicode Arabic base
  code points `U+063B`..`U+063F`; `GNU-FreeFont.ttf` covers all 42 base Arabic
  letters (`U+0621`..`U+064A`), Persian-specific letters, and broader
  Presentation Forms.
- **Nerd Fonts updates:** Maintainers can run `NERD_FONTS_TAG=v3.4.0 ./setup-nerd-fonts.sh`
  (defaults to `v3.4.0`) to refresh patched font assets with TLS and SFNT
  header verification. The Source Code Pro Mono asset is fetched from the
  family directory root for Nerd Fonts v3.4.0.
- **Features belonging in `termux-app`:** Background images, transparency/blur,
  Material You dynamic terminal palettes, automatic system light/dark switching,
  and shell CLI (`termux-style`) integration require core `termux-app` support
  and are intentionally not faked inside this add-on.

See [`ATTRIBUTIONS.md`](ATTRIBUTIONS.md) for the bundled asset license inventory.
