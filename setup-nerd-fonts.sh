#!/usr/bin/env bash
set -e -u

getNerdFont() {
	local font_name="${1}"
	local font_file="${2}"

	local tag="${NERD_FONTS_TAG:-v3.4.0}"
	local font_filename_remote="$font_name"
	if [ "$font_filename_remote" != "Go-Mono" ]; then
	  font_filename_remote="${font_filename_remote//-/}"
    echo "font_name=$font_name, font_filename_remote=$font_filename_remote"
	fi
	local url="https://github.com/ryanoasis/nerd-fonts/raw/${tag}/patched-fonts/${font_filename_remote}/${font_file}"

	local local_file="app/src/main/assets/fonts/${font_name}.ttf"
	local tmp_file
	tmp_file="$(mktemp)"
	# Report which font is being downloaded, and keep a running count.
	echo "Fetching ${url} ... [$(( ++font_counter ))/${#fonts[@]}]"
	if ! curl --proto '=https' --tlsv1.2 -fSLo "${tmp_file}" "${url}"; then
		rm -f "${tmp_file}"
		return 1
	fi

	# Validate SFNT header magic (TTF: 00010000, OTF: OTTO, Apple TTF: true, Type1: typ1).
	local magic
	magic="$(od -An -tx1 -N4 "${tmp_file}" | tr -d ' \n')"
	case "${magic}" in
		00010000|4f54544f|74727565|74797031)
			mv "${tmp_file}" "${local_file}"
			;;
		*)
			echo "ERROR: Downloaded file for ${font_name} failed SFNT header check (magic=${magic})" >&2
			rm -f "${tmp_file}"
			return 1
			;;
	esac
}

declare -A fonts=( # [font-name]='path/to/file.ttf'
	[Anonymous-Pro]='Regular/AnonymiceProNerdFontMono-Regular.ttf'
	[DejaVu-Sans-Mono]='Regular/DejaVuSansMNerdFontMono-Regular.ttf'
	[Fantasque-Sans-Mono]='Regular/FantasqueSansMNerdFontMono-Regular.ttf'
	[Fira-Code]='Regular/FiraCodeNerdFontMono-Regular.ttf'
	[Fira-Mono]='Regular/FiraMonoNerdFontMono-Regular.otf'
	[Go-Mono]='Regular/GoMonoNerdFontMono-Regular.ttf'
	[Hack]='Regular/HackNerdFontMono-Regular.ttf'
	[Hermit]='Regular/HurmitNerdFontMono-Regular.otf'
	[Inconsolata]='InconsolataNerdFontMono-Regular.ttf'
	[Iosevka]='Regular/IosevkaNerdFontMono-Regular.ttf'
	[Liberation-Mono]='LiterationMonoNerdFontMono-Regular.ttf'
	[Meslo]='L/Regular/MesloLGLNerdFontMono-Regular.ttf'
	[Monofur]='Regular/MonofurNerdFontMono-Regular.ttf'
	[Monoid]='Regular/MonoidNerdFontMono-Regular.ttf'
	[OpenDyslexic]='Mono-Regular/OpenDyslexicMNerdFontMono-Regular.otf'
	[Roboto-Mono]='Regular/RobotoMonoNerdFontMono-Regular.ttf'
	[Source-Code-Pro]='Regular/SauceCodeProNerdFontMono-Regular.ttf'
	[Terminus]='Regular/TerminessNerdFontMono-Regular.ttf'
	[Ubuntu-Mono]='Regular/UbuntuMonoNerdFontMono-Regular.ttf'
	[Victor-Mono]='Regular/VictorMonoNerdFontMono-Regular.ttf'
)

# Starting log message
echo -e "\nDownloading ${#fonts[@]} NerdFonts from github.com/ryanoasis/nerd-fonts\n"

font_counter='0'
for font in "${!fonts[@]}"; do
	font_path="${fonts[${font}]}"
	getNerdFont "${font}" "${font_path}"
done

# Ending log message
echo -e "\nDownloaded ${font_counter}/${#fonts[*]} Fonts.\n"

unset 'fonts[@]' 'font' 'font_path' 'font_counter'
