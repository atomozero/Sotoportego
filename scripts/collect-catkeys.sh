#!/bin/bash
#
# Collect the translatable texts of the GUI and of the server into
# src/gui/locales/en.catkeys and src/server/locales/en.catkeys.
# Run it on Linux after changing a B_TRANSLATE() text, then bring the other
# languages in step: a catalog whose texts differ from en.catkeys is refused
# by cross-build.sh.
#
# Same toolchain and defaults as scripts/cross-build.sh x86_64. On Haiku,
# `make catkeys` in src/gui does the same.
set -e

ROOT=$(cd "$(dirname "$0")/.." && pwd)
HC=${HAIKU_CROSS:-$HOME/haiku-arm}
LOCALE_GEN=${LOCALE_GEN:-$HOME/renku/Source/generated.x86_64}
TOOLS=$LOCALE_GEN/objects/linux/x86_64/release/tools
export LD_LIBRARY_PATH=$LOCALE_GEN/objects/linux/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}
CXX=${CXX:-$HC/cinema-build/x64-g++}
PRIV=${PRIV:-$HC/haiku-renku/headers/private}

TEXT=$(mktemp "${TMPDIR:-/tmp}/sotoportego-catkeys.XXXXXX")
trap 'rm -f "$TEXT"' EXIT

# collect <subdir> <signature>
collect() {
	cd "$ROOT/src/$1"
	: > "$TEXT"
	grep -l "B_TRANSLATE" *.cpp | while read -r src; do
		$CXX -std=gnu++17 -E -DB_COLLECTING_CATKEYS -I../common -I../backend \
			-I../backend/tailscale -I"$PRIV/interface" "$src" \
			| grep -av '^#' >> "$TEXT"
	done
	"$TOOLS/locale/collectcatkeys" -w -s "$2" -o locales/en.catkeys "$TEXT"
	echo "src/$1/locales/en.catkeys: $(($(wc -l < locales/en.catkeys) - 1)) texts"
}
collect gui x-vnd.VePro-Sotoportego
collect server x-vnd.VePro-SotoportegoServer
