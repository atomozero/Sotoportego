#!/bin/sh
#
# Build a Haiku .hpkg for Sotoportego.
#
# Layout inside the package: apps/Sotoportego/{Sotoportego, sotoportego_server,
# sotoportego_cli}. Installs to /boot/system (or ~/config) via `pkgman install`
# or by dropping the file into a packages/ directory.
#
set -e

# Repository root (this script lives in scripts/).
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"

VERSION=0.5.0-1

# Derive the build architecture from the machine we're building on (x86_64, x86,
# ...) instead of hard-coding it, so the same script produces a correct package
# whether run on a 64-bit or a 32-bit (secondary-gcc) Haiku.
ARCH=$(getarch)
# On the 32-bit hybrid, modern C++ apps are built for the secondary "x86"
# architecture (under `setarch x86`) but ship in an x86_gcc2 package that
# depends on the _x86 libraries -- an "x86" package isn't installable there.
# (A pure, non-hybrid x86 image has x86 as its primary and needs none of
# this.)
PRIMARY_ARCH=$(getarch -p 2>/dev/null || echo "$ARCH")
HYBRID_X86=no
[ "$ARCH" = x86 ] && [ "$PRIMARY_ARCH" = x86_gcc2 ] && HYBRID_X86=yes
PKG_ARCH=$ARCH
[ "$HYBRID_X86" = yes ] && PKG_ARCH=x86_gcc2
OUT="$ROOT/dist/sotoportego-$VERSION-$PKG_ARCH.hpkg"

# Build everything first.
make

# Locate the release object directory per binary rather than fixing the gcc
# version (objects.<arch>-cc<ver>-release): the compiler major can differ
# between Haiku images. Pick the newest matching dir if several exist.
find_binary() {
	# $1 = source subdir, $2 = binary name
	local dir
	dir=$(ls -dt "src/$1"/objects."$ARCH"-*-release 2>/dev/null | head -n 1)
	echo "$dir/$2"
}

GUI=$(find_binary gui Sotoportego)
SERVER=$(find_binary server sotoportego_server)
CLI=$(find_binary cli sotoportego_cli)

for f in "$GUI" "$SERVER" "$CLI"; do
	if [ ! -f "$f" ]; then
		echo "error: missing binary $f (build failed?)" >&2
		exit 1
	fi
done

# Stage the package tree.
STAGE=$(mktemp -d /tmp/sotoportego-pkg.XXXXXX)
trap 'rm -rf "$STAGE"' EXIT

mkdir -p "$STAGE/apps/Sotoportego"
cp "$GUI"    "$STAGE/apps/Sotoportego/Sotoportego"
cp "$SERVER" "$STAGE/apps/Sotoportego/sotoportego_server"
cp "$CLI"    "$STAGE/apps/Sotoportego/sotoportego_cli"
# The translations. English is in the program itself.
for part in gui:x-vnd.VePro-Sotoportego server:x-vnd.VePro-SotoportegoServer; do
	out="$STAGE/data/locale/catalogs/${part#*:}"
	mkdir -p "$out"
	for keys in "src/${part%%:*}"/locales/*.catkeys; do
		lang=$(basename "$keys" .catkeys)
		[ "$lang" = en ] && continue
		linkcatkeys -l "$lang" -s "${part#*:}" -o "$out/$lang.catalog" "$keys"
	done
done
mkdir -p "$STAGE/bin"
ln -s ../apps/Sotoportego/sotoportego_cli "$STAGE/bin/sotoportego_cli"
# The checked-in PackageInfo carries an @ARCH@ placeholder so it stays
# arch-agnostic; fill it in with the arch we actually built for.
# Deskbar's Applications menu lists the links packages put in
# data/deskbar/menu/Applications; without one the app is installed but
# missing from the menu.
mkdir -p "$STAGE/data/deskbar/menu/Applications"
ln -s ../../../../apps/Sotoportego/Sotoportego \
	"$STAGE/data/deskbar/menu/Applications/Sotoportego"

sed "s/@ARCH@/$PKG_ARCH/" packaging/sotoportego.PackageInfo > "$STAGE/.PackageInfo"
if [ "$HYBRID_X86" = yes ]; then
	sed -i \
		-e 's/^\(\s*\)lib:libcrypto\(\s\)/\1lib:libcrypto_x86\2/' \
		-e 's/^\(\s*\)haiku >= \(.*\)$/\1haiku >= \2\n\1haiku_x86\n\1gcc_x86_syslibs/' \
		"$STAGE/.PackageInfo"
fi

mkdir -p "$ROOT/dist"
rm -f "$OUT"
package create -C "$STAGE" "$OUT"

echo "Created $OUT"
