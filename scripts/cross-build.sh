#!/bin/bash
#
# Cross-build Sotoportego on Linux and package it as an .hpkg.
#
#   scripts/cross-build.sh x86_64   -> 64-bit Haiku
#   scripts/cross-build.sh x86      -> 32-bit Haiku (x86_gcc2 hybrid, secondary
#                                      x86 architecture)
#   scripts/cross-build.sh arm      -> 32-bit ARM Haiku (VFPv3-D16 toolchain)
#   scripts/cross-build.sh riscv64  -> 64-bit RISC-V Haiku
#
# Output: dist/sotoportego-<version>-<arch>.hpkg. Objects go to
# objects.cross-<arch>/ so the architectures never mix with each other or with
# a native build.
#
# The toolchains, sysroots and host tools come from local Haiku build trees.
# Every path below defaults to the layout under $HAIKU_CROSS (default
# ~/haiku-arm) or, for riscv64, $HAIKU_RISCV (default ~/haiku-mars-build), and
# can be overridden from the environment.
set -e

ARCH=${1:-}
ROOT=$(cd "$(dirname "$0")/.." && pwd)
HC=${HAIKU_CROSS:-$HOME/haiku-arm}

# Host-side Haiku tools (rc, xres, resattr, package), built by any Haiku tree.
HOST_GEN=${HOST_GEN:-$HC/haiku/generated.arm}
TOOLS=$HOST_GEN/objects/linux/x86_64/release/tools
export LD_LIBRARY_PATH=$HOST_GEN/objects/linux/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}

# The catalog tools hash the texts, and must do it as the locale kit of the
# target does: take them from a current RenkuOS tree, not from an older one.
LOCALE_GEN=${LOCALE_GEN:-$HOME/renku/Source/generated.x86_64}
LINKCATKEYS=$LOCALE_GEN/objects/linux/x86_64/release/tools/locale/linkcatkeys

case "$ARCH" in
x86_64)
	# Wrapper: x86_64 cross g++ with the right --sysroot (adds -lgcc_s on link).
	CXX=${CXX:-$HC/cinema-build/x64-g++}
	PRIV=${PRIV:-$HC/haiku-renku/headers/private}
	DEPS=${DEPS:-$HC/pluto-x86_64-deps}
	EXTRA_INC="-I$DEPS/develop/headers"
	EXTRA_LIB="-L$DEPS/develop/lib"
	CLV=${CLV:-$HC/cinema-x86-sysroot/boot/system/develop/lib/libcolumnlistview.a}
	PKG_ARCH=x86_64
	;;
x86)
	# 32-bit Haiku is a gcc2 hybrid: modern C++ apps are built for the
	# secondary "x86" architecture and the package is an x86_gcc2 package
	# that depends on the _x86 variants of its libraries.
	CXX=${CXX:-$HC/cinema-build/x86-g++}
	PRIV=${PRIV:-$HC/haiku-pr/headers/private}
	OSSL=${OSSL:-$HC/haiku-pr/generated.x86_gcc2/build_packages/openssl3_x86-3.5.7-1-x86_gcc2}
	EXTRA_INC="-I$OSSL/develop/headers/x86"
	EXTRA_LIB="-L$OSSL/develop/lib/x86"
	CLV=${CLV:-$HC/haiku-pr/generated.x86_gcc2/objects/haiku/x86_gcc2/packaging/packages_build/regular/hpkg_-haiku_x86_devel.hpkg/contents/develop/lib/x86/libcolumnlistview.a}
	PKG_ARCH=x86_gcc2
	;;
arm)
	CXX=${CXX:-$HC/apps-d16/toolbin/arm-unknown-haiku-g++}
	PRIV=${PRIV:-$HC/haiku/headers/private}
	EXTRA_INC=""
	EXTRA_LIB=""
	CLV=${CLV:-$HC/apps-d16/sysroot/boot/system/develop/lib/libcolumnlistview.a}
	PKG_ARCH=arm
	;;
riscv64)
	HR=${HAIKU_RISCV:-$HOME/haiku-mars-build}
	# The base sysroot is only read here (headers and libraries), never
	# written to; OpenSSL comes from its own unpacked build package.
	SYSROOT=${SYSROOT:-$HR/cross-riscv64/sysroot-base}
	CXX=${CXX:-"$HR/haiku/generated.riscv64/cross-tools-riscv64/bin/riscv64-unknown-haiku-g++ --sysroot=$SYSROOT"}
	PRIV=${PRIV:-$SYSROOT/boot/system/develop/headers/private}
	OSSL=${OSSL:-$HR/haiku/generated.riscv64/build_packages/openssl3-3.0.14-1-riscv64}
	EXTRA_INC="-I$OSSL/develop/headers"
	EXTRA_LIB="-L$OSSL/develop/lib"
	CLV=${CLV:-$SYSROOT/boot/system/develop/lib/libcolumnlistview.a}
	PKG_ARCH=riscv64
	;;
*)
	echo "usage: $0 x86_64 | x86 | arm | riscv64" >&2
	exit 1
	;;
esac

for f in "$TOOLS/rc/rc" "$TOOLS/xres" "$TOOLS/resattr/resattr" \
		"$TOOLS/package/package" "$LINKCATKEYS" "$CLV"; do
	[ -e "$f" ] || { echo "error: missing $f" >&2; exit 1; }
done

# The catalogs need liblocalestub, which sits next to libcolumnlistview.
LOCALESTUB=${LOCALESTUB:-$(dirname "$CLV")/liblocalestub.a}
[ -e "$LOCALESTUB" ] || { echo "error: missing $LOCALESTUB" >&2; exit 1; }

cd "$ROOT"
VERSION=$(awk '/^version/ {print $2}' packaging/sotoportego.PackageInfo)
OBJ="$ROOT/objects.cross-$ARCH"
mkdir -p "$OBJ"

CXXFLAGS="-std=gnu++17 -O2 -Wall -Wno-multichar -Wno-unused-parameter"
JOBS=$(nproc 2>/dev/null || echo 4)

# The source list of one binary, as its Makefile's SRCS block spells it.
srcs() {
	sed -n '/^SRCS/,/^$/p' "src/$1/Makefile" | grep -o '[^ 	\\=]*\.cpp'
}

# compile <subdir> <extra flags...>: build every SRCS file of src/<subdir>
# into $OBJ/<subdir>/, in parallel, only when the source is newer.
compile() {
	local dir=$1; shift
	local flags="$*"
	mkdir -p "$OBJ/$dir"
	srcs "$dir" | while read -r src; do
		local o="$OBJ/$dir/$(echo "$src" | sed 's|\.\./||g; s|/|_|g; s|\.cpp$|.o|')"
		echo "$src $o"
	done | xargs -P "$JOBS" -n 2 sh -c '
		src=$0; o=$1
		if [ ! -f "$o" ] || [ "src/'"$dir"'/$src" -nt "$o" ] \
				|| [ -n "$(find src -name "*.h" -newer "$o" | head -n 1)" ]; then
			cd "src/'"$dir"'" && $CXX $CXXFLAGS '"$flags"' -c "$src" -o "$o" \
				|| exit 255
		fi'
}
export CXX CXXFLAGS

echo "== $ARCH: compiling"
compile server -I../common -I../backend -I../backend/tailscale $EXTRA_INC
compile cli -I../common
compile gui -I../common -I"$PRIV/interface"

echo "== $ARCH: linking"
APPLD="-Xlinker -soname=_APP_"
$CXX -o "$OBJ/sotoportego_server" "$OBJ"/server/*.o $APPLD $EXTRA_LIB \
	-lbe -lnetwork -lcrypto -lssl $LOCALESTUB
$CXX -o "$OBJ/sotoportego_cli" "$OBJ"/cli/*.o $APPLD \
	-lbe -lnetwork
$CXX -o "$OBJ/Sotoportego" "$OBJ"/gui/*.o "$CLV" $APPLD \
	-lbe -lnetwork -ltracker -ltranslation $LOCALESTUB

echo "== $ARCH: resources"
# rdef -> rsrc (rc resolves the icon import relative to the rdef), then
# embed in the binary and mirror as attributes (app signature, icon) the way
# the makefile-engine does on a native build.
add_resources() {
	local dir=$1 rdef=$2 bin=$3
	(cd "src/$dir" && "$TOOLS/rc/rc" -o "$OBJ/$dir.rsrc" "$rdef")
	"$TOOLS/xres" -o "$bin" "$OBJ/$dir.rsrc"
	"$TOOLS/resattr/resattr" -O -o "$bin" "$OBJ/$dir.rsrc"
}
add_resources server Sotoportego_server.rdef "$OBJ/sotoportego_server"
add_resources cli Sotoportego_cli.rdef "$OBJ/sotoportego_cli"
add_resources gui Sotoportego.rdef "$OBJ/Sotoportego"

echo "== $ARCH: packaging"
# Stage on a Linux filesystem: on an NTFS/9p mount every file reads back as
# 0777, and that mode would go into the package.
STAGE=$(mktemp -d "${TMPDIR:-/tmp}/sotoportego-pkg.XXXXXX")
trap 'rm -rf "$STAGE"' EXIT
mkdir -p "$STAGE/apps/Sotoportego"
chmod 755 "$STAGE/apps" "$STAGE/apps/Sotoportego"
for b in Sotoportego sotoportego_server sotoportego_cli; do
	install -m 755 "$OBJ/$b" "$STAGE/apps/Sotoportego/$b"
done
# The host keeps attributes in a directory named after the inode, and leaves it
# there when a file is deleted. A new file that gets the number of an old one
# would start with the attributes of that one.
forget_old_attributes() {
	find "$STAGE" -printf '%i\n' | while read -r inode; do
		rm -rf "$HOST_GEN/attributes/$inode"
	done
}
forget_old_attributes

# resattr wrote the attributes onto the objects-dir binaries; copy them onto
# the staged ones too (the host attribute emulation doesn't follow cp).
for b in Sotoportego sotoportego_server sotoportego_cli; do
	case $b in
		Sotoportego) r=gui ;;
		sotoportego_server) r=server ;;
		sotoportego_cli) r=cli ;;
	esac
	"$TOOLS/resattr/resattr" -O -o "$STAGE/apps/Sotoportego/$b" "$OBJ/$r.rsrc"
done

# The translations. English is in the program itself.
catalogs() {
	local keys_dir=src/$1/locales out=$STAGE/data/locale/catalogs/$2 keys lang
	mkdir -p "$out"
	for keys in "$keys_dir"/*.catkeys; do
		lang=$(basename "$keys" .catkeys)
		[ "$lang" = en ] && continue
		if ! cmp -s <(tail -n +2 "$keys_dir/en.catkeys" | cut -f 1-3 | sort) \
				<(tail -n +2 "$keys" | cut -f 1-3 | sort); then
			echo "error: $keys and en.catkeys have different texts" >&2
			exit 1
		fi
		LD_LIBRARY_PATH=$LOCALE_GEN/objects/linux/lib "$LINKCATKEYS" \
			-l "$lang" -s "$2" -o "$out/$lang.catalog" "$keys"
	done
}
catalogs gui x-vnd.VePro-Sotoportego
catalogs server x-vnd.VePro-SotoportegoServer
chmod -R u=rwX,go=rX "$STAGE/data"

find "$STAGE/data" -printf '%i\n' | while read -r inode; do
	rm -rf "$HOST_GEN/attributes/$inode"
done

mkdir -p "$STAGE/bin"
chmod 755 "$STAGE/bin"
ln -s ../apps/Sotoportego/sotoportego_cli "$STAGE/bin/sotoportego_cli"

# Deskbar's Applications menu lists the links packages put in
# data/deskbar/menu/Applications; without one the app is installed but
# missing from the menu.
mkdir -p "$STAGE/data/deskbar/menu/Applications"
chmod 755 "$STAGE/data" "$STAGE/data/deskbar" "$STAGE/data/deskbar/menu" \
	"$STAGE/data/deskbar/menu/Applications"
ln -s ../../../../apps/Sotoportego/Sotoportego \
	"$STAGE/data/deskbar/menu/Applications/Sotoportego"

sed "s/@ARCH@/$PKG_ARCH/" packaging/sotoportego.PackageInfo > "$STAGE/.PackageInfo"
if [ "$ARCH" = x86 ]; then
	# On the hybrid, the libraries our x86 binaries load are the secondary
	# architecture's: depend on those, not on the gcc2 primaries. Without
	# this pkgman reports "package ... is not installable".
	sed -i \
		-e 's/^\(\s*\)lib:libcrypto\(\s\)/\1lib:libcrypto_x86\2/' \
		-e 's/^\(\s*\)haiku >= \(.*\)$/\1haiku >= \2\n\1haiku_x86\n\1gcc_x86_syslibs/' \
		"$STAGE/.PackageInfo"
fi

if [ "$ARCH" = riscv64 ] || [ "$ARCH" = arm ]; then
	# HaikuPorts has no openvpn for riscv64 or arm: requiring it would make
	# the package uninstallable. WireGuard and Tailscale run in-process and don't
	# need it; an OpenVPN profile reports "could not start openvpn" until an
	# openvpn binary is installed.
	sed -i '/^\s*cmd:openvpn\s*$/d' "$STAGE/.PackageInfo"
fi

mkdir -p "$ROOT/dist"
OUT="$ROOT/dist/sotoportego-$VERSION-$PKG_ARCH.hpkg"
rm -f "$OUT"
(cd "$STAGE" && "$TOOLS/package/package" create -C . "$OUT" > /dev/null)

# The registrar takes a program for another one when its signature is wrong.
# The list has only the size of an attribute, but the three differ in length.
sizes=$("$TOOLS/package/package" list -a "$OUT" | awk '
	/^ *(sotoportego_server|sotoportego_cli|Sotoportego) +[1-9]/ { file = $1 }
	/BEOS:APP_SIG/ { print file, $2 }' | sort)
if [ "$sizes" != "$(printf '%s\n' "Sotoportego 36" "sotoportego_cli 39" \
		"sotoportego_server 42" | sort)" ]; then
	echo "error: wrong application signatures in the package:" $sizes >&2
	rm -f "$OUT"
	exit 1
fi
echo "$OUT"
