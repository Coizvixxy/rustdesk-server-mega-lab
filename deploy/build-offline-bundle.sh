#!/bin/sh
# Build the offline installer bundle of RustDesk Mega, for linux/amd64 and linux/arm64.
#
#   deploy/build-offline-bundle.sh [output.tar.gz]
#
# Needs on the build machine (not the server): Rust with the targets
# x86_64-unknown-linux-musl and aarch64-unknown-linux-musl (`rustup target add ...`),
# cargo-zigbuild and zig (they are the C cross compiler), python3, curl and make. Docker
# is not needed: deploy/make-image.py writes the loadable image directly.
# The network is needed for what deploy/offline/fetch-deps.py pins, the first time only;
# later builds take everything from dist/cache.
#
#   SKIP_BUILD=1     keep the binaries already in target/ (packaging only)
#   ARCHES=amd64     build only these (default: amd64,arm64)
#   DIST=dir         work directory (default: dist/, which git ignores)
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
DIST=${DIST:-"$ROOT/dist"}
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml")
OUT=${1:-$DIST/rustdesk-mega-$VERSION-offline.tar.gz}
ARCHES=${ARCHES:-amd64,arm64}
export ARCHES

mkdir -p "$DIST/images"
python3 "$ROOT/deploy/offline/fetch-deps.py" --cache "$DIST/cache" --sysroot "$DIST/sysroot"

if [ "${SKIP_BUILD:-0}" != 1 ]; then
	command -v cargo-zigbuild >/dev/null 2>&1 || {
		echo "cargo-zigbuild is missing (https://github.com/rust-cross/cargo-zigbuild)" >&2
		exit 1
	}
	case "$ARCHES" in
	*amd64*) triple=x86_64-unknown-linux-musl; machine=x86_64 ;;
	*) triple=aarch64-unknown-linux-musl; machine=aarch64 ;;
	esac
	for triple in $(printf '%s\n' "$ARCHES" | tr ',' '\n' | sed 's/amd64/x86_64-unknown-linux-musl/; s/arm64/aarch64-unknown-linux-musl/'); do
		machine=${triple%%-*}
		echo "==> cross build $triple"
		OPENSSL_DIR="$DIST/sysroot/$machine/usr" OPENSSL_NO_VENDOR=1 \
			cargo zigbuild --release --locked --target "$triple" --manifest-path "$ROOT/Cargo.toml"
		python3 "$ROOT/deploy/make-image.py" --repo "$ROOT" --target "$triple" --version "$VERSION" \
			--out "$DIST/images/rustdesk-server-mega-$VERSION-${machine/x86_64/amd64}.tar"
	done
fi

python3 "$ROOT/deploy/offline/bundle.py" --repo "$ROOT" --dist "$DIST" --out "$OUT" --version "$VERSION" --arch "$ARCHES"
echo "the server only needs the tarball: upload it, tar xzf, sudo ./install.sh"
