#!/bin/sh
# Build the Mega server image from this checkout.
#
#   deploy/build-image.sh [linux/amd64|linux/arm64] [image.tar]
#
# The release binaries are built for the target platform inside the official Rust image,
# then packaged by docker/Dockerfile: the same s6-supervised image as upstream's, running
# hbbs and hbbr in one container. With a second argument the image is also saved with
# `docker save`, for a server that cannot pull images (load it there with `docker load`).
#
# Needs Docker and, when the target is not the host's own architecture, emulation
# (Docker Desktop has it; on Linux: `docker run --privileged --rm tonistiigi/binfmt
# --install all`). Building under emulation takes a while.
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
PLATFORM=${1:-linux/amd64}
case "$PLATFORM" in
linux/amd64) TRIPLE=x86_64-unknown-linux-gnu S6_ARCH=x86_64 ;;
linux/arm64) TRIPLE=aarch64-unknown-linux-gnu S6_ARCH=aarch64 ;;
*)
	echo "unsupported platform: $PLATFORM (linux/amd64 or linux/arm64)" >&2
	exit 2
	;;
esac
VERSION=$(sed -n 's/^version = "\(.*\)"/\1/p' "$ROOT/Cargo.toml")
IMAGE=rustdesk-server-mega:${TAG:-$VERSION}

echo "building $TRIPLE release binaries"
docker run --rm --platform "$PLATFORM" -v "$ROOT:/work" -w /work \
	rust:1-bookworm cargo build --release --locked --target "$TRIPLE"

BIN="$ROOT/docker/rootfs/usr/bin"
mkdir -p "$BIN"
cp "$ROOT/target/$TRIPLE/release/hbbs" "$ROOT/target/$TRIPLE/release/hbbr" \
	"$ROOT/target/$TRIPLE/release/rustdesk-utils" "$BIN/"
chmod a+x "$BIN"/hbbs "$BIN"/hbbr "$BIN"/rustdesk-utils

echo "building $IMAGE"
docker build --platform "$PLATFORM" --build-arg "S6_ARCH=$S6_ARCH" -t "$IMAGE" "$ROOT/docker"
rm -f "$BIN"/hbbs "$BIN"/hbbr "$BIN"/rustdesk-utils

if [ $# -ge 2 ]; then
	docker save -o "$2" "$IMAGE"
	echo "saved $IMAGE to $2"
fi
echo "built $IMAGE"
