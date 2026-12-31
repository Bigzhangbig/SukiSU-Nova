#!/system/bin/sh
# Build freestanding static arm64 sepolicy-diff (zero libc, direct Linux syscalls).
# Usage: sh build.sh [output_dir]   (default: directory containing this script)
set -eu

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
OUT_DIR="${1:-$SCRIPT_DIR}"
CC="${CC:-clang}"

mkdir -p "$OUT_DIR"
"$CC" --target=aarch64-linux-gnu -fuse-ld=lld -nostdlib -static -Os \
  -ffreestanding -fno-builtin -fno-stack-protector \
  "$SCRIPT_DIR/sepolicy_diff.c" -o "$OUT_DIR/sepolicy-diff"

echo "Built: $OUT_DIR/sepolicy-diff"
