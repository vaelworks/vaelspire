#!/usr/bin/env bash
# Unified, hardened Linux cross-compiler for Blood v0.0.19 binaries.
#
# Supports all 6 release targets from a single Linux (x86_64) build host:
#   linux-amd64   -> x86_64-unknown-linux-gnu   (parallel clang -c + zig cc -target x86_64-linux-gnu.2.28 -pie -s)
#   linux-arm64   -> aarch64-unknown-linux-gnu  (parallel clang -c + zig cc -target aarch64-linux-gnu.2.28 -pie -s)
#   macos-arm64   -> aarch64-apple-darwin       (llvm-link + clang -c + zig cc -target aarch64-macos)
#   macos-amd64   -> x86_64-apple-darwin        (llvm-link + clang -c + zig cc -target x86_64-macos)
#   windows-amd64 -> x86_64-pc-windows-msvc     (parallel clang -c + lld-link + xwin)
#   windows-arm64 -> aarch64-pc-windows-msvc    (parallel clang -c + lld-link + xwin)
#
# Usage:
#   ./eng/build-target.sh <slug> <entry> <output-path>
#
# Environment:
#   XWIN_DIR       Path to splatted xwin sysroot (required for windows-* targets)
#   GLIBC_FLOOR    Minimum glibc version for Linux targets (default: 2.28)
set -euo pipefail

if [ "$#" -ne 3 ]; then
  echo "usage: $0 <linux-amd64|linux-arm64|macos-arm64|macos-amd64|windows-amd64|windows-arm64> <entry> <output-path>" >&2
  exit 2
fi

SLUG="$1"
ENTRY="$2"
OUT="$3"
GLIBC_FLOOR="${GLIBC_FLOOR:-2.28}"
MACOS_MIN_VERSION="${MACOS_MIN_VERSION:-14.0}"

# Portable ISA baseline across all 6 targets (avoids host-specific AVX2 / v8.2a / apple-m1).
export BLOOD_CPU=generic

case "$SLUG" in
  linux-amd64)
    TRIPLE="x86_64-unknown-linux-gnu"
    OS_KIND="linux"
    ZIG_TARGET="x86_64-linux-gnu.${GLIBC_FLOOR}"
    EXPECT_FILE="ELF 64-bit LSB pie executable, x86-64"
    ;;
  linux-arm64)
    TRIPLE="aarch64-unknown-linux-gnu"
    OS_KIND="linux"
    ZIG_TARGET="aarch64-linux-gnu.${GLIBC_FLOOR}"
    EXPECT_FILE="ELF 64-bit LSB pie executable, ARM aarch64"
    ;;
  macos-arm64)
    TRIPLE="aarch64-apple-darwin"
    OS_KIND="macos"
    CLANG_MACOS_TARGET="arm64-apple-macosx${MACOS_MIN_VERSION}"
    ZIG_TARGET="aarch64-macos.${MACOS_MIN_VERSION}"
    EXPECT_FILE="Mach-O 64-bit arm64 executable"
    ;;
  macos-amd64)
    TRIPLE="x86_64-apple-darwin"
    OS_KIND="macos"
    CLANG_MACOS_TARGET="x86_64-apple-macosx${MACOS_MIN_VERSION}"
    ZIG_TARGET="x86_64-macos.${MACOS_MIN_VERSION}"
    EXPECT_FILE="Mach-O 64-bit x86_64 executable"
    ;;
  windows-amd64)
    TRIPLE="x86_64-pc-windows-msvc"
    OS_KIND="windows"
    XWIN_ARCH="x86_64"
    EXPECT_MACHINE="0x8664"
    ;;
  windows-arm64)
    TRIPLE="aarch64-pc-windows-msvc"
    OS_KIND="windows"
    XWIN_ARCH="aarch64"
    EXPECT_MACHINE="0xAA64"
    ;;
  *)
    echo "ERROR: unsupported target slug '$SLUG'" >&2
    exit 2
    ;;
esac

if [ "$OS_KIND" = "windows" ]; then
  if [ -z "${XWIN_DIR:-}" ] || [ ! -d "$XWIN_DIR/crt/lib/$XWIN_ARCH" ]; then
    echo "ERROR: XWIN_DIR must point to a splatted xwin sysroot containing crt/lib/$XWIN_ARCH" >&2
    exit 1
  fi
fi

TMPDIR_WORK="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_WORK"' EXIT
mkdir -p "$(dirname "$OUT")" "$TMPDIR_WORK/obj"

echo "==> [$SLUG] emitting IR for $ENTRY ($TRIPLE, BLOOD_CPU=$BLOOD_CPU)"
blood build "$ENTRY" --emit ir --target "$TRIPLE" -o "$TMPDIR_WORK/ir"

MANIFEST="$TMPDIR_WORK/ir/MANIFEST.txt"
if [ ! -f "$MANIFEST" ]; then
  echo "ERROR: missing $MANIFEST after blood build --emit ir" >&2
  exit 1
fi

# Fail closed if any C FFI sources appear in MANIFEST.txt until cross-C compilation is wired.
if grep -q '^native-src:' "$MANIFEST"; then
  echo "ERROR: MANIFEST.txt contains native-src C FFI entries; cross-C compilation is not yet wired in eng/build-target.sh" >&2
  grep '^native-src:' "$MANIFEST" >&2
  exit 1
fi

# Verify all non-empty target datalayout declarations across shards agree.
layouts="$(grep -h '^target datalayout = ' "$TMPDIR_WORK/ir"/*.ll | sort -u || true)"
layout_count="$(printf '%s\n' "$layouts" | sed '/^$/d' | wc -l)"
if [ "$layout_count" -ne 1 ]; then
  echo "ERROR: expected exactly 1 unique non-empty target datalayout across IR shards, found $layout_count:" >&2
  printf '%s\n' "$layouts" >&2
  exit 1
fi

# Extract Blood's exact MANIFEST.txt cflags.
CFLAGS_RAW="$(sed -n 's/^cflags: //p' "$MANIFEST")"
read -r -a MANIFEST_CFLAGS <<< "$CFLAGS_RAW"

JOBS="$(nproc 2>/dev/null || echo 4)"

if [ "$OS_KIND" = "macos" ]; then
  # Merge shards with llvm-link (explicitly ordering 0000-* first so 0021-rt.ll inherits
  # the exact target datalayout) to avoid Mach-O x86_64 cross-shard subtraction relocations.
  FIRST_SHARD="$(ls "$TMPDIR_WORK/ir"/0000-*.ll | head -n 1)"
  OTHER_SHARDS=()
  for f in "$TMPDIR_WORK/ir"/*.ll; do
    if [ "$f" != "$FIRST_SHARD" ]; then
      OTHER_SHARDS+=("$f")
    fi
  done
  llvm-link "$FIRST_SHARD" "${OTHER_SHARDS[@]}" -o "$TMPDIR_WORK/merged.bc"
  MACOS_CFLAGS=()
  for f in "${MANIFEST_CFLAGS[@]}"; do
    case "$f" in
      --target=*) MACOS_CFLAGS+=("--target=${CLANG_MACOS_TARGET}") ;;
      *) MACOS_CFLAGS+=("$f") ;;
    esac
  done
  clang -c "${MACOS_CFLAGS[@]}" -O2 "$TMPDIR_WORK/merged.bc" -o "$TMPDIR_WORK/obj/merged.o"
  zig cc -target "$ZIG_TARGET" -Wl,-stack_size,0x2000000 "$TMPDIR_WORK/obj/merged.o" -o "$OUT"
  file "$OUT" | tee "$TMPDIR_WORK/file.txt"
  grep -qi "$EXPECT_FILE" "$TMPDIR_WORK/file.txt"
elif [ "$OS_KIND" = "linux" ]; then
  # Compile shards in parallel with clang -c (preserving MANIFEST.txt flags + -fPIC).
  export TMPDIR_WORK
  printf '%s\0' "$TMPDIR_WORK/ir"/*.ll | xargs -0 -I{} -P "$JOBS" \
    bash -c 'src="$1"; shift; base="$(basename "$src" .ll)"; clang -c -fPIC "$@" "$src" -o "$TMPDIR_WORK/obj/$base.o"' _ {} "${MANIFEST_CFLAGS[@]}"
  zig cc -target "$ZIG_TARGET" -fPIC -pie -s -Wl,--gc-sections "$TMPDIR_WORK/obj"/*.o -o "$OUT" -lpthread -ldl -lm
  file "$OUT" | tee "$TMPDIR_WORK/file.txt"
  grep -qi "$EXPECT_FILE" "$TMPDIR_WORK/file.txt"
  # Verify glibc floor and absence of GLIBC_ABI_DT_RELR.
  readelf --version-info "$OUT" > "$TMPDIR_WORK/ver.txt"
  if grep -q 'GLIBC_ABI_DT_RELR' "$TMPDIR_WORK/ver.txt"; then
    echo "ERROR: $OUT depends on GLIBC_ABI_DT_RELR (breaks glibc < 2.36)" >&2
    exit 1
  fi
  max_glibc="$(grep -oE 'GLIBC_[0-9]+\.[0-9]+' "$TMPDIR_WORK/ver.txt" | sort -uV | tail -n 1 || true)"
  echo "==> [$SLUG] max glibc symbol version: ${max_glibc:-none}"
  if [ -n "$max_glibc" ]; then
    ver_num="${max_glibc#GLIBC_}"
    if [ "$(printf '%s\n%s\n' "$GLIBC_FLOOR" "$ver_num" | sort -V | tail -n 1)" != "$GLIBC_FLOOR" ]; then
      echo "ERROR: $OUT requires $max_glibc > declared floor GLIBC_$GLIBC_FLOOR" >&2
      exit 1
    fi
  fi
elif [ "$OS_KIND" = "windows" ]; then
  # Compile shards in parallel with clang -c (preserving MANIFEST.txt flags including -fms-runtime-lib=dll).
  export TMPDIR_WORK
  printf '%s\0' "$TMPDIR_WORK/ir"/*.ll | xargs -0 -I{} -P "$JOBS" \
    bash -c 'src="$1"; shift; base="$(basename "$src" .ll)"; clang -c "$@" "$src" -o "$TMPDIR_WORK/obj/$base.obj"' _ {} "${MANIFEST_CFLAGS[@]}"
  printf '"%s"\n' "$TMPDIR_WORK/obj"/*.obj > "$TMPDIR_WORK/objects.rsp"
  lld-link \
    "/OUT:$OUT" \
    /Brepro \
    /NODEFAULTLIB:libcmt \
    /STACK:8388608 \
    /OPT:REF \
    /OPT:SAFEICF \
    /DEBUG:NONE \
    "/LIBPATH:$XWIN_DIR/crt/lib/$XWIN_ARCH" \
    "/LIBPATH:$XWIN_DIR/sdk/lib/um/$XWIN_ARCH" \
    "/LIBPATH:$XWIN_DIR/sdk/lib/ucrt/$XWIN_ARCH" \
    "@$TMPDIR_WORK/objects.rsp" \
    kernel32.lib \
    synchronization.lib \
    bcrypt.lib \
    ws2_32.lib \
    legacy_stdio_definitions.lib \
    msvcrt.lib \
    ucrt.lib \
    vcruntime.lib
  file "$OUT"
  llvm-readobj --file-headers "$OUT" | tee "$TMPDIR_WORK/pe.txt" | grep -q "$EXPECT_MACHINE"
  echo "==> [$SLUG] verified PE machine $EXPECT_MACHINE"
fi

echo "==> [$SLUG] OK -> $OUT"
