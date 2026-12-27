#!/bin/sh
# Builds an `ord` that needs nothing but the system's own libraries (NFR-03).
#   deploy/self-contained.sh [folder for the program]
#
# Linux: needs a C compiler, make, curl and the packages libsqlite3-dev, libssl-dev and
# libzstd-dev. The result runs on systems whose C library is at least as new as here.
# macOS: needs `brew install openssl@3 zstd`. SQLite and curl belong to the system.
# Windows: see the job `self-contained` in .github/workflows/ci.yml.
set -eu
cd "$(dirname "$0")/.."
out=${1:-dist}
target=${CARGO_TARGET_DIR:-target}
work=$target/self-contained
mkdir -p "$work" "$out"
work=$(cd "$work" && pwd)

if [ "$(uname)" = Darwin ]; then
    dirs="$(brew --prefix openssl@3)/lib $(brew --prefix zstd)/lib"
else
    # A distribution's libcurl brings two dozen other libraries. This one speaks HTTP only.
    v=8.24.0
    sum=879678355aba249bff88332d297dae28c606dbd435720faa52d166c2abf15ef4
    if [ ! -f "$work/curl/lib/libcurl.a" ]; then
        curl -fsSL -o "$work/curl.tar.gz" "https://github.com/curl/curl/releases/download/curl-$(echo $v | tr . _)/curl-$v.tar.gz"
        echo "$sum  $work/curl.tar.gz" | sha256sum -c -
        tar -xzf "$work/curl.tar.gz" -C "$work"
        (
            cd "$work/curl-$v"
            ./configure --quiet --prefix="$work/curl" --disable-shared --enable-static --with-openssl --with-pic \
                --without-zlib --without-brotli --without-zstd --without-libpsl --without-libidn2 --without-nghttp2 --without-libssh2 \
                --without-ca-bundle --without-ca-path --disable-docs --disable-manual --disable-ldap --disable-ldaps --disable-ftp \
                --disable-file --disable-dict --disable-gopher --disable-imap --disable-pop3 --disable-smtp --disable-smb --disable-rtsp \
                --disable-telnet --disable-tftp --disable-mqtt --disable-ipfs --disable-websockets
            make -s -j"$(getconf _NPROCESSORS_ONLN)"
            make -s install >/dev/null
        )
    fi
    dirs="$work/curl/lib $(dirname "$(cc -print-file-name=libcrypto.a)")"
fi

flags=${RUSTFLAGS:-}
for d in $dirs; do flags="$flags -L native=$d"; done
RUSTFLAGS="$flags" cargo build --release --locked -p ordinatio-cli --features self-contained --target-dir "$work"
cp "$work/release/ord" "$out/ord"

# Nothing may be missing on a computer that has only its system.
if [ "$(uname)" = Darwin ]; then
    bad=$(otool -L "$out/ord" | tail -n +2 | awk '{print $1}' | grep -Ev '^(/usr/lib|/System)/' || true)
else
    bad=$(ldd "$out/ord" | awk '{print $1}' | grep -Ev '(linux-vdso|ld-linux.*|libc|libm|libdl|libpthread|librt|libgcc_s)\.so' || true)
fi
if [ -n "$bad" ]; then
    echo "$out/ord still needs: $bad" >&2
    exit 1
fi
"$out/ord" --version
