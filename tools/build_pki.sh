#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
cd "$(dirname "$0")/.."
if [[ $(uname -sm) != "Linux x86_64" ]]; then
    echo "This build requires Linux x86-64." >&2
    exit 1
fi
: "${BHASH_COMPILER_JAR:?Set BHASH_COMPILER_JAR to the Bhash compiler JAR}"
mkdir -p build
sources=$(cat src/library_sources.txt src/pki_sources.txt | paste -sd, -)
java -Dfile.encoding=UTF-8 --class-path "$BHASH_COMPILER_JAR" tools/EmitStatic.java \
    "$sources" src/pki_exports.txt build/bhash-openssl.ll
clang-18 --target=x86_64-unknown-linux-gnu -O2 -mllvm -disable-loop-idiom-all \
    -c build/bhash-openssl.ll -o build/bhash-openssl.o
clang-18 --target=x86_64-unknown-linux-gnu -nostdlib -static \
    tools/pki_start.S tools/linux_syscall.S build/bhash-openssl.o -o build/bhash-openssl
nm --undefined-only build/bhash-openssl > build/pki-imports.txt
test ! -s build/pki-imports.txt
