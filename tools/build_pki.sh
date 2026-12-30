#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
cd "$(dirname "$0")/.."
source tools/linux_target.sh
: "${BHASH_COMPILER_JAR:?Set BHASH_COMPILER_JAR to the Bhash compiler JAR}"
mkdir -p build
sources=$(cat src/library_sources.txt src/pki_sources.txt | paste -sd, -)
java -Dfile.encoding=UTF-8 --class-path "$BHASH_COMPILER_JAR" tools/EmitStatic.java \
    "$sources" src/pki_exports.txt build/bhash-openssl.ll
compile_linux_core build/bhash-openssl.ll build/bhash-openssl.o
clang-18 --target="$linux_target" -nostdlib -static \
    tools/pki_start.S tools/linux_syscall.S build/bhash-openssl.o -o build/bhash-openssl
nm --undefined-only build/bhash-openssl > build/pki-imports.txt
test ! -s build/pki-imports.txt
