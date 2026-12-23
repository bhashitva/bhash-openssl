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
sources=src/memory.bhash,src/bio.bhash,src/bio_tcp.bhash,src/tcp.bhash,src/tls_hash.bhash
sources+=,src/pem.bhash,src/rsa_verify.bhash,src/x509_der.bhash,src/x509_verify.bhash
sources+=,src/pki_rsa.bhash,src/pki_der.bhash,src/pki_io.bhash,src/pki_cli.bhash,src/pki_x509.bhash
sources+=,src/pki_policy.bhash,src/pki_commands.bhash,src/pki_crl.bhash
sources+=,src/pki_ca.bhash,src/pki_pfx_crypto.bhash,src/pki_pfx_certs.bhash,src/pki_pfx.bhash
sources+=,src/pki_p256.bhash,src/pki_chain.bhash
sources+=,src/pki_name_hash.bhash,src/pki_trust.bhash
java -Dfile.encoding=UTF-8 --class-path "$BHASH_COMPILER_JAR" tools/EmitStatic.java \
    "$sources" src/pki_exports.txt build/bhash-openssl.ll
clang-18 --target=x86_64-unknown-linux-gnu -O2 -mllvm -disable-loop-idiom-all \
    -c build/bhash-openssl.ll -o build/bhash-openssl.o
clang-18 --target=x86_64-unknown-linux-gnu -nostdlib -static \
    tools/pki_start.S tools/linux_syscall.S build/bhash-openssl.o -o build/bhash-openssl
nm --undefined-only build/bhash-openssl > build/pki-imports.txt
test ! -s build/pki-imports.txt
