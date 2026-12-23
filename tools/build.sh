#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
cd "$(dirname "$0")/.."

if [[ $(uname -sm) != "Linux x86_64" ]]; then
    echo "This build requires Linux x86-64." >&2
    exit 1
fi
: "${BHASH_COMPILER_JAR:?Set BHASH_COMPILER_JAR to the Bhash 0.33.1 compiler JAR}"
mkdir -p build
sources=src/memory.bhash,src/bio.bhash,src/bio_tcp.bhash,src/tcp.bhash,src/pem.bhash,src/tls_hash.bhash,src/tls_curve.bhash,src/tls_aead.bhash
sources+=,src/rsa_verify.bhash,src/x509_der.bhash,src/x509_verify.bhash,src/tls_x509.bhash
sources+=,src/tls_client.bhash,src/tls_app.bhash,src/tls_session.bhash,src/tls_early.bhash,src/tls_server.bhash
sources+=,src/sha512.bhash,src/ed25519.bhash,src/tls_server_x509.bhash
sources+=,src/tls_server_session.bhash,src/tls_server_early.bhash,src/tls_server_mtls.bhash
sources+=,src/tls_server_stateless.bhash
sources+=,src/tls_server_ticket_store.bhash
sources+=,src/tls_server_replay_store.bhash
sources+=,src/tls_server_pha.bhash
sources+=,src/tls_server_retry.bhash,src/tls_server_cookie.bhash
sources+=,src/tls_client_retry.bhash
sources+=,src/epoll.bhash,src/epoll_timeouts.bhash,src/epoll_drain.bhash
java -Dfile.encoding=UTF-8 --class-path "$BHASH_COMPILER_JAR" tools/EmitStatic.java \
    "$sources" src/exports.txt build/bhashopenssl.ll
clang-18 --target=x86_64-unknown-linux-gnu -O2 -fPIC -mllvm -disable-loop-idiom-all \
    -c build/bhashopenssl.ll -o build/bhashopenssl-core.o
clang-18 --target=x86_64-unknown-linux-gnu -c tools/linux_syscall.S -o build/linux-syscall.o
ld -r build/bhashopenssl-core.o build/linux-syscall.o -o build/bhashopenssl.o
objcopy --localize-symbol=bhash_linux_syscall build/bhashopenssl.o

nm --undefined-only --format=posix build/bhashopenssl.o | awk '{print $1}' | sort -u > build/imports.txt
if [[ -s build/imports.txt ]]; then
    echo "Unexpected external dependency" >&2
    cat build/imports.txt >&2
    exit 1
fi
awk '/^bhash_/{print $1}' src/exports.txt | sort > build/expected-exports.txt
nm --defined-only --extern-only --format=posix build/bhashopenssl.o |
    awk '{print $1}' | sort > build/exports.txt
diff -u build/expected-exports.txt build/exports.txt
archive_stage=$(mktemp -d build/.archive.XXXXXXXX)
trap 'rm -f -- "$archive_stage/libbhashopenssl.a"; rmdir -- "$archive_stage"' EXIT
ar rcsD "$archive_stage/libbhashopenssl.a" build/bhashopenssl.o
mv -fT "$archive_stage/libbhashopenssl.a" build/libbhashopenssl.a
