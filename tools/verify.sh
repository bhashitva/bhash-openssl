#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
cd "$(dirname "$0")/.."
: "${OPENSSL_REFERENCE:?Set OPENSSL_REFERENCE to a configured OpenSSL 3.5 tree with libcrypto.a}"
bash tools/build.sh
# Only the reference test needs access to the QUIC CRYPTO stream buffers.
cat src/exports.txt tests/quic_tls_exports.txt > build/quic_tls_exports.txt
java -Dfile.encoding=UTF-8 --class-path "$BHASH_COMPILER_JAR" tools/EmitStatic.java \
    "$(paste -sd, src/library_sources.txt),tests/quic_tls_adapter.bhash" build/quic_tls_exports.txt build/quic_tls.ll
clang-18 --target=x86_64-unknown-linux-gnu -O2 -fPIC -mllvm -disable-loop-idiom-all \
    -c build/quic_tls.ll -o build/quic_tls.o
cc -std=c17 -Wall -Wextra -Werror -I"$OPENSSL_REFERENCE/include" -Iinclude tests/quic_tls_reference.c \
    build/quic_tls.o build/linux-syscall.o "$OPENSSL_REFERENCE/libssl.a" "$OPENSSL_REFERENCE/libcrypto.a" \
    -pthread -ldl -o build/quic-tls-reference
cc -std=c17 -Wall -Wextra -Werror -Iinclude tests/dtls12.c build/libbhashopenssl.a -o build/dtls12
cc -std=c17 -Wall -Wextra -Werror -Icompat/include -Iinclude tests/dtls_compat.c \
    build/libbhashopenssl_compat.a -o build/dtls-compat
cc -std=c17 -Wall -Wextra -Werror -I"$OPENSSL_REFERENCE/include" tests/dtls_compat.c \
    "$OPENSSL_REFERENCE/libssl.a" "$OPENSSL_REFERENCE/libcrypto.a" -pthread -ldl -o build/dtls-compat-reference
cc -std=c17 -Wall -Wextra -Werror -Iinclude tests/quic.c build/libbhashopenssl.a -o build/quic
cc -std=c17 -Wall -Wextra -Werror -Icompat/include -Iinclude tests/quic_compat.c \
    build/libbhashopenssl_compat.a -o build/quic-compat
cc -std=c17 -Wall -Wextra -Werror -DBHASH_REFERENCE -I"$OPENSSL_REFERENCE/include" tests/quic_compat.c \
    "$OPENSSL_REFERENCE/libssl.a" "$OPENSSL_REFERENCE/libcrypto.a" -pthread -ldl -o build/quic-compat-reference
cc -std=c17 -Wall -Wextra -Werror -I"$OPENSSL_REFERENCE/include" tests/quic_reference.c \
    "$OPENSSL_REFERENCE/libssl.a" "$OPENSSL_REFERENCE/libcrypto.a" -pthread -ldl -o build/quic-reference
cc -std=c17 -Wall -Wextra -Werror -Icompat/include -Iinclude tests/openssl_compat.c tests/openssl_compat_tcp.c \
    build/libbhashopenssl_compat.a -o build/compat
cc -std=c17 -Wall -Wextra -Werror -I"$OPENSSL_REFERENCE/include" -Iinclude \
    tests/openssl_compat.c tests/openssl_compat_tcp.c build/libbhashopenssl.a \
    "$OPENSSL_REFERENCE/libssl.a" "$OPENSSL_REFERENCE/libcrypto.a" -pthread -ldl -o build/compat-reference
cc -std=c17 -Wall -Wextra -Werror -Icompat/include -Iinclude tests/tls13_controls.c tests/openssl_compat_tcp.c \
    build/libbhashopenssl_compat.a -o build/tls13-controls
cc -std=c17 -Wall -Wextra -Werror -I"$OPENSSL_REFERENCE/include" -Iinclude \
    tests/tls13_controls.c tests/openssl_compat_tcp.c build/libbhashopenssl.a \
    "$OPENSSL_REFERENCE/libssl.a" "$OPENSSL_REFERENCE/libcrypto.a" -pthread -ldl -o build/tls13-controls-reference
for algorithm in mlkem mldsa slh_dsa aead cbc hmac kdf rand rsa ec ed25519 x25519 pkcs8 sha3 shake libctx; do
    cc -std=c17 -Wall -Wextra -Werror -Icompat/include -Iinclude "tests/evp_$algorithm.c" \
        build/libbhashopenssl_compat.a -o "build/evp-$algorithm"
    cc -std=c17 -Wall -Wextra -Werror -I"$OPENSSL_REFERENCE/include" "tests/evp_$algorithm.c" \
        "$OPENSSL_REFERENCE/libcrypto.a" -pthread -ldl -o "build/evp-$algorithm-reference"
done

# Use the original library core with a test-only syscall boundary.
cc -std=c17 -Wall -Wextra -Werror -Icompat/include tests/rand_failure.c \
    build/bhashopenssl-core.o build/libbhashopenssl_compat.a -o build/rand-failure
timeout 15s build/rand-failure

cc -std=c17 -Wall -Wextra -Werror -ffreestanding -fno-stack-protector -fno-pie \
    -nostdlib -static -no-pie -Iinclude tests/smoke.c tests/smoke_start.S build/libbhashopenssl.a \
    -Wl,-Map,build/smoke.map -o build/smoke
timeout 15s build/smoke
readelf -h build/bhashopenssl.o > build/elf-header.txt
grep -E 'Machine:.*X86-64' build/elf-header.txt
nm --undefined-only --format=posix -A build/libbhashopenssl.a > build/archive-imports.txt
nm --undefined-only --format=posix build/smoke > build/smoke-imports.txt
if [[ -s build/archive-imports.txt || -s build/smoke-imports.txt ]]; then
    echo "Unexpected undefined symbols in the archive or freestanding smoke executable" >&2
    cat build/archive-imports.txt build/smoke-imports.txt >&2
    exit 1
fi
readelf -W -l build/smoke > build/smoke-program-headers.txt
readelf -d build/smoke > build/smoke-dynamic.txt
if grep -Eq '^[[:space:]]+(INTERP|DYNAMIC)[[:space:]]' build/smoke-program-headers.txt ||
    grep -q '(NEEDED)' build/smoke-dynamic.txt; then
    echo "Unexpected ELF interpreter or dynamic dependency" >&2
    exit 1
fi
echo "Archive and freestanding smoke executable have zero undefined symbols"
echo "Freestanding smoke executable has no ELF interpreter or DT_NEEDED entries"

cc -std=c17 -Wall -Wextra -Werror -Iinclude -I"$OPENSSL_REFERENCE/include" \
    tests/differential.c build/libbhashopenssl.a "$OPENSSL_REFERENCE/libcrypto.a" \
    -pthread -ldl -o build/differential
build/differential

cc -std=c17 -Wall -Wextra -Werror -Iinclude -I"$OPENSSL_REFERENCE/include" \
    tests/tls13.c build/libbhashopenssl.a "$OPENSSL_REFERENCE/libssl.a" \
    "$OPENSSL_REFERENCE/libcrypto.a" -pthread -ldl -o build/tls13-native
build/tls13-native --native

# The full suite wraps the raw syscall boundary for deterministic clocks and
# fault injection, using the same compiled Bhash and syscall bridge objects.
cc -std=c17 -Wall -Wextra -Werror -DBHASH_TEST_WRAP_SYSCALL -Iinclude -I"$OPENSSL_REFERENCE/include" \
    tests/tls13.c build/bhashopenssl-core.o build/linux-syscall.o "$OPENSSL_REFERENCE/libssl.a" \
    "$OPENSSL_REFERENCE/libcrypto.a" -Wl,--wrap=bhash_linux_syscall -pthread -ldl -o build/tls13
build/tls13
