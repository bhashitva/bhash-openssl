#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C
export OPENSSL_CONF=/dev/null
cd "$(dirname "$0")/.."

reference=$(readlink -f "$(command -v "${OPENSSL_CLI:-openssl}")")
version=$("$reference" version)
if [[ $version != 'OpenSSL 3.5.'* ]]; then
    echo "Set OPENSSL_CLI to an OpenSSL 3.5 executable. Found $version" >&2
    exit 1
fi
flip_byte() {
    local path=$1 offset=$2 previous
    previous=$(od -An -tu1 -j "$offset" -N 1 "$path")
    printf '%b' "\\0$(printf '%03o' "$((previous ^ 1))")" |
        dd of="$path" bs=1 seek="$offset" conv=notrunc status=none
}
bash tools/build_pki.sh
pki=$PWD/build/bhash-openssl
compat=$PWD/build/compat
dtls=$PWD/build/dtls12
dtls_compat=$PWD/build/dtls-compat
quic=$PWD/build/quic
quic_compat=$PWD/build/quic-compat
quic_reference=$PWD/build/quic-reference
quic_tls_reference=$PWD/build/quic-tls-reference
compat_reference=$PWD/build/compat-reference
controls=$PWD/build/tls13-controls
controls_reference=$PWD/build/tls13-controls-reference
kem=$PWD/build/evp-mlkem
kem_reference=$PWD/build/evp-mlkem-reference
dsa=$PWD/build/evp-mldsa
dsa_reference=$PWD/build/evp-mldsa-reference
slh=$PWD/build/evp-slh_dsa
slh_reference=$PWD/build/evp-slh_dsa-reference
x_evp=$PWD/build/evp-x25519
x_reference=$PWD/build/evp-x25519-reference
shake_evp=$PWD/build/evp-shake
shake_reference=$PWD/build/evp-shake-reference
libctx_evp=$PWD/build/evp-libctx
libctx_reference=$PWD/build/evp-libctx-reference
sha3_evp=$PWD/build/evp-sha3
sha3_reference=$PWD/build/evp-sha3-reference
pkcs8_evp=$PWD/build/evp-pkcs8
pkcs8_reference=$PWD/build/evp-pkcs8-reference
ed_evp=$PWD/build/evp-ed25519
ed_reference=$PWD/build/evp-ed25519-reference
ec_evp=$PWD/build/evp-ec
ec_reference=$PWD/build/evp-ec-reference
rsa_evp=$PWD/build/evp-rsa
rsa_reference=$PWD/build/evp-rsa-reference
rand=$PWD/build/evp-rand
rand_reference=$PWD/build/evp-rand-reference
kdf=$PWD/build/evp-kdf
kdf_reference=$PWD/build/evp-kdf-reference
hmac=$PWD/build/evp-hmac
hmac_reference=$PWD/build/evp-hmac-reference
cbc=$PWD/build/evp-cbc
cbc_reference=$PWD/build/evp-cbc-reference
gcm=$PWD/build/evp-aead
gcm_reference=$PWD/build/evp-aead-reference
gcm_fixture=$PWD/tests/enc_gcm.b64
cli_groups=$PWD/tools/verify_cli_groups.py
cli_pq=$PWD/tools/verify_cli_pq.py
cli_wide_keys=$PWD/tools/verify_cli_wide_keys.py
cli_ocsp=$PWD/tools/verify_cli_ocsp.py
cli_pkcs8=$PWD/tools/verify_cli_pkcs8.py
cli_mac=$PWD/tools/verify_cli_mac.py
cli_kdf=$PWD/tools/verify_cli_kdf.py
cli_list=$PWD/tools/verify_cli_list.py
cli_issuance=$PWD/tools/verify_cli_issuance.py
stage=$(mktemp -d)
trap 'rm -rf -- "$stage"' EXIT
(
    cd "$stage"
    umask 022
    # OpenSSL can decode the complete stream and reproduce its line wrapping.
    "$pki" rand -help | grep -q -e '-base64'
    "$pki" rand -out random-raw 1M
    test "$(stat -c %s random-raw)" = 1048576
    test "$(stat -c %a random-raw)" = 600
    "$pki" rand -out - 32 >random-stdout
    test "$(wc -c < random-stdout)" = 32
    for count in 1 2 3 47 48 49 24575 24576 24577 65537; do
        "$pki" rand -base64 "$count" >random-b64
        "$reference" base64 -d -in random-b64 -out random-decoded
        test "$(wc -c < random-decoded)" = "$count"
        "$reference" base64 -in random-decoded -out random-encoded
        cmp random-b64 random-encoded
    done
    "$pki" rand -hex -out random-hex 25K
    test "$(wc -c < random-hex)" = 51201
    test "$(wc -l < random-hex)" = 1
    grep -Eq '^[0-9a-f]+$' random-hex
    "$pki" rand -hex 32 >random-key
    "$pki" rand -hex 32 >random-key-two
    if cmp -s random-key random-key-two; then exit 1; fi
    "$reference" rand -hex 32 >reference-key
    for key in random-key reference-key; do
        grep -Eq '^[0-9a-f]{64}$' "$key"
        "$reference" enc -aes-256-ctr -K "$(cat "$key")" -iv 00000000000000000000000000000000 \
            -in random-stdout -out random-encrypted
        "$reference" enc -d -aes-256-ctr -K "$(cat "$key")" -iv 00000000000000000000000000000000 \
            -in random-encrypted -out random-decrypted
        cmp random-stdout random-decrypted
    done
    if cmp -s random-key reference-key; then exit 1; fi
    cp random-raw preserved-random
    if "$pki" rand -out random-raw 8; then exit 1; fi
    cmp random-raw preserved-random
    for count in '' 0 -1 1k 1KB 1.5M K 1T0 2305843009213693952 2097152T 18446744073709551616; do
        if "$pki" rand -out invalid-rand "$count"; then exit 1; fi
    done
    if "$pki" rand -out invalid-rand -hex -base64 32; then exit 1; fi
    if "$pki" rand -out invalid-rand 32 64; then exit 1; fi
    if "$pki" rand -out invalid-rand; then exit 1; fi
    test ! -e invalid-rand
    echo 'Linux rand passed OpenSSL Base64 and hex key interoperability, size and output protection checks'

    python3 "$cli_pq" "$pki" "$reference"
    python3 "$cli_wide_keys" "$pki" "$reference"

    # Verify each private key with OpenSSL and compare the public DER byte for byte.
    for algorithm in RSA EC ED25519; do
        echo "Linux key CLI testing $algorithm"
        options=()
        case "$algorithm" in
            RSA) options=(-pkeyopt rsa_keygen_bits:2048 -pkeyopt rsa_keygen_pubexp:65537) ;;
            EC) options=(-pkeyopt ec_paramgen_curve:P-256) ;;
        esac
        "$pki" genpkey -algorithm "$algorithm" "${options[@]}" -out "native-$algorithm.pem"
        test "$(stat -c %a "native-$algorithm.pem")" = 600
        "$reference" pkey -check -noout -in "native-$algorithm.pem"
        "$reference" pkey -in "native-$algorithm.pem" -pubout -outform DER -out "ref-$algorithm.spki"
        "$pki" pkey -in "native-$algorithm.pem" -check -pubout -outform DER -out "native-$algorithm.spki"
        cmp "native-$algorithm.spki" "ref-$algorithm.spki"
        "$pki" pkey -pubin -inform DER -pubcheck -out "public-$algorithm.pem" <"ref-$algorithm.spki"
        "$reference" pkey -pubin -in "public-$algorithm.pem" -pubcheck -noout
        "$pki" pkey -pubin -in "public-$algorithm.pem" -text_pub -noout >"public-$algorithm.txt"
        grep -q 'public key' "public-$algorithm.txt"
        if grep -qi 'private' "public-$algorithm.txt"; then exit 1; fi

        "$reference" genpkey -algorithm "$algorithm" "${options[@]}" -out "ref-$algorithm.pem"
        "$pki" pkey -in "ref-$algorithm.pem" -check -outform DER -out "converted-$algorithm.der"
        "$reference" pkcs8 -topk8 -nocrypt -in "ref-$algorithm.pem" -outform DER -out "ref-$algorithm.der"
        cmp "converted-$algorithm.der" "ref-$algorithm.der"
        "$pki" pkey -inform DER -in "ref-$algorithm.der" -out "converted-$algorithm.pem"
        "$reference" pkey -check -in "converted-$algorithm.pem" -noout
        if [[ $algorithm != ED25519 ]]; then
            "$pki" pkey -in "converted-$algorithm.pem" -traditional -out "legacy-$algorithm.pem"
            "$reference" pkey -in "legacy-$algorithm.pem" -check -noout
            "$pki" pkey -in "legacy-$algorithm.pem" -outform DER >"roundtrip-$algorithm.der"
            cmp "roundtrip-$algorithm.der" "ref-$algorithm.der"
        fi
        echo "Linux genpkey and pkey $algorithm passed OpenSSL private and public key interoperability"
    done
    python3 "$cli_pkcs8" "$pki" "$reference"
    "$pki" genpkey -algorithm ed25519 -outform DER | "$reference" pkey -inform DER -check -noout
    "$pki" pkey -in native-RSA.pem -text -noout | grep 'privateExponent'
    "$pki" pkey -in native-RSA.pem -text_pub -noout >public-view.txt
    if grep -qi private public-view.txt; then exit 1; fi
    cp ref-EC.der invalid-ec.der
    flip_byte invalid-ec.der 137
    cp ref-RSA.der invalid-rsa.der
    flip_byte invalid-rsa.der "$(($(wc -c < invalid-rsa.der) - 1))"
    if "$pki" pkey -inform DER -in invalid-rsa.der -check -out rejected.pem; then exit 1; fi
    cp ref-ED25519.spki invalid-ed.der
    printf '\001' | dd of=invalid-ed.der bs=1 seek=12 conv=notrunc status=none
    dd if=/dev/zero of=invalid-ed.der bs=1 seek=13 count=31 conv=notrunc status=none
    if "$pki" pkey -pubin -inform DER -in invalid-ed.der -pubcheck -out rejected.pem; then exit 1; fi
    if "$pki" pkey -inform DER -in invalid-ec.der -check -out rejected.pem; then exit 1; fi
    if "$pki" pkey -in native-RSA.pem -pubin -out rejected.pem; then exit 1; fi
    if "$pki" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-384 -out rejected.pem; then exit 1; fi
    if "$pki" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:1024 -out rejected.pem; then exit 1; fi
    test ! -e rejected.pem
    if "$pki" genpkey -algorithm ED25519 -out native-EC.pem; then exit 1; fi
    "$pki" pkey -in native-EC.pem -pubout -outform DER >preserved.spki
    cmp preserved.spki ref-EC.spki
    echo 'Linux key CLI rejected invalid points, mismatched key types and unsupported parameters'

    # Compare both the binary values and the complete OpenSSL text format.
    : >digest-empty
    printf 'abc' >digest-abc
    dd if=/dev/urandom of=digest-large bs=32768 count=3 status=none
    printf '\0tail' >>digest-large
    "$pki" dgst <digest-abc >digest-default
    "$reference" dgst <digest-abc >digest-openssl
    diff -u digest-openssl digest-default
    "$pki" dgst digest-abc >digest-default
    "$reference" dgst digest-abc >digest-openssl
    diff -u digest-openssl digest-default
    "$pki" dgst -sha256 -sign native-RSA.pem -hex digest-large >digest-native
    "$reference" dgst -sha256 -sign native-RSA.pem -hex digest-large >digest-openssl
    diff -u digest-openssl digest-native
    "$pki" dgst -sha256 -mac HMAC -macopt 'key:test key' digest-large >digest-native
    "$reference" dgst -sha256 -hmac 'test key' digest-large >digest-openssl
    diff -u digest-openssl digest-native
    for alg in sha256 sha384 sha512; do
        for count in 0 55 56 63 64 111 112 127 128 32767 32768 32769; do
            head -c "$count" digest-large >digest-input
            "$pki" dgst "-$alg" -binary <digest-input >digest-native
            "$reference" dgst "-$alg" -binary <digest-input >digest-openssl
            cmp digest-native digest-openssl
        done
        for format in -hex -c -r -binary; do
            "$pki" dgst "-$alg" "$format" digest-empty digest-abc digest-large >digest-native
            "$reference" dgst "-$alg" "$format" digest-empty digest-abc digest-large >digest-openssl
            cmp digest-native digest-openssl
        done
        for key in 'test key' "$(printf '%0150d' 0)"; do
            "$pki" dgst "-$alg" -hmac "$key" digest-large >digest-native
            "$reference" dgst "-$alg" -hmac "$key" digest-large >digest-openssl
            cmp digest-native digest-openssl
        done
        "$pki" dgst "-$alg" -mac HMAC -macopt hexkey:000102ff -binary digest-large >digest-native
        "$reference" dgst "-$alg" -mac HMAC -macopt hexkey:000102ff -binary digest-large >digest-openssl
        cmp digest-native digest-openssl
        echo "Linux dgst $alg passed OpenSSL streaming, format and HMAC comparisons"
    done
    python3 "$cli_mac" "$pki" "$reference"
    python3 "$cli_kdf" "$pki" "$reference"
    python3 "$cli_list" "$pki" "$reference"
    python3 "$cli_issuance" "$pki" "$reference"
    for alg in RSA EC; do
        "$pki" dgst -sha256 -sign "native-$alg.pem" -out "native-$alg.sig" digest-large
        "$reference" dgst -sha256 -verify "public-$alg.pem" -signature "native-$alg.sig" digest-large
        "$reference" dgst -sha256 -sign "native-$alg.pem" -out "reference-$alg.sig" digest-large
        "$pki" dgst -sha256 -verify "public-$alg.pem" -signature "reference-$alg.sig" digest-large
        "$pki" dgst -prverify "native-$alg.pem" -signature "reference-$alg.sig" <digest-large
        "$pki" dgst -keyform DER -verify "ref-$alg.spki" -signature "reference-$alg.sig" digest-large
        if "$pki" dgst -verify "public-$alg.pem" -signature "reference-$alg.sig" digest-abc; then exit 1; fi
        flip_byte "reference-$alg.sig" 10
        if "$pki" dgst -verify "public-$alg.pem" -signature "reference-$alg.sig" digest-large; then exit 1; fi
        echo "Linux dgst $alg passed OpenSSL signatures in both directions and rejected tampering"
    done
    if "$pki" dgst -out digest-failed digest-abc missing-file; then exit 1; fi
    if "$pki" dgst -sha512 -sign native-RSA.pem -out digest-failed digest-abc; then exit 1; fi
    if "$pki" dgst -sign native-ED25519.pem -out digest-failed digest-abc; then exit 1; fi
    if "$pki" dgst -sha256 -sha384 -out digest-failed digest-abc; then exit 1; fi
    test ! -e digest-failed

    enc=(-aes-256-cbc -salt -pass file:enc.pass)
    printf '%090d\n' 1 > enc.pass
    dd if=/dev/urandom of=plaintext bs=16400 count=1 status=none
    "$pki" enc "${enc[@]}" -in plaintext -out bhash.enc
    "$reference" enc -d -pbkdf2 "${enc[@]}" -in bhash.enc -out openssl.dec
    cmp plaintext openssl.dec
    "$reference" enc -iter 12345 "${enc[@]}" -in plaintext -out openssl.enc
    "$pki" enc -d -iter 12345 "${enc[@]}" -in openssl.enc -out bhash.dec
    cmp plaintext bhash.dec
    : > empty
    "$pki" enc "${enc[@]}" -pbkdf2 -in empty -out empty.enc
    "$pki" enc -d "${enc[@]}" -in empty.enc -out empty.dec
    [[ ! -s empty.dec ]]
    head -c -1 bhash.enc > truncated.enc
    if "$pki" enc -d "${enc[@]}" -in truncated.enc -out bhash.dec; then
        echo 'Accepted truncated ciphertext' >&2
        exit 1
    fi
    cmp plaintext bhash.dec
    # Exercise the command line, including pipes and exit status, with an independent CA.
    "$reference" req -new -x509 -newkey rsa:2048 -noenc -subj /CN=TLS-CLI-CA -days 1 \
        -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
        -keyout cli-ca.key -out cli-ca.pem
    for role in server client; do
        "$reference" req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -noenc \
            -subj "/CN=TLS $role" -keyout "cli-$role.key" -out "cli-$role.csr"
        printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=%sAuth\nsubjectAltName=DNS:server.example.test,IP:127.0.0.1\n' "$role" >cli.ext
        "$reference" x509 -req -CA cli-ca.pem -CAkey cli-ca.key -days 1 -sha256 -extfile cli.ext \
            -in "cli-$role.csr" -out "cli-$role.pem"
    done
    "$pki" s_client -help | grep -q -e '-connect'
    "$pki" s_server -help | grep -q -e '-accept'
    for invalid in '-alpn h2,,http/1.1' '-connect localhost:65536' '-verify_ip example.test' '-accept 0'; do
        if "$pki" s_client $invalid; then exit 1; fi
    done
    printf 'GET / HTTP/1.0\r\n\r\n' >cli-request
    cp cli-server.key compat-key.pem
    cp cli-ca.pem compat-ca.pem
    cp cli-client.key compat-client.key
    "$reference" req -new -x509 -newkey rsa:2048 -noenc -subj /CN=Untrusted-CA -days 1 \
        -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign' \
        -keyout compat-other.key -out compat-other.pem
    "$reference" req -new -newkey rsa:2048 -noenc -subj /CN=Client-Issuer \
        -keyout compat-issuer.key -out compat-issuer.csr
    printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n' >compat-issuer.ext
    "$reference" x509 -req -in compat-issuer.csr -CA cli-ca.pem -CAkey cli-ca.key -days 1 -sha256 \
        -extfile compat-issuer.ext -out compat-issuer.pem
    "$reference" x509 -req -in cli-client.csr -CA compat-issuer.pem -CAkey compat-issuer.key -days 1 -sha256 \
        -extfile cli.ext -out compat-client-leaf.pem
    cat compat-client-leaf.pem compat-issuer.pem >compat-client.pem
    "$reference" x509 -in compat-client-leaf.pem -outform DER -out compat-client.der
    "$reference" dgst -sha256 -binary -out compat-client.sha256 compat-client.der
    "$reference" req -new -newkey rsa:2048 -noenc -subj /CN=other.example.test \
        -keyout compat-site.key -out compat-site.csr
    printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:other.example.test\n' >compat-site.ext
    "$reference" x509 -req -in compat-site.csr -CA cli-ca.pem -CAkey cli-ca.key -days 1 -sha256 \
        -extfile compat-site.ext -out compat-site.pem
    "$reference" x509 -in compat-site.pem -outform DER -out compat-site.der
    "$reference" dgst -sha256 -binary -out compat-site.sha256 compat-site.der
    sed 's/DNS:other.example.test/DNS:*.api.example.test,DNS:192.0.2.7,IP:127.0.0.1,IP:2001:db8::1/' \
        compat-site.ext >compat-san.ext
    "$reference" x509 -req -in compat-site.csr -CA cli-ca.pem -CAkey cli-ca.key -days 1 -sha256 \
        -extfile compat-san.ext -out compat-san.pem
    "$reference" x509 -in compat-san.pem -outform DER -out compat-san.der
    "$reference" dgst -sha256 -binary -out compat-san.sha256 compat-san.der
    sed 's/clientAuth/serverAuth/' cli.ext >compat-server.ext
    "$reference" x509 -req -in cli-server.csr -CA compat-issuer.pem -CAkey compat-issuer.key -days 1 -sha256 \
        -extfile compat-server.ext -out compat-server.pem
    cat compat-server.pem compat-issuer.pem >compat-chain.pem
    "$reference" x509 -in compat-server.pem -outform DER -out compat-leaf.der
    "$reference" x509 -in compat-issuer.pem -outform DER -out compat-issuer.der
    # Issue independent signed responses for both sites and the mTLS client.
    compat_ocsp() {
        local ca=$1 cert=$2 output=$3 state=$4 serial revoked=''
        serial=$("$reference" x509 -in "$cert.pem" -noout -serial)
        if [[ $state == R ]]; then revoked=$(date -u +%y%m%d%H%M%SZ); fi
        printf '%s\t%s\t%s\t%s\tunknown\t/CN=TLS\n' "$state" "$(date -u -d '+1 day' +%y%m%d%H%M%SZ)" \
            "$revoked" "${serial#*=}" >compat-index
        "$reference" ocsp -index compat-index -CA "$ca.pem" -issuer "$ca.pem" -rsigner "$ca.pem" \
            -rkey "$ca.key" -rmd sha256 -ndays 1 -no_nonce -cert "$cert.pem" -respout "$output.der.ocsp"
    }
    compat_ocsp compat-issuer compat-server compat-server V
    compat_ocsp compat-issuer compat-server compat-server-revoked R
    compat_ocsp cli-ca compat-site compat-site V
    compat_ocsp cli-ca compat-issuer compat-issuer V
    compat_ocsp compat-issuer compat-client-leaf compat-client V
    compat_ocsp compat-issuer compat-client-leaf compat-client-revoked R
    for ca in cli-ca compat-issuer; do
        : >compat-index
        printf '%s\n' '[ca]' 'default_ca = issuer' '[issuer]' 'database = compat-index' \
            "certificate = $ca.pem" "private_key = $ca.key" 'default_md = sha256' 'default_crl_days = 1' >compat-crl.cnf
        "$reference" ca -config compat-crl.cnf -gencrl -crl_lastupdate "$(date -u -d '1 minute ago' +%y%m%d%H%M%SZ)" \
            -out "$ca.crl"
    done
    cp cli-ca.crl compat-root.crl
    "$reference" ca -config compat-crl.cnf -revoke compat-client-leaf.pem
    "$reference" ca -config compat-crl.cnf -gencrl -out compat-revoked.crl
    : >compat-index
    "$reference" ca -config compat-crl.cnf -revoke compat-server.pem
    "$reference" ca -config compat-crl.cnf -gencrl -out compat-server-revoked.crl
    for digest in sha256 sha384 sha512; do
        "$reference" dgst "-$digest" -binary -out "compat.$digest" compat-leaf.der
    done
    # Use mixed RSA / ML-DSA paths and require both peers to authenticate.
    for level in 44 65 87; do
        profile_name=mldsa$level
        for role in issuer server client; do
            "$reference" genpkey -algorithm "ML-DSA-$level" -out "$profile_name-$role.key"
            "$reference" req -new -key "$profile_name-$role.key" -subj "/CN=$profile_name-$role" -out "$profile_name-$role.csr"
        done
        "$reference" x509 -req -in $profile_name-issuer.csr -CA cli-ca.pem -CAkey cli-ca.key -days 1 -sha256 \
            -set_serial "$level" -extfile compat-issuer.ext -out $profile_name-issuer.pem
        "$reference" x509 -in $profile_name-issuer.pem -outform DER -out $profile_name-issuer.der
        for role in server client; do
            ext=cli.ext
            if [[ $role == server ]]; then ext=compat-server.ext; fi
            "$reference" x509 -req -in "$profile_name-$role.csr" -CA $profile_name-issuer.pem -CAkey $profile_name-issuer.key \
                -days 1 -extfile "$ext" -out "$profile_name-$role.pem"
            cat "$profile_name-$role.pem" $profile_name-issuer.pem >"$profile_name-$role-chain.pem"
            "$reference" x509 -in "$profile_name-$role.pem" -outform DER -out "$profile_name-$role.der"
            "$reference" dgst -sha256 -binary -out "$profile_name-$role.sha256" "$profile_name-$role.der"
        done
    done
    timeout 20 "$kem" generate bhash
    timeout 20 "$kem_reference" generate openssl
    timeout 20 "$kem" exchange bhash openssl
    timeout 20 "$kem_reference" exchange openssl bhash
    timeout 20 "$kem" verify bhash openssl
    timeout 20 "$kem_reference" verify openssl bhash
    timeout 20 "$dsa" generate bhash
    timeout 20 "$dsa_reference" generate openssl
    timeout 20 "$dsa" verify openssl
    timeout 20 "$dsa_reference" verify bhash
    timeout 30 "$shake_evp" generate bhash.shake
    timeout 30 "$shake_reference" generate openssl.shake
    timeout 30 "$shake_evp" verify openssl.shake
    timeout 30 "$shake_reference" verify bhash.shake
    timeout 30 "$libctx_evp" generate bhash.libctx
    timeout 30 "$libctx_reference" generate openssl.libctx
    timeout 30 "$libctx_evp" verify openssl.libctx
    timeout 30 "$libctx_reference" verify bhash.libctx
    timeout 30 "$sha3_evp" generate bhash.sha3
    timeout 30 "$sha3_reference" generate openssl.sha3
    timeout 30 "$sha3_evp" verify openssl.sha3
    timeout 30 "$sha3_reference" verify bhash.sha3
    timeout 180 "$pkcs8_evp" generate bhash
    timeout 180 "$pkcs8_reference" generate openssl
    for digest in SHA1 SHA384 SHA512; do
        "$reference" pkcs8 -topk8 -in openssl-ED25519-private.pem -passin pass:interop-pass \
            -v2 aes-256-cbc -v2prf "hmacWith$digest" -iter 2048 -passout pass:interop-pass \
            -out "openssl-ED25519-$digest"
    done
    timeout 180 "$pkcs8_evp" verify openssl
    timeout 180 "$pkcs8_reference" verify bhash
    timeout 180 "$ed_evp" generate bhash
    timeout 180 "$ed_reference" generate openssl
    timeout 180 "$ed_evp" verify openssl
    timeout 180 "$ed_reference" verify bhash
    for action in generate derive verify; do
        timeout 180 "$x_evp" "$action" bhash
        timeout 180 "$x_reference" "$action" openssl
        timeout 180 "$ec_evp" "$action" bhash
        timeout 180 "$ec_reference" "$action" openssl
    done
    timeout 600 "$rsa_evp" generate bhash
    timeout 180 "$rsa_reference" generate openssl
    timeout 180 "$rsa_evp" verify openssl
    timeout 180 "$rsa_reference" verify bhash
    timeout 20 "$rand" generate bhash.rand
    timeout 20 "$rand_reference" generate openssl.rand
    timeout 20 "$rand" verify openssl.rand
    timeout 20 "$rand_reference" verify bhash.rand
    timeout 20 "$kdf" bhash.kdf
    timeout 20 "$kdf_reference" openssl.kdf
    cmp bhash.kdf openssl.kdf
    timeout 20 "$hmac" bhash.hmac
    timeout 20 "$hmac_reference" openssl.hmac
    cmp bhash.hmac openssl.hmac
    timeout 20 "$cbc" encrypt bhash.cbc
    timeout 20 "$cbc_reference" encrypt openssl.cbc
    cmp bhash.cbc openssl.cbc
    timeout 20 "$cbc" decrypt openssl.cbc
    timeout 20 "$cbc_reference" decrypt bhash.cbc
    timeout 20 "$gcm" encrypt bhash.gcm
    timeout 20 "$gcm_reference" encrypt openssl.gcm
    cmp bhash.gcm openssl.gcm
    timeout 20 "$gcm" decrypt openssl.gcm
    timeout 20 "$gcm_reference" decrypt bhash.gcm
    timeout 20 "$gcm" encrypt bhash.chacha chacha
    timeout 20 "$gcm_reference" encrypt openssl.chacha chacha
    cmp bhash.chacha openssl.chacha
    timeout 20 "$gcm" decrypt openssl.chacha chacha
    timeout 20 "$gcm_reference" decrypt bhash.chacha chacha
    timeout 120 "$slh" generate bhash
    timeout 120 "$slh_reference" generate openssl
    timeout 120 "$slh" verify openssl bhash
    timeout 120 "$slh_reference" verify bhash openssl
    timeout 20 "$compat_reference" >compat-reference.log
    timeout 20 "$compat"
    for scenario in key-controls post-auth; do
        for suite in TLS_AES_128_GCM_SHA256 TLS_AES_256_GCM_SHA384 TLS_CHACHA20_POLY1305_SHA256; do
            for server in "$controls" "$controls_reference"; do
                client=$controls_reference
                if [[ $server == "$controls_reference" ]]; then client=$controls; fi
                port_file="controls-$(basename "$server")-$suite-$scenario.port"
                timeout 20 "$server" 0 "$suite" "$scenario" >"$port_file" &
                listener=$!
                for ((i=0; i<100; i++)); do
                    if [[ -s $port_file ]]; then break; fi
                    sleep .05
                done
                port=$(head -1 "$port_file")
                [[ $port =~ ^[1-9][0-9]*$ ]]
                timeout 20 "$client" "$port" "$suite" "$scenario"
                wait "$listener"
                cat "$port_file"
            done
        done
    done
    timeout 20 "$dtls"
    timeout 20 "$dtls_compat-reference"
    timeout 20 "$dtls_compat"
    timeout 20 "$quic"
    timeout 20 "$quic_compat-reference"
    timeout 20 "$quic_compat"
    timeout 20 "$quic_tls_reference"
    timeout 20 "$quic_compat" server relay X25519 >quic-relay-port &
    listener=$!
    for ((i=0; i<100; i++)); do
        if [[ -s quic-relay-port ]]; then break; fi
        sleep .05
    done
    timeout 20 "$quic_compat-reference" rebind "$(head -1 quic-relay-port)"
    wait "$listener"
    cat quic-relay-port
    # Keep stdin open until the UDP peer sends close_notify. A regular file
    # can signal EOF before OpenSSL reads the peer's application record.
    mkfifo dtls-input
    exec 9<>dtls-input
    for protocol in tls1_3 tls1_2; do
        server_mode=()
        suite_options=(-ciphersuites TLS_AES_128_GCM_SHA256)
        if [[ $protocol == tls1_2 ]]; then
            server_mode=(ocsp12)
            suite_options=(-cipher ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256 -groups X25519:P-256)
        fi
        timeout 20 "$compat" 0 "${server_mode[@]}" >compat-$protocol-port &
        listener=$!
        for ((i=0; i<100; i++)); do
            if [[ -s compat-$protocol-port ]]; then break; fi
            sleep .05
        done
        port=$(head -1 compat-$protocol-port)
        compat_client=(-connect "127.0.0.1:$port" "-$protocol" -ign_eof -verify_return_error -CAfile compat-ca.pem \
            -alpn h2,http/1.1 -cert compat-client-leaf.pem -key compat-client.key -cert_chain compat-issuer.pem \
            "${suite_options[@]}")
        for site in server.example.test other.example.test none; do
            name=(-servername "$site" -verify_hostname "$site")
            status=(-status)
            if [[ $site == none ]]; then name=(-noservername -verify_hostname server.example.test); fi
            if [[ $site == none ]]; then status=(); fi
            timeout 20 "$reference" s_client "${compat_client[@]}" "${name[@]}" "${status[@]}" <cli-request >compat-response
            grep -q 'OpenSSL compatibility' compat-response
            if [[ $site != none ]]; then
                grep -q 'Cert Status: good' compat-response
                cert=compat-server.pem
                if [[ $site == other.example.test ]]; then cert=compat-site.pem; fi
                serial=$("$reference" x509 -in "$cert" -noout -serial)
                grep -qi "Serial Number: ${serial#*=}" compat-response
            fi
        done
        if timeout 20 "$reference" s_client "${compat_client[@]}" -servername unknown.example.test \
            <cli-request >compat-rejected 2>compat-alert; then exit 1; fi
        grep -qi 'unrecognized name' compat-alert
        if grep -q 'OpenSSL compatibility' compat-rejected; then exit 1; fi
        wait "$listener"
        cat compat-$protocol-port
    done
    port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
    timeout 20 "$reference" s_server -accept "127.0.0.1:$port" -tls1_3 -www -naccept 1 \
        -Verify 2 -verify_return_error -CAfile compat-ca.pem \
        -cert compat-server.pem -cert_chain compat-issuer.pem -key cli-server.key -alpn http/1.1 -ciphersuites TLS_AES_128_GCM_SHA256 \
        >compat-server.log 2>&1 &
    listener=$!
    for ((i=0; i<100; i++)); do
        if grep -q ACCEPT compat-server.log; then break; fi
        sleep .05
    done
    timeout 20 "$compat" "$port"
    wait "$listener"
    for protocol in tls1_3 tls1_2; do
        client_mode=ocsp
        suite_options=(-ciphersuites TLS_AES_128_GCM_SHA256)
        if [[ $protocol == tls1_2 ]]; then
            client_mode=ocsp12
            suite_options=(-cipher ECDHE-ECDSA-AES128-GCM-SHA256 -groups X25519:P-256)
        fi
        for mode in good absent revoked wrong; do
            status=()
            case $mode in
                good) status=(-status_file compat-server.der.ocsp) ;;
                revoked) status=(-status_file compat-server-revoked.der.ocsp) ;;
                wrong) status=(-status_file compat-site.der.ocsp) ;;
            esac
            port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
            timeout 20 "$reference" s_server -accept "127.0.0.1:$port" "-$protocol" -www -naccept 1 \
                -cert compat-server.pem -cert_chain compat-issuer.pem -key cli-server.key -alpn http/1.1 \
                "${suite_options[@]}" "${status[@]}" >compat-ocsp-$protocol-$mode.log 2>&1 &
            listener=$!
            for ((i=0; i<100; i++)); do
                if grep -q ACCEPT compat-ocsp-$protocol-$mode.log; then break; fi
                sleep .05
            done
            timeout 20 "$compat" "$port" "$client_mode" "$mode"
            wait "$listener"
        done
    done
    port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
    timeout 45 "$reference" s_server -accept "127.0.0.1:$port" -tls1_3 -www \
        -cert compat-san.pem -key compat-site.key -alpn http/1.1 -ciphersuites TLS_AES_128_GCM_SHA256 \
        >compat-san.log 2>&1 &
    listener=$!
    for ((i=0; i<100; i++)); do
        if grep -q ACCEPT compat-san.log; then break; fi
        sleep .05
    done
    timeout 20 "$compat_reference" "$port" san
    timeout 20 "$compat" "$port" san
    kill "$listener"
    wait "$listener" || true
    # Exercise single groups, deferred shares and conflicting group preferences.
    for profile in MLKEM512 MLKEM768 MLKEM1024 hybrid p256hybrid p384hybrid; do
        group=$profile
        if [[ $profile == hybrid ]]; then group=X25519MLKEM768; fi
        if [[ $profile == p256hybrid ]]; then group=SecP256r1MLKEM768; fi
        if [[ $profile == p384hybrid ]]; then group=SecP384r1MLKEM1024; fi
        for suite in TLS_CHACHA20_POLY1305_SHA256 TLS_AES_128_GCM_SHA256 TLS_AES_256_GCM_SHA384; do
            for mode in default alpn; do
                for driver in "" ssl-; do
                    prefix="${driver}$suite-$mode-"
                    peer_args=("$suite")
                    alpn_options=()
                    if [[ $mode == alpn ]]; then
                        peer_args+=(alpn)
                        alpn_options=(-alpn http/1.1)
                    fi
                    # Reuse a freshly issued ticket twice, including a deferred client share.
                    sessions=(-tls1_3 -groups "$group" -ciphersuites "$suite" "${alpn_options[@]}")
                    port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
                    timeout 30 "$reference" s_server -accept "127.0.0.1:$port" -www -naccept 3 "${sessions[@]}" \
                        -cert compat-server.pem -cert_chain compat-issuer.pem -key cli-server.key >"${prefix}$group-session.log" 2>&1 &
                    listener=$!
                    for ((i=0; i<100; i++)); do
                        if grep -q ACCEPT "${prefix}$group-session.log"; then break; fi
                        sleep .05
                    done
                    timeout 30 "$compat" "$port" "${driver}session-$group" "${peer_args[@]}"
                    wait "$listener"
                    # Reuse the open FIFO so stdin stays live while OpenSSL issues tickets.
                    timeout 30 "$reference" s_server -accept "127.0.0.1:$port" -naccept 2 "${sessions[@]}" \
                        -cert compat-server.pem -cert_chain compat-issuer.pem -key cli-server.key \
                        -early_data -max_early_data 1024 -num_tickets 1 -ign_eof <&9 >"${prefix}$group-early.log" 2>&1 &
                    listener=$!
                    for ((i=0; i<100; i++)); do
                        if grep -q ACCEPT "${prefix}$group-early.log"; then break; fi
                        sleep .05
                    done
                    if ! timeout 30 "$compat" "$port" "${driver}early-$group" "${peer_args[@]}"; then
                        tail -20 "${prefix}$group-early.log"
                        exit 1
                    fi
                    wait "$listener"
                    if ! grep -q 'bhash-early' "${prefix}$group-early.log"; then
                        tail -20 "${prefix}$group-early.log"
                        exit 1
                    fi
                    printf 'openssl-early' >"$group-early.bin"
                    timeout 30 "$compat" 0 "${driver}session-$group" "${peer_args[@]}" >"${prefix}$group-session-port" &
                    listener=$!
                    for ((i=0; i<100; i++)); do
                        if [[ -s "${prefix}$group-session-port" ]]; then break; fi
                        sleep .05
                    done
                    port=$(head -1 "${prefix}$group-session-port")
                    for round in 0 1 2 3; do
                        session_in=()
                        expected=New
                        if ((round > 0)); then
                            session_in=(-sess_in "${prefix}$group-$((round-1)).session")
                            expected=Reused
                        fi
                        if ((round == 1 || round == 2)); then
                            session_in+=(-early_data "$group-early.bin")
                        fi
                        # A ticket from this group must not resume under X25519.
                        if ((round == 3)); then
                            sessions=(-tls1_3 -groups X25519 -ciphersuites "$suite" "${alpn_options[@]}")
                            expected=New
                        fi
                        timeout 30 "$reference" s_client -connect "127.0.0.1:$port" "${sessions[@]}" -ign_eof \
                            -verify_return_error -CAfile compat-ca.pem -servername server.example.test \
                            -verify_hostname server.example.test "${session_in[@]}" -sess_out "${prefix}$group-$round.session" \
                            <cli-request >"$group-$round.reply"
                        grep -q "$expected, TLSv1.3" "$group-$round.reply"
                        if [[ $mode == alpn ]]; then grep -q 'ALPN protocol: http/1.1' "$group-$round.reply"; fi
                        if ((round == 1)); then grep -q 'Early data was accepted' "$group-$round.reply"; fi
                        if ((round == 2)); then grep -q 'Early data was rejected' "$group-$round.reply"; fi
                        grep -q 'Bhash ML-KEM session' "$group-$round.reply"
                        test -s "${prefix}$group-$round.session"
                    done
                    wait "$listener"
                    cat "${prefix}$group-session-port"
                done
            done
        done
        modes=("$profile" "retry-$group" "prefs-$group" "multi-$group")
        if [[ $profile == MLKEM512 ]]; then modes+=("prefs-X25519" "multi-X25519"); fi
        if [[ $profile == MLKEM768 ]]; then modes+=("tuple"); fi
        if [[ $group == X25519MLKEM768 ]]; then modes+=("preset-$group" "preset-X25519"); fi
        for mode in "${modes[@]}"; do
            selected=$group
            if [[ $mode == *-X25519 ]]; then selected=X25519; fi
            kem_options=(-tls1_3 -alpn http/1.1 -ciphersuites TLS_AES_128_GCM_SHA256)
            client_groups=$selected
            server_trace=()
            client_trace=()
            if [[ $mode == retry-* || $mode == prefs-* ]]; then
                client_groups="*X25519:$selected"
                if [[ $selected == X25519 ]]; then client_groups="*MLKEM512:X25519"; fi
            elif [[ $mode == multi-* ]]; then
                client_groups="*X25519:*$selected"
                if [[ $selected == X25519 ]]; then client_groups="*MLKEM512:*X25519"; fi
            elif [[ $mode == preset-* ]]; then
                client_groups=DEFAULT
            elif [[ $mode == tuple ]]; then
                client_groups="MLKEM1024:*X25519:*MLKEM768"
            fi
            if [[ $mode != "$profile" ]]; then
                server_trace=(-msg -msgfile "$mode-server.msg")
                client_trace=(-msg -msgfile "$mode-client.msg")
            fi
            port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
            timeout 30 "$reference" s_server -accept "127.0.0.1:$port" -www -naccept 1 "${kem_options[@]}" -groups "$selected" "${server_trace[@]}" \
                -cert compat-server.pem -cert_chain compat-issuer.pem -key cli-server.key >"$mode"-server.log 2>&1 &
            listener=$!
            for ((i=0; i<100; i++)); do
                if grep -q ACCEPT "$mode"-server.log; then break; fi
                sleep .05
            done
            timeout 30 "$compat" "$port" "$mode"
            wait "$listener"
            timeout 30 "$compat" 0 "$mode" >"$mode"-port &
            listener=$!
            for ((i=0; i<100; i++)); do
                if [[ -s "$mode"-port ]]; then break; fi
                sleep .05
            done
            port=$(head -1 "$mode"-port)
            timeout 30 "$reference" s_client -connect "127.0.0.1:$port" "${kem_options[@]}" -groups "$client_groups" "${client_trace[@]}" -verify_return_error \
                -CAfile compat-ca.pem -servername server.example.test -verify_hostname server.example.test \
                -quiet <cli-request >"$mode"-reply
            wait "$listener"
            grep -q 'OpenSSL compatibility' "$mode"-reply
            cat "$mode"-port
            if [[ $mode == retry-* || $mode == prefs-* ]]; then
                # The fixed HelloRetryRequest random must appear on both OpenSSL peers.
                grep -qi 'cf 21 ad 74 e5 9a 61 11' "$mode-server.msg"
                grep -qi 'cf 21 ad 74 e5 9a 61 11' "$mode-client.msg"
            elif [[ $mode != "$profile" ]]; then
                # Both peers must complete the handshake without a retry.
                for trace in "$mode-server.msg" "$mode-client.msg"; do
                    grep -qi 'ServerHello' "$trace"
                    if [[ $mode == preset-* ]]; then
                        # OpenSSL reports the handshake length in hexadecimal. Require at least 1280 bytes.
                        grep -Eqi 'Handshake \[length 0[5-9a-f][0-9a-f]{2}\], ClientHello' "$trace"
                    fi
                    if grep -qi 'cf 21 ad 74 e5 9a 61 11' "$trace"; then exit 1; fi
                done
            fi
        done
    done
    for level in 44 65 87; do
        profile_name=mldsa$level
        mldsa=(-tls1_3 -groups X25519 -alpn http/1.1 -ciphersuites TLS_AES_128_GCM_SHA256)
        port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
        timeout 30 "$reference" s_server -accept "127.0.0.1:$port" -www -naccept 1 "${mldsa[@]}" \
            -cert $profile_name-server.pem -cert_chain $profile_name-issuer.pem -key $profile_name-server.key -Verify 2 -verify_return_error -CAfile compat-ca.pem >$profile_name-server.log 2>&1 &
        listener=$!
        for ((i=0; i<100; i++)); do
            if grep -q ACCEPT $profile_name-server.log; then break; fi
            sleep .05
        done
        timeout 30 "$compat" "$port" "$profile_name"
        wait "$listener"
        timeout 30 "$compat" 0 "$profile_name" >$profile_name-port &
        listener=$!
        for ((i=0; i<100; i++)); do
            if [[ -s $profile_name-port ]]; then break; fi
            sleep .05
        done
        port=$(head -1 $profile_name-port)
        timeout 30 "$reference" s_client -connect "127.0.0.1:$port" "${mldsa[@]}" -verify_return_error \
            -CAfile compat-ca.pem -servername server.example.test -cert $profile_name-client.pem -cert_chain $profile_name-issuer.pem -key $profile_name-client.key -verify_hostname server.example.test \
            -quiet <cli-request >$profile_name-reply
        wait "$listener"
        grep -q 'OpenSSL compatibility' $profile_name-reply
        cat $profile_name-port
    done
    "$reference" req -new -newkey rsa:2048 -noenc -subj /CN=TLS12-RSA-Client \
        -keyout compat-rsa-client.key -out compat-rsa-client.csr
    "$reference" x509 -req -in compat-rsa-client.csr -CA compat-issuer.pem -CAkey compat-issuer.key \
        -days 1 -sha256 -extfile cli.ext -out compat-rsa-client-leaf.pem
    cat compat-rsa-client-leaf.pem compat-issuer.pem >compat-rsa-client.pem
    "$reference" x509 -in compat-rsa-client-leaf.pem -outform DER -out compat-rsa-client.der
    "$reference" dgst -sha256 -binary -out compat-rsa-client.sha256 compat-rsa-client.der

    timeout 30 "$compat" 0 range >tls-range-port &
    listener=$!
    for ((i=0; i<100; i++)); do
        if [[ -s tls-range-port ]]; then break; fi
        sleep .05
    done
    port=$(head -1 tls-range-port)
    for version in tls1_2 tls1_1 tls1_3 both; do
        if [[ $version == tls1_1 ]]; then
            if timeout 10 "$reference" s_client -connect "127.0.0.1:$port" -tls1_1 \
                -cipher 'ALL:@SECLEVEL=0' <cli-request >tls-range-rejected 2>&1; then exit 1; fi
            grep -qi 'alert protocol version' tls-range-rejected
            continue
        fi
        options=(-min_protocol TLSv1.2 -max_protocol TLSv1.3)
        if [[ $version != both ]]; then options=(-"$version"); fi
        timeout 10 "$reference" s_client -connect "127.0.0.1:$port" "${options[@]}" \
            -cipher ECDHE-ECDSA-CHACHA20-POLY1305 -ciphersuites TLS_AES_128_GCM_SHA256 \
            -groups X25519:P-256 -alpn http/1.1 -servername server.example.test \
            -verify_hostname server.example.test -verify_return_error -CAfile compat-ca.pem \
            -quiet <cli-request >tls-range-response
        grep -q 'OpenSSL compatibility' tls-range-response
    done
    wait "$listener"
    cat tls-range-port

    for profile in ec rsa ec256 rsa256 ecchacha rsachacha \
        mtls-ec mtls-rsa mtls-ec256 mtls-rsa256 mtls-ecchacha mtls-rsachacha \
        ec-p256 rsa-p256 ec256-p256 rsa256-p256 ecchacha-p256 rsachacha-p256 mtls-ec-p256 mtls-rsa-p256; do
        group=X25519
        peer_groups=X25519:P-256
        if [[ $profile == *-p256 ]]; then
            group=P-256
            peer_groups=P-256
            profile=${profile%-p256}
        fi
        driver=tls12
        key_profile=$profile
        request=()
        client_identity=()
        if [[ $profile == mtls-* ]]; then
            driver=tls12-mtls
            key_profile=${profile#mtls-}
            request=(-Verify 2 -verify_return_error -CAfile compat-ca.pem)
            client_identity=(-cert compat-client-leaf.pem -cert_chain compat-issuer.pem -key compat-client.key)
            if [[ $key_profile == rsa* ]]; then
                request+=(-client_sigalgs rsa_pkcs1_sha256)
                client_identity=(-cert compat-rsa-client-leaf.pem -cert_chain compat-issuer.pem -key compat-rsa-client.key)
            fi
        fi
        suite=ECDHE-ECDSA-AES128-GCM-SHA256
        site=server.example.test
        identity=(-cert compat-server.pem -cert_chain compat-issuer.pem -key cli-server.key)
        if [[ $profile == rsa* ]]; then
            suite=ECDHE-RSA-AES128-GCM-SHA256
            site=other.example.test
            identity=(-cert compat-site.pem -key compat-site.key)
        fi
        if [[ $profile == *256 ]]; then suite=${suite/AES128-GCM-SHA256/AES256-GCM-SHA384}; fi
        if [[ $profile == *chacha ]]; then suite=${suite/AES128-GCM-SHA256/CHACHA20-POLY1305}; fi
        options=(-tls1_2 -cipher "$suite" -groups "$peer_groups" -alpn http/1.1)
        port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
        timeout 20 "$reference" s_server -accept "127.0.0.1:$port" -www -naccept 1 \
            "${options[@]}" "${identity[@]}" "${request[@]}" >tls12-server.log 2>&1 &
        listener=$!
        for ((i=0; i<100; i++)); do
            if grep -q ACCEPT tls12-server.log; then break; fi
            sleep .05
        done
        timeout 20 "$compat" "$port" "$driver" "$key_profile" "$group"
        wait "$listener"
        port_file="tls12-$group-$profile-port"
        timeout 20 "$compat" 0 "$driver" "$key_profile" "$group" >"$port_file" &
        listener=$!
        for ((i=0; i<100; i++)); do
            if [[ -s "$port_file" ]]; then break; fi
            sleep .05
        done
        port=$(head -1 "$port_file")
        timeout 20 "$reference" s_client -connect "127.0.0.1:$port" "${options[@]}" \
            -verify_return_error -CAfile compat-ca.pem -servername "$site" -verify_hostname "$site" \
            "${client_identity[@]}" -quiet <cli-request >tls12-response
        grep -q 'OpenSSL compatibility' tls12-response
        wait "$listener"
        cat "$port_file"
        if [[ $driver == tls12-mtls ]]; then continue; fi

        for resumption in session ticket; do
            ticket_options=()
            if [[ $resumption == session ]]; then ticket_options=(-no_ticket); fi
            port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
            timeout 30 "$reference" s_server -accept "127.0.0.1:$port" -www -naccept 3 "${ticket_options[@]}" \
                "${options[@]}" "${identity[@]}" >"tls12-$resumption-$group-$profile.log" 2>&1 &
            listener=$!
            for ((i=0; i<100; i++)); do
                if grep -q ACCEPT "tls12-$resumption-$group-$profile.log"; then break; fi
                sleep .05
            done
            timeout 20 "$compat" "$port" "tls12-$resumption" "$profile" "$group"
            wait "$listener"

            port_file="tls12-$resumption-$group-$profile-port"
            timeout 30 "$compat" 0 "tls12-$resumption" "$profile" "$group" >"$port_file" &
            listener=$!
            for ((i=0; i<100; i++)); do
                if [[ -s "$port_file" ]]; then break; fi
                sleep .05
            done
            port=$(head -1 "$port_file")
            for round in 0 1 2; do
                session_args=(-sess_out "tls12-$resumption-$group-$profile.session")
                expected=New
                if (( round > 0 )); then
                    session_args=(-sess_in "tls12-$resumption-$group-$profile.session")
                    expected=Reused
                fi
                timeout 10 "$reference" s_client -connect "127.0.0.1:$port" "${options[@]}" "${ticket_options[@]}" \
                    -verify_return_error -CAfile compat-ca.pem -servername "$site" -verify_hostname "$site" \
                    -ign_eof "${session_args[@]}" <cli-request >tls12-$resumption-response
                grep -q "$expected, TLSv1.2" tls12-$resumption-response
                grep -q 'OpenSSL compatibility' tls12-$resumption-response
            done
            wait "$listener"
            cat "$port_file"
        done

        if [[ $group == P-256 || $profile == *256 || $profile == *chacha ]]; then continue; fi
        options=(-dtls1_2 -cipher "$suite" -groups X25519:P-256 -quiet -ign_eof -mtu 1200)
        for driver in "$dtls" "$dtls_compat"; do
            port=$(python3 -c 'import socket; s=socket.socket(type=socket.SOCK_DGRAM); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
            printf 'openssl-dtls\n' >&9
            timeout 20 "$reference" s_server -accept "127.0.0.1:$port" -listen -naccept 1 \
                "${options[@]}" "${identity[@]}" <&9 >dtls-server.log &
            listener=$!
            sleep .2
            if ! timeout 20 "$driver" "$port" "$profile"; then
                cat dtls-server.log
                exit 1
            fi
            wait "$listener"
            grep -q 'bhash-dtls' dtls-server.log
            port_file="dtls-${driver##*/}-$profile-port"
            timeout 20 "$driver" 0 "$profile" >"$port_file" &
            listener=$!
            for ((i=0; i<100; i++)); do
                if [[ -s "$port_file" ]]; then break; fi
                sleep .05
            done
            port=$(head -1 "$port_file")
            printf 'openssl-dtls\n' >&9
            timeout 20 "$reference" s_client -connect "127.0.0.1:$port" "${options[@]}" \
                -verify_return_error -CAfile compat-ca.pem -servername "$site" -verify_hostname "$site" \
                <&9 >dtls-client.log
            wait "$listener"
            grep -q 'bhash-dtls' dtls-client.log
            cat "$port_file"
        done
    done
    exec 9>&-
    for profile in ec rsa; do
        site=server.example.test
        cert=compat-chain.pem
        key=compat-key.pem
        if [[ $profile == rsa ]]; then
            site=other.example.test
            cert=compat-site.pem
            key=compat-site.key
        fi
        for group in X25519 X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024; do
            for driver in "$quic" "$quic_compat"; do
                args=("$cert" "$key" "$group")
                if [[ $driver == "$quic_compat" && $group == X25519 ]]; then args+=(drop); fi
                port_file="quic-reference-$profile-$group-${driver##*/}"
                timeout 20 "$quic_reference" "${args[@]}" >"$port_file" &
                listener=$!
                for ((i=0; i<100; i++)); do
                    if [[ -s "$port_file" ]]; then break; fi
                    sleep .05
                done
                timeout 20 "$driver" "$(head -1 "$port_file")" "$profile" "$group"
                wait "$listener"
            done
            port_file="quic-$profile-$group"
            timeout 20 "$quic" 0 "$profile" "$group" >"$port_file" &
            listener=$!
            for ((i=0; i<100; i++)); do
                if [[ -s "$port_file" ]]; then break; fi
                sleep .05
            done
            port=$(head -1 "$port_file")
            printf 'openssl-quic\n' | timeout 20 "$reference" s_client -quic -connect "127.0.0.1:$port" \
                -alpn bhash-test -groups "$group" -ciphersuites TLS_AES_128_GCM_SHA256 -quiet -ign_eof \
                -verify_return_error -CAfile compat-ca.pem -servername "$site" -verify_hostname "$site" >quic-reply
            wait "$listener"
            grep -q 'bhash-quic' quic-reply
            cat "$port_file"
            for server_driver in "$quic_compat" "$quic_compat-reference"; do
                client_driver="$quic_compat-reference"
                if [[ $server_driver == "$quic_compat-reference" ]]; then client_driver="$quic_compat"; fi
                port_file="quic-compat-$profile-$group-${server_driver##*/}"
                timeout 20 "$server_driver" server "$profile" "$group" >"$port_file" &
                listener=$!
                for ((i=0; i<100; i++)); do
                    if [[ -s "$port_file" ]]; then break; fi
                    sleep .05
                done
                timeout 20 "$client_driver" pair "$(head -1 "$port_file")" "$profile" "$group"
                wait "$listener"
                cat "$port_file"
            done
        done
        # Exercise both roles with pure groups, multiple initial shares and
        # a server-only group which forces TLS HelloRetryRequest.
        case_number=0
        for case in \
            MLKEM512,MLKEM512,TLS_AES_128_GCM_SHA256,MLKEM512 \
            MLKEM768,MLKEM768,TLS_AES_128_GCM_SHA256,MLKEM768 \
            X25519,X25519,TLS_CHACHA20_POLY1305_SHA256,X25519 \
            X25519,X25519,TLS_AES_256_GCM_SHA384,X25519 \
            MLKEM768,MLKEM768,TLS_AES_256_GCM_SHA384,MLKEM768 \
            MLKEM1024,MLKEM1024,TLS_CHACHA20_POLY1305_SHA256,MLKEM1024 \
            '*X25519:*MLKEM768,MLKEM768/X25519,TLS_AES_256_GCM_SHA384,MLKEM768' \
            X25519:MLKEM1024,MLKEM1024,TLS_CHACHA20_POLY1305_SHA256,MLKEM1024 \
            X25519:SecP256r1MLKEM768,SecP256r1MLKEM768,TLS_AES_128_GCM_SHA256,SecP256r1MLKEM768; do
            case_number=$((case_number + 1))
            IFS=, read -r client_groups server_groups suite expected <<< "$case"
            echo "QUIC negotiation $profile $case"
            for server_driver in "$quic_compat" "$quic_compat-reference"; do
                client_driver="$quic_compat-reference"
                if [[ $server_driver == "$quic_compat-reference" ]]; then client_driver="$quic_compat"; fi
                port_file="quic-negotiation-$profile-$case_number-${server_driver##*/}"
                timeout 20 "$server_driver" server "$profile" "$server_groups" "$suite" "$expected" >"$port_file" &
                listener=$!
                for ((i=0; i<100; i++)); do
                    if [[ -s "$port_file" ]]; then break; fi
                    sleep .05
                done
                port=$(head -1 "$port_file")
                [[ $port =~ ^[1-9][0-9]*$ ]]
                timeout 20 "$client_driver" pair "$port" "$profile" "$client_groups" "$suite" "$expected"
                wait "$listener"
                cat "$port_file"
            done
        done
    done
    port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
    suite=TLS_AES_256_GCM_SHA384
    timeout 40 "$reference" s_server -accept "127.0.0.1:$port" -tls1_3 -www -naccept 2 \
        -cert cli-server.pem -key cli-server.key -Verify 2 -verify_return_error -CAfile cli-ca.pem \
        -alpn http/1.1 -ciphersuites "$suite" >cli-openssl.log 2>&1 &
    listener=$!
    for ((i=0; i<100; i++)); do
        if grep -q ACCEPT cli-openssl.log; then break; fi
        sleep .05
    done
    if timeout 20 "$pki" s_client -connect "127.0.0.1:$port" -CAfile cli-ca.pem \
        -verify_hostname wrong.example.test -quiet -state <cli-request >cli-rejected 2>cli-rejected.err; then exit 1; fi
    test ! -s cli-rejected
    grep -q '^Handshake failed$' cli-rejected.err
    if grep -q 'Handshake complete' cli-rejected.err; then exit 1; fi
    timeout 20 "$pki" s_client -connect "127.0.0.1:$port" -CAfile cli-ca.pem \
        -servername server.example.test -cert cli-client.pem -key cli-client.key -showcerts \
        -alpn h2,http/1.1 -ciphersuites "$suite" -ign_eof <cli-request >cli-out 2>cli-err
    wait "$listener"
    grep -q 'HTTP/1.0 200' cli-out
    grep -q 'Verification: OK' cli-err
    grep -q 'ALPN protocol: http/1.1' cli-err
    grep -q "Ciphersuite: $suite" cli-err
    "$reference" x509 -in cli-err -out cli-peer.pem
    cmp cli-peer.pem cli-server.pem
    echo 'Linux s_client to OpenSSL passed hostname rejection, mTLS, ALPN, AES-256-GCM and peer certificate output'

    suite=TLS_AES_128_GCM_SHA256
    timeout 40 "$pki" s_server -accept 127.0.0.1:0 -naccept 2 -www -cert cli-server.pem \
        -key cli-server.key -Verify 2 -CAfile cli-ca.pem -alpn http/1.1 -ciphersuites "$suite" \
        >cli-listener.log 2>cli-listener.err &
    listener=$!
    for ((i=0; i<100; i++)); do
        if grep -q '^ACCEPT ' cli-listener.err; then break; fi
        sleep .05
    done
    port=$(awk '/^ACCEPT /{print $2; exit}' cli-listener.err)
    for ((i=0; i<2; i++)); do
        timeout 20 "$reference" s_client -connect "127.0.0.1:$port" -tls1_3 -verify_return_error \
            -verify_ip 127.0.0.1 -CAfile cli-ca.pem -cert cli-client.pem -key cli-client.key \
            -alpn http/1.1 -ciphersuites "$suite" -quiet <cli-request >cli-response
        grep -q 'HTTP/1.0 200' cli-response
        grep -q 'ALPN protocol: http/1.1' cli-response
        grep -q "Ciphersuite: $suite" cli-response
    done
    wait "$listener"
    echo 'Linux s_server to OpenSSL passed two connections, mTLS, IP SAN, ALPN and AES-128-GCM'

    python3 "$cli_groups" "$pki" "$reference" "$quic_reference" compat-server.pem compat-issuer.pem

    for command in s_client s_server; do
        "$pki" "$command" -help | grep -q -- '-quic'
        if "$pki" "$command" -quic -cert compat-chain.pem -key compat-key.pem; then exit 1; fi
        for invalid in '-tls1_2' '-dtls1_2' '-mtu 1200' '-groups unsupported' '-cipher ECDHE-RSA-AES128-GCM-SHA256'; do
            read -ra args <<<"$invalid"
            if "$pki" "$command" -quic -alpn bhash-test "${args[@]}" -cert compat-chain.pem -key compat-key.pem; then exit 1; fi
        done
    done
    for profile in ec rsa; do
        site=server.example.test
        cert=compat-chain.pem
        key=compat-key.pem
        suite=TLS_AES_256_GCM_SHA384
        if [[ $profile == rsa ]]; then
            site=other.example.test
            cert=compat-site.pem
            key=compat-site.key
            suite=TLS_CHACHA20_POLY1305_SHA256
        fi
        for group in X25519 MLKEM512 MLKEM768 MLKEM1024 X25519MLKEM768 SecP256r1MLKEM768 SecP384r1MLKEM1024; do
            args=("$cert" "$key" "$group")
            groups=(-groups "$group")
            if [[ $group == X25519 ]]; then
                args+=(drop)
                groups=()
            fi
            port_file="cli-quic-$profile-$group-port"
            timeout 20 "$quic_reference" "${args[@]}" >"$port_file" 2>cli-quic-reference.err &
            listener=$!
            for ((i=0; i<100; i++)); do
                if [[ -s "$port_file" ]]; then break; fi
                sleep .05
            done
            port=$(head -1 "$port_file")
            if [[ ! $port =~ ^[1-9][0-9]*$ ]]; then cat cli-quic-reference.err; exit 1; fi
            if ! printf 'bhash-quic\n' | timeout 20 "$pki" s_client -quic -connect "127.0.0.1:$port" \
                -alpn bhash-test "${groups[@]}" -servername "$site" -verify_hostname "$site" -CAfile compat-ca.pem \
                -showcerts -state -no_ign_eof >cli-quic-out 2>cli-quic-err || ! wait "$listener"; then
                cat cli-quic-reference.err cli-quic-err
                exit 1
            fi
            grep -q 'openssl-quic' cli-quic-out
            grep -q 'Protocol version: QUICv1' cli-quic-err
            grep -q 'Ciphersuite: TLS_AES_128_GCM_SHA256' cli-quic-err
            grep -q 'ALPN protocol: bhash-test' cli-quic-err
            grep -q 'Verification: OK' cli-quic-err
            grep -q 'BEGIN CERTIFICATE' cli-quic-err
            if [[ $group == X25519 ]]; then
                # The reference listener intentionally drops the first Initial.
                grep -Eq '^QUIC probes sent: [1-9][0-9]*$' cli-quic-err
                grep -q '^HelloRetryRequest: no$' cli-quic-err
            fi

            listener_err="cli-quic-$profile-$group.err"
            timeout 20 "$pki" s_server -quic -accept 127.0.0.1:0 -naccept 1 -www -alpn bhash-test \
                -cert "$cert" -key "$key" "${groups[@]}" -ciphersuites "$suite" >cli-quic-listener.log 2>"$listener_err" &
            listener=$!
            for ((i=0; i<100; i++)); do
                if grep -q '^ACCEPT ' "$listener_err"; then break; fi
                sleep .05
            done
            port=$(awk '/^ACCEPT /{print $2; exit}' "$listener_err")
            [[ $port =~ ^[1-9][0-9]*$ ]]
            if ! timeout 20 "$reference" s_client -quic -connect "127.0.0.1:$port" -alpn bhash-test \
                -groups "$group" -ciphersuites "$suite" -verify_return_error -CAfile compat-ca.pem -servername "$site" \
                -verify_hostname "$site" -quiet -ign_eof <cli-request >cli-quic-response || ! wait "$listener"; then
                cat "$listener_err" cli-quic-response
                exit 1
            fi
            grep -q 'HTTP/1.0 200' cli-quic-response
            grep -q 'Protocol version: QUICv1' cli-quic-response
            grep -q "Ciphersuite: $suite" cli-quic-response
            grep -q 'ALPN protocol: bhash-test' cli-quic-response
            echo "QUIC CLI $profile $group passed in both directions"
        done
    done

    for command in s_client s_server; do
        "$pki" "$command" -help | grep -q -- '-dtls1_2'
        for invalid in '-tls1_2' '-tls1_3' '-mtu 255' '-mtu 1201' '-cipher ECDHE-RSA-AES256-GCM-SHA384'; do
            read -ra args <<<"$invalid"
            if "$pki" "$command" -dtls1_2 "${args[@]}" -cert compat-chain.pem -key compat-key.pem; then exit 1; fi
        done
    done
    mkfifo cli-dtls-input
    exec 9<>dtls-input
    for auth in ECDSA RSA; do
        suite="ECDHE-$auth-AES128-GCM-SHA256"
        site=server.example.test
        identity=(-cert compat-server.pem -cert_chain compat-issuer.pem -key compat-key.pem)
        if [[ $auth == RSA ]]; then
            site=other.example.test
            identity=(-cert compat-site.pem -key compat-site.key)
        fi
        port=$(python3 -c 'import socket; s=socket.socket(type=socket.SOCK_DGRAM); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
        printf 'openssl-dtls\n' >&9
        timeout 25 "$reference" s_server -accept "127.0.0.1:$port" -dtls1_2 -listen -naccept 1 \
            -cipher "$suite" -alpn http/1.1 -mtu 1200 -quiet -ign_eof "${identity[@]}" \
            <&9 >cli-dtls-server.log 2>cli-dtls-server.err &
        listener=$!
        sleep .2
        timeout 20 "$pki" s_client -connect "127.0.0.1:$port" -dtls1_2 -cipher "$suite" -mtu 1200 \
            -CAfile compat-ca.pem -servername "$site" -verify_hostname "$site" -alpn h2,http/1.1 \
            -showcerts -no_ign_eof <cli-dtls-input >cli-dtls-out 2>cli-dtls-err &
        client=$!
        exec 8>cli-dtls-input
        printf 'bhash-dtls\n' >&8
        for ((i=0; i<200; i++)); do
            if grep -q 'openssl-dtls' cli-dtls-out && grep -q 'bhash-dtls' cli-dtls-server.log; then break; fi
            sleep .05
        done
        exec 8>&-
        if ! wait "$client" || ! wait "$listener"; then
            cat cli-dtls-err cli-dtls-server.err cli-dtls-out cli-dtls-server.log
            exit 1
        fi
        if ! grep -q 'openssl-dtls' cli-dtls-out || ! grep -q 'bhash-dtls' cli-dtls-server.log; then
            cat cli-dtls-err cli-dtls-server.err cli-dtls-out cli-dtls-server.log
            exit 1
        fi
        grep -q 'Protocol version: DTLSv1.2' cli-dtls-err
        grep -q "Ciphersuite: $suite" cli-dtls-err
        grep -q 'ALPN protocol: http/1.1' cli-dtls-err
        grep -q 'Verification: OK' cli-dtls-err
        grep -q 'BEGIN CERTIFICATE' cli-dtls-err

        timeout 25 "$pki" s_server -accept 127.0.0.1:0 -naccept 1 -dtls1_2 -mtu 512 \
            -www -alpn http/1.1 "${identity[@]}" >cli-dtls-listener.log 2>cli-dtls-listener.err &
        listener=$!
        for ((i=0; i<100; i++)); do
            if grep -q '^ACCEPT ' cli-dtls-listener.err; then break; fi
            sleep .05
        done
        port=$(awk '/^ACCEPT /{print $2; exit}' cli-dtls-listener.err)
        [[ $port =~ ^[1-9][0-9]*$ ]]
        if ! timeout 20 "$reference" s_client -connect "127.0.0.1:$port" -dtls1_2 -cipher "$suite" \
            -groups X25519:P-256 -mtu 1200 -verify_return_error -CAfile compat-ca.pem \
            -servername "$site" -verify_hostname "$site" -alpn http/1.1 -quiet -ign_eof \
            <cli-request >cli-dtls-response; then
            cat cli-dtls-listener.err
            exit 1
        fi
        wait "$listener"
        grep -q 'HTTP/1.0 200' cli-dtls-response
        grep -q 'Protocol version: DTLSv1.2' cli-dtls-response
        grep -q "Ciphersuite: $suite" cli-dtls-response
        grep -q 'ALPN protocol: http/1.1' cli-dtls-response
        echo "DTLS 1.2 CLI $suite passed in both directions"
    done
    exec 9>&-

    for command in s_client s_server; do
        "$pki" "$command" -help | grep -q -- '-tls1_2'
        if "$pki" "$command" -tls1_2 -tls1_3 -cert compat-chain.pem -key compat-key.pem; then exit 1; fi
        if "$pki" "$command" -tls1_2 -ciphersuites TLS_AES_128_GCM_SHA256 -cert compat-chain.pem -key compat-key.pem; then exit 1; fi
        if "$pki" "$command" -tls1_2 -cipher 'ECDHE-RSA-AES128-GCM-SHA256:' -cert compat-chain.pem -key compat-key.pem; then exit 1; fi
    done
    for auth in ECDSA RSA; do
        site=server.example.test
        server_identity=(-cert compat-server.pem -cert_chain compat-issuer.pem -key compat-key.pem)
        if [[ $auth == RSA ]]; then
            site=other.example.test
            server_identity=(-cert compat-site.pem -key compat-site.key)
        fi
        for cipher in AES128-GCM-SHA256 AES256-GCM-SHA384 CHACHA20-POLY1305; do
            suite="ECDHE-$auth-$cipher"
            server_status=()
            client_status=()
            if [[ $suite == ECDHE-ECDSA-AES128-GCM-SHA256 ]]; then
                server_status=(-status_file compat-server.der.ocsp)
                client_status=(-status)
            fi
            port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
            timeout 30 "$reference" s_server -accept "127.0.0.1:$port" -tls1_2 -www -naccept 1 \
                -cipher "$suite" -alpn http/1.1 -Verify 2 -verify_return_error -CAfile compat-ca.pem \
                "${server_identity[@]}" "${server_status[@]}" >cli12-openssl.log 2>&1 &
            listener=$!
            for ((i=0; i<100; i++)); do
                if grep -q ACCEPT cli12-openssl.log; then break; fi
                sleep .05
            done
            timeout 20 "$pki" s_client -connect "127.0.0.1:$port" -tls1_2 -cipher "$suite" \
                -servername "$site" -verify_hostname "$site" -CAfile compat-ca.pem \
                -cert compat-client.pem -key compat-client.key -alpn h2,http/1.1 \
                -showcerts -ign_eof "${client_status[@]}" <cli-request >cli12-out 2>cli12-err
            wait "$listener"
            grep -q 'HTTP/1.0 200' cli12-out
            grep -q 'Protocol version: TLSv1.2' cli12-err
            grep -q "Ciphersuite: $suite" cli12-err
            grep -q 'ALPN protocol: http/1.1' cli12-err
            grep -q 'Verification: OK' cli12-err
            "$reference" x509 -in cli12-err -out cli12-peer.pem
            "$reference" x509 -in "${server_identity[1]}" -out cli12-expected.pem
            cmp cli12-peer.pem cli12-expected.pem

            timeout 30 "$pki" s_server -accept 127.0.0.1:0 -naccept 1 -www -tls1_2 \
                -cipher "ECDHE-RSA-$cipher:ECDHE-ECDSA-$cipher" -Verify 2 -CAfile compat-ca.pem \
                -alpn http/1.1 "${server_identity[@]}" "${server_status[@]}" >cli12-listener.log 2>cli12-listener.err &
            listener=$!
            for ((i=0; i<100; i++)); do
                if grep -q '^ACCEPT ' cli12-listener.err; then break; fi
                sleep .05
            done
            port=$(awk '/^ACCEPT /{print $2; exit}' cli12-listener.err)
            [[ $port =~ ^[1-9][0-9]*$ ]]
            timeout 20 "$reference" s_client -connect "127.0.0.1:$port" -tls1_2 -cipher "$suite" \
                -verify_return_error -CAfile compat-ca.pem -servername "$site" -verify_hostname "$site" \
                -cert compat-client-leaf.pem -cert_chain compat-issuer.pem -key compat-client.key \
                -alpn http/1.1 -quiet "${client_status[@]}" <cli-request >cli12-response
            wait "$listener"
            grep -q 'HTTP/1.0 200' cli12-response
            grep -q 'Protocol version: TLSv1.2' cli12-response
            grep -q "Ciphersuite: $suite" cli12-response
            grep -q 'ALPN protocol: http/1.1' cli12-response
            echo "TLS 1.2 CLI $suite passed in both directions"
        done
    done

    echo 'AES-256-CBC enc interoperated with OpenSSL'

    gcm=(-aes-256-gcm -pass file:enc.pass)
    head -c 16385 plaintext > gcm.plain
    "$pki" enc "${gcm[@]}" -iter 12345 -in gcm.plain -out gcm.enc
    "$pki" enc -d "${gcm[@]}" -in gcm.enc -out gcm.dec
    cmp gcm.plain gcm.dec
    "$pki" enc "${gcm[@]}" -in empty -out gcm-empty.enc
    "$pki" enc -d "${gcm[@]}" -in gcm-empty.enc -out gcm-empty.dec
    [[ ! -s gcm-empty.dec ]]
    # Independent known answer generated with Node's OpenSSL-backed AES-GCM.
    "$reference" base64 -d -in "$gcm_fixture" -out gcm-vector.enc
    printf '%s\n' gcm-known-answer > gcm-vector.pass
    printf '%s' 'Bhash AES-GCM known answer' > gcm-vector.plain
    "$pki" enc -d -aes-256-gcm -pass file:gcm-vector.pass -in gcm-vector.enc -out gcm-vector.dec
    cmp gcm-vector.plain gcm-vector.dec
    for offset in 11 12 28 40 "$(($(stat -c %s gcm.enc) - 1))"; do
        cp gcm.enc gcm-bad.enc
        flip_byte gcm-bad.enc "$offset"
        if "$pki" enc -d "${gcm[@]}" -in gcm-bad.enc -out gcm.dec; then
            echo "Accepted GCM tampering at offset $offset" >&2
            exit 1
        fi
        cmp gcm.plain gcm.dec
    done
    head -c -1 gcm.enc > gcm-bad.enc
    if "$pki" enc -d "${gcm[@]}" -in gcm-bad.enc -out gcm-absent.dec ||
       "$pki" enc -d -aes-256-gcm -pass file:gcm-vector.pass -in gcm.enc -out gcm-absent.dec; then
        echo 'Accepted truncated GCM ciphertext or a wrong password' >&2
        exit 1
    fi
    [[ ! -e gcm-absent.dec ]]
    if compgen -G '.bhash-enc-*' > /dev/null; then
        echo 'GCM left a temporary output behind' >&2
        exit 1
    fi
    echo 'AES-256-GCM enc round trips, independent known answer, and tamper rejection passed'

    kek=000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f
    printf '%s\n' "$kek" > cms.key
    dd if=/dev/urandom of=cms.plain bs=65537 count=1 status=none
    "$pki" cms -encrypt -binary -aes-256-gcm -secretkey file:cms.key -secretkeyid 010203 \
        -in cms.plain -outform DER -out cms-bhash.der
    "$reference" cms -decrypt -binary -inform DER -secretkey "$kek" -secretkeyid 010203 \
        -in cms-bhash.der -out cms-openssl.dec
    cmp cms.plain cms-openssl.dec
    "$reference" cms -encrypt -binary -aes-256-gcm -secretkey "$kek" -secretkeyid 010203 \
        -in cms.plain -outform DER -out cms-openssl.der
    "$pki" cms -decrypt -binary -inform DER -secretkey "$kek" \
        -in cms-openssl.der -out cms-bhash.dec
    cmp cms.plain cms-bhash.dec
    "$pki" cms -encrypt -aes-256-gcm -secretkey file:cms.key -secretkeyid 01 \
        -in empty -out cms-empty.der
    "$reference" cms -decrypt -binary -inform DER -secretkey "$kek" \
        -in cms-empty.der -out cms-empty.dec
    [[ ! -s cms-empty.dec ]]
    cp cms-openssl.der cms-bad.der
    flip_byte cms-bad.der "$(($(stat -c %s cms-bad.der) - 1))"
    if "$pki" cms -decrypt -secretkey file:cms.key -in cms-bad.der -out cms-bhash.dec ||
       "$pki" cms -decrypt -secretkey file:cms.key -secretkeyid 04 -in cms-openssl.der -out cms-bhash.dec; then
        echo 'Accepted a tampered CMS tag or a mismatched recipient identifier' >&2
        exit 1
    fi
    cmp cms.plain cms-bhash.dec
    printf '%064d\n' 0 > cms-wrong.key
    if "$pki" cms -decrypt -secretkey file:cms-wrong.key -in cms-openssl.der -out cms-absent.dec; then
        echo 'Accepted a wrong CMS key' >&2
        exit 1
    fi
    [[ ! -e cms-absent.dec ]]
    echo 'CMS AES-256-GCM interoperated with OpenSSL both ways and rejected tampering'
    "$reference" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out cms-recipient.key 2>/dev/null
    "$reference" req -new -x509 -key cms-recipient.key -set_serial 1 -subj '/CN=CMS Recipient' \
        -addext 'keyUsage=critical,keyEncipherment' -out cms-recipient.pem
    "$reference" req -new -x509 -key cms-recipient.key -set_serial 2 -subj '/CN=CMS Recipient' \
        -addext 'keyUsage=critical,keyEncipherment' -out cms-other.pem
    "$pki" cms -encrypt -binary -aes-256-gcm -in cms.plain -outform DER \
        -out cms-rsa-bhash.der cms-recipient.pem
    "$reference" cms -decrypt -binary -inform DER -in cms-rsa-bhash.der \
        -recip cms-recipient.pem -inkey cms-recipient.key -out cms-rsa-openssl.dec
    cmp cms.plain cms-rsa-openssl.dec
    oaep=(-keyopt rsa_padding_mode:oaep -keyopt rsa_oaep_md:sha256 -keyopt rsa_mgf1_md:sha256)
    "$reference" cms -encrypt -binary -aes-256-gcm -in cms.plain -outform DER \
        -out cms-rsa-oaep.der -recip cms-recipient.pem "${oaep[@]}"
    "$reference" cms -encrypt -binary -aes-256-gcm -in cms.plain -outform DER \
        -out cms-rsa-legacy.der -recip cms-recipient.pem
    "$pki" cms -decrypt -binary -inform DER -in cms-rsa-oaep.der -recip cms-recipient.pem \
        -inkey cms-recipient.key -out cms-rsa-bhash.dec
    cmp cms.plain cms-rsa-bhash.dec
    "$reference" pkey -in cms-recipient.key -traditional -out cms-recipient-pkcs1.key
    "$pki" cms -decrypt -inform DER -in cms-rsa-legacy.der \
        -inkey cms-recipient-pkcs1.key -out cms-rsa-bhash.dec
    cmp cms.plain cms-rsa-bhash.dec
    cp cms-rsa-oaep.der cms-rsa-bad.der
    flip_byte cms-rsa-bad.der "$(($(stat -c %s cms-rsa-bad.der) - 1))"
    if "$pki" cms -decrypt -in cms-rsa-bad.der -inkey cms-recipient.key -out cms-rsa-bhash.dec ||
       "$pki" cms -decrypt -in cms-rsa-oaep.der -recip cms-other.pem \
           -inkey cms-recipient.key -out cms-rsa-bhash.dec; then
        echo 'Accepted a tampered CMS tag or mismatched certificate' >&2
        exit 1
    fi
    cmp cms.plain cms-rsa-bhash.dec
    "$reference" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out cms-wrong-rsa.key 2>/dev/null
    if "$pki" cms -decrypt -in cms-rsa-legacy.der -inkey cms-wrong-rsa.key -out cms-rsa-absent.dec; then
        echo 'Accepted a wrong CMS RSA private key' >&2
        exit 1
    fi
    [[ ! -e cms-rsa-absent.dec ]]
    echo 'CMS RSA certificate recipients interoperated with OpenSSL both ways'

    "$reference" req -new -x509 -key cms-wrong-rsa.key -set_serial 3 -subj '/CN=CMS Recipient' \
        -addext 'keyUsage=critical,keyEncipherment' -out cms-second.pem
    "$pki" cms -encrypt -binary -aes-256-gcm -in cms.plain -outform DER -out cms-multi-bhash.der \
        cms-second.pem cms-recipient.pem
    "$reference" cms -cmsout -inform DER -in cms-multi-bhash.der -outform DER -out cms-multi-canonical.der
    cmp cms-multi-bhash.der cms-multi-canonical.der
    "$reference" cms -encrypt -binary -aes-256-gcm -in cms.plain -outform DER -out cms-multi-openssl.der \
        -recip cms-recipient.pem "${oaep[@]}" -recip cms-second.pem
    for suffix in recipient second; do
        key=cms-recipient.key
        if [[ $suffix == second ]]; then key=cms-wrong-rsa.key; fi
        "$reference" cms -decrypt -binary -inform DER -in cms-multi-bhash.der \
            -recip "cms-$suffix.pem" -inkey "$key" -out "cms-multi-openssl-$suffix.dec"
        cmp cms.plain "cms-multi-openssl-$suffix.dec"
        "$pki" cms -decrypt -binary -inform DER -in cms-multi-openssl.der \
            -recip "cms-$suffix.pem" -inkey "$key" -out "cms-multi-bhash-$suffix.dec"
        cmp cms.plain "cms-multi-bhash-$suffix.dec"
        "$pki" cms -decrypt -in cms-multi-openssl.der -inkey "$key" -out "cms-multi-key-$suffix.dec"
        cmp cms.plain "cms-multi-key-$suffix.dec"
    done
    "$reference" genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out cms-unlisted.key 2>/dev/null
    if "$pki" cms -decrypt -in cms-multi-openssl.der -inkey cms-unlisted.key -out cms-multi-absent.dec; then
        echo 'An unlisted key decrypted a multi-recipient CMS message' >&2
        exit 1
    fi
    [[ ! -e cms-multi-absent.dec ]]
    cp cms-multi-openssl.der cms-multi-bad.der
    flip_byte cms-multi-bad.der "$(($(stat -c %s cms-multi-bad.der) - 1))"
    if "$pki" cms -decrypt -in cms-multi-bad.der -inkey cms-wrong-rsa.key -out cms-multi-key-second.dec; then
        echo 'Accepted a tampered multi-recipient CMS message' >&2
        exit 1
    fi
    cmp cms.plain cms-multi-key-second.dec
    echo 'CMS AES-256-GCM interoperated with OpenSSL for both certificate recipients'

    for form in PEM SMIME; do
        "$pki" cms -encrypt -binary -aes-256-gcm -in cms.plain -outform "$form" -out "cms-$form-bhash" \
            -recip cms-recipient.pem -recip cms-second.pem
        "$reference" cms -encrypt -binary -aes-256-gcm -in cms.plain -outform "$form" -out "cms-$form-openssl" \
            -recip cms-recipient.pem "${oaep[@]}" -recip cms-second.pem
        for suffix in recipient second; do
            key=cms-recipient.key
            if [[ $suffix == second ]]; then key=cms-wrong-rsa.key; fi
            "$reference" cms -decrypt -binary -inform "$form" -in "cms-$form-bhash" \
                -recip "cms-$suffix.pem" -inkey "$key" -out "cms-$form-openssl-$suffix.dec"
            "$pki" cms -decrypt -binary -inform "$form" -in "cms-$form-openssl" \
                -recip "cms-$suffix.pem" -inkey "$key" -out "cms-$form-bhash-$suffix.dec"
            cmp cms.plain "cms-$form-openssl-$suffix.dec"
            cmp cms.plain "cms-$form-bhash-$suffix.dec"
        done
        "$reference" cms -cmsout -inform DER -in cms-multi-bad.der -outform "$form" -out "cms-$form-bad"
        if "$pki" cms -decrypt -inform "$form" -in "cms-$form-bad" -inkey cms-wrong-rsa.key \
            -out "cms-$form-bhash-second.dec"; then
            echo "Accepted a tampered $form CMS message" >&2
            exit 1
        fi
        cmp cms.plain "cms-$form-bhash-second.dec"
    done
    sed '/^-----END CMS-----/d' cms-PEM-openssl > cms-PEM-truncated
    if "$pki" cms -decrypt -inform PEM -in cms-PEM-truncated -inkey cms-recipient.key -out cms-PEM-absent; then
        echo 'Accepted a malformed CMS PEM envelope' >&2
        exit 1
    fi
    [[ ! -e cms-PEM-absent ]]
    echo 'Multi-recipient CMS PEM and S/MIME interoperated with OpenSSL both ways'

    "$reference" req -new -x509 -key cms-unlisted.key -subj '/CN=CMS Signing Root' \
        -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign,cRLSign' \
        -out cms-sign-ca.pem
    "$reference" req -new -key cms-recipient.key -subj '/CN=CMS Signer' -out cms-sign.csr
    printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'keyUsage=critical,digitalSignature' \
        'extendedKeyUsage=emailProtection' > cms-sign.ext
    "$reference" req -new -x509 -newkey rsa:2048 -noenc -keyout cms-sign-ca2.key \
        -subj '/CN=Second CMS Signing Root' -addext 'basicConstraints=critical,CA:TRUE' \
        -addext 'keyUsage=critical,keyCertSign,cRLSign' -out cms-sign-ca2.pem
    "$reference" req -new -key cms-wrong-rsa.key -subj '/CN=Second CMS Signer' -out cms-sign2.csr
    printf '%s\n' 'basicConstraints=critical,CA:TRUE,pathlen:0' 'keyUsage=critical,keyCertSign,cRLSign' > cms-sign-issuer.ext
    for issuer in cms-sign-issuer cms-sign-issuer2; do
        "$reference" genrsa -out "$issuer.key" 2048
        "$reference" req -new -key "$issuer.key" -subj "/CN=$issuer" -out "$issuer.csr"
    done
    "$reference" x509 -req -in cms-sign-issuer.csr -CA cms-sign-ca.pem -CAkey cms-unlisted.key \
        -set_serial 1 -extfile cms-sign-issuer.ext -out cms-sign-issuer.pem
    "$reference" x509 -req -in cms-sign-issuer2.csr -CA cms-sign-ca2.pem -CAkey cms-sign-ca2.key \
        -set_serial 1 -extfile cms-sign-issuer.ext -out cms-sign-issuer2.pem
    "$reference" x509 -req -in cms-sign.csr -CA cms-sign-issuer.pem -CAkey cms-sign-issuer.key \
        -set_serial 1 -extfile cms-sign.ext -out cms-signer.pem
    "$reference" x509 -req -in cms-sign2.csr -CA cms-sign-issuer2.pem -CAkey cms-sign-issuer2.key \
        -set_serial 1 -extfile cms-sign.ext -out cms-signer2.pem
    cat cms-sign-ca.pem cms-sign-ca2.pem > cms-sign-roots.pem
    cat cms-sign-issuer2.pem cms-sign-issuer.pem > cms-sign-intermediates.pem
    signers=(-signer cms-signer2.pem -inkey cms-wrong-rsa.key -signer cms-signer.pem -inkey cms-recipient.key)
    cp cms.plain cms-sign.plain
    printf '\000\r\n' >> cms-sign.plain
    for form in DER PEM SMIME; do
        for mode in detached attached; do
            signopt=()
            content=()
            if [[ $mode == attached ]]; then signopt=(-nodetach)
            elif [[ $form != SMIME ]]; then content=(-content cms-sign.plain)
            fi
            base="cms-sign-$form-$mode"
            "$pki" cms -sign -binary -md sha256 "${signers[@]}" -certfile cms-sign-intermediates.pem \
                -in cms-sign.plain -outform "$form" -out "$base-bhash" "${signopt[@]}"
            "$reference" cms -verify -binary -CAfile cms-sign-roots.pem -inform "$form" \
                -in "$base-bhash" -out "$base-openssl.dec" -signer "$base-verified.pem" "${content[@]}"
            cmp cms-sign.plain "$base-openssl.dec"
            [[ $(grep -c '^-----BEGIN CERTIFICATE-----' "$base-verified.pem") == 2 ]]
            "$reference" cms -sign -binary -md sha256 "${signers[@]}" -certfile cms-sign-intermediates.pem \
                -in cms-sign.plain -outform "$form" -out "$base-openssl" "${signopt[@]}"
            "$pki" cms -verify -binary -CAfile cms-sign-roots.pem -inform "$form" \
                -in "$base-openssl" -out "$base-bhash.dec" "${content[@]}"
            cmp cms-sign.plain "$base-bhash.dec"
        done
    done
    "$reference" cms -sign -binary -noattr -md sha256 -signer cms-signer.pem -inkey cms-recipient.key \
        -in cms-sign.plain -outform DER -out cms-sign-noattr.der
    "$pki" cms -verify -CAfile cms-sign-ca.pem -certfile cms-sign-issuer.pem \
        -in cms-sign-noattr.der -content cms-sign.plain -out cms-sign-noattr.dec
    cmp cms-sign.plain cms-sign-noattr.dec
    cp cms-sign.plain cms-sign-changed
    flip_byte cms-sign-changed 0
    cp cms-sign-DER-detached-openssl cms-sign-bad.der
    flip_byte cms-sign-bad.der "$(($(stat -c %s cms-sign-bad.der) - 1))"
    if "$pki" cms -verify -CAfile cms-sign-roots.pem -in cms-sign-bad.der \
           -content cms-sign.plain -out cms-sign-noattr.dec ||
       "$pki" cms -verify -noverify -in cms-sign-bad.der \
           -content cms-sign.plain -out cms-sign-noattr.dec ||
       "$pki" cms -verify -CAfile cms-sign-roots.pem -in cms-sign-DER-detached-openssl \
           -content cms-sign-changed -out cms-sign-noattr.dec; then
        echo 'Accepted a bad CMS signature, changed content, or untrusted signer' >&2
        exit 1
    fi
    for root in cms-sign-ca.pem cms-sign-ca2.pem; do
        if "$pki" cms -verify -CAfile "$root" -in cms-sign-DER-detached-openssl \
            -content cms-sign.plain -out cms-sign-noattr.dec; then
            echo 'Accepted a CMS message with only one signer trusted' >&2
            exit 1
        fi
    done
    cat cms-sign-issuer.pem cms-sign-ca2.pem > cms-sign-incomplete.pem
    "$pki" cms -sign -binary "${signers[@]}" -certfile cms-sign-incomplete.pem \
        -in cms-sign.plain -out cms-sign-incomplete.der
    cat cms-sign-intermediates.pem cms-sign-ca2.pem > cms-sign-with-root.pem
    "$pki" cms -sign -binary "${signers[@]}" -certfile cms-sign-with-root.pem \
        -in cms-sign.plain -out cms-sign-with-root.der
    if "$pki" cms -verify -CAfile cms-sign-roots.pem -in cms-sign-incomplete.der \
           -content cms-sign.plain -out cms-sign-noattr.dec ||
       "$pki" cms -verify -CAfile cms-sign-ca.pem -in cms-sign-with-root.der \
           -content cms-sign.plain -out cms-sign-noattr.dec ||
       "$pki" cms -sign "${signers[@]}" -certfile cms-sign.ext \
           -in cms-sign.plain -out cms-sign-noattr.dec; then
        echo 'Accepted a missing intermediate, an untrusted embedded root, or a malformed certfile' >&2
        exit 1
    fi
    if "$pki" cms -sign -in cms-sign.plain -out cms-sign-noattr.dec \
           -signer cms-signer.pem -inkey cms-recipient.key -signer cms-signer2.pem ||
       "$pki" cms -sign -in cms-sign.plain -out cms-sign-noattr.dec \
           -signer cms-signer.pem -inkey cms-recipient.key -signer cms-signer2.pem -inkey cms-recipient.key; then
        echo 'Accepted a missing or mismatched CMS signer key' >&2
        exit 1
    fi
    cmp cms-sign.plain cms-sign-noattr.dec
    echo 'CMS signers with certfile intermediates interoperated with OpenSSL in DER, PEM and S/MIME'

    : > cms-crl-index.txt
    for ca in cms-sign-ca cms-sign-ca2 cms-sign-issuer cms-sign-issuer2; do
        cakey="$ca.key"
        if [[ $ca == cms-sign-ca ]]; then cakey=cms-unlisted.key; fi
        "$pki" crl -CA "$ca.pem" -CAkey "$cakey" -out "$ca-bhash.crl"
        printf '%s\n' '[ca]' 'default_ca = issuer' '[issuer]' 'database = cms-crl-index.txt' \
            "certificate = $ca.pem" "private_key = $cakey" 'default_md = sha256' 'default_crl_days = 1' > cms-crl.cnf
        "$reference" ca -config cms-crl.cnf -gencrl -out "$ca-openssl.crl"
    done
    cat cms-sign-roots.pem cms-sign-{ca,ca2,issuer,issuer2}-bhash.crl > cms-crl-bhash.pem
    cat cms-sign-roots.pem cms-sign-{ca,ca2,issuer,issuer2}-openssl.crl > cms-crl-openssl.pem
    verified=(cms -verify -binary -inform DER -content cms-sign.plain)
    "$reference" "${verified[@]}" -out cms-crl-reference.dec -CAfile cms-crl-bhash.pem -crl_check_all -in cms-sign-DER-detached-bhash
    cmp cms-sign.plain cms-crl-reference.dec
    "$pki" "${verified[@]}" -out cms-crl.dec -CAfile cms-crl-openssl.pem -crl_check_all -in cms-sign-DER-detached-openssl
    cmp cms-sign.plain cms-crl.dec

    "$pki" crl -CA cms-sign-issuer2.pem -CAkey cms-sign-issuer2.key -revoke cms-signer2.pem -out cms-crl-revoked-signer.crl
    "$pki" crl -CA cms-sign-ca2.pem -CAkey cms-sign-ca2.key -revoke cms-sign-issuer2.pem -out cms-crl-revoked-issuer.crl
    cat cms-sign-{ca,ca2,issuer}-openssl.crl cms-crl-revoked-signer.crl > cms-crl-signer.crl
    cat cms-sign-{ca,issuer,issuer2}-openssl.crl cms-crl-revoked-issuer.crl > cms-crl-issuer.crl
    cat cms-sign-{issuer,issuer2}-openssl.crl > cms-crl-missing-issuer.crl
    "$reference" crl -in cms-sign-issuer2-openssl.crl -badsig -out cms-crl-badsig.crl
    cat cms-sign-{ca,ca2,issuer}-openssl.crl cms-crl-badsig.crl > cms-crl-invalid.crl
    "$reference" ca -config cms-crl.cnf -gencrl -crl_lastupdate 20000101000000Z \
        -crl_nextupdate 20000102000000Z -out cms-crl-expired.crl
    cat cms-sign-{ca,ca2,issuer}-openssl.crl cms-crl-expired.crl > cms-crl-stale.crl
    for kind in signer issuer missing-issuer invalid stale; do
        cat cms-sign-roots.pem "cms-crl-$kind.crl" > "cms-crl-$kind.pem"
        if "$reference" "${verified[@]}" -out cms-crl-reference.dec -CAfile "cms-crl-$kind.pem" \
               -crl_check_all -in cms-sign-DER-detached-bhash ||
           "$pki" "${verified[@]}" -out cms-crl.dec -CAfile cms-sign-roots.pem -CRLfile "cms-crl-$kind.crl" \
               -crl_check_all -in cms-sign-DER-detached-openssl; then
            echo "CMS verification accepted the $kind CRL case" >&2
            exit 1
        fi
        cmp cms-sign.plain cms-crl.dec
    done
    "$pki" "${verified[@]}" -out cms-crl.dec -CAfile cms-sign-roots.pem -CRLfile cms-crl-missing-issuer.crl \
        -crl_check -in cms-sign-DER-detached-openssl
    cmp cms-sign.plain cms-crl.dec
    echo 'CMS CRL checks interoperated with OpenSSL and rejected revoked signers and intermediate CAs'

    "$reference" genrsa -out cms-ocsp.key 2048
    "$reference" req -new -key cms-ocsp.key -subj '/CN=CMS OCSP Responder' -out cms-ocsp.csr
    printf '%s\n' 'keyUsage=critical,digitalSignature' 'extendedKeyUsage=OCSPSigning' 'noCheck=ignored' > cms-ocsp.ext
    "$reference" x509 -req -in cms-ocsp.csr -CA cms-sign-issuer.pem -CAkey cms-sign-issuer.key \
        -set_serial 2 -extfile cms-ocsp.ext -out cms-ocsp.pem
    ocsp_end=$(date -u -d '+1 day' +%y%m%d%H%M%SZ)
    ocsp_now=$(date -u +%y%m%d%H%M%SZ)
    printf 'V\t%s\t\t01\tunknown\t/CN=Issued certificate\n' "$ocsp_end" > cms-ocsp-good.txt
    printf 'R\t%s\t%s\t01\tunknown\t/CN=Revoked certificate\n' "$ocsp_end" "$ocsp_now" > cms-ocsp-revoked.txt
    : > cms-ocsp-unknown.txt
    ocsp_response() {
        local index=$1 ca=$2 cert=$3 responder=$4 key=$5 output=$6
        shift 6
        "$reference" ocsp -index "cms-ocsp-$index.txt" -CA "$ca.pem" -issuer "$ca.pem" \
            -rsigner "$responder.pem" -rkey "$key.key" -rmd sha256 -no_nonce "$@" \
            -cert "$cert.pem" -respout "$output.der"
    }
    ocsp_response good cms-sign-ca cms-sign-issuer cms-sign-ca cms-unlisted cms-ocsp-root -ndays 1
    ocsp_response good cms-sign-ca2 cms-sign-issuer2 cms-sign-ca2 cms-sign-ca2 cms-ocsp-root2 -ndays 1
    ocsp_response good cms-sign-issuer cms-signer cms-ocsp cms-ocsp cms-ocsp-signer -ndays 1 -sha256 -resp_key_id
    ocsp_response good cms-sign-issuer2 cms-signer2 cms-sign-issuer2 cms-sign-issuer2 cms-ocsp-signer2 -ndays 1
    "$reference" ocsp -respin cms-ocsp-signer.der -issuer cms-sign-issuer.pem -sha256 -cert cms-signer.pem \
        -no_nonce -verify_other cms-sign-issuer.pem -CAfile cms-sign-roots.pem
    ocsp_response revoked cms-sign-ca2 cms-sign-issuer2 cms-sign-ca2 cms-sign-ca2 cms-ocsp-revoked-issuer -ndays 1
    ocsp_response revoked cms-sign-issuer2 cms-signer2 cms-sign-issuer2 cms-sign-issuer2 cms-ocsp-revoked-signer -ndays 1
    ocsp_response unknown cms-sign-issuer2 cms-signer2 cms-sign-issuer2 cms-sign-issuer2 cms-ocsp-unknown -ndays 1
    ocsp_response good cms-sign-issuer2 cms-signer2 cms-sign-issuer2 cms-sign-issuer2 cms-ocsp-badsig -ndays 1 -badsig
    ocsp_response good cms-sign-issuer2 cms-signer2 cms-sign-issuer2 cms-sign-issuer2 cms-ocsp-no-expiry
    ocsp_response good cms-sign-issuer2 cms-signer2 cms-signer2 cms-wrong-rsa cms-ocsp-unauthorized -ndays 1
    python3 "$cli_ocsp" "$pki" "$reference"

    ocsp_base=(-OCSPfile cms-ocsp-root.der -OCSPfile cms-ocsp-root2.der -OCSPfile cms-ocsp-signer.der)
    "$pki" "${verified[@]}" -out cms-ocsp.dec -CAfile cms-sign-roots.pem -in cms-sign-DER-detached-openssl \
        "${ocsp_base[@]}" -OCSPfile cms-ocsp-signer2.der
    cmp cms-sign.plain cms-ocsp.dec
    "$reference" "${verified[@]}" -out cms-ocsp-reference.dec -CAfile cms-sign-roots.pem -in cms-sign-DER-detached-bhash
    cmp cms-sign.plain cms-ocsp-reference.dec
    for bad in revoked-signer unknown badsig no-expiry unauthorized; do
        if "$pki" "${verified[@]}" -out cms-ocsp.dec -CAfile cms-sign-roots.pem -in cms-sign-DER-detached-openssl \
            "${ocsp_base[@]}" -OCSPfile "cms-ocsp-$bad.der"; then
            echo "CMS verification accepted the $bad OCSP response" >&2
            exit 1
        fi
    done
    for issuer_status in cms-ocsp-revoked-issuer.der cms-ocsp-signer.der; do
        if "$pki" "${verified[@]}" -out cms-ocsp.dec -CAfile cms-sign-roots.pem -in cms-sign-DER-detached-openssl \
            -OCSPfile cms-ocsp-root.der -OCSPfile "$issuer_status" -OCSPfile cms-ocsp-signer.der \
            -OCSPfile cms-ocsp-signer2.der; then
            echo 'CMS verification accepted a revoked intermediate or missing OCSP status' >&2
            exit 1
        fi
    done
    cmp cms-sign.plain cms-ocsp.dec
    echo 'CMS OCSP verification accepted OpenSSL responses and rejected revoked signers and intermediates'

    for name in root intermediate server; do
        "$pki" genrsa -out "$name.key" 2048
        [[ $(stat -c %a "$name.key") == 600 ]]
        "$reference" pkey -in "$name.key" -check -noout
    done
    "$pki" req -x509 -new -nodes -key root.key -sha256 -days 1024 -subj /CN=Root -out root.pem
    "$pki" req -new -key intermediate.key -subj /CN=Intermediate -out intermediate.csr
    "$reference" req -in intermediate.csr -verify -noout
    "$pki" x509 -req -in intermediate.csr -CA root.pem -CAkey root.key -CAcreateserial \
        -out intermediate.pem -days 825 -sha256 \
        -extfile <(printf 'basicConstraints=critical,CA:TRUE,pathlen:0\n')
    "$reference" pkey -in server.key -out server-pkcs8.key
    "$pki" req -new -key server-pkcs8.key -subj /CN=example.com -out server.csr
    "$reference" req -in server.csr -verify -noout
    for issuer in root intermediate; do
        "$pki" x509 -req -in server.csr -CA "$issuer.pem" -CAkey "$issuer.key" -CAcreateserial \
            -out "server-$issuer.pem" -days 825 -sha256 \
            -extfile <(printf 'subjectAltName=DNS:example.com,IP:127.0.0.1\n')
    done
    "$reference" verify -x509_strict -CAfile root.pem -verify_hostname example.com server-root.pem

    # Compare original DER and the CLI's rendered fields with OpenSSL.
    for algorithm in RSA EC ED25519; do
        "$reference" req -new -x509 -key "native-$algorithm.pem" -days 2 -set_serial 0x80AB \
            -subj '/C=US/O=Example Labs/OU=Test/CN=site.example.test' \
            -addext 'subjectAltName=DNS:site.example.test,IP:127.0.0.1,IP:2001:db8::1' \
            -addext 'keyUsage=critical,digitalSignature' -addext 'extendedKeyUsage=serverAuth,clientAuth' \
            -out "inspect-$algorithm.pem"
        "$reference" x509 -in "inspect-$algorithm.pem" -outform DER -out "inspect-$algorithm.der"
        "$pki" x509 -in "inspect-$algorithm.pem" -outform DER -out "native-$algorithm.crt"
        cmp "inspect-$algorithm.der" "native-$algorithm.crt"
        "$pki" x509 -inform DER -outform PEM <"inspect-$algorithm.der" >"native-$algorithm-cert.pem"
        "$reference" x509 -in "native-$algorithm-cert.pem" -outform DER -out "reference-$algorithm.crt"
        cmp "inspect-$algorithm.der" "reference-$algorithm.crt"
        for field in -subject -issuer -serial -dates -startdate -enddate -subject_hash -issuer_hash -pubkey -fingerprint -ocspid; do
            "$pki" x509 -in "inspect-$algorithm.pem" -noout "$field" >inspect-native
            "$reference" x509 -in "inspect-$algorithm.pem" -noout "$field" >inspect-ref
            diff -u inspect-ref inspect-native
        done
        for digest in sha256 sha384 sha512; do
            "$pki" x509 -inform DER -in "inspect-$algorithm.der" -noout -fingerprint "-$digest" >inspect-native
            "$reference" x509 -in "inspect-$algorithm.pem" -noout -fingerprint "-$digest" >inspect-ref
            diff -u inspect-ref inspect-native
        done
        "$pki" x509 -in "inspect-$algorithm.pem" -noout -text >inspect-text
        grep -q 'Certificate:' inspect-text
        grep -q 'Public Key Algorithm:' inspect-text
        grep -q 'DNS:site.example.test, IP Address:127.0.0.1' inspect-text
        grep -q 'Signature Value:' inspect-text
        "$pki" x509 -in "inspect-$algorithm.pem" -noout -ext subjectAltName,keyUsage,extendedKeyUsage >inspect-native
        "$reference" x509 -in "inspect-$algorithm.pem" -noout -ext subjectAltName,keyUsage,extendedKeyUsage >inspect-ref
        diff -u inspect-ref inspect-native
        "$pki" x509 -inform DER -in "inspect-$algorithm.der" -noout -ext subjectAltName,keyUsage,extendedKeyUsage >inspect-native
        diff -u inspect-ref inspect-native
        echo "Linux x509 $algorithm passed OpenSSL inspection and PEM/DER interoperability"
    done
    for field in -subject -issuer; do
        "$pki" x509 -in inspect-RSA.pem -noout -nameopt RFC2253 "$field" >inspect-native
        "$reference" x509 -in inspect-RSA.pem -noout -nameopt RFC2253 "$field" >inspect-ref
        diff -u inspect-ref inspect-native
    done
    "$pki" x509 -in inspect-RSA.pem -noout -dateopt iso_8601 -dates -modulus >inspect-native
    "$reference" x509 -in inspect-RSA.pem -noout -dateopt iso_8601 -dates -modulus >inspect-ref
    diff -u inspect-ref inspect-native
    "$pki" x509 -in inspect-RSA.pem -checkend 0 -noout
    if "$pki" x509 -in inspect-RSA.pem -checkend 31536000 -noout; then exit 1; fi
    "$reference" x509 -req -in server.csr -CA root.pem -CAkey root.key -set_serial 7 \
        -not_before 20200101000000Z -not_after 20210101000000Z -out expired-inspect.pem
    "$pki" x509 -in expired-inspect.pem -noout -dates >inspect-native
    "$reference" x509 -in expired-inspect.pem -noout -dates >inspect-ref
    diff -u inspect-ref inspect-native
    if "$pki" x509 -in expired-inspect.pem -checkend 0 -noout; then exit 1; fi
    "$pki" x509 -in server-root.pem -outform DER >issued.der
    "$reference" x509 -in server-root.pem -outform DER >issued-reference.der
    cmp issued.der issued-reference.der
    head -c -1 issued.der >truncated.der
    cat issued.der issued.der >concatenated.der
    for input in truncated.der concatenated.der; do
        if "$pki" x509 -inform DER -in "$input" -out rejected.crt; then exit 1; fi
    done
    if "$pki" x509 -in server.csr -out rejected.crt; then exit 1; fi
    if "$pki" x509 -in server-root.pem -inform DER -out rejected.crt; then exit 1; fi
    if "$pki" x509 -in server-root.pem -outform DER -subject -out rejected.crt; then exit 1; fi
    test ! -e rejected.crt
    echo 'Linux x509 rejected malformed certificates and mixed binary and text output'
    path=(-CAfile root.pem -untrusted intermediate.pem)
    "$reference" verify -x509_strict -purpose sslserver "${path[@]}" -verify_hostname example.com \
        -verify_ip 127.0.0.1 server-intermediate.pem
    "$reference" verify -x509_strict -purpose sslclient "${path[@]}" server-intermediate.pem
    "$pki" verify "${path[@]}" -verify_hostname EXAMPLE.COM -verify_ip 127.0.0.1 server-intermediate.pem
    if "$pki" verify "${path[@]}" -verify_hostname other.example server-intermediate.pem; then
        echo 'Accepted the wrong DNS name' >&2
        exit 1
    fi
    if "$pki" x509 -req -in server.csr -CA root.pem -CAkey intermediate.key -out bad.pem; then
        echo 'Accepted a mismatched CA key' >&2
        exit 1
    fi
    "$reference" req -in server.csr -outform DER -out bad.der
    flip_byte bad.der "$(($(stat -c %s bad.der) - 1))"
    {
        printf '%s\n' '-----BEGIN CERTIFICATE REQUEST-----'
        base64 -w 64 bad.der
        printf '%s\n' '-----END CERTIFICATE REQUEST-----'
    } > bad.csr
    if "$pki" x509 -req -in bad.csr -CA root.pem -CAkey root.key -out bad.pem; then
        echo 'Accepted a CSR with an invalid signature' >&2
        exit 1
    fi
    "$pki" crl -CA root.pem -CAkey root.key -out root.crl
    "$pki" crl -CA intermediate.pem -CAkey intermediate.key -out clean.crl
    "$pki" crl -CA intermediate.pem -CAkey intermediate.key -revoke server-intermediate.pem -out revoked.crl
    "$reference" crl -in revoked.crl -CAfile intermediate.pem -verify -noout
    cat root.crl clean.crl > bundle.crl
    "$reference" verify -x509_strict "${path[@]}" -CRLfile bundle.crl -crl_check_all server-intermediate.pem
    "$pki" verify "${path[@]}" -CRLfile bundle.crl -crl_check_all server-intermediate.pem
    if "$pki" verify "${path[@]}" -CRLfile root.crl -crl_check server-intermediate.pem; then
        echo 'Accepted a CRL for the wrong issuer' >&2
        exit 1
    fi
    status=0
    "$pki" verify "${path[@]}" -CRLfile revoked.crl -crl_check server-intermediate.pem || status=$?
    [[ $status == 2 ]]
    if "$reference" verify "${path[@]}" -CRLfile revoked.crl -crl_check server-intermediate.pem > revoked.log 2>&1; then
        echo 'OpenSSL accepted a revoked certificate' >&2
        exit 1
    fi
    grep -q 'certificate revoked' revoked.log

    cat > ca.cnf <<'EOF'
[ca]
default_ca = issuer
[issuer]
database = index.txt
certificate = intermediate.pem
private_key = intermediate.key
default_md = sha256
default_crl_days = 1
EOF
    serial=$("$reference" x509 -in server-intermediate.pem -noout -serial)
    printf 'R\t%s\t%s\t%s\tunknown\t/CN=example.com\n' \
        "$(date -u -d '+1 day' +%y%m%d%H%M%SZ)" "$(date -u +%y%m%d%H%M%SZ)" \
        "${serial#serial=}" > index.txt
    "$reference" ca -config ca.cnf -gencrl -out openssl.crl
    status=0
    "$pki" verify "${path[@]}" -CRLfile openssl.crl -crl_check server-intermediate.pem || status=$?
    [[ $status == 2 ]]

    "$pki" ca -init -db issuer-db -CA intermediate.pem
    "$pki" ca -gencrl -db issuer-db -CA intermediate.pem -CAkey intermediate.key -out db-clean.crl
    issuers=()
    for label in first second third; do
        "$pki" x509 -req -db issuer-db -in server.csr -CA intermediate.pem \
            -CAkey intermediate.key -out "db-$label.pem" &
        issuers+=("$!")
    done
    for pid in "${issuers[@]}"; do wait "$pid"; done
    "$pki" ca -revoke db-first.pem -db issuer-db -CA intermediate.pem &
    first_revoker=$!
    "$pki" ca -revoke db-second.pem -db issuer-db -CA intermediate.pem &
    second_revoker=$!
    wait "$first_revoker"
    wait "$second_revoker"
    "$pki" ca -revoke db-first.pem -db issuer-db -CA intermediate.pem
    if "$pki" ca -revoke server-intermediate.pem -db issuer-db -CA intermediate.pem; then
        echo 'Accepted revocation of an untracked certificate' >&2
        exit 1
    fi
    if "$pki" ca -gencrl -db issuer-db -CA root.pem -CAkey root.key -out wrong-issuer.crl; then
        echo 'Accepted a CA database for a different issuer' >&2
        exit 1
    fi
    "$pki" ca -gencrl -db issuer-db -CA intermediate.pem -CAkey intermediate.key -out db-revoked.crl
    before=$("$reference" crl -in db-clean.crl -noout -crlnumber)
    after=$("$reference" crl -in db-revoked.crl -noout -crlnumber)
    (( ${after#crlNumber=} > ${before#crlNumber=} ))
    "$reference" crl -in db-revoked.crl -CAfile intermediate.pem -verify -noout
    "$reference" verify "${path[@]}" -CRLfile db-revoked.crl -crl_check db-third.pem
    "$pki" verify "${path[@]}" -CRLfile db-revoked.crl -crl_check db-third.pem
    for label in first second; do
        status=0
        "$pki" verify "${path[@]}" -CRLfile db-revoked.crl -crl_check "db-$label.pem" || status=$?
        [[ $status == 2 ]]
        if "$reference" verify "${path[@]}" -CRLfile db-revoked.crl -crl_check "db-$label.pem" > revoked.log 2>&1; then
            echo 'OpenSSL accepted a database-revoked certificate' >&2
            exit 1
        fi
        grep -q 'certificate revoked' revoked.log
    done

    printf '%s\n' 'pfx-test-password' > password
    printf '%s\n' 'wrong-password' > wrong-password
    "$pki" pkcs12 -export -inkey server.key -passout file:password -out bhash.p12
    [[ $(stat -c %a bhash.p12) == 600 ]]
    "$reference" pkcs12 -in bhash.p12 -passin file:password -nocerts -noenc -out openssl-import.key
    # Include two intermediates and the root, with an EC signer on the leaf.
    "$pki" x509 -req -in intermediate.csr -CA root.pem -CAkey root.key -out upper.pem \
        -extfile <(printf 'basicConstraints=critical,CA:TRUE,pathlen:1\n')
    "$reference" genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out lower.key
    "$reference" req -new -key lower.key -subj '/CN=Lower CA' -out lower.csr
    "$reference" x509 -req -in lower.csr -CA upper.pem -CAkey intermediate.key -set_serial 101 \
        -out lower.pem -days 30 -extfile <(printf '%s\n' 'basicConstraints=critical,CA:TRUE,pathlen:0' \
            'keyUsage=critical,keyCertSign,cRLSign' 'subjectKeyIdentifier=hash' 'authorityKeyIdentifier=keyid')
    "$reference" x509 -req -in server.csr -CA lower.pem -CAkey lower.key -set_serial 102 \
        -out pfx-leaf.pem -days 30 -extfile <(printf '%s\n' 'basicConstraints=critical,CA:FALSE' \
            'keyUsage=critical,digitalSignature' 'subjectKeyIdentifier=hash' 'authorityKeyIdentifier=keyid' \
            'subjectAltName=DNS:example.com,IP:127.0.0.1')
    cat lower.pem upper.pem root.pem > pfx-ca.pem
    cat pfx-leaf.pem pfx-ca.pem > pfx-certs.pem
    "$reference" pkcs12 -export -inkey server.key -in pfx-leaf.pem \
        -certfile pfx-ca.pem -passout file:password -out openssl.p12
    "$pki" pkcs12 -in openssl.p12 -passin file:password -noenc -out bhash-import.key
    [[ $(stat -c %a bhash-import.key) == 600 ]]
    awk '/^-----BEGIN CERTIFICATE-----$/, /^-----END CERTIFICATE-----$/' bhash-import.key > bhash-certs.pem
    cmp pfx-certs.pem bhash-certs.pem
    "$pki" pkcs12 -in openssl.p12 -passin file:password -nokeys -cacerts -out bhash-ca.pem
    "$pki" pkcs12 -in openssl.p12 -passin file:password -nokeys -clcerts -out bhash-leaf.pem
    cmp pfx-ca.pem bhash-ca.pem
    cmp pfx-leaf.pem bhash-leaf.pem
    "$reference" verify -x509_strict -CAfile root.pem -untrusted bhash-ca.pem bhash-leaf.pem
    "$pki" pkcs12 -in openssl.p12 -passin file:password -noenc -nocerts -out bhash-key-only.pem
    if grep -q 'BEGIN CERTIFICATE' bhash-key-only.pem; then
        echo 'A certificate was emitted with -nocerts' >&2
        exit 1
    fi
    "$pki" pkcs12 -export -inkey server.key -in pfx-leaf.pem -certfile pfx-ca.pem \
        -passout file:password -out bhash-chain.p12
    "$reference" pkcs12 -in bhash-chain.p12 -passin file:password -nocerts -noenc -out openssl-chain.key
    "$reference" pkcs12 -in bhash-chain.p12 -passin file:password -nokeys -clcerts -out openssl-leaf.pem
    "$reference" pkcs12 -in bhash-chain.p12 -passin file:password -nokeys -cacerts -out openssl-ca.pem
    awk '/^-----BEGIN CERTIFICATE-----$/, /^-----END CERTIFICATE-----$/' openssl-leaf.pem > openssl-leaf-only.pem
    awk '/^-----BEGIN CERTIFICATE-----$/, /^-----END CERTIFICATE-----$/' openssl-ca.pem > openssl-ca-only.pem
    cmp pfx-leaf.pem openssl-leaf-only.pem
    cmp pfx-ca.pem openssl-ca-only.pem
    "$reference" verify -x509_strict -CAfile root.pem -untrusted openssl-ca-only.pem openssl-leaf-only.pem

    # Build the same chain with both implementations from unordered candidates.
    cat upper.pem db-third.pem lower.pem > untrusted.pem
    auto_export() {
        "$pki" pkcs12 -export -chain -inkey server.key -passout file:password "$@"
    }
    auto_export -in pfx-leaf.pem -CAfile root.pem -untrusted untrusted.pem -out bhash-auto.p12
    "$reference" pkcs12 -export -chain -inkey server.key -in pfx-leaf.pem \
        -CAfile root.pem -untrusted untrusted.pem -passout file:password -out openssl-auto.p12
    "$pki" pkcs12 -in openssl-auto.p12 -passin file:password -nokeys -out bhash-auto-certs.pem
    cmp pfx-certs.pem bhash-auto-certs.pem
    "$reference" pkcs12 -in bhash-auto.p12 -passin file:password -nokeys -out openssl-auto-certs.pem
    awk '/^-----BEGIN CERTIFICATE-----$/, /^-----END CERTIFICATE-----$/' openssl-auto-certs.pem > auto-certs.pem
    cmp pfx-certs.pem auto-certs.pem
    "$reference" pkcs12 -in bhash-auto.p12 -passin file:password -nocerts -noenc -out openssl-auto.key

    # A matching cross-signature with a dead end must leave another route available.
    "$pki" req -x509 -new -key server.key -subj /CN=OtherRoot -out other-root.pem
    "$reference" x509 -req -in lower.csr -CA other-root.pem -CAkey server.key -set_serial 103 \
        -out lower-cross.pem -days 30 -extfile <(printf '%s\n' 'basicConstraints=critical,CA:TRUE,pathlen:0' \
            'keyUsage=critical,keyCertSign,cRLSign' 'subjectKeyIdentifier=hash' 'authorityKeyIdentifier=keyid')
    cat lower-cross.pem untrusted.pem > cross-candidates.pem
    auto_export -in pfx-leaf.pem -CAfile root.pem -untrusted cross-candidates.pem -out bhash-cross.p12
    "$pki" pkcs12 -in bhash-cross.p12 -passin file:password -nokeys -out cross-certs.pem
    cmp pfx-certs.pem cross-certs.pem
    auto_export -in server-root.pem -CAfile root.pem -out bhash-direct.p12
    "$pki" pkcs12 -in bhash-direct.p12 -passin file:password -nokeys -cacerts -out direct-ca.pem
    cmp root.pem direct-ca.pem

    mkdir hashed-trust empty-trust gap-trust canonical-trust
    "$pki" req -x509 -new -key server.key -subj /CN=Root -out root-collision.pem
    root_hash=$("$reference" x509 -in root.pem -noout -subject_hash)
    [[ $("$reference" x509 -in root-collision.pem -noout -subject_hash) == "$root_hash" ]]
    upper_hash=$("$reference" x509 -in upper.pem -noout -subject_hash)
    ln -s ../root-collision.pem "hashed-trust/$root_hash.0"
    ln -s ../root.pem "hashed-trust/$root_hash.1"
    ln -s ../upper.pem "hashed-trust/$upper_hash.0"
    ln -s ../root.pem "gap-trust/$root_hash.1"

    auto_export -in pfx-leaf.pem -CApath hashed-trust -untrusted lower.pem -out bhash-capath.p12
    "$reference" pkcs12 -export -chain -inkey server.key -in pfx-leaf.pem -no-CAfile -no-CAstore \
        -CApath hashed-trust -untrusted lower.pem -passout file:password -out openssl-capath.p12
    "$pki" pkcs12 -in openssl-capath.p12 -passin file:password -nokeys -out capath-bhash-certs.pem
    cmp pfx-certs.pem capath-bhash-certs.pem
    "$reference" pkcs12 -in bhash-capath.p12 -passin file:password -nokeys -out capath-openssl.pem
    awk '/^-----BEGIN CERTIFICATE-----$/, /^-----END CERTIFICATE-----$/' capath-openssl.pem > capath-certs.pem
    cmp pfx-certs.pem capath-certs.pem
    auto_export -in pfx-leaf.pem -CAfile root.pem -CApath hashed-trust -untrusted lower.pem -out combined.p12
    "$pki" pkcs12 -in combined.p12 -passin file:password -nokeys -out combined-certs.pem
    cmp pfx-certs.pem combined-certs.pem
    if auto_export -in server-root.pem -CApath gap-trust -out gap.p12; then
        echo 'Accepted a CApath entry beyond a missing suffix' >&2
        exit 1
    fi
    [[ ! -e gap.p12 ]]

    # Exercise whitespace, mixed case, and DER sorting within an RDN.
    "$reference" req -x509 -new -key root.key -days 30 \
        -subj '/O=  Research   Group  /OU=LOOKUP+CN= Root   Name ' \
        -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign' \
        -addext 'subjectKeyIdentifier=hash' -out canonical-trust/root.pem
    "$reference" rehash canonical-trust
    "$reference" x509 -req -in server.csr -CA canonical-trust/root.pem -CAkey root.key \
        -set_serial 104 -days 25 -out canonical-leaf.pem \
        -extfile <(printf '%s\n' 'basicConstraints=critical,CA:FALSE' 'authorityKeyIdentifier=keyid')
    auto_export -in canonical-leaf.pem -CApath canonical-trust -out canonical.p12
    "$reference" pkcs12 -in canonical.p12 -passin file:password -nokeys -cacerts -out canonical-ca.pem
    awk '/^-----BEGIN CERTIFICATE-----$/, /^-----END CERTIFICATE-----$/' canonical-ca.pem > canonical-cert.pem
    cmp canonical-trust/root.pem canonical-cert.pem

    # Populate a default bundle larger than the old certificate collection limit.
    if [[ -r /etc/ssl/certs/ca-certificates.crt ]]; then
        cat /etc/ssl/certs/ca-certificates.crt > default.pem
    else
        for ((i = 0; i < 100; i++)); do cat other-root.pem; done > default.pem
    fi
    cat root.pem >> default.pem
    SSL_CERT_FILE=$PWD/default.pem SSL_CERT_DIR=$PWD/empty-trust \
        auto_export -in pfx-leaf.pem -untrusted untrusted.pem -out default-file.p12
    SSL_CERT_FILE=$PWD/default.pem SSL_CERT_DIR=$PWD/empty-trust \
        "$reference" pkcs12 -export -chain -inkey server.key -in pfx-leaf.pem -untrusted untrusted.pem \
        -passout file:password -out openssl-default.p12
    "$pki" pkcs12 -in openssl-default.p12 -passin file:password -nokeys -out default-reference-certs.pem
    cmp pfx-certs.pem default-reference-certs.pem
    SSL_CERT_FILE=$PWD/other-root.pem SSL_CERT_DIR=$PWD/empty-trust:$PWD/hashed-trust \
        auto_export -in pfx-leaf.pem -untrusted lower.pem -out default-dir.p12
    for bundle in default-file default-dir; do
        "$reference" pkcs12 -in "$bundle.p12" -passin file:password -nokeys -out "$bundle.pem"
        awk '/^-----BEGIN CERTIFICATE-----$/, /^-----END CERTIFICATE-----$/' "$bundle.pem" > default-certs.pem
        cmp pfx-certs.pem default-certs.pem
    done
    if SSL_CERT_FILE=$PWD/default.pem SSL_CERT_DIR=$PWD/hashed-trust \
        auto_export -in pfx-leaf.pem -CAfile other-root.pem -untrusted untrusted.pem -out ambient.p12; then
        echo 'Used default trust despite an explicit trust source' >&2
        exit 1
    fi
    [[ ! -e ambient.p12 ]]

    cat lower.pem intermediate.pem > blocked-pathlen.pem
    "$reference" x509 -in pfx-leaf.pem -outform DER -out bad-chain.der
    flip_byte bad-chain.der "$(($(stat -c %s bad-chain.der) - 1))"
    {
        printf '%s\n' '-----BEGIN CERTIFICATE-----'
        base64 -w 64 bad-chain.der
        printf '%s\n' '-----END CERTIFICATE-----'
    } > bad-chain.pem
    for label in missing pathlen wrong-root bad-signature; do
        case $label in
            missing) leaf=pfx-leaf.pem; anchors=root.pem; candidates=upper.pem ;;
            pathlen) leaf=pfx-leaf.pem; anchors=root.pem; candidates=blocked-pathlen.pem ;;
            wrong-root) leaf=pfx-leaf.pem; anchors=other-root.pem; candidates=pfx-ca.pem ;;
            bad-signature) leaf=bad-chain.pem; anchors=root.pem; candidates=untrusted.pem ;;
        esac
        if auto_export -in "$leaf" -CAfile "$anchors" -untrusted "$candidates" -out "$label.p12"; then
            echo "Accepted an invalid chain ($label)" >&2
            exit 1
        fi
        [[ ! -e $label.p12 ]]
    done

    if "$pki" pkcs12 -export -inkey root.key -in pfx-leaf.pem -certfile pfx-ca.pem \
        -passout file:password -out mismatch.p12; then
        echo 'Accepted a leaf certificate for a different private key' >&2
        exit 1
    fi
    [[ ! -e mismatch.p12 ]]
    { cat pfx-ca.pem; printf '%s\n' '-----BEGIN CERTIFICATE-----'; } > malformed-chain.pem
    if "$pki" pkcs12 -export -inkey server.key -in pfx-leaf.pem -certfile malformed-chain.pem \
        -passout file:password -out malformed.p12; then
        echo 'Accepted a truncated certificate in the CA bundle' >&2
        exit 1
    fi
    [[ ! -e malformed.p12 ]]
    "$reference" pkey -in server.key -pubout -out expected.pub
    for key in openssl-import.key openssl-chain.key openssl-auto.key bhash-import.key bhash-key-only.pem; do
        "$reference" pkey -in "$key" -check -noout
        "$reference" pkey -in "$key" -pubout -out actual.pub
        cmp expected.pub actual.pub
    done
    "$pki" req -new -key openssl.p12 -passin file:password -subj /CN=Pkcs12 -out pfx.csr
    "$reference" req -in pfx.csr -verify -noout
    "$reference" pkcs12 -export -inkey intermediate.key -nocerts -passout file:password -out issuer.p12
    "$pki" ca -gencrl -db issuer-db -CA intermediate.pem -CAkey issuer.p12 \
        -passin file:password -out pfx-signed.crl
    "$reference" crl -in pfx-signed.crl -CAfile intermediate.pem -verify -noout
    if "$pki" pkcs12 -in openssl.p12 -passin file:wrong-password -noenc -out wrong.key; then
        echo 'Accepted the wrong PKCS#12 password' >&2
        exit 1
    fi
    [[ ! -e wrong.key ]]
    cp openssl.p12 tampered.p12
    flip_byte tampered.p12 80
    if "$pki" pkcs12 -in tampered.p12 -passin file:password -noenc -out tampered.key; then
        echo 'Accepted the tampered PKCS#12 file' >&2
        exit 1
    fi
    [[ ! -e tampered.key ]]
)
readelf -W -l "$pki" > build/pki-program-headers.txt
readelf -d "$pki" > build/pki-dynamic.txt
if grep -Eq '^[[:space:]]+(INTERP|DYNAMIC)[[:space:]]' build/pki-program-headers.txt ||
    grep -q '(NEEDED)' build/pki-dynamic.txt; then
    echo 'Unexpected ELF interpreter or dynamic dependency in bhash-openssl' >&2
    exit 1
fi
echo "PKI interoperability passed with $version"
echo 'bhash-openssl has no undefined symbols, ELF interpreter, or DT_NEEDED entries'
