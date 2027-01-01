# Bhash OpenSSL milestone

## Precompiled downloads

Choose the standalone CLI or the static library ZIP for your operating
system and architecture. See [all releases](https://github.com/bhashitva/bhash-openssl/releases)
for earlier builds.

| Platform | CLI | Library with headers |
| --- | --- | --- |
| Linux x86-64 | [bhash-openssl-linux-x86_64](https://github.com/bhashitva/bhash-openssl/releases/latest/download/bhash-openssl-linux-x86_64) | [Linux ZIP](https://github.com/bhashitva/bhash-openssl/releases/latest/download/bhash-openssl-lib-linux-x86_64.zip) |
| Linux ARM64 | `bhash-openssl-linux-arm64` | `bhash-openssl-lib-linux-arm64.zip` |
| Windows x86-64 | [bhash-openssl-windows-x86_64.exe](https://github.com/bhashitva/bhash-openssl/releases/latest/download/bhash-openssl-windows-x86_64.exe) | [Windows ZIP](https://github.com/bhashitva/bhash-openssl/releases/latest/download/bhash-openssl-lib-windows-x86_64.zip) |

The ARM64 downloads will be included in the next binary release. On Linux,
make the downloaded CLI executable with `chmod +x` and run it with `-help`.
On Windows, run
`.\bhash-openssl-windows-x86_64.exe -help` in PowerShell.

Each ZIP includes both static libraries, the native and English headers,
two C examples and [linking instructions](tools/release/README.md).
Use the [SHA256SUMS file](https://github.com/bhashitva/bhash-openssl/releases/latest/download/SHA256SUMS)
to verify your downloads. A `binaries-*` or `v*` tag builds and checks
both platforms and publishes the files with the Hindi PDFs. The
`guides-*` tags are for documentation releases.

## हिंदी मार्गदर्शिकाएँ

| मार्गदर्शिका | स्रोत | PDF डाउनलोड |
| --- | --- | --- |
| bhash-openssl कमांड लाइन | [CLI-HI.md](CLI-HI.md) | [CLI-HI.pdf](https://github.com/bhashitva/bhash-openssl/releases/latest/download/CLI-HI.pdf) |
| Bhash प्रोग्रामर संदर्भ | [API-HI.md](API-HI.md) | [API-HI.pdf](https://github.com/bhashitva/bhash-openssl/releases/latest/download/API-HI.pdf) |

हर [GitHub रिलीज़](https://github.com/bhashitva/bhash-openssl/releases) के साथ
उसके टैग से बने दोनों PDF मिलते हैं।

The Linux x86-64, Linux ARM64 and Windows x86-64 static libraries provide memory and TCP socket BIOs, a generic
PEM reader, and TLS 1.2, TLS 1.3 and DTLS 1.2 client and server handshakes with encrypted reads and
writes. These features are implemented in Bhash. The C ABI is declared in
[bhashopenssl.h](include/bhashopenssl.h).

- The memory BIO supports growable, writable buffers and borrowed read-only
  views, with read, write, pending-byte count, reset, and configurable EOF
  return values. Views take an explicit nonnegative length. Callers own the
  backing bytes for the lifetime of the view.
- The PEM reader returns the label, legacy header text, and decoded bytes.
  It reads consecutive blocks from the same BIO. Labels and headers are
  NUL-terminated. The payload is opaque, with a separate byte count.
  The caller frees the owning PEM handle after using these values.
- The native PEM API covers generic framing and base64 decoding.

## English OpenSSL-compatible C interface

The Hindi Bhash implementation and the `bhash_*` C API remain available.
For C applications using OpenSSL names, add `compat/include` to the include
path and link the separate compatibility archive. It includes the Bhash core
and uses the host C runtime. Use one provider of the OpenSSL symbols per
executable.

- Linux x86-64 and ARM64 use `build/libbhashopenssl_compat.a`.
- Windows x86-64 uses `build/windows/bhashopenssl-compat.lib` and the
  same Windows system libraries as the native archive.

The [headers](compat/include/openssl) define the supported source API.
The [test application](tests/openssl_compat.c) exercises both sides of a
TLS 1.3 connection and shows object ownership, retry handling and shutdown.

| Headers | Supported operations |
| --- | --- |
| `ssl.h` | TLS 1.2 and 1.3 client and server, TLS 1.2 and 1.3 mutual authentication, certificate chains, CA files and directories, DNS verification, SNI, ALPN, record I/O and close_notify |
| `bio.h` | Memory buffers, borrowed views and connected TCP sockets |
| `x509.h`, `pem.h` | DER certificates, PEM certificates, public keys and PKCS#8 private keys, subject and issuer common names, fingerprints and TLS identity checks |
| `evp.h`, `rsa.h`, `ec.h`, `params.h`, `core_names.h` | SHA-256, SHA-384, SHA-512, SHA-3 and SHAKE digests, RSA-2048, RSA-3072 and RSA-4096 key generation and signatures, P-256, P-384 and P-521 key generation, ECDSA and ECDH, Ed25519 key generation and signatures, X25519 key generation and agreement, standalone ML-KEM, ML-DSA and SLH-DSA |
| `err.h` | Per-thread errors with Bhash reason codes and text |

Configure each context before creating connections. Set the expected DNS name
or IP address with `SSL_set1_host` and the SNI name separately with `SSL_set_tlsext_host_name`.
Clients always verify the chain and hostname, including with `SSL_VERIFY_NONE`.
Use `SSL_VERIFY_PEER` for explicit server certificate verification on a client.
Use one of the three supported
TLS 1.3 suites or the default suite list. The client ALPN list is limited to
1024 bytes. The server selects a protocol through `SSL_CTX_set_alpn_select_cb`.

### Peer certificates and verification callbacks

After a full handshake, `SSL_get_peer_cert_chain` returns the certificates
in wire order. A client sees the server leaf first. A server sees the
client's intermediates and obtains the leaf separately with
`SSL_get0_peer_certificate`. `SSL_get0_verified_chain` includes the leaf,
the selected issuers and the trusted root. Both stacks are borrowed.
Use `X509_chain_up_ref` and `sk_X509_pop_free(copy, X509_free)` to retain a
chain beyond the connection. A resumed connection keeps the session's
peer leaf and returns NULL for both chains.

Set a verification callback on the context with `SSL_CTX_set_verify` or
override it before the handshake with `SSL_set_verify`. On a valid path,
the callback receives 1 for each certificate, from root to leaf. A
verification error gives it 0 and the failing certificate and depth.
Use `X509_STORE_CTX_get_ex_data(ctx, SSL_get_ex_data_X509_STORE_CTX_idx())`
to recover the connection. The context and its borrowed pointers are valid
only during the callback. Use `X509_STORE_CTX_get1_chain` to keep a copy.
Returning 0 rejects the handshake. Set a reason with
`X509_STORE_CTX_set_error` or the library reports application verification
failure. A failed built-in check remains fatal even if the callback returns
1. The strict client policy also applies with `SSL_VERIFY_NONE`.

For offline verification, initialize an `X509_STORE_CTX` with a trust
store, leaf and optional untrusted intermediates. Set DNS or IP identity
on `X509_STORE_CTX_get0_param`, then call `X509_verify_cert` once per
initialization. The caller owns the inputs. A standalone store accepts
PEM trust files, hashed directories and explicit roots. See the
[shared tests](tests/openssl_compat.c) for chain ownership and error handling.

### Library contexts, providers and digest lookup

Include `<openssl/crypto.h>` and `<openssl/evp.h>`. For KDFs, include
`<openssl/kdf.h>` as well. Create an independent
library context with `OSSL_LIB_CTX_new()`, or pass `NULL` to use the default
context. `EVP_MD_fetch` accepts either context for SHA-1, SHA-256, SHA-384,
SHA-512, SHA-3 and SHAKE. `EVP_Q_digest` supports the fixed-length digests
in either context.

| Fetch function | Algorithms available in either context |
| --- | --- |
| `EVP_CIPHER_fetch` | AES-128, AES-192 and AES-256 in CBC or GCM mode, ChaCha20-Poly1305 |
| `EVP_MAC_fetch` | HMAC |
| `EVP_KDF_fetch` | HKDF, PBKDF2 |

Include `<openssl/provider.h>` to manage the built-in `default` provider.
`OSSL_PROVIDER_available(libctx, "default")` or the first algorithm fetch
activates it automatically unless an explicit load was attempted first.
An explicit load attempt, even a failed one, disables that automatic fallback
in the selected context. Provider names are case-sensitive. Only `default`
can be loaded, and unavailable names return `NULL` and record an error.

Use `OSSL_PROVIDER_load(libctx, "default")` to obtain a handle.
`OSSL_PROVIDER_get0_name` returns its borrowed name. Call `OSSL_PROVIDER_unload`
once for each successful load. After the last explicit unload, a context
without automatic activation requires another explicit load before new fetches
can succeed. Previously fetched methods remain usable.
[OpenSSL default provider](https://docs.openssl.org/3.5/man7/OSSL_PROVIDER-default/)

Use `EVP_MD_get0_provider`, `EVP_CIPHER_get0_provider`, `EVP_MAC_get0_provider`,
`EVP_KDF_get0_provider`, `EVP_SIGNATURE_get0_provider` or `EVP_PKEY_get0_provider`
to inspect the provider of a fetched method or key. The returned pointer is
borrowed. Use `OSSL_PROVIDER_get0_name` while the method or key is alive and
reserve `OSSL_PROVIDER_unload` for handles acquired by `OSSL_PROVIDER_load`.
A fetch with a `NULL` context uses the process default provider. Legacy
accessors such as `EVP_sha256()` and `EVP_aes_128_cbc()` return descriptors
whose provider getter returns `NULL`.

The built-in algorithms match `provider=default` and `fips=no`. A missing
property compares as `no`. Use comma-separated clauses with `=` or `!=`.
A bare name means `name=yes`. Prefix a clause with `?` to make it optional
or use `-name` to remove that context default for one lookup. A local clause
overrides the default for the same name. A `NULL` or empty query uses the
context defaults. Unavailable algorithms, unsatisfied requirements and
malformed queries make a fetch return `NULL` and record an error.

`EVP_set_default_properties(libctx, "provider=default")` replaces the defaults
for future lookups in that context. Pass `NULL` as the context for process
defaults, or as the query to clear the selected defaults. Configure defaults
during initialization, before sharing the context between threads. Free the
string returned by `EVP_get1_default_properties` with `OPENSSL_free`.

`EVP_default_properties_enable_fips(libctx, 1)` requires `fips=yes` and
`EVP_default_properties_is_fips_enabled` reports that requirement. BhashOpenSSL
has no FIPS implementation, so the requirement blocks ordinary fetches.
Pass zero to remove the FIPS requirement while preserving other defaults.
[OpenSSL property queries](https://docs.openssl.org/3.5/man7/property/)

```c
OSSL_LIB_CTX *libctx = OSSL_LIB_CTX_new();
EVP_MD *md = libctx ? EVP_MD_fetch(libctx, "SHA256", NULL) : NULL;
EVP_MD_CTX *op = EVP_MD_CTX_new();
unsigned char digest[EVP_MAX_MD_SIZE];
unsigned int length = 0;
int ok = md && op && EVP_DigestInit_ex2(op, md, NULL);
EVP_MD_free(md);
if (ok)
    ok = EVP_DigestUpdate(op, "abc", 3) && EVP_DigestFinal_ex(op, digest, &length);
EVP_MD_CTX_free(op);
OSSL_LIB_CTX_free(libctx);
```

Each operation context retains its method. Release each fetch with the matching
`EVP_MD_free`, `EVP_CIPHER_free`, `EVP_MAC_free` or `EVP_KDF_free`. Release
the library context with `OSSL_LIB_CTX_free` after its operations.
[Interoperability fixture](tests/evp_libctx.c)

`EVP_PKEY_CTX_new_from_name`, `EVP_PKEY_CTX_new_from_pkey` and `EVP_PKEY_Q_keygen`
accept either library context for RSA, EC, Ed25519, X25519, ML-KEM, ML-DSA and
SLH-DSA. For example,
`EVP_PKEY_Q_keygen(libctx, NULL, "EC", "prime256v1")` generates a P-256 key.

`EVP_PKEY_CTX_get0_libctx` returns the borrowed context supplied at construction,
or `NULL` for the default. Keep the library context alive until you finish using
its keys and operations. A key operation can use a different context from the one
that generated the key. `EVP_PKEY_CTX_get0_propq` returns the borrowed query
specified when creating the operation.

For Ed25519 and X25519, `EVP_PKEY_new_raw_private_key_ex` and
`EVP_PKEY_new_raw_public_key_ex` accept an explicit or default context and a
property query. Each constructor copies 32 bytes. A private
import also derives the public key. For example, import an X25519 peer with
`EVP_PKEY_new_raw_public_key_ex(libctx, "X25519", NULL, point, 32)`. Release
the returned key with `EVP_PKEY_free`.

`EVP_SIGNATURE_fetch(libctx, name, NULL)` accepts an explicit or default context
for Ed25519, all three ML-DSA variants and all twelve SLH-DSA variants.
Use `EVP_SIGNATURE_get0_name`
and `EVP_SIGNATURE_is_a` to inspect the method. A successful
`EVP_PKEY_sign_message_init` or `EVP_PKEY_verify_message_init` retains the
method, so you can call `EVP_SIGNATURE_free` before processing the message.
Use `EVP_SIGNATURE_up_ref` when another caller needs its own reference.

### SHA-3 digests

Include `<openssl/evp.h>`. Use `EVP_sha3_224()`, `EVP_sha3_256()`, `EVP_sha3_384()`
or `EVP_sha3_512()` with `EVP_Digest` or the streaming `EVP_DigestInit_ex`,
`EVP_DigestUpdate` and `EVP_DigestFinal_ex` calls. Use `EVP_MD_CTX_copy_ex` or
`EVP_MD_CTX_dup` to continue a partially hashed message along two paths.

| Name for `EVP_MD_fetch` or `EVP_Q_digest` | Digest bytes | Block bytes |
| --- | ---: | ---: |
| `SHA3-224` | 28 | 144 |
| `SHA3-256` | 32 | 136 |
| `SHA3-384` | 48 | 104 |
| `SHA3-512` | 64 | 72 |

The same digest names work with HMAC, HKDF and PBKDF2 in either context.

### SHAKE variable-length output

Use `EVP_shake128()` or `EVP_shake256()` with `EVP_DigestInit_ex` and
`EVP_DigestUpdate`. For name lookup, use `SHAKE128` or `SHAKE-128` and
`SHAKE256` or `SHAKE-256`. The respective block sizes are 168 and 136 bytes.
Both algorithms require an explicit output length.

Call `EVP_DigestFinalXOF(ctx, out, length)` once to obtain the requested number
of bytes. For incremental output, call `EVP_DigestSqueeze` repeatedly. Each call
continues from the previous byte. A copied context retains its current position.
Reinitialize the context before hashing a new message.

For `EVP_DigestFinal_ex` or `EVP_DigestFinal`, set a positive output length with
`OSSL_DIGEST_PARAM_XOFLEN` or its `size` alias in `EVP_DigestInit_ex2` or
`EVP_MD_CTX_set_params`. The `EVP_MD_CTRL_XOF_LEN` control also accepts a byte
count. Include `<openssl/core_names.h>` for the parameter names. Use at least
32 bytes for SHAKE128 or 64 bytes for SHAKE256 to reach each algorithm's
maximum security strength. [OpenSSL SHAKE](https://docs.openssl.org/3.5/man7/EVP_MD-SHAKE/)

### PEM public keys and encrypted PKCS#8

Include `<openssl/pem.h>`. Use `PEM_write_bio_PUBKEY` and `PEM_read_bio_PUBKEY`
for SubjectPublicKeyInfo in a `PUBLIC KEY` block. The supported keys are RSA-2048, RSA-3072, RSA-4096,
P-256, P-384, P-521, Ed25519 and X25519. The corresponding `FILE *` functions are
`PEM_write_PUBKEY` and `PEM_read_PUBKEY`.

The `_ex` variants of all four public key functions and the corresponding
`PrivateKey` functions accept an explicit `OSSL_LIB_CTX` or `NULL` for the
default context and a property query. A key read with
`_ex` retains its context until the last key reference is freed. Encrypted
PEM operations use that call’s context for PBKDF2 and AES-CBC. Writers
accept both built-in ciphers and ciphers from `EVP_CIPHER_fetch`.

Pass `EVP_aes_128_cbc()`, `EVP_aes_192_cbc()` or `EVP_aes_256_cbc()` to
`PEM_write_bio_PrivateKey` or `PEM_write_bio_PKCS8PrivateKey` to write
`ENCRYPTED PRIVATE KEY`. Use `PEM_read_bio_PrivateKey` to read it. For encrypted
DER, use `i2d_PKCS8PrivateKey_bio` and `d2i_PKCS8PrivateKey_bio`. A null cipher
writes unencrypted PKCS#8. The file variants use the caller's open stream.

Writers use PBES2 with PBKDF2-HMAC-SHA256, 100,000 iterations, a random
16-byte salt and a random 16-byte IV. Readers accept PBKDF2 with HMAC-SHA1,
SHA256, SHA384 or SHA512, up to 1,000,000 iterations and 1,024 salt bytes.
The encrypted DER object must fit within 8,192 bytes. AES-CBC provides
confidentiality without authentication.

Pass password bytes and their length when writing, or supply a callback.
The callback receives a 1,024-byte buffer and a flag of 1 for writing or 0
for reading. Return the byte count or a negative value to cancel. With no
callback, use a NUL-terminated password as userdata. There is no interactive
prompt. A failed read preserves the caller's existing key.

### X25519 key generation and agreement

Include `<openssl/evp.h>`. Generate a key with `EVP_PKEY_Q_keygen(NULL, NULL, "X25519")`
or use `EVP_PKEY_CTX_new_from_name` with `"X25519"`, `EVP_PKEY_keygen_init` and
`EVP_PKEY_generate`. Both raw keys are 32 bytes. Use `EVP_PKEY_new_raw_private_key_ex`
and `EVP_PKEY_new_raw_public_key_ex` to import them and `EVP_PKEY_get_raw_private_key`
and `EVP_PKEY_get_raw_public_key` to export them. The DER helpers support PKCS#8
private keys and SubjectPublicKeyInfo public keys.

Create an `EVP_PKEY_CTX` with the local private key and call `EVP_PKEY_derive_init`
then `EVP_PKEY_derive_set_peer` with the peer's X25519 public key. Call
`EVP_PKEY_derive(ctx, NULL, &length)` to query the required 32 bytes, then call
it with a buffer of that size. An all-zero result fails without writing a secret.
Use the raw shared secret as input to a key derivation function such as HKDF.

### Ed25519 key generation and signatures

Include `<openssl/evp.h>`. Use `EVP_PKEY_Q_keygen(NULL, NULL, "ED25519")` or
create an `ED25519` context with `EVP_PKEY_CTX_new_from_name`, then call
`EVP_PKEY_keygen_init` and `EVP_PKEY_generate`.

Use `EVP_PKEY_new_raw_private_key_ex` and `EVP_PKEY_new_raw_public_key_ex` for
a 32-byte private seed or public key. The corresponding `EVP_PKEY_get_raw_*`
functions export those values. The `EVP_PKEY_fromdata` interface accepts
`priv` and `pub` octet strings. The DER helpers exchange PKCS#8 private keys
and SubjectPublicKeyInfo public keys.

For pure Ed25519, pass a null digest to `EVP_DigestSignInit` or
`EVP_DigestVerifyInit`. Pass the complete message to `EVP_DigestSign` or
`EVP_DigestVerify` in one call. Signatures are 64 bytes. The supported
instance is `Ed25519` with an empty context.

### EC key generation, ECDSA and ECDH

Include `<openssl/ec.h>` and `<openssl/evp.h>`. Use `EVP_EC_gen("prime256v1")`
or `EVP_EC_gen("secp384r1")` or `EVP_EC_gen("secp521r1")`. The names `P-256`,
`P-384` and `P-521` also work.
With an EC key generation context, select the group with `EVP_PKEY_CTX_set_group_name`,
the `group` parameter or `EVP_PKEY_CTX_set_ec_paramgen_curve_nid` before generating.

Use `EVP_DigestSign` and `EVP_DigestVerify` or their streaming forms with SHA-256,
SHA-384 or SHA-512. Use `EVP_PKEY_sign` and `EVP_PKEY_verify` for precomputed hashes.
ECDSA signatures are DER encoded. Allocate `EVP_PKEY_get_size(key)` bytes and use
the actual length returned by signing. For P-521, `EVP_PKEY_get_bits` returns
521 and `EVP_PKEY_get_size` returns 139. The uncompressed point occupies 133 bytes.
For precomputed hashes longer than 521 bits, ECDSA uses the leftmost 521 bits.

Import a public point with `EVP_PKEY_fromdata` using `group` and `pub` or exchange
DER keys using `i2d_PUBKEY` and `d2i_PUBKEY`. The supported points are uncompressed.
Private keys use SEC1 DER or unencrypted PKCS#8 on input and SEC1 DER on output.

For ECDH, create a context from the private key, call `EVP_PKEY_derive_init` and
set the peer with `EVP_PKEY_derive_set_peer`. Both keys must use the same curve.
Call `EVP_PKEY_derive` with a null buffer to query the size, then with a buffer
of that size. The raw shared secret is 32 bytes for P-256, 48 for P-384 or 66
for P-521, including leading zero bytes. P-521 support applies to the English EVP
key operations and key formats.

### RSA key generation and signatures

Include `<openssl/evp.h>` and `<openssl/rsa.h>`. The English EVP API supports
2048, 3072 and 4096 bits with public exponent 65537. For example, use
`EVP_RSA_gen(3072)` or `EVP_PKEY_Q_keygen(libctx, NULL, "RSA", (size_t)4096)`.
With `EVP_PKEY_CTX_new_from_name(NULL, "RSA", NULL)`, call `EVP_PKEY_keygen_init`,
set the size with `EVP_PKEY_CTX_set_rsa_keygen_bits` or `OSSL_PKEY_PARAM_RSA_BITS`,
then call `EVP_PKEY_generate`. The default is 2048 bits. Release the key with
`EVP_PKEY_free`. The CLI and TLS private-key profiles continue to use RSA-2048.

Use `EVP_DigestSignInit` and `EVP_DigestVerifyInit` with SHA-256, SHA-384 or SHA-512.
The default padding is PKCS#1 v1.5. For PSS, set `RSA_PKCS1_PSS_PADDING` on the
returned key context with `EVP_PKEY_CTX_set_rsa_padding`. Set the salt length and
MGF1 digest with `EVP_PKEY_CTX_set_rsa_pss_saltlen` and `EVP_PKEY_CTX_set_rsa_mgf1_md`.
The default uses the message digest for MGF1, a digest-length salt when signing
and automatic salt detection when verifying.

Use `EVP_DigestSign` and `EVP_DigestVerify` for a single buffer or the corresponding
`Update` and `Final` calls for streaming. For a precomputed digest, use `EVP_PKEY_sign`
or `EVP_PKEY_verify` after initialization and `EVP_PKEY_CTX_set_signature_md`.
Use `EVP_PKEY_get_size` to allocate 256, 384 or 512 signature bytes for the three
respective key sizes. The maximum PSS salt length is the signature size minus the
digest size and two bytes. Verification succeeds only when the return value is 1.

The RSA DER helpers `i2d_PrivateKey` and `d2i_AutoPrivateKey` handle PKCS#1 private
keys. The decoder also accepts unencrypted PKCS#8. Include `<openssl/x509.h>` for
`i2d_PUBKEY` and `d2i_PUBKEY` to exchange SubjectPublicKeyInfo public keys.

### Random bytes

Include `<openssl/rand.h>` and call `RAND_bytes(buf, num)` for public values
or `RAND_priv_bytes(buf, num)` for secrets. Both request fresh bytes from
the operating system on every call, using Linux `getrandom` or Windows
`BCryptGenRandom`. BhashOpenSSL keeps no application-level generator state.

Pass a writable buffer and a nonnegative byte count. Both functions return
1 on success, including a zero-length request with a valid buffer. Check
the return value before using the bytes. Invalid arguments or an OS failure
return 0 and add an error to the current thread's queue. An OS failure
clears the requested output region, including any partially filled bytes.

### HKDF and PBKDF2 with EVP_KDF

Include `<openssl/kdf.h>` and `<openssl/core_names.h>`. Fetch `HKDF` or
`PBKDF2` with `EVP_KDF_fetch` using an explicit or default library context.
Use `OSSL_KDF_PARAM_PROPERTIES` for the nested digest query. Supply parameters
at derivation time or set them on the
context first. The context copies the inputs. Use `EVP_KDF_CTX_dup` to
branch from a configuration and `EVP_KDF_CTX_reset` to clear it.

```c
EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
EVP_KDF_CTX *ctx = kdf ? EVP_KDF_CTX_new(kdf) : NULL;
EVP_KDF_free(kdf);
OSSL_PARAM params[] = {
    OSSL_PARAM_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA256", 0),
    OSSL_PARAM_octet_string(OSSL_KDF_PARAM_KEY, key, keylen),
    OSSL_PARAM_octet_string(OSSL_KDF_PARAM_SALT, salt, saltlen),
    OSSL_PARAM_octet_string(OSSL_KDF_PARAM_INFO, info, infolen),
    OSSL_PARAM_END
};
int ok = ctx && EVP_KDF_derive(ctx, output, output_length, params);
EVP_KDF_CTX_free(ctx);
```

HKDF defaults to extract-and-expand. Set `OSSL_KDF_PARAM_MODE` with the
integer mode or its name to use `EXTRACT_ONLY` or `EXPAND_ONLY`. Extract
requires exactly the digest size, available from `EVP_KDF_CTX_get_kdf_size`.
Expand accepts up to 255 digest blocks. Repeated `info` entries in one
parameter array are concatenated in order, up to 32 KiB.

For PBKDF2 pass `OSSL_KDF_PARAM_PASSWORD` and `OSSL_KDF_PARAM_SALT` as
octet strings. Both algorithms support SHA1, SHA256, SHA384 and SHA512.
PBKDF2 defaults to SHA1 and 2,048 iterations for compatibility. Set
`OSSL_KDF_PARAM_ITER` explicitly for new applications. Setting
`OSSL_KDF_PARAM_PKCS5` to zero enforces minimums of 1,000 iterations,
16 salt bytes and 14 output bytes. See the [shared tests](tests/evp_kdf.c).

### HMAC with EVP_MAC

Fetch `HMAC` with `EVP_MAC_fetch(NULL, "HMAC", NULL)` and create an
`EVP_MAC_CTX` with `EVP_MAC_CTX_new`. Supply `OSSL_MAC_PARAM_DIGEST` as
a UTF-8 string naming SHA1, SHA256, SHA384 or SHA512. The built-in implementation
accepts an explicit or default library context. Use `OSSL_MAC_PARAM_PROPERTIES`
for the digest query.

```c
#include <openssl/evp.h>
#include <openssl/core_names.h>

int authenticate(const unsigned char *key, size_t keylen,
                 const unsigned char *message, size_t length,
                 unsigned char tag[32]) {
    EVP_MAC *mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
    if (!mac) return 0;
    EVP_MAC_CTX *ctx = EVP_MAC_CTX_new(mac);
    EVP_MAC_free(mac);
    OSSL_PARAM params[] = {
        OSSL_PARAM_utf8_string(OSSL_MAC_PARAM_DIGEST, "SHA256", 0),
        OSSL_PARAM_END
    };
    size_t written = 0;
    int ok = ctx && EVP_MAC_init(ctx, key, keylen, params)
             && EVP_MAC_update(ctx, message, length)
             && EVP_MAC_final(ctx, tag, &written, 32) && written == 32;
    EVP_MAC_CTX_free(ctx);
    return ok;
}
```

Use `EVP_MAC_CTX_dup` to branch from a shared message prefix.
`EVP_MAC_final(ctx, NULL, &size, 0)` reports the required output length
without consuming the message. Reinitialize with a NULL key and zero length
to reuse the same key and digest. To supply an empty key, pass a non-NULL
pointer with zero length. A digest change requires a new key. For a single
message, use `EVP_Q_mac` and free any allocated result with `OPENSSL_free`.
See the [OpenSSL interoperability fixture](tests/evp_hmac.c).

### AES-CBC with EVP

Select `EVP_aes_128_cbc()`, `EVP_aes_192_cbc()` or `EVP_aes_256_cbc()`
with a 16-byte IV. Use a fresh, unpredictable IV for each encryption.
The EVP context applies PKCS#7 padding by default. To process only whole
blocks, call `EVP_CIPHER_CTX_set_padding(ctx, 0)` after initialization or
set the unsigned `padding` parameter to zero with `EVP_CipherInit_ex2`.

Reserve space for the input plus one 16-byte block per update and a block
for finalization. Use separate buffers when an earlier update left a partial
block. Check the final return value and discard the plaintext on failure.
CBC padding checks provide no message authentication. See the
[OpenSSL interoperability fixture](tests/evp_cbc.c).

### AES-GCM with EVP

Use `EVP_CIPHER_CTX_new` with `EVP_aes_128_gcm`, `EVP_aes_192_gcm` or
`EVP_aes_256_gcm`. Initialize with `EVP_EncryptInit_ex` or `EVP_DecryptInit_ex`.
The default IV length is 12 bytes. For a different length (1–128 bytes),
select the cipher first, set `EVP_CTRL_GCM_SET_IVLEN`, then supply the key
and IV. The `_ex2` functions also accept the `ivlen` parameter. Use a unique
IV for each encryption with a given key.

Pass associated data to the update function with a NULL output before
processing the payload. Each payload update produces one byte per input byte
and supports in-place operation. Retrieve the tag with `EVP_CTRL_GCM_GET_TAG`
after encryption finishes. Set it with `EVP_CTRL_GCM_SET_TAG` before
`EVP_DecryptFinal_ex`. The `tag` parameter also supports these operations.
Use the full 16-byte tag when possible. **Treat decrypted bytes as untrusted
until finalization succeeds.** Discard them on failure. Reset or free the
context when done. See the [OpenSSL interoperability fixture](tests/evp_aead.c).

### ChaCha20-Poly1305 with EVP

Use `EVP_chacha20_poly1305()` with the same EVP context, update and
finalization calls as AES-GCM. Supply a 32-byte key and a unique 12-byte
nonce. The nonce length is fixed. Pass any associated data before the
payload. Use `EVP_CTRL_AEAD_GET_TAG` after encryption or
`EVP_CTRL_AEAD_SET_TAG` before finishing decryption. The `tag` parameter
also works. Use a full 16-byte tag for new messages. The API also supports
shorter tags for interoperability. Discard the plaintext if authentication
fails. The [shared fixture](tests/evp_aead.c) checks RFC 8439 section 2.8.2
and exchanges ciphertext and tags with OpenSSL in both directions.

### Standalone ML-KEM

Generate a key pair with `EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-512")` or use
`EVP_PKEY_CTX_new_from_name`, `EVP_PKEY_keygen_init` and `EVP_PKEY_generate`.
Use an explicit or default library context and a property query.
To reproduce a key pair, set the 64-byte `seed` with `EVP_PKEY_CTX_set_params`
after key generation initialization.

Use `EVP_PKEY_get_octet_string_param` to export `pub`, `priv` or a retained
`seed`. Import the public key with `EVP_PKEY_fromdata` and `EVP_PKEY_PUBLIC_KEY`.
For `EVP_PKEY_KEYPAIR`, supply the expanded private key or the seed. Treat
both as confidential. Free contexts and keys with `EVP_PKEY_CTX_free` and
`EVP_PKEY_free`.

| Algorithm | Public key (bytes) | Expanded private key (bytes) | Ciphertext (bytes) |
| --- | ---: | ---: | ---: |
| ML-KEM-512 | 800 | 1632 | 768 |
| ML-KEM-768 | 1184 | 2400 | 1088 |
| ML-KEM-1024 | 1568 | 3168 | 1568 |

Create an operation context with `EVP_PKEY_CTX_new_from_pkey`. Use
`EVP_PKEY_encapsulate_init` and `EVP_PKEY_encapsulate` with a public key.
Use `EVP_PKEY_decapsulate_init` and `EVP_PKEY_decapsulate` with the private
key. Pass null output buffers to query sizes before allocating them.
All variants produce a 32-byte shared secret. Decapsulation rejects incorrect
ciphertext lengths. For a modified ciphertext of the correct length, FIPS 203
implicit rejection returns a replacement secret.

The [EVP interoperability driver](tests/evp_mlkem.c) exchanges keys and
ciphertexts with OpenSSL 3.5 and checks the shared secrets in both directions.

### Standalone ML-DSA

Generate a key pair with `EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-44")` or use
`EVP_PKEY_CTX_new_from_name`, `EVP_PKEY_keygen_init` and `EVP_PKEY_generate`.
The same import and export functions as ML-KEM accept `pub`, `priv` and a
32-byte `seed`. A private-key import reconstructs and checks the public key.
Seed-backed keys can also be used with `SSL_CTX_use_PrivateKey`.

| Algorithm | Public key (bytes) | Expanded private key (bytes) | Signature (bytes) |
| --- | ---: | ---: | ---: |
| ML-DSA-44 | 1312 | 2560 | 2420 |
| ML-DSA-65 | 1952 | 4032 | 3309 |
| ML-DSA-87 | 2592 | 4896 | 4627 |

For pure ML-DSA, create a context with `EVP_PKEY_CTX_new_from_pkey` and fetch
the matching algorithm with `EVP_SIGNATURE_fetch`. Initialize signing with
`EVP_PKEY_sign_message_init` and call `EVP_PKEY_sign` on the complete message.
Pass a null signature buffer to query the required size. Use the public key
with `EVP_PKEY_verify_message_init` and `EVP_PKEY_verify`. A return of 1
indicates a valid signature. The optional `context-string` octet parameter
must match on both sides and can contain up to 255 bytes.

The one-shot `EVP_DigestSign` and `EVP_DigestVerify` interfaces use a null
digest at initialization. The [ML-DSA interoperability driver](tests/evp_mldsa.c)
checks keys and signatures in both directions with OpenSSL 3.5.

### Standalone SLH-DSA

Use `EVP_PKEY_Q_keygen(NULL, NULL, "SLH-DSA-SHA2-192s")` for a random key pair.
The private key includes the public key. Import or export keys through `EVP_PKEY_fromdata` and
`EVP_PKEY_get_octet_string_param` with `pub` and `priv`. Private-key import
checks the embedded root. For reproducible tests, set
`OSSL_PKEY_PARAM_SLH_DSA_SEED` during key generation.

| Algorithm | Seed (bytes) | Public key (bytes) | Private key (bytes) | Signature (bytes) |
| --- | ---: | ---: | ---: | ---: |
| SLH-DSA-SHA2-128s | 48 | 32 | 64 | 7856 |
| SLH-DSA-SHA2-128f | 48 | 32 | 64 | 17088 |
| SLH-DSA-SHA2-192s | 72 | 48 | 96 | 16224 |
| SLH-DSA-SHA2-192f | 72 | 48 | 96 | 35664 |
| SLH-DSA-SHA2-256s | 96 | 64 | 128 | 29792 |
| SLH-DSA-SHA2-256f | 96 | 64 | 128 | 49856 |
| SLH-DSA-SHAKE-128s | 48 | 32 | 64 | 7856 |
| SLH-DSA-SHAKE-128f | 48 | 32 | 64 | 17088 |
| SLH-DSA-SHAKE-192s | 72 | 48 | 96 | 16224 |
| SLH-DSA-SHAKE-192f | 72 | 48 | 96 | 35664 |
| SLH-DSA-SHAKE-256s | 96 | 64 | 128 | 29792 |
| SLH-DSA-SHAKE-256f | 96 | 64 | 128 | 49856 |

Use the same one-shot message operations as ML-DSA, with a null digest and
an optional context of up to 255 bytes. Signing uses fresh randomness by default.
Set the integer `deterministic` parameter
to 1 for deterministic signing. The [interoperability driver](tests/evp_slh_dsa.c)
compares seeded keys and deterministic signatures byte for byte with OpenSSL
3.5 and verifies randomized signatures in both directions.
[FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)

### TLS 1.3 ML-KEM key exchange

For a certificate-authenticated connection, call
`SSL_CTX_set1_groups_list(ctx, "SecP384r1MLKEM1024")` or select one of
the other groups below on both endpoints before creating their `SSL` objects.
The default is X25519. To opt into the TLS 1.3 hybrid preset, call
`SSL_CTX_set1_groups_list(ctx, "DEFAULT")` on either endpoint. Clients send
X25519MLKEM768 and X25519 shares in that order. A server restricted to
X25519 can use the second share immediately. With the preset on both
endpoints, the server prefers X25519MLKEM768. This standalone preset uses
the supported subset of the OpenSSL group list and keeps X25519 and P-256
available for TLS 1.2. The larger ClientHello can span multiple TCP segments.

Both endpoints accept an ordered, colon-separated
list of distinct group names. For example, a server configured with
`SSL_CTX_set1_groups_list(ctx, "X25519MLKEM768:MLKEM768:X25519")`
selects its first group also advertised by the client. If the client has
no share for that group, the server sends HelloRetryRequest. With no
common group the handshake fails.

A client can mark up to four groups with `*`, for example
`"*X25519:*X25519MLKEM768:MLKEM768"`. It sends those shares in list
order, or a single share for the first group when no group is marked.
Each share uses independent ephemeral keys. A group retry replaces the
entire share list with the requested share. A cookie-only retry preserves
the original shares. Use `SSL_get0_group_name(ssl)` after the handshake
to read the negotiated group.

Colon-only server lists keep strict server preference. To allow a choice
among equally acceptable groups, separate preference tiers with `/`.
For example, `"MLKEM768:X25519MLKEM768/X25519"` selects the first
available share in the first tier with a common group, in server order.
If that tier has no available share, the server requests its first
mutually supported group. A lower tier cannot bypass that retry.

| Group | Client share | Server share | Shared secret order |
| --- | ---: | ---: | --- |
| MLKEM512 (512) | 800 bytes | 768 bytes | ML-KEM-512 |
| MLKEM768 (513) | 1184 bytes | 1088 bytes | ML-KEM-768 |
| MLKEM1024 (514) | 1568 bytes | 1568 bytes | ML-KEM-1024 |
| SecP256r1MLKEM768 (4587) | 1249 bytes | 1153 bytes | P-256 ECDH, ML-KEM-768 |
| X25519MLKEM768 (4588) | 1216 bytes | 1120 bytes | ML-KEM-768, X25519 |
| SecP384r1MLKEM1024 (4589) | 1665 bytes | 1665 bytes | P-384 ECDH, ML-KEM-1024 |

For pure ML-KEM, the client sends the encapsulation key and the server
returns the ciphertext. The TLS key schedule uses the 32-byte shared secret.
Native clients use `bhash_tls13_new_x509_mlkem512`, `bhash_tls13_new_x509_mlkem768`
or `bhash_tls13_new_x509_mlkem1024`. Servers select the matching group with
`bhash_tls13_server_use_mlkem512`, `bhash_tls13_server_use_mlkem768` or
`bhash_tls13_server_use_mlkem1024` before their first handshake step.

For P-384, native clients use `bhash_tls13_new_x509_secp384r1mlkem1024` and
servers call `bhash_tls13_server_use_secp384r1mlkem1024` before their first
handshake step. For P-256, native clients use `bhash_tls13_new_x509_secp256r1mlkem768` and
servers call `bhash_tls13_server_use_secp256r1mlkem768` before their first
handshake step. For X25519, use `bhash_tls13_new_x509_hybrid` and
`bhash_tls13_server_use_x25519mlkem768`. All client constructors take a CA
file or directory, expected host and BIOs. Check `bhash_tls13_get_group`
after completion for the IANA group number.

For native group lists, pass an array of one to seven distinct
`BHASH_TLS13_*` group IDs and its element count to
`bhash_tls13_new_x509_groups_ex` or `bhash_tls13_server_set_groups`.
Both copy the array. Configure the server before its first handshake step.
The client sends its first group's share with zero options or defers it
with `BHASH_TLS13_CLIENT_DEFER_KEY_SHARE`. To send multiple shares, use
`bhash_tls13_new_x509_shares` with a mask containing one to four bits.
Bit zero selects the first group, so a mask of `0x05` sends the first
and third shares while advertising the complete list.

Native clients can pass the group ID and `BHASH_TLS13_CLIENT_DEFER_KEY_SHARE`
to `bhash_tls13_new_x509_mlkem_ex` to advertise that group with an empty
first key share list. With zero options the client sends its share immediately.
Both endpoints support one HelloRetryRequest, including stateless cookies.
All six ML-KEM groups support session resumption and opt-in 0-RTT with
all three TLS 1.3 cipher suites through the native and English APIs. The client
retains the negotiated group and generates a fresh share on each resumption.
The server binds both cached and stateless tickets to the selected group, suite and ALPN protocol.
The same byte limits, age checks and replay protections apply to all six
groups. A HelloRetryRequest rejects the early flight and can still resume
the session at 1-RTT. Early data uses the ticket PSK before the fresh
ML-KEM exchange completes and lacks forward secrecy.

The ML-KEM-768 and Keccak routines are adapted from
[bhash-pqc at 9a276cf](https://github.com/bhashitva/bhash-pqc/tree/9a276cf609468c8be716cc066e3ae97de26683e7/src).
ML-KEM-1024 shares those routines with the FIPS 203 parameters for four
polynomials and 11-bit and 5-bit ciphertext compression. The port uses
explicit workspace buffers, OS randomness and secret cleanup.
The upstream code is a reference implementation. The port has interoperability
tests and still needs independent timing and secret-handling review before
deployment. [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) ·
[Pure ML-KEM groups](https://datatracker.ietf.org/doc/html/draft-ietf-tls-mlkem) ·
[Hybrid TLS groups](https://datatracker.ietf.org/doc/html/draft-ietf-tls-ecdhe-mlkem)

### English TLS 1.3 sessions and early data

Configure the group list on both endpoints and reuse the server's `SSL_CTX`.
The listener keeps up to 64 single-use tickets for 300 seconds, subject to
the certificate lifetime. Set `SSL_CTX_set_max_early_data(ctx, limit)` before
`SSL_new` to advertise up to 65536 bytes. The default is zero. Use
`SSL_set_max_early_data` to override the limit before a connection starts.

On the client, process post-handshake tickets with `SSL_read` or `SSL_read_ex`.
After a read, including one returning `SSL_ERROR_WANT_READ`, use
`SSL_get1_session` to retain the latest usable ticket. `SSL_get_session`
borrows the handle. Attach it to a fresh connection with `SSL_set_session`
and release the caller's reference with `SSL_SESSION_free`. Use the same
context, hostname, SNI and verification settings. The configured group list
must still include the ticket's group. A successful ClientHello consumes
the ticket. A peer that declines the PSK requires a new full handshake.

Use `SSL_CTX_sess_set_new_cb` for each usable TLS 1.3 ticket. On the client,
enable `SSL_SESS_CACHE_CLIENT` with `SSL_CTX_set_session_cache_mode`. A read
can deliver several tickets before returning `SSL_ERROR_WANT_READ`.
Return 1 to retain the callback's session reference and release it later
with `SSL_SESSION_free`. Return 0 to let the library release that reference.

The server checks its internal cache first, then calls the lookup registered
by `SSL_CTX_sess_set_get_cb` on a miss. Use `SSL_SESSION_get_id` to index
server tickets. Set `*copy` to 0 to transfer a reference or leave it at 1
to retain your own. Use `SSL_SESS_CACHE_NO_INTERNAL` with the server mode
for external storage. The returned session must belong to the same context.
The server still validates the ticket scope and binder before consuming it.

`SSL_CTX_sess_set_remove_cb` reports single-use consumption for internal and
external tickets. It also reports expiration, eviction, explicit removal and
context destruction for cached entries. The callback receives a borrowed reference. Use
`SSL_CTX_remove_session` for one entry or `SSL_CTX_flush_sessions(ctx, 0)`
to clear all entries.

For 0-RTT, check `SSL_SESSION_get_max_early_data` and call
`SSL_write_early_data` before `SSL_connect`. On the server, call
`SSL_read_early_data` before `SSL_accept` until it returns
`SSL_READ_EARLY_DATA_FINISH`. Retry I/O as directed by `SSL_get_error`.
After the handshake, check `SSL_session_reused` and
`SSL_get_early_data_status` separately. Rejected bytes require an explicit
application decision about resending. Use only replay-safe operations.

The English ticket profile uses DNS server authentication. The client must
still allow the original suite when attaching a ticket.
For ALPN, the new connection must still offer the selected protocol. Use
`SSL_SESSION_get0_alpn_selected` to inspect it. Mutual authentication and
explicit revocation policies use full handshakes in the English API.
[OpenSSL sessions](https://docs.openssl.org/3.5/man3/SSL_get_session/) ·
[OpenSSL early data](https://docs.openssl.org/3.5/man3/SSL_read_early_data/)

### TLS 1.3 ML-DSA authentication

Both endpoints support `mldsa44` (0x0904), `mldsa65` (0x0905) and
`mldsa87` (0x0906) for CertificateVerify and ML-DSA signatures in TLS certificate chains. Use the usual SSL_CTX
certificate-chain and private-key loaders with an unencrypted PKCS#8 key
from `openssl genpkey -algorithm ML-DSA-65`. The reader accepts the 32-byte
seed alone or with its matching expanded key. The native server constructors
are `bhash_tls13_server_new_x509_mldsa44`, `bhash_tls13_server_new_x509_mldsa65`
and `bhash_tls13_server_new_x509_mldsa87`. Client identity loading uses the
existing TLS 1.3 client certificate API.

The port extends [bhash-pqc ML-DSA-65](https://github.com/bhashitva/bhash-pqc/blob/9a276cf609468c8be716cc066e3ae97de26683e7/src/mldsa.bhash)
and shares the Keccak implementation with ML-KEM. The GitHub workflows test
mutual authentication in both directions with OpenSSL 3.5.7. The reference
implementation needs independent timing and secret-handling review before
deployment. [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) ·
[RFC 9881](https://www.rfc-editor.org/rfc/rfc9881.html)
### TLS 1.2 client and server

TLS 1.3 remains the default. To accept both versions on one English API
listener, configure the server context before creating the connections.

```c
if (!SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) ||
    !SSL_CTX_set_max_proto_version(ctx, TLS1_3_VERSION))
    return 0;
```

Use a fresh `SSL` for each accepted socket. The server prefers TLS 1.3 when
the client advertises both versions and accepts a TLS 1.2-only ClientHello
with the TLS 1.2 profile below. `SSL_version` and `SSL_get_version` report
the negotiated version after the handshake. The TLS 1.2 ServerHello includes
the RFC 8446 downgrade marker on this listener. TLS 1.3-only policies,
including post-handshake authentication, keep their TLS 1.3 requirement.

Set both bounds to TLS 1.2 for a TLS 1.2-only server or client. The English
client uses the configured maximum for its outgoing handshake.

```c
if (!SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION) ||
    !SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION) ||
    !SSL_CTX_set_cipher_list(ctx, "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384"))
    return 0;
```

The English TLS 1.2 API supports X25519 and P-256 key exchange. The server
selects the first group on its list that the client offers. The default
order is X25519 then P-256. Use `SSL_CTX_set1_groups_list(ctx, "P-256:X25519")`
to prefer P-256, or `"P-256"` to require it on a TLS 1.2-only endpoint.
`SSL_get0_group_name` reports the selected group, including after resumption.
The exchange group is independent of the server's certificate type.
Native TLS 1.2 and DTLS 1.2 use X25519.

TLS 1.2 requires extended master secrets and secure renegotiation signaling.
The English API enables all six suites by default.
For each server certificate type, it prefers AES-128-GCM with SHA-256,
then AES-256-GCM with SHA-384, then ChaCha20-Poly1305 with SHA-256.
Use `SSL_CTX_set_cipher_list` to restrict TLS 1.2 to a colon-separated
list of suites. For example, to require ChaCha20-Poly1305 on either endpoint:

```c
if (!SSL_CTX_set_cipher_list(ctx, "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305"))
    return 0;
```

The server selects the suite that matches its P-256, P-384 or RSA-2048 certificate.
P-384 leaves use ECDSA with SHA-384 for TLS 1.2 ServerKeyExchange and
CertificateVerify, independently of the negotiated cipher suite and group.
The client verifies the chain and DNS or IP SAN. SNI and ALPN use the same callbacks as TLS 1.3.
For mutual authentication, load the server's trusted client CAs and set
the verification policy before creating the connection. The same policy
applies to both protocols on a version-range listener.

```c
if (!SSL_CTX_load_verify_locations(server_ctx, "client-ca.pem", NULL))
    return 0;
SSL_CTX_set_verify(server_ctx, SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);

if (!SSL_CTX_use_certificate_chain_file(client_ctx, "client-chain.pem") ||
    !SSL_CTX_use_PrivateKey_file(client_ctx, "client.key", SSL_FILETYPE_PEM) ||
    !SSL_CTX_check_private_key(client_ctx))
    return 0;
```

With `SSL_VERIFY_PEER` alone the server accepts an empty client certificate
list. A supplied certificate must pass chain validation, the client-auth
usage check and proof of private key possession. The client sends its
identity only when the server requests a compatible certificate. TLS 1.2
supports ECDSA with SHA-256 for P-256 and SHA-384 for P-384, and RSA-2048
with RSA-PSS or PKCS#1 v1.5 using SHA-256. The client's key type is
independent of the server's suite.
After success, use `SSL_get0_peer_certificate`, `SSL_get_peer_cert_chain`
and `SSL_get0_verified_chain` to inspect the peer.

#### TLS 1.2 session resumption

The English API supports RFC 5077 session tickets and stateful session IDs.
Keep the server context alive across accepts. Each context protects its own
tickets with a private key. The server can accept a ticket after flushing
its session cache. A changed identity invalidates the previous tickets.
On the client, take a reference with `SSL_get1_session` after the first
handshake and call `SSL_set_session` on a fresh connection using the same
context, hostname, SNI and ALPN. Release the reference with
`SSL_SESSION_free` when finished. `SSL_session_reused` distinguishes an
abbreviated handshake from a full handshake after a cache miss.

TLS 1.2 tickets and IDs retain the negotiated cipher and group. They can be
reused for up to five minutes, bounded by
certificate validity and the peer's ticket lifetime hint. Cached IDs also
expire on eviction. The server checks the selected cipher,
identity, SNI and ALPN. Mutual authentication, explicit revocation checks,
verification callbacks and IP verification use full handshakes. TLS 1.2
uses extended master secrets and fresh traffic keys for each connection.

Use `SSL_SESSION_has_ticket` to check whether a session carries a ticket.
`SSL_SESSION_get0_ticket` returns borrowed bytes valid for the session's
lifetime. `SSL_SESSION_get_ticket_lifetime_hint` returns the peer's hint
in seconds. To use IDs only, set `SSL_OP_NO_TICKET` with
`SSL_CTX_set_options` or `SSL_set_options` before the TLS 1.2 handshake.
OpenSSL's corresponding command-line option is `-no_ticket`. TLS 1.2
renegotiation and CLI modes remain outside this profile.

Native applications can use `bhash_tls12_client_new` with a CA file or
directory and a host name, or `bhash_tls12_server_new` with a leaf-first
`bhash_tls13_der_certificate` array and a DER private key. Both generate
fresh randomness. Call `bhash_tls12_step` until it returns 1, transferring
memory BIO data or retrying TCP readiness as for TLS 1.3. Use the matching
`bhash_tls12_read`, `bhash_tls12_write`, `bhash_tls12_shutdown` and
`bhash_tls12_free` functions. The caller owns the BIOs.

[TLS 1.2](https://www.rfc-editor.org/rfc/rfc5246.html) ·
[Extended master secret](https://www.rfc-editor.org/rfc/rfc7627.html) ·
[AES-GCM](https://www.rfc-editor.org/rfc/rfc5288.html) ·
[ChaCha20-Poly1305](https://www.rfc-editor.org/rfc/rfc7905.html) ·
[ECDHE](https://www.rfc-editor.org/rfc/rfc8422.html)

## DTLS 1.2 client and server

The English API exposes DTLS 1.2 through `DTLS_method`, `DTLS_client_method`
and `DTLS_server_method`. Use `DTLS1_2_VERSION` for protocol bounds. This
profile supports full server-authenticated handshakes with X25519,
AES-128-GCM and a P-256 or RSA-2048 server certificate. The client verifies
the chain and a DNS name or IP address. Configure trust and the reference
identity before starting the handshake.

Attach a connected UDP socket with `SSL_set_fd`, or attach a `BIO_new_dgram`
BIO using `SSL_set_bio`. For an unconnected client, set the peer with
`BIO_dgram_set_peer`. A bound server socket accepts one peer and keeps its
address for that association. `SSL_set_fd` leaves the socket open on
`SSL_free`. Use `BIO_new_bio_dgram_pair` for an in-memory link.

Call `SSL_connect` or `SSL_accept` to start. On `SSL_ERROR_WANT_READ` or
`SSL_ERROR_WANT_WRITE`, wait for socket readiness or the deadline from
`SSL_get_event_timeout`, then call `SSL_handle_events` and retry the operation.
The socket path uses nonblocking I/O by default. `DTLSv1_get_timeout` and
`DTLSv1_handle_timeout` also support timer-driven retransmission.

`SSL_set_mtu` accepts UDP payload limits from 256 to 1200 bytes before the
handshake. The default is 1200. Each `SSL_write` sends one datagram up to
`DTLS_get_data_mtu` bytes. `SSL_read` takes one datagram and discards any
portion beyond the destination buffer. See the [English DTLS tests](tests/dtls_compat.c).

The native `bhash_dtls12_*` API uses one association per UDP peer. The
application owns the socket and routes packets from the same peer to that
handle. The client validates the server chain and DNS or IP SAN. Both roles
use the TLS 1.2 profile with X25519, AES-128-GCM, extended master secrets
and RSA-2048 or P-256 server authentication. The server issues a random
cookie challenge before sending its certificate flight.

1. Create a client with `bhash_dtls12_client_new` or a server with
   `bhash_dtls12_server_new` using the same credentials as TLS 1.2.
2. Drain `bhash_dtls12_next` into a 1200-byte buffer until it returns zero.
   Send each result as one UDP datagram. Start immediately for a client.
3. Pass each complete packet to `bhash_dtls12_receive` and call
   `bhash_dtls12_timeout` with elapsed monotonic milliseconds. Drain
   output again after either call. Lost handshake flights use exponential
   backoff. The receiver reassembles up to four messages and tracks the
   last 64 authenticated record numbers.
4. A positive `bhash_dtls12_status` is the negotiated cipher suite. Use
   `bhash_dtls12_write` for one application datagram of 1 to 1163 bytes.
   Drain `bhash_dtls12_read` before feeding another packet. Application
   delivery follows UDP semantics.
5. Queue `bhash_dtls12_shutdown`, drain the alert and free the handle with
   `bhash_dtls12_free`. Release the socket separately.

The profile uses a fixed 1200-byte outbound limit and accepts records of
up to 2048 bytes. It covers full server-authenticated handshakes through
the native API. See the [UDP driver](tests/dtls12.c) and
[DTLS 1.2 specification](https://www.rfc-editor.org/rfc/rfc6347.html).

## QUIC v1 client and server

The native `bhash_quic_*` API uses TLS 1.3 with X25519, MLKEM512, MLKEM768,
MLKEM1024 or the hybrid
groups X25519MLKEM768, SecP256r1MLKEM768 and SecP384r1MLKEM1024. The cipher suite is
`TLS_AES_128_GCM_SHA256`. Both endpoints require the same application
protocol name for ALPN. The client verifies the certificate chain and DNS
name or IP SAN. The server accepts the same DER credentials as TLS 1.2.

1. Create a client or server with `bhash_quic_client_new` or
   `bhash_quic_server_new`. Supply a single ALPN name as raw bytes.
   These constructors use X25519. To require a specific group, use
   `bhash_quic_client_new_ex` and `bhash_quic_server_new_ex` with
   `BHASH_TLS13_X25519MLKEM768`, `BHASH_TLS13_SECP256R1MLKEM768` or
   `BHASH_TLS13_SECP384R1MLKEM1024` as the final argument on both endpoints.
   The extended constructors also accept `BHASH_TLS13_X25519`,
   `BHASH_TLS13_MLKEM512`, `BHASH_TLS13_MLKEM768` and `BHASH_TLS13_MLKEM1024`.
2. Route UDP datagrams for one peer to `bhash_quic_receive`. Drain
   `bhash_quic_next` into a 1200-byte buffer after creation, input, writes
   and timer updates. Send each positive result as one datagram. Supply
   elapsed monotonic milliseconds to `bhash_quic_timeout`. Use the relative
   `next_timeout_ms` in `bhash_quic_recovery_info` for your poll deadline.
   A value of −1 means there is no timer. Drain `bhash_quic_next` again
   after a pacing wakeup, even if the timeout call returned zero.
3. When `bhash_quic_status` returns 1, `bhash_quic_get_group` returns
   the negotiated group ID. The client can open stream 0 with
   `bhash_quic_write`. The server can reply after receiving stream data.
   Use `bhash_quic_read` for ordered bytes and `bhash_quic_finish` to send
   FIN. A read result of -2 indicates the peer's FIN.
4. Queue `bhash_quic_close`, drain the final datagram and release the
   association with `bhash_quic_free`. The application owns the UDP socket.

The native read and write entry points use client-initiated stream 0.
The 32 KiB window in each direction slides as the receiver
consumes data. The profile supports full handshakes, bounded reassembly,
retransmission and client-side Retry. Hybrid key shares span multiple Initial packets. The UDP
tests reorder those packets and exercise both directions with OpenSSL
3.5.7 using P-256 and RSA server credentials. See the [UDP driver](tests/quic.c) and
[OpenSSL server test](tests/quic_reference.c).

The packet engine tracks ACK ranges, loss and bytes in flight separately for
Initial, Handshake and application data. It estimates RTT, retransmits missing
stream ranges and sends a probe on timeout with exponential backoff. NewReno
uses a 12,000-byte initial window and a 2,400-byte minimum. Application
packets are paced separately from stream and connection flow control.
The recovery snapshot reports windows, RTT, probes, pacing and per-space
counters. The [UDP test](tests/quic.c) exercises both senders under loss.

[QUIC recovery](https://www.rfc-editor.org/rfc/rfc9002.html) ·
[QUIC transport](https://www.rfc-editor.org/rfc/rfc9000.html) ·
[TLS for QUIC](https://www.rfc-editor.org/rfc/rfc9001.html)

### QUIC negotiation and key updates

Use `SSL_CTX_set1_groups_list` on both endpoints. The client sends a share
for the first group by default. Prefix up to four groups with `*` to send
those shares together. The server uses its ordered list and can request a
missing share with TLS HelloRetryRequest. For example, a client offering
`X25519:MLKEM768` retries with MLKEM768 when the server requires it.
With `*X25519:*MLKEM768`, the client sends both shares immediately.
Use `SSL_CTX_set_ciphersuites` to select AES-128-GCM, AES-256-GCM or
ChaCha20-Poly1305. Read the result with `SSL_get0_group_name` and
`SSL_get_current_cipher`.

After handshake confirmation and an acknowledgement in the current phase,
call `SSL_key_update` on the QUIC connection or `bhash_quic_key_update` on
the native handle. The peer responds with its own updated keys. Packet
numbers continue across updates, and the previous receive key remains
available for three probe timeouts for reordered packets. The native caller
drains `bhash_quic_next` after the update.

### QUIC path validation and migration

A client can probe a new UDP socket after handshake confirmation. It needs
a spare connection ID and permission from the peer. The server validates
a changed client address, including NAT rebinding. A probe alone leaves the
active route in use. The server switches after a matching response and
authenticated non-probing traffic on the new path. A failed validation
leaves the original path available.

For the native API, use path 0 for the original socket and peer. Assign
each new tuple a unique nonnegative ID. Feed datagrams with
`bhash_quic_receive_on` and send each packet from `bhash_quic_next_on` on
the returned path. Call `bhash_quic_probe` to start validation. Continue
processing packets and timers until `bhash_quic_path_status` reports
`BHASH_QUIC_PATH_VALIDATED`, then call `bhash_quic_migrate` on the client.

With the English API, call `SSL_bhash_quic_probe(conn, fd, NULL)` with a
new unconnected UDP socket to keep the same peer. Pass the existing socket
to validate the current path. Poll both sockets and service
`SSL_handle_events` and `SSL_get_event_timeout`. When
`SSL_bhash_quic_path_status` reports `BHASH_QUIC_PATH_VALIDATED`, call
`SSL_bhash_quic_migrate` on the client to switch sockets. The application
owns both descriptors. Use `SSL_get_fd` and `SSL_bhash_quic_get_peer_addr`
to check the active socket and peer. Stream IDs and offsets survive the switch.

OpenSSL 3.5.7 advertises disabled active migration. The UDP tests verify its
response to a challenge on the current path and simulate NAT rebinding
with an OpenSSL client behind a relay. [QUIC path validation](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.2)
· [Connection migration](https://www.rfc-editor.org/rfc/rfc9000.html#section-9)

### QUIC 1-RTT session resumption

Enable the client cache with `SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT)`.
After the first handshake, keep processing events with `SSL_handle_events`
until `SSL_get1_session` returns a ticket that passes `SSL_SESSION_is_resumable`.
On a new client connection using the same context, configure the same peer
identity and ALPN, then call `SSL_set_session` before `SSL_connect`. Release
the caller's reference with `SSL_SESSION_free`. Check `SSL_session_reused`
on each endpoint after the handshake and save a fresh ticket for the next
connection.

Tickets are single-use and scoped to the authenticated site, negotiated
ALPN, cipher, group and advertised transport limits. Each resumed connection
performs a fresh key exchange. Application streams start after the handshake.
### QUIC 0-RTT streams

Enable early data on the server context with
`SSL_CTX_set_max_early_data(ctx, UINT32_MAX)` before creating the listener.
The server uses its shared internal session cache to consume each ticket
once. A zero limit disables early data. QUIC uses the advertised stream and
connection limits for flow control.

After saving a ticket, check that `SSL_SESSION_get_max_early_data` returns
`UINT32_MAX`. Set the session on a fresh connection and call
`SSL_write_early_data` before `SSL_connect`. Check the returned byte count.
For an explicit first stream, set `SSL_set_max_early_data(ssl, UINT32_MAX)`
before `SSL_new_stream` and write with `SSL_write_early_data` on the stream.
Use `SSL_stream_conclude` to send FIN. Only send operations safe to repeat
before handshake completion.

An opted-in server can receive a connection from `SSL_accept_connection`
before Client Finished. Call `SSL_read_early_data` to consume the accepted
early prefix. Continue processing events until `SSL_READ_EARLY_DATA_FINISH`,
then use ordinary stream reads. Check `SSL_get_early_data_status` on both
endpoints after the handshake. If the peer rejects early data, the client
automatically queues the original bytes and FIN for 1-RTT delivery. Keep
the same streams and advance the handshake without resending those bytes.

The [OpenSSL QUIC TLS test](tests/quic_tls_reference.c) uses OpenSSL's
third-party TLS callbacks and libcrypto for 0-RTT packet interoperability.
The [UDP tests](tests/quic_compat.c) exercise replay, stream delivery and
retransmission.

### Nonblocking QUIC with the English API

Create an `SSL_CTX` with `OSSL_QUIC_client_method()`. Load the CA file,
set one ALPN protocol and optionally configure the supported groups.
Set the expected DNS name with `SSL_set1_host`. The client always verifies
the server. Use `SSL_set_fd` for a caller-owned UDP socket or transfer a
`BIO_new_dgram` to `SSL_set_bio`. The client puts the socket in nonblocking
mode. Specify an initial peer with `SSL_set1_initial_peer_addr` or set the
write BIO's peer with `BIO_dgram_set_peer`. The client copies the address.
Both the raw IP address and port passed to `BIO_ADDR_rawmake` use network
byte order.

Call `SSL_connect` once to start the handshake. On `SSL_ERROR_WANT_READ` or
`SSL_ERROR_WANT_WRITE`, use `SSL_net_read_desired` and `SSL_net_write_desired`
to choose socket readiness events. Pass the relative interval from
`SSL_get_event_timeout` to your poller, omitting the timer when
`is_infinite` is set. Call `SSL_handle_events` on readiness or expiry and
recalculate the interval after each call. Once `SSL_is_init_finished` is
true, use `SSL_write` and `SSL_read` on stream 0. A blocked datagram stays
queued for the next writable event. Call `SSL_shutdown` before `SSL_free`.
The BIO closes the descriptor only with `BIO_CLOSE`.

`BIO_new_bio_dgram_pair` supplies a bounded in-memory transport for event
loops. Each read consumes one datagram. Enable `BIO_dgram_set_no_trunc`
to preserve a packet when the read buffer is too small. The [event loop
test](tests/quic_compat.c) demonstrates backpressure, timer expiry and
first-flight loss against OpenSSL.

### QUIC listeners with the English API

Use `OSSL_QUIC_server_method()` to create an `SSL_CTX`. Load the certificate
chain and matching key, choose the supported groups and configure ALPN with
`SSL_CTX_set_alpn_select_cb` or a protocol list. Create the listener with
`SSL_new_listener(ctx, 0)` and attach a bound, unconnected UDP socket using
`SSL_set_fd`. Call `SSL_listen` explicitly or let the first
`SSL_accept_connection` start the listener.

The listener accepts up to 32 simultaneous connections, including handshakes
in progress. Each tracks its validated peer. Accepted connections retain the listener
and streams retain their connection.

For concurrent streams, set `SSL_DEFAULT_STREAM_MODE_NONE` with
`SSL_set_default_stream_mode` on each connection. Open a bidirectional stream
with `SSL_new_stream(conn, 0)` or a send-only stream with
`SSL_new_stream(conn, SSL_STREAM_FLAG_UNI)`. The peer accepts either type
with `SSL_accept_stream(conn, 0)`. Use `SSL_get_stream_type` to distinguish
bidirectional, receive-only and send-only handles. In explicit mode,
perform I/O on the stream handles.

Each endpoint can initiate up to four active streams of each type, subject
to peer credit. Add `SSL_STREAM_FLAG_NO_BLOCK` to try opening a stream
without waiting. Client and server bidirectional IDs start at 0 and 1.
Unidirectional IDs start at 2 and 3. Each sequence advances by four.
Each active direction has a 32 KiB buffer. Reading returns credit to the
peer, allowing transfers larger than the window.

For a single default send-only stream, choose `SSL_DEFAULT_STREAM_MODE_AUTO_UNI`
before the first write. The first write opens the stream. Use
`SSL_stream_conclude(stream, 0)` to send FIN or `SSL_stream_reset` to abort
the send direction with an application error code. Freeing an unfinished
receive-only stream requests that the peer stop sending. Release each stream
with `SSL_free` and close the connection with `SSL_shutdown(conn)`.

The [interoperability test](tests/quic_compat.c) exchanges 96 KiB on a
bidirectional stream and sends 48 KiB in each direction on separate
unidirectional streams while other streams remain unread.

A socket listener defaults to blocking mode. Use `SSL_set_blocking_mode`
with 0 before accepting connections for an event loop. The flags
`SSL_ACCEPT_CONNECTION_NO_BLOCK` and `SSL_ACCEPT_STREAM_NO_BLOCK` override
blocking for one call. A pending accept returns NULL with
`SSL_ERROR_WANT_READ`. Poll the listener's UDP socket and earliest timeout
with `SSL_get_event_timeout`, then call `SSL_handle_events` on the listener
to advance all connections. The [interoperability test](tests/quic_compat.c)
keeps two OpenSSL clients on the same listener and verifies that the second
can continue exchanging data after the first closes.

### DNS and IP SAN verification with the English API

Use `SSL_set1_host(ssl, "api.example.test")` for a DNS name or pass an IPv4
or IPv6 literal without brackets, ports or zone identifiers. DNS comparisons
ignore ASCII case. The SAN `*.example.test` matches `api.example.test` only
at that depth. Set `X509_CHECK_FLAG_NO_WILDCARDS` with `SSL_set_hostflags`
to require exact DNS names. Partial wildcards and common-name fallback
are disabled. The supported flags also include `X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS`
and `X509_CHECK_FLAG_NEVER_CHECK_SUBJECT`.

IP verification compares the exact address bytes in an `iPAddress` SAN.
The address stays out of SNI. Use `SSL_get0_param` with
`X509_VERIFY_PARAM_set1_ip_asc` for text or `X509_VERIFY_PARAM_set1_ip`
for 4 or 16 network-order bytes. If both DNS and IP constraints are set
through the verification parameters, both must match. Set all constraints
before the handshake. A subsequent `SSL_set1_host` replaces both.

After a successful DNS handshake, `SSL_get0_peername` returns the matched
SAN, including any wildcard. On a mismatch, `SSL_get_verify_result` reports
`X509_V_ERR_HOSTNAME_MISMATCH` or `X509_V_ERR_IP_ADDRESS_MISMATCH`.
`X509_check_host`, `X509_check_ip` and `X509_check_ip_asc` check a
certificate's SANs independently of its trust chain.

### SNI certificate selection with the English API

Configure each site with its own `SSL_CTX`, certificate chain and private key.
Register a callback on the listener context with
`SSL_CTX_set_tlsext_servername_callback` and pass your site table with
`SSL_CTX_set_tlsext_servername_arg`. Keep that table and its contexts alive
while new connections can use them.

In the callback, read `SSL_get_servername(ssl, TLSEXT_NAMETYPE_host_name)`.
The name is a borrowed string containing the client's spelling. Compare DNS
names case-insensitively. A null result means the client omitted SNI.
Use `SSL_set_SSL_CTX(ssl, site)` to select a site, check its return value,
and return `SSL_TLSEXT_ERR_OK` to acknowledge the name. To use a default
certificate without acknowledging SNI, return `SSL_TLSEXT_ERR_NOACK`.
To reject a name, set `*alert = SSL_AD_UNRECOGNIZED_NAME` and return
`SSL_TLSEXT_ERR_ALERT_FATAL`. A listener without a default identity must
select a complete site identity for every successful connection.

The selected context supplies the certificate chain, private key and ALPN
callback. The connection retains its original cipher suite and client
authentication settings, including its trust store. `SSL_get_SSL_CTX`
returns the active context. A context switch affects only that connection.

### OCSP stapling and revocation with the English API

For each site, load the issuing trust anchors with
`SSL_CTX_load_verify_locations` and register a callback with
`SSL_CTX_set_tlsext_status_cb` and `SSL_CTX_set_tlsext_status_arg`.
The server invokes the selected site's callback only for an OCSP request.
TLS 1.2 sends the leaf response in a separate `CertificateStatus` message.
TLS 1.3 carries responses in the certificate entries. Both versions use
the same callback and verification APIs.
Use `SSL_get_certificate` to identify its leaf. Pass a DER response allocated
with `OPENSSL_malloc` to `SSL_set_tlsext_status_ocsp_resp`. On success the SSL
object owns the buffer. Return `SSL_TLSEXT_ERR_OK` to staple it,
`SSL_TLSEXT_ERR_NOACK` to omit it, or `SSL_TLSEXT_ERR_ALERT_FATAL` to abort.
The server checks the chain, responder authorization, signature, status and
freshness against the selected site's roots before sending a response.

Clients request a staple with `SSL_set_tlsext_status_type` or
`SSL_CTX_set_tlsext_status_type` and `TLSEXT_STATUSTYPE_ocsp`. A supplied
response must verify. A missing response is allowed unless a client status
callback rejects it or strict stapling is enabled. The callback can read the
borrowed leaf DER with `SSL_get_tlsext_status_ocsp_resp` and must return a
positive value to accept. The accessor returns -1 for an absent response.

The Bhash extensions accept up to 32 DER response paths. Configure them on
the context before creating connections. The library copies the paths and
reads the files for each handshake.

- `bhash_SSL_CTX_set_ocsp_staple_files` takes responses in leaf-first order,
  excluding the root. TLS 1.2 accepts a single leaf file or validates the
  configured chain and sends its leaf response. TLS 1.3 uses the full
  chain. A status callback takes precedence over files on each site.
- `bhash_SSL_CTX_require_ocsp_staple(ctx, 1)` requires a current, authenticated
  good response for the TLS 1.2 leaf or every non-root TLS 1.3 certificate.
  Use offline OCSP or CRLs for TLS 1.2 intermediate certificates.
- `bhash_SSL_CTX_set_peer_ocsp_files` checks the peer chain against offline
  responses. This works on clients and on servers authenticating clients.

For CRL checking, include PEM CRLs in the CA bundle or use
`X509_STORE_load_file` on `SSL_CTX_get_cert_store(ctx)` to load a separate
PEM CRL bundle. `X509_STORE_add_crl` accepts a CRL read with
`PEM_read_bio_X509_CRL` or `d2i_X509_CRL`. Enable
`X509_V_FLAG_CRL_CHECK` with `X509_STORE_set_flags` or
`X509_VERIFY_PARAM_set_flags` for the leaf. Add `X509_V_FLAG_CRL_CHECK_ALL`
for every non-root certificate. Each required list must be current and
signed by the issuer. All configured revocation checks must pass.

### Mutual TLS with the English API

Configure the client identity with `SSL_CTX_use_certificate_chain_file` and
`SSL_CTX_use_PrivateKey_file`, then check it with `SSL_CTX_check_private_key`.
Use the client leaf first, followed by its intermediates, and omit the root.
The leaf must support client authentication. The client sends its identity
only when the server requests a suitable certificate and the server has
passed verification. RSA-2048, P-256, P-384 and Ed25519 keys are supported.

On the server, load the client CA with `SSL_CTX_load_verify_locations` or
select system roots with `SSL_CTX_set_default_verify_paths`. Choose the policy
before starting the handshake. Each connection inherits the context settings
and can override them with `SSL_set_verify` and `SSL_set_verify_depth`.

| Server verification mode | Client certificate policy |
| --- | --- |
| `SSL_VERIFY_NONE` | Skip the certificate request. |
| `SSL_VERIFY_PEER` | Request a certificate. Accept an empty response and reject an invalid chain or signature. |
| `SSL_VERIFY_PEER \| SSL_VERIFY_FAIL_IF_NO_PEER_CERT` | Require a verified client certificate. |

Use `SSL_CTX_set_verify_depth` to limit the number of intermediates. After
successful `SSL_accept`, check `SSL_get0_peer_certificate` for a borrowed
certificate or use `SSL_get1_peer_certificate` and release the reference
with `X509_free`. An optional handshake without a client certificate returns
`X509_V_OK` from `SSL_get_verify_result` and a null peer certificate.

Use `SSL_set_fd` for a connected TCP socket. The caller owns the descriptor.
For delayed TLS 1.3 client authentication, configure the client certificate
and key before connecting. Enable the ClientHello extension with
`SSL_CTX_set_post_handshake_auth(ctx, 1)` or `SSL_set_post_handshake_auth(ssl, 1)`.
The server sets `SSL_VERIFY_PEER | SSL_VERIFY_POST_HANDSHAKE` and loads its
trust anchors before accepting. Add `SSL_VERIFY_FAIL_IF_NO_PEER_CERT` to
require a certificate, or `SSL_VERIFY_CLIENT_ONCE` to limit requests to one.

Call `SSL_verify_client_post_handshake` on the established server connection.
A return of 1 schedules the request. Drive `SSL_do_handshake` or a write to
send it, then read on both sides. Check the server's peer certificate and
verification result before authorizing the client. The server publishes
the new chain only after verifying CertificateVerify and Finished.

For TLS 1.3, `SSL_key_update` schedules a sending key change. Use
`SSL_KEY_UPDATE_REQUESTED` to ask the peer to rotate its key too.
`SSL_do_handshake` or the next I/O operation sends the update.
`SSL_get_key_update_type` returns `SSL_KEY_UPDATE_NONE` once the update
has been sent. Retry a blocked operation with the same arguments.

`SSL_export_keying_material` derives bytes from the completed handshake.
Both peers must use the same label, context and output length. Key updates
leave this material unchanged. With `use_context` set to zero, the context
is ignored. `SSL_export_keying_material_early` uses the 0-RTT secret after
the client sends early data or the server accepts it. Labels allow 1–249
bytes. The output limit is 8160 bytes with SHA-256 and 12240 with SHA-384.

For memory transport, give `SSL_set_bio` distinct input and output BIOs and
transfer queued bytes between endpoints. For bounded buffers, use
`BIO_new_bio_pair` and give each SSL object one end as both its read and
write BIO. A full pair reports a retryable write. Drain the peer before
retrying. `BIO_shutdown_wr` leaves queued bytes readable and then signals EOF.

`SSL_set_bio` takes ownership of the BIOs. Each `SSL_set0_rbio` or
`SSL_set0_wbio` takes one reference before the handshake. The getters return
borrowed pointers. Use `BIO_up_ref` to retain a BIO beyond `SSL_free`.
`SSL_peek_ex` copies plaintext without consuming it. The next read starts
at the same byte, and `SSL_pending` includes the peeked bytes.

Use `BIO_new_file` or `BIO_new_fp` for file I/O and consecutive PEM objects.
Pass `BIO_NOCLOSE` to keep ownership of a supplied stream. Use
`ERR_peek_error_all` and `ERR_peek_last_error_all` to inspect the current
thread's oldest and newest errors. `ERR_get_error_all` removes the oldest.

Retry the same operation on `SSL_ERROR_WANT_READ` or `SSL_ERROR_WANT_WRITE`
with the original buffer and length. Check `SSL_get_error` immediately after
the operation. A zero return from `SSL_shutdown` means the local close_notify
was sent and the peer's reply is pending.

The compatibility archive covers a subset of the OpenSSL source interface.
Recompile applications against these headers. Existing binaries require their
original OpenSSL ABI.

## TLS 1.3 client handshake

Both client modes use ephemeral X25519. X.509 clients offer these TLS 1.3
cipher suites in order of preference.

| Cipher suite | Record key | Transcript and key schedule |
| --- | --- | --- |
| `TLS_CHACHA20_POLY1305_SHA256` | 32 bytes | SHA-256 |
| `TLS_AES_128_GCM_SHA256` | 16 bytes | SHA-256 |
| `TLS_AES_256_GCM_SHA384` | 32 bytes | SHA-384 |

The X.509 server selects the first mutually supported suite in this order.
Both AES-GCM suites support certificate authentication, mutual TLS,
HelloRetryRequest, encrypted application data, KeyUpdate, session tickets
and opt-in 0-RTT. Resumption uses the original cipher suite, including
SHA-384 for AES-256-GCM ticket secrets and binders. External PSK uses
`TLS_CHACHA20_POLY1305_SHA256`.
[Cipher suites](https://www.rfc-editor.org/rfc/rfc8446.html#appendix-B.4)
The caller supplies 64 fresh bytes from a trusted random source for each
connection and two distinct memory BIOs.
[TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446.html) ·
[OpenSSL PSK callback](https://docs.openssl.org/3.5/man3/SSL_CTX_set_psk_client_callback/)

1. Call `bhash_tls13_new_x509` with a trusted CA certificate in DER, the
   expected DNS name or IP address, and trusted UTC Unix time in seconds. Call
   `bhash_tls13_new` for the external 32-byte PSK and binary identity mode.
   Take the ClientHello bytes from the output BIO.
2. Write peer bytes into the input BIO and call `bhash_tls13_step`. A return
   value of `0` means it needs more bytes. Drain any queued output, including
   a second ClientHello after HelloRetryRequest. A return value of `-1` means
   the handshake failed.
3. On `1`, drain the client Finished from the output BIO and deliver it to
   the peer. The handle is ready for application reads and writes.

The X.509 client builds a path from the server leaf through any intermediate
CAs to a trusted root. Certificates sent by the server can help build the
path. Only locally configured roots establish trust. The client verifies
certificate signatures, dates, issuer and subject linkage, CA constraints,
path length, key usage and extended key usage
when applicable, and the reference identity against the leaf's SAN. The CA must declare
critical CA basic constraints and the certificate-signing key usage. The
client rejects unsupported critical extensions. It checks TLS
`CertificateVerify` with `ed25519` for Ed25519 leaves,
`ecdsa_secp256r1_sha256` for P-256 leaves, `ecdsa_secp384r1_sha384` for
P-384 leaves and `rsa_pss_rsae_sha256` for RSA leaves. The leaf key selects
the signature scheme. The cipher suite selects the transcript hash.
The verifier accepts ECDSA with SHA-384 from P-384 issuers, including intermediates
and trust anchors. A P-256 leaf can therefore authenticate the handshake with a
P-384 issuer. TLS 1.3 advertises both curves in `signature_algorithms` and
`signature_algorithms_cert`.
RSA keys use exponent 65537 and
2048, 3072 or 4096 bits. The client accepts Ed25519 leaves issued by RSA
or Ed25519 CAs and verifies Ed25519 signatures across the chain. RSA
certificate signatures use SHA-256 with PKCS #1 v1.5.
[Ed25519 signatures](https://www.rfc-editor.org/rfc/rfc8032.html) ·
[Ed25519 in X.509](https://www.rfc-editor.org/rfc/rfc8410.html) ·
[X.509](https://www.rfc-editor.org/rfc/rfc5280.html) ·
[DNS service identity](https://www.rfc-editor.org/rfc/rfc9525.html) ·
[PKCS #1](https://www.rfc-editor.org/rfc/rfc8017.html)

The client verifies the server Finished before writing its own Finished.
Session tickets expire no later than the earliest certificate expiry on
the verified path.

### DNS and IP subject alternative names

Pass the expected ASCII DNS name or IP literal and its byte count, excluding
the terminating NUL. DNS comparison ignores ASCII case. A certificate SAN
of `*.example.test` matches `api.example.test` but neither `example.test` nor
`a.api.example.test`. The wildcard must occupy the entire first label and
the suffix must contain at least two labels. The client requires a SAN even
when the Common Name matches.

IPv4 and IPv6 literals such as `192.0.2.1` and `2001:db8::1` require an exact
binary `iPAddress` SAN. Omit brackets, ports and zone identifiers. A DNS SAN
containing the same text does not qualify. The client sends SNI only for DNS
names, including during retries and resumption.

To use an address already in network byte order, pass 4 or 16 bytes and
`BHASH_TLS13_CLIENT_BINARY_IP` to an X.509 constructor that takes options.
This works with explicit roots, trust stores and ALPN.

```c
const unsigned char address[] = {192, 0, 2, 1};
bhash_tls13 client = bhash_tls13_new_x509_ex(
    ca_der, ca_length, (uintptr_t)address, sizeof(address), unix_time,
    entropy, input, output, BHASH_TLS13_CLIENT_BINARY_IP);
```

[RFC 9525](https://www.rfc-editor.org/rfc/rfc9525.html#section-6)

### Application protocol negotiation (ALPN)

Pass a list of length-prefixed protocol names to `bhash_tls13_new_x509_alpn`,
`bhash_tls13_new_x509_store_alpn`, `bhash_tls13_new_x509_mlkem_alpn` for any
of the six ML-KEM groups, or `bhash_tls13_new_alpn` for external PSK.
These constructors take the usual options followed by the list address and
byte count. The client sends the list in ClientHello. Configure the server
before its first step. Both endpoints copy the list.

```c
static const unsigned char offered[] = "\x08http/1.1\x02h2";
static const unsigned char preferred[] = "\x02h2\x08http/1.1";
bhash_tls13 client = bhash_tls13_new_x509_alpn(
    ca_der, ca_length, dns_name, dns_length, unix_time, entropy, input, output,
    0, (uintptr_t)offered, sizeof(offered) - 1);
int64_t configured = bhash_tls13_server_set_alpn(
    server, (uintptr_t)preferred, sizeof(preferred) - 1);
```

Each name contains 1–255 opaque bytes. The list can occupy up to 1024 bytes
including the one-byte lengths. The server selects its first common name,
so this example negotiates `h2`. If both sides supply lists with no common
name, the server sends `no_application_protocol` (120). An absent offer or
an unconfigured server leaves ALPN unset.

After a successful handshake, call `bhash_tls13_get_alpn(connection, 0, 0)`
to query the length, or pass a destination address and capacity to copy the
selected bytes. The return value is the length, zero for no selection, or
`-1` for an incomplete handshake or invalid destination. The bytes have
no trailing NUL. X.509 tickets retain the selected protocol. A resumed
ClientHello offers that protocol alone. The server checks its selection
against the ticket before accepting 0-RTT. If the selection changes, the
server requires a full handshake and discards the early bytes. A native
client whose PSK is declined needs a fresh connection.
[RFC 7301](https://www.rfc-editor.org/rfc/rfc7301.html)

### Client trust stores

Use `bhash_tls13_new_x509_store` to select trusted roots. The first two
arguments are optional NUL-terminated UTF-8 paths to a PEM CA bundle and
an OpenSSL-style hashed CA directory. Pass zero for both to use system roots.
Explicit paths replace the defaults. The final argument accepts the same
options as `bhash_tls13_new_x509_ex`.

```c
bhash_tls13 client = bhash_tls13_new_x509_store(0, 0,
    (uintptr_t)"server.example.test", sizeof("server.example.test") - 1,
    unix_time, (uintptr_t)entropy, input, output, 0);
```

Linux searches the standard Debian, Fedora and `/etc/ssl/cert.pem` bundles
and `/etc/ssl/certs`. Windows reads the current user and local machine
`ROOT` stores and checks `Disallowed`. The library uses explicit paths
instead of reading process environment overrides. The TLS certificate list
is limited to 32 entries of at most 8 KiB each within the handshake limit.
The same RSA, P-256 and Ed25519 server profiles apply to explicit and system trust.
[OpenSSL trust locations](https://docs.openssl.org/3.5/man3/SSL_CTX_load_verify_locations/)

### Server certificate revocation

To enable CRL checking, call the setter once on a fresh X.509 client before
the first handshake step. Treat a setup failure as fatal to the connection.

```c
if (!bhash_tls13_client_set_server_crl_file(client, (uintptr_t)"server-crls.pem")) {
    bhash_tls13_free(client);
    return 0;
}
```

Use a UTF-8 path to a local PEM bundle of full, direct `X509 CRL` lists.
For a leaf issued by an intermediate, include the intermediate's CRL for
the leaf and the root's CRL for the intermediate. Each additional
intermediate needs a list from its issuer. The trust anchor is exempt.
The client checks issuer, signature, `cRLSign` and the `thisUpdate` to
`nextUpdate` window against the supplied verification time. It uses the
newest applicable current list. A revoked certificate triggers
`certificate_revoked`. A missing or unusable list fails authentication.
The limits are 32 lists, 120,000 decoded DER bytes and a PEM file smaller
than 128 KiB. The client reads local files only.

Tickets expire by the earliest certificate or applicable CRL expiry.
Before resumption, including mTLS and 0-RTT, the client rereads the
saved path and compares the decoded lists with the original bundle.
If the file changes or becomes unavailable, resumption fails before
sending a ClientHello. Start a new authenticated connection with the
current bundle. Use an absolute path if the working directory can change.
[X.509 CRLs](https://www.rfc-editor.org/rfc/rfc5280.html#section-5)

### TLS 1.3 OCSP stapling

An X.509 server can attach saved DER responses to the corresponding
certificate entries. Configure the responses in leaf-first order before
the first step. For a direct issuer, supply just the leaf response.

```c
const uintptr_t staples[] = {
    (uintptr_t)"server-status.der",
    (uintptr_t)"intermediate-status.der"
};
if (!bhash_tls13_server_set_ocsp_files(server, (uintptr_t)staples,
        sizeof(staples) / sizeof(staples[0]))) {
    bhash_tls13_free(server);
    return 0;
}
```

The server copies the responses and sends them only for a plain OCSP
`status_request` with empty responder and extension lists. The application
supplies fresh responses. The complete encrypted server flight must fit
one 16 KiB TLS record.

Pass `BHASH_TLS13_CLIENT_REQUIRE_OCSP_STAPLE` to
`bhash_tls13_new_x509_ex` or `bhash_tls13_new_x509_store` to request and
require a current, signed good response for every non-root certificate.
A missing, invalid or mismatched staple fails the handshake. A revoked
certificate triggers `certificate_revoked`. Local CRL and OCSP policies
also apply when configured. Combine this option with
`BHASH_TLS13_CLIENT_DEFER_KEY_SHARE` to request stapling across a retry.

A strict client can resume with `bhash_tls13_resume` or the corresponding
mTLS API. The ticket and its replacements expire by the earliest verified
certificate, responder, OCSP or CRL deadline. The client checks this
deadline before sending a ClientHello and again at Finished. Configured
local revocation files are also checked again on resumption.

For 0-RTT, use `bhash_tls13_resume_early` with a ticket that advertises
an early-data limit. The client checks expiry before writing early records.
The server checks the verified staple and ticket scope before accepting
early data and checks expiry again before releasing buffered plaintext.
The usual replay controls apply. Stateful tickets are single-use and
stateless tickets require a replay cache. Use replay-safe application
data and check `bhash_tls13_early_status` before deciding whether to retry.
A rejected early flight can still lead to a full handshake.

A resumed TLS 1.3 handshake normally omits the certificate flight. The
client therefore relies on its previously verified response until expiry
and on the server to reject tickets when its status changes. To detect
revocation before that deadline independently of the server, also configure
local OCSP or CRL files and refresh them before resuming.

For a Bhash server to issue or resume stapled tickets, call
`bhash_tls13_server_verify_ocsp_staples(server, (uintptr_t)ca_der, ca_length)`
after setting the responses and before the first step. Supply the DER
trust anchor used to verify the server chain. Check the return value and
abort setup on failure. The server limits ticket lifetime to the verified
deadline and binds the ticket to the exact responses. Changing a response
requires a fresh handshake. Without verification the server permits only
a full handshake for an OCSP request. To allow early data, also configure
resumption and call `bhash_tls13_server_set_early_data` before the first
step. The server must supply fresh status on each new connection.

OpenSSL 3.5's single-response API works with a directly issued server
certificate. For a chain with intermediates, the Bhash server can staple
a response for each entry.
[TLS 1.3 certificate status](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.4.2.1)
[OpenSSL status callbacks](https://docs.openssl.org/3.5/man3/SSL_CTX_set_tlsext_status_cb/)

### Automatic OCSP responder discovery

For a server certificate chain with Authority Information Access (AIA),
create the OCSP cache from the configured X.509 server before its first
handshake step. The server chain should contain the leaf and its
intermediates in order, with the trust anchor supplied separately when
attaching the cache.

```c
bhash_tls13_ocsp_cache cache = bhash_tls13_server_ocsp_cache_from_aia(
    server, NULL, 60000, 3000);
if (!cache || !bhash_tls13_server_set_ocsp_cache(server, cache,
        (uintptr_t)ca_der, ca_length)) {
    bhash_tls13_ocsp_cache_free(cache);
    bhash_tls13_free(server);
    return 0;
}
```

Discovery prefers the first usable HTTPS OCSP URI in each certificate's
AIA extension, then the first usable HTTP URI. It skips `caIssuers` and
unsupported schemes. It retains the authority, port, path and query.
The defaults are port 443 for HTTPS, port 80 for HTTP and path `/`.
IPv4, bracketed IPv6 and `localhost` work with a null DNS
argument. For other names, pass a numeric `bhash_tcp_endpoint` for a
trusted TCP DNS resolver. Discovery queries A and then AAAA if needed.
The timeout covers the entire discovery operation.

Discovery fails if any required certificate lacks a usable responder.
Use this opt-in API for a trusted server chain whose responder locations
are acceptable to your deployment. The cache is bound to the exact
certificate chain and retains the discovered endpoints for its lifetime.
Recreate it after changing certificates or DNS routing. Attach it to
each new connection as described below. The same response verification,
refresh, ticket expiry and replay protections apply.
[X.509 AIA](https://www.rfc-editor.org/rfc/rfc5280.html#section-4.2.2.1)
[OpenSSL AIA configuration](https://docs.openssl.org/3.5/man5/x509v3_config/)

### HTTPS responder trust

For an HTTPS AIA URL, Bhash establishes a fresh TLS 1.3 connection on
each fetch or refresh. It verifies the responder's certificate chain and
matching DNS subject alternative name, or the binary IP subject alternative
name for a literal address. It sends SNI only for DNS names. The responder
must support X25519 and at least one of the three X.509 cipher suites.

The system trust store is the default. For a private HTTPS CA, configure
the cache before its first attachment. Supply a PEM bundle, a hashed CA
directory, or both. These paths are copied. The DER root passed to
`bhash_tls13_server_set_ocsp_cache` still verifies the OCSP signing chain.

```c
if (!bhash_tls13_ocsp_cache_set_https_trust(cache, (uintptr_t)"responder-ca.pem", 0)) {
    bhash_tls13_ocsp_cache_free(cache);
    bhash_tls13_free(server);
    return 0;
}
```

A TLS verification failure aborts the fetch and invalidates the cached
response. Bhash keeps the selected HTTPS endpoint and requires successful
verification before sending the next request. The fetch timeout includes
the TLS handshake. [Service identity](https://www.rfc-editor.org/rfc/rfc9525.html)
[HTTPS URI scheme](https://www.rfc-editor.org/rfc/rfc9110.html#section-4.2.2)

### Automatic server staple fetching

Use a shared `bhash_tls13_ocsp_cache` for a server certificate chain. Supply
one responder per non-root certificate in leaf-first order. For explicit
configuration, the application chooses the TCP endpoint, HTTP authority
and path. For a directly issued leaf,
the setup looks like this.

```c
bhash_ocsp_responder responder = {
    .endpoint = {.address = {127, 0, 0, 1}, .port = 8080, .family = BHASH_TCP_IPV4},
    .host = (uintptr_t)"localhost:8080",
    .path = (uintptr_t)"/ocsp"
};
bhash_tls13_ocsp_cache cache = bhash_tls13_ocsp_cache_new(&responder, 1, 60000, 3000);
```

Check that the cache was created. Before the first step of each new X.509
server connection, attach it using the DER trust anchor.

```c
if (!bhash_tls13_server_set_ocsp_cache(server, cache, (uintptr_t)ca_der, ca_length)) {
    bhash_tls13_free(server);
    return 0;
}
```

Attachment fetches missing responses and refreshes due ones automatically.
It copies the verified staples to the connection and enables the same
ticket checks as `bhash_tls13_server_verify_ocsp_staples`. Configure
resumption and early data separately as above. Cache access must be
serialized. Free it with `bhash_tls13_ocsp_cache_free` after the last
attachment. Existing connections own their snapshots.

The example refreshes up to 60 seconds before expiry, capped at half the
remaining lifetime when the response is installed. Fetching happens on
attachment and may wait up to the configured three-second budget for the
whole chain. A transport failure can reuse a still-current verified
response and schedules a retry after one second. An expired, revoked or
unverifiable response cannot authorize a new connection. A changed response
forces a full handshake. The existing replay checks still apply to 0-RTT.

The HTTP client sends a SHA-256 CertID in a DER POST and expects a 200
response with `Content-Length` and `application/ocsp-response`. Use
numeric IPv4 or IPv6 endpoints, a host shorter than 256 bytes and a path
shorter than 1024 bytes. The response and chain must fit the server's
single-record flight. Redirects and chunked bodies are outside this
interface. The explicit responder array uses HTTP. [OCSP over HTTP](https://www.rfc-editor.org/rfc/rfc6960.html#appendix-A)

### Offline OCSP for server certificates

Before the first handshake step, configure a fresh X.509 client with
saved DER OCSP responses. This example covers a server certificate and
one intermediate CA.

```c
const uintptr_t responses[] = {
    (uintptr_t)"server-status.der",
    (uintptr_t)"intermediate-status.der"
};
if (!bhash_tls13_client_set_server_ocsp_files(client, (uintptr_t)responses,
        sizeof(responses) / sizeof(responses[0]))) {
    bhash_tls13_free(client);
    return 0;
}
```

The client copies up to 32 UTF-8 paths and reads each response locally.
Each file must be smaller than 64 KiB. Every non-root certificate needs
current, authenticated good status with `nextUpdate`. The verifier checks
the serial number and issuer hashes using SHA-1 or SHA-256 CertIDs. It
accepts signatures from the issuer or an authorized, directly delegated
OCSP signer with `ocsp-nocheck`. Revocation takes precedence over good
status. Unknown status or missing usable coverage fails authentication.
When CRLs are configured, both policies must pass.

Refresh the local responses before connecting. Tickets expire by the
earliest applicable certificate, responder, OCSP or CRL deadline. Before
resuming, including mTLS and 0-RTT, the client rereads the files and
checks their contents against the original responses. Changed or missing
files require a fresh authenticated handshake. This API uses saved
responses only. [OCSP response verification](https://www.rfc-editor.org/rfc/rfc6960.html#section-3.2)

### Client certificate authentication

For mutual TLS, configure a fresh X.509 client before the first handshake step.
Pass the client leaf first, followed by its issuing intermediates in order.
Keep the root in the server's trust store. The client uses the trust settings
from its constructor to verify the server independently.

```c
const bhash_tls13_der_certificate chain[] = {
    {(uintptr_t)client_der, client_length},
    {(uintptr_t)issuer_der, issuer_length}
};
if (!bhash_tls13_client_set_certificate(client, (uintptr_t)chain, 2,
                                        (uintptr_t)key_der, key_length)) {
    bhash_tls13_free(client);
    return 0;
}
```

The client copies the inputs during the call. For Ed25519, supply a 32-byte
seed or an unencrypted PKCS#8 DER key in the [RFC 8410 format](https://www.rfc-editor.org/rfc/rfc8410.html#section-7).
For RSA-2048, use unencrypted PKCS#8 or PKCS#1 DER. For EC keys, use SEC1 or
unencrypted PKCS#8 DER with the named curve `prime256v1` or `secp384r1`.
The leaf must permit
digital signatures and client authentication when those usage extensions are
present. The encoded list fits in one TLS record, with up to 32 certificates
of at most 8192 bytes each and a 16000-byte limit including the entry headers.

The client sends the chain only after the server requests it and the client
verifies the server certificate, signature and Finished message. It signs
the handshake transcript with Ed25519, ECDSA P-256 with SHA-256, ECDSA P-384
with SHA-384 or RSA-PSS with SHA-256 according to the leaf key. It checks the issuer signatures against the server's certificate
signature list separately. If the client lacks a matching identity, it sends
an empty list and the server decides whether to continue. This API covers
initial handshakes. Session tickets carry
resumption state without the private key.
[TLS 1.3 client certificate selection](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.4.2.3)

### Client HelloRetryRequest

The client handles one retry, including a server cookie, with its existing
TLS 1.3 cipher suite and configured group. The default constructors send an
X25519 share immediately. To defer it, pass
`BHASH_TLS13_CLIENT_DEFER_KEY_SHARE` to `bhash_tls13_new_ex`,
`bhash_tls13_new_x509_ex`, or `bhash_tls13_resume_ex`. For ML-KEM, use
`bhash_tls13_new_x509_mlkem_ex` with the group ID and the same flag. An empty first
`key_share` lets the server request the advertised group in its retry. The client echoes
the cookie, updates the transcript and any PSK binder, and sends the second
ClientHello in one TLS record.

A retry rejects 0-RTT. The client discards unsent early records, completes
the framing of any record already partly drained from its output BIO, and
continues at 1-RTT. Applications use `bhash_tls13_early_status` to decide
whether to retry early requests. [TLS 1.3 HelloRetryRequest](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.1.4)

## TLS 1.3 server handshake

Both server modes use a fresh X25519 share. The server verifies Client Finished before
enabling 1-RTT application I/O. X.509 servers can require a client certificate,
enable ticket resumption, or combine both. Both resumption modes can opt in
to 0-RTT.

1. For X.509, supply a leaf-first DER certificate array followed by the issuing
   intermediates. Use `bhash_tls13_server_new_x509_rsa` for RSA-2048,
   `bhash_tls13_server_new_x509_p256` for P-256 or
   `bhash_tls13_server_new_x509` for a raw 32-byte Ed25519 private seed.
   For external PSK, call `bhash_tls13_server_new` with a provisioned 32-byte PSK and its binary
   identity. All constructors take 64 fresh bytes from a trusted random
   source and two distinct memory BIOs.
2. Feed client records into the input BIO and call `bhash_tls13_step`. Drain
   the output BIO after every step. A return value of `0` may mean the
   server's flight is queued and the server is waiting for Client Finished.
3. A return value of `1` means the server has authenticated Client Finished
   and the handle is ready for encrypted reads and writes. On `-1`, the
   handshake has failed. The output BIO may contain a TLS alert.

The RSA constructor accepts an unencrypted PKCS #1 or PKCS #8 DER private
key matching the RSA-2048 leaf. It checks the key, certificate usage and
chain linkage before accepting the connection. The chain uses SHA-256 with
RSA PKCS #1 v1.5 certificate signatures. The server signs TLS
`CertificateVerify` with `rsa_pss_rsae_sha256`. The client must allow both
signature schemes. This profile supports up to 32 certificates of at most
8192 bytes each and a private key of at most 8192 bytes.

```c
const bhash_tls13_der_certificate chain[] = {
    {(uintptr_t)server_der, server_length},
    {(uintptr_t)issuer_der, issuer_length}
};
bhash_tls13 server = bhash_tls13_server_new_x509_rsa(
    (uintptr_t)chain, 2, (uintptr_t)key_der, key_length,
    (uintptr_t)entropy, input, output);
```

The EC constructor takes the same arguments as the RSA constructor.
It accepts SEC1 or unencrypted PKCS#8 DER, derives the public point and
checks it against the leaf. Each endpoint signs its TLS `CertificateVerify`
with ECDSA and SHA-256 or SHA-384 using a fresh random nonce. X25519 remains the key
exchange group. Certificates can be signed by P-256, P-384, Ed25519 or RSA issuers
with the corresponding supported signature scheme.

The Ed25519 constructor checks the seed against the leaf key and uses
Ed25519 for TLS `CertificateVerify`. It supports Ed25519 and SHA-256 with
RSA PKCS #1 v1.5 certificate signatures. The X.509 constructors copy the
credentials during construction and limit the encoded list to 16,000 bytes.
The peer verifies the chain and service identity against its own trust configuration.
[TLS 1.3 certificate authentication](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.4) ·
[Ed25519](https://www.rfc-editor.org/rfc/rfc8032.html) ·
[Ed25519 X.509 identifiers](https://www.rfc-editor.org/rfc/rfc8410.html)

The external-PSK constructor selects `psk_dhe_ke` and verifies the client binder
before sending ServerHello.
[TLS 1.3 PSK handshake](https://www.rfc-editor.org/rfc/rfc8446.html#section-2.2)

### Multiple sites on one listener

Create one immutable SNI configuration for the listener. Each site supplies
an exact DNS name, a leaf-first DER chain and the corresponding private key.
The configuration copies these inputs and checks the name against the leaf's
DNS SAN. It accepts up to 256 sites and rejects duplicate names, including
case variants. This example uses an Ed25519 default and a second RSA site.

```c
const bhash_tls13_sni_site sites[] = {
    {(uintptr_t)"www.example.test", sizeof("www.example.test") - 1,
     www_chain, www_count, (uintptr_t)www_seed, 32, BHASH_TLS13_SNI_ED25519},
    {(uintptr_t)"api.example.test", sizeof("api.example.test") - 1,
     api_chain, api_count, (uintptr_t)api_key, api_length, BHASH_TLS13_SNI_RSA}
};
bhash_tls13_sni_config config = bhash_tls13_sni_config_new(sites, 2);
```

For each accepted socket, wrap it in a TCP BIO and supply fresh entropy.
Use the same configuration for each connection, including simultaneous ones.

```c
bhash_tls13 server = bhash_tls13_server_new_sni(config, (uintptr_t)entropy, bio, bio);
```

The first entry handles clients that omit SNI. A name in ClientHello selects
the matching site case-insensitively. An unknown name gets a fatal
`unrecognized_name` alert (112). The selected chain and ClientHello name
scope session tickets. ALPN and client authentication remain per connection.

Free each server with `bhash_tls13_free` and release the configuration with
`bhash_tls13_sni_config_free` after the last connection closes.
[RFC 6066, section 3](https://www.rfc-editor.org/rfc/rfc6066.html#section-3)

#### OCSP stapling per site

Use `bhash_tls13_sni_config_new_with_ocsp` with one OCSP entry per site in
the same order. Each entry supplies the site's DER trust anchor and paths
to DER responses in leaf-first order, one for each non-root certificate.
An all-zero entry leaves that site without a staple.

```c
const uintptr_t www_responses[] = {(uintptr_t)"www.der"};
const uintptr_t api_responses[] = {(uintptr_t)"api.der", (uintptr_t)"issuer.der"};
const bhash_tls13_sni_ocsp ocsp[] = {
    {www_responses, 1, (uintptr_t)www_ca, www_ca_length},
    {api_responses, 2, (uintptr_t)api_ca, api_ca_length}
};
bhash_tls13_sni_config config = bhash_tls13_sni_config_new_with_ocsp(sites, ocsp, 2);
```

The constructor copies and verifies each response against its site's chain.
If any check fails, it returns zero. On a plain OCSP request the server
uses only the selected site's responses, including the default site's when
SNI is absent. A requested staple that has expired causes a fatal
`bad_certificate_status_response` alert. Tickets for stapled handshakes
expire by the earliest verified deadline. Changing the response requires a
fresh certificate handshake.

To refresh responses, build a replacement configuration from fresh files
and use it for new connections. Keep the old configuration alive until its
connections close. The multi-site constructor uses saved responses. The
automatic responder cache and connection-wide staple setters are available
for single-site servers.

### Server HelloRetryRequest

If the client advertises the configured group but omits its share from
`key_share`, the server sends one HelloRetryRequest asking for that share.
Continue to drain the output BIO and feed the second ClientHello through
`bhash_tls13_step` using the same connection. The retry uses the TLS 1.3
synthetic `message_hash` transcript for certificate authentication,
external PSK, and ticket resumption. A retry discards any in-flight 0-RTT
records and resumes a valid ticket at 1-RTT. By default the server keeps
retry state in memory.
[TLS 1.3 HelloRetryRequest](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.1.4)

#### Stateless retry cookies

Call `bhash_tls13_server_enable_stateless_retry` before ClientHello with a
32-byte secret from a trusted random source and a 32-byte binding supplied
by the transport for the peer, service, and handshake policy. In this mode
the server sends a cookie retry even if the client already supplied an
X25519 share. The HMAC-SHA256 cookie authenticates the retry transcript and
expires after 60 seconds. It contains no private key material.

When `bhash_tls13_step` returns `BHASH_TLS13_RETRY_COOKIE`, drain the output
BIO. Continue with the same handle or free it and attach the BIOs to a new
server configured with the same key, binding, and handshake policy. Keep
unread input and supply fresh entropy to a replacement handle. The binding
must identify the same peer when the transport dispatches the second
ClientHello. Ticket resumption consumes its ticket when the second
ClientHello binder verifies. A retry discards in-flight early data.
[TLS 1.3 cookie extension](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.2.2)

### Mutual TLS

1. Create an X.509 server using either certificate constructor. Before processing
   ClientHello, call `bhash_tls13_server_require_client_cert` with a trusted
   self-signed RSA, P-256 or Ed25519 CA in DER and the trusted UTC Unix time in seconds.
2. Configure the client to trust the Bhash server certificate's issuer and
   present an RSA, P-256 or Ed25519 leaf followed by its issuing intermediates.
   The server builds a path to the configured CA and checks signatures, validity,
   CA constraints, path length, key usage and extended key usage. Issuers can use
   Ed25519, ECDSA P-256 with SHA-256, ECDSA P-384 with SHA-384 or SHA-256 with RSA PKCS #1 v1.5. The leaf must have
   `digitalSignature` key usage and `clientAuth` extended key usage.
   The TLS handshake uses `ed25519`, `ecdsa_secp256r1_sha256` or `rsa_pss_rsae_sha256` according to
   the leaf key. The client may include a copy of the configured CA at the end.
3. Drive the handshake with `bhash_tls13_step`. After it returns `1`, call
   `bhash_tls13_server_client_cert_sha256` to copy the authenticated leaf's
   SHA-256 fingerprint into a 32-byte buffer for application authorization.

The server accepts up to 32 distinct certificates including the selected
root. Each peer-supplied DER certificate is limited to 8,192 bytes, subject
to the connection's shared 32 KiB handshake transcript limit.

### Server trust stores for client certificates

For multiple trusted CAs, call `bhash_tls13_server_require_client_cert_store`
before the first handshake step. The two location arguments are optional
NUL-terminated UTF-8 paths to a PEM CA bundle and an OpenSSL-style hashed
CA directory. The server can use either location or both. For example,
this server trusts the bundle and looks up additional roots by issuer name
in the directory.

```c
if (!bhash_tls13_server_require_client_cert_store(server,
        (uintptr_t)"client-roots.pem", (uintptr_t)"client-roots", unix_time)) {
    bhash_tls13_free(server);
    return 0;
}
```

Pass zero for both paths to use system trust. Linux uses the standard CA
bundles and `/etc/ssl/certs`. Windows checks the current user and local
machine `ROOT` and `Disallowed` stores. Explicit paths replace these defaults.
The server reads the bundle during configuration and looks up directory
entries while verifying the chain. The peer supplies its intermediates.
Use `bhash_tls13_server_request_client_cert_store` with the same paths and
24 fresh random bytes for post-handshake authentication.

For a bundle alone, tickets bind the client identity to the SHA-256 digest
of the exact PEM bytes. Changing the bundle forces a full handshake.
Directory and system trust can change between connections, so these modes
require fresh client authentication and disable tickets and 0-RTT for that
identity.

### Client certificate revocation

After configuring client authentication, call
`bhash_tls13_server_set_client_crl_file` before the first handshake step.
For post-handshake authentication alone, enable it first and then set the
CRL file. The server copies the lists for both kinds of authentication.

```c
if (!bhash_tls13_server_require_client_cert_store(server,
        (uintptr_t)"client-roots.pem", 0, unix_time) ||
    !bhash_tls13_server_set_client_crl_file(server, (uintptr_t)"client-crls.pem")) {
    bhash_tls13_free(server);
    return 0;
}
```

Use a UTF-8 path to a PEM bundle of full, direct `X509 CRL` lists. For a
client issued by an intermediate, include the intermediate's CRL for the
leaf and the root's CRL for the intermediate. The trust anchor itself is
exempt. The bundle supports up to 32 lists, 120,000 bytes of decoded DER
and a PEM file smaller than 128 KiB. The server checks the issuer name,
signature, `cRLSign` key usage, and the `thisUpdate` and `nextUpdate` window
against the supplied time. It uses the newest applicable current list and
sends `certificate_revoked` for a revoked serial. A missing or unusable
list fails authentication. This policy uses local lists with no network
lookup. Reload the file on each new connection to pick up changes.
[X.509 CRLs](https://www.rfc-editor.org/rfc/rfc5280.html#section-5)

### Offline OCSP for client certificates

Use `bhash_tls13_server_set_client_ocsp_files` after configuring client
authentication and before the first handshake step. The same call applies
to post-handshake authentication. Pass an array of UTF-8 file paths to
saved DER OCSP responses. For example, a client with one intermediate
needs status for its own certificate and for that intermediate.

```c
const uintptr_t responses[] = {
    (uintptr_t)"client-status.der",
    (uintptr_t)"intermediate-status.der"
};
if (!bhash_tls13_server_set_client_ocsp_files(server, (uintptr_t)responses,
        sizeof(responses) / sizeof(responses[0]))) {
    bhash_tls13_free(server);
    return 0;
}
```

The server copies up to 32 responses, each smaller than 64 KiB. It matches
the issuer name and key hashes and certificate serial using SHA-1 or
SHA-256 CertIDs. The response must be signed by the issuer or a directly
delegated responder authorized for OCSP signing with `ocsp-nocheck`.
The server checks the response and responder against the supplied UTC time
and requires `nextUpdate` and current, authenticated good status for every
non-root certificate. A revoked status takes precedence over a good response.
Unknown status or missing usable coverage fails authentication.

Refresh the files before configuring each connection. The server uses local
responses and makes no network requests. When CRLs are also configured,
both policies must pass.
[OCSP response verification](https://www.rfc-editor.org/rfc/rfc6960.html#section-3.2)

For mTLS resumption, attach the same ticket cache or configure the same
stateless ticket key, then configure the client CA on each connection before
processing ClientHello. The ticket binds the authenticated leaf fingerprint
to the exact client CA or bundle, server certificate chain, and ClientHello
server name. After a successful
resumed handshake, the fingerprint API returns the original identity, and
replacement tickets carry that same identity. Reapply application
authorization to the fingerprint on each connection.

Mutual TLS ticket validity is capped by
the earliest expiry in the verified client path, applicable CRL and OCSP
`nextUpdate` times, delegated responder expiry and the server credential
deadlines. Replacement tickets inherit that cap. Adding, removing or
changing the CRLs or OCSP responses changes the ticket scope and requires
fresh authentication. An unusable ticket triggers a full
handshake under the connection's current trust policy. Discard the session
cache or rotate the stateless ticket key to invalidate outstanding tickets
in the corresponding mode.
[TLS 1.3 CertificateRequest](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.3.2) ·
[TLS 1.3 CertificateVerify](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.4.3)

### Post-handshake client authentication

1. Call `bhash_tls13_server_enable_post_handshake_auth` on an X.509 server
   before processing ClientHello. The client must also offer
   `post_handshake_auth`. An OpenSSL client can call
   `SSL_set_post_handshake_auth(ssl, 1)` before connecting.
2. After the initial handshake, call `bhash_tls13_server_request_client_cert`
   with the client CA in DER, the current trusted Unix time in seconds, and
   24 fresh bytes from a trusted random source. The request uses the same
   RSA, P-256 or Ed25519 client certificate and intermediate chain policy as initial mTLS.
3. Drain the output BIO, feed the peer's response, and use
   `bhash_tls13_read` to process it. Wait for
   `BHASH_TLS13_POST_HANDSHAKE_AUTH_AUTHENTICATED` before authorizing work
   that requires the new identity. Use `bhash_tls13_server_client_cert_sha256`
   to read the verified fingerprint.

The server processes one request at a time and can make another after success.
Application records remain readable while the server waits for the client's
certificate. The fingerprint
accessor continues to report any previously authenticated identity until
the new exchange completes. A missing or invalid certificate fails the
connection.

When server tickets are enabled, a successful post-handshake exchange queues
a new ticket if the certificate validity window permits it. Drain the
output BIO after reading the response so the client receives the ticket.
Each ticket binds the fingerprint verified by that exchange to the exact
client CA or bundle, server certificate chain, and ClientHello server name.
Its lifetime
is capped by the connection's existing deadline and the verified client path
expiration dates. Earlier tickets retain the identity they had when issued.
To resume with the post-handshake identity, use the same cache or stateless
ticket key and configure the same CA using
`bhash_tls13_server_require_client_cert` on the new server before ClientHello.

For 0-RTT with a post-authentication ticket, set the early-data limit using
`bhash_tls13_server_set_early_data` before ClientHello on both the issuing
and redeeming connections. The early identity API returns the fingerprint
from the completed post-handshake exchange that issued that ticket. The
ticket-age and replay checks described below also apply.
[TLS 1.3 post-handshake authentication](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.6.2) ·
[TLS 1.3 NewSessionTicket](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.6.1) ·
[OpenSSL client opt-in](https://docs.openssl.org/3.5/man3/SSL_CTX_set_verify/)

### Server tickets

1. Create a `bhash_tls13_server_sessions_new` cache for the service with a
   capacity of 1 to 1,024 entries and a ticket lifetime of 1 to 604,800 seconds.
2. Call `bhash_tls13_server_enable_resumption` on each new X.509 connection
   before processing ClientHello. Share the same cache across those connections
   and serialize calls to `bhash_tls13_step` and `bhash_tls13_read` that use it.
3. Drain the output BIO after Client Finished. For clients offering PSK with
   DHE, the server can queue one encrypted `NewSessionTicket` at this point,
   including after a resumed handshake.

The cache is caller-owned, process-local, and bounded. Free it after the
attached connections are freed. A valid binder consumes its ticket, and the
resumed handshake uses fresh keys for the ticket’s group. Tickets are scoped to the configured
certificate chain and the ClientHello server name. Unknown, consumed, expired,
evicted, or out-of-scope tickets fall back to a certificate handshake. A failed
binder for a selected ticket aborts the handshake. The ticket lifetime is capped
by the supplied certificates' validity and the original handshake's seven-day
resumption window.
[TLS 1.3 NewSessionTicket](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.6.1)

### Stateless server tickets

Call `bhash_tls13_server_enable_stateless_tickets` before ClientHello with a
dedicated 32-byte secret from a cryptographic random source and a lifetime of
1 to 604,800 seconds. Configure the same key on connections in the same
service and authentication policy. Tickets carry encrypted and authenticated
session state, including any verified client fingerprint and its deadline.
The server can redeem them repeatedly at 1-RTT without a session cache.
Replacing the single key invalidates tickets sealed under the old key.

For rotation, attach a `bhash_tls13_server_ticket_keyring_new` ring with
`bhash_tls13_server_enable_stateless_ticket_keyring`. The ring holds up to four
distinct 32-byte keys. The first key seals new tickets and every listed key
can open tickets, including tickets from the single-key API. Install a new
key first and retain the previous key until its outstanding tickets no
longer need to resume. Remove a key from the list to retire it immediately
for subsequent ticket lookups. Existing connections use the current first
key for any later ticket issuance, including after post-handshake client
authentication. Serialize `bhash_tls13_server_ticket_keyring_set_keys` with
`bhash_tls13_step` and `bhash_tls13_read` on connections using the ring.
Keep the same replay cache through rotation so a retained key cannot make
already accepted early data eligible again.

For automatic rotation, create the shared ring with
`bhash_tls13_server_ticket_keyring_new_auto(rotation_seconds, retention_seconds)`
and attach it with the same keyring API. The process-local ring reads each
key independently using the Linux `getrandom` system call. The active key stops sealing
tickets at the end of the rotation interval and is erased after the
additional retention interval. Both durations are 1 to 604,800 seconds.
Retention can be at most three rotation intervals so the ring fits four
keys. Advertised ticket lifetimes are capped at the sealing key's retirement.

Ticket lookup and issuance erase expired keys on demand. Issuance also
generates a fresh key when rotation is due, including on connections that
issue tickets after post-handshake authentication. Call
`bhash_tls13_server_ticket_keyring_maintain` from an existing timer if an idle
ring needs to retire keys on schedule. Serialize it with attached
`bhash_tls13_step` and `bhash_tls13_read` calls. If randomness is unavailable
at rotation, ticket issuance pauses while valid tickets under retained keys
can still resume. If the clock moves backward, issuance and resumption pause
until it catches up. Use the same live replay cache throughout rotation.

For persistence across restarts, use
`bhash_tls13_server_ticket_keyring_new_persistent` in place of the automatic
ring constructor. Supply a dedicated 32-byte wrapping key that your
application keeps across restarts and a callback that atomically and durably
replaces the previous snapshot. Store the wrapping key separately. Pass the
latest snapshot back to the constructor at restart with the same key and
rotation settings. Pass a null snapshot only when initializing a new store.
The ring authenticates the snapshot and keeps the original UTC rotation and
retirement deadlines. Use a single writer per store and keep the system UTC
clock accurate across restarts.

The callback runs synchronously on initial creation, rotation, and
retirement. A new ticket key is used for issuance only after the callback
confirms a durable write. If a commit fails, ticket issuance pauses and
retries at the next issuance or maintenance call. Valid tickets under
previously committed keys can still resume. On Linux, a file-backed callback
can write and sync a temporary file in the same directory, rename it over
the current snapshot, then sync the directory. [Linux fsync documentation](https://man7.org/linux/man-pages/man2/fsync.2.html)

With a volatile replay cache, the persistent ring adds a per-instance
generation. Pre-restart tickets can resume at 1-RTT with the original
mTLS identity and their 0-RTT is rejected.

### Persistent 0-RTT replay protection

To keep unused tickets eligible for 0-RTT across restarts, attach a
`bhash_tls13_server_replay_cache_new_persistent` cache when issuing and
redeeming stateless tickets. Use a separate snapshot and 32-byte wrapping
key for the replay cache. Restore the latest committed replay snapshot
alongside the ticket key ring. The snapshot preserves the replay generation,
the clock high-water mark, and the accepted ticket IDs through expiry.

Use one authoritative live cache per replay snapshot and serialize the
attached handshake steps. The durable callback must atomically replace the
latest snapshot before it reports success. The server waits for that
commit before signaling early-data acceptance or exposing early plaintext.
Commit failures, cache saturation, and duplicate tickets reject 0-RTT while
allowing valid 1-RTT resumption. A claim committed just before an interrupted
handshake remains consumed. If the latest replay state is lost, initialize a
fresh generation. Restoring an older snapshot can reopen claims absent from
that snapshot.

For process-local 0-RTT, create a `bhash_tls13_server_replay_cache_new` cache with 1 to
1,024 entries and a fresh random 32-byte generation. Attach the same live
cache to connections that issue or accept early data for those tickets and
serialize their `bhash_tls13_step` calls. The process-local cache records each
accepted ticket through expiry. A full cache, a backward clock step, or a
different cache generation rejects early data and allows 1-RTT resumption
when the ticket is otherwise valid. Use a fresh generation for each cache,
including after a restart. Across processes, only the cache that issued the
ticket's generation can accept its early data. Pass zero for the cache when
only 1-RTT resumption is required.

### Server 0-RTT early data

1. After enabling resumption, call `bhash_tls13_server_set_early_data` before
   processing ClientHello. A limit between 1 and 65,536 bytes advertises
   early data in newly issued tickets. Zero is the default and disables
   early data on that connection.
2. Feed input and call `bhash_tls13_step` as usual. Call
   `bhash_tls13_read_early` to drain authenticated early records separately
   from 1-RTT application data. Bytes can become available before Client
   Finished. Use them only for replay-safe operations.
3. After Finished, `bhash_tls13_early_status` reports whether the offer was
   accepted or rejected. On rejection, the server discards the early flight.
   The client decides whether to retry the request over 1-RTT.

The server accepts early data only with the first offered PSK identity, a
valid ticket scoped to the service, a compatible byte allowance, and a
client ticket age within ten seconds of the server's estimate. After validating
the binder and before signaling acceptance, the server consumes the stateful
ticket or marks the stateless ticket in its replay cache.
Accepted plaintext is capped by the ticket allowance. Rejection uses bounded
trial decryption to find the first handshake record.
[TLS 1.3 early data negotiation](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.2.10) ·
[TLS 1.3 single-use tickets](https://www.rfc-editor.org/rfc/rfc8446.html#section-8.1)

For mTLS, configure the client CA and set an early-data limit on the
ticket-issuing and redeeming connections. After a handshake step, use
`bhash_tls13_server_early_client_cert_sha256` to retrieve the ticket's
authenticated client fingerprint before authorizing replay-safe early work.
The fingerprint belongs to the original mTLS handshake. The regular
`bhash_tls13_server_client_cert_sha256` API becomes available after
Finished. A rejected early flight exposes neither early plaintext nor an
early identity. If the ticket still qualifies for 1-RTT resumption, the
regular API returns the inherited fingerprint after Finished.

### Encrypted application data

- `bhash_tls13_write` queues a record with up to 16,384 plaintext bytes and
  returns the byte count accepted. Repeat for larger inputs. Drain the output
  BIO in order, including a queued client Finished if present.
- Feed peer ciphertext to the input BIO. `bhash_tls13_read` returns up to the
  requested number of authenticated bytes, `0` if more wire input is needed,
  `BHASH_TLS13_CLOSED` on authenticated peer closure, or
  `BHASH_TLS13_ERROR` on failure. It preserves unread plaintext between calls.
  Drain the output BIO after reads as well, since a read may queue a KeyUpdate
  response or an alert.
- `bhash_tls13_shutdown` queues one encrypted `close_notify` for the write
  side. Drain it and keep reading until the peer closes its side. A transport
  EOF before an authenticated `close_notify` indicates truncation. Free the
  TLS handle before the BIOs.

Both roles handle peer KeyUpdate. Client application reads also process
authenticated session tickets.
[TLS 1.3 record protection and alerts](https://www.rfc-editor.org/rfc/rfc8446.html#section-5)

### Client session resumption

1. Feed server records into the input BIO and call `bhash_tls13_read` with a
   positive buffer length. A read can process a ticket and return `0` when
   there is no application plaintext. `bhash_tls13_take_session` transfers
   ownership of the newest usable ticket, including after authenticated
   closure. The handle can outlive the connection that obtained it.
2. For the same authenticated service and trust policy, call
   `bhash_tls13_resume` with that handle, fresh entropy, and new BIOs. The
   client reuses the original DNS name when present and offers the ticket
   with a fresh share for the original group. Free the ticket handle with
   `bhash_tls13_session_free`.
3. Drive `bhash_tls13_step` and application reads and writes as usual. If the
   peer declines the ticket, the resumption handshake fails. Use the full
   handshake constructor on a new connection if you want to retry.

The client consumes a ticket when it queues the resumption ClientHello. It
checks ticket age using the system realtime clock and limits resumption to the
original authentication window, including the certificate validity deadline
in X.509 mode. Tickets larger than 8,192 bytes are ignored. The API keeps
tickets in memory. The ordinary `bhash_tls13_resume` path uses 1-RTT application data.
[TLS 1.3 tickets and PSK age](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.6.1)

### Client mTLS resumption

After a full handshake, `bhash_tls13_client_cert_sha256` returns the SHA-256
fingerprint of the DER client leaf actually sent. The client exposes this
identity only after the handshake completes. Use
`bhash_tls13_session_client_cert_sha256` to inspect the identity on an
unexpired, unused ticket. Both functions write 32 bytes and return 1 when
an identity is available.

Use the expected fingerprint for the selected client identity, the same
service and trust policy, fresh entropy and new BIOs.

```c
bhash_tls13 resumed = bhash_tls13_resume_mtls(ticket, (uintptr_t)expected_sha256,
    (uintptr_t)entropy, input, output, 0);
```

The final argument also accepts `BHASH_TLS13_CLIENT_DEFER_KEY_SHARE`. A
fingerprint mismatch leaves the ticket unused and queues no bytes. Once
the client queues the ClientHello, free the consumed handle as usual.
The server must accept the ticket and complete the handshake. Otherwise
start a fresh connection with the client certificate and private key.

The resumed connection and replacement tickets retain the original client
fingerprint and authentication deadline. The deadline includes the earliest
expiry in the verified server path and the supplied client chain. Only
1-RTT is available for these tickets. Use the ordinary resumption functions
for tickets issued without a client identity.

### Client 0-RTT early data

1. Check `bhash_tls13_session_max_early_data` for the ticket's byte allowance.
   For a positive allowance, call `bhash_tls13_resume_early` to opt in.
2. Before the first `bhash_tls13_step`, call `bhash_tls13_write_early` to
   queue data. Each call accepts at most 16,384 bytes and stays within the
   cumulative ticket allowance. Drain the ClientHello and early records in
   order.
3. Complete the handshake with `bhash_tls13_step`. After it returns `1`,
   check `bhash_tls13_early_status` for the authenticated acceptance or
   rejection. Drain the final handshake flight and use the normal 1-RTT I/O
   APIs. If the server rejects early data, the application decides whether to
   resend it explicitly. A handshake failure leaves the outcome of any early
   bytes already sent unknown.

TLS 1.3 early data is replayable and lacks forward secrecy. Use it only for
operations whose replay is safe for the application.
[TLS 1.3 early-data security properties](https://www.rfc-editor.org/rfc/rfc8446.html#section-2.3)

## TCP socket BIO

Use the nonblocking TCP APIs with a `bhash_tcp_endpoint` for a numeric
IPv4 or IPv6 address. Populate the address bytes in network order and set
the port in host order. IPv6 also supports a scope ID.

- Call `bhash_tcp_connect` to start a client connection. If it returns
  `BHASH_TCP_WANT_WRITE`, wait for writability or a socket error and call
  `bhash_tcp_connect_finish`. Wrap the descriptor in a BIO when the result
  is 1. Close it with `bhash_tcp_close` if connection completion fails.
- Call `bhash_tcp_listen` to bind and listen. Use port zero to let Linux
  select a port, then read it with `bhash_tcp_local_port`. Call
  `bhash_tcp_accept` until it returns `BHASH_TCP_WANT_READ`, then wait for
  listener readability. Each successful accept returns its own socket.

The connection APIs create nonblocking, close-on-exec descriptors. The
caller owns each returned descriptor until it closes it or transfers it to
a BIO. [Linux connect](https://man7.org/linux/man-pages/man2/connect.2.html) · [Linux accept](https://man7.org/linux/man-pages/man2/accept.2.html)

Call `bhash_bio_new_tcp(fd, close_on_free)` with an already connected IPv4 or
IPv6 TCP socket. When using a caller-provided socket, set its blocking mode
before constructing the BIO. Pass 1 to transfer ownership to the BIO after successful
construction or 0 to retain ownership. Pass the same BIO as input and
output to the TLS client or server constructor. Free the TLS connection
before freeing the BIO.

TLS reads assemble full records from the stream. A blocking socket sends
records directly. A nonblocking socket retains partial input records and
queues ciphertext that the socket has not yet accepted. Socket errors
and TCP EOF before an authenticated TLS `close_notify`
surface as `BHASH_TLS13_ERROR`. With a raw socket BIO,
`bhash_bio_pending` reports queued wire bytes and a zero read indicates EOF.
Use a memory BIO for PEM decoding. While a TCP BIO is attached to TLS, use
the TLS operations for data and `bhash_bio_flush` for queued wire output.

For nonblocking TLS, wait for readability on `BHASH_TLS13_WANT_READ` or
writability on `BHASH_TLS13_WANT_WRITE`, then retry the same operation.
Handshake steps and reads flush queued output before waiting for input,
so either operation can return `WANT_WRITE`. A positive TLS write consumes
that many plaintext bytes. Use `bhash_bio_flush` to finish sending any
remaining ciphertext. Retry a TLS write on `WANT_WRITE` with the same
unsent plaintext. Retry `bhash_tls13_shutdown` on `WANT_WRITE` until it returns
1. After `BHASH_TLS13_RETRY_COOKIE`, flush the HelloRetryRequest before
waiting for the next ClientHello. Raw nonblocking BIO I/O uses
`BHASH_BIO_WANT_READ` and `BHASH_BIO_WANT_WRITE` for the same readiness events.

## epoll event loop

Create a level-triggered loop with `bhash_epoll_new`. Register listeners
or pending TCP connections with `bhash_epoll_ctl` and established TCP BIOs
attached to TLS with `bhash_tls13_epoll_ctl`. Assign a distinct token to each
watch so events returned by `bhash_epoll_wait` can be routed to the right
connection. The wait capacity limits each returned batch. The loop leaves
descriptor ownership with the caller. [Linux epoll](https://man7.org/linux/man-pages/man7/epoll.7.html)

Register a new TLS connection with result 0 and read interest. Pending output
also enables write interest. On readiness, call `bhash_tls13_epoll_step` to
advance the handshake and update its watch. For application operations, drive
the connection until it returns a WANT status and pass that result to
`bhash_tls13_epoll_ctl` with `BHASH_EPOLL_MODIFY`. Drain any buffered plaintext
before waiting for another socket event. Process error and hangup events
through the connection to distinguish `close_notify` from truncation. Delete
the watch before freeing the TLS connection and its BIO.

The loopback test drives four concurrent connections in one loop, with Bhash
acting as both TLS client and server. One peer delays its handshake until
another connection has finished.

For per-connection deadlines, use `bhash_tls13_epoll_add_timed` with a
handshake timeout and an idle timeout in milliseconds. Zero disables
the corresponding timeout. The handshake budget starts at registration
and continues until `bhash_tls13_step` succeeds, including HelloRetryRequest
and pending handshake output. Once the handshake completes, successful
application reads and writes refresh the idle deadline. Socket readiness
and retries leave the deadline alone.

The loop uses the Linux monotonic clock and limits each wait to the nearest
deadline, even when the caller asks to wait indefinitely. A timeout
produces the connection's token with `BHASH_EPOLL_HANDSHAKE_TIMEOUT` or
`BHASH_EPOLL_IDLE_TIMEOUT`, invalidates the TLS connection, and removes its
watch. Free the TLS handle and BIO to close a socket owned by the BIO.
A TLS operation that checks an expired deadline before the loop delivers
the event returns `BHASH_TLS13_TIMEOUT`. [Linux clock and epoll wait](https://man7.org/linux/man-pages/man2/epoll_wait.2.html)

To drain an individual TLS connection after its application work finishes,
call `bhash_tls13_epoll_drain`. To drain the loop, call `bhash_epoll_drain`
with its registered listener fd, or pass `-1` after removing the listeners
yourself. The loop stops new registrations. It leaves descriptors open
for their owners to close.

For each draining connection, call `bhash_tls13_epoll_step` on readiness.
It advances any pending handshake, flushes queued ciphertext, sends one
`close_notify`, and waits for the peer's authenticated `close_notify`.
The drain consumes any late application records. `BHASH_TLS13_CLOSED`
means the two-way shutdown finished and the watch was removed. If the
deadline expires first, `bhash_epoll_wait` reports
`BHASH_EPOLL_SHUTDOWN_TIMEOUT` and removes the watch. An earlier handshake
deadline still caps an unfinished handshake. Use `bhash_epoll_tls_pending`
to check when the loop has no remaining TLS watches. [OpenSSL TLS shutdown](https://docs.openssl.org/3.5/man3/SSL_shutdown/)

## Command and algorithm discovery

Use `bhash-openssl list -help` for the available queries. The catalog is
embedded in the CLI and describes BhashOpenSSL's built-in capabilities.

```sh
bhash-openssl list -1 -commands
bhash-openssl list -options kdf
bhash-openssl list -digest-algorithms -select SHA256
bhash-openssl list -mac-algorithms -kdf-algorithms
bhash-openssl list -kem-algorithms -signature-algorithms
bhash-openssl list -tls-groups -tls1_2
bhash-openssl list -tls-groups -tls1_3
```

`-commands` and `-standard-commands` show the same names. Put `-1` first
for one name per line. `-options` prints option names without the leading
dash, followed by the argument type. A dash denotes a flag, `<` and `>`
denote input and output files, and `s` denotes a string. The final
`- -` row marks the end of the list.

`-all-algorithms` covers digest, cipher, MAC, KDF and public-key families.
Use `-select` for a case-insensitive match on a listed name. `-verbose`
identifies the built-in implementation. Algorithm availability across the
library and CLI varies by operation. For example, `dgst` supports SHA-256,
SHA-384 and SHA-512, while the library also supports SHA-3 and SHAKE.
`-digest-commands` and `-cipher-commands` are empty because the CLI uses
`dgst` and `enc` for those operations. TLS group lists default to TLS 1.3.
`-all-tls-groups` includes the TLS 1.2 P-256 aliases.

## TLS, DTLS and QUIC command line

Use `bhash-openssl s_client -help` and `bhash-openssl s_server -help` for
the supported options. Both commands default to TLS 1.3.
For a local HTTP test, start a listener with a certificate whose DNS SAN
includes `server.example.test`.

```sh
build/bhash-openssl s_server -accept 127.0.0.1:4433 -cert server.pem \
    -key server.key -cert_chain issuer.pem -alpn http/1.1 -www -naccept 1
```

In another terminal, send a request and keep reading until the server closes.

```sh
printf 'GET / HTTP/1.0\r\n\r\n' | build/bhash-openssl s_client \
    -connect 127.0.0.1:4433 -servername server.example.test -CAfile root.pem \
    -alpn http/1.1 -ign_eof -showcerts
```

To repeat this test with TLS 1.2, add `-tls1_2` to both commands.
For a P-256 server certificate, add `-cipher ECDHE-ECDSA-AES128-GCM-SHA256`
to select one suite. The TLS 1.2 `-cipher` option accepts a colon-separated
list. Combine either `ECDHE-RSA-` or `ECDHE-ECDSA-` with
`AES128-GCM-SHA256`, `AES256-GCM-SHA384` or `CHACHA20-POLY1305`.
Omitting `-cipher` enables all six suites. Use `-ciphersuites` for TLS 1.3.

For DTLS 1.2, add `-dtls1_2` to both commands and use a UDP port.
The client verifies the server certificate and identity. DTLS uses X25519
and either `ECDHE-ECDSA-AES128-GCM-SHA256` with P-256 or
`ECDHE-RSA-AES128-GCM-SHA256` with RSA-2048. Both suites are enabled by
default. Use `-cipher` to select one. The optional `-mtu` sets the maximum
UDP payload in bytes from 256 to 1200, with a default of 1200. Each command
handles retransmission of handshake packets. The listener serves one peer
at a time. Mutual TLS and OCSP stapling require a TLS mode.

For QUIC v1, use `-quic` with an explicit `-alpn` on both endpoints.
The CLI uses the first client-initiated bidirectional stream over UDP.
For the diagnostic HTTP example, use the same protocol label on both sides.

```sh
build/bhash-openssl s_server -quic -accept 127.0.0.1:4433 -cert server.pem \
    -key server.key -cert_chain issuer.pem -alpn bhash-test -www -naccept 1
printf 'GET / HTTP/1.0\r\n\r\n' | build/bhash-openssl s_client -quic \
    -connect 127.0.0.1:4433 -servername server.example.test -CAfile root.pem \
    -alpn bhash-test -ign_eof -showcerts
```

QUIC uses TLS 1.3 with `TLS_AES_128_GCM_SHA256` by default. Use
`-ciphersuites` to select one of the three TLS 1.3 suites. The server
handles one connection at a time.
The CLI exchanges raw stream bytes. The `-www` response is an HTTP/1.0
diagnostic. On stdin EOF, `-no_ign_eof` sends a stream FIN and keeps
reading the reply. Use TLS for mutual authentication and OCSP stapling.

### TLS 1.3 and QUIC key exchange groups

Both commands accept an ordered `-groups` list. With no option, the CLI
uses `X25519`. The other names are `MLKEM512`, `MLKEM768`, `MLKEM1024`,
`X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`.
The handshake summary and the `-www` response report the negotiated group.

For the client, prefix up to four names with `*` to send those initial
key shares. Quote the list in the shell. Without a marker, the client
sends a share for the first group. The `DEFAULT` preset offers
`*X25519MLKEM768:*X25519` for these two protocols.

For the server, separate groups with `:` in preference order. Within a
tier, the server chooses the first group with a share from the client.
Separate tiers with `/` to request a missing share from a higher tier
through HelloRetryRequest before considering a lower one.

For example, add these options to the TLS 1.3 or QUIC commands above.

```sh
# s_server
-groups X25519MLKEM768:X25519
# s_client
-groups '*X25519:*X25519MLKEM768'
```

The server selects X25519MLKEM768 when both shares arrive. With
`-groups X25519:X25519MLKEM768` on the client, the server can use
X25519 immediately. Changing the server list to `X25519MLKEM768/X25519`
requests a new hybrid share in that case.

### TLS 1.3 and QUIC session diagnostics

The handshake summary reports the session type, whether a
HelloRetryRequest occurred and the early data result. For QUIC it also
reports transport Retry separately. The `-www` response includes these
negotiated values.

Add `-state` to either command for handshake progress and elapsed time,
followed by a closing report on stderr. For example, run the QUIC client
above with `-state 2>session.log` to save the report while keeping the
response on stdout. An explicit `-state` also enables the report with
`-quiet`. A failed handshake reports the failure and any available alert.

The closing report counts application bytes in each direction and session
tickets sent by the server or received by the client. If a ticket was
observed, it reports the last advertised lifetime in seconds. TLS reports
KeyUpdate counts. QUIC reports packet losses, probes and smoothed round-trip
time when available. The report omits ticket contents and key material.

Both commands default to loopback port 4433. Use IPv4, bracketed IPv6, or
`localhost`. For other DNS names, give the client a TCP resolver with
`-dns address:port`. The server accepts a port alone or an address and port.
Use `-accept 0` to let the OS select a port. The listener prints `ACCEPT`
and the bound port on stderr. It handles connections sequentially.
`-naccept` counts accepted connections, including failed handshakes.

The client always verifies the chain and SAN. It checks the connection
host by default, or the name supplied with `-servername`. Use
`-verify_hostname` or `-verify_ip` to set the expected identity separately.
`-noservername` suppresses SNI. Use `-CAfile`, `-CApath` or the default
trust store. `-status` requires a valid OCSP staple. The server can send a
DER response supplied with `-status_file`.

Use `-cert` for a PEM leaf followed by any intermediates. `-cert_chain`
appends a separate PEM chain. Supply an unencrypted RSA, P-256 or P-384
key with `-key` for TLS. TLS 1.3 also supports Ed25519. For mutual TLS,
give the client its own certificate and
key and use `-Verify depth` on the server. The client's `-verify depth`
and the server's `-Verify depth` limit the number of intermediate CAs.
Verification failures return a nonzero exit status.

Use `-alpn` with comma-separated protocol names. For TLS 1.3, `-ciphersuites` selects
one of `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384` or
`TLS_CHACHA20_POLY1305_SHA256`. Without it, all three are available.
The commands relay application bytes between stdin, the connection and
stdout. They print a brief handshake summary on stderr. `-showcerts`
adds the peer's PEM chain there. `-quiet` suppresses the automatic summary
and implies `-ign_eof`. Use `-no_ign_eof` to send close_notify on stdin EOF
for TLS and DTLS, or a stream FIN for QUIC.
The server's `-www` returns a diagnostic HTTP response. `-rev` reverses
the bytes in each input line.

## Key generation and conversion

Use `bhash-openssl genpkey -help` and `bhash-openssl pkey -help` to list
the supported options. These commands use unencrypted private keys.

```sh
bhash-openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out rsa.pem
bhash-openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out rsa3072.pem
bhash-openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -outform DER -out rsa4096.der
bhash-openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out ec.pem
bhash-openssl genpkey -algorithm EC -pkeyopt group:secp521r1 -out p521.pem
bhash-openssl pkey -inform DER -in rsa4096.der -check -traditional -out rsa4096.pem
bhash-openssl pkey -in p521.pem -pubout -outform DER -out p521-public.der
bhash-openssl genpkey -algorithm ED25519 -out ed.pem
bhash-openssl genpkey -algorithm SLH-DSA-SHAKE-128f -out slh.pem
bhash-openssl pkey -in slh.pem -check -noout
bhash-openssl pkey -in slh.pem -pubout -outform DER -out slh-public.der
bhash-openssl pkey -pubin -inform DER -in slh-public.der -pubcheck -noout
bhash-openssl genpkey -algorithm ML-DSA-65 -outform DER -out signing.der
bhash-openssl pkey -inform DER -in signing.der -check -noout
bhash-openssl pkey -inform DER -in signing.der -pubout -out signing-public.pem
bhash-openssl genpkey -algorithm ML-KEM-768 -out kem.pem
bhash-openssl pkey -in kem.pem -check -noout
bhash-openssl pkey -in kem.pem -pubout -outform DER -out kem-public.der
bhash-openssl pkey -pubin -inform DER -in kem-public.der -pubcheck -noout
bhash-openssl pkey -in ec.pem -check -noout
bhash-openssl pkey -in ec.pem -pubout -outform DER -out ec-public.der
bhash-openssl pkey -pubin -inform DER -in ec-public.der -pubcheck -text_pub -noout
```

For RSA, `genpkey` uses exponent 65537 and defaults to 2048 bits. Set
`rsa_keygen_bits` to 3072 or 4096 for a larger key. For EC, select the
named curve with `ec_paramgen_curve` or `group`. The names `P-256`,
`prime256v1` and `secp256r1` select the same curve. Use `P-521` or
`secp521r1` for P-521. Ed25519 needs no
parameters. Each command writes to stdout unless you give it a new
file with `-out`. Private output files use owner-only permissions on
Linux and protected ACLs on Windows. Existing files are preserved.

For SLH-DSA, choose `SLH-DSA-SHA2-` or `SLH-DSA-SHAKE-` followed by
`128s`, `128f`, `192s`, `192f`, `256s` or `256f`. All 12 variants use
unencrypted PKCS#8 private keys and SubjectPublicKeyInfo public keys
in PEM or DER. The private key contains the public key. On import,
`pkey` recomputes the public root and rejects a mismatch. For public
keys, `-pubcheck` checks the algorithm identifier, length and BIT STRING
encoding. Use `-text_pub -noout` to display only the public key.

Choose `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87`, `ML-KEM-512`, `ML-KEM-768`
or `ML-KEM-1024` without additional parameters. For both families,
`pkey` reads unencrypted PKCS#8 private keys with
a seed, an expanded key or both. It verifies that a supplied seed produces
the supplied expanded key. Private output includes both when the seed is
available and preserves expanded-only keys otherwise. Public output uses
SubjectPublicKeyInfo. Both formats support PEM and DER. Use `-text_pub`
for public details and `-text` to include the private key and any seed.

`pkey` reads from stdin by default. Input and output default to PEM.
Use `-inform DER` or `-outform DER` for binary keys. Private output
uses PKCS#8. The reader also accepts PKCS#1 RSA and SEC1 EC private
keys. Use `-traditional` to write those formats. Public keys use
SubjectPublicKeyInfo. Use `-pubin` for public input and `-pubout` to
extract the public key from a private key. The `pkey` command converts
RSA-2048, RSA-3072, RSA-4096, P-256 and P-521 private keys between PEM
and DER in both PKCS#8 and traditional formats. For P-521, use an
uncompressed public point. These larger key profiles apply to `genpkey`
and `pkey`.

`-check` validates private key consistency. `-pubcheck` checks the
public key, including curve point validity for EC and Ed25519. Use
`-noout` to suppress the encoded key. For inspection, pair `-noout`
with `-text_pub` for public details or `-text` to include private
components. A failed check returns a nonzero exit status. ML-DSA private
key checks derive the public key and verify its hash against the expanded
key. ML-DSA public key checks validate the algorithm identifier, length
and BIT STRING encoding.

## PKCS#8 private key conversion

Use `bhash-openssl pkcs8 -help` for the supported options. Both formats
default to PEM. Use `-inform DER` and `-outform DER` independently.
Omit `-in` or `-out` to use standard input or output.

```sh
bhash-openssl pkcs8 -topk8 -in rsa.pem -passout file:password.txt -out encrypted.pem
bhash-openssl pkcs8 -in encrypted.pem -passin file:password.txt -out clear.pem
bhash-openssl pkcs8 -topk8 -nocrypt -in clear.pem -outform DER -out clear.der
bhash-openssl pkcs8 -topk8 -in encrypted.pem -passin file:password.txt \
    -passout file:new-password.txt -outform DER -out encrypted.der
bhash-openssl pkcs8 -inform DER -in encrypted.der -passin file:new-password.txt \
    -traditional -out rsa-key.pem
```

With `-topk8`, the output is encrypted PKCS#8 unless you specify
`-nocrypt`. The input can be an encrypted PKCS#8 key, a plaintext key
supported by `pkey`, or a traditional RSA-2048 or P-256 key. Without
`-topk8`, the input must be encrypted PKCS#8, or unencrypted PKCS#8
with `-nocrypt`. The output is plaintext. PEM defaults to PKCS#8.
Use `-traditional` for RSA or EC PEM. DER output in this direction
uses traditional PKCS#1 for RSA and SEC1 for EC, as in OpenSSL.

Encryption uses PBES2 with PBKDF2-HMAC-SHA256 and AES-256-CBC.
Choose `-v2 aes-128-cbc`, `-v2 aes-192-cbc` or `-v2 aes-256-cbc`.
The supported `-v2prf` is `hmacWithSHA256`. The default is 2,048
iterations and a 16-byte salt. Use `-iter` for 1 to 1,000,000 iterations
and `-saltlen` for 8 to 64 bytes. Each encryption uses a fresh random
salt and IV. AES-CBC provides confidentiality without authentication.

Use `-passin file:path` for encrypted input and `-passout file:path`
for encrypted output. Each file contains 1 to 63 printable ASCII
characters with an optional final newline. Private output files use
restricted permissions. Existing files are preserved. Invalid input,
unsupported parameters and failed conversions return 1.

## ML-KEM encapsulation and decapsulation

Use `pkeyutl` with ML-KEM-512, ML-KEM-768 or ML-KEM-1024. The sender
uses the recipient's public key. The recipient uses the matching
private key. Both commands accept PEM or DER keys and detect the format
automatically. Use `-keyform PEM` or `-keyform DER` to require a format.

```sh
bhash-openssl genpkey -algorithm ML-KEM-768 -out recipient.pem
bhash-openssl pkey -in recipient.pem -pubout -out recipient-public.pem
bhash-openssl pkeyutl -encap -inkey recipient-public.pem -pubin -out ciphertext.bin -secret sender.bin
bhash-openssl pkeyutl -decap -inkey recipient.pem -in ciphertext.bin -secret recipient.bin
```

The sender transfers the ciphertext and keeps the 32-byte shared secret
private. Encapsulation requires `-secret` and writes the binary ciphertext
to stdout unless you give `-out`. The public key is implied by `-encap`,
so `-pubin` is optional. Decapsulation reads binary ciphertext from stdin
unless you give `-in`. Use `-secret` or `-out` for the secret file, or omit
both to write the secret to stdout. The CLI creates new files only and
protects secret files like private keys.

Ciphertext sizes are 768, 1088 and 1568 bytes for ML-KEM-512, ML-KEM-768
and ML-KEM-1024 respectively. A length mismatch fails before any output.
For a modified ciphertext of the correct length, ML-KEM's implicit
rejection produces a different secret. A successful exit alone cannot
confirm that the two peers derived the same secret.

## ML-DSA and SLH-DSA signing and verification

Use `pkeyutl` with an ML-DSA-44, ML-DSA-65, ML-DSA-87 or SLH-DSA key
in PEM or DER. All 12 SLH-DSA variants are available. Choose
`SLH-DSA-SHA2-` or `SLH-DSA-SHAKE-` followed by `128s`, `128f`, `192s`,
`192f`, `256s` or `256f`. The command detects the key format unless you
specify `-keyform PEM` or `-keyform DER`. Both families sign the original
message. You can omit `-rawin` and the command rejects `-digest`.

```sh
bhash-openssl genpkey -algorithm ML-DSA-65 -out signer.pem
bhash-openssl pkey -in signer.pem -pubout -out signer-public.pem
bhash-openssl pkeyutl -sign -inkey signer.pem -in message.bin -out message.sig -pkeyopt context-string:example
bhash-openssl pkeyutl -verify -pubin -inkey signer-public.pem -in message.bin -sigfile message.sig -pkeyopt context-string:example
```

The same workflow with SLH-DSA uses the variant from the key file.

```sh
bhash-openssl genpkey -algorithm SLH-DSA-SHAKE-256f -out slh-signer.pem
bhash-openssl pkey -in slh-signer.pem -pubout -out slh-public.pem
bhash-openssl pkeyutl -sign -inkey slh-signer.pem -in message.bin -out slh.sig
bhash-openssl pkeyutl -verify -pubin -inkey slh-public.pem -in message.bin -sigfile slh.sig
```

Omit `-in` to read the message from stdin. Signing writes a binary
signature to stdout unless you give `-out`. Verification takes the
signature from `-sigfile` and prints the result to stdout or to a new
`-out` file. Use `-pubin` for a public key or omit it to verify with a
private key. A valid signature returns status 0. Invalid signatures and
command errors return status 1.

The optional context defaults to empty. Supply the same context bytes on
both sides, up to 255 bytes. For binary contexts use
`-pkeyopt hexcontext-string:6578616d706c65`, equivalent to the text
context in the example.

## File digests and signatures

`bhash-openssl dgst` reads files in 32 KiB chunks. With no filenames it
reads stdin. The default is SHA-256 with hexadecimal output. Use
`-sha384` or `-sha512` to select another digest. Use `-c` for
colon-separated hex, `-r` for checksum-first lines, or `-binary`
for raw bytes. When you give multiple files, the command produces one
digest per file in argument order.

```sh
bhash-openssl dgst -sha384 report.txt
bhash-openssl dgst -sha512 -r report.txt notes.txt
bhash-openssl dgst -sha256 -binary -out report.sha256 report.txt
bhash-openssl dgst -sha256 -mac HMAC -macopt hexkey:000102ff report.txt
```

HMAC supports all three digests. Use `-hmac` with a text key or
`-mac HMAC -macopt hexkey:...` with hexadecimal bytes. The example
uses a public test key. Command-line keys can appear in shell history
and process listings.

For detached signatures, use SHA-256 with RSA-2048 PKCS#1 v1.5 or
ECDSA P-256. Signing defaults to binary output. Use a private key
with `-sign` and a public key with `-verify`. To verify using the
private key, use `-prverify`. Keys default to PEM. Use `-keyform DER`
for DER keys. A signature operation takes one file or stdin.

```sh
bhash-openssl dgst -sha256 -sign ec.pem -out report.sig report.txt
bhash-openssl dgst -sha256 -verify ec-public.der -keyform DER \
    -signature report.sig report.txt
```

Verification returns zero on success and a nonzero status on failure.
Use `-out` with a new filename. The command writes the result only
after all inputs have been read successfully. Run `dgst -help` for
the supported options.

## HMAC with the mac command

Use `bhash-openssl mac` to calculate a tag for one file or a stream.
The final argument is `HMAC`. Select `SHA1`, `SHA256`, `SHA384` or
`SHA512` with `-digest` or `-macopt digest:name`. Supply exactly one
`-macopt key:text` or `-macopt hexkey:hex`. Hex keys use two digits per
byte with no separators.

```sh
bhash-openssl mac -digest SHA256 -macopt hexkey:000102ff -in report.txt HMAC
bhash-openssl mac -macopt digest:SHA384 -macopt 'key:test key' -binary -out report.tag HMAC < report.txt
```

Omit `-in` or use `-in -` to read stdin. By default, stdout receives
uppercase hex followed by a newline. With `-out file`, the hex file
has no trailing newline. Use `-binary` for raw bytes. The command
preserves existing files and exits with status 1 on invalid options
or I/O errors. Use public test keys in examples because command-line
arguments can be visible in shell history and process listings.

## Key derivation with the kdf command

Use `-keylen` for the number of output bytes and put `HKDF` or `PBKDF2`
last. The digest can be SHA1, SHA256, SHA384 or SHA512. Use `-digest`
or `-kdfopt digest:name`. These examples use public test inputs.

```sh
bhash-openssl kdf -keylen 42 -digest SHA256 -kdfopt hexkey:000102ff \
    -kdfopt salt:test-salt -kdfopt info:label HKDF
bhash-openssl kdf -keylen 32 -binary -out derived.bin -kdfopt digest:SHA256 \
    -kdfopt pass:test-password -kdfopt hexsalt:000102030405060708090a0b0c0d0e0f \
    -kdfopt iter:100000 -kdfopt pkcs5:0 PBKDF2
```

HKDF requires a digest and `key` or `hexkey`. Salt is optional.
Repeated `info` and `hexinfo` values are concatenated in order.
The default mode is `EXTRACT_AND_EXPAND`. Use `-kdfopt mode:EXTRACT_ONLY`
to return the pseudorandom key, with `-keylen` equal to the digest
size. Use `-kdfopt mode:EXPAND_ONLY` with that key as input to expand
up to 255 digest blocks.

PBKDF2 requires `pass` or `hexpass` and `salt` or `hexsalt`. It defaults
to SHA1 and 2,048 iterations. Specify `-kdfopt iter:count` to change the
count. With `-kdfopt pkcs5:0`, the minimums are 1,000 iterations, 16 salt
bytes and 14 output bytes. The CLI limits the product of the iteration
count and the number of output blocks to 1,000,000.

Keys, passwords, salts and output are limited to 16 KiB each. The
combined HKDF info limit is 32 KiB. Hex inputs use contiguous byte
pairs. Output defaults to uppercase colon-separated hex followed by
two newlines. Use `-binary` for raw bytes. `-out` creates a new private
file and preserves existing files. Command-line secrets can appear in
shell history and process listings.

## Random bytes

`bhash-openssl rand` generates a positive number of random bytes using
the operating system's random source. It writes raw bytes to stdout by
default. Use `-hex` for one lowercase hexadecimal line or `-base64` for
Base64 wrapped at 64 characters. The count refers to the bytes before
encoding. Uppercase suffixes `K`, `M`, `G` and `T` multiply the count by
the corresponding power of 1024.

```sh
bhash-openssl rand -hex 32
bhash-openssl rand -base64 48
bhash-openssl rand -out secret.bin 1K
```

The command streams output in 24 KiB chunks. Use `-out` with a new
filename for a private file with Linux mode 0600 or a protected Windows
ACL. An existing file causes the command to fail. Use `-out -` for
stdout. The command rejects zero, invalid counts, and sizes above
2^61 − 1 bytes.

## Certificate inspection and conversion

Use `bhash-openssl x509` to inspect a single certificate or convert it
between PEM and DER. The command reads stdin and writes stdout by
default. Input and output default to PEM. Specify `-inform DER` for
binary input and `-outform DER` for binary output. Use a new filename
with `-out`. Conversion preserves the original signed DER bytes.

```sh
bhash-openssl x509 -in server.pem -outform DER -out server.der
bhash-openssl x509 -inform DER -in server.der -out recovered.pem
bhash-openssl x509 -in server.pem -noout -subject -issuer -serial -dates
bhash-openssl x509 -in server.pem -noout -sha256 -fingerprint
bhash-openssl x509 -in server.pem -noout -ext subjectAltName,keyUsage
bhash-openssl x509 -in server.pem -noout -pubkey >server-public.pem
bhash-openssl x509 -in server.pem -noout -text
```

Use `-noout` to suppress the certificate when printing fields. For
binary output, run inspection and conversion separately. The command
supports `-startdate`, `-enddate`, `-subject_hash` (also `-hash`),
`-issuer_hash`, `-ocspid` and `-modulus` for RSA. Use `-nameopt RFC2253`
or `-nameopt oneline` for names and `-dateopt iso_8601` for dates.
Fingerprints default to SHA-1 for OpenSSL compatibility. Select
`-sha256`, `-sha384` or `-sha512` for SHA-2 fingerprints.

`-text` shows the certificate version, serial number, signature
algorithm, issuer, validity, subject, public key, extensions and
signature bytes. The extension display decodes basic constraints, key
usage, extended key usage, alternative names and key identifiers.
Other extension values appear in hexadecimal. `-checkend seconds`
returns status 1 if the certificate expires within the interval or has
already expired.

Inspection checks the certificate structure, including the DER envelope,
names and validity fields. It accepts expired certificates. Use
`verify` for chain and identity validation and `x509 -req` for issuance.
Input must contain a single PEM or DER certificate under 64 KiB.

## OCSP client

Use `bhash-openssl ocsp` to query one certificate at a time. Supply its
issuing CA in `-issuer` and the certificate in `-cert`, both in PEM.
Alternatively, give a positive decimal or `0x`-prefixed hexadecimal
`-serial` of up to 20 bytes. The default CertID digest is SHA-1.
Use `-sha256` for SHA-256. New requests include a nonce unless you
specify `-no_nonce`.

```sh
bhash-openssl ocsp -issuer issuer.pem -sha256 -cert leaf.pem -reqout request.der
bhash-openssl ocsp -reqin request.der -req_text
bhash-openssl ocsp -issuer issuer.pem -reqin request.der -respin response.der -CAfile root.pem -resp_text
bhash-openssl ocsp -issuer issuer.pem -cert leaf.pem -respin saved.der -CAfile root.pem -no_nonce
bhash-openssl ocsp -issuer issuer.pem -cert leaf.pem -url http://127.0.0.1:8888/ -CAfile root.pem -timeout 10
```

Use `-reqin` to bind a saved response to its original request and nonce.
Without `-reqin`, select the same CertID digest as the response.
When checking a response by certificate alone, the CLI checks the
certificate ID and signature without a saved nonce. It verifies the
issuer chain using `-CAfile`, `-CApath` or the default trust store, and
requires a current signed `nextUpdate`. A directly delegated responder
must have OCSP signing authorization and the OCSP no-check extension.

For HTTP or HTTPS, use an IP address, localhost or a hostname with
`-dns address:port`. The timeout accepts 1–60 seconds. Use `-reqout`
and `-respout` to save DER files, `-req_text` and `-resp_text` to inspect
the request and response, or `-text` for both. Use `-out` for the text
report. `-respin response.der -text -noverify` labels a local response
as unverified and is for inspection only.

Exit status 0 means the response was verified when verification was
requested. Read the status line for `good`, `revoked` or `unknown`.
Invalid, stale or mismatched responses return 1. This command implements
the client workflow. Use an external responder to issue responses.

## Certificate authority CLI

Build the Linux x86-64 or ARM64 `bhash-openssl` executable with the same toolchain as
the archive. The CLI uses the Bhash implementations of RSA, SHA-256, DER, and
PEM. OpenSSL is used by the interoperability tests.

```sh
export BHASH_COMPILER_JAR=/absolute/path/to/bhash-compiler.jar
bash tools/build_pki.sh
export PATH="$PWD/build:$PATH"
```

Create a root CA, a server key and CSR, and a certificate with DNS and IPv4
subject alternative names. Run the example in Bash for process substitution.

```bash
bhash-openssl genrsa -out root_ca.key 2048
bhash-openssl req -x509 -new -nodes -key root_ca.key -sha256 -days 1024 \
    -subj /CN=RootCA -out root_ca.pem
bhash-openssl genrsa -out server.key 2048
bhash-openssl req -new -key server.key -subj /CN=example.com -out server.csr
bhash-openssl x509 -req -in server.csr -CA root_ca.pem -CAkey root_ca.key \
    -CAcreateserial -out server.crt -days 825 -sha256 \
    -extfile <(printf 'subjectAltName=DNS:example.com,IP:127.0.0.1\n')
bhash-openssl verify -CAfile root_ca.pem -verify_hostname example.com \
    -verify_ip 127.0.0.1 server.crt
```

For an intermediate CA, request a CA certificate with `pathlen:0`. Sign the
server CSR with the intermediate and supply both CA certificates when
verifying the server certificate.

```bash
bhash-openssl genrsa -out intermediate.key 2048
bhash-openssl req -new -key intermediate.key -subj /CN=IntermediateCA -out intermediate.csr
bhash-openssl x509 -req -in intermediate.csr -CA root_ca.pem -CAkey root_ca.key \
    -out intermediate.pem -days 825 -sha256 \
    -extfile <(printf 'basicConstraints=critical,CA:TRUE,pathlen:0\n')
bhash-openssl x509 -req -in server.csr -CA intermediate.pem -CAkey intermediate.key \
    -out server-intermediate.crt -days 365 -sha256 \
    -extfile <(printf 'subjectAltName=DNS:example.com,IP:127.0.0.1\n')
bhash-openssl verify -CAfile root_ca.pem -untrusted intermediate.pem server-intermediate.crt
```

Create a signed CRL that revokes the intermediate-issued server certificate,
then verify the certificate using that CRL. The last command exits with status
`2` for a revoked certificate and status `1` if verification otherwise fails.
`-crl_check_all` also checks the intermediate and requires both issuers' CRLs
in the PEM file passed to `-CRLfile`.

```sh
bhash-openssl crl -CA intermediate.pem -CAkey intermediate.key \
    -revoke server-intermediate.crt -days 7 -out intermediate.crl
bhash-openssl verify -CAfile root_ca.pem -untrusted intermediate.pem \
    -CRLfile intermediate.crl -crl_check server-intermediate.crt
```

### Mixed-key issuance

The subject and issuing CA can independently use RSA-2048, ECDSA P-256,
ECDSA P-384 or Ed25519. Use unencrypted PEM keys. The signing key selects
SHA-256 for RSA and P-256, SHA-384 for P-384, or Ed25519 without a
separate digest. The CLI verifies the CSR with its subject key before
issuing the certificate and checks that the CA key matches the issuer.
For an external CA, use a currently valid CA certificate with
`keyCertSign` permission.

```sh
bhash-openssl genpkey -algorithm ED25519 -out ed-root.key
bhash-openssl req -new -x509 -key ed-root.key -subj /CN=EdRoot -out ed-root.pem
bhash-openssl genpkey -algorithm EC -pkeyopt group:P-256 -out leaf.key
bhash-openssl req -new -key leaf.key -subj /CN=example.com -out leaf.csr
bhash-openssl x509 -req -in leaf.csr -CA ed-root.pem -CAkey ed-root.key -out leaf.pem
bhash-openssl req -new -x509 -key leaf.key -subj /CN=example.com \
    -CA ed-root.pem -CAkey ed-root.key -out direct.pem
bhash-openssl verify -CAfile ed-root.pem leaf.pem
```

The second `req -x509` example issues directly from the subject key
without an intermediate CSR. Both issuance paths support `-extfile`
for SANs and CA constraints. The CLI accepts a `/CN=...` subject and explicit
chains of up to one intermediate. Private keys
are created with mode `0600` and output files must be new. The
`-CAcreateserial` option uses random certificate serial numbers and creates no
serial file. The extension file supports `basicConstraints` and
`subjectAltName`. Hostname verification compares explicit DNS SAN entries
case-insensitively.

CRL verification uses local full, direct CRLs. The `crl` command signs
standalone CRLs with up to one revoked certificate. Use the CA database for
ongoing issuance and CRLs with multiple revocations. Both paths accept the
same four issuer key types as certificate issuance. The issuer needs
`cRLSign` for CRL signing and `keyCertSign` for issuance. The database
requires both permissions. The issuer key selects the signature algorithm
regardless of the revoked certificate's key. For RSA-2048 and P-256 you
can specify `-sha256`, and for P-384 use `-sha384`. Ed25519 signs directly.

```sh
bhash-openssl crl -CA ed-root.pem -CAkey ed-root.key -revoke leaf.pem -out ed-root.crl
bhash-openssl verify -CAfile ed-root.pem -CRLfile ed-root.crl -crl_check leaf.pem
```

The second command returns 2 for the revoked P-256 certificate.

### Persistent issuance and revocation

Initialize a database for the issuer. Add `-db` to each issuance command
that should register a certificate. A revoke operation matches the exact
certificate and retains its first revocation time across repeated calls.

```sh
bhash-openssl ca -init -db intermediate-db -CA intermediate.pem
bhash-openssl x509 -req -db intermediate-db -in first.csr -CA intermediate.pem \
    -CAkey intermediate.key -out first.crt -days 365
bhash-openssl x509 -req -db intermediate-db -in second.csr -CA intermediate.pem \
    -CAkey intermediate.key -out second.crt -days 365
bhash-openssl ca -revoke first.crt -db intermediate-db -CA intermediate.pem
bhash-openssl ca -revoke second.crt -db intermediate-db -CA intermediate.pem
bhash-openssl ca -gencrl -db intermediate-db -CA intermediate.pem \
    -CAkey intermediate.key -out intermediate-current.crl -days 7
bhash-openssl verify -CAfile root_ca.pem -untrusted intermediate.pem \
    -CRLfile intermediate-current.crl -crl_check first.crt
```

Keep one private database directory per issuer certificate on a local
filesystem. The database accepts any mix of the four subject key types. The database holds up to 512 issued certificates, stays locked
through each update, and tracks increasing CRL numbers. A failed output file
write can leave a reserved certificate serial or CRL number in the database.
Revocation checks still run explicitly through the CLI.

### Password-protected PKCS#12 bundles

Pass the path to a private password file using `file:`. The file contains
one line with 1–63 printable ASCII characters. Export accepts one RSA-2048,
ECDSA P-256, ECDSA P-384 or Ed25519 private key in PEM format. Use unencrypted
PKCS#8, traditional RSA PKCS#1 or EC SEC1. Supply the matching certificate
with `-in` and a PEM bundle of additional CA certificates with `-certfile`.
The CLI matches the public key in the certificate to the private key.
Supply the full chain you want
to carry in PEM order, including the root if needed. Omit both certificate
options for a key-only archive.

```sh
cat intermediate.pem root_ca.pem > ca-chain.pem
bhash-openssl pkcs12 -export -inkey server.key -in server-intermediate.crt \
    -certfile ca-chain.pem -out server.p12 -passout file:password.txt
bhash-openssl pkcs12 -in server.p12 -out identity.pem -passin file:password.txt -noenc
bhash-openssl pkcs12 -in server.p12 -out imported-chain.pem -passin file:password.txt -nokeys -cacerts
bhash-openssl req -new -key server.p12 -passin file:password.txt -subj /CN=example.com -out server-pfx.csr
```

Use `-chain` to build a path from the matching certificate to a trusted
self-signed root. Supply candidate intermediates in `-untrusted`, in any
order. The bundle carries the selected intermediates and root in path order.
Certificates in `-certfile` can still be appended explicitly.

```sh
bhash-openssl pkcs12 -export -chain -inkey server.key -in server-intermediate.crt \
    -CAfile root_ca.pem -untrusted intermediate.pem -out server-chain.p12 \
    -passout file:password.txt
```

`-CApath` reads a hashed PEM directory prepared by `openssl rehash`.
Use it alone or with `-CAfile` to restrict trust to the supplied sources.
With neither option, the CLI checks the Linux system bundle and
`/etc/ssl/certs`. The first readable bundle is selected from
`/etc/ssl/certs/ca-certificates.crt`, `/etc/pki/tls/certs/ca-bundle.crt`,
and `/etc/ssl/cert.pem`. `SSL_CERT_FILE` and `SSL_CERT_DIR` override those
defaults. `SSL_CERT_DIR` accepts a colon-separated list of hashed directories.

```sh
mkdir -p ca-directory
cp root_ca.pem ca-directory/
openssl rehash ca-directory
bhash-openssl pkcs12 -export -chain -inkey server.key -in server-intermediate.crt \
    -CApath ca-directory -untrusted intermediate.pem -out server-chain.p12 \
    -passout file:password.txt
```

The verifier checks certificate signatures with RSA PKCS#1 v1.5 or ECDSA
P-256 using SHA-256, ECDSA P-384 using SHA-384, or Ed25519. It checks
certificate validity, issuer names and key identifiers, CA key usage,
and path length constraints. Issuer and subject names match by DER
encoding. A trust file must be smaller than 4 MiB. Only matching trust-store
candidates count toward the 32-certificate and 60,000-byte chain limits.
[OpenSSL 3.5 trust store options](https://docs.openssl.org/3.5/man1/openssl-verification-options/#trusted-certificate-options)

Import writes the key, matching certificate, and CA certificates to one PEM
file. EC and Ed25519 keys use PKCS#8 (`PRIVATE KEY`). RSA keys use PKCS#1
(`RSA PRIVATE KEY`). Use `-nocerts` for the key, `-nokeys` for certificates, and `-clcerts`
or `-cacerts` to select the leaf or CA certificates. `-noenc` is required
when writing an unencrypted PEM key. Archives and PEM outputs containing
private keys are created with mode `0600`. A bundle can carry up to 32
distinct certificates and 60,000 bytes of certificate DER. The PFX input and
each PEM input file must be smaller than 64 KiB.

`req`, `x509 -req`, `crl`, and `ca -gencrl` also use PKCS#12 keys
directly when given `-passin`. This profile uses DER PKCS#12 with
PBES2, PBKDF2-HMAC-SHA256, AES-256-CBC, and an authenticated SHA-256
MacData field. Export uses 100,000 iterations for encryption and the MAC.
[OpenSSL 3.5 PKCS#12 options](https://docs.openssl.org/3.5/man1/openssl-pkcs12/)

Run the CLI interoperability and ELF dependency checks with an OpenSSL 3.5
executable.

```sh
OPENSSL_CLI=/absolute/path/to/openssl bash tools/verify_pki.sh
```

## Encrypting files

The Linux x86-64, Linux ARM64 and Windows x86-64 CLIs support AES-256-GCM authenticated encryption
and salted AES-256-CBC. Without `-pass`, the CLI prompts for a passphrase without
echo and asks for confirmation when encrypting.

```text
bhash-openssl enc -aes-256-gcm -in plaintext.txt -out encrypted.gcm
bhash-openssl enc -d -aes-256-gcm -in encrypted.gcm -out decrypted.txt
```

GCM uses a BhashOpenSSL file format with a 40-byte authenticated header.
The header contains the eight ASCII bytes `BHGCM001`, a four-byte big-endian
PBKDF2-HMAC-SHA256 iteration count, a random 16-byte salt, and a random 12-byte
nonce. The ciphertext follows the header and ends with a 16-byte tag.
Encryption defaults to 600,000 iterations. An explicit `-iter N` accepts
1 to 1,000,000 iterations. Decryption reads the count from the header and
requires any explicit `-iter` to match. On authentication failure the
destination is never created or replaced. OpenSSL's `enc` command does not
support GCM. [OpenSSL enc documentation](https://docs.openssl.org/3.5/man1/openssl-enc/)

For scripts, use `-pass file:path` to read the first line of a passphrase file.

```text
bhash-openssl enc -aes-256-cbc -salt -in plaintext.txt -out encrypted.bin
bhash-openssl enc -d -aes-256-cbc -in encrypted.bin -out plaintext.txt
```

CBC uses PBKDF2-HMAC-SHA256 with an eight-byte salt and 10,000 iterations
by default. Use `-iter N` to set the same custom count for both
encryption and decryption. When exchanging files with OpenSSL, use
`openssl enc -aes-256-cbc -pbkdf2` with the matching iteration count. The CBC
file format provides confidentiality without authenticating the ciphertext.

## CMS authenticated encryption

`cms` exchanges CMS AuthEnvelopedData with OpenSSL in DER, PEM, and S/MIME.
Each message has a fresh AES-256-GCM content key and nonce. The CLI
supports up to 32 X.509 recipients per message or a single symmetric
recipient. Decryption verifies the tag before writing the output. The
plaintext limit is 8 MiB.

A message can mix RSA-2048 (public exponent 65537), P-256 and P-384
recipients. Use PEM X.509 certificates. When key usage is present, RSA
requires `keyEncipherment` and EC requires `keyAgreement`. Decryption accepts
the matching unencrypted PEM private key in PKCS#8, RSA PKCS#1 or EC SEC1
format. Repeat `-recip` or list the certificate filenames at the end when encrypting. On
decryption, a single optional `-recip` selects by issuer and serial number.
With only `-inkey`, the CLI finds the recipient whose key authenticates the
message. Select trusted recipient certificates before encrypting.

```sh
bhash-openssl cms -encrypt -binary -aes-256-gcm -recip alice-rsa.pem -recip bob.pem -recip carol-p384.pem -in plaintext.bin -outform DER -out message.der
bhash-openssl cms -decrypt -binary -inform DER -recip bob.pem -inkey bob.key -in message.der -out decrypted.bin
```

Use `-outform PEM` for a `BEGIN CMS` envelope or `-outform SMIME` for an
opaque `application/pkcs7-mime` message. Use the matching `-inform` on
decryption. Both formats carry the same DER CMS message and preserve the
original bytes. The S/MIME reader accepts base64 messages with LF or CRLF
line endings and folded MIME headers.

```sh
bhash-openssl cms -encrypt -binary -aes-256-gcm -recip alice.pem -recip bob.pem -in plaintext.bin -outform SMIME -out message.p7m
bhash-openssl cms -decrypt -binary -inform SMIME -recip bob.pem -inkey bob.key -in message.p7m -out decrypted.bin
```

BhashOpenSSL encrypts to RSA recipients using RSA-OAEP with SHA-256 and
MGF1-SHA256. It can also decrypt messages sent with OpenSSL's default
RSA PKCS#1 v1.5 key transport. To send an OAEP message from OpenSSL,
add `-keyopt rsa_padding_mode:oaep -keyopt rsa_oaep_md:sha256 -keyopt rsa_mgf1_md:sha256`
after `-recip recipient.pem`. [OpenSSL CMS documentation](https://docs.openssl.org/3.5/man1/openssl-cms/)

Each EC recipient gets a fresh ephemeral ECDH key. BhashOpenSSL derives the
wrapping key with X9.63 and SHA-256 for P-256 or SHA-384 for P-384, then uses
AES-256 key wrap. Decryption also accepts OpenSSL's SHA-1 and SHA-512 KDF
profiles with AES-256 key wrap. To select SHA-384 in OpenSSL, put
`-keyopt ecdh_kdf_md:sha384` after the corresponding `-recip`.

For symmetric recipients, use an AES-256 key-encryption key and a hex key identifier.

```sh
bhash-openssl cms -encrypt -binary -aes-256-gcm -secretkey file:kek.hex -secretkeyid 01 -in plaintext.bin -outform DER -out message.der
bhash-openssl cms -decrypt -binary -inform DER -secretkey file:kek.hex -in message.der -out decrypted.bin
```

`kek.hex` contains 64 hex digits on its first line. BhashOpenSSL also
accepts OpenSSL's `-secretkey <hex>` syntax. Use `-secretkeyid <hex>` on
decryption to require a matching recipient identifier. DER is the default
CMS encoding.

## CMS signing and verification

A single CMS message can mix RSA-2048 (PKCS#1 v1.5), ECDSA P-256, ECDSA
P-384 and Ed25519 signers. Each signer uses a PEM certificate and its matching unencrypted PEM
private key. Use `-CAfile` to select a trust bundle for verification. The CLI
uses the system trust store by default and releases content only after verification.

```sh
bhash-openssl cms -sign -binary -signer signer.pem -inkey signer.key -in message.bin -outform PEM -out signature.pem
bhash-openssl cms -verify -binary -CAfile ca.pem -inform PEM -in signature.pem -content message.bin -out verified.bin
```

Repeat `-signer` and `-inkey` to include multiple signatures in one message.
The CLI pairs certificates and keys by their order. Use `-certfile` when
signing to embed the PEM intermediate certificates needed by the signers.
Use `-CAfile` to supply trusted roots when verifying. Embedded certificates
and certificates supplied with `-certfile` during verification help build
chains, and trust comes from the configured trust store.

```sh
bhash-openssl cms -sign -binary -signer alice.pem -inkey alice.key -signer bob.pem -inkey bob.key -certfile intermediates.pem -in message.bin -outform SMIME -out signed.eml
bhash-openssl cms -verify -binary -CAfile signer-roots.pem -inform SMIME -in signed.eml -out verified.bin
```

Signatures are detached by default. Supply `-content` when verifying detached
DER or PEM. Detached S/MIME uses a `multipart/signed` message with the original
content in its first part. Use `-nodetach` to embed the content in SignedData.
For byte-for-byte exchange, use `-binary` with OpenSSL as well.
[OpenSSL CMS documentation](https://docs.openssl.org/3.5/man1/openssl-cms/)

The profile supports up to 16 signers and 8 MiB of signed content. By default
each signer selects its own digest. RSA and P-256 use SHA-256, P-384 uses
SHA-384, and Ed25519 uses SHA-512 for the CMS message digest. Ed25519 signs
the DER-encoded attributes directly. With `-noattr`, it signs the content.

Use `-md sha256`, `-md sha384` or `-md sha512` to select a common digest for
all signers. If any signer uses Ed25519, choose `-md sha512` when signing
with OpenSSL 3.5. For OpenSSL interoperability, keep signed attributes
enabled for Ed25519. RSA and ECDSA also interoperate with `-noattr`.

Verification checks every signature and every signer's certificate chain.
Use `-noverify` to check all signatures without checking certificate trust.

Add `-crl_check_all` to check every signer and intermediate CA for revocation.
Use `-crl_check` to check every signer certificate only. Supply current, full
issuer CRLs in a PEM `-CRLfile` bundle, in the PEM `-CAfile` bundle, or embedded
in the CMS message. Verification fails if a required CRL is missing, expired,
or cannot be authenticated. These options use local CRLs and require
certificate trust verification.

```sh
bhash-openssl cms -verify -binary -inform SMIME -in signed.eml -CAfile signer-roots.pem -CRLfile issuer-crls.pem -crl_check_all -out verified.bin
```

Repeat `-OCSPfile` to supply saved DER OCSP responses. This requires current,
authenticated status for every signer and intermediate CA before writing
verified content. Bhash accepts SHA-1 and SHA-256 certificate identifiers and
SHA-256 signatures from the issuer or a directly delegated OCSP responder
with a noncritical OCSP signing purpose and the `ocsp-nocheck` extension. Responses
must include `nextUpdate`. OCSP files are checked offline, and certificate
trust verification is required. When CRL checking is also enabled, both
checks must pass.

```sh
bhash-openssl cms -verify -binary -inform SMIME -in signed.eml -CAfile signer-roots.pem -OCSPfile signer-status.der -OCSPfile intermediate-status.der -out verified.bin
```

Generate or obtain response files with an OCSP client such as
[OpenSSL ocsp](https://docs.openssl.org/3.5/man1/openssl-ocsp/).

## Windows x86-64

Install a JDK 17 or newer, LLVM with `clang`, `lld-link`, and `llvm-lib`, and
the Windows SDK. Use the Bhash 0.34.0 compiler JAR from an x86-64 Windows host.

```powershell
$env:BHASH_COMPILER_JAR = 'C:\path\to\bhash-compiler.jar'
./tools/build-windows.ps1
./build/windows/bhash-openssl.exe -help
```

The build writes `build/windows/bhashopenssl.lib` and
`build/windows/bhash-openssl.exe`. Link the static library with the Windows
SDK import libraries `kernel32.lib`, `bcrypt.lib`, `ws2_32.lib`,
`advapi32.lib`, `crypt32.lib`, and `shell32.lib`. The native CLI uses a
freestanding entry point and Windows system DLLs.

The C ABI uses Winsock `SOCKET` values for TCP handles. Wrap an already
connected socket with `bhash_bio_new_tcp`; it sets the socket to nonblocking.
The existing `bhash_epoll_*` API uses `WSAPoll` on Windows, with up to
4096 socket registrations per loop. Use Windows 10 version 2004 or later
for Winsock connect-failure notification.

The PKI CLI takes Unicode paths. Private outputs and CA database directories
use protected Windows ACLs. The CA database serializes writers through a
sidecar lock and publishes state with write-through replacement.
For default PKCS#12 chain building, the CLI uses the current user and local
machine `ROOT` stores and consults their `Disallowed` stores. Explicit
`-CAfile` and `-CApath` options select PEM trust sources. In the default mode,
`SSL_CERT_FILE` and `SSL_CERT_DIR` can select PEM sources instead. Windows
uses semicolons between entries in `SSL_CERT_DIR`.

Run the native smoke, PE import, PKI, and TLS loopback checks with an OpenSSL
3.5 executable for Windows and its SSL and crypto DLLs in the same directory.
The reference client tests the Bhash server with both memory BIOs and a
nonblocking loopback socket. The socket tests cover PSK, X.509 server, and mutual
authentication, encrypted application data in both directions, and a two-way
TLS shutdown. The X.509 test verifies the server against a generated CA and
checks that OpenSSL rejects a mismatched hostname. The mutual TLS tests use
RSA and Ed25519 client identities between Bhash peers and with OpenSSL in
both directions. They check missing certificate rejection and the SHA-256
fingerprint of the authenticated client certificate. The server tests use
a direct CA, a PEM bundle, a hashed directory and both paths together.
The Windows system-store test rejects the uninstalled test CA. Both clients
exercise clean CRLs and OCSP responses, a revoked leaf, a revoked
intermediate and missing coverage. The OCSP tests also cover delegated
responders, invalid signatures, unknown status and missing `nextUpdate`.
The Bhash client verifies Ed25519 servers over loopback with both Bhash
and OpenSSL, including RSA-issued and Ed25519-issued leaf certificates.
The RSA-2048 server test uses both Bhash and OpenSSL clients over loopback.
P-256 mTLS tests cover Bhash peers and both directions with OpenSSL 3.5.
Tests force each AES-GCM suite separately in both directions. Linux also
checks retries, multi-record transfers, KeyUpdate, shutdown and tag rejection.
Linux tests use a P-256 CA chain and Windows loopback tests use RSA issuers.
Each trusts only the root and receives the issuing intermediate from the server.
The reverse test requires the Bhash client to authenticate to an OpenSSL
server that trusts only the root. The client supplies the intermediate, then
resumes using a ticket. The test checks the server's HTTP report for session
reuse and compares its peer certificate with the original DER leaf.

```powershell
$env:OPENSSL_CLI = 'C:\path\to\openssl.exe'
./tools/verify-windows.ps1
```

## Build and verify

On Linux x86-64 or ARM64, install a native JDK 17 or newer, LLVM Clang 18,
GNU binutils, Linux UAPI headers and a C compiler. Use the [Bhash 0.34.0 compiler JAR](https://github.com/bhashitva/bhash/releases/download/bhash-0.34.0/bhash-compiler-0.34.0.jar).

```sh
export BHASH_COMPILER_JAR=/absolute/path/to/bhash-compiler.jar
bash tools/build.sh
```

The archive is written to `build/libbhashopenssl.a`. It can be linked from a
freestanding Linux executable or an ordinary C program. Use
`include/bhashopenssl.h` for the public interface.

The build calls the Bhash compiler's frontend and scalar LLVM emitter. Its
build-only Java adapter publishes the declared scalar exports and lowers the
scalar primitives to LLVM loads, stores, and calls to a native Linux syscall
bridge. On ARM64 the adapter translates the existing call numbers, file flags
and status fields to the AArch64 ABI. The kernel event buffer uses the native
16-byte epoll layout. Bhash manages allocation through anonymous memory mappings
and implements overlap-safe copying. The library uses direct Linux syscalls
for the realtime clock and secure random bytes. The build combines the
Bhash code and syscall bridge into one archive member with no undefined
symbols. [Linux syscall ABI](https://man7.org/linux/man-pages/man2/syscall.2.html)

To run the differential tests, configure and build a separate OpenSSL 3.5
source tree using `./Configure no-shared no-tests` and `make build_sw` on the
same architecture. GitHub CI runs the Linux tests on native x86-64 and ARM64
runners. Then run:

```sh
export OPENSSL_REFERENCE=/absolute/path/to/configured/openssl-3.5-source
bash tools/verify.sh
```

The suite checks the archive's imports and exports and links and runs a
freestanding smoke test without C startup files or default libraries. It
checks that the executable has no undefined symbols, ELF interpreter, or
dynamic library entries. It compares BIO read, write, reset, and
EOF behavior and compares PEM results against `PEM_read_bio`. The PEM suite
includes hand-written fixtures and 512 blocks generated by the reference
OpenSSL. The TLS suite transfers records between the Bhash client and an
OpenSSL server through memory BIOs. It tests transport fragmentation,
ServerHello split across TLS records, an altered authenticated record,
and a wrong PSK. It also tests certificate handshakes with OpenSSL, including
wrong names, wrong CA keys, invalid dates, missing DNS SAN, incompatible key
purpose, and unsupported critical extensions. The fixtures are checked with
OpenSSL's X.509 validator as well. Ed25519 client verification covers
RSA-issued leaves, Ed25519 roots and mixed intermediate chains, as well as
wrong hostnames, untrusted issuers and invalid signatures. The mTLS tests
cover RSA and Ed25519 client keys, including raw seeds, PKCS#8, mixed issuers,
the exact peer chain, HelloRetryRequest, optional authentication and rejection
of mismatched keys, missing credentials or an incomplete chain. The mTLS client
tests check the OpenSSL server's peer certificate after ticket reuse and
replacement, including a retry. They check identity mismatch, expiry,
single use and rejection by a server with different ticket keys.
The application-data suite covers both
authentication modes, multi-record binary transfers, partial reads, record
padding and fragmentation, KeyUpdate, and orderly shutdown. It checks that a
tampered record yields no plaintext and that OpenSSL receives a
`bad_record_mac` alert. The ticket tests confirm OpenSSL reports resumed
connections after both authentication modes. They also cover replacement
tickets, application traffic after resumption, expiration, and server rejection.
The 0-RTT tests cover the advertised byte limit, acceptance and policy
rejection, an empty early-data flight, and continued 1-RTT traffic with
OpenSSL replay protection enabled. The reciprocal tests run a Bhash server
against an OpenSSL client, with and without the compatibility session ID.
They cover fragmented ClientHello, application data, KeyUpdate, and closure,
and rejection of an unknown PSK identity, wrong PSK, missing X25519 share,
and corrupted Client Finished. The certificate server tests verify Ed25519
handshakes with directly trusted and intermediate issuers, encrypted
application traffic, and rejection of an untrusted CA, wrong hostname,
omitted issuer, incompatible signature negotiation, and mismatched seed.
The server ticket tests check OpenSSL's session reuse result, encrypted traffic
after resumption, replacement tickets, and fallback after ticket reuse, expiry,
eviction, cache changes, or a change in certificate or server name. They also
verify that a bad binder fails the handshake and that an expired certificate
suppresses ticket issuance.
The server 0-RTT tests cover fragmented delivery before Client Finished,
empty and multi-record early flights, byte limits, a reused ticket, policy and
age rejection, and continued 1-RTT traffic.
The mutual TLS tests use Bhash and OpenSSL clients with directly issued and
intermediate-issued RSA and Ed25519 leaves. They check leaf fingerprints,
encrypted data exchange and ticket expiry. Negative cases cover missing
certificates, untrusted issuers, invalid signatures, expired intermediates,
path length violations and invalid key usage or extended key usage.
Server trust-store tests exercise both clients with bundled and hashed roots,
bundle replacement at the same path, and removal of a directory entry.
The Linux syscall fixture supplies a test CA to the system bundle lookup.
The TLS revocation tests cover RSA and Ed25519 CRL signatures, revoked
leaves and intermediates, missing, stale, future-dated and incorrectly
signed lists, post-handshake checks, and ticket expiry and invalidation.
The OCSP cases check SHA-256 CertIDs, issuer signatures, unknown status,
missing and expired responses, unauthorized signers, and combined CRL and
OCSP policy. They also check post-handshake authentication and ticket
rejection after a response changes or expires.
The mTLS resumption tests confirm that OpenSSL can reuse a ticket without
presenting a fresh client certificate, that Bhash restores the original
fingerprint on resumed connections and replacements, and that a reused ticket,
a different client CA, or the original certificate's expiry triggers a full
handshake. They also check that a server-only ticket requires fresh client
authentication when offered to an mTLS server using the same cache.
The mTLS early-data tests verify the inherited fingerprint before Finished,
including with replacement tickets. They replay an exact first flight on a
second connection sharing the cache while the original handshake is still
open. They also check age and policy rejection with continued 1-RTT
resumption, fallback under a different client CA, and rejection after the
original client certificate expires.
Post-handshake authentication tests cover delayed and repeated client
authentication, a resumed connection, fragmented certificate records, a
client traffic KeyUpdate, and rejection when the certificate is missing or
untrusted. They also check that a client must offer the extension.
The post-authentication ticket tests verify distinct ticket nonces and
resumption with the fingerprint from each successful certificate exchange.
They also cover the certificate lifetime cap and scope separation from
server-only tickets.
The post-authentication 0-RTT tests verify each ticket's identity before
Finished and replay the exact first flight on a second connection sharing
the cache. They cover early-data rejection after expiry or a CA change and
continued 1-RTT resumption after age or policy rejection.
The server retry tests use an OpenSSL client that offers a P-256 share first
and supplies X25519 after HelloRetryRequest. They cover certificate and
external-PSK handshakes, a changed second ClientHello, an invalid retry binder,
and ticket resumption after rejecting in-flight early data.
The stateless retry tests complete OpenSSL handshakes on replacement server
handles, for both cookie-only and X25519 retries. They also cover ticket
resumption with in-flight early data and rejection of modified, expired, or
wrong-peer cookies and a changed second ClientHello.
The client retry tests use an OpenSSL server to request X25519, a cookie,
or both. They cover a fragmented retry, a duplicate retry, external PSK
binders, ticket resumption, and 0-RTT rejection with partly drained records.
The OpenSSL resumption retry fixture uses stateless tickets so the reference
server can process the ticket in both ClientHello messages. In a separate
OpenSSL 3.5.9 comparison, `SSL_stateless` rejected the PSK binder when it
required a cookie during ticket resumption with OpenSSL at both ends.
The interoperability executables link OpenSSL as a test dependency.

The verification script runs native OpenSSL interoperability cases against
the production archive. The loopback tests use OpenSSL 3.5 with Bhash as
both the TLS client and server and cover blocking and nonblocking I/O,
multi-record application traffic, `close_notify`, and TCP truncation.
The full suite uses the same compiled
Bhash code and syscall bridge. It wraps the bridge in the test
executable to simulate clock changes and allocation and entropy failures.
Build output includes `archive-imports.txt`, `exports.txt`,
`smoke-imports.txt`, `smoke.map`, `smoke-program-headers.txt`, and
`smoke-dynamic.txt`.
