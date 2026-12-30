#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(test) do { if (!(test)) { \
    fprintf(stderr, "EVP library context line %d: %s\n", __LINE__, #test); \
    exit(EXIT_FAILURE); \
} } while (0)

static const unsigned char message[] = "Context-specific digest lookup";

static void check_methods(OSSL_LIB_CTX *ctx) {
    static const char *const names[] = {
        "SHA-1", "SHA2-256", "sha-384", "SHA512", "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512",
        "SHAKE128", "SHAKE-256"
    };
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
        const char *name = names[i];
        EVP_MD *md = EVP_MD_fetch(ctx, name, "provider=default, fips=no");
        EVP_MD *builtin = EVP_MD_fetch(NULL, name, NULL);
        CHECK(md && builtin && EVP_MD_is_a(md, name));
        CHECK(EVP_MD_get_type(md) == EVP_MD_get_type(builtin));
        CHECK(EVP_MD_get_block_size(md) == EVP_MD_get_block_size(builtin));
        CHECK(EVP_MD_get_size(md) == EVP_MD_get_size(builtin));
        CHECK(EVP_MD_xof(md) == EVP_MD_xof(builtin));
        unsigned char actual[EVP_MAX_MD_SIZE], expected[EVP_MAX_MD_SIZE];
        if (EVP_MD_xof(md)) {
            EVP_MD_CTX *a = EVP_MD_CTX_new(), *b = EVP_MD_CTX_new();
            CHECK(a && b && EVP_DigestInit_ex2(a, md, NULL) && EVP_DigestInit_ex2(b, builtin, NULL));
            CHECK(EVP_DigestUpdate(a, message, sizeof(message)) && EVP_DigestUpdate(b, message, sizeof(message)));
            CHECK(EVP_DigestFinalXOF(a, actual, sizeof(actual)) && EVP_DigestFinalXOF(b, expected, sizeof(expected)));
            CHECK(!memcmp(actual, expected, sizeof(actual)));
            EVP_MD_CTX_free(a);
            EVP_MD_CTX_free(b);
        } else {
            size_t length = 0;
            unsigned int count = 0;
            CHECK(EVP_Q_digest(ctx, name, NULL, message, sizeof(message), actual, &length));
            CHECK(EVP_Digest(message, sizeof(message), expected, &count, builtin, NULL));
            CHECK(length == count && !memcmp(actual, expected, length));
        }
        EVP_MD_free(md);
        EVP_MD_free(builtin);
    }
}

static void compare_output(FILE *file, int write, const unsigned char *data, size_t length) {
    unsigned char expected[EVP_MAX_MD_SIZE];
    CHECK(length <= sizeof(expected));
    if (write) CHECK(fwrite(data, 1, length, file) == length);
    else {
        CHECK(fread(expected, 1, length, file) == length);
        CHECK(!memcmp(data, expected, length));
    }
}

static void check_providers(FILE *file, int write) {
    OSSL_LIB_CTX *explicit_ctx = OSSL_LIB_CTX_new();
    OSSL_LIB_CTX *fallback_ctx = OSSL_LIB_CTX_new();
    OSSL_LIB_CTX *failed_ctx = OSSL_LIB_CTX_new();
    CHECK(explicit_ctx && fallback_ctx && failed_ctx);
    CHECK(!OSSL_PROVIDER_unload(NULL));
#if defined(BHASH_OPENSSL_EVP_H) && !defined(BHASH_REFERENCE)
    CHECK(!OSSL_PROVIDER_get0_name(NULL));
    CHECK(!OSSL_PROVIDER_available(explicit_ctx, NULL));
#endif

    // Start with explicit loads, before any operation can activate the fallback.
    OSSL_PROVIDER *first = OSSL_PROVIDER_load(explicit_ctx, "default");
    OSSL_PROVIDER *second = OSSL_PROVIDER_load(explicit_ctx, "default");
    CHECK(first && second == first && !strcmp(OSSL_PROVIDER_get0_name(first), "default"));
    CHECK(OSSL_PROVIDER_available(explicit_ctx, "default"));
    CHECK(!OSSL_PROVIDER_available(explicit_ctx, "DEFAULT"));
    EVP_MD *md = EVP_MD_fetch(explicit_ctx, "SHA256", "provider=default");
    CHECK(md && OSSL_PROVIDER_unload(first));
    CHECK(OSSL_PROVIDER_available(explicit_ctx, "default"));
    CHECK(OSSL_PROVIDER_unload(second));
    CHECK(!OSSL_PROVIDER_available(explicit_ctx, "default"));
    const OSSL_PROVIDER *retained = EVP_MD_get0_provider(md);
    CHECK(retained && !strcmp(OSSL_PROVIDER_get0_name(retained), "default"));
    ERR_clear_error();
    CHECK(!EVP_MD_fetch(explicit_ctx, "SHA256", NULL) && ERR_get_error());
    ERR_clear_error();
    CHECK(!EVP_PKEY_CTX_new_from_name(explicit_ctx, "ED25519", "provider=default") && ERR_get_error());
    ERR_clear_error();

    // An already fetched implementation can still finish its work.
    unsigned char digest[32];
    unsigned int size = 0;
    CHECK(EVP_Digest(message, sizeof(message), digest, &size, md, NULL) && size == sizeof(digest));
    EVP_MD_free(md);
    compare_output(file, write, digest, size);

    CHECK(OSSL_PROVIDER_available(fallback_ctx, "default"));
    OSSL_PROVIDER *fallback = OSSL_PROVIDER_load(fallback_ctx, "default");
    CHECK(fallback && OSSL_PROVIDER_unload(fallback));
    CHECK(OSSL_PROVIDER_available(fallback_ctx, "default"));
    CHECK(!OSSL_PROVIDER_available(explicit_ctx, "default"));
    CHECK(OSSL_PROVIDER_available(NULL, "default"));
    OSSL_PROVIDER *global = OSSL_PROVIDER_load(NULL, "default");
    CHECK(global && !strcmp(OSSL_PROVIDER_get0_name(global), "default"));
    CHECK(OSSL_PROVIDER_unload(global) && OSSL_PROVIDER_available(NULL, "default"));

    ERR_clear_error();
    CHECK(!OSSL_PROVIDER_load(failed_ctx, "missing-bhash-provider") && ERR_get_error());
    ERR_clear_error();
    CHECK(!OSSL_PROVIDER_available(failed_ctx, "default"));
    CHECK(!EVP_MD_fetch(failed_ctx, "SHA256", NULL) && ERR_get_error());
    ERR_clear_error();
    CHECK(OSSL_PROVIDER_available(fallback_ctx, "default"));
    OSSL_PROVIDER *reloaded = OSSL_PROVIDER_load(failed_ctx, "default");
    CHECK(reloaded && OSSL_PROVIDER_available(failed_ctx, "default"));
    md = EVP_MD_fetch(failed_ctx, "SHA256", NULL);
    CHECK(md);
    EVP_MD_free(md);
    CHECK(OSSL_PROVIDER_unload(reloaded));

    reloaded = OSSL_PROVIDER_load(explicit_ctx, "default");
    CHECK(reloaded && OSSL_PROVIDER_available(explicit_ctx, "default"));
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(explicit_ctx, "AES-128-GCM", NULL);
    CHECK(cipher);
    EVP_CIPHER_free(cipher);
    CHECK(OSSL_PROVIDER_unload(reloaded) && !OSSL_PROVIDER_available(explicit_ctx, "default"));
    OSSL_LIB_CTX_free(explicit_ctx);
    OSSL_LIB_CTX_free(fallback_ctx);
    OSSL_LIB_CTX_free(failed_ctx);
    puts("Default provider lifecycle passed");
}

static void check_provider_owners(OSSL_LIB_CTX *ctx, OSSL_LIB_CTX *other) {
    OSSL_PROVIDER *provider = OSSL_PROVIDER_load(ctx, "default");
    OSSL_PROVIDER *second = OSSL_PROVIDER_load(other, "default");
    OSSL_PROVIDER *global = OSSL_PROVIDER_load(NULL, "default");
    CHECK(provider && second && global && provider != second && provider != global && second != global);
    CHECK(!EVP_MD_get0_provider(EVP_sha256()));
    CHECK(!EVP_MD_get0_provider(EVP_get_digestbyname("SHA256")));
    CHECK(!EVP_CIPHER_get0_provider(EVP_aes_128_cbc()));
#if defined(BHASH_OPENSSL_EVP_H) && !defined(BHASH_REFERENCE)
    CHECK(!EVP_MD_get0_provider(NULL) && !EVP_CIPHER_get0_provider(NULL));
    CHECK(!EVP_MAC_get0_provider(NULL) && !EVP_KDF_get0_provider(NULL));
    CHECK(!EVP_SIGNATURE_get0_provider(NULL) && !EVP_PKEY_get0_provider(NULL));
#endif

    EVP_MD *md = EVP_MD_fetch(ctx, "SHA256", NULL);
    EVP_CIPHER *cipher = EVP_CIPHER_fetch(ctx, "AES-128-CBC", NULL);
    EVP_MAC *mac = EVP_MAC_fetch(ctx, "HMAC", NULL);
    EVP_KDF *kdf = EVP_KDF_fetch(ctx, "HKDF", NULL);
    EVP_SIGNATURE *sig = EVP_SIGNATURE_fetch(ctx, "ED25519", NULL);
    EVP_PKEY *key = EVP_PKEY_Q_keygen(ctx, NULL, "ED25519");
    CHECK(md && cipher && mac && kdf && sig && key);
    CHECK(EVP_MD_get0_provider(md) == provider);
    CHECK(EVP_CIPHER_get0_provider(cipher) == provider);
    CHECK(EVP_MAC_get0_provider(mac) == provider);
    CHECK(EVP_KDF_get0_provider(kdf) == provider);
    CHECK(EVP_SIGNATURE_get0_provider(sig) == provider);
    CHECK(EVP_PKEY_get0_provider(key) == provider);
    CHECK(!strcmp(OSSL_PROVIDER_get0_name(EVP_PKEY_get0_provider(key)), "default"));

    EVP_MD *other_md = EVP_MD_fetch(other, "SHA256", NULL);
    EVP_MD *default_md = EVP_MD_fetch(NULL, "SHA256", NULL);
    EVP_CIPHER *default_cipher = EVP_CIPHER_fetch(NULL, "AES-128-CBC", NULL);
    EVP_MAC *default_mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
    EVP_KDF *default_kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    EVP_SIGNATURE *default_sig = EVP_SIGNATURE_fetch(NULL, "ED25519", NULL);
    EVP_PKEY *default_key = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
    CHECK(other_md && default_md && default_cipher && default_mac && default_kdf && default_sig && default_key);
    CHECK(EVP_MD_get0_provider(other_md) == second);
    CHECK(EVP_MD_get0_provider(default_md) == global);
    CHECK(EVP_CIPHER_get0_provider(default_cipher) == global);
    CHECK(EVP_MAC_get0_provider(default_mac) == global);
    CHECK(EVP_KDF_get0_provider(default_kdf) == global);
    CHECK(EVP_SIGNATURE_get0_provider(default_sig) == global);
    CHECK(EVP_PKEY_get0_provider(default_key) == global);

    EVP_CIPHER_CTX *enc = EVP_CIPHER_CTX_new();
    CHECK(enc && EVP_CipherInit_ex2(enc, EVP_aes_128_cbc(), NULL, NULL, 1, NULL));
    CHECK(EVP_CIPHER_get0_provider(EVP_CIPHER_CTX_get0_cipher(enc)) == global);
    EVP_CIPHER_CTX_free(enc);
    EVP_PKEY_CTX *op = EVP_PKEY_CTX_new_from_pkey(other, key, NULL);
    CHECK(op && EVP_PKEY_CTX_get0_libctx(op) == other);
    CHECK(EVP_PKEY_get0_provider(key) == provider);
    EVP_PKEY_CTX_free(op);

    EVP_PKEY_free(default_key);
    EVP_SIGNATURE_free(default_sig);
    EVP_KDF_free(default_kdf);
    EVP_MAC_free(default_mac);
    EVP_CIPHER_free(default_cipher);
    EVP_MD_free(default_md);
    EVP_MD_free(other_md);
    EVP_PKEY_free(key);
    EVP_SIGNATURE_free(sig);
    EVP_KDF_free(kdf);
    EVP_MAC_free(mac);
    EVP_CIPHER_free(cipher);
    EVP_MD_free(md);
    CHECK(OSSL_PROVIDER_unload(global) && OSSL_PROVIDER_unload(second) && OSSL_PROVIDER_unload(provider));
    puts("EVP provider accessors passed");
}

static void check_ciphers(OSSL_LIB_CTX *first, OSSL_LIB_CTX *second, FILE *file, int write) {
    static const char *const names[] = {
        "AES-128-CBC", "aes-192-cbc", "AES-256-CBC", "AES-128-GCM", "AES-192-GCM", "AES-256-GCM",
        "ChaCha20-Poly1305"
    };
    unsigned char key[32] = {1}, iv[16] = {2};
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
        EVP_CIPHER *cipher = EVP_CIPHER_fetch(first, names[i], "provider=default");
        EVP_CIPHER *other = EVP_CIPHER_fetch(second, names[i], NULL);
        EVP_CIPHER *builtin = EVP_CIPHER_fetch(NULL, names[i], NULL);
        CHECK(cipher && other && builtin && cipher != other && cipher != builtin);
        CHECK(EVP_CIPHER_is_a(cipher, names[i]) && EVP_CIPHER_up_ref(cipher));
        CHECK(!strcmp(EVP_CIPHER_get0_name(cipher), EVP_CIPHER_get0_name(builtin)));
        CHECK(EVP_CIPHER_get_key_length(cipher) == EVP_CIPHER_get_key_length(builtin));
        CHECK(EVP_CIPHER_get_iv_length(cipher) == EVP_CIPHER_get_iv_length(builtin));
        int aead = EVP_CIPHER_get_mode(cipher) != EVP_CIPH_CBC_MODE;
        EVP_CIPHER_free(builtin);
        EVP_CIPHER_free(cipher);

        EVP_CIPHER_CTX *enc = EVP_CIPHER_CTX_new(), *copy = EVP_CIPHER_CTX_new();
        CHECK(enc && copy && EVP_CipherInit_ex2(enc, cipher, key, iv, 1, NULL));
        EVP_CIPHER_free(cipher);
        CHECK(EVP_CIPHER_CTX_copy(copy, enc));
        EVP_CIPHER_CTX_free(enc);
        CHECK(EVP_CIPHER_is_a(EVP_CIPHER_CTX_get0_cipher(copy), names[i]));
        unsigned char ciphertext[64], tag[16], plain[64];
        int count = 0, tail = 0;
        CHECK(EVP_CipherUpdate(copy, ciphertext, &count, message, sizeof(message)));
        CHECK(EVP_CipherFinal_ex(copy, ciphertext + count, &tail));
        int length = count + tail;
        compare_output(file, write, ciphertext, length);
        if (aead) {
            CHECK(EVP_CIPHER_CTX_ctrl(copy, EVP_CTRL_AEAD_GET_TAG, sizeof(tag), tag));
            compare_output(file, write, tag, sizeof(tag));
        }
        CHECK(EVP_CIPHER_CTX_reset(copy));
        CHECK(EVP_CipherInit_ex2(copy, other, key, iv, 0, NULL));
        EVP_CIPHER_free(other);
        CHECK(EVP_CipherUpdate(copy, plain, &count, ciphertext, length));
        if (aead) CHECK(EVP_CIPHER_CTX_ctrl(copy, EVP_CTRL_AEAD_SET_TAG, sizeof(tag), tag));
        CHECK(EVP_CipherFinal_ex(copy, plain + count, &tail));
        CHECK((size_t)(count + tail) == sizeof(message) && !memcmp(plain, message, sizeof(message)));
        EVP_CIPHER_CTX_free(copy);
    }
}

static void check_mac(OSSL_LIB_CTX *first, OSSL_LIB_CTX *second, FILE *file, int write) {
    EVP_MAC *mac = EVP_MAC_fetch(first, "hmac", "provider=default"), *other = EVP_MAC_fetch(second, "HMAC", NULL);
    CHECK(mac && other && mac != other && EVP_MAC_is_a(mac, "HMAC") && EVP_MAC_up_ref(mac));
    EVP_MAC_free(other);
    EVP_MAC_free(mac);
    EVP_MAC_CTX *ctx = EVP_MAC_CTX_new(mac);
    CHECK(ctx);
    EVP_MAC_free(mac);
    char digest[] = "SHA256";
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_DIGEST, digest, 0),
        OSSL_PARAM_construct_utf8_string(OSSL_MAC_PARAM_PROPERTIES, "provider=default", 0),
        OSSL_PARAM_construct_end()
    };
    unsigned char key[32] = {3}, output[32], expected[32];
    size_t length = 0;
    CHECK(EVP_MAC_CTX_set_params(ctx, params));
    CHECK(EVP_MAC_init(ctx, key, sizeof(key), NULL));
    CHECK(EVP_MAC_update(ctx, message, 5));
    EVP_MAC_CTX *copy = EVP_MAC_CTX_dup(ctx);
    EVP_MAC_CTX_free(ctx);
    CHECK(copy && EVP_MAC_CTX_get0_mac(copy) == mac);
    CHECK(EVP_MAC_update(copy, message + 5, sizeof(message) - 5));
    CHECK(EVP_MAC_final(copy, output, &length, sizeof(output)) && length == sizeof(output));
    EVP_MAC_CTX_free(copy);
    CHECK(EVP_Q_mac(second, "HMAC", "provider=default", digest, NULL, key, sizeof(key), message, sizeof(message),
                    expected, sizeof(expected), &length));
    CHECK(length == sizeof(output) && !memcmp(output, expected, length));
    compare_output(file, write, output, length);
}

static void check_kdf(OSSL_LIB_CTX *first, OSSL_LIB_CTX *second, FILE *file, int write, const char *name) {
    EVP_KDF *kdf = EVP_KDF_fetch(first, name, "provider=default"), *other = EVP_KDF_fetch(second, name, NULL);
    CHECK(kdf && other && kdf != other && EVP_KDF_is_a(kdf, name) && EVP_KDF_up_ref(kdf));
    EVP_KDF_free(other);
    EVP_KDF_free(kdf);
    EVP_KDF_CTX *ctx = EVP_KDF_CTX_new(kdf);
    CHECK(ctx);
    EVP_KDF_free(kdf);
    char digest[] = "SHA256";
    unsigned char key[32] = {4}, salt[16] = {5}, output[32];
    unsigned int rounds = 2048;
    int hkdf = EVP_KDF_is_a(kdf, "HKDF");
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, digest, 0),
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_PROPERTIES, "provider=default", 0),
        OSSL_PARAM_construct_octet_string(hkdf ? OSSL_KDF_PARAM_KEY : OSSL_KDF_PARAM_PASSWORD, key, sizeof(key)),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, salt, sizeof(salt)),
        hkdf ? OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, key, 8)
             : OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ITER, &rounds),
        OSSL_PARAM_construct_end()
    };
    CHECK(EVP_KDF_CTX_set_params(ctx, params));
    EVP_KDF_CTX *copy = EVP_KDF_CTX_dup(ctx);
    EVP_KDF_CTX_free(ctx);
    CHECK(copy && EVP_KDF_CTX_kdf(copy) == kdf);
    CHECK(EVP_KDF_derive(copy, output, sizeof(output), NULL));
    compare_output(file, write, output, sizeof(output));
    EVP_KDF_CTX_reset(copy);
    CHECK(EVP_KDF_CTX_kdf(copy) == kdf);
    EVP_KDF_CTX_free(copy);
}

static void check_default_string(OSSL_LIB_CTX *ctx, const char *expected) {
    char *value = EVP_get1_default_properties(ctx);
    CHECK(value && !strcmp(value, expected));
#if defined(_WIN32) && defined(BHASH_REFERENCE)
    // The Windows reference uses the compatibility headers and the OpenSSL DLL.
    extern void CRYPTO_free(void *, const char *, int);
    CRYPTO_free(value, __FILE__, __LINE__);
#else
    OPENSSL_free(value);
#endif
}

static void check_properties(OSSL_LIB_CTX *first, OSSL_LIB_CTX *second) {
    unsigned char result[32], expected[32];
    size_t length = 0;
    CHECK(EVP_Q_digest(second, "SHA256", NULL, message, sizeof(message), expected, &length));
    CHECK(length == sizeof(expected));
    EVP_MD *retained = EVP_MD_fetch(first, "SHA256", "provider=default");
    CHECK(retained);

    CHECK(EVP_set_default_properties(first, "provider=missing"));
    check_default_string(first, "provider=missing");
    check_default_string(second, "");
    ERR_clear_error();
    CHECK(!EVP_MD_fetch(first, "SHA256", NULL) && ERR_get_error());
    ERR_clear_error();
    CHECK(!EVP_CIPHER_fetch(first, "AES-128-CBC", "") && ERR_get_error());
    ERR_clear_error();
    CHECK(!EVP_MAC_fetch(first, "HMAC", NULL) && ERR_get_error());
    ERR_clear_error();
    CHECK(!EVP_KDF_fetch(first, "HKDF", NULL) && ERR_get_error());
    ERR_clear_error();
    CHECK(!EVP_SIGNATURE_fetch(first, "Ed25519", NULL) && ERR_get_error());
    ERR_clear_error();
    CHECK(!EVP_PKEY_CTX_new_from_name(first, "X25519", NULL) && ERR_get_error());
    ERR_clear_error();
    CHECK(!EVP_set_default_properties(first, "provider=default,provider=missing") && ERR_get_error());
    ERR_clear_error();
    CHECK(!EVP_set_default_properties(first, "provider=") && ERR_get_error());
    ERR_clear_error();
    check_default_string(first, "provider=missing");
    CHECK(!EVP_MD_fetch(first, "SHA256", "fips=no") && ERR_get_error());
    ERR_clear_error();

    CHECK(EVP_Q_digest(first, "SHA256", "provider=default", message, sizeof(message), result, &length));
    CHECK(length == sizeof(result) && !memcmp(result, expected, length));
    EVP_MD *md = EVP_MD_fetch(first, "SHA256", "-provider");
    CHECK(md);
    EVP_MD_free(md);
    md = EVP_MD_fetch(first, "SHA256", "?provider=missing");
    CHECK(md);
    EVP_MD_free(md);
    md = EVP_MD_fetch(first, "SHA256", "provider!=missing, fips=no");
    CHECK(md);
    EVP_MD_free(md);
    CHECK(!EVP_MD_fetch(first, "SHA256", "provider!=default") && ERR_get_error());
    ERR_clear_error();
    unsigned int count = 0;
    CHECK(EVP_Digest(message, sizeof(message), result, &count, retained, NULL));
    CHECK(count == sizeof(expected) && !memcmp(result, expected, count));
    EVP_MD_free(retained);

    CHECK(EVP_default_properties_enable_fips(first, 1));
    CHECK(EVP_default_properties_is_fips_enabled(first) && !EVP_default_properties_is_fips_enabled(second));
    CHECK(!EVP_MD_fetch(first, "SHA256", "provider=default") && ERR_get_error());
    ERR_clear_error();
    md = EVP_MD_fetch(first, "SHA256", "provider=default,-fips");
    CHECK(md);
    EVP_MD_free(md);
    CHECK(EVP_default_properties_enable_fips(first, 0));
    CHECK(!EVP_default_properties_is_fips_enabled(first));
    CHECK(!EVP_MD_fetch(first, "SHA256", NULL) && ERR_get_error());
    ERR_clear_error();
    CHECK(EVP_set_default_properties(first, "provider=default"));
    CHECK(EVP_set_default_properties(NULL, "provider=missing"));
    CHECK(!EVP_MD_fetch(NULL, "SHA256", NULL) && ERR_get_error());
    ERR_clear_error();
    md = EVP_MD_fetch(second, "SHA256", NULL);
    CHECK(md);
    EVP_MD_free(md);
    CHECK(EVP_set_default_properties(NULL, NULL));
    CHECK(EVP_set_default_properties(first, NULL));
    check_default_string(first, "");
    check_default_string(NULL, "");

    char query[] = "provider=default";
    EVP_PKEY_CTX *gen = EVP_PKEY_CTX_new_from_name(first, "ED25519", query);
    CHECK(gen);
    query[0] = 'x';
    CHECK(!strcmp(EVP_PKEY_CTX_get0_propq(gen), "provider=default"));
    EVP_PKEY_CTX_free(gen);
    EVP_PKEY *key = EVP_PKEY_Q_keygen(first, "provider=default", "ED25519");
    CHECK(key);
    EVP_PKEY_CTX *op = EVP_PKEY_CTX_new_from_pkey(first, key, "provider=default");
    CHECK(op && !strcmp(EVP_PKEY_CTX_get0_propq(op), "provider=default"));
    EVP_PKEY_CTX_free(op);
    EVP_PKEY_free(key);
    puts("EVP property queries and context defaults passed");
}

static void check_fetch_errors(OSSL_LIB_CTX *ctx) {
    ERR_clear_error();
    CHECK(!EVP_CIPHER_fetch(ctx, "missing-cipher", NULL) && ERR_get_error());
    ERR_clear_error();
    CHECK(!EVP_CIPHER_fetch(ctx, "AES-128-GCM", "provider=missing") && ERR_get_error());
    ERR_clear_error();
    CHECK(!EVP_MAC_fetch(ctx, "missing-mac", NULL) && ERR_get_error());
    ERR_clear_error();
    CHECK(!EVP_MAC_fetch(ctx, "HMAC", "provider=missing") && ERR_get_error());
    ERR_clear_error();
    CHECK(!EVP_KDF_fetch(ctx, "missing-kdf", NULL) && ERR_get_error());
    ERR_clear_error();
    CHECK(!EVP_KDF_fetch(ctx, "HKDF", "provider=missing") && ERR_get_error());
    ERR_clear_error();
}

static void check_signature_contexts(OSSL_LIB_CTX *first, OSSL_LIB_CTX *second) {
    EVP_SIGNATURE *a = EVP_SIGNATURE_fetch(first, "ed25519", "provider=default");
    EVP_SIGNATURE *b = EVP_SIGNATURE_fetch(second, "ED25519", NULL);
    EVP_SIGNATURE *builtin = EVP_SIGNATURE_fetch(NULL, "ED25519", NULL);
    CHECK(a && b && builtin && a != b && a != builtin);
    CHECK(EVP_SIGNATURE_up_ref(a));
    EVP_SIGNATURE_free(a);
    CHECK(EVP_SIGNATURE_is_a(a, "ED25519") && !EVP_SIGNATURE_is_a(a, "ML-DSA-44"));
    CHECK(!strcmp(EVP_SIGNATURE_get0_name(a), EVP_SIGNATURE_get0_name(builtin)));
    EVP_SIGNATURE_free(builtin);
    ERR_clear_error();
    CHECK(!EVP_SIGNATURE_fetch(first, "missing-signature", NULL) && ERR_get_error());
    ERR_clear_error();
    CHECK(!EVP_SIGNATURE_fetch(first, "X25519", NULL) && ERR_get_error());
    ERR_clear_error();
    CHECK(!EVP_SIGNATURE_fetch(first, "ED25519", "provider=missing") && ERR_get_error());
    ERR_clear_error();

    EVP_PKEY *key = EVP_PKEY_Q_keygen(second, NULL, "ED25519");
    CHECK(key);
    EVP_PKEY_CTX *sign = EVP_PKEY_CTX_new_from_pkey(first, key, NULL);
    EVP_PKEY_CTX *verify = EVP_PKEY_CTX_new_from_pkey(second, key, NULL);
    EVP_PKEY_free(key);
    CHECK(sign && verify);
    EVP_SIGNATURE *wrong = EVP_SIGNATURE_fetch(first, "ML-DSA-44", NULL);
    CHECK(wrong && EVP_PKEY_verify_message_init(verify, wrong, NULL) <= 0);
    EVP_SIGNATURE_free(wrong);
    ERR_clear_error();
    CHECK(EVP_PKEY_sign_message_init(sign, a, NULL) == 1);
    CHECK(EVP_PKEY_verify_message_init(verify, b, NULL) == 1);
    EVP_SIGNATURE_free(a);
    EVP_SIGNATURE_free(b);

    unsigned char signature[64];
    size_t length = sizeof(signature);
    CHECK(EVP_PKEY_sign(sign, signature, &length, message, sizeof(message)) == 1);
    CHECK(length == sizeof(signature));
    CHECK(EVP_PKEY_verify(verify, signature, length, message, sizeof(message)) == 1);
    EVP_PKEY_CTX_free(sign);
    EVP_PKEY_CTX_free(verify);
    puts("EVP signature contexts passed");
}

static void check_key_contexts(OSSL_LIB_CTX *first, OSSL_LIB_CTX *second) {
    EVP_PKEY_CTX *gen = EVP_PKEY_CTX_new_from_name(first, "X25519", "provider=default");
    CHECK(gen && EVP_PKEY_CTX_get0_libctx(gen) == first);
    EVP_PKEY *key = NULL;
    CHECK(EVP_PKEY_keygen_init(gen) == 1 && EVP_PKEY_generate(gen, &key) == 1);
    EVP_PKEY_CTX_free(gen);
    OSSL_PROVIDER *provider = OSSL_PROVIDER_load(first, "default");
    CHECK(provider && EVP_PKEY_get0_provider(key) == provider);
    CHECK(OSSL_PROVIDER_unload(provider));

    EVP_PKEY *peer = EVP_PKEY_Q_keygen(second, NULL, "X25519");
    CHECK(peer);
    EVP_PKEY_CTX *left = EVP_PKEY_CTX_new_from_pkey(second, key, "");
    EVP_PKEY_CTX *right = EVP_PKEY_CTX_new_from_pkey(first, peer, NULL);
    EVP_PKEY_CTX *builtin = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    CHECK(left && EVP_PKEY_CTX_get0_libctx(left) == second);
    CHECK(right && EVP_PKEY_CTX_get0_libctx(right) == first);
    CHECK(builtin && !EVP_PKEY_CTX_get0_libctx(builtin));
    EVP_PKEY_CTX_free(builtin);
    CHECK(EVP_PKEY_derive_init(left) == 1 && EVP_PKEY_derive_set_peer(left, peer) == 1);
    CHECK(EVP_PKEY_derive_init(right) == 1 && EVP_PKEY_derive_set_peer(right, key) == 1);
    ERR_clear_error();
    CHECK(!EVP_PKEY_CTX_new_from_name(first, "missing-key", NULL) && ERR_get_error());
    ERR_clear_error();
    CHECK(!EVP_PKEY_CTX_new_from_name(first, "X25519", "provider=missing") && ERR_get_error());
    ERR_clear_error();
    CHECK(!EVP_PKEY_Q_keygen(second, "provider=missing", "X25519") && ERR_get_error());
    ERR_clear_error();
#if defined(BHASH_OPENSSL_EVP_H) && !defined(BHASH_REFERENCE)
    // OpenSSL can defer property selection until the operation is initialized.
    CHECK(!EVP_PKEY_CTX_new_from_pkey(second, key, "provider=missing") && ERR_get_error());
    ERR_clear_error();
    CHECK(!EVP_PKEY_CTX_new_from_pkey(first, NULL, NULL) && ERR_get_error());
    ERR_clear_error();
#endif
    EVP_PKEY_free(key);
    EVP_PKEY_free(peer);
    unsigned char a[32], b[32];
    size_t a_len = sizeof(a), b_len = sizeof(b);
    CHECK(EVP_PKEY_derive(left, a, &a_len) == 1 && a_len == sizeof(a));
    CHECK(EVP_PKEY_derive(right, b, &b_len) == 1 && b_len == sizeof(b));
    CHECK(!memcmp(a, b, sizeof(a)));
    EVP_PKEY_CTX_free(left);
    EVP_PKEY_CTX_free(right);
    puts("EVP public key contexts passed");
}

static void check_lifetime(OSSL_LIB_CTX *ctx, FILE *file, int write) {
    EVP_MD *md = EVP_MD_fetch(ctx, "SHA256", NULL);
    EVP_MD_CTX *active = EVP_MD_CTX_new();
    CHECK(active && md && EVP_MD_up_ref(md));
    EVP_MD_free(md);
    CHECK(EVP_DigestInit_ex2(active, md, NULL));
    EVP_MD_free(md);
    CHECK(EVP_DigestUpdate(active, message, 5));
    EVP_MD_CTX *copy = EVP_MD_CTX_dup(active);
    CHECK(copy);
    EVP_MD *retained = EVP_MD_CTX_get1_md(active);
    CHECK(retained && EVP_MD_is_a(retained, "SHA-256"));
    CHECK(EVP_MD_CTX_reset(active));
    EVP_MD_CTX_free(active);

    unsigned char digest[32], expected[32];
    unsigned int length = 0;
    CHECK(EVP_DigestUpdate(copy, message + 5, sizeof(message) - 5));
    CHECK(EVP_DigestFinal_ex(copy, digest, &length) && length == sizeof(digest));
    CHECK(EVP_DigestInit_ex(copy, NULL, NULL));
    CHECK(EVP_DigestUpdate(copy, message, sizeof(message)));
    CHECK(EVP_DigestFinal_ex(copy, expected, &length) && !memcmp(digest, expected, sizeof(digest)));
    EVP_MD_CTX_free(copy);
    CHECK(EVP_Digest(message, sizeof(message), expected, &length, retained, NULL));
    CHECK(length == sizeof(digest) && !memcmp(digest, expected, sizeof(digest)));
    EVP_MD_free(retained);

    compare_output(file, write, digest, sizeof(digest));
    if (!write) CHECK(fgetc(file) == EOF && !ferror(file));
}

int main(int argc, char **argv) {
    CHECK(argc == 3);
    int write = !strcmp(argv[1], "generate");
    CHECK(write || !strcmp(argv[1], "verify"));
    FILE *file = NULL;
#ifdef _WIN32
    CHECK(fopen_s(&file, argv[2], write ? "wb" : "rb") == 0);
#else
    file = fopen(argv[2], write ? "wb" : "rb");
#endif
    CHECK(file);
    OSSL_LIB_CTX_free(NULL);
    OSSL_LIB_CTX *first = OSSL_LIB_CTX_new(), *second = OSSL_LIB_CTX_new();
    CHECK(first && second && first != second);
    EVP_MD *a = EVP_MD_fetch(first, "SHA-256", NULL);
    EVP_MD *b = EVP_MD_fetch(second, "SHA256", NULL);
    CHECK(a && b && a != b);
    CHECK(OSSL_PROVIDER_available(first, "default") && OSSL_PROVIDER_available(second, "default"));
    EVP_MD_free(a);
    ERR_clear_error();
    CHECK(!EVP_MD_fetch(first, "missing-digest", NULL) && ERR_get_error());
    ERR_clear_error();
    CHECK(!EVP_MD_fetch(first, "SHA256", "provider=missing") && ERR_get_error());
    ERR_clear_error();
    check_providers(file, write);
    check_provider_owners(first, second);
    check_properties(first, second);
    check_methods(first);
    check_key_contexts(first, second);
    check_signature_contexts(first, second);
    check_fetch_errors(first);
    check_ciphers(first, second, file, write);
    check_mac(first, second, file, write);
    check_kdf(first, second, file, write, "HKDF");
    check_kdf(first, second, file, write, "pbkdf2");
    puts("EVP cipher, MAC and KDF contexts passed");
    OSSL_LIB_CTX_free(first);
    CHECK(EVP_MD_is_a(b, "SHA2-256"));
    EVP_MD_free(b);
    check_lifetime(second, file, write);
    OSSL_LIB_CTX_free(second);
    CHECK(fclose(file) == 0);
    printf("EVP library contexts %s passed\n", argv[1]);
    return 0;
}
