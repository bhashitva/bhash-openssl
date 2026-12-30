#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <openssl/x509.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(test) do { if (!(test)) { \
    fprintf(stderr, "%s EVP line %d: %s\n", KEY_ALGORITHM, __LINE__, #test); \
    unsigned long error; \
    while ((error = ERR_get_error()) != 0) fprintf(stderr, "%s EVP %s\n", KEY_ALGORITHM, ERR_error_string(error, NULL)); \
    exit(EXIT_FAILURE); \
} } while (0)

static size_t exchange(const char *peer, const char *name, unsigned char *data, size_t size, int write) {
    char path[128];
    int n = snprintf(path, sizeof(path), "%s-%s-%s.bin", peer, KEY_ALGORITHM, name);
    CHECK(n > 0 && (size_t)n < sizeof(path));
    FILE *file = NULL;
#ifdef _WIN32
    CHECK(fopen_s(&file, path, write ? "wb" : "rb") == 0);
#else
    file = fopen(path, write ? "wb" : "rb");
#endif
    CHECK(file);
    size_t length = write ? fwrite(data, 1, size, file) : fread(data, 1, size, file);
    CHECK(length && !ferror(file) && (write ? length == size : feof(file)));
    CHECK(fclose(file) == 0);
    return length;
}

static void check_key(EVP_PKEY *key, int private_key) {
    CHECK(key && EVP_PKEY_is_a(key, KEY_ALGORITHM) && EVP_PKEY_get_size(key) == KEY_SIZE);
    size_t length = 0;
    CHECK(EVP_PKEY_get_raw_public_key(key, NULL, &length) == 1 && length == 32);
    if (private_key) CHECK(EVP_PKEY_get_raw_private_key(key, NULL, &length) == 1 && length == 32);
    else {
        CHECK(EVP_PKEY_get_raw_private_key(key, NULL, &length) <= 0);
        ERR_clear_error();
    }
}

static void export_key(const char *peer, EVP_PKEY *key) {
    unsigned char data[64];
    size_t length = sizeof(data);
    CHECK(EVP_PKEY_get_raw_private_key(key, data, &length) == 1 && length == 32);
    exchange(peer, "seed", data, length, 1);
    length = sizeof(data);
    CHECK(EVP_PKEY_get_raw_public_key(key, data, &length) == 1 && length == 32);
    exchange(peer, "point", data, length, 1);
    unsigned char *cursor = data;
    CHECK(i2d_PrivateKey(key, NULL) == 48 && i2d_PrivateKey(key, &cursor) == 48 && cursor == data + 48);
    exchange(peer, "pkcs8", data, 48, 1);
    cursor = data;
    CHECK(i2d_PUBKEY(key, NULL) == 44 && i2d_PUBKEY(key, &cursor) == 44 && cursor == data + 44);
    exchange(peer, "spki", data, 44, 1);
}

static void check_imports(OSSL_LIB_CTX *libctx, const char *peer, EVP_PKEY **private_key, EVP_PKEY **public_key) {
    unsigned char data[65], seed[33], point[33], actual[48];
    CHECK(exchange(peer, "seed", seed, sizeof(seed), 0) == 32);
    CHECK(exchange(peer, "point", point, sizeof(point), 0) == 32);
    *private_key = EVP_PKEY_new_raw_private_key_ex(libctx, KEY_ALGORITHM, "provider=default", seed, 32);
    *public_key = EVP_PKEY_new_raw_public_key_ex(libctx, KEY_ALGORITHM, "provider=default", point, 32);
    check_key(*private_key, 1);
    check_key(*public_key, 0);
    OSSL_PROVIDER *provider = OSSL_PROVIDER_load(libctx, "default");
    CHECK(provider && EVP_PKEY_get0_provider(*private_key) == provider);
    CHECK(EVP_PKEY_get0_provider(*public_key) == provider);
    CHECK(OSSL_PROVIDER_unload(provider));

    // Compare the imported keys with the peer's raw and DER exports.
    size_t length = sizeof(actual);
    CHECK(EVP_PKEY_get_raw_private_key(*private_key, actual, &length) == 1 && length == 32);
    CHECK(!memcmp(actual, seed, length));
    length = sizeof(actual);
    CHECK(EVP_PKEY_get_raw_public_key(*private_key, actual, &length) == 1 && length == 32);
    CHECK(!memcmp(actual, point, length));
    length = sizeof(actual);
    CHECK(EVP_PKEY_get_raw_public_key(*public_key, actual, &length) == 1 && length == 32);
    CHECK(!memcmp(actual, point, length));

    CHECK(exchange(peer, "pkcs8", data, sizeof(data), 0) == 48);
    unsigned char *out = actual;
    CHECK(i2d_PrivateKey(*private_key, &out) == 48 && !memcmp(actual, data, 48));
    const unsigned char *cursor = data;
    EVP_PKEY *decoded = d2i_AutoPrivateKey(NULL, &cursor, 48);
    CHECK(cursor == data + 48);
    check_key(decoded, 1);
    length = sizeof(actual);
    CHECK(EVP_PKEY_get_raw_private_key(decoded, actual, &length) == 1 && !memcmp(actual, seed, 32));
    EVP_PKEY_free(decoded);
    CHECK(exchange(peer, "spki", data, sizeof(data), 0) == 44);
    out = actual;
    CHECK(i2d_PUBKEY(*public_key, &out) == 44 && !memcmp(actual, data, 44));
    cursor = data;
    decoded = d2i_PUBKEY(NULL, &cursor, 44);
    CHECK(cursor == data + 44);
    check_key(decoded, 0);
    length = sizeof(actual);
    CHECK(EVP_PKEY_get_raw_public_key(decoded, actual, &length) == 1 && !memcmp(actual, point, 32));
    EVP_PKEY_free(decoded);

    EVP_PKEY *raw = EVP_PKEY_new_raw_private_key_ex(NULL, KEY_ALGORITHM, NULL, seed, 32);
    check_key(raw, 1);
    EVP_PKEY_free(raw);
    raw = EVP_PKEY_new_raw_public_key_ex(NULL, KEY_ALGORITHM, NULL, point, 32);
    check_key(raw, 0);
    EVP_PKEY_free(raw);
    raw = EVP_PKEY_new_raw_public_key(KEY_TYPE, NULL, point, 32);
    check_key(raw, 0);
    EVP_PKEY_free(raw);
    CHECK(!EVP_PKEY_new_raw_private_key(KEY_TYPE, NULL, seed, 31));
    ERR_clear_error();
    CHECK(!EVP_PKEY_new_raw_private_key_ex(libctx, KEY_ALGORITHM, NULL, seed, 31) && ERR_get_error());
    ERR_clear_error();
    CHECK(!EVP_PKEY_new_raw_public_key_ex(libctx, KEY_ALGORITHM, NULL, point, 33) && ERR_get_error());
    ERR_clear_error();
    CHECK(!EVP_PKEY_new_raw_private_key_ex(libctx, KEY_ALGORITHM, "provider=missing", seed, 32) && ERR_get_error());
    ERR_clear_error();
    CHECK(!EVP_PKEY_new_raw_public_key_ex(libctx, KEY_ALGORITHM, "provider=missing", point, 32) && ERR_get_error());
    ERR_clear_error();
    CHECK(!EVP_PKEY_new_raw_public_key_ex(libctx, "missing-key", NULL, point, 32) && ERR_get_error());
    ERR_clear_error();
#if defined(BHASH_OPENSSL_EVP_H) && !defined(BHASH_REFERENCE)
    CHECK(!EVP_PKEY_new_raw_private_key_ex(libctx, KEY_ALGORITHM, NULL, NULL, 32) && ERR_get_error());
    ERR_clear_error();
    CHECK(!EVP_PKEY_new_raw_public_key_ex(libctx, KEY_ALGORITHM, NULL, NULL, 32) && ERR_get_error());
    ERR_clear_error();

    OSSL_LIB_CTX *temporary = OSSL_LIB_CTX_new();
    CHECK(temporary);
    raw = EVP_PKEY_new_raw_private_key_ex(temporary, KEY_ALGORITHM, NULL, seed, 32);
    CHECK(raw && EVP_PKEY_up_ref(raw));
    OSSL_LIB_CTX_free(temporary);
    EVP_PKEY_free(raw);
    check_key(raw, 1);
    EVP_PKEY_free(raw);
#endif

    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, seed, 32),
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, point, 32),
        OSSL_PARAM_END
    };
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(libctx, KEY_ALGORITHM, NULL);
    CHECK(ctx && EVP_PKEY_fromdata_init(ctx) == 1);
    raw = NULL;
    CHECK(EVP_PKEY_fromdata(ctx, &raw, EVP_PKEY_KEYPAIR, params) == 1);
    CHECK(EVP_PKEY_get0_provider(raw) == EVP_PKEY_get0_provider(*public_key));
    check_key(raw, 1);
    CHECK(EVP_PKEY_get_raw_public_key(raw, actual, &length) == 1 && !memcmp(actual, point, 32));
    EVP_PKEY_free(raw);
    EVP_PKEY_CTX_free(ctx);
    printf("EVP %s raw key imports from %s passed\n", KEY_ALGORITHM, peer);
}

static EVP_PKEY *generate_key(OSSL_LIB_CTX *libctx, const char *peer) {
    EVP_PKEY *private_key = NULL;
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(libctx, KEY_ALGORITHM, NULL);
    CHECK(ctx && EVP_PKEY_keygen_init(ctx) == 1 && EVP_PKEY_generate(ctx, &private_key) == 1);
    EVP_PKEY_CTX_free(ctx);
    check_key(private_key, 1);
    export_key(peer, private_key);
    EVP_PKEY *quick = EVP_PKEY_Q_keygen(libctx, NULL, KEY_ALGORITHM);
    check_key(quick, 1);
    EVP_PKEY_free(quick);
    return private_key;
}
