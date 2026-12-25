#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/err.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void check(int ok, int line) {
    if (ok) return;
    fprintf(stderr, "ML-KEM EVP failure at line %d\n", line);
    exit(1);
}
#define CHECK(condition) check(!!(condition), __LINE__)

struct variant {
    const char *name;
    size_t pub, priv, ciphertext;
};

static void fixture(const char *prefix, const char *name, const char *part, unsigned char *data,
                    size_t size, int write) {
    char path[128];
    CHECK(snprintf(path, sizeof(path), "%s-%s-%s", prefix, name, part) > 0);
#ifdef _WIN32
    FILE *file = NULL;
    CHECK(!fopen_s(&file, path, write ? "wb" : "rb"));
#else
    FILE *file = fopen(path, write ? "wb" : "rb");
#endif
    CHECK(file);
    if (write) CHECK(fwrite(data, 1, size, file) == size);
    else CHECK(fread(data, 1, size, file) == size && fgetc(file) == EOF && !ferror(file));
    CHECK(!fclose(file));
}

static void extract(EVP_PKEY *key, const char *name, unsigned char *data, size_t size) {
    size_t actual = 0;
    CHECK(EVP_PKEY_get_octet_string_param(key, name, NULL, 0, &actual) && actual == size);
    CHECK(EVP_PKEY_get_octet_string_param(key, name, data, size, &actual) && actual == size);
}

static EVP_PKEY *import_key(const char *name, int selection, const char *param, unsigned char *data, size_t size) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, name, NULL);
    OSSL_PARAM params[] = {OSSL_PARAM_construct_octet_string(param, data, size), OSSL_PARAM_construct_end()};
    EVP_PKEY *key = NULL;
    CHECK(ctx && EVP_PKEY_fromdata_init(ctx) > 0);
    CHECK(EVP_PKEY_fromdata(ctx, &key, selection, params) > 0 && key);
    EVP_PKEY_CTX_free(ctx);
    return key;
}

static void encapsulate(const struct variant *v, EVP_PKEY *key, unsigned char *ciphertext, unsigned char *secret) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    CHECK(ctx && EVP_PKEY_encapsulate_init(ctx, NULL) > 0);
    size_t n = 0, m = 0;
    CHECK(EVP_PKEY_encapsulate(ctx, NULL, &n, NULL, &m) > 0 && n == v->ciphertext && m == 32);
    CHECK(EVP_PKEY_encapsulate(ctx, ciphertext, &n, secret, &m) > 0 && n == v->ciphertext && m == 32);
    EVP_PKEY_CTX_free(ctx);
}

static void decapsulate(const struct variant *v, EVP_PKEY *key, const unsigned char *ciphertext,
                        const unsigned char *expected) {
    unsigned char secret[32];
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    CHECK(ctx && EVP_PKEY_decapsulate_init(ctx, NULL) > 0);
    size_t n = 0;
    CHECK(EVP_PKEY_decapsulate(ctx, NULL, &n, ciphertext, v->ciphertext) > 0 && n == 32);
    CHECK(EVP_PKEY_decapsulate(ctx, secret, &n, ciphertext, v->ciphertext) > 0 && n == 32);
    CHECK(!memcmp(secret, expected, 32));
    EVP_PKEY_CTX_free(ctx);
}

static void produce(const struct variant *v, const char *prefix) {
    unsigned char seed[64], pub[1568], priv[3168], ciphertext[1568], secret[32];
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, v->name);
    CHECK(key && EVP_PKEY_is_a(key, v->name) && EVP_PKEY_get_size(key) == (int)v->ciphertext);
    extract(key, OSSL_PKEY_PARAM_ML_KEM_SEED, seed, sizeof(seed));
    extract(key, OSSL_PKEY_PARAM_PUB_KEY, pub, v->pub);
    extract(key, OSSL_PKEY_PARAM_PRIV_KEY, priv, v->priv);
    encapsulate(v, key, ciphertext, secret);
    decapsulate(v, key, ciphertext, secret);
    fixture(prefix, v->name, "seed", seed, sizeof(seed), 1);
    fixture(prefix, v->name, "pub", pub, v->pub, 1);
    fixture(prefix, v->name, "priv", priv, v->priv, 1);
    fixture(prefix, v->name, "ct", ciphertext, v->ciphertext, 1);
    fixture(prefix, v->name, "ss", secret, sizeof(secret), 1);
    EVP_PKEY_free(key);
}

static void consume(const struct variant *v, const char *prefix, const char *peer) {
    unsigned char seed[64], pub[1568], priv[3168], ciphertext[1568], secret[32], actual[3168];
    fixture(peer, v->name, "seed", seed, sizeof(seed), 0);
    fixture(peer, v->name, "pub", pub, v->pub, 0);
    fixture(peer, v->name, "priv", priv, v->priv, 0);
    fixture(peer, v->name, "ct", ciphertext, v->ciphertext, 0);
    fixture(peer, v->name, "ss", secret, sizeof(secret), 0);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, v->name, NULL);
    OSSL_PARAM params[] = {OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_KEM_SEED, seed, sizeof(seed)),
                           OSSL_PARAM_construct_end()};
    EVP_PKEY *key = NULL;
    CHECK(ctx && EVP_PKEY_keygen_init(ctx) > 0 && EVP_PKEY_CTX_set_params(ctx, params) > 0);
    CHECK(EVP_PKEY_generate(ctx, &key) > 0 && key);
    EVP_PKEY_CTX_free(ctx);
    extract(key, OSSL_PKEY_PARAM_ENCODED_PUBLIC_KEY, actual, v->pub);
    CHECK(!memcmp(pub, actual, v->pub));
    extract(key, OSSL_PKEY_PARAM_PRIV_KEY, actual, v->priv);
    CHECK(!memcmp(priv, actual, v->priv));
    decapsulate(v, key, ciphertext, secret);
    EVP_PKEY_free(key);
    key = import_key(v->name, EVP_PKEY_KEYPAIR, OSSL_PKEY_PARAM_PRIV_KEY, priv, v->priv);
    decapsulate(v, key, ciphertext, secret);
    EVP_PKEY_free(key);
    key = import_key(v->name, EVP_PKEY_PUBLIC_KEY, OSSL_PKEY_PARAM_PUB_KEY, pub, v->pub);
    encapsulate(v, key, ciphertext, secret);
    EVP_PKEY_free(key);
    fixture(prefix, v->name, "reply", ciphertext, v->ciphertext, 1);
    fixture(prefix, v->name, "reply-ss", secret, sizeof(secret), 1);
    printf("%s EVP key generation, encapsulation and decapsulation with %s passed\n", v->name, peer);
}

static void verify_reply(const struct variant *v, const char *prefix, const char *peer) {
    unsigned char seed[64], ciphertext[1568], secret[32];
    fixture(prefix, v->name, "seed", seed, sizeof(seed), 0);
    fixture(peer, v->name, "reply", ciphertext, v->ciphertext, 0);
    fixture(peer, v->name, "reply-ss", secret, sizeof(secret), 0);
    EVP_PKEY *key = import_key(v->name, EVP_PKEY_KEYPAIR, OSSL_PKEY_PARAM_ML_KEM_SEED, seed, sizeof(seed));
    decapsulate(v, key, ciphertext, secret);
    EVP_PKEY_free(key);
}

#if defined(BHASH_OPENSSL_EVP_H) && !defined(BHASH_REFERENCE)
static void rejection_tests(const struct variant *v) {
    unsigned char pub[1568], priv[3168], ciphertext[1568], secret[32], rejected[32];
    EVP_PKEY *key = EVP_PKEY_Q_keygen(NULL, NULL, v->name);
    CHECK(key);
    extract(key, OSSL_PKEY_PARAM_PUB_KEY, pub, v->pub);
    extract(key, OSSL_PKEY_PARAM_PRIV_KEY, priv, v->priv);
    EVP_PKEY *public_key = import_key(v->name, EVP_PKEY_PUBLIC_KEY, OSSL_PKEY_PARAM_PUB_KEY, pub, v->pub);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(public_key, NULL);
    EVP_PKEY_free(public_key);
    CHECK(ctx && EVP_PKEY_decapsulate_init(ctx, NULL) <= 0);
    CHECK(EVP_PKEY_encapsulate_init(ctx, NULL) > 0);
    size_t n = v->ciphertext - 1, m = sizeof(secret);
    CHECK(EVP_PKEY_encapsulate(ctx, ciphertext, &n, secret, &m) <= 0);
    n = v->ciphertext;
    m = 31;
    CHECK(EVP_PKEY_encapsulate(ctx, ciphertext, &n, secret, &m) <= 0);
    m = sizeof(secret);
    CHECK(EVP_PKEY_encapsulate(ctx, ciphertext, &n, secret, &m) > 0);
    EVP_PKEY_CTX_free(ctx);
    ctx = EVP_PKEY_CTX_new(key, NULL);
    EVP_PKEY_free(key);
    CHECK(ctx && EVP_PKEY_decapsulate_init(ctx, NULL) > 0);
    CHECK(EVP_PKEY_decapsulate(ctx, rejected, &m, ciphertext, n - 1) <= 0);
    m = 31;
    CHECK(EVP_PKEY_decapsulate(ctx, rejected, &m, ciphertext, n) <= 0);
    m = sizeof(rejected);
    ciphertext[0] ^= 1;
    CHECK(EVP_PKEY_decapsulate(ctx, rejected, &m, ciphertext, n) > 0 && m == 32);
    CHECK(memcmp(secret, rejected, 32));
    key = import_key(v->name, EVP_PKEY_KEYPAIR, OSSL_PKEY_PARAM_PRIV_KEY, priv, v->priv);
    decapsulate(v, key, ciphertext, rejected);
    EVP_PKEY_free(key);
    EVP_PKEY_CTX_free(ctx);
    ctx = EVP_PKEY_CTX_new_from_name(NULL, v->name, NULL);
    CHECK(ctx && EVP_PKEY_fromdata_init(ctx) > 0);
    EVP_PKEY *invalid = NULL;
    pub[0] = 255;
    pub[1] |= 15;
    OSSL_PARAM params[] = {OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, pub, v->pub),
                           OSSL_PARAM_construct_end()};
    CHECK(EVP_PKEY_fromdata(ctx, &invalid, EVP_PKEY_PUBLIC_KEY, params) <= 0 && !invalid);
    priv[v->priv - 64] ^= 1;
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, priv, v->priv);
    CHECK(EVP_PKEY_fromdata(ctx, &invalid, EVP_PKEY_KEYPAIR, params) <= 0 && !invalid);
    EVP_PKEY_CTX_free(ctx);
    ERR_clear_error();
}
#endif

int main(int argc, char **argv) {
    static const struct variant variants[] = {
        {"ML-KEM-512", 800, 1632, 768}, {"ML-KEM-768", 1184, 2400, 1088}, {"ML-KEM-1024", 1568, 3168, 1568}
    };
    CHECK(argc == 3 || argc == 4);
    for (size_t i = 0; i < sizeof(variants)/sizeof(variants[0]); i++) {
        const struct variant *v = &variants[i];
        if (argc == 3 && !strcmp(argv[1], "generate")) {
            produce(v, argv[2]);
#if defined(BHASH_OPENSSL_EVP_H) && !defined(BHASH_REFERENCE)
            rejection_tests(v);
#endif
        } else if (argc == 4 && !strcmp(argv[1], "exchange")) {
            consume(v, argv[2], argv[3]);
        } else if (argc == 4 && !strcmp(argv[1], "verify")) {
            verify_reply(v, argv[2], argv[3]);
        } else return 1;
    }
    return 0;
}
