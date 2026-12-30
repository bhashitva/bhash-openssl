#include "evp_pq.h"

struct variant {
    const char *name;
    const char *mixed_case;
    int id;
    size_t seed_size, public_size, private_size, signature_size;
};

enum { MAX_SEED_SIZE = 96, MAX_PUBLIC_SIZE = 64, MAX_PRIVATE_SIZE = 128, MAX_SIGNATURE_SIZE = 49856 };
static unsigned char message[16387], context[255];

static EVP_PKEY *seeded_key(const struct variant *v) {
    unsigned char seed[MAX_SEED_SIZE];
    for (size_t i = 0; i < v->seed_size; i++) seed[i] = (unsigned char)i;
    OSSL_PARAM params[] = {OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_SLH_DSA_SEED, seed, v->seed_size),
                           OSSL_PARAM_construct_end()};
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(libctx, v->name, NULL);
    EVP_PKEY *key = NULL;
    CHECK(ctx && EVP_PKEY_keygen_init(ctx) > 0);
    CHECK(EVP_PKEY_CTX_set_params(ctx, params) > 0 && EVP_PKEY_generate(ctx, &key) > 0);
    EVP_PKEY_CTX_free(ctx);
    CHECK(key && EVP_PKEY_is_a(key, v->name) && EVP_PKEY_get_size(key) == (int)v->signature_size);
#if defined(BHASH_OPENSSL_EVP_H) && !defined(BHASH_REFERENCE)
    CHECK(EVP_PKEY_get_id(key) == v->id);
#endif
    CHECK(EVP_PKEY_is_a(key, v->mixed_case));
    return key;
}

static void sign_message(const struct variant *v, EVP_PKEY *key, unsigned char *sig) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(libctx, key, NULL);
    EVP_SIGNATURE *algo = EVP_SIGNATURE_fetch(libctx, v->name, NULL);
    int deterministic = 1;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, context, sizeof(context)),
        OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &deterministic),
        OSSL_PARAM_construct_end()
    };
    CHECK(algo && EVP_SIGNATURE_is_a(algo, v->mixed_case));
    CHECK(ctx && EVP_PKEY_sign_message_init(ctx, algo, params) > 0);
    EVP_SIGNATURE_free(algo);
    size_t n = 0;
    CHECK(EVP_PKEY_sign(ctx, NULL, &n, message, sizeof(message)) > 0 && n == v->signature_size);
#if defined(BHASH_OPENSSL_EVP_H) && !defined(BHASH_REFERENCE)
    n--;
    CHECK(EVP_PKEY_sign(ctx, sig, &n, message, sizeof(message)) <= 0);
    n = v->signature_size;
    ERR_clear_error();
#endif
    CHECK(EVP_PKEY_sign(ctx, sig, &n, message, sizeof(message)) > 0 && n == v->signature_size);
    EVP_PKEY_CTX_free(ctx);
}

static void verify_message(const struct variant *v, EVP_PKEY *key, unsigned char *sig) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(libctx, key, NULL);
    EVP_SIGNATURE *algo = EVP_SIGNATURE_fetch(libctx, v->name, NULL);
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, context, sizeof(context)),
        OSSL_PARAM_construct_end()
    };
    CHECK(ctx && algo && EVP_PKEY_verify_message_init(ctx, algo, params) > 0);
    CHECK(EVP_PKEY_verify(ctx, sig, v->signature_size, message, sizeof(message)) == 1);
    CHECK(EVP_PKEY_verify(ctx, sig, v->signature_size - 1, message, sizeof(message)) <= 0);
    CHECK(EVP_PKEY_verify(ctx, sig, v->signature_size, message, sizeof(message) - 1) == 0);
    sig[v->signature_size - 1] ^= 1;
    CHECK(EVP_PKEY_verify(ctx, sig, v->signature_size, message, sizeof(message)) == 0);
    sig[v->signature_size - 1] ^= 1;
    CHECK(EVP_PKEY_verify_message_init(ctx, algo, NULL) > 0);
    CHECK(EVP_PKEY_verify(ctx, sig, v->signature_size, message, sizeof(message)) == 0);
    EVP_SIGNATURE_free(algo);
    EVP_PKEY_CTX_free(ctx);
}

#if defined(BHASH_OPENSSL_EVP_H) && !defined(BHASH_REFERENCE)
static void rejection_tests(const struct variant *v, EVP_PKEY *public_key, unsigned char *priv) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(public_key, NULL);
    CHECK(ctx && EVP_PKEY_sign_init(ctx) <= 0 && EVP_PKEY_encapsulate_init(ctx, NULL) <= 0);
    CHECK(EVP_PKEY_verify_init(ctx) > 0);
    OSSL_PARAM params[] = {OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, message, 256),
                           OSSL_PARAM_construct_end()};
    CHECK(EVP_PKEY_CTX_set_params(ctx, params) <= 0);
    EVP_PKEY_CTX_free(ctx);
    ctx = EVP_PKEY_CTX_new_id(v->id, NULL);
    CHECK(ctx && EVP_PKEY_keygen_init(ctx) > 0);
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_SLH_DSA_SEED, priv, v->seed_size - 1);
    CHECK(EVP_PKEY_CTX_set_params(ctx, params) <= 0);
    CHECK(EVP_PKEY_fromdata_init(ctx) > 0);
    EVP_PKEY *invalid = NULL;
    priv[v->private_size - 1] ^= 1;
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, priv, v->private_size);
    CHECK(EVP_PKEY_fromdata(ctx, &invalid, EVP_PKEY_KEYPAIR, params) <= 0 && !invalid);
    EVP_PKEY_CTX_free(ctx);
    ERR_clear_error();
}
#endif

static void generate(const struct variant *v, const char *prefix) {
    unsigned char pub[MAX_PUBLIC_SIZE], priv[MAX_PRIVATE_SIZE], sig[MAX_SIGNATURE_SIZE];
    fprintf(stderr, "%s %s seeded key generation\n", prefix, v->name);
    EVP_PKEY *key = seeded_key(v);
    extract(key, OSSL_PKEY_PARAM_PUB_KEY, pub, v->public_size);
    extract(key, OSSL_PKEY_PARAM_PRIV_KEY, priv, v->private_size);
    CHECK(!memcmp(priv + v->public_size, pub, v->public_size));
    fixture(prefix, v->name, "pub", pub, v->public_size, 1);
    fixture(prefix, v->name, "priv", priv, v->private_size, 1);
    fprintf(stderr, "%s %s deterministic signing\n", prefix, v->name);
    sign_message(v, key, sig);
    fixture(prefix, v->name, "sig", sig, v->signature_size, 1);
    EVP_PKEY_free(key);

    fprintf(stderr, "%s %s random key generation\n", prefix, v->name);
    key = EVP_PKEY_Q_keygen(libctx, NULL, v->name);
    CHECK(key && EVP_PKEY_is_a(key, v->name));
    extract(key, OSSL_PKEY_PARAM_PUB_KEY, pub, v->public_size);
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    CHECK(md && EVP_DigestSignInit(md, NULL, NULL, NULL, key) > 0);
    size_t n = v->signature_size;
    fprintf(stderr, "%s %s randomized signing\n", prefix, v->name);
    CHECK(EVP_DigestSign(md, sig, &n, message, 0) > 0 && n == v->signature_size);
    EVP_MD_CTX_free(md);
    EVP_PKEY_free(key);
    fixture(prefix, v->name, "random-pub", pub, v->public_size, 1);
    fixture(prefix, v->name, "empty", sig, v->signature_size, 1);
}

static void verify(const struct variant *v, const char *peer, const char *local) {
    unsigned char pub[MAX_PUBLIC_SIZE], priv[MAX_PRIVATE_SIZE], sig[MAX_SIGNATURE_SIZE], actual[MAX_SIGNATURE_SIZE];
    fixture(peer, v->name, "pub", pub, v->public_size, 0);
    fixture(peer, v->name, "priv", priv, v->private_size, 0);
    fixture(peer, v->name, "sig", sig, v->signature_size, 0);
    fixture(local, v->name, "priv", actual, v->private_size, 0);
    CHECK(!memcmp(priv, actual, v->private_size));
    fixture(local, v->name, "pub", actual, v->public_size, 0);
    CHECK(!memcmp(pub, actual, v->public_size));
    fixture(local, v->name, "sig", actual, v->signature_size, 0);
    CHECK(!memcmp(sig, actual, v->signature_size));
    EVP_PKEY *key = import_key(v->name, EVP_PKEY_KEYPAIR, OSSL_PKEY_PARAM_PRIV_KEY, priv, v->private_size);
    extract(key, OSSL_PKEY_PARAM_PUB_KEY, actual, v->public_size);
    CHECK(!memcmp(pub, actual, v->public_size));
    EVP_PKEY_free(key);
    key = import_key(v->name, EVP_PKEY_PUBLIC_KEY, OSSL_PKEY_PARAM_PUB_KEY, pub, v->public_size);
    verify_message(v, key, sig);
#if defined(BHASH_OPENSSL_EVP_H) && !defined(BHASH_REFERENCE)
    rejection_tests(v, key, priv);
#endif
    EVP_PKEY_free(key);
    fixture(peer, v->name, "random-pub", pub, v->public_size, 0);
    fixture(peer, v->name, "empty", sig, v->signature_size, 0);
    key = import_key(v->name, EVP_PKEY_PUBLIC_KEY, OSSL_PKEY_PARAM_PUB_KEY, pub, v->public_size);
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    CHECK(md && EVP_DigestVerifyInit(md, NULL, NULL, NULL, key) > 0);
    CHECK(EVP_DigestVerify(md, sig, v->signature_size, message, 0) == 1);
    EVP_MD_CTX_free(md);
    EVP_PKEY_free(key);
    printf("%s EVP key generation, signing and verification with %s passed\n", v->name, peer);
}

int main(int argc, char **argv) {
    libctx = OSSL_LIB_CTX_new();
    CHECK(libctx);
    for (size_t i = 0; i < sizeof(message); i++) message[i] = (unsigned char)i;
    for (size_t i = 0; i < sizeof(context); i++) context[i] = (unsigned char)(255 - i);
    static const struct variant variants[] = {
        {"SLH-DSA-SHA2-128s", "slh-dsa-sha2-128S", EVP_PKEY_SLH_DSA_SHA2_128S, 48, 32, 64, 7856},
        {"SLH-DSA-SHA2-128f", "slh-dsa-sha2-128F", EVP_PKEY_SLH_DSA_SHA2_128F, 48, 32, 64, 17088},
        {"SLH-DSA-SHA2-192s", "slh-dsa-sha2-192S", EVP_PKEY_SLH_DSA_SHA2_192S, 72, 48, 96, 16224},
        {"SLH-DSA-SHA2-192f", "slh-dsa-sha2-192F", EVP_PKEY_SLH_DSA_SHA2_192F, 72, 48, 96, 35664},
        {"SLH-DSA-SHA2-256s", "slh-dsa-sha2-256S", EVP_PKEY_SLH_DSA_SHA2_256S, 96, 64, 128, 29792},
        {"SLH-DSA-SHA2-256f", "slh-dsa-sha2-256F", EVP_PKEY_SLH_DSA_SHA2_256F, 96, 64, 128, 49856},
        {"SLH-DSA-SHAKE-128s", "slh-dsa-shake-128S", EVP_PKEY_SLH_DSA_SHAKE_128S, 48, 32, 64, 7856},
        {"SLH-DSA-SHAKE-128f", "slh-dsa-shake-128F", EVP_PKEY_SLH_DSA_SHAKE_128F, 48, 32, 64, 17088},
        {"SLH-DSA-SHAKE-192s", "slh-dsa-shake-192S", EVP_PKEY_SLH_DSA_SHAKE_192S, 72, 48, 96, 16224},
        {"SLH-DSA-SHAKE-192f", "slh-dsa-shake-192F", EVP_PKEY_SLH_DSA_SHAKE_192F, 72, 48, 96, 35664},
        {"SLH-DSA-SHAKE-256s", "slh-dsa-shake-256S", EVP_PKEY_SLH_DSA_SHAKE_256S, 96, 64, 128, 29792},
        {"SLH-DSA-SHAKE-256f", "slh-dsa-shake-256F", EVP_PKEY_SLH_DSA_SHAKE_256F, 96, 64, 128, 49856}
    };
    for (size_t i = 0; i < sizeof(variants)/sizeof(variants[0]); i++) {
        if (argc == 3 && !strcmp(argv[1], "generate")) generate(&variants[i], argv[2]);
        else if (argc == 4 && !strcmp(argv[1], "verify")) verify(&variants[i], argv[2], argv[3]);
        else {
            OSSL_LIB_CTX_free(libctx);
            return 1;
        }
    }
    OSSL_LIB_CTX_free(libctx);
    return 0;
}
