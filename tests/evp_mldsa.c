#include "evp_pq.h"

struct variant {
    const char *name;
    size_t pub, priv, sig;
};

static unsigned char message[16387], context[255];

static void sign_message(const struct variant *v, EVP_PKEY *key, unsigned char *sig) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(libctx, key, NULL);
    EVP_SIGNATURE *algo = EVP_SIGNATURE_fetch(libctx, v->name, NULL);
    OSSL_PARAM params[] = {OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                                            context, sizeof(context)), OSSL_PARAM_construct_end()};
    CHECK(algo && EVP_SIGNATURE_is_a(algo, v->name));
    CHECK(ctx && EVP_PKEY_sign_message_init(ctx, algo, params) > 0);
    EVP_SIGNATURE_free(algo);
    size_t length = 0;
    CHECK(EVP_PKEY_sign(ctx, NULL, &length, message, sizeof(message)) > 0 && length == v->sig);
    CHECK(EVP_PKEY_sign(ctx, sig, &length, message, sizeof(message)) > 0 && length == v->sig);
    EVP_PKEY_CTX_free(ctx);
}

static void verify_message(const struct variant *v, EVP_PKEY *key, unsigned char *sig) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(libctx, key, NULL);
    EVP_SIGNATURE *algo = EVP_SIGNATURE_fetch(libctx, v->name, NULL);
    OSSL_PARAM params[] = {OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING,
                                                            context, sizeof(context)), OSSL_PARAM_construct_end()};
    CHECK(ctx && algo && EVP_PKEY_verify_message_init(ctx, algo, params) > 0);
    CHECK(EVP_PKEY_verify(ctx, sig, v->sig, message, sizeof(message)) == 1);
    CHECK(EVP_PKEY_verify(ctx, sig, v->sig, message, sizeof(message) - 1) == 0);
    CHECK(EVP_PKEY_verify(ctx, sig, v->sig - 1, message, sizeof(message)) <= 0);
    sig[0] ^= 1;
    CHECK(EVP_PKEY_verify(ctx, sig, v->sig, message, sizeof(message)) == 0);
    sig[0] ^= 1;
    CHECK(EVP_PKEY_verify_message_init(ctx, algo, NULL) > 0);
    EVP_SIGNATURE_free(algo);
    CHECK(EVP_PKEY_verify(ctx, sig, v->sig, message, sizeof(message)) == 0);
    EVP_PKEY_CTX_free(ctx);
}

static void sign_empty(const struct variant *v, EVP_PKEY *key, unsigned char *sig) {
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    CHECK(md && EVP_DigestSignInit(md, NULL, NULL, NULL, key) > 0);
    size_t length = 0;
    CHECK(EVP_DigestSign(md, NULL, &length, message, 0) > 0 && length == v->sig);
    CHECK(EVP_DigestSign(md, sig, &length, message, 0) > 0 && length == v->sig);
    EVP_MD_CTX_free(md);
}

static void verify_empty(const struct variant *v, EVP_PKEY *key, unsigned char *sig) {
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    CHECK(md && EVP_DigestVerifyInit_ex(md, NULL, NULL, NULL, NULL, key, NULL) > 0);
    CHECK(EVP_DigestVerify(md, sig, v->sig, message, 0) == 1);
    EVP_MD_CTX_free(md);
}

#if defined(BHASH_OPENSSL_EVP_H) && !defined(BHASH_REFERENCE)
static void rejection_tests(const struct variant *v, EVP_PKEY *key, unsigned char *pub, unsigned char *priv) {
    EVP_PKEY *public_key = import_key(v->name, EVP_PKEY_PUBLIC_KEY, OSSL_PKEY_PARAM_PUB_KEY, pub, v->pub);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(public_key, NULL);
    EVP_PKEY_free(public_key);
    CHECK(ctx && EVP_PKEY_sign_init(ctx) <= 0 && EVP_PKEY_encapsulate_init(ctx, NULL) <= 0);
    EVP_PKEY_CTX_free(ctx);
    ctx = EVP_PKEY_CTX_new(key, NULL);
    CHECK(ctx && EVP_PKEY_sign_init(ctx) > 0);
    unsigned char sig[4627];
    size_t length = v->sig - 1;
    CHECK(EVP_PKEY_sign(ctx, sig, &length, message, sizeof(message)) <= 0);
    OSSL_PARAM params[] = {OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, message, 256),
                           OSSL_PARAM_construct_end()};
    CHECK(EVP_PKEY_CTX_set_params(ctx, params) <= 0);
    length = sizeof(sig);
    CHECK(EVP_PKEY_sign(ctx, sig, &length, NULL, 0) > 0 && length == v->sig);
    CHECK(EVP_PKEY_verify_init(ctx) > 0 && EVP_PKEY_verify(ctx, sig, length, NULL, 0) == 1);
    EVP_PKEY_CTX_free(ctx);
    ctx = EVP_PKEY_CTX_new_from_name(libctx, v->name, NULL);
    CHECK(ctx && EVP_PKEY_fromdata_init(ctx) > 0);
    EVP_PKEY *invalid = NULL;
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, priv, v->priv);
    priv[64] ^= 1;
    CHECK(EVP_PKEY_fromdata(ctx, &invalid, EVP_PKEY_KEYPAIR, params) <= 0 && !invalid);
    priv[64] ^= 1;
    priv[128] = 0xff;
    CHECK(EVP_PKEY_fromdata(ctx, &invalid, EVP_PKEY_KEYPAIR, params) <= 0 && !invalid);
    EVP_PKEY_CTX_free(ctx);
    ERR_clear_error();
}
#endif

static void generate(const struct variant *v, const char *prefix) {
    unsigned char seed[32], pub[2592], priv[4896], sig[4627];
    EVP_PKEY *key = EVP_PKEY_Q_keygen(libctx, NULL, v->name);
    CHECK(key && EVP_PKEY_is_a(key, v->name) && EVP_PKEY_get_size(key) == (int)v->sig);
    extract(key, OSSL_PKEY_PARAM_ML_DSA_SEED, seed, sizeof(seed));
    extract(key, OSSL_PKEY_PARAM_PUB_KEY, pub, v->pub);
    extract(key, OSSL_PKEY_PARAM_PRIV_KEY, priv, v->priv);
    fixture(prefix, v->name, "seed", seed, sizeof(seed), 1);
    fixture(prefix, v->name, "pub", pub, v->pub, 1);
    fixture(prefix, v->name, "priv", priv, v->priv, 1);
    sign_message(v, key, sig);
    fixture(prefix, v->name, "sig", sig, v->sig, 1);
    sign_empty(v, key, sig);
    fixture(prefix, v->name, "empty", sig, v->sig, 1);
#if defined(BHASH_OPENSSL_EVP_H) && !defined(BHASH_REFERENCE)
    rejection_tests(v, key, pub, priv);
#endif
    EVP_PKEY_free(key);
}

static void verify(const struct variant *v, const char *peer) {
    unsigned char seed[32], pub[2592], priv[4896], actual[4896], sig[4627];
    fixture(peer, v->name, "seed", seed, sizeof(seed), 0);
    fixture(peer, v->name, "pub", pub, v->pub, 0);
    fixture(peer, v->name, "priv", priv, v->priv, 0);
    fixture(peer, v->name, "sig", sig, v->sig, 0);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(libctx, v->name, NULL);
    OSSL_PARAM params[] = {OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED, seed, sizeof(seed)),
                           OSSL_PARAM_construct_end()};
    EVP_PKEY *key = NULL;
    CHECK(ctx && EVP_PKEY_keygen_init(ctx) > 0 && EVP_PKEY_CTX_set_params(ctx, params) > 0);
    CHECK(EVP_PKEY_generate(ctx, &key) > 0 && key);
    EVP_PKEY_CTX_free(ctx);
    extract(key, OSSL_PKEY_PARAM_PUB_KEY, actual, v->pub);
    CHECK(!memcmp(pub, actual, v->pub));
    extract(key, OSSL_PKEY_PARAM_PRIV_KEY, actual, v->priv);
    CHECK(!memcmp(priv, actual, v->priv));
    EVP_PKEY_free(key);
    key = import_key(v->name, EVP_PKEY_PUBLIC_KEY, OSSL_PKEY_PARAM_PUB_KEY, pub, v->pub);
    verify_message(v, key, sig);
    fixture(peer, v->name, "empty", sig, v->sig, 0);
    verify_empty(v, key, sig);
    EVP_PKEY_free(key);
    key = import_key(v->name, EVP_PKEY_KEYPAIR, OSSL_PKEY_PARAM_PRIV_KEY, priv, v->priv);
    extract(key, OSSL_PKEY_PARAM_PUB_KEY, actual, v->pub);
    CHECK(!memcmp(pub, actual, v->pub));
    verify_empty(v, key, sig);
    EVP_PKEY_free(key);
    key = import_key(v->name, EVP_PKEY_KEYPAIR, OSSL_PKEY_PARAM_ML_DSA_SEED, seed, sizeof(seed));
    verify_empty(v, key, sig);
    EVP_PKEY_free(key);
    printf("%s EVP key generation, signing and verification with %s passed\n", v->name, peer);
}

int main(int argc, char **argv) {
    libctx = OSSL_LIB_CTX_new();
    CHECK(libctx);
    static const struct variant variants[] = {
        {"ML-DSA-44", 1312, 2560, 2420}, {"ML-DSA-65", 1952, 4032, 3309}, {"ML-DSA-87", 2592, 4896, 4627}
    };
    CHECK(argc == 3);
    for (size_t i = 0; i < sizeof(message); i++) message[i] = (unsigned char)i;
    for (size_t i = 0; i < sizeof(context); i++) context[i] = (unsigned char)(255 - i);
    for (size_t i = 0; i < sizeof(variants)/sizeof(variants[0]); i++) {
        if (!strcmp(argv[1], "generate")) generate(&variants[i], argv[2]);
        else if (!strcmp(argv[1], "verify")) verify(&variants[i], argv[2]);
        else {
            OSSL_LIB_CTX_free(libctx);
            return 1;
        }
    }
    OSSL_LIB_CTX_free(libctx);
    return 0;
}
