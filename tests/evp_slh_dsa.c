#include "evp_pq.h"

static const char name[] = "SLH-DSA-SHA2-128s";
enum { SEED_SIZE = 48, PUBLIC_SIZE = 32, PRIVATE_SIZE = 64, SIGNATURE_SIZE = 7856 };
static unsigned char message[16387], context[255];

static EVP_PKEY *seeded_key(void) {
    unsigned char seed[SEED_SIZE];
    for (size_t i = 0; i < sizeof(seed); i++) seed[i] = (unsigned char)i;
    OSSL_PARAM params[] = {OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_SLH_DSA_SEED, seed, sizeof(seed)),
                           OSSL_PARAM_construct_end()};
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(NULL, name, NULL);
    EVP_PKEY *key = NULL;
    CHECK(ctx && EVP_PKEY_keygen_init(ctx) > 0);
    CHECK(EVP_PKEY_CTX_set_params(ctx, params) > 0 && EVP_PKEY_generate(ctx, &key) > 0);
    EVP_PKEY_CTX_free(ctx);
    CHECK(key && EVP_PKEY_is_a(key, name) && EVP_PKEY_get_size(key) == SIGNATURE_SIZE);
    CHECK(EVP_PKEY_is_a(key, "slh-dsa-sha2-128S"));
    return key;
}

static void sign_message(EVP_PKEY *key, unsigned char *sig) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    EVP_SIGNATURE *algo = EVP_SIGNATURE_fetch(NULL, name, NULL);
    int deterministic = 1;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, context, sizeof(context)),
        OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &deterministic),
        OSSL_PARAM_construct_end()
    };
    CHECK(ctx && algo && EVP_PKEY_sign_message_init(ctx, algo, params) > 0);
    EVP_SIGNATURE_free(algo);
    size_t n = 0;
    CHECK(EVP_PKEY_sign(ctx, NULL, &n, message, sizeof(message)) > 0 && n == SIGNATURE_SIZE);
#if defined(BHASH_OPENSSL_EVP_H) && !defined(BHASH_REFERENCE)
    n--;
    CHECK(EVP_PKEY_sign(ctx, sig, &n, message, sizeof(message)) <= 0);
    n = SIGNATURE_SIZE;
    ERR_clear_error();
#endif
    CHECK(EVP_PKEY_sign(ctx, sig, &n, message, sizeof(message)) > 0 && n == SIGNATURE_SIZE);
    EVP_PKEY_CTX_free(ctx);
}

static void verify_message(EVP_PKEY *key, unsigned char *sig) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(NULL, key, NULL);
    EVP_SIGNATURE *algo = EVP_SIGNATURE_fetch(NULL, name, NULL);
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, context, sizeof(context)),
        OSSL_PARAM_construct_end()
    };
    CHECK(ctx && algo && EVP_PKEY_verify_message_init(ctx, algo, params) > 0);
    CHECK(EVP_PKEY_verify(ctx, sig, SIGNATURE_SIZE, message, sizeof(message)) == 1);
    CHECK(EVP_PKEY_verify(ctx, sig, SIGNATURE_SIZE - 1, message, sizeof(message)) <= 0);
    CHECK(EVP_PKEY_verify(ctx, sig, SIGNATURE_SIZE, message, sizeof(message) - 1) == 0);
    sig[SIGNATURE_SIZE - 1] ^= 1;
    CHECK(EVP_PKEY_verify(ctx, sig, SIGNATURE_SIZE, message, sizeof(message)) == 0);
    sig[SIGNATURE_SIZE - 1] ^= 1;
    CHECK(EVP_PKEY_verify_message_init(ctx, algo, NULL) > 0);
    CHECK(EVP_PKEY_verify(ctx, sig, SIGNATURE_SIZE, message, sizeof(message)) == 0);
    EVP_SIGNATURE_free(algo);
    EVP_PKEY_CTX_free(ctx);
}

#if defined(BHASH_OPENSSL_EVP_H) && !defined(BHASH_REFERENCE)
static void rejection_tests(EVP_PKEY *public_key, unsigned char *priv) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(public_key, NULL);
    CHECK(ctx && EVP_PKEY_sign_init(ctx) <= 0 && EVP_PKEY_encapsulate_init(ctx, NULL) <= 0);
    CHECK(EVP_PKEY_verify_init(ctx) > 0);
    OSSL_PARAM params[] = {OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, message, 256),
                           OSSL_PARAM_construct_end()};
    CHECK(EVP_PKEY_CTX_set_params(ctx, params) <= 0);
    EVP_PKEY_CTX_free(ctx);
    ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_SLH_DSA_SHA2_128S, NULL);
    CHECK(ctx && EVP_PKEY_keygen_init(ctx) > 0);
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_SLH_DSA_SEED, priv, SEED_SIZE - 1);
    CHECK(EVP_PKEY_CTX_set_params(ctx, params) <= 0);
    CHECK(EVP_PKEY_fromdata_init(ctx) > 0);
    EVP_PKEY *invalid = NULL;
    priv[PRIVATE_SIZE - 1] ^= 1;
    params[0] = OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PRIV_KEY, priv, PRIVATE_SIZE);
    CHECK(EVP_PKEY_fromdata(ctx, &invalid, EVP_PKEY_KEYPAIR, params) <= 0 && !invalid);
    EVP_PKEY_CTX_free(ctx);
    ERR_clear_error();
}
#endif

static void generate(const char *prefix) {
    unsigned char pub[PUBLIC_SIZE], priv[PRIVATE_SIZE], sig[SIGNATURE_SIZE];
    EVP_PKEY *key = seeded_key();
    extract(key, OSSL_PKEY_PARAM_PUB_KEY, pub, sizeof(pub));
    extract(key, OSSL_PKEY_PARAM_PRIV_KEY, priv, sizeof(priv));
    CHECK(!memcmp(priv + PUBLIC_SIZE, pub, sizeof(pub)));
    fixture(prefix, name, "pub", pub, sizeof(pub), 1);
    fixture(prefix, name, "priv", priv, sizeof(priv), 1);
    sign_message(key, sig);
    fixture(prefix, name, "sig", sig, sizeof(sig), 1);
    EVP_PKEY_free(key);

    key = EVP_PKEY_Q_keygen(NULL, NULL, name);
    CHECK(key && EVP_PKEY_is_a(key, name));
    extract(key, OSSL_PKEY_PARAM_PUB_KEY, pub, sizeof(pub));
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    CHECK(md && EVP_DigestSignInit(md, NULL, NULL, NULL, key) > 0);
    size_t n = sizeof(sig);
    CHECK(EVP_DigestSign(md, sig, &n, message, 0) > 0 && n == sizeof(sig));
    EVP_MD_CTX_free(md);
    EVP_PKEY_free(key);
    fixture(prefix, name, "random-pub", pub, sizeof(pub), 1);
    fixture(prefix, name, "empty", sig, sizeof(sig), 1);
}

static void verify(const char *peer, const char *local) {
    unsigned char pub[PUBLIC_SIZE], priv[PRIVATE_SIZE], sig[SIGNATURE_SIZE], actual[SIGNATURE_SIZE];
    fixture(peer, name, "pub", pub, sizeof(pub), 0);
    fixture(peer, name, "priv", priv, sizeof(priv), 0);
    fixture(peer, name, "sig", sig, sizeof(sig), 0);
    fixture(local, name, "priv", actual, sizeof(priv), 0);
    CHECK(!memcmp(priv, actual, sizeof(priv)));
    fixture(local, name, "pub", actual, sizeof(pub), 0);
    CHECK(!memcmp(pub, actual, sizeof(pub)));
    fixture(local, name, "sig", actual, sizeof(sig), 0);
    CHECK(!memcmp(sig, actual, sizeof(sig)));
    EVP_PKEY *key = import_key(name, EVP_PKEY_KEYPAIR, OSSL_PKEY_PARAM_PRIV_KEY, priv, sizeof(priv));
    extract(key, OSSL_PKEY_PARAM_PUB_KEY, actual, sizeof(pub));
    CHECK(!memcmp(pub, actual, sizeof(pub)));
    EVP_PKEY_free(key);
    key = import_key(name, EVP_PKEY_PUBLIC_KEY, OSSL_PKEY_PARAM_PUB_KEY, pub, sizeof(pub));
    verify_message(key, sig);
#if defined(BHASH_OPENSSL_EVP_H) && !defined(BHASH_REFERENCE)
    rejection_tests(key, priv);
#endif
    EVP_PKEY_free(key);
    fixture(peer, name, "random-pub", pub, sizeof(pub), 0);
    fixture(peer, name, "empty", sig, sizeof(sig), 0);
    key = import_key(name, EVP_PKEY_PUBLIC_KEY, OSSL_PKEY_PARAM_PUB_KEY, pub, sizeof(pub));
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    CHECK(md && EVP_DigestVerifyInit(md, NULL, NULL, NULL, key) > 0);
    CHECK(EVP_DigestVerify(md, sig, sizeof(sig), message, 0) == 1);
    EVP_MD_CTX_free(md);
    EVP_PKEY_free(key);
    printf("%s EVP key generation, signing and verification with %s passed\n", name, peer);
}

int main(int argc, char **argv) {
    for (size_t i = 0; i < sizeof(message); i++) message[i] = (unsigned char)i;
    for (size_t i = 0; i < sizeof(context); i++) context[i] = (unsigned char)(255 - i);
    if (argc == 3 && !strcmp(argv[1], "generate")) generate(argv[2]);
    else if (argc == 4 && !strcmp(argv[1], "verify")) verify(argv[2], argv[3]);
    else return 1;
    return 0;
}
