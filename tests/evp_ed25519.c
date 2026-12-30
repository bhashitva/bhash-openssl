#define KEY_ALGORITHM "ED25519"
#define KEY_TYPE EVP_PKEY_ED25519
#define KEY_SIZE 64
#include "evp_25519.h"

static void sign_message(EVP_PKEY *key, const unsigned char *message, size_t length, unsigned char *signature) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    CHECK(ctx && EVP_DigestSignInit(ctx, NULL, NULL, NULL, key) == 1);
    size_t size = 0;
    CHECK(EVP_DigestSign(ctx, NULL, &size, message, length) == 1 && size == 64);
    CHECK(EVP_DigestSign(ctx, signature, &size, message, length) == 1 && size == 64);
    EVP_MD_CTX_free(ctx);
}

static int verify_message(EVP_PKEY *key, const unsigned char *message, size_t length,
                          const unsigned char *signature, size_t size) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    CHECK(ctx && EVP_DigestVerifyInit_ex(ctx, NULL, NULL, NULL, NULL, key, NULL) == 1);
    int ok = EVP_DigestVerify(ctx, signature, size, message, length);
    EVP_MD_CTX_free(ctx);
    return ok;
}

static void check_message_api(OSSL_LIB_CTX *libctx, const char *peer, EVP_PKEY *private_key,
                              EVP_PKEY *public_key) {
    EVP_SIGNATURE *algorithm = EVP_SIGNATURE_fetch(libctx, "ED25519", NULL);
    EVP_PKEY_CTX *sign = EVP_PKEY_CTX_new_from_pkey(libctx, private_key, NULL);
    EVP_PKEY_CTX *verify = EVP_PKEY_CTX_new_from_pkey(libctx, public_key ? public_key : private_key, NULL);
    CHECK(algorithm && sign && verify);
    CHECK(EVP_PKEY_sign_message_init(sign, algorithm, NULL) == 1);
    CHECK(EVP_PKEY_verify_message_init(verify, algorithm, NULL) == 1);
    EVP_SIGNATURE_free(algorithm);
    const unsigned char message[] = "pure Ed25519";
    // Read one extra byte so exchange() can distinguish EOF from trailing data.
    unsigned char sig[65], expected[64];
    size_t size = sizeof(expected);
    CHECK(EVP_PKEY_sign(sign, sig, &size, message, sizeof(message)) == 1 && size == 64);
    sign_message(private_key, message, sizeof(message), expected);
    CHECK(!memcmp(sig, expected, size));
    if (public_key) {
        CHECK(exchange(peer, "message", sig, sizeof(sig), 0) == size);
        CHECK(!memcmp(sig, expected, size));
    } else {
        exchange(peer, "message", sig, size, 1);
    }
    CHECK(EVP_PKEY_verify(verify, sig, size, message, sizeof(message)) == 1);
    EVP_PKEY_CTX_free(sign);
    EVP_PKEY_CTX_free(verify);
}

static void check_errors(OSSL_LIB_CTX *libctx, EVP_PKEY *private_key, EVP_PKEY *public_key) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    CHECK(ctx && EVP_DigestSignInit(ctx, NULL, EVP_sha512(), NULL, private_key) <= 0);
    ERR_clear_error();
    CHECK(EVP_DigestSignInit_ex(ctx, NULL, NULL, libctx, NULL, private_key, NULL) == 1);
    CHECK(EVP_DigestSignUpdate(ctx, "x", 1) <= 0);
    ERR_clear_error();
    CHECK(EVP_DigestVerifyInit(ctx, NULL, NULL, NULL, public_key) == 1);
    CHECK(EVP_DigestVerifyUpdate(ctx, "x", 1) <= 0);
    ERR_clear_error();
    EVP_MD_CTX_free(ctx);
#if defined(BHASH_OPENSSL_EVP_H) && !defined(BHASH_REFERENCE)
    ctx = EVP_MD_CTX_new();
    CHECK(ctx && EVP_DigestSignInit(ctx, NULL, NULL, NULL, public_key) <= 0);
    EVP_MD_CTX_free(ctx);
    ERR_clear_error();
    unsigned char identity[32] = {1};
    CHECK(!EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, NULL, identity, sizeof(identity)));
    ERR_clear_error();
    CHECK(!EVP_PKEY_new_raw_public_key_ex(libctx, "Ed25519", NULL, identity, sizeof(identity)));
    ERR_clear_error();
    ctx = EVP_MD_CTX_new();
    CHECK(ctx && EVP_DigestSignInit(ctx, NULL, NULL, NULL, private_key) == 1);
    unsigned char sig[64];
    size_t size = 63;
    CHECK(EVP_DigestSign(ctx, sig, &size, NULL, 0) <= 0);
    EVP_MD_CTX_free(ctx);
    ERR_clear_error();
#endif
}

static void check_messages(const char *peer, EVP_PKEY *private_key, EVP_PKEY *public_key) {
    static const size_t sizes[] = {0, 1, 47, 48, 64, 80, 96, 128, 1025, 131071};
    static unsigned char data[131071];
    for (size_t i = 0; i < sizeof(data); ++i) data[i] = (unsigned char)(i * 37 + 11);
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i) {
        size_t length = sizes[i];
        const unsigned char *message = length ? data : NULL;
        unsigned char sig[65], expected[64];
        char name[32];
        CHECK(snprintf(name, sizeof(name), "sig-%zu", length) > 0);
        sign_message(private_key, message, length, expected);
        if (!public_key) {
            exchange(peer, name, expected, sizeof(expected), 1);
            continue;
        }
        CHECK(exchange(peer, name, sig, sizeof(sig), 0) == 64);
        CHECK(!memcmp(sig, expected, 64));
        CHECK(verify_message(public_key, message, length, sig, 64) == 1);
        CHECK(verify_message(public_key, message, length, sig, 63) <= 0);
        CHECK(verify_message(public_key, data, length ? length - 1 : 1, sig, 64) <= 0);
        sig[0] ^= 1;
        CHECK(verify_message(public_key, message, length, sig, 64) <= 0);
        ERR_clear_error();
    }
}

int main(int argc, char **argv) {
    CHECK(argc == 3);
    OSSL_LIB_CTX *libctx = OSSL_LIB_CTX_new();
    CHECK(libctx);
    const char *peer = argv[2];
    EVP_PKEY *private_key = NULL, *public_key = NULL;
    if (!strcmp(argv[1], "generate")) {
        private_key = generate_key(libctx, peer);
    } else {
        CHECK(!strcmp(argv[1], "verify"));
        check_imports(libctx, peer, &private_key, &public_key);
        check_errors(libctx, private_key, public_key);
    }
    check_message_api(libctx, peer, private_key, public_key);
    check_messages(peer, private_key, public_key);
    EVP_PKEY_free(private_key);
    EVP_PKEY_free(public_key);
    OSSL_LIB_CTX_free(libctx);
    printf("EVP Ed25519 %s %s passed\n", argv[1], peer);
    return 0;
}
