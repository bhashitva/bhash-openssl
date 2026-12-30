#define KEY_ALGORITHM "X25519"
#define KEY_TYPE EVP_PKEY_X25519
#define KEY_SIZE 32
#include "evp_25519.h"

static void reject_low_order(EVP_PKEY_CTX *ctx, unsigned char value) {
    unsigned char point[32] = {value}, secret[32];
    EVP_PKEY *peer = EVP_PKEY_new_raw_public_key_ex(EVP_PKEY_CTX_get0_libctx(ctx), "X25519", NULL, point, sizeof(point));
    CHECK(peer);
    memset(secret, 0xa5, sizeof(secret));
    size_t length = sizeof(secret);
    CHECK(EVP_PKEY_derive_set_peer(ctx, peer) <= 0 || EVP_PKEY_derive(ctx, secret, &length) <= 0);
#if defined(BHASH_OPENSSL_EVP_H) && !defined(BHASH_REFERENCE)
    for (size_t i = 0; i < sizeof(secret); ++i) CHECK(secret[i] == 0xa5);
#endif
    ERR_clear_error();
    EVP_PKEY_free(peer);
}

static void derive(OSSL_LIB_CTX *libctx, const char *self, const char *other) {
    EVP_PKEY *local = NULL, *own_public = NULL, *remote = NULL, *peer = NULL;
    check_imports(libctx, self, &local, &own_public);
    check_imports(libctx, other, &remote, &peer);
    EVP_PKEY_free(remote);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(libctx, local, NULL);
    CHECK(ctx && EVP_PKEY_get_bits(local) == 253);
    CHECK(EVP_PKEY_derive_init_ex(ctx, NULL) == 1);
    EVP_PKEY_free(local);
    reject_low_order(ctx, 0);
    reject_low_order(ctx, 1);
    EVP_PKEY *wrong = EVP_PKEY_Q_keygen(NULL, NULL, "ED25519");
    CHECK(wrong && EVP_PKEY_derive_set_peer(ctx, wrong) <= 0);
    EVP_PKEY_free(wrong);
    ERR_clear_error();
    unsigned char point[32];
    size_t point_length = sizeof(point);
    CHECK(EVP_PKEY_get_raw_public_key(peer, point, &point_length) == 1 && point_length == 32);
    CHECK(EVP_PKEY_derive_set_peer(ctx, peer) == 1);
    EVP_PKEY_free(peer);
    unsigned char secret[32];
    size_t length = 0;
    CHECK(EVP_PKEY_derive(ctx, NULL, &length) == 1 && length == sizeof(secret));
#if defined(BHASH_OPENSSL_EVP_H) && !defined(BHASH_REFERENCE)
    size_t small = sizeof(secret) - 1;
    CHECK(EVP_PKEY_derive(ctx, secret, &small) <= 0);
    ERR_clear_error();
    CHECK(EVP_PKEY_sign_init(ctx) <= 0);
    ERR_clear_error();
#endif
    CHECK(EVP_PKEY_derive(ctx, secret, &length) == 1 && length == sizeof(secret));
    exchange(self, "secret", secret, length, 1);

    // RFC 7748 masks the high bit of the received u-coordinate.
    point[31] ^= 0x80;
    peer = EVP_PKEY_new_raw_public_key_ex(libctx, "x25519", NULL, point, sizeof(point));
    CHECK(peer && EVP_PKEY_derive_set_peer_ex(ctx, peer, 1) == 1);
    EVP_PKEY_free(peer);
    unsigned char masked[32];
    length = sizeof(masked);
    CHECK(EVP_PKEY_derive(ctx, masked, &length) == 1 && length == sizeof(masked));
    CHECK(!memcmp(masked, secret, sizeof(secret)));
    EVP_PKEY_CTX_free(ctx);

#if defined(BHASH_OPENSSL_EVP_H) && !defined(BHASH_REFERENCE)
    ctx = EVP_PKEY_CTX_new_from_pkey(NULL, own_public, NULL);
    CHECK(ctx && EVP_PKEY_derive_init(ctx) <= 0);
    ERR_clear_error();
    EVP_PKEY_CTX_free(ctx);
#endif
    EVP_PKEY_free(own_public);
}

static void compare(const char *self, const char *other) {
    unsigned char a[33], b[33];
    CHECK(exchange(self, "secret", a, sizeof(a), 0) == 32);
    CHECK(exchange(other, "secret", b, sizeof(b), 0) == 32);
    CHECK(!memcmp(a, b, 32));
}

int main(int argc, char **argv) {
    CHECK(argc == 3);
    OSSL_LIB_CTX *libctx = OSSL_LIB_CTX_new();
    CHECK(libctx);
    const char *self = argv[2];
    const char *other = !strcmp(self, "bhash") ? "openssl" : "bhash";
    if (!strcmp(argv[1], "generate")) {
        EVP_PKEY_free(generate_key(libctx, self));
    } else if (!strcmp(argv[1], "derive")) {
        derive(libctx, self, other);
    } else {
        CHECK(!strcmp(argv[1], "verify"));
        compare(self, other);
    }
    OSSL_LIB_CTX_free(libctx);
    printf("EVP X25519 %s %s passed\n", argv[1], self);
    return 0;
}
