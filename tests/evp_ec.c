#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <openssl/ec.h>
#include <openssl/x509.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(test) do { if (!(test)) { \
    fprintf(stderr, "EC EVP line %d: %s\n", __LINE__, #test); \
    unsigned long error; \
    while ((error = ERR_get_error()) != 0) fprintf(stderr, "EC EVP %s\n", ERR_error_string(error, NULL)); \
    exit(EXIT_FAILURE); \
} } while (0)

static const unsigned char message[] = "BhashOpenSSL EC interoperability";


static size_t exchange(size_t width, const char *peer, const char *name, unsigned char *data, size_t size, int write) {
    char path[128];
    int n = snprintf(path, sizeof(path), "%s-ec-%zu-%s.der", peer, width, name);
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

static EVP_PKEY *generate(OSSL_LIB_CTX *libctx, size_t width) {
    if (width == 32) return EVP_EC_gen("prime256v1");
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(libctx, "EC", NULL);
    EVP_PKEY *key = NULL;
    CHECK(ctx && EVP_PKEY_keygen_init(ctx) == 1);
    int nid = width == 48 ? NID_secp384r1 : NID_secp521r1;
    CHECK(EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, nid) == 1);
    CHECK(EVP_PKEY_generate(ctx, &key) == 1);
    EVP_PKEY_CTX_free(ctx);
    return key;
}

static EVP_PKEY *key_file(size_t width, const char *peer, EVP_PKEY *key, int public_key) {
    const char *name = public_key ? "public" : "private";
    unsigned char der[256];
    if (key) {
        unsigned char *cursor = der;
        int size = public_key ? i2d_PUBKEY(key, NULL) : i2d_PrivateKey(key, NULL);
        CHECK(size > 0 && (size_t)size < sizeof(der));
        CHECK((public_key ? i2d_PUBKEY(key, &cursor) : i2d_PrivateKey(key, &cursor)) == size);
        CHECK(cursor == der + size);
        exchange(width, peer, name, der, (size_t)size, 1);
    } else {
        long size = (long)exchange(width, peer, name, der, sizeof(der), 0);
        const unsigned char *cursor = der;
        key = public_key ? d2i_PUBKEY(NULL, &cursor, size) : d2i_AutoPrivateKey(NULL, &cursor, size);
        CHECK(cursor == der + size);
    }
    int bits = width == 66 ? 521 : (int)(8 * width);
    int maximum = width == 66 ? 139 : (int)(2 * width + 8);
    CHECK(key && EVP_PKEY_is_a(key, "EC") && EVP_PKEY_get_bits(key) == bits);
    CHECK(EVP_PKEY_get_size(key) == maximum);
    char group[32];
    size_t length;
    CHECK(EVP_PKEY_get_group_name(key, group, sizeof(group), &length) == 1);
    const char *expected = width == 32 ? "prime256v1" : width == 48 ? "secp384r1" : "secp521r1";
    CHECK(!strcmp(group, expected));
    return key;
}

static void long_digest(OSSL_LIB_CTX *libctx, const char *peer, EVP_PKEY *key, int sign);

static void signatures(OSSL_LIB_CTX *libctx, size_t width, const char *peer, EVP_PKEY *key, int sign) {
    const EVP_MD *md = width == 32 ? EVP_sha256() : width == 48 ? EVP_sha384() : EVP_sha512();
    size_t maximum = (size_t)EVP_PKEY_get_size(key);
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    unsigned char sig[140], digest[EVP_MAX_MD_SIZE];
    unsigned int digest_len;
    size_t length = 0;
    CHECK(ctx && EVP_Digest(message, sizeof(message), digest, &digest_len, md, NULL) == 1);
    EVP_PKEY_CTX *raw = EVP_PKEY_CTX_new_from_pkey(libctx, key, NULL);
    CHECK(raw);
    if (sign) {
        CHECK(EVP_DigestSignInit(ctx, NULL, md, NULL, key) == 1);
        CHECK(EVP_DigestSign(ctx, NULL, &length, message, sizeof(message)) == 1 && length == maximum);
        CHECK(EVP_DigestSign(ctx, sig, &length, message, sizeof(message)) == 1);
        exchange(width, peer, "sig", sig, length, 1);
        CHECK(EVP_PKEY_sign_init(raw) == 1);
        CHECK(EVP_PKEY_CTX_set_signature_md(raw, md) == 1);
        length = sizeof(sig);
        CHECK(EVP_PKEY_sign(raw, sig, &length, digest, digest_len) == 1);
        exchange(width, peer, "raw", sig, length, 1);
        CHECK(EVP_DigestSignInit(ctx, NULL, EVP_sha512(), NULL, key) == 1);
        CHECK(EVP_DigestSignUpdate(ctx, message, 8) == 1);
        CHECK(EVP_DigestSignUpdate(ctx, message + 8, sizeof(message) - 8) == 1);
        CHECK(EVP_DigestSignFinal(ctx, NULL, &length) == 1 && length == maximum);
        CHECK(EVP_DigestSignFinal(ctx, sig, &length) == 1);
        exchange(width, peer, "stream", sig, length, 1);
    } else {
        length = exchange(width, peer, "sig", sig, sizeof(sig), 0);
        CHECK(EVP_DigestVerifyInit(ctx, NULL, md, NULL, key) == 1);
        CHECK(EVP_DigestVerify(ctx, sig, length, message, sizeof(message)) == 1);
        CHECK(EVP_DigestVerifyInit(ctx, NULL, md, NULL, key) == 1);
        CHECK(EVP_DigestVerify(ctx, sig, length, message, sizeof(message) - 1) == 0);
        CHECK(EVP_PKEY_verify_init(raw) == 1);
        CHECK(EVP_PKEY_CTX_set_signature_md(raw, md) == 1);
        length = exchange(width, peer, "raw", sig, sizeof(sig), 0);
        CHECK(EVP_PKEY_verify(raw, sig, length, digest, digest_len) == 1);
        CHECK(EVP_PKEY_verify(raw, sig, length - 1, digest, digest_len) <= 0);
        sig[length - 1] ^= 1;
        CHECK(EVP_PKEY_verify(raw, sig, length, digest, digest_len) <= 0);
        ERR_clear_error();
        length = exchange(width, peer, "stream", sig, sizeof(sig), 0);
        CHECK(EVP_DigestVerifyInit(ctx, NULL, EVP_sha512(), NULL, key) == 1);
        CHECK(EVP_DigestVerifyUpdate(ctx, message, sizeof(message)) == 1);
        CHECK(EVP_DigestVerifyFinal(ctx, sig, length) == 1);
    }
    if (width == 66) long_digest(libctx, peer, key, sign);
    EVP_PKEY_CTX_free(raw);
    EVP_MD_CTX_free(ctx);
}

// A prehashed input longer than the order must retain exactly the first 521 bits.
static void long_digest(OSSL_LIB_CTX *libctx, const char *peer, EVP_PKEY *key, int sign) {
    unsigned char digest[67], sig[140];
    memset(digest, 0xa5, sizeof(digest));
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(libctx, key, NULL);
    CHECK(ctx);
    if (sign) {
        size_t size = sizeof(sig);
        CHECK(EVP_PKEY_sign_init(ctx) == 1);
        CHECK(EVP_PKEY_sign(ctx, sig, &size, digest, sizeof(digest)) == 1);
        CHECK(size <= 139);
        exchange(66, peer, "long", sig, size, 1);
    } else {
        size_t size = exchange(66, peer, "long", sig, sizeof(sig), 0);
        CHECK(EVP_PKEY_verify_init(ctx) == 1);
        digest[65] ^= 0x7f;
        digest[66] ^= 0xff;
        CHECK(EVP_PKEY_verify(ctx, sig, size, digest, sizeof(digest)) == 1);
        digest[65] ^= 0x80;
        CHECK(EVP_PKEY_verify(ctx, sig, size, digest, sizeof(digest)) == 0);
    }
    EVP_PKEY_CTX_free(ctx);
}

static EVP_PKEY *import_point(OSSL_LIB_CTX *libctx, size_t width, EVP_PKEY *peer) {
    unsigned char point[133];
    size_t length;
    CHECK(EVP_PKEY_get_octet_string_param(peer, OSSL_PKEY_PARAM_PUB_KEY, point, sizeof(point), &length) == 1);
    CHECK(length == 2 * width + 1 && point[0] == 4);
    char group[32];
    CHECK(EVP_PKEY_get_group_name(peer, group, sizeof(group), NULL) == 1);
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, 0),
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, point, length),
        OSSL_PARAM_END
    };
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(libctx, "EC", NULL);
    EVP_PKEY *key = NULL;
    CHECK(ctx && EVP_PKEY_fromdata_init(ctx) == 1);
    CHECK(EVP_PKEY_fromdata(ctx, &key, EVP_PKEY_PUBLIC_KEY, params) == 1);
    OSSL_PROVIDER *provider = OSSL_PROVIDER_load(libctx, "default");
    CHECK(provider && EVP_PKEY_get0_provider(key) == provider);
    CHECK(OSSL_PROVIDER_unload(provider));
    if (width == 66) {
        unsigned char top = point[1];
        point[1] = 2;
        EVP_PKEY *invalid = NULL;
        CHECK(EVP_PKEY_fromdata(ctx, &invalid, EVP_PKEY_PUBLIC_KEY, params) <= 0);
        ERR_clear_error();
        point[1] = top;
    }
    memset(point + 1, 0, length - 1);
    EVP_PKEY *invalid = NULL;
    CHECK(EVP_PKEY_fromdata(ctx, &invalid, EVP_PKEY_PUBLIC_KEY, params) <= 0);
    ERR_clear_error();
    EVP_PKEY_CTX_free(ctx);
    return key;
}

static void derive(OSSL_LIB_CTX *libctx, size_t width, const char *self, const char *peer, int compare) {
    EVP_PKEY *local = key_file(width, self, NULL, 0);
    EVP_PKEY *remote = key_file(width, peer, NULL, 1);
    EVP_PKEY *wrong = key_file(width == 32 ? 48 : 32, peer, NULL, 1);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_pkey(libctx, local, NULL);
    CHECK(ctx && EVP_PKEY_derive_init(ctx) == 1);
    CHECK(EVP_PKEY_derive_set_peer(ctx, wrong) <= 0);
    ERR_clear_error();
    EVP_PKEY *point = import_point(libctx, width, remote);
    CHECK(EVP_PKEY_derive_set_peer(ctx, point) == 1);
    EVP_PKEY_free(point);
    unsigned char secret[66];
    size_t length = 0;
    CHECK(EVP_PKEY_derive(ctx, NULL, &length) == 1 && length == width);
#if defined(BHASH_OPENSSL_EVP_H) && !defined(BHASH_REFERENCE)
    size_t small = width - 1;
    CHECK(EVP_PKEY_derive(ctx, secret, &small) <= 0);
    ERR_clear_error();
#endif
    CHECK(EVP_PKEY_derive(ctx, secret, &length) == 1 && length == width);
    if (compare) {
        unsigned char expected[67];
        CHECK(exchange(width, peer, "secret", expected, sizeof(expected), 0) == width);
        CHECK(!memcmp(secret, expected, width));
    } else exchange(width, self, "secret", secret, width, 1);
    EVP_PKEY_CTX_free(ctx);
    EVP_PKEY_free(local);
    EVP_PKEY_free(remote);
    EVP_PKEY_free(wrong);
}

int main(int argc, char **argv) {
    CHECK(argc == 3);
    const char *self = argv[2];
    const char *peer = !strcmp(self, "bhash") ? "openssl" : "bhash";
    int sign = !strcmp(argv[1], "generate");
    CHECK(sign || !strcmp(argv[1], "derive") || !strcmp(argv[1], "verify"));
    OSSL_LIB_CTX *libctx = OSSL_LIB_CTX_new();
    CHECK(libctx);
    const size_t widths[] = {32, 48, 66};
    for (size_t i = 0; i < sizeof(widths) / sizeof(widths[0]); ++i) {
        size_t width = widths[i];
        if (sign) {
            EVP_PKEY *key = generate(libctx, width);
            CHECK(key);
            key_file(width, self, key, 0);
            key_file(width, self, key, 1);
            signatures(libctx, width, self, key, 1);
            EVP_PKEY_free(key);
        } else if (!strcmp(argv[1], "derive")) {
            derive(libctx, width, self, peer, 0);
        } else {
            EVP_PKEY *key = key_file(width, peer, NULL, 1);
            signatures(libctx, width, peer, key, 0);
            EVP_PKEY_free(key);
            derive(libctx, width, self, peer, 1);
        }
        printf("EVP EC P-%zu %s %s passed\n", width == 66 ? (size_t)521 : width * 8, argv[1], self);
    }
    OSSL_LIB_CTX_free(libctx);
    return 0;
}
