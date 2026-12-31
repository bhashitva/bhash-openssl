#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/rsa.h>
#include <openssl/x509.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(test) do { if (!(test)) { \
    fprintf(stderr, "RSA EVP line %d: %s\n", __LINE__, #test); \
    unsigned long error; \
    while ((error = ERR_get_error()) != 0) fprintf(stderr, "RSA EVP %s\n", ERR_error_string(error, NULL)); \
    exit(EXIT_FAILURE); \
} } while (0)

static const unsigned char message[] = "BhashOpenSSL RSA interoperability";
static const unsigned char altered[] = "BhashOpenSSL RSA interoperation";

static size_t exchange(const char *peer, const char *name, unsigned char *data, size_t size, int write) {
    char path[128];
    int n = snprintf(path, sizeof(path), "%s-rsa-%s.der", peer, name);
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

static EVP_PKEY *generate(OSSL_LIB_CTX *libctx, unsigned int bits) {
    if (bits == 4096) return EVP_PKEY_Q_keygen(libctx, NULL, "RSA", (size_t)bits);
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(libctx, "RSA", NULL);
    EVP_PKEY *key = NULL;
    CHECK(ctx && EVP_PKEY_keygen_init(ctx) == 1);
#if defined(BHASH_OPENSSL_EVP_H) && !defined(BHASH_REFERENCE)
    CHECK(EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 1024) <= 0);
    ERR_clear_error();
#endif
    CHECK(EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, (int)bits) == 1);
    if (bits == 3072) {
        unsigned int requested = bits;
        OSSL_PARAM params[] = {OSSL_PARAM_uint(OSSL_PKEY_PARAM_RSA_BITS, &requested), OSSL_PARAM_END};
        CHECK(EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048) == 1);
        CHECK(EVP_PKEY_CTX_set_params(ctx, params) == 1);
    }
    CHECK(EVP_PKEY_generate(ctx, &key) == 1);
    EVP_PKEY_CTX_free(ctx);
    return key;
}

static EVP_PKEY *key_file(const char *peer, EVP_PKEY *key, int public_key, int bits) {
    unsigned char der[4096];
    const char *name = public_key ? "public" : "private";
    if (key) {
        unsigned char *cursor = der;
        int size = public_key ? i2d_PUBKEY(key, NULL) : i2d_PrivateKey(key, NULL);
        CHECK(size > 0 && (size_t)size < sizeof(der));
        CHECK((public_key ? i2d_PUBKEY(key, &cursor) : i2d_PrivateKey(key, &cursor)) == size);
        CHECK(cursor == der + size);
        exchange(peer, name, der, (size_t)size, 1);
    } else {
        long size = (long)exchange(peer, name, der, sizeof(der), 0);
        const unsigned char *cursor = der;
        key = public_key ? d2i_PUBKEY(NULL, &cursor, size) : d2i_AutoPrivateKey(NULL, &cursor, size);
        CHECK(cursor == der + size);
    }
    CHECK(key && EVP_PKEY_is_a(key, "RSA") && EVP_PKEY_get_bits(key) == bits && EVP_PKEY_get_size(key) == bits / 8);
    return key;
}

static void pkcs1(const char *peer, EVP_PKEY *key, int sign) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    unsigned char sig[513];
    size_t size = 0;
    size_t width = (size_t)EVP_PKEY_get_size(key);
    CHECK(ctx);
    if (sign) {
        OSSL_LIB_CTX *libctx = OSSL_LIB_CTX_new();
        CHECK(libctx);
        EVP_MD *md = EVP_MD_fetch(libctx, "SHA256", NULL);
        CHECK(md && EVP_DigestSignInit(ctx, NULL, md, NULL, key) == 1);
        EVP_MD_free(md);
        CHECK(EVP_DigestSign(ctx, NULL, &size, message, sizeof(message)) == 1 && size == width);
#if defined(BHASH_OPENSSL_EVP_H) && !defined(BHASH_REFERENCE)
        size_t short_size = width - 1;
        memset(sig, 0xa5, sizeof(sig));
        CHECK(EVP_DigestSign(ctx, sig, &short_size, message, sizeof(message)) <= 0);
        CHECK(sig[width - 1] == 0xa5);
        ERR_clear_error();
        CHECK(EVP_DigestSignInit(ctx, NULL, EVP_sha256(), NULL, key) == 1);
#endif
        CHECK(EVP_DigestSign(ctx, sig, &size, message, sizeof(message)) == 1 && size == width);
        exchange(peer, "pkcs1", sig, size, 1);
        EVP_MD_CTX_reset(ctx);
        OSSL_LIB_CTX_free(libctx);
    } else {
        CHECK(exchange(peer, "pkcs1", sig, sizeof(sig), 0) == width);
        CHECK(EVP_DigestVerifyInit(ctx, NULL, EVP_sha256(), NULL, key) == 1);
        CHECK(EVP_DigestVerify(ctx, sig, width, message, sizeof(message)) == 1);
        CHECK(EVP_DigestVerifyInit(ctx, NULL, EVP_sha256(), NULL, key) == 1);
        CHECK(EVP_DigestVerify(ctx, sig, width, altered, sizeof(altered)) == 0);
    }
    EVP_MD_CTX_free(ctx);
}

static void pss(OSSL_LIB_CTX *libctx, const char *peer, EVP_PKEY *key, int sign) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_PKEY_CTX *pctx = NULL;
    unsigned char sig[513];
    size_t size = 0;
    size_t width = (size_t)EVP_PKEY_get_size(key);
    char mode[] = "pss", mgf[] = "SHA256";
    int salt = width == 256 ? 32 : (int)width - 48 - 2;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_PAD_MODE, mode, 0),
        OSSL_PARAM_construct_utf8_string(OSSL_SIGNATURE_PARAM_MGF1_DIGEST, mgf, 0),
        OSSL_PARAM_int(OSSL_SIGNATURE_PARAM_PSS_SALTLEN, &salt),
        OSSL_PARAM_END
    };
    CHECK(ctx);
    if (sign) {
        CHECK(EVP_DigestSignInit_ex(ctx, &pctx, "SHA384", libctx, NULL, key, params) == 1);
        CHECK(EVP_PKEY_CTX_get0_libctx(pctx) == libctx);
        CHECK(EVP_DigestSignUpdate(ctx, message, 9) == 1);
        CHECK(EVP_DigestSignUpdate(ctx, message + 9, sizeof(message) - 9) == 1);
        CHECK(EVP_DigestSignFinal(ctx, NULL, &size) == 1 && size == width);
        CHECK(EVP_DigestSignFinal(ctx, sig, &size) == 1 && size == width);
        exchange(peer, "pss", sig, size, 1);
    } else {
        CHECK(exchange(peer, "pss", sig, sizeof(sig), 0) == width);
        CHECK(EVP_DigestVerifyInit(ctx, &pctx, EVP_sha384(), NULL, key) == 1);
        CHECK(EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PSS_PADDING) == 1);
        EVP_MD *mgf_md = EVP_MD_fetch(libctx, "SHA-256", NULL);
        CHECK(mgf_md && EVP_PKEY_CTX_set_rsa_mgf1_md(pctx, mgf_md) == 1);
        EVP_MD_free(mgf_md);
#if defined(BHASH_OPENSSL_EVP_H) && !defined(BHASH_REFERENCE)
        CHECK(EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, (int)width - 48 - 1) <= 0);
        ERR_clear_error();
#endif
        CHECK(EVP_PKEY_CTX_set_rsa_pss_saltlen(pctx, salt) == 1);
        CHECK(EVP_DigestVerifyUpdate(ctx, message, sizeof(message)) == 1);
        CHECK(EVP_DigestVerifyFinal(ctx, sig, width) == 1);
        CHECK(EVP_DigestVerifyFinal(ctx, sig, width - 1) == 0);
        sig[width] = 0;
        CHECK(EVP_DigestVerifyFinal(ctx, sig, width + 1) == 0);
        sig[0] ^= 1;
        CHECK(EVP_DigestVerifyFinal(ctx, sig, width) == 0);
        sig[0] ^= 1;
        salt--;
        CHECK(EVP_DigestVerifyInit_ex(ctx, &pctx, "SHA384", libctx, NULL, key, params) == 1);
        CHECK(EVP_DigestVerify(ctx, sig, width, message, sizeof(message)) == 0);
        EVP_MD_CTX_reset(ctx);
    }
    EVP_MD_CTX_free(ctx);
}

static void prehashed(OSSL_LIB_CTX *libctx, const char *peer, EVP_PKEY *private_key, EVP_PKEY *public_key) {
    unsigned char digest[EVP_MAX_MD_SIZE], sig[513];
    unsigned int length;
    size_t size = (size_t)EVP_PKEY_get_size(public_key);
    CHECK(EVP_Digest(message, sizeof(message), digest, &length, EVP_sha512(), NULL) == 1);
    EVP_PKEY_CTX *ctx;
    if (private_key) {
        ctx = EVP_PKEY_CTX_new_from_pkey(libctx, private_key, NULL);
        CHECK(ctx && EVP_PKEY_sign_init(ctx) == 1);
        CHECK(EVP_PKEY_CTX_set_signature_md(ctx, EVP_sha512()) == 1);
        CHECK(EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PSS_PADDING) == 1);
        CHECK(EVP_PKEY_CTX_set_rsa_pss_saltlen(ctx, RSA_PSS_SALTLEN_MAX) == 1);
        size_t required = 0;
        CHECK(EVP_PKEY_sign(ctx, NULL, &required, digest, length) == 1 && required == size);
        CHECK(EVP_PKEY_sign(ctx, sig, &size, digest, length) == 1 && size == required);
        EVP_PKEY_CTX_free(ctx);
    }
    ctx = EVP_PKEY_CTX_new_from_pkey(libctx, public_key, NULL);
    CHECK(ctx && EVP_PKEY_verify_init(ctx) == 1);
    CHECK(EVP_PKEY_CTX_set_signature_md(ctx, EVP_sha512()) == 1);
    CHECK(EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_PSS_PADDING) == 1);
    CHECK(EVP_PKEY_CTX_set_rsa_pss_saltlen(ctx, RSA_PSS_SALTLEN_AUTO) == 1);
    if (!private_key) CHECK(exchange(peer, "sha512", sig, sizeof(sig), 0) == size);
    CHECK(EVP_PKEY_verify(ctx, sig, size, digest, length) == 1);
    EVP_PKEY_CTX_free(ctx);
    if (private_key == public_key) exchange(peer, "sha512", sig, size, 1);
}

int main(int argc, char **argv) {
    CHECK(argc == 3);
    int sign = !strcmp(argv[1], "generate");
    CHECK(sign || !strcmp(argv[1], "verify"));
    OSSL_LIB_CTX *libctx = OSSL_LIB_CTX_new();
    CHECK(libctx);
    const int sizes[] = {2048, 3072, 4096};
    for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i) {
        int bits = sizes[i];
        char peer[64];
        int n = snprintf(peer, sizeof(peer), "%s-%d", argv[2], bits);
        CHECK(n > 0 && (size_t)n < sizeof(peer));
        if (sign) {
            EVP_PKEY *key = generate(libctx, (unsigned int)bits);
            key_file(peer, key, 0, bits);
            key_file(peer, key, 1, bits);
            prehashed(libctx, peer, key, key);
            pkcs1(peer, key, 1);
            pss(libctx, peer, key, 1);
            EVP_PKEY_free(key);
        } else {
            EVP_PKEY *public_key = key_file(peer, NULL, 1, bits);
            EVP_PKEY *private_key = key_file(peer, NULL, 0, bits);
            pkcs1(peer, public_key, 0);
            pss(libctx, peer, public_key, 0);
            prehashed(libctx, peer, NULL, public_key);
            prehashed(libctx, peer, private_key, public_key);
            EVP_PKEY_free(private_key);
            EVP_PKEY_free(public_key);
        }
        printf("EVP RSA-%d %s %s passed\n", bits, argv[1], argv[2]);
        fflush(stdout);
    }
    OSSL_LIB_CTX_free(libctx);
    return 0;
}
