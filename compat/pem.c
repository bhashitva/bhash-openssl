#include "internal.h"
#include <openssl/crypto.h>

int compat_write_pem(BIO *bio, const char *label, const unsigned char *data, size_t length) {
    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t encoded = 4 * ((length + 2) / 3);
    size_t capacity = encoded + (encoded + 63) / 64 + 2 * strlen(label) + 40;
    char *text = malloc(capacity);
    if (!text) return compat_error(NO_MEMORY);
    size_t used = (size_t)snprintf(text, capacity, "-----BEGIN %s-----\n", label);
    for (size_t i = 0; i < length; i += 3) {
        size_t left = length - i;
        unsigned int value = (unsigned int)data[i] << 16;
        if (left > 1) value |= (unsigned int)data[i + 1] << 8;
        if (left > 2) value |= data[i + 2];
        text[used++] = alphabet[value >> 18];
        text[used++] = alphabet[(value >> 12) & 63];
        text[used++] = left > 1 ? alphabet[(value >> 6) & 63] : '=';
        text[used++] = left > 2 ? alphabet[value & 63] : '=';
        if (i % 48 == 45 || left <= 3) text[used++] = '\n';
    }
    used += (size_t)snprintf(text + used, capacity - used, "-----END %s-----\n", label);
    int ok = BIO_write(bio, text, (int)used) == (int)used;
    compat_clear(text, capacity);
    free(text);
    return ok ? 1 : compat_error(BAD_BIO);
}

static EVP_PKEY *read_key(BIO *bio, EVP_PKEY **out, pem_password_cb *callback, void *userdata,
                          OSSL_LIB_CTX *libctx, const char *propq, int public_only) {
    bhash_pem pem = compat_read_pem(bio);
    if (!pem) {
        compat_error(BAD_KEY);
        return NULL;
    }
    const char *label = (const char *)bhash_pem_name(pem);
    const char *header = (const char *)bhash_pem_header(pem);
    unsigned char *data = (unsigned char *)bhash_pem_data(pem);
    size_t length = bhash_pem_length(pem);
    EVP_PKEY *key = NULL;
    if (!header || !*header) {
        if (public_only && !strcmp(label, "PUBLIC KEY")) {
            const unsigned char *cursor = data;
            key = d2i_PUBKEY(NULL, &cursor, (long)length);
            if (cursor != data + length) {
                EVP_PKEY_free(key);
                key = NULL;
            }
        } else if (!public_only && !strcmp(label, "ENCRYPTED PRIVATE KEY")) {
            key = compat_pkcs8_decrypt(data, length, callback, userdata, libctx, propq);
        } else if (!public_only && (!strcmp(label, "PRIVATE KEY") || !strcmp(label, "EC PRIVATE KEY") ||
                                    !strcmp(label, "RSA PRIVATE KEY"))) {
            if (!strcmp(label, "PRIVATE KEY")) key = compat_25519_decode(data, length, 0);
            if (!key) key = compat_key(data, length);
        }
    }
    compat_clear(data, length);
    bhash_pem_free(pem);
    if (!key) {
        compat_error(BAD_KEY);
        return NULL;
    }
    compat_key_with_context(key, libctx);
    if (out) {
        EVP_PKEY_free(*out);
        *out = key;
    }
    return key;
}

static int valid_properties(OSSL_LIB_CTX *libctx, const char *propq) {
    return compat_properties_match(libctx, propq) || compat_error(BAD_ARGUMENT);
}

EVP_PKEY *PEM_read_bio_PUBKEY_ex(BIO *bio, EVP_PKEY **out, pem_password_cb *callback, void *userdata,
                                 OSSL_LIB_CTX *libctx, const char *propq) {
    if (!valid_properties(libctx, propq)) return NULL;
    return read_key(bio, out, callback, userdata, libctx, propq, 1);
}

EVP_PKEY *PEM_read_bio_PUBKEY(BIO *bio, EVP_PKEY **out, pem_password_cb *callback, void *userdata) {
    return PEM_read_bio_PUBKEY_ex(bio, out, callback, userdata, NULL, NULL);
}

EVP_PKEY *PEM_read_bio_PrivateKey_ex(BIO *bio, EVP_PKEY **out, pem_password_cb *callback, void *userdata,
                                     OSSL_LIB_CTX *libctx, const char *propq) {
    if (!valid_properties(libctx, propq)) return NULL;
    return read_key(bio, out, callback, userdata, libctx, propq, 0);
}

EVP_PKEY *PEM_read_bio_PrivateKey(BIO *bio, EVP_PKEY **out, pem_password_cb *callback, void *userdata) {
    return PEM_read_bio_PrivateKey_ex(bio, out, callback, userdata, NULL, NULL);
}

int PEM_write_bio_PUBKEY_ex(BIO *bio, const EVP_PKEY *key, OSSL_LIB_CTX *libctx, const char *propq) {
    if (!valid_properties(libctx, propq)) return 0;
    // SubjectPublicKeyInfo uses the built-in DER encoder in every context.
    unsigned char *der = NULL;
    int length = i2d_PUBKEY(key, &der);
    if (length <= 0) return 0;
    int ok = compat_write_pem(bio, "PUBLIC KEY", der, (size_t)length);
    OPENSSL_free(der);
    return ok;
}

int PEM_write_bio_PUBKEY(BIO *bio, const EVP_PKEY *key) {
    return PEM_write_bio_PUBKEY_ex(bio, key, NULL, NULL);
}

int PEM_write_bio_PrivateKey_ex(BIO *bio, const EVP_PKEY *key, const EVP_CIPHER *cipher,
                                const unsigned char *password, int length, pem_password_cb *callback,
                                void *userdata, OSSL_LIB_CTX *libctx, const char *propq) {
    if (!valid_properties(libctx, propq)) return 0;
    return compat_pkcs8_write(bio, key, cipher, (const char *)password, length, callback, userdata,
                              libctx, propq, 1);
}

int PEM_write_bio_PrivateKey(BIO *bio, const EVP_PKEY *key, const EVP_CIPHER *cipher,
                             const unsigned char *password, int length, pem_password_cb *callback, void *userdata) {
    return PEM_write_bio_PrivateKey_ex(bio, key, cipher, password, length, callback, userdata, NULL, NULL);
}

EVP_PKEY *PEM_read_PUBKEY_ex(FILE *fp, EVP_PKEY **out, pem_password_cb *callback, void *userdata,
                             OSSL_LIB_CTX *libctx, const char *propq) {
    BIO *bio = BIO_new_fp(fp, BIO_NOCLOSE);
    EVP_PKEY *key = PEM_read_bio_PUBKEY_ex(bio, out, callback, userdata, libctx, propq);
    BIO_free(bio);
    return key;
}

EVP_PKEY *PEM_read_PUBKEY(FILE *fp, EVP_PKEY **out, pem_password_cb *callback, void *userdata) {
    return PEM_read_PUBKEY_ex(fp, out, callback, userdata, NULL, NULL);
}

int PEM_write_PUBKEY_ex(FILE *fp, const EVP_PKEY *key, OSSL_LIB_CTX *libctx, const char *propq) {
    BIO *bio = BIO_new_fp(fp, BIO_NOCLOSE);
    int ok = PEM_write_bio_PUBKEY_ex(bio, key, libctx, propq);
    BIO_free(bio);
    return ok;
}

int PEM_write_PUBKEY(FILE *fp, const EVP_PKEY *key) {
    return PEM_write_PUBKEY_ex(fp, key, NULL, NULL);
}

EVP_PKEY *PEM_read_PrivateKey_ex(FILE *fp, EVP_PKEY **out, pem_password_cb *callback, void *userdata,
                                 OSSL_LIB_CTX *libctx, const char *propq) {
    BIO *bio = BIO_new_fp(fp, BIO_NOCLOSE);
    EVP_PKEY *key = PEM_read_bio_PrivateKey_ex(bio, out, callback, userdata, libctx, propq);
    BIO_free(bio);
    return key;
}

EVP_PKEY *PEM_read_PrivateKey(FILE *fp, EVP_PKEY **out, pem_password_cb *callback, void *userdata) {
    return PEM_read_PrivateKey_ex(fp, out, callback, userdata, NULL, NULL);
}

int PEM_write_PrivateKey_ex(FILE *fp, const EVP_PKEY *key, const EVP_CIPHER *cipher,
                            const unsigned char *password, int length, pem_password_cb *callback,
                            void *userdata, OSSL_LIB_CTX *libctx, const char *propq) {
    BIO *bio = BIO_new_fp(fp, BIO_NOCLOSE);
    int ok = PEM_write_bio_PrivateKey_ex(bio, key, cipher, password, length, callback, userdata, libctx, propq);
    BIO_free(bio);
    return ok;
}

int PEM_write_PrivateKey(FILE *fp, const EVP_PKEY *key, const EVP_CIPHER *cipher,
                         const unsigned char *password, int length, pem_password_cb *callback, void *userdata) {
    return PEM_write_PrivateKey_ex(fp, key, cipher, password, length, callback, userdata, NULL, NULL);
}
