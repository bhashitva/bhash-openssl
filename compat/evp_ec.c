#include "internal.h"
#include <openssl/core_names.h>
#include <openssl/ec.h>

static const unsigned char p256_oid[] = {6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7};
static const unsigned char p384_oid[] = {6, 5, 0x2b, 0x81, 4, 0, 0x22};
static const unsigned char ec_oid[] = {6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1};

size_t compat_ec_group(const char *name) {
    if (compat_same_name(name, "prime256v1") || compat_same_name(name, "secp256r1") ||
        compat_same_name(name, "P-256")) return 32;
    if (compat_same_name(name, "secp384r1") || compat_same_name(name, "P-384")) return 48;
    return 0;
}

int EVP_PKEY_get_group_name(const EVP_PKEY *key, char *name, size_t capacity, size_t *length) {
    if (!key || key->type != EVP_PKEY_EC || (!name && !length)) return compat_error(BAD_ARGUMENT);
    const char *group = key->ec_size == 32 ? "prime256v1" : "secp384r1";
    size_t size = strlen(group);
    if (length) *length = size;
    if (!name) return 1;
    if (capacity <= size) return compat_error(BAD_ARGUMENT);
    memcpy(name, group, size + 1);
    return 1;
}

int EVP_PKEY_get_utf8_string_param(const EVP_PKEY *key, const char *name, char *out, size_t capacity, size_t *length) {
    if (!name || strcmp(name, OSSL_PKEY_PARAM_GROUP_NAME)) return compat_error(BAD_ARGUMENT);
    return EVP_PKEY_get_group_name(key, out, capacity, length);
}

// SEC1 private keys and SubjectPublicKeyInfo both carry a named curve and an uncompressed point.
static size_t public_prefix(unsigned char *der, size_t width) {
    size_t oid_size = width == 32 ? sizeof(p256_oid) : sizeof(p384_oid);
    size_t alg = sizeof(ec_oid) + oid_size;
    der[0] = 0x30;
    der[1] = (unsigned char)(alg + 2 * width + 6);
    der[2] = 0x30;
    der[3] = (unsigned char)alg;
    memcpy(der + 4, ec_oid, sizeof(ec_oid));
    memcpy(der + 4 + sizeof(ec_oid), width == 32 ? p256_oid : p384_oid, oid_size);
    unsigned char *bits = der + 4 + alg;
    bits[0] = 3;
    bits[1] = (unsigned char)(2 * width + 2);
    bits[2] = 0;
    return 7 + alg;
}

int compat_ec_encode(const EVP_PKEY *key, unsigned char *der, int public_key) {
    size_t width = key->ec_size;
    size_t point = 2 * width + 1;
    if (public_key) {
        size_t prefix = public_prefix(der, width);
        memcpy(der + prefix, key->data + width, point);
        return (int)(prefix + point);
    }
    size_t oid_size = width == 32 ? sizeof(p256_oid) : sizeof(p384_oid);
    size_t body = 5 + width + 2 + oid_size + 5 + point;
    unsigned char *p = der;
    *p++ = 0x30;
    if (body >= 128) *p++ = 0x81;
    *p++ = (unsigned char)body;
    *p++ = 2;
    *p++ = 1;
    *p++ = 1;
    *p++ = 4;
    *p++ = (unsigned char)width;
    memcpy(p, key->data, width);
    p += width;
    *p++ = 0xa0;
    *p++ = (unsigned char)oid_size;
    memcpy(p, width == 32 ? p256_oid : p384_oid, oid_size);
    p += oid_size;
    *p++ = 0xa1;
    *p++ = (unsigned char)(point + 3);
    *p++ = 3;
    *p++ = (unsigned char)(point + 1);
    *p++ = 0;
    memcpy(p, key->data + width, point);
    return (int)(p + point - der);
}

static EVP_PKEY *new_ec(size_t width, int private_key) {
    size_t raw = 3 * width + 1;
    EVP_PKEY *key = calloc(1, sizeof(*key) + raw + (private_key ? 167 : 0));
    if (!key) {
        compat_error(NO_MEMORY);
        return NULL;
    }
    atomic_init(&key->refs, 1);
    key->type = EVP_PKEY_EC;
    key->length = raw;
    key->ec_size = width;
    if (private_key) key->der = key->data + raw;
    return key;
}

EVP_PKEY *compat_ec_generate(size_t width) {
    if (width != 32 && width != 48) return NULL;
    EVP_PKEY *key = new_ec(width, 1);
    if (!key) return NULL;
    if (!bhash_compat_ec_generate((uintptr_t)key->data, width)) {
        EVP_PKEY_free(key);
        return NULL;
    }
    key->der_length = (size_t)compat_ec_encode(key, key->der, 0);
    return key;
}

EVP_PKEY *compat_ec_private(const unsigned char *der, size_t length) {
    unsigned char raw[145];
    size_t width = (size_t)bhash_compat_ec_read_private((uintptr_t)raw, (uintptr_t)der, length);
    EVP_PKEY *key = width ? new_ec(width, 1) : NULL;
    if (key) {
        memcpy(key->data, raw, key->length);
        key->der_length = (size_t)compat_ec_encode(key, key->der, 0);
    }
    compat_clear(raw, sizeof(raw));
    return key;
}

EVP_PKEY *compat_ec_public(const unsigned char *point, size_t length, size_t width) {
    if (!point || (width != 32 && width != 48) || length != 2 * width + 1 ||
        !bhash_compat_ec_point((uintptr_t)point, width)) return NULL;
    EVP_PKEY *key = new_ec(width, 0);
    if (key) memcpy(key->data + width, point, length);
    return key;
}

EVP_PKEY *compat_ec_spki(const unsigned char *der, size_t length) {
    unsigned char prefix[26];
    for (size_t width = 32; width <= 48; width += 16) {
        size_t size = public_prefix(prefix, width);
        if (length == size + 2 * width + 1 && !memcmp(der, prefix, size))
            return compat_ec_public(der + size, length - size, width);
    }
    return NULL;
}

// ECDSA uses the leftmost order-length bits of the hash.
static void ec_digest(unsigned char *out, size_t width, const unsigned char *digest, size_t length) {
    if (length > width) length = width;
    memset(out, 0, width - length);
    memcpy(out + width - length, digest, length);
}

int compat_ec_sign(const EVP_PKEY *key, unsigned char *sig, size_t *siglen,
                   const unsigned char *digest, size_t length) {
    if (!key->der || !digest || !length) return compat_error(BAD_DIGEST);
    unsigned char hash[48];
    ec_digest(hash, key->ec_size, digest, length);
    int64_t size = bhash_compat_ec_sign((uintptr_t)sig, (uintptr_t)key->data, (uintptr_t)hash, key->ec_size);
    compat_clear(hash, sizeof(hash));
    if (!size) return compat_error(BAD_KEY);
    *siglen = (size_t)size;
    return 1;
}

int compat_ec_verify(const EVP_PKEY *key, const unsigned char *sig, size_t siglen,
                     const unsigned char *digest, size_t length) {
    if (!digest || !length) return compat_error(BAD_DIGEST);
    unsigned char hash[48];
    ec_digest(hash, key->ec_size, digest, length);
    int ok = (int)bhash_compat_ec_verify((uintptr_t)sig, siglen, (uintptr_t)(key->data + key->ec_size),
                                         (uintptr_t)hash, key->ec_size);
    compat_clear(hash, sizeof(hash));
    return ok;
}

int compat_ec_derive(const EVP_PKEY *key, const EVP_PKEY *peer, unsigned char *secret, size_t *length) {
    size_t width = key->ec_size;
    if (secret) {
        if (*length < width) return compat_error(BAD_ARGUMENT);
        if (!bhash_compat_ec_derive((uintptr_t)secret, (uintptr_t)key->data,
                                    (uintptr_t)(peer->data + width), width)) return compat_error(BAD_KEY);
    }
    *length = width;
    return 1;
}
