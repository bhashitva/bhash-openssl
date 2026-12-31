#include "internal.h"
#include <openssl/core_names.h>
#include <openssl/ec.h>

static const unsigned char p256_oid[] = {6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7};
static const unsigned char p384_oid[] = {6, 5, 0x2b, 0x81, 4, 0, 0x22};
static const unsigned char p521_oid[] = {6, 5, 0x2b, 0x81, 4, 0, 0x23};
static const unsigned char ec_oid[] = {6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1};

enum { EC_MAX_WIDTH = 66, EC_MAX_DER = 256 };

struct ec_curve {
    size_t width;
    const char *name;
    const char *alias;
    const unsigned char *oid;
    size_t oid_size;
};

static const struct ec_curve curves[] = {
    {32, "prime256v1", "P-256", p256_oid, sizeof(p256_oid)},
    {48, "secp384r1", "P-384", p384_oid, sizeof(p384_oid)},
    {66, "secp521r1", "P-521", p521_oid, sizeof(p521_oid)}
};

static const struct ec_curve *curve_for_width(size_t width) {
    for (size_t i = 0; i < sizeof(curves) / sizeof(curves[0]); ++i)
        if (curves[i].width == width) return &curves[i];
    return NULL;
}

size_t compat_ec_group(const char *name) {
    if (compat_same_name(name, "secp256r1")) return 32;
    for (size_t i = 0; i < sizeof(curves) / sizeof(curves[0]); ++i)
        if (compat_same_name(name, curves[i].name) || compat_same_name(name, curves[i].alias))
            return curves[i].width;
    return 0;
}

int EVP_PKEY_get_group_name(const EVP_PKEY *key, char *name, size_t capacity, size_t *length) {
    if (!key || key->type != EVP_PKEY_EC || (!name && !length)) return compat_error(BAD_ARGUMENT);
    const char *group = curve_for_width(key->ec_size)->name;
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

// All supported EC objects have a body shorter than 256 bytes.
static unsigned char *header(unsigned char *out, unsigned char tag, size_t length) {
    *out++ = tag;
    if (length >= 128) *out++ = 0x81;
    *out++ = (unsigned char)length;
    return out;
}

size_t compat_ec_algorithm(unsigned char *der, size_t width) {
    const struct ec_curve *curve = curve_for_width(width);
    size_t length = sizeof(ec_oid) + curve->oid_size;
    unsigned char *p = header(der, 0x30, length);
    memcpy(p, ec_oid, sizeof(ec_oid));
    memcpy(p + sizeof(ec_oid), curve->oid, curve->oid_size);
    return (size_t)(p - der) + length;
}

static size_t public_prefix(unsigned char *der, size_t width) {
    unsigned char algorithm[24];
    size_t alg = compat_ec_algorithm(algorithm, width);
    size_t bits = 2 * width + 2;
    unsigned char *p = header(der, 0x30, alg + bits + (bits >= 128 ? 3 : 2));
    memcpy(p, algorithm, alg);
    p = header(p + alg, 3, bits);
    *p++ = 0;
    return (size_t)(p - der);
}

int compat_ec_encode(const EVP_PKEY *key, unsigned char *der, int public_key) {
    size_t width = key->ec_size;
    size_t point = 2 * width + 1;
    unsigned char *p;
    if (public_key) {
        p = der + public_prefix(der, width);
    } else {
        const struct ec_curve *curve = curve_for_width(width);
        size_t bits = point + 1;
        size_t tagged = bits + (bits >= 128 ? 3 : 2);
        size_t body = 5 + width + 2 + curve->oid_size + tagged + (tagged >= 128 ? 3 : 2);
        p = header(der, 0x30, body);
        *p++ = 2;
        *p++ = 1;
        *p++ = 1;
        p = header(p, 4, width);
        memcpy(p, key->data, width);
        p = header(p + width, 0xa0, curve->oid_size);
        memcpy(p, curve->oid, curve->oid_size);
        p = header(p + curve->oid_size, 0xa1, tagged);
        p = header(p, 3, bits);
        *p++ = 0;
    }
    memcpy(p, key->data + width, point);
    return (int)(p + point - der);
}

static EVP_PKEY *new_ec(size_t width, int private_key) {
    size_t raw = 3 * width + 1;
    EVP_PKEY *key = calloc(1, sizeof(*key) + raw + (private_key ? EC_MAX_DER : 0));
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
    if (!curve_for_width(width)) return NULL;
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
    unsigned char raw[3 * EC_MAX_WIDTH + 1];
    size_t width = (size_t)bhash_compat_ec_read_private_sized((uintptr_t)raw, (uintptr_t)der, length, sizeof(raw));
    EVP_PKEY *key = width ? new_ec(width, 1) : NULL;
    if (key) {
        memcpy(key->data, raw, key->length);
        key->der_length = (size_t)compat_ec_encode(key, key->der, 0);
    }
    compat_clear(raw, sizeof(raw));
    return key;
}

EVP_PKEY *compat_ec_public(const unsigned char *point, size_t length, size_t width) {
    if (!point || !curve_for_width(width) || length != 2 * width + 1 ||
        !bhash_compat_ec_point((uintptr_t)point, width)) return NULL;
    EVP_PKEY *key = new_ec(width, 0);
    if (key) memcpy(key->data + width, point, length);
    return key;
}

EVP_PKEY *compat_ec_spki(const unsigned char *der, size_t length) {
    unsigned char prefix[32];
    for (size_t i = 0; i < sizeof(curves) / sizeof(curves[0]); ++i) {
        size_t width = curves[i].width;
        size_t size = public_prefix(prefix, width);
        if (length == size + 2 * width + 1 && !memcmp(der, prefix, size))
            return compat_ec_public(der + size, length - size, width);
    }
    return NULL;
}

// ECDSA uses the leftmost order-length bits of the hash.
static void ec_digest(unsigned char *out, size_t width, const unsigned char *digest, size_t length) {
    if (width == EC_MAX_WIDTH && length >= width) {
        // The order is 521 bits. Discard the low seven bits of the 66th byte.
        out[0] = digest[0] >> 7;
        for (size_t i = 1; i < width; ++i)
            out[i] = (unsigned char)((digest[i - 1] << 1) | (digest[i] >> 7));
        return;
    }
    if (length > width) length = width;
    memset(out, 0, width - length);
    memcpy(out + width - length, digest, length);
}

int compat_ec_sign(const EVP_PKEY *key, unsigned char *sig, size_t *siglen,
                   const unsigned char *digest, size_t length) {
    if (!key->der || !digest || !length) return compat_error(BAD_DIGEST);
    unsigned char hash[EC_MAX_WIDTH];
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
    unsigned char hash[EC_MAX_WIDTH];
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
