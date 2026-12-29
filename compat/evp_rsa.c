#include "internal.h"
#include <openssl/crypto.h>
#include <openssl/rsa.h>

enum { RSA_DER_CAPACITY = 2048, RSA_BYTES = 256 };

EVP_PKEY *compat_rsa_generate(void) {
    unsigned char der[RSA_DER_CAPACITY];
    int64_t length = bhash_compat_rsa_generate((uintptr_t)der, sizeof(der));
    EVP_PKEY *key = length > 0 ? compat_key(der, (size_t)length) : NULL;
    compat_clear(der, sizeof(der));
    if (!key) compat_error(BAD_KEY);
    return key;
}

// Read exactly the first DER object, leaving the input pointer unchanged on error.
static size_t sequence_length(const unsigned char *data, long length) {
    if (!data || length < 2 || data[0] != 0x30) return 0;
    size_t size = data[1], header = 2;
    if (size & 0x80) {
        size_t count = size & 0x7f;
        if (!count || count > 2 || (size_t)length < 2 + count || !data[2]) return 0;
        size = 0;
        for (size_t i = 0; i < count; ++i) size = (size << 8) | data[header++];
        if (size < 128) return 0;
    }
    return size + header <= (size_t)length && size + header <= 8192 ? size + header : 0;
}

static EVP_PKEY *read_key(EVP_PKEY **out, const unsigned char **data, long length, int public_key) {
    size_t size = data ? sequence_length(*data, length) : 0;
    if (!size) {
        compat_error(BAD_KEY);
        return NULL;
    }
    EVP_PKEY *key = compat_25519_decode(*data, size, public_key);
    if (public_key && !key) key = compat_ec_spki(*data, size);
    if (public_key && !key) {
        key = calloc(1, sizeof(*key) + RSA_BYTES);
        if (!key) {
            compat_error(NO_MEMORY);
            return NULL;
        }
        atomic_init(&key->refs, 1);
        key->type = EVP_PKEY_RSA;
        key->length = RSA_BYTES;
        if (!bhash_compat_rsa_read_public((uintptr_t)key->data, (uintptr_t)*data, size)) {
            EVP_PKEY_free(key);
            key = NULL;
        }
    } else if (!public_key && !key) {
        key = compat_key(*data, size);
        if (key && key->type != EVP_PKEY_RSA && key->type != EVP_PKEY_EC && key->type != EVP_PKEY_ED25519) {
            EVP_PKEY_free(key);
            key = NULL;
        }
    }
    if (!key) {
        compat_error(BAD_KEY);
        return NULL;
    }
    if (out) {
        EVP_PKEY_free(*out);
        *out = key;
    }
    *data += size;
    return key;
}

EVP_PKEY *d2i_AutoPrivateKey(EVP_PKEY **out, const unsigned char **data, long length) {
    return read_key(out, data, length, 0);
}

EVP_PKEY *d2i_PUBKEY(EVP_PKEY **out, const unsigned char **data, long length) {
    return read_key(out, data, length, 1);
}

static int write_key(const EVP_PKEY *key, unsigned char **out, int public_key) {
    if (!key || (!public_key && !key->der) ||
        (key->type != EVP_PKEY_RSA && key->type != EVP_PKEY_EC &&
         key->type != EVP_PKEY_ED25519 && key->type != EVP_PKEY_X25519)) {
        compat_error(BAD_KEY);
        return -1;
    }
    unsigned char der[RSA_DER_CAPACITY];
    int length;
    if (key->type == EVP_PKEY_ED25519 || key->type == EVP_PKEY_X25519)
        length = compat_25519_encode(key, der, public_key);
    else if (key->type == EVP_PKEY_EC) length = compat_ec_encode(key, der, public_key);
    else length = (int)bhash_compat_rsa_encode((uintptr_t)der, sizeof(der), (uintptr_t)key->data,
                                               key->der_length, public_key);
    if (length > 0 && out) {
        if (*out) {
            memcpy(*out, der, (size_t)length);
            *out += length;
        } else {
            *out = OPENSSL_malloc((size_t)length);
            if (*out) memcpy(*out, der, (size_t)length);
            else length = 0;
        }
    }
    compat_clear(der, sizeof(der));
    if (length > 0) return length;
    compat_error(BAD_KEY);
    return -1;
}

int i2d_PrivateKey(const EVP_PKEY *key, unsigned char **out) { return write_key(key, out, 0); }
int i2d_PUBKEY(const EVP_PKEY *key, unsigned char **out) { return write_key(key, out, 1); }

int compat_rsa_signature(const EVP_PKEY *key, const struct rsa_options *options, int sign,
                         unsigned char *signature, const unsigned char *digest, size_t length) {
    int size = EVP_MD_get_size(options->digest);
    int mgf_size = options->mgf ? EVP_MD_get_size(options->mgf) : size;
    if (size <= 0 || length != (size_t)size || !digest) return compat_error(BAD_DIGEST);
    int salt = options->saltlen;
    if (salt == RSA_PSS_SALTLEN_DIGEST || (sign && salt == RSA_PSS_SALTLEN_AUTO_DIGEST_MAX)) salt = size;
    if (salt == RSA_PSS_SALTLEN_MAX || (sign && salt == RSA_PSS_SALTLEN_AUTO)) salt = RSA_BYTES - size - 2;
    if (options->padding == RSA_PKCS1_PSS_PADDING && salt > RSA_BYTES - size - 2)
        return compat_error(BAD_ARGUMENT);
    return (int)bhash_compat_rsa_signature((uintptr_t)key->data, key->der_length, (uintptr_t)signature,
                                          (uintptr_t)digest, size, mgf_size, options->padding, salt, sign);
}
