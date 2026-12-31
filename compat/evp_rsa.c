#include "internal.h"
#include <openssl/crypto.h>
#include <openssl/rsa.h>

enum { RSA_DER_CAPACITY = 4096, RSA_MAX_BYTES = 512 };

EVP_PKEY *compat_rsa_generate(int bits) {
    unsigned char der[RSA_DER_CAPACITY];
    int64_t length = bhash_compat_rsa_generate_sized((uintptr_t)der, sizeof(der), bits / 8);
    EVP_PKEY *key = length > 0 ? compat_key(der, (size_t)length) : NULL;
    compat_clear(der, sizeof(der));
    if (!key) compat_error(BAD_KEY);
    return key;
}

// Read exactly the first DER object, leaving the input pointer unchanged on error.
static size_t sequence_length(const unsigned char *data, long length) {
    if (!data || length < 2) return 0;
    const unsigned char *end = data;
    size_t size;
    if (!compat_der_field(&end, data + length, 0x30, &size) || end - data > 8192) return 0;
    return (size_t)(end - data);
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
        key = calloc(1, sizeof(*key) + RSA_MAX_BYTES);
        if (!key) {
            compat_error(NO_MEMORY);
            return NULL;
        }
        atomic_init(&key->refs, 1);
        key->type = EVP_PKEY_RSA;
        key->rsa_size = (int)bhash_compat_rsa_read_public_sized((uintptr_t)key->data, (uintptr_t)*data,
                                                              size, RSA_MAX_BYTES);
        key->length = (size_t)key->rsa_size;
        if (!key->rsa_size) {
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
    else length = (int)bhash_compat_rsa_encode_sized((uintptr_t)der, sizeof(der), (uintptr_t)key->data,
                                                     key->der_length, public_key, key->rsa_size);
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
    if (salt == RSA_PSS_SALTLEN_MAX || (sign && salt == RSA_PSS_SALTLEN_AUTO)) salt = key->rsa_size - size - 2;
    if (options->padding == RSA_PKCS1_PSS_PADDING && salt > key->rsa_size - size - 2)
        return compat_error(BAD_ARGUMENT);
    return (int)bhash_compat_rsa_signature_sized((uintptr_t)key->data, key->der_length, (uintptr_t)signature,
                                                (uintptr_t)digest, size, mgf_size, options->padding, salt,
                                                sign, key->rsa_size);
}
