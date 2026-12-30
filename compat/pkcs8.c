#include "internal.h"
#include <openssl/core_names.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>

enum { DER_LIMIT = 8192, MAX_ROUNDS = 1000000, WRITE_ROUNDS = 100000 };
enum { SEQUENCE = 0x30, INTEGER = 2, OCTETS = 4, OID = 6, ASN_NULL = 5 };

static const unsigned char pbes2[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 5, 13};
static const unsigned char pbkdf2[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 5, 12};
static const unsigned char hmac[] = {0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 2};
static const unsigned char aes[] = {0x60, 0x86, 0x48, 1, 0x65, 3, 4, 1};
static const unsigned char rsa_algorithm[] = {
    0x30, 0x0d, 6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1, 5, 0
};
static const unsigned char p256_algorithm[] = {
    0x30, 0x13, 6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1, 6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7
};
static const unsigned char p384_algorithm[] = {
    0x30, 0x10, 6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1, 6, 5, 0x2b, 0x81, 4, 0, 0x22
};

struct der {
    const unsigned char *data;
    size_t size;
};

struct encryption {
    const EVP_CIPHER *cipher;
    const char *digest;
    unsigned int rounds;
    struct der salt, iv;
};

static int take(struct der *input, int tag, struct der *value) {
    const unsigned char *end = input->data + input->size;
    value->data = compat_der_field(&input->data, end, tag, &value->size);
    if (!value->data) return 0;
    input->size = (size_t)(end - input->data);
    return 1;
}

static int matches_oid(struct der *input, const unsigned char *oid, size_t size) {
    struct der value;
    return take(input, OID, &value) && value.size == size && !memcmp(value.data, oid, size);
}

static int number(struct der *input, unsigned int *out) {
    struct der value;
    if (!take(input, INTEGER, &value) || !value.size || value.size > 4 || (value.data[0] & 0x80) ||
        (value.size > 1 && !value.data[0] && !(value.data[1] & 0x80))) return 0;
    *out = 0;
    for (size_t i = 0; i < value.size; ++i) *out = *out * 256 + value.data[i];
    return 1;
}

static int algorithm_id(struct der *input, const unsigned char *oid, size_t length, struct der *params) {
    struct der alg;
    return take(input, SEQUENCE, &alg) && matches_oid(&alg, oid, length) &&
           take(&alg, SEQUENCE, params) && !alg.size;
}

static const char *read_prf(struct der *params) {
    if (!params->size) return "SHA1";
    struct der prf, oid, null_arg;
    if (!take(params, SEQUENCE, &prf) || params->size || !take(&prf, OID, &oid) ||
        oid.size != sizeof(hmac) + 1 || memcmp(oid.data, hmac, sizeof(hmac))) return NULL;
    if (prf.size && (!take(&prf, ASN_NULL, &null_arg) || null_arg.size || prf.size)) return NULL;
    switch (oid.data[sizeof(hmac)]) {
        case 7: return "SHA1";
        case 9: return "SHA256";
        case 10: return "SHA384";
        case 11: return "SHA512";
        default: return NULL;
    }
}

static int parse_envelope(struct der input, struct encryption *options, struct der *ciphertext) {
    struct der outer, params, kdf, scheme, oid;
    if (!take(&input, SEQUENCE, &outer) || input.size ||
        !algorithm_id(&outer, pbes2, sizeof(pbes2), &params) ||
        !take(&outer, OCTETS, ciphertext) || outer.size || !ciphertext->size || ciphertext->size % 16 ||
        !algorithm_id(&params, pbkdf2, sizeof(pbkdf2), &kdf) ||
        !take(&params, SEQUENCE, &scheme) || params.size ||
        !take(&scheme, OID, &oid) || oid.size != sizeof(aes) + 1 || memcmp(oid.data, aes, sizeof(aes)) ||
        !take(&scheme, OCTETS, &options->iv) || options->iv.size != 16 || scheme.size) return 0;
    switch (oid.data[sizeof(aes)]) {
        case 2: options->cipher = EVP_aes_128_cbc(); break;
        case 22: options->cipher = EVP_aes_192_cbc(); break;
        case 42: options->cipher = EVP_aes_256_cbc(); break;
        default: return 0;
    }
    if (!take(&kdf, OCTETS, &options->salt) || !options->salt.size || options->salt.size > 1024 ||
        !number(&kdf, &options->rounds) || !options->rounds || options->rounds > MAX_ROUNDS) return 0;
    if (kdf.size && *kdf.data == INTEGER) {
        unsigned int key_length;
        if (!number(&kdf, &key_length) || key_length != (unsigned int)EVP_CIPHER_get_key_length(options->cipher))
            return 0;
    }
    options->digest = read_prf(&kdf);
    return options->digest != NULL;
}

static int pkcs8_crypt(OSSL_LIB_CTX *libctx, const char *propq, const struct encryption *options,
                       const char *password, int length,
                 pem_password_cb *callback, void *userdata, int encrypt,
                 const unsigned char *input, size_t size, unsigned char *output) {
    char buffer[PEM_BUFSIZE] = {0};
    unsigned char key[32] = {0};
    EVP_CIPHER *cipher = NULL;
    EVP_CIPHER_CTX *ctx = NULL;
    EVP_KDF_CTX *kdf = NULL;
    int result = 0;
    if (!password) {
        if (callback) {
            length = callback(buffer, sizeof(buffer), encrypt, userdata);
            if (length < 0 || length > (int)sizeof(buffer)) goto done;
            password = buffer;
        } else {
            if (!userdata) goto done;
            password = userdata;
            size_t n = strlen(password);
            if (n > INT_MAX) goto done;
            length = (int)n;
        }
    }
    if (length < 0) goto done;
    cipher = EVP_CIPHER_fetch(libctx, EVP_CIPHER_get0_name(options->cipher), propq);
    if (!cipher) goto done;
    EVP_KDF *algorithm = EVP_KDF_fetch(libctx, "PBKDF2", propq);
    kdf = EVP_KDF_CTX_new(algorithm);
    EVP_KDF_free(algorithm);
    if (!kdf) goto done;
    unsigned int rounds = options->rounds;
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, (char *)options->digest, 0),
        OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_PROPERTIES, (char *)(propq ? propq : ""), 0),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, (void *)password, (size_t)length),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void *)options->salt.data, options->salt.size),
        OSSL_PARAM_construct_uint(OSSL_KDF_PARAM_ITER, &rounds),
        OSSL_PARAM_END
    };
    if (!EVP_KDF_derive(kdf, key, (size_t)EVP_CIPHER_get_key_length(cipher), params)) goto done;
    ctx = EVP_CIPHER_CTX_new();
    int first, last;
    if (ctx && EVP_CipherInit_ex(ctx, cipher, NULL, key, options->iv.data, encrypt) &&
        EVP_CipherUpdate(ctx, output, &first, input, (int)size) &&
        EVP_CipherFinal_ex(ctx, output + first, &last)) result = first + last;
done:
    EVP_CIPHER_CTX_free(ctx);
    EVP_CIPHER_free(cipher);
    EVP_KDF_CTX_free(kdf);
    compat_clear(key, sizeof(key));
    compat_clear(buffer, sizeof(buffer));
    return result;
}

static EVP_PKEY *private_info(const unsigned char *data, size_t length) {
    struct der input = {data, length}, outer, alg, value;
    unsigned int version;
    if (!take(&input, SEQUENCE, &outer) || input.size || !number(&outer, &version) || version ||
        !take(&outer, SEQUENCE, &alg) || !take(&outer, OCTETS, &value) || outer.size) return NULL;
    EVP_PKEY *key = compat_25519_decode(data, length, 0);
    return key ? key : compat_key(data, length);
}

EVP_PKEY *compat_pkcs8_decrypt(const unsigned char *data, size_t length, pem_password_cb *callback,
                               void *userdata, OSSL_LIB_CTX *libctx, const char *propq) {
    struct encryption options;
    struct der encrypted;
    if (!data || length > DER_LIMIT || !parse_envelope((struct der){data, length}, &options, &encrypted)) return NULL;
    unsigned char *plain = malloc(encrypted.size);
    if (!plain) return NULL;
    int size = pkcs8_crypt(libctx, propq, &options, NULL, 0, callback, userdata, 0, encrypted.data, encrypted.size, plain);
    EVP_PKEY *key = size > 0 ? private_info(plain, (size_t)size) : NULL;
    compat_clear(plain, encrypted.size);
    free(plain);
    return key;
}

// Write the DER fields from right to left. The fixed PBES2 header is less than
// 256 bytes, even with the largest supported ciphertext length.
static unsigned char *wrap(unsigned char *start, const unsigned char *end, unsigned char tag) {
    size_t length = (size_t)(end - start);
    *--start = (unsigned char)length;
    if (length >= 256) *--start = (unsigned char)(length >> 8);
    if (length >= 128) *--start = length >= 256 ? 0x82 : 0x81;
    *--start = tag;
    return start;
}

static unsigned char *prepend(unsigned char *end, const unsigned char *data, size_t length) {
    memcpy(end - length, data, length);
    return end - length;
}

static unsigned char *put(unsigned char *end, unsigned char tag, const unsigned char *data, size_t length) {
    return wrap(prepend(end, data, length), end, tag);
}

static unsigned char *encode_info(const EVP_PKEY *key, unsigned char *end) {
    if (!key || !key->der || !key->der_length || key->der_length > DER_LIMIT - 256) return NULL;
    if (key->type == EVP_PKEY_ED25519 || key->type == EVP_PKEY_X25519 ||
        key->type == EVP_PKEY_ML_DSA_44 || key->type == EVP_PKEY_ML_DSA_65 || key->type == EVP_PKEY_ML_DSA_87)
        return prepend(end, key->der, key->der_length);
    if (key->type != EVP_PKEY_RSA && key->type != EVP_PKEY_EC) return NULL;
    int size = i2d_PrivateKey(key, NULL);
    if (size <= 0 || size > DER_LIMIT - 256) return NULL;
    unsigned char *p = end - size;
    if (i2d_PrivateKey(key, &p) != size || p != end) return NULL;
    p = wrap(end - size, end, OCTETS);
    if (key->type == EVP_PKEY_RSA) p = prepend(p, rsa_algorithm, sizeof(rsa_algorithm));
    else if (key->ec_size == 32) p = prepend(p, p256_algorithm, sizeof(p256_algorithm));
    else p = prepend(p, p384_algorithm, sizeof(p384_algorithm));
    static const unsigned char version[] = {INTEGER, 1, 0};
    return wrap(prepend(p, version, sizeof(version)), end, SEQUENCE);
}

static unsigned char *encode_envelope(unsigned char *ciphertext, size_t length,
                                      const struct encryption *options, unsigned char aes_id) {
    unsigned char *end = ciphertext + length;
    unsigned char *p = wrap(ciphertext, end, OCTETS);
    unsigned char *alg_end = p;
    unsigned char oid[sizeof(aes) + 1];
    memcpy(oid, aes, sizeof(aes));
    oid[sizeof(aes)] = aes_id;
    p = put(p, OCTETS, options->iv.data, options->iv.size);
    p = wrap(put(p, OID, oid, sizeof(oid)), alg_end, SEQUENCE);

    unsigned char *kdf_end = p;
    static const unsigned char prf[] = {0x30, 0x0c, 6, 8, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 2, 9, 5, 0};
    p = prepend(p, prf, sizeof(prf));
    unsigned char rounds[] = {(unsigned char)(options->rounds >> 16), (unsigned char)(options->rounds >> 8),
                              (unsigned char)options->rounds};
    p = put(p, INTEGER, rounds, sizeof(rounds));
    p = put(p, OCTETS, options->salt.data, options->salt.size);
    p = wrap(p, kdf_end, SEQUENCE);
    p = wrap(put(p, OID, pbkdf2, sizeof(pbkdf2)), kdf_end, SEQUENCE);
    p = wrap(p, alg_end, SEQUENCE);
    p = wrap(put(p, OID, pbes2, sizeof(pbes2)), alg_end, SEQUENCE);
    return wrap(p, end, SEQUENCE);
}

int compat_pkcs8_write(BIO *bio, const EVP_PKEY *key, const EVP_CIPHER *cipher, const char *password,
                       int length, pem_password_cb *callback, void *userdata, OSSL_LIB_CTX *libctx,
                       const char *propq, int pem) {
    if (!bio || !key || length < 0) return compat_error(BAD_ARGUMENT);
    unsigned char aes_id = 0;
    if (EVP_CIPHER_is_a(cipher, "AES-128-CBC")) aes_id = 2;
    else if (EVP_CIPHER_is_a(cipher, "AES-192-CBC")) aes_id = 22;
    else if (EVP_CIPHER_is_a(cipher, "AES-256-CBC")) aes_id = 42;
    else if (cipher) return compat_error(BAD_CIPHER);

    unsigned char *plain = malloc(DER_LIMIT);
    unsigned char *encrypted = NULL;
    if (!plain) return compat_error(NO_MEMORY);
    unsigned char *end = plain + DER_LIMIT;
    unsigned char *start = encode_info(key, end);
    int ok = 0;
    if (!start) goto done;
    if (cipher) {
        unsigned char salt[16], iv[16];
        struct encryption options = {cipher, "SHA256", WRITE_ROUNDS, {salt, sizeof(salt)}, {iv, sizeof(iv)}};
        encrypted = malloc(DER_LIMIT + 256 + 16);
        if (!encrypted || RAND_bytes(salt, sizeof(salt)) != 1 || RAND_bytes(iv, sizeof(iv)) != 1) goto done;
        unsigned char *ciphertext = encrypted + 256;
        int size = pkcs8_crypt(libctx, propq, &options, password, length, callback, userdata, 1,
                               start, (size_t)(end - start), ciphertext);
        if (size <= 0) goto done;
        start = encode_envelope(ciphertext, (size_t)size, &options, aes_id);
        end = ciphertext + size;
    }
    if (pem) ok = compat_write_pem(bio, cipher ? "ENCRYPTED PRIVATE KEY" : "PRIVATE KEY",
                                   start, (size_t)(end - start));
    else ok = BIO_write(bio, start, (int)(end - start)) == end - start;
done:
    compat_clear(plain, DER_LIMIT);
    free(plain);
    if (encrypted) compat_clear(encrypted, DER_LIMIT + 256 + 16);
    free(encrypted);
    return ok ? 1 : compat_error(BAD_KEY);
}

int PEM_write_bio_PKCS8PrivateKey(BIO *bio, const EVP_PKEY *key, const EVP_CIPHER *cipher,
                                  const char *password, int length, pem_password_cb *callback, void *userdata) {
    return compat_pkcs8_write(bio, key, cipher, password, length, callback, userdata, NULL, NULL, 1);
}

int i2d_PKCS8PrivateKey_bio(BIO *bio, const EVP_PKEY *key, const EVP_CIPHER *cipher,
                            const char *password, int length, pem_password_cb *callback, void *userdata) {
    return compat_pkcs8_write(bio, key, cipher, password, length, callback, userdata, NULL, NULL, 0);
}

static int read_exact(BIO *bio, unsigned char *data, size_t size) {
    while (size) {
        int n = BIO_read(bio, data, (int)size);
        if (n <= 0) return 0;
        data += n;
        size -= (size_t)n;
    }
    return 1;
}

EVP_PKEY *d2i_PKCS8PrivateKey_bio(BIO *bio, EVP_PKEY **out, pem_password_cb *callback, void *userdata) {
    unsigned char data[DER_LIMIT];
    EVP_PKEY *key = NULL;
    if (!read_exact(bio, data, 2) || data[0] != SEQUENCE) goto done;
    size_t header = 2, length = data[1];
    if (length >= 128) {
        size_t count = length - 128;
        if (!count || count > 2 || !read_exact(bio, data + 2, count) || !data[2]) goto done;
        length = 0;
        while (count--) length = length * 256 + data[header++];
        if (length < 128) goto done;
    }
    if (length <= sizeof(data) - header && read_exact(bio, data + header, length))
        key = compat_pkcs8_decrypt(data, header + length, callback, userdata, NULL, NULL);
done:
    compat_clear(data, sizeof(data));
    if (!key) compat_error(BAD_KEY);
    else if (out) {
        EVP_PKEY_free(*out);
        *out = key;
    }
    return key;
}

int PEM_write_PKCS8PrivateKey(FILE *fp, const EVP_PKEY *key, const EVP_CIPHER *cipher,
                              const char *password, int length, pem_password_cb *callback, void *userdata) {
    BIO *bio = BIO_new_fp(fp, BIO_NOCLOSE);
    int ok = PEM_write_bio_PKCS8PrivateKey(bio, key, cipher, password, length, callback, userdata);
    BIO_free(bio);
    return ok;
}

int i2d_PKCS8PrivateKey_fp(FILE *fp, const EVP_PKEY *key, const EVP_CIPHER *cipher,
                           const char *password, int length, pem_password_cb *callback, void *userdata) {
    BIO *bio = BIO_new_fp(fp, BIO_NOCLOSE);
    int ok = i2d_PKCS8PrivateKey_bio(bio, key, cipher, password, length, callback, userdata);
    BIO_free(bio);
    return ok;
}

EVP_PKEY *d2i_PKCS8PrivateKey_fp(FILE *fp, EVP_PKEY **out, pem_password_cb *callback, void *userdata) {
    BIO *bio = BIO_new_fp(fp, BIO_NOCLOSE);
    EVP_PKEY *key = d2i_PKCS8PrivateKey_bio(bio, out, callback, userdata);
    BIO_free(bio);
    return key;
}
