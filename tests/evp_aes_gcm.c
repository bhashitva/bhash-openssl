#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(test) do { if (!(test)) { \
    fprintf(stderr, "AES-GCM failure at line %d: %s\n", __LINE__, #test); \
    exit(1); \
} } while (0)

static void known_answer(void) {
    // NIST GCM example with a zero key, IV and one plaintext block.
    const unsigned char ciphertext[] = {
        0x03,0x88,0xda,0xce,0x60,0xb6,0xa3,0x92,0xf3,0x28,0xc2,0xb9,0x71,0xb2,0xfe,0x78
    };
    const unsigned char expected[] = {
        0xab,0x6e,0x47,0xd4,0x2c,0xec,0x13,0xbd,0xf5,0x3a,0x67,0xb2,0x12,0x57,0xbd,0xdf
    };
    unsigned char key[16] = {0}, iv[12] = {0}, block[16] = {0}, tag[16];
    int bytes;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    CHECK(ctx && EVP_EncryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, key, iv));
    CHECK(EVP_EncryptUpdate(ctx, block, &bytes, block, 1) && bytes == 1);
    CHECK(EVP_EncryptUpdate(ctx, block + 1, &bytes, block + 1, 15) && bytes == 15);
    CHECK(EVP_EncryptFinal_ex(ctx, block, &bytes) && bytes == 0);
    CHECK(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag));
    CHECK(!memcmp(block, ciphertext, 16) && !memcmp(tag, expected, 16));
    CHECK(EVP_CIPHER_CTX_reset(ctx));
    CHECK(EVP_DecryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, key, iv));
    CHECK(EVP_DecryptUpdate(ctx, block, &bytes, ciphertext, 5) && bytes == 5);
    EVP_CIPHER_CTX *copy = EVP_CIPHER_CTX_new();
    CHECK(copy && EVP_CIPHER_CTX_copy(copy, ctx));
    CHECK(EVP_DecryptUpdate(copy, block + 5, &bytes, ciphertext + 5, 11) && bytes == 11);
    CHECK(EVP_CIPHER_CTX_ctrl(copy, EVP_CTRL_GCM_SET_TAG, 16, tag));
    CHECK(EVP_DecryptFinal_ex(copy, block, &bytes) && bytes == 0);
    CHECK(!memcmp(block, key, sizeof(block)));
    EVP_CIPHER_CTX_free(copy);
    EVP_CIPHER_CTX_free(ctx);
}

static void crypt(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher, int encrypt, const unsigned char *key,
                  const unsigned char *iv, size_t iv_length, const unsigned char *aad, int aad_length,
                  unsigned char *data, int length, unsigned char *tag, int tag_length, int valid) {
    int bytes;
    if (encrypt) {
        CHECK(EVP_EncryptInit_ex(ctx, cipher, NULL, NULL, NULL));
        CHECK(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, (int)iv_length, NULL));
        CHECK(EVP_EncryptInit_ex(ctx, NULL, NULL, key, iv));
    } else {
        OSSL_PARAM params[] = {OSSL_PARAM_size_t(OSSL_CIPHER_PARAM_IVLEN, &iv_length), OSSL_PARAM_END};
        CHECK(EVP_DecryptInit_ex2(ctx, cipher, key, iv, params));
    }
    CHECK(EVP_CIPHER_CTX_get_iv_length(ctx) == (int)iv_length);
    CHECK(EVP_CIPHER_CTX_get_key_length(ctx) == EVP_CIPHER_get_key_length(cipher));
    CHECK(EVP_CIPHER_CTX_get_block_size(ctx) == 1 && EVP_CIPHER_CTX_is_encrypting(ctx) == encrypt);

    for (int offset = 0; offset < aad_length;) {
        int chunk = aad_length - offset;
        if (chunk > 7) chunk = 7;
        CHECK(EVP_CipherUpdate(ctx, NULL, &bytes, aad + offset, chunk) && bytes == chunk);
        offset += chunk;
    }
    const int chunks[] = {1, 15, 17, 3, 32};
    for (int offset = 0, i = 0; offset < length; ++i) {
        int chunk = chunks[i % 5];
        if (chunk > length - offset) chunk = length - offset;
        CHECK(EVP_CipherUpdate(ctx, data + offset, &bytes, data + offset, chunk) && bytes == chunk);
        offset += chunk;
    }
    if (!encrypt && tag_length) {
        OSSL_PARAM params[] = {OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG, tag, tag_length), OSSL_PARAM_END};
        CHECK(EVP_CIPHER_CTX_set_params(ctx, params));
    }
    int result = encrypt ? EVP_EncryptFinal_ex(ctx, data + length, &bytes) :
                           EVP_DecryptFinal_ex(ctx, data + length, &bytes);
    CHECK(result == valid && bytes == 0);
    if (!valid) ERR_clear_error();
    if (encrypt) {
        OSSL_PARAM params[] = {OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG, tag, tag_length), OSSL_PARAM_END};
        CHECK(EVP_CIPHER_CTX_get_params(ctx, params));
    }
}

static void exchange(FILE *file, int encrypt) {
    const EVP_CIPHER *ciphers[] = {EVP_aes_128_gcm(), EVP_aes_192_gcm(), EVP_aes_256_gcm()};
    const struct { int iv, aad, data, tag; } cases[] = {
        {12, 0, 0, 16}, {12, 23, 0, 16}, {12, 0, 1, 12}, {12, 17, 16, 16},
        {8, 31, 79, 12}, {60, 20, 60, 16}, {12, 33, 257, 16}
    };
    unsigned char key[32], iv[60], aad[33], plain[257], data[258], tag[16];
    for (int i = 0; i < 32; ++i) key[i] = (unsigned char)(5*i + 3);
    for (int i = 0; i < 60; ++i) iv[i] = (unsigned char)(7*i + 11);
    for (int i = 0; i < 33; ++i) aad[i] = (unsigned char)(9*i + 1);
    for (int i = 0; i < 257; ++i) plain[i] = (unsigned char)(13*i + 2);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    CHECK(ctx);
    for (int k = 0; k < 3; ++k) {
        CHECK(EVP_CIPHER_get_key_length(ciphers[k]) == 16 + 8*k);
        CHECK(EVP_CIPHER_get_iv_length(ciphers[k]) == 12 && EVP_CIPHER_get_mode(ciphers[k]) == EVP_CIPH_GCM_MODE);
        for (size_t i = 0; i < sizeof(cases)/sizeof(*cases); ++i) {
            int length = cases[i].data, tags = cases[i].tag;
            iv[0] = (unsigned char)i;
            if (encrypt) {
                memcpy(data, plain, length);
                crypt(ctx, ciphers[k], 1, key, iv, cases[i].iv, aad, cases[i].aad, data, length, tag, tags, 1);
                CHECK(fwrite(data, 1, length, file) == (size_t)length && fwrite(tag, 1, tags, file) == (size_t)tags);
            } else {
                unsigned char wire[257];
                CHECK(fread(wire, 1, length, file) == (size_t)length && fread(tag, 1, tags, file) == (size_t)tags);
                memcpy(data, wire, length);
                crypt(ctx, ciphers[k], 0, key, iv, cases[i].iv, aad, cases[i].aad, data, length, tag, tags, 1);
                CHECK(!memcmp(data, plain, length));
                memcpy(data, wire, length);
                tag[tags - 1] ^= 1;
                crypt(ctx, ciphers[k], 0, key, iv, cases[i].iv, aad, cases[i].aad, data, length, tag, tags, 0);
                tag[tags - 1] ^= 1;
                if (length) {
                    memcpy(data, wire, length);
                    data[length - 1] ^= 1;
                    crypt(ctx, ciphers[k], 0, key, iv, cases[i].iv, aad, cases[i].aad, data, length, tag, tags, 0);
                }
                if (cases[i].aad) {
                    memcpy(data, wire, length);
                    aad[0] ^= 1;
                    crypt(ctx, ciphers[k], 0, key, iv, cases[i].iv, aad, cases[i].aad, data, length, tag, tags, 0);
                    aad[0] ^= 1;
                }
                memcpy(data, wire, length);
                crypt(ctx, ciphers[k], 0, key, iv, cases[i].iv, aad, cases[i].aad, data, length, tag, 0, 0);
            }
        }
    }
    if (!encrypt) CHECK(fgetc(file) == EOF && !ferror(file));
    EVP_CIPHER_CTX_free(ctx);
}

int main(int argc, char **argv) {
    CHECK(argc == 3 && (!strcmp(argv[1], "encrypt") || !strcmp(argv[1], "decrypt")));
    int encrypt = !strcmp(argv[1], "encrypt");
    known_answer();
#ifdef _WIN32
    FILE *file = NULL;
    CHECK(!fopen_s(&file, argv[2], encrypt ? "wb" : "rb"));
#else
    FILE *file = fopen(argv[2], encrypt ? "wb" : "rb");
#endif
    CHECK(file);
    exchange(file, encrypt);
    CHECK(!fclose(file));
    printf("AES-GCM %s %s passed for AES-128, AES-192 and AES-256\n", argv[1], argv[2]);
    return 0;
}
