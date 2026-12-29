#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(test) do { if (!(test)) { \
    fprintf(stderr, "AEAD failure at line %d: %s\n", __LINE__, #test); \
    exit(1); \
} } while (0)

static void gcm_vector(void) {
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
        CHECK(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, (int)iv_length, NULL));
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
    if (result != valid || bytes != 0) {
        fprintf(stderr, "finalization mismatch for IV=%zu AAD=%d payload=%d tag=%d expected=%d result=%d bytes=%d\n",
                iv_length, aad_length, length, tag_length, valid, result, bytes);
        exit(1);
    }
    if (!valid) ERR_clear_error();
    if (encrypt) {
        OSSL_PARAM params[] = {OSSL_PARAM_octet_string(OSSL_CIPHER_PARAM_AEAD_TAG, tag, tag_length), OSSL_PARAM_END};
        CHECK(EVP_CIPHER_CTX_get_params(ctx, params));
    }
}

static void chacha_vector(void) {
    // RFC 8439 section 2.8.2
    const unsigned char iv[] = {7,0,0,0,0x40,0x41,0x42,0x43,0x44,0x45,0x46,0x47};
    const unsigned char aad[] = {0x50,0x51,0x52,0x53,0xc0,0xc1,0xc2,0xc3,0xc4,0xc5,0xc6,0xc7};
    const unsigned char plaintext[] =
        "Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, "
        "sunscreen would be it.";
    const unsigned char ciphertext[] =
        "\xd3\x1a\x8d\x34\x64\x8e\x60\xdb\x7b\x86\xaf\xbc\x53\xef\x7e\xc2"
        "\xa4\xad\xed\x51\x29\x6e\x08\xfe\xa9\xe2\xb5\xa7\x36\xee\x62\xd6"
        "\x3d\xbe\xa4\x5e\x8c\xa9\x67\x12\x82\xfa\xfb\x69\xda\x92\x72\x8b"
        "\x1a\x71\xde\x0a\x9e\x06\x0b\x29\x05\xd6\xa5\xb6\x7e\xcd\x3b\x36"
        "\x92\xdd\xbd\x7f\x2d\x77\x8b\x8c\x98\x03\xae\xe3\x28\x09\x1b\x58"
        "\xfa\xb3\x24\xe4\xfa\xd6\x75\x94\x55\x85\x80\x8b\x48\x31\xd7\xbc"
        "\x3f\xf4\xde\xf0\x8e\x4b\x7a\x9d\xe5\x76\xd2\x65\x86\xce\xc6\x4b\x61\x16";
    const unsigned char expected[] = {
        0x1a,0xe1,0x0b,0x59,0x4f,0x09,0xe2,0x6a,0x7e,0x90,0x2e,0xcb,0xd0,0x60,0x06,0x91
    };
    unsigned char key[32], data[sizeof(plaintext)], tag[16];
    for (int i = 0; i < 32; ++i) key[i] = (unsigned char)(0x80 + i);
    const EVP_CIPHER *cipher = EVP_chacha20_poly1305();
    CHECK(EVP_CIPHER_get_key_length(cipher) == 32 && EVP_CIPHER_get_iv_length(cipher) == 12);
    CHECK(EVP_CIPHER_get_mode(cipher) == EVP_CIPH_STREAM_CIPHER);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new(), *copy = EVP_CIPHER_CTX_new();
    CHECK(ctx && copy && EVP_EncryptInit_ex2(ctx, cipher, key, iv, NULL));
    int n;
    CHECK(EVP_EncryptUpdate(ctx, NULL, &n, aad, sizeof(aad)) && n == sizeof(aad));
    CHECK(EVP_EncryptUpdate(ctx, data, &n, plaintext, 63) && n == 63);
    CHECK(EVP_CIPHER_CTX_copy(copy, ctx));
    CHECK(EVP_EncryptUpdate(copy, data + 63, &n, plaintext + 63, 51) && n == 51);
    CHECK(EVP_EncryptFinal_ex(copy, data + 114, &n) && n == 0);
    CHECK(EVP_CIPHER_CTX_ctrl(copy, EVP_CTRL_AEAD_GET_TAG, sizeof(tag), tag));
    CHECK(!memcmp(data, ciphertext, sizeof(ciphertext) - 1) && !memcmp(tag, expected, sizeof(tag)));
    CHECK(EVP_DecryptInit_ex(ctx, cipher, NULL, NULL, NULL));
    CHECK(!EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_IVLEN, 8, NULL));
    ERR_clear_error();
    CHECK(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, sizeof(tag), tag));
    CHECK(EVP_DecryptInit_ex(ctx, NULL, NULL, key, iv));
    CHECK(EVP_DecryptUpdate(ctx, NULL, &n, aad, sizeof(aad)));
    CHECK(EVP_DecryptUpdate(ctx, data, &n, ciphertext, 114) && n == 114);
    CHECK(EVP_DecryptFinal_ex(ctx, data + 114, &n) && n == 0);
    CHECK(!memcmp(data, plaintext, sizeof(plaintext) - 1));
    EVP_CIPHER_CTX_free(copy);
    EVP_CIPHER_CTX_free(ctx);
}

static void exchange(FILE *file, int encrypt, int chacha) {
    const EVP_CIPHER *ciphers[] = {EVP_aes_128_gcm(), EVP_aes_192_gcm(), EVP_aes_256_gcm(),
                                  EVP_chacha20_poly1305()};
    const struct { int iv, aad, data, tag; } cases[] = {
        {12, 0, 0, 16}, {12, 23, 0, 16}, {12, 0, 1, 12}, {12, 17, 16, 16},
        {8, 31, 79, 12}, {60, 20, 60, 16}, {12, 33, 257, 16},
        {12, 16, 63, 16}, {12, 15, 64, 16}, {12, 32, 65, 16}, {12, 31, 129, 12}
    };
    unsigned char key[32], iv[60], aad[33], plain[257], data[258], tag[16];
    for (int i = 0; i < 32; ++i) key[i] = (unsigned char)(5*i + 3);
    for (int i = 0; i < 60; ++i) iv[i] = (unsigned char)(7*i + 11);
    for (int i = 0; i < 33; ++i) aad[i] = (unsigned char)(9*i + 1);
    for (int i = 0; i < 257; ++i) plain[i] = (unsigned char)(13*i + 2);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    CHECK(ctx);
    for (int k = chacha ? 3 : 0; k < (chacha ? 4 : 3); ++k) {
        CHECK(EVP_CIPHER_get_key_length(ciphers[k]) == (chacha ? 32 : 16 + 8*k));
        CHECK(EVP_CIPHER_get_iv_length(ciphers[k]) == 12 && EVP_CIPHER_get_mode(ciphers[k]) == (chacha ? EVP_CIPH_STREAM_CIPHER : EVP_CIPH_GCM_MODE));
        for (size_t i = 0; i < sizeof(cases)/sizeof(*cases); ++i) {
            if (chacha && cases[i].iv != 12) continue;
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
                // Bhash requires an explicit tag. The OpenSSL ChaCha20-Poly1305
                // provider expects the caller to supply one before finalization.
#if !defined(BHASH_OPENSSL_EVP_H) || defined(BHASH_REFERENCE)
                if (chacha) continue;
#endif
                memcpy(data, wire, length);
                crypt(ctx, ciphers[k], 0, key, iv, cases[i].iv, aad, cases[i].aad, data, length, tag, 0, 0);
            }
        }
    }
    if (!encrypt) CHECK(fgetc(file) == EOF && !ferror(file));
    EVP_CIPHER_CTX_free(ctx);
}

int main(int argc, char **argv) {
    CHECK((argc == 3 || (argc == 4 && !strcmp(argv[3], "chacha"))) &&
          (!strcmp(argv[1], "encrypt") || !strcmp(argv[1], "decrypt")));
    int chacha = argc == 4;
    int encrypt = !strcmp(argv[1], "encrypt");
    if (chacha) chacha_vector();
    else gcm_vector();
#ifdef _WIN32
    FILE *file = NULL;
    CHECK(!fopen_s(&file, argv[2], encrypt ? "wb" : "rb"));
#else
    FILE *file = fopen(argv[2], encrypt ? "wb" : "rb");
#endif
    CHECK(file);
    exchange(file, encrypt, chacha);
    CHECK(!fclose(file));
    printf("%s %s %s passed\n", chacha ? "ChaCha20-Poly1305" : "AES-GCM", argv[1], argv[2]);
    return 0;
}
