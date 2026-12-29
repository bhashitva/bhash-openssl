#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/err.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(test) do { if (!(test)) { \
    fprintf(stderr, "AES-CBC failure at line %d: %s\n", __LINE__, #test); \
    exit(1); \
} } while (0)

static void known_answer(void) {
    // NIST SP 800-38A F.2.1, first two CBC blocks.
    const unsigned char key[] = "\x2b\x7e\x15\x16\x28\xae\xd2\xa6\xab\xf7\x15\x88\x09\xcf\x4f\x3c";
    const unsigned char iv[] = "\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f";
    const unsigned char plain[] =
        "\x6b\xc1\xbe\xe2\x2e\x40\x9f\x96\xe9\x3d\x7e\x11\x73\x93\x17\x2a"
        "\xae\x2d\x8a\x57\x1e\x03\xac\x9c\x9e\xb7\x6f\xac\x45\xaf\x8e\x51";
    const unsigned char expected[] =
        "\x76\x49\xab\xac\x81\x19\xb2\x46\xce\xe9\x8e\x9b\x12\xe9\x19\x7d"
        "\x50\x86\xcb\x9b\x50\x72\x19\xee\x95\xdb\x11\x3a\x91\x76\x78\xb2";
    unsigned char data[48];
    int n;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new(), *copy = EVP_CIPHER_CTX_new();
    CHECK(ctx && copy && EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv));
    CHECK(EVP_CIPHER_CTX_set_padding(ctx, 0));
    CHECK(EVP_EncryptUpdate(ctx, data, &n, plain, 19) && n == 16);
    CHECK(EVP_CIPHER_CTX_copy(copy, ctx));
    CHECK(EVP_EncryptUpdate(copy, data + 16, &n, plain + 19, 13) && n == 16);
    CHECK(EVP_EncryptFinal_ex(copy, data + 32, &n) && n == 0);
    CHECK(!memcmp(data, expected, 32));
    CHECK(EVP_DecryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv));
    CHECK(EVP_CIPHER_CTX_set_padding(ctx, 0));
    CHECK(EVP_DecryptUpdate(ctx, data, &n, data, 32) && n == 32);
    CHECK(EVP_DecryptFinal_ex(ctx, data + 32, &n) && n == 0);
    CHECK(!memcmp(data, plain, 32));
    EVP_CIPHER_CTX_free(copy);
    EVP_CIPHER_CTX_free(ctx);
}

static int process(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher, int encrypt, unsigned int padding,
                   const unsigned char *key, const unsigned char *iv, const unsigned char *input,
                   int length, unsigned char *output) {
    OSSL_PARAM params[] = {OSSL_PARAM_uint(OSSL_CIPHER_PARAM_PADDING, &padding), OSSL_PARAM_END};
    CHECK(EVP_CipherInit_ex2(ctx, cipher, key, iv, encrypt, params));
    CHECK(EVP_CIPHER_CTX_get_block_size(ctx) == 16 && EVP_CIPHER_CTX_get_iv_length(ctx) == 16);
    CHECK(EVP_CIPHER_CTX_get_key_length(ctx) == EVP_CIPHER_get_key_length(cipher));
    int n, used = 0;
    const int chunks[] = {1, 15, 16, 3, 29, 17, 64};
    for (int offset = 0, i = 0; offset < length; ++i) {
        int chunk = chunks[i % 7];
        if (chunk > length - offset) chunk = length - offset;
        CHECK(EVP_CipherUpdate(ctx, output + used, &n, input + offset, chunk));
        offset += chunk;
        used += n;
        int expected = (offset - (!encrypt && padding)) & ~15;
        CHECK(used == expected);
    }
    CHECK(EVP_CipherFinal_ex(ctx, output + used, &n));
    return used + n;
}

static void bad_inputs(EVP_CIPHER_CTX *ctx, const EVP_CIPHER *cipher,
                       const unsigned char *key, const unsigned char *iv) {
    unsigned char block[16] = {0}, wire[32], output[32];
    int n;
    const unsigned char invalid[] = {0, 17, 2};
    for (size_t i = 0; i < sizeof(invalid); ++i) {
        block[15] = invalid[i];
        CHECK(process(ctx, cipher, 1, 0, key, iv, block, 16, wire) == 16);
        CHECK(EVP_DecryptInit_ex(ctx, cipher, NULL, key, iv));
        CHECK(EVP_CIPHER_CTX_set_padding(ctx, 1));
        CHECK(EVP_DecryptUpdate(ctx, output, &n, wire, 16) && n == 0);
        memset(output, 0xa5, sizeof(output));
        CHECK(!EVP_DecryptFinal_ex(ctx, output, &n) && n == 0 && output[0] == 0xa5);
        ERR_clear_error();
    }
    for (int enc = 0; enc <= 1; ++enc) {
        CHECK(EVP_CipherInit_ex(ctx, cipher, NULL, key, iv, enc));
        CHECK(EVP_CIPHER_CTX_set_padding(ctx, 0));
        CHECK(EVP_CipherUpdate(ctx, output, &n, block, 15) && n == 0);
        CHECK(!EVP_CipherFinal_ex(ctx, output, &n) && n == 0);
        ERR_clear_error();
    }
    CHECK(EVP_DecryptInit_ex(ctx, cipher, NULL, key, iv));
    CHECK(EVP_DecryptFinal_ex(ctx, output, &n) && n == 0);
    CHECK(EVP_DecryptInit_ex(ctx, cipher, NULL, key, iv));
    CHECK(EVP_CIPHER_CTX_set_padding(ctx, 1));
    CHECK(!EVP_DecryptFinal_ex(ctx, output, &n) && n == 0);
    ERR_clear_error();
    CHECK(EVP_DecryptInit_ex(ctx, cipher, NULL, key, iv));
    CHECK(EVP_DecryptUpdate(ctx, output, &n, wire, 15) && n == 0);
    CHECK(!EVP_DecryptFinal_ex(ctx, output, &n) && n == 0);
    ERR_clear_error();
}

static void exchange(FILE *file, int encrypt) {
    const EVP_CIPHER *ciphers[] = {EVP_aes_128_cbc(), EVP_aes_192_cbc(), EVP_aes_256_cbc()};
    const int lengths[] = {0, 1, 15, 16, 17, 31, 32, 33, 255, 256, 257};
    unsigned char key[32], iv[16], plain[257], wire[288], output[288];
    for (int i = 0; i < 32; ++i) key[i] = (unsigned char)(3*i + 1);
    for (int i = 0; i < 16; ++i) iv[i] = (unsigned char)(5*i + 9);
    for (int i = 0; i < 257; ++i) plain[i] = (unsigned char)(7*i + 2);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    CHECK(ctx);
    for (int k = 0; k < 3; ++k) {
        const EVP_CIPHER *cipher = ciphers[k];
        CHECK(EVP_CIPHER_get_mode(cipher) == EVP_CIPH_CBC_MODE && EVP_CIPHER_get_key_length(cipher) == 16 + 8*k);
        CHECK(EVP_CIPHER_get_block_size(cipher) == 16 && EVP_CIPHER_get_iv_length(cipher) == 16);
        bad_inputs(ctx, cipher, key, iv);
        for (unsigned int pad = 0; pad <= 1; ++pad) {
            for (size_t i = 0; i < sizeof(lengths)/sizeof(*lengths); ++i) {
                int len = lengths[i];
                if (!pad && len % 16) continue;
                int size = pad ? (len / 16 + 1) * 16 : len;
                iv[0] = (unsigned char)(2*i + pad);
                if (encrypt) {
                    CHECK(process(ctx, cipher, 1, pad, key, iv, plain, len, wire) == size);
                    CHECK(fwrite(wire, 1, size, file) == (size_t)size);
                } else {
                    CHECK(fread(wire, 1, size, file) == (size_t)size);
                    CHECK(process(ctx, cipher, 0, pad, key, iv, wire, size, output) == len);
                    CHECK(!memcmp(output, plain, len));
                }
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
    printf("AES-CBC %s %s passed for AES-128, AES-192 and AES-256\n", argv[1], argv[2]);
    return 0;
}
