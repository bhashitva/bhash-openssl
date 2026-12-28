// Independent AES-128-GCM reference for a single 0-RTT STREAM frame.
// The OpenSSL callback supplies the early traffic secret. Use libcrypto
// for HKDF expansion, packet protection and header protection.
#include <openssl/evp.h>
#ifdef _WIN32
typedef struct evp_cipher_st EVP_CIPHER;
typedef struct evp_cipher_ctx_st EVP_CIPHER_CTX;
extern unsigned char *HMAC(const EVP_MD *, const void *, int, const unsigned char *,
                           size_t, unsigned char *, unsigned int *);
extern const EVP_CIPHER *EVP_aes_128_ecb(void);
extern const EVP_CIPHER *EVP_aes_128_gcm(void);
extern EVP_CIPHER_CTX *EVP_CIPHER_CTX_new(void);
extern void EVP_CIPHER_CTX_free(EVP_CIPHER_CTX *);
extern int EVP_CipherInit_ex(EVP_CIPHER_CTX *, const EVP_CIPHER *, ENGINE *,
                            const unsigned char *, const unsigned char *, int);
extern int EVP_CipherUpdate(EVP_CIPHER_CTX *, unsigned char *, int *, const unsigned char *, int);
extern int EVP_CipherFinal_ex(EVP_CIPHER_CTX *, unsigned char *, int *);
extern int EVP_CIPHER_CTX_ctrl(EVP_CIPHER_CTX *, int, int, void *);
#define EVP_CTRL_AEAD_GET_TAG 0x10
#define EVP_CTRL_AEAD_SET_TAG 0x11
#else
#include <openssl/hmac.h>
#endif

static void expand_label(const unsigned char *secret, const char *label, unsigned char *out, size_t size) {
    unsigned char input[32] = {0, (unsigned char)size};
    size_t length = strlen(label);
    assert(length <= sizeof(input) - 5);
    input[2] = (unsigned char)length;
    memcpy(input + 3, label, length);
    input[4 + length] = 1;
    unsigned char digest[32];
    unsigned int produced;
    assert(HMAC(EVP_sha256(), secret, 32, input, 5 + length, digest, &produced));
    assert(produced == sizeof(digest));
    memcpy(out, digest, size);
}

static void mask_header(unsigned char *packet, const unsigned char *hp) {
    unsigned char mask[16];
    int size;
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    assert(ctx && EVP_CipherInit_ex(ctx, EVP_aes_128_ecb(), NULL, hp, NULL, 1));
    assert(EVP_CipherUpdate(ctx, mask, &size, packet + 29, 16) && size == 16);
    EVP_CIPHER_CTX_free(ctx);
    packet[0] ^= mask[0] & 15;
    packet[25] ^= mask[1];
    packet[26] ^= mask[2];
}

// The fixture uses eight-byte connection IDs, packet number zero and
// a two-byte packet number encoding. The first stream carries five bytes.
static void early_packet(unsigned char *packet, const unsigned char *secret, int encrypt) {
    unsigned char key[16], iv[12], hp[16];
    expand_label(secret, "tls13 quic key", key, sizeof(key));
    expand_label(secret, "tls13 quic iv", iv, sizeof(iv));
    expand_label(secret, "tls13 quic hp", hp, sizeof(hp));
    if (!encrypt) mask_header(packet, hp);
    assert(packet[0] == 0xd1 && packet[25] == 0 && packet[26] == 0);
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int size;
    assert(ctx && EVP_CipherInit_ex(ctx, EVP_aes_128_gcm(), NULL, key, iv, encrypt));
    assert(EVP_CipherUpdate(ctx, NULL, &size, packet, 27));
    assert(EVP_CipherUpdate(ctx, packet + 27, &size, packet + 27, 9) && size == 9);
    if (!encrypt) assert(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_SET_TAG, 16, packet + 36));
    assert(EVP_CipherFinal_ex(ctx, packet + 36, &size) && size == 0);
    if (encrypt) {
        assert(EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_AEAD_GET_TAG, 16, packet + 36));
        mask_header(packet, hp);
    }
    EVP_CIPHER_CTX_free(ctx);
}
