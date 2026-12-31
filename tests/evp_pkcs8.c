#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/params.h>
#include <openssl/pem.h>
#include <openssl/provider.h>
#include <openssl/x509.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(test) do { if (!(test)) { \
    fprintf(stderr, "PKCS8 EVP line %d: %s\n", __LINE__, #test); \
    unsigned long error; \
    while ((error = ERR_get_error()) != 0) fprintf(stderr, "PKCS8 EVP %s\n", ERR_error_string(error, NULL)); \
    exit(EXIT_FAILURE); \
} } while (0)

static char password[] = "interop-pass";
static char binary_password[] = {'b', 'i', 'n', 0, 'a', 'r', 'y'};

struct password_request {
    int writing, calls;
};

static int password_cb(char *buf, int size, int writing, void *userdata) {
    struct password_request *request = userdata;
    CHECK(request && writing == request->writing && size >= (int)sizeof(password));
    ++request->calls;
    memcpy(buf, password, sizeof(password) - 1);
    return (int)sizeof(password) - 1;
}

static int cancel(char *buf, int size, int writing, void *userdata) {
    (void)buf;
    (void)size;
    (void)writing;
    (void)userdata;
    return -1;
}

static void path(char *out, size_t capacity, const char *peer, const char *name, const char *suffix) {
    int size = snprintf(out, capacity, "%s-%s-%s", peer, name, suffix);
    CHECK(size > 0 && (size_t)size < capacity);
}

static BIO *file(const char *peer, const char *name, const char *suffix, const char *mode) {
    char filename[128];
    path(filename, sizeof(filename), peer, name, suffix);
    BIO *bio = BIO_new_file(filename, mode);
    CHECK(bio);
    return bio;
}

static void same_key(EVP_PKEY *a, EVP_PKEY *b) {
    unsigned char first[2048], second[2048], *p = first, *q = second;
    CHECK(a && b && EVP_PKEY_get_id(a) == EVP_PKEY_get_id(b));
    int size = i2d_PUBKEY(a, &p);
    CHECK(size > 0 && size == i2d_PUBKEY(b, &q) && !memcmp(first, second, (size_t)size));
}

static EVP_PKEY *generate(OSSL_LIB_CTX *libctx, const char *name) {
    if (!strcmp(name, "RSA")) return EVP_PKEY_Q_keygen(libctx, NULL, "RSA", (size_t)2048);
    if (!strcmp(name, "P256")) return EVP_PKEY_Q_keygen(libctx, NULL, "EC", "prime256v1");
    if (!strcmp(name, "P384")) return EVP_PKEY_Q_keygen(libctx, NULL, "EC", "secp384r1");
    if (!strcmp(name, "P521")) return EVP_PKEY_Q_keygen(libctx, NULL, "EC", "P-521");
    return EVP_PKEY_Q_keygen(libctx, NULL, name);
}

static void write_files(const char *peer, const char *name, const EVP_CIPHER *cipher) {
    OSSL_LIB_CTX *libctx = OSSL_LIB_CTX_new();
    CHECK(libctx);
    EVP_PKEY *key = generate(libctx, name);
    CHECK(key);
    BIO *bio = file(peer, name, "public.pem", "wb");
    CHECK(PEM_write_bio_PUBKEY_ex(bio, key, libctx, "provider=default") == 1);
    BIO_free(bio);
    bio = file(peer, name, "plain.pem", "wb");
    CHECK(PEM_write_bio_PrivateKey_ex(bio, key, NULL, NULL, 0, NULL, NULL, libctx, NULL) == 1);
    BIO_free(bio);
    bio = file(peer, name, "private.pem", "wb");
    EVP_CIPHER *fetched = EVP_CIPHER_fetch(libctx, EVP_CIPHER_get0_name(cipher), NULL);
    CHECK(fetched && EVP_PKEY_get0_provider(key) == EVP_CIPHER_get0_provider(fetched));
    struct password_request request = {1, 0};
    CHECK(PEM_write_bio_PrivateKey_ex(bio, key, fetched, NULL, 0, password_cb, &request, libctx, "provider=default") == 1);
    EVP_CIPHER_free(fetched);
    CHECK(request.calls == 1);
    BIO_free(bio);
    bio = file(peer, name, "private.der", "wb");
    CHECK(i2d_PKCS8PrivateKey_bio(bio, key, cipher, binary_password, sizeof(binary_password), NULL, NULL) == 1);
    BIO_free(bio);
    EVP_PKEY_free(key);
    OSSL_LIB_CTX_free(libctx);
}

static int binary_cb(char *buf, int size, int writing, void *userdata) {
    (void)userdata;
    CHECK(!writing && size >= (int)sizeof(binary_password));
    memcpy(buf, binary_password, sizeof(binary_password));
    return (int)sizeof(binary_password);
}

static void read_files(const char *peer, const char *name) {
    OSSL_LIB_CTX *libctx = OSSL_LIB_CTX_new();
    CHECK(libctx);
    BIO *bio = file(peer, name, "public.pem", "rb");
    EVP_PKEY *public_key = PEM_read_bio_PUBKEY_ex(bio, NULL, NULL, NULL, libctx, "provider=default");
    CHECK(public_key);
    OSSL_PROVIDER *provider = OSSL_PROVIDER_load(libctx, "default");
    CHECK(provider && EVP_PKEY_get0_provider(public_key) == provider);
    CHECK(OSSL_PROVIDER_unload(provider));
    BIO_free(bio);
    bio = file(peer, name, "plain.pem", "rb");
    EVP_PKEY *key = PEM_read_bio_PrivateKey_ex(bio, NULL, NULL, NULL, libctx, "");
    CHECK(key && EVP_PKEY_get0_provider(key) == EVP_PKEY_get0_provider(public_key));
    same_key(public_key, key);
    BIO_free(bio);
    EVP_PKEY_free(key);
    bio = file(peer, name, "private.pem", "rb");
    struct password_request request = {0, 0};
    key = PEM_read_bio_PrivateKey_ex(bio, NULL, password_cb, &request, libctx, "provider=default");
    CHECK(request.calls == 1);
    CHECK(key && EVP_PKEY_get0_provider(key) == EVP_PKEY_get0_provider(public_key));
    same_key(public_key, key);
    BIO_free(bio);
    EVP_PKEY_free(key);
    bio = file(peer, name, "private.der", "rb");
    key = d2i_PKCS8PrivateKey_bio(bio, NULL, binary_cb, NULL);
    same_key(public_key, key);
    BIO_free(bio);
    EVP_PKEY_free(key);
    EVP_PKEY_free(public_key);
    OSSL_LIB_CTX_free(libctx);
    printf("PEM context interoperability for %s from %s passed\n", name, peer);
}

// The Windows OpenSSL DLL and the MSVC test executable use different C runtimes.
#if !defined(_WIN32) || !defined(BHASH_REFERENCE)
static void check_file_apis(OSSL_LIB_CTX *libctx, EVP_PKEY *key) {
    FILE *fp = NULL;
#ifdef _WIN32
    CHECK(fopen_s(&fp, "pem-context.bin", "w+b") == 0);
#else
    fp = fopen("pem-context.bin", "w+b");
#endif
    CHECK(fp && PEM_write_PUBKEY_ex(fp, key, libctx, "provider=default") == 1);
    CHECK(PEM_write_PrivateKey_ex(fp, key, NULL, NULL, 0, NULL, NULL, libctx, "provider=default") == 1);
    CHECK(PEM_write_PrivateKey_ex(fp, key, EVP_aes_128_cbc(), NULL, 0, NULL, password, libctx, NULL) == 1);
    rewind(fp);
    EVP_PKEY *copy = PEM_read_PUBKEY_ex(fp, NULL, NULL, NULL, libctx, "provider=default");
    same_key(key, copy);
    EVP_PKEY_free(copy);
    copy = PEM_read_PrivateKey_ex(fp, NULL, NULL, NULL, libctx, NULL);
    same_key(key, copy);
    EVP_PKEY_free(copy);
    copy = PEM_read_PrivateKey_ex(fp, NULL, NULL, password, libctx, "provider=default");
    same_key(key, copy);
    EVP_PKEY_free(copy);
    CHECK(fclose(fp) == 0);
    puts("PEM context FILE APIs passed");
}
#endif

static void memory_tests(const char *peer) {
    OSSL_LIB_CTX *libctx = OSSL_LIB_CTX_new();
    CHECK(libctx);
    BIO *bio = file(peer, "ED25519", "private.pem", "rb");
    EVP_PKEY *key = PEM_read_bio_PrivateKey_ex(bio, NULL, NULL, password, libctx, NULL);
    BIO_free(bio);
    CHECK(key);
#if !defined(_WIN32) || !defined(BHASH_REFERENCE)
    check_file_apis(libctx, key);
#endif
    bio = BIO_new(BIO_s_mem());
    CHECK(bio && PEM_write_bio_PKCS8PrivateKey(bio, key, EVP_aes_256_cbc(), password,
                                              sizeof(password) - 1, NULL, NULL) == 1);
    CHECK(PEM_write_bio_PUBKEY_ex(bio, key, libctx, NULL) == 1);
    EVP_PKEY *copy = PEM_read_bio_PrivateKey(bio, NULL, NULL, password);
    same_key(key, copy);
    EVP_PKEY_free(copy);
    copy = PEM_read_bio_PUBKEY_ex(bio, NULL, NULL, NULL, libctx, NULL);
    same_key(key, copy);
    EVP_PKEY_free(copy);
    BIO_free(bio);

    bio = BIO_new(BIO_s_mem());
    CHECK(bio && PEM_write_bio_PrivateKey(bio, key, NULL, NULL, 0, NULL, NULL) == 1);
    copy = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
    same_key(key, copy);
    EVP_PKEY_free(copy);
    BIO_free(bio);

    bio = file(peer, "ED25519", "private.pem", "rb");
    CHECK(!PEM_read_bio_PrivateKey(bio, NULL, NULL, "wrong-password"));
    BIO_free(bio);
    ERR_clear_error();
    bio = file(peer, "ED25519", "private.pem", "rb");
    CHECK(!PEM_read_bio_PrivateKey(bio, NULL, cancel, NULL));
    BIO_free(bio);
    ERR_clear_error();

    bio = file(peer, "ED25519", "private.der", "rb");
    unsigned char data[2048];
    int size = BIO_read(bio, data, sizeof(data));
    CHECK(size > 16);
    BIO_free(bio);
    bio = BIO_new_mem_buf(data, size - 1);
    CHECK(bio && !d2i_PKCS8PrivateKey_bio(bio, NULL, binary_cb, NULL));
    BIO_free(bio);
    ERR_clear_error();
    data[size - 17] ^= 1;
    bio = BIO_new_mem_buf(data, size);
    CHECK(bio && !d2i_PKCS8PrivateKey_bio(bio, NULL, binary_cb, NULL));
    BIO_free(bio);
    ERR_clear_error();
#if defined(BHASH_OPENSSL_EVP_H) && !defined(BHASH_REFERENCE)
    FILE *fp = NULL;
#ifdef _WIN32
    CHECK(fopen_s(&fp, "pkcs8-files.bin", "w+b") == 0);
#else
    fp = fopen("pkcs8-files.bin", "w+b");
#endif
    CHECK(fp && PEM_write_PUBKEY(fp, key) == 1);
    CHECK(PEM_write_PKCS8PrivateKey(fp, key, EVP_aes_128_cbc(), password, sizeof(password) - 1, NULL, NULL) == 1);
    CHECK(i2d_PKCS8PrivateKey_fp(fp, key, EVP_aes_192_cbc(), binary_password, sizeof(binary_password), NULL, NULL) == 1);
    rewind(fp);
    copy = PEM_read_PUBKEY(fp, NULL, NULL, NULL);
    same_key(key, copy);
    CHECK(PEM_read_PrivateKey(fp, &copy, NULL, password));
    same_key(key, copy);
    CHECK(d2i_PKCS8PrivateKey_fp(fp, &copy, binary_cb, NULL));
    same_key(key, copy);
    EVP_PKEY_free(copy);
    CHECK(fclose(fp) == 0);
    bio = file(peer, "ED25519", "private.pem", "rb");
    EVP_PKEY *original = key;
    size_t pending = BIO_ctrl_pending(bio);
    CHECK(!PEM_read_bio_PrivateKey_ex(bio, &key, NULL, password, libctx, "provider=missing") && key == original);
    CHECK(ERR_get_error() && BIO_ctrl_pending(bio) == pending);
    ERR_clear_error();
    CHECK(!PEM_read_bio_PrivateKey_ex(bio, &key, NULL, "wrong-password", libctx, NULL) && key == original);
    BIO_free(bio);
    ERR_clear_error();
    bio = BIO_new(BIO_s_mem());
    CHECK(bio && !PEM_write_bio_PUBKEY_ex(bio, key, libctx, "provider=missing"));
    CHECK(ERR_get_error() && BIO_ctrl_pending(bio) == 0);
    ERR_clear_error();
    CHECK(!PEM_write_bio_PrivateKey_ex(bio, key, NULL, NULL, 0, NULL, NULL, libctx, "provider=missing"));
    CHECK(ERR_get_error() && BIO_ctrl_pending(bio) == 0);
    ERR_clear_error();
    CHECK(!PEM_write_bio_PKCS8PrivateKey(bio, key, EVP_aes_256_cbc(), NULL, 0, cancel, NULL));
    CHECK(BIO_ctrl_pending(bio) == 0);
    ERR_clear_error();
    CHECK(!PEM_write_bio_PrivateKey(bio, key, EVP_aes_256_gcm(), NULL, 0, NULL, password));
    CHECK(BIO_ctrl_pending(bio) == 0);
    BIO_free(bio);
    ERR_clear_error();
#endif
    if (!strcmp(peer, "openssl")) {
        const char *prfs[] = {"SHA1", "SHA384", "SHA512"};
        for (size_t i = 0; i < sizeof(prfs) / sizeof(prfs[0]); ++i) {
            bio = file(peer, "ED25519", prfs[i], "rb");
            copy = PEM_read_bio_PrivateKey(bio, NULL, NULL, password);
            same_key(key, copy);
            EVP_PKEY_free(copy);
            BIO_free(bio);
        }
    }
    EVP_PKEY_free(key);
    OSSL_LIB_CTX_free(libctx);
}

int main(int argc, char **argv) {
    CHECK(argc == 3);
    const char *peer = argv[2];
    int generate_files = !strcmp(argv[1], "generate");
    CHECK(generate_files || !strcmp(argv[1], "verify"));
    const char *names[] = {"RSA", "P256", "P384", "P521", "ED25519", "X25519"};
    const EVP_CIPHER *ciphers[] = {EVP_aes_256_cbc(), EVP_aes_128_cbc(), EVP_aes_192_cbc(),
                                   EVP_aes_256_cbc(), EVP_aes_256_cbc(), EVP_aes_128_cbc()};
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
        if (generate_files) write_files(peer, names[i], ciphers[i]);
        else read_files(peer, names[i]);
    }
    if (!generate_files) memory_tests(peer);
    printf("EVP PKCS8 PEM %s %s passed\n", argv[1], peer);
    return 0;
}
