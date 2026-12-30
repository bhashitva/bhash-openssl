#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(test) do { if (!(test)) { \
    fprintf(stderr, "EVP library context line %d: %s\n", __LINE__, #test); \
    exit(EXIT_FAILURE); \
} } while (0)

static const unsigned char message[] = "Context-specific digest lookup";

static void check_methods(OSSL_LIB_CTX *ctx) {
    static const char *const names[] = {
        "SHA-1", "SHA2-256", "sha-384", "SHA512", "SHA3-224", "SHA3-256", "SHA3-384", "SHA3-512",
        "SHAKE128", "SHAKE-256"
    };
    for (size_t i = 0; i < sizeof(names) / sizeof(names[0]); ++i) {
        const char *name = names[i];
        EVP_MD *md = EVP_MD_fetch(ctx, name, "");
        EVP_MD *builtin = EVP_MD_fetch(NULL, name, NULL);
        CHECK(md && builtin && EVP_MD_is_a(md, name));
        CHECK(EVP_MD_get_type(md) == EVP_MD_get_type(builtin));
        CHECK(EVP_MD_get_block_size(md) == EVP_MD_get_block_size(builtin));
        CHECK(EVP_MD_get_size(md) == EVP_MD_get_size(builtin));
        CHECK(EVP_MD_xof(md) == EVP_MD_xof(builtin));
        unsigned char actual[EVP_MAX_MD_SIZE], expected[EVP_MAX_MD_SIZE];
        if (EVP_MD_xof(md)) {
            EVP_MD_CTX *a = EVP_MD_CTX_new(), *b = EVP_MD_CTX_new();
            CHECK(a && b && EVP_DigestInit_ex2(a, md, NULL) && EVP_DigestInit_ex2(b, builtin, NULL));
            CHECK(EVP_DigestUpdate(a, message, sizeof(message)) && EVP_DigestUpdate(b, message, sizeof(message)));
            CHECK(EVP_DigestFinalXOF(a, actual, sizeof(actual)) && EVP_DigestFinalXOF(b, expected, sizeof(expected)));
            CHECK(!memcmp(actual, expected, sizeof(actual)));
            EVP_MD_CTX_free(a);
            EVP_MD_CTX_free(b);
        } else {
            size_t length = 0;
            unsigned int count = 0;
            CHECK(EVP_Q_digest(ctx, name, NULL, message, sizeof(message), actual, &length));
            CHECK(EVP_Digest(message, sizeof(message), expected, &count, builtin, NULL));
            CHECK(length == count && !memcmp(actual, expected, length));
        }
        EVP_MD_free(md);
        EVP_MD_free(builtin);
    }
}

static void check_lifetime(OSSL_LIB_CTX *ctx, FILE *file, int write) {
    EVP_MD *md = EVP_MD_fetch(ctx, "SHA256", NULL);
    EVP_MD_CTX *active = EVP_MD_CTX_new();
    CHECK(active && md && EVP_MD_up_ref(md));
    EVP_MD_free(md);
    CHECK(EVP_DigestInit_ex2(active, md, NULL));
    EVP_MD_free(md);
    CHECK(EVP_DigestUpdate(active, message, 5));
    EVP_MD_CTX *copy = EVP_MD_CTX_dup(active);
    CHECK(copy);
    EVP_MD *retained = EVP_MD_CTX_get1_md(active);
    CHECK(retained && EVP_MD_is_a(retained, "SHA-256"));
    CHECK(EVP_MD_CTX_reset(active));
    EVP_MD_CTX_free(active);

    unsigned char digest[32], expected[32];
    unsigned int length = 0;
    CHECK(EVP_DigestUpdate(copy, message + 5, sizeof(message) - 5));
    CHECK(EVP_DigestFinal_ex(copy, digest, &length) && length == sizeof(digest));
    CHECK(EVP_DigestInit_ex(copy, NULL, NULL));
    CHECK(EVP_DigestUpdate(copy, message, sizeof(message)));
    CHECK(EVP_DigestFinal_ex(copy, expected, &length) && !memcmp(digest, expected, sizeof(digest)));
    EVP_MD_CTX_free(copy);
    CHECK(EVP_Digest(message, sizeof(message), expected, &length, retained, NULL));
    CHECK(length == sizeof(digest) && !memcmp(digest, expected, sizeof(digest)));
    EVP_MD_free(retained);

    if (write) CHECK(fwrite(digest, 1, sizeof(digest), file) == sizeof(digest));
    else {
        CHECK(fread(expected, 1, sizeof(expected), file) == sizeof(expected));
        CHECK(!memcmp(digest, expected, sizeof(digest)) && fgetc(file) == EOF && !ferror(file));
    }
}

int main(int argc, char **argv) {
    CHECK(argc == 3);
    int write = !strcmp(argv[1], "generate");
    CHECK(write || !strcmp(argv[1], "verify"));
    FILE *file = NULL;
#ifdef _WIN32
    CHECK(fopen_s(&file, argv[2], write ? "wb" : "rb") == 0);
#else
    file = fopen(argv[2], write ? "wb" : "rb");
#endif
    CHECK(file);
    OSSL_LIB_CTX_free(NULL);
    OSSL_LIB_CTX *first = OSSL_LIB_CTX_new(), *second = OSSL_LIB_CTX_new();
    CHECK(first && second && first != second);
    EVP_MD *a = EVP_MD_fetch(first, "SHA-256", NULL);
    EVP_MD *b = EVP_MD_fetch(second, "SHA256", NULL);
    CHECK(a && b && a != b);
    EVP_MD_free(a);
    ERR_clear_error();
    CHECK(!EVP_MD_fetch(first, "missing-digest", NULL) && ERR_get_error());
    ERR_clear_error();
    CHECK(!EVP_MD_fetch(first, "SHA256", "provider=missing") && ERR_get_error());
    ERR_clear_error();
    check_methods(first);
    OSSL_LIB_CTX_free(first);
    CHECK(EVP_MD_is_a(b, "SHA2-256"));
    EVP_MD_free(b);
    check_lifetime(second, file, write);
    OSSL_LIB_CTX_free(second);
    CHECK(fclose(file) == 0);
    printf("EVP library contexts %s passed\n", argv[1]);
    return 0;
}
