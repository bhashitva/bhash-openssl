#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(test) do { if (!(test)) { \
    fprintf(stderr, "RAND failure at line %d: %s\n", __LINE__, #test); \
    exit(1); \
} } while (0)

typedef int (*generate)(unsigned char *, int);

static void check_generator(generate fill) {
    static const int sizes[] = {0, 1, 16, 32, 255, 256, 257, 4096, 65536, 65537};
    unsigned char *buffer = malloc(65539);
    CHECK(buffer);
    ERR_clear_error();
    for (size_t i = 0; i < sizeof(sizes) / sizeof(*sizes); ++i) {
        int n = sizes[i];
        memset(buffer, 0xa5, (size_t)n + 2);
        CHECK(fill(buffer + 1, n) == 1);
        CHECK(buffer[0] == 0xa5 && buffer[n + 1] == 0xa5);
        CHECK(!ERR_peek_error());
        if (n >= 32) {
            // Catch a no-op or a repeated buffer, without judging statistical quality.
            unsigned char sample[32];
            memcpy(sample, buffer + 1, sizeof(sample));
            CHECK(fill(buffer + 1, n) == 1);
            CHECK(memcmp(sample, buffer + 1, sizeof(sample)) != 0);
            CHECK(buffer[0] == 0xa5 && buffer[n + 1] == 0xa5);
        }
    }
#if defined(BHASH_OPENSSL_RAND_H) && !defined(BHASH_REFERENCE)
    CHECK(!fill(NULL, 32) && ERR_get_error());
    CHECK(!fill(NULL, 0) && ERR_get_error());
    CHECK(!fill(buffer, -1) && ERR_get_error());
    CHECK(!ERR_peek_error());
#endif
    free(buffer);
}

static void exchange(const char *path, int write) {
    // These disposable test inputs are never used as application secrets.
    unsigned char key[32], message[257], tag[32], expected[32];
    size_t length = 0;
#ifdef _WIN32
    FILE *file = NULL;
    CHECK(!fopen_s(&file, path, write ? "wb" : "rb"));
#else
    FILE *file = fopen(path, write ? "wb" : "rb");
#endif
    CHECK(file);
    if (write) {
        CHECK(RAND_priv_bytes(key, sizeof(key)) == 1);
        CHECK(RAND_bytes(message, sizeof(message)) == 1);
    } else {
        CHECK(fread(key, 1, sizeof(key), file) == sizeof(key));
        CHECK(fread(message, 1, sizeof(message), file) == sizeof(message));
        CHECK(fread(expected, 1, sizeof(expected), file) == sizeof(expected));
        CHECK(fgetc(file) == EOF && !ferror(file));
    }
    CHECK(EVP_Q_mac(NULL, "HMAC", NULL, "SHA256", NULL, key, sizeof(key),
                    message, sizeof(message), tag, sizeof(tag), &length) == tag);
    CHECK(length == sizeof(tag));
    if (write) {
        CHECK(fwrite(key, 1, sizeof(key), file) == sizeof(key));
        CHECK(fwrite(message, 1, sizeof(message), file) == sizeof(message));
        CHECK(fwrite(tag, 1, sizeof(tag), file) == sizeof(tag));
    } else {
        CHECK(!memcmp(tag, expected, sizeof(tag)));
    }
    CHECK(!fclose(file));
}

int main(int argc, char **argv) {
    CHECK(argc == 3 && (!strcmp(argv[1], "generate") || !strcmp(argv[1], "verify")));
    check_generator(RAND_bytes);
    check_generator(RAND_priv_bytes);
    exchange(argv[2], !strcmp(argv[1], "generate"));
    printf("RAND_bytes and RAND_priv_bytes %s %s passed\n", argv[1], argv[2]);
    return 0;
}
