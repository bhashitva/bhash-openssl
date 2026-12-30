#ifndef BHASH_TEST_EVP_PQ_H
#define BHASH_TEST_EVP_PQ_H

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <openssl/provider.h>
#include <openssl/err.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static OSSL_LIB_CTX *libctx;

static void check(int ok, int line) {
    if (ok) return;
    fprintf(stderr, "EVP interoperability failure at line %d\n", line);
    exit(1);
}
#define CHECK(condition) check(!!(condition), __LINE__)

static void fixture(const char *prefix, const char *name, const char *part, unsigned char *data,
                    size_t size, int write) {
    char path[128];
    CHECK(snprintf(path, sizeof(path), "%s-%s-%s", prefix, name, part) > 0);
#ifdef _WIN32
    FILE *file = NULL;
    CHECK(!fopen_s(&file, path, write ? "wb" : "rb"));
#else
    FILE *file = fopen(path, write ? "wb" : "rb");
#endif
    CHECK(file);
    if (write) CHECK(fwrite(data, 1, size, file) == size);
    else CHECK(fread(data, 1, size, file) == size && fgetc(file) == EOF && !ferror(file));
    CHECK(!fclose(file));
}

static void extract(EVP_PKEY *key, const char *name, unsigned char *data, size_t size) {
    size_t actual = 0;
    CHECK(EVP_PKEY_get_octet_string_param(key, name, NULL, 0, &actual) && actual == size);
    CHECK(EVP_PKEY_get_octet_string_param(key, name, data, size, &actual) && actual == size);
}

static EVP_PKEY *import_key(const char *name, int selection, const char *param, unsigned char *data, size_t size) {
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_from_name(libctx, name, NULL);
    OSSL_PARAM params[] = {OSSL_PARAM_construct_octet_string(param, data, size), OSSL_PARAM_construct_end()};
    EVP_PKEY *key = NULL;
    CHECK(ctx && EVP_PKEY_fromdata_init(ctx) > 0);
    CHECK(EVP_PKEY_fromdata(ctx, &key, selection, params) > 0 && key);
    OSSL_PROVIDER *provider = OSSL_PROVIDER_load(libctx, "default");
    CHECK(provider && EVP_PKEY_get0_provider(key) == provider);
    CHECK(OSSL_PROVIDER_unload(provider));
    EVP_PKEY_CTX_free(ctx);
    return key;
}

#endif
