#ifndef BHASH_OPENSSL_PARAMS_H
#define BHASH_OPENSSL_PARAMS_H

#include <openssl/types.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

struct ossl_param_st {
    const char *key;
    unsigned int data_type;
    void *data;
    size_t data_size;
    size_t return_size;
};

#define OSSL_PARAM_INTEGER 1
#define OSSL_PARAM_UNSIGNED_INTEGER 2
#define OSSL_PARAM_UTF8_STRING 4
#define OSSL_PARAM_OCTET_STRING 5
#define OSSL_PARAM_UNMODIFIED ((size_t)-1)
#define OSSL_PARAM_size_t(key, ptr) { (key), OSSL_PARAM_UNSIGNED_INTEGER, (ptr), sizeof(size_t), OSSL_PARAM_UNMODIFIED }
#define OSSL_PARAM_uint64(key, ptr) { (key), OSSL_PARAM_UNSIGNED_INTEGER, (ptr), sizeof(uint64_t), OSSL_PARAM_UNMODIFIED }
#define OSSL_PARAM_uint(key, ptr) { (key), OSSL_PARAM_UNSIGNED_INTEGER, (ptr), sizeof(unsigned int), OSSL_PARAM_UNMODIFIED }
#define OSSL_PARAM_int(key, ptr) { (key), OSSL_PARAM_INTEGER, (ptr), sizeof(int), OSSL_PARAM_UNMODIFIED }
#define OSSL_PARAM_utf8_string(key, ptr, size) \
    { (key), OSSL_PARAM_UTF8_STRING, (ptr), (size), OSSL_PARAM_UNMODIFIED }
#define OSSL_PARAM_octet_string(key, ptr, size) \
    { (key), OSSL_PARAM_OCTET_STRING, (ptr), (size), OSSL_PARAM_UNMODIFIED }
#define OSSL_PARAM_END { NULL, 0, NULL, 0, 0 }

OSSL_PARAM OSSL_PARAM_construct_utf8_string(const char *key, char *data, size_t length);
OSSL_PARAM OSSL_PARAM_construct_size_t(const char *key, size_t *data);
OSSL_PARAM OSSL_PARAM_construct_uint(const char *key, unsigned int *data);
OSSL_PARAM OSSL_PARAM_construct_uint64(const char *key, uint64_t *data);
OSSL_PARAM OSSL_PARAM_construct_octet_string(const char *key, void *data, size_t length);
OSSL_PARAM OSSL_PARAM_construct_int(const char *key, int *data);
OSSL_PARAM OSSL_PARAM_construct_end(void);

#ifdef __cplusplus
}
#endif
#endif
