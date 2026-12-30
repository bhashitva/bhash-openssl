#ifndef BHASH_OPENSSL_CRYPTO_H
#define BHASH_OPENSSL_CRYPTO_H

#ifdef __cplusplus
extern "C" {
#endif

#include <openssl/types.h>

OSSL_LIB_CTX *OSSL_LIB_CTX_new(void);
void OSSL_LIB_CTX_free(OSSL_LIB_CTX *ctx);

void *OPENSSL_malloc(size_t size);
void OPENSSL_free(void *ptr);

#ifdef __cplusplus
}
#endif
#endif
