#ifndef BHASH_OPENSSL_CRYPTO_H
#define BHASH_OPENSSL_CRYPTO_H

#ifdef __cplusplus
extern "C" {
#endif

#include <openssl/types.h>

void *OPENSSL_malloc(size_t size);
void OPENSSL_free(void *ptr);

#ifdef __cplusplus
}
#endif
#endif
