#ifndef BHASH_OPENSSL_PROVIDER_H
#define BHASH_OPENSSL_PROVIDER_H

#include <openssl/types.h>

#ifdef __cplusplus
extern "C" {
#endif

OSSL_PROVIDER *OSSL_PROVIDER_load(OSSL_LIB_CTX *libctx, const char *name);
int OSSL_PROVIDER_unload(OSSL_PROVIDER *prov);
int OSSL_PROVIDER_available(OSSL_LIB_CTX *libctx, const char *name);
const char *OSSL_PROVIDER_get0_name(const OSSL_PROVIDER *prov);

#ifdef __cplusplus
}
#endif
#endif
