#ifndef BHASH_OPENSSL_EC_H
#define BHASH_OPENSSL_EC_H

#include <openssl/evp.h>
#include <openssl/obj_mac.h>

#ifdef __cplusplus
extern "C" {
#endif

#define EVP_EC_gen(group) EVP_PKEY_Q_keygen(NULL, NULL, "EC", (group))
int EVP_PKEY_CTX_set_ec_paramgen_curve_nid(EVP_PKEY_CTX *ctx, int nid);

#ifdef __cplusplus
}
#endif
#endif
