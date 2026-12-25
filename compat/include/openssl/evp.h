#ifndef BHASH_OPENSSL_EVP_H
#define BHASH_OPENSSL_EVP_H

#ifdef __cplusplus
extern "C" {
#endif

#include <openssl/types.h>

#define EVP_MAX_MD_SIZE 64
#define EVP_PKEY_RSA 6
#define EVP_PKEY_EC 408
#define EVP_PKEY_ED25519 1087
#define EVP_PKEY_ML_DSA_44 1457
#define EVP_PKEY_ML_DSA_65 1458
#define EVP_PKEY_ML_DSA_87 1459

const EVP_MD *EVP_sha256(void);
const EVP_MD *EVP_sha384(void);
const EVP_MD *EVP_sha512(void);
int EVP_MD_get_size(const EVP_MD *md);
int EVP_MD_get_block_size(const EVP_MD *md);
#define EVP_MD_size EVP_MD_get_size
#define EVP_MD_block_size EVP_MD_get_block_size
EVP_MD_CTX *EVP_MD_CTX_new(void);
void EVP_MD_CTX_free(EVP_MD_CTX *ctx);
int EVP_MD_CTX_reset(EVP_MD_CTX *ctx);
int EVP_DigestInit_ex(EVP_MD_CTX *ctx, const EVP_MD *md, ENGINE *engine);
int EVP_DigestUpdate(EVP_MD_CTX *ctx, const void *data, size_t length);
int EVP_DigestFinal_ex(EVP_MD_CTX *ctx, unsigned char *out, unsigned int *size);
int EVP_Digest(const void *data, size_t length, unsigned char *out, unsigned int *size,
               const EVP_MD *md, ENGINE *engine);
int EVP_PKEY_up_ref(EVP_PKEY *key);
void EVP_PKEY_free(EVP_PKEY *key);
int EVP_PKEY_get_id(const EVP_PKEY *key);
#define EVP_PKEY_id EVP_PKEY_get_id

#ifdef __cplusplus
}
#endif
#endif
