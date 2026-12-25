#ifndef BHASH_OPENSSL_EVP_H
#define BHASH_OPENSSL_EVP_H

#ifdef __cplusplus
extern "C" {
#endif

#include <openssl/params.h>

#define EVP_MAX_MD_SIZE 64
#define EVP_PKEY_RSA 6
#define EVP_PKEY_EC 408
#define EVP_PKEY_ED25519 1087
#define EVP_PKEY_ML_KEM_512 1454
#define EVP_PKEY_ML_KEM_768 1455
#define EVP_PKEY_ML_KEM_1024 1456
#define EVP_PKEY_PRIVATE_KEY 0x85
#define EVP_PKEY_PUBLIC_KEY 0x86
#define EVP_PKEY_KEYPAIR 0x87
#define EVP_PKEY_ML_DSA_44 1457
#define EVP_PKEY_ML_DSA_65 1458
#define EVP_PKEY_ML_DSA_87 1459
#define EVP_PKEY_SLH_DSA_SHA2_128S 1460
#define EVP_PKEY_SLH_DSA_SHA2_128F 1461
#define EVP_PKEY_SLH_DSA_SHA2_192S 1462
#define EVP_PKEY_SLH_DSA_SHA2_192F 1463
#define EVP_PKEY_SLH_DSA_SHA2_256S 1464
#define EVP_PKEY_SLH_DSA_SHA2_256F 1465
#define EVP_PKEY_SLH_DSA_SHAKE_128S 1466
#define EVP_PKEY_SLH_DSA_SHAKE_128F 1467
#define EVP_PKEY_SLH_DSA_SHAKE_192S 1468
#define EVP_PKEY_SLH_DSA_SHAKE_192F 1469
#define EVP_PKEY_SLH_DSA_SHAKE_256S 1470
#define EVP_PKEY_SLH_DSA_SHAKE_256F 1471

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

/* Standalone post-quantum keys with the default library context and empty property query. */
EVP_PKEY_CTX *EVP_PKEY_CTX_new_from_name(OSSL_LIB_CTX *libctx, const char *name, const char *propq);
EVP_PKEY_CTX *EVP_PKEY_CTX_new_from_pkey(OSSL_LIB_CTX *libctx, EVP_PKEY *key, const char *propq);
EVP_PKEY_CTX *EVP_PKEY_CTX_new(EVP_PKEY *key, ENGINE *engine);
EVP_PKEY_CTX *EVP_PKEY_CTX_new_id(int id, ENGINE *engine);
void EVP_PKEY_CTX_free(EVP_PKEY_CTX *ctx);
int EVP_PKEY_CTX_set_params(EVP_PKEY_CTX *ctx, const OSSL_PARAM params[]);
int EVP_PKEY_keygen_init(EVP_PKEY_CTX *ctx);
int EVP_PKEY_generate(EVP_PKEY_CTX *ctx, EVP_PKEY **key);
int EVP_PKEY_keygen(EVP_PKEY_CTX *ctx, EVP_PKEY **key);
EVP_PKEY *EVP_PKEY_Q_keygen(OSSL_LIB_CTX *libctx, const char *propq, const char *type, ...);
int EVP_PKEY_fromdata_init(EVP_PKEY_CTX *ctx);
int EVP_PKEY_fromdata(EVP_PKEY_CTX *ctx, EVP_PKEY **key, int selection, OSSL_PARAM params[]);
int EVP_PKEY_get_octet_string_param(const EVP_PKEY *key, const char *name,
                                    unsigned char *buf, size_t capacity, size_t *length);
const char *EVP_PKEY_get0_type_name(const EVP_PKEY *key);
int EVP_PKEY_is_a(const EVP_PKEY *key, const char *name);
int EVP_PKEY_get_size(const EVP_PKEY *key);
#define EVP_PKEY_size EVP_PKEY_get_size
int EVP_PKEY_encapsulate_init(EVP_PKEY_CTX *ctx, const OSSL_PARAM params[]);
int EVP_PKEY_encapsulate(EVP_PKEY_CTX *ctx, unsigned char *wrapped, size_t *wrappedlen,
                         unsigned char *secret, size_t *secretlen);
int EVP_PKEY_decapsulate_init(EVP_PKEY_CTX *ctx, const OSSL_PARAM params[]);
int EVP_PKEY_decapsulate(EVP_PKEY_CTX *ctx, unsigned char *secret, size_t *secretlen,
                         const unsigned char *wrapped, size_t wrappedlen);

/* Pure ML-DSA and SLH-DSA one-shot message operations. */
EVP_SIGNATURE *EVP_SIGNATURE_fetch(OSSL_LIB_CTX *libctx, const char *name, const char *propq);
void EVP_SIGNATURE_free(EVP_SIGNATURE *sig);
int EVP_PKEY_sign_init(EVP_PKEY_CTX *ctx);
int EVP_PKEY_verify_init(EVP_PKEY_CTX *ctx);
int EVP_PKEY_sign_message_init(EVP_PKEY_CTX *ctx, EVP_SIGNATURE *sig, const OSSL_PARAM params[]);
int EVP_PKEY_verify_message_init(EVP_PKEY_CTX *ctx, EVP_SIGNATURE *sig, const OSSL_PARAM params[]);
int EVP_PKEY_sign(EVP_PKEY_CTX *ctx, unsigned char *sig, size_t *siglen, const unsigned char *msg, size_t msglen);
int EVP_PKEY_verify(EVP_PKEY_CTX *ctx, const unsigned char *sig, size_t siglen,
                    const unsigned char *msg, size_t msglen);
int EVP_DigestSignInit(EVP_MD_CTX *ctx, EVP_PKEY_CTX **pctx, const EVP_MD *md, ENGINE *engine, EVP_PKEY *key);
int EVP_DigestVerifyInit(EVP_MD_CTX *ctx, EVP_PKEY_CTX **pctx, const EVP_MD *md, ENGINE *engine, EVP_PKEY *key);
int EVP_DigestSignInit_ex(EVP_MD_CTX *ctx, EVP_PKEY_CTX **pctx, const char *mdname, OSSL_LIB_CTX *libctx,
                          const char *propq, EVP_PKEY *key, const OSSL_PARAM params[]);
int EVP_DigestVerifyInit_ex(EVP_MD_CTX *ctx, EVP_PKEY_CTX **pctx, const char *mdname, OSSL_LIB_CTX *libctx,
                            const char *propq, EVP_PKEY *key, const OSSL_PARAM params[]);
int EVP_DigestSign(EVP_MD_CTX *ctx, unsigned char *sig, size_t *siglen, const unsigned char *msg, size_t msglen);
int EVP_DigestVerify(EVP_MD_CTX *ctx, const unsigned char *sig, size_t siglen,
                     const unsigned char *msg, size_t msglen);

#ifdef __cplusplus
}
#endif
#endif
