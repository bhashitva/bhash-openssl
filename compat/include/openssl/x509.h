#ifndef BHASH_OPENSSL_X509_H
#define BHASH_OPENSSL_X509_H

#ifdef __cplusplus
extern "C" {
#endif

#include <openssl/evp.h>
#include <openssl/bio.h>

#define NID_commonName 13
#define X509_V_OK 0
#define X509_V_ERR_UNSPECIFIED 1
#define X509_V_ERR_UNABLE_TO_GET_CRL 3
#define X509_V_ERR_CERT_REVOKED 23
#define X509_V_ERR_APPLICATION_VERIFICATION 50
#define X509_V_ERR_HOSTNAME_MISMATCH 62
#define X509_V_ERR_IP_ADDRESS_MISMATCH 64
#define X509_V_ERR_OCSP_VERIFY_NEEDED 73
#define X509_V_ERR_OCSP_VERIFY_FAILED 74
#define X509_V_FLAG_CRL_CHECK 0x4
#define X509_V_FLAG_CRL_CHECK_ALL 0x8
#define X509_FILETYPE_PEM 1
#define X509_FILETYPE_ASN1 2

X509 *d2i_X509(X509 **out, const unsigned char **data, long length);
int i2d_X509(const X509 *cert, unsigned char **out);
int X509_up_ref(X509 *cert);
void X509_free(X509 *cert);
long X509_get_version(const X509 *cert);
X509_NAME *X509_get_subject_name(const X509 *cert);
X509_NAME *X509_get_issuer_name(const X509 *cert);
int X509_NAME_get_text_by_NID(const X509_NAME *name, int nid, char *buf, int length);
int X509_digest(const X509 *cert, const EVP_MD *md, unsigned char *out, unsigned int *length);
int X509_check_private_key(const X509 *cert, const EVP_PKEY *key);
X509_CRL *d2i_X509_CRL(X509_CRL **out, const unsigned char **data, long length);
void X509_CRL_free(X509_CRL *crl);
int X509_STORE_add_crl(X509_STORE *store, X509_CRL *crl);
int X509_STORE_load_file(X509_STORE *store, const char *path);
int X509_STORE_set_flags(X509_STORE *store, unsigned long flags);
int X509_VERIFY_PARAM_set_flags(X509_VERIFY_PARAM *param, unsigned long flags);
int X509_VERIFY_PARAM_clear_flags(X509_VERIFY_PARAM *param, unsigned long flags);
unsigned long X509_VERIFY_PARAM_get_flags(const X509_VERIFY_PARAM *param);
const char *X509_verify_cert_error_string(long error);
int X509_VERIFY_PARAM_set1_host(X509_VERIFY_PARAM *param, const char *name, size_t length);
int X509_VERIFY_PARAM_set1_ip(X509_VERIFY_PARAM *param, const unsigned char *ip, size_t length);
int X509_VERIFY_PARAM_set1_ip_asc(X509_VERIFY_PARAM *param, const char *ip);
void X509_VERIFY_PARAM_set_hostflags(X509_VERIFY_PARAM *param, unsigned int flags);
unsigned int X509_VERIFY_PARAM_get_hostflags(const X509_VERIFY_PARAM *param);
char *X509_VERIFY_PARAM_get0_peername(const X509_VERIFY_PARAM *param);

#ifdef __cplusplus
}
#endif
#endif
