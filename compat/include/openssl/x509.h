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
#define X509_V_ERR_APPLICATION_VERIFICATION 50
#define X509_V_ERR_HOSTNAME_MISMATCH 62
#define X509_V_ERR_IP_ADDRESS_MISMATCH 64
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
