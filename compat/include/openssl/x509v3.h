#ifndef BHASH_OPENSSL_X509V3_H
#define BHASH_OPENSSL_X509V3_H

#include <openssl/x509.h>

#ifdef __cplusplus
extern "C" {
#endif

#define X509_CHECK_FLAG_ALWAYS_CHECK_SUBJECT 0x1
#define X509_CHECK_FLAG_NO_WILDCARDS 0x2
#define X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS 0x4
#define X509_CHECK_FLAG_MULTI_LABEL_WILDCARDS 0x8
#define X509_CHECK_FLAG_SINGLE_LABEL_SUBDOMAINS 0x10
#define X509_CHECK_FLAG_NEVER_CHECK_SUBJECT 0x20

int X509_check_host(X509 *cert, const char *name, size_t length, unsigned int flags, char **peername);
int X509_check_ip(X509 *cert, const unsigned char *ip, size_t length, unsigned int flags);
int X509_check_ip_asc(X509 *cert, const char *ip, unsigned int flags);

#ifdef __cplusplus
}
#endif
#endif
