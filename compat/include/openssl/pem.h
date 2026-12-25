#ifndef BHASH_OPENSSL_PEM_H
#define BHASH_OPENSSL_PEM_H

#ifdef __cplusplus
extern "C" {
#endif

#include <openssl/x509.h>

typedef int pem_password_cb(char *buf, int size, int rwflag, void *userdata);
X509 *PEM_read_bio_X509(BIO *bio, X509 **out, pem_password_cb *callback, void *userdata);
X509_CRL *PEM_read_bio_X509_CRL(BIO *bio, X509_CRL **out, pem_password_cb *callback, void *userdata);
EVP_PKEY *PEM_read_bio_PrivateKey(BIO *bio, EVP_PKEY **out, pem_password_cb *callback, void *userdata);

#ifdef __cplusplus
}
#endif
#endif
