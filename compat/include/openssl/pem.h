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


#define PEM_BUFSIZE 1024

EVP_PKEY *PEM_read_bio_PUBKEY(BIO *bio, EVP_PKEY **out, pem_password_cb *callback, void *userdata);
EVP_PKEY *PEM_read_bio_PUBKEY_ex(BIO *bio, EVP_PKEY **out, pem_password_cb *callback, void *userdata,
                                 OSSL_LIB_CTX *libctx, const char *propq);
int PEM_write_bio_PUBKEY(BIO *bio, const EVP_PKEY *key);
int PEM_write_bio_PUBKEY_ex(BIO *bio, const EVP_PKEY *key, OSSL_LIB_CTX *libctx, const char *propq);
EVP_PKEY *PEM_read_PUBKEY(FILE *fp, EVP_PKEY **out, pem_password_cb *callback, void *userdata);
EVP_PKEY *PEM_read_PUBKEY_ex(FILE *fp, EVP_PKEY **out, pem_password_cb *callback, void *userdata,
                             OSSL_LIB_CTX *libctx, const char *propq);
int PEM_write_PUBKEY(FILE *fp, const EVP_PKEY *key);
int PEM_write_PUBKEY_ex(FILE *fp, const EVP_PKEY *key, OSSL_LIB_CTX *libctx, const char *propq);

EVP_PKEY *PEM_read_bio_PrivateKey_ex(BIO *bio, EVP_PKEY **out, pem_password_cb *callback, void *userdata,
                                     OSSL_LIB_CTX *libctx, const char *propq);
EVP_PKEY *PEM_read_PrivateKey(FILE *fp, EVP_PKEY **out, pem_password_cb *callback, void *userdata);
EVP_PKEY *PEM_read_PrivateKey_ex(FILE *fp, EVP_PKEY **out, pem_password_cb *callback, void *userdata,
                                 OSSL_LIB_CTX *libctx, const char *propq);
int PEM_write_bio_PrivateKey(BIO *bio, const EVP_PKEY *key, const EVP_CIPHER *cipher,
                             const unsigned char *password, int length, pem_password_cb *callback, void *userdata);
int PEM_write_bio_PrivateKey_ex(BIO *bio, const EVP_PKEY *key, const EVP_CIPHER *cipher,
                                const unsigned char *password, int length, pem_password_cb *callback,
                                void *userdata, OSSL_LIB_CTX *libctx, const char *propq);
int PEM_write_PrivateKey(FILE *fp, const EVP_PKEY *key, const EVP_CIPHER *cipher,
                         const unsigned char *password, int length, pem_password_cb *callback, void *userdata);
int PEM_write_PrivateKey_ex(FILE *fp, const EVP_PKEY *key, const EVP_CIPHER *cipher,
                            const unsigned char *password, int length, pem_password_cb *callback,
                            void *userdata, OSSL_LIB_CTX *libctx, const char *propq);

int PEM_write_bio_PKCS8PrivateKey(BIO *bio, const EVP_PKEY *key, const EVP_CIPHER *cipher,
                                  const char *password, int length, pem_password_cb *callback, void *userdata);
int PEM_write_PKCS8PrivateKey(FILE *fp, const EVP_PKEY *key, const EVP_CIPHER *cipher,
                              const char *password, int length, pem_password_cb *callback, void *userdata);
int i2d_PKCS8PrivateKey_bio(BIO *bio, const EVP_PKEY *key, const EVP_CIPHER *cipher,
                            const char *password, int length, pem_password_cb *callback, void *userdata);
int i2d_PKCS8PrivateKey_fp(FILE *fp, const EVP_PKEY *key, const EVP_CIPHER *cipher,
                           const char *password, int length, pem_password_cb *callback, void *userdata);
EVP_PKEY *d2i_PKCS8PrivateKey_bio(BIO *bio, EVP_PKEY **out, pem_password_cb *callback, void *userdata);
EVP_PKEY *d2i_PKCS8PrivateKey_fp(FILE *fp, EVP_PKEY **out, pem_password_cb *callback, void *userdata);

#ifdef __cplusplus
}
#endif
#endif
