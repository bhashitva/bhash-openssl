#ifndef BHASH_OPENSSL_BIO_H
#define BHASH_OPENSSL_BIO_H

#ifdef __cplusplus
extern "C" {
#endif

#include <openssl/types.h>

#define BIO_NOCLOSE 0
#define BIO_CLOSE 1

const BIO_METHOD *BIO_s_mem(void);
const BIO_METHOD *BIO_s_socket(void);
BIO *BIO_new(const BIO_METHOD *method);
BIO *BIO_new_mem_buf(const void *buf, int len);
BIO *BIO_new_socket(int fd, int close_flag);
int BIO_up_ref(BIO *bio);
int BIO_free(BIO *bio);
void BIO_free_all(BIO *bio);
int BIO_read(BIO *bio, void *buf, int len);
int BIO_write(BIO *bio, const void *buf, int len);
int BIO_read_ex(BIO *bio, void *buf, size_t len, size_t *readbytes);
int BIO_write_ex(BIO *bio, const void *buf, size_t len, size_t *written);
int BIO_puts(BIO *bio, const char *text);
size_t BIO_ctrl_pending(BIO *bio);
long BIO_pending(BIO *bio);
long BIO_get_mem_data(BIO *bio, char **data);
long BIO_get_fd(BIO *bio, int *fd);
long BIO_set_mem_eof_return(BIO *bio, int value);
int BIO_reset(BIO *bio);
int BIO_flush(BIO *bio);
int BIO_should_retry(const BIO *bio);
int BIO_should_read(const BIO *bio);
int BIO_should_write(const BIO *bio);

#ifdef __cplusplus
}
#endif
#endif
