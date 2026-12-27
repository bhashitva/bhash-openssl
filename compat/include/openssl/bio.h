#ifndef BHASH_OPENSSL_BIO_H
#define BHASH_OPENSSL_BIO_H

#ifdef __cplusplus
extern "C" {
#endif

#include <openssl/types.h>
#include <stdio.h>
#include <stdint.h>

#define BIO_NOCLOSE 0
#define BIO_CLOSE 1
#define BIO_FLAGS_READ 0x01
#define BIO_FLAGS_WRITE 0x02
#define BIO_FLAGS_IO_SPECIAL 0x04
#define BIO_FLAGS_RWS (BIO_FLAGS_READ | BIO_FLAGS_WRITE | BIO_FLAGS_IO_SPECIAL)
#define BIO_FLAGS_SHOULD_RETRY 0x08

const BIO_METHOD *BIO_s_mem(void);
const BIO_METHOD *BIO_s_socket(void);
const BIO_METHOD *BIO_s_datagram(void);
const BIO_METHOD *BIO_s_dgram_pair(void);

BIO_ADDR *BIO_ADDR_new(void);
BIO_ADDR *BIO_ADDR_dup(const BIO_ADDR *addr);
int BIO_ADDR_copy(BIO_ADDR *dest, const BIO_ADDR *src);
void BIO_ADDR_clear(BIO_ADDR *addr);
void BIO_ADDR_free(BIO_ADDR *addr);
int BIO_ADDR_rawmake(BIO_ADDR *addr, int family, const void *data, size_t length, unsigned short port);
int BIO_ADDR_family(const BIO_ADDR *addr);
int BIO_ADDR_rawaddress(const BIO_ADDR *addr, void *data, size_t *length);
unsigned short BIO_ADDR_rawport(const BIO_ADDR *addr);
char *BIO_ADDR_hostname_string(const BIO_ADDR *addr, int numeric);
char *BIO_ADDR_service_string(const BIO_ADDR *addr, int numeric);
char *BIO_ADDR_path_string(const BIO_ADDR *addr);

typedef struct bio_msg_st {
    void *data;
    size_t data_len;
    BIO_ADDR *peer, *local;
    uint64_t flags;
} BIO_MSG;

BIO *BIO_new_dgram(int fd, int close_flag);
int BIO_new_bio_dgram_pair(BIO **first, size_t first_size, BIO **second, size_t second_size);
int BIO_set_fd(BIO *bio, int fd, int close_flag);
int BIO_set_nbio(BIO *bio, int enabled);
int BIO_dgram_set_peer(BIO *bio, const BIO_ADDR *peer);
int BIO_dgram_get_peer(BIO *bio, BIO_ADDR *peer);
int BIO_dgram_detect_peer_addr(BIO *bio, BIO_ADDR *peer);
int BIO_ctrl_set_connected(BIO *bio, const BIO_ADDR *peer);
#define BIO_ctrl_dgram_connect(b, p) BIO_dgram_set_peer((b), (p))
int BIO_dgram_get_mtu_overhead(BIO *bio);
int BIO_dgram_set_mtu(BIO *bio, unsigned int mtu);
unsigned int BIO_dgram_get_mtu(BIO *bio);
int BIO_dgram_set_no_trunc(BIO *bio, int enabled);
int BIO_dgram_get_no_trunc(BIO *bio);
int BIO_dgram_set0_local_addr(BIO *bio, BIO_ADDR *addr);
int BIO_sendmmsg(BIO *bio, BIO_MSG *msg, size_t stride, size_t count, uint64_t flags, size_t *processed);
int BIO_recvmmsg(BIO *bio, BIO_MSG *msg, size_t stride, size_t count, uint64_t flags, size_t *processed);

const BIO_METHOD *BIO_s_bio(void);
const BIO_METHOD *BIO_s_file(void);
BIO *BIO_new(const BIO_METHOD *method);
BIO *BIO_new_mem_buf(const void *buf, int len);
BIO *BIO_new_socket(int fd, int close_flag);
BIO *BIO_new_file(const char *filename, const char *mode);
BIO *BIO_new_fp(FILE *stream, int close_flag);
int BIO_set_fp(BIO *bio, FILE *stream, int close_flag);
int BIO_get_fp(BIO *bio, FILE **stream);
int BIO_set_close(BIO *bio, int close_flag);
int BIO_get_close(BIO *bio);
int BIO_seek(BIO *bio, long offset);
long BIO_tell(BIO *bio);
int BIO_eof(BIO *bio);
int BIO_new_bio_pair(BIO **first, size_t first_size, BIO **second, size_t second_size);
int BIO_make_bio_pair(BIO *first, BIO *second);
int BIO_destroy_bio_pair(BIO *bio);
int BIO_shutdown_wr(BIO *bio);
int BIO_set_write_buf_size(BIO *bio, long size);
size_t BIO_get_write_buf_size(BIO *bio, long unused);
size_t BIO_ctrl_get_write_guarantee(BIO *bio);
size_t BIO_ctrl_get_read_request(BIO *bio);
int BIO_ctrl_reset_read_request(BIO *bio);
#define BIO_get_write_guarantee(b) ((int)BIO_ctrl_get_write_guarantee(b))
#define BIO_get_read_request(b) ((int)BIO_ctrl_get_read_request(b))
int BIO_up_ref(BIO *bio);
int BIO_free(BIO *bio);
void BIO_free_all(BIO *bio);
int BIO_read(BIO *bio, void *buf, int len);
int BIO_write(BIO *bio, const void *buf, int len);
int BIO_read_ex(BIO *bio, void *buf, size_t len, size_t *readbytes);
int BIO_write_ex(BIO *bio, const void *buf, size_t len, size_t *written);
int BIO_puts(BIO *bio, const char *text);
int BIO_gets(BIO *bio, char *buf, int size);
size_t BIO_ctrl_pending(BIO *bio);
size_t BIO_ctrl_wpending(BIO *bio);
long BIO_pending(BIO *bio);
long BIO_wpending(BIO *bio);
long BIO_get_mem_data(BIO *bio, char **data);
long BIO_get_fd(BIO *bio, int *fd);
long BIO_set_mem_eof_return(BIO *bio, int value);
int BIO_reset(BIO *bio);
int BIO_flush(BIO *bio);
int BIO_should_retry(const BIO *bio);
int BIO_should_read(const BIO *bio);
int BIO_should_write(const BIO *bio);
int BIO_should_io_special(const BIO *bio);
void BIO_set_flags(BIO *bio, int flags);
void BIO_clear_flags(BIO *bio, int flags);
int BIO_test_flags(const BIO *bio, int flags);
int BIO_get_retry_reason(BIO *bio);
void BIO_set_retry_reason(BIO *bio, int reason);
BIO *BIO_get_retry_BIO(BIO *bio, int *reason);
#define BIO_get_flags(b) BIO_test_flags((b), ~0)
#define BIO_get_retry_flags(b) BIO_test_flags((b), BIO_FLAGS_RWS | BIO_FLAGS_SHOULD_RETRY)
#define BIO_retry_type(b) BIO_test_flags((b), BIO_FLAGS_RWS)
#define BIO_clear_retry_flags(b) BIO_clear_flags((b), BIO_FLAGS_RWS | BIO_FLAGS_SHOULD_RETRY)
#define BIO_set_retry_read(b) BIO_set_flags((b), BIO_FLAGS_READ | BIO_FLAGS_SHOULD_RETRY)
#define BIO_set_retry_write(b) BIO_set_flags((b), BIO_FLAGS_WRITE | BIO_FLAGS_SHOULD_RETRY)
#define BIO_set_retry_special(b) BIO_set_flags((b), BIO_FLAGS_IO_SPECIAL | BIO_FLAGS_SHOULD_RETRY)

#ifdef __cplusplus
}
#endif
#endif
