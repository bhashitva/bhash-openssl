#ifndef BHASH_OPENSSL_ERR_H
#define BHASH_OPENSSL_ERR_H

#ifdef __cplusplus
extern "C" {
#endif

#include <openssl/types.h>

unsigned long ERR_get_error(void);
unsigned long ERR_peek_error(void);
void ERR_clear_error(void);
const char *ERR_reason_error_string(unsigned long code);
void ERR_error_string_n(unsigned long code, char *buf, size_t length);
void ERR_print_errors(BIO *bio);

#ifdef __cplusplus
}
#endif
#endif
