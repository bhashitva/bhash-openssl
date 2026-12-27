#ifndef BHASH_OPENSSL_ERR_H
#define BHASH_OPENSSL_ERR_H

#ifdef __cplusplus
extern "C" {
#endif

#include <openssl/types.h>
#include <stdio.h>

unsigned long ERR_get_error(void);
unsigned long ERR_peek_error(void);
unsigned long ERR_peek_last_error(void);
unsigned long ERR_get_error_all(const char **file, int *line, const char **func, const char **data, int *flags);
unsigned long ERR_peek_error_all(const char **file, int *line, const char **func, const char **data, int *flags);
unsigned long ERR_peek_last_error_all(const char **file, int *line, const char **func, const char **data, int *flags);
void ERR_clear_error(void);
const char *ERR_reason_error_string(unsigned long code);
const char *ERR_lib_error_string(unsigned long code);
char *ERR_error_string(unsigned long code, char *buf);
void ERR_error_string_n(unsigned long code, char *buf, size_t length);
void ERR_print_errors(BIO *bio);
void ERR_print_errors_fp(FILE *stream);

#ifdef __cplusplus
}
#endif
#endif
