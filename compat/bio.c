#include "internal.h"
#include <stdio.h>

void *OPENSSL_malloc(size_t size) { return malloc(size); }
void OPENSSL_free(void *ptr) { free(ptr); }

void compat_clear(void *ptr, size_t length) {
    volatile unsigned char *bytes = ptr;
    while (length--) *bytes++ = 0;
}

static _Thread_local struct {
    unsigned long codes[16];
    unsigned first, count;
} errors;

int compat_error(enum compat_error code) {
    if (errors.count == 16) ERR_get_error();
    errors.codes[(errors.first + errors.count++) % 16] = code;
    return 0;
}

unsigned long ERR_peek_error(void) {
    return errors.count ? errors.codes[errors.first] : 0;
}

unsigned long ERR_get_error(void) {
    unsigned long code = ERR_peek_error();
    if (code) {
        errors.first = (errors.first + 1) % 16;
        errors.count--;
    }
    return code;
}

void ERR_clear_error(void) { errors.count = 0; }

const char *ERR_reason_error_string(unsigned long code) {
    static const char *const reasons[] = {
        NULL, "invalid argument", "allocation failed", "BIO operation failed",
        "invalid certificate", "invalid or mismatched private key", "trust store unavailable",
        "digest operation failed", "unsupported TLS configuration", "TLS handshake failed",
        "TLS record operation failed", "certificate revocation check failed"
    };
    return code < sizeof(reasons) / sizeof(*reasons) ? reasons[code] : NULL;
}

void ERR_error_string_n(unsigned long code, char *buf, size_t length) {
    const char *reason = ERR_reason_error_string(code);
    if (buf && length) snprintf(buf, length, "error:%08lX:BhashOpenSSL:%s", code,
                                reason ? reason : "unknown error");
}

void ERR_print_errors(BIO *bio) {
    char message[128];
    unsigned long code;
    while ((code = ERR_get_error()) != 0) {
        ERR_error_string_n(code, message, sizeof(message));
        if (BIO_puts(bio, message) <= 0 || BIO_puts(bio, "\n") <= 0) break;
    }
}

struct bio_method_st { int kind; };
static const BIO_METHOD memory = {1}, socket_method = {2};
const BIO_METHOD *BIO_s_mem(void) { return &memory; }
const BIO_METHOD *BIO_s_socket(void) { return &socket_method; }

static BIO *wrap(bhash_bio native, int fd) {
    BIO *bio = native ? calloc(1, sizeof(*bio)) : NULL;
    if (!bio) {
        if (native) bhash_bio_free(native);
        compat_error(BAD_BIO);
        return NULL;
    }
    atomic_init(&bio->refs, 1);
    bio->native = native;
    bio->fd = fd;
    return bio;
}

BIO *BIO_new(const BIO_METHOD *method) {
    return wrap(method == &memory ? bhash_bio_new() : 0, -1);
}

BIO *BIO_new_mem_buf(const void *buf, int len) {
    if (!buf || len < -1) return wrap(0, -1);
    size_t length = len < 0 ? strlen(buf) : (size_t)len;
    return wrap(bhash_bio_new_view((uintptr_t)buf, length), -1);
}

BIO *BIO_new_socket(int fd, int close_flag) {
    return wrap(fd < 0 ? 0 : bhash_bio_new_tcp(fd, close_flag != 0), fd);
}

int BIO_up_ref(BIO *bio) {
    if (!bio) return 0;
    atomic_fetch_add(&bio->refs, 1);
    return 1;
}

int BIO_free(BIO *bio) {
    if (!bio) return 0;
    if (atomic_fetch_sub(&bio->refs, 1) == 1) {
        bhash_bio_free(bio->native);
        free(bio);
    }
    return 1;
}

void BIO_free_all(BIO *bio) { BIO_free(bio); }

static int result(BIO *bio, int64_t value, int reading) {
    bio->retry = 0;
    if (value == BHASH_BIO_WANT_READ || (reading && bio->fd < 0 && value == -1))
        bio->retry = BHASH_BIO_WANT_READ;
    if (value == BHASH_BIO_WANT_WRITE) bio->retry = BHASH_BIO_WANT_WRITE;
    if (value < 0 && !bio->retry) compat_error(BAD_BIO);
    return value < 0 ? -1 : (int)value;
}

int BIO_read(BIO *bio, void *buf, int len) {
    if (!bio || !buf || len < 0) return -1;
    return result(bio, bhash_bio_read(bio->native, (uintptr_t)buf, len), 1);
}

int BIO_write(BIO *bio, const void *buf, int len) {
    if (!bio || !buf || len < 0) return -1;
    return result(bio, bhash_bio_write(bio->native, (uintptr_t)buf, len), 0);
}

int BIO_puts(BIO *bio, const char *text) {
    return text && strlen(text) <= INT_MAX ? BIO_write(bio, text, (int)strlen(text)) : -1;
}

int BIO_read_ex(BIO *bio, void *buf, size_t len, size_t *readbytes) {
    if (!readbytes) return 0;
    int n = BIO_read(bio, buf, len > INT_MAX ? INT_MAX : (int)len);
    *readbytes = n > 0 ? (size_t)n : 0;
    return n > 0;
}

int BIO_write_ex(BIO *bio, const void *buf, size_t len, size_t *written) {
    if (!written) return 0;
    int n = BIO_write(bio, buf, len > INT_MAX ? INT_MAX : (int)len);
    *written = n > 0 ? (size_t)n : 0;
    return n > 0;
}

size_t BIO_ctrl_pending(BIO *bio) {
    int64_t n = bio ? bhash_bio_pending(bio->native) : 0;
    return n > 0 ? (size_t)n : 0;
}

long BIO_pending(BIO *bio) { return (long)BIO_ctrl_pending(bio); }

long BIO_get_mem_data(BIO *bio, char **data) {
    if (!bio || bio->fd >= 0) return 0;
    if (data) *data = (char *)bhash_compat_bio_data(bio->native);
    return BIO_pending(bio);
}

long BIO_get_fd(BIO *bio, int *fd) {
    int value = bio ? bio->fd : -1;
    if (fd) *fd = value;
    return value;
}

long BIO_set_mem_eof_return(BIO *bio, int value) {
    return bio && bhash_bio_set_eof(bio->native, value);
}

int BIO_reset(BIO *bio) {
    if (!bio) return 0;
    bio->retry = 0;
    return (int)bhash_bio_reset(bio->native);
}

int BIO_flush(BIO *bio) {
    return bio ? result(bio, bhash_bio_flush(bio->native), 0) : 0;
}

int BIO_should_retry(const BIO *bio) { return bio && bio->retry; }
int BIO_should_read(const BIO *bio) { return bio && bio->retry == BHASH_BIO_WANT_READ; }
int BIO_should_write(const BIO *bio) { return bio && bio->retry == BHASH_BIO_WANT_WRITE; }
