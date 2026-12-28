#include "internal.h"
#include <stdio.h>

void *OPENSSL_malloc(size_t size) { return malloc(size); }
void OPENSSL_free(void *ptr) { free(ptr); }

void compat_clear(void *ptr, size_t length) {
    volatile unsigned char *bytes = ptr;
    while (length--) *bytes++ = 0;
}

struct bio_method_st { enum bio_kind kind; };
static const BIO_METHOD memory = {MEMORY_BIO}, socket_method = {SOCKET_BIO},
                        file_method = {FILE_BIO}, pair_method = {PAIR_BIO},
                        datagram = {DGRAM_BIO}, datagram_pair = {DGRAM_PAIR_BIO};
const BIO_METHOD *BIO_s_datagram(void) { return &datagram; }
const BIO_METHOD *BIO_s_dgram_pair(void) { return &datagram_pair; }
const BIO_METHOD *BIO_s_mem(void) { return &memory; }
const BIO_METHOD *BIO_s_socket(void) { return &socket_method; }
const BIO_METHOD *BIO_s_file(void) { return &file_method; }
const BIO_METHOD *BIO_s_bio(void) { return &pair_method; }

static BIO *wrap(enum bio_kind kind, bhash_bio native) {
    if (!native && (kind == MEMORY_BIO || kind == SOCKET_BIO)) {
        compat_error(BAD_BIO);
        return NULL;
    }
    BIO *bio = calloc(1, sizeof(*bio));
    if (!bio) {
        if (native) bhash_bio_free(native);
        compat_error(NO_MEMORY);
        return NULL;
    }
    atomic_init(&bio->refs, 1);
    bio->kind = kind;
    bio->native = native;
    bio->fd = -1;
    if (kind == DGRAM_PAIR_BIO) bio->capacity = 17 * 1024;
    if (kind == PAIR_BIO && !pair_init(bio)) {
        free(bio);
        compat_error(NO_MEMORY);
        return NULL;
    }
    return bio;
}

BIO *BIO_new(const BIO_METHOD *method) {
    if (!method || method == &socket_method) {
        compat_error(BAD_BIO);
        return NULL;
    }
    return wrap(method->kind, method == &memory ? bhash_bio_new() : 0);
}

BIO *BIO_new_mem_buf(const void *buf, int len) {
    if (!buf || len < -1) return wrap(MEMORY_BIO, 0);
    size_t length = len < 0 ? strlen(buf) : (size_t)len;
    return wrap(MEMORY_BIO, bhash_bio_new_view((uintptr_t)buf, length));
}

BIO *BIO_new_socket(int fd, int close_flag) {
    BIO *bio = wrap(SOCKET_BIO, fd < 0 ? 0 : bhash_bio_new_tcp(fd, 0));
    if (bio) {
        bio->fd = fd;
        bio->close_flag = close_flag;
    }
    return bio;
}

int BIO_set_close(BIO *bio, int close_flag) {
    if (!bio) return 0;
    bio->close_flag = close_flag;
    return 1;
}

int BIO_get_close(BIO *bio) { return bio ? bio->close_flag : 0; }

int BIO_set_fp(BIO *bio, FILE *stream, int close_flag) {
    if (!bio || bio->kind != FILE_BIO || !stream) return compat_error(BAD_BIO);
    if (bio->stream && bio->stream != stream && bio->close_flag) fclose(bio->stream);
    bio->stream = stream;
    return BIO_set_close(bio, close_flag);
}

int BIO_get_fp(BIO *bio, FILE **stream) {
    if (!bio || !bio->stream || !stream) return 0;
    *stream = bio->stream;
    return 1;
}

BIO *BIO_new_fp(FILE *stream, int close_flag) {
    BIO *bio = BIO_new(BIO_s_file());
    if (bio && !BIO_set_fp(bio, stream, close_flag)) {
        BIO_free(bio);
        return NULL;
    }
    return bio;
}

BIO *BIO_new_file(const char *filename, const char *mode) {
    FILE *stream = NULL;
    if (filename && mode) {
#ifdef _WIN32
        if (fopen_s(&stream, filename, mode) != 0) stream = NULL;
#else
        stream = fopen(filename, mode);
#endif
    }
    if (!stream) {
        compat_error(BAD_BIO);
        return NULL;
    }
    BIO *bio = BIO_new_fp(stream, BIO_CLOSE);
    if (!bio) fclose(stream);
    return bio;
}

int BIO_seek(BIO *bio, long offset) {
    if (bio && bio->stream && !fseek(bio->stream, offset, SEEK_SET)) return 0;
    compat_error(BAD_BIO);
    return -1;
}

long BIO_tell(BIO *bio) { return bio && bio->stream ? ftell(bio->stream) : -1; }

int BIO_eof(BIO *bio) {
    if (!bio) return 0;
    if (bio->kind == DGRAM_PAIR_BIO) return !bio->peer;
    if (bio->kind == PAIR_BIO) return !bio->peer || (bio->peer->write_closed && !bio->peer->used);
    if (bio->kind == FILE_BIO) return bio->stream && feof(bio->stream);
    return bio->kind == MEMORY_BIO && !BIO_ctrl_pending(bio);
}

int BIO_up_ref(BIO *bio) {
    if (!bio) return 0;
    atomic_fetch_add(&bio->refs, 1);
    return 1;
}

int BIO_free(BIO *bio) {
    if (!bio) return 0;
    if (atomic_fetch_sub(&bio->refs, 1) == 1) {
        if (bio->peer) BIO_destroy_bio_pair(bio);
        if (bio->native) bhash_bio_free(bio->native);
        if (bio->close_flag && bio->stream) fclose(bio->stream);
        if (bio->kind == DGRAM_BIO) datagram_close(bio);
        else if (bio->close_flag && bio->fd >= 0) bhash_tcp_close(bio->fd);
        BIO_ADDR_free(bio->remote);
        BIO_ADDR_free(bio->local);
        free(bio);
    }
    return 1;
}

void BIO_free_all(BIO *bio) { BIO_free(bio); }

static int result(BIO *bio, int64_t value, int reading) {
    BIO_clear_retry_flags(bio);
    if (value == BHASH_BIO_WANT_READ || (reading && bio->kind == MEMORY_BIO && value < 0))
        BIO_set_retry_read(bio);
    if (value == BHASH_BIO_WANT_WRITE) BIO_set_retry_write(bio);
    if (value < 0 && !BIO_should_retry(bio)) compat_error(BAD_BIO);
    return value < 0 ? -1 : (int)value;
}

int BIO_read(BIO *bio, void *buf, int len) {
    if (!bio || !buf || len < 0) return -1;
    if (bio->kind == FILE_BIO) {
        if (!bio->stream) return result(bio, -1, 1);
        size_t n = fread(buf, 1, (size_t)len, bio->stream);
        return result(bio, !n && ferror(bio->stream) ? -1 : (int64_t)n, 1);
    }
    if (bio->kind == DGRAM_BIO || bio->kind == DGRAM_PAIR_BIO)
        return datagram_io(bio, (void *)buf, (size_t)len, 1, NULL, 0);
    return result(bio, bhash_bio_read(bio->native, (uintptr_t)buf, len), 1);
}

int BIO_write(BIO *bio, const void *buf, int len) {
    if (!bio || !buf || len < 0) return -1;
    if (bio->kind == FILE_BIO) {
        if (!bio->stream) return result(bio, -1, 0);
        size_t n = fwrite(buf, 1, (size_t)len, bio->stream);
        return result(bio, !n && ferror(bio->stream) ? -1 : (int64_t)n, 0);
    }
    if (bio->kind == DGRAM_BIO || bio->kind == DGRAM_PAIR_BIO)
        return datagram_io(bio, (void *)buf, (size_t)len, 0, NULL, 0);
    return result(bio, bhash_bio_write(bio->native, (uintptr_t)buf, len), 0);
}

int BIO_gets(BIO *bio, char *buf, int size) {
    if (!bio || !buf || size <= 0) return -1;
    BIO_clear_retry_flags(bio);
    if (bio->kind == FILE_BIO && bio->stream) {
        if (fgets(buf, size, bio->stream)) return (int)strlen(buf);
        return result(bio, ferror(bio->stream) ? -1 : 0, 1);
    }
    if (bio->kind != MEMORY_BIO) return -1;
    char *data = NULL;
    long length = BIO_get_mem_data(bio, &data);
    if (length >= size) length = size - 1;
    const char *end = length ? memchr(data, '\n', (size_t)length) : NULL;
    if (end) length = (long)(end - data + 1);
    buf[length] = 0;
    return length ? BIO_read(bio, buf, (int)length) : 0;
}

bhash_pem compat_read_pem(BIO *bio) {
    if (!bio || bio->kind != FILE_BIO) return bio ? bhash_pem_read(bio->native) : 0;
    // Read a single block so the next PEM reader starts at the next object.
    bhash_bio memory_bio = bhash_bio_new();
    if (!memory_bio) return 0;
    char line[256];
    int started = 0;
    bhash_pem pem = 0;
    while (bhash_bio_pending(memory_bio) < 65536) {
        int n = BIO_gets(bio, line, sizeof(line));
        if (n <= 0 || bhash_bio_write(memory_bio, (uintptr_t)line, n) != n) break;
        if (!strncmp(line, "-----BEGIN ", 11)) started = 1;
        if (started && !strncmp(line, "-----END ", 9)) {
            pem = bhash_pem_read(memory_bio);
            break;
        }
    }
    compat_clear(line, sizeof(line));
    bhash_bio_free(memory_bio);
    return pem;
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
    if (bio && (bio->kind == DGRAM_BIO || bio->kind == DGRAM_PAIR_BIO)) return datagram_pending(bio);
    int64_t n = bio && bio->native ? bhash_bio_pending(bio->native) : 0;
    return n > 0 ? (size_t)n : 0;
}

size_t BIO_ctrl_wpending(BIO *bio) {
    return bio && (bio->kind == PAIR_BIO || bio->kind == DGRAM_PAIR_BIO) ? bio->used : 0;
}
long BIO_pending(BIO *bio) { return (long)BIO_ctrl_pending(bio); }
long BIO_wpending(BIO *bio) { return (long)BIO_ctrl_wpending(bio); }

long BIO_get_mem_data(BIO *bio, char **data) {
    if (!bio || bio->kind != MEMORY_BIO) return 0;
    if (data) *data = (char *)bhash_compat_bio_data(bio->native);
    return BIO_pending(bio);
}

long BIO_get_fd(BIO *bio, int *fd) {
    int value = bio ? bio->fd : -1;
    if (fd) *fd = value;
    return value;
}

long BIO_set_mem_eof_return(BIO *bio, int value) {
    return bio && bio->kind == MEMORY_BIO && bhash_bio_set_eof(bio->native, value);
}

int BIO_reset(BIO *bio) {
    if (!bio) return 0;
    BIO_clear_retry_flags(bio);
    if (bio->kind == FILE_BIO) return BIO_seek(bio, 0);
    if (bio->kind == DGRAM_BIO) return 0;
    if (bio->kind == PAIR_BIO || bio->kind == DGRAM_PAIR_BIO) {
        bio->offset = bio->used = 0;
        return 0;
    }
    return (int)bhash_bio_reset(bio->native);
}

int BIO_flush(BIO *bio) {
    if (!bio) return 0;
    if (bio->kind == DGRAM_BIO || bio->kind == DGRAM_PAIR_BIO) return 1;
    if (bio->kind == FILE_BIO) return bio->stream && !fflush(bio->stream);
    return result(bio, bhash_bio_flush(bio->native), 0);
}

void BIO_set_flags(BIO *bio, int flags) { if (bio) bio->flags |= flags; }
void BIO_clear_flags(BIO *bio, int flags) { if (bio) bio->flags &= ~flags; }
int BIO_test_flags(const BIO *bio, int flags) { return bio ? bio->flags & flags : 0; }
int BIO_should_retry(const BIO *bio) { return BIO_test_flags(bio, BIO_FLAGS_SHOULD_RETRY); }
int BIO_should_read(const BIO *bio) { return BIO_test_flags(bio, BIO_FLAGS_READ); }
int BIO_should_write(const BIO *bio) { return BIO_test_flags(bio, BIO_FLAGS_WRITE); }
int BIO_should_io_special(const BIO *bio) { return BIO_test_flags(bio, BIO_FLAGS_IO_SPECIAL); }
int BIO_get_retry_reason(BIO *bio) { return bio ? bio->retry_reason : 0; }
void BIO_set_retry_reason(BIO *bio, int reason) { if (bio) bio->retry_reason = reason; }
BIO *BIO_get_retry_BIO(BIO *bio, int *reason) {
    if (reason) *reason = BIO_get_retry_reason(bio);
    return bio;
}
