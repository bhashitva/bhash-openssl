#include "internal.h"

static int is_pair(const BIO *bio) {
    return bio && (bio->kind == PAIR_BIO || bio->kind == DGRAM_PAIR_BIO);
}

static int paired(const BIO *bio) {
    return is_pair(bio) && bio->peer;
}

static int64_t receive_bytes(uintptr_t context, void *buf, int64_t length, void *unused) {
    (void)unused;
    BIO *bio = (BIO *)context;
    if (!length) return bio->peer ? (int64_t)bio->peer->used : 0;
    return pair_read(bio, buf, (size_t)length);
}

static int64_t send_bytes(uintptr_t context, void *buf, int64_t length, void *unused) {
    (void)unused;
    return pair_write((BIO *)context, buf, (size_t)length);
}

int pair_init(BIO *bio) {
    bio->capacity = 17 * 1024;
    bio->native = bhash_compat_bio_stream((uintptr_t)bio, (uintptr_t)receive_bytes, (uintptr_t)send_bytes);
    return bio->native != 0;
}

int BIO_set_write_buf_size(BIO *bio, long size) {
    if (!is_pair(bio) || bio->peer || size <= 0 || size > INT_MAX) return 0;
    bio->capacity = (size_t)size;
    return 1;
}

size_t BIO_get_write_buf_size(BIO *bio, long unused) {
    (void)unused;
    return is_pair(bio) ? bio->capacity : 0;
}

int BIO_make_bio_pair(BIO *first, BIO *second) {
    if (!is_pair(first) || !second || first == second || first->kind != second->kind ||
        first->peer || second->peer) return compat_error(BAD_BIO);
    unsigned char *a = malloc(first->capacity);
    unsigned char *b = malloc(second->capacity);
    if (!a || !b) {
        free(a);
        free(b);
        return compat_error(NO_MEMORY);
    }
    first->buffer = a;
    second->buffer = b;
    first->peer = second;
    second->peer = first;
    return 1;
}

static int new_pair(const BIO_METHOD *method, BIO **first, size_t first_size, BIO **second, size_t second_size) {
    if (!first || !second || first == second) return compat_error(BAD_ARGUMENT);
    *first = *second = NULL;
    if (first_size > INT_MAX || second_size > INT_MAX) return compat_error(BAD_ARGUMENT);
    BIO *a = BIO_new(method);
    BIO *b = BIO_new(method);
    if (!a || !b || (first_size && !BIO_set_write_buf_size(a, (long)first_size)) ||
        (second_size && !BIO_set_write_buf_size(b, (long)second_size)) || !BIO_make_bio_pair(a, b)) {
        BIO_free(a);
        BIO_free(b);
        return 0;
    }
    *first = a;
    *second = b;
    return 1;
}

int BIO_new_bio_pair(BIO **first, size_t first_size, BIO **second, size_t second_size) {
    return new_pair(BIO_s_bio(), first, first_size, second, second_size);
}

int BIO_new_bio_dgram_pair(BIO **first, size_t first_size, BIO **second, size_t second_size) {
    return new_pair(BIO_s_dgram_pair(), first, first_size, second, second_size);
}

static void detach(BIO *bio) {
    compat_clear(bio->buffer, bio->capacity);
    free(bio->buffer);
    bio->buffer = NULL;
    bio->peer = NULL;
    bio->offset = bio->used = bio->requested = 0;
    bio->write_closed = 0;
    BIO_clear_retry_flags(bio);
}

int BIO_destroy_bio_pair(BIO *bio) {
    if (!paired(bio)) return 0;
    detach(bio->peer);
    detach(bio);
    return 1;
}

int BIO_shutdown_wr(BIO *bio) {
    if (!paired(bio) || bio->kind != PAIR_BIO) return 0;
    bio->write_closed = 1;
    return 1;
}

size_t BIO_ctrl_get_write_guarantee(BIO *bio) {
    if (paired(bio) && bio->kind == DGRAM_PAIR_BIO) return datagram_space(bio);
    return paired(bio) && !bio->write_closed ? bio->capacity - bio->used : 0;
}

size_t BIO_ctrl_get_read_request(BIO *bio) {
    return paired(bio) ? bio->requested : 0;
}

int BIO_ctrl_reset_read_request(BIO *bio) {
    if (!paired(bio)) return 0;
    bio->requested = 0;
    return 1;
}

void pair_copy(const BIO *source, void *buf, size_t length) {
    size_t first = source->capacity - source->offset;
    if (first > length) first = length;
    memcpy(buf, source->buffer + source->offset, first);
    memcpy((unsigned char *)buf + first, source->buffer, length - first);
}

int64_t pair_read(BIO *bio, void *buf, size_t length) {
    BIO_clear_retry_flags(bio);
    BIO *source = bio->peer;
    if (!source) return -1;
    if (!length) return 0;
    if (!source->used) {
        if (source->write_closed) return 0;
        source->requested = length < source->capacity ? length : source->capacity;
        BIO_set_retry_read(bio);
        return BHASH_BIO_WANT_READ;
    }
    if (length > source->used) length = source->used;
    pair_copy(source, buf, length);
    source->offset = (source->offset + length) % source->capacity;
    source->used -= length;
    return (int64_t)length;
}

int64_t pair_write(BIO *bio, const void *buf, size_t length) {
    BIO_clear_retry_flags(bio);
    if (!bio->peer || bio->write_closed) return -1;
    if (!length) return 0;
    bio->requested = 0;
    size_t space = bio->capacity - bio->used;
    if (!space) {
        BIO_set_retry_write(bio);
        return BHASH_BIO_WANT_WRITE;
    }
    if (length > space) length = space;
    size_t end = (bio->offset + bio->used) % bio->capacity;
    size_t first = bio->capacity - end;
    if (first > length) first = length;
    memcpy(bio->buffer + end, buf, first);
    memcpy(bio->buffer, (const unsigned char *)buf + first, length - first);
    bio->used += length;
    return (int64_t)length;
}
