#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>
#else
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#endif
#include "internal.h"

union bio_addr_st {
    struct sockaddr sa;
    struct sockaddr_in v4;
    struct sockaddr_in6 v6;
#ifndef _WIN32
    struct sockaddr_un path;
#endif
};

static socklen_t address_size(const BIO_ADDR *addr) {
    switch (BIO_ADDR_family(addr)) {
    case AF_INET: return sizeof(addr->v4);
    case AF_INET6: return sizeof(addr->v6);
#ifndef _WIN32
    case AF_UNIX: return sizeof(addr->path);
#endif
    default: return 0;
    }
}

BIO_ADDR *BIO_ADDR_new(void) {
    BIO_ADDR *addr = calloc(1, sizeof(*addr));
    if (!addr) compat_error(NO_MEMORY);
    return addr;
}

int BIO_ADDR_copy(BIO_ADDR *dest, const BIO_ADDR *src) {
    if (!dest || !src) return 0;
    *dest = *src;
    return 1;
}

BIO_ADDR *BIO_ADDR_dup(const BIO_ADDR *addr) {
    if (!addr) return NULL;
    BIO_ADDR *copy = BIO_ADDR_new();
    if (copy) *copy = *addr;
    return copy;
}

void BIO_ADDR_clear(BIO_ADDR *addr) {
    if (addr) memset(addr, 0, sizeof(*addr));
}

void BIO_ADDR_free(BIO_ADDR *addr) { free(addr); }

int BIO_ADDR_rawmake(BIO_ADDR *addr, int family, const void *data, size_t length, unsigned short port) {
    if (!addr || !data) return 0;
    BIO_ADDR value = {0};
    if (family == AF_INET && length == sizeof(value.v4.sin_addr)) {
        value.v4.sin_family = AF_INET;
        value.v4.sin_port = port;
        memcpy(&value.v4.sin_addr, data, length);
    } else if (family == AF_INET6 && length == sizeof(value.v6.sin6_addr)) {
        value.v6.sin6_family = AF_INET6;
        value.v6.sin6_port = port;
        memcpy(&value.v6.sin6_addr, data, length);
#ifndef _WIN32
    } else if (family == AF_UNIX && length < sizeof(value.path.sun_path)) {
        value.path.sun_family = AF_UNIX;
        memcpy(value.path.sun_path, data, length);
#endif
    } else return 0;
    *addr = value;
    return 1;
}

int BIO_ADDR_family(const BIO_ADDR *addr) { return addr ? addr->sa.sa_family : AF_UNSPEC; }

int BIO_ADDR_rawaddress(const BIO_ADDR *addr, void *data, size_t *length) {
    const void *raw;
    size_t size;
    switch (BIO_ADDR_family(addr)) {
    case AF_INET:
        raw = &addr->v4.sin_addr;
        size = sizeof(addr->v4.sin_addr);
        break;
    case AF_INET6:
        raw = &addr->v6.sin6_addr;
        size = sizeof(addr->v6.sin6_addr);
        break;
#ifndef _WIN32
    case AF_UNIX:
        raw = addr->path.sun_path;
        size = strnlen(addr->path.sun_path, sizeof(addr->path.sun_path));
        break;
#endif
    default: return 0;
    }
    if (data) memcpy(data, raw, size);
    if (length) *length = size;
    return 1;
}

unsigned short BIO_ADDR_rawport(const BIO_ADDR *addr) {
    if (BIO_ADDR_family(addr) == AF_INET) return addr->v4.sin_port;
    if (BIO_ADDR_family(addr) == AF_INET6) return addr->v6.sin6_port;
    return 0;
}

int datagram_ip(const BIO_ADDR *addr) {
    return BIO_ADDR_family(addr) == AF_INET || BIO_ADDR_family(addr) == AF_INET6;
}

int datagram_address_equal(const BIO_ADDR *a, const BIO_ADDR *b) {
    if (BIO_ADDR_family(a) != BIO_ADDR_family(b) || BIO_ADDR_rawport(a) != BIO_ADDR_rawport(b)) return 0;
    if (BIO_ADDR_family(a) == AF_INET)
        return !memcmp(&a->v4.sin_addr, &b->v4.sin_addr, sizeof(a->v4.sin_addr));
    if (BIO_ADDR_family(a) == AF_INET6)
        return a->v6.sin6_scope_id == b->v6.sin6_scope_id &&
               !memcmp(&a->v6.sin6_addr, &b->v6.sin6_addr, sizeof(a->v6.sin6_addr));
    return 0;
}

static char *address_string(const BIO_ADDR *addr, int numeric, int service) {
    char text[1025];
    int flags = numeric ? (service ? NI_NUMERICSERV : NI_NUMERICHOST) : 0;
    if ((BIO_ADDR_family(addr) != AF_INET && BIO_ADDR_family(addr) != AF_INET6) ||
        getnameinfo(&addr->sa, address_size(addr), service ? NULL : text, service ? 0 : sizeof(text),
                    service ? text : NULL, service ? sizeof(text) : 0, flags)) {
        compat_error(BAD_ARGUMENT);
        return NULL;
    }
    size_t size = strlen(text) + 1;
    char *copy = OPENSSL_malloc(size);
    if (copy) memcpy(copy, text, size);
    return copy;
}

char *BIO_ADDR_hostname_string(const BIO_ADDR *addr, int numeric) {
    return address_string(addr, numeric, 0);
}

char *BIO_ADDR_service_string(const BIO_ADDR *addr, int numeric) {
    return address_string(addr, numeric, 1);
}

char *BIO_ADDR_path_string(const BIO_ADDR *addr) {
#ifndef _WIN32
    if (BIO_ADDR_family(addr) == AF_UNIX) {
        size_t size = strnlen(addr->path.sun_path, sizeof(addr->path.sun_path));
        char *copy = OPENSSL_malloc(size + 1);
        if (copy) {
            memcpy(copy, addr->path.sun_path, size);
            copy[size] = 0;
        }
        return copy;
    }
#else
    (void)addr;
#endif
    compat_error(BAD_ARGUMENT);
    return NULL;
}

void datagram_close(BIO *bio) {
    if (bio->fd < 0 || !bio->close_flag) return;
#ifdef _WIN32
    closesocket((SOCKET)bio->fd);
#else
    close(bio->fd);
#endif
}

int BIO_set_fd(BIO *bio, int fd, int close_flag) {
    if (!bio || bio->kind != DGRAM_BIO || fd < 0) return 0;
    if (bio->fd != fd) datagram_close(bio);
    bio->fd = fd;
    bio->close_flag = close_flag;
    bio->connected = 0;
    BIO_ADDR_clear(bio->remote);
    BIO_clear_retry_flags(bio);
    return 1;
}

BIO *BIO_new_dgram(int fd, int close_flag) {
    BIO *bio = BIO_new(BIO_s_datagram());
    if (BIO_set_fd(bio, fd, close_flag)) return bio;
    BIO_free(bio);
    return NULL;
}

int BIO_set_nbio(BIO *bio, int enabled) {
    if (!bio || bio->fd < 0) return 0;
#ifdef _WIN32
    u_long mode = enabled != 0;
    return ioctlsocket((SOCKET)bio->fd, FIONBIO, &mode) == 0;
#else
    int flags = fcntl(bio->fd, F_GETFL);
    if (flags < 0) return 0;
    return fcntl(bio->fd, F_SETFL, enabled ? flags | O_NONBLOCK : flags & ~O_NONBLOCK) == 0;
#endif
}

int datagram_prepare(BIO *bio) {
    if (!bio) return 0;
    if (bio->kind == DGRAM_PAIR_BIO) return bio->peer != NULL;
    int type;
    socklen_t length = sizeof(type);
    return bio->kind == DGRAM_BIO && bio->fd >= 0 &&
           getsockopt(bio->fd, SOL_SOCKET, SO_TYPE, (char *)&type, &length) == 0 &&
           type == SOCK_DGRAM && BIO_set_nbio(bio, 1);
}

int BIO_dgram_set_peer(BIO *bio, const BIO_ADDR *peer) {
    if (!bio || bio->kind != DGRAM_BIO || !address_size(peer)) return 0;
    if (!bio->remote) bio->remote = BIO_ADDR_new();
    return BIO_ADDR_copy(bio->remote, peer);
}

int BIO_ctrl_set_connected(BIO *bio, const BIO_ADDR *peer) {
    if (!bio || bio->kind != DGRAM_BIO) return 0;
    if (peer && !BIO_dgram_set_peer(bio, peer)) return 0;
    if (!peer) BIO_ADDR_clear(bio->remote);
    bio->connected = peer != NULL;
    return 1;
}

int BIO_dgram_get_peer(BIO *bio, BIO_ADDR *peer) {
    if (!bio || bio->kind != DGRAM_BIO || !peer) return 0;
    if (!address_size(bio->remote)) {
        BIO_ADDR_clear(peer);
        return 0;
    }
    *peer = *bio->remote;
    return address_size(peer);
}

int BIO_dgram_detect_peer_addr(BIO *bio, BIO_ADDR *peer) {
    int size = BIO_dgram_get_peer(bio, peer);
    if (size || !bio || bio->kind != DGRAM_BIO || !peer || bio->fd < 0) return size;
    socklen_t length = sizeof(*peer);
    if (getpeername(bio->fd, &peer->sa, &length)) return 0;
    return address_size(peer);
}

int BIO_dgram_get_mtu_overhead(BIO *bio) {
    return bio && BIO_ADDR_family(bio->remote) == AF_INET6 ? 48 : 28;
}

int BIO_dgram_set_mtu(BIO *bio, unsigned int mtu) {
    if (!bio || (bio->kind != DGRAM_PAIR_BIO && bio->kind != DGRAM_BIO)) return 0;
    bio->mtu = mtu;
    if (bio->peer) bio->peer->mtu = mtu;
    return 1;
}

unsigned int BIO_dgram_get_mtu(BIO *bio) { return bio ? bio->mtu : 0; }

int BIO_dgram_set_no_trunc(BIO *bio, int enabled) {
    if (!bio || bio->kind != DGRAM_PAIR_BIO) return 0;
    bio->no_trunc = enabled != 0;
    return 1;
}

int BIO_dgram_get_no_trunc(BIO *bio) { return bio && bio->no_trunc; }

int BIO_dgram_set0_local_addr(BIO *bio, BIO_ADDR *addr) {
    if (!bio || bio->kind != DGRAM_PAIR_BIO) return 0;
    if (bio->local != addr) BIO_ADDR_free(bio->local);
    bio->local = addr;
    return 1;
}

/* Each ring entry has its own length and source. Reserve the entire entry
 * before writing so a short buffer can never expose a partial packet. */
struct datagram_header {
    size_t length;
    BIO_ADDR source;
};

size_t datagram_space(BIO *bio) {
    size_t space = bio->capacity - bio->used;
    if (space <= sizeof(struct datagram_header)) return 0;
    space -= sizeof(struct datagram_header);
    return space >= bio->mtu ? space : 0;
}

size_t datagram_pending(BIO *bio) {
    if (bio->kind == DGRAM_PAIR_BIO) {
        size_t length = 0;
        if (bio->peer && bio->peer->used) pair_copy(bio->peer, &length, sizeof(length));
        return length;
    }
    if (bio->fd < 0) return 0;
#ifdef _WIN32
    u_long length = 0;
    return ioctlsocket((SOCKET)bio->fd, FIONREAD, &length) ? 0 : length;
#else
    int length = 0;
    return ioctl(bio->fd, FIONREAD, &length) || length < 0 ? 0 : (size_t)length;
#endif
}

static int pair_packet(BIO *bio, void *data, size_t length, int reading, BIO_ADDR *peer) {
    if (!bio->peer) return -1;
    struct datagram_header header = {0};
    if (!reading) {
        if (bio->capacity - bio->used < sizeof(header) + length) return BHASH_BIO_WANT_WRITE;
        header.length = length;
        if (bio->local) header.source = *bio->local;
        pair_write(bio, &header, sizeof(header));
        return (int)pair_write(bio, data, length);
    }
    BIO *source = bio->peer;
    if (!source->used) return BHASH_BIO_WANT_READ;
    pair_copy(source, &header, sizeof(header));
    if (bio->no_trunc && length < header.length) return -1;
    if (peer) *peer = header.source;
    if (length > header.length) length = header.length;
    source->offset = (source->offset + sizeof(header)) % source->capacity;
    pair_copy(source, data, length);
    source->offset = (source->offset + header.length) % source->capacity;
    source->used -= sizeof(header) + header.length;
    return (int)length;
}

static int socket_packet(BIO *bio, void *data, int length, int reading, BIO_ADDR *peer, int batch) {
    if (bio->fd < 0) return -1;
    int n;
    BIO_ADDR source = {0};
    socklen_t size = sizeof(source);
    if (reading) {
        n = recvfrom(bio->fd, data, length, 0, &source.sa, &size);
    } else if (bio->connected || (batch && !peer)) {
        n = send(bio->fd, data, length, 0);
    } else {
        const BIO_ADDR *dest = batch ? peer : bio->remote;
        if (!address_size(dest)) return -1;
        n = sendto(bio->fd, data, length, 0, &dest->sa, address_size(dest));
    }
    if (n < 0) {
#ifdef _WIN32
        int error = WSAGetLastError();
        if (reading && error == WSAEMSGSIZE) n = length;
        else if (error == WSAEWOULDBLOCK || error == WSAEINTR)
#else
        if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)
#endif
            return reading ? BHASH_BIO_WANT_READ : BHASH_BIO_WANT_WRITE;
        else return -1;
    }
    if (reading) {
        if (peer) *peer = source;
        if (!batch && !bio->connected && !BIO_dgram_set_peer(bio, &source)) return -1;
    }
    return n;
}

int datagram_io(BIO *bio, void *data, size_t length, int reading, BIO_ADDR *peer, int batch) {
    if (!batch) BIO_clear_retry_flags(bio);
    if (!length) return 0;
    int n = -1;
    if (data && length <= INT_MAX) {
        if (bio->kind == DGRAM_PAIR_BIO) n = pair_packet(bio, data, length, reading, peer);
        if (bio->kind == DGRAM_BIO) n = socket_packet(bio, data, (int)length, reading, peer, batch);
    }
    if (batch || n >= 0) return n;
    if (n == BHASH_BIO_WANT_READ) BIO_set_retry_read(bio);
    else if (n == BHASH_BIO_WANT_WRITE) BIO_set_retry_write(bio);
    else compat_error(BAD_BIO);
    return -1;
}

static int messages(BIO *bio, BIO_MSG *msg, size_t stride, size_t count, uint64_t flags,
                    size_t *processed, int reading) {
    if (!processed) return compat_error(BAD_ARGUMENT);
    *processed = 0;
    if (!bio || (!msg && count) || stride != sizeof(*msg) || flags ||
        (bio->kind != DGRAM_BIO && bio->kind != DGRAM_PAIR_BIO)) return compat_error(BAD_ARGUMENT);
    while (*processed < count) {
        BIO_MSG *item = &msg[*processed];
        int n = item->local || item->flags ? -1 :
            datagram_io(bio, item->data, item->data_len, reading, item->peer, 1);
        if (n == BHASH_BIO_WANT_READ || n == BHASH_BIO_WANT_WRITE) break;
        if (n < 0) return *processed ? 1 : compat_error(BAD_BIO);
        item->data_len = (size_t)n;
        (*processed)++;
    }
    return 1;
}

int BIO_sendmmsg(BIO *bio, BIO_MSG *msg, size_t stride, size_t count, uint64_t flags, size_t *processed) {
    return messages(bio, msg, stride, count, flags, processed, 0);
}

int BIO_recvmmsg(BIO *bio, BIO_MSG *msg, size_t stride, size_t count, uint64_t flags, size_t *processed) {
    return messages(bio, msg, stride, count, flags, processed, 1);
}
