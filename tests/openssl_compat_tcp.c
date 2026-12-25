#include <bhashopenssl.h>
#include <limits.h>
#include <stdio.h>
#include <time.h>

int open_loopback(int port) {
    bhash_tcp_endpoint endpoint = {.address = {127, 0, 0, 1}, .family = BHASH_TCP_IPV4, .port = port};
    int64_t fd = -1;
    clock_t start = clock();
    if (port) {
        int64_t status = bhash_tcp_connect(&endpoint, &fd);
        while (status == BHASH_TCP_WANT_WRITE && clock() - start < 10 * CLOCKS_PER_SEC)
            status = bhash_tcp_connect_finish(fd);
        if (status != 1) {
            if (fd >= 0) bhash_tcp_close(fd);
            return -1;
        }
    } else {
        int64_t listener = bhash_tcp_listen(&endpoint, 1);
        if (listener < 0) return -1;
        printf("%d\n", (int)bhash_tcp_local_port(listener));
        fflush(stdout);
        fd = listener;
    }
    if (fd > INT_MAX) {
        bhash_tcp_close(fd);
        return -1;
    }
    return (int)fd;
}

int accept_loopback(int listener) {
    clock_t start = clock();
    int64_t fd;
    do { fd = bhash_tcp_accept(listener); }
    while (fd == BHASH_TCP_WANT_READ && clock() - start < 10 * CLOCKS_PER_SEC);
    if (fd > INT_MAX) {
        bhash_tcp_close(fd);
        return -1;
    }
    return (int)fd;
}

void close_loopback(int fd) { bhash_tcp_close(fd); }
