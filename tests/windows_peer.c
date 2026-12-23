#include "bhashopenssl.h"
#include <stddef.h>

__declspec(dllimport) _Noreturn void __stdcall ExitProcess(unsigned int status);
__declspec(dllimport) uint64_t __stdcall GetTickCount64(void);
__declspec(dllimport) void __stdcall Sleep(unsigned long milliseconds);
__declspec(dllimport) void *__stdcall GetStdHandle(unsigned long selector);
__declspec(dllimport) int __stdcall WriteFile(void *file, const void *source,
    unsigned long length, unsigned long *written, void *overlapped);
__declspec(dllimport) const wchar_t *__stdcall GetCommandLineW(void);
__declspec(dllimport) wchar_t **__stdcall CommandLineToArgvW(const wchar_t *command, int *argument_count);
__declspec(dllimport) void *__stdcall LocalFree(void *memory);
__declspec(dllimport) long __stdcall BCryptGenRandom(void *algorithm,
    unsigned char *buffer, unsigned long size, unsigned long flags);

#define require(condition) do { if (!(condition)) ExitProcess(__LINE__); } while (0)

static void print_port(unsigned port)
{
    char line[8];
    unsigned long length = 0;
    unsigned divisor = 10000;
    while (divisor > port)
        divisor /= 10;
    while (divisor != 0) {
        line[length++] = (char)('0' + port / divisor);
        port %= divisor;
        divisor /= 10;
    }
    line[length++] = '\n';
    unsigned long written;
    require(WriteFile(GetStdHandle((unsigned long)-11), line, length, &written, NULL));
    require(written == length);
}

static int64_t open_peer(int64_t listener, unsigned port, uint64_t stop)
{
    bhash_tcp_endpoint endpoint = {.address = {127, 0, 0, 1}, .family = BHASH_TCP_IPV4};
    endpoint.port = (uint16_t)port;
    if (listener >= 0) {
        int64_t socket;
        while ((socket = bhash_tcp_accept(listener)) == BHASH_TCP_WANT_READ) {
            require(GetTickCount64() < stop);
            Sleep(1);
        }
        return socket;
    }
    int64_t socket;
    int64_t status = bhash_tcp_connect(&endpoint, &socket);
    while (status == BHASH_TCP_WANT_WRITE) {
        require(GetTickCount64() < stop);
        status = bhash_tcp_connect_finish(socket);
        Sleep(1);
    }
    require(status == 1);
    return socket;
}

static int establish(bhash_epoll loop, bhash_tls13 connection, uint64_t stop)
{
    if (bhash_tls13_epoll_add_timed(loop, connection, BHASH_EPOLL_READ, 42, 5000, 0) != 1)
        return 0;
    while (GetTickCount64() < stop) {
        int64_t status = bhash_tls13_epoll_step(loop, connection, 42);
        if (status == 1)
            return 1;
        if (status != 0 && status != BHASH_TLS13_WANT_READ && status != BHASH_TLS13_WANT_WRITE)
            return 0;
        bhash_epoll_event event;
        int64_t count = bhash_epoll_wait(loop, &event, 1, 100);
        if (count < 0 || (count > 0 && event.events == BHASH_EPOLL_HANDSHAKE_TIMEOUT))
            return 0;
    }
    return 0;
}

static void send_message(bhash_tls13 connection, const char *message, size_t length, uint64_t stop)
{
    size_t sent = 0;
    while (sent < length) {
        int64_t count = bhash_tls13_write(connection, (uintptr_t)(message + sent), length - sent);
        if (count > 0) {
            sent += (size_t)count;
            continue;
        }
        require(count == BHASH_TLS13_WANT_READ || count == BHASH_TLS13_WANT_WRITE || count == 0);
        require(GetTickCount64() < stop);
        Sleep(1);
    }
}

static void read_prefix(bhash_tls13 connection, const char *expected, size_t length, uint64_t stop)
{
    unsigned char data[256];
    size_t found = 0;
    while (found < length) {
        int64_t count = bhash_tls13_read(connection, (uintptr_t)data, sizeof(data));
        if (count > 0) {
            for (int64_t i = 0; i < count && found < length; i++, found++)
                require(data[i] == (unsigned char)expected[found]);
            continue;
        }
        require(count == BHASH_TLS13_WANT_READ || count == BHASH_TLS13_WANT_WRITE || count == 0);
        require(GetTickCount64() < stop);
        Sleep(1);
    }
}

_Noreturn void bhash_windows_peer_start(void)
{
    int argc = 0;
    wchar_t **argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    require(argv && argc >= 2);
    int server = argv[1][0] == L's';
    int native_client = argv[1][0] == L'p';
    unsigned port = 0;
    if (!server) {
        require(argc == 3);
        for (const wchar_t *c = argv[2]; *c; c++) {
            require(*c >= L'0' && *c <= L'9' && port < 6554);
            port = port * 10 + (unsigned)(*c - L'0');
        }
        require(port >= 1 && port <= 65535);
    }
    LocalFree(argv);
    uint64_t stop = GetTickCount64() + 15000;
    int64_t listener = -1;
    if (server) {
        const bhash_tcp_endpoint endpoint = {.address = {127, 0, 0, 1}, .family = BHASH_TCP_IPV4};
        listener = bhash_tcp_listen(&endpoint, 4);
        require(listener >= 0 && bhash_tcp_local_port(listener) > 0);
        print_port((unsigned)bhash_tcp_local_port(listener));
    }
    static const unsigned char key[32] = {1};
    static const char identity[] = "windows-interop";
    bhash_epoll loop = bhash_epoll_new(2);
    require(loop != 0);
    bhash_bio bio;
    bhash_tls13 connection;
    for (;;) {
        int64_t socket = open_peer(listener, port, stop);
        require(socket >= 0);
        bio = bhash_bio_new_tcp(socket, 1);
        require(bio != 0);
        unsigned char entropy[64];
        require(BCryptGenRandom(NULL, entropy, sizeof(entropy), 2) == 0);
        connection = server
            ? bhash_tls13_server_new((uintptr_t)key, (uintptr_t)identity, sizeof(identity) - 1,
                                     (uintptr_t)entropy, bio, bio)
            : bhash_tls13_new((uintptr_t)key, (uintptr_t)identity, sizeof(identity) - 1,
                              (uintptr_t)entropy, bio, bio);
        require(connection != 0);
        if (establish(loop, connection, stop))
            break;
        bhash_tls13_free(connection);
        bhash_bio_free(bio);
        require(server && GetTickCount64() < stop);
    }
    if (listener >= 0)
        require(bhash_tcp_close(listener) == 1);
    if (server) {
        read_prefix(connection, "ping", 4, stop);
        static const char reply[] = "windows-bhash-server\n";
        send_message(connection, reply, sizeof(reply) - 1, stop);
    } else if (native_client) {
        send_message(connection, "ping", 4, stop);
        read_prefix(connection, "windows-bhash-server", 20, stop);
    } else {
        static const char request[] = "GET / HTTP/1.0\r\n\r\n";
        send_message(connection, request, sizeof(request) - 1, stop);
        read_prefix(connection, "HTTP/1.0 200", 12, stop);
    }
    require(bhash_tls13_epoll_drain(loop, connection, 3000) == 1);
    for (;;) {
        int64_t status = bhash_tls13_epoll_step(loop, connection, 42);
        if (status == BHASH_TLS13_CLOSED)
            break;
        require(status == 0 || status == BHASH_TLS13_WANT_READ || status == BHASH_TLS13_WANT_WRITE);
        bhash_epoll_event event;
        int64_t count = bhash_epoll_wait(loop, &event, 1, 100);
        require(count >= 0 && (count == 0 || event.events != BHASH_EPOLL_SHUTDOWN_TIMEOUT));
        require(GetTickCount64() < stop);
    }
    bhash_epoll_free(loop);
    bhash_tls13_free(connection);
    bhash_bio_free(bio);
    ExitProcess(0);
}
