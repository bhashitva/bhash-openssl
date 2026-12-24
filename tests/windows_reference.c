#include "bhashopenssl.h"
#include <stddef.h>

__declspec(dllimport) _Noreturn void __stdcall ExitProcess(unsigned int);
__declspec(dllimport) uint64_t __stdcall GetTickCount64(void);
__declspec(dllimport) void __stdcall Sleep(unsigned long);
__declspec(dllimport) const wchar_t *__stdcall GetCommandLineW(void);
__declspec(dllimport) wchar_t **__stdcall CommandLineToArgvW(const wchar_t *, int *);
__declspec(dllimport) void *__stdcall LoadLibraryExW(const wchar_t *, void *, unsigned long);
__declspec(dllimport) void *__stdcall GetProcAddress(void *, const char *);
__declspec(dllimport) long __stdcall BCryptGenRandom(void *, unsigned char *, unsigned long, unsigned long);

__declspec(dllimport) void *__stdcall CreateFileW(const wchar_t *, unsigned long, unsigned long,
    void *, unsigned long, unsigned long, void *);
__declspec(dllimport) int __stdcall ReadFile(void *, void *, unsigned long, unsigned long *, void *);
__declspec(dllimport) int __stdcall CloseHandle(void *);

#define require(condition) do { if (!(condition)) ExitProcess(__LINE__); } while (0)

typedef int (*psk_callback)(void *, const void *, const unsigned char **, size_t *, void **);
static const unsigned char key[32] = {1};
static const unsigned char identity[] = "windows-interop";

static struct {
    void *(*SSL_CIPHER_find)(void *, const unsigned char *);
    void *(*SSL_SESSION_new)(void);
    void (*SSL_SESSION_free)(void *);
    int (*SSL_SESSION_set1_master_key)(void *, const unsigned char *, size_t);
    int (*SSL_SESSION_set_cipher)(void *, const void *);
    int (*SSL_SESSION_set_protocol_version)(void *, int);
} session;

static int offer_psk(void *ssl, const void *digest, const unsigned char **name,
                     size_t *length, void **result)
{
    (void)digest;
    const unsigned char suite[] = {0x13,0x03};
    void *cipher = session.SSL_CIPHER_find(ssl, suite);
    void *fresh = session.SSL_SESSION_new();
    if (!cipher || !fresh || !session.SSL_SESSION_set1_master_key(fresh, key, sizeof(key)) ||
        !session.SSL_SESSION_set_cipher(fresh, cipher) ||
        !session.SSL_SESSION_set_protocol_version(fresh, 0x0304)) {
        session.SSL_SESSION_free(fresh);
        return 0;
    }
    *name = identity;
    *length = sizeof(identity) - 1;
    *result = fresh;
    return 1;
}

// The OpenSSL DLLs are loaded by this verification program only.
#define IMPORT(module, symbol, signature) \
    signature = (void *)GetProcAddress(module, #symbol); require(symbol != NULL)
#define IMPORT_SESSION(symbol) \
    session.symbol = (void *)GetProcAddress(ssl_library, #symbol); require(session.symbol != NULL)

static unsigned parse_port(const wchar_t *text)
{
    unsigned port = 0;
    for (; *text; text++) {
        require(*text >= L'0' && *text <= L'9' && port <= 6553);
        port = port * 10 + (unsigned)(*text - L'0');
    }
    require(port >= 1 && port <= 65535);
    return port;
}

static void retry_before(uint64_t deadline)
{
    require(GetTickCount64() < deadline);
    Sleep(1);
}

static int received_alert;

static void retry_ssl(int error, uint64_t deadline, unsigned int line)
{
    // Report a peer alert or the failed operation and SSL_get_error result.
    if (error != 2 && error != 3)
        ExitProcess(received_alert ? (unsigned int)received_alert : line * 100 + (unsigned int)error);
    retry_before(deadline);
}

enum loopback_check { LOOPBACK_OK, WRONG_HOST, MISSING_CLIENT_CERT, UNTRUSTED_CLIENT, REVOKED_CLIENT, RESUMED_STAPLE };

static void record_alert(const void *ssl, int event, int value)
{
    (void)ssl;
    if (event == 0x4004) // SSL_CB_READ_ALERT
        received_alert = value;
}

static void check_staple(const unsigned char *response, long length, const wchar_t *path)
{
    // Keep the large fixture off the stack to avoid a compiler runtime probe.
    static unsigned char expected[16384];
    // GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL
    void *file = CreateFileW(path, 0x80000000, 1, NULL, 3, 0x80, NULL);
    unsigned long size = 0;
    require(file != (void *)-1 && ReadFile(file, expected, sizeof(expected), &size, NULL));
    require(CloseHandle(file) && length > 0 && (unsigned long)length == size);
    for (unsigned long i = 0; i < size; i++)
        require(response[i] == expected[i]);
}

static void exchange_loopback(void *ssl_library, void *client, unsigned port,
                              const char *hostname, enum loopback_check check)
{
    IMPORT(ssl_library, SSL_set_fd, int (*SSL_set_fd)(void *, int));
    IMPORT(ssl_library, SSL_do_handshake, int (*SSL_do_handshake)(void *));
    IMPORT(ssl_library, SSL_get_error, int (*SSL_get_error)(const void *, int));
    IMPORT(ssl_library, SSL_session_reused, int (*SSL_session_reused)(const void *));
    IMPORT(ssl_library, SSL_write, int (*SSL_write)(void *, const void *, int));
    IMPORT(ssl_library, SSL_read, int (*SSL_read)(void *, void *, int));
    IMPORT(ssl_library, SSL_shutdown, int (*SSL_shutdown)(void *));
    IMPORT(ssl_library, SSL_version, int (*SSL_version)(const void *));
    IMPORT(ssl_library, SSL_set1_host, int (*SSL_set1_host)(void *, const char *));
    IMPORT(ssl_library, SSL_get_verify_result, long (*SSL_get_verify_result)(const void *));
    IMPORT(ssl_library, SSL_get0_peer_certificate, void *(*SSL_get0_peer_certificate)(const void *));

    if (hostname)
        require(SSL_set1_host(client, hostname) == 1);
    const bhash_tcp_endpoint endpoint = {
        .address = {127, 0, 0, 1}, .family = BHASH_TCP_IPV4, .port = (uint16_t)port
    };
    uint64_t deadline = GetTickCount64() + 12000;
    int64_t socket = -1;
    int64_t connected = bhash_tcp_connect(&endpoint, &socket);
    while (connected == BHASH_TCP_WANT_WRITE) {
        retry_before(deadline);
        connected = bhash_tcp_connect_finish(socket);
    }
    require(connected == 1 && socket >= 0 && socket <= INT32_MAX);
    require(SSL_set_fd(client, (int)socket) == 1);
    if (check == RESUMED_STAPLE) {
        IMPORT(ssl_library, SSL_write_early_data, int (*SSL_write_early_data)(void *, const void *, size_t, size_t *));
        static const char early[] = "openssl-stapled-early";
        size_t written = 0;
        while (SSL_write_early_data(client, early, sizeof(early) - 1, &written) != 1)
            retry_ssl(SSL_get_error(client, 0), deadline, __LINE__);
        require(written == sizeof(early) - 1);
    }
    int result;
    while ((result = SSL_do_handshake(client)) != 1) {
        int error = SSL_get_error(client, result);
        if (check == WRONG_HOST && error == 1) { // SSL_ERROR_SSL
            require(SSL_get_verify_result(client) == 62); // X509_V_ERR_HOSTNAME_MISMATCH
            require(bhash_tcp_close(socket) == 1);
            return;
        }
        retry_ssl(error, deadline, __LINE__);
    }
    require(check != WRONG_HOST && SSL_version(client) == 0x0304);
    require(SSL_session_reused(client) == (hostname == NULL || check == RESUMED_STAPLE));
    if (check == RESUMED_STAPLE) {
        IMPORT(ssl_library, SSL_get_early_data_status, int (*SSL_get_early_data_status)(const void *));
        require(SSL_get_early_data_status(client) == 2); // SSL_EARLY_DATA_ACCEPTED
    }
    if (hostname)
        require(SSL_get0_peer_certificate(client) && SSL_get_verify_result(client) == 0);

    if (check == MISSING_CLIENT_CERT || check == UNTRUSTED_CLIENT || check == REVOKED_CLIENT) {
        // The client finishes sending its flight before the server checks its Certificate message.
        char byte;
        for (;;) {
            result = SSL_read(client, &byte, 1);
            require(result <= 0);
            int error = SSL_get_error(client, result);
            if (error == 1) { // SSL_ERROR_SSL
                // Fatal certificate_required, bad_certificate or certificate_revoked.
                int expected = check == MISSING_CLIENT_CERT ? 0x0274 : 0x022a;
                if (check == REVOKED_CLIENT) expected = 0x022c;
                require(received_alert == expected);
                break;
            }
            retry_ssl(error, deadline, __LINE__);
        }
        require(bhash_tcp_close(socket) == 1);
        return;
    }

    static const char request[] = "ping";
    while ((result = SSL_write(client, request, sizeof(request) - 1)) <= 0)
        retry_ssl(SSL_get_error(client, result), deadline, __LINE__);
    require(result == sizeof(request) - 1);

    static const char expected[] = "windows-bhash-server\n";
    char reply[sizeof(expected) - 1];
    size_t received = 0;
    while (received < sizeof(reply)) {
        result = SSL_read(client, reply + received, (int)(sizeof(reply) - received));
        if (result > 0)
            received += (size_t)result;
        else
            retry_ssl(SSL_get_error(client, result), deadline, __LINE__);
    }
    for (size_t i = 0; i < sizeof(reply); i++)
        require(reply[i] == expected[i]);

    while ((result = SSL_shutdown(client)) != 1) {
        if (result < 0)
            retry_ssl(SSL_get_error(client, result), deadline, __LINE__);
        else
            retry_before(deadline);
    }
    require(bhash_tcp_close(socket) == 1); // SSL_set_fd does not own the socket.
}

_Noreturn void bhash_windows_reference_start(void)
{
    int argc = 0;
    wchar_t **argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    require(argv && (argc == 3 || argc == 4 ||
        (argc == 5 && (argv[4][0] == L'x' || argv[4][0] == L'm' ||
                       argv[4][0] == L'r' || argv[4][0] == L'c' || argv[4][0] == L'p' ||
                       argv[4][0] == L'a' || argv[4][0] == L'b' ||
                       argv[4][0] == L's' || argv[4][0] == L'v' || argv[4][0] == L'o' || argv[4][0] == L'h'))));
    void *crypto_library = LoadLibraryExW(argv[1], NULL, 0x1100);
    void *ssl_library = LoadLibraryExW(argv[2], NULL, 0x1100);
    require(crypto_library && ssl_library);
    IMPORT(crypto_library, OpenSSL_version_num, unsigned long (*OpenSSL_version_num)(void));
    require((OpenSSL_version_num() >> 20) == 0x305);

    IMPORT(ssl_library, TLS_client_method, const void *(*TLS_client_method)(void));
    IMPORT(ssl_library, SSL_CTX_new, void *(*SSL_CTX_new)(const void *));
    IMPORT(ssl_library, SSL_CTX_free, void (*SSL_CTX_free)(void *));
    IMPORT(ssl_library, SSL_CTX_ctrl, long (*SSL_CTX_ctrl)(void *, int, long, void *));
    IMPORT(ssl_library, SSL_CTX_set_ciphersuites, int (*SSL_CTX_set_ciphersuites)(void *, const char *));
    IMPORT(ssl_library, SSL_CTX_set_psk_use_session_callback,
           void (*SSL_CTX_set_psk_use_session_callback)(void *, psk_callback));
    IMPORT(ssl_library, SSL_new, void *(*SSL_new)(void *));
    IMPORT(ssl_library, SSL_free, void (*SSL_free)(void *));
    IMPORT(ssl_library, SSL_set_bio, void (*SSL_set_bio)(void *, void *, void *));
    IMPORT(ssl_library, SSL_set_connect_state, void (*SSL_set_connect_state)(void *));
    IMPORT(ssl_library, SSL_do_handshake, int (*SSL_do_handshake)(void *));
    IMPORT(ssl_library, SSL_get_error, int (*SSL_get_error)(void *, int));
    IMPORT(ssl_library, SSL_write, int (*SSL_write)(void *, const void *, int));
    IMPORT(ssl_library, SSL_read, int (*SSL_read)(void *, void *, int));
    IMPORT(crypto_library, BIO_s_mem, const void *(*BIO_s_mem)(void));
    IMPORT(crypto_library, BIO_new, void *(*BIO_new)(const void *));
    IMPORT(crypto_library, BIO_read, int (*BIO_read)(void *, void *, int));
    IMPORT(crypto_library, BIO_write, int (*BIO_write)(void *, const void *, int));

    IMPORT_SESSION(SSL_CIPHER_find);
    IMPORT_SESSION(SSL_SESSION_new);
    IMPORT_SESSION(SSL_SESSION_free);
    IMPORT_SESSION(SSL_SESSION_set1_master_key);
    IMPORT_SESSION(SSL_SESSION_set_cipher);
    IMPORT_SESSION(SSL_SESSION_set_protocol_version);

    int https = argc == 5 && argv[4][0] == L'h';
    IMPORT(ssl_library, TLS_server_method, const void *(*TLS_server_method)(void));
    void *context = SSL_CTX_new(https ? TLS_server_method() : TLS_client_method());
    char group[] = "X25519";
    const char *suite = "TLS_CHACHA20_POLY1305_SHA256";
    if (argc == 5 && argv[4][0] == L'a') suite = "TLS_AES_128_GCM_SHA256";
    if (argc == 5 && argv[4][0] == L'b') suite = "TLS_AES_256_GCM_SHA384";
    require(context && SSL_CTX_ctrl(context, 123, 0x0304, NULL) &&
        SSL_CTX_ctrl(context, 124, 0x0304, NULL) && SSL_CTX_ctrl(context, 92, 0, group) &&
        SSL_CTX_set_ciphersuites(context, suite));
    if (https) {
        IMPORT(ssl_library, SSL_CTX_use_certificate_file, int (*SSL_CTX_use_certificate_file)(void *, const char *, int));
        IMPORT(ssl_library, SSL_CTX_use_PrivateKey_file, int (*SSL_CTX_use_PrivateKey_file)(void *, const char *, int));
        IMPORT(ssl_library, SSL_set_accept_state, void (*SSL_set_accept_state)(void *));
        IMPORT(ssl_library, SSL_set_fd, int (*SSL_set_fd)(void *, int));
        IMPORT(ssl_library, SSL_get_servername, const char *(*SSL_get_servername)(const void *, int));
        require(SSL_CTX_use_certificate_file(context, "https-responder.pem", 1));
        require(SSL_CTX_use_PrivateKey_file(context, "cms-recipient.key", 1));
        bhash_tcp_endpoint endpoint = {.address = {127, 0, 0, 1}, .family = BHASH_TCP_IPV4,
                                      .port = (uint16_t)parse_port(argv[3])};
        int64_t listener = bhash_tcp_listen(&endpoint, 1);
        require(listener >= 0);
        uint64_t deadline = GetTickCount64() + 15000;
        int64_t socket;
        while ((socket = bhash_tcp_accept(listener)) == BHASH_TCP_WANT_READ)
            retry_before(deadline);
        require(socket >= 0 && bhash_tcp_close(listener) == 1);
        void *client = SSL_new(context);
        require(client && SSL_set_fd(client, (int)socket));
        SSL_set_accept_state(client);
        int result;
        while ((result = SSL_do_handshake(client)) != 1)
            retry_ssl(SSL_get_error(client, result), deadline, __LINE__);
        const char *sni = SSL_get_servername(client, 0);
        static const char host[] = "localhost";
        require(sni);
        for (unsigned i = 0; i < sizeof(host); i++)
            require(sni[i] == host[i]);
        static unsigned char request[4096], response[16384];
        static const char prefix[] = "POST /status HTTP/1.1\r\nHost: localhost:";
        unsigned received = 0;
        while (received < sizeof(prefix) - 1) {
            result = SSL_read(client, request + received, sizeof(request) - received);
            if (result > 0) received += (unsigned)result;
            else retry_ssl(SSL_get_error(client, result), deadline, __LINE__);
        }
        for (unsigned i = 0; i < sizeof(prefix) - 1; i++)
            require(request[i] == (unsigned char)prefix[i]);
        void *file = CreateFileW(L"direct-ocsp-good.der", 0x80000000, 1, NULL, 3, 0x80, NULL);
        unsigned long size = 0;
        require(file != (void *)-1 && ReadFile(file, response, sizeof(response), &size, NULL));
        require(CloseHandle(file) && size && size < sizeof(response));
        char header[] = "HTTP/1.1 200 OK\r\nContent-Type: application/ocsp-response\r\nContent-Length: 00000\r\n\r\n";
        unsigned long number = size;
        for (unsigned i = sizeof(header) - 6; number; i--) {
            header[i] = '0' + (char)(number % 10);
            number /= 10;
        }
        while ((result = SSL_write(client, header, sizeof(header) - 1)) <= 0)
            retry_ssl(SSL_get_error(client, result), deadline, __LINE__);
        require(result == sizeof(header) - 1);
        while ((result = SSL_write(client, response, size)) <= 0)
            retry_ssl(SSL_get_error(client, result), deadline, __LINE__);
        require(result == (int)size);
        SSL_free(client);
        require(bhash_tcp_close(socket) == 1);
        SSL_CTX_free(context);
        ExitProcess(0);
    }
    if (argc == 5) {
        IMPORT(crypto_library, ERR_clear_error, void (*ERR_clear_error)(void));
        IMPORT(ssl_library, SSL_CTX_load_verify_file, int (*SSL_CTX_load_verify_file)(void *, const char *));
        IMPORT(ssl_library, SSL_CTX_set_verify, void (*SSL_CTX_set_verify)(void *, int, int (*)(int, void *)));
        int p256 = argv[4][0] == L'p' || argv[4][0] == L'a' || argv[4][0] == L'b';
        const char *trust = p256 || argv[4][0] == L'r' ? "cms-sign-ca.pem" : "root.pem";
        require(SSL_CTX_load_verify_file(context, trust) == 1);
        SSL_CTX_set_verify(context, 1, NULL); // SSL_VERIFY_PEER
        unsigned port = parse_port(argv[3]);
        enum loopback_check check = LOOPBACK_OK;
        if (argv[4][0] == L's') check = UNTRUSTED_CLIENT;
        if (argv[4][0] == L'v') check = REVOKED_CLIENT;
        int chain = p256 || argv[4][0] == L'c' || check != LOOPBACK_OK;
        int mtls = chain || argv[4][0] == L'm';
        if (mtls) {
            IMPORT(ssl_library, SSL_CTX_set_info_callback,
                   void (*SSL_CTX_set_info_callback)(void *, void (*)(const void *, int, int)));
            SSL_CTX_set_info_callback(context, record_alert);
        }
        void *client;
        int staple = argv[4][0] == L'o';
        int alpn = argv[4][0] == L'x' && argv[4][1] == L'a';
        IMPORT(ssl_library, SSL_ctrl, long (*SSL_ctrl)(void *, int, long, void *));
        enum { SET_STATUS_TYPE = 65, GET_OCSP_RESPONSE = 70, OCSP_TYPE = 1 };
        if (argv[4][0] == L'x' && argv[4][1] == L's') {
            require(SSL_CTX_load_verify_file(context, "cms-sign-ca.pem") == 1);
            int site_staples = argv[4][4] == L'-';
            const char *hosts[] = {"server.example.test", "OTHER.example.test", "server.example.test"};
            for (unsigned i = 0; i < 3; i++) {
                client = SSL_new(context);
                require(client);
                SSL_set_connect_state(client);
                // SSL_CTRL_SET_TLSEXT_HOSTNAME, TLSEXT_NAMETYPE_host_name.
                if (i != 0)
                    require(SSL_ctrl(client, 55, 0, (void *)hosts[i]) == 1);
                if (site_staples && i < 2)
                    require(SSL_ctrl(client, SET_STATUS_TYPE, OCSP_TYPE, NULL) == 1);
                exchange_loopback(ssl_library, client, port, hosts[i], LOOPBACK_OK);
                unsigned char *response = NULL;
                long length = SSL_ctrl(client, GET_OCSP_RESPONSE, 0, &response);
                if (site_staples && i < 2)
                    check_staple(response, length, i == 0 ? L"direct-ocsp-good.der" : L"sni-ocsp-good.der");
                else
                    require(length <= 0);
                SSL_free(client);
            }
            SSL_CTX_free(context);
            ExitProcess(0);
        }
        if (check == LOOPBACK_OK && !staple) {
            client = SSL_new(context);
            require(client);
            SSL_set_connect_state(client);
            exchange_loopback(ssl_library, client, port,
                mtls ? "server.example.test" : "wrong.example.test", mtls ? MISSING_CLIENT_CERT : WRONG_HOST);
            SSL_free(client);
            ERR_clear_error();
        }

        if (mtls) {
            IMPORT(ssl_library, SSL_CTX_use_certificate_file,
                   int (*SSL_CTX_use_certificate_file)(void *, const char *, int));
            IMPORT(ssl_library, SSL_CTX_use_certificate_chain_file,
                   int (*SSL_CTX_use_certificate_chain_file)(void *, const char *));
            IMPORT(ssl_library, SSL_CTX_use_PrivateKey_file,
                   int (*SSL_CTX_use_PrivateKey_file)(void *, const char *, int));
            IMPORT(ssl_library, SSL_CTX_check_private_key, int (*SSL_CTX_check_private_key)(const void *));
            // SSL_FILETYPE_PEM
            require(chain ? SSL_CTX_use_certificate_chain_file(context, "client-chain.pem")
                          : SSL_CTX_use_certificate_file(context, "client.pem", 1));
            received_alert = 0;
            require(SSL_CTX_use_PrivateKey_file(context, "client.key", 1) && SSL_CTX_check_private_key(context));
        }
        client = SSL_new(context);
        require(client);
        SSL_set_connect_state(client);
        if (staple)
            require(SSL_ctrl(client, SET_STATUS_TYPE, OCSP_TYPE, NULL) == 1);
        if (alpn) {
            static const unsigned char offered[] = "\x08http/1.1\x02h2";
            IMPORT(ssl_library, SSL_set_alpn_protos, int (*SSL_set_alpn_protos)(void *, const unsigned char *, unsigned int));
            require(SSL_set_alpn_protos(client, offered, sizeof(offered) - 1) == 0);
        }
        exchange_loopback(ssl_library, client, port, "server.example.test", check);
        if (alpn) {
            IMPORT(ssl_library, SSL_get0_alpn_selected,
                   void (*SSL_get0_alpn_selected)(const void *, const unsigned char **, unsigned int *));
            const unsigned char *name = NULL;
            unsigned int length = 0;
            SSL_get0_alpn_selected(client, &name, &length);
            require(length == 2 && name[0] == 'h' && name[1] == '2');
        }
        if (staple) {
            unsigned char *response = NULL;
            long length = SSL_ctrl(client, GET_OCSP_RESPONSE, 0, &response);
            check_staple(response, length, L"direct-ocsp-good.der");
            IMPORT(ssl_library, SSL_get1_session, void *(*SSL_get1_session)(void *));
            IMPORT(ssl_library, SSL_set_session, int (*SSL_set_session)(void *, void *));
            IMPORT(ssl_library, SSL_SESSION_get_max_early_data, uint32_t (*SSL_SESSION_get_max_early_data)(const void *));
            void *ticket = SSL_get1_session(client);
            require(ticket && SSL_SESSION_get_max_early_data(ticket) == 1024);
            SSL_free(client);
            client = SSL_new(context);
            require(client && SSL_set_session(client, ticket));
            session.SSL_SESSION_free(ticket);
            SSL_set_connect_state(client);
            require(SSL_ctrl(client, SET_STATUS_TYPE, OCSP_TYPE, NULL) == 1);
            exchange_loopback(ssl_library, client, port, "server.example.test", RESUMED_STAPLE);
        }
        SSL_free(client);
        SSL_CTX_free(context);
        ExitProcess(0);
    }
    SSL_CTX_set_psk_use_session_callback(context, offer_psk);
    void *client = SSL_new(context);
    require(client);
    SSL_set_connect_state(client);
    if (argc == 4) {
        exchange_loopback(ssl_library, client, parse_port(argv[3]), NULL, LOOPBACK_OK);
        SSL_free(client);
        SSL_CTX_free(context);
        ExitProcess(0);
    }
    void *client_in = BIO_new(BIO_s_mem()), *client_out = BIO_new(BIO_s_mem());
    require(client_in && client_out);
    SSL_set_bio(client, client_in, client_out);

    bhash_bio server_in = bhash_bio_new(), server_out = bhash_bio_new();
    unsigned char entropy[64], buffer[2048];
    require(server_in && server_out && BCryptGenRandom(NULL, entropy, sizeof(entropy), 2) == 0);
    bhash_tls13 server = bhash_tls13_server_new((uintptr_t)key, (uintptr_t)identity,
        sizeof(identity) - 1, (uintptr_t)entropy, server_in, server_out);
    require(server != 0);
    int client_done = 0, server_done = 0;
    for (unsigned round = 0; round < 16 && (!client_done || !server_done); round++) {
        if (!client_done) {
            int result = SSL_do_handshake(client);
            client_done = result == 1;
            if (!client_done)
                require(SSL_get_error(client, result) == 2);
        }
        int size;
        while ((size = BIO_read(client_out, buffer, sizeof(buffer))) > 0)
            require(bhash_bio_write(server_in, (uintptr_t)buffer, size) == size);
        if (!server_done) {
            int64_t result = bhash_tls13_step(server);
            require(result == 0 || result == 1);
            server_done = result == 1;
        }
        int64_t wrote;
        while ((wrote = bhash_bio_read(server_out, (uintptr_t)buffer, sizeof(buffer))) > 0)
            require(BIO_write(client_in, buffer, (int)wrote) == wrote);
    }
    require(client_done && server_done);
    require(SSL_write(client, "a", 1) == 1);
    int encrypted = BIO_read(client_out, buffer, sizeof(buffer));
    require(encrypted > 0 && bhash_bio_write(server_in, (uintptr_t)buffer, encrypted) == encrypted);
    require(bhash_tls13_read(server, (uintptr_t)buffer, sizeof(buffer)) == 1 && buffer[0] == 'a');
    require(bhash_tls13_write(server, (uintptr_t)"b", 1) == 1);
    int64_t reply = bhash_bio_read(server_out, (uintptr_t)buffer, sizeof(buffer));
    require(reply > 0 && BIO_write(client_in, buffer, (int)reply) == reply);
    require(SSL_read(client, buffer, sizeof(buffer)) == 1 && buffer[0] == 'b');
    bhash_tls13_free(server);
    bhash_bio_free(server_in);
    bhash_bio_free(server_out);
    SSL_free(client);
    SSL_CTX_free(context);
    ExitProcess(0);
}
