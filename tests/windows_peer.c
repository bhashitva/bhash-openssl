#include "bhashopenssl.h"
#include <stddef.h>

__declspec(dllimport) _Noreturn void __stdcall ExitProcess(unsigned int status);
__declspec(dllimport) uint64_t __stdcall GetTickCount64(void);
__declspec(dllimport) void __stdcall Sleep(unsigned long milliseconds);
__declspec(dllimport) void *__stdcall GetStdHandle(unsigned long selector);
__declspec(dllimport) int __stdcall WriteFile(void *file, const void *source,
    unsigned long length, unsigned long *written, void *overlapped);
__declspec(dllimport) void *__stdcall CreateFileW(const wchar_t *, unsigned long, unsigned long,
    void *, unsigned long, unsigned long, void *);
__declspec(dllimport) int __stdcall ReadFile(void *, void *, unsigned long, unsigned long *, void *);
__declspec(dllimport) int __stdcall CloseHandle(void *);
__declspec(dllimport) const wchar_t *__stdcall GetCommandLineW(void);
__declspec(dllimport) wchar_t **__stdcall CommandLineToArgvW(const wchar_t *command, int *argument_count);
__declspec(dllimport) void *__stdcall LocalFree(void *memory);
__declspec(dllimport) long __stdcall BCryptGenRandom(void *algorithm,
    unsigned char *buffer, unsigned long size, unsigned long flags);

struct file_time {
    uint32_t low;
    uint32_t high;
};
__declspec(dllimport) void __stdcall GetSystemTimeAsFileTime(struct file_time *);

#define require(condition) do { if (!(condition)) ExitProcess(__LINE__); } while (0)

static int64_t unix_time(void)
{
    struct file_time time;
    GetSystemTimeAsFileTime(&time);
    uint64_t ticks = ((uint64_t)time.high << 32) | time.low;
    return (int64_t)(ticks / 10000000) - INT64_C(11644473600);
}

static unsigned long read_fixture(const wchar_t *name, unsigned char *bytes, unsigned long capacity)
{
    // GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL
    void *file = CreateFileW(name, 0x80000000, 1, NULL, 3, 0x80, NULL);
    require(file != (void *)-1);
    unsigned long length;
    require(ReadFile(file, bytes, capacity, &length, NULL));
    require(CloseHandle(file));
    require(length > 0 && length < capacity);
    return length;
}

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
        if (status == BHASH_TLS13_ERROR)
            return -1;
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

static size_t find_text(const unsigned char *data, size_t length, const char *text)
{
    for (size_t i = 0; i < length; i++) {
        size_t j = 0;
        while (i + j < length && text[j] && data[i + j] == (unsigned char)text[j])
            j++;
        if (!text[j])
            return i;
    }
    return length;
}

static void check_client_report(bhash_tls13 client, int resumed, uint64_t stop)
{
    // OpenSSL s_server -www reports the negotiated session and its peer certificate.
    static const char request[] = "GET / HTTP/1.0\r\n\r\n";
    static unsigned char report[32768], leaf[8193];
    send_message(client, request, sizeof(request) - 1, stop);
    size_t length = 0;
    while (find_text(report, length, "</pre></BODY></HTML>") == length) {
        require(length < sizeof(report) && GetTickCount64() < stop);
        int64_t count = bhash_tls13_read(client, (uintptr_t)(report + length), sizeof(report) - length);
        if (count > 0) {
            length += (size_t)count;
        } else {
            require(count == 0 || count == BHASH_TLS13_WANT_READ || count == BHASH_TLS13_WANT_WRITE);
            Sleep(1);
        }
    }
    require(find_text(report, length, "HTTP/1.0 200") == 0);
    require(find_text(report, length, resumed ? "Reused, TLSv1.3" : "New, TLSv1.3") < length);
    size_t start = find_text(report, length, "-----BEGIN CERTIFICATE-----");
    require(start < length);
    bhash_bio view = bhash_bio_new_view((uintptr_t)(report + start), length - start);
    bhash_pem pem = bhash_pem_read(view);
    unsigned long size = read_fixture(L"tls-client.der", leaf, sizeof(leaf));
    require(pem && bhash_pem_length(pem) == size);
    const unsigned char *peer = (const unsigned char *)bhash_pem_data(pem);
    for (unsigned long i = 0; i < size; i++)
        require(leaf[i] == peer[i]);
    bhash_pem_free(pem);
    bhash_bio_free(view);
}

static void drain_connection(bhash_epoll loop, bhash_tls13 connection, uint64_t stop)
{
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
}

_Noreturn void bhash_windows_peer_start(void)
{
    int argc = 0;
    wchar_t **argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    require(argv && argc >= 2);
    int server = argv[1][0] == L's';
    wchar_t profile = server && argc == 3 ? argv[2][0] : 0;
    int store = profile == L'b' || profile == L'd' || profile == L'h' || profile == L's';
    int revocation = profile == L'v' || profile == L'l' || profile == L'i' || profile == L'n';
    // OCSP profiles use the first letter after "ocsp-" to select the response.
    wchar_t ocsp = profile == L'o' ? argv[2][5] : 0;
    int p256_server = profile == L'p';
    int chain_server = store || revocation || ocsp || profile == L'c' || p256_server;
    int mtls = chain_server || profile == L'm';
    int x509 = mtls || (server && argc == 3 && argv[2][0] == L'x');
    int rsa = server && argc == 3 && argv[2][0] == L'r';
    int staple_server = (rsa || x509) && argv[2][1] == L'-';
    int https_staples = staple_server && argv[2][2] == L'h';
    int fetch_staples = https_staples || (staple_server && argv[2][2] == L'a');
    int native_client = argv[1][0] == L'p';
    int verify = argv[1][0] == L'v';
    wchar_t mode = verify && argc == 4 ? argv[3][0] : 0;
    int wrong_identity = mode == L'2' || mode == L'3' || mode == L'5';
    int alpn = (profile == L'x' && argv[2][1] == L'a') || mode == L'h';
    int sni = profile == L'x' && argv[2][1] == L's';
    int site_staples = sni && argv[2][4] == L'-';
    static const unsigned char protocols[] = "\x02h2\x08http/1.1";
    // The peer- prefix selects the Bhash ping protocol for the same revocation cases.
    int revocation_peer = mode == L'p';
    wchar_t status_case = mode;
    if (revocation_peer) {
        for (int i = 0; i < 5; i++)
            require(argv[3][i] == L"peer-"[i]);
        status_case = argv[3][5];
    }
    wchar_t server_ocsp = 0;
    if (status_case == L'o') {
        const wchar_t *name = argv[3] + (revocation_peer ? 5 : 0);
        for (int i = 0; i < 5; i++)
            require(name[i] == L"ocsp-"[i]);
        server_ocsp = name[5];
        require(server_ocsp != 0);
    }
    const char *server_crl = NULL;
    if (status_case == L'v' || server_ocsp == L'c') server_crl = "client-valid.crl";
    if (status_case == L'l') server_crl = "server-revoked.crl";
    if (status_case == L'i') server_crl = "issuer-revoked.crl";
    if (status_case == L'z') server_crl = "cms-sign-issuer-openssl.crl";
    int staple_client = mode == L'k' || mode == L'j' || mode == L'q';
    int p256_peer = mode == L'y' || mode == L'g';
    int mutual_peer = mode == L'u' || mode == L'c' || mode == L't' || p256_peer;
    int reject_client = profile == L's' || mode == L't' || (revocation && profile != L'v') ||
                        (ocsp && ocsp != L'g' && ocsp != L'c');
    unsigned port = 0;
    if (!server) {
        require(verify ? mode != 0 : argc == 3);
        for (const wchar_t *c = argv[2]; *c; c++) {
            require(*c >= L'0' && *c <= L'9' && port < 6554);
            port = port * 10 + (unsigned)(*c - L'0');
        }
        require(port >= 1 && port <= 65535);
    } else {
        require(argc == 2 || x509 || rsa);
    }
    LocalFree(argv);
    static unsigned char certificate[16001];
    // OpenSSL's Ed25519 PKCS#8 fixture is a 16-byte DER prefix followed by the 32-byte seed.
    static const unsigned char ed25519_pkcs8_prefix[] = {
        0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
        0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20
    };
    unsigned char private_key[sizeof(ed25519_pkcs8_prefix) + 32 + 1];
    bhash_tls13_der_certificate chain = {(uintptr_t)certificate, 0};
    static unsigned char client_ca[8193];
    unsigned long client_ca_length = 0;
    unsigned char expected_fingerprint[33], fingerprint[32];
    if (x509) {
        const wchar_t *name = https_staples ? L"https-server.der" : fetch_staples ? L"aia-server.der" : L"server.der";
        chain.length = read_fixture(name, certificate, sizeof(certificate));
        require(read_fixture(L"server-key.der", private_key, sizeof(private_key)) == sizeof(private_key) - 1);
        for (size_t i = 0; i < sizeof(ed25519_pkcs8_prefix); i++)
            require(private_key[i] == ed25519_pkcs8_prefix[i]);
    }
    bhash_tls13_sni_config sites = 0;
    if (sni) {
        static unsigned char leaf[8193], issuer[8193], key_der[8193];
        const bhash_tls13_der_certificate alternate[] = {
            {(uintptr_t)leaf, read_fixture(L"sni-server.der", leaf, sizeof(leaf))},
            {(uintptr_t)issuer, read_fixture(L"tls-issuer.der", issuer, sizeof(issuer))}
        };
        unsigned long length = read_fixture(L"tls-server-key.der", key_der, sizeof(key_der));
        const bhash_tls13_sni_site entries[] = {
            {(uintptr_t)"server.example.test", 19, &chain, 1,
             (uintptr_t)(private_key + sizeof(ed25519_pkcs8_prefix)), 32, BHASH_TLS13_SNI_ED25519},
            {(uintptr_t)"other.example.test", 18, alternate, 2,
             (uintptr_t)key_der, length, BHASH_TLS13_SNI_RSA}
        };
        if (site_staples) {
            static unsigned char root[8193], other_root[8193];
            const uintptr_t first[] = {(uintptr_t)"direct-ocsp-good.der"};
            const uintptr_t second[] = {(uintptr_t)"sni-ocsp-good.der", (uintptr_t)"cms-ocsp-root.der"};
            const bhash_tls13_sni_ocsp staples[] = {
                {first, 1, (uintptr_t)root, read_fixture(L"root.der", root, sizeof(root))},
                {second, 2, (uintptr_t)other_root, read_fixture(L"tls-root.der", other_root, sizeof(other_root))}
            };
            sites = bhash_tls13_sni_config_new_with_ocsp(entries, staples, 2);
        } else {
            sites = bhash_tls13_sni_config_new(entries, 2);
        }
        require(sites);
        for (unsigned long i = 0; i < length; i++)
            key_der[i] = 0;
        for (size_t i = 0; i < sizeof(private_key); i++)
            private_key[i] = 0;
    }
    if (mtls && !store)
        client_ca_length = read_fixture(chain_server ? L"tls-root.der" : L"root.der", client_ca, sizeof(client_ca));
    if (mtls || mutual_peer || mode == L'a') {
        const wchar_t *digest = chain_server || p256_peer || mode == L'c' || mode == L't' || mode == L'a' ? L"tls-client.sha256" : L"client.sha256";
        require(read_fixture(digest, expected_fingerprint, sizeof(expected_fingerprint)) == sizeof(fingerprint));
    }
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
    bhash_tls13_session ticket = 0;
    bhash_tls13_server_sessions staple_cache = 0;
    bhash_tls13_ocsp_cache response_cache = 0;
    int served = 0;
    if (staple_server && !rsa) {
        staple_cache = bhash_tls13_server_sessions_new(2, 300);
        require(staple_cache);
    }
    for (;;) {
        int64_t socket = open_peer(listener, port, stop);
        require(socket >= 0);
        bio = bhash_bio_new_tcp(socket, 1);
        require(bio != 0);
        unsigned char entropy[64];
        require(BCryptGenRandom(NULL, entropy, sizeof(entropy), 2) == 0);
        int resumed = ticket != 0;
        if (resumed && mode == L'k') {
            connection = bhash_tls13_resume_early(ticket, (uintptr_t)entropy, bio, bio);
            require(connection);
            static const char early[] = "bhash-stapled-early";
            int64_t written;
            do {
                written = bhash_tls13_write_early(connection, (uintptr_t)early, sizeof(early) - 1);
                require(GetTickCount64() < stop);
                if (written == BHASH_TLS13_WANT_WRITE) Sleep(1);
            } while (written == BHASH_TLS13_WANT_WRITE);
            require(written == sizeof(early) - 1);
            bhash_tls13_session_free(ticket);
            ticket = 0;
        } else if (resumed) {
            require(!bhash_tls13_resume(ticket, (uintptr_t)entropy, bio, bio));
            connection = bhash_tls13_resume_mtls(ticket, (uintptr_t)expected_fingerprint,
                                                (uintptr_t)entropy, bio, bio, 0);
            require(connection && !bhash_tls13_client_cert_sha256(connection, (uintptr_t)fingerprint));
            bhash_tls13_session_free(ticket);
            ticket = 0;
        } else if (verify) {
            const char *dns = "server.example.test";
            if (mode == L'w') dns = "wrong.example.test";
            if (mode == L'1') dns = "API.example.test";
            if (mode == L'2') dns = "127.0.0.2";
            if (mode == L'3') dns = "2001:db8::2";
            if (mode == L'4') dns = "127.0.0.1";
            if (mode == L'5') dns = "deep.api.example.test";
            if (mode == L'6') dns = "2001:db8::1";
            size_t dns_length = 0;
            while (dns[dns_length]) dns_length++;
            const char *file = mode == L'n' || mode == L'd' ? NULL : "cms-sign-ca.pem";
            if (mode == L'e' || mode == L'f' || (mutual_peer && !p256_peer) || (staple_client && mode != L'q'))
                file = "root.pem";
            if (mode == L's')
                file = "ed-root.pem";
            const char *directory = mode == L'd' ? "tls-roots" : NULL;
            connection = bhash_tls13_new_x509_store_alpn((uintptr_t)file, (uintptr_t)directory,
                (uintptr_t)dns, dns_length, unix_time(), (uintptr_t)entropy, bio, bio,
                staple_client ? BHASH_TLS13_CLIENT_REQUIRE_OCSP_STAPLE : 0,
                alpn ? (uintptr_t)protocols : 0, alpn ? sizeof(protocols) - 1 : 0);
            if (server_crl)
                require(bhash_tls13_client_set_server_crl_file(connection, (uintptr_t)server_crl));
            if (server_ocsp) {
                const char *leaf = "server-ocsp-good.der";
                const char *issuer = "cms-ocsp-root.der";
                if (server_ocsp == L'r') leaf = "server-ocsp-revoked.der";
                if (server_ocsp == L'i') issuer = "tls-ocsp-issuer.der";
                if (server_ocsp == L'u') leaf = "server-ocsp-unknown.der";
                if (server_ocsp == L'b') leaf = "server-ocsp-badsig.der";
                if (server_ocsp == L'e') leaf = "server-ocsp-expiry.der";
                const uintptr_t files[] = {(uintptr_t)leaf, (uintptr_t)issuer};
                require(bhash_tls13_client_set_server_ocsp_files(connection, (uintptr_t)files,
                                                                 server_ocsp == L'm' ? 1 : 2));
            }
            if (mode == L'a' || mutual_peer) {
                static unsigned char leaf[8193], issuer[8193], client_key[8193];
                int direct = mode == L'u';
                const wchar_t *certificate_file = direct ? L"client.der" : L"tls-client.der";
                const wchar_t *key_file = direct ? L"client-key.der" : L"tls-client-key.der";
                bhash_tls13_der_certificate client_chain[2] = {
                    {(uintptr_t)leaf, read_fixture(certificate_file, leaf, sizeof(leaf))}
                };
                if (!direct) {
                    client_chain[1].der = (uintptr_t)issuer;
                    client_chain[1].length = read_fixture(L"tls-issuer.der", issuer, sizeof(issuer));
                }
                unsigned long length = read_fixture(key_file, client_key, sizeof(client_key));
                require(bhash_tls13_client_set_certificate(connection, (uintptr_t)client_chain,
                    direct ? 1 : 2, (uintptr_t)client_key, length) == 1);
                for (unsigned long i = 0; i < length; i++)
                    client_key[i] = 0;
            }
        } else if (rsa || p256_server) {
            static unsigned char leaf[8193], issuer[8193], server_key[8193];
            const bhash_tls13_der_certificate server_chain[] = {
                {(uintptr_t)leaf, read_fixture(L"tls-server.der", leaf, sizeof(leaf))},
                {(uintptr_t)issuer, read_fixture(L"tls-issuer.der", issuer, sizeof(issuer))}
            };
            unsigned long length = read_fixture(L"tls-server-key.der", server_key, sizeof(server_key));
            connection = p256_server
                ? bhash_tls13_server_new_x509_p256((uintptr_t)server_chain, 2,
                    (uintptr_t)server_key, length, (uintptr_t)entropy, bio, bio)
                : bhash_tls13_server_new_x509_rsa((uintptr_t)server_chain, 2,
                    (uintptr_t)server_key, length, (uintptr_t)entropy, bio, bio);
            for (unsigned long i = 0; i < length; i++)
                server_key[i] = 0;
        } else if (sni)
            connection = bhash_tls13_server_new_sni(sites, (uintptr_t)entropy, bio, bio);
        else if (x509)
            connection = bhash_tls13_server_new_x509((uintptr_t)&chain, 1,
                (uintptr_t)(private_key + sizeof(ed25519_pkcs8_prefix)), (uintptr_t)entropy, bio, bio);
        else if (server)
            connection = bhash_tls13_server_new((uintptr_t)key, (uintptr_t)identity, sizeof(identity) - 1,
                                               (uintptr_t)entropy, bio, bio);
        else
            connection = bhash_tls13_new((uintptr_t)key, (uintptr_t)identity, sizeof(identity) - 1,
                                        (uintptr_t)entropy, bio, bio);
        require(connection != 0);
        if (server && alpn)
            require(bhash_tls13_server_set_alpn(connection, (uintptr_t)protocols, sizeof(protocols) - 1));
        if (staple_server) {
            const uintptr_t files[] = {
                (uintptr_t)(rsa ? "server-ocsp-good.der" : "direct-ocsp-good.der"),
                (uintptr_t)"cms-ocsp-root.der"
            };
            static unsigned char anchor[8193];
            unsigned long size = read_fixture(rsa ? L"tls-root.der" : L"root.der", anchor, sizeof(anchor));
            if (fetch_staples) {
                if (!response_cache) {
                    response_cache = bhash_tls13_server_ocsp_cache_from_aia(connection, NULL, 60000, 3000);
                    if (https_staples)
                        require(bhash_tls13_ocsp_cache_set_https_trust(response_cache, (uintptr_t)"root.pem", 0));
                }
                require(response_cache);
                require(bhash_tls13_server_set_ocsp_cache(connection, response_cache, (uintptr_t)anchor, size));
            } else {
                require(bhash_tls13_server_set_ocsp_files(connection, (uintptr_t)files, rsa ? 2 : 1));
                require(bhash_tls13_server_verify_ocsp_staples(connection, (uintptr_t)anchor, size));
            }
            if (staple_cache) {
                require(bhash_tls13_server_enable_resumption(connection, staple_cache));
                require(bhash_tls13_server_set_early_data(connection, 1024));
            }
        }
        if (store) {
            const char *file = profile == L'b' ? "cms-sign-roots.pem" : profile == L'h' ? "root.pem" : NULL;
            const char *directory = profile == L'd' || profile == L'h' ? "tls-roots" : NULL;
            require(bhash_tls13_server_require_client_cert_store(connection, (uintptr_t)file,
                (uintptr_t)directory, unix_time()) == 1);
        } else if (mtls)
            require(bhash_tls13_server_require_client_cert(connection, (uintptr_t)client_ca,
                client_ca_length, unix_time()) == 1);
        if (revocation) {
            const char *crl = "client-valid.crl";
            if (profile == L'l') crl = "client-revoked.crl";
            if (profile == L'i') crl = "issuer-revoked.crl";
            if (profile == L'n') crl = "cms-sign-issuer-openssl.crl";
            require(bhash_tls13_server_set_client_crl_file(connection, (uintptr_t)crl) == 1);
        }
        if (ocsp) {
            const char *leaf_status = "tls-ocsp-good.der";
            const char *issuer_status = "cms-ocsp-root.der";
            if (ocsp == L'r') leaf_status = "tls-ocsp-revoked.der";
            if (ocsp == L'i') issuer_status = "tls-ocsp-issuer.der";
            if (ocsp == L'u') leaf_status = "tls-ocsp-unknown.der";
            if (ocsp == L'b') leaf_status = "tls-ocsp-badsig.der";
            if (ocsp == L'e') leaf_status = "tls-ocsp-expiry.der";
            if (ocsp == L'c')
                require(bhash_tls13_server_set_client_crl_file(connection, (uintptr_t)"client-valid.crl"));
            const uintptr_t files[] = {(uintptr_t)leaf_status, (uintptr_t)issuer_status};
            require(bhash_tls13_server_set_client_ocsp_files(connection, (uintptr_t)files,
                                                             ocsp == L'm' ? 1 : 2) == 1);
        }
        int result = establish(loop, connection, stop);
        if (mode == L'a') {
            require(result == 1 && bhash_tls13_client_cert_sha256(connection, (uintptr_t)fingerprint) == 1);
            for (size_t i = 0; i < sizeof(fingerprint); i++)
                require(fingerprint[i] == expected_fingerprint[i]);
            check_client_report(connection, resumed, stop);
            ticket = bhash_tls13_take_session(connection);
            require(ticket && bhash_tls13_session_client_cert_sha256(ticket, (uintptr_t)fingerprint) == 1);
            for (size_t i = 0; i < sizeof(fingerprint); i++)
                require(fingerprint[i] == expected_fingerprint[i]);
            drain_connection(loop, connection, stop);
            bhash_tls13_free(connection);
            bhash_bio_free(bio);
            if (resumed) {
                bhash_tls13_session_free(ticket);
                bhash_epoll_free(loop);
                ExitProcess(0);
            }
            continue;
        }
        if (mode == L'k') {
            require(result == 1);
            if (resumed)
                require(bhash_tls13_early_status(connection) == BHASH_TLS13_EARLY_ACCEPTED);
            // The OpenSSL early-data listener sends tickets without an HTTP response.
            while (!(ticket = bhash_tls13_take_session(connection))) {
                unsigned char byte;
                int64_t status = bhash_tls13_read(connection, (uintptr_t)&byte, 1);
                require(status == 0 || status == BHASH_TLS13_WANT_READ || status == BHASH_TLS13_WANT_WRITE);
                require(GetTickCount64() < stop);
                Sleep(1);
            }
            require(bhash_tls13_session_max_early_data(ticket) == 1024);
            drain_connection(loop, connection, stop);
            bhash_tls13_free(connection);
            bhash_bio_free(bio);
            if (resumed) {
                bhash_tls13_session_free(ticket);
                bhash_epoll_free(loop);
                ExitProcess(0);
            }
            continue;
        }
        if (verify && (wrong_identity || mode == L'w' || mode == L'n' || mode == L'm' || mode == L'j' ||
                       (server_crl && !server_ocsp && status_case != L'v') ||
                       (server_ocsp && server_ocsp != L'g' && server_ocsp != L'c'))) {
            require(result == -1);
            bhash_tls13_free(connection);
            bhash_bio_free(bio);
            bhash_epoll_free(loop);
            ExitProcess(0);
        }
        if (reject_client && !server) {
            require(result == 1);
            // The client finishes its flight before the server rejects the chain.
            unsigned char byte;
            int64_t status;
            while ((status = bhash_tls13_read(connection, (uintptr_t)&byte, 1)) == BHASH_TLS13_WANT_READ) {
                require(GetTickCount64() < stop);
                Sleep(1);
            }
            require(status == BHASH_TLS13_ERROR);
            bhash_tls13_free(connection);
            bhash_bio_free(bio);
            bhash_epoll_free(loop);
            ExitProcess(0);
        }
        if (result == 1) {
            require(!reject_client);
            if ((staple_cache && !served) || (sni && served < 2)) {
                read_prefix(connection, "ping", 4, stop);
                static const char reply[] = "windows-bhash-server\n";
                send_message(connection, reply, sizeof(reply) - 1, stop);
                drain_connection(loop, connection, stop);
                bhash_tls13_free(connection);
                bhash_bio_free(bio);
                served++;
                continue;
            }
            break;
        }
        if (mtls) {
            require(result == BHASH_TLS13_ERROR);
            require(bhash_tls13_server_client_cert_sha256(connection, (uintptr_t)fingerprint) == 0);
            // The rejected client may have already sent Finished. Closing with unread
            // bytes can reset the TCP connection before it receives the fatal alert.
            int64_t status;
            while ((status = bhash_bio_flush(bio)) == BHASH_BIO_WANT_WRITE) {
                require(GetTickCount64() < stop);
                Sleep(1);
            }
            require(status == 1);
            unsigned char discarded[1024];
            while ((status = bhash_bio_read(bio, (uintptr_t)discarded, sizeof(discarded))) != 0) {
                require(status > 0 || status == BHASH_BIO_WANT_READ);
                require(GetTickCount64() < stop);
                if (status == BHASH_BIO_WANT_READ)
                    Sleep(1);
            }
        }
        bhash_tls13_free(connection);
        bhash_bio_free(bio);
        // A failed handshake must leave no watch pointing at the freed connection.
        bhash_epoll_event event;
        require(bhash_epoll_wait(loop, &event, 1, 0) == 0);
        if (reject_client) {
            require(bhash_tcp_close(listener) == 1);
            bhash_epoll_free(loop);
            ExitProcess(0);
        }
        require(server && GetTickCount64() < stop);
    }
    if (listener >= 0)
        require(bhash_tcp_close(listener) == 1);
    if (staple_cache) {
        static const char expected[] = "openssl-stapled-early";
        unsigned char early[sizeof(expected)];
        require(bhash_tls13_early_status(connection) == BHASH_TLS13_EARLY_ACCEPTED);
        require(bhash_tls13_read_early(connection, (uintptr_t)early, sizeof(early)) == sizeof(expected) - 1);
        for (unsigned i = 0; i < sizeof(expected) - 1; i++)
            require(early[i] == (unsigned char)expected[i]);
        require(!bhash_tls13_read_early(connection, (uintptr_t)early, sizeof(early)));
        bhash_tls13_server_sessions_free(staple_cache);
        bhash_tls13_ocsp_cache_free(response_cache);
    }
    if (alpn) {
        unsigned char selected[8];
        const char *expected = server ? "h2" : "http/1.1";
        int length = server ? 2 : 8;
        require(bhash_tls13_get_alpn(connection, (uintptr_t)selected, sizeof(selected)) == length);
        for (int i = 0; i < length; i++)
            require(selected[i] == (unsigned char)expected[i]);
    }
    if (mtls || mutual_peer) {
        require((mtls ? bhash_tls13_server_client_cert_sha256(connection, (uintptr_t)fingerprint)
                      : bhash_tls13_client_cert_sha256(connection, (uintptr_t)fingerprint)) == 1);
        for (size_t i = 0; i < sizeof(fingerprint); i++)
            require(fingerprint[i] == expected_fingerprint[i]);
    }
    if (server) {
        read_prefix(connection, "ping", 4, stop);
        static const char reply[] = "windows-bhash-server\n";
        send_message(connection, reply, sizeof(reply) - 1, stop);
    } else if (native_client || mode == L'r' || mode == L'e' || (mutual_peer && mode != L'g') || revocation_peer ||
               mode == L'q') {
        send_message(connection, "ping", 4, stop);
        read_prefix(connection, "windows-bhash-server", 20, stop);
    } else {
        static const char request[] = "GET / HTTP/1.0\r\n\r\n";
        send_message(connection, request, sizeof(request) - 1, stop);
        read_prefix(connection, "HTTP/1.0 200", 12, stop);
    }
    drain_connection(loop, connection, stop);
    bhash_epoll_free(loop);
    bhash_tls13_free(connection);
    bhash_bio_free(bio);
    bhash_tls13_sni_config_free(sites);
    ExitProcess(0);
}
