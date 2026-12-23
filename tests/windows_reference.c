#include "bhashopenssl.h"
#include <stddef.h>

__declspec(dllimport) _Noreturn void __stdcall ExitProcess(unsigned int);
__declspec(dllimport) const wchar_t *__stdcall GetCommandLineW(void);
__declspec(dllimport) wchar_t **__stdcall CommandLineToArgvW(const wchar_t *, int *);
__declspec(dllimport) void *__stdcall LoadLibraryExW(const wchar_t *, void *, unsigned long);
__declspec(dllimport) void *__stdcall GetProcAddress(void *, const char *);
__declspec(dllimport) long __stdcall BCryptGenRandom(void *, unsigned char *, unsigned long, unsigned long);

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

_Noreturn void bhash_windows_reference_start(void)
{
    int argc = 0;
    wchar_t **argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    require(argv && argc == 3);
    void *crypto_library = LoadLibraryExW(argv[1], NULL, 0x1100);
    void *ssl_library = LoadLibraryExW(argv[2], NULL, 0x1100);
    require(crypto_library && ssl_library);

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

    void *context = SSL_CTX_new(TLS_client_method());
    char group[] = "X25519";
    require(context && SSL_CTX_ctrl(context, 123, 0x0304, NULL) &&
        SSL_CTX_ctrl(context, 124, 0x0304, NULL) && SSL_CTX_ctrl(context, 92, 0, group) &&
        SSL_CTX_set_ciphersuites(context, "TLS_CHACHA20_POLY1305_SHA256"));
    SSL_CTX_set_psk_use_session_callback(context, offer_psk);
    void *client = SSL_new(context);
    void *client_in = BIO_new(BIO_s_mem()), *client_out = BIO_new(BIO_s_mem());
    require(client && client_in && client_out);
    SSL_set_bio(client, client_in, client_out);
    SSL_set_connect_state(client);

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
