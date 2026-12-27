#include <openssl/ssl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef BHASH_REFERENCE
// The Windows reference uses OpenSSL's DLL and the project's source headers.
extern long SSL_CTX_ctrl(SSL_CTX *, int, long, void *);
#define SSL_CTX_set1_groups_list(ctx, groups) SSL_CTX_ctrl(ctx, 92, 0, (void *)(groups))
#define SSL_CTX_set_session_cache_mode(ctx, mode) SSL_CTX_ctrl(ctx, 44, mode, NULL)
#define SSL_CTX_get_session_cache_mode(ctx) SSL_CTX_ctrl(ctx, 45, 0, NULL)
#endif

int open_loopback(int port);
int accept_loopback(int listener);
void close_loopback(int fd);

#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "TLS control check failed at line %d: %s\n", __LINE__, #condition); \
    exit(1); \
} } while (0)

static time_t deadline;
static int new_count, lookup_count, remove_count, copy_reference;

static void retry(SSL *ssl, int result) {
    int error = SSL_get_error(ssl, result);
    if (error != SSL_ERROR_WANT_READ && error != SSL_ERROR_WANT_WRITE) {
        fprintf(stderr, "TLS control I/O returned %d with SSL error %d, %d new sessions and %d lookups\n",
                result, error, new_count, lookup_count);
#if defined(BHASH_OPENSSL_SSL_H) && !defined(BHASH_REFERENCE)
        ERR_print_errors_fp(stderr);
#endif
    }
    CHECK(error == SSL_ERROR_WANT_READ || error == SSL_ERROR_WANT_WRITE);
    CHECK(time(NULL) < deadline);
}

static SSL_SESSION *saved;
static unsigned char last_id[SSL_MAX_SSL_SESSION_ID_LENGTH];

static int save_session(SSL *ssl, SSL_SESSION *session) {
    unsigned int length = 0;
    const unsigned char *id = SSL_SESSION_get_id(session, &length);
    CHECK(ssl && session && id && length == sizeof(last_id));
    if (new_count) CHECK(memcmp(last_id, id, length));
    memcpy(last_id, id, length);
    new_count++;
    SSL_SESSION_free(saved);
    saved = session;
    return 1;
}

static SSL_SESSION *find_session(SSL *ssl, const unsigned char *id, int length, int *copy) {
    CHECK(ssl && length == (int)sizeof(last_id));
    lookup_count++;
    if (!saved || memcmp(last_id, id, sizeof(last_id))) return NULL;
    *copy = copy_reference;
    SSL_SESSION *result = saved;
    if (!*copy) saved = NULL;
    return result;
}

static void remove_session(SSL_CTX *ctx, SSL_SESSION *session) {
    CHECK(ctx && session && !SSL_SESSION_is_resumable(session));
    ++remove_count;
}

static void configure_callbacks(SSL_CTX *ctx, int server, const char *suite) {
    long mode = server ? SSL_SESS_CACHE_SERVER : SSL_SESS_CACHE_CLIENT;
    if (!server) mode |= SSL_SESS_CACHE_NO_INTERNAL_STORE;
#if defined(BHASH_OPENSSL_SSL_H) && !defined(BHASH_REFERENCE)
    // Bhash's single-use cache can be external even when 0-RTT is enabled.
    if (server) mode |= SSL_SESS_CACHE_NO_INTERNAL;
#endif
    CHECK(SSL_CTX_set_session_cache_mode(ctx, mode) == SSL_SESS_CACHE_SERVER);
    CHECK(SSL_CTX_get_session_cache_mode(ctx) == mode);
    SSL_CTX_sess_set_new_cb(ctx, save_session);
    CHECK(SSL_CTX_sess_get_new_cb(ctx) == save_session);
    SSL_CTX_sess_set_remove_cb(ctx, remove_session);
    CHECK(SSL_CTX_sess_get_remove_cb(ctx) == remove_session);
    copy_reference = strstr(suite, "SHA384") != NULL;
    if (server) {
        SSL_CTX_sess_set_get_cb(ctx, find_session);
        CHECK(SSL_CTX_sess_get_get_cb(ctx) == find_session);
    }
}

static SSL_CTX *make_context(int server, const char *suite, int post_auth) {
    SSL_CTX *ctx = SSL_CTX_new(server ? TLS_server_method() : TLS_client_method());
    CHECK(ctx && SSL_CTX_set_ciphersuites(ctx, suite));
    CHECK(SSL_CTX_set1_groups_list(ctx, "MLKEM768"));
    if (server) {
        if (post_auth) {
            CHECK(SSL_CTX_load_verify_locations(ctx, "compat-ca.pem", NULL));
            SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER | SSL_VERIFY_POST_HANDSHAKE | SSL_VERIFY_FAIL_IF_NO_PEER_CERT, NULL);
        } else CHECK(SSL_CTX_set_max_early_data(ctx, 1024));
        CHECK(SSL_CTX_use_certificate_chain_file(ctx, "compat-chain.pem"));
        CHECK(SSL_CTX_use_PrivateKey_file(ctx, "compat-key.pem", SSL_FILETYPE_PEM));
    } else {
        CHECK(SSL_CTX_load_verify_locations(ctx, "compat-ca.pem", NULL));
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
        if (post_auth) {
            CHECK(SSL_CTX_use_certificate_chain_file(ctx, "compat-client.pem"));
            CHECK(SSL_CTX_use_PrivateKey_file(ctx, "compat-client.key", SSL_FILETYPE_PEM));
        }
    }
    if (!post_auth) configure_callbacks(ctx, server, suite);
    return ctx;
}

static void early_export(SSL *ssl, int server, int resumed) {
    unsigned char key[97], received[sizeof(key) + 1];
    size_t count = 0;
    if (!server && !resumed) return;
    if (server) {
        for (;;) {
            size_t n = 0;
            int result = SSL_read_early_data(ssl, received + count, sizeof(received) - count, &n);
            if (result == SSL_READ_EARLY_DATA_ERROR) {
                retry(ssl, result);
                continue;
            }
            if (result == SSL_READ_EARLY_DATA_FINISH) break;
            CHECK(result == SSL_READ_EARLY_DATA_SUCCESS && n);
            count += n;
            if (count == sizeof(received)) break;
        }
        if (resumed && count != sizeof(received))
            fprintf(stderr, "Server received %zu early bytes, expected %zu\n", count, sizeof(received));
        CHECK(count == (resumed ? sizeof(received) : 0));
        if (!resumed) return;
    } else {
        while (!SSL_write_early_data(ssl, "x", 1, &count)) retry(ssl, 0);
        CHECK(count == 1);
    }
    CHECK(SSL_export_keying_material_early(ssl, key, sizeof(key), "early", 5, NULL, 0));
    if (server) {
        CHECK(received[0] == 'x' && !memcmp(received + 1, key, sizeof(key)));
        while (SSL_read_early_data(ssl, received, sizeof(received), &count) == SSL_READ_EARLY_DATA_ERROR)
            retry(ssl, 0);
        CHECK(!count);
    } else {
        while (!SSL_write_early_data(ssl, key, sizeof(key), &count)) retry(ssl, 0);
        CHECK(count == sizeof(key));
    }
}

static SSL *connect_peer(SSL_CTX *ctx, int fd, int server, int resumed, SSL_SESSION *session) {
    SSL *ssl = SSL_new(ctx);
    CHECK(ssl && SSL_set_fd(ssl, fd));
    if (!server) CHECK(SSL_set1_host(ssl, "server.example.test"));
    if (session) CHECK(SSL_set_session(ssl, session));
    unsigned char byte;
    CHECK(SSL_export_keying_material(ssl, &byte, 1, "test", 4, NULL, 0, 0) <= 0);
    early_export(ssl, server, resumed);
    int result;
    while ((result = server ? SSL_accept(ssl) : SSL_connect(ssl)) != 1) retry(ssl, result);
    CHECK(SSL_version(ssl) == TLS1_3_VERSION);
    CHECK(SSL_get_key_update_type(ssl) == SSL_KEY_UPDATE_NONE);
    CHECK(SSL_session_reused(ssl) == resumed);
    if (resumed) CHECK(SSL_get_early_data_status(ssl) == SSL_EARLY_DATA_ACCEPTED);
    else CHECK(!SSL_export_keying_material_early(ssl, &byte, 1, "test", 4, NULL, 0));
    return ssl;
}

static void send_data(SSL *ssl, const unsigned char *data, int length) {
    int result;
    while ((result = SSL_write(ssl, data, length)) <= 0) retry(ssl, result);
    CHECK(result == length && SSL_get_key_update_type(ssl) == SSL_KEY_UPDATE_NONE);
}

static void receive_data(SSL *ssl, const unsigned char *expected, int length) {
    unsigned char block[1024];
    while (length) {
        int count = length < (int)sizeof(block) ? length : (int)sizeof(block);
        int result = SSL_read(ssl, block, count);
        if (result <= 0) {
            retry(ssl, result);
            continue;
        }
        CHECK(!memcmp(block, expected, (size_t)result));
        expected += result;
        length -= result;
    }
}

static void update(SSL *ssl, int request, int explicit_handshake) {
    CHECK(SSL_key_update(ssl, request) && SSL_get_key_update_type(ssl) == request);
    if (explicit_handshake) {
        int result;
        while ((result = SSL_do_handshake(ssl)) != 1) retry(ssl, result);
        CHECK(SSL_get_key_update_type(ssl) == SSL_KEY_UPDATE_NONE);
    }
}

static void post_auth_exchange(SSL *ssl, int server) {
    const unsigned char prompt[] = "authenticate";
    const unsigned char response[] = "continue";
    int result;
    if (!server) {
        SSL_set_post_handshake_auth(ssl, 1);
        CHECK(SSL_set1_host(ssl, "server.example.test"));
    }
    while ((result = server ? SSL_accept(ssl) : SSL_connect(ssl)) != 1) retry(ssl, result);
    CHECK(SSL_version(ssl) == TLS1_3_VERSION);
    if (server) CHECK(!SSL_get0_peer_certificate(ssl));
    // Rotate the client's application traffic keys before the first request.
    if (server) receive_data(ssl, response, sizeof(response));
    else {
        update(ssl, SSL_KEY_UPDATE_NOT_REQUESTED, 1);
        send_data(ssl, response, sizeof(response));
    }
    for (int request = 0; request < 2; ++request) {
        if (server) {
            CHECK(SSL_verify_client_post_handshake(ssl));
            if (!request) {
                while ((result = SSL_do_handshake(ssl)) != 1) retry(ssl, result);
                CHECK(!SSL_get0_peer_certificate(ssl));
            }
            send_data(ssl, prompt, sizeof(prompt));
            receive_data(ssl, response, sizeof(response));
            CHECK(SSL_get0_peer_certificate(ssl) && SSL_get_verify_result(ssl) == X509_V_OK);
            CHECK(SSL_get_peer_cert_chain(ssl) && SSL_get0_verified_chain(ssl));
        } else {
            receive_data(ssl, prompt, sizeof(prompt));
            send_data(ssl, response, sizeof(response));
        }
    }
}

static void exercise(SSL *ssl, int server, const char *suite) {
    char label[249];
    unsigned char context[513], key[255 * 48], after[97], empty[97];
    for (size_t i = 0; i < sizeof(label); i++) label[i] = (char)i;
    for (size_t i = 0; i < sizeof(context); i++) context[i] = (unsigned char)(i % 251);
    int length = 255 * (strstr(suite, "SHA384") ? 48 : 32);
    CHECK(SSL_export_keying_material(ssl, key, length, label, sizeof(label), context, sizeof(context), 1));
    CHECK(SSL_export_keying_material(ssl, after, sizeof(after), "test", 4, context, sizeof(context), 0));
    CHECK(SSL_export_keying_material(ssl, empty, sizeof(empty), "test", 4, NULL, 0, 1));
    CHECK(!memcmp(after, empty, sizeof(empty)));
    CHECK(SSL_export_keying_material(ssl, empty, sizeof(empty), "test", 4, context, sizeof(context), 1));
    CHECK(memcmp(after, empty, sizeof(empty)));

    // The first client record follows an explicit update. The server replies
    // on its new sending key and then requests an update via the next write.
    if (server) {
        receive_data(ssl, key, length);
        send_data(ssl, after, sizeof(after));
        update(ssl, SSL_KEY_UPDATE_REQUESTED, 0);
        send_data(ssl, empty, sizeof(empty));
        receive_data(ssl, empty, sizeof(empty));
        receive_data(ssl, after, sizeof(after));
    } else {
        update(ssl, SSL_KEY_UPDATE_REQUESTED, 1);
        send_data(ssl, key, length);
        receive_data(ssl, after, sizeof(after));
        receive_data(ssl, empty, sizeof(empty));
        send_data(ssl, empty, sizeof(empty));
        update(ssl, SSL_KEY_UPDATE_NOT_REQUESTED, 0);
        send_data(ssl, after, sizeof(after));
    }
    CHECK(SSL_export_keying_material(ssl, empty, sizeof(empty), "test", 4, NULL, 0, 0));
    CHECK(!memcmp(after, empty, sizeof(empty)));
}

static void shutdown_peer(SSL *ssl) {
    int result;
    while ((result = SSL_shutdown(ssl)) != 1) {
        if (result < 0) retry(ssl, result);
        CHECK(time(NULL) < deadline);
    }
}

int main(int argc, char **argv) {
    CHECK(argc == 4 && (!strcmp(argv[3], "key-controls") || !strcmp(argv[3], "post-auth")));
    int post_auth = !strcmp(argv[3], "post-auth");
    int port = atoi(argv[1]);
    CHECK(port >= 0 && port <= 65535);
    int server = !port;
    int listener = server ? open_loopback(0) : -1;
    CHECK(!server || listener >= 0);
    SSL_CTX *ctx = make_context(server, argv[2], post_auth);
    SSL_SESSION *session = NULL;
    for (int resumed = 0; resumed <= !post_auth; ++resumed) {
        int fd = server ? accept_loopback(listener) : open_loopback(port);
        CHECK(fd >= 0);
        deadline = time(NULL) + 10;
        SSL *ssl;
        if (post_auth) {
            ssl = SSL_new(ctx);
            CHECK(ssl && SSL_set_fd(ssl, fd));
            post_auth_exchange(ssl, server);
        } else {
            ssl = connect_peer(ctx, fd, server, resumed, session);
            SSL_SESSION_free(session);
            session = NULL;
            exercise(ssl, server, argv[2]);
        }
        shutdown_peer(ssl);
        if (!post_auth && !resumed) {
            CHECK(new_count > 0 && saved && SSL_SESSION_is_resumable(saved));
            if (!server) {
                CHECK(saved == SSL_get_session(ssl));
                CHECK(SSL_SESSION_get_max_early_data(saved) == 1024);
                session = saved;
                saved = NULL;
            }
        }
        SSL_free(ssl);
        close_loopback(fd);
    }
    if (!post_auth) {
#if defined(BHASH_OPENSSL_SSL_H) && !defined(BHASH_REFERENCE)
        if (server) CHECK(lookup_count == 1 && remove_count == 1);
#else
        if (server) CHECK(!lookup_count);
#endif
        CHECK(new_count >= 2);
        if (!server) {
            // An external client cache may explicitly add and remove a retained ticket.
            int before = remove_count;
#if defined(BHASH_OPENSSL_SSL_H) && !defined(BHASH_REFERENCE)
            CHECK(before == 1);
#endif
            CHECK(SSL_SESSION_is_resumable(saved));
            CHECK(SSL_CTX_add_session(ctx, saved));
            CHECK(SSL_CTX_remove_session(ctx, saved) && remove_count == before + 1);
            CHECK(!SSL_SESSION_is_resumable(saved));
        }
        SSL_SESSION_free(saved);
        printf("TLS 1.3 %s %s session callbacks passed (%d new, %d lookups)\n",
               argv[2], server ? "server" : "client", new_count, lookup_count);
    }
    SSL_CTX_free(ctx);
    if (server) close_loopback(listener);
    printf("TLS 1.3 %s %s %s passed\n", argv[2], server ? "server" : "client",
           post_auth ? "post-handshake client authentication" : "key updates, regular exporters and 0-RTT exporters");
    return 0;
}
