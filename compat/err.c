#include "internal.h"

struct error_entry {
    unsigned long code;
    const char *file, *function;
    int line;
};

static _Thread_local struct {
    struct error_entry entries[16];
    unsigned first, count;
} errors;

int compat_error_at(enum compat_error code, const char *file, int line, const char *function) {
    if (errors.count == 16) ERR_get_error();
    unsigned index = (errors.first + errors.count++) % 16;
    errors.entries[index] = (struct error_entry){code, file, function, line};
    return 0;
}

static unsigned long inspect(int last, const char **file, int *line, const char **func,
                             const char **data, int *flags) {
    if (!errors.count) return 0;
    unsigned index = (errors.first + (last ? errors.count - 1 : 0)) % 16;
    const struct error_entry *entry = &errors.entries[index];
    if (file) *file = entry->file;
    if (line) *line = entry->line;
    if (func) *func = entry->function;
    if (data) *data = "";
    if (flags) *flags = 0;
    return entry->code;
}

unsigned long ERR_peek_error_all(const char **file, int *line, const char **func, const char **data, int *flags) {
    return inspect(0, file, line, func, data, flags);
}

unsigned long ERR_peek_last_error_all(const char **file, int *line, const char **func, const char **data, int *flags) {
    return inspect(1, file, line, func, data, flags);
}

unsigned long ERR_get_error_all(const char **file, int *line, const char **func, const char **data, int *flags) {
    unsigned long code = inspect(0, file, line, func, data, flags);
    if (code) {
        errors.first = (errors.first + 1) % 16;
        errors.count--;
    }
    return code;
}

unsigned long ERR_peek_error(void) { return inspect(0, NULL, NULL, NULL, NULL, NULL); }
unsigned long ERR_peek_last_error(void) { return inspect(1, NULL, NULL, NULL, NULL, NULL); }
unsigned long ERR_get_error(void) { return ERR_get_error_all(NULL, NULL, NULL, NULL, NULL); }
void ERR_clear_error(void) { errors.count = 0; }

const char *ERR_reason_error_string(unsigned long code) {
    static const char *const reasons[] = {
        NULL, "invalid argument", "allocation failed", "BIO operation failed",
        "invalid certificate", "invalid or mismatched private key", "trust store unavailable",
        "digest operation failed", "unsupported TLS configuration", "TLS handshake failed",
        "TLS record operation failed", "certificate revocation check failed", "cipher operation failed", "MAC operation failed", "key derivation failed",
        "operating system randomness unavailable"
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

const char *ERR_lib_error_string(unsigned long code) {
    return ERR_reason_error_string(code) ? "BhashOpenSSL" : NULL;
}

char *ERR_error_string(unsigned long code, char *buf) {
    static _Thread_local char message[256];
    if (!buf) buf = message;
    ERR_error_string_n(code, buf, 256);
    return buf;
}

void ERR_print_errors_fp(FILE *stream) {
    if (!stream) return;
    BIO *bio = BIO_new_fp(stream, BIO_NOCLOSE);
    if (bio) ERR_print_errors(bio);
    BIO_free(bio);
}
