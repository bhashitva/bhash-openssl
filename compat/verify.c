#include "internal.h"

struct stack_st_X509 {
    X509 **items;
    int count, capacity;
};

STACK_OF(X509) *sk_X509_new_null(void) {
    return calloc(1, sizeof(STACK_OF(X509)));
}

int sk_X509_num(const STACK_OF(X509) *stack) { return stack ? stack->count : -1; }

X509 *sk_X509_value(const STACK_OF(X509) *stack, int index) {
    return stack && index >= 0 && index < stack->count ? stack->items[index] : NULL;
}

int sk_X509_push(STACK_OF(X509) *stack, X509 *cert) {
    if (!stack || !cert) return 0;
    if (stack->count == stack->capacity) {
        if (stack->capacity > INT_MAX / 2) return 0;
        int capacity = stack->capacity ? stack->capacity * 2 : 4;
        X509 **items = realloc(stack->items, (size_t)capacity * sizeof(*items));
        if (!items) return 0;
        stack->items = items;
        stack->capacity = capacity;
    }
    stack->items[stack->count++] = cert;
    return stack->count;
}

void sk_X509_free(STACK_OF(X509) *stack) {
    if (!stack) return;
    free(stack->items);
    free(stack);
}

void sk_X509_pop_free(STACK_OF(X509) *stack, void (*release)(X509 *)) {
    if (stack && release) {
        while (stack->count) release(stack->items[--stack->count]);
    }
    sk_X509_free(stack);
}

STACK_OF(X509) *X509_chain_up_ref(STACK_OF(X509) *chain) {
    if (!chain) return NULL;
    STACK_OF(X509) *copy = sk_X509_new_null();
    for (int i = 0; i < chain->count; ++i) {
        X509 *cert = chain->items[i];
        if (!sk_X509_push(copy, cert)) {
            sk_X509_pop_free(copy, X509_free);
            return NULL;
        }
        X509_up_ref(cert);
    }
    return copy;
}

X509_STORE *X509_STORE_new(void) { return calloc(1, sizeof(X509_STORE)); }

void collect_crls(const X509_STORE *store, struct crl_sources *sources) {
    for (size_t i = 0; i < store->file_count; i++) sources->paths[i] = (uintptr_t)store->files[i];
    for (size_t i = 0; i < store->list_count; i++) {
        X509_CRL *crl = store->lists[i];
        sources->lists[i] = (bhash_tls13_der_certificate){(uintptr_t)crl->der, crl->length};
    }
}

void clear_store(X509_STORE *store) {
    free(store->file);
    free(store->directory);
    sk_X509_pop_free(store->roots, X509_free);
    while (store->file_count) free(store->files[--store->file_count]);
    while (store->list_count) X509_CRL_free(store->lists[--store->list_count]);
}

void X509_STORE_free(X509_STORE *store) {
    if (!store || store->ctx) return;
    clear_store(store);
    free(store);
}

int X509_STORE_add_cert(X509_STORE *store, X509 *cert) {
    if (!store || store->ctx || !cert) return compat_error(BAD_ARGUMENT);
    if (!store->roots) store->roots = sk_X509_new_null();
    if (sk_X509_num(store->roots) >= 32 || !sk_X509_push(store->roots, cert))
        return compat_error(BAD_TRUST);
    return X509_up_ref(cert);
}

X509_STORE_CTX *X509_STORE_CTX_new(void) { return calloc(1, sizeof(X509_STORE_CTX)); }

void X509_STORE_CTX_cleanup(X509_STORE_CTX *ctx) {
    if (!ctx || ctx->ssl) return;
    sk_X509_pop_free(ctx->chain, X509_free);
    memset(ctx, 0, sizeof(*ctx));
}

void X509_STORE_CTX_free(X509_STORE_CTX *ctx) {
    if (!ctx || ctx->ssl) return;
    X509_STORE_CTX_cleanup(ctx);
    free(ctx);
}

int X509_STORE_CTX_init(X509_STORE_CTX *ctx, X509_STORE *store, X509 *cert, STACK_OF(X509) *untrusted) {
    if (!ctx || ctx->ssl || !store || !cert) return compat_error(BAD_ARGUMENT);
    X509_STORE_CTX_cleanup(ctx);
    ctx->store = store;
    ctx->cert = cert;
    ctx->untrusted = untrusted;
    ctx->param = store->ctx ? *SSL_CTX_get0_param(store->ctx) : store->param;
    return 1;
}

void X509_STORE_CTX_set_verify_cb(X509_STORE_CTX *ctx, X509_STORE_CTX_verify_cb callback) {
    if (ctx) ctx->callback = callback;
}

X509_STORE_CTX_verify_cb X509_STORE_CTX_get_verify_cb(const X509_STORE_CTX *ctx) {
    return ctx ? ctx->callback : NULL;
}

int X509_STORE_CTX_get_error(const X509_STORE_CTX *ctx) {
    return ctx ? ctx->error : X509_V_ERR_UNSPECIFIED;
}

void X509_STORE_CTX_set_error(X509_STORE_CTX *ctx, int error) {
    if (ctx) ctx->error = error;
}

int X509_STORE_CTX_get_error_depth(const X509_STORE_CTX *ctx) { return ctx ? ctx->depth : 0; }
X509 *X509_STORE_CTX_get_current_cert(const X509_STORE_CTX *ctx) {
    return ctx ? sk_X509_value(ctx->chain, ctx->depth) : NULL;
}
X509 *X509_STORE_CTX_get0_current_issuer(const X509_STORE_CTX *ctx) {
    return ctx ? sk_X509_value(ctx->chain, ctx->depth + 1) : NULL;
}
X509 *X509_STORE_CTX_get0_cert(const X509_STORE_CTX *ctx) { return ctx ? ctx->cert : NULL; }
X509_STORE *X509_STORE_CTX_get0_store(const X509_STORE_CTX *ctx) { return ctx ? ctx->store : NULL; }
X509_VERIFY_PARAM *X509_STORE_CTX_get0_param(const X509_STORE_CTX *ctx) { return ctx ? (X509_VERIFY_PARAM *)&ctx->param : NULL; }
STACK_OF(X509) *X509_STORE_CTX_get0_untrusted(const X509_STORE_CTX *ctx) { return ctx ? ctx->untrusted : NULL; }
STACK_OF(X509) *X509_STORE_CTX_get0_chain(const X509_STORE_CTX *ctx) { return ctx ? ctx->chain : NULL; }
STACK_OF(X509) *X509_STORE_CTX_get1_chain(const X509_STORE_CTX *ctx) {
    return X509_chain_up_ref(X509_STORE_CTX_get0_chain(ctx));
}

int SSL_get_ex_data_X509_STORE_CTX_idx(void) { return 0; }
void *X509_STORE_CTX_get_ex_data(const X509_STORE_CTX *ctx, int index) {
    return ctx && index == SSL_get_ex_data_X509_STORE_CTX_idx() ? ctx->ssl : NULL;
}

// Reuse the peer object for each matching DER entry, including the leaf.
// Trust anchors are copied because the native search frees its store on return.
static X509 *path_entry(X509_STORE_CTX *ctx, const bhash_tls13_der_certificate *entry) {
    const unsigned char *der = (const unsigned char *)entry->der;
    if (!der || entry->length <= 0 || entry->length > 65535) return NULL;
    for (int i = -1; i < (ctx->untrusted ? sk_X509_num(ctx->untrusted) : 0); i++) {
        X509 *cert = i < 0 ? ctx->cert : sk_X509_value(ctx->untrusted, i);
        if (cert && cert->length == (size_t)entry->length && !memcmp(cert->der, der, cert->length))
            return X509_up_ref(cert) ? cert : NULL;
    }
    const unsigned char *cursor = der;
    X509 *cert = d2i_X509(NULL, &cursor, (long)entry->length);
    if (cursor == der + entry->length) return cert;
    X509_free(cert);
    return NULL;
}

int verify_path(X509_STORE_CTX *ctx, const struct verification_path *path) {
    if (!ctx || !ctx->cert || (path && (path->count < 0 || path->count > 32 ||
        path->depth < 0 || path->depth >= 32))) return 0;
    ctx->chain = sk_X509_new_null();
    if (!ctx->chain) return 0;
    int count = path ? (int)path->count : 0;
    if (!count) {
        if (!sk_X509_push(ctx->chain, ctx->cert)) return 0;
        X509_up_ref(ctx->cert);
    }
    for (int i = 0; i < count; i++) {
        X509 *cert = path_entry(ctx, &path->entries[i]);
        if (!cert || !sk_X509_push(ctx->chain, cert)) {
            X509_free(cert);
            return 0;
        }
    }
    if (path) ctx->error = (int)path->error;
    if (!ctx->ssl && !ctx->error) {
        if (ctx->param.host[0] && X509_check_host(ctx->cert, ctx->param.host, 0, ctx->param.flags, NULL) != 1)
            ctx->error = X509_V_ERR_HOSTNAME_MISMATCH;
        if (ctx->param.ip_length && X509_check_ip(ctx->cert, ctx->param.ip, ctx->param.ip_length, 0) != 1)
            ctx->error = X509_V_ERR_IP_ADDRESS_MISMATCH;
    }
    ctx->depth = sk_X509_num(ctx->chain) - 1;
    if (ctx->error) {
        int reason = ctx->error;
        if (path && path->depth < sk_X509_num(ctx->chain)) ctx->depth = (int)path->depth;
        if (reason == X509_V_ERR_HOSTNAME_MISMATCH || reason == X509_V_ERR_IP_ADDRESS_MISMATCH)
            ctx->depth = 0;
        if (ctx->callback) ctx->callback(0, ctx);
        if (!ctx->error) ctx->error = reason;
        return 0;
    }
    if (!ctx->callback) return 1;
    for (; ctx->depth >= 0; --ctx->depth) {
        if (!ctx->callback(1, ctx) || ctx->error != X509_V_OK) {
            if (!ctx->error) ctx->error = X509_V_ERR_APPLICATION_VERIFICATION;
            return 0;
        }
    }
    ctx->depth = 0;
    return 1;
}

static int64_t offline_path(uintptr_t context, const void *wire, int64_t length, const void *report) {
    (void)wire;
    (void)length;
    return verify_path((X509_STORE_CTX *)context, report);
}

int X509_verify_cert(X509_STORE_CTX *ctx) {
    if (!ctx || !ctx->store || !ctx->cert || ctx->used || ctx->ssl) return -1;
    ctx->used = 1;
    ctx->param.locked = 1;
    ctx->error = X509_V_ERR_UNSPECIFIED;
    bhash_tls13_der_certificate chain[32], roots[32];
    int count = 1, trusted = 0;
    chain[0] = (bhash_tls13_der_certificate){(uintptr_t)ctx->cert->der, ctx->cert->length};
    for (int i = 0; i < sk_X509_num(ctx->untrusted); i++) {
        X509 *cert = sk_X509_value(ctx->untrusted, i);
        if (cert == ctx->cert) continue;
        if (count == 32) return 0;
        chain[count++] = (bhash_tls13_der_certificate){(uintptr_t)cert->der, cert->length};
    }
    X509_STORE *store = ctx->store;
    for (int i = 0; i < sk_X509_num(store->roots); i++) {
        X509 *cert = sk_X509_value(store->roots, i);
        roots[trusted++] = (bhash_tls13_der_certificate){(uintptr_t)cert->der, cert->length};
    }
    struct crl_sources sources;
    collect_crls(store, &sources);
    uintptr_t request[] = {(uintptr_t)store->file, (uintptr_t)store->directory,
        (uintptr_t)chain, (uintptr_t)count, (uintptr_t)roots, (uintptr_t)trusted,
        ctx->param.verify_flags, (uintptr_t)sources.paths, store->file_count,
        (uintptr_t)sources.lists, store->list_count};
    return (int)bhash_compat_verify_cert((uintptr_t)request, (uintptr_t)offline_path, (uintptr_t)ctx);
}
