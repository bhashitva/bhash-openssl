#include "internal.h"
#include <openssl/rand.h>

// Each request goes directly to the OS. Neither API keeps a local generator
// or a pool of bytes that could be shared across public and private calls.
static int random_bytes(unsigned char *buf, int num) {
    if (!buf || num < 0) return compat_error(BAD_ARGUMENT);
    if (num == 0) return 1;
    if (!bhash_compat_random((uintptr_t)buf, num)) return compat_error(BAD_RANDOM);
    return 1;
}

int RAND_bytes(unsigned char *buf, int num) {
    return random_bytes(buf, num);
}

int RAND_priv_bytes(unsigned char *buf, int num) {
    return random_bytes(buf, num);
}
