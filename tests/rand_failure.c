// This executable links the unmodified library code with a test-only OS boundary.
#include <openssl/err.h>
#include <openssl/rand.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(test) do { if (!(test)) { \
    fprintf(stderr, "RAND entropy fixture failed at line %d: %s\n", __LINE__, #test); \
    exit(1); \
} } while (0)

static unsigned char buffer[34];
static int calls, fail;

#ifdef _WIN32
static int32_t fake_random(void *algorithm, unsigned char *dest, uint32_t length, uint32_t flags) {
    CHECK(!algorithm && dest == buffer + 1 && length == 32 && flags == 2);
    ++calls;
    memset(dest, 0x57, fail ? 7 : length);
    return fail ? -1 : 0;
}

// LLVM's Windows backend imports BCryptGenRandom through this IAT entry.
int32_t (*__imp_BCryptGenRandom)(void *, unsigned char *, uint32_t, uint32_t) = fake_random;
#else
#include <sys/syscall.h>

int64_t bhash_linux_syscall(int64_t number, int64_t address, int64_t length, int64_t flags,
                            int64_t d, int64_t e, int64_t f) {
    CHECK(number == SYS_getrandom && flags == 0 && d == 0 && e == 0 && f == 0);
    unsigned char *dest = (unsigned char *)(uintptr_t)address;
    ++calls;
    if (calls == 1) {
        CHECK(dest == buffer + 1 && length == 32);
        return -4; // EINTR
    }
    if (calls == 2) {
        CHECK(dest == buffer + 1 && length == 32);
        memset(dest, 0x57, 7);
        return 7;
    }
    CHECK(calls == 3 && dest == buffer + 8 && length == 25);
    if (fail) return -5;
    memset(dest, 0x57, 25);
    return 25;
}
#endif

static void exercise(int (*fill)(unsigned char *, int)) {
    calls = 0;
    fail = 1;
    memset(buffer, 0xa5, sizeof(buffer));
    ERR_clear_error();
    CHECK(fill(buffer + 1, 0) == 1 && calls == 0);
    CHECK(fill(buffer + 1, 32) == 0);
    CHECK(buffer[0] == 0xa5 && buffer[33] == 0xa5);
    for (int i = 1; i <= 32; ++i) CHECK(buffer[i] == 0);
    unsigned long error = ERR_get_error();
    CHECK(error && ERR_reason_error_string(error) && !ERR_peek_error());
    calls = 0;
    fail = 0;
    CHECK(fill(buffer + 1, 32) == 1 && !ERR_peek_error());
    for (int i = 1; i <= 32; ++i) CHECK(buffer[i] == 0x57);
    CHECK(buffer[0] == 0xa5 && buffer[33] == 0xa5);
}

int main(void) {
    exercise(RAND_bytes);
    exercise(RAND_priv_bytes);
    puts("RAND entropy failure and recovery passed");
    return 0;
}
