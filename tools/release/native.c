#include <bhashopenssl.h>
#include <stdio.h>
#include <string.h>

int main(void) {
    const unsigned char message[] = "BhashOpenSSL";
    unsigned char result[sizeof(message)];
    bhash_bio bio = bhash_bio_new();
    if (!bio) return 1;
    int ok = bhash_bio_write(bio, (uintptr_t)message, sizeof(message)) == sizeof(message) &&
             bhash_bio_read(bio, (uintptr_t)result, sizeof(result)) == sizeof(result) &&
             memcmp(message, result, sizeof(message)) == 0;
    bhash_bio_free(bio);
    if (!ok) return 1;
    puts("Native BIO passed");
    return 0;
}
