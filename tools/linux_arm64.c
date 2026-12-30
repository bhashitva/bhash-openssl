// Bhash uses the existing Linux x86-64 call numbers as its internal ABI.
// Translate them before entering the native syscall boundary, so test hooks
// observe the same numbers and arguments that the kernel will receive.
#include <asm/fcntl.h>
#include <asm/stat.h>
#include <asm/unistd.h>
#include <linux/time_types.h>
#include <stdint.h>

extern int64_t bhash_linux_syscall(int64_t number, int64_t a, int64_t b, int64_t c,
                                  int64_t d, int64_t e, int64_t f);

static int64_t file_status(int64_t fd, int64_t address) {
    struct stat status;
    int64_t result = bhash_linux_syscall(__NR_fstat, fd, (uintptr_t)&status, 0, 0, 0, 0);
    if (result == 0) {
        // The CA and trust-store readers consume only mode and owner.
        unsigned char *out = (unsigned char *)(uintptr_t)address;
        __builtin_memcpy(out + 0x18, &status.st_mode, sizeof(status.st_mode));
        __builtin_memcpy(out + 0x1c, &status.st_uid, sizeof(status.st_uid));
    }
    return result;
}

static int64_t poll_files(int64_t files, int64_t count, int64_t milliseconds) {
    struct __kernel_timespec timeout;
    timeout.tv_sec = milliseconds / 1000;
    timeout.tv_nsec = (milliseconds % 1000) * 1000000;
    return bhash_linux_syscall(__NR_ppoll, files, count, milliseconds < 0 ? 0 : (uintptr_t)&timeout, 0, 0, 0);
}

static int64_t open_flags(int64_t flags) {
    // O_DIRECTORY and O_NOFOLLOW use different bits on arm64.
    enum { X86_DIRECTORY = 0x10000, X86_NOFOLLOW = 0x20000 };
    int64_t native = flags & ~(X86_DIRECTORY | X86_NOFOLLOW);
    if (flags & X86_DIRECTORY) native |= O_DIRECTORY;
    if (flags & X86_NOFOLLOW) native |= O_NOFOLLOW;
    return native;
}

int64_t bhash_linux_arm64(int64_t number, int64_t a, int64_t b, int64_t c, int64_t d, int64_t e, int64_t f) {
    switch (number) {
        case 0: number = __NR_read; break;
        case 1: number = __NR_write; break;
        case 3: number = __NR_close; break;
        case 5: return file_status(a, b);
        case 7: return poll_files(a, b, c);
        case 9: number = __NR_mmap; break;
        case 11: number = __NR_munmap; break;
        case 16: number = __NR_ioctl; break;
        case 41: number = __NR_socket; break;
        case 42: number = __NR_connect; break;
        case 44: number = __NR_sendto; break;
        case 45: number = __NR_recvfrom; break;
        case 49: number = __NR_bind; break;
        case 50: number = __NR_listen; break;
        case 51: number = __NR_getsockname; break;
        case 52: number = __NR_getpeername; break;
        case 54: number = __NR_setsockopt; break;
        case 55: number = __NR_getsockopt; break;
        case 72: number = __NR_fcntl; break;
        case 73: number = __NR_flock; break;
        case 74: number = __NR_fsync; break;
        case 107: number = __NR_geteuid; break;
        case 228: number = __NR_clock_gettime; break;
        case 232: number = __NR_epoll_pwait; break; // NULL signal mask
        case 233: number = __NR_epoll_ctl; break;
        case 257: number = __NR_openat; c = open_flags(c); break;
        case 258: number = __NR_mkdirat; break;
        case 262: number = __NR_newfstatat; break;
        case 263: number = __NR_unlinkat; break;
        case 264: number = __NR_renameat2; e = 0; break;
        case 288: number = __NR_accept4; break;
        case 291: number = __NR_epoll_create1; break;
        case 318: number = __NR_getrandom; break;
        default: return -38; // ENOSYS
    }
    return bhash_linux_syscall(number, a, b, c, d, e, f);
}
