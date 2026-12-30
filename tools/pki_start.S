#include <asm/unistd.h>

.text
.globl _start
.type _start, @function
_start:
#if defined(__aarch64__)
    ldr x0, [sp]
    add x1, sp, #8
    bl bhash_cli_main
    mov x8, #__NR_exit
    svc #0
    brk #0
#else
    mov (%rsp), %rdi
    lea 8(%rsp), %rsi
    and $-16, %rsp
    call bhash_cli_main
    mov %eax, %edi
    mov $__NR_exit, %eax
    syscall
    ud2
#endif
.size _start, .-_start
.section .note.GNU-stack,"",@progbits
