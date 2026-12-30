#include <asm/unistd.h>

.text
.globl _start
.type _start, @function
_start:
#if defined(__aarch64__)
    bl bhash_smoke_main
    b bhash_smoke_exit
#else
    and $-16, %rsp
    call bhash_smoke_main
    mov %eax, %edi
    jmp bhash_smoke_exit
#endif
.size _start, .-_start

.globl bhash_smoke_exit
.type bhash_smoke_exit, @function
bhash_smoke_exit:
#if defined(__aarch64__)
    mov x8, #__NR_exit
    svc #0
    brk #0
#else
    mov $__NR_exit, %eax
    syscall
    ud2
#endif
.size bhash_smoke_exit, .-bhash_smoke_exit
.section .note.GNU-stack,"",@progbits
