/* Translate the native function ABI to the Linux syscall ABI.
 * The kernel return value, including negative errno values, is unchanged.
 */
.text
.globl bhash_linux_syscall
.hidden bhash_linux_syscall
.type bhash_linux_syscall, @function
bhash_linux_syscall:
#if defined(__aarch64__)
    mov x8, x0
    mov x0, x1
    mov x1, x2
    mov x2, x3
    mov x3, x4
    mov x4, x5
    mov x5, x6
    svc #0
#else
    mov %rdi, %rax
    mov %rsi, %rdi
    mov %rdx, %rsi
    mov %rcx, %rdx
    mov %r8, %r10
    mov %r9, %r8
    mov 8(%rsp), %r9
    syscall
#endif
    ret
.size bhash_linux_syscall, .-bhash_linux_syscall
.section .note.GNU-stack,"",@progbits
