/* Translate the x86-64 System V function ABI to the Linux syscall ABI.
 * The kernel return value, including negative errno values, is unchanged.
 */
.text
.globl bhash_linux_syscall
.hidden bhash_linux_syscall
.type bhash_linux_syscall, @function
bhash_linux_syscall:
    mov %rdi, %rax
    mov %rsi, %rdi
    mov %rdx, %rsi
    mov %rcx, %rdx
    mov %r8, %r10
    mov %r9, %r8
    mov 8(%rsp), %r9
    syscall
    ret
.size bhash_linux_syscall, .-bhash_linux_syscall
.section .note.GNU-stack,"",@progbits
