.text
.globl _start
.type _start, @function
_start:
    and $-16, %rsp
    call bhash_smoke_main
    mov %eax, %edi
    jmp bhash_smoke_exit
.size _start, .-_start

.globl bhash_smoke_exit
.type bhash_smoke_exit, @function
bhash_smoke_exit:
    mov $60, %eax
    syscall
    ud2
.size bhash_smoke_exit, .-bhash_smoke_exit
.section .note.GNU-stack,"",@progbits
