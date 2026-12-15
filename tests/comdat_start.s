.global _start
.extern choose

.section .text
_start:
    call choose
    mov %rax, %rdi
    mov $60, %rax
    syscall
