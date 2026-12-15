.global _start
.extern read_value

.section .text
_start:
    call read_value
    mov %rax, %rdi
    mov $60, %rax
    syscall
