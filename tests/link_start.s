.global _start
.extern check_scratch
.extern scratch

.section .text
_start:
    movq $42, scratch(%rip)
    mov $1, %rax
    mov $1, %rdi
    lea message(%rip), %rsi
    mov $6, %rdx
    syscall
    call check_scratch
    ud2

.section .rodata
message:
    .ascii "hello\n"
