.global check_scratch
.global scratch

.section .text
check_scratch:
    cmpq $42, scratch(%rip)
    jne failure
    mov $60, %rax
    xor %rdi, %rdi
    syscall
failure:
    mov $60, %rax
    mov $1, %rdi
    syscall

.section .bss
.balign 8
scratch:
    .zero 8
