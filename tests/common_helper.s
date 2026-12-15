.global verify_shared
.extern shared
.comm shared,8,8

.section .text
verify_shared:
    cmpq $42, shared(%rip)
    jne failure
    mov $60, %rax
    xor %rdi, %rdi
    syscall
failure:
    mov $60, %rax
    mov $1, %rdi
    syscall
