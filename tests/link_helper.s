.global check_scratch
.global scratch
.extern archive_exit

.section .text
check_scratch:
    cmpq $42, scratch(%rip)
    jne failure
    call archive_exit
    ud2
failure:
    mov $60, %rax
    mov $1, %rdi
    syscall

.section .bss
.balign 8
scratch:
    .zero 8
