.global archive_exit
.global secondary_entry

.section .text
archive_exit:
    mov $60, %rax
    xor %rdi, %rdi
    syscall
secondary_entry:
    mov $60, %rax
    mov $23, %rdi
    syscall
