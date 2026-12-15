.global read_value
.global shared_value

.section .text
read_value:
    mov shared_value@GOTPCREL(%rip), %rax
    mov (%rax), %rax
    ret

.section .data
shared_value:
    .quad 42
