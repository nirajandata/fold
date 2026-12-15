.global _start
.extern shared
.extern verify_shared
.comm shared,8,8

.section .text
_start:
    movq $42, shared(%rip)
    call verify_shared
    ud2
