# Real-mode negative control for the test-only hypercall page.
.code16
.section .text
.global _start
_start:
    cli
    xorw %ax, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movw $0x7b00, %sp
    movw $rejected, (6 * 4)
    movw $0, (6 * 4 + 2)
    movw $rejected, (13 * 4)
    movw $0, (13 * 4 + 2)
    movl $0x40000000, %ecx
    movl $1, %eax
    xorl %edx, %edx
    wrmsr
    movl $0x40000001, %ecx
    movl $0x9001, %eax
    xorl %edx, %edx
    wrmsr
    movl $0x5c, %eax
    xorl %edx, %edx
    movl $0x6000, %ecx
    xorl %ebx, %ebx
    movw $0x9000, %si
    call *%si
    ud2
rejected:
    movw $0xf4, %dx
    movb $0x32, %al
    outb %al, %dx
1:  hlt
    jmp 1b
.org 510
.word 0xaa55
