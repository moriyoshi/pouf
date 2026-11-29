# Controlled single-vCPU idle callback probe. The marker arms the plugin; the
# guest then waits for a fixed interrupt while all legacy PIC lines are masked.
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
    movb $0xff, %al
    outb %al, $0x21
    outb %al, $0xa1
    movw $handler, (0x51 * 4)
    movw $0, (0x51 * 4 + 2)
    movb $0, 0x500
    movl $0x1ff, %eax
    movl $0xfee000f0, %edi
    movl %eax, (%edi)
    xorl %eax, %eax
    movl $0xfee00080, %edi
    movl %eax, (%edi)
    sti
    .byte 0x0f, 0x1f, 0x46, 0x5a
1:  hlt
    jmp 1b
handler:
    incb 0x500
    xorl %eax, %eax
    movl $0xfee000b0, %edi
    movl %eax, (%edi)
    cmpb $2, 0x500
    je success
    iret
success:
    movw $0xf4, %dx
    movb $0x2e, %al
    outb %al, %dx
2:  hlt
    jmp 2b
.org 510
.word 0xaa55
