# Synthetic real-mode guest for the QEMU plugin/APIC interrupt experiment.
# self_ipi=1 sends and acknowledges its own interrupts (control); self_ipi=0
# uses two plugin markers and deliberately never acknowledges the interrupts.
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
    movw $high_handler, (0x61 * 4)
    movw $0, (0x61 * 4 + 2)
    movb $0, 0x500
    movl $0x1ff, %eax
    movl $0xfee000f0, %edi
    movl %eax, (%edi)
    xorl %eax, %eax
    movl $0xfee00080, %edi
    movl %eax, (%edi)
    sti
    nop
.if self_ipi
    movl $0x40051, %eax
    movl $0xfee00300, %edi
    movl %eax, (%edi)
.else
    .byte 0x0f, 0x1f, 0x46, 0x5a
.endif
1:  cmpb $1, 0x500
    jb 1b
.if self_ipi
    movl $0x40051, %eax
    movl $0xfee00300, %edi
    movl %eax, (%edi)
.else
    .byte 0x0f, 0x1f, 0x46, 0x5a
.endif
2:  hlt
    jmp 2b
handler:
    incb 0x500
.if self_ipi
    xorl %eax, %eax
    movl $0xfee000b0, %edi
    movl %eax, (%edi)
.endif
    cmpb $2, 0x500
    je success
    iret
success:
    movw $0xf4, %dx
    movb $0x2b, %al
    outb %al, %dx
3:  hlt
    jmp 3b
high_handler:
    pushl %eax
    pushl %edi
    movl $0xfee00130, %edi
    movl (%edi), %eax
    testl $2, %eax
    jz bad_priority
    xorl %eax, %eax
    movl $0xfee000b0, %edi
    movl %eax, (%edi)
    popl %edi
    popl %eax
    iret
bad_priority:
    movw $0xf4, %dx
    movb $0x2c, %al
    outb %al, %dx
4:  hlt
    jmp 4b
.org 510
.word 0xaa55
