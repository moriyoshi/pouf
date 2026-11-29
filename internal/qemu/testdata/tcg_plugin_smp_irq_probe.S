# Two-vCPU xAPIC diagnostic: the BSP starts APIC ID 1 and repeatedly executes
# a plugin marker; the AP halts between two fixed-vector interrupts.
.code16
.section .text
.global _start
_start:
    cli
    cld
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
    movb $0, 0x501
    movw $ap_start, %si
    movw $0x9000, %di
    movw $(ap_end-ap_start), %cx
    rep movsb
    movl $0x1ff, %eax
    movl $0xfee000f0, %edi
    movl %eax, (%edi)
    movl $0xfee00310, %edi
    movl $0x01000000, %eax
    movl %eax, (%edi)
    movl $0xfee00300, %edi
    movl $0xc500, %eax
    movl %eax, (%edi)
    call delay
    movl $0x8500, %eax
    movl %eax, (%edi)
    call delay
    movl $0x609, %eax
    movl %eax, (%edi)
    call delay
    movl $0x609, %eax
    movl %eax, (%edi)
wait_ap:
    cmpb $1, 0x500
    jne wait_ap
poll:
    .byte 0x0f, 0x1f, 0x46, 0x5a
    jmp poll
delay:
    movl $0x20000, %ecx
1:  pause
    loop 1b
    ret
handler:
    incb 0x501
    cmpb $2, 0x501
    je done
    iret
done:
    movw $0xf4, %dx
    movb $0x2d, %al
    outb %al, %dx
2:  hlt
    jmp 2b
ap_start:
    cli
    xorw %ax, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movw $0x7800, %sp
    movl $0x1ff, %eax
    movl $0xfee000f0, %edi
    movl %eax, (%edi)
    xorl %eax, %eax
    movl $0xfee00080, %edi
    movl %eax, (%edi)
    sti
    movb $1, 0x500
3:  hlt
    jmp 3b
ap_end:
.org 510
.word 0xaa55
