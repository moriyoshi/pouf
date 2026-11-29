# Synthetic VMBus contact via intercepted WRMSR/VMCALL instructions. The
# guest configures SynIC and submits two different guest-owned buffers.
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
    movw $handler, (0x90 * 4)
    movw $0, (0x90 * 4 + 2)
    movb $0, 0x700
    movl $0x1ff, %eax
    movl $0xfee000f0, %edi
    movl %eax, (%edi)
    xorl %eax, %eax
    movl $0xfee00080, %edi
    movl %eax, (%edi)
    movw $0x1000, %di
    movw $0x5200, %cx
    rep stosb
    movl $0xdeadbeef, 0x1000
    movl $0x40000083, %ecx
    movl $0x1001, %eax
    xorl %edx, %edx
    wrmsr
    movl $0x40000082, %ecx
    movl $0x2001, %eax
    xorl %edx, %edx
    wrmsr
    movl $0x40000092, %ecx
    movl $0x20090, %eax
    xorl %edx, %edx
    wrmsr
    movl $0x40000080, %ecx
    movl $1, %eax
    xorl %edx, %edx
    wrmsr
    cmpl $0, 0x1000
    jne bad
    movl $1, 0x6000
    movl $1, 0x6008
    movl $40, 0x600c
    movl $14, 0x6010
    movl $0x30000, 0x6018
    movl $0x3000, 0x6020
    movl $0x4000, 0x6028
    movl $0x5000, 0x6030
    movl $0x5c, %ecx
    movl $0x6000, %edx
    movl $0xdeadbeef, %eax
    sti
    nop
    .byte 0x0f, 0x01, 0xc1
    testl %eax, %eax
    jnz bad
1:  hlt
    jmp 1b
handler:
    cmpb $0, 0x700
    jne offer
    cmpl $15, 0x1210
    jne bad
    movb $1, 0x700
    movl $0, 0x1200
    movl $0x40000084, %ecx
    xorl %eax, %eax
    xorl %edx, %edx
    wrmsr
    movw $0x6100, %di
    movw $0x100, %cx
    xorw %ax, %ax
    rep stosb
    movl $1, 0x6100
    movl $1, 0x6108
    movl $8, 0x610c
    movl $3, 0x6110
    movl $0x5c, %ecx
    movl $0x6100, %edx
    movl $0xdeadbeef, %eax
    .byte 0x0f, 0x01, 0xc1
    testl %eax, %eax
    jnz bad
    iret
offer:
    cmpl $1, 0x1210
    jne bad
    # Verify the heartbeat interface GUID in the offer.
    cmpl $0x57164f39, 0x1218
    jne bad
    cmpl $0x4e789115, 0x121c
    jne bad
    cmpl $0x2f3855ab, 0x1220
    jne bad
    cmpl $0x2d42d53b, 0x1224
    jne bad
    movl $0x40000083, %ecx
    xorl %eax, %eax
    xorl %edx, %edx
    wrmsr
    cmpl $0xdeadbeef, 0x1000
    jne bad
    movw $0xf4, %dx
    movb $0x2e, %al
    outb %al, %dx
2:  hlt
    jmp 2b
bad:
    movw $0xf4, %dx
    movb $0x2f, %al
    outb %al, %dx
3:  hlt
    jmp 3b
.org 510
.word 0xaa55
