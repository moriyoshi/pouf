# Synthetic 32-bit protected-mode guest for the controlled hypercall page probe.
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
    sti
    movw $0x7e00, %bx
    movw $0x0203, %ax
    movw $2, %cx
    xorw %dx, %dx
    int $0x13
    jc boot_bad
    cli
    lgdt gdt_desc
    movl %cr0, %eax
    orl $1, %eax
    movl %eax, %cr0
    ljmpl $8, $protected
boot_bad:
    movb $0x2f, %al
    outb %al, $0xf4
1:  hlt
    jmp 1b
gdt:
    .quad 0
    .quad 0x00cf9a000000ffff
    .quad 0x00cf92000000ffff
    .quad 0x00cffa000000ffff
    .quad 0x00cff2000000ffff
    .quad 0x0000890068000067
gdt_desc:
    .word gdt_desc-gdt-1
    .long gdt
.org 510
.word 0xaa55
.code32
protected:
    movw $16, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movl $0x6f00, %esp
    cld
    movl $0, 0x700
    xorl %eax, %eax
    movl $0x1000, %edi
    movl $0x1480, %ecx
    rep stosl
    movl $0x7000, %edi
    movl $512, %ecx
    rep stosl
    movl $handler, %eax
    movw %ax, 0x7480
    shrl $16, %eax
    movw %ax, 0x7486
    movw $8, 0x7482
    movw $0x8e00, 0x7484
    lidt idt_desc
    movb $0xff, %al
    outb %al, $0x21
    outb %al, $0xa1
    movl $0x1ff, 0xfee000f0
    movl $0, 0xfee00080
    # Check architectural hypervisor discovery and the partition's Hv#1 leaves.
    movl $1, %eax
    cpuid
    testl $0x80000000, %ecx
    jz bad
    movl $0x40000000, %eax
    cpuid
    cmpl $0x40000005, %eax
    jne bad
    cmpl $0x7263694d, %ebx
    jne bad
    cmpl $0x666f736f, %ecx
    jne bad
    cmpl $0x76482074, %edx
    jne bad
    movl $0x40000001, %eax
    cpuid
    cmpl $0x31237648, %eax
    jne bad
    movl $0x40000003, %eax
    cpuid
    cmpl $0x66, %eax
    jne bad
    cmpl $0x30, %ebx
    jne bad
    movl $0x40000005, %eax
    cpuid
    cmpl $1, %eax
    jne bad
    movl $0x400000ff, %eax
    cpuid
    orl %ebx, %eax
    orl %ecx, %eax
    orl %edx, %eax
    jnz bad
    movl $0x40000002, %ecx
    rdmsr
    orl %edx, %eax
    jnz bad
    movl $0x40000081, %ecx
    rdmsr
    cmpl $1, %eax
    jne bad
    testl %edx, %edx
    jnz bad
    movl $0x40000020, %ecx
    rdmsr
    movl %eax, %esi
    rdmsr
    cmpl %esi, %eax
    jbe bad
    movl $0xdeadbeef, 0x1000
    movl $0xa1b2c3d4, 0x9000
    movl $0x1a2b3c4d, 0xb000
    movl $0x40000000, %ecx
    movl $1, %eax
    xorl %edx, %edx
    wrmsr
    movl $0x40000001, %ecx
    movl $0x9001, %eax
    xorl %edx, %edx
    wrmsr
    cmpl $0x9040509c, 0x9000
    jne bad
    movl $0x40000001, %ecx
    rdmsr
    cmpl $0x9001, %eax
    jne bad
    testl %edx, %edx
    jnz bad
.if usercheck
    # Install a TSS and exception gates, then try the hypercall page at CPL3.
    xorl %eax, %eax
    movl $0x6800, %edi
    movl $26, %ecx
    rep stosl
    movl $0x6e00, 0x6804
    movw $0x10, 0x6808
    movw $104, 0x6866
    movw $0x28, %ax
    ltr %ax
    movl $rejected, %eax
    movw %ax, 0x7030
    movw %ax, 0x7068
    shrl $16, %eax
    movw %ax, 0x7036
    movw %ax, 0x706e
    movw $8, 0x7032
    movw $8, 0x706a
    movw $0x8e00, 0x7034
    movw $0x8e00, 0x706c
    pushl $0x23
    pushl $0x6c00
    pushfl
    pushl $0x1b
    pushl $user_vmcall
    iret
user_vmcall:
    movl $0x5c, %eax
    xorl %edx, %edx
    movl $0x6000, %ecx
    xorl %ebx, %ebx
    movl $0x9000, %esi
    call *%esi
    ud2
rejected:
    movw $0xf4, %dx
    movb $0x32, %al
    outb %al, %dx
5:  hlt
    jmp 5b
.set handler, rejected
.set bad, rejected
.else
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
    movl $0x40000092, %ecx
    rdmsr
    cmpl $0x20090, %eax
    jne bad
    testl %edx, %edx
    jnz bad
    movl $0x40000083, %ecx
    rdmsr
    cmpl $0x1001, %eax
    jne bad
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
    # Reject reserved high bits in control (EDX:EAX), then in the fast
    # SignalEvent parameter (EBX:ECX), while returning the full EDX:EAX result.
    movl $0x9000, %esi
    movl $0x5c, %eax
    movl $1, %edx
    movl $0x6000, %ecx
    xorl %ebx, %ebx
    call *%esi
    cmpl $3, %eax
    jne bad
    testl %edx, %edx
    jnz bad
    cmpl $0x6000, %ecx
    jne bad
    movl $0x1005d, %eax
    xorl %edx, %edx
    xorl %ecx, %ecx
    movl $0x10000, %ebx
    call *%esi
    cmpl $3, %eax
    jne bad
    testl %edx, %edx
    jnz bad
    cmpl $0x10000, %ebx
    jne bad
    movl $0x5c, %eax
    xorl %edx, %edx
    movl $0x6000, %ecx
    xorl %ebx, %ebx
    sti
    call *%esi
    testl %eax, %eax
    jnz bad
2:  hlt
    jmp 2b
handler:
    cmpl $0, 0x700
    jne offer
    cmpl $15, 0x1210
    jne bad
    movl $1, 0x700
    movl $0, 0x1200
    movl $0x40000084, %ecx
    xorl %eax, %eax
    xorl %edx, %edx
    wrmsr
    movl $0x40000001, %ecx
    movl $0xb001, %eax
    xorl %edx, %edx
    wrmsr
    cmpl $0xa1b2c3d4, 0x9000
    jne bad
    cmpl $0x9040509c, 0xb000
    jne bad
    movl $0x6100, %edi
    movl $64, %ecx
    xorl %eax, %eax
    rep stosl
    movl $1, 0x6100
    movl $1, 0x6108
    movl $8, 0x610c
    movl $3, 0x6110
    movl $0x5c, %eax
    xorl %edx, %edx
    movl $0x6100, %ecx
    xorl %ebx, %ebx
    movl $0xb000, %esi
    call *%esi
    testl %eax, %eax
    jnz bad
    iret
offer:
    cmpl $1, 0x1210
    jne bad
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
    movl $0x40000001, %ecx
    xorl %eax, %eax
    xorl %edx, %edx
    wrmsr
    cmpl $0x1a2b3c4d, 0xb000
    jne bad
    movw $0xf4, %dx
    movb $0x30, %al
    outb %al, %dx
3:  hlt
    jmp 3b
bad:
    movw $0xf4, %dx
    movb $0x31, %al
    outb %al, %dx
4:  hlt
    jmp 4b
.endif
idt_desc:
    .word 2047
    .long 0x7000
.org 2048
