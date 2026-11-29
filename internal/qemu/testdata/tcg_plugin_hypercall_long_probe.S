# Controlled long-mode Hyper-V hypercall ABI and VMBus contact probe.
.ifndef sintvector
.set sintvector, 0x90
.endif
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
    jc bad16
    cli
    lgdt gdt_desc
    movl %cr0, %eax
    orl $1, %eax
    movl %eax, %cr0
    ljmpl $8, $protected
bad16:
    movb $0x31, %al
    outb %al, $0xf4
1:  hlt
    jmp 1b
gdt:
    .quad 0
    .quad 0x00cf9a000000ffff
    .quad 0x00cf92000000ffff
    .quad 0x00af9a000000ffff
    .quad 0x00af9a000000ffff  # long-mode selector 0x20
    .quad 0x00cf9a000000ffff  # compatibility selector 0x28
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
    # Identity-map the first 2 MiB with one huge page.
    xorl %eax, %eax
    movl $0xd000, %edi
    movl $5120, %ecx
    rep stosl
    movl $0xe003, 0xd000
    movl $0xf003, 0xe000
    movl $0x83, 0xf000
    movl $0x10003, 0xe018
    movl $0xfee00083, 0x10fb8
    movl %cr4, %eax
    orl $0x20, %eax
    movl %eax, %cr4
    movl $0xd000, %eax
    movl %eax, %cr3
    movl $0xc0000080, %ecx
    rdmsr
    orl $0x100, %eax
    wrmsr
    movl %cr0, %eax
    orl $0x80000000, %eax
    movl %eax, %cr0
    ljmpl $32, $long_mode
.code64
long_mode:
    movw $16, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movq $0x6f00, %rsp
    movl $0, 0x700
    movl $0xdeadbeef, 0x1000
    leaq handler(%rip), %rax
    movw %ax, (0x11000 + sintvector * 16)
    shrq $16, %rax
    movw %ax, (0x11006 + sintvector * 16)
    shrq $16, %rax
    movl %eax, (0x11008 + sintvector * 16)
    movw $32, (0x11002 + sintvector * 16)
    movw $0x8e00, (0x11004 + sintvector * 16)
    lidt idt_desc(%rip)
    movb $0xff, %al
    outb %al, $0x21
    outb %al, $0xa1
    movabsq $0xfee00000, %rbx
    movl $0x1ff, 0xf0(%rbx)
    movl $0, 0x80(%rbx)
    movl $0x40000000, %ecx
    movl $1, %eax
    xorl %edx, %edx
    wrmsr
    movl $0x40000001, %ecx
    movl $0x9001, %eax
    xorl %edx, %edx
    wrmsr
    cmpl $0x9040509c, 0x9000
    jne bad64
    # In x64 the control is RCX and the input is RDX, which must be preserved.
    movq $0x1005d, %rcx
    movq $0x1001, %rdx
    movq $0xdeadbeef, %rax
    movq $0x9000, %rsi
    call *%rsi
    cmpq $18, %rax
    jne bad64
    cmpq $0x1005d, %rcx
    jne bad64
    cmpq $0x1001, %rdx
    jne bad64
    # EFER.LMA remains set while a 32-bit code segment is active. The
    # hypercall must use the x86 convention until we return to 64-bit code.
    pushq $40
    leaq compatibility(%rip), %rax
    pushq %rax
    lretq
.code32
compatibility:
    movl $0x1005d, %eax
    xorl %edx, %edx
    movl $0x1001, %ecx
    xorl %ebx, %ebx
    movl $0x9000, %esi
    call *%esi
    cmpl $18, %eax
    jne bad32
    testl %edx, %edx
    jnz bad32
    ljmpl $32, $return_long
bad32:
    movw $0xf4, %dx
    movb $0x31, %al
    outb %al, %dx
5:  hlt
    jmp 5b
.code64
return_long:
    movl $0x40000083, %ecx
    movl $0x1001, %eax
    xorl %edx, %edx
    wrmsr
    movl $0x40000082, %ecx
    movl $0x2001, %eax
    xorl %edx, %edx
    wrmsr
    movl $0x40000092, %ecx
    movl $(0x20000 + sintvector), %eax
    xorl %edx, %edx
    wrmsr
    movl $0x40000080, %ecx
    movl $1, %eax
    xorl %edx, %edx
    wrmsr
    cmpl $0, 0x1000
    jne bad64
    # Post an actual VMBus contact using a 256-byte input block.
    xorl %eax, %eax
    movq $0x6000, %rdi
    movl $64, %ecx
    rep stosl
    movl $1, 0x6000
    movl $1, 0x6008
    movl $40, 0x600c
    movl $14, 0x6010
    movl $0x30000, 0x6018
    movl $0x3000, 0x6020
    movl $0x4000, 0x6028
    movl $0x5000, 0x6030
    movq $0x5c, %rcx
    movq $0x6000, %rdx
    movq $0xdeadbeef, %rax
    sti
    call *%rsi
    testq %rax, %rax
    jne bad64
    cmpq $0x6000, %rdx
    jne bad64
2:  hlt
    jmp 2b
handler:
    pushq %rax
    pushq %rbx
    pushq %rcx
    pushq %rdx
    pushq %rsi
    pushq %rdi
    cmpl $0, 0x700
    jne offer
    cmpl $15, 0x1210
    jne bad64
    movl $1, 0x700
    movl $0, 0x1200
    movl $0x40000084, %ecx
    xorl %eax, %eax
    xorl %edx, %edx
    wrmsr
    xorl %eax, %eax
    movq $0x6100, %rdi
    movl $64, %ecx
    rep stosl
    movl $1, 0x6100
    movl $1, 0x6108
    movl $8, 0x610c
    movl $3, 0x6110
    movq $0x5c, %rcx
    movq $0x6100, %rdx
    movq $0x9000, %rsi
    call *%rsi
    testq %rax, %rax
    jne bad64
    popq %rdi
    popq %rsi
    popq %rdx
    popq %rcx
    popq %rbx
    popq %rax
    iretq
offer:
    cmpl $1, 0x1210
    jne bad64
    cmpl $0x57164f39, 0x1218
    jne bad64
    cmpl $0x4e789115, 0x121c
    jne bad64
    cmpl $0x2f3855ab, 0x1220
    jne bad64
    cmpl $0x2d42d53b, 0x1224
    jne bad64
    movl $0x40000083, %ecx
    xorl %eax, %eax
    xorl %edx, %edx
    wrmsr
    cmpl $0xdeadbeef, 0x1000
    jne bad64
    movl $0x40000001, %ecx
    xorl %eax, %eax
    xorl %edx, %edx
    wrmsr
    cmpl $0, 0x9000
    jne bad64
    movw $0xf4, %dx
    movb $0x30, %al
    outb %al, %dx
4:  hlt
    jmp 4b
bad64:
    movw $0xf4, %dx
    movb $0x31, %al
    outb %al, %dx
3:  hlt
    jmp 3b
idt_desc:
    .word 4095
    .quad 0x11000
.org 2048
