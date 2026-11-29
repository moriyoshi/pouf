# 64-bit Hyper-V hypercall through high supervisor aliases of one page.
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
    movw $0x0202, %ax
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
    .quad 0x00affa000000ffff
    .quad 0x00cff2000000ffff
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
    xorl %eax, %eax
    movl $0xd000, %edi
    movl $3072, %ecx
    rep stosl
    movl $0xe007, 0xd000
    movl $0xe007, 0xd800 # alias in the canonical high half
    movl $0xf007, 0xe000
    movl $0x87, 0xf000
    movl $0x87, 0xf008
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
    ljmpl $24, $long_mode
.code64
long_mode:
    movw $16, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movq $0x6f00, %rsp
    # Configure the Hyper-V hypercall page and add an alias-sensitive
    # continuation after its VMCALL. The test writes only disposable RAM.
    movl $0x40000000, %ecx
    movl $1, %eax
    xorl %edx, %edx
    wrmsr
    movl $0x40000001, %ecx
    movl $0x5001, %eax
    xorl %edx, %edx
    wrmsr
    movl $0x00058d48, 0x5009
    movl $0xc3000000, 0x500d
    movl $0x1005d, %ecx
    movl $0x1001, %edx
    # Run the two virtual aliases in supervisor long mode.
user_mode:
    movabsq $0xffff800000005000, %rsi
    .ifdef markerless
    leaq 6(%rsi), %rdi
    call *%rdi
    .else
    call *%rsi
    .endif
    leaq 16(%rsi), %rdi
    cmpq %rdi, %rax
    jne bad64
    movabsq $0xffff800000205000, %rsi
    .ifdef markerless
    leaq 6(%rsi), %rdi
    call *%rdi
    .else
    call *%rsi
    .endif
    leaq 16(%rsi), %rdi
    cmpq %rdi, %rax
    jne bad64
    movw $0xf4, %dx
    movb $0x30, %al
    outb %al, %dx
2:  hlt
    jmp 2b
bad64:
    movw $0xf4, %dx
    movb $0x31, %al
    outb %al, %dx
3:  hlt
    jmp 3b
cpuid_code:
    movl $0x40000000, %eax
    cpuid
    leaq 0(%rip), %rax
cpuid_after:
    ret
cpuid_end:
.org 1536
