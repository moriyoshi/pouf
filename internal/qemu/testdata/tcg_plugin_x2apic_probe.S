# Synthetic x86-64 x2APIC experiment. The plugin injects vectors 0x51 and,
# optionally, 0x61. Its controlled trampoline preserves registers and flags,
# acknowledges 0x51 only if no higher vector is in service, then returns to
# the interrupt entry selected by QEMU. This is not a general VM frontend.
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
    movl $5120, %ecx
    rep stosl
    movl $0xe003, 0xd000
    movl $0xf003, 0xe000
    movl $0x83, 0xf000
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
    movl $0, 0x700
    movl $0, 0x704
    movl $0, 0x708
    leaq nmi_handler(%rip), %rax
    movw %ax, (0x11000 + 2 * 16)
    shrq $16, %rax
    movw %ax, (0x11006 + 2 * 16)
    shrq $16, %rax
    movl %eax, (0x11008 + 2 * 16)
    movw $24, (0x11002 + 2 * 16)
    movw $0x8e00, (0x11004 + 2 * 16)
    leaq handler(%rip), %rax
    movw %ax, (0x11000 + 0x51 * 16)
    shrq $16, %rax
    movw %ax, (0x11006 + 0x51 * 16)
    shrq $16, %rax
    movl %eax, (0x11008 + 0x51 * 16)
    movw $24, (0x11002 + 0x51 * 16)
    movw $0x8e00, (0x11004 + 0x51 * 16)
    leaq high_handler(%rip), %rax
    movw %ax, (0x11000 + 0x61 * 16)
    shrq $16, %rax
    movw %ax, (0x11006 + 0x61 * 16)
    shrq $16, %rax
    movl %eax, (0x11008 + 0x61 * 16)
    movw $24, (0x11002 + 0x61 * 16)
    movw $0x8e00, (0x11004 + 0x61 * 16)
    lidt idt_desc(%rip)
    movb $0xff, %al
    outb %al, $0x21
    outb %al, $0xa1
    movl $0x1b, %ecx
    rdmsr
    orl $0xc00, %eax
    wrmsr
    movl $0x80f, %ecx
    movl $0x1ff, %eax
    xorl %edx, %edx
    wrmsr
    movl $0x808, %ecx
    xorl %eax, %eax
    wrmsr
    movl $0x11223344, %eax
    movl $0x22334455, %ecx
    movl $0x33445566, %edx
    stc
    sti
    .byte 0x0f, 0x1f, 0x46, 0x5a
1:  cmpl $1, 0x700
    jb 1b
    stc
    .byte 0x0f, 0x1f, 0x46, 0x5a
2:  hlt
    jmp 2b
handler:
    jnc bad64
    cmpl $0x11223344, %eax
    jne bad64
    cmpl $0x22334455, %ecx
    jne bad64
    cmpl $0x33445566, %edx
    jne bad64
    incl 0x700
    cmpl $2, 0x700
    je success
    iretq
high_handler:
    pushq %rax
    pushq %rcx
    pushq %rdx
    movl $0x813, %ecx
    rdmsr
    testl $2, %eax
    jz bad64
    .byte 0x0f, 0x1f, 0x46, 0x5c
    movl $0x80b, %ecx
    xorl %eax, %eax
    xorl %edx, %edx
    wrmsr
    popq %rdx
    popq %rcx
    popq %rax
    iretq
nmi_handler:
    incl 0x704
    .byte 0x0f, 0x1f, 0x46, 0x5e
    iretq
success:
    cmpl $0, 0x708
    je 5f
    cmpl $2, 0x704
    jne bad64
5:
    movw $0xf4, %dx
    movb $0x32, %al
    outb %al, %dx
3:  hlt
    jmp 3b
bad64:
    movw $0xf4, %dx
    movb $0x31, %al
    outb %al, %dx
4:  hlt
    jmp 4b
idt_desc:
    .word 4095
    .quad 0x11000
.org 0x600
trampoline:
    .incbin "tcg_plugin_x2apic_trampoline.bin"
.org 2048
