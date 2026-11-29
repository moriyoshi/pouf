/* SPDX-License-Identifier: MIT
 * BIOS-booted x86 CPU probe. GNU as --32, ld -m elf_i386 -Ttext 0x7c00.
 * Sector 1 loads sectors 2..16; no guest kernel or host-file injection.
 */
.section .text
.code16
.global _start
_start:
    cli
    xorw %ax, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movw $0x7c00, %sp
    sti
    movw $0x7e00, %bx
    movw $0x020f, %ax
    movw $0x0002, %cx
    xorb %dh, %dh
    int $0x13
    jc boot_fail
    cli
    lgdt gdt_desc
    movl %cr0, %eax
    orl $1, %eax
    movl %eax, %cr0
    ljmpl $8, $protected
boot_fail:
    movb $'B', %al
    outb %al, $0xe9
    movb $0x11, %al
    outb %al, $0xf4
    hlt
gdt:
    .quad 0
    .quad 0x00cf9a000000ffff
    .quad 0x00cf92000000ffff
    .quad 0x00af9a000000ffff
gdt_desc:
    .word gdt_desc-gdt-1
    .long gdt
.org 504
probe_mode:
    .byte 0
.org 510
.word 0xaa55

.code32
protected:
    movw $16, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movl $0x7000, %esp
    cld
    xorl %eax, %eax
    movl $0x1000, %edi
    movl $4096, %ecx
    rep stosl
    movl $0x2003, 0x1000
    movl $0x3003, 0x2000
    movl $0x83, 0x3000
    movl $0x4003, 0x2018
    movl $0xfee00083, 0x4fb8
    movl %cr4, %eax
    orl $0x20, %eax
    movl %eax, %cr4
    movl $0x1000, %eax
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
.macro fault_begin vector, resume
    movb $0, fault_seen(%rip)
    movb $\vector, expected_fault(%rip)
    leaq \resume(%rip), %rax
    movq %rax, resume_address(%rip)
.endm
.macro fault_end
    cmpb $1, fault_seen(%rip)
    jne fail
    movb $0, expected_fault(%rip)
.endm

long_mode:
    /* IDT entries for #UD and #GP, both targeting the 64-bit code segment. */
    movq $0x60000, %rdi
    xorl %eax, %eax
    movl $512, %ecx
    rep stosq
    leaq ud_handler(%rip), %rax
    movabsq $0x8e0000180000, %rbx
    orq %rbx, %rax
    movq %rax, 0x60060
    leaq gp_handler(%rip), %rax
    orq %rbx, %rax
    movq %rax, 0x600d0
    leaq synic_irq(%rip), %rax
    orq %rbx, %rax
    movq %rax, 0x60f10
    lidt idt_desc(%rip)

    movl $1, %eax
    cpuid
    testl $0x80000000, %ecx
    jz fail
    movl $0x40000000, %eax
    cpuid
    cmpl $0x7263694d, %ebx
    jne absent
    cmpl $0x666f736f, %ecx
    jne fail
    cmpl $0x76482074, %edx
    jne fail
    cmpl $0x40000005, %eax
    jne fail
    movl $0x40000001, %eax
    cpuid
    cmpl $0x31237648, %eax
    jne fail
    movl $0x40000003, %eax
    cpuid
    cmpl $0x66, %eax
    jne fail
    cmpl $0x30, %ebx
    jne fail
    orl %edx, %ecx
    jnz fail
    movl $0x400000ff, %eax
    cpuid
    orl %ebx, %eax
    orl %ecx, %eax
    orl %edx, %eax
    jnz fail
    movb $'C', %al
    outb %al, $0xe9

    /* Reset must clear both partition control registers. */
    movl $0x40000000, %ecx
    rdmsr
    orl %edx, %eax
    jnz fail
    movl $0x40000001, %ecx
    rdmsr
    orl %edx, %eax
    jnz fail
    movl $0x40000002, %ecx
    rdmsr
    orl %edx, %eax
    jnz fail
    movl $0x40000020, %ecx
    rdmsr
    shlq $32, %rdx
    orq %rdx, %rax
    movq %rax, %rbx
    movl $4096, %edi
1:  decl %edi
    jnz 1b
    rdmsr
    shlq $32, %rdx
    orq %rdx, %rax
    cmpq %rbx, %rax
    jbe fail
    movb $'T', %al
    outb %al, $0xe9

    /* Hypercall enable is suppressed until Guest OS ID is nonzero. */
    movl $0x90909090, 0x50000
    movl $0x40000001, %ecx
    movl $0x50001, %eax
    xorl %edx, %edx
    wrmsr
    rdmsr
    testl $1, %eax
    jnz fail
    cmpl $0x90909090, 0x50000
    jne fail

    movl $0x40000000, %ecx
    movl $1, %eax
    xorl %edx, %edx
    wrmsr
    rdmsr
    cmpl $1, %eax
    jne fail
    movl $0x40000002, %eax
    cpuid
    cmpl $17763, %eax
    jne fail
    movl $0x40000001, %ecx
    movl $0x50001, %eax
    xorl %edx, %edx
    wrmsr
    rdmsr
    cmpl $0x50001, %eax
    jne fail
    cmpl $0xc3c1010f, 0x50000
    jne fail

    /* A real call through the populated GPA returns a bounded error. */
    movl $0x50000, %ebx
    movl $0xffff, %ecx
    movl $0x1234, %edx
    movl $0x5678, %r8d
    call *%rbx
    cmpq $2, %rax
    jne fail
    cmpl $0x1234, %edx
    jne fail
    cmpl $0x5678, %r8d
    jne fail
    movabsq $0x100000001, %rcx
    call *%rbx
    cmpq $3, %rax
    jne fail
    movb $'H', %al
    outb %al, $0xe9

    /* Unsupported/read-only MSRs must fault rather than report success. */
    fault_begin 13, after_readonly
    movl $0x40000002, %ecx
    xorl %eax, %eax
    xorl %edx, %edx
    wrmsr
after_readonly:
    fault_end
    fault_begin 13, after_unknown
    movl $0x40000085, %ecx
    rdmsr
after_unknown:
    fault_end
    fault_begin 13, after_upper_ecx
    movabsq $0x1000000040000085, %rcx
    rdmsr
after_upper_ecx:
    fault_end
    movl $0x40000001, %ecx

    /* ROM and addresses outside the advertised physical width are rejected. */
    fault_begin 13, after_rom
    movl $0x40000001, %ecx
    movl $0xfffff001, %eax
    xorl %edx, %edx
    wrmsr
after_rom:
    fault_end
    fault_begin 13, after_mmio
    movl $0xfec00001, %eax
    xorl %edx, %edx
    wrmsr
after_mmio:
    fault_end
    rdmsr
    cmpl $0x50001, %eax
    jne fail
    fault_begin 13, after_high_gpa
    movl $1, %eax
    movl $0x1000, %edx
    wrmsr
after_high_gpa:
    fault_end
    movb $'F', %al
    outb %al, $0xe9

    call synic_probe

    /* In reset mode, leave OS ID and hypercalls enabled before halting.
     * The harness resets the machine and requires a second clean probe.
     */
    cmpb $1, probe_mode(%rip)
    jne no_reset_wait
    leaq reset_message(%rip), %rsi
    call print
reset_wait:
    hlt
    jmp reset_wait
no_reset_wait:
    /* Clearing the OS identity disables calls even through the old page. */
    movl $0x40000000, %ecx
    xorl %eax, %eax
    xorl %edx, %edx
    wrmsr
    movl $0x40000001, %ecx
    rdmsr
    testl $1, %eax
    jnz fail
    fault_begin 6, after_disabled
    movl $0x50000, %ebx
    call *%rbx
after_disabled:
    /* Handler skips the entire call, so remove its return address. */
    addq $8, %rsp
    fault_end
    leaq success_message(%rip), %rsi
    call print
    movb $0x10, %al
    outb %al, $0xf4
    hlt

/* Bounded polling: PIO reads also allow QEMU's host callbacks to progress. */
.macro wait_port port, value
    movl $0x100000, %edi
91:
    movw $\port, %dx
    inl %dx, %eax
    cmpl $\value, %eax
    je 92f
    pause
    decl %edi
    jnz 91b
    jmp fail
92:
.endm
.macro wait_irq value
    movl $0x100000, %edi
91:
    cmpl $\value, irq_count(%rip)
    je 92f
    pause
    decl %edi
    jnz 91b
    jmp fail
92:
.endm
.macro quiet_irqs
    movl $10000, %edi
90:
    pause
    decl %edi
    jnz 90b
.endm
synic_probe:
    /* All SynIC state must be fresh, including across a pending-message reset. */
    movl $0x40000080, %ecx
    rdmsr
    orl %edx, %eax
    jnz fail
    movl $0x40000081, %ecx
    rdmsr
    cmpl $1, %eax
    jne fail
    movl $0x40000082, %ecx
    rdmsr
    orl %edx, %eax
    jnz fail
    movl $0x40000083, %ecx
    rdmsr
    orl %edx, %eax
    jnz fail
    movl $0x40000090, %ecx
93:
    rdmsr
    cmpl $0x10000, %eax
    jne fail
    testl %edx, %edx
    jnz fail
    incl %ecx
    cmpl $0x400000a0, %ecx
    jb 93b

    /* Mask legacy inputs and enable a local APIC with no timer interrupts. */
    movb $0xff, %al
    outb %al, $0x21
    outb %al, $0xa1
    movl $0xfee00000, %r11d
    movl $0x10000, 0x320(%r11)
    movl $0x10000, 0x350(%r11)
    movl $0x10000, 0x360(%r11)
    movl $0x10000, 0x370(%r11)
    movl $0, 0x80(%r11)
    movl $0x1ff, 0xf0(%r11)

    movl $0x40000083, %ecx
    movl $0x70001, %eax
    xorl %edx, %edx
    wrmsr
    movl $0x40000082, %ecx
    movl $0x71001, %eax
    wrmsr
    cmpl $0, 0x70200
    jne fail
    cmpb $0, 0x71200
    jne fail
    movl $0x40000092, %ecx
    movl $0xf1, %eax
    wrmsr
    movl $0x40000080, %ecx
    movl $1, %eax
    wrmsr

    /* Invalid vectors, AutoEOI, page aliases and ROM mappings must fault. */
    fault_begin 13, after_vector
    movl $0x40000092, %ecx
    movl $0xf, %eax
    xorl %edx, %edx
    wrmsr
after_vector:
    fault_end
    fault_begin 13, after_autoeoi
    movl $0x200f1, %eax
    wrmsr
after_autoeoi:
    fault_end
    fault_begin 13, after_alias
    movl $0x40000082, %ecx
    movl $0x70001, %eax
    wrmsr
after_alias:
    fault_end
    fault_begin 13, after_page_rom
    movl $0xfffff001, %eax
    wrmsr
after_page_rom:
    fault_end
    rdmsr
    cmpl $0x71001, %eax
    jne fail

    /* Configure the explicit test fixture's connections 8 (message), 7 (event). */
    movl $1, %eax
    movw $0x3000, %dx
    outl %eax, %dx
    inl %dx, %eax
    testl %eax, %eax
    jnz fail
    /* Invalid event number 2048 must not write into the adjacent SINT slot. */
    movl $2, %eax
    outl %eax, %dx
    inl %dx, %eax
    cmpl $-22, %eax
    jne fail
    cmpb $0, 0x71300
    jne fail
    movl $0, irq_count(%rip)
    movl $8, 0x72000
    movl $0, 0x72004
    movl $0x1234, 0x72008
    movl $8, 0x7200c
    movl $0x11223344, 0x72010
    movl $0, 0x72014
    movl $0x50000, %ebx
    sti

    movl $0x5c, %ecx
    movl $0x72000, %edx
    call *%rbx
    testq %rax, %rax
    jnz fail
    wait_irq 1
    wait_port 0x3004, 1
    cmpl $0x1234, 0x70200
    jne fail
    cmpl $0x11223344, 0x70210
    jne fail

    /* A full slot retains its old payload and one pending request until EOM. */
    movl $0x55667788, 0x72010
    movl $0x5c, %ecx
    movl $0x72000, %edx
    call *%rbx
    testq %rax, %rax
    jnz fail
    movl $0x100000, %edi
94:
    testb $1, 0x70205
    jnz 95f
    pause
    decl %edi
    jnz 94b
    jmp fail
95:
    cmpl $0x11223344, 0x70210
    jne fail
    cmpl $1, irq_count(%rip)
    jne fail
    wait_port 0x300c, 1
    movl $0x5c, %ecx
    movl $0x72000, %edx
    call *%rbx
    cmpq $19, %rax
    jne fail
    movl $0x40000084, %ecx
    xorl %eax, %eax
    xorl %edx, %edx
    wrmsr
    wait_port 0x3004, 1
    movl $0, 0x70200
    movl $0x40000084, %ecx
    xorl %eax, %eax
    xorl %edx, %edx
    wrmsr
    wrmsr
    wrmsr
    wait_port 0x3004, 2
    wait_port 0x3010, -11

    movl $0x5c, %ecx
    movl $0x72000, %edx
    call *%rbx
    testq %rax, %rax
    jnz fail
    wait_irq 2
    wait_port 0x3004, 3
    cmpl $0x55667788, 0x70210
    jne fail
    movl $0, 0x70200

    /* SignalEvent must set a flag, coalesce duplicates, and honor masking. */
    movl $0x1005d, %ecx
    movl $7, %edx
    call *%rbx
    testq %rax, %rax
    jnz fail
    wait_irq 3
    wait_port 0x3008, 1
    testb $0x80, 0x71200
    jz fail
    movl $0x1005d, %ecx
    movl $7, %edx
    call *%rbx
    testq %rax, %rax
    jnz fail
    wait_port 0x3008, 2
    quiet_irqs
    cmpl $3, irq_count(%rip)
    jne fail
    andb $0x7f, 0x71200
    movl $0x40000092, %ecx
    movl $0x100f1, %eax
    xorl %edx, %edx
    wrmsr
    movl $0x1005d, %ecx
    movl $7, %edx
    call *%rbx
    testq %rax, %rax
    jnz fail
    wait_port 0x3008, 3
    quiet_irqs
    cmpl $3, irq_count(%rip)
    jne fail
    testb $0x80, 0x71200
    jz fail
    movl $0x40000092, %ecx
    movl $0xf1, %eax
    xorl %edx, %edx
    wrmsr
    wait_irq 4
    andb $0x7f, 0x71200

    /* Global disable suppresses event writes and interrupt delivery. */
    movl $0x40000080, %ecx
    xorl %eax, %eax
    wrmsr
    movl $0x1005d, %ecx
    movl $7, %edx
    call *%rbx
    testq %rax, %rax
    jnz fail
    wait_port 0x3008, 4
    wait_port 0x3014, -6
    quiet_irqs
    testb $0x80, 0x71200
    jnz fail
    cmpl $4, irq_count(%rip)
    jne fail
    movl $0x40000080, %ecx
    movl $1, %eax
    xorl %edx, %edx
    wrmsr

    /* Slow SignalEvent and malformed/unknown hypercalls exercise dispatch. */
    movl $7, 0x73000
    movl $0, 0x73004
    movl $0x5d, %ecx
    movl $0x73000, %edx
    call *%rbx
    testq %rax, %rax
    jnz fail
    wait_irq 5
    wait_port 0x3008, 5
    andb $0x7f, 0x71200
    movl $0x1005d, %ecx
    movl $99, %edx
    call *%rbx
    cmpq $18, %rax
    jne fail
    movl $0x5c, %ecx
    movl $0x72001, %edx
    call *%rbx
    cmpq $4, %rax
    jne fail
    movl $0x5c, %ecx
    movl $0xfffff000, %edx
    call *%rbx
    cmpq $11, %rax
    jne fail
    movl $241, 0x7200c
    movl $0x5c, %ecx
    movl $0x72000, %edx
    call *%rbx
    cmpq $3, %rax
    jne fail
    movl $8, 0x7200c
    /* A message in a masked slot becomes interruptible when unmasked. */
    movl $0x40000092, %ecx
    movl $0x100f1, %eax
    xorl %edx, %edx
    wrmsr
    movl $0x5c, %ecx
    movl $0x72000, %edx
    call *%rbx
    testq %rax, %rax
    jnz fail
    wait_port 0x3004, 4
    quiet_irqs
    cmpl $5, irq_count(%rip)
    jne fail
    cmpl $0x1234, 0x70200
    jne fail
    movl $0x40000092, %ecx
    movl $0xf1, %eax
    xorl %edx, %edx
    wrmsr
    wait_irq 6
    movl $0, 0x70200
    cli

    cmpb $1, probe_mode(%rip)
    jne synic_teardown
    /* Leave one slot full and another message waiting for EOM across reset. */
    movl $0x5c, %ecx
    movl $0x72000, %edx
    call *%rbx
    testq %rax, %rax
    jnz fail
    wait_port 0x3004, 5
    movl $0x5c, %ecx
    movl $0x72000, %edx
    call *%rbx
    testq %rax, %rax
    jnz fail
    movl $0x100000, %edi
96:
    testb $1, 0x70205
    jnz synic_pending
    pause
    decl %edi
    jnz 96b
    jmp fail
synic_pending:
    leaq pending_message(%rip), %rsi
    call print
    jmp synic_done
synic_teardown:
    movl $4, %eax
    movw $0x3000, %dx
    outl %eax, %dx
    inl %dx, %eax
    testl %eax, %eax
    jnz fail
synic_done:
    leaq synic_message(%rip), %rsi
    call print
    ret

synic_irq:
    pushq %rax
    incl irq_count(%rip)
    movl $0xfee00000, %eax
    movl $0, 0xb0(%rax)
    popq %rax
    iretq

irq_count:
    .long 0
pending_message:
    .asciz " POUF_HV_TCG_SYNIC_PENDING\n"
synic_message:
    .asciz " POUF_HV_TCG_SYNIC_PASS\n"

gp_handler:
    cmpb $13, expected_fault(%rip)
    jne fail
    movb $1, fault_seen(%rip)
    movq resume_address(%rip), %rax
    movq %rax, 8(%rsp)
    addq $8, %rsp
    iretq
ud_handler:
    cmpb $6, expected_fault(%rip)
    jne fail
    movb $1, fault_seen(%rip)
    movq resume_address(%rip), %rax
    movq %rax, (%rsp)
    iretq
print:
    lodsb
    testb %al, %al
    jz 2f
    outb %al, $0xe9
    jmp print
2:  ret
absent:
    leaq absent_message(%rip), %rsi
    call print
    movb $0x12, %al
    outb %al, $0xf4
    hlt
fail:
    leaq fail_message(%rip), %rsi
    call print
    movb $0x11, %al
    outb %al, $0xf4
    hlt
idt_desc:
    .word 256*16-1
    .long 0x60000,0
expected_fault:
    .byte 0
fault_seen:
    .byte 0
resume_address:
    .quad 0
reset_message:
    .asciz " POUF_HV_TCG_CPU_RESET_READY\n"
success_message:
    .asciz " POUF_HV_TCG_CPU_PASS\n"
absent_message:
    .asciz " POUF_HV_TCG_CPU_ABSENT\n"
fail_message:
    .asciz " POUF_HV_TCG_CPU_FAIL\n"
.org 8192, 0
