/* SPDX-License-Identifier: MIT
 * BIOS booted BSP-to-AP INIT/SIPI experiment. The only AP payload sets a
 * shared RAM marker. The BSP repeats the sequence with its xAPIC disabled
 * and enabled. An AP-to-BSP fixed interrupt then tests reception in both
 * states, with a required enabled control.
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
    movw $0x0207, %ax
    movw $2, %cx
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
    movb $0x11, %al
    outb %al, $0xf4
1:  hlt
    jmp 1b
gdt:
    .quad 0
    .quad 0x00cf9a000000ffff
    .quad 0x00cf92000000ffff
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
    movl $0x7000, %esp
    cld
    movl $ap_start, %esi
    movl $0x9000, %edi
    movl $(ap_end-ap_start), %ecx
    rep movsb
    movl $0x1b, %ecx
    rdmsr
    testl $0x800, %eax
    jz fail
    testl $0x400, %eax
    jnz fail
    andl $0xfffff000, %eax
    movl %eax, %ebp
    movl 0xf0(%ebp), %ebx
    andl $0xfffffeff, %ebx
    movl %ebx, 0xf0(%ebp)
    call start_ap
    movl $disabled_msg, %esi
    call line
    movl $0x100, %ecx
    movl 0x100(%ebp,%ecx,2), %edx
    movl %edx, %eax
    movl $disabled_icr_msg, %esi
    call line
    movl 0x280(%ebp), %eax
    movl $disabled_esr_msg, %esi
    call line
    orl $0x100, %ebx
    movl %ebx, 0xf0(%ebp)
    call start_ap
    movl $enabled_msg, %esi
    call line
    movl 0x300(%ebp), %eax
    movl $enabled_icr_msg, %esi
    call line
    movl 0x280(%ebp), %eax
    movl $enabled_esr_msg, %esi
    call line
    cmpl $1, 0x6000
    jne fail
    /* Install the BSP's vector 0x40 gate and mask legacy PIC interrupts. */
    movw $bsp_irq, 0x5200
    movw $8, 0x5202
    movw $0x8e00, 0x5204
    movw $0, 0x5206
    lidt idt_desc
    movb $0xff, %al
    outb %al, $0x21
    outb %al, $0xa1
    movl $0, 0x80(%ebp)        /* task priority */
    sti
    call fixed_probe
    movl $enabled_fixed_msg, %esi
    call line
    movl 0x6010, %eax
    movl $enabled_sender_icr_msg, %esi
    call line
    movl 0x6014, %eax
    movl $enabled_sender_esr_msg, %esi
    call line
    cli
    andl $0xfffffeff, %ebx
    movl %ebx, 0xf0(%ebp)
    sti
    call fixed_probe
    movl $disabled_fixed_msg, %esi
    call line
    movl 0x6010, %eax
    movl $disabled_sender_icr_msg, %esi
    call line
    movl 0x6014, %eax
    movl $disabled_sender_esr_msg, %esi
    call line
    cli
    movl 0x600c, %edi
    orl $0x100, %ebx
    movl %ebx, 0xf0(%ebp)
    sti
    movl $0x1000000, %ecx
1:  cmpl %edi, 0x600c
    jne 2f
    pause
    loop 1b
2:  movl 0x600c, %eax
    subl %edi, %eax
    movl $reenabled_fixed_msg, %esi
    call line
    cli
    movl $0x10, %eax
    movw $0xf4, %dx
    outl %eax, %dx
halt:
    hlt
    jmp halt
fail:
    movl $0x11, %eax
    movw $0xf4, %dx
    outl %eax, %dx
    jmp halt
/* QEMU's two-vCPU q35 setup gives the AP physical APIC ID 1. */
start_ap:
    movl $0, 0x6000
    movl $0, 0x280(%ebp)
    movl $0x01000000, 0x310(%ebp)
    movl $0xc500, %eax           /* INIT level assert */
    call send_ipi
    call delay
    movl $0x8500, %eax           /* INIT level deassert */
    call send_ipi
    call delay
    movl $0x609, %eax            /* SIPI vector 9 => 0x9000 */
    call send_ipi
    call delay
    movl $0x609, %eax
    call send_ipi
    movl $0x1000000, %ecx
1:  cmpl $0, 0x6000
    jne 2f
    pause
    loop 1b
2:  movl 0x6000, %eax
    ret
send_ipi:
    movl %eax, %edx
    movl $0x100, %ecx
    movl %edx, 0x100(%ebp,%ecx,2)
    movl $0x100000, %ecx
1:  testl $0x1000, 0x300(%ebp)
    jz 2f
    pause
    loop 1b
    jmp fail
2:  ret
delay:
    movl $0x20000, %ecx
1:  pause
    loop 1b
    ret
/* The AP acknowledges its send separately from the BSP handler's receipt. */
fixed_probe:
    movl 0x600c, %edi
    movl $0, 0x6008
    movl $1, 0x6004
    movl $0x1000000, %ecx
1:  cmpl $1, 0x6008
    je 2f
    pause
    loop 1b
    jmp fail
2:  movl $0x1000000, %ecx
3:  cmpl %edi, 0x600c
    jne 4f
    pause
    loop 3b
4:  movl 0x600c, %eax
    subl %edi, %eax
    ret
bsp_irq:
    pushl %eax
    incl 0x600c
    movl $0, 0xb0(%ebp)
    popl %eax
    iret
idt_desc:
    .word 2047
    .long 0x5000
line:
    pushl %ebx
    pushl %eax
    call puts
    popl %ebx
    movl $8, %ecx
1:  roll $4, %ebx
    movl %ebx, %eax
    andb $15, %al
    cmpb $10, %al
    jb 2f
    addb $('a'-10), %al
    jmp 3f
2:  addb $'0', %al
3:  outb %al, $0xe9
    loop 1b
    movb $10, %al
    outb %al, $0xe9
    popl %ebx
    ret
puts:
    lodsb
    testb %al, %al
    jz 1f
    outb %al, $0xe9
    jmp puts
1:  ret
disabled_msg: .asciz "disabled_ap_started="
disabled_icr_msg: .asciz "disabled_icr="
disabled_esr_msg: .asciz "disabled_esr="
enabled_msg: .asciz "enabled_ap_started="
enabled_icr_msg: .asciz "enabled_icr="
enabled_esr_msg: .asciz "enabled_esr="
enabled_fixed_msg: .asciz "enabled_fixed_received="
disabled_fixed_msg: .asciz "disabled_fixed_received="
reenabled_fixed_msg: .asciz "reenabled_fixed_received="
enabled_sender_icr_msg: .asciz "enabled_sender_icr="
enabled_sender_esr_msg: .asciz "enabled_sender_esr="
disabled_sender_icr_msg: .asciz "disabled_sender_icr="
disabled_sender_esr_msg: .asciz "disabled_sender_esr="
.code16
ap_start:
    cli
    xorw %ax, %ax
    movw %ax, %ds
    lgdt gdt_desc
    movl %cr0, %eax
    orl $1, %eax
    movl %eax, %cr0
    ljmpl $8, $ap_protected
ap_end:
.code32
ap_protected:
    movw $16, %ax
    movw %ax, %ds
    movw %ax, %ss
    movl $0x6b00, %esp
    movl $0x1b, %ecx
    rdmsr
    andl $0xfffff000, %eax
    movl %eax, %ebp
    orl $0x100, 0xf0(%ebp)
    movl $0, 0x6004
    movl $1, 0x6000
1:  cmpl $1, 0x6004
    jne 1b
    movl $0, 0x280(%ebp)
    movl $0, 0x310(%ebp)        /* physical destination: BSP APIC ID 0 */
    movl $0x40, 0x300(%ebp)     /* fixed interrupt vector 0x40 */
2:  testl $0x1000, 0x300(%ebp)
    jnz 2b
    movl 0x300(%ebp), %eax
    movl %eax, 0x6010
    movl 0x280(%ebp), %eax
    movl %eax, 0x6014
    movl $0, 0x6004
    movl $1, 0x6008
    jmp 1b
.org 4096
