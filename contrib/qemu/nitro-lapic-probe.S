/* SPDX-License-Identifier: MIT
 * BIOS boot-sector probe. Records the BSP xAPIC state at boot-sector entry,
 * then tests LINT1 masking with the software-enable bit cleared and set.
 */
.section .text
.code16
.global _start
_start:
    cli
    xorw %ax, %ax
    movw %ax, %ds
    movw %ax, %ss
    movw $0x7c00, %sp
    lgdt gdt_desc
    movl %cr0, %eax
    orl $1, %eax
    movl %eax, %cr0
    ljmpl $8, $protected

gdt:
    .quad 0
    .quad 0x00cf9a000000ffff
    .quad 0x00cf92000000ffff
gdt_desc:
    .word gdt_desc-gdt-1
    .long gdt

.code32
protected:
    movw $16, %ax
    movw %ax, %ds
    movw %ax, %ss
    movl $0x7000, %esp
    movl $0x1b, %ecx
    rdmsr
    testl $0x800, %eax          /* xAPIC hardware enable */
    jz fail
    testl $0x400, %eax          /* x2APIC uses MSRs, not this probe */
    jnz fail
    andl $0xfffff000, %eax
    movl %eax, %ebp
    movl 0xf0(%ebp), %eax
    movl %eax, %ebx             /* preserve firmware SVR */
    movl $msg_svr, %esi
    call line
    movl %ebx, %eax
    andl $0xfffffeff, %eax
    movl %eax, 0xf0(%ebp)
    movl 0xf0(%ebp), %eax
    movl $msg_svr_disabled, %esi
    call line
    movl 0x360(%ebp), %eax
    movl $msg_lint_initial, %esi
    call line
    movl $0x400, 0x360(%ebp)   /* LINT1: unmasked NMI */
    movl 0x360(%ebp), %eax
    movl $msg_disabled, %esi
    call line
    movl %ebx, %eax
    orl $0x100, %eax
    movl %eax, 0xf0(%ebp)
    movl 0xf0(%ebp), %eax
    movl $msg_svr_enabled, %esi
    call line
    movl $0x400, 0x360(%ebp)
    movl 0x360(%ebp), %eax
    movl $msg_enabled, %esi
    call line
    movl $0x10, %eax
    movw $0xf4, %dx
    outl %eax, %dx
halt:
    hlt
    jmp halt
fail:
    movl $msg_fail, %esi
    call puts
    movl $0x11, %eax
    movw $0xf4, %dx
    outl %eax, %dx
    jmp halt
/* Output key and eight hexadecimal digits to QEMU's debug console. */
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
msg_svr: .asciz "svr="
msg_svr_disabled: .asciz "svr_disabled="
msg_svr_enabled: .asciz "svr_enabled="
msg_lint_initial: .asciz "lint_after_disable="
msg_disabled: .asciz "lint_disabled="
msg_enabled: .asciz "lint_enabled="
msg_fail: .asciz "unsupported APIC mode\n"
.org 510
.word 0xaa55
