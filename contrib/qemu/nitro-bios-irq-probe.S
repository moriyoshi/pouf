/* SPDX-License-Identifier: MIT
 * BIOS boot sector: report whether the BIOS timer interrupt advances its tick
 * counter after firmware hands control to the disk. Bounded even if it doesn't.
 */
.section .text
.code16
.global _start
_start:
    cli
    xorw %ax,%ax
    movw %ax,%ds
    movw %ax,%ss
    movw $0x7000,%sp
    movw 0x46c,%bx
    movl $0x1000000,%ecx
    sti
1:  cmpw 0x46c,%bx
    jne tick
    decl %ecx
    jnz 1b
    movb $'0',%al
    jmp output
tick:
    movb $'1',%al
output:
    outb %al,$0xe9
    movb $'\n',%al
    outb %al,$0xe9
    movw $0xf4,%dx
    movl $0x10,%eax
    outl %eax,%dx
2:  hlt
    jmp 2b
.org 510
.word 0xaa55
