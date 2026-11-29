/* SPDX-License-Identifier: MIT
 * Test-only BIOS handoff trampoline. The debugger saves and restores the
 * overwritten boot sector and registers; failure stops the test VM.
 */
.ifndef pouf_keep_lint0
.set pouf_keep_lint0, 0
.endif
.code16
.section .text
.global _start
_start:
 cli
 cld
 xorw %ax,%ax
 movw %ax,%ds
 sgdt old_gdtr
 lgdt gdt_desc
 movl %cr0,%eax
 movl %eax,old_cr0
 orl $1,%eax
 movl %eax,%cr0
 ljmpl $8,$protected
.code32
protected:
 movw $16,%ax
 movw %ax,%ds
 movl $0x1b,%ecx
 rdmsr
 testl %edx,%edx
 jnz fail
 testl $0x100,%eax          /* bootstrap processor */
 jz fail
 testl $0x800,%eax
 jz fail
 testl $0x400,%eax
 jnz fail
 andl $0xfffff000,%eax
 movl %eax,%ebp
 movl 0x350(%ebp),%eax
 movl %eax,handoff_lint0_before
 movl $0xff,0xf0(%ebp)
 orl $0x10000,0x320(%ebp)
 .if !pouf_keep_lint0
 orl $0x10000,0x350(%ebp)
 .endif
 orl $0x10000,0x360(%ebp)
 orl $0x10000,0x370(%ebp)
 movl 0xf0(%ebp),%eax
 movl %eax,handoff_svr
 movl 0x360(%ebp),%eax
 movl %eax,handoff_lint1
 movl 0x350(%ebp),%eax
 movl %eax,handoff_lint0_after
 ljmpl $24,$protected16
.code16
protected16:
 movw $32,%ax
 movw %ax,%ds
 movl old_cr0,%eax
 movl %eax,%cr0
 ljmpw $0,$back
back:
 xorw %ax,%ax
 movw %ax,%ds
 lgdt old_gdtr
.global trampoline_done
trampoline_done:
 int3
1: hlt
 jmp 1b
.code32
fail:
 int3
 jmp fail
.balign 8
gdt:
 .quad 0
 .quad 0x00cf9a000000ffff
 .quad 0x00cf92000000ffff
 .quad 0x00009b000000ffff
 .quad 0x000093000000ffff
gdt_desc:
 .word gdt_desc-gdt-1
 .long gdt
old_gdtr: .space 6
old_cr0: .long 0
.global handoff_svr
handoff_svr: .long 0
.global handoff_lint1
handoff_lint1: .long 0
.global handoff_lint0_before
handoff_lint0_before: .long 0
.global handoff_lint0_after
handoff_lint0_after: .long 0
