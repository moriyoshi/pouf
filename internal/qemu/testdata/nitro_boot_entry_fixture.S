/* SPDX-License-Identifier: MIT
 * Test-only x86-64 UEFI application. Create an active BootBEEF entry for
 * \EFI\debian\grubx64.efi on this image's GPT partition, then set BootOrder.
 * UEFI 2.10 sections 3, 8, 9 and 10 define the data used here. Run only with
 * disposable disk and variable-store copies.
 */
.text
.code64
.global efi_main
efi_main:
    pushq %rbx
    pushq %rsi
    pushq %rdi
    pushq %r12
    pushq %r13
    pushq %r14
    pushq %r15
    subq $48, %rsp
    movq %rcx, %r12
    movq 96(%rdx), %r13       /* boot services */
    movq 88(%rdx), %r15       /* runtime services */
    testq %r13, %r13
    jz failed
    testq %r15, %r15
    jz failed
    leaq loaded_guid(%rip), %rdx
    leaq loaded(%rip), %r8
    call *152(%r13)
    testq %rax, %rax
    jnz failed
    movq loaded(%rip), %rax
    movq 24(%rax), %rcx
    leaq device_path_guid(%rip), %rdx
    leaq device_path(%rip), %r8
    call *152(%r13)
    testq %rax, %rax
    jnz failed
    movq device_path(%rip), %rsi
    xorl %ebx, %ebx
.Lscan:
    cmpl $4000, %ebx
    ja failed
    cmpb $0x7f, (%rsi)
    je failed
    movzwl 2(%rsi), %ecx
    cmpl $4, %ecx
    jb failed
    addl %ecx, %ebx
    cmpl $4000, %ebx
    ja failed
    cmpb $4, (%rsi)
    jne .Lnext
    cmpb $1, 1(%rsi)
    jne .Lnext
    cmpl $42, %ecx
    jne failed
    cmpb $2, 40(%rsi)       /* GPT partition */
    jne failed
    cmpb $2, 41(%rsi)       /* GUID signature */
    jne failed
    leaq option_path(%rip), %rdi
    cld
    rep movsb
    leaq file_path(%rip), %rsi
    movl $(file_path_end-file_path), %ecx
    rep movsb
    leaq option_path(%rip), %rax
    subq %rax, %rdi
    movw %di, option_path_len(%rip)
    leal option_path-option(%rdi), %r14d
    leaq boot_name(%rip), %rcx
    leaq global_guid(%rip), %rdx
    movl $7, %r8d           /* nonvolatile, boot service, runtime */
    movl %r14d, %r9d
    leaq option(%rip), %rax
    movq %rax, 32(%rsp)
    call *88(%r15)          /* SetVariable */
    testq %rax, %rax
    jnz failed
    leaq order_name(%rip), %rcx
    leaq global_guid(%rip), %rdx
    movl $7, %r8d
    movl $2, %r9d
    leaq boot_order(%rip), %rax
    movq %rax, 32(%rsp)
    call *88(%r15)
    testq %rax, %rax
    jnz failed
    leaq success_message(%rip), %rsi
    movb $0x10, %bl
    jmp .Lfinish
.Lnext:
    addq %rcx, %rsi
    jmp .Lscan
failed:
    leaq failure_message(%rip), %rsi
    movb $0x11, %bl
.Lfinish:
    lodsb
    testb %al, %al
    jz .Lexit
    outb %al, $0xe9
    jmp .Lfinish
.Lexit:
    movb %bl, %al
    outb %al, $0xf4
1:  cli
    hlt
    jmp 1b

.data
.balign 8
loaded_guid: .long 0x5b1b31a1; .short 0x9562, 0x11d2
    .byte 0x8e,0x3f,0x00,0xa0,0xc9,0x69,0x72,0x3b
device_path_guid: .long 0x09576e91; .short 0x6d3f, 0x11d2
    .byte 0x8e,0x39,0x00,0xa0,0xc9,0x69,0x72,0x3b
global_guid: .long 0x8be4df61; .short 0x93ca, 0x11d2
    .byte 0xaa,0x0d,0x00,0xe0,0x98,0x03,0x2b,0x8c
loaded: .quad 0
device_path: .quad 0
boot_name: .short 'B','o','o','t','B','E','E','F',0
order_name: .short 'B','o','o','t','O','r','d','e','r',0
boot_order: .short 0xbeef
option:
    .long 1
option_path_len: .short 0
    .short 'P','u','f','f','y',' ','t','e','s','t',0
option_path: .space 512
file_path:
    .byte 4, 4
    .short file_path_end-file_path-4
    .short '\\','E','F','I','\\','d','e','b','i','a','n','\\'
    .short 'g','r','u','b','x','6','4','.','e','f','i',0
    .byte 0x7f, 0xff, 4, 0
file_path_end:
success_message: .asciz "pouf_test_boot_entry_set\n"
failure_message: .asciz "pouf_test_boot_entry_failed\n"
