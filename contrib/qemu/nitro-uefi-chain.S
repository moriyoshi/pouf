/* SPDX-License-Identifier: MIT
 * Experimental x86-64 UEFI chainloader for the Nitro handoff experiment.
 * Load the configured backup path from the same device. The default is
 * \EFI\BOOT\POUFORG.EFI. UEFI 2.10 sections 7, 9, and 10 specify the interfaces.
 * The image is intentionally unsigned; Secure Boot may reject it.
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
    subq $48, %rsp             /* shadow space and LoadImage arguments */
    movq %rcx, %r12            /* parent image handle */
    movq 96(%rdx), %r13        /* boot services */
    testq %r13, %r13
    jz invalid
    leaq loaded_guid(%rip), %rdx
    leaq parent_loaded(%rip), %r8
    call *152(%r13)            /* HandleProtocol(parent, LoadedImage) */
    testq %rax, %rax
    jnz done
    movq parent_loaded(%rip), %r14
    movq 24(%r14), %rcx        /* device from which parent was loaded */
    testq %rcx, %rcx
    jz invalid
    leaq device_path_guid(%rip), %rdx
    leaq device_path(%rip), %r8
    call *152(%r13)            /* HandleProtocol(device, DevicePath) */
    testq %rax, %rax
    jnz done
    movq device_path(%rip), %rsi
    leaq combined_path(%rip), %rdi
    xorl %ebx, %ebx
.Lcopy_node:
    /* Bound the result and reject malformed or multi-instance paths. */
    cmpl $3500, %ebx
    ja invalid
    movzbl (%rsi), %eax
    cmpb $0x7f, %al
    je .Lend_node
    movzwl 2(%rsi), %ecx
    cmpl $4, %ecx
    jb invalid
    leal (%rbx,%rcx), %eax
    cmpl $3500, %eax
    ja invalid
    movl %eax, %ebx
    cld
    rep movsb
    jmp .Lcopy_node
.Lend_node:
    cmpb $0xff, 1(%rsi)
    jne invalid
    cmpw $4, 2(%rsi)
    jne invalid
    /* Construct a file-path node from the bounded, patchable UTF-16 path. */
    movq %rdi, %r8
    movb $4, (%rdi)
    movb $4, 1(%rdi)
    addq $4, %rdi
    leaq path_config(%rip), %rsi
    movl $256, %ecx
    cld
.Lcopy_path:
    lodsw
    stosw
    testw %ax, %ax
    jz .Lpath_end
    decl %ecx
    jnz .Lcopy_path
    jmp invalid
.Lpath_end:
    movq %rdi, %rax
    subq %r8, %rax
    movw %ax, 2(%r8)
    movl $0x0004ff7f, (%rdi)
    /* LoadImage(FALSE, parent, path, NULL, 0, &child). */
    xorl %ecx, %ecx
    movq %r12, %rdx
    leaq combined_path(%rip), %r8
    xorl %r9d, %r9d
    movq $0, 32(%rsp)
    leaq child_handle(%rip), %rax
    movq %rax, 40(%rsp)
    call *200(%r13)
    testq %rax, %rax
    jnz load_failed
    movq child_handle(%rip), %rcx
    leaq loaded_guid(%rip), %rdx
    leaq child_loaded(%rip), %r8
    call *152(%r13)
    testq %rax, %rax
    jnz unload_child
    /* Forward exactly the parent image's load-options buffer and size. */
    movq child_loaded(%rip), %rax
    movl 48(%r14), %edx
    movl %edx, 48(%rax)
    movq 56(%r14), %rdx
    movq %rdx, 56(%rax)
    movq %r13, %rcx
    call pouf_nitro_install
    testq %rax, %rax
    jnz unload_child
    movq child_handle(%rip), %rcx
    xorl %edx, %edx            /* discard optional exit data */
    xorl %r8d, %r8d
    call *208(%r13)            /* StartImage */
    movq %rax, %r15
    movq %r13, %rcx
    call pouf_nitro_uninstall
    testq %rax, %rax
    jnz unsafe_return          /* cannot unload while table points here */
.ifdef pouf_chain_trace
    leaq uninstall_trace(%rip), %r8
2:  movb (%r8), %al
    incq %r8
    testb %al, %al
    jz 3f
    outb %al, $0xe9
    jmp 2b
3:
.endif
    movq %r15, %rax
    jmp done
load_failed:
    /* EFI_SECURITY_VIOLATION can return a loaded, unstarted child. */
    cmpq $0, child_handle(%rip)
    je done
unload_child:
    movq %rax, %r15
    movq child_handle(%rip), %rcx
    call *224(%r13)            /* UnloadImage */
    movq %r15, %rax
    jmp done
invalid:
    movabsq $0x8000000000000002, %rax /* EFI_INVALID_PARAMETER */
done:
    addq $48, %rsp
    popq %r15
    popq %r14
    popq %r13
    popq %r12
    popq %rdi
    popq %rsi
    popq %rbx
    ret
unsafe_return:
    cli
1:  hlt
    jmp 1b

.data
.balign 8
loaded_guid: .long 0x5b1b31a1; .short 0x9562, 0x11d2
    .byte 0x8e,0x3f,0x00,0xa0,0xc9,0x69,0x72,0x3b
device_path_guid: .long 0x09576e91; .short 0x6d3f, 0x11d2
    .byte 0x8e,0x39,0x00,0xa0,0xc9,0x69,0x72,0x3b
parent_loaded: .quad 0
child_loaded: .quad 0
device_path: .quad 0
child_handle: .quad 0
.ifdef pouf_chain_trace
uninstall_trace: .asciz "pouf_nitro_uninstalled\n"
.endif
path_marker: .asciz "POUF_NITRO_PATH_V1"
path_config:
    .short '\\','E','F','I','\\','B','O','O','T','\\'
    .short 'P','U','F','F','Y','O','R','G','.','E','F','I',0
    .zero 512 - (. - path_config)
.balign 8
combined_path: .space 4096
