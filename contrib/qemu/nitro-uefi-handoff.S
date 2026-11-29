/* SPDX-License-Identifier: MIT
 * Experimental x86-64 UEFI ExitBootServices wrapper. UEFI 2.10 sections 4, 7.
 * Call pouf_nitro_install with RCX = EFI_BOOT_SERVICES, before obtaining the
 * final memory map. The containing image must remain loaded until the wrapped
 * call returns. If a child image returns before calling ExitBootServices,
 * pouf_nitro_uninstall restores the table before this image is unloaded.
 * This is not a general chainloader or a complete Nitro APIC model.
 */
.text
.code64
.global pouf_nitro_install
pouf_nitro_install:
    pushq %rbx
    subq $32, %rsp
    movq %rcx, %rbx
    testq %rbx, %rbx
    jz .Lunsupported
    movabsq $0x56524553544f4f42, %rax
    cmpq %rax, (%rbx)
    jne .Lunsupported
    cmpl $352, 12(%rbx)
    jb .Lunsupported
    cmpq $0, 344(%rbx)
    je .Lunsupported
    cmpq $0, 232(%rbx)
    je .Lunsupported
    cmpq $0, pouf_original_exit(%rip)
    jne .Lunsupported
    /* Only the BSP in xAPIC mode is supported. */
    movl $0x1b, %ecx
    rdmsr
    testl %edx, %edx
    jnz .Lunsupported
    movl %eax, %r8d
    andl $0xd00, %r8d
    cmpl $0x900, %r8d
    jne .Lunsupported
    andl $0xfffff000, %eax
    movl %eax, pouf_apic_base(%rip)
    movq 232(%rbx), %rax
    movq %rax, pouf_original_exit(%rip)
    movl 16(%rbx), %eax
    movl %eax, pouf_old_crc(%rip)
    leaq pouf_exit(%rip), %rax
    movq %rax, 232(%rbx)
    movl $0, 16(%rbx)
    movq %rbx, %rcx
    movl 12(%rbx), %edx
    leaq 16(%rbx), %r8
    call *344(%rbx)             /* CalculateCrc32 */
    testq %rax, %rax
    jz .Linstall_done
    movq pouf_original_exit(%rip), %rcx
    movq %rcx, 232(%rbx)
    movl pouf_old_crc(%rip), %ecx
    movl %ecx, 16(%rbx)
    movq $0, pouf_original_exit(%rip)
.Linstall_done:
    addq $32, %rsp
    popq %rbx
    ret
.Lunsupported:
    movabsq $0x8000000000000003, %rax /* EFI_UNSUPPORTED */
    jmp .Linstall_done

.global pouf_nitro_uninstall
pouf_nitro_uninstall:
    pushq %rbx
    subq $32, %rsp
    movq %rcx, %rbx
    testq %rbx, %rbx
    jz .Lunsupported
    cmpq $0, pouf_original_exit(%rip)
    je .Lunsupported
    cmpl $0, pouf_exit_attempted(%rip)
    jne .Lunsupported          /* firmware may already be partly shut down */
    leaq pouf_exit(%rip), %rax
    cmpq %rax, 232(%rbx)
    jne .Lunsupported
    movl 16(%rbx), %eax
    movl %eax, pouf_old_crc(%rip)
    movq pouf_original_exit(%rip), %rax
    movq %rax, 232(%rbx)
    movl $0, 16(%rbx)
    movq %rbx, %rcx
    movl 12(%rbx), %edx
    leaq 16(%rbx), %r8
    call *344(%rbx)
    testq %rax, %rax
    jnz .Luninstall_rollback
    movq $0, pouf_original_exit(%rip)
    jmp .Linstall_done
.Luninstall_rollback:
    leaq pouf_exit(%rip), %rcx
    movq %rcx, 232(%rbx)
    movl pouf_old_crc(%rip), %ecx
    movl %ecx, 16(%rbx)
    jmp .Linstall_done

/* Preserve the firmware status, and make no boot-services calls after exit. */
pouf_exit:
    subq $40, %rsp
    movl $1, pouf_exit_attempted(%rip)
    call *pouf_original_exit(%rip)
    testq %rax, %rax
    jnz .Lexit_done
    pushfq
    cli
    movl pouf_apic_base(%rip), %r10d
    movl 0x30(%r10), %r11d
    shrl $16, %r11d
    andl $0xff, %r11d
    orl $0x10000, 0x320(%r10)
    orl $0x10000, 0x350(%r10)
    orl $0x10000, 0x360(%r10)
    cmpl $3, %r11d
    jb 1f
    orl $0x10000, 0x370(%r10)
1:  cmpl $4, %r11d
    jb 2f
    orl $0x10000, 0x340(%r10)
2:  cmpl $5, %r11d
    jb 3f
    orl $0x10000, 0x330(%r10)
3:  cmpl $6, %r11d
    jb 4f
    orl $0x10000, 0x2f0(%r10)
4:  movl $0xff, 0xf0(%r10)
    /* Marker for the explicitly enabled chainloader interception experiment. */
    .byte 0x0f, 0x1f, 0x84, 0x88, 0x42, 0x63, 0x15, 0x37
.ifdef pouf_chain_trace
    leaq pouf_trace(%rip), %r8
5:  movb (%r8), %al
    incq %r8
    testb %al, %al
    jz 6f
    outb %al, $0xe9
    jmp 5b
6:
.endif
    popfq
    xorl %eax, %eax
.Lexit_done:
    addq $40, %rsp
    ret
.data
.balign 8
pouf_original_exit: .quad 0
pouf_apic_base: .long 0
pouf_old_crc: .long 0
pouf_exit_attempted: .long 0
.ifdef pouf_chain_trace
pouf_trace: .asciz "pouf_nitro_exit_ok\n"
.endif
