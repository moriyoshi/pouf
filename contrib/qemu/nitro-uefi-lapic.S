/* SPDX-License-Identifier: MIT
 * UEFI x86-64 loader probe: observe the BSP xAPIC SVR at image entry and
 * immediately after successful ExitBootServices. UEFI calls use the x64 ABI.
 * Allocates a low trampoline and tests BSP-to-AP INIT/SIPI after boot services.
 * The probe does not emulate Nitro.
 * Layout and boot-service semantics: UEFI Specification 2.11, sections 4, 7.
 */
.text
.code64
.global efi_main
efi_main:
    subq $56, %rsp              /* shadow space, fifth argument, alignment */
    movq %rcx, %r12             /* EFI image handle */
    movq 96(%rdx), %r13         /* EFI_SYSTEM_TABLE.BootServices */
    movl $0x1b, %ecx
    rdmsr
    testl $0x800, %eax
    jz fail_mode
    testl $0x100, %eax
    jz fail_mode               /* require the bootstrap processor */
    testl $0x400, %eax
    jnz fail_mode               /* this probe handles xAPIC, not x2APIC */
    testl %edx, %edx
    jnz fail_mode               /* this probe uses a 32-bit APIC base */
    andl $0xfffff000, %eax
    movl %eax, %r14d
.ifdef pouf_handoff_hook
    movq 232(%r13), %rax
    movq %rax, hook_original_exit(%rip)
    movl 16(%r13), %eax
    movl %eax, hook_original_crc(%rip)
    movq %r13, %rcx
    call pouf_nitro_install
    testq %rax, %rax
    jnz fail_hook
    /* Exercise the child-return path, then install again for the real exit. */
    movq %r13, %rcx
    call pouf_nitro_uninstall
    testq %rax, %rax
    jnz fail_hook
    movq 232(%r13), %rax
    cmpq hook_original_exit(%rip), %rax
    jne fail_hook
    movl 16(%r13), %eax
    cmpl hook_original_crc(%rip), %eax
    jne fail_hook
    movq %r13, %rcx
    call pouf_nitro_install
    testq %rax, %rax
    jnz fail_hook
    /* Verify the modified boot-services table has a valid header CRC. */
    movl 16(%r13), %ebx
    movl $0, 16(%r13)
    movq %r13, %rcx
    movl 12(%r13), %edx
    leaq hook_crc(%rip), %r8
    call *344(%r13)
    movl %ebx, 16(%r13)
    testq %rax, %rax
    jnz fail_hook
    cmpl hook_crc(%rip), %ebx
    jne fail_hook
.endif
    movl 0xf0(%r14), %eax
.ifdef pouf_handoff_hook
    movl %eax, hook_initial_svr(%rip)
.endif
    leaq msg_entry(%rip), %rsi
    call line
    movq $0xfffff, ap_page(%rip)
    movl $1, %ecx               /* AllocateMaxAddress */
    movl $2, %edx               /* EfiLoaderData */
    movl $1, %r8d
    leaq ap_page(%rip), %r9
    call *40(%r13)              /* AllocatePages */
    testq %rax, %rax
    jnz fail_alloc
    movq ap_page(%rip), %rdi
    testq %rdi, %rdi
    jz fail_alloc
    leaq ap_start(%rip), %rsi
    movl $(ap_end-ap_start), %ecx
    cld
    rep movsb
    movq ap_page(%rip), %rdi
    movl %edi, %eax
    addl $(ap_gdt-ap_start), %eax
    movl %eax, (ap_gdt_desc-ap_start+2)(%rdi)
    movl %edi, %eax
    addl $(ap_protected-ap_start), %eax
    movl %eax, (ap_far_ptr-ap_start)(%rdi)
    movl $3, %r15d
map_again:
    movq $131072, map_size(%rip)
    leaq map_size(%rip), %rcx
    leaq map_buffer(%rip), %rdx
    leaq map_key(%rip), %r8
    leaq desc_size(%rip), %r9
    leaq desc_version(%rip), %rax
    movq %rax, 32(%rsp)
    call *56(%r13)              /* GetMemoryMap */
    testq %rax, %rax
    jnz fail_map
    movq %r12, %rcx
    movq map_key(%rip), %rdx
.ifdef pouf_handoff_hook
    cmpl $3, %r15d
    jne 1f
    notq %rdx                  /* force a stale map key on the first attempt */
1:
.endif
    call *232(%r13)             /* ExitBootServices */
.ifdef pouf_handoff_hook
    cmpl $3, %r15d
    jne 1f
    movabsq $0x8000000000000002, %rdx /* EFI_INVALID_PARAMETER */
    cmpq %rdx, %rax
    jne fail_hook
    movl 0xf0(%r14), %eax
    cmpl hook_initial_svr(%rip), %eax
    jne fail_hook
    decl %r15d
    jmp map_again
1:
.endif
    testq %rax, %rax
    jz boot_services_gone
    decl %r15d
    jnz map_again
    jmp fail_exit
boot_services_gone:
    /* Unique no-op marker for the bounded UEFI LAPIC test plugin. */
    .byte 0x0f, 0x1f, 0x84, 0x88, 0x31, 0x52, 0x73, 0x14
    cli
    movl 0xf0(%r14), %eax
    movl %eax, %r15d
    leaq msg_exit(%rip), %rsi
    call line
    movl 0x350(%r14), %eax
    leaq msg_exit_lint0(%rip), %rsi
    call line
    movl 0x360(%r14), %eax
    leaq msg_exit_lint1(%rip), %rsi
    call line
    movl 0x30(%r14), %eax
    movl %eax, %ebx
    shrl $16, %ebx
    andl $0xff, %ebx
    leaq msg_exit_apic_version(%rip), %rsi
    call line
    movl 0x320(%r14), %eax
    leaq msg_exit_timer(%rip), %rsi
    call line
    xorl %eax, %eax
    cmpl $5, %ebx
    jb 1f
    movl 0x330(%r14), %eax
1:
    leaq msg_exit_thermal(%rip), %rsi
    call line
    xorl %eax, %eax
    cmpl $4, %ebx
    jb 1f
    movl 0x340(%r14), %eax
1:
    leaq msg_exit_performance(%rip), %rsi
    call line
    xorl %eax, %eax
    cmpl $3, %ebx
    jb 1f
    movl 0x370(%r14), %eax
1:
    leaq msg_exit_error(%rip), %rsi
    call line
    xorl %eax, %eax
    cmpl $6, %ebx
    jb 1f
    movl 0x2f0(%r14), %eax
1:
    leaq msg_exit_cmci(%rip), %rsi
    call line
    movl %r15d, %eax
    andl $0xfffffeff, %eax
    movl %eax, 0xf0(%r14)
    movl 0xf0(%r14), %eax
    leaq msg_disabled_svr(%rip), %rsi
    call line
    movl 0x360(%r14), %eax
    leaq msg_disabled_initial(%rip), %rsi
    call line
    movl $0x400, 0x360(%r14)
    movl 0x360(%r14), %eax
    leaq msg_disabled_lint(%rip), %rsi
    call line
    movl %r15d, %eax
    orl $0x100, %eax
    movl %eax, 0xf0(%r14)
    movl 0xf0(%r14), %eax
    leaq msg_enabled_svr(%rip), %rsi
    call line
    movl $0x400, 0x360(%r14)
    movl 0x360(%r14), %eax
    leaq msg_enabled_lint(%rip), %rsi
    call line
    movq ap_page(%rip), %r12
    movl %r15d, %eax
    andl $0xfffffeff, %eax
    movl %eax, 0xf0(%r14)
    call start_ap
    leaq msg_disabled_ap(%rip), %rsi
    call line
    movl (ap_svr-ap_start)(%r12), %eax
    leaq msg_disabled_ap_svr(%rip), %rsi
    call line
    movl (ap_id-ap_start)(%r12), %eax
    leaq msg_disabled_ap_id(%rip), %rsi
    call line
.ifdef pouf_moffs_probe
    /* MOV EAX, moffs32 with an absolute 64-bit offset. */
    .byte 0xa1
    .quad 0xfee00300
.else
.ifdef pouf_chain_probe
    leaq 0x300(%r14), %r11
    movl (%r11), %eax
.else
    movl 0x300(%r14), %eax
.endif
.endif
    leaq msg_disabled_icr(%rip), %rsi
    call line
    movl 0x280(%r14), %eax
    leaq msg_disabled_esr(%rip), %rsi
    call line
    movl %r15d, %eax
    orl $0x100, %eax
    movl %eax, 0xf0(%r14)
    call start_ap
    leaq msg_enabled_ap(%rip), %rsi
    call line
    movl (ap_svr-ap_start)(%r12), %eax
    leaq msg_enabled_ap_svr(%rip), %rsi
    call line
    movl (ap_id-ap_start)(%r12), %eax
    leaq msg_enabled_ap_id(%rip), %rsi
    call line
.ifdef pouf_moffs_probe
    /* MOV EAX, moffs32 with an absolute 64-bit offset. */
    .byte 0xa1
    .quad 0xfee00300
.else
.ifdef pouf_chain_probe
    leaq 0x300(%r14), %r11
    movl (%r11), %eax
.else
    movl 0x300(%r14), %eax
.endif
.endif
    leaq msg_enabled_icr(%rip), %rsi
    call line
    movl 0x280(%r14), %eax
    leaq msg_enabled_esr(%rip), %rsi
    call line
    cmpl $1, (ap_marker-ap_start)(%r12)
    jne fail_ap
    /* Install x64 gates for fixed vector 0x40 and NMI vector 2. */
    leaq idt64(%rip), %rdi
    leaq bsp_irq(%rip), %rax
    movw %ax, 0x400(%rdi)
    movw %cs, %cx
    movw %cx, 0x402(%rdi)
    movb $0, 0x404(%rdi)
    movb $0x8e, 0x405(%rdi)
    shrq $16, %rax
    movw %ax, 0x406(%rdi)
    shrq $16, %rax
    movl %eax, 0x408(%rdi)
    movl $0, 0x40c(%rdi)
    leaq bsp_nmi(%rip), %rax
    movw %ax, 0x20(%rdi)
    movw %cs, %cx
    movw %cx, 0x22(%rdi)
    movb $0, 0x24(%rdi)
    movb $0x8e, 0x25(%rdi)
    shrq $16, %rax
    movw %ax, 0x26(%rdi)
    shrq $16, %rax
    movl %eax, 0x28(%rdi)
    movl $0, 0x2c(%rdi)
    movq %rdi, idt64_desc+2(%rip)
    lidt idt64_desc(%rip)
    movb $0xff, %al
    outb %al, $0x21
    outb %al, $0xa1
    orl $0x10000, 0x320(%r14)  /* timer */
    orl $0x10000, 0x340(%r14)  /* performance counter */
    orl $0x10000, 0x350(%r14)  /* LINT0 */
    orl $0x10000, 0x360(%r14)  /* LINT1 */
    orl $0x10000, 0x370(%r14)  /* error */
    movl $0, 0x80(%r14)
    sti
.ifdef pouf_fresh_icr_probe
    /* A fixed self-IPI changes the real ICR after the suppressed startup. */
    movl $0x40040, %eax
    call send_ipi
    movl 0x300(%r14), %eax
    leaq msg_forwarded_icr(%rip), %rsi
    call line
    cli
    movl %r15d, %eax
    andl $0xfffffeff, %eax
    movl %eax, 0xf0(%r14)
    movl 0x300(%r14), %eax
    leaq msg_later_disabled_icr(%rip), %rsi
    call line
    movl %r15d, %eax
    orl $0x100, %eax
    movl %eax, 0xf0(%r14)
    sti
.endif
    call fixed_probe
    leaq msg_enabled_fixed(%rip), %rsi
    call line
    movl (ap_icr-ap_start)(%r12), %eax
    leaq msg_enabled_sender_icr(%rip), %rsi
    call line
    movl (ap_esr-ap_start)(%r12), %eax
    leaq msg_enabled_sender_esr(%rip), %rsi
    call line
    cli
    movl %r15d, %eax
    andl $0xfffffeff, %eax
    movl %eax, 0xf0(%r14)
    sti
    call fixed_probe
    leaq msg_disabled_fixed(%rip), %rsi
    call line
    movl (ap_icr-ap_start)(%r12), %eax
    leaq msg_disabled_sender_icr(%rip), %rsi
    call line
    movl (ap_esr-ap_start)(%r12), %eax
    leaq msg_disabled_sender_esr(%rip), %rsi
    call line
    cli
    movl fixed_count(%rip), %edi
    movl %r15d, %eax
    orl $0x100, %eax
    movl %eax, 0xf0(%r14)
    sti
    movl $0x1000000, %ecx
1:  cmpl %edi, fixed_count(%rip)
    jne 2f
    pause
    loop 1b
2:  movl fixed_count(%rip), %eax
    subl %edi, %eax
    leaq msg_reenabled_fixed(%rip), %rsi
    call line
    cli
    call nmi_probe
    leaq msg_enabled_nmi(%rip), %rsi
    call line
    movl (ap_icr-ap_start)(%r12), %eax
    leaq msg_nmi_enabled_icr(%rip), %rsi
    call line
    movl (ap_esr-ap_start)(%r12), %eax
    leaq msg_nmi_enabled_esr(%rip), %rsi
    call line
    movl %r15d, %eax
    andl $0xfffffeff, %eax
    movl %eax, 0xf0(%r14)
    call nmi_probe
    leaq msg_disabled_nmi(%rip), %rsi
    call line
    movl (ap_icr-ap_start)(%r12), %eax
    leaq msg_nmi_disabled_icr(%rip), %rsi
    call line
    movl (ap_esr-ap_start)(%r12), %eax
    leaq msg_nmi_disabled_esr(%rip), %rsi
    call line
    movl nmi_count(%rip), %edi
    movl %r15d, %eax
    orl $0x100, %eax
    movl %eax, 0xf0(%r14)
    movl $0x1000000, %ecx
1:  cmpl %edi, nmi_count(%rip)
    jne 2f
    pause
    loop 1b
2:  movl nmi_count(%rip), %eax
    subl %edi, %eax
    leaq msg_reenabled_nmi(%rip), %rsi
    call line
    leaq msg_pass(%rip), %rsi
    call puts
.ifndef pouf_reset_hold
    movl $0x10, %eax
    movw $0xf4, %dx
    outl %eax, %dx
.endif
halt:
    hlt
    jmp halt
fail_mode:
    leaq msg_mode(%rip), %rsi
    jmp fail
fail_map:
    leaq msg_map(%rip), %rsi
    jmp fail
fail_alloc:
    leaq msg_alloc(%rip), %rsi
    jmp fail
fail_ap:
    leaq msg_ap_failed(%rip), %rsi
    jmp fail
fail_exit:
    leaq msg_fail_exit(%rip), %rsi
fail:
    call puts
    movl $0x11, %eax
    movw $0xf4, %dx
    outl %eax, %dx
    jmp halt
/* Q35 with two vCPUs assigns the AP physical APIC ID 1. */
start_ap:
    movl $0, (ap_marker-ap_start)(%r12)
    movl $0, (ap_svr-ap_start)(%r12)
    movl $0, (ap_id-ap_start)(%r12)
    movl $0, 0x280(%r14)
    movl $0x01000000, 0x310(%r14)
    movl $0xc500, %eax
    call send_ipi
    call delay
    movl $0x8500, %eax
    call send_ipi
    call delay
    movl %r12d, %eax
    shrl $12, %eax
    orl $0x600, %eax
    call send_ipi
    call delay
    movl %r12d, %eax
    shrl $12, %eax
    orl $0x600, %eax
    call send_ipi
    movl $0x1000000, %ecx
1:  cmpl $0, (ap_marker-ap_start)(%r12)
    jne 2f
    pause
    loop 1b
2:  movl (ap_marker-ap_start)(%r12), %eax
    ret
send_ipi:
.ifdef pouf_moffs_probe
    /* MOV moffs32, EAX with an absolute 64-bit offset. */
    .byte 0xa3
    .quad 0xfee00300
.else
.ifdef pouf_chain_probe
    leaq 0x300(%r14), %r11
    movl %eax, (%r11)
.else
    movl %eax, 0x300(%r14)
.endif
.endif
    movl $0x100000, %ecx
1:  testl $0x1000, 0x300(%r14)
    jz 2f
    pause
    loop 1b
    leaq msg_ipi_timeout(%rip), %rsi
    jmp fail
2:  ret
delay:
    movl $0x20000, %ecx
1:  pause
    loop 1b
    ret
fixed_probe:
    movl fixed_count(%rip), %edi
    movl $0, (ap_ack-ap_start)(%r12)
    movl $1, (ap_command-ap_start)(%r12)
    movl $0x1000000, %ecx
1:  cmpl $1, (ap_ack-ap_start)(%r12)
    je 2f
    pause
    loop 1b
    leaq msg_fixed_timeout(%rip), %rsi
    jmp fail
2:  movl $0x1000000, %ecx
3:  cmpl %edi, fixed_count(%rip)
    jne 4f
    pause
    loop 3b
4:  movl fixed_count(%rip), %eax
    subl %edi, %eax
    ret
bsp_irq:
    pushq %rax
    incl fixed_count(%rip)
    movl $0, 0xb0(%r14)
    popq %rax
    iretq
nmi_probe:
    movl nmi_count(%rip), %edi
    movl $0, (ap_ack-ap_start)(%r12)
    movl $2, (ap_command-ap_start)(%r12)
    movl $0x1000000, %ecx
1:  cmpl $1, (ap_ack-ap_start)(%r12)
    je 2f
    pause
    loop 1b
    leaq msg_nmi_timeout(%rip), %rsi
    jmp fail
2:  movl $0x1000000, %ecx
3:  cmpl %edi, nmi_count(%rip)
    jne 4f
    pause
    loop 3b
4:  movl nmi_count(%rip), %eax
    subl %edi, %eax
    ret
bsp_nmi:
    incl nmi_count(%rip)
    iretq
line:
    pushq %rbx
    pushq %rax
    call puts
    popq %rbx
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
    popq %rbx
    ret
puts:
    lodsb
    testb %al, %al
    jz 1f
    outb %al, $0xe9
    jmp puts
1:  ret
msg_entry: .asciz "entry_svr="
msg_exit: .asciz "exit_svr="
msg_disabled_svr: .asciz "svr_disabled="
msg_disabled_initial: .asciz "lint_after_disable="
msg_disabled_lint: .asciz "lint_disabled="
msg_enabled_svr: .asciz "svr_enabled="
msg_enabled_lint: .asciz "lint_enabled="
msg_exit_lint0: .asciz "exit_lint0="
msg_exit_lint1: .asciz "exit_lint1="
msg_exit_apic_version: .asciz "exit_apic_version="
msg_exit_timer: .asciz "exit_lvt_timer="
msg_exit_thermal: .asciz "exit_lvt_thermal="
msg_exit_performance: .asciz "exit_lvt_performance="
msg_exit_error: .asciz "exit_lvt_error="
msg_exit_cmci: .asciz "exit_lvt_cmci="
msg_disabled_ap: .asciz "disabled_ap_started="
msg_disabled_ap_svr: .asciz "disabled_ap_svr="
msg_disabled_ap_id: .asciz "disabled_ap_id="
msg_disabled_icr: .asciz "disabled_icr="
msg_forwarded_icr: .asciz "forwarded_icr="
msg_later_disabled_icr: .asciz "later_disabled_icr="
msg_disabled_esr: .asciz "disabled_esr="
msg_enabled_ap: .asciz "enabled_ap_started="
msg_enabled_ap_svr: .asciz "enabled_ap_svr="
msg_enabled_ap_id: .asciz "enabled_ap_id="
msg_enabled_icr: .asciz "enabled_icr="
msg_enabled_esr: .asciz "enabled_esr="
msg_enabled_fixed: .asciz "enabled_fixed_received="
msg_disabled_fixed: .asciz "disabled_fixed_received="
msg_reenabled_fixed: .asciz "reenabled_fixed_received="
msg_enabled_sender_icr: .asciz "enabled_sender_icr="
msg_enabled_sender_esr: .asciz "enabled_sender_esr="
msg_disabled_sender_icr: .asciz "disabled_sender_icr="
msg_disabled_sender_esr: .asciz "disabled_sender_esr="
msg_enabled_nmi: .asciz "enabled_nmi_received="
msg_disabled_nmi: .asciz "disabled_nmi_received="
msg_reenabled_nmi: .asciz "reenabled_nmi_received="
msg_nmi_enabled_icr: .asciz "nmi_enabled_sender_icr="
msg_nmi_enabled_esr: .asciz "nmi_enabled_sender_esr="
msg_nmi_disabled_icr: .asciz "nmi_disabled_sender_icr="
msg_nmi_disabled_esr: .asciz "nmi_disabled_sender_esr="
msg_pass: .asciz "exit_boot_services=ok\n"
msg_mode: .asciz "unsupported_apic_mode\n"
msg_map: .asciz "get_memory_map_failed\n"
msg_alloc: .asciz "allocate_low_page_failed\n"
msg_fail_exit: .asciz "exit_boot_services_failed\n"
msg_ipi_timeout: .asciz "ipi_delivery_timeout\n"
msg_ap_failed: .asciz "enabled_ap_failed\n"
msg_fixed_timeout: .asciz "fixed_sender_timeout\n"
msg_nmi_timeout: .asciz "nmi_sender_timeout\n"
.ifdef pouf_handoff_hook
fail_hook:
    leaq msg_hook_failed(%rip), %rsi
    jmp fail
msg_hook_failed: .asciz "handoff_install_failed\n"
.endif
.code16
ap_start:
    cli
    movw %cs, %ax
    movw %ax, %ds
    xorl %eax, %eax
    movw %cs, %ax
    shll $4, %eax
    movl %eax, %edi
    lgdt (ap_gdt_desc-ap_start)
    movl %cr0, %eax
    orl $1, %eax
    movl %eax, %cr0
    ljmpl *(ap_far_ptr-ap_start)
.code32
ap_protected:
    movw $16, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movl $0x1b, %ecx
    rdmsr
    andl $0xfffff000, %eax
    movl 0xf0(%eax), %ebx
    movl %ebx, (ap_svr-ap_start)(%edi)
    movl 0x20(%eax), %ebx
    shrl $24, %ebx
    movl %ebx, (ap_id-ap_start)(%edi)
    orl $0x100, 0xf0(%eax)
    movl $0, (ap_command-ap_start)(%edi)
    movl $1, (ap_marker-ap_start)(%edi)
1:  movl (ap_command-ap_start)(%edi), %ebx
    cmpl $1, %ebx
    je 2f
    cmpl $2, %ebx
    jne 1b
    movl $0x400, %ebx           /* NMI IPI */
    jmp 3f
2:  movl $0x40, %ebx            /* fixed interrupt */
3:
    movl $0, 0x280(%eax)
    movl $0, 0x310(%eax)
    movl %ebx, 0x300(%eax)
4:  testl $0x1000, 0x300(%eax)
    jnz 4b
    movl 0x300(%eax), %ebx
    movl %ebx, (ap_icr-ap_start)(%edi)
    movl 0x280(%eax), %ebx
    movl %ebx, (ap_esr-ap_start)(%edi)
    movl $0, (ap_command-ap_start)(%edi)
    movl $1, (ap_ack-ap_start)(%edi)
    jmp 1b
.balign 8
ap_gdt:
    .quad 0
    .quad 0x00cf9a000000ffff
    .quad 0x00cf92000000ffff
ap_gdt_desc:
    .word ap_gdt_desc-ap_gdt-1
    .long 0
ap_far_ptr:
    .long 0
    .word 8
.balign 4
ap_marker: .long 0
ap_svr: .long 0
ap_id: .long 0
ap_command: .long 0
ap_ack: .long 0
ap_icr: .long 0
ap_esr: .long 0
ap_end:
.code64
.data
.balign 8
map_size: .quad 0
map_key: .quad 0
desc_size: .quad 0
desc_version: .long 0
.balign 8
ap_page: .quad 0
.ifdef pouf_handoff_hook
hook_initial_svr: .long 0
hook_crc: .long 0
hook_original_crc: .long 0
.balign 8
hook_original_exit: .quad 0
.endif
fixed_count: .long 0
nmi_count: .long 0
.balign 8
idt64_desc: .word 4095
    .quad 0
.balign 16
idt64: .space 4096
.balign 8
map_buffer: .space 131072
