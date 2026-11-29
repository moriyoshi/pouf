/* Controlled ARM64 Hyper-V HVC fixture. It reports P or F on PL011. */
.text
.global _start
_start:
    /* Single-vCPU GICv3 setup: unmask PPI 18 as group 1, install EL1 vectors. */
    adr x8, vectors
    msr vbar_el1, x8
    isb
    ldr x22, =0x08000000
    ldr x23, =0x080a0000
    add x24, x23, #0x10, lsl #12
    str wzr, [x23, #0x14]
    mov w8, #0x40000
    str w8, [x24, #0x80]
    str w8, [x24, #0x100]
    mov w8, #0x80
    strb w8, [x24, #0x412]
    mov w8, #0x12
    str w8, [x22]
    dsb sy
    mov x8, #1
    msr icc_sre_el1, x8
    isb
    mov x8, #0xff
    msr icc_pmr_el1, x8
    mov x8, #1
    msr icc_igrpen1_el1, x8
    isb
    msr daifclr, #2
    isb
    mov w25, #'1'
    /* EL0 must not be allowed to use the Hyper-V HVC interface. */
    adr x8, el0_probe
    msr elr_el1, x8
    mov x8, #0
    msr spsr_el1, x8
    eret
el0_probe:
    ldr x0, =0x8600ff01
el0_hvc:
    hvc #0
    b fail
el0_return:
    mov w25, #'2'
    msr daifclr, #2
    isb
    /* A non-Hyper-V SMCCC call must reach QEMU's PSCI service. */
    ldr x0, =0x84000000
    hvc #0
    tbnz x0, #31, fail
    lsr x4, x0, #16
    cmp x4, #1
    b.hi fail
.ifdef GUEST_SMCCC11
    /* Verify the optional discovery shim without changing other PSCI calls. */
    ldr x0, =0x8400000a
    ldr x1, =0x80000000
    hvc #0
    cbnz x0, fail
    ldr x0, =0x80000000
    hvc #0
.ifdef GUEST_SMCCC12
    ldr x4, =0x10002
.else
    ldr x4, =0x10001
.endif
    cmp x0, x4
    b.ne fail
    ldr x0, =0x80000001
    ldr x1, =0xffffffff
    hvc #0
    cmn w0, #1
    b.ne fail
    ldr x0, =0x80000001
    ldr x1, =0x80000001
    hvc #0
    cbnz x0, fail
.endif
    mov w25, #'F'
    /* Enable a 39-bit stage-1 translation with an alias of guest RAM. */
    adr x8, translation_table
    msr ttbr0_el1, x8
    ldr x8, =0x200800019
    msr tcr_el1, x8
    ldr x8, =0x04ff
    msr mair_el1, x8
    dsb sy
    tlbi vmalle1
    dsb sy
    isb
    mrs x8, sctlr_el1
    orr x8, x8, #1
    msr sctlr_el1, x8
    isb
    adr x10, alias_hvc
    ldr x11, =0x40000000
    add x10, x10, x11
    blr x10
    ldr x0, =0x8600ff01
    hvc #0
    ldr x4, =0x4d32ba58
    cmp x0, x4
    b.ne fail
    ldr x4, =0xcd244764
    cmp x1, x4
    b.ne fail
    ldr x4, =0x8eef6c75
    cmp x2, x4
    b.ne fail
    ldr x4, =0x16597024
    cmp x3, x4
    b.ne fail
    ldr x0, =0x46000001
    ldr x1, =0x100010051
    mov x2, #-1
    ldr x3, =0xfffffffe
    ldr x4, =0x90002
    mov x5, #0
    mov x6, #0x1234
    mov x7, #0
    hvc #0
    ldr x4, =0x100000000
    cmp x0, x4
    b.ne fail
    ldr x0, =0x46000001
    ldr x1, =0x100010050
    mov x2, #-1
    ldr x3, =0xfffffffe
    ldr x4, =0x90002
    hvc #0
    ldr x4, =0x100000000
    cmp x0, x4
    b.ne fail
    mov x4, #0x1234
    cmp x6, x4
    b.ne fail
    cbnz x7, fail
.ifdef GUEST_MODE
    ldr x0, =0x46000001
    ldr x1, =0x100010050
    mov x2, #-1
    ldr x3, =0xfffffffe
    ldr x4, =0x90002
    hvc #0
    ldr x4, =0x100000000
    cmp x0, x4
    b.ne fail
    mov x4, #0x1234
    cmp x6, x4
    b.ne fail
    cbnz x7, fail
.else
    ldr x0, =0x100010050
    mov x1, #-1
    ldr x2, =0xfffffffe
    ldr x3, =0x90002
    hvc #1
    ldr x4, =0x100000000
    cmp x0, x4
    b.ne fail
    mov x4, #0x1234
    cmp x15, x4
    b.ne fail
    cbnz x16, fail
.endif
    /* Slow Set/Get reads input and writes output in guest physical RAM. */
    ldr x0, =0x46000001
    ldr x1, =0x100000051
    adr x2, slow_set
    mov x3, #0
    hvc #0
    ldr x4, =0x100000000
    cmp x0, x4
    b.ne fail
    ldr x0, =0x46000001
    ldr x1, =0x100000050
    adr x2, slow_get
    adr x3, slow_result
    hvc #0
    ldr x4, =0x100000000
    cmp x0, x4
    b.ne fail
    adr x4, slow_result
    ldr x5, [x4]
    mov x6, #0xabcd
    cmp x5, x6
    b.ne fail
    ldr x5, [x4, #8]
    cbnz x5, fail
    /* A signal on the unopened VMBus connection returns INVALID_CONNECTION_ID. */
    ldr x0, =0x46000001
    ldr x1, =0x1005d
    mov x2, #0x1001
    hvc #0
    cmp x0, #18
    b.ne fail
    /* Set up SynIC pages, SINT2 and its controller. */
    adr x11, synic_settings
    adr x12, message_page
    orr x12, x12, #1
    str x12, [x11, #32]
    adr x12, event_page
    orr x12, x12, #1
    str x12, [x11, #64]
    ldr x0, =0x46000001
    ldr x1, =0x400000051
    mov x2, x11
    hvc #0
    ldr x4, =0x400000000
    cmp x0, x4
    b.ne fail
    /* Contact includes separate interrupt and monitor pages. */
    adr x11, contact
    adr x12, interrupt_page
    str x12, [x11, #32]
    adr x12, monitor1_page
    str x12, [x11, #40]
    adr x12, monitor2_page
    str x12, [x11, #48]
    ldr x0, =0x46000001
    mov x1, #0x5c
    mov x2, x11
    hvc #0
    cbnz x0, fail
    adr x4, message_page
    ldr w5, [x4, #0x210]
    cmp w5, #15
    b.ne fail
    ldrb w5, [x4, #0x218]
    cmp w5, #1
    b.ne fail
    /* The host's SynIC callback must have delivered PPI 18 through the GIC. */
    adr x4, irq_record
    mov x6, #0x100000
2:  ldr w5, [x4]
    cbnz w5, 3f
    subs x6, x6, #1
    b.ne 2b
    b fail
3:  cmp w5, #18
    b.ne fail
.ifdef HALT_PROBE
    /* No guest timer is armed. The host must observe this vCPU halt before
     * sending the second PPI, so the next interrupt must wake WFI. */
    str wzr, [x4]
    ldr x0, =0x09000000
    mov w1, #'H'
    str w1, [x0]
    dsb sy
4:  wfi
    ldr w5, [x4]
    cbz w5, 4b
    cmp w5, #18
    b.ne fail
.endif
    mov w1, #'P'
    b output
fail:
    mov w1, w25
output:
    ldr x0, =0x09000000
    str w1, [x0]
1:  wfi
    b 1b
alias_hvc:
    ldr x0, =0x8600ff01
    hvc #0
    ldr x4, =0x4d32ba58
    cmp x0, x4
    b.ne fail
    ret
.ltorg
.balign 2048
vectors:
    b fail
    .org vectors + 0x80
    b irq_handler
    .org vectors + 0x280
    b irq_handler
    .org vectors + 0x400
    b el0_exception
    .org vectors + 0x480
    b irq_handler
    .org vectors + 0x680
    b irq_handler
    .org vectors + 0x800
irq_handler:
    mrs x20, icc_iar1_el1
    adr x21, irq_record
    str w20, [x21]
    msr icc_eoir1_el1, x20
    isb
    eret
el0_exception:
    mrs x8, esr_el1
    lsr x8, x8, #26
    cbnz x8, fail
    mrs x8, elr_el1
    adr x9, el0_hvc
    cmp x8, x9
    b.ne fail
    adr x8, el0_return
    msr elr_el1, x8
    mov x8, #0x3c5
    msr spsr_el1, x8
    eret
.balign 16
irq_record:
    .long 0
.balign 16
slow_set:
    .quad -1
    .long 0xfffffffe, 0
    .long 0x90002, 0
    .quad 0
    .quad 0xabcd, 0
.balign 16
slow_get:
    .quad -1
    .long 0xfffffffe, 0
    .long 0x90002
.balign 16
slow_result:
    .quad -1, -1
.balign 16
synic_settings:
    .quad -1
    .long 0xfffffffe, 0
    .long 0xa0013, 0
    .quad 0, 0, 0
    .long 0xa0012, 0
    .quad 0, 0, 0
    .long 0xa0002, 0
.ifdef GUEST_MODE
    .quad 0, 18, 0
.else
    .quad 0, 0x51, 0
.endif
    .long 0xa0010, 0
    .quad 0, 1, 0
.balign 16
contact:
    .long 1, 0, 1, 40
    .long 14, 0, 0x30000, 0
    .quad 0, 0, 0
    .space 200
.balign 4096
message_page:
    .space 4096
event_page:
    .space 4096
interrupt_page:
    .space 4096
monitor1_page:
    .space 4096
monitor2_page:
    .space 4096
.balign 4096
translation_table:
    .quad 0x405, 0x40000401, 0x40000401
    .space 4096 - 24
