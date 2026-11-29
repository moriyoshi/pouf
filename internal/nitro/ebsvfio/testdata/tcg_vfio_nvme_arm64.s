// Original bare-metal ARM64 guest. Configures one PCI NVMe controller and
// reads a sector into code previously executed by TCG.
.global _start
_start:
    mov x21, #0x09000000
    mov x19, #0x40000000
    add x19, x19, #0x1000
    mov w0, #0x20
    movk w0, #0x5280, lsl #16
    str w0, [x19]
    mov w0, #0x03c0
    movk w0, #0xd65f, lsl #16
    str w0, [x19, #4]
    dsb sy
    ic iallu
    dsb sy
    isb
    blr x19
    add w0, w0, #48
    str w0, [x21]

    // Queue memory may retain data across a VM reset.
    mov x0, #0x40000000
    add x0, x0, #0x4000
    add x1, x0, #0x4000
0:  stp xzr, xzr, [x0], #16
    cmp x0, x1
    b.ne 0b

    // ECAM for bus 0, slot 1. Assign BAR0 and enable memory/bus mastering.
    movz x22, #0x8000
    movk x22, #0x1000, lsl #16
    movk x22, #0x40, lsl #32
    mov w0, #0x10000000
    str w0, [x22, #0x10]
    str wzr, [x22, #0x14]
    mov w0, #6
    strh w0, [x22, #4]
    mov x24, #0x10000000

    // Prepare Create I/O CQ and SQ in the admin submission queue.
    mov x23, #0x40000000
    add x23, x23, #0x4000
    mov w0, #5
    movk w0, #1, lsl #16
    str w0, [x23]
    mov x0, #0x40000000
    add x0, x0, #0x6000
    str x0, [x23, #24]
    mov w0, #1
    movk w0, #3, lsl #16
    str w0, [x23, #40]
    mov w0, #1
    str w0, [x23, #44]
    add x27, x23, #64
    mov w0, #1
    movk w0, #2, lsl #16
    str w0, [x27]
    mov x0, #0x40000000
    add x0, x0, #0x7000
    str x0, [x27, #24]
    mov w0, #1
    movk w0, #3, lsl #16
    str w0, [x27, #40]
    mov w0, #1
    movk w0, #1, lsl #16
    str w0, [x27, #44]
    dsb sy

    mov w0, #3
    movk w0, #3, lsl #16
    str w0, [x24, #0x24]
    str x23, [x24, #0x28]
    mov x25, #0x40000000
    add x25, x25, #0x5000
    str x25, [x24, #0x30]
    mov w0, #1
    movk w0, #0x46, lsl #16
    str w0, [x24, #0x14]
1:  ldr w0, [x24, #0x1c]
    tbz w0, #0, 1b
    add x26, x24, #0x1000
    mov w0, #2
    str w0, [x26]
2:  ldrh w0, [x25, #14]
    tbz w0, #0, 2b
    cmp w0, #1
    b.ne fail
3:  ldrh w0, [x25, #30]
    tbz w0, #0, 3b
    cmp w0, #1
    b.ne fail

    // Submit one-block NVMe Read to the I/O submission queue.
    mov x27, #0x40000000
    add x27, x27, #0x7000
    mov w0, #2
    movk w0, #3, lsl #16
    str w0, [x27]
    mov w0, #1
    str w0, [x27, #4]
    str x19, [x27, #24]
    dsb sy
    mov w0, #1
    str w0, [x26, #8]
    // Force a synchronous BAR read immediately after the doorbell.
    ldr w0, [x24, #0x1c]
    mov x25, #0x40000000
    add x25, x25, #0x6000
4:  ldrh w0, [x25, #14]
    tbz w0, #0, 4b
    cmp w0, #1
    b.ne fail
    dsb sy
    ic iallu
    dsb sy
    isb
    blr x19
    add w0, w0, #48
    str w0, [x21]
5:  wfe
    b 5b
fail:
    mov w0, #'E'
    str w0, [x21]
    b 5b
