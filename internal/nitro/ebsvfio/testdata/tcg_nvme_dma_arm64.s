.global _start
_start:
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
    mov x21, #0x09000000
    str w0, [x21]
    mov x20, #0x40000000
    add x20, x20, #0x2000
1:  ldr w0, [x20]
    cbz w0, 1b
    dsb sy
    ic iallu
    dsb sy
    isb
    blr x19
    add w0, w0, #48
    str w0, [x21]
2:  wfe
    b 2b
