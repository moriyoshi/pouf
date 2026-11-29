// Original bare-metal guest for the vfio-user/qtest scheduling diagnostic.
.global _start
_start:
    mov x21, #0x09000000
    mov w0, #'R'
    str w0, [x21]
    mov x20, #0x40000000
    add x20, x20, #0x2000
1:  ldr w0, [x20]
    cbz w0, 1b
    mov x19, #0x10000000
    add x19, x19, #0x100
    cmp w0, #3
    b.eq 5f
    cmp w0, #1
    b.ne 2f
    str w0, [x19]
    b 3f
2:  ldr w0, [x19]
3:  mov w0, #'D'
    str w0, [x21]
4:  wfe
    b 4b
5:  str w0, [x19]
    ldr w0, [x19]
    b 3b
