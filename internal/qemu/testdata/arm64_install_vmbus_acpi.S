/* Test-only UEFI application: install the local VMBus SSDT and return. */
.text
.global efi_main
efi_main:
    stp x29, x30, [sp, #-64]!
    stp x19, x20, [sp, #16]
    stp x21, x22, [sp, #32]
    stp x23, x24, [sp, #48]
    mov x29, sp
    sub sp, sp, #0x500
    mov x19, x0
    str x1, [sp]
    ldr x20, [x1, #96]
    mov x9, x20       /* EFI_SYSTEM_TABLE.BootServices */
    cbz x9, failed
    ldr x9, [x9, #320]      /* EFI_BOOT_SERVICES.LocateProtocol */
    adr x0, acpi_protocol
    mov x1, #0
    add x2, sp, #16
    blr x9
    cbnz x0, done
    ldr x0, [sp, #16]
    cbz x0, failed
    ldr x9, [x0]            /* EFI_ACPI_TABLE_PROTOCOL.InstallAcpiTable */
    adr x1, table
    mov x2, #(table_end - table)
    add x3, sp, #24
    blr x9
    cbnz x0, done
.ifdef POUF_FADT_HV
    /* Test-only: find the existing ACPI 2.0 XSDT and change the FADT
     * hypervisor vendor field, retaining all platform-specific FADT fields. */
    ldr x9, [sp]
    ldr x10, [x9, #104]
    cmp x10, #1024
    b.hi failed
    ldr x11, [x9, #112]
    adr x12, acpi20_guid
    ldp x13, x14, [x12]
find_rsdp:
    cbz x10, failed
    ldp x15, x16, [x11]
    cmp x15, x13
    b.ne next_config
    cmp x16, x14
    b.eq found_rsdp
next_config:
    add x11, x11, #24
    sub x10, x10, #1
    b find_rsdp
found_rsdp:
    ldr x11, [x11, #16]
    cbz x11, failed
    ldr x15, [x11]
    ldr x16, =0x2052545020445352
    cmp x15, x16
    b.ne failed
    ldrb w15, [x11, #15]
    cmp w15, #2
    b.lo failed
    ldr x12, [x11, #24]
    cbz x12, failed
    ldr w15, [x12]
    ldr w16, =0x54445358
    cmp w15, w16
    b.ne failed
    ldr w13, [x12, #4]
    cmp w13, #36
    b.lo failed
    cmp w13, #4096
    b.hi failed
    sub w13, w13, #36
    tst w13, #7
    b.ne failed
    lsr w13, w13, #3
    add x12, x12, #36
find_fadt:
    cbz w13, failed
    ldr x14, [x12], #8
    cbz x14, failed
    ldr w15, [x14]
    ldr w16, =0x50434146
    cmp w15, w16
    b.eq found_fadt
    sub w13, w13, #1
    b find_fadt
found_fadt:
    ldr w13, [x14, #4]
    cmp w13, #276
    b.lo failed
    cmp w13, #4096
    b.hi failed
    adr x15, hypervisor_vendor
    ldr x16, [x15]
    add x15, x14, #268
    str x16, [x15]
    strb wzr, [x14, #9]
    mov w16, #0
    mov x17, #0
checksum_fadt:
    ldrb w8, [x14, x17]
    add w16, w16, w8
    add x17, x17, #1
    cmp x17, x13
    b.lo checksum_fadt
    neg w16, w16
    strb w16, [x14, #9]
    ldr x9, =0x09000000
    adr x10, fadt_marker
5:  ldrb w11, [x10], #1
    cbz w11, 6f
    str w11, [x9]
    b 5b
6:
.endif
    ldr x9, =0x09000000
    adr x10, install_marker
1:  ldrb w11, [x10], #1
    cbz w11, 2f
    str w11, [x9]
    b 1b
2:
    /* Never load this installer recursively from its own device. */
    mov x0, x19
    adr x1, loaded_image_protocol
    add x2, sp, #8
    ldr x9, [x20, #152]
    blr x9
    cbnz x0, done
    ldr x9, [sp, #8]
    ldr x9, [x9, #24]
    str x9, [sp, #8]
    /* LocateHandleBuffer(ByProtocol, SimpleFileSystem, NULL, &n, &handles). */
    ldr x9, [x20, #312]
    mov x0, #2
    adr x1, filesystem_protocol
    mov x2, #0
    add x3, sp, #32
    add x4, sp, #40
    blr x9
    cbnz x0, done
    ldr x21, [sp, #40]
    ldr x22, [sp, #32]
    mov x23, #0
next_handle:
    cmp x23, x22
    b.hs failed
    ldr x0, [x21, x23, lsl #3]
    add x23, x23, #1
    ldr x9, [sp, #8]
    cmp x0, x9
    b.eq next_handle
    adr x1, device_path_protocol
    add x2, sp, #48
    ldr x9, [x20, #152]
    blr x9
    cbnz x0, next_handle
    ldr x11, [sp, #48]
    add x24, sp, #0x80
    mov x12, x24
    mov x14, #0
copy_node:
    ldrb w15, [x11]
    ldrh w13, [x11, #2]
    cmp w13, #4
    b.lo next_handle
    cmp w15, #0x7f
    b.eq end_node
    add x14, x14, x13
    cmp x14, #960
    b.hi next_handle
copy_byte:
    ldrb w15, [x11], #1
    strb w15, [x12], #1
    subs w13, w13, #1
    b.ne copy_byte
    b copy_node
end_node:
    ldrb w15, [x11, #1]
    cmp w15, #0xff
    b.ne next_handle
    cmp w13, #4
    b.ne next_handle
    mov w15, #4
    strb w15, [x12]
    strb w15, [x12, #1]
    mov w15, #(filepath_end - filepath + 4)
    strh w15, [x12, #2]
    add x12, x12, #4
    adr x11, filepath
    mov x13, #(filepath_end - filepath)
copy_path:
    ldrb w15, [x11], #1
    strb w15, [x12], #1
    subs x13, x13, #1
    b.ne copy_path
    mov w15, #0x7f
    strb w15, [x12]
    mov w15, #0xff
    strb w15, [x12, #1]
    mov w15, #4
    strh w15, [x12, #2]
    mov x0, #0
    mov x1, x19
    mov x2, x24
    mov x3, #0
    mov x4, #0
    add x5, sp, #56
    ldr x9, [x20, #200]
    blr x9
    cbnz x0, next_handle
    ldr x9, =0x09000000
    adr x10, chain_marker
3:  ldrb w11, [x10], #1
    cbz w11, 4f
    str w11, [x9]
    b 3b
4:
    ldr x0, [sp, #56]
    mov x1, #0
    mov x2, #0
    ldr x9, [x20, #208]
    blr x9
    b done
failed:
    mov x0, #2
    movk x0, #0x8000, lsl #48
done:
    add sp, sp, #0x500
    ldp x19, x20, [sp, #16]
    ldp x21, x22, [sp, #32]
    ldp x23, x24, [sp, #48]
    ldp x29, x30, [sp], #64
    ret
.balign 8
acpi_protocol:
    .long 0xffe06bdd
    .short 0x6107, 0x46a6
    .byte 0x7b, 0xb2, 0x5a, 0x9c, 0x7e, 0xc5, 0x27, 0x5c
.ifdef POUF_FADT_HV
acpi20_guid:
    .long 0x8868e871
    .short 0xe4f1, 0x11d3
    .byte 0xbc, 0x22, 0x00, 0x80, 0xc7, 0x3c, 0x88, 0x81
hypervisor_vendor: .ascii "MsHyperV"
fadt_marker: .asciz "POUF_ARM64_FADT_HYPERV\n"
.balign 8
.endif
filesystem_protocol:
    .long 0x964e5b22
    .short 0x6459, 0x11d2
    .byte 0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b
loaded_image_protocol:
    .long 0x5b1b31a1
    .short 0x9562, 0x11d2
    .byte 0x8e, 0x3f, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b
device_path_protocol:
    .long 0x09576e91
    .short 0x6d3f, 0x11d2
    .byte 0x8e, 0x39, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b
filepath:
    .short 0x5c, 'E', 'F', 'I', 0x5c, 'B', 'O', 'O', 'T', 0x5c
    .short 'B', 'O', 'O', 'T', 'A', 'A', '6', '4', '.', 'E', 'F', 'I', 0
filepath_end:
install_marker: .asciz "POUF_ARM64_ACPI_INSTALLED\n"
chain_marker: .asciz "POUF_ARM64_EFI_CHAINED\n"
.balign 8
table:
    .incbin "testdata/arm64_vmbus_probe.aml"
table_end:
.ltorg
