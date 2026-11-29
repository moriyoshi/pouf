; Original EFI boot-services protocol probe. UEFI 2.11 sections 7, 13 and 14.
; Serial output reports PCI-root, NVMe and loaded-image protocol presence:
; 0 = EFI_NOT_FOUND, 1 = EFI_SUCCESS, E = another status.
BITS 64
    sub rsp, 56                   ; x64 ABI shadow space and aligned stack
    mov r12, [rdx+96]             ; EFI_SYSTEM_TABLE.BootServices
    mov r13b, 'E'
    lea rcx, [rel pci_root_guid]
    xor edx, edx
    lea r8, [rsp+32]
    call [r12+320]                ; LocateProtocol
    test rax, rax
    jz .root_found
    mov rdx, 0x800000000000000e  ; EFI_NOT_FOUND
    cmp rax, rdx
    jne .root_done
    mov r13b, '0'
    jmp .root_done
.root_found:
    mov r13b, '1'
.root_done:
    mov r14b, 'E'
    lea rcx, [rel nvme_guid]
    xor edx, edx
    lea r8, [rsp+32]
    call [r12+320]
    test rax, rax
    jz .nvme_found
    mov rdx, 0x800000000000000e
    cmp rax, rdx
    jne .nvme_done
    mov r14b, '0'
    jmp .nvme_done
.nvme_found:
    mov r14b, '1'
.nvme_done:
    mov r15b, 'E'
    lea rcx, [rel loaded_image_guid]
    xor edx, edx
    lea r8, [rsp+32]
    call [r12+320]
    test rax, rax
    jz .loaded_found
    mov rdx, 0x800000000000000e
    cmp rax, rdx
    jne .loaded_done
    mov r15b, '0'
    jmp .loaded_done
.loaded_found:
    mov r15b, '1'
.loaded_done:
    lea rsi, [rel message]
.next:
    lodsb
    test al, al
    jz .wait
    cmp al, '@'
    jne .check_nvme
    mov al, r13b
.check_nvme:
    cmp al, '#'
    jne .check_loaded
    mov al, r14b
.check_loaded:
    cmp al, '!'
    jne .write
    mov al, r15b
.write:
    mov ah, al
    mov dx, 0x3fd
.ready:
    in al, dx
    test al, 0x20
    jz .ready
    mov dx, 0x3f8
    mov al, ah
    out dx, al
    jmp .next
.wait:
    hlt
    jmp .wait
message: db 'POUF_EFI_R', '@', '_N', '#', '_L', '!', '_DONE', 0
align 8
pci_root_guid: dd 0x2f707ebb
    dw 0x4a1a, 0x11d4
    db 0x9a, 0x38, 0x00, 0x90, 0x27, 0x3f, 0xc1, 0x4d
nvme_guid: dd 0x52c78312
    dw 0x8edc, 0x4233
    db 0x98, 0xf2, 0x1a, 0x1a, 0xa5, 0xe3, 0x88, 0xa5
loaded_image_guid: dd 0x5b1b31a1
    dw 0x9562, 0x11d2
    db 0x8e, 0x3f, 0x00, 0xa0, 0xc9, 0x69, 0x72, 0x3b
