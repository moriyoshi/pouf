; Original UEFI AllocatePages and memory read/write probe.
; UEFI 2.11 sections 7.2.1 and 7.2.2 define AllocatePages and FreePages.
; Request a page near the end of the selected Q35 split-memory layout.
BITS 64
    sub rsp, 56
    mov r12, [rdx+96]             ; EFI_SYSTEM_TABLE.BootServices
%ifdef POUF_HIGH_RAM_8192
    mov rax, 0x260000000          ; 9.5 GiB
%else
    mov rax, 0x1e0000000          ; 7.5 GiB
%endif
    mov [rsp+32], rax
    mov ecx, 2                    ; AllocateAddress
    mov edx, 2                    ; EfiLoaderData
    mov r8d, 1
    lea r9, [rsp+32]
    call [r12+40]                 ; AllocatePages
    test rax, rax
    jnz .fail
    mov rbx, [rsp+32]
%ifdef POUF_HIGH_RAM_8192
    mov rax, 0x260000000
%else
    mov rax, 0x1e0000000
%endif
    cmp rbx, rax
    jne .fail
    mov rax, 0x6937a5c2d41fe809
    mov [rbx], rax
    cmp [rbx], rax
    jne .fail
    mov rcx, rbx
    mov edx, 1
    call [r12+48]                 ; FreePages
    test rax, rax
    jnz .fail
%ifdef POUF_HIGH_RAM_8192
    mov rax, 0x280000000          ; first address beyond high RAM
%else
    mov rax, 0x200000000
%endif
    mov [rsp+32], rax
    mov ecx, 2                    ; AllocateAddress
    mov edx, 2                    ; EfiLoaderData
    mov r8d, 1
    lea r9, [rsp+32]
    call [r12+40]                 ; this page must not be offered
    test rax, rax
    jz .fail
    lea rsi, [rel success]
    jmp .print
.fail:
    lea rsi, [rel failure]
.print:
    lodsb
    test al, al
    jz .wait
    mov ah, al
    mov dx, 0x3fd
.ready:
    in al, dx
    test al, 0x20
    jz .ready
    mov dx, 0x3f8
    mov al, ah
    out dx, al
    jmp .print
.wait:
    hlt
    jmp .wait
success: db 'POUF_HIGH_RAM_OK_DONE', 0
failure: db 'POUF_HIGH_RAM_FAIL_DONE', 0
