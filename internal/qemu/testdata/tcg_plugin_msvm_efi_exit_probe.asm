; Project-owned x86-64 EFI ExitBootServices probe. UEFI 2.11 sections 4 and 7.
BITS 64
    sub rsp, 88
    mov r12, rcx                 ; EFI image handle
    mov r13, [rdx+96]            ; EFI_SYSTEM_TABLE.BootServices
    mov ecx, 2                   ; EfiLoaderData
    mov edx, 65536
    lea r8, [rsp+40]
    call [r13+64]                ; AllocatePool
    test rax, rax
    jnz failed
    mov r14d, 3
retry:
    mov qword [rsp+48], 65536
    lea rcx, [rsp+48]
    mov rdx, [rsp+40]
    lea r8, [rsp+56]
    lea r9, [rsp+64]
    lea rax, [rsp+72]
    mov [rsp+32], rax
    call [r13+56]                ; GetMemoryMap
    test rax, rax
    jnz failed
    mov rcx, r12
    mov rdx, [rsp+56]
    call [r13+232]               ; ExitBootServices
    test rax, rax
    jz passed
    dec r14d
    jnz retry
failed:
    mov dx, 0xf4
    mov al, 0x34
    out dx, al
    hlt
passed:
    mov dx, 0xf4
    mov al, 0x33
    out dx, al
    hlt
