; Single-vCPU real-mode diagnostic of x86 MSVM firmware selector/data ports.
; It is not a firmware boot. Exit 93 only after the host publishes generation.
BITS 16
ORG 0x7c00
    cli
    xor ax, ax
    mov ds, ax
    mov ss, ax
    mov sp, 0x7b00
    mov dx, 0x28
    mov eax, 0x37
    out dx, eax
    mov dx, 0x2c
    in eax, dx
    test eax, eax
    jnz bad
    mov dx, 0x28
    mov eax, 0x28
    out dx, eax
    mov dx, 0x2c
    in eax, dx
    cmp eax, 1
    jne bad
    mov dx, 0x28
    mov eax, 0x0e
    out dx, eax
    mov dx, 0x2c
    mov eax, 0x1000
    out dx, eax
    mov dx, 0x28
    mov eax, 0x0f
    out dx, eax
    mov dx, 0x2c
    xor eax, eax
    out dx, eax
    cmp byte [0x1000], 1
    jne bad
    mov dx, 0xf4
    mov al, 46
    out dx, al
    hlt
bad:
    mov dx, 0xf4
    mov al, 47
    out dx, al
    hlt
