; Single-vCPU long-mode firmware port ABI probe; not an MSVM firmware boot.
BITS 16
ORG 0x7c00
    cli
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov sp, 0x7b00
    sti
    mov bx, 0x7e00
    mov ax, 0x0201
    mov cx, 2
    xor dx, dx
    int 0x13
    jc bad16
    cli
    lgdt [gdt_desc]
    mov eax, cr0
    or eax, 1
    mov cr0, eax
    jmp 0x08:protected
bad16:
    mov dx, 0xf4
    mov al, 47
    out dx, al
    hlt
gdt:
    dq 0
    dq 0x00cf9a000000ffff
    dq 0x00cf92000000ffff
    dq 0x00af9a000000ffff
gdt_desc:
    dw gdt_desc-gdt-1
    dd gdt
    times 510-($-$$) db 0
    dw 0xaa55
BITS 32
protected:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov esp, 0x6f00
    cld
    xor eax, eax
    mov edi, 0x3000
    mov ecx, 3072
    rep stosd
    mov dword [0x3000], 0x4003
    mov dword [0x4000], 0x5003
    mov dword [0x5000], 0x83
    mov eax, cr4
    or eax, 0x20
    mov cr4, eax
    mov eax, 0x3000
    mov cr3, eax
    mov ecx, 0xc0000080
    rdmsr
    or eax, 0x100
    wrmsr
    mov eax, cr0
    or eax, 0x80000000
    mov cr0, eax
    jmp 0x18:long_mode
BITS 64
long_mode:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov rsp, 0x6f00
    mov dx, 0x28
    mov eax, 0x37
    out dx, eax
    mov dx, 0x2c
    in eax, dx
    test eax, eax
    jnz bad64
    mov dx, 0x28
    mov eax, 0x28
    out dx, eax
    mov dx, 0x2c
    in eax, dx
    cmp eax, 1
    jne bad64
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
    jne bad64
    mov dx, 0xf4
    mov al, 46
    out dx, al
    hlt
bad64:
    mov dx, 0xf4
    mov al, 47
    out dx, al
    hlt
    times 1024-($-$$) db 0
