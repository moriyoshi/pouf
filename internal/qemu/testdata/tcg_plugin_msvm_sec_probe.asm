; Single-vCPU diagnostic handoff to a caller-supplied MSVM SEC image.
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
    mov edi, 0x5000
    mov eax, 0x83
    mov ecx, 32
map_pages:
    mov [edi], eax
    add eax, 0x200000
    add edi, 8
    loop map_pages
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
    ; These two unique 64-bit placeholders are replaced by the test after
    ; validating the firmware image. The SEC entry initializes its own stack.
    mov rbp, 0x1122334455667788
    xor r8d, r8d
    xor r9d, r9d
    xor r10d, r10d
    xor r11d, r11d
    xor r12d, r12d
    xor eax, eax
    mov di, 0x5042
    mov rax, 0x8877665544332211
    jmp rax
    times 1024-($-$$) db 0
