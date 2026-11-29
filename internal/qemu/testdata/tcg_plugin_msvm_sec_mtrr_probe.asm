; Single-vCPU MSVM SEC diagnostic with verified test-only MTRRs.
; Architectural reference: Intel SDM Vol. 3, MTRR initialization and
; fixed/variable memory types: https://cdrdv2-public.intel.com/835754/253668-sdm-vol-3a.pdf
BITS 16
ORG 0x7c00
%ifdef POUF_Q35_SPLIT
%ifndef POUF_PCIE_Q35
    %error "Q35 split RAM requires the PCIe mapping"
%endif
%ifndef POUF_RAM_2048
    %error "Q35 split RAM requires the 2 GiB low-memory layout"
%endif
%ifdef POUF_Q35_HIGH_1024
%ifdef POUF_Q35_HIGH_2048
    %error "select exactly one Q35 high-memory size"
%endif
%ifdef POUF_Q35_HIGH_4096
    %error "select exactly one Q35 high-memory size"
%endif
%ifdef POUF_Q35_HIGH_6144
    %error "select exactly one Q35 high-memory size"
%endif
%elifdef POUF_Q35_HIGH_2048
%ifdef POUF_Q35_HIGH_4096
    %error "select exactly one Q35 high-memory size"
%endif
%ifdef POUF_Q35_HIGH_6144
    %error "select exactly one Q35 high-memory size"
%endif
%elifdef POUF_Q35_HIGH_4096
%ifdef POUF_Q35_HIGH_6144
    %error "select exactly one Q35 high-memory size"
%endif
%elifndef POUF_Q35_HIGH_6144
    %error "select a Q35 high-memory size"
%endif
%endif
%ifdef POUF_RAM_4096
    ; The 4 GiB layout includes all 3 GiB low-memory setup.
    %define POUF_RAM_3072 1
%endif
    cli
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov sp, 0x7b00
    sti
    mov bx, 0x7e00
%ifdef POUF_Q35_HIGH_6144
    mov ax, 0x0203
%else
    mov ax, 0x0202
%endif
    mov cx, 2
    xor dx, dx
    int 0x13
    jc bad16
    cli
%ifdef POUF_Q35_SPLIT
    ; The split-RAM Q35 probe pins NVMe at 00:02.0. SeaBIOS may put its
    ; 64-bit BAR above the firmware aperture, so assign the observed free
    ; 16 KiB slot below 4 GiB while memory decoding is disabled.
    mov dx, 0xcf8
    mov eax, 0x80001000
    out dx, eax
    mov dx, 0xcfc
    in eax, dx
    cmp eax, 0x00101b36
    jne bad16
    mov dx, 0xcf8
    mov eax, 0x80001004
    out dx, eax
    mov dx, 0xcfc
    in ax, dx
    mov bx, ax
    and ax, 0xfff9
    out dx, ax
    mov dx, 0xcf8
    mov eax, 0x80001014
    out dx, eax
    mov dx, 0xcfc
    xor eax, eax
    out dx, eax
    mov dx, 0xcf8
    mov eax, 0x80001010
    out dx, eax
    mov dx, 0xcfc
    mov eax, 0xfebe0004
    out dx, eax
    mov dx, 0xcf8
    mov eax, 0x80001004
    out dx, eax
    mov dx, 0xcfc
    mov ax, bx
    or ax, 6
    out dx, ax
%endif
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
%ifdef POUF_RAM_3072
    ; Page tables at 0x10000 do not overlap the boot sector or stack.
    mov edi, 0x10000
%ifdef POUF_RAM_4096
    mov ecx, 6144
%else
    mov ecx, 5120
%endif
%else
    mov edi, 0x3000
%ifdef POUF_RAM_2048
    mov ecx, 4096
%else
    mov ecx, 3072
%endif
%endif
    rep stosd
%ifdef POUF_RAM_3072
    mov dword [0x10000], 0x11003
    mov dword [0x11000], 0x12003
    mov dword [0x11008], 0x13003
    mov dword [0x11010], 0x14003
%ifdef POUF_RAM_4096
    mov dword [0x11020], 0x15003
%endif
    mov edi, 0x12000
    mov eax, 0x83
    mov ecx, 1536
%else
    mov dword [0x3000], 0x4003
    mov dword [0x4000], 0x5003
%ifdef POUF_RAM_2048
    mov dword [0x4008], 0x6003
%endif
    mov edi, 0x5000
    mov eax, 0x83
%ifdef POUF_RAM_2048
    mov ecx, 1024
%elifdef POUF_RAM_1024
    mov ecx, 512
%elifdef POUF_RAM_256
    mov ecx, 128
%else
    mov ecx, 32
%endif
%endif
map_pages:
    mov [edi], eax
    add eax, 0x200000
    add edi, 8
    loop map_pages
%ifdef POUF_PCIE_Q35
    ; Q35 diagnostic: identity-map the 2..4 GiB PCI hole as uncached,
    ; including its 0xb0000000 ECAM window. Page directories at 0x10000
    ; and 0x11000 avoid both the boot sector and the firmware image.
    xor eax, eax
    mov edi, 0x10000
%ifdef POUF_Q35_SPLIT
%ifdef POUF_Q35_HIGH_6144
    mov ecx, 8192
%elifdef POUF_Q35_HIGH_4096
    mov ecx, 6144
%else
    mov ecx, 4096
%endif
%else
    mov ecx, 2048
%endif
    rep stosd
    mov dword [0x4010], 0x10003
    mov dword [0x4018], 0x11003
    mov edi, 0x10000
    mov eax, 0x8000009b
    mov ecx, 1024
map_pcie_pages:
    mov [edi], eax
    add eax, 0x200000
    add edi, 8
    loop map_pcie_pages
%endif
%ifdef POUF_Q35_SPLIT
    ; Identity-map RAM beginning at physical 4 GiB.
    mov dword [0x4020], 0x12003
%ifdef POUF_Q35_HIGH_6144
    mov dword [0x4028], 0x13003
    mov dword [0x4030], 0x14003
    mov dword [0x4038], 0x15003
    mov dword [0x4040], 0x16003
    mov dword [0x4048], 0x17003
%elifdef POUF_Q35_HIGH_4096
    mov dword [0x4028], 0x13003
    mov dword [0x4030], 0x14003
    mov dword [0x4038], 0x15003
%elifdef POUF_Q35_HIGH_2048
    mov dword [0x4028], 0x13003
%endif
    mov edi, 0x12000
    mov eax, 0x83
%ifdef POUF_Q35_HIGH_6144
    mov ecx, 3072
    mov edx, 1
%elifdef POUF_Q35_HIGH_4096
    mov ecx, 2048
%elifdef POUF_Q35_HIGH_2048
    mov ecx, 1024
%else
    mov ecx, 512
%endif
map_q35_high_pages:
    mov [edi], eax
%ifdef POUF_Q35_HIGH_6144
    mov [edi+4], edx
    add eax, 0x200000
    adc edx, 0
%else
    mov dword [edi+4], 1
    add eax, 0x200000
%endif
    add edi, 8
    loop map_q35_high_pages
%endif
%ifdef POUF_RAM_4096
    ; Map the extra GiB at physical/virtual 4 GiB, leaving the PCI hole absent.
    mov edi, 0x15000
    mov eax, 0x83
    mov ecx, 512
map_high_pages:
    mov [edi], eax
    mov dword [edi+4], 1
    add eax, 0x200000
    add edi, 8
    loop map_high_pages
%endif
    mov eax, cr4
    or eax, 0x20
    mov cr4, eax
%ifdef POUF_RAM_3072
    mov eax, 0x10000
%else
    mov eax, 0x3000
%endif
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
    ; One-vCPU diagnostic map: WB 0..640 KiB and 1 MiB..RAM end,
    ; UC VGA/ROM and higher addresses. Not a general-purpose MTRR setup.
    mov eax, 1
    cpuid
    bt edx, 12
    jnc bad64
    mov eax, 0x80000000
    cpuid
    cmp eax, 0x80000008
    jb bad64
    mov eax, 0x80000008
    cpuid
    movzx r13d, al
%ifdef POUF_Q35_HIGH_6144
    cmp r13d, 34
%elifdef POUF_Q35_SPLIT
    cmp r13d, 33
%else
    cmp r13d, 32
%endif
    jb bad64
    cmp r13d, 52
    ja bad64
    mov ecx, 0xfe
    rdmsr
    test eax, 0x100
    jz bad64
    movzx r14d, al
    test r14d, r14d
    jz bad64
    cmp r14d, 32
    ja bad64
%ifdef POUF_Q35_SPLIT
%ifdef POUF_Q35_HIGH_6144
    cmp r14d, 3
%else
    cmp r14d, 2
%endif
    jb bad64
%endif
%ifdef POUF_RAM_3072
%ifdef POUF_RAM_4096
    cmp r14d, 3
%else
    cmp r14d, 2
%endif
    jb bad64
%endif
    mov r15, cr0
    mov rax, r15
    bts rax, 30
    btr rax, 29
    mov cr0, rax
    wbinvd
    mov ecx, 0x2ff
    xor eax, eax
    xor edx, edx
    wrmsr
    mov ecx, 0x200
clear_variable:
    xor eax, eax
    xor edx, edx
    wrmsr
    inc ecx
    wrmsr
    inc ecx
    dec r14d
    jnz clear_variable
    mov eax, 0x06060606
    mov edx, 0x06060606
    mov ecx, 0x250
    wrmsr
    mov ecx, 0x258
    wrmsr
    xor eax, eax
    xor edx, edx
    mov ecx, 0x259
    wrmsr
    mov ecx, 0x268
clear_high_fixed:
    wrmsr
    inc ecx
    cmp ecx, 0x270
    jb clear_high_fixed
    mov ecx, 0x200
    mov eax, 6
    xor edx, edx
    wrmsr
    mov ecx, r13d
    mov r12, 1
    shl r12, cl
    dec r12
%ifdef POUF_RAM_3072
    and r12, -0x80000000
%elifdef POUF_RAM_2048
    and r12, -0x80000000
%elifdef POUF_RAM_1024
    and r12, -0x40000000
%elifdef POUF_RAM_256
    and r12, -0x10000000
%else
    and r12, -0x4000000
%endif
    or r12, 0x800
    mov rax, r12
    mov rdx, r12
    shr rdx, 32
    mov ecx, 0x201
    wrmsr
%ifdef POUF_Q35_SPLIT
    ; A second WB range covers the RAM placed at 4 GiB by Q35.
    mov ecx, 0x202
    mov eax, 6
    mov edx, 1
    wrmsr
    mov ecx, r13d
    mov r11, 1
    shl r11, cl
    dec r11
%ifdef POUF_Q35_HIGH_6144
    shr r11, 32
    shl r11, 32
%elifdef POUF_Q35_HIGH_4096
    shr r11, 32
    shl r11, 32
%elifdef POUF_Q35_HIGH_2048
    and r11, -0x80000000
%else
    and r11, -0x40000000
%endif
    or r11, 0x800
    mov rax, r11
    mov rdx, r11
    shr rdx, 32
    mov ecx, 0x203
    wrmsr
%ifdef POUF_Q35_HIGH_6144
    ; The remaining 2 GiB at physical 8 GiB needs a third WB range.
    mov ecx, 0x204
    mov eax, 6
    mov edx, 2
    wrmsr
    mov ecx, r13d
    mov r10, 1
    shl r10, cl
    dec r10
    and r10, -0x80000000
    or r10, 0x800
    mov rax, r10
    mov rdx, r10
    shr rdx, 32
    mov ecx, 0x205
    wrmsr
%endif
%endif
%ifdef POUF_RAM_3072
    ; A second WB range covers 2 GiB..3 GiB; 3 GiB..4 GiB stays UC.
    mov ecx, 0x202
    mov eax, 0x80000006
    xor edx, edx
    wrmsr
    mov ecx, r13d
    mov r11, 1
    shl r11, cl
    dec r11
    and r11, -0x40000000
    or r11, 0x800
    mov rax, r11
    mov rdx, r11
    shr rdx, 32
    mov ecx, 0x203
    wrmsr
%ifdef POUF_RAM_4096
    ; A third 1 GiB WB range covers physical 4 GiB..5 GiB.
    mov ecx, 0x204
    mov eax, 6
    mov edx, 1
    wrmsr
    mov rax, r11
    mov rdx, r11
    shr rdx, 32
    mov ecx, 0x205
    wrmsr
%endif
%endif
    mov ecx, 0x2ff
    mov eax, 0xc00
    xor edx, edx
    wrmsr
    wbinvd
    mov cr0, r15
    ; Read back all programmed ranges before claiming preinitialized MTRRs.
    mov ecx, 0x2ff
    rdmsr
    cmp eax, 0xc00
    jne bad64
    test edx, edx
    jnz bad64
    mov ecx, 0x200
    rdmsr
    cmp eax, 6
    jne bad64
    test edx, edx
    jnz bad64
    mov ecx, 0x201
    rdmsr
    shl rdx, 32
    or rax, rdx
    cmp rax, r12
    jne bad64
%ifdef POUF_Q35_SPLIT
    mov ecx, 0x202
    rdmsr
    cmp eax, 6
    jne bad64
    cmp edx, 1
    jne bad64
    mov ecx, 0x203
    rdmsr
    shl rdx, 32
    or rax, rdx
    cmp rax, r11
    jne bad64
%ifdef POUF_Q35_HIGH_6144
    mov ecx, 0x204
    rdmsr
    cmp eax, 6
    jne bad64
    cmp edx, 2
    jne bad64
    mov ecx, 0x205
    rdmsr
    shl rdx, 32
    or rax, rdx
    cmp rax, r10
    jne bad64
%endif
%endif
%ifdef POUF_RAM_3072
    mov ecx, 0x202
    rdmsr
    cmp eax, 0x80000006
    jne bad64
    test edx, edx
    jnz bad64
    mov ecx, 0x203
    rdmsr
    shl rdx, 32
    or rax, rdx
    cmp rax, r11
    jne bad64
%ifdef POUF_RAM_4096
    mov ecx, 0x204
    rdmsr
    cmp eax, 6
    jne bad64
    cmp edx, 1
    jne bad64
    mov ecx, 0x205
    rdmsr
    shl rdx, 32
    or rax, rdx
    cmp rax, r11
    jne bad64
%endif
%endif
    mov ecx, 0xfe
    rdmsr
    movzx r14d, al
%ifdef POUF_Q35_SPLIT
%ifdef POUF_Q35_HIGH_6144
    sub r14d, 3
    jz checked_variables
    mov ecx, 0x206
%else
    sub r14d, 2
    jz checked_variables
    mov ecx, 0x204
%endif
%elifdef POUF_RAM_3072
%ifdef POUF_RAM_4096
    sub r14d, 3
    jz checked_variables
    mov ecx, 0x206
%else
    sub r14d, 2
    jz checked_variables
    mov ecx, 0x204
%endif
%else
    dec r14d
    jz checked_variables
    mov ecx, 0x202
%endif
check_variables:
    rdmsr
    or eax, edx
    jnz bad64
    inc ecx
    rdmsr
    or eax, edx
    jnz bad64
    inc ecx
    dec r14d
    jnz check_variables
checked_variables:
    mov ecx, 0x250
    rdmsr
    cmp eax, 0x06060606
    jne bad64
    cmp edx, 0x06060606
    jne bad64
    mov ecx, 0x258
    rdmsr
    cmp eax, 0x06060606
    jne bad64
    cmp edx, 0x06060606
    jne bad64
    mov ecx, 0x259
    rdmsr
    or eax, edx
    jnz bad64
    mov ecx, 0x268
check_high_fixed:
    rdmsr
    or eax, edx
    jnz bad64
    inc ecx
    cmp ecx, 0x270
    jb check_high_fixed
    ; Mask the PC fixture's legacy PIC before entering Hyper-V firmware.
    mov al, 0xff
    out 0x21, al
    out 0xa1, al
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
bad64:
    mov dx, 0xf4
    mov al, 48
    out dx, al
    hlt
%ifdef POUF_Q35_HIGH_6144
    times 2048-($-$$) db 0
%else
    times 1536-($-$$) db 0
%endif
