; Original two-vCPU AP partition-wide Hyper-V MSR read control.
; Assemble with -Dtimer_oneshot=1 and optionally -Dsegmented=1.
%ifndef segmented
%define segmented 0
%endif
%ifndef ap_cpuid
%define ap_cpuid 0
%endif
%ifndef ap_wrmsr
%define ap_wrmsr 0
%endif
%ifndef ap_shared_wrmsr
%define ap_shared_wrmsr 0
%endif
%ifndef ap_shared_long
%define ap_shared_long 0
%endif
%ifndef ap_io
%define ap_io 0
%endif
%ifndef needed_synth
%define needed_synth 0
%endif
%ifndef timer_oneshot
%define timer_oneshot 0
%endif
bits 16
org 0x7c00
start:
    cli
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov sp, 0x7b00
    sti
    mov bx, 0x7e00
    mov ax, 0x0202
    mov cx, 2
    xor dx, dx
    int 0x13
    jc bad16
    cli
    cld
    mov al, 0xff
    out 0x21, al
    out 0xa1, al
    mov byte [0x500], 0
    mov byte [0x501], 0
    mov byte [0x502], 0
    mov byte [0x503], 0
%if ap_shared_long
    mov byte [0x506], 0
    mov byte [0x507], 0
%endif
%if ap_shared_wrmsr
    mov byte [0x504], 0
    mov byte [0x505], 0
%endif
    mov si, ap_start
    mov di, 0x9000
    mov cx, ap_end-ap_start
    rep movsb
    mov eax, 0x40000000
    cpuid
    mov ecx, 0x40000000
    mov eax, 0x11223344
    mov edx, 0x55667788
    wrmsr
    mov eax, 0x1ff
    mov edi, 0xfee000f0
    mov [edi], eax
    mov edi, 0xfee00080
    mov eax, 0x10
    mov [edi], eax
    mov edi, 0xfee00310
    mov eax, 0x01000000
    mov [edi], eax
    mov edi, 0xfee00300
    mov eax, 0xc500
    mov [edi], eax
    call delay
    mov eax, 0x8500
    mov [edi], eax
    call delay
    mov eax, 0x609
    mov [edi], eax
    call delay
    mov eax, 0x609
    mov [edi], eax
wait_ap:
    cmp byte [0x500], 1
    jne wait_ap
%if ap_shared_wrmsr
    mov ecx, 0x40000000
    rdmsr
    cmp eax, 0x89abcdef
    jne bad16
    cmp edx, 0x01234567
    jne bad16
    mov ecx, 0x40000001
    rdmsr
    cmp eax, 0x4001
    jne bad16
    test edx, edx
    jnz bad16
    mov byte [0x504], 1
.wait_disable:
    cmp byte [0x505], 1
    jne .wait_disable
    rdmsr
    cmp eax, 0x4000
    jne bad16
    test edx, edx
    jnz bad16
    cmp dword [0x4000], 0xdecafbad
    jne bad16
%endif
    lgdt [gdt_desc]
    mov eax, cr0
    or eax, 1
    mov cr0, eax
    jmp dword 8:protected
bad16:
    mov al, 0x31
    out 0xf4, al
    hlt
delay:
    mov ecx, 0x20000
.loop:
    pause
    loop .loop
    ret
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
bits 32
protected:
    mov ax, 16
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov esp, 0x6f00
    xor eax, eax
    mov edi, 0xd000
    mov ecx, 4096
    rep stosd
    mov dword [0xd000], 0xe003
    mov dword [0xd800], 0xe003
    mov dword [0xe000], 0xf003
    mov dword [0xe018], 0x10003
    mov dword [0xf000], 0x83
    mov dword [0xf008], 0x200083
    mov dword [0x10fb8], 0xfee00083
    mov eax, cr4
    or eax, 0x20
    mov cr4, eax
    mov eax, 0xd000
    mov cr3, eax
    mov ecx, 0xc0000080
    rdmsr
    or eax, 0x100
    wrmsr
    mov eax, cr0
    or eax, 0x80000000
    mov cr0, eax
    jmp dword 24:long_mode
bits 64
long_mode:
    mov ax, 16
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov rsp, 0x6f00
    mov rax, 0xffff800000000000 + high_entry
    jmp rax
high_entry:
%if ap_shared_long
    mov byte [0x506], 1
.wait_long_ap:
    cmp byte [0x507], 1
    jne .wait_long_ap
    mov ecx, 0x40000000
    rdmsr
    cmp eax, 0x89abcdef
    jne .long_fail
    cmp edx, 0x01234567
    jne .long_fail
    mov ecx, 0x40000001
    rdmsr
    cmp eax, 0x4000
    jne .long_fail
    test edx, edx
    jnz .long_fail
    cmp dword [0x4000], 0xdecafbad
    jne .long_fail
    jmp .long_done
.long_fail:
    mov dx, 0xf4
    mov al, 0x31
    out dx, al
    hlt
.long_done:
%endif
    xor eax, eax
    mov edi, 0xa000
    mov ecx, 1024
    rep stosd
    mov rax, 0xffff800000000000 + timer_handler
    mov edi, 0xa000 + 0xec*16
    call set_gate
    mov rax, 0xffff800000000000 + synthetic_handler
    mov edi, 0xa000 + 0xf3*16
    call set_gate
    mov word [idt_desc], 4095
    mov qword [idt_desc+2], 0xa000
    lidt [idt_desc]
    mov rdi, 0xfee003e0
    mov eax, 3
    mov [rdi], eax
    mov rdi, 0xfee00320
%if timer_oneshot
    mov eax, 0xec
%else
    mov eax, 0x200ec
%endif
    mov [rdi], eax
    mov rdi, 0xfee00380
    mov eax, 0x100000
    mov [rdi], eax
idle:
    cli
    sti
    hlt
    jmp idle
set_gate:
    mov word [rdi], ax
    mov word [rdi+2], 24
    mov byte [rdi+4], 0
    mov byte [rdi+5], 0x8e
    shr rax, 16
    mov word [rdi+6], ax
    shr rax, 16
    mov dword [rdi+8], eax
    mov dword [rdi+12], 0
    ret
synthetic_handler:
    inc byte [0x501]
    call check_done
    iretq
timer_handler:
    push rax
    push rdi
    inc byte [0x503]
%if timer_oneshot
    mov rdi, 0xfee00380
    mov eax, 0x100000
    mov [rdi], eax
%endif
    xor eax, eax
    mov rdi, 0xfee000b0
    mov [rdi], eax
    pop rdi
    pop rax
    call check_done
    iretq
check_done:
    cmp byte [0x503], 3
    jb .return
    cmp byte [0x501], needed_synth
    jb .return
    mov dx, 0xf4
    mov al, 0x2d
    out dx, al
    hlt
.return:
    ret
idt_desc: dw 0
dq 0
bits 16
ap_start:
    cli
%if !segmented
    jmp 0:(0x9000 + ap_flat - ap_start)
ap_flat:
%endif
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov sp, 0x7800
    mov eax, 0x1ff
    mov edi, 0xfee000f0
    mov [edi], eax
    mov edi, 0xfee00080
    mov eax, 0x10
    mov [edi], eax
%if ap_shared_long
    mov byte [0x500], 1
.wait_bsp_tables:
    cmp byte [0x506], 1
    jne .wait_bsp_tables
    lgdt [gdt_desc]
    mov eax, cr0
    or eax, 1
    mov cr0, eax
    jmp dword 8:(0x9000 + ap_protected - ap_start)
bits 32
ap_protected:
    mov ax, 16
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov esp, 0x7800
    mov eax, cr4
    or eax, 0x20
    mov cr4, eax
    mov eax, 0xd000
    mov cr3, eax
    mov ecx, 0xc0000080
    rdmsr
    or eax, 0x100
    wrmsr
    mov eax, cr0
    or eax, 0x80000000
    mov cr0, eax
    jmp dword 24:(0x9000 + ap_long - ap_start)
bits 64
ap_long:
    mov ax, 16
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov rsp, 0x7800
    mov rax, 0xffff800000009000 + ap_high - ap_start
    jmp rax
ap_high:
    mov ecx, 0x40000000
    mov eax, 0x89abcdef
    mov edx, 0x01234567
    wrmsr
    rdmsr
    cmp eax, 0x89abcdef
    jne .failed
    cmp edx, 0x01234567
    jne .failed
    mov dword [0x4000], 0xdecafbad
    mov ecx, 0x40000001
    mov eax, 0x4001
    xor edx, edx
    wrmsr
    rdmsr
    cmp eax, 0x4001
    jne .failed
    test edx, edx
    jnz .failed
    mov eax, 0x4000
    xor edx, edx
    wrmsr
    rdmsr
    cmp eax, 0x4000
    jne .failed
    test edx, edx
    jnz .failed
    cmp dword [0x4000], 0xdecafbad
    jne .failed
    mov byte [0x507], 1
.halt:
    hlt
    jmp .halt
.failed:
    mov dx, 0xf4
    mov al, 0x31
    out dx, al
    hlt
bits 16
%else
%if ap_cpuid
    mov eax, 0x40000000
    cpuid
    cmp eax, 0x40000005
    jne ap_fail
%endif
    mov ecx, 0x40000000
    rdmsr
    cmp eax, 0x11223344
    jne ap_fail
    cmp edx, 0x55667788
    jne ap_fail
    mov ecx, 0x40000001
    rdmsr
    or eax, edx
    jnz ap_fail
%if ap_shared_wrmsr
    mov ecx, 0x40000000
    mov eax, 0x89abcdef
    mov edx, 0x01234567
    wrmsr
    rdmsr
    cmp eax, 0x89abcdef
    jne ap_fail
    cmp edx, 0x01234567
    jne ap_fail
    mov dword [0x4000], 0xdecafbad
    mov ecx, 0x40000001
    mov eax, 0x4001
    xor edx, edx
    wrmsr
    rdmsr
    cmp eax, 0x4001
    jne ap_fail
    test edx, edx
    jnz ap_fail
%endif
%if ap_wrmsr
    mov ecx, 0x40000080
    mov eax, 1
    xor edx, edx
    wrmsr
    rdmsr
    cmp eax, 1
    jne ap_fail
    test edx, edx
    jnz ap_fail
%endif
%if ap_io
%if ap_io >= 4
    mov dx, 0x40e
%if ap_io = 4 || ap_io = 6
    mov ax, 0x5aa5
    out dx, ax
%endif
%if ap_io = 7
    mov eax, 0x12345a5a
    out dx, eax
%endif
%if ap_io = 4 || ap_io = 5
    mov eax, 0x12340000
    in ax, dx
%if ap_io = 4
    cmp eax, 0x12345aa5
%else
    cmp eax, 0x12340000
%endif
    jne ap_fail
%else
    xor al, al
    in al, dx
%if ap_io = 6
    cmp al, 0xa5
%else
    test al, al
%endif
    jne ap_fail
%endif
%else
    mov dx, 0x40e
%if ap_io != 2
    mov al, 0x5a
    out dx, al
%endif
%if ap_io != 1
    xor al, al
    in al, dx
%if ap_io = 2
    test al, al
%else
    cmp al, 0x5a
%endif
    jne ap_fail
%endif
%endif
%endif
    mov byte [0x500], 1
%if ap_shared_wrmsr
.wait_bsp:
    cmp byte [0x504], 1
    jne .wait_bsp
    mov ecx, 0x40000001
    mov eax, 0x4000
    xor edx, edx
    wrmsr
    rdmsr
    cmp eax, 0x4000
    jne ap_fail
    test edx, edx
    jnz ap_fail
    cmp dword [0x4000], 0xdecafbad
    jne ap_fail
    mov byte [0x505], 1
%endif
ap_poll:
    db 0x0f, 0x1f, 0x46, 0x5a
    cmp byte [0x502], 1
    jne ap_poll
    jmp ap_halted
ap_fail:
    mov dx, 0xf4
    mov al, 0x31
    out dx, al
    hlt
ap_halted:
    hlt
    jmp ap_halted
%endif
ap_end:
times 1536-($-$$) db 0
