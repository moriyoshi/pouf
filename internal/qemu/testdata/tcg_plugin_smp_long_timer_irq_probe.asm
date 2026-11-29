; Original two-vCPU 64-bit high-half LAPIC timer and synthetic-MSI probe.
%ifndef needed_synth
%define needed_synth 0
%endif
%ifndef timer_oneshot
%define timer_oneshot 0
%endif
%ifndef timer_stop
%define timer_stop 0
%endif
%ifndef ap_irq
%define ap_irq 0
%endif
%if timer_stop && !timer_oneshot
%error timer_stop requires a one-shot timer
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
%if timer_stop
    mov byte [0x504], 0
%endif
%if ap_irq
    mov byte [0x505], 0
    mov word [0xf3*4], 0x9000 + ap_handler - ap_start
    mov word [0xf3*4+2], 0
%endif
    mov si, ap_start
    mov di, 0x9000
    mov cx, ap_end-ap_start
    rep movsb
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
%if timer_stop
    cmp byte [0x503], 3
    jb .rearm
    mov rdi, 0xfee00320
    mov eax, 0x100ec
    mov [rdi], eax
    mov byte [0x504], 1
    jmp .timer_done
.rearm:
%endif
    mov rdi, 0xfee00380
    mov eax, 0x100000
    mov [rdi], eax
%if timer_stop
.timer_done:
%endif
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
%if timer_stop
    cmp byte [0x503], 3
    jne .failed
    mov rdi, 0xfee00320
    test dword [rdi], 0x10000
    jz .failed
%endif
%if ap_irq
    cmp byte [0x505], 200
    jne .failed
%endif
    mov dx, 0xf4
    mov al, 0x2d
    out dx, al
    hlt
%if timer_stop || ap_irq
.failed:
    mov dx, 0xf4
    mov al, 0x32
    out dx, al
    hlt
%endif
.return:
    ret
idt_desc: dw 0
dq 0
bits 16
ap_start:
    cli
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
    mov byte [0x500], 1
%if ap_irq
    sti
%endif
ap_poll:
    db 0x0f, 0x1f, 0x46, 0x5a
    cmp byte [0x502], 1
    jne ap_poll
ap_halted:
    hlt
    jmp ap_halted
%if ap_irq
ap_handler:
    push eax
    push edi
    inc byte [0x505]
    mov edi, 0xfee000b0
    xor eax, eax
    mov [edi], eax
    pop edi
    pop eax
    iret
%endif
ap_end:
times 1536-($-$$) db 0
