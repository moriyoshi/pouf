; Two-vCPU BSP idle probe with a periodic or rearmed one-shot local APIC timer.
; The optional plugin sends two AutoEOI MSIs while timer interrupts also wake
; the BSP.
%ifndef needed_synth
%define needed_synth 0
%endif
%ifndef timer_oneshot
%define timer_oneshot 0
%endif
bits 16
org 0x7c00
    cli
    cld
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov ss, ax
    mov sp, 0x7b00
    mov al, 0xff
    out 0x21, al
    out 0xa1, al
    mov word [0x51 * 4], handler
    mov word [0x51 * 4 + 2], 0
    mov word [0xf3 * 4], handler
    mov word [0xf3 * 4 + 2], 0
    mov word [0xec * 4], timer_handler
    mov word [0xec * 4 + 2], 0
    mov byte [0x500], 0
    mov byte [0x501], 0
    mov byte [0x502], 0
    mov byte [0x503], 0
    mov si, ap_start
    mov di, 0x9000
    mov cx, ap_end - ap_start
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
    mov edi, 0xfee003e0
    mov eax, 3
    mov [edi], eax
    mov edi, 0xfee00320
%if timer_oneshot
    mov eax, 0xec
%else
    mov eax, 0x200ec
%endif
    mov [edi], eax
    mov edi, 0xfee00380
    mov eax, 0x100000
    mov [edi], eax
wait_interrupt:
    cli
    sti
    hlt
    jmp wait_interrupt
delay:
    mov ecx, 0x20000
.loop:
    pause
    loop .loop
    ret
handler:
    inc byte [0x501]
    call check_done
    iret
timer_handler:
    push eax
    push edi
    inc byte [0x503]
%if timer_oneshot
    mov edi, 0xfee00380
    mov eax, 0x100000
    mov [edi], eax
%endif
    xor eax, eax
    mov edi, 0xfee000b0
    mov [edi], eax
    pop edi
    pop eax
    call check_done
    iret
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
ap_poll:
    db 0x0f, 0x1f, 0x46, 0x5a
    cmp byte [0x502], 1
    jne ap_poll
ap_halted:
    hlt
    jmp ap_halted
ap_end:
times 510-($-$$) db 0
dw 0xaa55
