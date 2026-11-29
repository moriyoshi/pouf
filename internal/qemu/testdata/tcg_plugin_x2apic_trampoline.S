# Position-independent x86-64 diagnostic trampoline. Its caller provides the
# interrupt-entry address and expected vector in the final data slots. It
# examines x2APIC ISR MSRs from highest priority to lowest and acknowledges
# only when the highest in-service vector matches the expected vector.
.code64
.section .text
.global _start
_start:
    pushfq
    pushq %rax
    pushq %rbx
    pushq %rcx
    pushq %rdx
    movl $0x817, %ecx
1:  rdmsr
    testl %eax, %eax
    jnz 2f
    decl %ecx
    cmpl $0x810, %ecx
    jae 1b
    jmp 3f
2:  bsrl %eax, %eax
    subl $0x810, %ecx
    shll $5, %ecx
    addl %ecx, %eax
    movzbl expected(%rip), %ebx
    cmpl %ebx, %eax
    jne 3f
    movl $0x80b, %ecx
    xorl %eax, %eax
    xorl %edx, %edx
    wrmsr
    .byte 0x0f, 0x1f, 0x46, 0x5b
3:  .byte 0x0f, 0x1f, 0x46, 0x5c
    # Force a translation-block boundary for the nested-interrupt test.
    jmp 4f
4:
    popq %rdx
    popq %rcx
    popq %rbx
    popq %rax
    popfq
    jmp *target(%rip)
.org 0x80
target:
    .quad 0
expected:
    .byte 0
