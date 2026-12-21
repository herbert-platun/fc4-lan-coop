/* Testziele mit denselben Prologen wie im Spiel (push rbp; mov rbp,rsp; push r15 ...). */
.intel_syntax noprefix
.text
.globl t_add
t_add:
    push rbp
    mov rbp, rsp
    push r15
    mov rax, rdi
    add rax, rsi
    pop r15
    pop rbp
    ret
.globl t_stack7
t_stack7:
    push rbp
    mov rbp, rsp
    push r15
    mov rax, [rbp+16]
    add rax, rdi
    pop r15
    pop rbp
    ret
.globl t_rip
t_rip:
    push rbp
    mov rbp, rsp
    lea rcx, [rip+t_datum]
    mov rax, [rcx]
    pop rbp
    ret
.globl t_callfirst
t_callfirst:
    push rbp
    mov rbp, rsp
    call t_add
    pop rbp
    ret
.globl t_outer
t_outer:
    push rbp
    mov rbp, rsp
    push r15
    sub rsp, 8
    call t_callfirst
    add rax, 1
    add rsp, 8
    pop r15
    pop rbp
    ret
.globl t_dbl
t_dbl:
    push rbp
    mov rbp, rsp
    push r15
    addsd xmm0, xmm0
    pop r15
    pop rbp
    ret
.globl t_plain
t_plain:
    push rbp
    mov rbp, rsp
    push r15
    mov rax, 42
    pop r15
    pop rbp
    ret
.data
t_datum: .quad 0x1122334455667788
.section .note.GNU-stack,"",@progbits
