/* Assembler-Teil der Hook-Engine (SysV x86-64, gilt auch auf PS4/Orbis).
 *
 * fc4_hook_common: Einsprung aus dem Per-Hook-Stub (r11d = Hook-ID). Stack wie beim Eintritt in die
 *   Zielfunktion. Sichert alle Argumentregister (rax,rdi,rsi,rdx,rcx,r8,r9,r11,xmm0-7), ruft
 *   fc4_hook_pre(id, regs, &return_address) und springt in den Trampolin (Original).
 * fc4_ret_thunk: ersetzt die Ruecksprungadresse; ruft fc4_hook_post(rax), stellt die echte
 *   Ruecksprungadresse wieder her und springt dorthin. rax/rdx/xmm0 bleiben erhalten.
 */
.intel_syntax noprefix
.text

.globl fc4_hook_common
.type fc4_hook_common, @function
fc4_hook_common:
    push rbp
    mov rbp, rsp
    push r11
    push r9
    push r8
    push rcx
    push rdx
    push rsi
    push rdi
    push rax
    sub rsp, 128
    movdqu [rsp+0],   xmm0
    movdqu [rsp+16],  xmm1
    movdqu [rsp+32],  xmm2
    movdqu [rsp+48],  xmm3
    movdqu [rsp+64],  xmm4
    movdqu [rsp+80],  xmm5
    movdqu [rsp+96],  xmm6
    movdqu [rsp+112], xmm7
    mov edi, r11d
    lea rsi, [rsp+128]
    lea rdx, [rbp+8]
    call fc4_hook_pre@PLT
    mov r10, rax
    movdqu xmm0, [rsp+0]
    movdqu xmm1, [rsp+16]
    movdqu xmm2, [rsp+32]
    movdqu xmm3, [rsp+48]
    movdqu xmm4, [rsp+64]
    movdqu xmm5, [rsp+80]
    movdqu xmm6, [rsp+96]
    movdqu xmm7, [rsp+112]
    add rsp, 128
    pop rax
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop r8
    pop r9
    pop r11
    pop rbp
    jmp r10
.size fc4_hook_common, .-fc4_hook_common

.globl fc4_ret_thunk
.type fc4_ret_thunk, @function
fc4_ret_thunk:
    push 0
    push rax
    push rdx
    sub rsp, 24
    movdqu [rsp], xmm0
    mov rdi, rax
    lea rsi, [rsp+32]      /* Zeiger auf den gesicherten rax (darf von fc4_hook_post ersetzt werden) */
    call fc4_hook_post@PLT
    movdqu xmm0, [rsp]
    add rsp, 24
    mov [rsp+16], rax
    pop rdx
    pop rax
    ret
.size fc4_ret_thunk, .-fc4_ret_thunk

.section .note.GNU-stack,"",@progbits
