.intel_syntax noprefix
.text
.globl t_state            # int t_state(int user, int *out): *out = 1; return 0
t_state:
    push rbp
    mov rbp, rsp
    push r15
    mov dword ptr [rsi], 1
    xor eax, eax
    pop r15
    pop rbp
    ret
.globl t_state_fail       # liefert Fehler, *out bleibt 1
t_state_fail:
    push rbp
    mov rbp, rsp
    push r15
    mov dword ptr [rsi], 1
    mov eax, 0x80550001
    pop r15
    pop rbp
    ret
.globl t_onlineid
t_onlineid:
    push rbp
    mov rbp, rsp
    push r15
    mov eax, 0x80550006
    pop r15
    pop rbp
    ret
.globl t_npid
t_npid:
    push rbp
    mov rbp, rsp
    push r15
    mov eax, 0x80550006
    pop r15
    pop rbp
    ret
.globl t_avail             # (reqId, opt): liefert Fehler 0x80550007
t_avail:
    push rbp
    mov rbp, rsp
    push r15
    mov eax, 0x80550007
    pop r15
    pop rbp
    ret
.globl t_poll              # (reqId, int *result): *result = 7, liefert 0x80550003
t_poll:
    push rbp
    mov rbp, rsp
    push r15
    mov dword ptr [rsi], 7
    mov eax, 0x80550003
    pop r15
    pop rbp
    ret
.globl t_authcode          # (reqId, param, code*, issuer*): liefert Fehler 0x80550007
t_authcode:
    push rbp
    mov rbp, rsp
    push r15
    mov eax, 0x80550007
    pop r15
    pop rbp
    ret
.globl t_authpoll          # (reqId, int *result): *result = 7, liefert 0x80550003
t_authpoll:
    push rbp
    mov rbp, rsp
    push r15
    mov dword ptr [rsi], 7
    mov eax, 0x80550003
    pop r15
    pop rbp
    ret
.globl t_engstart          # (result, cfg): liefert cfg[0x199]
t_engstart:
    push rbp
    mov rbp, rsp
    push r15
    movzx eax, byte ptr [rsi+0x199]
    pop r15
    pop rbp
    ret
.globl t_cmpnpid           # (NpId*, NpId*): liefert 0x80550605 (ungueltige NpId)
t_cmpnpid:
    push rbp
    mov rbp, rsp
    push r15
    mov eax, 0x80550605
    pop r15
    pop rbp
    ret
.section .note.GNU-stack,"",@progbits
