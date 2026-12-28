    .intel_syntax noprefix
    .text

    .globl NtDioHook
    .def NtDioHook; .scl 2; .type 32; .endef
NtDioHook:
    # Entry: R0 = rsp at entry, [R0] = return address, stack args at [R0+0x28..].
    # Layout: CTX at [rbp-0x60]..[rbp-0x01].
    # Frame size 0x100: [rbp-0x100..rbp-0x61] is call shadow space; [rbp-0x100] also
    # keeps the synthetic syscall stack below our CTX (see below).
    push rbp
    mov rbp, rsp
    sub rsp, 0x100
    mov qword ptr [rbp-0x60], rcx
    mov qword ptr [rbp-0x58], rdx
    mov qword ptr [rbp-0x50], r8
    mov qword ptr [rbp-0x48], r9
    mov rax, qword ptr [rbp+0x30]
    mov qword ptr [rbp-0x40], rax
    mov rax, qword ptr [rbp+0x38]
    mov qword ptr [rbp-0x38], rax
    mov rax, qword ptr [rbp+0x40]
    mov qword ptr [rbp-0x30], rax
    mov rax, qword ptr [rbp+0x48]
    mov qword ptr [rbp-0x28], rax
    mov rax, qword ptr [rbp+0x50]
    mov qword ptr [rbp-0x20], rax
    mov rax, qword ptr [rbp+0x58]
    mov qword ptr [rbp-0x18], rax
    mov qword ptr [rbp-0x10], 0
    mov qword ptr [rbp-0x08], 0

    lea rcx, [rbp-0x60]
    call hook_pre

    mov rcx, qword ptr [rbp-0x60]
    mov rdx, qword ptr [rbp-0x58]
    mov r8,  qword ptr [rbp-0x50]
    mov r9,  qword ptr [rbp-0x48]
    mov r10, rcx
    mov eax, dword ptr [rip + g_ssn]

    # Red-zone hardening: do NOT issue syscall with rsp = R0.  The kernel may
    # push user APC/exception frames below the syscall-time user rsp; any hook
    # state below that rsp (our CTX) could be clobbered.  Build a synthetic
    # syscall frame at SYSRSP = rbp-0xf8 (same 8 mod 16 alignment as R0), copy
    # the six stack arguments to [SYSRSP+0x28..], and keep our CTX above it.
    lea rsp, [rbp-0xf8]
    mov rax, qword ptr [rbp+0x30]
    mov qword ptr [rsp+0x28], rax
    mov rax, qword ptr [rbp+0x38]
    mov qword ptr [rsp+0x30], rax
    mov rax, qword ptr [rbp+0x40]
    mov qword ptr [rsp+0x38], rax
    mov rax, qword ptr [rbp+0x48]
    mov qword ptr [rsp+0x40], rax
    mov rax, qword ptr [rbp+0x50]
    mov qword ptr [rsp+0x48], rax
    mov rax, qword ptr [rbp+0x58]
    mov qword ptr [rsp+0x50], rax
    syscall
    lea rsp, [rbp-0x100]    # restore 16-byte-aligned call stack before calling C
    mov qword ptr [rbp-0x10], rax
    lea rcx, [rbp-0x60]
    mov rdx, rax
    call hook_post
    mov rax, qword ptr [rbp-0x10]
    mov rsp, rbp
    pop rbp
    ret

    # int atomic_patch16(void *dst16, const unsigned char *src16)
    # Atomically replaces 16 bytes at dst16 (must be 16-byte aligned) using
    # CMPXCHG16B.  Returns 1 on success, 0 if dst was not aligned / changed.
    .globl atomic_patch16
    .def atomic_patch16; .scl 2; .type 32; .endef
atomic_patch16:
    test rcx, 15
    jnz .Lpatch_fail
    push rbx
    mov r10, rcx            # dst
    mov r11, rdx            # src
    mov rax, qword ptr [r10]
    mov rdx, qword ptr [r10+8]   # RDX:RAX = expected old value
    mov rbx, qword ptr [r11]     # RCX:RBX = new value
    mov rcx, qword ptr [r11+8]
    lock cmpxchg16b oword ptr [r10]
    sete al
    movzx eax, al
    pop rbx
    ret
.Lpatch_fail:
    xor eax, eax
    ret
