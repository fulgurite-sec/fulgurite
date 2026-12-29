/* SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
 * SPDX-License-Identifier: Apache-2.0
 *
 * Dual-mode differential oracle for AArch64 instruction lifting.
 *
 * Primary mode (real ARM64 Linux): persistent single child driven via ptrace
 * (`NT_PRSTATUS` + `NT_PRFPREG` + `PTRACE_SINGLESTEP`).
 *
 * Fallback mode (user-mode qemu-aarch64 where ptrace returns ENOSYS):
 * in-process sigaction trampoline on an alternate signal stack. Refused when
 * `FG_ARM64_REQUIRE_PTRACE=1` is set in the environment.
 */
#define _GNU_SOURCE
#include <asm/hwcap.h>
#include <asm/ptrace.h>
#include <elf.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/auxv.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

#define CODE_BASE 0x10000000UL
#define DATA_BASE 0x20000000UL
#define PAGE_LEN  4096UL
#define MEM_CAP   256U
#define BRK_ZERO  0xD4200000U
#define NZCV_MASK 0xF0000000ULL

#define FEAT_LSE    (1ULL << 0)
#define FEAT_CSSC   (1ULL << 1)
#define FEAT_FLAGM  (1ULL << 2)
#define FEAT_PAUTH  (1ULL << 3)
#define FEAT_LRCPC  (1ULL << 4)
#define FEAT_LRCPC2 (1ULL << 5)
#define MODE_PTRACE (1ULL << 63)

struct __attribute__((packed)) oracle_req {
    uint32_t insn;
    uint32_t _pad;
    uint64_t regs[31];
    uint64_t sp;
    uint64_t pstate;
    uint64_t vregs[32][2];
    uint32_t mem_off;
    uint32_t mem_len;
    uint8_t  mem[MEM_CAP];
};

struct __attribute__((packed)) oracle_resp {
    uint64_t regs[31];
    uint64_t sp;
    uint64_t pc;
    uint64_t pstate;
    uint64_t vregs[32][2];
    uint32_t sig;
    uint32_t _pad;
    uint8_t  mem[MEM_CAP];
};

static uint64_t detect_features(void) {
    uint64_t feat = 0;
    unsigned long hw = getauxval(AT_HWCAP);
    unsigned long hw2 = getauxval(AT_HWCAP2);
#ifdef HWCAP_ATOMICS
    if (hw & HWCAP_ATOMICS) feat |= FEAT_LSE;
#endif
#ifdef HWCAP_FLAGM
    if (hw & HWCAP_FLAGM) feat |= FEAT_FLAGM;
#endif
#ifdef HWCAP_PACA
    if (hw & HWCAP_PACA) feat |= FEAT_PAUTH;
#endif
#ifdef HWCAP_LRCPC
    if (hw & HWCAP_LRCPC) feat |= FEAT_LRCPC;
#endif
#ifdef HWCAP_ILRCPC
    if (hw & HWCAP_ILRCPC) feat |= FEAT_LRCPC2;
#endif
#ifdef HWCAP2_CSSC
    if (hw2 & HWCAP2_CSSC) feat |= FEAT_CSSC;
#endif
    (void)hw;
    (void)hw2;
    return feat;
}

static int is_trap_insn(uint32_t insn) {
    /* BRK (0xd4200000..0xd43fffff) or HLT (0xd4400000..0xd45fffff) */
    uint32_t top = insn & 0xFFE00000U;
    return top == 0xD4200000U || top == 0xD4400000U;
}

static int read_exact(int fd, void *buf, size_t n) {
    uint8_t *p = (uint8_t *)buf;
    while (n > 0) {
        ssize_t r = read(fd, p, n);
        if (r == 0) return 0;
        if (r < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        p += (size_t)r;
        n -= (size_t)r;
    }
    return 1;
}

static int write_exact(int fd, const void *buf, size_t n) {
    const uint8_t *p = (const uint8_t *)buf;
    while (n > 0) {
        ssize_t w = write(fd, p, n);
        if (w < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        p += (size_t)w;
        n -= (size_t)w;
    }
    return 0;
}

static int poke_bytes(pid_t pid, unsigned long addr, const uint8_t *src, size_t len) {
    unsigned long start = addr & ~7UL;
    unsigned long end = (addr + len + 7UL) & ~7UL;
    for (unsigned long cur = start; cur < end; cur += 8UL) {
        errno = 0;
        unsigned long word = (unsigned long)ptrace(PTRACE_PEEKDATA, pid, (void *)cur, NULL);
        if (errno != 0) return -1;
        uint8_t buf[8];
        memcpy(buf, &word, 8);
        for (size_t i = 0; i < 8; i++) {
            unsigned long pos = cur + i;
            if (pos >= addr && pos < addr + len) {
                buf[i] = src[pos - addr];
            }
        }
        memcpy(&word, buf, 8);
        if (ptrace(PTRACE_POKEDATA, pid, (void *)cur, (void *)word) < 0) return -1;
    }
    return 0;
}

static int peek_bytes(pid_t pid, unsigned long addr, uint8_t *dst, size_t len) {
    unsigned long start = addr & ~7UL;
    unsigned long end = (addr + len + 7UL) & ~7UL;
    for (unsigned long cur = start; cur < end; cur += 8UL) {
        errno = 0;
        unsigned long word = (unsigned long)ptrace(PTRACE_PEEKDATA, pid, (void *)cur, NULL);
        if (errno != 0) return -1;
        uint8_t buf[8];
        memcpy(buf, &word, 8);
        for (size_t i = 0; i < 8; i++) {
            unsigned long pos = cur + i;
            if (pos >= addr && pos < addr + len) {
                dst[pos - addr] = buf[i];
            }
        }
    }
    return 0;
}

/* --- In-process trampoline mode (for qemu-aarch64 user mode) --- */

static volatile int tramp_stage = 0;
static ucontext_t tramp_saved;
static struct oracle_req tramp_req;
static struct oracle_resp tramp_resp;
static uint8_t tramp_stack[65536];

static struct fpsimd_context *find_fpsimd(ucontext_t *uc) {
    uint8_t *p = uc->uc_mcontext.__reserved;
    uint8_t *end = p + sizeof(uc->uc_mcontext.__reserved);
    while (p + sizeof(struct _aarch64_ctx) <= end) {
        struct _aarch64_ctx *h = (struct _aarch64_ctx *)p;
        if (h->magic == 0 || h->size == 0) return NULL;
        if (h->magic == FPSIMD_MAGIC) return (struct fpsimd_context *)p;
        p += h->size;
    }
    return NULL;
}

static void tramp_handler(int sig, siginfo_t *si, void *vuc) {
    (void)si;
    ucontext_t *uc = (ucontext_t *)vuc;
    if (tramp_stage == 0) {
        tramp_saved = *uc;
        tramp_stage = 1;
        for (int i = 0; i < 31; i++) uc->uc_mcontext.regs[i] = tramp_req.regs[i];
        uc->uc_mcontext.sp = tramp_req.sp;
        uc->uc_mcontext.pc = CODE_BASE;
        uc->uc_mcontext.pstate = tramp_req.pstate & NZCV_MASK;
        struct fpsimd_context *fp = find_fpsimd(uc);
        if (fp) {
            fp->fpsr = 0;
            fp->fpcr = 0;
            memcpy(fp->vregs, tramp_req.vregs, sizeof(tramp_req.vregs));
        }
    } else if (tramp_stage == 1) {
        for (int i = 0; i < 31; i++) tramp_resp.regs[i] = uc->uc_mcontext.regs[i];
        tramp_resp.sp = uc->uc_mcontext.sp;
        tramp_resp.pc = uc->uc_mcontext.pc;
        tramp_resp.pstate = uc->uc_mcontext.pstate;
        struct fpsimd_context *fp = find_fpsimd(uc);
        if (fp) {
            memcpy(tramp_resp.vregs, fp->vregs, sizeof(tramp_resp.vregs));
        }
        if (sig == SIGTRAP && !is_trap_insn(tramp_req.insn)) {
            tramp_resp.sig = 0;
        } else {
            tramp_resp.sig = (uint32_t)sig;
        }
        *uc = tramp_saved;
        uc->uc_mcontext.pc += 4;
        tramp_stage = 2;
    } else {
        _exit(99);
    }
}

__attribute__((noinline)) static void trigger_trampoline(void) {
    tramp_stage = 0;
    __asm__ volatile("brk #1" ::: "memory");
}

static int run_trampoline(uint64_t feat) {
    uint32_t *code = mmap((void *)CODE_BASE, PAGE_LEN,
                          PROT_READ | PROT_WRITE | PROT_EXEC,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    uint8_t *data = mmap((void *)DATA_BASE, PAGE_LEN,
                         PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (code != (uint32_t *)CODE_BASE || data != (uint8_t *)DATA_BASE) {
        perror("mmap trampoline");
        return 30;
    }
    for (size_t i = 0; i < PAGE_LEN / 4; i++) code[i] = BRK_ZERO;

    stack_t ss;
    ss.ss_sp = tramp_stack;
    ss.ss_size = sizeof(tramp_stack);
    ss.ss_flags = 0;
    if (sigaltstack(&ss, NULL) < 0) {
        perror("sigaltstack");
        return 31;
    }

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = tramp_handler;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    sigemptyset(&sa.sa_mask);
    const int sigs[] = { SIGTRAP, SIGILL, SIGSEGV, SIGBUS, SIGFPE };
    for (size_t i = 0; i < sizeof(sigs) / sizeof(sigs[0]); i++) {
        if (sigaction(sigs[i], &sa, NULL) < 0) {
            perror("sigaction");
            return 32;
        }
    }

    if (write_exact(STDOUT_FILENO, &feat, sizeof(feat)) < 0) {
        return 10;
    }

    for (;;) {
        int rr = read_exact(STDIN_FILENO, &tramp_req, sizeof(tramp_req));
        if (rr == 0) break;
        if (rr < 0) return 14;
        if (tramp_req.mem_len > MEM_CAP || tramp_req.mem_off > PAGE_LEN - tramp_req.mem_len) {
            fprintf(stderr, "invalid request bounds\n");
            return 15;
        }

        code[0] = tramp_req.insn;
        code[1] = BRK_ZERO;
        __builtin___clear_cache((char *)code, (char *)code + 8);

        if (tramp_req.mem_len > 0) {
            memcpy(data + tramp_req.mem_off, tramp_req.mem, tramp_req.mem_len);
        }
        memset(&tramp_resp, 0, sizeof(tramp_resp));

        trigger_trampoline();

        if (tramp_req.mem_len > 0) {
            memcpy(tramp_resp.mem, data + tramp_req.mem_off, tramp_req.mem_len);
        }
        if (write_exact(STDOUT_FILENO, &tramp_resp, sizeof(tramp_resp)) < 0) {
            return 27;
        }
    }
    return 0;
}

int main(void) {
    uint64_t feat = detect_features();
    int require_ptrace = getenv("FG_ARM64_REQUIRE_PTRACE") != NULL;

    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 11;
    }
    if (pid == 0) {
        uint32_t *code = mmap((void *)CODE_BASE, PAGE_LEN,
                              PROT_READ | PROT_WRITE | PROT_EXEC,
                              MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        uint8_t *data = mmap((void *)DATA_BASE, PAGE_LEN,
                             PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (code != (uint32_t *)CODE_BASE || data != (uint8_t *)DATA_BASE) {
            _exit(20);
        }
        for (size_t i = 0; i < PAGE_LEN / 4; i++) code[i] = BRK_ZERO;
        if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) < 0) {
            _exit(errno == ENOSYS ? 42 : 21);
        }
        raise(SIGSTOP);
        for (;;) {
            pause();
        }
    }

    int st = 0;
    if (waitpid(pid, &st, WUNTRACED) < 0) {
        perror("waitpid probe");
        kill(pid, SIGKILL);
        waitpid(pid, &st, 0);
        return 12;
    }
    if (WIFEXITED(st)) {
        int code = WEXITSTATUS(st);
        if (code == 42 && !require_ptrace) {
            return run_trampoline(feat);
        }
        fprintf(stderr, "ptrace unavailable (child exit %d)\n", code);
        return 42;
    }
    if (!WIFSTOPPED(st)) {
        fprintf(stderr, "unexpected child status %d\n", st);
        return 12;
    }

    /* Already stopped at SIGSTOP; finish ptrace run loop without re-waiting. */
    uint64_t out_feat = feat | MODE_PTRACE;
    if (write_exact(STDOUT_FILENO, &out_feat, sizeof(out_feat)) < 0) {
        ptrace(PTRACE_KILL, pid, NULL, NULL);
        waitpid(pid, &st, 0);
        return 10;
    }

    int rc = 0;
    struct oracle_req req;
    struct oracle_resp resp;
    struct user_pt_regs regs;
    struct user_fpsimd_state fpregs;
    struct iovec gp_iov = { &regs, sizeof(regs) };
    struct iovec fp_iov = { &fpregs, sizeof(fpregs) };

    for (;;) {
        int rr = read_exact(STDIN_FILENO, &req, sizeof(req));
        if (rr == 0) break;
        if (rr < 0) {
            rc = 14;
            break;
        }
        if (req.mem_len > MEM_CAP || req.mem_off > PAGE_LEN - req.mem_len) {
            fprintf(stderr, "invalid request bounds\n");
            rc = 15;
            break;
        }

        uint32_t code_buf[2] = { req.insn, BRK_ZERO };
        if (poke_bytes(pid, CODE_BASE, (const uint8_t *)code_buf, sizeof(code_buf)) < 0) {
            perror("poke code");
            rc = 16;
            break;
        }
        if (req.mem_len > 0) {
            if (poke_bytes(pid, DATA_BASE + req.mem_off, req.mem, req.mem_len) < 0) {
                perror("poke mem");
                rc = 17;
                break;
            }
        }

        memset(&regs, 0, sizeof(regs));
        for (int i = 0; i < 31; i++) regs.regs[i] = req.regs[i];
        regs.sp = req.sp;
        regs.pc = CODE_BASE;
        regs.pstate = req.pstate & NZCV_MASK;
        gp_iov.iov_len = sizeof(regs);
        if (ptrace(PTRACE_SETREGSET, pid, (void *)NT_PRSTATUS, &gp_iov) < 0) {
            perror("SETREGSET NT_PRSTATUS");
            rc = 18;
            break;
        }

        memset(&fpregs, 0, sizeof(fpregs));
        memcpy(fpregs.vregs, req.vregs, sizeof(req.vregs));
        fpregs.fpsr = 0;
        fpregs.fpcr = 0;
        fp_iov.iov_len = sizeof(fpregs);
        if (ptrace(PTRACE_SETREGSET, pid, (void *)NT_PRFPREG, &fp_iov) < 0) {
            perror("SETREGSET NT_PRFPREG");
            rc = 19;
            break;
        }

        if (ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL) < 0) {
            perror("SINGLESTEP");
            rc = 22;
            break;
        }
        if (waitpid(pid, &st, 0) < 0 || !WIFSTOPPED(st)) {
            fprintf(stderr, "child exited unexpectedly: status=%d\n", st);
            rc = 23;
            break;
        }
        int sig = WSTOPSIG(st);
        uint32_t sig_out = 0;
        if (sig != SIGTRAP) {
            sig_out = (uint32_t)sig;
        } else if (is_trap_insn(req.insn)) {
            sig_out = SIGTRAP;
        }

        gp_iov.iov_len = sizeof(regs);
        fp_iov.iov_len = sizeof(fpregs);
        if (ptrace(PTRACE_GETREGSET, pid, (void *)NT_PRSTATUS, &gp_iov) < 0 ||
            ptrace(PTRACE_GETREGSET, pid, (void *)NT_PRFPREG, &fp_iov) < 0) {
            perror("GETREGSET");
            rc = 25;
            break;
        }

        memset(&resp, 0, sizeof(resp));
        for (int i = 0; i < 31; i++) resp.regs[i] = regs.regs[i];
        resp.sp = regs.sp;
        resp.pc = regs.pc;
        resp.pstate = regs.pstate;
        memcpy(resp.vregs, fpregs.vregs, sizeof(resp.vregs));
        resp.sig = sig_out;
        if (req.mem_len > 0) {
            if (peek_bytes(pid, DATA_BASE + req.mem_off, resp.mem, req.mem_len) < 0) {
                perror("peek mem");
                rc = 26;
                break;
            }
        }
        if (write_exact(STDOUT_FILENO, &resp, sizeof(resp)) < 0) {
            rc = 27;
            break;
        }
    }

    ptrace(PTRACE_KILL, pid, NULL, NULL);
    waitpid(pid, &st, 0);
    return rc;
}
