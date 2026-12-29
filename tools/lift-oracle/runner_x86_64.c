/* SPDX-FileCopyrightText: 2026 MD Naved Raja Khan
 * SPDX-License-Identifier: Apache-2.0
 *
 * Persistent single-child ptrace oracle for real x86-64 hardware testing.
 * Reads fixed little-endian test packets from stdin, single-steps one
 * instruction (or rep loop) inside a traced child at CODE_BASE, and writes
 * the resulting GPR, XMM, RFLAGS, signal, and scratch-memory state to stdout.
 */
#define _GNU_SOURCE
#include <cpuid.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/ptrace.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <unistd.h>

#define CODE_BASE 0x10000000UL
#define DATA_BASE 0x20000000UL
#define PAGE_LEN  4096UL
#define MEM_CAP   256U

#define FEAT_BMI1   (1ULL << 0)
#define FEAT_BMI2   (1ULL << 1)
#define FEAT_ADX    (1ULL << 2)
#define FEAT_AVX    (1ULL << 3)
#define FEAT_FMA    (1ULL << 4)
#define FEAT_POPCNT (1ULL << 5)
#define FEAT_LZCNT  (1ULL << 6)
#define FEAT_MOVBE  (1ULL << 7)

#define FLAG_MASK 0x0CD5ULL /* CF, PF, AF, ZF, SF, DF, OF */

struct __attribute__((packed)) oracle_req {
    uint8_t  insn[16];
    uint32_t insn_len;
    uint32_t max_steps;
    uint64_t gprs[16];
    uint64_t rflags;
    uint64_t xmm[16][2];
    uint32_t mem_off;
    uint32_t mem_len;
    uint8_t  mem[MEM_CAP];
};

struct __attribute__((packed)) oracle_resp {
    uint64_t gprs[16];
    uint64_t rip;
    uint64_t rflags;
    uint64_t xmm[16][2];
    uint32_t sig;
    uint32_t steps;
    uint8_t  mem[MEM_CAP];
};

static uint64_t detect_features(void) {
    uint64_t feat = 0;
    unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
    if (__get_cpuid(1, &eax, &ebx, &ecx, &edx)) {
        if (ecx & (1U << 12)) feat |= FEAT_FMA;
        if (ecx & (1U << 22)) feat |= FEAT_MOVBE;
        if (ecx & (1U << 23)) feat |= FEAT_POPCNT;
        if (ecx & (1U << 28)) feat |= FEAT_AVX;
    }
    if (__get_cpuid_count(7, 0, &eax, &ebx, &ecx, &edx)) {
        if (ebx & (1U << 3))  feat |= FEAT_BMI1;
        if (ebx & (1U << 8))  feat |= FEAT_BMI2;
        if (ebx & (1U << 19)) feat |= FEAT_ADX;
    }
    if (__get_cpuid(0x80000001U, &eax, &ebx, &ecx, &edx)) {
        if (ecx & (1U << 5)) feat |= FEAT_LZCNT;
    }
    return feat;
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

static void regs_from_req(struct user_regs_struct *r, const struct oracle_req *req) {
    r->rax = req->gprs[0];
    r->rcx = req->gprs[1];
    r->rdx = req->gprs[2];
    r->rbx = req->gprs[3];
    r->rsp = req->gprs[4];
    r->rbp = req->gprs[5];
    r->rsi = req->gprs[6];
    r->rdi = req->gprs[7];
    r->r8  = req->gprs[8];
    r->r9  = req->gprs[9];
    r->r10 = req->gprs[10];
    r->r11 = req->gprs[11];
    r->r12 = req->gprs[12];
    r->r13 = req->gprs[13];
    r->r14 = req->gprs[14];
    r->r15 = req->gprs[15];
    r->rip = CODE_BASE;
    r->eflags = (req->rflags & FLAG_MASK) | 0x202ULL;
}

static void regs_to_resp(struct oracle_resp *resp, const struct user_regs_struct *r) {
    resp->gprs[0]  = r->rax;
    resp->gprs[1]  = r->rcx;
    resp->gprs[2]  = r->rdx;
    resp->gprs[3]  = r->rbx;
    resp->gprs[4]  = r->rsp;
    resp->gprs[5]  = r->rbp;
    resp->gprs[6]  = r->rsi;
    resp->gprs[7]  = r->rdi;
    resp->gprs[8]  = r->r8;
    resp->gprs[9]  = r->r9;
    resp->gprs[10] = r->r10;
    resp->gprs[11] = r->r11;
    resp->gprs[12] = r->r12;
    resp->gprs[13] = r->r13;
    resp->gprs[14] = r->r14;
    resp->gprs[15] = r->r15;
    resp->rip      = r->rip;
    resp->rflags   = r->eflags;
}

int main(void) {
    uint64_t feat = detect_features();
    if (write_exact(STDOUT_FILENO, &feat, sizeof(feat)) < 0) {
        return 10;
    }

    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 11;
    }
    if (pid == 0) {
        void *code = mmap((void *)CODE_BASE, PAGE_LEN,
                          PROT_READ | PROT_WRITE | PROT_EXEC,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        void *data = mmap((void *)DATA_BASE, PAGE_LEN,
                          PROT_READ | PROT_WRITE,
                          MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
        if (code != (void *)CODE_BASE || data != (void *)DATA_BASE) {
            _exit(20);
        }
        memset(code, 0xCC, PAGE_LEN);
        if (ptrace(PTRACE_TRACEME, 0, NULL, NULL) < 0) {
            _exit(21);
        }
        raise(SIGSTOP);
        for (;;) {
            pause();
        }
    }

    int st = 0;
    if (waitpid(pid, &st, 0) < 0 || !WIFSTOPPED(st)) {
        fprintf(stderr, "child failed to stop at startup\n");
        kill(pid, SIGKILL);
        waitpid(pid, &st, 0);
        return 12;
    }

    struct user_regs_struct base_regs;
    struct user_fpregs_struct base_fpregs;
    if (ptrace(PTRACE_GETREGS, pid, NULL, &base_regs) < 0 ||
        ptrace(PTRACE_GETFPREGS, pid, NULL, &base_fpregs) < 0) {
        perror("initial GETREGS/GETFPREGS");
        kill(pid, SIGKILL);
        waitpid(pid, &st, 0);
        return 13;
    }

    int rc = 0;
    struct oracle_req req;
    struct oracle_resp resp;
    for (;;) {
        int rr = read_exact(STDIN_FILENO, &req, sizeof(req));
        if (rr == 0) break;
        if (rr < 0) {
            rc = 14;
            break;
        }
        if (req.insn_len > 15 || req.mem_len > MEM_CAP ||
            req.mem_off > PAGE_LEN - req.mem_len) {
            fprintf(stderr, "invalid request bounds\n");
            rc = 15;
            break;
        }

        uint8_t code_buf[16];
        memset(code_buf, 0xCC, sizeof(code_buf));
        memcpy(code_buf, req.insn, req.insn_len);
        if (poke_bytes(pid, CODE_BASE, code_buf, sizeof(code_buf)) < 0) {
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

        struct user_regs_struct regs = base_regs;
        regs_from_req(&regs, &req);
        if (ptrace(PTRACE_SETREGS, pid, NULL, &regs) < 0) {
            perror("SETREGS");
            rc = 18;
            break;
        }

        struct user_fpregs_struct fpregs = base_fpregs;
        fpregs.mxcsr = 0x1F80U;
        memcpy(fpregs.xmm_space, req.xmm, sizeof(req.xmm));
        if (ptrace(PTRACE_SETFPREGS, pid, NULL, &fpregs) < 0) {
            perror("SETFPREGS");
            rc = 19;
            break;
        }

        uint32_t max_steps = req.max_steps == 0 ? 1U : req.max_steps;
        uint32_t sig_out = 0;
        uint32_t step = 0;
        for (step = 0; step < max_steps; step++) {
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
            if (sig != SIGTRAP) {
                sig_out = (uint32_t)sig;
                step++;
                break;
            }
            siginfo_t info;
            memset(&info, 0, sizeof(info));
            if (ptrace(PTRACE_GETSIGINFO, pid, NULL, &info) == 0 &&
                (info.si_code == TRAP_BRKPT || info.si_code == SI_KERNEL) &&
                req.insn_len >= 1 && req.insn[0] == 0xCC) {
                sig_out = SIGTRAP;
                step++;
                break;
            }
            if (ptrace(PTRACE_GETREGS, pid, NULL, &regs) < 0) {
                perror("GETREGS loop");
                rc = 24;
                break;
            }
            if (regs.rip != CODE_BASE) {
                step++;
                break;
            }
        }
        if (rc != 0) break;

        if (ptrace(PTRACE_GETREGS, pid, NULL, &regs) < 0 ||
            ptrace(PTRACE_GETFPREGS, pid, NULL, &fpregs) < 0) {
            perror("final GETREGS/GETFPREGS");
            rc = 25;
            break;
        }

        memset(&resp, 0, sizeof(resp));
        regs_to_resp(&resp, &regs);
        memcpy(resp.xmm, fpregs.xmm_space, sizeof(resp.xmm));
        resp.sig = sig_out;
        resp.steps = step;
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
