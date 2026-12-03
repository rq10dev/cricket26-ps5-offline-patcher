#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdarg.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <sys/types.h>
#include <sys/sysctl.h>
#include <sys/user.h>
#include <sys/ptrace.h>
#include <sys/wait.h>

#include <ps5/kernel.h>
#include <ps5/mdbg.h>

#define LOG_PATH "/data/cricket26_daemon.log"

typedef struct {
    const char *name;
    uint64_t    vaddr;
    uint8_t     orig[4];
    uint8_t     patch[4];
    size_t      len;
} patch_t;

static const patch_t PATCHES[] = {
    { "nosignin_1",   0x018941f7, { 0x0f, 0x95 },             { 0x0f, 0x94 },             2 },
    { "nosignin_2",   0x01aac2bb, { 0x74, 0x48 },             { 0x90, 0x90 },             2 },
    { "nosignin_3",   0x01aae9d5, { 0x0f, 0x95 },             { 0x0f, 0x94 },             2 },
    { "allowOffline", 0x01ad28a5, { 0x41, 0x0f, 0x95, 0xc7 }, { 0x41, 0x0f, 0x94, 0xc7 }, 4 },
};
#define NUM_PATCHES (sizeof(PATCHES) / sizeof(PATCHES[0]))

static void log_msg(const char *fmt, ...) {
    FILE *f = fopen(LOG_PATH, "a");
    if (!f) return;
    va_list ap;
    va_start(ap, fmt);
    vfprintf(f, fmt, ap);
    va_end(ap);
    fclose(f);
}

static pid_t find_eboot_pid(void) {
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_PROC, 0 };
    size_t len = 0;
    if (sysctl(mib, 3, NULL, &len, NULL, 0) < 0 || len == 0) return -1;

    uint8_t *buf = (uint8_t *)malloc(len);
    if (!buf) return -1;
    if (sysctl(mib, 3, buf, &len, NULL, 0) < 0) {
        free(buf);
        return -1;
    }

    pid_t found = -1;
    size_t off = 0;
    while (off < len) {
        struct kinfo_proc *kp = (struct kinfo_proc *)(buf + off);
        if (kp->ki_structsize == 0) break;
        if (strcmp(kp->ki_comm, "eboot.bin") == 0) {
            found = kp->ki_pid;
            break;
        }
        off += kp->ki_structsize;
    }
    free(buf);
    return found;
}

static uint64_t find_cricket26_base(pid_t pid) {
    int mib[4] = { CTL_KERN, KERN_PROC, KERN_PROC_VMMAP, pid };
    size_t len = 0;
    if (sysctl(mib, 4, NULL, &len, NULL, 0) < 0 || len == 0) return 0;

    uint8_t *buf = (uint8_t *)malloc(len);
    if (!buf) return 0;
    if (sysctl(mib, 4, buf, &len, NULL, 0) < 0) {
        free(buf);
        return 0;
    }

    uint64_t base = 0;
    size_t off = 0;
    while (off < len) {
        struct kinfo_vmentry *kve = (struct kinfo_vmentry *)(buf + off);
        if (kve->kve_structsize == 0) break;

        uint64_t seg_size = kve->kve_end - kve->kve_start;
        if ((kve->kve_protection & KVME_PROT_EXEC) && seg_size >= 0x01b00000) {
            uint8_t probe[4] = {0};
            if (mdbg_copyout(pid, kve->kve_start + PATCHES[0].vaddr, probe, PATCHES[0].len) == 0) {
                if (memcmp(probe, PATCHES[0].orig, PATCHES[0].len) == 0 ||
                    memcmp(probe, PATCHES[0].patch, PATCHES[0].len) == 0) {
                    base = kve->kve_start;
                    break;
                }
            }
        }
        off += kve->kve_structsize;
    }
    free(buf);
    return base;
}

static int apply_patches(pid_t pid, uint64_t base) {
    if (ptrace(PT_ATTACH, pid, 0, 0) != 0) {
        log_msg("[ERROR] PID %d: PT_ATTACH failed (errno=%d)\n", pid, errno);
        return 0;
    }
    int status = 0;
    waitpid(pid, &status, 0);

    int ok_count = 0;
    for (size_t i = 0; i < NUM_PATCHES; i++) {
        const patch_t *p = &PATCHES[i];
        uint64_t addr = base + p->vaddr;
        uint8_t cur[4] = {0};

        if (mdbg_copyout(pid, addr, cur, p->len) != 0) continue;
        if (memcmp(cur, p->patch, p->len) == 0) {
            ok_count++;
            continue;
        }
        if (memcmp(cur, p->orig, p->len) != 0) continue;

        struct ptrace_io_desc iov = {
            .piod_op   = PIOD_WRITE_I,
            .piod_offs = (void *)addr,
            .piod_addr = (void *)p->patch,
            .piod_len  = p->len,
        };
        if (ptrace(PT_IO, pid, (caddr_t)&iov, 0) == 0) {
            ok_count++;
        }
    }

    ptrace(PT_DETACH, pid, 0, 0);
    log_msg("[OK] PID %d @ 0x%016lx -> %d/%zu patches active\n",
            pid, (unsigned long)base, ok_count, NUM_PATCHES);
    return ok_count;
}

int main(void) {
    signal(SIGPIPE, SIG_IGN);

    FILE *f = fopen(LOG_PATH, "w");
    if (f) {
        fprintf(f, "=== Cricket 26 (CUSA53163) Offline Daemon Started ===\n");
        fclose(f);
    }

    kernel_set_ucred_authid(getpid(), 0x4800000000010003UL);

    pid_t handled_pid = -1;
    pid_t probing_pid = -1;
    int probe_tries = 0;

    while (1) {
        pid_t pid = find_eboot_pid();

        if (pid <= 0) {
            handled_pid = -1;
            probing_pid = -1;
            probe_tries = 0;
            usleep(200000);
            continue;
        }

        if (pid == handled_pid) {
            usleep(500000);
            continue;
        }

        if (pid != probing_pid) {
            probing_pid = pid;
            probe_tries = 0;
        }

        uint64_t base = find_cricket26_base(pid);
        if (base != 0) {
            apply_patches(pid, base);
            handled_pid = pid;
        } else {
            probe_tries++;
            if (probe_tries >= 40) {
                /* Not Cricket 26 (another game's eboot.bin) — stop probing this PID */
                handled_pid = pid;
            }
            usleep(100000);
        }
    }
    return 0;
}
