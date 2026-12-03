#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdarg.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <dlfcn.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/sysctl.h>
#include <sys/user.h>
#include <sys/ptrace.h>
#include <sys/wait.h>

#include <ps5/kernel.h>
#include <ps5/mdbg.h>

#define TITLE_ID    "CUSA53163"
#define APP_DIR     "/user/app/" TITLE_ID
#define LOG_PATH    "/data/cricket26_autolaunch.log"

typedef struct {
    uint32_t size;
    int32_t  userId;
    uint32_t appAttr;
    uint32_t enableCrashReport;
    uint64_t checkFlag;
} launch_app_param_t;

typedef int (*fn_user_init_t)(const void *param);
typedef int (*fn_user_fg_t)(int32_t *userId);
typedef int (*fn_lnc_init_t)(void);
typedef int (*fn_launch_app_t)(const char *titleId, const char *argv[], const launch_app_param_t *param);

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

static FILE *g_log = NULL;

static void log_msg(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    fflush(stdout);

    if (g_log) {
        va_start(ap, fmt);
        vfprintf(g_log, fmt, ap);
        va_end(ap);
        fflush(g_log);
    }
}

static int is_game_installed(void) {
    struct stat st;
    return (stat(APP_DIR, &st) == 0);
}

static int launch_title(const char *title_id) {
    int32_t user_id = -1;

    void *h_user = dlopen("libSceUserService.sprx", RTLD_LAZY);
    if (h_user) {
        fn_user_init_t user_init = (fn_user_init_t)dlsym(h_user, "sceUserServiceInitialize");
        fn_user_fg_t   user_fg   = (fn_user_fg_t)dlsym(h_user, "sceUserServiceGetForegroundUser");
        if (user_init) user_init(NULL);
        if (user_fg)   user_fg(&user_id);
    }
    log_msg("[INFO] Foreground userId: 0x%x\n", user_id);

    launch_app_param_t param;
    memset(&param, 0, sizeof(param));
    param.size   = sizeof(param);
    param.userId = user_id;

    /* Strategy 1: libSceLncUtil (preferred for FPKGs on PS5) */
    void *h_lnc = dlopen("libSceLncUtil.sprx", RTLD_LAZY);
    if (h_lnc) {
        fn_lnc_init_t   lnc_init   = (fn_lnc_init_t)dlsym(h_lnc, "sceLncUtilInitialize");
        fn_launch_app_t lnc_launch = (fn_launch_app_t)dlsym(h_lnc, "sceLncUtilLaunchApp");
        if (lnc_init) lnc_init();
        if (lnc_launch) {
            int ret = lnc_launch(title_id, NULL, &param);
            log_msg("[INFO] sceLncUtilLaunchApp(%s) returned 0x%08x\n", title_id, ret);
            if (ret >= 0) return 0;
        }
    }

    /* Strategy 2: fallback to libSceSystemService */
    void *h_sys = dlopen("libSceSystemService.sprx", RTLD_LAZY);
    if (h_sys) {
        fn_launch_app_t sys_launch = (fn_launch_app_t)dlsym(h_sys, "sceSystemServiceLaunchApp");
        if (sys_launch) {
            int ret = sys_launch(title_id, NULL, &param);
            log_msg("[INFO] sceSystemServiceLaunchApp(%s) returned 0x%08x\n", title_id, ret);
            if (ret >= 0) return 0;
        }
    }

    return -1;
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

static uint64_t find_code_base(pid_t pid) {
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

int main(void) {
    g_log = fopen(LOG_PATH, "w");
    log_msg("=== Cricket 26 (%s) Auto-Launcher + Offline Patcher ===\n", TITLE_ID);

    uint64_t orig_authid = kernel_get_ucred_authid(getpid());
    kernel_set_ucred_authid(getpid(), 0x4800000000010003UL);
    log_msg("[INFO] Escalated authid: 0x%016lx -> 0x4800000000010003\n", (unsigned long)orig_authid);

    log_msg("[1/4] Checking if %s is installed...\n", TITLE_ID);
    if (!is_game_installed()) {
        log_msg("[ERROR] %s not found at %s.\n", TITLE_ID, APP_DIR);
        if (g_log) fclose(g_log);
        return 1;
    }
    log_msg("[OK] Found %s at %s\n", TITLE_ID, APP_DIR);

    pid_t existing = find_eboot_pid();
    if (existing > 0) {
        log_msg("[INFO] eboot.bin is already running (PID %d). Skipping launch.\n", existing);
    } else {
        log_msg("[2/4] Launching %s...\n", TITLE_ID);
        if (launch_title(TITLE_ID) != 0) {
            log_msg("[ERROR] Failed to launch %s.\n", TITLE_ID);
            if (g_log) fclose(g_log);
            return 1;
        }
    }

    log_msg("[3/4] Waiting for eboot.bin to map code (fast poll)...\n");
    pid_t pid = -1;
    uint64_t base = 0;
    for (int i = 0; i < 150; i++) { /* up to 15s at 100ms intervals */
        pid = find_eboot_pid();
        if (pid > 0) {
            base = find_code_base(pid);
            if (base != 0) break;
        }
        usleep(100000);
    }

    if (pid <= 0 || base == 0) {
        log_msg("[ERROR] Timed out waiting for eboot.bin code base (pid=%d).\n", pid);
        if (g_log) fclose(g_log);
        return 1;
    }
    log_msg("[OK] Caught eboot.bin PID %d @ base 0x%016lx\n", pid, (unsigned long)base);

    log_msg("[4/4] Attaching via ptrace and applying 4 offline patches...\n");
    errno = 0;
    if (ptrace(PT_ATTACH, pid, 0, 0) != 0) {
        log_msg("[ERROR] ptrace(PT_ATTACH) failed (errno=%d)\n", errno);
        if (g_log) fclose(g_log);
        return 1;
    }
    int status = 0;
    waitpid(pid, &status, 0);

    int ok_count = 0;
    for (size_t i = 0; i < NUM_PATCHES; i++) {
        const patch_t *p = &PATCHES[i];
        uint64_t addr = base + p->vaddr;
        uint8_t cur[4] = {0};

        if (mdbg_copyout(pid, addr, cur, p->len) != 0) {
            log_msg("  [FAIL] %-12s @ 0x%016lx (read failed)\n", p->name, (unsigned long)addr);
            continue;
        }
        if (memcmp(cur, p->patch, p->len) == 0) {
            log_msg("  [SKIP] %-12s @ 0x%016lx (already patched)\n", p->name, (unsigned long)addr);
            ok_count++;
            continue;
        }
        if (memcmp(cur, p->orig, p->len) != 0) {
            log_msg("  [WARN] %-12s @ 0x%016lx (unexpected bytes %02x %02x)\n",
                    p->name, (unsigned long)addr, cur[0], cur[1]);
            continue;
        }

        struct ptrace_io_desc iov = {
            .piod_op   = PIOD_WRITE_I,
            .piod_offs = (void *)addr,
            .piod_addr = (void *)p->patch,
            .piod_len  = p->len,
        };
        errno = 0;
        if (ptrace(PT_IO, pid, (caddr_t)&iov, 0) != 0) {
            log_msg("  [FAIL] %-12s @ 0x%016lx (PT_IO failed, errno=%d)\n", p->name, (unsigned long)addr, errno);
            continue;
        }

        log_msg("  [OK]   %-12s @ 0x%016lx patched!\n", p->name, (unsigned long)addr);
        ok_count++;
    }

    ptrace(PT_DETACH, pid, 0, 0);

    log_msg("\nResult: %d/%zu patches active.\n", ok_count, NUM_PATCHES);
    if (g_log) fclose(g_log);
    return (ok_count == (int)NUM_PATCHES) ? 0 : 1;
}
