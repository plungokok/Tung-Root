# Tung-Root
This root is for quest 3 quest 3s  quest 2
Compatibility

This exploit was recently patched!

Patched builds:

53145330034700520 - Quest 3

4183210022500610 - Quest 3s

Both were built December 3rd send out on December 7th.

Each payload is calibrated per device and per kernel image. The gate compares ro.product.device and uname -r against two symbol-verified kernel profiles for each headset; a different kernel is refused instead of running against unverified addresses.

Quest 3: OS build 53145330026600520, kernel 5.10.252-g6deb404545b9 is confirmed end-to-end. OS build 53145330033300520, kernel 5.10.252-g5f77d6a0d7d3, is symbol-verified from its own boot.img/vmlinux (all three payload addresses are identical); a full root run on that exact build is still pending.
Quest 3S (field-reported working; not re-verified in this change): OS build 4183210021300610, kernel 5.10.252-g5f77d6a0d7d3; and the older 5.10.252-g6deb404545b9 build. The 5f77 image was extracted from the public OTA and its do_timer_create, selinux_state and sysctl_perf_event_paranoid addresses are identical to the verified 6deb payload.
Any other kernel release exits KERNEL_MISMATCH before tracefs. The OS incremental is logged but is not the gate; several system builds ship the same kernel image.
Anything above these kernel profiles is patched and cannot be rooted unless you paid for ROOTBEER-Valkyrie, which may work on newer versions.
Device	Meta Quest 3 (eureka), 6 CPUs, ~7.94 GB RAM
OS	HorizonOS 2.10.0, Android 14 (UP1A.231005.007.A1)
Kernel	5.10.252-g6deb404545b9 or 5.10.252-g5f77d6a0d7d3, arm64, 4 KiB pages, 39-bit VA
Result	uid=0(root) + CAP_SYS_ADMIN + Permissive, then runtime MagiskSU for apps
Device-specific payloads

There are two builds from the same source. The primitive and every struct layout are shared; only three image addresses move. Building both is what keeps a Quest 3 payload from ever running on a Quest 3S, and vice versa.

Binary	Device	Build the addresses come from
bin/Lantern-3	Quest 3 (eureka)	53145330026600520 (6deb) / 53145330033300520 (5f77)
bin/Lantern-3s	Quest 3S (panther)	4183210021300610 (5f77) / older 6deb build
Addresses were read from each device's own vmlinux (llvm-nm). They are identical in the 6deb and 5f77 images, so both accepted kernels share one binary per device:

Symbol	Quest 3	Quest 3S
do_timer_create	0xffffffc0082bc7cc	0xffffffc0082bc69c
allocation site (+0x94)	0xffffffc0082bc860	0xffffffc0082bc730
selinux_state	0xffffffc00a9531d8	0xffffffc00a9431d8
sysctl_perf_event_paranoid	0xffffffc00a6fa208	0xffffffc00a6ea208
Both binaries check ro.product.device before touching tracefs. The wrong payload exits with TARGET_MISMATCH and does not trace, spray or write. The kernel gate accepts exactly the calibrated releases (5.10.252-g6deb404545b9 and 5.10.252-g5f77d6a0d7d3); the OS incremental is logged but not required. A different kernel logs KERNEL_MISMATCH and exits 5 before tracefs. It does not run an exploit against an uncalibrated kernel. bin/timer remains as a Quest 3 alias for old scripts.

The 5f77 images were extracted from the public v2.10 OTA payloads; their reconstructed-vmlinux SHA-256 values are in reference/payload-targets.md. They are not checked in (device-derived and large).

In the APK both binaries are bundled as assets (Lantern-3 and Lantern-3s). The root flow defaults to reading the connected device's ro.product.device and pushing only the matching one as /data/local/tmp/timer. Root → Supported root settings (and Settings → Root behaviour) also offers an explicit Lantern-3 / Lantern-3s choice for a headset whose codename cannot be read. A manual choice that contradicts ro.product.device is rejected before anything is pushed.

What this actually gets you

The exploit has three stages, strongest last.

1. uid 0 (DAC only) — verify / shell

The default path zeroes cred->uid/cred->gid and setuid(0) lifts the rest:

uid=0(root) gid=0(root) ...
context=u:r:shell:s0
This alone does not grant CAP_DAC_OVERRIDE or CAP_SYS_ADMIN, and the SELinux domain stays u:r:shell:s0, so /data/adb, mount, and setenforce 0 are still denied.

2. caps — uid 0 + CAP_SYS_ADMIN + permissive

caps clears cred->securebits and sets cap_inheritable / cap_permitted / cap_ambient to a kernel pointer whose low bits include CAP_SYS_ADMIN (bit 21). It then clears selinux_state.enforcing and rewrites selinux_state.initialized = 1, so the policy stays loaded and getenforce reports Permissive.

The SELinux address is not guessed. KASLR only shifts the image by a multiple of 2 MB; the calibration pass traces the runtime do_timer_create allocation site and subtracting the link-time address recovers the exact slide for this boot. If the slide does not validate (2 MB aligned, inside the arm64 VA_BITS=39 window), the write is refused.

uid=0(root) ...
getenforce = Permissive
caps run '<cmd>' does the whole thing and executes <cmd> as the root child.

3. Runtime Magisk (magisk/singularity_magisk.sh) — real su for apps

With caps root + permissive you can stand up Singularity Magisk without patching boot. The payload extracts the daemon to /data/adb, starts it, repairs the DB, sets mnt_ns=0, and applies the live SELinux policy.

Apps then get root through /system/bin/su. That su is not a partition write: a tmpfs mirror of /system/bin is built in RAM (tools/submount.c) and the exact magisk64 inode is bind-mounted in as su. The daemon's is_client() check compares st_dev/st_ino with its own executable, so a copy is rejected and an inode bind is required.

Verified app UIDs: 10175 (Singularity), 10176 (Root Checker) and 10162 (Magisk manager) all return uid=0.

In the field, Magisk bootstraps on some Quest 3 / 3S units and not others. The session therefore treats the uid-0 daemon as the guaranteed backend and keeps it alive as a hot spare; root_backend=daemon is a working root session, not a failure.

Keeping runtime root alive

A runtime-only root has no boot patch to restore it. session.sh starts scripts/guard.sh after a successful session; it runs detached for 12 hours and repairs the failures that made root look unstable:

restarts magiskd if it dies (permissive boots, after the bootstrap window);
rebuilds the in-memory /system/bin mirror when the running magiskd inode changed, which otherwise leaves every app's su denied while root su works;
re-seeds newly installed apps as Deny so they cannot block on the VR approval prompt that never renders.
publishes /data/local/tmp/su for native root tools that hard-code that path (Quest Tools, several patchers), and recreates it at guard start or after a mirror rebuild.
The guard writes nothing to a partition and never restarts zygote. Separately, Rootbeer refuses to run the exploit again while a parked timer from an earlier failed plant is alive; reboot instead.

Frida under this root

frida-server must run as uid 0 with CAP_SYS_PTRACE and be reachable outside its own UID. Three things follow:

A server started from the adb shell (uid 2000) cannot attach to apps, and the shell cannot even kill it.
CAP_SYS_PTRACE is not guaranteed by every root path and varies with firmware. On the Quest 3 used for this work both the uid-0 daemon and a Magisk-launched server reported bit 19; the app probes the actual CapEff rather than assuming either.
Rootbeer launches Frida through the qualifying backend (the daemon when it qualifies, because it never opens the VR approval prompt), reports the real uid/backend, and runs Stop/Uninstall through the same backend.
⚠️ Partition safety

Nothing is written to /system, /vendor, /product, /system_ext, /odm or any block device. The /system/bin change is an in-memory mount that disappears on umount or reboot; after a panic reboot the original /system/bin (400 entries, no su) comes back untouched. The payload also refuses to run if any system partition is mounted rw.

Only derived, validated kernel addresses are written:

KASLR slide from the traced timer site (2 MB aligned, in-window), or no write.
The cred address from the live cred_jar allocation, or no plant.
selinux_state = link-time symbol + the validated slide.
Never feed the primitive a guessed address.

The bug

On 5.10, begin_new_exec() can still abort after de_thread() has replaced the exec thread's pid with the group leader. When the abort happens at exec_mmap() (because old_mm->core_state was set), the kernel skips posix_cpu_timers_exit() and exit_itimers(), but do_exit()'s exit_itimers() still frees every k_itimer.

A CLOCK_THREAD_CPUTIME_ID timer armed on the exec thread is now freed while its timerqueue_node is still linked in the task's rb-tree. posix_cpu_timer_del() cannot find the task anymore (the timer still names the pre-de_thread tid), so it never dequeues the timer and never notices. Later release_task() → __exit_signal() → posix_cpu_timers_exit() → cleanup_timerqueue() walks the stale tree, and rb_erase() operates on a node that lives inside a freed posix_timers_cache object — which has been reclaimed with attacker data.

The chain

Exec abort after de_thread. A 2048-entry robust futex list is attached to the exec thread. exec_mm_release() → futex_exec_release() → exit_robust_list() walks that list between de_thread() and the core_state check in exec_mmap(). A CLONE_VM|SIGCHLD helper spins on tgkill(tgid, tid, 0) == ESRCH (the tid disappeared, i.e. de_thread ran), then null-faults on the shared mm. Its do_coredump()/coredump_wait() sets old_mm->core_state, so the exec returns -EINTR after the timer has been stranded. This is robust-list-only on 5.10: there is no mmap_read_lock_killable() to exploit, and the mprotect/fd-inflation variants fail here.

Heap profiling through ftrace. trace_pipe_raw is parsed straight out of the ring buffer. Event IDs are discovered at runtime by signature (kmem_cache_alloc, mm_page_alloc, mm_page_free); the linear-map base is calibrated from a rolling window of order-1 page allocations; the victim slab is tracked until its mm_page_free.

Two-phase cred leak. A child execve()s the exploit binary, reports ready, then blocks. The parent starts tracing and tells the child to run exactly one setuid(getuid()). On 5.10 __sys_setuid() always calls prepare_creds() and commit_creds() installs the result, so the single cred_jar allocation (req=0xa8, alloc=0xc0) seen on that path is the live current->cred. Its kernel address comes from the kmem event.

Order-1 reclaim. Arming only timer index 2048 → its 8 KiB slab (order 1, 31 objects) is freed when the zombie is released. Before reaping, 2048 AF_UNIX socket pairs are prepared and a burst of 8192-byte write()s races the free. The winning send lands the forged rb-node at the stale node offset.

Controlled write. The forged node has __rb_parent_color = 0, rb_right = NULL, rb_left = cred. The left-only erase branch does a zero write at rb_left + offsetof(rb_node, rb_right) = cred + 8 (uid and gid). Passing the cred base as the target is what lands the write on cred+8; passing cred+8 lands on suid.

Escalation. With cred->uid == 0 the child calls setuid(0): kuid == old->uid, so it is accepted and sets euid/fsuid/suid to 0. cred == real_cred stays true, the SELinux blob stays valid, and execve("/system/bin/sh") carries the cred through the normal commit_creds path.

Build

Use NDK r27+ API-34 clang. API 21 links but fails TLS alignment for a static binary.

aarch64-linux-android34-clang -static -O2 -Wall -pthread -DTARGET_EUREKA  -o Lantern-3  timer_clean.c
aarch64-linux-android34-clang -static -O2 -Wall -pthread -DTARGET_PANTHER -o Lantern-3s timer_clean.c
Equivalent generic line (if your NDK defaults to a new enough API):

aarch64-linux-android21-clang -static -O2 -Wall -pthread -o timer timer_clean.c
Build the runtime helpers with the same toolchain:

aarch64-linux-android34-clang -static -O2 -o submount tools/submount.c
aarch64-linux-android34-clang -static -O2 -o asuid    tools/asuid.c
aarch64-linux-android34-clang -static -O2 -o fixdir   tools/fixdir.c
Prebuilt arm64 binaries are in bin/ (Lantern-3, Lantern-3s, submount, asuid, fixdir). The Quest 3 binary keeps the previously verified constants but was rebuilt with the target gate; re-verify it on hardware after this release. The Quest 3S binary uses the same source with panther's own addresses and is selected automatically (or explicitly from the root settings).

Quick start (after every reboot)

The device boots Enforcing with no root and no magiskd. Everything below is runtime-only:

# 1. push the payload
# Quest 3: push the Quest 3 build as `timer`
adb push bin/Lantern-3 /data/local/tmp/timer
# Quest 3S: push the Quest 3S build instead
# adb push bin/Lantern-3s /data/local/tmp/timer
adb push bin/submount bin/asuid bin/fixdir /data/local/tmp/
adb push magisk/singularity_magisk.sh /data/local/tmp/
adb push scripts/session.sh scripts/guard.sh /data/local/tmp/
adb push singularity-Magisk.apk /data/local/tmp/
adb shell chmod 755 /data/local/tmp/timer /data/local/tmp/submount \
  /data/local/tmp/asuid /data/local/tmp/fixdir \
  /data/local/tmp/session.sh /data/local/tmp/singularity_magisk.sh \
  /data/local/tmp/guard.sh

# 2. one shot: caps root + permissive, then Magisk + in-RAM su + verify
adb shell /data/local/tmp/timer caps run /data/local/tmp/session.sh

# 3. read the result
adb shell cat /data/local/tmp/session.log
singularity-Magisk.apk is not committed here; use your Singularity Magisk build (v30700 / versionName 1db2ceaf) and push it as shown above.

Expected: enforce=0, magiskd running, /system/bin/su present, and su -c 'id -u' returning 0 in the init, zygote and app namespaces.

Rollback / cleanup (also happens on reboot):

adb shell /system/bin/su -c "/data/local/tmp/submount rollback /dev/suclone"
Usage

adb push timer /data/local/tmp/
adb shell chmod 755 /data/local/tmp/timer

adb shell /data/local/tmp/timer ids      # tracefs + slab geometry
adb shell /data/local/tmp/timer leak     # base + cred leak only, no UAF
adb shell /data/local/tmp/timer verify   # default: plant, confirm uid 0
adb shell /data/local/tmp/timer shell    # interactive uid-0 shell
adb shell /data/local/tmp/timer se       # permissive only, no cred write
adb shell /data/local/tmp/timer caps     # uid 0 + caps + permissive
adb shell /data/local/tmp/timer caps run 'id'
Mode	Description
verify	Default. Leak cred, trigger UAF, plant the zero write, setuid(0), print id and the SELinux context.
shell	Same, then execve("/system/bin/sh", {"sh","-i"}).
leak	Calibrate base, leak the child cred address, no plant.
ids	Discover trace event IDs, identify the timer and cred slabs, print geometry.
se	Clear selinux_state.enforcing only (no cred write).
caps	uid 0 + CAP_SYS_ADMIN + clear SELinux enforcing.
caps run '<cmd>'	Same, then run <cmd> as the capability root child.
verify/shell need a setuid(getuid()) on the child only to fabricate the traced live cred; that is part of the leak, not the escalation.

Runtime constants

No vmlinux and no kernel symbols are needed. Everything is derived at runtime:

Value	Source
trace event IDs	kmem/page event signature scan at runtime
linear-map base	timer alloc ↔ mm_page_alloc correlation
k_itimer object	0x108 alloc; it.cpu.node at +0x78
timer slab	order 1 (8 KiB), 31 objects
cred_jar object	req=0xa8, alloc=0xc0
cred->uid / gid	cred + 8
victim timer	index 2048, CLOCK_THREAD_CPUTIME_ID, SIGEV_SIGNAL, 3600 s
/proc/slabinfo is not readable and the slab sysfs attributes are blocked on this build, so all geometry comes from the trace, not from sysfs.

Failure model / safety

If the victim slab is not observed freeing, or the burst misses the page, the process parks without reaping.
A failed plant leaves a zombie behind. The stale timer is only erased when that zombie is released. Do not kill, wait, or reap it by hand — reboot.
A successful plant reaps once, wakes the child, and exits.
status=42 / comm=exe in the log means the exec succeeded on that attempt; the wrapper re-execs with an empty argv[0] and exits 42, and the exploit retries.
CONFIG_SELINUX=y: uid 0 does not mean a permissive domain. verify/shell stay in u:r:shell:s0; use caps (or se) to clear selinux_state.enforcing via the derived KASLR slide.
Verified on device

Last verified 2026-12-05 on serial REDACTED, build 53145330026600520:

[+] child=... cred=0xffffff88... target=0xffffff88... (cred+0x8)
[+] plant1 free_seen=1
[+] plant1 burst hit=1
[+] cred write landed, waking child
[child] woke uid=0 euid=2000
[child] setuid(0)=0 resuid=0/0/2000
uid=0(root) gid=2000(shell) ...
context=u:r:shell:s0
ids: kmem_cache_alloc=219, mm_page_alloc=226, mm_page_free=224; base 0xffffff7f80000000; timer site low21 0xbc860, cred site 0xb370.
Abort reliability: ./atest rb = 29/30 post-de_thread aborts.
Full chain (caps run scripts/session.sh) verified 2026-12-05: getenforce = Permissive, magiskd up, /system/bin/su inode-identical to magisk64 (dev=75 ino=2), and su -c 'id -u' = 0 for init, zygote and app UIDs 10175/10176/10162.
After a panic reboot: /system/bin returned to 400 entries with no su (the RAM mirror vanished), proving no partition was modified.
Known-blocked surfaces: /proc/slabinfo, slab sysfs, kallsyms, BTF, cmdline, iomem, kptr_restrict, and tracefs enable (enable_event:kmem:<event> is used instead).
Layout

timer_clean.c   single-file exploit (build target)
README.md       this file
STATUS.md       verified run notes and handoff
bin/            arm64 binaries (Lantern-3, Lantern-3s, submount, asuid, fixdir)
magisk/         Singularity Magisk payload (runtime, no boot patch)
tools/          source for submount/asuid/fixdir
scripts/        session.sh (one-shot) and verify.sh
reference/      upstream poc.c, uid0.c, exp.c, trace_ids.h
src/            development harnesses (atest, ctest, trace probes, ...)
