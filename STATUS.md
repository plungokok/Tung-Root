# STATUS — CVE-2026-98260 on Quest 3

Last verified: 2026-12-06 on device `REDACTED`.

## Result

End-to-end uid-0 verified and reproducible on the target.

```
[+] child=... cred=0xffffff88... target=0xffffff88... (cred+0x8)
[+] plant1 free_seen=1
[+] plant1 burst hit=1
[+] cred write landed, waking child
[child] woke uid=0 euid=2000
[child] setuid(0)=0 resuid=0/0/2000
uid=0(root) gid=2000(shell) groups=2000(shell),...
context=u:r:shell:s0
```

The initial `euid` is still 2000 because only `cred->uid`/`cred->gid` are
zeroed by the erase; the child's `setuid(0)` then lifts euid/fsuid/suid to 0.
Several consecutive `verify` runs and a `shell` run (`id`, context, shell
command execution) all succeeded after a reboot.

## Target

| | |
|---|---|
| Device | `eureka` (Quest 3), serial `REDACTED` |
| OS | HorizonOS 2.10.0 / Android 14 (`UP1A.231005.007.A1`) |
| Build | `53145330026600520` |
| Kernel | `5.10.252-g6deb404545b9` |
| CPUs | 6 |
| RAM | 7,943,084 kB |

Kernel config of interest (from the matching config dump):

- `CONFIG_ARM64_VA_BITS_39=y`, `CONFIG_ARM64_4K_PAGES=y`
- `CONFIG_DEBUG_CREDENTIALS` **not set**
- `CONFIG_RANDSTRUCT` **not set**
- `CONFIG_KEYS=y`, `CONFIG_DEBUG_LIST=y`, `CONFIG_SELINUX=y`
- KASAN off
- `CONFIG_DEBUG_SPINLOCK`, `CONFIG_DEBUG_LOCK_ALLOC`, `CONFIG_PROVE_LOCKING`
  all **not set**

## Verified primitives

- `ids` mode discovers the three event IDs by payload signature:
  - `kmem_cache_alloc = 219`
  - `mm_page_alloc = 226`
  - `mm_page_free = 224`
  - base calibration: `0xffffff7f80000000`
  - timer allocation site low21 `0xbc860`, cred site low21 `0xb370`
- Two-phase cred leak returns exactly one `cred_jar` allocation per
  `setuid(getuid())` (`req=0xa8`, `alloc=0xc0`, `matches=1`).
- `rb_erase` write primitive proven with debug probes before removal:
  erase marker at the stale node offset; in-page target (`V+0x200`)
  zeroed; cross-page arbitrary write proven.
- Abort reliability: `./atest rb` = **29/30** successful post-`de_thread`
  aborts. The mprotect and fd-inflation variants are 0/10 on this kernel;
  `run_target` is robust-list-only.

## The offset correction that made it work

The erase writes at `rb_left + offsetof(rb_node, rb_right)` = target **+8**,
not at the target itself. The cred base had to be passed as the fake
`rb_left` for the zero write to land on `cred+8` (`uid`/`gid`).

Earlier runs passed `cred+8` as the target, which wrote at `cred+16`
(`suid`) — visible as `setuid(0)` succeeding while `getuid()` stayed 2000.
Final code calls `run_plant(R, ...)` and logs `target=R+8` as the actual
write location.

## Reproduction

```sh
# build (NDK r27+, API 34)
aarch64-linux-android34-clang -static -O2 -Wall -pthread -o timer timer_clean.c
aarch64-linux-android34-clang -static -O2 -o submount tools/submount.c
aarch64-linux-android34-clang -static -O2 -o asuid    tools/asuid.c
aarch64-linux-android34-clang -static -O2 -o fixdir   tools/fixdir.c

adb push timer submount asuid fixdir /data/local/tmp/
adb push magisk/singularity_magisk.sh scripts/session.sh /data/local/tmp/
adb shell chmod 755 /data/local/tmp/timer /data/local/tmp/submount \
  /data/local/tmp/asuid /data/local/tmp/fixdir \
  /data/local/tmp/session.sh /data/local/tmp/singularity_magisk.sh

adb shell /data/local/tmp/timer ids      # optional sanity
adb shell /data/local/tmp/timer verify   # uid 0 (DAC only)
adb shell /data/local/tmp/timer caps     # uid 0 + CAP_SYS_ADMIN + permissive
adb shell /data/local/tmp/timer caps run /data/local/tmp/session.sh  # full Magisk
```

Expect a few retries: an attempt whose exec succeeds is reaped and retried
(`comm=exe status=42`). A real plant shows `comm=yexec`, `free_seen=1`,
`burst hit=1`.

## 2026-12-05 — capability root + Singularity Magisk

- `timer_clean.c caps run <cmd>` now also clears `selinux_state.enforcing`
  (and restores `initialized`) before waking the child, so the payload runs
  permissive in the same session. Plain `cred`/`cred4`/`cred8` still skip it.
- Verified `cred+36` (securebits) cleared and `cap_inheritable`,
  `cap_permitted`, `cap_ambient` all set to the same slab address
  (`X = slab_base + 0x1fe7`). Bit 21 gives `CAP_SYS_ADMIN`; tmpfs mount,
  file create and unmount all succeeded as uid 0.
- The rb_erase value always has its low two bits cleared, so
  `CAP_CHOWN`/`CAP_DAC_OVERRIDE` cannot be granted this way. Root-owned
  paths (`/data/adb`, `/debug_ramdisk`) work; `system`-owned paths (e.g.
  `/data/system/users/0/...`) remain unwritable by design.
- Applied `/data/local/tmp/singularity_magisk.sh` (SL_RESTART_ZYGOTE=0) from
  the capability root: manager `com.singularity.magisk` v30700 installed,
  `magiskd` up (`1db2ceaf:MAGISK:D`), tmpfs mounted at `/debug_ramdisk`,
  `magiskpolicy --live --magisk` applied. No partition or `system` writes.
- That run held one failed-plant zombie, so the exploit parked detached
  (`setsid`, PPid 1). Do not kill it. A reboot clears it and ends the live
  Magisk activation (files under `/data/adb` persist).

## 2026-12-05 — Superuser "changes don't stick" root cause

- Symptom: the manager kept showing an old ALLOW for Lethal Ape
  (`com.SigmaCatStudios.LethalApe`, uid 10150) and would not remember new
  grants for Root Checker (`com.joeykrim.rootcheck`, uid 10176) or the
  Singularity app (`com.lumi.singularity`, uid 10175).
- The daemon log (`/cache/magisk.log`, read as root) showed
  `sqlite3: attempt to write a readonly database` during `post-fs-data`
  and `boot-complete`, and `/data/adb/magisk.db` was mode `0000`
  (`---------- root root`).
- `magiskd` was launched from the exploit's capability root. On exec the
  kernel computes `pP' = pBset | pInheritable`; the primitive's target `X`
  carries `CAP_DAC_READ_SEARCH` (bit 2) but its low two bits are always
  cleared, so it never carries `CAP_DAC_OVERRIDE` (bit 1). A uid-0 daemon
  can read the `0000` DB but cannot open it read-write, so every policy
  write returned `SQLITE_READONLY`. Reads (SELECT) still worked, which is
  why the stale Lethal Ape row stayed visible and looked "sticky".
- Manager detection itself is correct: the log shows
  `su: request from uid=[10162]` followed by `su: waiting child` (silent
  manager allow), and `/data/user_de/0/com.singularity.magisk` resolves to
  10162. The `lchown ... EPERM` and `mknod ... EPERM` lines are expected
  from the reduced bounding set and are non-fatal.
- Repair: `chmod 600 /data/adb/magisk.db` (and any `-journal`/`-wal`/
  `-shm`), restart `magiskd` (a root `magisk --sqlite` autostarts it), then
  write the policies through the daemon's own SQL interface so the change
  is committed by `magiskd` itself.

## 2026-12-05 — final Superuser verification (after reboot + payload rerun)

Rebooted twice while testing the experimental `rchild` write (see below), then
re-ran the proven `timer_v12 caps` path and `/data/local/tmp/singularity_magisk.sh`.
Final on-device state:

```
getenforce = Permissive
magiskd pid=6851  Uid=0 0 0 0
  CapInh/Prm/Eff/Amb = 0xffffff87b76cffe4   (bits 18/19/21, bits 0/1 clear)
  CapBnd = 0x00000000000000c0
/data/adb/magisk.db mode 0600
policies: 10175|2  (com.lumi.singularity)
          10176|2  (com.joeykrim.rootcheck)
settings: zygisk=0  mnt_ns=0  bootloop=0
root-child su        rc=0
root-child su -M     rc=0
manager 10162 su     rc=0
Root Checker 10176   rc=0
Singularity 10175    rc=0
```

There is no `10150` (Lethal Ape) row; the stale entry was a DB/UI artifact.
The manager was force-stopped so it reloads the policy list.

~~Remaining limitation~~ **RESOLVED 2026-12-05 (see "su injection" below):**
`adb shell su` (uid 2000), the manager and apps all work now. The old failure
was not a capability problem in the end: the daemon requires the su client's
`/proc/<pid>/exe` to be the **same dev+inode as magiskd's own executable**
(`is_client()` in `core/daemon.rs`), and a *copy* of `magisk64` fails that
check. Binding the exact inode in as `/system/bin/su` fixes all app UIDs.

### `rchild` experiment — rejected

The rb_erase primitive's normal left-only store clears the low two bits of
`X`, so `CAP_CHOWN`/`CAP_DAC_OVERRIDE` cannot be added. A variant that placed
the target in the forged node's `rb_right` and used rb_erase's first branch
(raw `child->__rb_parent_color = pc`) was implemented and tested twice. Both
runs panicked the kernel immediately after `plant6 burst hit=1`, before the
child was reaped, and the headset rebooted. `/sys/fs/pstore` was empty after
reboot, so no oops text was available. The mode is now refused in
`timer_clean.c` (`rchild`) and the proven left-only build (`timer_v12`) is the
one to use. Do not retry it without a way to keep `rb_leftmost` valid.

## 2026-12-05 — app-UID `su` fixed: bind the magisk64 inode, not a copy

Apps were denied with `Accessed denied` / SIGTRAP rc=133 even with a valid
ALLOW row. Reading `native/src/core/daemon.rs` showed why: for a non-root
caller, `is_client()` requires `/proc/<pid>/exe` to have the **same st_dev and
st_ino** as magiskd's own executable. `/system/bin/su` was a *copy*, so it was
rejected before the policy DB was consulted.

Fix (runtime only, no partition writes):

1. Build a tmpfs mirror of `/system/bin` at `/dev/suclone`, recursively
   bind-mounting each original entry and recreating symlinks (`submount.c`).
2. Create `/dev/suclone/su` and **bind-mount `/debug_ramdisk/magisk64` onto
   it**, so it is literally the same inode (`dev=75 ino=2`).
3. `MS_BIND|MS_REC` the mirror onto `/system/bin` in init's namespace;
   propagation (`shared:1` -> `master:1`) reaches zygote and every running
   app namespace.

Verified after the fix:

```
magiskd_exe /debug_ramdisk/magisk64  dev=75 ino=2
/system/bin/su                       dev=75 ino=2   regular root:root 0755
/system/bin entries=401  (original 400 + su)
init ns:      su --version -> 1db2ceaf:MAGISKSU ; su -c id -> uid=0
zygote ns:    su -c id -> uid=0
app ns 10175 (Singularity):   su -c "id -u" -> 0
app ns 10176 (Root Checker):  su -c "id -u" -> 0
app ns 10162 (manager):       su -c "id -u" -> 0
magisk.log:   su: request from uid=[10175] ... rc=0
Root Checker's exact algorithm (ls -l + reject symlink + require root +
              su --version) passes in its own namespace.
```

Rollback: `/debug_ramdisk/su -c "/data/local/tmp/submount rollback /dev/suclone"`
(unmounts `/system/bin`; a reboot also clears it). The original `/system/bin`
(dm-14, `ro`) is never written.

## Partition-write guard

`singularity_magisk.sh` now refuses to run if any system partition is mounted
`rw` (`assert_partitions_ro`). This device is system-as-root, so it checks `/`
(dm-14) as well as `/system`, `/system_ext`, `/vendor`, `/product`, `/odm`,
`/oem`, the two dlkms, `/system_dlkm` and the `my_*` partitions. Verified both
ways: a synthetic `rw` root is rejected, real mounts pass. The only `/system`
entry the workflow changes is the non-persistent `/system/bin` bind mount.
`/data/system/...` (PackageManager state) is the data partition, not a system
partition.

## Known limitations

- `caps run` is uid 0 with `CAP_SYS_ADMIN` (and other address-derived bits),
  but the primitive's low two bits are always clear, so it has no
  `CAP_CHOWN`/`CAP_DAC_OVERRIDE`. It is highly privileged but not
  unrestricted. MagiskSU still works because the su client is the exact
  `magisk64` inode (see the inode section), and per-app policy rows are seeded
  through the daemon's SQL interface.
- `/proc/slabinfo`, slab sysfs, kallsyms, BTF, cmdline, `iomem` and
  `kptr_restrict` are unavailable. Event IDs and geometry are trace-derived.
- On a failed plant the zombie must not be reaped (that would run the stale
  timer erase against un-reclaimed memory). Reboot instead.
- `tracefs` `enable` is denied, but `enable_event:kmem:<event>` triggers
  work and are used instead.

## Files

| File | Purpose |
|------|---------|
| `timer_clean.c` | final single-file exploit (uid 0 + caps + permissive) |
| `bin/timer` | Quest 3 alias; same bytes as `bin/Lantern-3` |
| `bin/Lantern-3` | gated Quest 3 payload (verified constants, rebuilt 2026-12-07) |
| `bin/Lantern-3s` | gated Quest 3S payload (panther addresses; not yet run on hardware) |
| `bin/submount`, `bin/asuid`, `bin/fixdir` | device-verified runtime helpers |
| `tools/submount.c` | tmpfs `/system/bin` mirror + inode-bound `su` (`build`/`buildonly`/`rollback`) |
| `tools/asuid.c` | drop to an app UID and exec a command |
| `tools/fixdir.c` | chmod `/data/local/tmp` via temporary `fsuid=2000` |
| `tools/rb_daemon.c` | uid-0 AF_UNIX command daemon (fallback when Magisk cannot run; peer-checked uid 0/2000) |
| `tools/rb_su.c` | client for `rb_daemon` (`-c` compatible; stdout/stderr + exit status) |
| `scripts/session.sh` | one-shot: payload + mirror + namespace verification |
| `scripts/guard.sh` | 12-hour detached supervisor: daemon, magiskd, su mirror, policy seeding |
| `scripts/verify.sh` | read-only status check (su, inodes, partitions, app UIDs) |
| `magisk/singularity_magisk.sh` | Magisk payload, DB self-heal, `mnt_ns=0`, partition guard |
| `build.sh`, `build.ps1` | build exploit + helpers with the NDK |
| `README.md` | user-facing writeup and usage |

## Universality on a clean headset

- `/data/adb` is not guaranteed to exist. The root shell has `CAP_SETUID`
  (bit 7) but the normal plant clears the rb_node colour bits, so
  `CAP_CHOWN`/`CAP_DAC_OVERRIDE` (bits 0/1) are absent. `session.sh`
  therefore creates `/data/adb` as the `/data` owner (uid 1000) with mode
  `0773`, after which the uid-0 payload creates root-owned children inside it.
- If Magisk still cannot bootstrap, `rb_daemon` exposes a peer-checked
  (`SO_PEERCRED`, uid 0/2000) command socket at
  `/data/local/tmp/rootbeer_daemon.sock`; `rb_su` is the `su -c`-compatible
  client. It is a last-resort backend, not a replacement for Magisk's
  per-app prompt UI.
| `STATUS.md` | this verification record |
| `reference/` | upstream `poc.c`, `uid0.c`, `exp.c`, `trace_ids.h` |
| `src/` | development harnesses (`atest`, `ctest`, ...) kept for reference |

## 2026-12-06 on-device verification (Quest 3, HorizonOS 2.10.0)

- Clean-boot root session: root_backend=magisk, su -c 'id -u' = 0,
  SELinux permissive, magiskd running from /debug_ramdisk.
- Manager fix verified: PATH contains /system/bin/su and /system/bin/magisk;
  no PATH directory has an su binary without magisk, so the manager no longer
  reports a foreign su. magisk -v -> `1db2ceaf:MAGISK:D`, --path ->
  `/debug_ramdisk`.
- Modules verified with a temporary module carrying
  `system/etc/rootbeer_probe.txt`: after a clean boot the file appeared in
  /system/etc with the module's content (magic mount works), and the rainbow
  module's service.sh ran at boot.
- Zygisk remains opt-in (settings.zygisk). Runtime rooting cannot persist
  `ro.dalvik.vm.native.bridge` (Android's property service rewrites direct
  modifications), so the payload no longer auto-enables Zygisk or restarts
  zygote just because a Zygisk module exists. Toggling it in Magisk still gets
  the loader injected, but a real boot-time hook is required for reliable
  Zygisk across boots.
- Release artifact (signed, not debuggable, 10 payload assets):
  `dist/Rootbeer-1.0-release.apk`
  SHA-256 `BB61541E083BDC2969C45978A765D9C3A01650651E8C807755F6439F5E62D141`
  certificate SHA-256 `91a32341965a65ddf08b11250cc9457c1896a2d950b26c89c383bd4b0c78e00d`.

## 2026-12-06 root-apps screen + LED permission fix

- New **Root apps** screen in the app (`ui/AppsScreen.kt`): lists all 68
  installed user apps with icon, label, package and uid; searchable by name,
  package or uid; per-app Allow / Ask / Deny writes Magisk's `policies` table
  through `su -c 'magisk --sqlite ...'`. Verified on device: 68 apps loaded,
  3 existing policies read, `INSERT OR REPLACE` and `DELETE` round-trip.
  Reachable from the top bar and from a card on the root screen.
- **LED fix**: `/sys/class/leds/{red,green,blue}/brightness` is
  `system:system 0640`. The exploit lands uid 0 with `CAP_SETUID`/`CAP_SETGID`
  but **not** `CAP_DAC_OVERRIDE` (the plant clears those capability bits), so
  the Rainbow LED module and Singularity's own `rgb_led.sh` both silently
  failed every write and the LEDs stayed frozen. `session.sh` now drops to
  uid 1000 (the file owner) via `/system/bin/su 1000` and sets the three
  attributes to 0666 after a successful Magisk backend. Verified live:
  0640 freezes the LEDs, 0666 lets the running scripts cycle them again.
  Note: two writers (the `rainbow` module and an LED app) will fight, so keep
  only one enabled.

## 2026-12-06 Magisk Superuser list seeded with every app

- **Symptom**: opening LiveBoot (uid 10175) produced no su prompt, and
  Magisk's Superuser tab showed only the 3 apps that already had policy rows.
- **Root cause**: magiskd prompts by launching the manager and then blocking on
  a `su_request_<pid>` FIFO for up to 70 s. On this VR headset the prompt never
  renders (the `am start` lands on `MainActivity`, the request activity is not
  shown, and the FIFO is never answered), so the app's `su` call times out and
  retries. Every app without a policy row therefore hangs on its first `su`
  call. The Superuser *screen* (`SuperuserViewModel`) is a normal 2D panel and
  works.
- **Fix**: `session.sh` now seeds Magisk's `policies` table after a successful
  Magisk backend. It sets the manager and Rootbeer to Allow (`policy=2`) and
  every other third-party app to Deny (`policy=1`) with a single batched
  `magisk64 --sqlite` call. Existing rows are preserved (`INSERT OR IGNORE`),
  so apps the user already allowed/denied are not overwritten.
- The user grants root from **Magisk → Superuser**, not from Rootbeer. Deny is
  the safe default because "Ask" is the broken prompt path. Toggling an app to
  Allow in Magisk takes effect immediately; magiskd re-reads the table per
  request.
- Verified on device: 56 policy rows after seeding; `uid=2000` resolves to
  `com.android.shell` so the Superuser screen does not prune it; the
  `policies` table has `PRIMARY KEY(uid)`, so `INSERT OR IGNORE` dedupes;
  `asuid 10175 su -c 'id -u'` returns 0 after Allow.
- Rootbeer's own **Root apps** screen remains as a convenience (bulk search),
  but it writes the same table, so both views stay in sync.
- Verified on device by running the exact seeding block standalone:
  57 statements, no duplicate rows, 50 Deny + 8 Allow, idempotent on re-run.
- The old unanswered requests (LiveBoot pid 979/2608/31545/32213) kept magiskd
  spawning `am start` retries. Restarting magiskd (`kill -9` + `magisk64
  --daemon`) cleared them; afterwards `ps` shows zero `am.Am` processes, CPU is
  idle, and `su -c id` still returns uid 0. No reboot needed.
- Release artifact rebuilt (signed, not debuggable, 10 payload assets):
  `dist/Rootbeer-1.0-release.apk`
  SHA-256 `AD1F349117D38EA05E33AB181FD5E4A96B3E2FECB8572FD4703239842660EE80`
  certificate SHA-256 `91a32341965a65ddf08b11250cc9457c1896a2d950b26c89c383bd4b0c78e00d`.

## 2026-12-06 V1.1 — timer push, daemon fallback, in-app OTA

### `timer` push failure was ETXTBSY, not the network

- **Symptom**: the log stops at `Push timer (4.7 MB) [10/10]`, then the session
  fails. Earlier payload files (2 MB each) push fine; `timer` is the largest and
  the only file that is *executed*.
- **Root cause**: the push wrote straight to the final path
  (`head -c <size> > /data/local/tmp/timer`). A `timer` from a previous run is
  deliberately left parked (holding a failed-plant zombie), so the path is a
  running executable. Opening it for write returns `ETXTBSY`
  (`sh: can't create ...: Text file busy`). The old retry deleted the path with
  `rm -f`, but the first attempt still stalled on the streamed 4.7 MB write, so
  the retry budget could be consumed before a clean second push.
- **Fix**: `AdbController.push()` now streams to `<path>.part`, verifies the
  byte count, then `mv -f`s it over the target. `rename(2)` replaces the
  directory entry atomically; a parked process keeps its old inode and is never
  killed or corrupted. Retries increased to 3 with a short backoff, and the
  final error now names the resulting size/rename failure.
- Verified on device: direct overwrite of a running binary gives
  `Text file busy`; the temp+rename path yields the correct final size and the
  running process still answers on its socket afterwards.

### Fallback daemon now works without `CAP_DAC_OVERRIDE`

- **Symptom**: Quest 3S reports `magiskd='none'`, SELinux enforcing,
  `/system/bin/su` missing, and "the fallback daemon did not answer".
- **Root cause**: the uid-0 child has `CAP_SETUID`/`CAP_SETGID`/`CAP_FOWNER`
  but no `CAP_DAC_OVERRIDE` and no `CAP_CHOWN`. `/data/local/tmp` is
  `0771 shell:shell`, so uid 0 falls into the "other" class and cannot create
  the socket there unless the app widened the directory first. If widening is
  refused, the daemon had nowhere to bind.
- **Fix**: the app pre-creates `/data/local/tmp/rb` as a `0777` directory before
  launching (a uid-0 process can write there through the "other" bit with no
  capability at all). `rb_daemon` and `rb_su` now walk
  `$RB_SOCK`, `/data/local/tmp/rootbeer_daemon.sock`,
  `/data/local/tmp/rb/rootbeer_daemon.sock`, then
  `/dev/rootbeer_daemon.sock`; `session.sh` picks a writable directory in the
  same order and logs `daemon_sock=`, the daemon's bind errors, `ls` of the
  binary/socket paths, and `pidof rb_daemon` when the poll fails.
- Verified on device: with `/data/local/tmp` forced to `0555`, the daemon binds
  `rb/rootbeer_daemon.sock`, `rb_su` discovers it and returns the command
  output; with the normal mode it binds the default socket. Both paths return
  rc 0.
- `session.sh` now starts the daemon unconditionally as a **hot spare**, even
  when Magisk's su answers. `FALLBACK` stays `magisk` (so policy seeding and LED
  fixes still run), but if magiskd dies after the session the app still finds
  the uid-0 backend through `rb_su`. Verified on device: the spare starts,
  binds its socket, and coexists with a working Magisk `su -c id -u` → 0.
- `rb_daemon`/`rb_su` rebuilt with NDK r28 for arm64/API 34 and re-pushed as
  payload assets.
- The app now copies the session's `daemon_sock=` / `daemon_spare=` /
  `root_backend=` lines into the visible log and appends them to the
  "Root did not come up" message. A Quest 3S failure therefore names the socket
  it tried and whether the spare started, without needing to pull
  `/data/local/tmp/session.log`.

### In-app OTA updater (V1.1)

- New `update/Updater.kt`: reads
  `https://api.github.com/repos/mlsplays/ROOTBEER-Lantern/releases/latest`,
  compares the release tag/name to `versionName` numerically (so `1.10` >
  `1.9`), downloads the `.apk` asset to `cache/updates/`, checks the package
  name, and hands it to Android's installer through a `FileProvider`.
- Runs automatically on every app open and from **Settings → Updates → Check
  for updates**. The root screen shows an update card only when a download or
  install is actionable. Download progress, retry, and the GitHub release page
  are all in-app.
- `REQUEST_INSTALL_PACKAGES` is declared; when Android has not granted
  "install unknown apps", the app opens that settings page and the user retries
  Install. The platform still enforces the release signing key, so an APK
  signed by a different key cannot replace the app.
- Manifest provider authority: `com.rootbeergroup.rootbeer.updates`
  (`@xml/file_paths`, `cache/updates/`).
- `versionCode 2`, `versionName "1.1"`; the root log and About card read the
  version from the package manager.
- Verified on device: before publication the debug build logged
  `RootbeerUpdate: latest=1.0.0 current=1.1 apk=true`; after the `1.1` release
  was published it logs `latest=1.1 current=1.1 apk=true`, so the installed
  V1.1 is correctly considered up to date.
- Full OTA download/install path verified on the headset with a temporary
  debug-only broadcast hook and a debug build reporting `versionName 1.0`:
  - check produced `latest=1.1 current=1.0 apk=true` (`Available`);
  - download wrote `cache/updates/Rootbeer-1.1.apk` with exactly 70,661,081
    bytes, matching the release asset size, and logged
    `RootbeerUpdate: downloaded V1.1 (70661081 bytes)` (`Ready`);
  - install launched Android's package installer with the FileProvider URI
    (`content://com.rootbeergroup.rootbeer.updates/...`):
    `InstallStaging` → `PackageInstallerActivity` was displayed. Because that
    test build was debug-signed, confirming would fail the signature check, as
    designed; the install handoff itself is correct.
  - the temporary broadcast hook, the fake `1.0` version, the unknown-sources
    app-op grant, and the downloaded cache file were all reverted afterwards;
    the headset is back on debug `V1.1` reporting `latest=1.1`.
- Note: OTA only works between builds signed with the release key. The test
  headset currently has a debug-signed install, so `adb install -r` of the
  release correctly fails with `INSTALL_FAILED_UPDATE_INCOMPATIBLE`; uninstall
  the debug build once before sideloading the release.

### V1.1 artifact

- `dist/Rootbeer-1.1-release.apk` (signed, not debuggable, 10 payload assets,
  `versionCode 2`, `versionName 1.1`)
- SHA-256 `0EC5464343434FD7B53D90945C7F176322C01EBFD8C4DC22CFBF30B98F9C89F9`
- certificate SHA-256 `91a32341965a65ddf08b11250cc9457c1896a2d950b26c89c383bd4b0c78e00d`
- Payload asset hashes: `rb_daemon 4D9E3F7D8ACAC53D…`,
  `rb_su CB609C7E040A10CD…` (SHA-256 prefixes).
- Published as GitHub release `1.1` with `Rootbeer-1.1-release.apk` attached:
  <https://github.com/mlsplays/ROOTBEER-Lantern/releases/tag/1.1>
- Verified through the public API: `releases/latest` returns tag `1.1`, the
  asset is `uploaded`, its GitHub digest is
  `sha256:0ec5464343434fd7b53d90945c7f176322c01ebfd8c4dc22cfbf30b98f9c89f9`
  (matching the local file), and a ranged fetch returns HTTP 206 with a `PK`
  header. Older installs see the release on the next app open.
- The same repository briefly gained a separate `1.01` release pointing at the
  *old* 1.0 APK (digest `AD1F3491…`). It is left in place, but `1.1` and `1.01`
  compare equal numerically and V1.1 was published later, so it is the
  `latest` release and the updater selects the V1.1 asset.

## 2026-12-06 V1.11 - soft reboot keeps root

V1.11 fixes the failure where a Soft reboot left the app showing
`Root did not come up`, `magiskd='none'`, or "the fallback daemon did not
answer", and stops a stale `/system/bin` mirror from reporting false success.

### Payload order: uid-0 daemon first, Magisk second

- `session.sh` now starts the uid-0 daemon and proves it answers *before* any
  Magisk bootstrap, mirror build, or zygote restart. The daemon is kept as a
  hot spare for the rest of the boot, so a later `magiskd` crash still leaves a
  working root path.
- `rb_daemon`/`rb_su` prefer the Linux abstract socket `@rootbeer_daemon`, then
  the filesystem sockets. The abstract name has no directory permissions or
  SELinux label on disk, so it survives `/data/local/tmp` being `0555` and
  avoids the "did not answer" path on enforcing builds.
- Magisk bootstrap is skipped when SELinux is enforcing and `/data/adb` is not
  writable, instead of failing the whole session.
- A detached guard (`/data/local/tmp/rootbeer_daemon_guard.sh`) polls for the
  daemon after a soft reboot or an `adbd` crash and re-arms it if it is gone.
- The mirror is built under `/data/local/tmp/suclone`; only a writable clone
  directory is used. Nothing writes a system partition or block device.

### Mirror health is now a real end-to-end check

- `su --version` exits 0 even when `magiskd` is dead, so it was removed as the
  health signal. A mirror is only considered active when **all** of these hold:
  - `magiskd` is alive;
  - `/system/bin/magisk` is the same device:inode as
    `/proc/<magiskd>/exe` (a previous tmpfs leaves an older `magisk64` behind,
    and Magisk's `is_client()` then rejects the app even though root `su`
    works);
  - `su -c 'id -u'` actually prints `0`.
- Stale `/system/bin` tmpfs layers are detached before a rebuild, but only when
  `magiskd` is not answering, so a live Magisk mount is never torn down.
- `session.sh` now also drops to the installed app's uid (`asuid`) and runs
  `su -c 'id -u'`, so the exact caller path the UI uses is verified before the
  app reports success.
- Verified on device after the change: the stale layer was detected as
  `/system/bin/magisk=1048597:2` vs `magiskd=80:2`; the rebuild produced
  `mirror: total=400 reg=181 dir=3 lnk=216`, `MOUNTED /system/bin entries=405`,
  `app_uid_su=0`, and `rb_su` (app uid `10204`) returned `0`. Before the fix
  the same app-uid call failed with `Accessed denied` / `Trap` (rc 133).

### Soft reboot is safe to use again

- `setprop ctl.restart zygote` was run on the test Quest 3. `adbd` stopped
  answering for about two minutes (the USB ADB interface stayed enumerated),
  then returned without a full reboot. Uptime stayed continuous.
- After it returned: `getprop sys.boot_completed=1`, `magiskd` alive,
  `/system/bin/su -c 'id -u'` → `0`, `/data/local/tmp/rb_su -c 'id -u'` → `0`,
  and the hot-spare daemon was still running. Root survived the soft reboot.
- `RootSession.kt` now waits up to 48 × 4 s (~3 min) for ADB after a soft
  reboot instead of 12 × 3 s (36 s), and every fifth poll forces a fresh
  transport (`AdbController.connect(force = true)`) because libadb keeps
  reporting "connected" while `adbd` is restarting. The progress line shows the
  elapsed wait.

### Auto-connect and update check on launch

- `MainActivity` now calls `AdbController.connect()` when the activity is
  created, and again whenever the auto-connect switch is turned on. The paired
  key is reused; if pairing is missing the state still updates and the card
  asks for the code. On the next frame the root card shows the live ADB state
  and, when connected, runs the cheap `checkRootStatus()` probe, so a rooted
  boot appears without tapping Connect.
- `AppSettings.autoConnect` now defaults to `true`. Existing installs had the
  old `false` default persisted, so a one-time preference migration flips it
  on; a later manual opt-out is still respected.
- Verified on device after `am force-stop` + relaunch with no taps:
  `ADB identity ready` → `Connecting via mDNS/loopback:5555` →
  `ADB connected … as uid 2000` → `Root is already active for this boot ·
  magiskd 7118 · Permissive`.
- The OTA check already compares versions numerically, but its automatic result
  was hidden unless an update was actionable. The root screen now shows
  `Checking`, `Up to date`, and `Error` states as well.
- `Updater` now falls back to `/releases?per_page=30` when `/releases/latest`
  is missing an APK or lags behind, picks the highest published version with an
  APK, ignores drafts/prereleases, and logs
  `check: latest=… current=… newer=… apk=…`.
- Verified end-to-end by temporarily installing a `versionName 1.10` build over
  the release: the log read
  `check: latest=1.11 current=1.10 newer=true apk=true`, i.e. a higher release
  version is detected. The final `1.11` build was reinstalled afterwards and
  logged `latest=1.11 current=1.11 newer=false`.

### V1.11 artifact

- `versionCode 3`, `versionName "1.11"`; the About card and root log read the
  installed package version.
- Payload asset SHA-256:
  - `session.sh` `BAB8C4F5E675E4F68C177897ECF747238B33D2AEF33C25A2E9B300A79726134F`
  - `rb_daemon` `FEA8B579CBCBCD86E76EB482A62D1FFC2252B64B6EB9E03307497F419CB00C06`
  - `rb_su` `F4C2C6F8C2B1EE21E1F8E4DCA44637F281742F982A8C90B98238300AE882F8E7`
- `dist/Rootbeer-1.11-release.apk` (signed, not debuggable, `versionCode 3`,
  `versionName 1.11`, 70,678,769 bytes),
  SHA-256 `66E783F31CFE4AA67AEC1D2BEA20345248AADBDC1872E4850E07647F03E01119`,
  certificate SHA-256 `91a32341965a65ddf08b11250cc9457c1896a2d950b26c89c383bd4b0c78e00d`.
- Published as GitHub release `1.11` with `Rootbeer-1.11-release.apk` attached:
  <https://github.com/mlsplays/ROOTBEER-Lantern/releases/tag/1.11>
- The asset was replaced in place (same tag and version) after the auto-connect
  and update-visibility changes. Verified through the public API:
  `releases/latest` returns tag `1.11`, the asset is `uploaded`, and its GitHub
  digest is
  `sha256:66e783f31cfe4aa67aec1d2bea20345248aadbdc1872e4850e07647f03e01119`
  (matching the local file).
- Because the version did not change, an already-installed `1.11` cannot OTA to
  this replacement; install it once with `adb install -r` (or from the release
  page). Later version bumps update normally.
- Known gap: the Quest 3S `q3s_*` DirtyFrag targets in the research tree are
  not bundled in V1.11. The device chooser was deferred so this release keeps
  the verified CVE-2026-98260 path only; it must not run the Q3S method on a
  Quest 3.
## 2026-12-07 — current 2.10 kernel + daemon/Magisk hardening (not hardware-verified)

The reported Quest 3S failure was on firmware `4183210021300610`, kernel
`5.10.252-g5f77d6a0d7d3`, which 1.24 refused with `KERNEL_MISMATCH`. The public
OTA was unpacked to `boot.img` → `kernel.img` → vmlinux; the three payload
addresses are identical to the earlier `6deb` image (see
`reference/payload-targets.md`). The Quest 3 build `53145330033300520` was
checked the same way and is identical to its `6deb` image. Both payloads now
accept both kernel releases; a different kernel is still refused before tracefs.

The reported 1.0 failure (`/data/adb` exists but is not writable, Magisk dies,
`root_backend=none`) had a separate cause: `session.sh` forced
`RB_SOCK=@rootbeer_daemon`, so the fallback daemon tried only the abstract
socket and exited when SELinux denied it. The rebuilt daemon treats `RB_SOCK`
as a preference and walks the writable filesystem sockets plus the abstract
socket; `session.sh` clears stale daemons/sockets, starts the daemon before
Magisk, retries the writable socket once, keeps a 30-minute detached guard, and
re-probes before declaring failure. `/data/adb` is write-tested; if it exists
but uid 0 cannot write it, the session mounts a private tmpfs over it for the
boot so Magisk can bootstrap (the original contents return on reboot).

Magisk bootstrap is now idempotent: it checks magiskd, tmpfs, DB, manager and
busybox, kills a stale daemon and repairs. A live magiskd alone is no longer
reported as root; the `su` probe must return 0, or the uid-0 daemon must answer.
The app's `RootOps` checks and uses the daemon through the ADB shell, and CPU
writes fall back to it, so a daemon-only boot is not reported as root while every
action then fails.

Verified on the attached Quest 3 (`eureka`, build `53145330026600520`, kernel
`5.10.252-g6deb404545b9`) with the final scripts and payload: the gate accepted
the device, `SESSION_DONE` was written, `payload_rc=0`, SELinux ended at
`enforce=0`, `magiskd=17705`, `root_backend=magisk`, the app UID's
`su -c 'id -u'` returned `0`, and `daemon_sock=/data/local/tmp/rootbeer_daemon.sock`
with the uid-0 spare alive. The first run exposed a real hang at the app-UID
`su` check (the unrenderable prompt); the session now seeds Rootbeer's own UID
as Allow before that check and uses `timeout -k`, and the rerun completed.

Build checks: both payloads compile; scripts pass `sh -n`; APK builds as
`versionCode 17` / `versionName 1.25`; 42 JVM tests pass; lint passes; APK assets
match the rebuilt binaries. **The 5f77 image (and the Quest 3S) still needs the
same on-device run**; only its symbols and gate are verified here. The fallback
daemon remains uid 0 with
`CAP_SETUID`/`CAP_SETGID` but no `CAP_DAC_OVERRIDE`; commands that require
writing a root-owned 0700 path can still fail. Magisk still requires SELinux
permissive; on an enforcing boot the session skips Magisk and uses the daemon.

## 2026-12-07 — field report: root on Quest 3 and 3S, stability and Frida

Field report from the group: root works on both Quest 3 and Quest 3S, but is
still unstable; it makes `frida-server` buggy; Magisk now bootstraps on some
units and not others.

### Root stability

Two failure modes explain the "works, then stops working" reports:

1. **`magiskd` death.** The runtime daemon can be killed by a zygote restart,
   an OOM kill or a Magisk upgrade. Nothing restarted it, so the app fell back
   to the daemon or reported no root.
2. **Stale `/system/bin` mirror.** A restarted `magiskd` runs from a new
   `magisk64` inode. The in-memory mirror still binds the old inode, so
   Magisk's `is_client()` rejects every app even though root `su` works. This
   is the failure the 1.11 notes already identified; it had no repair path
   after the session ended.

`session.sh` now starts `scripts/guard.sh` after a successful session. For 12
hours it restarts the daemon, restarts `magiskd` (permissive boots only, after
a 180 s bootstrap grace), rebuilds the mirror only while `magiskd` is alive, and
re-seeds newly installed apps as Deny so their first `su` cannot block on the
VR prompt. It writes no partition and never restarts zygote. The app also
refuses to launch a second exploit while a parked `timer` from a failed plant
is alive, because a second plant can turn the stale timer erase into live-memory
corruption and a panic.

### Frida

The app's Start used the adb shell (uid 2000), so the server could only attach
to debuggable apps and Stop could not signal it. A root backend is now required.
The app probes `CapEff` instead of assuming a backend: a read-only device check
during the audit of this change found both the uid-0 daemon and a
Magisk-launched `frida-server` on the attached Quest 3 with bit 19 set, so the
daemon is preferred for its no-prompt path, not because Magisk always loses the
capability. Start reports the real uid/capabilities/backend, Stop and Uninstall
go through the same backend, and the UI offers **Restart as root** for a
shell-owned or capability-limited server.

### Verification status

The Quest 3 was briefly reachable during the final audit. It was still running
the 1.26 build then; root was active through the daemon, a parked `timer` was
present, and a Magisk-launched `frida-server` reported uid 0 with
`CAP_SYS_PTRACE` and answered `frida-ps -U`. That evidence corrected the
earlier "Magisk su loses PTRACE" explanation above. Later the device came back
and 1.27 was installed over 1.26 (`versionCode 19`). A compressed 60-second
copy of `guard.sh` (bootstrap grace 0, interval 5 s) ran on the headset: it
logged `guard start`, reseeded policies, and exited after 60 s with no
`magiskd` health failure, no mirror rebuild and no daemon restart, so it left
the healthy backends alone. The old inline guard did not stop on SIGTERM; the
upgrade cleanup now uses SIGKILL, but that specific change and the full
12-hour guard were not exercised before ADB dropped again. The Frida
start/stop launcher was not exercised on hardware.

### Native root-tool compatibility (1.28)

- `session.sh` publishes `/data/local/tmp/su` as a symlink to the verified
  `/system/bin/su` when Magisk is the backend, and `guard.sh` recreates it if it
  is missing. Native root tools such as Quest Tools hard-code that path; without
  it they run the copy as their own app UID and fail on another app's private
  native library with `Permission denied`.
- Not hardware-verified: Quest Tools is closed-source and discontinued and was
  not run against this build. The scripts pass `sh -n`, the build and 55 JVM
  tests pass, and the link logic is covered by `PayloadLayoutTest`.

What was checked: both scripts pass `sh -n`, the APK builds, 55 JVM tests pass
(capability parsing and payload-layout checks), and lint passes. An audit
caught a path mismatch that would have made the supervisor a no-op
(`session.sh` looked for `rootbeer_guard.sh`, while the APK pushes `guard.sh`);
the path is fixed and covered by `PayloadLayoutTest`. On-device confirmation of
the full supervisor and the Frida launcher still needs a 3 and a 3S run.

## Release 1.2.3 (2026-12-08)

- Root-first navigation: fixed three-tab bottom bar (Root, Rooty, Superuser
  apps); the Root tab is the Lantern root screen with the wireless ADB
  connect / pair / disconnect controls inline. No automatic rail switch.
- Built on the 1.30 source (silent root/ADB OTA installer, versionCode
  downgrade checks, RELEASE_TAG tracking); display versionName 1.2.3,
  versionCode 24, tag 1.2.3, signed with the Rootbeer release key.
- Verified on Quest 3 2G0YC1ZF870PVN: installs over 1.2.2.2 and over the
  previous 1.2.3 build; UI shows Root/Rooty/Superuser with Wireless ADB on
  the first screen; updater logs latest=1.2.3 current=1.2.3 newer=false;
  root reports magiskd 8791, Permissive.
- Known OTA limitation: the 1.2.3 tag sorts below 1.12.2.2, so older installs
  are not offered it by the in-app updater; manual install required.
- APK: Rootbeer-1.2.3-release.apk, 71,643,405 bytes, SHA-256
  8140f56c07f5c4c15d86e4a1f575e3f726c897ee42ece8fd4696cd3ed1664cf4.
- The upstream 1.30 APK was debug-signed (CN=Android Debug) and could not
  install over release builds; its release was removed. The source was merged
  into this build.

## Release 1.2.4 (2026-12-08)

- Rebuilt from the 1.35 source on the 1.2.3 base: Magisk Doctor with 1-tap
  repair and a Zygisk toggle, Magisk Modules, the eight new root settings, the
  Rooty overhaul, Frida log tools, and silent root/ADB OTA installs.
- Fixes the 1.31/1.35 breakage: both published APKs were debug-signed
  (CN=Android Debug, cert f3523363...c2196a) and cannot install over a
  release-key build. 1.2.4 is signed with the release key again, so it updates
  in place over 1.2.3 and older release builds.
- OTA selection fixed. GitHub's /releases/latest is sticky and still returned
  1.12.2.2 after newer releases shipped, so the app kept offering an older
  build. The updater now scans the release list and uses the most recently
  published release that has an APK, and it refuses in-place downgrades (the
  old pm install -d path could replace a 26 build with the 1.12.2.2 build,
  versionCode 8).
- Root-tab shortcuts: the top-bar ROOTED/ADB chips and Home's root action open
  the Root tab instead of a sub-page; Rooty's Restart Magisk Manager checks the
  ADB exit code instead of always reporting success.
- Verified on Quest 3 2G0YC1ZF870PVN: installs in place over 1.2.3, display
  version 1.2.4, three tabs Root/Rooty/Superuser, the top-bar ROOTED chip
  returns to Root, the updater logs bestWithApk=1.2.3 with newer=false for
  1.2.4, and root reports magiskd 8791, Permissive.
- Not re-run this boot: the full exploit path and wireless-ADB re-pairing need
  a reboot; root was already live from an earlier session. The exploit path is
  unchanged from 1.2.3 apart from the 1.35 settings plumbed into session.sh.
- Known OTA limitation: the 1.2.4 tag sorts below 1.35 and 1.12.2.2, so 1.35
  and older installs are not offered it by the in-app updater; manual install
  required.
- APK: Rootbeer-1.2.4-release.apk, 71,791,005 bytes, SHA-256
  9f15633a591a2b086841fff12940f502baaa516162a3c0bb18970bce78a0c3f9.