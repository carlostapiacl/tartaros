//! Trust-handoff names created where Landlock cannot refuse them.
//!
//! Landlock grants a directory and everything below it. A writable root holds
//! directories whose subtree is granted whole, so the agent can create
//! `sub/.goose/recipe.yaml` or `sub/.opencode/plugin/x.ts`: a name no file
//! walk saw at launch, which a trusted tool outside the box later loads
//! (`docs/limits.md`, the nested-absent gap). macOS refuses these by pattern
//! (Seatbelt regexes); this module gives Linux the same patterns
//! ([`tartaros_core::HandoffMatcher`]).
//!
//! The seccomp filter sends the supervisor every syscall that makes a name:
//! `openat`/`open` only with `O_CREAT` (the flag is tested in the filter, so a
//! plain open never leaves the kernel), `creat`, `mkdir*`, `mknod*`,
//! `symlink*`, `link*` and `rename*`. `openat2` hides its flags in a struct the
//! filter cannot read; it answers ENOSYS and callers fall back to `openat`.
//!
//! For each one a reader thread reads the path from the agent's memory,
//! resolves its parent directory from the agent's own cwd, dirfd or root
//! (`/proc/<pid>/…`, so inside the agent's mount namespace and its read-only
//! binds), and checks the real path of the new name against the handoff
//! patterns. A protected name is refused (EACCES). Any other is created by an
//! executor thread that carries the run's own Landlock ruleset, so the kernel
//! applies the same grants and denies to the executor's call as it would have
//! to the agent's; an opened file reaches the agent with
//! `SECCOMP_IOCTL_NOTIF_ADDFD`. The syscall is never continued in the agent:
//! what was checked is what is created.
//!
//! The reader needs ptrace access to the agent (`/proc/<pid>/cwd`,
//! `process_vm_readv`); a Landlock domain would deny it that, which is why the
//! checked call runs on another thread. Neither holds capabilities.
//!
//! Not mediated: the owner of a created file is the supervisor's (the same
//! user unless the agent changed its fsuid), and a bind(2) of a unix socket
//! creates a name the guard does not see (a socket file cannot hold a config).

use std::collections::{HashMap, VecDeque};
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::{mpsc, Arc, Mutex};
use tartaros_core::HandoffMatcher;

const SYS_OPENAT2: i64 = 437;
const RENAME_EXCHANGE: u64 = 2;
const PROC_SUPER_MAGIC: i64 = 0x9fa0;
const MAX_SYMLINKS: usize = 40;
/// Threads that perform the checked calls. Two keep one blocked open from
/// stalling the run and let a parallel build create in parallel.
const EXECUTORS: usize = 2;

/// How the filter treats a syscall the guard is sent.
pub(crate) enum Trap {
    /// Always to the supervisor.
    Always(i64),
    /// To the supervisor only when the flags argument (by index) has `O_CREAT`.
    IfCreate(i64, u32),
    /// Answered ENOSYS in the filter.
    Enosys(i64),
}

pub(crate) fn traps() -> Vec<Trap> {
    use Trap::*;
    #[allow(unused_mut)]
    let mut v = vec![
        IfCreate(libc::SYS_openat, 2),
        Always(libc::SYS_mkdirat),
        Always(libc::SYS_mknodat),
        Always(libc::SYS_symlinkat),
        Always(libc::SYS_linkat),
        Always(libc::SYS_renameat2),
        Enosys(SYS_OPENAT2),
    ];
    #[cfg(target_arch = "x86_64")]
    v.extend([
        IfCreate(libc::SYS_open, 1),
        Always(libc::SYS_creat),
        Always(libc::SYS_mkdir),
        Always(libc::SYS_mknod),
        Always(libc::SYS_symlink),
        Always(libc::SYS_link),
        Always(libc::SYS_rename),
        Always(libc::SYS_renameat),
    ]);
    v
}

/// Is `nr` one the guard serves (and not the metadata notifier)?
pub(crate) fn serves(nr: i64) -> bool {
    traps().iter().any(|t| matches!(t, Trap::Always(n) | Trap::IfCreate(n, _) if *n == nr))
}

/// Whether the kernel has what the guard needs: user notification with
/// `SECCOMP_IOCTL_NOTIF_ADDFD` (Linux 5.9).
pub(crate) fn supported() -> bool {
    let mut u: libc::utsname = unsafe { std::mem::zeroed() };
    if unsafe { libc::uname(&mut u) } != 0 {
        return false;
    }
    let rel: Vec<u8> = u.release.iter().take_while(|c| **c != 0).map(|c| *c as u8).collect();
    let mut it = rel.split(|b| *b == b'.' || *b == b'-').map(|p| std::str::from_utf8(p).ok().and_then(|s| s.parse::<u32>().ok()));
    match (it.next().flatten(), it.next().flatten()) {
        (Some(a), Some(b)) => (a, b) >= (5, 9),
        _ => false,
    }
}

/// What the run hands the supervisor: the patterns, and a descriptor on the
/// Landlock ruleset the agent gets.
pub(crate) struct Setup {
    pub(crate) matcher: HandoffMatcher,
    pub(crate) ruleset: OwnedFd,
}

/// One checked call for an executor.
enum Exec {
    Open { parent: OwnedFd, name: CString, flags: i32, mode: u32, blocking: bool },
    /// Reopen an object reached through a magic link (`/proc/self/fd/1`,
    /// `/dev/stdout`): no name is made, Landlock decides the access.
    Reopen { obj: OwnedFd, flags: i32 },
    Mkdir { parent: OwnedFd, name: CString, mode: u32 },
    Mknod { parent: OwnedFd, name: CString, mode: u32, dev: u64 },
    Symlink { target: CString, parent: OwnedFd, name: CString },
    Link { obj: OwnedFd, parent: OwnedFd, name: CString },
    Rename { p1: OwnedFd, n1: CString, p2: OwnedFd, n2: CString, flags: u32 },
}

struct Job {
    id: u64,
    umask: u32,
    cloexec: bool,
    op: Exec,
}

/// The reader's side: patterns, the queue to the executors, and caches.
pub(crate) struct Guard {
    matcher: HandoffMatcher,
    jobs: mpsc::SyncSender<Job>,
    /// The run's root as the agent sees it (`/proc/<pid>/root`): every
    /// process of the run shares one mount namespace.
    root: Option<OwnedFd>,
    /// `/proc/<pid>/status` per process, for its umask.
    status: HashMap<u32, std::fs::File>,
}

impl Guard {
    /// Start the executors on `listener`; they restrict themselves with the
    /// run's ruleset before serving anything, and refuse every call if that
    /// fails (closed, never served unrestricted).
    pub(crate) fn start(setup: Setup, listener: Arc<OwnedFd>) -> Guard {
        let (tx, rx) = mpsc::sync_channel::<Job>(1024);
        let rx = Arc::new(Mutex::new(rx));
        let ruleset = Arc::new(setup.ruleset);
        for i in 0..EXECUTORS {
            let rx = rx.clone();
            let listener = listener.clone();
            let ruleset = ruleset.clone();
            let _ = std::thread::Builder::new().name(format!("tartaros-guard-{i}")).spawn(move || {
                let ok = restrict_this_thread(ruleset.as_raw_fd());
                drop(ruleset);
                loop {
                    let job = match rx.lock() {
                        Ok(r) => match r.recv() {
                            Ok(j) => j,
                            Err(_) => return, // the reader is gone
                        },
                        Err(_) => return,
                    };
                    if !ok {
                        reply(listener.as_raw_fd(), job.id, -libc::EACCES);
                        continue;
                    }
                    if matches!(job.op, Exec::Open { blocking: true, .. }) {
                        // A FIFO open waits for its other end, which may come
                        // through this guard: on a thread of its own (it
                        // inherits this one's Landlock domain).
                        let l = listener.clone();
                        let _ = std::thread::Builder::new().name("tartaros-guard-fifo".into()).spawn(move || run(job, l.as_raw_fd()));
                        continue;
                    }
                    run(job, listener.as_raw_fd());
                }
            });
        }
        Guard { matcher: setup.matcher, jobs: tx, root: None, status: HashMap::new() }
    }

    /// Serve one notification. `Some(error)` to answer now (0 never: a call
    /// that goes ahead is answered by its executor), `None` when queued.
    pub(crate) fn handle(&mut self, listener: RawFd, req: &libc::seccomp_notif) -> Option<i32> {
        match self.decide(listener, req) {
            Ok(job) => match self.jobs.send(job) {
                Ok(()) => None,
                Err(_) => Some(-libc::EACCES),
            },
            Err(e) => Some(-e),
        }
    }

    fn decide(&mut self, listener: RawFd, req: &libc::seccomp_notif) -> Result<Job, i32> {
        let a = req.data.args;
        let nr = req.data.nr as i64;
        let pid = req.pid;
        let fd = |x: u64| x as i32 as i64;
        let cwd = libc::AT_FDCWD as i64;
        let creat = (libc::O_CREAT | libc::O_WRONLY | libc::O_TRUNC) as u64;
        let op = match nr {
            n if n == libc::SYS_openat => self.open(pid, fd(a[0]), a[1], a[2] as i32, a[3] as u32)?,
            #[cfg(target_arch = "x86_64")]
            n if n == libc::SYS_open => self.open(pid, cwd, a[0], a[1] as i32, a[2] as u32)?,
            #[cfg(target_arch = "x86_64")]
            n if n == libc::SYS_creat => self.open(pid, cwd, a[0], creat as i32, a[1] as u32)?,
            n if n == libc::SYS_mkdirat => self.mkdir(pid, fd(a[0]), a[1], a[2] as u32)?,
            #[cfg(target_arch = "x86_64")]
            n if n == libc::SYS_mkdir => self.mkdir(pid, cwd, a[0], a[1] as u32)?,
            n if n == libc::SYS_mknodat => self.mknod(pid, fd(a[0]), a[1], a[2] as u32, a[3])?,
            #[cfg(target_arch = "x86_64")]
            n if n == libc::SYS_mknod => self.mknod(pid, cwd, a[0], a[1] as u32, a[2])?,
            n if n == libc::SYS_symlinkat => self.symlink(pid, a[0], fd(a[1]), a[2])?,
            #[cfg(target_arch = "x86_64")]
            n if n == libc::SYS_symlink => self.symlink(pid, a[0], cwd, a[1])?,
            n if n == libc::SYS_linkat => self.link(pid, fd(a[0]), a[1], fd(a[2]), a[3], a[4] as i32)?,
            #[cfg(target_arch = "x86_64")]
            n if n == libc::SYS_link => self.link(pid, cwd, a[0], cwd, a[1], 0)?,
            n if n == libc::SYS_renameat2 => self.rename(pid, fd(a[0]), a[1], fd(a[2]), a[3], a[4])?,
            #[cfg(target_arch = "x86_64")]
            n if n == libc::SYS_renameat => self.rename(pid, fd(a[0]), a[1], fd(a[2]), a[3], 0)?,
            #[cfg(target_arch = "x86_64")]
            n if n == libc::SYS_rename => self.rename(pid, cwd, a[0], cwd, a[1], 0)?,
            _ => return Err(libc::ENOSYS),
        };
        let _ = creat;
        let (umask, cloexec) = match &op {
            Exec::Open { flags, .. } | Exec::Reopen { flags, .. } => (self.umask(pid)?, flags & libc::O_CLOEXEC != 0),
            Exec::Mkdir { .. } | Exec::Mknod { .. } => (self.umask(pid)?, false),
            _ => (0, false),
        };
        // The pid could have been reused while we read its memory and its /proc.
        let mut id = req.id;
        if unsafe { libc::ioctl(listener, libc::SECCOMP_IOCTL_NOTIF_ID_VALID, &mut id) } != 0 {
            return Err(libc::ENOENT);
        }
        Ok(Job { id: req.id, umask, cloexec, op })
    }

    fn open(&mut self, pid: u32, dirfd: i64, ptr: u64, flags: i32, mode: u32) -> Result<Exec, i32> {
        let path = read_path(pid, ptr)?;
        let mut place = self.place(pid, Start::Dirfd(dirfd), path.as_bytes())?;
        let follow = flags & libc::O_NOFOLLOW == 0 && flags & (libc::O_CREAT | libc::O_EXCL) != (libc::O_CREAT | libc::O_EXCL);
        let mut blocking = false;
        // The last component, as the kernel would take it: a symlink there is
        // followed (to wherever it points, which is the name then made).
        for _ in 0..MAX_SYMLINKS {
            let st = match fstatat(&place.parent, &place.name) {
                Ok(st) => st,
                Err(_) => break, // absent: the name is made here
            };
            let kind = st.st_mode & libc::S_IFMT;
            if kind == libc::S_IFLNK && follow {
                if is_procfs(&place.parent) {
                    // `/proc/<pid>/fd/1` and friends: a magic link to an object.
                    let obj = openat(&place.parent, &place.name, libc::O_PATH | libc::O_CLOEXEC)?;
                    return Ok(Exec::Reopen { obj, flags });
                }
                let target = readlinkat(&place.parent, &place.name)?;
                let start = Start::Fd(place.parent);
                place = self.place(pid, start, &target)?;
                continue;
            }
            blocking = kind == libc::S_IFIFO && flags & libc::O_NONBLOCK == 0;
            break;
        }
        if self.matcher.protected(&place.real) {
            return Err(libc::EACCES);
        }
        // Resolved above; a symlink put there since is refused, not followed.
        let flags = flags | libc::O_NOFOLLOW;
        Ok(Exec::Open { parent: place.parent, name: place.name, flags, mode, blocking })
    }

    fn mkdir(&mut self, pid: u32, dirfd: i64, ptr: u64, mode: u32) -> Result<Exec, i32> {
        let place = self.place(pid, Start::Dirfd(dirfd), read_path(pid, ptr)?.as_bytes())?;
        // A directory may be made at an ancestor's name (`.claude`, `.git`): it
        // is empty, and what goes in it is checked name by name.
        if self.matcher.protected(&place.real) {
            return Err(libc::EACCES);
        }
        Ok(Exec::Mkdir { parent: place.parent, name: place.name, mode })
    }

    fn mknod(&mut self, pid: u32, dirfd: i64, ptr: u64, mode: u32, dev: u64) -> Result<Exec, i32> {
        let place = self.place(pid, Start::Dirfd(dirfd), read_path(pid, ptr)?.as_bytes())?;
        if self.matcher.protected(&place.real) {
            return Err(libc::EACCES);
        }
        Ok(Exec::Mknod { parent: place.parent, name: place.name, mode, dev })
    }

    fn symlink(&mut self, pid: u32, target: u64, dirfd: i64, ptr: u64) -> Result<Exec, i32> {
        let target = read_path(pid, target)?;
        let place = self.place(pid, Start::Dirfd(dirfd), read_path(pid, ptr)?.as_bytes())?;
        // Also at an ancestor's name: `.claude -> decoy/` would hand a trusted
        // tool the decoy's settings.json (macOS refuses the same).
        if self.matcher.protected(&place.real) || self.matcher.holds_protected(&place.real) {
            return Err(libc::EACCES);
        }
        Ok(Exec::Symlink { target, parent: place.parent, name: place.name })
    }

    fn link(&mut self, pid: u32, olddirfd: i64, oldptr: u64, newdirfd: i64, newptr: u64, flags: i32) -> Result<Exec, i32> {
        let old = read_path(pid, oldptr)?;
        let obj = if old.as_bytes().is_empty() {
            if flags & libc::AT_EMPTY_PATH == 0 {
                return Err(libc::ENOENT);
            }
            if olddirfd == libc::AT_FDCWD as i64 {
                open_proc(&format!("/proc/{pid}/cwd"))?
            } else if olddirfd >= 0 {
                open_proc(&format!("/proc/{pid}/fd/{olddirfd}"))?
            } else {
                return Err(libc::EBADF);
            }
        } else {
            let p = self.place(pid, Start::Dirfd(olddirfd), old.as_bytes())?;
            let nofollow = if flags & libc::AT_SYMLINK_FOLLOW != 0 { 0 } else { libc::O_NOFOLLOW };
            openat(&p.parent, &p.name, libc::O_PATH | libc::O_CLOEXEC | nofollow)?
        };
        let place = self.place(pid, Start::Dirfd(newdirfd), read_path(pid, newptr)?.as_bytes())?;
        if self.matcher.protected(&place.real) {
            return Err(libc::EACCES);
        }
        Ok(Exec::Link { obj, parent: place.parent, name: place.name })
    }

    fn rename(&mut self, pid: u32, d1: i64, ptr1: u64, d2: i64, ptr2: u64, flags: u64) -> Result<Exec, i32> {
        let a = self.place(pid, Start::Dirfd(d1), read_path(pid, ptr1)?.as_bytes())?;
        let b = self.place(pid, Start::Dirfd(d2), read_path(pid, ptr2)?.as_bytes())?;
        // What lands at `to` is `from`: refused onto a handoff name, and onto an
        // ancestor's name unless it is a plain file (a directory or a symlink
        // would bring its contents along unchecked).
        let refused = |to: &Place, from: &Place| -> bool {
            if self.matcher.protected(&to.real) {
                return true;
            }
            if self.matcher.holds_protected(&to.real) {
                return fstatat(&from.parent, &from.name).map_or(true, |st| st.st_mode & libc::S_IFMT != libc::S_IFREG);
            }
            false
        };
        if refused(&b, &a) || (flags & RENAME_EXCHANGE != 0 && refused(&a, &b)) {
            return Err(libc::EACCES);
        }
        // The executor is in the supervisor's mount namespace, where the
        // agent's read-only binds (a `--write-deny` dir) are not mount points:
        // the kernel would not refuse moving one there. Refuse it here, as the
        // agent's own rename would have been (EBUSY).
        if mount_point(&a)? || mount_point(&b)? {
            return Err(libc::EBUSY);
        }
        Ok(Exec::Rename { p1: a.parent, n1: a.name, p2: b.parent, n2: b.name, flags: flags as u32 })
    }

    fn umask(&mut self, pid: u32) -> Result<u32, i32> {
        use std::os::unix::fs::FileExt;
        for _ in 0..2 {
            let f = match self.status.get(&pid) {
                Some(f) => f,
                None => {
                    let f = std::fs::File::open(format!("/proc/{pid}/status")).map_err(|_| libc::EACCES)?;
                    if self.status.len() > 4096 {
                        self.status.clear();
                    }
                    self.status.entry(pid).or_insert(f)
                }
            };
            let mut buf = [0u8; 512];
            match f.read_at(&mut buf, 0) {
                Ok(n) if n > 0 => {
                    let s = &buf[..n];
                    let i = s.windows(6).position(|w| w == b"Umask:").ok_or(libc::EACCES)?;
                    let v = s[i + 6..].iter().skip_while(|c| c.is_ascii_whitespace()).take_while(|c| c.is_ascii_digit()).fold(0u32, |acc, c| acc * 8 + (c - b'0') as u32);
                    return Ok(v);
                }
                // A process that has exited since (its pid maybe reused): open again.
                _ => {
                    self.status.remove(&pid);
                }
            }
        }
        Err(libc::EACCES)
    }

    /// The directory a path's last component is made in, as the kernel would
    /// resolve it for the agent, and the real path of the new name.
    fn place(&mut self, pid: u32, start: Start, path: &[u8]) -> Result<Place, i32> {
        if path.is_empty() {
            return Err(libc::ENOENT);
        }
        let trimmed_len = path.iter().rposition(|b| *b != b'/').map_or(0, |i| i + 1);
        if trimmed_len == 0 {
            return Err(libc::EEXIST); // "/": it exists
        }
        let trimmed = &path[..trimmed_len];
        let (dir, last) = match trimmed.iter().rposition(|b| *b == b'/') {
            Some(i) => (Some(&trimmed[..i]), &trimmed[i + 1..]),
            None => (None, trimmed),
        };
        let base: OwnedFd = if path[0] == b'/' {
            self.root(pid)?
        } else {
            match start {
                Start::Fd(f) => f,
                Start::Dirfd(d) if d == libc::AT_FDCWD as i64 => open_proc(&format!("/proc/{pid}/cwd"))?,
                Start::Dirfd(d) if d >= 0 => open_proc(&format!("/proc/{pid}/fd/{d}"))?,
                Start::Dirfd(_) => return Err(libc::EBADF),
            }
        };
        let rel = dir.map(|d| {
            let s = d.iter().position(|b| *b != b'/').unwrap_or(d.len());
            &d[s..]
        });
        let parent = match rel {
            None | Some(b"") => base,
            Some(d) => self.open_dir(pid, base, d)?,
        };
        let mut real = std::fs::read_link(format!("/proc/self/fd/{}", parent.as_raw_fd()))
            .map(|p| std::os::unix::ffi::OsStrExt::as_bytes(p.as_os_str()).to_vec())
            .map_err(|_| libc::EACCES)?;
        if real.first() != Some(&b'/') {
            return Err(libc::EACCES);
        }
        if real != b"/" {
            real.push(b'/');
        }
        real.extend_from_slice(last);
        // The name with its trailing slashes: `open("a/", O_CREAT)` must fail
        // as it would have (EISDIR), and `mkdir("a/")` still work.
        let name = CString::new(&path[trimmed.len() - last.len()..]).map_err(|_| libc::EINVAL)?;
        Ok(Place { parent, name, real })
    }

    fn root(&mut self, pid: u32) -> Result<OwnedFd, i32> {
        if self.root.is_none() {
            self.root = Some(open_proc(&format!("/proc/{pid}/root"))?);
        }
        let r = self.root.as_ref().expect("set above");
        r.try_clone().map_err(|_| libc::EMFILE)
    }

    /// Open the directory `dir` from `base`: one `openat2` that refuses any
    /// symlink (the common case), else a walk that follows them as the kernel
    /// would for the agent: an absolute target from the agent's root, and
    /// `/proc/self` as the agent itself.
    fn open_dir(&mut self, pid: u32, base: OwnedFd, dir: &[u8]) -> Result<OwnedFd, i32> {
        let c = CString::new(dir).map_err(|_| libc::EINVAL)?;
        #[repr(C)]
        struct OpenHow {
            flags: u64,
            mode: u64,
            resolve: u64,
        }
        const RESOLVE_NO_SYMLINKS: u64 = 0x04;
        let how = OpenHow { flags: (libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64, mode: 0, resolve: RESOLVE_NO_SYMLINKS };
        let fd = unsafe { libc::syscall(SYS_OPENAT2, base.as_raw_fd(), c.as_ptr(), &how as *const OpenHow, std::mem::size_of::<OpenHow>()) };
        if fd >= 0 {
            return Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) });
        }
        match errno() {
            libc::ELOOP | libc::ENOSYS | libc::EXDEV => self.walk(pid, base, dir),
            e => Err(e),
        }
    }

    fn walk(&mut self, pid: u32, base: OwnedFd, dir: &[u8]) -> Result<OwnedFd, i32> {
        let mut todo: VecDeque<Vec<u8>> = components(dir).collect();
        let mut cur = base;
        let mut links = 0;
        while let Some(c) = todo.pop_front() {
            if c == b"." {
                continue;
            }
            let name = CString::new(c.clone()).map_err(|_| libc::EINVAL)?;
            let next = openat(&cur, &name, libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC)?;
            let st = fstat(&next)?;
            if st.st_mode & libc::S_IFMT != libc::S_IFLNK {
                cur = next;
                continue;
            }
            links += 1;
            if links > MAX_SYMLINKS {
                return Err(libc::ELOOP);
            }
            if is_procfs(&cur) {
                cur = match c.as_slice() {
                    b"self" => open_proc(&format!("/proc/{pid}"))?,
                    b"thread-self" => open_proc(&format!("/proc/{pid}/task/{pid}"))?,
                    _ => openat(&cur, &name, libc::O_PATH | libc::O_CLOEXEC)?, // a magic link
                };
                continue;
            }
            let target = readlinkat(&cur, &name)?;
            if target.first() == Some(&b'/') {
                cur = self.root(pid)?;
            }
            for (i, t) in components(&target).enumerate() {
                todo.insert(i, t);
            }
        }
        if fstat(&cur)?.st_mode & libc::S_IFMT != libc::S_IFDIR {
            return Err(libc::ENOTDIR);
        }
        Ok(cur)
    }
}

enum Start {
    Dirfd(i64),
    Fd(OwnedFd),
}

struct Place {
    parent: OwnedFd,
    name: CString,
    real: Vec<u8>,
}

/// Is the entry a mount point in the agent's view? Looked up through the
/// agent's own mounts (the parent came from its cwd, dirfd or root), the
/// entry is on another mount than its directory.
fn mount_point(p: &Place) -> Result<bool, i32> {
    fn mnt_id(dir: RawFd, name: &CString, flags: i32) -> Option<u64> {
        let mut st: libc::statx = unsafe { std::mem::zeroed() };
        let r = unsafe { libc::statx(dir, name.as_ptr(), flags | libc::AT_SYMLINK_NOFOLLOW, libc::STATX_MNT_ID, &mut st) };
        (r == 0 && st.stx_mask & libc::STATX_MNT_ID != 0).then_some(st.stx_mnt_id)
    }
    let Some(dir) = mnt_id(p.parent.as_raw_fd(), &CString::default(), libc::AT_EMPTY_PATH) else { return Err(libc::EACCES) };
    Ok(match mnt_id(p.parent.as_raw_fd(), &p.name, 0) {
        Some(entry) => entry != dir,
        None => false, // absent: nothing mounted there
    })
}

fn components(p: &[u8]) -> impl Iterator<Item = Vec<u8>> + '_ {
    p.split(|b| *b == b'/').filter(|c| !c.is_empty()).map(<[u8]>::to_vec)
}

/// In an executor: perform the call and answer the agent.
fn run(job: Job, listener: RawFd) {
    unsafe { libc::umask(job.umask as libc::mode_t) };
    let r: Result<Option<OwnedFd>, i32> = unsafe {
        match &job.op {
            Exec::Open { parent, name, flags, mode, .. } => {
                let fd = libc::openat(parent.as_raw_fd(), name.as_ptr(), flags | libc::O_CLOEXEC, *mode as libc::c_uint);
                if fd < 0 { Err(errno()) } else { Ok(Some(OwnedFd::from_raw_fd(fd))) }
            }
            Exec::Reopen { obj, flags } => {
                let p = CString::new(format!("/proc/self/fd/{}", obj.as_raw_fd())).expect("no NUL");
                let fd = libc::open(p.as_ptr(), flags | libc::O_CLOEXEC, 0);
                if fd < 0 { Err(errno()) } else { Ok(Some(OwnedFd::from_raw_fd(fd))) }
            }
            Exec::Mkdir { parent, name, mode } => ok(libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), *mode as libc::mode_t)),
            Exec::Mknod { parent, name, mode, dev } => ok(libc::mknodat(parent.as_raw_fd(), name.as_ptr(), *mode as libc::mode_t, *dev as libc::dev_t)),
            Exec::Symlink { target, parent, name } => ok(libc::symlinkat(target.as_ptr(), parent.as_raw_fd(), name.as_ptr())),
            Exec::Link { obj, parent, name } => {
                let p = CString::new(format!("/proc/self/fd/{}", obj.as_raw_fd())).expect("no NUL");
                ok(libc::linkat(libc::AT_FDCWD, p.as_ptr(), parent.as_raw_fd(), name.as_ptr(), libc::AT_SYMLINK_FOLLOW))
            }
            Exec::Rename { p1, n1, p2, n2, flags } => ok(libc::syscall(
                libc::SYS_renameat2,
                p1.as_raw_fd(),
                n1.as_ptr(),
                p2.as_raw_fd(),
                n2.as_ptr(),
                *flags,
            ) as i32),
        }
    };
    match r {
        Ok(Some(fd)) => add_fd(listener, job.id, fd, job.cloexec),
        Ok(None) => reply(listener, job.id, 0),
        Err(e) => reply(listener, job.id, -e),
    }
}

fn ok(r: i32) -> Result<Option<OwnedFd>, i32> {
    if r < 0 { Err(errno()) } else { Ok(None) }
}

fn reply(listener: RawFd, id: u64, error: i32) {
    let mut resp = libc::seccomp_notif_resp { id, val: 0, error, flags: 0 };
    unsafe { libc::ioctl(listener, libc::SECCOMP_IOCTL_NOTIF_SEND, &mut resp) };
}

#[repr(C)]
struct NotifAddfd {
    id: u64,
    flags: u32,
    srcfd: u32,
    newfd: u32,
    newfd_flags: u32,
}
/// `_IOW('!', 3, struct seccomp_notif_addfd)`.
const SECCOMP_IOCTL_NOTIF_ADDFD: libc::c_ulong = 0x4018_2103;
const SECCOMP_ADDFD_FLAG_SEND: u32 = 1 << 1;

/// Put `fd` in the agent and answer with its number: in one call
/// (`SECCOMP_ADDFD_FLAG_SEND`, Linux 5.14), else add then answer.
fn add_fd(listener: RawFd, id: u64, fd: OwnedFd, cloexec: bool) {
    let newfd_flags = if cloexec { libc::O_CLOEXEC as u32 } else { 0 };
    let mut a = NotifAddfd { id, flags: SECCOMP_ADDFD_FLAG_SEND, srcfd: fd.as_raw_fd() as u32, newfd: 0, newfd_flags };
    let r = unsafe { libc::ioctl(listener, SECCOMP_IOCTL_NOTIF_ADDFD as _, &mut a) };
    if r >= 0 {
        return;
    }
    if errno() != libc::EINVAL {
        return; // the caller is gone (ENOENT)
    }
    a.flags = 0;
    let n = unsafe { libc::ioctl(listener, SECCOMP_IOCTL_NOTIF_ADDFD as _, &mut a) };
    if n < 0 {
        reply(listener, id, -errno());
        return;
    }
    let mut resp = libc::seccomp_notif_resp { id, val: n as i64, error: 0, flags: 0 };
    unsafe { libc::ioctl(listener, libc::SECCOMP_IOCTL_NOTIF_SEND, &mut resp) };
}

/// In an executor thread, before it serves: its own fs context (for the
/// agent's umask), no capabilities, no_new_privs, and the run's Landlock
/// ruleset. All per thread: the rest of the supervisor is untouched.
fn restrict_this_thread(ruleset: RawFd) -> bool {
    unsafe {
        if libc::unshare(libc::CLONE_FS) != 0 {
            return false;
        }
        crate::metanotify::drop_thread_capabilities();
        if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            return false;
        }
        libc::syscall(libc::SYS_landlock_restrict_self, ruleset, 0) == 0
    }
}

fn read_path(pid: u32, addr: u64) -> Result<CString, i32> {
    if addr == 0 {
        return Err(libc::EFAULT);
    }
    let max = libc::PATH_MAX as usize;
    let mut out: Vec<u8> = Vec::with_capacity(128);
    let mut at = addr;
    let mut buf = [0u8; 4096];
    loop {
        // Never across a page boundary: the next page may be unmapped.
        let want = (4096 - (at as usize & 4095)).min(max + 1 - out.len());
        let local = libc::iovec { iov_base: buf.as_mut_ptr() as *mut libc::c_void, iov_len: want };
        let remote = libc::iovec { iov_base: at as *mut libc::c_void, iov_len: want };
        let n = unsafe { libc::process_vm_readv(pid as libc::pid_t, &local, 1, &remote, 1, 0) };
        if n <= 0 {
            return Err(libc::EFAULT);
        }
        let got = &buf[..n as usize];
        if let Some(z) = got.iter().position(|b| *b == 0) {
            out.extend_from_slice(&got[..z]);
            return CString::new(out).map_err(|_| libc::EINVAL);
        }
        out.extend_from_slice(got);
        if out.len() > max {
            return Err(libc::ENAMETOOLONG);
        }
        at += n as u64;
    }
}

fn open_proc(p: &str) -> Result<OwnedFd, i32> {
    let c = CString::new(p).map_err(|_| libc::EINVAL)?;
    let fd = unsafe { libc::open(c.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if fd < 0 {
        // Not ours to see (gone, or no ptrace access): closed.
        return Err(match errno() {
            libc::ENOENT => libc::ENOENT,
            libc::EBADF => libc::EBADF,
            _ => libc::EACCES,
        });
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn openat(dir: &OwnedFd, name: &CString, flags: i32) -> Result<OwnedFd, i32> {
    let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags) };
    if fd < 0 {
        return Err(errno());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn fstat(fd: &OwnedFd) -> Result<libc::stat, i32> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(fd.as_raw_fd(), &mut st) } != 0 {
        return Err(errno());
    }
    Ok(st)
}

fn fstatat(dir: &OwnedFd, name: &CString) -> Result<libc::stat, i32> {
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstatat(dir.as_raw_fd(), name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
        return Err(errno());
    }
    Ok(st)
}

fn readlinkat(dir: &OwnedFd, name: &CString) -> Result<Vec<u8>, i32> {
    let mut buf = vec![0u8; libc::PATH_MAX as usize];
    let n = unsafe { libc::readlinkat(dir.as_raw_fd(), name.as_ptr(), buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
    if n < 0 {
        return Err(errno());
    }
    buf.truncate(n as usize);
    Ok(buf)
}

fn is_procfs(fd: &OwnedFd) -> bool {
    let mut s: libc::statfs = unsafe { std::mem::zeroed() };
    unsafe { libc::fstatfs(fd.as_raw_fd(), &mut s) == 0 && s.f_type as i64 == PROC_SUPER_MAGIC }
}

fn errno() -> i32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)
}
