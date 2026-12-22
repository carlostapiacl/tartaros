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
//! The seccomp filter sends the supervisor every syscall that makes a name or
//! writes through one: `openat`/`open` only with `O_CREAT`, `O_TRUNC`,
//! `O_WRONLY` or `O_RDWR` (the flags are tested in the filter, so an open for
//! reading never leaves the kernel), `creat`, `truncate`, `mkdir*`, `mknod*`,
//! `symlink*`, `link*` and `rename*`. `openat2` hides its flags in a struct the
//! filter cannot read; it answers ENOSYS and callers fall back to `openat`.
//!
//! A repository the agent creates during the run (`git init`, `git clone`) is
//! the one place a protected name may come to exist: the guard records each
//! `.git` directory it makes, lets `hooks/` be made in one with only `*.sample`
//! files in it (git never runs those), and lets `config` in only the way git
//! writes it, a lock file renamed onto it, when its text passes
//! [`tartaros_core::check_created_repo_config`]. The guard then writes what it
//! checked into a new file of its own, so no descriptor the agent holds reaches
//! the config, and every later open of it for writing is refused by name. A
//! `.git` may only be made as a directory: a `.git` file (`gitdir: <path>`)
//! would point a trusted git at a config and hooks no pattern names.
//!
//! One thread, the guard, takes each of them. It reads the path from the
//! agent's memory, resolves the parent directory from the agent's own cwd,
//! dirfd or root (inside the agent's mount namespace and its read-only binds),
//! and checks the real path of the new name against the handoff patterns. A
//! protected name is refused (EACCES). Any other the guard makes itself: the
//! thread carries the run's own Landlock ruleset, so the kernel applies the
//! same grants and denies to its call as to the agent's. An opened file
//! reaches the agent with `SECCOMP_IOCTL_NOTIF_ADDFD`. The syscall is never
//! continued in the agent: what was checked is what is made.
//!
//! A Landlock domain cannot reach a process outside it through /proc, so what
//! needs that (a process's memory, cwd, dirfd, root and umask) is opened by the
//! supervisor's unrestricted thread, once per process, and kept by the guard
//! until the process changes it (`umask`, `chdir`, `fchdir` and `execve` are
//! seen and continued, which is safe: nothing is decided on their arguments).
//! What is kept of a process is up to four descriptors: the guard raises
//! tartaros's RLIMIT_NOFILE soft limit to the hard one when it starts (after
//! the agent's limits are set), keeps at most a quarter of what is left after
//! a reserve, and drops what it kept of exited processes. A call it cannot
//! serve for want of descriptors is refused (ENFILE) and said on tartaros's
//! stderr as that, not as a policy denial.
//! A call costs the agent two wake-ups, there and back. Neither thread holds
//! capabilities.
//!
//! Not mediated: the owner of a created file is the supervisor's (the same
//! user unless the agent changed its fsuid), and a bind(2) of a unix socket
//! creates a name the guard does not see (a socket file cannot hold a config).

use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::{mpsc, Arc};
use tartaros_core::HandoffMatcher;
use crate::guardstats::Outcome;

const SYS_OPENAT2: i64 = 437;
/// `renameat` on aarch64: in the generic table (38, LP64 only) and what glibc's
/// `rename` and `renameat` call there, but not named by the libc crate.
#[cfg(target_arch = "aarch64")]
const SYS_RENAMEAT_AARCH64: i64 = 38;
const RENAME_EXCHANGE: u64 = 2;
const PROC_SUPER_MAGIC: i64 = 0x9fa0;
const MAX_SYMLINKS: usize = 40;

/// How the filter treats a syscall the guard is sent.
pub(crate) enum Trap {
    /// Always to the supervisor.
    Always(i64),
    /// To the supervisor only when the flags argument (by index) has one of
    /// [`WRITE_FLAGS`].
    IfWrite(i64, u32),
    /// Answered ENOSYS in the filter.
    Enosys(i64),
    /// Seen, then continued: what it changes invalidates what the guard keeps.
    Observe(i64),
}

/// Open flags that make a name or write through one: such an open goes to
/// the guard, any other open never leaves the kernel.
pub(crate) const WRITE_FLAGS: u32 = (libc::O_CREAT | libc::O_TRUNC | libc::O_WRONLY | libc::O_RDWR) as u32;

pub(crate) fn traps() -> Vec<Trap> {
    use Trap::*;
    #[allow(unused_mut)]
    let mut v = vec![
        IfWrite(libc::SYS_openat, 2),
        Always(libc::SYS_truncate),
        Always(libc::SYS_mkdirat),
        Always(libc::SYS_mknodat),
        Always(libc::SYS_symlinkat),
        Always(libc::SYS_linkat),
        Always(libc::SYS_renameat2),
        Enosys(SYS_OPENAT2),
        Observe(libc::SYS_umask),
        Observe(libc::SYS_chdir),
        Observe(libc::SYS_fchdir),
        Observe(libc::SYS_execve),
        Observe(libc::SYS_execveat),
    ];
    #[cfg(target_arch = "aarch64")]
    v.push(Always(SYS_RENAMEAT_AARCH64));
    #[cfg(target_arch = "x86_64")]
    v.extend([
        IfWrite(libc::SYS_open, 1),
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
fn serves(nr: i64) -> bool {
    traps().iter().any(|t| matches!(t, Trap::Always(n) | Trap::IfWrite(n, _) | Trap::Observe(n) if *n == nr))
}

fn observed(nr: i64) -> bool {
    traps().iter().any(|t| matches!(t, Trap::Observe(n) if *n == nr))
}

/// Whether this host can run the guard (see `host_blocker`).
pub(crate) fn supported() -> bool {
    host_blocker().is_none()
}

/// Why this host cannot run the guard, if it cannot: a kernel without
/// `SECCOMP_IOCTL_NOTIF_ADDFD` (Linux < 5.9), or a thread that may not take its
/// own fs context (`unshare(CLONE_FS)`), which the executors need for the agent's
/// umask. Docker's default seccomp profile refuses that `unshare`; without this
/// check every name the agent made was refused. Probed once.
pub(crate) fn host_blocker() -> Option<&'static str> {
    static BLOCKER: std::sync::OnceLock<Option<&'static str>> = std::sync::OnceLock::new();
    *BLOCKER.get_or_init(|| {
        if !kernel_has_addfd() {
            return Some("the guard needs Linux >= 5.9");
        }
        let fs_ok = std::thread::spawn(|| unsafe { libc::unshare(libc::CLONE_FS) == 0 }).join().unwrap_or(false);
        if !fs_ok {
            return Some("this host refuses unshare(CLONE_FS) to a thread, e.g. Docker's default seccomp profile");
        }
        None
    })
}

fn kernel_has_addfd() -> bool {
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
    /// What the guard did, counted for `TARTAROS_GUARD_STATS` (guardstats.rs).
    pub(crate) stats: Arc<crate::guardstats::Stats>,
}

/// What the guard asks the supervisor's unrestricted thread for.
pub(crate) enum Ask {
    /// A metadata call (metanotify.rs): served and answered there.
    Meta(libc::seccomp_notif),
    /// What the guard keeps of a process.
    Process(u32, mpsc::Sender<Result<Process, i32>>),
    /// An `O_PATH` descriptor on a /proc path (a dirfd, `/proc/<pid>`).
    Open(String, mpsc::Sender<Result<OwnedFd, i32>>),
}

/// A process as the guard needs it, opened by the unrestricted thread.
pub(crate) struct Process {
    /// To tell this process from a later one given the same pid (none on a
    /// kernel that cannot open one for a thread: then nothing is kept).
    pidfd: Option<OwnedFd>,
    /// Its memory, for the paths its pointers name.
    mem: std::fs::File,
    /// Its cwd and the cwd's real path, when it has one (not deleted).
    cwd: Option<(OwnedFd, Vec<u8>)>,
    umask: u32,
    /// Its root, as it sees it (its mount namespace).
    root: OwnedFd,
}

/// In the unrestricted thread: open what the guard keeps of `pid`.
pub(crate) fn process(pid: u32) -> Result<Process, i32> {
    // The notification names a thread: PIDFD_THREAD (Linux 6.9) takes one, an
    // older kernel only a thread-group leader.
    const PIDFD_THREAD: libc::c_int = libc::O_EXCL;
    let mut fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, PIDFD_THREAD) };
    if fd < 0 {
        fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0) };
    }
    // Everything below is read after the pidfd: what belongs to an earlier
    // process at this pid cannot be filed under the new one.
    if fd < 0 && out_of_fds(errno()) {
        return Err(errno());
    }
    let pidfd = (fd >= 0).then(|| unsafe { OwnedFd::from_raw_fd(fd as RawFd) });
    let closed = |e: std::io::Error| e.raw_os_error().filter(|e| out_of_fds(*e)).unwrap_or(libc::EACCES);
    let mem = std::fs::File::open(format!("/proc/{pid}/mem")).map_err(closed)?;
    let status = std::fs::read(format!("/proc/{pid}/status")).map_err(closed)?;
    let i = status.windows(6).position(|w| w == b"Umask:").ok_or(libc::EACCES)?;
    let umask = status[i + 6..].iter().skip_while(|c| c.is_ascii_whitespace()).take_while(|c| c.is_ascii_digit()).fold(0u32, |a, c| a * 8 + (c - b'0') as u32);
    let cwd = open_proc(&format!("/proc/{pid}/cwd")).ok().and_then(|fd| {
        let real = std::fs::read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())).ok()?;
        let real = std::os::unix::ffi::OsStrExt::as_bytes(real.as_os_str()).to_vec();
        (real.first() == Some(&b'/') && !real.ends_with(b" (deleted)")).then_some((fd, real))
    });
    let root = open_proc(&format!("/proc/{pid}/root"))?;
    Ok(Process { pidfd, mem, cwd, umask, root })
}

/// Start the guard thread on `listener`. It restricts itself with the run's
/// ruleset before it serves anything, and refuses every call if that fails
/// (closed, never served unrestricted). It sends `ask` what it needs opened,
/// and the metadata calls; dropping `ask` when the run is over ends the
/// unrestricted thread too.
pub(crate) fn start(setup: Setup, listener: Arc<OwnedFd>, ask: mpsc::Sender<Ask>) {
    let _ = std::thread::Builder::new().name("tartaros-guard".into()).spawn(move || {
        // The agent's own limits were set in its pre_exec, before it sent the
        // listener this thread serves: raising tartaros's soft limit now does
        // not reach it.
        let nofile = raise_nofile();
        let restricted = restrict_this_thread(setup.ruleset.as_raw_fd());
        drop(setup.ruleset);
        let stats = setup.stats;
        stats.nofile(nofile);
        // Said finished however this thread ends.
        struct Finish(Arc<crate::guardstats::Stats>);
        impl Drop for Finish {
            fn drop(&mut self) {
                self.0.finish();
            }
        }
        let _finish = Finish(stats.clone());
        let cap = cache_cap(nofile);
        let mut g = Guard {
            matcher: setup.matcher,
            ask,
            procs: HashMap::new(),
            cap,
            sweep_at: SWEEP_MIN.min(cap),
            nofile,
            fd: listener.as_raw_fd(),
            git_dirs: HashSet::new(),
            hook_dirs: HashSet::new(),
        };
        loop {
            let mut pfd = libc::pollfd { fd: g.fd, events: libc::POLLIN, revents: 0 };
            if unsafe { libc::poll(&mut pfd, 1, -1) } < 0 {
                if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return;
            }
            if pfd.revents & libc::POLLIN == 0 {
                return; // POLLHUP: no process of the run is left
            }
            let mut req: libc::seccomp_notif = unsafe { std::mem::zeroed() };
            if unsafe { libc::ioctl(g.fd, libc::SECCOMP_IOCTL_NOTIF_RECV, &mut req) } != 0 {
                continue; // the caller died before we read it (ENOENT), or EINTR
            }
            let nr = req.data.nr as i64;
            if !serves(nr) {
                stats.metadata();
                let _ = g.ask.send(Ask::Meta(req));
                continue;
            }
            if observed(nr) {
                stats.observed();
                g.observe(&req);
                continue;
            }
            // Only counted: the clock decides nothing.
            let began = std::time::Instant::now();
            if !restricted {
                reply(g.fd, req.id, -libc::EACCES);
                stats.served(began.elapsed(), Outcome::Denied);
                continue;
            }
            let mut decided = g.decide(&req);
            if matches!(decided, Err(e) if out_of_fds(e)) && !g.procs.is_empty() {
                // What is kept may be what fills the table: drop it, decide again.
                g.procs.clear();
                decided = g.decide(&req);
            }
            stats.kept(g.procs.len());
            match decided {
                Err(e) if out_of_fds(e) => {
                    say_out_of_fds(g.nofile, g.procs.len(), nr, req.pid);
                    reply(g.fd, req.id, -libc::ENFILE);
                    stats.served(began.elapsed(), Outcome::OutOfFds);
                }
                Err(e) => {
                    reply(g.fd, req.id, -e);
                    stats.served(began.elapsed(), Outcome::of_errno(e));
                }
                Ok(job) => {
                    if matches!(job.op, Exec::Open { blocking: true, .. } | Exec::Reopen { blocking: true, .. }) {
                        // A FIFO open waits for its other end, which may come
                        // through this thread: on a thread of its own (it
                        // inherits this one's Landlock domain).
                        let l = listener.clone();
                        let st = stats.clone();
                        let _ = std::thread::Builder::new().name("tartaros-guard-fifo".into()).spawn(move || {
                            let (_, e) = run(job, l.as_raw_fd());
                            st.ended(Outcome::of_errno(e));
                        });
                        stats.served(began.elapsed(), Outcome::Done);
                        continue;
                    }
                    let renamed_dir = matches!(job.op, Exec::Rename { dir: true, .. });
                    let record = job.record;
                    let (made, e) = run(job, g.fd);
                    stats.served(began.elapsed(), Outcome::of_errno(e));
                    if let (Some(rec), Some(made)) = (record, made) {
                        match rec {
                            Record::GitDir => g.git_dirs.insert(made),
                            Record::HookDir => g.hook_dirs.insert(made),
                        };
                    }
                    if renamed_dir {
                        // A kept cwd path may name the old place now.
                        g.procs.clear();
                    }
                }
            }
        }
    });
}

/// One checked call.
enum Exec {
    Open { parent: OwnedFd, name: CString, flags: i32, mode: u32, blocking: bool },
    /// Reopen an object reached through a magic link (`/proc/self/fd/1`,
    /// `/dev/stdout`): no name is made, Landlock decides the access.
    Reopen { obj: OwnedFd, flags: i32, blocking: bool },
    Mkdir { parent: OwnedFd, name: CString, mode: u32, record: Option<Record> },
    Mknod { parent: OwnedFd, name: CString, mode: u32, dev: u64 },
    Symlink { target: CString, parent: OwnedFd, name: CString },
    Link { obj: OwnedFd, parent: OwnedFd, name: CString },
    Rename { p1: OwnedFd, n1: CString, p2: OwnedFd, n2: CString, flags: u32, dir: bool },
    /// `truncate(2)`: the file opened for writing as `op` says, then cut.
    Truncate { op: Box<Exec>, len: i64 },
    /// A lock file renamed onto the `config` of a repository made in the run:
    /// `text` (what was read from `from` and checked) is written to a new file
    /// that takes the name `config`, and `from` is removed. Nothing the agent
    /// opened before reaches the new file.
    PutConfig { p1: OwnedFd, n1: CString, p2: OwnedFd, n2: CString, text: Vec<u8>, mode: u32, noreplace: bool },
}

/// What the guard keeps of a directory it made.
#[derive(Clone, Copy)]
enum Record {
    /// A `.git`: a repository made in the run.
    GitDir,
    /// `hooks` in one of those.
    HookDir,
}

struct Job {
    id: u64,
    umask: u32,
    cloexec: bool,
    op: Exec,
    /// Keep the directory this call makes (its device and inode).
    record: Option<Record>,
}

struct Guard {
    matcher: HandoffMatcher,
    ask: mpsc::Sender<Ask>,
    /// What is kept per process (by thread id, as notifications name them).
    procs: HashMap<u32, Process>,
    /// At most this many processes kept (`cache_cap`).
    cap: usize,
    /// Drop what is kept of exited processes when `procs` reaches this size.
    sweep_at: usize,
    /// The RLIMIT_NOFILE soft limit the guard runs with.
    nofile: u64,
    fd: RawFd,
    /// `.git` directories made in the run (device, inode).
    git_dirs: HashSet<(u64, u64)>,
    /// `hooks` directories made in one of them.
    hook_dirs: HashSet<(u64, u64)>,
}

impl Guard {
    /// `umask`, `chdir`, `fchdir`, `execve`: forget what was kept (a umask or
    /// cwd is shared by the threads of a process, a new image has new memory),
    /// then let the call go on.
    fn observe(&mut self, req: &libc::seccomp_notif) {
        let nr = req.data.nr as i64;
        if nr == libc::SYS_execve || nr == libc::SYS_execveat {
            self.procs.remove(&req.pid);
        } else {
            self.procs.clear();
        }
        let mut resp = libc::seccomp_notif_resp { id: req.id, val: 0, error: 0, flags: libc::SECCOMP_USER_NOTIF_FLAG_CONTINUE as u32 };
        unsafe { libc::ioctl(self.fd, libc::SECCOMP_IOCTL_NOTIF_SEND, &mut resp) };
    }

    /// What is kept of `pid`, opened now if it is not (or belongs to a process
    /// that has since exited).
    fn process(&mut self, pid: u32) -> Result<&Process, i32> {
        let alive = |p: &Process| {
            p.pidfd.as_ref().is_some_and(|fd| unsafe { libc::syscall(libc::SYS_pidfd_send_signal, fd.as_raw_fd(), 0, std::ptr::null::<libc::c_void>(), 0) } == 0)
        };
        if !self.procs.get(&pid).is_some_and(alive) {
            // What was kept under this pid belongs to an exited process.
            self.procs.remove(&pid);
            if self.procs.len() >= self.sweep_at {
                self.sweep();
            }
            let p = match self.ask_process(pid) {
                // Out of descriptors: drop everything kept, once, and retry.
                Err(e) if out_of_fds(e) && !self.procs.is_empty() => {
                    self.procs.clear();
                    self.ask_process(pid)?
                }
                r => r?,
            };
            self.procs.insert(pid, p);
        }
        Ok(self.procs.get(&pid).expect("inserted above"))
    }

    fn ask_process(&self, pid: u32) -> Result<Process, i32> {
        let (tx, rx) = mpsc::channel();
        self.ask.send(Ask::Process(pid, tx)).map_err(|_| libc::EACCES)?;
        rx.recv().map_err(|_| libc::EACCES)?
    }

    /// Drop what is kept of processes that have exited (their pidfd is
    /// readable, all asked in one poll) and of those with no pidfd (never
    /// reused: they cannot be told from a later process at the same pid). If
    /// the live ones still fill the cache, drop them all: each is opened again
    /// on its next call. The next sweep comes when the cache has doubled, so
    /// its cost stays proportional to the calls.
    fn sweep(&mut self) {
        let mut pids = Vec::with_capacity(self.procs.len());
        let mut pfds = Vec::with_capacity(self.procs.len());
        self.procs.retain(|pid, p| match &p.pidfd {
            Some(fd) => {
                pids.push(*pid);
                pfds.push(libc::pollfd { fd: fd.as_raw_fd(), events: libc::POLLIN, revents: 0 });
                true
            }
            None => false,
        });
        if !pfds.is_empty() && unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, 0) } >= 0 {
            for (pid, pfd) in pids.iter().zip(&pfds) {
                if pfd.revents != 0 {
                    self.procs.remove(pid);
                }
            }
        }
        if self.procs.len() >= self.cap {
            self.procs.clear();
        }
        self.sweep_at = (self.procs.len() * 2).clamp(SWEEP_MIN.min(self.cap), self.cap);
    }

    fn open_proc(&self, path: String) -> Result<OwnedFd, i32> {
        let (tx, rx) = mpsc::channel();
        self.ask.send(Ask::Open(path, tx)).map_err(|_| libc::EACCES)?;
        rx.recv().map_err(|_| libc::EACCES)?
    }

    fn decide(&mut self, req: &libc::seccomp_notif) -> Result<Job, i32> {
        let a = req.data.args;
        let nr = req.data.nr as i64;
        let pid = req.pid;
        let fd = |x: u64| x as i32 as i64;
        #[cfg(target_arch = "x86_64")]
        let cwd = libc::AT_FDCWD as i64;
        let op = match nr {
            n if n == libc::SYS_openat => self.open(pid, fd(a[0]), a[1], a[2] as i32, a[3] as u32)?,
            #[cfg(target_arch = "x86_64")]
            n if n == libc::SYS_open => self.open(pid, cwd, a[0], a[1] as i32, a[2] as u32)?,
            #[cfg(target_arch = "x86_64")]
            n if n == libc::SYS_creat => self.open(pid, cwd, a[0], libc::O_CREAT | libc::O_WRONLY | libc::O_TRUNC, a[1] as u32)?,
            // Opened for writing (not following a FIFO into a wait), then cut.
            n if n == libc::SYS_truncate => {
                let op = self.open(pid, libc::AT_FDCWD as i64, a[0], libc::O_WRONLY | libc::O_NONBLOCK, 0)?;
                // What truncate(2) answers for what is not a regular file,
                // before an open for writing could do anything to it.
                let kind = match &op {
                    Exec::Open { parent, name, .. } => fstatat(parent, name).map(|st| st.st_mode & libc::S_IFMT),
                    Exec::Reopen { obj, .. } => fstat(obj).map(|st| st.st_mode & libc::S_IFMT),
                    _ => Err(libc::EINVAL),
                };
                match kind {
                    Ok(libc::S_IFREG) => {}
                    Ok(libc::S_IFDIR) => return Err(libc::EISDIR),
                    Ok(_) => return Err(libc::EINVAL),
                    Err(e) => return Err(e),
                }
                Exec::Truncate { op: Box::new(op), len: a[1] as i64 }
            }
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
            #[cfg(target_arch = "aarch64")]
            n if n == SYS_RENAMEAT_AARCH64 => self.rename(pid, fd(a[0]), a[1], fd(a[2]), a[3], 0)?,
            #[cfg(target_arch = "x86_64")]
            n if n == libc::SYS_rename => self.rename(pid, cwd, a[0], cwd, a[1], 0)?,
            _ => return Err(libc::ENOSYS),
        };
        let (umask, cloexec) = match &op {
            Exec::Open { flags, .. } | Exec::Reopen { flags, .. } => (self.process(pid)?.umask, flags & libc::O_CLOEXEC != 0),
            Exec::Mkdir { .. } | Exec::Mknod { .. } | Exec::PutConfig { .. } => (self.process(pid)?.umask, false),
            _ => (0, false),
        };
        let record = match &op {
            Exec::Mkdir { record, .. } => *record,
            _ => None,
        };
        // The pid could have been reused while we read its memory.
        let mut id = req.id;
        if unsafe { libc::ioctl(self.fd, libc::SECCOMP_IOCTL_NOTIF_ID_VALID, &mut id) } != 0 {
            return Err(libc::ENOENT);
        }
        Ok(Job { id: req.id, umask, cloexec, op, record })
    }

    /// A NUL-terminated path from the process's memory, up to PATH_MAX. A
    /// kept memory descriptor that reads nothing is of an image the process
    /// has left: opened again once.
    fn read_path(&mut self, pid: u32, addr: u64) -> Result<CString, i32> {
        if addr == 0 {
            return Err(libc::EFAULT);
        }
        for attempt in 0..2 {
            let r = read_cstr(&self.process(pid)?.mem, addr);
            match r {
                Err(libc::EFAULT) if attempt == 0 => {
                    self.procs.remove(&pid);
                }
                r => return r,
            }
        }
        Err(libc::EFAULT)
    }

    fn open(&mut self, pid: u32, dirfd: i64, ptr: u64, flags: i32, mode: u32) -> Result<Exec, i32> {
        let path = self.read_path(pid, ptr)?;
        let mut place = self.place(pid, Start::Dirfd(dirfd), path.as_bytes())?;
        let follow = flags & libc::O_NOFOLLOW == 0 && flags & (libc::O_CREAT | libc::O_EXCL) != (libc::O_CREAT | libc::O_EXCL);
        let mut blocking = false;
        // The last component, as the kernel would take it: a symlink there is
        // followed (to wherever it points, which is the name then made).
        for _ in 0..MAX_SYMLINKS {
            if is_procfs(&place.parent) {
                // `/proc/<pid>/fd/1` and friends (`/dev/stdout`): an object of
                // the agent's, no name made. Looked up by the unrestricted
                // thread (this one's Landlock domain cannot see another's
                // /proc), reopened here under the run's ruleset.
                let obj = self.open_proc(format!("/proc/self/fd/{}/{}", place.parent.as_raw_fd(), String::from_utf8_lossy(place.name.as_bytes())))?;
                // Reopened for writing, the object's own path is what is
                // written: a protected file reached through a descriptor the
                // agent holds for reading is refused like its name.
                if self.refused_object(&obj) {
                    return Err(libc::EACCES);
                }
                let blocking = fstat(&obj).is_ok_and(|st| st.st_mode & libc::S_IFMT == libc::S_IFIFO) && flags & libc::O_NONBLOCK == 0;
                return Ok(Exec::Reopen { obj, flags, blocking });
            }
            let st = match fstatat(&place.parent, &place.name) {
                Ok(st) => st,
                Err(_) => break, // absent: the name is made here
            };
            let kind = st.st_mode & libc::S_IFMT;
            if kind == libc::S_IFLNK && follow {
                let target = readlinkat(&place.parent, &place.name)?;
                let start = Start::Fd(place.parent);
                place = self.place(pid, start, &target)?;
                continue;
            }
            blocking = kind == libc::S_IFIFO && flags & libc::O_NONBLOCK == 0;
            break;
        }
        if self.held(&place.real) || (self.matcher.protected(&place.real) && !self.sample_hook(&place)) {
            return Err(libc::EACCES);
        }
        // Resolved above; a symlink put there since is refused, not followed.
        let flags = flags | libc::O_NOFOLLOW;
        Ok(Exec::Open { parent: place.parent, name: place.name, flags, mode, blocking })
    }

    fn mkdir(&mut self, pid: u32, dirfd: i64, ptr: u64, mode: u32) -> Result<Exec, i32> {
        let path = self.read_path(pid, ptr)?;
        let place = self.place(pid, Start::Dirfd(dirfd), path.as_bytes())?;
        // A directory may be made at an ancestor's name (`.claude`, `.git`): it
        // is empty, and what goes in it is checked name by name. `hooks` too,
        // in a `.git` made in the run: only `*.sample` files go in it.
        if self.matcher.protected(&place.real) && !(ends_with(&place.real, &[b".git", b"hooks"]) && self.in_set(&place.parent, Record::GitDir)) {
            return Err(libc::EACCES);
        }
        let record = if self.dot_git(&place.real) {
            Some(Record::GitDir)
        } else if ends_with(&place.real, &[b".git", b"hooks"]) && self.in_set(&place.parent, Record::GitDir) {
            Some(Record::HookDir)
        } else {
            None
        };
        Ok(Exec::Mkdir { parent: place.parent, name: place.name, mode, record })
    }

    /// Is `real` a `.git` the guard holds (in a writable root, not exempt)?
    fn dot_git(&self, real: &[u8]) -> bool {
        ends_with(real, &[b".git"]) && self.matcher.guards(real)
    }

    /// Is the directory `dir` one the guard made and recorded as `rec`?
    fn in_set(&self, dir: &OwnedFd, rec: Record) -> bool {
        let Ok(st) = fstat(dir) else { return false };
        let key = (st.st_dev as u64, st.st_ino as u64);
        match rec {
            Record::GitDir => self.git_dirs.contains(&key),
            Record::HookDir => self.hook_dirs.contains(&key),
        }
    }

    /// A `*.sample` file in the `hooks` of a repository made in the run:
    /// git copies them there on `init` and `clone`, and never runs one (it
    /// runs `hooks/<name>` exactly, which stays refused).
    fn sample_hook(&self, place: &Place) -> bool {
        let name = place.name.as_bytes();
        name.ends_with(b".sample") && !name.contains(&b'/') && self.in_set(&place.parent, Record::HookDir)
    }

    /// Whether an object the agent reaches through a descriptor (a reopen, a
    /// link's source) is a protected file, or a `.git`, by its real path.
    fn refused_object(&self, obj: &OwnedFd) -> bool {
        let Ok(real) = std::fs::read_link(format!("/proc/self/fd/{}", obj.as_raw_fd())) else { return true };
        let real = std::os::unix::ffi::OsStrExt::as_bytes(real.as_os_str());
        real.first() == Some(&b'/') && (self.matcher.protected(real) || self.held(real))
    }

    /// A `.git` (made only as a directory, by mkdir) or the guard's own file
    /// on its way to becoming a new repository's `config`: no name may be made
    /// there, and nothing opened there for writing, linked or renamed.
    fn held(&self, real: &[u8]) -> bool {
        let temp = {
            let mut c = real.split(|b| *b == b'/').filter(|c| !c.is_empty()).rev();
            c.next().is_some_and(|n| n.starts_with(CONFIG_TEMP)) && c.next() == Some(b".git")
        };
        self.dot_git(real) || (temp && self.matcher.guards(real))
    }

    fn mknod(&mut self, pid: u32, dirfd: i64, ptr: u64, mode: u32, dev: u64) -> Result<Exec, i32> {
        let path = self.read_path(pid, ptr)?;
        let place = self.place(pid, Start::Dirfd(dirfd), path.as_bytes())?;
        if self.matcher.protected(&place.real) || self.held(&place.real) {
            return Err(libc::EACCES);
        }
        Ok(Exec::Mknod { parent: place.parent, name: place.name, mode, dev })
    }

    fn symlink(&mut self, pid: u32, target: u64, dirfd: i64, ptr: u64) -> Result<Exec, i32> {
        let target = self.read_path(pid, target)?;
        let path = self.read_path(pid, ptr)?;
        let place = self.place(pid, Start::Dirfd(dirfd), path.as_bytes())?;
        // Also at an ancestor's name: `.claude -> decoy/` would hand a trusted
        // tool the decoy's settings.json (macOS refuses the same).
        if self.matcher.protected(&place.real) || self.matcher.holds_protected(&place.real) || self.held(&place.real) {
            return Err(libc::EACCES);
        }
        Ok(Exec::Symlink { target, parent: place.parent, name: place.name })
    }

    fn link(&mut self, pid: u32, olddirfd: i64, oldptr: u64, newdirfd: i64, newptr: u64, flags: i32) -> Result<Exec, i32> {
        let old = self.read_path(pid, oldptr)?;
        let obj = if old.as_bytes().is_empty() {
            if flags & libc::AT_EMPTY_PATH == 0 {
                return Err(libc::ENOENT);
            }
            if olddirfd == libc::AT_FDCWD as i64 {
                self.open_proc(format!("/proc/{pid}/cwd"))?
            } else if olddirfd >= 0 {
                self.open_proc(format!("/proc/{pid}/fd/{olddirfd}"))?
            } else {
                return Err(libc::EBADF);
            }
        } else {
            let p = self.place(pid, Start::Dirfd(olddirfd), old.as_bytes())?;
            let nofollow = if flags & libc::AT_SYMLINK_FOLLOW != 0 { 0 } else { libc::O_NOFOLLOW };
            openat(&p.parent, &p.name, libc::O_PATH | libc::O_CLOEXEC | nofollow)?
        };
        // A second name for a protected file would be one the patterns do not
        // hold: writing through it writes the file.
        if self.refused_object(&obj) {
            return Err(libc::EACCES);
        }
        let new = self.read_path(pid, newptr)?;
        let place = self.place(pid, Start::Dirfd(newdirfd), new.as_bytes())?;
        if self.matcher.protected(&place.real) || self.held(&place.real) {
            return Err(libc::EACCES);
        }
        Ok(Exec::Link { obj, parent: place.parent, name: place.name })
    }

    fn rename(&mut self, pid: u32, d1: i64, ptr1: u64, d2: i64, ptr2: u64, flags: u64) -> Result<Exec, i32> {
        let p1 = self.read_path(pid, ptr1)?;
        let p2 = self.read_path(pid, ptr2)?;
        let a = self.place(pid, Start::Dirfd(d1), p1.as_bytes())?;
        let b = self.place(pid, Start::Dirfd(d2), p2.as_bytes())?;
        let kind = |p: &Place| fstatat(&p.parent, &p.name).map(|st| st.st_mode & libc::S_IFMT).ok();
        let (ka, kb) = (kind(&a), kind(&b));
        // git's own write of a new repository's config: `config.lock` renamed
        // onto `config`. What is read now is checked, and it is what is
        // written (by `run`, into a file the agent holds no descriptor of).
        if ends_with(&b.real, &[b".git", b"config"])
            && flags & !(libc::RENAME_NOREPLACE as u64) == 0
            && ka == Some(libc::S_IFREG)
            && !self.matcher.protected(&a.real)
            && self.in_set(&b.parent, Record::GitDir)
        {
            if mount_point(&a)? {
                return Err(libc::EBUSY);
            }
            let text = read_checked_config(&a, &b.real)?;
            let mode = fstatat(&a.parent, &a.name).map(|st| st.st_mode & 0o666).unwrap_or(0o644);
            let noreplace = flags & libc::RENAME_NOREPLACE as u64 != 0;
            return Ok(Exec::PutConfig { p1: a.parent, n1: a.name, p2: b.parent, n2: b.name, text, mode, noreplace });
        }
        // A `.git` is made only as a directory, by mkdir: renamed into place,
        // a file would be a gitdir pointer and a directory would bring its
        // contents along unchecked.
        if self.held(&b.real) || self.held(&a.real) {
            return Err(libc::EACCES);
        }
        // What lands at `to` is `from`: refused onto a handoff name, and onto an
        // ancestor's name unless it is a plain file (a directory or a symlink
        // would bring its contents along unchecked).
        let refused = |to: &Place, from_kind: Option<u32>| -> bool {
            self.matcher.protected(&to.real) || (self.matcher.holds_protected(&to.real) && from_kind != Some(libc::S_IFREG))
        };
        if refused(&b, ka) || (flags & RENAME_EXCHANGE != 0 && refused(&a, kb)) {
            return Err(libc::EACCES);
        }
        // This thread is in the supervisor's mount namespace, where the agent's
        // read-only binds (a `--write-deny` dir) are not mount points: the kernel
        // would not refuse moving one here. Refuse it as the agent's own rename
        // would have been (EBUSY).
        if mount_point(&a)? || mount_point(&b)? {
            return Err(libc::EBUSY);
        }
        let dir = ka == Some(libc::S_IFDIR) || kb == Some(libc::S_IFDIR);
        Ok(Exec::Rename { p1: a.parent, n1: a.name, p2: b.parent, n2: b.name, flags: flags as u32, dir })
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
        // The name with its trailing slashes: `open("a/", O_CREAT)` must fail
        // as it would have (EISDIR), and `mkdir("a/")` still work.
        let name = CString::new(&path[trimmed_len - last.len()..]).map_err(|_| libc::EINVAL)?;
        if let Some((parent, real_dir)) = self.parent_fast(pid, &start, path[0] == b'/', dir)? {
            return Ok(Place { parent, name, real: join(real_dir, last) });
        }
        let base: OwnedFd = if path[0] == b'/' {
            self.process(pid)?.root.try_clone().map_err(|_| libc::EMFILE)?
        } else {
            match start {
                Start::Fd(f) => f,
                Start::Dirfd(d) if d == libc::AT_FDCWD as i64 => self.open_proc(format!("/proc/{pid}/cwd"))?,
                Start::Dirfd(d) if d >= 0 => self.open_proc(format!("/proc/{pid}/fd/{d}"))?,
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
        let real = std::fs::read_link(format!("/proc/self/fd/{}", parent.as_raw_fd()))
            .map(|p| std::os::unix::ffi::OsStrExt::as_bytes(p.as_os_str()).to_vec())
            .map_err(|_| libc::EACCES)?;
        if real.first() != Some(&b'/') {
            return Err(libc::EACCES);
        }
        Ok(Place { parent, name, real: join(real, last) })
    }

    /// The common case in one `openat2` and no readback: a directory reached
    /// from the agent's root (an absolute path) or its kept cwd, with no `..`,
    /// refusing any symlink on the way. Opened that way, its lexical path is
    /// its real path. `None` sends the caller the long way (a dirfd, a
    /// symlink, `..`, a cwd that has none).
    fn parent_fast(&mut self, pid: u32, start: &Start, absolute: bool, dir: Option<&[u8]>) -> Result<Option<(OwnedFd, Vec<u8>)>, i32> {
        if !absolute && !matches!(start, Start::Dirfd(d) if *d == libc::AT_FDCWD as i64) {
            return Ok(None);
        }
        let d = dir.unwrap_or(b"");
        let mut norm: Vec<u8> = Vec::with_capacity(d.len());
        for c in d.split(|b| *b == b'/').filter(|c| !c.is_empty() && *c != b".") {
            if c == b".." {
                return Ok(None);
            }
            if !norm.is_empty() {
                norm.push(b'/');
            }
            norm.extend_from_slice(c);
        }
        let p = self.process(pid)?;
        let (base, prefix): (RawFd, &[u8]) = if absolute {
            (p.root.as_raw_fd(), b"")
        } else {
            match &p.cwd {
                Some((fd, real)) => (fd.as_raw_fd(), real.as_slice()),
                None => return Ok(None),
            }
        };
        let rel = CString::new(if norm.is_empty() { b".".to_vec() } else { norm.clone() }).map_err(|_| libc::EINVAL)?;
        let parent = match openat2_nosym(base, &rel) {
            Ok(fd) => fd,
            Err(libc::ELOOP | libc::ENOSYS | libc::EXDEV) => return Ok(None),
            Err(e) => return Err(e),
        };
        let mut real = Vec::with_capacity(prefix.len() + norm.len() + 1);
        real.extend_from_slice(if prefix == b"/" { b"" } else { prefix });
        if !norm.is_empty() {
            real.push(b'/');
            real.extend_from_slice(&norm);
        }
        if real.is_empty() {
            real.push(b'/');
        }
        Ok(Some((parent, real)))
    }

    /// Open the directory `dir` from `base`: one `openat2` that refuses any
    /// symlink, else a walk that follows them as the kernel would for the
    /// agent: an absolute target from the agent's root, `/proc/self` as the
    /// agent itself.
    fn open_dir(&mut self, pid: u32, base: OwnedFd, dir: &[u8]) -> Result<OwnedFd, i32> {
        let c = CString::new(dir).map_err(|_| libc::EINVAL)?;
        match openat2_nosym(base.as_raw_fd(), &c) {
            Ok(fd) => Ok(fd),
            Err(libc::ELOOP | libc::ENOSYS | libc::EXDEV) => self.walk(pid, base, dir),
            Err(e) => Err(e),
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
            if is_procfs(&cur) {
                // The rest is in /proc, where this thread's Landlock domain cannot
                // see the agent's entries: the unrestricted thread resolves it
                // whole (magic links included), `self` as the agent.
                let mut p = match c.as_slice() {
                    b"self" => format!("/proc/{pid}"),
                    b"thread-self" => format!("/proc/{pid}/task/{pid}"),
                    _ => format!("/proc/self/fd/{}/{}", cur.as_raw_fd(), String::from_utf8_lossy(&c)),
                };
                for rest in todo.drain(..) {
                    p.push('/');
                    p.push_str(&String::from_utf8_lossy(&rest));
                }
                cur = self.open_proc(p)?;
                break;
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
            let target = readlinkat(&cur, &name)?;
            if target.first() == Some(&b'/') {
                cur = self.process(pid)?.root.try_clone().map_err(|_| libc::EMFILE)?;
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

/// Do the last components of the path `p` equal `tail`?
fn ends_with(p: &[u8], tail: &[&[u8]]) -> bool {
    let mut comps = p.split(|b| *b == b'/').filter(|c| !c.is_empty()).rev();
    tail.iter().rev().all(|t| comps.next() == Some(*t))
}

/// The text of the lock file `from`, if it may become `config` (`to`) of a
/// repository made in the run. A refusal is said on the run's stderr, since
/// git reports only that it could not write its config.
fn read_checked_config(from: &Place, to: &[u8]) -> Result<Vec<u8>, i32> {
    use std::io::Read;
    let fd = openat(&from.parent, &from.name, libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)?;
    if fstat(&fd)?.st_mode & libc::S_IFMT != libc::S_IFREG {
        return Err(libc::EACCES);
    }
    let mut text = Vec::new();
    std::fs::File::from(fd).take(tartaros_core::MAX_CREATED_REPO_CONFIG as u64 + 1).read_to_end(&mut text).map_err(|_| libc::EIO)?;
    if let Err(why) = tartaros_core::check_created_repo_config(&text) {
        eprintln!("tartaros: refused {}: {why} (trust-handoff: a repository made in the run gets only the keys git init and git clone write)", String::from_utf8_lossy(to));
        return Err(libc::EACCES);
    }
    Ok(text)
}

fn join(mut dir: Vec<u8>, last: &[u8]) -> Vec<u8> {
    if dir != b"/" {
        dir.push(b'/');
    }
    dir.extend_from_slice(last);
    dir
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

/// `openat2(dir, path, O_PATH|O_DIRECTORY, RESOLVE_NO_SYMLINKS)`.
fn openat2_nosym(dir: RawFd, path: &CString) -> Result<OwnedFd, i32> {
    #[repr(C)]
    struct OpenHow {
        flags: u64,
        mode: u64,
        resolve: u64,
    }
    const RESOLVE_NO_SYMLINKS: u64 = 0x04;
    let how = OpenHow { flags: (libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) as u64, mode: 0, resolve: RESOLVE_NO_SYMLINKS };
    let fd = unsafe { libc::syscall(SYS_OPENAT2, dir, path.as_ptr(), &how as *const OpenHow, std::mem::size_of::<OpenHow>()) };
    if fd < 0 {
        return Err(errno());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

fn components(p: &[u8]) -> impl Iterator<Item = Vec<u8>> + '_ {
    p.split(|b| *b == b'/').filter(|c| !c.is_empty()).map(<[u8]>::to_vec)
}

/// Open what an `Open` or `Reopen` names, on this thread.
unsafe fn open_exec(op: &Exec) -> Result<OwnedFd, i32> {
    let fd = match op {
        Exec::Open { parent, name, flags, mode, .. } => libc::openat(parent.as_raw_fd(), name.as_ptr(), flags | libc::O_CLOEXEC, *mode as libc::c_uint),
        Exec::Reopen { obj, flags, .. } => {
            let p = CString::new(format!("/proc/self/fd/{}", obj.as_raw_fd())).expect("no NUL");
            libc::open(p.as_ptr(), flags | libc::O_CLOEXEC, 0)
        }
        _ => return Err(libc::EINVAL),
    };
    if fd < 0 { Err(errno()) } else { Ok(OwnedFd::from_raw_fd(fd)) }
}

/// The prefix of the file the guard writes a checked config into, in the
/// repository's `.git`, before renaming it onto `config`.
const CONFIG_TEMP: &[u8] = b"config.tartaros-";

/// Write `text` to a new file in `p2`, rename it onto `n2` (atomically: a
/// trusted git reading meanwhile sees the old config or the new one, never
/// none), then remove `n1` from `p1`. The new file's name is one the agent can
/// neither open for writing, link, nor rename (`Guard::held`), so no
/// descriptor of the agent's reaches it.
unsafe fn put_config(p1: &OwnedFd, n1: &CString, p2: &OwnedFd, n2: &CString, text: &[u8], mode: u32, noreplace: bool) -> Result<Option<OwnedFd>, i32> {
    use std::io::Write;
    let mut rnd = [0u8; 8];
    if libc::getrandom(rnd.as_mut_ptr() as *mut libc::c_void, rnd.len(), 0) != rnd.len() as isize {
        return Err(libc::EIO);
    }
    let mut name = CONFIG_TEMP.to_vec();
    name.extend(rnd.iter().flat_map(|b| format!("{b:02x}").into_bytes()));
    let tmp = CString::new(name).expect("no NUL");
    let fd = libc::openat(p2.as_raw_fd(), tmp.as_ptr(), libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC, mode as libc::c_uint);
    if fd < 0 {
        return Err(errno());
    }
    let mut f = std::fs::File::from(OwnedFd::from_raw_fd(fd));
    let written = f.write_all(text).map_err(|e| e.raw_os_error().unwrap_or(libc::EIO));
    drop(f);
    let flags = if noreplace { libc::RENAME_NOREPLACE } else { 0 };
    let moved = written.and_then(|()| ok(libc::syscall(libc::SYS_renameat2, p2.as_raw_fd(), tmp.as_ptr(), p2.as_raw_fd(), n2.as_ptr(), flags) as i32));
    if let Err(e) = moved {
        libc::unlinkat(p2.as_raw_fd(), tmp.as_ptr(), 0);
        return Err(e);
    }
    // The lock file goes, as a rename would have taken it: a descriptor the
    // agent kept on it now writes to a file no name reaches.
    ok(libc::unlinkat(p1.as_raw_fd(), n1.as_ptr(), 0))
}

/// Perform the call (on this thread, with the run's Landlock ruleset) and
/// answer the agent. Returns the device and inode of a directory it made
/// that is to be recorded, and the errno the call ended with (0: done), which
/// only the guard's counters read.
fn run(job: Job, listener: RawFd) -> (Option<(u64, u64)>, i32) {
    unsafe { libc::umask(job.umask as libc::mode_t) };
    let mut made = None;
    let r: Result<Option<OwnedFd>, i32> = unsafe {
        match &job.op {
            Exec::Open { .. } | Exec::Reopen { .. } => open_exec(&job.op).map(Some),
            Exec::Truncate { op, len } => open_exec(op).and_then(|fd| ok(libc::ftruncate(fd.as_raw_fd(), *len as libc::off_t))),
            Exec::PutConfig { p1, n1, p2, n2, text, mode, noreplace } => put_config(p1, n1, p2, n2, text, *mode, *noreplace),
            Exec::Mkdir { parent, name, mode, record } => {
                let r = ok(libc::mkdirat(parent.as_raw_fd(), name.as_ptr(), *mode as libc::mode_t));
                if r.is_ok() && record.is_some() {
                    made = fstatat(parent, name).ok().filter(|st| st.st_mode & libc::S_IFMT == libc::S_IFDIR).map(|st| (st.st_dev as u64, st.st_ino as u64));
                }
                r
            }
            Exec::Mknod { parent, name, mode, dev } => ok(libc::mknodat(parent.as_raw_fd(), name.as_ptr(), *mode as libc::mode_t, *dev as libc::dev_t)),
            Exec::Symlink { target, parent, name } => ok(libc::symlinkat(target.as_ptr(), parent.as_raw_fd(), name.as_ptr())),
            Exec::Link { obj, parent, name } => {
                let p = CString::new(format!("/proc/self/fd/{}", obj.as_raw_fd())).expect("no NUL");
                ok(libc::linkat(libc::AT_FDCWD, p.as_ptr(), parent.as_raw_fd(), name.as_ptr(), libc::AT_SYMLINK_FOLLOW))
            }
            Exec::Rename { p1, n1, p2, n2, flags, .. } => ok(libc::syscall(
                libc::SYS_renameat2,
                p1.as_raw_fd(),
                n1.as_ptr(),
                p2.as_raw_fd(),
                n2.as_ptr(),
                *flags,
            ) as i32),
        }
    };
    let errno = match r {
        Ok(Some(fd)) => {
            add_fd(listener, job.id, fd, job.cloexec);
            0
        }
        Ok(None) => {
            reply(listener, job.id, 0);
            0
        }
        // This thread made the call: a full table is tartaros's, not an errno
        // for the agent to take as its own.
        Err(e) if out_of_fds(e) => {
            say_out_of_fds(current_nofile(), 0, -1, 0);
            reply(listener, job.id, -libc::ENFILE);
            libc::ENFILE
        }
        Err(e) => {
            reply(listener, job.id, -e);
            e
        }
    };
    (made, errno)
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
    match errno() {
        libc::EINVAL => {}      // no SECCOMP_ADDFD_FLAG_SEND (Linux < 5.14)
        libc::ENOENT => return, // the caller is gone
        // The agent's own table is full (EMFILE), or the like: its error, and
        // the call still waits for an answer.
        e => {
            reply(listener, id, -e);
            return;
        }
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

/// In the guard thread, before it serves: its own fs context (for the agent's
/// umask), no capabilities, no_new_privs, and the run's Landlock ruleset. All
/// per thread: the rest of the supervisor is untouched.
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

/// A NUL-terminated string at `addr` in a process's memory, never read
/// across a page boundary (the next page may be unmapped).
fn read_cstr(mem: &std::fs::File, addr: u64) -> Result<CString, i32> {
    use std::os::unix::fs::FileExt;
    let max = libc::PATH_MAX as usize;
    let mut out: Vec<u8> = Vec::with_capacity(128);
    let mut at = addr;
    let mut buf = [0u8; 4096];
    loop {
        let want = (4096 - (at as usize & 4095)).min(max + 1 - out.len());
        let n = mem.read_at(&mut buf[..want], at).map_err(|_| libc::EFAULT)?;
        if n == 0 {
            return Err(libc::EFAULT);
        }
        let got = &buf[..n];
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

/// In the unrestricted thread: an `O_PATH` descriptor on a /proc path.
pub(crate) fn open_proc(p: &str) -> Result<OwnedFd, i32> {
    let c = CString::new(p).map_err(|_| libc::EINVAL)?;
    let fd = unsafe { libc::open(c.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
    if fd < 0 {
        // Not ours to see (gone, or no ptrace access): closed.
        return Err(match errno() {
            libc::ENOENT => libc::ENOENT,
            libc::EBADF => libc::EBADF,
            e if out_of_fds(e) => e,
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

/// Drop what is kept of exited processes from this many entries on.
const SWEEP_MIN: usize = 64;

/// An errno that says tartaros's process has no descriptor left.
fn out_of_fds(e: i32) -> bool {
    e == libc::EMFILE || e == libc::ENFILE
}

fn current_nofile() -> u64 {
    let mut rl = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } != 0 {
        return 0;
    }
    rl.rlim_cur as u64
}

/// Raise tartaros's RLIMIT_NOFILE soft limit to the hard one (a CI often starts
/// it at 1024) and return the soft limit in effect.
fn raise_nofile() -> u64 {
    // A hard limit can be huge; this is more than the guard ever needs.
    const ENOUGH: libc::rlim_t = 1 << 20;
    let mut rl = libc::rlimit { rlim_cur: 0, rlim_max: 0 };
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut rl) } != 0 {
        return 1024;
    }
    let want = rl.rlim_max.min(ENOUGH);
    if rl.rlim_cur < want {
        let up = libc::rlimit { rlim_cur: want, rlim_max: rl.rlim_max };
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &up) } == 0 {
            rl.rlim_cur = want;
        }
    }
    rl.rlim_cur as u64
}

/// How many processes the guard keeps, from its descriptor limit: four
/// descriptors each, in what is left after a reserve (a quarter of the limit,
/// at least 64) for the descriptors of the calls themselves and the rest of
/// tartaros. Between 4 and 4096.
fn cache_cap(nofile: u64) -> usize {
    let reserve = (nofile / 4).max(64);
    (nofile.saturating_sub(reserve) / 4).clamp(4, 4096) as usize
}

/// Say on tartaros's stderr that a call was refused for want of descriptors
/// (the agent sees ENFILE): the first time, then at every power of two.
fn say_out_of_fds(nofile: u64, kept: usize, nr: i64, pid: u32) {
    use std::sync::atomic::{AtomicU64, Ordering};
    static TIMES: AtomicU64 = AtomicU64::new(0);
    let n = TIMES.fetch_add(1, Ordering::Relaxed) + 1;
    if !n.is_power_of_two() {
        return;
    }
    let call = if nr >= 0 { format!("syscall {nr} of pid {pid}") } else { "a call".to_string() };
    eprintln!(
        "tartaros: the trust-handoff guard ran out of file descriptors (RLIMIT_NOFILE {nofile}, {kept} processes kept) and refused {call} with ENFILE; this is not a policy denial: raise the hard limit (ulimit -Hn) tartaros starts with ({n} so far)"
    );
}

#[cfg(test)]
mod tests {
    use super::cache_cap;

    #[test]
    fn the_cache_fits_in_the_descriptor_limit() {
        for nofile in [0, 64, 256, 1024, 4096, 65536, 1 << 20] {
            let cap = cache_cap(nofile) as u64;
            assert!((4..=4096).contains(&cap));
            if nofile >= 256 {
                assert!(cap * 4 <= nofile * 3 / 4, "{nofile}: {cap}");
            }
        }
        assert_eq!(cache_cap(1024), 192);
        assert_eq!(cache_cap(1 << 20), 4096);
    }
}
