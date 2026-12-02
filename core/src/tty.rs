//! The run's process group as the terminal's foreground job.
//!
//! The run gets a process group of its own (so teardown reaps it whole). Left
//! there, it is a background job of the launcher's terminal: a TUI that puts the
//! terminal in raw mode is stopped by SIGTTOU, one that reads is stopped by
//! SIGTTIN, and a resize's SIGWINCH goes to the launcher instead of the TUI. A
//! shell gives the terminal to the job it starts in the foreground;
//! `take_in_child` does the same for the run, and `give_back` returns it to the
//! launcher afterwards. Nothing changes when stdin is not a terminal, or when the
//! launcher is not itself the foreground job (`tartaros run … &` stays in the
//! background).

/// The launcher's process group, read before the child is made.
pub fn launcher_group() -> libc::pid_t {
    unsafe { libc::getpgrp() }
}

/// In the child, after `setpgid(0, 0)` and before exec: make its group the
/// foreground job of the terminal on stdin when the launcher's group holds it.
/// Only async-signal-safe calls. A terminal that cannot be taken leaves the run
/// a background job, as before.
///
/// # Safety
/// Call only between fork and exec.
pub unsafe fn take_in_child(launcher: libc::pid_t) {
    if libc::isatty(libc::STDIN_FILENO) != 1 || libc::tcgetpgrp(libc::STDIN_FILENO) != launcher {
        return;
    }
    // A background group that changes the foreground gets SIGTTOU: block it for the call.
    let mut block: libc::sigset_t = std::mem::zeroed();
    let mut old: libc::sigset_t = std::mem::zeroed();
    libc::sigemptyset(&mut block);
    libc::sigaddset(&mut block, libc::SIGTTOU);
    libc::sigprocmask(libc::SIG_BLOCK, &block, &mut old);
    libc::tcsetpgrp(libc::STDIN_FILENO, libc::getpgrp());
    libc::sigprocmask(libc::SIG_SETMASK, &old, std::ptr::null_mut());
}

/// In the launcher, once the run is over: take the terminal back if the run's
/// group still holds it, so the shell that started tartaros is not left as a
/// background job of its own terminal.
pub fn give_back(run_group: libc::pid_t) {
    unsafe {
        if libc::isatty(libc::STDIN_FILENO) != 1 || libc::tcgetpgrp(libc::STDIN_FILENO) != run_group
        {
            return;
        }
        let previous = libc::signal(libc::SIGTTOU, libc::SIG_IGN);
        libc::tcsetpgrp(libc::STDIN_FILENO, libc::getpgrp());
        libc::signal(libc::SIGTTOU, previous);
    }
}

/// In the launcher's supervise loop: when the run, holding the terminal, was
/// stopped from it (Ctrl-Z), stop the launcher too, so the shell that started
/// tartaros sees a suspended job and gets its terminal back; when the shell
/// resumes it (`fg`), give the terminal to the run again and continue it. This
/// is what `sudo` and `script` do for the job they run in the foreground.
///
/// Reads only stop reports (`waitid` with `WSTOPPED`), never an exit, so the
/// caller's `try_wait` still reaps the run. A stop of a run that does not hold
/// the terminal (a `SIGSTOP` from elsewhere) is left alone.
pub fn follow_stop(run_pid: libc::pid_t) {
    unsafe {
        let mut info: libc::siginfo_t = std::mem::zeroed();
        let found = libc::waitid(
            libc::P_PID,
            run_pid as libc::id_t,
            &mut info,
            libc::WSTOPPED | libc::WNOHANG,
        );
        if found != 0 || info.si_pid() != run_pid {
            return;
        }
        if libc::isatty(libc::STDIN_FILENO) != 1 || libc::tcgetpgrp(libc::STDIN_FILENO) != run_pid {
            return;
        }
        give_back(run_pid);
        // Suspend here until the shell continues this job.
        libc::kill(libc::getpid(), libc::SIGTSTP);
        if libc::tcgetpgrp(libc::STDIN_FILENO) == libc::getpgrp() {
            let previous = libc::signal(libc::SIGTTOU, libc::SIG_IGN);
            libc::tcsetpgrp(libc::STDIN_FILENO, run_pid);
            libc::signal(libc::SIGTTOU, previous);
        }
        libc::kill(-run_pid, libc::SIGCONT);
    }
}
