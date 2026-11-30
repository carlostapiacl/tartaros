//! A run started from a terminal is that terminal's foreground job. The run has
//! a process group of its own, so before this a TUI under `tartaros run` was a
//! background job: `stty raw` (what every TUI does first) was stopped by
//! SIGTTOU, and a resize's SIGWINCH never reached it. Once the run ends, the
//! terminal goes back to the shell that started tartaros.
#![cfg(any(target_os = "linux", target_os = "macos"))]

use std::io::Read;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_tartaros");

fn openpty() -> (OwnedFd, OwnedFd) {
    let (mut master, mut slave) = (0, 0);
    let rc = unsafe {
        libc::openpty(
            &mut master,
            &mut slave,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(rc, 0, "openpty: {}", std::io::Error::last_os_error());
    unsafe { (OwnedFd::from_raw_fd(master), OwnedFd::from_raw_fd(slave)) }
}

#[test]
fn a_tui_gets_the_terminal_and_the_shell_gets_it_back() {
    let dir = std::env::temp_dir().join(format!("tartaros-tty-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (master, slave) = openpty();

    // The run: raw mode, then wait for a resize (python, since a non-interactive
    // sh does not run a WINCH trap). Then, as the shell, raw mode again, which needs
    // the terminal back.
    let waiter = dir.join("winch.py");
    std::fs::write(
        &waiter,
        "import signal, sys, time\n\
         signal.signal(signal.SIGWINCH, lambda *a: (print('IN-WINCH', flush=True), sys.exit(0)))\n\
         print('IN-RAW-OK', flush=True)\n\
         time.sleep(5)\n\
         print('IN-NO-WINCH', flush=True)\n",
    )
    .unwrap();
    let outer = format!(
        "'{BIN}' run --write '{dir}' -- /bin/sh -c 'stty raw && stty -raw && exec /usr/bin/python3 {dir}/winch.py'; \
         stty raw && stty -raw && echo OUT-BACK-OK",
        dir = dir.display()
    );
    let slave_fd = {
        use std::os::fd::AsRawFd;
        slave.as_raw_fd()
    };
    let mut shell = unsafe {
        Command::new("/bin/sh")
            .args(["-c", &outer])
            .stdin(Stdio::from(slave.try_clone().unwrap()))
            .stdout(Stdio::from(slave.try_clone().unwrap()))
            .stderr(Stdio::null())
            .pre_exec(move || {
                // A session of its own with the pty as controlling terminal: the
                // shell is its foreground job, as in a terminal window.
                if libc::setsid() < 0 || libc::ioctl(slave_fd, libc::TIOCSCTTY as _, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            })
            .spawn()
            .unwrap()
    };
    drop(slave);

    let master = std::fs::File::from(master);
    let reader_fd = master.try_clone().unwrap();
    let (tx, rx) = std::sync::mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        let mut f = reader_fd;
        let mut buf = [0u8; 4096];
        while let Ok(n) = f.read(&mut buf) {
            if n == 0 || tx.send(buf[..n].to_vec()).is_err() {
                break;
            }
        }
    });

    let mut out = String::new();
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut resized = false;
    let mut status = None;
    while Instant::now() < deadline {
        while let Ok(chunk) = rx.try_recv() {
            out.push_str(&String::from_utf8_lossy(&chunk));
        }
        if !resized && out.contains("IN-RAW-OK") {
            std::thread::sleep(Duration::from_millis(300));
            let size = libc::winsize {
                ws_row: 40,
                ws_col: 100,
                ws_xpixel: 0,
                ws_ypixel: 0,
            };
            use std::os::fd::AsRawFd;
            unsafe { libc::ioctl(master.as_raw_fd(), libc::TIOCSWINSZ as _, &size) };
            resized = true;
        }
        if let Some(s) = shell.try_wait().unwrap() {
            status = Some(s);
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    if status.is_none() {
        let _ = shell.kill();
        let _ = shell.wait();
    }
    std::thread::sleep(Duration::from_millis(200));
    while let Ok(chunk) = rx.try_recv() {
        out.push_str(&String::from_utf8_lossy(&chunk));
    }
    let _ = std::fs::remove_dir_all(&dir);

    assert!(
        status.is_some(),
        "the run hung (a stopped background job?): {out:?}"
    );
    assert!(
        out.contains("IN-RAW-OK"),
        "raw mode inside the run failed: {out:?}"
    );
    assert!(
        out.contains("IN-WINCH"),
        "the run did not get SIGWINCH on resize: {out:?}"
    );
    assert!(
        out.contains("OUT-BACK-OK"),
        "the shell did not get its terminal back: {out:?}"
    );
}
