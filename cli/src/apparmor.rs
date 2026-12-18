//! `tartaros setup apparmor`: let this binary create user namespaces on a host
//! that restricts them (Ubuntu 23.10+). Needs root; Linux only.

#[cfg(target_os = "linux")]
use std::process::exit;

pub(crate) fn cmd_setup(args: &[String]) -> ! {
    match args.first().map(String::as_str) {
        Some("apparmor") => setup_apparmor(&args[1..]),
        _ => {
            crate::usage(format!("tartaros: usage: tartaros setup apparmor [--print]"));
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn setup_apparmor(_args: &[String]) -> ! {
    crate::refuse(format!("tartaros: AppArmor is Linux only; nothing to set up on this system"));
}

/// First line of the profile `setup apparmor` writes: an existing file without
/// it is someone else's, and is never overwritten.
#[cfg(any(target_os = "linux", test))]
const APPARMOR_HEADER: &str = "# Written by `tartaros setup apparmor`.";
#[cfg(target_os = "linux")]
const APPARMOR_DEST: &str = "/etc/apparmor.d/tartaros";

/// The profile: user namespaces for this binary and nothing else, unconfined
/// otherwise, the shape Ubuntu ships for programs that need them
/// (`/etc/apparmor.d/lxc-usernsexec`). What tartaros runs inherits it, and is
/// still refused new user namespaces by tartaros's own confinement (corpus:
/// `isolation-no-nested-userns`, `seccomp-clone-newuser-denied`).
#[cfg(any(target_os = "linux", test))]
fn apparmor_profile(bin: &std::path::Path) -> String {
    format!(
        "{APPARMOR_HEADER}\n\
         # Lets this binary create the user and mount namespaces it confines with, on a\n\
         # host that restricts them (kernel.apparmor_restrict_unprivileged_userns=1).\n\
         abi <abi/4.0>,\n\
         include <tunables/global>\n\
         \n\
         profile tartaros {} flags=(unconfined) {{\n\
         \x20 userns,\n\
         \n\
         \x20 include if exists <local/tartaros>\n\
         }}\n",
        bin.display()
    )
}

/// Why `bin` must not get the profile, if it must not: one that anyone but root
/// can change, or a path AppArmor cannot name plainly. Granting user namespaces
/// to a binary its user can replace would lift the host's restriction for that
/// user, which is what it is there to prevent. Who can change it is checked
/// first: it is the reason that matters, and an npm install in a user's prefix
/// fails both (`@carlostapiacl` in the path).
#[cfg(any(target_os = "linux", test))]
fn apparmor_unsafe_path(bin: &std::path::Path, meta: impl Fn(&std::path::Path) -> std::io::Result<(u32, u32)>) -> Option<String> {
    let Some(s) = bin.to_str().filter(|s| s.starts_with('/')) else {
        return Some(format!("{} is not an absolute path", bin.display()));
    };
    let mut p = Some(bin);
    while let Some(cur) = p {
        match meta(cur) {
            Ok((uid, mode)) if uid == 0 && mode & 0o022 == 0 => {}
            Ok(_) => return Some(format!("{} can be changed by a user other than root", cur.display())),
            Err(e) => return Some(format!("{}: {e}", cur.display())),
        }
        p = cur.parent();
    }
    if let Some(c) = s.chars().find(|c| !(c.is_ascii_alphanumeric() || "/._+-".contains(*c))) {
        return Some(format!("{s} has `{c}` in it, which an AppArmor profile cannot name without quoting or reads as a pattern"));
    }
    None
}

/// Where to put the copy the refusal asks for: the first of the usual places whose
/// existing directories only root can change (`install -D` makes the rest as root). On
/// a host where `/usr/local/bin` itself is writable by a user, suggesting it again
/// would only be refused again.
#[cfg(any(target_os = "linux", test))]
fn apparmor_install_target(meta: impl Fn(&std::path::Path) -> std::io::Result<(u32, u32)>) -> std::path::PathBuf {
    const CANDIDATES: [&str; 3] = ["/usr/local/bin/tartaros", "/usr/local/libexec/tartaros/tartaros", "/usr/libexec/tartaros/tartaros"];
    CANDIDATES
        .iter()
        .map(std::path::Path::new)
        .find(|candidate| {
            let existing = candidate.ancestors().skip(1).find(|dir| meta(dir).is_ok()).unwrap_or(std::path::Path::new("/"));
            apparmor_unsafe_path(existing, &meta).is_none()
        })
        .unwrap_or(std::path::Path::new(CANDIDATES[2]))
        .to_path_buf()
}

#[cfg(target_os = "linux")]
fn setup_apparmor(args: &[String]) -> ! {
    use std::os::unix::fs::MetadataExt;
    let print_only = args.iter().any(|a| a == "--print");
    if let Some(a) = args.iter().find(|a| *a != "--print") {
        crate::usage(format!("tartaros: setup apparmor: unknown option `{a}`"));
    }
    let bin = std::env::current_exe().and_then(std::fs::canonicalize).unwrap_or_else(|e| {
        crate::refuse(format!("tartaros: cannot tell where this binary is: {e}"));
    });
    if let Some(why) = apparmor_unsafe_path(&bin, |p| std::fs::metadata(p).map(|m| (m.uid(), m.mode()))) {
        crate::refuse(format!(
            "tartaros: refusing: {why}. A profile that grants user namespaces to it would lift the \
             host's restriction for whoever can replace it. Install a copy only root can change, \
             and set up that one:\n  sudo install -D -m755 {} {target}\n  \
             sudo {target} setup apparmor",
            bin.display(),
            target = apparmor_install_target(|p| std::fs::metadata(p).map(|m| (m.uid(), m.mode()))).display()
        ));
    }
    let profile = apparmor_profile(&bin);
    if print_only {
        print!("{profile}");
        eprintln!("tartaros: save it as {APPARMOR_DEST} and load it with: sudo apparmor_parser -r {APPARMOR_DEST}");
        exit(0);
    }
    if !std::path::Path::new("/sys/kernel/security/apparmor").exists() {
        crate::refuse(format!("tartaros: AppArmor is not enabled on this host; nothing to set up"));
    }
    if unsafe { libc::geteuid() } != 0 {
        crate::refuse(format!("tartaros: setup apparmor writes {APPARMOR_DEST}, which needs root:\n  sudo {} setup apparmor\n(or --print to see the profile)", bin.display()));
    }
    if let Ok(old) = std::fs::read_to_string(APPARMOR_DEST) {
        if !old.starts_with(APPARMOR_HEADER) {
            crate::refuse(format!("tartaros: {APPARMOR_DEST} exists and was not written by tartaros; leaving it as it is"));
        }
    }
    if let Err(e) = std::fs::write(APPARMOR_DEST, &profile) {
        crate::refuse(format!("tartaros: writing {APPARMOR_DEST}: {e}"));
    }
    match std::process::Command::new("apparmor_parser").args(["-r", APPARMOR_DEST]).status() {
        Ok(s) if s.success() => {}
        Ok(s) => {
            crate::refuse(format!("tartaros: apparmor_parser -r {APPARMOR_DEST} failed ({s}); the file is written but not loaded"));
        }
        Err(e) => {
            crate::refuse(format!("tartaros: running apparmor_parser: {e}; the file is written but not loaded"));
        }
    }
    println!(
        "tartaros: profile loaded for {} ({APPARMOR_DEST}). `tartaros explain` now says whether runs \
         get their namespaces. A tartaros at another path, or this one moved, needs its own setup.",
        bin.display()
    );
    exit(0);
}


#[cfg(test)]
mod apparmor_tests {
    use super::{apparmor_install_target, apparmor_profile, apparmor_unsafe_path, APPARMOR_HEADER};
    use std::path::Path;

    #[test]
    fn the_profile_grants_userns_to_that_path_and_nothing_else() {
        let p = apparmor_profile(Path::new("/usr/local/bin/tartaros"));
        assert!(p.starts_with(APPARMOR_HEADER));
        assert!(p.contains("profile tartaros /usr/local/bin/tartaros flags=(unconfined) {\n  userns,\n"));
        let rules: Vec<&str> = p.lines().map(str::trim).filter(|l| l.ends_with(',')).collect();
        assert_eq!(rules, ["abi <abi/4.0>,", "userns,"]);
    }

    #[test]
    fn only_a_path_root_alone_can_change_gets_it() {
        let root = |_: &Path| Ok((0, 0o755));
        assert_eq!(apparmor_unsafe_path(Path::new("/usr/local/bin/tartaros"), root), None);
        // A user's npm prefix, a group-writable dir, a world-writable one.
        let home = |p: &Path| Ok((if p.starts_with("/home") && p != Path::new("/home") { 1000 } else { 0 }, 0o755));
        assert!(apparmor_unsafe_path(Path::new("/home/u/.npm/bin/tartaros"), home).is_some());
        let group = |p: &Path| Ok((0, if p == Path::new("/opt/t") { 0o775 } else { 0o755 }));
        assert!(apparmor_unsafe_path(Path::new("/opt/t/tartaros"), group).is_some());
        let tmp = |p: &Path| Ok((0, if p == Path::new("/tmp") { 0o1777 } else { 0o755 }));
        assert!(apparmor_unsafe_path(Path::new("/tmp/tartaros"), tmp).is_some());
        // Names AppArmor would need quoted or would read as a pattern: the message names the character.
        for (odd, c) in [("/opt/my tools/tartaros", "` `"), ("/opt/t*/tartaros", "`*`"), ("/usr/lib/node_modules/@carlostapiacl/tartaros", "`@`")] {
            let why = apparmor_unsafe_path(Path::new(odd), root).expect(odd);
            assert!(why.contains(c), "{why}");
        }
        assert!(apparmor_unsafe_path(Path::new("relative/tartaros"), root).unwrap().contains("not an absolute path"));
        // An npm install in a user's prefix: who can change it is the reason given, not the `@`.
        let npm = "/home/u/.npm-global/lib/node_modules/@carlostapiacl/tartaros-linux-x64/bin/tartaros";
        let why = apparmor_unsafe_path(Path::new(npm), home).unwrap();
        assert!(why.contains("can be changed by a user other than root") && !why.contains("has `@`"), "{why}");
    }

    #[test]
    fn the_copy_goes_where_root_alone_can_change_it() {
        let missing = || Err(std::io::Error::from(std::io::ErrorKind::NotFound));
        let root = |p: &Path| if p.starts_with("/usr/local/libexec") { missing() } else { Ok((0, 0o755)) };
        assert_eq!(apparmor_install_target(root), Path::new("/usr/local/bin/tartaros"));
        // A CI runner: /usr/local/bin is writable by its user, /usr/local is not.
        let runner = |p: &Path| {
            if p.starts_with("/usr/local/libexec") {
                missing()
            } else {
                Ok((if p == Path::new("/usr/local/bin") { 1001 } else { 0 }, 0o755))
            }
        };
        assert_eq!(apparmor_install_target(runner), Path::new("/usr/local/libexec/tartaros/tartaros"));
        let all_local = |p: &Path| Ok((if p.starts_with("/usr/local") { 1001 } else { 0 }, 0o755));
        assert_eq!(apparmor_install_target(all_local), Path::new("/usr/libexec/tartaros/tartaros"));
    }
}
