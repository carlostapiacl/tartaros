//! What a repository the agent creates during the run may hold in `.git/config`.
//!
//! A trusted `git` outside the box reads a repository's config and acts on it:
//! `core.fsmonitor` and `core.hooksPath` run commands on the next `git status`,
//! `include.path` pulls in another file, `remote.<name>.uploadpack` and a
//! `<helper>::<address>` URL start programs on a fetch. So the trust-handoff set
//! holds `.git/config` at any depth, and `git init` or `git clone` inside a
//! writable root used to fail there.
//!
//! The Linux guard lets a config into a repository created during the run only
//! the way git writes one (a lock file renamed onto `config`), and only when
//! every line passes this check: the keys `git init` and `git clone` write, and
//! the few a person sets by hand (`user.name`, a remote, a branch's upstream).
//! Everything else is refused, and so is any text this parser does not read
//! exactly as git would: a line git would accept in a form this file does not
//! expect is refused, never guessed at.

/// The largest config accepted. What `git clone` writes is a few hundred bytes.
pub const MAX_CREATED_REPO_CONFIG: usize = 64 * 1024;

/// Keys allowed in a section without a subsection (`section.key`, lowercase).
const PLAIN: &[(&str, &[&str])] = &[
    (
        "core",
        &[
            "repositoryformatversion",
            "filemode",
            "bare",
            "logallrefupdates",
            "ignorecase",
            "precomposeunicode",
            "symlinks",
            "autocrlf",
            "sparsecheckout",
            "sparsecheckoutcone",
            "sharedrepository",
        ],
    ),
    // Not `partialclone`: with it, `git log -p` or `blame` in the user's
    // editor fetches missing objects from a remote the agent named, with the
    // user's credential helper, without anyone running a fetch.
    ("extensions", &["objectformat", "refstorage"]),
    ("maintenance", &["auto", "strategy"]),
    ("user", &["name", "email"]),
    // git-lfs records its own format version on the first fetch.
    ("lfs", &["repositoryformatversion"]),
];

/// Keys allowed in a section with a subsection (`section.<sub>.key`).
const NAMED: &[(&str, &[&str])] = &[
    ("remote", &["url", "pushurl", "fetch", "push", "tagopt", "mirror", "prune"]),
    ("branch", &["remote", "pushremote", "merge", "rebase", "description", "vscode-merge-base"]),
    ("submodule", &["url", "active"]),
    ("lfs", &["access", "locksverify"]),
];

/// Keys whose value is a URL git may hand to a transport. A branch's
/// `remote` names a remote, and a name git does not find as `[remote]` is
/// taken as a URL.
const URL_KEYS: &[&str] = &["url", "pushurl", "remote", "pushremote"];

/// URL schemes git handles itself. Any other `<scheme>://` and every
/// `<helper>::<address>` starts `git-remote-<scheme>` from the user's PATH.
const SCHEMES: &[&str] = &["https", "http", "ssh", "git", "file", "git+ssh", "ssh+git"];

/// A URL, scp-style address, path or remote name git reaches by itself.
fn plain_transport(v: &str) -> bool {
    if v.starts_with('-') || v.contains("::") || v.chars().any(|c| c.is_ascii_control()) {
        return false;
    }
    match v.find("://") {
        Some(i) => SCHEMES.contains(&v[..i].to_ascii_lowercase().as_str()),
        None => true,
    }
}

/// Whether `text` may be the `.git/config` of a repository the agent created
/// during the run. `Err` names the first line refused and why.
pub fn check_created_repo_config(text: &[u8]) -> Result<(), String> {
    if text.len() > MAX_CREATED_REPO_CONFIG {
        return Err(format!("larger than {MAX_CREATED_REPO_CONFIG} bytes"));
    }
    if text.contains(&0) {
        return Err("holds a NUL byte".into());
    }
    if text.starts_with(b"\xEF\xBB\xBF") {
        return Err("starts with a byte-order mark".into());
    }
    let mut section: Option<(String, bool)> = None;
    for (i, raw) in text.split(|b| *b == b'\n').enumerate() {
        let n = i + 1;
        let line = trim_start(raw);
        if line.is_empty() || line[0] == b'#' || line[0] == b';' {
            continue;
        }
        if line[0] == b'[' {
            section = Some(header(line).map_err(|e| format!("line {n}: {e}"))?);
            continue;
        }
        let Some((name, named)) = &section else {
            return Err(format!("line {n}: a key before any section"));
        };
        let (key, value) = entry(line).map_err(|e| format!("line {n}: {e}"))?;
        let allowed = if *named { NAMED } else { PLAIN };
        let ok = allowed.iter().any(|(s, keys)| s == name && keys.contains(&key.as_str()));
        if !ok {
            let shown = if *named { format!("{name}.<name>.{key}") } else { format!("{name}.{key}") };
            return Err(format!("line {n}: `{shown}` is not a key a new repository needs"));
        }
        if *named && URL_KEYS.contains(&key.as_str()) && !plain_transport(&value.unwrap_or_default()) {
            return Err(format!("line {n}: `{name}.<name>.{key}` names a transport helper or an option"));
        }
    }
    Ok(())
}

/// git's own `isspace` (sane-ctype.h): space, \t, \n and \r, not \v or \f.
fn is_space(b: u8) -> bool {
    matches!(b, b' ' | b'\t' | b'\n' | b'\r')
}

fn trim_start(s: &[u8]) -> &[u8] {
    let i = s.iter().position(|b| !is_space(*b)).unwrap_or(s.len());
    &s[i..]
}

/// The rest of a line after a header or a value may hold only whitespace and a
/// comment.
fn only_comment(rest: &[u8]) -> bool {
    let r = trim_start(rest);
    r.is_empty() || r[0] == b'#' || r[0] == b';'
}

/// `[section]` or `[section "subsection"]`, alone on its line (git would read
/// a key after the `]`; it is refused here). The section, lowercased, and
/// whether it has a subsection. The legacy `[section.sub]` form is refused.
fn header(line: &[u8]) -> Result<(String, bool), &'static str> {
    let mut i = 1;
    let start = i;
    while i < line.len() && (line[i].is_ascii_alphanumeric() || line[i] == b'-') {
        i += 1;
    }
    if i == start {
        return Err("a section header without a name");
    }
    let name = String::from_utf8_lossy(&line[start..i]).to_ascii_lowercase();
    match line.get(i) {
        Some(b']') => {
            if !only_comment(&line[i + 1..]) {
                return Err("text after a section header");
            }
            Ok((name, false))
        }
        Some(b) if is_space(*b) => {
            while i < line.len() && is_space(line[i]) {
                i += 1;
            }
            if line.get(i) != Some(&b'"') {
                return Err("a subsection that is not quoted");
            }
            i += 1;
            loop {
                match line.get(i) {
                    None => return Err("an unterminated subsection"),
                    Some(b'\\') => {
                        if i + 1 >= line.len() {
                            return Err("an unterminated subsection");
                        }
                        i += 2;
                    }
                    Some(b'"') => break,
                    Some(_) => i += 1,
                }
            }
            if line.get(i + 1) != Some(&b']') {
                return Err("text between a subsection and `]`");
            }
            if !only_comment(&line[i + 2..]) {
                return Err("text after a section header");
            }
            Ok((name, true))
        }
        _ => Err("a section header git would not read as written here"),
    }
}

/// `key`, `key = value` or `key=value`: the key lowercased, and the value as
/// git reads it (quotes and escapes resolved, comments and trailing whitespace
/// dropped). A value continued on the next line (`\` at its end) is refused.
fn entry(line: &[u8]) -> Result<(String, Option<String>), &'static str> {
    if !line[0].is_ascii_alphabetic() {
        return Err("a line that is not a key");
    }
    let mut i = 0;
    while i < line.len() && (line[i].is_ascii_alphanumeric() || line[i] == b'-') {
        i += 1;
    }
    let key = String::from_utf8_lossy(&line[..i]).to_ascii_lowercase();
    while i < line.len() && is_space(line[i]) {
        i += 1;
    }
    if i == line.len() {
        return Ok((key, None));
    }
    match line[i] {
        // git stops at `key ;comment` ("bad config line"): refused here too.
        b'=' => i += 1,
        _ => return Err("a key followed by something other than `=`"),
    }
    let mut out = Vec::new();
    let mut quoted = false;
    let mut pending_space = 0usize;
    while i < line.len() {
        let c = line[i];
        i += 1;
        if !quoted && (c == b'#' || c == b';') {
            break;
        }
        if !quoted && is_space(c) {
            if !out.is_empty() {
                pending_space += 1;
            }
            continue;
        }
        out.extend(std::iter::repeat_n(b' ', pending_space));
        pending_space = 0;
        match c {
            b'"' => quoted = !quoted,
            b'\\' => {
                let Some(&e) = line.get(i) else { return Err("a value continued on the next line") };
                i += 1;
                out.push(match e {
                    b'\\' => b'\\',
                    b'"' => b'"',
                    b'n' => b'\n',
                    b't' => b'\t',
                    b'b' => 8,
                    _ => return Err("an escape git does not accept"),
                });
            }
            _ => out.push(c),
        }
    }
    if quoted {
        return Err("an unterminated quote");
    }
    Ok((key, Some(String::from_utf8_lossy(&out).into_owned())))
}

#[cfg(test)]
mod tests {
    use super::check_created_repo_config as check;

    #[test]
    fn what_git_init_and_clone_write_passes() {
        let init = b"[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n\tlogallrefupdates = true\n";
        assert_eq!(check(init), Ok(()));
        let mac = b"[core]\n\trepositoryformatversion = 1\n\tignorecase = true\n\tprecomposeunicode = true\n[extensions]\n\tobjectformat = sha256\n\trefstorage = reftable\n";
        assert_eq!(check(mac), Ok(()));
        let clone = b"[core]\n\tbare = false\n[remote \"origin\"]\n\turl = https://github.com/o/r.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n[user]\n\tname = \"A B\" ; c\n\temail = a@b\n";
        assert_eq!(check(clone), Ok(()));
        let scp = b"[remote \"o\"]\n\turl = git@github.com:o/r.git\n[submodule \"x\"]\n\turl = ../x\n\tactive = true\n";
        assert_eq!(check(scp), Ok(()));
        assert_eq!(check(b""), Ok(()));
        assert_eq!(check(b"# only a comment\n\n"), Ok(()));
    }

    #[test]
    fn keys_that_run_or_load_something_are_refused() {
        for bad in [
            &b"[core]\n\tfsmonitor = touch /tmp/x\n"[..],
            b"[core]\n\thooksPath = /tmp/h\n",
            b"[core]\n\tsshCommand = sh -c x\n",
            b"[core]\n\tpager = x\n",
            b"[core]\n\tworktree = /\n",
            b"[include]\n\tpath = ../evil\n",
            b"[includeIf \"gitdir:/\"]\n\tpath = ../evil\n",
            b"[remote \"o\"]\n\tuploadpack = touch /tmp/x\n",
            b"[remote \"o\"]\n\tvcs = x\n",
            b"[submodule \"x\"]\n\tupdate = !touch /tmp/x\n",
            b"[filter \"lfs\"]\n\tclean = x\n",
            b"[diff \"x\"]\n\ttextconv = x\n",
            b"[alias]\n\tst = !x\n",
            b"[credential]\n\thelper = !x\n",
            b"[extensions]\n\tworktreeConfig = true\n",
            b"[gpg]\n\tprogram = x\n",
            b"[user]\n\tsigningkey = x\n",
            b"[extensions]\n\tpartialClone = origin\n",
            b"[remote \"o\"]\n\tpromisor = true\n",
        ] {
            assert!(check(bad).is_err(), "{}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn case_does_not_hide_a_key() {
        assert!(check(b"[CORE]\n\tFSMONITOR = x\n").is_err());
        assert!(check(b"[Core]\n\tFileMode = false\n").is_ok());
    }

    #[test]
    fn urls_that_start_a_helper_or_an_option_are_refused() {
        for v in ["ext::sh -c touch% /tmp/x", "fd::3", "x::https://h/r", "-uhttps://h", "--upload-pack=touch"] {
            let t = format!("[remote \"o\"]\n\turl = {v}\n");
            assert!(check(t.as_bytes()).is_err(), "{v}");
            let t = format!("[remote \"o\"]\n\tpushurl = \"{v}\"\n");
            assert!(check(t.as_bytes()).is_err(), "{v}");
        }
        assert!(check(b"[remote \"o\"]\n\turl = e\"x\"t::sh\n").is_err(), "quotes resolved before the check");
        for v in ["foo://h/r", "ext::sh", "x::y"] {
            let t = format!("[branch \"main\"]\n\tremote = {v}\n");
            assert!(check(t.as_bytes()).is_err(), "branch remote {v}");
            let t = format!("[remote \"o\"]\n\turl = {v}\n");
            assert!(check(t.as_bytes()).is_err(), "url {v}");
        }
        for v in ["origin", "upstream/fork", "https://h/r", "HTTPS://h/r", "git@h:o/r.git", "/srv/r.git", "../r", "file:///srv/r"] {
            let t = format!("[branch \"main\"]\n\tremote = {v}\n[remote \"o\"]\n\turl = {v}\n");
            assert_eq!(check(t.as_bytes()), Ok(()), "{v}");
        }
    }

    #[test]
    fn forms_git_reads_differently_are_refused() {
        for bad in [
            &b"[core] fsmonitor = x\n"[..],
            b"[core]fsmonitor=x\n",
            b"[core.x]\n\tbare = false\n",
            b"[remote \"o\"] url = x\n",
            b"[remote \"o]\n",
            b"[remote o]\n",
            b"fsmonitor = x\n",
            b"[core]\n\tbare = fal\\\nse\n",
            b"[core]\n\tbare = \"false\n",
            b"[core]\n\tbare = \\q\n",
            b"[core]\n\t-bare = x\n",
            b"[core]\n\tbare : x\n",
            b"\xEF\xBB\xBF[core]\n",
            b"[core]\n\tbare = false\0\n",
            b"[core]\n\tbare ;c\n",
            b"\x0b[core]\n",
            b"[core]\n\x0c\tbare = false\n",
        ] {
            assert!(check(bad).is_err(), "{:?}", String::from_utf8_lossy(bad));
        }
    }

    #[test]
    fn a_carriage_return_does_not_split_a_line() {
        // git reads `\r` as whitespace inside a line, not as its end: what
        // follows it is still the value of `bare`, not a new key.
        assert!(check(b"[core]\n\tbare = false\r\tfsmonitor = x\n").is_ok());
        assert!(check(b"[core]\r\n\tbare = false\r\n").is_ok());
        assert!(check(b"[core]\r\tfsmonitor = x\n").is_err(), "text after the header");
    }

    #[test]
    fn a_large_config_is_refused() {
        let big = format!("[user]\n\tname = {}\n", "a".repeat(super::MAX_CREATED_REPO_CONFIG));
        assert!(check(big.as_bytes()).is_err());
    }
}
