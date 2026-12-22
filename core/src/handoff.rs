//! The trust-handoff set: files a trusted tool outside the sandbox later runs or
//! loads, and the walk that protects them at any depth under each writable root.

use crate::Access;
use crate::FsRule;
use std::path::Path;
use std::path::PathBuf;
use crate::Policy;
use crate::paths::resolve_best_effort;

/// Files a *trusted tool outside the sandbox* later runs, loads, or scans,
/// expressed relative to a directory. These are the real escape surface.
///
/// `.git/hooks` and `.git/config` are handled separately, per git repo found,
/// so they protect nested repos too.
pub const HANDOFF_CONFIG_NAMES: &[&str] = &[
    // Agent/MCP config a trusted agent later loads and ACTS ON (launches an MCP
    // server, runs a slash-command, loads a skill/subagent) — passive RCE across
    // the trust boundary if the sandboxed agent can plant them.
    ".mcp.json",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".claude/commands",
    ".claude/agents",
    ".claude/skills",
    ".claude/hooks",
    // Codex CLI config/prompts a trusted Codex run later loads and acts on —
    // the same passive-RCE surface as .claude, protected as a whole directory.
    ".codex",
    // goose loads from the project: plugins (`.agents/plugins`, whose
    // `hooks/hooks.json` runs shell commands at session start), skills, agents
    // and recipes (`.agents/*`, `.goose/*`; a recipe declares extensions it
    // starts), all enabled by default. Whole directories, like `.codex`.
    // `.config/goose` holds the project plugin settings (`settings.json`,
    // `settings.local.json`) that decide which of them are on; under HOME it is
    // also the user config whose `config.yaml` lists the extensions goose starts.
    // Only that subdirectory: the rest of `.config/` is ordinary project files.
    ".agents",
    ".goose",
    ".config/goose",
    // OpenCode walks from the session's directory up to `/` and, in every
    // directory on the way, loads `opencode.json`/`opencode.jsonc` and
    // `.opencode/` (packages/core/src/config/discovery.ts:13,92-93 with
    // packages/util/src/fs-util.ts:149-169, no stop). From `.opencode/` it loads
    // `opencode.json(c)` (config.ts:301-308), plugins (`plugin`/`plugins`,
    // plugin/source-directory.ts:7, code it imports and runs), agents
    // (`agent(s)`, `mode(s)`), commands and skills; a config file declares local
    // MCP servers (commands OpenCode starts), plugins and the shell. A session
    // in a subdirectory loads that subdirectory's ones too, so all of them are
    // protected at any depth, `.opencode` as a whole directory like `.codex`.
    // `.config/opencode` is the user config (`$XDG_CONFIG_HOME/opencode`) when
    // the workspace is HOME, as `.config/goose` is for goose.
    ".opencode",
    "opencode.json",
    "opencode.jsonc",
    ".config/opencode",
    // Editor auto-run surfaces: tasks/launch/extensions and workspace files a
    // trusted editor runs or trusts on open. Protected as whole directories, since
    // the auto-run surface is more than three JSON files (extensions.json,
    // *.code-workspace, .idea/runConfigurations, …).
    ".vscode",
    ".idea",
    // Git hooks relocated via core.hooksPath (Husky and friends).
    ".husky",
    // Git handoff beyond hooks/config: clean/smudge filters, submodule URLs.
    ".gitattributes",
    ".gitmodules",
    // Shell-into-the-repo and commit-time runners.
    ".envrc",
    ".pre-commit-config.yaml",
    // CI that a host runner later executes.
    ".github/workflows",
];

/// Within any git repository, the files a later `git` invocation executes or
/// reads from the host, outside the box. `commondir` is read in every gitdir,
/// not only a linked worktree's: when it is there git takes the config and the
/// hooks from the directory it names, so writing it points a trusted `git` at
/// whatever the agent put there.
pub const HANDOFF_GIT_NAMES: &[&str] = &[".git/hooks", ".git/config", ".git/config.worktree", ".git/commondir"];

/// What git reads, per linked worktree, from `.git/worktrees/<name>/`:
/// `config.worktree` is config (`core.hooksPath`), and `commondir` names the
/// gitdir whose hooks and config the worktree uses. Either one, written, points
/// a trusted `git` in that worktree at hooks the agent planted.
pub const HANDOFF_WORKTREE_NAMES: &[&str] = &["config.worktree", "commondir"];

/// Directory handoff surfaces, as path SUFFIXES. If a writable root is named
/// *inside* one of these (e.g. a root under `<repo>/.git/hooks/`), the downward
/// walk from that root never sees the enclosing surface, so it would be granted
/// wholesale — letting the agent plant a hook through a root nobody should have
/// put there. These suffixes let the policy detect that upward and deny the root.
/// Only directories a trusted tool later *runs from* are listed; `.git/objects`,
/// `.git/refs`, … are deliberately absent (a root there is legitimate).
pub const HANDOFF_DIR_SUFFIXES: &[&str] = &[
    ".git/hooks",
    ".claude/commands", ".claude/agents", ".claude/skills", ".claude/hooks",
    ".codex", ".vscode", ".idea", ".husky", ".github/workflows",
    ".agents", ".goose", ".config/goose",
    ".opencode", ".config/opencode",
];

/// Per-USER startup/config files a trusted tool or the host's next shell later
/// runs or sources, when the workspace is (or becomes) HOME or a tool reads them
/// from the directory: shell rc files and per-user tool config with run-command
/// hooks (`.gitconfig` core.fsmonitor/core.pager, `.ripgreprc` pre-processor).
///
/// These are NOT in the default handoff set because protecting them breaks the
/// legitimate case of editing one's own dotfiles inside the sandbox (a dotfiles
/// repo is exactly a writable root full of these names). They are an OPT-IN:
/// `Policy::protect_home_handoff` adds them to the deny set, for when the
/// workspace is known not to be a dotfiles repo and the home-handoff surface is
/// in scope. Denied even if absent, like the config names.
pub const HANDOFF_HOME_NAMES: &[&str] = &[
    ".bashrc", ".bash_profile", ".zshrc", ".zprofile", ".profile",
    ".gitconfig", ".ripgreprc",
    // What the user's session starts by itself at the next login: systemd user
    // units, XDG autostart entries, environment.d (which can set LD_PRELOAD for
    // every user service), and macOS launch agents.
    ".config/systemd/user", ".local/share/systemd/user", ".config/autostart",
    ".config/environment.d", "Library/LaunchAgents",
];

/// How deep the walk for nested markers goes. A real tree rarely nests repos
/// deeper than this; the bound keeps a pathological tree from stalling us.
/// Bound on the handoff-discovery walk (guards against pathological depth and
/// recursion blow-up). Real repositories are far shallower; a tree that exceeds
/// this is handled fail-safe (see `walk`) rather than silently left writable.
pub(crate) const MAX_WALK_DEPTH: usize = 64;


impl Policy {
    /// Whether the trust-handoff set applies. Always, except in a security-bench
    /// build that turns it off for `--mutate` (feature `mutation-testing`).
    pub fn trust_handoff_on(&self) -> bool {
        #[cfg(feature = "mutation-testing")]
        {
            !self.mutation_drop_trust_handoff
        }
        #[cfg(not(feature = "mutation-testing"))]
        {
            true
        }
    }

    /// The absent top-level trust-handoff config paths that
    /// `materialize_absent_handoff` would create (files, and dirs for the ones
    /// ending without an extension like `.github/workflows`).
    pub fn handoff_placeholders(&self) -> Vec<PathBuf> {
        if !self.trust_handoff_on() {
            return Vec::new();
        }
        let mut out = Vec::new();
        let names = self.handoff_config_names();
        for root in &self.writable_roots {
            for name in &names {
                let p = root.join(name);
                if !p.exists() {
                    out.push(p);
                }
            }
            if self.protect_home_handoff {
                for name in HANDOFF_HOME_NAMES {
                    let p = root.join(name);
                    if !p.exists() {
                        out.push(p);
                    }
                }
            }
        }
        out
    }
}


pub(crate) fn deny(path: PathBuf, even_if_absent: bool) -> FsRule {
    FsRule { path, access: Access::Deny, even_if_absent }
}

/// Is this writable root named inside a directory handoff surface? True when a
/// STRICT ancestor of the root (its real path) ends with one of
/// `HANDOFF_DIR_SUFFIXES` (`<…>/.git/hooks`, `<…>/.vscode`, …). The root itself
/// is not a surface — a root that *is* exactly `.git/hooks` is handled by the
/// downward walk; here we catch a root planted *below* one.
pub(crate) fn root_inside_handoff_surface(root: &Path) -> bool {
    let real = resolve_best_effort(root);
    let mut anc = real.parent();
    while let Some(a) = anc {
        if HANDOFF_DIR_SUFFIXES.iter().any(|suf| a.ends_with(suf)) {
            return true;
        }
        anc = a.parent();
    }
    false
}

/// Carve the Landlock write allow-list for one root (see
/// [`Policy::linux_write_allowlist`]).
pub(crate) fn carve(dir: &Path, denied: &[PathBuf], out: &mut Vec<PathBuf>) {
    // This dir is itself a protected path: grant nothing here.
    if denied.iter().any(|d| d == dir) {
        return;
    }
    // Does any protected path lie strictly under this dir?
    let has_denied_below = denied.iter().any(|d| d.starts_with(dir) && d != dir);
    if !has_denied_below {
        // Safe subtree: grant the whole thing.
        out.push(dir.to_path_buf());
        return;
    }
    // A protected path is below: cannot grant this dir wholesale. Recurse into
    // children, granting the safe ones and carving the unsafe branch. Files
    // directly in this dir are not granted (the documented tradeoff).
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.file_type().is_symlink() {
            // Never grant a symlink entry: the rule would be opened through the
            // link and land on its TARGET, which may be a denied path or lie
            // outside the territory. The target keeps whatever its own real path
            // is granted (reads and writes through the link check the target).
            continue;
        }
        if !meta.is_dir() {
            // A regular file here that is not itself denied stays writable.
            if !denied.iter().any(|d| d == &path) {
                out.push(path);
            }
            continue;
        }
        carve(&path, denied, out);
    }
}

/// Expand one writable root into its trust-handoff denies. `open` holds the
/// resolved `handoff_exempt` and `handoff_scratch` directories: the walk does
/// not enter them, and a rule that lands in one is left out, as the caller's
/// filter did before (see [`Out`]). A root that is itself open (a scratch root)
/// is not walked at all.
pub(crate) fn expand_root(root: &Path, names: &[&str], home: bool, open: &[PathBuf], out: &mut Vec<FsRule>) {
    expand_root_with(root, names, home, open, walk_threads(), out);
}

thread_local! {
    static WALKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How many times [`crate::Policy::trust_handoff_rules`] walked the writable
/// roots on this thread. A test reads it before and after planning a run to
/// hold the run to one walk of the tree (CHANGELOG 0.1.0-alpha.39).
#[doc(hidden)]
pub fn handoff_walks_on_this_thread() -> usize {
    WALKS.with(|w| w.get())
}

pub(crate) fn count_walk() {
    WALKS.with(|w| w.set(w.get() + 1));
}

/// How many threads the walk may use on a large tree: listing directories is
/// waiting on the filesystem, which several threads do side by side. Up to 8;
/// `TARTAROS_WALK_THREADS` sets it (1 on a spinning disk, where reading in
/// parallel only moves the head more).
fn walk_threads() -> usize {
    if let Some(n) = std::env::var("TARTAROS_WALK_THREADS").ok().and_then(|v| v.trim().parse::<usize>().ok()) {
        return n.clamp(1, 64);
    }
    std::thread::available_parallelism().map_or(1, |n| n.get()).clamp(1, 8)
}

/// Directories read on the calling thread before the walk starts more: a
/// project tree is done by then, without paying for a thread.
const WALK_ALONE: usize = 256;

/// [`expand_root`] on at most `threads` threads (1: all on the calling one).
/// The rules are the same whatever the number: each directory gives its own,
/// and the caller sorts them.
pub(crate) fn expand_root_with(root: &Path, names: &[&str], home: bool, open: &[PathBuf], threads: usize, out: &mut Vec<FsRule>) {
    let real = resolve_best_effort(root);
    if is_open(&real, open) {
        return;
    }
    // The first component of every name the walk asks a listing about.
    let home_names: &[&str] = if home { HANDOFF_HOME_NAMES } else { &[] };
    let mut firsts: Vec<&str> = names.iter().chain(home_names).map(|n| n.split('/').next().unwrap_or(n)).chain([".git"]).filter(|f| !f.is_empty()).collect();
    firsts.sort_unstable();
    firsts.dedup();
    let mut seen: Vec<PathBuf> = Vec::new();
    let mut stack: Vec<Dir> = vec![Dir { path: root.to_path_buf(), real, depth: 0 }];
    let mut alone = 0;
    while let Some(d) = stack.pop() {
        visit(&d, names, home, &firsts, &mut Out { open, rules: out }, &mut stack, &mut seen);
        alone += 1;
        if alone >= WALK_ALONE && threads > 1 && stack.len() > 1 {
            break;
        }
    }
    if !stack.is_empty() {
        let queue = std::sync::Mutex::new(Queue { dirs: stack, busy: 0 });
        let more = std::sync::Condvar::new();
        let work = || {
            let (mut rules, mut seen, mut below) = (Vec::new(), Vec::new(), Vec::new());
            loop {
                let next = {
                    let mut q = queue.lock().unwrap_or_else(|e| e.into_inner());
                    loop {
                        if let Some(d) = q.dirs.pop() {
                            q.busy += 1;
                            break Some(d);
                        }
                        if q.busy == 0 {
                            break None;
                        }
                        q = more.wait(q).unwrap_or_else(|e| e.into_inner());
                    }
                };
                let Some(d) = next else { break };
                // A panic here must not leave the others waiting on a directory
                // that will never be done: mark it done, wake them, then go on
                // panicking (the scope re-raises it).
                let read = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    visit(&d, names, home, &firsts, &mut Out { open, rules: &mut rules }, &mut below, &mut seen)
                }));
                let mut q = queue.lock().unwrap_or_else(|e| e.into_inner());
                if let Err(panic) = read {
                    q.busy -= 1;
                    q.dirs.clear();
                    drop(q);
                    more.notify_all();
                    std::panic::resume_unwind(panic);
                }
                let added = below.len();
                q.dirs.append(&mut below);
                q.busy -= 1;
                let over = q.busy == 0 && q.dirs.is_empty();
                drop(q);
                // Wake a waiting thread per new directory, and all of them when
                // nothing is left to read, so they can finish.
                if over {
                    more.notify_all();
                } else {
                    for _ in 0..added.min(threads) {
                        more.notify_one();
                    }
                }
            }
            (rules, seen)
        };
        let done: Vec<(Vec<FsRule>, Vec<PathBuf>)> = std::thread::scope(|scope| {
            // As many as the system gives: a thread it refuses (a process
            // limit) leaves the work to the others, and with none at all the
            // calling thread does it.
            let workers: Vec<_> = (0..threads).map_while(|_| std::thread::Builder::new().spawn_scoped(scope, work).ok()).collect();
            if workers.is_empty() {
                return vec![work()];
            }
            workers.into_iter().map(|w| w.join().unwrap_or_else(|e| std::panic::resume_unwind(e))).collect()
        });
        for (rules, more_seen) in done {
            out.extend(rules);
            seen.extend(more_seen);
        }
    }
    #[cfg(test)]
    crate::tests::WALKED.with(|w| w.borrow_mut().extend(seen));
    #[cfg(not(test))]
    drop(seen);
}

/// A directory still to read: as named under its root, resolved, and how deep.
struct Dir {
    path: PathBuf,
    real: PathBuf,
    depth: usize,
}

/// The directories the parallel walk has yet to read, and how many threads are
/// reading one (whose subdirectories may still come): the walk is over when
/// both are none.
struct Queue {
    dirs: Vec<Dir>,
    busy: usize,
}

/// Whether the resolved directory `real` lies in one of the `open` ones.
pub(crate) fn is_open(real: &Path, open: &[PathBuf]) -> bool {
    open.iter().any(|o| real.starts_with(o))
}

/// Where the walk puts its rules, leaving out the ones in an open directory.
/// A rule is checked on its real path: known without a system call when the
/// walk can tell no symlink is on the way (`push_at`), resolved otherwise
/// (`push`). The same answer as resolving every rule, which with hundreds of
/// thousands of nested rules cost ten times the walk.
struct Out<'a> {
    open: &'a [PathBuf],
    rules: &'a mut Vec<FsRule>,
}

impl Out<'_> {
    /// A rule whose real path is not known: resolved when there is an open
    /// directory it could land in.
    fn push(&mut self, rule: FsRule) {
        if self.open.is_empty() || !is_open(&resolve_best_effort(&rule.path), self.open) {
            self.rules.push(rule);
        }
    }

    /// A rule whose real path is `real`.
    fn push_at(&mut self, rule: FsRule, real: &Path) {
        if self.open.is_empty() || !is_open(real, self.open) {
            self.rules.push(rule);
        }
    }

    fn extend(&mut self, rules: Vec<FsRule>) {
        for r in rules {
            self.push(r);
        }
    }
}

/// One directory's entries, read once: what the walk asks of each handoff name
/// (is it there, is it a symlink, a directory) is answered from the listing
/// instead of a system call per name, and per entry from its directory-entry
/// type instead of a `stat`.
/// Each entry's type, by name (None: not read).
type Entries = std::collections::HashMap<std::ffi::OsString, Option<std::fs::FileType>>;

/// The entries, the asked-about names listed only in another case, and
/// whether a name has a byte outside ASCII.
struct Listing<'a>(Option<(Entries, Vec<&'a str>, bool)>);

impl<'a> Listing<'a> {
    /// `firsts`: the names the walk will ask about. One listed in another case
    /// is noted, compared only with entries of its length and first letter.
    fn read(dir: &Path, firsts: &[&'a str]) -> Self {
        let Ok(entries) = std::fs::read_dir(dir) else { return Listing(None) };
        let mut map = std::collections::HashMap::new();
        let mut other_case: Vec<&'a str> = Vec::new();
        let mut unicode = false;
        for entry in entries.flatten() {
            let name = entry.file_name();
            let b = name.as_encoded_bytes();
            unicode |= !b.is_ascii();
            for f in firsts {
                let fb = f.as_bytes();
                if b.len() == fb.len() && b[0].eq_ignore_ascii_case(&fb[0]) && b != fb && b.eq_ignore_ascii_case(fb) {
                    other_case.push(f);
                }
            }
            map.insert(name, entry.file_type().ok());
        }
        Listing(Some((map, other_case, unicode)))
    }

    /// The type of `name` here, or None when it is not here. Unknown (the
    /// directory could not be listed, or the entry's type not read) is
    /// `Some(None)`: ask the filesystem. So is a name listed only in another
    /// case (`.GIT`, `.VSCode`): on a case-insensitive filesystem (NTFS, APFS,
    /// an ext4 casefold directory) `dir/.git` opens it, and only the filesystem
    /// can say whether it does here. In a directory with a name outside ASCII
    /// every name not listed as asked is asked of the filesystem: Unicode case
    /// folding maps some of those onto ASCII (U+212A KELVIN SIGN is `k`, U+017F
    /// LONG S is `s` on NTFS), which a byte comparison cannot see.
    fn get(&self, name: &std::ffi::OsStr) -> Option<Option<std::fs::FileType>> {
        match &self.0 {
            Some((map, other_case, unicode)) => match map.get(name) {
                Some(t) => Some(*t),
                None if *unicode || other_case.iter().any(|f| name == std::ffi::OsStr::new(f)) => Some(None),
                None => None,
            },
            None => Some(None),
        }
    }
}

/// One directory of the walk. Protect a repo's git handoff files if the
/// directory is a git repo, and the config handoff files (see below), and put
/// the subdirectories to walk in `below`. `d.real` is `d.path` resolved: the
/// walk follows no symlink, so it is the resolved root joined with the same
/// names, and the check against `open` costs no system call. `seen` records the
/// directory, for tests.
fn visit(d: &Dir, names: &[&str], home: bool, firsts: &[&str], out: &mut Out, below: &mut Vec<Dir>, seen: &mut Vec<PathBuf>) {
    let (dir, real, depth) = (d.path.as_path(), d.real.as_path(), d.depth);
    if cfg!(test) {
        seen.push(real.to_path_buf());
    }
    if depth > MAX_WALK_DEPTH {
        // Fail-safe: beyond the discovery bound we cannot verify which
        // trust-handoff paths live below, so deny write to the whole subtree
        // instead of silently leaving it writable. The carve excludes it, so a
        // deep `.git/hooks` can never become writable just by being far down.
        out.push_at(deny(dir.to_path_buf(), true), real);
        return;
    }
    let listing = Listing::read(dir, firsts);
    // A git repo is a directory holding `.git`, a directory or a file
    // (`gitdir:` for submodules and worktrees), followed if it is a symlink.
    let dotgit = dir.join(".git");
    let git = match listing.get(std::ffi::OsStr::new(".git")) {
        None => None,
        Some(Some(t)) if t.is_dir() => Some(false),
        Some(Some(t)) if t.is_file() => Some(true),
        Some(_) => {
            if dotgit.is_dir() {
                Some(false)
            } else if dotgit.is_file() {
                Some(true)
            } else {
                None
            }
        }
    };
    match git {
        Some(true) => {
            // Worktree / submodule: `.git` is a FILE holding `gitdir: <path>`.
            // Rewriting it repoints the repo at attacker-controlled hooks, so deny
            // writing the pointer itself...
            out.push(deny(dotgit.clone(), true));
            // ...and follow the pointer: if the real gitdir falls under a writable
            // root, its hooks/config are a live handoff surface that nothing else
            // protects (that directory has no `.git` of its own, so the walk never
            // sees it as a repo). Deny them at the resolved location.
            if let Some(gitdir) = read_gitdir_pointer(&dotgit, dir) {
                out.push(deny(gitdir.join("hooks"), true));
                out.push(deny(gitdir.join("config"), true));
                // A linked worktree's gitdir is `<main>/.git/worktrees/<name>`.
                for name in HANDOFF_WORKTREE_NAMES {
                    out.push(deny(gitdir.join(name), true));
                }
                let mut modules = Vec::new();
                deny_git_modules_handoff(&gitdir.join("modules"), 0, &mut modules);
                out.extend(modules);
            }
        }
        Some(false) => {
            for name in HANDOFF_GIT_NAMES {
                out.push(deny(dir.join(name), true));
            }
            // Submodule gitdirs live under `.git/modules/<name>/…`; their hooks and
            // config are the same handoff surface. Deny those (leaving objects/refs
            // writable so submodule operations still work).
            let mut more = Vec::new();
            deny_git_modules_handoff(&dotgit.join("modules"), 0, &mut more);
            deny_git_worktrees_handoff(&dotgit.join("worktrees"), &mut more);
            out.extend(more);
        }
        None => {}
    }
    let home_names: &[&str] = if home { HANDOFF_HOME_NAMES } else { &[] };
    // Where an absent name gets a rule: a writable root, a repository's
    // directory, and anything inside a `.git` (a root named in one), whose
    // absent paths the Linux placeholders hold. Inside one as resolved or as
    // spelled (a root given as `w/.git/..`): the placeholders read the
    // spelling.
    let in_dotgit = |p: &Path| p.components().any(|c| c.as_os_str() == ".git");
    let holds_absent = depth == 0 || git.is_some() || listing.get(std::ffi::OsStr::new(".git")).is_some() || in_dotgit(real) || in_dotgit(dir);
    for name in names.iter().chain(home_names) {
        let mut comps = Path::new(name).components();
        let Some(first) = comps.next() else { continue };
        let kind = listing.get(first.as_os_str());
        // A handoff name whose first component is a symlink that resolves nowhere (a
        // cycle like `.claude -> .claude-x -> .claude`, or a dangling link) has no
        // inode to protect behind it. Deny the link entry itself, so it cannot be
        // dropped and replaced by a real directory, and where it points, so a
        // dangling target cannot be created: fail closed.
        let link = dir.join(first);
        let maybe_link = matches!(kind, Some(None)) || matches!(kind, Some(Some(t)) if t.is_symlink());
        if maybe_link && unresolvable_link(&link) {
            out.push(deny(resolve_best_effort(&link), true));
            out.push(deny(link, true));
        }
        // Every config name that is there is denied, at any depth. One that is
        // absent is denied where a backend holds an absent path, with a
        // placeholder or an ACL: at a writable root and in a git repository's
        // directory. Below those, a name made later is refused by name, at the
        // moment it is made (the Linux guard, the macOS patterns); a rule per
        // absent name in every directory (two dozen per directory, hundreds of
        // thousands in a large tree) held nothing that every backend did not drop,
        // and resolving them was most of the cost of starting a run.
        // Its real path is known without asking when its first component is
        // absent, or a real file or directory and the name has no more
        // components; otherwise it is resolved.
        let rule = deny(dir.join(name), true);
        match kind {
            None if holds_absent => out.push_at(rule, &real.join(name)),
            None => {}
            Some(Some(t)) if !t.is_symlink() && comps.next().is_none() => out.push_at(rule, &real.join(name)),
            _ => out.push(rule),
        }
    }

    let Listing(Some((entries, _, _))) = listing else { return };
    for (name, t) in entries {
        let Some(t) = t else { continue };
        // Do not follow symlinks (a symlink could point outside the root).
        if !t.is_dir() || t.is_symlink() {
            continue;
        }
        // Never descend into a .git directory: its internals are already denied.
        if name == ".git" {
            continue;
        }
        // Nor into an exempt or scratch directory: what it holds is not
        // protected, so reading it (a `node_modules`, a module cache) only costs.
        let real_child = real.join(&name);
        if is_open(&real_child, out.open) {
            continue;
        }
        below.push(Dir { path: dir.join(&name), real: real_child, depth: depth + 1 });
    }
}

/// Read a `.git` pointer file (`gitdir: <path>`) and resolve it to an absolute,
/// symlink-resolved directory. A relative pointer is taken from the repo dir.
pub(crate) fn read_gitdir_pointer(dotgit: &Path, repo_dir: &Path) -> Option<PathBuf> {
    let text = std::fs::read_to_string(dotgit).ok()?;
    let rest = text.lines().find_map(|l| l.trim().strip_prefix("gitdir:"))?;
    let raw = PathBuf::from(rest.trim());
    let abs = if raw.is_absolute() { raw } else { repo_dir.join(raw) };
    Some(resolve_best_effort(&abs))
}

/// Is `p` a symlink that does not resolve (dangling, or part of a cycle)?
pub fn unresolvable_link(p: &Path) -> bool {
    std::fs::symlink_metadata(p).map(|m| m.file_type().is_symlink()).unwrap_or(false) && std::fs::metadata(p).is_err()
}

/// Deny the handoff surface (`hooks/`, `config`) of every submodule gitdir under a
/// repo's `.git/modules`, recursively (bounded) for nested submodules. Only these
/// two are denied, so a submodule's objects/refs stay writable and `git submodule`
/// operations keep working. Each entry directly under a `modules` dir is a
/// submodule gitdir; its own nested submodules live under its `modules`.
pub(crate) fn deny_git_modules_handoff(modules_dir: &Path, depth: usize, out: &mut Vec<FsRule>) {
    if depth > MAX_WALK_DEPTH {
        out.push(deny(modules_dir.to_path_buf(), true));
        return;
    }
    let entries = match std::fs::read_dir(modules_dir) {
        Ok(e) => e,
        Err(_) => return, // no .git/modules (no submodules) or unreadable
    };
    for entry in entries.flatten() {
        let gitdir = entry.path();
        let meta = match std::fs::symlink_metadata(&gitdir) {
            Ok(m) => m,
            Err(_) => continue,
        };
        if !meta.is_dir() || meta.file_type().is_symlink() {
            continue;
        }
        out.push(deny(gitdir.join("hooks"), true));
        out.push(deny(gitdir.join("config"), true));
        deny_git_modules_handoff(&gitdir.join("modules"), depth + 1, out);
    }
}

/// Deny what git reads per linked worktree (`HANDOFF_WORKTREE_NAMES`) under a
/// repo's `.git/worktrees/<name>/`, present or not. The rest of a worktree's
/// gitdir (`HEAD`, `index`, `logs`) stays writable, so work in it goes on.
pub(crate) fn deny_git_worktrees_handoff(worktrees_dir: &Path, out: &mut Vec<FsRule>) {
    let Ok(entries) = std::fs::read_dir(worktrees_dir) else { return };
    for entry in entries.flatten() {
        let gitdir = entry.path();
        let Ok(meta) = std::fs::symlink_metadata(&gitdir) else { continue };
        if !meta.is_dir() || meta.file_type().is_symlink() {
            continue;
        }
        for name in HANDOFF_WORKTREE_NAMES {
            out.push(deny(gitdir.join(name), true));
        }
    }
}

/// Every existing path at or under `dir` that matches `pattern`. No symlink is
/// followed (a link that matches is denied itself), a match is denied whole and
/// not entered, and past the depth bound the subtree is denied rather than left
/// unchecked. `.git` is entered: a pattern can name what is inside it.
pub(crate) fn any_depth_walk(dir: &Path, pattern: &str, depth: usize, out: &mut Vec<FsRule>) {
    if depth > MAX_WALK_DEPTH {
        out.push(deny(dir.to_path_buf(), true));
        return;
    }
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        let path = entry.path();
        if glob_matches(pattern, &path) {
            out.push(deny(path, false));
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else { continue };
        if meta.is_dir() && !meta.file_type().is_symlink() {
            any_depth_walk(&path, pattern, depth + 1, out);
        }
    }
}

/// Whether `path` matches a glob pattern, component by component: `**` is any
/// number of components (none included), `*` and `?` stay within one. The same
/// meaning the macOS backend compiles to a regex, so `why` agrees with a run.
pub fn glob_matches(pattern: &str, path: &Path) -> bool {
    fn seg(p: &[u8], s: &[u8]) -> bool {
        match (p.first(), s.first()) {
            (None, None) => true,
            (Some(b'*'), _) => seg(&p[1..], s) || (!s.is_empty() && seg(p, &s[1..])),
            (Some(b'?'), Some(_)) => seg(&p[1..], &s[1..]),
            (Some(a), Some(b)) if a == b => seg(&p[1..], &s[1..]),
            _ => false,
        }
    }
    fn comps(p: &[&str], s: &[&str]) -> bool {
        match p.first() {
            None => s.is_empty(),
            Some(&"**") => comps(&p[1..], s) || (!s.is_empty() && comps(p, &s[1..])),
            Some(c) => !s.is_empty() && seg(c.as_bytes(), s[0].as_bytes()) && comps(&p[1..], &s[1..]),
        }
    }
    let p: Vec<&str> = pattern.split('/').filter(|c| !c.is_empty()).collect();
    let text = path.to_string_lossy();
    let s: Vec<&str> = text.split('/').filter(|c| !c.is_empty()).collect();
    comps(&p, &s)
}

/// `<base>/**/<suffix>` with no other glob, split, or None. A trailing `/**` on
/// the suffix is dropped: a deny on a directory already holds everything in it.
pub fn any_depth_split(pattern: &str) -> Option<(PathBuf, String)> {
    let (base, suffix) = pattern.split_once("/**/")?;
    let suffix = suffix.strip_suffix("/**").unwrap_or(suffix);
    let glob = |t: &str| t.contains('*') || t.contains('?') || t.contains('[');
    if base.is_empty() || suffix.is_empty() || glob(base) || glob(suffix) {
        return None;
    }
    Some((PathBuf::from(base), suffix.to_string()))
}

pub(crate) fn dedup(rules: &mut Vec<FsRule>) {
    rules.sort_by(|a, b| a.path.cmp(&b.path).then((a.access as u8).cmp(&(b.access as u8))));
    rules.dedup();
}

/// The trust-handoff set as a path test, for a backend that sees each name the
/// agent creates (Linux: the seccomp-notify guard). The same set, at any depth
/// under a writable root, that the macOS profile writes as regexes
/// (`^<root>(/.*)?/<name>(/.*)?$` and the git internals), so the two backends
/// refuse the same paths, present or not.
///
/// Paths are compared as bytes, never as lossy strings, and are expected real
/// (resolved): the caller resolves the parent directory of a new name before
/// asking.
#[derive(Debug, Clone)]
pub struct HandoffMatcher {
    /// Resolved writable roots, shortest first: the first that holds a path is
    /// its outermost root, and an any-depth pattern under it covers every
    /// root nested inside.
    roots: Vec<Vec<u8>>,
    /// Resolved `handoff_exempt` and `handoff_scratch` directories.
    open: Vec<Vec<u8>>,
    /// Every protected name, as components (`.claude/settings.json` → 2).
    names: Vec<Vec<Vec<u8>>>,
    /// The first component of every name, plus `.git`: a component that is not
    /// one of these cannot start a match, so most paths are settled by one set
    /// lookup per component.
    first: std::collections::HashSet<Vec<u8>>,
}

impl HandoffMatcher {
    pub fn new(policy: &Policy) -> Self {
        let bytes = |p: &Path| {
            let b = resolve_best_effort(p).as_os_str().as_encoded_bytes().to_vec();
            if b.len() > 1 && b.ends_with(b"/") { b[..b.len() - 1].to_vec() } else { b }
        };
        let mut roots: Vec<Vec<u8>> = policy.writable_roots.iter().map(|r| bytes(r)).collect();
        roots.sort_by_key(|r| r.len());
        roots.dedup();
        let open = policy.handoff_open().map(|e| bytes(e)).collect();
        let mut list: Vec<&str> = policy.handoff_config_names();
        list.extend(HANDOFF_GIT_NAMES);
        if policy.protect_home_handoff {
            list.extend(HANDOFF_HOME_NAMES);
        }
        let names: Vec<Vec<Vec<u8>>> = list.iter().map(|n| n.split('/').map(|c| c.as_bytes().to_vec()).collect()).collect();
        let mut first: std::collections::HashSet<Vec<u8>> = names.iter().map(|n| n[0].clone()).collect();
        first.insert(b".git".to_vec());
        HandoffMatcher { roots, open, names, first }
    }

    /// Is `p` under a writable root and outside every exempt or scratch
    /// directory, where the guard holds names?
    pub fn guards(&self, p: &[u8]) -> bool {
        self.below(p).is_some()
    }

    /// Whether any writable root exists to guard.
    pub fn is_empty(&self) -> bool {
        self.roots.is_empty()
    }

    /// The components of `p` below its outermost writable root, or None when it
    /// is in no root (Landlock already refuses a write there) or in a directory
    /// opened with `handoff_exempt`/`handoff_scratch`.
    fn below<'a>(&self, p: &'a [u8]) -> Option<Vec<&'a [u8]>> {
        let under = |dir: &[u8]| dir == b"/" || (p.starts_with(dir) && (p.len() == dir.len() || p[dir.len()] == b'/'));
        let root = self.roots.iter().find(|r| under(r))?;
        if self.open.iter().any(|e| under(e)) {
            return None;
        }
        let rest = if root.as_slice() == b"/" { p } else { &p[root.len()..] };
        Some(rest.split(|b| *b == b'/').filter(|c| !c.is_empty()).collect())
    }

    /// Is `p` a trust-handoff path, or inside one? Writing, creating or
    /// renaming onto it is refused.
    pub fn protected(&self, p: &[u8]) -> bool {
        let Some(c) = self.below(p) else { return false };
        let n = c.len();
        for i in 0..n {
            if !self.first.contains(c[i]) {
                continue;
            }
            if self.names.iter().any(|name| n - i >= name.len() && name.iter().zip(&c[i..]).all(|(a, b)| a.as_slice() == *b)) {
                return true;
            }
            if c[i] == b".git" && i + 1 < n {
                let rest = &c[i + 2..];
                match c[i + 1] {
                    // .git/modules/<…>/hooks(/…)? and .git/modules/<…>/config
                    b"modules" => {
                        if rest.iter().skip(1).any(|x| *x == b"hooks") || (rest.len() >= 2 && rest[rest.len() - 1] == b"config") {
                            return true;
                        }
                    }
                    // .git/worktrees/<name>/{config.worktree,commondir}
                    b"worktrees" => {
                        if rest.len() == 2 && HANDOFF_WORKTREE_NAMES.iter().any(|w| w.as_bytes() == rest[1]) {
                            return true;
                        }
                    }
                    _ => {}
                }
            }
        }
        false
    }

    /// Could `p` become a trust-handoff path by what is put below it? True for
    /// an ancestor of a name (`.claude`, `.git`, `.github`, `.config`) and for
    /// the git internals that hold one (`.git/modules/x`, `.git/worktrees/x`).
    /// A directory may be MADE there (it is empty: what goes in it is checked
    /// name by name), but a symlink or a directory renamed onto one would bring
    /// its contents, or a redirection, along unchecked.
    pub fn holds_protected(&self, p: &[u8]) -> bool {
        let Some(c) = self.below(p) else { return false };
        let n = c.len();
        for i in 0..n {
            if !self.first.contains(c[i]) {
                continue;
            }
            let tail = &c[i..];
            if self.names.iter().any(|name| tail.len() < name.len() && name.iter().zip(tail).all(|(a, b)| a.as_slice() == *b)) {
                return true;
            }
            if c[i] == b".git" && tail.len() >= 3 && (tail[1] == b"modules" || (tail[1] == b"worktrees" && tail.len() == 3)) {
                return true;
            }
            if c[i] == b".git" && tail.len() == 2 && (tail[1] == b"modules" || tail[1] == b"worktrees") {
                return true;
            }
        }
        false
    }
}
