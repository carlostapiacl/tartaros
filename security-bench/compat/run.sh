#!/usr/bin/env bash
# Runs real developer tools with and without tartaros and prints one row per tool:
# the result and the exact grant it needed. A tool that is not installed, or that
# fails without tartaros too, is reported as such and is not a pass.
#
#   security-bench/compat/run.sh [tool...]      TARTAROS=path/to/tartaros  OUT=table.md
#
# Exits 1 if a tool that works unconfined fails confined.
set -u
T=${TARTAROS:-tartaros}; LIMIT=${LIMIT:-240}; JOBS=${JOBS:-3}
case $T in */*) T=$(cd "$(dirname "$T")" && pwd)/$(basename "$T") ;; esac
# Not under the temp dir: with --private-tmp, a --handoff-scratch root there is refused.
ROOT=$(cd "$(mktemp -d /var/tmp/compat.XXXXXX)" && pwd -P); OUT=${OUT:-$ROOT/table.md}
OS=$(uname -s); ONLY=" $* "
# The person's own git config (an ssh rewrite, a signing key) is not what is measured.
export GIT_CONFIG_GLOBAL=$ROOT/gitconfig GIT_TERMINAL_PROMPT=0
printf '[user]\nname=compat\nemail=compat@example.com\n[init]\ndefaultBranch=main\n' > "$GIT_CONFIG_GLOBAL"

limited() { perl -e 'my $l=shift; my $p=fork; if(!$p){setpgrp;exec @ARGV or exit 127}
  $SIG{ALRM}=sub{kill "KILL",-$p; exit 142}; alarm $l; waitpid $p,0; exit($?&127 ? 128+($?&127) : $?>>8)' "$LIMIT" "$@"; }

# tool NAME NEEDS VERSION PREPARE GRANT COMMAND
# PREPARE runs unconfined, once per side. In the three, $W is the workspace (the current
# directory) and $X a directory outside it.
tool() {
  local name=$1 needs=$2 version=$3 prepare=$4 grant=$5 command=$6 side code v
  [ "$ONLY" = "  " ] || case $ONLY in *" $name "*) ;; *) return ;; esac
  while [ "$(jobs -rp | wc -l)" -ge "$JOBS" ]; do sleep 0.2; done
  (
    row() { printf '| %s | %s | %s | %s |\n' "$name" "$1" "$2" "$3" > "$ROOT/$name.row"; }
    for n in $needs; do command -v "$n" >/dev/null 2>&1 || { row "" "not installed" ""; exit; }; done
    v=$(eval "$version" 2>&1 | head -1 | tr -d '|' | cut -c1-40)
    for side in free confined; do
      export W=$ROOT/$name/$side/w X=$ROOT/$name/$side/x
      mkdir -p "$W" "$X"; cd "$W" || exit
      ( eval "$prepare" ) > "../prepare.log" 2>&1 || { row "$v" "could not be prepared" ""; tail -3 ../prepare.log >&2; exit; }
      cd "$W" || exit
      # tartaros scrubs the environment, so what the command uses goes in the command.
      env="export W='$W' X='$X' GIT_CONFIG_GLOBAL='$GIT_CONFIG_GLOBAL'; "
      if [ $side = free ]; then
        limited bash -c "$env$command" > ../out.log 2>&1 < /dev/null; code=$?
        [ $code = 0 ] || { row "$v" "fails without tartaros too ($code)" ""; tail -3 ../out.log >&2; exit; }
      else
        eval "limited \"$T\" run --write \"\$W\" $grant -- bash -c \"\$env\$command\"" > ../out.log 2>&1 < /dev/null; code=$?
        # shellcheck disable=SC2016
        if [ $code = 0 ]; then row "$v" pass "\`--write . $grant\`"
        else row "$v" "**FAIL** ($code)" "\`--write . $grant\`"; { echo "--- $name"; tail -12 ../out.log; } >&2; fi
      fi
    done
  ) &
}

commit='echo x > a && git add a && git commit -qm x && git log --oneline -1'
tool git git "git --version" "git init -q" "" "$commit"
tool git-worktree git "git --version" \
  'git init -q "$X/main" && cd "$X/main" && git commit -q --allow-empty -m i && rmdir "$W" && git worktree add -q "$W"' '--write "$X/main"' "$commit"
tool git-https git "git --version" "" "--allow-domain github.com" \
  "git ls-remote https://github.com/carlostapiacl/tartaros.git HEAD | grep HEAD"
tool gh gh "gh --version" "" "--allow-domain api.github.com" \
  'GH_CONFIG_DIR=$W/gh GH_TOKEN=none gh api zen 2>&1 | grep -E "401|[a-z]"'
tool curl curl "curl --version" "" "--allow-domain example.com" "curl -fsS https://example.com"
tool node node "node --version" "" "" "node -e 'require(\"fs\").writeFileSync(\"a\",\"x\")'"
tool npm npm "npm --version" "" "--private-tmp --allow-domain registry.npmjs.org" \
  'npm --cache "$W/.npm" init -y && npm --cache "$W/.npm" i is-odd@3.0.1 --no-audit --no-fund && node -e "require(\"is-odd\")"'
tool python python3 "python3 --version" "" "" "python3 -m venv v && v/bin/python -c 'print(1)'"
tool pip python3 "python3 -m pip --version" "" "--private-tmp --allow-domain pypi.org --allow-domain files.pythonhosted.org" \
  "python3 -m venv v && v/bin/pip install --no-cache-dir -q six && v/bin/python -c 'import six'"
tool go go "go version" 'printf "package main\nfunc main(){println(1)}\n" > m.go' "--private-tmp" 'GOCACHE=$W/c go run m.go'
# A module cache holds other projects' dotfiles (.gitattributes...), so it is a scratch root.
tool go-modules go "go version" 'mkdir "$X/mod"; go mod init x' \
  '--private-tmp --write "$X/mod" --handoff-scratch "$X/mod" --allow-domain proxy.golang.org --allow-domain sum.golang.org' \
  'GOCACHE=$W/c GOPATH=$W/p GOMODCACHE=$X/mod go get golang.org/x/text@v0.3.8'
tool cargo cargo "cargo --version" "cargo init -q --vcs none --name x ." "--private-tmp" "cargo build -q --offline && ./target/debug/x"
tool cmake "cmake cc" "cmake --version" \
  'echo "int main(){return 0;}" > a.c; printf "cmake_minimum_required(VERSION 3.10)\nproject(a C)\nadd_executable(a a.c)\n" > CMakeLists.txt' \
  "--private-tmp" "cmake -S . -B b && cmake --build b && b/a"
tool java "java javac" "java -version" 'echo "class A{public static void main(String[] a){System.out.println(1);}}" > A.java' "--private-tmp${JAVA_HOME:+ --env JAVA_HOME}" "javac A.java && java -cp . A"
tool dotnet dotnet "dotnet --version" "" '--private-tmp --allow-domain api.nuget.org' \
  'export DOTNET_CLI_HOME=$W/h NUGET_PACKAGES=$W/n DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1; dotnet new console -o app && dotnet run --project app'
tool swift swiftc "swiftc --version" "echo 'print(1)' > a.swift" "--private-tmp" 'swiftc -module-cache-path "$W/c" a.swift -o a && ./a'
tool terraform terraform "terraform version" "echo 'output \"a\" { value = 1 }' > a.tf" "" "terraform init && terraform apply -auto-approve"
[ "$OS" = Darwin ] && unix= || unix=" --allow-unix"
tool tmux tmux "tmux -V" "" "--private-tmp$unix" 'tmux -S "${TMPDIR:-/tmp}/s$$" new-session -d "sleep 3" \; list-sessions'
tool vim vim "vim --version" "" "" "vim -es -u NONE -i NONE -c 'call setline(1,\"x\")' -c 'wq f'; grep x f"
# Chromium on macOS registers a Mach service of its own; only a settings file can allow one.
# shellcheck disable=SC2016
if [ "$OS" = Darwin ]; then
  chromium='--private-tmp --browser --settings "$X/chromium.json"'
else
  chromium="--private-tmp$unix"
fi
tool playwright npm "echo chromium" \
  'npm init -y && npm i playwright@1 --no-audit --no-fund && PLAYWRIGHT_BROWSERS_PATH=$X/b npx playwright install chromium-headless-shell &&
  echo "{\"network\":{\"allowedDomains\":[],\"deniedDomains\":[],\"allowMachLookup\":[\"org.chromium.Chromium.*\"],\"allowMachRegister\":[\"org.chromium.Chromium.*\"]},\"filesystem\":{\"denyRead\":[],\"allowWrite\":[],\"denyWrite\":[]}}" > "$X/chromium.json"' \
  "$chromium" \
  'PLAYWRIGHT_BROWSERS_PATH=$X/b node -e "(async()=>{const b=await require(\"playwright\").chromium.launch();const p=await b.newPage();await p.setContent(\"<h1>ok</h1>\");if(await p.textContent(\"h1\")!==\"ok\")process.exit(3);await b.close()})()"'
wait
{ echo "| tool | version | result | grant |"; echo "|---|---|---|---|"; cat "$ROOT"/*.row; } > "$OUT"
"$T" version; uname -srm; cat "$OUT"; echo "logs: $ROOT" >&2
! grep -q FAIL "$OUT"
