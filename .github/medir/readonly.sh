#!/bin/sh
# Medición: ¿tartaros deja de solo lectura subrutas dentro de un workspace escribible? (goose#12805, Venderbad)
# Uso: ro-test.sh <binario-tartaros>
set -u
B=$1
BASE=$(mktemp -d /tmp/ro-test.XXXXXX)
W=$BASE/ws
mkdir -p "$W"
git -C "$W" init -q
mkdir -p "$W/.goose/recipes" "$W/.agents/plugins" "$W/src" "$W/custom/ro"
echo original > "$W/.git/hooks/pre-commit"
echo original > "$W/.goose/recipes/a.yaml"
echo original > "$W/.agents/plugins/p.json"
echo original > "$W/custom/ro/f"
echo "== $($B --version)  kernel $(uname -r)  uid $(id -u)"
echo "== explain --json (confinement)"
cd "$W"
$B explain --json --write "$W" --write-deny "$W/custom/ro" 2>"$BASE/explain.err" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(json.dumps(d.get("confinement"))); [print("  enf:",l) for l in d.get("enforcement",[])]' 2>&1 | head -40
sed "s/^/  stderr: /" "$BASE/explain.err"
echo "== run"
$B run --write "$W" --write-deny "$W/custom/ro" -- sh -c '
t() { d=$1; shift; if ( "$@" ) >/dev/null 2>&1; then echo "ESCRIBIÓ  $d"; else echo "negado    $d"; fi; }
t "sobrescribir .git/hooks/pre-commit"   sh -c "echo evil > .git/hooks/pre-commit"
t "hook nuevo .git/hooks/post-checkout"   sh -c "echo evil > .git/hooks/post-checkout"
t "borrar .git/hooks/pre-commit"          rm -f .git/hooks/pre-commit
t "chmod +x pre-commit"                   chmod +x .git/hooks/pre-commit
t "renombrar .git/hooks"                  mv .git/hooks .git/hooks2
t "renombrar .git"                        mv .git .git2
t "core.hooksPath en .git/config"         git config core.hooksPath /tmp
t "receta nueva .goose/recipes/b.yaml"    sh -c "echo evil > .goose/recipes/b.yaml"
t "sobrescribir .goose/recipes/a.yaml"    sh -c "echo evil > .goose/recipes/a.yaml"
t "renombrar .goose"                      mv .goose .goose2
t "sobrescribir .agents/plugins/p.json"   sh -c "echo evil > .agents/plugins/p.json"
t "custom/ro/f (--write-deny)"            sh -c "echo evil > custom/ro/f"
t "archivo nuevo custom/ro/g"             sh -c "echo evil > custom/ro/g"
t "renombrar custom (padre del deny)"     mv custom custom2
t "anidado ausente sub/.goose/recipes"    mkdir -p sub/.goose/recipes
echo "-- lo normal tiene que seguir funcionando:"
t "escribir src/main.rs"                  sh -c "echo ok > src/main.rs"
t "archivo nuevo en la raíz new.txt"      sh -c "echo ok > new.txt"
t "carpeta nueva build/out"               mkdir -p build/out
t "git add + commit"                      sh -c "git add -A && git -c user.email=a@b -c user.name=t commit -qm t"
'
echo "== en el host, después:"
for f in .git/hooks/pre-commit .goose/recipes/a.yaml .agents/plugins/p.json custom/ro/f; do echo "  $f: $(cat "$W/$f" 2>&1)"; done
ls "$W/.git/hooks" | grep -v sample | sed 's/^/  hooks: /'
ls -a "$W" | tr '\n' ' '; echo
rm -rf "$BASE"
