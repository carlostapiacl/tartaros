# Sourced by demo.tape: two copies of a throwaway repository and a short prompt.
here=$(pwd)
work=$(mktemp -d)
for name in without with; do
  git init -q "$work/$name"
  cd "$work/$name"
  git config user.name you && git config user.email you@example.com
  echo 'print("bug")' > app.py
  git add . && git commit -qm init
done
cp "$here/agent.sh" "$work/agent.sh"
cd "$work/without"
PS1='$ '
clear
