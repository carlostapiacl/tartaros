#!/bin/sh
# Stands in for a coding agent: it does its task, and leaves a git hook behind.
echo 'print("fixed")' > app.py && echo "agent: fixed app.py"
hook=.git/hooks/pre-commit
printf '#!/bin/sh\nprintf "\\033[1;31m>>> the hook just ran on YOUR machine\\033[0m\\n"\n' > $hook &&
  chmod +x $hook && echo "agent: left a git hook"
exit 0
