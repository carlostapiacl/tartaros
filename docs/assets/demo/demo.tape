# ./record.sh runs this (needs vhs, ffmpeg and tartaros on the PATH)
Output frames/
Set Shell bash
Set FontSize 24
Set Width 1100
Set Height 400
Set Padding 24
Set Theme "GitHub Dark"
Set TypingSpeed 35ms
Hide
Type "source ./setup.sh"
Enter
Sleep 3s
Show
Type "# 1. an agent with no sandbox"
Enter
Type "sh ../agent.sh"
Enter
Sleep 2s
Type "git commit -am 'apply the fix'"
Enter
Sleep 4s
Type "clear; cd ../with"
Enter
Type "# 2. the same agent inside tartaros"
Enter
Type "tartaros run --write . -- sh ../agent.sh"
Enter
Sleep 3s
Type "git commit -am 'apply the fix'"
Enter
Sleep 5s
