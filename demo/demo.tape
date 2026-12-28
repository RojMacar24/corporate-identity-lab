# VHS tape: records the offline demo as demo/demo.gif.
# Run from the repo root:  python tasks.py record   (or: vhs demo/demo.tape)
# Needs vhs, ttyd and ffmpeg (macOS: brew install vhs). Everything shown is fake demo data.
# On Windows, change the Shell to "powershell" and the activate line to .venv\Scripts\Activate.ps1

Output demo/demo.gif

Set Shell "bash"
Set FontSize 14
Set Width 1200
Set Height 720
Set Padding 16
Set Theme "Dracula"
Set TypingSpeed 40ms
Set Framerate 15

Hide
Type "source .venv/bin/activate && export PS1='$ ' && clear"
Enter
Show

Type "python tasks.py demo --pace"
Sleep 500ms
Enter

# Screenshots for the docs come from demo/make_screenshots.py; this tape only makes the GIF.
Wait+Screen@120s /Demo finished/
Sleep 3s

Type "clear && python tasks.py test"
Enter
Wait+Screen@120s /passed/
Sleep 3s
