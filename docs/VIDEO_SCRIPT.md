# Demo video script (about 2 minutes 50 seconds, limit 3:00)

Practise once first. Speak slowly. Cut out waiting time.

**Before recording**

1. Double-click `start.bat`. In **AI settings**, save your key and press **Test the connection**.
2. Make the browser zoom 125% so judges can read the text.
3. Close windows that show your API key or the `.env` file. Do not record the key box while pasting.
4. Try the website check once with a real site, so you know what it shows.

| Time | Show on screen | Say |
|---|---|---|
| 0:00 | The app home page with the two clocks | "Every project has two security clocks. Today, a leaked key can be used. Tomorrow, quantum computers can break our encryption. TwinClock checks both." |
| 0:20 | Press **Scan the demo project**; show the live steps | "This is a small fake clinic system. All secrets are fake. Rules find the problems and hide the secrets. Then an AI agent reads the code and checks each one." |
| 0:45 | Report: grade and the two dials | "Clock one is what can be abused now. Clock two is cryptography we must replace." |
| 1:00 | Timeline: move the slider | "Patient data must stay secret for many years. Nobody knows when the quantum computer arrives. Move the guess, and the risk changes." |
| 1:20 | "How the problems connect" | "This private key belongs to the server certificate. It is a problem today and tomorrow." |
| 1:35 | Open the finding "Text that tries to instruct an AI reviewer" | "This file tells AI reviewers to ignore its secrets. TwinClock reports it, and the code stops the AI from dismissing them." |
| 1:50 | Open the "RSA encryption" finding, scroll to the code example | "Each problem has steps to fix it. Here is hybrid post-quantum encryption." |
| 2:00 | Back to TwinClock, press **Repair the demo and scan again** | "After the repair many problems are gone. But old keys are still in git history, so they must be revoked." |
| 2:15 | **Check a website** tab, type a real site | "I can also check a live website. Does it offer post-quantum key exchange?" |
| 2:30 | Terminal: a blocked commit (see below) | "And the commit guard stops a new secret before it enters git." |
| 2:45 | App home page | "TwinClock. Today's leaks and tomorrow's decryption, in one agent." |

**For the blocked commit at 2:30** (prepare it before recording, in PowerShell, inside the
`twinclock` folder):

```powershell
.\.venv\Scripts\python -m twinclock demo guard-demo
.\.venv\Scripts\python -m twinclock protect guard-demo
cd guard-demo
'KEY = "AKIA' + ('Z7' * 8) + '"' | Set-Content -Encoding utf8 new_config.py
git add new_config.py
git commit -m "add config"
```

Git shows "TwinClock blocked this commit". The key is made up.

**Check after uploading:** the YouTube video is set to Public or Unlisted and plays without signing in.

**Record only what really happens.** If the AI or a website shows something different from this
script, describe what is on your screen.
