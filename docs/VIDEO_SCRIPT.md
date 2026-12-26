# Demo video script (about 2 minutes 45 seconds, limit 3:00)

Record with the AI agent turned on. Practise once first. Speak slowly. Cut out waiting time.

**Before recording**

```powershell
.\.venv\Scripts\python -m twinclock check-ai
.\.venv\Scripts\python -m twinclock demo demo-project
```

Make the terminal text large. Close windows that show your API key or `.env` file.

| Time | Show on screen | Say |
|---|---|---|
| 0:00 | Title or the report header | "Every project has two security clocks. Today, a leaked key can be used. Tomorrow, quantum computers can break our encryption. TwinClock checks both." |
| 0:20 | The demo-project folder | "This is a small fake clinic system. All secrets in it are fake." |
| 0:30 | Run `.\.venv\Scripts\python -m twinclock scan demo-project --open` | "Rules find the problems. Secrets are hidden. Then an AI agent reads the code and checks each one." |
| 0:55 | The `[agent] step` lines | "Here the agent reads files, decides what is real, and makes a plan." |
| 1:10 | Report: two clocks and grade | "Clock one shows what can be abused now. Clock two shows cryptography we must replace." |
| 1:30 | "How the problems connect" | "This private key belongs to the server certificate. It is a problem today and tomorrow." |
| 1:45 | Move the slider | "Nobody knows when the quantum computer arrives. Change the year and the risk changes." |
| 2:00 | Open the prompt-injection finding and a finding in `deploy.sh` | "This file tells AI reviewers to ignore its secrets. TwinClock reports it, and the code stops the AI from dismissing them." |
| 2:20 | Run `... twinclock demo demo-project --fix`, then `... twinclock scan demo-project --baseline twinclock-report\report.json --out after --open` | "After the fix, many problems are gone. But old keys are still in git history, so we must revoke them." |
| 2:40 | Cryptography inventory | "TwinClock. Today's leaks and tomorrow's decryption, in one agent." |

**Check after uploading:** the YouTube video is set to Public or Unlisted and plays without signing in.

**Record only what really happens.** If the AI says something different from this script, describe
what is on your screen.
