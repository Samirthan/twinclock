# TwinClock

**Today's leaks. Tomorrow's decryption. One agent for both.**

A security project runs against two clocks:

* **Today:** a password, API key or private key left in the code can be abused now.
* **Tomorrow:** RSA and elliptic-curve cryptography can be broken by a large enough quantum computer.
  Data recorded today can be decrypted then ("harvest now, decrypt later"). NIST IR 8547 deprecates
  these algorithms after 2030 and disallows them after 2035.

TwinClock scans a project for both, checks live websites for quantum readiness, and an AI agent
investigates what it finds.

Built for ForgeHacks December 2026, track **AI + Cybersecurity**.

![TwinClock report](docs/screenshots/1-overview.png)

## What it does

| Area | Details |
|---|---|
| Secrets | Cloud keys, GitHub / Stripe / Slack / AI tokens, private keys, passwords in code, config files and connection strings |
| Git history | Secrets that were deleted but can still be recovered |
| Personal data | Payment cards, Sri Lankan NIC numbers, bulk email addresses |
| Quantum-vulnerable crypto | RSA, ECC, DH, DSA in Python, JavaScript, Java, Go, C#, C/C++, PHP, TLS and SSH settings, certificates and key files |
| Weak today | MD5, SHA-1, DES/3DES/RC4, ECB mode, TLS 1.0/1.1, short RSA keys |
| Quantum-ready | Recognises ML-KEM, ML-DSA, SLH-DSA and hybrid key exchange |
| **Live website check** | Does the server offer post-quantum key exchange? Old TLS? Certificate trusted, strong and in date? |
| **Commit guard** | A git hook that blocks a commit which adds a secret |
| AI agent | Reads the code, judges false alarms, estimates how long data must stay secret, writes fixes and an action plan |
| Fix help | Steps and code examples per finding. The Python examples are run by the tests |
| Outputs | HTML report with two clock dials and a timeline, migration plan, CSV, JSON, SARIF, CycloneDX 1.6 CBOM |

## Quick start

You need Python 3.10 or newer, and Git.

**Windows: double-click `start.bat`.** The first run installs what is needed, then TwinClock opens
in your browser. On Linux or macOS run `./start.sh`.

In the app you can:

* type a folder path, or drop a ZIP file, and scan it
* press **Scan the demo project**, then **Repair the demo and scan again** to compare
* **Check a website** for quantum readiness
* open earlier reports under **History**
* paste your Gemini key under **AI settings**

![TwinClock app](docs/screenshots/4-app.png)

**Command line**

```powershell
py -m venv .venv
.\.venv\Scripts\python -m pip install -r requirements.txt
.\.venv\Scripts\python -m twinclock demo demo-project
.\.venv\Scripts\python -m twinclock scan demo-project --no-ai --open
```

(Linux / macOS: `python3`, and `.venv/bin/python`.) The demo project is a small fake clinic portal.
All its secrets are random and fake.

## Turn on the AI agent

1. Get an API key at <https://aistudio.google.com/> (Gemini has a free tier).
2. In the app, open **AI settings**, paste the key, **Save key**, then **Test the connection**.
   (Or copy `.env.example` to `.env` and put the key after `GEMINI_API_KEY=`.)
3. On the command line, test it and scan without `--no-ai`:

```powershell
.\.venv\Scripts\python -m twinclock check-ai
.\.venv\Scripts\python -m twinclock scan demo-project --open
```

Any OpenAI-compatible API works (`TWINCLOCK_BASE_URL`, `TWINCLOCK_MODEL`, `TWINCLOCK_API_KEY`).
With a local model such as [Ollama](https://ollama.com), no code leaves your computer. The model
must support tool calling.

**Privacy:** with a cloud model, short code snippets are sent to that provider with secrets hidden.
Free tiers may use this data to improve their products. Do not use a cloud model on private code
unless you are allowed to. `--no-ai` keeps everything local.

## Check a website

```powershell
.\.venv\Scripts\python -m twinclock site example.com
```

It makes a few ordinary TLS connections, like a browser. To test post-quantum support it sends a
TLS 1.3 greeting that offers only hybrid ML-KEM groups (for example X25519MLKEM768) and reads which
one the server picks. No post-quantum library is needed on your computer. It was tested against Go
and OpenSSL test servers. Check only sites you are allowed to check.

## Commit guard

```powershell
.\.venv\Scripts\python -m twinclock protect D:\path\to\your-project
```

From then on, `git commit` is blocked when the new lines add a secret or bulk personal data. It
checks the staged version of the files, never prints the secret, and never replaces a hook you
already have. Remove it with `--remove`. You can also turn it on in the app.

## False alarms

Each finding shows a short reference. Add it to a `.twinclockignore` file in the scanned project:

```text
3f2a9c01b7de  # made-up password used only by a test
```

Ignored findings stay visible in the report and are counted, so nothing disappears silently.
Warnings about text that tries to control an AI can never be ignored.

## More commands

```text
twinclock serve                                   open the app
twinclock demo demo-project --fix                 repair the demo, to show "before and after"
twinclock scan DIR --baseline old/report.json     show what was fixed since an earlier scan
twinclock scan DIR --fail-on high                 exit code 1 for CI pipelines
twinclock scan DIR --data-years 25 --quantum-years 8
twinclock scan DIR --exclude "docs/*"
twinclock scan DIR --no-ignore                    do not obey .twinclockignore
```

(Run them as `python -m twinclock ...`.)

## How it works

```mermaid
flowchart LR
    A[Folder or ZIP] --> B[Rule engine<br/>secrets, history, crypto,<br/>certificates, injection]
    B --> C[Redaction<br/>secrets never leave]
    C --> D[AI agent<br/>read and search tools only]
    D --> E[Guardrails in code<br/>quote check, no deleting]
    E --> F[Risk maths<br/>NIST dates and Mosca rule]
    B --> F
    F --> G[Report, plan,<br/>SARIF, CBOM]
```

**The split of work is deliberate.** Rules find candidates, so results are repeatable and work
offline. The AI does what rules cannot: read the surrounding code, decide whether a finding is real,
work out what the cryptography protects, and write a fix. Dates and risk arithmetic are done by
code, so the model cannot invent them.

**Mosca's rule:** data is at risk already if *years it must stay secret* + *years to migrate* is
greater than *years until a quantum computer*. The last number is unknown, so you can change it.

## The agent is built to be hard to fool

A scanned project is untrusted input, and it may contain text that asks an AI tool to call the code
safe. TwinClock detects such text, and its code (not its prompt) enforces these limits:

* The model sees only redacted text held in memory. It cannot write, run commands, browse or read
  outside the scanned folder.
* It can comment on findings but cannot delete one.
* It can call something a false alarm only after reading the file and quoting real text from it.
* It can never dismiss a private key or cloud key, or anything in a file that contains instructions
  aimed at AI.
* The AI's verdict is labelled in the report, so a person can check it.

## TwinClock protects itself

A security tool must not become the weak point.

| Risk | Protection |
|---|---|
| Another website or user driving the app | Listens on this computer only; needs a secret start link; HttpOnly SameSite cookie; custom header and Origin check; Host check |
| Hostile file names or code in the report | All text is escaped, and a Content Security Policy allows only TwinClock's own script (by hash) |
| Dangerous ZIP files | Paths that leave the folder, links, `.git` folders and oversized files are refused |
| A crafted git folder running programs | Hooks, file watchers, external diff tools and all git network protocols are switched off |
| Spreadsheet formulas hidden in file names | Neutralised in the CSV export |
| Leaking your API key | Stored only in `.env`, never shown again, never sent over plain HTTP or to another host |

## Tests

```bash
python -m unittest discover -s tests
```

The tests use a scripted stand-in for the model, so they run without an API key.

## Limits

* TwinClock matches known patterns in text. It does not trace data flow, so it can miss things and
  can raise false alarms. A clean report does not prove a project is secure.
* It does not look inside compiled programs, archives or files over 1 MB. An uploaded ZIP is
  unpacked and scanned, but without git history.
* The website check looks at one server address. A large site can have servers that differ.
* It never tests whether a secret works. Treat every real one as exposed.
* Secret scanners and cryptography inventory tools already exist. TwinClock's aim is to do both in
  one small agent, connect the results, and resist manipulation.
* Only scan code you own or have permission to check.

## Why it matters

In tests published by OX Security in December 2026, AI coding agents chose only quantum-vulnerable
cryptography in 67% of tasks that needed encryption
([source](https://www.ox.security/blog/ai-coding-agents-choose-quantum-vulnerable-cryptography-in-67-of-encryption-tests/)).
More code is being written this way, so it needs checking.

## References

* [NIST IR 8547, Transition to Post-Quantum Cryptography Standards](https://csrc.nist.gov/pubs/ir/8547/final)
* [FIPS 203 (ML-KEM)](https://csrc.nist.gov/pubs/fips/203/final),
  [FIPS 204 (ML-DSA)](https://csrc.nist.gov/pubs/fips/204/final),
  [FIPS 205 (SLH-DSA)](https://doi.org/10.6028/NIST.FIPS.205)

## Credits

Built by Jeyaraj Samirthan during ForgeHacks December 2026, with help from an AI coding assistant.
MIT licence.
