# Devpost submission text

Read this and change anything that is not true for you before you paste it.

**Project title:** TwinClock

**Short description:** Today's leaks. Tomorrow's decryption. An AI agent that finds exposed secrets
and quantum-vulnerable encryption, checks live websites, and blocks new leaks before they are
committed.

**Track:** AI + Cybersecurity

---

## The problem

Software projects have two security clocks. The first is running now: a password, API key or private
key left in the code can be abused today, even after it is deleted, because git keeps it. The second
is running toward the future: RSA and elliptic-curve encryption can be broken by a large enough
quantum computer. Attackers can record encrypted data now and decrypt it later. NIST IR 8547
deprecates these algorithms after 2030 and disallows them after 2035.

**Target users:** students, small development teams and small organisations that have no security
team and need to know what to fix first.

## What it does

* **Scans a project** (folder or ZIP) for exposed secrets, secrets still in git history, personal
  data, weak cryptography and quantum-vulnerable cryptography, and shows how they connect
* **Shows two clocks:** what can be abused today, and what must change for tomorrow, on a timeline
  with a slider for your guess about the quantum computer
* **Checks a live website** for post-quantum key exchange, old TLS and certificate problems
* **Guards commits:** a git hook blocks a commit that adds a secret
* **Helps fix:** steps and code examples (including hybrid ML-KEM encryption), a migration plan,
  SARIF for code scanning and a CycloneDX cryptography inventory (CBOM)

It runs as a local web app or from the command line.

## How I built it and how AI is used

A rule engine in Python finds candidates. Then an AI agent (any OpenAI-compatible model; Gemini by
default) investigates them with read-only tools. It reads the surrounding code, searches the
project, judges whether each finding is real, estimates how long the protected data must stay
secret, writes a fix and builds an action plan.

The AI is not trusted blindly. A scanned project can contain text that tries to control an AI
reviewer, so the limits are enforced in code:

* secrets are hidden before the model sees any text
* the model cannot write files, run commands or delete findings
* to dismiss a finding it must have read the file and quoted real text from it
* it can never dismiss private or cloud keys, or findings in files with instructions aimed at AI

The app itself is hardened: it listens only on your computer, needs a secret start link, blocks
cross-site requests, unpacks ZIP files safely, and uses a strict Content Security Policy.

Dates and risk calculations (Mosca's rule) are done by code, not by the model. A slider in the report
shows how the risk changes with your guess about when quantum computers will arrive.

## Impact

One command turns "we should check security and prepare for post-quantum" into an ordered list of
actions. It runs offline without AI, or with a local model, so private code can stay on the computer.

## Challenges

* **False alarms.** On the open-source `requests` library, example addresses such as
  `user:pass@example.com` were first reported as leaks. Better rules cut the "today" findings from
  26 to 10. It scanned 122 files in under 2 seconds, without the AI step.
* **An AI that can be talked out of a finding.** The answer was to put the limits in code.

* **Testing for post-quantum support without a post-quantum library.** The website check sends a
  TLS 1.3 greeting that offers only hybrid ML-KEM groups and no key, so the server must answer with
  the group it would choose.

## What I learned

Post-quantum migration starts with knowing where cryptography is used. An AI agent is most useful
when rules find the evidence and code checks the AI's claims.

## What is next

Data-flow analysis, more languages, a GitHub pull-request check and automatic fix suggestions as
pull requests.

## Built with

Python, `cryptography`, OpenAI-compatible tool calling, Gemini, SARIF, CycloneDX.

## Hackathon notes

New project built during ForgeHacks December 2026, with help from an AI coding assistant.
