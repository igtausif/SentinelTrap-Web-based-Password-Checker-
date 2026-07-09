# SentinelTrap

A local, offline password strength auditor built with Flask. It checks a
password against:

- **A common-password wordlist** (`rockyou_subset.txt` — a small sample of
  well-known breached/weak passwords, not the full rockyou.txt dataset)
- **Weak/keyboard-walk patterns** (`123456`, `qwerty`, repeated chars,
  numeric-only, common words, year-suffixed passwords)
- **Email-derived variants** (reversed local-part, name + digits, etc.) —
  the kind of guesses an attacker who already knows your email would try
  first
- **Entropy** (character-class diversity × length) as a rough strength score

Each check runs in its own thread, and the frontend shows a live "scan in
progress" view while they run.

## Why this exists

Most password strength meters only check length and character variety.
This tool goes a step further by testing the same low-effort guesses a
real attacker would try first — without ever contacting a live service or
attempting to authenticate anywhere. All comparisons are done locally
against static wordlists/pattern rules.

**Only audit passwords and accounts you own or have explicit permission
to test.**

## Setup

```bash
pip install flask
python app.py
```

Visit `http://127.0.0.1:5000`.

## Optional: email alerts

If you want SentinelTrap to email you when a password comes back weak,
set these environment variables before running:

```bash
export SMTP_HOST=smtp.gmail.com
export SMTP_PORT=587
export SMTP_USER=you@example.com
export SMTP_PASS=your-app-password
export SMTP_FROM=you@example.com   # optional, defaults to SMTP_USER
```

Without these set, the app runs normally — it just skips sending mail
and says so in the UI.

## Logging

Every audit run is appended to `password_checker.log` with a timestamp,
verdict, and a **masked** version of the password (e.g. `p******3`) —
the full password is never written to disk.

## Project structure

```
app.py                     Flask backend, checks, threading, SMTP alert
templates/form.html        Audit form + results UI
static/css/style.css       Terminal-style theme
static/js/main.js          Form handling, live scan animation, results
rockyou_subset.txt         Sample weak-password wordlist
password_checker.log       Generated at runtime
```

## Extending

- Swap `rockyou_subset.txt` for a larger local wordlist if you have one
  (keep it out of version control if it's large).
- Add more entries to `WEAK_PATTERNS` in `app.py` for organization-specific
  policies (e.g. banning your company name).
- The entropy check is intentionally simple; swap in `zxcvbn` for a more
  sophisticated strength estimate if you want to install the extra
  dependency.
