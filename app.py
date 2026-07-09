"""
SentinelTrap — Web-based Password Strength Auditor
----------------------------------------------------
Flask app that audits a password's resistance to common, low-effort
guessing strategies: wordlist matches, weak/keyboard patterns, and
email-derived variants (e.g. reversed local-part, name+digits).

This tool is for auditing YOUR OWN passwords / accounts you own or
have explicit permission to test. It does not attempt to authenticate
against any live service — it only compares a submitted password
against local wordlists and pattern rules, entirely offline.

Run:
    pip install flask
    python app.py
Then visit http://127.0.0.1:5000
"""

import os
import re
import time
import queue
import logging
import threading
from datetime import datetime
from email.message import EmailMessage
import smtplib

from flask import Flask, render_template, request, jsonify, Response

app = Flask(__name__)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
WORDLIST_PATH = os.path.join(BASE_DIR, "rockyou_subset.txt")
LOG_PATH = os.path.join(BASE_DIR, "password_checker.log")

# --------------------------------------------------------------------------
# Logging — every audit run is recorded locally for the user's own review.
# Passwords themselves are never written to the log, only a masked form
# and the audit result.
# --------------------------------------------------------------------------
logging.basicConfig(
    filename=LOG_PATH,
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
)


def mask(password: str) -> str:
    if len(password) <= 2:
        return "*" * len(password)
    return password[0] + "*" * (len(password) - 2) + password[-1]


# --------------------------------------------------------------------------
# Load wordlist once at startup
# --------------------------------------------------------------------------
def load_wordlist(path):
    words = set()
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                w = line.strip()
                if w:
                    words.add(w.lower())
    return words


WORDLIST = load_wordlist(WORDLIST_PATH)

# Common weak / keyboard-walk patterns, checked with regex so variants
# (trailing digits, case) are still caught.
WEAK_PATTERNS = [
    (r"^123+", "sequential digits"),
    (r"^(qwerty|asdf|zxcv)", "keyboard walk"),
    (r"^(password|passw0rd|letmein|welcome|admin|iloveyou)", "extremely common word"),
    (r"^(.)\1{3,}$", "repeated character"),
    (r"^\d{4,8}$", "numeric-only password"),
    (r"(19|20)\d{2}$", "ends in a year — easily guessed"),
]


def check_wordlist(password: str) -> dict:
    hit = password.lower() in WORDLIST
    return {"check": "wordlist", "hit": hit, "detail": "Found in common-password wordlist" if hit else None}


def check_weak_patterns(password: str) -> dict:
    for pattern, label in WEAK_PATTERNS:
        if re.search(pattern, password, re.IGNORECASE):
            return {"check": "weak_pattern", "hit": True, "detail": label}
    return {"check": "weak_pattern", "hit": False, "detail": None}


def email_variants(email: str) -> list:
    local = email.split("@")[0] if "@" in email else email
    variants = {
        local,
        local[::-1],
        local + "123",
        local.capitalize(),
        local.capitalize() + "!",
    }
    return list(variants)


def check_email_derived(password: str, email: str) -> dict:
    if not email:
        return {"check": "email_derived", "hit": False, "detail": None}
    variants = email_variants(email)
    pw_lower = password.lower()
    for v in variants:
        if pw_lower == v.lower():
            return {"check": "email_derived", "hit": True, "detail": f"Matches an email-derived guess ('{v}')"}
    return {"check": "email_derived", "hit": False, "detail": None}


def check_entropy(password: str) -> dict:
    classes = 0
    for cls in (r"[a-z]", r"[A-Z]", r"[0-9]", r"[^a-zA-Z0-9]"):
        if re.search(cls, password):
            classes += 1
    score = classes * len(password)
    weak = score < 20
    return {
        "check": "entropy",
        "hit": weak,
        "detail": f"Low character diversity / length (score {score})" if weak else None,
        "score": score,
    }


# --------------------------------------------------------------------------
# Multithreaded audit runner — each check runs in its own thread and
# reports progress back through a thread-safe queue so the frontend can
# render a live "scan in progress" view.
# --------------------------------------------------------------------------
def run_audit(password: str, email: str, progress_q: "queue.Queue"):
    checks = [
        ("Scanning common-password wordlist", check_wordlist, (password,)),
        ("Testing weak/keyboard patterns", check_weak_patterns, (password,)),
        ("Testing email-derived variants", check_email_derived, (password, email)),
        ("Estimating entropy", check_entropy, (password,)),
    ]

    results = []
    threads = []
    lock = threading.Lock()

    def worker(label, fn, args):
        time.sleep(0.3)  # simulate realistic scan pacing for the UI
        result = fn(*args)
        with lock:
            results.append(result)
            progress_q.put({"label": label, "done": True, "result": result})

    for label, fn, args in checks:
        t = threading.Thread(target=worker, args=(label, fn, args))
        threads.append(t)
        t.start()

    for t in threads:
        t.join()

    any_hit = any(r["hit"] for r in results)
    verdict = "WEAK" if any_hit else "OK"
    progress_q.put({"done_all": True, "verdict": verdict, "results": results})
    return verdict, results


def send_alert_email(to_email: str, verdict: str, reasons: list):
    """
    Sends a notification email if SMTP is configured via environment
    variables. Silently no-ops if not configured, so the app runs fine
    without email set up.
    """
    host = os.environ.get("SMTP_HOST")
    port = os.environ.get("SMTP_PORT", "587")
    user = os.environ.get("SMTP_USER")
    pw = os.environ.get("SMTP_PASS")
    sender = os.environ.get("SMTP_FROM", user)

    if not all([host, user, pw, to_email]):
        logging.info("SMTP not configured — skipping email alert.")
        return False

    msg = EmailMessage()
    msg["Subject"] = "SentinelTrap: weak password detected"
    msg["From"] = sender
    msg["To"] = to_email
    body = "Your password audit came back WEAK.\n\nReasons:\n" + "\n".join(f"- {r}" for r in reasons)
    msg.set_content(body)

    try:
        with smtplib.SMTP(host, int(port)) as server:
            server.starttls()
            server.login(user, pw)
            server.send_message(msg)
        return True
    except Exception as e:
        logging.warning(f"Failed to send alert email: {e}")
        return False


@app.route("/")
def index():
    return render_template("form.html")


@app.route("/api/check", methods=["POST"])
def api_check():
    data = request.get_json(force=True) or {}
    password = data.get("password", "")
    email = data.get("email", "").strip()

    if not password:
        return jsonify({"error": "Password is required."}), 400

    q: "queue.Queue" = queue.Queue()
    verdict, results = run_audit(password, email, q)

    reasons = [r["detail"] for r in results if r["hit"] and r["detail"]]

    logging.info(f"Audit run | masked_password={mask(password)} | email={email or 'n/a'} | verdict={verdict}")

    alert_sent = False
    if verdict == "WEAK" and email:
        alert_sent = send_alert_email(email, verdict, reasons)

    return jsonify({
        "verdict": verdict,
        "reasons": reasons,
        "results": results,
        "alert_sent": alert_sent,
        "timestamp": datetime.utcnow().isoformat() + "Z",
    })


if __name__ == "__main__":
    app.run(debug=True)
