#!/usr/bin/env python3
"""limitop — a btop/htop-style terminal monitor for Claude Code and Codex usage limits.

Shows the 5-hour session window and weekly windows for both tools, with live
countdowns to each reset, a pace indicator and a 24h history sparkline.

Data sources
  Claude : GET https://api.anthropic.com/api/oauth/usage using the Claude Code
           login (macOS Keychain "Claude Code-credentials", or ~/.claude/.credentials.json).
  Codex  : GET https://chatgpt.com/backend-api/wham/usage using ~/.codex/auth.json,
           falling back to the rate_limits snapshots Codex writes into
           ~/.codex/sessions/**/rollout-*.jsonl (works offline).

Pure standard library. Keys: q quit · r refresh now · s toggle side-by-side/stacked
"""
import argparse
import base64
import curses
import json
import math
import os
import shutil
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
from datetime import datetime
from pathlib import Path

VERSION = "1.0"
HOME = Path.home()
STATE_DIR = Path(os.environ.get("XDG_STATE_HOME", HOME / ".local" / "state")) / "limitop"
HIST_FILE = STATE_DIR / "history.jsonl"
CACHE_FILE = STATE_DIR / "last.json"
CODEX_HOME = Path(os.environ.get("CODEX_HOME", HOME / ".codex"))
CLAUDE_HOME = Path(os.environ.get("CLAUDE_CONFIG_DIR", HOME / ".claude"))
HIST_DAYS = 8
FIVE_H = 5 * 3600
WEEK = 7 * 86400

CLAUDE_URL = "https://api.anthropic.com/api/oauth/usage"
CODEX_URL = "https://chatgpt.com/backend-api/wham/usage"

CLAUDE_LABELS = {
    "five_hour": "5-hour session",
    "seven_day": "weekly · all models",
    "seven_day_opus": "weekly · Opus",
    "seven_day_sonnet": "weekly · Sonnet",
    "seven_day_oauth_apps": "weekly · apps",
}


class FetchError(Exception):
    def __init__(self, msg, retry_after=None):
        super().__init__(msg)
        self.retry_after = retry_after


# ───────────────────────────── helpers ─────────────────────────────

def parse_iso(s):
    if s is None:
        return None
    if isinstance(s, (int, float)):
        return float(s)
    return datetime.fromisoformat(str(s).replace("Z", "+00:00")).timestamp()


def fmt_dur(secs):
    secs = max(0, int(secs))
    d, r = divmod(secs, 86400)
    h, r = divmod(r, 3600)
    m, s = divmod(r, 60)
    if d:
        return f"{d}d {h:02d}h {m:02d}m"
    if h:
        return f"{h}h {m:02d}m {s:02d}s"
    return f"{m}m {s:02d}s"


def fmt_short(secs):
    secs = max(0, int(secs))
    d, r = divmod(secs, 86400)
    h, r = divmod(r, 3600)
    m, s = divmod(r, 60)
    if d:
        return f"{d}d{h}h"
    if h:
        return f"{h}h{m:02d}m"
    if m:
        return f"{m}m"
    return f"{s}s"


def fmt_clock(ts):
    t = datetime.fromtimestamp(ts)
    if ts - time.time() < 20 * 3600:
        return t.strftime("%H:%M")
    return t.strftime("%a %H:%M")


def window_key(secs):
    if secs is None:
        return "window"
    if abs(secs - FIVE_H) < 120:
        return "five_hour"
    if abs(secs - WEEK) < 3600:
        return "seven_day"
    return f"w{int(secs // 60)}"


def window_label(secs):
    k = window_key(secs)
    if k == "five_hour":
        return "5-hour session"
    if k == "seven_day":
        return "weekly"
    mins = int(secs // 60)
    return f"{mins // 60}h window" if mins % 60 == 0 else f"{mins}m window"


def jwt_claims(tok):
    try:
        part = tok.split(".")[1]
        part += "=" * (-len(part) % 4)
        return json.loads(base64.urlsafe_b64decode(part))
    except Exception:
        return {}


_SSL_CTX = None


def ssl_context():
    """python.org builds on macOS ship without CA certs; fall back to certifi or the system bundle."""
    global _SSL_CTX
    if _SSL_CTX is not None:
        return _SSL_CTX
    import ssl
    paths = ssl.get_default_verify_paths()
    if os.environ.get("SSL_CERT_FILE") or (paths.cafile and os.path.exists(paths.cafile)) \
            or (paths.capath and os.path.isdir(paths.capath) and os.listdir(paths.capath)):
        _SSL_CTX = ssl.create_default_context()
        return _SSL_CTX
    cafile = None
    try:
        import certifi
        cafile = certifi.where()
    except Exception:
        pass
    for cand in (cafile, "/etc/ssl/cert.pem", "/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt"):
        if cand and os.path.exists(cand):
            _SSL_CTX = ssl.create_default_context(cafile=cand)
            return _SSL_CTX
    _SSL_CTX = ssl.create_default_context()
    return _SSL_CTX


def http_json(url, headers, timeout=15):
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ssl_context()) as r:
            return json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        ra = e.headers.get("retry-after") if e.headers else None
        try:
            ra = float(ra) if ra else None
        except ValueError:
            ra = None
        if e.code == 401:
            raise FetchError("login rejected (401)", ra)
        if e.code == 403:
            raise FetchError("forbidden (403)", ra)
        if e.code == 429:
            raise FetchError("rate-limited by API (429)", ra or 300)
        raise FetchError(f"HTTP {e.code}", ra)
    except urllib.error.URLError as e:
        raise FetchError(f"network: {e.reason}")
    except (TimeoutError, OSError) as e:
        raise FetchError(f"network: {e}")
    except json.JSONDecodeError:
        raise FetchError("unexpected response (not JSON)")


# ───────────────────────────── Claude ─────────────────────────────

def claude_oauth():
    data = None
    if sys.platform == "darwin":
        try:
            p = subprocess.run(
                ["security", "find-generic-password", "-s", "Claude Code-credentials", "-w"],
                capture_output=True, text=True, timeout=20)
            if p.returncode == 0 and p.stdout.strip():
                data = json.loads(p.stdout)
        except Exception:
            data = None
    if data is None:
        f = CLAUDE_HOME / ".credentials.json"
        if f.exists():
            try:
                data = json.loads(f.read_text())
            except Exception:
                data = None
    return (data or {}).get("claudeAiOauth")


def fetch_claude():
    o = claude_oauth()
    if not o or not o.get("accessToken"):
        raise FetchError("no Claude Code login found — run `claude` then /login")
    exp = o.get("expiresAt") or 0
    if exp and exp / 1000 < time.time():
        raise FetchError("Claude token expired — open `claude` once to refresh it", 60)
    try:
        d = http_json(CLAUDE_URL, {
            "Authorization": f"Bearer {o['accessToken']}",
            "anthropic-beta": "oauth-2025-04-20",
            "Accept": "application/json",
            "User-Agent": f"limitop/{VERSION}",
        })
    except FetchError as e:
        if "401" in str(e):
            raise FetchError("Claude login rejected — open `claude` to refresh it", 120)
        raise
    wins = []
    for k, v in d.items():
        if not isinstance(v, dict) or v.get("utilization") is None:
            continue
        if k.startswith("five_hour"):
            secs = FIVE_H
        elif k.startswith("seven_day"):
            secs = WEEK
        else:
            continue
        wins.append(dict(key=k, label=CLAUDE_LABELS.get(k, k.replace("_", " ")),
                         used=float(v["utilization"]), secs=secs, resets=parse_iso(v.get("resets_at"))))
    order = list(CLAUDE_LABELS)
    wins.sort(key=lambda w: order.index(w["key"]) if w["key"] in order else 99)
    notes = []
    ex = d.get("extra_usage")
    if isinstance(ex, dict) and ex.get("is_enabled"):
        used, lim = ex.get("used_credits"), ex.get("monthly_limit")
        if used is not None and lim:
            notes.append(f"extra usage: {used / 100:.2f} / {lim / 100:.2f} this month")
    if not wins:
        raise FetchError("usage response had no windows")
    return dict(plan=o.get("subscriptionType") or "", windows=wins, src="api", at=time.time(), notes=notes)


# ───────────────────────────── Codex ─────────────────────────────

def codex_auth():
    f = CODEX_HOME / "auth.json"
    if not f.exists():
        return None
    try:
        return json.loads(f.read_text())
    except Exception:
        return None


def codex_plan(auth):
    tok = ((auth or {}).get("tokens") or {}).get("id_token") or ""
    c = jwt_claims(tok).get("https://api.openai.com/auth", {})
    return c.get("chatgpt_plan_type") or ""


def fetch_codex_api():
    a = codex_auth()
    t = (a or {}).get("tokens") or {}
    if not t.get("access_token"):
        raise FetchError("Codex not signed in with ChatGPT")
    h = {
        "Authorization": f"Bearer {t['access_token']}",
        "Accept": "application/json",
        "User-Agent": f"limitop/{VERSION}",
    }
    if t.get("account_id"):
        h["ChatGPT-Account-Id"] = t["account_id"]
    d = http_json(CODEX_URL, h)
    now = time.time()
    rl = d.get("rate_limit") or {}
    wins = []
    for key in ("primary_window", "secondary_window"):
        w = rl.get(key)
        if not isinstance(w, dict) or w.get("used_percent") is None:
            continue
        secs = w.get("limit_window_seconds") or (FIVE_H if key == "primary_window" else WEEK)
        resets = w.get("reset_at")
        if resets is None and w.get("reset_after_seconds") is not None:
            resets = now + w["reset_after_seconds"]
        wins.append(dict(key=window_key(secs), label=window_label(secs), used=float(w["used_percent"]),
                         secs=secs, resets=parse_iso(resets)))
    if not wins:
        raise FetchError("usage response had no windows")
    notes = []
    cr = d.get("credits") or {}
    if cr.get("has_credits") and not cr.get("unlimited"):
        notes.append(f"credits: {cr.get('balance')}")
    if rl.get("limit_reached"):
        notes.append("limit reached")
    return dict(plan=d.get("plan_type") or codex_plan(a), windows=wins, src="api", at=now, notes=notes)


def _rollouts(since=None):
    root = CODEX_HOME / "sessions"
    if not root.exists():
        return []
    files = []
    for p in root.rglob("rollout-*.jsonl"):
        try:
            mt = p.stat().st_mtime
        except OSError:
            continue
        if since is None or mt >= since:
            files.append((mt, p))
    files.sort(reverse=True)
    return files


def _rl_from_line(line):
    if '"rate_limits"' not in line:
        return None
    try:
        o = json.loads(line)
    except json.JSONDecodeError:
        return None
    p = o.get("payload") or o.get("msg") or {}
    rl = p.get("rate_limits") if isinstance(p, dict) else None
    if not isinstance(rl, dict) or not isinstance(rl.get("primary"), dict):
        return None
    if rl.get("limit_id") not in (None, "codex"):
        return None
    ts = parse_iso(o.get("timestamp")) or time.time()
    wins = []
    for key in ("primary", "secondary"):
        w = rl.get(key)
        if not isinstance(w, dict) or w.get("used_percent") is None:
            continue
        secs = (w.get("window_minutes") or (300 if key == "primary" else 10080)) * 60
        resets = w.get("resets_at")
        if resets is None and w.get("resets_in_seconds") is not None:
            resets = ts + w["resets_in_seconds"]
        wins.append(dict(key=window_key(secs), label=window_label(secs), used=float(w["used_percent"]),
                         secs=secs, resets=parse_iso(resets)))
    return (ts, wins) if wins else None


def codex_from_logs():
    """Newest rate_limits snapshot from Codex session logs."""
    for _, p in _rollouts()[:8]:
        try:
            size = p.stat().st_size
            with open(p, "rb") as f:
                f.seek(max(0, size - 1_500_000))
                lines = f.read().decode("utf-8", "replace").splitlines()
        except OSError:
            continue
        for line in reversed(lines):
            r = _rl_from_line(line)
            if r:
                ts, wins = r
                return dict(plan=codex_plan(codex_auth()), windows=wins, src="session log", at=ts, notes=[])
    return None


def codex_log_history():
    pts = []
    for _, p in _rollouts(since=time.time() - HIST_DAYS * 86400):
        try:
            with open(p, "r", encoding="utf-8", errors="replace") as f:
                for line in f:
                    r = _rl_from_line(line)
                    if r:
                        ts, wins = r
                        for w in wins:
                            pts.append((ts, w["key"], w["used"], w["resets"]))
        except OSError:
            continue
    return pts


def newest_rollout_mtime():
    root = CODEX_HOME / "sessions"
    if not root.exists():
        return 0
    # newest day directory is enough
    try:
        days = sorted(root.glob("*/*/*"), reverse=True)[:2]
        return max((p.stat().st_mtime for d in days for p in d.glob("rollout-*.jsonl")), default=0)
    except OSError:
        return 0


# ───────────────────────────── agent activity ─────────────────────────────
#
# Claude Code keeps a live registry at ~/.claude/sessions/<pid>.json whose
# "status" is busy | waiting | idle ("waiting" = permission prompt / question,
# with the reason in "waitingFor").
# Codex has no registry, so we read the tail of recent rollout logs:
# task_started without task_complete = working; a tool call with no output for
# a few seconds = probably waiting on an approval (or a long-running command).

RECENT_DONE = 600            # finished less than 10 min ago → "your turn"
CODEX_IDLE_SHOW = 2 * 3600   # finished Codex threads stay listed this long
CODEX_PENDING_WAIT = 8       # seconds a tool call can sit before we call it "waiting"
STATE_RANK = {"waiting": 0, "busy": 1, "done": 2, "idle": 3}
CALL_TYPES = {"function_call", "custom_tool_call", "local_shell_call"}
OUT_TYPES = {"function_call_output", "custom_tool_call_output", "local_shell_call_output"}

_claude_last = {}
_codex_cache = {}
_codex_names = {"mtime": -1, "names": {}}


def pid_alive(pid):
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except (OSError, OverflowError, TypeError, ValueError):
        return False


def claude_sessions(now):
    d = CLAUDE_HOME / "sessions"
    out = []
    if not d.is_dir():
        return out
    for f in d.glob("*.json"):
        try:
            o = json.loads(f.read_text())
            _claude_last[f] = o
        except (OSError, json.JSONDecodeError):
            o = _claude_last.get(f)  # file mid-write: reuse the last good read
            if o is None:
                continue
        pid = o.get("pid")
        if not isinstance(pid, int) or not pid_alive(pid):
            continue
        st = o.get("status")
        since = (o.get("statusUpdatedAt") or o.get("updatedAt") or o.get("startedAt") or now * 1000) / 1000
        if st == "waiting":
            state = "waiting"
        elif st == "busy":
            state = "busy"
        else:
            state = "done" if now - since < RECENT_DONE else "idle"
        cwd = o.get("cwd") or ""
        out.append(dict(id=f"claude:{o.get('sessionId') or pid}", name=o.get("name") or Path(cwd).name or "~",
                        cwd=cwd, state=state, detail=o.get("waitingFor") or "", since=since,
                        bg=o.get("kind") not in (None, "interactive")))
    return out


def codex_thread_names():
    f = CODEX_HOME / "session_index.jsonl"
    try:
        mt = f.stat().st_mtime
    except OSError:
        return {}
    if mt != _codex_names["mtime"]:
        names = {}
        try:
            for line in f.read_text(errors="replace").splitlines():
                try:
                    o = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if o.get("id") and o.get("thread_name"):
                    names[o["id"]] = o["thread_name"]
        except OSError:
            pass
        _codex_names.update(mtime=mt, names=names)
    return _codex_names["names"]


def parse_codex_rollout(p):
    info = dict(cwd="", id="", in_turn=False, pending=0, last_end=0.0)
    try:
        with open(p, "rb") as f:
            first = f.readline()
            size = f.seek(0, 2)
            start = max(0, size - 800_000)
            f.seek(start)
            tail = f.read().decode("utf-8", "replace").splitlines()
            if start > 0:
                tail = tail[1:]
    except OSError:
        return None
    try:
        meta = json.loads(first).get("payload") or {}
        info["cwd"] = meta.get("cwd") or ""
        info["id"] = meta.get("id") or ""
    except (json.JSONDecodeError, AttributeError):
        pass
    pending = {}
    for line in tail:
        if '"task_' not in line and '"turn_aborted"' not in line and '_call' not in line:
            continue
        try:
            o = json.loads(line)
        except json.JSONDecodeError:
            continue
        pl = o.get("payload")
        if not isinstance(pl, dict):
            continue
        t = pl.get("type")
        if o.get("type") == "event_msg":
            if t == "task_started":
                info["in_turn"] = True
                pending.clear()
            elif t in ("task_complete", "turn_aborted"):
                info["in_turn"] = False
                info["last_end"] = parse_iso(o.get("timestamp")) or 0.0
                pending.clear()
        elif o.get("type") == "response_item":
            if t in CALL_TYPES:
                pending[pl.get("call_id") or pl.get("id")] = True
            elif t in OUT_TYPES:
                pending.pop(pl.get("call_id"), None)
    info["pending"] = len(pending)
    return info


def codex_sessions(now):
    root = CODEX_HOME / "sessions"
    out = []
    if not root.is_dir():
        return out
    names = codex_thread_names()
    for k in range(3):
        dd = root / datetime.fromtimestamp(now - k * 86400).strftime("%Y/%m/%d")
        if not dd.is_dir():
            continue
        for p in dd.glob("rollout-*.jsonl"):
            try:
                mt = p.stat().st_mtime
            except OSError:
                continue
            age = now - mt
            if age > 12 * 3600:
                continue
            c = _codex_cache.get(p)
            if not c or c[0] != mt:
                c = (mt, parse_codex_rollout(p))
                _codex_cache[p] = c
            info = c[1]
            if not info:
                continue
            if info["in_turn"]:
                since = mt
                if age > 3 * 3600 or (not info["pending"] and age > 900):
                    state, detail = "idle", "stalled"
                elif info["pending"] and age > CODEX_PENDING_WAIT:
                    state, detail = "waiting", "tool pending · approval?"
                else:
                    state, detail = "busy", ""
            else:
                since = info["last_end"] or mt
                if now - since > CODEX_IDLE_SHOW:
                    continue
                state, detail = ("done" if now - since < RECENT_DONE else "idle"), ""
            sid = info["id"] or p.stem[-36:]
            out.append(dict(id=f"codex:{sid}", name=names.get(sid) or Path(info["cwd"]).name or "codex",
                            cwd=info["cwd"], state=state, detail=detail, since=since, bg=False))
    return out


def agg_state(sessions):
    if not sessions:
        return "off"
    return min((s["state"] for s in sessions), key=lambda s: STATE_RANK.get(s, 9))


def notify(kind, prov, s):
    title = ("Claude" if prov == "claude" else "Codex") + (" needs input" if kind == "waiting" else " finished")
    body = s["name"] + (f" — {s['detail']}" if s.get("detail") else "")
    try:
        if sys.platform == "darwin":
            script = (f"display notification {json.dumps(body, ensure_ascii=False)} "
                      f"with title {json.dumps(title, ensure_ascii=False)} subtitle \"limitop\"")
            subprocess.Popen(["osascript", "-e", script], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        elif shutil.which("notify-send"):
            subprocess.Popen(["notify-send", title, body], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except OSError:
        pass


# ───────────────────────────── demo data ─────────────────────────────

def demo_snaps():
    now = time.time()
    c = dict(plan="max", src="demo", at=now - 14, notes=[], windows=[
        dict(key="five_hour", label="5-hour session", used=63, secs=FIVE_H, resets=now + 2 * 3600 + 13 * 60 + 5),
        dict(key="seven_day", label="weekly · all models", used=41, secs=WEEK, resets=now + 3 * 86400 + 5 * 3600),
        dict(key="seven_day_opus", label="weekly · Opus", used=88, secs=WEEK, resets=now + 3 * 86400 + 5 * 3600),
    ])
    x = dict(plan="plus", src="demo", at=now - 95, notes=[], windows=[
        dict(key="five_hour", label="5-hour session", used=30, secs=FIVE_H, resets=now + 47 * 60 + 12),
        dict(key="seven_day", label="weekly", used=65, secs=WEEK, resets=now + 5 * 86400 + 2 * 3600),
    ])
    hist = {"claude": [], "codex": []}
    for i in range(24 * 12):
        t = now - i * 300
        hist["claude"].append((t, "five_hour", max(0, 63 - i * 0.9) % 100, now))
        hist["codex"].append((t, "five_hour", (abs((i % 60) - 30) * 2.5), now))
    return c, x, hist


def demo_agents(now, t0):
    # cycle the Claude session through every state so all the animations show
    cyc = ["busy", "waiting", "done", "idle"][int((now - t0) // 6) % 4]
    det = "permission prompt" if cyc == "waiting" else ""
    return {
        "claude": [
            dict(id="claude:a", name="wiz-20", cwd="~/wiz", state=cyc, detail=det, since=t0, bg=False),
            dict(id="claude:b", name="limitop", cwd="~/limitop", state="busy", detail="", since=now - 7, bg=False),
            dict(id="claude:c", name="trading", cwd="~/trading", state="idle", detail="", since=now - 5400, bg=False),
        ],
        "codex": [
            dict(id="codex:a", name="Improve graphics realism", cwd="~/wiz", state="busy", detail="", since=now - 3,
                 bg=False),
            dict(id="codex:b", name="Guardian review", cwd="~/wiz", state="done", detail="", since=now - 140, bg=False),
        ],
    }


# ───────────────────────────── monitor state ─────────────────────────────

class Monitor:
    def __init__(self, args):
        self.args = args
        self.t0 = time.time()
        self.lock = threading.Lock()
        self.wake = threading.Event()
        self.claude = dict(snap=None, err=None, next=0.0, backoff=args.claude_interval)
        self.codex_api = dict(snap=None, err=None, next=0.0, backoff=args.codex_interval)
        self.codex_log = dict(snap=None, err=None, mtime=-1)
        self.hist = {"claude": [], "codex": []}
        self.codex_backfill = []
        self.fetching = set()
        self.agents = {"claude": [], "codex": []}
        self.events = []
        self._prev_states = None
        if args.demo:
            c, x, h = demo_snaps()
            self.claude["snap"], self.codex_api["snap"], self.hist = c, x, h
            return
        self._load_cache()
        self._load_history()

    # persistence
    def _load_cache(self):
        try:
            d = json.loads(CACHE_FILE.read_text())
            if d.get("claude"):
                self.claude["snap"] = d["claude"]
            if d.get("codex_api"):
                self.codex_api["snap"] = d["codex_api"]
        except Exception:
            pass

    def _save_cache(self):
        try:
            STATE_DIR.mkdir(parents=True, exist_ok=True)
            CACHE_FILE.write_text(json.dumps({"claude": self.claude["snap"], "codex_api": self.codex_api["snap"]}))
        except OSError:
            pass

    def _load_history(self):
        cutoff = time.time() - HIST_DAYS * 86400
        keep = []
        try:
            for line in HIST_FILE.read_text().splitlines():
                try:
                    o = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if o.get("t", 0) >= cutoff:
                    keep.append(line)
                    self.hist.setdefault(o["p"], []).append((o["t"], o["k"], o["u"], o.get("r")))
            STATE_DIR.mkdir(parents=True, exist_ok=True)
            HIST_FILE.write_text("\n".join(keep) + ("\n" if keep else ""))
        except OSError:
            pass

    def _record(self, prov, snap):
        lines = []
        for w in snap["windows"]:
            pt = (snap["at"], w["key"], w["used"], w["resets"])
            self.hist.setdefault(prov, []).append(pt)
            lines.append(json.dumps({"t": round(pt[0], 1), "p": prov, "k": pt[1], "u": pt[2], "r": pt[3]}))
        try:
            STATE_DIR.mkdir(parents=True, exist_ok=True)
            with open(HIST_FILE, "a") as f:
                f.write("\n".join(lines) + "\n")
        except OSError:
            pass

    # usage fetching
    def refresh_now(self):
        with self.lock:
            self.claude["next"] = 0
            self.codex_api["next"] = 0
            self.codex_log["mtime"] = -1
        self.wake.set()

    def _poll_api(self, slot, name, fn, interval, prov):
        if time.time() < slot["next"]:
            return
        self.fetching.add(name)
        try:
            snap = fn()
            with self.lock:
                slot["snap"], slot["err"] = snap, None
                slot["backoff"] = interval
                slot["next"] = time.time() + interval
                self._record(prov, snap)
                self._save_cache()
        except FetchError as e:
            with self.lock:
                slot["err"] = str(e)
                slot["backoff"] = min(max(slot["backoff"] * 2, interval), 1800)
                wait = e.retry_after or slot["backoff"]
                slot["next"] = time.time() + wait
        except Exception as e:  # never let the thread die
            with self.lock:
                slot["err"] = f"{type(e).__name__}: {e}"
                slot["next"] = time.time() + interval
        finally:
            self.fetching.discard(name)

    def _poll_logs(self):
        mt = newest_rollout_mtime()
        if mt == self.codex_log["mtime"]:
            return
        snap = codex_from_logs()
        with self.lock:
            self.codex_log["mtime"] = mt
            if snap:
                self.codex_log["snap"] = snap

    def run(self):
        if self.args.demo:
            return
        threading.Thread(target=self._backfill, daemon=True).start()
        while True:
            if not self.args.no_codex:
                try:
                    self._poll_logs()
                except Exception:
                    pass
            if not self.args.offline:
                if not self.args.no_claude:
                    self._poll_api(self.claude, "claude", fetch_claude, self.args.claude_interval, "claude")
                if not self.args.no_codex and not self.args.codex_logs_only:
                    self._poll_api(self.codex_api, "codex", fetch_codex_api, self.args.codex_interval, "codex")
            self.wake.wait(3)
            self.wake.clear()

    def _backfill(self):
        if self.args.no_codex:
            return
        pts = codex_log_history()
        with self.lock:
            self.codex_backfill = pts

    # agent activity
    def poll_agents(self):
        now = time.time()
        a = {"claude": [] if self.args.no_claude else claude_sessions(now),
             "codex": [] if self.args.no_codex else codex_sessions(now)}
        prev = self._prev_states or {}
        ev = []
        for prov, ss in a.items():
            for s in ss:
                before = prev.get(s["id"])
                if s["state"] == "waiting" and before != "waiting":
                    ev.append(("waiting", prov, s))
                elif s["state"] == "done" and before in ("busy", "waiting"):
                    ev.append(("done", prov, s))
        self._prev_states = {s["id"]: s["state"] for ss in a.values() for s in ss}
        with self.lock:
            self.agents = a
            self.events.extend(ev)

    def agent_loop(self):
        if self.args.demo or self.args.no_agents:
            return
        while True:
            try:
                self.poll_agents()
            except Exception:
                pass
            time.sleep(1)

    def pop_events(self):
        with self.lock:
            ev, self.events = self.events, []
        return ev

    # views
    def view(self):
        now = time.time()
        with self.lock:
            agents = demo_agents(now, self.t0) if self.args.demo else self.agents
            show = not self.args.no_agents
            c = self.claude
            claude = dict(name="Claude", kind="claude", style="claude", snap=c["snap"], err=c["err"],
                          next=c["next"], fetching="claude" in self.fetching,
                          hist=list(self.hist.get("claude", [])), agents=list(agents["claude"]), show_agents=show)
            api, log = self.codex_api["snap"], self.codex_log["snap"]
            snap = api
            if log and (not api or log["at"] > api["at"]):
                snap = log
            err = self.codex_api["err"]
            if err and snap is log and log:
                err = f"api: {err} · using session logs"
            codex = dict(name="Codex", kind="codex", style="codex", snap=snap, err=err,
                         next=self.codex_api["next"], fetching="codex" in self.fetching,
                         hist=list(self.hist.get("codex", [])) + self.codex_backfill,
                         agents=list(agents["codex"]), show_agents=show)
        out = []
        if not self.args.no_claude:
            out.append(claude)
        if not self.args.no_codex:
            out.append(codex)
        return out


# ───────────────────────────── styles ─────────────────────────────
# A style is a name from STYLES, or "x<n>" (256-colour fg), "X<n>" (bold fg),
# "b<fg>_<bg>" (bold fg on bg).

GRAD = [46, 82, 118, 154, 190, 226, 220, 214, 208, 202, 196]
STYLES = {
    "text": (None, False, None), "dim": (244, False, None), "faint": (239, False, None),
    "border": (240, False, None), "title": (255, True, None), "claude": (209, True, None),
    "codex": (117, True, None), "ok": (114, False, None), "okb": (114, True, None),
    "warn": (221, False, None), "bad": (203, True, None), "marker": (255, True, None),
    "empty": (237, False, None), "count": (81, True, None),
}
for _i, _c in enumerate(GRAD):
    STYLES[f"g{_i}"] = (_c, False, None)

BRAND = {"claude": 209, "codex": 117}
BRAND_DIM = {"claude": 130, "codex": 31}
CLAUDE_RAMP = [166, 202, 208, 209, 215, 216, 223, 230, 223, 216, 215, 209, 208, 202]
CODEX_RAMP = [25, 31, 38, 45, 51, 87, 123, 159, 195, 159, 123, 87, 51, 45, 38, 31]
SPIN = {"claude": "·✢✳✶✻✽✻✶✳✢", "codex": "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"}
SPARK = " ▁▂▃▄▅▆▇█"

CODEX_ART = [  # small Codex logo
    "╭───────────╮",
    "│ ▀▀▄▄      │",
    "│     ██    │",
    "│ ▄▄▀▀ ▄▄▄▄ │",
    "╰───────────╯",
]
LOGO_SIZES = {"big": (18, 9), "small": (13, 5)}
QUAD = " ▘▝▀▖▌▞▛▗▚▐▜▄▙▟█"  # quadrant glyph for bits tl=1 tr=2 bl=4 br=8
# Claude spark: (angle in radians, relative length) — deliberately irregular, like the real mark
CLAUDE_RAYS = [(0.13 + i * math.pi / 6, l) for i, l in
               enumerate([1.0, 0.8, 0.95, 0.74, 1.0, 0.84, 0.96, 0.78, 1.0, 0.82, 0.92, 0.76])]
CODE_LINES = ["━━━ ━━━━", "━━ ━━━", "━━━━━ ━", "━ ━━━━", "━━━━ ━━", "━━ ━━━━━", "━━━━━━", "━ ━━ ━━"]
TRAFFIC = (203, 221, 114)


def style_spec(name):
    s = STYLES.get(name)
    if s:
        return s
    try:
        if name[0] == "x":
            return (int(name[1:]), False, None)
        if name[0] == "X":
            return (int(name[1:]), True, None)
        if name[0] == "b":
            fg, bg = name[1:].split("_")
            return (int(fg), True, int(bg))
    except (ValueError, IndexError):
        pass
    return (None, False, None)


def basic_color(c):
    """Map a 256-colour index to the 8 basic colours (for limited terminals)."""
    if c is None or c < 0:
        return None
    if c < 16:
        return c % 8
    if c >= 232:
        return 7 if c >= 250 else None
    c -= 16
    r, g, b = c // 36, (c // 6) % 6, c % 6
    idx = (1 if r >= 3 else 0) | (2 if g >= 3 else 0) | (4 if b >= 3 else 0)
    return idx or None


def blink(now, hz=2.5):
    return int(now * hz) % 2 == 0


def alert_style(now):
    return "b16_226" if blink(now) else "b231_160"


def pct_style(p):
    return "ok" if p < 50 else "warn" if p < 80 else "bad"


def grad_style(frac):
    return f"g{min(10, max(0, int(round(frac * 10))))}"


def wrap(text, width):
    import textwrap
    return textwrap.wrap(text, max(10, width)) or [""]


def trunc(text, n):
    if n <= 0:
        return ""
    return text if len(text) <= n else text[: max(0, n - 1)] + "…"


# ───────────────────────────── rendering ─────────────────────────────

class Canvas:
    def __init__(self, w, h):
        self.w, self.h = w, h
        self.cells = [[(" ", "text") for _ in range(w)] for _ in range(h)]

    def put(self, y, x, text, style="text"):
        if not 0 <= y < self.h:
            return
        for i, ch in enumerate(text):
            xx = x + i
            if 0 <= xx < self.w:
                self.cells[y][xx] = (ch, style)

    def rput(self, y, x_right, text, style="text"):
        self.put(y, x_right - len(text), text, style)

    def box(self, y, x, h, w, title_parts=(), right_parts=(), bstyle="border"):
        if h < 2 or w < 4:
            return
        self.put(y, x, "╭" + "─" * (w - 2) + "╮", bstyle)
        for r in range(1, h - 1):
            self.put(y + r, x, "│", bstyle)
            self.put(y + r, x + w - 1, "│", bstyle)
        self.put(y + h - 1, x, "╰" + "─" * (w - 2) + "╯", bstyle)
        cx = x + 2
        for text, st in title_parts:
            self.put(y, cx, "┤", bstyle)
            self.put(y, cx + 1, text, st)
            self.put(y, cx + 1 + len(text), "├", bstyle)
            cx += len(text) + 3
        rx = x + w - 2
        for text, st in reversed(right_parts):
            seg = len(text) + 2
            if rx - seg < cx + 1:
                break
            self.put(y, rx - seg, "┤", bstyle)
            self.put(y, rx - seg + 1, text, st)
            self.put(y, rx - 1, "├", bstyle)
            rx -= seg + 1


def raster(w, h, inside):
    """Rasterise a shape into quadrant blocks. inside(x, y) uses units where a cell is 1 wide, 2 tall."""
    rows = []
    for r in range(h):
        line = []
        for c in range(w):
            bits = 0
            for b, (dx, dy) in enumerate(((0.25, 0.5), (0.75, 0.5), (0.25, 1.5), (0.75, 1.5))):
                if inside(c + dx, 2 * r + dy):
                    bits |= 1 << b
            line.append(QUAD[bits])
        rows.append(line)
    return rows


def seg_dist(px, py, ax, ay, bx, by):
    vx, vy = bx - ax, by - ay
    t = max(0.0, min(1.0, ((px - ax) * vx + (py - ay) * vy) / (vx * vx + vy * vy)))
    return math.hypot(px - ax - t * vx, py - ay - t * vy)


def claude_shape(w, h, state, now):
    cx, cy = w / 2, h
    R = min(w / 2, h) - 0.2
    rot = now * 0.35 if state == "busy" else 0.0
    rays = []
    for i, (a, l) in enumerate(CLAUDE_RAYS):
        if state == "busy":  # rays breathe while it works
            l *= 0.84 + 0.16 * math.sin(now * 2.6 + i * 1.9)
        elif state == "waiting":  # restless twitch
            l *= 0.9 + 0.1 * math.sin(now * 9 + i * 2.3)
        a += rot
        rays.append((math.cos(a), math.sin(a), l * R))
    wb, wt = max(0.6, R * 0.17), max(0.35, R * 0.08)  # tapered rays with rounded tips
    core = R * 0.22

    def inside(ux, uy):
        dx, dy = ux - cx, uy - cy
        if dx * dx + dy * dy <= core * core:
            return True
        for ca, sa, L in rays:
            t = dx * ca + dy * sa
            if 0 <= t <= L - wt and abs(dy * ca - dx * sa) <= wb + (wt - wb) * (t / L):
                return True
            ex, ey = dx - ca * (L - wt), dy - sa * (L - wt)
            if ex * ex + ey * ey <= wt * wt:
                return True
        return False

    return raster(w, h, inside)


def claude_color(state, d, now):
    """d = distance from centre, 0 (core) .. 1 (longest ray tip)."""
    if state == "waiting":
        if int(d * 5 - now * 12) % 4 == 0:  # ripples running outward
            return "X231"
        return "X226" if blink(now) else "X196"
    if state == "busy":
        return f"X{CLAUDE_RAMP[int(d * 7 - now * 9) % len(CLAUDE_RAMP)]}"
    if state == "done":
        return f"X{[230, 223, 216, 215, 209, 209, 208, 202][min(7, int(d * 7))]}"
    if state == "idle":
        return f"x{[138, 137, 131, 130, 94][min(4, int(d * 4.5))]}"
    return "x238"


def codex_color(state, c, r, now):
    if state == "waiting":
        return "X226" if blink(now) else "X196"
    if state == "busy":
        return f"X{CODEX_RAMP[int(c * 0.8 + r * 0.5 - now * 14) % len(CODEX_RAMP)]}"
    if state == "done":
        return f"X{[159, 153, 123, 117, 117, 111, 75, 69, 68][min(8, max(0, int(r)))]}"
    if state == "idle":
        return "x31" if r < 4 else "x24"
    return "x238"


def draw_codex_big(cv, y, x, state, now):
    W, H = LOGO_SIZES["big"]
    iw = W - 2
    frame = ["╭" + "─" * iw + "╮", "│" + " " * iw + "│", "├" + "─" * iw + "┤"] + \
            ["│" + " " * iw + "│"] * (H - 4) + ["╰" + "─" * iw + "╯"]
    for r, line in enumerate(frame):
        for c, ch in enumerate(line):
            if ch != " ":
                cv.put(y + r, x + c, ch, codex_color(state, c, r, now))
    # title bar: traffic-light dots + label
    for i, col in enumerate(TRAFFIC):
        if state == "waiting":
            st = "X226" if blink(now) else "X196"
        elif state in ("busy", "done"):
            st = f"X{col}"
        else:
            st = "x239" if state == "idle" else "x237"
        cv.put(y + 1, x + 2 + 2 * i, "●", st)
    label = "codex"
    if state == "busy":
        label = SPIN["codex"][int(now * 10) % len(SPIN["codex"])] + " codex"
    cv.put(y + 1, x + W - 2 - len(label), label, "x245" if state != "off" else "x237")
    # body: big chevron prompt + cursor, rasterised
    bw, bh = iw, H - 4
    if state == "busy":
        cur = 1.0 + (int(now * 5) % 5)  # cursor "typing"
    elif state == "done" and not blink(now, 1.2):
        cur = 0.0  # blinking prompt: your turn
    else:
        cur = 4.5
    mid = bh  # vertical centre in units

    def inside(ux, uy):
        if seg_dist(ux, uy, 1.6, mid - 3.4, 6.2, mid) <= 0.95 or seg_dist(ux, uy, 6.2, mid, 1.6, mid + 3.4) <= 0.95:
            return True
        return cur > 0 and 8.2 <= ux <= 8.2 + cur and mid + 3.0 <= uy <= mid + 3.9

    body = raster(bw, bh, inside)
    k = int(now * 2.5) if state == "busy" else 0
    code_st = f"x{BRAND_DIM['codex']}" if state == "busy" else ("x239" if state in ("done", "waiting") else "x236")
    for r, line in enumerate(body):
        if r < bh - 2:  # faint code lines scrolling beside the prompt
            code = CODE_LINES[(k + r) % len(CODE_LINES)][: bw - 9]
            cv.put(y + 3 + r, x + 1 + 9, code, code_st)
        for c, ch in enumerate(line):
            if ch != " ":
                cv.put(y + 3 + r, x + 1 + c, ch, codex_color(state, c, r + 3, now))


def draw_logo(cv, y, x, kind, state, now, size="small"):
    w, h = LOGO_SIZES[size]
    if kind == "claude":
        cx, cy, R = w / 2, h, min(w / 2, h)
        for r, line in enumerate(claude_shape(w, h, state, now)):
            for c, ch in enumerate(line):
                if ch != " ":
                    d = math.hypot(c + 0.5 - cx, 2 * r + 1 - cy) / R
                    cv.put(y + r, x + c, ch, claude_color(state, d, now))
        return
    if size == "big":
        draw_codex_big(cv, y, x, state, now)
        return
    for r, line in enumerate(CODEX_ART):
        for c, ch in enumerate(line):
            if r == 3 and 7 <= c <= 10:
                if state == "busy":
                    ch = "▄" if c - 7 < int(now * 6) % 6 else " "
                elif state == "done" and not blink(now, 1.2):
                    ch = " "
            if ch != " ":
                cv.put(y + r, x + c, ch, codex_color(state, c, r * 2, now))


def headline(kind, state, now):
    spin = SPIN[kind][int(now * 10) % len(SPIN[kind])]
    return {
        "waiting": (" ▲ NEEDS INPUT ", alert_style(now)),
        "busy": (f" {spin} WORKING ", f"b16_{BRAND[kind]}"),
        "done": (" ✓ YOUR TURN ", "b16_114"),
        "idle": (" ○ IDLE ", "dim"),
        "off": (" ○ NOT RUNNING ", "faint"),
    }[state]


def session_bits(kind, s, now):
    st = s["state"]
    spin = SPIN[kind][int(now * 10) % len(SPIN[kind])]
    if st == "waiting":
        return "▲", ("X226" if blink(now) else "X196"), s["detail"] or "needs input", "warn"
    if st == "busy":
        return spin, f"X{BRAND[kind]}", "working", f"x{BRAND[kind]}"
    if st == "done":
        return "✓", "okb", "your turn", "ok"
    return "·", "faint", s["detail"] or "idle", "faint"


def draw_agents(cv, y, x, w, p, state, now, logo):
    """Logo + live session list. Returns rows used."""
    kind = p["kind"]
    sessions = sorted(p["agents"], key=lambda s: (STATE_RANK.get(s["state"], 9), -s["since"]))
    if logo == "big" and w < 50:
        logo = "small"
    if logo and w < 40:
        logo = None
    with_logo = bool(logo)
    if with_logo:
        lw, lh = LOGO_SIZES[logo]
        draw_logo(cv, y, x, kind, state, now, logo)
        tx, tw, rows = x + lw + 2, w - lw - 2, lh
    else:
        tx, tw, rows = x, w, 1
    text, st = headline(kind, state, now)
    cv.put(y, tx, text, st)
    n = len(sessions)
    if n:
        cv.rput(y, tx + tw, f"{n} session{'s' if n != 1 else ''}", "faint")
    if not with_logo:
        if sessions:
            s = sessions[0]
            _, _, stext, sst = session_bits(kind, s, now)
            room = tw - len(text) - 14
            cv.put(y, tx + len(text) + 1, trunc(f"{s['name']} · {stext}", room), sst)
        return rows
    if not sessions:
        cv.put(y + 2, tx, trunc("no live sessions", tw), "faint")
        return rows
    top = y + 1
    if logo == "big":
        counts = {}
        for ss in sessions:
            counts[ss["state"]] = counts.get(ss["state"], 0) + 1
        words = {"waiting": "need input", "busy": "working", "done": "your turn", "idle": "idle"}
        cx = tx + 1
        for stt in ("waiting", "busy", "done", "idle"):
            if counts.get(stt):
                txt = f"{counts[stt]} {words[stt]}"
                cv.put(top, cx, txt, {"waiting": "warn", "busy": f"x{BRAND[kind]}", "done": "ok"}.get(stt, "faint"))
                cx += len(txt) + 3
        top += 2
    slots = rows - (top - y)
    shown = sessions[:slots] if n <= slots else sessions[: slots - 1]
    nw = max(6, min(26, tw - 21))
    for i, s in enumerate(shown):
        yy = top + i
        glyph, gst, stext, sst = session_bits(kind, s, now)
        cv.put(yy, tx, glyph, gst)
        cv.put(yy, tx + 2, trunc(s["name"], nw), "text" if s["state"] != "idle" else "dim")
        age = fmt_short(now - s["since"])
        cv.put(yy, tx + 3 + nw, trunc(stext, tw - nw - 4 - len(age)), sst)
        cv.rput(yy, tx + tw, age, "faint")
    if n > len(shown):
        cv.put(y + rows - 1, tx + 2, f"+{n - len(shown)} more", "faint")
    return rows


def eff_window(w, now):
    """Return (used, resets, note) accounting for windows that already rolled over."""
    used, resets = w["used"], w.get("resets")
    if resets is None:
        return used, None, "idle · starts with your next message"
    if resets <= now:
        return 0.0, None, "reset · fresh window"
    return used, resets, None


def draw_bar(cv, y, x, w, pct, marker_frac=None):
    filled = int(round(min(100, max(0, pct)) / 100 * w))
    mpos = None if marker_frac is None else min(w - 1, max(0, int(marker_frac * w)))
    for i in range(w):
        if i == mpos:
            cv.put(y, x + i, "┃", "marker")
        elif i < filled:
            cv.put(y, x + i, "■", grad_style(i / max(1, w - 1)))
        else:
            cv.put(y, x + i, "■", "empty")


def pace_line(used, resets, secs, now):
    if resets is None or secs is None:
        return None
    start = resets - secs
    elapsed = min(secs, max(0, now - start))
    remaining = resets - now
    ef = elapsed / secs
    if used >= 100:
        return [("● LIMIT REACHED", "bad"), (f" · unlocks in {fmt_dur(remaining)}", "dim")]
    if ef < 0.03 or elapsed < 60:
        return [("● window just started", "dim")]
    rate = used / elapsed
    proj = used / ef
    diff = ef * 100 - used
    if proj > 100 and rate > 0:
        t_hit = (100 - used) / rate
        return [("▲ ", "bad"), (f"on pace to hit limit in {fmt_short(t_hit)}", "bad"),
                (f" · {fmt_short(remaining - t_hit)} before reset", "dim")]
    st = "ok" if proj < 80 else "warn"
    arrow = "▼" if diff >= 0 else "▲"
    word = "under" if diff >= 0 else "over"
    return [(f"{arrow} {abs(diff):.0f}% {word} even pace", st), (f" · ~{proj:.0f}% at reset", "dim")]


def sparkline(cv, y, x, w, pts, key, now, span=86400):
    pts = sorted(p for p in pts if p[1] == key and p[0] >= now - span - 3600)
    if not pts:
        cv.put(y, x, "no history yet — it builds up while limitop runs", "faint")
        return
    bucket = span / w
    j, last = 0, None
    for i in range(w):
        b0, b1 = now - span + i * bucket, now - span + (i + 1) * bucket
        vals = []
        while j < len(pts) and pts[j][0] < b1:
            if pts[j][0] >= b0:
                vals.append(pts[j][2])
            last = pts[j]
            j += 1
        if vals:
            v = max(vals)
        elif last is not None and (last[3] is None or last[3] > b0):
            v = last[2]
        else:
            v = None if last is None else 0
        if v is None:
            cv.put(y, x + i, "·", "faint")
            continue
        idx = min(8, max(0, int(round(v / 100 * 8))))
        ch = SPARK[idx] if idx else "▁"
        cv.put(y, x + i, ch, grad_style(v / 100) if v > 0 else "empty")


# panel detail levels, richest first: (logo, sparkline, gaps between windows)
OPTS = [("big", True, True), ("big", False, True), ("small", True, True), ("small", False, True),
        ("small", False, False), (None, False, False)]


def panel_need(p, opts):
    logo, spark, gaps = opts
    snap = p["snap"]
    n = len(snap["windows"]) if snap else 0
    body = (n * 4 + (max(0, n - 1) if gaps else 0)) if snap else 3
    msgs = (2 if p["err"] else 0) + (len(snap["notes"]) if snap else 0)
    agents = ((LOGO_SIZES[logo][1] + 1) if logo else 2) if p["show_agents"] else 0
    return 3 + agents + body + msgs + (3 if spark else 0)


def best_opts(p, avail):
    for o in OPTS:
        if panel_need(p, o) <= avail:
            return o
    return OPTS[-1]


def draw_panel(cv, y, x, h, w, p, now, opts):
    logo, spark, gaps = opts
    snap = p["snap"]
    kind = p["kind"]
    state = agg_state(p["agents"]) if p["show_agents"] else "off"
    plan = (snap or {}).get("plan") or ""
    title = [(p["name"], p["style"])] + ([(plan, "dim")] if plan else [])
    right = []
    if snap:
        age = now - snap["at"]
        right.append((f"{snap['src']} · {fmt_short(age)} ago", "faint" if age < 600 else "warn"))
    if p["fetching"]:
        right.append(("↻", "count"))
    if state == "waiting":
        bstyle = "X226" if blink(now) else "X196"
    elif state == "busy":
        bstyle = f"x{BRAND_DIM[kind]}"
    else:
        bstyle = "border"
    cv.box(y, x, h, w, title, right, bstyle)
    ix, iw = x + 2, w - 4
    r = y + 2
    bottom = y + h - 1
    if p["show_agents"] and r < bottom:
        r += draw_agents(cv, r, ix, iw, p, state, now, logo) + 1
    if not snap:
        msg = p["err"] or "fetching usage…"
        for line in wrap(msg, iw):
            if r >= bottom:
                break
            cv.put(r, ix, line, "bad" if p["err"] else "dim")
            r += 1
        if p["err"] and r + 1 < bottom:
            cv.put(r + 1, ix, f"retrying in {fmt_short(p['next'] - now)} · press r to retry now", "faint")
        return
    for k, win in enumerate(snap["windows"]):
        if r + 3 >= bottom:
            break
        used, resets, note = eff_window(win, now)
        cv.put(r, ix, win["label"].upper(), "title")
        cv.rput(r, ix + iw, " used", "dim")
        cv.rput(r, ix + iw - 5, f"{used:.0f}%", pct_style(used))
        r += 1
        mf = None
        if resets is not None and win.get("secs"):
            mf = 1 - (resets - now) / win["secs"]
        draw_bar(cv, r, ix, iw, used, mf)
        r += 1
        if resets is not None:
            cv.put(r, ix, "resets in ", "dim")
            cd = fmt_dur(resets - now)
            cv.put(r, ix + 10, cd, "count")
            cv.put(r, ix + 10 + len(cd), f"  at {fmt_clock(resets)}", "dim")
        else:
            cv.put(r, ix, note, "dim")
        cv.rput(r, ix + iw, f"{max(0, 100 - used):.0f}% left", pct_style(used))
        r += 1
        pl = pace_line(used, resets, win.get("secs"), now) if resets else None
        if pl:
            cx = ix
            for text, st in pl:
                text = text[: max(0, ix + iw - cx)]
                cv.put(r, cx, text, st)
                cx += len(text)
        r += 1
        if gaps and k < len(snap["windows"]) - 1:
            r += 1
    for n in snap.get("notes", []):
        if r < bottom:
            cv.put(r, ix, n[:iw], "dim")
            r += 1
    if p["err"]:
        for line in wrap("! " + p["err"], iw):
            if r >= bottom:
                break
            cv.put(r, ix, line, "warn")
            r += 1
    if spark and r + 2 < bottom + 1:
        r = max(r + 1, bottom - 2)
        cv.put(r, ix, "5-hour usage · last 24h", "dim")
        cv.rput(r, ix + iw, "now", "faint")
        sparkline(cv, r + 1, ix, iw, p["hist"], "five_hour", now)


def render(w, h, panels, now, layout="auto"):
    cv = Canvas(w, h)
    # header: title, alert banner, clock
    cv.put(0, 1, "limitop", "claude")
    clock = datetime.fromtimestamp(now).strftime("%a %d %b  %H:%M:%S")
    cv.rput(0, w - 1, clock, "title")
    waiting = [(p, s) for p in panels for s in p["agents"] if s["state"] == "waiting"]
    busy = sum(1 for p in panels for s in p["agents"] if s["state"] == "busy")
    if waiting:
        if len(waiting) == 1:
            p, s = waiting[0]
            msg = f" ▲ {p['name']} needs input · {s['name']}" + (f" · {s['detail']}" if s["detail"] else "") + " "
        else:
            msg = f" ▲ {len(waiting)} agents need input: " + ", ".join(s["name"] for _, s in waiting) + " "
        cv.put(0, 9, trunc(msg, w - 9 - len(clock) - 3), alert_style(now))
    elif busy:
        spin = SPIN["claude"][int(now * 10) % len(SPIN["claude"])]
        cv.put(0, 9, f"{spin} {busy} agent{'s' if busy != 1 else ''} working", "dim")
    else:
        cv.put(0, 9, "· Claude & Codex usage limits", "dim")
    # countdown strip
    cx = 1
    cv.put(1, cx, "next 5h reset ", "dim")
    cx += 14
    for p in panels:
        snap = p["snap"]
        for win in (snap or {}).get("windows", []):
            if win["key"] != "five_hour":
                continue
            used, resets, _ = eff_window(win, now)
            cv.put(1, cx, p["name"] + " ", p["style"])
            cx += len(p["name"]) + 1
            t = fmt_dur(resets - now) if resets else "idle"
            cv.put(1, cx, t, "count")
            cx += len(t)
            s = f" ({used:.0f}%)"
            cv.put(1, cx, s, pct_style(used))
            cx += len(s) + 3
    keys = "q quit  r refresh  s layout"
    if cx + len(keys) + 2 < w:
        cv.rput(1, w - 1, keys, "faint")

    top = 2
    avail = h - top
    if not panels:
        return cv
    side = layout == "side" or (layout == "auto" and w >= 100)
    if side and len(panels) > 1:
        pw = w // len(panels)
        for i, p in enumerate(panels):
            pw_i = pw if i < len(panels) - 1 else w - pw * i
            draw_panel(cv, top, i * pw, avail, pw_i, p, now, best_opts(p, avail))
    else:
        opts = next((o for o in OPTS if sum(panel_need(p, o) for p in panels) <= avail), OPTS[-1])
        y = top
        for i, p in enumerate(panels):
            ph = panel_need(p, opts) if i < len(panels) - 1 else h - y
            ph = min(ph, h - y)
            if ph < 4:
                break
            draw_panel(cv, y, 0, ph, w, p, now, opts)
            y += ph
    return cv


# ───────────────────────────── output backends ─────────────────────────────

def to_ansi(cv):
    out = []
    for row in cv.cells:
        cur = None
        line = []
        for ch, st in row:
            if st != cur:
                fg, bold, bg = style_spec(st)
                sgr = "0" + (";1" if bold else "") + (f";38;5;{fg}" if fg is not None else "") \
                    + (f";48;5;{bg}" if bg is not None else "")
                line.append(f"\x1b[{sgr}m")
                cur = st
            line.append(ch)
        out.append("".join(line).rstrip() + "\x1b[0m")
    return "\n".join(out)


def curses_main(stdscr, mon, args):
    try:
        curses.curs_set(0)
    except curses.error:
        pass
    curses.use_default_colors()
    stdscr.timeout(120)
    has256 = curses.COLORS >= 256
    pair_ids, attrs = {}, {}

    def attr_for(name):
        a = attrs.get(name)
        if a is not None:
            return a
        fg, bold, bg = style_spec(name)
        if not has256:
            fg, bg = basic_color(fg), basic_color(bg)
        key = (fg, bg)
        if key not in pair_ids:
            pid = len(pair_ids) + 1
            try:
                curses.init_pair(pid, -1 if fg is None else fg, -1 if bg is None else bg)
                pair_ids[key] = pid
            except curses.error:
                pair_ids[key] = 0
        a = curses.color_pair(pair_ids[key]) | (curses.A_BOLD if bold else 0)
        if not has256 and name in ("dim", "faint", "empty", "border"):
            a |= curses.A_DIM
        attrs[name] = a
        return a

    layouts = ["auto", "side", "stack"]
    li = 0
    while True:
        for kind, prov, s in mon.pop_events():
            if kind == "waiting" and not args.no_bell:
                curses.beep()
            if args.notify:
                notify(kind, prov, s)
        h, w = stdscr.getmaxyx()
        cv = render(w, h, mon.view(), time.time(), layouts[li])
        stdscr.erase()
        for y, row in enumerate(cv.cells):
            x = 0
            while x < len(row):
                st = row[x][1]
                j = x
                while j < len(row) and row[j][1] == st:
                    j += 1
                text = "".join(c for c, _ in row[x:j])
                if y == h - 1 and j >= w:
                    text = text[:-1]
                try:
                    stdscr.addstr(y, x, text, attr_for(st))
                except curses.error:
                    pass
                x = j
        stdscr.noutrefresh()
        curses.doupdate()
        ch = stdscr.getch()
        if ch in (ord("q"), ord("Q"), 27):
            return
        if ch in (ord("r"), ord("R")):
            mon.refresh_now()
        if ch in (ord("s"), ord("S")):
            li = (li + 1) % len(layouts)


def main():
    ap = argparse.ArgumentParser(prog="limitop", description="btop-style monitor for Claude & Codex usage limits")
    ap.add_argument("--claude-interval", type=int, default=120, help="seconds between Claude API polls (default 120)")
    ap.add_argument("--codex-interval", type=int, default=60, help="seconds between Codex API polls (default 60)")
    ap.add_argument("--no-claude", action="store_true", help="hide Claude")
    ap.add_argument("--no-codex", action="store_true", help="hide Codex")
    ap.add_argument("--no-agents", action="store_true", help="hide the logos / live agent status")
    ap.add_argument("--no-bell", action="store_true", help="don't ring the terminal bell when an agent needs input")
    ap.add_argument("--notify", action="store_true",
                    help="desktop notification when an agent needs input or finishes")
    ap.add_argument("--codex-logs-only", action="store_true", help="read Codex limits from session logs only")
    ap.add_argument("--offline", action="store_true", help="no network; Codex session logs + cached data only")
    ap.add_argument("--once", action="store_true", help="print one snapshot and exit")
    ap.add_argument("--json", action="store_true", help="print current data as JSON and exit")
    ap.add_argument("--demo", action="store_true", help="show fake data (for screenshots)")
    ap.add_argument("--width", type=int, default=0, help="width for --once (default: terminal width)")
    args = ap.parse_args()

    mon = Monitor(args)
    if args.once or args.json:
        if not args.demo:
            if not args.no_agents:
                mon.poll_agents()
            if not args.no_codex:
                mon._poll_logs()
            if not args.offline:
                if not args.no_claude:
                    mon._poll_api(mon.claude, "claude", fetch_claude, args.claude_interval, "claude")
                if not args.no_codex and not args.codex_logs_only:
                    mon._poll_api(mon.codex_api, "codex", fetch_codex_api, args.codex_interval, "codex")
            if args.once and not args.no_codex:
                mon._backfill()
        views = mon.view()
        if args.json:
            print(json.dumps([{k: v[k] for k in ("name", "snap", "err", "agents")} for v in views], indent=2))
            return
        size = os.get_terminal_size() if sys.stdout.isatty() else os.terminal_size((110, 30))
        w = args.width or size.columns
        if w >= 100:
            hgt = max(panel_need(p, OPTS[0]) for p in views) + 2
        else:
            hgt = sum(panel_need(p, OPTS[0]) for p in views) + 2
        print(to_ansi(render(w, hgt, views, time.time())))
        return

    threading.Thread(target=mon.run, daemon=True).start()
    threading.Thread(target=mon.agent_loop, daemon=True).start()
    os.environ.setdefault("ESCDELAY", "25")
    try:
        curses.wrapper(curses_main, mon, args)
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
