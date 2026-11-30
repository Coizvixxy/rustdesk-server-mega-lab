#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Dashboard for a RustDesk Mega server.

Shows what the server is doing right now, and what it did before:

  總覽      hbbs and hbbr state, the ports they listen on (and that nothing listens on
            UDP), load, and the last warnings in their logs
  設備      every device that ever registered, the ones online now first
  連接      relayed sessions, the running ones first
  上線記錄  every time a device came online or went offline
  報表      one report per day (export_logs.py), to read or to produce on demand

What is live comes from the servers' loopback consoles (`peers`, `status` and `usage`),
so this has to run where it can reach them, 127.0.0.1:21115 and 127.0.0.1:21117: on the
server itself, or in the same network namespace. What is past comes from the CSV files
that export_logs.py keeps, refreshed from the logs while somebody is looking.

Everything is configured through rdconfig.py. With a password set the page is only opened
after signing in; without one it only listens on the loopback address (RDWEB_BIND_ANY=1
lifts that for a container whose port is only forwarded from a trusted address).

usage: rdweb.py [--hash-password]
"""
import hashlib
import hmac
import html as html_module
import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rdconfig  # noqa: E402
import export_logs as ex  # noqa: E402

MAX_LIMIT = 100             # upper bound for ?limit=
EVENT_LIMIT = 50            # online/offline events shown
BUSY_TTL, IDLE_TTL = 4, 60  # seconds a snapshot of the logs is reused
CONSOLE_TIMEOUT = 3.0
LOGIN_WINDOW, LOGIN_MAX = 600, 8   # failures per address before it has to wait
TIME_FMT_ISO = "%Y-%m-%dT%H:%M:%S"
REPORT_FILES = ("summary.md", "connections.csv", "devices.csv", "presence.csv")
KEYMAP = {  # the CSV files use simplified-Chinese keys; the page is traditional Chinese
    "会话ID": "會話ID", "请求方IP": "請求方IP", "请求方ID": "請求方ID",
    "配对方IP": "配對方IP", "配对方ID": "配對方ID", "开始时间": "開始時間",
    "结束时间": "結束時間", "时长(分钟)": "時長(分鐘)", "状态": "狀態",
    "设备ID": "設備ID", "首次注册时间": "首次注冊時間", "最近上线时间": "最近上線時間",
    "最近IP": "最近IP", "用过的IP": "用過的IP", "Key验证失败次数": "Key驗證失敗次數",
}
STATUSMAP = {ex.STATUS_OPEN: "進行中(尚未記錄到結束)", ex.STATUS_DONE: "已結束",
             ex.STATUS_UNPAIRED: "未配對(對方未接入)"}
T_LIVE, T_STALE = "進行中", "未記錄到結束(服務可能重啟過)"
# what each port is for, by its offset from the rendezvous port
PORT_NOTES = {-1: "NAT 類型測試、管理控制台", 0: "ID 註冊與連線協調", 1: "中繼",
              2: "網頁版 WebSocket（ID 伺服器）", 3: "網頁版 WebSocket（中繼）"}
NAME_ID = re.compile(r"^(?:\d{1,32}|ip:\d{1,3}(?:\.\d{1,3}){3})$")   # device id, or ip:x.x.x.x
NAME_MAX = 40


# ---------------------------------------------------------------- passwords

def hash_password(password, rounds=200000):
    salt = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, rounds)
    return "pbkdf2_sha256$%d$%s$%s" % (rounds, salt.hex(), digest.hex())


def password_matches(stored, password):
    try:
        _, rounds, salt, expected = stored.split("$")
        digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"),
                                     bytes.fromhex(salt), int(rounds))
    except (ValueError, TypeError):
        return hmac.compare_digest(stored, password)  # a plain password in the file
    return hmac.compare_digest(digest.hex(), expected)


# ---------------------------------------------------------------- the servers, live

def run(cmd, timeout=10):
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                           universal_newlines=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError):
        return None
    return p.stdout if p.returncode == 0 else None


def console(addr, cmd):
    """The reply of one loopback console command; None when the server does not answer."""
    try:
        s = socket.create_connection(addr, timeout=CONSOLE_TIMEOUT)
        try:
            s.settimeout(CONSOLE_TIMEOUT)
            s.sendall(cmd.encode("ascii"))
            s.shutdown(socket.SHUT_WR)
            chunks = []
            while True:
                chunk = s.recv(65536)
                if not chunk:
                    return b"".join(chunks).decode("utf-8", "replace")
                chunks.append(chunk)
        finally:
            s.close()
    except OSError:
        return None


def parse_kv(text):
    """"a=1\\nb=x" -> {"a": "1", "b": "x"}."""
    out = {}
    for line in (text or "").splitlines():
        key, sep, value = line.strip().partition("=")
        if sep and key:
            out[key] = value
    return out


def online_peers(cfg):
    """What `peers` reports, by peer id: [{id, ip, transport, idle, connected}].

    None when hbbs does not answer or has no `peers` command.
    """
    peers, first, total = [], 0, None
    while total is None or first < total:
        text = console(cfg.hbbs_console, "peers %d 500" % first)
        if text is None:
            return None
        lines = text.splitlines()
        if not lines or (total is None and not lines[0].isdigit()):
            return None
        total = int(lines[0])
        for line in lines[1:]:
            parts = line.rsplit(None, 4)   # an id has no spaces; an IPv6 address has colons
            if len(parts) == 5:
                peers.append({"id": parts[0], "ip": ex.norm_ip(parts[1]), "transport": parts[2],
                              "idle": int(parts[3]), "connected": int(parts[4])})
        first += 500
    return peers


def relay_usage(cfg):
    """What `usage` reports, one entry per relay connection that is carrying a session:
    [{addr: "ip:port", secs, mb, kbs}]."""
    out = []
    for line in (console(cfg.hbbr_console, "usage") or "").splitlines():
        m = re.match(r"^(.+?): (\d+)s ([\d.]+)MB (\d+)kb/s (\d+)kb/s (\d+)kb/s$", line)
        if m:
            ip, port = ex.split_ipport(m.group(1))
            out.append({"addr": "%s:%s" % (ip, port), "secs": int(m.group(2)),
                        "mb": float(m.group(3)), "kbs": int(m.group(6))})
    return out


def listening_ports():
    """{"tcp": {port}, "udp": {port}} this network namespace listens on; None if unknown.

    /proc/net/* is read on Linux; lsof serves to try the page on a Mac.
    """
    tcp, udp = set(), set()
    for path, ports, listen_only in (("/proc/net/tcp", tcp, True), ("/proc/net/tcp6", tcp, True),
                                     ("/proc/net/udp", udp, False), ("/proc/net/udp6", udp, False)):
        try:
            with open(path) as f:
                next(f)
                for line in f:
                    cols = line.split()
                    if len(cols) > 3 and (not listen_only or cols[3] == "0A"):
                        ports.add(int(cols[1].rsplit(":", 1)[1], 16))
        except (OSError, StopIteration, ValueError):
            pass
    if not tcp and not udp and sys.platform == "darwin":
        for flags, ports in ((["-iTCP", "-sTCP:LISTEN"], tcp), (["-iUDP"], udp)):
            for line in (run(["lsof", "-nP", "-F", "n"] + flags) or "").splitlines():
                m = re.match(r"^n.*:(\d+)$", line)
                if m:
                    ports.add(int(m.group(1)))
    return {"tcp": tcp, "udp": udp} if tcp or udp else None


def parse_rfc3339(stamp):
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)", stamp or "")
    if not m:
        return ""
    t = datetime.strptime(m.group(1), TIME_FMT_ISO).replace(tzinfo=timezone.utc)
    return t.astimezone().strftime(ex.TIME_FMT)


def service_state(cfg, which):
    """{"state": "running"|"stopped"|..., "since": local time} of hbbs or hbbr."""
    unknown = {"state": "unknown", "since": ""}
    if cfg.log_backend == "docker":
        name = cfg.hbbs_container if which == "hbbs" else cfg.hbbr_container
        out = run(cfg.docker_cmd + ["inspect", "-f", "{{.State.Status}} {{.State.StartedAt}}", name])
        if out is None:
            return unknown
        state, _, started = out.strip().partition(" ")
        return {"state": state or "unknown", "since": parse_rfc3339(started)}
    unit = cfg.hbbs_unit if which == "hbbs" else cfg.hbbr_unit
    out = run(["systemctl", "show", unit, "-p", "ActiveState", "-p", "ActiveEnterTimestampMonotonic"])
    if out is None:
        return unknown
    kv = parse_kv(out)
    if kv.get("ActiveState") != "active":
        return {"state": kv.get("ActiveState") or "unknown", "since": ""}
    try:  # the timestamp counts from boot, and boot was "uptime" ago
        since = time.time() - (time.clock_gettime(time.CLOCK_BOOTTIME)
                               - int(kv.get("ActiveEnterTimestampMonotonic") or 0) / 1e6)
        return {"state": "running", "since": datetime.fromtimestamp(since).strftime(ex.TIME_FMT)}
    except (AttributeError, OSError, ValueError, OverflowError):
        return {"state": "running", "since": ""}


def system_info(cfg):
    info = {"hostname": socket.gethostname(), "load": None, "mem_pct": None, "disk_pct": None}
    try:
        info["load"] = ["%.2f" % x for x in os.getloadavg()]
    except OSError:
        pass
    try:
        with open("/proc/meminfo") as f:
            mem = dict((k, int(v.split()[0])) for k, v in (l.split(":", 1) for l in f) if "kB" in v)
        info["mem_pct"] = round(100.0 * (mem["MemTotal"] - mem["MemAvailable"]) / mem["MemTotal"])
    except (OSError, KeyError, ValueError, ZeroDivisionError):
        pass
    try:
        usage = shutil.disk_usage(cfg.base)
        info["disk_pct"] = round(100.0 * usage.used / usage.total)
    except OSError:
        pass
    return info


def server_overview(cfg, rows, peers):
    """Everything the 總覽 tab shows, and what is wrong with the server, if anything."""
    text = {"hbbs": console(cfg.hbbs_console, "status"), "hbbr": console(cfg.hbbr_console, "status")}
    status = dict((name, parse_kv(t) if t is not None else None) for name, t in text.items())
    service = dict((name, service_state(cfg, name)) for name in ("hbbs", "hbbr"))
    listeners = listening_ports()
    issues = []
    for name in ("hbbs", "hbbr"):
        if status[name] is None:
            addr = cfg.hbbs_console if name == "hbbs" else cfg.hbbr_console
            issues.append("%s 的控制台沒有回應（%s:%s）" % (name, addr[0], addr[1]))
        elif status[name].get("edition") != "mega":
            issues.append("%s 不是 Mega 版：控制台沒有 status 指令" % name)
        if service[name]["state"] not in ("running", "active", "unknown"):
            issues.append("%s 沒在執行（%s）" % (name, service[name]["state"]))
    udp_listening = None
    if listeners is not None:
        missing = ["%d" % p for p in cfg.ports if p not in listeners["tcp"]]
        if missing:
            issues.append("沒有監聽 TCP 連接埠：%s" % "、".join(missing))
        udp_listening = cfg.rendezvous_port in listeners["udp"]
        if udp_listening:
            issues.append("UDP %d 仍在監聽，不是 Only TCP" % cfg.rendezvous_port)
    hbbs, hbbr = status["hbbs"] or {}, status["hbbr"] or {}
    if hbbs.get("udp_enabled") == "1":
        issues.append("hbbs 仍啟用 UDP（TCP_ONLY=N）")
    return {
        "generated_at": datetime.now().strftime(ex.TIME_FMT),
        "public_host": cfg.public_host,
        "servers": dict((name, {"reachable": status[name] is not None, "status": status[name] or {},
                                "service": service[name]}) for name in ("hbbs", "hbbr")),
        "tcp_only": hbbs.get("udp_enabled") == "0" if hbbs else None,
        "ports": [{"port": p, "note": PORT_NOTES.get(p - cfg.rendezvous_port, ""),
                   "tcp": listeners is not None and p in listeners["tcp"]} for p in cfg.ports],
        "udp_port": cfg.rendezvous_port,
        "udp_listening": udp_listening,
        "system": system_info(cfg),
        "problems": [{"time": ex.local(t), "text": line} for t, line in rows["problems"]],
        "issues": issues,
        "counts": {
            "online": len(peers or []),
            "online_web": sum(1 for p in peers or [] if p["transport"] == "ws"),
            "sessions": int(hbbr.get("active_sessions") or 0),
            "devices": len(rows["devices"]),
            "total": len(rows["connections"]),
            "today": sum(1 for r in rows["connections"]
                         if r["开始时间"][:10] == datetime.now().strftime(ex.DAY_FMT)),
        },
    }


# ---------------------------------------------------------------- the CSV files

class Snapshot(object):
    """The CSV files, re-read from the logs at most every so often."""

    def __init__(self, cfg):
        self.cfg = cfg
        self.lock = threading.Lock()
        self.at, self.data, self.error, self.last_poll = 0.0, None, None, 0.0

    def get(self):
        now = time.time()
        ttl = BUSY_TTL if now - self.last_poll < VIEW_WINDOW else IDLE_TTL
        if self.data is not None and now - self.at < ttl:
            return self.data
        try:
            with self.lock:
                data = ex.refresh(self.cfg)
            self.error = None
        except Exception as e:  # show what the files hold, and say what went wrong
            data, self.error = ex.load_all(self.cfg), str(e)
        self.at, self.data = now, data
        return data

    def invalidate(self):
        self.at = 0.0

    def poll(self):
        """Notes that a browser is waiting, which keeps the snapshot fresh."""
        self.last_poll = time.time()


VIEW_WINDOW = 30  # a browser counts as viewing for this long after its last request


def translate(row):
    return dict((KEYMAP.get(k, k), STATUSMAP.get(v, v) if k == "状态" else v) for k, v in row.items())


def device_side(row):
    return row["設備ID"] or ("ip:" + (row["最近IP"] or ""))


def start_ts(stamp):
    try:
        return datetime.strptime(stamp or "", ex.TIME_FMT).timestamp()
    except ValueError:
        return 0


# ---------------------------------------------------------------- device names

# The server never learns computer names (RustDesk keeps them on each client), so they are
# kept in this file: "<device id> <name>" per line. The page edits it through /api/name;
# it can also be edited by hand while the service runs.
class Names(object):
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.mtime, self.map = "unset", {}

    def load(self):
        try:
            mtime = os.path.getmtime(self.path)
        except OSError:
            mtime = None
        if mtime != self.mtime:
            mapping = {}
            if mtime is not None:
                try:
                    with open(self.path, encoding="utf-8-sig") as f:
                        for line in f:
                            line = line.split("#", 1)[0].replace(",", " ").split(None, 1)
                            if len(line) == 2:
                                mapping[line[0]] = line[1].strip()
                except (OSError, UnicodeError):
                    pass
            self.mtime, self.map = mtime, mapping
        return self.map

    def save(self, did, name):
        """Set, change or clear (empty name) one name; keeps comments and order."""
        name = " ".join(name.replace("#", " ").replace(",", " ").split())[:NAME_MAX].strip()
        with self.lock:
            lines, found = [], False
            try:
                with open(self.path, encoding="utf-8-sig") as f:
                    content = f.read().splitlines()
            except OSError:
                content = []
            for line in content:
                if line.split("#", 1)[0].replace(",", " ").split(None, 1)[:1] == [did]:
                    found = True
                    if name:
                        lines.append(did + " " + name)
                else:
                    lines.append(line)
            if name and not found:
                lines.append(did + " " + name)
            tmp = self.path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:
                f.write("\n".join(lines) + "\n")
            os.replace(tmp, self.path)  # readers never see a half-written file
            self.mtime = "unset"
        return name


# ---------------------------------------------------------------- the pages

LOGOUT_FORM = ('<form method="post" action="/logout" class="logout">'
               '<button type="submit" class="btn">登出</button></form>')

PAGE = r"""<!doctype html>
<html lang="zh-Hant">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>RustDesk Mega 管理介面</title>
<style nonce="__CSP_NONCE__">
  :root { color-scheme: light; --bg: #f5f6f8; --fg: #101828; --muted: #667085; --line: #d0d5dd;
          --accent: #2f6fed; --ok: #027a48; --warn: #b54708; --bad: #b42318; --card: #fff; }
  * { box-sizing: border-box; }
  body { margin: 0; font: 14px/1.5 -apple-system, "Segoe UI", "PingFang TC", "Microsoft JhengHei",
         "Noto Sans CJK TC", sans-serif; background: var(--bg); color: var(--fg); }
  header { display: flex; flex-wrap: wrap; align-items: baseline; gap: 4px 16px; padding: 14px 20px 0; }
  h1 { font-size: 19px; margin: 0; }
  #status { flex: 1 1 240px; min-height: 18px; margin: 0; color: var(--muted); font-size: 12px; }
  .logout { margin: 0; }
  main { padding: 0 20px 32px; }
  .tablist { display: flex; overflow-x: auto; border-block-end: 1px solid var(--line); margin-top: 6px; }
  [role="tab"] { position: relative; flex: none; border: 0; background: none; font: inherit; color: var(--muted);
                 padding: 10px 14px; cursor: pointer; }
  [role="tab"]:hover { color: var(--fg); }
  [role="tab"][aria-selected="true"] { color: var(--accent); }
  [role="tab"][aria-selected="true"]::after { content: ""; position: absolute; inset: auto 0 0;
                                              border-block-end: 3px solid var(--accent); }
  [role="tabpanel"] { padding-top: 12px; }
  .panel { background: var(--card); border: 1px solid var(--line); border-radius: 8px; padding: 12px 14px; margin: 12px 0; }
  .panel h2 { font-size: 15px; margin: 0 0 8px; }
  .panel h2 + .panel h2, .section { margin-top: 14px; }
  .cards { display: grid; grid-template-columns: repeat(auto-fill, minmax(150px, 1fr)); gap: 10px; margin: 0; }
  .cards > div { background: var(--card); border: 1px solid var(--line); border-radius: 8px; padding: 8px 14px; }
  .cards dt { font-size: 12px; color: var(--muted); }
  .cards dd { margin: 0; font-size: 20px; font-weight: 600; }
  .cards dd small { font-size: 12px; font-weight: 400; color: var(--muted); }
  .note { font-size: 12px; color: var(--muted); margin: 0 0 8px; }
  .warn { color: var(--warn); }
  .bad { color: var(--bad); }
  .ok { color: var(--ok); }
  .none { color: #98a2b3; }
  .issues { margin: 0 0 10px; padding-inline-start: 20px; color: var(--bad); }
  .issues.ok { color: var(--ok); }
  .table-wrap { overflow: auto; max-block-size: min(520px, 75vh); container-type: inline-size; }
  table { border-collapse: separate; border-spacing: 0; width: 100%; }
  th, td { border-block-end: 1px solid #e4e7ec; padding: 5px 8px; text-align: start; white-space: nowrap; }
  thead th { position: sticky; inset-block-start: 0; background: #f2f4f7; z-index: 1; }
  tbody th { text-align: start; font-size: 12px; font-weight: 600; color: var(--muted); padding-block: 8px; }
  tbody tr:hover { background: #f5f8ff; }
  tr.live td { background: #fffaeb; }
  .mono { font-variant-numeric: tabular-nums; }
  .toolbar { display: flex; flex-wrap: wrap; align-items: center; gap: 8px 12px; margin: 12px 0 4px; }
  input[type=search], input[type=date], input[type=text] { padding: 5px 8px; border: 1px solid var(--line);
         border-radius: 6px; font: inherit; background: var(--card); color: var(--fg); }
  .toolbar input[type=search] { width: min(260px, 100%); }
  .btn { padding: 3px 10px; border: 1px solid var(--line); border-radius: 6px; background: var(--card);
         font: inherit; font-size: 12px; color: var(--fg); cursor: pointer; text-decoration: none; }
  .btn:hover { background: #f5f8ff; }
  .btn[disabled] { opacity: .45; cursor: default; }
  .btn.link { border-color: transparent; color: var(--accent); padding-inline: 4px; }
  .pager { display: flex; align-items: center; gap: 10px; margin-top: 8px; font-size: 12px; color: var(--muted); }
  .files a { margin-inline-end: 10px; }
  dialog { border: 1px solid var(--line); border-radius: 10px; padding: 18px 20px; width: min(92vw, 380px);
           font: inherit; color: var(--fg); }
  dialog:modal { overscroll-behavior: contain; }
  dialog::backdrop { overflow: hidden; overscroll-behavior: contain; background: rgb(16 24 40 / .45); }
  dialog h2 { font-size: 16px; margin: 0 0 4px; }
  dialog label { display: block; font-size: 12px; color: var(--muted); margin-top: 10px; }
  dialog input { width: 100%; margin-top: 4px; }
  .alert { color: var(--bad); font-size: 13px; min-height: 18px; margin: 8px 0 0; white-space: pre-wrap; }
  .actions { display: flex; flex-direction: row-reverse; justify-content: flex-start; gap: 8px; margin-top: 12px; }
  pre { margin: 0; white-space: pre-wrap; font: 13px/1.6 ui-monospace, Menlo, monospace; }
  @container (width < 640px) {
    thead { display: none; }
    table, tbody, tr, td { display: block; }
    tr { padding-block: 6px; border-block-end: 1px solid var(--line); }
    td { border: 0; padding: 1px 8px; white-space: normal; }
    td::before { content: attr(data-label) "："; color: var(--muted); }
    td[data-label=""]::before { content: none; }
  }
</style>
</head>
<body>
<header>
  <h1>RustDesk Mega 管理介面</h1>
  <p id="status" role="status" aria-live="polite">載入中…</p>
  __LOGOUT__
</header>
<main>
  <div class="tablist" role="tablist" aria-label="檢視">
    <button type="button" role="tab" id="tab-overview" aria-selected="true">總覽</button>
    <button type="button" role="tab" id="tab-devices" aria-selected="false" tabindex="-1">設備</button>
    <button type="button" role="tab" id="tab-connections" aria-selected="false" tabindex="-1">連接</button>
    <button type="button" role="tab" id="tab-events" aria-selected="false" tabindex="-1">上線記錄</button>
    <button type="button" role="tab" id="tab-reports" aria-selected="false" tabindex="-1">報表</button>
  </div>

  <section id="panel-overview" role="tabpanel" aria-labelledby="tab-overview">
    <div class="toolbar"><p class="note" id="ov-mode"></p></div>
    <dl class="cards" id="ov-cards"></dl>
    <div class="panel">
      <h2 id="ov-servers-title">伺服器</h2>
      <ul class="issues" id="ov-issues"></ul>
      <div class="table-wrap" role="region" aria-labelledby="ov-servers-title" tabindex="0">
        <table id="ov-servers"></table>
      </div>
      <h2 class="section" id="ov-ports-title">連接埠</h2>
      <div class="table-wrap" role="region" aria-labelledby="ov-ports-title" tabindex="0">
        <table id="ov-ports"></table>
      </div>
      <p class="note" id="ov-system"></p>
    </div>
    <div class="panel">
      <h2 id="ov-peers-title">目前在線</h2>
      <div class="table-wrap" role="region" aria-labelledby="ov-peers-title" tabindex="0">
        <table id="ov-peers"></table>
      </div>
    </div>
    <div class="panel">
      <h2 id="ov-problems-title">最近的警告</h2>
      <div class="table-wrap" role="region" aria-labelledby="ov-problems-title" tabindex="0">
        <table id="ov-problems"></table>
      </div>
    </div>
  </section>

  <section id="panel-devices" role="tabpanel" aria-labelledby="tab-devices" hidden>
    <div class="toolbar">
      <input type="search" id="qd" placeholder="篩選 IP、設備 ID 或名稱" aria-label="篩選設備">
      <p class="note" id="dev-note"></p>
    </div>
    <div class="table-wrap" role="region" aria-labelledby="tab-devices" tabindex="0">
      <table id="dev-table"></table>
    </div>
  </section>

  <section id="panel-connections" role="tabpanel" aria-labelledby="tab-connections" hidden>
    <div class="toolbar">
      <input type="search" id="q" placeholder="篩選 IP、設備 ID 或名稱" aria-label="篩選連接">
      <p class="note" id="conn-note"></p>
    </div>
    <div class="table-wrap" role="region" aria-labelledby="tab-connections" tabindex="0">
      <table id="conn-table"></table>
    </div>
    <div class="pager" id="pager"></div>
  </section>

  <section id="panel-events" role="tabpanel" aria-labelledby="tab-events" hidden>
    <div class="table-wrap" role="region" aria-labelledby="tab-events" tabindex="0">
      <table id="ev-table"></table>
    </div>
    <p class="note">伺服器每次看到設備上線或離線都記一行，存在 reports/presence.csv；顯示最近 __EVENT_LIMIT__ 筆。</p>
  </section>

  <section id="panel-reports" role="tabpanel" aria-labelledby="tab-reports" hidden>
    <div class="toolbar">
      <button type="button" class="btn" id="export-open">產生報表</button>
      <p class="note" id="rep-note"></p>
    </div>
    <div class="table-wrap" role="region" aria-labelledby="tab-reports" tabindex="0">
      <table id="rep-table"></table>
    </div>
    <div class="panel" id="rep-summary" hidden></div>
  </section>
</main>

<dialog id="rename" aria-labelledby="rename-title">
  <h2 id="rename-title">設備名稱</h2>
  <form id="rename-form">
    <label for="rename-id">設備 ID</label>
    <input id="rename-id" type="text" readonly>
    <label for="rename-name">名稱（留空則刪除）</label>
    <input id="rename-name" type="text" maxlength="40" autocomplete="off" enterkeyhint="done" autofocus>
    <p class="alert" id="rename-error" role="alert"></p>
    <!-- The primary button comes first, so that it is the one Enter presses;
         row-reverse keeps Cancel on the left. -->
    <div class="actions">
      <button type="submit" class="btn" value="save">儲存</button>
      <button type="submit" class="btn" value="cancel">取消</button>
    </div>
  </form>
</dialog>

<dialog id="export" aria-labelledby="export-title">
  <h2 id="export-title">產生報表</h2>
  <form id="export-form">
    <label for="export-date">日期（要重做哪一天就填哪一天）</label>
    <input id="export-date" type="date" enterkeyhint="go">
    <p class="alert" id="export-error"></p>
    <div class="actions">
      <button type="submit" class="btn" value="run">產生（覆蓋既有）</button>
      <button type="submit" class="btn" value="cancel">取消</button>
    </div>
  </form>
</dialog>

<script nonce="__CSP_NONCE__">
"use strict";
var REFRESH = __REFRESH__, MAX_LIMIT = __MAX_LIMIT__, EVENT_LIMIT = __EVENT_LIMIT__;
var NAME_KEY = /^(?:\d{1,32}|ip:\d{1,3}(?:\.\d{1,3}){3})$/;   // a device id, or ip:x.x.x.x
var state = { tab: "overview", page: 1, limit: __PAGE_LIMIT__, selected: null,
              devices: [], names: {}, peers: [], reports: null, day: null };

/* ---- helpers ------------------------------------------------------------ */
function el(tag, text, cls) {
  var e = document.createElement(tag);
  if (text !== undefined && text !== null) e.textContent = String(text);
  if (cls) e.className = cls;
  return e;
}
function cell(value, cls, label) {
  var td = el("td", (value === undefined || value === null || value === "") ? "—" : value, cls);
  td.dataset.label = label || "";   // shown in front of the cell on narrow screens
  return td;
}
function table(id, headers, rows) {
  var t = document.getElementById(id), thead = el("thead"), htr = el("tr"), tbody = el("tbody");
  headers.forEach(function (h) { htr.appendChild(el("th", h)); });
  thead.appendChild(htr);
  t.replaceChildren(thead, tbody);
  if (!rows.length) {
    var empty = cell("沒有記錄", "none");
    empty.colSpan = headers.length;
    tbody.appendChild(el("tr")).appendChild(empty);
    return;
  }
  rows.forEach(function (make) { tbody.appendChild(row(make)); });
}
function row(make) {
  // `make` describes the row by calling td(value, cls, label) for each of its cells
  var tr = el("tr");
  make(tr, function (value, cls, label) {
    var td = cell(value, cls, label);
    tr.appendChild(td);
    return td;
  });
  return tr;
}
function group(title) {
  return function (tr) { tr.appendChild(el("th", title)); };
}
function slot(label, cls) {   // a cell that gets its content as elements, not text
  var td = el("td", null, cls);
  td.dataset.label = label;
  return td;
}
function mark(flag) { return flag === true ? "✓ " : flag === false ? "✗ " : ""; }
function markClass(flag) { return flag === true ? "ok" : flag === false ? "bad" : "none"; }
function shortTime(s) { return s ? s.slice(5, 16) : "未知"; }
function named(id) { return state.names[id] ? id + " (" + state.names[id] + ")" : (id || "—"); }
function matches(row_, q) {
  if (!q) return true;
  var s = "";
  Object.keys(row_).forEach(function (k) { if (k.charAt(0) !== "_") s += row_[k] + " "; });
  s += row_._name || "";
  return s.toLowerCase().indexOf(q.toLowerCase()) >= 0;
}
function getJSON(url, body) {
  var opts = { cache: "no-store", headers: { "X-Requested-With": "rdweb" } };
  if (body) {
    opts.method = "POST";
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  return fetch(url, opts).then(function (r) {
    if (r.status === 401) { location.reload(); throw new Error("未登入"); }
    return r.json().then(function (j) { if (!r.ok) throw new Error(j.error || ("HTTP " + r.status)); return j; });
  });
}
function say(text, cls) {
  var s = document.getElementById("status");
  s.textContent = text;
  s.className = cls || "";
}

/* ---- loading ------------------------------------------------------------ */
function load() {
  var done;
  if (state.tab === "overview") {
    done = getJSON("/api/overview").then(function (d) {
      state.names = d.names; state.peers = d.peers;
      renderOverview(d);
      say("每 " + d.refresh_seconds + " 秒自動刷新 · 更新於 " + d.generated_at +
          (d.snapshot_error ? " · " + d.snapshot_error : ""), d.snapshot_error ? "bad" : "");
    });
  } else if (state.tab === "devices") {
    done = getJSON("/api/devices").then(function (d) {
      state.names = d.names; state.devices = d.devices; renderDevices();
      say("在線 " + d.online + " 台 · 共 " + d.devices.length + " 台 · 更新於 " + d.generated_at +
          (d.snapshot_error ? " · " + d.snapshot_error : ""), d.snapshot_error ? "bad" : "");
    });
  } else if (state.tab === "connections") {
    var url = "/api/connections?page=" + state.page + "&limit=" + state.limit +
              (state.selected ? "&device=" + encodeURIComponent(state.selected) : "") +
              "&q=" + encodeURIComponent(document.getElementById("q").value.trim());
    done = getJSON(url).then(function (d) {
      state.names = d.names; state.page = d.page; renderConnections(d);
      say("進行中 " + d.open_count + " · 今天 " + d.today_count + " · 更新於 " + d.generated_at +
          (d.snapshot_error ? " · " + d.snapshot_error : ""), d.snapshot_error ? "bad" : "");
    });
  } else if (state.tab === "events") {
    done = getJSON("/api/events?limit=" + EVENT_LIMIT).then(function (d) {
      state.names = d.names; renderEvents(d.events);
      say("最近 " + d.events.length + " 筆 · 更新於 " + d.generated_at, "");
    });
  } else {
    done = getJSON("/api/reports").then(function (d) {
      state.reports = d; renderReports();
      say(d.days.length ? "共 " + d.days.length + " 份日報，最新 " + d.days[d.days.length - 1] : "還沒有日報", "");
      if (state.day) return showSummary(state.day);
    });
  }
  return done.catch(function (err) { say("連不上服務器：" + err.message, "bad"); });
}
var busy = false;
function tick() {   // not while nobody is looking, nor while a dialog is open
  if (document.hidden || busy || document.querySelector("dialog[open]")) return;
  busy = true;
  load().then(function () { busy = false; });
}
setInterval(tick, REFRESH * 1000);
document.addEventListener("visibilitychange", function () { if (!document.hidden) tick(); });

/* ---- tabs --------------------------------------------------------------- */
var TABS = ["overview", "devices", "connections", "events", "reports"];
function showTab(name) {
  state.tab = name;
  TABS.forEach(function (t) {
    var on = t === name, tab = document.getElementById("tab-" + t), panel = document.getElementById("panel-" + t);
    tab.setAttribute("aria-selected", on ? "true" : "false");
    if (on) tab.removeAttribute("tabindex"); else tab.setAttribute("tabindex", "-1");
    if (on) panel.removeAttribute("hidden"); else panel.setAttribute("hidden", "");
  });
  load();
}
TABS.forEach(function (t, i) {
  var tab = document.getElementById("tab-" + t);
  tab.addEventListener("click", function () { showTab(t); });
  tab.addEventListener("keydown", function (ev) {   // the selection follows the focus
    var j = ev.key === "ArrowRight" ? (i + 1) % TABS.length
          : ev.key === "ArrowLeft" ? (i + TABS.length - 1) % TABS.length
          : ev.key === "Home" ? 0 : ev.key === "End" ? TABS.length - 1 : -1;
    if (j < 0) return;
    ev.preventDefault();
    showTab(TABS[j]);
    document.getElementById("tab-" + TABS[j]).focus();
  });
});

/* ---- 總覽 --------------------------------------------------------------- */
function card(label, value, note, cls) {
  var d = el("div");
  d.appendChild(el("dt", label));
  var dd = el("dd", value === undefined || value === null ? "—" : value, cls);
  if (note) dd.appendChild(el("small", " " + note));
  d.appendChild(dd);
  return d;
}
function renderOverview(d) {
  var c = d.counts;
  document.getElementById("ov-mode").textContent =
    (d.tcp_only === true ? "Only TCP" : d.tcp_only === false ? "UDP 仍啟用" : "狀態未知") +
    (d.public_host ? " · 伺服器 " + d.public_host : "") +
    (d.peers_reachable === false ? " · 讀不到在線設備（hbbs 控制台沒有回應）" : "");
  document.getElementById("ov-cards").replaceChildren(
    card("在線設備", c.online, c.online_web ? "其中 " + c.online_web + " 個網頁版" : ""),
    card("進行中的中繼", c.sessions, ""),
    card("今天的連接", c.today, "累計 " + c.total),
    card("已登記設備", c.devices, ""),
    card("問題", d.issues.length, "", d.issues.length ? "bad" : "ok"));
  var issues = document.getElementById("ov-issues");
  issues.replaceChildren();
  (d.issues.length ? d.issues : ["一切正常"]).forEach(function (text) {
    issues.appendChild(el("li", text));
  });
  issues.className = d.issues.length ? "issues" : "issues ok";

  table("ov-servers", ["伺服器", "狀態", "版本", "Only TCP", "已執行", "啟動於"], ["hbbs", "hbbr"].map(function (name) {
    var s = d.servers[name], st = s.status, up = parseInt(st.uptime_secs, 10);
    return function (tr, td) {
      td(name === "hbbs" ? "hbbs（ID 伺服器）" : "hbbr（中繼）", null, "伺服器");
      td(mark(s.reachable) + (s.reachable ? "執行中" : "沒有回應"), markClass(s.reachable), "狀態");
      td(st.version || "—", null, "版本");
      td(name === "hbbs"
         ? (d.tcp_only === true ? "是" : d.tcp_only === false ? "否" : "未知") +
           (st.always_use_relay === "1" ? " · 一律中繼" : "")
         : "—", null, "Only TCP");
      td(isNaN(up) ? "—" : Math.floor(up / 86400) + " 天 " +
           new Date((up % 86400) * 1000).toISOString().slice(11, 19), null, "已執行");
      td(s.service.since || "—", null, "啟動於");
    };
  }));

  var ports = d.ports.map(function (p) {
    return function (tr, td) {
      td("TCP " + p.port, "mono", "連接埠");
      td(mark(p.tcp) + (p.tcp ? "監聽中" : "未監聽"), markClass(p.tcp), "TCP");
      td(p.note, null, "用途");
    };
  });
  ports.push(function (tr, td) {
    var text = d.udp_listening === false ? mark(false) + "未監聽（正確）"
              : d.udp_listening === true ? mark(true) + "仍在監聽" : "無法判斷";
    td("UDP " + d.udp_port, "mono", "連接埠");
    td(text, markClass(d.udp_listening === false), "UDP");
    td("Only TCP 模式下不應監聽", null, "用途");
  });
  table("ov-ports", ["連接埠", "狀態", "用途"], ports);

  var sys = d.system;
  document.getElementById("ov-system").textContent =
    "主機 " + sys.hostname + " · 負載 " + (sys.load ? sys.load.join(" / ") : "—") +
    " · 記憶體 " + (sys.mem_pct === null ? "—" : sys.mem_pct + "%") +
    " · 磁碟 " + (sys.disk_pct === null ? "—" : sys.disk_pct + "%");

  table("ov-peers", ["設備 ID", "名稱", "IP", "連線方式", "已連線", "最後訊息"], d.peers.map(function (p) {
    return function (tr, td) {
      td(p.id, "mono", "設備 ID");
      td(p.name || "—", null, "名稱");
      td(p.ip, "mono", "IP");
      td(p.transport === "ws" ? "網頁版" : "TCP", null, "連線方式");
      td(p.connected >= 60 ? Math.floor(p.connected / 60) + " 分" : p.connected + " 秒", null, "已連線");
      td(p.idle + " 秒前", null, "最後訊息");
    };
  }));
  table("ov-problems", ["時間", "內容"], d.problems.slice(-20).reverse().map(function (p) {
    return function (tr, td) { td(p.time, "mono", "時間"); td(p.text, "warn", "內容"); };
  }));
}

/* ---- 設備 --------------------------------------------------------------- */
function deviceRow(r) {
  return function (tr, td) {
    if (r._online) tr.className = "live";
    var id = td(r["設備ID"] || "未知設備", "mono", "設備 ID");
    var name = cell(r._name || "—", null, "名稱");
    if (NAME_KEY.test(r._key)) {
      var b = el("button", r._name ? "改名" : "命名", "btn link");
      b.type = "button";
      b.addEventListener("click", function () { openRename(r); });
      name.appendChild(document.createTextNode(" "));
      name.appendChild(b);
    }
    tr.replaceChildren(
      id, name,
      td(r._online ? "● 在線" + (r._web ? "（網頁版）" : "") : "○ 離線", r._online ? "ok" : "none", "狀態"),
      td(r._in_session ? "連線中" : "—", r._in_session ? "warn" : "none", "會話"),
      td(r["最近IP"], "mono", "最近 IP"),
      td(r._online ? "現在" : shortTime(r["最近上線時間"]), null, "上次在線"),
      td(shortTime(r["首次注冊時間"]), null, "首次注冊"));
  };
}
function renderDevices() {
  var q = document.getElementById("qd").value.trim(), online = [], offline = [];
  state.devices.forEach(function (r) { if (matches(r, q)) (r._online ? online : offline).push(r); });
  document.getElementById("dev-note").textContent =
    "在線 " + online.length + " · 離線 " + offline.length + " · 點「命名」替設備取名";
  table("dev-table", ["設備 ID", "名稱", "狀態", "會話", "最近 IP", "上次在線", "首次注冊"],
        [group("在線 · " + online.length)].concat(online.map(deviceRow),
                                                   [group("離線 · " + offline.length)], offline.map(deviceRow)));
}
document.getElementById("qd").addEventListener("input", renderDevices);

var rename = document.getElementById("rename"), editing = null;
function openRename(r) {
  editing = r._key;
  document.getElementById("rename-id").value = editing;
  document.getElementById("rename-name").value = r._name || "";
  document.getElementById("rename-error").textContent = "";
  rename.showModal();
}
document.getElementById("rename-form").addEventListener("submit", function (ev) {
  ev.preventDefault();
  if (!ev.submitter || ev.submitter.value !== "save") { rename.close(); return; }
  var name = document.getElementById("rename-name").value.trim();
  getJSON("/api/name", { id: editing, name: name }).then(function (d) {
    rename.close();
    state.names = d.names;
    state.devices.forEach(function (r) { if (r._key === editing) r._name = d.name; });
    renderDevices();
  }).catch(function (err) { document.getElementById("rename-error").textContent = err.message; });
});

/* ---- 連接 --------------------------------------------------------------- */
function renderConnections(d) {
  document.getElementById("conn-note").textContent =
    "只記錄經過中繼的連接（本伺服器一律走中繼）。" +
    (d.total > d.connections.length
      ? "第 " + d.page + " / " + d.pages + " 頁，每頁 " + d.limit + " 條，共 " + d.total + " 條。"
      : "共 " + d.total + " 條。");
  table("conn-table", ["開始時間", "結束時間", "時長(分鐘)", "狀態", "請求方", "配對方"], d.connections.map(function (r) {
    return function (tr, td) {
      if (r._live) tr.className = "live";
      td(r["開始時間"], "mono", "開始時間");
      td(r["結束時間"], "mono", "結束時間");
      td(r._live ? ((Date.now() / 1000 - r._start_ts) / 60).toFixed(1) : r["時長(分鐘)"], null, "時長(分鐘)");
      td(r["狀態"], r._live ? "warn" : "none", "狀態");
      td(side(r["請求方IP"], r["請求方ID"], r._req_name), null, "請求方");
      td(side(r["配對方IP"], r["配對方ID"], r._peer_name), null, "配對方");
    };
  }));
  var pg = document.getElementById("pager");
  pg.replaceChildren();
  if (d.pages > 1) {
    var prev = el("button", "上一頁", "btn"), next = el("button", "下一頁", "btn");
    prev.type = "button"; next.type = "button";
    prev.disabled = d.page <= 1; next.disabled = d.page >= d.pages;
    prev.addEventListener("click", function () { state.page = d.page - 1; load(); });
    next.addEventListener("click", function () { state.page = d.page + 1; load(); });
    pg.replaceChildren(prev, next, el("span", "第 " + d.page + " / " + d.pages + " 頁"));
  }
}
function side(ip, id, name) { return (ip || "—") + (id ? " · " + id + (name ? " (" + name + ")" : "") : ""); }
var search = document.getElementById("q"), searchTimer = null;
search.addEventListener("input", function () {
  clearTimeout(searchTimer);
  searchTimer = setTimeout(function () { state.page = 1; load(); }, 300);
});

/* ---- 上線記錄 ----------------------------------------------------------- */
function renderEvents(events) {
  table("ev-table", ["時間", "事件", "設備 ID", "IP", "備註"], events.map(function (e) {
    return function (tr, td) {
      td(e["時間"], "mono", "時間");
      td(e["事件"], e["事件"] === "上線" ? "ok" : "none", "事件");
      td(named(e["設備ID"]), "mono", "設備 ID");
      td(e["IP"], "mono", "IP");
      td(e["備註"], null, "備註");
    };
  }));
}

/* ---- 報表 --------------------------------------------------------------- */
function renderReports() {
  document.getElementById("rep-note").textContent =
    "每天一份，放在 " + state.reports.dir + "；點日期看摘要。";
  table("rep-table", ["日期", "檔案"], state.reports.days.slice().reverse().map(function (day) {
    return function (tr, td) {
      if (day === state.day) tr.className = "live";
      var b = el("button", day, "btn link");
      b.type = "button";
      b.addEventListener("click", function () { state.day = day; showSummary(day).then(renderReports); });
      var date = slot("日期"), files = slot("檔案", "files");
      date.appendChild(b);
      ["summary.md", "connections.csv", "devices.csv", "presence.csv"].forEach(function (f) {
        var a = el("a", f);
        a.href = "/reports/" + day + "/" + f;
        files.appendChild(a);
      });
      tr.replaceChildren(date, files);
    };
  }));
}
function showSummary(day) {
  var box = document.getElementById("rep-summary");
  return fetch("/reports/" + day + "/summary.md", { cache: "no-store" }).then(function (r) {
    if (!r.ok) throw new Error("HTTP " + r.status);
    return r.text();
  }).then(function (text) {
    box.replaceChildren(el("h2", "摘要 " + day), el("pre", text.trim()));
    box.removeAttribute("hidden");
  }).catch(function (err) { box.replaceChildren(el("p", "讀不到 " + day + " 的摘要：" + err.message, "bad")); });
}

var exportDialog = document.getElementById("export");
document.getElementById("export-open").addEventListener("click", function () {
  var now = new Date();
  document.getElementById("export-date").value = now.getFullYear() + "-" +
    ("0" + (now.getMonth() + 1)).slice(-2) + "-" + ("0" + now.getDate()).slice(-2);
  document.getElementById("export-error").textContent = "";
  exportDialog.showModal();
});
document.getElementById("export-form").addEventListener("submit", function (ev) {
  ev.preventDefault();
  if (!ev.submitter || ev.submitter.value !== "run") { exportDialog.close(); return; }
  var date = document.getElementById("export-date").value;
  if (!/^\d{4}-\d\d-\d\d$/.test(date)) {
    document.getElementById("export-error").textContent = "請填日期。";
    return;
  }
  getJSON("/api/export", { date: date }).then(function (d) {
    exportDialog.close();
    say(d.output.trim().split("\n").pop(), "");
    state.day = date;
    return getJSON("/api/reports").then(function (r) { state.reports = r; renderReports(); return showSummary(date); });
  }).catch(function (err) { document.getElementById("export-error").textContent = err.message; });
});

load();
</script>
</body>
</html>
"""

LOGIN = r"""<!doctype html>
<html lang="zh-Hant">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>RustDesk Mega 管理介面 · 登入</title>
<style nonce="__CSP_NONCE__">
  body { margin: 0; min-height: 100vh; display: grid; place-items: center; font: 15px/1.5 -apple-system,
         "Segoe UI", "PingFang TC", "Microsoft JhengHei", "Noto Sans CJK TC", sans-serif;
         background: #f5f6f8; color: #101828; }
  form { background: #fff; border: 1px solid #d0d5dd; border-radius: 10px; padding: 22px 24px; width: min(92vw, 320px); }
  h1 { font-size: 17px; margin: 0 0 4px; }
  label { display: block; font-size: 12px; color: #667085; margin-top: 12px; }
  input { width: 100%; margin-top: 4px; padding: 6px 8px; border: 1px solid #d0d5dd; border-radius: 6px;
          font: inherit; box-sizing: border-box; }
  button { margin-top: 14px; width: 100%; padding: 7px; border: 0; border-radius: 6px; background: #2f6fed;
           color: #fff; font: inherit; cursor: pointer; }
  p { color: #b42318; font-size: 13px; min-height: 18px; margin: 8px 0 0; }
</style>
</head>
<body>
<form method="post" action="/login">
  <h1>RustDesk Mega 管理介面</h1>
  <label for="password">密碼</label>
  <input id="password" name="password" type="password" autocomplete="current-password" required autofocus
         enterkeyhint="go">
  <p id="error" role="alert">__ERROR__</p>
  <button type="submit">登入</button>
</form>
</body>
</html>
"""


def render(html, cfg, error=""):
    """A page with its placeholders filled in; returns (text, nonce).

    The nonce goes on the page's own script and style tags and, as a header, nowhere else.
    The pages hold no other variable text: all data arrives as JSON.
    """
    nonce = secrets.token_urlsafe(18)
    text = (html.replace("__CSP_NONCE__", nonce)
                .replace("__REFRESH__", str(cfg.refresh_seconds))
                .replace("__PAGE_LIMIT__", str(cfg.page_limit))
                .replace("__MAX_LIMIT__", str(MAX_LIMIT))
                .replace("__EVENT_LIMIT__", str(EVENT_LIMIT))
                .replace("__LOGOUT__", LOGOUT_FORM if cfg.web_password else "")
                .replace("__ERROR__", html_module.escape(error)))
    return text, nonce


def secret_key(cfg):
    """The key the session cookie is signed with: made once, kept next to the reports."""
    try:
        with open(cfg.secret_key_file) as f:
            return f.read().strip()
    except OSError:
        pass
    key = secrets.token_hex(32)
    fd = os.open(cfg.secret_key_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(key)
    return key


# ---------------------------------------------------------------- the app

def create_app(cfg):
    # Flask is only needed for the page, not for --hash-password or export_logs.py
    from flask import Flask, g, jsonify, redirect, request, send_from_directory, session
    app = Flask(__name__)
    app.config.update(
        RD_CFG=cfg, SECRET_KEY=secret_key(cfg),
        SESSION_COOKIE_NAME="__Host-rdweb" if cfg.web_https else "rdweb_session",
        SESSION_COOKIE_SECURE=cfg.web_https, SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax", PERMANENT_SESSION_LIFETIME=timedelta(hours=12),
        MAX_CONTENT_LENGTH=16 * 1024,
    )
    snapshot, names, attempts = Snapshot(cfg), Names(cfg.names_file), {}
    attempts_lock = threading.Lock()

    @app.after_request
    def security_headers(resp):
        nonce = g.get("csp_nonce", "")
        if nonce:
            csp = ("default-src 'none'; script-src 'nonce-%s'; style-src 'nonce-%s'; connect-src 'self'; "
                   "base-uri 'none'; form-action 'self'; frame-ancestors 'none'; object-src 'none'"
                   % (nonce, nonce))
        else:
            csp = "default-src 'none'; base-uri 'none'; frame-ancestors 'none'"
        resp.headers["Content-Security-Policy"] = csp
        resp.headers["X-Frame-Options"] = "DENY"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.before_request
    def guard():
        snapshot.poll()
        if request.path in ("/login", "/logout"):
            return None
        if cfg.web_password and not session.get("authed"):
            if request.path.startswith(("/api/", "/reports/")):
                return jsonify({"error": "未登入"}), 401
            return redirect("/login")
        if request.method == "POST" and (request.headers.get("X-Requested-With") != "rdweb"
                                         or request.headers.get("Sec-Fetch-Site") == "cross-site"):
            return jsonify({"error": "請從本頁面操作"}), 403
        return None

    def page(html, error=""):
        text, nonce = render(html, cfg, error)
        g.csp_nonce = nonce
        return text

    @app.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "GET":
            return page(LOGIN)
        ip, now = request.remote_addr or "?", time.time()
        with attempts_lock:
            count, first = attempts.get(ip, (0, now))
            if now - first > LOGIN_WINDOW:
                count, first = 0, now
            if count >= LOGIN_MAX:
                return page(LOGIN, "嘗試次數太多，請十分鐘後再試。"), 429
            attempts[ip] = (count + 1, first)
        if not password_matches(cfg.web_password, request.form.get("password") or ""):
            time.sleep(min(1 + count // 3, 5))
            return page(LOGIN, "密碼錯誤。"), 401
        with attempts_lock:
            attempts.pop(ip, None)
        session.clear()
        session["authed"] = True
        session.permanent = True
        return redirect("/")

    @app.route("/logout", methods=["POST"])
    def logout():
        session.clear()
        return redirect("/login")

    @app.route("/")
    def index():
        return page(PAGE)

    def peers_now():
        """The online peers with what is known about them; None when hbbs is silent."""
        peers = online_peers(cfg)
        if peers is None:
            return None
        known = dict((r["设备ID"], r) for r in snapshot.get()["devices"])
        known_names = names.load()
        for p in peers:
            p["name"] = known_names.get(p["id"], "")
            p["first_seen"] = known[p["id"]]["首次注册时间"] if p["id"] in known else ""
        return peers

    def live_sessions():
        """(session ids that are running, the addresses of their relay connections)."""
        usage = set(u["addr"] for u in relay_usage(cfg))
        running = set(sid for sid, addr in snapshot.get()["open_sessions"].items() if addr in usage)
        return running, usage

    def stamp():
        return datetime.now().strftime(ex.TIME_FMT)

    @app.route("/api/overview")
    def api_overview():
        snapshot.poll()
        rows = snapshot.get()
        peers = peers_now()
        data = server_overview(cfg, rows, peers)
        data.update({"peers": peers or [], "peers_reachable": peers is not None,
                     "refresh_seconds": cfg.refresh_seconds, "snapshot_error": snapshot.error,
                     "names": names.load()})
        return jsonify(data)

    @app.route("/api/devices")
    def api_devices():
        peers = dict((p["id"], p) for p in (peers_now() or []))
        running, _ = live_sessions()
        devices, by_id = [], dict((r["会话ID"], r) for r in snapshot.get()["connections"])
        in_session = set()   # the devices taking part in the running sessions, by id only:
        for sid in running:  # several devices can share one address
            if sid in by_id:
                in_session |= {by_id[sid]["请求方ID"], by_id[sid]["配对方ID"]}
        in_session.discard("")
        for raw in snapshot.get()["devices"]:
            r = translate(raw)
            rid = r["設備ID"]
            r["_key"] = rid or ("ip:" + (r["最近IP"] or ""))
            r["_name"] = names.load().get(rid, "")
            p = peers.get(rid)
            r["_online"] = p is not None
            r["_web"] = bool(p and p["transport"] == "ws")
            r["_in_session"] = rid in in_session
            devices.append(r)
        devices.sort(key=lambda r: r["最近上線時間"] or "", reverse=True)  # newest first within a group
        devices.sort(key=lambda r: not r["_online"])                         # stable: online first
        return jsonify({"generated_at": stamp(), "devices": devices, "names": names.load(),
                        "online": sum(1 for r in devices if r["_online"]),
                        "snapshot_error": snapshot.error})

    @app.route("/api/connections")
    def api_connections():
        running, usage = live_sessions()
        conn = []
        for raw in snapshot.get()["connections"]:
            r = translate(raw)
            r["_live"], r["_stale"] = False, False
            if r["狀態"] == STATUSMAP[ex.STATUS_OPEN]:
                if raw["会话ID"] in running:
                    r["_live"], r["狀態"] = True, T_LIVE
                else:
                    r["_stale"], r["狀態"] = True, T_STALE
            r["_req_name"] = names.load().get(r["請求方ID"], "")
            r["_peer_name"] = names.load().get(r["配對方ID"], "")
            r["_start_ts"] = start_ts(raw["开始时间"])
            conn.append(r)
        try:
            limit = max(1, min(int(request.args.get("limit", cfg.page_limit)), MAX_LIMIT))
        except ValueError:
            limit = cfg.page_limit
        device = request.args.get("device") or ""
        q = (request.args.get("q") or "").strip().lower()
        rows = [r for r in conn if (not device or involves(r, device)) and matches_q(r, q)]
        pages = max(1, (len(rows) + limit - 1) // limit)
        try:
            page_no = int(request.args.get("page", 1))
        except ValueError:
            page_no = 1
        page_no = max(1, min(page_no, pages))
        start = (page_no - 1) * limit
        return jsonify({
            "generated_at": stamp(), "refresh_seconds": cfg.refresh_seconds,
            "snapshot_error": snapshot.error, "names": names.load(),
            "total": len(rows), "all_total": len(conn), "page": page_no, "pages": pages, "limit": limit,
            "open_count": sum(1 for r in conn if r["_live"]),
            "stale_count": sum(1 for r in conn if r["_stale"]),
            "today_count": sum(1 for r in conn if r["開始時間"][:10] == datetime.now().strftime(ex.DAY_FMT)),
            "connections": rows[start:start + limit],
        })

    @app.route("/api/events")
    def api_events():
        try:
            limit = max(1, min(int(request.args.get("limit", EVENT_LIMIT)), 500))
        except ValueError:
            limit = EVENT_LIMIT
        return jsonify({"generated_at": stamp(), "events": snapshot.get()["presence"][:limit],
                        "names": names.load(), "snapshot_error": snapshot.error})

    @app.route("/api/reports")
    @app.route("/api/reports/<day>")
    def api_reports(day=None):
        if day is not None and not ex.DAY_NAME.match(day):
            return jsonify({"error": "日期格式應為 YYYY-MM-DD"}), 400
        return jsonify({"generated_at": stamp(), "dir": cfg.daily_dir, "days": ex.exported_days(cfg),
                        "day": day or "", "snapshot_error": snapshot.error})

    @app.route("/reports/<day>/<path:filename>")
    def report_file(day, filename):
        if not ex.DAY_NAME.match(day) or filename not in REPORT_FILES:
            return jsonify({"error": "沒有這個檔案"}), 404
        return send_from_directory(os.path.join(cfg.daily_dir, day), filename,
                                   as_attachment=filename != "summary.md")

    @app.route("/api/name", methods=["POST"])
    def api_name():
        body = request.get_json(silent=True) or {}
        did = str(body.get("id") or "").strip()
        if not NAME_ID.match(did):
            return jsonify({"error": "設備 ID 無效"}), 400
        try:
            name = names.save(did, str(body.get("name") or ""))
        except OSError as e:
            return jsonify({"error": "寫入失敗：%s" % e}), 500
        return jsonify({"ok": True, "id": did, "name": name, "names": names.load()})

    @app.route("/api/export", methods=["POST"])
    def api_export():
        body = request.get_json(silent=True) or {}
        day = str(body.get("date") or "").strip()
        if not ex.DAY_NAME.match(day):
            return jsonify({"error": "日期格式應為 YYYY-MM-DD"}), 400
        env = dict(os.environ)
        if cfg.path:
            env["RDWEB_CONFIG"] = cfg.path
        try:
            p = subprocess.run([sys.executable, os.path.abspath(ex.__file__), "--date", day, "--force"],
                               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True,
                               timeout=600, env=env)
        except (OSError, subprocess.SubprocessError) as e:
            return jsonify({"error": "無法啟動 export_logs.py：%s" % e}), 500
        snapshot.invalidate()
        return jsonify({"ok": p.returncode == 0, "output": p.stdout.strip()}), (200 if p.returncode == 0 else 500)

    return app


def involves(r, key):
    """Whether a connection row has `key` (a device id, or ip:x.x.x.x) on either side."""
    return (r["請求方ID"] or "ip:" + (r["請求方IP"] or "")) == key or \
           (r["配對方ID"] or "ip:" + (r["配對方IP"] or "")) == key


def matches_q(r, q):
    if not q:
        return True
    s = " ".join(str(v) for k, v in r.items() if not k.startswith("_")) + " " + r["_req_name"] + " " + r["_peer_name"]
    return q in s.lower()


def main(argv):
    if "--hash-password" in argv[1:]:
        import getpass
        password = getpass.getpass("New dashboard password: ")
        if password != getpass.getpass("Once more: ") or not password:
            print("The two passwords differ, or are empty.")
            return 1
        print(hash_password(password))
        return 0
    cfg = rdconfig.Config(os.environ.get("RDWEB_CONFIG"))
    loopback = cfg.web_host in ("127.0.0.1", "localhost", "::1")
    if not cfg.web_password and not loopback and os.environ.get("RDWEB_BIND_ANY") != "1":
        print("Refusing to listen on %s without a password. Set [web] password in %s "
              "(rdweb.py --hash-password makes a hash of it), or keep host = 127.0.0.1, or "
              "set RDWEB_BIND_ANY=1 when the port is only forwarded from a trusted address, "
              "as a container's published port can be." % (cfg.web_host, cfg.path or "config.ini"),
              file=sys.stderr)
        return 2
    if not cfg.web_password:
        print("No password set: the page is only reachable on this machine.", file=sys.stderr)
    app = create_app(cfg)
    app.run(host=cfg.web_host, port=cfg.web_port, threaded=True)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
