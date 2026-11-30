#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""RustDesk Mega server logs -> CSV reports.

Every run re-reads the complete hbbs and hbbr logs and merges them into three files under
reports/: connections.csv (one row per relayed session), devices.csv (one row per device
that ever registered) and presence.csv (every time the server saw a device come online or
go offline). Merging is by session id, device id and event, so it is safe to run as often
as you like, and rows survive the containers being recreated.

Besides that, one report folder is written per day, reports/daily/YYYY-MM-DD/, holding
the sessions that started that day, the devices that were active, the online/offline
events and a summary. Run on its own the script exports every day that has no report yet
(normally just yesterday, when cron or a systemd timer starts it after midnight);
--date and --today export one particular day, --force rewrites it.

Only relayed sessions are visible: a direct (P2P) session never reaches the server. The
Mega server relays everything by default, so that is normally none.

The logs, and where the reports go, come from rdconfig.py. rdweb.py imports the parsing
and the column lists from this file to show the same data on a web page.

usage: export_logs.py [--date YYYY-MM-DD | --today] [--force] [--refresh-only]
"""
import csv
import fcntl
import io
import os
import re
import subprocess
import sys
from bisect import bisect_right
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rdconfig  # noqa: E402

UTC = timezone.utc
DAY = timedelta(days=1)
LOG_TIMEOUT = 180          # seconds to read one log
DAY_FMT, TIME_FMT = "%Y-%m-%d", "%Y-%m-%d %H:%M:%S"
DAY_NAME = re.compile(r"^\d{4}-\d\d-\d\d$")

LINE = re.compile(r"^\[(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)\.\d+ ([+-])(\d\d):(\d\d)\] (\w+) \[[^\]]+\] (.*)$")
RELAY_REQ = re.compile(r"^New relay request ([0-9a-fA-F-]{36}) from (.+)$")
RELAY_PAIRED = re.compile(r"^Relayrequest ([0-9a-fA-F-]{36}) from (.+) got paired$")
RELAY_CLOSED = re.compile(r"^Relay of (.+) closed")
UPDATE_PK = re.compile(r"^update_pk (\d+) (\[[^\]]+\]|[^:\s]+):\d+ ")
AUTH_FAIL = re.compile(r"^Authentication failed from \[?([^\]\s]+)\]?:\d+ for peer (\d+) - (.*)$")
PEER_ONLINE = re.compile(r"^Peer (\S+) online via (tcp|ws) from (.+?)(?: \(replacing (.+)\))?$")
PEER_OFFLINE = re.compile(r"^Peer (\S+) offline via (?:tcp|ws) from (.+?) after \d+s$")
HBBS_STARTING = re.compile(r"^Listening on tcp")

CONN_FIELDS = ["会话ID", "请求方IP", "请求方ID", "配对方IP", "配对方ID",
               "开始时间", "结束时间", "时长(分钟)", "状态"]
DEV_FIELDS = ["设备ID", "首次注册时间", "最近上线时间", "最近IP", "用过的IP", "Key验证失败次数"]
PRESENCE_FIELDS = ["時間", "設備ID", "IP", "事件", "備註"]

STATUS_DONE = "已结束"
STATUS_OPEN = "进行中(尚未记录到结束)"
STATUS_UNPAIRED = "未配对(对方未接入)"
EVENT_ON = "上線"
EVENT_OFF = "離線"
NOTE_WEB = "網頁版"
NOTE_IP_CHANGE = "IP 由 %s 變為 %s"
NOTE_RESTART = "服務器重新啟動"
# WARN/ERROR lines that mean nothing for a server: hbb_common looks for a client ID at start.
NOT_PROBLEMS = ("ID is invalid, generating new one",)


class Busy(Exception):
    """Another export is running."""


# ---------------------------------------------------------------- addresses and time

def norm_ip(ip):
    """An address without its port and brackets: '[::ffff:1.2.3.4]' -> '1.2.3.4'."""
    ip = ip.strip().strip("[]")
    if ip.lower().startswith("::ffff:") and "." in ip:
        ip = ip[7:]
    return ip


def split_ipport(text):
    """'1.2.3.4:5', '[::ffff:1.2.3.4]:5' or '[2001:db8::1]:5' -> (ip, port)."""
    text = text.strip()
    if text.startswith("["):
        host, _, port = text[1:].partition("]")
        return norm_ip(host), port.lstrip(":")
    host, _, port = text.rpartition(":")
    return norm_ip(host), port


def parse_time(stamp, sign, hh, mm):
    t = datetime.strptime(stamp, TIME_FMT)
    delta = timedelta(hours=int(hh), minutes=int(mm))
    if sign == "-":
        delta = -delta
    return t.replace(tzinfo=UTC) - delta  # the true instant, kept as UTC


def local(t):
    return t.astimezone().strftime(TIME_FMT) if t else ""


def day_of(stamp):
    """The calendar day (local time) of a time as written in the CSV files."""
    return (stamp or "")[:10]


def date_of(day):
    return datetime.strptime(day, DAY_FMT).date()


# ---------------------------------------------------------------- reading the logs

def run(cmd):
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           universal_newlines=True, timeout=LOG_TIMEOUT)
    except (OSError, subprocess.SubprocessError) as e:
        raise RuntimeError("%s: %s" % (cmd[0], e))
    text = p.stdout or ""
    if p.returncode != 0 and not text.strip():
        raise RuntimeError("%s failed (exit %s): %s" % (" ".join(cmd), p.returncode, text.strip()[:200]))
    return text


def chronological(text):
    # Every line starts with its time stamp, so sorting the lines sorts the events.
    return sorted(text.splitlines())


def read_logs(cfg):
    """(hbbr lines, hbbs lines), oldest first, from the configured [logs] backend."""
    if cfg.log_backend == "docker":
        return tuple(chronological(run(cfg.docker_cmd + ["logs", name]))
                     for name in (cfg.hbbr_container, cfg.hbbs_container))
    if cfg.log_backend == "files":
        return read_file(cfg.hbbr_log), read_file(cfg.hbbs_log)
    out = []
    for unit in (cfg.hbbr_unit, cfg.hbbs_unit):
        text = run(["journalctl", "-u", unit, "--no-pager", "-o", "cat"])
        out.append(sorted(line for line in text.splitlines() if LINE.match(line)))
    return tuple(out)


def read_file(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return chronological(f.read())
    except OSError as e:
        raise RuntimeError("cannot read %s: %s" % (path, e))


# ---------------------------------------------------------------- parsing

def parse_logs(hbbr_lines, hbbs_lines):
    """Everything the two logs say, as plain data.

    sessions   relay id -> dict describing the session
    regs       ip -> [(time, device id)] of the registrations seen from that address
    dev_last   device id -> (time, ip) it was last heard from
    fails      (ip, device id) -> number of refused keys
    fail_times [time] of every refused key
    presence   [{"時間", "設備ID", "IP", "事件", "備註"}], oldest first
    problems   [(time, line)] of the WARN and ERROR lines
    """
    sessions, port_map = {}, {}
    regs, dev_last, fails, fail_times, presence, problems = {}, {}, {}, [], [], []
    for line in hbbr_lines:
        m = LINE.match(line)
        if not m:
            continue
        t = parse_time(m.group(1), m.group(2), m.group(3), m.group(4))
        msg = m.group(6)
        if is_problem(m.group(5), msg):
            problems.append((t, msg))
        r = RELAY_REQ.match(msg)
        if r:
            sid = r.group(1).lower()
            ip, port = split_ipport(r.group(2))
            s = sessions.setdefault(sid, {"sid": sid})
            s.setdefault("req_ip", ip)
            s.setdefault("start", t)
            port_map[(ip, port)] = sid
            continue
        r = RELAY_PAIRED.match(msg)
        if r:
            sid = r.group(1).lower()
            ip, port = split_ipport(r.group(2))
            s = sessions.setdefault(sid, {"sid": sid})
            s.setdefault("peer_ip", ip)
            s.setdefault("peer_addr", "%s:%s" % (ip, port))  # the relay shows this one live
            s.setdefault("paired", t)
            port_map[(ip, port)] = sid
            continue
        r = RELAY_CLOSED.match(msg)
        if r:
            sid = port_map.get(split_ipport(r.group(1)))
            if sid and "end" not in sessions[sid]:
                sessions[sid]["end"] = t

    online = {}  # device id -> ip of the connection the server last saw it on
    starting = False
    for line in hbbs_lines:
        m = LINE.match(line)
        if not m:
            continue
        t = parse_time(m.group(1), m.group(2), m.group(3), m.group(4))
        msg = m.group(6)
        if is_problem(m.group(5), msg):
            problems.append((t, msg))
        if HBBS_STARTING.match(msg):
            starting = True  # the next "Start" line begins a new server process
            continue
        if msg == "Start":
            # A process that was stopped or killed never said its peers went offline.
            if starting:
                for rid, ip in sorted(online.items()):
                    presence.append({"時間": local(t), "設備ID": rid, "IP": ip,
                                     "事件": EVENT_OFF, "備註": NOTE_RESTART})
                online.clear()
                starting = False
            continue
        r = UPDATE_PK.match(msg)
        if r:
            rid, ip = r.group(1), norm_ip(r.group(2))
            regs.setdefault(ip, []).append((t, rid))
            dev_last[rid] = (t, ip)
            continue
        r = PEER_ONLINE.match(msg)
        if r:
            rid, ip = r.group(1), ip_of(r.group(3))
            regs.setdefault(ip, []).append((t, rid))
            dev_last[rid] = (t, ip)
            notes = [NOTE_WEB] if r.group(2) == "ws" else []
            if rid in online:
                # The earlier connection was replaced without being seen closing: the
                # same client from the same address is not news, another address is.
                if online[rid] == ip and not notes:
                    continue
                if online[rid] != ip:
                    notes.insert(0, NOTE_IP_CHANGE % (online[rid], ip))
            online[rid] = ip
            presence.append({"時間": local(t), "設備ID": rid, "IP": ip,
                             "事件": EVENT_ON, "備註": "，".join(notes)})
            continue
        r = PEER_OFFLINE.match(msg)
        if r:
            rid, ip = r.group(1), ip_of(r.group(2))
            if online.get(rid) == ip:
                del online[rid]
                presence.append({"時間": local(t), "設備ID": rid, "IP": ip,
                                 "事件": EVENT_OFF, "備註": ""})
            continue
        r = AUTH_FAIL.match(msg)
        if r:
            k = (norm_ip(r.group(1)), r.group(2))
            fails[k] = fails.get(k, 0) + 1
            fail_times.append(t)
    for lst in regs.values():
        lst.sort()
    presence.sort(key=lambda e: (e["時間"], e["設備ID"]))
    return {"sessions": sessions, "regs": regs, "dev_last": dev_last, "fails": fails,
            "fail_times": fail_times, "presence": presence, "problems": problems}


def ip_of(text):
    return split_ipport(text)[0]


def is_problem(level, msg):
    return level in ("WARN", "ERROR") and not msg.startswith(NOT_PROBLEMS)


def id_at(regs, ip, t):
    """The device id registered from `ip` at time `t`, if any."""
    lst = regs.get(ip)
    if not lst:
        return ""
    i = bisect_right([x[0] for x in lst], t) - 1
    return lst[max(i, 0)][1]


# ---------------------------------------------------------------- the three CSV files

def load_csv(path, key):
    rows = {}
    if os.path.exists(path):
        with open(path, newline="", encoding="utf-8-sig") as f:
            for r in csv.DictReader(f):
                k = r.get(key)
                if k:
                    rows[k] = {f: r.get(f) or "" for f in r if f is not None}
    return rows


def load_presence(path):
    rows = []
    if os.path.exists(path):
        with open(path, newline="", encoding="utf-8-sig") as f:
            for r in csv.DictReader(f):
                if r.get(PRESENCE_FIELDS[0]):
                    rows.append({f: (r.get(f) or "").strip() for f in PRESENCE_FIELDS})
    return rows


def render(fields, rows):
    buf = io.StringIO()
    w = csv.DictWriter(buf, fieldnames=fields, lineterminator="\n", extrasaction="ignore")
    w.writeheader()
    for r in rows:
        w.writerow(r)
    return buf.getvalue()


def makedirs(path):
    if not os.path.isdir(path):
        os.makedirs(path)


def write_csv(path, fields, rows):
    tmp = path + ".tmp"
    with open(tmp, "w", newline="", encoding="utf-8-sig") as f:
        f.write(render(fields, rows))
    os.replace(tmp, path)  # readers never see a half-written file


def save_if_changed(path, fields, rows, key):
    """Writes the rows (a dict of them, or a list) unless the file already holds them."""
    rows = sorted(rows.values() if isinstance(rows, dict) else rows, key=key)
    text = render(fields, rows)
    current = None
    if os.path.exists(path):
        with open(path, newline="", encoding="utf-8-sig") as f:
            current = f.read()
    if text == current:
        return False
    makedirs(os.path.dirname(path))
    write_csv(path, fields, rows)
    return True


def presence_key(e):
    return (e.get("時間"), e.get("設備ID"), e.get("IP"), e.get("事件"), e.get("備註"))


def presence_order(e):
    return (e["時間"], e["設備ID"], e["事件"] == EVENT_OFF)


def merge(data, cfg):
    """The parsed logs on top of what the CSV files already hold; the rows to write."""
    regs = data["regs"]
    # A recreated hbbs container starts with empty logs, so registrations that were only
    # in those logs would be forgotten. Keep the ones already saved in devices.csv.
    for rid, r in load_csv(cfg.dev_csv, DEV_FIELDS[0]).items():
        try:
            t0 = datetime.strptime(r.get("首次注册时间") or "", TIME_FMT).astimezone(UTC)
        except ValueError:
            t0 = datetime.min.replace(tzinfo=UTC)
        for ip in (r.get("用过的IP") or "").split(";"):
            ip = ip.strip()
            if ip and rid not in [x[1] for x in regs.get(ip, [])]:
                regs.setdefault(ip, []).append((t0, rid))
    for lst in regs.values():
        lst.sort()

    dev_ips, dev_first = {}, {}
    # in order of time, so that a device's addresses are listed oldest first
    for t, ip, rid in sorted((t, ip, rid) for ip, lst in regs.items() for t, rid in lst):
        ips = dev_ips.setdefault(rid, [])
        if ip not in ips:
            ips.append(ip)
        dev_first.setdefault(rid, t)

    conn = load_csv(cfg.conn_csv, CONN_FIELDS[0])
    for sid, s in data["sessions"].items():
        start = s.get("start", s.get("paired"))
        end = s.get("end")
        if not s.get("peer_ip"):
            status = STATUS_UNPAIRED
        elif end:
            status = STATUS_DONE
        else:
            status = STATUS_OPEN
        req_ip, peer_ip = s.get("req_ip", ""), s.get("peer_ip", "")
        conn[sid] = {
            "会话ID": sid,
            "请求方IP": req_ip,
            "请求方ID": id_at(regs, req_ip, start) if start else "",
            "配对方IP": peer_ip,
            "配对方ID": id_at(regs, peer_ip, start) if start else "",
            "开始时间": local(start),
            "结束时间": local(end),
            "时长(分钟)": "%.1f" % ((end - start).total_seconds() / 60.0) if start and end else "",
            "状态": status,
        }

    dev = load_csv(cfg.dev_csv, DEV_FIELDS[0])
    for rid, (t, ip) in data["dev_last"].items():
        dev[rid] = {
            "设备ID": rid,
            "首次注册时间": local(dev_first[rid]),
            "最近上线时间": local(t),
            "最近IP": ip,
            "用过的IP": "; ".join(dev_ips[rid]),
            "Key验证失败次数": str(sum(n for (_, fid), n in data["fails"].items() if fid == rid)),
        }

    presence = load_presence(cfg.presence_csv)
    seen = {presence_key(e) for e in presence}
    for e in data["presence"]:
        if presence_key(e) not in seen:
            seen.add(presence_key(e))
            presence.append(e)
    presence.sort(key=presence_order)
    return conn, dev, presence


def load_all(cfg):
    """What the CSV files hold, without touching the logs: {"connections", "devices",
    "presence"}, each newest first, and an empty "fail_times" (only the logs say when a
    key was refused)."""
    return {
        "connections": sorted(load_csv(cfg.conn_csv, CONN_FIELDS[0]).values(),
                              key=lambda r: (r.get("开始时间") or "", r.get("会话ID") or ""),
                              reverse=True),
        "devices": sorted(load_csv(cfg.dev_csv, DEV_FIELDS[0]).values(),
                          key=lambda r: r.get("最近上线时间") or "", reverse=True),
        "presence": list(reversed(load_presence(cfg.presence_csv))),
        "open_sessions": {}, "fail_times": [], "problems": [],
    }


def refresh(cfg):
    """Read the logs, merge them into the CSV files and return what they hold now.

    Raises RuntimeError when a log cannot be read; the CSV files are then left as they
    were.
    """
    data = parse_logs(*read_logs(cfg))
    conn, dev, presence = merge(data, cfg)
    makedirs(cfg.reports_dir)
    changed = save_if_changed(cfg.conn_csv, CONN_FIELDS, conn,
                              lambda r: (r["开始时间"], r["会话ID"]))
    changed |= save_if_changed(cfg.dev_csv, DEV_FIELDS, dev, lambda r: (r["设备ID"],))
    changed |= save_if_changed(cfg.presence_csv, PRESENCE_FIELDS, presence, presence_order)
    return {"connections": sorted(conn.values(), key=lambda r: (r["开始时间"], r["会话ID"]), reverse=True),
            "devices": sorted(dev.values(), key=lambda r: r["最近上线时间"], reverse=True),
            "presence": list(reversed(presence)),
            # what only the logs know: the relay address of a session that has not ended
            # (to recognise the ones still running), refused keys, WARN/ERROR lines
            "open_sessions": {sid: s.get("peer_addr") for sid, s in data["sessions"].items()
                              if "end" not in s},
            "fail_times": data["fail_times"],
            "problems": data["problems"][-50:],
            "changed": changed}


# ---------------------------------------------------------------- one report per day

def summary_text(day, conn, dev, presence, fail_times):
    minutes = [float(r["时长(分钟)"]) for r in conn if r.get("时长(分钟)")]
    on = sum(1 for e in presence if e["事件"] == EVENT_ON)
    off = sum(1 for e in presence if e["事件"] == EVENT_OFF)
    new = sum(1 for r in dev if day_of(r.get("首次注册时间")) == day)
    lines = [
        "# RustDesk 每日報表 %s" % day,
        "",
        "| 項目 | 數值 |",
        "| --- | --- |",
        "| 中繼會話（當日開始） | %d 次 |" % len(conn),
        "| 已結束 / 進行中未記錄到結束 / 未配對 | %d / %d / %d |" % (
            sum(1 for r in conn if r["状态"] == STATUS_DONE),
            sum(1 for r in conn if r["状态"] == STATUS_OPEN),
            sum(1 for r in conn if r["状态"] == STATUS_UNPAIRED)),
        "| 已結束會話總時長 | %.0f 分鐘 |" % sum(minutes),
        "| 最長會話 | %.0f 分鐘 |" % (max(minutes) if minutes else 0),
        "| 當日活躍設備（上線或參與會話） | %d 台 |" % len(dev),
        "| 當日首次註冊的設備 | %d 台 |" % new,
        "| 上線 / 離線事件 | %d / %d 次 |" % (on, off),
        "| Key 驗證失敗 | %d 次 |" % fail_times,
        "",
        "只統計經過中繼的連接；直接連接不經過服務器，不會出現在這裡。",
        "生成時間：%s" % datetime.now().strftime(TIME_FMT),
    ]
    return "\n".join(lines) + "\n"


def active_devices(day, conn, presence, devices):
    ids = {r["设备ID"] for r in devices if day_of(r.get("首次注册时间")) == day}
    ids |= {e["設備ID"] for e in presence}
    for r in conn:
        ids |= {r.get("请求方ID"), r.get("配对方ID")}
    ids.discard("")
    ids.discard(None)
    return [r for r in devices if r["设备ID"] in ids]


def export_day(cfg, day, rows, fail_times=(), force=False):
    """Writes reports/daily/<day>/ from `rows` (as load_all() returns them).

    Returns False when the day already has its report and `force` is not set.
    """
    out = os.path.join(cfg.daily_dir, day)
    done = os.path.join(out, "summary.md")
    if os.path.exists(done) and not force:
        return False
    conn = [r for r in rows["connections"] if day_of(r.get("开始时间")) == day]
    presence = [e for e in rows["presence"] if day_of(e.get("時間")) == day]
    dev = active_devices(day, conn, presence, rows["devices"])
    makedirs(out)
    write_csv(os.path.join(out, "connections.csv"), CONN_FIELDS,
              sorted(conn, key=lambda r: (r["开始时间"], r["会话ID"])))
    write_csv(os.path.join(out, "devices.csv"), DEV_FIELDS, sorted(dev, key=lambda r: r["设备ID"]))
    write_csv(os.path.join(out, "presence.csv"), PRESENCE_FIELDS, sorted(presence, key=presence_order))
    tmp = done + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(summary_text(day, conn, dev, presence, sum(1 for t in fail_times if local(t)[:10] == day)))
    os.replace(tmp, done)  # the day counts as exported once this is in place
    return True


def first_day(rows):
    stamps = [r.get("开始时间") for r in rows["connections"]]
    stamps += [e.get("時間") for e in rows["presence"]]
    stamps += [r.get("首次注册时间") for r in rows["devices"]]
    stamps = [s[:10] for s in stamps if s]
    return min(stamps) if stamps else None


def pending_days(cfg, rows, today):
    """The days up to yesterday that have data but no report, oldest first."""
    first = first_day(rows)
    if not first:
        return []
    days, d = [], date_of(first)
    last = date_of(today) - DAY
    while d <= last:
        name = d.strftime(DAY_FMT)
        if not os.path.exists(os.path.join(cfg.daily_dir, name, "summary.md")):
            days.append(name)
        d += DAY
    return days


def prune_daily(cfg, today):
    """Deletes report folders older than keep_days; returns their names."""
    if cfg.keep_days <= 0 or not os.path.isdir(cfg.daily_dir):
        return []
    limit = date_of(today) - cfg.keep_days * DAY
    gone = []
    for name in os.listdir(cfg.daily_dir):
        if DAY_NAME.match(name) and date_of(name) < limit:
            folder = os.path.join(cfg.daily_dir, name)
            for f in os.listdir(folder):
                os.remove(os.path.join(folder, f))
            os.rmdir(folder)
            gone.append(name)
    return sorted(gone)


def exported_days(cfg):
    if not os.path.isdir(cfg.daily_dir):
        return []
    return sorted(name for name in os.listdir(cfg.daily_dir)
                  if DAY_NAME.match(name)
                  and os.path.exists(os.path.join(cfg.daily_dir, name, "summary.md")))


class Lock(object):
    """One export at a time: the timer, a manual run and the dashboard share the files."""

    def __init__(self, path):
        self.path = path

    def __enter__(self):
        makedirs(os.path.dirname(self.path))
        self.f = open(self.path, "a")
        try:
            fcntl.flock(self.f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            self.f.close()
            raise Busy("another export is running")
        return self

    def __exit__(self, *exc):
        fcntl.flock(self.f, fcntl.LOCK_UN)
        self.f.close()


def main(argv):
    day, today_only, force, refresh_only = None, False, False, False
    args = list(argv[1:])
    while args:
        a = args.pop(0)
        if a == "--date" and args:
            day = args.pop(0)
        elif a in ("--today", "--force", "--refresh-only"):
            today_only |= a == "--today"
            force |= a == "--force"
            refresh_only |= a == "--refresh-only"
        else:
            print(__doc__)
            return 2
    if day and not DAY_NAME.match(day):
        print("--date takes YYYY-MM-DD, not %r" % day)
        return 2
    try:
        cfg = rdconfig.Config(os.environ.get("RDWEB_CONFIG"))
        with Lock(cfg.lock_file):
            rows = refresh(cfg)
            print("%s refreshed: %d relay session(s), %d device(s), %d online/offline event(s); csv %s" % (
                datetime.now().strftime(TIME_FMT), len(rows["connections"]), len(rows["devices"]),
                len(rows["presence"]), "updated" if rows["changed"] else "unchanged"))
            if refresh_only:
                return 0
            today = datetime.now().strftime(DAY_FMT)
            if day or today_only:
                target = day or today
                if export_day(cfg, target, rows, rows["fail_times"], force):
                    print("report written: %s" % os.path.join(cfg.daily_dir, target))
                else:
                    print("report already there (use --force to rewrite): %s" % target)
            else:
                for d in pending_days(cfg, rows, today):
                    export_day(cfg, d, rows, rows["fail_times"])
                    print("report written: %s" % os.path.join(cfg.daily_dir, d))
            for d in prune_daily(cfg, today):
                print("report removed (older than %d days): %s" % (cfg.keep_days, d))
    except (Busy, RuntimeError, OSError, ValueError) as e:
        print("ERROR: %s" % e)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
