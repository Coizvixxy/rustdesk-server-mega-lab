#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Tests for kenny/export_logs.py with made-up logs: no server, docker or network needed.

    python3 -m unittest discover -s kenny/tests
"""
import os
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import export_logs as ex  # noqa: E402
import rdconfig  # noqa: E402

UTC = timezone.utc
T0 = datetime(2026, 11, 29, 10, 0, 0, tzinfo=UTC)


def at(minutes, level="INFO", where="src/x.rs:1"):
    t = T0 + timedelta(minutes=minutes)
    return t, "[%s +00:00] %s [%s] " % (t.strftime("%Y-%m-%d %H:%M:%S.%f"), level, where)


def hbbr(minutes, msg, level="INFO"):
    return (at(minutes, level, "src/relay_server.rs:1")[1]) + msg


def hbbs(minutes, msg, level="INFO"):
    return (at(minutes, level, "src/rendezvous_server.rs:1")[1]) + msg


UUID = "0b2e4b1e-6c1e-4c9b-9a6b-00000000000%d"
DEVICES = ("500000001", "500000002", "500000003")


def logs():
    """Three devices, two relay sessions and a web client, across two days."""
    lines_hbbr = [
        hbbr(0, "New relay request %s from [::ffff:9.9.9.9]:40001" % UUID % 1),
        hbbr(1, "Relayrequest %s from [::ffff:1.1.1.1]:40002 got paired" % UUID % 1),
        hbbr(31, "Relay of [::ffff:1.1.1.1]:40002 closed"),
        hbbr(40, "New relay request %s from [::ffff:1.1.1.1]:40003" % UUID % 2),
        hbbr(41, "Relayrequest %s from [::ffff:9.9.9.9]:40004 got paired" % UUID % 2),
        hbbr(45, "Relay of [::ffff:9.9.9.9]:40004 closed: Timeout"),
        hbbr(50, "New relay request %s from [::ffff:2.2.2.2]:40005" % UUID % 3),
        hbbr(60, "Relay authentication failed from [::ffff:3.3.3.3]:40006 - invalid key", "WARN"),
    ]
    lines_hbbs = [
        hbbs(0, "Listening on tcp [::]:21116"),
        hbbs(0, "Start"),
        hbbs(0, "ID is invalid, generating new one", "WARN"),   # hbb_common at start: no problem
        hbbs(2, 'update_pk %s [::ffff:9.9.9.9]:30001 b"uuid-a" b"pk"' % DEVICES[0]),
        hbbs(3, "Peer %s online via tcp from [::ffff:9.9.9.9]:30001" % DEVICES[0]),
        hbbs(1441, "Peer %s offline via tcp from [::ffff:9.9.9.9]:30001 after 1438s" % DEVICES[0]),
        hbbs(1445, "Peer %s online via tcp from [::ffff:9.9.9.9]:30002" % DEVICES[0]),
        hbbs(1500, 'update_pk %s [::ffff:1.1.1.1]:30003 b"uuid-b" b"pk"' % DEVICES[1]),
        hbbs(1501, "Peer %s online via tcp from [::ffff:1.1.1.1]:30003" % DEVICES[1]),
        hbbs(1510, "Peer %s online via tcp from [::ffff:9.9.9.9]:30004" % DEVICES[0]),
        hbbs(1600, "Peer %s online via ws from [::ffff:9.9.9.9]:30005 (replacing [::ffff:9.9.9.9]:30004)" % DEVICES[0]),
        hbbs(1650, "Peer %s online via tcp from 8.8.8.8:30006" % DEVICES[2]),
        hbbs(1660, "Peer %s online via tcp from [::ffff:9.9.9.9]:30007 (replacing 8.8.8.8:30006)" % DEVICES[2]),
        hbbs(1700, "Authentication failed from [::ffff:1.1.1.1]:30008 for peer %s - invalid key" % DEVICES[2], "WARN"),
        hbbs(1800, "Listening on tcp [::]:21116"),
        hbbs(1800, "Start"),
        hbbs(1805, "Peer %s online via tcp from [::ffff:9.9.9.9]:30009" % DEVICES[0]),
    ]
    return lines_hbbr, lines_hbbs


def event(minutes, rid, ip, kind, note=""):
    return (ex.local(T0 + timedelta(minutes=minutes)), rid, ip, kind, note)


class ParseLogs(unittest.TestCase):
    def setUp(self):
        self.data = ex.parse_logs(*logs())

    def test_relay_sessions_and_their_end(self):
        s = self.data["sessions"]
        self.assertEqual(sorted(s), [UUID % 1, UUID % 2, UUID % 3])
        done = s[UUID % 1]
        self.assertEqual(done["start"], T0)
        self.assertEqual(done["end"], T0 + timedelta(minutes=31))
        self.assertEqual(done["req_ip"], "9.9.9.9")
        self.assertEqual(done["peer_ip"], "1.1.1.1")
        self.assertEqual(done["peer_addr"], "1.1.1.1:40002")
        self.assertEqual(s[UUID % 2]["start"], T0 + timedelta(minutes=40))
        self.assertEqual(s[UUID % 2]["end"], T0 + timedelta(minutes=45))
        self.assertNotIn("end", s[UUID % 3])  # nobody came to pair with it
        self.assertNotIn("peer_ip", s[UUID % 3])

    def test_registrations_refused_keys_and_problems(self):
        self.assertEqual([x[1] for x in self.data["regs"]["9.9.9.9"]],
                         [DEVICES[0]] * 5 + [DEVICES[2], DEVICES[0]])
        self.assertEqual(self.data["dev_last"][DEVICES[1]], (T0 + timedelta(minutes=1501), "1.1.1.1"))
        self.assertEqual(self.data["fails"], {("1.1.1.1", DEVICES[2]): 1})
        self.assertEqual(self.data["fail_times"], [T0 + timedelta(minutes=1700)])
        self.assertEqual([m for _, m in self.data["problems"]],
                         ["Relay authentication failed from [::ffff:3.3.3.3]:40006 - invalid key",
                          "Authentication failed from [::ffff:1.1.1.1]:30008 for peer %s - invalid key" % DEVICES[2]])
        self.assertFalse(ex.is_problem("WARN", "ID is invalid, generating new one"))
        self.assertTrue(ex.is_problem("ERROR", "ID is invalid"))

    def test_presence_events(self):
        got = [(e["時間"], e["設備ID"], e["IP"], e["事件"], e["備註"]) for e in self.data["presence"]]
        self.assertEqual(got, [
            event(3, DEVICES[0], "9.9.9.9", ex.EVENT_ON),
            event(1441, DEVICES[0], "9.9.9.9", ex.EVENT_OFF),
            event(1445, DEVICES[0], "9.9.9.9", ex.EVENT_ON),
            event(1501, DEVICES[1], "1.1.1.1", ex.EVENT_ON),
            # the web client took over from the desktop connection of the same device
            event(1600, DEVICES[0], "9.9.9.9", ex.EVENT_ON, ex.NOTE_WEB),
            event(1650, DEVICES[2], "8.8.8.8", ex.EVENT_ON),
            # and 500000003 came back from another address
            event(1660, DEVICES[2], "9.9.9.9", ex.EVENT_ON, ex.NOTE_IP_CHANGE % ("8.8.8.8", "9.9.9.9")),
            # a restarted server never says goodbye for its peers: one event per peer
            event(1800, DEVICES[0], "9.9.9.9", ex.EVENT_OFF, ex.NOTE_RESTART),
            event(1800, DEVICES[1], "1.1.1.1", ex.EVENT_OFF, ex.NOTE_RESTART),
            event(1800, DEVICES[2], "9.9.9.9", ex.EVENT_OFF, ex.NOTE_RESTART),
            event(1805, DEVICES[0], "9.9.9.9", ex.EVENT_ON),
        ])

    def test_line_order_does_not_matter(self):
        # read_logs() sorts the lines; whatever order they arrive in makes no difference
        backwards = [ex.chronological("\n".join(reversed(l))) for l in logs()]
        self.assertEqual(ex.parse_logs(*backwards), self.data)


class Reports(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.base = os.path.join(self.tmp.name, "base")
        os.makedirs(self.base)
        config = os.path.join(self.base, "config.ini")
        with open(config, "w", encoding="utf-8") as f:
            f.write("[paths]\nbase = %s\n[logs]\nbackend = files\nhbbs_log = %s\nhbbr_log = %s\n"
                    "[export]\nkeep_days = 10\n" % (self.base, os.path.join(self.base, "hbbs.log"),
                                                   os.path.join(self.base, "hbbr.log")))
        self.cfg = rdconfig.Config(config, environ={})
        lines = logs()
        for name, text in (("hbbs.log", lines[1]), ("hbbr.log", lines[0])):
            with open(os.path.join(self.base, name), "w", encoding="utf-8") as f:
                f.write("\n".join(text) + "\n")
        # export everything up to two days after the last event
        self.fake_today = ex.local(T0 + timedelta(minutes=1900) + timedelta(days=2))[:10]

    def tearDown(self):
        self.tmp.cleanup()

    def test_refresh_twice_changes_nothing(self):
        rows = ex.refresh(self.cfg)
        self.assertTrue(rows["changed"])
        self.assertEqual(ex.refresh(self.cfg)["changed"], False)
        for name in ("connections.csv", "devices.csv", "presence.csv"):
            self.assertTrue(os.path.exists(os.path.join(self.cfg.reports_dir, name)), name)

    def test_connection_rows(self):
        rows = ex.refresh(self.cfg)
        by_ip = {r["请求方IP"]: r for r in rows["connections"]}
        done, open_ = by_ip["9.9.9.9"], by_ip["1.1.1.1"]
        self.assertEqual(done["配对方ID"], DEVICES[1])
        self.assertEqual(done["状态"], ex.STATUS_DONE)
        self.assertEqual(float(done["时长(分钟)"]), 31.0)
        self.assertEqual(open_["请求方ID"], DEVICES[1])
        self.assertEqual(open_["状态"], ex.STATUS_DONE)
        unpaired = [r for r in rows["connections"] if r["状态"] == ex.STATUS_UNPAIRED]
        self.assertEqual(len(unpaired), 1)
        self.assertEqual(unpaired[0]["配对方ID"], "")
        # newest first
        starts = [r["开始时间"] for r in rows["connections"]]
        self.assertEqual(starts, sorted(starts, reverse=True))

    def test_device_rows(self):
        devices = {r["设备ID"]: r for r in ex.refresh(self.cfg)["devices"]}
        first = devices[DEVICES[0]]
        self.assertEqual(first["用过的IP"], "9.9.9.9")
        self.assertEqual(first["最近上线时间"], ex.local(T0 + timedelta(minutes=1805)))
        self.assertEqual(first["Key验证失败次数"], "0")
        moved = devices[DEVICES[2]]
        self.assertEqual(moved["用过的IP"], "8.8.8.8; 9.9.9.9")
        self.assertEqual(moved["Key验证失败次数"], "1")
        self.assertEqual(moved["最近IP"], "9.9.9.9")

    def test_column_names_are_the_ones_the_old_files_have(self):
        ex.refresh(self.cfg)
        self.assertEqual(ex.CONN_FIELDS, ["会话ID", "请求方IP", "请求方ID", "配对方IP", "配对方ID",
                                          "开始时间", "结束时间", "时长(分钟)", "状态"])
        self.assertEqual(ex.DEV_FIELDS, ["设备ID", "首次注册时间", "最近上线时间", "最近IP",
                                         "用过的IP", "Key验证失败次数"])
        self.assertEqual(ex.PRESENCE_FIELDS, ["時間", "設備ID", "IP", "事件", "備註"])

    def export_all(self):
        rows = ex.refresh(self.cfg)
        days = ex.pending_days(self.cfg, rows, self.fake_today)
        for d in days:
            ex.export_day(self.cfg, d, rows, rows["fail_times"])
        return rows, days

    def test_one_report_per_day(self):
        rows, days = self.export_all()
        # every day from the first event up to the day before "today", gaps included
        self.assertEqual(len(days), (ex.date_of(self.fake_today) - ex.date_of(ex.first_day(rows))).days)
        self.assertEqual(days, ex.exported_days(self.cfg))
        first_day = ex.local(T0)[:10]
        self.assertEqual(days[0], first_day)

        folder = os.path.join(self.cfg.daily_dir, first_day)
        self.assertEqual(sorted(os.listdir(folder)),
                         ["connections.csv", "devices.csv", "presence.csv", "summary.md"])
        conns = list(ex.load_csv(os.path.join(folder, "connections.csv"), "会话ID").values())
        self.assertEqual(sorted(r["会话ID"] for r in conns),
                         sorted(r["会话ID"] for r in rows["connections"] if r["开始时间"][:10] == first_day))
        devices = sorted(r["设备ID"] for r in
                         ex.load_csv(os.path.join(folder, "devices.csv"), "设备ID").values())
        events = ex.load_presence(os.path.join(folder, "presence.csv"))
        self.assertTrue(events)
        self.assertEqual(sorted({e["時間"][:10] for e in events}), [first_day])
        active = {e["設備ID"] for e in events}
        for r in conns:
            active |= {r["请求方ID"], r["配对方ID"]} - {""}
        active |= {r["设备ID"] for r in rows["devices"] if r["首次注册时间"][:10] == first_day}
        self.assertEqual(devices, sorted(active))
        with open(os.path.join(folder, "summary.md"), encoding="utf-8") as f:
            summary = f.read()
        on = sum(1 for e in events if e["事件"] == ex.EVENT_ON)
        off = sum(1 for e in events if e["事件"] == ex.EVENT_OFF)
        fails = sum(1 for t in rows["fail_times"] if ex.local(t)[:10] == first_day)
        self.assertIn("| 中繼會話（當日開始） | %d 次 |" % len(conns), summary)
        self.assertIn("| 當日活躍設備（上線或參與會話） | %d 台 |" % len(devices), summary)
        self.assertIn("| 上線 / 離線事件 | %d / %d 次 |" % (on, off), summary)
        self.assertIn("| Key 驗證失敗 | %d 次 |" % fails, summary)
        # exporting again is a no-op unless forced
        self.assertFalse(ex.export_day(self.cfg, first_day, rows))
        self.assertTrue(ex.export_day(self.cfg, first_day, rows, force=True))
        self.assertEqual(ex.pending_days(self.cfg, rows, self.fake_today), [])

    def test_empty_days_get_an_empty_report(self):
        rows = ex.refresh(self.cfg)
        empty = ex.pending_days(self.cfg, rows, self.fake_today)[-1]
        ex.export_day(self.cfg, empty, rows)
        conns = ex.load_csv(os.path.join(self.cfg.daily_dir, empty, "connections.csv"), "会话ID")
        self.assertEqual(conns, {})
        with open(os.path.join(self.cfg.daily_dir, empty, "summary.md"), encoding="utf-8") as f:
            self.assertIn("| 中繼會話（當日開始） | 0 次 |", f.read())

    def test_old_reports_are_pruned(self):
        rows, days = self.export_all()
        later = ex.local(T0 + timedelta(days=20))[:10]
        self.assertEqual(ex.prune_daily(self.cfg, later), days)
        self.assertEqual(ex.exported_days(self.cfg), [])

    def test_logs_may_be_lost_after_the_first_run(self):
        rows = ex.refresh(self.cfg)
        for name in ("hbbs.log", "hbbr.log"):
            with open(os.path.join(self.base, name), "w", encoding="utf-8") as f:
                f.write("")
        again = ex.refresh(self.cfg)
        self.assertEqual(len(again["connections"]), 3)  # kept from connections.csv
        self.assertEqual(sorted(r["设备ID"] for r in again["devices"]), sorted(DEVICES))
        self.assertEqual(again["devices"][0]["首次注册时间"], rows["devices"][0]["首次注册时间"])

    def test_a_missing_log_is_an_error_and_leaves_the_files_alone(self):
        ex.refresh(self.cfg)
        before = ex.load_all(self.cfg)
        os.remove(os.path.join(self.base, "hbbr.log"))
        with self.assertRaises(RuntimeError):
            ex.refresh(self.cfg)
        self.assertEqual(ex.load_all(self.cfg), before)

    def test_only_one_export_at_a_time(self):
        with ex.Lock(self.cfg.lock_file):
            with self.assertRaises(ex.Busy):
                with ex.Lock(self.cfg.lock_file):
                    pass
        with ex.Lock(self.cfg.lock_file):  # released again
            pass


class Config(unittest.TestCase):
    def test_defaults_need_no_file(self):
        cfg = rdconfig.Config(None, environ={})
        self.assertEqual(cfg.log_backend, "docker")
        self.assertEqual(cfg.docker_cmd, ["docker"])
        self.assertEqual(cfg.hbbs_console, ("127.0.0.1", 21115))
        self.assertEqual(cfg.hbbr_console, ("127.0.0.1", 21117))
        self.assertEqual(cfg.ports, [21115, 21116, 21117, 21118, 21119])
        self.assertEqual(cfg.web_host, "127.0.0.1")
        self.assertEqual(cfg.web_password, "")

    def test_file_and_environment_override(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "kenny.ini")
            with open(path, "w", encoding="utf-8-sig") as f:
                f.write("[paths]\nbase = %s\n[logs]\nbackend = journal\n"
                        "docker = /opt/bin/docker\ndocker_host = unix:///run/x.sock\n"
                        "[server]\nhbbs_console = [::1]:22115\nports = 22115,22116 22117\n"
                        "[web]\nhost = 0.0.0.0\nport = 9999\npassword = from-file\nhttps = yes\n"
                        % os.path.join(tmp, "data"))
            cfg = rdconfig.Config(path, environ={"RDWEB_PASSWORD": "from-env", "RDWEB_PORT": "8888"})
        self.assertEqual(cfg.base, os.path.join(tmp, "data"))
        self.assertEqual(cfg.log_backend, "journal")
        self.assertEqual(cfg.docker_cmd, ["/opt/bin/docker", "-H", "unix:///run/x.sock"])
        self.assertEqual(cfg.hbbs_console, ("::1", 22115))
        self.assertEqual(cfg.ports, [22115, 22116, 22117])
        self.assertEqual(cfg.web_password, "from-env")
        self.assertEqual(cfg.web_port, 8888)
        self.assertEqual(cfg.web_host, "0.0.0.0")
        self.assertTrue(cfg.web_https)

    def test_addresses(self):
        self.assertEqual(rdconfig.parse_addr("", 1), ("127.0.0.1", 1))
        self.assertEqual(rdconfig.parse_addr("localhost", 1), ("localhost", 1))
        self.assertEqual(rdconfig.parse_addr("10.0.0.1:21115", 1), ("10.0.0.1", 21115))
        self.assertEqual(rdconfig.parse_addr("[fe80::1]:21115", 1), ("fe80::1", 21115))


if __name__ == "__main__":
    unittest.main()
