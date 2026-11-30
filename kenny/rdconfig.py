#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Settings shared by the kenny tools (export_logs.py, rdweb.py).

Nothing about a deployment is hard-coded: everything comes from one INI file, which is
kenny/config.ini unless $RDWEB_CONFIG names another one. A setting that is missing there
takes the default listed in DEFAULTS, so a config file only needs the lines it changes.

RDWEB_PASSWORD, RDWEB_HOST, RDWEB_PORT and RDWEB_HTTPS override the [web] section, for
running the dashboard from a container or a unit file without editing the file.
"""
import configparser
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))

# Keys are grouped the way Config exposes them; the comments are the documentation.
DEFAULTS = """
[paths]
; Directory for reports/, device_names.txt and the session key of the dashboard.
; Empty means the directory this file is in.
base =

[logs]
; Where the hbbs/hbbr logs and their service state come from: docker, files or journal.
backend = docker
docker = docker
; Docker daemon to talk to; empty for the default socket. The binary and the daemon
; path are given separately because a dedicated engine has both of its own.
docker_host =
hbbs_container = rustdesk-docker-hbbs-1
hbbr_container = rustdesk-docker-hbbr-1
hbbs_log = /var/log/rustdesk/hbbs.log
hbbr_log = /var/log/rustdesk/hbbr.log
hbbs_unit = rustdesk-hbbs.service
hbbr_unit = rustdesk-hbbr.service

[server]
; Loopback consoles of the two servers (hbbs answers on the NAT test port, hbbr on its
; relay port). They only accept connections from the server itself, so the dashboard has
; to run on the server, or in the same network namespace as the servers.
hbbs_console = 127.0.0.1:21115
hbbr_console = 127.0.0.1:21117
; TCP ports the server has to be listening on.
ports = 21115, 21116, 21117, 21118, 21119
; The rendezvous port. In TCP only mode nothing may listen on it over UDP.
rendezvous_port = 21116
; Address the clients use, shown in the page. Empty hides it.
public_host =

[web]
; The dashboard refuses a non-loopback host while no password is set.
host = 127.0.0.1
port = 21120
password =
; Set when the page is reached through https (a reverse proxy): the session cookie is
; then only sent over https.
https = false
; Seconds between two refreshes of the page.
refresh = 5
; Connections per page; ?limit= goes up to MAX_LIMIT.
page_limit = 20

[export]
; Daily report folders older than this many days are deleted; 0 keeps them all.
keep_days = 0
"""


def parse_addr(text, default_port):
    """'host:port', '[v6host]:port', 'host' or '' -> (host, port)."""
    text = text.strip()
    if not text:
        return ("127.0.0.1", default_port)
    if text.startswith("["):
        host, _, port = text[1:].partition("]")
        return (host, int(port.lstrip(":") or default_port))
    if text.count(":") == 1:
        host, port = text.rsplit(":", 1)
        return (host, int(port))
    return (text, default_port)


def flag(value):
    return str(value).strip().lower() in ("1", "y", "yes", "true", "on")


def split_list(text):
    return [p for p in re.split(r"[,\s]+", text.strip()) if p]


class Config(object):
    def __init__(self, path=None, defaults=DEFAULTS, environ=None):
        environ = os.environ if environ is None else environ
        parser = configparser.ConfigParser(interpolation=None)
        parser.read_string(defaults)
        if path:
            if not os.path.isfile(path):
                raise OSError("config file not found: %s" % path)
            parser.read(path, encoding="utf-8-sig")

        def get(section, key):
            return parser.get(section, key).strip()

        self.path = path
        base = get("paths", "base") or HERE
        self.base = os.path.abspath(base)
        self.reports_dir = os.path.join(self.base, "reports")
        self.daily_dir = os.path.join(self.reports_dir, "daily")
        self.conn_csv = os.path.join(self.reports_dir, "connections.csv")
        self.dev_csv = os.path.join(self.reports_dir, "devices.csv")
        self.presence_csv = os.path.join(self.reports_dir, "presence.csv")
        self.names_file = os.path.join(self.base, "device_names.txt")
        self.secret_key_file = os.path.join(self.base, ".rdweb_secret_key")
        self.lock_file = os.path.join(self.base, ".export.lock")

        self.log_backend = get("logs", "backend").lower()
        if self.log_backend not in ("docker", "files", "journal"):
            raise ValueError("logs.backend must be docker, files or journal, not %r"
                             % self.log_backend)
        self.docker_cmd = get("logs", "docker").split()
        host = get("logs", "docker_host")
        if host:
            self.docker_cmd += ["-H", host]
        self.hbbs_container = get("logs", "hbbs_container")
        self.hbbr_container = get("logs", "hbbr_container")
        self.hbbs_log = get("logs", "hbbs_log")
        self.hbbr_log = get("logs", "hbbr_log")
        self.hbbs_unit = get("logs", "hbbs_unit")
        self.hbbr_unit = get("logs", "hbbr_unit")

        self.hbbs_console = parse_addr(get("server", "hbbs_console"), 21115)
        self.hbbr_console = parse_addr(get("server", "hbbr_console"), 21117)
        self.ports = sorted({int(p) for p in split_list(get("server", "ports"))})
        self.rendezvous_port = int(get("server", "rendezvous_port"))
        self.public_host = get("server", "public_host")

        self.web_host = environ.get("RDWEB_HOST") or get("web", "host")
        self.web_port = int(environ.get("RDWEB_PORT") or get("web", "port"))
        self.web_password = environ.get("RDWEB_PASSWORD", get("web", "password"))
        self.web_https = flag(environ.get("RDWEB_HTTPS") or get("web", "https"))
        self.refresh_seconds = int(get("web", "refresh"))
        self.page_limit = int(get("web", "page_limit"))

        self.keep_days = int(get("export", "keep_days"))
