# kenny：RustDesk Mega 的管理界面与日报

三个脚本，只依赖 Python 3 标准库和 Flask（只有管理界面需要 Flask）：

用离线安装包（`deploy/build-offline-bundle.sh`）安装服务器时，这些会自动装到
`/opt/rustdesk-docker/kenny/`，并设好 `rustdesk-kenny.service` 与 `rustdesk-export.timer`；
主机没有 Flask 时使用包里附的纯 Python 副本（`/opt/rustdesk-docker/vendor/`）。下面是手动安装的方式。

| 文件 | 作用 |
| --- | --- |
| `rdweb.py` | 管理界面：看服务器现在的状态、在线设备、中继连接、上下线记录，并能生成日报 |
| `export_logs.py` | 读 hbbs/hbbr 日志，维护三个累计 CSV，并且**每天输出一份**日报 |
| `rdconfig.py` | 共用的配置：所有路径、容器名、端口都来自 `config.ini`，不再写死在代码里 |

```sh
cp config.ini.example config.ini      # 按服务器实际情况修改
python3 rdweb.py --hash-password      # 生成管理界面密码的哈希，填进 [web] password
python3 rdweb.py                      # 默认只监听 127.0.0.1:21120
python3 export_logs.py                # 手动跑一次：合并日志，并补齐所有还没生成的日报
python3 -m unittest discover -s tests # 自测，不需要服务器
```

## 数据从哪里来

- **现在的状态**：hbbs、hbbr 的本机控制台（`peers`、`status`、`usage` 指令），以及
  `/proc/net/tcp|udp`。所以脚本必须能连到 `127.0.0.1:21115` 和 `127.0.0.1:21117`：
  要么跑在服务器上，要么和 hbbs/hbbr 在同一个网络命名空间里。
- **在线**：Mega 版 hbbs 每 15 秒向已注册的 TCP/WebSocket 连接发一次心跳，设备应答就算在线，
  断开或 30 秒不应答就算离线，并写一行日志（`Peer <id> online via tcp|ws from <ip>` /
  `Peer <id> offline ...`）。因此不再需要 `tcpdump` 抓 UDP 心跳，也不再需要 root。
- **历史**：日志 → `reports/connections.csv`（每个中继会话一行）、`devices.csv`（每台设备一行）、
  `presence.csv`（每次上下线一行）。按会话 ID / 设备 ID / 事件合并，可以反复运行；容器重建、
  日志清空后已有的行不会丢。

日志的来源在 `[logs] backend` 里选：`docker`（`docker logs`，需要 docker 套接字）、
`files`（`hbbs_log`/`hbbr_log` 两个文件）、`journal`（`journalctl -u <unit>`）。

## 每天一份日报

`export_logs.py` 每次运行都会把日志合并进累计 CSV，然后给**每一个还没有日报的日子**各写一份
（通常是昨天）。每天的日报是一个目录：

```
reports/daily/2026-11-29/
  summary.md        当天概览：会话数、时长、活跃设备、上下线次数、Key 验证失败
  connections.csv   当天开始的中继会话
  devices.csv       当天活跃的设备
  presence.csv      当天的上下线事件
```

定时运行（二选一）：

```sh
# systemd
cp systemd/rustdesk-export.* /etc/systemd/system/ && systemctl enable --now rustdesk-export.timer
# 或 cron，每天 00:05
5 0 * * * /usr/bin/python3 /opt/rustdesk-docker/kenny/export_logs.py
```

机器关机错过的日子会在下次运行时一并补上（`Persistent=true`，脚本本身也会补齐）。
手动命令：`--today` 导出今天，`--date 2026-11-29` 导出指定的一天，`--force` 覆盖已有日报，
`--refresh-only` 只合并日志。管理界面的「報表」页签也能直接生成某一天的日报。
`[export] keep_days` 可以限制保留天数（0 为永久）。

## 管理界面

五个页签：**總覽**（两个服务的状态、版本、Only TCP、每个端口是否在监听、UDP 21116 是否*没有*在监听、
负载、最近的警告）、**設備**、**連接**、**上線記錄**、**報表**。

- 设备名保存在 `device_names.txt`（`<设备ID> <名字>` 一行一个，可以手改）。
- 设了密码（`[web] password`）才允许监听非本机地址；没设密码时只监听 127.0.0.1。
  经反向代理用 https 访问时把 `https = true`，会话 Cookie 就只走 https。
- 页面每 `refresh` 秒刷新一次；标签页在后台或对话框打开时暂停刷新。

## 从旧版迁移

- `connections.csv`、`devices.csv` 的列名和格式不变，旧的 `reports/` 目录原样可用；
  `presence.csv` 的列也不变，只是事件改由服务端日志产生。
- 旧版写死的 `/opt/rustdesk-docker`、docker 路径、容器名现在都在 `config.ini` 里。
- 旧版靠抓 UDP 心跳判断在线，Mega 版没有 UDP，必须用这里的控制台方式。
