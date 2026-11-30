# Mega 版

Mega 版在开源 RustDesk Server（hbbs / hbbr）的基础上做了四件事：

1. **Only TCP**：默认不再使用任何 UDP，客户端全部通过 TCP（或 WebSocket）注册、保活和接收消息。
2. **网页版**：浏览器客户端需要的两个 WebSocket 端口与反向代理配置。
3. **`kenny/` 管理界面**：看服务器当前状态、在线设备、中继连接、上下线记录。
4. **`kenny/` 日报**：每天输出一份（`reports/daily/<日期>/`）。

## 1. Only TCP

`TCP_ONLY=Y` 是默认值。hbbs 不再绑定 UDP 端口，也不再做 UDP 自检；客户端在一条到
hbbs:21116 的 TCP（或 21118 的 WebSocket）连接上完成注册，服务端每 15 秒发一次心跳，
设备应答即为在线，断开或 30 秒不应答即为离线，并写入日志
（`Peer <id> online|offline via tcp|ws from <ip>`）。TCP 模式下默认**一律走中继**
（`ALWAYS_USE_RELAY=Y`），同一内网的两台设备也经中继，因此所有连接都会出现在管理界面里；
需要让它们直连时显式设置 `ALWAYS_USE_RELAY=N`。

**客户端必须设置 `disable-udp=Y`**（1.2.7 及以上版本都支持），建议同时设
`allow-always-relay=Y`。没有设置的客户端仍在发 UDP 心跳，会一直显示「未就绪」。

要恢复 UDP：`TCP_ONLY=N`。

| 端口 | 协议 | 用途 | 对外开放 |
| --- | --- | --- | --- |
| 21115 | TCP | NAT 类型测试、hbbs 管理控制台（仅本机） | 是 |
| 21116 | TCP | ID 注册、连接协调 | 是 |
| 21117 | TCP | 中继 | 是 |
| 21118 | TCP | 网页版 WebSocket（hbbs） | **否**，只给反向代理 |
| 21119 | TCP | 网页版 WebSocket（hbbr） | **否**，只给反向代理 |
| 80 / 443 | TCP | 网页版页面与 `/ws/id`、`/ws/relay` | 是 |
| 21120 | TCP | kenny 管理界面 | 建议仅本机或内网 |

没有任何 UDP 端口。21118/21119 上 hbbs/hbbr 只采信来自 `TRUSTED_PROXIES`（默认只有本机）的
`X-Real-IP`，其他来源的连接按真实来源地址计。

hbbs、hbbr 的本机控制台（`printf 'status' | nc -q1 127.0.0.1 21115`）新增
`peers` 和 `status` 两个指令，输出在线设备和服务器状态，详见
[environment-variables.md](environment-variables.md#runtime-console)。

## 2. 部署

### 离线一键安装包（推荐）

`deploy/build-offline-bundle.sh` 在有网络的机器上产出一个压缩包（约 180 MB）：两种架构
（x86_64、arm64）的服务器镜像、Docker 引擎静态版与 compose 插件、kenny，以及 Flask 的纯 Python
副本。**服务器不需要联网。**

```sh
# 有网络的机器上（需要 Rust + cargo-zigbuild + zig 做交叉编译；不需要 Docker）
deploy/build-offline-bundle.sh                 # -> dist/rustdesk-mega-<版本>-offline.tar.gz

# 上传到服务器后
tar xzf rustdesk-mega-*-offline.tar.gz && cd rustdesk-mega-*-offline
sudo ./install.sh                              # 就这一步；要指定中继地址：--relay rd.example.com
```

`install.sh` 做的事：在 `/opt/rustdesk-runtime` 装一个**专用** Docker 引擎（systemd 单元
`rustdesk-engine`；只用 host 网络，不建 bridge、不改主机的 iptables 与转发），载入镜像并以
`rd compose` 在 host 网络启动 hbbs、hbbr（`/opt/rustdesk-docker`），再装好管理界面
（`rustdesk-kenny.service`，端口 21120）与每日报表（`rustdesk-export.timer`）。
重复执行即升级，密钥、数据库、报表与设置都保留；`sudo ./install.sh --uninstall` 解除安装。
主机上已有 Docker 在跑时改用它（`--docker system`）。完整说明见包内的 `README.md`。

如果 root 文件系统本身是 overlayfs（LXC／OpenVZ 一类的 VPS），Docker 无法再叠一层 overlay，
安装脚本会自动改用 `vfs` 存储驱动（较慢、占较多磁盘，但到处能跑）。

### 已有 Docker 与网络的服务器

`deploy/build-image.sh` 用官方 Rust 镜像编译并打成上游的 s6 镜像，`deploy/docker-compose.yml`
是对应的 compose 文件（含给网页版用的 Caddy）。这条路需要在能拉取 Docker Hub 镜像的机器上构建，
不如离线包通用，留作另一种选择。

不用 Docker 时，二进制可以直接运行，环境变量（`TCP_ONLY`、`ALWAYS_USE_RELAY`、`TRUSTED_PROXIES` 等）见
[environment-variables.md](environment-variables.md)；`kenny/systemd/` 里有报表定时器和管理界面的服务单元。

## 3. 网页版

服务端这部分已经完成并验证：浏览器客户端给定 `rd.example.com` 作为 ID 服务器时，会连接
`wss://rd.example.com/ws/id`（hbbs）和 `wss://rd.example.com/ws/relay`（hbbr）。
`deploy/web/Caddyfile` 托管页面文件（`web/root/`）并把这两个路径转到 21118/21119，
同时把真实客户端地址写进 `X-Real-IP`。公网域名由 Caddy 自动申请证书；只在内部网络解析的域名
在站点块里加 `tls internal`；只用 http 时把 `DOMAIN` 设成 `:80`。

**浏览器客户端本身不在这个仓库里**，需要说明：

- RustDesk 开源客户端仓库从 1.2.7 起已经不包含网页版工程（`flutter/web/` 只存在于 1.2.3 及更早版本），
  各版本的 release 里也没有 `rustdesk-web` 资产；官方可直接部署的网页客户端是 Pro 功能。
- 可行的来源：RustDesk Pro 的网页客户端（指向本服务器即可，协议相同）；或自行从 1.2.3 的旧源码构建
  （上游标注为预览版、功能不完整）。把得到的网页文件放进 `deploy/web/root/`。
客户端怎么连（据客户端源码 `check_ws`，未在浏览器里实测）：

- ID 服务器填**不带端口**的域名（`rd.example.com`）时，它才走 `/ws/id`、`/ws/relay`；填 IP 或带端口的地址时会去连
  21118/21119，那是只允许代理访问的端口。
- 用 `wss` 还是 `ws` 取决于客户端的「API 服务器」设置：以 `https` 开头才用 `wss`，否则用 `ws`。https 页面打不开 `ws://`，
  所以要么页面也走 http（`DOMAIN=:80`），要么把 API 服务器填成 `https://rd.example.com`。

## 4. kenny：管理界面与日报

见 [kenny/README.md](../kenny/README.md)。Compose 里的 `kenny` 服务是管理界面（`http://服务器:21120`，
默认只发布在服务器的 127.0.0.1 上，需要密码才对外开放），`export` 服务每小时合并一次日志，
过了零点的那一次写出前一天的日报。

## 部署后检查

```sh
printf 'status' | nc -q1 127.0.0.1 21115    # edition=mega、udp_enabled=0、always_use_relay=1
printf 'peers'  | nc -q1 127.0.0.1 21115    # 在线设备
ss -lun | grep 21116                        # 没有输出：UDP 没有在监听
```

再打开管理界面的「總覽」：两个服务執行中、每个 TCP 端口「監聽中」、UDP 21116「未監聽（正確）」。
最后在一台设了 `disable-udp=Y` 的客户端上确认状态为「就绪」，并从另一台连一次。

## 验证情况

已在本机验证：Rust 单元测试（含 TCP/WebSocket 注册、心跳、投递、强制中继、同 ID 重连、
`X-Real-IP` 的信任范围）；用真实的 hbbs/hbbr 做的端到端检查（TCP 中继、WebSocket 中继、经 Caddy 的
`/ws/id` 与 `/ws/relay`，两个进程的 UDP 套接字数为 0）；kenny 的 Python 单元测试，以及管理界面在
浏览器里的实际操作；Linux amd64 与 arm64 的静态二进制各自在容器里跑过同样的端到端检查。

离线安装包：`install.sh` 在带 systemd 的 Linux 容器里从零安装、就地升级、解除安装、带参数重装都
实际跑过，专用引擎的 overlay2 与 vfs 两种存储路径都走过，装好后对实例做了同样的端到端检查。
amd64 版的安装包也在 x86 容器里走过（引擎由脚本安装、因该模拟环境里 systemd 无法派生进程而手动
启动，其后的载入镜像、compose 启动、检查都由脚本完成），装好后同样通过了端到端检查。
在真实服务器上（非容器）的 systemd 行为，例如开机自启，还没有验证。

未验证：`deploy/build-image.sh` 与 `deploy/docker-compose.yml` 整套（本机无法拉取 Docker Hub 镜像）。
