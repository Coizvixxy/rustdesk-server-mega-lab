# RustDesk Mega 離線安裝包

一個壓縮包，裝好 RustDesk Mega（Only TCP 版的 ID 伺服器 hbbs 與中繼伺服器 hbbr）、
專用的 Docker 引擎、以及 kenny 管理介面與每日報表。**伺服器不需要連網。**

## 需求

- Linux，x86_64（amd64）或 arm64（aarch64），使用 systemd，以 root 執行。
- 約 1 GB 磁碟空間。
- python3：管理介面與報表需要；沒有的話只裝伺服器本體（Flask 不必另裝，包裡有）。

## 安裝

```sh
tar xzf rustdesk-mega-*-offline.tar.gz
cd rustdesk-mega-*-offline
sudo ./install.sh
```

就這樣。腳本不問問題，全程離線；可用的選項：

| 選項 | 說明 |
| --- | --- |
| `--relay 主機[:port]` | 交給客戶端的中繼位址；預設自動偵測本机位址，port 預設 21117 |
| `--dir 目錄` | 安裝目錄，預設 `/opt/rustdesk-docker` |
| `--docker bundled\|system\|auto` | `bundled`：一定安裝包裡的專用引擎；`system`：用主機上已在跑的 Docker；預設 `auto`（已有專用引擎就沿用，否則用系統 Docker，再不然裝專用引擎） |
| `--no-dashboard` | 不裝管理介面與報表 |
| `--uninstall` | 停止並移除（保留 `/opt/rustdesk-docker` 與 `/opt/rustdesk-runtime` 內的資料） |

重複執行就是升級：金鑰、資料庫、報表與設定都保留。

## 裝了什麼

| 項目 | 位置 |
| --- | --- |
| 伺服器設定與資料（金鑰 `data/id_ed25519.pub`、資料庫） | `/opt/rustdesk-docker/`（`docker-compose.yml`、`.env`、`data/`） |
| 專用 Docker 引擎（不影響主機原有的 Docker 與防火牆） | `/opt/rustdesk-runtime/`，systemd 單元 `rustdesk-engine.service`，socket `unix:///run/rustdesk-engine.sock` |
| 容器 `rustdesk-docker-hbbs-1`、`rustdesk-docker-hbbr-1` | host 網路，開機自動啟動 |
| 管理介面 <http://127.0.0.1:21120>（預設只限本機） | `rustdesk-kenny.service`，程式在 `/opt/rustdesk-docker/kenny/` |
| 每日報表（00:05 寫前一天的） | `rustdesk-export.timer`，輸出在 `/opt/rustdesk-docker/reports/` |
| `rd` 指令 | `/usr/local/bin/rd`：這套 Docker 的 `docker`，含 `rd compose` |

### 連接埠

| 埠 | 用途 | 防火牆 |
| --- | --- | --- |
| 21115 / TCP | NAT 類型測試；管理控制台（只應本機） | 對客戶端開放 |
| 21116 / TCP | ID 註冊、連線協調 | 對客戶端開放 |
| 21117 / TCP | 中繼 | 對客戶端開放 |
| 21118、21119 / TCP | 網頁版用的 WebSocket | 只給反向代理（Caddy） |
| 21120 / TCP | 管理介面 | 只給管理員 |

**沒有任何 UDP 埠。** 21118/21119 只接受來自指定代理位址的 `X-Real-IP`（預設只有本機，見 `.env` 可加的 `TRUSTED_PROXIES`）。

## 客戶端設定（重要）

ID 伺服器填本機位址，中繼伺服器 `位址:21117`，Key 填安裝結束時印出的 `id_ed25519.pub` 內容，並在**進階設定**加入：

```
disable-udp=Y
allow-always-relay=Y
```

沒有 `disable-udp=Y` 的客戶端會一直顯示「未就緒」。RustDesk 1.2.7 以上的版本都支援。

## 日常操作

```sh
rd compose ps                     # 兩個容器的狀態（在 /opt/rustdesk-docker 下執行）
rd compose logs -f hbbs           # 日誌
rd compose up -d                  # 改了 .env 或 docker-compose.yml 之後套用
printf 'status\n' | nc -q1 127.0.0.1 21115   # hbbs 狀態（peers 指令列出在線設備）
systemctl status rustdesk-engine rustdesk-kenny rustdesk-export.timer
journalctl -u rustdesk-engine -e
```

- 管理介面：`ssh -L 21120:127.0.0.1:21120 伺服器` 後開 <http://127.0.0.1:21120>；
  要開放給內網，先在 `kenny/config.ini` 設密碼（`python3 kenny/rdweb.py --hash-password`），
  `host = 0.0.0.0`，再 `systemctl restart rustdesk-kenny`。
- 報表：`reports/daily/<日期>/`（`summary.md` 與三個 CSV）；手動跑 `python3 kenny/export_logs.py`。
- 換中繼位址：改 `.env` 的 `RELAY`，`rd compose up -d`。

## 解除安裝

```sh
sudo ./install.sh --uninstall    # 容器、服務、rd 指令
rm -rf /opt/rustdesk-docker /opt/rustdesk-runtime   # 連資料一起刪（金鑰會遺失）
```

## 疑難排解

- **`the Docker engine did not come up`**：`journalctl -u rustdesk-engine -e`。多半是核心太舊
  （需要 3.10 以上）或 cgroup 被關閉。
- **管理介面沒有啟動**：`journalctl -u rustdesk-kenny -e`；常見是 python3 太舊（需要 3.8 以上）。
- **客戶端顯示「未就緒」**：先確認客戶端設了 `disable-udp=Y`，再用
  `rd compose ps` 與管理介面的「總覽」確認三個埠都在監聽。

## 元件與授權

見 [THIRD-PARTY.md](THIRD-PARTY.md)。伺服器本體依 AGPL-3.0 授權，原始碼在
`https://github.com/rustdesk/rustdesk-server` 的基礎上加上本安裝包所附的 Mega 修改。
