# cc-minion

[English](README.md) | 繁體中文

讓 Claude 在臨時設定的伺服器上執行指令（包括以 root 身分）：一個小型靜態執行檔、免安裝、
不保存任何東西、全程加密。

```
 Claude 執行的機器                                  伺服器（臨時）
┌───────────────────────────┐                     ┌────────────────────────┐
│ minion master（常駐）      │◄──── 加密 TCP ──────│ minion agent（root）    │
│   ▲ 私有 unix socket       │   由 agent 主動連入   └────────────────────────┘
│ minion CLI / minion mcp   │
└───────────────────────────┘
```

伺服器只需要主動向外連線，所以不必開放任何埠，也不必設定 SSH。
master 必須讓伺服器連得到（公開 IP 或同一個內網），並開放一個 TCP 埠。

## 使用方式

```sh
# 在 Claude 執行的機器上（保持執行，例如放在 tmux 裡）
minion master --public-addr 203.0.113.5:8443

# 每台伺服器各執行一次：印出要在那台伺服器上執行的指令
minion join web1

# 在伺服器上（先把執行檔複製過去）
echo 'mj2_…' | sudo ./minion agent -

# 接著
minion hosts
minion exec web1 -- systemctl status nginx
cat app.conf | minion exec web1 --stdin -- 'cat > /etc/app.conf'
claude mcp add -s user minion -- /path/to/minion mcp      # 給 Claude Code 使用
```

- `master --listen` 預設為 `0.0.0.0:8443`。`--public-addr` 是伺服器要連的位址；
  也可以在個別伺服器上指定：`minion join web1 --addr HOST:PORT`。
- 用管線把 join code 傳給 agent，它就不會出現在伺服器的 `ps` 中
  （只執行 `sudo ./minion agent` 也會提示你貼上）。
- `exec` 會串流輸出，並以遠端的結束碼結束（逾時為 124，被訊號 N 終止為 128+N，
  minion 自身錯誤為 255）。預設逾時 600 秒（`-t 0` 表示不設限）。按 Ctrl+C 會終止遠端指令的
  整個 process group。

## 不保存任何東西

- master 啟動時產生金鑰，連同它發出的所有 join code 只存在記憶體中。
  **重啟 master 後，所有 join code 都會失效**；使用舊 join code 的 agent 會顯示清楚的訊息並結束。
- agent 不寫入任何檔案。它會為背景工作建立一個私有（0700）暫存目錄（`$MINION_TMP`），
  停止時（Ctrl+C 或 SIGTERM）一併刪除。
- 連線中斷時，只要 master 還在執行，agent 會自動重新連線。

## 加密

agent 與 master 之間使用 Noise `NKpsk2_25519_ChaChaPoly_BLAKE2s`
（X25519、ChaCha20-Poly1305、BLAKE2s，與 WireGuard 相同的基礎元件）：

- join code 內含 master 的公鑰：agent 只會跟這個 master 通訊。
- join code 也內含一把專屬於該伺服器的 256 位元隨機金鑰（PSK）；能完成握手，就證明 agent
  持有這個 join code。每個伺服器名稱各有自己的 join code。
- 每次連線都使用新的臨時金鑰（前向保密）；PSK 讓錄下的流量即使在 X25519 日後被破解時仍然安全。
- 每則訊息都經過驗證並帶有序號：被竄改、重送、調換順序或遺失的資料都會讓連線中斷。
  指令的 stdin 只有在收到經過驗證的結束訊號時才會送出 EOF；若連線先中斷，指令會被終止。
- 在 master 那台機器上，CLI 與 MCP 透過位於 0700 目錄中的 unix socket 與常駐程式溝通
  （`$XDG_RUNTIME_DIR/minion/` 或 `/tmp/minion-<uid>/`；可用 `MINION_SOCKET` 指定；
  路徑長度須小於 108 個字元）。

防止濫用的限制：每個來源位址最多 8 個未驗證連線（全部最多 256 個），握手須在 10 秒內完成，
每個封包最大 4 MiB，每個 agent 同時最多 256 個指令。agent 回報的文字在顯示或交給 Claude 前，
會先移除控制字元。

能使用 master 的人（也就是你在那台機器上的帳號）可以在所有已連線的伺服器上執行 root 指令。
在 master 重啟之前，join code 應該像密碼一樣保管。

## Claude Code 工具（`minion mcp`）

| 工具 | 功能 |
|------|------|
| `list_hosts` | 已連線的伺服器：OS、架構、uid |
| `exec` | 執行 shell 指令；回傳結束碼與 stdout/stderr（輸出過長時保留前 8 KB 與後 24 KB） |
| `read_file` | 讀取文字檔並附行號，`offset` / `limit` |
| `write_file` | 先寫入暫存檔再建立／覆寫；既有檔案保留原擁有者與權限；可選 `mode`、`make_dirs` |
| `edit_file` | 精確字串取代（除非指定 `replace_all`，否則必須唯一） |
| `job_start` / `job_status` / `job_list` / `job_kill` | 背景指令，可在呼叫結束後持續執行 |

## 建置

```sh
cargo build --release --target x86_64-unknown-linux-musl     # 靜態連結，可在任何 x86_64 Linux 執行
cargo build --release --target aarch64-unknown-linux-musl    # 靜態連結，ARM64
```
純 Rust：只需要 `rustup target add …-musl`。輸出位置：`target/<target>/release/minion`。
