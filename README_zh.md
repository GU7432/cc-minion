# cc-minion

[English](README.md) | 繁體中文

讓 Claude 臨時在伺服器上執行指令（包括以 root 身分）：一個小型靜態執行檔、免安裝、
沒有常駐程式、不保存任何東西、全程加密。

```
 Claude 執行的機器                          伺服器（臨時）
┌─────────────────────────┐               ┌────────────────────────┐
│ minion exec HOST -- cmd │── 加密 TCP ──►│ minion agent（root）    │
└─────────────────────────┘               └────────────────────────┘
```

伺服器上的 `minion agent` 開著才能用，關掉就結束。Claude 的機器必須能連到伺服器的一個
TCP 埠（預設 8443；請在伺服器的防火牆開放，最好只允許你的位址）。Claude 的機器不必開放任何埠。

## 使用方式

```sh
# 在伺服器上（先把執行檔複製過去）：會印出 access code
sudo ./minion agent

# 在 Claude 執行的機器上執行，或直接把這一行貼給 Claude
MINION_CODE=mc3_… minion exec 203.0.113.5 -- systemctl status nginx
```

如果不想讓 code 出現在 Claude 的對話中，請在啟動 Claude 前先設定：

```sh
read -rs MINION_CODE && export MINION_CODE     # 貼上 code 後按 Enter
claude                                         # 再告訴它：「用 `minion exec 203.0.113.5 -- …`」
```

其他範例（已設定 `MINION_CODE`）：

```sh
cat app.conf | minion exec 203.0.113.5 --stdin -- 'cat > /etc/app.conf'
minion exec -t 0 203.0.113.5 -- apt-get -y upgrade     # 不限時間；Claude 可以放在
                                                       # 背景 shell 執行
```

- 每個 agent 都有自己的 code；有多台伺服器時，請在每個指令前各自指定 `MINION_CODE`。
- 使用其他埠：`agent --listen 0.0.0.0:9000`，再執行 `minion exec HOST:9000 -- …`。
- `exec` 會串流輸出，並以遠端的結束碼結束（逾時為 124，被訊號 N 終止為 128+N，
  minion 自身錯誤為 255）。預設逾時 600 秒（`-t 0` 表示不設限）。
- 可以同時執行多個指令，每個指令各用一條連線。

## 觀看執行中的指令、長時間的指令

agent 執行的每個指令都是一個有編號的 job。指令執行期間與結束後 30 分鐘內，agent 會在
記憶體中保留它最後 1 MiB 的輸出。

```sh
minion watch 203.0.113.5            # 給人看，開在另一個終端機：即時顯示每個指令和它的
                                    # 輸出，每行標上 [JOB]；Ctrl+C 結束
minion watch 203.0.113.5 3          # 只看 job 3，直到它結束（以它的結束碼結束）
minion ps 203.0.113.5               # 列出 job、狀態與最後一行輸出

# 給 Claude（或任何 AI agent）：啟動後立即返回，之後再回來查看
minion exec --detach 203.0.113.5 -- apt-get -y upgrade    # 印出 job 編號，例如 3
minion logs 203.0.113.5 3 --wait 60  # 最多等 60 秒讓它結束，再印出目前為止的輸出；
                                     # 最後一行說明狀態與下一次用的 --since
minion logs 203.0.113.5 3 --since 48213 --wait 60          # 只取新的輸出
minion kill 203.0.113.5 3
```

- 很多程式（Python、大多數 C 程式）在輸出不是終端機時會整塊緩衝，結束前什麼都看不到。
  `exec --tty` 讓指令的 stdout 接到一個終端機，它們就會逐行輸出；stderr 仍分開。同時會
  設定 `TERM=dumb` 和 `PAGER=cat`，避免顏色碼與分頁程式。Windows agent 尚不支援。
- detached 的指令會執行到結束、逾時（`-t`，預設 600 秒）或被 `kill` 為止，不受 `exec`
  停止影響；不能搭配 `--stdin`。
- `watch`、`logs`、`ps` 和 `exec` 一樣需要 access code，而且只會讀取。

## 作為 MCP 工具

`minion mcp` 是一個 [MCP](https://modelcontextprotocol.io)（Model Context Protocol）server：
Claude Code、Antigravity（agy）等 AI 工具可以藉此取得 `minion_exec`、`minion_logs`、
`minion_ps`、`minion_kill` 這幾個工具，不必經過 shell 就能使用。

### 運作原理

```
 你的機器                                                       伺服器
┌────────────────────────────────────────────────┐            ┌──────────────┐
│ Claude Code / agy                              │            │              │
│   │ ① stdin/stdout 管線：JSON-RPC，            │            │              │
│   │   一行一則訊息                             │ ② 加密 TCP │              │
│   ▼                                            │            │              │
│ minion mcp（由 AI 工具啟動）───────────────────┼───────────►│ minion agent │
└────────────────────────────────────────────────┘ 每次呼叫   └──────────────┘
                                                   一條連線
```

- **不需要自己啟動 `minion mcp`。** AI 工具啟動時會把它當成子行程執行（它不聽任何網路埠），
  AI 工具關閉它的 stdin 時它就會結束。需要一直開著的只有伺服器上的 `minion agent`。
- ① AI 工具先送 `initialize`（server 回傳給模型看的使用說明）、`tools/list`（四個工具和
  它們的參數），之後每使用一次就送一則 `tools/call`，例如
  `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"minion_exec","arguments":{"command":"uptime"}}}`，
  回覆中以文字帶回結果。
- ② 每次呼叫都像 `minion exec` 一樣連到 agent，使用的是 `minion mcp` 啟動時環境中的
  `MINION_CODE`。
- `minion_exec` 會以 detached job 啟動指令，最多等待 `wait_secs`（60 秒）。更久的指令會
  繼續執行，結果會說明是哪個 job，以及下次傳給 `minion_logs` 的 `since`，所以每次呼叫都不會
  撞到工具的時間上限。有 `stdin`（例如寫檔）時，則會等到指令結束。
- 輸出是純文字（去除顏色碼與進度條重繪），每次最多 32 KiB，並說明如何讀取其餘部分。
  人也可以用 `minion watch` 同時觀看這些 job。

### 設定

先把 `minion` 放進 `PATH`，例如 `cp target/release/minion ~/.local/bin/`。`--host` 指定
呼叫沒有指名時使用的 agent。

**Claude Code**（只需一次；加 `-s user` 則在所有目錄都能用，而不只是目前這個）：

```sh
claude mcp add minion -- minion mcp --host 203.0.113.5
```

之後每次使用時（Claude Code 會把自己的環境變數傳給 server）：

```sh
read -rs MINION_CODE && export MINION_CODE        # 貼上 agent 的 code
claude                                             # 用 /mcp 確認 minion 為 connected
```

**Antigravity（agy）**：在 Agent 面板的「…」→ MCP Servers → Manage MCP Servers →
View raw config（通常是 `~/.gemini/antigravity/mcp_config.json`）加入：

```json
{
  "mcpServers": {
    "minion": {
      "command": "/home/you/.local/bin/minion",
      "args": ["mcp", "--host", "203.0.113.5"]
    }
  }
}
```

從桌面圖示啟動的 agy 看不到在終端機 export 的 `MINION_CODE`：請從那個終端機啟動它
（`agy`），或在這一項加上 `"env": {"MINION_CODE": "mc3_…"}`。

其他 MCP client 填入相同的指令與參數即可。

- `minion mcp` 在啟動時讀取 code：agent 重新啟動（code 改變）後，請 export 新的 code 並重新
  啟動 AI 工具。
- 寫在設定檔中的 code（`"env"`，或 `claude mcp add -e`）會被存在那個檔案裡；agent 停止後就
  失效，但在那之前請像保管密碼一樣保管這個檔案。

## Windows 伺服器

agent 也能在 Windows 上執行（`minion.exe`）。若需要系統管理員權限，請從提升權限的終端機
（「以系統管理員身分執行」）啟動：

```powershell
.\minion.exe agent
New-NetFirewallRule -DisplayName minion -Direction Inbound -Protocol TCP -LocalPort 8443 -RemoteAddress 你的IP -Action Allow
```

- 指令由 Windows PowerShell（`powershell.exe`）執行，而不是 `/bin/sh`；請告訴 Claude 這台
  伺服器是 Windows。輸出為 UTF-8。結束碼是最後一個失敗程式的結束碼；PowerShell 指令失敗時為 1；
  或是 `exit N` 指定的值。
- 使用 `--stdin` 時，資料在 `$input` 中，例如 `--stdin -- '$input | Set-Content C:\app.conf'`。
- 指令和它啟動的所有程式都在同一個 job object 中；指令被停止時（立即終止：Windows 沒有
  可用的 SIGTERM）、agent 停止時，甚至 agent 異常結束時，都會整個被終止。
- 關閉 agent 的視窗就會停止 agent。

## 停止時會發生什麼事

- **每個指令使用獨立的連線。** `minion exec` 一停止（Ctrl+C、被終止或網路中斷），agent
  就會終止該指令的整個 process group（以 `--detach` 啟動的除外）。若網路無聲無息地斷掉，
  大約 60 秒後會偵測到。`minion kill` 可以停止任何 job。
- **agent 停止時**（Ctrl+C、SIGTERM 或關閉終端機），正在執行的指令也會一併停止。
  （若對 agent 使用 `kill -9`，它就沒有機會終止這些指令。）
- 指令正常結束後留在背景的程式（`foo &`）會繼續執行；自行建立 session 的程式
  （`setsid`、系統服務）也不受影響。
- 不保存任何東西：金鑰和 job 的輸出只存在 agent 的記憶體中，每次啟動都會產生新的 code，兩端都不寫入檔案。
  agent 會把 code 印到 stderr：若重新導向到檔案，檔案裡就會有這組 code。

## 安全性

使用 Noise `NKpsk0_25519_ChaChaPoly_BLAKE2s`
（X25519、ChaCha20-Poly1305、BLAKE2s，與 WireGuard 相同的基礎元件）：

- access code 內含 agent 的公鑰，因此 `exec` 只會跟這個 agent 通訊；也內含一把 256 位元
  隨機金鑰（PSK）：對方若沒有這把金鑰，agent 不會回應，直接中斷連線。
- 重送錄下的握手訊息沒有用：指令本身必須以該次連線的新金鑰加密，這些金鑰也提供前向保密。
- 每則訊息都經過驗證並帶有序號：被竄改、重送、調換順序或遺失的資料都會讓連線中斷。
  指令的 stdin 只有在收到經過驗證的結束訊號時才會送出 EOF；若連線先中斷，指令會被終止。
- 未驗證的連線最多 64 個，每個最多 10 秒。握手訊息最大 1 KiB，其他訊息最大 1 MiB。
  大量連線可能讓你連不上，但無法藉此執行任何指令；若有這個顧慮，請限制只有你的位址能連到該埠。

任何持有 code 又連得到該埠的人，都能以執行 agent 的使用者身分（通常是 root）執行指令：
在 agent 停止之前，code 應該像密碼一樣保管。

## 建置

```sh
cargo build --release --target x86_64-unknown-linux-musl     # 靜態連結，可在任何 x86_64 Linux 執行
cargo build --release --target aarch64-unknown-linux-musl    # 靜態連結，ARM64
```
純 Rust：只需要 `rustup target add …-musl`。輸出位置：`target/<target>/release/minion`。

Windows 版可在 Linux 上交叉編譯（需要 mingw-w64，例如 `pacman -S mingw-w64-gcc` 或
`apt install gcc-mingw-w64-x86-64`，以及 `rustup target add x86_64-pc-windows-gnu`）：

```sh
cargo build --release --target x86_64-pc-windows-gnu         # target/…/release/minion.exe
```
