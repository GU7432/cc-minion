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
  就會終止該指令的整個 process group。若網路無聲無息地斷掉，大約 60 秒後會偵測到。
- **agent 停止時**（Ctrl+C、SIGTERM 或關閉終端機），正在執行的指令也會一併停止。
  （若對 agent 使用 `kill -9`，它就沒有機會終止這些指令。）
- 指令正常結束後留在背景的程式（`foo &`）會繼續執行；自行建立 session 的程式
  （`setsid`、系統服務）也不受影響。
- 不保存任何東西：金鑰只存在 agent 的記憶體中，每次啟動都會產生新的 code，兩端都不寫入檔案。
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
