# 10. 卡關排錯

<a id="sec-10"></a>

## 10.0 症狀 → 排查

| 症狀 | 優先檢查 |
| :--- | :--- |
| Web fuzz 全部 200 | wildcard baseline、size/words/lines、Host header |
| Exploit 沒反應 | version、path、auth、架構、依賴、payload、LHOST |
| 有帳密但不能登入 | domain/local context、服務、FQDN、lockout、hash format |
| Reverse shell 沒回來 | listener、LHOST、出口 port、quoting、command execution |
| 提權工具有 finding | 目前身份、檔案 ACL、執行者、觸發條件 |
| 提權輸出太長 | 先按身份邊界、高權執行、可控內容、credentials/邊界分類 |
| AD 工具失敗 | DNS、時間、hostname、SPN、credential 格式 |
| AD 關係太多 | 收 SharpHound；多主機、多群組或多條 edge 就用 BloodHound 排序 |
| Pivot 後掃不到 | session、route、proxychains、TCP connect、DNS |

### 10.1 失敗後先查什麼

```text
HTTP 200 ≠ exploit 成功
工具有 finding ≠ 前提成立
拿到 hash ≠ 可以登入
SMB 認證成功 ≠ local admin
版本吻合 ≠ PoC 適用
tunnel session 成功 ≠ 目標服務可達
```

先分清失敗的是 authentication、authorization、transport、payload 或 callback。下面四個 gate
處理「沒有路徑」；已有明確症狀則直接跳到 10.3–10.8。

### 10.2 我能做的都做了，還是沒有路徑

先不找新工具，也不要把所有指令重跑。依序通過四個 gate，判斷問題是少枚舉、漏看、
沒有串線索，還是候選路徑的前提根本沒成立。

**A. Coverage gate：攻擊面是否完整？**

- [ ] IP、redirect hostname、TLS certificate SAN、vhost、IPv4/IPv6、Web base path 都對上。
- [ ] 全 TCP 已完成；結果異常稀少時用慢掃復核，並依線索補 UDP。
- [ ] 每個 port 都用實際 protocol 連過，不只看 Nmap banner。
- [ ] Web 不只看首頁：JS、source map、API、parameter、method、nested base、登入後功能、backup、Host/SNI 都已確認。
- [ ] 低權 shell 後查過 localhost/internal-only service、process command line、`/etc/hosts`、route 與第二張網卡。

這一關答不完整，才是「少枚舉」。只回到 [01. 枚舉](01-enumeration.md)補真正缺少的 command card。

**B. Extraction gate：我有沒有從輸出抽出可重用的值？**

- [ ] 每份 scan、share、Web response、檔案與自動化工具輸出，都抽出 hostname、domain、username、credential、絕對路徑、版本、process、ACL、內網 IP。
- [ ] 下載的檔案已查 metadata、old commit、config include、connection string 與 backup，不只保存檔案。
- [ ] linPEAS／WinPEAS／BloodHound finding 已轉成候選，沒有只看顏色、節點或 finding 名稱。

Coverage 完整但這一關答不出來，代表「枚舉了但漏看」。回到既有輸出搜尋與整理，不要先重掃。

**C. Correlation gate：線索是否跨服務回測？**

- [ ] 新 username、password、hash、hostname、domain 已回測 LDAP、SMB、WinRM、RDP、SSH、DB、Web 等合理服務。
- [ ] 認證成功後繼續查 share、role、group、session、file privilege、linked service、local admin 與遠端管理權。
- [ ] Web path、config、process argument、service account 與內網 IP 已和其他服務互相對照。

有值卻沒有形成路徑，通常是「看到線索但沒有串起來」。先做跨服務對照，不需要再跑一個 scanner。

**D. Prerequisite gate：候選路徑的前提是否成立？**

- [ ] 寫清楚目前身份、目標、需要的權限、可控輸入、觸發方式與預期結果。
- [ ] 把候選按「證據完整度、缺少前提、驗證成本」排序，不追最醒目的 finding。
- [ ] PoC 先用最小 probe；失敗時能說明排除的是版本、設定、auth、ACL、payload、callback 或目標狀態。
- [ ] 只有前提高度吻合且服務狀態和一開始不同時才 revert；不用 revert 代替重新判讀。

```text
A 沒過             → 少枚舉
A 過、B 沒過       → 枚舉了但漏看
B 過、C 沒過       → 線索沒有跨服務串接
C 過、D 沒過       → finding 被太早當成攻擊路徑
A–D 都過仍然失敗  → 查 payload、工具相容性、目標狀態，或換下一個假設
```

### 10.3 完全沒入口

- [ ] 是否真的掃完整個 TCP port？重跑 `-p-`，再對開放 port 跑 `-sCV`。
- [ ] 是否看過常見 UDP？尤其 `53`, `69`, `123`, `161`, `500`。
- [ ] 是否只看 CVE，沒有看功能？登入、上傳、匯入、備份、搜尋、留言、檔案讀取都要手動操作。
- [ ] Web 的 Host/base path、JS/API、備份、`.git`、metadata 與預設/重用帳密是否都看過？

### 10.4 有 credential 但進不去

- [ ] 同一組帳密是否測過 SSH/SMB/WinRM/RDP/FTP/DB/Web login？
- [ ] Windows domain/local 格式是否正確？試 `<DOMAIN>\<USER>`、`<USER>@<DOMAIN>`、`.` 本機認證、`--local-auth`。
- [ ] 密碼大小寫與尾端符號是否試過？例如第一個字母大寫、加 `!`、年份變化。
- [ ] 工具協議是否對應服務？`evil-winrm` 需要 5985/5986；RDP 需要 3389；SMB shell 通常需要本機 admin。
- [ ] 是否被鎖定政策限制？AD spray 要慢，先枚舉 password policy。
- [ ] 明文 password 與 NTLM hash 的參數不同；Net-NTLMv2／DCC2 不能直接 PtH。
- [ ] SMB 認證成功只代表 credential 有效；再測 shares、`C$`、WinRM、WMI、RDP。
- [ ] Kerberos 用 hostname/FQDN，先修 DNS 和時間；NTLM 對 IP 較寬鬆。

### 10.5 Reverse shell 沒回來

- [ ] **監聽 IP 是否正確**：在 VPN 環境中，LHOST 必須是 `tun0` 的 IP。
- [ ] **Port 是否被防火牆阻擋**：嘗試使用常用的 Port，如 `80`, `443`, `53`, `21`。
- [ ] **Payload 編碼問題**：嘗試對 Payload 進行 URL 編碼或 Base64 編碼。
- [ ] **權限不足**：某些 Web 路徑無法執行腳本，嘗試換到 `/tmp` 或 `/dev/shm`。
- [ ] **互動式指令**：有些 Shell 需要 `bash -c '...'` 才能正常執行。
- [ ] **目標不能出網**：改用 bind shell、webshell command exec、或從目標能連出的 port。
- [ ] **Shell 太不穩**：先升級 TTY / 換 payload / 寫入檔案再執行，不要所有操作都靠單行 RCE。

### 10.6 Exploit 符合版本但失敗

- [ ] **作業系統架構不符**：x86 的 Exploit 在 x64 系統上可能失敗。
- [ ] **路徑不正確**：確認編譯好的檔案在目標機上的路徑是否有執行權限 (`chmod +x`)。
- [ ] **遺漏依賴項**：某些 Python Exploit 需要特定的 Library。
- [ ] **版本只差一點也可能不能用**：確認 banner、app about page、package version、commit。
- [ ] **Payload 壞掉**：把 exploit 改成 `whoami`/`id`/`ping` 先驗證 command execution。
- [ ] **目標狀態髒掉**：若高度符合攻擊條件但反覆失敗，考慮 revert 或重啟服務。
- [ ] **缺少前置權限**：很多「RCE」其實需要 auth、admin role、CSRF token、可寫路徑或特定設定。

### 10.7 Shell 有了但提權卡住

- [ ] 是否先確認 shell 身分、群組、特權、OS 版本、架構？
- [ ] Windows 是否看過隱藏的 `AppData`、PowerShell history、RDCMan／RDG？
- [ ] Linux 是否看過 `sudo -V`、本地服務、Capabilities、可寫 PATH、NFS、docker/lxd、敏感檔？
- [ ] 自動化工具輸出是否逐項回頭人工驗證？不要只看到紅色就打，也不要忽略 medium/low 線索。
- [ ] 是否重新搜尋本機檔案裡的 creds？低權使用者目錄、web config、DB config、backup、history。
- [ ] 是否把新 creds 回噴所有服務？密碼重用常能直接拿到 admin。
- [ ] Windows 補看 `AppData`、PowerShell history、RDCMan／RDG；Linux 補看 process args、localhost service、JDWP、Docker／LXD group。
- Kernel exploit 留最後，先核對 build、架構、hotfix、PoC 前提和失敗風險。

### 10.8 AD 卡住

- [ ] DNS 是否指向 DC？Kerberos/LDAP 很多問題其實是 DNS。
- [ ] 時間是否同步？Kerberos 對時間敏感。
- [ ] 題目給的帳密是否測過 SMB/LDAP/WinRM/RDP？成功的服務不同，代表不同權限。
- [ ] 是否列出 users、groups、computers、shares、SPN、ACL、sessions？
- [ ] Kerberoasting/AS-REP Roasting 失敗後，是否改看 password reuse、shares、local admin、ACL abuse？
- [ ] 是否把 BloodHound 當作決策工具，而不是最後才開的漂亮圖片？
- [ ] 已有 local admin 時，是否檢查 LSASS/tickets/SAM/LSA secrets 或改用 `secretsdump`？
- [ ] DCSync 失敗時，是否確認真的有複寫 ACL，而不只是「看起來像高權限」？


## Loop

```text
======== OSCP LOOP ========

[0] Scan
TCP full port
→ service/version scan
→ UDP important ports

[1] Every service
What is it?
Version?
Anonymous/default creds?
Can current creds authenticate?
Files/shares/users?
Known exploit?
Misconfiguration?

[2] Web
/
robots.txt
source / JS
vhost
directories/files
login
API
backup/config
upload
LFI/path traversal
CMS/version
default creds
existing creds reuse

[3] Got creds?
DO NOT tunnel vision.

Try them everywhere:
SMB
WinRM
RDP
SSH
Web login
MSSQL
LDAP
Kerberos

Then enumerate EVERYTHING again.

[4] Got shell?
whoami
groups / privileges
users
network
processes
services
files
configs
history
credentials
scheduled tasks
installed software

→ WinPEAS / PowerUp
→ LinPEAS / manual checks

[5] AD creds
Domain
DC
Users
Groups
Computers
Shares
SPNs
ACLs
Sessions
Local admins
Descriptions
SYSVOL
Kerberoast
AS-REP
Credential reuse

New user / new password / new hash?
→ REPEAT AD ENUMERATION

[6] Stuck?
Stop attacking.
Read your output again.

Did I:
- miss a port?
- miss virtual host?
- miss a share?
- miss a file?
- miss username?
- reuse credentials?
- enumerate machine locally?
- enumerate AD again?
- enumerate internal services?
- check the obvious before exotic attacks?

[7] Got flag
IMMEDIATELY:
cat/type flag
IP address
screenshot
submit control panel
write commands/steps
```