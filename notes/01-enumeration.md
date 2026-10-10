# 1. 枚舉：先完成攻擊面基線

<a id="sec-1"></a>

## 1.0 枚舉完成條件

進入 exploit 前，至少完成：

- [ ] 全 TCP port 與有線索的 UDP port。
- [ ] 每個開放服務的版本、功能、登入面與匿名/可寫狀態。
- [ ] Web 首頁、原始碼、JS、常見路徑、參數、登入、上傳與備份檔。
- [ ] Hostname 與 IP 加入 `/etc/hosts` 後，重新確認 Web/vhost 內容。
- [ ] SMB/NFS/FTP/SNMP 的可讀內容與檔案回收。
- [ ] `username`、`password`、`hash`、`hostname`、`domain`、內網 IP 已整理。
- [ ] 每個可疑檔案都已經做過 metadata、secret search，並回測它指向的服務。
- [ ] 已把不同服務的 hostname、username、path、credential 串在一起，不是各寫各的。
- [ ] 每個服務都有「已排除」或「下一個假設」，沒有只記 `open port`。

> 快速命中可以先驗證，但要回到這個順序補完完整攻擊面。

## 1.1 兩階段掃描：先 port，再服務

```bash
# 快速看常見 TCP port
nmap -Pn -T4 -F <IP> -oN scans/fast.txt

# 找完整 TCP port，避免漏掉非標準服務
sudo nmap -Pn -p- --min-rate 1000 --max-retries 2 -oA scans/allports <IP>

# 對已知 port 做版本與 default script 枚舉
sudo nmap -Pn -sCV -p <PORTS> -oA scans/services <IP>

# UDP 很慢，先看常見 port。有線索再擴大
sudo nmap -Pn -sU --top-ports 20 --version-intensity 0 -oA scans/udp <IP>
```

`--min-rate` 是加速參數，不是完整性保證。結果異常稀少、VPN 掉包或攻擊面卡住時，
用較慢掃描復核：

```bash
sudo nmap -Pn -p- --max-retries 4 --scan-delay 10ms -oA scans/allports-slow <IP>
```

可直接從 `.nmap` 整理 port 清單：

```bash
ports=$(awk -F/ '/^[0-9]+\/tcp[[:space:]]+open/{print $1}' scans/allports.nmap | paste -sd,)
printf '%s\n' "$ports"
sudo nmap -Pn -sCV -p "$ports" -oA scans/services <IP>
```

把 port 轉成假設，不要只抄 banner：

```text
80/443 Web     → 技術棧、CMS/framework、登入、上傳、備份、參數
445/SMB        → anonymous、share、帳號、可寫路徑、主機資訊
161/SNMP       → community、process args、users、route、extend
22/SSH         → 已知帳密、私鑰、密碼重用
3389/RDP       → 已知 Windows 帳密、RDCMan/其他 loot
5985/WinRM     → 已知 Windows 帳密或 hash
```

## 1.2 依服務做第一輪檢查

| 服務 | 先找的關鍵線索 | 第一個指令 / 工具 |
| :--- | :--- | :--- |
| FTP | anonymous、banner、可讀/可寫目錄、Web root 對應 | `ftp anonymous@<IP>` |
| SSH | banner、username、private key、帳密重用 | `ssh -v <USER>@<IP>` |
| SMTP | hostname/domain、`VRFY`/`EXPN`、username | `nc -nv <IP> 25` |
| DNS | domain、hostname、zone transfer、子網域 | `dig axfr @<IP> <DOMAIN>` |
| RPC/SMB | hostname/domain、shares、users/groups、password policy、signing | `nxc smb <IP> -u '' -p '' --shares` |
| NFS/Rsync | export/module、UID/GID、SSH key、Web/config/backup | `showmount -e <IP>`、`rsync rsync://<IP>/` |
| SNMP | community、process args、users、route、`extend` | `snmp-check <IP> -c <COMMUNITY>` |
| LDAP/AD | naming context、domain/DC、anonymous bind、users/SPN | `ldapsearch -x -H ldap://<IP> -s base` |
| Web | Host/base path、技術棧、JS/API、login/upload/parameter/backup | `curl -i`、`whatweb`、`feroxbuster` |
| MySQL/PostgreSQL/MSSQL | authentication mode、DB name、users、file/command privilege | 原生 client / `impacket-mssqlclient` |
| Redis | 是否無密碼、bind/protected mode、key 內容 | `redis-cli -h <IP> INFO` |
| RDP | hostname/domain、NLA、已知 Windows credential | `nmap -p3389 --script rdp-ntlm-info <IP>` |
| WinRM | HTTP/HTTPS listener、已知 Windows credential/hash | `nxc winrm <IP> -u <USER> -p '<PASS>'` |

這一輪的目標是取得「能與其他服務關聯的值」，不是把每個工具都跑一遍。最常改變
攻擊路徑的是 hostname、domain、username、絕對路徑、軟體版本、credential 和內網 IP。

### SMTP、DNS、LDAP 快速卡

```bash
# SMTP：取 banner/hostname；已知 username 才送 VRFY
printf 'VRFY <USER>\r\nQUIT\r\n' | nc -nv <IP> 25

# DNS：先查常見 record，再測 zone transfer
dig @<IP> <DOMAIN> A
dig @<IP> <DOMAIN> NS
dig @<IP> <DOMAIN> MX
dig axfr @<IP> <DOMAIN>

# LDAP：先讀 RootDSE 找 naming context，允許 anonymous bind 才展開查詢
ldapsearch -x -H ldap://<IP> -s base namingContexts defaultNamingContext dnsHostName
ldapsearch -x -H ldap://<IP> -b '<BASE_DN>' '(objectClass=person)' sAMAccountName
```

`VRFY` 失敗不能排除 username；LDAP RootDSE 可讀也不代表 directory 內容允許 anonymous
search。先保留 domain/hostname，再用已知 credential 回測。

### MySQL / MariaDB：SSL 憑證錯誤

```bash
# MySQL 8.x：停用 TLS/SSL
mysql -h <IP> -u <USER> -p --ssl-mode=DISABLED

# 舊版 MySQL 或 MariaDB client：相容寫法
mysql -h <IP> -u <USER> -p --skip-ssl
mariadb -h <IP> -u <USER> -p --skip-ssl
```

### SMB / NetBIOS

```bash
# 測試 null session，並列出 shares、users、groups 與 password policy
nxc smb <IP> -u '' -p '' --shares
nxc smb <IP> -u '' -p '' --users
nxc smb <IP> -u '' -p '' --groups
nxc smb <IP> -u '' -p '' --pass-pol

# 測試 null session，成功後再做 RPC 枚舉
rpcclient -N -U '' <IP>

# 匿名下載 share 內的所有檔案
smbclient //<IP>/<SHARE> -N -c 'prompt OFF; recurse ON; mget *'

```

SMB 下載的檔案、share 名稱與主機名稱都回收到 loot。找到帳密後回測 SMB、WinRM、RDP、Web 與 DB。SMB authentication 本身不代表有遠端 shell。

### NFS、Rsync、RPC

```bash
# NFS：列 export 後掛載。檢查 UID/GID、home、Web root、backup 與 SSH key
showmount -e <IP>
sudo mount -t nfs -o ro,nolock <IP>:/<EXPORT> /mnt/nfs
find /mnt/nfs -maxdepth 3 -type f -ls

# Rsync：先列 module，再遞迴指定 module
rsync rsync://<IP>/
rsync -av --list-only rsync://<IP>/<MODULE>/
rsync -av rsync://<IP>/<MODULE>/ loot/rsync/

# TCP/UDP 111：看 RPC program 與實際 port，再回到對應服務
rpcinfo -p <IP>
nmap -Pn -sV -p111 --script rpcinfo <IP>
```

NFS 看到 `no_root_squash` 才測 root-owned file/SUID 路徑；先對照 export options、UID/GID 與實際
可寫性。Rsync module 可列出不代表可上傳，先把可讀內容當作 share 分析。

### Database、Redis 與其他高價值 service

```bash
# MySQL / MariaDB
mysql -h <IP> -u <USER> -p

# PostgreSQL
psql -h <IP> -U <USER> -d <DATABASE>

# MSSQL：先取 instance 資訊，有 credential 再登入
nmap -Pn -p1433 --script ms-sql-info,ms-sql-ntlm-info <IP>
impacket-mssqlclient '<DOMAIN>/<USER>:<PASS>@<IP>' -windows-auth

# Redis：先看設定與 key，不要一開始就改 dir/dbfilename
redis-cli -h <IP> INFO
redis-cli -h <IP> CONFIG GET '*'
redis-cli -h <IP> --scan

# RDP / VNC：無 credential 時只取主機資訊與 protocol，不盲猜密碼
nmap -Pn -p3389 --script rdp-enum-encryption,rdp-ntlm-info <IP>
nmap -Pn -sV -p5900-5910 --script vnc-info <IP>

# Telnet 或未知文字協定：先看 banner/help/error 差異
nc -nv <IP> <PORT>
```

DB 登入後先問三件事：現在是誰、能讀哪些 database/schema、有沒有檔案或命令執行權限。
找到帳密或 hostname 先回測其他服務，不因為已經進 DB 就只留在 DB 內。

### 卡住才跑的第二輪 service enumeration

第一輪沒有可用線索時，對「確認開放的 port」補跑對應 NSE，不對所有 port
無差別跑全部 script：

```bash
# FTP / SSH / SMTP / DNS
nmap -Pn -sV -p21 --script 'ftp-anon,ftp-syst' <IP>
nmap -Pn -sV -p22 --script 'ssh-hostkey,ssh-auth-methods,ssh2-enum-algos' <IP>
nmap -Pn -sV -p25,465,587 --script 'smtp-commands,smtp-enum-users,smtp-ntlm-info' <IP>
nmap -Pn -sV -p53 --script 'dns-nsid,dns-recursion,dns-zone-transfer' <IP>

# RPC / SMB / NFS
nmap -Pn -sV -p111 --script 'rpcinfo,nfs-showmount,nfs-ls,nfs-statfs' <IP>
nmap -Pn -sV -p139,445 --script 'smb-protocols,smb2-security-mode,smb2-time,smb2-capabilities,smb-enum-shares,smb-enum-users' <IP>

# LDAP / Kerberos / RDP
nmap -Pn -sV -p88 --script krb5-enum-users --script-args 'krb5-enum-users.realm=<DOMAIN>,userdb=users.txt' <IP>
nmap -Pn -sV -p389,636,3268,3269 --script 'ldap-rootdse,ldap-search,ssl-cert' <IP>
nmap -Pn -sV -p3389 --script 'rdp-enum-encryption,rdp-ntlm-info' <IP>

# HTTP(S)：先用實際 Host/base path，不只掃 IP 首頁
nmap -Pn -sV -p<WEB_PORTS> --script 'http-title,http-headers,http-methods,http-enum,ssl-cert' <IP>
```

NSE 回報 `ERROR`/`false` 時看 script 前提，不直接把服務標成無法枚舉。特別是 LDAP、SMB、
HTTP 與 Kerberos，anonymous 失敗後還要在取得 credential/domain/hostname 時回來重跑。

### Web / CMS / framework 分支

Web 框架枚舉：

```text
技術棧/版本 → 首頁、headers、原始碼、JS → 目錄/API/vhost
→ CMS/framework branch → login/upload/backup/parameter testing
```

看到 Apache、IIS、PHP、ASP.NET、Tomcat、Joomla、Drupal、WordPress 或其他 framework 時，先確認版本與實際 base path，再進入 [02. 初始存取](02-initial-access.md#sec-2) 的 Web 流程。WordPress 先看 users、plugins、themes、`wp-config.php` 與 plugin 版本。一般目錄爆破不能取代這些檢查。

```bash
# 識別技術棧與首頁 response
whatweb http://<IP>
curl -i http://<IP>/

# 常見設定錯誤與過時元件 quick pass
nikto -h http://<IP>

# 先用小而準的字典，再依技術棧補副檔名
feroxbuster -u http://<IP>/ -w /usr/share/seclists/Discovery/Web-Content/raft-small-directories.txt -x php,txt,bak,old,zip

# WordPress：確認 base path 後再枚舉 user/plugin
wpscan --url http://<IP>/<BASE> -e u,vp

# 其他 CMS 只在技術棧確認後使用
droopescan scan drupal -u http://<IP>/<BASE>

# 從頁面、JS 與連結找 hidden route/API
gospider -s http://<IP> -c 10 -d 1
```

掃描器命中先當候選。回到 request、版本、權限與功能確認，也檢查 `.git`、`.env`、`backup.*`、`wp-config.php`、`Web.config`、DB dump 等敏感檔。

### Web 卡住時的視角切換

最常見的漏洞不是字典太小，是掃錯 Host、base path、protocol 或只看首頁。

```bash
# 每個 Web port 都測 HTTP 與 HTTPS，並保留 redirect/certificate 出現的 hostname
curl -i http://<IP>:<PORT>/
curl -sk -i https://<IP>:<PORT>/
openssl s_client -connect <IP>:<PORT> -servername <HOSTNAME> </dev/null 2>/dev/null |
  openssl x509 -noout -subject -issuer -ext subjectAltName

# 同一 IP 用已知 hostname 回測，不等 DNS 自動生效
curl -i -H 'Host: <HOSTNAME>' http://<IP>:<PORT>/
curl -sk -i --resolve '<HOSTNAME>:<PORT>:<IP>' https://<HOSTNAME>:<PORT>/

# 首頁之外：robots、sitemap、常見 well-known 與 HTTP methods
curl -i http://<HOST>/robots.txt
curl -i http://<HOST>/sitemap.xml
curl -i http://<HOST>/.well-known/
curl -i -X OPTIONS http://<HOST>/<PATH>

# 從 HTML/JavaScript 找 route、API、parameter、source map 和另一個 hostname
curl -s http://<HOST>/ | grep -Eoi "(src|href)=[^ >]+"
curl -s http://<HOST>/<APP.JS> |
  grep -Eo "(/api/[^\"' ]+|https?://[^\"' ]+|[A-Za-z0-9._-]+\.map)"
curl -i http://<HOST>/<APP.JS>.map

# 已知一個有參數頁面時，再枚舉參數名，不對空首頁盲猜
arjun -u 'http://<HOST>/<PATH>' -m GET
arjun -u 'http://<HOST>/<PATH>' -m POST
```

找到一個目錄後，把它當成新 base 重跑一次；找到 API 後改用 endpoint/parameter 字典；
找到 hostname 後重做 vhost 與 TLS SNI。`403` 先查是 authentication、IP/Host 限制、目錄權限
或只是 listing 被禁止，不要一開始就亂加 bypass header。

<a id="web-wordlist"></a>

### Web wordlist 使用順序

不同目標使用不同字典。先小而準，再依結果放大。API、vhost 與參數需要各自的字典，不能只用 directory list。

| 情境 | 建議字典 |
| :--- | :--- |
| 快速 baseline | `common.txt` 或 `raft-small-directories.txt` |
| 目錄 deep pass | `raft-medium-directories.txt` |
| 檔名、endpoint、功能字 | `raft-small-words.txt`；需要放大再換 `raft-medium-words.txt` |
| API endpoint | `/usr/share/seclists/Discovery/Web-Content/api/api-endpoints.txt` |
| URL/POST 參數名稱 | `/usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt` |
| vhost/subdomain | `subdomains-top1million-5000.txt`；有命中再放大 |

```bash
# 第一輪：一般目錄與常見副檔名
feroxbuster -u http://<IP>/ -w /usr/share/seclists/Discovery/Web-Content/common.txt -x php,txt,html,bak,old,zip

# 第二輪：目錄與檔名分開放大
feroxbuster -u http://<IP>/ -w /usr/share/seclists/Discovery/Web-Content/raft-medium-directories.txt
ffuf -u http://<IP>/<BASE>/FUZZ -w /usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt

# API endpoint 與參數 fuzzing
ffuf -u http://<IP>/<BASE>/FUZZ -w /usr/share/seclists/Discovery/Web-Content/api/api-endpoints.txt
ffuf -u 'http://<IP>/index.php?FUZZ=value' -w /usr/share/seclists/Discovery/Web-Content/burp-parameter-names.txt

# Host header vhost fuzzing。先建立不存在 vhost 的 size baseline
ffuf -u http://<IP>/ -H 'Host: FUZZ.<DOMAIN>' -w /usr/share/seclists/Discovery/DNS/subdomains-top1million-5000.txt -fs <BASELINE_SIZE>
```

字典完整路徑都在 `/usr/share/seclists/Discovery/`。先小後大；CMS 確認後改用對應 scanner，
不要用大型通用字典代替 plugin/theme 枚舉。

### 檔案與 metadata

看到檔案時固定做：下載 → metadata → secrets → 回測服務。姓名、email、作者、hostname、domain 都放進 username/target 清單。

```bash
# 讀取作者與建立者
exiftool <FILE> | grep -iE 'Author|Creator|Producer'

# 搜尋常見 secrets
grep -RniE 'pass|pwd|secret|token|key|user|login' <DIR>
```

## 1.3 把線索串成攻擊路徑

這一步是枚舉的核心。單一 finding 常常不能直接利用；實際入口通常是兩到三個
普通線索的交集。

```text
SNMP process args 找到 /opt/app/config.yml
  → NFS/SMB/Web backup 讀到該檔案
  → 取得 DB/SSH credential
  → 回測 SSH、Web login、DB 與 SMB

Web certificate/redirect 找到 app.internal.local
  → /etc/hosts + vhost fuzz
  → hidden admin/API 路徑
  → login/upload/parameter 最小驗證

Metadata/SMB 找到 username
  → 加入 users.txt
  → 少量預設密碼、已知密碼重用、SSH key owner
  → 成功後重做身份與本機枚舉
```

每取得一個新值，都回跑對應的 loop：

| 新線索 | 立即回測 |
| :--- | :--- |
| Hostname / domain / certificate name | `/etc/hosts`、DNS、HTTP Host/vhost、Kerberos FQDN |
| Username / email / author | SMB/RPC/LDAP 是否存在、SSH/RDP/Web login、password spray 清單 |
| Password | SSH、SMB、WinRM、RDP、FTP、Web、DB；local/domain context 分開 |
| Hash | 先辨識類型；NTLM 才能依前提 PtH，Net-NTLMv2/DCC2 只離線破解 |
| 絕對路徑 | LFI、SMB/NFS/FTP、Web static path、service/task/config ACL |
| 內網 IP / route | 先記錄；取得 pivot 後回到服務基線，不盲掃整個網段 |
| Product/version/plugin | 確認實際功能、auth/role/config 前提，再找 PoC |

候選路徑用同一張卡排序，不靠當下感覺選 exploit：

```text
Hypothesis:
Evidence for:
Missing prerequisite:
One exact next command:
Expected success signal:
If failed, what is ruled out:
Cost / risk / time:
```

排序時優先選「證據多、缺少前提少、驗證快、可回復」的路徑：

1. 已知 credential/private key 對已開放服務的直接驗證。
2. Anonymous/readable share、backup、config、source 與 history。
3. 功能與參數可觀察的 LFI、upload、SQLi、command injection。
4. Exact product/version，且 auth、role、path 與必要設定都符合的 public exploit。
5. 只有版本相似、沒有功能證據的 CVE，或需要大量猜測的路徑。

若所有候選都只有一條薄弱證據，就回到 1.0 找枚舉缺口，不要把更多時間投入
同一個 PoC。

## 1.4 SNMP 枚舉：只在 UDP 161 開放或有線索時進入

SNMP 放在服務枚舉之後。它只有在 UDP 161 開放或出現相關線索時才進入，不列為每台主機的第一個動作。

```text
UDP 161 open
  → 找 community
  → snmp-check 快看
  → snmpwalk ... .1 走完整 tree
  → grep secrets / command / args / route
  → 特查 Net-SNMP extend
  → 回收帳密、hostname、內網 IP 並回測服務
```

`snmp-check` 是可讀性好的 quick pass，不能取代完整 walk。指定 `.1` 才有機會走到 enterprise/vendor subtree。MIB 只在 Kali 端翻譯名稱，不會讓目標多出資料。

```bash
# 找 community string
onesixtyone -c /usr/share/wordlists/metasploit/snmp_default_pass.txt <IP>

# 快速查看
snmp-check <IP> -c <COMMUNITY>

# v1/v2c 依目標支援情況測試完整 tree
snmpwalk -v1 -c <COMMUNITY> <IP> .1 | tee loot/snmp-v1.txt
snmpwalk -v2c -c <COMMUNITY> <IP> .1 | tee loot/snmp-v2c.txt

# 搜尋帳密、命令列與路由線索
grep -iE 'pass|pwd|secret|token|user|login|command|args|extend|route|software' loot/snmp-*.txt

# Net-SNMP extend。必要時用 numeric OID fallback
snmpwalk -v1 -c <COMMUNITY> <IP> NET-SNMP-EXTEND-MIB::nsExtendObjects
snmpwalk -v1 -c <COMMUNITY> -On <IP> .1.3.6.1.4.1.8072.1.3.2
```

`nsExtendObjects` 是 Net-SNMP 的 extension subtree。管理員可以在 `snmpd.conf`
用以下格式登記一個 extension：

```text
extend NAME PROGRAM ARGUMENTS

nsExtendToken       extension 名稱
nsExtendCommand     實際執行檔
nsExtendArgs        命令列參數
nsExtendOutput...   執行結果
```

因此不要只看 `nsExtendOutput` 有沒有輸出。`Command` 和 `Args` 也可能透露
script 路徑、帳號、密碼或內網主機。若密碼被寫在 `ARGUMENTS`，read-only
community 也可能讀到。收到的路徑先回頭檢查 NFS、SMB 或 Web 是否能讀取；
收到的 credential 則回到第 3 章分開 local/domain context 驗證。

## 1.5 Windows 內網 fallback：沒有 Nmap 時

已在內網 Windows 主機、不能下載工具時，才用 PowerShell 測試少量高價值 port。這是 fallback，不要和第一輪 Nmap 混在一起。

```powershell
# 測試單一 TCP port
Test-NetConnection -ComputerName <IP> -Port <PORT>

# 測試常見 Windows 服務
80,443,445,3389,5985 | ForEach-Object {
    Test-NetConnection <IP> -Port $_ -InformationLevel Quiet
}
```

## 1.6 Nmap 變體：只在情境需要時切換

這些是特殊情境 command，主流程仍以 1.1 的兩階段掃描為準。

```bash
# subnet 內只找存活主機，不掃 port
nmap -sn <SUBNET>/24

# 經由 SOCKS/Proxychains 時使用 TCP connect。SYN scan 無法通過 SOCKS
proxychains nmap -sT -Pn -p 22,80,443,445 <IP>

# 對已知服務做精準 NSE
nmap -p 80 --script http-enum <IP>
nmap -p 445 --script smb-os-discovery <IP>
```

`-A`、`--script vuln` 與 `http-brute` 不列為第一輪預設。版本、功能、目標範圍與 lockout 風險明確後，再針對單一服務使用。任何結果都回到「服務 → 假設 → 最小驗證 → loot」流程。
