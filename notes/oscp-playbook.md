# OSCP Playbook

這份 runbook 是給考場查找用的。首頁只放流程與卡關時的導航；
技術細節拆到各章，依線索跳轉。

## 工作首頁：先建立攻擊面，再補完整性

### 一頁心法

```text
🔎 枚舉 → 🧠 假設 → 🧪 最小驗證
       → ✅ 成功：shell / 提權 / 憑證
       → ❌ 失敗：記錄原因、排除路徑、換假設
```

- 每台機器只維護：攻擊面、credentials、已試／已排除、下一個 command。
- 不要因為看到 CVE 就跳過功能、設定檔與憑證重用。
- 拿到 shell 後先確認身份，再做本機提權與憑證回收。

### 核心 SOP：先枚舉完，再解題

```text
第一輪：完整 TCP/UDP 基線 + 每個服務快看 + Web/SMB/檔案/憑證整理
第二輪：把線索轉成假設，依可信度與成本排序
第三輪：一次只驗證一條攻擊鏈，成功才深入，失敗就記錄並切換
```

- 「枚舉完」代表第一輪攻擊面已經完成。每個字典和漏洞不需要一次掃到底。
- 只有低成本、低破壞、能快速確認的 quick win 可以提前驗證，例如 anonymous share、預設帳密、明顯 config。
- 其他線索先記進待辦，不要中斷枚舉主線。

### 閱讀順序

1. [1. 枚舉](01-enumeration.md#sec-1) → [2. 初始存取](02-initial-access.md#sec-2)
2. shell → [4. 提權](04-privilege-escalation.md#sec-4) → [6. 憑證回收](06-credential-harvesting.md#sec-6)
3. AD 看 [5](05-active-directory.md#sec-5)，內網看 [7](07-pivoting.md#sec-7)，卡住看 [10](10-troubleshooting.md#sec-10)

### 每台機器紀錄卡

```text
Target:
OS / role / hostname:
Open ports / services / versions:
Interesting URLs / files / shares:
Credentials: username / password / hash / source / context / result
Cross-service clues: hostname / username / path / credential / internal IP
Enumeration gaps:
Ranked hypotheses:
Current hypothesis / evidence / missing prerequisite:
Next exact command / expected success / failure rules out:
Initial access path:
Privilege escalation path:
```

每次離開一台機器前，把 `Next exact command` 寫到能直接複製執行的程度。
這比記「繼續枚舉」有用。
沒有候選路徑時，不要再加一個沒有證據的 CVE；回到 `Enumeration gaps`，
逐項檢查 IP/hostname、TCP/UDP、Web base/vhost/API、share/file、credential context 與內網 route。

### 反兔子洞

- 先完成 port、服務、Web、share、檔案與 credentials 基線，再投入大量時間處理單一 exploit。
- 20–30 分鐘沒有新證據：寫下前提、已驗證、失敗原因，換路徑。
- 同一 exploit 失敗兩次：檢查版本、權限、路徑、payload、LHOST。
- 工具輸出先當線索。200 OK、紅色 finding 和看似高版本都要手動驗證。
- 每 20 分鐘回看全 port、UDP、loot 與 credentials。

## Chapters

- [01. Enumeration](01-enumeration.md)
- [02. Initial Access](02-initial-access.md)
- [03. Credentials](03-credentials.md)
- [04. Privilege Escalation](04-privilege-escalation.md)
- [05. Active Directory](05-active-directory.md)
- [06. Credential Harvesting](06-credential-harvesting.md)
- [07. Pivoting](07-pivoting.md)
- [08. Lateral Movement](08-lateral-movement.md)
- [09. Problem Solving](09-problem-solving.md)
- [10. Troubleshooting](10-troubleshooting.md)
- [Further Reading](11-further-reading.md)
