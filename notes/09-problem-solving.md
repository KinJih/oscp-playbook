# 9. 通用解題策略

<a id="sec-9"></a>

## 9.0 Observation → Hypothesis → Test

```text
Observation：80 是 IIS/ASPX，頁面有登入和錯誤訊息
Implication：可能有 Windows/MSSQL、帳密驗證或輸入處理問題
Hypothesis：登入後的匯入功能可能讀檔或執行命令
Next test：檢查 request、role、匯入格式與錯誤差異
Success：得到 file read、credential 或 command output
Failure：排除該功能，不等於排除整台主機
```

```text
策略：要取得什麼？credential、file read、command、local admin
技術：靠什麼前提？reuse、LFI、writable service、ACL abuse
工具：如何驗證？curl、Burp、icacls、PowerView、Impacket
```

工具失敗時先判斷是哪一層失敗。`psexec` 失敗可能只是 service creation 被擋，不代表
credential 或「遠端執行」這個策略都錯。

## 9.1 最短路徑優先

```text
backup/.git → config/credentials → login → shell
metadata → username → password reuse → remote service
Web function → minimal command/file read → shell
low-priv shell → config/permission/service → root/Admin
AD user → shares/roasting/ACL → lateral movement → DC
```

完成第一輪枚舉後，整理 loot、依證據與成本排序，一次只驗證一條鏈。拿 shell 後重做本機
枚舉；每個新 credential 都回測合理服務。時間節奏與紀錄欄位集中在 `oscp-playbook.md`。
