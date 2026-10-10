# Notes

實際解題先開 [OSCP Playbook 工作首頁](oscp-playbook.md)。首頁放攻擊流程與紀錄
gate；這一頁只說明章節怎麼分工。

## 查找順序

| 當前狀態 | 先看 | 完成條件／下一站 |
| :--- | :--- | :--- |
| 還沒有明確入口 | [01. 枚舉](01-enumeration.md) | 完成 port、service、Web、share 與檔案基線 |
| 已有可驗證的線索 | [02. 初始存取](02-initial-access.md) | 取得第一個可重現 shell |
| 拿到 password、hash 或 key | [03. 密碼與憑證](03-credentials.md) | 分清 local/domain context 與有效服務 |
| 已有 standalone host shell | [04. 權限提升](04-privilege-escalation.md) | 快速人工 context → 一個 scanner → 分類候選 → 最小驗證 |
| 目標是 domain / DC | [05. Active Directory](05-active-directory.md) | 有效 credential 後收 SharpHound，圖上 edge 再人工驗證 |
| 剛取得 shell 或高權限 | [06. 憑證回收](06-credential-harvesting.md) | 確認來源與 context，再回測服務 |
| 要到直連不到的網段 | [07. Pivot](07-pivoting.md) | session → route → TCP port → service 逐層驗證 |
| 憑證可用於其他主機 | [08. 橫向移動](08-lateral-movement.md) | 新主機重做身份、網路、權限與 loot 基線 |
| 假設太多或一直重試 | [09. 解題策略](09-problem-solving.md) | 寫下 observation、hypothesis、test 與失敗排除項 |
| 有明確錯誤或卡關症狀 | [10. 排錯](10-troubleshooting.md) | 依症狀查前提，不隨機換工具 |

## 編排原則

- 一個主題只有一個主要章節。其他章節只留觸發條件和連結。
- 指令、使用前提、結果判讀與 fallback 都留在對應的 active 章節，讓這套筆記可以獨立使用。
- 同一工具可以在不同情境出現，但不重複教學。例如初始存取只處理 shell delivery，
  憑證回收章才處理 shell 後的 loot 與回測。
- 重編時只移除真正重複的內容，不因為低優先級就刪掉指令或排錯分支。

[11. 延伸閱讀](11-further-reading.md) 只放外部查表，不和技術章重複。
