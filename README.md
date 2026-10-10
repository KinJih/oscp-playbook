# OSCP Playbook

個人的 OSCP 學習與考場準備資料，包含：

- `notes/`：複習筆記、技術卡與考場 runbook
- `checklists/`：OSCP Lab flag 與進度清單
- `scripts/`：偵察與 payload 輔助腳本

建議閱讀順序：

1. [OSCP Playbook 工作首頁](notes/oscp-playbook.md)：實際解題流程與章節導航。
2. [Notes 索引](notes/README.md)：章節分工與查找順序。
3. [OSCP Lab Flag Checklist](checklists/oscp-lab-flag-checklist.md)：記錄 Lab flag 狀態。

## 使用方式

腳本產生的掃描結果、報告與證據請輸出到 repository 外部的目錄，不要提交到 Git。

主要入口：

```bash
./scripts/nmap-enum.sh <target-ip> <output-dir>
python3 scripts/pwsh-revshell.py --lhost <LHOST> --lport <LPORT>
```

僅在獲得明確授權的環境中使用這些腳本。
