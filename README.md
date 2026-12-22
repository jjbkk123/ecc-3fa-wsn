# ECC 三因子認證與金鑰協商協定之實作、驗證與安全強化

> 高等密碼學 期末專題（類型：Implementation Result + Security Enhancement）
>
>展示影片：`https://youtu.be/fdp1j6-fTKM`

## 1. 研究目的

無線感測網路（WSN）中，使用者要透過閘道器（GWN）存取感測節點的資料，因此需要一個同時完成**三方相互認證**與 **session key 協商**、又不會讓資源有限的感測器負擔太重的協定。本專題：

1. 以 Python 完整實作 Huang（2024）提出的 ECC 三因子（密碼 + 智慧卡 + 生物特徵）認證與金鑰協商協定的所有階段；
2. 以自動化測試驗證協定的正確性，並模擬 20 種以上的攻擊；
3. 記錄論文中無法直接實作的不一致之處，並找出三個安全或功能問題（F1–F3），提出並實作修正版（E1–E4）；
4. 量測運算與通訊成本，和論文的 Table 4–7 比較。

## 2. 參考論文

W. Huang, "ECC-based three-factor authentication and key agreement scheme for wireless sensor networks," *Scientific Reports*, vol. 14, Art. no. 1787, 2024. DOI: [10.1038/s41598-024-52134-z](https://doi.org/10.1038/s41598-024-52134-z)（SCIE，Open Access，CC BY 4.0）

## 3. 系統架構

```
         (1) M1 = {Ru, D2, D3, TIDi, T1}            (2) M2 = {Ru, Rg, D4..D7, T2}
 User Ui ───────────────────────────────▶  GWN  ───────────────────────────────▶ Sensor Sj
 + 智慧卡   ◀───────────────────────────────       ◀───────────────────────────────
 + 生物特徵 (4) M4 = {Rs, ei′, D10..D14, T4}         (3) M3 = {Rs, D9, D10, T3}

 SKu = h(SIDj‖rg‖ru·Rs‖Cu‖Cs‖TIDi′)  =  SKs = h(SIDj‖rg‖rs·Ru‖Cu‖Cs‖TIDi′)
```

| 階段 | 內容 | 對應程式 |
|---|---|---|
| 系統初始化 | GWN 選擇曲線、`P`、`h`、`KG`、`rg` | `Gateway.__init__` |
| 節點註冊 | `xj = h(SIDj‖KG)` | `Gateway.register_sensor` |
| 使用者註冊 R1–R3 | 模糊擷取器 Gen、`TIDi`、`HPWi`、`ei`、`B1`、`B2` | `User.register`、`Gateway.r2` |
| 認證與金鑰協商 A1–A5 | 三方挑戰/回應、時間戳記、SK 協商 | `User.a1/a5`、`Gateway.a2/a4`、`Sensor.a3` |
| 密碼更新 P1–P2（+P3） | 更新卡片；強化版同步 GWN | `User.change_password`、`Gateway.p3` |
| 智慧卡註銷 S1–S2 | `Lo = xi ⊕ h(Ki‖T1)` | `User.logout`、`Gateway.s2` |

### 專案結構

```
src/tfake/
  primitives.py   SHA-256、P-256 點乘（OpenSSL）、XOR、運算次數計數器
  fuzzy.py        模糊擷取器（code-offset + 重複碼）Gen/Rep
  protocol.py     協定本體：User / Gateway / Sensor，ORIGINAL 與 ENHANCED 兩個版本
tests/
  test_correctness.py   正確性（兩個版本都會跑）
  test_attacks.py       攻擊模擬（竄改每個訊息的每個欄位、重放、冒充、遺失智慧卡…）
  test_findings.py      論文問題 F1–F3 的重現與修正驗證
scripts/
  demo.py         影片用的逐步展示
  benchmark.py    效能量測，輸出表格與圖
docs/implementation_notes.md   論文不一致處 N1–N11、問題 F1–F3、修正 E1–E4、限制
results/        測試紀錄、demo 輸出、效能數據與圖
```

## 4. 方法

- **曲線與雜湊**：論文沒有指定，本實作採用 NIST P-256 與 SHA-256。點乘透過 `cryptography`（OpenSSL）計算；兩方值的乘積（`D0`、`Rsu`、`D8`…）只取 x 座標。
- **模糊擷取器**：以 896-bit 隨機位元串模擬指紋特徵；用 7 倍重複碼的 code-offset 架構，每 7 bits 最多可容忍 3 bits 錯誤。
- **兩個版本**：`ORIGINAL` 盡量忠於論文，只做讓協定能運作的最小詮釋；`ENHANCED` 加上我們的修正：

| 修正 | 解決的問題 |
|---|---|
| E1 新增 P3，密碼更新時同步 GWN | F1：更新密碼後無法再登入 |
| E2 GWN 保留前一個 TID | F2：丟棄 M4 就能造成永久 DoS（去同步攻擊） |
| E3 以每次會話的亂數 `ng` 取代 `rg` | F3：GWN 長期私鑰 `rg` 外洩給所有感測器與使用者 |
| E4 `ΔT` 時間窗內的 `D3` 重放快取 | `ΔT` 內重放 M1 會被 GWN 接受 |

論文本身的不一致處（例如 A1 的 `Cu` 無法計算、`D2` 長度不符、`Rug` 未定義、`n0` 未定義）與我們的處理方式，詳見 [`docs/implementation_notes.md`](docs/implementation_notes.md)。

## 5. 執行與驗證

**環境**：Python ≥ 3.10（開發與測試使用 3.13）；套件 `cryptography ≥ 42`、`pytest ≥ 8`、`matplotlib ≥ 3.8`。不限作業系統。

```bash
git clone <repo-url> && cd ecc-3fa-wsn
python -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\activate
pip install -r requirements.txt

python -m pytest -v                 # 102 個測試
python scripts/demo.py              # 逐步展示（--part 1/2/3，錄影時可加 --slow）
python scripts/benchmark.py         # 效能量測，產生 results/benchmark.md 與圖
```

**測試輸入**：程式自動產生使用者 `alice`/`bob`、密碼、隨機生物特徵樣板，以及兩個感測器 `S1-temperature`、`S2-humidity`。

**預期輸出**：
- `pytest`：`102 passed`（完整紀錄見 [`results/test_report.txt`](results/test_report.txt)）。
- `demo.py`：Part 1 顯示 M1–M4 每個欄位，最後輸出 `✔ SK_u == SK_s`；Part 2 每種攻擊都顯示 `✔ ... rejected at A?`；Part 3 在 original 版本顯示 F1–F3 的 `✘`，在 enhanced 版本全部 `✔`（完整輸出見 [`results/demo_output.txt`](results/demo_output.txt)）。

## 6. 研究成果

### 6.1 正確性與攻擊測試（102 個測試全部通過）

| 類別 | 測試內容 | 結果 |
|---|---|---|
| 正確性 | SK 一致、連續 5 次會話的 TID 與 SK 都不同、多使用者多感測器、帶雜訊的生物特徵、註銷 | 兩個版本都通過 |
| 三因子 | 錯誤密碼、他人指紋、雜訊過大、偷到卡片且知道帳密但沒有指紋 | 全部拒絕 |
| 竄改 | M1–M4 共 24 個欄位逐一竄改，每個欄位在兩個版本各測一次 | 48/48 偵測到 |
| 冒充 | 未註冊使用者、已註冊使用者冒用他人 TID、假 GWN、假感測器、訊息送錯感測器 | 全部拒絕 |
| 重放 | 超過 `ΔT`、已完成的會話 | 全部拒絕 |
| 重放（`ΔT` 內） | original 接受 / enhanced 拒絕 | 符合預期 |
| 論文問題 | F1、F2、F3 在 original 重現，在 enhanced 消失 | 符合預期 |

### 6.2 效能（完整數據見 [`results/benchmark.md`](results/benchmark.md)）

運算次數（每次會話）：

| 角色 | 論文 Table 5 | 本實作 |
|---|---|---|
| 使用者 Ui | 5Tecm + 22Th + 1TFE | 4Tecm + 19Th + 1TFE |
| 閘道器 GWN | 4Tecm + 18Th | 2Tecm + 18Th |
| 感測器 Sj | 3Tecm + 8Th | 3Tecm + 8Th |

使用者與 GWN 較少，是因為 `Rug = D0` 可以直接重用（N3）；感測器端與論文完全一致。強化版的運算次數與原版相同，只多了一次亂數產生。

![computation](results/fig_computation.png)
![communication](results/fig_communication.png)

通訊量：用論文 Table 6 的長度把 M1–M4 的欄位加總是 3328 bits，論文 Table 7 寫 3648 bits（N9）；本實作使用 P-256 與 SHA-256，提供 128-bit 安全強度，總計 5416 bits。

## 7. 限制

- **功能測試通過不等於已證明安全。** 攻擊測試只代表「在我們模擬的攻擊下被偵測到」。E1–E4 尚未以 ProVerif 或 BAN logic 重新做形式化證明。
- F3 是設計缺陷：我們沒有找到能直接取得 session key 的完整攻擊。
- 模糊擷取器只適合示範，生物特徵為模擬資料；時間使用模擬時鐘。
- 效能是在一般 x86 電腦上量測的，與論文的硬體不同，因此以運算次數做主要比較。

## 8. 本人貢獻

- 從論文公式完整實作六個階段，並記錄實作時必須補齊的 11 處不一致或缺漏（N1–N11）。
- 發現並以可執行測試重現三個問題：密碼更新後無法登入（F1）、去同步 DoS（F2）、GWN 長期私鑰外洩（F3）。
- 設計並實作四項修正（E1–E4），以測試驗證修正有效。
- 建立 102 個自動化測試與效能量測，和論文的表格比較。

## 9. 引用與 AI 使用聲明

- 協定設計出自上述 Huang（2024）論文，依 CC BY 4.0 引用。
- 第三方套件：`cryptography`（Apache-2.0/BSD）、`pytest`（MIT）、`matplotlib`（PSF-based）。
- AI 協助：`<AI 使用聲明 
•  
12 / 13 
• 本專題使用 Anthropic 的 Claude 作為輔助工具，使用範圍如下： 
•  
• 選題：由 AI 建議參考論文 Huang (2024)，本人確認其符合課程主題與 SCI/SCIE 期刊的要求後
採用。 
• 程式實作：協定實作、測試程式、示範與效能量測腳本的初稿由 AI 產生。本人逐段對照論文公式檢
查，並在自己的電腦上執行所有測試與腳本，確認結果與報告一致。 
• 論文問題分析：論文的不一致處（N1–N11）與問題 F1–F3 是在 AI 協助實作時發現的。本人逐一回到
論文原文核對，並以測試重現確認。 
• 報告與 README：初稿由 AI 撰寫，本人負責審閱、修改、補上執行截圖，並核對參考文獻。 
• 本人理解並能說明協定的每個階段、各項攻擊測試的意義，以及強化設計 E1–E4 的原理。所有實驗數
據都來自本人實際執行程式的結果。> `
- 本 repository 不含任何真實金鑰或密碼；所有金鑰均在執行時隨機產生。
