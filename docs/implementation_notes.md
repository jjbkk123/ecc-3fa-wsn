# 實作筆記：論文中的不一致、缺漏與問題

參考論文：W. Huang, "ECC-based three-factor authentication and key agreement scheme for wireless sensor networks," *Scientific Reports*, vol. 14, 1787, 2024. DOI: 10.1038/s41598-024-52134-z（CC BY 4.0）。

下表的編號在程式碼註解（`src/tfake/protocol.py`）與測試（`tests/test_findings.py`）中引用。

## A. 實作時必須自行決定的地方（N1–N11）

| 編號 | 論文原文的狀況 | 問題 | 本實作的處理 |
|---|---|---|---|
| N1 | A1 列出 `Cu = h(Ru‖xi′)` | `xi′ = h(TIDi′‖KG)` 只有 GWN 算得出來，使用者在 A1 無法計算 `Cu`；A1 步驟中的 `D3` 也沒有用到 `Cu`。但 Proposition 4、6、11 寫的 `D3` 卻含有 `Cu`，兩處公式不一致。 | 依照 A1 步驟的 `D3 = h(TIDi′‖D0‖xi‖Ki‖T1)`；使用者在 A5 由 `xi′` 才計算 `Cu`。 |
| N2 | `D2 = TIDi′ ⊕ (D1‖xi)` | 左邊是一個雜湊值長度，右邊是兩個雜湊值串接，長度不同，無法 XOR。 | `D2 = TIDi′ ⊕ h(D1‖xi)`，GWN 以相同方式還原。 |
| N3 | A4：`ei′ = xi′ ⊕ Rug ⊕ Ki′` | A 階段沒有定義 `Rug`；GWN 也沒有儲存使用者的 `Ri`，算不出 `Rig`。P1 定義 `Rug = ru·Rg`，而 `ru·Rg = rg·Ru = D0`。 | `Rug = D0`。使用者在 A5 直接重用 `D0`，比論文少一次點乘。 |
| N4 | `B2 = h(...) mod n0` | `n0` 從未定義。 | `n0 = 256`（2^8，常見的 fuzzy verifier 參數）。 |
| N5 | A5 結束後以 `B1′, B2′, ei′` 取代卡片內容 | 論文沒有說明下一次登入時，A1 的 `ri` 其實就是上一次的 `ru`，`TIDi` 就是上一次的 `TIDi′`。 | 依此推論實作；P1 的記號（`ru*`）也支持這個解讀。 |
| N6 | A1、S1 送出 `TIDi` | 步驟中沒有列出 `TIDi` 的計算。 | 卡片端計算 `TIDi = h(IDi‖αi‖r)`，`r` 由 `B1` 還原。 |
| N7 | M1 = {Ru, D2, D3, TIDi, T1} | 訊息中沒有目標感測器的身分，GWN 不知道要轉送給哪個 `Sj`。 | 把 `SIDj` 當作明文的路由資訊交給 GWN（論文本身也在 D13 中把 `SIDj` 加密送回給使用者）。 |
| N8 | BAN logic 理想化 | M3 寫的是 `D10`，但 A3 用來驗證的是 `D9`；理想化只定義到 M4。假設 A6、A8 宣稱 `#(rg)`（`rg` 是新鮮值），但 `rg` 是 GWN 的長期私鑰（見 F3）。 | 不影響實作；在報告中討論。 |
| N9 | 效能表 | Table 4 把 `TFE` 和 `Tecm` 都寫成 1.989 ms；以 Table 6 的長度把 M1–M4 的欄位加總為 5 LECC + 15 Lh + 4 LT = 3328 bits，但 Table 7 寫 6 LECC + 16 Lh + 4 LT = 3648 bits。 | `results/benchmark.md` 兩個數字並列。 |
| N10 | 參數未指定 | 曲線、雜湊長度、模糊擷取器、時間戳記格式、`ΔT` 都沒有給定；隨機數寫成 `Zp*`，但純量應該取在 `Zn*`。 | NIST P-256、SHA-256（32 bytes）、code-offset + 7 倍重複碼的模糊擷取器、8-byte 毫秒時間戳記、`ΔT = 2 s`、純量取在 `Zn*`。 |
| N11 | `⊕` 與 `‖` | 論文把橢圓曲線點直接 XOR，也沒有定義串接的編碼。 | 點與點相乘的結果只取 32-byte x 座標；`‖` 採用每個欄位加 4-byte 長度前綴，避免不同切法產生相同的雜湊輸入。 |

## B. 實作後發現的問題（F1–F3）與我們的修正（E1–E4）

所有問題都有對應的可執行測試（`tests/test_findings.py`），並在 `scripts/demo.py --part 3` 中示範。

### F1 密碼更新後無法再登入（功能錯誤）

- **現象**：P1–P2 只更新智慧卡（`ei`、`B1`、`B2`），GWN 端仍保存舊的 `HPWi`。下一次登入時，使用者用新的 `HPWi` 計算 `D1`、`Ki`，GWN 用舊的值，A2 的 `D3` 驗證必定失敗。
- **影響**：使用者更新密碼後就被永久鎖在外面。
- **測試**：`test_F1_password_update_breaks_next_login_original`
- **修正 E1**：新增 P3，讓卡片把新的 `HPWi` 安全地同步給 GWN：
  `V = HPWnew ⊕ h(xi‖Ki‖T)`，`W = h(TIDi‖HPWnew‖xi‖Ki‖T)`，送出 `{TIDi, V, W, T}`。
  GWN 用 `xi = h(TIDi‖KG)` 及舊的 `Ki` 還原 `HPWnew` 並驗證 `W`，更新紀錄後回傳 `ack = h(HPWnew‖xi‖T‖"ack")`。卡片要收到正確的 ack 才寫入新值，所以兩邊不會不同步。

### F2 去同步攻擊（Desynchronization / DoS）

- **現象**：GWN 在 A4 就把紀錄從 `TIDi` 改成 `TIDi′`，並刪除舊的 `TIDi`；使用者要到 A5 驗證成功後才更新卡片。攻擊者只要攔截丟棄 M4，卡片還停在舊的 `TIDi`，GWN 卻已經不認得這個 `TIDi`。
- **影響**：攻擊者不需要任何秘密，丟棄一個封包就能讓使用者永久無法登入。
- **測試**：`test_F2_desynchronisation_original`
- **修正 E2**：GWN 在 A4 保留舊的 `TIDi`，同時新增 `TIDi′`；之後只要使用者以其中一個 TID 成功通過 A2，就刪除另一個。每個使用者在表中最多同時有兩筆 TID（`test_F2_enhanced_table_stays_bounded`）。

### F3 GWN 的長期私鑰 `rg` 外洩給所有感測器與使用者

- **現象**：`Rg = rg·P` 在註冊時就寫入每張智慧卡，之後不再改變，所以 `rg` 是 GWN 的長期私鑰。但 A2 的 `D4 = rg ⊕ h(SIDj‖xj‖T2)` 讓感測器解出 `rg`，A4 的 `D11 = rg ⊕ h(D0‖xi′‖T4)` 讓使用者也解出 `rg`。
- **影響**：
  1. 任何一個感測器或使用者（內部人員）都能取得 GWN 的長期私鑰，違反金鑰分離原則。
  2. 論文 BAN logic 的假設 A6、A8「`rg` 是新鮮值」不成立，證明的前提有問題。
  3. 具體後果（`test_F3_consequence_insider_unmasks_ep`）：拿到 `rg` 的內部人員對任何竊聽到的會話都能算出 `D0 = rg·Ru`，再從公開的 `ei′` 去掉 `D0`，得到 `xi′ ⊕ Ki′`。
  4. **我們沒有找到能直接取得 session key 或冒充使用者的完整攻擊**，因為 SK 中仍有需要解 ECCDH 的 `rs·ru·P`，`xi′`、`Ki′` 也無法分開。因此 F3 是**設計缺陷**，不是已證實的完整攻擊。
- **修正 E3**：GWN 每次會話選一個新的 32-byte 隨機數 `ng`，在 D4–D14 與 SK 中取代 `rg`；`D8 = rs·Rg` 與 `D0 = ru·Rg` 仍使用長期金鑰，以維持對 GWN 的認證。如此 BAN 假設 A6、A8 才真正成立。

### E4 ΔT 內的重放

- **現象**：論文只靠時間戳記防重放（Proposition 7）。在 `ΔT` 內重放 M1，GWN 會再次接受，把 `List` 加一並發 M2 給感測器。攻擊者算不出 SK，所以不會洩漏金鑰，但會浪費感測器的資源，也讓 `List` 失去「登入次數」的意義。
- **測試**：`test_replay_within_delta_t_original_accepted`
- **修正 E4**：GWN 記錄 `ΔT` 時間窗內看過的 `D3`，重複出現就拒絕。在 E2 保留舊 TID 的情況下，這個快取是必要的。

## C. 限制（請在報告中如實說明）

- 測試通過代表「在我們模擬的攻擊下被偵測到」，**不等於已證明安全**。E1–E4 是我們新增的部分，尚未用 ProVerif 或 BAN logic 重新證明。
- 模糊擷取器採用重複碼，只適合示範；真實生物特徵需要 BCH 等更強的錯誤更正碼與熵分析，生物特徵也是用隨機位元串模擬的。
- 時間使用模擬時鐘，沒有處理時鐘不同步的問題。
- 效能數據是在一般 x86 電腦上用 OpenSSL 量測的，與論文的硬體不同；比較時以「運算次數 × 論文 Table 4 單位成本」為準。
