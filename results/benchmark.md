# Benchmark results

Environment: Python 3.13.18, cryptography 50.0.1, x86_64 / Linux; 200 sessions per variant.

## Primitive timings (ms)

| Operation | Ours mean | Ours SD | Paper Table 4 |
|---|---|---|---|
| Th (SHA-256) | 0.0006 | 0.0008 | 0.0026 |
| Tecm r.P (keygen) | 0.0305 | 0.0060 | 1.989 |
| Tecm r.Q (ECDH) | 0.0758 | 0.0306 | 1.989 |
| TFE Gen | 0.1780 | 0.0218 | 1.989 |
| TFE Rep | 0.1256 | 0.0095 | 1.989 |

## Operation counts per session

| Party | Paper Table 5 | Ours original | Ours enhanced |
|---|---|---|---|
| Ui | 5Tecm + 22Th + 1TFE | 4Tecm + 19Th + 1TFE | 4Tecm + 19Th + 1TFE |
| GWN | 4Tecm + 18Th | 2Tecm + 18Th | 2Tecm + 18Th |
| Sj | 3Tecm + 8Th | 3Tecm + 8Th | 3Tecm + 8Th |

## Measured computation time per session (ms, mean ± SD)

| Party | Paper estimate | Ours original | Ours enhanced |
|---|---|---|---|
| Ui | 11.991 | 0.463 ± 0.023 | 0.462 ± 0.021 |
| GWN | 8.003 | 0.184 ± 0.013 | 0.193 ± 0.012 |
| Sj | 5.988 | 0.200 ± 0.012 | 0.199 ± 0.012 |

## Communication cost (bits)

| Message | Fields | Paper lengths (Table 6) | Ours (P-256 compressed 264, SHA-256 256, T 64) |
|---|---|---|---|
| M1 | Ru, D2, D3, TID, T1 | 672 | 1096 |
| M2 | Ru, Rg, D4, D5, D6, D7, T2 | 992 | 1616 |
| M3 | Rs, D9, D10, T3 | 512 | 840 |
| M4 | Rs, e', D10, D11, D12, D13, D14, T4 | 1152 | 1864 |
| **Total** | | **3328** (paper Table 7 states 3648) | **5416** |
