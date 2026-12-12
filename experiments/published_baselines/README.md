# Expat 版本告警与已发表方法的比较

[同批汇总](local_comparison.csv) 和 [逐告警判定](local_alert_decisions.csv) 使用相同的 20 个 CVE–工件对。实验有 5 项 CVE，每项都有两个优化级别下的未修复目标和回移修复目标，各占 10 条。另有 10 个升级控制未触发版本告警，排除在关单统计之外。从本目录运行 `python compare_alerts.py` 可根据各方法保存的预测和原始标签重新生成这两个文件。

| 方法和设置 | 参考 | 正确关单 / 10 | 错关未修复 / 10 | 正确确认未修复 / 10 | 已修误判未修 | 待查 / 20 |
|---|---|---:|---:|---:|---:|---:|
| 本研究组合方法 | 三对 | 8 | 0 | 8 | 0 | 4 |
| BinXray，引擎加 Capstone 前端及多对融合 | 三对 | 6 | 0 | 6 | 1 | 7 |
| TLSH，按最近参考判定 | 三对 | 8 | 0 | 8 | 0 | 4 |
| ssdeep，按最近参考判定 | 三对 | 8 | 0 | 8 | 0 | 4 |
| 本研究单对适配版 | 仅 Os | 6 | 0 | 2 | 0 | 12 |
| BinXray，引擎加 Capstone 前端 | 仅 Os | 4 | 0 | 5 | 1 | 10 |
| TLSH，按最近参考判定 | 仅 Os | 7 | 4 | 4 | 1 | 4 |
| ssdeep，按最近参考判定 | 仅 Os | 2 | 2 | 0 | 0 | 16 |

每一对都包含按指定优化级别构建的上游修复前和修复后参考。三对条件提供 `-Os`、`-O1` 和 `-O2`，目标只使用 `-O1` 和 `-O2`。表中 BinXray 和两个相似度方法均可用绑定到目标的符号伴随文件定位函数。BinXray 使用作者的匹配引擎，本实验以 Capstone 替代 IDA 前端。三对融合保留无冲突的判定。仅给与目标优化级别匹配的一对参考时，BinXray 正确关闭 7 条，错关 0 条。TLSH 和 ssdeep 使用各自原实现计算函数字节相似度，本实验将目标归到更近的参考侧。[BinXray 实验](patchtest/README.md) · [相似度实验](similarity/README.md) · [单参考预算](reference_budget/README.md)

本研究在三对参考条件下判定的 16 条均有与目标整文件相同的参考。其余 4 条均来自 CVE-2022-23990，TLSH 和 ssdeep 都判对了这 4 条。两种相似度方法待查的 4 条来自 CVE-2022-25315。实验室构建重合和单库样本量限制了结论的适用范围。[工件身份审计](../alert_followup/identity_audit.md)

[已发表结果表](published_results.csv) 转录 REACT Table 2。该数据集包含 4 个项目、70 项 CVE、4,156 个测试对，以未修复为正类。BinXray、PS³ 和 REACT 的 Precision / Recall / F1 分别为 0.51 / 0.96 / 0.67、0.75 / 0.93 / 0.83 和 0.88 / 0.98 / 0.93。Expat 这批样本独立计分。[REACT 原文 Table 1 和 Table 2](https://qi-zhan.github.io/assets/pdf/ASE2024zq.pdf#page=8)
