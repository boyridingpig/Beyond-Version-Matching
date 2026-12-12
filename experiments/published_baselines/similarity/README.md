# TLSH 与 ssdeep 的双参考比较

本实验回答一个具体问题：在已知补丁对应函数的前提下，仅按函数二进制字节与修复前后参考的相似程度，能否判断一个版本告警应否关闭？样本沿用原项目的 30 个 AArch64 ELF 记录。其中 20 条触发版本告警，分别包含 10 条已回移、10 条确未修复。另有 10 个已完成上游版本升级的对照。五个 CVE 的不同优化构建是配对观测。

| 外部方法 | 论文 | 本次运行的作者实现 |
|---|---|---|
| TLSH | Oliver、Cheng、Chen，*TLSH – A Locality Sensitive Hash*，CTC 2013。[作者论文目录](https://tlsh.org/papers.html) · [IEEE](https://ieeexplore.ieee.org/document/6754635) | [TLSH 4.12.1](https://github.com/trendmicro/tlsh/tree/188c9c87158bda183cee2199f94236e4551018bd)，默认 128 桶、一个校验字节，距离包含长度差异。 |
| ssdeep / CTPH | Jesse Kornblum，*Identifying Almost Identical Files Using Context Triggered Piecewise Hashing*，DFRWS USA 2006。[会议及论文](https://dfrws.org/presentation/identifying-almost-identical-files-using-context-triggered-piecewise-hashing/) | [ssdeep 2.14.1](https://github.com/ssdeep-project/ssdeep/tree/c05c1c5555d92542b26500b9c47cac418dba3b8e)，使用原版签名与相似度计算。 |

两个原方法输出相似度或距离，论文没有规定补丁状态分类器。本实验的适配层比较目标函数字节与上游修复前、修复后两个方向的最近参考。TLSH 距离越小越近，ssdeep 分数越大越近。两侧同分、函数无法定位、摘要无效或没有可区分的参考对时输出“不确定”。定位使用目标的配套符号，只读取发布目标中的原始字节。抽取前校验目标二进制 SHA-256，使用符号时另外核对可执行节的地址和整个节的 SHA-256。此次没有完整模拟从陌生、无符号组件自动发现函数的工作流。见 [预设协议](protocol.md)。

## 20 条版本告警

| 设置 | 方法 | 正确关闭已回移 / 10 | 错误关闭未修复 / 10 | 正确确认未修复 / 10 | 已回移误判为未修复 / 10 | 不确定 / 20 |
|---|---|---:|---:|---:|---:|---:|
| 参考仅含 `-Os` | TLSH | 7 | 4 | 4 | 1 | 4 |
| 参考仅含 `-Os` | ssdeep | 2 | 2 | 0 | 0 | 16 |
| 参考含 `-Os/-O1/-O2` | TLSH | 8 | 0 | 8 | 0 | 4 |
| 参考含 `-Os/-O1/-O2` | ssdeep | 8 | 0 | 8 | 0 | 4 |

被测目标均用 `-O1` 或 `-O2`。后一种设置包含目标所用优化档位。20 条告警中，16 条的整个二进制可与同一 CVE 的参考完全匹配，另外 4 条均属于 CVE-2022-23990。使用全部参考时，两种方法对这 4 条均判断正确，其中两个已修复、两个未修复，且四个目标函数的字节也都与所有对应参考有差异。仅使用 `-Os` 时，TLSH 将其中两个未修复样本都误关，ssdeep 对四条全部弃判。

使用全部参考时，两个外部方法都因无法定位 CVE-2022-25315 的指定函数而对其四条告警弃判。项目原有组合方法利用整文件完全匹配，正确判断了这四条，却在 CVE-2022-23990 的四条告警上全部弃判。两类方法在 20 条上的总体正确数相同，但错误来源不同。10 个不触发版本告警的升级对照另计：全部参考下，TLSH 判定 6 条已修复、2 条未修复、2 条不确定；ssdeep 判定 6 条已修复、4 条不确定。

## 复现

从项目 `aaos-alert-study` 目录执行下列命令。在本机已用 Python 3.13.9、pyelftools 0.32 和 WSL 下 GCC/G++ 9.4.0 验证，系统需提供 Git。首次编译从表中两个上游仓库获取固定提交。程序在系统临时目录内缓存上游源码和可执行文件。四个 CSV 经重新编译和重跑后逐字节一致。

```shell
python experiments/published_baselines/similarity/run_baselines.py --build
```

- [盲测判定](blind_predictions.csv) 含 30 个样本 × 2 种算法 × 2 种参考配置，给出两侧的最佳分数和弃判原因。
- [原始逐参考分数](raw_comparisons.csv) 记录函数可比时每个参考档位的两侧分数和参考函数字节 SHA-256。
- [逐样本评分](scored.csv) 在独立评分阶段附加真值和整文件重合情况。
- [完整汇总](summary.csv) 分别报告 20 个告警、4 个无整文件重合告警、10 个升级对照，以及全部 30 个样本。
