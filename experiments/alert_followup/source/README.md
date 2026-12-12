# 用上游源码行限定跨优化证据

为五个固定 CVE 的 30 个 pre/fix 参考库加入 DWARF 行表，所有 30 个参考的整个 .text 段均与归档构建字节一致。只把参考的修改行映射到代码；目标仍是原本的 stripped ELF 及校验过的定位伴随文件。对于一个目标只使用 Os 和与目标不同的另一优化参考。[冻结规则](protocol.md)

14 条原待复核告警中，这一独立补充规则未新增关闭，10 个真正未修复的告警均未被错误关闭。CVE-2022-23990 的两个回移样本在一个修复段上都获得两套参考的共同支持。另一个改动涉及变量类型声明，三种优化下 DWARF 都没有把独立指令映射到该声明行。CVE-2024-45490 的两个回移样本有可用参考见证，但两套参考未能在目标中给出位置重叠的修改行证据。CVE-2022-25315 的相关样本缺少可直接定位的目标函数符号。CVE-2024-50602 的提交还修改头文件，当前规则不能为所有库文件建立行号级证据；本分支保持弃判。

原始 .so 参考和 [参考行号映射](reference_line_maps.json) 已随包提供。运行 `python experiments/alert_followup/source/replay_source.py` 生成 [盲判](blind_source.csv) 和 [后验计分](scored_source.csv)。如需从源码重新生成行号，使用既有上游仓库、相同 r27d 工具链，执行 `python experiments/alert_followup/source/prepare.py --ndk /path/to/android-ndk-r27d`。
