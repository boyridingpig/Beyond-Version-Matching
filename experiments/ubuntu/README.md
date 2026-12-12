# Ubuntu 回移补丁：相同上游版本下的四次发行版修订

## 问题与观察单位

同一库在数次发行版更新后仍然报告同一个上游版本。如果维护者有官方包的完整身份，发行版补丁记录能否改变基于上游版本得到的告警结论？一个观察单位是一个明确的 Ubuntu 包修订、架构和 CVE 的组合。四份二进制产生八个组合，构成有意选择的纵向对照。

四个 Jammy 修订覆盖两项修复之前、分别首修和均已修复后的版本。选取主实验五个 CVE 中受影响版本范围覆盖上游 2.4.7 的两项，包架构固定为 amd64。每项观察均记录官方包、签名快照、源码补丁清单和工件哈希。

## 配对结果

四个 ELF 均内嵌唯一的 `expat_2.4.7` 版本字符串，各自的完整 SHA-256 不同。NVD 快照的上界分别为不含 2.6.3 和不含 2.6.4，版本规则对四个包一律产生两条候选。检查每个包修订所对应的 Ubuntu 公告、实际启用的源码补丁及其作用文件，得到下表。[NVD 45490](https://nvd.nist.gov/vuln/detail/CVE-2024-45490) · [NVD 50602](https://nvd.nist.gov/vuln/detail/CVE-2024-50602)

另一次独立校验调用了 cve-bin-tool 3.4 的 LibexpatChecker，将从四个 ELF 提取的 GNU strings 结果分别交给发布版 checker。4/4 均返回 libexpat 2.4.7，与嵌入字符串读取结果相符。这里实测的是组件与版本识别步骤，后续八条候选采用上文冻结的两条 NVD 范围。[逐包识别结果](checker_identity.csv) · [工具发行包](https://pypi.org/project/cve-bin-tool/3.4/)

| Jammy 完整包版本 | 快照 UTC 日 | CVE-2024-45490 | CVE-2024-50602 | 可凭发行版证据关闭 |
|---|---|---|---|---:|
| 2.4.7-1ubuntu0.3 | 2024-09-01 | 早于官方修复 | 早于官方修复 | 0/2 |
| 2.4.7-1ubuntu0.4 | 2024-09-20 | 已回移 | 早于官方修复 | 1/2 |
| 2.4.7-1ubuntu0.5 | 2025-01-01 | 已回移 | 已回移 | 2/2 |
| 2.4.7-1ubuntu0.9 | 2026-10-01 | 已回移 | 已回移 | 2/2 |

最有区分力的是 0.4。对同一份 ELF，上游版本规则对两项 CVE 均告警；Ubuntu 元数据只支持关闭第一项。ELF 内嵌的上游版本字符串自始至终相同，但 Ubuntu 修订号保留了区分两项修复状态所需的信息。两次修订的包级终点分别由 [USN-7000-2](https://ubuntu.com/security/notices/USN-7000-2) 和 [USN-7145-1](https://ubuntu.com/security/notices/USN-7145-1) 给出。

八条候选中有五条可凭发行版证据关闭。另外三条所在的包早于公告指定的首修版本，在实际启用的补丁中也没有相应 CVE 的库实现补丁。它们保留为待处理候选。判断依据限于发行版补丁状态；本实验未测量二进制算法能力、运行时可达性、可利用性或误报总体比例。

## 核验链

1. 从四个固定时刻的 Ubuntu 官方快照获取 Jammy security 的 InRelease 文件，使用 Ubuntu Archive 密钥环和 gpgv 验证签名，并强制匹配签名密钥指纹 `F6ECB3762474EDA9D21B7022871920D1991BC93C`。
2. 用签名内容核对 Packages.xz 和 Sources.xz 的大小及 SHA-256，再用其中匹配包名和完整修订号的各自记录核对二进制 .deb 和 Debian 源码包增量压缩包。
3. 从 .deb 核对内部 control 的包名、架构、版本、源码包名。从 data 部分抽取唯一的实际 libexpat ELF 文件，验证 ELF64/x86-64、嵌入版本和文件散列。
4. 查对应源码包中真实启用的 debian/patches/series，核对含该 CVE 编号的补丁确实修改 lib/xmlparse.c。只改测试的补丁不会进入 active_library_patch_count。为已修复项同时要求包修订达到 Ubuntu 公告中的 libexpat1 首修版本。

[逐行结果](paired_results.csv) 可用 ELF 散列定位工件。[来源与完整散列](provenance.json) 记录每条观察所用的快照、包和源码文件 URL。下方的 `audit.py` 命令从官方快照下载并验证四个包，默认把签名、索引摘录、二进制包和补丁顺序表写入 `experiments/ubuntu/archive/`。表中八个组合共享两个 CVE 和同一发行版谱系。

## 复跑

使用 Python 3、zstandard、网络、gpgv 和 Ubuntu 官方归档密钥环。本次执行环境使用 Python 3.13.9、zstandard 0.24.0 与 WSL Ubuntu-20.04 的 gpgv。Windows 示例从研究目录执行：

```powershell
python -m pip install zstandard==0.24.0
python experiments/ubuntu/audit.py --wsl Ubuntu-20.04
```

在装有对应密钥环的 Linux 上可以直接运行 `python experiments/ubuntu/audit.py`。脚本使用研究目录 evidence 中已归档的 NVD 快照。若需保留既有输出，可用 `--output` 指定新的空目录，再比对 paired_results.csv。快照和源码包按时间与 SHA-256 固定，Ubuntu 的在线公告仍可能发生编辑。

在默认位置运行 `audit.py` 取得四个包后，可在安装了 GNU strings、requests、rich 及上述 zstandard 的 Python 环境中执行独立版本识别校验。该程序只调用发行版工具的 libexpat checker。候选数和补丁状态取自冻结的实验记录。

```powershell
python -m pip install --no-deps cve-bin-tool==3.4 packageurl-python==0.16.0
python experiments/ubuntu/check_identity.py --wsl Ubuntu-20.04
```
