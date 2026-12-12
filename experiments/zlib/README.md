# zlib 同版本对照与原型计数

**研究问题。** 对一个已知 CVE，两份同为 1.2.11 的源码能否有不同的修复记录？本目录提供官方源码修订和早期验证器的逐组计数。

## 官方来源核验

选择上游正式标签 v1.2.11 和 v1.2.12，以及两个固定平台标签 android-12.0.0_r1 和 android-13.0.0_r1。四个快照均从源码头文件读取版本。NVD 的 zlib 产品记录将 1.2.12 作为受影响版本的排他上界。[NVD](https://nvd.nist.gov/vuln/detail/CVE-2018-25032)

| 源码快照 | 头文件版本 | 官方修复记录 |
|---|---:|---|
| 上游 v1.2.11 | 1.2.11 | 发布早于修复，标签历史不含指定修复提交，且在 NVD 受影响区间内 |
| 上游 v1.2.12 | 1.2.12 | 标签包含上游修复提交 5c44459c |
| Android 12 r1 | 1.2.11 | METADATA 指向的 Chromium 修订包含回移 28ea0a99 |
| Android 13 r1 | 1.2.11 | 另一个 Chromium 修订也包含同一回移 |

Chromium 回移提交明确引用上游修复。我们检查了两个 Chromium 修订的 Git 祖先关系，并比较上游补丁改动的整份 trees.c、deflate.c 和 deflate.h。每份 AOSP 文件都和平台 METADATA 所指 Chromium 修订中的对应文件逐字节相同。在 Chromium 回移点和两个所引修订之间，含中期实验两个目标函数的整个 trees.c 维持相同 Git blob。Android 12 与 13 的这三个文件也分别完全相同，因此两条平台记录只能代表**一次回移的两个快照**。[上游修复](https://github.com/madler/zlib/commit/5c44459c3b28a9bd3283aaceab7c615f8020c531) · [Chromium 回移](https://chromium.googlesource.com/chromium/src/third_party/zlib/+/28ea0a999dd913e904c076df93f2da6158ee4c2b) · [Android 12 元数据](https://android.googlesource.com/platform/external/zlib/+/df6ac402249e92a197ec606e1f1aac246e89e4b4/METADATA) · [Android 13 元数据](https://android.googlesource.com/platform/external/zlib/+/f5ce96f26d2db8f4f3e64ce9ec231c19c7ee1041/METADATA)

## 原型样本与分母

[归档原型表](slide8_table.json) 以文件为单位，15 个文件中有 8 个得到正确的确定判定。4 个用于构建特征的参考文件中有 3 个获判。扣除参考文件后，剩余 11 个文件中有 **5 个获判，6 个证据不足，覆盖率为 45.45%**。这里按原始分组计数，文件之间可能共享源码或构建内容。

| 原型分组 | 文件数 | 有判定 | 证据不足 |
|---|---:|---:|---:|
| Android 12/13，-O2 | 2 | 2 | 0 |
| 上游 1.2.11/1.2.12 | 2 | 2 | 0 |
| 用于构建签名的参考文件 | 4 | 3 | 1 |
| 上游更换为 -O1/-Os | 4 | 0 | 4 |
| Android 更换为 -O0/-Os | 2 | 1 | 1 |
| Android 去除局部符号 | 1 | 0 | 1 |

四个上游优化变体和一个去除局部符号的 Android 样本均未获判。该统计来自分组表，未保留全部 15 个 ELF、逐项日志和构建命令。AAOS Expat 实验在独立的目标集上按 CVE–二进制对计数。

## 复核

运行环境为 Python 3.9+ 和 Git。以下命令以本目录为工作目录。默认使用随包的原表摘录，联网从固定修订交叉核对官方来源；NVD 如修改关键范围会停止并提示人工复核。

~~~sh
python verify_zlib.py
python verify_zlib.py --slide-only
~~~

离线的 `--slide-only` 模式使用仓库中的表格摘录复算分组计数。摘录也保存了原始文件和该表 XML 的 SHA-256。

- [原型表格及来源哈希](slide8_table.json) · [分组明细](midterm_groups.csv) · [分母重算](midterm_denominators.csv)
- [四个源码快照与出处](source_provenance.csv) · [六项整文件哈希比较](source_file_checks.csv) · [NVD 产品版本界限](nvd_range.json)
