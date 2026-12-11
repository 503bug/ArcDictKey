# 更新日志

所有重要的更新都会记录在这个文件中。

格式基于 [Keep a Changelog](https://keepachangelog.com/zh-CN/1.0.0/)，
并且本项目遵循 [语义化版本](https://semver.org/lang/zh-CN/)。

## [v1.0.0] - 2026-12-11

ArcDictKey 首个版本：自带内置字典的压缩包密码恢复与自动解压工具。

### 新增

- 内置字典兜底：无外部 `passwd.txt` 时使用编译时嵌入的 67,886 条常用密码（`client/resources/dict/passwd.txt.gz`，支持明文与 gzip）
- 快速判错：ZipCrypto、WinZip AES、7z（Copy）、RAR4（Store / -hp）、RAR5
- GPU 双引擎：提取哈希调用用户自装 hashcat，失败自动回退 CPU
- 图形界面：本地 Web 界面，拖放排队、多字典、暂停/继续/停止、断点恢复，带来源校验
- 断点续跑、防双开锁定、并发自动调优、开测前完整性检查
- 按文件头识别格式，自动定位分卷首卷
- 字典编码自适应（UTF-8 / GB18030 / UTF-16）
- 交互模式、命令行模式、Windows 右键菜单
