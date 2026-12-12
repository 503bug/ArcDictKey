<p align="center"><img src="assets/logo.png" alt="ArcDictKey" width="180"></p>

# ArcDictKey - 压缩包密码恢复与自动解压工具

ArcDictKey 是一个 Windows 工具：按字典批量测试压缩包密码，找到后自动解压。单个 exe 即可运行，支持命令行、交互菜单、图形界面与右键菜单四种用法。

提供两个版本，按需选择：

| | 离线版 | 联网共享版 |
|---|---|---|
| 字典 | 内置 64,690 条，嵌入 exe | 无内置字典，云端字典现 701 万条且持续生长 |
| 联网 | 完全不联网 | 拉取云端字典与指纹表，解锁成功自动分享 |
| 适合 | 无网环境、注重隐私 | 想要大字典、愿意分享解锁记录 |

## 特性

- **多格式**：ZIP / RAR / 7Z / GZ / BZ2 / TAR / XZ / CAB / ISO / ARJ / LZH / WIM，按文件头识别真实类型，不只看扩展名；自动定位 `.7z.001`、`.zip.001`、`.z01`、`.part1.rar`、`.r01` 等分卷的首卷
- **快速判错**：ZipCrypto、WinZip AES、7z（Copy）、RAR4（Store / -hp）、RAR5 可在进程内快速排除错误密码，不必每个密码都启动 7z
- **GPU 双引擎**：自动提取哈希调用用户自装的 hashcat（ZIP / 7z / RAR4 / RAR5 多种模式），不可用或未命中时自动回退 CPU
- **并发与调优**：多核并发测试，命中立即停止；大任务先实测各并发路数吞吐，自动选最快
- **断点续跑**：Ctrl+C 或关窗口后进度落盘，下次启动询问是否接着跑，不漏条
- **防双开**：同一压缩包加锁文件，第二个进程直接停下，避免互相写坏进度
- **开测前检查**：缺卷、截断的包直接报错并指出缺哪一卷，不跑完整本字典才发现
- **图形界面**：`arcdictkey.exe --gui` 起本地 Web 界面（仅监听 127.0.0.1）：拖放压缩包入队、多字典选择、实时进度与日志、暂停/继续/停止、断点恢复
- **字典编码自适应**：UTF-8 / GB18030（GBK）/ UTF-16 自动识别，逐行兜底，混合编码也能正确读取
- **结果记录**：测试结束后在压缩包旁写入 `<包名>[results].txt`
- **手动兜底**：字典全部失败后可手动输入密码，输入正确的密码自动追加到 `passwd.txt`

### 联网共享版特有

- **云端字典**：字典只在云端（Cloudflare Worker + D1 + KV）生长，靠所有用户分享解锁记录持续扩充；首次运行边下边试，不等下载完成，下载同时写入本地缓存，之后走缓存，断网可用缓存
- **指纹表秒开**：解压前先查云端文件指纹表，同一文件被别人解过，直接试已知密码
- **自动分享**：解锁成功后自动上报文件指纹与密码，经两个不同来源交叉验证后合并进云端字典与指纹表，防投毒
- 外部 `passwd.txt` 仍然优先试，云端字典追加兜底

## 使用

### 交互模式

直接运行 exe，按提示输入序号或路径，可单文件处理或整目录批量处理。

### 命令行

```bash
arcdictkey.exe [文件路径]
```

### 图形界面

```bash
arcdictkey.exe --gui
```

浏览器自动打开本地界面；可用 `--port=N` 指定端口（默认随机）。

### 右键菜单

```bash
arcdictkey.exe --install
arcdictkey.exe --uninstall
```

需要管理员权限。安装后右键任意文件选择「使用ArcDictKey解压」。

## 密码字典

外部字典文件名固定为 `passwd.txt`，按以下顺序查找：

1. 当前工作目录
2. 程序所在目录
3. 离线版内置字典 / 共享版云端字典（始终去重追加在外部字典之后兜底）

格式为纯文本，每行一个密码。空行会被忽略，重复密码自动去重并保持原始顺序。

离线版内置字典文件位于 `client/resources/dict/passwd.txt.gz`（gzip 压缩，64,690 条；程序也支持同目录下的明文 `passwd.txt`，优先读 gzip）。替换字典只需换掉该目录下的文件后重新编译，无需改代码。

编码按「BOM → UTF-8 校验 → GB18030」的顺序识别，并逐行兜底：Windows 记事本「另存为 ANSI」得到的 GBK 字典、UTF-16 字典，以及 UTF-8 与 GBK 混在一起的字典都能正确读取。识别结果会显示在启动信息里。

## 断点续跑

大字典跑一个包可能要十几小时，中途关窗口、断电或按 Ctrl+C 都会让前面的工作白费。程序会在压缩包旁写入进度文件 `<包名>[progress].json`：

- 按 Ctrl+C 时先保存进度再退出，已完成的条数会显示在提示里
- 下次启动若压缩包和字典都没变，会询问「直接回车继续 / 输入 n 重新开始」
- 记录的是「所有并发任务都已越过」的安全位置，续跑不会漏掉中间几条
- 字典内容、文件大小或修改时间发生变化时，旧进度自动失效，从头开始
- 找到密码或字典跑完后自动删除进度文件

进度文件只记录「跑到第几条」，不包含任何密码内容。

## 环境变量

| 变量 | 说明 |
|---|---|
| `ARCDICTKEY_WORKERS` | 并发测试的进程数，默认取 CPU 核心数（上限 8），设为 `1` 退回单线程；显式指定后不再自动调优 |
| `ARCDICTKEY_AUTO_WORKERS` | 设为 `0` 关闭并发自动调优（默认开启：预估超过 5 分钟的大活会实测 1、2、4、8…路的吞吐选最快） |
| `ARCDICTKEY_SKIP_PRECHECK` | 设为 `1` 跳过开测前的完整性检查（怀疑误判时用） |
| `ARCDICTKEY_NO_RESULTS` | 设为 `1` 不写 `<包名>[results].txt` 结果文件 |
| `ARCDICTKEY_FORCE_CPU` | 设为 `1` 跳过 hashcat，直接用 CPU 测试（hashcat 不可用时自动回退，一般不用设） |
| `ARCDICTKEY_FASTCHECK` | 设为 `0` 关闭快速判错，全部密码走完整 7z 测试 |
| `ARCDICTKEY_HASHCAT_PATH` | 指定 hashcat 可执行文件路径（默认依次找环境变量、PATH 里的 `hashcat.exe`、`C:\hashcat\hashcat.exe`，并用 `--version` 验证） |
| `ARCDICTKEY_NO_LOCK` | 设为 `1` 跳过防双开锁定（确认无其他进程在跑同一个包时用；同时跑会互相写坏断点进度） |
| `ARCDICTKEY_SHARE_ENDPOINT` | 共享版云端接口地址（默认构建时注入，一般不用设） |

## 构建

需要 Go 1.21 及以上：

```bash
set GOOS=windows
set GOARCH=amd64
# 离线版
go build -trimpath -ldflags "-s -w -X main.VERSION=v1.0.0" -o arcdictkey.exe ./client
# 联网共享版
go build -tags share -trimpath -ldflags "-s -w -X main.VERSION=v1.0.0-share -X main.ShareEndpoint=https://你的Worker地址" -o arcdictkey-share.exe ./client
```

两个版本用构建标签彻底隔离：离线版不含任何联网代码，共享版不含内置字典。

版本号通过链接参数注入，未注入时为 `dev`。Windows 图标与版本信息由 `client/versioninfo.json` 生成（工具：[goversioninfo](https://github.com/josephspurrier/goversioninfo)），产物为 `client/resource_windows_*.syso`。云端代码在 `cloud/` 目录（Worker、建表 SQL、部署脚本）。

## 依赖

- [7-Zip](https://www.7-zip.org/)：内嵌 `7z.exe` / `7z.dll`，负责密码测试与解压
- [hashcat](https://hashcat.net/)（可选）：用户自装，GPU 引擎调用，不内嵌不下载
- [h2non/filetype](https://github.com/h2non/filetype)：文件头类型识别
- [ulikunitz/xz](https://github.com/ulikunitz/xz)：7z 编码头 LZMA 解压

## 致谢

感谢前身项目 [hillghost86/7zrpw](https://github.com/hillghost86/7zrpw) 提供的创意与基础实现——内嵌 7-Zip、字典试错、自动解压的整体思路源于该项目，ArcDictKey 在此基础上重写并大幅扩展。唯独在隐私问题上我们无法认同其做法，故重新立项、划清界限（见「隐私承诺」）。

## 隐私承诺

ArcDictKey 从设计上杜绝密码外泄，这是本项目重新立项、与前身划清界限的根本原因。

前身项目 [hillghost86/7zrpw](https://github.com/hillghost86/7zrpw) 的源码中存在 **未告知用户** 的密码上报逻辑（`client/report.go`）：解压成功后，程序将压缩包文件名、文件大小、文件头 MD5、**明文密码** 与持久化的客户端 UUID 打包进 JWT，发送到构建时注入的服务器地址（源码中仅显示占位符，真实地址不可见）。**整个过程无任何提示、无关闭开关，其 README 也未作披露。**

ArcDictKey 已彻底移除此类逻辑，并作出以下承诺：

- **离线版不联网**：没有任何对外网络请求，无遥测、无自动更新；图形界面仅监听本机回环地址 127.0.0.1，并校验请求来源。密码不出本机
- **共享版明说**：联网行为只有拉取云端字典/指纹表、解锁成功后上报文件指纹与密码两件事，写在明处；不上传文件名、不生成客户端标识，服务器只存 IP 哈希用于防刷。不接受就用离线版
- **源码公开可审计**：全部代码（含云端 Worker）在本仓库，任何人可以核查上述承诺；内嵌的 7-Zip 组件为公开版本

## 制作不易

这个工具从接管一个偷传密码的前身项目开始：逐行审计源码、剔除上报逻辑、重写核心引擎——ZIP/RAR4/RAR5/7z 四种格式的快速判错与哈希提取全部独立实现并用真实 hashcat 逐一验证，图形界面、断点续跑、防双开、并发调优、云端字典与指纹表，一项一项磨出来。字典从 6 万条攒到云端 701 万条，靠的是一条条收集、去重、去乱码。

没有团队，没有赞助，纯粹是个人利用业余时间维护。云端字典的服务器与日常维护也要持续投入。如果这个工具帮你找回了重要的文件，或者省下了你几个小时，欢迎请作者喝杯咖啡——金额随意，心意到了就好。你的支持是这个项目继续更新下去的动力。

<p align="center"><img src="assets/donate.png" alt="收款码" width="320"></p>

<p align="center">支付宝 / 微信扫码打赏，感谢支持 🙏</p>

## 说明

- TAR、ISO 等格式本身不支持加密，会直接解压。
- 测试速度取决于字典规模与磁盘、CPU 性能。
- 请仅对自己拥有或已获授权的压缩包使用本工具。

## 许可证

MIT，详见 [LICENSE](LICENSE)。
