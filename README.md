# wxlens — 微信接收文件考古镜

> 微信 4.x 把聊天文件搬进了 `xwechat_files/<你的ID>/msg/file/`——按月分层的目录看起来清爽，
> 但三年攒下来的 2D 图纸、安装包、视频全在里面躺平。wxlens 只做一件事：
> **把它们点名道姓地列出来，标注谁在滞留、谁占地最大、这堆东西从何时开始攒。**

`v1.0.0` · 零依赖 · Python 3.8+ · 单文件 CLI · MIT · **只读，永不删除**

## 它解决什么问题

- 「磁盘快满了」→ 微信附件目录占 40GB → 文件管理器进去只会按大小排序，看不出**哪个聊天、哪个月**在膨胀
- 微信自带的存储清理按会话给总数，**不给文件清单**，你不知道删的是合同还是表情包
- 手动翻目录 → 300 个 `2025-xx` 文件夹，翻到第三层就放弃

wxlens 的四份判决（只读，任何模式不修改不删除）：

| 判决 | 含义 | 默认阈值 |
|---|---|---|
| **WL-01 巨型滞留** | 大文件 + 滞留超过保质期 | ≥200MB 且 ≥30 天没动 |
| **WL-02 时间胶囊** | 中小文件躺在附件目录过考古线 | ≥1MB 且 ≥90 天没动 |
| **WL-03 转存即忘** | 哪个会话目录占地最大 | 按目录聚合 TOP 8 |
| **WL-04 考古分层** | 这堆东西从何时开始攒 | 按文件 mtime 年月分层 |

## 快速开始

```bash
# 自动探测微信目录(找不到会打印路径引导, 不乱猜)
python3 wxlens.py

# 手动指定附件根目录
python3 wxlens.py --root ~/Library/Group\ Containers/5A4RE8SF68.com.tencent.xinWeChat/xwechat_files/<你的ID>/msg/file

# 显示原始文件名(默认全部打码成 sha256 前 8 位)
python3 wxlens.py --root <目录> --show-names

# 机器可读输出
python3 wxlens.py --root <目录> --json
```

Windows 路径一般是 `文档\xwechat_files\<ID>\msg\file`（4.x）或 `文档\WeChat Files\<ID>\FileStorage\File`（3.x）。

## 阈值随你调

```bash
python3 wxlens.py --root <目录> --big-mb 500 --big-days 60   # 只抓 500MB 以上滞留 2 个月的
python3 wxlens.py --root <目录> --old-mb 10 --old-days 180   # 考古线拉到半年
```

## 搬运隔离区（复制，不是删除）

想把 WL-01/02 的命中文件先搬出去再说？`--dump` 是**复制**到隔离目录，源文件一个不动。
它带三重联锁，防止手滑：

```bash
WXLENS_DUMP=I-KNOW-THIS-COPIES-FILES python3 wxlens.py --root <目录> --dump ~/wx_archive --yes
```

1. 必须显式给 `--dump <目录>`；
2. 必须设环境变量 `WXLENS_DUMP=I-KNOW-THIS-COPIES-FILES`（缺了直接拒绝，拒绝信息里带正确示例）；
3. 交互终端会再问一次（脚本化用 `--yes` 跳过）。

隔离区里的文件默认也打码，加 `--show-names` 才用原名。**删除永远请亲手来**——审计归审计，销毁的按钮 wxlens 拒绝替你按。

## 隐私设计

- 文件名默认打码：`季度汇报_终版_v7.pdf` → `08da0d43.pdf`（sha256 前 8 位 + 扩展名），会话目录同理
- 打码是确定性的：同一个文件名每次扫出同一个锚点，方便你对照自己终端里的 `--show-names` 输出
- 全程只读，扫描前后目录树逐字节一致（自测 T27 断言在守着）

## 自检

```bash
python3 wxlens.py --selftest
# wxlens selftest: 39/39 assertions green
```

覆盖：四判决阈值边界、打码(文件名/会话目录/隔离区)、dump 三重联锁拒绝与放行、
只读不变量、偏态分布(40 小文件+1 个 900MB 巨物，阈值逻辑只抓该抓的)、
空目录、权限墙显式跳过、符号链接不跟随、CJK/空格文件名。

## 已知边界（说在前面）

- **macOS TCC 隐私墙**：某些终端（尤其自动化进程）读 `~/Library/Group Containers/...` 会被系统拦，
  wxlens 探测不到会打印路径引导而不是报错堆栈——你自己的终端里跑通常没事，弹权限窗点允许即可
- mtime ≠ 聊天时间：文件被网盘/杀毒软件碰过 mtime 会偏移，WL-04 分层按 mtime 说话
- 只统计「文件落盘」的附件；聊天图片缩略图缓存不在探测范围（那是另一个 40GB 的故事）

## 一句话总结

审计和清理是两件事。wxlens 只管把证据拍在桌上，快门它按，扳机你自己扣。

## License

MIT
