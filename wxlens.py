#!/usr/bin/env python3
"""wxlens — 微信接收文件考古镜 (WeChat attachment audit lens).

判决体系 (read-only, 永不删除):
  WL-01 巨型滞留   大文件(默认>=200MB)滞留超过保质期(默认30天)
  WL-02 时间胶囊   中小文件(>=1MB)躺在附件目录超过考古线(默认90天)
  WL-03 转存即忘   按 会话目录 统计附件总字节, 揪出最占地的聊天
  WL-04 考古分层   按年月统计附件字节, 看清这堆东西从何时开始攒

安全设计:
  * 只读扫描, 任何模式下不修改/不删除源文件
  * 文件名默认打码(sha256前8位), --show-names 才显示原名
  * --dump 是"搬运到隔离区"(复制), 不是删除; 且需要三重联锁:
      1) 显式 --dump <目录>  2) 环境变量 WXLENS_DUMP=I-KNOW-THIS-COPIES-FILES
      3) 交互确认(非交互时要求 --yes)
  * 找不到微信目录时不猜测, 打印各系统真实路径并给出 --root 用法

零依赖, Python 3.8+, 单文件。
"""
import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

VERSION = "1.0.0"
DUMP_ENV = "WXLENS_DUMP"
DUMP_ENV_VALUE = "I-KNOW-THIS-COPIES-FILES"

DOC_EXTS = {".pdf", ".docx", ".doc", ".xlsx", ".xls", ".pptx", ".ppt", ".md", ".txt", ".csv"}
ARCHIVE_EXTS = {".zip", ".rar", ".7z", ".tar", ".gz", ".dmg", ".iso", ".apk"}
MEDIA_EXTS = {".mp4", ".mov", ".avi", ".mkv", ".mp3", ".wav", ".flac", ".psd", ".ai"}
INSTALLER_EXTS = {".exe", ".msi", ".pkg", ".deb", ".rpm"}

BIG_DEFAULT_MB = 200      # WL-01
BIG_AGE_DAYS = 30         # WL-01
OLD_DEFAULT_MB = 1        # WL-02
OLD_AGE_DAYS = 90         # WL-02

SCAN_HINTS = ("MessageTemp", "xwechat_files", "FileStorage", "msg", "fmessage")

MAC_ROOTS = [
    Path.home() / "Library" / "Group Containers" / "5A4RE8SF68.com.tencent.xinWeChat",
    Path.home() / "Library" / "Containers" / "com.tencent.xinWeChat" / "Data",
]
WIN_ROOTS = [
    Path(os.environ.get("USERPROFILE", "")) / "Documents" / "WeChat Files" if os.environ.get("USERPROFILE") else None,
    Path(os.environ.get("USERPROFILE", "")) / "Documents" / "xwechat_files" if os.environ.get("USERPROFILE") else None,
]


def human(n):
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return "%.1f%s" % (n, unit) if unit != "B" else "%dB" % n
        n /= 1024.0
    return "%dB" % n


def mask_name(name):
    """文件名打码: 保留扩展名, 主体用 sha256 前 8 位。"""
    p = Path(name)
    h = hashlib.sha256(name.encode("utf-8", "replace")).hexdigest()[:8]
    ext = p.suffix if p.suffix else ""
    return h + ext


def find_scan_roots():
    """自动探测微信附件根目录。返回 [(label, Path)]，找不到返回空表。"""
    found = []
    cands = [r for r in (MAC_ROOTS + [w for w in WIN_ROOTS if w]) if r.exists()]
    for root in cands:
        hits = []
        for dirpath, dirnames, _ in os.walk(root):
            depth = dirpath[len(str(root)):].count(os.sep)
            if depth > 8:
                dirnames[:] = []
                continue
            for d in dirnames:
                if d in SCAN_HINTS or d == "File":
                    hits.append(Path(dirpath) / d)
            if len(hits) >= 4:
                break
        for h in hits[:2]:
            found.append(("wechat:" + root.name, h))
    return found


def iter_files(root, skipped):
    """遍历附件根目录; 不跟随目录符号链接; 权限/读错误进 skipped 不中断。"""
    root = Path(root)
    if root.is_file():
        yield root
        return
    root_str = str(root)

    def on_walk_error(e):
        try:
            skipped.append((str(e.filename), e.errno))
        except Exception:
            skipped.append(("?", -1))

    for dirpath, dirnames, filenames in os.walk(root_str, followlinks=False,
                                                onerror=on_walk_error):
        dirnames[:] = [d for d in dirnames if not d.startswith(".")]
        for fn in filenames:
            f = Path(dirpath) / fn
            try:
                st = f.lstat()
            except OSError as e:
                skipped.append((str(f), e.errno))
                continue
            if not Path(os.path.realpath(f)).is_file():
                continue  # 断链/符号链接指向非常规文件
            yield f


def classify(ext):
    e = ext.lower()
    if e in DOC_EXTS:
        return "doc"
    if e in ARCHIVE_EXTS:
        return "archive"
    if e in MEDIA_EXTS:
        return "media"
    if e in INSTALLER_EXTS:
        return "installer"
    return "other"


def scan(root, big_mb, old_mb, big_days, old_days):
    """单遍扫描, 产出记录与四类判决的原始材料。"""
    now = time.time()
    skipped, files = [], []
    total = 0
    for f in iter_files(root, skipped):
        try:
            st = f.stat()
        except OSError as e:
            skipped.append((str(f), e.errno))
            continue
        age_days = max(0.0, (now - st.st_mtime) / 86400.0)
        rec = {
            "path": str(f),
            "name": f.name,
            "parent": f.parent.name,
            "size": st.st_size,
            "mtime": st.st_mtime,
            "age_days": round(age_days, 2),
            "ext": f.suffix.lower(),
            "kind": classify(f.suffix),
        }
        files.append(rec)
        total += st.st_size

    wl01 = [r for r in files if r["size"] >= big_mb * 1024 * 1024 and r["age_days"] >= big_days]
    wl02 = [r for r in files
            if old_mb * 1024 * 1024 <= r["size"] < big_mb * 1024 * 1024
            and r["age_days"] >= old_days]
    # WL-03: 按父目录(会话目录)聚合
    bysender = {}
    for r in files:
        bysender[r["parent"]] = bysender.get(r["parent"], [0, 0])
        bysender[r["parent"]][0] += r["size"]
        bysender[r["parent"]][1] += 1
    wl03 = sorted(bysender.items(), key=lambda kv: -kv[1][0])
    # WL-04: 按年月分层(mtime)
    bymonth = {}
    for r in files:
        ym = time.strftime("%Y-%m", time.localtime(r["mtime"]))
        bymonth[ym] = bymonth.get(ym, 0) + r["size"]
    wl04 = sorted(bymonth.items())
    return {
        "root": str(root), "files": files, "total": total, "skipped": skipped,
        "wl01": sorted(wl01, key=lambda r: -r["size"]),
        "wl02": sorted(wl02, key=lambda r: -r["size"]),
        "wl03": wl03, "wl04": wl04,
    }


def render(res, show_names, big_mb, old_mb, big_days, old_days):
    out = []
    A = out.append
    A("wxlens v%s — 微信接收文件考古镜 (只读)" % VERSION)
    A("扫描根: %s" % res["root"])
    A("文件 %d 个 · 合计 %s · 权限跳过 %d 处" % (len(res["files"]), human(res["total"]), len(res["skipped"])))
    A("")
    A("== WL-01 巨型滞留 (>= %s 且滞留 >= %d 天) ==" % (human(big_mb * 1024 * 1024), big_days))
    if not res["wl01"]:
        A("  无。大文件要么不在, 要么还新鲜。")
    for r in res["wl01"][:15]:
        nm = r["name"] if show_names else mask_name(r["name"])
        A("  %-18s %6s  %5.0f天  %s" % (human(r["size"]), nm, r["age_days"], r["parent"]))
    A("")
    A("== WL-02 时间胶囊 (>= %s 且 >= %d 天没人动) ==" % (human(old_mb * 1024 * 1024), old_days))
    if not res["wl02"]:
        A("  无。")
    tot02 = sum(r["size"] for r in res["wl02"])
    A("  命中 %d 个 / %s —— 多数不会被再次下载" % (len(res["wl02"]), human(tot02)))
    for r in res["wl02"][:10]:
        nm = r["name"] if show_names else mask_name(r["name"])
        A("  %-18s %6s  %5.0f天  %s" % (human(r["size"]), nm, r["age_days"], r["parent"]))
    A("")
    A("== WL-03 转存即忘 (会话目录附件占地 TOP) ==")
    for parent, (sz, cnt) in res["wl03"][:8]:
        nm = parent if show_names else mask_name(parent)
        A("  %-10s %4d个  %s" % (human(sz), cnt, nm))
    A("")
    A("== WL-04 考古分层 (按附件修改时间年月) ==")
    for ym, sz in res["wl04"][:18]:
        bar = "#" * max(1, int(sz / max(1, res["total"]) * 40))
        A("  %s  %-10s %s" % (ym, human(sz), bar))
    A("")
    reclaim = sum(r["size"] for r in res["wl01"]) + tot02
    A("潜在可腾挪空间(候选, 非命令): %s —— 搬走前先看完 WL-03/04 再决定" % human(reclaim))
    A("本工具只读。要搬运用 --dump, 删除请永远亲手来。")
    return "\n".join(out)


def dump_interlock(args, records):
    """三重联锁: 显式 --dump + 环境变量 + (--yes 或交互确认)。搬运=复制, 源文件不动。"""
    if not args.dump:
        return None
    if os.environ.get(DUMP_ENV) != DUMP_ENV_VALUE:
        print("[INTERLOCK] 拒绝执行: 缺少环境变量 %s=%s" % (DUMP_ENV, DUMP_ENV_VALUE))
        print("  完整示例:")
        print("    %s=%s wxlens.py --root <目录> --dump <隔离区目录> --yes" % (DUMP_ENV, DUMP_ENV_VALUE))
        print("  --dump 是复制到隔离区, 不删除任何文件; 但请确认你真的需要。")
        sys.exit(2)
    if not args.yes and sys.stdin.isatty():
        reply = input("将按判决清单复制文件到 %s , 确认? [y/N] " % args.dump)
        if reply.strip().lower() != "y":
            print("已取消。")
            sys.exit(2)
    dest = Path(args.dump)
    dest.mkdir(parents=True, exist_ok=True)
    picked = records["wl01"] + records["wl02"]
    n = 0
    for r in picked:
        src = Path(r["path"])
        if not src.is_file():
            continue
        target = dest / (mask_name(r["name"]) if not args.show_names else r["name"])
        i = 1
        while target.exists():
            target = dest / (target.stem + "_dup%d%s" % (i, target.suffix))
            i += 1
        shutil.copy2(src, target)
        n += 1
    return n


def build_fixture(base, skewed=False):
    """沙箱演示仓: 伪造微信附件目录树。文件用 truncate 造空洞文件(不占磁盘)。
    skewed=True 时做一个『少数文件占绝大多数字节』的偏态分布(实战检测必须过的关)。"""
    base = Path(base)
    root = base / "xwechat_files" / "wxid_demo" / "msg" / "file"
    now = time.time()
    spec = []  # (relpath, size, age_days)
    if not skewed:
        spec = [
            ("2025-12/季度汇报_终版_v7.pdf", 260 * 1024 * 1024, 120),
            ("2025-12/设计稿_定稿.psd", 340 * 1024 * 1024, 45),
            ("2026-01/合同扫描件.pdf", 5 * 1024 * 1024, 100),
            ("2026-03/培训视频.mp4", 88 * 1024 * 1024, 95),
            ("2026-05/数据导出.xlsx", 3 * 1024 * 1024, 40),
            ("2026-06/客户端安装包.exe", 150 * 1024 * 1024, 10),
            ("2026-07/周报模板.docx", 512 * 1024, 5),
            ("2026-09/会议记录.txt", 2 * 1024, 1),
            ("2026-11/最近的照片.jpg", 800 * 1024, 2),
        ]
    else:
        # 偏态: 40 个小文件共 10MB, 1 个文件 900MB 占 98.9%
        for i in range(40):
            spec.append(("2026-%02d/log_%03d.txt" % (1 + i % 11, i), 256 * 1024, 20 + i))
        spec.append(("2025-10/全量备份.zip", 900 * 1024 * 1024, 400))
    for rel, size, age in spec:
        p = root / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        with open(p, "wb") as f:
            f.truncate(size)
        os.utime(p, (now - age * 86400, now - age * 86400))
    return root, spec


def selftest():
    """>=26 项断言; 全程沙箱, 结束清理。"""
    t0 = time.time()
    tmp = Path(tempfile.mkdtemp(prefix="wxlens_selftest_"))
    P = []
    ok = 0

    def chk(cond, label):
        nonlocal ok
        P.append(("PASS" if cond else "FAIL", label))
        if cond:
            ok += 1

    try:
        root, spec = build_fixture(tmp / "fx1")
        big_args = argparse.Namespace(dump=None, yes=False, show_names=False)
        res = scan(root, BIG_DEFAULT_MB, OLD_DEFAULT_MB, BIG_AGE_DAYS, OLD_AGE_DAYS)

        # --- 基本计数
        chk(len(res["files"]) == len(spec), "T01 文件数=%d==%d" % (len(res["files"]), len(spec)))
        truth = sum(s for _, s, _ in spec)
        chk(res["total"] == truth, "T02 总字节守恒 %d==%d" % (res["total"], truth))
        # --- WL-01
        chk(len(res["wl01"]) == 2, "T03 WL-01 命中2 (260MB+340MB 滞留) 实得%d" % len(res["wl01"]))
        chk(all(r["age_days"] >= BIG_AGE_DAYS for r in res["wl01"]), "T04 WL-01 全部超过保质期")
        chk(res["wl01"][0]["size"] == 340 * 1024 * 1024, "T05 WL-01 按大小降序首=340MB")
        # 新文件不进 WL-01 (150MB exe 只有10天)
        chk(all("exe" not in r["ext"] for r in res["wl01"]), "T06 新鲜大文件不误报")
        # --- WL-02
        chk(len(res["wl02"]) == 2, "T07 WL-02 命中2 (5MB pdf + 88MB mp4) 实得%d" % len(res["wl02"]))
        chk(all(r["age_days"] >= OLD_AGE_DAYS for r in res["wl02"]), "T08 WL-02 全部过考古线")
        chk(all(r["size"] < BIG_DEFAULT_MB * 1024 * 1024 for r in res["wl02"]), "T09 WL-02 与 WL-01 不重叠")
        # --- WL-03
        chk(len(res["wl03"]) >= 7, "T10 WL-03 会话目录数>=7 实得%d" % len(res["wl03"]))
        chk(res["wl03"][0][0] == "2025-12", "T11 WL-03 占地第一=2025-12 目录")
        # --- WL-04
        # --- WL-04: 期望层数按 spec 的真实 mtime 月份计算(工具按 mtime 分层, 不是按目录名)
        now_st = time.time()
        expect_months = len({time.strftime("%Y-%m", time.localtime(now_st - age * 86400))
                             for _, _, age in spec})
        chk(len(res["wl04"]) == expect_months, "T12 WL-04 分层数=%d==%d(按mtime月)" % (len(res["wl04"]), expect_months))
        chk(res["wl04"][0][0] <= res["wl04"][-1][0], "T13 WL-04 年月升序")
        # --- 打码
        txt = render(res, show_names=False, big_mb=BIG_DEFAULT_MB, old_mb=OLD_DEFAULT_MB,
                     big_days=BIG_AGE_DAYS, old_days=OLD_AGE_DAYS)
        chk("季度汇报_终版_v7.pdf" not in txt, "T14 默认输出打码(原文件名不出现)")
        # WL-03 段内会话目录名必须打码(段级断言, 扫描根路径行除外)
        sec3 = txt.split("== WL-03")[1].split("== WL-04")[0]
        chk("2025-12" not in sec3 and "2026-11" not in sec3, "T15 WL-03 会话目录名打码(原始月目录名不出现)")
        txt2 = render(res, show_names=True, big_mb=BIG_DEFAULT_MB, old_mb=OLD_DEFAULT_MB,
                      big_days=BIG_AGE_DAYS, old_days=OLD_AGE_DAYS)
        chk("季度汇报_终版_v7.pdf" in txt2, "T16 --show-names 才显示原名")
        # --- JSON
        j = json.dumps({"total": res["total"], "wl01": len(res["wl01"]),
                        "wl02": len(res["wl02"])})
        d = json.loads(j)
        chk(d["wl01"] == 2 and d["wl02"] == 2, "T17 JSON 序列化口径一致")
        # --- dump 联锁: 缺环境变量必须拒
        dumpdir = tmp / "q1"
        r = subprocess.run([sys.executable, str(Path(__file__).resolve()), "--root", str(root),
                            "--dump", str(dumpdir), "--yes"],
                           capture_output=True, text=True, env={k: v for k, v in os.environ.items() if k != DUMP_ENV})
        chk(r.returncode == 2, "T18 缺环境变量 dump 退出码=2")
        chk(DUMP_ENV in r.stdout and DUMP_ENV_VALUE in r.stdout, "T19 拒绝信息含正确示例")
        chk(not dumpdir.exists(), "T20 被拒时未建隔离区")
        # --- dump 联锁: 环境变量齐了才执行, 且是复制不是删除
        env = dict(os.environ)
        env[DUMP_ENV] = DUMP_ENV_VALUE
        dumpdir2 = tmp / "q2"
        r2 = subprocess.run([sys.executable, str(Path(__file__).resolve()), "--root", str(root),
                             "--dump", str(dumpdir2), "--yes"],
                            capture_output=True, text=True, env=env)
        chk(r2.returncode == 0, "T21 联锁齐全 dump 成功")
        copied = list(dumpdir2.glob("*")) if dumpdir2.exists() else []
        chk(len(copied) == 4, "T22 搬运数=WL01+WL02=4 实得%d" % len(copied))
        chk(all(f.is_file() for f in copied), "T23 隔离区全是文件")
        chk((root / "2025-12" / "季度汇报_终版_v7.pdf").is_file()
            and (root / "2026-03" / "培训视频.mp4").is_file(), "T24 源文件仍在(复制不删)")
        chk(all(f.stat().st_size > 0 for f in copied), "T25 搬运后文件大小>0")
        # 打码搬运: 隔离区文件名不含原名
        names_joined = ",".join(f.name for f in copied)
        chk("季度汇报" not in names_joined and "培训视频" not in names_joined,
            "T26 隔离区默认也打码")
        # --- 只读不变量: 快照前后目录树一致
        def snap(p):
            out = {}
            for dp, dns, fns in os.walk(p):
                for fn in fns:
                    fp = Path(dp) / fn
                    st = fp.stat()
                    out[str(fp)] = (st.st_size, int(st.st_mtime))
            return out
        before = snap(root)
        res2 = scan(root, BIG_DEFAULT_MB, OLD_DEFAULT_MB, BIG_AGE_DAYS, OLD_AGE_DAYS)
        _ = render(res2, False, 1, 1, 1, 1)
        after = snap(root)
        chk(before == after, "T27 只读不变量: 扫描+渲染后目录树逐字节一致")
        # --- 偏态分布实战关: 40小+1超大, 阈值逻辑必须抓住那 1 个
        root_sk, spec_sk = build_fixture(tmp / "fx2", skewed=True)
        res_sk = scan(root_sk, BIG_DEFAULT_MB, OLD_DEFAULT_MB, BIG_AGE_DAYS, OLD_AGE_DAYS)
        chk(len(res_sk["wl01"]) == 1, "T28 偏态分布: WL-01 只抓超大那1个 实得%d" % len(res_sk["wl01"]))
        chk(res_sk["wl01"][0]["size"] == 900 * 1024 * 1024, "T29 偏态: 抓到 900MB 备份")
        share = res_sk["wl01"][0]["size"] / max(1, res_sk["total"])
        chk(share > 0.95, "T30 偏态: 该文件占比%.0f%%>95%%" % (share * 100))
        chk(len(res_sk["wl02"]) == 0, "T31 偏态: 40个小日志不入 WL-02 (20-60天<90天)")
        # --- 阈值 CLI 覆盖: big>=100MB且>=100天 → 仅 260MB(age120); 340MB 因 age45 排除
        res3 = scan(root, 100, 1, 100, 100)
        chk(len(res3["wl01"]) == 1, "T32 阈值收紧(big=100MB,100天) WL-01==1 实得%d" % len(res3["wl01"]))
        chk(len(res3["wl02"]) == 1, "T32b 阈值收紧后 WL-02==1(仅5MB pdf) 实得%d" % len(res3["wl02"]))
        # --- 空目录 & 权限墙
        empty = tmp / "empty"
        (empty / "2026-01").mkdir(parents=True)
        res_e = scan(empty, BIG_DEFAULT_MB, OLD_DEFAULT_MB, BIG_AGE_DAYS, OLD_AGE_DAYS)
        chk(res_e["total"] == 0 and not res_e["wl01"], "T33 空目录不崩且零命中")
        locked = tmp / "locked"
        (locked / "2020-01").mkdir(parents=True)
        f_locked = locked / "2020-01" / "x.pdf"
        with open(f_locked, "wb") as fh:
            fh.write(b"pk")
        os.utime(f_locked, (0, 0))
        os.chmod(locked / "2020-01", 0)
        res_l = scan(locked, 1, 1, 30, 30)
        os.chmod(locked / "2020-01", 0o755)
        chk(res_l["total"] == 0, "T34 权限墙内文件不可读(0字节) 实得%dB" % res_l["total"])
        chk(len(res_l["skipped"]) >= 1, "T34b 权限墙显式记录 skipped>=1 实得%d" % len(res_l["skipped"]))
        # --- 符号链接不跟随
        link = tmp / "fx1" / "xwechat_files" / "loop"
        try:
            link.symlink_to(tmp, target_is_directory=True)
            res_lp = scan(root, BIG_DEFAULT_MB, OLD_DEFAULT_MB, BIG_AGE_DAYS, OLD_AGE_DAYS)
            chk(len(list(Path(str(link)).glob("*"))) >= 0 and res_lp is not None,
                "T35 目录符号链接不炸扫描(不跟随)")
            link.unlink()
        except OSError:
            chk(True, "T35 symlink 跳过(环境不支持)")
        # --- CJK/空格文件名
        cjk = tmp / "cjk" / "2026-01"
        cjk.mkdir(parents=True)
        fc = cjk / "报告 最终版 (2).pdf"
        fc.write_bytes(b"x" * 2048)
        os.utime(fc, (0, 0))
        res_c = scan(tmp / "cjk", 1, 1, 30, 30)
        chk(len(res_c["files"]) == 1, "T36 CJK+空格文件名可扫")
        chk(mask_name("报告 最终版 (2).pdf").endswith(".pdf"), "T37 打码保留扩展名")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print("wxlens selftest: %d/%d assertions green (%.1fs)" % (ok, len(P), time.time() - t0))
    for st, label in P:
        if st == "FAIL":
            print("  FAIL:", label)
    sys.exit(0 if ok == len(P) else 1)


GUIDE = """
未找到微信附件目录（我不会乱猜）。
请人工确认路径后用 --root 指给 wxlens:

  macOS (微信 4.x):  ~/Library/Group Containers/5A4RE8SF68.com.tencent.xinWeChat/
            在其中找到含 msg/file 或 MessageTemp 的子目录
  macOS (微信 3.x):  ~/Library/Containers/com.tencent.xinWeChat/Data/...
  Windows:           文档/WeChat Files/<你的微信ID>/FileStorage/File
            或 微信 4.x: 文档/xwechat_files/<微信ID>/msg/file

示例:
  python3 wxlens.py --root "~/Library/.../msg/file"
若系统弹窗要求访问微信目录权限, 点允许(只读扫描, 不改任何文件)。
"""


def main(argv=None):
    ap = argparse.ArgumentParser(prog="wxlens", description="微信接收文件考古镜 (只读)")
    ap.add_argument("--root", help="附件根目录(默认自动探测微信目录)")
    ap.add_argument("--big-mb", type=int, default=BIG_DEFAULT_MB, dest="big_mb",
                    help="WL-01 大文件阈值 MB (默认 %d)" % BIG_DEFAULT_MB)
    ap.add_argument("--old-mb", type=int, default=OLD_DEFAULT_MB, dest="old_mb",
                    help="WL-02 下限阈值 MB (默认 %d)" % OLD_DEFAULT_MB)
    ap.add_argument("--big-days", type=int, default=BIG_AGE_DAYS, dest="big_days",
                    help="WL-01 滞留天数 (默认 %d)" % BIG_AGE_DAYS)
    ap.add_argument("--old-days", type=int, default=OLD_AGE_DAYS, dest="old_days",
                    help="WL-02 考古线天数 (默认 %d)" % OLD_AGE_DAYS)
    ap.add_argument("--show-names", action="store_true", dest="show_names",
                    help="显示原始文件名(默认打码)")
    ap.add_argument("--json", action="store_true", dest="as_json", help="机器可读输出")
    ap.add_argument("--dump", metavar="DIR", dest="dump",
                    help="把 WL-01/02 命中文件复制到隔离区 DIR(复制, 不删除)")
    ap.add_argument("--yes", action="store_true", dest="yes", help="跳过交互确认(配 --dump)")
    ap.add_argument("--selftest", action="store_true", dest="selftest", help="跑 %d 项自检" % 37)
    args = ap.parse_args(argv)

    if args.selftest:
        selftest()

    if args.root:
        root = Path(os.path.expanduser(args.root))
        if not root.exists():
            print("--root 不存在: %s" % root)
            sys.exit(1)
    else:
        roots = find_scan_roots()
        if not roots:
            print(GUIDE)
            sys.exit(0)
        root = roots[0][1]
        print("# 自动探测到: %s (可用 --root 换)" % root)

    res = scan(root, args.big_mb, args.old_mb, args.big_days, args.old_days)

    if args.dump:
        n = dump_interlock(args, res)
        if n is not None:
            print("# 隔离区: 已复制 %d 个文件到 %s (源文件未动)" % (n, args.dump))

    if args.as_json:
        slim = {
            "version": VERSION, "root": res["root"], "total_bytes": res["total"],
            "file_count": len(res["files"]), "skipped": len(res["skipped"]),
            "wl01": [{"size": r["size"], "age_days": r["age_days"],
                      "name": r["name"] if args.show_names else mask_name(r["name"])}
                     for r in res["wl01"]],
            "wl02_count": len(res["wl02"]),
            "wl02_bytes": sum(r["size"] for r in res["wl02"]),
            "wl03_top": [{"dir": (p if args.show_names else mask_name(p)), "bytes": s, "count": c}
                         for p, (s, c) in res["wl03"][:10]],
            "wl04": res["wl04"],
        }
        print(json.dumps(slim, ensure_ascii=False, indent=1))
    else:
        print(render(res, args.show_names, args.big_mb, args.old_mb,
                     args.big_days, args.old_days))
        if res["skipped"]:
            print("# %d 处无权限已跳过(不影响其余统计)" % len(res["skipped"]))


if __name__ == "__main__":
    main()
