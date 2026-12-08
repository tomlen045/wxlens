#!/usr/bin/env python3
"""构建演示沙箱(月份目录名与 mtime 一致)并捕获 wxlens 真实输出到 capture/*.txt。
全部输出是工具对真实文件系统的真实输出, 内容零编造; 沙箱树是合成夹具(模拟微信附件目录)。"""
import os
import subprocess
import sys
import time
import shutil
from pathlib import Path

DEMO = Path("/tmp/wxlens_demo")
CAP = Path("/Users/len/CodeBuddy/dx/wxlens/capture")
CAP.mkdir(exist_ok=True)
HERE = Path("/Users/len/CodeBuddy/dx/wxlens")

# 重置演示仓
shutil.rmtree(DEMO, ignore_errors=True)

root = DEMO / "xwechat_files" / "wxid_demo" / "msg" / "file"
now = time.time()
# (relpath, size, age_days) — age 换算后月份与目录名一致(今天 2026-12-08)
SPEC = [
    ("2026-10/设计稿_定稿.psd",     340 * 1024 * 1024, 49),
    ("2026-08/季度汇报_终版_v7.pdf", 260 * 1024 * 1024, 120),
    ("2026-12/客户端安装包.exe",    150 * 1024 * 1024, 10),
    ("2026-03/培训视频.mp4",        88 * 1024 * 1024, 280),
    ("2026-01/合同扫描件.pdf",      5 * 1024 * 1024, 327),
    ("2026-05/数据导出.xlsx",       3 * 1024 * 1024, 216),
    ("2026-11/最近的照片.jpg",      800 * 1024, 20),
    ("2026-12/周报模板.docx",       512 * 1024, 5),
    ("2026-12/会议记录.txt",        2 * 1024, 1),
]
for rel, size, age in SPEC:
    p = root / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    with open(p, "wb") as f:
        f.truncate(size)
    os.utime(p, (now - age * 86400, now - age * 86400))
print("fixture built:", len(SPEC), "files")

def run(label, argv, env_extra=None):
    env = dict(os.environ)
    env.pop("WXLENS_DUMP", None)
    if env_extra:
        env.update(env_extra)
    r = subprocess.run([sys.executable, str(HERE / "wxlens.py")] + argv,
                       capture_output=True, text=True, env=env, cwd=str(HERE))
    out = (r.stdout + (("\n[exit=%d]" % r.returncode) if r.returncode else "")).rstrip()
    (CAP / (label + ".txt")).write_text(out, encoding="utf-8")
    print("captured", label, len(out), "chars, exit=", r.returncode)

# 1. 自检
r = subprocess.run([sys.executable, "wxlens.py", "--selftest"],
                   capture_output=True, text=True, cwd=str(HERE))
(CAP / "01_selftest.txt").write_text("$ python3 wxlens.py --selftest\n" + r.stdout.strip(), encoding="utf-8")
print("captured 01_selftest", r.stdout.strip())

# 2. 无参数(本机自动化终端被 TCC 拦 → 引导输出, 这是真实行为)
run("02_guide", [])

R = str(root)
# 3. 主扫描(默认打码)
run("03_scan_masked", ["--root", R])
# 4. dump 缺环境变量被拒
dumpdir = str(DEMO / "quarantine")
run("04_dump_refused", ["--root", R, "--dump", dumpdir, "--yes"])
# 5. dump 联锁齐全 → 复制成功
run("05_dump_ok", ["--root", R, "--dump", dumpdir, "--yes"],
    env_extra={"WXLENS_DUMP": "I-KNOW-THIS-COPIES-FILES"})
# 6. JSON 模式
run("06_json", ["--root", R, "--json"])
# 7. 阈值收紧示例
run("07_threshold", ["--root", R, "--big-mb", "300", "--big-days", "60"])
print("ALL CAPTURED ->", CAP)
