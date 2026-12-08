#!/usr/bin/env python3
"""wxlens Gitee PATCH 公开重试(幂等) + 匿名读回验证。"""
import json
import urllib.parse
import urllib.request

TOKEN = open("/Users/len/.hermes/cache/scratch/gitee_tokens.txt").read().strip()
REPO = "wxlens"


def gitee_api(path, data=None, method="GET", timeout=45):
    url = "https://gitee.com/api/v5" + path
    if data is None:
        data = {}
    data["access_token"] = TOKEN
    body = urllib.parse.urlencode(data).encode()
    req = urllib.request.Request(url, data=body if method != "GET" else None, method=method)
    try:
        r = urllib.request.urlopen(req, timeout=timeout)
        return r.status, r.read().decode()
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()[:300]


# PATCH 公开(幂等, 必带 name)
for attempt in range(3):
    try:
        code, body = gitee_api("/repos/tomlen/%s" % REPO,
                               {"name": REPO, "private": "false"}, method="PATCH")
        d = json.loads(body) if body.startswith("{") else {}
        print("patch attempt%d: %s private=%s" % (attempt + 1, code, d.get("private")))
        if code == 200:
            break
    except Exception as e:
        print("patch attempt%d error: %s" % (attempt + 1, e))

# 匿名读回(不带 token)
for label, url in [
    ("page", "https://gitee.com/tomlen/%s" % REPO),
    ("raw-README", "https://gitee.com/tomlen/%s/raw/main/README.md" % REPO),
    ("raw-wxlens.py", "https://gitee.com/tomlen/%s/raw/main/wxlens.py" % REPO),
    ("raw-shot1", "https://gitee.com/tomlen/%s/raw/main/shots/01_selftest.png" % REPO),
]:
    try:
        r = urllib.request.urlopen(urllib.request.Request(url), timeout=30)
        ct = r.headers.get("Content-Type", "")
        print("%s: %d [%s]" % (label, r.status, ct[:40]))
    except urllib.error.HTTPError as e:
        print("%s: %d (FAIL)" % (label, e.code))
    except Exception as e:
        print("%s: ERROR %s" % (label, e))
