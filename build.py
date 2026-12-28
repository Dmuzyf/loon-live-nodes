#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
抓取免费节点源 -> 转成 mihomo 配置 -> 起内核逐个测活 -> 只输出活节点订阅

用法：
  python3 build.py            # 完整跑：抓取 + 测活 + 输出 sub.txt
  python3 build.py --dry-run  # 只抓取解析，不测活
  python3 build.py --mihomo /path/to/mihomo
"""
import argparse
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor

SOURCES = [
    ("ripao", "https://raw.githubusercontent.com/ripaojiedian/freenode/main/sub"),
    ("pawdroid", "https://raw.githubusercontent.com/Pawdroid/Free-servers/main/sub"),
    ("tsfly", "https://raw.githubusercontent.com/ts-sf/fly/main/v2"),
    ("nomorewalls", "https://raw.githubusercontent.com/peasoft/NoMoreWalls/master/list.txt"),
    ("ermaozi", "https://raw.githubusercontent.com/ermaozi/get_subscribe/main/subscribe/v2ray.txt"),
    ("ssagg", "https://raw.githubusercontent.com/mahdibland/ShadowsocksAggregator/master/Eternity.txt"),
    ("freefq", "https://raw.githubusercontent.com/freefq/free/master/v2"),
]

TEST_URL = "http://www.gstatic.com/generate_204"
TEST_TIMEOUT_MS = 4000
MAX_KEEP = 120
CTRL = "127.0.0.1:19090"


def log(*a):
    print(*a, flush=True)


def fetch(url, retries=3):
    last = None
    for i in range(retries):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "curl/8.4.0"})
            with urllib.request.urlopen(req, timeout=25) as r:
                return r.read()
        except Exception as e:  # noqa: BLE001
            last = e
            time.sleep(1.5 * (i + 1))
    log(f"[warn] 抓取失败 {url}: {last}")
    return b""


def decode_payload(raw):
    """返回该源里的节点 URI 列表。内容可能是 base64 整包，也可能是纯文本。"""
    txt = raw.decode("utf-8", "ignore")
    if "://" in txt:
        return [l.strip() for l in txt.splitlines() if "://" in l]
    flat = re.sub(r"\s+", "", txt)
    try:
        dec = base64.b64decode(flat + "=" * (-len(flat) % 4)).decode("utf-8", "ignore")
    except Exception:  # noqa: BLE001
        return []
    return [l.strip() for l in dec.splitlines() if "://" in l]


def b64d(s):
    s = s.replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    try:
        return base64.b64decode(s).decode("utf-8", "ignore")
    except Exception:  # noqa: BLE001
        return ""


def qs(u):
    return {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}


def split_uri(uri):
    frag = ""
    if "#" in uri:
        uri, frag = uri.split("#", 1)
        frag = urllib.parse.unquote(frag).strip()
    p = urllib.parse.urlparse(uri)
    return frag, p.scheme.lower(), p


def parse_ss(uri, name):
    body = uri[5:]
    if "?" in body:
        body, _q = body.split("?", 1)
    note = ""
    if "#" in body:
        body, note = body.split("#", 1)
    if note:
        name = urllib.parse.unquote(note)
    if "@" in body:
        userinfo, hostport = body.rsplit("@", 1)
        dec = b64d(userinfo)
        if ":" in dec:
            method, pwd = dec.split(":", 1)
        elif ":" in userinfo:
            method, pwd = userinfo.split(":", 1)
        else:
            return None
    else:
        dec = b64d(body)
        if "@" not in dec:
            return None
        userinfo, hostport = dec.rsplit("@", 1)
        method, pwd = userinfo.split(":", 1)
    if ":" not in hostport:
        return None
    host, port = hostport.rsplit(":", 1)
    if not port.isdigit():
        return None
    return {
        "name": name, "type": "ss", "server": host.strip("[]"), "port": int(port),
        "cipher": method, "password": pwd, "udp": True,
    }


def parse_vmess(uri, name):
    dec = b64d(uri[8:])
    try:
        j = json.loads(dec)
    except Exception:  # noqa: BLE001
        return None
    try:
        host = str(j.get("add", "")).strip("[]")
        port = int(str(j.get("port", "0")).strip())
    except Exception:  # noqa: BLE001
        return None
    if not host or not port:
        return None
    p = {
        "name": j.get("ps") or name, "type": "vmess", "server": host, "port": port,
        "uuid": j.get("id", ""), "alterId": int(j.get("aid", 0) or 0),
        "cipher": j.get("scy") or "auto", "udp": True,
    }
    net = (j.get("net") or "tcp").lower()
    tls = str(j.get("tls", "")).lower() in ("tls", "reality", "true")
    sni = j.get("sni") or j.get("host") or ""
    if tls:
        p["tls"] = True
        p["skip-cert-verify"] = True
        if sni:
            p["servername"] = sni
    net = {"h2": "h2", "http": "http", "ws": "ws", "grpc": "grpc", "tcp": "tcp"}.get(net, "tcp")
    if net == "ws":
        p["network"] = "ws"
        p["ws-opts"] = {"path": j.get("path") or "/", "headers": {"Host": j.get("host") or sni or host}}
    elif net == "grpc":
        p["network"] = "grpc"
        p["grpc-opts"] = {"grpc-service-name": j.get("path") or ""}
    elif net in ("h2", "http"):
        p["network"] = "h2"
        p["h2-opts"] = {"host": [j.get("host") or host], "path": j.get("path") or "/"}
    return p


def parse_trojan(uri, name):
    frag, _, p = split_uri(uri)
    if frag:
        name = frag
    if not p.hostname or not p.port:
        return None
    q = qs(p)
    return {
        "name": name, "type": "trojan", "server": p.hostname, "port": p.port,
        "password": urllib.parse.unquote(p.username or ""),
        "sni": q.get("sni") or q.get("peer") or p.hostname,
        "skip-cert-verify": True, "udp": True,
    }


def parse_vless(uri, name):
    frag, _, p = split_uri(uri)
    if frag:
        name = frag
    if not p.hostname or not p.port or not p.username:
        return None
    q = qs(p)
    sec = (q.get("security") or "none").lower()
    net = (q.get("type") or q.get("net") or "tcp").lower()
    out = {
        "name": name, "type": "vless", "server": p.hostname, "port": p.port,
        "uuid": urllib.parse.unquote(p.username), "udp": True,
    }
    flow = q.get("flow")
    if flow:
        out["flow"] = flow
    if sec in ("tls", "xtls", "reality"):
        out["tls"] = True
        out["skip-cert-verify"] = True
        out["servername"] = q.get("sni") or q.get("host") or p.hostname
        out["client-fingerprint"] = q.get("fp") or "chrome"
        if sec == "reality":
            out["reality-opts"] = {"public-key": q.get("pbk", ""), "short-id": q.get("sid", "")}
    if net == "ws":
        out["network"] = "ws"
        out["ws-opts"] = {"path": q.get("path") or "/", "headers": {"Host": q.get("host") or out.get("servername") or p.hostname}}
    elif net == "grpc":
        out["network"] = "grpc"
        out["grpc-opts"] = {"grpc-service-name": q.get("serviceName") or q.get("service_name") or ""}
    elif net in ("h2", "http"):
        out["network"] = "h2"
        out["h2-opts"] = {"host": [q.get("host") or p.hostname], "path": q.get("path") or "/"}
    elif net == "httpupgrade":
        out["network"] = "ws"
        out["ws-opts"] = {"path": q.get("path") or "/", "headers": {"Host": q.get("host") or p.hostname}, "v2ray-http-upgrade": True}
    return out


def parse_hy2(uri, name):
    frag, _, p = split_uri(uri)
    if frag:
        name = frag
    if not p.hostname or not p.port:
        return None
    q = qs(p)
    pwd = urllib.parse.unquote(p.username or "") or (p.password or "")
    out = {
        "name": name, "type": "hysteria2", "server": p.hostname, "port": p.port,
        "password": pwd, "sni": q.get("sni") or p.hostname, "skip-cert-verify": True,
    }
    if q.get("obfs"):
        out["obfs"] = q["obfs"]
        out["obfs-password"] = q.get("obfs-password", "")
    return out


def parse_anytls(uri, name):
    frag, _, p = split_uri(uri)
    if frag:
        name = frag
    if not p.hostname or not p.port:
        return None
    q = qs(p)
    return {
        "name": name, "type": "anytls", "server": p.hostname, "port": p.port,
        "password": urllib.parse.unquote(p.username or ""),
        "sni": q.get("sni") or p.hostname, "skip-cert-verify": True,
    }


PARSERS = {
    "ss": parse_ss, "vmess": parse_vmess, "trojan": parse_trojan,
    "vless": parse_vless, "hysteria2": parse_hy2, "hy2": parse_hy2, "anytls": parse_anytls,
}


def parse_one(uri):
    scheme = uri.split("://", 1)[0].lower()
    fn = PARSERS.get(scheme)
    if not fn:
        return None
    try:
        d = fn(uri, "n")
    except Exception:  # noqa: BLE001
        return None
    if not d or not d.get("server") or not d.get("port"):
        return None
    if not d.get("name") or d["name"] in ("n", ""):
        d["name"] = f"{d['server']}:{d['port']}"
    return d


def stable_name(d):
    """名字里带一个 endpoint 哈希后缀：同一节点每小时重跑名字不变，Loon 不会丢你的选择。"""
    ident = f"{d['type']}|{d['server']}|{d['port']}|{d.get('uuid') or d.get('password') or ''}"
    h = hashlib.sha1(ident.encode()).hexdigest()[:4]
    return f"{d['name']}-{h}"[:60]


def build_config(proxies):
    return {
        "mixed-port": 17890,
        "allow-lan": False,
        "mode": "global",
        "log-level": "error",
        "external-controller": CTRL,
        "proxies": proxies,
        "proxy-groups": [],
        "rules": ["MATCH,DIRECT"],
    }


def api_get(path):
    req = urllib.request.Request(f"http://{CTRL}{path}")
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read().decode())


def test_proxy(name):
    q = urllib.parse.quote(name, safe="")
    for _ in range(2):
        try:
            j = api_get(f"/proxies/{q}/delay?timeout={TEST_TIMEOUT_MS}&url={urllib.parse.quote(TEST_URL, safe='')}")
            d = j.get("delay")
            if isinstance(d, int) and d > 0:
                return d
        except Exception:  # noqa: BLE001
            time.sleep(0.5)
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--mihomo", default="./mihomo")
    args = ap.parse_args()

    outdir = os.path.dirname(os.path.abspath(__file__))

    uris, seen, stat = [], set(), {}
    for name, url in SOURCES:
        raw = fetch(url)
        items = decode_payload(raw) if raw else []
        kept = 0
        for u in items:
            key = u.strip()
            if key in seen:
                continue
            seen.add(key)
            uris.append(key)
            kept += 1
        stat[name] = (len(items), kept)
        log(f"[src] {name:12s} 抓到 {len(items):4d} 条，新增 {kept:4d}")

    log(f"[src] 去重后共 {len(uris)} 条")

    proxies, keep_uri, kind, used = [], [], {}, set()
    for u in uris:
        d = parse_one(u)
        if not d:
            continue
        name = stable_name(d)
        while name in used:
            name = stable_name(d)[:-4] + hashlib.sha1((u + str(len(used))).encode()).hexdigest()[:4]
        used.add(name)
        d["name"] = name
        proxies.append(d)
        keep_uri.append((name, u))
        kind[d["type"]] = kind.get(d["type"], 0) + 1

    log(f"[parse] 可解析 {len(proxies)} 条 -> {kind}")
    if not proxies:
        log("[fatal] 没有可解析节点")
        return 1

    cfg_path = os.path.join(outdir, "config.json")
    with open(cfg_path, "w", encoding="utf-8") as f:
        json.dump(build_config(proxies), f, ensure_ascii=False)

    if args.dry_run:
        log("[dry-run] 已写出 config.json，跳过测活")
        return 0

    proc = subprocess.Popen(
        [args.mihomo, "-d", os.path.join(tempfile.gettempdir(), "mihomo-run"), "-f", cfg_path],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        for _ in range(30):
            try:
                api_get("/version")
                break
            except Exception:  # noqa: BLE001
                time.sleep(1)
        else:
            log("[fatal] 内核未就绪")
            return 1

        names = [p["name"] for p in proxies]
        results = {}
        with ThreadPoolExecutor(max_workers=32) as ex:
            for name, delay in zip(names, ex.map(test_proxy, names)):
                if delay:
                    results[name] = delay
        log(f"[test] 首轮活节点 {len(results)}/{len(names)}")

        # 第二轮复测：只留两轮都通的，剔除抽风节点
        cand = [n for n, _ in sorted(results.items(), key=lambda kv: kv[1])][:80]
        with ThreadPoolExecutor(max_workers=16) as ex:
            for name, delay in zip(cand, ex.map(test_proxy, cand)):
                if delay:
                    results[name] = delay
                else:
                    results.pop(name, None)
        log(f"[test] 复测后稳定活节点 {len(results)}")

        ep_map = {p["name"]: (p["server"], p["port"]) for p in proxies}
        uri_map = dict(keep_uri)
        alive, seen_ep = [], set()
        for n, d in sorted(results.items(), key=lambda kv: kv[1]):
            ep = ep_map[n]
            if ep in seen_ep:
                continue
            seen_ep.add(ep)
            alive.append((n, d))
            if len(alive) >= MAX_KEEP:
                break

        alive_uris = [uri_map[n] for n, _ in alive]
        b64 = base64.b64encode("\n".join(alive_uris).encode()).decode()

        with open(os.path.join(outdir, "sub.txt"), "w", encoding="utf-8") as f:
            f.write(b64)
        with open(os.path.join(outdir, "alive.txt"), "w", encoding="utf-8") as f:
            f.write(f"# 更新时间 {time.strftime('%Y-%m-%d %H:%M:%S UTC', time.gmtime())}\n")
            f.write(f"# 活节点 {len(alive)}/{len(names)}\n")
            for n, d in alive:
                f.write(f"{d:5d}ms  {n}\n")
        with open(os.path.join(outdir, "stats.json"), "w", encoding="utf-8") as f:
            json.dump({
                "updated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                "sources": {k: {"fetched": v[0], "new": v[1]} for k, v in stat.items()},
                "parsed": len(proxies),
                "alive_total": len(results),
                "kept": len(alive),
                "kinds": kind,
                "best": [{"name": n, "delay": d} for n, d in alive[:20]],
            }, f, ensure_ascii=False, indent=2)

        for n, d in alive[:10]:
            log(f"  {d:5d}ms  {n}")
        log(f"[out] sub.txt 写出 {len(alive_uris)} 个节点")
        return 0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=8)
        except Exception:  # noqa: BLE001
            proc.kill()


if __name__ == "__main__":
    sys.exit(main())
