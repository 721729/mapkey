#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mapkey.py — 地图 API Key 泄露检测工具（CLI，纯标准库，无需 pip 安装）

判定分级
--------
  VALID    key 有效且当前接口调用成功（能直接消耗额度）

作者: 为「地图 Key 泄露(资源消耗)」场景定制
"""

from __future__ import annotations

import argparse
import csv
import gzip
import html as html_mod
import json
import os
import re
import ssl
import sys
import threading
import time
import zlib
from collections import Counter, OrderedDict
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from datetime import datetime
from typing import Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, quote, urljoin, urlparse
from urllib.request import HTTPSHandler, ProxyHandler, Request, build_opener

try:                       # 有 requests 就用（超时/连接复用更省心），没有自动退回标准库
    import requests as _requests  # type: ignore
    _HAS_REQUESTS = True
except Exception:          # noqa: BLE001
    _requests = None       # type: ignore
    _HAS_REQUESTS = False

VERSION = "1.0.0"

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36")

MAX_PAGE_BYTES = 4 * 1024 * 1024      # 单页最多读 4MB
MAX_SCAN_CHARS = 3 * 1024 * 1024      # 单页最多正则扫描 3MB

PROVIDER_NAMES = {
    "amap": "高德",
    "baidu": "百度",
    "tencent": "腾讯",
    "tianditu": "天地图",
    "google": "谷歌",
}
PROVIDERS_ALL = ["amap", "baidu", "tencent", "tianditu", "google"]
PROVIDERS_CORE = ["amap", "baidu", "tencent"]

VERDICT_RANK = {"VALID": 5, "LIMITED": 4, "QUOTA": 3, "UNKNOWN": 2, "ERROR": 1, "INVALID": 0}
# 汇总多个接口结论时的优先级：先看"确实能用"，再看"确实不存在"，最后才是说不清
VERDICT_PRIORITY = ["VALID", "LIMITED", "QUOTA", "INVALID", "UNKNOWN", "ERROR"]


def _aggregate(results: List["Verdict"]) -> "Verdict":
    if not results:
        return Verdict("", "", "UNKNOWN", "", "", "无结果")
    for want in VERDICT_PRIORITY:
        for r in results:
            if r.verdict == want:
                return r
    return results[0]

# 厂商明确表示"key 不存在"的返回码：命中即不必再换接口试
DEFINITIVE_INVALID = {
    "amap": {"10001", "ErrorKey"},
    "baidu": {"200"},
    "tencent": {"190", "311"},
}


# --------------------------------------------------------------------------- #
# HTTP
# --------------------------------------------------------------------------- #
@dataclass
class HttpResult:
    ok: bool
    status: int
    text: str
    url: str
    error: str = ""
    size: int = 0

    @property
    def json(self):
        return as_json(self.text)


_SSL_CTX: Dict[bool, ssl.SSLContext] = {}
_SSL_LOCK = threading.Lock()


def _ssl_ctx(verify: bool) -> ssl.SSLContext:
    with _SSL_LOCK:
        ctx = _SSL_CTX.get(verify)
        if ctx is None:
            ctx = ssl.create_default_context()
            if not verify:
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
            _SSL_CTX[verify] = ctx
    return ctx


def decode_body(raw: bytes, ctype: str = "") -> str:
    charset = None
    if ctype:
        m = re.search(r"charset=[\"']?([\w\-]+)", ctype, re.I)
        if m:
            charset = m.group(1)
    order = ([charset] if charset else []) + ["utf-8", "gb18030", "gbk", "big5", "latin-1"]
    for enc in order:
        try:
            return raw.decode(enc)
        except Exception:
            continue
    return raw.decode("utf-8", "replace")


def _default_headers(headers: Optional[Dict[str, str]] = None) -> Dict[str, str]:
    hdr = {
        "User-Agent": UA,
        "Accept": "text/html,application/xhtml+xml,application/json,*/*;q=0.8",
        "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
        "Accept-Encoding": "gzip, deflate",
        "Connection": "close",
    }
    if headers:
        hdr.update(headers)
    return hdr


def _get_requests(url: str, hdr: Dict[str, str], timeout: float, connect_timeout: float,
                  verify: bool, proxy: str, max_bytes: int) -> HttpResult:
    kwargs = {
        "headers": hdr,
        "timeout": (connect_timeout, timeout),
        "verify": verify,
        "allow_redirects": True,
        "stream": True,
    }
    if proxy:
        kwargs["proxies"] = {"http": proxy, "https": proxy}
    with _requests.get(url, **kwargs) as r:            # type: ignore[union-attr]
        raw = r.raw.read(max_bytes, decode_content=True) or b""
        return HttpResult(True, r.status_code, decode_body(raw, r.headers.get("Content-Type", "")),
                          r.url or url, "", len(raw))


def _get_urllib(url: str, hdr: Dict[str, str], timeout: float, verify: bool,
                proxy: str, max_bytes: int) -> HttpResult:
    req = Request(url, headers=hdr)
    handlers = [HTTPSHandler(context=_ssl_ctx(verify))]
    if proxy:
        handlers.append(ProxyHandler({"http": proxy, "https": proxy}))
    opener = build_opener(*handlers)
    with opener.open(req, timeout=timeout) as resp:
        raw = _decompress(resp.read(max_bytes + 1)[:max_bytes],
                          resp.headers.get("Content-Encoding", ""))
        return HttpResult(True, resp.status, decode_body(raw, resp.headers.get("Content-Type", "")),
                          resp.geturl() or url, "", len(raw))


def http_get(url: str, timeout: float = 5.0, headers: Optional[Dict[str, str]] = None,
             verify: bool = False, proxy: str = "", max_bytes: int = MAX_PAGE_BYTES,
             retries: int = 2, connect_timeout: float = 3.0,
             backend: str = "auto", deadline: float = 0.0) -> HttpResult:
    """GET + 重试。HTTP 4xx/5xx 只要有 body 也返回 ok=True（很多站点 403 页面里也带 key）。

    实测不少目标存在 SYN 丢包（connect 卡住），所以连接超时与读取超时分开，且默认重试 2 次。
    deadline 是"这个目标整体的截止时间戳"，到点立刻放弃，避免个别站把整批拖死。
    """
    if deadline and time.time() >= deadline:
        return HttpResult(False, 0, "", url, "该目标已超时，跳过", 0)
    if deadline:
        left = max(1.0, deadline - time.time())
        timeout = min(timeout, left)
        connect_timeout = min(connect_timeout, timeout)
    hdr = _default_headers(headers)
    use_req = _HAS_REQUESTS and backend != "urllib"
    last_err = ""
    for attempt in range(max(0, retries) + 1):
        try:
            if use_req:
                return _get_requests(url, hdr, timeout, connect_timeout, verify, proxy, max_bytes)
            return _get_urllib(url, hdr, timeout, verify, proxy, max_bytes)
        except HTTPError as e:
            try:
                raw = _decompress(e.read(max_bytes + 1)[:max_bytes],
                                  e.headers.get("Content-Encoding", "") if e.headers else "")
                ctype = e.headers.get("Content-Type", "") if e.headers else ""
                return HttpResult(True, int(e.code), decode_body(raw, ctype),
                                  e.geturl() or url, "", len(raw))
            except Exception as e2:  # noqa: BLE001
                last_err = f"HTTP {getattr(e, 'code', '?')}: {e2}"
        except (URLError, OSError, ValueError) as e:
            last_err = f"{type(e).__name__}: {getattr(e, 'reason', e)}"
        except Exception as e:  # noqa: BLE001
            last_err = f"{type(e).__name__}: {str(e)[:120]}"
        if attempt < retries:
            time.sleep(0.35)
    return HttpResult(False, 0, "", url, last_err, 0)


def _decompress(raw: bytes, encoding: str) -> bytes:
    enc = (encoding or "").lower()
    try:
        if "gzip" in enc:
            return gzip.decompress(raw)
        if "deflate" in enc:
            try:
                return zlib.decompress(raw)
            except zlib.error:
                return zlib.decompress(raw, -zlib.MAX_WBITS)
    except Exception:  # noqa: BLE001
        return raw
    return raw


def as_json(text: str):
    t = (text or "").strip()
    if not t:
        return None
    if t[0] not in "{[":
        m = re.match(r"^[\w$.]+\s*\(\s*([\{\[].*[\}\]])\s*\)\s*;?\s*$", t, re.S)
        if m:
            t = m.group(1)
    try:
        return json.loads(t)
    except Exception:
        return None


# --------------------------------------------------------------------------- #
# 厂商识别 / 提取
# --------------------------------------------------------------------------- #
VENDOR_HOST_PATTERNS: List[Tuple[re.Pattern, str]] = [
    (re.compile(r"(^|\.)map\.qq\.com$"), "tencent"),
    (re.compile(r"(^|\.)apis\.map\.qq\.com$"), "tencent"),
    (re.compile(r"(^|\.)sdk\.map\.qq\.com$"), "tencent"),
    (re.compile(r"(^|\.)map\.amap\.com$"), "amap"),
    (re.compile(r"(^|\.)webapi\.amap\.com$"), "amap"),
    (re.compile(r"(^|\.)restapi\.amap\.com$"), "amap"),
    (re.compile(r"(^|\.)amap\.com$"), "amap"),
    (re.compile(r"(^|\.)api\.map\.baidu\.com$"), "baidu"),
    (re.compile(r"(^|\.)map\.baidu\.com$"), "baidu"),
    (re.compile(r"(^|\.)api\.tianditu\.gov\.cn$"), "tianditu"),
    (re.compile(r"(^|\.)t\d\.tianditu\.gov\.cn$"), "tianditu"),
    (re.compile(r"(^|\.)maps\.googleapis\.com$"), "google"),
    (re.compile(r"(^|\.)maps\.google\.com$"), "google"),
]

KEY_PARAMS = {"key", "ak", "tk", "apikey", "api_key", "appkey", "app_key",
              "access_key", "mapkey", "map_key", "jsapi_key"}

URL_RE = re.compile(r"(?:https?:)?//[^\s\"'<>\\`]+", re.I)
SCRIPT_SRC_RE = re.compile(r"<script[^>]+?src\s*=\s*[\"']?([^\"'\s>]+)", re.I)

TENCENT_KEY_RE = re.compile(r"(?<![0-9A-Za-z\-])([0-9A-Z]{5}(?:-[0-9A-Z]{5}){4,6})(?![0-9A-Za-z\-])")
GOOGLE_KEY_RE = re.compile(r"(AIza[0-9A-Za-z_\-]{35})")
HEX32_RE = re.compile(r"(?<![0-9A-Za-z])([0-9A-Fa-f]{32})(?![0-9A-Za-z])")
ALNUM32_RE = re.compile(r"(?<![0-9A-Za-z])([0-9A-Za-z]{32})(?![0-9A-Za-z])")
ASSIGN_RE = re.compile(
    r"(?i)(?<![0-9A-Za-z_])(?:key|ak|tk|apikey|api_key|app_?key|access_?key|jsapi_?key)"
    r"\s*[:=]\s*[\"']([0-9A-Za-z_\-]{12,80})[\"']"
)

CONTEXT_HINTS = [
    (("map.qq.com", "apis.map.qq.com", "tmap", "腾讯地图", "腾讯位置", "qqmap"), "tencent"),
    (("webapi.amap.com", "amap.com", "amap", "高德", "高德地图"), "amap"),
    (("api.map.baidu.com", "baidu.com", "bmap", "百度地图", "百度"), "baidu"),
    (("tianditu", "天地图"), "tianditu"),
    (("googleapis", "google maps", "谷歌地图"), "google"),
]

NOT_A_KEY = {"undefined", "null", "none", "true", "false", "nan", "yourkey", "your_key",
             "your_apikey", "xxxxxxxx", "00000000000000000000000000000000"}


def vendor_of_host(host: str) -> str:
    host = (host or "").lower().strip(".")
    for pat, prov in VENDOR_HOST_PATTERNS:
        if pat.search(host):
            return prov
    return ""


def normalize_text(text: str) -> str:
    """反转义：HTML 实体、JS 转义斜杠/&/= 等，让被混淆的 URL 现形。"""
    t = text
    for _ in range(2):
        t = html_mod.unescape(t)
    t = (t.replace("\\/", "/")
          .replace("\\u0026", "&").replace("\\u002F", "/").replace("\\u002f", "/")
          .replace("\\u003d", "=").replace("\\u002f", "/")
          .replace("\\x26", "&").replace("\\x3d", "=").replace("\\x2f", "/")
          .replace("&#38;", "&").replace("&amp;", "&"))
    return t


def looks_like_key(v: str) -> bool:
    v = (v or "").strip()
    if not (8 <= len(v) <= 80):
        return False
    if v.lower() in NOT_A_KEY:
        return False
    if not re.fullmatch(r"[0-9A-Za-z_\-\.]+", v):
        return False
    if v.isdigit():                      # key=1000 这类参数不是 key
        return False
    return True


def context_provider(text: str, idx: int, window: int = 240) -> str:
    seg = text[max(0, idx - window): idx + window].lower()
    best = ""
    for hints, prov in CONTEXT_HINTS:
        if any(h in seg for h in hints):
            # 命中顺序即优先级，取最靠前的一处命中位置
            pos = min(seg.find(h) for h in hints if h in seg)
            if not best or pos < best[0]:
                best = (pos, prov)
    return best[1] if best else ""


@dataclass
class Hit:
    provider: str          # amap / baidu / tencent / tianditu / google / unknown
    key: str
    source: str            # 发现位置（页面 URL 或 JS 文件 URL + 偏移）
    kind: str = "unknown"  # jsapi / webapi / unknown
    strength: str = "weak"  # strong=厂商 URL / 厂商专属格式；weak=靠上下文或赋值语句猜的


def kind_of_url(pu) -> str:
    path = (pu.path or "").lower()
    if "/api/js" in path or "/api/gljs" in path or "/api/maps" in path or "/jsapi" in path:
        return "jsapi"
    if path.startswith("/ws/") or "/ws/" in path:
        return "webapi"
    if "restapi" in (pu.hostname or ""):
        return "webapi"
    if path in ("/api", "/maps"):
        return "jsapi"
    return "unknown"


def extract_hits(text: str, source: str, pattern: str = "normal") -> List[Hit]:
    """从页面/JS 文本里挖出 (厂商, key)。"""
    norm = normalize_text(text or "")[:MAX_SCAN_CHARS]
    hits: "OrderedDict[Tuple[str, str], Hit]" = OrderedDict()

    def add(prov: str, key: str, src: str, kind: str = "unknown", strength: str = "weak") -> None:
        key = key.strip().strip(".,;\"'")
        if not looks_like_key(key):
            return
        k = (prov or "unknown", key)
        if k not in hits:
            hits[k] = Hit(prov or "unknown", key, src, kind, strength)
        elif strength == "strong":
            hits[k].strength = "strong"

    # 1) 厂商 URL 里的 key/ak/tk —— 最可靠，能直接定位厂商
    for m in URL_RE.finditer(norm):
        raw = m.group(0).rstrip(".,;:\"')]}>")
        if raw.startswith("//"):
            raw = "https:" + raw
        try:
            pu = urlparse(raw)
        except ValueError:
            continue
        host = (pu.hostname or "").lower()
        prov = vendor_of_host(host)
        if not prov:
            continue
        for name, vals in parse_qs(pu.query, keep_blank_values=True).items():
            if name.lower() not in KEY_PARAMS:
                continue
            for v in vals:
                add(prov, v, source, kind_of_url(pu), "strong")

    if pattern == "strict":
        return list(hits.values())

    # 2) 厂商专属 key 格式（格式唯一，可直接定厂商）
    for m in TENCENT_KEY_RE.finditer(norm):
        add("tencent", m.group(1), f"{source}#pos={m.start()}", "unknown", "strong")
    for m in GOOGLE_KEY_RE.finditer(norm):
        add("google", m.group(1), f"{source}#pos={m.start()}", "unknown", "strong")

    # 3) 32 位 key：靠上下文判断厂商，判断不出来就标 unknown（后面全厂商试）
    for rx in (HEX32_RE, ALNUM32_RE):
        for m in rx.finditer(norm):
            key = m.group(1)
            prov = context_provider(norm, m.start())
            add(prov or "unknown", key, f"{source}#pos={m.start()}", "unknown")

    # 4) 赋值语句 key: "xxx" / ak = 'xxx'（normal 模式就开，误报后由验证阶段过滤）
    for m in ASSIGN_RE.finditer(norm):
        key = m.group(1)
        prov = context_provider(norm, m.start())
        add(prov or "unknown", key, f"{source}#pos={m.start()}", "unknown")

    if pattern == "loose":
        # 裸 32 位之外的宽松抓取：任意 16~64 位带 key/ak 语义的串已在第 4 步覆盖
        pass

    return list(hits.values())


# --------------------------------------------------------------------------- #
# 验证：厂商接口 + 返回码判定
# --------------------------------------------------------------------------- #
@dataclass
class Probe:
    name: str
    url: str            # 用 {key} 占位
    style: str          # 解析方式
    kind: str = "webapi"   # 该接口适合的 key 类型
    bad_key: str = "00000000000000000000000000000000"

    def build(self, key: str) -> str:
        return self.url.replace("{key}", quote(key, safe="-_.~"))


PROBES: "OrderedDict[str, List[Probe]]" = OrderedDict([
    ("amap", [
        Probe("amap_web", "https://restapi.amap.com/v3/direction/walking"
                          "?origin=116.434307,39.90909&destination=116.434446,39.90816&key={key}",
              "amap_v3"),
        Probe("amap_js_regeo", "https://restapi.amap.com/v3/geocode/regeo?key={key}"
                               "&s=rsv3&location=116.434446,39.90816&platform=JS", "amap_v3"),
        Probe("amap_jsapi", "https://webapi.amap.com/maps?v=2.0&key={key}", "amap_jsload",
              kind="jsapi", bad_key="BADKEYTEST123"),
        Probe("amap_truck", "https://restapi.amap.com/v4/direction/truck?width=2.5&strategy=5"
                            "&size=2&weight=10&axis=2&origin=116.481008%2C39.989625"
                            "&destination=116.414217%2C40.061741&height=1.6&load=0.9&key={key}",
              "amap_v4"),
        Probe("amap_mini", "https://restapi.amap.com/v3/geocode/regeo?key={key}"
                           "&location=117.19674%2C39.14784&extensions=all&s=rsx&platform=WXJS"
                           "&appname=c589cf63f592ac13bcab35f8cd18f495&sdkversion=1.2.0"
                           "&logversion=2.0", "amap_v3"),
    ]),
    ("baidu", [
        Probe("baidu_place_search", "https://api.map.baidu.com/place/v2/search"
                                    "?query=ATM%E6%9C%BA&region=%E5%8C%97%E4%BA%AC"
                                    "&output=json&ak={key}", "baidu"),
        Probe("baidu_geocoder", "https://api.map.baidu.com/geocoder/v2/"
                                "?address=%E5%8C%97%E4%BA%AC&output=json&ak={key}", "baidu"),
        Probe("baidu_place_detail", "https://api.map.baidu.com/place/v2/detail"
                                    "?uid=435d7aea036e54355abbbcc8&output=json&scope=2&ak={key}",
              "baidu"),
        Probe("baidu_place_ios", "https://api.map.baidu.com/place/v2/search"
                                 "?query=ATM%E6%9C%BA&region=%E5%8C%97%E4%BA%AC&output=json"
                                 "&ak={key}&os=12.5.6&mcode=com.didapinche.taxi", "baidu"),
    ]),
    ("tencent", [
        Probe("tencent_place", "https://apis.map.qq.com/ws/place/v1/search"
                               "?keyword=%E9%85%92%E5%BA%97&boundary=nearby(39.908491,116.374328,1000)"
                               "&key={key}", "tencent",
              bad_key="00000-00000-00000-00000-00000-00000"),
        Probe("tencent_geocoder", "https://apis.map.qq.com/ws/geocoder/v1/"
                                  "?location=39.908491,116.374328&key={key}", "tencent",
              bad_key="00000-00000-00000-00000-00000-00000"),
        Probe("tencent_distance", "https://apis.map.qq.com/ws/distance/v1/matrix?mode=driving"
                                  "&from=39.908491,116.374328&to=39.9,116.4&key={key}", "tencent",
              bad_key="00000-00000-00000-00000-00000-00000"),
    ]),
    ("tianditu", [
        Probe("tianditu_geocoder", "https://api.tianditu.gov.cn/geocoder"
                                   "?ds=%7B%22keyWord%22%3A%22%E5%8C%97%E4%BA%AC%22%7D"
                                   "&tk={key}", "tianditu"),
    ]),
    ("google", [
        Probe("google_geocode", "https://maps.googleapis.com/maps/api/geocode/json"
                                "?address=Beijing&key={key}", "google",
              bad_key="AIzaSyA00000000000000000000000000000000"),
    ]),
])

# 高德 infocode
AMAP_CODES = {
    "10000": ("VALID", "OK"),
    "10001": ("INVALID", "INVALID_USER_KEY 无效的 key"),
    "10002": ("UNKNOWN", "SERVICE_NOT_AVAILABLE 服务不可用"),
    "10003": ("QUOTA", "DAILY_QUERY_OVER_LIMIT 日调用量超限"),
    "10004": ("QUOTA", "ACCESS_TOO_FREQUENT 单位时间访问过于频繁"),
    "10005": ("LIMITED", "INVALID_USER_IP IP 白名单/来源校验失败"),
    "10006": ("LIMITED", "INVALID_USER_DOMAIN 域名白名单校验失败"),
    "10007": ("LIMITED", "INVALID_USER_SIGNATURE 数字签名校验失败"),
    "10008": ("LIMITED", "INVALID_USER_SCODE 安全码校验失败"),
    "10009": ("LIMITED", "USERKEY_PLAT_NOMATCH key 真实存在，但与绑定平台不符"
                         "（常见于 Web 端 JS key 打到 Web 服务接口）"),
    "10010": ("LIMITED", "USERKEY_VERIFY_FAIL 云图 key 校验失败"),
    "10012": ("LIMITED", "INSUFFICIENT_PRIVILEGES 权限不足（未开通该服务）"),
    "10013": ("LIMITED", "USER_KEY_RECYCLED key 已被回收/封禁"),
    "10019": ("LIMITED", "所属功能未授权"),
    "10021": ("QUOTA", "CUQPS_HAS_EXCEEDED_THE_LIMIT 并发/QPS 超限"),
    "10029": ("QUOTA", "ABROAD_DAILY_QUERY_OVER_LIMIT 海外日调用量超限"),
    "10041": ("QUOTA", "账号维度日调用量超限"),
    "10044": ("QUOTA", "账号维度日调用量超限"),
    "10045": ("QUOTA", "IP 维度日调用量超限"),
}

# 百度 status
BAIDU_CODES = {
    "0": ("VALID", "ok"),
    "200": ("INVALID", "APP 不存在，AK 有误"),
    "201": ("LIMITED", "APP 被用户自己禁用"),
    "240": ("LIMITED", "APP 服务被禁用 / 未授权该接口"),
    "302": ("QUOTA", "天配额超限"),
    "401": ("QUOTA", "并发配额超限"),
}

# 腾讯 status（官方状态码表）
TENCENT_CODES = {
    "0": ("VALID", "Success"),
    "110": ("LIMITED", "请求来源未被授权"),
    "111": ("LIMITED", "签名验证失败"),
    "112": ("LIMITED", "IP 未被授权"),
    "113": ("LIMITED", "此功能未被授权"),
    "120": ("QUOTA", "key 每秒请求量已达上限"),
    "121": ("QUOTA", "key 每日调用量已达上限"),
    "160": ("UNKNOWN", "sig 参数不支持此请求类型"),
    "161": ("UNKNOWN", "sig 参数不支持和非 object 的 POST JSON 一起使用"),
    "190": ("INVALID", "无效的 KEY"),
    "199": ("LIMITED", "此 key 未开启 WebService 功能"),
    "301": ("UNKNOWN", "缺少必要字段 key"),
    "306": ("UNKNOWN", "请求有护持信息，需签名校验"),
    "310": ("UNKNOWN", "参数格式错误"),
    "311": ("INVALID", "key 格式错误"),
    "400": ("UNKNOWN", "参数无法解码"),
    "402": ("UNKNOWN", "提交的数据格式错误"),
}


@dataclass
class Verdict:
    provider: str
    key: str
    verdict: str = "UNKNOWN"
    probe: str = ""
    code: str = ""
    message: str = ""
    detail: str = ""
    http_status: int = 0
    url: str = ""          # 判定成功的那条接口 URL（key 已填好），可直接贴浏览器复现

    @property
    def rank(self) -> int:
        return VERDICT_RANK.get(self.verdict, 0)

    @property
    def is_valid(self) -> bool:
        return self.verdict in ("VALID", "LIMITED", "QUOTA")


def _from_table(code: str, table: Dict[str, Tuple[str, str]], raw_msg: str = "") -> Tuple[str, str]:
    if code in table:
        v, meaning = table[code]
        return v, (f"{meaning}" + (f" | {raw_msg}" if raw_msg and raw_msg not in meaning else ""))
    return "UNKNOWN", raw_msg or "未收录的返回码"


def classify(probe: Probe, text: str) -> Tuple[str, str, str]:
    """返回 (verdict, code, message)。"""
    style = probe.style
    low = (text or "")[:4000].lower()

    if style == "amap_jsload":
        # 注意：maps?v=2.0 对"格式合法"的 key 一律下发完整 JS（973KB），
        # 只有格式明显不对时才回 "<AMap JSAPI> Error key!"，所以只能证伪、不能证实
        if "error key" in low or "invalid_user_key" in low:
            return "INVALID", "ErrorKey", "AMap JSAPI 拒绝该 key（Error key，格式/长度不对）"
        if "amap" in low:
            return "UNKNOWN", "LOAD_OK", "JS 脚本已下发（只说明格式合法，有效性需看接口返回）"
        return "UNKNOWN", "", (text or "")[:120]

    if style == "tianditu" and as_json(text) is None:
        # 天地图无效 tk 会直接回 403 + 纯文本"非法key"
        msg = (text or "").strip()[:100].replace("\n", " ")
        if ("非法" in msg) or ("无效" in msg) or ("invalid" in msg.lower()):
            return "INVALID", "非法key", msg
        if "权限" in msg:
            return "LIMITED", "", msg
        return "UNKNOWN", "", msg

    obj = as_json(text)
    if obj is None:
        return "UNKNOWN", "", (text or "")[:160].replace("\n", " ")

    if style in ("amap_v3", "amap_v4"):
        if not isinstance(obj, dict):
            return "UNKNOWN", "", str(obj)[:160]
        if "infocode" in obj:
            code = str(obj.get("infocode"))
            msg = str(obj.get("info") or "")
            if code == "10000" and str(obj.get("status")) == "1":
                return "VALID", code, "调用成功（key 有效且可直接消耗额度）"
            v, m = _from_table(code, AMAP_CODES, msg)
            return v, code, m
        if "errcode" in obj:                      # v4 风格
            code = str(obj.get("errcode"))
            msg = str(obj.get("errmsg") or "")
            if code == "0":
                return "VALID", code, "调用成功（key 有效且可直接消耗额度）"
            v, m = _from_table(code, AMAP_CODES, msg)
            return v, code, m
        return "UNKNOWN", "", str(obj)[:160]

    if style == "baidu":
        if not isinstance(obj, dict):
            return "UNKNOWN", "", str(obj)[:160]
        if "status" in obj:
            code = str(obj.get("status"))
            msg = str(obj.get("message") or "")
            if code == "0":
                return "VALID", code, "调用成功（key 有效且可直接消耗额度）"
            v, m = _from_table(code, BAIDU_CODES, msg)
            return v, code, m
        if "error_code" in obj:
            code = str(obj.get("error_code"))
            msg = str(obj.get("error_message") or "")
            v, m = _from_table(code, BAIDU_CODES, msg)
            return v, code, m
        return "UNKNOWN", "", str(obj)[:160]

    if style == "tencent":
        if not isinstance(obj, dict):
            return "UNKNOWN", "", str(obj)[:160]
        code = str(obj.get("status"))
        msg = str(obj.get("message") or "")
        if code == "0":
            return "VALID", code, "调用成功（key 有效且可直接消耗额度）"
        v, m = _from_table(code, TENCENT_CODES, msg)
        return v, code, m

    if style == "tianditu":
        if not isinstance(obj, dict):
            return "UNKNOWN", "", str(obj)[:160]
        code = str(obj.get("status") or obj.get("code") or "")
        msg = str(obj.get("msg") or obj.get("message") or "")
        resolve = str(obj.get("resolve") or "")
        if code in ("0", "0.0") and obj.get("result") is not None:
            return "VALID", code, "调用成功"
        low = (msg + resolve).lower()
        if ("非法" in msg) or ("无效" in msg) or ("invalid" in low) or code == "301001":
            return "INVALID", code, msg or str(obj)[:120]
        if ("权限" in msg) or ("授权" in msg) or ("未开通" in msg):
            return "LIMITED", code, msg or str(obj)[:120]
        return "UNKNOWN", code, msg or str(obj)[:160]

    if style == "google":
        if not isinstance(obj, dict):
            return "UNKNOWN", "", str(obj)[:160]
        st = str(obj.get("status", ""))
        em = str(obj.get("error_message") or "")
        if st in ("OK", "ZERO_RESULTS"):
            return "VALID", st, "调用成功"
        if st in ("OVER_QUERY_LIMIT", "OVER_DAILY_LIMIT"):
            return "QUOTA", st, em or st
        if st == "REQUEST_DENIED":
            e = em.lower()
            if "invalid" in e and "key" in e:
                return "INVALID", st, em
            return "LIMITED", st, em or "key 存在但该接口被项目配置拒绝"
        return "UNKNOWN", st, em or st

    return "UNKNOWN", "", (text or "")[:160]


def detect_providers(key: str) -> List[str]:
    """按 key 格式猜厂商顺序（猜不中就三家都试）。天地图/谷歌只在模式指定时才试，避免无谓超时。"""
    k = (key or "").strip()
    if TENCENT_KEY_RE.fullmatch(k):
        return ["tencent"]
    if GOOGLE_KEY_RE.fullmatch(k):
        return ["google"]
    if re.fullmatch(r"[0-9a-fA-F]{32}", k):
        return ["amap", "baidu"]
    if re.fullmatch(r"[0-9A-Za-z]{32}", k):
        return ["baidu", "amap"]
    if re.fullmatch(r"[0-9A-Za-z]{24}", k):
        return ["baidu"]          # 百度新版 AK 常见 24 位，高德/腾讯不会是这个长度
    return list(PROVIDERS_CORE)


def provider_accepts(provider: str, key: str) -> bool:
    """key 格式是否像该厂商的（不像就不用浪费请求）。"""
    k = (key or "").strip()
    if provider == "tencent":
        return bool(TENCENT_KEY_RE.fullmatch(k))
    if provider == "google":
        return bool(GOOGLE_KEY_RE.fullmatch(k))
    if provider == "amap":
        return bool(re.fullmatch(r"[0-9A-Za-z]{32}", k))
    if provider == "baidu":
        return bool(re.fullmatch(r"[0-9A-Za-z]{24,32}", k))
    if provider == "tianditu":
        return bool(re.fullmatch(r"[0-9a-fA-F]{32}", k))
    return False


@dataclass
class Validator:
    timeout: float = 5.0
    connect_timeout: float = 3.0
    retries: int = 2
    verify_tls: bool = False
    proxy: str = ""
    backend: str = "auto"
    headers: Dict[str, str] = field(default_factory=dict)
    max_probes: int = 3
    delay: float = 0.15
    cache: Dict[Tuple[str, str], Verdict] = field(default_factory=dict)
    lock: threading.Lock = field(default_factory=threading.Lock)
    requests_made: int = 0

    def validate(self, provider: str, key: str, hit_kind: str = "unknown",
                 deadline: float = 0.0) -> Verdict:
        ck = (provider, key)
        with self.lock:
            cached = self.cache.get(ck)
        if cached is not None:
            return cached

        probes = list(PROBES.get(provider, []))
        if not probes:
            return Verdict(provider, key, "UNKNOWN", "", "", "不支持的厂商")
        if hit_kind == "jsapi":
            # 从 JS API 链接里扒出来的 key，优先用 JS 接口验证
            probes.sort(key=lambda p: 0 if p.kind == "jsapi" else 1)

        definitive = DEFINITIVE_INVALID.get(provider, set())
        results: List[Verdict] = []
        dead = 0
        for probe in probes[: max(1, self.max_probes)]:
            url = probe.build(key)
            r = http_get(url, timeout=self.timeout, headers=self.headers,
                         verify=self.verify_tls, proxy=self.proxy,
                         retries=min(self.retries, 1),
                         connect_timeout=self.connect_timeout, backend=self.backend,
                         deadline=deadline)
            with self.lock:
                self.requests_made += 1
            if not r.ok:
                results.append(Verdict(provider, key, "ERROR", probe.name, "", r.error,
                                       r.error, 0))
            else:
                verdict, code, msg = classify(probe, r.text)
                results.append(Verdict(provider, key, verdict, probe.name, code, msg,
                                       (r.text or "")[:300].replace("\n", " "), r.status,
                                       url=url))
                if code in definitive:
                    dead += 1
            best = max(results, key=lambda x: x.rank)
            if best.rank >= VERDICT_RANK["QUOTA"]:   # 已确认 key 真实存在，不用再试
                break
            if dead >= 2:                            # 两个不同接口都说"不存在"，可以收手了
                break
            if self.delay:
                time.sleep(self.delay)

        final = _aggregate(results)
        errs = sum(1 for x in results if x.verdict == "ERROR")
        if final.verdict in ("INVALID", "UNKNOWN") and errs:
            final.message = f"{final.message}（另有 {errs} 个接口网络异常，结论可能不完整）"
        with self.lock:
            self.cache[ck] = final
        return final


# --------------------------------------------------------------------------- #
# 结果落库
# --------------------------------------------------------------------------- #
RESULT_CSV = os.path.join(os.path.dirname(os.path.abspath(__file__)), "result.csv")
CSV_FIELDS = ["host", "key", "url"]

# 用于把旧格式 result.csv 升级成新格式时，按 probe 名重建可复现的 URL
PROBE_BY_NAME = {p.name: p for probes in PROBES.values() for p in probes}
DEFAULT_PROBE = {"amap": "amap_web", "baidu": "baidu_place_search",
                 "tencent": "tencent_place", "tianditu": "tianditu_geocoder",
                 "google": "google_geocode"}


def url_for_row(row: Dict[str, str]) -> str:
    key = (row.get("key") or "").strip()
    if not key:
        return ""
    probe = PROBE_BY_NAME.get((row.get("probe") or "").strip())
    if probe is None:
        probe = PROBE_BY_NAME.get(DEFAULT_PROBE.get((row.get("provider") or "").strip(), ""))
    return probe.build(key) if probe else ""


def _norm_host(h: str) -> str:
    """去重用的 host 归一化：忽略协议、路径、末尾斜杠、大小写，80/443 视为默认端口。"""
    s = (h or "").strip().lower()
    s = re.sub(r"^[a-z][a-z0-9+.\-]*://", "", s)
    s = s.split("/", 1)[0].split("?", 1)[0].strip(".")
    m = re.match(r"^(.*?)(?::(\d{1,5}))?$", s)
    host, port = (m.group(1), m.group(2)) if m else (s, None)
    if port in ("80", "443"):
        port = None
    return f"{host}:{port}" if port else host


class _NullFile:
    """result.csv 被占用时的兜底文件对象：吞掉写入，不中断扫描。"""

    def write(self, *_a, **_k) -> int:
        return 0

    def flush(self) -> None:
        pass

    def close(self) -> None:
        pass


class Store:
    """只把「能直接调通」的 key 追加写进写死的 result.csv。"""

    def __init__(self, path: str = ""):
        self.path = path or RESULT_CSV
        self.lock = threading.Lock()
        self.seen: set = set()
        self.count = Counter()
        self.broken = ""
        self._migrate_old_format()
        self._load_seen()
        self._fh = None
        self._w = None

    def _migrate_old_format(self) -> None:
        """列结构变了就地升级：能救的救（补 url 列），救不了就备份成 .old 重建。"""
        if not os.path.exists(self.path) or os.path.getsize(self.path) == 0:
            return
        try:
            with open(self.path, "r", encoding="utf-8-sig", newline="") as f:
                first = f.readline().strip()
            if first == ",".join(CSV_FIELDS):
                return

            rows: List[Dict[str, str]] = []
            try:
                with open(self.path, "r", encoding="utf-8-sig", newline="") as f:
                    rows = [r for r in csv.DictReader(f) if (r.get("key") or "").strip()]
            except Exception:  # noqa: BLE001
                rows = []

            if rows and all("host" in r and "key" in r for r in rows):
                tmp = self.path + ".tmp"
                try:
                    with open(tmp, "w", encoding="utf-8-sig", newline="") as f:
                        w = csv.writer(f)
                        w.writerow(CSV_FIELDS)
                        for r in rows:
                            w.writerow([(r.get("host") or "-").strip(),
                                        r["key"].strip(),
                                        r.get("url") or url_for_row(r)])
                    os.replace(tmp, self.path)
                except OSError:
                    try:
                        os.remove(tmp)          # 占用中：别留半成品，保持原文件不动
                    except OSError:
                        pass
                    raise
                print(f"[i] result.csv 已升级为 {'/'.join(CSV_FIELDS)} 三列（{len(rows)} 行保留）",
                      flush=True)
                return

            bak = self.path + ".old"
            try:
                os.replace(self.path, bak)
                print(f"[i] 旧格式 result.csv 已备份为 {os.path.basename(bak)}", flush=True)
            except OSError:
                with open(self.path, "w", encoding="utf-8-sig", newline="") as f:
                    f.write(",".join(CSV_FIELDS) + "\n")
                print("[i] 旧格式 result.csv 已清空重建", flush=True)
        except OSError:
            self.broken = "result.csv 被其它程序占用"
            print(f"[!] {self.path} 被其它程序占用（Excel/记事本开着？），"
                  f"本次结果只打印不打表", file=sys.stderr, flush=True)
        except Exception:  # noqa: BLE001
            pass

    def _load_seen(self) -> None:
        if not os.path.exists(self.path):
            return
        try:
            with open(self.path, "r", encoding="utf-8-sig", newline="") as f:
                for row in csv.DictReader(f):
                    host = (row.get("host") or "").strip()
                    key = (row.get("key") or "").strip()
                    if key:
                        self.seen.add((_norm_host(host), key))
        except Exception:  # noqa: BLE001
            pass

    def _open(self) -> None:
        if self._fh is not None:
            return
        new = not os.path.exists(self.path) or os.path.getsize(self.path) == 0
        try:
            self._fh = open(self.path, "a", encoding="utf-8-sig" if new else "utf-8", newline="")
        except OSError:
            self.broken = "result.csv 被其它程序占用"
            print(f"[!] 无法写入 {self.path}（Excel/记事本开着？），本次结果只打印不打表",
                  file=sys.stderr, flush=True)
            self._fh = _NullFile()
            self._w = csv.writer(self._fh)
            return
        self._w = csv.writer(self._fh)
        if new:
            self._w.writerow(CSV_FIELDS)
            self._fh.flush()

    def write_valid(self, host: str, v: Verdict) -> bool:
        """只有 VALID 才写；同一站点（协议/端口写法不同算同一个）+ 同一个 key 只写一行。"""
        if v.verdict != "VALID":
            return False
        host = host or "-"
        ident = (_norm_host(host), v.key)
        with self.lock:
            self.count["found"] += 1
            if ident in self.seen:
                self.count["dup"] += 1
                return False
            self.seen.add(ident)
            self._open()
            self._w.writerow([host, v.key, v.url or url_for_row({"key": v.key, "probe": v.probe})])
            try:
                self._fh.flush()
            except Exception:  # noqa: BLE001
                pass
            self.count["written"] += 1
            return True

    def close(self) -> None:
        try:
            if self._fh is None:       # 一条没找到也把表头建出来
                self._open()
        except Exception:  # noqa: BLE001
            pass
        try:
            if self._fh:
                self._fh.close()
        except Exception:  # noqa: BLE001
            pass


# --------------------------------------------------------------------------- #
# host 抓取
# --------------------------------------------------------------------------- #
def url_candidates(raw: str, scheme: str = "auto") -> List[str]:
    s = (raw or "").strip().strip('"').strip("'")
    if not s:
        return []
    if re.match(r"^[a-zA-Z][a-zA-Z0-9+.\-]*://", s):
        base = s
        out = [base]
        alt = ("http" if base.lower().startswith("https") else "https") + "://" + base.split("://", 1)[1]
        out.append(alt)
        return out
    port = ""
    m = re.search(r":(\d{2,5})(?:/|$)", s)
    if m:
        port = m.group(1)
    if scheme == "http":
        return ["http://" + s]
    if scheme == "https":
        return ["https://" + s]
    if port in ("443", "8443", "9443"):
        return ["https://" + s, "http://" + s]
    return ["http://" + s, "https://" + s]


def pick_script_urls(page_text: str, base_url: str, limit: int = 6,
                     page_host: str = "") -> List[str]:
    out: List[str] = []
    base_host = page_host or (urlparse(base_url).hostname or "").lower()
    for m in SCRIPT_SRC_RE.finditer(page_text or ""):
        src = m.group(1).strip()
        if not src or src.startswith(("data:", "blob:", "javascript:", "#")):
            continue
        u = urljoin(base_url, src)
        pu = urlparse(u)
        if (pu.scheme not in ("http", "https")) or not pu.hostname:
            continue
        if vendor_of_host(pu.hostname):            # 厂商 CDN 脚本本身已由 URL 规则抓过
            continue
        if not same_site((pu.hostname or "").lower(), base_host):
            continue
        if u not in out:
            out.append(u)
        if len(out) >= limit:
            break
    return out


@dataclass
class HostResult:
    host: str
    url: str = ""
    ok: bool = False
    error: str = ""
    hits: int = 0
    verdicts: List[Verdict] = field(default_factory=list)
    size: int = 0


def same_site(h1: str, h2: str) -> bool:
    """粗判同站：完全相同，或主域相同（a.xxx.com / static.xxx.com）。"""
    h1, h2 = (h1 or "").lower().strip("."), (h2 or "").lower().strip(".")
    if not h1 or not h2:
        return False
    if h1 == h2:
        return True
    return ".".join(h1.split(".")[-2:]) == ".".join(h2.split(".")[-2:])


def scan_host(raw_host: str, v: Validator, store: Store, *,
              deep: bool = False, deep_max: int = 6,
              pattern: str = "normal", mode: str = "auto",
              host_timeout: float = 20.0, max_keys: int = 10) -> HostResult:
    res = HostResult(host=raw_host)
    deadline = time.time() + host_timeout if host_timeout and host_timeout > 0 else 0.0
    page: Optional[HttpResult] = None
    errors: List[str] = []
    for u in url_candidates(raw_host):
        r = http_get(u, timeout=v.timeout, headers=v.headers, verify=v.verify_tls,
                     proxy=v.proxy, retries=v.retries, connect_timeout=v.connect_timeout,
                     backend=v.backend, deadline=deadline)
        with v.lock:
            v.requests_made += 1
        if r.ok and r.text:
            if page is None or len(r.text) > len(page.text):
                page = r
            if len(r.text) >= 1024:      # 看起来是真的页面了，不用再试另一种协议
                break
        else:
            errors.append(f"{urlparse(u).scheme}: {r.error or ('HTTP %s' % r.status)}")
    if page is None:
        res.error = " ; ".join(errors[:2]) or "无响应"
        return res

    res.ok = True
    res.url = page.url
    res.size = page.size
    hits = extract_hits(page.text, page.url, pattern)

    if deep:
        page_host = (urlparse(page.url).hostname or "").lower()
        for js in pick_script_urls(page.text, page.url, deep_max, page_host)[:deep_max]:
            jr = http_get(js, timeout=v.timeout, headers=v.headers, verify=v.verify_tls,
                          proxy=v.proxy, max_bytes=1024 * 1024, retries=1,
                          connect_timeout=v.connect_timeout, backend=v.backend,
                          deadline=deadline)
            with v.lock:
                v.requests_made += 1
            if jr.ok and jr.text:
                for h in extract_hits(jr.text, js, pattern):
                    if all((h.key != x.key) or (h.provider != x.provider) for x in hits):
                        hits.append(h)

    res.hits = len(hits)
    # 强证据（厂商 URL / 厂商专属格式）先验，弱候选（页面里的哈希串）限量，避免白白刷接口
    hits.sort(key=lambda h: 0 if h.strength == "strong" else 1)
    if max_keys and len(hits) > max_keys:
        hits = hits[:max_keys]
    # 验证阶段单独给一份预算：页面被 SYN 丢包拖慢时，不至于把真 key 判成"超时"
    val_deadline = time.time() + max(30.0, host_timeout * 2) if host_timeout and host_timeout > 0 else 0.0
    for h in hits:
        for prov in resolve_providers(h, mode):
            verdict = v.validate(prov, h.key, h.kind, deadline=val_deadline)
            res.verdicts.append(verdict)
            store.write_valid(raw_host, verdict)      # 内部只认 VALID
    return res


def resolve_providers(hit: Hit, mode: str) -> List[str]:
    mode = (mode or "auto").lower()
    if mode == "all":
        return list(PROVIDERS_ALL)
    if mode == "core":
        return list(PROVIDERS_CORE)
    if mode in PROVIDER_NAMES:
        return [mode]
    # auto：厂商认得且 key 格式对得上就只打这家，否则按 key 格式猜
    if hit.provider in PROVIDER_NAMES and provider_accepts(hit.provider, hit.key):
        return [hit.provider]
    return detect_providers(hit.key)


# --------------------------------------------------------------------------- #
# 输出
# --------------------------------------------------------------------------- #
def print_hit(host: str, v: Verdict) -> None:
    url = v.url or url_for_row({"key": v.key, "probe": v.probe})
    print(f"[+] {host}\t{v.key}\t{url}", flush=True)


def print_done(host_count: int, failed: int, store: Store, validators: List[Validator],
               elapsed: float) -> None:
    reqs = sum(x.requests_made for x in validators)
    c = store.count
    extra = f"，重复跳过 {c.get('dup', 0)}" if c.get("dup") else ""
    print(f"\n完成：目标 {host_count} 个（抓取失败 {failed}），HTTP 请求 {reqs} 次，耗时 {elapsed:.0f}s")
    if store.broken:
        print(f"有效 key {c.get('written', 0)} 个{extra}（{store.broken}，本次未写入磁盘，请从上方输出复制）")
    else:
        print(f"有效 key {c.get('written', 0)} 个{extra} → 已追加写入 {store.path}")


# --------------------------------------------------------------------------- #
# 参数
# --------------------------------------------------------------------------- #
def add_http_args(p: argparse.ArgumentParser) -> None:
    p.add_argument("--timeout", type=float, default=5.0, help="读取超时秒数 (默认 5)")
    p.add_argument("--connect-timeout", type=float, default=3.0, help="连接超时秒数 (默认 3)")
    p.add_argument("--retries", type=int, default=2, help="失败重试次数 (默认 2，目标常丢 SYN)")
    p.add_argument("--host-timeout", type=float, default=20.0,
                   help="单个目标整体截止秒数 (默认 20，到点直接放弃，防止个别站拖死整批)")
    p.add_argument("--http-backend", choices=["auto", "requests", "urllib"], default="auto",
                   help=argparse.SUPPRESS)
    p.add_argument("--verify-tls", action="store_true", help="校验 TLS 证书（默认不校验）")
    p.add_argument("--proxy", default="", help="HTTP(S) 代理，如 http://127.0.0.1:8080")
    p.add_argument("--header", action="append", default=[], metavar="K:V",
                   help="自定义请求头，可重复，如 --header \"Cookie: a=1\"")
    p.add_argument("--ua", default="", help="自定义 User-Agent")


def build_headers(args) -> Dict[str, str]:
    h: Dict[str, str] = {}
    if getattr(args, "ua", ""):
        h["User-Agent"] = args.ua
    for item in getattr(args, "header", []) or []:
        if ":" in item:
            k, v = item.split(":", 1)
            h[k.strip()] = v.strip()
    return h


def read_targets(path: str) -> List[str]:
    """一行一个，协议/端口/路径写不写都行。"""
    out: List[str] = []
    with open(path, "r", encoding="utf-8-sig", errors="replace") as f:
        for line in f:
            s = line.strip().strip('"').strip("'")
            if not s or s.startswith("#"):
                continue
            out.append(s.split()[0])
    return out


def dedupe_keep_order(items: Iterable[str]) -> List[str]:
    seen, out = set(), []
    for x in items:
        if x not in seen:
            seen.add(x)
            out.append(x)
    return out


def cmd_scan(args) -> int:
    hosts: List[str] = []
    for u in args.url or []:
        hosts.append(u.strip())
    if args.file:
        hosts.extend(read_targets(args.file))
    hosts = [h for h in dedupe_keep_order(hosts) if h]
    if not hosts:
        print("没有目标：用 --url <域名> 或 -f <url.txt>", file=sys.stderr)
        return 2

    validator = Validator(timeout=args.timeout, connect_timeout=args.connect_timeout,
                          retries=args.retries, verify_tls=args.verify_tls,
                          proxy=args.proxy, backend=args.http_backend,
                          headers=build_headers(args),
                          max_probes=args.max_probes, delay=args.delay)
    store = Store()
    print(f"mapkey v{VERSION} | 目标 {len(hosts)} 个 | 线程 {args.threads} | "
          f"结果写入 {store.path}", flush=True)
    t0 = time.time()
    done = 0
    failed = 0
    lock = threading.Lock()

    def work(h: str) -> HostResult:
        return scan_host(h, validator, store, deep=args.deep, deep_max=6,
                         pattern=args.pattern, mode=args.mode,
                         host_timeout=args.host_timeout, max_keys=args.max_keys)

    with ThreadPoolExecutor(max_workers=max(1, args.threads)) as pool:
        futs = {pool.submit(work, h): h for h in hosts}
        for fut in as_completed(futs):
            h = futs[fut]
            try:
                r = fut.result()
            except Exception as e:  # noqa: BLE001
                r = HostResult(host=h, ok=False, error=f"{type(e).__name__}: {e}")
            with lock:
                done += 1
                if not r.ok:
                    failed += 1
                    print(f"[!] {h}\t抓取失败: {r.error}", flush=True)
                for v in r.verdicts:
                    if v.verdict == "VALID":
                        print_hit(h, v)
                if done % 25 == 0 and done < len(hosts):
                    print(f"  ... {done}/{len(hosts)}", flush=True)

    store.close()
    print_done(len(hosts), failed, store, [validator], time.time() - t0)
    if failed == len(hosts) and hosts:
        print("全部抓取失败：检查网络 / 代理 / 端口是否是 HTTPS。", file=sys.stderr)
        return 1
    return 0


def cmd_check(args) -> int:
    keys: List[str] = []
    for k in args.key or []:
        keys.extend([x.strip() for x in k.split(",") if x.strip()])
    if args.key_file:
        with open(args.key_file, "r", encoding="utf-8-sig", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                keys.append(re.split(r"[\s,]+", line)[-1])
    seen, uniq = set(), []
    for k in keys:
        if k and k not in seen:
            seen.add(k)
            uniq.append(k)
    if not uniq:
        print("没有可验证的 key，请用 --key / --key-file 指定", file=sys.stderr)
        return 2

    v = Validator(timeout=args.timeout, connect_timeout=args.connect_timeout,
                  retries=args.retries, verify_tls=args.verify_tls,
                  proxy=args.proxy, backend=args.http_backend,
                  headers=build_headers(args), max_probes=args.max_probes,
                  delay=args.delay)
    store = Store()
    print(f"mapkey v{VERSION} | 待验证 key {len(uniq)} 个 | mode={args.mode}")
    t0 = time.time()
    for key in uniq:
        for prov in resolve_providers(Hit("unknown", key, "cli"), args.mode):
            verdict = v.validate(prov, key, "unknown")
            if verdict.verdict == "VALID":
                store.write_valid("-", verdict)
                print_hit("-", verdict)
    store.close()
    print_done(0, 0, store, [v], time.time() - t0)
    return 0


def cmd_endpoints(args) -> int:
    print(f"mapkey v{VERSION} | 接口自检（用无效 key 打一遍，看各接口是否还活着）\n")
    alive = 0
    total = 0
    for prov, probes in PROBES.items():
        if args.provider and prov != args.provider:
            continue
        print(f"--- {PROVIDER_NAMES.get(prov, prov)} ({prov}) ---")
        for probe in probes:
            total += 1
            r = http_get(probe.build(probe.bad_key), timeout=args.timeout,
                         verify=args.verify_tls, proxy=args.proxy, retries=1,
                         connect_timeout=args.connect_timeout, backend="auto")
            if not r.ok:
                print(f"  [!] {probe.name:<22} 不可用: {r.error}")
                continue
            verdict, code, msg = classify(probe, r.text)
            usable = verdict in ("INVALID", "LIMITED", "QUOTA", "UNKNOWN")
            alive += 1 if verdict == "INVALID" else 0
            flag = "OK " if verdict == "INVALID" else ("?? " if usable else "!! ")
            print(f"  [{flag}] {probe.name:<22} HTTP {r.status} code={code or '-':<6} "
                  f"{verdict:<8} {msg[:80]}")
    print(f"\n共 {total} 个接口，{alive} 个能正确识别「无效 key」（即接口有效）。")
    print("说明：INVALID=接口正常且能判定 key 无效；LIMITED/QUOTA=接口正常但该测试 key 命中限制；"
          "UNKNOWN=返回码未收录，需人工看 raw。")
    return 0


def cmd_selftest(_args) -> int:
    """离线自检：只测提取规则，不联网。"""
    cases = [
        ("HTML 实体转义", '<script src="https://map.qq.com/api/js?v=2.exp&amp;key=5R3BZ-62Z3J-S7TF3-FABUS-6CEAH-VFFWC&amp;libraries=drawing"></script>',
         "tencent", "5R3BZ-62Z3J-S7TF3-FABUS-6CEAH-VFFWC"),
        ("JS 转义斜杠", r'document.write(\'<script src="https:\\/\\/map.qq.com\\/api\\/js?v=2.exp\\u0026key=ABCDE-12345-ABCDE-12345-ABCDE-12345"><\\/script>\')',
         "tencent", "ABCDE-12345-ABCDE-12345-ABCDE-12345"),
        ("高德 JS API", '<script src="https://webapi.amap.com/maps?v=2.0&key=b8f40af1663c6d7e226e6385d71e3e61"></script>',
         "amap", "b8f40af1663c6d7e226e6385d71e3e61"),
        ("百度 JS API", '<script src="https://api.map.baidu.com/api?v=3.0&ak=Efp1Sg0rU8GHon4w0bBkhdsp"></script>',
         "baidu", "Efp1Sg0rU8GHon4w0bBkhdsp"),
        ("腾讯 GL + 引号", '<script src="https://map.qq.com/api/gljs?v=1.exp&key=OB4BZ-D4W3U-B7VVO-4PJWW-6TKDJ-WPB77"></script>',
         "tencent", "OB4BZ-D4W3U-B7VVO-4PJWW-6TKDJ-WPB77"),
        ("TMap 配置对象", 'var map = new TMap({key: "JYTBZ-6M3W5-KLMWJ-KLMWJ-ABCDE-FGHIJ"});',
         "tencent", "JYTBZ-6M3W5-KLMWJ-KLMWJ-ABCDE-FGHIJ"),
        ("裸 32 位 + 上下文", 'amapKey = "60346e5bf7187de9ffe24fa3134a113c";',
         "amap", "60346e5bf7187de9ffe24fa3134a113c"),
        ("天地图", '<script src="https://api.tianditu.gov.cn/api?v=4.0&tk=0123456789abcdef0123456789abcdef"></script>',
         "tianditu", "0123456789abcdef0123456789abcdef"),
    ]
    bad_cases = [
        ("数字参数不是 key", '<script src="https://map.qq.com/api/js?v=2.exp&key=1000"></script>'),
        ("占位符过滤", '<script src="https://restapi.amap.com/v3/geocode?key=YOUR_KEY"></script>'),
    ]
    fails = 0
    print(f"mapkey v{VERSION} 离线提取自检\n")
    for name, text, prov, key in cases:
        hits = extract_hits(text, "https://t.example/", "normal")
        got = [(h.provider, h.key) for h in hits]
        ok = (prov, key) in got
        print(f"  [{'PASS' if ok else 'FAIL'}] {name:<16} 期望 {(prov, key)}  实得 {got}")
        fails += 0 if ok else 1
    for name, text in bad_cases:
        hits = extract_hits(text, "https://t.example/", "normal")
        ok = len(hits) == 0
        print(f"  [{'PASS' if ok else 'FAIL'}] {name:<16} 期望 0 个，实得 {[(h.provider, h.key) for h in hits]}")
        fails += 0 if ok else 1
    print(f"\n{'全部通过' if not fails else f'{fails} 项失败'}")
    return 0 if not fails else 1


# --------------------------------------------------------------------------- #
# main
# --------------------------------------------------------------------------- #
def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="mapkey",
        description="地图 API Key 泄露检测：扫页面源码里的 key，只把「能直接调通」的写进 result.csv",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""示例:
  python mapkey.py --url https://47.112.123.231:8443
  python mapkey.py --url example.com
  python mapkey.py -f url.txt
  python mapkey.py -f url.txt --threads 20 --deep
""")
    ap.add_argument("-v", "--version", action="version", version=f"mapkey {VERSION}")
    ap.add_argument("--url", action="append", metavar="URL",
                    help="单个目标：域名 / 域名:端口 / 带协议的完整 URL，可重复")
    ap.add_argument("-f", "--file", default="", metavar="url.txt",
                    help="目标文件，一行一个（协议、端口写不写都行）")
    ap.add_argument("--threads", type=int, default=10, help="并发线程 (默认 10)")
    ap.add_argument("--deep", action="store_true", help="再抓同主域 JS 找 key（SPA 站用）")
    ap.add_argument("--max-keys", type=int, default=10,
                    help="每个页面最多验证多少个候选 key (默认 10，防止哈希串刷接口)")
    ap.add_argument("--pattern", choices=["strict", "normal", "loose"], default="normal",
                    help=argparse.SUPPRESS)
    ap.add_argument("--mode", default="auto", help=argparse.SUPPRESS)
    ap.add_argument("--max-probes", type=int, default=3, help=argparse.SUPPRESS)
    ap.add_argument("--delay", type=float, default=0.15, help=argparse.SUPPRESS)
    add_http_args(ap)
    return ap


def build_debug_parser() -> argparse.ArgumentParser:
    """调试子命令（check / endpoints / selftest），不进主帮助。"""
    ap = argparse.ArgumentParser(prog="mapkey <debug>")
    sub = ap.add_subparsers(dest="cmd")

    c = sub.add_parser("check", help="直接验证 key（只输出能调通的）")
    c.add_argument("--key", action="append", help="key，可重复")
    c.add_argument("--key-file", default="", help="key 列表文件")
    c.add_argument("--mode", default="auto")
    c.add_argument("--max-probes", type=int, default=3)
    c.add_argument("--delay", type=float, default=0.15)
    add_http_args(c)

    e = sub.add_parser("endpoints", help="自检各厂商接口是否可用")
    e.add_argument("--provider", default="", choices=[""] + PROVIDERS_ALL)
    e.add_argument("--timeout", type=float, default=5.0)
    e.add_argument("--connect-timeout", type=float, default=3.0)
    e.add_argument("--verify-tls", action="store_true")
    e.add_argument("--proxy", default="")

    sub.add_parser("selftest", help="离线自检提取规则（不联网）")
    return ap


def main(argv: Optional[Sequence[str]] = None) -> int:
    try:
        sys.stdout.reconfigure(errors="replace")  # type: ignore[attr-defined]
    except Exception:  # noqa: BLE001
        pass
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] == "scan":            # 兼容老写法
        argv = argv[1:]

    if argv and argv[0] in ("check", "endpoints", "selftest"):
        args = build_debug_parser().parse_args(argv)
        if not getattr(args, "verify_tls", False):
            _silence_tls_warning()
        return {"check": cmd_check, "endpoints": cmd_endpoints,
                "selftest": cmd_selftest}[args.cmd](args)

    ap = build_parser()
    args = ap.parse_args(argv)
    if not args.url and not args.file:
        ap.print_help()
        return 0
    if not args.verify_tls:
        _silence_tls_warning()
    return cmd_scan(args)


def _silence_tls_warning() -> None:
    try:
        import urllib3  # type: ignore
        urllib3.disable_warnings()
    except Exception:  # noqa: BLE001
        pass


if __name__ == "__main__":
    sys.exit(main())
