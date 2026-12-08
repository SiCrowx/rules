#!/usr/bin/env python3
"""从 ruleset.skk.moe 拉取规则，按分组合并成 sing-box 规则集，输出到 rules/。

每个输出文件是 sing-box 源格式（version 3），由工作流再编译成 .srs。
分五类：ads（拦截）/ cn（大陆直连）/ lan（局域网）/ direct（强制直连）/ proxy（海外）。
上游在每份规则里塞了 skk.moe 水印条目，这里统一剔除。
文件名一律小写连字符（advertising / mainland-ip / proxy …），与 v2fly 的 code 一致。
域名组里附带的 ip_cidr 会并入同名 -ip 组。
"""

from __future__ import annotations

import json
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = "https://ruleset.skk.moe/sing-box"
OUTPUT_DIR = ROOT / "rules"

GROUPS = {
    # ── ads：拦截 ─────────────────────────────────────────────────────────
    "advertising": (
        "domainset/reject",
        "domainset/reject_extra",
        "domainset/reject_phishing",
        "non_ip/reject",
    ),
    "advertising-drop": ("non_ip/reject-drop",),
    "advertising-no-drop": ("non_ip/reject-no-drop",),
    "advertising-ip": ("ip/reject",),
    # ── cn：大陆直连 ──────────────────────────────────────────────────────
    "mainland": ("non_ip/domestic", "non_ip/domestic_cdn"),
    "mainland-ip": ("ip/china_ip", "ip/china_ip_ipv6", "ip/domestic"),
    # ── lan：局域网（只用于 DNS 的 local 解析）───────────────────────────
    "lan": ("non_ip/lan",),
    "lan-ip": ("ip/lan",),
    # ── direct：无论在哪都直连（PT 站 / 热点认证 / 国内 MS CDN）──────────
    "direct": ("non_ip/direct", "non_ip/microsoft_cdn"),
    # ── proxy：其余海外 ───────────────────────────────────────────────────
    "proxy": (
        "domainset/cdn",
        "domainset/download",
        "non_ip/cdn",
        "non_ip/global",
        "non_ip/ai",
        "non_ip/microsoft",
        "non_ip/stream",
        "non_ip/telegram",
    ),
    "proxy-ip": ("ip/cdn", "ip/ai", "ip/stream", "ip/telegram", "ip/download"),
}

# 域名组与它的 IP 组配对用的后缀，同时决定文件名（全小写、连字符）
IP_SUFFIX = "-ip"

def drop_suffix_covered(merged: dict) -> int:
    """剔除已被同组 domain_suffix 覆盖的精确域名。

    sing-box 与 v2fly 都会在加载时做这层去重，若不在源头处理，
    「源条目数」和「产物条目数」的差距会随分组变大而超出复查阈值。
    """
    suffixes = set(merged["domain_suffix"])
    if not suffixes or not merged["domain"]:
        return 0
    kept = {}
    removed = 0
    for key, value in merged["domain"].items():
        labels = key.split(".")
        if any(".".join(labels[i:]) in suffixes for i in range(len(labels))):
            removed += 1
            continue
        kept[key] = value
    merged["domain"] = kept
    return removed


RULE_KEYS = ("domain", "domain_suffix", "domain_keyword", "ip_cidr")
WATERMARK = "skk.moe"
TIMEOUT = 90
RETRIES = 3


def fetch(path: str) -> dict:
    url = f"{BASE}/{path}.json"
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "sing-box-rules-build/1.0"},
    )
    last_error: Exception | None = None
    for _ in range(RETRIES):
        try:
            with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
                return json.loads(response.read().decode("utf-8"))
        except Exception as exc:  # noqa: BLE001 - 重试后仍失败才报错
            last_error = exc
    raise SystemExit(f"下载失败 {url}: {last_error}")


def collect(payload: dict, path: str) -> dict:
    version = payload.get("version")
    if version not in (2, 3):
        raise SystemExit(f"{path}: 不支持的 ruleset version={version}")

    rules = payload.get("rules")
    if not isinstance(rules, list):
        raise SystemExit(f"{path}: rules 字段不是数组")

    buckets = {key: [] for key in RULE_KEYS}
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        for key in RULE_KEYS:
            values = rule.get(key)
            if isinstance(values, str):
                values = [values]
            if not isinstance(values, list):
                continue
            for value in values:
                if isinstance(value, str) and value:
                    buckets[key].append(value)
    return buckets


def build_group(sources, cache: dict):
    merged = {key: {} for key in RULE_KEYS}
    dropped = 0

    for path in sources:
        if path not in cache:
            cache[path] = fetch(path)
        for key, values in collect(cache[path], path).items():
            bucket = merged[key]
            for value in values:
                if WATERMARK in value.lower():
                    dropped += 1
                    continue
                bucket.setdefault(value.lower(), value)

    return merged, dropped


def main() -> int:
    cache = {}
    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)
    changed = []

    built = {}
    dropped_map = {}
    for name, sources in GROUPS.items():
        built[name], dropped_map[name] = build_group(sources, cache)
        drop_suffix_covered(built[name])

    # 域名组里附带的 ip_cidr 并入同名 -ip 组，避免 geoip 里出现与域名组同名的 code
    moved = []
    for name in list(built):
        if name.endswith(IP_SUFFIX):
            continue
        counterpart = f"{name}{IP_SUFFIX}"
        if counterpart not in built:
            continue
        cidrs = built[name]["ip_cidr"]
        if not cidrs:
            continue
        target = built[counterpart]["ip_cidr"]
        for key, value in cidrs.items():
            target.setdefault(key, value)
        built[name]["ip_cidr"] = {}
        moved.append(f"{name} -> {counterpart} ({len(cidrs)} 条)")

    for name, merged in built.items():
        rule = {}
        summary = []
        for key in RULE_KEYS:
            values = sorted(merged[key].values())
            if values:
                rule[key] = values
                summary.append(f"{key}={len(values):,}")

        text = json.dumps({"version": 3, "rules": [rule]}, ensure_ascii=False, indent=2) + "\n"
        target = OUTPUT_DIR / f"{name}.json"
        previous = target.read_text(encoding="utf-8") if target.exists() else ""
        if previous != text:
            target.write_text(text, encoding="utf-8")
            changed.append(target.name)

        dropped = dropped_map[name]
        note = f"  dropped={dropped}" if dropped else ""
        print(f"{name}.json  ({', '.join(summary)}){note}")

    for item in moved:
        print(f"ip_cidr 已并入: {item}")

    if changed:
        print(f"updated {len(changed)} file(s): {', '.join(changed)}")
    else:
        print("no changes")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130)
