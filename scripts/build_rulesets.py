#!/usr/bin/env python3
"""从 ruleset.skk.moe 拉取规则，按分组合并成 sing-box 规则集，输出到 rules/。

每个输出文件是 sing-box 源格式（version 3），由工作流再编译成 .srs。
分五类：ads（拦截）/ cn（大陆直连）/ lan（局域网）/ direct（强制直连）/ global（海外）。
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
    # ── global：其余海外 ──────────────────────────────────────────────────
    "global": (
        "domainset/cdn",
        "domainset/download",
        "non_ip/cdn",
        "non_ip/global",
        "non_ip/ai",
        "non_ip/microsoft",
        "non_ip/stream",
        "non_ip/telegram",
    ),
    "global-ip": ("ip/cdn", "ip/ai", "ip/stream", "ip/telegram", "ip/download"),
}

# 域名组与它的 IP 组配对用的后缀，同时决定文件名（全小写、连字符）
IP_SUFFIX = "-ip"

def drop_subsumed(merged: dict) -> tuple[int, int]:
    """去掉被同组更短规则覆盖的条目，返回 (删掉的后缀数, 删掉的精确域名数)。

    两层：
      1. ``domain_suffix`` 之间：短后缀优先保留，长后缀若被它覆盖则删除
         （``c.hit.ua`` 被 ``hit.ua`` 覆盖）。
      2. ``domain``（精确）若被任一后缀覆盖则删除。

    sing-box 匹配时不会替我们做这层剔除，v2fly 会。在源头做掉，
    两个产物（.srs / .dat）的条目数才一致，也少一批永远不会生效的冗余规则。
    """
    suffixes = merged["domain_suffix"]
    dropped_suffix = 0
    if suffixes:
        ordered = sorted(suffixes, key=lambda d: (d.count("."), len(d), d))
        kept: dict[str, str] = {}
        for value in ordered:
            labels = value.split(".")
            if any(".".join(labels[i:]) in kept for i in range(1, len(labels))):
                dropped_suffix += 1
                continue
            kept[value] = suffixes[value]
        merged["domain_suffix"] = kept
        suffixes = kept

    dropped_domain = 0
    if merged["domain"]:
        kept_domain: dict[str, str] = {}
        for key, value in merged["domain"].items():
            labels = key.split(".")
            if any(".".join(labels[i:]) in suffixes for i in range(len(labels))):
                dropped_domain += 1
                continue
            kept_domain[key] = value
        merged["domain"] = kept_domain
    return dropped_suffix, dropped_domain


RULE_KEYS = ("domain", "domain_suffix", "domain_keyword", "ip_cidr")
# 上游在每份规则里埋了水印，且有不止一种写法：
#   1. 7h15.rul353t.1s.m4d3.by.sukk4w.skk.moe
#   2. this_rule_set_is_made_by_sukkaw
# 只要值里出现下面任一子串就丢弃。
WATERMARKS = ("skk.moe", "sukk4w", "sukkaw")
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
                lowered = value.lower()
                if any(mark in lowered for mark in WATERMARKS):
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
    subsumed_map = {}
    for name, sources in GROUPS.items():
        built[name], dropped_map[name] = build_group(sources, cache)
        subsumed_map[name] = drop_subsumed(built[name])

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
        sub_sfx, sub_dom = subsumed_map[name]
        notes = []
        if dropped:
            notes.append(f"水印剔除={dropped}")
        if sub_sfx:
            notes.append(f"后缀覆盖剔除={sub_sfx}")
        if sub_dom:
            notes.append(f"精确域名覆盖剔除={sub_dom}")
        note = ("  " + " ".join(notes)) if notes else ""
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
