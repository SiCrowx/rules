#!/usr/bin/env python3
"""从 ruleset.skk.moe 拉取 reject 系列规则，合并成 Advertising.json。

三个上游文件都是 sing-box 源格式（version 2 + rules），这里按规则类型做去重合并，
排序后落盘，保证同样的输入总是产出同样的字节，便于 git diff。
"""

from __future__ import annotations

import json
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BASE = "https://ruleset.skk.moe/sing-box/domainset"
SOURCES = ("reject.json", "reject_extra.json", "reject_phishing.json")
OUTPUT = ROOT / "Advertising.json"

RULE_KEYS = ("domain", "domain_suffix", "domain_keyword", "ip_cidr")
TIMEOUT = 90
RETRIES = 3


def fetch(name: str) -> bytes:
    url = f"{BASE}/{name}"
    request = urllib.request.Request(
        url,
        headers={"User-Agent": "sing-box-rules-fetch/1.0"},
    )
    last_error: Exception | None = None
    for _ in range(RETRIES):
        try:
            with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
                return response.read()
        except Exception as exc:  # noqa: BLE001 - 重试后仍失败才报错
            last_error = exc
    raise SystemExit(f"下载失败 {url}: {last_error}")


def collect(payload: dict, name: str) -> dict[str, list[str]]:
    version = payload.get("version")
    if version not in (2, 3):
        raise SystemExit(f"{name}: 不支持的 ruleset version={version}")

    rules = payload.get("rules")
    if not isinstance(rules, list):
        raise SystemExit(f"{name}: rules 字段不是数组")

    buckets: dict[str, list[str]] = {key: [] for key in RULE_KEYS}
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


def main() -> int:
    merged: dict[str, dict[str, str]] = {key: {} for key in RULE_KEYS}

    for name in SOURCES:
        payload = json.loads(fetch(name).decode("utf-8"))
        buckets = collect(payload, name)
        summary = ", ".join(f"{key}={len(values):,}" for key, values in buckets.items() if values)
        print(f"{name}: {summary}")
        for key, values in buckets.items():
            bucket = merged[key]
            for value in values:
                bucket.setdefault(value.lower(), value)

    rule: dict[str, list[str]] = {}
    for key in RULE_KEYS:
        values = sorted(merged[key].values())
        if values:
            rule[key] = values
            print(f"合并 {key}: {len(values):,}")

    document = {"version": 3, "rules": [rule]}
    text = json.dumps(document, ensure_ascii=False, indent=2) + "\n"

    previous = OUTPUT.read_text(encoding="utf-8") if OUTPUT.exists() else ""
    if previous == text:
        print(f"{OUTPUT.name} 无变化")
        return 0

    OUTPUT.write_text(text, encoding="utf-8")
    print(f"已更新 {OUTPUT.name}: {len(text):,} 字符")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130)
