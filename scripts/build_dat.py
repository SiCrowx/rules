#!/usr/bin/env python3
"""把 rules/*.json 导出成 v2fly 的文本输入，并复查生成的 .dat 文件。

用法：
  python3 scripts/build_dat.py export --out <dir>   生成 <dir>/geosite/* 与 <dir>/geoip/*.txt 及 geoip 配置
  python3 scripts/build_dat.py verify --dir <dir>   解析 <dir>/geosite.dat 与 <dir>/geoip.dat，打印每个 code 的条目数

code 由 rules/ 的文件名映射而来（v2fly 只接受小写与连字符，写入文件时工具会再转成大写）：
  Advertising -> advertising，Advertising_Drop -> advertising-drop
另外 v2fly 的校验比 sing-box 严格（含下划线的域名或关键词会被判定为非法并使整个
构建中止），因此导出前会过滤，并在日志里报告跳过的数量。
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RULES = ROOT / "rules"

DOMAIN_KEYS = ("domain", "domain_suffix", "domain_keyword")
LABEL = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$")
KEYWORD = re.compile(r"^[A-Za-z0-9.-]+$")
TOLERANCE = 0.75


def load_rule(path: Path) -> dict:
    payload = json.loads(path.read_text(encoding="utf-8"))
    rules = payload.get("rules")
    if not isinstance(rules, list) or not rules:
        raise SystemExit(f"{path.name}: rules 为空")
    if len(rules) != 1:
        raise SystemExit(f"{path.name}: 预期单个 rule 对象，实际 {len(rules)}")
    return rules[0]


def canonical(code: str) -> str:
    """v2fly 的 list 名只接受小写与连字符，这里把 rules/ 的文件名映射过去。"""
    return code.lower().replace("_", "-")


def valid_domain(value: str) -> bool:
    text = value.strip()
    if not text or len(text) > 253:
        return False
    if text.startswith(".") or text.endswith(".") or ".." in text:
        return False
    for label in text.split("."):
        if len(label) > 63 or not LABEL.match(label):
            return False
    return True


def valid_keyword(value: str) -> bool:
    text = value.strip()
    if not text or text != value:
        return False
    return bool(KEYWORD.match(text))


def count_site_entries(rule: dict) -> int:
    total = 0
    for value in rule.get("domain", []) or []:
        total += 1 if valid_domain(value) else 0
    for value in rule.get("domain_suffix", []) or []:
        total += 1 if valid_domain(value) else 0
    for value in rule.get("domain_keyword", []) or []:
        total += 1 if valid_keyword(value) else 0
    return total


def export(out_dir: Path) -> int:
    site_dir = out_dir / "geosite"
    ip_dir = out_dir / "geoip"
    site_dir.mkdir(parents=True, exist_ok=True)
    ip_dir.mkdir(parents=True, exist_ok=True)
    # 清掉上一次的残留：否则旧的 <code> 文件会被 dlc / geoip 一起吃进去，
    # 生成多余的 code，而复查只验证"预期的在不在"，发现不了多出来的。
    for stale in (*site_dir.iterdir(), *ip_dir.iterdir()):
        if stale.is_file():
            stale.unlink()

    site_codes = []
    ip_codes = []
    dropped_total = 0

    for path in sorted(RULES.glob("*.json")):
        code = canonical(path.stem)
        rule = load_rule(path)

        lines = []
        skipped = []
        for value in rule.get("domain", []) or []:
            if valid_domain(value):
                lines.append(f"full:{value}")
            else:
                skipped.append(value)
        for value in rule.get("domain_suffix", []) or []:
            if valid_domain(value):
                lines.append(f"domain:{value}")
            else:
                skipped.append(value)
        for value in rule.get("domain_keyword", []) or []:
            if valid_keyword(value):
                lines.append(f"keyword:{value}")
            else:
                skipped.append(value)

        if lines:
            (site_dir / code).write_text("\n".join(lines) + "\n", encoding="utf-8")
            site_codes.append(code)
            note = f"，跳过 {len(skipped)} 条" if skipped else ""
            print(f"geosite {code}: {len(lines):,} 条{note}   ({path.stem} -> {code})")
            for value in skipped[:3]:
                print(f"    跳过: {value[:80]}")
            dropped_total += len(skipped)

        cidrs = rule.get("ip_cidr", []) or []
        if cidrs:
            (ip_dir / f"{code}.txt").write_text("\n".join(cidrs) + "\n", encoding="utf-8")
            ip_codes.append(code)
            print(f"geoip   {code}: {len(cidrs):,} 条   ({path.stem} -> {code})")

    if not site_codes:
        raise SystemExit("没有任何域名规则可导出")
    if not ip_codes:
        raise SystemExit("没有任何 IP 规则可导出")

    config = {
        "input": [
            {
                "type": "text",
                "action": "add",
                "args": {"name": code, "uri": str(ip_dir / f"{code}.txt")},
            }
            for code in ip_codes
        ],
        "output": [
            {
                "type": "v2rayGeoIPDat",
                "action": "output",
                "args": {"outputDir": str(out_dir), "outputName": "geoip.dat", "wantedList": ip_codes},
            }
        ],
    }
    (out_dir / "geoip-config.json").write_text(
        json.dumps(config, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    print(f"已生成配置 {out_dir / 'geoip-config.json'}")
    if dropped_total:
        print(f"共跳过 {dropped_total} 条 v2fly 不接受的值")
    return 0


def read_varint(buf: bytes, pos: int):
    result = 0
    shift = 0
    while True:
        if pos >= len(buf):
            raise ValueError("varint 越界")
        byte = buf[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, pos
        shift += 7
        if shift > 63:
            raise ValueError("varint 过长")


def iter_fields(buf: bytes):
    pos = 0
    while pos < len(buf):
        key, pos = read_varint(buf, pos)
        field, wire = key >> 3, key & 0x7
        if wire == 0:
            value, pos = read_varint(buf, pos)
            yield field, wire, value
        elif wire == 2:
            length, pos = read_varint(buf, pos)
            yield field, wire, buf[pos : pos + length]
            pos += length
        elif wire == 5:
            yield field, wire, buf[pos : pos + 4]
            pos += 4
        elif wire == 1:
            yield field, wire, buf[pos : pos + 8]
            pos += 8
        else:
            raise ValueError(f"不支持的 wire type {wire}")


DOMAIN_TYPES = {0: "keyword", 1: "regexp", 2: "domain", 3: "full"}


def parse_geosite(path: Path) -> dict:
    result = {}
    for field, wire, payload in iter_fields(path.read_bytes()):
        if field != 1 or wire != 2:
            continue
        code = ""
        counts = {name: 0 for name in DOMAIN_TYPES.values()}
        for sub_field, sub_wire, sub_payload in iter_fields(payload):
            if sub_field == 1 and sub_wire == 2:
                code = sub_payload.decode("utf-8")
            elif sub_field == 2 and sub_wire == 2:
                kind = 0
                for deep_field, deep_wire, deep_payload in iter_fields(sub_payload):
                    if deep_field == 1 and deep_wire == 0:
                        kind = deep_payload
                counts[DOMAIN_TYPES.get(kind, f"unknown{kind}")] += 1
        result[code] = counts
    return result


def parse_geoip(path: Path) -> dict:
    result = {}
    for field, wire, payload in iter_fields(path.read_bytes()):
        if field != 1 or wire != 2:
            continue
        code = ""
        count = 0
        for sub_field, sub_wire, sub_payload in iter_fields(payload):
            if sub_field == 1 and sub_wire == 2:
                code = sub_payload.decode("utf-8")
            elif sub_field == 2 and sub_wire == 2:
                count += 1
        result[code] = count
    return result


def verify(target: Path) -> int:
    geosite_path = target / "geosite.dat"
    geoip_path = target / "geoip.dat"
    for path in (geosite_path, geoip_path):
        if not path.exists():
            raise SystemExit(f"缺少产物 {path}")

    expected_site = {}
    expected_ip = {}
    for path in sorted(RULES.glob("*.json")):
        rule = load_rule(path)
        total = count_site_entries(rule)
        if total:
            expected_site[canonical(path.stem)] = total
        if rule.get("ip_cidr"):
            expected_ip[canonical(path.stem)] = len(rule["ip_cidr"])

    site = parse_geosite(geosite_path)
    ip = parse_geoip(geoip_path)

    print("== geosite.dat ==")
    for code, counts in site.items():
        total = sum(counts.values())
        detail = ", ".join(f"{k}={v:,}" for k, v in counts.items() if v)
        print(f"  {code:<18} {total:>7,}  ({detail})")

    print("== geoip.dat ==")
    for code, count in ip.items():
        print(f"  {code:<18} {count:>7,}")

    problems = []

    # 反向检查：产物里不该出现源目录没有的 code
    expected_site_codes = {code.upper() for code in expected_site}
    for code in site:
        if code not in expected_site_codes:
            problems.append(f"geosite 多出 code: {code}（源目录里没有对应文件）")
    expected_ip_codes = {code.upper() for code in expected_ip}
    for code in ip:
        if code not in expected_ip_codes:
            problems.append(f"geoip 多出 code: {code}（源目录里没有对应文件）")

    for code, source_total in expected_site.items():
        key = code.upper()
        if key not in site:
            problems.append(f"geosite 缺少 code: {key}")
            continue
        actual = sum(site[key].values())
        if actual == 0:
            problems.append(f"geosite {key}: 条目数为 0")
        elif actual > source_total:
            problems.append(f"geosite {key}: 实际 {actual:,} 多于源 {source_total:,}")
        elif actual < source_total * TOLERANCE:
            problems.append(f"geosite {key}: 实际 {actual:,} 明显少于源 {source_total:,}")

    for code, source_total in expected_ip.items():
        key = code.upper()
        if key not in ip:
            problems.append(f"geoip 缺少 code: {key}")
            continue
        actual = ip[key]
        if actual == 0:
            problems.append(f"geoip {key}: 条目数为 0")
        elif actual > source_total:
            problems.append(f"geoip {key}: 实际 {actual:,} 多于源 {source_total:,}")
        elif actual < source_total * TOLERANCE:
            problems.append(f"geoip {key}: 实际 {actual:,} 明显少于源 {source_total:,}")

    if problems:
        print("\n复查未通过：", file=sys.stderr)
        for item in problems:
            print(f"  - {item}", file=sys.stderr)
        return 1

    print(
        f"\n复查通过：geosite {len(site)} 个 code，geoip {len(ip)} 个 code。"
        "源与产物的差异只应来自 v2fly 不接受的值（导出时会打印跳过数）。"
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="导出并复查 v2fly dat 输入")
    sub = parser.add_subparsers(dest="command", required=True)

    export_cmd = sub.add_parser("export")
    export_cmd.add_argument("--out", type=Path, required=True)

    verify_cmd = sub.add_parser("verify")
    verify_cmd.add_argument("--dir", type=Path, required=True)

    args = parser.parse_args()
    if args.command == "export":
        args.out.mkdir(parents=True, exist_ok=True)
        return export(args.out)
    return verify(args.dir)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        raise SystemExit(130)
