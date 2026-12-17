#!/usr/bin/env python3
"""Clean noisy Yokan fingerprint JSON rules in-place.

The engine treats sub-rules inside one fingerprint as OR-style evidence, so weak
single keywords (login/admin/index/后台) and path/status-only rules can create a
large number of false-positive hits. This script rewrites the exported Chinese
fingerprint JSON file by fixing obvious rule-shape issues, dropping weak generic
sub-rules, deduplicating, merging duplicate fingerprints, and limiting each
fingerprint to its strongest evidence.
"""
from __future__ import annotations

import argparse
import copy
import json
import re
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

TYPE_WEIGHT = {
    "favicon": 100,
    "title": 90,
    "header": 80,
    "body_regex": 75,
    "body": 60,
}

WEAK_EXACT_TERMS = {
    "", "login", "admin", "administrator", "index", "home", "welcome", "main", "root",
    "portal", "console", "dashboard", "error", "success", "ok", "static", "assets", "asset",
    "public", "upload", "uploads", "images", "image", "img", "css", "js", "api", "web",
    "后台", "登录", "登陆", "首页", "系统", "平台", "管理", "后台登录", "管理系统", "登录系统",
    "用户登录", "用户登陆", "404", "403", "401", "200",
}

WEAK_PHRASES = {
    "powered by", "copyright", "all rights reserved", "username", "password", "验证码",
    "remember me", "sign in", "log in", "用户登录", "请输入用户名", "请输入密码",
}

NOISY_FRONTEND_NAMES = {
    "jquery", "bootstrap", "vue", "react", "angular", "layui", "zepto", "webpack", "vite",
    "requirejs", "highcharts", "echarts", "element-ui", "antd", "jquery-ui",
}

TYPE_ALIASES = {
    "headers": "header",
    "server": "header",
    "banner": "header",
    "faviconhash": "favicon",
    "favicon_hash": "favicon",
    "icon_hash": "favicon",
    "icon": "favicon",
    "url": "path",
    "uri": "path",
    "status_code": "status",
    "statuscode": "status",
    "code": "status",
}

METHOD_ALIASES = {
    "": "contains",
    "word": "contains",
    "keyword": "contains",
    "contain": "contains",
    "regexp": "regex",
    "favicon": "hash",
    "faviconhash": "hash",
    "mmh3": "hash",
    "murmurhash3": "hash",
}

TITLE_TAG_RE = re.compile(r"(?is)<title[^>]*>(.*?)</title>")
TOKEN_RE = re.compile(r"[a-z0-9\u4e00-\u9fff]+", re.I)


def compact_json(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def normalize_text(value: Any) -> str:
    return str(value or "").strip()


def plain_content(value: str) -> str:
    value = normalize_text(value).lower()
    m = TITLE_TAG_RE.search(value)
    if m:
        value = m.group(1)
    value = re.sub(r"<[^>]+>", " ", value)
    value = re.sub(r"https?://", " ", value)
    value = re.sub(r"[\\/_.:;,#?=&+()\[\]{}'\"`<>|-]+", " ", value)
    return " ".join(value.split())


def name_tokens(name: str) -> set[str]:
    tokens = {t.lower() for t in TOKEN_RE.findall(name or "") if len(t) >= 3}
    tokens -= WEAK_EXACT_TERMS
    return tokens


def content_has_name_signal(content: str, name: str) -> bool:
    plain = plain_content(content)
    if not plain:
        return False
    for token in name_tokens(name):
        if token in plain:
            return True
    return False


def normalize_path(value: str) -> str:
    value = normalize_text(value)
    for marker in ("{{BaseURL}}", "{{baseurl}}", "{{Baseurl}}", "{{RootURL}}", "{{rooturl}}"):
        value = value.replace(marker, "")
    value = value.strip()
    if not value or value == "/":
        return ""
    if value.startswith(("http://", "https://")):
        slash = value.find("/", value.find("://") + 3)
        value = value[slash:] if slash >= 0 else ""
    if value and not value.startswith("/"):
        value = "/" + value
    return "" if value == "/" else value


def normalize_confidence(value: Any, rule_type: str, method: str, content: str, name: str) -> float:
    try:
        conf = float(value)
    except Exception:
        conf = 0.0
    if 1 < conf <= 100:
        conf = conf / 100.0
    if conf <= 0:
        if rule_type == "favicon":
            conf = 0.95
        elif rule_type == "title":
            conf = 0.88
        elif rule_type == "header":
            conf = 0.84
        elif method == "regex":
            conf = 0.86
        else:
            conf = 0.78
    if rule_type == "favicon":
        conf = max(conf, 0.92)
    if is_weak_content(content, name, rule_type):
        conf = min(conf, 0.55)
    return round(max(0.05, min(conf, 1.0)), 2)


def split_or_content(content: str, name: str, rule_type: str) -> str:
    if "|" not in content:
        return content
    kept: list[str] = []
    seen: set[str] = set()
    for part in content.split("|"):
        part = part.strip()
        if not part:
            continue
        key = plain_content(part)
        if is_weak_content(part, name, rule_type) and not content_has_name_signal(part, name):
            continue
        if key and key not in seen:
            seen.add(key)
            kept.append(part)
    return "|".join(kept)


def is_weak_content(content: str, name: str, rule_type: str) -> bool:
    content = normalize_text(content)
    plain = plain_content(content)
    if not plain:
        return True
    if plain in WEAK_EXACT_TERMS:
        return True
    if len(plain) <= 2:
        return True
    if any(phrase in plain for phrase in WEAK_PHRASES) and not content_has_name_signal(content, name):
        return True
    # Very short latin body keywords are usually too broad unless they are the product name.
    if rule_type == "body" and re.fullmatch(r"[a-z0-9]{1,4}", plain) and not content_has_name_signal(content, name):
        return True
    return False


def normalize_rule(raw: dict[str, Any], name: str) -> tuple[dict[str, Any] | None, str]:
    rule = copy.deepcopy(raw)
    rule_type = normalize_text(rule.get("type")).lower()
    rule_type = TYPE_ALIASES.get(rule_type, rule_type)
    method = normalize_text(rule.get("method")).lower()
    method = METHOD_ALIASES.get(method, method or "contains")
    content = normalize_text(rule.get("content"))
    path = normalize_path(normalize_text(rule.get("path")))
    status_code = normalize_text(rule.get("status_code"))
    headers = rule.get("headers") if isinstance(rule.get("headers"), dict) else None

    if method in {"hash", "md5"} and rule_type != "favicon":
        rule_type = "favicon"
    if rule_type == "path" and not path:
        path = normalize_path(content)

    if rule_type in {"path", "status"}:
        return None, "drop_structural_only"
    if not rule_type or not content:
        return None, "drop_empty"

    content = split_or_content(content, name, rule_type)
    if not content:
        return None, "drop_weak_or_terms"

    if is_weak_content(content, name, rule_type):
        return None, "drop_weak_content"

    # Noisy frontend/library fingerprints are useful as auxiliary tech but too noisy as standalone hits.
    if plain_content(name) in NOISY_FRONTEND_NAMES and rule_type in {"body", "title"}:
        if not path and not headers and rule_type != "favicon":
            return None, "drop_noisy_frontend"

    normalized = {
        "confidence": normalize_confidence(rule.get("confidence"), rule_type, method, content, name),
        "content": content,
        "headers": headers,
        "method": method,
        "path": path,
        "type": rule_type,
    }
    if status_code:
        normalized["status_code"] = status_code
    return normalized, "keep"


def rule_key(rule: dict[str, Any]) -> tuple[Any, ...]:
    headers = rule.get("headers") or {}
    return (
        rule.get("type", ""),
        rule.get("method", ""),
        normalize_text(rule.get("content")).lower(),
        normalize_text(rule.get("path")),
        normalize_text(rule.get("status_code")),
        tuple(sorted((str(k).lower(), str(v).lower()) for k, v in headers.items())),
    )


def rule_score(rule: dict[str, Any], name: str) -> tuple[float, int, int]:
    rule_type = rule.get("type", "")
    method = rule.get("method", "")
    type_key = "body_regex" if rule_type == "body" and method == "regex" else rule_type
    weight = TYPE_WEIGHT.get(type_key, 40)
    content = normalize_text(rule.get("content"))
    bonus = 0
    if content_has_name_signal(content, name):
        bonus += 15
    if rule.get("path"):
        bonus += 10
    if rule.get("status_code"):
        bonus += 5
    if len(plain_content(content)) >= 16:
        bonus += 8
    return (float(rule.get("confidence") or 0), weight + bonus, len(content))


def optimize_rules(raw_rules: list[Any], name: str, max_rules: int) -> tuple[list[dict[str, Any]], Counter[str]]:
    stats: Counter[str] = Counter()
    best_by_key: dict[tuple[Any, ...], dict[str, Any]] = {}
    for raw in raw_rules:
        if not isinstance(raw, dict):
            stats["drop_non_object"] += 1
            continue
        normalized, reason = normalize_rule(raw, name)
        stats[reason] += 1
        if not normalized:
            continue
        key = rule_key(normalized)
        current = best_by_key.get(key)
        if current is None or rule_score(normalized, name) > rule_score(current, name):
            best_by_key[key] = normalized

    rules = list(best_by_key.values())
    stats["dedup_removed"] += max(0, stats["keep"] - len(rules))
    rules.sort(key=lambda r: rule_score(r, name), reverse=True)
    if len(rules) > max_rules:
        stats["trimmed_excess"] += len(rules) - max_rules
        rules = rules[:max_rules]
    return rules, stats


def load_rule_array(value: Any) -> list[Any]:
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except Exception:
            return []
    if isinstance(value, dict):
        value = value.get("rules", [])
    return value if isinstance(value, list) else []


def merge_duplicate_items(items: list[dict[str, Any]], max_rules: int) -> tuple[list[dict[str, Any]], int]:
    merged: dict[tuple[str, str], dict[str, Any]] = {}
    duplicates = 0
    for item in items:
        key = (normalize_text(item.get("名称")).lower(), normalize_text(item.get("分类")).lower())
        if key not in merged:
            merged[key] = copy.deepcopy(item)
            continue
        duplicates += 1
        existing = merged[key]
        existing_rules = load_rule_array(existing.get("识别规则"))
        incoming_rules = load_rule_array(item.get("识别规则"))
        rules, _ = optimize_rules(existing_rules + incoming_rules, existing.get("名称", ""), max_rules)
        existing["识别规则"] = compact_json(rules)
        if not existing.get("版本") and item.get("版本"):
            existing["版本"] = item.get("版本")
        if item.get("参考链接") and item.get("参考链接") not in normalize_text(existing.get("参考链接")):
            existing["参考链接"] = "\n".join(x for x in [normalize_text(existing.get("参考链接")), item.get("参考链接")] if x)
        if item.get("作者") and item.get("作者") not in normalize_text(existing.get("作者")):
            existing["作者"] = " & ".join(x for x in [normalize_text(existing.get("作者")), item.get("作者")] if x)
    return list(merged.values()), duplicates


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("path", nargs="?", default="yokantest2/data/fingerprint_rules.json")
    parser.add_argument("--max-rules", type=int, default=8)
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()

    path = Path(args.path)
    root = json.loads(path.read_text())
    data = root.get("data")
    if not isinstance(data, list):
        raise SystemExit("fingerprint json must contain data[]")

    global_stats: Counter[str] = Counter()
    optimized_items: list[dict[str, Any]] = []
    before_subrules = 0
    after_subrules = 0

    for item in data:
        if not isinstance(item, dict):
            continue
        name = normalize_text(item.get("名称"))
        raw_rules = load_rule_array(item.get("识别规则"))
        before_subrules += len(raw_rules)
        rules, stats = optimize_rules(raw_rules, name, args.max_rules)
        global_stats.update(stats)
        if not rules:
            global_stats["drop_empty_fingerprint"] += 1
            continue
        new_item = copy.deepcopy(item)
        new_item["识别规则"] = compact_json(rules)
        optimized_items.append(new_item)
        after_subrules += len(rules)

    optimized_items, duplicate_items = merge_duplicate_items(optimized_items, args.max_rules)
    final_subrules = sum(len(load_rule_array(item.get("识别规则"))) for item in optimized_items)

    root["data"] = optimized_items
    root["total"] = len(optimized_items)
    root["note"] = "已进行指纹质量降噪：去弱规则、修正favicon、去重、限制单指纹强证据数量"

    report = {
        "file": str(path),
        "dry_run": args.dry_run,
        "fingerprints_before": len(data),
        "fingerprints_after": len(optimized_items),
        "duplicate_fingerprints_merged": duplicate_items,
        "subrules_before": before_subrules,
        "subrules_after_first_pass": after_subrules,
        "subrules_after": final_subrules,
        "stats": dict(sorted(global_stats.items())),
    }
    print(json.dumps(report, ensure_ascii=False, indent=2))

    if not args.dry_run:
        path.write_text(json.dumps(root, ensure_ascii=False, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
