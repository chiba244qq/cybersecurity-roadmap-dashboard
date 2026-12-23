#!/usr/bin/env python3
"""Lightweight Sigma rule validator & log-matching evaluator for cybersec lab.

Runs `sigma check <rule.yml>` (when sigma-cli is available) and evaluates the
rule's `detection` block against `lab/samples/sigma_lab_events.json` so
learners can verify True Positives, False Positives, and MITRE ATT&CK/ATLAS tags.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import yaml


DEFAULT_EVENTS = Path(__file__).resolve().parent / "samples" / "sigma_lab_events.json"


def run_sigma_check(rule_path: Path) -> tuple[bool, str]:
    """Run `sigma check` via sigma-cli if installed."""
    sigma_bin = shutil.which("sigma")
    if not sigma_bin:
        return True, "WARN: sigma-cli が PATH に見つかりません（YAML 構文・ログ照合のみ続行します）"
    proc = subprocess.run(
        [sigma_bin, "check", str(rule_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    output = (proc.stdout + "\n" + proc.stderr).strip()
    return proc.returncode == 0, output or "sigma check passed"


def match_field_value(event_val: Any, pattern: Any, modifiers: list[str]) -> bool:
    """Match a single Sigma field pattern with basic modifiers."""
    if event_val is None:
        return False
    text = str(event_val)
    pat = str(pattern)

    if "re" in modifiers:
        return re.search(pat, text) is not None

    text_cmp = text if "cased" in modifiers else text.lower()
    pat_cmp = pat if "cased" in modifiers else pat.lower()

    if "contains" in modifiers:
        return pat_cmp in text_cmp
    if "startswith" in modifiers:
        return text_cmp.startswith(pat_cmp)
    if "endswith" in modifiers:
        return text_cmp.endswith(pat_cmp)
    return text_cmp == pat_cmp


def match_selection(event: dict[str, Any], selection: Any) -> bool:
    """Evaluate a Sigma selection dict or list of dicts against an event."""
    if isinstance(selection, list):
        return any(match_selection(event, item) for item in selection)
    if not isinstance(selection, dict):
        return False

    for raw_key, raw_val in selection.items():
        parts = raw_key.split("|")
        field = parts[0]
        modifiers = parts[1:]
        event_val = event.get(field)

        patterns = raw_val if isinstance(raw_val, list) else [raw_val]
        if "all" in modifiers:
            if not all(match_field_value(event_val, p, modifiers) for p in patterns):
                return False
        else:
            if not any(match_field_value(event_val, p, modifiers) for p in patterns):
                return False
    return True


def eval_condition(condition: str, detection: dict[str, Any], event: dict[str, Any]) -> bool:
    """Evaluate common Sigma condition expressions (and/or/not/1 of/all of)."""
    names = [k for k in detection.keys() if k != "condition"]
    results = {name: match_selection(event, detection[name]) for name in names}

    expr = condition.strip()

    def repl_quantifier(match: re.Match[str]) -> str:
        quant = match.group(1)
        prefix = match.group(2).rstrip("*")
        matched = [v for k, v in results.items() if k.startswith(prefix)]
        if not matched:
            return "False"
        return str(all(matched) if quant == "all" else any(matched))

    expr = re.sub(r"\b(1|all)\s+of\s+([A-Za-z0-9_*]+)", repl_quantifier, expr)
    for name in sorted(names, key=len, reverse=True):
        expr = re.sub(rf"\b{re.escape(name)}\b", str(results[name]), expr)

    # Restrict eval to boolean operators only
    tokens = expr.replace("(", " ( ").replace(")", " ) ").split()
    allowed = {"True", "False", "and", "or", "not", "(", ")"}
    if not all(t in allowed for t in tokens):
        raise ValueError(f"Unsupported condition expression: {condition}")
    return bool(eval(expr, {"__builtins__": {}}, {}))


def main() -> int:
    parser = argparse.ArgumentParser(description="Validate a Sigma rule against lab sample events.")
    parser.add_argument("rule", type=Path, help="Path to Sigma YAML rule file")
    parser.add_argument("--mission", default="m1", choices=["m1", "m2", "m3"], help="Mission ID (m1, m2, m3)")
    parser.add_argument("--events", type=Path, default=DEFAULT_EVENTS, help="Path to sigma_lab_events.json")
    args = parser.parse_args()

    if not args.rule.exists():
        print(f"[ERROR] ルールファイルが見つかりません: {args.rule}", file=sys.stderr)
        return 2

    sigma_ok, sigma_msg = run_sigma_check(args.rule)
    print(f"=== 1. sigma-cli 構文チェック ===\n{sigma_msg}")
    if not sigma_ok:
        print("[FAIL] sigma check でエラーが検出されました。")
        return 1

    rule_data = yaml.safe_load(args.rule.read_text(encoding="utf-8"))
    if not isinstance(rule_data, dict) or "detection" not in rule_data:
        print("[ERROR] YAML に `detection` セクションがありません。", file=sys.stderr)
        return 1

    detection = rule_data["detection"]
    condition = str(detection.get("condition", "")).strip()
    if not condition:
        print("[ERROR] `detection.condition` が未定義です。", file=sys.stderr)
        return 1

    missions_data = json.loads(args.events.read_text(encoding="utf-8"))["missions"]
    mission = next(m for m in missions_data if m["id"] == args.mission)

    rule_tags = [str(t).lower() for t in (rule_data.get("tags") or [])]
    missing_tags = [t for t in mission["required_tags"] if t.lower() not in rule_tags]

    print(f"\n=== 2. ログ照合テスト: {mission['title']} ===")
    print(f"対象フレームワーク: {mission['framework']} ({mission['technique']})")

    tp = fp = fn = tn = 0
    for ev in mission["events"]:
        matched = eval_condition(condition, detection, ev)
        expected = bool(ev["expected_match"])
        if matched and expected:
            tp += 1
            status = "PASS (攻撃を検知)"
        elif not matched and not expected:
            tn += 1
            status = "PASS (正常を除外)"
        elif matched and not expected:
            fp += 1
            status = "FAIL (誤検知 / False Positive)"
        else:
            fn += 1
            status = "FAIL (見逃し / False Negative)"
        print(f"  - [{status}] {ev['id']}: {ev['label']}")

    print(f"\n=== 3. MITRE タグ確認 ===")
    if missing_tags:
        print(f"[WARN] 推奨 tags が不足しています: {', '.join(missing_tags)}")
    else:
        print(f"[OK] MITRE タグ一致: {', '.join(mission['required_tags'])}")

    if fn == 0 and fp == 0 and not missing_tags:
        print(f"\n[MISSION CLEAR] 検知率 100% / 誤検知 0 件！ パズル解答コード: {mission['pass_code']}")
        return 0

    print("\n[RETRY] 見逃し・誤検知、または MITRE タグ不足があります。`detection` や `tags` を調整して再実行してください。")
    return 1


if __name__ == "__main__":
    sys.exit(main())
