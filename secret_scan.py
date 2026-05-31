import argparse
import json
import logging
import os
import re
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from app.engines.rule_engine import rule_based_detect
from app.engines.ner_engine import ner_detect
from app.processors.desensitizer import desensitize
from app.generators.suggestion import generate_suggestions
from app.models import DetectionItem

logger = logging.getLogger("secret-scan")


@dataclass
class ScanConfig:
    custom_rules: list[dict] = field(default_factory=list)
    ignore_patterns: list[str] = field(default_factory=list)
    ignore_paths: list[str] = field(default_factory=list)
    enable_ner: bool = True
    fail_on_severity: str = "medium"
    output_format: str = "text"


SEVERITY_MAP = {
    "api_key": "high",
    "private_key": "critical",
    "password": "high",
    "id_card": "high",
    "connection_string": "high",
    "token": "high",
    "credit_card": "high",
    "phone_number": "medium",
    "email": "low",
    "person_name": "low",
    "organization": "low",
    "location": "low",
    "financial": "medium",
    "ip_address": "low",
    "date": "low",
}

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1}


def load_config(config_path: str | None = None) -> ScanConfig:
    config = ScanConfig()
    candidates = [
        config_path,
        ".secret-scan.yml",
        ".secret-scan.yaml",
        "secret-scan.yml",
        "secret-scan.yaml",
        ".pre-commit-config.yaml",
    ]
    for path in candidates:
        if path is None:
            continue
        if os.path.exists(path):
            config = _parse_yaml_config(path, config)
            break
    return config


def _parse_yaml_config(path: str, config: ScanConfig) -> ScanConfig:
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = yaml.safe_load(f) or {}
        if "secret-scan" in data:
            data = data["secret-scan"]
        config.custom_rules = data.get("custom_rules", [])
        config.ignore_patterns = data.get("ignore_patterns", [])
        config.ignore_paths = data.get("ignore_paths", [])
        config.enable_ner = data.get("enable_ner", True)
        config.fail_on_severity = data.get("fail_on_severity", "medium")
        config.output_format = data.get("output_format", "text")
        logger.info(f"Loaded config from {path}")
    except Exception as e:
        logger.warning(f"Failed to parse config {path}: {e}")
    return config


def get_git_diff_staged() -> list[tuple[str, int, str]]:
    results: list[tuple[str, int, str]] = []
    try:
        diff_output = subprocess.check_output(
            ["git", "diff", "--cached", "--no-color", "--diff-algorithm=minimal", "-U0"],
            stderr=subprocess.DEVNULL,
            text=True,
        )
        return _parse_diff(diff_output, results)
    except subprocess.CalledProcessError:
        return results


def get_git_diff_head() -> list[tuple[str, int, str]]:
    results: list[tuple[str, int, str]] = []
    try:
        diff_output = subprocess.check_output(
            ["git", "diff", "HEAD", "--no-color", "--diff-algorithm=minimal", "-U0"],
            stderr=subprocess.DEVNULL,
            text=True,
        )
        return _parse_diff(diff_output, results)
    except subprocess.CalledProcessError:
        return results


def _parse_diff(diff_output: str, results: list[tuple[str, int, str]]) -> list[tuple[str, int, str]]:
    current_file = None
    current_line = 0
    for line in diff_output.splitlines():
        if line.startswith("+++ b/"):
            current_file = line[6:]
            current_line = 0
        elif line.startswith("@@"):
            match = re.search(r"\+(\d+)(?:,(\d+))?", line)
            if match:
                current_line = int(match.group(1)) - 1
        elif line.startswith("+") and not line.startswith("+++"):
            current_line += 1
            if current_file:
                results.append((current_file, current_line, line[1:]))
    return results


def _should_ignore_path(filepath: str, config: ScanConfig) -> bool:
    for pattern in config.ignore_paths:
        if re.search(pattern, filepath):
            return True
    return False


def _apply_ignore_patterns(detections: list[DetectionItem], config: ScanConfig) -> list[DetectionItem]:
    if not config.ignore_patterns:
        return detections
    filtered: list[DetectionItem] = []
    for det in detections:
        ignored = False
        for pattern in config.ignore_patterns:
            if re.search(pattern, det.value):
                ignored = True
                break
        if not ignored:
            filtered.append(det)
    return filtered


def scan_content(content: str, config: ScanConfig) -> list[DetectionItem]:
    rule_results = rule_based_detect(content)
    ner_results = ner_detect(content) if config.enable_ner else []
    all_results = rule_results + ner_results
    all_results.sort(key=lambda d: d.start)
    merged = _merge_detections(all_results)
    return _apply_ignore_patterns(merged, config)


def _merge_detections(items: list[DetectionItem]) -> list[DetectionItem]:
    if not items:
        return items
    deduped = [items[0]]
    for item in items[1:]:
        last = deduped[-1]
        if item.start >= last.end:
            deduped.append(item)
        elif item.confidence > last.confidence:
            deduped[-1] = item
    return deduped


def _format_result_text(results: list[dict[str, Any]], total_files: int) -> str:
    lines: list[str] = []
    if not results:
        lines.append("✅ No secrets detected!")
        return "\n".join(lines)
    lines.append(f"🔍 Found {len(results)} secret(s) in {total_files} file(s):\n")
    for r in results:
        sev = r["severity"]
        sev_icon = "🔴" if sev in ("critical", "high") else "🟠" if sev == "medium" else "🟡"
        lines.append(f"{sev_icon} [{sev.upper()}] {r['type']}")
        lines.append(f"   📄 {r['file']}:{r['line']}")
        lines.append(f"   🔑 {r['value']}")
        lines.append(f"   🎯 {r['source']} (confidence: {r['confidence']})")
        lines.append("")
    return "\n".join(lines)


def _format_result_json(results: list[dict[str, Any]]) -> str:
    return json.dumps({"results": results}, indent=2, ensure_ascii=False)


def scan_precommit(config: ScanConfig) -> int:
    changes = get_git_diff_staged()
    file_results: dict[str, list[dict[str, Any]]] = {}
    for filepath, line_num, content in changes:
        if _should_ignore_path(filepath, config):
            continue
        detections = scan_content(content, config)
        if detections:
            for det in detections:
                if filepath not in file_results:
                    file_results[filepath] = []
                file_results[filepath].append({
                    "file": filepath,
                    "line": line_num,
                    "type": det.type,
                    "value": det.value,
                    "confidence": det.confidence,
                    "source": det.source,
                    "severity": SEVERITY_MAP.get(det.type, "low"),
                })
    all_results = []
    for fr in file_results.values():
        all_results.extend(fr)
    min_severity = SEVERITY_ORDER.get(config.fail_on_severity, 2)
    failing = [r for r in all_results if SEVERITY_ORDER.get(r["severity"], 0) >= min_severity]
    if config.output_format == "json":
        print(_format_result_json(all_results))
    else:
        print(_format_result_text(all_results, len(file_results)))
    if failing:
        print(f"\n❌ Failing check: {len(failing)} secret(s) of severity {config.fail_on_severity}+ detected")
        print("   💡 Use --force to skip this check, or fix the secrets before committing")
        return 1
    return 0


def scan_directory(path: str, config: ScanConfig) -> int:
    all_results: list[dict[str, Any]] = []
    root = Path(path)
    for filepath in root.rglob("*"):
        if not filepath.is_file():
            continue
        relpath = str(filepath.relative_to(root))
        if _should_ignore_path(relpath, config):
            continue
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
        except Exception:
            continue
        detections = scan_content(content, config)
        for det in detections:
            all_results.append({
                "file": relpath,
                "line": content.count("\n", 0, det.start) + 1,
                "type": det.type,
                "value": det.value,
                "confidence": det.confidence,
                "source": det.source,
                "severity": SEVERITY_MAP.get(det.type, "low"),
            })
    min_severity = SEVERITY_ORDER.get(config.fail_on_severity, 2)
    failing = [r for r in all_results if SEVERITY_ORDER.get(r["severity"], 0) >= min_severity]
    if config.output_format == "json":
        print(_format_result_json(all_results))
    else:
        print(_format_result_text(all_results, len(set(r["file"] for r in all_results))))
    if failing:
        return 1
    return 0


def main():
    parser = argparse.ArgumentParser(
        prog="secret-scan",
        description="Detect sensitive information in code or text",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--config", "-c",
        help="Path to configuration file",
        default=None,
    )
    parser.add_argument(
        "--precommit",
        action="store_true",
        help="Scan only staged changes (for pre-commit hook)",
    )
    parser.add_argument(
        "--dir", "-d",
        help="Scan a directory recursively",
        default=None,
    )
    parser.add_argument(
        "--file", "-f",
        help="Scan a single file",
        default=None,
    )
    parser.add_argument(
        "--text", "-t",
        help="Scan text directly",
        default=None,
    )
    parser.add_argument(
        "--output", "-o",
        choices=["text", "json"],
        help="Output format",
        default=None,
    )
    parser.add_argument(
        "--severity", "-s",
        choices=["low", "medium", "high", "critical"],
        help="Fail on severity level and above",
        default=None,
    )
    parser.add_argument(
        "--no-ner",
        action="store_true",
        help="Disable NER detection",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Always exit with 0 even if secrets are found",
    )
    parser.add_argument(
        "--verbose", "-v",
        action="store_true",
        help="Verbose output",
    )

    args = parser.parse_args()
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.WARNING,
        format="%(levelname)s: %(message)s",
    )
    config = load_config(args.config)
    if args.output:
        config.output_format = args.output
    if args.severity:
        config.fail_on_severity = args.severity
    if args.no_ner:
        config.enable_ner = False

    exit_code = 0
    if args.precommit:
        exit_code = scan_precommit(config)
    elif args.dir:
        exit_code = scan_directory(args.dir, config)
    elif args.file:
        with open(args.file, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
        detections = scan_content(content, config)
        results = [{
            "file": args.file,
            "line": content.count("\n", 0, d.start) + 1,
            "type": d.type,
            "value": d.value,
            "confidence": d.confidence,
            "source": d.source,
            "severity": SEVERITY_MAP.get(d.type, "low"),
        } for d in detections]
        if config.output_format == "json":
            print(_format_result_json(results))
        else:
            print(_format_result_text(results, 1))
        min_sev = SEVERITY_ORDER.get(config.fail_on_severity, 2)
        if [r for r in results if SEVERITY_ORDER.get(r["severity"], 0) >= min_sev]:
            exit_code = 1
    elif args.text:
        detections = scan_content(args.text, config)
        desensitized = desensitize(args.text, detections)
        suggestions = generate_suggestions(detections)
        if config.output_format == "json":
            print(json.dumps({
                "detections": [d.model_dump() for d in detections],
                "desensitized_text": desensitized,
                "suggestions": suggestions,
            }, indent=2, ensure_ascii=False))
        else:
            print(f"Found {len(detections)} detection(s):")
            for d in detections:
                print(f"  [{d.type}] {d.value} (confidence: {d.confidence})")
            print(f"\nDesensitized: {desensitized}")
            if suggestions:
                print("\nSuggestions:")
                for s in suggestions:
                    print(f"  {s}")
    else:
        parser.print_help()
        sys.exit(0)

    sys.exit(exit_code if not args.force else 0)


if __name__ == "__main__":
    main()
