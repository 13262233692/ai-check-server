import re
import time
import logging
from app.models import DetectionItem

logger = logging.getLogger(__name__)

REGEX_TIMEOUT = 2.0

SENSITIVE_PATTERNS: list[dict] = [
    {
        "name": "aws_access_key",
        "pattern": r"(?i)\bAKIA[0-9A-Z]{16}\b",
        "type": "api_key",
        "confidence": 0.95,
    },
    {
        "name": "aws_secret_key",
        "pattern": r"(?i)(?:aws_secret_access_key|secret_key)\s*[=:]\s*['\"]?[A-Za-z0-9/+=]{40}['\"]?",
        "type": "api_key",
        "confidence": 0.90,
    },
    {
        "name": "github_token",
        "pattern": r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,255}",
        "type": "api_key",
        "confidence": 0.95,
    },
    {
        "name": "slack_token",
        "pattern": r"xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24,34}",
        "type": "api_key",
        "confidence": 0.90,
    },
    {
        "name": "google_api_key",
        "pattern": r"\bAIza[0-9A-Za-z\-_]{35}\b",
        "type": "api_key",
        "confidence": 0.90,
    },
    {
        "name": "openai_api_key",
        "pattern": r"\bsk-[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}\b",
        "type": "api_key",
        "confidence": 0.95,
    },
    {
        "name": "generic_api_key",
        "pattern": r"(?i)(?:api[_-]?key|apikey|access[_-]?key)\s*[=:]\s*['\"]?[A-Za-z0-9\-_]{20,}['\"]?",
        "type": "api_key",
        "confidence": 0.75,
    },
    {
        "name": "password_assignment",
        "pattern": r"(?i)(?:password|passwd|pwd)\s*[=:]\s*['\"]?[^\s'\"]{6,}['\"]?",
        "type": "password",
        "confidence": 0.85,
    },
    {
        "name": "china_id_card",
        "pattern": r"\b[1-9]\d{5}(?:19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[\dXx]\b",
        "type": "id_card",
        "confidence": 0.90,
    },
    {
        "name": "phone_number_cn",
        "pattern": r"\b1[3-9]\d{9}\b",
        "type": "phone_number",
        "confidence": 0.80,
    },
    {
        "name": "email_address",
        "pattern": r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9\-]+(?:\.[a-zA-Z0-9\-]+)*\.[a-zA-Z]{2,}",
        "type": "email",
        "confidence": 0.70,
    },
    {
        "name": "credit_card_plain",
        "pattern": r"\b\d{13,19}\b",
        "type": "credit_card",
        "confidence": 0.65,
    },
    {
        "name": "credit_card_dashed",
        "pattern": r"\b\d{4}-\d{4}-\d{4}-\d{1,4}\b",
        "type": "credit_card",
        "confidence": 0.75,
    },
    {
        "name": "credit_card_spaced",
        "pattern": r"\b\d{4} \d{4} \d{4} \d{1,4}\b",
        "type": "credit_card",
        "confidence": 0.75,
    },
    {
        "name": "private_key",
        "pattern": r"-----BEGIN (?:RSA |EC |DSA )?PRIVATE KEY-----",
        "type": "private_key",
        "confidence": 0.95,
    },
    {
        "name": "jwt_token",
        "pattern": r"\beyJ[A-Za-z0-9\-_]+\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\b",
        "type": "token",
        "confidence": 0.90,
    },
    {
        "name": "ip_address",
        "pattern": r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b",
        "type": "ip_address",
        "confidence": 0.50,
    },
    {
        "name": "connection_string",
        "pattern": r"(?i)(?:mongodb|mysql|postgres|redis)://[^\s'\"]+",
        "type": "connection_string",
        "confidence": 0.85,
    },
]

_COMPILED_PATTERNS: list[tuple[dict, re.Pattern[str]]] | None = None


def _get_compiled_patterns() -> list[tuple[dict, re.Pattern[str]]]:
    global _COMPILED_PATTERNS
    if _COMPILED_PATTERNS is not None:
        return _COMPILED_PATTERNS
    compiled: list[tuple[dict, re.Pattern[str]]] = []
    for rule in SENSITIVE_PATTERNS:
        try:
            pat = re.compile(rule["pattern"], timeout=REGEX_TIMEOUT)
        except TypeError:
            pat = re.compile(rule["pattern"])
        compiled.append((rule, pat))
    _COMPILED_PATTERNS = compiled
    return _COMPILED_PATTERNS


def rule_based_detect(text: str) -> list[DetectionItem]:
    results: list[DetectionItem] = []
    for rule, compiled_pat in _get_compiled_patterns():
        try:
            t0 = time.monotonic()
            for match in compiled_pat.finditer(text):
                results.append(
                    DetectionItem(
                        type=rule["type"],
                        value=match.group(),
                        start=match.start(),
                        end=match.end(),
                        confidence=rule["confidence"],
                        source=f"rule:{rule['name']}",
                    )
                )
            elapsed = time.monotonic() - t0
            if elapsed > 0.5:
                logger.warning(
                    "Slow regex rule '%s': %.3fs on text (len=%d)",
                    rule["name"],
                    elapsed,
                    len(text),
                )
        except TimeoutError:
            logger.warning(
                "Regex timeout for rule '%s' on text (len=%d), skipping",
                rule["name"],
                len(text),
            )
        except re.error as exc:
            logger.warning(
                "Regex error for rule '%s': %s, skipping", rule["name"], exc
            )
    results.sort(key=lambda d: d.start)
    return _deduplicate(results)


def _deduplicate(items: list[DetectionItem]) -> list[DetectionItem]:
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
