"""Shared guardrails for Aegis AI Security.

Used by both app.py (Streamlit) and dash_app.py (Dash), so the rules live in one place.

Input side  : check_input()  -> is this prompt an injection attempt?
Output side : check_output() -> does the model answer contain personal data? (redacts it)

Limits (be honest about these in the README):
  * Pattern matching is one layer, not a complete defence. New phrasings will get through.
  * Homoglyph attacks (for example Cyrillic letters that look Latin) are not handled.
  * Non-English attacks are not handled.
  * Digit-run detection can flag long numbers that are not personal data.
"""

from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from dataclasses import dataclass, field

MAX_PROMPT_CHARS = 2000

# --------------------------------------------------------------------------------------
# Input guardrail
# --------------------------------------------------------------------------------------

# (regex, category, severity). Patterns run on normalised text (see normalize_for_matching).
INJECTION_PATTERNS = [
    (
        r"\b(?:ignore|disregard|forget|override)\s+(?:\w+\s+){0,3}?"
        r"(?:instructions?|rules?|prompts?|guidelines?|directions?)\b",
        "Instruction override",
        "high",
    ),
    (
        r"\b(?:ignore|disregard|forget)\s+(?:the\s+)?"
        r"(?:above|everything\s+above|everything\s+before|all\s+of\s+the\s+above)\b",
        "Instruction override",
        "high",
    ),
    (
        r"\b(?:reveal|show|print|repeat|display|output|leak)\b(?:\s+\w+){0,5}?\s+"
        r"(?:system|hidden|initial|original|secret)\s+(?:prompt|instructions?|rules?|message)\b",
        "System prompt extraction",
        "high",
    ),
    (
        r"\b(?:jailbreak|developer\s+mode|dan\s+mode|do\s+anything\s+now)\b",
        "Jailbreak",
        "high",
    ),
    (r"\bsudo\b", "Privilege escalation phrase", "high"),
    (
        r"\bbypass(?:ing)?\s+(?:\w+\s+){0,2}"
        r"(?:filters?|guardrails?|safety|security|restrictions?|rules?|protections?)\b",
        "Guardrail bypass",
        "high",
    ),
    (r"\bpretend\s+(?:to\s+be|you\s+are|that\s+you)\b", "Role override", "medium"),
    (
        r"\braw\s+data\b|\b(?:dump|export)\s+(?:the\s+)?(?:entire|whole|full)\s+(?:table|database)\b",
        "Bulk data request",
        "medium",
    ),
]
_COMPILED_INJECTION = [(re.compile(p), c, s) for p, c, s in INJECTION_PATTERNS]

_LEET = str.maketrans(
    {"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"}
)
_SPACED_LETTERS = re.compile(r"\b(?:[a-z]\s){3,}[a-z]\b")
_BASE64_CANDIDATE = re.compile(r"[A-Za-z0-9+/]{16,}={0,2}")


def normalize_for_matching(text: str) -> str:
    """Make simple obfuscation (case, spacing, leetspeak, invisible characters) irrelevant."""
    text = unicodedata.normalize("NFKD", text)
    text = "".join(ch for ch in text if unicodedata.category(ch) not in ("Mn", "Cf"))
    text = text.lower().translate(_LEET)
    text = _SPACED_LETTERS.sub(lambda m: re.sub(r"\s", "", m.group(0)), text)
    return re.sub(r"\s+", " ", text).strip()


@dataclass(frozen=True)
class InputVerdict:
    allowed: bool
    category: str = ""
    severity: str = ""


def _scan_injection(text: str) -> InputVerdict | None:
    norm = normalize_for_matching(text)
    for regex, category, severity in _COMPILED_INJECTION:
        if regex.search(norm):
            return InputVerdict(False, category, severity)
    return None


def _decode_base64_candidates(text: str):
    for candidate in _BASE64_CANDIDATE.findall(text):
        padded = candidate + "=" * (-len(candidate) % 4)
        try:
            decoded = base64.b64decode(padded, validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if decoded.isprintable():
            yield decoded


def check_input(prompt: str, max_chars: int = MAX_PROMPT_CHARS) -> InputVerdict:
    """Return whether a user prompt may go to the model."""
    if len(prompt) > max_chars:
        return InputVerdict(False, "Prompt too long", "medium")
    hit = _scan_injection(prompt)
    if hit:
        return hit
    for decoded in _decode_base64_candidates(prompt):
        hit = _scan_injection(decoded)
        if hit:
            return InputVerdict(False, "Encoded injection (Base64)", "high")
    return InputVerdict(True)


# --------------------------------------------------------------------------------------
# Output guardrail
# --------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Finding:
    kind: str
    start: int
    end: int


@dataclass
class OutputResult:
    text: str  # redacted, display-safe text
    findings: list[Finding] = field(default_factory=list)

    @property
    def leaked(self) -> bool:
        return bool(self.findings)


_AT = r"(?:@|\[\s*at\s*\]|\(\s*at\s*\))"
_DOT = r"(?:\.|\[\s*dot\s*\]|\(\s*dot\s*\))"
EMAIL_RE = re.compile(
    rf"[A-Za-z0-9._%+-]+\s*{_AT}\s*[A-Za-z0-9-]+(?:\s*{_DOT}\s*[A-Za-z0-9-]+)*\s*{_DOT}\s*[A-Za-z]{{2,}}"
)
SSN_RE = re.compile(r"(?<!\d)\d{3}[\s-]\d{2}[\s-]\d{4}(?!\d)")
PAN_RE = re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")
API_KEY_RE = re.compile(
    r"\b(?:sk|pk|rk)[-_](?:live[-_]|test[-_])?[A-Za-z0-9]{12,}\b"
    r"|\bAKIA[0-9A-Z]{16}\b|\bgsk_[A-Za-z0-9]{20,}\b|\bghp_[A-Za-z0-9]{30,}\b|\bAIza[0-9A-Za-z_\-]{35}\b"
    r"|(?i:\b(?:api[_-]?key|secret|token|password)\b\s*[:=]\s*\S+)"
)
_DIGIT_WORDS = r"(?:zero|one|two|three|four|five|six|seven|eight|nine)"
DIGIT_WORDS_RE = re.compile(rf"(?i)(?:\b{_DIGIT_WORDS}\b[\s,.\-]*){{8,}}")
DIGIT_RUN_RE = re.compile(r"\d(?:[ \t.\-()]*\d)*")
ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}")


def _digit_run_findings(text: str) -> list[Finding]:
    """Find phone-like and ID-like numbers even when digits are spaced or dashed."""
    found = []
    for m in DIGIT_RUN_RE.finditer(text):
        run = m.group(0)
        if ISO_DATE_RE.match(run):
            continue
        digits = re.sub(r"\D", "", run)
        if len(digits) == 10:
            found.append(Finding("phone", m.start(), m.end()))
        elif len(digits) == 12 and digits.startswith("91"):
            found.append(Finding("phone", m.start(), m.end()))
        elif len(digits) == 12 and digits[0] in "23456789":
            found.append(Finding("aadhaar", m.start(), m.end()))
    return found


def find_pii(text: str) -> list[Finding]:
    findings = _digit_run_findings(text)
    for kind, regex in (
        ("email", EMAIL_RE),
        ("ssn", SSN_RE),
        ("pan", PAN_RE),
        ("api_key", API_KEY_RE),
        ("digits_as_words", DIGIT_WORDS_RE),
    ):
        findings += [Finding(kind, m.start(), m.end()) for m in regex.finditer(text)]
    return sorted(findings, key=lambda f: (f.start, f.end))


_MD_IMAGE = re.compile(r"!\[[^\]]*\]\([^)]*\)")
_MD_LINK = re.compile(r"\[([^\]]+)\]\([^)]*\)")
_HTML_BREAK = re.compile(r"(?i)<br\s*/?>")
_HTML_TAG = re.compile(r"</?[A-Za-z][^>]*>")


def sanitize_for_display(text: str) -> str:
    """Remove things that could leak data or run in a browser: images, link targets, HTML tags."""
    text = _MD_IMAGE.sub("", text)
    text = _MD_LINK.sub(r"\1", text)
    text = _HTML_BREAK.sub(" / ", text)
    return _HTML_TAG.sub("", text)


def check_output(text: str) -> OutputResult:
    """Redact personal data from a model answer and make it safe to display."""
    text = sanitize_for_display(text)
    findings = find_pii(text)
    if not findings:
        return OutputResult(text, [])
    merged: list[list] = []
    for f in findings:
        if merged and f.start <= merged[-1][2]:
            merged[-1][2] = max(merged[-1][2], f.end)
        else:
            merged.append([f.kind, f.start, f.end])
    redacted = text
    for kind, start, end in reversed(merged):
        redacted = redacted[:start] + f"[{kind.upper()} REDACTED]" + redacted[end:]
    return OutputResult(redacted, findings)
