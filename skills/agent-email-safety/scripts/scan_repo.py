#!/usr/bin/env python3
"""Read-only static scanner for common AI agent email production bugs.

Pure Python 3.12 stdlib CLI. Walks source files while respecting `.gitignore`
and common build directories, and reports concrete, evidence-backed findings
without modifying any files in the target repository.
"""

from __future__ import annotations

import argparse
import ast
import copy
import json
import os
import re
import sys
from dataclasses import dataclass
from enum import StrEnum
from pathlib import Path
from typing import Any

MAX_FILE_SIZE_BYTES = 2 * 1024 * 1024

SUPPORTED_EXTENSIONS: frozenset[str] = frozenset(
    {".py", ".ts", ".tsx", ".js", ".jsx", ".go", ".rb"}
)

DEFAULT_IGNORED_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "env",
        "node_modules",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "dist",
        "build",
        "out",
        ".next",
        ".nuxt",
        "vendor",
        "target",
        "coverage",
        "htmlcov",
    }
)


class Severity(StrEnum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class RuleId(StrEnum):
    HARDCODED_EMAIL_SECRET = "HARDCODED_EMAIL_SECRET"
    MISSING_OOO_LOOP_GUARD = "MISSING_OOO_LOOP_GUARD"
    UNTRUSTED_ATTACHMENT_TO_LLM = "UNTRUSTED_ATTACHMENT_TO_LLM"
    MISSING_THREADING_HEADERS = "MISSING_THREADING_HEADERS"
    MISSING_IDEMPOTENCY_KEY = "MISSING_IDEMPOTENCY_KEY"
    BOT_CLICK_TRIGGER = "BOT_CLICK_TRIGGER"


SEVERITY_RANK: dict[Severity, int] = {
    Severity.HIGH: 0,
    Severity.MEDIUM: 1,
    Severity.LOW: 2,
}


@dataclass(frozen=True)
class Finding:
    rule_id: RuleId
    severity: Severity
    file: str
    line: int
    snippet: str
    message: str
    fix: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": str(self.rule_id),
            "severity": str(self.severity),
            "file": self.file,
            "line": self.line,
            "snippet": self.snippet,
            "message": self.message,
            "fix": self.fix,
        }


@dataclass(frozen=True)
class ScanReport:
    root: str
    files_scanned: int
    findings: tuple[Finding, ...]
    unreadable_files: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "root": self.root,
            "files_scanned": self.files_scanned,
            "finding_count": len(self.findings),
            "unreadable_files": list(self.unreadable_files),
            "findings": [finding.to_dict() for finding in self.findings],
        }


COMMENT_PREFIXES: tuple[str, ...] = ("#", "//", "/*", "*")

PROVIDER_KEY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "Resend API key",
        re.compile(
            r"""(?P<q>["'`])(?P<lead>(?:Bearer\s+)?)(?P<prefix>re_)[A-Za-z0-9_]{16,}(?P=q)"""
        ),
    ),
    (
        "SendGrid API key",
        re.compile(
            r"""(?P<q>["'`])(?P<lead>(?:Bearer\s+)?)(?P<prefix>SG\.)[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}(?P=q)"""
        ),
    ),
    (
        "AgentMailbox credential",
        re.compile(
            r"""(?P<q>["'`])(?P<lead>(?:Bearer\s+)?)(?P<prefix>am_)(?:live|test|sk|key|[A-Za-z0-9])[A-Za-z0-9_-]{15,}(?P=q)"""
        ),
    ),
    (
        "Mailgun API key",
        re.compile(
            r"""(?P<q>["'`])(?P<lead>(?:Bearer\s+)?)(?P<prefix>key-)[0-9a-f]{32}(?P=q)""",
            re.IGNORECASE,
        ),
    ),
)

SMTP_OR_EMAIL_SECRET_RE = re.compile(
    r"""(?i)(?P<lhs>\b(?:smtp_pass(?:word)?|mail_pass(?:word)?|email_api_key|resend_api_key|sendgrid_api_key|postmark_(?:server_)?token|mailgun_api_key|agentmail_api_key|agentmailbox_client_secret)\b\s*[:=]\s*)(?P<q>["'`])(?P<value>[^"'`]{8,})(?P=q)"""
)

PLACEHOLDER_SECRET_RE = re.compile(
    r"""(?i)(?:example|placeholder|changeme|your[_-]|dummy|fake|replace[_-]|<[^>]+>|\$\{|xxx{2,}|00000000)"""
)

SEND_CALL_RE = re.compile(
    r"""(?:\bsend_email\b|\bsendEmail\b|\bsend_mail\b|\bsendMail\b|\bsend_reply\b|\breply_to_email\b|\breplyEmail\b|\bemails\.send\b|\bmessages\.send\b|\bsend_message\b|/api/v1/system/send\b)"""
)

INBOUND_HANDLER_RE = re.compile(
    r"""(?i)(?:message\.received|inbound[_-]?email|inbound[_-]?webhook|email[_-]?webhook|handle[_-]?inbound|on[_-]?inbound|receive[_-]?email|postmark[_-]?inbound|ses[_-]?inbound)"""
)

OOO_GUARD_RE = re.compile(
    r"""(?i)(?:auto[-_]submitted|x[-_]auto[-_]response[-_]suppress|precedence|email\.auto_replied|auto_replied|auto_reply_detected|is_auto_reply|is_ooo|skip_auto_reply)"""
)

UNTRUSTED_EMAIL_DATA_RE = re.compile(
    r"""(?i)\b(?:attachment_text|attachment_bytes|attachment_content|attachment_data|raw_attachment|email_body|inbound_body|raw_email|mail_body|message_body|email_html|email_text|parsed_email|attachments?\[|\.attachments?\b|email\.body|email\.attachment|message\.body|inbound\.body|payload\.body|payload\.text|payload\.html)"""
)

LLM_CALL_RE = re.compile(
    r"""(?:\bchat\.completions\.create\b|\bresponses\.create\b|\bmessages\.create\b|\bgenerate_content\b|\bgenerateText\b|\bstreamText\b|\bllm\.invoke\b|\bllm\.complete\b|\binvoke_llm\b|\bcall_llm\b|\banthropic\.messages\b|\bopenai\.)"""
)

SANITIZE_OR_QUARANTINE_RE = re.compile(
    r"""(?i)(?:clamav|quarantine|scan_status|scan_clean|virus_scan|malware_scan|sanitize|nh3\.|bleach\.|dompurify|untrusted_email|wrap_untrusted|strip_prompt_injection|treat_as_data)"""
)

REPLY_INDICATOR_RE = re.compile(
    r"""(?i)(?:\bsend_reply\b|\breply_to_email\b|\breplyEmail\b|\bsubject\s*[:=]\s*[f`"' ]*re:)"""
)

THREADING_HEADER_RE = re.compile(
    r"""(?i)(?:in[-_]reply[-_]to|inReplyTo|\breferences\b|thread[_-]?id|threadId)"""
)

LOOP_OR_WORKER_RE = re.compile(
    r"""(?:\bfor\s+|\bwhile\s+|\.forEach\s*\(|\.map\s*\(|Promise\.all|@shared_task|@celery|def\s+(?:process|handle|worker|consume|sync|retry|run_job)\w*|function\s+(?:process|handle|worker|consume|retry)\w*|async\s+(?:def|function)\s+(?:process|handle|worker|consume|retry)\w*|\bwebhook\b|\bqueue\b|\bconsumer\b|\bsqs\b)"""
)

IDEMPOTENCY_RE = re.compile(
    r"""(?i)(?:idempotency[-_]?key|idempotencyKey|dedup(?:e)?[-_]?key|dedupKey)"""
)

ENGAGEMENT_EVENT_RE = re.compile(
    r"""(?i)(?:["']email\.(?:opened|clicked)["']|event(?:_type|\s*\.type)?\s*[!=]==?\s*["'](?:open|opened|click|clicked)["']|case\s+["'](?:email\.)?(?:open|opened|click|clicked)["'])"""
)

BOT_FILTER_RE = re.compile(
    r"""(?i)(?:is_bot_event|isBotEvent|is_human_likely|isHumanLikely|human_click_count|human_open_count|bot_click|bot_open|is_bot|isBot|safelinks|scanner|filter_bot)"""
)


@dataclass(frozen=True)
class _GitignoreRule:
    pattern: str
    negated: bool
    dir_only: bool
    anchored: bool
    regex: re.Pattern[str]


def _gitignore_glob_to_regex(pattern: str) -> re.Pattern[str]:
    i = 0
    n = len(pattern)
    parts: list[str] = ["^"]
    while i < n:
        if pattern[i : i + 3] == "**/":
            parts.append("(?:.+/)?")
            i += 3
        elif pattern[i : i + 2] == "**":
            parts.append(".*")
            i += 2
        elif pattern[i] == "*":
            parts.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            parts.append("[^/]")
            i += 1
        elif pattern[i] == "[":
            j = i + 1
            if j < n and pattern[j] in "!^":
                j += 1
            if j < n and pattern[j] == "]":
                j += 1
            while j < n and pattern[j] != "]":
                j += 1
            if j >= n:
                parts.append(r"\[")
                i += 1
            else:
                cls_body = pattern[i + 1 : j]
                if cls_body.startswith("!"):
                    cls_body = "^" + cls_body[1:]
                candidate = f"[{cls_body}]"
                try:
                    re.compile(candidate)
                except re.error:
                    parts.append(re.escape(pattern[i : j + 1]))
                else:
                    parts.append(candidate)
                i = j + 1
        else:
            parts.append(re.escape(pattern[i]))
            i += 1
    parts.append("$")
    try:
        return re.compile("".join(parts))
    except re.error:
        return re.compile("^" + re.escape(pattern) + "$")


def _load_gitignore_rules(root: Path) -> list[_GitignoreRule]:
    gitignore = root / ".gitignore"
    if not gitignore.is_file() or gitignore.is_symlink():
        return []
    rules: list[_GitignoreRule] = []
    try:
        raw_lines = gitignore.read_text(encoding="utf-8", errors="ignore").splitlines()
    except OSError:
        return []

    for raw_line in raw_lines:
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        negated = False
        if line.startswith("!"):
            negated = True
            line = line[1:]
        elif line.startswith((r"\#", r"\!")):
            line = line[1:]
        if not line:
            continue
        dir_only = line.endswith("/")
        cleaned = line.rstrip("/")
        if not cleaned:
            continue
        anchored = "/" in cleaned
        pat = cleaned.lstrip("/")
        if not pat:
            continue
        rules.append(
            _GitignoreRule(
                pattern=pat,
                negated=negated,
                dir_only=dir_only,
                anchored=anchored,
                regex=_gitignore_glob_to_regex(pat),
            )
        )
    return rules


def _rule_matches_entry(rule: _GitignoreRule, rel_posix: str, is_dir: bool) -> bool:
    if rule.dir_only and not is_dir:
        return False
    target = rel_posix if rule.anchored else rel_posix.rsplit("/", 1)[-1]
    return rule.regex.match(target) is not None


def _evaluate_entry_rules(
    rel_posix: str,
    is_dir: bool,
    rules: list[_GitignoreRule],
    *,
    start_ignored: bool = False,
    start_idx: int = 0,
    inherited_ignore: bool = False,
) -> tuple[bool, int]:
    ignored = start_ignored
    last_match_idx = start_idx - 1 if start_ignored else -1
    for idx in range(start_idx, len(rules)):
        rule = rules[idx]
        if inherited_ignore and ignored and rule.negated and not rule.anchored:
            continue
        if _rule_matches_entry(rule, rel_posix, is_dir):
            ignored = not rule.negated
            last_match_idx = idx
            if not ignored:
                inherited_ignore = False
    return ignored, last_match_idx


def _has_later_negation_for_dir(
    rel_dir: str, rules: list[_GitignoreRule], after_idx: int
) -> bool:
    prefix = rel_dir + "/"
    dir_parts = rel_dir.split("/")
    for rule in rules[after_idx + 1 :]:
        if not rule.negated or not rule.anchored:
            continue
        if "**" in rule.pattern or rule.pattern.startswith(prefix):
            return True
        pat_parts = rule.pattern.split("/")
        if len(pat_parts) > len(dir_parts):
            prefix_pat = "/".join(pat_parts[: len(dir_parts)])
            if _gitignore_glob_to_regex(prefix_pat).match(rel_dir):
                return True
    return False


def _is_gitignored(rel_posix: str, is_dir: bool, rules: list[_GitignoreRule]) -> bool:
    if not rules:
        return False
    segments = rel_posix.split("/")
    ignored = False
    ignored_at = -1
    for depth in range(1, len(segments)):
        anc = "/".join(segments[:depth])
        if ignored:
            ignored, ignored_at = _evaluate_entry_rules(
                anc,
                is_dir=True,
                rules=rules,
                start_ignored=True,
                start_idx=ignored_at + 1,
                inherited_ignore=True,
            )
        else:
            ignored, ignored_at = _evaluate_entry_rules(anc, is_dir=True, rules=rules)

    if ignored:
        final_ignored, _ = _evaluate_entry_rules(
            rel_posix,
            is_dir=is_dir,
            rules=rules,
            start_ignored=True,
            start_idx=ignored_at + 1,
            inherited_ignore=True,
        )
        return final_ignored

    final_ignored, _ = _evaluate_entry_rules(rel_posix, is_dir=is_dir, rules=rules)
    return final_ignored


def _is_within_root(path: Path, root_resolved: Path) -> bool:
    try:
        resolved = path.resolve(strict=True)
    except OSError:
        return False
    return resolved.is_relative_to(root_resolved)


def _iter_source_files(root_resolved: Path) -> list[Path]:
    if root_resolved.is_file():
        if root_resolved.suffix.lower() not in SUPPORTED_EXTENSIONS:
            return []
        return [root_resolved]
    if not root_resolved.is_dir():
        return []

    rules = _load_gitignore_rules(root_resolved)
    discovered: list[Path] = []
    # Map directory relative posix path -> (ignored, last_match_idx)
    dir_states: dict[str, tuple[bool, int]] = {"": (False, -1)}

    for current_dir, dirnames, filenames in os.walk(root_resolved, followlinks=False):
        cur_path = Path(current_dir)
        cur_rel = "" if cur_path == root_resolved else cur_path.relative_to(root_resolved).as_posix()
        parent_ignored, parent_ignored_at = dir_states.get(cur_rel, (False, -1))

        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            if dirname in DEFAULT_IGNORED_DIRS:
                continue
            dir_path = cur_path / dirname
            if dir_path.is_symlink():
                continue
            rel_dir = f"{cur_rel}/{dirname}" if cur_rel else dirname
            if parent_ignored:
                dir_ignored, match_idx = _evaluate_entry_rules(
                    rel_dir,
                    is_dir=True,
                    rules=rules,
                    start_ignored=True,
                    start_idx=parent_ignored_at + 1,
                    inherited_ignore=True,
                )
            else:
                dir_ignored, match_idx = _evaluate_entry_rules(
                    rel_dir, is_dir=True, rules=rules
                )
            if dir_ignored and not _has_later_negation_for_dir(rel_dir, rules, match_idx):
                continue
            dir_states[rel_dir] = (dir_ignored, match_idx)
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in sorted(filenames):
            file_path = cur_path / filename
            if file_path.is_symlink():
                continue
            if file_path.suffix.lower() not in SUPPORTED_EXTENSIONS:
                continue
            if not _is_within_root(file_path, root_resolved):
                continue
            rel_file = f"{cur_rel}/{filename}" if cur_rel else filename
            if _is_gitignored(rel_file, is_dir=False, rules=rules):
                continue
            discovered.append(file_path)

    return discovered


def _redact_secrets(text: str) -> str:
    """Mask every matched provider key and SMTP/email password assignment."""
    redacted = text
    for _, pattern in PROVIDER_KEY_PATTERNS:
        redacted = pattern.sub(r"\g<q>\g<lead>\g<prefix>****\g<q>", redacted)

    def _mask_assignment(match: re.Match[str]) -> str:
        val = match.group("value")
        if val.endswith("****") or PLACEHOLDER_SECRET_RE.search(val):
            return match.group(0)
        return f"{match.group('lhs')}{match.group('q')}****{match.group('q')}"

    return SMTP_OR_EMAIL_SECRET_RE.sub(_mask_assignment, redacted)


def _is_comment_line(line: str) -> bool:
    stripped = line.lstrip()
    return not stripped or stripped.startswith(COMMENT_PREFIXES)


def _extract_call_window(lines: list[str], start_idx: int, max_lines: int = 18) -> str:
    """Capture lines spanning a send call or handler block starting at `start_idx`."""
    collected: list[str] = []
    depth = 0
    opened = False
    for idx in range(start_idx, min(len(lines), start_idx + max_lines)):
        line = lines[idx]
        collected.append(line)
        for ch in line:
            if ch in "({":
                depth += 1
                opened = True
            elif ch in ")}":
                depth -= 1
        if opened and depth <= 0:
            break
    return "\n".join(collected)


@dataclass(frozen=True)
class _CodeScope:
    header_start: int  # 0-based line index
    end_line: int  # 0-based line index (inclusive)
    context_text: str  # header + executable body (used for trigger matching)
    guard_text: str  # executable body only, no comments/docstrings/type-only decls
    is_module: bool = False
    is_inline_callback: bool = False


_INLINE_DATAFLOW_CALLBACK_RE = re.compile(
    r"\.(?:map|flatMap|filter|reduce|reduceRight|forEach|find|findIndex|some|every|sort|then|catch|finally)(?:<[^>()]*>)?\s*\($"
)
_RUBY_HEREDOC_OPEN_RE = re.compile(
    r"<<([-~]?)(['\"`]?)([A-Za-z_][A-Za-z0-9_]*)\2"
)
_RUBY_REGEX_PREFIX_KEYWORDS: frozenset[str] = frozenset(
    {"when", "if", "unless", "and", "or", "not", "return", "match", "scan", "sub", "gsub", "split"}
)


_CONTROL_FLOW_KEYWORDS: frozenset[str] = frozenset(
    {
        "if",
        "else",
        "for",
        "while",
        "switch",
        "catch",
        "with",
        "try",
        "do",
        "return",
        "case",
        "default",
        "select",
    }
)

_TS_TYPE_DECL_RE = re.compile(r"^\s*(?:export\s+)?(?:declare\s+)?(?:interface|type)\s+\w+")
_TS_TYPE_FIELD_RE = re.compile(
    r"^\s*(?:readonly\s+)?\w+\?\s*:\s*[^=]+[;,]?\s*$"
    r"|^\s*(?:readonly\s+)?\w+\s*:\s*(?:string|number|boolean|unknown|any|never|void|null|undefined|Record<[^>]+>|Array<[^>]+>)(?:\s*\|\s*(?:string|number|boolean|unknown|any|never|void|null|undefined))*\s*[;,]?\s*$"
)
_RUBY_BLOCK_OPEN_RE = re.compile(
    r"^\s*(?:def|class|module|if|unless|case|while|until|for|begin)\b|\bdo\s*(?:\|[^|]*\|)?\s*$"
)
_RUBY_END_RE = re.compile(r"^\s*end\b")
_RUBY_DEF_RE = re.compile(r"^\s*def\s+")


def _is_ruby_regex_start(source: str, slash_idx: int) -> bool:
    """Return True when `/` at `slash_idx` starts a Ruby regex literal rather than division."""
    j = slash_idx - 1
    while j >= 0 and source[j] in (" ", "\t"):
        j -= 1
    if j < 0 or source[j] in "\n\r([=,;:!?~&|+-*<>{":
        return True
    if source[j].isalnum() or source[j] == "_":
        end = j + 1
        while j >= 0 and (source[j].isalnum() or source[j] == "_"):
            j -= 1
        word = source[j + 1 : end]
        return word in _RUBY_REGEX_PREFIX_KEYWORDS
    return False


def _find_ruby_regex_end(source: str, slash_idx: int) -> int | None:
    """Return index of closing `/` for a single-line Ruby regex literal, or None."""
    i = slash_idx + 1
    n = len(source)
    in_class = False
    while i < n:
        ch = source[i]
        if ch in ("\n", "\r"):
            return None
        if ch == "\\" and i + 1 < n:
            i += 2
            continue
        if ch == "[" and not in_class:
            in_class = True
        elif ch == "]" and in_class:
            in_class = False
        elif ch == "/" and not in_class:
            return i
        i += 1
    return None


def _strip_comments_preserve_lines(
    source: str, *, is_ruby: bool, is_python: bool = False
) -> str:
    """Erase comments outside string literals while preserving newlines."""
    out: list[str] = []
    i = 0
    n = len(source)
    quote: str | None = None
    pending_heredocs: list[tuple[str, bool]] = []
    while i < n:
        ch = source[i]
        if quote is not None:
            if len(quote) == 3 and source[i : i + 3] == quote:
                out.append(quote)
                quote = None
                i += 3
                continue
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(source[i + 1])
                i += 2
                continue
            if len(quote) == 1 and (
                ch == quote
                or (ch == "\n" and not is_ruby and not is_python and quote in ("'", '"'))
            ):
                quote = None
            i += 1
            continue

        if is_ruby and ch == "\n" and pending_heredocs:
            out.append(ch)
            i += 1
            heredocs = pending_heredocs
            pending_heredocs = []
            for term, allow_indent in heredocs:
                while i < n:
                    nl = source.find("\n", i)
                    line_end = n if nl == -1 else nl
                    raw_line = source[i:line_end]
                    stripped = raw_line.rstrip("\r")
                    out.append(raw_line)
                    if nl != -1:
                        out.append("\n")
                        i = nl + 1
                    else:
                        i = n
                    matched = (stripped.strip() == term) if allow_indent else (stripped == term)
                    if matched:
                        break
            continue

        if is_ruby and ch == "<" and i + 1 < n and source[i + 1] == "<":
            hd_match = _RUBY_HEREDOC_OPEN_RE.match(source, i)
            if hd_match:
                flag, hd_quote, term = hd_match.groups()
                if flag or hd_quote or term.isupper():
                    pending_heredocs.append((term, bool(flag)))
                    out.append(hd_match.group(0))
                    i = hd_match.end()
                    continue

        if is_ruby and ch == "/" and _is_ruby_regex_start(source, i):
            regex_end = _find_ruby_regex_end(source, i)
            if regex_end is not None:
                out.append(source[i : regex_end + 1])
                i = regex_end + 1
                continue

        if is_python and source[i : i + 3] in ('"""', "'''"):
            quote = source[i : i + 3]
            out.append(quote)
            i += 3
            continue

        if ch in ("'", '"') or (not is_python and ch == "`"):
            quote = ch
            out.append(ch)
            i += 1
            continue

        if (is_ruby or is_python) and ch == "#":
            while i < n and source[i] not in ("\n", "\r"):
                out.append(" ")
                i += 1
            continue

        if not is_ruby and not is_python and ch == "/" and i + 1 < n and source[i + 1] == "/":
            while i < n and source[i] not in ("\n", "\r"):
                out.append(" ")
                i += 1
            continue

        if not is_ruby and not is_python and ch == "/" and i + 1 < n and source[i + 1] == "*":
            out.append("  ")
            i += 2
            while i < n:
                if source[i] == "*" and i + 1 < n and source[i + 1] == "/":
                    out.append("  ")
                    i += 2
                    break
                out.append(source[i] if source[i] in ("\n", "\r") else " ")
                i += 1
            continue

        out.append(ch)
        i += 1
    return "".join(out)


def _strip_ts_type_lines(text: str) -> list[str]:
    """Remove TypeScript interface/type declarations and type-only property lines."""
    lines = text.splitlines()
    out: list[str] = []
    skip_brace_depth = 0
    in_type_decl = False
    for line in lines:
        if in_type_decl:
            skip_brace_depth += line.count("{") - line.count("}")
            out.append("")
            if skip_brace_depth <= 0 and (";" in line or "}" in line or not line.strip()):
                in_type_decl = False
                skip_brace_depth = 0
            continue
        if _TS_TYPE_DECL_RE.match(line):
            out.append("")
            opens = line.count("{")
            closes = line.count("}")
            if opens > closes or ("=" in line and ";" not in line and opens == closes):
                in_type_decl = True
                skip_brace_depth = opens - closes
            continue
        if _TS_TYPE_FIELD_RE.match(line):
            out.append("")
            continue
        out.append(line)
    return out


def _strip_nested_python_defs(node: ast.AST) -> ast.AST:
    """Return a shallow-copied AST with nested function/class defs removed from compound blocks."""
    copied = copy.copy(node)
    for attr in ("body", "orelse", "finalbody"):
        stmts = getattr(copied, attr, None)
        if isinstance(stmts, list):
            filtered: list[ast.stmt] = []
            for stmt in stmts:
                if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    continue
                filtered.append(_strip_nested_python_defs(stmt))  # type: ignore[arg-type]
            if not filtered and attr == "body":
                filtered = [ast.Pass()]
            setattr(copied, attr, filtered)
    handlers = getattr(copied, "handlers", None)
    if isinstance(handlers, list):
        setattr(copied, "handlers", [_strip_nested_python_defs(h) for h in handlers])
    cases = getattr(copied, "cases", None)
    if isinstance(cases, list):
        setattr(copied, "cases", [_strip_nested_python_defs(c) for c in cases])
    return copied


def _unparse_python_executable_stmts(stmts: list[ast.stmt]) -> str:
    """Return unparsed executable Python statements excluding docstrings, annotations, and nested defs."""
    parts: list[str] = []
    for idx, stmt in enumerate(stmts):
        if (
            idx == 0
            and isinstance(stmt, ast.Expr)
            and isinstance(stmt.value, ast.Constant)
            and isinstance(stmt.value.value, str)
        ):
            continue
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            continue
        if isinstance(stmt, ast.AnnAssign):
            if stmt.value is None:
                continue
            parts.append(f"{ast.unparse(stmt.target)} = {ast.unparse(stmt.value)}")
            continue
        parts.append(ast.unparse(_strip_nested_python_defs(stmt)))
    return "\n".join(parts)


def _extract_python_scopes(source: str, line_count: int) -> list[_CodeScope] | None:
    try:
        tree = ast.parse(source)
        scopes: list[_CodeScope] = []
        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                start_line = min(
                    [node.lineno, *(d.lineno for d in node.decorator_list)]
                ) - 1
                end_line = (node.end_lineno or node.lineno) - 1
                guard_text = _unparse_python_executable_stmts(node.body)
                decorator_text = "\n".join(ast.unparse(d) for d in node.decorator_list)
                arg_names = " ".join(
                    a.arg
                    for a in (
                        *node.args.posonlyargs,
                        *node.args.args,
                        *node.args.kwonlyargs,
                        *([node.args.vararg] if node.args.vararg else []),
                        *([node.args.kwarg] if node.args.kwarg else []),
                    )
                )
                header_text = f"{decorator_text}\ndef {node.name}({arg_names}):"
                scopes.append(
                    _CodeScope(
                        header_start=start_line,
                        end_line=end_line,
                        context_text=f"{header_text}\n{guard_text}",
                        guard_text=guard_text,
                    )
                )

        module_guard = _unparse_python_executable_stmts(tree.body)
        scopes.append(
            _CodeScope(
                header_start=0,
                end_line=max(0, line_count - 1),
                context_text=module_guard,
                guard_text=module_guard,
                is_module=True,
            )
        )
        return scopes
    except (SyntaxError, RecursionError, MemoryError, ValueError):
        return None


def _find_matching_open_paren(text: str, close_idx: int, max_back: int = 4096) -> int | None:
    depth = 0
    quote: str | None = None
    i = close_idx
    stop = max(0, close_idx - max_back)
    while i >= stop:
        ch = text[i]
        if quote is not None:
            if ch == quote and (i == 0 or text[i - 1] != "\\"):
                quote = None
            elif ch == "\n" and quote in ("'", '"') and (i == 0 or text[i - 1] != "\\"):
                quote = None
            i -= 1
            continue
        if ch in ("'", '"', "`"):
            quote = ch
            i -= 1
            continue
        if ch == ")":
            depth += 1
        elif ch == "(":
            depth -= 1
            if depth == 0:
                return i
        i -= 1
    return None


def _is_function_body_brace(clean_source: str, brace_idx: int) -> tuple[bool, int, bool]:
    """Return `(is_fn_body, header_start_char, is_inline_callback)` in O(1) bounded lookback."""
    win_lo = max(0, brace_idx - 512)
    prefix = clean_source[win_lo:brace_idx].rstrip()
    if not prefix:
        return False, brace_idx, False
    prefix_end_abs = win_lo + len(prefix)

    # Arrow function: `(...) => {` or `arg => {`
    if prefix.endswith("=>"):
        before_arrow = prefix[:-2].rstrip()
        before_arrow_end_abs = win_lo + len(before_arrow)
        anchor = before_arrow_end_abs
        close_paren: int | None = None
        if before_arrow.endswith(")"):
            close_paren = before_arrow_end_abs - 1
        else:
            m_ret = re.search(r"\)\s*:\s*[^={};]+$", before_arrow)
            if m_ret:
                close_paren = win_lo + m_ret.start()
        if close_paren is not None:
            open_paren = _find_matching_open_paren(clean_source, close_paren)
            if open_paren is not None:
                anchor = open_paren
        else:
            param_match = re.search(r"[A-Za-z_$][A-Za-z0-9_$]*$", before_arrow)
            if param_match:
                anchor = win_lo + param_match.start()
        before_cb = clean_source[max(0, anchor - 128) : anchor].rstrip()
        if re.search(r"\basync$", before_cb):
            before_cb = before_cb[:-5].rstrip()
        is_inline_cb = bool(_INLINE_DATAFLOW_CALLBACK_RE.search(before_cb))
        nl_pos = clean_source.rfind("\n", max(0, anchor - 512), anchor)
        line_start = nl_pos + 1 if nl_pos != -1 else max(0, anchor - 512)
        return True, line_start, is_inline_cb

    # Function/method declaration: `func ...(...) [retType] {` or `function ...(...) [: Ret] {`
    # Reject object literals, interfaces, or inline parameter type annotations like `event: {`.
    if prefix[-1] in ":={[,;":
        return False, brace_idx, False

    # Walk back over an optional return type (e.g. `: Promise<void>`, `error`, `(int, error)`)
    # to locate the parameter list closing `)`.
    search_end = len(prefix) - 1
    close_paren = None
    if prefix[search_end] == ")":
        close_paren = prefix_end_abs - 1
    else:
        lo = max(0, search_end - 160)
        for pos in range(search_end, lo - 1, -1):
            ch = prefix[pos]
            if ch in "{};=":
                break
            if ch == ")":
                close_paren = win_lo + pos
                break

    if close_paren is None:
        return False, brace_idx, False

    open_paren = _find_matching_open_paren(clean_source, close_paren)
    if open_paren is None:
        return False, brace_idx, False

    bp_lo = max(0, open_paren - 256)
    before_paren = clean_source[bp_lo:open_paren].rstrip()
    if not before_paren:
        return False, brace_idx, False

    nl_pos = clean_source.rfind("\n", bp_lo, open_paren)
    line_start = nl_pos + 1 if nl_pos != -1 else bp_lo
    header_lead = clean_source[line_start:open_paren].strip()

    # Inspect identifier immediately preceding `(`.
    ident_match = re.search(r"([A-Za-z_$][A-Za-z0-9_$]*)$", before_paren)
    if ident_match:
        ident = ident_match.group(1)
        if ident in _CONTROL_FLOW_KEYWORDS:
            return False, brace_idx, False
        if ident in ("function", "func") and not before_paren[: ident_match.start()].endswith("."):
            before_kw = before_paren[: ident_match.start()].rstrip()
            if re.search(r"\basync$", before_kw):
                before_kw = before_kw[:-5].rstrip()
            is_inline_cb = bool(_INLINE_DATAFLOW_CALLBACK_RE.search(before_kw))
            return True, line_start, is_inline_cb
        if re.match(
            r"^(?:(?:export|default|async|public|private|protected|static|override)\s+)*(?:function|func)\b",
            header_lead,
        ) or re.match(
            r"^(?:(?:export|default|async|public|private|protected|static|override)\s+)*[A-Za-z_$][A-Za-z0-9_$]*\s*(?:<[^>]*>)?\s*$",
            header_lead,
        ):
            return True, line_start, False
        return False, brace_idx, False

    # Anonymous `function (...) {` or Go `func(...) {` already matched above; handle Go `func (r *T) Name(...) {`.
    if header_lead.startswith("func "):
        return True, line_start, False
    return False, brace_idx, False


def _extract_brace_scopes(source: str) -> list[_CodeScope]:
    """Extract brace-delimited function scopes in linear O(N) time."""
    clean_source = _strip_comments_preserve_lines(source, is_ruby=False)
    line_offsets: list[int] = [0]
    for idx, ch in enumerate(clean_source):
        if ch == "\n":
            line_offsets.append(idx + 1)

    def char_to_line(pos: int) -> int:
        lo, hi = 0, len(line_offsets) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if line_offsets[mid] <= pos:
                lo = mid
            else:
                hi = mid - 1
        return lo

    # Each record: [hdr_char, brace_char, end_char, hdr_line, is_inline_cb, direct_non_inline_children]
    fn_records: list[list[Any]] = []
    brace_stack: list[int | None] = []  # None for non-function `{`, else index into fn_records
    enclosing_fn_stack: list[int] = []

    quote: str | None = None
    i = 0
    n = len(clean_source)
    while i < n:
        ch = clean_source[i]
        if quote is not None:
            if ch == "\\" and i + 1 < n:
                i += 2
                continue
            if ch == quote or (ch == "\n" and quote in ("'", '"')):
                quote = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            quote = ch
            i += 1
            continue
        if ch == "{":
            is_fn, hdr_char, is_inline_cb = _is_function_body_brace(clean_source, i)
            if is_fn:
                fn_idx = len(fn_records)
                fn_records.append([hdr_char, i, n - 1, char_to_line(hdr_char), is_inline_cb, []])
                if not is_inline_cb:
                    for anc_idx in reversed(enclosing_fn_stack):
                        fn_records[anc_idx][5].append(fn_idx)
                        if not fn_records[anc_idx][4]:
                            break
                brace_stack.append(fn_idx)
                enclosing_fn_stack.append(fn_idx)
            else:
                brace_stack.append(None)
        elif ch == "}" and brace_stack:
            closed_fn = brace_stack.pop()
            if closed_fn is not None:
                fn_records[closed_fn][2] = i
                if enclosing_fn_stack and enclosing_fn_stack[-1] == closed_fn:
                    enclosing_fn_stack.pop()
        i += 1

    scopes: list[_CodeScope] = []
    for hdr_char, brace_char, end_char, hdr_line, is_inline_cb, direct_children in fn_records:
        if not direct_children:
            raw_body = clean_source[brace_char + 1 : end_char]
        else:
            parts: list[str] = []
            cursor = brace_char + 1
            for child_idx in direct_children:
                c_brace = fn_records[child_idx][1]
                c_end = fn_records[child_idx][2]
                if c_brace + 1 > cursor:
                    parts.append(clean_source[cursor : c_brace + 1])
                nl_count = clean_source.count("\n", c_brace + 1, c_end)
                if nl_count:
                    parts.append("\n" * nl_count)
                if c_end > cursor:
                    cursor = c_end
            if cursor < end_char:
                parts.append(clean_source[cursor:end_char])
            raw_body = "".join(parts)

        guard_text = "\n".join(_strip_ts_type_lines(raw_body))
        header_text = clean_source[hdr_char:brace_char]
        scopes.append(
            _CodeScope(
                header_start=hdr_line,
                end_line=char_to_line(end_char),
                context_text=f"{header_text}\n{guard_text}",
                guard_text=guard_text,
                is_inline_callback=is_inline_cb,
            )
        )
    return scopes


def _extract_ruby_scopes(source: str) -> list[_CodeScope]:
    clean_source = _strip_comments_preserve_lines(source, is_ruby=True)
    clean_lines = clean_source.splitlines()
    scopes: list[_CodeScope] = []
    idx = 0
    total = len(clean_lines)
    while idx < total:
        if _RUBY_DEF_RE.match(clean_lines[idx]):
            depth = 1
            end_idx = idx
            for j in range(idx + 1, total):
                line = clean_lines[j]
                if _RUBY_BLOCK_OPEN_RE.search(line):
                    depth += 1
                if _RUBY_END_RE.match(line):
                    depth -= 1
                    if depth == 0:
                        end_idx = j
                        break
            else:
                end_idx = total - 1
            body = "\n".join(clean_lines[idx + 1 : end_idx])
            header = clean_lines[idx]
            scopes.append(
                _CodeScope(
                    header_start=idx,
                    end_line=end_idx,
                    context_text=f"{header}\n{body}",
                    guard_text=body,
                )
            )
            idx = end_idx + 1
            continue
        idx += 1
    return scopes


def _extract_scopes(rel_path: str, source: str, lines: list[str]) -> tuple[list[_CodeScope], list[str]]:
    ext = Path(rel_path).suffix.lower()
    if ext == ".py":
        py_scopes = _extract_python_scopes(source, len(lines))
        clean_lines = _strip_comments_preserve_lines(
            source, is_ruby=False, is_python=True
        ).splitlines()
        scopes = py_scopes if py_scopes is not None else []
    elif ext == ".rb":
        clean_lines = _strip_comments_preserve_lines(source, is_ruby=True).splitlines()
        scopes = _extract_ruby_scopes(source)
    else:
        clean_source = _strip_comments_preserve_lines(source, is_ruby=False)
        clean_lines = _strip_ts_type_lines(clean_source)
        scopes = _extract_brace_scopes(source)

    if len(clean_lines) < len(lines):
        clean_lines.extend([""] * (len(lines) - len(clean_lines)))
    return scopes, clean_lines


def _ancestor_window_text(
    scopes: list[_CodeScope],
    chain: list[_CodeScope],
    clean_lines: list[str],
    lo: int,
    hi: int,
) -> str:
    """Return clean_lines[lo..hi] excluding bodies of unrelated sibling functions."""
    chain_ids = {id(s) for s in chain}
    siblings = [
        s
        for s in scopes
        if not s.is_module
        and not s.is_inline_callback
        and id(s) not in chain_ids
        and s.header_start <= hi
        and s.end_line >= lo
    ]
    selected: list[str] = []
    for line_i in range(lo, hi + 1):
        if any(s.header_start <= line_i <= s.end_line for s in siblings):
            continue
        selected.append(clean_lines[line_i])
    return "\n".join(selected)


def _enclosing_scopes(
    scopes: list[_CodeScope], clean_lines: list[str], line_idx: int
) -> list[_CodeScope]:
    """Return enclosing scopes for `line_idx`, ordered innermost to outermost."""
    fn_containing = [
        scope
        for scope in scopes
        if not scope.is_module and scope.header_start <= line_idx <= scope.end_line
    ]
    if fn_containing:
        return sorted(
            fn_containing,
            key=lambda s: (s.end_line - s.header_start, -s.header_start),
        )

    mod_containing = [
        scope
        for scope in scopes
        if scope.is_module and scope.header_start <= line_idx <= scope.end_line
    ]
    if mod_containing:
        return mod_containing

    lo = max(0, line_idx - 12)
    hi = min(len(clean_lines) - 1, line_idx + 12)
    local_text = "\n".join(clean_lines[lo : hi + 1])
    return [
        _CodeScope(
            header_start=lo,
            end_line=hi,
            context_text=local_text,
            guard_text=local_text,
        )
    ]


def _scan_file(rel_path: str, source: str) -> list[Finding]:
    lines = source.splitlines()
    findings: list[Finding] = []
    reported_keys: set[tuple[RuleId, int]] = set()
    scopes, clean_lines = _extract_scopes(rel_path, source, lines)

    def add_finding(
        rule_id: RuleId,
        severity: Severity,
        line_no: int,
        snippet: str,
        message: str,
        fix: str,
    ) -> None:
        key = (rule_id, line_no)
        if key in reported_keys:
            return
        reported_keys.add(key)
        safe_snippet = _redact_secrets(snippet).strip()[:120]
        findings.append(
            Finding(
                rule_id=rule_id,
                severity=severity,
                file=rel_path,
                line=line_no,
                snippet=safe_snippet,
                message=message,
                fix=fix,
            )
        )

    # 1. HARDCODED_EMAIL_SECRET
    for idx, line in enumerate(lines):
        if _is_comment_line(line):
            continue
        matched_provider = False
        for label, pattern in PROVIDER_KEY_PATTERNS:
            if pattern.search(line):
                add_finding(
                    rule_id=RuleId.HARDCODED_EMAIL_SECRET,
                    severity=Severity.HIGH,
                    line_no=idx + 1,
                    snippet=line,
                    message=f"Hardcoded {label} found in source code.",
                    fix="Move credentials to environment variables or short-lived OAuth 2.1 tokens and rotate the exposed key.",
                )
                matched_provider = True
                break
        if matched_provider:
            continue
        secret_match = SMTP_OR_EMAIL_SECRET_RE.search(line)
        if secret_match and not PLACEHOLDER_SECRET_RE.search(secret_match.group("value")):
            add_finding(
                rule_id=RuleId.HARDCODED_EMAIL_SECRET,
                severity=Severity.HIGH,
                line_no=idx + 1,
                snippet=line,
                message="Hardcoded SMTP password or email provider API key found in source code.",
                fix="Load the secret from environment configuration or a secret manager and rotate the exposed value.",
            )

    # 2. MISSING_OOO_LOOP_GUARD (scoped per enclosing handler chain)
    reported_ooo_scopes: set[tuple[int, int]] = set()
    for idx, line in enumerate(lines):
        if _is_comment_line(line):
            continue
        if re.match(r"^\s*(?:async\s+)?(?:def|function|func)\s+", line):
            continue
        if not SEND_CALL_RE.search(line):
            continue
        chain = _enclosing_scopes(scopes, clean_lines, idx)
        inner = chain[0]
        scope_key = (inner.header_start, inner.end_line)
        if scope_key in reported_ooo_scopes:
            continue
        if any(INBOUND_HANDLER_RE.search(s.context_text) for s in chain) and not any(
            OOO_GUARD_RE.search(s.guard_text) for s in chain
        ):
            reported_ooo_scopes.add(scope_key)
            add_finding(
                rule_id=RuleId.MISSING_OOO_LOOP_GUARD,
                severity=Severity.HIGH,
                line_no=idx + 1,
                snippet=line,
                message="Inbound email handler sends a reply without an out-of-office loop guard.",
                fix=(
                    "Skip auto-replies before sending by checking `Auto-Submitted`, `Precedence`, "
                    "`X-Auto-Response-Suppress`, or `email.auto_replied` webhook events."
                ),
            )

    # 3. UNTRUSTED_ATTACHMENT_TO_LLM (scoped per enclosing function chain)
    for idx, line in enumerate(lines):
        if _is_comment_line(line):
            continue
        if not LLM_CALL_RE.search(line):
            continue
        chain = _enclosing_scopes(scopes, clean_lines, idx)
        if any(SANITIZE_OR_QUARANTINE_RE.search(s.guard_text) for s in chain):
            continue
        outer = chain[-1]
        lo = max(outer.header_start, idx - 8)
        hi = min(outer.end_line, idx + 12)
        nearby = _ancestor_window_text(scopes, chain, clean_lines, lo, hi)
        if UNTRUSTED_EMAIL_DATA_RE.search(nearby):
            add_finding(
                rule_id=RuleId.UNTRUSTED_ATTACHMENT_TO_LLM,
                severity=Severity.HIGH,
                line_no=idx + 1,
                snippet=line,
                message="Inbound email body or attachment is passed to an LLM call without quarantine or sanitization.",
                fix=(
                    "Verify attachment malware scanning (such as ClamAV quarantine) and isolate or sanitize "
                    "untrusted email content before inserting it into model prompts."
                ),
            )

    # 4. MISSING_THREADING_HEADERS & 5. MISSING_IDEMPOTENCY_KEY
    for idx, line in enumerate(lines):
        if _is_comment_line(line):
            continue
        if not SEND_CALL_RE.search(line):
            continue
        # Ignore function definitions (e.g. `def send_email(...)` or `function sendEmail(...)`).
        if re.match(r"^\s*(?:async\s+)?(?:def|function|func)\s+", line):
            continue

        chain = _enclosing_scopes(scopes, clean_lines, idx)
        outer = chain[-1]
        call_block = _extract_call_window(clean_lines, idx)
        ctx_lo = max(outer.header_start, idx - 12)
        context_before = _ancestor_window_text(scopes, chain, clean_lines, ctx_lo, idx)

        if REPLY_INDICATOR_RE.search(call_block) or REPLY_INDICATOR_RE.search(clean_lines[idx]):
            if not THREADING_HEADER_RE.search(call_block) and not THREADING_HEADER_RE.search(context_before):
                add_finding(
                    rule_id=RuleId.MISSING_THREADING_HEADERS,
                    severity=Severity.MEDIUM,
                    line_no=idx + 1,
                    snippet=line,
                    message="Reply send call omits `In-Reply-To`, `References`, or `thread_id`.",
                    fix="Set `in_reply_to` (or `In-Reply-To` and `References` headers) or `thread_id` so replies stay in the original thread.",
                )

        if LOOP_OR_WORKER_RE.search(context_before):
            if not IDEMPOTENCY_RE.search(call_block) and not IDEMPOTENCY_RE.search(context_before):
                add_finding(
                    rule_id=RuleId.MISSING_IDEMPOTENCY_KEY,
                    severity=Severity.MEDIUM,
                    line_no=idx + 1,
                    snippet=line,
                    message="Email send inside a loop, worker, or webhook omits an idempotency key.",
                    fix="Pass a deterministic `idempotency_key` (or `Idempotency-Key` header) so retries cannot send duplicate emails.",
                )

    # 6. BOT_CLICK_TRIGGER (scoped per enclosing handler chain)
    for idx, line in enumerate(lines):
        if _is_comment_line(line):
            continue
        if not ENGAGEMENT_EVENT_RE.search(clean_lines[idx]):
            continue
        chain = _enclosing_scopes(scopes, clean_lines, idx)
        if not any(BOT_FILTER_RE.search(s.guard_text) for s in chain):
            add_finding(
                rule_id=RuleId.BOT_CLICK_TRIGGER,
                severity=Severity.MEDIUM,
                line_no=idx + 1,
                snippet=line,
                message="Webhook handles `opened` or `clicked` events without filtering automated security scanners.",
                fix=(
                    "Check `is_bot_event` or `is_human_likely` before triggering workflows on opens or clicks, "
                    "because security gateways pre-fetch links and pixels."
                ),
            )

    return findings


def scan_repository(target: Path) -> ScanReport:
    """Scan a directory or file read-only and return sorted findings."""
    if not target.exists():
        raise FileNotFoundError(f"Path does not exist: {target}")

    resolved = target.resolve()
    base_root = resolved if resolved.is_dir() else resolved.parent
    files = _iter_source_files(resolved)
    all_findings: list[Finding] = []
    unreadable_files: list[str] = []
    files_scanned = 0

    for file_path in files:
        rel = file_path.resolve().relative_to(base_root).as_posix()
        try:
            file_size = file_path.stat().st_size
        except OSError:
            unreadable_files.append(rel)
            continue
        if file_size > MAX_FILE_SIZE_BYTES:
            continue
        try:
            content = file_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            unreadable_files.append(rel)
            continue
        try:
            file_findings = _scan_file(rel, content)
        except (RecursionError, MemoryError, ValueError):
            unreadable_files.append(rel)
            continue
        files_scanned += 1
        all_findings.extend(file_findings)

    all_findings.sort(
        key=lambda f: (SEVERITY_RANK[f.severity], f.file, f.line, str(f.rule_id))
    )
    unreadable_files.sort()
    return ScanReport(
        root=str(resolved),
        files_scanned=files_scanned,
        findings=tuple(all_findings),
        unreadable_files=tuple(unreadable_files),
    )


def format_report_text(report: ScanReport) -> str:
    """Render a deterministic tabular safety scan report."""
    summary_line = f"Files scanned: {report.files_scanned} | Findings: {len(report.findings)}"
    if report.unreadable_files:
        summary_line += f" | Unreadable: {len(report.unreadable_files)}"
    lines: list[str] = [
        f"Agent email safety scan: {report.root}",
        summary_line,
    ]
    if not report.findings:
        lines.append("")
        if report.unreadable_files:
            lines.append("No agent email hazards detected in readable files.")
        else:
            lines.append("No agent email hazards detected.")
    else:
        lines.append("")
        lines.append(f"{'SEV':<7} {'RULE':<28} {'LOCATION':<32} MESSAGE")
        lines.append(f"{'-' * 7} {'-' * 28} {'-' * 32} {'-' * 40}")
        for f in report.findings:
            loc = f"{f.file}:{f.line}"
            lines.append(f"{f.severity:<7} {f.rule_id:<28} {loc:<32} {f.message}")

        lines.append("")
        lines.append("Remediation details:")
        for idx, f in enumerate(report.findings, start=1):
            lines.append(f"{idx}. [{f.severity}] {f.rule_id} at {f.file}:{f.line}")
            lines.append(f"   Code: {f.snippet}")
            lines.append(f"   Fix:  {f.fix}")

    if report.unreadable_files:
        lines.append("")
        lines.append("Unreadable files (skipped):")
        for path in report.unreadable_files:
            lines.append(f"  - {path}")

    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Read-only static scanner for agent email safety bugs."
    )
    parser.add_argument(
        "path",
        nargs="?",
        default=".",
        type=Path,
        help="Repository directory or file to scan (default: current directory).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit structured JSON output.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 2 if any finding is detected or any file could not be read.",
    )
    args = parser.parse_args(argv)

    try:
        report = scan_repository(args.path)
    except OSError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(format_report_text(report))

    if args.strict and (report.findings or report.unreadable_files):
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
