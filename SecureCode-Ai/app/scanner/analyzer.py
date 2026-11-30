"""Unified SAST analyzer orchestrator, safe preview patcher, and fix verification engine."""

from __future__ import annotations

import ast
import re
from typing import Any

from app.scanner.ast_analyzer import analyze_python_ast_with_status
from app.scanner.bandit_runner import run_bandit_scan_with_status
from app.scanner.multi_lang import analyze_multi_language
from app.scanner.scoring import compute_security_score, filter_and_deduplicate


def _insert_python_import(lines: list[str], import_stmt: str) -> list[str]:
    """Insert an import after module docstrings and `from __future__` imports."""
    joined = "\n".join(lines)
    if import_stmt in joined:
        return lines

    insert_at = 0
    idx = 0
    # Skip leading blank/comment lines
    while idx < len(lines) and (not lines[idx].strip() or lines[idx].lstrip().startswith("#")):
        idx += 1
    # Skip module docstring if present
    if idx < len(lines) and lines[idx].lstrip().startswith(('"""', "'''")):
        quote = '"""' if lines[idx].lstrip().startswith('"""') else "'''"
        if lines[idx].count(quote) >= 2 and len(lines[idx].strip()) > 3:
            idx += 1
        else:
            idx += 1
            while idx < len(lines) and quote not in lines[idx]:
                idx += 1
            if idx < len(lines):
                idx += 1
    insert_at = idx
    while insert_at < len(lines) and lines[insert_at].lstrip().startswith("from __future__ import"):
        insert_at += 1

    return lines[:insert_at] + [import_stmt] + lines[insert_at:]


def generate_secure_code_preview(
    code: str, language: str, findings: list[dict[str, Any]]
) -> str:
    """Produce a conservative, syntax-safe patched preview of the submitted source code.

    Only provably safe mechanical transforms are applied directly; complex fixes
    are annotated with a non-destructive TODO comment so user logic is never corrupted.
    """
    lines = code.splitlines()
    if not lines or not findings:
        return code

    patched = list(lines)
    needs_os_import = False
    comment_prefix = "#" if language in {"Python", "Ruby", "Shell"} else "//"

    # Track lines already annotated to avoid duplicate comments
    annotated_lines: set[int] = set()

    for f in findings:
        idx = int(f.get("line_number", 1)) - 1
        if not (0 <= idx < len(patched)):
            continue
        orig = patched[idx]
        indent = orig[: len(orig) - len(orig.lstrip())]
        cat = f.get("category", "")

        if language == "Python":
            if cat == "Hardcoded Passwords":
                m = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*['\"][^'\"]+['\"]", orig)
                if m:
                    var = m.group(1)
                    patched[idx] = f'{indent}{var} = os.environ.get("{var.upper()}", "")'
                    needs_os_import = True
                    continue
            elif cat == "Insecure Cryptography" and "hashlib.md5" in orig:
                patched[idx] = re.sub(r"hashlib\.md5\b", "hashlib.sha256", orig)
                continue
            elif cat == "Insecure Cryptography" and "hashlib.sha1" in orig:
                patched[idx] = re.sub(r"hashlib\.sha1\b", "hashlib.sha256", orig)
                continue
            elif cat == "Insecure Cryptography" and "verify=False" in orig:
                patched[idx] = orig.replace("verify=False", "verify=True")
                continue
            elif cat == "Sensitive Data Exposure" and "debug=True" in orig:
                patched[idx] = orig.replace("debug=True", "debug=False")
                continue
            elif cat == "Insecure Deserialization" and "yaml.load(" in orig and "Loader=" not in orig:
                patched[idx] = orig.replace("yaml.load(", "yaml.safe_load(")
                continue
            elif cat == "Command Injection" and "shell=True" in orig:
                patched[idx] = orig.replace("shell=True", "shell=False")
                continue
        elif language in {"JavaScript", "TypeScript"}:
            if cat == "Cross-Site Scripting (XSS)" and ".innerHTML" in orig:
                patched[idx] = orig.replace(".innerHTML", ".textContent")
                continue
            elif cat == "Hardcoded Passwords":
                m = re.match(r"^(\s*(?:const|let|var)\s+[A-Za-z_$][A-Za-z0-9_$]*\s*=\s*)['\"][^'\"]{4,}['\"](;?)", orig)
                if m:
                    patched[idx] = f"{m.group(1)}process.env.APP_SECRET || ''{m.group(2)}"
                    continue

        # Non-destructive guidance comment when no safe mechanical transform applies
        if idx not in annotated_lines and language not in {"HTML", "Dependencies"}:
            fix_lines = (f.get("suggested_fix") or "").splitlines()
            suggestion_first = fix_lines[0].strip() if fix_lines else ""
            if suggestion_first:
                patched[idx] = f"{indent}{comment_prefix} TODO ({cat}): {suggestion_first}\n{orig}"
                annotated_lines.add(idx)

    if language == "Python" and needs_os_import:
        patched = _insert_python_import(patched, "import os")

    result = "\n".join(patched)
    if language == "Python":
        try:
            ast.parse(result)
        except (SyntaxError, RecursionError):
            return code
    return result


def run_security_analysis(
    code: str,
    language: str,
    filename: str = "submitted.py",
) -> dict[str, Any]:
    """Run the complete static analysis pipeline (Bandit + Python AST + Multi-Lang SAST)."""
    raw_findings: list[dict[str, Any]] = []
    scan_errors: list[str] = []

    if language == "Python":
        bandit_findings, bandit_err = run_bandit_scan_with_status(code, filename)
        if bandit_err:
            scan_errors.append(bandit_err)
        ast_findings, ast_err = analyze_python_ast_with_status(code)
        if ast_err:
            scan_errors.append(ast_err)
        raw_findings.extend(bandit_findings)
        raw_findings.extend(ast_findings)
        raw_findings.extend(analyze_multi_language(code, language, filename))
    else:
        raw_findings.extend(analyze_multi_language(code, language, filename))

    total_lines = max(1, len(code.splitlines()))
    findings = filter_and_deduplicate(raw_findings, code)
    scoring = compute_security_score(findings, total_lines)
    fixed_code = generate_secure_code_preview(code, language, findings)

    return {
        "language": language,
        "filename": filename,
        "total_lines": total_lines,
        "vulnerabilities": findings,
        "total_vulnerabilities": len(findings),
        "security_score": scoring["security_score"],
        "code_quality": scoring["code_quality"],
        "security_level": scoring["security_level"],
        "counts": scoring["counts"],
        "fixed_code": fixed_code,
        "scan_errors": scan_errors,
    }


def verify_fix_rescan(
    original_findings_count: int,
    original_score: int,
    candidate_code: str,
    language: str,
    filename: str,
    original_findings: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Rescan proposed or edited secure code to verify vulnerabilities are resolved."""
    if not candidate_code.strip():
        return {
            "verified": False,
            "error": "Candidate code cannot be empty.",
            "original_count": original_findings_count,
            "remaining_count": original_findings_count,
            "resolved_count": 0,
            "original_score": original_score,
            "new_score": original_score,
            "new_code_quality": "Unverified",
            "remaining_vulnerabilities": [],
        }

    if language == "Python":
        try:
            ast.parse(candidate_code)
        except SyntaxError as exc:
            return {
                "verified": False,
                "error": f"Candidate Python code has a syntax error on line {exc.lineno or 1}: {exc.msg}",
                "original_count": original_findings_count,
                "remaining_count": original_findings_count,
                "resolved_count": 0,
                "original_score": original_score,
                "new_score": original_score,
                "new_code_quality": "Invalid Syntax",
                "remaining_vulnerabilities": [],
            }
        except RecursionError:
            return {
                "verified": False,
                "error": "Candidate code exceeded AST nesting limit.",
                "original_count": original_findings_count,
                "remaining_count": original_findings_count,
                "resolved_count": 0,
                "original_score": original_score,
                "new_score": original_score,
                "new_code_quality": "Unverified",
                "remaining_vulnerabilities": [],
            }

    rescan = run_security_analysis(candidate_code, language, filename)
    if rescan.get("scan_errors"):
        return {
            "verified": False,
            "error": "; ".join(rescan["scan_errors"]),
            "original_count": original_findings_count,
            "remaining_count": rescan["total_vulnerabilities"],
            "resolved_count": 0,
            "original_score": original_score,
            "new_score": rescan["security_score"],
            "new_code_quality": "Incomplete Scan",
            "remaining_vulnerabilities": rescan["vulnerabilities"],
        }

    new_count = rescan["total_vulnerabilities"]
    new_score = rescan["security_score"]
    resolved_count = max(0, original_findings_count - new_count)

    orig_still_present = False
    if original_findings:
        orig_keys = {(v["rule_id"], v["category"]) for v in original_findings}
        rem_keys = {(v["rule_id"], v["category"]) for v in rescan["vulnerabilities"]}
        orig_still_present = bool(orig_keys & rem_keys)

    verified = (
        new_count == 0
        or (
            not orig_still_present
            and rescan["counts"]["Critical"] == 0
            and rescan["counts"]["High"] == 0
            and new_score > original_score
        )
    )

    return {
        "verified": verified,
        "original_count": original_findings_count,
        "remaining_count": new_count,
        "resolved_count": resolved_count,
        "original_score": original_score,
        "new_score": new_score,
        "new_code_quality": rescan["code_quality"],
        "remaining_vulnerabilities": rescan["vulnerabilities"],
    }
