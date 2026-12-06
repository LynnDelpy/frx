"""Render findings.jsonl into report.md.

Order (spec section 11): confirmed flags with full provenance and the exact
reproduction command first, then high-signal artifacts, then decoded candidates,
then the extracted-file tree, then per-handler sections. Reproducibility is the
point: every claim carries the command that produced it.
"""

from __future__ import annotations

import json
from pathlib import Path

MAX_CANDIDATES_SHOWN = 25


def _load(case_dir: Path) -> list[dict]:
    jsonl = case_dir / "findings.jsonl"
    if not jsonl.is_file():
        return []
    out = []
    for line in jsonl.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return out


def _prov(f: dict) -> str:
    return " -> ".join(f.get("provenance", []))


def _dedupe(items: list[dict]) -> list[dict]:
    """Drop findings identical in value + provenance, preserving first order.

    A resume reprocesses any item that was interrupted before it was marked
    done, so its handlers re-emit the same findings into findings.jsonl. Only
    flags are deduped at write time; this keeps the other report sections from
    listing the same artifact/decode/extracted entry twice.
    """
    seen: set = set()
    out: list[dict] = []
    for f in items:
        key = (f.get("type"), f.get("value"), tuple(f.get("provenance", [])))
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


def _unique_flags(findings: list[dict]) -> list[dict]:
    """Confirmed flags deduped by value, first hit wins."""
    seen: set[str] = set()
    return [f for f in findings if f.get("flag") and not (f["value"] in seen or seen.add(f["value"]))]


def _visible_candidates(findings: list[dict], flag_values: set[str]) -> list[dict]:
    """Unconfirmed candidates deduped by value, minus fragments of confirmed flags.

    A misaligned scan (UTF-16BE read one byte off, say) reports `TF{...}` next
    to the real `CTF{...}`; that is the same flag, not a new lead.
    """
    seen: set[str] = set()
    out = []
    for f in findings:
        if f.get("type") != "flag_candidate":
            continue
        v = f["value"]
        if v in seen or any(v in flag for flag in flag_values):
            continue
        seen.add(v)
        out.append(f)
    return out


def summary(case_dir: Path) -> dict:
    """Counts behind the end-of-run line: unique flags, shown candidates, extracted files."""
    findings = _load(Path(case_dir))
    flags = _unique_flags(findings)
    extracted = _dedupe([f for f in findings if f.get("type") == "extracted_file"])
    return {
        "flags": len(flags),
        "candidates": len(_visible_candidates(findings, {f["value"] for f in flags})),
        "extracted": len(extracted),
    }


def render(case_dir: Path) -> str:
    case_dir = Path(case_dir)
    findings = _load(case_dir)
    uniq_flags = _unique_flags(findings)
    candidates = _visible_candidates(findings, {f["value"] for f in uniq_flags})
    decoded = _dedupe([f for f in findings if f.get("type") == "decoded"])
    extracted = _dedupe([f for f in findings if f.get("type") == "extracted_file"])
    artifacts = _dedupe([f for f in findings if f.get("type") == "artifact" and f.get("severity") == "high"])

    lines: list[str] = []
    lines.append(f"# frx report: {case_dir.name}")
    lines.append("")

    lines.append("## Confirmed flags")
    if not uniq_flags:
        lines.append("")
        lines.append("_None._")
    for f in uniq_flags:
        lines.append("")
        lines.append(f"### `{f['value']}`")
        lines.append(f"- provenance: `{_prov(f)}`")
        if f.get("command"):
            lines.append(f"- command: `{f['command']}`")
        if f.get("offset") is not None:
            lines.append(f"- offset: {f['offset']}")
        lines.append(f"- item: `{f.get('item_sha', '')[:12]}`")
    lines.append("")

    lines.append("## High-signal artifacts")
    if not artifacts:
        lines.append("")
        lines.append("_None._")
    for f in artifacts:
        lines.append(f"- {f['value']}  ·  `{_prov(f)}`")
    lines.append("")

    lines.append("## Decoded candidates")
    if not decoded:
        lines.append("")
        lines.append("_None._")
    for f in decoded[:200]:
        lines.append(f"- `{f['value']}`  (conf {f.get('confidence', 0):.2f})  ·  `{_prov(f)}`")
    lines.append("")

    lines.append("## Flag candidates (unconfirmed)")
    if not candidates:
        lines.append("")
        lines.append("_None._")
    for f in candidates[:MAX_CANDIDATES_SHOWN]:
        lines.append(f"- `{f['value']}`  ·  `{_prov(f)}`")
    if len(candidates) > MAX_CANDIDATES_SHOWN:
        lines.append(f"- ... {len(candidates) - MAX_CANDIDATES_SHOWN} more in findings.jsonl")
    lines.append("")

    lines.append("## Extracted files")
    lines.append("")
    lines.append(f"{len(extracted)} file(s) extracted.")
    for f in extracted[:500]:
        lines.append(f"- `{f['value']}`  ·  `{_prov(f)}`")
    lines.append("")

    # Per-handler counts, over deduped findings so a resumed/reprocessed item
    # (whose handlers re-emit) does not inflate the totals.
    lines.append("## Per-handler summary")
    lines.append("")
    counts: dict[str, int] = {}
    cseen_all: set = set()
    for f in findings:
        key = (f.get("handler", "?"), f.get("type"), f.get("value"), tuple(f.get("provenance", [])))
        if key in cseen_all:
            continue
        cseen_all.add(key)
        counts[f.get("handler", "?")] = counts.get(f.get("handler", "?"), 0) + 1
    for h, n in sorted(counts.items()):
        lines.append(f"- {h}: {n} finding(s)")
    lines.append("")

    return "\n".join(lines)


def write_report(case_dir: Path) -> Path:
    case_dir = Path(case_dir)
    out = case_dir / "report.md"
    out.write_text(render(case_dir), encoding="utf-8")
    return out
