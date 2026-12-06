"""Output noise: terminal output, decoder pruning, report filtering.

A run on the fixture set used to print 99 [FLAG] lines for 9 flags and list
~100 rot/xor garbage strings as flag candidates. These tests pin the quieter
behavior.
"""

import base64
import json
from types import SimpleNamespace

from frx.cli import main
from frx.decode import classic
from frx.decode.engine import DecodeEngine
from frx.flags.formats import build_formats
from frx.report import render as report


# -- terminal ---------------------------------------------------------------

def test_terminal_prints_each_flag_once(tmp_path, capsys):
    flag = b"CTF{printed_once}"
    # The same flag reachable three ways: raw bytes, strings, and base64.
    inp = tmp_path / "dup.txt"
    inp.write_bytes(flag + b"\n" + base64.b64encode(flag) + b"\n" + flag + b"\n")
    rc = main(["run", str(inp), "--mode", "full", "--flag-format", "CTF{...}",
               "--case", str(tmp_path / "case")])
    assert rc == 0
    out = capsys.readouterr().out
    assert out.count("CTF{printed_once}") == 1
    assert "[FLAG] CTF{printed_once}  dup.txt -> " in out  # with how it was found
    assert "1 flag" in out


# -- decoder ----------------------------------------------------------------

def _labels(prev):
    return {v.label for v in classic.conditional_variants(b"abcdefghijkl", prev=prev)}


def test_no_rotation_after_rotation():
    labels = _labels("rot2")
    assert not any(l.startswith("rot") and l != "rot47" for l in labels)
    assert "rot47" in labels and "atbash" in labels and "xor:0x01" in labels


def test_no_xor_after_xor():
    labels = _labels("xor:0x10")
    assert not any(l.startswith("xor:") for l in labels)
    assert "rot13" in labels


def test_self_inverse_transforms_not_repeated():
    assert "atbash" not in _labels("atbash")
    assert "rot47" not in _labels("rot47")
    assert "reversed" not in _labels("reversed")


def test_reducing_codec_does_not_restrict_transforms():
    assert _labels("base64") == _labels(None)


class _Sink:
    def __init__(self):
        self.formats = build_formats(flag_formats=["CTF{...}"], flag_regexes=None)
        self.found = []

    def emit(self, f):
        self.found.append(f)


def _decode(blob):
    ctx = _Sink()
    item = SimpleNamespace(sha256="a" * 64, provenance=["in.bin"])
    DecodeEngine(ctx).decode_candidate(blob, item, ["in.bin"])
    return [f for f in ctx.found if f.type == "flag_candidate"]


def test_xor_output_is_not_a_candidate():
    # xor 0x30 maps this flag-shaped text into a plain letter token.
    token = bytes(b ^ 0x30 for b in b"zzqx{abcdefg}")
    assert all(chr(b).isalpha() for b in token)
    assert _decode(token) == []


def test_reducing_decode_still_yields_candidate():
    cands = _decode(base64.b64encode(b"lead{real_reducing}"))
    assert [c.value for c in cands] == ["lead{real_reducing}"]


# -- report -----------------------------------------------------------------

def _case(tmp_path, rows):
    case = tmp_path / "case"
    case.mkdir()
    with (case / "findings.jsonl").open("w") as fh:
        for r in rows:
            fh.write(json.dumps(r) + "\n")
    return case


def _flag(v):
    return {"type": "flag", "flag": True, "severity": "flag", "handler": "binary",
            "value": v, "provenance": ["x", v], "item_sha": "a" * 64}


def _cand(v):
    return {"type": "flag_candidate", "flag": False, "severity": "info", "handler": "binary",
            "value": v, "provenance": ["x", v], "item_sha": "a" * 64}


def test_candidate_inside_confirmed_flag_is_hidden(tmp_path):
    case = _case(tmp_path, [_flag("CTF{utf16_wide_string}"), _cand("TF{utf16_wide_string}"),
                            _cand("other{lead}")])
    cand_section = report.render(case).split("## Flag candidates")[1].split("##")[0]
    assert "TF{utf16_wide_string}" not in cand_section
    assert "other{lead}" in cand_section


def test_candidate_list_is_capped(tmp_path):
    case = _case(tmp_path, [_cand(f"c{i:02d}{{lead}}") for i in range(30)])
    cand_section = report.render(case).split("## Flag candidates")[1].split("##")[0]
    assert sum(1 for l in cand_section.splitlines() if l.startswith("- `")) == 25
    assert "5 more in findings.jsonl" in cand_section


def test_summary_counts_unique_visible_items(tmp_path):
    case = _case(tmp_path, [
        _flag("CTF{a}"), _flag("CTF{a}"), _flag("CTF{b}"),
        _cand("TF{b}"), _cand("q{x}"), _cand("q{x}"),
        {"type": "extracted_file", "flag": False, "severity": "info", "handler": "engine",
         "value": "extracted/f", "provenance": ["x"], "item_sha": "b" * 64},
    ])
    assert report.summary(case) == {"flags": 2, "candidates": 1, "extracted": 1}
