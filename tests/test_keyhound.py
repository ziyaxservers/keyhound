import json

import pytest

import keyhound as kh

RULES = {rid: rx for rid, _desc, rx in kh.COMPILED}


# --- entropy / redact ------------------------------------------------------

def test_entropy_empty_is_zero():
    assert kh.entropy("") == 0.0


def test_entropy_rises_with_variety():
    assert kh.entropy("aaaaaaaa") < kh.entropy("ab12Cd9Z")


def test_redact_short_unchanged():
    assert kh.redact("short") == "short"


def test_redact_masks_middle():
    r = kh.redact("ABCD1234567890WXYZ")
    assert r.startswith("ABCD") and r.endswith("WXYZ") and "*" in r


# --- rule matching ---------------------------------------------------------

@pytest.mark.parametrize("rule,sample", [
    ("aws-access-key", "AKIAIOSFODNN7EXAMPLE"),
    ("github-token", "ghp_" + "a" * 36),
    ("slack-token", "xoxb-123456789012-abcdefghijkl"),
    ("google-api-key", "AIza" + "A" * 35),
    ("npm-token", "npm_" + "a" * 36),
    ("sendgrid-key", "SG." + "a" * 22 + "." + "b" * 43),
    ("openai-key", "sk-" + "a" * 48),
    ("private-key", "-----BEGIN RSA PRIVATE KEY-----"),
    ("jwt", "eyJhbGciOiJIUzI1Ni9." + "eyJzdWIiOiIxMjM0NTY" + "." + "abcdefghij12"),
])
def test_rule_matches_sample(rule, sample):
    assert RULES[rule].search(sample), f"{rule} should match {sample!r}"


def test_github_token_does_not_match_random_word():
    assert not RULES["github-token"].search("ghp_tooShort")


# --- scan_file -------------------------------------------------------------

def _write(tmp_path, text, name="f.py"):
    p = tmp_path / name
    p.write_text(text, encoding="utf-8")
    return str(p)


def test_scan_file_finds_and_redacts(tmp_path):
    f = _write(tmp_path, 'token = "ghp_' + "a" * 36 + '"\n')
    found = kh.scan_file(f, "f.py", kh.COMPILED)
    assert any(x.rule == "github-token" for x in found)
    gh = next(x for x in found if x.rule == "github-token")
    assert "*" in gh.match and "a" * 36 not in gh.match


def test_scan_file_respects_allow_comment(tmp_path):
    f = _write(tmp_path, 'k = "AKIAIOSFODNN7EXAMPLE"  # keyhound:allow\n')
    assert kh.scan_file(f, "f.py", kh.COMPILED) == []


def test_entropy_filter_suppresses_low_entropy_generic(tmp_path):
    # repeated chars -> low entropy -> generic-secret rule should drop it
    f = _write(tmp_path, 'password = "aaaaaaaaaaaaaaaa"\n')
    found = [x for x in kh.scan_file(f, "f.py", kh.COMPILED) if x.rule == "generic-secret"]
    assert found == []


# --- scan with ignore ------------------------------------------------------

def test_scan_ignore_glob_skips_path(tmp_path):
    (tmp_path / "keep.py").write_text('t = "ghp_' + "a" * 36 + '"\n', encoding="utf-8")
    (tmp_path / "vendor").mkdir()
    (tmp_path / "vendor" / "x.py").write_text('t = "ghp_' + "b" * 36 + '"\n', encoding="utf-8")
    found = kh.scan(str(tmp_path), kh.COMPILED, ["vendor/*"])
    paths = {f.path for f in found}
    assert "keep.py" in paths and "vendor/x.py" not in paths


# --- sarif -----------------------------------------------------------------

def test_to_sarif_shape():
    f = kh.Finding("github-token", "GitHub token", "a.py", 3, "ghp_****")
    doc = kh.to_sarif([f])
    assert doc["version"] == "2.1.0"
    res = doc["runs"][0]["results"][0]
    assert res["ruleId"] == "github-token"
    assert res["locations"][0]["physicalLocation"]["region"]["startLine"] == 3
    # round-trips as JSON
    json.dumps(doc)
