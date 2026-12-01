# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""hw_report --evidence: the trimmed record of one completed, preflighted profile run."""

import json
import re
import shutil
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "scripts"))

import hw_report  # noqa: E402

OK = REPO / "scripts" / "tests" / "data" / "hw_report" / "ev-ok"
NAME = "2026-11-20-cards-0123abc.json"
REPLAY = "card-replay:cards/tag1.nfc@dk0/1,dk0/0"
CLONE = "card-clone:cards/tag1.nfc@-"
VERIFY = "card-verify:cards/tag1.nfc@dk0/1,dk0/0"
READ = "read:type4/Type4_1200.nfc@dk0/0,dk0/2"
WRITE = "write:flipper_ours/Ntag215.nfc@dk0/0,dk0/2"
PREFIX = "hw_report: evidence refused: "


def copy_ok(tmp_path, name="d"):
    dest = tmp_path / name
    shutil.copytree(OK, dest)
    return dest


def edit_results(d, fn):
    for path in sorted(d.rglob("results.json")):
        data = json.loads(path.read_text())
        fn(data)
        path.write_text(json.dumps(data, indent=1) + "\n")


def edit_run(d, fn, n=1):
    path = d / f"run.{n}.json"
    data = json.loads(path.read_text())
    fn(data)
    path.write_text(json.dumps(data, indent=1) + "\n")


def evidence(d, out):
    return hw_report.main([str(d), "--evidence", str(out)])


def load(out):
    return json.loads((out / NAME).read_text())


def test_evidence_file_name_and_content(tmp_path):
    out = tmp_path / "out"
    assert evidence(OK, out) == 0
    assert sorted(p.name for p in out.iterdir()) == [NAME]
    data = load(out)
    assert set(data) == {"schema", "commit", "profile", "date", "radios", "cases"}
    assert data["schema"] == 1
    assert data["commit"] == "0123abcd"
    assert data["profile"] == "cards"
    assert data["date"] == "2026-11-20"
    assert data["radios"] == {
        "dk0/0": "nfc-st25r",
        "dk0/1": "nfc-ce",
        "dk0/2": "nfc-pn7160",
    }
    cases = data["cases"]
    assert sorted(cases) == sorted([REPLAY, CLONE, VERIFY, READ, WRITE])
    assert cases[REPLAY] == {
        "card_label": "tag1",
        "case_kind": "card-replay",
        "device_verify": "equal",
        "known": None,
        "pass": 1,
        "protocol": "NTAG/Ultralight",
        "runs": 1,
        "suspect": False,
        "verdict": "PASS",
    }
    assert cases[CLONE] == {
        "card_label": "tag1",
        "case_kind": "card-clone",
        "known": None,
        "pass": 1,
        "protocol": "NTAG/Ultralight",
        "runs": 1,
        "suspect": False,
        "verdict": "PASS",
    }
    assert cases[VERIFY]["device_verify"] == "different"
    for cid in (READ, WRITE):
        assert "card_label" not in cases[cid]
        assert "device_verify" not in cases[cid]


def test_evidence_has_no_summary_diff_or_hex(tmp_path):
    # the committed data holds no hex (test_data_has_no_key_material): add a 12-hex
    # run to a summary and a diff of a copy
    d = copy_ok(tmp_path)

    def plant(data):
        for row in data["results"]:
            row["summary"] = "uid 04A1B2C3D4E5F6 " + row["summary"]
            row["diffs"] = ["read-back: Page 4 differs"]

    edit_results(d, plant)
    out = tmp_path / "out"
    assert evidence(d, out) == 0
    text = (out / NAME).read_text()
    assert re.search(r"[0-9A-Fa-f]{12,}", text) is None
    assert "/Users/" not in text
    for key in ("summary", "diffs", "notes", "timings", "keys_added", "t_start"):
        assert f'"{key}"' not in text


def test_evidence_merges_rows_known_and_suspect(tmp_path):
    d = copy_ok(tmp_path)
    edit_run(
        d,
        lambda r: r.update(
            sleep_events=[
                {"start": 1110.0, "end": 1120.0, "seconds": 10.0, "signal": "drift"}
            ]
        ),
    )
    out = tmp_path / "out"
    assert evidence(d, out) == 0
    cases = load(out)["cases"]
    assert cases[READ]["pass"] == 3
    assert cases[READ]["runs"] == 4
    assert cases[READ]["verdict"] == "FAIL"
    assert cases[READ]["suspect"] is True
    assert cases[WRITE]["known"] == "K-F1"
    assert cases[WRITE]["verdict"] == "FAIL-WRITE"
    assert cases[WRITE]["suspect"] is False
    for cid in (REPLAY, CLONE, VERIFY, WRITE):
        assert cases[cid]["suspect"] is False

    # a stored `known` value is ignored: the rules decide
    def plant(data):
        for row in data["results"]:
            row["known"] = "K-4B"

    d2 = copy_ok(tmp_path, "d2")
    edit_results(d2, plant)
    out2 = tmp_path / "out2"
    assert evidence(d2, out2) == 0
    cases2 = load(out2)["cases"]
    assert cases2[WRITE]["known"] == "K-F1"
    assert cases2[READ]["known"] is None
    assert cases2[REPLAY]["known"] is None


def test_evidence_verdict_order_skip_and_mixed_values(tmp_path):
    d = copy_ok(tmp_path)

    def tweak(data):
        for row in data["results"]:
            if row["case_kind"] == "card-verify":
                row["device_verify"] = "equal"
            if row["case_kind"] == "write":
                row["verdict"] = "SKIP"
                row["summary"] = "no card"
                row["repeats"] = {"runs": 1, "pass": 0, "bad": []}

    edit_results(d, tweak)
    # a second card-replay row that disagrees, and a second SKIP-only ID
    path = d / "replay" / "results.json"
    data = json.loads(path.read_text())
    extra = dict(next(r for r in data["results"] if r["case_kind"] == "card-replay"))
    extra["device_verify"] = "different"
    extra["verdict"] = "ERROR"
    extra["repeats"] = {"runs": 1, "pass": 0, "bad": []}
    data["results"].append(extra)
    path.write_text(json.dumps(data, indent=1) + "\n")
    out = tmp_path / "out"
    assert evidence(d, out) == 0
    cases = load(out)["cases"]
    assert cases[WRITE]["verdict"] == "SKIP"
    assert cases[WRITE]["pass"] == 0
    assert cases[WRITE]["runs"] == 0
    assert cases[WRITE]["known"] is None
    assert cases[REPLAY]["device_verify"] == "mixed"
    assert cases[REPLAY]["verdict"] == "ERROR"
    assert cases[REPLAY]["runs"] == 2
    assert cases[VERIFY]["device_verify"] == "equal"


def test_evidence_accepts_device_verify_na_on_card_verify(tmp_path):
    # "n/a" is the documented card-row default when there is no `nfc verify` answer
    d = copy_ok(tmp_path)
    set_row(d, "card-verify", device_verify="n/a")
    out = tmp_path / "out"
    assert evidence(d, out) == 0
    assert load(out)["cases"][VERIFY]["device_verify"] == "n/a"


def test_evidence_accepts_firmware_protocol_name_slix(tmp_path):
    d = copy_ok(tmp_path)
    set_row(d, "read", proto="SLIX")
    out = tmp_path / "out"
    assert evidence(d, out) == 0
    assert load(out)["cases"][READ]["protocol"] == "SLIX"


def test_evidence_protocols_match_firmware_names():
    header = REPO / "mimc" / "src" / "protocols" / "mimc_protocol_list_names.h"
    names = set(
        re.findall(
            r'^#define MIMC_PROTOCOL_NAME_\w+\s+"([^"]*)"',
            header.read_text(),
            re.MULTILINE,
        )
    )
    assert names
    assert names == set(hw_report.EVIDENCE_PROTOCOLS)


def test_evidence_is_deterministic(tmp_path):
    a, b = tmp_path / "a", tmp_path / "b"
    assert evidence(OK, a) == 0
    assert evidence(OK, a) == 0
    assert evidence(OK, b) == 0
    first = (a / NAME).read_bytes()
    assert first == (b / NAME).read_bytes()
    assert first.endswith(b"\n")
    text = first.decode()
    assert text == json.dumps(json.loads(text), indent=1, sort_keys=True) + "\n"
    assert sorted(p.name for p in a.iterdir()) == [NAME]

    # another day: a new file name, the first stays
    d = copy_ok(tmp_path)
    edit_results(d, lambda data: data["meta"].update(started="2026-11-21 09:00:00"))
    assert evidence(d, a) == 0
    assert sorted(p.name for p in a.iterdir()) == [
        NAME,
        "2026-11-21-cards-0123abc.json",
    ]
    assert (a / NAME).read_bytes() == first


def test_evidence_never_overwrites_other_content(tmp_path, capsys):
    out = tmp_path / "out"
    out.mkdir()
    target = out / NAME
    target.write_text("{}\n")
    capsys.readouterr()
    assert evidence(OK, out) == 2
    assert capsys.readouterr().err == f"{PREFIX}{target} exists with other content\n"
    assert target.read_text() == "{}\n"
    assert sorted(p.name for p in out.iterdir()) == [NAME]


def refused(tmp_path, capsys, d, *lines):
    out = tmp_path / "refused-out"
    capsys.readouterr()
    assert evidence(d, out) == 2
    err = capsys.readouterr().err
    assert err == "".join(f"{PREFIX}{ln}\n" for ln in lines)
    assert not out.exists() or list(out.iterdir()) == []


def test_evidence_refusals_print_every_reason(tmp_path, capsys):
    d = copy_ok(tmp_path, "crashed")
    edit_run(d, lambda r: r.update(verdict="crashed", exit=70))
    refused(
        tmp_path,
        capsys,
        d,
        "the last invocation (run.1.json) is crashed, not completed",
    )

    d = copy_ok(tmp_path, "nocommit")
    edit_results(d, lambda data: data["meta"].update(commit=None))
    refused(tmp_path, capsys, d, "results carry no commit")

    d = copy_ok(tmp_path, "twocommits")
    path = d / "clone" / "results.json"
    data = json.loads(path.read_text())
    data["meta"]["commit"] = "89abcdef"
    path.write_text(json.dumps(data))
    refused(tmp_path, capsys, d, "results of several commits (0123abcd, 89abcdef)")

    d = copy_ok(tmp_path, "nomarker")
    (d / "preflight.ok").unlink()
    refused(tmp_path, capsys, d, f"{d} has no preflight.ok (run without preflight)")

    d = copy_ok(tmp_path, "wrongmarker")
    (d / "preflight.ok").write_text("89abcdef\n")
    refused(
        tmp_path,
        capsys,
        d,
        f"{d}/preflight.ok names 89abcdef, the run's commit is 0123abcd",
    )

    d = copy_ok(tmp_path, "norun")
    (d / "run.1.json").unlink()
    refused(tmp_path, capsys, d, f"no run.<n>.json under {d} (run it with hw_run.py)")

    d = copy_ok(tmp_path, "noprofile")
    edit_results(d, lambda data: data["meta"].update(profile=None))
    refused(tmp_path, capsys, d, "no profile in the results")

    d = copy_ok(tmp_path, "twoprofiles")
    path = d / "clone" / "results.json"
    data = json.loads(path.read_text())
    data["meta"]["profile"] = "verify"
    path.write_text(json.dumps(data))
    refused(tmp_path, capsys, d, "results of several profiles (cards, verify)")

    d = copy_ok(tmp_path, "both")
    edit_run(d, lambda r: r.update(verdict="crashed", exit=70))
    (d / "preflight.ok").unlink()
    refused(
        tmp_path,
        capsys,
        d,
        "the last invocation (run.1.json) is crashed, not completed",
        f"{d} has no preflight.ok (run without preflight)",
    )

    # the last invocation is the highest number, not the first
    d = copy_ok(tmp_path, "last")
    shutil.copy(d / "run.1.json", d / "run.2.json")
    edit_run(d, lambda r: r.update(verdict="host-slept"), n=2)
    refused(
        tmp_path,
        capsys,
        d,
        "the last invocation (run.2.json) is host-slept, not completed",
    )


def test_evidence_takes_exactly_one_dir(tmp_path, capsys):
    out = tmp_path / "out"
    capsys.readouterr()
    assert hw_report.main([str(OK), str(OK), "--evidence", str(out)]) == 2
    assert capsys.readouterr().err == (
        "hw_report: --evidence takes exactly one results DIR\n"
    )
    assert hw_report.main(["--evidence", str(out)]) == 2
    assert capsys.readouterr().err == (
        "hw_report: --evidence takes exactly one results DIR\n"
    )
    assert not out.exists()


@pytest.mark.parametrize(
    "marker,commit,ok",
    [
        ("0123abcd", "0123abc", True),
        ("0123abc", "0123abcd9", True),
        ("0123ab", "0123abcd", False),
        ("0123abce", "0123abcd", False),
    ],
)
def test_preflight_ok_commit_is_prefix_compared(tmp_path, capsys, marker, commit, ok):
    d = copy_ok(tmp_path)
    (d / "preflight.ok").write_text(marker + "\n")
    edit_results(d, lambda data: data["meta"].update(commit=commit))
    out = tmp_path / "out"
    capsys.readouterr()
    if ok:
        assert evidence(d, out) == 0
        assert [p.name for p in out.iterdir()] == [NAME]
        assert load(out)["commit"] == commit
    else:
        assert evidence(d, out) == 2
        assert capsys.readouterr().err == (
            f"{PREFIX}{d}/preflight.ok names {marker}, the run's commit is {commit}\n"
        )
        assert not out.exists()


# ---- fail closed: every value is checked, every malformed input is refused ----


def refuse_lines(tmp_path, capsys, d, *patterns):
    """rc 2, nothing written outside nothing, every stderr line matches, in order."""
    out = tmp_path / "refused-out"
    capsys.readouterr()
    assert evidence(d, out) == 2
    err = capsys.readouterr()
    lines = err.err.splitlines()
    assert err.out == ""
    assert len(lines) == len(patterns), lines
    for line, pat in zip(lines, patterns):
        assert re.fullmatch(re.escape(PREFIX) + pat, line), line
    assert not out.exists() or list(out.iterdir()) == []
    return err.err


def set_row(d, kind_, **fields):
    def tweak(data):
        for row in data["results"]:
            if row["case_kind"] == kind_:
                row.update(fields)

    edit_results(d, tweak)


CID = r"[a-z-]+:[A-Za-z0-9_./-]+@[a-z0-9/,-]+"


@pytest.mark.parametrize(
    "case_kind,fields,patterns",
    [
        (
            "card-clone",
            {"fixture": "/Users/bob/x.nfc"},
            [r"case id of case #\d is not allowed"],
        ),
        (
            "card-clone",
            {"fixture": "../../x.nfc"},
            [r"case id of case #\d is not allowed"],
        ),
        (
            "card-clone",
            {"fixture": "cards/tag 1.nfc"},
            [r"case id of case #\d is not allowed"],
        ),
        (
            "card-clone",
            {"fixture": "cards/0123456789abcdef.nfc"},
            [r"case id of case #\d is not allowed"],
        ),
        (
            "card-clone",
            {"card_label": "Tag One!"},
            [rf"card_label of {CID} is not allowed"],
        ),
        (
            "card-clone",
            {"card_label": "/home/bob"},
            [rf"card_label of {CID} is not allowed"],
        ),
        (
            "card-replay",
            {"device_verify": "bogus"},
            [rf"device_verify of {CID} is not allowed"],
        ),
        (
            "card-verify",
            {"device_verify": "bogus"},
            [rf"device_verify of {CID} is not allowed"],
        ),
        ("read", {"proto": "free text proto"}, [rf"protocol of {CID} is not allowed"]),
        ("read", {"verdict": "PASSED"}, [rf"verdict of {CID} is not allowed"]),
        ("read", {"verdict": "pass"}, [rf"verdict of {CID} is not allowed"]),
        (
            "read",
            {"case_kind": "weird"},
            [
                r"case id of case #\d is not allowed",
                r"case_kind of case #\d is not allowed",
            ],
        ),
    ],
)
def test_evidence_refuses_values_it_cannot_judge(
    tmp_path, capsys, case_kind, fields, patterns
):
    d = copy_ok(tmp_path)
    set_row(d, case_kind, **fields)
    err = refuse_lines(tmp_path, capsys, d, *patterns)
    for value in fields.values():
        if isinstance(value, str) and len(value) > 3:
            assert value not in err


@pytest.mark.parametrize(
    "printed,feature",
    [("st25r@0", "nfc-st25r"), ("nfct@d6000", "nfc-ce"), ("pn7160@28", "nfc-pn7160")],
)
def test_evidence_names_a_printed_device_name_by_its_feature_radio(
    tmp_path, printed, feature
):
    """`nfc radios` prints the stack's device name (chip@unit); the record keeps the radio of
    features.toml, so the support matrix can match it."""
    d = copy_ok(tmp_path)
    edit_results(d, lambda data: data["meta"]["radios"]["dk0/0"].update(name=printed))
    out = tmp_path / "out"
    assert evidence(d, out) == 0
    assert load(out)["radios"]["dk0/0"] == feature


@pytest.mark.parametrize(
    "mutate,pattern",
    [
        (
            lambda m: m["radios"]["dk0/0"].update(name="NFC ST25R"),
            "radio name of meta is not allowed",
        ),
        (
            lambda m: m["radios"]["dk0/0"].update(name="/Users/bob"),
            "radio name of meta is not allowed",
        ),
        (
            lambda m: m["radios"]["dk0/0"].update(name="foo@0"),
            "radio name of meta is not allowed",
        ),
        (
            lambda m: m["radios"].update({"dk0/x": {"name": "nfc-x"}}),
            "radio ref of meta is not allowed",
        ),
        (lambda m: m.update(commit="0123abcdx"), "commit of meta is not allowed"),
        (lambda m: m.update(profile="Cards X"), "profile of meta is not allowed"),
    ],
)
def test_evidence_refuses_meta_values(tmp_path, capsys, mutate, pattern):
    d = copy_ok(tmp_path)
    edit_results(d, lambda data: mutate(data["meta"]))
    refuse_lines(tmp_path, capsys, d, pattern)


@pytest.mark.parametrize(
    "started",
    ["/Users/bob x", "../../escape", "2026-11-20", "2026-11-20 10:00:00/../x", ""],
)
def test_evidence_started_cannot_build_a_path(tmp_path, capsys, started):
    d = copy_ok(tmp_path)
    edit_results(d, lambda data: data["meta"].update(started=started))
    refuse_lines(tmp_path, capsys, d, "date of meta is not allowed")
    assert sorted(p.name for p in tmp_path.iterdir()) == ["d"]


def test_evidence_started_one_bad_file_refuses(tmp_path, capsys):
    d = copy_ok(tmp_path)
    path = d / "clone" / "results.json"
    data = json.loads(path.read_text())
    data["meta"]["started"] = "../x"
    path.write_text(json.dumps(data))
    refuse_lines(tmp_path, capsys, d, "date of meta is not allowed")


def test_evidence_unreadable_results_refuse_the_whole_record(tmp_path, capsys):
    bad = {
        "not-json": "{nope",
        "list": "[]",
        "no-meta": json.dumps({"results": []}),
        "rows-not-objects": json.dumps(
            {"meta": {"started": "2026-11-20 10:00:00"}, "results": [1]}
        ),
        "no-results": json.dumps({"meta": {"started": "2026-11-20 10:00:00"}}),
        "row-without-verdict": json.dumps(
            {"meta": {"started": "2026-11-20 10:00:00"}, "results": [{}]}
        ),
    }
    for name, text in bad.items():
        d = copy_ok(tmp_path, name)
        (d / "clone" / "results.json").write_text(text)
        refuse_lines(
            tmp_path, capsys, d, r"results\.json unreadable: clone/results\.json"
        )


def test_evidence_without_any_results_file_refuses(tmp_path, capsys):
    d = copy_ok(tmp_path)
    for name in ("clone", "replay"):
        shutil.rmtree(d / name)
    refuse_lines(tmp_path, capsys, d, r"no results\.json read under .*/d")


@pytest.mark.parametrize(
    "edit",
    [
        lambda m, r: m.pop("started"),
        lambda m, r: m.update(started=None),
        lambda m, r: m.update(started=20261120),
        lambda m, r: m.update(radios={"dk0/0": "nfc-st25r"}),
        lambda m, r: m.update(radios=[]),
        lambda m, r: r[0].update(proto=7),
        lambda m, r: r[0].update(card_label=["x"]),
        lambda m, r: r[0].update(repeats="3/3"),
        lambda m, r: r[0].update(repeats={"runs": "3", "pass": 3}),
        lambda m, r: r[0].update(repeats={"runs": 3, "pass": True}),
        lambda m, r: r[0].update(repeats={"runs": 3, "pass": 1, "bad": [7]}),
        lambda m, r: r[0].update(t_start="soon"),
        lambda m, r: r[0].update(summary=5),
        lambda m, r: r[0].update(notes=5),
    ],
)
def test_evidence_malformed_types_are_refused_not_crashed(tmp_path, capsys, edit):
    d = copy_ok(tmp_path)
    path = d / "replay" / "results.json"
    data = json.loads(path.read_text())
    edit(data["meta"], data["results"])
    path.write_text(json.dumps(data))
    refuse_lines(tmp_path, capsys, d, r"results\.json unreadable: replay/results\.json")


def test_evidence_internal_error_is_a_refusal(tmp_path, capsys, monkeypatch):
    def boom(rows, entries):
        raise ZeroDivisionError

    monkeypatch.setattr(hw_report, "_evidence_case", boom)
    refuse_lines(tmp_path, capsys, OK, r"internal error \(ZeroDivisionError\)")


def test_evidence_unreadable_run_record(tmp_path, capsys):
    for name, text in (
        ("garbage", "{x"),
        ("list", "[]"),
        ("noverdict", "{}"),
        ("num", '{"verdict": 3}'),
    ):
        d = copy_ok(tmp_path, name)
        (d / "run.1.json").write_text(text)
        refuse_lines(tmp_path, capsys, d, r"run\.1\.json unreadable")


@pytest.mark.parametrize(
    "raw",
    [
        "0123abcd junk\n",
        "0123abcd\n0123abcd\n",
        "0123abcdXYZ\n",
        "0123ABCD\n",
        "\n",
        "",
        " 0123abcd\n",
        "0123abcd\n\n",
        "0123abcd\r\n",
    ],
)
def test_preflight_marker_is_read_strictly(tmp_path, capsys, raw):
    d = copy_ok(tmp_path)
    (d / "preflight.ok").write_text(raw)
    refuse_lines(tmp_path, capsys, d, r".*/d/preflight\.ok is not a commit id")


@pytest.mark.parametrize("raw", ["0123abcd", "0123abcd\n"])
def test_preflight_marker_with_or_without_newline(tmp_path, raw):
    d = copy_ok(tmp_path)
    (d / "preflight.ok").write_text(raw)
    out = tmp_path / "out"
    assert evidence(d, out) == 0
    assert [p.name for p in out.iterdir()] == [NAME]


def test_evidence_fuzz_fails_closed(tmp_path, capsys):
    """Random type swaps in the inputs: rc 0 with a clean record, or rc 2 with
    refusal lines only (no traceback, nothing written)."""
    import os
    import random

    rng = random.Random(425)
    swaps = [
        None,
        7,
        -1,
        True,
        "",
        "x",
        "/Users/bob",
        "0123456789abcdef0",
        [],
        {},
        [1],
        {"a": 1},
    ]

    def paths(o, prefix=()):
        yield prefix
        if isinstance(o, dict):
            for k, v in o.items():
                yield from paths(v, prefix + (k,))
        elif isinstance(o, list):
            for i, v in enumerate(o):
                yield from paths(v, prefix + (i,))

    def put(o, path, value):
        for key in path[:-1]:
            o = o[key]
        o[path[-1]] = value

    log = []
    n = int(os.environ.get("EVIDENCE_FUZZ_N", "60"))
    counts = {"rc0": 0, "rc2": 0, "internal": 0}
    for i in range(n):
        d = copy_ok(tmp_path, f"f{i}")
        target = rng.choice(["clone/results.json", "replay/results.json", "run.1.json"])
        data = json.loads((d / target).read_text())
        cands = [p for p in paths(data) if p]
        path = rng.choice(cands)
        value = rng.choice(swaps)
        put(data, path, value)
        (d / target).write_text(json.dumps(data))
        out = tmp_path / f"o{i}"
        capsys.readouterr()
        rc = evidence(d, out)
        err = capsys.readouterr().err
        assert "Traceback" not in err
        if rc == 0:
            counts["rc0"] += 1
            files = list(out.iterdir())
            assert len(files) == 1
            text = files[0].read_text()
            assert re.search(r"[0-9A-Fa-f]{12,}|/Users/|/home/", text) is None
            assert err == ""
        else:
            assert rc == 2
            counts["rc2"] += 1
            assert not out.exists()
            assert err
            assert all(ln.startswith(PREFIX) for ln in err.splitlines()), err
            if "internal error" in err:
                counts["internal"] += 1
        log.append(f"{i} {target} {'/'.join(map(str, path))} <- {value!r}: rc={rc}")
    dest = os.environ.get("EVIDENCE_FUZZ_LOG")
    if dest:
        Path(dest).write_text("\n".join(log) + f"\n{n} runs {counts}\n")


def test_evidence_refuses_a_hex_run_that_passes_every_pattern(tmp_path, capsys):
    d = copy_ok(tmp_path)
    sha = "0123456789abcdef0"
    (d / "preflight.ok").write_text(sha + "\n")
    edit_results(d, lambda data: data["meta"].update(commit=sha))
    err = refuse_lines(tmp_path, capsys, d, "the record holds a path or a hex run")
    assert sha not in err


def test_evidence_schema_version_of_the_wrong_type_is_unreadable(tmp_path, capsys):
    for value in ([1], {"v": 1}, None):
        d = copy_ok(tmp_path, f"sv{type(value).__name__}")
        edit_results(d, lambda data: data.update(schema_version=value))
        refuse_lines(
            tmp_path,
            capsys,
            d,
            r"results\.json unreadable: clone/results\.json",
            r"results\.json unreadable: replay/results\.json",
        )
