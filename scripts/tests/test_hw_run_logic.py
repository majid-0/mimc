# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""hw_run's pure decisions: sleep windows, stalls, caps and verdicts."""

import importlib
import json
import subprocess
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import hw_run as hr  # noqa: E402

LOG = "HB 00:00:01 x\nreport: tmp/r/report.md\n"


def step_all(watch, ticks):
    return [watch.step(hr.Tick(*t)) for t in ticks]


def test_no_events_when_steady():
    w = hr.Watch()
    assert all(
        w.step(hr.Tick(1000.0 + 5 * i, 50.0 + 5 * i, 100 * i)) == [] for i in range(100)
    )
    assert w.slept_s == 0.0
    assert w.awake_s == 495.0

    w = hr.Watch(stall_s=1000.0, wall_max_s=1000.0, awake_max_s=1000.0)
    assert all(w.step(hr.Tick(5.0 * i, 5.0 * i, 10)) == [] for i in range(100))


def test_drift_is_sleep():
    w = hr.Watch()
    seq = [
        (1000.0, 50.0, 0),
        (1005.0, 55.0, 1),
        (1010.0, 60.0, 2),
        (1075.0, 65.0, 3),
        (1080.0, 70.0, 4),
    ]
    got = step_all(w, seq[:4])
    assert got[3] == [hr.Event("sleep", 1015.0, 1075.0, "drift")]
    assert got[3][0].seconds == 60.0
    assert got[0] == got[1] == got[2] == []
    assert w.slept_s == 60.0
    assert w.awake_s == 15.0
    assert w.step(hr.Tick(*seq[4])) == []
    assert w.awake_s == 20.0

    w = hr.Watch()
    got = step_all(w, [(1000.0, 50.0, 0), (1065.0, 55.0, 1)])
    assert got[1] == [hr.Event("sleep", 1005.0, 1065.0, "drift")]
    assert len(got[1]) == 1
    assert got[1][0].signal == "drift"


def test_gap_is_sleep_even_if_mono_advances():
    w = hr.Watch()
    got = step_all(w, [(1000.0, 50.0, 0), (1005.0, 55.0, 1), (1065.0, 115.0, 2)])
    assert got[2] == [hr.Event("sleep", 1010.0, 1065.0, "gap")]
    assert got[2][0].seconds == 55.0
    assert w.slept_s == 55.0
    assert w.awake_s == 10.0


def test_gap_threshold_is_strict():
    w = hr.Watch()
    got = step_all(w, [(0.0, 0.0, 0), (35.0, 35.0, 1), (70.5, 70.5, 2)])
    assert got[1] == []
    assert got[2] == [hr.Event("sleep", 40.0, 70.5, "gap")]
    assert got[2][0].seconds == 30.5


def test_small_drift_ignored():
    w = hr.Watch()
    got = step_all(
        w,
        [(0.0, 0.0, 0), (6.5, 5.0, 1), (13.5, 10.0, 2), (21.0, 15.0, 3)],
    )
    assert got[1] == []
    assert got[2] == []
    assert got[3] == [hr.Event("sleep", 18.5, 21.0, "drift")]


def test_stall_counts_awake_time_only():
    w = hr.Watch()
    assert w.step(hr.Tick(0.0, 0.0, 10)) == []
    assert all(w.step(hr.Tick(5.0 * i, 5.0 * i, 10)) == [] for i in range(1, 97))
    assert w.step(hr.Tick(4085.0, 485.0, 10)) == [
        hr.Event("sleep", 485.0, 4085.0, "drift")
    ]
    assert all(
        w.step(hr.Tick(4085.0 + 5 * k, 485.0 + 5 * k, 10)) == [] for k in range(1, 23)
    )
    assert w.step(hr.Tick(4200.0, 600.0, 10)) == [hr.Event("stall", 4200.0, 4200.0)]
    assert w.step(hr.Tick(4205.0, 605.0, 10)) == []

    w = hr.Watch()
    assert w.step(hr.Tick(0.0, 0.0, 10)) == []
    assert all(w.step(hr.Tick(5.0 * i, 5.0 * i, 10)) == [] for i in range(1, 120))
    assert w.step(hr.Tick(600.0, 600.0, 10)) == [hr.Event("stall", 600.0, 600.0)]


def test_stall_resets_on_log_growth():
    w = hr.Watch(stall_s=600.0)
    assert w.step(hr.Tick(0.0, 0.0, 10)) == []
    assert all(w.step(hr.Tick(5.0 * i, 5.0 * i, 10)) == [] for i in range(1, 120))
    assert w.step(hr.Tick(600.0, 600.0, 9)) == []
    assert all(w.step(hr.Tick(5.0 * i, 5.0 * i, 9)) == [] for i in range(121, 240))
    assert w.step(hr.Tick(1200.0, 1200.0, 9)) == [hr.Event("stall", 1200.0, 1200.0)]


def test_wall_and_awake_caps():
    w = hr.Watch(wall_max_s=100.0, awake_max_s=50.0, stall_s=1e9)
    ticks = [
        (0.0, 0.0, 1),
        (5.0, 5.0, 2),
        (10.0, 10.0, 3),
        (15.0, 15.0, 4),
        (80.0, 20.0, 5),
        (85.0, 25.0, 6),
        (90.0, 30.0, 7),
        (95.0, 35.0, 8),
        (100.0, 40.0, 9),
        (105.0, 45.0, 10),
        (110.0, 50.0, 11),
        (115.0, 55.0, 12),
    ]
    got = step_all(w, ticks)
    assert got[4] == [hr.Event("sleep", 20.0, 80.0, "drift")]
    assert got[5] == got[6] == got[7] == []
    assert got[8] == [hr.Event("cap-wall", 100.0, 100.0)]
    assert got[9] == []
    assert got[10] == [hr.Event("cap-awake", 110.0, 110.0)]
    assert got[11] == []
    assert w.slept_s == 60.0
    assert w.awake_s == 55.0

    w = hr.Watch(wall_max_s=50.0, awake_max_s=50.0, stall_s=1e9)
    got = step_all(w, [(5.0 * i, 5.0 * i, i) for i in range(11)])
    assert got[10] == [
        hr.Event("cap-wall", 50.0, 50.0),
        hr.Event("cap-awake", 50.0, 50.0),
    ]

    w = hr.Watch(stall_s=50.0, wall_max_s=50.0)
    got = step_all(w, [(5.0 * i, 5.0 * i, 7) for i in range(11)])
    assert got[10] == [
        hr.Event("stall", 50.0, 50.0),
        hr.Event("cap-wall", 50.0, 50.0),
    ]


def test_host_slept_verdict():
    sleep = hr.Event("sleep", 100.0, 160.0, "drift")
    for t, want in [
        (160.0, ("host-slept", 68)),
        (170.0, ("host-slept", 68)),
        (170.5, ("stalled", 67)),
        (175.0, ("stalled", 67)),
        (150.0, ("stalled", 67)),
    ]:
        assert (
            hr.verdict(-2, False, [sleep, hr.Event("stall", t, t)], tick_s=5.0) == want
        )
    for t, want in [
        (170.0, ("host-slept", 68)),
        (175.0, ("capped-wall", 65)),
    ]:
        assert (
            hr.verdict(-2, False, [sleep, hr.Event("cap-wall", t, t)], tick_s=5.0)
            == want
        )
    for t, want in [
        (170.0, ("host-slept", 68)),
        (175.0, ("capped-awake", 66)),
    ]:
        assert (
            hr.verdict(-2, False, [sleep, hr.Event("cap-awake", t, t)], tick_s=5.0)
            == want
        )
    assert hr.verdict(
        -2, False, [sleep, hr.Event("stall", 162.0, 162.0)], tick_s=1.0
    ) == ("host-slept", 68)
    assert hr.verdict(
        -2, False, [sleep, hr.Event("stall", 162.5, 162.5)], tick_s=1.0
    ) == ("stalled", 67)
    assert hr.verdict(
        -2,
        False,
        [
            hr.Event("sleep", 10.0, 20.0, "gap"),
            sleep,
            hr.Event("stall", 165.0, 165.0),
        ],
        tick_s=5.0,
    ) == ("host-slept", 68)


def test_terminal_events_decide_over_rc():
    assert hr.verdict(-2, False, [hr.Event("stall", 500.0, 500.0)]) == ("stalled", 67)
    assert hr.verdict(0, True, [hr.Event("stall", 500.0, 500.0)]) == ("stalled", 67)
    assert hr.verdict(130, True, [hr.Event("cap-wall", 9.0, 9.0)]) == (
        "capped-wall",
        65,
    )
    assert hr.verdict(-15, False, [hr.Event("cap-awake", 9.0, 9.0)]) == (
        "capped-awake",
        66,
    )
    stall = hr.Event("stall", 5.0, 5.0)
    cap = hr.Event("cap-wall", 5.0, 5.0)
    assert hr.verdict(1, True, [stall, cap]) == ("stalled", 67)
    assert hr.verdict(1, True, [cap, stall]) == ("capped-wall", 65)
    assert hr.verdict(0, True, [hr.Event("sleep", 1.0, 61.0, "drift")]) == (
        "completed",
        0,
    )
    assert hr.EXIT_CODES == {
        "refused": 64,
        "capped-wall": 65,
        "capped-awake": 66,
        "stalled": 67,
        "host-slept": 68,
        "crashed": 69,
    }
    assert hr.verdict(-2, False, [hr.Event("stall", 1.0, 1.0)]) == (
        "stalled",
        hr.EXIT_CODES["stalled"],
    )
    assert hr.verdict(-2, False, [hr.Event("cap-wall", 1.0, 1.0)]) == (
        "capped-wall",
        hr.EXIT_CODES["capped-wall"],
    )
    assert hr.verdict(-2, False, [hr.Event("cap-awake", 1.0, 1.0)]) == (
        "capped-awake",
        hr.EXIT_CODES["capped-awake"],
    )


def test_completed_and_crashed():
    for rc, ok, want in [
        (0, True, ("completed", 0)),
        (1, True, ("completed", 1)),
        (4, True, ("completed", 4)),
        (3, True, ("completed", 3)),
        (3, False, ("completed", 3)),
        (0, False, ("crashed", 69)),
        (1, False, ("crashed", 69)),
        (4, False, ("crashed", 69)),
        (2, True, ("crashed", 69)),
        (-2, True, ("crashed", 69)),
        (-15, True, ("crashed", 69)),
        (130, True, ("crashed", 69)),
        (5, True, ("crashed", 69)),
    ]:
        assert hr.verdict(rc, ok, []) == want
    for rc in (0, 1, 3, 4):
        assert hr.verdict(rc, True, [])[1] == rc


def _single(tmp_path, name, data=None, log=LOG):
    d = tmp_path / name
    d.mkdir()
    if data is not None:
        (d / "results.json").write_text(data)
    if log is not None:
        (d / "run.log").write_text(log)
    return d


OK = '{"meta": {"partial": false}, "results": []}'
PARTIAL = '{"meta": {"partial": true}, "results": []}'
NO_PARTIAL_KEY = '{"meta": {"started": "x"}, "results": []}'


def test_results_ok_single_run(tmp_path):
    assert hr.results_ok(3, _single(tmp_path, "rc3", None, None)) is True
    assert hr.results_ok(0, _single(tmp_path, "ok0", OK)) is True
    assert hr.results_ok(1, _single(tmp_path, "ok1", OK)) is True
    assert hr.results_ok(4, _single(tmp_path, "ok4", OK)) is True
    assert hr.results_ok(0, _single(tmp_path, "partial", PARTIAL)) is False
    assert hr.results_ok(0, _single(tmp_path, "nopartial", NO_PARTIAL_KEY)) is True
    assert hr.results_ok(0, _single(tmp_path, "missing", None)) is False
    assert hr.results_ok(0, _single(tmp_path, "malformed", '{"meta": ')) is False
    assert hr.results_ok(0, _single(tmp_path, "nolog", OK, None)) is False
    assert (
        hr.results_ok(0, _single(tmp_path, "shortlog", OK, "HB 00:00:01 x\n")) is False
    )
    assert hr.results_ok(0, _single(tmp_path, "indented", OK, "  report: x\n")) is False
    assert hr.results_ok(0, _single(tmp_path, "midline", OK, "xreport: x\n")) is False
    assert hr.results_ok(0, _single(tmp_path, "nonl", OK, "report: x")) is True


def _profile(
    tmp_path,
    name="p",
    b_status="complete",
    b_partial=False,
    b_exists=True,
    campaign=True,
    malformed=False,
    log=LOG,
):
    d = tmp_path / name
    d.mkdir()
    if log is not None:
        (d / "run.log").write_text(log)
    if campaign:
        if malformed:
            (d / "campaign.json").write_text('{"profile": ')
        else:
            (d / "campaign.json").write_text(
                json.dumps(
                    {
                        "profile": "p",
                        "stages": [
                            {
                                "id": "a",
                                "status": "complete",
                                "planned": [],
                                "dir": "a",
                            },
                            {"id": "b", "status": b_status, "planned": [], "dir": "b"},
                        ],
                    }
                )
            )
    for sid in ("a", "b"):
        if sid == "b" and not b_exists:
            continue
        sd = d / sid
        sd.mkdir()
        part = b_partial if sid == "b" else False
        (sd / "results.json").write_text(
            json.dumps({"meta": {"partial": part}, "results": []})
        )
    return d


def test_results_ok_profile(tmp_path):
    assert hr.results_ok(0, _profile(tmp_path, "good"), profile=True) is True
    assert (
        hr.results_ok(
            0, _profile(tmp_path, "running", b_status="running"), profile=True
        )
        is False
    )
    assert (
        hr.results_ok(0, _profile(tmp_path, "failed", b_status="failed"), profile=True)
        is False
    )
    assert (
        hr.results_ok(0, _profile(tmp_path, "partial", b_partial=True), profile=True)
        is False
    )
    assert (
        hr.results_ok(0, _profile(tmp_path, "nodir", b_exists=False), profile=True)
        is False
    )
    d = tmp_path / "nocampaign"
    d.mkdir()
    (d / "run.log").write_text(LOG)
    (d / "results.json").write_text(OK)
    assert hr.results_ok(1, d, profile=True) is False
    assert (
        hr.results_ok(0, _profile(tmp_path, "malformed", malformed=True), profile=True)
        is False
    )
    assert (
        hr.results_ok(
            0, _profile(tmp_path, "nolog", log="HB 00:00:01 x\n"), profile=True
        )
        is False
    )
    empty = tmp_path / "rc3"
    empty.mkdir()
    assert hr.results_ok(3, empty, profile=True) is True


def test_watch_does_not_read_the_clock(monkeypatch, tmp_path):
    def boom(*args, **kwargs):
        raise AssertionError("the pure part used the clock or a process")

    monkeypatch.setattr(time, "time", boom)
    monkeypatch.setattr(time, "monotonic", boom)
    monkeypatch.setattr(time, "sleep", boom)
    monkeypatch.setattr(subprocess, "Popen", boom)

    m = importlib.reload(hr)

    w = m.Watch()
    got = [
        w.step(m.Tick(*t))
        for t in [
            (1000.0, 50.0, 0),
            (1005.0, 55.0, 1),
            (1010.0, 60.0, 2),
            (1075.0, 65.0, 3),
            (1080.0, 70.0, 4),
        ]
    ]
    assert got[3] == [m.Event("sleep", 1015.0, 1075.0, "drift")]

    w = m.Watch()
    assert w.step(m.Tick(0.0, 0.0, 10)) == []
    for i in range(1, 97):
        assert w.step(m.Tick(5.0 * i, 5.0 * i, 10)) == []
    assert w.step(m.Tick(4085.0, 485.0, 10)) == [
        m.Event("sleep", 485.0, 4085.0, "drift")
    ]
    assert m.verdict(-2, False, [m.Event("stall", 500.0, 500.0)]) == ("stalled", 67)
    assert m.results_ok(3, tmp_path, False) is True
