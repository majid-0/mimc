# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""The case kinds of the host bench, one module per kind (moved verbatim from hw_replay.py).

A case module imports `nfchw.cases.common` and the lower `nfchw` modules, never hw_replay or
another case module. The shared patchable names (`_wall_now`, `hb`, `_run_process`,
`merge_repeats`, `_HB_QUIET`, `REPO`) are read through `common.<name>`, so one patch on
`common` is seen by every reader.
"""
