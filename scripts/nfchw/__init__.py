# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
"""The host side of the NFC bench: transport, contract constants, case IDs, diff, rules.

Moved out of scripts/hw_replay.py verbatim; hw_replay re-exports every moved name. A test patch
on `hr.<name>` only affects lookups made through the hw_replay globals (run() and main() stay there).
Names patched by the tests today: open_shells, run, run_case, run_write_mode_case, merge_repeats,
_wall_now, refusal_target, _settle_sleep, have_module, _commit (all resolved in hw_replay).
"""
