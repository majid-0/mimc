#!/usr/bin/env bash
# Copyright 2026 Majid Ahmed
# SPDX-License-Identifier: GPL-3.0-or-later
# Local toolchain environment: NCS v3.4.1 (Zephyr 4.4.2) on macOS.
# Usage: source scripts/ncs-env.sh
# Override NCS_ROOT / NCS_TOOLCHAIN before sourcing if your install differs.
# Note: CI uses the same NCS (v3.4.1), read from the nrf revision in west.yml.

export NCS_ROOT="${NCS_ROOT:-/opt/nordic/ncs/v3.4.1}"
_ncs_env_tc="${NCS_TOOLCHAIN:-/opt/nordic/ncs/toolchains/97226bad62}"

if [ ! -d "$NCS_ROOT/zephyr" ]; then
    echo "ncs-env.sh: NCS_ROOT '$NCS_ROOT' has no zephyr/ directory" >&2
    unset _ncs_env_tc
    return 1 2>/dev/null || exit 1
fi
if [ ! -d "$_ncs_env_tc/opt/zephyr-sdk" ]; then
    echo "ncs-env.sh: toolchain '$_ncs_env_tc' has no opt/zephyr-sdk directory" >&2
    unset _ncs_env_tc
    return 1 2>/dev/null || exit 1
fi

export PATH="$_ncs_env_tc/bin:$_ncs_env_tc/opt/bin:$_ncs_env_tc/nrfutil/bin:$_ncs_env_tc/opt/zephyr-sdk/gnu/arm-zephyr-eabi/bin:$PATH"
export ZEPHYR_TOOLCHAIN_VARIANT=zephyr/gnu
export ZEPHYR_SDK_INSTALL_DIR="$_ncs_env_tc/opt/zephyr-sdk"
export ZEPHYR_BASE="$NCS_ROOT/zephyr"
unset _ncs_env_tc
