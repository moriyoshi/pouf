#!/bin/sh
# SPDX-License-Identifier: MIT OR Apache-2.0

set -eu
exec python3 "$(dirname "$0")/test_extract_firmware.py"
