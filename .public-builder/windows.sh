#!/usr/bin/env bash
# Delegates to linux.sh so the same checks run on Windows.
# This is needed because most of the update code is compiled only on Windows.
exec bash "$(dirname "$0")/linux.sh"
