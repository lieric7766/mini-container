#!/usr/bin/env bash
set -e

sudo systemd-run --scope \
    -p Delegate=yes \
    -p MemoryAccounting=yes \
    -p CPUAccounting=yes \
    -p TasksAccounting=yes \
    /bin/bash
