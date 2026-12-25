#!/bin/bash
# Copyright 2026 The muzzle contributors
# SPDX-License-Identifier: Apache-2.0

# Runs muzzle on the cases that this folder holds, after checking that they are the files that SHA256SUMS pins. It fails
# if a file differs or a case fails.

set -euo pipefail
cd "$(dirname "$(realpath "$0")")"
sha256sum --check --strict --quiet SHA256SUMS
../tools/bazel.sh build //:conformance
for kind in 0 1 2 3 4 5; do bazel-bin/conformance memory $kind; done
bazel-bin/conformance wpt
