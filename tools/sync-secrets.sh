#!/usr/bin/env bash
#  Copyright (c) 2026 Contributors to the Eclipse Foundation
#
#  See the NOTICE file(s) distributed with this work for additional
#  information regarding copyright ownership.
#
#  This program and the accompanying materials are made available under the
#  terms of the Apache License, Version 2.0 which is available at
#  https://www.apache.org/licenses/LICENSE-2.0.
#
#  SPDX-License-Identifier: Apache-2.0
#
# Writes Bob's STS client secret into .env (git ignores it). stack.sh up generates a new one every time,
# so run this after every stack.sh up. STACK defaults to the edc-1.0-stack checkout next to bruno/.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
stack="${STACK:-$here/../../edc-1.0-stack}"
secret_file="$stack/.secrets/provider"
[ -s "$secret_file" ] || { echo "no $secret_file: run stack.sh up first (or set STACK)" >&2; exit 1; }
printf 'PROVIDER_STS_SECRET=%s\n' "$(tr -d '\n' < "$secret_file")" > "$here/.env"
chmod 600 "$here/.env"
echo "wrote $here/.env"
