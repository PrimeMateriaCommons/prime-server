#!/usr/bin/env bash
set -euo pipefail

AV_BIN="${1:-/tmp/rebuild-c1/debug/av}"
OUT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [ ! -f "${AV_BIN}" ]; then
  echo "ERROR: av binary not found at ${AV_BIN}" >&2
  exit 1
fi

HASH="$(sha256sum "${AV_BIN}" | awk '{print $1}')"
B64="$(base64 -w0 "${AV_BIN}")"

cat > "${OUT_DIR}/av-cli.av" <<EOF
av: PIRTM-AV 1 sha256:${HASH} sha256:0000000000000000000000000000000000000000000000000000000000000000 sha256:${HASH}
license: "Ξ-License v1.0"
operator: "toolchain_v1"
entropy_budget: 0.05
tensors:
  binary: "av-cli/bin/av"
  binary_base64: "${B64}"
  type: "executable"
meta:
  package: "av-cli"
  version: "0.1.0-pre-release"
  arch: "x86_64-linux"
end:
EOF

echo "Packaged ${OUT_DIR}/av-cli.av (sha256:${HASH})"
