#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
trap 'echo "Packet Studio stopped at line $LINENO. See the error above." >&2' ERR
if ! command -v node >/dev/null || ! node -e 'const [m,n]=process.versions.node.split(".").map(Number);process.exit(m>22||(m===22&&n>=13)?0:1)'; then
  echo "Install Node.js 24 LTS from https://nodejs.org/ and reopen Git Bash." >&2
  exit 1
fi
if [[ -f app.mjs ]]; then
  echo "Starting portable Packet Studio..."
else
  if ! command -v npm >/dev/null; then
    echo "This source checkout needs npm. Install Node.js with npm." >&2
    exit 1
  fi
  if [[ ! -f node_modules/vite/bin/vite.js || ! -f node_modules/typescript/bin/tsc || package.json -nt node_modules/.packet-ready ]]; then
    echo "Preparing local dependencies..."
    npm install --include=dev --no-audit --no-fund
    touch node_modules/.packet-ready
  fi
  npm run build
  node scripts/package-private.mjs
fi
exec node scripts/local.mjs "$@"
