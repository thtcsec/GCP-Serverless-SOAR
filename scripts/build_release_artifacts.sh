#!/usr/bin/env bash
# Build release artifacts for GitHub Releases (CI + local).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VERSION="${1:-${GITHUB_REF_NAME:-dev}}"
VERSION="${VERSION#v}"
DIST="$ROOT/dist"
BUILD="$DIST/function_build"
ZIP_NAME="soar-function-v${VERSION}.zip"

[[ "$VERSION" =~ ^[A-Za-z0-9][A-Za-z0-9.+-]*$ ]] || exit 2
if find "$ROOT/src" \( -type l -o -name '.env*' -o -name '*.key' -o -name '*.pem' -o -name '*.p12' -o -name '*.tfstate*' \) -print -quit | grep -q .; then
  echo "Unsafe source file in release input" >&2
  exit 1
fi
rm -rf "$DIST"
mkdir -p "$BUILD"

echo "==> Copying Cloud Function source (src/)"
# Match the Terraform package layout and exclude local non-code files.
(
  cd "$ROOT"
  find src -type f -name '*.py' -exec cp --parents -t "$BUILD" {} +
)
cp "$ROOT/src/main.py" "$ROOT/src/requirements.txt" "$BUILD/"

# Include only the reviewed runtime policy from config.
test ! -L "$ROOT/config"
test ! -L "$ROOT/config/soar_policy.json"
mkdir -p "$BUILD/config"
cp "$ROOT/config/soar_policy.json" "$BUILD/config/soar_policy.json"

echo "==> Zipping $ZIP_NAME"
(
  cd "$BUILD"
  zip -r9 "$DIST/$ZIP_NAME" . -x '*.pyc' '*__pycache__*'
)

(
  cd "$DIST"
  unzip -p "$ZIP_NAME" config/soar_policy.json | cmp - "$ROOT/config/soar_policy.json"
  sha256sum "$ZIP_NAME" > SHA256SUMS
)

cp "$ROOT/CHANGELOG.md" "$DIST/CHANGELOG.md"
cp "$ROOT/MIGRATION_v3.md" "$DIST/MIGRATION_v3.md"

echo "==> Artifacts:"
ls -lh "$DIST"
