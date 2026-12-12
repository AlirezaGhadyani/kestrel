#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

CARGO_TOML="$REPO_ROOT/Cargo.toml"
TAURI_CONF="$REPO_ROOT/src-tauri/tauri.conf.json"
UI_PKG="$REPO_ROOT/ui/package.json"
ROOT_PKG="$REPO_ROOT/package.json"

read_json_ver() {
  node -e "console.log(JSON.parse(require('fs').readFileSync(process.argv[1],'utf8')).version)" "$1"
}

read_cargo_ver() {
  node -e "const s=require('fs').readFileSync(process.argv[1],'utf8'); const m=s.match(/\[workspace\.package\][\s\S]*?version\s*=\s*\"([^\"]+)\"/); console.log(m[1])" "$CARGO_TOML"
}

if [[ "${1:-}" == "--check" ]]; then
  c=$(read_cargo_ver)
  t=$(read_json_ver "$TAURI_CONF")
  u=$(read_json_ver "$UI_PKG")
  r=$(read_json_ver "$ROOT_PKG")
  echo "Cargo=$c Tauri=$t UI=$u Root=$r"
  if [[ "$c" != "$t" || "$c" != "$u" || "$c" != "$r" ]]; then
    echo "Version mismatch!" >&2
    exit 1
  fi
  exit 0
fi

NEW_VER="${1:-}"
if [[ -z "$NEW_VER" || ! "$NEW_VER" =~ ^[0-9]+\.[0-9]+\.[0-9]+([-.][0-9A-Za-z.]+)?$ ]]; then
  echo "Usage: $0 <semver> | --check" >&2
  exit 1
fi

node -e "
const fs = require('fs');
const ver = process.argv[1];
const cargoPath = process.argv[2];
let cargo = fs.readFileSync(cargoPath, 'utf8');
cargo = cargo.replace(/(\[workspace\.package\][\s\S]*?version\s*=\s*\")([^\"]+)(\")/, '\$1' + ver + '\$3');
fs.writeFileSync(cargoPath, cargo);
for (const p of process.argv.slice(3)) {
  const j = JSON.parse(fs.readFileSync(p, 'utf8'));
  j.version = ver;
  fs.writeFileSync(p, JSON.stringify(j, null, 2) + '\n');
}
" "$NEW_VER" "$CARGO_TOML" "$TAURI_CONF" "$UI_PKG" "$ROOT_PKG"

echo "Updated all manifests to $NEW_VER"
