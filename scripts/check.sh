#!/usr/bin/env bash
# All repository checks. CI runs exactly this script.
set -euo pipefail
cd "$(dirname "$0")/.."

for tool in terraform actionlint shellcheck kubeconform gitleaks jq; do
  command -v "$tool" >/dev/null || { echo "missing tool: $tool" >&2; exit 1; }
done

# Terraform and schema downloads stay outside the repository.
cache="${XDG_CACHE_HOME:-$HOME/.cache}/learnapp-check"
export TF_PLUGIN_CACHE_DIR="$cache/plugins"
mkdir -p "$TF_PLUGIN_CACHE_DIR" "$cache/schemas"

# Files git would commit: tracked plus new, minus ignored.
repo_files() { git ls-files --cached --others --exclude-standard "$@"; }

echo "== shellcheck"
shellcheck scripts/*.sh

echo "== terraform fmt"
terraform fmt -check -recursive -diff

echo "== terraform validate"
tf_dirs=$(repo_files '*.tf' | while IFS= read -r f; do dirname "$f"; done | sort -u)
while IFS= read -r dir; do
  [ -n "$dir" ] || continue
  echo "-- $dir"
  export TF_DATA_DIR="$cache/data/${dir//\//_}"
  terraform -chdir="$dir" init -backend=false -input=false -lockfile=readonly >/dev/null
  terraform -chdir="$dir" validate -no-color
done <<<"$tf_dirs"
unset TF_DATA_DIR

echo "== actionlint"
workflows=(.github/workflows/*.yml)
if [ -f part3-secrets/ci/deploy.yml ]; then
  workflows+=(part3-secrets/ci/deploy.yml)
fi
actionlint "${workflows[@]}"

echo "== kubeconform"
crd_schemas='https://raw.githubusercontent.com/datreeio/CRDs-catalog/b2fda0af6c83ddb67f0f3190d0170c5daac622e6/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json'
manifests=$(repo_files '*.yaml' '*.yml' | { grep -v '^\.github/' || true; } | while IFS= read -r f; do
  if grep -q '^apiVersion:' "$f"; then echo "$f"; fi
done)
if [ -n "$manifests" ]; then
  tr '\n' '\0' <<<"$manifests" | xargs -0 kubeconform -strict -summary -cache "$cache/schemas" \
    -schema-location default -schema-location "$crd_schemas"
fi

echo "== json"
while IFS= read -r f; do
  [ -n "$f" ] || continue
  jq empty "$f"
done <<<"$(repo_files '*.json')"

echo "== gitleaks: history"
if git rev-parse -q --verify HEAD >/dev/null; then
  gitleaks git --redact --no-banner .
fi
echo "== gitleaks: working files"
while IFS= read -r f; do
  [ -f "$f" ] || continue
  gitleaks dir --redact --no-banner --log-level warn "$f"
done <<<"$(repo_files)"

echo "== word limits from the brief"
limit() { # file max_words; mermaid diagrams are not counted
  [ -f "$1" ] || return 0
  local n
  n=$(awk '/^```mermaid/{m=1;next} m && /^```/{m=0;next} !m' "$1" | wc -w | tr -d ' ')
  echo "$1: $n/$2 words"
  [ "$n" -le "$2" ] || { echo "$1 is over the limit" >&2; exit 1; }
}
limit README.md 500
limit part1-cloudflare/ROLLOUT.md 500
limit part3-secrets/DEV-GUIDE.md 400
limit part5-design/DESIGN.md 900

echo "All checks passed."
