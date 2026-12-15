#!/usr/bin/env bash
# Supply-chain and static-analysis pass (pentest 2026-11-26). Re-runnable from Git Bash.
# Usage: security-tests/supply-chain/run_scans.sh <tools dir> <output dir>
#   <tools dir> holds venv/ (semgrep, bandit, pip-audit) and codeql/ (CodeQL bundle);
#   osv-scanner and gitleaks are expected on PATH.
# Read-only on the repo: CodeQL works on a `git archive HEAD` copy under <output dir>/srccopy.
set -u
TOOLS=${1:?tools dir}; OUT=${2:?output dir}
ROOT=$(git rev-parse --show-toplevel); cd "$ROOT"
mkdir -p "$OUT"
V="$TOOLS/venv/Scripts"; [ -d "$V" ] || V="$TOOLS/venv/bin"

echo "== OSV-Scanner: every lock file CI scans, plus the ones it misses"
args=(); while IFS= read -r f; do args+=(-L "$f"); done < <(git ls-files | grep -E '(package-lock\.json|requirements.*lock\.txt|Package\.resolved|packages\.lock\.json|gradle\.lockfile)$')
osv-scanner scan --config osv-scanner.toml "${args[@]}" > "$OUT/osv-locks.txt" 2>&1
osv-scanner scan -L android/gradle/verification-metadata.xml \
  -L "requirements.txt:.github/ci-locks/pip-audit.lock.txt" -L "requirements.txt:.github/ci-locks/semgrep.lock.txt" > "$OUT/osv-extra.txt" 2>&1

echo "== Android: which Maven artifacts actually ship (offline, no daemon)"
(cd android && ./gradlew.bat --offline --no-daemon -q :app:dependencies --configuration releaseRuntimeClasspath) > "$OUT/gradle-app-release.txt" 2>&1

echo "== npm audit and pip-audit"
for d in . webui cloudflare/license-issuer cloudflare/update-feed; do (cd "$d" && npm audit) > "$OUT/npm-audit-$(echo "$d" | tr '/.' '__').txt" 2>&1; done
for f in requirements.lock.txt requirements-build.lock.txt requirements-dev.lock.txt; do "$V/pip-audit" --disable-pip --no-deps -r "$f"; done > "$OUT/pip-audit.txt" 2>&1

echo "== Gitleaks: CI-equivalent gate, then default rules with no allowlist over all refs"
gitleaks git . --config .gitleaks.toml --redact --no-banner --exit-code 1 > "$OUT/gitleaks-ci-gate.txt" 2>&1; echo "ci gate exit $?" >> "$OUT/gitleaks-ci-gate.txt"
printf '[extend]\nuseDefault = true\n' > "$OUT/gitleaks-default.toml"
gitleaks git . --log-opts="--all" --config "$OUT/gitleaks-default.toml" --redact=20 --no-banner --exit-code 0 -f json -r "$OUT/gitleaks-history-noallow.json"

echo "== Bandit and Semgrep"
"$V/bandit" -r src scripts -f json -o "$OUT/bandit.json" -q
PYTHONUTF8=1 "$V/semgrep" scan --metrics off --disable-version-check --timeout 60 --jobs 4 \
  --config p/default --config p/secrets --config p/cwe-top-25 --config p/security-audit --config p/owasp-top-ten \
  --config p/python --config p/javascript --config p/typescript --config p/kotlin --config p/swift --config p/csharp \
  --json --output "$OUT/semgrep.json"

echo "== CodeQL (security-extended) on a clean copy of HEAD"
Q="$TOOLS/codeql/codeql.exe"; [ -x "$Q" ] || Q="$TOOLS/codeql/codeql"
rm -rf "$OUT/srccopy"; mkdir -p "$OUT/srccopy" "$OUT/db"; git archive --format=tar HEAD | tar -xf - -C "$OUT/srccopy"
for L in python javascript-typescript csharp; do
  pack=$L; [ "$L" = javascript-typescript ] && pack=javascript
  (cd "$OUT/srccopy" && "$Q" database create "$OUT/db/$L" --language=$L --build-mode=none --source-root=. --overwrite)
  "$Q" database analyze "$OUT/db/$L" "codeql/$pack-queries:codeql-suites/$pack-security-extended.qls" --format=sarif-latest --output="$OUT/codeql-$L.sarif"
done
# Kotlin needs a traced build; compile in-process so the tracer sees kotlinc.
# cmd.exe runs the command, so call gradlew.bat from inside android/ (a forward-slash path is not found).
(cd "$OUT/srccopy/android" && "$Q" database create "$OUT/db/java-kotlin" --language=java-kotlin --source-root=.. --overwrite \
  --command "gradlew.bat --offline --no-daemon --no-build-cache -Pkotlin.compiler.execution.strategy=in-process -Pkotlin.incremental=false :lgk-core:compileKotlin :app:compileReleaseKotlin")
"$Q" database analyze "$OUT/db/java-kotlin" "codeql/java-queries:codeql-suites/java-security-extended.qls" --format=sarif-latest --output="$OUT/codeql-java-kotlin.sarif"
echo "done: $OUT"
