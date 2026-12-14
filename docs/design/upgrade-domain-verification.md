# U2 upgrade and execution authorization separation

On 13 December 2026, the three selected tests at `a8d014c27` passed three
times under the race detector on Darwin arm64 with Go 1.27.3. The same
selection passed three more times with the REV_S3 execution verifier from
`3cadf7d1`. Each run used disposable keys.

The [domain test](../../internal/serviceinstall/upgrade_domain_test.go)
checks valid controls using the same key and overlapping lifetimes. It
rejects the other wire format, a permissive projection of the upgrade
payload, an execution payload signed in the upgrade domain, and an upgrade
scope signed in the execution domain. The [issuer test](../../internal/serviceinstall/upgrade_plan_issuer_test.go)
exchanges signatures. The [authority test](../../internal/serviceinstall/upgrade_plan_authority_test.go)
also checks the upgrade verifier against the execution signing domain.

The [frozen fixture](../../internal/revs3frozen/frozen.go) supplies strict
JSON decoding. It does not contain the historical execution verifier.
The second command below substitutes the historical `grant.go`, including
`Verify` and `validPayload`, using a Go overlay. The only edit to the
temporary copy updates the configuration import after the module rename.
All other package files come from the candidate. This is a source-level
compatibility check. Installed interoperability and the rest of
[U2](node-service-upgrade.md) remain open.

## Reproduce

Run from the repository root in Bash with both commits available, the Go
toolchain on PATH, cached module dependencies and Python 3. The temporary
export leaves the working tree and the frozen fixture untouched.

```bash
(
set -euo pipefail
export GOMAXPROCS=2 GOPROXY=off
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
base=$(git rev-parse a8d014c27de126e17ce3696175e636a5b19067b1)
old=3cadf7d139225b77975d1ff7a94beeb27099c567
git archive "$base" | tar -xf - -C "$scratch"
old_module=$(git show "$old:go.mod" | awk '$1 == "module" {print $2}')
git show "$old:internal/executiongrant/grant.go" |
  sed "s@${old_module}/internal/config@github.com/shapehost/shapebox/internal/config@" > "$scratch/old.go.txt"
cd "$scratch"
python3 - <<'PY'
import json
from pathlib import Path
src = Path("internal/executiongrant/grant.go").resolve()
replacement = Path("old.go.txt").resolve()
Path("overlay.json").write_text(json.dumps({"Replace": {str(src): str(replacement)}}))
PY
cases='^TestUpgrade(DomainSeparation|PlanIssuerGrantSeparation|PlanAuthority)$'
go test -race -count=3 -run "$cases" ./internal/serviceinstall
go test -race -count=3 -overlay=overlay.json -run "$cases" ./internal/serviceinstall
)
```
