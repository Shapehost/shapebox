#!/usr/bin/env bash
# OPS-36: mutation check of the container drill (ops36_node_ca_drill.sh).
# Each mutant breaks one product behaviour the node CA replacement runbook
# relies on. The drill must report a difference at the step that checks it.
# Runs inside the disposable lab-runner container (LABCI_PG=1), one fresh
# database per mutant, mutants in sequence:
#
#   labci-run.sh ops36-mut-a 'bash scripts/lab/ops36_node_ca_drill_mutants.sh M1 M2 M3'
#
# A mutant whose source no longer contains its pattern exactly once, or whose
# build fails, is reported INVALID (never as killed).
set -uo pipefail
DSN=${AGENTS_CLOUD_TEST_DATABASE_URL:?disposable database required}
SRC=$(cd "$(dirname "$0")/../.." && pwd)

# id|file|perl pattern|replacement text|step that must show DIFF|cliff phase needed
# (M4 and M5 were re-targeted at the OPS-05 K3 trust set; M10-M12 break the
# K3 rolling-rotation phase.)
MUTANTS='
M1|internal/enrollment/rotation.go|interval .5 minutes.|interval '"'"'15 minutes'"'"'|s4-dropoff-C|0
M2|internal/nodepki/trust.go|pool\.AddCert\(c\)|_ = c|s4-heartbeat-B|0
M3|internal/nodepki/pki.go|now\.Add\(CertificateLifetime\)\.Before\(i\.certificate\.NotAfter\)|now.Before(i.certificate.NotAfter)|s1-cliff-can-issue-after|1
M4|internal/nodepki/nodetrust.go|bytes\.Equal\(m\.Certificate\.Raw, block\.Bytes\)|true|s4-rotate-B-msg|0
M5|internal/nodeclient/client.go|member, ok := c\.trust\.ActiveFor\(\[\]byte\(result\.CAPEM\)\)|member, ok := c.trust.Members[0], true|s53-wrong-ca-msg|0
M10|internal/enrollment/node_ca_rotation.go|if _, ok := slices\.BinarySearch\(excluded, id\); !ok \{|if _ = id; false {|k3-cutover-laggard|0
M11|internal/nodepki/nodetrust.go|if c\.InstalledIssuer != nil && role\(to, \*c\.InstalledIssuer\) != NodeTrustActive \{|if false {|k3-demote-issuer|0
M12|internal/enrollment/node_ca_rotation.go|return ErrNodeCACutoverNotRecorded|return nil|k3-swapped-refused|0
M6|cmd/control-plane/node_ca_rotation.go|if len\(retired\) > 0 \{|if false && len(retired) > 0 {|s8-after-retire-verify|0
M7|internal/nodeclient/revocation.go|RevokedExitStatus = 77|RevokedExitStatus = 1|s34-agent-exit|0
M8|cmd/control-plane/authority.go|out = append\(out, fmt\.Sprintf\("Warning: node CA %s expires in|_ = append(out, fmt.Sprintf("Warning: node CA %s expires in|s1-warning-old|0
M9|internal/cprecovery/receipt_ca_set.go|if r\.SourceKeys != nil && id\.sharesKey|if false && r.SourceKeys != nil && id.sharesKey|s7-source|0
'

( export DEBIAN_FRONTEND=noninteractive; apt-get update -qq && apt-get install -y -qq --no-install-recommends postgresql-client >/dev/null ) >/dev/null 2>&1
for want in "$@"; do
  line=$(printf '%s\n' "$MUTANTS" | grep "^$want|") || { echo "MUTANT $want INVALID unknown"; continue; }
  IFS='|' read -r id file pat rep step cliff <<<"$line"
  work=/tmp/mut-$id; rm -rf "$work"; mkdir -p "$work"; cp -a "$SRC/." "$work/"
  n=$(PAT=$pat perl -ne '$n++ if /$ENV{PAT}/; END{print $n+0}' "$work/$file")
  if [ "$n" != 1 ]; then echo "MUTANT $id INVALID pattern matches $n lines in $file"; continue; fi
  PAT=$pat REP=$rep perl -pi -e 's/$ENV{PAT}/$ENV{REP}/' "$work/$file"
  if cmp -s "$SRC/$file" "$work/$file"; then echo "MUTANT $id INVALID no change"; continue; fi
  db="ops36_$(echo "$id" | tr 'A-Z' 'a-z')"
  psql -X -q "$DSN" -c "CREATE DATABASE $db" >/dev/null || { echo "MUTANT $id INVALID database"; continue; }
  mdsn=$(printf '%s' "$DSN" | sed "s#/[^/?]*?#/$db?#")
  skip=1; [ "$cliff" = 1 ] && skip=0
  AGENTS_CLOUD_TEST_DATABASE_URL=$mdsn OPS36_DIR=/tmp/ops36-$id OPS36_RESTORED_DB="${db}_r" OPS36_SKIP_CLIFF=$skip \
    bash "$work/scripts/lab/ops36_node_ca_drill.sh" >"/tmp/drill-$id.log" 2>&1
  if grep -q '^build failed' "/tmp/drill-$id.log"; then echo "MUTANT $id INVALID [build failed]"; continue; fi
  diffs=$(grep -c '^\(STEP\|CHECK\) [^ ]* DIFF' "/tmp/drill-$id.log")
  target=$(grep -E "^(STEP|CHECK) $step " "/tmp/drill-$id.log" | awk '{print $3}' | head -1)
  verdict=SURVIVED; [ "$target" = DIFF ] && verdict=KILLED
  echo "MUTANT $id $verdict file=$file target=$step target_result=${target:-absent} total_diffs=$diffs"
  grep '^\(STEP\|CHECK\) [^ ]* DIFF' "/tmp/drill-$id.log" | cut -c1-200 | sed 's/^/    /'
done
true
