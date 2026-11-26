set -u
export GOCACHE=/tmp/gocache GOFLAGS=-buildvcs=false
go build ./... || exit 9
while IFS='	' read -r id file old new pkgs; do
  cp "$file" /tmp/orig
  OLD="$old" NEW="$new" perl -0777 -pi -e '$o=$ENV{OLD}; $n=$ENV{NEW}; $o=~s/\\n/\n/g; $o=~s/\\t/\t/g; $n=~s/\\n/\n/g; $n=~s/\\t/\t/g; $c=s/\Q$o\E/$n/; END{exit($c==1?0:3)}' "$file"
  if [ $? -ne 0 ] || cmp -s "$file" /tmp/orig; then echo "$id NOT-APPLIED"; cp /tmp/orig "$file"; continue; fi
  run=""; case "$pkgs" in *nodeclient*) run="-run Publication|Validate|Config";; esac
  if timeout 900 go test -count=1 $run $pkgs >/tmp/out 2>&1; then echo "$id SURVIVED"; else echo "$id KILLED $(grep -m1 -E -- '--- FAIL' /tmp/out)"; fi
  cp /tmp/orig "$file"
done < zz-rv702-mutants.tsv
