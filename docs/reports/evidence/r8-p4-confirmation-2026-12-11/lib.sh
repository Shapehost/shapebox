# R8 P4 confirmation helpers: the runbook blocks "Frozen identifiers" and "The sweep", verbatim. Sourced after every login.
D=/root/drill
cat > "$D/frozen.sed" <<'EOF'
s#agents-cloud/[a-z0-9-]+(/[a-z0-9-]+)?/v[0-9]+##g
s#agents-cloud-control-plane-(backup-sealed|backup-verification|backup-status|backup|keys|restore-receipt|custody-identity)-v[0-9]+##g
s#agents-cloud-reboot-(fence|root|collection-result)-v[0-9]+##g
s#agents-cloud-host-stack-v1##g
s#agents-cloud-wrapping-key-id##g
s#agents-cloud-preview-origin-v1##g
s#agents-cloud-pty(\.slice|-[0-9a-f]{32}\.scope)##g
s#agents\.slice/agents-cloud\.slice##g
s#/run/agents-cloud-file-stream-identity##g
s#\.agents-cloud-file(-stream(-quarantine)?)?##g
s#\.agents-cloud-[0-9A-Za-z-]+\.tmp##g
s#\.agents-cloud-rebind-resolv##g
s#/etc/agents-cloud##g
s#agents-cloud bootstrap refused boot##g
s#(^|[<[:space:]])agents-cloud-linux([>[:space:]]|$)#\1\2#g
s#Agents[[:space:]]Cloud[[:space:]]Linux[[:space:]]guest[[:space:]]control##g
s#Agents[[:space:]]Cloud[[:space:]]guest[[:space:]]file[[:space:]]streaming##g
EOF
old_names() { sed -E -f "$D/frozen.sed" | grep -iE 'agents[-_ ]?cloud' || true; }
sweep() {  # sweep <label>
  out="$D/sweep-$1"; install -d -m 0700 "$out"
  findmnt -rn -o TARGET,FSTYPE | awk '$2 !~ /^(proc|sysfs|devpts|debugfs|tracefs|securityfs|pstore|bpf|configfs|fusectl|mqueue|hugetlbfs|autofs|binfmt_misc|efivarfs|nsfs)$/ {print $1}' > "$out/mounts.txt"
  while read -r m; do
    find "$m" -xdev \( -iname '*agents[-_]cloud*' -o -iname '*agentscloud*' \) -print
  done < "$out/mounts.txt" > "$out/names.txt" 2>"$out/find-errors.txt"
  {
    systemctl list-units --all --no-legend --no-pager
    systemctl list-unit-files --no-legend --no-pager
  } | grep -iE 'agents[-_ ]?cloud' > "$out/units.txt" || true
  {
    getent passwd; getent group
    ip -d link show
    ip netns list
    nft list ruleset
    ps -eo pid,user,cgroup:80,args
    ss -Hxl
  } 2>&1 | grep -iE 'agents[-_ ]?cloud' > "$out/kernel-objects.txt" || true
  for p in $(pgrep -f 'shapebox|node-agent|control-plane|firecracker|jailer'); do
    tr '\0' '\n' < "/proc/$p/environ" 2>/dev/null | grep -iE '^agents_|agents[-_ ]?cloud' | sed "s/^/pid $p: /"
  done > "$out/environment.txt"
  journalctl -b --no-pager -o cat | old_names > "$out/journal.txt"
  journalctl -b --no-pager -o cat | grep -ciE 'agents[-_ ]?cloud' > "$out/journal-unfiltered-count.txt" || true
  for ns in $(ip netns list | awk '{print $1}'); do
    ip netns exec "$ns" sh -c 'ip -d link show; nft list ruleset' 2>&1 | sed "s/^/$ns: /"
  done | grep -iE 'agents[-_ ]?cloud' > "$out/netns-objects.txt" || true
  wc -l "$out"/names.txt "$out"/units.txt "$out"/kernel-objects.txt "$out"/environment.txt "$out"/journal.txt "$out"/netns-objects.txt
  echo "journal unfiltered count: $(cat "$out/journal-unfiltered-count.txt")"
  echo "find errors: $(grep -vc 'No such file or directory' "$out/find-errors.txt")"
  grep -cE '^(/|/run|/sys/fs/cgroup|/var/lib/shapebox)$' "$out/mounts.txt"
}
