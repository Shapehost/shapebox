. /root/drill/lib.sh
echo "## step 10 decision and plan $(date -u +%FT%TZ)"
python3 - <<'PY'
import json, os
p = json.load(open('/root/teardown-plan-0.json'))
d = {"version": 1, "kind": "shapebox-node-teardown-decision", "use": "lab_drill",
     "hostname": p["host"]["hostname"], "machine_id_hash": p["host"]["machine_id_hash"],
     "install_plan_sha256": p["install"]["plan_sha256"],
     "enrollment": "enrolled", "node_id": p["cp"]["node_id"],
     "workload_teardown": "typed_teardown_completed",
     "reason": "R8 fresh install drill", "decided_by": "r8 P4 confirmation test agent", "reference": "R8 P4 confirmation 2026-12-11"}
fd = os.open('/root/teardown-decision.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
with os.fdopen(fd, 'w') as f: json.dump(d, f, indent=1); f.write('\n')
PY
stat -c '%U:%G %a' /root/teardown-decision.json
/opt/shapebox/bin/shapebox node teardown-plan --install-plan /root/service-plan.json \
  --decision /root/teardown-decision.json --output /root/teardown-plan.json > /root/drill/teardown-plan.out 2>&1; echo plan rc=$?
cat /root/drill/teardown-plan.out
echo "## runbook extraction"
python3 -c 'import json,sys; p=json.load(open(sys.argv[1])); print(p["kind"], p["applicable"], p["cp"]["binding"]); [print(o["path"], o.get("attribution",""), o["disposition"], o["evidence"]) for o in p["objects"] if o["path"].startswith("/var/lib/shapebox/workspace")]; [print(u["object"], u["reason"]) for u in p["unattributed"] or []]' /root/teardown-plan.json
python3 -c 'import json,sys; p=json.load(open(sys.argv[1])); print("retained:", [r["object"] if isinstance(r, dict) and "object" in r else r for r in p.get("retained") or []]); print("refused:", p.get("refused")); print("unattributed:", p.get("unattributed"))' /root/teardown-plan.json
ls -lnR /var/lib/shapebox/workspace > /root/workspace-before.txt
echo "## workspace layout (names only, ids masked)"
find /var/lib/shapebox/workspace -maxdepth 3 | sed -E 's#[0-9a-f]{32}#<id>#g' | sort | uniq -c
