#!/bin/bash
# Single workflow run: pinned runner from the integration worktree, new work dir run-1.
W=~/.local/share/agents-cloud-tools/m3-step3-rerun4-20261118
R=/Users/cristian/.t3/worktrees/agents-cloud/t3-e0bd7b37-5f97f3fb12e21e06/scripts/lab/persistent_user_workflow.py
echo "cdfef15d6016f452ea0e27113b826d61448db5e45f247625142b9bdcb41e37c3  $R" | shasum -a 256 -c --strict || exit 9
test ! -e $W/run-1 || exit 8
date -u +%FT%TZ > $W/run-1.started
docker events --format '{{.Time}} {{.Type}} {{.Action}} {{.Actor.Attributes.name}} {{.Actor.Attributes.exitCode}}' --filter label=agents-cloud.m3.executor > $W/docker-events.txt 2>&1 &
ev=$!
$W/sampler.sh &
/usr/bin/python3 -B "$R" --config $W/workflow.json --work-dir $W/run-1 > $W/run-1.stdout 2> $W/run-1.stderr
rc=$?
date -u +%FT%TZ > $W/run-1.ended
echo $rc > $W/run-1.rc
sleep 2; kill $ev 2>/dev/null
exit $rc
