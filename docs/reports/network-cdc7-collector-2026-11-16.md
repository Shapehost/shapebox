# cdc7 read-only terminal collection

The corrected collector completed on the exact lab02 VM: QGA13526 exited0 and
reported `collected:true`, `runtime_mutation:false`. Its terminal receipt SHA256 is
`0086567e0a2144357c2c24255ec84bf484d03a5f90a63ce1d2bb5d052dca5e16`.
This is an observed collection result. Archive, activation and new external
acceptance have not occurred.

Reviewed source `f3c5e88e4ab7dcb93f411a5d92b0564630eaff99` was delivered separately
under `/opt/agents-cloud-lab/witness-cdc7-f3c5e88e`. Delivery manifest SHA256:
`703e1ec8fdbe060977fd590f9182ca65c91d84b314332c841fbcbc257ffe692c`;
archive SHA256:
`04bc6f43bb022f70eaa53d076be621be29fe19475a2ebcfd875114fd41d50104`.
The original ten pinned artifacts remain under the earlier delivery's `artifacts`
directory. Original QGA13491 and delivery `witness-cdc7-fb6514bd` remain preserved:
that collector refused the authentic empty stderr before completing collection.
No report, failure or external acceptance outcome was rewritten.

The parent observation after delivery matches the original cdc7 baseline for
containers, running services, normalized firewall hash, original VM UUID and
fresh VM UUID. Memory availability and filesystem usage changed and are not
asserted equal. This is a comparison of those recorded fields, not a new complete
application health test or a claim that all host state was identical.

Private evidence remains outside the repository:
`witness-cdc7-fixed-ositbuts/lab-collect-first/{qga.json,output.txt,stderr.txt,payload.sh}`
and `witness-cdc7-reviewed-serh0pgb/{lab-delivery-verify,parent-after-delivery.json}`
under the operator's `agents-cloud-tools` directory. The repository contains only
[this sanitized receipt](evidence/network-cdc7-collector/result.json), not the
private full report, raw logs or credential metadata.

The successful terminal observation is time-bound. Recollect immediately before
each future archive, prepare or activate stage and use fresh exact endpoint
observations as required by the
[retirement runbook](../runbooks/unaccepted-external-witness-retirement.md).
The successful guest cleanup and failed original external acceptance remain
separate facts; this collection does not retrospectively accept that run.
