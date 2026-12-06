# Capacity proposal fixtures

Synthetic LW7 receipts for `scripts/lab/capacity_proposal_test.py`. They are
**not measurements**. `ladder/` has the layout of a copied LW7 run root
(`L<s>/t<k>/out/{run.json,report.json}`, `docs/runbooks/lab-load-test.md`).
Its field names follow `internal/soak.Report` and `internal/soak.RunInfo`.
Steps L0 to L2 pass and L3 meets an `api_no_capacity` refusal, so the
capacity point is L2. In L2, t1 finished before t2 and has a failed
`reserved_machines` check, which is informational and does not fail the step. `ladder.expected.md` is the generator's recorded output
for it. Regenerate the expected output only on purpose:

    python3 scripts/lab/capacity_proposal.py --run-root scripts/lab/testdata/capacity_proposal/ladder \
      --output scripts/lab/testdata/capacity_proposal/ladder.expected.md
