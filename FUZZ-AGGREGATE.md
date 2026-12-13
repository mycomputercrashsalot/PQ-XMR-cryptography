# The fuzz aggregate — the running history

The table the nightly run appends to (the workflow at
`monero-kotlin-org/.github/workflows/pq-nightly-fuzz.yml`, dispatched with
`FUZZ_SEED: ${{ github.run_id }}`). Nothing leaves this machine without Sean's word, so
this page is the local history the nightly will append to when the push question is
answered; the runs below are the manual ones this wave held.

| the date | the seed | the rounds | the surfaces | the outcome |
|---|---|---|---|---|
| 2026-12-10 | 20261209 | 500 | 7 (envelope, walletFile, paymentRequest, multiRecipient, stream, quad, suiteList) | green — the walk found its own no-op mutation at round 254 before the fix, the honest catch |
| 2026-12-10 | 20261209 ×5 | 500 each | 7 | five consecutive greens after the mutation fix |
| 2026-12-11 | 20261209 | 500 | 7 | green |

The regression history the corpus holds (the append-only seeds file,
`fuzz-regression-seeds.json`, attested with the corpus): one seed recorded — the walk's
first, which heard the uniform-message map's own error. Every seed that ever heard a break
joins the file before its fix lands; the list never shrinks.
