# P0 candidate: prior-generation report continuity
Baseline 8da68557265789f66f25400967d4834471e13529. This is an isolated candidate, NOT production admission.
The existing rank-based path is unchanged when no admitted receipt is supplied.
The alternate path requires independent trusted receipt admission, complete live
catalog, local/live catalog generation parity, TLP:CLEAR and manifest membership,
and exact current HTTP 200 probe coverage. No new environment flags, dispatches,
retention expansion or production writers are introduced.
The CLI/publisher does not supply a receipt: the protected ledger adapter and
authority remain unimplemented. Never self-admit a digest or synthesize history.
Before merge: run the existing and new focused tests, full release regression,
verify authenticated ledger lineage, zero-overage and cross-runtime writer exclusion.
Before deployment: require customer body delivery, exact generation parity, two
consecutive fresh publications and paid/free acceptance. No merge or activation
on the basis of this candidate alone.
