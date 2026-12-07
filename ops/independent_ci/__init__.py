"""Independent CI certification (Actions exit): run the repository's own gate definitions without GitHub Actions.

What it is. A host-run, fail-closed certifier. It routes a change with the existing ``ops/ci/route_gates.py`` and
``config/ci_gates.json`` (taken from the TARGET BASELINE, so a candidate cannot weaken its own gating), reads each required gate's
workflow definition from the CANDIDATE commit's git objects, executes every ``run:`` block verbatim in a clean exact-commit
checkout with a scrubbed environment and no secrets, aggregates with the existing ``ops/ci/ci_result.evaluate`` and emits an
Ed25519-signed attestation bound to: candidate commit and tree, target baseline commit, routing config hash, gate definition hashes,
dependency inventory, per-step output hashes and artifact hashes.

What it is not. It never contacts GitHub, never posts or simulates a status check, never merges, never holds credentials and never
publishes. An attestation is evidence for a human or a protected admission authority; it is not a GitHub check.
"""
__version__ = "1.0.0"
