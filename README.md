# SynapSyS-Lab

Private development repository shared between the operator, GPT Web and Codex. SynapSyS-Lab is a separate product; this repository does not contain the SynapSyS factory.

**Compatibility source selected by the operator:** `Frosst43/SynapSyS` branch `develop`, read-only. Recheck and record the current upstream commit before each compatibility update. Other upstream branches are comparative only; never change SynapSyS from Lab.

## Start here

- [Current development baseline and continuation](CONTINUIDAD_LAB.md).
- [Reconstructed evidence-binding review — DRAFT, not the missing original](EVIDENCE_BINDING_RECONSTRUCTED_2026-10-31.md).
- [Compatibility with current SynapSyS (read-only contracts, v1/v2 incidents)](SYNAPSYS_COMPATIBILITY_2026-10-31.md).
- [Upstream `develop` registry and multidomain adaptation plan — 2026-11-12](UPSTREAM_COMPATIBILITY_REVIEW_2026-11-12.md).
- [PR #1–#4 joint audit — 2026-11-13 (28 pure tests PASS; full suite blocked)](AUDITORIA_PR1_PR4_2026-11-13.md).
- [Closed incident ingestion and persistent Observer revisions — draft](INCIDENT_INGESTION_SLICE_2026-10-31.md).
- [Reviewed technical project memory](.synapsys/memory/PUBLICATION_STATE.md).
- [Application documentation](development/classic-branding/README.md).
- [Historical VM handoff](HANDOFF_VM_2026-09-12.md).

Product source, configuration, bundled browser assets and tests retain their existing layout under `development/classic-branding/`. The current baseline is the local health-first development candidate, imported from original commit `49205861daf06ef4c84b15ce7b3f605adafb58a5`.

## Scope and status

The application is a local Python product with a bundled web interface and private SQLite state. Its intended priority is evidence-based reporting of SynapSyS health; work observation is complementary. Publishing source to this private repository is not a production release, product acceptance, or authorization to add tools or change the architecture.

Existing validation reports are historical evidence. No product tests, package installation or application startup were performed for this repository publication. Follow the qualified validation instructions in `CONTINUIDAD_LAB.md` when a later task requires testing.

## History and private state

The original local Git commits remain unchanged and were preserved in a verified local Git bundle before publication. GitHub uses a new publication history because this import used the authenticated GitHub connector, rather than Git transport. Original commit identities are recorded for provenance; the local branches were not reset or replaced.

The six reviewed historical Markdown memory documents are retained, together with a current publication-state note. The operational overnight journal, raw receipts, staging builds, repairs, backups, publication locks, runtime databases, sessions and installation secrets remain private and are excluded. Previously versioned VM reports, logs and screenshots remain as documentary validation evidence; they are not runtime logs.

Do not treat old statements that a candidate is verified as acceptance of a later source version. The evidence-binding review document mentioned in the continuation notes is missing from the recovered source; do not invent its requirements or start that feature without review.
