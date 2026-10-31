# Historical VM evidence

The external archive `VM_HISTORICAL_EVIDENCE_EXACT.tar.gz` preserves the historical `docs/vm-validation` evidence set.

- Archive SHA-256: `47509c16a206dd8a93a0d530cc82550a6c0aee6ba6e6af562844bdd9363afd80`
- Associated historical wheel: `synapsys_lab-0.0.0-py3-none-any.whl`
- Associated historical wheel SHA-256: `adc57405125be1a56d50b84dfc762a24b6938bddf51fda61e974d669f124435d`

The archive covers the historical VM installation, Firefox UI checks, restart and reboot checks, isolation reports, screenshots, harnesses, logs, original checksum manifest, and the LAB-VM-01 SQLite resource-lifetime finding. These materials are external historical validation evidence, not installed product code or runtime dependencies.

This archive does not verify the current candidate. Its reported outcomes and wheel association must not be reused as fresh Python, packaging, H-03 v2, or Web evidence for the post-repair snapshot. The current candidate requires its own identified offline package and fresh verification results.

Recovery depends on obtaining the external archive by the exact filename and SHA-256 above. Verify the compressed archive hash before inspecting or extracting it, then validate recovered members against its original `SHA256SUMS`. Recovery must occur outside the protected candidate staging snapshot. Preserve the archive and protected originals without alteration; do not recreate historical evidence from this document.

This document records identity and scope only. It does not assert that materialization, hashing, tests, packaging, or independent verification have been performed by this proposal.
