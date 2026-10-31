> Actualización vigente: [checkpoint nocturno](OVERNIGHT_2026-09-13.md).
> Lo que sigue conserva el estado histórico previo a la incidencia LAB-VM-01
> y al contraste del inventario de septiembre 13; no sustituye ese checkpoint.

# Current state — SynapSyS-Lab

- Project ID: `project-42c81c44448d45848e8bd088a7d269b2`
- Repository: independent local Git repository.
- Product Definition: confirmed.
- Engineer plan: approved.
- Implementation: `6/6` work orders assembled; a repaired review candidate is
  complete in separate private staging.
- Governed lifecycle status: `AWAITING_STAGED_PRODUCT_VERIFICATION` for the
  unchanged original run.
- Review candidate status: `READY_FOR_HUMAN_REVIEW`.
- Published: no.
- Original staging: `.synapsys/builds/orchestration-288cea750a47f9c352f971098b871af3a27b0df628fbf7f9075159b961652d4a/current`.
- Review candidate: `.synapsys/builds/orchestration-b06b6944b783836e486eb583ca50a6f79934cb523b90e308f74b66c194a25843/current`.
- Candidate snapshot:
  `hyperia-project-snapshot-a7d80ddc8015b2f5ade0054f09a3fed34043c2092206e2f6c3a5d520747379f4`.
- Candidate verification: 34 Python tests plus 2 subtests, 7 JavaScript
  tests, governed networkless verification, clean offline wheel build and
  install, isolated launch and real Firefox 154 acceptance all passed.
- Candidate wheel SHA-256:
  `1165595c77e6643ab244d673f98874eb8067a1f7dff63d4e1b1f1f79f4edf96c`.
- Additional verification on 2026-09-12: corrected H-03 profile
  `python-wheel-linux-standalone.v2` **PASSED**, all 10 checks. New evidence is
  stored separately under the review run's `verification/standalone-v2/`;
  the old v1 evidence and staged source snapshot are preserved. The v2 wheel
  has the same SHA-256 as above. Canonical report digest:
  `7cbeef9b11028479c09701e24562e535388b5f0d9791289565235fbeaf216664`.
- Additional Linux portability evidence: the wheel was installed offline in
  a cloned SynapSyS OS VM (Debian 13, Python 3.13.5, custom 6.12.107 kernel),
  before installing SynapSyS and without shared source directories. Eleven
  installed-package/API/asset/private-storage checks passed. Firefox ESR
  rendered the interface; Brave, Chrome and Edge passed GUI rendering,
  refresh and reload checks. Synthetic migration/rejection/idempotence and
  private-record preservation checks passed; offline wheel reinstallation
  preserved the exact database digest.
- VM evidence lives in `../SynapSyS-OS/docs/reports/`, especially
  `lab-vm-isolated.json`, `lab-vm-migration.json`, `apps-brave.json`,
  `apps-chrome.json`, `apps-edge.json` and `lab-firefox-vm.png`.
- Reboot follow-up: `apps-after-reboot.json` passed after reboot and a fresh
  network-isolated installation of both app environments. Lab's synthetic
  private record and schema migration persisted; neither application is yet
  included in the previously validated OS ISO.
- Next action: human review of the exact private candidate and its evidence.
  No publication, commit or push has been performed.
