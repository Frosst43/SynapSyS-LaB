> Actualización vigente: [checkpoint nocturno](OVERNIGHT_2026-09-13.md).
> Lo que sigue conserva el estado histórico previo a la incidencia LAB-VM-01
> y al contraste del inventario de septiembre 13; no sustituye ese checkpoint.

# Known issues

No unresolved V0.0 product defect is known in the current private review
candidate. Publication remains blocked by human review, not by a technical
PASS claim.

Resolved in private candidate

1. Reused migration identifiers now require the exact stored plan identity;
   conflicting lineage is rejected without changing the database.
2. SQLite failures in update endpoints now return a controlled local JSON
   error and preserve state.
3. Symbolic links, hard-linked database files, unsafe SQLite sidecars,
   unowned storage and unsupported schemas are rejected before normal use.
4. A product-owned standalone release contract now yields a hash-bound wheel
   that builds, installs and starts without Internet or SynapSyS.
5. The first repaired candidate exposed a wheel-layout defect: external
   `data-files` were not discoverable after a clean target installation. The
   final candidate packages the closed web bundle inside `synapsys_lab/web`,
   verifies its hashes at startup and passes isolated launch.

The original governed staging and the failed intermediate evidence remain
preserved for comparison. None of these records authorizes publication.

2026-09-12 verification follow-up: the old v1 isolation PASS has now been
supplemented by a PASS from corrected H-03 profile v2 in a separate evidence
directory, with unchanged candidate snapshot and wheel content. The candidate
also passed an offline installation and source-independent launch in the
Debian 13 SynapSyS OS VM before SynapSyS was installed. Firefox ESR, Brave,
Chrome and Edge rendered the interface. This resolves the missing v2 and
second-Linux evidence; it does not publish or approve the private candidate,
nor establish compatibility with every Linux distribution or physical laptop.
