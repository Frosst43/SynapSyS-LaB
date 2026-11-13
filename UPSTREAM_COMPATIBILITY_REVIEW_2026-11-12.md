# Auditoría de compatibilidad SynapSyS -> SynapSyS-LaB

**Fecha de lectura:** 2026-11-12  
**Referencia oficial decidida por el operador:** `Frosst43/SynapSyS` / `develop`  
**Commit de `develop` observado:** `b17b4cb6eef7a77c75051df4cf56fe9e2559758d` (2026-10-29)  
**Alcance:** lectura de GitHub, análisis de contratos y propuesta de adaptación **solo en Lab**. No hay acceso al host ni certificación de ejecución nativa.

## Descubrimiento principal

El repositorio upstream tiene una separación muy marcada entre la rama `develop`, los checkpoints en revisión y el antiguo `main`:

- `develop` **no ha cambiado** desde la anterior adaptación de Lab de 2026-10-31.
- `main` muestra cambios de documentación del 2 de noviembre, sin incluir el árbol de desarrollo de `develop`. Su SHA observado fue `33670ffe36e1d79c66ba657850a0440e9eb372bc`.
- El inventario de PR abiertas consultado el 12 de noviembre devolvió 76. Su presencia **no** constituye aceptación de cambios. Ejemplo: la PR upstream #82 (`codex/panelcsv-workbench-checkpoint-20261111` -> `feature/pr80-private-repair-candidate-20261105`) seguía en borrador, con actividad el 12 de noviembre.
- El árbol de `develop` contenía 1.524 archivos Git; se consultaron las áreas `core`, `integration`, `schemas`, `scripts`, `docs`, `domains` y las pruebas de incidentes/HyperIAs.

El registro oficial `schemas/contract_registry_v1.json` está vinculado a un SHA de commit y a un **digest canónico autodeclarado**:

| Campo | Valor observado |
| --- | --- |
| Contrato | `synapsys.contract_registry.v1` |
| Blob Git del registro | `0408d638d5770c6edaf481d47f6614319787d8d7` |
| `registry_sha256` | `2767c528a93de7c82054689d565b4f3c376a0e16991cac23ff45de5813b37862` |
| Entradas | 110 |
| Activas | 105 |
| De compatibilidad | 5 |

Importante: el hash de Git del blob y el `registry_sha256` canónico **son identidades distintas**. El catálogo registra SHA-256 de los **bytes de cada esquema**, no sus hashes de Git. El lector nunca debe confundirlos ni confundir una coincidencia de SHA-256 con la identidad del productor.

La fuente `core/contract_registry.py` usa `json.dumps(sort_keys=True, separators=(",",":"), ensure_ascii=False, allow_nan=False)` antes de aplicar SHA-256 al registro sin el campo `registry_sha256`. Incluye la excepción histórica exacta `schemas/agent_response_schema.json` con identificador `.../runtime_result.v1.json`. Este alias se reconoce sin generalizarlo a otros.

## Arquitectura de adaptación por capas

1. **Inventario (nueva entrega Lab):** `upstream_registry.py` inspecciona bytes suministrados sin acceder a archivos, GitHub, red o servicios. Mantiene 11 esquemas de interés anclados por identidad, status y hash contra la revisión oficial. Rechaza contenido malformado, duplicados, modificaciones de tamaño y estructuras fuera de rango. Devuelve únicamente metadatos y diagnósticos cerrados, siempre `UNVERIFIED`.
2. **Procedencia y recolección (pendiente):** asociar el inventario con una fuente registrada autenticada, identidad de raíz y commit verificado; no permitir lecturas HTTP por ruta arbitraria, ni confundir hash autodeclarado con autenticación. Reutilizar `SafeIngestion`, sus cuotas y `ObserverTransaction`.
3. **Incidentes (candidato previo):** recibos v1/v2 disponibles en el adaptador de la PR de Lab #2 e ingesta cerrada/Observer en PR #3. **Pendiente** ejecutar suites y revisar reconciliación de ausencias.
4. **Engineer / HyperIAs:** observar sin ejecutar `hyperia_dispatch.v1`, `artifact_manifest.v1`, `execution_evidence.v1`, `hyperia_result.v1`, `hyperia_governed_run_receipt.v1` y `hyperia_provenance.v1`. Rechazar resultados positivos si falta autoridad, trazabilidad, evidencia completa o aceptación formal.
5. **QA / Seguridad:** incorporar `qa_hyperia_review.v1`, `security_hyperia_review.v1` y los gates de liberación; diferenciar hallazgo, recomendación, bloqueo, ejecución de prueba y cualificación.
6. **Workbench y continuidad:** contrastar los contratos reales de `develop` con las PR de continuación y de entrega, pero sin considerar las funciones de ramas no integradas como operativas. Vincular múltiples proyectos y HyperIAs por identidad, no por tecnología.
7. **Panel/UI y monitoreo:** después de cerrar procedencia, permisos, idempotencia, reconciliación y verificación, presentar datos por fuente/proyecto/ejecución/componente con fecha y grado de fiabilidad. No activar ejecución automática ni reparar SynapSyS desde Lab.

## Cambios implementados ahora únicamente en Lab

- `src/synapsys_lab/upstream_registry.py` — parser puro de catálogo con límite de 256 KiB, JSON estricto reutilizado, esquema exterior cerrado, comprobación de hash canónico, detección de deriva de baseline y 11 huellas de esquemas esenciales.
- `tests/test_upstream_registry.py` — 14 pruebas sintéticas propuestas contra datos fabricados, incluidos alias histórico, duplicados, corrupción, fuente no permitida, privacidad, cambio de esquema y exceso de cuota.
- `ARTIFACTS.json` — inventario actualizado con ambos archivos.
- Este informe es un corte de referencia, no una copia firmada de todos los esquemas de SynapSyS.

**La existencia del código y de las pruebas no significa que se hayan ejecutado.** El módulo no lee GitHub por sí solo, no reconoce a SynapSyS como fuente auténtica, no importa código de la factoría ni valida el contenido de los 110 esquemas. Su alcance es `REGISTRY_OUTER_STRUCTURE_AND_SELF_HASH_ONLY` y su evidencia es siempre `UNVERIFIED`.

## Validación pendiente

En checkout aislado del candidato Lab, sin instalación en el sistema ni lectura de rutas privadas de SynapSyS:

```bash
cd development/classic-branding
PYTHONPATH=src python3 -m unittest tests.test_upstream_registry -v
PYTHONPATH=src python3 -m unittest discover -s tests -t . -p 'test_incident*.py' -v
PYTHONPATH=src python3 -m unittest discover -s tests -t . -p 'test_*.py' -v
```

Después corresponde registrar resultados, commit exacto, inventario de recursos, dependencias y restricciones del entorno. No propagar estado `PASS` si una prueba no se ejecutó, se omitió o requiere cualificación nativa.

## Frontera inalterable

**SynapSyS es solo lectura para este proyecto.** Ninguna rama, PR, commit, control de runtime, servicio, máquina o evidencia privada de `Frosst43/SynapSyS` se modifica. El avance de Lab se hace en su propio repositorio y en PRs independientes; no fusionar ni publicar sin verificaciones y aceptación.
