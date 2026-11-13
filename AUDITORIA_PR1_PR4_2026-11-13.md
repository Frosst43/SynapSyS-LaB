# Auditoría conjunta de PR #1–#4 — SynapSyS-LaB

**Fecha:** 2026-11-13 (Europa/Madrid)  
**Referencia upstream únicamente de lectura:** `Frosst43/SynapSyS@develop` — `b17b4cb6eef7a77c75051df4cf56fe9e2559758d`  
**Alcance de esta auditoría:** código de las cuatro PR encadenadas de Lab, pruebas puras exactas y comprobaciones de inventario. **Sin acceso al host SynapSyS** ni cambios en su repositorio.

## Dependencias y estado de propuestas

| PR | Rama origen | Rama destino | Estado |
| --- | --- | --- | --- |
| #1 | `dev/lab-evidence-baseline-20261031` | `main` | DRAFT, abierta |
| #2 | `dev/lab-synapsys-incidents-20261031` | `dev/lab-evidence-baseline-20261031` | DRAFT, abierta |
| #3 | `dev/lab-incident-ingestion-20261031` | `dev/lab-synapsys-incidents-20261031` | DRAFT, abierta |
| #4 | `dev/lab-upstream-registry-20261112` | `dev/lab-incident-ingestion-20261031` | DRAFT, abierta |

Ninguna PR se ha fusionado. El diff acumulado `main` → rama de PR #4 está limitado a 17 rutas de Lab (incluido el workflow QA de este ciclo). No se detectó código nuevo en SynapSyS por este trabajo.

## Evidencia **real** obtenida: pruebas puras

En entorno temporal `/mnt/data/lab-qa-isolated`, Python **3.13.5**, se materializaron y ejecutaron exclusivamente cinco archivos cuyos hashes de blob Git se verificaron contra la rama de PR #4:

| Archivo | SHA-1 de blob Git verificado |
| --- | --- |
| `src/synapsys_lab/bounded_json.py` | `8d883863f44da5b5f4d98827518aced2afa616c0` |
| `src/synapsys_lab/incident_receipts.py` | `8c0c4ba0d33a83144c5ddc37803c5d2a57403bbf` |
| `src/synapsys_lab/upstream_registry.py` | `953cc1f2151c3cff5c445e58dbdbf8dfe6ebf726` |
| `tests/test_incident_receipts.py` | `702405918614579ea6ba9cffb6157067eb4324d3` |
| `tests/test_upstream_registry.py` | `a5a31ff3ecec692377592797cf438dd467c94ed0` |

Comando ejecutado:

```bash
PYTHONPATH=src python3 -m unittest tests.test_incident_receipts tests.test_upstream_registry -v
```

**Resultado:** `Ran 28 tests ... OK`: **28 PASS, 0 FAIL, 0 ERROR**. El registro local generado `unittest_pure.log` tiene SHA-256 `5271eadda20b6c45299414b7a57a958712de5e5a031da95fbf42636800cdb21d`.

Adicionalmente, un generador **local, no incluido en el repo** con semilla `130711` sometió ambos analizadores a 1.500 mutaciones cada uno. Total: **3.000 documentos adversariales**, **0 excepciones inesperadas**. Esta prueba no sustituye fuzzing formal ni la validación de origen.

**Comprobación aislada adicional del consumidor de PR #3:** se reprodujo exactamente `src/synapsys_lab/incident_observer.py` (SHA-1 de blob Git `b6f9c87f43af87b1b55f706571737c308d9e8859`). Se ejecutaron **11/11 pruebas locales PASS** con dobles deliberados para `SafeIngestion.SourceBytes`, resolución de ruta y almacenamiento. Cubren proyecciones v1/v2, redacción de campos brutos, entradas malformadas, límites y coherencia, digests, segregación por fuente y ausencia de escritura ante errores. **Estas 11 no son pruebas de integración con SQLite ni del ingestor real**, y no pertenecen a la suite versionada de Lab. Se presentan por separado de las 28 pruebas exactas de código y test.

Los componentes de estado, ingestor, autenticación, host, UI y packaging **no** se materializaron en ese entorno, por lo que estas cifras no califican su funcionamiento.

## Ejecución CI de la suite completa: BLOQUEADA

Se añadió `.github/workflows/lab-regression.yml` (permiso `contents: read`, checkout sin credenciales persistentes, almacenamiento efímero, sin instalación de paquetes ni acceso al host de SynapSyS). Se fijó la acción oficial `actions/checkout` de la versión v4 a su commit `11d5960a326750d5838078e36cf38b85af677262` verificado con el repositorio de la acción.

- `https://github.com/Frosst43/SynapSyS-LaB/actions/runs/43335611234`: workflow **failure**, job **failure** sin pasos iniciados.
- `https://github.com/Frosst43/SynapSyS-LaB/actions/runs/43336843971`: segundo intento, mismo resultado **sin pasos iniciados**.
- La descarga de logs del primer job devolvió `BlobNotFound`. La causa operacional específica (runner, cuenta, configuración, etc.) **no está verificada**; no atribuirla al código ni a un límite de facturación sin evidencia.

**Conclusión:** no existen resultados actuales de la suite completa Python, Node.js, navegador, empaquetado ni pruebas nativas. **No declarar PASS global.**

## Hallazgos y prioridades

| ID | Prioridad | Hallazgo y acción |
| --- | --- | --- |
| QA-01 | BLOQUEANTE | La suite completa no se ha ejecutado. Resolver disponibilidad de runner o ejecutar en copia aislada con identidad y logs antes de fusionar. |
| QA-02 | ALTA | Los recibos de SynapSyS declaran `TTL_30_DAYS`, pero la proyección de Lab se conserva en revisiones inmutables sin política específica de retención/minimización. Revisar privacidad, finalidad y caducidad **antes de activar ingestas reales**. |
| QA-03 | ALTA | El digest del registro o de los incidentes es autodeclarado: verifica coherencia, no autenticidad ni vigencia. Exigir vínculo de fuente/commit/ejecución, y mantener `UNVERIFIED` hasta prueba competente. |
| QA-04 | ALTA | Un archivo ausente, purgado o no visto no demuestra que el incidente esté solucionado. Diseñar reconciliación de ausencias con inventario completo, épocas, caducidad y resultados `UNKNOWN`. |
| QA-05 | MEDIA | Las etiquetas técnicas de `component`, `stage` y correlación están limitadas por patrón, pero proceden del recibo. Antes de exponerlas en UI/exportaciones, establecer una política explícita de minimización y censura de identificadores sensibles; formato ASCII no garantiza ausencia de secretos. |
| QA-06 | MEDIA | El adaptador `incident_observer` todavía no se ha probado junto con el Observer real, sus transacciones, autenticación y cursor en un mismo checkout. Mantenerlo como **candidato**, no capacidad operativa. |
| QA-07 | MEDIA | El documento `EVIDENCE_BINDING_RECONSTRUCTED_2026-10-31.md` es reconstrucción, no el requisito original; la implementación de vínculo probatorio necesita revisión de contrato, sin inventar aceptación. |

No se detectaron fallos en los 28 casos puros ejecutados. Los puntos QA-02 a QA-07 son **lagunas de diseño/validación o riesgos que no quedan resueltos por esas pruebas**, no explotaciones confirmadas. No se debe declarar ninguna vulnerabilidad ejecutable sin reproducirla.

## Siguiente corte de verificación requerido

En checkout íntegro de Lab y estado privado desechable, con red cerrada para la aplicación, ejecutar por separado:

```bash
cd development/classic-branding
PYTHONPATH=src PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s tests -t . -p 'test_*.py' -v
node --test web/tests/app.test.mjs web/tests/bundle.test.mjs
```

Después inspeccionar las pruebas del navegador, empaquetado y arranque en entorno autorizado; revisar fuente y destino de cada dato persistente, rollback, reinicio, alteración/replay, sobrescritura y limitación de recursos. Registrar SHA de commit, runtime, dependencias, resultados y límites. **No fusionar PR #1–#4, iniciar servicios, desplegar ni conectar el repositorio de SynapSyS mientras el estado global siga pendiente.**
