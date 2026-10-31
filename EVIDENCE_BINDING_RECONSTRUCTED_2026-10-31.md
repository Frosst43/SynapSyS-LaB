# SynapSyS-LaB — revisión reconstruida del vínculo de evidencias

**Fecha:** 2026-10-31  
**Estado:** PROPUESTA PARA REVISIÓN; no es una orden de implementación aprobada  
**Base GitHub:** `6156332527b310fc3e94560febf3f00428134d20` (`main` previo a esta rama)  
**Fuente del candidato:** commit local original `49205861daf06ef4c84b15ce7b3f605adafb58a5`  
**Histórico:** checkpoint `CONTINUIDAD_LAB.md`, memoria `.synapsys/memory/DECISIONS.md` y auditoría del 2026-10-15.

## Alcance y procedencia

El dossier histórico mencionaba `NEXT_EVIDENCE_BINDING_REVIEW.md`, pero **ese documento original no está disponible** en la copia publicada ni se recuperó de los informes de continuidad consultados. Este archivo NO se presenta como el original: reconstruye requisitos verificables a partir de decisiones conservadas y propone los detalles que deben revisarse antes de programar.

SynapSyS-LaB debe diagnosticar **primero la salud de la factoría SynapSyS**, reutilizando los controles que esta ya ejecuta. La observación de trabajos es secundaria. Los nombres y hashes declarados por una fuente no autentican al productor ni equivalen a un PASS. El móvil, los ejecutores externos, la automatización correctiva, las HyperIAs y el panel de diagnóstico completo quedan fuera de este bloque.

## 1. Contratos existentes que deben preservarse

- `factory_checks.parse_factory_report()` procesa bytes suministrados, sin abrir rutas ni ejecutar código, y devuelve `evidence_status=UNVERIFIED`. Soporta `factory-gates-result.json` y `factory-gates-failure.json` con once controles conocidos.
- La familia `factory_checks` de `safe_ingestion.py` admite únicamente esos dos reportes y once nombres de log cerrados; cada archivo llega como bytes completos y acotados, conservando `source_id`, ruta relativa, identidad y hash observado.
- `observer_state.py` permite transacciones, historial por revisión, cursores y auditoría. La inicialización del Observer requiere autorización explícita: no habilitar migraciones automáticas.
- La lectura de fuentes permanece descriptor-relativa, sin seguir enlaces simbólicos, sin cruzar dispositivos, con registros explícitos y cuotas de lectura compartidas. La fuente no se modifica.
- Ningún registro de contenido crudo, ruta privada o secreto debe filtrarse por HTTP, logs de aplicación ni UI.
- El servidor actual no expone una ruta de diagnóstico de factoría: **no crearla en esta entrega**.

## 2. Identidad y asociación propuestas

Cada asociación debe identificarse por **origen registrado**, no por nombre de ruta o por SHA aislado.

- **Identidad de fuente:** UUID `source_id`, `source_family=factory_checks`, identidad del directorio registrado (`device`/`inode`) y versión de su política. El alias es presentación, nunca autorización.
- **Ámbito de ejecución:** directorio padre relativo normalizado del reporte **dentro del mismo origen registrado**. No combinar logs de directorios hermanos, de otro origen o de registros anteriores aunque sus hashes coincidan.
- **Identidad de reporte:** ruta relativa exacta, hash SHA-256 de los bytes completos, metadatos coherentes de archivo, identidad de origen y revisión persistida de observación. El contenido se interpreta con el parser puro existente.
- **Vínculo por control:** etiqueta cerrada, nombre esperado del log, digest declarado por el reporte y digest medido sobre bytes completos suministrados por el ingestor. Los once nombres admitidos están fijados por la política del lector.
- Un digest coincidente demuestra **igualdad local de bytes observados**, no autoría, autenticación de productor, éxito global ni certificación externa.
- No inferir identidad de ejecución exclusivamente de `mtime`, un nombre de fichero o una coincidencia parcial de bytes.

La clave exacta de registro de vínculo, los índices SQLite y la retención se fijarán durante la revisión de diseño. La clave debe evitar colisiones entre orígenes y revisiones, y seguir funcionando tras reiniciar Lab.

## 3. Estados y semántica

Separar expresamente dos dimensiones:

1. **Estado de vinculación de bytes:** `PENDING`, `MATCHED_LOCAL_BYTES`, `MISSING`, `HASH_MISMATCH`, `SOURCE_CHANGED`, `CONFLICT` o `UNAVAILABLE`. Son nombres *propuestos*, no un esquema aprobado.
2. **Autoridad del productor:** `UNVERIFIED` en toda esta entrega. Ningún estado de vinculación la eleva.

Reglas mínimas:

- Una exploración incompleta, una cuota agotada o un ciclo interrumpido producen `PENDING`/`UNAVAILABLE`, **nunca** `MISSING` definitivo ni PASS.
- Solo después de una exploración coherente y completa del ámbito autorizado puede afirmarse ausencia observada. Una lectura rechazada por seguridad no es ausencia.
- Una ruta, un origen o un archivo que cambian de identidad invalidan el **vínculo vigente** y generan un evento nuevo; no sobrescriben ni borran revisiones anteriores.
- Hash declarado distinto del observado => discrepancia explícita. Dos candidatos incompatibles para la misma vinculación => conflicto explícito, sin selección arbitraria.
- Un reporte sustituido genera una nueva revisión con su propia asociación; sus resultados anteriores siguen consultables como históricos y no se reutilizan automáticamente.
- Las fallas, interrupciones, controles ausentes y un resultado de parser estructuralmente completo sin evidencia vinculada nunca se convierten en `PASS` verificado.
- Repetir idénticos datos sin cambios es idempotente. Un reinicio no debe duplicar auditoría ni promover `PENDING` a éxito.

## 4. Cuotas, ciclo y transacciones

- Conservar las cuotas existentes de `docs/ingestion-policy.json` (bytes, registros, ficheros, entradas, profundidad, ventana temporal). No crear un lector paralelo que las eluda.
- Los bytes de logs y reportes de ciclos diferentes pueden correlacionarse **solo a través de metadatos observados y persistidos de forma segura**, después de comprobar que siguen perteneciendo al mismo ámbito, sin asumir continuidad por un cursor.
- No guardar contenido crudo de logs como sustituto de la evidencia; conservar huellas, metadatos acotados, estado y razones explícitas.
- Crear/actualizar vínculo, revisión, cursores y auditoría en transacciones congruentes. Un error de consumo deja el estado anterior intacto.
- Las caducidades deben basarse en una regla explícita de observación/recencia, no en que el último fichero diga `PASS`. Definir umbral y semántica antes de implementarlo.
- Mantener lecturas de solo lectura y comprobaciones `no-follow` ya establecidas. No abrir rutas mencionadas en JSON, argumentos ni campos de informes.

## 5. Matriz de aceptación antes de implementación

| ID | Escenario | Resultado exigido |
| --- | --- | --- |
| EB-01 | Reporte y los once logs del mismo origen/directorio, hashes exactos | Vinculación local completa, autoridad `UNVERIFIED` |
| EB-02 | Igual hash en un origen diferente | Sin vinculación cruzada |
| EB-03 | Logs homónimos en directorio hermano | Sin vinculación cruzada |
| EB-04 | Falta un log tras recorrido completo | Ausencia diagnosticada, sin PASS |
| EB-05 | Falta un log pero el ciclo está pendiente por cuota | `PENDING`, no ausencia definitiva |
| EB-06 | Log cambiado manteniendo nombre/tamaño | Invalidación/diferencia por digest |
| EB-07 | Sustitución, rotación o cambio de identidad de raíz | Vínculo anterior no vigente; histórico conservado |
| EB-08 | Reporte cambiado tras vinculación | Nueva revisión; asociación antigua histórica |
| EB-09 | Dos reportes incompatibles para la misma asociación | Conflicto, sin elección implícita |
| EB-10 | Digest correcto pero reporte FAIL/INTERRUPTED o control no cero | Nunca PASS |
| EB-11 | JSON malformado, tamaños extremos, symlink o directorio prohibido | Rechazo acotado sin ejecutar ni seguir fuente |
| EB-12 | Reintento, cierre y reinicio entre ciclos | Idempotencia y recuperación de cursores/vínculos |
| EB-13 | Error durante escritura transaccional | Rollback completo, auditoría coherente |
| EB-14 | Acceso sin sesión/CSRF o desde origen no autorizado | Rechazo, sin exposición de rutas ni bytes |
| EB-15 | Producto empaquetado y ejecutado sin SynapSyS | Sin dependencias nuevas ni red exterior |

Para cada EB deben conservarse: fixtures sintéticos, resultado esperado, hash de candidato, salida del test y estado de ejecución. No transformar estas propuestas en la afirmación de que se han ejecutado.

## 6. Desglose mínimo sugerido

1. **EB-A — Revisión de diseño:** acordar estados, identidad de ejecución, criterio de exploración completa, límite de retención y política de invalidación. No modificar el producto.
2. **EB-B — Persistencia:** proponer implementación mínima dentro del Observer ya existente y pruebas focales de transacciones, revisión histórica e idempotencia.
3. **EB-C — Asociación segura:** conectar la salida del ingestor con el parser y el vínculo persistente, sin API ni UI, con pruebas de procedencia, conflicto y cuotas.
4. **EB-D — Verificación:** suite exacta completa en copia aislada y con `XDG_DATA_HOME` temporal privado; pruebas negativas, empaquetado offline, trazabilidad y revisión de diff. Promoción solo tras autorización explícita.

Archivos potencialmente afectados **después de EB-A**: `src/synapsys_lab/observer_state.py`, `src/synapsys_lab/safe_ingestion.py`, `src/synapsys_lab/factory_checks.py` solo si se demuestra necesario, sus pruebas de regresión, `docs/*-policy.json` y `ARTIFACTS.json`. No tocar `main`, SynapSyS, instalaciones habituales, OS, herramientas externas ni configuración del usuario en este bloque.

## 7. Incidencia independiente de higiene del checkout

La publicación de GitHub conserva 30 documentos antiguos dentro de `development/classic-branding/docs/vm-validation/`, pero `ARTIFACTS.json` declara exclusivamente el producto. La prueba `test_manifest` del checkout sin aislar contabiliza los recibos históricos como si fueran artefactos del candidato. La corrección acotada de esta rama separa el conjunto histórico (cerrado por los nombres de `SHA256SUMS`) del manifiesto de producto, sin eliminarlos ni incluirlos artificialmente en un wheel. **La presencia de SHA256SUMS no convierte esos recibos en evidencia actual.**

## 8. Bloqueos y criterios de salida

- Falta la revisión original `NEXT_EVIDENCE_BINDING_REVIEW.md`; este texto es un sustituto **propuesto**, pendiente de aprobación.
- No se ha ejecutado aquí la suite Python/JS ni se ha generado wheel. Las cifras históricas 146/146 y la evidencia VM pertenecen a otros snapshots.
- Antes de conectar servicios/panel hay que cerrar EB-A–EB-D y verificar la compatibilidad de los esquemas existentes.
- El objetivo de largo plazo sigue siendo una arquitectura extensible a cualquier proyecto y futuras HyperIAs, sin privilegiar un lenguaje o framework ni habilitar ejecución arbitraria desde las evidencias.
