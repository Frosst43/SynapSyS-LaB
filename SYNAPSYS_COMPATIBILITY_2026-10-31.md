# Compatibilidad de Lab con SynapSyS actual — 2026-10-31

**Estado:** primera adaptación de solo lectura, sin despliegue ni integración de runtime  
**Límite de autoridad:** el repositorio `Frosst43/SynapSyS` es referencia estrictamente de lectura. Todos los cambios de esta entrega pertenecen únicamente a `Frosst43/SynapSyS-LaB`.

## Rama de referencia seleccionada por el operador — 2026-10-31

**Autoridad de compatibilidad:** `Frosst43/SynapSyS`, rama `develop`.
**Identidad verificada en el momento de la selección:** `b17b4cb6eef7a77c75051df4cf56fe9e2559758d` (2026-10-29).

Reglas de mantenimiento para SynapSyS-LaB:

- Leer los contratos y componentes de `develop` como referencia elegida. Antes de cada adaptación, consultar su SHA actual y documentar el SHA/identidad de las fuentes efectivamente revisadas; no asumir que este SHA sigue siendo el último.
- `main` de SynapSyS está desactualizada y no es base de compatibilidad.
- Las ramas `feature/*`, `review/*`, `candidate/*` y similares solo aportan contexto comparativo y **no autorizan** que Lab incorpore contratos todavía ausentes de `develop`. Registrar las diferencias cuando sean relevantes.
- No modificar `Frosst43/SynapSyS` desde este proyecto. Ningún commit, rama, PR, merge, cambio de archivo, servicio ni ejecución sobre su instalación.
- Mantener Lab independiente: contratos versionados, adaptadores genéricos, soporte para nuevas HyperIAs y proyectos de cualquier tecnología.
- No confundir la rama elegida con una certificación de salud, versión Beta aprobada o aceptación de funcionalidades. Las pruebas y el vínculo con evidencia vigente siguen siendo necesarios.

## Referencias de SynapSyS examinadas

| Fuente | Rama consultada | Commit observado |
| --- | --- | --- |
| Base de trabajo estable | `develop` | `b17b4cb6eef7a77c75051df4cf56fe9e2559758d` |
| Desarrollo D2 del día (contexto no autoritativo) | `feature/d2-stage-boundary-20261031` | `5a00488e4b4273fe1da8d2a048421408422c67d4` |
| `core/incident_store.py` | ambas | blob `8fbd76be7d0a0105404991cc28dab5a9980eaa22` |
| `core/incident_v2_contract.py` | ambas | blob `95244f779d770ca5e0ff32d9bdceb51774fc62c3` |
| `docs/project_memory/living/current_status.v1.json` | ambas | blob `9c27321951002665b6dc9550c35f3d52d043ab26` |

Las fuentes de los recibos son idénticas entre esas dos ramas en el momento de la revisión. **El `main` de SynapSyS permanece más antiguo** y no es autoridad suficiente para esta adaptación. La documentación de memoria viva lleva fecha interna `2026-09-15`; su existencia no demuestra la salud del 31 de octubre.

## Cambio inicial realizado en Lab

`src/synapsys_lab/incident_receipts.py` aporta `project_incident_receipt(filename, raw, source_id=...)`, un adaptador puro para los recibos privados:

- `synapsys.incident_receipt.v1`: conserva el formato histórico sin convertirlo en v2.
- `synapsys.incident_receipt.v2`: reconoce taxonomías ampliadas y la correlación `execution_id`, `operation_id`, `parent_incident_id`.
- Comprueba límite de 256 KiB, JSON estricto, campos exteriores, nombre `incident-<32 hex>.json`, fechas y retención de 30 días.
- Compara el hash canónico declarado con los bytes normalizados del documento usando los prefijos distintos `synapsys-incident-receipt-v1\0` o `synapsys-incident-receipt-v2\0`.
- Devuelve únicamente datos acotados, componentes/etapas con etiquetas seguras, clasificación, correlación y diagnósticos cerrados; **no** devuelve trazas, mensajes, variables locales, fuentes, rutas, texto ni contenido de evidencia.
- Mantiene `evidence_status=UNVERIFIED` y `validation_scope=OUTER_HEADER_AND_DIGEST_ONLY` incluso cuando coincide el hash. La validación estructural *completa* del contrato, autenticidad de origen, vigencia y salud global requieren otras pruebas; el hash autodeclarado no es una firma.
- No abre archivos, consulta SynapSyS, migra bases, escribe estado, ejecuta procesos ni añade rutas HTTP.

Se añaden pruebas sintéticas `tests/test_incident_receipts.py` y ambos archivos al `ARTIFACTS.json`. Las pruebas escritas **no** son evidencia de ejecución.

## Diferencias detectadas y prioridades de integración

1. **Incidentes:** la rama de Lab `dev/lab-incident-ingestion-20261031` añade la familia cerrada y el consumidor transaccional de metadatos privados en Observer. Siguen pendientes la ejecución de sus pruebas, el vínculo verificable de procedencia/vigencia, la reconciliación y la revisión de seguridad. El parser no debe ser llamado desde HTTP con un `path` arbitrario.
2. **Estado de la factoría:** `docs/project_memory/living/current_status.v1.json` es una memoria declarativa histórica, no un gate ejecutado hoy. El futuro adaptador debe etiquetar fecha, rama, alcance y evidencias asociadas; nunca usar `repair_program.progress_percent` como salud global.
3. **Gates de SynapSyS:** `scripts/run_full_package_gate.py` emite el contrato `synapsys.full_package_gate.v1` por stdout después de varias comprobaciones. Lab no debe ejecutarlo ni considerar un JSON aislado como resultado autenticado de la factoría; la lectura necesita procedencia y una fuente autorizada con persistencia de evidencia.
4. **Recibos W1 / Node:** el éxito de `node --version` usa un registro de diario y un exportador privado independientes. Su estado `SUCCESS_EVIDENCE_CAPTURED_NOT_NATIVE_QUALIFICATION` no demuestra preparación React ni aceptación del producto.
5. **Multidominio:** Lab debe tratar Python, Web, Android/Flutter y siguientes HyperIAs mediante identidades genéricas de ejecución y adaptadores versionados, no con un panel especializado en React.
6. **Control y reparación:** se conservan fuera del bloque actual; solo observación de lectura y auditoría.

## Orden propuesto de continuidad

1. Ejecutar la prueba del adaptador, `tests/test_manifest.py` y la suite completa **sobre copia temporal aislada de Lab**, registrando hashes y resultados actuales. Sin instalar ni iniciar `serve`.
2. Revisar el contrato reconstruido `EVIDENCE_BINDING_RECONSTRUCTED_2026-10-31.md`; decidir un perfil cerrado para la lectura de recibos privados y qué campos pueden persistirse.
3. Integrar el consumidor con el Observer y el sistema existente de cuotas/cursores; comprobar rotación, ausencia, conflictos, replay, revocación y rollback, sin comprometer la privacidad.
4. Incorporar otras familias de diagnóstico (salud/gates, resultados de trabajos, HyperIAs) con el mismo protocolo de evidencia. La API/panel y el cliente móvil se desarrollarán solo después de la separación de seguridad.

**Fuera de alcance de este bloque:** crear/modificar commits o ramas en SynapSyS, ejecutar su código, leer los secretos operativos, recolectar recibos privados del host, cambiar su AppArmor/systemd/servicios, añadir rutas remotas o publicar Lab.
