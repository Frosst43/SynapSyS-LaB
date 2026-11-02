# SynapSyS-LaB — ingesta cerrada de recibos de incidentes

**Fecha:** 2026-10-31  
**Estado:** CANDIDATO EN REVISIÓN — no instalado, no publicado, pruebas de integración no ejecutadas  
**Base:** rama `dev/lab-synapsys-incidents-20261031`  
**Repositorio SynapSyS:** referencia estrictamente de solo lectura; rama de compatibilidad elegida por el operador: `develop` (SHA revisado `b17b4cb6eef7a77c75051df4cf56fe9e2559758d`). Las ramas experimentales no definen el contrato oficial.

## Alcance de esta entrega

Este bloque conecta el parser de recibos `synapsys.incident_receipt.v1/v2` con las dos piezas **ya existentes** en Lab: el ingestor seguro y el Observer con revisiones inmutables. **No modifica la factoría SynapSyS**, sus servicios, su registro de incidentes ni sus rutas privadas.

### Lectura explícita

- Nueva familia `incident_receipts` en el registro autenticado de fuentes `SafeIngestion.register`. No hay autodetección de directorios ni acceso remoto nuevo.
- Selección cerrada por nombre ASCII `incident-[0-9a-f]{32}.json`, sin alternativa genérica ni archivos arbitrarios; archivos de hasta **256 KiB**, comprobados antes de leer.
- Se conservan permisos, identidad de raíz, no-follow, cuotas de bytes por ciclo/minuto, cuotas de ficheros/entradas/registros y cursores de lectura de `safe_ingestion.py`.
- El ingestor entrega bytes opacos de archivo completo como `SourceBytes`. Nunca ejecuta el contenido ni interpreta rutas del JSON.

### Persistencia de metadatos

- El callback confiable `consume_incident_receipts(transaction, records)` valida identidad, pertenencia a la familia, coherencia del archivo, tamaño, longitud y hash de los bytes **suministrados por el ingestor**.
- La identidad estable del informe se deriva de la pareja `source_id` y ruta relativa normalizada mediante SHA-256. Dos raíces distintas no se agrupan por el mismo nombre de incidente.
- Se registra en el almacén Observer ya existente bajo `kind=report`: origen, identidad de archivo, huella, proyección saneada, diagnósticos y alcance de interpretación. No se guarda el recibo completo ni los cuerpos de evidencia.
- Una lectura modificada produce una nueva revisión inmutable de la misma ubicación. El contenido histórico se conserva. La reproducción idéntica es idempotente y no rebobina revisiones.
- Si el parser encuentra corrupción, hash declarado discordante u otro diagnóstico, persiste un **estado no verificado con diagnósticos**, nunca `PASS`.
- Todos los cambios de informes, observaciones, cursores y auditoría se realizan en la **misma transacción Observer**; una excepción del consumidor revierte el conjunto.
- Los identificadores de localización se exponen únicamente como hashes, sin la ruta privada. El contrato del parser sigue declarando `OUTER_HEADER_AND_DIGEST_ONLY` y `UNVERIFIED`. Un hash autodeclarado no prueba quién lo creó.

### Seguridad y límites

Esta integración es únicamente una capacidad **interna de biblioteca**. No se crea ningún endpoint HTTP ni se activa un vigilante, un demonio, una tarea periódica o un acceso a la ubicación real del registro de SynapSyS. No se ha ejecutado código ni utilizado datos privados de SynapSyS.

La asociación de un recibo de incidente con un proyecto, una operación real, un control de fábrica o una alerta activa requiere todavía un **vínculo de procedencia y vigencia verificable**. La ausencia de un archivo no se interpreta aquí como corrección del fallo ni como cancelación de un incidente. No se implementa una reconciliación de borrados: los historiales quedan preservados y su vigencia se considera indeterminada hasta un protocolo explícito de recuento completo y caducidad.

Este desarrollo tampoco ejecuta los gates de SynapSyS ni certifica el estado de W1, D2, HyperIAs, React, Python, Flutter u otros proyectos. Los adaptadores futuros deberán compartir esta frontera y no depender de un framework.

## Validación necesaria

Las 12 pruebas sintéticas nuevas de `tests/test_incident_observer.py` cubren: registro de fuentes, persistencia de v1/v2, privacidad, reintento tras reinicio, cambio de archivo, recepción de datos corruptos, separación entre registros, nombres prohibidos, symlinks, exceso de 256 KiB, autenticación, rollback e inventario de política. Estas pruebas **están escritas pero no se consideran ejecutadas**.

Para verificar en copia aislada de un checkout autorizado y sin instalar Lab:

```bash
cd development/classic-branding
PYTHONPATH=src python3 -m unittest discover -s tests -t . -p 'test_incident*.py' -v
PYTHONPATH=src python3 -m unittest tests.test_factory_source tests.test_safe_ingestion tests.test_observer_state tests.test_manifest -v
```

Después corresponde la suite integral, las pruebas de paquete y una revisión independiente de seguridad. No atribuir a esta rama las 146 pruebas históricas de un snapshot distinto.

## Siguiente fase independiente

Revisar el contrato de `EVIDENCE_BINDING_RECONSTRUCTED_2026-10-31.md`, establecer autoridad de origen/instancia y reconciliación de vigencia, conectar resultados de salud de la factoría y consolidar un resumen por revisión **sin confundir ausencia de evidencia con éxito**. Los endpoints y la UI quedan para otra etapa después de verificar las fronteras de datos.
