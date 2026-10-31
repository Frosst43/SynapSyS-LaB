# Continuidad de SynapSyS-Lab

## Base preservada y candidato incorporado

La rama `dev/health-first-continuation` parte del commit histórico
`121a1ea6d31912f319bb859d9c65bca4ef72bcdf`. La rama `main` no se modifica.

La fuente de esta rama corresponde al árbol `current` del run privado:

- Run: `orchestration-7fd92200402fe9d35810e13f4e63fec986c74f2f8f297e08ee74e25eb40928eb`
- Snapshot: `hyperia-project-snapshot-699c4a67ad239ae6b75c4f46a79a8a6fd233e172b6f14b10ff0b9b65d968b68a`
- Evidencia histórica: 146 pruebas recogidas y aprobadas, sin fallos ni omisiones; empaquetado, instalación y arranque aislados aprobados.

Esta evidencia es histórica. El candidato sigue siendo privado, versión `0.0.0`, sin aceptación humana final, sin publicación y sin autorización de producción. El registro de verificación declara `VERIFICATION_EVIDENCE_ONLY` y `publish_allowed: false`.

## Arquitectura de la base de desarrollo

El paquete Python mantiene un servidor local de bucle (`127.0.0.1`), una interfaz web incluida en el paquete y estado mutable fuera del árbol versionado, en la ubicación XDG privada. No tiene dependencias de ejecución declaradas.

La rama incorpora los módulos del candidato para JSON acotado, lectura de informes de fábrica, autenticación local, estado del observador, preparación de recuperación y lectura segura de fuentes:

- `bounded_json.py`
- `factory_checks.py`
- `local_auth.py`
- `observer_state.py`
- `private_recovery.py`
- `safe_ingestion.py`

También incorpora sus pruebas, políticas del candidato, recursos web y los cambios en `__main__.py`, `host.py` y `state.py`. El estado privado, sesiones, bases SQLite, secretos, copias de seguridad y la carpeta `.synapsys` no forman parte del commit.

## Validación

La suite de la fuente se ejecuta con:

```text
python3 -m unittest discover -s tests -t . -v
```

Debe ejecutarse solo en una fase autorizada, desde `development/classic-branding`, con `XDG_DATA_HOME` en un directorio temporal privado. No instalar el paquete ni iniciar el comando `serve` como parte de una comprobación rutinaria.

El resultado histórico no sustituye un resultado actual. La validación actual se ejecutó sobre una copia temporal exacta del snapshot, con `HOME`, `XDG_DATA_HOME` y temporales aislados. El descubrimiento necesita `-t .` porque cuatro módulos usan importaciones relativas dentro del paquete `tests`. El resultado fue `OK`: 146 pruebas ejecutadas, sin fallos ni errores, en 12,135 s. La copia temporal evitó que las 30 evidencias VM recuperadas del árbol histórico, que no pertenecen al manifiesto exacto del candidato, alterasen `test_manifest`. No se modificaron pruebas, manifiestos ni evidencias para obtener este resultado.

## Siguiente trabajo

El siguiente bloque previsto es el vínculo persistente de evidencias e historial: conservar identidad de origen/directorio, aplicar cuotas entre ciclos y hacer que ausencia, cambio o conflicto invaliden el vínculo sin borrar el historial previo. Después quedan adaptadores y agregación, servicios/API/panel y la entrega V0.1.

La memoria histórica remite a `NEXT_EVIDENCE_BINDING_REVIEW.md`. Ese archivo **no está presente en la copia local recuperada ni dentro de `.synapsys`**, por lo que no se han inventado sus requisitos detallados. Antes de implementar este bloque hay que recuperar o proporcionar ese documento, y convertir sus requisitos en criterios revisables. Hasta entonces la rama sirve para inspección y preparación, no para iniciar esa funcionalidad.

## Límites de producción

No promover esta rama a `main`, no publicar, no instalar sobre una instancia habitual y no tratar las verificaciones históricas como aceptación de producción sin una revisión humana explícita.
