# SynapSyS-Lab: resultados para continuar en otra conversación

Las pruebas funcionales previstas en la VM han pasado para el candidato privado
con el emblema clásico, pero se ha confirmado una incidencia de gestión de
conexiones SQLite, **LAB-VM-01**, pendiente de corregir. No se ha publicado Lab
ni aprobado una versión final.

## Artefacto exacto

- Paquete: `synapsys_lab-0.0.0-py3-none-any.whl`.
- SHA-256: `adc57405125be1a56d50b84dfc762a24b6938bddf51fda61e974d669f124435d`.
- Copia local exacta: `development/classic-branding/dist/synapsys_lab-0.0.0-py3-none-any.whl` (ignorada por Git).
- Fuentes: `development/classic-branding`, conservadas en Git local desde `211fa8a`.
- Es el mismo paquete que contiene el USB de SynapSyS OS 0.1.1 entregado a Alex.
- SHA-256 de la ISO grabada y verificada leyendo el USB: `c0a42cb057d7a8cf5f757429a961cc75ffce9b445311482b8b715129b5babfbb`.

El staging original de `.synapsys` permanece intacto. Esta derivación cambia el
emblema en HTML/CSS y actualiza los hashes del bundle; no cambia el backend,
el JavaScript de la aplicación ni la tipografía normal de controles y textos.
No se modificó código de producto durante las pruebas descritas aquí.

## Entorno y resultados

VM QEMU/KVM con SynapSyS OS 0.1.1, Debian 13, Python 3.13.5,
Firefox ESR 140.15.0 y kernel `6.12.107-synapsys1-amd64`.
Se usó una copia incremental del disco ya instalado, sin reinstalar el OS.
La instalación del wheel se ejecutó sin red. Se compararon los 13 archivos del
paquete instalado con los del wheel y se verificó el bundle web sellado.

El proceso de Lab y Firefox se ejecutaron en un espacio de red con únicamente
loopback, sin ruta exterior. `/opt/synapsys` estuvo inaccesible para el proceso
de Lab. No había un checkout de las fuentes; su venv tampoco podía importar la
factoría. Se usó el usuario ficticio `labqa` y un registro privado de prueba.

| Comprobación | Resultado |
|---|---|
| Instalación offline y archivos del paquete íntegros | PASS |
| 19 pruebas de datos, seguridad de estado, host y API contra el paquete instalado | PASS |
| Interfaz web servida desde el wheel y abierta en Firefox ESR | PASS |
| Preflight y confirmación de `foundation-v1-to-v2` | PASS |
| Conservación exacta de los registros privados | PASS |
| Repetición sin nueva migración ni auditoría duplicada | PASS |
| Rechazo del salto de esquema inválido | PASS |
| Rechazo de una identidad de plan incorrecta sin modificar estado | PASS |
| Rechazo de un Host ajeno a loopback | PASS |
| Datos, migración y auditoría tras reiniciar Lab | PASS |
| Los mismos datos después de reiniciar la VM completa | PASS |
| Acceso normal desde Plasma con `synapsys-open lab` | PASS |

La migración cambia el marcador de esquema de la base a 2; los registros
privados se preservan exactamente, incluido su propio marcador de versión.
La captura del escritorio normal corresponde al usuario `tester`, con estado
separado e inicial; las capturas de la prueba aislada corresponden a `labqa`,
con una migración aplicada y un evento de auditoría.

También constan 34 pruebas Python y 7 pruebas web en las fuentes de este
candidato, y una instalación offline en Ubuntu 24.04/Python 3.12 sin montar
fuentes ni SynapSyS. Estas cantidades incluyen comprobaciones solapadas y no
se suman como si fueran todas pruebas distintas.

## Evidencias y límites

El informe estructurado es
[summary.json](development/classic-branding/docs/vm-validation/summary.json).
La carpeta [vm-validation](development/classic-branding/docs/vm-validation)
contiene informes, capturas de Firefox, pruebas de aislamiento, registros,
identificadores de arranque distintos antes y después del reinicio, el código
del verificador externo y un `SHA256SUMS` de las evidencias.

Se corrigieron errores del arnés externo: loopback inicialmente apagado,
una expectativa incorrecta sobre la versión de cada registro, la recreación
de servicios transitorios y la invocación del abridor desde una sesión gráfica.
Se conservan las notas y los registros iniciales. Ninguna de estas correcciones
alteró el paquete de Lab ensayado.

El resultado cubre la base funcional y las migraciones ficticias disponibles;
no afirma que cualquier función futura o cualquier hardware esté validado.
No se ha comprobado Lab en el portátil físico en esta sesión.

## Incidencia confirmada: LAB-VM-01

Prioridad de revisión: media. Las operaciones `initialize`, `snapshot` y
`preflight_update` de `src/synapsys_lab/state.py` usan `with self._connect(...)`
sin cerrar explícitamente la conexión. `_connect` tampoco la cierra si falla
la validación del esquema antes de retornarla.

Los 19 tests finalizan en OK, pero Python 3.13 registra avisos `ResourceWarning`
sobre bases de datos sin cerrar. Una reproducción aparte, en un contenedor
sin red y con el wheel exacto extraído, confirma: 0 descriptores de base de
datos al comenzar; 20 después de 20 llamadas a `status_payload` con el GC
pausado; 0 tras la recolección explícita. Se observan 20 avisos. Pausar el GC
hace determinista la comprobación; no demuestra una fuga indefinida con la
configuración normal. Sí demuestra que el cierre depende de la recolección
en lugar de ocurrir al terminar la operación. No se observó pérdida de datos.

Reproducción y métricas: `docs/vm-validation/harness/sqlite-resource-probe.py`
y `docs/vm-validation/sqlite-resource-probe.json`, dentro de la derivación.
El contexto de una conexión SQLite gestiona commit/rollback, pero no su cierre;
esto está documentado por [Python 3.13](https://docs.python.org/3.13/library/sqlite3.html#how-to-use-the-connection-context-manager).

Corrección propuesta para la conversación de Lab: asegurar `close()` en todos
los caminos, conservando la transacción y el rollback actuales; por ejemplo,
un contexto de cierre explícito, además del contexto transaccional. Cerrar
también la conexión si `_connect` falla al configurarla o validar el esquema.
Añadir una prueba de liberación de recursos y revisar los fixtures que abren
sus propias conexiones. Repetir las pruebas con Python 3.13 y con el wheel
corregido. **No se ha aplicado esta corrección ni cambiado el wheel del USB.**

## Para la conversación que continúa Lab

La siguiente tarea concreta es corregir LAB-VM-01 y repetir las comprobaciones
con el artefacto resultante. Puede usar estas evidencias y este wheel como
reproducción del estado anterior. Lab
sigue siendo privado y pendiente de revisión humana antes de publicar.

El informe formal H-03 v2 anterior corresponde al wheel con SHA-256
`1165595c77e6643ab244d673f98874eb8067a1f7dff63d4e1b1f1f79f4edf96c`.
No debe reutilizarse como si certificara el hash nuevo. Esta sesión aporta una
validación funcional y de aislamiento en VM; no ha emitido un nuevo informe
formal H-03 v2 dentro del flujo gobernado de la factoría. Al promover el
candidato visual, debe registrarse en ese flujo y generar la evidencia formal
correspondiente al artefacto que finalmente se vaya a publicar.
