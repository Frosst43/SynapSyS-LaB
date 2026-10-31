# Decisions

- This product owns an independent Git repository and all of its definition,
  planning, staging, evidence, release and memory state.
- It must not store product source or private product state in the SynapSyS
  factory repository.
- Its installed runtime must not depend on SynapSyS being present.
- Version 0.0 is Linux-local, loopback-only and offline, without external
  communication, command execution or GPU capabilities.
- Private state and audit history must survive valid updates. Invalid,
  conflicting or stale migrations must fail before changing durable state.
- Private staging is not a release. Publication requires independent
  verification and explicit operator approval.
- The distributable Linux artifact is a product-owned wheel with no runtime
  dependencies. Source build tooling belongs to the controlled build process,
  not to the installed application.
- Immutable browser assets are installed inside the Python package so the
  wheel is location-independent; the source and packaged copies must remain
  byte-identical and hash-verified.
- Unsupported private schema versions fail closed rather than being reported
  as healthy.


### 2026-09-13T13:18:50.788838+00:00 — prioridad actual aclarada por Alex

Alex aclara la prioridad del producto: SynapSyS-Lab debe servir principalmente para comprobar el estado y los problemas del propio SynapSyS; observar sus trabajos es complementario. En el móvil se usa SynapSyS-Lab, no se instala ni ejecuta SynapSyS. La factoría permanece en el PC y el cliente móvil de Lab consulta ambos niveles mediante un acceso protegido por diseñar y verificar. No se interpreta «controlar» como permiso para reparar, ejecutar comandos arbitrarios o alterar SynapSyS automáticamente. El antiguo plan centrado en trabajos se detuvo:3órdenes materializadas,250archivos duraderos preservados; cuarta llamada cancelada, proceso terminado143 sin aceptar propuesta parcial. Reutilizar acceso/lectura segura/histórico tras revisión; definir el diagnóstico de la factoría antes de un plan nuevo mediante SynapSyS. No reanudar automáticamente el grafo antiguo. Los dos fallos de autenticación del checkpoint2 siguen pendientes; tercera etapa solo materializada, sin pruebas ejecutadas. Sin VM, agentes, publicación ni edición manual de código de producto. GPTweb conserva revisión externa pre-Beta pendiente y OS lo prueba Alex en otra conversación.


### 2026-09-13T13:20:51.018220+00:00 — dirección principal confirmada por Alex

Alex confirma que la idea original y dirección vigente de SynapSyS-Lab es comprobar primero el funcionamiento y los problemas del propio SynapSyS. La observación de sus trabajos es complementaria. En el móvil se utiliza Lab para consultar ambos niveles; SynapSyS permanece en el PC. Esta aclaración prevalece sobre la prioridad de ejecuciones/evaluaciones que concretaba la hoja de ruta anterior. Consolidar este núcleo y añadir nuevas funciones gradualmente cuando Alex las pida; las ideas de versiones anteriores no son obligaciones automáticas de la entrega actual. La forma técnica y fecha de entrega del cliente móvil siguen por concretar. No equivale a aceptación del producto terminado ni autoriza reparación automática o ejecución arbitraria. El grafo anterior permanece detenido y sus tres órdenes conservadas; corresponde revisar la definición y replanificar mediante SynapSyS aprovechando lo válido.


### 2026-09-13T13:37:21.554291+00:00 — resumen derivado de comprobaciones

Alex confirma que Lab debe construir su resumen de salud a partir de las pruebas/verificaciones que ya aporta SynapSyS, sin necesitar una señal global nueva ni duplicar esas pruebas. Nueva definición técnica preparada y enviada al Engineer Direct real de la pre-Beta063a3098:20criterios LABC01–LABC20, resultados de factoría prioritarios y trabajos separados. Base privada9533f8c994e942e7a3aaf9cc8d68538b7a8429973fc15fe22bc183acd4336c7e conservada. Informe por revisión/alcance, controles fallidos/bloqueados/ausentes y evidencia vinculada; no convertir colección, datos antiguos o incompletos en PASS. Futuro móvil es cliente de Lab, sin activar acceso remoto en esta etapa. Sin nuevas pruebas de SynapSyS, VM, agentes, publicación ni edición manual de código de producto. GPTweb sigue con revisión externa.
