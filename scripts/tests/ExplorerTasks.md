# Comprobaciones de Explorer

Base aislada `d1c307eed9ce0fdae5201978b0369f781b109630`. No hay cambios en el proyecto de Xcode, las dependencias ni los workflows.

## Verificado en Linux

Se ejecutaron los siguientes scripts desde la raíz con Python 3 y libarchive disponible.

```sh
python3 scripts/ci/test_explorer_core_v090.py
python3 scripts/ci/test_explorer_core_v010.py
python3 scripts/ci/test_large_package_v01211.py
python3 scripts/ci/test_package_browser_v01210.py
python3 scripts/ci/test_explorer_tasks.py
```

Los cuatro primeros comprueban contratos de código. Las pruebas de paquetes siguen la extracción individual hasta su nueva implementación compartida en ExplorerArchiveManager. El último script genera RAR4, RAR5 y ZIP sintéticos en un directorio temporal. Verifica los RAR con libarchive y el ZIP de 64 MiB con zipfile. Simula una cancelación intermedia, una denegación del proveedor en el segundo movimiento y una colisión al restaurar. Los modelos de Python no ejecutan Swift ni iCloud. Se revisó la sintaxis Swift con tree-sitter. Falta la comprobación de tipos de Xcode.

## Pendiente en Xcode e iPhone

Usar un entorno local de prueba sin datos personales. Añadir `scripts/tests/ExplorerTasksTests.swift` a un destino XCTest de iOS local que importe `SolidSecViewer`. Para la app de prueba activar `ENABLE_TESTABILITY = YES` y añadir `DEBUG` a `SWIFT_ACTIVE_COMPILATION_CONDITIONS`. El destino de la app no incluye el archivo de pruebas. Comprobar que Xcode expone el módulo C transitivo `Cunrar` de Unrar 0.5.4. Si falta, se bloquea RAR para evitar omitir la validación de enlaces.

1. Ejecutar XCTest en iOS 16 y una versión reciente. Comprobar RAR4 y RAR5, archivo truncado, enlace, ruta ascendente, duplicados, extracción individual entre raíces y completa, creación y lectura ZIP, cancelación, porcentaje al fallar, papelera, reinicio, colisión y deshacer.
2. En un iPhone con carga térmica normal y alta, registrar fotogramas e interacción con Instruments. Comprobar el Dock al iniciar, cambiar de carpeta, dividir, cancelar y terminar. Revisar VoiceOver, Reducir movimiento y los controles del menú +. La cola permanece en memoria mientras la app está activa. iOS puede suspenderla.
3. Probar ZIP, IPA y APK, iconos y entrega a BloomBox. Usar RAR cifrado con contraseña ausente, errónea y correcta, RAR multipartes y 7z. Confirmar que el índice no se confunde con una comprobación de integridad de los datos. El porcentaje de 7z empieza al escribir. Su expansión en memoria no se puede interrumpir hasta que vuelva la biblioteca.
4. Cancelar durante una escritura y simular poco espacio. Verificar que no queda destino parcial. En un proveedor de prueba y en una carpeta de iCloud creada para la prueba, denegar el segundo movimiento, retirar el permiso, volver a autorizar y restaurar con colisión. Probar gesto, menú y selección. Retirar un acceso de la raíz agregada debe mantener el contenido.
5. La cola conserva hasta 40 tareas terminadas y los primeros 100 nombres por tarea en memoria. Las rutas de restauración de papelera se conservan aparte en su índice local atómico. Comprobar que el historial no se vuelca a diagnósticos.
