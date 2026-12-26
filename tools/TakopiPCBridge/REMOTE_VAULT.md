# Takopi Remote Vault · guía de pruebas aisladas

Estado experimental. El cliente iOS aún requiere compilación en Xcode y prueba en un iPhone. Usar exclusivamente las demos en un perfil y dispositivo de pruebas. Mantener los respaldos personales fuera de estas carpetas y de las pruebas. No hace falta montar, convertir, importar ni restaurar una copia.

## Aplicar localmente

Partir de una copia limpia de NikaView. Desde su raíz, con el parche al lado del repositorio, ejecutar en terminal.

    git switch -c feature/takopi-remote-vault 9d4337ed854cdd820afdc3b7858f797ed0fdbedf
    git apply --check ../Takopi-Remote-Vault.patch
    git apply --index ../Takopi-Remote-Vault.patch
    git diff --cached --check
    git diff --cached --stat

El ZIP incluye los archivos completos modificados en codigo/ para revisión. Basta aplicar el parche una vez. No copiar el resto del ZIP al árbol del proyecto. No se necesita push, Actions ni distribución remota.

## Prueba con Windows e iPhone

1. Extraer el ZIP en un directorio de trabajo nuevo y local. Usar demos/v1 y demos/legacy. Cada carpeta contiene un respaldo v1 cifrado ficticio con el directorio virtual Prueba, nota.txt, foto.png, prueba.mp4 (patrón sintético H.264 de 24 s) y rangos.bin. La contraseña **solo-fixture** corresponde únicamente a las demos. Legacy omite los hashes de trama del índice.
2. Desde PowerShell en la raíz del proyecto parcheado, instalar Python 3.10 o posterior con Tk y preparar un entorno separado. Para regenerar las demos opcionalmente, instalar FFmpeg con libx264 y ejecutar el último comando. Siempre crea un directorio nuevo.

        py -m venv .venv
        .\.venv\Scripts\python.exe -m pip install cryptography "qrcode[pil]" zxing-cpp
        .\.venv\Scripts\python.exe -m unittest discover -s tools\TakopiPCBridge -p "test_*.py" -v
        .\.venv\Scripts\python.exe tools\TakopiPCBridge\test_remote.py --demo

3. Guardar el estado inicial en RAM. Sustituir la ruta por la carpeta de demos extraída o generada. No apuntar este comando a datos personales.

        $demo = (Resolve-Path '.\demos').Path
        function Get-DemoHashes {
            Get-ChildItem -LiteralPath $demo -Recurse -File | Get-FileHash -Algorithm SHA256 |
                Sort-Object Path | Select-Object Path,Hash
        }
        $before = Get-DemoHashes

4. En un Mac de desarrollo, desde otra copia limpia con el mismo parche, ejecutar el autotest nativo en una carpeta temporal. Después abrir SolidSecViewer.xcodeproj, seleccionar un equipo de firma de pruebas y un iPhone compatible con VisionKit DataScanner e iOS 16 o superior. Ejecutar en Debug. Usar un dispositivo de pruebas sin Takopi ni bóveda personal para evitar reemplazar una instalación. No cambiar la firma de producción ni desinstalar la app personal.

        xcrun swiftc -swift-version 5 -parse-as-library SolidSecViewer/PrivateVaultCrypto.swift SolidSecViewer/NikaidoTransferJournal.swift scripts/SelfTest/PrivateVaultSelfTestMain.swift -framework CryptoKit -framework Security -o "$TMPDIR/takopi-selftest"
        "$TMPDIR/takopi-selftest"

5. Conectar a Wi-Fi privada de confianza. El PC puede usar Ethernet en la misma LAN. Se requieren IPv4 RFC1918 y los mismos tres primeros octetos. Desactivar aislamiento de clientes únicamente en una red de laboratorio propia. En Windows habilitar solo el perfil de red privada para el proceso si el firewall pregunta. No crear reglas públicas, túneles, reenvíos ni abrir el router.
6. Ejecutar el script actualizado, con remote_vault.py a su lado. Los ejecutables anteriores carecen de este modo.

        .\.venv\Scripts\python.exe tools\TakopiPCBridge\takopi_pc_bridge.py

7. Pulsar **Remote Vault · abrir en iPhone (solo lectura)**. Elegir demos/v1. Rechazar el primer permiso y verificar que no hay QR. Repetir y aceptar. Nunca usar «Ver archivos» (opción antigua de inspección local), «Recibir» o «Restaurar» para esta prueba. Mantener el QR en privado. Expira a los 120 s o al primer intento de conexión.
8. En Takopi Vault bloqueado o en el menú de respaldo, entrar en **Remote Vault · solo lectura**. Permitir cámara y red local. Escanear el QR de la propia PC. Esperar la identidad verificada. Introducir primero una clave errónea y comprobar que no hay listado. Después usar solo-fixture en el iPhone. No introducirla en Windows.
9. Abrir Prueba. Comprobar texto, imagen morada y reproducción de prueba.mp4. Saltar a 20 s, regresar a 1 s, salir con Atrás y volver a entrar. rangos.bin debe mostrar formato no compatible. En Instruments observar memoria, tráfico, operaciones de archivos y logs. El cliente debe solicitar solo manifiesto, configuración e índice al conectar/desbloquear. Comprobar que el video inicia sin una descarga previa completa y que no aparecen archivos temporales en claro. Repetir con un MP4 sintético de mayor duración generando otro conjunto de demos en un directorio separado.
10. Interrumpir la Wi-Fi o pulsar **Cerrar Remote Vault** en Windows durante una lectura. La siguiente lectura pendiente debe fallar y requerir un QR nuevo. Sin E/S, la detección del cierre remoto puede tardar hasta el bloqueo por inactividad. Probar Cancelar durante la apertura, Cerrar, Inicio, bloqueo de pantalla y cambio de app durante reproducción. Comprobar que cesa el audio, la vista queda oculta en multitarea y se requiere otra sesión. Probar también con cámara o red denegadas.
11. Repetir con demos/legacy. La foto y la nota solo se presentan tras verificar el SHA-256 completo del contenido contra el índice autenticado. El video debe quedar bloqueado. Reutilizar un QR consumido o caducado debe fallar. Las pruebas automatizadas cubren además las alteraciones de pin, token, índice y orden de tramas sobre fixtures temporales.
12. Comparar el inventario final en la misma consola. Debe producir cero diferencias.

        Compare-Object $before (Get-DemoHashes) -Property Path,Hash

13. En una instalación desechable independiente con solo datos ficticios, verificar las opciones anteriores de recepción, verificación y restauración en una ruta vacía. La restauración anterior reemplaza el Vault local. Nunca realizar esa prueba sobre un dispositivo personal.

## Límites y protocolo

* El programa enlaza una única IPv4 privada en puerto dinámico con TTL 1 y acepta un solo cliente del mismo /24. Rechaza redes públicas, loopback y direcciones de enlace local. No configura el router o el firewall. En equipos multitarjeta la interfaz elegida por el sistema puede no corresponder a la Wi-Fi. La comprobación /24 puede excluir LAN válidas. Evitar VPN y redes con proxies.
* El QR contiene versión TKRV1, IPv4, puerto, SHA-256 del certificado DER efímero y token aleatorio de 32 bytes. TLS 1.3 con pin exacto, sin retorno al TCP anterior. La clave TLS temporal se carga desde PEM protegido por contraseña aleatoria en un directorio temporal separado y se elimina antes de escuchar. El QR es una credencial al portador. Quien lo copie podría obtener cifrados durante la sesión. No hay defensa frente a un equipo comprometido o la sustitución física del QR. Se presupone almacenamiento local confiable y estable. No usar carpetas sincronizadas, enlaces ni puntos de reanálisis.
* Tras TLS el iPhone envía el token binario. El PC responde con longitud UInt32 y manifiesto v1 filtrado. Luego acepta únicamente identificador UInt32 (posición en files), offset UInt64 y cantidad UInt32, big endian. Responde con exactamente esos bytes o cierra. Máximo 1 MiB + 32. Solo vault.json, index.ssv y blobs UUID autorizados. Ninguna ruta de cliente ni comando de escritura. Se revisan archivos y antecesores en cada lectura. El servidor deja de aceptar al primer intento, finaliza tras 5 min sin solicitudes y limita la sesión a unas 4 h.
* Los hashes del manifiesto por sí solos no autentican el contenido. El cliente deriva la clave en el iPhone con el método de Takopi, verifica el comprobante y abre el índice con AES-GCM. Reutiliza las validaciones del árbol. Un índice auténtico antiguo de la misma bóveda podría reproducirse, sin garantía de frescura. La versión anterior de índice no se restaura automáticamente.
* El lector nativo comprueba cabecera SSVB0001, tamaño, longitud, hash por posición y AES-GCM. Caché remota de una trama de 1 MiB, respuestas a AVFoundation de hasta 512 KiB. La cancelación deja terminar como máximo la lectura activa antes de descartar su resultado. AVFoundation controla sus propios búferes y puede precargar o acabar leyendo todo el video reproducido. El límite de caché no es un límite total del proceso.
* Límites de entrada de 16 MiB para el manifiesto, 1 MiB para configuración, 32 MiB para índice cifrado, 100 000 entradas y 500 GiB de inventario. Imágenes de hasta 16 MiB reducidas a 2560 px y texto plano UTF-8 de hasta 1 MiB se verifican en RAM. Sin exportación ni escritura de contenido descifrado por el cliente. El cierre descarta referencias y limpia las claves propias cuando es posible. Swift y los marcos de iOS no garantizan borrado físico inmediato de todas las copias en memoria.
* Los videos sin hashes por posición requieren verificar primero el archivo completo contra su hash autenticado para construir una tabla fiable. Se rechazan antes de descargar el blob. También se rechazan fotos y textos sin ningún hash autenticado. No se migra ni se modifica el respaldo. El modo remoto no necesita una bóveda local desbloqueada.

## Colecciones .sec dentro de Remote Vault

En el iPhone, abrir primero el Vault con su contraseña y tocar una carpeta .sec reconocida. El segundo formulario requiere la contraseña original de esa colección; no se reutiliza ni se guarda la contraseña principal. El lector comprueba el marcador .key y descifra los nombres en memoria. El contenido se descifra en dos capas: primero AES-GCM del Vault, verificando el orden de las tramas, después el formato .sec original. Las fotos y textos usan la misma vista previa acotada; los videos solicitan rangos mediante AVFoundation. Si el índice antiguo conserva SHA-256 del archivo, pero no hashes por trama, se verifica el archivo seleccionado completo una vez sin escribirlo a disco y después se admiten rangos. Sin hash autenticado, se rechaza.

Prueba física con una colección ficticia: contraseña incorrecta, correcta, listar nombres, abrir imagen/texto, reproducir y avanzar/retroceder video, salir y verificar que vuelve a pedir la contraseña .sec, desconectar PC, bloquear iPhone. Comparar SHA-256 antes/después de cada archivo en Windows. No importar, restaurar, convertir ni modificar la colección real. No hay cambios de protocolo de PC Bridge; el EXE 0.12.22 sigue siendo compatible. El cifrado .sec histórico usa CTR y no autentica por sí mismo; la integridad proviene del índice autenticado y las tramas exteriores del Vault. No se promete borrar de inmediato todas las copias en RAM de iOS ni se impide capturar una pantalla mientras está desbloqueada.
