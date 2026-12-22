# Java4Shell Check, una creación original de OVIA

## OVIA Inc Studio Lab

OVIA es un estudio y un laboratorio que diseña, construye y opera tecnología para cualquiera, en cualquier dominio: sistemas que responden, aprenden, crean, sumergen, aseguran y perduran, todo ello gestionado de principio a fin.

Este repositorio contiene el verificador de exposición Java4Shell, construido por OVIA a partir de la vigilancia de CVE: un verificador local, sin conexión, para CVE-2026-114938 que responde a una pregunta para una máquina o una línea de inventario, si la ruta vulnerable de OpenJDK Base64 puede alcanzarse allí. El verificador se ejecuta en la propia infraestructura del operador, no realiza llamadas de red y nada de lo que se le suministra sale de la máquina.

Este verificador es la puerta de entrada gratuita. La cobertura con licencia para infraestructuras, con compilaciones actualizadas y clasificación en toda una infraestructura, es la capa de pago que se encuentra detrás.

## Historia

CVE-2026-114938 se divulgó el 17 de noviembre de 2026: un desbordamiento de montón en el decodificador Base64 de OpenJDK HotSpot, presente solo donde un procesador x86-64 expone AVX-512F, AVX-512BW, AVX-512VBMI y BMI2 juntos, de modo que el código de la aplicación que rodea al decodificador puede ser totalmente correcto mientras el entorno de ejecución subyacente permanece expuesto. La vigilancia nocturna de CVE verificó y clasificó la divulgación, y el verificador se construyó el 19 de noviembre de 2026 como la primera herramienta de la flota de verificadores de OVIA: exposición respondida a partir de hechos que suministra el operador, con ambas puntuaciones publicadas mantenidas en el registro donde las fuentes de puntuación difieren.

# Verificador de exposición Java4Shell: CVE-2026-114938

Un verificador local, sin conexión, para CVE-2026-114938, apodado Java4Shell.
El verificador responde a una pregunta para una máquina o para una línea
de inventario de servidores: ¿puede alcanzarse allí la ruta vulnerable
de Base64?

No se produce acceso a la red durante una verificación. Ningún dato sale de la máquina.
El script utiliza solo la biblioteca estándar de Python 3 y se ejecuta en Linux
y, en modo manual, en Windows.

## La vulnerabilidad en resumen

CVE-2026-114938, divulgado el 17 de noviembre de 2026, es un desbordamiento de montón en el
decodificador Base64 de OpenJDK HotSpot. El código defectuoso es una rutina de decodificador
optimizada emitida solo para procesadores x86-64 que exponen cuatro características
juntas: AVX-512F, AVX-512BW, AVX-512VBMI y BMI2. Un valor Base64 corto y mal
formado puede corromper la memoria en un servicio Java en ejecución, y
el código de la aplicación que rodea al decodificador puede ser totalmente correcto mientras
el entorno de ejecución subyacente permanece expuesto.

Las fuentes de puntuación difieren, y ambas puntuaciones permanecen en el registro: Calif,
la firma de investigación detrás de la divulgación, califica el CVE con CVSS 4.0
**9.2**; Oracle califica el CVE con CVSS 3.1 **8.1**.

Ejecución remota de código sin autenticación previa demostrada, contra instalaciones
predeterminadas, cubre Keycloak, Jira, Confluence, JFrog Artifactory, Jenkins
y PingFederate.

Estado a 18 de noviembre de 2026: no hay explotación en entornos reales registrada,
ni inclusión en el catálogo CISA Known Exploited Vulnerabilities.
Los informes del verificador nunca afirman lo contrario.

## Uso

Verificación local: todos los entornos de ejecución Java que el verificador puede encontrar, además de los
indicadores locales del procesador en Linux:

```bash
python3 java4shell_check.py
```

Verificación manual: una línea de inventario suministrada, para un servidor remoto o una
fila de hoja de cálculo:

```bash
python3 java4shell_check.py --input "version=17.0.21.0.3; arch=x86_64; flags=avx512f,avx512bw,avx512vbmi,bmi2"
```

Verificación manual: opciones separadas:

```bash
python3 java4shell_check.py --input 17.0.10 --arch x86_64 --cpu-flags "avx512f avx512bw avx512vbmi bmi2"
```

Salida legible por máquina, además de una ruta Java adicional en modo local:

```bash
python3 java4shell_check.py --json
python3 java4shell_check.py --java-path /opt/jdk/bin/java
```

Código de salida: `1` cuando cualquier entorno de ejecución verificado devuelve EXPOSED, en caso contrario `0`.

Detalles del modo local:

- La detección de Java utiliza el `java` encontrado en PATH y cualquier entorno de ejecución bajo
  `JAVA_HOME`, analiza la salida de `java -version` y verifica cada entorno de ejecución
  distinto encontrado.
- Los indicadores del procesador proceden de `/proc/cpuinfo` en Linux. Windows y macOS
  no exponen ninguna ruta de biblioteca estándar a los cuatro indicadores AVX, por lo que el modo local
  en esos sistemas devuelve UNKNOWN-NEEDS-MANUAL-CHECK para una versión afectada
  hasta que los indicadores lleguen a través de `--cpu-flags` o `--input`.
- El modo manual nunca toca la máquina local: la versión, la arquitectura
  y los indicadores proceden todos de la línea suministrada.

## Lógica

Versiones afectadas codificadas en el verificador:

- OpenJDK 17.0.6 y posteriores en la línea 17, hasta la compilación con parche
- Compilaciones de Oracle Java SE 8u511b33-perf, 17.0.21.0.3, 21.0.13.0.3,
  25.0.5.0.3, 27.0.1.0.3, además de las compilaciones previas al parche coincidentes en las
  líneas 21, 25 y 27

Compilaciones con parche codificadas en el verificador:

- Compilaciones de Oracle que terminan en .1 para la línea de parches de noviembre de 2026:
  17.0.21.1, 21.0.13.1, 25.0.5.1, 27.0.1.1
- Compilación 8u513 de Oracle Java 8

Procesadores vulnerables: x86-64 con AVX-512F + AVX-512BW + AVX-512VBMI +
BMI2: Intel Xeon desde Ice Lake, Sapphire Rapids, Emerald Rapids y
Granite Rapids, y AMD EPYC / Ryzen desde Zen 4 en adelante. ARM64 y
los procesadores x86-64 sin AVX-512VBMI no se ven afectados a través de esta
ruta.

| Clase de versión de Java | Estado del procesador | Veredicto |
|---|---|---|
| Compilación con parche (línea .1, o 8u513) | Cualquiera | PATCHED |
| Versión afectada | x86-64, las cuatro características requeridas presentes | EXPOSED |
| Versión afectada | x86-64, falta cualquier característica requerida | NOT EXPOSED VIA THIS PATH |
| Versión afectada | ARM64 | NOT EXPOSED VIA THIS PATH |
| Versión fuera de las compilaciones afectadas | Cualquiera | NOT EXPOSED VIA THIS PATH |
| Versión afectada | Indicadores o arquitectura nunca medidos | UNKNOWN-NEEDS-MANUAL-CHECK |
| Versión fuera de los hechos codificados, o no analizable | Cualquiera | UNKNOWN-NEEDS-MANUAL-CHECK |

Las compilaciones posteriores a la compilación con parche en una línea codificada también devuelven
UNKNOWN-NEEDS-MANUAL-CHECK: es probable que allí exista una corrección del distribuidor, y
la prueba corresponde al aviso del distribuidor en lugar de a una suposición.

Corrección adjunta a cada veredicto:

- **EXPOSED**: actualice a una compilación con parche (Oracle 17.0.21.1,
  21.0.13.1, 25.0.5.1, 27.0.1.1 o 8u513, o la compilación corregida del
  distribuidor en uso), reinicie todos los servicios afectados y vuelva a ejecutar el
  verificador. Cuando la aplicación del parche deba esperar, añada `-XX:-UseBASE64Intrinsics` a
  las opciones de JVM de todos los servicios afectados y reinicie cada servicio
  solo como medida provisional.
- **PATCHED**: no se requiere ninguna acción para CVE-2026-114938; mantenga el
  aviso del distribuidor en archivo y permanezca en el ciclo normal de parches.
- **NOT EXPOSED VIA THIS PATH**: no se requiere acción urgente para la ruta AVX-512
  VBMI; aplique el parche Java del proveedor en el ciclo normal de todos modos,
  porque el veredicto cubre solo la ruta del procesador de CVE-2026-114938.
- **UNKNOWN-NEEDS-MANUAL-CHECK**: confirme la compilación exacta de Java
  frente a la Oracle November 2026 Critical Patch Update o el
  aviso del distribuidor, confirme los indicadores del procesador desde `/proc/cpuinfo`
  o el registro de inventario, y luego vuelva a ejecutar con `--input`. Cuando la exposición
  no pueda descartarse y la aplicación del parche deba esperar, aplique
  `-XX:-UseBASE64Intrinsics` como medida provisional.

## Pruebas

Las pruebas unitarias sin conexión se encuentran en `test_java4shell_check.py` y cubren, entre
otros casos: una versión vulnerable en un procesador VBMI devuelve EXPOSED;
una compilación .1 con parche devuelve PATCHED; una versión vulnerable sin
VBMI devuelve NOT EXPOSED VIA THIS PATH; ARM64 devuelve NOT EXPOSED VIA
THIS PATH; una versión desconocida devuelve UNKNOWN-NEEDS-MANUAL-CHECK.

```bash
python3 -m unittest test_java4shell_check -v
```

## Fuentes

- Entrada de NVD para CVE-2026-114938:
  https://nvd.nist.gov/vuln/detail/CVE-2026-114938
- Oracle November 2026 Critical Patch Update (compilaciones de corrección de Java SE y
  la puntuación CVSS 3.1 de Oracle de 8.1)
- Divulgación de Calif sobre Java4Shell, 17 de noviembre de 2026, según lo cubierto por
  Security Boulevard (puntuación CVSS 4.0 de Calif de 9.2, generaciones de procesadores afectadas,
  productos demostrados y el indicador de solución provisional)

¿Tiene preguntas?

Licencia: gratuito para ejecutar y leer. Cualquiera puede descargar, ejecutar y leer esta herramienta, incluso dentro de una empresa, sin coste alguno. La redistribución, la reventa, el alojamiento como servicio y la integración en un producto de pago requieren una licencia escrita de OVIA. La cobertura de parque bajo licencia, las versiones actualizadas y la clasificación en todo un parque son de pago. Copyright OVIA. Todos los demás derechos reservados.
