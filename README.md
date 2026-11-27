# Capacitación: Evasión de IAT, ofuscación y técnicas anti-análisis

## Material

| Qué | Dónde |
|---|---|
| Muestra didáctica (fuente) | [lab/iat_demo.c](lab/iat_demo.c) |
| Compilar la muestra (curso + copia del instructor sin anti-VM) | [lab/build.ps1](lab/build.ps1) |
| Traductor de hashes ROR13 | [lab/resolver_hashes.py](lab/resolver_hashes.py) |
| Soluciones del lab (solo instructor) | [soluciones.md](soluciones.md) |
| Guion de práctica por herramienta (consola → PEStudio → Ghidra → x64dbg → WinDbg) | [guion-herramientas.md](guion-herramientas.md) |

## Herramientas instaladas (portables, en esta carpeta)

| Herramienta | Cómo abrirla | Origen / verificación |
|---|---|---|
| Ghidra 12.2 | Doble clic en [Ghidra.bat](Ghidra.bat) | GitHub NSA · SHA-256 `2c2cd776…a7be67` ✔ |
| Java (Microsoft OpenJDK 25.0.5) | Lo usa Ghidra.bat, no toca el PATH | aka.ms/download-jdk · SHA-256 `82ce06e0…00609b` ✔ |
| PEStudio 9.61 | `pestudio\pestudio\pestudio.exe` | winitor.com (sin hash publicado) |
| x64dbg | `x64dbg\release\x96dbg.exe` (elegí x64dbg) | instalado por vos |
| WinDbg | Menú Inicio → WinDbg | Microsoft Store |
| Strings v2.54 (Sysinternals) | `tools\sysinternals\strings.exe` / `strings64.exe` | download.sysinternals.com · firma Authenticode de Microsoft ✔ |
| GNU binutils 2.47 (objdump, strings, nm) | `tools\w64devkit\bin\` | w64devkit 2.11.0 de GitHub (skeeto) · SHA-256 `54c2bb99…7b2b` = digest publicado ✔ |

> Para la consola: `$env:PATH = "$T\sysinternals;$env:PATH;$T\w64devkit\bin"` (w64devkit **al final**, ver sección 1 del guion).

> Ghidra 12.2 exige **Java 25** como mínimo (Java 21 no alcanza).
> `Ghidra.bat` define `JAVA_HOME` solo para Ghidra: abrilo siempre desde ahí y no desde `ghidraRun.bat`.


1. Repartir el `lab/iat_demo.exe` (con anti-VM, SHA-256 `c25d3073…43e9e0`). Si hay que recompilar, **solo con `lab/build.ps1`** (un `zig cc` a mano sin `-O1` cambia todas las direcciones) y actualizar el hash en el guion.
   `lab/iat_demo_sin_antivm.exe` (SHA-256 `6c37c0a3…2a4518`) es **solo para el instructor**: muestra el FLAG con doble clic. No repartir.
2. Copiar `iat_demo.exe` y `resolver_hashes.py` a cada VM (FLARE-VM): PEStudio, DIE, FLOSS,
   capa, Ghidra, x64dbg + ScyllaHide, CyberChef, y la carpeta `tools` (strings + objdump).
3. Completar en la portada `[Nombre del instructor]` y `[Fecha]`.
4. Compartir el deck desde su menú Share si otros lo tienen que abrir.
