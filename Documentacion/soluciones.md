# Laboratorio `iat_demo.exe` — Soluciones (solo instructor)

Muestra **didáctica e inofensiva**: lo único que hace es mostrar un MessageBox.
Igual se trabaja dentro de la VM, con el mismo procedimiento que una muestra real.

- Fuente: [lab/iat_demo.c](lab/iat_demo.c)
- Compilar: `lab/build.ps1` (requiere `zig`)
- Traductor de hashes: [lab/resolver_hashes.py](lab/resolver_hashes.py)

> Binario del curso (con anti-VM): SHA-256 `C25D3073CAD23E26E88AB5AA78B177F3070831CB39221D3322A7A2EA5843E9E0`.
> Recompilar con `build.ps1` da el mismo código y las mismas direcciones (verificado), pero otro hash:
> repartir siempre este mismo binario a todos.
>
> Para comprobar el FLAG sin parchear nada: `lab/iat_demo_sin_antivm.exe` (lo genera `build.ps1` con `-DSIN_ANTIVM`).
> Tiene el anti-debug pero no el anti-VM. Solo instructor, no repartir.

---

## 1. Triaje — ¿cuántos imports? ¿qué falta?

PEStudio / DIE muestran ~39 imports, **todos del runtime de C** (`api-ms-win-crt-*`) y de
`KERNEL32.dll` (secciones críticas, `VirtualProtect`, `Sleep`…).

Lo que **falta**: no hay `user32.dll`, ni `MessageBoxA`, ni `LoadLibraryA`/`GetProcAddress`.
Sin embargo, al ejecutarla aparece una ventana → la muestra usa APIs que no declara.
**Conclusión: resolución dinámica de APIs (T1027.007).**

`strings`/FLOSS: aparece el señuelo `Todo normal por aca :)` y el título `iat_demo`,
pero **no** aparecen `user32.dll`, `FLAG{…}` ni la URL (están cifradas).

### Versión por consola (strings + objdump)

| Comando | Respuesta esperada |
|---|---|
| `objdump -f iat_demo.exe` | `file format pei-x86-64` → PE de 64 bits |
| `objdump -p iat_demo.exe \| findstr /c:"DLL Name"` | 8 DLLs: 7 `api-ms-win-crt-*` + `KERNEL32.dll` |
| `(objdump -p iat_demo.exe \| Select-String "<none>").Count` | `39` imports |
| `objdump -p iat_demo.exe \| findstr /i "user32 MessageBox LoadLibrary GetProcAddress"` | **nada** (esa es la respuesta) |
| `strings -n 6 iat_demo.exe \| findstr /i "dll iat_demo todo"` | señuelo, título, 10 bytes ilegibles antes del señuelo (= `user32.dll` cifrado), `iat_demo.pdb` |
| `strings -n 6 iat_demo.exe \| findstr /i "error"` | `Error: plataforma no compatible`, `Error: recurso no disponible` → chequeos de entorno |

### Paso 6 del guion: de lo genérico a lo específico (sin saber nada de la muestra)

Antes: `objdump -d -M intel iat_demo.exe | Set-Content -Encoding ascii iat_demo.asm`.

| # | Búsqueda | Respuesta esperada | Qué valor específico sale |
|---|---|---|---|
| 6.1 | `Select-String 'gs:0x60\|fs:0x30' iat_demo.asm` | 2 lecturas del PEB: funciones `1110` (PEB walking) y `12a0` (`BeingDebugged`) | `cmp eax,0x8fecd63f` en `140001158` |
| 6.2 | `Select-String '\s(ror\|rol)\s' iat_demo.asm` | 4 `rol …,0x13` (= ROR13) en las funciones `1320` y `13d0` | — |
| 6.2 | `Select-String 'call\s+0x1400013d0' iat_demo.asm` | Un `call` desde la función `1170` = el resolver | — |
| 6.3 | `Select-String 'call\s+0x140001170' iat_demo.asm -Context 1,0` | Antes de cada `call`: `mov edx,<hash>` | `0xec0e4e8e`, `0xbc4da2a8` |
| 6.4 | `python -I resolver_hashes.py 0xEC0E4E8E 0xBC4DA2A8 0x8FECD63F --modulos` | `LoadLibraryA`, `MessageBoxA`, módulo `kernel32.dll` | La IAT real |
| 6.5 | `Select-String '0xec0e4e8e\|0xbc4da2a8\|0x8fecd63f' iat_demo.asm` | Solo los 3 de arriba: no se usan en otro lado | — |
| 6.6 | `Select-String 'xor\s+\w+,0x(?!(1\|3\|f\|1f\|3f\|7f\|ff)$)[0-9a-f]{1,2}$' iat_demo.asm` | 5 `xor …,0x5a` en la función `1210` + 1 del runtime (`xor cl,0x37`) | Clave `0x5A` |
| 6.6 | `Select-String 'call\s+0x140001210' iat_demo.asm -Context 4,0` | 2 llamadas: datos en `0x14002a000` (10 bytes) y `0x14002a070` (67 bytes) | Dónde están los datos cifrados |
| 6.7 | `Select-String '\s(cpuid\|rdtsc\|sidt\|sgdt\|syscall)\b\|int\s+0x2d' iat_demo.asm` | 2 `cpuid` + 2 `rdtsc` en las funciones `12c0` y `12e0` | Umbral `cmp r8,0x1f5` = 501 ciclos |

Pregunta para el alumno: *"¿De dónde sacaste `0xEC0E4E8E` si no conocías la muestra?"*
→ Del `mov edx, …` que está justo antes de cada llamada al resolver. En x64 el 2º argumento va en `rdx`.

Pregunta para el alumno: *"¿Qué te hace sospechar que `/)?(iht>66` es `user32.dll` cifrado?"*
→ Está pegado a texto legible, son exactamente 10 bytes y `user32.dll` no aparece en ningún lado aunque el programa muestre una ventana.

## 2. Bucle de hash y constantes

En Ghidra:
- `Search > For Scalars` → `0xEC0E4E8E`, `0xBC4DA2A8`, `0x8FECD63F`.
- La función que recibe esas constantes es el resolver. Dentro hay un bucle corto con
  `ror reg, 0Dh` (el compilador puede emitirlo como `rol reg, 13h`, que es equivalente).
- La función que lee `gs:[60h]` → `+18h` → `+20h` es el **PEB walking**.

Renombrar: `buscar_modulo`, `resolver_api`, `ror13`.

## 3. Traducir los hashes

```powershell
python -I .\lab\resolver_hashes.py 0xEC0E4E8E 0xBC4DA2A8 0x8FECD63F --modulos
```

| Hash | Resultado |
|---|---|
| `0x8FECD63F` | módulo `kernel32.dll` (nombre en minúsculas) |
| `0xEC0E4E8E` | `kernel32!LoadLibraryA` |
| `0xBC4DA2A8` | `user32!MessageBoxA` |

**IAT real**: `LoadLibraryA` + `MessageBoxA` (además del runtime).

## 4. Descifrar las strings

Bucle de descifrado: `xor` con la constante **`0x5A`**.

CyberChef: `From Hex` → `XOR (key 5A, hex)`:

| Cifrado (hex) | Descifrado |
|---|---|
| `2F 29 3F 28 69 68 74 3E 36 36` | `user32.dll` |
| `1C 16 1B 1D 21 13 1B 0E …` (67 bytes) | `FLAG{IAT_RESUELTA_XOR_ROTO}` + `C2: https://c2.lab-curso.invalid/beacon` |

(El dominio usa el TLD reservado `.invalid`: no resuelve nunca.)

Alternativa dinámica: breakpoint al retorno de la función de descifrado y ver el buffer en el dump.

## 5. Anti-debug

`hay_debugger()` lee `gs:[60h]` y el byte en `+2` (**PEB.BeingDebugged**).

- Con x64dbg "a pelo" → sale el señuelo **"Todo normal por aca :)"**.
- Con **ScyllaHide** activado, o poniendo el byte en 0 / forzando el salto condicional (`+106F`)
  → pasa el anti-debug, pero lo frena el anti-VM (punto 6).

## 6. Anti-VM

Dos chequeos seguidos en `main`, después del anti-debug. Los dos muestran un error genérico con título `iat_demo`:

| Función | Técnica | Error que muestra | Bypass |
|---|---|---|---|
| `es_vm_cpuid` (`12C0`) | `cpuid` hoja 1 → bit 31 de ECX ("hypervisor present") | `Error: plataforma no compatible` | `eax=0` en `+10A7`, o `je`→`jmp` en `+10A9` |
| `es_vm_rdtsc` (`12E0`) | `rdtsc` → `cpuid` → `rdtsc`; si la diferencia es ≥ 501 ciclos (`0x1f5`) | `Error: recurso no disponible` | `eax=0` en `+10B9`, o `je`→`jmp` en `+10BB` |

Con los dos burlados → ventana **"iat_demo - lo lograste"** con el FLAG.

Datos de la preparación (Windows 11 con Hyper-V activo, **sin** VM):
`Win32_ComputerSystem.HypervisorPresent = True`; al ejecutar la muestra con doble clic sale
`Error: plataforma no compatible`; CPUID tardó entre 1482 y 1833 ciclos en 2000 mediciones (siempre > 500).
O sea: **en la VM del curso y en el host los dos chequeos disparan**. Nadie ve el FLAG sin parchear, y eso es el ejercicio.

Puntos para discutir:
- ScyllaHide oculta el debugger, no la VM: el anti-VM se resuelve parcheando.
- Recorrer `es_vm_rdtsc` paso a paso hace fallar el timing aunque no haya VM: el análisis manual también es "lento".
- Falso positivo del bit de hypervisor en hosts con VBS: el malware real lo acepta (prefiere no correr en una víctima a correr en un sandbox).

## Mini-informe esperado

| Campo | Valor |
|---|---|
| APIs reales | `kernel32!LoadLibraryA`, `user32!MessageBoxA` |
| Algoritmo de hash | ROR13 (módulo en minúsculas, función sensible a mayúsculas) |
| Clave XOR | `0x5A` (un byte) |
| Strings descifradas | `user32.dll`, `FLAG{IAT_RESUELTA_XOR_ROTO}`, `https://c2.lab-curso.invalid/beacon` |
| Anti-debug | PEB.BeingDebugged — dirección del salto parcheado: *(la de cada alumno)* |
| Anti-VM | CPUID bit de hypervisor + timing RDTSC/CPUID (umbral 501 ciclos) — saltos `+10A9` y `+10BB` |
| ATT&CK | T1027.007, T1027, T1140, T1622, T1497.001 (System Checks: CPUID y timing, como en el deck; el timing también puede mapearse a T1497.003) |
| IOC (didáctico) | `c2.lab-curso.invalid` |
