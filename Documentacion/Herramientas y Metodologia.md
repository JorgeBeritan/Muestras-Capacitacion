# Guion de práctica — `iat_demo.exe` herramienta por herramienta

Orden recomendado: **consola (strings/objdump) → PEStudio → DIE → FLOSS/capa → Ghidra → CyberChef → x64dbg → WinDbg (bonus)**.
De lo que *declara* el binario, a lo que *esconde*, a verlo *pasar en vivo*.

> **Todas las direcciones son de este build:**
> SHA-256 `C25D3073CAD23E26E88AB5AA78B177F3070831CB39221D3322A7A2EA5843E9E0` (versión **con anti-VM**).
> Recompilando `lab/iat_demo.c` con `build.ps1` el código y las direcciones salen idénticos (verificado), pero el hash cambia
> porque el ejecutable guarda rutas de compilación. Repartí siempre el mismo binario.
>
> ⚠️ **Esta versión no muestra el FLAG ni en una VM ni en un Windows con Hyper-V/VBS activo**: hay que burlar
> el anti-debug **y** los dos chequeos anti-VM (ejercicio 6 de x64dbg). Eso es parte del laboratorio.

---

## 0. Antes de empezar

1. Trabajá en la VM (FLARE-VM) con un **snapshot** tomado. Copiá ahí `iat_demo.exe` y `resolver_hashes.py`.
2. Hash de la muestra (primer dato de cualquier informe):

```powershell
Get-FileHash .\iat_demo.exe -Algorithm SHA256
```

### Mapa del binario (lo que vas a ir encontrando)

ImageBase `0x140000000` · ASLR **activo** · subsistema consola.

| Función (nombre en el .c) | Ghidra | RVA | En x64dbg | Qué hace |
|---|---|---|---|---|
| `main` | `140001000` | `1000` | `mod.main()+1000` | Orquesta todo |
| `buscar_modulo` | `140001110` | `1110` | `mod.main()+1110` | PEB walking → base de kernel32 |
| `resolver_api` | `140001170` | `1170` | `mod.main()+1170` | Recorre exports y compara hashes |
| `descifrar` | `140001210` | `1210` | `mod.main()+1210` | XOR con `0x5A` |
| `hay_debugger` | `1400012a0` | `12A0` | `mod.main()+12A0` | Lee `PEB->BeingDebugged` |
| `es_vm_cpuid` | `1400012c0` | `12C0` | `mod.main()+12C0` | **Anti-VM:** `cpuid` hoja 1, bit 31 de ECX |
| `es_vm_rdtsc` | `1400012e0` | `12E0` | `mod.main()+12E0` | **Anti-VM:** `rdtsc` → `cpuid` → `rdtsc`, ¿≥ 501 ciclos? |
| `ror13_modulo` | `140001320` | `1320` | `mod.main()+1320` | Hash del nombre de DLL (UNICODE, minúsculas) |
| `ror13` | `1400013d0` | `13D0` | `mod.main()+13D0` | Hash del nombre de API |

Puntos clave dentro de `main`:

| Dirección (Ghidra) | RVA | Instrucción | Para qué sirve |
|---|---|---|---|
| `14000101e` | `101E` | `mov edx, 0xEC0E4E8E` | Pide LoadLibraryA por hash |
| `140001028` | `1028` | *(justo después del call)* | **RAX = dirección de LoadLibraryA** |
| `140001044` | `1044` | `call descifrar` | RDX = bytes cifrados de "user32.dll" |
| `140001049` | `1049` | *(después del call)* | **RDI = "user32.dll" en claro** |
| `14000104c` | `104C` | `call rsi` | Llamada real a LoadLibraryA |
| `140001056` | `1056` | `mov edx, 0xBC4DA2A8` | Pide MessageBoxA por hash |
| `140001060` | `1060` | *(después del call)* | **RAX = dirección de MessageBoxA** |
| `140001068` | `1068` | `call hay_debugger` | Chequeo anti-debug |
| `14000106d` | `106D` | `test eax, eax` | **EAX = 1 si detectó debugger** |
| `14000106f` | `106F` | `je 1400010a2` | Sin debugger salta a los chequeos anti-VM; si no, señuelo |
| `1400010a2` | `10A2` | `call es_vm_cpuid` | Anti-VM 1 (CPUID) |
| `1400010a7` | `10A7` | `test eax, eax` | **EAX = 1 si CPUID dice "hypervisor"** |
| `1400010a9` | `10A9` | `je 1400010b4` | Sin hypervisor sigue; si no, "Error: plataforma no compatible" |
| `1400010b4` | `10B4` | `call es_vm_rdtsc` | Anti-VM 2 (timing con RDTSC) |
| `1400010b9` | `10B9` | `test eax, eax` | **EAX = 1 si CPUID tardó ≥ 501 ciclos** |
| `1400010bb` | `10BB` | `je 1400010df` | Rápido → secreto; lento → "Error: recurso no disponible" |
| `1400010f3` | `10F3` | `call descifrar` | Descifra el secreto (67 bytes) |
| `1400010f8` | `10F8` | *(después del call)* | **RDI = FLAG en claro** |

Datos en `.rdata`:

| Dirección | Contenido |
|---|---|
| `14002a000` | `2F 29 3F 28 69 68 74 3E 36 36` → "user32.dll" cifrado |
| `14002a00a` | `Todo normal por aca :)` (señuelo, en claro) |
| `14002a021` | `iat_demo` (título del señuelo y de los errores) |
| `14002a02a` | `Error: plataforma no compatible` (anti-VM 1) |
| `14002a04a` | `Error: recurso no disponible` (anti-VM 2) |
| `14002a070` | 67 bytes cifrados → el FLAG + la URL del "C2" |
| `14002a0b3` | `iat_demo - lo lograste` (en claro: ¡es una pista!) |

---

## 1. Consola: strings y objdump — triaje en 5 minutos

Antes de abrir cualquier herramienta gráfica, cinco comandos te dan el perfil de la muestra.
Es lo que corresponde a las slides **"Triaje por consola en cinco minutos"**, **"objdump ‑p"** y **"strings"**.

### Preparar la consola (una vez por ventana)

```powershell
$T = "C:\Sabyk\Reversing y Malware Analisis\Capacitacion-Evasion-IAT\tools"
$env:PATH = "$T\sysinternals;$env:PATH;$T\w64devkit\bin"
```

- `tools\sysinternals` → **Strings** de Sysinternals (`strings`, `strings64`). La primera vez pide aceptar la EULA: `strings -accepteula`.
- `tools\w64devkit\bin` → **GNU binutils**: `objdump`, `strings`, `nm`, los mismos que en Linux/REMnux.
- w64devkit va **al final** del PATH a propósito: trae su propio `find`, `sort`, etc. y si va primero tapa los de Windows.
  Así `strings` es el de Sysinternals; el GNU queda en `tools\w64devkit\bin\strings.exe` si lo querés.
- Solo dura lo que la ventana. En la VM, ajustá `$T` a donde copies `tools`.

### Paso 1 — Hash (¿es la muestra correcta?)

```powershell
certutil -hashfile .\iat_demo.exe SHA256     # o: Get-FileHash .\iat_demo.exe
```

### Paso 2 — Tipo de archivo y headers

```powershell
objdump -f .\iat_demo.exe
```

```
iat_demo.exe:     file format pei-x86-64
architecture: i386:x86-64, flags 0x0000012f:
HAS_RELOC, EXEC_P, HAS_LINENO, HAS_DEBUG, HAS_LOCALS, D_PAGED
start address 0x00000001400017e0
```

`pei-x86-64` = PE de 64 bits. `start address` es el **entry point**: el arranque del runtime de C, no `main`.

Más datos del header (están al principio de `objdump -p`):

```powershell
objdump -p .\iat_demo.exe | Select-Object -First 45
```

Fijate en: `ImageBase 0000000140000000`, `Subsystem 00000003 (Windows CUI)` (consola) y
`DllCharacteristics 00008160` con **`DYNAMIC_BASE`** = ASLR activo. Por eso en x64dbg usamos `mod.main()+RVA` y no direcciones fijas.

### Paso 3 — Secciones (¿cómo está armado?)

```powershell
objdump -h .\iat_demo.exe
```

Buscá nombres estándar (`.text`, `.rdata`, `.data`, `.pdata`, `.tls`, `.reloc`), `.text` marcada `CODE`
y nada raro tipo `UPX0`/`UPX1` o secciones sin nombre. Esta muestra **no está empacada** (DIE lo confirma por entropía en el paso 3 del guion).

### Paso 4 — Imports: la IAT en texto (lo central)

```powershell
objdump -p .\iat_demo.exe | findstr /c:"DLL Name"
```

```
	DLL Name: api-ms-win-crt-heap-l1-1-0.dll
	DLL Name: api-ms-win-crt-locale-l1-1-0.dll
	DLL Name: api-ms-win-crt-runtime-l1-1-0.dll
	DLL Name: api-ms-win-crt-stdio-l1-1-0.dll
	DLL Name: KERNEL32.dll
	DLL Name: api-ms-win-crt-environment-l1-1-0.dll
	DLL Name: api-ms-win-crt-math-l1-1-0.dll
	DLL Name: api-ms-win-crt-string-l1-1-0.dll
```

Contar las funciones importadas (cada una es una línea con `<none>` en la columna Ordinal):

```powershell
(objdump -p .\iat_demo.exe | Select-String "<none>").Count     # → 39
```

> En **cmd** sería `objdump -p iat_demo.exe | find /c "<none>"`. En PowerShell ese `find` falla porque PowerShell se come las comillas.

Ver la lista completa de una DLL (las de KERNEL32 son las únicas "de sistema"):

```powershell
objdump -p .\iat_demo.exe | Select-String "KERNEL32" -Context 0,12
```

Salen 10: `DeleteCriticalSection`, `EnterCriticalSection`, `GetLastError`, `InitializeCriticalSection`,
`LeaveCriticalSection`, `SetUnhandledExceptionFilter`, `Sleep`, `TlsGetValue`, `VirtualProtect`, `VirtualQuery`.
Todas las usa el runtime de C (MinGW), ninguna es de la lógica del programa.

La prueba en negativo:

```powershell
objdump -p .\iat_demo.exe | findstr /i "user32 MessageBox LoadLibrary GetProcAddress"
```

**No devuelve nada.** Y sin embargo, al ejecutarla aparece un MessageBox.

📝 **Anotá:** "39 imports en 8 DLLs, solo CRT + KERNEL32 básico. No importa user32 ni LoadLibrary/GetProcAddress, pero muestra una ventana → resuelve APIs en tiempo de ejecución."

### Paso 5 — Strings (¿qué texto deja ver?)

```powershell
strings -nobanner -n 6 .\iat_demo.exe | findstr /i "dll iat_demo todo"
```

```
/)?(iht>66Todo normal por aca :)
iat_demo
h`z2..*)`uu9ht6;8w9/()5t34,;63>u8?;954iat_demo - lo lograste
api-ms-win-crt-heap-l1-1-0.dll
api-ms-win-crt-locale-l1-1-0.dll
api-ms-win-crt-runtime-l1-1-0.dll
api-ms-win-crt-stdio-l1-1-0.dll
KERNEL32.dll
api-ms-win-crt-environment-l1-1-0.dll
api-ms-win-crt-math-l1-1-0.dll
api-ms-win-crt-string-l1-1-0.dll
iat_demo.pdb
```

Cómo leerlo:

| Línea | Qué te dice |
|---|---|
| `Todo normal por aca :)` / `iat_demo` | Texto y título de una ventana, en claro |
| `/)?(iht>66` pegado antes | **10 bytes ilegibles** = mismo largo que `user32.dll`. Candidato a XOR |
| ``h`z2..*)`uu9…954`` antes del título | Final de otro bloque cifrado (el principio tiene bytes no imprimibles y `strings` lo corta) |
| Solo las DLLs de la IAT | `user32.dll` no aparece en ningún lado del archivo |
| `iat_demo.pdb` | Nombre del proyecto de debug. En malware real la ruta del PDB puede delatar usuario o proyecto |

Variantes útiles:

| Para qué | Sysinternals (`strings`) | GNU (`w64devkit\bin\strings.exe`, Linux) |
|---|---|---|
| Largo mínimo | `-n 6` | `-n 6` |
| Mostrar offset en el archivo | `-o` (decimal) | `-t x` (hexa) |
| Unicode (UTF-16) | lo busca por defecto | `-e l` |
| Sin el banner | `-nobanner` | — |

```powershell
strings -nobanner -o -n 8 .\iat_demo.exe | findstr /i "todo"
```

```
165888:/)?(iht>66Todo normal por aca :)
```

165888 = `0x28800`, el inicio de `.rdata` en el archivo (lo viste en `objdump -h`, columna File off). Con ese offset vas al HxD o a CyberChef.

Otra búsqueda que vale la pena:

```powershell
strings -nobanner -n 6 .\iat_demo.exe | findstr /i "error"
```

Entre los mensajes del runtime de C aparecen dos que son del programa: `Error: plataforma no compatible` y
`Error: recurso no disponible`. Errores genéricos sin contexto, en un programa que "solo muestra una ventana",
suelen ser la salida de **chequeos de entorno** (anti-VM / anti-sandbox). Anotalo y confirmalo en el paso 6.

En una muestra real salen miles de líneas: filtrá con una lista de palabras clave
(`http`, `.dll`, `.exe`, `cmd`, `powershell`, `password`, `\\`) en vez de leerlas todas.

### Paso 6 — Huellas en el código, sin saber nada del binario

**La idea.** Hasta acá miramos lo que el binario *declara*: headers, imports, strings. Ahora vamos a mirar lo que el
código *hace*, sin Ghidra y **haciendo de cuenta que no sabemos nada**: ni nombres de funciones, ni hashes, ni claves.

El truco es empezar por búsquedas **genéricas**: instrucciones o accesos que salen de cómo funcionan Windows y la CPU,
no de esta muestra en particular. Por eso sirven para cualquier binario. Cada búsqueda nos da una dirección; leyendo
alrededor de esa dirección aparecen los valores **específicos** (hashes, claves, umbrales). Y recién al final buscamos
esos valores específicos en todo el binario.

```
genérico (PEB, rotaciones, xor, cpuid) → ¿en qué función cae? → leer esa zona → valores concretos → buscarlos en todo el binario
```

#### 6.0 Preparar: desensamblar una vez y aprender a leer una línea

```powershell
objdump -d -M intel .\iat_demo.exe | Set-Content -Encoding ascii .\iat_demo.asm
```

- `-d` desensambla el código. `-M intel` usa sintaxis Intel, la misma de Ghidra y x64dbg: **el destino va primero**
  (`mov rax, rbx` se lee "rax ← rbx").
- Salen unas **47.000 líneas**, casi todas del runtime de C, no de la muestra. Guardarlas en un archivo evita
  desensamblar de nuevo en cada búsqueda.
- `-Encoding ascii` importa: el `>` de PowerShell 5.1 graba en UTF-16 y después `findstr` no encuentra nada.

Una línea se lee así:

```
   14000111d:	65 48 8b 04 25 60 00 	mov    rax,QWORD PTR gs:0x60
   └ dirección  └ bytes de la instrucción   └ la instrucción
```

Las búsquedas las hacemos con `Select-String` sobre ese archivo. En pantalla, cada resultado aparece con el nombre
del archivo y el número de línea adelante:

```
iat_demo.asm:90:   14000111d:	65 48 8b 04 25 60 00 	mov    rax,QWORD PTR gs:0x60
```

En los ejemplos de abajo ese prefijo (`iat_demo.asm:90:`) está sacado para que se lea mejor. Cuando usamos
`-Context`, la línea que coincidió aparece marcada con `>` y las de contexto sin marca.

**¿En qué función cae una dirección?** El binario no trae nombres de funciones, pero todo PE de 64 bits trae la
sección `.pdata` con el inicio y el fin de cada función (Windows la usa para manejar excepciones). Es un mapa gratis:

```powershell
objdump -p .\iat_demo.exe | Select-String "Function Table" -Context 0,11
```

```
vma:			BeginAddress	 EndAddress	  UnwindData
 0000000140039000:	0000000140001000 000000014000110c 0000000140033cd0
 000000014003900c:	0000000140001110 000000014000116f 0000000140033ce0
 0000000140039018:	0000000140001170 0000000140001207 0000000140033cf0
 0000000140039024:	0000000140001210 000000014000129e 0000000140033d08
 0000000140039030:	00000001400012a0 00000001400012b8 0000000140033d10
 000000014003903c:	00000001400012c0 00000001400012d4 0000000140033d18
 0000000140039048:	00000001400012e0 0000000140001318 0000000140033d24
 0000000140039054:	0000000140001320 00000001400013c5 0000000140033d30
 0000000140039060:	00000001400013d0 0000000140001409 0000000140033d3c
 000000014003906c:	0000000140001410 0000000140001427 0000000140033d44
```

Si una dirección está entre `BeginAddress` y `EndAddress`, está dentro de esa función. A cada función la llamamos
por su inicio ("la función `1110`"), igual que Ghidra la llama `FUN_140001110`. La lista sigue con cientos de
funciones más, que son del runtime de C.

#### 6.1 ¿Lee el PEB a mano? → `gs:0x60`

```powershell
Select-String 'gs:0x60|fs:0x30' .\iat_demo.asm
```

```
   14000111d:	65 48 8b 04 25 60 00 	mov    rax,QWORD PTR gs:0x60
   1400012a4:	65 48 8b 0c 25 60 00 	mov    rcx,QWORD PTR gs:0x60
```

**Por qué sirve en cualquier muestra:** en Windows de 64 bits, `gs:0x60` es donde está la dirección del **PEB**, la
estructura con la información del proceso (en 32 bits es `fs:0x30`). Un programa normal no la lee directo: le pide
las cosas a las APIs, que la leen por dentro. Si el código la lee por su cuenta, quiere algo sin pedírselo a nadie:
la lista de DLLs cargadas (para no tener que importarlas) o el flag de "me están depurando".

Con la tabla de funciones: `14000111d` cae en la función `1110` y `1400012a4` cae en la función `12a0`. Leemos la primera:

```powershell
objdump -d -M intel --start-address=0x140001110 --stop-address=0x140001170 .\iat_demo.exe
```

Las líneas que importan, traducidas:

| Dirección | Instrucción | Qué significa |
|---|---|---|
| `14000111d` | `mov rax,QWORD PTR gs:0x60` | `rax` = dirección del PEB |
| `140001126` | `mov rbx,QWORD PTR [rax+0x18]` | PEB + `0x18` = `Ldr`, la información del loader |
| `14000112a` | `mov rdi,QWORD PTR [rbx+0x20]` | `Ldr` + `0x20` = primera DLL de la lista de módulos cargados |
| `140001140` | `mov rdi,QWORD PTR [rdi]` | pasar a la DLL siguiente (es un bucle) |
| `140001148` | `cmp QWORD PTR [rdi+0x50],0x0` | ¿esta DLL tiene nombre? |
| `14000114f` | `lea rcx,[rdi+0x48]` | `rcx` = el nombre de la DLL (1er argumento) |
| `140001153` | `call 0x140001320` | llama a otra función con ese nombre |
| `140001158` | `cmp eax,0x8fecd63f` | ¿el resultado es igual a este número fijo? |
| `14000115f` | `mov rsi,QWORD PTR [rdi+0x20]` | si es igual, guarda la dirección base de esa DLL |

En castellano: **recorre las DLLs cargadas, pasa el nombre de cada una por la función `1320` y compara el
resultado con un número fijo.** Pasar un texto por una función y compararlo con un número es calcular un **hash**:
busca una DLL sin escribir su nombre.

👉 **Primer valor específico, sacado del código: `0x8FECD63F`.** Todavía no sabemos qué DLL es.

La segunda función (`12a0`) es cortita:

```powershell
objdump -d -M intel --start-address=0x1400012a0 --stop-address=0x1400012b8 .\iat_demo.exe
```

```
   1400012a4:	65 48 8b 0c 25 60 00 	mov    rcx,QWORD PTR gs:0x60
   1400012af:	80 79 02 00          	cmp    BYTE PTR [rcx+0x2],0x0
   1400012b3:	0f 95 c0             	setne  al
```

Lee el **byte 2 del PEB** y devuelve 1 si no es cero. Ese byte es `BeingDebugged`: vale 1 cuando hay un debugger.
👉 **Anti-debug**, encontrado sin saber que estaba.

#### 6.2 ¿Calcula hashes? → rotaciones de bits

```powershell
Select-String '\s(ror|rol)\s' .\iat_demo.asm
```

```
   140001368:	c1 c0 13             	rol    eax,0x13
   140001389:	41 c1 c2 13          	rol    r10d,0x13
   1400013b9:	c1 c0 13             	rol    eax,0x13
   1400013f0:	c1 c0 13             	rol    eax,0x13
```

**Por qué sirve en cualquier muestra:** los algoritmos de hash que usa el malware para esconder nombres de APIs casi
siempre rotan bits. El más clásico es **ROR13** (rotar 13 a la derecha). Un programa común casi no rota.

¿Por qué dice `rol 0x13` y no `ror 0xd`? `0x13` es 19. Rotar 19 a la **izquierda** un número de 32 bits es lo mismo
que rotar 13 a la **derecha** (19 + 13 = 32). Es ROR13: el compilador eligió escribirlo al revés.

Con la tabla: las tres primeras caen en la función `1320` y la última en la función `13d0`. Son **dos funciones de
hash**. La `1320` ya la conocemos: es la que la función del PEB usa con nombres de DLL. ¿Quién usa la `13d0`?

```powershell
Select-String 'call\s+0x1400013d0' .\iat_demo.asm
```

```
   1400011c7:	e8 04 02 00 00       	call   0x1400013d0
```

`1400011c7` cae en la función `1170`. Si la leés, al principio usa `+0x3c` y `+0x88` sobre una dirección base:
son offsets del header PE que llevan a la **tabla de exports** de una DLL. O sea, la función `1170` recorre las
funciones que exporta una DLL, hashea cada nombre con la `13d0` y busca un hash. La vamos a llamar **"el resolver"**.

#### 6.3 ¿Qué APIs pide? → mirar quién llama al resolver

```powershell
Select-String 'call\s+0x140001170' .\iat_demo.asm -Context 1,0
```

```
   14000101e:	ba 8e 4e 0e ec       	mov    edx,0xec0e4e8e
>  140001023:	e8 48 01 00 00       	call   0x140001170
   140001056:	ba a8 a2 4d bc       	mov    edx,0xbc4da2a8
>  14000105b:	e8 10 01 00 00       	call   0x140001170
```

`-Context 1,0` muestra también **la línea anterior** a cada resultado (el `>` marca la línea que coincidió).

**Por qué mirar la línea anterior:** en Windows de 64 bits los primeros argumentos de una función van en `rcx`, `rdx`,
`r8` y `r9`, en ese orden. Justo antes de cada llamada al resolver se carga `edx` (el 2º argumento) con un número
fijo de 32 bits. Un número así, pasado a una función que compara hashes, **es el hash de la API que se busca**.

👉 **Dos valores específicos más: `0xEC0E4E8E` y `0xBC4DA2A8`.**

#### 6.4 Traducir los números a nombres

```powershell
python -I .\resolver_hashes.py 0xEC0E4E8E 0xBC4DA2A8 0x8FECD63F --modulos
```

```
0x8fecd63f  ->  (modulo) kernel32.dll
0xbc4da2a8  ->  user32.dll!MessageBoxA
0xec0e4e8e  ->  kernel32.dll!LoadLibraryA, kernelbase.dll!LoadLibraryA
```

El script calcula el ROR13 de todas las funciones que exportan las DLLs del sistema y se fija cuáles coinciden.
Ahora sí sabemos que **busca kernel32, pide `LoadLibraryA` y pide `MessageBoxA`**: la IAT real, la que no declaró.

En una muestra real, si no sabés qué algoritmo usa: **HashDB** prueba cientos de algoritmos conocidos. Cuidado:
consultar un hash en un servicio online le avisa a un tercero qué estás analizando. En casos sensibles, resolvelo en local.

#### 6.5 Recién ahora: buscar los valores específicos

```powershell
Select-String '0xec0e4e8e|0xbc4da2a8|0x8fecd63f' .\iat_demo.asm
```

```
   14000101e:	ba 8e 4e 0e ec       	mov    edx,0xec0e4e8e
   140001056:	ba a8 a2 4d bc       	mov    edx,0xbc4da2a8
   140001158:	3d 3f d6 ec 8f       	cmp    eax,0x8fecd63f
```

**Por qué buscarlos si ya los tenemos:** en una muestra grande el mismo hash puede aparecer en varios lugares (por
ejemplo, otra parte del código que resuelve la misma API). Esta búsqueda da **todos** los usos. Acá salen los mismos
tres que ya encontramos: no hay otros, y eso también es un dato para el informe.

> En **cmd** es igual con `findstr`: `findstr /i "0xec0e4e8e 0xbc4da2a8 0x8fecd63f" iat_demo.asm`.
> **Ojo:** este es el paso que en clase parece "magia" si se muestra solo. Los valores **no se adivinan**: salen de 6.1 y 6.3.

#### 6.6 ¿Cifra datos con XOR? → la clave sin saberla

Primer intento, cualquier `xor` con una constante chica:

```powershell
(Select-String 'xor\s+\w+,0x[0-9a-f]{1,2}$' .\iat_demo.asm).Count     # → 232
```

Son demasiados. Casi todos son `0x3f`, `0x1f`, `0xf`, `0x7f`, `0x1`... Esos números son **máscaras**: en binario
son todos unos (`0x3f` = `111111`) y el runtime de C los usa para cuentas con bits, no para cifrar. Los descartamos:

```powershell
Select-String 'xor\s+\w+,0x(?!(1|3|f|1f|3f|7f|ff)$)[0-9a-f]{1,2}$' .\iat_demo.asm
```

`(?!...)` en la expresión regular quiere decir "que **no** sea ninguno de estos".

```
   140001235:	41 80 f3 5a          	xor    r11b,0x5a
   140001243:	41 80 f3 5a          	xor    r11b,0x5a
   140001252:	41 80 f3 5a          	xor    r11b,0x5a
   140001261:	41 80 f3 5a          	xor    r11b,0x5a
   140001285:	41 80 f2 5a          	xor    r10b,0x5a
   140020863:	80 f1 37             	xor    cl,0x37
```

Cinco `xor` con el **mismo byte `0x5a`**, juntos, todos en la función `1210`: es un bucle que aplica XOR con `0x5A`
a cada byte. Son cinco porque el compilador "desenrolló" el bucle (4 bytes por vuelta + 1 para el resto).
El `xor cl,0x37` de `140020863` está lejísimos, en la zona del runtime de C: **no todo resultado es de la muestra**.

👉 **Clave XOR: `0x5A`.** ¿Qué descifra? Miramos quién llama a la función `1210`, con 4 líneas de contexto:

```powershell
Select-String 'call\s+0x140001210' .\iat_demo.asm -Context 4,0
```

```
   140001030:	48 8d 15 c9 8f 02 00 	lea    rdx,[rip+0x28fc9]        # 0x14002a000
   140001037:	48 8d 7d f5          	lea    rdi,[rbp-0xb]
   14000103b:	41 b8 0a 00 00 00    	mov    r8d,0xa
   140001041:	48 89 f9             	mov    rcx,rdi
>  140001044:	e8 c7 01 00 00       	call   0x140001210
   1400010df:	48 8d 15 8a 8f 02 00 	lea    rdx,[rip+0x28f8a]        # 0x14002a070
   1400010e6:	48 8d 7d b0          	lea    rdi,[rbp-0x50]
   1400010ea:	41 b8 43 00 00 00    	mov    r8d,0x43
   1400010f0:	48 89 f9             	mov    rcx,rdi
>  1400010f3:	e8 18 01 00 00       	call   0x140001210
```

Otra vez la regla de los argumentos (`rcx`, `rdx`, `r8`):

| Argumento | 1ª llamada | 2ª llamada | Qué es |
|---|---|---|---|
| `rdx` | `0x14002a000` | `0x14002a070` | **de dónde** lee los bytes cifrados (objdump ya calculó la dirección y la escribe después del `#`) |
| `r8d` | `0xa` = 10 | `0x43` = 67 | **cuántos** bytes |
| `rcx` | un buffer en la pila | otro buffer | **dónde** deja el resultado |

Vemos los primeros 10 bytes:

```powershell
objdump -s --start-address=0x14002a000 --stop-address=0x14002a00a .\iat_demo.exe
```

```
 14002a000 2f293f28 6968743e 3636               /)?(iht>66
```

Son los mismos 10 bytes ilegibles que viste en el paso 5. Con XOR `0x5A` en CyberChef (sección 6) dan `user32.dll`.
Los 67 bytes de `14002a070` son el otro dato cifrado.

#### 6.7 ¿Revisa si está en una VM? → instrucciones raras

```powershell
Select-String '\s(cpuid|rdtsc|sidt|sgdt|syscall)\b|int\s+0x2d' .\iat_demo.asm
```

```
   1400012ca:	0f a2                	cpuid
   1400012e5:	0f 31                	rdtsc
   1400012f6:	0f a2                	cpuid
   1400012f8:	0f 31                	rdtsc
```

**Por qué sirve en cualquier muestra:** son instrucciones que un programa común casi nunca usa:

| Instrucción | Qué hace | Para qué la usa el malware |
|---|---|---|
| `cpuid` | Pregunta datos de la CPU | El bit 31 de ECX dice "hay un hypervisor" → anti-VM |
| `rdtsc` | Lee el contador de ciclos de la CPU | Medir cuánto tarda algo: en VM o con debugger, todo tarda más |
| `sidt` / `sgdt` | Leen tablas internas de la CPU | Técnicas anti-VM viejas |
| `syscall` | Llama al kernel directo | Saltear `ntdll` y los hooks del EDR |
| `int 0x2d` | Interrupción de debug | Truco anti-debug |

Con la tabla: el primer `cpuid` está en la función `12c0` y el par `rdtsc` → `cpuid` → `rdtsc` en la función `12e0`.
Leemos la segunda:

```powershell
objdump -d -M intel --start-address=0x1400012e0 --stop-address=0x140001318 .\iat_demo.exe
```

Lee el contador, ejecuta `cpuid`, lee el contador de nuevo, resta, y al final:

```
   14000130b:	49 81 f8 f5 01 00 00 	cmp    r8,0x1f5
   140001312:	0f 93 c0             	setae  al
```

`0x1f5` = **501**: devuelve 1 si `cpuid` tardó 501 ciclos o más. En una VM, `cpuid` lo atiende el hypervisor y tarda mucho más.
👉 **Valor específico: umbral de 501 ciclos.** ¿Qué pasa cuando estas funciones devuelven 1?

```powershell
Select-String 'call\s+0x1400012[ce]0' .\iat_demo.asm -Context 0,2
```

```
>  1400010a2:	e8 19 02 00 00       	call   0x1400012c0
   1400010a7:	85 c0                	test   eax,eax
   1400010a9:	74 09                	je     0x1400010b4
>  1400010b4:	e8 27 02 00 00       	call   0x1400012e0
   1400010b9:	85 c0                	test   eax,eax
   1400010bb:	74 22                	je     0x1400010df
```

`test eax,eax` + `je` = "si devolvió 0, saltá". Si devuelve 1 no salta y sigue hacia los mensajes `Error:` del paso 5.
Fijate el destino del segundo salto: `1400010df` es justo donde se prepara el descifrado de los 67 bytes (6.6).
**El secreto está detrás de los chequeos anti-VM.** Esos dos `je` son los que se parchean en x64dbg (ejercicio 6).

#### Resumen: lo que sacamos sin saber nada

| Buscamos (genérico) | Por qué sirve en cualquier muestra | Encontramos (específico) |
|---|---|---|
| `gs:0x60` / `fs:0x30` | Ahí guarda Windows el PEB | PEB walking con hash de módulo `0x8FECD63F`; anti-debug por `BeingDebugged` |
| `ror` / `rol` | Los hashes de nombres de API rotan bits | Dos funciones ROR13 y el resolver (`1170`) |
| La línea antes de `call` al resolver | Los argumentos van en `rcx`, `rdx`, `r8`, `r9` | Hashes `0xEC0E4E8E` y `0xBC4DA2A8` → `LoadLibraryA`, `MessageBoxA` |
| `xor` con constante que no es máscara | Cifrado simple byte a byte | Clave `0x5A`; datos en `14002a000` (10 bytes) y `14002a070` (67 bytes) |
| `cpuid`, `rdtsc`, `sidt`, `syscall`… | Instrucciones raras en programas comunes | Bit de hypervisor y umbral de 501 ciclos, antes del secreto |

> `nm` no sirve acá: el binario no trae tabla de símbolos (`nm: iat_demo.exe: no symbols`). Por eso usamos la tabla
> de funciones de `.pdata`, y por eso Ghidra muestra `FUN_...`.

📝 **Anotá:** "Sin conocer la muestra: lee el PEB → PEB walking + anti-debug. `rol 0x13` → ROR13; hashes
`0x8FECD63F` (kernel32), `0xEC0E4E8E` (LoadLibraryA), `0xBC4DA2A8` (MessageBoxA). XOR `0x5A` sobre datos en
`14002a000` y `14002a070`. `cpuid`/`rdtsc` → anti-VM (umbral 501 ciclos) que protege el secreto."

### Equivalencias en Linux / REMnux

| Windows (este curso) | Linux |
|---|---|
| `certutil -hashfile x SHA256` | `sha256sum x` |
| `objdump -f/-h/-p/-d x` | igual |
| `strings -n 6 x` | `strings -n 6 x` (y `-e l` para Unicode) |
| `findstr /i "a b"` | `grep -i -E "a\|b"` |
| — | `file x` → tipo de archivo; `rabin2 -i x` → imports |

---

## 2. PEStudio — ¿qué declara?

1. Arrastrá `iat_demo.exe` a PEStudio.
2. **indicators**: mirá qué marca como sospechoso.
3. **libraries**: anotá las DLLs. Vas a ver `KERNEL32.dll` y varias `api-ms-win-crt-*`. **No hay `user32.dll`.**
4. **imports**: ~39 funciones, todas del runtime de C. Buscá `MessageBoxA`, `LoadLibraryA` o `GetProcAddress`: **no están**.
5. **strings**: aparece `Todo normal por aca :)` y `iat_demo - lo lograste`. **No** aparece `user32.dll` ni nada con `FLAG` o `http`.

📝 **Anotá:** "Muestra una ventana (MessageBox) pero no importa user32 → resuelve APIs dinámicamente."

## 3. Detect It Easy (DIE) — ¿está empacada?

1. Abrí el binario: mirá compilador/linker detectado.
2. Botón **Entropy**: total ~6,4; `.text` 6,42. **No está empacada** (empacado sería > 7,2).

📝 **Anotá:** "No empacada. La evasión está en el código, no en un packer."

## 4. FLOSS y capa (línea de comandos)

```powershell
floss.exe .\iat_demo.exe
```

Fijate la sección de **decoded strings**: FLOSS emula funciones de descifrado y *puede* recuperar `user32.dll` y el FLAG solo. Si lo hace, ya tenés el resultado del XOR sin abrir un desensamblador.

```powershell
capa.exe .\iat_demo.exe
capa.exe -vv .\iat_demo.exe
```

Con `-vv` te da **direcciones**. Buscá reglas del estilo *access PEB ldr_data*, *resolve function by parsing PE exports*, *encode data using XOR* y *check for PEB BeingDebugged flag* (los nombres exactos dependen de la versión de capa). Cruzá las direcciones con el mapa de arriba.

## 5. Ghidra — ¿cómo lo esconde?

> Verificado con Ghidra 12.2 (análisis por defecto) sobre el binario del curso **con anti-VM**
> (SHA-256 `C25D3073…43E9E0`): nombres de funciones, instrucciones, referencias y pseudo-C de esta sección.
> Ghidra escribe las instrucciones en mayúsculas y los saltos `je` como **`JZ`**: es la misma instrucción.

### Cargar
1. `File > New Project` → Non-Shared → nombre `iat_demo`.
2. `File > Import File` → `iat_demo.exe` → OK (detecta PE x86:LE:64).
3. Doble clic en el archivo → **Analyze? Yes** → opciones por defecto → **Analyze**.

### Navegar
| Acción | Cómo |
|---|---|
| Ir a una dirección | `G` → `140001000` |
| Ver pseudo-C | Ventana **Decompile** (derecha) |
| Renombrar función/variable | Clic sobre el nombre → `L` |
| Ver quién llama a algo | Clic derecho → **References > Show References to** |
| Grafo de la función | `Window > Function Graph` |
| Strings legibles | `Window > Defined Strings` |

### Ejercicio A — Encontrar el API hashing
Igual que en el paso 6 de consola: **no sabemos los hashes**, arrancamos por lo genérico.

1. `Search > Program Text` → buscá `ROL` (marcá **All Fields**). Caés en `FUN_1400013d0` (y en `FUN_140001320`):
   funciones que rotan bits = candidatas a hash.
2. Parado en `FUN_1400013d0`: clic derecho → **References > Show References to** → la llama `FUN_140001170`.
   Renombrala (`L`) a **`resolver_api`**.
3. **References > Show References to** sobre `resolver_api` → dos llamadas desde `main`
   (`140001023` y `14000105b`). Justo antes de cada `CALL` hay un `MOV EDX,0x…`:
   ahí aparecen **`0xEC0E4E8E`** (`14000101e`) y **`0xBC4DA2A8`** (`140001056`). Esos son los hashes.
4. Ahora sí, para ver si se usan en otro lado: `Search > For Scalars` → **Specific Scalar** → `0xEC0E4E8E`.
   Repetí con `0xBC4DA2A8` y con `0x8FECD63F` (este último lo vas a encontrar en el ejercicio C, en `140001158`).
5. Entrá a `resolver_api`. En el pseudo-C vas a ver los offsets del PE:
   - `+0x3c` → `e_lfanew`
   - `+0x88` → RVA del Export Directory
   - `+0x18` NumberOfNames · `+0x20` AddressOfNames · `+0x24` AddressOfNameOrdinals · `+0x1c` AddressOfFunctions
6. Dentro del bucle está el `call FUN_1400013d0` → renombrala **`ror13`**. Adentro está `ROL EAX,0x13`: **rotar 19 a la izquierda = rotar 13 a la derecha**. Es ROR13 (el compilador eligió `rol`).
7. Bonus: clic derecho sobre la constante → **Set Equate** (`E`) → `H_LoadLibraryA`. El listado queda legible.

### Ejercicio B — Traducir los hashes

```powershell
python -I .\resolver_hashes.py 0xEC0E4E8E 0xBC4DA2A8 0x8FECD63F --modulos
```

Esperado: `kernel32!LoadLibraryA`, `user32!MessageBoxA`, `(modulo) kernel32.dll`.

### Ejercicio C — PEB walking
1. `G` → `140001110` → renombrá **`buscar_modulo`**.
2. Leé las tres primeras líneas útiles:
   ```
   mov rax, qword ptr gs:[0x60]   ; PEB
   mov rbx, qword ptr [rax+0x18]  ; PEB->Ldr
   mov rdi, qword ptr [rbx+0x20]  ; Ldr->InMemoryOrderModuleList.Flink
   ```
3. En el bucle: `[rdi+0x50]` es el **Buffer del nombre de la DLL** y `[rdi+0x20]` es la **base de la DLL**. Los offsets son 0x10 menores que en `LDR_DATA_TABLE_ENTRY` porque la lista apunta al campo `InMemoryOrderLinks`, no al inicio de la estructura.
4. El `call FUN_140001320` → renombrá **`ror13_modulo`**. Pasa el nombre a minúsculas antes de hashear:
   - En el **listado**: `LEA …,[…-0x41]`, `CMP …,0x1a`, `OR …,0x20`.
   - En el **pseudo-C**: `(uVar5 - 0x41)`, `0x19 < …` y `| 0x20`.

   Es lo mismo escrito de dos formas: `0x41` es la `'A'`, y restar `0x41` y comparar con 26 (`0x1a`, o "mayor que 25" = `0x19 <`)
   pregunta "¿es una letra de la A a la Z?". Si lo es, `| 0x20` la pasa a minúscula. También vas a ver `<< 0x13 | >> 0xd`: la rotación.

### Ejercicio D — XOR y anti-debug
1. `G` → `140001210` → **`descifrar`**. Abrí el **Function Graph**: el compilador *desenrolló* el bucle (4 `xor r11b, 0x5a` seguidos + un bucle final para el resto). Clave: **`0x5A`**.
2. `G` → `1400012a0` → **`hay_debugger`**: `GS:[0x60]` y compara el byte en `+2` con 0. Es `PEB->BeingDebugged`.
   El pseudo-C ya lo dice con nombre: `return *(char *)((longlong)ProcessEnvironmentBlock + 2) != '\0';`
3. Volvé a `main` y ubicá `14000106f JZ 0x1400010a2`: si EAX = 0 (sin debugger) salta a los chequeos anti-VM; si no, sigue al señuelo.
4. `G` → `14002a000`: ahí están los bytes cifrados. Seleccioná 10 bytes → clic derecho → **Copy Special > Byte String**.

### Ejercicio E — Anti-VM
1. Pista desde las strings: `Window > Defined Strings` → `Error: plataforma no compatible` y `Error: recurso no disponible`.
   Clic derecho → **References > Show References to** → te lleva a `main`, justo después del anti-debug.
2. `G` → `1400012c0` → renombrá **`es_vm_cpuid`**. Es corta: `MOV EAX,0x1` → `CPUID` → `MOV EAX,ECX` → `SHR EAX,0x1f`.
   CPUID con EAX = 1 devuelve en el **bit 31 de ECX** el flag *"hypervisor present"*. El pseudo-C se ve así:
   ```c
   lVar1 = cpuid_Version_info(1);
   return *(uint *)(lVar1 + 0xc) >> 0x1f;
   ```
   Ghidra representa el resultado de CPUID como 4 valores seguidos (EAX, EBX, EDX, ECX): `+ 0xc` es **ECX**, y `>> 0x1f` se queda con el bit 31.
3. `G` → `1400012e0` → renombrá **`es_vm_rdtsc`**. En el listado: `RDTSC` → `CPUID` → `RDTSC`, resta, `CMP R8,0x1f5`.
   En el pseudo-C la resta queda rara (el compilador la armó en partes), pero lo importante está al principio y al final:
   ```c
   uVar1 = rdtsc();
   cpuid_basic_info(0);
   uVar2 = rdtsc();
   return 500 < ( ...diferencia entre uVar2 y uVar1... );
   ```
   `500 <` en el pseudo-C y `0x1f5` (= 501) en el listado dicen lo mismo: si CPUID tardó 501 ciclos o más, "estoy en una VM"
   (en una VM, CPUID provoca un *VM exit* y tarda mucho más).
4. Los dos saltos que importan están en `main`: `1400010a9 JZ` (después del CPUID) y `1400010bb JZ` (después del timing).
5. Mensajes de error genéricos a propósito: la muestra no dice *qué* detectó. Lo mismo hace el malware real.

> En `es_vm_cpuid` y `es_vm_rdtsc` el pseudo-C arranca con `/* WARNING: Removing unreachable block ... */`.
> Es normal: Ghidra no sabe qué devuelve `CPUID` y simplifica un camino. No es un error del análisis ni de la muestra.

## 6. CyberChef — descifrar sin ejecutar

Receta: **From Hex** (Delimiter: Auto) → **XOR** (Key: `5A`, formato **HEX**).

Input 1:
```
2F 29 3F 28 69 68 74 3E 36 36
```

Input 2 (el secreto, 67 bytes en `14002a070`):
```
1C 16 1B 1D 21 13 1B 0E 05 08 1F 09 0F 1F 16 0E 1B 05 02 15 08 05 08 15 0E 15 27 50 19 68 60 7A 32 2E 2E 2A 29 60 75 75 39 68 74 36 3B 38 77 39 2F 28 29 35 74 33 34 2C 3B 36 33 3E 75 38 3F 3B 39 35 34
```

---

## 7. x64dbg desde cero — verlo pasar en vivo

### La interfaz (pestaña **CPU**)

```
┌──────────────────────────────┬──────────────────┐
│ DESENSAMBLADO                │ REGISTROS        │
│ (instrucción actual en RIP)  │ RAX, RCX… flags  │
├──────────────────────────────┼──────────────────┤
│ DUMP (memoria en hex+ASCII)  │ STACK (pila)     │
└──────────────────────────────┴──────────────────┘
 Command: ____________________   ← barra de comandos abajo de todo
```

### Atajos que vas a usar todo el tiempo

| Tecla | Acción |
|---|---|
| `F9` | Correr hasta el próximo breakpoint |
| `F7` | Step **into** (entra a los `call`) |
| `F8` | Step **over** (ejecuta el `call` entero) |
| `Ctrl+F9` | Correr hasta el `ret` de la función actual |
| `F2` | Poner/quitar breakpoint en la línea seleccionada |
| `F4` | Correr hasta la línea seleccionada |
| `Ctrl+G` | Ir a dirección/expresión |
| `Ctrl+F2` | Reiniciar el proceso |
| `Espacio` | Ensamblar (modificar) la instrucción seleccionada |
| `Alt+B` | Ver lista de breakpoints |

### Configuración inicial (una vez)
1. Abrí **x64dbg** (la de 64 bits, **no** x32dbg).
2. `Options > Preferences > Events`: dejá marcado **Entry Breakpoint**. Así para en el entry point del programa.
3. `File > Open` (`F3`) → `iat_demo.exe`. Va a parar primero en `ntdll` (System breakpoint). `F9` hasta llegar al **EntryPoint** (lo dice abajo en la barra de estado).
   *Si para en un "TLS Callback", es normal (el runtime de C los usa): `F9` otra vez.*

> **Por qué `mod.main()+...`:** con ASLR la base cambia en cada ejecución. `mod.main()` es la base del ejecutable; en x64dbg los números son hexadecimales por defecto. Así los comandos sirven siempre.

---

### Ejercicio 1 — Llegar a `main`

En la barra **Command**:
```
bp mod.main()+1000
```
`F9` → estás en el `push rbp` de `main`. Recorrelo con `F8` mirando cómo avanza RIP; no entres todavía a nada.

### Ejercicio 2 — Ver el PEB walking en vivo

```
bp mod.main()+1158
```
`F9`. Estás en `cmp eax, 0x8fecd63f` dentro de `buscar_modulo`. En la barra de comandos:
```
dump [rdi+50]
```
El DUMP muestra el **nombre UNICODE** del módulo que está revisando (con puntos entre letras: es UTF-16). EAX tiene su hash.
- 1ª vez: `iat_demo.exe` (hash ≠) → `F9`
- 2ª vez: `ntdll.dll` → `F9`
- 3ª vez: `KERNEL32.DLL` → EAX = **`8FECD63F`** ✔ encontró kernel32.

Para comprobar la base: `F8` dos veces (pasa `mov rsi, [rdi+20]`) y compará RSI con la base de kernel32 en la pestaña **Memory Map** o **Symbols**.

### Ejercicio 3 — Atrapar las APIs resueltas (la IAT "real")

```
bp mod.main()+1028
bp mod.main()+1060
```
`F9` → en el panel de **registros**, al lado de RAX, x64dbg escribe **`<kernel32.LoadLibraryA>`**.
`F9` → RAX = **`<user32.MessageBoxA>`**.

👉 Esta es la IAT que la muestra no declaró. Anotala en el informe.

### Ejercicio 4 — Ver la string descifrada

Antes y después del descifrado:
```
bp mod.main()+1044
bp mod.main()+1049
```
(Reiniciá con `Ctrl+F2` si ya pasaste esa parte.)
- En `+1044`: `dump rdx` → bytes cifrados `2F 29 3F 28 ...` (basura).
- `F9` → en `+1049`: `dump rdi` → **`user32.dll`** en claro. x64dbg también lo muestra al lado de RDI.
- `F8` hasta el `call rsi` (`+104C`): RCX apunta a "user32.dll" → es `LoadLibraryA("user32.dll")`.

### Ejercicio 5 — El anti-debug (lo más vistoso)

**a) Ver el flag que nos delata.** En la barra de comandos:
```
dump peb()
```
El **3er byte** del DUMP (offset +2) es `BeingDebugged` = **`01`**.

**b) Dejar que nos detecte.** Sacá todos los breakpoints (`bc`), reiniciá (`Ctrl+F2`) y corré con `F9` hasta el final → aparece **"Todo normal por aca :)"**. El señuelo.

**c) Burlarlo — 3 formas** (de la más simple a la más "profesional"):

1. **Cambiar el registro** (no toca memoria):
   ```
   bp mod.main()+106D
   ```
   `F9` → estás en `test eax, eax` con EAX = 1. En la barra de comandos:
   ```
   eax=0
   ```
   `F9` → ya no sale el señuelo: sale **"Error: plataforma no compatible"**. Pasaste el anti-debug; ahora te frena el anti-VM (ejercicio 6).
   *(Alternativa con el mouse: en el panel de registros, doble clic sobre el flag **ZF** después del `test` para invertirlo.)*

2. **Borrar el flag en el PEB** (ataca la causa): reiniciá, y apenas pare en el entry point:
   ```
   dump peb()
   ```
   En el DUMP, seleccioná el 3er byte (`01`) → `Ctrl+E` (Edit) → escribí `00` → OK. `F9` → otra vez el error del anti-VM, señal de que el anti-debug ya no te ve.

3. **ScyllaHide** (lo que se usa con malware real): `Plugins > ScyllaHide > Options` → marcá **BeingDebugged** (o elegí un perfil completo) → OK → `Ctrl+F2`. `F9` → pasa el anti-debug sin tocar nada a mano (y te frena el anti-VM).

**d) Parche del salto (opcional):** `Ctrl+G` → `mod.main()+106F` → `Espacio` → reemplazá `je` por `jmp` (misma dirección destino) → OK. El parche queda **solo en memoria**. Para guardarlo: `File > Patch file` → **siempre con otro nombre**, nunca sobre la evidencia, y registrá la dirección parcheada.

### Ejercicio 6 — El anti-VM (CPUID y RDTSC)

Con el anti-debug ya burlado (cualquier forma del ejercicio 5), la muestra todavía no muestra el FLAG.

**a) Ver el chequeo 1 (CPUID).**
```
bp mod.main()+10A7
```
`F9` → acabás de volver de `es_vm_cpuid` y **EAX = 1**: la CPU dice "hay un hypervisor".
Pasa en cualquier VM (VMware, VirtualBox, Hyper-V) y **también en un Windows 11 con Hyper-V/VBS activo, aunque no sea una VM**
(lo comprobamos en la máquina de preparación). Es un falso positivo que el malware real acepta sin problema.

```
eax=0
```

**b) Ver el chequeo 2 (timing).** `F9` sin más → sale **"Error: recurso no disponible"**. Reiniciá (`Ctrl+F2`), repetí lo anterior y agregá:
```
bp mod.main()+10B9
```
En `+10B9` **EAX = 1**: el `cpuid` entre los dos `rdtsc` tardó 501 ciclos o más.
En la máquina de preparación (Windows con Hyper-V) tardó ~1500 ciclos **siempre**: con hypervisor, CPUID es lento.
Y si recorrés `es_vm_rdtsc` con `F7`/`F8`, también falla: un humano paso a paso es lentísimo para la CPU.

```
eax=0
```
`F9` → **"iat_demo - lo lograste"** con el FLAG. 🎉

**c) Parche permanente (para no repetirlo en cada corrida):**
`Ctrl+G` → `mod.main()+10A9` → `Espacio` → `je` → `jmp` (mismo destino). Lo mismo en `mod.main()+10BB`.
Con estos dos parches + ScyllaHide (o el parche de `+106F`) la muestra corre derecho al FLAG.
`File > Patch file` → **siempre con otro nombre** y anotá las tres direcciones parcheadas en el informe.

> ScyllaHide **no** resuelve esto: oculta el debugger, no la VM. Contra el anti-VM se parchea, o se cambia la configuración del hypervisor.

### Ejercicio 7 — Leer el secreto de la memoria

Con los bypass anteriores activos (anti-debug + anti-VM):
```
bp mod.main()+10F8
```
`F9` → `dump rdi` → `FLAG{IAT_RESUELTA_XOR_ROTO}` y `C2: https://c2.lab-curso.invalid/beacon`.

👉 Así se sacan los IOCs de una muestra real: se deja que el malware descifre y se lee la memoria en el momento justo.

### Comandos útiles extra

| Comando | Qué hace |
|---|---|
| `bp LoadLibraryA` | Breakpoint en la API (ves el argumento en RCX) |
| `bc` | Borra todos los breakpoints |
| `bplist` | Lista los breakpoints en el log |
| `dump <expr>` | Muestra esa dirección en el DUMP |
| `disasm <expr>` | Muestra esa dirección en el desensamblado |
| `peb()` / `teb()` | Dirección del PEB / TEB del proceso |
| `mod.main()` | Base del ejecutable |
| `[addr]` | Lee el puntero guardado en `addr` |

---

## 8. WinDbg (bonus) — el PEB con nombres de campos

Lo mejor para *explicar* la estructura en clase.

```
.symfix
.reload
dt ntdll!_PEB @$peb
```
Vas a ver `BeingDebugged : 0x1 ''`, `Ldr : 0x...`, `NtGlobalFlag`, etc.

```
!peb
db @$peb+2 L1
eb @$peb+2 0
dx -r1 @$peb->Ldr
bp iat_demo+0x1028
g
ln @rax
```
- `!peb`: resumen con la lista de módulos cargados (lo mismo que recorre la muestra).
- `eb @$peb+2 0`: equivalente al bypass 2 de x64dbg.
- `ln @rax`: nombre del símbolo en esa dirección → algo como `KERNEL32!LoadLibraryAStub` (el sufijo depende de la versión de Windows).

---

## 9. Checklist del mini-informe

- [ ] SHA-256 de la muestra
- [ ] Imports declarados vs. APIs realmente usadas (`LoadLibraryA`, `MessageBoxA`)
- [ ] Algoritmo de hash (ROR13) y constantes encontradas
- [ ] Técnica de ubicación de módulos (PEB walking, `gs:[60h]` → `+18h` → `+20h`)
- [ ] Clave XOR (`0x5A`) y strings descifradas
- [ ] Anti-debug (PEB.BeingDebugged) y cómo se neutralizó (herramienta + dirección)
- [ ] Anti-VM: CPUID bit de hypervisor + timing RDTSC/CPUID (umbral 501 ciclos), y cómo se neutralizó
- [ ] IOC: `c2.lab-curso.invalid` (didáctico)
- [ ] ATT&CK: T1027.007, T1027, T1140, T1622, T1497.001 (opcional: T1497.003 para el timing)

## Si algo sale mal

| Problema | Solución |
|---|---|
| El proceso terminó | `Ctrl+F2` reinicia; los breakpoints se mantienen |
| El breakpoint no para | ¿Ya pasaste por ahí? Reiniciá. ¿Escribiste `mod.main()+...`? |
| Las direcciones de x64dbg no coinciden con Ghidra | Normal (ASLR). Usá `mod.main()+RVA` |
| x64dbg no muestra el símbolo al lado de RAX | `Ctrl+G` → `rax` y mirá la etiqueta en el desensamblado |
| Siempre sale el señuelo | ScyllaHide no se aplicó: reiniciá después de cambiar las opciones |
| Sale "Error: plataforma no compatible" | Es el anti-VM 1 (CPUID). Ejercicio 6 a) |
| Sale "Error: recurso no disponible" | Es el anti-VM 2 (timing). Ejercicio 6 b). No lo recorras paso a paso: poné el breakpoint en `+10B9` y `F9` |
| Sin debugger, doble clic, sale un error | Normal en VM o con Hyper-V: los chequeos anti-VM corren igual sin debugger. Para ver el FLAG sin parchear (solo instructor): `lab/iat_demo_sin_antivm.exe` |
