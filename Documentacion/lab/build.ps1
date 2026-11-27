# Compila la muestra didáctica con zig (como compilador de C).
# -O1 y sin vectorizar para que el desensamblado coincida con el guion y las slides.
# NO compilar a mano sin estos flags: un build de debug cambia todas las direcciones.
$ErrorActionPreference = 'Stop'
Set-Location $PSScriptRoot
$flags = @('-target', 'x86_64-windows-gnu', '-O1', '-fno-vectorize', '-fno-slp-vectorize')

# 1) Binario del curso (con anti-debug + anti-VM). Es el que se reparte.
zig cc @flags iat_demo.c -o iat_demo.exe

# 2) Copia SOLO para el instructor: sin los chequeos anti-VM (muestra el FLAG con doble clic
#    en una VM o en un Windows con Hyper-V). El anti-debug sigue activo. No repartir.
zig cc @flags -DSIN_ANTIVM iat_demo.c -o iat_demo_sin_antivm.exe

Remove-Item iat_demo.pdb, iat_demo_sin_antivm.pdb -ErrorAction SilentlyContinue
Get-FileHash iat_demo.exe, iat_demo_sin_antivm.exe -Algorithm SHA256 | Format-Table Hash, Path -AutoSize
