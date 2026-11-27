#!/usr/bin/env python3
"""
resolver_hashes.py — Traduce hashes de API (ROR13) a nombres de función.

Recorre la export table de las DLLs de System32 (sin dependencias externas),
calcula el ROR13 de cada nombre y busca coincidencias con los hashes dados.
Funciona 100 % local: no consulta ningún servicio externo.

Uso:
    python resolver_hashes.py 0xEC0E4E8E 0xBC4DA2A8
    python resolver_hashes.py 0x8FECD63F --modulos          # hashes de nombres de DLL
    python resolver_hashes.py 0x1234ABCD --dll C:\\ruta\\otra.dll
"""
import argparse
import os
import struct
import sys

DLLS_POR_DEFECTO = [
    "kernel32.dll", "kernelbase.dll", "ntdll.dll", "user32.dll", "advapi32.dll",
    "ws2_32.dll", "wininet.dll", "winhttp.dll", "shell32.dll", "crypt32.dll",
]


def ror13(datos: bytes) -> int:
    h = 0
    for c in datos:
        h = ((h >> 13) | (h << 19)) & 0xFFFFFFFF
        h = (h + c) & 0xFFFFFFFF
    return h


def nombres_exportados(ruta: str):
    with open(ruta, "rb") as f:
        data = f.read()

    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("no es un PE")

    n_secciones = struct.unpack_from("<H", data, pe + 6)[0]
    tam_opcional = struct.unpack_from("<H", data, pe + 20)[0]
    opt = pe + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    dir_datos = opt + (112 if magic == 0x20B else 96)
    exp_rva, _ = struct.unpack_from("<II", data, dir_datos)
    if exp_rva == 0:
        return

    secciones = []
    base_sec = opt + tam_opcional
    for i in range(n_secciones):
        vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", data, base_sec + 40 * i + 8)
        secciones.append((va, max(vsize, rawsize), rawptr))

    def rva_a_offset(rva):
        for va, tam, raw in secciones:
            if va <= rva < va + tam:
                return rva - va + raw
        raise ValueError(f"RVA fuera de secciones: {rva:#x}")

    ed = rva_a_offset(exp_rva)
    n_nombres = struct.unpack_from("<I", data, ed + 24)[0]
    tabla = rva_a_offset(struct.unpack_from("<I", data, ed + 32)[0])
    for i in range(n_nombres):
        off = rva_a_offset(struct.unpack_from("<I", data, tabla + 4 * i)[0])
        yield data[off:data.index(b"\0", off)]


def main():
    ap = argparse.ArgumentParser(description="Traduce hashes ROR13 a nombres de API")
    ap.add_argument("hashes", nargs="+", help="hashes en hex, p. ej. 0xEC0E4E8E")
    ap.add_argument("--dll", action="append", help="DLL extra a recorrer (repetible)")
    ap.add_argument("--modulos", action="store_true",
                    help="también probar nombres de DLL en minúsculas (PEB walking)")
    args = ap.parse_args()

    buscados = {int(h, 16) for h in args.hashes}
    sys32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
    rutas = [os.path.join(sys32, d) for d in DLLS_POR_DEFECTO] + (args.dll or [])

    encontrados = {}
    for ruta in rutas:
        nombre_dll = os.path.basename(ruta).lower()
        if args.modulos and ror13(nombre_dll.encode()) in buscados:
            encontrados.setdefault(ror13(nombre_dll.encode()), []).append(f"(modulo) {nombre_dll}")
        try:
            for nombre in nombres_exportados(ruta):
                h = ror13(nombre)
                if h in buscados:
                    encontrados.setdefault(h, []).append(f"{nombre_dll}!{nombre.decode()}")
        except (OSError, ValueError) as e:
            print(f"[!] {ruta}: {e}", file=sys.stderr)

    for h in sorted(buscados):
        res = encontrados.get(h)
        print(f"{h:#010x}  ->  {', '.join(res) if res else 'sin coincidencia'}")


if __name__ == "__main__":
    main()
