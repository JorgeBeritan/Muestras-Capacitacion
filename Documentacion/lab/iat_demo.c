/*
 *   zig cc -target x86_64-windows-gnu -O1 -fno-vectorize -fno-slp-vectorize iat_demo.c -o iat_demo.exe
 */
#include <windows.h>
#include <stdint.h>
#include <intrin.h>

/* ---- Hashes ROR13 (ver resolver_hashes.py) ---- */
#define H_KERNEL32     0x8FECD63Fu   /* "kernel32.dll" en minúsculas */
#define H_LOADLIBRARYA 0xEC0E4E8Eu
#define H_MESSAGEBOXA  0xBC4DA2A8u

#define XOR_KEY 0x5A

/* "user32.dll" ^ 0x5A */
static const unsigned char ENC_USER32[] = {
    0x2F, 0x29, 0x3F, 0x28, 0x69, 0x68, 0x74, 0x3E, 0x36, 0x36
};

/* "FLAG{IAT_RESUELTA_XOR_ROTO}\nC2: https://c2.lab-curso.invalid/beacon" ^ 0x5A */
static const unsigned char ENC_SECRET[] = {
    0x1C, 0x16, 0x1B, 0x1D, 0x21, 0x13, 0x1B, 0x0E, 0x05, 0x08, 0x1F, 0x09, 0x0F, 0x1F,
    0x16, 0x0E, 0x1B, 0x05, 0x02, 0x15, 0x08, 0x05, 0x08, 0x15, 0x0E, 0x15, 0x27, 0x50,
    0x19, 0x68, 0x60, 0x7A, 0x32, 0x2E, 0x2E, 0x2A, 0x29, 0x60, 0x75, 0x75, 0x39, 0x68,
    0x74, 0x36, 0x3B, 0x38, 0x77, 0x39, 0x2F, 0x28, 0x29, 0x35, 0x74, 0x33, 0x34, 0x2C,
    0x3B, 0x36, 0x33, 0x3E, 0x75, 0x38, 0x3F, 0x3B, 0x39, 0x35, 0x34
};

typedef HMODULE (WINAPI *fnLoadLibraryA)(LPCSTR);
typedef int     (WINAPI *fnMessageBoxA)(HWND, LPCSTR, LPCSTR, UINT);

/* Estructuras mínimas del loader (no dependemos de winternl.h) */
typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} MY_UNICODE_STRING;

typedef struct {
    LIST_ENTRY        InLoadOrderLinks;
    LIST_ENTRY        InMemoryOrderLinks;
    LIST_ENTRY        InInitializationOrderLinks;
    PVOID             DllBase;
    PVOID             EntryPoint;
    ULONG             SizeOfImage;
    MY_UNICODE_STRING FullDllName;
    MY_UNICODE_STRING BaseDllName;
} MY_LDR_ENTRY;

/* ---------------------------------------------------------------- */

static __attribute__((noinline)) uint32_t ror13(const char *s)
{
    uint32_t h = 0;
    while (*s) {
        h = (h >> 13) | (h << 19);
        h += (unsigned char)*s++;
    }
    return h;
}

/* Mismo hash, sobre el nombre UNICODE del módulo y en minúsculas */
static __attribute__((noinline)) uint32_t ror13_modulo(const MY_UNICODE_STRING *u)
{
    uint32_t h = 0;
    for (USHORT i = 0; i < u->Length / sizeof(WCHAR); i++) {
        WCHAR c = u->Buffer[i];
        if (c >= L'A' && c <= L'Z') c += 32;
        h = (h >> 13) | (h << 19);
        h += (unsigned char)c;
    }
    return h;
}

/* 1. PEB walking: gs:[60h] -> PEB -> Ldr (+18h) -> InMemoryOrderModuleList (+20h) */
static __attribute__((noinline)) BYTE *buscar_modulo(uint32_t hash)
{
    BYTE *peb = (BYTE *)__readgsqword(0x60);
    BYTE *ldr = *(BYTE **)(peb + 0x18);
    LIST_ENTRY *cabeza = (LIST_ENTRY *)(ldr + 0x20);

    for (LIST_ENTRY *l = cabeza->Flink; l != cabeza; l = l->Flink) {
        MY_LDR_ENTRY *e = (MY_LDR_ENTRY *)((BYTE *)l - sizeof(LIST_ENTRY));
        if (e->BaseDllName.Buffer && ror13_modulo(&e->BaseDllName) == hash)
            return (BYTE *)e->DllBase;
    }
    return NULL;
}

/* 2. API hashing: recorrer la export table y comparar hashes */
static __attribute__((noinline)) void *resolver_api(BYTE *base, uint32_t hash)
{
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)base;
    IMAGE_NT_HEADERS64 *nt = (IMAGE_NT_HEADERS64 *)(base + dos->e_lfanew);
    IMAGE_DATA_DIRECTORY dir = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)(base + dir.VirtualAddress);

    DWORD *nombres    = (DWORD *)(base + ed->AddressOfNames);
    WORD  *ordinales  = (WORD  *)(base + ed->AddressOfNameOrdinals);
    DWORD *funciones  = (DWORD *)(base + ed->AddressOfFunctions);

    for (DWORD i = 0; i < ed->NumberOfNames; i++) {
        const char *nombre = (const char *)(base + nombres[i]);
        if (ror13(nombre) == hash)
            return base + funciones[ordinales[i]];
    }
    return NULL;
}

/* 3. Descifrado XOR de un byte */
static __attribute__((noinline)) void descifrar(char *dst, const unsigned char *src, size_t n)
{
    for (size_t i = 0; i < n; i++)
        dst[i] = (char)(src[i] ^ XOR_KEY);
    dst[n] = '\0';
}

/* 4. Anti-debug: PEB->BeingDebugged (offset +2) */
static __attribute__((noinline)) int hay_debugger(void)
{
    BYTE *peb = (BYTE *)__readgsqword(0x60);
    return peb[2] != 0;
}

/* 5. Anti-VM: CPUID hoja 1, ECX bit 31 = "hypervisor presente" */
static __attribute__((noinline)) int es_vm_cpuid(void)
{
    int r[4];
    __cpuid(r, 1);
    return (int)((unsigned)r[2] >> 31);
}

/* 6. Anti-VM por tiempo: en una VM, CPUID provoca un VM exit y tarda miles de ciclos */
static __attribute__((noinline)) int es_vm_rdtsc(void)
{
    int r[4];
    unsigned lo, hi;
    __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
    unsigned long long t1 = ((unsigned long long)hi << 32) | lo;
    __cpuid(r, 0);
    __asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
    unsigned long long t2 = ((unsigned long long)hi << 32) | lo;
    return (t2 - t1) > 500;   /* >= 501 ciclos: "demasiado lento" */
}

int main(void)
{
    BYTE *k32 = buscar_modulo(H_KERNEL32);
    if (!k32) return 1;

    fnLoadLibraryA pLoadLibraryA = (fnLoadLibraryA)resolver_api(k32, H_LOADLIBRARYA);
    if (!pLoadLibraryA) return 2;

    char dll[sizeof(ENC_USER32) + 1];
    descifrar(dll, ENC_USER32, sizeof(ENC_USER32));

    BYTE *u32 = (BYTE *)pLoadLibraryA(dll);
    if (!u32) return 3;

    fnMessageBoxA pMessageBoxA = (fnMessageBoxA)resolver_api(u32, H_MESSAGEBOXA);
    if (!pMessageBoxA) return 4;

    if (hay_debugger()) {
        pMessageBoxA(NULL, "Todo normal por aca :)", "iat_demo", MB_OK);
        return 0;
    }

#ifndef SIN_ANTIVM
    /* Anti-VM: mensajes de error genéricos para no revelar qué se detectó.
       Para la copia del instructor, compilar con -DSIN_ANTIVM */
    if (es_vm_cpuid()) {
        pMessageBoxA(NULL, "Error: plataforma no compatible", "iat_demo", MB_OK | MB_ICONERROR);
        return 0;
    }
    if (es_vm_rdtsc()) {
        pMessageBoxA(NULL, "Error: recurso no disponible", "iat_demo", MB_OK | MB_ICONERROR);
        return 0;
    }
#endif

    char secreto[sizeof(ENC_SECRET) + 1];
    descifrar(secreto, ENC_SECRET, sizeof(ENC_SECRET));
    pMessageBoxA(NULL, secreto, "iat_demo - lo lograste", MB_OK | MB_ICONINFORMATION);
    return 0;
}
