/*
 * pelens_compat.h — Cross-platform abstraction layer for pelens
 *
 * Windows  → delegates to <windows.h> + <bcrypt.h> as before, zero change.
 * Linux/macOS → POSIX types, PE struct layouts, mmap-based file I/O,
 *               and a self-contained SHA-256 (RFC 6234) so there is
 *               NO external dependency (no OpenSSL required).
 */

#pragma once

#ifdef _WIN32
/* ======================================================================== */
/* WINDOWS — real Win32 headers, nothing changes                            */
/* ======================================================================== */
#define _CRT_SECURE_NO_WARNINGS
#include <windows.h>
#include <bcrypt.h>
#pragma comment(lib, "bcrypt.lib")

#else /* POSIX (Linux, macOS) */
/* ======================================================================== */
/* POSIX                                                                     */
/* ======================================================================== */

/* Feature-test macros must come before any system header */
#define _GNU_SOURCE     /* strdup, gmtime_r on Linux */
#define _POSIX_C_SOURCE 200809L

#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>    /* strcasecmp */
#include <time.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <unistd.h>
#include <limits.h>

/* -------------------------------------------------------------------------
 * Windows type aliases
 * ------------------------------------------------------------------------- */
typedef uint8_t   BYTE;
typedef uint16_t  WORD;
typedef uint32_t  DWORD;
typedef uint64_t  ULONGLONG;
typedef int32_t   LONG;
typedef int       BOOL;
typedef void*     LPVOID;
typedef uint8_t*  PUCHAR;

#define TRUE  1
#define FALSE 0
#ifndef MAX_PATH
#  define MAX_PATH PATH_MAX
#endif

/* -------------------------------------------------------------------------
 * String / time helpers
 * ------------------------------------------------------------------------- */
#define _stricmp  strcasecmp
#define _strdup   strdup

/* MSVC: gmtime_s(&tm, &time_t) returns 0 on success
 * POSIX: gmtime_r(&time_t, &tm) returns ptr (NULL on failure)
 * Wrap so pelens.c can keep the MSVC call convention unchanged. */
static inline int pelens_gmtime_s_impl(struct tm *tm_out, const time_t *t) {
    return (gmtime_r(t, tm_out) == NULL) ? 1 : 0;
}
#define gmtime_s(tm_ptr, t_ptr)  pelens_gmtime_s_impl((tm_ptr), (t_ptr))

/* -------------------------------------------------------------------------
 * PE format constants
 * ------------------------------------------------------------------------- */
#define IMAGE_DOS_SIGNATURE              0x5A4D
#define IMAGE_NT_SIGNATURE               0x00004550UL
#define IMAGE_NT_OPTIONAL_HDR32_MAGIC    0x010b
#define IMAGE_NT_OPTIONAL_HDR64_MAGIC    0x020b

#define IMAGE_FILE_MACHINE_I386   0x014c
#define IMAGE_FILE_MACHINE_AMD64  0x8664
#define IMAGE_FILE_MACHINE_ARM    0x01c0
#define IMAGE_FILE_MACHINE_ARM64  0xAA64
#define IMAGE_FILE_MACHINE_IA64   0x0200

#define IMAGE_SCN_MEM_EXECUTE  0x20000000UL
#define IMAGE_SCN_MEM_READ     0x40000000UL
#define IMAGE_SCN_MEM_WRITE    0x80000000UL

#define IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE 0x0040
#define IMAGE_DLLCHARACTERISTICS_NX_COMPAT    0x0100
#define IMAGE_DLLCHARACTERISTICS_GUARD_CF     0x4000

#define IMAGE_ORDINAL_FLAG32  0x80000000UL
#define IMAGE_ORDINAL_FLAG64  0x8000000000000000ULL

#define IMAGE_DIRECTORY_ENTRY_IMPORT 1
#define IMAGE_NUMBEROF_DIRECTORY_ENTRIES 16

/* -------------------------------------------------------------------------
 * PE data structures (packed to match the on-disk layout exactly)
 * ------------------------------------------------------------------------- */
#pragma pack(push, 1)

typedef struct {
    WORD e_magic;
    WORD e_cblp; WORD e_cp; WORD e_crlc; WORD e_cparhdr;
    WORD e_minalloc; WORD e_maxalloc; WORD e_ss; WORD e_sp;
    WORD e_csum; WORD e_ip; WORD e_cs; WORD e_lfarlc; WORD e_ovno;
    WORD e_res[4]; WORD e_oemid; WORD e_oeminfo; WORD e_res2[10];
    LONG e_lfanew;
} IMAGE_DOS_HEADER;
typedef IMAGE_DOS_HEADER* PIMAGE_DOS_HEADER;

typedef struct {
    WORD  Machine;
    WORD  NumberOfSections;
    DWORD TimeDateStamp;
    DWORD PointerToSymbolTable;
    DWORD NumberOfSymbols;
    WORD  SizeOfOptionalHeader;
    WORD  Characteristics;
} IMAGE_FILE_HEADER;
typedef IMAGE_FILE_HEADER* PIMAGE_FILE_HEADER;

typedef struct {
    DWORD VirtualAddress;
    DWORD Size;
} IMAGE_DATA_DIRECTORY;

typedef struct {
    WORD  Magic;
    BYTE  MajorLinkerVersion; BYTE MinorLinkerVersion;
    DWORD SizeOfCode; DWORD SizeOfInitializedData; DWORD SizeOfUninitializedData;
    DWORD AddressOfEntryPoint; DWORD BaseOfCode; DWORD BaseOfData;
    DWORD ImageBase; DWORD SectionAlignment; DWORD FileAlignment;
    WORD  MajorOperatingSystemVersion; WORD MinorOperatingSystemVersion;
    WORD  MajorImageVersion; WORD MinorImageVersion;
    WORD  MajorSubsystemVersion; WORD MinorSubsystemVersion;
    DWORD Win32VersionValue; DWORD SizeOfImage; DWORD SizeOfHeaders;
    DWORD CheckSum; WORD Subsystem; WORD DllCharacteristics;
    DWORD SizeOfStackReserve; DWORD SizeOfStackCommit;
    DWORD SizeOfHeapReserve; DWORD SizeOfHeapCommit;
    DWORD LoaderFlags; DWORD NumberOfRvaAndSizes;
    IMAGE_DATA_DIRECTORY DataDirectory[IMAGE_NUMBEROF_DIRECTORY_ENTRIES];
} IMAGE_OPTIONAL_HEADER32;
typedef IMAGE_OPTIONAL_HEADER32* PIMAGE_OPTIONAL_HEADER32;

typedef struct {
    WORD     Magic;
    BYTE     MajorLinkerVersion; BYTE MinorLinkerVersion;
    DWORD    SizeOfCode; DWORD SizeOfInitializedData; DWORD SizeOfUninitializedData;
    DWORD    AddressOfEntryPoint; DWORD BaseOfCode;
    uint64_t ImageBase;
    DWORD    SectionAlignment; DWORD FileAlignment;
    WORD     MajorOperatingSystemVersion; WORD MinorOperatingSystemVersion;
    WORD     MajorImageVersion; WORD MinorImageVersion;
    WORD     MajorSubsystemVersion; WORD MinorSubsystemVersion;
    DWORD    Win32VersionValue; DWORD SizeOfImage; DWORD SizeOfHeaders;
    DWORD    CheckSum; WORD Subsystem; WORD DllCharacteristics;
    uint64_t SizeOfStackReserve; uint64_t SizeOfStackCommit;
    uint64_t SizeOfHeapReserve; uint64_t SizeOfHeapCommit;
    DWORD    LoaderFlags; DWORD NumberOfRvaAndSizes;
    IMAGE_DATA_DIRECTORY DataDirectory[IMAGE_NUMBEROF_DIRECTORY_ENTRIES];
} IMAGE_OPTIONAL_HEADER64;
typedef IMAGE_OPTIONAL_HEADER64* PIMAGE_OPTIONAL_HEADER64;

typedef struct {
    BYTE  Name[8];
    union { DWORD PhysicalAddress; DWORD VirtualSize; } Misc;
    DWORD VirtualAddress;
    DWORD SizeOfRawData;
    DWORD PointerToRawData;
    DWORD PointerToRelocations;
    DWORD PointerToLinenumbers;
    WORD  NumberOfRelocations;
    WORD  NumberOfLinenumbers;
    DWORD Characteristics;
} IMAGE_SECTION_HEADER;
typedef IMAGE_SECTION_HEADER* PIMAGE_SECTION_HEADER;

/* IMAGE_IMPORT_DESCRIPTOR: Characteristics and OriginalFirstThunk share
 * the same offset (union). We model this with a union so the struct
 * remains self-contained and doesn't require a polluting #define. */
typedef struct {
    union {
        DWORD Characteristics;      /* 0 for terminating null descriptor */
        DWORD OriginalFirstThunk;   /* RVA to INT (Import Name Table)   */
    };
    DWORD TimeDateStamp;
    DWORD ForwarderChain;
    DWORD Name;
    DWORD FirstThunk;
} IMAGE_IMPORT_DESCRIPTOR;
typedef IMAGE_IMPORT_DESCRIPTOR* PIMAGE_IMPORT_DESCRIPTOR;

typedef struct { union { uint64_t Function; uint64_t Ordinal; uint64_t AddressOfData; } u1; } IMAGE_THUNK_DATA64;
typedef IMAGE_THUNK_DATA64* PIMAGE_THUNK_DATA64;

typedef struct { union { uint32_t Function; uint32_t Ordinal; uint32_t AddressOfData; } u1; } IMAGE_THUNK_DATA32;
typedef IMAGE_THUNK_DATA32* PIMAGE_THUNK_DATA32;

#pragma pack(pop)

/* -------------------------------------------------------------------------
 * POSIX file mapping helpers
 * ------------------------------------------------------------------------- */
static inline void* pelens_map_file(const char* path, size_t* out_size, int* out_fd) {
    int fd = open(path, O_RDONLY);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size == 0) { close(fd); return NULL; }
    size_t sz = (size_t)st.st_size;
    void* base = mmap(NULL, sz, PROT_READ, MAP_PRIVATE, fd, 0);
    if (base == MAP_FAILED) { close(fd); return NULL; }
    *out_size = sz;
    *out_fd   = fd;
    return base;
}

static inline void pelens_unmap_file(void* base, size_t size, int fd) {
    if (base && base != MAP_FAILED) munmap(base, size);
    if (fd >= 0) close(fd);
}

/* -------------------------------------------------------------------------
 * SHA-256 — pure C (RFC 6234), no external library needed
 * ------------------------------------------------------------------------- */
static const uint32_t PELENS_SHA256_K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

#define PELENS_ROTR32(x,n) (((x)>>(n))|((x)<<(32-(n))))
#define PELENS_CH(x,y,z)   (((x)&(y))^(~(x)&(z)))
#define PELENS_MAJ(x,y,z)  (((x)&(y))^((x)&(z))^((y)&(z)))
#define PELENS_S0(x) (PELENS_ROTR32(x,2)^PELENS_ROTR32(x,13)^PELENS_ROTR32(x,22))
#define PELENS_S1(x) (PELENS_ROTR32(x,6)^PELENS_ROTR32(x,11)^PELENS_ROTR32(x,25))
#define PELENS_G0(x) (PELENS_ROTR32(x,7)^PELENS_ROTR32(x,18)^((x)>>3))
#define PELENS_G1(x) (PELENS_ROTR32(x,17)^PELENS_ROTR32(x,19)^((x)>>10))

static inline void pelens_sha256_block(uint32_t H[8], const uint8_t* blk) {
    uint32_t W[64], a,b,c,d,e,f,g,h,T1,T2;
    int i;
    for (i = 0; i < 16; i++)
        W[i] = ((uint32_t)blk[i*4]<<24)|((uint32_t)blk[i*4+1]<<16)|
               ((uint32_t)blk[i*4+2]<<8)|(uint32_t)blk[i*4+3];
    for (i = 16; i < 64; i++)
        W[i] = PELENS_G1(W[i-2])+W[i-7]+PELENS_G0(W[i-15])+W[i-16];
    a=H[0];b=H[1];c=H[2];d=H[3];e=H[4];f=H[5];g=H[6];h=H[7];
    for (i = 0; i < 64; i++) {
        T1 = h+PELENS_S1(e)+PELENS_CH(e,f,g)+PELENS_SHA256_K[i]+W[i];
        T2 = PELENS_S0(a)+PELENS_MAJ(a,b,c);
        h=g; g=f; f=e; e=d+T1; d=c; c=b; b=a; a=T1+T2;
    }
    H[0]+=a;H[1]+=b;H[2]+=c;H[3]+=d;H[4]+=e;H[5]+=f;H[6]+=g;H[7]+=h;
}

static inline int pelens_sha256(const BYTE* data, DWORD size, char outHex[65]) {
    uint32_t H[8] = {
        0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,
        0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19
    };
    uint8_t block[64];
    DWORD i;
    uint64_t bitlen = (uint64_t)size * 8;

    for (i = 0; i + 64 <= size; i += 64)
        pelens_sha256_block(H, data + i);

    DWORD rem = size - i;
    memcpy(block, data + i, rem);
    block[rem++] = 0x80;
    if (rem > 56) {
        memset(block + rem, 0, 64 - rem);
        pelens_sha256_block(H, block);
        rem = 0;
    }
    memset(block + rem, 0, 56 - rem);
    for (int j = 0; j < 8; j++)
        block[56 + j] = (uint8_t)(bitlen >> (56 - j*8));
    pelens_sha256_block(H, block);

    for (int j = 0; j < 8; j++) {
        sprintf(&outHex[j*8],   "%02x", (H[j]>>24)&0xffu);
        sprintf(&outHex[j*8+2], "%02x", (H[j]>>16)&0xffu);
        sprintf(&outHex[j*8+4], "%02x", (H[j]>>8) &0xffu);
        sprintf(&outHex[j*8+6], "%02x",  H[j]      &0xffu);
    }
    outHex[64] = '\0';
    return 1;
}

#endif /* _WIN32 */
