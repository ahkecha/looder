#ifndef LOODER_WINSTRUCTS_H
#define LOODER_WINSTRUCTS_H

#include "types.h"

/* ---- PE structures ---- */

typedef struct {
    u16 e_magic;
    u16 e_cblp, e_cp, e_crlc, e_cparhdr, e_minalloc, e_maxalloc;
    u16 e_ss, e_sp, e_csum, e_ip, e_cs, e_lfarlc, e_ovno;
    u16 e_res[4];
    u16 e_oemid, e_oeminfo;
    u16 e_res2[10];
    i32 e_lfanew;
} MY_DOS_HEADER;

#define MY_DOS_SIGNATURE 0x5A4D

typedef struct { DWORD VirtualAddress, Size; } MY_DATA_DIRECTORY;

typedef struct {
    u16   Machine, NumberOfSections;
    DWORD TimeDateStamp, PointerToSymbolTable, NumberOfSymbols;
    u16   SizeOfOptionalHeader, Characteristics;
} MY_FILE_HEADER;

typedef struct {
    u16   Magic;
    u8    MajorLinkerVersion, MinorLinkerVersion;
    DWORD SizeOfCode, SizeOfInitializedData, SizeOfUninitializedData;
    DWORD AddressOfEntryPoint, BaseOfCode;
    u64   ImageBase;
    DWORD SectionAlignment, FileAlignment;
    u16   MajorOperatingSystemVersion, MinorOperatingSystemVersion;
    u16   MajorImageVersion, MinorImageVersion;
    u16   MajorSubsystemVersion, MinorSubsystemVersion;
    DWORD Win32VersionValue;
    DWORD SizeOfImage, SizeOfHeaders, CheckSum;
    u16   Subsystem, DllCharacteristics;
    u64   SizeOfStackReserve, SizeOfStackCommit, SizeOfHeapReserve, SizeOfHeapCommit;
    DWORD LoaderFlags, NumberOfRvaAndSizes;
    MY_DATA_DIRECTORY DataDirectory[16];
} MY_OPTIONAL_HEADER;

typedef struct {
    DWORD            Signature;
    MY_FILE_HEADER   FileHeader;
    MY_OPTIONAL_HEADER OptionalHeader;
} MY_NT_HEADERS;

#define MY_NT_SIGNATURE           0x00004550
#define MY_DIRECTORY_ENTRY_EXPORT 0

typedef struct {
    u8    Name[8];
    DWORD VirtualSize, VirtualAddress, SizeOfRawData, PointerToRawData;
    DWORD PointerToRelocations, PointerToLinenumbers;
    WORD  NumberOfRelocations, NumberOfLinenumbers;
    DWORD Characteristics;
} MY_SECTION_HEADER;

#define MY_SCN_MEM_EXECUTE 0x20000000

typedef struct {
    DWORD Characteristics, TimeDateStamp;
    WORD  MajorVersion, MinorVersion;
    DWORD Name, Base, NumberOfFunctions, NumberOfNames;
    DWORD AddressOfFunctions, AddressOfNames, AddressOfNameOrdinals;
} MY_EXPORT_DIRECTORY;

/* ---- PEB / TEB / loader structures ---- */

typedef struct _LIST_ENTRY {
    struct _LIST_ENTRY *Flink, *Blink;
} LIST_ENTRY, *PLIST_ENTRY;

typedef struct {
    u16  Length, MaximumLength;
    u16 *Buffer;
} MY_UNICODE_STRING;

typedef struct {
    LIST_ENTRY        InLoadOrder, InMemoryOrder, InInitOrder;
    ptr               DllBase, EntryPoint;
    u32               Padding;
    MY_UNICODE_STRING FullDllName, BaseDllName;
} MY_LDR_ENTRY;

typedef struct {
    ULONG     Length;
    u8        Initialized, Padding[3];
    ptr       SsHandle;
    LIST_ENTRY InLoadOrder, InMemoryOrder, InInitOrder;
} MY_PEB_LDR_DATA;

typedef struct {
    u8  InheritedAddressSpace, ReadImageFileExecOptions, BeingDebugged, BitField;
    ptr Mutant, ImageBaseAddress, Ldr, ProcessParameters, SubSystemData, ProcessHeap;
} MY_PEB;

/*
 * x64 TEB: the NT_TIB is the first 0x38 bytes.
 *   [0x08]  StackBase  (high address — top of the stack)
 *   [0x10]  StackLimit (low address  — guard page boundary)
 */
#define TEB_STACK_BASE  0x08
#define TEB_STACK_LIMIT 0x10

/* Memory protection and allocation constants */
#define PAGE_READWRITE    0x04
#define PAGE_EXECUTE_READ 0x20
#define PAGE_EXECUTE_RW   0x40
#define MEM_COMMIT        0x1000
#define MEM_RESERVE       0x2000
#define MEM_RELEASE       0x8000

/* NtQueryInformationProcess information classes */
#define PROCESS_BASIC_INFORMATION_CLASS 0

typedef struct {
    NTSTATUS ExitStatus;
    ptr      PebBaseAddress;
    uptr     AffinityMask;
    i32      BasePriority;
    uptr     UniqueProcessId;
    uptr     InheritedFromUniqueProcessId;
} MY_PROCESS_BASIC_INFORMATION;

/* Process creation */
typedef struct {
    DWORD cb;
    ptr   lpReserved, lpDesktop, lpTitle;
    DWORD dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars;
    DWORD dwFillAttribute, dwFlags;
    WORD  wShowWindow, cbReserved2;
    ptr   lpReserved2, hStdInput, hStdOutput, hStdError;
} MY_STARTUPINFOW;

typedef struct {
    ptr   hProcess, hThread;
    DWORD dwProcessId, dwThreadId;
} MY_PROCESS_INFORMATION;

/* KUSER_SHARED_DATA offsets (read-only mapping at 0x7FFE0000) */
#define KUSD_BASE            ((ptr)(uptr)0x7FFE0000)
#define KUSD_TICK_COUNT_QUAD (0x320)

#endif /* LOODER_WINSTRUCTS_H */
