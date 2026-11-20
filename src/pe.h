#ifndef LOODER_PE_H
#define LOODER_PE_H

#include "types.h"
#include "winstructs.h"

/*
 * DJB2-based case-insensitive hash for ASCII strings.
 * Used to compare API names and module names without storing them in plaintext.
 * Characters are lowercased via (c | 0x20) before mixing — this is correct
 * for ASCII letters and leaves punctuation (dots, digits) unchanged.
 */
DWORD hash_api(const char *str);

#ifndef TEST_BUILD
/*
 * PEB access via GS segment register (Windows x64 ABI).
 * Not available on the host build; guarded for portability of test builds.
 */
ptr get_peb(void);

/*
 * Walk the PEB's InMemoryOrder module list and return the DllBase of the
 * first entry whose BaseDllName hashes to mh.
 *
 * Module names in the PEB include the extension (e.g. "ntdll.dll",
 * "KERNEL32.DLL"). The comparison is case-insensitive via hash_api.
 */
ptr get_module_by_hash(DWORD mh);
#endif /* TEST_BUILD */

/*
 * Validate a PE image and return a pointer to its export directory plus the
 * declared image size.  All arrays referenced from the directory are checked
 * to fit inside the image.  Shared by resolve_function() and gate_build().
 *
 * Returns 1 on success, 0 on any parse error.
 */
int pe_export_dir(ptr mod, MY_EXPORT_DIRECTORY **ed_out, DWORD *image_size_out,
                  DWORD *dir_start_out, DWORD *dir_size_out);

/*
 * Resolve an exported function in a loaded PE image by its name hash.
 *
 * Handles forwarded exports: if the export RVA falls inside the export
 * directory, the target is "MODULE.FunctionName". The module leaf name
 * has ".dll" appended before hashing so it matches the PEB module list
 * (which stores names like "KERNEL32.DLL").
 *
 * Returns NULL if the module or export is not found, or on any parse error.
 */
ptr resolve_function(ptr mod, DWORD fn_hash);

/*
 * Follow JMP/JMP-indirect stubs up to 4 hops to reach the real function body.
 * Used when syscall stubs are behind a trampoline (e.g. API sets or hooks).
 */
ptr follow_stub(ptr stub);

/*
 * Decode the length in bytes of one x86-64 instruction starting at p.
 * avail is the number of bytes readable from p.
 * Returns 0 on unknown or truncated instruction.
 *
 * Coverage: all common encodings including VEX2, VEX3, EVEX.
 * Does not decode per-opcode immediates for VEX/EVEX; a 1-byte desync on
 * a VEX instruction with an imm8 is harmless for the gadget scanner.
 */
int decode_insn_len(const u8 *p, usize avail);

/*
 * Parse a Windows NT syscall stub and extract its SSN and the address of
 * the "syscall; ret" sequence within it.
 *
 * The canonical stub shape is:
 *   4C 8B D1          mov r10, rcx
 *   B8 xx xx xx xx    mov eax, <SSN>
 *   0F 05             syscall
 *   C3                ret
 *
 * Returns 1 on success, 0 if the stub does not match.
 */
int resolve_stub_ex(ptr func, DWORD *ssn_out, ptr *gadget_out);

#endif /* LOODER_PE_H */
