#include "pe.h"

/* ---- Internal helpers ---- */

static usize str_len(const char *s)
{
    const char *p = s;
    while (*p) p++;
    return (usize)(p - s);
}


/* ================================================================== */
/* Hash                                                                 */
/* ================================================================== */

DWORD hash_api(const char *str)
{
    DWORD hash = 5381;
    while (*str)
        hash = ((hash << 5) + hash) + ((u8)*str++ | 0x20);
    return hash;
}

/* ================================================================== */
/* PEB access (Windows only)                                            */
/* ================================================================== */

#ifndef TEST_BUILD

ptr get_peb(void)
{
    ptr p;
    __asm__ __volatile__("movq %%gs:0x60, %0" : "=r"(p));
    return p;
}

ptr get_module_by_hash(DWORD mh)
{
    MY_PEB          *peb;
    MY_PEB_LDR_DATA *ldr;
    PLIST_ENTRY      head, cur;
    int              guard = 0;

    peb = (MY_PEB *)get_peb();
    if (!peb || !peb->Ldr) return 0;
    ldr  = (MY_PEB_LDR_DATA *)peb->Ldr;
    head = &ldr->InMemoryOrder;
    cur  = head->Flink;

    while (cur && cur != head && guard++ < 1024) {
        MY_LDR_ENTRY *e = (MY_LDR_ENTRY *)((u8 *)cur
            - __builtin_offsetof(MY_LDR_ENTRY, InMemoryOrder));
        if (e->BaseDllName.Buffer) {
            const u16 *w = e->BaseDllName.Buffer;
            char        n[64];
            int         i = 0;
            /* Convert UTF-16LE name to narrow ASCII for hashing */
            while (i < 63 && w[i] && (i * 2) < (int)e->BaseDllName.Length) {
                n[i] = (char)w[i];
                i++;
            }
            n[i] = '\0';
            if (hash_api(n) == mh) return e->DllBase;
        }
        cur = cur->Flink;
    }
    return 0;
}

#endif /* TEST_BUILD */

/* ================================================================== */
/* PE parsing                                                           */
/* ================================================================== */

/*
 * Append ".dll" to a narrow module leaf name (e.g. "KERNEL32" →
 * "KERNEL32.dll") so the resulting hash matches the PEB module list,
 * which stores names with their extension ("KERNEL32.DLL").
 * hash_api lowercases via | 0x20, so "KERNEL32.DLL" == "kernel32.dll".
 */
static DWORD hash_module_leaf(const char *leaf, usize leaf_len)
{
    char buf[72];
    usize i;
    if (leaf_len > 67) leaf_len = 67;
    for (i = 0; i < leaf_len; i++) buf[i] = leaf[i];
    buf[leaf_len + 0] = '.';
    buf[leaf_len + 1] = 'd';
    buf[leaf_len + 2] = 'l';
    buf[leaf_len + 3] = 'l';
    buf[leaf_len + 4] = '\0';
    return hash_api(buf);
}

/*
 * rva_ok — return 1 if [rva, rva+size) is entirely within the image.
 * Handles the size==0 case: a zero-size region is valid as long as rva
 * itself is in range.
 */
static int rva_ok(DWORD rva, DWORD size, DWORD image_size)
{
    if (rva >= image_size) return 0;
    if (size > image_size - rva) return 0;
    return 1;
}

/*
 * str_bounded — return 1 if the C string starting at s contains a NUL byte
 * before reaching image_end.  Prevents hash_api() from reading past the
 * mapped image on a malformed PE.
 */
static int str_bounded(const u8 *s, const u8 *image_end)
{
    while (s < image_end) {
        if (*s == '\0') return 1;
        s++;
    }
    return 0;
}

/* ================================================================== */
/* Export directory access                                              */
/* ================================================================== */

/*
 * Validate a PE image and hand back its export directory.  Shared by
 * resolve_function() and the gate table builder, so both parse the exact
 * same bounded fields.
 */
int pe_export_dir(ptr mod, MY_EXPORT_DIRECTORY **ed_out, DWORD *image_size_out,
                  DWORD *dir_start_out, DWORD *dir_size_out)
{
    MY_DOS_HEADER       *dos;
    MY_NT_HEADERS       *nt;
    MY_EXPORT_DIRECTORY *ed;
    DWORD                image_size;
    DWORD                dir_start, dir_size;

    if (!mod || !ed_out || !image_size_out) return 0;
    dos = (MY_DOS_HEADER *)mod;
    if (dos->e_magic != MY_DOS_SIGNATURE) return 0;
    if (dos->e_lfanew < (i32)sizeof(MY_DOS_HEADER)) return 0;
    if (dos->e_lfanew > 0x10000) return 0;

    nt = (MY_NT_HEADERS *)((u8 *)mod + dos->e_lfanew);
    if (nt->Signature != MY_NT_SIGNATURE) return 0;

    image_size = nt->OptionalHeader.SizeOfImage;
    if (!image_size) return 0;

    {
        DWORD nt_end = (DWORD)dos->e_lfanew + (DWORD)sizeof(MY_NT_HEADERS);
        if (nt_end < (DWORD)dos->e_lfanew || nt_end > image_size) return 0;
    }

    if (nt->OptionalHeader.NumberOfRvaAndSizes <= MY_DIRECTORY_ENTRY_EXPORT) return 0;

    dir_start = nt->OptionalHeader.DataDirectory[MY_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    dir_size  = nt->OptionalHeader.DataDirectory[MY_DIRECTORY_ENTRY_EXPORT].Size;
    if (!dir_start) return 0;
    if (!rva_ok(dir_start, dir_size, image_size)) return 0;
    if (dir_size < (DWORD)sizeof(MY_EXPORT_DIRECTORY)) return 0;

    ed = (MY_EXPORT_DIRECTORY *)((u8 *)mod + dir_start);
    if (!ed->NumberOfNames || !ed->AddressOfNames) return 0;

    if (ed->AddressOfFunctions >= image_size) return 0;
    if (ed->NumberOfFunctions > (image_size - ed->AddressOfFunctions) / (DWORD)sizeof(DWORD)) return 0;
    if (ed->AddressOfNames >= image_size) return 0;
    if (ed->NumberOfNames > (image_size - ed->AddressOfNames) / (DWORD)sizeof(DWORD)) return 0;
    if (ed->AddressOfNameOrdinals >= image_size) return 0;
    if (ed->NumberOfNames > (image_size - ed->AddressOfNameOrdinals) / (DWORD)sizeof(u16)) return 0;

    *ed_out         = ed;
    *image_size_out = image_size;
    *dir_start_out  = dir_start;
    *dir_size_out   = dir_size;
    return 1;
}

ptr resolve_function(ptr mod, DWORD fn_hash)
{
    MY_EXPORT_DIRECTORY *ed;
    DWORD                image_size;
    DWORD                dir_start, dir_end;
    DWORD               *fa, *fn_names;
    u16                 *fo;
    const u8            *image_end;
    DWORD                i;

    {
        DWORD dir_size;
        if (!pe_export_dir(mod, &ed, &image_size, &dir_start, &dir_size)) return 0;
        dir_end = dir_start + dir_size;
    }
    image_end = (const u8 *)mod + image_size;

    fa       = (DWORD *)((u8 *)mod + ed->AddressOfFunctions);
    fn_names = (DWORD *)((u8 *)mod + ed->AddressOfNames);
    fo       = (u16   *)((u8 *)mod + ed->AddressOfNameOrdinals);

    for (i = 0; i < ed->NumberOfNames; i++) {
        const char *name;
        DWORD        rva;
        u16          ord;

        /* Validate name RVA and that string terminates within the image */
        if (!rva_ok(fn_names[i], 1, image_size)) continue;
        name = (const char *)((u8 *)mod + fn_names[i]);
        if (!str_bounded((const u8 *)name, image_end)) continue;
        if (hash_api(name) != fn_hash) continue;

        /* Validate ordinal index against NumberOfFunctions */
        ord = fo[i];
        if (ord >= ed->NumberOfFunctions) continue;
        rva = fa[ord];
        if (!rva) continue;

        if (rva >= dir_start && rva < dir_end) {
            /*
             * Forwarded export: the RVA points into the export directory
             * and the bytes there are "MODULE.FunctionName".
             *
             * Fix (defect F): extract the module leaf (up to the dot),
             * append ".dll", then hash to match the PEB module list entry.
             */
            const char *fwd;
            const char *dot;
            char        leaf[68], fname[128];
            usize       k = 0;
            ptr         h;

            if (!rva_ok(rva, 1, image_size)) return 0;
            fwd = (const char *)((u8 *)mod + rva);
            /* forwarded string must terminate within the image */
            if (!str_bounded((const u8 *)fwd, image_end)) return 0;
            dot = fwd;

            while (dot < (const char *)image_end && *dot && *dot != '.') dot++;
            if (dot >= (const char *)image_end || !*dot) return 0;

            /* leaf: everything before the dot */
            while (fwd[k] && fwd[k] != '.' && k < 67) {
                leaf[k] = fwd[k];
                k++;
            }
            leaf[k] = '\0';

            /* fname: everything after the dot */
            k = 0;
            while (dot[1 + k] && k < 127) {
                fname[k] = dot[1 + k];
                k++;
            }
            fname[k] = '\0';

            /* Append ".dll" to leaf before looking up the module */
            h = 0;
#ifndef TEST_BUILD
            {
                usize leaf_len = str_len(leaf);
                h = get_module_by_hash(hash_module_leaf(leaf, leaf_len));
            }
#else
            (void)leaf; (void)fname;   /* built here, consumed on the Windows path */
            (void)hash_module_leaf;
#endif
            if (h) return resolve_function(h, hash_api(fname));
            return 0;
        }

        /* Validate function RVA before returning it */
        if (!rva_ok(rva, 1, image_size)) continue;
        return (ptr)((u8 *)mod + rva);
    }
    return 0;
}

/* ================================================================== */
/* Stub following and syscall resolution                               */
/* ================================================================== */

ptr follow_stub(ptr stub)
{
    u8 *p   = (u8 *)stub;
    int hop;
    for (hop = 0; hop < 4; hop++) {
        if (p[0] == 0xE9) {
            /* relative JMP rel32 — reject displacements beyond ±512 MiB */
            i32 disp = *(i32 *)(p + 1);
            if (disp > 0x20000000 || disp < -0x20000000) break;
            p = p + 5 + disp;
            continue;
        }
        if (p[0] == 0xFF && p[1] == 0x25) {
            /* JMP [RIP+disp32] */
            ptr *slot   = (ptr *)(p + 6 + *(i32 *)(p + 2));
            ptr  target = *slot;
            if (!target) break;
            p = (u8 *)target;
            continue;
        }
        break;
    }
    return (ptr)p;
}

/*
 * Limited x86-64 instruction length decoder for NT syscall stub scanning.
 *
 * Handles the encodings observed in Windows NT syscall stubs: REX prefixes,
 * the standard 1- and 2-byte opcode map, ModRM, SIB, and displacement bytes,
 * and common immediate sizes.  VEX2/VEX3/EVEX are recognized but their
 * per-opcode immediates are not decoded.  Many valid x86-64 encodings are
 * not covered.  Do not use this as a general-purpose disassembler.
 */
int decode_insn_len(const u8 *p, usize avail)
{
    usize i = 0;
    u8    op;
    int   has_modrm = 0, imm = 0, cond_imm = 0, opsize16 = 0, rex_w = 0;
    u8    modrm = 0;

    if (avail < 1) return 0;

    /* Legacy prefixes */
    for (;;) {
        u8 b;
        if (i >= avail) return 0;
        b = p[i];
        if (b == 0xF0 || b == 0xF2 || b == 0xF3 ||
            b == 0x2E || b == 0x36 || b == 0x3E ||
            b == 0x26 || b == 0x64 || b == 0x65) { i++; continue; }
        if (b == 0x66) { opsize16 = 1; i++; continue; }
        if (b == 0x67) { i++; continue; }
        break;
    }
    if (i >= avail) return 0;

    /* REX prefix */
    if (p[i] >= 0x40 && p[i] <= 0x4F) {
        rex_w = (p[i] & 0x08) ? 1 : 0;
        i++;
    }
    if (i >= avail) return 0;
    op = p[i++];

    /* VEX2 (C5), VEX3 (C4), EVEX (62) — skip prefix bytes, decode ModRM/SIB/disp */
    if (op == 0xC5 || op == 0xC4 || op == 0x62) {
        usize skip = (op == 0xC5) ? 1u : (op == 0xC4) ? 2u : 3u;
        usize pos  = i + skip;
        u8    mr;
        int   mod, rm;

        if (pos + 1 > avail) return 0;
        pos++; /* actual opcode */
        if (pos >= avail) return 0;
        mr  = p[pos++];
        mod = (mr >> 6) & 3;
        rm  = mr & 7;
        if (mod != 3) {
            if (rm == 4) {
                u8 sib;
                if (pos >= avail) return 0;
                sib = p[pos++];
                if (mod == 0 && (sib & 7) == 5) pos += 4;
            } else if (mod == 0 && rm == 5) {
                pos += 4;
            }
            if      (mod == 1) pos += 1;
            else if (mod == 2) pos += 4;
        }
        return (pos > avail) ? 0 : (int)pos;
    }

    /* Two-byte opcodes (0F xx) */
    if (op == 0x0F) {
        u8 op2;
        if (i >= avail) return 0;
        op2 = p[i++];
        switch (op2) {
        case 0x05: case 0x06: case 0x07: case 0x08: case 0x09: case 0x0A:
        case 0x0B: case 0x0E: case 0x30: case 0x31: case 0x32: case 0x33:
        case 0x34: case 0x35: case 0x37: case 0x77: case 0xA0: case 0xA1:
        case 0xA2: case 0xA8: case 0xA9: case 0xAA: case 0xB9:
        case 0xC8: case 0xC9: case 0xCA: case 0xCB: case 0xCC:
        case 0xCD: case 0xCE: case 0xCF:
            has_modrm = 0; break;
        case 0x80: case 0x81: case 0x82: case 0x83: case 0x84: case 0x85:
        case 0x86: case 0x87: case 0x88: case 0x89: case 0x8A: case 0x8B:
        case 0x8C: case 0x8D: case 0x8E: case 0x8F:
            has_modrm = 0; imm = 4; break;
        case 0x70: case 0x71: case 0x72: case 0x73:
        case 0xA4: case 0xAC: case 0xC4: case 0xC5:
        case 0xB8: case 0xBA:
            has_modrm = 1; imm = 1; break;
        case 0x38: case 0x3A:
            has_modrm = 1;
            if (op2 == 0x3A) imm = 1;
            break;
        default:
            has_modrm = 1; break;
        }
    } else {
        /* Single-byte opcodes */
        switch (op) {
        case 0x00: case 0x01: case 0x02: case 0x03:
        case 0x08: case 0x09: case 0x0A: case 0x0B:
        case 0x10: case 0x11: case 0x12: case 0x13:
        case 0x18: case 0x19: case 0x1A: case 0x1B:
        case 0x20: case 0x21: case 0x22: case 0x23:
        case 0x28: case 0x29: case 0x2A: case 0x2B:
        case 0x30: case 0x31: case 0x32: case 0x33:
        case 0x38: case 0x39: case 0x3A: case 0x3B:
        case 0x63:
            has_modrm = 1; break;
        case 0x69: has_modrm = 1; imm = opsize16 ? 2 : 4; break;
        case 0x6B: has_modrm = 1; imm = 1; break;
        case 0x68: imm = opsize16 ? 2 : 4; break;
        case 0x6A: imm = 1; break;
        case 0x70: case 0x71: case 0x72: case 0x73:
        case 0x74: case 0x75: case 0x76: case 0x77:
        case 0x78: case 0x79: case 0x7A: case 0x7B:
        case 0x7C: case 0x7D: case 0x7E: case 0x7F:
            imm = 1; break;
        case 0x80: has_modrm = 1; imm = 1; break;
        case 0x81: has_modrm = 1; imm = opsize16 ? 2 : 4; break;
        case 0x82: has_modrm = 1; imm = 1; break;
        case 0x83: has_modrm = 1; imm = 1; break;
        case 0x84: case 0x85: case 0x86: case 0x87:
        case 0x88: case 0x89: case 0x8A: case 0x8B:
        case 0x8C: case 0x8D: case 0x8E: case 0x8F:
            has_modrm = 1; break;
        case 0xC0: case 0xC1: has_modrm = 1; imm = 1; break;
        case 0xC6: has_modrm = 1; imm = 1; break;
        case 0xC7: has_modrm = 1; imm = opsize16 ? 2 : 4; break;
        case 0xD0: case 0xD1: case 0xD2: case 0xD3: has_modrm = 1; break;
        case 0xD8: case 0xD9: case 0xDA: case 0xDB:
        case 0xDC: case 0xDD: case 0xDE: case 0xDF:
            has_modrm = 1; break;
        case 0xE0: case 0xE1: case 0xE2: case 0xE3: imm = 1; break;
        case 0xE4: case 0xE5: case 0xE6: case 0xE7: imm = 1; break;
        case 0xE8: case 0xE9: imm = 4; break;
        case 0xEA: imm = opsize16 ? 2 : 4; break;
        case 0xEB: imm = 1; break;
        case 0xF6: has_modrm = 1; cond_imm = 1; break;
        case 0xF7: has_modrm = 1; cond_imm = 2; break;
        case 0xFE: case 0xFF: has_modrm = 1; break;
        case 0xB0: case 0xB1: case 0xB2: case 0xB3:
        case 0xB4: case 0xB5: case 0xB6: case 0xB7:
            imm = 1; break;
        case 0xB8: case 0xB9: case 0xBA: case 0xBB:
        case 0xBC: case 0xBD: case 0xBE: case 0xBF:
            imm = rex_w ? 8 : (opsize16 ? 2 : 4); break;
        case 0xC2: imm = 2; break;
        case 0xC3: break;
        case 0xC8: imm = 3; break;
        case 0xCA: imm = 2; break;
        case 0xCD: imm = 1; break;
        case 0xA8: imm = 1; break;
        case 0xA9: imm = opsize16 ? 2 : 4; break;
        default: break;
        }
    }

    /* ModRM + SIB + displacement */
    if (has_modrm) {
        int   mod, rm;
        usize disp = 0;
        if (i >= avail) return 0;
        modrm = p[i++];
        mod   = (modrm >> 6) & 3;
        rm    = modrm & 7;
        if (mod != 3) {
            if (rm == 4) {
                u8 sib;
                if (i >= avail) return 0;
                sib = p[i++];
                if (mod == 0 && (sib & 7) == 5) disp = 4;
            } else if (mod == 0 && rm == 5) {
                disp = 4;
            }
            if      (mod == 1) disp = 1;
            else if (mod == 2) disp = 4;
        }
        i += disp;
    }

    /* Conditional immediate (TEST/F6/F7 reg==0 or 1) */
    if (cond_imm) {
        int reg = (modrm >> 3) & 7;
        if (reg <= 1) {
            if (cond_imm == 1) imm = 1;
            else imm = opsize16 ? 2 : 4;
        }
    }

    i += (usize)imm;
    if (i > avail) return 0;
    return (int)i;
}

int resolve_stub_ex(ptr func, DWORD *ssn_out, ptr *gadget_out)
{
    u8   *p     = (u8 *)follow_stub(func);
    int   i;
    DWORD ssn   = 0;
    int   have_ssn = 0;

    /* Forward scan: look for mov eax, imm32 then syscall; ret */
    for (i = 0; i < 12; i++) {
        int len = decode_insn_len(p, 32);
        if (len <= 0) break;
        if (p[0] == 0xB8 && len >= 5) {
            ssn = (DWORD)((u32)p[1] | ((u32)p[2] << 8) |
                          ((u32)p[3] << 16) | ((u32)p[4] << 24));
            have_ssn = 1;
        }
        if (p[0] == 0x0F && p[1] == 0x05) {
            if (p[2] == 0xC3 && have_ssn) {
                *ssn_out    = ssn;
                *gadget_out = (ptr)p;
                return 1;
            }
            break;
        }
        p += len;
    }

    /* Fallback: brute-scan for syscall; ret within 48 bytes, work backwards for SSN */
    {
        u8 *q = (u8 *)follow_stub(func);
        int k;
        for (k = 0; k + 2 < 48; k++) {
            if (q[k] == 0x0F && q[k + 1] == 0x05 && q[k + 2] == 0xC3) {
                int b;
                for (b = k - 1; b >= 0 && b > k - 8; b--) {
                    if (q[b] == 0xB8) {
                        *ssn_out = (DWORD)((u32)q[b+1] | ((u32)q[b+2] << 8) |
                                           ((u32)q[b+3] << 16) | ((u32)q[b+4] << 24));
                        *gadget_out = (ptr)(q + k);
                        return 1;
                    }
                }
                break;
            }
        }
    }
    return 0;
}

/* Suppress unused-function warnings for helpers only used in non-TEST_BUILD paths */
#ifdef TEST_BUILD
static void _pe_suppress_unused(void)
    __attribute__((unused));
static void _pe_suppress_unused(void) { (void)str_len; }
#endif
