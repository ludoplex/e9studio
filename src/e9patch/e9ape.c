/*
 * e9ape.c
 * APE (Actually Portable Executable) parsing and same-size patching
 * ═══════════════════════════════════════════════════════════════════════
 *
 * See e9ape.h for the file layout. The rules that this file implements
 * come from the APE specification (ape/specification.md in
 * jart/cosmopolitan) and from the checks of its loader (ape/loader.c):
 *
 *   - An APE starts with "MZqFpD='", "jartsr='" or "APEDBG='".
 *   - Each ELF header is the body of a shell statement  printf '...'
 *     in the first 8192 bytes. The body is plain ASCII plus octal escapes
 *     of one to three digits. More than one statement can be there, one
 *     for each CPU architecture, so e_machine of the decoded header must
 *     be examined.
 *   - A decoded header is accepted when it has the ELF magic, is 64-bit
 *     little-endian, is ET_EXEC or ET_DYN, and e_phentsize is the size of
 *     Elf64_Phdr. Its program headers are read from e_phoff in the file.
 *   - The x86-64 Mach-O header is found through the arguments of
 *     dd ... bs=B skip=S count=C  in the shell script.
 *
 * Every read of the input goes through rd16 / rd32 / rd64 after a range
 * check, so a truncated or hostile file cannot cause a read outside the
 * buffer, and the code does not depend on alignment or host byte order.
 *
 * Copyright (C) 2024 E9Patch Contributors
 * License: GPLv3+
 */

/* Cosmopolitan extensions (GetProgramExecutableName) */
#if defined(__COSMOPOLITAN__) && !defined(_COSMO_SOURCE)
#define _COSMO_SOURCE
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>

#include <unistd.h>

#ifdef __COSMOPOLITAN__
#include <cosmo.h>          /* GetProgramExecutableName() */
#elif defined(__APPLE__)
#include <mach-o/dyld.h>    /* _NSGetExecutablePath() */
#endif

#include "e9ape.h"

/* ═══════════════════════════════════════════════════════════════════════
 * Format constants
 * ═══════════════════════════════════════════════════════════════════════ */

#define ELF_MAGIC           "\177ELF"
#define ELF_EHDR_SIZE       64          /* sizeof(Elf64_Ehdr) */
#define ELF_PHDR_SIZE       56          /* sizeof(Elf64_Phdr) */
#define ELF_MAX_PHNUM       64
#define ELF_CLASS64         2
#define ELF_DATA2LSB        1
#define ELF_ET_EXEC         2
#define ELF_ET_DYN          3
#define ELF_PT_LOAD         1
#define ELF_EM_X86_64       62
#define ELF_EM_AARCH64      183

#define PE_SIGNATURE        "PE\0\0"
#define PE_COFF_SIZE        20
#define PE_SECTION_SIZE     40
#define PE_OPT_MAGIC_PE32P  0x20B
#define PE_OPT_MIN_SIZE     60          /* through SizeOfImage */
#define PE_MACHINE_AMD64    0x8664
#define PE_MACHINE_ARM64    0xAA64

#define MACHO_MAGIC_64      "\xcf\xfa\xed\xfe"
#define MACHO_HEADER_SIZE   32          /* sizeof(struct mach_header_64) */

#define ZIP_LOCAL_MAGIC     "PK\003\004"
#define ZIP_CENTRAL_MAGIC   "PK\001\002"
#define ZIP_END_MAGIC       "PK\005\006"
#define ZIP64_LOCATOR_MAGIC "PK\006\007"
#define ZIP64_END_MAGIC     "PK\006\006"
#define ZIP_END_SIZE        22
#define ZIP_CENTRAL_SIZE    46
#define ZIP64_LOCATOR_SIZE  20
#define ZIP64_END_SIZE      56
#define ZIP64_EXTRA_ID      0x0001      /* "ZIP64 extended information" extra field */
#define ZIP32_SENTINEL      0xFFFFFFFFu /* "the real value is in the ZIP64 extra field" */

/* ═══════════════════════════════════════════════════════════════════════
 * Checked little-endian access
 * ═══════════════════════════════════════════════════════════════════════ */

static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)(p[0] | (p[1] << 8));
}

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

static uint64_t rd64(const uint8_t *p)
{
    return (uint64_t)rd32(p) | ((uint64_t)rd32(p + 4) << 32);
}

/* True when [off, off+len) is inside a buffer of `size` bytes; cannot overflow */
static bool in_file(size_t size, uint64_t off, uint64_t len)
{
    return len <= size && off <= size - len;
}

/* ═══════════════════════════════════════════════════════════════════════
 * Detection
 * ═══════════════════════════════════════════════════════════════════════ */

static E9_APEKind ape_kind(const uint8_t *data, size_t size)
{
    if (data == NULL || size < E9_APE_MAGIC_SIZE)
        return E9_APE_KIND_NONE;
    if (memcmp(data, E9_APE_MAGIC_MZ, E9_APE_MAGIC_SIZE) == 0)
        return E9_APE_KIND_MZ;
    if (memcmp(data, E9_APE_MAGIC_UNIX, E9_APE_MAGIC_SIZE) == 0)
        return E9_APE_KIND_UNIX;
    if (memcmp(data, E9_APE_MAGIC_DBG, E9_APE_MAGIC_SIZE) == 0)
        return E9_APE_KIND_DBG;
    return E9_APE_KIND_NONE;
}

bool e9_ape_detect(const uint8_t *data, size_t size)
{
    return ape_kind(data, size) != E9_APE_KIND_NONE;
}

int e9_ape_host_arch(void)
{
#if defined(__x86_64__)
    return E9_APE_ARCH_AMD64;
#elif defined(__aarch64__)
    return E9_APE_ARCH_ARM64;
#else
    return -1;
#endif
}

/* ═══════════════════════════════════════════════════════════════════════
 * ELF headers
 * ═══════════════════════════════════════════════════════════════════════ */

/*
 * Validate one 64-byte ELF header and read its PT_LOAD program headers
 * from the file. On success the view for the header's architecture is
 * stored in *info and the architecture is returned. Returns -1 when the
 * header is not usable; *info is then unchanged. The first usable header
 * for an architecture wins, as in the reference loader.
 */
static int load_elf(const uint8_t *data, size_t size, const uint8_t *ehdr,
                    off_t header_offset, E9_APEInfo *info)
{
    if (memcmp(ehdr, ELF_MAGIC, 4) != 0)
        return -1;
    if (ehdr[4] != ELF_CLASS64 || ehdr[5] != ELF_DATA2LSB)
        return -1;

    uint16_t type = rd16(ehdr + 16);
    if (type != ELF_ET_EXEC && type != ELF_ET_DYN)
        return -1;

    int arch;
    switch (rd16(ehdr + 18))
    {
        case ELF_EM_X86_64:  arch = E9_APE_ARCH_AMD64; break;
        case ELF_EM_AARCH64: arch = E9_APE_ARCH_ARM64; break;
        default:             return -1;
    }
    if (info->elf[arch].present)
        return -1;

    uint64_t phoff = rd64(ehdr + 32);
    uint16_t phentsize = rd16(ehdr + 54);
    uint16_t phnum = rd16(ehdr + 56);
    if (phentsize != ELF_PHDR_SIZE || phnum == 0 || phnum > ELF_MAX_PHNUM)
        return -1;
    if (!in_file(size, phoff, (uint64_t)phnum * ELF_PHDR_SIZE))
        return -1;

    E9_APEElf elf;
    memset(&elf, 0, sizeof(elf));
    elf.present = true;
    elf.header_offset = header_offset;
    elf.osabi = ehdr[7];
    elf.type = type;
    elf.entry = rd64(ehdr + 24);
    elf.phoff = phoff;
    elf.phnum = phnum;

    for (uint16_t i = 0; i < phnum; i++)
    {
        const uint8_t *ph = data + phoff + (size_t)i * ELF_PHDR_SIZE;
        if (rd32(ph) != ELF_PT_LOAD)
            continue;

        E9_APESegment seg;
        seg.flags = rd32(ph + 4);
        seg.offset = rd64(ph + 8);
        seg.vaddr = rd64(ph + 16);
        seg.filesz = rd64(ph + 32);
        seg.memsz = rd64(ph + 40);

        if (seg.filesz > seg.memsz)
            return -1;
        if (seg.vaddr + seg.memsz < seg.vaddr)
            return -1;
        if (!in_file(size, seg.offset, seg.filesz))
            return -1;
        if (elf.num_segments == E9_APE_MAX_SEGMENTS)
            return -1;
        elf.segments[elf.num_segments++] = seg;
    }
    if (elf.num_segments == 0)
        return -1;

    info->elf[arch] = elf;
    return arch;
}

/*
 * Find each  printf '...'  statement in the first 8192 bytes, decode its
 * body, and try it as an ELF header.
 *
 * Decoding is the algorithm of the specification: a backslash followed
 * by one to three octal digits is one byte; every other character is
 * itself. Only the first 64 decoded bytes are kept, which is the whole
 * Elf64_Ehdr.
 */
static void scan_elf_headers(const uint8_t *data, size_t size, E9_APEInfo *info)
{
    static const char stmt[] = "printf '";
    const size_t stmt_len = sizeof(stmt) - 1;
    size_t window = size < E9_APE_HEADER_WINDOW ? size : E9_APE_HEADER_WINDOW;

    for (size_t i = 0; i + stmt_len <= window; i++)
    {
        if (memcmp(data + i, stmt, stmt_len) != 0)
            continue;

        uint8_t ehdr[ELF_EHDR_SIZE];
        size_t n = 0;
        size_t j = i + stmt_len;

        while (j < window && n < ELF_EHDR_SIZE)
        {
            unsigned c = data[j++];
            if (c == '\'')
                break;
            if (c == '\\' && j < window && data[j] >= '0' && data[j] <= '7')
            {
                c = 0;
                for (int k = 0; k < 3 && j < window &&
                                data[j] >= '0' && data[j] <= '7'; k++)
                    c = c * 8 + (unsigned)(data[j++] - '0');
            }
            ehdr[n++] = (uint8_t)c;
        }

        if (n == ELF_EHDR_SIZE)
            (void)load_elf(data, size, ehdr, (off_t)(i + stmt_len), info);
    }
}

/* ═══════════════════════════════════════════════════════════════════════
 * PE header
 * ═══════════════════════════════════════════════════════════════════════ */

/*
 * Read the PE headers and the section table. The PE view is stored only
 * when every header and every section's file data is inside the file.
 */
static void parse_pe(const uint8_t *data, size_t size, E9_APEInfo *info)
{
    if (size < 0x40)
        return;

    uint64_t pe = rd32(data + 0x3C);
    if (!in_file(size, pe, 4 + PE_COFF_SIZE))
        return;
    if (memcmp(data + pe, PE_SIGNATURE, 4) != 0)
        return;

    const uint8_t *coff = data + pe + 4;
    uint16_t machine = rd16(coff);
    uint16_t nsec = rd16(coff + 2);
    uint16_t opt_size = rd16(coff + 16);
    if (machine != PE_MACHINE_AMD64 && machine != PE_MACHINE_ARM64)
        return;
    if (nsec == 0 || nsec > E9_APE_MAX_SECTIONS)
        return;

    uint64_t opt = pe + 4 + PE_COFF_SIZE;
    if (opt_size < PE_OPT_MIN_SIZE || !in_file(size, opt, opt_size))
        return;
    if (rd16(data + opt) != PE_OPT_MAGIC_PE32P)
        return;

    uint64_t table = opt + opt_size;
    if (!in_file(size, table, (uint64_t)nsec * PE_SECTION_SIZE))
        return;

    E9_APESection sections[E9_APE_MAX_SECTIONS];
    memset(sections, 0, sizeof(sections));
    for (uint16_t i = 0; i < nsec; i++)
    {
        const uint8_t *s = data + table + (size_t)i * PE_SECTION_SIZE;
        memcpy(sections[i].name, s, 8);
        sections[i].name[8] = '\0';
        sections[i].virtual_size = rd32(s + 8);
        sections[i].rva = rd32(s + 12);
        sections[i].raw_size = rd32(s + 16);
        sections[i].raw_offset = rd32(s + 20);
        sections[i].characteristics = rd32(s + 36);
        if (sections[i].raw_size != 0 &&
            !in_file(size, sections[i].raw_offset, sections[i].raw_size))
            return;
    }

    info->has_pe = true;
    info->pe_offset = (off_t)pe;
    info->pe_machine = machine;
    info->pe_image_base = rd64(data + opt + 24);
    info->pe_size = rd32(data + opt + 56);
    info->pe_num_sections = nsec;
    memcpy(info->sections, sections, sizeof(sections));
}

/* Bytes of a section that are both in the file and mapped */
static uint32_t section_span(const E9_APESection *s)
{
    if (s->virtual_size != 0 && s->virtual_size < s->raw_size)
        return s->virtual_size;
    return s->raw_size;
}

/* ═══════════════════════════════════════════════════════════════════════
 * Mach-O header (x86-64)
 * ═══════════════════════════════════════════════════════════════════════ */

/*
 * One dd argument value, as the specification's regular expression
 * defines it: an optional quote with spaces, an optional "$((" with
 * spaces, then decimal digits. Returns the index after the digits, or 0.
 */
static size_t dd_number(const uint8_t *p, size_t i, size_t end, uint64_t *out)
{
    if (i < end && (p[i] == '\'' || p[i] == '"'))
    {
        i++;
        while (i < end && p[i] == ' ')
            i++;
    }
    if (i + 3 <= end && memcmp(p + i, "$((", 3) == 0)
    {
        i += 3;
        while (i < end && p[i] == ' ')
            i++;
    }

    size_t start = i;
    uint64_t v = 0;
    while (i < end && p[i] >= '0' && p[i] <= '9')
    {
        if (v > (UINT64_MAX - 9) / 10)
            return 0;
        v = v * 10 + (uint64_t)(p[i] - '0');
        i++;
    }
    if (i == start)
        return 0;
    *out = v;
    return i;
}

/*
 * What can follow a value before the next argument: an optional "))"
 * with spaces, an optional quote with spaces, then one or more spaces,
 * then the argument name. Returns the index after the name, or 0.
 */
static size_t dd_next(const uint8_t *p, size_t i, size_t end, const char *name)
{
    size_t j = i;
    while (j < end && p[j] == ' ')
        j++;
    if (j + 2 <= end && p[j] == ')' && p[j + 1] == ')')
        i = j + 2;

    j = i;
    while (j < end && p[j] == ' ')
        j++;
    if (j < end && (p[j] == '\'' || p[j] == '"'))
        i = j + 1;

    j = i;
    while (j < end && p[j] == ' ')
        j++;
    if (j == i)
        return 0;

    size_t len = strlen(name);
    if (j + len > end || memcmp(p + j, name, len) != 0)
        return 0;
    return j + len;
}

/*
 * Find  bs=B skip=S count=C  in the shell script. The header is at file
 * offset B*S and is B*C bytes long. It is accepted only when that range
 * is inside the file and starts with the 64-bit Mach-O magic.
 */
static void scan_macho_header(const uint8_t *data, size_t size, E9_APEInfo *info)
{
    size_t window = size < E9_APE_HEADER_WINDOW ? size : E9_APE_HEADER_WINDOW;

    for (size_t i = 0; i + 3 <= window; i++)
    {
        if (memcmp(data + i, "bs=", 3) != 0)
            continue;

        uint64_t bs, skip, count;
        size_t k = dd_number(data, i + 3, window, &bs);
        if (k == 0 || (k = dd_next(data, k, window, "skip=")) == 0)
            continue;
        if ((k = dd_number(data, k, window, &skip)) == 0 ||
            (k = dd_next(data, k, window, "count=")) == 0)
            continue;
        if (dd_number(data, k, window, &count) == 0)
            continue;

        if (bs == 0 || skip > size / bs || count > size / bs)
            continue;
        uint64_t off = bs * skip;
        uint64_t len = bs * count;
        if (len < MACHO_HEADER_SIZE || !in_file(size, off, len))
            continue;
        if (memcmp(data + off, MACHO_MAGIC_64, 4) != 0)
            continue;

        info->has_macho = true;
        info->macho_offset = (off_t)off;
        info->macho_size = (size_t)len;
        return;
    }
}

/* ═══════════════════════════════════════════════════════════════════════
 * ZipOS
 * ═══════════════════════════════════════════════════════════════════════ */

/*
 * Length of the central directory record at `pos`, or 0 when the bytes
 * in [pos, end) are not one complete record.
 */
static size_t cdir_record_len(const uint8_t *data, uint64_t pos, uint64_t end)
{
    if (pos > end || end - pos < ZIP_CENTRAL_SIZE)
        return 0;
    if (memcmp(data + pos, ZIP_CENTRAL_MAGIC, 4) != 0)
        return 0;
    size_t len = (size_t)ZIP_CENTRAL_SIZE + rd16(data + pos + 28) +
                 rd16(data + pos + 30) + rd16(data + pos + 32);
    if (len > end - pos)
        return 0;
    return len;
}

/* Sizes and local header offset of one central directory record */
typedef struct {
    uint64_t compressed;
    uint64_t uncompressed;
    uint64_t local;
    bool     local_known;   /* false: the 32-bit field is the sentinel and no ZIP64 value replaced it */
} CdirEntry;

/*
 * Read the sizes and the local header offset of the complete record `r`
 * (cdir_record_len() accepted it). A 32-bit field that holds 0xFFFFFFFF
 * has its real value in the ZIP64 extra field, which stores only the
 * values that overflowed, in this order: uncompressed size, compressed
 * size, local header offset. A value whose ZIP64 field is missing stays
 * 0xFFFFFFFF, and for the offset local_known is then false: 0xFFFFFFFF is
 * a marker, never an offset to follow.
 */
static void cdir_entry(const uint8_t *r, CdirEntry *e)
{
    e->compressed = rd32(r + 20);
    e->uncompressed = rd32(r + 24);
    e->local = rd32(r + 42);
    e->local_known = (e->local != ZIP32_SENTINEL);

    const uint8_t *x = r + ZIP_CENTRAL_SIZE + rd16(r + 28);
    size_t left = rd16(r + 30);
    while (left >= 4)
    {
        uint16_t id = rd16(x);
        size_t len = rd16(x + 2);
        x += 4;
        left -= 4;
        if (len > left)
            return;
        if (id == ZIP64_EXTRA_ID)
        {
            if (e->uncompressed == ZIP32_SENTINEL && len >= 8)
            {
                e->uncompressed = rd64(x);
                x += 8;
                len -= 8;
            }
            if (e->compressed == ZIP32_SENTINEL && len >= 8)
            {
                e->compressed = rd64(x);
                x += 8;
                len -= 8;
            }
            if (e->local == ZIP32_SENTINEL && len >= 8)
            {
                e->local = rd64(x);
                e->local_known = true;
            }
            return;
        }
        x += len;
        left -= len;
    }
}

/* End of the highest file range below `limit` that a program image owns */
static uint64_t images_end(const E9_APEInfo *info, uint64_t limit)
{
    uint64_t end = 0;

    for (int a = 0; a < E9_APE_ARCH_COUNT; a++)
    {
        const E9_APEElf *elf = &info->elf[a];
        for (size_t i = 0; elf->present && i < elf->num_segments; i++)
        {
            uint64_t e = elf->segments[i].offset + elf->segments[i].filesz;
            if (e <= limit && e > end)
                end = e;
        }
    }
    for (uint16_t i = 0; info->has_pe && i < info->pe_num_sections; i++)
    {
        uint64_t e = (uint64_t)info->sections[i].raw_offset + info->sections[i].raw_size;
        if (e <= limit && e > end)
            end = e;
    }
    return end;
}

/*
 * Find the ZIP that ZipOS reads: the last end-of-central-directory record
 * in the file, with its ZIP64 form when a ZIP64 locator precedes it.
 */
static void parse_zipos(const uint8_t *data, size_t size, E9_APEInfo *info)
{
    if (size < ZIP_END_SIZE)
        return;

    size_t lowest = size > ZIP_END_SIZE + 65535 ? size - (ZIP_END_SIZE + 65535) : 0;
    for (size_t i = size - ZIP_END_SIZE + 1; i-- > lowest; )
    {
        if (memcmp(data + i, ZIP_END_MAGIC, 4) != 0)
            continue;
        if (!in_file(size, i, (uint64_t)ZIP_END_SIZE + rd16(data + i + 20)))
            continue;

        uint64_t entries = rd16(data + i + 10);
        uint64_t cd_size = rd32(data + i + 12);
        uint64_t cd_off = rd32(data + i + 16);

        /* ZIP64: a locator immediately before the record names the real one */
        if (i >= ZIP64_LOCATOR_SIZE &&
            memcmp(data + i - ZIP64_LOCATOR_SIZE, ZIP64_LOCATOR_MAGIC, 4) == 0)
        {
            uint64_t end64 = rd64(data + i - ZIP64_LOCATOR_SIZE + 8);
            if (in_file(size, end64, ZIP64_END_SIZE) &&
                memcmp(data + end64, ZIP64_END_MAGIC, 4) == 0)
            {
                entries = rd64(data + end64 + 32);
                cd_size = rd64(data + end64 + 40);
                cd_off = rd64(data + end64 + 48);
            }
        }

        /* the directory must lie before the record that describes it */
        if (!in_file(i, cd_off, cd_size) || entries > UINT32_MAX)
            continue;

        /* the ZIP starts at the lowest local file header that the directory names */
        uint64_t start = cd_off;
        uint64_t pos = cd_off;
        uint64_t cd_end = cd_off + cd_size;
        uint64_t seen = 0;
        bool incomplete = false;
        for (size_t len; (len = cdir_record_len(data, pos, cd_end)) != 0; pos += len)
        {
            CdirEntry e;
            cdir_entry(data + pos, &e);
            seen++;
            if (e.local_known && e.local < cd_off && in_file(size, e.local, 4) &&
                memcmp(data + e.local, ZIP_LOCAL_MAGIC, 4) == 0)
            {
                if (e.local < start)
                    start = e.local;
            }
            else
            {
                incomplete = true;
            }
        }
        if (seen != entries)
            incomplete = true;

        /*
         * Fail closed. When a record does not lead to a local file header
         * (an offset that is unknown, outside the file, or not a header) or
         * the directory holds fewer records than it declares, the true start
         * of the ZIP is not known. Protect everything after the program
         * images, which is the only place ZIP content can be.
         */
        if (incomplete)
        {
            uint64_t images = images_end(info, cd_off);
            if (images < start)
                start = images;
        }
        info->zipos_incomplete = incomplete;

        info->zipos_start = (off_t)start;
        info->zipos_central_dir = (off_t)cd_off;
        info->zipos_central_dir_size = (size_t)cd_size;
        info->zipos_end = (off_t)(i + ZIP_END_SIZE + rd16(data + i + 20));
        info->zipos_num_entries = (uint32_t)entries;
        return;
    }
}

/* ═══════════════════════════════════════════════════════════════════════
 * Parsing
 * ═══════════════════════════════════════════════════════════════════════ */

int e9_ape_parse(const uint8_t *data, size_t size, E9_APEInfo *info)
{
    if (data == NULL || info == NULL)
        return -1;

    memset(info, 0, sizeof(*info));
    info->file_size = size;
    info->preserve_zipos = true;
    info->kind = ape_kind(data, size);

    if (info->kind != E9_APE_KIND_NONE)
    {
        info->is_cosmopolitan = true;
        scan_elf_headers(data, size, info);
        if (info->kind == E9_APE_KIND_MZ)
            parse_pe(data, size, info);
        scan_macho_header(data, size, info);
    }
    else if (size >= ELF_EHDR_SIZE && memcmp(data, ELF_MAGIC, 4) == 0)
    {
        /* --assimilate on Linux / BSD writes the ELF header at offset 0 */
        if (load_elf(data, size, data, 0, info) < 0)
            return -1;
        info->kind = E9_APE_KIND_ELF;
        info->is_assimilated = true;
    }
    else
    {
        return -1;
    }

    const E9_APEElf *arm64 = &info->elf[E9_APE_ARCH_ARM64];
    if (arm64->present)
    {
        info->has_arm64_elf = true;
        info->arm64_elf_offset = (off_t)arm64->segments[0].offset;
    }

    if (!info->elf[E9_APE_ARCH_AMD64].present && !arm64->present && !info->has_pe)
        return -1;

    parse_zipos(data, size, info);
    return 0;
}

/* ═══════════════════════════════════════════════════════════════════════
 * Address translation
 * ═══════════════════════════════════════════════════════════════════════ */

off_t e9_ape_vaddr_to_offset(const E9_APEInfo *info, E9_APEArch arch,
                             uint64_t vaddr, size_t len)
{
    if (info == NULL || (int)arch < 0 || (int)arch >= E9_APE_ARCH_COUNT)
        return -1;

    const E9_APEElf *elf = &info->elf[arch];
    if (!elf->present)
        return -1;

    for (size_t i = 0; i < elf->num_segments; i++)
    {
        const E9_APESegment *s = &elf->segments[i];
        if (vaddr < s->vaddr)
            continue;
        uint64_t delta = vaddr - s->vaddr;
        if (delta < s->filesz && len <= s->filesz - delta)
            return (off_t)(s->offset + delta);
    }
    return -1;
}

int e9_ape_offset_to_vaddr(const E9_APEInfo *info, E9_APEArch arch,
                           off_t offset, uint64_t *vaddr)
{
    if (info == NULL || vaddr == NULL || offset < 0 ||
        (int)arch < 0 || (int)arch >= E9_APE_ARCH_COUNT)
        return -1;

    const E9_APEElf *elf = &info->elf[arch];
    if (!elf->present)
        return -1;

    for (size_t i = 0; i < elf->num_segments; i++)
    {
        const E9_APESegment *s = &elf->segments[i];
        if ((uint64_t)offset >= s->offset &&
            (uint64_t)offset - s->offset < s->filesz)
        {
            *vaddr = s->vaddr + ((uint64_t)offset - s->offset);
            return 0;
        }
    }
    return -1;
}

/* RVA range to file offset: all of [rva, rva+len) in one section's file data */
static off_t rva_range_to_offset(const E9_APEInfo *info, uint32_t rva, size_t len)
{
    if (info == NULL || !info->has_pe)
        return -1;

    for (uint16_t i = 0; i < info->pe_num_sections; i++)
    {
        const E9_APESection *s = &info->sections[i];
        uint32_t span = section_span(s);
        if (rva < s->rva)
            continue;
        uint32_t delta = rva - s->rva;
        if (delta < span && len <= span - delta)
            return (off_t)s->raw_offset + delta;
    }
    return -1;
}

off_t e9_ape_rva_to_offset(const E9_APEInfo *info, uint32_t rva)
{
    return rva_range_to_offset(info, rva, 1);
}

uint32_t e9_ape_offset_to_rva(const E9_APEInfo *info, off_t offset)
{
    if (info == NULL || !info->has_pe || offset < 0)
        return 0;

    for (uint16_t i = 0; i < info->pe_num_sections; i++)
    {
        const E9_APESection *s = &info->sections[i];
        if ((uint64_t)offset >= s->raw_offset &&
            (uint64_t)offset - s->raw_offset < section_span(s))
            return s->rva + (uint32_t)((uint64_t)offset - s->raw_offset);
    }
    return 0;
}

/* ═══════════════════════════════════════════════════════════════════════
 * Patching
 * ═══════════════════════════════════════════════════════════════════════ */

int e9_ape_patch_offset(uint8_t *data, size_t size, const E9_APEInfo *info,
                        off_t offset, const uint8_t *patch, size_t patch_size)
{
    if (data == NULL || patch == NULL || patch_size == 0)
        return -1;

    if (offset < 0 || !in_file(size, (uint64_t)offset, patch_size))
    {
        fprintf(stderr, "e9ape: patch at offset 0x%llx (size %zu) is outside the file\n",
                (unsigned long long)offset, patch_size);
        return -1;
    }

    if (info != NULL && info->preserve_zipos && info->zipos_end > 0 &&
        (uint64_t)offset < (uint64_t)info->zipos_end &&
        (uint64_t)offset + patch_size > (uint64_t)info->zipos_start)
    {
        fprintf(stderr, "e9ape: patch at offset 0x%llx (size %zu) overlaps the ZIP at 0x%llx\n",
                (unsigned long long)offset, patch_size,
                (unsigned long long)info->zipos_start);
        return -1;
    }

    memcpy(data + offset, patch, patch_size);
    return 0;
}

int e9_ape_patch_rva(uint8_t *data, size_t size, const E9_APEInfo *info,
                     uint32_t rva, const uint8_t *patch, size_t patch_size)
{
    off_t offset = rva_range_to_offset(info, rva, patch_size);
    if (offset < 0)
    {
        fprintf(stderr, "e9ape: RVA 0x%x (size %zu) is not in one PE section's file data\n",
                rva, patch_size);
        return -1;
    }
    return e9_ape_patch_offset(data, size, info, offset, patch, patch_size);
}

int e9_ape_patch_vaddr(uint8_t *data, size_t size, const E9_APEInfo *info,
                       E9_APEArch arch, uint64_t vaddr,
                       const uint8_t *patch, size_t patch_size)
{
    off_t offset = e9_ape_vaddr_to_offset(info, arch, vaddr, patch_size);
    if (offset < 0)
    {
        fprintf(stderr, "e9ape: address 0x%llx (size %zu) is not in one ELF segment's file data\n",
                (unsigned long long)vaddr, patch_size);
        return -1;
    }
    return e9_ape_patch_offset(data, size, info, offset, patch, patch_size);
}

int e9_ape_patch(uint8_t *data, size_t size, const E9_APEInfo *info,
                 uint64_t vaddr, const uint8_t *patch, size_t patch_size)
{
    if (info == NULL)
        return -1;

    if (info->elf[E9_APE_ARCH_AMD64].present)
        return e9_ape_patch_vaddr(data, size, info, E9_APE_ARCH_AMD64,
                                  vaddr, patch, patch_size);

    if (info->has_pe && vaddr >= info->pe_image_base &&
        vaddr - info->pe_image_base <= UINT32_MAX)
        return e9_ape_patch_rva(data, size, info,
                                (uint32_t)(vaddr - info->pe_image_base),
                                patch, patch_size);

    fprintf(stderr, "e9ape: no x86-64 view maps address 0x%llx\n",
            (unsigned long long)vaddr);
    return -1;
}

/* ═══════════════════════════════════════════════════════════════════════
 * ZipOS listing
 * ═══════════════════════════════════════════════════════════════════════ */

E9_ZipOSEntry *e9_ape_zipos_list(const uint8_t *data, size_t size,
                               const E9_APEInfo *info, size_t *out_count)
{
    if (out_count == NULL)
        return NULL;
    *out_count = 0;

    if (data == NULL || info == NULL || info->zipos_end <= 0)
        return NULL;
    if (!in_file(size, (uint64_t)info->zipos_central_dir, info->zipos_central_dir_size))
        return NULL;

    uint64_t begin = (uint64_t)info->zipos_central_dir;
    uint64_t end = begin + info->zipos_central_dir_size;

    size_t count = 0;
    uint64_t pos = begin;
    for (size_t len; (len = cdir_record_len(data, pos, end)) != 0; pos += len)
        count++;
    if (count == 0)
        return NULL;

    E9_ZipOSEntry *entries = (E9_ZipOSEntry *)calloc(count, sizeof(E9_ZipOSEntry));
    if (entries == NULL)
        return NULL;

    pos = begin;
    for (size_t i = 0; i < count; i++)
    {
        /* same bytes as the counting pass, so every record is complete */
        size_t len = cdir_record_len(data, pos, end);
        const uint8_t *r = data + pos;
        uint16_t name_len = rd16(r + 28);

        entries[i].compression = rd16(r + 10);
        entries[i].crc32 = rd32(r + 16);
        CdirEntry e;
        cdir_entry(r, &e);
        entries[i].compressed_size = e.compressed;
        entries[i].uncompressed_size = e.uncompressed;
        entries[i].local_header_offset = e.local;
        entries[i].name = (char *)malloc((size_t)name_len + 1);
        if (entries[i].name == NULL)
        {
            e9_ape_zipos_free_list(entries, count);
            return NULL;
        }
        memcpy(entries[i].name, r + ZIP_CENTRAL_SIZE, name_len);
        entries[i].name[name_len] = '\0';
        entries[i].is_directory = (name_len > 0 && r[ZIP_CENTRAL_SIZE + name_len - 1] == '/');

        pos += len;
    }

    *out_count = count;
    return entries;
}

void e9_ape_zipos_free_list(E9_ZipOSEntry *entries, size_t count)
{
    if (entries == NULL)
        return;

    for (size_t i = 0; i < count; i++)
        free(entries[i].name);

    free(entries);
}

bool e9_ape_zipos_exists(const uint8_t *data, size_t size,
                          const E9_APEInfo *info, const char *path)
{
    if (path == NULL)
        return false;

    size_t count;
    E9_ZipOSEntry *entries = e9_ape_zipos_list(data, size, info, &count);
    if (entries == NULL)
        return false;

    bool found = false;
    for (size_t i = 0; i < count; i++)
    {
        if (strcmp(entries[i].name, path) == 0)
        {
            found = true;
            break;
        }
    }

    e9_ape_zipos_free_list(entries, count);
    return found;
}

/* ═══════════════════════════════════════════════════════════════════════
 * Utilities
 * ═══════════════════════════════════════════════════════════════════════ */

const char *e9_ape_get_self_path(void)
{
#ifdef __COSMOPOLITAN__
    /* Works on every OS the APE runs on (cosmocc does not define __linux__,
     * __APPLE__ or _WIN32, so the native branches below are never taken). */
    const char *self = GetProgramExecutableName();
    return (self && *self) ? self : NULL;
#elif defined(__linux__)
    static char path[4096];
    ssize_t len = readlink("/proc/self/exe", path, sizeof(path) - 1);
    if (len > 0)
    {
        path[len] = '\0';
        return path;
    }
#elif defined(__APPLE__)
    static char path[4096];
    uint32_t size = sizeof(path);
    if (_NSGetExecutablePath(path, &size) == 0)
        return path;
#endif
    return NULL;
}

static void dump_elf(const E9_APEElf *elf, const char *name, FILE *out)
{
    if (!elf->present)
    {
        fprintf(out, "  ELF %s: none\n", name);
        return;
    }
    fprintf(out, "  ELF %s: header text at 0x%llx, entry 0x%llx, %u program headers at 0x%llx\n",
            name, (unsigned long long)elf->header_offset,
            (unsigned long long)elf->entry, elf->phnum,
            (unsigned long long)elf->phoff);
    for (size_t i = 0; i < elf->num_segments; i++)
    {
        const E9_APESegment *s = &elf->segments[i];
        fprintf(out, "    load %c%c%c vaddr=0x%llx offset=0x%llx filesz=0x%llx memsz=0x%llx\n",
                (s->flags & 4) ? 'r' : '-', (s->flags & 2) ? 'w' : '-',
                (s->flags & 1) ? 'x' : '-',
                (unsigned long long)s->vaddr, (unsigned long long)s->offset,
                (unsigned long long)s->filesz, (unsigned long long)s->memsz);
    }
}

void e9_ape_dump_info(const E9_APEInfo *info, FILE *out)
{
    static const char *const kinds[] = {
        "none", "MZqFpD (MZ)", "jartsr (UNIX only)", "APEDBG (debug)", "ELF (assimilated)"
    };

    if (info == NULL || out == NULL)
        return;

    fprintf(out, "APE Info:\n");
    fprintf(out, "  Size: %zu bytes\n", info->file_size);
    fprintf(out, "  Magic: %s\n",
            (unsigned)info->kind < sizeof(kinds) / sizeof(kinds[0]) ? kinds[info->kind] : "?");
    dump_elf(&info->elf[E9_APE_ARCH_AMD64], "x86-64", out);
    dump_elf(&info->elf[E9_APE_ARCH_ARM64], "aarch64", out);

    if (info->has_pe)
    {
        fprintf(out, "  PE: header at 0x%llx, machine 0x%x, image base 0x%llx, %u sections\n",
                (unsigned long long)info->pe_offset, info->pe_machine,
                (unsigned long long)info->pe_image_base, info->pe_num_sections);
        for (uint16_t i = 0; i < info->pe_num_sections; i++)
        {
            const E9_APESection *s = &info->sections[i];
            fprintf(out, "    %-8s rva=0x%x vsize=0x%x offset=0x%x size=0x%x\n",
                    s->name, s->rva, s->virtual_size, s->raw_offset, s->raw_size);
        }
    }
    else
    {
        fprintf(out, "  PE: none\n");
    }

    if (info->has_macho)
        fprintf(out, "  Mach-O x86-64 header: offset=0x%llx size=0x%zx\n",
                (unsigned long long)info->macho_offset, info->macho_size);
    else
        fprintf(out, "  Mach-O x86-64 header: none\n");

    if (info->zipos_end > 0)
        fprintf(out, "  ZipOS: start=0x%llx directory=0x%llx end=0x%llx entries=%u%s\n",
                (unsigned long long)info->zipos_start,
                (unsigned long long)info->zipos_central_dir,
                (unsigned long long)info->zipos_end, info->zipos_num_entries,
                info->zipos_incomplete ? " (directory incomplete: range starts after the program images)" : "");
    else
        fprintf(out, "  ZipOS: none\n");
}
