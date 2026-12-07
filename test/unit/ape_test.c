/*
 * ape_test.c - tests for the APE parser and patcher (e9ape.c)
 *
 * Three kinds of evidence:
 *
 *   1. Synthetic files, built here byte by byte, for each rule of the APE
 *      specification that the parser implements (ape/specification.md in
 *      jart/cosmopolitan): the three magics, ELF headers as printf octal
 *      text in the first 8192 bytes, e_machine selection, the dd forms
 *      that locate the x86-64 Mach-O header.
 *
 *   2. A real APE. Built with cosmocc, the test binary reads itself, and
 *      checks that the file offset the parser gives for an address holds
 *      the same bytes that are in memory at that address. Set
 *      E9_APE_TEST_FILE to parse another APE (this is how a host build
 *      with -fsanitize=address,undefined is pointed at a real file).
 *
 *   3. Truncated and corrupted copies of the real file. The parser must
 *      not read outside the buffer (each copy is an exact-size heap
 *      block, so a sanitizer build sees a one-byte overrun), and every
 *      range it reports must be inside the file.
 *
 * Copyright (C) 2026 E9Studio Contributors
 * License: GPLv3+
 */

#if defined(__COSMOPOLITAN__) && !defined(_COSMO_SOURCE)
#define _COSMO_SOURCE
#endif

#include <fcntl.h>
#include <stdint.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>

#include "e9ape.h"
#include "testlib.h"

/* ── helpers ─────────────────────────────────────────────────────────── */

static const char marker[] = "E9APE-TEST-MARKER-0123456789abcdef";

static void wr16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void wr32(uint8_t *p, uint32_t v) { wr16(p, (uint16_t)v); wr16(p + 2, (uint16_t)(v >> 16)); }
static void wr64(uint8_t *p, uint64_t v) { wr32(p, (uint32_t)v); wr32(p + 4, (uint32_t)(v >> 32)); }

static uint8_t *load_file(const char *path, size_t *size)
{
    int fd = open(path, O_RDONLY);
    if (fd < 0) return NULL;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size <= 0) { close(fd); return NULL; }
    uint8_t *data = malloc((size_t)st.st_size);
    ssize_t got = 0, n;
    while (data && got < st.st_size &&
           (n = read(fd, data + got, (size_t)(st.st_size - got))) > 0)
        got += n;
    close(fd);
    if (!data || got != st.st_size) { free(data); return NULL; }
    *size = (size_t)got;
    return data;
}

/* The real APE under test: E9_APE_TEST_FILE, else this program when it is one */
static const char *real_ape_path(bool *is_self)
{
    const char *env = getenv("E9_APE_TEST_FILE");
    *is_self = false;
    if (env && *env) return env;
#ifdef __COSMOPOLITAN__
    *is_self = true;
    return e9_ape_get_self_path();
#else
    return NULL;
#endif
}

/* Every range that a successful parse reports must be inside the file */
static int ranges_inside_file(const E9_APEInfo *in, size_t size)
{
    for (int a = 0; a < E9_APE_ARCH_COUNT; a++)
    {
        const E9_APEElf *e = &in->elf[a];
        if (!e->present) continue;
        if (e->phoff > size || (uint64_t)e->phnum * 56 > size - e->phoff) return 0;
        if (e->num_segments == 0 || e->num_segments > E9_APE_MAX_SEGMENTS) return 0;
        for (size_t i = 0; i < e->num_segments; i++)
        {
            const E9_APESegment *s = &e->segments[i];
            if (s->offset > size || s->filesz > size - s->offset) return 0;
        }
    }
    if (in->has_pe)
    {
        if ((uint64_t)in->pe_offset + 24 > size) return 0;
        if (in->pe_num_sections > E9_APE_MAX_SECTIONS) return 0;
        for (uint16_t i = 0; i < in->pe_num_sections; i++)
        {
            const E9_APESection *s = &in->sections[i];
            if (s->raw_size && (uint64_t)s->raw_offset + s->raw_size > size) return 0;
        }
    }
    if (in->has_macho && (uint64_t)in->macho_offset + in->macho_size > size) return 0;
    if (in->zipos_end > 0)
    {
        if ((uint64_t)in->zipos_end > size) return 0;
        if (in->zipos_start > in->zipos_central_dir) return 0;
        if ((uint64_t)in->zipos_central_dir + in->zipos_central_dir_size >
            (uint64_t)in->zipos_end) return 0;
    }
    return 1;
}

/* ── synthetic APE builder ───────────────────────────────────────────── */

#define SYN_SIZE     0x6000
#define SYN_PHDR_X86 0x2000
#define SYN_PHDR_ARM 0x2100
#define SYN_SEG_X86  0x3000
#define SYN_SEG_ARM  0x4000
#define SYN_SEG_LEN  0x1000

static uint8_t syn[SYN_SIZE];

static size_t syn_text(size_t pos, const char *s)
{
    size_t n = strlen(s);
    memcpy(syn + pos, s, n);
    return pos + n;
}

/*
 * Append  printf '<body>'  where the body encodes `bytes` the way the
 * specification allows: plain ASCII, or an octal escape of one to three
 * digits (short forms only where the next character is not an octal digit).
 */
static size_t syn_printf(size_t pos, const uint8_t *bytes, size_t n)
{
    pos = syn_text(pos, "printf '");
    for (size_t i = 0; i < n; i++)
    {
        uint8_t b = bytes[i];
        bool raw = b >= 0x20 && b < 0x7f && b != '\'' && b != '\\';
        if (raw) { syn[pos++] = b; continue; }
        bool next_is_digit = i + 1 < n && bytes[i + 1] >= '0' && bytes[i + 1] <= '7';
        char esc[8];
        snprintf(esc, sizeof(esc), next_is_digit ? "\\%03o" : "\\%o", b);
        pos = syn_text(pos, esc);
    }
    return syn_text(pos, "'\n");
}

static void make_ehdr(uint8_t e[64], uint16_t machine, uint64_t phoff, uint16_t phnum)
{
    memset(e, 0, 64);
    memcpy(e, "\177ELF", 4);
    e[4] = 2;                       /* ELFCLASS64 */
    e[5] = 1;                       /* ELFDATA2LSB */
    e[6] = 1;
    e[7] = 9;                       /* ELFOSABI_FREEBSD */
    wr16(e + 16, 2);                /* ET_EXEC */
    wr16(e + 18, machine);
    wr32(e + 20, 1);
    wr64(e + 24, 0x401000);         /* e_entry */
    wr64(e + 32, phoff);
    wr16(e + 52, 64);               /* e_ehsize */
    wr16(e + 54, 56);               /* e_phentsize */
    wr16(e + 56, phnum);
}

static void make_load(uint8_t *p, uint64_t offset, uint64_t vaddr, uint64_t filesz, uint64_t memsz)
{
    memset(p, 0, 56);
    wr32(p, 1);                     /* PT_LOAD */
    wr32(p + 4, 5);                 /* R+X */
    wr64(p + 8, offset);
    wr64(p + 16, vaddr);
    wr64(p + 24, vaddr);
    wr64(p + 32, filesz);
    wr64(p + 40, memsz);
    wr64(p + 48, 0x1000);
}

/* A two-architecture file; returns the offset just after the script text */
static size_t syn_fat(const char *magic)
{
    uint8_t e[64];
    memset(syn, 0, sizeof(syn));
    size_t pos = syn_text(0, magic);
    pos = syn_text(pos, "\n#'\"\no=$(command -v \"$0\")\n");
    make_ehdr(e, 62, SYN_PHDR_X86, 1);
    pos = syn_printf(pos, e, 64);
    make_ehdr(e, 183, SYN_PHDR_ARM, 1);
    pos = syn_printf(pos, e, 64);
    make_load(syn + SYN_PHDR_X86, SYN_SEG_X86, 0x400000, SYN_SEG_LEN, SYN_SEG_LEN + 0x800);
    make_load(syn + SYN_PHDR_ARM, SYN_SEG_ARM, 0x800000000ull, SYN_SEG_LEN, SYN_SEG_LEN);
    return pos;
}

/* ── detection ───────────────────────────────────────────────────────── */

TEST(ape, detect_accepts_only_the_three_magics)
{
    uint8_t buf[128];
    memset(buf, 0, sizeof(buf));

    memcpy(buf, "MZqFpD='", 8);
    EXPECT_TRUE(e9_ape_detect(buf, sizeof(buf)));
    memcpy(buf, "jartsr='", 8);
    EXPECT_TRUE(e9_ape_detect(buf, sizeof(buf)));
    memcpy(buf, "APEDBG='", 8);
    EXPECT_TRUE(e9_ape_detect(buf, sizeof(buf)));
    EXPECT_TRUE(!e9_ape_detect(buf, 7));
    EXPECT_TRUE(!e9_ape_detect(NULL, 64));

    /* a plain Windows executable: MZ and a PE signature, no APE magic */
    memset(buf, 0, sizeof(buf));
    buf[0] = 'M'; buf[1] = 'Z';
    wr32(buf + 0x3C, 0x40);
    memcpy(buf + 0x40, "PE\0\0", 4);
    EXPECT_TRUE(!e9_ape_detect(buf, sizeof(buf)));
    E9_APEInfo info;
    EXPECT_EQ(-1, e9_ape_parse(buf, sizeof(buf), &info));

    memcpy(buf, "\177ELF", 4);
    EXPECT_TRUE(!e9_ape_detect(buf, sizeof(buf)));
}

/* ── ELF headers in printf statements ────────────────────────────────── */

TEST(ape, printf_headers_are_decoded_for_each_architecture)
{
    E9_APEInfo info;
    syn_fat("jartsr='");
    ASSERT_EQ(0, e9_ape_parse(syn, sizeof(syn), &info));
    EXPECT_EQ(E9_APE_KIND_UNIX, info.kind);
    EXPECT_TRUE(!info.has_pe);

    const E9_APEElf *x86 = &info.elf[E9_APE_ARCH_AMD64];
    const E9_APEElf *arm = &info.elf[E9_APE_ARCH_ARM64];
    ASSERT_TRUE(x86->present && arm->present);
    EXPECT_EQ(SYN_PHDR_X86, x86->phoff);
    EXPECT_EQ(SYN_PHDR_ARM, arm->phoff);
    EXPECT_EQ(9, x86->osabi);
    EXPECT_EQ(0x401000, x86->entry);
    EXPECT_EQ(1, x86->num_segments);
    EXPECT_TRUE(info.has_arm64_elf);
    EXPECT_EQ(SYN_SEG_ARM, info.arm64_elf_offset);

    /* each architecture maps its own addresses */
    EXPECT_EQ(SYN_SEG_X86 + 0x10, e9_ape_vaddr_to_offset(&info, E9_APE_ARCH_AMD64, 0x400010, 1));
    EXPECT_EQ(SYN_SEG_ARM + 0x10, e9_ape_vaddr_to_offset(&info, E9_APE_ARCH_ARM64, 0x800000010ull, 1));
    EXPECT_EQ(-1, e9_ape_vaddr_to_offset(&info, E9_APE_ARCH_ARM64, 0x400010, 1));

    /* last file byte of the segment is mapped; a range that runs past it is not */
    EXPECT_EQ(SYN_SEG_X86 + SYN_SEG_LEN - 1,
              e9_ape_vaddr_to_offset(&info, E9_APE_ARCH_AMD64, 0x400000 + SYN_SEG_LEN - 1, 1));
    EXPECT_EQ(-1, e9_ape_vaddr_to_offset(&info, E9_APE_ARCH_AMD64, 0x400000 + SYN_SEG_LEN - 1, 2));
    /* zero-filled memory (memsz beyond filesz) has no file offset */
    EXPECT_EQ(-1, e9_ape_vaddr_to_offset(&info, E9_APE_ARCH_AMD64, 0x400000 + SYN_SEG_LEN, 1));
    EXPECT_EQ(-1, e9_ape_vaddr_to_offset(&info, E9_APE_ARCH_AMD64, 0x3fffff, 1));
    EXPECT_EQ(-1, e9_ape_vaddr_to_offset(&info, E9_APE_ARCH_AMD64, UINT64_MAX, SIZE_MAX));

    uint64_t va = 0;
    EXPECT_EQ(0, e9_ape_offset_to_vaddr(&info, E9_APE_ARCH_AMD64, SYN_SEG_X86 + 0x20, &va));
    EXPECT_EQ(0x400020, va);
    EXPECT_EQ(-1, e9_ape_offset_to_vaddr(&info, E9_APE_ARCH_AMD64, 0x100, &va));
}

TEST(ape, e_machine_selects_the_architecture)
{
    E9_APEInfo info;
    uint8_t e[64];

    /* one statement for a machine that APE does not define: not accepted */
    memset(syn, 0, sizeof(syn));
    size_t pos = syn_text(0, "jartsr='\n");
    make_ehdr(e, 3 /* EM_386 */, SYN_PHDR_X86, 1);
    syn_printf(pos, e, 64);
    make_load(syn + SYN_PHDR_X86, SYN_SEG_X86, 0x400000, SYN_SEG_LEN, SYN_SEG_LEN);
    EXPECT_EQ(-1, e9_ape_parse(syn, sizeof(syn), &info));

    /* AArch64 statement first, x86-64 second: order does not matter */
    memset(syn, 0, sizeof(syn));
    pos = syn_text(0, "APEDBG='\n");
    make_ehdr(e, 183, SYN_PHDR_ARM, 1);
    pos = syn_printf(pos, e, 64);
    make_ehdr(e, 62, SYN_PHDR_X86, 1);
    syn_printf(pos, e, 64);
    make_load(syn + SYN_PHDR_X86, SYN_SEG_X86, 0x400000, SYN_SEG_LEN, SYN_SEG_LEN);
    make_load(syn + SYN_PHDR_ARM, SYN_SEG_ARM, 0x800000000ull, SYN_SEG_LEN, SYN_SEG_LEN);
    ASSERT_EQ(0, e9_ape_parse(syn, sizeof(syn), &info));
    EXPECT_EQ(E9_APE_KIND_DBG, info.kind);
    EXPECT_EQ(SYN_PHDR_X86, info.elf[E9_APE_ARCH_AMD64].phoff);
    EXPECT_EQ(SYN_PHDR_ARM, info.elf[E9_APE_ARCH_ARM64].phoff);
}

TEST(ape, unusable_headers_are_rejected)
{
    E9_APEInfo info;
    uint8_t e[64];
    size_t pos;

    /* e_phentsize is not sizeof(Elf64_Phdr) */
    memset(syn, 0, sizeof(syn));
    pos = syn_text(0, "jartsr='\n");
    make_ehdr(e, 62, SYN_PHDR_X86, 1);
    wr16(e + 54, 32);
    syn_printf(pos, e, 64);
    make_load(syn + SYN_PHDR_X86, SYN_SEG_X86, 0x400000, SYN_SEG_LEN, SYN_SEG_LEN);
    EXPECT_EQ(-1, e9_ape_parse(syn, sizeof(syn), &info));

    /* program headers outside the file */
    memset(syn, 0, sizeof(syn));
    pos = syn_text(0, "jartsr='\n");
    make_ehdr(e, 62, SYN_SIZE - 8, 1);
    syn_printf(pos, e, 64);
    EXPECT_EQ(-1, e9_ape_parse(syn, sizeof(syn), &info));

    /* e_phoff near UINT64_MAX: the range check must not wrap */
    memset(syn, 0, sizeof(syn));
    pos = syn_text(0, "jartsr='\n");
    make_ehdr(e, 62, UINT64_MAX - 16, 1);
    syn_printf(pos, e, 64);
    EXPECT_EQ(-1, e9_ape_parse(syn, sizeof(syn), &info));

    /* segment file data outside the file */
    memset(syn, 0, sizeof(syn));
    pos = syn_text(0, "jartsr='\n");
    make_ehdr(e, 62, SYN_PHDR_X86, 1);
    syn_printf(pos, e, 64);
    make_load(syn + SYN_PHDR_X86, SYN_SIZE - 0x10, 0x400000, 0x20, 0x20);
    EXPECT_EQ(-1, e9_ape_parse(syn, sizeof(syn), &info));

    /* p_offset + p_filesz wraps */
    make_load(syn + SYN_PHDR_X86, UINT64_MAX - 4, 0x400000, 0x20, 0x20);
    EXPECT_EQ(-1, e9_ape_parse(syn, sizeof(syn), &info));

    /* a 32-bit header */
    memset(syn, 0, sizeof(syn));
    pos = syn_text(0, "jartsr='\n");
    make_ehdr(e, 62, SYN_PHDR_X86, 1);
    e[4] = 1;
    syn_printf(pos, e, 64);
    make_load(syn + SYN_PHDR_X86, SYN_SEG_X86, 0x400000, SYN_SEG_LEN, SYN_SEG_LEN);
    EXPECT_EQ(-1, e9_ape_parse(syn, sizeof(syn), &info));

    /* a statement that is cut off before 64 bytes are decoded */
    memset(syn, 0, sizeof(syn));
    pos = syn_text(0, "jartsr='\n");
    make_ehdr(e, 62, SYN_PHDR_X86, 1);
    syn_printf(pos, e, 40);
    make_load(syn + SYN_PHDR_X86, SYN_SEG_X86, 0x400000, SYN_SEG_LEN, SYN_SEG_LEN);
    EXPECT_EQ(-1, e9_ape_parse(syn, sizeof(syn), &info));
}

TEST(ape, header_statement_must_be_in_the_first_8192_bytes)
{
    E9_APEInfo info;
    uint8_t e[64];

    memset(syn, 0, sizeof(syn));
    syn_text(0, "jartsr='\n");
    make_ehdr(e, 62, SYN_PHDR_X86 + 0x800, 1);
    syn_printf(E9_APE_HEADER_WINDOW + 16, e, 64);
    make_load(syn + SYN_PHDR_X86 + 0x800, SYN_SEG_X86, 0x400000, SYN_SEG_LEN, SYN_SEG_LEN);
    EXPECT_EQ(-1, e9_ape_parse(syn, sizeof(syn), &info));

    /* the same statement inside the window is accepted */
    memset(syn, 0, sizeof(syn));
    syn_text(0, "jartsr='\n");
    syn_printf(E9_APE_HEADER_WINDOW - 600, e, 64);
    make_load(syn + SYN_PHDR_X86 + 0x800, SYN_SEG_X86, 0x400000, SYN_SEG_LEN, SYN_SEG_LEN);
    EXPECT_EQ(0, e9_ape_parse(syn, sizeof(syn), &info));
}

TEST(ape, assimilated_elf_is_parsed_through_its_own_header)
{
    /* --assimilate on Linux / BSD overwrites the start of the file with the ELF header */
    E9_APEInfo info;
    memset(syn, 0, sizeof(syn));
    make_ehdr(syn, 62, SYN_PHDR_X86, 1);
    make_load(syn + SYN_PHDR_X86, SYN_SEG_X86, 0x400000, SYN_SEG_LEN, SYN_SEG_LEN);
    EXPECT_TRUE(!e9_ape_detect(syn, sizeof(syn)));
    ASSERT_EQ(0, e9_ape_parse(syn, sizeof(syn), &info));
    EXPECT_EQ(E9_APE_KIND_ELF, info.kind);
    EXPECT_TRUE(info.is_assimilated);
    EXPECT_TRUE(!info.is_cosmopolitan);
    EXPECT_EQ(SYN_SEG_X86 + 8, e9_ape_vaddr_to_offset(&info, E9_APE_ARCH_AMD64, 0x400008, 1));

    /* an ELF for another machine is not accepted */
    wr16(syn + 18, 3);
    EXPECT_EQ(-1, e9_ape_parse(syn, sizeof(syn), &info));
}

/* ── Mach-O header through dd ────────────────────────────────────────── */

TEST(ape, macho_header_is_found_through_each_dd_form)
{
    static const char *const forms[] = {
        "dd if=\"$o\" of=\"$o\" bs=8 skip=1792     count=66       conv=notrunc 2>/dev/null\n",
        "dd if=\"$o\" of=\"$o\" bs=\"  8\" skip=\"  1792\" count=\"  66\" conv=notrunc\n",
        "dd if=\"$o\" of=\"$o\" bs=$((  8)) skip=$((  1792)) count=$((  66)) conv=notrunc\n",
        "dd if=\"$o\" of=\"$o\" bs=1 skip=14336      count=528        conv=notrunc 2>/dev/null ||exit\n",
    };
    for (size_t f = 0; f < sizeof(forms) / sizeof(forms[0]); f++)
    {
        E9_APEInfo info;
        size_t pos = syn_fat("MZqFpD='");
        /* a dd whose arguments are in another order is the loader extraction, not the header */
        pos = syn_text(pos, "dd if=\"$o\" skip=362720     count=4180       bs=1 2>/dev/null | gzip -dc\n");
        syn_text(pos, forms[f]);
        memcpy(syn + 14336, "\xcf\xfa\xed\xfe", 4);
        ASSERT_EQ(0, e9_ape_parse(syn, sizeof(syn), &info));
        EXPECT_TRUE(info.has_macho);
        EXPECT_EQ(14336, info.macho_offset);
        EXPECT_EQ(528, info.macho_size);
    }

    /* the range does not hold a Mach-O magic: not reported */
    E9_APEInfo info;
    size_t pos = syn_fat("MZqFpD='");
    syn_text(pos, forms[0]);
    ASSERT_EQ(0, e9_ape_parse(syn, sizeof(syn), &info));
    EXPECT_TRUE(!info.has_macho);

    /* a product that overflows 64 bits is not followed */
    pos = syn_fat("MZqFpD='");
    syn_text(pos, "dd if=\"$o\" of=\"$o\" bs=4294967296 skip=4294967296 count=1 conv=notrunc\n");
    ASSERT_EQ(0, e9_ape_parse(syn, sizeof(syn), &info));
    EXPECT_TRUE(!info.has_macho);
}

/* ── ZIP ─────────────────────────────────────────────────────────────── */

/* Write a one-entry ZIP at `at`; returns its end */
static size_t syn_zip(size_t at, const char *name, uint32_t cd_off_override, bool use_override)
{
    size_t n = strlen(name), pos = at;
    memcpy(syn + pos, "PK\003\004", 4);              /* local file header */
    wr16(syn + pos + 26, (uint16_t)n);
    memcpy(syn + pos + 30, name, n);
    pos += 30 + n;
    size_t cd = pos;
    memcpy(syn + pos, "PK\001\002", 4);              /* central directory record */
    wr16(syn + pos + 28, (uint16_t)n);
    wr32(syn + pos + 42, (uint32_t)at);
    memcpy(syn + pos + 46, name, n);
    pos += 46 + n;
    memcpy(syn + pos, "PK\005\006", 4);              /* end of central directory */
    wr16(syn + pos + 8, 1);
    wr16(syn + pos + 10, 1);
    wr32(syn + pos + 12, (uint32_t)(pos - cd));
    wr32(syn + pos + 16, use_override ? cd_off_override : (uint32_t)cd);
    return pos + 22;
}

TEST(ape, zip_is_located_and_listed)
{
    E9_APEInfo info;
    syn_fat("jartsr='");
    size_t end = syn_zip(0x5000, ".cosmo/VERSION", 0, false);
    ASSERT_EQ(0, e9_ape_parse(syn, end, &info));
    EXPECT_EQ(0x5000, info.zipos_start);
    EXPECT_TRUE(!info.zipos_incomplete);
    EXPECT_EQ(end, info.zipos_end);
    EXPECT_EQ(1, info.zipos_num_entries);

    size_t count = 0;
    E9_ZipOSEntry *list = e9_ape_zipos_list(syn, end, &info, &count);
    ASSERT_TRUE(list != NULL);
    ASSERT_EQ(1, count);
    EXPECT_STREQ(".cosmo/VERSION", list[0].name);
    EXPECT_EQ(0x5000, list[0].local_header_offset);
    e9_ape_zipos_free_list(list, count);
    EXPECT_TRUE(e9_ape_zipos_exists(syn, end, &info, ".cosmo/VERSION"));
    EXPECT_TRUE(!e9_ape_zipos_exists(syn, end, &info, ".cosmo/NOPE"));

    /* a directory offset outside the file: no ZIP is reported, the parse still succeeds */
    syn_fat("jartsr='");
    end = syn_zip(0x5000, "a", 0xfffffff0u, true);
    ASSERT_EQ(0, e9_ape_parse(syn, end, &info));
    EXPECT_EQ(0, info.zipos_end);
    EXPECT_TRUE(e9_ape_zipos_list(syn, end, &info, &count) == NULL);
    EXPECT_EQ(0, count);

    /* a record whose name length runs past the directory is not listed */
    syn_fat("jartsr='");
    end = syn_zip(0x5000, "abc", 0, false);
    wr16(syn + 0x5000 + 33 + 28, 0xffff);
    ASSERT_EQ(0, e9_ape_parse(syn, end, &info));
    EXPECT_TRUE(e9_ape_zipos_list(syn, end, &info, &count) == NULL);
    /* the directory declares one record and holds none that is complete: fail closed */
    EXPECT_TRUE(info.zipos_incomplete);
    EXPECT_EQ(SYN_SEG_ARM + SYN_SEG_LEN, info.zipos_start);

    /* a 32-bit offset that does not lead to a local file header: fail closed */
    syn_fat("jartsr='");
    end = syn_zip(0x5100, "abc", 0, false);
    memset(syn + 0x5100, 0, 4);
    ASSERT_EQ(0, e9_ape_parse(syn, end, &info));
    EXPECT_TRUE(info.zipos_incomplete);
    EXPECT_EQ(SYN_SEG_ARM + SYN_SEG_LEN, info.zipos_start);
    static const uint8_t four[4] = {9, 9, 9, 9};
    EXPECT_EQ(-1, e9_ape_patch_offset(syn, end, &info, 0x5100, four, 4));
}

/*
 * Write a one-entry ZIP at `at` whose central directory record uses the
 * ZIP64 form: the 32-bit sizes and local header offset hold 0xFFFFFFFF and
 * the real values are in the ZIP64 extra field. `extra_len` is the length
 * that the extra field declares for its data (24 when it is complete), and
 * `stored_local` is the local header offset that the field carries.
 */
static size_t syn_zip64(size_t at, const char *name, uint16_t extra_len, uint64_t stored_local)
{
    size_t n = strlen(name), pos = at;
    memcpy(syn + pos, "PK\003\004", 4);              /* local file header */
    wr16(syn + pos + 26, (uint16_t)n);
    memcpy(syn + pos + 30, name, n);
    pos += 30 + n;
    size_t cd = pos;
    memcpy(syn + pos, "PK\001\002", 4);              /* central directory record */
    wr32(syn + pos + 20, 0xffffffffu);               /* compressed size: see ZIP64 */
    wr32(syn + pos + 24, 0xffffffffu);               /* uncompressed size: see ZIP64 */
    wr16(syn + pos + 28, (uint16_t)n);
    wr16(syn + pos + 30, 4 + 24);                    /* extra field length */
    wr32(syn + pos + 42, 0xffffffffu);               /* local header offset: see ZIP64 */
    memcpy(syn + pos + 46, name, n);
    uint8_t *x = syn + pos + 46 + n;
    wr16(x, 0x0001);                                 /* ZIP64 extended information */
    wr16(x + 2, extra_len);
    wr64(x + 4, 0x123456789ull);                     /* uncompressed size */
    wr64(x + 12, 0x23456789aull);                    /* compressed size */
    wr64(x + 20, stored_local);                           /* local header offset */
    pos += 46 + n + 4 + 24;
    memcpy(syn + pos, "PK\005\006", 4);              /* end of central directory */
    wr16(syn + pos + 8, 1);
    wr16(syn + pos + 10, 1);
    wr32(syn + pos + 12, (uint32_t)(pos - cd));
    wr32(syn + pos + 16, (uint32_t)cd);
    return pos + 22;
}

TEST(ape, zip64_record_gives_the_real_local_header_offset)
{
    E9_APEInfo info;
    static const uint8_t four[4] = {1, 2, 3, 4};
    const off_t images = SYN_SEG_ARM + SYN_SEG_LEN;   /* end of the last program image */

    syn_fat("jartsr='");
    size_t end = syn_zip64(0x5100, "big.bin", 24, 0x5100);
    ASSERT_EQ(0, e9_ape_parse(syn, end, &info));
    /* the protected range starts at the local header, not at the directory */
    EXPECT_TRUE(!info.zipos_incomplete);
    EXPECT_EQ(0x5100, info.zipos_start);
    EXPECT_TRUE(info.zipos_central_dir > 0x5100);
    EXPECT_EQ(-1, e9_ape_patch_offset(syn, end, &info, 0x5100, four, 4));
    EXPECT_EQ(-1, e9_ape_patch_offset(syn, end, &info, 0x5100 + 30, four, 4));
    /* with a complete ZIP, the gap between the images and the ZIP is not protected */
    EXPECT_EQ(0, e9_ape_patch_offset(syn, end, &info, 0x5080, four, 4));

    size_t count = 0;
    E9_ZipOSEntry *list = e9_ape_zipos_list(syn, end, &info, &count);
    ASSERT_TRUE(list != NULL);
    ASSERT_EQ(1, count);
    EXPECT_STREQ("big.bin", list[0].name);
    EXPECT_EQ(0x5100, list[0].local_header_offset);
    EXPECT_EQ(0x123456789ull, list[0].uncompressed_size);
    EXPECT_EQ(0x23456789aull, list[0].compressed_size);
    e9_ape_zipos_free_list(list, count);

    /* an offset above 32 bits is kept whole; this file cannot hold that header,
     * so the directory is incomplete and the range falls back to the images' end */
    syn_fat("jartsr='");
    end = syn_zip64(0x5100, "big.bin", 24, 0x100005100ull);
    ASSERT_EQ(0, e9_ape_parse(syn, end, &info));
    EXPECT_TRUE(info.zipos_incomplete);
    EXPECT_EQ(images, info.zipos_start);
    list = e9_ape_zipos_list(syn, end, &info, &count);
    ASSERT_TRUE(list != NULL);
    EXPECT_TRUE(list[0].local_header_offset == 0x100005100ull);
    e9_ape_zipos_free_list(list, count);

    /* fail closed: a ZIP64 field that declares more data than the record holds (200),
     * or that has room for the two sizes only (16), leaves the offset unknown */
    static const uint16_t bad[2] = {200, 16};
    for (int k = 0; k < 2; k++)
    {
        syn_fat("jartsr='");
        end = syn_zip64(0x5100, "big.bin", bad[k], 0x5100);
        ASSERT_EQ(0, e9_ape_parse(syn, end, &info));
        EXPECT_TRUE(info.zipos_incomplete);
        EXPECT_EQ(images, info.zipos_start);
        /* the entry's header and data, and the gap before them, are protected */
        EXPECT_EQ(-1, e9_ape_patch_offset(syn, end, &info, 0x5100, four, 4));
        EXPECT_EQ(-1, e9_ape_patch_offset(syn, end, &info, 0x5100 + 30, four, 4));
        EXPECT_EQ(-1, e9_ape_patch_offset(syn, end, &info, 0x5080, four, 4));
        /* program code stays patchable */
        EXPECT_EQ(0, e9_ape_patch_offset(syn, end, &info, SYN_SEG_ARM + 0x100, four, 4));
        EXPECT_EQ(0, e9_ape_patch_vaddr(syn, end, &info, E9_APE_ARCH_AMD64, 0x400100, four, 4));
        list = e9_ape_zipos_list(syn, end, &info, &count);
        ASSERT_TRUE(list != NULL);
        EXPECT_TRUE(list[0].local_header_offset == 0xffffffffull);
        e9_ape_zipos_free_list(list, count);
    }
}
/* ── a file above 4 GiB (sparse mapping; only a few pages are touched) ── */

#define BIG_SIZE   (0x100000000ull + 0x2000)
#define BIG_CD_AT  0x100000200ull

static uint8_t *big_map(void)
{
    int flags = MAP_PRIVATE | MAP_ANONYMOUS;
#ifdef MAP_NORESERVE
    flags |= MAP_NORESERVE;
#endif
    uint8_t *f = mmap(NULL, (size_t)BIG_SIZE, PROT_READ | PROT_WRITE, flags, -1, 0);
    if (f == MAP_FAILED) return NULL;
    syn_fat("jartsr='");
    memcpy(f, syn, sizeof(syn));
    return f;
}

/*
 * Write a one-entry ZIP in ZIP64 form: local file header at `local_at`,
 * central directory at BIG_CD_AT followed by the ZIP64 end record, its
 * locator and the 32-bit end record with sentinels. The record's ZIP64
 * field holds the offset only and declares `zip64_len` data bytes (8 when
 * complete). Returns the file size.
 */
static uint64_t big_zip(uint8_t *f, uint64_t local_at, uint16_t zip64_len)
{
    memcpy(f + local_at, "PK\003\004", 4);
    wr16(f + local_at + 26, 1);
    f[local_at + 30] = 'a';

    uint8_t *r = f + BIG_CD_AT;
    memcpy(r, "PK\001\002", 4);
    wr16(r + 28, 1);                 /* name length */
    wr16(r + 30, 4 + 8);             /* extra field length */
    wr32(r + 42, 0xffffffffu);       /* local header offset: see ZIP64 */
    r[46] = 'a';
    wr16(r + 47, 0x0001);
    wr16(r + 49, zip64_len);
    wr64(r + 51, local_at);

    uint64_t end64 = BIG_CD_AT + 46 + 1 + 12;
    uint8_t *z = f + end64;
    memcpy(z, "PK\006\006", 4);      /* ZIP64 end of central directory */
    wr64(z + 4, 44);
    wr64(z + 24, 1);
    wr64(z + 32, 1);
    wr64(z + 40, end64 - BIG_CD_AT);
    wr64(z + 48, BIG_CD_AT);
    z += 56;
    memcpy(z, "PK\006\007", 4);      /* ZIP64 locator */
    wr64(z + 8, end64);
    wr32(z + 16, 1);
    z += 20;
    memcpy(z, "PK\005\006", 4);      /* 32-bit end record: every value is a sentinel */
    wr16(z + 8, 0xffff);
    wr16(z + 10, 0xffff);
    wr32(z + 12, 0xffffffffu);
    wr32(z + 16, 0xffffffffu);
    return end64 + 56 + 20 + 22;
}

TEST(ape, zip_above_4gib_is_resolved_through_its_zip64_records)
{
#if SIZE_MAX < 0x200000000ull
    SKIP_TEST("needs a 64-bit address space");
#else
    static const uint8_t four[4] = {1, 2, 3, 4};
    const uint64_t at = 0x100000100ull;
    uint8_t *f = big_map();
    if (!f) SKIP_TEST("cannot map a sparse 4 GiB buffer on this host");
    size_t end = (size_t)big_zip(f, at, 8);

    E9_APEInfo info;
    ASSERT_EQ(0, e9_ape_parse(f, end, &info));
    EXPECT_TRUE(!info.zipos_incomplete);
    EXPECT_EQ(1, info.zipos_num_entries);
    EXPECT_TRUE((uint64_t)info.zipos_central_dir == BIG_CD_AT);
    EXPECT_TRUE((uint64_t)info.zipos_start == at);
    EXPECT_TRUE((uint64_t)info.zipos_end == end);
    EXPECT_EQ(-1, e9_ape_patch_offset(f, end, &info, (off_t)at, four, 4));
    EXPECT_EQ(0, e9_ape_patch_offset(f, end, &info, (off_t)(at - 0x80), four, 4));

    size_t count = 0;
    E9_ZipOSEntry *list = e9_ape_zipos_list(f, end, &info, &count);
    ASSERT_TRUE(list != NULL);
    ASSERT_EQ(1, count);
    EXPECT_TRUE(list[0].local_header_offset == at);
    e9_ape_zipos_free_list(list, count);
    munmap(f, (size_t)BIG_SIZE);
#endif
}

TEST(ape, sentinel_offset_is_never_followed)
{
#if SIZE_MAX < 0x200000000ull
    SKIP_TEST("needs a 64-bit address space");
#else
    /*
     * The entry's local header is at 0x5100, but its record carries the
     * sentinel and a ZIP64 field that is cut short, so the offset is
     * unknown. Bytes that look like a local file header sit exactly at
     * offset 0xFFFFFFFF. The sentinel must not be read as that offset:
     * the ZIP is incomplete and the range starts after the program images.
     */
    static const uint8_t four[4] = {1, 2, 3, 4};
    uint8_t *f = big_map();
    if (!f) SKIP_TEST("cannot map a sparse 4 GiB buffer on this host");
    size_t end = (size_t)big_zip(f, 0x5100, 4);
    memcpy(f + 0xffffffffull, "PK\003\004", 4);

    E9_APEInfo info;
    ASSERT_EQ(0, e9_ape_parse(f, end, &info));
    EXPECT_TRUE(info.zipos_incomplete);
    EXPECT_EQ(SYN_SEG_ARM + SYN_SEG_LEN, info.zipos_start);
    EXPECT_EQ(-1, e9_ape_patch_offset(f, end, &info, 0x5100, four, 4));
    EXPECT_EQ(0, e9_ape_patch_offset(f, end, &info, SYN_SEG_ARM + 0x100, four, 4));
    munmap(f, (size_t)BIG_SIZE);
#endif
}

/* ── patching ────────────────────────────────────────────────────────── */

TEST(ape, patch_checks_ranges_and_the_zip)
{
    E9_APEInfo info;
    static const uint8_t four[4] = {0xde, 0xad, 0xbe, 0xef};
    syn_fat("jartsr='");
    size_t end = syn_zip(0x5000, "a", 0, false);
    ASSERT_EQ(0, e9_ape_parse(syn, end, &info));

    /* by address, for each architecture */
    EXPECT_EQ(0, e9_ape_patch_vaddr(syn, end, &info, E9_APE_ARCH_AMD64, 0x400100, four, 4));
    EXPECT_EQ(0, memcmp(syn + SYN_SEG_X86 + 0x100, four, 4));
    EXPECT_EQ(0, e9_ape_patch_vaddr(syn, end, &info, E9_APE_ARCH_ARM64, 0x800000200ull, four, 4));
    EXPECT_EQ(0, memcmp(syn + SYN_SEG_ARM + 0x200, four, 4));
    EXPECT_EQ(0, e9_ape_patch(syn, end, &info, 0x400300, four, 4));
    EXPECT_EQ(0, memcmp(syn + SYN_SEG_X86 + 0x300, four, 4));

    /* a patch that runs off the end of the segment's file data */
    EXPECT_EQ(-1, e9_ape_patch_vaddr(syn, end, &info, E9_APE_ARCH_AMD64,
                                     0x400000 + SYN_SEG_LEN - 2, four, 4));
    /* no PE view in this file */
    EXPECT_EQ(-1, e9_ape_rva_to_offset(&info, 0x1000));
    EXPECT_EQ(-1, e9_ape_patch_rva(syn, end, &info, 0x1000, four, 4));

    /* outside the file, including sizes that would wrap offset + size */
    EXPECT_EQ(-1, e9_ape_patch_offset(syn, end, &info, (off_t)end - 2, four, 4));
    EXPECT_EQ(-1, e9_ape_patch_offset(syn, end, &info, 16, four, SIZE_MAX));
    EXPECT_EQ(-1, e9_ape_patch_offset(syn, end, &info, 16, four, SIZE_MAX - 8));
    EXPECT_EQ(-1, e9_ape_patch_offset(syn, end, &info, -1, four, 4));

    /* the ZIP is protected until the caller turns the protection off */
    uint8_t before[4];
    memcpy(before, syn + 0x5000, 4);
    EXPECT_EQ(-1, e9_ape_patch_offset(syn, end, &info, 0x5000, four, 4));
    EXPECT_EQ(-1, e9_ape_patch_offset(syn, end, &info, 0x5000 - 2, four, 4));
    EXPECT_EQ(0, memcmp(syn + 0x5000, before, 4));
    EXPECT_EQ(0, e9_ape_patch_offset(syn, end, &info, 0x5000 - 4, four, 4));
    info.preserve_zipos = false;
    EXPECT_EQ(0, e9_ape_patch_offset(syn, end, &info, 0x5000, four, 4));
}

/* ── a real APE ──────────────────────────────────────────────────────── */

TEST(ape, real_file_has_every_view)
{
    bool is_self;
    const char *path = real_ape_path(&is_self);
    if (!path) SKIP_TEST("not an APE build and E9_APE_TEST_FILE is not set");

    size_t size = 0;
    uint8_t *data = load_file(path, &size);
    ASSERT_TRUE(data != NULL);
    printf("  file=%s size=%zu\n", path, size);

    E9_APEInfo info;
    ASSERT_EQ(0, e9_ape_parse(data, size, &info));
    /* detection is by magic only; a file after --assimilate no longer has one */
    EXPECT_EQ(info.kind != E9_APE_KIND_ELF, e9_ape_detect(data, size));
    e9_ape_dump_info(&info, stdout);
    EXPECT_TRUE(ranges_inside_file(&info, size));

    if (info.kind == E9_APE_KIND_ELF)
    {
        /* E9_APE_TEST_FILE names an APE after --assimilate: one ELF view, no script */
        EXPECT_TRUE(info.is_assimilated);
        EXPECT_TRUE(!info.is_cosmopolitan && !info.has_pe && !info.has_macho);
        int n = 0;
        for (int a = 0; a < E9_APE_ARCH_COUNT; a++)
        {
            if (!info.elf[a].present) continue;
            n++;
            EXPECT_EQ(0, info.elf[a].header_offset);
            EXPECT_TRUE(e9_ape_vaddr_to_offset(&info, (E9_APEArch)a, info.elf[a].entry, 4) > 0);
        }
        EXPECT_EQ(1, n);
        free(data);
        return;
    }
    EXPECT_EQ(E9_APE_KIND_MZ, info.kind);

    /* cosmocc links both architectures into one file */
    const E9_APEElf *x86 = &info.elf[E9_APE_ARCH_AMD64];
    const E9_APEElf *arm = &info.elf[E9_APE_ARCH_ARM64];
    ASSERT_TRUE(x86->present);
    ASSERT_TRUE(arm->present);

    /* each entry point is in file-backed, executable memory of its own view */
    off_t ex = e9_ape_vaddr_to_offset(&info, E9_APE_ARCH_AMD64, x86->entry, 4);
    off_t ea = e9_ape_vaddr_to_offset(&info, E9_APE_ARCH_ARM64, arm->entry, 4);
    EXPECT_TRUE(ex > 0);
    EXPECT_TRUE(ea > 0);
    EXPECT_NE(ex, ea);

    /* PE and ELF name the same x86-64 bytes: entry RVA + ImageBase round trip */
    ASSERT_TRUE(info.has_pe);
    EXPECT_EQ(0x8664, info.pe_machine);
    for (uint16_t i = 0; i < info.pe_num_sections; i++)
    {
        const E9_APESection *s = &info.sections[i];
        if (s->raw_size == 0) continue;
        off_t by_pe = e9_ape_rva_to_offset(&info, s->rva);
        off_t by_elf = e9_ape_vaddr_to_offset(&info, E9_APE_ARCH_AMD64,
                                              info.pe_image_base + s->rva, 1);
        EXPECT_EQ(s->raw_offset, by_pe);
        EXPECT_EQ(by_pe, by_elf);
        EXPECT_EQ(s->rva, e9_ape_offset_to_rva(&info, by_pe));
    }
    /* an RVA that no section holds has no offset (it used to be returned as the offset) */
    EXPECT_EQ(-1, e9_ape_rva_to_offset(&info, 0x10));

    /* x86-64 Mach-O header for macOS */
    ASSERT_TRUE(info.has_macho);
    EXPECT_EQ(0, memcmp(data + info.macho_offset, "\xcf\xfa\xed\xfe", 4));

    /* the ZIP ends the file and its directory can be listed */
    ASSERT_TRUE(info.zipos_end > 0);
    EXPECT_TRUE(!info.zipos_incomplete);
    EXPECT_EQ(size, info.zipos_end);
    size_t count = 0;
    E9_ZipOSEntry *list = e9_ape_zipos_list(data, size, &info, &count);
    ASSERT_TRUE(list != NULL);
    EXPECT_EQ(info.zipos_num_entries, count);
    for (size_t i = 0; i < count; i++)
        printf("  zip: %s\n", list[i].name);
    EXPECT_TRUE(e9_ape_zipos_exists(data, size, &info, list[0].name));
    e9_ape_zipos_free_list(list, count);

    free(data);
}

TEST(ape, file_offset_holds_the_bytes_that_are_in_memory)
{
#ifndef __COSMOPOLITAN__
    (void)marker;
    SKIP_TEST("needs the running program to be the APE");
#else
    int arch = e9_ape_host_arch();
    ASSERT_TRUE(arch >= 0);

    size_t size = 0;
    uint8_t *data = load_file(e9_ape_get_self_path(), &size);
    ASSERT_TRUE(data != NULL);
    E9_APEInfo info;
    ASSERT_EQ(0, e9_ape_parse(data, size, &info));
    printf("  running architecture: %s\n", arch == E9_APE_ARCH_AMD64 ? "x86-64" : "aarch64");

    /* read-only data */
    off_t off = e9_ape_vaddr_to_offset(&info, (E9_APEArch)arch,
                                       (uint64_t)(uintptr_t)marker, sizeof(marker));
    printf("  marker at %p -> file offset 0x%llx\n", (void *)marker, (long long)off);
    ASSERT_TRUE(off > 0);
    EXPECT_EQ(0, memcmp(data + off, marker, sizeof(marker)));

    /* code: the first bytes of a function of this program */
    const uint8_t *fn = (const uint8_t *)(uintptr_t)&e9_ape_parse;
    off = e9_ape_vaddr_to_offset(&info, (E9_APEArch)arch, (uint64_t)(uintptr_t)fn, 16);
    printf("  e9_ape_parse at %p -> file offset 0x%llx\n", (void *)fn, (long long)off);
    ASSERT_TRUE(off > 0);
    EXPECT_EQ(0, memcmp(data + off, fn, 16));

    /* and back */
    uint64_t va = 0;
    EXPECT_EQ(0, e9_ape_offset_to_vaddr(&info, (E9_APEArch)arch, off, &va));
    EXPECT_EQ((uint64_t)(uintptr_t)fn, va);

    /* the other architecture's view must not claim this address */
    EXPECT_EQ(-1, e9_ape_vaddr_to_offset(&info, (E9_APEArch)(1 - arch),
                                         (uint64_t)(uintptr_t)fn, 16));

    /* patch a copy by address; the marker text in the copy changes, nothing else */
    uint8_t *copy = malloc(size);
    ASSERT_TRUE(copy != NULL);
    memcpy(copy, data, size);
    EXPECT_EQ(0, e9_ape_patch_vaddr(copy, size, &info, (E9_APEArch)arch,
                                    (uint64_t)(uintptr_t)marker, (const uint8_t *)"PATCHED", 7));
    size_t diff = 0, first = 0;
    for (size_t i = 0; i < size; i++)
        if (copy[i] != data[i]) { if (!diff) first = i; diff++; }
    EXPECT_EQ(7, diff);
    EXPECT_EQ(0, memcmp(copy + first, "PATCHED", 7));
    free(copy);
    free(data);
#endif
}

/* ── hostile input ───────────────────────────────────────────────────── */

static uint32_t lcg_state = 0x9e3779b9u;
static uint32_t lcg(void)
{
    lcg_state = lcg_state * 1664525u + 1013904223u;
    return lcg_state >> 8;
}

TEST(ape, truncated_files_are_parsed_inside_their_bounds)
{
    bool is_self;
    const char *path = real_ape_path(&is_self);
    if (!path) SKIP_TEST("not an APE build and E9_APE_TEST_FILE is not set");
    size_t size = 0;
    uint8_t *data = load_file(path, &size);
    ASSERT_TRUE(data != NULL);

    size_t parsed = 0, rejected = 0, bad = 0;
    for (size_t cut = 0; cut <= size; cut += (cut < 9000 ? 1 : 4099))
    {
        /* exact-size block: a read past `cut` is a heap overrun */
        uint8_t *part = malloc(cut ? cut : 1);
        ASSERT_TRUE(part != NULL);
        memcpy(part, data, cut);
        E9_APEInfo info;
        if (e9_ape_parse(part, cut, &info) == 0)
        {
            parsed++;
            if (!ranges_inside_file(&info, cut)) bad++;
            size_t count = 0;
            E9_ZipOSEntry *list = e9_ape_zipos_list(part, cut, &info, &count);
            e9_ape_zipos_free_list(list, count);
        }
        else
        {
            rejected++;
        }
        free(part);
    }
    printf("  %zu truncations parsed, %zu rejected\n", parsed, rejected);
    EXPECT_EQ(0, bad);
    EXPECT_TRUE(rejected > 0);
    free(data);
}

TEST(ape, corrupted_files_are_parsed_inside_their_bounds)
{
    bool is_self;
    const char *path = real_ape_path(&is_self);
    if (!path) SKIP_TEST("not an APE build and E9_APE_TEST_FILE is not set");
    size_t size = 0;
    uint8_t *data = load_file(path, &size);
    ASSERT_TRUE(data != NULL);
    E9_APEInfo good;
    ASSERT_EQ(0, e9_ape_parse(data, size, &good));

    /* the regions that the parser reads: script, program headers, PE headers, ZIP tail */
    struct { size_t at, len; } region[5];
    size_t regions = 0;
    region[regions].at = 0; region[regions++].len = size < 8192 ? size : 8192;
    for (int a = 0; a < E9_APE_ARCH_COUNT; a++)
        if (good.elf[a].present)
        {
            region[regions].at = (size_t)good.elf[a].phoff;
            region[regions++].len = (size_t)good.elf[a].phnum * 56;
        }
    if (good.has_pe) { region[regions].at = (size_t)good.pe_offset; region[regions++].len = 512; }
    region[regions].at = size > 512 ? size - 512 : 0;
    region[regions++].len = size > 512 ? 512 : size;

    size_t parsed = 0, rejected = 0, bad = 0;
    for (int round = 0; round < 6000; round++)
    {
        size_t where[4];
        uint8_t saved[4];
        int flips = 1 + (int)(lcg() % 4);
        for (int k = 0; k < flips; k++)
        {
            size_t r = lcg() % regions;
            size_t at = region[r].at + lcg() % region[r].len;
            if (at >= size) at = size - 1;
            where[k] = at;
            saved[k] = data[at];
            /* favour values that make sizes and offsets huge */
            data[at] = (lcg() & 1) ? 0xff : (uint8_t)lcg();
        }
        E9_APEInfo info;
        if (e9_ape_parse(data, size, &info) == 0)
        {
            parsed++;
            if (!ranges_inside_file(&info, size)) bad++;
            size_t count = 0;
            E9_ZipOSEntry *list = e9_ape_zipos_list(data, size, &info, &count);
            e9_ape_zipos_free_list(list, count);
            (void)e9_ape_rva_to_offset(&info, lcg());
            (void)e9_ape_vaddr_to_offset(&info, E9_APE_ARCH_AMD64, 0x400000 + lcg(), 8);
        }
        else
        {
            rejected++;
        }
        for (int k = flips - 1; k >= 0; k--)
            data[where[k]] = saved[k];
    }
    printf("  %zu corruptions parsed, %zu rejected\n", parsed, rejected);
    EXPECT_EQ(0, bad);
    free(data);
}
