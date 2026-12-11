/*
 * e9ape.h
 * APE (Actually Portable Executable) parsing and same-size patching
 * ═══════════════════════════════════════════════════════════════════════
 *
 * The parser follows the APE file format specification
 * (ape/specification.md in jart/cosmopolitan) and the checks its
 * reference loader makes (ape/loader.c). What the specification defines,
 * and what this file reads:
 *
 *   File magic     One of three 8-byte values: "MZqFpD='", "jartsr='" or
 *                  "APEDBG='". The file is also a shell script.
 *
 *   ELF headers    NOT at a fixed offset. Each one is written as text in
 *                  a shell statement, printf '\177ELF\2\1\1\011...', that
 *                  uses plain ASCII and octal escapes. The statements are
 *                  in the first 8192 bytes. A fat binary has one for each
 *                  CPU architecture, so e_machine of the decoded header
 *                  says which architecture a statement belongs to. Each
 *                  header's e_phoff points at ordinary Elf64_Phdr records
 *                  in the file; their PT_LOAD entries map virtual
 *                  addresses to file offsets.
 *
 *   PE header      At e_lfanew (offset 0x3C) when the magic is "MZqFpD='".
 *                  Used by Windows. Its section table maps RVAs to file
 *                  offsets; ImageBase + RVA is the virtual address.
 *
 *   Mach-O header  x86-64 only. Located by the shell statement
 *                  dd if="$o" of="$o" bs=B skip=S count=C conv=notrunc
 *                  at file offset B*S, length B*C.
 *
 *   ZipOS          An ordinary ZIP central directory at the end of the
 *                  file. This is not part of the APE specification.
 *
 * A layout measured on cosmocc 5.0.0 output (hello world, 542089 bytes):
 *
 *   0x00000  "MZqFpD='" + MZ stub + shell script
 *   0x0038d  printf '...'  x86-64 ELF header (e_machine 62, e_phoff 0xb48)
 *   0x004aa  printf '...'  AArch64 ELF header (e_machine 183, e_phoff 0xea8)
 *   0x00c98  x86-64 Mach-O header (dd bs=1 skip=3224 count=528)
 *   0x10000  x86-64 PT_LOAD R+X, vaddr 0x4200000
 *   0x10a90  PE header, ImageBase 0x41f0000; .text RVA 0x11000 at 0x11000
 *   0x4c000  AArch64 PT_LOAD R+X, vaddr 0x800000000
 *   0x844a5  ZIP central directory
 *
 * So one x86-64 code byte has two names, virtual address 0x4201000 through
 * the ELF program headers and RVA 0x11000 through the PE section table,
 * and both give file offset 0x11000. AArch64 code has only the ELF name.
 *
 * Copyright (C) 2024 E9Patch Contributors
 * License: GPLv3+
 */

#ifndef E9APE_H
#define E9APE_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdio.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ═══════════════════════════════════════════════════════════════════════
 * Constants
 * ═══════════════════════════════════════════════════════════════════════ */

#define E9_APE_MAGIC_MZ        "MZqFpD='"   /* canonical: also a PE and a BIOS image */
#define E9_APE_MAGIC_UNIX      "jartsr='"   /* no MZ / PE header */
#define E9_APE_MAGIC_DBG       "APEDBG='"   /* forces the /bin/sh path */
#define E9_APE_MAGIC_SIZE      8

/* The specification puts every ELF header statement in this many bytes */
#define E9_APE_HEADER_WINDOW   8192

#define E9_APE_MAX_SEGMENTS    16
#define E9_APE_MAX_SECTIONS    32

typedef enum {
    E9_APE_KIND_NONE = 0,
    E9_APE_KIND_MZ,      /* starts with "MZqFpD='" */
    E9_APE_KIND_UNIX,    /* starts with "jartsr='" */
    E9_APE_KIND_DBG,     /* starts with "APEDBG='" */
    E9_APE_KIND_ELF      /* starts with an ELF header: an APE after --assimilate on Linux / BSD */
} E9_APEKind;

typedef enum {
    E9_APE_ARCH_AMD64 = 0,   /* e_machine 62 (EM_X86_64) */
    E9_APE_ARCH_ARM64 = 1    /* e_machine 183 (EM_AARCH64) */
} E9_APEArch;
#define E9_APE_ARCH_COUNT      2

/* ═══════════════════════════════════════════════════════════════════════
 * Parsed structure
 * ═══════════════════════════════════════════════════════════════════════ */

/* One PT_LOAD program header */
typedef struct {
    uint64_t vaddr;     /* p_vaddr */
    uint64_t offset;    /* p_offset */
    uint64_t filesz;    /* p_filesz: bytes that the file holds */
    uint64_t memsz;     /* p_memsz: filesz plus zero-filled bytes */
    uint32_t flags;     /* p_flags: 1 execute, 2 write, 4 read */
} E9_APESegment;

/* The ELF view for one CPU architecture */
typedef struct {
    bool     present;
    off_t    header_offset;   /* first byte of the header text after "printf '"; 0 when kind is ELF */
    uint8_t  osabi;           /* e_ident[EI_OSABI] */
    uint16_t type;            /* e_type: 2 ET_EXEC, 3 ET_DYN */
    uint64_t entry;           /* e_entry */
    uint64_t phoff;           /* e_phoff */
    uint16_t phnum;           /* e_phnum */
    size_t   num_segments;
    E9_APESegment segments[E9_APE_MAX_SEGMENTS];   /* PT_LOAD entries in file order */
} E9_APEElf;

/* One PE section */
typedef struct {
    char     name[9];
    uint32_t rva;             /* VirtualAddress */
    uint32_t virtual_size;
    uint32_t raw_offset;      /* PointerToRawData */
    uint32_t raw_size;        /* SizeOfRawData */
    uint32_t characteristics;
} E9_APESection;

typedef struct {
    /* File */
    size_t     file_size;
    E9_APEKind kind;
    bool       is_cosmopolitan;    /* starts with one of the three APE magics */
    bool       is_assimilated;     /* kind is ELF */

    /* ELF views, indexed by E9_APEArch */
    E9_APEElf  elf[E9_APE_ARCH_COUNT];
    bool       has_arm64_elf;      /* elf[E9_APE_ARCH_ARM64].present */
    off_t      arm64_elf_offset;   /* file offset of the first AArch64 PT_LOAD */

    /* PE view (x86-64 Windows) */
    bool       has_pe;
    off_t      pe_offset;          /* e_lfanew */
    uint16_t   pe_machine;
    uint64_t   pe_image_base;
    size_t     pe_size;            /* SizeOfImage */
    uint16_t   pe_num_sections;
    E9_APESection sections[E9_APE_MAX_SECTIONS];

    /* x86-64 Mach-O header that the shell script copies to offset 0 on macOS */
    bool       has_macho;
    off_t      macho_offset;
    size_t     macho_size;

    /* ZipOS */
    off_t      zipos_start;        /* start of the protected ZIP range (see zipos_incomplete) */
    bool       zipos_incomplete;   /* a directory record could not be resolved to a local file
                                      header; zipos_start is then the end of the program
                                      images, so everything after them is protected */
    off_t      zipos_central_dir;
    size_t     zipos_central_dir_size;
    off_t      zipos_end;          /* one past the end-of-central-directory record */
    uint32_t   zipos_num_entries;

    /* Config: refuse a patch that overlaps the ZIP. e9_ape_parse sets it. */
    bool       preserve_zipos;
} E9_APEInfo;

/*
 * ZipOS entry
 */
typedef struct {
    char *name;
    uint64_t local_header_offset;   /* 64-bit on every target: ZIP64 values are kept whole */
    uint64_t compressed_size;
    uint64_t uncompressed_size;
    uint16_t compression;
    uint32_t crc32;
    bool is_directory;
} E9_ZipOSEntry;

/* ═══════════════════════════════════════════════════════════════════════
 * Detection and parsing
 * ═══════════════════════════════════════════════════════════════════════ */

/*
 * True when the data starts with one of the three APE magics.
 * A plain Windows executable (MZ + PE) is not an APE and gives false.
 */
bool e9_ape_detect(const uint8_t *data, size_t size);

/*
 * Parse an APE, or an APE that --assimilate turned into an ELF.
 * Every offset and length that is stored in *info lies inside the file.
 * Returns 0 on success. Returns -1 when the data is not an APE, or when
 * it has no usable ELF header and no usable PE header.
 */
int e9_ape_parse(const uint8_t *data, size_t size, E9_APEInfo *info);

/*
 * The CPU architecture that this code was compiled for, or -1.
 * A fat APE holds one compilation for each architecture, so the value is
 * correct for the CPU that runs it.
 */
int e9_ape_host_arch(void);

/* ═══════════════════════════════════════════════════════════════════════
 * Address translation
 * ═══════════════════════════════════════════════════════════════════════ */

/*
 * ELF virtual address to file offset, through the PT_LOAD entries of one
 * architecture. All of [vaddr, vaddr+len) must be bytes that the file
 * holds in one segment; use len 1 for a single address.
 * Returns -1 when it is not (unmapped, or zero-filled memory).
 */
off_t e9_ape_vaddr_to_offset(const E9_APEInfo *info, E9_APEArch arch,
                             uint64_t vaddr, size_t len);

/*
 * File offset to ELF virtual address for one architecture.
 * Returns 0 and sets *vaddr, or returns -1 when no segment holds the offset.
 */
int e9_ape_offset_to_vaddr(const E9_APEInfo *info, E9_APEArch arch,
                           off_t offset, uint64_t *vaddr);

/*
 * PE RVA to file offset, through the PE section table.
 * Returns -1 when no section holds the RVA in its file data.
 */
off_t e9_ape_rva_to_offset(const E9_APEInfo *info, uint32_t rva);

/*
 * File offset to PE RVA.
 * Returns 0 when no section holds the offset.
 */
uint32_t e9_ape_offset_to_rva(const E9_APEInfo *info, off_t offset);

/* ═══════════════════════════════════════════════════════════════════════
 * Patching (same size, in place)
 * ═══════════════════════════════════════════════════════════════════════ */

/*
 * Write patch_size bytes at a file offset.
 * Fails when the range is outside the file, or when it overlaps the ZIP
 * and info->preserve_zipos is set. info may be NULL (no ZIP check).
 * Returns 0 on success, -1 on error.
 */
int e9_ape_patch_offset(uint8_t *data, size_t size, const E9_APEInfo *info,
                        off_t offset, const uint8_t *patch, size_t patch_size);

/*
 * Write at a PE RVA. The whole patch must lie in one section's file data.
 */
int e9_ape_patch_rva(uint8_t *data, size_t size, const E9_APEInfo *info,
                     uint32_t rva, const uint8_t *patch, size_t patch_size);

/*
 * Write at an ELF virtual address of one architecture. The whole patch
 * must lie in one segment's file data.
 */
int e9_ape_patch_vaddr(uint8_t *data, size_t size, const E9_APEInfo *info,
                       E9_APEArch arch, uint64_t vaddr,
                       const uint8_t *patch, size_t patch_size);

/*
 * Write at an x86-64 virtual address. Uses the x86-64 ELF program
 * headers; when the file has none, uses the PE view (vaddr - ImageBase).
 */
int e9_ape_patch(uint8_t *data, size_t size, const E9_APEInfo *info,
                 uint64_t vaddr, const uint8_t *patch, size_t patch_size);

/* ═══════════════════════════════════════════════════════════════════════
 * ZipOS
 * ═══════════════════════════════════════════════════════════════════════ */

/*
 * List ZipOS entries
 * Returns allocated array (caller must free with e9_ape_zipos_free_list)
 */
E9_ZipOSEntry *e9_ape_zipos_list(const uint8_t *data, size_t size,
                                  const E9_APEInfo *info, size_t *out_count);

/*
 * Free ZipOS entry list
 */
void e9_ape_zipos_free_list(E9_ZipOSEntry *entries, size_t count);

/*
 * Check if path exists in ZipOS
 */
bool e9_ape_zipos_exists(const uint8_t *data, size_t size,
                          const E9_APEInfo *info, const char *path);

/* ═══════════════════════════════════════════════════════════════════════
 * Utilities
 * ═══════════════════════════════════════════════════════════════════════ */

/*
 * Get path to self executable (for hot-patching)
 */
const char *e9_ape_get_self_path(void);

/*
 * Debug: dump APE info to file
 */
void e9_ape_dump_info(const E9_APEInfo *info, FILE *out);

#ifdef __cplusplus
}
#endif

#endif /* E9APE_H */
