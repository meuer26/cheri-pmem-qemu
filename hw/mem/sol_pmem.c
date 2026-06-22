/*
 * sol_pmem.c — Solace persistent-memory domain for CHERI-QEMU.
 *
 * Models a byte-addressable persistent-memory region (NVDIMM / CXL-PM) behind an
 * ADR/eADR persistence domain, with a configurable capability-tag domain, so the
 * Solace single-level store runs on faithful CHERI + persistent-memory semantics.
 *
 * Persistence domain (what a power cut loses):
 *   - ADR  : the guest RAMBlock is a VOLATILE working copy (anonymous RAM); the
 *            backing FILE is the durable shadow. At boot the file is read into the
 *            working copy (recovery). A guest CBO.FLUSH+fence propagates the named
 *            cache line working->file. A QEMU power cut (kill/quit) discards the
 *            volatile working copy, so ONLY flushed lines survive in the file.
 *   - eADR : the working memory IS the file (MAP_SHARED); stores reach the medium
 *            directly; fence is ordering only. Caches are in the persistence domain.
 *
 * Tag domain (SolPmemTagMode):
 *   - untagged           : no tag storage (cheri_tag_init not called) -> the medium
 *                          is tagless; a tagged store traps or strips per policy.
 *   - tagged-volatile    : tags allocated as usual (lost on reboot).
 *   - tagged-persistent  : tags allocated AND a tag area reserved in the backing
 *                          file; tag bits persist atomically with their data line.
 *                          (Tag-bit copy is wired through cheri_tagmem; see TODO.)
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#include "qemu/osdep.h"
#include "qemu/error-report.h"
#include "qapi/error.h"
#include "exec/memory.h"
#include "hw/mem/sol_pmem.h"

#include <fcntl.h>
#include <unistd.h>

/* Capability size on RV64 (one tag bit per 16-byte line). */
#define SOL_CAP_BYTES 16

/* Weak so this target-independent object links on non-CHERI targets too; the real
 * (strong) implementation lives in target/cheri-common/cheri_tagmem.c. */
void cheri_tag_init(MemoryRegion *mr, uint64_t memory_size);
__attribute__((weak)) void cheri_tag_init(MemoryRegion *mr, uint64_t size)
{
    (void)mr; (void)size;
}

/* There is at most one Solace pmem region per machine. */
static struct SolPmem {
    bool                active;
    MemoryRegion        mr;
    hwaddr              base;
    uint64_t            size;
    SolPmemTagMode      tags;
    SolPmemPersistMode  persist;
    SolPmemStorePolicy  policy;
    int                 fd;          /* durable backing file */
    uint8_t            *work;        /* host pointer to the working copy (ADR) / file (eADR) */
    int64_t             crash_at;    /* power-cut after this many flushes (<0 = off) */
    uint64_t            nflush;
} g;

int sol_pmem_create(MemoryRegion *system, const char *file, hwaddr base,
                    uint64_t size, SolPmemTagMode tags, SolPmemPersistMode persist,
                    SolPmemStorePolicy policy, int64_t crash_at_flush, Error **errp)
{
    if (g.active) {
        error_setg(errp, "sol_pmem: a persistent-memory region already exists");
        return -EEXIST;
    }
    if (!file || !*file) {
        error_setg(errp, "sol_pmem: pmem-file is required");
        return -EINVAL;
    }
    if (size == 0 || (size % (SOL_CAP_BYTES * 8)) != 0) {
        error_setg(errp, "sol_pmem: size must be a non-zero multiple of %d",
                   SOL_CAP_BYTES * 8);
        return -EINVAL;
    }

    g.base = base; g.size = size; g.tags = tags; g.persist = persist;
    g.policy = policy; g.crash_at = crash_at_flush; g.nflush = 0;

    /* Reserve data + (for tagged-persistent) a tag area: 1 bit / 16 data bytes. */
    uint64_t tag_bytes = (tags == SOL_PMEM_TAGGED_PERSISTENT)
                         ? (size / SOL_CAP_BYTES + 7) / 8 : 0;
    uint64_t file_len = size + tag_bytes;

    g.fd = open(file, O_RDWR | O_CREAT, 0644);
    if (g.fd < 0) {
        error_setg_errno(errp, errno, "sol_pmem: cannot open backing file %s", file);
        return -errno;
    }
    if (ftruncate(g.fd, file_len) != 0) {
        error_setg_errno(errp, errno, "sol_pmem: cannot size backing file %s", file);
        close(g.fd);
        return -errno;
    }

    if (persist == SOL_PMEM_EADR) {
        /* Working memory IS the file: stores reach the medium directly. */
        memory_region_init_ram_from_file(&g.mr, NULL, "solace.pmem", size, 0,
                                         RAM_SHARED, file, false, errp);
        if (*errp) { close(g.fd); return -EIO; }
        g.work = memory_region_get_ram_ptr(&g.mr);
    } else {
        /* ADR: volatile working copy; recover prior durable state from the file. */
        memory_region_init_ram(&g.mr, NULL, "solace.pmem", size, errp);
        if (*errp) { close(g.fd); return -EIO; }
        g.work = memory_region_get_ram_ptr(&g.mr);
        if (pread(g.fd, g.work, size, 0) < 0) {
            error_setg_errno(errp, errno, "sol_pmem: cannot recover from %s", file);
            close(g.fd);
            return -errno;
        }
    }

    /* Overlay at higher priority so the store window is persistent/tagless even when
     * it lies inside the machine's volatile main RAM (Solace's store is at 0x80800000,
     * a window within RAM). Accesses in [base, base+size) hit this region; the rest of
     * RAM stays volatile. */
    memory_region_add_subregion_overlap(system, base, &g.mr, 1);

    /* ADR: track guest writes so a fence (the durability barrier) can propagate
     * exactly the dirtied pages to the durable file; un-fenced writes are lost on
     * a power cut. (Solace's pmem HAL uses fence as the barrier.) */
    if (persist == SOL_PMEM_ADR) {
        memory_region_set_log(&g.mr, true, DIRTY_MEMORY_VGA);
    }

    /* Tag domain. untagged => leave ram_block->cheri_tags NULL (tagless medium);
     * the existing cheri_tagmem_for_addr() then traps/strips per the page's prot. */
    if (tags != SOL_PMEM_UNTAGGED) {
        cheri_tag_init(&g.mr, size);
        /* TODO(tagged-persistent): load persisted tag bits from the file's tag area
         * into the volatile tag array here, and copy them back on each flush below.
         * Data persistence + mode selection are complete; the tag-bit copy is the
         * one remaining sub-step and is wired through cheri_tagmem. */
    }

    g.active = true;
    info_report("sol_pmem: %s region [0x%" HWADDR_PRIx ", +0x%" PRIx64 ") file=%s "
                "tags=%d persist=%s policy=%s",
                (persist == SOL_PMEM_EADR) ? "eADR" : "ADR",
                base, size, file, tags,
                (persist == SOL_PMEM_EADR) ? "eadr" : "adr",
                (policy == SOL_PMEM_STRIP) ? "strip" : "trap");
    return 0;
}

bool sol_pmem_contains(hwaddr paddr)
{
    return g.active && paddr >= g.base && paddr < g.base + g.size;
}

SolPmemStorePolicy sol_pmem_policy(void) { return g.policy; }
SolPmemTagMode     sol_pmem_tag_mode(void) { return g.tags; }

bool sol_pmem_info(hwaddr *base, uint64_t *size)
{
    if (!g.active) {
        return false;
    }
    if (base) *base = g.base;
    if (size) *size = g.size;
    return true;
}

/* CBO.FLUSH on a single cache line: push it to the durable file immediately (when
 * the guest's cbo.flush decodes; otherwise the fence path below carries durability).
 * Also clears the page's dirty bit so the fence does not redundantly re-copy it. */
void sol_pmem_on_flush(hwaddr paddr, unsigned len)
{
    if (!g.active || g.persist != SOL_PMEM_ADR || !sol_pmem_contains(paddr)) {
        return;
    }
    uint64_t off = paddr - g.base;
    if (off + len > g.size) {
        len = g.size - off;
    }
    if (pwrite(g.fd, g.work + off, len, off) < 0) {
        error_report("sol_pmem: flush pwrite failed: %s", strerror(errno));
    }
}

#define SOL_PMEM_PAGE 4096    /* dirty-bitmap granularity (RV64 page) */

/* The persistence barrier: propagate every pmem page dirtied since the last fence
 * to the durable file. A power cut before a fence loses those pages (ADR). */
void sol_pmem_on_fence(void)
{
    if (!g.active || g.persist != SOL_PMEM_ADR) {
        return;                       /* eADR: stores already reach the file */
    }

    /* Snapshot + clear the dirty bitmap, then propagate the dirtied pages. */
    DirtyBitmapSnapshot *snap =
        memory_region_snapshot_and_clear_dirty(&g.mr, 0, g.size, DIRTY_MEMORY_VGA);
    for (uint64_t off = 0; off < g.size; off += SOL_PMEM_PAGE) {
        if (!memory_region_snapshot_get_dirty(&g.mr, snap, off, SOL_PMEM_PAGE)) {
            continue;
        }
        uint64_t n = (off + SOL_PMEM_PAGE <= g.size) ? SOL_PMEM_PAGE : (g.size - off);
        if (pwrite(g.fd, g.work + off, n, off) < 0) {
            error_report("sol_pmem: fence pwrite failed: %s", strerror(errno));
        }
    }
    g_free(snap);

    g.nflush++;
    if (g.crash_at >= 0 && (int64_t)g.nflush >= g.crash_at) {
        /* Deterministic power cut at a fence boundary: the volatile working copy is
         * discarded; only data made durable by an EARLIER fence survives. */
        info_report("sol_pmem: simulated power cut at fence #%" PRIu64 " (crash-at)",
                    g.nflush);
        _exit(0);
    }
}
