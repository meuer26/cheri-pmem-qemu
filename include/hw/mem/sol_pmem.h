/*
 * sol_pmem.h — Solace persistent-memory domain for CHERI-QEMU.
 *
 * Models a byte-addressable persistent-memory region (NVDIMM / CXL-PM) behind an
 * ADR/eADR persistence domain, with a configurable capability-tag domain. This is
 * the emulator support for running Solace's single-level store on faithful CHERI +
 * persistent-memory hardware semantics. See solace-emulator/docs/PLAN.md.
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */
#ifndef HW_MEM_SOL_PMEM_H
#define HW_MEM_SOL_PMEM_H

#include "exec/memory.h"
#include "exec/hwaddr.h"

/* How capability tags behave for the persistent region (the headline research knob). */
typedef enum {
    SOL_PMEM_UNTAGGED = 0,        /* tagless medium (today's NVDIMM/CXL-PM); default  */
    SOL_PMEM_TAGGED_VOLATILE,     /* tags exist in a run but are lost on reboot       */
    SOL_PMEM_TAGGED_PERSISTENT,   /* hypothetical tagged NVM: tags persist atomically */
} SolPmemTagMode;

/* The persistence domain: what a power cut loses. */
typedef enum {
    SOL_PMEM_ADR = 0,             /* caches NOT persistent: CBO.FLUSH+fence required  */
    SOL_PMEM_EADR,                /* caches in the persistence domain: fence-only     */
} SolPmemPersistMode;

/* What a capability (tagged) store into a tagless region does. */
typedef enum {
    SOL_PMEM_TRAP = 0,            /* fault (safest, principled CHERI default)         */
    SOL_PMEM_STRIP,               /* store succeeds, tag cleared                      */
} SolPmemStorePolicy;

/*
 * Create the persistent-memory region, map it into @system at @base, back it with
 * @file (created/sized as needed), and register it as the single Solace pmem domain.
 * Returns 0 on success or -errno; @errp is set on failure.
 */
int sol_pmem_create(MemoryRegion *system, const char *file, hwaddr base,
                    uint64_t size, SolPmemTagMode tags, SolPmemPersistMode persist,
                    SolPmemStorePolicy policy, int64_t crash_at_flush, Error **errp);

/* True if @paddr falls inside the registered pmem region. */
bool sol_pmem_contains(hwaddr paddr);

/* Configured store policy / tag mode (valid only when a region is registered). */
SolPmemStorePolicy sol_pmem_policy(void);
SolPmemTagMode     sol_pmem_tag_mode(void);

/* Registered region geometry, for the device-tree emitter. False if none. */
bool sol_pmem_info(hwaddr *base, uint64_t *size);

/*
 * Persistence-domain hooks, called from the RISC-V CBO.FLUSH helper and the fence
 * translation. @paddr is a cache-block-aligned physical address, @len its length.
 * Both are no-ops when @paddr is outside the pmem region or in eADR mode.
 */
void sol_pmem_on_flush(hwaddr paddr, unsigned len);
void sol_pmem_on_fence(void);

#endif /* HW_MEM_SOL_PMEM_H */
