/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Dynamic SELinux policy-diff rule engine for KernelSU (GKI 5.10 / arm64).
 * Public API consumed by the feature/integration slice.
 */
#ifndef __KSU_SELINUX_FILTER_H
#define __KSU_SELINUX_FILTER_H

#include <linux/types.h>

/* True when a committed, non-empty dynamic rule table is active. */
bool ksu_sf_rules_active(void);

/*
 * Scan at most 4 whitespace-separated SELinux context tokens in buf and replace
 * the 3rd colon-separated field (type) when it matches a dynamic type hash.
 * Replacements are in-place, equal length, and start with "zqx".
 * Returns the number of replacements (0 when no rules are active).
 */
int ksu_sf_sanitize_context(char *buf, size_t len);

/*
 * Look up (scon:type, tcon:type, tclass) in the dynamic edge table.
 * On a hit, clear the matched permission bits from *allowed and set *seqno = 1.
 * No-op when no rules are active.
 */
void ksu_sf_mask_access(const char *scon, const char *tcon, u16 tclass,
                        u32 *allowed, u32 *seqno);

/* Called once from KernelSU feature init; failures of optional probes only warn. */
int ksu_sf_init(void);

/* Unregister probes and clear published/staging state. */
void ksu_sf_exit(void);

#endif /* __KSU_SELINUX_FILTER_H */
