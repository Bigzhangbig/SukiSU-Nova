// SPDX-License-Identifier: GPL-2.0
/*
 * Dynamic SELinux policy-diff rule engine (slice A: core rules + sysfs).
 *
 * Ported from ksu-selinux-filter v2.0.4 to SukiSU Nova builtin on GKI
 * 5.10.209-android12-9 (Redmi K50). Rules are supplied through the
 * /sys/module/kernelsu/parameters/rules module parameter:
 *
 *   CLEAR_ALL | CLEAR
 *   T:<added_type_name>
 *   E:<stock_stype>,<stock_ttype>,<tclass_dec>,<added_perm_mask_hex>
 *   COMMIT
 *
 * Writers are serialized by sf_rules_lock and stage into sf_stage_table;
 * COMMIT publishes a snapshot to the inactive slot of sf_tables[2] with
 * smp_wmb() + atomic_set(&sf_active_idx, ...). All hot-path readers are
 * lock-free: atomic_read + smp_rmb + READ_ONCE.
 */

#include <linux/atomic.h>
#include <linux/compiler.h>
#include <linux/cred.h>
#include <linux/errno.h>
#include <linux/kprobes.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/mutex.h>
#include <linux/mm.h>
#include <linux/printk.h>
#include <linux/rcupdate.h>
#include <linux/string.h>
#include <linux/types.h>
#include <asm/barrier.h>
#ifdef CONFIG_ARM64
#include <asm/ptrace.h>
#endif

#include "infra/symbol_resolver.h"
#include "selinux_filter.h"

#define SF_MAX_TYPES 256U
#define SF_MAX_EDGES 512U
#define SF_MAX_NAME  64U
#define SF_BUF_MAX   4096U
#define SF_PROBE_COUNT 4U

struct sf_edge {
    u32 s_hash, t_hash;
    u16 tclass;
    u32 perm_mask;
};

struct sf_table {
    u32 types[256];
    u32 type_count;
    struct sf_edge edges[512];
    u32 edge_count;
    u32 version; /* 0 = no active rules; >0 = committed revision */
};

/* Double-buffered published slots; writers only ever touch the inactive one. */
static struct sf_table sf_tables[2];
/* Writer-private staging; never touches sf_tables[] until COMMIT. */
static struct sf_table sf_stage_table;
static atomic_t sf_active_idx = ATOMIC_INIT(0);
/* Only serializes writers (sysfs store), never acquired on hot paths. */
static DEFINE_MUTEX(sf_rules_lock);
static char sf_stage[16384];
static size_t sf_stage_len;
static bool sf_stage_dirty;
static u32 sf_version_seq;

static const char *const sf_probe_names[SF_PROBE_COUNT] = {
    "sel_write_create",
    "sel_write_relabel",
    "sel_write_user",
    "sel_write_member",
};
static struct kprobe sf_probes[SF_PROBE_COUNT];
static bool sf_probes_registered[SF_PROBE_COUNT];

static inline int sf_isspace(char c)
{
    unsigned char uc = (unsigned char)c;
    return (uc == ' ' || (uc >= '\t' && uc <= '\r') || uc == 0xa0U);
}

static inline int sf_valid_name_char(char c)
{
    return ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
            (c >= '0' && c <= '9') || c == '_' || c == '-');
}

static inline int sf_streq_n(const char *a, size_t alen, const char *b, size_t blen)
{
    size_t i;

    if (alen != blen)
        return 0;
    for (i = 0; i < alen; i++) {
        if (a[i] != b[i])
            return 0;
    }
    return 1;
}

static size_t sf_cstr_len(const char *s, size_t cap)
{
    size_t n = 0;

    while (n < cap && s[n] != '\0')
        n++;
    return n;
}

/* FNV-1a 32-bit over the raw type name bytes. */
static u32 sf_hash_name(const char *s, size_t len)
{
    u32 h = 2166136261U;
    size_t i;

    for (i = 0; i < len; i++) {
        h ^= (unsigned char)s[i];
        h *= 16777619U;
    }
    return h;
}

/*
 * Find the 3rd colon-separated field (type) in a SELinux context token:
 * "user:role:type:range" -> "type". A 3rd colon is optional (matches the
 * upstream delim rule where type may terminate the token).
 */
static int sf_type_field(const char *s, size_t len, const char **type, size_t *tlen)
{
    size_t i, colons = 0, start = 0;

    for (i = 0; i < len; i++) {
        if (s[i] != ':')
            continue;
        colons++;
        if (colons == 2) {
            start = i + 1;
        } else if (colons == 3) {
            *type = s + start;
            *tlen = i - start;
            return 1;
        }
    }
    if (colons == 2 && start < len) {
        *type = s + start;
        *tlen = len - start;
        return 1;
    }
    return 0;
}

static int sf_type_field_hash(const char *s, size_t len, u32 *hash)
{
    const char *type;
    size_t tlen;

    if (!sf_type_field(s, len, &type, &tlen) || tlen == 0)
        return 0;
    *hash = sf_hash_name(type, tlen);
    return 1;
}

/* Deterministic, nonexistent, equal-length replacement: "zqx" + hash hex. */
static void sf_make_replacement(u32 hash, const char *orig, char *dst, size_t len)
{
    static const char hex[] = "0123456789abcdef";
    static const char pfx[] = "zqx";
    size_t i;

    for (i = 0; i < len; i++) {
        if (i < 3) {
            dst[i] = pfx[i];
        } else {
            dst[i] = hex[(hash >> (((i - 3) & 7U) * 4U)) & 0xfU];
        }
    }
    if (sf_streq_n(orig, len, dst, len))
        dst[len - 1] = (dst[len - 1] == 'x') ? 'q' : 'x';
}

static int sf_sanitize_token(char *tok, size_t len, const struct sf_table *tbl)
{
    const char *type;
    size_t tlen, i;
    u32 hash;

    if (!sf_type_field(tok, len, &type, &tlen) || tlen < 2)
        return 0;
    hash = sf_hash_name(type, tlen);
    for (i = 0; i < tbl->type_count; i++) {
        if (tbl->types[i] != hash)
            continue;
        sf_make_replacement(hash, type, (char *)type, tlen);
        return 1;
    }
    return 0;
}

/* Sanitize up to max_tokens whitespace-delimited context tokens in-place. */
static int sf_sanitize_tokens(char *buf, size_t len, u32 max_tokens,
                              const struct sf_table *tbl)
{
    size_t p = 0, real = 0;
    u32 tok;
    int changed = 0;

    if (!buf || !len || !tbl || !max_tokens)
        return 0;
    if (len > SF_BUF_MAX)
        len = SF_BUF_MAX;
    while (real < len && buf[real] != '\0')
        real++;
    len = real;

    for (tok = 0; tok < max_tokens && p < len; tok++) {
        size_t start, tlen;

        while (p < len && sf_isspace(buf[p]))
            p++;
        if (p >= len)
            break;
        start = p;
        while (p < len && !sf_isspace(buf[p]))
            p++;
        tlen = p - start;
        changed += sf_sanitize_token(buf + start, tlen, tbl);
    }
    return changed;
}

static const struct sf_table *sf_active_table(void)
{
    u32 idx = (u32)(atomic_read(&sf_active_idx) & 1U);

    smp_rmb();
    return &sf_tables[idx];
}

bool ksu_sf_rules_active(void)
{
    return READ_ONCE(sf_active_table()->version) != 0;
}

int ksu_sf_sanitize_context(char *buf, size_t len)
{
    if (!ksu_sf_rules_active())
        return 0;
    return sf_sanitize_tokens(buf, len, 4U, sf_active_table());
}

void ksu_sf_mask_access(const char *scon, const char *tcon, u16 tclass,
                        u32 *allowed, u32 *seqno)
{
    const struct sf_table *tbl;
    u32 s_hash, t_hash, mask = 0, i;

    if (!scon || !tcon || !allowed || !ksu_sf_rules_active())
        return;
    if (!sf_type_field_hash(scon, sf_cstr_len(scon, SF_BUF_MAX), &s_hash) ||
        !sf_type_field_hash(tcon, sf_cstr_len(tcon, SF_BUF_MAX), &t_hash))
        return;

    tbl = sf_active_table();
    for (i = 0; i < tbl->edge_count; i++) {
        const struct sf_edge *e = &tbl->edges[i];

        if (e->tclass == tclass && e->s_hash == s_hash && e->t_hash == t_hash)
            mask |= e->perm_mask;
    }
    if (mask) {
        *allowed &= ~mask;
        if (seqno)
            *seqno = 1;
    }
}

/* --------------------- writer / sysfs parameter --------------------- */

static void sf_stage_prepare(void)
{
    if (sf_stage_dirty)
        return;
    /* Seed incremental edits from the currently published table. */
    sf_stage_table = *sf_active_table();
    sf_stage_dirty = true;
}

static void sf_stage_add_type(const char *name, size_t len)
{
    u32 hash, i;

    if (len < 2 || len >= SF_MAX_NAME)
        return;
    for (i = 0; i < len; i++) {
        if (!sf_valid_name_char(name[i]))
            return;
    }
    hash = sf_hash_name(name, len);
    for (i = 0; i < sf_stage_table.type_count; i++) {
        if (sf_stage_table.types[i] == hash)
            return;
    }
    if (sf_stage_table.type_count >= SF_MAX_TYPES) {
        pr_warn("ksu_sf: type table full (%u), ignoring T:%.*s\n",
                SF_MAX_TYPES, (int)len, name);
        return;
    }
    sf_stage_table.types[sf_stage_table.type_count++] = hash;
}

static void sf_stage_add_edge_line(const char *s, size_t len)
{
    const char *f[4];
    size_t l[4], i, p = 0;
    u32 tclass = 0, mask = 0, s_hash, t_hash;

    for (i = 0; i < 4; i++) {
        size_t start = p;

        f[i] = s + p;
        while (p < len && s[p] != ',')
            p++;
        l[i] = p - start;
        if (i < 3) {
            if (p >= len)
                return;
            p++;
        }
    }
    if (l[0] < 2 || l[0] >= SF_MAX_NAME ||
        l[1] < 2 || l[1] >= SF_MAX_NAME ||
        l[2] == 0 || l[2] > 5 || l[3] == 0 || l[3] > 8)
        return;
    for (i = 0; i < l[0]; i++) {
        if (!sf_valid_name_char(f[0][i]))
            return;
    }
    for (i = 0; i < l[1]; i++) {
        if (!sf_valid_name_char(f[1][i]))
            return;
    }
    for (i = 0; i < l[2]; i++) {
        if (f[2][i] < '0' || f[2][i] > '9')
            return;
        tclass = tclass * 10U + (u32)(f[2][i] - '0');
    }
    for (i = 0; i < l[3]; i++) {
        char c = f[3][i];
        u32 d;

        if (c >= '0' && c <= '9')
            d = (u32)(c - '0');
        else if (c >= 'a' && c <= 'f')
            d = (u32)(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F')
            d = (u32)(c - 'A' + 10);
        else
            return;
        mask = (mask << 4) | d;
    }
    if (tclass == 0 || tclass > 0xffffU || mask == 0)
        return;

    s_hash = sf_hash_name(f[0], l[0]);
    t_hash = sf_hash_name(f[1], l[1]);
    for (i = 0; i < sf_stage_table.edge_count; i++) {
        struct sf_edge *e = &sf_stage_table.edges[i];

        if (e->s_hash == s_hash && e->t_hash == t_hash && e->tclass == (u16)tclass) {
            e->perm_mask |= mask;
            return;
        }
    }
    if (sf_stage_table.edge_count >= SF_MAX_EDGES) {
        pr_warn("ksu_sf: edge table full (%u), ignoring E:%.*s,%.*s\n",
                SF_MAX_EDGES, (int)l[0], f[0], (int)l[1], f[1]);
        return;
    }
    sf_stage_table.edges[sf_stage_table.edge_count].s_hash = s_hash;
    sf_stage_table.edges[sf_stage_table.edge_count].t_hash = t_hash;
    sf_stage_table.edges[sf_stage_table.edge_count].tclass = (u16)tclass;
    sf_stage_table.edges[sf_stage_table.edge_count].perm_mask = mask;
    sf_stage_table.edge_count++;
}

static void sf_commit_stage(void)
{
    u32 active = (u32)(atomic_read(&sf_active_idx) & 1U);
    u32 inactive = active ^ 1U;
    struct sf_table *dst = &sf_tables[inactive];
    u32 ver = 0;

    if (!sf_stage_dirty)
        return;

    *dst = sf_stage_table;
    if (dst->type_count || dst->edge_count) {
        sf_version_seq++;
        if (sf_version_seq == 0)
            sf_version_seq = 1;
        ver = sf_version_seq;
    }
    dst->version = ver;
    smp_wmb();
    atomic_set(&sf_active_idx, (int)inactive);
    /* Wait for in-flight lock-free readers before this slot can be reused. */
    synchronize_rcu();
    sf_stage_dirty = false;
    pr_info("ksu_sf: committed rules (types=%u edges=%u version=%u)\n",
            dst->type_count, dst->edge_count, ver);
}

static void sf_handle_line(const char *s, size_t len)
{
    while (len && sf_isspace(*s)) {
        s++;
        len--;
    }
    while (len && sf_isspace(s[len - 1]))
        len--;
    if (!len)
        return;

    if (sf_streq_n(s, len, "CLEAR_ALL", 9) ||
        sf_streq_n(s, len, "CLEAR", 5)) {
        memset(&sf_stage_table, 0, sizeof(sf_stage_table));
        sf_stage_dirty = true;
    } else if (sf_streq_n(s, len, "COMMIT", 6)) {
        sf_commit_stage();
    } else if (len > 2 && s[0] == 'T' && s[1] == ':') {
        sf_stage_prepare();
        sf_stage_add_type(s + 2, len - 2);
    } else if (len > 2 && s[0] == 'E' && s[1] == ':') {
        sf_stage_prepare();
        sf_stage_add_edge_line(s + 2, len - 2);
    }
}

static int sf_rules_set(const char *val, const struct kernel_param *kp)
{
    size_t vlen, pos = 0;

    (void)kp;
    if (!val)
        return -EINVAL;

    vlen = strlen(val);
    mutex_lock(&sf_rules_lock);
    if (vlen >= sizeof(sf_stage) - sf_stage_len) {
        size_t cut = sf_stage_len, free_after_cut;

        pr_warn("ksu_sf: staging buffer full (%zu), dropping incomplete line\n",
                sizeof(sf_stage) - 1 - sf_stage_len);
        while (cut > 0 && sf_stage[cut - 1] != '\n' && sf_stage[cut - 1] != '\r')
            cut--;
        free_after_cut = sizeof(sf_stage) - 1 - cut;
        sf_stage_len = cut;
        sf_stage[sf_stage_len] = '\0';
        vlen = min(vlen, free_after_cut);
    }
    if (vlen) {
        memcpy(sf_stage + sf_stage_len, val, vlen);
        sf_stage_len += vlen;
        sf_stage[sf_stage_len] = '\0';
    }

    /* Consume complete lines; keep any trailing partial line for the next write. */
    while (pos < sf_stage_len) {
        size_t end = pos;
        char term;

        while (end < sf_stage_len && sf_stage[end] != '\n' && sf_stage[end] != '\r')
            end++;
        if (end >= sf_stage_len)
            break;
        term = sf_stage[end];
        sf_handle_line(sf_stage + pos, end - pos);
        pos = end + 1;
        if (term == '\r' && pos < sf_stage_len && sf_stage[pos] == '\n')
            pos++;
    }
    if (pos) {
        size_t rem = sf_stage_len - pos;

        if (rem)
            memmove(sf_stage, sf_stage + pos, rem);
        sf_stage_len = rem;
        sf_stage[sf_stage_len] = '\0';
    }
    mutex_unlock(&sf_rules_lock);
    return 0;
}

static int sf_rules_get(char *buffer, const struct kernel_param *kp)
{
    const struct sf_table *tbl = sf_active_table();

    (void)kp;
    return scnprintf(buffer, PAGE_SIZE, "types=%u edges=%u version=%u\n",
                     READ_ONCE(tbl->type_count), READ_ONCE(tbl->edge_count),
                     READ_ONCE(tbl->version));
}

static const struct kernel_param_ops sf_rules_ops = {
    .set = sf_rules_set,
    .get = sf_rules_get,
};

module_param_cb(rules, &sf_rules_ops, NULL, 0600);
MODULE_PARM_DESC(rules, "Dynamic SELinux filter rules (CLEAR_ALL / T:<type> / E:<s,t,cls,mask> / COMMIT)");

/* --------------------- kprobes (arm64 x1=buf, x2=size) --------------------- */

static int sf_ctx_pre_handler(struct kprobe *p, struct pt_regs *regs)
{
#ifdef CONFIG_ARM64
    const struct sf_table *tbl;

    (void)p;
    if (!regs || !ksu_sf_rules_active() || current_uid().val < 10000)
        return 0;
    tbl = sf_active_table();
    sf_sanitize_tokens((char *)regs->regs[1], (size_t)regs->regs[2], 2U, tbl);
#else
    (void)p;
    (void)regs;
#endif
    return 0;
}

int ksu_sf_init(void)
{
    unsigned long addrs[SF_PROBE_COUNT];
    int i, ret, ok = 0;

    memset(addrs, 0, sizeof(addrs));
    ret = ksu_lookup_kernel_symbols(sf_probe_names, addrs, SF_PROBE_COUNT);
    if (ret < 0)
        pr_warn("ksu_sf: ksu_lookup_kernel_symbols failed: %d\n", ret);

    for (i = 0; i < (int)SF_PROBE_COUNT; i++) {
        if (!addrs[i])
            continue;
        memset(&sf_probes[i], 0, sizeof(sf_probes[i]));
        sf_probes[i].addr = (kprobe_opcode_t *)addrs[i];
        sf_probes[i].pre_handler = sf_ctx_pre_handler;
        ret = register_kprobe(&sf_probes[i]);
        if (ret) {
            pr_warn("ksu_sf: register_kprobe(%s) failed: %d\n",
                    sf_probe_names[i], ret);
            continue;
        }
        sf_probes_registered[i] = true;
        ok++;
    }
    pr_info("ksu_sf: init complete (%d/%u probes registered)\n", ok, SF_PROBE_COUNT);
    return 0;
}

void ksu_sf_exit(void)
{
    int i;

    for (i = (int)SF_PROBE_COUNT - 1; i >= 0; i--) {
        if (sf_probes_registered[i]) {
            unregister_kprobe(&sf_probes[i]);
            sf_probes_registered[i] = false;
        }
    }
    mutex_lock(&sf_rules_lock);
    synchronize_rcu();
    memset(&sf_tables[0], 0, sizeof(sf_tables[0]));
    memset(&sf_tables[1], 0, sizeof(sf_tables[1]));
    memset(&sf_stage_table, 0, sizeof(sf_stage_table));
    sf_stage_len = 0;
    sf_stage[0] = '\0';
    sf_stage_dirty = false;
    smp_wmb();
    atomic_set(&sf_active_idx, 0);
    mutex_unlock(&sf_rules_lock);
}
