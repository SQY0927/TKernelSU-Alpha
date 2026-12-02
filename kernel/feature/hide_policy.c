// SPDX-License-Identifier: GPL-2.0
/*
 * uid 口径的隐藏策略、规则表与审计表。
 *
 * 设计目标：
 *  - 来源分类只看 uid/内核身份，不再依赖 SELinux 域字符串白名单；
 *  - 普通应用（uid >= 10000）始终隐藏，系统身份默认放行，类别开关可扩展；
 *  - 规则表按 uid x 对象 x 操作追加例外，RCU 双缓冲，热路径只做哈希直取；
 *  - 审计表用内存环形缓冲，延迟批量落盘，syscall/LSM 热路径绝不做 I/O；
 *  - 审计表在 post-fs-data 时截断，实现“重启归零”。
 */

#include <linux/atomic.h>
#include <linux/cred.h>
#include <linux/err.h>
#include <linux/fcntl.h>
#include <linux/fs.h>
#include <linux/init.h>
#include <linux/kernel.h>
#include <linux/ktime.h>
#include <linux/kstrtox.h>
#include <linux/limits.h>
#include <linux/list.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/stat.h>
#include <linux/string.h>
#include <linux/types.h>
#include <linux/workqueue.h>

#include "feature/domain_hide.h"
#include "feature/hide_policy.h"
#include "manager/manager_identity.h"
#include "policy/feature.h"
#include "selinux/selinux.h"
#include "klog.h" // IWYU pragma: keep

#define KSU_HIDE_DIR "/data/adb/ksu"
#define KSU_HIDE_RULE_MAX_BYTES (64U * 1024U)
#define KSU_HIDE_RULE_MAX_ENTRIES 4096U
#define KSU_HIDE_RULE_BUCKETS 256U
#define KSU_HIDE_AUDIT_RING 256U
#define KSU_HIDE_AUDIT_DRAIN 32U
#define KSU_HIDE_AUDIT_BUF 4096U
#define KSU_HIDE_AUDIT_INTERVAL_MS 2000U

static const char *const hide_cat_names[KSU_HIDE_CAT_MAX] = {
    [KSU_HIDE_CAT_PROC] = "proc",
    [KSU_HIDE_CAT_FILE] = "file",
    [KSU_HIDE_CAT_PROBE] = "probe",
    [KSU_HIDE_CAT_KALLSYMS] = "kallsyms",
    [KSU_HIDE_CAT_DMESG] = "dmesg",
};

static const char *const hide_rule_paths[KSU_HIDE_CAT_MAX] = {
    [KSU_HIDE_CAT_PROC] = KSU_HIDE_DIR "/hide_rules_proc.conf",
    [KSU_HIDE_CAT_FILE] = KSU_HIDE_DIR "/hide_rules_file.conf",
    [KSU_HIDE_CAT_PROBE] = KSU_HIDE_DIR "/hide_rules_probe.conf",
    [KSU_HIDE_CAT_KALLSYMS] = KSU_HIDE_DIR "/hide_rules_kallsyms.conf",
    [KSU_HIDE_CAT_DMESG] = KSU_HIDE_DIR "/hide_rules_dmesg.conf",
};

static const char *const hide_audit_paths[KSU_HIDE_CAT_MAX] = {
    [KSU_HIDE_CAT_PROC] = KSU_HIDE_DIR "/hide_audit_proc.log",
    [KSU_HIDE_CAT_FILE] = KSU_HIDE_DIR "/hide_audit_file.log",
    [KSU_HIDE_CAT_PROBE] = KSU_HIDE_DIR "/hide_audit_probe.log",
    [KSU_HIDE_CAT_KALLSYMS] = KSU_HIDE_DIR "/hide_audit_kallsyms.log",
    [KSU_HIDE_CAT_DMESG] = KSU_HIDE_DIR "/hide_audit_dmesg.log",
};

/* ---- 来源分类 ---- */

bool ksu_hide_source_exempt(void)
{
    uid_t uid = current_uid().val;

    if (uid == 0)
        return true;
    if (is_manager())
        return true;
    if (is_task_ksu_domain(current_cred()))
        return true;
    return false;
}

bool ksu_hide_source_is_app(void)
{
    if (ksu_hide_source_exempt())
        return false;
    return current_uid().val >= KSU_HIDE_UID_APP_START;
}

/* ---- 规则表 ---- */

struct hide_rule {
    struct hlist_node node;
    u32 uid;
    u32 obj;
    u32 op;
    u8 cat;
    bool hide;
};

struct hide_rule_table {
    struct hlist_head buckets[KSU_HIDE_RULE_BUCKETS];
};

static struct hide_rule_table __rcu *hide_rules;
static DEFINE_MUTEX(hide_rules_lock);

static atomic_t hide_cat_enabled[KSU_HIDE_CAT_MAX];

static u32 hide_hash_string(const char *s)
{
    u32 h = 2166136261u;

    if (!s)
        return 0;
    while (*s) {
        h ^= (u8)*s++;
        h *= 16777619u;
    }
    return h ? h : 1u;
}

/* "*" / "any" 表示通配，返回 0。 */
static u32 hide_object_hash(const char *s)
{
    if (!s || !*s)
        return 0;
    if (!strcmp(s, "*") || !strcmp(s, "any") || !strcmp(s, "ANY"))
        return 0;
    return hide_hash_string(s);
}

static u32 hide_rule_bucket(u32 uid, u8 cat, u32 obj, u32 op)
{
    u32 h = uid * 2654435761u ^ (u32)cat * 40503u ^ obj * 2246822519u ^ op;

    return h % KSU_HIDE_RULE_BUCKETS;
}

static void hide_rule_table_free(struct hide_rule_table *t)
{
    unsigned int i;

    if (!t)
        return;
    for (i = 0; i < KSU_HIDE_RULE_BUCKETS; i++) {
        struct hide_rule *r;
        struct hlist_node *tmp;

        hlist_for_each_entry_safe(r, tmp, &t->buckets[i], node) {
            hlist_del(&r->node);
            kfree(r);
        }
    }
    kfree(t);
}

/*
 * 返回值：1 命中规则（*hide 被写入），0 无规则。
 * 同一键可能同时存在精确规则与通配规则，取最具体的一条。
 */
static int hide_rule_lookup(struct hide_rule_table *t, u32 uid, u8 cat, u32 obj,
                            u32 op, bool *hide)
{
    struct hide_rule *r;
    struct hide_rule *best = NULL;
    u32 objs[2];
    u32 ops[2];
    int no, np;
    int i, j;
    int best_spec = -1;

    if (!t)
        return 0;

    /*
     * 规则可能用 * 通配对象或操作，分别存放在 (obj,op)、(obj,0)、
     * (0,op)、(0,0) 四个桶里，因此最多查四个桶，取最具体的一条。
     */
    objs[0] = obj;
    objs[1] = 0;
    ops[0] = op;
    ops[1] = 0;
    no = obj ? 2 : 1;
    np = op ? 2 : 1;

    for (i = 0; i < no; i++) {
        for (j = 0; j < np; j++) {
            hlist_for_each_entry_rcu(r,
                                     &t->buckets[hide_rule_bucket(uid, cat, objs[i], ops[j])],
                                     node) {
                int spec;

                if (r->uid != uid || r->cat != cat)
                    continue;
                if (r->obj && r->obj != obj)
                    continue;
                if (r->op && r->op != op)
                    continue;

                spec = (r->obj ? 2 : 0) + (r->op ? 1 : 0);
                if (spec > best_spec) {
                    best = r;
                    best_spec = spec;
                }
            }
        }
    }
    if (!best)
        return 0;
    *hide = best->hide;
    return 1;
}

static char *hide_next_token(char **cursor)
{
    char *p = *cursor;
    char *start;

    while (*p == ' ' || *p == '\t')
        p++;
    if (!*p) {
        *cursor = p;
        return NULL;
    }
    start = p;
    while (*p && *p != ' ' && *p != '\t')
        p++;
    if (*p)
        *p++ = '\0';
    *cursor = p;
    return start;
}

/* 返回 1 解析成功，0 空行/注释，负数错误。 */
static int hide_parse_rule_line(struct hide_rule_table *t, char *line, u8 cat,
                                unsigned int *count)
{
    char *cursor = line;
    char *tok;
    char *comment;
    struct hide_rule *r;
    u32 uid = 0;
    u32 obj;
    u32 op;
    bool hide;

    comment = strchr(line, '#');
    if (comment)
        *comment = '\0';

    tok = hide_next_token(&cursor);
    if (!tok)
        return 0;
    if (strcmp(tok, "uid"))
        return -EINVAL;
    tok = hide_next_token(&cursor);
    if (!tok || kstrtou32(tok, 10, &uid))
        return -EINVAL;

    tok = hide_next_token(&cursor);
    if (!tok || strcmp(tok, "obj"))
        return -EINVAL;
    tok = hide_next_token(&cursor);
    if (!tok)
        return -EINVAL;
    obj = hide_object_hash(tok);

    tok = hide_next_token(&cursor);
    if (!tok || strcmp(tok, "op"))
        return -EINVAL;
    tok = hide_next_token(&cursor);
    if (!tok)
        return -EINVAL;
    op = hide_object_hash(tok);

    tok = hide_next_token(&cursor);
    if (!tok)
        return -EINVAL;
    if (!strcmp(tok, "allow"))
        hide = false;
    else if (!strcmp(tok, "deny"))
        hide = true;
    else
        return -EINVAL;

    if (*count >= KSU_HIDE_RULE_MAX_ENTRIES)
        return -E2BIG;

    r = kzalloc(sizeof(*r), GFP_KERNEL);
    if (!r)
        return -ENOMEM;
    r->uid = uid;
    r->cat = cat;
    r->obj = obj;
    r->op = op;
    r->hide = hide;
    hlist_add_head_rcu(&r->node, &t->buckets[hide_rule_bucket(uid, cat, obj, op)]);
    (*count)++;
    return 1;
}

static int hide_read_text(const char *path, char **out, size_t *out_len)
{
    struct file *fp;
    struct inode *inode;
    loff_t pos = 0;
    char *buf;
    size_t cap;
    size_t len = 0;

    *out = NULL;
    *out_len = 0;

    fp = filp_open(path, O_RDONLY, 0);
    if (IS_ERR(fp))
        return PTR_ERR(fp);

    inode = file_inode(fp);
    if (!inode || !S_ISREG(inode->i_mode)) {
        filp_close(fp, NULL);
        return -EINVAL;
    }

    cap = (size_t)i_size_read(inode);
    if (cap > KSU_HIDE_RULE_MAX_BYTES)
        cap = KSU_HIDE_RULE_MAX_BYTES;
    if (cap < 64)
        cap = 64;

    buf = kvmalloc(cap + 1, GFP_KERNEL);
    if (!buf) {
        filp_close(fp, NULL);
        return -ENOMEM;
    }

    while (len < cap) {
        ssize_t n = kernel_read(fp, buf + len, cap - len, &pos);

        if (n <= 0)
            break;
        len += (size_t)n;
    }
    filp_close(fp, NULL);

    buf[len] = '\0';
    *out = buf;
    *out_len = len;
    return 0;
}

static int hide_load_rule_file(struct hide_rule_table *t, enum ksu_hide_cat cat,
                               unsigned int *count)
{
    char *buf = NULL;
    char *line;
    size_t len = 0;
    size_t i;
    int ret;

    ret = hide_read_text(hide_rule_paths[cat], &buf, &len);
    if (ret == -ENOENT)
        return 0;
    if (ret)
        return ret;

    for (i = 0; i < len; i++) {
        if (buf[i] == '\r')
            buf[i] = '\0';
        if (buf[i] != '\n')
            continue;
        buf[i] = '\0';
    }
    /* 最后一行没有换行符时同样处理。 */

    line = buf;
    while (line < buf + len) {
        size_t line_len = strlen(line);

        ret = hide_parse_rule_line(t, line, cat, count);
        if (ret < 0 && ret != -EINVAL && ret != -E2BIG) {
            kvfree(buf);
            return ret;
        }
        if (ret == -E2BIG) {
            pr_warn("hide_policy: %s exceeds %u rules, ignoring rest\n",
                    hide_rule_paths[cat], KSU_HIDE_RULE_MAX_ENTRIES);
            break;
        }
        line += line_len + 1;
    }

    kvfree(buf);
    return 0;
}

int ksu_hide_reload_rules(void)
{
    struct hide_rule_table *table;
    struct hide_rule_table *old;
    unsigned int count = 0;
    int i;

    table = kzalloc(sizeof(*table), GFP_KERNEL);
    if (!table)
        return -ENOMEM;

    for (i = 0; i < KSU_HIDE_CAT_MAX; i++) {
        int ret = hide_load_rule_file(table, (enum ksu_hide_cat)i, &count);

        if (ret)
            pr_warn("hide_policy: load %s failed: %d\n", hide_rule_paths[i], ret);
    }

    mutex_lock(&hide_rules_lock);
    old = rcu_dereference_protected(hide_rules, lockdep_is_held(&hide_rules_lock));
    if (count) {
        rcu_assign_pointer(hide_rules, table);
    } else {
        /* 没有规则时保持 NULL，热路径可以完全跳过哈希查找。 */
        rcu_assign_pointer(hide_rules, NULL);
        kfree(table);
        table = NULL;
    }
    mutex_unlock(&hide_rules_lock);

    if (old) {
        synchronize_rcu();
        hide_rule_table_free(old);
    }

    pr_debug("hide_policy: loaded %u rule(s) from %d table(s)\n", count, i);
    return (int)count;
}

/* ---- 审计表 ---- */

struct hide_audit_entry {
    u64 ts;
    u32 uid;
    u32 pid;
    u8 cat;
    char obj[16];
    char op[12];
    char comm[16];
};

static struct {
    spinlock_t lock;
    unsigned int head;
    unsigned int tail;
    u64 dropped;
    struct hide_audit_entry ent[KSU_HIDE_AUDIT_RING];
} hide_audit;

static bool hide_audit_enabled;
static bool hide_policy_running;
static struct delayed_work hide_audit_work;
/* 串行化“延迟落盘”和“开机截断”，避免截断后又被旧缓冲覆盖。 */
static DEFINE_MUTEX(hide_audit_io_lock);
/*
 * 32 条 × 64 字节 = 2KB，放在 hide_audit_flush() 的栈上会超过 x86_64
 * gki_defconfig 的 -Wframe-larger-than=2048；flush 只在 hide_audit_io_lock
 * 下执行，用文件级静态缓冲即可，行为不变。
 */
static struct hide_audit_entry hide_audit_drain[KSU_HIDE_AUDIT_DRAIN];

static void hide_audit_copy(char *dst, size_t size, const char *src)
{
    if (!size)
        return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    strscpy(dst, src, size);
}

void ksu_hide_audit(enum ksu_hide_cat cat, const char *obj, const char *op)
{
    struct hide_audit_entry *e;
    unsigned long flags;
    unsigned int next;

    if (!READ_ONCE(hide_audit_enabled) || cat >= KSU_HIDE_CAT_MAX)
        return;

    spin_lock_irqsave(&hide_audit.lock, flags);
    next = (hide_audit.head + 1) % KSU_HIDE_AUDIT_RING;
    if (next == hide_audit.tail) {
        hide_audit.dropped++;
        spin_unlock_irqrestore(&hide_audit.lock, flags);
        return;
    }
    e = &hide_audit.ent[hide_audit.head];
    e->ts = ktime_get_ns();
    e->uid = current_uid().val;
    e->pid = task_pid_nr(current);
    e->cat = (u8)cat;
    hide_audit_copy(e->obj, sizeof(e->obj), obj);
    hide_audit_copy(e->op, sizeof(e->op), op);
    hide_audit_copy(e->comm, sizeof(e->comm), current->comm);
    hide_audit.head = next;
    spin_unlock_irqrestore(&hide_audit.lock, flags);
}

static int hide_append_file(const char *path, const char *buf, size_t len)
{
    struct file *fp;
    loff_t pos = 0;
    size_t done = 0;
    int ret = 0;

    fp = filp_open(path, O_WRONLY | O_CREAT, 0600);
    if (IS_ERR(fp))
        return PTR_ERR(fp);

    /* 显式从文件末尾写，避免不同内核 O_APPEND 语义差异导致覆盖。 */
    pos = i_size_read(file_inode(fp));

    while (done < len) {
        ssize_t n = kernel_write(fp, buf + done, len - done, &pos);

        if (n <= 0) {
            ret = n ? (int)n : -EIO;
            break;
        }
        done += (size_t)n;
    }
    filp_close(fp, NULL);
    return ret;
}

static void hide_audit_flush(struct work_struct *work)
{
    char *buf[KSU_HIDE_CAT_MAX] = { NULL };
    size_t len[KSU_HIDE_CAT_MAX] = { 0 };
    unsigned int n = 0;
    unsigned int i;
    unsigned long flags;

    (void)work;

    mutex_lock(&hide_audit_io_lock);

    if (!READ_ONCE(hide_audit_enabled)) {
        /* 关闭审计时直接丢弃积压，避免旧数据在重新开启后出现。 */
        spin_lock_irqsave(&hide_audit.lock, flags);
        hide_audit.tail = hide_audit.head;
        spin_unlock_irqrestore(&hide_audit.lock, flags);
        mutex_unlock(&hide_audit_io_lock);
        goto requeue;
    }

    spin_lock_irqsave(&hide_audit.lock, flags);
    while (n < KSU_HIDE_AUDIT_DRAIN && hide_audit.tail != hide_audit.head) {
        hide_audit_drain[n++] = hide_audit.ent[hide_audit.tail];
        hide_audit.tail = (hide_audit.tail + 1) % KSU_HIDE_AUDIT_RING;
    }
    spin_unlock_irqrestore(&hide_audit.lock, flags);

    for (i = 0; i < n; i++) {
        enum ksu_hide_cat cat = (enum ksu_hide_cat)hide_audit_drain[i].cat;
        size_t remain;
        int written;

        if (cat >= KSU_HIDE_CAT_MAX)
            continue;
        if (!buf[cat]) {
            buf[cat] = kmalloc(KSU_HIDE_AUDIT_BUF, GFP_KERNEL);
            if (!buf[cat])
                continue;
        }
        remain = KSU_HIDE_AUDIT_BUF - len[cat];
        written = scnprintf(buf[cat] + len[cat], remain,
                            "%llu uid=%u pid=%d cat=%s obj=%s op=%s comm=%s\n",
                            hide_audit_drain[i].ts, hide_audit_drain[i].uid, hide_audit_drain[i].pid,
                            hide_cat_names[cat], hide_audit_drain[i].obj, hide_audit_drain[i].op,
                            hide_audit_drain[i].comm);
        if (written > 0 && (size_t)written < remain)
            len[cat] += (size_t)written;
    }

    for (i = 0; i < KSU_HIDE_CAT_MAX; i++) {
        if (buf[i] && len[i]) {
            if (hide_append_file(hide_audit_paths[i], buf[i], len[i]))
                pr_debug("hide_policy: write %s failed\n", hide_audit_paths[i]);
        }
        kfree(buf[i]);
    }

    mutex_unlock(&hide_audit_io_lock);

requeue:
    if (READ_ONCE(hide_policy_running))
        schedule_delayed_work(&hide_audit_work, msecs_to_jiffies(KSU_HIDE_AUDIT_INTERVAL_MS));
}

void ksu_hide_reset_audit(void)
{
    struct file *fp;
    unsigned long flags;
    int i;

    mutex_lock(&hide_audit_io_lock);

    /* 丢弃截断前的积压，避免旧记录在重启后再次落盘。 */
    spin_lock_irqsave(&hide_audit.lock, flags);
    hide_audit.tail = hide_audit.head;
    spin_unlock_irqrestore(&hide_audit.lock, flags);

    for (i = 0; i < KSU_HIDE_CAT_MAX; i++) {
        fp = filp_open(hide_audit_paths[i], O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (IS_ERR(fp)) {
            if (PTR_ERR(fp) != -ENOENT)
                pr_warn("hide_policy: truncate %s failed: %ld\n", hide_audit_paths[i],
                        PTR_ERR(fp));
            continue;
        }
        filp_close(fp, NULL);
    }
    mutex_unlock(&hide_audit_io_lock);
    pr_info("hide_policy: audit tables reset\n");
}

/* ---- 对外判定 ---- */

bool ksu_hide_category_enabled(enum ksu_hide_cat cat)
{
    if (cat >= KSU_HIDE_CAT_MAX)
        return false;
    return atomic_read(&hide_cat_enabled[cat]) != 0;
}

void ksu_hide_set_category(enum ksu_hide_cat cat, bool enabled)
{
    if (cat >= KSU_HIDE_CAT_MAX)
        return;
    atomic_set(&hide_cat_enabled[cat], enabled ? 1 : 0);
}

bool ksu_hide_should_hide(enum ksu_hide_cat cat, const char *obj, const char *op)
{
    struct hide_rule_table *table;
    u32 uid;
    bool hide;

    if (cat >= KSU_HIDE_CAT_MAX)
        return false;
    if (ksu_hide_source_exempt())
        return false;

    uid = current_uid().val;
    /*
     * 只对普通应用（uid>=10000）生效。系统身份一律不隐藏：分类开关不再
     * 扩大这个边界，避免把 system_server/vold 等系统进程纳入过滤。
     */
    if (uid < KSU_HIDE_UID_APP_START)
        return false;
    hide = true;

    rcu_read_lock();
    table = rcu_dereference(hide_rules);
    if (table)
        hide_rule_lookup(table, uid, (u8)cat, hide_object_hash(obj),
                         hide_object_hash(op), &hide);
    rcu_read_unlock();

    if (hide)
        ksu_hide_audit(cat, obj, op);
    return hide;
}

void ksu_hide_on_post_fs_data(void)
{
    /* 模块挂载会新增 inode 别名，旧的“未隐藏”缓存必须作废。 */
    domain_hide_flush_inode_cache();
    ksu_hide_reload_rules();
    ksu_hide_reset_audit();
}

/* ---- feature handlers ---- */

static int hide_cat_feature_get(enum ksu_hide_cat cat, u64 *value)
{
    *value = ksu_hide_category_enabled(cat) ? 1 : 0;
    return 0;
}

static int hide_cat_feature_set(enum ksu_hide_cat cat, u64 value)
{
    ksu_hide_set_category(cat, value != 0);
    /* feature set 是约定的规则重载时机之一。 */
    ksu_hide_reload_rules();
    return 0;
}

static int hide_proc_get(u64 *value)
{
    return hide_cat_feature_get(KSU_HIDE_CAT_PROC, value);
}

static int hide_proc_set(u64 value)
{
    return hide_cat_feature_set(KSU_HIDE_CAT_PROC, value);
}

static int hide_file_get(u64 *value)
{
    return hide_cat_feature_get(KSU_HIDE_CAT_FILE, value);
}

static int hide_file_set(u64 value)
{
    return hide_cat_feature_set(KSU_HIDE_CAT_FILE, value);
}

static int hide_probe_get(u64 *value)
{
    return hide_cat_feature_get(KSU_HIDE_CAT_PROBE, value);
}

static int hide_probe_set(u64 value)
{
    return hide_cat_feature_set(KSU_HIDE_CAT_PROBE, value);
}

static int hide_dmesg_get(u64 *value)
{
    return hide_cat_feature_get(KSU_HIDE_CAT_DMESG, value);
}

static int hide_dmesg_set(u64 value)
{
    return hide_cat_feature_set(KSU_HIDE_CAT_DMESG, value);
}

static int hide_audit_get(u64 *value)
{
    *value = READ_ONCE(hide_audit_enabled) ? 1 : 0;
    return 0;
}

static int hide_audit_set(u64 value)
{
    bool enabled = value != 0;

    WRITE_ONCE(hide_audit_enabled, enabled);
    /*
     * 开机时 ksud 会重放持久化配置；在这里截断一次，确保即使
     * post-fs-data 早于 /data/adb/ksu 就绪也能实现“重启归零”。
     */
    if (enabled)
        ksu_hide_reset_audit();
    return 0;
}

static const struct ksu_feature_handler hide_proc_handler = {
    .feature_id = KSU_FEATURE_HIDE_PROC,
    .name = "hide_proc",
    .get_handler = hide_proc_get,
    .set_handler = hide_proc_set,
};

static const struct ksu_feature_handler hide_file_handler = {
    .feature_id = KSU_FEATURE_HIDE_FILE,
    .name = "hide_file",
    .get_handler = hide_file_get,
    .set_handler = hide_file_set,
};

static const struct ksu_feature_handler hide_probe_handler = {
    .feature_id = KSU_FEATURE_HIDE_PROBE,
    .name = "hide_probe",
    .get_handler = hide_probe_get,
    .set_handler = hide_probe_set,
};

static const struct ksu_feature_handler hide_dmesg_handler = {
    .feature_id = KSU_FEATURE_HIDE_DMESG,
    .name = "hide_dmesg",
    .get_handler = hide_dmesg_get,
    .set_handler = hide_dmesg_set,
};

static const struct ksu_feature_handler hide_audit_handler = {
    .feature_id = KSU_FEATURE_HIDE_AUDIT,
    .name = "hide_audit",
    .get_handler = hide_audit_get,
    .set_handler = hide_audit_set,
};

void __init ksu_hide_policy_init(void)
{
    int i;

    for (i = 0; i < KSU_HIDE_CAT_MAX; i++)
        atomic_set(&hide_cat_enabled[i], 0);

    spin_lock_init(&hide_audit.lock);
    hide_audit.head = 0;
    hide_audit.tail = 0;
    hide_audit.dropped = 0;
    WRITE_ONCE(hide_audit_enabled, false);

    INIT_DELAYED_WORK(&hide_audit_work, hide_audit_flush);
    WRITE_ONCE(hide_policy_running, true);
    schedule_delayed_work(&hide_audit_work, msecs_to_jiffies(KSU_HIDE_AUDIT_INTERVAL_MS));

    if (ksu_register_feature_handler(&hide_proc_handler) ||
        ksu_register_feature_handler(&hide_file_handler) ||
        ksu_register_feature_handler(&hide_probe_handler) ||
        ksu_register_feature_handler(&hide_dmesg_handler) ||
        ksu_register_feature_handler(&hide_audit_handler))
        pr_err("hide_policy: failed to register one or more feature handlers\n");

    pr_info("hide_policy: initialized\n");
}

void __exit ksu_hide_policy_exit(void)
{
    struct hide_rule_table *table;

    WRITE_ONCE(hide_policy_running, false);
    cancel_delayed_work_sync(&hide_audit_work);

    ksu_unregister_feature_handler(KSU_FEATURE_HIDE_PROC);
    ksu_unregister_feature_handler(KSU_FEATURE_HIDE_FILE);
    ksu_unregister_feature_handler(KSU_FEATURE_HIDE_PROBE);
    ksu_unregister_feature_handler(KSU_FEATURE_HIDE_DMESG);
    ksu_unregister_feature_handler(KSU_FEATURE_HIDE_AUDIT);

    mutex_lock(&hide_rules_lock);
    table = rcu_dereference_protected(hide_rules, lockdep_is_held(&hide_rules_lock));
    rcu_assign_pointer(hide_rules, NULL);
    mutex_unlock(&hide_rules_lock);

    if (table) {
        synchronize_rcu();
        hide_rule_table_free(table);
    }

    pr_info("hide_policy: exited\n");
}
