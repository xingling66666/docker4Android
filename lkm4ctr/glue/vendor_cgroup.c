// SPDX-License-Identifier: GPL-2.0
// Public Domain since creation (AI-generated; no copyright subsists; not CC0).
/*
 * vendor_cgroup.c - runtime CONFIG_CGROUP_PIDS / CONFIG_CFS_BANDWIDTH
 * compatibility layer for lkm4ctr on Android GKI kernels.
 *
 * Stock Android GKI kernels ship CONFIG_CGROUPS=y and CONFIG_CGROUP_SCHED=y,
 * but leave CONFIG_CGROUP_PIDS=n and CONFIG_CFS_BANDWIDTH=n off.  Docker /
 * runc then cannot honour --pids-limit (writes pids.max, which does not
 * exist without the pids controller) nor --cpus (writes cpu.max, which is
 * compiled out with CONFIG_CFS_BANDWIDTH=n).  This file emulates the missing
 * cgroup v2 interface and enforces the limits through hooks:
 *
 *   pids controller (CONFIG_CGROUP_PIDS):
 *     - advertises "pids" in cgroup.controllers on the default hierarchy;
 *     - accepts "+pids"/"-pids" in cgroup.subtree_control (other tokens are
 *       passed through unchanged) and reflects pids in its readback;
 *     - creates pids.max, pids.current, pids.peak and pids.events in every
 *       non-root cgroup v2 directory created while the module is loaded;
 *     - charges/uncharges hierarchically on cgroup_can_fork,
 *       cgroup_cancel_fork, cgroup_release and cgroup_attach_task, rejecting
 *       forks with -EAGAIN when the limit would be exceeded.
 *
 *   CFS bandwidth (CONFIG_CFS_BANDWIDTH):
 *     - creates cpu.max in every non-root cgroup v2 directory created while
 *       the module is loaded, parsing/writing the standard "quota period"
 *       microsecond format (including "max");
 *     - enforces the quota per period by sampling the accumulated CPU time
 *       of the cgroup subtree (task_cputime_adjusted()) every 10ms.  Once the
 *       consumed time reaches the quota, the tasks of the subtree are parked
 *       with JOBCTL_TRAP_FREEZE (the same trap the cgroup freezer uses) until
 *       the next period begins.  This keeps the average CPU budget per period
 *       without touching scheduler run-queue internals that are compiled out
 *       when CONFIG_CFS_BANDWIDTH=n.
 *
 * Constraints / known approximations:
 *   - Only the default (v2) hierarchy is touched; cgroup v1 is ignored.
 *   - Cgroups created before the module was loaded do not get the extra files
 *     retroactively (containers create their cgroups after boot, so they are
 *     covered).  cgroup.subtree_control writes on such cgroups still work and
 *     children created afterwards get the files normally.
 *   - Bandwidth throttling is sampling/freezer based, not scheduler-native:
 *     granularity is the 10ms sampling tick; tasks stuck in uninterruptible
 *     kernel paths may take longer to park; cpu.max.burst and the extra
 *     throttling fields in cpu.stat are not provided.
 *   - Native support is detected first (pids_max_write / cpu_max_write
 *     symbols); kernels that already ship the controllers are left alone.
 *
 * Lifetime: our cgroup files use a private kernfs_ops table whose
 * open/release callbacks take/drop a module reference, so an open control
 * file keeps rmmod from unloading the callbacks.  Removing the cgroup
 * directory removes the files; cgroup_rmdir then drops the module state.
 * Module exit removes remaining files, thaws parked cgroups and frees state.
 */
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/types.h>
#include <linux/kstrtox.h>
#include <linux/string.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/mutex.h>
#include <linux/hashtable.h>
#include <linux/rcupdate.h>
#include <linux/ktime.h>
#include <linux/time64.h>
#include <linux/workqueue.h>
#include <linux/seq_file.h>
#include <linux/kernfs.h>
#include <linux/cgroup.h>
#include <linux/cgroup-defs.h>
#include <linux/sched.h>
#include <linux/sched/task.h>
#include <linux/sched/signal.h>
#include <linux/sched/cputime.h>
#include <linux/sched/jobctl.h>
#include <linux/threads.h>
#include <linux/uidgid.h>
#include <linux/mm.h>
#include <linux/bitops.h>
#include <linux/version.h>

#include "shadow_hook.h"
#include "lkm4ctr_compat.h"
#include "lkm4ctr_log.h"

#define VNS_CG_TAG "vendor_cgroup"

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0) && \
	LINUX_VERSION_CODE < KERNEL_VERSION(6, 7, 0)

#define VNS_PIDS_MAX		((s64)(PID_MAX_LIMIT + 1ULL))
#define VNS_PIDS_MAX_STR	"max"

#define VNS_CFS_NO_QUOTA	((u64)-1)
#define VNS_CFS_DEF_PERIOD_NS	(100ULL * NSEC_PER_MSEC)
#define VNS_CFS_MIN_PERIOD_NS	(1ULL * NSEC_PER_MSEC)
#define VNS_CFS_MAX_PERIOD_NS	(1ULL * NSEC_PER_SEC)
#define VNS_CFS_MIN_QUOTA_NS	(1ULL * NSEC_PER_MSEC)
#define VNS_CFS_MAX_QUOTA_NS	(1ULL << 62)
#define VNS_CFS_TICK_MS		10

enum vns_cg_file_id {
	VNS_CG_FILE_PIDS_MAX = 0,
	VNS_CG_FILE_PIDS_CURRENT,
	VNS_CG_FILE_PIDS_PEAK,
	VNS_CG_FILE_PIDS_EVENTS,
	VNS_CG_FILE_CPU_MAX,
	VNS_CG_FILE_COUNT,
};

struct vns_cg_state {
	struct hlist_node node;
	struct cgroup *cgrp;		/* hash key only */
	struct kernfs_node *cgrp_kn;	/* identity check against pointer reuse */
	u64 cg_id;			/* cgrp->kn->id, safe lookup key */
	struct kernfs_node *files[VNS_CG_FILE_COUNT];
	bool files_done;

	/* pids controller, protected by vns_cg_lock */
	s64 pids_counter;
	s64 pids_limit;
	s64 pids_events_limit;
	s64 pids_watermark;
	bool pids_subtree_control;

	/* cfs bandwidth emulation, protected by cgroup_mutex + vns_cg_lock */
	u64 cfs_quota_ns;
	u64 cfs_period_ns;
	u64 cfs_runtime_ns;
	u64 cfs_period_end_ns;
	u64 cfs_last_sum_ns;
	u64 cfs_last_ts_ns;
	u64 cfs_throttled_time_ns;
	u64 cfs_throttle_start_ns;
	u32 cfs_nr_periods;
	u32 cfs_nr_throttled;
	bool cfs_active;
	bool cfs_throttled;
	bool cfs_sample_valid;
};

struct vns_pids_task {
	struct hlist_node node;
	struct task_struct *task;
	u64 cg_id;
};

static DEFINE_HASHTABLE(vns_cg_tbl, 8);
static DEFINE_SPINLOCK(vns_cg_lock);
static DEFINE_HASHTABLE(vns_pids_task_tbl, 8);
static DEFINE_SPINLOCK(vns_pids_task_lock);

static bool vns_cgroup_ready;
static bool vns_pids_emulated;
static bool vns_cfs_emulated;

static struct kernfs_node *(*vns_kn_create_real)(struct kernfs_node *parent,
						 const char *name,
						 umode_t mode, kuid_t uid,
						 kgid_t gid, loff_t size,
						 const struct kernfs_ops *ops,
						 void *priv, const void *ns,
						 struct lock_class_key *key);
static void (*vns_kn_remove_real)(struct kernfs_node *kn);
static void (*vns_signal_wake_up_state_real)(struct task_struct *t,
					     unsigned int state);
static struct sighand_struct *(*vns_lock_task_sighand_real)
					(struct task_struct *task,
					 unsigned long *flags);
static int (*vns_cg_can_fork_real)(struct task_struct *child,
				   struct kernel_clone_args *kargs);
static void (*vns_cg_cancel_fork_real)(struct task_struct *child,
				       struct kernel_clone_args *kargs);
static void (*vns_cg_release_real)(struct task_struct *task);
static int (*vns_cg_attach_task_real)(struct cgroup *dst_cgrp,
				      struct task_struct *leader,
				      bool threadgroup);
static int (*vns_cg_rmdir_real)(struct kernfs_node *kn);
static int (*vns_cg_controllers_show_real)(struct seq_file *seq, void *v);
static int (*vns_cg_subtree_control_show_real)(struct seq_file *seq,
						void *v);
static ssize_t (*vns_cg_subtree_control_write_real)(struct kernfs_open_file *of,
						    char *buf, size_t nbytes,
						    loff_t off);

/* Resolved at runtime because GKI trims these from the exported symbol table. */
static unsigned long (*vns_kallsyms_lookup_name_real)(const char *name);
static struct mutex *vns_cgroup_mutex;
static struct cgroup_root *vns_cgrp_dfl_root;
static struct cgroup *(*vns_cgroup_get_from_id_real)(u64 id);
static struct cgroup *(*vns_cgroup_get_from_fd_real)(int fd);

static void vns_cgroup_lock(void)
{
	mutex_lock(vns_cgroup_mutex);
}

static void vns_cgroup_unlock(void)
{
	mutex_unlock(vns_cgroup_mutex);
}

/* ---------------------------------------------------------------------- */
/* Per-cgroup state helpers                                               */
/* ---------------------------------------------------------------------- */

static void vns_cg_state_init(struct vns_cg_state *st, struct cgroup *cgrp)
{
	memset(st, 0, sizeof(*st));
	st->cgrp = cgrp;
	st->cgrp_kn = cgrp->kn;
	st->cg_id = cgrp->kn ? cgrp->kn->id : 0;
	st->pids_limit = VNS_PIDS_MAX;
	st->cfs_quota_ns = VNS_CFS_NO_QUOTA;
	st->cfs_period_ns = VNS_CFS_DEF_PERIOD_NS;
}

static struct vns_cg_state *vns_cg_state_find_locked(struct cgroup *cgrp)
{
	struct vns_cg_state *st;

	hash_for_each_possible(vns_cg_tbl, st, node, (unsigned long)cgrp) {
		if (st->cgrp == cgrp && st->cgrp_kn == cgrp->kn)
			return st;
	}
	return NULL;
}

/*
 * Callers must hold cgroup_mutex so states cannot be added or removed
 * concurrently with this call (creation/removal also runs under
 * cgroup_mutex).
 */
static struct vns_cg_state *vns_cg_state_get_locked(struct cgroup *cgrp,
						    gfp_t gfp)
{
	struct vns_cg_state *st, *nst;
	unsigned long flags;

	spin_lock_irqsave(&vns_cg_lock, flags);
	st = vns_cg_state_find_locked(cgrp);
	spin_unlock_irqrestore(&vns_cg_lock, flags);
	if (st)
		return st;

	nst = kzalloc(sizeof(*nst), gfp);
	if (!nst)
		return NULL;
	vns_cg_state_init(nst, cgrp);

	spin_lock_irqsave(&vns_cg_lock, flags);
	st = vns_cg_state_find_locked(cgrp);
	if (st) {
		spin_unlock_irqrestore(&vns_cg_lock, flags);
		kfree(nst);
		return st;
	}
	hash_add(vns_cg_tbl, &nst->node, (unsigned long)cgrp);
	spin_unlock_irqrestore(&vns_cg_lock, flags);
	return nst;
}

/* ---------------------------------------------------------------------- */
/* kernfs ops for our emulated control files                              */
/* ---------------------------------------------------------------------- */

static int vns_cg_open(struct kernfs_open_file *of)
{
	if (!try_module_get(THIS_MODULE))
		return -ENODEV;
	of->priv = (void *)1UL;
	return 0;
}

static void vns_cg_release(struct kernfs_open_file *of)
{
	if (of->priv) {
		of->priv = NULL;
		module_put(THIS_MODULE);
	}
}

static ssize_t vns_cg_cpu_max_apply(struct cgroup *cgrp, const char *buf,
				    size_t bytes);
static ssize_t vns_cg_write(struct kernfs_open_file *of, char *buf,
			    size_t bytes, loff_t off);

static int vns_cg_seq_show(struct seq_file *sf, void *v)
{
	struct kernfs_open_file *of = sf->private;
	struct cftype *cft;
	struct cgroup *cgrp;
	unsigned long flags;
	struct vns_cg_state *st;
	u64 quota = VNS_CFS_NO_QUOTA, period = VNS_CFS_DEF_PERIOD_NS;
	s64 val = 0;
	bool have;

	if (!of || !of->kn || !of->kn->parent)
		return -ENODEV;
	cft = of->kn->priv;
	cgrp = of->kn->parent->priv;
	if (!cft || !cgrp)
		return -ENODEV;

	switch (cft->private) {
	case VNS_CG_FILE_PIDS_MAX:
	case VNS_CG_FILE_PIDS_CURRENT:
	case VNS_CG_FILE_PIDS_PEAK:
	case VNS_CG_FILE_PIDS_EVENTS:
		spin_lock_irqsave(&vns_cg_lock, flags);
		st = vns_cg_state_find_locked(cgrp);
		if (st) {
			switch (cft->private) {
			case VNS_CG_FILE_PIDS_MAX:
				val = st->pids_limit;
				break;
			case VNS_CG_FILE_PIDS_CURRENT:
				val = st->pids_counter;
				break;
			case VNS_CG_FILE_PIDS_PEAK:
				val = st->pids_watermark;
				break;
			case VNS_CG_FILE_PIDS_EVENTS:
				val = st->pids_events_limit;
				break;
			}
		} else if (cft->private == VNS_CG_FILE_PIDS_MAX) {
			val = VNS_PIDS_MAX;
		}
		spin_unlock_irqrestore(&vns_cg_lock, flags);

		if (cft->private == VNS_CG_FILE_PIDS_MAX) {
			if (val >= VNS_PIDS_MAX)
				seq_printf(sf, "%s\n", VNS_PIDS_MAX_STR);
			else
				seq_printf(sf, "%lld\n", val);
		} else if (cft->private == VNS_CG_FILE_PIDS_EVENTS) {
			seq_printf(sf, "max %lld\n", val);
		} else {
			seq_printf(sf, "%lld\n", val);
		}
		return 0;

	case VNS_CG_FILE_CPU_MAX:
		spin_lock_irqsave(&vns_cg_lock, flags);
		st = vns_cg_state_find_locked(cgrp);
		have = st != NULL;
		if (st) {
			quota = st->cfs_quota_ns;
			period = st->cfs_period_ns;
		}
		spin_unlock_irqrestore(&vns_cg_lock, flags);
		if (!have)
			return -ENODEV;
		if (quota == VNS_CFS_NO_QUOTA)
			seq_puts(sf, "max ");
		else
			seq_printf(sf, "%llu ",
				   (unsigned long long)(quota / NSEC_PER_USEC));
		seq_printf(sf, "%llu\n",
			   (unsigned long long)(period / NSEC_PER_USEC));
		return 0;
	default:
		return -EINVAL;
	}
}

static ssize_t vns_cg_write(struct kernfs_open_file *of, char *buf,
			    size_t bytes, loff_t off)
{
	struct cftype *cft;
	struct cgroup *cgrp;
	unsigned long flags;
	struct vns_cg_state *st;
	char *s;
	s64 limit;
	int err;

	if (!of || !of->kn || !of->kn->parent)
		return -ENODEV;
	cft = of->kn->priv;
	cgrp = of->kn->parent->priv;
	if (!cft || !cgrp)
		return -ENODEV;

	s = strstrip(buf);

	switch (cft->private) {
	case VNS_CG_FILE_PIDS_MAX:
		if (!strcmp(s, VNS_PIDS_MAX_STR)) {
			limit = VNS_PIDS_MAX;
		} else {
			err = kstrtoll(s, 0, &limit);
			if (err)
				return err;
			if (limit < 0 || limit >= VNS_PIDS_MAX)
				return -EINVAL;
		}
		spin_lock_irqsave(&vns_cg_lock, flags);
		st = vns_cg_state_find_locked(cgrp);
		if (st)
			st->pids_limit = limit;
		spin_unlock_irqrestore(&vns_cg_lock, flags);
		return st ? (ssize_t)bytes : -ENOENT;

	case VNS_CG_FILE_CPU_MAX:
		return vns_cg_cpu_max_apply(cgrp, s, bytes);

	default:
		return -EINVAL;
	}
}

static struct kernfs_ops vns_cg_kf_ops = {
	.atomic_write_len = PAGE_SIZE,
	.open = vns_cg_open,
	.release = vns_cg_release,
	.write = vns_cg_write,
	.seq_show = vns_cg_seq_show,
};

static struct cftype vns_cg_cfts[VNS_CG_FILE_COUNT] = {
	[VNS_CG_FILE_PIDS_MAX] = {
		.name = "pids.max",
		.private = VNS_CG_FILE_PIDS_MAX,
		.kf_ops = &vns_cg_kf_ops,
		.seq_show = vns_cg_seq_show,
		.write = vns_cg_write,
	},
	[VNS_CG_FILE_PIDS_CURRENT] = {
		.name = "pids.current",
		.private = VNS_CG_FILE_PIDS_CURRENT,
		.kf_ops = &vns_cg_kf_ops,
		.seq_show = vns_cg_seq_show,
		.write = vns_cg_write,
	},
	[VNS_CG_FILE_PIDS_PEAK] = {
		.name = "pids.peak",
		.private = VNS_CG_FILE_PIDS_PEAK,
		.kf_ops = &vns_cg_kf_ops,
		.seq_show = vns_cg_seq_show,
		.write = vns_cg_write,
	},
	[VNS_CG_FILE_PIDS_EVENTS] = {
		.name = "pids.events",
		.private = VNS_CG_FILE_PIDS_EVENTS,
		.kf_ops = &vns_cg_kf_ops,
		.seq_show = vns_cg_seq_show,
		.write = vns_cg_write,
	},
	[VNS_CG_FILE_CPU_MAX] = {
		.name = "cpu.max",
		.private = VNS_CG_FILE_CPU_MAX,
		.kf_ops = &vns_cg_kf_ops,
		.seq_show = vns_cg_seq_show,
		.write = vns_cg_write,
	},
};

static bool vns_cg_file_emulated(unsigned int id)
{
	if (id == VNS_CG_FILE_CPU_MAX)
		return vns_cfs_emulated;
	return vns_pids_emulated;
}

/* ---------------------------------------------------------------------- */
/* CFS bandwidth emulation                                                */
/* ---------------------------------------------------------------------- */

static unsigned long __nocfi vns_kallsyms_lookup(const char *name)
{
	if (!vns_kallsyms_lookup_name_real)
		return 0;
	return vns_kallsyms_lookup_name_real(name);
}

static struct cgroup *__nocfi vns_cgroup_get_id(u64 id)
{
	struct cgroup *cgrp;

	if (!id || !vns_cgroup_get_from_id_real)
		return NULL;
	cgrp = vns_cgroup_get_from_id_real(id);
	if (IS_ERR_OR_NULL(cgrp))
		return NULL;
	return cgrp;
}

static unsigned int vns_cg_nr_online_cpus(void)
{
	return nr_cpu_ids ? nr_cpu_ids : 1;
}

static u64 vns_cgrp_cputime_sum(struct cgroup *cgrp)
{
	struct cgroup_subsys_state *css;
	u64 total = 0;

	css_for_each_descendant_pre(css, &cgrp->self) {
		struct css_task_iter it;
		struct task_struct *task;

		if (!(css->flags & CSS_ONLINE))
			continue;
		css_task_iter_start(css, 0, &it);
		while ((task = css_task_iter_next(&it))) {
			u64 ut = 0, st = 0;

			if (task->flags & PF_KTHREAD)
				continue;
			task_cputime_adjusted(task, &ut, &st);
			total += ut + st;
		}
		css_task_iter_end(&it);
	}
	return total;
}

/*
 * Park or release every userspace task in @cgrp's subtree using the cgroup
 * freezer's JOBCTL_TRAP_FREEZE trap.  We deliberately do NOT touch
 * CGRP_FREEZE / cgrp->freezer.freeze, so cgroup.freeze and cgroup.events do
 * not report a throttle as a user-requested freeze; the kernel's own
 * cgroup_enter_frozen()/cgroup_leave_frozen() accounting still balances
 * around the trap.  If a real CGRP_FREEZE is active on a cgroup we leave it
 * alone when thawing.
 */
static void __nocfi vns_cgrp_throttle(struct cgroup *cgrp, bool freeze)
{
	struct cgroup_subsys_state *css;

	css_for_each_descendant_pre(css, &cgrp->self) {
		struct cgroup *dsct = css->cgroup;
		struct css_task_iter it;
		struct task_struct *task;

		if (!(css->flags & CSS_ONLINE))
			continue;
		if (!freeze && test_bit(CGRP_FREEZE, &dsct->flags))
			continue;

		css_task_iter_start(css, 0, &it);
		while ((task = css_task_iter_next(&it))) {
			struct sighand_struct *sighand;
			unsigned long flags;

			if (task->flags & PF_KTHREAD)
				continue;
			if (!vns_lock_task_sighand_real)
				continue;
			sighand = vns_lock_task_sighand_real(task, &flags);
			if (!sighand)
				continue;

			if (freeze) {
				task->jobctl |= JOBCTL_TRAP_FREEZE;
				vns_signal_wake_up_state_real(task, 0);
			} else {
				task->jobctl &= ~JOBCTL_TRAP_FREEZE;
				wake_up_process(task);
			}
			spin_unlock_irqrestore(&sighand->siglock, flags);
		}
		css_task_iter_end(&it);
	}
}

static void vns_cfs_work_fn(struct work_struct *work);

static DECLARE_DELAYED_WORK(vns_cfs_work, vns_cfs_work_fn);

struct vns_cfs_snap {
	u64 quota;
	u64 period;
	u64 runtime;
	u64 period_end;
	u64 last_sum;
	u64 last_ts;
	u64 throttled_time;
	u64 throttle_start;
	u32 nr_periods;
	u32 nr_throttled;
	bool active;
	bool throttled;
	bool sample_valid;
};

static void vns_cfs_step(struct vns_cg_state *st, struct cgroup *cgrp, u64 now)
{
	struct vns_cfs_snap s;
	unsigned long flags;
	u64 sum, delta, elapsed, max_delta;
	bool action = false, freeze = false;

	spin_lock_irqsave(&vns_cg_lock, flags);
	if (!st->cfs_active || st->cfs_quota_ns == VNS_CFS_NO_QUOTA) {
		spin_unlock_irqrestore(&vns_cg_lock, flags);
		return;
	}
	s.quota = st->cfs_quota_ns;
	s.period = st->cfs_period_ns;
	s.runtime = st->cfs_runtime_ns;
	s.period_end = st->cfs_period_end_ns;
	s.last_sum = st->cfs_last_sum_ns;
	s.last_ts = st->cfs_last_ts_ns;
	s.throttled_time = st->cfs_throttled_time_ns;
	s.throttle_start = st->cfs_throttle_start_ns;
	s.nr_periods = st->cfs_nr_periods;
	s.nr_throttled = st->cfs_nr_throttled;
	s.active = st->cfs_active;
	s.throttled = st->cfs_throttled;
	s.sample_valid = st->cfs_sample_valid;
	spin_unlock_irqrestore(&vns_cg_lock, flags);

	sum = vns_cgrp_cputime_sum(cgrp);

	if (!s.sample_valid) {
		s.last_sum = sum;
		s.last_ts = now;
		s.sample_valid = true;
	} else {
		delta = sum > s.last_sum ? sum - s.last_sum : 0;
		elapsed = now > s.last_ts ? now - s.last_ts : 0;
		max_delta = elapsed * vns_cg_nr_online_cpus();
		if (max_delta && delta > max_delta)
			delta = max_delta;
		s.last_sum = sum;
		s.last_ts = now;
		if (delta >= s.runtime)
			s.runtime = 0;
		else
			s.runtime -= delta;
	}

	if (now >= s.period_end) {
		s.nr_periods++;
		if (s.throttled) {
			s.throttled_time += now - s.throttle_start;
			action = true;
			freeze = false;
			s.throttled = false;
		}
		s.runtime = s.quota;
		s.period_end = now + s.period;
		s.last_sum = sum;
		s.last_ts = now;
		s.sample_valid = true;
	} else if (!s.throttled && s.runtime == 0) {
		s.nr_throttled++;
		s.throttle_start = now;
		s.throttled = true;
		action = true;
		freeze = true;
	} else if (s.throttled) {
		/* Catch tasks created or migrated in while throttled. */
		action = true;
		freeze = true;
	}

	spin_lock_irqsave(&vns_cg_lock, flags);
	st->cfs_runtime_ns = s.runtime;
	st->cfs_period_end_ns = s.period_end;
	st->cfs_last_sum_ns = s.last_sum;
	st->cfs_last_ts_ns = s.last_ts;
	st->cfs_throttled_time_ns = s.throttled_time;
	st->cfs_throttle_start_ns = s.throttle_start;
	st->cfs_nr_periods = s.nr_periods;
	st->cfs_nr_throttled = s.nr_throttled;
	st->cfs_throttled = s.throttled;
	st->cfs_sample_valid = s.sample_valid;
	spin_unlock_irqrestore(&vns_cg_lock, flags);

	if (action)
		vns_cgrp_throttle(cgrp, freeze);
}

static void vns_cfs_work_fn(struct work_struct *work)
{
	struct vns_cg_state *st;
	struct cgroup *cgrp;
	unsigned long flags;
	u64 now;
	int bkt;
	bool any_active = false;

	now = ktime_get_ns();
	vns_cgroup_lock();
	hash_for_each(vns_cg_tbl, bkt, st, node) {
		bool active;

		spin_lock_irqsave(&vns_cg_lock, flags);
		active = st->cfs_active;
		spin_unlock_irqrestore(&vns_cg_lock, flags);
		if (active)
			any_active = true;
	}

	if (any_active) {
		hash_for_each(vns_cg_tbl, bkt, st, node) {
			bool active;

			spin_lock_irqsave(&vns_cg_lock, flags);
			active = st->cfs_active;
			spin_unlock_irqrestore(&vns_cg_lock, flags);
			if (!active)
				continue;
			cgrp = vns_cgroup_get_id(st->cg_id);
			if (!cgrp)
				continue;
			vns_cfs_step(st, cgrp, now);
			cgroup_put(cgrp);
		}
	}
	vns_cgroup_unlock();

	if (any_active)
		schedule_delayed_work(&vns_cfs_work,
				      msecs_to_jiffies(VNS_CFS_TICK_MS));
}

static ssize_t vns_cg_cpu_max_apply(struct cgroup *cgrp, const char *buf,
				    size_t bytes)
{
	unsigned long flags;
	struct vns_cg_state *st;
	char tok[24];
	unsigned long long period_us = 0, quota_us = 0;
	int n;
	u64 quota_ns, period_ns;
	bool was_throttled = false, active;

	n = sscanf(buf, "%23s %llu", tok, &period_us);
	if (n < 1)
		return -EINVAL;

	if (!strcmp(tok, "max")) {
		quota_ns = VNS_CFS_NO_QUOTA;
	} else {
		if (kstrtoull(tok, 0, &quota_us))
			return -EINVAL;
		if (quota_us > (unsigned long long)(VNS_CFS_MAX_QUOTA_NS /
						    NSEC_PER_USEC))
			return -EINVAL;
		quota_ns = (u64)quota_us * NSEC_PER_USEC;
	}
	if (quota_ns != VNS_CFS_NO_QUOTA &&
	    (quota_ns < VNS_CFS_MIN_QUOTA_NS || quota_ns > VNS_CFS_MAX_QUOTA_NS))
		return -EINVAL;

	vns_cgroup_lock();
	spin_lock_irqsave(&vns_cg_lock, flags);
	st = vns_cg_state_find_locked(cgrp);
	if (!st) {
		spin_unlock_irqrestore(&vns_cg_lock, flags);
		vns_cgroup_unlock();
		return -ENOENT;
	}
	if (n == 2) {
		if (period_us > (unsigned long long)(VNS_CFS_MAX_PERIOD_NS /
						     NSEC_PER_USEC)) {
			spin_unlock_irqrestore(&vns_cg_lock, flags);
			vns_cgroup_unlock();
			return -EINVAL;
		}
		period_ns = (u64)period_us * NSEC_PER_USEC;
	} else {
		period_ns = st->cfs_period_ns;
	}
	if (period_ns < VNS_CFS_MIN_PERIOD_NS ||
	    period_ns > VNS_CFS_MAX_PERIOD_NS) {
		spin_unlock_irqrestore(&vns_cg_lock, flags);
		vns_cgroup_unlock();
		return -EINVAL;
	}

	was_throttled = st->cfs_throttled;
	active = quota_ns != VNS_CFS_NO_QUOTA;
	st->cfs_quota_ns = quota_ns;
	st->cfs_period_ns = period_ns;
	st->cfs_active = active;
	st->cfs_runtime_ns = active ? quota_ns : 0;
	st->cfs_period_end_ns = ktime_get_ns() + period_ns;
	st->cfs_throttled = false;
	st->cfs_sample_valid = false;
	st->cfs_last_sum_ns = 0;
	st->cfs_last_ts_ns = 0;
	st->cfs_throttle_start_ns = 0;
	spin_unlock_irqrestore(&vns_cg_lock, flags);

	if (was_throttled)
		vns_cgrp_throttle(cgrp, false);
	vns_cgroup_unlock();

	if (active)
		mod_delayed_work(system_wq, &vns_cfs_work,
				 msecs_to_jiffies(VNS_CFS_TICK_MS));

	return (ssize_t)bytes;
}

/* ---------------------------------------------------------------------- */
/* pids controller accounting                                             */
/* ---------------------------------------------------------------------- */

static void vns_pids_uncharge_one(struct cgroup *cgrp)
{
	struct vns_cg_state *st;
	unsigned long flags;

	spin_lock_irqsave(&vns_cg_lock, flags);
	st = vns_cg_state_find_locked(cgrp);
	if (st && st->pids_counter > 0)
		st->pids_counter--;
	spin_unlock_irqrestore(&vns_cg_lock, flags);
}

static void vns_pids_uncharge_chain(struct cgroup *cgrp)
{
	struct cgroup *c;

	for (c = cgrp; c && cgroup_parent(c); c = cgroup_parent(c))
		vns_pids_uncharge_one(c);
}

static void vns_pids_charge_chain(struct cgroup *cgrp)
{
	struct cgroup *c;
	unsigned long flags;

	for (c = cgrp; c && cgroup_parent(c); c = cgroup_parent(c)) {
		struct vns_cg_state *st;

		spin_lock_irqsave(&vns_cg_lock, flags);
		st = vns_cg_state_find_locked(c);
		if (st) {
			st->pids_counter++;
			if (st->pids_counter > st->pids_watermark)
				st->pids_watermark = st->pids_counter;
		}
		spin_unlock_irqrestore(&vns_cg_lock, flags);
	}
}

static int vns_pids_try_charge(struct cgroup *cgrp)
{
	struct cgroup *c, *p;
	unsigned long flags;

	for (c = cgrp; c && cgroup_parent(c); c = cgroup_parent(c)) {
		struct vns_cg_state *st;
		int failed = 0;

		spin_lock_irqsave(&vns_cg_lock, flags);
		st = vns_cg_state_find_locked(c);
		if (st) {
			st->pids_counter++;
			if (st->pids_counter > st->pids_limit) {
				st->pids_counter--;
				failed = 1;
			} else if (st->pids_counter > st->pids_watermark) {
				st->pids_watermark = st->pids_counter;
			}
		}
		spin_unlock_irqrestore(&vns_cg_lock, flags);

		if (failed) {
			/* Revert charges already applied to descendants. */
			for (p = cgrp; p && p != c; p = cgroup_parent(p))
				vns_pids_uncharge_one(p);

			spin_lock_irqsave(&vns_cg_lock, flags);
			st = vns_cg_state_find_locked(cgrp);
			if (st)
				st->pids_events_limit++;
			spin_unlock_irqrestore(&vns_cg_lock, flags);
			return -EAGAIN;
		}
	}
	return 0;
}

static void vns_pids_task_bind_id(struct task_struct *task, u64 cg_id,
				  gfp_t gfp)
{
	struct vns_pids_task *pt = NULL, *npt;
	unsigned long flags;

	npt = kmalloc(sizeof(*npt), gfp);
	spin_lock_irqsave(&vns_pids_task_lock, flags);
	hash_for_each_possible(vns_pids_task_tbl, pt, node,
			       (unsigned long)task) {
		if (pt->task == task)
			break;
	}
	if (pt) {
		pt->cg_id = cg_id;
		spin_unlock_irqrestore(&vns_pids_task_lock, flags);
		kfree(npt);
		return;
	}
	if (!npt) {
		spin_unlock_irqrestore(&vns_pids_task_lock, flags);
		return;
	}
	npt->task = task;
	npt->cg_id = cg_id;
	hash_add(vns_pids_task_tbl, &npt->node, (unsigned long)task);
	spin_unlock_irqrestore(&vns_pids_task_lock, flags);
}

static u64 vns_pids_task_unbind(struct task_struct *task)
{
	struct vns_pids_task *pt = NULL, *found = NULL;
	unsigned long flags;
	u64 id = 0;

	spin_lock_irqsave(&vns_pids_task_lock, flags);
	hash_for_each_possible(vns_pids_task_tbl, pt, node,
			       (unsigned long)task) {
		if (pt->task == task) {
			found = pt;
			id = pt->cg_id;
			hash_del(&pt->node);
			break;
		}
	}
	spin_unlock_irqrestore(&vns_pids_task_lock, flags);
	if (found)
		kfree(found);
	return id;
}

static void vns_pids_uncharge_id(u64 id)
{
	struct cgroup *cgrp;

	if (!id)
		return;
	cgrp = vns_cgroup_get_id(id);
	if (!cgrp)
		return;
	vns_pids_uncharge_chain(cgrp);
	cgroup_put(cgrp);
}

/* ---------------------------------------------------------------------- */
/* Hook replacements                                                      */
/* ---------------------------------------------------------------------- */

static bool vns_cg_is_dfl_root_child(struct kernfs_node *parent)
{
	struct kernfs_node *root_kn = READ_ONCE(vns_cgrp_dfl_root->cgrp.kn);
	struct kernfs_node *cur = parent;
	int depth;

	if (!root_kn || !parent || parent == root_kn)
		return false;

	for (depth = 0; cur && depth < 64; depth++) {
		if (cur == root_kn)
			return true;
		cur = READ_ONCE(cur->parent);
	}
	return false;
}

/* Must be called with cgroup_mutex held (cgroup_add_file context). */
static void __nocfi vns_cg_ensure_files(struct cgroup *cgrp,
					struct kernfs_node *parent_kn)
{
	struct vns_cg_state *st;
	unsigned long flags;
	unsigned int id;

	if (!cgrp || !parent_kn || cgrp->kn != parent_kn)
		return;
	if (cgrp->root != vns_cgrp_dfl_root)
		return;
	if (!cgroup_parent(cgrp))
		return;	/* root cgroup has no pids.max/cpu.max */

	st = vns_cg_state_get_locked(cgrp, GFP_KERNEL);
	if (!st)
		return;

	spin_lock_irqsave(&vns_cg_lock, flags);
	if (st->files_done) {
		spin_unlock_irqrestore(&vns_cg_lock, flags);
		return;
	}
	st->files_done = true;
	spin_unlock_irqrestore(&vns_cg_lock, flags);

	for (id = 0; id < VNS_CG_FILE_COUNT; id++) {
		struct kernfs_node *kn;

		if (!vns_cg_file_emulated(id))
			continue;
		kn = vns_kn_create_real(parent_kn, vns_cg_cfts[id].name,
					0644, GLOBAL_ROOT_UID, GLOBAL_ROOT_GID,
					0, &vns_cg_kf_ops,
					&vns_cg_cfts[id], NULL, NULL);
		if (IS_ERR(kn)) {
			LKM4CTR_WARN(VNS_CG_TAG,
				     "failed to create %s: %ld",
				     vns_cg_cfts[id].name, PTR_ERR(kn));
			continue;
		}
		spin_lock_irqsave(&vns_cg_lock, flags);
		st->files[id] = kn;
		spin_unlock_irqrestore(&vns_cg_lock, flags);
	}
}

static struct kernfs_node *__nocfi
vns_kn_create_hookfn(struct kernfs_node *parent, const char *name,
		     umode_t mode, kuid_t uid, kgid_t gid, loff_t size,
		     const struct kernfs_ops *ops, void *priv, const void *ns,
		     struct lock_class_key *key)
{
	struct kernfs_node *kn;
	struct cgroup *cgrp;

	kn = vns_kn_create_real(parent, name, mode, uid, gid, size, ops, priv,
				ns, key);
	if (IS_ERR(kn) || !parent)
		return kn;

	if (!vns_cg_is_dfl_root_child(parent))
		return kn;
	cgrp = READ_ONCE(parent->priv);
	if (!cgrp)
		return kn;
	vns_cg_ensure_files(cgrp, parent);
	return kn;
}

static int __nocfi vns_cg_controllers_show_hookfn(struct seq_file *seq,
						  void *v)
{
	int ret;
	struct kernfs_open_file *of;
	struct cgroup *cgrp;

	ret = vns_cg_controllers_show_real(seq, v);
	if (ret || !vns_pids_emulated)
		return ret;
	if (!seq->private)
		return 0;
	of = seq->private;
	if (!of->kn || !of->kn->parent)
		return 0;
	cgrp = of->kn->parent->priv;
	if (!cgrp || cgrp->root != vns_cgrp_dfl_root)
		return 0;
	if (seq->count && seq->buf[seq->count - 1] == '\n')
		seq->count--;
	if (seq->count)
		seq_puts(seq, " ");
	seq_puts(seq, "pids");
	seq_putc(seq, '\n');
	return 0;
}

static int __nocfi vns_cg_subtree_control_show_hookfn(struct seq_file *seq,
						      void *v)
{
	int ret;
	bool enabled = false;
	struct kernfs_open_file *of;
	struct cgroup *cgrp;
	unsigned long flags;
	struct vns_cg_state *st;

	ret = vns_cg_subtree_control_show_real(seq, v);
	if (ret || !vns_pids_emulated)
		return ret;
	if (!seq->private)
		return 0;
	of = seq->private;
	if (!of->kn || !of->kn->parent)
		return 0;
	cgrp = of->kn->parent->priv;
	if (!cgrp || cgrp->root != vns_cgrp_dfl_root)
		return 0;

	spin_lock_irqsave(&vns_cg_lock, flags);
	st = vns_cg_state_find_locked(cgrp);
	if (st)
		enabled = st->pids_subtree_control;
	spin_unlock_irqrestore(&vns_cg_lock, flags);

	if (enabled) {
		if (seq->count && seq->buf[seq->count - 1] == '\n')
			seq->count--;
		if (seq->count)
			seq_puts(seq, " ");
		seq_puts(seq, "pids");
		seq_putc(seq, '\n');
	}
	return 0;
}

static ssize_t __nocfi
vns_cg_subtree_control_write_hookfn(struct kernfs_open_file *of, char *buf,
				     size_t nbytes, loff_t off)
{
	char *work, *out, *tok, *save;
	struct cgroup *cgrp;
	ssize_t ret;
	size_t olen = 0;
	bool saw_pids = false, pids_enable = false;

	if (!vns_pids_emulated)
		return vns_cg_subtree_control_write_real(of, buf, nbytes, off);

	if (!of || !of->kn || !of->kn->parent)
		return -ENODEV;
	cgrp = of->kn->parent->priv;
	if (!cgrp)
		return -ENODEV;

	work = kstrdup(buf, GFP_KERNEL);
	out = kzalloc(nbytes + 1, GFP_KERNEL);
	if (!work || !out) {
		kfree(work);
		kfree(out);
		return -ENOMEM;
	}
	save = strstrip(work);
	while ((tok = strsep(&save, " "))) {
		size_t tlen;

		if (!*tok)
			continue;
		if (!strcmp(tok, "+pids")) {
			saw_pids = true;
			pids_enable = true;
			continue;
		}
		if (!strcmp(tok, "-pids")) {
			saw_pids = true;
			pids_enable = false;
			continue;
		}
		tlen = strlen(tok);
		if (olen + (olen ? 1 : 0) + tlen > nbytes) {
			kfree(work);
			kfree(out);
			return -EINVAL;
		}
		if (olen)
			out[olen++] = ' ';
		memcpy(out + olen, tok, tlen);
		olen += tlen;
	}
	out[olen] = '\0';

	if (!saw_pids) {
		ret = vns_cg_subtree_control_write_real(of, buf, nbytes, off);
	} else if (olen > 0) {
		ret = vns_cg_subtree_control_write_real(of, out, olen, off);
		if (ret == (ssize_t)olen)
			ret = (ssize_t)nbytes;
	} else {
		ret = (ssize_t)nbytes;
	}

	if (ret >= 0 && saw_pids) {
		struct vns_cg_state *st;
		unsigned long flags;

		vns_cgroup_lock();
		st = vns_cg_state_get_locked(cgrp, GFP_KERNEL);
		if (st) {
			spin_lock_irqsave(&vns_cg_lock, flags);
			st->pids_subtree_control = pids_enable;
			spin_unlock_irqrestore(&vns_cg_lock, flags);
		}
		vns_cgroup_unlock();
	}
	kfree(work);
	kfree(out);
	return ret;
}

static int __nocfi vns_cg_can_fork_hookfn(struct task_struct *child,
					  struct kernel_clone_args *kargs)
{
	struct cgroup *target = NULL;
	struct cgroup *actual = NULL;
	bool target_ref = false;
	int ret;

	if (!vns_pids_emulated)
		return vns_cg_can_fork_real(child, kargs);

	if ((kargs->flags & CLONE_INTO_CGROUP) && vns_cgroup_get_from_fd_real) {
		struct cgroup *c = vns_cgroup_get_from_fd_real(kargs->cgroup);

		if (!IS_ERR_OR_NULL(c)) {
			target = c;
			target_ref = true;
		}
	} else {
		rcu_read_lock();
		target = task_dfl_cgroup(current);
		rcu_read_unlock();
	}

	if (target) {
		ret = vns_pids_try_charge(target);
		if (ret) {
			if (target_ref)
				cgroup_put(target);
			return ret;
		}
	}

	ret = vns_cg_can_fork_real(child, kargs);
	if (ret) {
		if (target)
			vns_pids_uncharge_chain(target);
		if (target_ref)
			cgroup_put(target);
		return ret;
	}

	if (kargs->cgrp)
		actual = kargs->cgrp;
	else if (kargs->cset)
		actual = kargs->cset->dfl_cgrp;
	else
		actual = target;

	if (actual && cgroup_parent(actual)) {
		if (target && target != actual) {
			vns_pids_uncharge_chain(target);
			vns_pids_charge_chain(actual);
		} else if (!target) {
			vns_pids_charge_chain(actual);
		}
		vns_pids_task_bind_id(child, cgroup_id(actual), GFP_ATOMIC);
	} else if (target && cgroup_parent(target)) {
		/* Rare race: target resolved to the root cgroup; undo charge. */
		vns_pids_uncharge_chain(target);
	}
	if (target_ref)
		cgroup_put(target);
	return 0;
}

static void __nocfi vns_cg_cancel_fork_hookfn(struct task_struct *child,
					      struct kernel_clone_args *kargs)
{
	if (vns_pids_emulated)
		vns_pids_uncharge_id(vns_pids_task_unbind(child));
	vns_cg_cancel_fork_real(child, kargs);
}

static void __nocfi vns_cg_release_hookfn(struct task_struct *task)
{
	if (vns_pids_emulated)
		vns_pids_uncharge_id(vns_pids_task_unbind(task));
	vns_cg_release_real(task);
}

static int __nocfi vns_cg_attach_task_hookfn(struct cgroup *dst_cgrp,
					     struct task_struct *leader,
					     bool threadgroup)
{
	struct vns_cg_old {
		struct task_struct *task;
		u64 old_id;
	} *ents = NULL;
	struct task_struct *task;
	int n = 0, i = 0, ret;
	u64 new_id;

	if (!vns_pids_emulated)
		return vns_cg_attach_task_real(dst_cgrp, leader, threadgroup);

	rcu_read_lock();
	task = leader;
	do {
		n++;
	} while (threadgroup && (task = next_thread(task)) != leader);
	rcu_read_unlock();

	if (n <= 0)
		return vns_cg_attach_task_real(dst_cgrp, leader, threadgroup);
	ents = kcalloc(n, sizeof(*ents), GFP_KERNEL);
	if (!ents)
		return vns_cg_attach_task_real(dst_cgrp, leader, threadgroup);

	rcu_read_lock();
	task = leader;
	do {
		struct vns_pids_task *pt = NULL;
		unsigned long flags;

		if (i < n) {
			ents[i].task = task;
			ents[i].old_id = 0;
			spin_lock_irqsave(&vns_pids_task_lock, flags);
			hash_for_each_possible(vns_pids_task_tbl, pt, node,
					       (unsigned long)task) {
				if (pt->task == task) {
					ents[i].old_id = pt->cg_id;
					break;
				}
			}
			spin_unlock_irqrestore(&vns_pids_task_lock, flags);
			i++;
		}
	} while (threadgroup && (task = next_thread(task)) != leader);
	rcu_read_unlock();

	ret = vns_cg_attach_task_real(dst_cgrp, leader, threadgroup);
	if (ret) {
		kfree(ents);
		return ret;
	}

	new_id = cgroup_id(dst_cgrp);
	for (i = 0; i < n; i++) {
		if (ents[i].old_id) {
			struct cgroup *old = vns_cgroup_get_id(ents[i].old_id);

			if (old) {
				if (old != dst_cgrp) {
					vns_pids_uncharge_chain(old);
					vns_pids_charge_chain(dst_cgrp);
				}
				cgroup_put(old);
			} else {
				vns_pids_charge_chain(dst_cgrp);
			}
		} else {
			vns_pids_charge_chain(dst_cgrp);
		}
		vns_pids_task_bind_id(ents[i].task, new_id, GFP_KERNEL);
	}
	kfree(ents);
	return 0;
}

static int __nocfi vns_cg_rmdir_hookfn(struct kernfs_node *kn)
{
	struct cgroup *cgrp = kn ? READ_ONCE(kn->priv) : NULL;
	int ret;

	ret = vns_cg_rmdir_real(kn);
	if (!ret && cgrp && (vns_pids_emulated || vns_cfs_emulated)) {
		struct vns_cg_state *st;
		struct hlist_node *hnode;
		struct vns_cg_state *freed = NULL;
		unsigned long flags;
		int bkt;

		vns_cgroup_lock();
		spin_lock_irqsave(&vns_cg_lock, flags);
		for (bkt = 0; bkt < HASH_SIZE(vns_cg_tbl); bkt++) {
			hlist_for_each_entry_safe(st, hnode, &vns_cg_tbl[bkt],
						   node) {
				if (st->cgrp == cgrp && !freed) {
					hash_del(&st->node);
					freed = st;
				}
			}
		}
		spin_unlock_irqrestore(&vns_cg_lock, flags);
		kfree(freed);
		vns_cgroup_unlock();
	}
	return ret;
}

static const char * const vns_kn_create_names[] = {
	"__kernfs_create_file", NULL,
};
static const char * const vns_cg_controllers_show_names[] = {
	"cgroup_controllers_show", NULL,
};
static const char * const vns_cg_subtree_control_show_names[] = {
	"cgroup_subtree_control_show", NULL,
};
static const char * const vns_cg_subtree_control_write_names[] = {
	"cgroup_subtree_control_write", NULL,
};
static const char * const vns_cg_can_fork_names[] = {
	"cgroup_can_fork", NULL,
};
static const char * const vns_cg_cancel_fork_names[] = {
	"cgroup_cancel_fork", NULL,
};
static const char * const vns_cg_release_names[] = {
	"cgroup_release", NULL,
};
static const char * const vns_cg_attach_task_names[] = {
	"cgroup_attach_task", NULL,
};
static const char * const vns_cg_rmdir_names[] = {
	"cgroup_rmdir", NULL,
};

static struct shadow_hook vns_kn_create_hook =
	SHADOW_HOOK(vns_kn_create_names, vns_kn_create_hookfn,
		    &vns_kn_create_real);
static struct shadow_hook vns_cg_controllers_show_hook =
	SHADOW_HOOK(vns_cg_controllers_show_names,
		    vns_cg_controllers_show_hookfn,
		    &vns_cg_controllers_show_real);
static struct shadow_hook vns_cg_subtree_control_show_hook =
	SHADOW_HOOK(vns_cg_subtree_control_show_names,
		    vns_cg_subtree_control_show_hookfn,
		    &vns_cg_subtree_control_show_real);
static struct shadow_hook vns_cg_subtree_control_write_hook =
	SHADOW_HOOK(vns_cg_subtree_control_write_names,
		    vns_cg_subtree_control_write_hookfn,
		    &vns_cg_subtree_control_write_real);
static struct shadow_hook vns_cg_can_fork_hook =
	SHADOW_HOOK(vns_cg_can_fork_names, vns_cg_can_fork_hookfn,
		    &vns_cg_can_fork_real);
static struct shadow_hook vns_cg_cancel_fork_hook =
	SHADOW_HOOK(vns_cg_cancel_fork_names, vns_cg_cancel_fork_hookfn,
		    &vns_cg_cancel_fork_real);
static struct shadow_hook vns_cg_release_hook =
	SHADOW_HOOK(vns_cg_release_names, vns_cg_release_hookfn,
		    &vns_cg_release_real);
static struct shadow_hook vns_cg_attach_task_hook =
	SHADOW_HOOK(vns_cg_attach_task_names, vns_cg_attach_task_hookfn,
		    &vns_cg_attach_task_real);
static struct shadow_hook vns_cg_rmdir_hook =
	SHADOW_HOOK(vns_cg_rmdir_names, vns_cg_rmdir_hookfn,
		    &vns_cg_rmdir_real);

static struct shadow_hook *vns_cgroup_hooks[] = {
	&vns_kn_create_hook,
	&vns_cg_controllers_show_hook,
	&vns_cg_subtree_control_show_hook,
	&vns_cg_subtree_control_write_hook,
	&vns_cg_can_fork_hook,
	&vns_cg_cancel_fork_hook,
	&vns_cg_release_hook,
	&vns_cg_attach_task_hook,
	&vns_cg_rmdir_hook,
	NULL,
};

/* ---------------------------------------------------------------------- */
/* Init / exit                                                            */
/* ---------------------------------------------------------------------- */

static bool vns_cgroup_hooks_all_installed(void)
{
	int i;

	for (i = 0; vns_cgroup_hooks[i]; i++) {
		if (!vns_cgroup_hooks[i]->installed)
			return false;
	}
	return true;
}

int vns_cgroup_init(void)
{
	char missing[128];
	int i, ret;

	if (vns_cgroup_ready)
		return 0;

	vns_pids_emulated = (shadow_hook_resolve("pids_max_write") == 0);
	vns_cfs_emulated = (shadow_hook_resolve("cpu_max_write") == 0);

	if (!vns_pids_emulated && !vns_cfs_emulated) {
		LKM4CTR_INFO(VNS_CG_TAG,
			     "native CONFIG_CGROUP_PIDS and CONFIG_CFS_BANDWIDTH present; no emulation needed");
		return 0;
	}

	LKM4CTR_INFO(VNS_CG_TAG,
		     "emulating cgroup controllers: pids=%s cfs_bandwidth=%s",
		     vns_pids_emulated ? "yes" : "native",
		     vns_cfs_emulated ? "yes" : "native");

	vns_kallsyms_lookup_name_real =
		(void *)shadow_hook_resolve("kallsyms_lookup_name");
	vns_cgroup_get_from_id_real =
		(void *)shadow_hook_resolve("cgroup_get_from_id");
	vns_cgroup_get_from_fd_real =
		(void *)shadow_hook_resolve("cgroup_get_from_fd");
	if (!vns_kallsyms_lookup_name_real || !vns_cgroup_get_from_id_real ||
	    !vns_cgroup_get_from_fd_real) {
		LKM4CTR_WARN(VNS_CG_TAG,
			     "runtime cgroup helpers unresolved (kallsyms=%px get_id=%px get_fd=%px); disabling cgroup emulation",
			     vns_kallsyms_lookup_name_real,
			     vns_cgroup_get_from_id_real,
			     vns_cgroup_get_from_fd_real);
		vns_pids_emulated = false;
		vns_cfs_emulated = false;
		return 0;
	}
	vns_cgroup_mutex = (struct mutex *)vns_kallsyms_lookup("cgroup_mutex");
	vns_cgrp_dfl_root = (struct cgroup_root *)
				vns_kallsyms_lookup("cgrp_dfl_root");
	if (!vns_cgroup_mutex || !vns_cgrp_dfl_root) {
		LKM4CTR_WARN(VNS_CG_TAG,
			     "kallsyms lookup failed for cgroup_mutex=%px cgrp_dfl_root=%px; disabling cgroup emulation",
			     vns_cgroup_mutex, vns_cgrp_dfl_root);
		vns_pids_emulated = false;
		vns_cfs_emulated = false;
		return 0;
	}

	vns_signal_wake_up_state_real =
		(void *)shadow_hook_resolve("signal_wake_up_state");
	vns_lock_task_sighand_real =
		(void *)shadow_hook_resolve("__lock_task_sighand");
	vns_kn_remove_real = (void *)shadow_hook_resolve("kernfs_remove");

	if (vns_cfs_emulated &&
	    (!vns_signal_wake_up_state_real || !vns_lock_task_sighand_real ||
	     !vns_kn_remove_real)) {
		LKM4CTR_WARN(VNS_CG_TAG,
			     "bandwidth helpers unresolved (wake=%px sighand=%px remove=%px); disabling CFS bandwidth emulation",
			     vns_signal_wake_up_state_real,
			     vns_lock_task_sighand_real, vns_kn_remove_real);
		vns_cfs_emulated = false;
	}
	if (vns_pids_emulated && !vns_kn_remove_real) {
		LKM4CTR_WARN(VNS_CG_TAG,
			     "kernfs_remove unresolved; disabling cgroup emulation");
		vns_pids_emulated = false;
	}
	if (!vns_pids_emulated && !vns_cfs_emulated)
		return 0;

	ret = shadow_hook_install_all(vns_cgroup_hooks, "vendor_kernel");
	if (!vns_cgroup_hooks_all_installed()) {
		missing[0] = '\0';
		for (i = 0; vns_cgroup_hooks[i]; i++) {
			if (vns_cgroup_hooks[i]->installed)
				continue;
			if (missing[0])
				strlcat(missing, ",", sizeof(missing));
			strlcat(missing, vns_cgroup_hooks[i]->names[0],
				sizeof(missing));
		}
		LKM4CTR_WARN(VNS_CG_TAG,
			     "not all cgroup hook symbols resolved (%s); disabling cgroup emulation",
			     missing[0] ? missing : "unknown");
		shadow_hook_remove_all(vns_cgroup_hooks);
		vns_pids_emulated = false;
		vns_cfs_emulated = false;
		return -ENOENT;
	}

	vns_cgroup_lock();
	vns_cg_state_get_locked(&vns_cgrp_dfl_root->cgrp, GFP_KERNEL);
	vns_cgroup_unlock();

	vns_cgroup_ready = true;
	LKM4CTR_INFO(VNS_CG_TAG,
		     "loaded (%d cgroup hooks installed; cgroup v2 pids/cfs compatibility active)",
		     ret);
	return 0;
}

void vns_cgroup_exit(void)
{
	struct vns_cg_state *st;
	struct hlist_node *hnode, *pnode;
	struct cgroup *cgrp;
	struct vns_pids_task *pt;
	unsigned long flags;
	int bkt;

	if (!vns_cgroup_ready)
		return;

	vns_cgroup_ready = false;
	shadow_hook_remove_all(vns_cgroup_hooks);
	cancel_delayed_work_sync(&vns_cfs_work);

	vns_cgroup_lock();
	hash_for_each(vns_cg_tbl, bkt, st, node) {
		bool throttled;
		unsigned int id;

		spin_lock_irqsave(&vns_cg_lock, flags);
		throttled = st->cfs_throttled;
		spin_unlock_irqrestore(&vns_cg_lock, flags);
		cgrp = vns_cgroup_get_id(st->cg_id);

		if (throttled && cgrp && vns_cfs_emulated)
			vns_cgrp_throttle(cgrp, false);

		if (cgrp) {
			for (id = 0; id < VNS_CG_FILE_COUNT; id++) {
				struct kernfs_node *kn;

				spin_lock_irqsave(&vns_cg_lock, flags);
				kn = st->files[id];
				st->files[id] = NULL;
				spin_unlock_irqrestore(&vns_cg_lock, flags);
				if (kn && vns_kn_remove_real)
					vns_kn_remove_real(kn);
			}
			cgroup_put(cgrp);
		}
	}

	spin_lock_irqsave(&vns_pids_task_lock, flags);
	hash_for_each_safe(vns_pids_task_tbl, bkt, pnode, pt, node) {
		hash_del(&pt->node);
		kfree(pt);
	}
	spin_unlock_irqrestore(&vns_pids_task_lock, flags);

	spin_lock_irqsave(&vns_cg_lock, flags);
	hash_for_each_safe(vns_cg_tbl, bkt, hnode, st, node) {
		hash_del(&st->node);
		kfree(st);
	}
	spin_unlock_irqrestore(&vns_cg_lock, flags);
	vns_cgroup_unlock();
}

#else /* unsupported kernel version range for the cgroup compatibility layer */

int vns_cgroup_init(void)
{
	return 0;
}

void vns_cgroup_exit(void)
{
}

#endif
