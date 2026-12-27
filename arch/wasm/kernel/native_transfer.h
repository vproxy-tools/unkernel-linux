/* SPDX-License-Identifier: GPL-2.0-only */
/* Copyright (C) 2026 unkernel contributors */
#ifndef WASM_NATIVE_TRANSFER_H
#define WASM_NATIVE_TRANSFER_H

struct native_window_stats {
	void *spare;
	unsigned int active;
	u64 longest_ns;
};

static DEFINE_PER_CPU(struct native_window_stats, native_windows);
static atomic_t active_windows;
static atomic64_t private_bytes, peak_private_bytes;
static atomic64_t transfers, transfer_bytes, longest_transfer_ns, faults;

static void native_peak(atomic64_t *peak, s64 value)
{
	s64 old = atomic64_read(peak);

	while (value > old && !atomic64_try_cmpxchg(peak, &old, value))
		;
}

/* The wasm guest has a direct map but no vmalloc area. Release the
 * trailing pages of a rounded allocation immediately. Only active
 * syscalls need a frame, and nested faults need only one separate page.
 */
static void *native_alloc_frame(size_t bytes, bool clear)
{
	void *frame = NULL;

	/* A single spare per vCPU amortizes high-order allocation. Take it
	 * only on a hit and never wait for its owner to finish a syscall.
	 */
	if (bytes == sizeof(struct ukn_slot)) {
		struct native_window_stats *stats = get_cpu_ptr(&native_windows);

		frame = stats->spare;
		stats->spare = NULL;
		put_cpu_ptr(&native_windows);
	}
	if (!frame)
		frame = alloc_pages_exact(bytes, GFP_KERNEL | __GFP_NOWARN);
	if (frame && clear)
		memset(frame, 0, bytes);

	if (frame)
		native_peak(&peak_private_bytes, atomic64_add_return(bytes, &private_bytes));
	return frame;
}

static void native_free_frame(void *frame, size_t bytes)
{
	if (frame) {
		atomic64_sub(bytes, &private_bytes);
		if (bytes == sizeof(struct ukn_slot)) {
			struct native_window_stats *stats = get_cpu_ptr(&native_windows);

			if (!stats->spare) {
				stats->spare = frame;
				frame = NULL;
			}
			put_cpu_ptr(&native_windows);
		}
		if (frame)
			free_pages_exact(frame, bytes);
	}
}

static long native_transfer_slice(const struct ukn_request *req, void *buf,
				  u32 direction, u32 offset, u32 len)
{
	struct ukn_transfer xfer = {
		.id = req->id, .task = req->task, .call_id = req->call_id,
		.addr = len ? uk_ptr_to_gpa(buf, len) : 0,
		.slot = req->slot, .generation = req->generation,
		.direction = direction, .offset = offset, .len = len,
	};

	long ret = uk_native_host(UK_YIELD_NATIVE_TRANSFER,
				  uk_ptr_to_gpa(&xfer, sizeof(xfer)), 0, 0);
	if (!ret)
		atomic64_inc(&transfers);
	return ret;
}

/* Transfer directly between host private buffers and guest kernel frames
 * without shared transfer windows. Slices never exceed UKN_DATA_SIZE.
 */
static long native_transfer_parts(const struct ukn_request *req,
				  struct ukn_slot *frame, void *page,
				  u32 direction, bool with_meta, u32 len)
{
	const size_t metadata = (frame && with_meta) ? ukn_metadata_size(req) : 0;
	struct native_window_stats *stats;
	unsigned int cpu;
	u64 start, elapsed;
	long ret;

	if (WARN_ON_ONCE(in_interrupt() || len > UKN_DATA_SIZE))
		return -EINVAL;
	start = ktime_get_mono_fast_ns();
	atomic_inc(&active_windows);
	if (page) {
		ret = native_transfer_slice(req, page, direction, UKN_PAGE_SIZE, len);
	} else if (metadata && len) {
		if (UKN_PAGE_SIZE + len <= UKN_DATA_SIZE) {
			ret = native_transfer_slice(req, frame, direction, 0,
						    UKN_PAGE_SIZE + len);
		} else {
			ret = native_transfer_slice(req, frame, direction, 0, metadata);
			if (!ret)
				ret = native_transfer_slice(req, frame->data, direction,
							    UKN_PAGE_SIZE, len);
		}
	} else if (metadata) {
		ret = native_transfer_slice(req, frame, direction, 0, metadata);
	} else {
		ret = native_transfer_slice(req, frame->data, direction,
					    UKN_PAGE_SIZE, len);
	}
	atomic_dec(&active_windows);
	elapsed = ktime_get_mono_fast_ns() - start;
	cpu = get_cpu();
	stats = per_cpu_ptr(&native_windows, cpu);
	if (elapsed > stats->longest_ns)
		WRITE_ONCE(stats->longest_ns, elapsed);
	put_cpu();
	native_peak(&longest_transfer_ns, elapsed);
	if (!ret)
		atomic64_add(metadata + len, &transfer_bytes);
	return ret;
}

static long native_transfer(const struct ukn_request *req, struct ukn_slot *frame,
			    void *page, u32 direction, u32 len)
{
	bool with_meta = frame != NULL;

	if (direction == UKN_PULL && req->type == UKN_COPIED && len)
		with_meta = false;
	return native_transfer_parts(req, frame, page, direction, with_meta, len);
}

/* Coalesce optional PUSH and response submission into a single
 * UK_YIELD_NATIVE_REPLY yield (and single Host UKN_EXCHANGE ioctl).
 */
static long native_reply(struct native_task *n, const struct ukn_request *req,
			 struct ukn_response *resp, bool push_meta, bool release_pool)
{
	struct ukn_slot *frame = n->frame;
	bool need_meta = push_meta || resp->action == UKN_COPY_ADDR ||
			 resp->action == UKN_MSG_OUT;
	/* A copy request describes the next input or destination probe.
	 * Its length is not data to push back from the previous frame.
	 */
	bool push = frame && (need_meta || (resp->len && resp->action != UKN_COPY_IN &&
					  resp->action != UKN_CHECK_OUT));
	struct ukn_reply_arg rarg = {
		.task = req->task,
		.call_id = req->call_id,
		.generation = req->generation,
	};
	long ret;

	resp->slot = n->slot;
	if (n->ring_slot_id) {
		u32 k = n->ring_slot_id - 1;
		struct ukn_ring_slot_meta *m = &native_ring_ctrl->slots[k];
		u32 push_off = 0, push_len = 0;
		struct ukn_slot *saved_frame = NULL;

		if (push) {
			u32 len = resp->action == UKN_MSG_OUT ? frame->msg.copied : resp->len;
			size_t metadata = need_meta ? ukn_metadata_size(req) : 0;

			if (metadata && len) {
				push_off = 0;
				push_len = UKN_PAGE_SIZE + len;
				atomic64_inc(&transfers);
				atomic64_add(metadata + len, &transfer_bytes);
			} else if (metadata) {
				push_off = 0;
				push_len = metadata;
				atomic64_inc(&transfers);
				atomic64_add(metadata, &transfer_bytes);
			} else if (len) {
				push_off = UKN_PAGE_SIZE;
				push_len = len;
				atomic64_inc(&transfers);
				atomic64_add(len, &transfer_bytes);
			}
		}
		if (!release_pool) {
			saved_frame = native_alloc_frame(sizeof(*saved_frame), false);
			if (!saved_frame)
				return -ENOMEM;
			memcpy(saved_frame, frame, UKN_PAGE_SIZE);
		}
		m->resp = *resp;
		m->push_off = push_off;
		m->push_len = push_len;
		ring_store_rel(&m->state, UKN_RSLOT_REPLY_READY);
		ring_mb();
		if (ring_load_acq(&m->app_sleeping))
			uk_native_host(UK_YIELD_NATIVE_RING_WAKE, k, 0, 0);
		atomic64_sub(sizeof(*frame), &private_bytes);
		n->ring_slot_id = 0;
		n->frame = saved_frame;
		return 0;
	}
	rarg.resp = *resp;
	if (push) {
		u32 len = resp->action == UKN_MSG_OUT ? frame->msg.copied : resp->len;
		size_t metadata = need_meta ? ukn_metadata_size(req) : 0;

		if (metadata && len) {
			if (UKN_PAGE_SIZE + len <= UKN_SLOT_SIZE) {
				rarg.push_gpa = uk_ptr_to_gpa(frame, UKN_PAGE_SIZE + len);
				rarg.push_offset = 0;
				rarg.push_len = UKN_PAGE_SIZE + len;
				atomic64_inc(&transfers);
				atomic64_add(metadata + len, &transfer_bytes);
			} else {
				ret = native_transfer_parts(req, frame, NULL, UKN_PUSH, true, 0);
				if (ret)
					return ret;
				rarg.push_gpa = uk_ptr_to_gpa(frame->data, len);
				rarg.push_offset = UKN_PAGE_SIZE;
				rarg.push_len = len;
				atomic64_inc(&transfers);
				atomic64_add(len, &transfer_bytes);
			}
		} else if (metadata) {
			rarg.push_gpa = uk_ptr_to_gpa(frame, metadata);
			rarg.push_offset = 0;
			rarg.push_len = metadata;
			atomic64_inc(&transfers);
			atomic64_add(metadata, &transfer_bytes);
		} else if (len) {
			rarg.push_gpa = uk_ptr_to_gpa(frame->data, len);
			rarg.push_offset = UKN_PAGE_SIZE;
			rarg.push_len = len;
			atomic64_inc(&transfers);
			atomic64_add(len, &transfer_bytes);
		}
	}
	if (release_pool && n->frame_pool_id) {
		rarg.flags |= UKN_REPLY_POOL_VALID |
			(((u32)(n->frame_pool_id - 1) & UKN_REPLY_POOL_MASK) <<
			 UKN_REPLY_POOL_SHIFT);
	}
	ret = uk_native_host(UK_YIELD_NATIVE_REPLY,
			     uk_ptr_to_gpa(&rarg, sizeof(rarg)), 0, 0);
	if (release_pool && n->frame_pool_id) {
		atomic64_sub(sizeof(*n->frame), &private_bytes);
		n->frame = NULL;
		n->frame_pool_id = 0;
	}
	return ret;
}

#endif
