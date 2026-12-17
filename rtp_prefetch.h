#ifndef RTP_PREFETCH_H
#define RTP_PREFETCH_H

#include <stdint.h>

#include "rtp.h"
#include "jitterbuffer/asterisk/channel.h"
#include "jitterbuffer/fixedjitterbuf.h"
#include "jitterbuffer/jitterbuf.h"

/* Undo Asterisk poison macros pulled in by jitterbuffer/asterisk/{lock,utils}.h */
#undef pthread_mutex_t
#undef pthread_mutex_lock
#undef pthread_mutex_unlock
#undef pthread_mutex_trylock
#undef pthread_mutex_init
#undef pthread_mutex_destroy
#undef pthread_cond_t
#undef pthread_cond_init
#undef pthread_cond_destroy
#undef pthread_cond_signal
#undef pthread_cond_broadcast
#undef pthread_cond_wait
#undef pthread_cond_timedwait
#undef pthread_create
#undef gethostbyname
#undef inet_ntoa
#undef localtime_r

#if not EXPERIMENTAL_LITE_RTP_MOD && not EXPERIMENTAL_SUPPRESS_AST_CHANNELS
static inline void prefetch_jb_obj_fixed(const struct ast_channel *chan) {
	if(chan) {
		const char *jbobj = (const char*)chan->jb.jbobj;
		if(jbobj) {
			__builtin_prefetch(jbobj, 1, 3);
			__builtin_prefetch(jbobj + 64, 1, 3);
		}
	}
}

static inline void prefetch_jb_obj_adapt(const struct ast_channel *chan) {
	if(chan) {
		const char *jbobj = (const char*)chan->jb.jbobj;
		if(jbobj) {
			__builtin_prefetch(jbobj, 1, 3);
			__builtin_prefetch(jbobj + 64, 1, 3);
			__builtin_prefetch(jbobj + 128, 1, 3);
			__builtin_prefetch(jbobj + 192, 1, 3);
		}
	}
}

static inline void prefetch_jb_slots_fixed(const struct ast_channel *chan) {
	if(chan) {
		const struct fixed_jb *fjb = (const struct fixed_jb*)chan->jb.jbobj;
		if(fjb) {
			const struct fixed_jb_slot *slots = fjb->slots;
			if(slots) {
				int count = fjb->count;
				int head = fjb->head;
				int mask = fjb->mask;
				if(count > 0) {
					const struct fixed_jb_slot *head_p = &slots[head & mask];
					const struct fixed_jb_slot *tail_p = &slots[(head + count - 1) & mask];
					const struct fixed_jb_slot *dst_p = &slots[(head + count) & mask];
					__builtin_prefetch(head_p, 0, 3);
					__builtin_prefetch(dst_p, 1, 3);
					if((((uintptr_t)tail_p ^ (uintptr_t)dst_p) & ~(uintptr_t)63) != 0) {
						__builtin_prefetch(tail_p, 0, 3);
					}
				} else {
					__builtin_prefetch(&slots[0], 1, 3);
				}
			}
		}
	}
}

static inline void prefetch_jb_slots_adapt(const struct ast_channel *chan) {
	if(chan) {
		const jitterbuf *ajb = (const jitterbuf*)chan->jb.jbobj;
		if(ajb) {
			const jb_slot *slots = ajb->slots;
			if(slots) {
				int count = ajb->slot_count;
				int head = ajb->slot_head;
				int mask = ajb->slot_mask;
				if(count > 0) {
					const jb_slot *head_p = &slots[head & mask];
					const jb_slot *tail_p = &slots[(head + count - 1) & mask];
					const jb_slot *dst_p = &slots[(head + count) & mask];
					__builtin_prefetch(head_p, 0, 3);
					__builtin_prefetch(dst_p, 1, 3);
					if((((uintptr_t)tail_p ^ (uintptr_t)dst_p) & ~(uintptr_t)63) != 0) {
						__builtin_prefetch(tail_p, 0, 3);
					}
				} else {
					__builtin_prefetch(&slots[0], 1, 3);
				}
			}
			int hist_pos = ajb->hist_pos;
			if((unsigned)hist_pos < JB_HISTORY_SZ) {
				__builtin_prefetch(&ajb->history16[hist_pos], 1, 3);
			}
		}
	}
}

static inline void rtp_prefetch_jb_objects(const RTP *target_stream, bool use_fix1, bool use_fix2, bool use_adapt) {
	if(use_fix1) {
		prefetch_jb_obj_fixed(target_stream->jb.channel_fix1);
	}
	if(use_fix2) {
		prefetch_jb_obj_fixed(target_stream->jb.channel_fix2);
	}
	if(use_adapt) {
		prefetch_jb_obj_adapt(target_stream->jb.channel_adapt);
	}
}

static inline void rtp_prefetch_jb_slots(const RTP *target_stream, bool use_fix1, bool use_fix2, bool use_adapt) {
	if(use_fix1) {
		prefetch_jb_slots_fixed(target_stream->jb.channel_fix1);
	}
	if(use_fix2) {
		prefetch_jb_slots_fixed(target_stream->jb.channel_fix2);
	}
	if(use_adapt) {
		prefetch_jb_slots_adapt(target_stream->jb.channel_adapt);
	}
}
#endif

#endif
