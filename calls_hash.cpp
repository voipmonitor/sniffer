#include <stdlib.h>
#include <unistd.h>
#include <sys/mman.h>
#include <syslog.h>
#include <iostream>
#include <sstream>
#include <iomanip>

#include "calltable.h"

extern int opt_sdp_multiplication;
extern bool opt_disable_sdp_multiplication_warning;


// =============================================================================
// cCallsHashUtil
// =============================================================================

static size_t initCallsHashPageSize() {
	long ps = sysconf(_SC_PAGESIZE);
	return((ps > 0 && (ps & (ps - 1)) == 0) ? (size_t)ps : 4096u);
}

size_t cCallsHashUtil::getPageSize() {
	static const size_t page_sz = initCallsHashPageSize();
	return(page_sz);
}

void *cCallsHashUtil::allocHugeMmap(size_t bytes, bool *is_mmap_out) {
	const size_t page_sz = getPageSize();
	if(if_unlikely(bytes > (size_t)-1 - page_sz)) {
		if(is_mmap_out) {
			*is_mmap_out = false;
		}
		return(NULL);
	}
	size_t map_bytes = (bytes + page_sz - 1u) & ~(page_sz - 1u);
	if(map_bytes == 0u) {
		map_bytes = page_sz;
	}
	void *p = mmap(NULL, map_bytes, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if(p != MAP_FAILED) {
		#ifdef MADV_HUGEPAGE
		if(map_bytes >= (2u << 20)) {
			madvise(p, map_bytes, MADV_HUGEPAGE);
		}
		#endif
		if(is_mmap_out) {
			*is_mmap_out = true;
		}
		return(p);
	}
	void *fallback = NULL;
	if(posix_memalign(&fallback, 64u, map_bytes) == 0 && fallback != NULL) {
		memset(fallback, 0, map_bytes);
		if(is_mmap_out) {
			*is_mmap_out = false;
		}
		return(fallback);
	}
	if(is_mmap_out) {
		*is_mmap_out = false;
	}
	return(NULL);
}

void cCallsHashUtil::freeHugeMmap(void *p, size_t bytes, bool is_mmap) {
	if(!p) {
		return;
	}
	if(is_mmap) {
		const size_t page_sz = getPageSize();
		size_t map_bytes = (bytes + page_sz - 1u) & ~(page_sz - 1u);
		if(map_bytes == 0u) {
			map_bytes = page_sz;
		}
		munmap(p, map_bytes);
	} else {
		free(p);
	}
}


// =============================================================================
// cSdpMultiplicationCallPool
// =============================================================================

cSdpMultiplicationCallPool::cSdpMultiplicationCallPool()
	: free_head_idx(0), next_alloc_idx(1u), live_count(0), reserved_bytes(0) {
}

cSdpMultiplicationCallPool::~cSdpMultiplicationCallPool() {
	clear();
}

void cSdpMultiplicationCallPool::clear() {
	for(size_t i = 0; i < chunk_nodes.size(); ++i) {
		cCallsHashUtil::freeHugeMmap(chunk_nodes[i], chunk_info[i].bytes, chunk_info[i].is_mmap);
	}
	chunk_nodes.clear();
	chunk_info.clear();
	free_head_idx = 0;
	next_alloc_idx = 1u;
	live_count = 0;
	reserved_bytes = 0;
}

sSdpMultiplicationCallNode *cSdpMultiplicationCallPool::allocNode() {
	if(free_head_idx != 0u) {
		u_int32_t idx = free_head_idx;
		sSdpMultiplicationCallNode *node = get(idx);
		free_head_idx = node->next_idx;
		node->self_idx = idx;
		node->next_idx = 0u;
		++live_count;
		return(node);
	}
	if(if_unlikely(next_alloc_idx == 0xFFFFFFFFu)) {
		return(NULL);
	}
	u_int32_t idx = next_alloc_idx;
	u_int32_t chunk_i = (idx - 1u) >> CHUNK_SHIFT;
	if(chunk_i >= chunk_nodes.size()) {
		if(chunk_nodes.size() == chunk_nodes.capacity() || chunk_info.size() == chunk_info.capacity()) {
			size_t new_cap = chunk_nodes.size() ? chunk_nodes.size() * 2u : 8u;
			try {
				chunk_nodes.reserve(new_cap);
				chunk_info.reserve(new_cap);
			} catch(...) {
				return(NULL);
			}
		}
		size_t bytes = (size_t)CHUNK_SIZE * sizeof(sSdpMultiplicationCallNode);
		bool is_mmap = false;
		sSdpMultiplicationCallNode *nodes = (sSdpMultiplicationCallNode*)cCallsHashUtil::allocHugeMmap(bytes, &is_mmap);
		if(!nodes) {
			return(NULL);
		}
		sChunkInfo info;
		info.bytes = bytes;
		info.is_mmap = is_mmap;
		chunk_nodes.push_back(nodes);
		chunk_info.push_back(info);
		reserved_bytes += bytes;
	}
	++next_alloc_idx;
	sSdpMultiplicationCallNode *node = get(idx);
	node->self_idx = idx;
	node->next_idx = 0u;
	++live_count;
	return(node);
}

void cSdpMultiplicationCallPool::freeNode(sSdpMultiplicationCallNode *node) {
	node->next_idx = free_head_idx;
	free_head_idx = node->self_idx;
	--live_count;
}


// =============================================================================
// cCallsHash
// =============================================================================

cCallsHash::cCallsHash()
	: ipv4_ctrl(NULL), ipv4_ctrl_is_mmap(false),
	  ipv4_slots(NULL), ipv4_slots_is_mmap(false),
	  ipv4_cap(0), ipv4_group_mask(0), ipv4_live(0), ipv4_deleted(0), ipv4_max_load(0)
	  #if VM_IPV6
	  , ipv6_ctrl(NULL), ipv6_ctrl_is_mmap(false),
	  ipv6_slots(NULL), ipv6_slots_is_mmap(false),
	  ipv6_cap(0), ipv6_group_mask(0), ipv6_live(0), ipv6_deleted(0), ipv6_max_load(0)
	  #endif
{
	initIPv4(INITIAL_IPV4_CAP);
}

cCallsHash::~cCallsHash() {
	destroy();
}

void cCallsHash::destroy() {
	sdp_multiplication_pool.clear();
	if(ipv4_ctrl) {
		cCallsHashUtil::freeHugeMmap(ipv4_ctrl, ipv4_cap, ipv4_ctrl_is_mmap);
		ipv4_ctrl = NULL;
	}
	if(ipv4_slots) {
		cCallsHashUtil::freeHugeMmap(ipv4_slots, (size_t)ipv4_cap * sizeof(sCallsHashSlotIPv4), ipv4_slots_is_mmap);
		ipv4_slots = NULL;
	}
	ipv4_cap = 0;
	ipv4_group_mask = 0;
	ipv4_live = 0;
	ipv4_deleted = 0;
	ipv4_max_load = 0;
	#if VM_IPV6
	if(ipv6_ctrl) {
		cCallsHashUtil::freeHugeMmap(ipv6_ctrl, ipv6_cap, ipv6_ctrl_is_mmap);
		ipv6_ctrl = NULL;
	}
	if(ipv6_slots) {
		cCallsHashUtil::freeHugeMmap(ipv6_slots, (size_t)ipv6_cap * sizeof(sCallsHashSlotIPv6), ipv6_slots_is_mmap);
		ipv6_slots = NULL;
	}
	ipv6_cap = 0;
	ipv6_group_mask = 0;
	ipv6_live = 0;
	ipv6_deleted = 0;
	ipv6_max_load = 0;
	#endif
}

void cCallsHash::add(const vmIP &addr, vmPort port, long int time_s, CallBranch *c_branch,
		     int iscaller, int is_rtcp, const s_sdp_flags &sdp_flags, u_int8_t type_addr) {
	#if VM_IPV6
	if(if_unlikely(addr.v6)) {
		addIPv6(addr, port, time_s, c_branch, iscaller, is_rtcp, sdp_flags, type_addr);
		return;
	}
	#endif
	addIPv4(addr, port, time_s, c_branch, iscaller, is_rtcp, sdp_flags, type_addr);
}

int cCallsHash::remove(CallBranch *c_branch, const vmIP &addr, vmPort port,
		       bool rtcp, bool ignore_rtcp_check) {
	#if VM_IPV6
	if(if_unlikely(addr.v6)) {
		return(removeIPv6(c_branch, addr.ip.v6, port.getPort(), rtcp, ignore_rtcp_check));
	}
	#endif
	return(removeIPv4(c_branch, addr.getIPv4(), port.getPort(), rtcp, ignore_rtcp_check));
}

int cCallsHash::removeAllForBranch(CallBranch *c_branch) {
	int removed = removeAllForBranchIPv4(c_branch);
	#if VM_IPV6
	if(ipv6_live != 0u) {
		removed += removeAllForBranchIPv6(c_branch);
	}
	#endif
	return(removed);
}

void cCallsHash::getMemoryStats(u_int64_t *alloc_bytes, u_int64_t *reserved_bytes) const {
	u_int64_t ipv4_res = (u_int64_t)ipv4_cap + (u_int64_t)ipv4_cap * sizeof(sCallsHashSlotIPv4);
	u_int64_t ipv4_use = (u_int64_t)ipv4_cap + (u_int64_t)ipv4_live * sizeof(sCallsHashSlotIPv4);
	#if VM_IPV6
	u_int64_t ipv6_res = (u_int64_t)ipv6_cap + (u_int64_t)ipv6_cap * sizeof(sCallsHashSlotIPv6);
	u_int64_t ipv6_use = (u_int64_t)ipv6_cap + (u_int64_t)ipv6_live * sizeof(sCallsHashSlotIPv6);
	#else
	u_int64_t ipv6_res = 0, ipv6_use = 0;
	#endif
	if(alloc_bytes) {
		*alloc_bytes = ipv4_use + ipv6_use + sdp_multiplication_pool.getLiveBytes();
	}
	if(reserved_bytes) {
		*reserved_bytes = ipv4_res + ipv6_res + sdp_multiplication_pool.getReservedBytes();
	}
}

std::string cCallsHash::getHashStats() const {
	u_int64_t alloc_b = 0, res_b = 0;
	getMemoryStats(&alloc_b, &res_b);
	u_int32_t total_live = getLiveKeys();
	double load_ipv4 = ipv4_cap ? (100.0 * (double)ipv4_live / (double)ipv4_cap) : 0.0;
	std::ostringstream out;
	out << "mode: swiss\n"
	    << "nodes: " << total_live << "\n"
	    << "max size: " << (total_live ? 1 : 0) << "\n"
	    << "sum size: " << total_live << "\n"
	    << "avg size: " << (total_live ? "1.0" : "-") << "\n"
	    << "ipv4_capacity: " << ipv4_cap << "\n"
	    << "ipv4_live: " << ipv4_live << "\n"
	    << "ipv4_deleted: " << ipv4_deleted << "\n"
	    << "ipv4_load_pct: " << std::fixed << std::setprecision(1) << load_ipv4 << "\n"
	    #if VM_IPV6
	    << "ipv6_capacity: " << ipv6_cap << "\n"
	    << "ipv6_live: " << ipv6_live << "\n"
	    << "ipv6_deleted: " << ipv6_deleted << "\n"
	    #endif
	    << "sdp_multiplication: " << sdp_multiplication_pool.getLiveCount() << "\n"
	    << "memory_mb: " << std::fixed << std::setprecision(1)
	    << ((double)alloc_b / (1024.0 * 1024.0)) << " / "
	    << ((double)res_b / (1024.0 * 1024.0)) << "\n";
	return(out.str());
}

bool cCallsHash::isCallForDestroy(CallBranch *c_branch, long int time_s) {
	return(c_branch->call->timing.destroy_call_at != 0 &&
	       (c_branch->seenbye ||
		c_branch->lastSIPresponseNum / 10 == 48 ||
		(time_s != 0 && time_s > c_branch->call->timing.destroy_call_at)));
}

void cCallsHash::logRemoveDestroyedCall(CallBranch *c_branch, const vmIP &addr, vmPort port) {
	if(sverb.hash_rtp) {
		std::cout << "remove call with destroy_call_at: "
			  << c_branch->call->id.call_id << " " << addr.getString() << ":" << port.getString() << " "
			  << std::endl;
	}
}

void cCallsHash::incRtpIpPortCounter(CallBranch *c_branch) {
	__SYNC_INC(c_branch->rtp_ip_port_counter);
	#if CHECK_HASHTABLE_FOR_ALL_CALLS
	__SYNC_INC(c_branch->rtp_ip_port_counter_add);
	#endif
}

void cCallsHash::decRtpIpPortCounter(CallBranch *c_branch) {
	__SYNC_DEC(c_branch->rtp_ip_port_counter);
}

bool cCallsHash::canLogMultiplicationLimit(CallBranch *c_branch) {
	if(!opt_disable_sdp_multiplication_warning && !c_branch->call->sip.syslog_sdp_multiplication) {
		static u_int64_t lastTimeSyslog = 0;
		u_int64_t actTime = getTimeMS();
		if(!lastTimeSyslog || actTime >= lastTimeSyslog + 10 * 1000) {
			lastTimeSyslog = actTime;
			return(true);
		}
	}
	return(false);
}

void cCallsHash::writeMultiplicationLimitSyslog(CallBranch *c_branch, const vmIP &addr, vmPort port, const std::string &call_ids) {
	syslog(LOG_NOTICE, "call-id[%s] SDP: %s:%u is already in calls %s. Limit is %u to not cause multiplication DDOS. You can increase it sdp_multiplication = N\n",
	       c_branch->call->fbasename, addr.getString().c_str(), (int)port,
	       call_ids.c_str(),
	       opt_sdp_multiplication);
	c_branch->call->sip.syslog_sdp_multiplication = true;
}

void cCallsHash::logSdpMultiplicationLimitIPv4(CallBranch *c_branch, const vmIP &addr, vmPort port, const sCallsHashSlotIPv4 *slot) const {
	if(canLogMultiplicationLimit(c_branch)) {
		std::string call_ids = std::string("[") + slot->c_branch->call->fbasename + "]";
		for(u_int32_t idx = slot->sdp_mul_idx; idx != 0u; ) {
			const sSdpMultiplicationCallNode *mul_node = sdp_multiplication_pool.get(idx);
			call_ids += std::string(" [") + mul_node->c_branch->call->fbasename + "]";
			idx = mul_node->next_idx;
		}
		writeMultiplicationLimitSyslog(c_branch, addr, port, call_ids);
	}
}

void cCallsHash::fillSlotIPv4(sCallsHashSlotIPv4 *slot, u_int32_t ip, u_int16_t port,
			      CallBranch *c_branch, Call *call, int iscaller, int is_rtcp,
			      const s_sdp_flags &sdp_flags, u_int8_t type_addr, u_int32_t sdp_mul_idx) {
	slot->ipv4 = ip;
	slot->port = port;
	slot->sdp_flags = sdp_flags;
	slot->iscaller = (int8_t)iscaller;
	slot->type_addr = type_addr;
	slot->is_rtcp = (u_int16_t)is_rtcp;
	slot->sdp_mul_idx = sdp_mul_idx;
	slot->c_branch = c_branch;
	slot->call = call;
}

void cCallsHash::fillSdpMultiplicationFromSlotIPv4(sSdpMultiplicationCallNode *mul_node, const sCallsHashSlotIPv4 *slot,
						   u_int32_t next_idx) {
	mul_node->c_branch = slot->c_branch;
	mul_node->call = slot->call;
	mul_node->iscaller = slot->iscaller;
	mul_node->type_addr = slot->type_addr;
	mul_node->is_rtcp = slot->is_rtcp;
	mul_node->sdp_flags = slot->sdp_flags;
	mul_node->next_idx = next_idx;
}

void cCallsHash::promoteSdpMultiplicationToSlotIPv4(sCallsHashSlotIPv4 *slot, const sSdpMultiplicationCallNode *mul_node) {
	slot->c_branch = mul_node->c_branch;
	slot->call = mul_node->call;
	slot->iscaller = mul_node->iscaller;
	slot->type_addr = mul_node->type_addr;
	slot->is_rtcp = mul_node->is_rtcp;
	slot->sdp_flags = mul_node->sdp_flags;
	slot->sdp_mul_idx = mul_node->next_idx;
}

bool cCallsHash::initIPv4(u_int32_t initial_cap) {
	u_int32_t cap = GROUP_WIDTH * 2u;
	while(cap < initial_cap && cap < MAX_CAP) {
		cap <<= 1;
	}
	u_int8_t *ctrl = (u_int8_t*)cCallsHashUtil::allocHugeMmap(cap, &ipv4_ctrl_is_mmap);
	if(!ctrl) {
		return(false);
	}
	sCallsHashSlotIPv4 *slots = (sCallsHashSlotIPv4*)cCallsHashUtil::allocHugeMmap((size_t)cap * sizeof(sCallsHashSlotIPv4), &ipv4_slots_is_mmap);
	if(!slots) {
		cCallsHashUtil::freeHugeMmap(ctrl, cap, ipv4_ctrl_is_mmap);
		return(false);
	}
	memset(ctrl, CTRL_EMPTY, cap);
	ipv4_ctrl = ctrl;
	ipv4_slots = slots;
	ipv4_cap = cap;
	ipv4_group_mask = (cap >> 4) - 1u;
	ipv4_live = 0;
	ipv4_deleted = 0;
	ipv4_max_load = (cap * 3u) >> 2;
	return(true);
}

bool cCallsHash::rehashIPv4(u_int32_t new_cap) {
	bool new_ctrl_mmap = false;
	bool new_slots_mmap = false;
	u_int8_t *new_ctrl = (u_int8_t*)cCallsHashUtil::allocHugeMmap(new_cap, &new_ctrl_mmap);
	if(!new_ctrl) {
		return(false);
	}
	sCallsHashSlotIPv4 *new_slots = (sCallsHashSlotIPv4*)cCallsHashUtil::allocHugeMmap((size_t)new_cap * sizeof(sCallsHashSlotIPv4), &new_slots_mmap);
	if(!new_slots) {
		cCallsHashUtil::freeHugeMmap(new_ctrl, new_cap, new_ctrl_mmap);
		return(false);
	}
	memset(new_ctrl, CTRL_EMPTY, new_cap);
	const u_int32_t new_group_mask = (new_cap >> 4) - 1u;
	const u_int32_t old_groups = ipv4_cap >> 4;
	for(u_int32_t old_group = 0; old_group < old_groups; ++old_group) {
		u_int32_t old_base = old_group << 4;
		u_int32_t full_mask = matchFull(ipv4_ctrl + old_base);
		while(full_mask) {
			u_int32_t bit = (u_int32_t)__builtin_ctz(full_mask);
			full_mask &= (full_mask - 1u);
			const sCallsHashSlotIPv4 &src = ipv4_slots[old_base + bit];
			u_int64_t h = cCallsHashUtil::hashIPv4(src.ipv4, src.port);
			u_int8_t hash_tag = (u_int8_t)(h & 0x7Fu);
			u_int32_t g = (u_int32_t)(h >> 7) & new_group_mask;
			u_int32_t step = 0;
			for(;;) {
				u_int32_t new_base = g << 4;
				u_int32_t empty_mask = matchEmpty(new_ctrl + new_base);
				if(empty_mask) {
					u_int32_t dst = new_base + (u_int32_t)__builtin_ctz(empty_mask);
					new_ctrl[dst] = hash_tag;
					new_slots[dst] = src;
					break;
				}
				++step;
				g = (g + step) & new_group_mask;
			}
		}
	}
	cCallsHashUtil::freeHugeMmap(ipv4_ctrl, ipv4_cap, ipv4_ctrl_is_mmap);
	cCallsHashUtil::freeHugeMmap(ipv4_slots, (size_t)ipv4_cap * sizeof(sCallsHashSlotIPv4), ipv4_slots_is_mmap);
	ipv4_ctrl = new_ctrl;
	ipv4_ctrl_is_mmap = new_ctrl_mmap;
	ipv4_slots = new_slots;
	ipv4_slots_is_mmap = new_slots_mmap;
	ipv4_cap = new_cap;
	ipv4_group_mask = new_group_mask;
	ipv4_deleted = 0;
	ipv4_max_load = (new_cap * 3u) >> 2;
	return(true);
}

void cCallsHash::maybeGrowOrCompactIPv4() {
	if(if_likely(ipv4_live + ipv4_deleted < ipv4_max_load)) {
		return;
	}
	bool need_compact = (ipv4_deleted >= (ipv4_cap >> 4)) ||
			    (ipv4_deleted >= (ipv4_cap >> 8) && ipv4_live + ipv4_deleted + 64u >= ipv4_cap);
	if(ipv4_live * 2u < ipv4_cap) {
		rehashIPv4(ipv4_cap);
	} else if(ipv4_cap < MAX_CAP) {
		if(!rehashIPv4(ipv4_cap << 1) && need_compact) {
			rehashIPv4(ipv4_cap);
		}
	} else if(need_compact) {
		rehashIPv4(ipv4_cap);
	}
}

void cCallsHash::eraseSlotIPv4(u_int32_t idx) {
	u_int32_t base = idx & ~15u;
	if(matchEmpty(ipv4_ctrl + base) != 0u) {
		ipv4_ctrl[idx] = CTRL_EMPTY;
	} else {
		ipv4_ctrl[idx] = CTRL_DELETED;
		++ipv4_deleted;
	}
	--ipv4_live;
}

void cCallsHash::addIPv4(const vmIP &addr, vmPort port, long int time_s, CallBranch *c_branch,
			 int iscaller, int is_rtcp, const s_sdp_flags &sdp_flags, u_int8_t type_addr) {
	if(if_unlikely(!ipv4_cap)) {
		return;
	}
	maybeGrowOrCompactIPv4();
	const u_int32_t ip = addr.getIPv4();
	const u_int16_t p = port.getPort();
	const u_int64_t h = cCallsHashUtil::hashIPv4(ip, p);
	const u_int8_t hash_tag = (u_int8_t)(h & 0x7Fu);
	u_int32_t g = (u_int32_t)(h >> 7) & ipv4_group_mask;
	u_int32_t step = 0;
	const u_int32_t num_groups = ipv4_group_mask + 1u;
	u_int32_t first_avail = 0xFFFFFFFFu;
	for(; step < num_groups; ) {
		u_int32_t base = g << 4;
		const u_int8_t *ctrl_group = ipv4_ctrl + base;
		u_int32_t match_mask = matchHashTag(ctrl_group, hash_tag);
		while(match_mask) {
			u_int32_t bit = (u_int32_t)__builtin_ctz(match_mask);
			match_mask &= (match_mask - 1u);
			sCallsHashSlotIPv4 *slot = &ipv4_slots[base + bit];
			if(slot->ipv4 == ip && slot->port == p) {
				updateExistingSlotIPv4(slot, addr, port, time_s, c_branch,
						       iscaller, is_rtcp, sdp_flags, type_addr);
				return;
			}
		}
		if(first_avail == 0xFFFFFFFFu) {
			u_int32_t avail_mask = matchEmptyOrDeleted(ctrl_group);
			if(avail_mask) {
				first_avail = base + (u_int32_t)__builtin_ctz(avail_mask);
			}
		}
		if(matchEmpty(ctrl_group) != 0u) {
			break;
		}
		++step;
		g = (g + step) & ipv4_group_mask;
	}
	if(if_unlikely(first_avail == 0xFFFFFFFFu || (ipv4_ctrl[first_avail] == CTRL_EMPTY && ipv4_live + ipv4_deleted + 16u >= ipv4_cap))) {
		return;
	}
	if(ipv4_ctrl[first_avail] == CTRL_DELETED) {
		--ipv4_deleted;
	}
	ipv4_ctrl[first_avail] = hash_tag;
	fillSlotIPv4(&ipv4_slots[first_avail], ip, p, c_branch, c_branch->call,
		     iscaller, is_rtcp, sdp_flags, type_addr, 0u);
	incRtpIpPortCounter(c_branch);
	++ipv4_live;
}

void cCallsHash::updateExistingSlotIPv4(sCallsHashSlotIPv4 *slot, const vmIP &addr, vmPort port, long int time_s,
					CallBranch *c_branch, int iscaller, int is_rtcp,
					const s_sdp_flags &sdp_flags, u_int8_t type_addr) {
	while(slot->c_branch != NULL && isCallForDestroy(slot->c_branch, time_s)) {
		logRemoveDestroyedCall(slot->c_branch, addr, port);
		decRtpIpPortCounter(slot->c_branch);
		if(slot->sdp_mul_idx != 0u) {
			sSdpMultiplicationCallNode *mul_node = sdp_multiplication_pool.get(slot->sdp_mul_idx);
			promoteSdpMultiplicationToSlotIPv4(slot, mul_node);
			sdp_multiplication_pool.freeNode(mul_node);
		} else {
			slot->c_branch = NULL;
			slot->call = NULL;
		}
	}
	if(slot->c_branch == NULL) {
		fillSlotIPv4(slot, addr.getIPv4(), port.getPort(), c_branch, c_branch->call,
			     iscaller, is_rtcp, sdp_flags, type_addr, 0u);
		incRtpIpPortCounter(c_branch);
		return;
	}
	int count = 1;
	bool found = false;
	if(slot->c_branch == c_branch) {
		found = true;
		slot->sdp_flags = sdp_flags;
	}
	u_int32_t *prev_next_idx = &slot->sdp_mul_idx;
	u_int32_t cur_idx = slot->sdp_mul_idx;
	while(cur_idx != 0u) {
		sSdpMultiplicationCallNode *cur = sdp_multiplication_pool.get(cur_idx);
		u_int32_t next_idx = cur->next_idx;
		if(isCallForDestroy(cur->c_branch, time_s)) {
			logRemoveDestroyedCall(cur->c_branch, addr, port);
			decRtpIpPortCounter(cur->c_branch);
			*prev_next_idx = next_idx;
			sdp_multiplication_pool.freeNode(cur);
			cur_idx = next_idx;
			continue;
		}
		++count;
		if(cur->c_branch == c_branch) {
			found = true;
			cur->sdp_flags = sdp_flags;
		}
		prev_next_idx = &cur->next_idx;
		cur_idx = next_idx;
	}
	if(!found) {
		if(opt_sdp_multiplication == 0 && count == 1) {
			incRtpIpPortCounter(c_branch);
			decRtpIpPortCounter(slot->c_branch);
			fillSlotIPv4(slot, addr.getIPv4(), port.getPort(), c_branch, c_branch->call,
				     iscaller, is_rtcp, sdp_flags, type_addr, 0u);
		} else if(opt_sdp_multiplication > 0 && count >= opt_sdp_multiplication) {
			logSdpMultiplicationLimitIPv4(c_branch, addr, port, slot);
		} else {
			sSdpMultiplicationCallNode *mul_node = sdp_multiplication_pool.allocNode();
			if(if_likely(mul_node != NULL)) {
				fillSdpMultiplicationFromSlotIPv4(mul_node, slot, slot->sdp_mul_idx);
				fillSlotIPv4(slot, addr.getIPv4(), port.getPort(), c_branch, c_branch->call,
					     iscaller, is_rtcp, sdp_flags, type_addr, mul_node->self_idx);
				incRtpIpPortCounter(c_branch);
			}
		}
	}
}

int cCallsHash::removeIPv4(CallBranch *c_branch, u_int32_t ip, u_int16_t port,
			   bool rtcp, bool ignore_rtcp_check) {
	if(if_unlikely(!ipv4_cap)) {
		return(0);
	}
	u_int64_t h = cCallsHashUtil::hashIPv4(ip, port);
	u_int8_t hash_tag = (u_int8_t)(h & 0x7Fu);
	u_int32_t g = (u_int32_t)(h >> 7) & ipv4_group_mask;
	u_int32_t step = 0;
	const u_int32_t num_groups = ipv4_group_mask + 1u;
	for(; step < num_groups; ) {
		u_int32_t base = g << 4;
		const u_int8_t *ctrl_group = ipv4_ctrl + base;
		u_int32_t match_mask = matchHashTag(ctrl_group, hash_tag);
		while(match_mask) {
			u_int32_t bit = (u_int32_t)__builtin_ctz(match_mask);
			match_mask &= (match_mask - 1u);
			u_int32_t idx = base + bit;
			sCallsHashSlotIPv4 *slot = &ipv4_slots[idx];
			if(slot->ipv4 == ip && slot->port == port) {
				if(slot->c_branch == c_branch &&
				   cCallsHashUtil::matchRtcpRemoveRule(slot->is_rtcp != 0,
								       slot->sdp_flags.rtcp_mux,
								       rtcp, ignore_rtcp_check)) {
					decRtpIpPortCounter(slot->c_branch);
					if(slot->sdp_mul_idx != 0u) {
						sSdpMultiplicationCallNode *mul_node = sdp_multiplication_pool.get(slot->sdp_mul_idx);
						promoteSdpMultiplicationToSlotIPv4(slot, mul_node);
						sdp_multiplication_pool.freeNode(mul_node);
					} else {
						eraseSlotIPv4(idx);
					}
					return(1);
				}
				u_int32_t *prev_next_idx = &slot->sdp_mul_idx;
				u_int32_t cur_idx = slot->sdp_mul_idx;
				while(cur_idx != 0u) {
					sSdpMultiplicationCallNode *cur = sdp_multiplication_pool.get(cur_idx);
					u_int32_t next_idx = cur->next_idx;
					if(cur->c_branch == c_branch &&
					   cCallsHashUtil::matchRtcpRemoveRule(cur->is_rtcp != 0,
									       cur->sdp_flags.rtcp_mux,
									       rtcp, ignore_rtcp_check)) {
						*prev_next_idx = next_idx;
						decRtpIpPortCounter(cur->c_branch);
						sdp_multiplication_pool.freeNode(cur);
						return(1);
					}
					prev_next_idx = &cur->next_idx;
					cur_idx = next_idx;
				}
				return(0);
			}
		}
		if(if_likely(matchEmpty(ctrl_group) != 0u)) {
			return(0);
		}
		++step;
		g = (g + step) & ipv4_group_mask;
	}
	return(0);
}

int cCallsHash::removeAllForBranchIPv4(CallBranch *c_branch) {
	if(if_unlikely(!ipv4_cap || !ipv4_live)) {
		return(0);
	}
	int removed = 0;
	const u_int32_t num_groups = ipv4_cap >> 4;
	for(u_int32_t g = 0; g < num_groups; ++g) {
		u_int32_t base = g << 4;
		u_int32_t full_mask = matchFull(ipv4_ctrl + base);
		while(full_mask) {
			u_int32_t bit = (u_int32_t)__builtin_ctz(full_mask);
			full_mask &= (full_mask - 1u);
			u_int32_t idx = base + bit;
			sCallsHashSlotIPv4 *slot = &ipv4_slots[idx];
			if(slot->sdp_mul_idx != 0u) {
				u_int32_t *prev_next_idx = &slot->sdp_mul_idx;
				u_int32_t cur_idx = slot->sdp_mul_idx;
				while(cur_idx != 0u) {
					sSdpMultiplicationCallNode *cur = sdp_multiplication_pool.get(cur_idx);
					u_int32_t next_idx = cur->next_idx;
					if(cur->c_branch == c_branch) {
						*prev_next_idx = next_idx;
						decRtpIpPortCounter(cur->c_branch);
						sdp_multiplication_pool.freeNode(cur);
						++removed;
					} else {
						prev_next_idx = &cur->next_idx;
					}
					cur_idx = next_idx;
				}
			}
			if(slot->c_branch == c_branch) {
				decRtpIpPortCounter(slot->c_branch);
				++removed;
				if(slot->sdp_mul_idx != 0u) {
					sSdpMultiplicationCallNode *mul_node = sdp_multiplication_pool.get(slot->sdp_mul_idx);
					promoteSdpMultiplicationToSlotIPv4(slot, mul_node);
					sdp_multiplication_pool.freeNode(mul_node);
				} else {
					eraseSlotIPv4(idx);
				}
			}
		}
	}
	return(removed);
}

#if VM_IPV6
void cCallsHash::logSdpMultiplicationLimitIPv6(CallBranch *c_branch, const vmIP &addr, vmPort port, const sCallsHashSlotIPv6 *slot) const {
	if(canLogMultiplicationLimit(c_branch)) {
		std::string call_ids = std::string("[") + slot->first_call.c_branch->call->fbasename + "]";
		for(u_int32_t idx = slot->sdp_mul_idx; idx != 0u; ) {
			const sSdpMultiplicationCallNode *mul_node = sdp_multiplication_pool.get(idx);
			call_ids += std::string(" [") + mul_node->c_branch->call->fbasename + "]";
			idx = mul_node->next_idx;
		}
		writeMultiplicationLimitSyslog(c_branch, addr, port, call_ids);
	}
}

void cCallsHash::fillCallEntryIPv6(call_rtp *dst, CallBranch *c_branch, Call *call,
				   int iscaller, int is_rtcp, const s_sdp_flags &sdp_flags,
				   u_int8_t type_addr) {
	dst->c_branch = c_branch;
	dst->call = call;
	dst->iscaller = (int8_t)iscaller;
	dst->type_addr = type_addr;
	dst->is_rtcp = (u_int16_t)is_rtcp;
	dst->sdp_flags = sdp_flags;
}

bool cCallsHash::initIPv6(u_int32_t initial_cap) {
	u_int32_t cap = GROUP_WIDTH * 2u;
	while(cap < initial_cap && cap < MAX_CAP) {
		cap <<= 1;
	}
	u_int8_t *ctrl = (u_int8_t*)cCallsHashUtil::allocHugeMmap(cap, &ipv6_ctrl_is_mmap);
	if(!ctrl) {
		return(false);
	}
	sCallsHashSlotIPv6 *slots = (sCallsHashSlotIPv6*)cCallsHashUtil::allocHugeMmap((size_t)cap * sizeof(sCallsHashSlotIPv6), &ipv6_slots_is_mmap);
	if(!slots) {
		cCallsHashUtil::freeHugeMmap(ctrl, cap, ipv6_ctrl_is_mmap);
		return(false);
	}
	memset(ctrl, CTRL_EMPTY, cap);
	ipv6_ctrl = ctrl;
	ipv6_slots = slots;
	ipv6_cap = cap;
	ipv6_group_mask = (cap >> 4) - 1u;
	ipv6_live = 0;
	ipv6_deleted = 0;
	ipv6_max_load = (cap * 3u) >> 2;
	return(true);
}

bool cCallsHash::rehashIPv6(u_int32_t new_cap) {
	bool new_ctrl_mmap = false;
	bool new_slots_mmap = false;
	u_int8_t *new_ctrl = (u_int8_t*)cCallsHashUtil::allocHugeMmap(new_cap, &new_ctrl_mmap);
	if(!new_ctrl) {
		return(false);
	}
	sCallsHashSlotIPv6 *new_slots = (sCallsHashSlotIPv6*)cCallsHashUtil::allocHugeMmap((size_t)new_cap * sizeof(sCallsHashSlotIPv6), &new_slots_mmap);
	if(!new_slots) {
		cCallsHashUtil::freeHugeMmap(new_ctrl, new_cap, new_ctrl_mmap);
		return(false);
	}
	memset(new_ctrl, CTRL_EMPTY, new_cap);
	const u_int32_t new_group_mask = (new_cap >> 4) - 1u;
	const u_int32_t old_groups = ipv6_cap >> 4;
	for(u_int32_t old_group = 0; old_group < old_groups; ++old_group) {
		u_int32_t old_base = old_group << 4;
		u_int32_t full_mask = matchFull(ipv6_ctrl + old_base);
		while(full_mask) {
			u_int32_t bit = (u_int32_t)__builtin_ctz(full_mask);
			full_mask &= (full_mask - 1u);
			const sCallsHashSlotIPv6 &src = ipv6_slots[old_base + bit];
			u_int64_t h = cCallsHashUtil::hashIPv6(src.ipv6, src.port);
			u_int8_t hash_tag = (u_int8_t)(h & 0x7Fu);
			u_int32_t g = (u_int32_t)(h >> 7) & new_group_mask;
			u_int32_t step = 0;
			for(;;) {
				u_int32_t new_base = g << 4;
				u_int32_t empty_mask = matchEmpty(new_ctrl + new_base);
				if(empty_mask) {
					u_int32_t dst = new_base + (u_int32_t)__builtin_ctz(empty_mask);
					new_ctrl[dst] = hash_tag;
					new_slots[dst] = src;
					break;
				}
				++step;
				g = (g + step) & new_group_mask;
			}
		}
	}
	cCallsHashUtil::freeHugeMmap(ipv6_ctrl, ipv6_cap, ipv6_ctrl_is_mmap);
	cCallsHashUtil::freeHugeMmap(ipv6_slots, (size_t)ipv6_cap * sizeof(sCallsHashSlotIPv6), ipv6_slots_is_mmap);
	ipv6_ctrl = new_ctrl;
	ipv6_ctrl_is_mmap = new_ctrl_mmap;
	ipv6_slots = new_slots;
	ipv6_slots_is_mmap = new_slots_mmap;
	ipv6_cap = new_cap;
	ipv6_group_mask = new_group_mask;
	ipv6_deleted = 0;
	ipv6_max_load = (new_cap * 3u) >> 2;
	return(true);
}

void cCallsHash::maybeGrowOrCompactIPv6() {
	if(!ipv6_cap) {
		initIPv6(INITIAL_IPV6_CAP);
		return;
	}
	if(if_likely(ipv6_live + ipv6_deleted < ipv6_max_load)) {
		return;
	}
	bool need_compact = (ipv6_deleted >= (ipv6_cap >> 4)) ||
			    (ipv6_deleted >= (ipv6_cap >> 8) && ipv6_live + ipv6_deleted + 64u >= ipv6_cap);
	if(ipv6_live * 2u < ipv6_cap) {
		rehashIPv6(ipv6_cap);
	} else if(ipv6_cap < MAX_CAP) {
		if(!rehashIPv6(ipv6_cap << 1) && need_compact) {
			rehashIPv6(ipv6_cap);
		}
	} else if(need_compact) {
		rehashIPv6(ipv6_cap);
	}
}

void cCallsHash::eraseSlotIPv6(u_int32_t idx) {
	u_int32_t base = idx & ~15u;
	if(matchEmpty(ipv6_ctrl + base) != 0u) {
		ipv6_ctrl[idx] = CTRL_EMPTY;
	} else {
		ipv6_ctrl[idx] = CTRL_DELETED;
		++ipv6_deleted;
	}
	--ipv6_live;
}

void cCallsHash::addIPv6(const vmIP &addr, vmPort port, long int time_s, CallBranch *c_branch,
			 int iscaller, int is_rtcp, const s_sdp_flags &sdp_flags, u_int8_t type_addr) {
	maybeGrowOrCompactIPv6();
	if(if_unlikely(!ipv6_cap)) {
		return;
	}
	const in6_addr &ip6 = addr.ip.v6;
	const u_int16_t p = port.getPort();
	const u_int64_t h = cCallsHashUtil::hashIPv6(ip6, p);
	const u_int8_t hash_tag = (u_int8_t)(h & 0x7Fu);
	u_int32_t g = (u_int32_t)(h >> 7) & ipv6_group_mask;
	u_int32_t step = 0;
	const u_int32_t num_groups = ipv6_group_mask + 1u;
	u_int32_t first_avail = 0xFFFFFFFFu;
	for(; step < num_groups; ) {
		u_int32_t base = g << 4;
		const u_int8_t *ctrl_group = ipv6_ctrl + base;
		u_int32_t match_mask = matchHashTag(ctrl_group, hash_tag);
		while(match_mask) {
			u_int32_t bit = (u_int32_t)__builtin_ctz(match_mask);
			match_mask &= (match_mask - 1u);
			sCallsHashSlotIPv6 *slot = &ipv6_slots[base + bit];
			if(slot->port == p && memcmp(&slot->ipv6, &ip6, sizeof(in6_addr)) == 0) {
				updateExistingSlotIPv6(slot, addr, port, time_s, c_branch,
						       iscaller, is_rtcp, sdp_flags, type_addr);
				return;
			}
		}
		if(first_avail == 0xFFFFFFFFu) {
			u_int32_t avail_mask = matchEmptyOrDeleted(ctrl_group);
			if(avail_mask) {
				first_avail = base + (u_int32_t)__builtin_ctz(avail_mask);
			}
		}
		if(matchEmpty(ctrl_group) != 0u) {
			break;
		}
		++step;
		g = (g + step) & ipv6_group_mask;
	}
	if(if_unlikely(first_avail == 0xFFFFFFFFu || (ipv6_ctrl[first_avail] == CTRL_EMPTY && ipv6_live + ipv6_deleted + 16u >= ipv6_cap))) {
		return;
	}
	if(ipv6_ctrl[first_avail] == CTRL_DELETED) {
		--ipv6_deleted;
	}
	ipv6_ctrl[first_avail] = hash_tag;
	sCallsHashSlotIPv6 *slot = &ipv6_slots[first_avail];
	slot->ipv6 = ip6;
	slot->port = p;
	slot->_pad0 = 0;
	slot->sdp_mul_idx = 0u;
	slot->_pad1 = 0;
	fillCallEntryIPv6(&slot->first_call, c_branch, c_branch->call,
			  iscaller, is_rtcp, sdp_flags, type_addr);
	incRtpIpPortCounter(c_branch);
	++ipv6_live;
}

void cCallsHash::updateExistingSlotIPv6(sCallsHashSlotIPv6 *slot, const vmIP &addr, vmPort port, long int time_s,
					CallBranch *c_branch, int iscaller, int is_rtcp,
					const s_sdp_flags &sdp_flags, u_int8_t type_addr) {
	while(slot->first_call.c_branch != NULL && isCallForDestroy(slot->first_call.c_branch, time_s)) {
		logRemoveDestroyedCall(slot->first_call.c_branch, addr, port);
		decRtpIpPortCounter(slot->first_call.c_branch);
		if(slot->sdp_mul_idx != 0u) {
			sSdpMultiplicationCallNode *mul_node = sdp_multiplication_pool.get(slot->sdp_mul_idx);
			slot->first_call = static_cast<const call_rtp&>(*mul_node);
			slot->sdp_mul_idx = mul_node->next_idx;
			sdp_multiplication_pool.freeNode(mul_node);
		} else {
			slot->first_call.c_branch = NULL;
			slot->first_call.call = NULL;
		}
	}
	if(slot->first_call.c_branch == NULL) {
		slot->sdp_mul_idx = 0u;
		fillCallEntryIPv6(&slot->first_call, c_branch, c_branch->call,
				  iscaller, is_rtcp, sdp_flags, type_addr);
		incRtpIpPortCounter(c_branch);
		return;
	}
	int count = 1;
	bool found = false;
	if(slot->first_call.c_branch == c_branch) {
		found = true;
		slot->first_call.sdp_flags = sdp_flags;
	}
	u_int32_t *prev_next_idx = &slot->sdp_mul_idx;
	u_int32_t cur_idx = slot->sdp_mul_idx;
	while(cur_idx != 0u) {
		sSdpMultiplicationCallNode *cur = sdp_multiplication_pool.get(cur_idx);
		u_int32_t next_idx = cur->next_idx;
		if(isCallForDestroy(cur->c_branch, time_s)) {
			logRemoveDestroyedCall(cur->c_branch, addr, port);
			decRtpIpPortCounter(cur->c_branch);
			*prev_next_idx = next_idx;
			sdp_multiplication_pool.freeNode(cur);
			cur_idx = next_idx;
			continue;
		}
		++count;
		if(cur->c_branch == c_branch) {
			found = true;
			cur->sdp_flags = sdp_flags;
		}
		prev_next_idx = &cur->next_idx;
		cur_idx = next_idx;
	}
	if(!found) {
		if(opt_sdp_multiplication == 0 && count == 1) {
			incRtpIpPortCounter(c_branch);
			decRtpIpPortCounter(slot->first_call.c_branch);
			slot->sdp_mul_idx = 0u;
			fillCallEntryIPv6(&slot->first_call, c_branch, c_branch->call,
					  iscaller, is_rtcp, sdp_flags, type_addr);
		} else if(opt_sdp_multiplication > 0 && count >= opt_sdp_multiplication) {
			logSdpMultiplicationLimitIPv6(c_branch, addr, port, slot);
		} else {
			sSdpMultiplicationCallNode *mul_node = sdp_multiplication_pool.allocNode();
			if(if_likely(mul_node != NULL)) {
				static_cast<call_rtp&>(*mul_node) = slot->first_call;
				mul_node->next_idx = slot->sdp_mul_idx;
				slot->sdp_mul_idx = mul_node->self_idx;
				fillCallEntryIPv6(&slot->first_call, c_branch, c_branch->call,
						  iscaller, is_rtcp, sdp_flags, type_addr);
				incRtpIpPortCounter(c_branch);
			}
		}
	}
}

int cCallsHash::removeIPv6(CallBranch *c_branch, const in6_addr &ip6, u_int16_t port,
			   bool rtcp, bool ignore_rtcp_check) {
	if(if_unlikely(!ipv6_cap || !ipv6_live)) {
		return(0);
	}
	u_int64_t h = cCallsHashUtil::hashIPv6(ip6, port);
	u_int8_t hash_tag = (u_int8_t)(h & 0x7Fu);
	u_int32_t g = (u_int32_t)(h >> 7) & ipv6_group_mask;
	u_int32_t step = 0;
	const u_int32_t num_groups = ipv6_group_mask + 1u;
	for(; step < num_groups; ) {
		u_int32_t base = g << 4;
		const u_int8_t *ctrl_group = ipv6_ctrl + base;
		u_int32_t match_mask = matchHashTag(ctrl_group, hash_tag);
		while(match_mask) {
			u_int32_t bit = (u_int32_t)__builtin_ctz(match_mask);
			match_mask &= (match_mask - 1u);
			u_int32_t idx = base + bit;
			sCallsHashSlotIPv6 *slot = &ipv6_slots[idx];
			if(slot->port == port && memcmp(&slot->ipv6, &ip6, sizeof(in6_addr)) == 0) {
				if(slot->first_call.c_branch == c_branch &&
				   cCallsHashUtil::matchRtcpRemoveRule(slot->first_call.is_rtcp != 0,
								       slot->first_call.sdp_flags.rtcp_mux,
								       rtcp, ignore_rtcp_check)) {
					decRtpIpPortCounter(slot->first_call.c_branch);
					if(slot->sdp_mul_idx != 0u) {
						sSdpMultiplicationCallNode *mul_node = sdp_multiplication_pool.get(slot->sdp_mul_idx);
						slot->first_call = static_cast<const call_rtp&>(*mul_node);
						slot->sdp_mul_idx = mul_node->next_idx;
						sdp_multiplication_pool.freeNode(mul_node);
					} else {
						eraseSlotIPv6(idx);
					}
					return(1);
				}
				u_int32_t *prev_next_idx = &slot->sdp_mul_idx;
				u_int32_t cur_idx = slot->sdp_mul_idx;
				while(cur_idx != 0u) {
					sSdpMultiplicationCallNode *cur = sdp_multiplication_pool.get(cur_idx);
					u_int32_t next_idx = cur->next_idx;
					if(cur->c_branch == c_branch &&
					   cCallsHashUtil::matchRtcpRemoveRule(cur->is_rtcp != 0,
									       cur->sdp_flags.rtcp_mux,
									       rtcp, ignore_rtcp_check)) {
						*prev_next_idx = next_idx;
						decRtpIpPortCounter(cur->c_branch);
						sdp_multiplication_pool.freeNode(cur);
						return(1);
					}
					prev_next_idx = &cur->next_idx;
					cur_idx = next_idx;
				}
				return(0);
			}
		}
		if(if_likely(matchEmpty(ctrl_group) != 0u)) {
			return(0);
		}
		++step;
		g = (g + step) & ipv6_group_mask;
	}
	return(0);
}

int cCallsHash::removeAllForBranchIPv6(CallBranch *c_branch) {
	if(if_unlikely(!ipv6_cap || !ipv6_live)) {
		return(0);
	}
	int removed = 0;
	const u_int32_t num_groups = ipv6_cap >> 4;
	for(u_int32_t g = 0; g < num_groups; ++g) {
		u_int32_t base = g << 4;
		u_int32_t full_mask = matchFull(ipv6_ctrl + base);
		while(full_mask) {
			u_int32_t bit = (u_int32_t)__builtin_ctz(full_mask);
			full_mask &= (full_mask - 1u);
			u_int32_t idx = base + bit;
			sCallsHashSlotIPv6 *slot = &ipv6_slots[idx];
			if(slot->sdp_mul_idx != 0u) {
				u_int32_t *prev_next_idx = &slot->sdp_mul_idx;
				u_int32_t cur_idx = slot->sdp_mul_idx;
				while(cur_idx != 0u) {
					sSdpMultiplicationCallNode *cur = sdp_multiplication_pool.get(cur_idx);
					u_int32_t next_idx = cur->next_idx;
					if(cur->c_branch == c_branch) {
						*prev_next_idx = next_idx;
						decRtpIpPortCounter(cur->c_branch);
						sdp_multiplication_pool.freeNode(cur);
						++removed;
					} else {
						prev_next_idx = &cur->next_idx;
					}
					cur_idx = next_idx;
				}
			}
			if(slot->first_call.c_branch == c_branch) {
				decRtpIpPortCounter(slot->first_call.c_branch);
				++removed;
				if(slot->sdp_mul_idx != 0u) {
					sSdpMultiplicationCallNode *mul_node = sdp_multiplication_pool.get(slot->sdp_mul_idx);
					slot->first_call = static_cast<const call_rtp&>(*mul_node);
					slot->sdp_mul_idx = mul_node->next_idx;
					sdp_multiplication_pool.freeNode(mul_node);
				} else {
					eraseSlotIPv6(idx);
				}
			}
		}
	}
	return(removed);
}
#endif // VM_IPV6
