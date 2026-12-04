#ifndef CALLS_HASH_H
#define CALLS_HASH_H

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <string>
#include <vector>

#include "tools_define.h"

#if defined(__SSE2__)
#include <emmintrin.h>
#endif

#ifndef if_likely
#define if_likely(x) __builtin_expect(!!(x), 1)
#endif
#ifndef if_unlikely
#define if_unlikely(x) __builtin_expect(!!(x), 0)
#endif


class cCallsHashUtil {
public:
	static size_t getPageSize();
	static void *allocHugeMmap(size_t bytes, bool *is_mmap_out = NULL);
	static void freeHugeMmap(void *p, size_t bytes, bool is_mmap = true);

	static inline u_int64_t hashIPv4(u_int32_t ip, u_int16_t port) {
		u_int64_t k = ((u_int64_t)ip << 16) | (u_int64_t)port;
		k ^= k >> 33;
		k *= 0xff51afd7ed558ccdULL;
		k ^= k >> 33;
		k *= 0xc4ceb9fe1a85ec53ULL;
		k ^= k >> 33;
		return(k);
	}

	#if VM_IPV6
	static inline u_int64_t hashIPv6(const in6_addr &ip6, u_int16_t port) {
		const u_int32_t *w = ip6.__in6_u.__u6_addr32;
		u_int64_t lo = ((u_int64_t)w[0] << 32) | (u_int64_t)w[1];
		u_int64_t hi = ((u_int64_t)w[2] << 32) | (u_int64_t)w[3];
		u_int64_t k = lo ^ (hi * 0x9e3779b97f4a7c15ULL) ^ ((u_int64_t)port * 0xbf58476d1ce4e5b9ULL);
		k ^= k >> 33;
		k *= 0xff51afd7ed558ccdULL;
		k ^= k >> 33;
		k *= 0xc4ceb9fe1a85ec53ULL;
		k ^= k >> 33;
		return(k);
	}
	#endif

	static inline bool isVmIPv6(const vmIP &addr) {
		#if VM_IPV6
		return(addr.v6 != 0);
		#else
		(void)addr;
		return(false);
		#endif
	}

	static inline bool matchRtcpRemoveRule(bool is_rtcp_entry, bool rtcp_mux_entry, bool rtcp, bool ignore_rtcp_check) {
		return(ignore_rtcp_check || !rtcp || (rtcp && (is_rtcp_entry || !rtcp_mux_entry)));
	}
};


// =============================================================================
// Open-addressed aligned-group SSE2/portable SwissTable for Calltable::calls_hash
//   - 32B IPv4 slots (2 slots/CL, LA57-safe, direct Call* pointer)
//   - Lazy-allocated 2MB hugepage-backed 32B node pool for shared IP:port (SDP multiplication)
//   - Lazy-allocated 64B IPv6 SwissTable (0 bytes / 0 cycles in IPv4-only deployments)
// =============================================================================

struct sSdpMultiplicationCallNode : public call_rtp {
	u_int32_t self_idx;
	u_int32_t next_idx;
};
// Ensure self_idx/next_idx never overlap call_rtp's tail padding (safe slicing assignment for IPv6)
#if __cplusplus >= 201103L
static_assert(sizeof(sSdpMultiplicationCallNode) == sizeof(call_rtp) + 2u * sizeof(u_int32_t),
	      "sSdpMultiplicationCallNode must not overlap call_rtp tail padding");
#if SIZEOF_POINTER_IS_8
static_assert(sizeof(sSdpMultiplicationCallNode) == 32u, "sSdpMultiplicationCallNode must be exactly 32 bytes (2 nodes/CL) on 64-bit");
#else
static_assert(sizeof(sSdpMultiplicationCallNode) <= 32u, "sSdpMultiplicationCallNode must fit within 32 bytes");
#endif
#endif


class cSdpMultiplicationCallPool {
public:
	// 65536 * 32B = 2.0 MB per chunk -> automatically eligible for MADV_HUGEPAGE (THP)
	static const u_int32_t CHUNK_SHIFT = 16u;
	static const u_int32_t CHUNK_SIZE = (1u << CHUNK_SHIFT);
	static const u_int32_t CHUNK_MASK = CHUNK_SIZE - 1u;

	cSdpMultiplicationCallPool();
	~cSdpMultiplicationCallPool();

	void clear();
	sSdpMultiplicationCallNode *allocNode();
	void freeNode(sSdpMultiplicationCallNode *node);

	inline sSdpMultiplicationCallNode *get(u_int32_t idx) const {
		if(if_unlikely(idx == 0u)) {
			return(NULL);
		}
		u_int32_t zero_based = idx - 1u;
		return(&chunk_nodes[zero_based >> CHUNK_SHIFT][zero_based & CHUNK_MASK]);
	}

	inline u_int64_t getLiveCount() const {
		return(live_count);
	}

	inline u_int64_t getLiveBytes() const {
		return(live_count * sizeof(sSdpMultiplicationCallNode));
	}

	inline u_int64_t getReservedBytes() const {
		return(reserved_bytes);
	}

private:
	cSdpMultiplicationCallPool(const cSdpMultiplicationCallPool&);
	cSdpMultiplicationCallPool& operator=(const cSdpMultiplicationCallPool&);

	struct sChunkInfo {
		size_t bytes;
		bool is_mmap;
	};

	std::vector<sSdpMultiplicationCallNode*> chunk_nodes;
	std::vector<sChunkInfo> chunk_info;
	u_int32_t free_head_idx;
	u_int32_t next_alloc_idx;
	u_int64_t live_count;
	u_int64_t reserved_bytes;
};


struct sCallsHashSlotIPv4 {
	u_int32_t ipv4;        // +0  (4B)
	u_int16_t port;        // +4  (2B)
	s_sdp_flags sdp_flags; // +6  (2B)
	int8_t iscaller;       // +8  (1B)
	u_int8_t type_addr;    // +9  (1B)
	u_int16_t is_rtcp;     // +10 (2B)
	u_int32_t sdp_mul_idx; // +12 (4B) 0 = none, 1-based into cSdpMultiplicationCallPool
	CallBranch *c_branch;  // +16 (8B)
	Call *call;            // +24 (8B)
};
#if __cplusplus >= 201103L
#if SIZEOF_POINTER_IS_8
static_assert(sizeof(sCallsHashSlotIPv4) == 32u, "sCallsHashSlotIPv4 must be exactly 32 bytes (2 slots/CL) on 64-bit");
#else
static_assert(sizeof(sCallsHashSlotIPv4) <= 32u, "sCallsHashSlotIPv4 must fit within 32 bytes");
#endif
#endif

#if VM_IPV6
struct sCallsHashSlotIPv6 {
	in6_addr ipv6;         // +0  (16B)
	u_int16_t port;        // +16 (2B)
	u_int16_t _pad0;       // +18 (2B)
	u_int32_t sdp_mul_idx; // +20 (4B) 0 = none, 1-based into cSdpMultiplicationCallPool
	u_int64_t _pad1;       // +24 (8B)
	call_rtp first_call;   // +32 (24B on 64-bit, 16B on 32-bit; tail padded to 64B)
} __attribute__((aligned(64)));
#if __cplusplus >= 201103L
static_assert(sizeof(sCallsHashSlotIPv6) == 64u, "sCallsHashSlotIPv6 must be exactly 64 bytes (1 slot/CL)");
#endif
#endif


class cCallsHash {
public:
	static const u_int8_t CTRL_EMPTY = 0x80u;
	static const u_int8_t CTRL_DELETED = 0xFEu;
	static const u_int32_t GROUP_WIDTH = 16u;
	static const u_int32_t INITIAL_IPV4_CAP = 262144u;
	static const u_int32_t INITIAL_IPV6_CAP = 16384u;
	#if SIZEOF_POINTER_IS_8
	static const u_int32_t MAX_CAP = (1u << 26);
	#else
	static const u_int32_t MAX_CAP = (1u << 22);
	#endif

	struct sLookupResult {
		sCallsHashSlotIPv4 *slot_ipv4;
		call_rtp *call_entry;
		u_int32_t next_sdp_mul_idx;

		inline sLookupResult() : slot_ipv4(NULL), call_entry(NULL), next_sdp_mul_idx(0u) {}
		inline bool found() const {
			return(slot_ipv4 != NULL || call_entry != NULL);
		}
	};

	cCallsHash();
	~cCallsHash();

	void destroy();

	inline bool isReadyIPv4() const {
		return(ipv4_cap != 0u);
	}

	inline sSdpMultiplicationCallNode *getSdpMultiplicationNode(u_int32_t sdp_mul_idx) const {
		return(sdp_multiplication_pool.get(sdp_mul_idx));
	}

	// Stage 0 prefetch: bring 16B ctrl group into L1/L2 (4 groups per 64B CL)
	inline void prefetchCtrlIPv4(u_int64_t h) const {
		u_int32_t base = ((u_int32_t)(h >> 7) & ipv4_group_mask) << 4;
		__builtin_prefetch(ipv4_ctrl + base, 0, 1);
	}

	// First-group probe on group 0:
	//   returns  0 -> guaranteed miss (zero slots[] touch!)
	//   returns >0 -> 1-based single slot index (already prefetched!)
	//   returns -1 -> fallback to full findIPv4ByHash() (multiple tag matches or full group)
	inline int32_t probeFirstGroupIPv4(u_int64_t h) const {
		u_int8_t hash_tag = (u_int8_t)(h & 0x7Fu);
		u_int32_t base = ((u_int32_t)(h >> 7) & ipv4_group_mask) << 4;
		const u_int8_t *ctrl_group = ipv4_ctrl + base;
		u_int32_t match_mask = matchHashTag(ctrl_group, hash_tag);
		if(match_mask == 0u) {
			return(if_likely(matchEmpty(ctrl_group) != 0u) ? 0 : -1);
		}
		u_int32_t bit = (u_int32_t)__builtin_ctz(match_mask);
		u_int32_t idx = base + bit;
		__builtin_prefetch(&ipv4_slots[idx], 0, 1);
		if(if_likely((match_mask & (match_mask - 1u)) == 0u && matchEmpty(ctrl_group) != 0u)) {
			return((int32_t)(idx + 1u));
		}
		return(-1);
	}

	inline sCallsHashSlotIPv4 *getSlotIPv4ByIndex(int32_t slot_idx_1based) const {
		return(&ipv4_slots[(u_int32_t)(slot_idx_1based - 1)]);
	}

	inline sCallsHashSlotIPv4 *findIPv4ByHash(u_int64_t h, u_int32_t ip, u_int16_t port) const {
		if(if_unlikely(!ipv4_cap)) {
			return(NULL);
		}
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
				sCallsHashSlotIPv4 *slot = &ipv4_slots[base + bit];
				if(if_likely(slot->ipv4 == ip && slot->port == port)) {
					return(slot);
				}
			}
			if(if_likely(matchEmpty(ctrl_group) != 0u)) {
				return(NULL);
			}
			++step;
			g = (g + step) & ipv4_group_mask;
		}
		return(NULL);
	}

	inline sCallsHashSlotIPv4 *findIPv4(u_int32_t ip, u_int16_t port) const {
		return(findIPv4ByHash(cCallsHashUtil::hashIPv4(ip, port), ip, port));
	}

	#if VM_IPV6
	inline sCallsHashSlotIPv6 *findIPv6(const in6_addr &ip6, u_int16_t port) const {
		if(if_unlikely(!ipv6_cap || !ipv6_live)) {
			return(NULL);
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
				sCallsHashSlotIPv6 *slot = &ipv6_slots[base + bit];
				if(slot->port == port && memcmp(&slot->ipv6, &ip6, sizeof(in6_addr)) == 0) {
					return(slot);
				}
			}
			if(if_likely(matchEmpty(ctrl_group) != 0u)) {
				return(NULL);
			}
			++step;
			g = (g + step) & ipv6_group_mask;
		}
		return(NULL);
	}
	#endif

	inline sLookupResult find(const vmIP &addr, vmPort port, int type_addr_filter = -1) const {
		sLookupResult res;
		#if VM_IPV6
		if(if_unlikely(addr.v6)) {
			sCallsHashSlotIPv6 *slot_ipv6 = findIPv6(addr.ip.v6, port.getPort());
			if(!slot_ipv6) {
				return(res);
			}
			if(if_unlikely(type_addr_filter >= 0)) {
				if(slot_ipv6->first_call.type_addr == (u_int8_t)type_addr_filter) {
					res.call_entry = &slot_ipv6->first_call;
					res.next_sdp_mul_idx = slot_ipv6->sdp_mul_idx;
				} else {
					for(u_int32_t idx = slot_ipv6->sdp_mul_idx; idx != 0u; ) {
						sSdpMultiplicationCallNode *mul_node = sdp_multiplication_pool.get(idx);
						if(mul_node->type_addr == (u_int8_t)type_addr_filter) {
							res.call_entry = mul_node;
							res.next_sdp_mul_idx = mul_node->next_idx;
							break;
						}
						idx = mul_node->next_idx;
					}
				}
			} else {
				res.call_entry = &slot_ipv6->first_call;
				res.next_sdp_mul_idx = slot_ipv6->sdp_mul_idx;
			}
			return(res);
		}
		#endif
		sCallsHashSlotIPv4 *slot_ipv4 = findIPv4(addr.getIPv4(), port.getPort());
		if(!slot_ipv4) {
			return(res);
		}
		if(if_unlikely(type_addr_filter >= 0)) {
			if(slot_ipv4->type_addr == (u_int8_t)type_addr_filter) {
				res.slot_ipv4 = slot_ipv4;
			} else {
				for(u_int32_t idx = slot_ipv4->sdp_mul_idx; idx != 0u; ) {
					sSdpMultiplicationCallNode *mul_node = sdp_multiplication_pool.get(idx);
					if(mul_node->type_addr == (u_int8_t)type_addr_filter) {
						res.call_entry = mul_node;
						res.next_sdp_mul_idx = mul_node->next_idx;
						break;
					}
					idx = mul_node->next_idx;
				}
			}
			return(res);
		}
		res.slot_ipv4 = slot_ipv4;
		return(res);
	}

	inline bool checkCall(CallBranch *c_branch, const vmIP &addr, vmPort port) const {
		sLookupResult res = find(addr, port);
		if(res.slot_ipv4) {
			if(res.slot_ipv4->c_branch == c_branch) {
				return(true);
			}
			for(u_int32_t idx = res.slot_ipv4->sdp_mul_idx; idx != 0u; ) {
				sSdpMultiplicationCallNode *mul_node = sdp_multiplication_pool.get(idx);
				if(mul_node->c_branch == c_branch) {
					return(true);
				}
				idx = mul_node->next_idx;
			}
			return(false);
		}
		if(res.call_entry) {
			if(res.call_entry->c_branch == c_branch) {
				return(true);
			}
			for(u_int32_t idx = res.next_sdp_mul_idx; idx != 0u; ) {
				sSdpMultiplicationCallNode *mul_node = sdp_multiplication_pool.get(idx);
				if(mul_node->c_branch == c_branch) {
					return(true);
				}
				idx = mul_node->next_idx;
			}
		}
		return(false);
	}

	inline s_sdp_flags *getSdpFlags(CallBranch *c_branch, const vmIP &addr, vmPort port) const {
		sLookupResult res = find(addr, port);
		if(res.slot_ipv4) {
			if(res.slot_ipv4->c_branch == c_branch) {
				return(&res.slot_ipv4->sdp_flags);
			}
			for(u_int32_t idx = res.slot_ipv4->sdp_mul_idx; idx != 0u; ) {
				sSdpMultiplicationCallNode *mul_node = sdp_multiplication_pool.get(idx);
				if(mul_node->c_branch == c_branch) {
					return(&mul_node->sdp_flags);
				}
				idx = mul_node->next_idx;
			}
			return(NULL);
		}
		if(res.call_entry) {
			if(res.call_entry->c_branch == c_branch) {
				return(&res.call_entry->sdp_flags);
			}
			for(u_int32_t idx = res.next_sdp_mul_idx; idx != 0u; ) {
				sSdpMultiplicationCallNode *mul_node = sdp_multiplication_pool.get(idx);
				if(mul_node->c_branch == c_branch) {
					return(&mul_node->sdp_flags);
				}
				idx = mul_node->next_idx;
			}
		}
		return(NULL);
	}

	inline void refresh(const vmIP &addr, vmPort port, CallBranch *c_branch, const s_sdp_flags &sdp_flags) {
		sLookupResult res = find(addr, port);
		if(res.slot_ipv4) {
			if(res.slot_ipv4->c_branch == c_branch) {
				res.slot_ipv4->sdp_flags = sdp_flags;
			}
			for(u_int32_t idx = res.slot_ipv4->sdp_mul_idx; idx != 0u; ) {
				sSdpMultiplicationCallNode *mul_node = sdp_multiplication_pool.get(idx);
				if(mul_node->c_branch == c_branch) {
					mul_node->sdp_flags = sdp_flags;
				}
				idx = mul_node->next_idx;
			}
			return;
		}
		if(res.call_entry) {
			if(res.call_entry->c_branch == c_branch) {
				res.call_entry->sdp_flags = sdp_flags;
			}
			for(u_int32_t idx = res.next_sdp_mul_idx; idx != 0u; ) {
				sSdpMultiplicationCallNode *mul_node = sdp_multiplication_pool.get(idx);
				if(mul_node->c_branch == c_branch) {
					mul_node->sdp_flags = sdp_flags;
				}
				idx = mul_node->next_idx;
			}
		}
	}

	void add(const vmIP &addr, vmPort port, long int time_s, CallBranch *c_branch,
		 int iscaller, int is_rtcp, const s_sdp_flags &sdp_flags, u_int8_t type_addr);
	int remove(CallBranch *c_branch, const vmIP &addr, vmPort port,
		   bool rtcp, bool ignore_rtcp_check);
	int removeAllForBranch(CallBranch *c_branch);

	inline u_int32_t getLiveKeys() const {
		#if VM_IPV6
		return(ipv4_live + ipv6_live);
		#else
		return(ipv4_live);
		#endif
	}

	void getMemoryStats(u_int64_t *alloc_bytes, u_int64_t *reserved_bytes) const;
	std::string getHashStats() const;

private:
	cCallsHash(const cCallsHash&);
	cCallsHash& operator=(const cCallsHash&);

	static inline u_int32_t matchHashTag(const u_int8_t *ctrl_group, u_int8_t hash_tag) {
		#if defined(__SSE2__) && !defined(CALLS_HASH_NO_SIMD)
		__m128i v = _mm_load_si128((const __m128i*)ctrl_group);
		return((u_int32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(v, _mm_set1_epi8((char)hash_tag))));
		#else
		u_int32_t mask = 0;
		for(u_int32_t i = 0; i < GROUP_WIDTH; ++i) {
			if(ctrl_group[i] == hash_tag) {
				mask |= (1u << i);
			}
		}
		return(mask);
		#endif
	}

	static inline u_int32_t matchEmpty(const u_int8_t *ctrl_group) {
		#if defined(__SSE2__) && !defined(CALLS_HASH_NO_SIMD)
		__m128i v = _mm_load_si128((const __m128i*)ctrl_group);
		return((u_int32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(v, _mm_set1_epi8((char)CTRL_EMPTY))));
		#else
		u_int32_t mask = 0;
		for(u_int32_t i = 0; i < GROUP_WIDTH; ++i) {
			if(ctrl_group[i] == CTRL_EMPTY) {
				mask |= (1u << i);
			}
		}
		return(mask);
		#endif
	}

	static inline u_int32_t matchEmptyOrDeleted(const u_int8_t *ctrl_group) {
		#if defined(__SSE2__) && !defined(CALLS_HASH_NO_SIMD)
		__m128i v = _mm_load_si128((const __m128i*)ctrl_group);
		return((u_int32_t)_mm_movemask_epi8(v));
		#else
		u_int32_t mask = 0;
		for(u_int32_t i = 0; i < GROUP_WIDTH; ++i) {
			if(ctrl_group[i] & 0x80u) {
				mask |= (1u << i);
			}
		}
		return(mask);
		#endif
	}

	static inline u_int32_t matchFull(const u_int8_t *ctrl_group) {
		return((~matchEmptyOrDeleted(ctrl_group)) & 0xFFFFu);
	}

	static bool isCallForDestroy(CallBranch *c_branch, long int time_s);
	static void logRemoveDestroyedCall(CallBranch *c_branch, const vmIP &addr, vmPort port);
	static void incRtpIpPortCounter(CallBranch *c_branch);
	static void decRtpIpPortCounter(CallBranch *c_branch);
	static bool canLogMultiplicationLimit(CallBranch *c_branch);
	static void writeMultiplicationLimitSyslog(CallBranch *c_branch, const vmIP &addr, vmPort port, const std::string &call_ids);
	void logSdpMultiplicationLimitIPv4(CallBranch *c_branch, const vmIP &addr, vmPort port, const sCallsHashSlotIPv4 *slot) const;

	static void fillSlotIPv4(sCallsHashSlotIPv4 *slot, u_int32_t ip, u_int16_t port,
				 CallBranch *c_branch, Call *call, int iscaller, int is_rtcp,
				 const s_sdp_flags &sdp_flags, u_int8_t type_addr, u_int32_t sdp_mul_idx);
	static void fillSdpMultiplicationFromSlotIPv4(sSdpMultiplicationCallNode *mul_node, const sCallsHashSlotIPv4 *slot,
						      u_int32_t next_idx);
	static void promoteSdpMultiplicationToSlotIPv4(sCallsHashSlotIPv4 *slot, const sSdpMultiplicationCallNode *mul_node);

	bool initIPv4(u_int32_t initial_cap);
	bool rehashIPv4(u_int32_t new_cap);
	void maybeGrowOrCompactIPv4();
	void eraseSlotIPv4(u_int32_t idx);
	void addIPv4(const vmIP &addr, vmPort port, long int time_s, CallBranch *c_branch,
		     int iscaller, int is_rtcp, const s_sdp_flags &sdp_flags, u_int8_t type_addr);
	void updateExistingSlotIPv4(sCallsHashSlotIPv4 *slot, const vmIP &addr, vmPort port, long int time_s,
				    CallBranch *c_branch, int iscaller, int is_rtcp,
				    const s_sdp_flags &sdp_flags, u_int8_t type_addr);
	int removeIPv4(CallBranch *c_branch, u_int32_t ip, u_int16_t port,
		       bool rtcp, bool ignore_rtcp_check);
	int removeAllForBranchIPv4(CallBranch *c_branch);

	#if VM_IPV6
	void logSdpMultiplicationLimitIPv6(CallBranch *c_branch, const vmIP &addr, vmPort port, const sCallsHashSlotIPv6 *slot) const;
	static void fillCallEntryIPv6(call_rtp *dst, CallBranch *c_branch, Call *call,
				      int iscaller, int is_rtcp, const s_sdp_flags &sdp_flags,
				      u_int8_t type_addr);
	bool initIPv6(u_int32_t initial_cap);
	bool rehashIPv6(u_int32_t new_cap);
	void maybeGrowOrCompactIPv6();
	void eraseSlotIPv6(u_int32_t idx);
	void addIPv6(const vmIP &addr, vmPort port, long int time_s, CallBranch *c_branch,
		     int iscaller, int is_rtcp, const s_sdp_flags &sdp_flags, u_int8_t type_addr);
	void updateExistingSlotIPv6(sCallsHashSlotIPv6 *slot, const vmIP &addr, vmPort port, long int time_s,
				    CallBranch *c_branch, int iscaller, int is_rtcp,
				    const s_sdp_flags &sdp_flags, u_int8_t type_addr);
	int removeIPv6(CallBranch *c_branch, const in6_addr &ip6, u_int16_t port,
		       bool rtcp, bool ignore_rtcp_check);
	int removeAllForBranchIPv6(CallBranch *c_branch);
	#endif

	u_int8_t *ipv4_ctrl;
	bool ipv4_ctrl_is_mmap;
	sCallsHashSlotIPv4 *ipv4_slots;
	bool ipv4_slots_is_mmap;
	u_int32_t ipv4_cap;
	u_int32_t ipv4_group_mask;
	u_int32_t ipv4_live;
	u_int32_t ipv4_deleted;
	u_int32_t ipv4_max_load;

	#if VM_IPV6
	u_int8_t *ipv6_ctrl;
	bool ipv6_ctrl_is_mmap;
	sCallsHashSlotIPv6 *ipv6_slots;
	bool ipv6_slots_is_mmap;
	u_int32_t ipv6_cap;
	u_int32_t ipv6_group_mask;
	u_int32_t ipv6_live;
	u_int32_t ipv6_deleted;
	u_int32_t ipv6_max_load;
	#endif

	cSdpMultiplicationCallPool sdp_multiplication_pool;
};

#endif // CALLS_HASH_H
