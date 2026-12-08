#include <stdlib.h>
#include <inttypes.h>
#include <unistd.h>
#include <sys/resource.h>
#include <string.h>

#include "pstat.h"
#include "tools.h"
#include "tools_global.h"
#include "sync.h"
#include "sync_modern.h"
#include "pcap_queue.h"
#include "voipmonitor_define.h"

#include "dpdk.h"


#if HAVE_LIBDPDK

#define ALLOW_EXPERIMENTAL_API 1

#include <rte_config.h>
#include <rte_common.h>
#include <rte_errno.h>
#include <rte_log.h>
#include <rte_malloc.h>
#include <rte_memory.h>
#include <rte_eal.h>
#include <rte_launch.h>
#include <rte_atomic.h>
#include <rte_cycles.h>
#include <rte_lcore.h>
#include <rte_per_lcore.h>
#include <rte_branch_prediction.h>
#include <rte_interrupts.h>
#include <rte_random.h>
#include <rte_debug.h>
#include <rte_ether.h>
#include <rte_ethdev.h>
#include <rte_mempool.h>
#include <rte_mbuf.h>
#include <rte_bus.h>
#include <rte_spinlock.h>

#if HAVE_LIBDPDK_VDEV
#include <rte_bus_vdev.h>
#endif


extern string opt_dpdk_cpu_cores;
extern string opt_dpdk_cpu_cores_map;
extern int opt_dpdk_main_thread_lcore;
extern string opt_dpdk_read_thread_lcore;
extern string opt_dpdk_worker_thread_lcore;
extern string opt_dpdk_worker2_thread_lcore;
extern bool opt_dpdk_worker_slave_thread;
extern int opt_dpdk_memory_channels;
extern string opt_dpdk_pci_device;
extern int opt_dpdk_force_max_simd_bitwidth;
extern int opt_dpdk_nb_mbufs;
extern bool opt_dpdk_nb_mbufs_strictly;
extern int opt_dpdk_mbuf_size;
extern int opt_dpdk_pkt_burst;
extern int opt_dpdk_ring_size;
extern int opt_dpdk_mempool_cache_size;
extern int opt_dpdk_batch_read;
extern int opt_dpdk_copy_packetbuffer;
extern int opt_dpdk_mbufs_in_packetbuffer;
extern int opt_dpdk_timer_reset_interval;
extern int opt_dpdk_mtu;
extern vector<string> opt_dpdk_vdev;
extern bool opt_dpdk_ignore_ierrors;
extern cThreadMonitor threadMonitor;


#define MAXIMUM_SNAPLEN		262144

#define DPDK_ARGC_MAX 64
#define DPDK_DEF_LOG_LEV RTE_LOG_ERR
#define DPDK_LIB_NAME ((char*)"vm_dpdk")
#if DPDK_ENV_CFG
#define DPDK_CFG_ENV_NAME "DPDK_CFG"
#define DPDK_DEF_CFG "--log-level=error -l0 -dlibrte_pmd_e1000.so -dlibrte_pmd_ixgbe.so -dlibrte_mempool_ring.so"
#define DPDK_CFG_MAX_LEN 1024
#endif
#define DPDK_PORTID_MAX (64 * 1024U - 1)
#define DPDK_NB_MBUFS ((opt_dpdk_nb_mbufs ? opt_dpdk_nb_mbufs : 1024) * (opt_dpdk_nb_mbufs_strictly ? 1 : 1024))
#define DPDK_MBUF_SIZE (opt_dpdk_mbuf_size ? opt_dpdk_mbuf_size : RTE_MBUF_DEFAULT_BUF_SIZE)
#define DPDK_DEF_MAC_ADDR "00:00:00:00:00:00"
#define DPDK_TX_BUF_NAME "tx_buffer"
#define DPDK_PREFIX "dpdk:"
#define DPDK_MAC_ADDR_SIZE 32
#define DPDK_PCI_ADDR_SIZE 16

#define MAX_PKT_BURST (opt_dpdk_pkt_burst ? opt_dpdk_pkt_burst : 32)

#define RING_SIZE (opt_dpdk_ring_size ? opt_dpdk_ring_size * 1024 : DPDK_NB_MBUFS)

#define MBUF_POOL_NAME "mbuf_pool"
#define MEMPOOL_CACHE_SIZE (opt_dpdk_mempool_cache_size ? opt_dpdk_mempool_cache_size : 512)

#define DPDK_ERR_PERM_MSG "permission denied, DPDK needs root permission"


// #ifdef HAVE_STRUCT_RTE_ETHER_ADDR
#define ETHER_ADDR_TYPE	struct rte_ether_addr
// #else
// #define ETHER_ADDR_TYPE	struct ether_addr
// #endif

#define DPDK_ENV_CFG 0
#define DPDK_TIMESTAMP_IN_MBUF 0
#define DPDK_WAIT_FOR_EMPTY_RING_IF_FULL 1
#define WORKER2_THREAD_SUPPORT 0
#define DPDK_ZC_SUPPORT 0

#define DPDK_MAX_COUNT_RTE_READ_THREADS 16
#define DPDK_BURST_TS_RING_SIZE 16384u
#define DPDK_BURST_TS_RING_MASK (DPDK_BURST_TS_RING_SIZE - 1u)

#define DEBUG_CYCLES false
#define DEBUG_CYCLES_MAX_LT_MS 100
#define DEBUG_EXT_STAT false

#define ENABLE_WORKER_SLAVE (opt_dpdk_worker_slave_thread && !opt_dpdk_mbufs_in_packetbuffer)
#define USE_BATCH_WORKER_PATH (!opt_dpdk_mbufs_in_packetbuffer)
#define NEED_INIT_PB_BLOCK (USE_BATCH_WORKER_PATH && !opt_dpdk_copy_packetbuffer)

#define MIN(a,b) (((a)<(b))?(a):(b))


#if TEST_RTE_READ_MULTI_THREADS
volatile int rte_read_sync;
#endif


#if DEBUG_CYCLES
struct sDpdk_cycles {
	u_int64_t count;
	u_int64_t sum;
	u_int64_t min;
	u_int64_t max;
	u_int64_t begin;
	u_int64_t end;
	bool reset;
	inline void setBegin() {
		if(reset) {
			memset(this, 0, sizeof(*this));
			reset = false;
		}
		begin = rte_get_timer_cycles();
	}
	inline void setEnd() {
		end = rte_get_timer_cycles();
		u_int64_t diff = end - begin;
		++count;
		sum += diff;
		if(!min || diff < min) min = diff;
		if(diff > max) max = diff;
	}
};
#endif

class cDpdkTimer {
public:
	void initLock() {
		rte_spinlock_init(&lock);
	}
	int init(bool use_lock = true);
	inline uint64_t getHz() const {
		return(VM_ATOMIC_LOAD_RELAXED(hz));
	}
	inline u_int64_t getTimestampUs() {
		uint64_t start_time_us_local;
		uint64_t start_cycles_local;
		uint64_t reset_cycles_local;
		#if defined(__SIZEOF_INT128__)
		uint64_t us_mul_local;
		uint32_t us_shift_local;
		#else
		uint64_t hz_local;
		#endif
		for(;;) {
			uint32_t seq1 = VM_ATOMIC_LOAD_ACQUIRE(seq);
			if(unlikely(seq1 & 1u)) {
				rte_pause();
				continue;
			}
			start_time_us_local = VM_ATOMIC_LOAD_RELAXED(start_time_us);
			start_cycles_local = VM_ATOMIC_LOAD_RELAXED(start_cycles);
			reset_cycles_local = VM_ATOMIC_LOAD_RELAXED(reset_cycles);
			#if defined(__SIZEOF_INT128__)
			us_mul_local = VM_ATOMIC_LOAD_RELAXED(us_per_cycle_mul);
			us_shift_local = VM_ATOMIC_LOAD_RELAXED(us_per_cycle_shift);
			#else
			hz_local = VM_ATOMIC_LOAD_RELAXED(hz);
			#endif
			VM_ATOMIC_FENCE_ACQUIRE();
			uint32_t seq2 = VM_ATOMIC_LOAD_RELAXED(seq);
			if(likely(seq1 == seq2)) {
				break;
			}
			rte_pause();
		}
		uint64_t now_cycles = rte_get_timer_cycles();
		uint64_t delta_cycles = now_cycles >= start_cycles_local ? (now_cycles - start_cycles_local) : 0;
		if(unlikely(delta_cycles >= reset_cycles_local)) {
			return(refreshLocked());
		}
		#if defined(__SIZEOF_INT128__)
		return(start_time_us_local + (uint64_t)(((__uint128_t)delta_cycles * us_mul_local) >> us_shift_local));
		#else
		uint64_t shift_s = delta_cycles / hz_local;
		return(start_time_us_local + shift_s * 1000000ull + (delta_cycles % hz_local) * 1000000ull / hz_local);
		#endif
	}
private:
	u_int64_t refreshLocked() __attribute__((noinline, cold));
private:
	char _pad_begin[VM_CACHELINE_SIZE];
	volatile uint32_t seq;
	uint64_t start_time_us;
	uint64_t start_cycles;
	uint64_t hz;
	uint64_t reset_cycles;
	uint64_t us_per_cycle_mul;
	uint32_t us_per_cycle_shift;
	char _pad_lock[VM_CACHELINE_SIZE];
	rte_spinlock_t lock;
	char _pad_end[VM_CACHELINE_SIZE];
};

class cDpdkIdleWait {
public:
	static const u_int32_t READ_MAX_IDLE_SLEEP_US = 250u;
	static const u_int32_t WORKER_MAX_IDLE_SLEEP_US = 1000u;

	cDpdkIdleWait(int usleep_if_no_packet, eDpdkTypeUsleep usleep_type, u_int32_t max_idle_sleep_us)
		: usleep_if_no_packet(usleep_if_no_packet),
		  usleep_type(usleep_type),
		  max_idle_sleep_us(max_idle_sleep_us),
		  empty_polls(0),
		  last_rx_burst(0) {
	}

	inline void onPackets(uint32_t rx_count) {
		last_rx_burst = rx_count;
		empty_polls = 0;
	}

	inline void wait() {
		if(!usleep_if_no_packet) {
			return;
		}
		if(usleep_type == _dpdk_usleep_type_rte) {
			rte_delay_us_block(usleep_if_no_packet);
		} else if(usleep_type == _dpdk_usleep_type_rte_pause) {
			rte_pause();
		} else {
			// Under heavy bursts absorb micro-gaps with a brief pause before sleeping;
			// when consecutively idle, ramp sleep up to max_idle_sleep_us to cut idle wakeups.
			if(last_rx_burst >= 128 && empty_polls < 16) {
				rte_pause();
				++empty_polls;
				return;
			}
			u_int32_t base_us = (u_int32_t)usleep_if_no_packet;
			u_int32_t cap_us = base_us > max_idle_sleep_us ? base_us : max_idle_sleep_us;
			u_int32_t sleep_us = base_us;
			u_int32_t idle_steps = empty_polls >= 16 ? (empty_polls - 16) : empty_polls;
			if(idle_steps >= 4) {
				u_int32_t shift = idle_steps - 3;
				if(shift > 10) {
					shift = 10;
				}
				u_int64_t scaled = (u_int64_t)base_us << shift;
				sleep_us = scaled > cap_us ? cap_us : (u_int32_t)scaled;
			}
			USLEEP(sleep_us);
			++empty_polls;
		}
	}

private:
	int usleep_if_no_packet;
	eDpdkTypeUsleep usleep_type;
	u_int32_t max_idle_sleep_us;
	u_int32_t empty_polls;
	uint32_t last_rx_burst;
};

// Cache-line-isolated barrier between rte_worker_thread (master) and rte_worker_slave_thread (slave).
// Uses brief PAUSE spinning under load for sub-microsecond handoff, falling back to cAdaptiveWake
// futex sleep when idle (~0% idle CPU, eliminating 15k+/s USLEEP(1) stalls).
class cDpdkWorkerSlaveSync {
public:
	enum eState {
		_state_idle = 0,
		_state_work_ready = 1,
		_state_done = 2
	};

	cDpdkWorkerSlaveSync() : state(_state_idle), slave_start(0), slave_end(0), slave_sleeping(0), slave_exited(0) {
	}

	inline bool isSlaveSleeping() const {
		return(VM_ATOMIC_LOAD_RELAXED(slave_sleeping) != 0);
	}

	inline bool hasSlaveExited() const {
		return(VM_ATOMIC_LOAD_ACQUIRE(slave_exited) != 0);
	}

	inline void dispatch(u_int32_t start, u_int32_t end) {
		slave_start = start;
		slave_end = end;
		VM_ATOMIC_STORE_RELEASE(state, _state_work_ready);
		wake_slave.notify();
	}

	inline bool slaveWaitWork(volatile bool &terminating, eDpdkTypeUsleep usleep_type, int usleep_us) {
		if(VM_ATOMIC_LOAD_ACQUIRE(state) == _state_work_ready) {
			return(!terminating);
		}
		if(!usleep_us || usleep_type == _dpdk_usleep_type_rte_pause) {
			while(VM_ATOMIC_LOAD_ACQUIRE(state) != _state_work_ready) {
				if(unlikely(terminating)) {
					return(false);
				}
				rte_pause();
			}
			return(true);
		}
		if(usleep_type == _dpdk_usleep_type_rte) {
			while(VM_ATOMIC_LOAD_ACQUIRE(state) != _state_work_ready) {
				if(unlikely(terminating)) {
					return(false);
				}
				rte_delay_us_block(usleep_us);
			}
			return(true);
		}
		// Short spin catches back-to-back sub-batches (~0.2-0.4 us) without burning cycles
		// while master is sleeping in USLEEP(1) between RX bursts.
		for(int sp = 0; sp < 16; sp++) {
			rte_pause();
			if(VM_ATOMIC_LOAD_ACQUIRE(state) == _state_work_ready) {
				return(!terminating);
			}
			if(unlikely(terminating)) {
				return(false);
			}
		}
		while(VM_ATOMIC_LOAD_ACQUIRE(state) != _state_work_ready) {
			if(unlikely(terminating)) {
				return(false);
			}
			uint32_t tok = wake_slave.prepare_sleep();
			if(VM_ATOMIC_LOAD_ACQUIRE(state) != _state_work_ready && !terminating) {
				VM_ATOMIC_STORE_RELAXED(slave_sleeping, 1);
				wake_slave.sleep_if_marked(tok, 10000U);
				VM_ATOMIC_STORE_RELAXED(slave_sleeping, 0);
			} else {
				wake_slave.cancel_sleep();
			}
		}
		return(!terminating);
	}

	inline void slaveSignalDone() {
		VM_ATOMIC_STORE_RELEASE(state, _state_done);
		wake_master.notify();
	}

	inline void slaveSignalExit() {
		VM_ATOMIC_STORE_RELEASE(slave_exited, 1);
		wake_master.notify();
	}

	// Waits until the slave has either finished the dispatched slice (returns true) or exited
	// without taking it (returns false, in which case the caller must free the slave slice's mbufs).
	// Never returns while the slave is still executing processPacketRange(), preventing UAF on shutdown.
	inline bool masterWaitDone() {
		if(VM_ATOMIC_LOAD_ACQUIRE(state) != _state_done) {
			for(int sp = 0; sp < 4096; sp++) {
				rte_pause();
				if(VM_ATOMIC_LOAD_ACQUIRE(state) == _state_done) {
					break;
				}
				if(unlikely(hasSlaveExited())) {
					break;
				}
			}
			while(VM_ATOMIC_LOAD_ACQUIRE(state) != _state_done && !hasSlaveExited()) {
				uint32_t tok = wake_master.prepare_sleep();
				if(VM_ATOMIC_LOAD_ACQUIRE(state) != _state_done && !hasSlaveExited()) {
					wake_master.sleep_if_marked(tok, 1000U);
				} else {
					wake_master.cancel_sleep();
				}
			}
		}
		bool completed = (VM_ATOMIC_LOAD_ACQUIRE(state) == _state_done);
		VM_ATOMIC_STORE_RELAXED(state, _state_idle);
		return(completed);
	}

	inline void wakeAll() {
		wake_slave.notify_all();
		wake_master.notify_all();
	}

	inline u_int32_t getSlaveStart() const {
		return(slave_start);
	}

	inline u_int32_t getSlaveEnd() const {
		return(slave_end);
	}

private:
	char _pad0[VM_CACHELINE_SIZE];
	volatile uint32_t state;
	u_int32_t slave_start;
	u_int32_t slave_end;
	char _pad1[VM_CACHELINE_SIZE];
	volatile uint8_t slave_sleeping;
	volatile uint8_t slave_exited;
	char _pad2[VM_CACHELINE_SIZE];
	cAdaptiveWake wake_slave;
	cAdaptiveWake wake_master;
};

struct sDpdkBurstTimestampEntry {
	u_int64_t timestamp_us;
	u_int32_t pkt_count;
	u_int32_t _pad;
};

// Cache-line-isolated SPSC queue from one DPDK read thread to the worker thread.
// Stores RX burst timestamps in a compact paired SPSC ring (256 KB, L2-resident) so
// read/worker threads never touch the second cache line of rte_mbuf (dynfield at offset 104).
struct sDpdkRxToWorkerQueue {
	rte_ring *mbuf_ring;
	sDpdkBurstTimestampEntry *ts_ring;
	char _pad_prod[VM_CACHELINE_SIZE];
	volatile u_int32_t ts_write_pos;
	u_int32_t cached_ts_read_pos;
	u_int64_t ring_full_drop;
	u_int64_t count_packets_read;
	char _pad_cons[VM_CACHELINE_SIZE];
	volatile u_int32_t ts_read_pos;
	u_int32_t cached_ts_write_pos;
	u_int32_t ts_head_remaining;
	u_int64_t ts_head_timestamp_us;
	char _pad_end[VM_CACHELINE_SIZE];

	static unsigned int calcPerQueueRingSize(unsigned int total_ring_size, uint16_t nb_queues) {
		if(nb_queues < 1) {
			nb_queues = 1;
		}
		unsigned int per_queue = (total_ring_size + nb_queues - 1) / nb_queues;
		if(per_queue < 4096u) {
			per_queue = 4096u;
		}
		unsigned int pow2 = 4096u;
		while(pow2 < per_queue && pow2 < (1u << 28)) {
			pow2 <<= 1;
		}
		return(pow2);
	}

	bool init(const char *ring_name, unsigned int ring_size, int socket_id) {
		mbuf_ring = rte_ring_create(ring_name, ring_size, socket_id, RING_F_SP_ENQ | RING_F_SC_DEQ);
		if(!mbuf_ring) {
			return(false);
		}
		ts_ring = new FILE_LINE(0) sDpdkBurstTimestampEntry[DPDK_BURST_TS_RING_SIZE];
		memset(ts_ring, 0, sizeof(sDpdkBurstTimestampEntry) * DPDK_BURST_TS_RING_SIZE);
		ts_write_pos = 0;
		cached_ts_read_pos = 0;
		ts_read_pos = 0;
		cached_ts_write_pos = 0;
		ts_head_remaining = 0;
		ts_head_timestamp_us = 0;
		ring_full_drop = 0;
		count_packets_read = 0;
		return(true);
	}

	void destroy() {
		if(mbuf_ring) {
			rte_mbuf *drain_burst[64];
			unsigned int nb;
			while((nb = rte_ring_sc_dequeue_burst(mbuf_ring, (void**)drain_burst, 64, NULL)) > 0) {
				rte_pktmbuf_free_bulk(drain_burst, nb);
			}
			rte_ring_free(mbuf_ring);
			mbuf_ring = NULL;
		}
		if(ts_ring) {
			delete [] ts_ring;
			ts_ring = NULL;
		}
		ts_write_pos = 0;
		cached_ts_read_pos = 0;
		ts_read_pos = 0;
		cached_ts_write_pos = 0;
		ts_head_remaining = 0;
		ts_head_timestamp_us = 0;
	}

	inline bool peek_oldest_timestamp(u_int64_t *timestamp_us_out) {
		if(ts_head_remaining > 0) {
			*timestamp_us_out = ts_head_timestamp_us;
			return(true);
		}
		if(ts_read_pos == cached_ts_write_pos) {
			cached_ts_write_pos = VM_ATOMIC_LOAD_ACQUIRE(ts_write_pos);
			if(ts_read_pos == cached_ts_write_pos) {
				return(false);
			}
		}
		*timestamp_us_out = ts_ring[ts_read_pos & DPDK_BURST_TS_RING_MASK].timestamp_us;
		return(true);
	}

	inline bool has_ts_space() {
		u_int32_t write_pos = ts_write_pos;
		if(unlikely((u_int32_t)(write_pos - cached_ts_read_pos) >= DPDK_BURST_TS_RING_SIZE)) {
			cached_ts_read_pos = VM_ATOMIC_LOAD_ACQUIRE(ts_read_pos);
			if(unlikely((u_int32_t)(write_pos - cached_ts_read_pos) >= DPDK_BURST_TS_RING_SIZE)) {
				return(false);
			}
		}
		return(true);
	}

	inline void record_timestamp_burst(uint16_t nb_enq, u_int64_t timestamp_us) {
		u_int32_t write_pos = ts_write_pos;
		sDpdkBurstTimestampEntry &slot = ts_ring[write_pos & DPDK_BURST_TS_RING_MASK];
		slot.timestamp_us = timestamp_us;
		slot.pkt_count = nb_enq;
		VM_ATOMIC_STORE_RELEASE(ts_write_pos, write_pos + 1);
	}

	inline uint16_t enqueue_burst(rte_mbuf **pkts, uint16_t nb_rx, u_int64_t timestamp_us) {
		if(unlikely(!has_ts_space())) {
			rte_pktmbuf_free_bulk(pkts, nb_rx);
			ring_full_drop += nb_rx;
			return(0);
		}
		uint16_t nb_enq = (uint16_t)rte_ring_sp_enqueue_burst(mbuf_ring, (void *const *)pkts, nb_rx, NULL);
		if(likely(nb_enq > 0)) {
			record_timestamp_burst(nb_enq, timestamp_us);
		}
		if(unlikely(nb_enq < nb_rx)) {
			rte_pktmbuf_free_bulk(pkts + nb_enq, nb_rx - nb_enq);
			ring_full_drop += nb_rx - nb_enq;
		}
		return(nb_enq);
	}

	// Dequeue up to max_pkts mbufs whose burst timestamp <= max_timestamp_us
	// (always takes at least the oldest pending entry/remainder if max_pkts > 0),
	// recording burst timestamps compactly into runs_out[].
	inline uint16_t dequeue_burst_runs_until(rte_mbuf **pkts_out, uint16_t base_idx,
						 sDpdkBurstTimestampRun *runs_out, uint16_t &runs_count,
						 uint16_t max_pkts, u_int64_t max_timestamp_us) {
		uint16_t collected = 0;
		u_int32_t read_pos = ts_read_pos;
		u_int32_t write_pos = cached_ts_write_pos;
		if(ts_head_remaining > 0) {
			uint16_t take = (uint16_t)MIN((u_int32_t)max_pkts, ts_head_remaining);
			collected = take;
			ts_head_remaining -= take;
			sDpdkBurstTimestampRun::append(runs_out, runs_count, base_idx + collected, ts_head_timestamp_us);
		}
		if(collected < max_pkts && read_pos == write_pos) {
			write_pos = VM_ATOMIC_LOAD_ACQUIRE(ts_write_pos);
			cached_ts_write_pos = write_pos;
		}
		while(collected < max_pkts && read_pos != write_pos) {
			const sDpdkBurstTimestampEntry &slot = ts_ring[read_pos & DPDK_BURST_TS_RING_MASK];
			u_int64_t entry_ts = slot.timestamp_us;
			if(collected > 0 && entry_ts > max_timestamp_us) {
				break;
			}
			u_int32_t entry_count = slot.pkt_count;
			++read_pos;
			uint16_t space = max_pkts - collected;
			if(entry_count <= space) {
				collected += (uint16_t)entry_count;
				sDpdkBurstTimestampRun::append(runs_out, runs_count, base_idx + collected, entry_ts);
			} else {
				collected += space;
				ts_head_remaining = entry_count - space;
				ts_head_timestamp_us = entry_ts;
				sDpdkBurstTimestampRun::append(runs_out, runs_count, base_idx + collected, entry_ts);
				break;
			}
		}
		if(collected == 0) {
			return(0);
		}
		// Producer always enqueues into mbuf_ring BEFORE releasing ts_write_pos, so all `collected`
		// mbufs are guaranteed to be visible in mbuf_ring.
		uint16_t nb_deq = (uint16_t)rte_ring_sc_dequeue_burst(mbuf_ring, (void**)pkts_out, collected, NULL);
		if(read_pos != ts_read_pos) {
			VM_ATOMIC_STORE_RELEASE(ts_read_pos, read_pos);
		}
		return(nb_deq);
	}
};

class cDpdkTools {
public:
	enum eTypeLcore {
		_tlc_read,
		_tlc_worker,
		_tlc_worker2
	};
public:
	cDpdkTools(bool log_warnings = false);
	void init(bool log_warnings = false);
	void setLCoresMap(bool log_warnings = false);
	int getFreeLcore(eTypeLcore type, int numa_node);
	void setUseLcore(int lcore);
	void setFreeLcore(int lcore);
	string getAllCores(bool without_main, bool detect_ht);
	string getCoresMap();
	int getMainThreadLcore();
	void getCoresForLcore(int lcore, list<int> *cores);
	string getCoresForLcore(int lcore);
	static uint16_t calcRxFreeThresh(uint16_t nb_rx_desc, uint16_t burst_size, uint16_t default_rx_free_thresh);
private:
	int getFreeLcore(map<int, bool> &main_map, int numa_node);
	bool lcoreIsUsed(int lcore);
	bool lcoreIsInAny(int lcore);
private:
	int main_thread_lcore;
	map<int, bool> read_lcores;
	map<int, bool> worker_lcores;
	map<int, bool> worker2_lcores;
	map<int, bool> used_lcores;
	string lcores_map_str;
	map<int, list<int> > lcores_map;
	volatile int _sync_lcore;
};

struct sDpdk {
	uint16_t portid;
	bool portid_set;
	bool port_started;
	uint16_t nb_rxq;
	uint16_t nb_rx_desc;
	int must_clear_promisc;
	rte_mempool *pktmbuf_pool;
	rte_eth_dev_tx_buffer *tx_buffer;
	sDpdkRxToWorkerQueue *rx_queues;
	uint16_t nb_rx_queues;
	int launched_lcores[DPDK_MAX_COUNT_RTE_READ_THREADS + 4];
	int launched_lcores_count;
	#if WORKER2_THREAD_SUPPORT
	rte_ring *worker_to_worker2_ring;
	#endif
	u_int64_t prev_ts_us;
	u_int64_t curr_ts_us;
	rte_eth_stats prev_stats;
	rte_eth_stats curr_stats;
	cDpdkTimer timer;
	ETHER_ADDR_TYPE eth_addr;
	char mac_addr[DPDK_MAC_ADDR_SIZE];
	char pci_addr[DPDK_PCI_ADDR_SIZE];
	sDpdkConfig config;
	uint64_t pps;
	uint64_t bps;
	uint64_t bpf_drop;
	uint64_t ring_full_drop;
	#if WORKER2_THREAD_SUPPORT
	uint64_t ring2_full_drop;
	#endif
	volatile bool terminating;
	int rte_read_thread_pid[DPDK_MAX_COUNT_RTE_READ_THREADS];
	int rte_worker_thread_pid;
	int rte_worker_slave_thread_pid;
	#if WORKER2_THREAD_SUPPORT
	int rte_worker2_thread_pid;
	#endif
	pstat_data rte_read_thread_pstat_data[DPDK_MAX_COUNT_RTE_READ_THREADS][2];
	pstat_data rte_worker_thread_pstat_data[2];
	pstat_data rte_worker_slave_thread_pstat_data[2];
	#if WORKER2_THREAD_SUPPORT
	pstat_data rte_worker2_thread_pstat_data[2];
	#endif
	volatile bool initialized;
	volatile int rte_threads_running;
	#if DEBUG_CYCLES
	sDpdk_cycles cycles[10];
	#endif
	bool cycles_reset;
	rte_mbuf **pkts_burst;
	sDpdkBurstTimestampRun *pkts_ts_runs;
	uint16_t pkts_ts_runs_count;
	u_int32_t *pkts_len;
	void **pb_headers;
	void **pb_packets;
	cDpdkWorkerSlaveSync *worker_slave_sync;
	u_int64_t timestamp_us;
	#if LOG_PACKETS_SUM
	u_int64_t count_packets[2];
	#endif
	u_int64_t last_stat_ipackets;
	u_int64_t last_stat_ierrors;
	u_int64_t last_stat_imissed;
	u_int64_t last_stat_nombuf;
	u_int64_t last_stat_cout_packets[2];
	u_int64_t last_stat_ring_full_drop;
	u_int64_t last_stat_ring2_full_drop;
	sDpdk() {
		memset((void*)this, 0, sizeof(*this));
		timer.initLock();
	}
	inline uint16_t dequeueRxBurst(rte_mbuf **pkts_out,
				       sDpdkBurstTimestampRun *runs_out, uint16_t &runs_count_out,
				       uint16_t max_pkts) {
		runs_count_out = 0;
		if(nb_rx_queues == 1) {
			return(rx_queues[0].dequeue_burst_runs_until(pkts_out, 0, runs_out, runs_count_out, max_pkts, UINT64_MAX));
		}
		uint16_t collected = 0;
		while(collected < max_pkts) {
			int best_q = -1;
			u_int64_t best_ts = 0;
			u_int64_t next_best_ts = UINT64_MAX;
			for(uint16_t q = 0; q < nb_rx_queues; q++) {
				u_int64_t q_ts;
				if(rx_queues[q].peek_oldest_timestamp(&q_ts)) {
					if(best_q < 0 || q_ts < best_ts) {
						if(best_q >= 0) {
							next_best_ts = best_ts;
						}
						best_q = q;
						best_ts = q_ts;
					} else if(q_ts < next_best_ts) {
						next_best_ts = q_ts;
					}
				}
			}
			if(best_q < 0) {
				break;
			}
			uint16_t nb = rx_queues[best_q].dequeue_burst_runs_until(pkts_out + collected, collected,
										 runs_out, runs_count_out,
										 max_pkts - collected, next_best_ts);
			if(unlikely(nb == 0)) {
				break;
			}
			collected += nb;
		}
		return(collected);
	}
	void processPacketRange(uint32_t range_start, uint32_t range_end, void *check_protocol_data);
	void processMbufsInPacketbuffer(uint16_t nb_rx, void *check_protocol_data);
	void destroy_rx_queues() {
		if(rx_queues) {
			for(uint16_t q = 0; q < nb_rx_queues; q++) {
				rx_queues[q].destroy();
			}
			delete [] rx_queues;
			rx_queues = NULL;
			nb_rx_queues = 0;
		}
		if(worker_slave_sync) {
			delete worker_slave_sync;
			worker_slave_sync = NULL;
		}
	}
	void worker_alloc() {
		pkts_burst = new FILE_LINE(0) rte_mbuf*[MAX_PKT_BURST];
		pkts_ts_runs = new FILE_LINE(0) sDpdkBurstTimestampRun[MAX_PKT_BURST];
		pkts_ts_runs_count = 0;
		if(!pkts_len) {
			pkts_len = new FILE_LINE(0) u_int32_t[MAX_PKT_BURST];
		}
		if(!pb_packets) {
			pb_packets = new FILE_LINE(0) void*[MAX_PKT_BURST];
		}
		if(USE_BATCH_WORKER_PATH) {
			if(!pb_headers) {
				pb_headers = new FILE_LINE(0) void*[MAX_PKT_BURST];
			}
		}
	}
	void worker_free() {
		if(pkts_len) {
			delete [] pkts_len;
			pkts_len = NULL;
		}
		if(pb_headers) {
			delete [] pb_headers;
			pb_headers = NULL;
		}
		if(pb_packets) {
			delete [] pb_packets;
			pb_packets = NULL;
		}
		if(pkts_ts_runs) {
			delete [] pkts_ts_runs;
			pkts_ts_runs = NULL;
			pkts_ts_runs_count = 0;
		}
		if(pkts_burst) {
			delete [] pkts_burst;
			pkts_burst = NULL;
		}
	}
};

struct sRteReadThreadArg {
	sDpdk *dpdk;
	int read_thread_id;
	int rxq;
};

struct sRteThreadRunningGuard {
	sRteThreadRunningGuard(sDpdk *dpdk) {
		this->dpdk = dpdk;
	}
	~sRteThreadRunningGuard() {
		__SYNC_DEC(dpdk->rte_threads_running);
	}
	sDpdk *dpdk;
};


static int rte_read_thread(void *arg);
static int rte_worker_thread(void *arg);
static int rte_worker_slave_thread(void *arg);
#if WORKER2_THREAD_SUPPORT
static int rte_worker2_thread(void *arg);
#endif
static inline void dpdk_process_packet(sDpdk *dpdk, rte_mbuf *mbuff, u_int32_t tv_sec, u_int32_t tv_usec);
static inline void dpdk_process_packet_2__std(sDpdk *dpdk, rte_mbuf *mbuff, u_int32_t tv_sec, u_int32_t tv_usec
					      #if WORKER2_THREAD_SUPPORT
					      ,bool free_mbuff
					      #endif
					      );
static inline void dpdk_process_packet_2__std_2(sDpdk *dpdk, rte_mbuf *mbuff, u_int32_t tv_sec, u_int32_t tv_usec
						#if WORKER2_THREAD_SUPPORT
						,bool free_mbuff
						#endif
						);
static inline void dpdk_process_packet_2__mbufs_in_packetbuffer(sDpdk *dpdk, rte_mbuf *mbuff, u_int32_t tv_sec, u_int32_t tv_usec
								#if WORKER2_THREAD_SUPPORT
								,bool free_mbuff
								#endif
								);
static inline void dpdk_copy_data(unsigned char *data, uint32_t maxlen, struct rte_mbuf *mbuf);
static inline uint32_t dpdk_gather_data(unsigned char *data, uint32_t maxlen, struct rte_mbuf *mbuf);
static inline u_int32_t get_len(rte_mbuf *mbuf);
static inline u_int32_t get_caplen(u_int32_t len, sDpdk *dpdk);
static int dpdk_pre_init(string *error_str);
static uint16_t portid_by_device(const char * device);
#if DPDK_ENV_CFG
static int parse_dpdk_cfg(char* dpdk_cfg,char** dargv);
#endif
static void dpdk_eval_res(int res_no, const char *cust_error, int syslog_print, string *error_str, const char *fmt, ...);
static void eth_addr_str(ETHER_ADDR_TYPE *addrp, char* mac_str, int len);
static int check_link_status(uint16_t portid, struct rte_eth_link *plink);


static volatile bool is_dpdk_eal_inited = false;
static bool dpdk_eal_has_lcore_mask = false;
static bool dpdk_eal_init_attempted = false;
static volatile int dpdk_pre_init_sync = 0;
#if DPDK_ENV_CFG
static char dpdk_cfg_buf[DPDK_CFG_MAX_LEN];
#endif

static rte_eth_conf port_conf;

#if DPDK_TIMESTAMP_IN_MBUF == 1
static rte_mbuf_dynfield timestamp_dynfield_desc;
static int timestamp_dynfield_offset = -1;
static bool is_dpdk_dynfield_inited = false;
#endif
#if HAVE_LIBDPDK_VDEV
static map<string, string> dpdk_inited_vdevs;
#endif

struct sDpdkSyncLockGuard {
	volatile int *lock;
	sDpdkSyncLockGuard(volatile int *l) : lock(l) {
		__SYNC_LOCK(*lock);
	}
	~sDpdkSyncLockGuard() {
		__SYNC_UNLOCK(*lock);
	}
};

struct sDpdkDeferredMempool {
	rte_mempool *mp;
	string device;
};

static cDpdkTools *dpdk_tools;
static vector<sDpdkDeferredMempool> dpdk_deferred_mempools;
static volatile int dpdk_deferred_mempools_sync = 0;

static string dpdk_make_mbuf_pool_name(const char *device) {
	string base = string(MBUF_POOL_NAME) + "_" + device;
	if(base.size() >= RTE_MEMPOOL_NAMESIZE) {
		base.resize(RTE_MEMPOOL_NAMESIZE - 1);
	}
	if(!rte_mempool_lookup(base.c_str())) {
		return(base);
	}
	static unsigned int pool_gen = 0;
	for(unsigned int attempt = 0; attempt < 1000; attempt++) {
		string suffix = "_" + intToString(++pool_gen);
		size_t max_prefix = (RTE_MEMPOOL_NAMESIZE - 1 > suffix.size()) ? (RTE_MEMPOOL_NAMESIZE - 1 - suffix.size()) : 0;
		string candidate = base.substr(0, max_prefix) + suffix;
		if(!rte_mempool_lookup(candidate.c_str())) {
			return(candidate);
		}
	}
	return(base);
}


sDpdkHandle *create_dpdk_handle() {
	return(new sDpdk);
}


void destroy_dpdk_handle(sDpdkHandle *dpdk) {
	dpdk->terminating = true;
	if(dpdk->worker_slave_sync) {
		dpdk->worker_slave_sync->wakeAll();
	}
	u_int64_t wait_start = getTimeMS_rdtsc();
	while(ATOMIC_LOAD(dpdk->rte_threads_running) > 0) {
		if(getTimeMS_rdtsc() > wait_start + 2000) {
			syslog(LOG_ERR, "DPDK - rte threads not terminated (%s)", dpdk->config.device);
			return;
		}
		if(dpdk->worker_slave_sync) {
			dpdk->worker_slave_sync->wakeAll();
		}
		USLEEP(1000);
	}
	for(int i = 0; i < dpdk->launched_lcores_count; i++) {
		int lcore_id = dpdk->launched_lcores[i];
		rte_eal_wait_lcore(lcore_id);
		if(dpdk_tools) {
			dpdk_tools->setFreeLcore(lcore_id);
		}
	}
	dpdk->launched_lcores_count = 0;
	dpdk->worker_free();
	dpdk->destroy_rx_queues();
	if(dpdk->portid_set) {
		if(dpdk->must_clear_promisc) {
			rte_eth_promiscuous_disable(dpdk->portid);
		}
		if(dpdk->port_started) {
			rte_eth_dev_stop(dpdk->portid);
			dpdk->port_started = false;
		}
		extern int hot_restarting;
		if(!hot_restarting && is_terminating_without_error()) {
			rte_eth_dev_close(dpdk->portid);
		}
	}
	if(dpdk->tx_buffer) {
		rte_free(dpdk->tx_buffer);
		dpdk->tx_buffer = NULL;
	}
	if(dpdk->pktmbuf_pool) {
		if((!dpdk->initialized || !opt_dpdk_mbufs_in_packetbuffer) &&
		   rte_mempool_in_use_count(dpdk->pktmbuf_pool) == 0) {
			rte_mempool_free(dpdk->pktmbuf_pool);
		} else {
			sDpdkDeferredMempool deferred;
			deferred.mp = dpdk->pktmbuf_pool;
			deferred.device = dpdk->config.device;
			__SYNC_LOCK(dpdk_deferred_mempools_sync);
			dpdk_deferred_mempools.push_back(deferred);
			__SYNC_UNLOCK(dpdk_deferred_mempools_sync);
		}
		dpdk->pktmbuf_pool = NULL;
	}
	delete dpdk;
}


int dpdk_activate(sDpdkConfig *config, sDpdk *dpdk, std::string *error) {
	int ret = PCAP_ERROR;
	uint16_t nb_ports = 0;
	uint16_t portid = DPDK_PORTID_MAX;
	struct rte_eth_rxconf rxq_conf;
	struct rte_eth_txconf txq_conf;
	port_conf.rxmode.offloads = 0;
	// port_conf.rxmode.split_hdr_size = 0; // obsolete
	port_conf.txmode.mq_mode = RTE_ETH_MQ_TX_NONE;
	port_conf.txmode.offloads = 0;
	struct rte_eth_conf local_port_conf = port_conf;
	struct rte_eth_dev_info dev_info;
	int is_port_up = 0;
	struct rte_eth_link link;
	
	//init EAL; fail if we have insufficient permission
	bool is_dpdk_eal_inited_old = VM_ATOMIC_LOAD_ACQUIRE(is_dpdk_eal_inited);
	ret = dpdk_pre_init(error);
	if(ret > 0 && !is_dpdk_eal_inited_old && VM_ATOMIC_LOAD_ACQUIRE(is_dpdk_eal_inited)) {
		config->init_in_activate = true;
	} else if(ret < 0) {
		return(PCAP_ERROR);
	} else if(ret == 0) {
		*error = "DPDK is not available on this machine";
		return(PCAP_ERROR_NO_SUCH_DEVICE);
	}
	ret = dpdk->timer.init(true);
	dpdk_eval_res(ret, NULL, 2, error,
		      "dpdk_activate(%s) - dpdk_init_timer",
		      config->device);
	if(ret < 0) {
		return(PCAP_ERROR);
	}
	nb_ports = rte_eth_dev_count_avail();
	if(nb_ports == 0) {
		dpdk_eval_res(0, "no ethernet ports", 2, error,
			      "dpdk_activate(%s) - rte_eth_dev_count_avail",
			      config->device);
		return(PCAP_ERROR);
	}
	if(opt_dpdk_vdev.size()) {
		ret = rte_eth_dev_get_port_by_name(config->device, &portid);
		dpdk_eval_res(ret, NULL, 2, error,
			      "dpdk_activate(%s) - rte_eth_dev_get_port_by_name(%s)",
			      config->device,
			      config->device);
	} else {
		ret = -1;
	}
	if(ret < 0) {
		portid = portid_by_device(config->device);
		if(portid == DPDK_PORTID_MAX) {
			dpdk_eval_res(0, "portid is invalid", 2, error,
				      "dpdk_activate(%s) - portid_by_device(%s)",
				      config->device,
				      config->device);
			return(PCAP_ERROR_NO_SUCH_DEVICE);
		}
	}
	int numa_node = rte_eth_dev_socket_id(portid);
	dpdk_eval_res(numa_node < 0 ? -rte_errno : 0, NULL, 2, error,
		      "dpdk_activate(%s) - rte_eth_dev_socket_id(%i) - rslt (numa_node): %i",
		      config->device,
		      portid,
		      numa_node);
	dpdk->portid = portid;
	dpdk->portid_set = true;
	strncpy(dpdk->config.device, config->device, sizeof(dpdk->config.device) - 1);
	dpdk->config.device[sizeof(dpdk->config.device) - 1] = '\0';
	if(config->snapshot <= 0 || config->snapshot > MAXIMUM_SNAPLEN) {
		config->snapshot = MAXIMUM_SNAPLEN;
	}
	// create or reuse deferred mbuf pool (e.g. for PMDs retaining RX mbufs across dev_stop)
	dpdk->pktmbuf_pool = NULL;
	{
		int sock_id = rte_socket_id();
		__SYNC_LOCK(dpdk_deferred_mempools_sync);
		for(size_t i = 0; i < dpdk_deferred_mempools.size(); i++) {
			rte_mempool *mp = dpdk_deferred_mempools[i].mp;
			if(mp && dpdk_deferred_mempools[i].device == config->device &&
			   mp->size == (uint32_t)DPDK_NB_MBUFS &&
			   mp->cache_size == (uint32_t)MEMPOOL_CACHE_SIZE &&
			   mp->socket_id == sock_id &&
			   rte_pktmbuf_data_room_size(mp) == (uint16_t)DPDK_MBUF_SIZE) {
				dpdk->pktmbuf_pool = mp;
				dpdk_deferred_mempools.erase(dpdk_deferred_mempools.begin() + i);
				break;
			}
		}
		__SYNC_UNLOCK(dpdk_deferred_mempools_sync);
	}
	if(dpdk->pktmbuf_pool == NULL) {
		string pool_name = dpdk_make_mbuf_pool_name(config->device);
		dpdk->pktmbuf_pool = rte_pktmbuf_pool_create(pool_name.c_str(), DPDK_NB_MBUFS,
							     MEMPOOL_CACHE_SIZE, 0, DPDK_MBUF_SIZE,
							     rte_socket_id());
		dpdk_eval_res(dpdk->pktmbuf_pool == NULL ? -rte_errno : 0, dpdk->pktmbuf_pool == NULL && !rte_errno ? "failed allocation mbuf pool" : NULL, 2, error,
			      "dpdk_activate(%s) - rte_pktmbuf_pool_create",
			      config->device);
		if(dpdk->pktmbuf_pool == NULL) {
			return(PCAP_ERROR);
		}
	}
	// config dev
	ret = rte_eth_dev_info_get(portid, &dev_info);
	dpdk_eval_res(ret, NULL, 2, error,
		      "dpdk_activate(%s) - rte_eth_dev_info_get(%i)",
		      config->device,
		      portid);
	if(ret < 0) {
		return(PCAP_ERROR);
	}
	if(dev_info.tx_offload_capa & RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE) {
		local_port_conf.txmode.offloads |= RTE_ETH_TX_OFFLOAD_MBUF_FAST_FREE;
	}
	extern int opt_dpdk_nb_rxq;
	extern bool opt_dpdk_nb_rxq_rss;
	uint16_t nb_rxq = opt_dpdk_nb_rxq > 0 ? opt_dpdk_nb_rxq : 1;
	if(nb_rxq > 1) {
		if(opt_dpdk_nb_rxq_rss) {
			local_port_conf.rxmode.mq_mode = RTE_ETH_MQ_RX_RSS;
			local_port_conf.rx_adv_conf.rss_conf.rss_hf = dev_info.flow_type_rss_offloads & (RTE_ETH_RSS_IP | RTE_ETH_RSS_UDP | RTE_ETH_RSS_TCP);
		}
	}
	ret = rte_eth_dev_configure(portid, nb_rxq, 1, &local_port_conf);
	dpdk_eval_res(ret, NULL, 2, error,
		      "dpdk_activate(%s) - rte_eth_dev_configure(portid:%i, nb_rxq:%i, nb_txq:%i)",
		      config->device,
		      portid, nb_rxq, 1);
	if(ret < 0) {
		return(PCAP_ERROR);
	}
	// adjust rx tx
	extern int opt_dpdk_nb_rx;
	extern int opt_dpdk_nb_tx;
	uint16_t nb_rx = opt_dpdk_nb_rx;
	uint16_t nb_tx = opt_dpdk_nb_tx;
	ret = rte_eth_dev_adjust_nb_rx_tx_desc(portid, &nb_rx, &nb_tx);
	dpdk_eval_res(ret, NULL, 2, error,
		      "dpdk_activate(%s) - rte_eth_dev_adjust_nb_rx_tx_desc(%i)",
		      config->device,
		      portid);
	if(ret < 0) {
		return(PCAP_ERROR);
	}
	// get MAC addr
	rte_eth_macaddr_get(portid, &(dpdk->eth_addr));
	eth_addr_str(&(dpdk->eth_addr), dpdk->mac_addr, DPDK_MAC_ADDR_SIZE-1);
	dpdk->nb_rxq = nb_rxq;
	dpdk->nb_rx_desc = nb_rx;
	// init RX queues
	for(uint16_t q = 0; q < nb_rxq; q++) {
		rxq_conf = dev_info.default_rxconf;
		rxq_conf.offloads = local_port_conf.rxmode.offloads;
		rxq_conf.rx_free_thresh = cDpdkTools::calcRxFreeThresh(nb_rx, MAX_PKT_BURST, dev_info.default_rxconf.rx_free_thresh);
		ret = rte_eth_rx_queue_setup(portid, q, nb_rx,
					     rte_eth_dev_socket_id(portid),
					     &rxq_conf,
					     dpdk->pktmbuf_pool);
		dpdk_eval_res(ret, NULL, 2, error,
			      "dpdk_activate(%s) - rte_eth_rx_queue_setup(queue:%i, nb_rx: %i, rx_free_thresh: %i)",
			      config->device, q, nb_rx, rxq_conf.rx_free_thresh);
		if(ret < 0) {
			return(PCAP_ERROR);
		}
	}
	dpdk_free_deferred_mempools();
	// init one TX queue
	txq_conf = dev_info.default_txconf;
	txq_conf.offloads = local_port_conf.txmode.offloads;
	ret = rte_eth_tx_queue_setup(portid, 0, nb_tx,
				     rte_eth_dev_socket_id(portid),
				     &txq_conf);
	dpdk_eval_res(ret, NULL, 2, error,
		      "dpdk_activate(%s) - rte_eth_tx_queue_setup(%i)",
		      config->device,
		      portid);
	if(ret < 0) {
		return(PCAP_ERROR);
	}
	// Initialize TX buffers
	dpdk->tx_buffer = (rte_eth_dev_tx_buffer*)rte_zmalloc_socket(DPDK_TX_BUF_NAME,
								     RTE_ETH_TX_BUFFER_SIZE(MAX_PKT_BURST), 0,
								     rte_eth_dev_socket_id(portid));
	dpdk_eval_res(dpdk->tx_buffer == NULL ? -rte_errno : 0, NULL, 2, error,
		      "dpdk_activate(%s) - rte_zmalloc_socket",
		      config->device);
	if(dpdk->tx_buffer == NULL) {
		return(PCAP_ERROR);
	}
	ret = rte_eth_tx_buffer_init(dpdk->tx_buffer, MAX_PKT_BURST);
	dpdk_eval_res(ret, NULL, 2, error,
		      "dpdk_activate(%s) - rte_eth_tx_buffer_init",
		      config->device);
	if(ret < 0) {
		return(PCAP_ERROR);
	}
	if(config->type_worker_thread != _dpdk_twt_na) {
		uint16_t nb_rx_queues = config->type_read_thread == _dpdk_trt_rte ? count_rte_read_threads() : 1;
		unsigned int per_queue_ring_size = sDpdkRxToWorkerQueue::calcPerQueueRingSize(RING_SIZE, nb_rx_queues);
		dpdk->rx_queues = new FILE_LINE(0) sDpdkRxToWorkerQueue[nb_rx_queues];
		memset((void*)dpdk->rx_queues, 0, sizeof(sDpdkRxToWorkerQueue) * nb_rx_queues);
		dpdk->nb_rx_queues = nb_rx_queues;
		for(uint16_t q = 0; q < nb_rx_queues; q++) {
			string ring_name = string("rx_to_worker_") + intToString(q) + "_" + config->device;
			bool init_ok = dpdk->rx_queues[q].init(ring_name.c_str(), per_queue_ring_size, rte_socket_id());
			dpdk_eval_res(!init_ok ? -rte_errno : 0, NULL, 2, error,
				      "dpdk_activate(%s) - rte_ring_create(%s, size:%u)",
				      config->device, ring_name.c_str(), per_queue_ring_size);
			if(!init_ok) {
				return(PCAP_ERROR);
			}
		}
	}
	#if WORKER2_THREAD_SUPPORT
	if(config->type_worker_thread == _dpdk_twt_rte && config->type_worker2_thread == _dpdk_tw2t_rte) {
		dpdk->worker_to_worker2_ring = rte_ring_create((string("worker_to_worker2") + "_" + config->device).c_str(), RING_SIZE, rte_socket_id(), RING_F_SP_ENQ | RING_F_SC_DEQ);
		dpdk_eval_res(dpdk->worker_to_worker2_ring == NULL ? -rte_errno : 0, NULL, 2, error,
			      "dpdk_activate(%s) - rte_ring_create(worker_to_worker2)",
			      config->device);
		if(dpdk->worker_to_worker2_ring == NULL) {
			return(PCAP_ERROR);
		}
	}
	#endif
	dpdk->config = *config;
	if(config->type_worker_thread == _dpdk_twt_rte &&
	   ENABLE_WORKER_SLAVE) {
		dpdk->worker_slave_sync = new FILE_LINE(0) cDpdkWorkerSlaveSync();
	}
	if(config->type_worker_thread == _dpdk_twt_rte) {
		int lcore_id = dpdk_tools->getFreeLcore(cDpdkTools::_tlc_worker, numa_node);
		dpdk_eval_res(lcore_id, lcore_id < 0 ? "not available free lcore for worker thread" : NULL, 2, error,
			      "dpdk_activate(%s) - getFreeLcore(cDpdkTools::_tlc_worker)",
			      config->device);
		if(lcore_id < 0) {
			return(PCAP_ERROR);
		} else {
			__SYNC_INC(dpdk->rte_threads_running);
			ret = rte_eal_remote_launch(rte_worker_thread, dpdk, lcore_id);
			string cores_info;
			if(ret >= 0) {
				cores_info = dpdk_tools->getCoresForLcore(lcore_id);
				if(!cores_info.empty()) {
					cores_info = "/" + cores_info;
				}
			}
			dpdk_eval_res(ret, NULL, 2, error,
				      "dpdk_activate(%s) - rte_eal_remote_launch(%i%s) / worker",
				      config->device,
				      lcore_id,
				      cores_info.c_str());
			if(ret < 0) {
				__SYNC_DEC(dpdk->rte_threads_running);
				return(PCAP_ERROR);
			}
			dpdk_tools->setUseLcore(lcore_id);
			if(dpdk->launched_lcores_count < (int)(sizeof(dpdk->launched_lcores) / sizeof(dpdk->launched_lcores[0]))) {
				dpdk->launched_lcores[dpdk->launched_lcores_count++] = lcore_id;
			}
		}
	}
	if(config->type_worker_thread == _dpdk_twt_rte &&
	   ENABLE_WORKER_SLAVE) {
		int lcore_id = dpdk_tools->getFreeLcore(cDpdkTools::_tlc_worker, numa_node);
		dpdk_eval_res(lcore_id, lcore_id < 0 ? "not available free lcore for worker slave thread" : NULL, 2, error,
			      "dpdk_activate(%s) - getFreeLcore(cDpdkTools::_tlc_worker)",
			      config->device);
		if(lcore_id < 0) {
			if(dpdk->worker_slave_sync) {
				dpdk->worker_slave_sync->slaveSignalExit();
			}
			return(PCAP_ERROR);
		} else {
			__SYNC_INC(dpdk->rte_threads_running);
			ret = rte_eal_remote_launch(rte_worker_slave_thread, dpdk, lcore_id);
			string cores_info;
			if(ret >= 0) {
				cores_info = dpdk_tools->getCoresForLcore(lcore_id);
				if(!cores_info.empty()) {
					cores_info = "/" + cores_info;
				}
			}
			dpdk_eval_res(ret, NULL, 2, error,
				      "dpdk_activate(%s) - rte_eal_remote_launch(%i%s) / worker slave",
				      config->device,
				      lcore_id,
				      cores_info.c_str());
			if(ret < 0) {
				__SYNC_DEC(dpdk->rte_threads_running);
				if(dpdk->worker_slave_sync) {
					dpdk->worker_slave_sync->slaveSignalExit();
				}
				return(PCAP_ERROR);
			}
			dpdk_tools->setUseLcore(lcore_id);
			if(dpdk->launched_lcores_count < (int)(sizeof(dpdk->launched_lcores) / sizeof(dpdk->launched_lcores[0]))) {
				dpdk->launched_lcores[dpdk->launched_lcores_count++] = lcore_id;
			}
		}
	}
	#if WORKER2_THREAD_SUPPORT
	if(config->type_worker2_thread == _dpdk_tw2t_rte) {
		int lcore_id = dpdk->tools->getFreeLcore(cDpdkTools::_tlc_worker2, numa_node);
		dpdk_eval_res(lcore_id, lcore_id < 0 ? "not available free lcore for worker2 thread" : NULL, 2, error,
			      "dpdk_activate(%s) - getFreeLcore(cDpdkTools::_tlc_worker2)",
			      config->device);
		if(lcore_id < 0) {
			return(PCAP_ERROR);
		} else {
			ret = rte_eal_remote_launch(rte_worker2_thread, dpdk, lcore_id);
			string cores_info;
			if(ret >= 0) {
				cores_info = dpdk_tools->getCoresForLcore(lcore_id);
				if(!cores_info.empty()) {
					cores_info = "/" + cores_info;
				}
			}
			dpdk_eval_res(ret, NULL, 2, error,
				      "dpdk_activate(%s) - rte_eal_remote_launch(%i%s) / worker 2",
				      config->device,
				      lcore_id,
				      cores_info.c_str());
			if(ret < 0) {
				return(PCAP_ERROR);
			}
			dpdk->tools->setUseLcore(lcore_id);
		}
	}
	#endif
	if(config->type_read_thread == _dpdk_trt_rte) {
		u_int16_t nb_rte_read_threads = dpdk->rx_queues ? count_rte_read_threads() : 1;
		for(uint16_t rte_read_thread_id = 0; rte_read_thread_id < nb_rte_read_threads; rte_read_thread_id++) {
			int lcore_id = dpdk_tools->getFreeLcore(cDpdkTools::_tlc_read, numa_node);
			dpdk_eval_res(lcore_id, lcore_id < 0 ? "not available free lcore for read thread" : NULL, 2, error,
				      "dpdk_activate(%s) - getFreeLcore(cDpdkTools::_tlc_read)",
				      config->device);
			if(lcore_id < 0) {
				return(PCAP_ERROR);
			}
			sRteReadThreadArg *arg = new FILE_LINE(0) sRteReadThreadArg;
			arg->dpdk = dpdk;
			arg->read_thread_id = rte_read_thread_id;
			arg->rxq = nb_rte_read_threads > 1 ? rte_read_thread_id : -1;
			#if TEST_RTE_READ_MULTI_THREADS
			arg->rxq = 0;
			#endif
			syslog(LOG_INFO, "DPDK: Launching read thread %d on lcore %d with rxq %d", 
				   rte_read_thread_id, lcore_id, arg->rxq);
			__SYNC_INC(dpdk->rte_threads_running);
			ret = rte_eal_remote_launch(rte_read_thread, arg, lcore_id);
			string cores_info;
			if(ret >= 0) {
				cores_info = dpdk_tools->getCoresForLcore(lcore_id);
				if(!cores_info.empty()) {
					cores_info = "/" + cores_info;
				}
			}
			dpdk_eval_res(ret, NULL, 2, error,
				      "dpdk_activate(%s) - rte_eal_remote_launch(%i%s) / read",
				      config->device,
				      lcore_id,
				      cores_info.c_str());
			if(ret < 0) {
				__SYNC_DEC(dpdk->rte_threads_running);
				delete arg;
				return(PCAP_ERROR);
			}
			dpdk_tools->setUseLcore(lcore_id);
			if(dpdk->launched_lcores_count < (int)(sizeof(dpdk->launched_lcores) / sizeof(dpdk->launched_lcores[0]))) {
				dpdk->launched_lcores[dpdk->launched_lcores_count++] = lcore_id;
			}
		}
	}
	if(opt_dpdk_mtu) {
		ret = rte_eth_dev_set_mtu(portid, opt_dpdk_mtu);
		dpdk_eval_res(ret, NULL, 2, error,
			      "dpdk_activate(%s) - rte_eth_dev_set_mtu",
			      config->device);
		if(ret < 0) {
			return(PCAP_ERROR);
		}
	}
	// Start device
	ret = rte_eth_dev_start(portid);
	dpdk_eval_res(ret, NULL, 2, error,
		      "dpdk_activate(%s) - rte_eth_dev_start(%i)",
		      config->device,
		      portid);
	if(ret < 0) {
		return(PCAP_ERROR);
	}
	dpdk->port_started = true;
	// set promiscuous mode
	if(config->promisc) {
		dpdk->must_clear_promisc=1;
		rte_eth_promiscuous_enable(portid);
	}
	// check link status
	for(int i = 0; i < (opt_dpdk_vdev.size() ? 2 : 1); i++) {
		if(i == 1) {
			if(opt_dpdk_vdev.size()) {
				ret = rte_eth_dev_set_link_up(portid);
				dpdk_eval_res(ret, NULL, 2, error,
					      "dpdk_activate(%s) - rte_eth_dev_set_link_up(%i)",
					      config->device,
					      portid);
			} else {
				break;
			}
		}
		is_port_up = check_link_status(portid, &link);
		dpdk_eval_res(is_port_up, is_port_up == 0 ? "link is down" : NULL, 2, error,
			      "dpdk_activate(%s) - check_link_status(%i)",
			      config->device,
			      portid);
		if(is_port_up) {
			break;
		}
	}
	if(!is_port_up) {
		return(PCAP_ERROR_IFACE_NOT_UP);
	}
	if(nb_rxq > 1 && opt_dpdk_nb_rxq_rss) {
		struct rte_eth_rss_conf rss_conf;
		memset(&rss_conf, 0, sizeof(rss_conf));
		ret = rte_eth_dev_rss_hash_conf_get(portid, &rss_conf);
		if(ret == 0) {
			syslog(LOG_INFO, "DPDK RSS: Active RSS hash functions after start: 0x%lx", (unsigned long)rss_conf.rss_hf);
			if(rss_conf.rss_hf == 0) {
				syslog(LOG_WARNING, "DPDK RSS: WARNING! RSS is not active despite configuration!");
			}
		} else {
			syslog(LOG_WARNING, "DPDK RSS: Failed to get RSS configuration: %d", ret);
		}
	}
	// reset statistics
	dpdk_reset_statistics(dpdk, true);
	/*
	// format pcap_t
	pd->portid = portid;
	p->fd = pd->portid;
	if(p->snapshot <=0 || p->snapshot> MAXIMUM_SNAPLEN)
	{
		p->snapshot = MAXIMUM_SNAPLEN;
	}
	p->linktype = DLT_EN10MB; // Ethernet, the 10MB is historical.
	p->selectable_fd = p->fd;
	p->read_op = pcap_dpdk_dispatch;
	p->inject_op = pcap_dpdk_inject;
	// using pcap_filter currently, though DPDK provides their own BPF function. Because DPDK BPF needs load a ELF file as a filter.
	p->setfilter_op = install_bpf_program;
	p->setdirection_op = NULL;
	p->set_datalink_op = NULL;
	p->getnonblock_op = pcap_dpdk_getnonblock;
	p->setnonblock_op = pcap_dpdk_setnonblock;
	p->stats_op = pcap_dpdk_stats;
	p->cleanup_op = pcap_dpdk_close;
	p->breakloop_op = pcap_breakloop_common;
	// set default timeout
	pd->required_select_timeout.tv_sec = 0;
	pd->required_select_timeout.tv_usec = DPDK_DEF_MIN_SLEEP_MS*1000;
	p->required_select_timeout = &pd->required_select_timeout;
	*/
	
	rte_eth_dev_get_name_by_port(portid,dpdk->pci_addr);
	syslog(LOG_INFO, "DPDK - Port %d device: %s, MAC:%s, PCI:%s\n", 
	       portid, config->device, dpdk->mac_addr, dpdk->pci_addr);
	syslog(LOG_INFO, "DPDK - Port %d Link Up. Speed %u Mbps - %s\n",
	       portid, link.link_speed,
	       (link.link_duplex == RTE_ETH_LINK_FULL_DUPLEX) ? ("full-duplex") : ("half-duplex\n"));
	
	return(0);
}


int dpdk_do_pre_init(std::string *error) {
	return(dpdk_pre_init(error));
}


void dpdk_set_initialized(sDpdkHandle *dpdk) {
	if(dpdk->config.type_read_thread == _dpdk_trt_rte) {
		dpdk_reset_statistics(dpdk, true);
	}
	__sync_synchronize();
	dpdk->initialized = true;
}


void dpdk_reset_statistics(sDpdkHandle *dpdk, bool flush_buffer) {
	if(flush_buffer) {
		uint16_t nb_rxq = dpdk->nb_rxq > 0 ? dpdk->nb_rxq : 1;
		uint32_t max_drain_pkts = (dpdk->nb_rx_desc > 0 ? (uint32_t)dpdk->nb_rx_desc : 4096u) * 2u;
		rte_mbuf *pkts_burst[MAX_PKT_BURST];
		for(uint16_t q = 0; q < nb_rxq; q++) {
			uint32_t drained_pkts = 0;
			u_int16_t nb_rx;
			while(drained_pkts < max_drain_pkts &&
			      (nb_rx = rte_eth_rx_burst(dpdk->portid, q, pkts_burst, MAX_PKT_BURST)) > 0) {
				for(u_int16_t i = 0; i < nb_rx; i++) {
					rte_pktmbuf_free(pkts_burst[i]);
				}
				drained_pkts += nb_rx;
			}
		}
	}
	rte_eth_stats_reset(dpdk->portid);
	dpdk->prev_ts_us = dpdk->timer.getTimestampUs();
	rte_eth_stats_get(dpdk->portid, &(dpdk->prev_stats));
}


int dpdk_read_proc(sDpdk *dpdk) {
	rte_mbuf *pkts_burst[MAX_PKT_BURST];
	u_int64_t timestamp_us;
	uint16_t nb_rxq = dpdk->nb_rxq > 0 ? dpdk->nb_rxq : 1;
	if(dpdk->rx_queues) {
		sDpdkRxToWorkerQueue *rx_queue = &dpdk->rx_queues[0];
		int nb_rx_sum = 0;
		cDpdkIdleWait idle_wait(dpdk->config.read_usleep_if_no_packet, dpdk->config.read_usleep_type, cDpdkIdleWait::READ_MAX_IDLE_SLEEP_US);
		for(int i = 0; i < dpdk->config.iterations_per_call && !dpdk->terminating; i++) {
			uint32_t iter_rx_total = 0;
			for(uint16_t q = 0; q < nb_rxq; q++) {
				int nb_rx = (int)rte_eth_rx_burst(dpdk->portid, q, pkts_burst, MAX_PKT_BURST);
				if(likely(nb_rx)) {
					timestamp_us = dpdk->timer.getTimestampUs();
					rx_queue->enqueue_burst(pkts_burst, (uint16_t)nb_rx, timestamp_us);
					iter_rx_total += (uint32_t)nb_rx;
					nb_rx_sum += nb_rx;
				}
			}
			if(likely(iter_rx_total > 0)) {
				idle_wait.onPackets(iter_rx_total);
			} else {
				idle_wait.wait();
			}
		}
		return(nb_rx_sum);
	} else {
		int nb_rx_sum = 0;
		for(uint16_t q = 0; q < nb_rxq; q++) {
			int nb_rx = (int)rte_eth_rx_burst(dpdk->portid, q, pkts_burst, MAX_PKT_BURST);
			if(likely(nb_rx)) {
				timestamp_us = dpdk->timer.getTimestampUs();
				u_int32_t tv_sec = (u_int32_t)(timestamp_us / 1000000ULL);
				u_int32_t tv_usec = (u_int32_t)(timestamp_us % 1000000ULL);
				for(int i = 0; i < nb_rx; i++) {
					dpdk_process_packet(dpdk, pkts_burst[i], tv_sec, tv_usec);
				}
				nb_rx_sum += nb_rx;
			}
		}
		return(nb_rx_sum);
	}
}


int dpdk_worker_proc(sDpdk *dpdk) {
	#if DEBUG_CYCLES
	dpdk->cycles[9].setBegin();
	#endif
	rte_mbuf *pkts_burst[MAX_PKT_BURST];
	sDpdkBurstTimestampRun pkts_ts_runs[MAX_PKT_BURST];
	uint16_t runs_count = 0;
	int nb_rx = (int)dpdk->dequeueRxBurst(pkts_burst, pkts_ts_runs, runs_count, MAX_PKT_BURST);
	if(likely(nb_rx)) {
		uint16_t run_idx = 0;
		for(int i = 0; i < nb_rx; i++) {
			if(unlikely(dpdk->terminating)) {
				rte_pktmbuf_free_bulk(&pkts_burst[i], nb_rx - i);
				break;
			}
			while(unlikely((uint16_t)i >= pkts_ts_runs[run_idx].end_idx)) {
				++run_idx;
			}
			dpdk_process_packet(dpdk, pkts_burst[i], pkts_ts_runs[run_idx].tv_sec, pkts_ts_runs[run_idx].tv_usec);
		}
	}
	#if DEBUG_CYCLES
	dpdk->cycles[9].setEnd();
	#endif
	return(nb_rx);
}


int pcap_dpdk_stats(sDpdk *dpdk, pcap_stat *ps, string *str_out) {
	dpdk->curr_ts_us = dpdk->timer.getTimestampUs();
	rte_eth_stats_get(dpdk->portid,&(dpdk->curr_stats));
	if(ps) {
		ps->ps_recv = dpdk->curr_stats.ipackets;
		ps->ps_drop = dpdk->curr_stats.rx_nombuf + (opt_dpdk_ignore_ierrors ? 0 : dpdk->curr_stats.ierrors) + dpdk->bpf_drop;
		ps->ps_ifdrop = dpdk->curr_stats.imissed;
	}
	uint64_t delta_pkt = dpdk->curr_stats.ipackets - dpdk->prev_stats.ipackets;
	uint64_t delta_usec = dpdk->curr_ts_us > dpdk->prev_ts_us ? dpdk->curr_ts_us - dpdk->prev_ts_us : 0;
	uint64_t delta_bit = (dpdk->curr_stats.ibytes-dpdk->prev_stats.ibytes)*8;
	dpdk->pps = delta_usec ? (uint64_t)(delta_pkt*1e6f/delta_usec) : 0;
	dpdk->bps = delta_usec ? (uint64_t)(delta_bit*1e6f/delta_usec) : 0;
	if(str_out) {
		ostringstream outStr;
		outStr << fixed
		       << "DPDK "
		       << dpdk->config.device
		       << " portid " << dpdk->portid
		       << " ["
		       << setprecision(2) << dpdk->bps/1e6f << "Mb/s"
		       << "; packets: " << (dpdk->curr_stats.ipackets - dpdk->last_stat_ipackets);
		if(!opt_dpdk_ignore_ierrors &&
		   dpdk->curr_stats.ierrors > dpdk->last_stat_ierrors) {
			outStr << "; errors: " << (dpdk->curr_stats.ierrors - dpdk->last_stat_ierrors);
		}
		if(dpdk->curr_stats.imissed > dpdk->last_stat_imissed) {
			outStr << "; missed: " << (dpdk->curr_stats.imissed - dpdk->last_stat_imissed);
		}
		if(dpdk->curr_stats.rx_nombuf > dpdk->last_stat_nombuf) {
			outStr << "; nombuf: " << (dpdk->curr_stats.rx_nombuf - dpdk->last_stat_nombuf);
		}
		dpdk->last_stat_ipackets = dpdk->curr_stats.ipackets;
		if(!opt_dpdk_ignore_ierrors) {
			dpdk->last_stat_ierrors = dpdk->curr_stats.ierrors;
		}
		dpdk->last_stat_imissed = dpdk->curr_stats.imissed;
		dpdk->last_stat_nombuf = dpdk->curr_stats.rx_nombuf;
		#if LOG_PACKETS_SUM
		u_int64_t packets_read_sum = dpdk->count_packets[0];
		if(dpdk->rx_queues) {
			for(uint16_t q = 0; q < dpdk->nb_rx_queues; q++) {
				packets_read_sum += dpdk->rx_queues[q].count_packets_read;
			}
		}
		if(packets_read_sum > 0) {
			outStr << "; packets_read: " << (packets_read_sum - dpdk->last_stat_cout_packets[0]);
			dpdk->last_stat_cout_packets[0] = packets_read_sum;
		}
		if(dpdk->count_packets[1] > 0) {
			outStr << "; packets_worker: " << (dpdk->count_packets[1] - dpdk->last_stat_cout_packets[1]);
			dpdk->last_stat_cout_packets[1] = dpdk->count_packets[1];
		}
		#endif
		if(dpdk->rx_queues) {
			unsigned int ring_count = 0;
			u_int64_t ring_full_drop_sum = dpdk->ring_full_drop;
			for(uint16_t q = 0; q < dpdk->nb_rx_queues; q++) {
				if(dpdk->rx_queues[q].mbuf_ring) {
					ring_count += rte_ring_count(dpdk->rx_queues[q].mbuf_ring);
				}
				ring_full_drop_sum += dpdk->rx_queues[q].ring_full_drop;
			}
			if(ring_count > 0) {
				outStr << "; ring count: " << ring_count;
			}
			if(ring_full_drop_sum > dpdk->last_stat_ring_full_drop) {
				outStr << "; ring full: " << (ring_full_drop_sum - dpdk->last_stat_ring_full_drop);
			}
			dpdk->last_stat_ring_full_drop = ring_full_drop_sum;
		}
		#if WORKER2_THREAD_SUPPORT
		if(dpdk->worker_to_worker2_ring) {
			outStr << "; ring2 count: " << rte_ring_count(dpdk->worker_to_worker2_ring);
			outStr << "; ring2 full: " << (dpdk->ring2_full_drop - dpdk->last_stat_ring2_full_drop);
			dpdk->last_stat_ring2_full_drop = dpdk->ring2_full_drop;
		}
		#endif
		#if DEBUG_EXT_STAT
		int len = rte_eth_xstats_get(dpdk->portid, NULL, 0);
		if(len < 0) {
			outStr << "; error: " << "rte_eth_xstats_get failed";
		} else {
			struct rte_eth_xstat *xstats = (rte_eth_xstat*)calloc(len, sizeof(*xstats));
			if(xstats == NULL) {
				outStr << "; error: " << "failed to calloc memory for xstats";
			} else {
				int ret = rte_eth_xstats_get(dpdk->portid, xstats, len);
				if(ret < 0 || ret > len) {
					outStr << "; error: " << "rte_eth_xstats_get failed";
				} else {
					rte_eth_xstat_name *xstats_names = (rte_eth_xstat_name*)calloc(len, sizeof(*xstats_names));
					if(xstats_names == NULL) {
						outStr << "; error: " << "failed to calloc memory for xstats_names";
					} else {
						ret = rte_eth_xstats_get_names(dpdk->portid, xstats_names, len);
						if(ret < 0 || ret > len) {
							outStr << "; error: " << "rte_eth_xstats_get_names failed";
						} else {
							for(int i = 0; i < len; i++) {
								if(xstats[i].value > 0) {
									outStr << "; " << xstats_names[i].name << ": " << xstats[i].value;
								}
							}
						}
						free(xstats_names);
					}
				}
				free(xstats);
			}
		}
		#endif
		outStr << "]";
		#if DEBUG_CYCLES
		for(unsigned i = 0; i < sizeof(dpdk->cycles) / sizeof(dpdk->cycles[0]); i++) {
			if(dpdk->cycles[i].count && 
			   (!DEBUG_CYCLES_MAX_LT_MS || 
			    dpdk->cycles[i].max * 1000000000 / dpdk->timer.getHz() > DEBUG_CYCLES_MAX_LT_MS * 1000000ul)) {
				outStr << " * C" << i 
				       << " " << dpdk->cycles[i].sum / dpdk->cycles[i].count * 1000000000 / dpdk->timer.getHz()
				       << " " << dpdk->cycles[i].min * 1000000000 / dpdk->timer.getHz()
				       << " " << dpdk->cycles[i].max * 1000000000 / dpdk->timer.getHz()
				       << endl;
			}
			dpdk->cycles[i].reset = true;
		}
		#endif
		*str_out = outStr.str();
	}
	dpdk->prev_stats = dpdk->curr_stats;
	dpdk->prev_ts_us = dpdk->timer.getTimestampUs();
	return 0;
}


sDpdkConfig *dpdk_config(sDpdk *dpdk) {
	return(&dpdk->config);
}


void dpdk_terminating(sDpdk *dpdk) {
	dpdk->terminating = true;
	if(dpdk->worker_slave_sync) {
		dpdk->worker_slave_sync->wakeAll();
	}
}

bool dpdk_rte_threads_running(sDpdk *dpdk) {
	return(ATOMIC_LOAD(dpdk->rte_threads_running) > 0);
}

void dpdk_check_params() {
	extern int opt_dpdk_nb_rxq;
	if(count_rte_read_threads() > DPDK_MAX_COUNT_RTE_READ_THREADS) {
		opt_dpdk_nb_rxq = DPDK_MAX_COUNT_RTE_READ_THREADS;
	}
}

u_int16_t count_rte_read_threads() {
	#if TEST_RTE_READ_MULTI_THREADS
	return(2);
	#endif
	extern int opt_dpdk_nb_rxq;
	extern bool opt_dpdk_rxq_per_thread;
	extern int opt_dpdk_worker_thread;
	return(opt_dpdk_worker_thread && opt_dpdk_rxq_per_thread && opt_dpdk_nb_rxq > 1 ? opt_dpdk_nb_rxq : 1);
}

double rte_read_thread_cpu_usage(sDpdk *dpdk, u_int16_t rte_read_thread_id) {
	if(!dpdk->rte_read_thread_pid[rte_read_thread_id]) {
		return(-1);
	}
	if(dpdk->rte_read_thread_pstat_data[rte_read_thread_id][0].cpu_total_time) {
		dpdk->rte_read_thread_pstat_data[rte_read_thread_id][1] = dpdk->rte_read_thread_pstat_data[rte_read_thread_id][0];
	}
	pstat_get_data(dpdk->rte_read_thread_pid[rte_read_thread_id], dpdk->rte_read_thread_pstat_data[rte_read_thread_id]);
	double ucpu_usage, scpu_usage;
	if(dpdk->rte_read_thread_pstat_data[rte_read_thread_id][0].cpu_total_time && dpdk->rte_read_thread_pstat_data[rte_read_thread_id][1].cpu_total_time) {
		pstat_calc_cpu_usage_pct(
			&dpdk->rte_read_thread_pstat_data[rte_read_thread_id][0], &dpdk->rte_read_thread_pstat_data[rte_read_thread_id][1],
			&ucpu_usage, &scpu_usage);
		return(ucpu_usage + scpu_usage);
	}
	return(-1);
}

double rte_worker_thread_cpu_usage(sDpdk *dpdk) {
	if(!dpdk->rte_worker_thread_pid) {
		return(-1);
	}
	if(dpdk->rte_worker_thread_pstat_data[0].cpu_total_time) {
		dpdk->rte_worker_thread_pstat_data[1] = dpdk->rte_worker_thread_pstat_data[0];
	}
	pstat_get_data(dpdk->rte_worker_thread_pid, dpdk->rte_worker_thread_pstat_data);
	double ucpu_usage, scpu_usage;
	if(dpdk->rte_worker_thread_pstat_data[0].cpu_total_time && dpdk->rte_worker_thread_pstat_data[1].cpu_total_time) {
		pstat_calc_cpu_usage_pct(
			&dpdk->rte_worker_thread_pstat_data[0], &dpdk->rte_worker_thread_pstat_data[1],
			&ucpu_usage, &scpu_usage);
		return(ucpu_usage + scpu_usage);
	}
	return(-1);
}

double rte_worker_slave_thread_cpu_usage(sDpdk *dpdk) {
	if(!dpdk->rte_worker_slave_thread_pid) {
		return(-1);
	}
	if(dpdk->rte_worker_slave_thread_pstat_data[0].cpu_total_time) {
		dpdk->rte_worker_slave_thread_pstat_data[1] = dpdk->rte_worker_slave_thread_pstat_data[0];
	}
	pstat_get_data(dpdk->rte_worker_slave_thread_pid, dpdk->rte_worker_slave_thread_pstat_data);
	double ucpu_usage, scpu_usage;
	if(dpdk->rte_worker_slave_thread_pstat_data[0].cpu_total_time && dpdk->rte_worker_slave_thread_pstat_data[1].cpu_total_time) {
		pstat_calc_cpu_usage_pct(
			&dpdk->rte_worker_slave_thread_pstat_data[0], &dpdk->rte_worker_slave_thread_pstat_data[1],
			&ucpu_usage, &scpu_usage);
		return(ucpu_usage + scpu_usage);
	}
	return(-1);
}

double rte_worker2_thread_cpu_usage(sDpdk *dpdk) {
	#if WORKER2_THREAD_SUPPORT
	if(!dpdk->rte_worker2_thread_pid) {
		return(-1);
	}
	if(dpdk->rte_worker2_thread_pstat_data[0].cpu_total_time) {
		dpdk->rte_worker2_thread_pstat_data[1] = dpdk->rte_worker2_thread_pstat_data[0];
	}
	pstat_get_data(dpdk->rte_worker2_thread_pid, dpdk->rte_worker2_thread_pstat_data);
	double ucpu_usage, scpu_usage;
	if(dpdk->rte_worker2_thread_pstat_data[0].cpu_total_time && dpdk->rte_worker2_thread_pstat_data[1].cpu_total_time) {
		pstat_calc_cpu_usage_pct(
			&dpdk->rte_worker2_thread_pstat_data[0], &dpdk->rte_worker2_thread_pstat_data[1],
			&ucpu_usage, &scpu_usage);
		return(ucpu_usage + scpu_usage);
	}
	#endif
	return(-1);
}


string get_dpdk_cpu_cores(bool without_main, bool detect_ht) {
	if(!VM_ATOMIC_LOAD_ACQUIRE(is_dpdk_eal_inited) &&
	   !without_main && !detect_ht && !opt_dpdk_cpu_cores.empty() && opt_dpdk_cpu_cores_map.empty()) {
		return(opt_dpdk_cpu_cores);
	}
	cDpdkTools tools;
	return(tools.getAllCores(without_main, detect_ht));
}


static int rte_read_thread(void *arg) {
	sRteReadThreadArg *rte_read_thread_arg = (sRteReadThreadArg*)arg;
	sDpdk *dpdk = rte_read_thread_arg->dpdk;
	sRteThreadRunningGuard rte_thread_running_guard(dpdk);
	int read_thread_id = rte_read_thread_arg->read_thread_id;
	int rxq = rte_read_thread_arg->rxq;
	delete rte_read_thread_arg;
	dpdk->rte_read_thread_pid[read_thread_id] = get_unix_tid();
	setpriority(PRIO_PROCESS, dpdk->rte_read_thread_pid[read_thread_id], -19);
	syslog(LOG_INFO, "DPDK - READ (rte) THREAD %i (thread_id=%d, rxq=%d)\n", 
	       dpdk->rte_read_thread_pid[read_thread_id], read_thread_id, rxq);
	threadMonitor.registerThread(dpdk->rte_read_thread_pid[read_thread_id], ("DPDK - READ (rte) - rxq=" + intToString(rxq)).c_str());
	while(!ATOMIC_LOAD(dpdk->initialized)) {
		if(dpdk->terminating) {
			threadMonitor.unregisterThread(dpdk->rte_read_thread_pid[read_thread_id]);
			return 0;
		}
		USLEEP(1000);
	}
	__sync_synchronize();
	void (*dpdk_process_packet_2)(sDpdk *dpdk, rte_mbuf *mbuff, u_int32_t tv_sec, u_int32_t tv_usec
				      #if WORKER2_THREAD_SUPPORT
				      ,bool free_mbuff
				      #endif
				      ) =
		opt_dpdk_mbufs_in_packetbuffer ?
		 dpdk_process_packet_2__mbufs_in_packetbuffer :
		 dpdk_process_packet_2__std;
	#if DPDK_ZC_SUPPORT
	extern int opt_dpdk_zc;
	if(opt_dpdk_zc && dpdk->rx_queues) {
		sDpdkRxToWorkerQueue *rx_queue = &dpdk->rx_queues[read_thread_id];
		rte_ring *zc_ring = rx_queue->mbuf_ring;
		uint16_t zc_rxq = rxq >= 0 ? (uint16_t)rxq : 0;
		rte_ring_zc_data zcd;
		uint16_t nb_zcd, nb_rx;
		cDpdkIdleWait idle_wait(dpdk->config.read_usleep_if_no_packet, dpdk->config.read_usleep_type, cDpdkIdleWait::READ_MAX_IDLE_SLEEP_US);
		while(!dpdk->terminating) {
			if(unlikely(!rx_queue->has_ts_space())) {
				++rx_queue->ring_full_drop;
				idle_wait.wait();
				continue;
			}
			nb_zcd = rte_ring_enqueue_zc_burst_start(zc_ring, MAX_PKT_BURST, &zcd, NULL);
			if(nb_zcd > 0) {
				nb_rx = rte_eth_rx_burst(dpdk->portid, zc_rxq, (rte_mbuf**)zcd.ptr1, zcd.n1);
				if(nb_rx == zcd.n1 && nb_zcd > zcd.n1) {
					nb_rx += rte_eth_rx_burst(dpdk->portid, zc_rxq, (rte_mbuf**)zcd.ptr2, nb_zcd - zcd.n1);
				}
				#if LOG_PACKETS_SUM
				rx_queue->count_packets_read += nb_rx;
				#endif
				rte_ring_enqueue_zc_finish(zc_ring, nb_rx);
				if(likely(nb_rx)) {
					rx_queue->record_timestamp_burst(nb_rx, dpdk->timer.getTimestampUs());
					idle_wait.onPackets(nb_rx);
				} else {
					idle_wait.wait();
				}
			} else {
				++rx_queue->ring_full_drop;
			}
		}
		threadMonitor.unregisterThread(dpdk->rte_read_thread_pid[read_thread_id]);
		return 0;
	}
	#endif
	cDpdkIdleWait idle_wait(dpdk->config.read_usleep_if_no_packet, dpdk->config.read_usleep_type, cDpdkIdleWait::READ_MAX_IDLE_SLEEP_US);
	if(opt_dpdk_batch_read > 1) {
		extern int opt_dpdk_nb_rxq;
		uint16_t nb_rxq = opt_dpdk_nb_rxq > 0 ? opt_dpdk_nb_rxq : 1;
		unsigned pkts_burst_cnt;
		rte_mbuf *pkts_burst[opt_dpdk_batch_read][MAX_PKT_BURST];
		uint16_t nb_rx[opt_dpdk_batch_read * nb_rxq];
		u_int64_t timestamp_us[opt_dpdk_batch_read];
		if(dpdk->rx_queues) {
			sDpdkRxToWorkerQueue *rx_queue = &dpdk->rx_queues[read_thread_id];
			uint16_t rxq_begin = rxq >= 0 ? rxq : 0;
			uint16_t rxq_end = rxq >= 0 ? rxq : nb_rxq - 1;
			uint16_t rxq_count = rxq_end - rxq_begin + 1;
			uint16_t next_q = rxq_begin;
			while(!dpdk->terminating) {
				pkts_burst_cnt = 0;
				uint32_t total_rx = 0;
				while(pkts_burst_cnt < (unsigned)opt_dpdk_batch_read) {
					bool got_any = false;
					uint16_t q_start = next_q;
					for(uint16_t qi = 0; qi < rxq_count && pkts_burst_cnt < (unsigned)opt_dpdk_batch_read; qi++) {
						uint16_t q = q_start + qi;
						if(q > rxq_end) {
							q -= rxq_count;
						}
						nb_rx[pkts_burst_cnt] = rte_eth_rx_burst(dpdk->portid, q, pkts_burst[pkts_burst_cnt], MAX_PKT_BURST);
						if(!nb_rx[pkts_burst_cnt]) {
							continue;
						}
						got_any = true;
						total_rx += nb_rx[pkts_burst_cnt];
						#if LOG_PACKETS_SUM
						rx_queue->count_packets_read += nb_rx[pkts_burst_cnt];
						#endif
						timestamp_us[pkts_burst_cnt] = dpdk->timer.getTimestampUs();
						++pkts_burst_cnt;
						next_q = (q == rxq_end) ? rxq_begin : (q + 1);
					}
					if(!got_any) {
						break;
					}
				}
				if(likely(pkts_burst_cnt)) {
					for(unsigned i = 0; i < pkts_burst_cnt; i++) {
						rx_queue->enqueue_burst(pkts_burst[i], nb_rx[i], timestamp_us[i]);
					}
					idle_wait.onPackets(total_rx);
				} else {
					idle_wait.wait();
				}
			}
		} else {
			uint16_t next_q = 0;
			while(!dpdk->terminating) {
				pkts_burst_cnt = 0;
				uint32_t total_rx = 0;
				while(pkts_burst_cnt < (unsigned)opt_dpdk_batch_read) {
					bool got_any = false;
					uint16_t q_start = next_q;
					for(uint16_t qi = 0; qi < nb_rxq && pkts_burst_cnt < (unsigned)opt_dpdk_batch_read; qi++) {
						uint16_t q = q_start + qi;
						if(q >= nb_rxq) {
							q -= nb_rxq;
						}
						nb_rx[pkts_burst_cnt] = rte_eth_rx_burst(dpdk->portid, q, pkts_burst[pkts_burst_cnt], MAX_PKT_BURST);
						if(!nb_rx[pkts_burst_cnt]) {
							continue;
						}
						got_any = true;
						total_rx += nb_rx[pkts_burst_cnt];
						#if LOG_PACKETS_SUM
						dpdk->count_packets[0] += nb_rx[pkts_burst_cnt];
						#endif
						timestamp_us[pkts_burst_cnt] = dpdk->timer.getTimestampUs();
						++pkts_burst_cnt;
						next_q = (q + 1 < nb_rxq) ? (q + 1) : 0;
					}
					if(!got_any) {
						break;
					}
				}
				if(likely(pkts_burst_cnt)) {
					for(unsigned i = 0; i < pkts_burst_cnt; i++) {
						u_int32_t tv_sec = (u_int32_t)(timestamp_us[i] / 1000000ULL);
						u_int32_t tv_usec = (u_int32_t)(timestamp_us[i] % 1000000ULL);
						for(u_int16_t j = 0; j < nb_rx[i]; j++) {
							dpdk_process_packet_2(dpdk, pkts_burst[i][j], tv_sec, tv_usec
									      #if WORKER2_THREAD_SUPPORT
									      ,true
									      #endif
									      );
						}
					}
					idle_wait.onPackets(total_rx);
				} else {
					idle_wait.wait();
				}
			}
		}
	} else {
		rte_mbuf *pkts_burst[MAX_PKT_BURST];
		uint16_t nb_rx, nb_rx_enqueue;
		u_int64_t timestamp_us;
		if(dpdk->rx_queues) {
			sDpdkRxToWorkerQueue *rx_queue = &dpdk->rx_queues[read_thread_id];
			extern int opt_dpdk_nb_rxq;
			uint16_t nb_rxq = opt_dpdk_nb_rxq > 0 ? opt_dpdk_nb_rxq : 1;
			uint16_t rxq_begin = rxq >= 0 ? rxq : 0;
			uint16_t rxq_end = rxq >= 0 ? rxq : nb_rxq - 1;
			syslog(LOG_INFO, "DPDK - READ THREAD %d: reading from queues %d to %d (rxq=%d, nb_rxq=%d)", 
			       read_thread_id, rxq_begin, rxq_end, rxq, nb_rxq);
			while(!dpdk->terminating) {
				#if DEBUG_CYCLES
				dpdk->cycles[0].setBegin();
				dpdk->cycles[1].setBegin();
				#endif
				uint32_t iter_rx_total = 0;
				for(uint16_t q = rxq_begin; q <= rxq_end; q++) {
					#if TEST_RTE_READ_MULTI_THREADS
					__SYNC_LOCK(rte_read_sync);
					#endif
					nb_rx = rte_eth_rx_burst(dpdk->portid, q, pkts_burst, MAX_PKT_BURST);
					#if TEST_RTE_READ_MULTI_THREADS
					__SYNC_UNLOCK(rte_read_sync);
					#endif
					#if DEBUG_CYCLES
					dpdk->cycles[1].setEnd();
					dpdk->cycles[2].setBegin();
					#endif
					if(likely(nb_rx)) {
						iter_rx_total += nb_rx;
						#if LOG_PACKETS_SUM
						rx_queue->count_packets_read += nb_rx;
						#endif
						timestamp_us = dpdk->timer.getTimestampUs();
						nb_rx_enqueue = rx_queue->enqueue_burst(pkts_burst, nb_rx, timestamp_us);
						#if DPDK_WAIT_FOR_EMPTY_RING_IF_FULL
						if(unlikely(!nb_rx_enqueue)) {
							while(!rte_ring_empty(rx_queue->mbuf_ring) && !dpdk->terminating) {
								USLEEP(1000);
							}
						}
						#endif
					}
				}
				if(likely(iter_rx_total > 0)) {
					idle_wait.onPackets(iter_rx_total);
				} else {
					idle_wait.wait();
				}
				#if DEBUG_CYCLES
				dpdk->cycles[2].setEnd();
				dpdk->cycles[0].setEnd();
				#endif
			}
		} else {
			extern int opt_dpdk_nb_rxq;
			uint16_t nb_rxq = opt_dpdk_nb_rxq > 0 ? opt_dpdk_nb_rxq : 1;
			while(!dpdk->terminating) {
				#if DEBUG_CYCLES
				dpdk->cycles[0].setBegin();
				dpdk->cycles[1].setBegin();
				#endif
				uint32_t iter_rx_total = 0;
				for(uint16_t q = 0; q < nb_rxq; q++) {
					nb_rx = rte_eth_rx_burst(dpdk->portid, q, pkts_burst, MAX_PKT_BURST);
					#if DEBUG_CYCLES
					dpdk->cycles[1].setEnd();
					dpdk->cycles[2].setBegin();
					#endif
					if(likely(nb_rx)) {
						iter_rx_total += nb_rx;
						#if LOG_PACKETS_SUM
						dpdk->count_packets[0] += nb_rx;
						#endif
						timestamp_us = dpdk->timer.getTimestampUs();
						u_int32_t tv_sec = (u_int32_t)(timestamp_us / 1000000ULL);
						u_int32_t tv_usec = (u_int32_t)(timestamp_us % 1000000ULL);
						for(uint16_t i = 0; i < nb_rx; i++) {
							dpdk_process_packet_2(dpdk, pkts_burst[i], tv_sec, tv_usec
									      #if WORKER2_THREAD_SUPPORT
									      ,true 
									      #endif
									      );
						}
					}
				}
				if(likely(iter_rx_total > 0)) {
					idle_wait.onPackets(iter_rx_total);
				} else {
					idle_wait.wait();
				}
				#if DEBUG_CYCLES
				dpdk->cycles[2].setEnd();
				dpdk->cycles[0].setEnd();
				#endif
			}
		}
	}
	threadMonitor.unregisterThread(dpdk->rte_read_thread_pid[read_thread_id]);
	return 0;
}


//PcapQueue_readFromInterfaceThread::pcap_dispatch_data *_dd;

static int rte_worker_thread(void *arg) {
	sDpdk *dpdk = (sDpdk*)arg;
	sRteThreadRunningGuard rte_thread_running_guard(dpdk);
	dpdk->rte_worker_thread_pid = get_unix_tid();
	setpriority(PRIO_PROCESS, dpdk->rte_worker_thread_pid, -19);
	syslog(LOG_INFO, "DPDK - WORKER (rte) THREAD %i\n", dpdk->rte_worker_thread_pid);
	threadMonitor.registerThread(dpdk->rte_worker_thread_pid, "DPDK - WORKER (rte)");
	uint16_t nb_rx;
	cDpdkIdleWait idle_wait(dpdk->config.worker_usleep_if_no_packet, dpdk->config.worker_usleep_type, cDpdkIdleWait::WORKER_MAX_IDLE_SLEEP_US);
	PcapQueue_readFromInterface_base::sCheckProtocolData checkProtocolData;
	dpdk->worker_alloc();
	u_int32_t batch_count = 0;
	const bool use_batch_path = USE_BATCH_WORKER_PATH;
	const bool use_slave = ENABLE_WORKER_SLAVE && dpdk->worker_slave_sync != NULL;
	if(NEED_INIT_PB_BLOCK) {
		dpdk->config.callback.packet_allocation(dpdk->config.callback.packet_user, 0, true, true);
	}
	while(!dpdk->terminating) {
		nb_rx = dpdk->dequeueRxBurst(dpdk->pkts_burst, dpdk->pkts_ts_runs, dpdk->pkts_ts_runs_count, MAX_PKT_BURST);
		if(likely(nb_rx)) {
			idle_wait.onPackets(nb_rx);
			#if LOG_PACKETS_SUM
			dpdk->count_packets[1] += nb_rx;
			#endif
			if(likely(use_batch_path)) {
				for(uint16_t i = 0; i < nb_rx; i++) {
					if(i + 4 < nb_rx) {
						rte_prefetch0(dpdk->pkts_burst[i + 4]);
					}
					dpdk->pkts_len[i] = get_len(dpdk->pkts_burst[i]);
				}
				uint16_t pkts_i = 0;
				while(pkts_i < nb_rx) {
					bool filled = false;
					dpdk->config.callback.packets_get_pointers(dpdk->config.callback.packet_user, pkts_i, nb_rx, dpdk->pkts_len, dpdk->config.snapshot,
										   dpdk->pb_headers, dpdk->pb_packets, &batch_count, &filled);
					if(likely(batch_count > 0)) {
						uint32_t batch_end = pkts_i + batch_count;
						if(use_slave && batch_count >= 64 && !dpdk->worker_slave_sync->hasSlaveExited()) {
							// When slave is asleep in futex, give master a slightly larger share
							// (~62%) to absorb futex wakeup latency and avoid spinning in masterWaitDone().
							uint32_t master_share = dpdk->worker_slave_sync->isSlaveSleeping() ?
										((batch_count * 10u) >> 4) :
										(batch_count >> 1);
							uint32_t mid = pkts_i + master_share;
							dpdk->worker_slave_sync->dispatch(mid, batch_end);
							dpdk->processPacketRange(pkts_i, mid, &checkProtocolData);
							if(unlikely(!dpdk->worker_slave_sync->masterWaitDone())) {
								if(batch_end > mid) {
									rte_pktmbuf_free_bulk(&dpdk->pkts_burst[mid], batch_end - mid);
								}
								if(nb_rx > batch_end) {
									rte_pktmbuf_free_bulk(&dpdk->pkts_burst[batch_end], nb_rx - batch_end);
								}
								break;
							}
						} else {
							dpdk->processPacketRange(pkts_i, batch_end, &checkProtocolData);
						}
					}
					if(filled) {
						if(opt_dpdk_copy_packetbuffer) {
							dpdk->config.callback.packets_push(dpdk->config.callback.packet_user);
						} else {
							dpdk->config.callback.packet_allocation(dpdk->config.callback.packet_user, 0, true, true);
						}
					}
					pkts_i += batch_count;
					if(unlikely(dpdk->terminating)) {
						if(nb_rx > pkts_i) {
							rte_pktmbuf_free_bulk(&dpdk->pkts_burst[pkts_i], nb_rx - pkts_i);
						}
						break;
					}
				}
			} else {
				dpdk->processMbufsInPacketbuffer(nb_rx, &checkProtocolData);
			}
			#if WORKER2_THREAD_SUPPORT
			if(dpdk->config.type_worker2_thread == _dpdk_tw2t_rte) {
				u_int16_t nb_rx_enqueue = rte_ring_enqueue_burst(dpdk->worker_to_worker2_ring, (void *const *)pkts_burst, nb_rx, NULL);
				if(nb_rx_enqueue < nb_rx) {
					rte_pktmbuf_free_bulk(dpdk->pkts_burst + nb_rx_enqueue, nb_rx - nb_rx_enqueue);
					dpdk->ring2_full_drop += nb_rx - nb_rx_enqueue;
				}
			}
			#endif
		} else {
			idle_wait.wait();
		}
	}
	threadMonitor.unregisterThread(dpdk->rte_worker_thread_pid);
	return 0;
}

static int rte_worker_slave_thread(void *arg) {
	sDpdk *dpdk = (sDpdk*)arg;
	sRteThreadRunningGuard rte_thread_running_guard(dpdk);
	dpdk->rte_worker_slave_thread_pid = get_unix_tid();
	setpriority(PRIO_PROCESS, dpdk->rte_worker_slave_thread_pid, -19);
	syslog(LOG_INFO, "DPDK - WORKER SLAVE (rte) THREAD %i\n", dpdk->rte_worker_slave_thread_pid);
	threadMonitor.registerThread(dpdk->rte_worker_slave_thread_pid, "DPDK - WORKER SLAVE (rte)");
	PcapQueue_readFromInterface_base::sCheckProtocolData checkProtocolData;
	cDpdkWorkerSlaveSync *sync = dpdk->worker_slave_sync;
	while(!dpdk->terminating) {
		if(!sync->slaveWaitWork(dpdk->terminating, dpdk->config.worker_usleep_type, dpdk->config.worker_usleep_if_no_packet)) {
			break;
		}
		dpdk->processPacketRange(sync->getSlaveStart(), sync->getSlaveEnd(), &checkProtocolData);
		sync->slaveSignalDone();
	}
	sync->slaveSignalExit();
	threadMonitor.unregisterThread(dpdk->rte_worker_slave_thread_pid);
	return 0;
}


#if WORKER2_THREAD_SUPPORT
static int rte_worker2_thread(void *arg) {
	sDpdk *dpdk = (sDpdk*)arg;
	dpdk->rte_worker2_thread_pid = get_unix_tid();
	syslog(LOG_INFO, "DPDK - WORKER 2 (rte) THREAD %i\n", dpdk->rte_worker2_thread_pid);
	threadMonitor.registerThread(dpdk->rte_worker2_thread_pid, "DPDK - WORKER 2 (rte)");
	rte_mbuf *pkts_burst[MAX_PKT_BURST];
	uint16_t nb_rx;
	while(!dpdk->terminating) {
		nb_rx = rte_ring_dequeue_burst(dpdk->worker_to_worker2_ring, (void**)pkts_burst, MAX_PKT_BURST, NULL);
		if(likely(nb_rx)) {
			for(u_int16_t i = 0; i < nb_rx; i++) {
				rte_pktmbuf_free(pkts_burst[i]);
			}
		} else if(dpdk->config.worker_usleep_if_no_packet) {
			if(dpdk->config.worker_usleep_type == _dpdk_usleep_type_rte) {
				rte_delay_us_block(dpdk->config.worker_usleep_if_no_packet);
			} else if(dpdk->config.worker_usleep_type == _dpdk_usleep_type_rte_pause) {
				rte_pause();
			} else {
				USLEEP(dpdk->config.worker_usleep_if_no_packet);
			}
		}
	}
	threadMonitor.unregisterThread(dpdk->rte_worker2_thread_pid);
	return 0;
}
#endif


static inline void dpdk_process_packet(sDpdk *dpdk, rte_mbuf *mbuff, u_int32_t tv_sec, u_int32_t tv_usec) {
	#if DEBUG_CYCLES
	dpdk->cycles[3].setBegin();
	dpdk->cycles[4].setBegin();
	#endif
	pcap_pkthdr pcap_header;
	pcap_header.ts.tv_sec = tv_sec;
	pcap_header.ts.tv_usec = tv_usec;
	uint32_t pkt_len = get_len(mbuff);
	uint32_t caplen = get_caplen(pkt_len, dpdk);
	pcap_header.caplen = caplen;
	pcap_header.len = pkt_len;
	// volatile prefetch
	rte_prefetch0(rte_pktmbuf_mtod(mbuff, void *));
	#if DEBUG_CYCLES
	dpdk->cycles[4].setEnd();
	dpdk->cycles[5].setBegin();
	#endif
	u_char *packet = dpdk->config.callback.packet_allocation(dpdk->config.callback.packet_user, caplen, false, NEED_INIT_PB_BLOCK);
	#if DEBUG_CYCLES
	dpdk->cycles[5].setEnd();
	dpdk->cycles[6].setBegin();
	#endif
	dpdk_copy_data(packet, caplen, mbuff);
	#if DEBUG_CYCLES
	dpdk->cycles[6].setEnd();
	dpdk->cycles[7].setBegin();
	#endif
	dpdk->config.callback.packet_completion(dpdk->config.callback.packet_user, &pcap_header, packet);
	rte_pktmbuf_free(mbuff);
	#if DEBUG_CYCLES
	dpdk->cycles[7].setEnd();
	dpdk->cycles[3].setEnd();
	#endif
}


static inline void dpdk_process_packet_2__std(sDpdk *dpdk, rte_mbuf *mbuff, u_int32_t tv_sec, u_int32_t tv_usec
					      #if WORKER2_THREAD_SUPPORT
					      ,bool free_mbuff
					      #endif
					      ) {
	#if DEBUG_CYCLES
	dpdk->cycles[3].setBegin();
	dpdk->cycles[4].setBegin();
	#endif
	uint32_t pkt_len = get_len(mbuff);
	uint32_t caplen = get_caplen(pkt_len, dpdk);
	dpdk->config.callback.packet_process(dpdk->config.callback.packet_user, caplen);
	#if DEBUG_CYCLES
	dpdk->cycles[4].setEnd();
	dpdk->cycles[5].setBegin();
	#endif
	sDpdkHeaderPacket *hp = dpdk->config.callback.header_packet;
	hp->header.ts.tv_sec = tv_sec;
	hp->header.ts.tv_usec = tv_usec;
	hp->header.caplen = caplen;
	hp->header.len = pkt_len;
	// volatile prefetch
	rte_prefetch0(rte_pktmbuf_mtod(mbuff, void *));
	dpdk_copy_data(hp->packet, caplen, mbuff);
	#if WORKER2_THREAD_SUPPORT
	if(likely(free_mbuff))
	#endif
	{
		rte_pktmbuf_free(mbuff);
	}
	#if DEBUG_CYCLES
	dpdk->cycles[5].setEnd();
	dpdk->cycles[3].setEnd();
	#endif
}


static inline void dpdk_process_packet_2__std_2(sDpdk *dpdk, rte_mbuf *mbuff, u_int32_t tv_sec, u_int32_t tv_usec
						#if WORKER2_THREAD_SUPPORT
						,bool free_mbuff
						#endif
						) {
	uint32_t pkt_len = get_len(mbuff);
	uint32_t caplen = get_caplen(pkt_len, dpdk);
	dpdk->config.callback.packet_allocation(dpdk->config.callback.packet_user, caplen, false, NEED_INIT_PB_BLOCK);
	sDpdkHeaderPacket *hp = dpdk->config.callback.header_packet;
	hp->header.ts.tv_sec = tv_sec;
	hp->header.ts.tv_usec = tv_usec;
	hp->header.caplen = caplen;
	hp->header.len = pkt_len;
	// volatile prefetch
	rte_prefetch0(rte_pktmbuf_mtod(mbuff, void *));
	dpdk_copy_data(hp->packet, caplen, mbuff);
	dpdk->config.callback.packet_completion(dpdk->config.callback.packet_user, &hp->header, hp->packet);
	#if WORKER2_THREAD_SUPPORT
	if(likely(free_mbuff))
	#endif
	{
		rte_pktmbuf_free(mbuff);
	}
}


static inline void dpdk_process_packet_2__mbufs_in_packetbuffer(sDpdk *dpdk, rte_mbuf *mbuff, u_int32_t tv_sec, u_int32_t tv_usec
								#if WORKER2_THREAD_SUPPORT
								,bool free_mbuff
								#endif
								) {
	pcap_pkthdr pcap_header;
	pcap_header.ts.tv_sec = tv_sec;
	pcap_header.ts.tv_usec = tv_usec;
	uint32_t data_len = rte_pktmbuf_data_len(mbuff);
	uint32_t pkt_len = get_len(mbuff);
	uint32_t caplen = get_caplen(data_len, dpdk);
	pcap_header.caplen = caplen;
	pcap_header.len = pkt_len;
	rte_prefetch0(rte_pktmbuf_mtod(mbuff, void *));
	dpdk->config.callback.packet_process__mbufs_in_packetbuffer(dpdk->config.callback.packet_user, &pcap_header, mbuff);
}


static inline void dpdk_copy_data(unsigned char *data, uint32_t maxlen, struct rte_mbuf *mbuf) {
	if(mbuf->nb_segs == 1) {
                rte_memcpy(data, rte_pktmbuf_mtod(mbuf, void*), maxlen);
        } else {
		dpdk_gather_data(data, maxlen, mbuf);
	}
}

static inline uint32_t dpdk_gather_data(unsigned char *data, uint32_t maxlen, struct rte_mbuf *mbuf) {
	uint32_t total_len = 0;
	while(mbuf && total_len < maxlen) {
		uint32_t copy_len = mbuf->data_len;
		if(total_len + copy_len > maxlen) {
			copy_len = maxlen - total_len;
		}
		if(copy_len > 0) {
			rte_memcpy(data + total_len, rte_pktmbuf_mtod(mbuf, void *), copy_len);
			total_len += copy_len;
		}
		mbuf = mbuf->next;
	}
	return(total_len);
}


static inline u_int32_t get_len(rte_mbuf *mbuf) {
	return(rte_pktmbuf_pkt_len(mbuf));
}

static inline u_int32_t get_caplen(u_int32_t len, sDpdk *dpdk) {
	return(MIN(len, (uint32_t)dpdk->config.snapshot));
}

void sDpdk::processPacketRange(uint32_t range_start, uint32_t range_end, void *check_protocol_data) {
	static const uint32_t TILE_SIZE = 64u;
	uint32_t snaplen = (uint32_t)config.snapshot;
	for(uint32_t tile_start = range_start; tile_start < range_end; tile_start += TILE_SIZE) {
		uint32_t tile_end = tile_start + TILE_SIZE;
		if(tile_end > range_end) {
			tile_end = range_end;
		}
		for(uint32_t i = tile_start; i < tile_end; i++) {
			if(i + 4 < tile_end) {
				rte_prefetch0(pkts_burst[i + 4]);
			}
			if(i + 2 < tile_end) {
				rte_prefetch0(rte_pktmbuf_mtod(pkts_burst[i + 2], void*));
				rte_prefetch0(pb_packets[i + 2]);
			}
			rte_mbuf *mbuff = pkts_burst[i];
			uint32_t caplen = MIN(pkts_len[i], snaplen);
			dpdk_copy_data((u_char*)pb_packets[i], caplen, mbuff);
		}
		if(likely(config.callback.packets_complete_range != NULL)) {
			config.callback.packets_complete_range(config.callback.packet_user,
							       tile_start, tile_end,
							       pkts_len, snaplen,
							       pb_headers, pb_packets,
							       pkts_ts_runs, pkts_ts_runs_count,
							       check_protocol_data);
		} else {
			uint16_t ts_run_idx = 0;
			while(ts_run_idx + 1 < pkts_ts_runs_count && pkts_ts_runs[ts_run_idx].end_idx <= tile_start) {
				++ts_run_idx;
			}
			pcap_pkthdr header;
			for(uint32_t i = tile_start; i < tile_end; i++) {
				while(unlikely(i >= pkts_ts_runs[ts_run_idx].end_idx)) {
					++ts_run_idx;
				}
				const sDpdkBurstTimestampRun &ts_run = pkts_ts_runs[ts_run_idx];
				header.ts.tv_sec = ts_run.tv_sec;
				header.ts.tv_usec = ts_run.tv_usec;
				header.len = pkts_len[i];
				header.caplen = MIN(pkts_len[i], snaplen);
				config.callback.packet_completion_plus(config.callback.packet_user, &header,
								       (u_char*)pb_packets[i], (u_char*)pb_headers[i],
								       check_protocol_data);
			}
		}
		rte_pktmbuf_free_bulk(&pkts_burst[tile_start], tile_end - tile_start);
	}
}

void sDpdk::processMbufsInPacketbuffer(uint16_t nb_rx, void *check_protocol_data) {
	if(likely(config.callback.packets_process__mbufs_in_packetbuffer != NULL)) {
		bool has_multi_seg = false;
		for(uint16_t i = 0; i < nb_rx; i++) {
			if(i + 4 < nb_rx) {
				rte_prefetch0(pkts_burst[i + 4]);
			}
			rte_mbuf *mbuff = pkts_burst[i];
			if(unlikely(mbuff->nb_segs > 1)) {
				has_multi_seg = true;
				break;
			}
			pkts_len[i] = rte_pktmbuf_data_len(mbuff);
			pb_packets[i] = rte_pktmbuf_mtod(mbuff, void*);
		}
		if(likely(!has_multi_seg)) {
			config.callback.packets_process__mbufs_in_packetbuffer(
				config.callback.packet_user,
				(void *const *)pkts_burst,
				(u_char *const *)pb_packets,
				pkts_len,
				nb_rx,
				(u_int32_t)config.snapshot,
				pkts_ts_runs,
				pkts_ts_runs_count,
				check_protocol_data);
			return;
		}
	}
	uint16_t ts_run_idx = 0;
	for(uint16_t i = 0; i < nb_rx; i++) {
		while(unlikely(i >= pkts_ts_runs[ts_run_idx].end_idx)) {
			++ts_run_idx;
		}
		const sDpdkBurstTimestampRun &ts_run = pkts_ts_runs[ts_run_idx];
		dpdk_process_packet_2__mbufs_in_packetbuffer(this, pkts_burst[i], ts_run.tv_sec, ts_run.tv_usec
							     #if WORKER2_THREAD_SUPPORT
							     ,config.type_worker2_thread != _dpdk_tw2t_rte
							     #endif
							     );
	}
}


u_int64_t cDpdkTimer::refreshLocked() {
	u_int64_t rslt_timestamp_us;
	rte_spinlock_lock(&lock);
	uint64_t now_cycles = rte_get_timer_cycles();
	uint64_t delta_cycles = now_cycles >= start_cycles ? (now_cycles - start_cycles) : 0;
	if(delta_cycles >= reset_cycles) {
		init(false);
		rslt_timestamp_us = start_time_us;
	} else {
		#if defined(__SIZEOF_INT128__)
		rslt_timestamp_us = start_time_us +
				    (uint64_t)(((__uint128_t)delta_cycles * us_per_cycle_mul) >> us_per_cycle_shift);
		#else
		uint64_t shift_s = delta_cycles / hz;
		rslt_timestamp_us = start_time_us +
				    shift_s * 1000000ull +
				    (delta_cycles % hz) * 1000000ull / hz;
		#endif
	}
	rte_spinlock_unlock(&lock);
	return(rslt_timestamp_us);
}


static int dpdk_pre_init(string *error_str) {
	sDpdkSyncLockGuard lock_guard(&dpdk_pre_init_sync);
	int ret;
	if(!VM_ATOMIC_LOAD_ACQUIRE(is_dpdk_eal_inited)) {
		int dargv_cnt = 0;
		char *dargv[DPDK_ARGC_MAX];
		string dargs;
		#if DPDK_ENV_CFG
		char *ptr_dpdk_cfg = NULL;
		#else
		string _opt_dpdk_main_thread_lcore;
		string _opt_dpdk_cpu_cores_map;
		string _opt_dpdk_cpu_cores;
		string _opt_dpdk_memory_channels;
		string _opt_dpdk_force_max_simd_bitwidth;
		vector<string> _opt_dpdk_pci_devices;
		cDpdkTools tools;
		#endif
		dpdk_check_params();
		#if DPDK_ENV_CFG
		ptr_dpdk_cfg = getenv(DPDK_CFG_ENV_NAME);
		if(ptr_dpdk_cfg == NULL) {
			syslog(LOG_INFO, "env $DPDK_CFG is unset, so using default: %s\n", DPDK_DEF_CFG);
			ptr_dpdk_cfg = (char*)DPDK_DEF_CFG;
		}
		memset(dpdk_cfg_buf,0,sizeof(dpdk_cfg_buf));
		snprintf(dpdk_cfg_buf,DPDK_CFG_MAX_LEN-1,"%s %s",DPDK_LIB_NAME,ptr_dpdk_cfg);
		dargv_cnt = parse_dpdk_cfg(dpdk_cfg_buf,dargv);
		#else
		dargv[dargv_cnt++] = DPDK_LIB_NAME;
		if(!opt_dpdk_cpu_cores_map.empty()) {
			dargv[dargv_cnt++] = (char*)"--lcores";
			dargv[dargv_cnt++] = (char*)opt_dpdk_cpu_cores_map.c_str();
		} else if(!opt_dpdk_cpu_cores.empty()) {
			dargv[dargv_cnt++] = (char*)"-l";
			dargv[dargv_cnt++] = (char*)opt_dpdk_cpu_cores.c_str();
		} else {
			_opt_dpdk_cpu_cores_map = tools.getCoresMap();
			_opt_dpdk_cpu_cores = tools.getAllCores(false, false);
			if(!_opt_dpdk_cpu_cores_map.empty()) {
				dargv[dargv_cnt++] = (char*)"--lcores";
				dargv[dargv_cnt++] = (char*)_opt_dpdk_cpu_cores_map.c_str();
			} else if(!_opt_dpdk_cpu_cores.empty()) {
				dargv[dargv_cnt++] = (char*)"-l";
				dargv[dargv_cnt++] = (char*)_opt_dpdk_cpu_cores.c_str();
			}
		}
		if(tools.getMainThreadLcore() >= 0) {
			dargv[dargv_cnt++] = (char*)"--main-lcore";
			_opt_dpdk_main_thread_lcore = intToString(tools.getMainThreadLcore());
			dargv[dargv_cnt++] = (char*)_opt_dpdk_main_thread_lcore.c_str();
		}
		if(opt_dpdk_memory_channels) {
			dargv[dargv_cnt++] = (char*)"-n";
			_opt_dpdk_memory_channels = intToString(opt_dpdk_memory_channels);
			dargv[dargv_cnt++] = (char*)_opt_dpdk_memory_channels.c_str();
		}
		if(!opt_dpdk_pci_device.empty()) {
			_opt_dpdk_pci_devices = split(opt_dpdk_pci_device.c_str(), split(",|;| |\t|\r|\n", "|"), true);
			for(unsigned i = 0; i < _opt_dpdk_pci_devices.size(); i++) {
				dargv[dargv_cnt++] = (char*)"-a";
				dargv[dargv_cnt++] = (char*)_opt_dpdk_pci_devices[i].c_str();
			}
		}
		if(opt_dpdk_force_max_simd_bitwidth) {
			dargv[dargv_cnt++] = (char*)"--force-max-simd-bitwidth";
			_opt_dpdk_force_max_simd_bitwidth = intToString(opt_dpdk_force_max_simd_bitwidth);
			dargv[dargv_cnt++] = (char*)_opt_dpdk_force_max_simd_bitwidth.c_str();
		}
		#endif
		rte_log_set_global_level(DPDK_DEF_LOG_LEV);
		for(int i = 0; i < dargv_cnt; i++) {
			if(i > 0) dargs += " ";
			dargs += dargv[i];
		}
		bool has_lcore_mask = false;
		for(int i = 1; i < dargv_cnt; i++) {
			if(!strcmp(dargv[i], "--lcores") || !strncmp(dargv[i], "--lcores=", 9) ||
			   (dargv[i][0] == '-' && (dargv[i][1] == 'l' || dargv[i][1] == 'c') &&
			    (dargv[i][2] == '\0' || isxdigit((unsigned char)dargv[i][2])))) {
				has_lcore_mask = true;
				break;
			}
		}
		bool was_attempted = dpdk_eal_init_attempted;
		dpdk_eal_init_attempted = true;
		ret = rte_eal_init(dargv_cnt, dargv);
		dpdk_eval_res(ret, NULL, 2, error_str, 
			      "dpdk_pre_init - rte_eal_init(%s)",
			      dargs.c_str());
		if(ret < 0) {
			if(rte_errno == EALREADY && !was_attempted) {
				long online_cpus = sysconf(_SC_NPROCESSORS_ONLN);
				dpdk_eal_has_lcore_mask = (online_cpus > 0 && (long)rte_lcore_count() < online_cpus);
				VM_ATOMIC_STORE_RELEASE(is_dpdk_eal_inited, true);
			} else {
				return(rte_errno == ENOTSUP ? 0 : -rte_errno);
			}
		} else {
			dpdk_eal_has_lcore_mask = has_lcore_mask;
			VM_ATOMIC_STORE_RELEASE(is_dpdk_eal_inited, true);
		}
	}
	#if DPDK_TIMESTAMP_IN_MBUF == 1
	if(!is_dpdk_dynfield_inited) {
		strcpy(timestamp_dynfield_desc.name, "dynfield_clock");
		timestamp_dynfield_desc.size = sizeof(u_int64_t);
		timestamp_dynfield_desc.align = __alignof__(u_int64_t);
		timestamp_dynfield_offset = rte_mbuf_dynfield_register(&timestamp_dynfield_desc);
		dpdk_eval_res(timestamp_dynfield_offset, NULL, 2, error_str,
			      "dpdk_pre_init - rte_mbuf_dynfield_register(%s)",
			      timestamp_dynfield_desc.name);
		if(timestamp_dynfield_offset < 0) {
			return(-rte_errno);
		}
		is_dpdk_dynfield_inited = true;
	}
	#endif
	#if HAVE_LIBDPDK_VDEV
	vector<string> desired_vdevs_order;
	map<string, string> desired_vdevs_map;
	for(unsigned i = 0; i < opt_dpdk_vdev.size(); i++) {
		size_t separator_pos = opt_dpdk_vdev[i].find(':');
		if(separator_pos != string::npos) {
			string vdev_name = trim_str(opt_dpdk_vdev[i].substr(0, separator_pos));
			string vdev_args = trim_str(opt_dpdk_vdev[i].substr(separator_pos + 1));
			if(desired_vdevs_map.find(vdev_name) == desired_vdevs_map.end()) {
				desired_vdevs_order.push_back(vdev_name);
			}
			desired_vdevs_map[vdev_name] = vdev_args;
		}
	}
	bool uninited_any = false;
	for(map<string, string>::iterator it = dpdk_inited_vdevs.begin(); it != dpdk_inited_vdevs.end(); ) {
		map<string, string>::iterator dit = desired_vdevs_map.find(it->first);
		if(dit == desired_vdevs_map.end() || dit->second != it->second) {
			ret = rte_vdev_uninit(it->first.c_str());
			dpdk_eval_res(ret < 0 ? ret : (ret > 0 ? -EIO : 0),
				      ret != 0 ? (ret < 0 ? rte_strerror(-ret) : "vdev uninit failed") : NULL,
				      2, error_str,
				      "dpdk_pre_init - rte_vdev_uninit(%s)",
				      it->first.c_str());
			if(ret != 0) {
				if(uninited_any) {
					dpdk_free_deferred_mempools();
				}
				return(ret < 0 ? ret : -EIO);
			}
			uninited_any = true;
			map<string, string>::iterator to_erase = it++;
			dpdk_inited_vdevs.erase(to_erase);
		} else {
			++it;
		}
	}
	if(uninited_any) {
		dpdk_free_deferred_mempools();
	}
	for(unsigned i = 0; i < desired_vdevs_order.size(); i++) {
		const string &vdev_name = desired_vdevs_order[i];
		const string &vdev_args = desired_vdevs_map[vdev_name];
		if(dpdk_inited_vdevs.find(vdev_name) == dpdk_inited_vdevs.end()) {
			ret = rte_vdev_init(vdev_name.c_str(), vdev_args.c_str());
			dpdk_eval_res(ret < 0 ? ret : (ret > 0 ? -EIO : 0),
				      ret != 0 ? (ret < 0 ? rte_strerror(-ret) : "vdev init failed") : NULL,
				      2, error_str,
				      "dpdk_pre_init - rte_vdev_init(%s:%s)",
				      vdev_name.c_str(), vdev_args.c_str());
			if(ret != 0) {
				return(ret < 0 ? ret : -EIO);
			}
			dpdk_inited_vdevs[vdev_name] = vdev_args;
		}
	}
	#else
	if(opt_dpdk_vdev.size()) {
		syslog(LOG_ERR, "DPDK error: dpdk vdev is not supported in your build");
	}
	#endif
	return(1);
}


static uint16_t portid_by_device(const char * device) {
	uint16_t ret = DPDK_PORTID_MAX;
	int len = strlen(device);
	int prefix_len = strlen(DPDK_PREFIX);
	unsigned long ret_ul = 0L;
	char *pEnd;
	if(len<=prefix_len || strncmp(device, DPDK_PREFIX, prefix_len)) { // check prefix dpdk:
		return ret;
	}
	//check all chars are digital
	for(int i=prefix_len; device[i]; i++) {
		if(device[i]<'0' || device[i]>'9') {
			return ret;
		}
	}
	ret_ul = strtoul(&(device[prefix_len]), &pEnd, 10);
	if(pEnd == &(device[prefix_len]) || *pEnd != '\0') {
		return ret;
	}
	// too large for portid
	if(ret_ul >= DPDK_PORTID_MAX) {
		return ret;
	}
	ret = (uint16_t)ret_ul;
	return ret;
}


#if DPDK_ENV_CFG
static int parse_dpdk_cfg(char* dpdk_cfg,char** dargv) {
	int cnt=0;
	memset(dargv,0,sizeof(dargv[0])*DPDK_ARGC_MAX);
	//current process name
	int skip_space = 1;
	int i=0;
	syslog(LOG_INFO, "dpdk cfg: %s\n", dpdk_cfg);
	// find first non space char
	// The last opt is NULL
	for(i=0;dpdk_cfg[i] && cnt<DPDK_ARGC_MAX-1;i++) {
		if(skip_space && dpdk_cfg[i]!=' ') { // not space
			skip_space=!skip_space; // skip normal char
			dargv[cnt++] = dpdk_cfg+i;
		}
		if(!skip_space && dpdk_cfg[i]==' ') { // fint a space
			dpdk_cfg[i]=0x00; // end of this opt
			skip_space=!skip_space; // skip space char
		}
	}
	dargv[cnt]=NULL;
	return cnt;
}
#endif


static void dpdk_eval_res(int res_no, const char *cust_error,
			  int syslog_print, // 1 - if error, 2 - all
			  string *error_str,
			  const char *fmt, ...) {
	char fmt_str[1024 * 8];
	va_list ap;
	va_start(ap, fmt);
	vsnprintf(fmt_str, sizeof(fmt_str), fmt, ap);
	va_end(ap);
	string _error_str = res_no < 0 || cust_error ? "DPDK ERROR" : "DPDK";
	_error_str += " - ";
	_error_str += fmt_str;
	if(res_no < 0 || cust_error) {
		_error_str += string(" - ERROR: ") + 
			      (cust_error ?
				cust_error :
				string(rte_strerror(rte_errno)) + 
				" (" + 
				(-res_no != rte_errno ? "r:" + intToString(res_no) + "/" : "") + 
				"e:" + intToString(rte_errno) + 
				")");
	} else {
		_error_str += " - OK (" + intToString(res_no) + ")";
	}
	if(syslog_print == 2 || (syslog_print == 1 && (res_no < 0 || cust_error))) {
		syslog(res_no < 0 || cust_error ? LOG_ERR : LOG_INFO, "%s", _error_str.c_str());
	}
	if((res_no < 0 || cust_error) && error_str) {
		*error_str = _error_str;
	}
}


int cDpdkTimer::init(bool use_lock) {
	int rslt = 0;
	if(use_lock) rte_spinlock_lock(&lock);
	uint64_t new_start_time_us = getTimeUS();
	uint64_t new_start_cycles = rte_get_timer_cycles();
	uint64_t new_hz = rte_get_timer_hz();
	if(new_hz == 0) {
		rslt = -1;
	} else {
		uint32_t us_shift = 40;
		uint64_t us_mul = 0;
		#if defined(__SIZEOF_INT128__)
		us_mul = (uint64_t)((((__uint128_t)1000000ULL << us_shift) + (new_hz / 2)) / new_hz);
		#endif
		uint64_t new_reset_cycles = opt_dpdk_timer_reset_interval > 0 ?
					    (uint64_t)opt_dpdk_timer_reset_interval * new_hz :
					    UINT64_MAX;
		uint32_t cur_seq = VM_ATOMIC_LOAD_RELAXED(seq);
		VM_ATOMIC_STORE_RELEASE(seq, cur_seq + 1);
		VM_ATOMIC_FENCE_RELEASE();
		VM_ATOMIC_STORE_RELAXED(start_time_us, new_start_time_us);
		VM_ATOMIC_STORE_RELAXED(start_cycles, new_start_cycles);
		VM_ATOMIC_STORE_RELAXED(hz, new_hz);
		VM_ATOMIC_STORE_RELAXED(reset_cycles, new_reset_cycles);
		VM_ATOMIC_STORE_RELAXED(us_per_cycle_mul, us_mul);
		VM_ATOMIC_STORE_RELAXED(us_per_cycle_shift, us_shift);
		VM_ATOMIC_STORE_RELEASE(seq, cur_seq + 2);
	}
	if(sverb.dpdk_timer) {
		syslog(LOG_NOTICE, 
		       "DPDK TIMER: " 
		       "start_time: %" int_64_format_prefix "lu, "
		       "start_cycles: %" int_64_format_prefix "lu, "
		       "hz: %" int_64_format_prefix "lu",
		       start_time_us,
		       start_cycles,
		       hz);
	}
	if(use_lock) rte_spinlock_unlock(&lock);
	return(rslt);
}


static void eth_addr_str(ETHER_ADDR_TYPE *addrp, char* mac_str, int len) {
	int offset=0;
	if(addrp == NULL) {
		snprintf(mac_str, len-1, DPDK_DEF_MAC_ADDR);
		return;
	}
	for(int i=0; i<6; i++) {
		if(offset >= len) { // buffer overflow
			return;
		}
		if(i==0) {
			snprintf(mac_str+offset, len-1-offset, "%02X",addrp->addr_bytes[i]);
			offset+=2; // FF
		} else {
			snprintf(mac_str+offset, len-1-offset, ":%02X", addrp->addr_bytes[i]);
			offset+=3; // :FF
		}
	}
	return;
}


static int check_link_status(uint16_t portid, struct rte_eth_link *plink) {
	// wait up to 9 seconds to get link status
	rte_eth_link_get(portid, plink);
	return plink->link_status == RTE_ETH_LINK_UP;
}


cDpdkTools::cDpdkTools(bool log_warnings) {
	init(log_warnings);
	_sync_lcore = 0;
}

void cDpdkTools::init(bool log_warnings) {
	main_thread_lcore = -1;
	read_lcores.clear();
	worker_lcores.clear();
	worker2_lcores.clear();
	string dpdk_read_thread_lcore = opt_dpdk_read_thread_lcore;
	string dpdk_worker_thread_lcore = opt_dpdk_worker_thread_lcore;
	string dpdk_worker2_thread_lcore = opt_dpdk_worker2_thread_lcore;
	if(opt_dpdk_read_thread_lcore.empty() && opt_dpdk_worker_thread_lcore.empty() && opt_dpdk_worker2_thread_lcore.empty()) {
		cGlobalDpdkTools::getThreadsAffinity(&dpdk_read_thread_lcore, &dpdk_worker_thread_lcore, &dpdk_worker2_thread_lcore);
	}
	vector<string> read_lcores_str = split(dpdk_read_thread_lcore.c_str(), ",", true);
	for(unsigned i = 0; i < read_lcores_str.size(); i++) {
		read_lcores[atoi(read_lcores_str[i].c_str())] = true;
	}
	vector<string> worker_lcores_str = split(dpdk_worker_thread_lcore.c_str(), ",", true);
	for(unsigned i = 0; i < worker_lcores_str.size(); i++) {
		worker_lcores[atoi(worker_lcores_str[i].c_str())] = true;
	}
	vector<string> worker2_lcores_str = split(dpdk_worker2_thread_lcore.c_str(), ",", true);
	for(unsigned i = 0; i < worker2_lcores_str.size(); i++) {
		worker2_lcores[atoi(worker2_lcores_str[i].c_str())] = true;
	}
	setLCoresMap(log_warnings);
	lcores_map.clear();
	if(VM_ATOMIC_LOAD_ACQUIRE(is_dpdk_eal_inited)) {
		for(unsigned int lc = 0; lc < RTE_MAX_LCORE; lc++) {
			if(rte_lcore_is_enabled(lc)) {
				#ifdef RTE_HAS_CPUSET
				rte_cpuset_t cpuset = rte_lcore_cpuset(lc);
				list<int> cl;
				for(int cpu = 0; cpu < CPU_SETSIZE; cpu++) {
					if(CPU_ISSET(cpu, &cpuset)) {
						cl.push_back(cpu);
					}
				}
				if(!cl.empty()) {
					lcores_map[(int)lc] = cl;
				}
				#else
				int cpu_id = rte_lcore_to_cpu_id((int)lc);
				if(cpu_id >= 0) {
					lcores_map[(int)lc].push_back(cpu_id);
				}
				#endif
			}
		}
	} else if(!lcores_map_str.empty() ||
		  !opt_dpdk_cpu_cores_map.empty()) {
		string lcores_map_str_tmp = !lcores_map_str.empty() ? lcores_map_str : opt_dpdk_cpu_cores_map;
		int pos[2] = { 0 , 0 };
		int length = lcores_map_str_tmp.length();
		int bracketCounter = 0;
		while(pos[0] < length) {
			pos[1] = pos[0];
			while(pos[1] < length) {
				if(lcores_map_str_tmp[pos[1]] == ',' && !bracketCounter) {
					break;
				} else if(lcores_map_str_tmp[pos[1]] == '(') {
					++bracketCounter;
				} else if(lcores_map_str_tmp[pos[1]] == ')') {
					--bracketCounter;
				}
				++pos[1];
			}
			if(pos[1] > pos[0] + 1) {
				string map_item = lcores_map_str_tmp.substr(pos[0], pos[1] - pos[0]);
				size_t posSep = map_item.find('@');
				if(posSep != string::npos) {
					string lc = map_item.substr(0, posSep);
					string c = map_item.substr(posSep + 1);
					vector<int> lcv;
					list<int> cl;
					get_list_cores(lc, lcv);
					get_list_cores(c, cl);
					if(lcv.size() && cl.size()) {
						for(unsigned i = 0; i < lcv.size(); i++) {
							lcores_map[lcv[i]] = cl;
						}
					}
				}
			}
			pos[0] = pos[1] + 1;
		}
	}
}

void cDpdkTools::setLCoresMap(bool log_warnings) {
	if(VM_ATOMIC_LOAD_ACQUIRE(is_dpdk_eal_inited)) {
		unsigned int eal_main = rte_get_main_lcore();
		main_thread_lcore = (int)eal_main;
		lcores_map_str = "";
		if(opt_dpdk_cpu_cores.empty() &&
		   opt_dpdk_cpu_cores_map.empty() &&
		   (read_lcores.size() || worker_lcores.size() || worker2_lcores.size())) {
			vector<int> avail_lcores;
			for(unsigned int lc = 0; lc < RTE_MAX_LCORE; lc++) {
				if(rte_lcore_is_enabled(lc) && lc != eal_main) {
					avail_lcores.push_back((int)lc);
				}
			}
			unsigned total_needed = read_lcores.size() + worker_lcores.size() + worker2_lcores.size();
			if(log_warnings && total_needed > avail_lcores.size()) {
				syslog(LOG_WARNING, "DPDK - requested %u worker lcores, but EAL has only %zu enabled worker lcores (cannot expand EAL lcores without full restart)",
				       total_needed, avail_lcores.size());
			}
			size_t idx = 0;
			for(int i = 0; i < 3; i++) {
				map<int, bool> *map_src_lcores = i == 0 ? &read_lcores :
								 i == 1 ? &worker_lcores :
									  &worker2_lcores;
				unsigned size = map_src_lcores->size();
				map_src_lcores->clear();
				for(unsigned j = 0; j < size && idx < avail_lcores.size(); j++) {
					(*map_src_lcores)[avail_lcores[idx++]] = true;
				}
			}
		}
		return;
	}
	if(!(opt_dpdk_cpu_cores.empty() &&
	     opt_dpdk_cpu_cores_map.empty() &&
	     read_lcores.size())) {
		return;
	}
	int count_cores = sysconf(_SC_NPROCESSORS_CONF);
	if(count_cores <= 0) {
		count_cores = sysconf(_SC_NPROCESSORS_ONLN);
	}
	if(count_cores <= 0 || count_cores > CPU_SETSIZE) {
		count_cores = CPU_SETSIZE;
	}
	map<int, list<int> > cores_used;
	int lcore_id = 0;
	for(int i = 0; i < 3; i++) {
		map<int, bool> *map_src_lcores = i == 0 ? &read_lcores :
						 i == 1 ? &worker_lcores :
							  &worker2_lcores;
		for(map<int, bool>::iterator iter = map_src_lcores->begin(); iter != map_src_lcores->end(); iter++) {
			int core = iter->first;
			int lcore = lcore_id++;
			cores_used[core].push_back(lcore);
		}
	}
	int main_thread_core = -1;
	if(opt_dpdk_main_thread_lcore < 0) {
		cCpuCoreInfo coreInfo;
		map<int, bool> cores_used_ht;
		if(coreInfo.ok_loaded()) {
			for(map<int, list<int> >::iterator iter = cores_used.begin(); iter != cores_used.end(); iter++) {
				vector<int> ht_cpus;
				if(coreInfo.getHT_cpus(iter->first, &ht_cpus)) {
					for(unsigned j = 0; j < ht_cpus.size(); j++) {
						cores_used_ht[ht_cpus[j]] = true;
					}
				}
			}
		}
		for(int i = 0; i < count_cores; i++) {
			if((!coreInfo.ok_loaded() || coreInfo.get(i) != NULL) &&
			   cores_used.find(i) == cores_used.end() &&
			   cores_used_ht.find(i) == cores_used_ht.end()) {
				main_thread_core = i;
				break;
			}
		}
		if(main_thread_core < 0) {
			for(int i = 0; i < count_cores; i++) {
				if((!coreInfo.ok_loaded() || coreInfo.get(i) != NULL) &&
				   cores_used.find(i) == cores_used.end()) {
					main_thread_core = i;
					break;
				}
			}
		}
	} else {
		main_thread_core = opt_dpdk_main_thread_lcore;
	}
	if(main_thread_core >= 0) {
		int lcore = lcore_id++;
		cores_used[main_thread_core].push_back(lcore);
	}
	lcore_id = 0;
	for(int i = 0; i < 3; i++) {
		map<int, bool> *map_src_lcores = i == 0 ? &read_lcores :
						 i == 1 ? &worker_lcores :
							  &worker2_lcores;
		unsigned size = map_src_lcores->size();
		map_src_lcores->clear();
		for(unsigned i = 0; i < size; i++) {
			(*map_src_lcores)[lcore_id] = true;
			++lcore_id;
		}
	}
	if(main_thread_core >= 0) {
		main_thread_lcore = lcore_id;
	}
	lcores_map_str = "";
	for(map<int, list<int> >::iterator iter = cores_used.begin(); iter != cores_used.end(); iter++) {
		string lcores;
		for(list<int>::iterator iter2 = iter->second.begin(); iter2 != iter->second.end(); iter2++) {
			if(!lcores.empty()) {
				lcores += ",";
			}
			lcores += intToString(*iter2);
		}
		if(!lcores_map_str.empty()) {
			lcores_map_str += ",";
		}
		lcores_map_str += "(" + lcores + ")@" + intToString(iter->first);
	}
}

int cDpdkTools::getFreeLcore(eTypeLcore type, int numa_node) {
	__SYNC_LOCK(_sync_lcore);
	int lcore_id = -1;
	switch(type) {
	case _tlc_read:
		lcore_id = getFreeLcore(read_lcores, numa_node);
		break;
	case _tlc_worker:
		lcore_id = getFreeLcore(worker_lcores, numa_node);
		break;
	case _tlc_worker2:
		lcore_id = getFreeLcore(worker2_lcores, numa_node);
		break;
	}
	if(lcore_id == -1) {
		int main_lcore_id = rte_get_main_lcore();
		for(int i = RTE_MAX_LCORE - 1; i >= 0; i--) {
			if(rte_lcore_is_enabled(i) && 
			   i != main_lcore_id && 
			   !lcoreIsUsed(i) &&
			   !lcoreIsInAny(i)) {
				lcore_id = i;
				break;
			}
		}
	}
	__SYNC_UNLOCK(_sync_lcore);
	return(lcore_id);
}

void cDpdkTools::setUseLcore(int lcore) {
	__SYNC_LOCK(_sync_lcore);
	used_lcores[lcore] = true;
	__SYNC_UNLOCK(_sync_lcore);
}

void cDpdkTools::setFreeLcore(int lcore) {
	__SYNC_LOCK(_sync_lcore);
	map<int, bool>::iterator iter = used_lcores.find(lcore);
	if(iter != used_lcores.end()) {
		used_lcores.erase(iter);
	}
	__SYNC_UNLOCK(_sync_lcore);
}

string cDpdkTools::getAllCores(bool without_main, bool detect_ht) {
	map<int, bool> all;
	if(VM_ATOMIC_LOAD_ACQUIRE(is_dpdk_eal_inited)) {
		if(dpdk_eal_has_lcore_mask) {
			unsigned int eal_main = rte_get_main_lcore();
			for(unsigned int lc = 0; lc < RTE_MAX_LCORE; lc++) {
				if(!rte_lcore_is_enabled(lc)) {
					continue;
				}
				if(without_main && lc == eal_main) {
					continue;
				}
				map<int, list<int> >::iterator iter = lcores_map.find((int)lc);
				if(iter != lcores_map.end()) {
					for(list<int>::iterator iter2 = iter->second.begin(); iter2 != iter->second.end(); iter2++) {
						all[*iter2] = true;
					}
				} else {
					all[(int)lc] = true;
				}
			}
		}
	} else {
	if(!without_main && getMainThreadLcore() >= 0) {
		if(lcores_map.size()) {
			map<int, list<int> >::iterator iter = lcores_map.find(getMainThreadLcore());
			if(iter != lcores_map.end()) {
				for(list<int>::iterator iter2 = iter->second.begin(); iter2 != iter->second.end(); iter2++) {
					all[*iter2] = true;
				}
			}
		} else {
			all[getMainThreadLcore()] = true;
		}
	}
	for(int i = 0; i < 3; i++) {
		map<int, bool> *map_src_lcores = i == 0 ? &read_lcores :
						 i == 1 ? &worker_lcores :
							  &worker2_lcores;
		for(map<int, bool>::iterator iter = map_src_lcores->begin(); iter != map_src_lcores->end(); iter++) {
			if(lcores_map.size()) {
				map<int, list<int> >::iterator iter2 = lcores_map.find(iter->first);
				if(iter2 != lcores_map.end()) {
					for(list<int>::iterator iter3 = iter2->second.begin(); iter3 != iter2->second.end(); iter3++) {
						all[*iter3] = true;
					}
				}
			} else {
				all[iter->first] = true;
			}
		}
	}
	if(!opt_dpdk_cpu_cores.empty() && opt_dpdk_cpu_cores_map.empty()) {
		vector<int> cfg_cores;
		get_list_cores(opt_dpdk_cpu_cores, cfg_cores);
		int main_lcore = getMainThreadLcore();
		if(main_lcore < 0 && !cfg_cores.empty()) {
			// When --main-lcore is omitted, DPDK EAL uses the lowest enabled lcore ID as main lcore.
			main_lcore = cfg_cores[0];
		}
		for(unsigned i = 0; i < cfg_cores.size(); i++) {
			if(without_main && main_lcore >= 0 && cfg_cores[i] == main_lcore) {
				continue;
			}
			all[cfg_cores[i]] = true;
		}
	} else if(!opt_dpdk_cpu_cores_map.empty() && !lcores_map.empty()) {
		int main_lcore = getMainThreadLcore();
		if(main_lcore < 0) {
			main_lcore = lcores_map.begin()->first;
		}
		for(map<int, list<int> >::iterator iter = lcores_map.begin(); iter != lcores_map.end(); iter++) {
			if(without_main && main_lcore >= 0 && iter->first == main_lcore) {
				continue;
			}
			for(list<int>::iterator iter2 = iter->second.begin(); iter2 != iter->second.end(); iter2++) {
				all[*iter2] = true;
			}
		}
	}
	}
	if(detect_ht) {
		cCpuCoreInfo cpu_core_info;
		if(cpu_core_info.ok_loaded()) {
			map<int, bool> all_with_ht;
			for(map<int, bool>::iterator iter = all.begin(); iter != all.end(); iter++) {
				all_with_ht[iter->first] = true;
				vector<int> ht_cpus;
				if(cpu_core_info.getHT_cpus(iter->first, &ht_cpus)) {
					for(unsigned i = 0; i < ht_cpus.size(); i++) {
						all_with_ht[ht_cpus[i]] = true;
					}
				}
			}
			all = all_with_ht;
		}
	}
	string all_str;
	for(map<int, bool>::iterator iter = all.begin(); iter != all.end(); iter++) {
		if(!all_str.empty()) {
			all_str += ",";
		}
		all_str += intToString(iter->first);
	}
	return(all_str);
}

string cDpdkTools::getCoresMap() {
	return(!lcores_map_str.empty() ? lcores_map_str : opt_dpdk_cpu_cores_map);
}

int cDpdkTools::getMainThreadLcore() {
	return(main_thread_lcore >= 0 ? main_thread_lcore  : opt_dpdk_main_thread_lcore);
}

void cDpdkTools::getCoresForLcore(int lcore, list<int> *cores) {
	map<int, list<int> >::iterator iter = lcores_map.find(lcore);
	if(iter != lcores_map.end()) {
		*cores = iter->second;
	} else {
		cores->clear();
	}
}

string cDpdkTools::getCoresForLcore(int lcore) {
	list<int> cores;
	getCoresForLcore(lcore, &cores);
	if(cores.size()) {
		return(implode(cores, ","));
	} else {
		return("");
	}
}

uint16_t cDpdkTools::calcRxFreeThresh(uint16_t nb_rx_desc, uint16_t burst_size, uint16_t default_rx_free_thresh) {
	if(nb_rx_desc < 256) {
		return(default_rx_free_thresh);
	}
	// Cap rx_free_thresh to <= 64 (and <= nb_rx_desc / 8) so >98% of RX descriptors remain
	// posted to the NIC hardware ring for burst absorption (preventing rx_missed_errors)
	// while keeping refill bursts well inside the per-lcore mempool cache (MEMPOOL_CACHE_SIZE = 512).
	uint16_t max_thresh = nb_rx_desc / 8;
	if(max_thresh > 64) {
		max_thresh = 64;
	}
	uint16_t target = burst_size;
	if(target < 32) {
		target = 32;
	}
	if(target > max_thresh) {
		target = max_thresh;
	}
	// Largest power-of-2 <= target that evenly divides nb_rx_desc (preserves PMD bulk-alloc / Vector RX).
	uint16_t thresh = 32;
	while((uint32_t)thresh * 2u <= target && (nb_rx_desc % (thresh * 2u)) == 0) {
		thresh *= 2u;
	}
	if((nb_rx_desc % thresh) != 0) {
		return(default_rx_free_thresh);
	}
	return(thresh);
}

int cDpdkTools::getFreeLcore(map<int, bool> &main_map, int numa_node) {
	bool check_numa_node = numa_node >= 0 && opt_dpdk_cpu_cores_map.empty();
	int main_lcore_id = rte_get_main_lcore();
	for(int pass = 0; pass < (check_numa_node ? 2 : 1); pass++) {
		for(map<int, bool>::iterator iter = main_map.begin(); iter != main_map.end(); iter++) {
			if(rte_lcore_is_enabled(iter->first) && 
			   iter->first != main_lcore_id && 
			   !lcoreIsUsed(iter->first)) {
				if(pass == 0 && check_numa_node) {
					cCpuCoreInfo coreInfo;
					cCpuCoreInfo::sCpuCoreInfo *cpu = coreInfo.get(iter->first);
					if(cpu && cpu->Node == numa_node) {
						return(iter->first);
					}
				} else {
					return(iter->first);
				}
			}
		}
	}
	return(-1);
}

bool cDpdkTools::lcoreIsUsed(int lcore) {
	return(used_lcores.find(lcore) != used_lcores.end());
}

bool cDpdkTools::lcoreIsInAny(int lcore) {
	return(read_lcores.find(lcore) != read_lcores.end() ||
	       worker_lcores.find(lcore) != worker_lcores.end() ||
	       worker2_lcores.find(lcore) != worker2_lcores.end());
}


u_char *dpdk_mbuf_to_packet(void *mbuf) {
	void *rslt = rte_pktmbuf_mtod((rte_mbuf*)mbuf, void*);
	rte_prefetch0(rslt);
	return((u_char*)rslt);
}


void dpdk_mbuf_free(void *mbuf) {
	rte_pktmbuf_free((rte_mbuf*)mbuf);
}


void dpdk_mbuf_free_bulk(void **mbufs, unsigned int count) {
	if(likely(count > 0)) {
		rte_pktmbuf_free_bulk((rte_mbuf**)mbufs, count);
	}
}


void dpdk_memcpy(void *dst, void *src, size_t size) {
	rte_memcpy(dst, src, size);
}

void dpdk_check_configuration() {
	if(!opt_dpdk_cpu_cores.empty() ||
	   !opt_dpdk_cpu_cores_map.empty()) {
		return;
	}
	map<int, bool> cores;
	if(!opt_dpdk_read_thread_lcore.empty()) {
		vector<string> read_cores_str = split(opt_dpdk_read_thread_lcore.c_str(), ",", true);
		for(unsigned i = 0; i < read_cores_str.size(); i++) {
			cores[atoi(read_cores_str[i].c_str())] = true;
		}
	}
	if(!opt_dpdk_worker_thread_lcore.empty()) {
		vector<string> worker_cores_str = split(opt_dpdk_worker_thread_lcore.c_str(), ",", true);
		for(unsigned i = 0; i < worker_cores_str.size(); i++) {
			cores[atoi(worker_cores_str[i].c_str())] = true;
		}
	}
	if(!opt_dpdk_worker2_thread_lcore.empty()) {
		vector<string> worker2_cores_str = split(opt_dpdk_worker2_thread_lcore.c_str(), ",", true);
		for(unsigned i = 0; i < worker2_cores_str.size(); i++) {
			cores[atoi(worker2_cores_str[i].c_str())] = true;
		}
	}
	if(cores.size() > 1) {
		cCpuCoreInfo cpu_core_info;
		if(cpu_core_info.ok_loaded()) {
			cCpuCoreInfo::sCpuCoreInfo *first_core = NULL;
			int first_ht_index = -1;
			int counter = 0;
			bool bad_combination_ht = false;
			bool bad_combination_socket = false;
			bool bad_combination_node = false;
			for(map<int, bool>::iterator iter = cores.begin(); iter != cores.end(); iter++) {
				cCpuCoreInfo::sCpuCoreInfo *core = cpu_core_info.get(iter->first);
				int ht_index = cpu_core_info.getHT_index(iter->first);
				if(ht_index < 0 || !core) {
					syslog(LOG_ERR, "DPDK error: unable to find information on core %i", iter->first);
					continue;
				}
				if(counter == 0) {
					first_core = core;
					first_ht_index = ht_index;
				} else {
					if(core->Socket != first_core->Socket) {
						bad_combination_socket = true;
					}
					if(core->Node != first_core->Node) {
						bad_combination_node = true;
					}
					if(ht_index != first_ht_index) {
						bad_combination_ht = true;
					}
				}
				++counter;
			}
			if(bad_combination_ht) {
				syslog(LOG_WARNING, "DPDK warning: You have chosen combinations of real and HT CPU cores. This may cause performance limitations.");
			}
			if(bad_combination_socket) {
				syslog(LOG_WARNING, "DPDK warning: You have chosen combinations of CPU cores from different sockets. This may cause performance limitations.");
			}
			if(bad_combination_node) {
				syslog(LOG_WARNING, "DPDK warning: You have chosen combinations of CPU cores from different nodes. This may cause performance limitations.");
			}
		}
	}
}

void dpdk_check_affinity() {
	extern bool opt_thread_affinity_ht;
	extern bool opt_other_thread_affinity_check;
	extern bool opt_other_thread_affinity_set;
	if(!opt_other_thread_affinity_check) {
		return;
	}
	int check_period_s = 60;
	static u_int32_t last_check_s = 0;
	uint32_t act_time_s = getTimeS_rdtsc();
	if(!last_check_s) {
		last_check_s = act_time_s;
		return;
	}
	if(last_check_s + check_period_s < act_time_s) {
		string dpdk_cpu_cores_str = get_dpdk_cpu_cores(true, opt_thread_affinity_ht);
		vector<int> dpdk_cpu_cores;
		get_list_cores(dpdk_cpu_cores_str, dpdk_cpu_cores);
		setAffinityForOtherProcesses(&dpdk_cpu_cores, !opt_other_thread_affinity_set, true, "DPDK warning: ", true);
		last_check_s = act_time_s;
	}
}

void init_dpdk() {
	if(dpdk_tools) {
		delete dpdk_tools;
	}
	dpdk_tools = new cDpdkTools(true);
}

void term_dpdk() {
	delete dpdk_tools;
	dpdk_tools = NULL;
}

void dpdk_free_deferred_mempools() {
	__SYNC_LOCK(dpdk_deferred_mempools_sync);
	vector<sDpdkDeferredMempool> remaining;
	for(size_t i = 0; i < dpdk_deferred_mempools.size(); i++) {
		rte_mempool *mp = dpdk_deferred_mempools[i].mp;
		if(mp) {
			if(rte_mempool_in_use_count(mp) == 0) {
				rte_mempool_free(mp);
			} else {
				remaining.push_back(dpdk_deferred_mempools[i]);
			}
		}
	}
	dpdk_deferred_mempools.swap(remaining);
	__SYNC_UNLOCK(dpdk_deferred_mempools_sync);
}

bool dpdk_is_eal_inited() {
	return(VM_ATOMIC_LOAD_ACQUIRE(is_dpdk_eal_inited));
}

void dpdk_cleanup_vdevs() {
	if(!VM_ATOMIC_LOAD_ACQUIRE(is_dpdk_eal_inited)) {
		return;
	}
	#if HAVE_LIBDPDK_VDEV
	bool uninited_any = false;
	{
		sDpdkSyncLockGuard lock_guard(&dpdk_pre_init_sync);
		for(map<string, string>::iterator it = dpdk_inited_vdevs.begin(); it != dpdk_inited_vdevs.end(); ) {
			int ret = rte_vdev_uninit(it->first.c_str());
			dpdk_eval_res(ret < 0 ? ret : (ret > 0 ? -EIO : 0),
				      ret != 0 ? (ret < 0 ? rte_strerror(-ret) : "vdev uninit failed") : NULL,
				      2, NULL,
				      "dpdk_cleanup_vdevs - rte_vdev_uninit(%s)",
				      it->first.c_str());
			if(ret == 0) {
				uninited_any = true;
				map<string, string>::iterator to_erase = it++;
				dpdk_inited_vdevs.erase(to_erase);
			} else {
				++it;
			}
		}
	}
	if(uninited_any) {
		dpdk_free_deferred_mempools();
	}
	#endif
}

#else //HAVE_LIBDPDK


#define ENABLE_WORKER_SLAVE false


struct sDpdk {
	sDpdkConfig config;
};

sDpdkHandle *create_dpdk_handle() {
	return(NULL);
}

void destroy_dpdk_handle(sDpdkHandle *dpdk) {
}

int dpdk_activate(sDpdkConfig *config, sDpdk *dpdk, std::string *error) {
	if(error) {
		*error = "DPDK ERROR - dpdk is not supported in your build";
	}
	return(-1);
}

unsigned get_planned_memory_consumption_mb(string *log) {
	return(0);
}

int dpdk_do_pre_init(std::string *error) {
	if(error) {
		*error = "DPDK ERROR - dpdk is not supported in your build";
	}
	return(-1);
}

void dpdk_set_initialized(sDpdkHandle *dpdk) {
}

void dpdk_reset_statistics(sDpdkHandle *dpdk, bool flush_buffer) {
}

int dpdk_read_proc(sDpdk *dpdk) {
	return(0);
}

int dpdk_worker_proc(sDpdk *dpdk) {
	return(0);
}

int pcap_dpdk_stats(sDpdk *dpdk, pcap_stat *ps, string *str_out) {
	return(0);
}

sDpdkConfig *dpdk_config(sDpdk *dpdk) {
	return(&dpdk->config);
}

void dpdk_terminating(sDpdk *dpdk) {
}

bool dpdk_rte_threads_running(sDpdk *dpdk) {
	return(false);
}

void dpdk_check_params() {
}

u_int16_t count_rte_read_threads() {
	return(1);
}

double rte_read_thread_cpu_usage(sDpdk *dpdk, u_int16_t rte_read_thread_id) {
	return(-1);
}

double rte_worker_thread_cpu_usage(sDpdk *dpdk) {
	return(-1);
}

double rte_worker_slave_thread_cpu_usage(sDpdk *dpdk) {
	return(-1);
}

double rte_worker2_thread_cpu_usage(sDpdk *dpdk) {
	return(-1);
}

string get_dpdk_cpu_cores(bool without_main, bool detect_ht) {
	return("");
}

u_char *dpdk_mbuf_to_packet(void *mbuf) {
	return(NULL);
}

void dpdk_mbuf_free(void *mbuf) {
}

void dpdk_mbuf_free_bulk(void **mbufs, unsigned int count) {
}

void dpdk_memcpy(void *dst, void *src, size_t size) {
	memcpy(dst, src, size);
}

void dpdk_check_configuration() {
}

void dpdk_check_affinity() {
}

void init_dpdk() {
}

void term_dpdk() {
}

void dpdk_free_deferred_mempools() {
}

bool dpdk_is_eal_inited() {
	return(false);
}

void dpdk_cleanup_vdevs() {
}


#endif //HAVE_LIBDPDK


void cGlobalDpdkTools::getPlannedMemoryConsumptionByNumaNodes(map<unsigned, unsigned> *pmc) {
	map<unsigned, unsigned> ci;
	getCountInterfacesByNumaNodes(&ci);
	if(ci.size()) {
		string mc_log;
		unsigned mc = get_planned_memory_consumption_mb(&mc_log);
		syslog(LOG_INFO, "DPDK - planned memory consumption per interface: %s", mc_log.c_str());
		for(map<unsigned, unsigned>::iterator iter = ci.begin(); iter != ci.end(); iter++) {
			(*pmc)[iter->first] = mc * iter->second;
		}
	}
}

void cGlobalDpdkTools::getCountInterfacesByNumaNodes(map<unsigned, unsigned> *ci) {
	extern vector<string> opt_dpdk_vdev;
	vector<string> ports;
	getPorts(&ports);
	if(ports.size() > 0) {
		for(unsigned i = 0; i < ports.size(); i++) {
			int numa_node = getNumaNodeForPciDevice(ports[i].c_str());
			if(numa_node >= 0) {
				(*ci)[numa_node]++;
			} else {
				(*ci)[0]++;
			}
		}
	} else if(opt_dpdk_vdev.size()) {
		(*ci)[0] = opt_dpdk_vdev.size();
	}
}

void cGlobalDpdkTools::getPorts(vector<string> *ports) {
	extern string opt_dpdk_pci_device;
	*ports = split(opt_dpdk_pci_device.c_str(), split(",|;| |\t|\r|\n", "|"), true);
}

bool cGlobalDpdkTools::setHugePages() {
	bool rslt = true;
	map<unsigned, unsigned> pmc;
	getPlannedMemoryConsumptionByNumaNodes(&pmc);
	if(pmc.size()) {
		unsigned hugePageSize_kB = cHugePagesTools::getHugePageSize_kB();
		if(!hugePageSize_kB) {
			return(false);
		}
		for(map<unsigned, unsigned>::iterator iter = pmc.begin(); iter != pmc.end(); iter++) {
			unsigned hp_number = iter->second * 1024 / hugePageSize_kB * 1.5;
			if(!cHugePagesTools::setHugePagesNumber(hp_number, true, iter->first, false,hugePageSize_kB)) {
				rslt = false;
			}
		}
	}
	return(rslt);
}

bool cGlobalDpdkTools::allocateThreadsAffinity(cCpuCoreInfo *coreInfo, const map<unsigned, unsigned> &ci,
					       string *read, string *worker, string *worker2) {
	extern int opt_dpdk_read_thread;
	extern int opt_dpdk_worker_thread;
	extern int opt_dpdk_worker2_thread;
	list<unsigned> read_affinity;
	list<unsigned> worker_affinity;
	list<unsigned> worker2_affinity;
	bool rslt = true;
	for(map<unsigned, unsigned>::const_iterator iter = ci.begin(); iter != ci.end() && rslt; iter++) {
		if(opt_dpdk_read_thread == _dpdk_trt_rte) {
			for(unsigned i = 0; i < iter->second && rslt; i++) {
				for(unsigned j = 0; j < count_rte_read_threads() && rslt; j++) {
					int cpu = coreInfo->getFreeCpu(iter->first, true);
					if(cpu >= 0) {
						read_affinity.push_back(cpu);
					} else {
						rslt = false;
					}
				}
			}
		}
		if(opt_dpdk_worker_thread == _dpdk_twt_rte) {
			for(unsigned i = 0; i < iter->second && rslt; i++) {
				for(unsigned j = 0; j < (ENABLE_WORKER_SLAVE ? 2 : 1) && rslt; j++) {
					int cpu = coreInfo->getFreeCpu(iter->first, true);
					if(cpu >= 0) {
						worker_affinity.push_back(cpu);
					} else {
						rslt = false;
					}
				}
			}
		}
		if(opt_dpdk_worker2_thread == _dpdk_tw2t_rte) {
			for(unsigned i = 0; i < iter->second && rslt; i++) {
				int cpu = coreInfo->getFreeCpu(iter->first, true);
				if(cpu >= 0) {
					worker2_affinity.push_back(cpu);
				} else {
					rslt = false;
				}
			}
		}
	}
	if(rslt) {
		*read = implode(&read_affinity, ",");
		*worker = implode(&worker_affinity, ",");
		*worker2 = implode(&worker2_affinity, ",");
	}
	return(rslt);
}

bool cGlobalDpdkTools::setThreadsAffinity(string *read, string *worker, string *worker2) {
	map<unsigned, unsigned> ci;
	getCountInterfacesByNumaNodes(&ci);
	if(!ci.size()) {
		return(true);
	}
	extern string opt_cpu_cores;
	extern bool opt_thread_affinity_ht;
	cCpuCoreInfo coreInfo;
	bool rslt = false;
	if(!opt_cpu_cores.empty()) {
		// Prefer allocating DPDK cores outside the user's explicit thread_affinity set
		// (and their HT siblings when thread_affinity_ht is enabled) to avoid overlap.
		vector<int> user_cores;
		get_list_cores(opt_cpu_cores, user_cores);
		for(unsigned i = 0; i < user_cores.size(); i++) {
			coreInfo.setUseCpu(user_cores[i]);
			if(opt_thread_affinity_ht) {
				vector<int> ht_cpus;
				if(coreInfo.getHT_cpus(user_cores[i], &ht_cpus)) {
					for(unsigned j = 0; j < ht_cpus.size(); j++) {
						coreInfo.setUseCpu(ht_cpus[j]);
					}
				}
			}
		}
		rslt = allocateThreadsAffinity(&coreInfo, ci, read, worker, worker2);
		if(!rslt) {
			coreInfo.clearUsed();
		}
	}
	if(!rslt) {
		rslt = allocateThreadsAffinity(&coreInfo, ci, read, worker, worker2);
	}
	if(rslt && (!read->empty() || !worker->empty() || !worker2->empty())) {
		syslog(LOG_INFO, "DPDK - auto-assigned CPU cores: read=%s worker=%s%s%s",
		       read->c_str(), worker->c_str(),
		       worker2->empty() ? "" : " worker2=", worker2->c_str());
	}
	return(rslt);
}

bool cGlobalDpdkTools::setThreadsAffinity() {
	return(setThreadsAffinity(&dpdk_read_thread_lcore, &dpdk_worker_thread_lcore, &dpdk_worker2_thread_lcore));
}

void cGlobalDpdkTools::getThreadsAffinity(string *read, string *worker, string *worker2) {
	*read = dpdk_read_thread_lcore;
	*worker = dpdk_worker_thread_lcore;
	*worker2 = dpdk_worker2_thread_lcore;
}

void cGlobalDpdkTools::clearThreadsAffinity() {
	dpdk_read_thread_lcore.clear();
	dpdk_worker_thread_lcore.clear();
	dpdk_worker2_thread_lcore.clear();
}

unsigned cGlobalDpdkTools::get_planned_memory_consumption_mb(string *log) {
	u_int64_t memory_consumption_sum = 0;
#if HAVE_LIBDPDK
	// mbuf pool
	int dynfield_size = DPDK_TIMESTAMP_IN_MBUF == 1 ? sizeof(u_int64_t) : 0;
	size_t mbuf_size = sizeof(struct rte_mbuf) + DPDK_MBUF_SIZE + dynfield_size;
	size_t memory_consumption_mbuf_pool = DPDK_NB_MBUFS * (mbuf_size + sizeof(struct rte_mempool_objhdr)) + MEMPOOL_CACHE_SIZE * sizeof(void*);
	memory_consumption_sum += memory_consumption_mbuf_pool;
	if(log) {
		*log += "mbuf pool: " + intToString(memory_consumption_mbuf_pool / 1024 / 1024) + "MB; ";
	}
	// rx & tx queue
	extern int opt_dpdk_nb_rx;
	extern int opt_dpdk_nb_tx;
	extern int opt_dpdk_nb_rxq;
	u_int64_t memory_consumption_rx_tx_queue = (opt_dpdk_nb_rx * max(opt_dpdk_nb_rxq, 1) + opt_dpdk_nb_tx) * 64;
	memory_consumption_sum += memory_consumption_rx_tx_queue;
	if(log) {
		*log += "rx & tx queue: " + intToString(memory_consumption_rx_tx_queue / 1024 / 1024) + "MB; ";
	}
	// tx buffer
	u_int64_t memory_consumption_tx_buffer = RTE_ETH_TX_BUFFER_SIZE(MAX_PKT_BURST);
	memory_consumption_sum += memory_consumption_tx_buffer;
	if(log) {
		*log += "tx buffer: " + intToString(memory_consumption_tx_buffer / 1024 / 1024) + "MB; ";
	}
	// ring buffer for worker thread
	extern int opt_dpdk_read_thread;
	extern int opt_dpdk_worker_thread;
	if(opt_dpdk_worker_thread == 1 || opt_dpdk_worker_thread == 2) {
		uint16_t nb_rx_queues = opt_dpdk_read_thread == _dpdk_trt_rte ? count_rte_read_threads() : 1;
		unsigned int per_queue_ring_size = sDpdkRxToWorkerQueue::calcPerQueueRingSize(RING_SIZE, nb_rx_queues);
		u_int64_t memory_consumption_ring_buffer_worker_thread = (u_int64_t)nb_rx_queues * per_queue_ring_size * 8;
		memory_consumption_sum += memory_consumption_ring_buffer_worker_thread;
		if(log) {
			*log += "ring buffer for worker thread: " + intToString(memory_consumption_ring_buffer_worker_thread / 1024 / 1024) + "MB; ";
		}
	}
	#if WORKER2_THREAD_SUPPORT
	// ring buffer for worker2 thread
	extern int opt_dpdk_worker2_thread;
	if(opt_dpdk_worker2_thread == 2) {
		u_int64_t memory_consumption_ring_buffer_worker2_thread = RING_SIZE * 8;
		memory_consumption_sum += memory_consumption_ring_buffer_worker2_thread;
		if(log) {
			*log += "ring buffer for worker2 thread: " + intToString(memory_consumption_ring_buffer_worker2_thread / 1024 / 1024) + "MB; ";
		}
	}
	#endif
	if(log) {
		*log += "SUM: " + intToString(memory_consumption_sum / 1024 / 1024) + "MB";
	}
#endif
	return(memory_consumption_sum / 1024 / 1024);
}

string cGlobalDpdkTools::dpdk_read_thread_lcore;
string cGlobalDpdkTools::dpdk_worker_thread_lcore;
string cGlobalDpdkTools::dpdk_worker2_thread_lcore;
