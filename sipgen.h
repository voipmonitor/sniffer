#ifndef SIPGEN_H
#define SIPGEN_H


#include <string>
#include <vector>
#include <list>

#include "ip.h"
#include "tools.h"
#include "tools_global.h"


using namespace std;

class sgMaster;
class sgCalls;
class sgCall;
class sgStream;

struct sgParams {
	sgParams() {
		pcap = "";
		interface = "";
		calls = 80;
		rtp = true;
		threads = 4;
		max_time = 0;
		dur_rtp_min = 2;
		dur_rtp_max = 30;
		time_183_ms_min = 50;
		time_183_ms_max = 1000;
		time_200_ms_min = 100;
		time_200_ms_max = 5000;
		log_period = 2;
		sdp_multiplication = 1;
		sdp_multiplication_pct = 100;
	}
	void parse(const char *params);
	void check();
	void printParams();
	string pcap;
	string interface;
	unsigned calls;
	bool rtp;
	unsigned threads;
	unsigned max_time;
	unsigned dur_rtp_min;
	unsigned dur_rtp_max;
	unsigned time_183_ms_min;
	unsigned time_183_ms_max;
	unsigned time_200_ms_min;
	unsigned time_200_ms_max;
	unsigned log_period;
	unsigned sdp_multiplication;
	unsigned sdp_multiplication_pct;
};

class sgPackets {
public:
	struct sPacketInfo {
		u_int16_t size;
		u_int64_t time;
	};
	sgPackets();
	~sgPackets();
	void add(u_char *packet, u_int16_t size, u_int64_t time) {
		if(!first_time) {
			first_time = time;
		} else if(time >= first_time + max_time) {
			full = true;
		}
		sPacketInfo pi;
		pi.size = size;
		pi.time = time;
		info.push_back(pi);
		packets.push_back(packet);
	}
	unsigned size() {
		return(info.size());
	}
	u_int64_t time_packet() {
		return(info[pos].time);
	}
	bool is_full() {
		return(full);
	}
	bool is_aged(u_int64_t now_us) const {
		return(first_time && now_us >= first_time + max_time);
	}
	u_char *get_packet(u_int16_t &size, u_int64_t &time) {
		if(pos >= packets.size()) {
			return(NULL);
		}
		u_char *packet = packets[pos];
		sPacketInfo pi = info[pos];
		size = pi.size;
		time = pi.time;
		++pos;
		return(packet);
	}
	bool completed() {
		return(pos >= packets.size());
	}
private:
	u_int64_t max_time;
	vector<sPacketInfo> info;
	vector<u_char*> packets;
	unsigned pos;
	u_int64_t first_time;
	bool full;
};

class sgPacketsQueue {
public:
	sgPacketsQueue();
	~sgPacketsQueue();
	void add(u_char *packet, u_int16_t size, u_int64_t time) {
		if(!packets_in) {
			packets_in = new FILE_LINE(0) sgPackets;
		}
		packets_in->add(packet, size, time);
		if(packets_in->is_full()) {
			push(packets_in);
			packets_in = NULL;
		}
	}
	void force_push() {
		if(packets_in) {
			push(packets_in);
			packets_in = NULL;
		}
	}
	void flush_if_aged(u_int64_t now_us) {
		if(packets_in && packets_in->is_aged(now_us)) {
			push(packets_in);
			packets_in = NULL;
		}
	}
	void push(sgPackets *packets);
	sgPackets *pop();
	unsigned size() {
		return(queue.size());
	}
private:
	sgPackets *packets_in;
	list<sgPackets*> queue;
	volatile int sync;
};

class sgPacketsDestroyQueue {
public:
	sgPacketsDestroyQueue();
	~sgPacketsDestroyQueue();
	void push(sgPackets *packets);
	bool destroy();
private:
	list<sgPackets*> queue;
	volatile int sync;
};

class sgPacketsPool {
public:
	struct sPacketsItem {
		sgPackets *packets;
		int next;
	};
	struct sMinHeapData {
		inline sMinHeapData() {
			this->index = -1;
		}
		inline sMinHeapData(int index) {
			this->index = index;
		}
		inline int getIndex() {
			return(index);
		}
		int index;
		static inline bool gt(sMinHeapData a, sMinHeapData b, void *cmp_data) {
			sPacketsItem *items = (sPacketsItem*)cmp_data;
			return(items[a.index].packets->time_packet() > items[b.index].packets->time_packet());
		}
		static inline bool lt(sMinHeapData a, sMinHeapData b, void *cmp_data) {
			sPacketsItem *items = (sPacketsItem*)cmp_data;
			return(items[a.index].packets->time_packet() < items[b.index].packets->time_packet());
		}
	};
public:
	sgPacketsPool(int maxItems) {
		this->maxItems = maxItems;
		items = new FILE_LINE(0) sPacketsItem[maxItems];
		for(int i = 0; i < maxItems - 1; i++) {
			items[i].next = i + 1;
		}
		items[maxItems - 1].next = -1;
		minHeap = new FILE_LINE(0) cMinHeap<sMinHeapData>(maxItems, items);
		freeHead = 0;
		usedHead = -1;
		usedCount = 0;
	}
	~sgPacketsPool() {
		delete [] items;
		delete minHeap;
	}
	inline int new_item() {
		if(freeHead == -1) {
			return(-1);
		}
		int _new = freeHead;
		freeHead = items[freeHead].next;
		items[_new].next = usedHead;
		usedHead = _new;
		++usedCount;
		return(_new);
	}
	inline void free_item(int index) {
		if(index < 0 || index >= maxItems) {
			return;
		}
		int *prev = &usedHead;
		while(*prev != -1) {
			if(*prev == index) {
				*prev = items[index].next;
				break;
			}
			prev = &items[*prev].next;
		}
		items[index].next = freeHead;
		freeHead = index;
		--usedCount;
	}
	inline void set(int index, sgPackets *packets) {
		items[index].packets = packets;
	}
	inline bool is_full() {
		return(freeHead == -1);
	}
private:
	sPacketsItem *items;
	cMinHeap<sMinHeapData> *minHeap;
	int maxItems;
	int freeHead;
	int usedHead;
	int usedCount;
friend class sgMaster;
};

class sgMaster {
public:
	struct sStat {
		sStat() {
			calls = 0;
			packets_per_sec = 0;
			bytes_per_sec = 0;
			tx_drops = 0;
		}
		unsigned calls;
		u_int64_t packets_per_sec;
		u_int64_t bytes_per_sec;
		u_int64_t tx_drops;
	};
public:
	sgMaster(unsigned count_calls_instances);
	~sgMaster();
	void set_start_params(unsigned max_calls, unsigned max_time, unsigned remainder_calls = 0);
	void set_dst_pcap(const char *pcap_filename);
	void set_interface(const char *interface);
	void start();
	bool has_failed() const;
	void set_failed();
private:
	void process();
	void process_packet(u_char *packet, u_int16_t size, u_int64_t time);
	void evEnd();
	void evStat(unsigned index, unsigned calls, u_int64_t packets_per_sec, u_int64_t bytes_per_sec, u_int64_t tx_drops);
	void printStat();
	void checkEnd();
	static void *start_destroy_thread(void *arg);
	void destroy_thread();
	static void *start_stat_thread(void *arg);
	void stat_thread_proc();
	static void onSignal(int sig);
private:
	unsigned count_calls_instances;
	sgCalls **calls_instances;
	sStat *stats;
	u_int64_t print_stat_last_at;
	sgPacketsPool *packets_pool;
	u_int64_t time_delay;
	unsigned max_calls;
	unsigned remainder_calls;
	unsigned max_time;
	string pcap_filename;
	PcapDumper *dumper;
	string interface;
	volatile bool end;
	sgPacketsDestroyQueue destroy_queue;
	pthread_t destroy_queue_thread;
	bool destroy_thread_started;
	pthread_t stat_thread;
	bool stat_thread_started;
	volatile bool terminating;
	volatile bool failed;
friend class sgCalls;
};

class sgCalls {
public:
	static const u_int64_t WHEEL_FINE_TICK_US = 100ULL;
	static const unsigned WHEEL_FINE_BUCKETS = 512u;
	static const unsigned WHEEL_FINE_MASK = WHEEL_FINE_BUCKETS - 1u;
	static const u_int64_t WHEEL_COARSE_TICK_US = 10000ULL;
	static const unsigned WHEEL_COARSE_BUCKETS = 1024u;
	static const unsigned WHEEL_COARSE_MASK = WHEEL_COARSE_BUCKETS - 1u;
	static const unsigned TX_RING_FRAME_SIZE = 2048u;
	static const unsigned TX_RING_BLOCK_SIZE = 65536u;
	static const unsigned TX_RING_BLOCK_NR = 128u; // 4096 frames (8 MB) per worker
	static const unsigned TX_BATCH_SIZE = 256u;

	// FIFO circular port pool ensuring maximum cooldown before port reuse.
	struct sPortPool {
		sPortPool() : buf(NULL), cap(0), head(0), tail(0), count(0) {}
		~sPortPool() { delete [] buf; }
		void init(u_int16_t begin_port, u_int16_t end_port, u_int16_t step) {
			delete [] buf;
			cap = (end_port >= begin_port) ? (((end_port - begin_port) / step) + 1u) : 0u;
			buf = cap ? new FILE_LINE(0) u_int16_t[cap] : NULL;
			head = 0;
			tail = 0;
			count = cap;
			for(unsigned i = 0; i < cap; i++) {
				buf[i] = (u_int16_t)(begin_port + i * step);
			}
		}
		inline u_int16_t get() {
			if(!count) {
				return(0);
			}
			u_int16_t p = buf[head];
			if(++head >= cap) head = 0;
			--count;
			return(p);
		}
		inline void free(u_int16_t p) {
			if(!p || count >= cap) {
				return;
			}
			buf[tail] = p;
			if(++tail >= cap) tail = 0;
			++count;
		}
		inline bool empty() const { return(count == 0); }
		u_int16_t *buf;
		unsigned cap;
		unsigned head;
		unsigned tail;
		unsigned count;
	};

	struct sSharedRtpGroup {
		sSharedRtpGroup() : rtp_src_port(0), rtp_dst_port(0), refcount(0) {}
		u_int16_t rtp_src_port;
		u_int16_t rtp_dst_port;
		unsigned refcount;
	};

	sgCalls(sgMaster *master, unsigned master_index,
		const char *callid_prefix,
		vmIP sip_src_ip,
		vmIP sip_dst_ip,
		vmIP rtp_src_ip,
		vmIP rtp_dst_ip,
		vmPort sip_dst_port,
		int cpu_core = -1);
	~sgCalls();
	void start(unsigned max_calls, unsigned max_time, bool run_in_thread);
	void join();
	static void *start_process(void *arg);
	void process();
	void set_dst_pcap(const char *pcap_filename);
	void set_interface(const char *interface);
	static void init_clock();
	static inline u_int64_t now_us() {
		#if defined(__x86_64__) && defined(__SIZEOF_INT128__)
		u_int64_t mul = __atomic_load_n(&clock_us_mul, __ATOMIC_ACQUIRE);
		if(__builtin_expect(mul != 0, 1)) {
			u_int64_t cur = rdtsc();
			u_int64_t base_c = __atomic_load_n(&clock_base_tsc, __ATOMIC_RELAXED);
			u_int64_t delta = cur >= base_c ? (cur - base_c) : 0ULL;
			return(clock_base_mono_us + (u_int64_t)(((__uint128_t)delta * mul) >> CLOCK_US_SHIFT));
		}
		#endif
		return(monotonic_us());
	}
	static inline u_int64_t monotonic_us() {
		timespec ts;
		clock_gettime(CLOCK_MONOTONIC, &ts);
		return((u_int64_t)ts.tv_sec * 1000000ULL + (u_int64_t)ts.tv_nsec / 1000ULL);
	}
	static inline u_int64_t realtime_offset_us() {
		return(__atomic_load_n(&clock_epoch_offset_us, __ATOMIC_ACQUIRE));
	}
	static inline u_int32_t csum_sum(const void *data, unsigned len) {
		const u_char *p = (const u_char*)data;
		u_int32_t sum = 0;
		unsigned i = 0;
		for(; i + 1 < len; i += 2) {
			u_int16_t w;
			memcpy(&w, p + i, 2);
			sum += w;
		}
		if(i < len) {
			u_int16_t last = 0;
			((u_char*)&last)[0] = p[i];
			sum += last;
		}
		return(sum);
	}
	static inline u_int16_t csum_fold16(u_int32_t sum) {
		while(sum >> 16) {
			sum = (sum & 0xFFFFu) + (sum >> 16);
		}
		return((u_int16_t)sum);
	}
	static inline u_int16_t csum_finalize(u_int32_t sum) {
		return((u_int16_t)~csum_fold16(sum));
	}
	static inline u_int16_t csum_finalize_udp(u_int32_t sum) {
		u_int16_t c = csum_finalize(sum);
		return(c ? c : 0xFFFFu);
	}
	static inline u_int32_t csum_ipv4_pseudo(u_int32_t saddr_be, u_int32_t daddr_be, u_int16_t udp_len_be) {
		u_int32_t sum = 0;
		sum += (saddr_be & 0xFFFFu) + (saddr_be >> 16);
		sum += (daddr_be & 0xFFFFu) + (daddr_be >> 16);
		sum += htons(IPPROTO_UDP);
		sum += udp_len_be;
		return(sum);
	}
	inline u_int32_t next_rand() {
		u_int64_t x = rng_state;
		x ^= x >> 12;
		x ^= x << 25;
		x ^= x >> 27;
		rng_state = x;
		return((u_int32_t)((x * 2685821657736338717ULL) >> 32));
	}
	inline u_int32_t rand_range(u_int32_t min_val, u_int32_t max_val) {
		if(max_val <= min_val) {
			return(min_val);
		}
		return(min_val + (next_rand() % (max_val - min_val + 1u)));
	}
	static inline u_int32_t mix32(u_int32_t h) {
		h ^= h >> 16;
		h *= 0x85ebca6bu;
		h ^= h >> 13;
		h *= 0xc2b2ae35u;
		h ^= h >> 16;
		return(h ? h : 1u);
	}
	inline u_int32_t alloc_ssrc() {
		u_int32_t seq = ++ssrc_seq;
		u_int32_t key = ((u_int32_t)(master_index & 0xFFu) << 24) ^ (seq & 0x00FFFFFFu) ^ 0x9E3779B9u;
		return(mix32(key));
	}
private:
	static void init_clock_once();
	u_char *create_udp_packet(const u_char *data, unsigned int data_len,
				  vmIPport *src, vmIPport *dst,
				  u_int16_t ip_id,
				  unsigned *packet_len,
				  u_char *dst_buf = NULL);
	sgCall *newCall(int32_t slot_idx, u_int64_t start_us);
	void release_shared_rtp_group(int32_t group_idx);
	bool is_shared_rtp_emitter(int32_t slot_idx, int32_t group_idx) const;
	void sendPacket(const u_char *data, unsigned data_len,
			vmIPport *src, vmIPport *dst, u_int16_t ip_id, u_int64_t time);
	bool sendPrebuiltRtp(sgStream *stream, u_int64_t time);
	int open_tx_ring();
	void close_tx_ring();
	u_char *acquire_tx_frame(unsigned max_len);
	void commit_tx_frame(u_int16_t len);
	int flush_tx_ring(bool force = false);
	void wheel_init(u_int64_t start_us);
	void wheel_schedule(int32_t slot_idx, u_int64_t due_us);
	int32_t wheel_pop_fine();
	int32_t wheel_pop_coarse();
	u_int64_t wheel_next_due_us() const;
private:
	sgMaster *master;
	unsigned master_index;
	string callid_prefix;
	vmIP sip_src_ip;
	vmIP sip_dst_ip;
	vmIP rtp_src_ip;
	vmIP rtp_dst_ip;
	vmPort sip_dst_port;
	int cpu_core;
	u_char src_mac[6];
	u_char dst_mac[6];
	sPortPool sip_src_port_used;
	sPortPool rtp_src_port_used;
	sPortPool rtp_dst_port_used;
	u_int32_t ssrc_seq;
	u_int64_t call_seq;
	u_int64_t rng_state;
	vector<sgCall*> call_slots;
	vector<sSharedRtpGroup> shared_rtp_groups;
	unsigned shared_rtp_group_size;
	unsigned shared_rtp_slots;
	unsigned active_calls;
	u_int64_t wheel_fine_tick;
	u_int64_t wheel_coarse_tick;
	int32_t wheel_fine_head[WHEEL_FINE_BUCKETS];
	int32_t wheel_fine_tail[WHEEL_FINE_BUCKETS];
	int32_t wheel_coarse_head[WHEEL_COARSE_BUCKETS];
	int32_t wheel_coarse_tail[WHEEL_COARSE_BUCKETS];
	unsigned max_calls;
	unsigned max_time;
	u_int64_t stop_time_us;
	string pcap_filename;
	PcapDumper *dumper;
	string interface;
	pcap_t *pcap;
	int tx_fd;
	u_char *tx_ring;
	size_t tx_ring_size;
	unsigned tx_frame_nr;
	unsigned tx_ring_mask;
	unsigned tx_ring_idx;
	unsigned tx_pending;
	void *tx_cur_hdr;
	u_int64_t tx_drops;
	sgPacketsQueue packets_queue;
	pthread_t thread;
	bool thread_started;
	volatile bool end;
	u_int64_t packets_counter;
	u_int64_t bytes_counter;
	u_int64_t packets_counter_last_time;
	static const unsigned int CLOCK_US_SHIFT = 40u;
	static pthread_once_t clock_once;
	static u_int64_t clock_base_tsc;
	static u_int64_t clock_base_mono_us;
	static u_int64_t clock_us_mul;
	static u_int64_t clock_epoch_offset_us;
friend class sgMaster;
friend class sgCall;
friend class sgStream;
};

class sgCall {
public:
	enum eState {
		state_na,
		state_invite,
		state_100,
		state_183,
		state_invite_ok,
		state_ack,
		state_streams,
		state_bye,
		state_bye_ok,
		state_end
	};
	enum eRsltProcess {
		rslt_end = -1,
		rslt_na = 0,
		rslt_sip = 1,
		rslt_rtp = 2,
		rslt_rtp_skip = 3
	};
public:
	sgCall(sgCalls *calls, u_int64_t start_us, int32_t slot_idx, int32_t shared_group_idx,
	       u_int16_t rtp_src_port, u_int16_t rtp_dst_port);
	~sgCall();
private:
	string create_callid();
	string create_number();
	string create_domain();
	string create_tag();
	inline string rand_str(const char *charset, const int charset_size, int len_min, int len_max) {
		int len = (int)calls->rand_range((u_int32_t)len_min, (u_int32_t)len_max);
		string rslt;
		rslt.reserve(len);
		for(int i = 0; i < len; ++i) {
			rslt += charset[calls->next_rand() % (u_int32_t)charset_size];
		}
		return(rslt);
	}
	eRsltProcess process_state(u_int64_t time);
	void set_next_state();
	void create_sip_packet(u_int64_t time);
	void create_rtp_packets(u_int64_t time);
	string create_sip_invite();
	string create_sip_100();
	string create_sip_183();
	string create_sip_invite_ok();
	string create_sip_ack();
	string create_sip_bye();
	string create_sip_bye_ok();
	string create_sip(eState state);
	u_int8_t direction(eState state);
private:
	sgCalls *calls;
	int32_t slot_idx;
	int32_t shared_group_idx;
	int32_t wheel_next;
	string callid;
	string from;
	string from_domain;
	string from_tag;
	string to;
	string to_domain;
	string to_tag;
	string branch_invite;
	string branch_ack;
	string branch_bye;
	string ua_src;
	string ua_dst;
	u_int16_t cseq_invite;
	u_int16_t cseq_bye;
	u_int16_t sip_ip_id_a;
	u_int16_t sip_ip_id_b;
	vmIPport sip_src;
	vmIPport sip_dst;
	vmIPport rtp_src;
	vmIPport rtp_dst;
	sgStream *stream_a;
	sgStream *stream_b;
	eState state;
	u_int64_t last_state_at;
	eState next_state;
	u_int64_t next_state_at;
	u_int64_t invite_at;
	u_int64_t begin_streams_at;
	u_int64_t streams_duration;
friend class sgCalls;
friend class sgStream;
};

class sgStream {
public:
	static const unsigned RTP_PAYLOAD_SIZE = 160u;
	static const unsigned RTP_FRAME_SIZE = 14u + 20u + 8u + 12u + RTP_PAYLOAD_SIZE; // 214 B
	static const unsigned MELODY_FRAMES = 384u; // 7.68 s @ 20 ms (4 bars of 125 BPM Atari Ghostbusters loop)
	sgStream(sgCall *call, u_int8_t direction);
	~sgStream();
	void create_rtp_packet(u_int64_t time);
	inline u_int16_t emit_ipv4_frame(u_char *dst_buf) {
		memcpy(dst_buf, hdr_tpl, 54u);
		u_char *ip_p = dst_buf + 14u;
		u_char *udp_p = dst_buf + 34u;
		u_char *rtp_p = dst_buf + 42u;

		u_int16_t id_be = htons(ip_id++);
		memcpy(ip_p + 4, &id_be, 2);
		u_int32_t ip_s = (u_int32_t)ip_csum_base + (u_int32_t)id_be;
		ip_s = (ip_s & 0xFFFFu) + (ip_s >> 16);
		u_int16_t ip_csum = (u_int16_t)~ip_s;
		memcpy(ip_p + 10, &ip_csum, 2);

		u_char b1 = first_pkt ? (u_char)(0x80u | 8u) : (u_char)8u;
		first_pkt = false;
		rtp_p[1] = b1;
		u_int16_t seq_be = htons(seq++);
		u_int32_t ts_be = htonl(ts);
		ts += RTP_PAYLOAD_SIZE;
		memcpy(rtp_p + 2, &seq_be, 2);
		memcpy(rtp_p + 4, &ts_be, 4);

		unsigned f = melody_pos;
		if(++melody_pos >= MELODY_FRAMES) melody_pos = 0;
		u_int8_t ch = direction ? 1u : 0u;
		const u_char *payload = pcma_frame(ch, f);

		u_int16_t w0;
		memcpy(&w0, rtp_p, 2);
		u_int32_t us = (u_int32_t)udp_csum_base + (u_int32_t)pcma_frame_csum(ch, f) +
			       (u_int32_t)w0 + (u_int32_t)seq_be + (ts_be & 0xFFFFu) + (ts_be >> 16);
		us = (us & 0xFFFFu) + (us >> 16);
		us = (us & 0xFFFFu) + (us >> 16);
		u_int16_t ucs = (u_int16_t)~us;
		if(!ucs) ucs = 0xFFFFu;
		memcpy(udp_p + 6, &ucs, 2);

		memcpy(dst_buf + 54u, payload, RTP_PAYLOAD_SIZE);
		return((u_int16_t)RTP_FRAME_SIZE);
	}
	static void init_pcma_melody();
	static const u_char *pcma_frame(u_int8_t channel, unsigned frame_idx);
	static u_int16_t pcma_frame_csum(u_int8_t channel, unsigned frame_idx);
private:
	void init_ipv4_template();
	static void init_pcma_melody_once();
	static u_char linear_to_alaw(int16_t pcm_val);
	sgCall *call;
	u_int8_t direction;
	u_int32_t ssrc;
	u_int16_t seq;
	u_int32_t ts;
	u_int16_t ip_id;
	unsigned melody_pos;
	bool first_pkt;
	bool is_ipv4;
	u_char hdr_tpl[54];
	u_int16_t ip_csum_base;
	u_int16_t udp_csum_base;
	static pthread_once_t pcma_once;
	static u_char pcma_buf[2][MELODY_FRAMES][RTP_PAYLOAD_SIZE];
	static u_int16_t pcma_csum[2][MELODY_FRAMES];
};


#endif // SIPGEN_H
