/* Martin Vit support@voipmonitor.org
 * This program is free software, distributed under the terms of
 * the GNU General Public License Version 2.
*/

#ifndef SNIFF_H
#define SNIFF_H

#include <queue>
#include <map>
#include <set>
#include <semaphore.h>

#include "rqueue.h"
#include "voipmonitor.h"
#include "calltable.h"
#include "pcap_queue_block.h"
#include "fraud.h"
#include "tools.h"
#include "audiocodes.h"

#ifdef FREEBSD
#include <machine/endian.h>
#else
#include "asm/byteorder.h"
#endif

#define RTP_FIXED_HEADERLEN 12


struct sNatAliasesIpData : public map<vmIP, vmIP> {};

struct sNatAliases {
	inline vmIP find(vmIP ip) {
		sNatAliasesIpData::iterator iter = ip_data.find(ip);
		if(iter != ip_data.end()) {
			return(iter->second);
		}
		return(0);
	}
	inline bool find(vmIP ip, vmIP *rslt) {
		sNatAliasesIpData::iterator iter = ip_data.find(ip);
		if(iter != ip_data.end()) {
			*rslt = iter->second;
			return(true);
		}
		return(false);
	}
	inline void add(vmIP local_ip, vmIP extern_ip) {
		ip_data[local_ip] = extern_ip;
	}
	inline void add(sNatAliases *data) {
		if(!data) {
			return;
		}
		for(sNatAliasesIpData::iterator iter = data->ip_data.begin(); iter != data->ip_data.end(); iter++) {
			ip_data[iter->first] = iter->second;
		}
	}
	inline bool isSet() {
		return(!ip_data.empty());
	}
	inline string getString(const char *separator) {
		ostringstream outStr;
		for(sNatAliasesIpData::iterator iter = ip_data.begin(); iter != ip_data.end(); iter++) {
			if(iter != ip_data.begin()) {
				outStr << separator;
			}
			outStr << iter->first.getString(true) << '=' << iter->second.getString(true);
		}
		return(outStr.str());
	}
	inline bool remove(vmIP local_ip) {
		return(ip_data.erase(local_ip) > 0);
	}
	inline void remove_all() {
		ip_data.clear();
	}
	sNatAliasesIpData ip_data;
};

class cNatAliases {
public:
	cNatAliases() {
		_sync = 0;
	}
	inline vmIP find(vmIP ip, bool use_lock = true) {
		vmIP rslt;
		if(use_lock) lock();
		rslt = ip_data.find(ip);
		if(use_lock) unlock();
		return(rslt);
	}
	inline bool find(vmIP ip, vmIP *rslt, bool use_lock = true) {
		bool found;
		if(use_lock) lock();
		found = ip_data.find(ip, rslt);
		if(use_lock) unlock();
		return(found);
	}
	inline void add(vmIP local_ip, vmIP extern_ip) {
		lock();
		ip_data.add(local_ip, extern_ip);
		unlock();
	}
	inline bool isSet(bool use_lock = true) {
		bool rslt;
		if(use_lock) lock();
		rslt = ip_data.isSet();
		if(use_lock) unlock();
		return(rslt);
	}
	inline string getString(const char *separator) {
		string rslt;
		lock();
		rslt = ip_data.getString(separator);
		unlock();
		return(rslt);
	}
	inline bool remove(vmIP local_ip) {
		lock();
		bool rslt = ip_data.remove(local_ip);
		unlock();
		return(rslt);
	}
	inline void remove_all() {
		lock();
		ip_data.remove_all();
		unlock();
	}
	void lock() {
		__SYNC_LOCK(_sync);
	}
	void unlock() {
		__SYNC_UNLOCK(_sync);
	}
public:
	sNatAliases ip_data;
private:
	volatile int _sync;
};


void *rtp_read_thread_func(void *arg);
bool add_rtp_read_thread();
bool set_remove_rtp_read_thread();
int get_index_rtp_read_thread_min_size();
int get_index_rtp_read_thread_min_calls();
int get_index_rtp_read_thread_min_cpu();
int get_index_rtp_rd_thread_min_calls();
double get_rtp_sum_cpu_usage(double *max, double *min, int pstatDataIndex);
string get_rtp_threads_cpu_usage(int pstatDataIndex, bool callPstat = true);

#ifdef HAS_NIDS
void readdump_libnids(pcap_t *handle);
#endif

enum eProcessPcapType {
	_pp_read_file = 1,
	_pp_process_calls = 2,
	_pp_dedup = 4,
	_pp_anonymize_ip = 8,
	_pp_prepare_rtcp_data = 16,
	_pp_srtp_decode = 32
};

bool open_global_pcap_handle(const char *pcap, string *error = NULL);
bool process_pcap(const char *pcap_source, const char *pcap_destination, int process_pcap_type, string *error = NULL);
void readdump_libpcap(pcap_t *handle, u_int16_t handle_index, int handle_dlt, PcapDumper *destination, int process_pcap_type);

unsigned int setCallFlags(unsigned long int flags, sNatAliases **nat_aliases,
			  vmIP ip_src, vmIP ip_dst,
			  const char *caller, const char *called,
			  const char *caller_domain, const char *called_domain,
			  ParsePacket::ppContentsX *parseContents,
			  int sensor_id,
			  bool reconfigure = false);

extern bool opt_audiocodes;
extern bool opt_kamailio_subst;
extern bool opt_ribbonsbc_subst;
extern bool sip_data_subst;
extern int opt_t2_boost_direct_rtp;
extern int opt_pipeline_v2;

// Lightweight lock-free-read in-order SIP-to-RTP synchronization ring ensuring RTP never races ahead
// of prior SIP/SDP writes into Calltable::calls_hash, without blocking ppt_detach on ring saturation.
// Define SIP_RTP_SYNC_RING_SIZE_FIX to a power-of-two slot count (default 4096) for the fixed-size
// inline ring; comment out or compile with -DSIP_RTP_SYNC_RING_SIZE_FIX=0 for the dynamic
// generational ring (1024 -> 2048 -> 4096 -> 8192 -> 16384).
class ProcessRtpPacket;

#ifndef SIP_RTP_SYNC_RING_SIZE_FIX
#define SIP_RTP_SYNC_RING_SIZE_FIX 4096
#endif
struct sSipRtpSync {
	struct sSlot {
		volatile int32_t pending;
		char _pad[VM_CACHELINE_SIZE - sizeof(int32_t)];
	};
#if defined(SIP_RTP_SYNC_RING_SIZE_FIX) && (SIP_RTP_SYNC_RING_SIZE_FIX) > 0
	static const unsigned RING_SIZE = SIP_RTP_SYNC_RING_SIZE_FIX;
	static const unsigned RING_MASK = RING_SIZE - 1u;
	typedef char _ring_size_pow2_check[(RING_SIZE >= 4u && (RING_SIZE & (RING_SIZE - 1u)) == 0u) ? 1 : -1];
	char _pad_open[VM_CACHELINE_SIZE];
	volatile u_int32_t open_seq;
	volatile u_int32_t last_sealed_seq;
	volatile int open_has_sip;
	char _pad_completed[VM_CACHELINE_SIZE];
	volatile u_int32_t completed_seq;
	ProcessRtpPacket *rtp_wait_target;
	char _pad_seal_lock[VM_CACHELINE_SIZE];
	cPaddedSpinLock _seal_lock;
	char _pad_adv_lock[VM_CACHELINE_SIZE];
	cPaddedSpinLock _advance_lock;
	cAdaptiveWake wake;
	char _pad_slots[VM_CACHELINE_SIZE];
	sSlot slots[RING_SIZE];
	sSipRtpSync();
	u_int32_t acquire_packet() __attribute__((noinline));
	u_int32_t seal_for_rtp_batch() __attribute__((noinline));
	void on_slot_empty() __attribute__((noinline));
	void set_rtp_wait_target(ProcessRtpPacket *target) __attribute__((noinline, cold));
	void reset() __attribute__((noinline, cold));
	static inline bool is_before(u_int32_t a, u_int32_t b) {
		return (int32_t)(a - b) < 0;
	}
	inline bool is_done(u_int32_t req) const {
		return !req || !is_before(ATOMIC_LOAD(completed_seq), req);
	}
	inline void add_ref(u_int32_t seq) {
		__sync_add_and_fetch(&slots[seq & RING_MASK].pending, 1);
	}
	inline void release_ref(u_int32_t seq, int32_t count = 1) {
		if(__sync_sub_and_fetch(&slots[seq & RING_MASK].pending, count) == 0) {
			on_slot_empty();
		}
	}
private:
	bool advance_completed_locked();
#else
	static const unsigned INIT_RING_SIZE = 1024;
	static const unsigned MAX_RING_GENS = 5; // 1024, 2048, 4096, 8192, 16384
	static const unsigned SEQ_GEN_SHIFT = 29;
	static const u_int32_t SEQ_RAW_MASK = (1u << SEQ_GEN_SHIFT) - 1u;
	static inline unsigned seq_gen(u_int32_t seq) {
		return (unsigned)(seq >> SEQ_GEN_SHIFT);
	}
	static inline u_int32_t seq_raw(u_int32_t seq) {
		return seq & SEQ_RAW_MASK;
	}
	static inline u_int32_t make_seq(unsigned gen, u_int32_t raw) {
		return ((u_int32_t)gen << SEQ_GEN_SHIFT) | (raw & SEQ_RAW_MASK);
	}
	static inline unsigned gen_size(unsigned gen) {
		return INIT_RING_SIZE << gen;
	}
	static inline u_int32_t next_raw(u_int32_t raw) {
		raw = (raw + 1u) & SEQ_RAW_MASK;
		return raw ? raw : 1u;
	}
	static inline bool is_before(u_int32_t a, u_int32_t b) {
		return (int32_t)((a - b) << (32 - SEQ_GEN_SHIFT)) < 0;
	}
	char _pad_tables[VM_CACHELINE_SIZE];
	sSlot * volatile tables[MAX_RING_GENS];
	volatile u_int32_t gen_start_raw[MAX_RING_GENS];
	char _pad_open[VM_CACHELINE_SIZE];
	volatile u_int32_t open_seq;
	volatile u_int32_t last_sealed_seq;
	volatile int open_has_sip;
	unsigned open_gen;
	char _pad_completed[VM_CACHELINE_SIZE];
	volatile u_int32_t completed_seq;
	unsigned completed_gen;
	ProcessRtpPacket *rtp_wait_target;
	char _pad_seal_lock[VM_CACHELINE_SIZE];
	cPaddedSpinLock _seal_lock;
	char _pad_adv_lock[VM_CACHELINE_SIZE];
	cPaddedSpinLock _advance_lock;
	cAdaptiveWake wake;
	sSlot init_slots[INIT_RING_SIZE];
	sSipRtpSync();
	~sSipRtpSync();
	u_int32_t acquire_packet() __attribute__((noinline));
	u_int32_t seal_for_rtp_batch() __attribute__((noinline));
	void on_slot_empty() __attribute__((noinline));
	void set_rtp_wait_target(ProcessRtpPacket *target) __attribute__((noinline, cold));
	void reset() __attribute__((noinline, cold));
	inline bool is_done(u_int32_t req) const {
		return !req || !is_before(ATOMIC_LOAD(completed_seq), req);
	}
	inline sSlot *slot_for(u_int32_t seq) {
		unsigned g = seq_gen(seq);
		sSlot *tbl = ATOMIC_LOAD(tables[g]);
		return &tbl[seq & (gen_size(g) - 1u)];
	}
	inline void add_ref(u_int32_t seq) {
		__sync_add_and_fetch(&slot_for(seq)->pending, 1);
	}
	inline void release_ref(u_int32_t seq, int32_t count = 1) {
		if(__sync_sub_and_fetch(&slot_for(seq)->pending, count) == 0) {
			on_slot_empty();
		}
	}
private:
	bool advance_completed_locked();
	sSlot *alloc_next_gen_locked(unsigned next_gen, u_int32_t start_raw) __attribute__((noinline, cold));
#endif
};
extern sSipRtpSync g_sip_rtp_sync;

// Coalesces consecutive pcap_block_store::unlock_packet() calls for the same 1 MB block
// inside a batch into a single atomic subtraction per block (100x-1000x fewer L3 atomic bounces).
struct sBatchBlockUnlock {
	pcap_block_store *last_block;
	int pending;
	inline sBatchBlockUnlock() : last_block(NULL), pending(0) {}
	inline ~sBatchBlockUnlock() { flush(); }
	inline void unlock(pcap_block_store *blk) {
		if(if_likely(blk == last_block)) {
			++pending;
		} else {
			if(last_block && pending) {
				last_block->unlock_packets(pending);
			}
			last_block = blk;
			pending = 1;
		}
	}
	inline void flush() {
		if(last_block && pending) {
			last_block->unlock_packets(pending);
			last_block = NULL;
			pending = 0;
		}
	}
};
extern int opt_preprocess_packet_stack;


/* this is copied from libpcap sll.h header file, which is not included in debian distribution */
#define SLL_ADDRLEN       8               /* length of address field */
struct sll_header {
	u_int16_t sll_pkttype;          /* packet type */
	u_int16_t sll_hatype;           /* link-layer address type */
	u_int16_t sll_halen;            /* link-layer address length */
	u_int8_t sll_addr[SLL_ADDRLEN]; /* link-layer address */
	u_int16_t sll_protocol;         /* protocol */
};

struct sll2_header {
	uint16_t sll2_protocol;			/* protocol */
	uint16_t sll2_reserved_mbz;		/* reserved - must be zero */
	uint32_t sll2_if_index;			/* 1-based interface index */
	uint16_t sll2_hatype;			/* link-layer address type */
	uint8_t  sll2_pkttype;			/* packet type */
	uint8_t  sll2_halen;			/* link-layer address length */
	uint8_t  sll2_addr[SLL_ADDRLEN];	/* link-layer address */
};

#define IS_RTP(data, datalen) ((datalen) >= 2 && (htons(*(u_int16_t*)(data)) & 0xC000) == 0x8000)
#define IS_STUN(data, datalen) ((datalen) >= 2 && (htons(*(u_int16_t*)(data)) & 0xC000) == 0x0 && \
				(*(u_int16_t*)(data) == 0x0100 || *(u_int16_t*)(data) == 0x0101 || *(u_int16_t*)(data) == 0x1101 || \
				 *(u_int16_t*)(data) == 0x0200 || *(u_int16_t*)(data) == 0x0201 || *(u_int16_t*)(data) == 0x1201))
#define IS_DTLS(data, datalen) ((datalen) >= 13 && ((u_char*)(data))[0] >= 0x14 && ((u_char*)(data))[0] <= 0x19 && ((u_char*)(data))[1] == 0xfe && (((u_char*)(data))[2] == 0xff || ((u_char*)(data))[2] == 0xfd))
#define IS_DTLS_HANDSHAKE(data, datalen) ((datalen) >= 13 && ((u_char*)(data))[0] == 0x16 && ((u_char*)(data))[1] == 0xfe && (((u_char*)(data))[2] == 0xff || ((u_char*)(data))[2] == 0xfd))
#define IS_MRCP(data, datalen) ((datalen) >= 4 && ((char*)(data))[0] == 'M' && ((char*)(data))[1] == 'R' && ((char*)(data))[2] == 'C' && ((char*)(data))[3] == 'P')
#define IS_BFCP(data, datalen) ((datalen) >= 12 && (((u_char*)(data))[0] == 0x20 || (((u_char*)(data))[0] & 0xE7) == 0x40) && ((u_char*)(data))[1] >= 1 && ((u_char*)(data))[1] <= 17)

inline bool check_udptl(u_char *data, u_int32_t datalen) {
	if(datalen <= 4) {
		return(false);
	}
	u_int32_t ifp_offset;
	u_int32_t ifp_len;
	if(data[2] < 0x80) {
		ifp_offset = 3;
		ifp_len = data[2];
	} else if((data[2] & 0xC0) == 0x80) {
		ifp_offset = 4;
		ifp_len = ((data[2] & 0x3F) << 8) | data[3];
	} else {
		return(false);
	}
	if(ifp_len < 1 || ifp_offset + ifp_len >= datalen) {
		return(false);
	}
	u_char ifp0 = data[ifp_offset];
	if(ifp_len == 1 ?
	    (ifp0 & 0xA1) != 0 :
	    ((ifp0 & 0xC0) != 0xC0 && (ifp0 & 0xE0) != 0x20)) {
		return(false);
	}
	u_char er0 = data[ifp_offset + ifp_len];
	return(er0 < 0x10 || (er0 & 0x80));
}
#define IS_UDPTL(data, datalen) check_udptl((u_char*)(data), (u_int32_t)(datalen))


enum e_packet_type {
	_t_packet_sip = 1,
	_t_packet_rtp,
	_t_packet_rtp_payload,
	_t_packet_rtcp,
	_t_packet_dtls,
	_t_packet_mrcp,
	_t_packet_bfcp,
	_t_packet_skinny,
	_t_packet_mgcp,
	_t_packet_diameter
};

enum e_packet_s_type {
	_t_packet_s = 1,
	_t_packet_s_stack,
	_t_packet_s_plus_pointer,
	_t_packet_s_process_0,
	_t_packet_s_process
};

enum e_packet_alloc_type {
	_t_packet_alloc_na = 0,
	_t_packet_alloc_header_std = 1,
	_t_packet_alloc_header_plus = 2
};

struct packet_s_kamailio_subst {
	vmIP saddr;
	vmIP daddr;
	vmPort source; 
	vmPort dest;
	timeval ts;
	bool is_tcp;
};

struct packet_s {
	u_int8_t __type;
	#if USE_PACKET_NUMBER
	u_int64_t packet_number;
	#endif
	#if not EXPERIMENTAL_PACKETS_WITHOUT_IP
	vmIP _saddr;
	vmIP _daddr; 
	#endif
	u_int32_t _datalen; 
	u_int32_t _datalen_set; 
	pcap_pkthdr *header_pt; 
	const u_char *packet; 
	pcap_block_store *block_store; 
	u_int32_t block_store_index; 
	vmIP sensor_ip;
	u_int16_t handle_index; 
	u_int16_t dlt; 
	u_int16_t sensor_id_u;
	vmPort _source; 
	vmPort _dest;
	u_int16_t _dataoffset;
	u_int16_t header_ip_encaps_offset;
	u_int16_t header_ip_offset;
	#if not NOT_USE_SEPARATE_TIME_US
	u_int64_t time_us;
	#endif
	sPacketInfoData pid;
	packet_flags pflags;
	bool need_sip_process : 1;
	bool is_rtp : 1;
	bool skip : 1;
	bool _blockstore_lock : 1;
	enum e_packet_alloc_type _packet_alloc_type : 2;
	#if not EXPERIMENTAL_SUPPRESS_AUDIOCODES
	sAudiocodes *audiocodes;
	#endif
	#if not EXPERIMENTAL_SUPPRESS_KAMAILIO
	packet_s_kamailio_subst *kamailio_subst;
	#endif
	inline vmIP saddr_(bool encaps = false) {
		if(encaps) {
			iphdr2 *header_ip = header_ip_(true);
			return(header_ip ?
				header_ip->get_saddr() :
				vmIP(0));
		}
		if(if_unlikely(sip_data_subst)) {
			#if not EXPERIMENTAL_SUPPRESS_AUDIOCODES
			if(if_unlikely(opt_audiocodes && audiocodes)) {
				return(audiocodes->packet_source_ip);
			}
			#endif
			#if not EXPERIMENTAL_SUPPRESS_KAMAILIO
			if(if_unlikely((opt_kamailio_subst || opt_ribbonsbc_subst) && kamailio_subst)) {
				return(kamailio_subst->saddr);
			}
			#endif
		}
		#if not EXPERIMENTAL_PACKETS_WITHOUT_IP
		return(_saddr);
		#else
		iphdr2 *header_ip = header_ip_();
		return(header_ip ?
			header_ip->get_saddr() :
			vmIP(0));
		#endif
	}
	#if not EXPERIMENTAL_PACKETS_WITHOUT_IP
	inline vmIP *saddr_pt_() {
		if(if_unlikely(sip_data_subst)) {
			#if not EXPERIMENTAL_SUPPRESS_AUDIOCODES
			if(if_unlikely(opt_audiocodes && audiocodes)) {
				return(&audiocodes->packet_source_ip);
			}
			#endif
			#if not EXPERIMENTAL_SUPPRESS_KAMAILIO
			if(if_unlikely((opt_kamailio_subst || opt_ribbonsbc_subst) && kamailio_subst)) {
				return(&kamailio_subst->saddr);
			}
			#endif
		}
		return(&_saddr);
	}
	#endif
	inline vmIP daddr_(bool encaps = false) {
		if(encaps) {
			iphdr2 *header_ip = header_ip_(true);
			return(header_ip ?
				header_ip->get_daddr() :
				vmIP(0));
		}
		if(if_unlikely(sip_data_subst)) {
			#if not EXPERIMENTAL_SUPPRESS_AUDIOCODES
			if(if_unlikely(opt_audiocodes && audiocodes)) {
				return(audiocodes->packet_dest_ip);
			}
			#endif
			#if not EXPERIMENTAL_SUPPRESS_KAMAILIO
			if(if_unlikely((opt_kamailio_subst || opt_ribbonsbc_subst) && kamailio_subst)) {
				return(kamailio_subst->daddr);
			}
			#endif
		}
		#if not EXPERIMENTAL_PACKETS_WITHOUT_IP
		return(_daddr);
		#else
		iphdr2 *header_ip = header_ip_();
		return(header_ip ?
			header_ip->get_daddr() :
			vmIP(0));
		#endif
	}
	#if not EXPERIMENTAL_PACKETS_WITHOUT_IP
	inline vmIP *daddr_pt_() {
		if(if_unlikely(sip_data_subst)) {
			#if not EXPERIMENTAL_SUPPRESS_AUDIOCODES
			if(if_unlikely(opt_audiocodes && audiocodes)) {
				return(&audiocodes->packet_dest_ip);
			}
			#endif
			#if not EXPERIMENTAL_SUPPRESS_KAMAILIO
			if(if_unlikely((opt_kamailio_subst || opt_ribbonsbc_subst) && kamailio_subst)) {
				return(&kamailio_subst->daddr);
			}
			#endif
		}
		return(&_daddr);
	}
	#endif
	inline vmPort source_() {
		if(if_unlikely(sip_data_subst)) {
			#if not EXPERIMENTAL_SUPPRESS_AUDIOCODES
			if(if_unlikely(opt_audiocodes && audiocodes)) {
				return(audiocodes->packet_source_port);
			}
			#endif
			#if not EXPERIMENTAL_SUPPRESS_KAMAILIO
			if(if_unlikely((opt_kamailio_subst || opt_ribbonsbc_subst) && kamailio_subst)) {
				return(kamailio_subst->source);
			}
			#endif
		}
		return(_source);
	}
	inline vmPort dest_() {
		if(if_unlikely(sip_data_subst)) {
			#if not EXPERIMENTAL_SUPPRESS_AUDIOCODES
			if(if_unlikely(opt_audiocodes && audiocodes)) {
				return(audiocodes->packet_dest_port);
			}
			#endif
			#if not EXPERIMENTAL_SUPPRESS_KAMAILIO
			if(if_unlikely((opt_kamailio_subst || opt_ribbonsbc_subst) && kamailio_subst)) {
				return(kamailio_subst->dest);
			}
			#endif
		}
		return(_dest);
	}
	inline char *data_() {
		return((char*)(packet + dataoffset_()));
	}
	inline u_int32_t datalen_() {
		if(_datalen_set) {
			return(_datalen_set);
		}
		return(datalen_orig_());
	}
	inline u_int32_t datalen_orig_() {
		#if not EXPERIMENTAL_SUPPRESS_AUDIOCODES
		if(if_unlikely(opt_audiocodes && audiocodes)) {
			return(_datalen - audiocodes->get_data_offset((u_char*)(packet + _dataoffset), _datalen));
		}
		#endif
		return(_datalen);
	}
	inline void set_datalen_(u_int32_t datalen) {
		if(datalen != datalen_()) {
			_datalen_set = datalen;
		}
	}
	inline u_int32_t dataoffset_() {
		#if not EXPERIMENTAL_SUPPRESS_AUDIOCODES
		if(if_unlikely(opt_audiocodes && audiocodes)) {
			return(_dataoffset + 
			       audiocodes->get_data_offset((u_char*)(packet + _dataoffset), _datalen));
		}
		#endif
		return(_dataoffset);
	}
	inline iphdr2 *header_ip_(bool encaps = false) {
		if(encaps) {
			return(header_ip_encaps_offset != 0xFFFF && header_ip_encaps_offset < header_ip_offset ?
				(iphdr2*)(packet + header_ip_encaps_offset) :
				NULL);
		}
		return((iphdr2*)(packet + header_ip_offset));
	}
	inline u_int8_t header_ip_protocol(bool encaps = false) {
		if(encaps) {
			return(header_ip_encaps_offset != 0xFFFF && header_ip_encaps_offset < header_ip_offset ?
				((iphdr2*)(packet + header_ip_encaps_offset))->get_protocol(header_pt->caplen - header_ip_encaps_offset) :
				0xFF);
		}
		return(((iphdr2*)(packet + header_ip_offset))->get_protocol(header_pt->caplen - header_ip_offset));
	}
	inline udphdr2 *header_udp_() {
		iphdr2 *header_ip = header_ip_();
		return((udphdr2*)((char*)header_ip + header_ip->get_hdr_size()));
	}
	inline tcphdr2 *header_tcp_() {
		iphdr2 *header_ip = header_ip_();
		return((tcphdr2*)((char*)header_ip + header_ip->get_hdr_size()));
	}
	inline u_int32_t tcp_seq() {
		if(pflags.get_tcp()) {
			tcphdr2 *header_tcp = header_tcp_();
			if(header_tcp) {
				return(header_tcp->seq);
			}
		}
		return(0);
	}
	inline int sensor_id_() {
		return(sensor_id_u == 0xFFFF ? -1 : sensor_id_u);
	}
	inline packet_s() {
		__type = _t_packet_s;
		init();
	}
	inline u_int64_t getTimeUS() {
		#if not NOT_USE_SEPARATE_TIME_US
		return(time_us);
		#else
		#if not EXPERIMENTAL_SUPPRESS_KAMAILIO
		if(kamailio_subst && isSetTimeval(kamailio_subst->ts)) {
			return(::getTimeUS(kamailio_subst->ts));
		}
		#endif
		return(::getTimeUS(header_pt->ts));
		#endif
	}
	inline double getTimeSF() {
		#if not EXPERIMENTAL_SUPPRESS_KAMAILIO
		if(kamailio_subst && isSetTimeval(kamailio_subst->ts)) {
			return(::getTimeSF(kamailio_subst->ts));
		}
		#endif
		return(::getTimeSF(header_pt->ts));
	}
	inline timeval getTimeval() {
		#if not EXPERIMENTAL_SUPPRESS_KAMAILIO
		if(kamailio_subst && isSetTimeval(kamailio_subst->ts)) {
			return(kamailio_subst->ts);
		}
		#endif
		return(header_pt->ts);
	}
	inline timeval *getTimeval_pt() {
		#if not EXPERIMENTAL_SUPPRESS_KAMAILIO
		if(kamailio_subst && isSetTimeval(kamailio_subst->ts)) {
			return(&kamailio_subst->ts);
		}
		#endif
		return(&header_pt->ts);
	}
	inline u_int32_t getTime_s() {
		#if not EXPERIMENTAL_SUPPRESS_KAMAILIO
		if(kamailio_subst && isSetTimeval(kamailio_subst->ts)) {
			return(kamailio_subst->ts.tv_sec);
		}
		#endif
		return(header_pt->ts.tv_sec);
	}
	inline u_int32_t getTime_us() {
		#if not EXPERIMENTAL_SUPPRESS_KAMAILIO
		if(kamailio_subst && isSetTimeval(kamailio_subst->ts)) {
			return(kamailio_subst->ts.tv_usec);
		}
		#endif
		return(header_pt->ts.tv_usec);
	}
	inline void init() {
		skip = false;
		_blockstore_lock = false;
		_packet_alloc_type = _t_packet_alloc_na;
		#if not EXPERIMENTAL_SUPPRESS_AUDIOCODES
		audiocodes = NULL;
		#endif
		#if not EXPERIMENTAL_SUPPRESS_KAMAILIO
		kamailio_subst = NULL;
		#endif
	}
	inline void term() {
		if(if_unlikely(sip_data_subst)) {
			#if not EXPERIMENTAL_SUPPRESS_AUDIOCODES
			if(if_unlikely(opt_audiocodes && audiocodes)) {
				delete audiocodes;
				audiocodes = NULL;
			}
			#endif
			#if not EXPERIMENTAL_SUPPRESS_KAMAILIO
			if(if_unlikely((opt_kamailio_subst || opt_ribbonsbc_subst) && kamailio_subst)) {
				delete kamailio_subst;
				kamailio_subst = NULL;
			}
			#endif
		}
	}
	inline void blockstore_lock(int lock_flag) {
		if(!_blockstore_lock && block_store) {
			block_store->lock_packet(block_store_index, lock_flag);
			_blockstore_lock = true;
		}
	}
	inline void blockstore_forcelock(int lock_flag) {
		if(block_store) {
			block_store->lock_packet(block_store_index, lock_flag);
			_blockstore_lock = true;
		}
	}
	inline void blockstore_setlock() {
		if(block_store) {
			_blockstore_lock = true;
		}
	}
	inline void blockstore_relock(int lock_flag) {
		if(_blockstore_lock && block_store) {
			block_store->lock_packet(block_store_index, lock_flag);
		}
	}
	inline void blockstore_unlock() {
		if(_blockstore_lock && block_store && !is_terminating()) {
			block_store->unlock_packet(block_store_index);
			_blockstore_lock = false;
		}
	}
	inline void blockstore_forceunlock() {
		if(block_store && !is_terminating()) {
			block_store->unlock_packet(block_store_index);
		}
	}
	inline void blockstore_clear() {
		block_store = NULL; 
		block_store_index = 0; 
		_blockstore_lock = false;
	}
	#if DEBUG_SYNC_PCAP_BLOCK_STORE
	inline void blockstore_addflag(int flag) {
	#else
	inline void blockstore_addflag(int /*flag*/) {
	#endif
		#if DEBUG_SYNC_PCAP_BLOCK_STORE
		#if DEBUG_SYNC_PCAP_BLOCK_STORE_FLAGS_LENGTH
		if(_blockstore_lock && block_store) {
			block_store->add_flag(block_store_index, flag);
		}
		#endif
		#endif
	}
	inline void packetdelete() {
		if(_packet_alloc_type > _t_packet_alloc_na) {
			if(_packet_alloc_type &_t_packet_alloc_header_plus) {
				delete (pcap_pkthdr_plus*)header_pt;
			} else if(_packet_alloc_type &_t_packet_alloc_header_std) {
				delete (pcap_pkthdr*)header_pt;
			}
			#if DEBUG_ALLOC_PACKETS
			debug_alloc_packet_free(packet);
			#endif
			delete [] packet;
			_packet_alloc_type = _t_packet_alloc_na;
		}
	}
	inline bool isRtp() {
		return(IS_RTP(data_(), datalen_()));
	}
	inline bool isStun() {
		return(IS_STUN(data_(), datalen_()));
	}
	inline bool isDtls() {
		return(!pflags.get_tcp() &&
		       IS_DTLS(data_(), datalen_()));
	}
	inline bool isDtlsHandshake() {
		return(pflags.is_dtls_handshake());
	}
	inline bool isMrcp() {
		return(pflags.is_mrcp());
	}
	inline bool isBfcp() {
		return(pflags.is_bfcp());
	}
	inline bool isUdptl() {
		return(!pflags.get_tcp() && !isRtp() && !isStun() && !isDtls() && !isMrcp() && !isBfcp());
	}
	inline bool okDataLenForRtp() {
		return(datalen_() > 12);
	}
	inline bool okDataLenForUdptl() {
		return(datalen_() > 3);
	}
	inline bool isRtpOkDataLen() {
		return(isRtp() && okDataLenForRtp());
	}
	inline bool isUdptlOkDataLen() {
		return(isUdptl() && okDataLenForUdptl());
	}
	inline bool isRtpUdptlOkDataLen() {
		return(isRtp() ? okDataLenForRtp() : okDataLenForUdptl());
	}
};

struct packet_s_stack : public packet_s {
	void *p_stack;
	volatile u_int8_t use_reuse_counter;
	volatile u_int8_t reuse_counter_c;
	volatile u_int8_t reuse_counter_sync;
	u_int8_t type_content;
	u_int8_t next_action;
	u_int32_t sip_rtp_sync_seq;
	inline packet_s_stack() {
		__type = _t_packet_s_stack; 
		init();
	}
	inline ~packet_s_stack() {
		complete_sip_rtp_sync();
	}
	inline void init() {
		packet_s::init();
		p_stack = NULL;
		use_reuse_counter = 0;
		sip_rtp_sync_seq = 0;
	}
	inline void init_reuse() {
		if(__type >= _t_packet_s_stack) {
			use_reuse_counter = 0;
			reuse_counter_c = 0;
			reuse_counter_sync = 0;
		}
	}
	inline void mark_sip_rtp_sync() {
		if(!sip_rtp_sync_seq) {
			sip_rtp_sync_seq = g_sip_rtp_sync.acquire_packet();
		}
	}
	inline void clone_sip_rtp_sync_from(const packet_s_stack *src) {
		sip_rtp_sync_seq = 0;
		if(if_unlikely(src && src->sip_rtp_sync_seq)) {
			sip_rtp_sync_seq = src->sip_rtp_sync_seq;
			g_sip_rtp_sync.add_ref(sip_rtp_sync_seq);
		}
	}
	inline void complete_sip_rtp_sync() {
		if(if_unlikely(sip_rtp_sync_seq)) {
			u_int32_t seq = sip_rtp_sync_seq;
			sip_rtp_sync_seq = 0;
			g_sip_rtp_sync.release_ref(seq);
		}
	}
	inline void term() {
		complete_sip_rtp_sync();
		packet_s::term();
	}
	inline bool is_use_reuse_counter() {
		return(use_reuse_counter);
	}
	inline void reuse_counter_set(u_int8_t inc = 1) {
		use_reuse_counter = 1;
		__SYNC_ADD(reuse_counter_c, inc);
	}
	inline void reuse_counter_dec() {
		__SYNC_DEC(reuse_counter_c);
	}
	inline void reuse_counter_lock() {
		__SYNC_LOCK(reuse_counter_sync);
	}
	inline void reuse_counter_unlock() {
		__SYNC_UNLOCK(reuse_counter_sync);
	}
};

struct packet_s_plus_pointer : public packet_s {
	inline packet_s_plus_pointer() {
		__type = _t_packet_s_plus_pointer;
		p_pointer[0] = NULL;
		p_pointer[1] = NULL;
	}
	void *p_pointer[2];
};

struct packet_s_process_rtp_call_info {
	CallBranch *c_branch;
	int8_t iscaller;
	bool is_rtcp;
	s_sdp_flags sdp_flags;
	bool multiple_calls;
	u_int8_t thread_num_rd;
};

struct packet_s_process_calls_info {
	volatile int length;
	bool find_by_dest;
	packet_s_process_rtp_call_info calls[1];
	static unsigned __size_of;
	static inline packet_s_process_calls_info* create() {
		return((packet_s_process_calls_info*) new FILE_LINE(0) u_char[size_of()]);
	}
	static inline void free(packet_s_process_calls_info* call_info) {
		delete [] (u_char*)call_info;
	}
	static inline unsigned size_of() {
		return(__size_of);
	}
	static inline unsigned _size_of() {
		return(sizeof(packet_s_process_calls_info) + 
		       (max_calls() - 1) * sizeof(packet_s_process_rtp_call_info));
	}
	static inline void set_size_of() {
		__size_of = _size_of();
	}
	static inline int max_calls() {
		extern int opt_sdp_multiplication;
		return(max(opt_sdp_multiplication, 1));
	}
};

enum packet_s_process_type_content {
	_pptc_na = 0,
	_pptc_sip = 1,
	_pptc_skinny = 2,
	_pptc_mgcp = 3,
	_pptc_diameter = 4,
	_pptc_ipfix_qos = 5,
	_pptc_hep_log = 6
};

enum packet_s_process_next_action {
	_ppna_na = 0,
	_ppna_set = 1,
	_ppna_push_to_extend = 2,
	_ppna_push_to_rtp = 3,
	_ppna_push_to_other = 4,
	_ppna_destroy = 5
};

struct packet_s_process_0 : public packet_s_stack {
	void *insert_packets;
	bool decrypt_ok;
	volatile int8_t decrypt_sync;
	#if EXPERIMENTAL_PRECREATION_RTP_HASH_INDEX
	u_int32_t h[2];
	#endif
	packet_s_process_calls_info call_info;
	static unsigned __size_of;
	static inline packet_s_process_0* create() {
		packet_s_process_0 *p = (packet_s_process_0*) new FILE_LINE(0) u_char[size_of()];
		p->create_init();
		return(p);
	}
	static inline void free(packet_s_process_0* call_info) {
		delete [] (u_char*)call_info;
	}
	static inline unsigned size_of() {
		return(__size_of);
	}
	static inline unsigned _size_of() {
		return(sizeof(packet_s_process_0) + 
		       (packet_s_process_calls_info::max_calls() - 1) * sizeof(packet_s_process_rtp_call_info));
	}
	static inline void set_size_of() {
		__size_of = _size_of();
	}
	inline int max_calls() const {
		return(__type == _t_packet_s_process_0 ? packet_s_process_calls_info::max_calls() : 1);
	}
	inline packet_s_process_0() {
		create_init();
	}
	inline void create_init() {
		__type = _t_packet_s_process_0; 
		init();
		init2();
	}
	inline void init() {
		packet_s_stack::init();
		insert_packets = NULL;
	}
	inline void init_reuse() {
		packet_s_stack::init_reuse();
		if(__type >= _t_packet_s_process_0) {
			insert_packets = NULL;
			decrypt_ok = false;
			decrypt_sync = 0;
		}
	}
	inline void init2() {
		type_content = _pptc_na;
		next_action = _ppna_na;
		call_info.length = -1;
		init_reuse();
	}
	inline void init2_rtp() {
		call_info.length = -1;
		init_reuse();
	}
	inline void term() {
		packet_s_stack::term();
		if(insert_packets) {
			delete (list<packet_s_process_0*>*)insert_packets;
			insert_packets = NULL;
		}
	}
	inline void new_alloc_packet_header() {
		pcap_pkthdr *header_pt_new = new FILE_LINE(27001) pcap_pkthdr;
		u_char *packet_new = new FILE_LINE(27002) u_char[header_pt->caplen];
		#if DEBUG_ALLOC_PACKETS
		debug_alloc_packet_alloc(packet_new, "packet_s_process_0::new_alloc_packet_header");
		#endif
		*header_pt_new = *header_pt;
		memcpy(packet_new, packet, header_pt->caplen);
		header_pt = header_pt_new;
		packet = packet_new;
		_packet_alloc_type = _t_packet_alloc_header_std;
	}
	inline void set_reuse_counter(u_int8_t inc = 1) {
		reuse_counter_lock();
		reuse_counter_set(inc);
		reuse_counter_unlock();
	}
	inline void set_reuse_counter_with_insert_packets(u_int8_t inc = 1, u_int8_t inc_insert_packets = 1) {
		reuse_counter_lock();
		reuse_counter_set(inc);
		if(insert_packets && inc_insert_packets) {
			list<packet_s_process_0*> *insert_packets = (list<packet_s_process_0*>*)this->insert_packets;
			for(list<packet_s_process_0*>::iterator iter = insert_packets->begin(); iter != insert_packets->end(); iter++) {
				(*iter)->reuse_counter_set(inc_insert_packets);
			}
		}
		reuse_counter_unlock();
	}
	inline bool typeContentIsSip() {
		return(type_content == _pptc_sip);
	}
	inline bool typeContentIsSkinny() {
		return(type_content == _pptc_skinny);
	}
	inline bool typeContentIsMgcp() {
		return(type_content == _pptc_mgcp);
	}
	inline bool typeContentIsDiameter() {
		return(type_content == _pptc_diameter);
	}
	inline bool typeContentIsIpFixQos() {
		return(type_content == _pptc_ipfix_qos);
	}
	inline bool typeContentIsHepLog() {
		return(type_content == _pptc_hep_log);
	}
	inline void insert_packet(packet_s_process_0 *packet) {
		if(!insert_packets) {
			insert_packets = new FILE_LINE(0) list<packet_s_process_0*>;
		}
		((list<packet_s_process_0*>*)insert_packets)->push_back(packet);
	}
};

struct packet_s_process : public packet_s_process_0 {
	enum eTypeChildPackets {
		_tchp_none,
		_tchp_packet,
		_tchp_list
	};
	ParsePacket::ppContentsX parseContents;
	u_int32_t sipDataOffset;
	u_int32_t sipDataLen;
	char callid[128];
	char *callid_long;
	u_int16_t callid_len;
	vector<string> *callid_alternative;
	int sip_method;
	sCseq cseq;
	bool sip_response;
	int lastSIPresponseNum;
	char lastSIPresponse[128];
	bool call_cancel_lsr487;
	Call *call;
	int merged;
	Call *call_created;
	bool _getCallID : 1;
	bool _getSipMethod : 1;
	bool _getLastSipResponse : 1;
	bool _findCall : 1;
	bool _createCall : 1;
	bool _customHeadersDone : 1;
	void *child_packets;
	int8_t child_packets_type;
	inline packet_s_process() {
		__type = _t_packet_s_process; 
		init();
		init2();
	}
	inline packet_s_process& operator = (const packet_s_process& other) {
		memcpy((void*)this, &other, sizeof(*this));
		this->sip_rtp_sync_seq = 0;
		if(other.callid_long) {
			this->callid_long = new FILE_LINE(0) char[strlen(other.callid_long) + 1];
			strcpy(this->callid_long, other.callid_long);
		}
		this->callid_alternative = NULL;
		this->child_packets = NULL;
		this->child_packets_type = _tchp_none;
		#if not EXPERIMENTAL_SUPPRESS_AUDIOCODES or not EXPERIMENTAL_SUPPRESS_KAMAILIO
		if(if_unlikely(sip_data_subst)) {
			#if not EXPERIMENTAL_SUPPRESS_AUDIOCODES
			if(if_unlikely(opt_audiocodes && this->audiocodes)) {
				this->audiocodes = new FILE_LINE(0) sAudiocodes(*this->audiocodes);
			}
			#endif
			#if not EXPERIMENTAL_SUPPRESS_KAMAILIO
			if(if_unlikely((opt_kamailio_subst || opt_ribbonsbc_subst) && this->kamailio_subst)) {
				this->kamailio_subst = new FILE_LINE(0) packet_s_kamailio_subst(*this->kamailio_subst);
			}
			#endif
		}
		#endif
		return(*this);
	}
	inline void init() {
		packet_s_process_0::init();
	}
	inline void init_reuse() {
		packet_s_process_0::init_reuse();
		if(__type == _t_packet_s_process) {
			child_packets = NULL;
			child_packets_type = _tchp_none;
		}
	}
	inline void init2() {
		packet_s_process_0::init2();
		sipDataOffset = 0;
		sipDataLen = 0;
		callid[0] = 0;
		callid_long = NULL;
		callid_len = 0;
		callid_alternative = NULL;
		sip_method = -1;
		cseq.null();
		sip_response = false;
		lastSIPresponseNum = -1;
		lastSIPresponse[0] = 0;
		call_cancel_lsr487 = false;
		call = NULL;
		merged = 0;
		call_created = NULL;
		_getCallID = false;
		_getSipMethod = false;
		_getLastSipResponse = false;
		_findCall = false;
		_createCall = false;
		_customHeadersDone = false;
		child_packets = NULL;
		child_packets_type = _tchp_none;
	}
	inline void term() {
		packet_s_process_0::term();
		if(callid_long) {
			delete [] callid_long;
			callid_long = NULL;
		}
		if(callid_alternative) {
			delete callid_alternative;
			callid_alternative = NULL;
		}
		if(child_packets && child_packets_type == _tchp_list) {
			delete (list<packet_s_process*>*)child_packets;
		}
		child_packets = NULL;
		child_packets_type = _tchp_none;
	}
	void set_callid(char *callid_input, unsigned callid_length = 0) {
		if(!callid_length) {
			callid_length = strlen(callid_input);
		}
		if(callid_long) {
			delete [] callid_long;
			callid_long = NULL;
		}
		if(callid_length > sizeof(callid) - 1) {
			callid_long = new FILE_LINE(0) char[callid_length + 1];
			strncpy(callid_long, callid_input, callid_length);
			callid_long[callid_length] = 0;
		} else {
			strncpy(callid, callid_input, callid_length);
			callid[callid_length] = 0;
		}
		callid_len = callid_length;
	}
	void set_callid_alternative(char *callid, unsigned callid_length) {
		if(!callid_alternative) {
			callid_alternative = new FILE_LINE(0) vector<string>;
		}
		char *separator = strnchr(callid, ';', callid_length);
		if(separator) {
			callid_length = separator - callid;
		}
		if(callid_length) {
			bool ok = false;
			for(unsigned i = 0; i < callid_length; i++) {
				if(callid[i] != '0') {
					ok = true;
				}
			}
			if(ok) {
				callid_alternative->push_back(string(callid, callid_length));
			}
		}
	}
	inline char *get_callid() {
		return(callid_long ? callid_long : callid);
	}
	inline u_int32_t get_callid_hash() {
		char *_callid = callid_long ? callid_long : callid;
		unsigned len = callid_len;
		if(!len) {
			return(0);
		}
		if(!callid_long && len >= sizeof(callid)) {
			len = sizeof(callid) - 1;
		}
		u_int32_t hash = len;
		hash = hash * 31 + (u_char)_callid[0];
		hash = hash * 31 + (u_char)_callid[len >> 2];
		hash = hash * 31 + (u_char)_callid[len >> 1];
		hash = hash * 31 + (u_char)_callid[len - 1];
		hash *= 2654435761u;
		hash ^= hash >> 15;
		hash *= 2246822519u;
		hash ^= hash >> 13;
		return(hash);
	}
	inline void register_child_packet(packet_s_process *child) {
		if(!child_packets) {
			child_packets = child;
			child_packets_type = _tchp_packet;
		} else {
			if(child_packets_type == _tchp_packet) {
				packet_s_process *temp_child = (packet_s_process*)child_packets;
				child_packets = new FILE_LINE(0) list<packet_s_process*>;
				((list<packet_s_process*>*)child_packets)->push_back(temp_child);
				child_packets_type = _tchp_list;
			}
			((list<packet_s_process*>*)child_packets)->push_back(child);
		}
	}
	inline bool is_message() {
		return(sip_method == MESSAGE || cseq.method == MESSAGE);
	}
	inline bool is_register() {
		return(sip_method == REGISTER || cseq.method == REGISTER);
	}
	inline bool is_options() {
		return(sip_method == OPTIONS || cseq.method == OPTIONS);
	}
	inline bool is_notify() {
		return(sip_method == NOTIFY || cseq.method == NOTIFY);
	}
	inline bool is_subscribe() {
		return(sip_method == SUBSCRIBE || cseq.method == SUBSCRIBE);
	}
	inline bool okContentLength() {
		return(parseContents.contentLength > 0 &&
		       parseContents.doubleEndLine &&
		       parseContents.doubleEndLine > (data_()+ sipDataOffset) &&
		       parseContents.doubleEndLine - (data_()+ sipDataOffset) + parseContents.doubleEndLineSize + parseContents.contentLength == sipDataLen);
	}
	inline int enableCreateCall() {
		extern bool opt_sip_message;
		extern bool opt_detect_alone_bye;
		extern bool opt_enable_premature_response;
		if(!call) {
			if((sip_method == INVITE ||
			   (opt_sip_message && sip_method == MESSAGE) ||
			   (opt_detect_alone_bye && sip_method == BYE))) {
				return(1);
			}
			if(opt_enable_premature_response && sip_response && cseq.method == INVITE) {
				return(2);
			}
		}
		return(0);
	}
	packet_s_process *clone(bool inherit_sip_sync = false);
	packet_s_process *clone(u_char *newData, unsigned newDataLength, bool inherit_sip_sync = false);
	inline void rebase_parse_contents(packet_s_process *orig) {
		if(orig->parseContents.parseDataPtr == orig->data_() + orig->sipDataOffset) {
			parseContents.parseDataPtr = data_() + sipDataOffset;
			if(orig->parseContents.doubleEndLine) {
				parseContents.doubleEndLine = data_() + sipDataOffset + (orig->parseContents.doubleEndLine - orig->parseContents.parseDataPtr);
			}
		} else {
			parseContents.clean();
		}
	}
};


class link_packets_queue {
private:
	struct s_link_id : public d_item<vmIPport> {
	};
	struct s_item {
		s_item(packet_s *packet, u_int64_t time_ms, u_int64_t seq) : packet(packet), time_ms(time_ms), seq(seq) {}
		packet_s *packet;
		u_int64_t time_ms;
		u_int64_t seq;
	};
	struct s_link {
		u_int64_t first_time_ms;
		u_int64_t last_time_ms;
		u_int64_t last_seq;
		list<s_item> queue;
	};
	static const unsigned link_buckets_size = 256;
	struct s_link_bucket {
		volatile u_int32_t count;
		volatile u_int64_t last_seq;
	};
public:
	link_packets_queue() {
		sync = 0;
		last_cleanup_ms = 0;
		cleanup_interval_ms = 5000;
		expiration_link_ms = 10000;
		expiration_link_count = 20;
		packets_counter = 0;
		next_seq = 0;
		memset((void*)link_buckets, 0, sizeof(link_buckets));
	}
	~link_packets_queue() {
		destroyAll();
	}
	void setExpirationLink_ms(unsigned expiration_link_ms) {
		this->expiration_link_ms = expiration_link_ms;
	}
	void setExpirationLink_count(unsigned expiration_link_count) {
		this->expiration_link_count = expiration_link_count;
	}
	void push(packet_s *packetS, bool keep, bool use_lock) {
		u_int64_t time_ms = getTimeMS_rdtsc();
		if(use_lock) {
			lock();
		}
		s_link_id id;
		createId(&id, packetS);
		s_link *link = NULL;
		bool new_link = false;
		map<s_link_id, s_link*>::iterator iter_link = links.find(id);
		if(iter_link != links.end()) {
			link = iter_link->second;
		}
		if(!link) {
			link = new FILE_LINE(0) s_link;
			links[id] = link;
			link->first_time_ms = time_ms;
			link->last_seq = 0;
			new_link = true;
		}
		u_int64_t seq = ++next_seq;
		link->queue.push_back(s_item(packetS, time_ms, seq));
		__SYNC_INC(packets_counter);
		link->last_time_ms = time_ms;
		link->last_seq = seq;
		if(!link->first_time_ms) {
			link->first_time_ms = time_ms;
		}
		if(keep) {
			((packet_s_process_0*)packetS)->set_reuse_counter();
		}
		unsigned b = hashId(id);
		VM_ATOMIC_STORE_RELEASE(link_buckets[b].last_seq, seq);
		if(new_link) {
			__SYNC_INC(link_buckets[b].count);
		}
		packetS->blockstore_addflag(121 /*pb lock flag*/);
		if(use_lock) {
			unlock();
		}
		#if DEBUG_DTLS_QUEUE
		static unsigned _c = 0;
		cout << " * queue dtls " << (++_c) << endl;
		#endif
	}
	void moveToPacket(packet_s_process_0 *packetS, bool keep, u_int64_t min_seq = 0);
	inline bool tryMoveToPacket(packet_s_process_0 *packetS, Call *call, bool keep, bool use_lock) {
		if(!existsContent() || packetS->insert_packets) {
			return(false);
		}
		s_link_id link_id;
		createId(&link_id, packetS);
		u_int64_t hint_seq = existsLinkHint(link_id);
		if(!hint_seq) {
			return(false);
		}
		return(_tryMoveToPacket(packetS, call, link_id, hint_seq, keep, use_lock));
	}
	inline bool existsContent() {
		return(VM_ATOMIC_LOAD_RELAXED(packets_counter) > 0);
	}
	inline u_int64_t existsLink(const s_link_id &id) {
		map<s_link_id, s_link*>::iterator iter = links.find(id);
		if(iter == links.end()) {
			return(0);
		}
		return(iter->second->last_seq);
	}
	inline u_int64_t existsLink(packet_s *packetS, d_item<vmIPport> *rslt_id = NULL) {
		s_link_id id;
		createId(&id, packetS);
		if(rslt_id) {
			*rslt_id = id;
		}
		return(existsLink(id));
	}
	inline u_int32_t countLinks() {
		return(links.size());
	}
	inline u_int64_t countPackets() {
		return(packets_counter);
	}
	void cleanup();
	void _cleanup(u_int64_t time_ms);
	void destroyAll();
	void lock() {
		__SYNC_LOCK_USLEEP(sync, 10);
	}
	void unlock() {
		__SYNC_UNLOCK(sync);
	}
private:
	bool _tryMoveToPacket(packet_s_process_0 *packetS, Call *call, const s_link_id &link_id, u_int64_t hint_seq, bool keep, bool use_lock);
	static inline unsigned hashId(const d_item<vmIPport> &id) {
		u_int64_t h = (u_int64_t)id.items[0].ip.hash() ^ ((u_int64_t)id.items[1].ip.hash() * 2654435761ull) ^
			      ((u_int64_t)id.items[0].port.getPort() << 16) ^ (u_int64_t)id.items[1].port.getPort();
		h ^= h >> 32;
		return((unsigned)((h ^ (h >> 24) ^ (h >> 16) ^ (h >> 8)) & (link_buckets_size - 1)));
	}
	inline u_int64_t existsLinkHint(const d_item<vmIPport> &id) {
		unsigned b = hashId(id);
		if(!VM_ATOMIC_LOAD_ACQUIRE(link_buckets[b].count)) {
			return(0);
		}
		return(VM_ATOMIC_LOAD_ACQUIRE(link_buckets[b].last_seq));
	}
	inline void createId(s_link_id *id, packet_s *packetS) {
		vmIPport src = vmIPport(packetS->saddr_(), packetS->source_());
		vmIPport dst = vmIPport(packetS->daddr_(), packetS->dest_());
		if(src > dst) {
			id->items[0] = src;
			id->items[1] = dst;
		} else {
			id->items[0] = dst;
			id->items[1] = src;
		}
	}
private:
	map<s_link_id, s_link*> links;
	volatile int sync;
	u_int64_t last_cleanup_ms;
	unsigned cleanup_interval_ms;
	unsigned expiration_link_ms;
	unsigned expiration_link_count;
	volatile u_int64_t packets_counter;
	u_int64_t next_seq;
	s_link_bucket link_buckets[link_buckets_size];
friend class ProcessRtpPacket;
};


void save_packet(Call *call, packet_s *packetS, int type, u_int8_t forceVirtualUdp = false, u_int32_t forceDatalen = 0, const char *file = NULL, unsigned line = 0);
void save_packet(Call *call, packet_s_process *packetS, int type, u_int8_t forceVirtualUdp = false, u_int32_t forceDatalen = 0, const char *file = NULL, unsigned line = 0);


typedef struct {
	Call *call;
	CallBranch *c_branch;
	packet_s_process_0 *packet;
	int8_t iscaller;
	char find_by_dest;
	char is_rtcp;
	char stream_in_multiple_calls;
	s_sdp_flags_base sdp_flags;
	char save_packet;
} rtp_packet_pcap_queue;

class ProcessRtpPacket;
extern ProcessRtpPacket *processRtpPacketHash;

class rtp_read_thread {
public:
	#if DEBUG_QUEUE_RTP_THREAD
	struct thread_debug_data {
		//packet_s_process_0 packets[1000];
		unsigned counter;
		unsigned process_counter;
		unsigned tid;
	};
	#endif
	struct batch_packet_rtp_base {
		batch_packet_rtp_base(unsigned max_count) {
			batch = new FILE_LINE(0) rtp_packet_pcap_queue[max_count];
			memset(CAST_OBJ_TO_VOID(batch), 0, sizeof(rtp_packet_pcap_queue) * max_count);
			this->max_count = max_count;
		}
		virtual ~batch_packet_rtp_base() {
			for(unsigned i = 0; i < max_count; i++) {
				// unlock item
			}
			delete [] batch;
		}
		rtp_packet_pcap_queue *batch;
		unsigned max_count;
	};
	struct batch_packet_rtp : public batch_packet_rtp_base {
		batch_packet_rtp(unsigned max_count) : batch_packet_rtp_base(max_count) {
			count = 0;
			used = 0;
		}
		volatile unsigned count;
		volatile int used;
	};
	struct batch_packet_rtp_thread_buffer : public batch_packet_rtp_base {
		batch_packet_rtp_thread_buffer(unsigned max_count) : batch_packet_rtp_base(max_count) {
			count = 0;
		}
		unsigned count;
		u_int64_t limit_time_us;
		// Isolate per-distribute-thread buffers onto distinct 64B cache lines
		char _pad_cacheline[64];
	};
public:
	rtp_read_thread()  {
		this->calls = 0;
		this->cpu = -1;
	}
	void init(int threadNum, size_t qring_length);
	void init_qring(size_t qring_length);
	void alloc_qring();
	void init_thread_buffer();
	void term();
	void term_qring();
	void term_thread_buffer();
	size_t qring_size();
	void flush_thread_buffer_locked(batch_packet_rtp_thread_buffer *thread_buffer) __attribute__((noinline));
	bool acquire_qring_slot_slow() __attribute__((noinline));
	static void drop_packet_on_terminate(packet_s_process_0 *packet) __attribute__((noinline, cold));
	void processBatch(batch_packet_rtp *batch, struct sBatchBlockUnlock *batch_unlock);
private:
	struct sPrefetchSlot {
		class RTP *target_stream;
		class FileZipHandler *pcap_handler;
		class FileZipHandler *graph_handler;
		u_int16_t remove_generation;
		bool save_graph;
	};
	inline void processPacketItem(rtp_packet_pcap_queue *item, class RTP *hint_rtp, struct sBatchBlockUnlock *batch_unlock, bool check_ifname);
	inline void prefetchPacketCall(rtp_packet_pcap_queue *item, bool save_packet_allowed, bool pcap_split);
	inline void prefetchPacketPayload(rtp_packet_pcap_queue *item, sPrefetchSlot *slot, bool allow_pcap_prefetch, bool pcap_split);
	inline void prefetchStreamState(rtp_packet_pcap_queue *item, sPrefetchSlot *slot, bool read_rtp_enabled, bool pcap_split);
	inline void prefetchStreamTargets(Call *call, sPrefetchSlot *slot, bool use_fix1, bool use_fix2, bool use_adapt);
	inline void prefetchGraphWriteBuffer(Call *call, sPrefetchSlot *slot);
	inline void prefetchJitterbufferObjects(Call *call, sPrefetchSlot *slot, bool use_fix1, bool use_fix2, bool use_adapt);
	inline void prefetchJitterbufferSlots(Call *call, sPrefetchSlot *slot, bool use_fix1, bool use_fix2, bool use_adapt);
public:
	inline void push(CallBranch *c_branch, packet_s_process_0 *packet, int iscaller, bool find_by_dest, int is_rtcp, bool stream_in_multiple_calls, s_sdp_flags_base sdp_flags, int enable_save_packet, int threadIndex = 0) {
		extern int opt_t2_boost;
		if(threadIndex && opt_t2_boost) {
			#if DEBUG_QUEUE_RTP_THREAD
			unsigned tid = get_unix_tid();
			if(!tdd[threadIndex-1].tid) {
				tdd[threadIndex-1].tid = tid;
			} else if(tdd[threadIndex-1].tid != tid) {
				syslog(LOG_NOTICE, "RACE in rtp_read_thread(%i)::push - %u / %u", threadNum, tdd[threadIndex-1].tid, tid);
			}
			#endif
		 
			packet->blockstore_addflag(61 /*pb lock flag*/);
			packet->blockstore_addflag(threadNum /*pb lock flag*/);
			packet->blockstore_addflag(threadIndex /*pb lock flag*/);
			
			extern bool use_push_batch_limit_ms;
			u_int64_t time_us = use_push_batch_limit_ms ? packet->getTimeUS() : 0;
			batch_packet_rtp_thread_buffer *thread_buffer = this->thread_buffer[threadIndex - 1];
			if(if_unlikely(thread_buffer->count == thread_buffer->max_count ||
			   time_us > thread_buffer->limit_time_us)) {
				packet->blockstore_addflag(62 /*pb lock flag*/);
				this->flush_thread_buffer_locked(thread_buffer);
			}
			if(if_unlikely(thread_buffer->count == 0)) {
				extern unsigned int opt_push_batch_limit_ms;
				thread_buffer->limit_time_us = use_push_batch_limit_ms ? time_us + opt_push_batch_limit_ms * 1000 : 0;
			}
			rtp_packet_pcap_queue *rtpp_pq = &thread_buffer->batch[thread_buffer->count];
			rtpp_pq->call = c_branch->call;
			rtpp_pq->c_branch = c_branch;
			rtpp_pq->packet = packet;
			rtpp_pq->iscaller = iscaller;
			rtpp_pq->find_by_dest = find_by_dest;
			rtpp_pq->is_rtcp = is_rtcp;
			rtpp_pq->stream_in_multiple_calls = stream_in_multiple_calls;
			rtpp_pq->sdp_flags = sdp_flags;
			rtpp_pq->save_packet = enable_save_packet;
			packet->blockstore_addflag(63 /*pb lock flag*/);
			thread_buffer->count++;
		} else {
			// When rd is fused into rh (processRtpPacketHash active with 0 rd threads & t2_boost),
			// rh is the sole SPSC producer for all rtp_threads — zero lock/unlock per packet!
			extern volatile int process_rtp_packets_distribute_threads_use;
			bool need_lock = !(processRtpPacketHash && opt_t2_boost && process_rtp_packets_distribute_threads_use == 0);
			if(if_unlikely(need_lock)) {
				this->push_lock_sync.lock(0);
			}
		 
			#if DEBUG_QUEUE_RTP_THREAD
			unsigned tid = get_unix_tid();
			if(!tdd[0].tid) {
				tdd[0].tid = tid;
			} else if(tdd[0].tid != tid) {
				syslog(LOG_NOTICE, "RACE in rtp_read_thread(%i)::push - %u / %u", threadNum, tdd[0].tid, tid);
			}
			#endif
		 
			packet->blockstore_addflag(61 /*pb lock flag*/);
			packet->blockstore_addflag(threadNum /*pb lock flag*/);
			
			if(if_unlikely(!qring_push_index)) {
				packet->blockstore_addflag(62 /*pb lock flag*/);
				if(if_unlikely(!this->acquire_qring_slot_slow())) {
					if(if_unlikely(need_lock)) {
						this->push_lock_sync.unlock();
					}
					drop_packet_on_terminate(packet);
					return;
				}
				qring_active_push_first_ms = getTimeMS_rdtsc();
			}
			rtp_packet_pcap_queue *rtpp_pq = &qring_active_push_item->batch[qring_push_index_count];
			rtpp_pq->call = c_branch->call;
			rtpp_pq->c_branch = c_branch;
			rtpp_pq->packet = packet;
			rtpp_pq->iscaller = iscaller;
			rtpp_pq->find_by_dest = find_by_dest;
			rtpp_pq->is_rtcp = is_rtcp;
			rtpp_pq->stream_in_multiple_calls = stream_in_multiple_calls;
			rtpp_pq->sdp_flags = sdp_flags;
			rtpp_pq->save_packet = enable_save_packet;
			++qring_push_index_count;
			packet->blockstore_addflag(63 /*pb lock flag*/);
			if(if_unlikely(qring_push_index_count == qring_active_push_item->max_count)) {
				packet->blockstore_addflag(64 /*pb lock flag*/);
				qring_active_push_item->count = qring_push_index_count;
				__SYNC_SET(qring_active_push_item->used);
				__SYNC_INCR(this->writeit, this->qring_length);
				this->wake_filled.notify();
				qring_push_index = 0;
				qring_push_index_count = 0;
				qring_active_push_first_ms = 0;
			}
			if(if_unlikely(need_lock)) {
				this->push_lock_sync.unlock();
			}
		}
	}
	inline void push_batch() {
		extern int opt_t2_boost;
		extern volatile int process_rtp_packets_distribute_threads_use;
		bool need_lock = !(processRtpPacketHash && opt_t2_boost && process_rtp_packets_distribute_threads_use == 0);
		if(if_unlikely(need_lock)) {
			this->push_lock_sync.lock(0);
		}
	 
		#if DEBUG_QUEUE_RTP_THREAD
		unsigned tid = get_unix_tid();
		if(!tdd[0].tid) {
			tdd[0].tid = tid;
		} else if(tdd[0].tid != tid) {
			syslog(LOG_NOTICE, "RACE in rtp_read_thread(%i)::push_batch - %u / %u", threadNum, tdd[0].tid, tid);
		}
		#endif
			
		if(qring_push_index_count) {
			qring_active_push_item->count = qring_push_index_count;
			__SYNC_SET(qring_active_push_item->used);
			__SYNC_INCR(this->writeit, this->qring_length);
			this->wake_filled.notify();
			qring_push_index = 0;
			qring_push_index_count = 0;
			qring_active_push_first_ms = 0;
		}
		if(if_unlikely(need_lock)) {
			this->push_lock_sync.unlock();
		}
	}
	inline void push_thread_buffer(int threadIndex) {
	 
		#if DEBUG_QUEUE_RTP_THREAD
		unsigned tid = get_unix_tid();
		if(!tdd[threadIndex].tid) {
			tdd[threadIndex].tid = tid;
		} else if(tdd[threadIndex].tid != tid) {
			syslog(LOG_NOTICE, "RACE in rtp_read_thread(%i)::push_thread_buffer - %u / %u", threadNum, tdd[threadIndex].tid, tid);
		}
		#endif
			
		batch_packet_rtp_thread_buffer *thread_buffer = this->thread_buffer[threadIndex];
		if(thread_buffer->count) {
			#if DEBUG_QUEUE_RTP_THREAD
			syslog(LOG_NOTICE, "push_thread_buffer in rtp_read_thread(%i) - %i", threadNum, threadIndex);
			#endif
			this->flush_thread_buffer_locked(thread_buffer);
		}
	}
public:
	pthread_t thread;
	volatile int threadId;
	int threadNum;
	unsigned int qring_batch_item_length;
	unsigned int qring_length;
	batch_packet_rtp **qring;
	unsigned int thread_buffer_length;
	batch_packet_rtp_thread_buffer **thread_buffer;
	#if DEBUG_QUEUE_RTP_THREAD
	thread_debug_data *tdd;
	#endif
	batch_packet_rtp *qring_active_push_item;
	u_int64_t qring_active_push_first_ms;
	volatile unsigned qring_push_index;
	volatile unsigned qring_push_index_count;
	char _pad_readit[VM_CACHELINE_SIZE];
	volatile unsigned int readit;
	char _pad_writeit[VM_CACHELINE_SIZE];
	volatile unsigned int writeit;
	pstat_data threadPstatData[2][2];
	volatile bool remove_flag;
	u_int32_t last_use_time_s;
	volatile u_int32_t calls;
	volatile double cpu;
	cPaddedSpinLock push_lock_sync;
	cAdaptiveWake wake_free;
	cAdaptiveWake wake_filled;
	// Prevent false sharing between adjacent elements of rtp_threads[]
	char _pad_end[VM_CACHELINE_SIZE];
};

#define MAXLIVEFILTERS 10
#define MAXLIVEFILTERSCHARS 64

struct livesnifferfilter_s_base {
	struct state_s {
		bool all_saddr;
		bool all_daddr;
		bool all_bothaddr;
		bool all_bothport;
		bool all_addr;
		bool all_srcnum;
		bool all_dstnum;
		bool all_bothnum;
		bool all_num;
                bool all_fromhstr;
                bool all_tohstr;
                bool all_bothhstr;
                bool all_hstr;
                bool all_vlan;
		bool all_siptypes;
		bool all_all;
	};
	livesnifferfilter_s_base() {
		memset((void*)this, 0, sizeof(livesnifferfilter_s_base));
		created_at = time(NULL);
	}
	bool sensor_id_set;
        vmIP lv_saddr[MAXLIVEFILTERS];
        vmIP lv_daddr[MAXLIVEFILTERS];
	vmIP lv_bothaddr[MAXLIVEFILTERS];
        vmIP lv_smask[MAXLIVEFILTERS];
        vmIP lv_dmask[MAXLIVEFILTERS];
	vmIP lv_bothmask[MAXLIVEFILTERS];
	vmPort lv_bothport[MAXLIVEFILTERS];
        char lv_srcnum[MAXLIVEFILTERS][MAXLIVEFILTERSCHARS];
        char lv_dstnum[MAXLIVEFILTERS][MAXLIVEFILTERSCHARS];
	char lv_bothnum[MAXLIVEFILTERS][MAXLIVEFILTERSCHARS];
        char lv_fromhstr[MAXLIVEFILTERS][MAXLIVEFILTERSCHARS];
        char lv_tohstr[MAXLIVEFILTERS][MAXLIVEFILTERSCHARS];
        char lv_bothhstr[MAXLIVEFILTERS][MAXLIVEFILTERSCHARS];
        int lv_vlan[MAXLIVEFILTERS];
	bool lv_vlan_set[MAXLIVEFILTERS];
	unsigned char lv_siptypes[MAXLIVEFILTERS];
        int uid;
	int timeout_s;
	bool disable_timeout_warn_msg;
        time_t created_at;
	state_s state;
	SimpleBuffer parameters;
};

struct livesnifferfilter_s : public livesnifferfilter_s_base {
	livesnifferfilter_s() : livesnifferfilter_s_base() {
	}
	std::set<int> sensor_id;
	void updateState();
	string getStringState();
};

struct livesnifferfilter_use_siptypes_s {
	bool u_invite;
	bool u_register;
	bool u_options;
	bool u_subscribe;
	bool u_message;
	bool u_notify;
};

struct gre_hdr {
#if defined(__LITTLE_ENDIAN_BITFIELD)
#ifdef FREEBSD
        u_int16_t rec:3,
#else
        __u16   rec:3,
#endif
                srr:1,
                seq:1,
                key:1,
                routing:1,
                csum:1,
                version:3,
                reserved:4,
                ack:1;
#elif defined(__BIG_ENDIAN_BITFIELD)
#ifdef FREEBSD
        u_int16_t   csum:1,
#else
	__u16   csum:1,
#endif
                routing:1,
                key:1,
                seq:1,
                srr:1,
                rec:3,
                ack:1,
                reserved:4,
                version:3;
#else
#error "Adjust your <asm/byteorder.h> defines"
#endif
#ifdef FREEBSD
        u_int16_t  protocol;
#else
	__be16	protocol;
#endif
};


#define enable_save_sip(call)		(call->flags & FLAG_SAVESIP)
#define enable_save_register_pcap(call)	(call->flags & FLAG_SAVEREGISTERPCAP)
#define enable_save_register_db(call)	(call->flags & FLAG_SAVEREGISTERDB)
#define enable_register_engine		(opt_sip_register & 1)
#define enable_save_rtcp(call)		((call->flags & FLAG_SAVERTCP) || (opt_saveudptl && call->is_fax()))
#define enable_save_mrcp(call)		(call->flags & FLAG_SAVEMRCP)
#define enable_save_bfcp(call)		(call->flags & FLAG_SAVEBFCP)
#define enable_save_rtp_audio(call)	((call->flags & (FLAG_SAVERTP | FLAG_SAVERTPHEADER)) || (opt_saveudptl && call->is_fax()) || opt_saverfc2833)
#define enable_save_rtp_video(call)	(call->flags & (FLAG_SAVERTP_VIDEO | FLAG_SAVERTP_VIDEO_HEADER))
#define enable_save_rtp_image(call, packetS) \
					((call->flags & FLAG_SAVERTP) || (opt_saveudptl && (call->is_fax() || (packetS && packetS->isUdptlOkDataLen()))))
#define enable_save_rtp_av(call)	(enable_save_rtp_audio(call) || enable_save_rtp_video(call))
#define enable_save_rtp(call)		(enable_save_rtp_audio(call) || enable_save_rtp_video(call) || enable_save_mrcp(call) || enable_save_bfcp(call))
#define enable_save_rtp_media(call, flags, packetS) \
					(flags.is_mt_audio() ? enable_save_rtp_audio(call) : \
					(flags.is_mt_video() ? enable_save_rtp_video(call) : \
					(flags.is_mt_image() ? enable_save_rtp_image(call, packetS) : \
					(flags.is_mt_mrcp() ? enable_save_mrcp(call) : \
					(flags.is_mt_bfcp() ? enable_save_bfcp(call) : \
					 enable_save_rtp_audio(call))))))
#define enable_save_rtp_packet(call, type) \
					(type == _t_packet_mrcp ? enable_save_mrcp(call) : \
					(type == _t_packet_bfcp ? enable_save_bfcp(call) : \
					 enable_save_rtp_av(call)))
#define enable_save_sip_rtp(call)	(enable_save_sip(call) || enable_save_rtp(call))
#define processing_rtp_video(call)	(call->flags & (FLAG_SAVERTP_VIDEO | FLAG_SAVERTP_VIDEO_HEADER | FLAG_PROCESSING_RTP_VIDEO))
#define enable_save_packet(call)	(enable_save_sip(call) || enable_save_register_pcap(call) || enable_save_rtp(call))
#define enable_save_audio(call)		((call->flags & FLAG_SAVEAUDIO) || opt_savewav_force)
#define enable_save_audiograph(call)	(call->flags & FLAG_SAVEAUDIOGRAPH)
#define enable_audio_transcribe(call)	(call->flags & FLAG_AUDIOTRANSCRIBE)
#define enable_audio_any(call)		(enable_save_audio(call) || enable_save_audiograph(call) || enable_audio_transcribe(call))
#define enable_save_any(call)		(enable_save_packet(call) || enable_save_audio(call) || enable_audio_transcribe(call))


void trace_call(u_char *packet, unsigned caplen, int pcapLinkHeaderType,
		u_int16_t header_ip_offset, u_int64_t packet_time, 
		u_char *data, unsigned datalen,
		const char *file, unsigned line, const char *function, const char *descr = NULL);

inline u_int32_t get_pcap_snaplen() {
	extern int opt_snaplen;
	extern int opt_enable_http;
	extern int opt_enable_webrtc;
	extern int opt_enable_ssl;
	return((opt_snaplen > 0 ? (unsigned)opt_snaplen :
	       (opt_enable_http || opt_enable_webrtc || opt_enable_ssl ? 6000 : 3200)));
}

inline int _check_sip_token(const u_char *p, u_int32_t len, const char *tok, u_int32_t tok_len, int method, int *prefix_match, const char **method_tok = NULL) {
	if(prefix_match) {
		u_int32_t n = len < tok_len ? len : tok_len;
		if(memcmp(p, tok, n) != 0) {
			return(0);
		}
		if(len >= tok_len) {
			*prefix_match = 1;
			return(method);
		}
		*prefix_match = 0;
		return(0);
	}
	if(len >= tok_len && memcmp(p, tok, tok_len) == 0) {
		if(method_tok) {
			*method_tok = tok;
		}
		return(method);
	}
	return(0);
}

inline int _parse_sip_request_method(const u_char *p, u_int32_t len, bool check_end_space, int *prefix_match = NULL, const char **method_tok = NULL) {
	if(prefix_match) {
		*prefix_match = -1;
	}
	if(!p || !len) {
		if(prefix_match) {
			*prefix_match = 0;
		}
		return(0);
	}
	u_int32_t end_space_length = check_end_space ? 1 : 0;
	switch(p[0]) {
	case 'I': {
		int m = _check_sip_token(p, len, "INVITE ", 6 + end_space_length, INVITE, prefix_match, method_tok);
		if(m || (prefix_match && *prefix_match >= 0)) {
			return(m);
		}
		return(_check_sip_token(p, len, "INFO ", 4 + end_space_length, INFO, prefix_match, method_tok));
	}
	case 'M':
		return(_check_sip_token(p, len, "MESSAGE ", 7 + end_space_length, MESSAGE, prefix_match, method_tok));
	case 'R': {
		int m = _check_sip_token(p, len, "REGISTER ", 8 + end_space_length, REGISTER, prefix_match, method_tok);
		if(m || (prefix_match && *prefix_match >= 0)) {
			return(m);
		}
		return(_check_sip_token(p, len, "REFER ", 5 + end_space_length, REFER, prefix_match, method_tok));
	}
	case 'B':
		return(_check_sip_token(p, len, "BYE ", 3 + end_space_length, BYE, prefix_match, method_tok));
	case 'C':
		return(_check_sip_token(p, len, "CANCEL ", 6 + end_space_length, CANCEL, prefix_match, method_tok));
	case 'O':
		return(_check_sip_token(p, len, "OPTIONS ", 7 + end_space_length, OPTIONS, prefix_match, method_tok));
	case 'S':
		return(_check_sip_token(p, len, "SUBSCRIBE ", 9 + end_space_length, SUBSCRIBE, prefix_match, method_tok));
	case 'N':
		return(_check_sip_token(p, len, "NOTIFY ", 6 + end_space_length, NOTIFY, prefix_match, method_tok));
	case 'A':
		return(_check_sip_token(p, len, "ACK ", 3 + end_space_length, ACK, prefix_match, method_tok));
	case 'P': {
		int m = _check_sip_token(p, len, "PRACK ", 5 + end_space_length, PRACK, prefix_match, method_tok);
		if(m || (prefix_match && *prefix_match >= 0)) {
			return(m);
		}
		return(_check_sip_token(p, len, "PUBLISH ", 7 + end_space_length, PUBLISH, prefix_match, method_tok));
	}
	case 'U':
		return(_check_sip_token(p, len, "UPDATE ", 6 + end_space_length, UPDATE, prefix_match, method_tok));
	}
	return(0);
}

inline int check_sip_start(const u_char *p, u_int32_t len) {
	if(!p || !len) {
		return(0);
	}
	if(p[0] == 'S') {
		if(len == 1) {
			return(0);
		}
		if(p[1] == 'I') {
			int r = -1;
			_check_sip_token(p, len, "SIP/2.0 ", 8, 1, &r);
			if(r <= 0) {
				return(r);
			}
			if(len > 8 && (p[8] < '1' || p[8] > '6')) {
				return(-1);
			}
			if(len > 9 && (p[9] < '0' || p[9] > '9')) {
				return(-1);
			}
			if(len < 11) {
				return(0);
			}
			return(p[10] >= '0' && p[10] <= '9' ? 1 : -1);
		}
	}
	int prefix_match = -1;
	_parse_sip_request_method(p, len, true, &prefix_match);
	return(prefix_match);
}

inline int parse_sip_method(const char *data, unsigned int datalen, bool check_end_space = true, bool *sip_response = NULL) {
	#if ENABLE_VERBOSE_PARSE_SIP_METHOD
	extern int verbosity;
	#endif
	if(sip_response) {
		*sip_response = false;
	}
	if(!data || datalen < 1) {
		return(0);
	}
	#if ENABLE_VERBOSE_PARSE_SIP_METHOD
	const char *method_tok = NULL;
	int method = _parse_sip_request_method((const u_char*)data, datalen, check_end_space, NULL, &method_tok);
	#else
	int method = _parse_sip_request_method((const u_char*)data, datalen, check_end_space, NULL);
	#endif
	if(method) {
		#if ENABLE_VERBOSE_PARSE_SIP_METHOD
		if(verbosity > 2 && method_tok) {
			syslog(LOG_NOTICE, "SIP msg: %.*s\n", (int)(strlen(method_tok) - 1), method_tok);
		}
		#endif
		return(method);
	}
	if(data[0] == 'S' && datalen >= 9 && data[1] == 'I' && !memcmp(data, "SIP/2.0 ", 8)) {
		if(sip_response) {
			*sip_response = true;
		}
		switch(data[8]) {
		case '1':
			if(datalen >= 10) {
				switch(data[9]) {
				case '0':
					#if ENABLE_VERBOSE_PARSE_SIP_METHOD
					if(verbosity > 2) {
						syslog(LOG_NOTICE, "SIP msg: 10X\n");
					}
					#endif
					return(RES10X);
				case '8':
					if(datalen >= 11 && data[10] == '2') {
						#if ENABLE_VERBOSE_PARSE_SIP_METHOD
						if(verbosity > 2) {
							syslog(LOG_NOTICE, "SIP msg: 182\n");
						}
						#endif
						return(RES182);
					}
					#if ENABLE_VERBOSE_PARSE_SIP_METHOD
					if(verbosity > 2) {
						syslog(LOG_NOTICE, "SIP msg: 18X\n");
					}
					#endif
					return(RES18X);
				}
			}
			#if ENABLE_VERBOSE_PARSE_SIP_METHOD
			if(verbosity > 2) {
				syslog(LOG_NOTICE, "SIP msg: 10X\n");
			}
			#endif
			return(RES10X);
		case '2':
			if(datalen >= 23 && (data[12] == 'A' || data[12] == 'a') && !memcmp(data, "SIP/2.0 200 Auth failed", 23)) {
				#if ENABLE_VERBOSE_PARSE_SIP_METHOD
				if(verbosity > 2) {
					syslog(LOG_NOTICE, "SIP msg: 4XX (simulate 4XX response when auth failed received)\n");
				}
				#endif
				return(RES4XX);
			}
			#if ENABLE_VERBOSE_PARSE_SIP_METHOD
			if(verbosity > 2) {
				syslog(LOG_NOTICE, "SIP msg: 2XX\n");
			}
			#endif
			return(RES2XX);
		case '3':
			if(datalen >= 11 && data[9] == '0' && data[10] == '0') {
				#if ENABLE_VERBOSE_PARSE_SIP_METHOD
				if(verbosity > 2) {
					syslog(LOG_NOTICE, "SIP msg: 300\n");
				}
				#endif
				return(RES300);
			}
			#if ENABLE_VERBOSE_PARSE_SIP_METHOD
			if(verbosity > 2) {
				syslog(LOG_NOTICE, "SIP msg: 3XX\n");
			}
			#endif
			return(RES3XX);
		case '4':
			if(datalen >= 11 && data[9] == '0') {
				switch(data[10]) {
				case '1':
					#if ENABLE_VERBOSE_PARSE_SIP_METHOD
					if(verbosity > 2) {
						syslog(LOG_NOTICE, "SIP msg: 401\n");
					}
					#endif
					return(RES401);
				case '3':
					#if ENABLE_VERBOSE_PARSE_SIP_METHOD
					if(verbosity > 2) {
						syslog(LOG_NOTICE, "SIP msg: 403\n");
					}
					#endif
					return(RES403);
				case '4':
					#if ENABLE_VERBOSE_PARSE_SIP_METHOD
					if(verbosity > 2) {
						syslog(LOG_NOTICE, "SIP msg: 404\n");
					}
					#endif
					return(RES404);
				}
			}
			#if ENABLE_VERBOSE_PARSE_SIP_METHOD
			if(verbosity > 2) {
				syslog(LOG_NOTICE, "SIP msg: 4XX\n");
			}
			#endif
			return(RES4XX);
		case '5':
			#if ENABLE_VERBOSE_PARSE_SIP_METHOD
			if(verbosity > 2) {
				syslog(LOG_NOTICE, "SIP msg: 5XX\n");
			}
			#endif
			return(RES5XX);
		case '6':
			#if ENABLE_VERBOSE_PARSE_SIP_METHOD
			if(verbosity > 2) {
				syslog(LOG_NOTICE, "SIP msg: 6XX\n");
			}
			#endif
			return(RES6XX);
		}
	}
	#if ENABLE_VERBOSE_PARSE_SIP_METHOD
	if(verbosity > 2) {
		syslog(LOG_NOTICE, "SIP msg: 1XX or Unknown msg \n");
	}
	#endif
	return(0);
}

int check_sip(char *data, unsigned long len, ParsePacket::ppContentsX *parseContents, bool isTcp);


#endif
