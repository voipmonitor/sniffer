/* Martin Vit support@voipmonitor.org
 * This program is free software, distributed under the terms of
 * the GNU General Public License Version 2.
*/

/*
This unit reads and parse packets from network interface or file 
and insert them into Call class. 

*/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <getopt.h>
#include <time.h>
#include <signal.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <net/ethernet.h>
#include <iomanip>
#include "voipmonitor.h"

#ifdef FREEBSD
#include <machine/endian.h>
#else
#include <malloc.h>
#include <endian.h>
#endif

#include <sys/times.h>
#include <sys/param.h>
#include <sys/signal.h>
#include <netinet/in.h>
#include <netinet/ip.h>

#include <netinet/tcp.h>
#include <syslog.h>
#include <semaphore.h>

#include <sstream>

#include <pcap.h>
//#include <pcap/sll.h>

//#define HAS_NIDS 1
#ifdef HAS_NIDS
#include <nids.h>
#endif

#include "codecs.h"
#include "calltable.h"
#include "sniff.h"
#include "sniff_proc_class.h"
#include "voipmonitor.h"
#include "filter_mysql.h"
#include "hash.h"
#include "rtp.h"
#include "rtcp.h"
#include "md5.h"
#include "tools.h"
#include "mirrorip.h"
#include "ipaccount.h"
#include "sql_db.h"
#include "rtp.h"
#include "skinny.h"
#include "mgcp.h"
#include "tcpreassembly.h"
#include "ip_frag.h"
#include "regcache.h"
#include "manager.h"
#include "fraud.h"
#include "send_call_info.h"
#include "ssl_dssl.h"
#include "websocket.h"
#include "diameter.h"
#include "ss7_parser.h"
#include "options.h"
#include "sniff_inline.h"
#include "config_param.h"
#include "separate_processing.h"
#include "srtp.h"
#include "esp_decrypt.h"

#if HAVE_LIBTCMALLOC    
#include <gperftools/malloc_extension.h>
#endif

#if HAVE_LIBJEMALLOC
#include <jemalloc/jemalloc.h>
#endif


extern MirrorIP *mirrorip;

#define MAXLIVEFILTERS 10

using namespace std;

#ifndef MAX
#define MAX(x,y) ((x) > (y) ? (x) : (y))
#endif

#ifndef MIN
#define MIN(x,y) ((x) < (y) ? (x) : (y))
#endif

#ifdef	MUTEX_THREAD
queue<pcap_packet*> readpacket_thread_queue;
extern pthread_mutex_t readpacket_thread_queue_lock;
#endif

u_int64_t defrag_counter = 0;
u_int64_t duplicate_counter = 0;
u_int64_t duplicate_counter_collisions = 0;
extern struct pcap_stat pcapstat;
int pcapstatresCount = 0;

u_int64_t glob_packet_number;

Calltable *calltable = NULL;
#if DEBUG_ASYNC_TAR_WRITE
cDestroyCallsInfo *destroy_calls_info = NULL;
#endif
extern volatile int calls_counter;
extern volatile int registers_counter;
extern int opt_packetbuffered;	  // Make .pcap files writing ‘‘packet-buffered’’
extern int opt_rtcp;		  // Make .pcap files writing ‘‘packet-buffered’’
extern int verbosity;
extern int verbosityE;
extern int opt_rtp_firstleg;
extern bool opt_sip_message;
extern int opt_sip_register;
extern int opt_sip_options;
extern int opt_sip_subscribe;
extern int opt_sip_notify;
extern int opt_norecord_header;
extern int opt_enable_http;
extern int opt_enable_webrtc;
extern int opt_enable_ssl;
extern int opt_ssl_enable_dtls_queue;
extern bool opt_ssl_dtls_queue_lockless;
extern bool ssl_client_random_use;
extern int opt_convert_dlt_sll_to_en10;
extern char *sipportmatrix;
extern char *httpportmatrix;
extern char *webrtcportmatrix;
extern pcap_t *global_pcap_handle;
extern u_int16_t global_pcap_handle_index;
extern pcap_t *global_pcap_handle_dead_EN10MB;
extern rtp_read_thread *rtp_threads;
extern int opt_norecord_dtmf;
extern int opt_onlyRTPheader;
extern int opt_sipoverlap;
extern int opt_last_dest_number;
extern int opt_dup_check;
extern int opt_dup_check_ipheader;
extern bool opt_call_branches;
extern bool opt_call_branches_find_by_called_number;
extern bool opt_call_branches_find_by_called_domain;
extern bool opt_call_branches_find_smart;
extern bool opt_call_branches_find_by_from_tag;
extern int opt_call_branches_max;
extern char opt_call_id_alternative[256];
extern vector<string> opt_call_id_alternative_v;
extern char opt_fbasename_header[128];
extern char opt_match_header[128];
extern char opt_callidmerge_header[128];
extern char opt_callidmerge_secret[128];
extern bool opt_callidmerge_force_separate_branches;
extern int opt_domainport;
extern int opt_mirrorip;
extern int opt_mirrorall;
extern int opt_mirroronly;
extern char opt_scanpcapdir[2048];
extern int opt_ipaccount;
extern int opt_cdrproxy;
extern int opt_messageproxy;
extern bool opt_reverse_invite_by_tag;
extern int rtp_threaded;
extern int opt_rtpnosip;
extern char opt_cachedir[1024];
extern int opt_savewav_force;
extern int opt_saveudptl;
extern cNatAliases nat_aliases_default;
extern int opt_enable_preprocess_packet;
extern int opt_enable_process_rtp_packet;
extern volatile int process_rtp_packets_distribute_threads_use;
extern int opt_pre_process_packets_next_thread;
extern int opt_pre_process_packets_next_thread_find_call;
extern int opt_pre_process_packets_next_thread_process_call;
extern int opt_pre_process_packets_next_thread_register;
extern int opt_pre_process_packets_next_thread_max;
extern int opt_process_rtp_packets_hash_next_thread;
extern int opt_process_rtp_packets_hash_next_thread_max;
extern int opt_preprocess_packets_next_thread_sem_sync;
extern int opt_process_rtp_packets_hash_next_thread_sem_sync;
extern int opt_use_sem_items_ready;
extern unsigned int opt_preprocess_packets_qring_length;
extern unsigned int opt_preprocess_packets_qring_item_length;
extern unsigned int opt_preprocess_packets_qring_usleep;
extern bool opt_preprocess_packets_qring_force_push;
extern unsigned int opt_process_rtp_packets_qring_length;
extern unsigned int opt_process_rtp_packets_qring_item_length;
extern unsigned int opt_process_rtp_packets_qring_usleep;
extern bool process_rtp_packets_qring_force_push;
extern unsigned int rtp_qring_usleep;
extern unsigned int rtp_qring_batch_length;
extern bool batch_length_high_traffic_need;
extern unsigned int opt_batch_length_sip_high_traffic;
extern unsigned int opt_batch_length_rtp_high_traffic;
extern int opt_pcapdump;
extern int opt_id_sensor;
extern int opt_destination_number_mode;
extern int opt_update_dstnum_onanswer;
extern MySqlStore *sqlStore;
extern sExistsColumns existsColumns;
int global_pcap_dlink;
extern int opt_udpfrag;
extern int global_livesniffer;
extern int opt_pcap_split;
extern int opt_newdir;
extern int opt_callslimit;
extern int opt_skiprtpdata;
extern char opt_silenceheader[128];
extern char opt_energylevelheader[128];
extern char opt_silencedtmfseq[16];
extern int opt_skinny;
extern int opt_saverfc2833;
extern livesnifferfilter_use_siptypes_s livesnifferfilterUseSipTypes;
extern int opt_skipdefault;
extern TcpReassembly *tcpReassemblyHttp;
extern TcpReassembly *tcpReassemblyWebrtc;
extern TcpReassembly *tcpReassemblySsl;
extern TcpReassembly *tcpReassemblyDiameter;
extern char ifname[1024];
extern int opt_sdp_reverse_ipport;
extern bool opt_sdp_use_candidate_srflx;
extern bool opt_sdp_check_direction_ext;
extern vector<vmIPport> opt_sdp_ignore_ip_port;
extern vector<vmIP> opt_sdp_ignore_ip;
extern vector<vmIPmask> opt_sdp_ignore_net;
extern int opt_fork;
extern regcache *regfailedcache;
extern ManagerClientThreads ClientThreads;
extern int opt_register_timeout;
extern int opt_register_ignore_res_401;
extern int opt_register_ignore_res_401_nonce_has_changed;
extern char opt_register_fail_text[128];
extern int opt_register_max_registers;
extern int opt_register_max_messages;
extern int opt_nocdr;
extern int opt_enable_fraud;
extern int pcap_drop_flag;
extern int opt_hide_message_content;
extern int opt_remotepartyid;
extern int opt_remotepartypriority;
extern int opt_ppreferredidentity;
extern int opt_passertedidentity;
extern char opt_remoteparty_caller[1024];
extern char opt_remoteparty_called[1024];
extern vector<string> opt_remoteparty_caller_v;
extern vector<string> opt_remoteparty_called_v;
extern int opt_182queuedpauserecording;
extern SocketSimpleBufferWrite *sipSendSocket;
extern int opt_sip_send_before_packetbuffer;
extern PreProcessPacket *preProcessPacket[PreProcessPacket::ppt_end_base];
extern PreProcessPacket **preProcessPacketCallX;
extern PreProcessPacket **preProcessPacketCallFindX;
extern int preProcessPacketCallX_count;
extern ProcessRtpPacket *processRtpPacketHash;
extern ProcessRtpPacket *processRtpPacketDistribute[MAX_PROCESS_RTP_PACKET_THREADS];
sSipRtpSync g_sip_rtp_sync;

#if defined(SIP_RTP_SYNC_RING_SIZE_FIX) && (SIP_RTP_SYNC_RING_SIZE_FIX) > 0
sSipRtpSync::sSipRtpSync()
	: open_seq(1), last_sealed_seq(0), open_has_sip(0), completed_seq(0), rtp_wait_target(NULL) {
	_seal_lock.init();
	_advance_lock.init();
	memset((void*)slots, 0, sizeof(slots));
	slots[1u & RING_MASK].pending = 1; // sentinel +1 keeps open_seq > 0 until sealed
}

void sSipRtpSync::reset() {
	_seal_lock.lock(0);
	_advance_lock.lock(0);
	open_seq = 1;
	last_sealed_seq = 0;
	open_has_sip = 0;
	completed_seq = 0;
	rtp_wait_target = NULL;
	memset((void*)slots, 0, sizeof(slots));
	slots[1u & RING_MASK].pending = 1;
	_advance_lock.unlock();
	_seal_lock.unlock();
}

u_int32_t sSipRtpSync::acquire_packet() {
	_seal_lock.lock(0);
	u_int32_t seq = open_seq;
	__sync_add_and_fetch(&slots[seq & RING_MASK].pending, 1);
	VM_ATOMIC_STORE_RELEASE(open_has_sip, 1);
	_seal_lock.unlock();
	return seq;
}

bool sSipRtpSync::advance_completed_locked() {
	u_int32_t cur = completed_seq;
	u_int32_t sealed = ATOMIC_LOAD(last_sealed_seq);
	bool advanced = false;
	while(cur != sealed) {
		u_int32_t next = cur + 1u;
		if(!next) {
			next = 1u;
		}
		if(ATOMIC_LOAD(slots[next & RING_MASK].pending) == 0) {
			cur = next;
			advanced = true;
		} else {
			break;
		}
	}
	if(advanced) {
		VM_ATOMIC_STORE_RELEASE(completed_seq, cur);
	}
	return advanced;
}

u_int32_t sSipRtpSync::seal_for_rtp_batch() {
	if(!ATOMIC_LOAD(open_has_sip)) {
		u_int32_t last = ATOMIC_LOAD(last_sealed_seq);
		return is_done(last) ? 0 : last;
	}
	_seal_lock.lock(0);
	if(!open_has_sip) {
		u_int32_t last = last_sealed_seq;
		_seal_lock.unlock();
		return is_done(last) ? 0 : last;
	}
	u_int32_t sealed_seq = open_seq;
	// If only the open sentinel (+1) remains, all SIP packets in open_seq already finished
	// (e.g. non-SDP SIP): reuse open_seq without consuming a ring slot or delaying RTP.
	if(ATOMIC_LOAD(slots[sealed_seq & RING_MASK].pending) == 1) {
		VM_ATOMIC_STORE_RELEASE(open_has_sip, 0);
		u_int32_t last = last_sealed_seq;
		_seal_lock.unlock();
		return is_done(last) ? 0 : last;
	}
	u_int32_t next = sealed_seq + 1u;
	if(!next) {
		next = 1u;
	}
	u_int32_t comp = ATOMIC_LOAD(completed_seq);
	if((u_int32_t)(next - comp) >= RING_SIZE - 1u) {
		// Ring saturated (extreme SIP stall): never block ppt_detach;
		// keep open_seq open until oldest slots drain and return last_sealed_seq.
		u_int32_t req = last_sealed_seq;
		_seal_lock.unlock();
		return req;
	}
	VM_ATOMIC_STORE_RELAXED(slots[next & RING_MASK].pending, 1); // sentinel +1 for new open_seq
	VM_ATOMIC_STORE_RELEASE(last_sealed_seq, sealed_seq);
	open_seq = next;
	VM_ATOMIC_STORE_RELEASE(open_has_sip, 0);
	_seal_lock.unlock();
	if(__sync_sub_and_fetch(&slots[sealed_seq & RING_MASK].pending, 1) == 0) {
		on_slot_empty();
	}
	return is_done(sealed_seq) ? 0 : sealed_seq;
}
#else
sSipRtpSync::sSipRtpSync()
	: open_seq(make_seq(0, 1)), last_sealed_seq(0), open_has_sip(0), open_gen(0), completed_seq(0), completed_gen(0), rtp_wait_target(NULL) {
	_seal_lock.init();
	_advance_lock.init();
	for(unsigned i = 0; i < MAX_RING_GENS; i++) {
		tables[i] = NULL;
		gen_start_raw[i] = 0;
	}
	tables[0] = init_slots;
	gen_start_raw[0] = 1u;
	memset((void*)init_slots, 0, sizeof(init_slots));
	init_slots[1u & (INIT_RING_SIZE - 1u)].pending = 1; // sentinel +1 keeps open_seq > 0 until sealed
}

sSipRtpSync::~sSipRtpSync() {
	for(unsigned i = 1; i < MAX_RING_GENS; i++) {
		if(tables[i]) {
			free(tables[i]);
			tables[i] = NULL;
		}
	}
}

void sSipRtpSync::reset() {
	_seal_lock.lock(0);
	_advance_lock.lock(0);
	for(unsigned i = 1; i < MAX_RING_GENS; i++) {
		if(tables[i]) {
			free(tables[i]);
			tables[i] = NULL;
		}
		gen_start_raw[i] = 0;
	}
	tables[0] = init_slots;
	gen_start_raw[0] = 1u;
	open_seq = make_seq(0, 1);
	last_sealed_seq = 0;
	open_has_sip = 0;
	open_gen = 0;
	completed_seq = 0;
	completed_gen = 0;
	rtp_wait_target = NULL;
	memset((void*)init_slots, 0, sizeof(init_slots));
	init_slots[1u & (INIT_RING_SIZE - 1u)].pending = 1;
	_advance_lock.unlock();
	_seal_lock.unlock();
}

sSipRtpSync::sSlot *sSipRtpSync::alloc_next_gen_locked(unsigned next_gen, u_int32_t start_raw) {
	unsigned new_sz = gen_size(next_gen);
	sSlot *new_tbl = (sSlot*)calloc(new_sz, sizeof(sSlot));
	if(!new_tbl) {
		return NULL;
	}
	new_tbl[start_raw & (new_sz - 1u)].pending = 1; // sentinel +1 for new open_seq
	VM_ATOMIC_STORE_RELEASE(tables[next_gen], new_tbl);
	VM_ATOMIC_STORE_RELEASE(gen_start_raw[next_gen], start_raw);
	return new_tbl;
}

u_int32_t sSipRtpSync::acquire_packet() {
	_seal_lock.lock(0);
	u_int32_t seq = open_seq;
	unsigned g = open_gen;
	sSlot *tbl = tables[g];
	__sync_add_and_fetch(&tbl[seq & (gen_size(g) - 1u)].pending, 1);
	VM_ATOMIC_STORE_RELEASE(open_has_sip, 1);
	_seal_lock.unlock();
	return seq;
}

bool sSipRtpSync::advance_completed_locked() {
	u_int32_t cur_raw = seq_raw(completed_seq);
	unsigned cur_gen = completed_gen;
	u_int32_t sealed_raw = seq_raw(ATOMIC_LOAD(last_sealed_seq));
	bool advanced = false;
	while(cur_raw != sealed_raw) {
		u_int32_t next = next_raw(cur_raw);
		unsigned next_gen = cur_gen;
		if(if_unlikely(next_gen + 1u < MAX_RING_GENS &&
			       ATOMIC_LOAD(gen_start_raw[next_gen + 1u]) == next)) {
			++next_gen;
		}
		sSlot *tbl = ATOMIC_LOAD(tables[next_gen]);
		if(ATOMIC_LOAD(tbl[next & (gen_size(next_gen) - 1u)].pending) == 0) {
			cur_raw = next;
			cur_gen = next_gen;
			advanced = true;
		} else {
			break;
		}
	}
	if(advanced) {
		completed_gen = cur_gen;
		VM_ATOMIC_STORE_RELEASE(completed_seq, make_seq(cur_gen, cur_raw));
	}
	return advanced;
}

u_int32_t sSipRtpSync::seal_for_rtp_batch() {
	if(!ATOMIC_LOAD(open_has_sip)) {
		u_int32_t last = ATOMIC_LOAD(last_sealed_seq);
		return is_done(last) ? 0 : last;
	}
	_seal_lock.lock(0);
	if(!open_has_sip) {
		u_int32_t last = last_sealed_seq;
		_seal_lock.unlock();
		return is_done(last) ? 0 : last;
	}
	u_int32_t sealed_seq = open_seq;
	unsigned cur_gen = open_gen;
	sSlot *cur_tbl = tables[cur_gen];
	unsigned cur_mask = gen_size(cur_gen) - 1u;
	// If only the open sentinel (+1) remains, all SIP packets in open_seq already finished
	// (e.g. non-SDP SIP): reuse open_seq without consuming a ring slot or delaying RTP.
	if(ATOMIC_LOAD(cur_tbl[sealed_seq & cur_mask].pending) == 1) {
		VM_ATOMIC_STORE_RELEASE(open_has_sip, 0);
		u_int32_t last = last_sealed_seq;
		_seal_lock.unlock();
		return is_done(last) ? 0 : last;
	}
	u_int32_t next_r = next_raw(seq_raw(sealed_seq));
	u_int32_t comp_raw = seq_raw(ATOMIC_LOAD(completed_seq));
	u_int32_t in_flight = (next_r - comp_raw) & SEQ_RAW_MASK;
	unsigned next_gen = cur_gen;
	bool expanded = false;
	if(if_unlikely(in_flight >= gen_size(cur_gen) - 1u)) {
		if(cur_gen + 1u < MAX_RING_GENS && alloc_next_gen_locked(cur_gen + 1u, next_r)) {
			next_gen = cur_gen + 1u;
			expanded = true;
		} else {
			// Max ring saturated (extreme SIP stall) or OOM: never block ppt_detach;
			// keep open_seq open until oldest slots drain and return last_sealed_seq.
			u_int32_t req = last_sealed_seq;
			_seal_lock.unlock();
			return req;
		}
	} else {
		VM_ATOMIC_STORE_RELAXED(cur_tbl[next_r & cur_mask].pending, 1); // sentinel +1 for new open_seq
	}
	VM_ATOMIC_STORE_RELEASE(last_sealed_seq, sealed_seq);
	open_gen = next_gen;
	open_seq = make_seq(next_gen, next_r);
	VM_ATOMIC_STORE_RELEASE(open_has_sip, 0);
	_seal_lock.unlock();
	if(__sync_sub_and_fetch(&cur_tbl[sealed_seq & cur_mask].pending, 1) == 0) {
		on_slot_empty();
	}
	if(if_unlikely(expanded)) {
		syslog(LOG_NOTICE, "sSipRtpSync: expanded ring to %u slots (gen %u)", gen_size(next_gen), next_gen);
	}
	return is_done(sealed_seq) ? 0 : sealed_seq;
}
#endif

void sSipRtpSync::set_rtp_wait_target(ProcessRtpPacket *target) {
	_advance_lock.lock(0);
	rtp_wait_target = target;
	_advance_lock.unlock();
}

void sSipRtpSync::on_slot_empty() {
	_advance_lock.lock(0);
	bool advanced = advance_completed_locked();
	if(advanced) {
		// wake.notify_all() issues a full barrier before reading rtp_wait_buffer.count below.
		wake.notify_all();
		if(rtp_wait_target) {
			rtp_wait_target->wakeIfRtpWaiting();
		}
	}
	_advance_lock.unlock();
}

static inline bool use_sip_rtp_sync() {
	return opt_pipeline_v2 &&
	       preProcessPacket[PreProcessPacket::ppt_pp_rtp] &&
	       !preProcessPacket[PreProcessPacket::ppt_pp_rtp]->isActiveOutThread() &&
	       !preProcessPacket[PreProcessPacket::ppt_pp_rtp]->useRtpDelayQueue();
}
extern volatile PreProcessPacket::eCallX_state preProcessPacketCallX_state;
extern CustomHeaders *custom_headers_cdr;
extern CustomHeaders *custom_headers_message;
extern CustomHeaders *custom_headers_sip_msg;
extern bool _save_sip_history;
extern bool _save_sip_history_request_types[1000];
extern bool _save_sip_history_all_requests;
extern bool _save_sip_history_all_responses;
extern bool opt_active_call_info;
extern int opt_rtpfromsdp_onlysip;
extern int opt_rtpfromsdp_onlysip_skinny;
extern int opt_t2_boost;
extern bool opt_t2_boost_ht_hash_queue;
extern int opt_pipeline_v2_fuse_rd;
extern bool opt_t2_boost_ht_cleanup_calls;
extern bool opt_t2_boost_ht_cleanup_registers;
unsigned int glob_ssl_calls = 0;
extern int opt_bye_timeout;
extern int opt_bye_confirmed_timeout;
extern int opt_redirect_response_300_timeout;
extern int opt_response_default_timeout;
extern bool opt_ignore_rtp_after_bye_confirmed;
extern bool opt_ignore_rtp_after_bye;
extern bool opt_ignore_rtp_after_cancel_confirmed;
extern bool opt_ignore_rtp_after_auth_failed;
extern bool opt_ignore_rtp_after_response;
extern vector<int> opt_ignore_rtp_after_response_list;
extern bool opt_ignore_rtp_before_connect;
extern bool opt_detect_alone_bye;
extern bool opt_enable_premature_response;
extern bool opt_get_reason_from_bye_cancel;
extern int hash_modify_queue_length_ms;
extern bool opt_sipalg_detect;
extern int opt_quick_save_cdr;
extern int opt_cleanup_calls_period;
extern int opt_destroy_calls_period;
extern int opt_safe_cleanup_calls;
extern int opt_ss7timeout_rlc;
extern bool opt_conference_processing;
extern vector<string> opt_conference_uri;
extern bool srvcc_set;
extern bool opt_srvcc_processing_only;
extern bool opt_ssl_dtls_queue_keep;
extern int opt_ssl_dtls_handshake_safe;
extern unsigned opt_max_sip_packets_in_call;
extern unsigned opt_max_invite_packets_in_call;
extern int opt_enable_semicolon_in_number;
extern bool opt_redirect_publish_to_call;
extern bool opt_keep_final_last_sip_response;

extern cProcessingLimitations processing_limitations;


#define ENABLE_DTLS_QUEUE (opt_enable_ssl && ssl_client_random_use && opt_ssl_enable_dtls_queue)
#define ENABLE_DTLS_QUEUE_WITH_LOCK (ENABLE_DTLS_QUEUE && opt_ssl_enable_dtls_queue == 1)
#define ENABLE_DTLS_QUEUE_LOCKLESS (ENABLE_DTLS_QUEUE && opt_ssl_enable_dtls_queue == 2)
#define ENABLE_DTLS_HANDSHAKE_SAFE_LINKS (opt_enable_ssl && ssl_client_random_use && opt_ssl_dtls_handshake_safe)


inline char * gettag(const void *ptr, unsigned long len, ParsePacket::ppContentsX *parseContents,
		     const char *tag, unsigned long *gettaglen, unsigned long *limitLen = NULL);
inline char * gettag_sip(packet_s_process *packetS,
			 const char *tag, unsigned long *gettaglen);
inline char * gettag_sip(packet_s_process *packetS,
			 const char *tag, const char *tag2, unsigned long *gettaglen);
inline char * gettag_sip_from(packet_s_process *packetS, const char *from,
			      const char *tag, unsigned long *gettaglen);
inline char * gettag_sip_from(packet_s_process *packetS, const char *from,
			      const char *tag, const char *tag2, unsigned long *gettaglen);
static void logPacketSipMethodCall(u_int64_t packet_number, int sip_method, int lastSIPresponseNum, timeval ts, 
				   vmIP saddr, vmPort source, vmIP daddr, vmPort dest,
				   CallBranch *c_branch, const char *descr = NULL);

#define logPacketSipMethodCall_enable ((is_read_from_file_simple() && verbosity > 2) || verbosityE > 1 || sverb.sip_packets)

typedef struct pcap_hdr_s {
	u_int32_t magic_number;   /* magic number */
	u_int16_t version_major;  /* major version number */
	u_int16_t version_minor;  /* minor version number */
	int32_t  thiszone;       /* GMT to local correction */
	u_int32_t sigfigs;        /* accuracy of timestamps */
	u_int32_t snaplen;        /* max length of captured packets, in octets */
	u_int32_t network;        /* data link type */
} pcap_hdr_t;

typedef struct pcaprec_hdr_s {
	u_int32_t ts_sec;         /* timestamp seconds */
	u_int32_t ts_usec;        /* timestamp microseconds */
	u_int32_t incl_len;       /* number of octets of packet saved in file */
	u_int32_t orig_len;       /* actual length of packet */
} pcaprec_hdr_t;

TcpReassemblySip tcpReassemblySip;

u_int64_t counter_calls;
u_int64_t counter_calls_clean;
u_int64_t counter_registers;
u_int64_t counter_registers_clean;
volatile u_int64_t counter_sip_packets[2];
u_int64_t counter_sip_register_packets;
u_int64_t counter_sip_message_packets;
u_int64_t counter_rtp_packets[2];
u_int64_t counter_all_packets;
volatile u_int64_t counter_user_packets[5];
volatile u_int64_t counter_calls_with_sdp_mt_image;

extern struct queue_state *qs_readpacket_thread_queue;

map<unsigned int, livesnifferfilter_s*> usersniffer;
map<unsigned int, string> usersniffer_kill_reason;
volatile int usersniffer_sync;
volatile int usersniffer_checksize_sync;
pthread_t usersniffer_checksize_thread;


#include "sniff_inline.h"


u_int64_t process_packet__last_cleanup_calls_ms = 0;
unsigned long process_packet__last_destroy_calls = 0;
unsigned long process_packet__last_cleanup_registers = 0;
unsigned long process_packet__last_destroy_registers = 0;
unsigned long process_packet__last_cleanup_ss7 = 0;
unsigned long __last_memory_purge = 0;
unsigned long __last_memory_purge_test = 0;

volatile unsigned long count_sip_bye;
volatile unsigned long count_sip_bye_confirmed;
volatile unsigned long count_sip_cancel;
volatile unsigned long count_sip_cancel_confirmed;
unsigned long process_packet__last_cleanup_calls__count_sip_bye;
unsigned long process_packet__last_cleanup_calls__count_sip_bye_confirmed;
unsigned long process_packet__last_cleanup_calls__count_sip_cancel;
unsigned long process_packet__last_cleanup_calls__count_sip_cancel_confirmed;

link_packets_queue dtls_queue;
cDtls dtls_handshake_safe_links;
cDiameterPacketStack diameter_packet_stack;
cSs7Parser ss7_parser;


#if DEBUG_PACKET_COUNT
volatile int __xc_inv;
volatile int __xc_sip;
volatile int __xc_nosip;
volatile int __xc_callsave;
volatile int __xc_reassembly[10];
map<string, u_int64_t> __xmap_calls;
map<string, Call*> __xmap_cleanup_calls;
volatile int __xmap_sync;

FILE *__fc_inv;
FILE *__fc_callsave;
FILE *__ftcp_sip_file;
volatile int __fc_sync;
volatile int __ftcp_sip_sync;

void __fc(const char *type, const char *callid) {
	__SYNC_LOCK(__fc_sync);
	FILE **file = !strcmp(type, "inv") ? &__fc_inv :
		      !strcmp(type, "callsave") ? &__fc_callsave :
		      NULL;
	if(file) {
		if(!*file) {
			const char *filename = !strcmp(type, "inv") ? "_log_inv" :
					       !strcmp(type, "callsave") ? "_log_callsave" :
					       NULL;
			*file = fopen(filename, "w");
		}
		if(*file) {
			fprintf(*file, "%s\n", callid);
		}
	}
	__SYNC_UNLOCK(__fc_sync);
}

void __ftcp_sip(const char *callid, const char *req, const char *stat) {
	__SYNC_LOCK(__ftcp_sip_sync);
	FILE **file = &__ftcp_sip_file;
	if(file) {
		if(!*file) {
			const char *filename = "_log_tcp_sip";
			*file = fopen(filename, "w");
		}
		if(*file) {
			fprintf(*file, "%s,%s,%s\n", callid, req, stat);
		}
	}
	__SYNC_UNLOCK(__ftcp_sip_sync);
}
#endif


inline void save_packet_sql(Call *call, packet_s_process *packetS, int uid,
			    pcap_pkthdr *header, u_char *packet) {
	//save packet
	stringstream query;
	
	bool convert_dlt_sll_to_en10 = PcapDumper::enable_convert_dlt_sll_to_en10(packetS->dlt) &&
				       (header ? header->caplen > 16 : packetS->dataoffset_() > 16);
	int convert_dlt_sll_to_en10_reduct_size = convert_dlt_sll_to_en10 ? 2 : 0;

	unsigned int savePacketLen = header ?
				      MIN(10000, header->caplen - convert_dlt_sll_to_en10_reduct_size) :
				      MIN(10000, packetS->dataoffset_() - convert_dlt_sll_to_en10_reduct_size + packetS->sipDataLen);
	unsigned int savePacketLenWithHeaders = savePacketLen + sizeof(pcap_hdr_t) + sizeof(pcaprec_hdr_t);

	// pcap file header
	pcap_hdr_t pcaphdr; // 24bytes
	pcaphdr.magic_number = 0xa1b2c3d4;
	pcaphdr.version_major = 2;
	pcaphdr.version_minor = 4;
	pcaphdr.thiszone = 0;
	pcaphdr.sigfigs = 0;
	pcaphdr.snaplen = 3200;
	pcaphdr.network = PcapDumper::convert_dlt_sll_to_en10(packetS->dlt);
	
	// packet header
	pcaprec_hdr_t pcaph;
	if(header) {
		pcaph.ts_sec = header->ts.tv_sec;            /* timestamp seconds */
		pcaph.ts_usec = header->ts.tv_usec;          /* timestamp microseconds */
		pcaph.incl_len = savePacketLen;              /* number of octets of packet saved in file */
		pcaph.orig_len = header->caplen - convert_dlt_sll_to_en10_reduct_size;             
							     /* actual length of packet */
	} else {
		pcaph.ts_sec = packetS->header_pt->ts.tv_sec;    /* timestamp seconds */
		pcaph.ts_usec = packetS->header_pt->ts.tv_usec;  /* timestamp microseconds */
		pcaph.incl_len = savePacketLen;                  /* number of octets of packet saved in file */
		pcaph.orig_len = packetS->header_pt->caplen - convert_dlt_sll_to_en10_reduct_size;     
								 /* actual length of packet */
	}

	// copy data to mpacket buffer	
	char mpacket[10512];
	char *ptr = mpacket;
	memcpy(ptr, &pcaphdr, sizeof(pcaphdr)); // pcap header
	ptr += sizeof(pcaphdr);
	memcpy(ptr, &pcaph, sizeof(pcaph)); // packet pcaph header
	ptr += sizeof(pcaph);
	if(header) {
		if(convert_dlt_sll_to_en10) {
			PcapDumper::packet_convert_dlt_sll_to_en10(packet, (u_char*)ptr, NULL, NULL, savePacketLen);
		} else {
			memcpy(ptr, packet, savePacketLen);
		}
	} else {
		if(convert_dlt_sll_to_en10) {
			PcapDumper::packet_convert_dlt_sll_to_en10(packetS->packet, (u_char*)ptr, NULL, NULL, packetS->dataoffset_() - convert_dlt_sll_to_en10_reduct_size);
			ptr += packetS->dataoffset_() - convert_dlt_sll_to_en10_reduct_size;
			memcpy(ptr, packetS->data_() + packetS->sipDataOffset, savePacketLen - (packetS->dataoffset_() - convert_dlt_sll_to_en10_reduct_size));
		} else {
			memcpy(ptr, packetS->packet, packetS->dataoffset_()); // packet pcaph header
			ptr += packetS->dataoffset_();
			memcpy(ptr, packetS->data_() + packetS->sipDataOffset, savePacketLen - packetS->dataoffset_());
		}
	}
	
	//construct description and call-id
	char description[1024] = "";
	char callidstr[1024] = "";
	if(packetS->sipDataLen) {
		void *memptr = NULL;
		for(int pass_line_separator = 0; pass_line_separator < 2 && !memptr; pass_line_separator++) {
			memptr = memmem(packetS->data_()+ packetS->sipDataOffset, packetS->sipDataLen, 
					SIP_LINE_SEPARATOR(pass_line_separator == 1), 
					SIP_LINE_SEPARATOR_SIZE(pass_line_separator == 1));
		}
		if(memptr) {
			unsigned description_src_length = MIN((char*)memptr - (char*)(packetS->data_()+ packetS->sipDataOffset), sizeof(description) - 1);
			memcpy(description, packetS->data_() + packetS->sipDataOffset, description_src_length);
			description[description_src_length] = '\0';
		} else {
			strcpy(description, "error in description\n");
		}
		if(!call) {
			unsigned long l;
			char *s = gettag_sip(packetS, "\nCall-ID:", &l);
			if(s && l < 1024) {
				memcpy(callidstr, s, MIN(l, 1024));
				callidstr[MIN(l, 1023)] = '\0';
			}
		}
	}
	
	extern bool opt_pii_enable;
	if(opt_pii_enable && description[0]) {
		string description_pii = pii_sip_packet_masking(description, strlen(description));
		strcpy_null_term(description, description_pii.c_str());
	}

	// construct query and push it to mysqlquery queue
	char query_buff[20000];
	char livepacket_table[50];
	snprintf(livepacket_table, sizeof(livepacket_table), "livepacket_%i", uid);
	snprintf(query_buff, sizeof(query_buff),
		"INSERT INTO %s"
		" SET sipcallerip = %s"
		", sipcalledip = %s"
		", id_sensor = %i"
		", sport = %i" 
		", dport = %i" 
		", istcp = %i"
		", created_at = %s"
		", microseconds = %li"
		", callid = %s"
		", description = %s",
		livepacket_table,
		packetS->saddr_().getStringForMysqlIpColumn(livepacket_table, "sipcallerip").c_str(),
		packetS->daddr_().getStringForMysqlIpColumn(livepacket_table, "sipcalledip").c_str(),
		packetS->sensor_id_() > 0 ? packetS->sensor_id_() : 0,
		packetS->source_().getPort(),
		packetS->dest_().getPort(),
		packetS->pflags.get_tcp(),
		sqlEscapeStringBorder(sqlDateTimeString(packetS->header_pt->ts.tv_sec).c_str()).c_str(),
		packetS->header_pt->ts.tv_usec,
		sqlEscapeStringBorder(call ? call->id.call_id : callidstr).c_str(),
		sqlEscapeStringBorder(description).c_str());
	if(SqlDb_mysql::existsColumnInTypeCache_static(livepacket_table, "vlan")) {
		int query_buff_length = strlen(query_buff);
		snprintf(query_buff + query_buff_length, sizeof(query_buff) - query_buff_length,
			 ", vlan = %s",
			 VLAN_IS_SET(packetS->pid.vlan) ? intToString(packetS->pid.vlan).c_str() : "NULL");
	}
	bool enable_base64 = isCloud() || useNewStore();
	if(!enable_base64) {
		string db_name = SqlDb_mysql::getDbName_static();
		int db_version = SqlDb_mysql::getDbVersion_static();
		if((db_name == "mysql" && db_version >= 50600) ||
		   (db_name == "mariadb" && db_version >= 100005)) {
			enable_base64 = true;
		}
	}
	string query_str(query_buff);
	query_str += ", data = ";
	if(enable_base64) {
		query_str += "concat('#', from_base64('";
		query_str += base64_encode((unsigned char*)mpacket, savePacketLenWithHeaders);
		query_str += "'), '#')";
	} else {
		query_str += "_latin1'#";
		query_str += _sqlEscapeString(mpacket, savePacketLenWithHeaders, NULL);
		query_str += "#'";
	}
	sqlStore->query_lock(MYSQL_ADD_QUERY_END(query_str), STORE_PROC_ID_SAVE_PACKET_SQL, 0);
}


/* 
	stores SIP messags to sql.livepacket based on user filters
*/

enum eParsePeernameTagType {
	ppntt_undefined,
	ppntt_invite,
	ppntt_message,
	ppntt_from,
	ppntt_to,
	ppntt_contact,
	ppntt_remote_party,
	ppntt_asserted_identity,
	ppntt_preferred_identity
};
enum eParsePeernameDestType {
	ppndt_undefined,
	ppndt_caller,
	ppndt_called,
	ppndt_contact,
	ppndt_caller_domain,
	ppndt_called_domain,
	ppndt_contact_domain,
	ppndt_caller_name,
	ppndt_caller_tag,
	ppndt_called_tag
};

inline int get_sip_peername(packet_s_process *packetS, const char *tag, const char *tag2, 
			    string *peername, 
			    eParsePeernameTagType tagType, eParsePeernameDestType destType);
inline int get_sip_peername(packet_s_process *packetS, const char *tag, const char *tag2, 
			    char *peername, unsigned int peername_len, 
			    eParsePeernameTagType tagType, eParsePeernameDestType destType);
inline int get_sip_headerstr(packet_s_process *packetS, const char *tag, const char *tag2, 
			     char *headerstr, unsigned int headerstr_len);

inline void save_live_packet(Call *call, packet_s_process *packetS, unsigned char sip_type,
			     pcap_pkthdr *header, u_char *packet) {
	if(!global_livesniffer) {
		return;
	}
	// check saddr and daddr filters
	vmIP daddr = packetS->daddr_();
	vmIP saddr = packetS->saddr_();
	//ports
	vmPort srcport = packetS->source_();
	vmPort dstport = packetS->dest_();

	__SYNC_LOCK(usersniffer_sync);
	
	map<unsigned int, livesnifferfilter_s*>::iterator usersnifferIT;
	
	char caller[1024] = "", called[1024] = "";
	char fromhstr[1024] = "", tohstr[1024] = "";
        //Check if we use from/to header for filtering, if yes gather info from packet to fromhstr tohstr
        {
		bool needfromhstr = false;
		bool needtohstr = false;
		for(usersnifferIT = usersniffer.begin(); usersnifferIT != usersniffer.end(); usersnifferIT++) {
			if(!usersnifferIT->second->state.all_all && !usersnifferIT->second->state.all_hstr) {
				for(int i = 0; i < MAXLIVEFILTERS; i++) {
					if(!usersnifferIT->second->state.all_fromhstr && usersnifferIT->second->lv_fromhstr[i][0]) {
						needfromhstr = true;
					}
					if(!usersnifferIT->second->state.all_tohstr && usersnifferIT->second->lv_tohstr[i][0]) {
						needtohstr = true;
					}
					if(!usersnifferIT->second->state.all_bothhstr && usersnifferIT->second->lv_bothhstr[i][0]) {
						needfromhstr = true;
						needtohstr = true;
					}
				}
			}
		}
		if(needfromhstr) {
			get_sip_headerstr(packetS, "\nFrom:", "\nf:", fromhstr, sizeof(fromhstr));
		}
		if(needtohstr) {
			get_sip_headerstr(packetS, "\nTo:", "\nt:", tohstr, sizeof(tohstr));
		}
	}
        //If call is established get caller/called num from packet - else gather it from packet and save to caller called
	if(call) {
		CallBranch *c_branch = call->branch_main();
		strcpy_null_term(caller, c_branch->caller.c_str());
		strcpy_null_term(called, call->get_called(c_branch));
	} else {
		bool needcaller = false;
		bool needcalled = false;
		for(usersnifferIT = usersniffer.begin(); usersnifferIT != usersniffer.end(); usersnifferIT++) {
			if(!usersnifferIT->second->state.all_all && !usersnifferIT->second->state.all_num) {
				for(int i = 0; i < MAXLIVEFILTERS; i++) {
					if(!usersnifferIT->second->state.all_srcnum && usersnifferIT->second->lv_srcnum[i][0]) {
						needcaller = true;
					}
					if(!usersnifferIT->second->state.all_dstnum && usersnifferIT->second->lv_dstnum[i][0]) {
						needcalled = true;
					}
					if(!usersnifferIT->second->state.all_bothnum && usersnifferIT->second->lv_bothnum[i][0]) {
						needcaller = true;
						needcalled = true;
					}
				}
			}
		}
		if(needcaller) {
			get_sip_peername(packetS, "\nFrom:", "\nf:", caller, sizeof(caller), ppntt_from, ppndt_caller);
		}
		if(needcalled) {
			get_sip_peername(packetS, "\nTo:", "\nt:", called, sizeof(called), ppntt_to, ppndt_called);
		}
	}
	
	for(usersnifferIT = usersniffer.begin(); usersnifferIT != usersniffer.end(); usersnifferIT++) {
		livesnifferfilter_s *filter = usersnifferIT->second;
		if(is_server() &&
		   filter->sensor_id_set && filter->sensor_id.size() &&
		   filter->sensor_id.find(packetS->sensor_id_() > 0 ? packetS->sensor_id_() : 0) == filter->sensor_id.end()) {
			continue;
		}
		bool save = filter->state.all_all;
		if(!save) {
			bool okAddr = filter->state.all_addr;
			if(!okAddr) {
				for(int i = 0; i < MAXLIVEFILTERS && !okAddr; i++) {
					if((filter->state.all_saddr || (filter->lv_saddr[i].isSet() && 
						saddr.mask(filter->lv_smask[i]) == filter->lv_saddr[i])) &&
					   (filter->state.all_daddr || (filter->lv_daddr[i].isSet() && 
						daddr.mask(filter->lv_dmask[i]) == filter->lv_daddr[i])) &&
					   (filter->state.all_bothaddr || (filter->lv_bothaddr[i].isSet() && 
						(saddr.mask(filter->lv_bothmask[i]) == filter->lv_bothaddr[i] || 
						 daddr.mask(filter->lv_bothmask[i]) == filter->lv_bothaddr[i])))) {
						okAddr = true;
					}
				}
			}
			bool okPort = filter->state.all_bothport;
			if (!okPort) {
				for(int i = 0; i < MAXLIVEFILTERS && !okPort; i++) {
					if (filter->state.all_bothport || (filter->lv_bothport[i].isSet() &&
					   (srcport == filter->lv_bothport[i] ||
					    dstport == filter->lv_bothport[i]))) {
						okPort = true;
					}
				}
			}
			bool okNum = filter->state.all_num;
			if(!okNum) {
				for(int i = 0; i < MAXLIVEFILTERS && !okNum; i++) {
					if((filter->state.all_srcnum || (filter->lv_srcnum[i][0] && 
						memmem(caller, strlen(caller), filter->lv_srcnum[i], strlen(filter->lv_srcnum[i])))) &&
					   (filter->state.all_dstnum || (filter->lv_dstnum[i][0] && 
						memmem(called, strlen(called), filter->lv_dstnum[i], strlen(filter->lv_dstnum[i])))) &&
					   (filter->state.all_bothnum || (filter->lv_bothnum[i][0] && 
						(memmem(caller, strlen(caller), filter->lv_bothnum[i], strlen(filter->lv_bothnum[i])) ||
						 memmem(called, strlen(called), filter->lv_bothnum[i], strlen(filter->lv_bothnum[i])))))) {
						okNum = true;
					}
				}
			}
			bool okHeader = filter->state.all_hstr;
			if(!okHeader) {
				for(int i = 0; i < MAXLIVEFILTERS && !okHeader; i++) {
					if((filter->state.all_fromhstr || (filter->lv_fromhstr[i][0] &&
						memmem(fromhstr, strlen(fromhstr), filter->lv_fromhstr[i], strlen(filter->lv_fromhstr[i])))) &&
					   (filter->state.all_tohstr || (filter->lv_tohstr[i][0] &&
						memmem(tohstr, strlen(tohstr), filter->lv_tohstr[i], strlen(filter->lv_tohstr[i])))) &&
					   (filter->state.all_bothhstr || (filter->lv_bothhstr[i][0] &&
						(memmem(fromhstr, strlen(fromhstr), filter->lv_bothhstr[i], strlen(filter->lv_bothhstr[i])) ||
						 memmem(tohstr, strlen(tohstr), filter->lv_bothhstr[i], strlen(filter->lv_bothhstr[i])))))) {
						okHeader = true;
					}
				}
			}
			bool okVlan = filter->state.all_vlan;
			if(!okVlan) {
				for(int i = 0; i < MAXLIVEFILTERS && !okVlan; i++) {
					if(filter->state.all_vlan || 
					   (filter->lv_vlan_set[i] && packetS->pid.vlan == filter->lv_vlan[i])) {
						okVlan = true;
					}
				}
			}
			bool okSipType = filter->state.all_siptypes;
			if(!okSipType) {
				for(int i = 0; i < MAXLIVEFILTERS && !okSipType; i++) {
					if(filter->lv_siptypes[i] == sip_type) {
						okSipType = true;
					}
				}
			}
			if(okAddr && okPort && okNum && okSipType && okHeader && okVlan) {
				save = true;
			}
		}
		if(save) {
			save_packet_sql(call, packetS, usersnifferIT->first, 
					header, packet);
		}
	}
	
	__SYNC_UNLOCK(usersniffer_sync);
}

void save_live_packet(packet_s_process *packetS, pcap_pkthdr *header = NULL, u_char *packet = NULL) {
	if(global_livesniffer) {
		bool allocHeader = false;
		bool allocPacket = false;
		extern bool opt_pii_enable;
		if(opt_pii_enable && packetS->typeContentIsSip() && !header && !packet) {
			header = packetS->header_pt;
			packet = (u_char*)packetS->packet;
			u_char *sip_data = (u_char*)packetS->data_()+ packetS->sipDataOffset;
			unsigned sip_data_len = packetS->sipDataLen;
			bool ws_alloc = false;
			u_char *ws_data = NULL;
			if(check_websocket(sip_data, sip_data_len, packetS->pflags.get_tcp() ? cWebSocketHeader::_chdst_na : cWebSocketHeader::_chdst_ge_limit)) {
				cWebSocketHeader ws(sip_data, sip_data_len);
				if(sip_data_len > ws.getHeaderLength()) {
					ws_data = ws.decodeData(&ws_alloc, sip_data_len);
					if(ws_data) {
						sip_data = ws_data;
						sip_data_len = min((u_int64_t)(sip_data_len - ws.getHeaderLength()), ws.getDataLength());
					} else {
						sip_data = NULL;
					}
				}
			}
			if(sip_data) {
				string sip_content_masked = pii_sip_packet_masking((char*)sip_data, sip_data_len);
				if(!sip_content_masked.empty() &&
				   (sip_content_masked.length() != sip_data_len ||
				    memcmp(sip_content_masked.c_str(), sip_data, sip_data_len))) {
					u_char *packet_new = NULL;
					pcap_pkthdr *header_new = NULL;
					if(changePacketPayload(packet, header,
							       (u_char*)sip_content_masked.c_str(), sip_content_masked.length(),
							       &packet_new, &header_new,
							       packetS->dlt, packetS->header_ip_encaps_offset, packetS->header_ip_offset,
							       true)) {
						if(packet_new) {
							packet = packet_new;
							allocPacket = true;
						}
						if(header_new) {
							header = header_new;
							allocHeader = true;
						}
					}
				}
			}
			if(ws_alloc) {
				delete [] ws_data;
			}
		}
		if(packetS->is_message() && livesnifferfilterUseSipTypes.u_message) {
			save_live_packet(NULL, packetS, MESSAGE, header, packet);
		} else if(packetS->is_register() && livesnifferfilterUseSipTypes.u_register) {
			save_live_packet(NULL, packetS, REGISTER, header, packet);
		} else if(packetS->is_subscribe() && livesnifferfilterUseSipTypes.u_subscribe) {
			save_live_packet(NULL, packetS, SUBSCRIBE, header, packet);
		} else if(packetS->is_options() && livesnifferfilterUseSipTypes.u_options) {
			save_live_packet(NULL, packetS, OPTIONS, header, packet);
		} else if(packetS->is_notify() && livesnifferfilterUseSipTypes.u_notify) {
			save_live_packet(NULL, packetS, NOTIFY, header, packet);
		}
		if(allocPacket) {
			delete [] packet;
		}
		if(allocHeader) {
			delete header;
		}
	}
}

static int parse_packet__message(packet_s_process *packetS, bool strictCheckLength,
				 char **rsltMessage, char **rsltMessageInfo, string *rsltDestNumber, string *rsltSrcNumber, unsigned int *rsltContentLength,
				 unsigned int *rsltDcs, Call::eVoicemail *rsltVoicemail,
				 bool maskMessage = false);

/*
   save packet into file 
   type - 1 is SIP, 2 is RTP, 3 is RTCP

*/
void save_packet(Call *call, packet_s_process *packetS, int type, u_int8_t forceVirtualUdp, u_int32_t forceDatalen, const char *file, unsigned line) {
	if(sverb.dtls && ssl_sessionkey_enable() &&  packetS->isDtls()) {
		string log_str;
		log_str += string("save DTLS for call: ") + call->id.call_id;
		if(file) {
			log_str += string("; from ") + file + ":" + intToString(line);
		}
		ssl_sessionkey_log(log_str);
	}
	if(call->flags & FLAG_SKIPCDR) {
		return;
	}
	if(packetS->pid.flags & FLAG_AUDIOCODES) {
		forceVirtualUdp = true;
	}
	if(
	   #if not EXPERIMENTAL_SUPPRESS_KAMAILIO
	   packetS->kamailio_subst ||
	   #endif
	   packetS->header_ip_()->_get_protocol() == IPPROTO_ESP) {
		forceVirtualUdp = 2;
	}
	if(packetS->header_pt->caplen > 1000000) {
		static u_int64_t lastTimeSyslog = 0;
		u_int64_t actTime = getTimeMS();
		if(actTime - 1000 > lastTimeSyslog) {
			syslog(LOG_ERR, "too big packet caplen (%u) in call %s - skip save packet", packetS->header_pt->caplen, call->id.call_id.c_str());
			lastTimeSyslog = actTime;
		}
		return;
	}
	if(call->typeIs(MESSAGE) && (call->flags & FLAG_HIDEMESSAGE) && packetS->sip_method == MESSAGE) {
		parse_packet__message(packetS, false,
				      NULL, NULL, NULL, NULL, NULL,
				      NULL, NULL,
				      true);
	}
	pcap_pkthdr *header = packetS->header_pt;
	u_char *packet = (u_char*)packetS->packet;
	bool allocHeader = false;
	bool allocPacket = false;
	unsigned int limitCapLen = 65535;
	unsigned int packetLen = packetS->header_pt->caplen;
	if(type == _t_packet_sip && packetS->typeContentIsSip()) {
		packetLen = packetS->dataoffset_() + packetS->sipDataLen;
	}
	if(packetLen > limitCapLen) {
		packetLen = limitCapLen;
	}
	if(packetLen != packetS->header_pt->caplen) {
		header = new FILE_LINE(26001) pcap_pkthdr;
		memcpy(header, packetS->header_pt, sizeof(pcap_pkthdr));
		allocHeader = true;
		packet = new FILE_LINE(26002) u_char[max(packetLen, header->caplen)];
		memset(packet, 0, max(packetLen, header->caplen));
		allocPacket = true;
		if(packetLen != packetS->header_pt->caplen) {
			if(type == _t_packet_sip && packetS->typeContentIsSip()) {
				memcpy(packet, packetS->packet, packetS->dataoffset_());
				memcpy(packet + packetS->dataoffset_(), packetS->data_()+ packetS->sipDataOffset, packetS->sipDataLen);
				if(packetS->dataoffset_() + packetS->sipDataLen != packetLen) {
					unsigned long l;
					char *contLengthPos = NULL;
					for(int pass = 0; pass < 2 && !contLengthPos; ++pass) {
						contLengthPos = gettag_sip(packetS,
									   pass ? 
									    LF_LINE_SEPARATOR "l:" : 
									    LF_LINE_SEPARATOR "Content-Length:",
									   &l);
					}
					if(contLengthPos) {
						char *pointToModifyContLength = (char*)packet + packetS->dataoffset_() + (contLengthPos - (packetS->data_()+ packetS->sipDataOffset));
						char *pointToBeginContent = NULL;
						for(int pass_line_separator = 0; pass_line_separator < 2 && !pointToBeginContent; pass_line_separator++) {
							pointToBeginContent = (char*)memmem(packet + packetS->dataoffset_(), packetS->sipDataLen, 
											       SIP_DBLLINE_SEPARATOR(pass_line_separator == 1), 
											       SIP_DBLLINE_SEPARATOR_SIZE(pass_line_separator == 1));
							if(pointToBeginContent) {
								pointToBeginContent += SIP_DBLLINE_SEPARATOR_SIZE(pass_line_separator == 1);
							}
						}
						if(pointToBeginContent) {
							char origBuf[32];
							unsigned origLen = MIN(l, sizeof(origBuf) - 1);
							memcpy(origBuf, pointToModifyContLength, origLen);
							origBuf[origLen] = '\0';
							int contentLengthOrig = atoi(origBuf);
							int contentLengthNew = packetLen - (pointToBeginContent - (char*)packet);
							if(contentLengthNew > 0 && contentLengthOrig != contentLengthNew) {
								char contLengthStr[20];
								snprintf(contLengthStr, sizeof(contLengthStr), "%i", contentLengthNew);
								size_t newLen = strlen(contLengthStr);
								if(newLen <= l) {
									memcpy(pointToModifyContLength, contLengthStr, newLen);
									for(size_t i = newLen; i < l; i++) {
										pointToModifyContLength[i] = ' ';
									}
								}
							}
						}
					}
				}
			} else {
				memcpy(packet, packetS->packet, packetLen);
			}
			iphdr2 *header_ip = (iphdr2*)(packet + ((u_char*)packetS->header_ip_() - packetS->packet));
			unsigned header_ip_tot_len = packetLen - ((char*)packetS->header_ip_() - (char*)packetS->packet);
			if(header_ip_tot_len != header_ip->get_tot_len()) {
				header_ip->set_tot_len(header_ip_tot_len);
			}
			unsigned int diffLen = packetS->header_pt->caplen - packetLen;
			header->caplen -= diffLen;
			header->len -= diffLen;
		} else {
			memcpy(packet, packetS->packet, header->caplen);
		}
	}
	
	extern bool opt_pii_enable;
	if(opt_pii_enable && type == _t_packet_sip && packetS->typeContentIsSip()) {
		u_char *sip_data = (u_char*)packetS->data_()+ packetS->sipDataOffset;
		unsigned sip_data_len = packetS->sipDataLen;
		bool ws_alloc = false;
		u_char *ws_data = NULL;
		if(check_websocket(sip_data, sip_data_len, packetS->pflags.get_tcp() ? cWebSocketHeader::_chdst_na : cWebSocketHeader::_chdst_ge_limit)) {
			cWebSocketHeader ws(sip_data, sip_data_len);
			if(sip_data_len > ws.getHeaderLength()) {
				ws_data = ws.decodeData(&ws_alloc, sip_data_len);
				if(ws_data) {
					sip_data = ws_data;
					sip_data_len = min((u_int64_t)(sip_data_len - ws.getHeaderLength()), ws.getDataLength());
				} else {
					sip_data = NULL;
				}
			}
		}
		if(sip_data) {
			string sip_content_masked = pii_sip_packet_masking((char*)sip_data, sip_data_len);
			if(!sip_content_masked.empty() &&
			   (sip_content_masked.length() != sip_data_len ||
			    memcmp(sip_content_masked.c_str(), sip_data, sip_data_len))) {
				u_char *packet_new = NULL;
				pcap_pkthdr *header_new = NULL;
				if(changePacketPayload(packet, header,
						       (u_char*)sip_content_masked.c_str(), sip_content_masked.length(),
						       &packet_new, &header_new,
						       packetS->dlt, packetS->header_ip_encaps_offset, packetS->header_ip_offset,
						       true)) {
					if(packet_new) {
						if(allocPacket) delete [] packet;
						packet = packet_new;
						allocPacket = true;
					}
					if(header_new) {
						if(allocHeader) delete header;
						header = header_new;
						allocHeader = true;
					}
				}
			}
		}
		if(ws_alloc) {
			delete [] ws_data;
		}
	}
 
	// check if it should be stored to mysql 
	if(type == _t_packet_sip && global_livesniffer) {
		if(call->typeIs(INVITE) && livesnifferfilterUseSipTypes.u_invite) {
			save_live_packet(call, packetS, INVITE, header, packet);
		} else {
			save_live_packet(packetS, header, packet);
		}
	}

	if(!sverb.disable_save_packet) {
		int pcap_dump_error = 0;
		bool save_ok = false;
		if(enable_pcap_split) {
			switch(type) {
			case _t_packet_sip:
			case _t_packet_skinny:
			case _t_packet_mgcp:
			case _t_packet_diameter:
				if(!call->getPcapSip()->isOpen() && enable_save_sip(call)) {
					string pathfilename = call->get_pathfilename(tsf_sip);
					if(call->getPcapSip()->open(tsf_sip, pathfilename.c_str(), call->useHandle, call->useDlt)) {
						if(verbosity > 3) {
							syslog(LOG_NOTICE,"pcap_filename: [%s]\n", pathfilename.c_str());
						}
					}
				}
				if(call->getPcapSip()->isOpen() && enable_save_sip(call)) {
					if(type == _t_packet_sip) {
						save_ok = call->getPcapSip()->dump(header, packet, packetS->dlt, false,
										   (u_char*)packetS->data_()+ packetS->sipDataOffset, packetS->sipDataLen, 0,
										   packetS->saddr_(), packetS->daddr_(), packetS->source_(), packetS->dest_(), packetS->pflags.get_tcp(), forceVirtualUdp,
										   forceVirtualUdp == 2 ? packetS->getTimeval_pt() : NULL, &pcap_dump_error);
					} else {
						save_ok = call->getPcapSip()->dump(header, packet, packetS->dlt, false,
										   (u_char*)packetS->data_(), packetS->datalen_(), 0,
										   packetS->saddr_(), packetS->daddr_(), packetS->source_(), packetS->dest_(), packetS->pflags.get_tcp(), forceVirtualUdp,
										   NULL, &pcap_dump_error);
					}
				}
				break;
			case _t_packet_rtp:
			case _t_packet_rtp_payload:
			case _t_packet_dtls:
			case _t_packet_mrcp:
			case _t_packet_bfcp:
			case _t_packet_rtcp:
				if(call->getPcapRtp()->isOpen()){
					save_ok = call->getPcapRtp()->dump(header, packet, packetS->dlt, false,
									   (u_char*)packetS->data_(), packetS->datalen_(), forceDatalen,
									   packetS->saddr_(), packetS->daddr_(), packetS->source_(), packetS->dest_(), packetS->pflags.get_tcp(), forceVirtualUdp,
									   NULL, &pcap_dump_error);
				} else if(type == _t_packet_rtcp ? enable_save_rtcp(call) : enable_save_rtp_packet(call, type)) {
					string pathfilename = call->get_pathfilename(tsf_rtp);
					if(call->getPcapRtp()->open(tsf_rtp, pathfilename.c_str(), call->useHandle, 
					   #if EXPERIMENTAL_SEPARATE_PROCESSSING
					   separate_processing() == cSeparateProcessing::_rtp ? packetS->dlt : call->useDlt
					   #else
					   call->useDlt
					   #endif
					   )) {
						save_ok = call->getPcapRtp()->dump(header, packet, packetS->dlt, false,
										   (u_char*)packetS->data_(), packetS->datalen_(), forceDatalen,
										   packetS->saddr_(), packetS->daddr_(), packetS->source_(), packetS->dest_(), packetS->pflags.get_tcp(), forceVirtualUdp,
										   NULL, &pcap_dump_error);
						if(verbosity > 3) { 
							syslog(LOG_NOTICE,"pcap_filename: [%s]\n", pathfilename.c_str());
						}
					}
				}
				break;
			}
		} else {
			if(!call->getPcap()->isOpen() && enable_save_sip(call) && type == _t_packet_sip) {
				string pathfilename = call->get_pathfilename(tsf_sip);
				if(call->getPcap()->open(tsf_sip, pathfilename.c_str(), call->useHandle, call->useDlt)) {
					if(verbosity > 3) {
						syslog(LOG_NOTICE,"pcap_filename: [%s]\n", pathfilename.c_str());
					}
				}
			}
			if(call->getPcap()->isOpen()){
				if(type == _t_packet_sip) {
					if(enable_save_sip(call)) {
						save_ok = call->getPcap()->dump(header, packet, packetS->dlt, false,
										(u_char*)packetS->data_()+ packetS->sipDataOffset, packetS->sipDataLen, 0,
										packetS->saddr_(), packetS->daddr_(), packetS->source_(), packetS->dest_(), packetS->pflags.get_tcp(), forceVirtualUdp,
										forceVirtualUdp == 2 ? packetS->getTimeval_pt() : NULL, &pcap_dump_error);
					}
				} else {
					save_ok = call->getPcap()->dump(header, packet, packetS->dlt, false,
									(u_char*)packetS->data_(), packetS->datalen_(), 0,
									packetS->saddr_(), packetS->daddr_(), packetS->source_(), packetS->dest_(), packetS->pflags.get_tcp(), forceVirtualUdp,
									NULL, &pcap_dump_error);
				}
			}
		}
		if(save_ok) {
			switch(type) {
			case _t_packet_sip:
			case _t_packet_skinny:
			case _t_packet_mgcp:
			case _t_packet_diameter:
				call->save_flags.sip_pcap = true;
				break;
			case _t_packet_rtp:
			case _t_packet_dtls:
			case _t_packet_mrcp:
			case _t_packet_bfcp:
				call->save_flags.rtp_pcap = true;
				break;
			case _t_packet_rtp_payload:
				call->save_flags.rtp_pcap = true;
				call->save_flags.rtp_payload_pcap = true;
				break;
			case _t_packet_rtcp:
				call->save_flags.rtcp_pcap = true;
				break;
			}
		}
		if(pcap_dump_error) {
			call->set_pcap_dump_error(pcap_dump_error);
		}
	}
	
	if(allocPacket) {
		delete [] packet;
	}
	if(allocHeader) {
		delete header;
	}
}

void save_packet(Call *call, packet_s *packetS, int type, u_int8_t forceVirtualUdp, u_int32_t forceDatalen, const char *file, unsigned line) {
	if(type != _t_packet_sip) {
		save_packet(call, (packet_s_process*)packetS, type, forceVirtualUdp, forceDatalen, file, line);
	}
}

ParsePacket _parse_packet_global_process_packet;

int check_sip(char *data, unsigned long len, ParsePacket::ppContentsX *parseContents, bool isTcp) {
	u_char *ws_data = NULL;
	bool allocData = false;
	if(check_websocket(data, len, isTcp ? cWebSocketHeader::_chdst_na : cWebSocketHeader::_chdst_ge_limit)) {
		cWebSocketHeader ws((u_char*)data, len);
		if(len > ws.getHeaderLength()) {
			ws_data = ws.decodeData(&allocData, len);
			if(!ws_data) {
				return(0);
			}
			data = (char*)ws_data;
			len = min((u_int64_t)(len - ws.getHeaderLength()),
				  ws.getDataLength());
		} else {
			return(0);
		}
	}
	int rslt = 0;
	while(isTcp && len >= 13) {
		if(data[0] == CR_CHAR && data[1] == LF_CHAR) {
			data += 2;
			len -= 2;
		} else if(data[0] == LF_CHAR) {
			data += 1;
			len -= 1;
		} else {
			break;
		}
	}
	if(len >= 11) {
		if(parseContents && parseContents->getParseData() == data) {
			rslt = parseContents->isSip();
		} else {
			rslt = parse_sip_method(data, len, true, NULL) > 0;
		}
	}
	if(allocData) {
		delete [] ws_data;
	}
	return(rslt);
}

inline char * _gettag(const void *ptr, unsigned long len,
		      const char *tag, unsigned long *gettaglen) {
	if(!ptr || !len) {
		*gettaglen = 0;
		return(NULL);
	}
	char endChar = ((char*)ptr)[len - 1];
	((char*)ptr)[len - 1] = 0;
	char *tagPtr = strcasestr((char*)ptr, tag);
	((char*)ptr)[len - 1] = endChar;
	if(tagPtr) {
		unsigned contentIndex = (tagPtr - (char*)ptr) + strlen(tag);
		while(contentIndex < len - 1 && ((char*)ptr)[contentIndex] == ' ') {
			++contentIndex;
		}
		if(contentIndex < len) {
			unsigned contentIndexEnd = len - 1;
			char *ptrEndLine;
			if((ptrEndLine = (char*)memmem((char*)ptr + contentIndex, len - contentIndex, CR_STR, 1)) == NULL) {
				ptrEndLine = (char*)memmem((char*)ptr + contentIndex, len - contentIndex, LF_STR, 1);
			}
			if(ptrEndLine) {
				contentIndexEnd = ptrEndLine - (char*)ptr - 1;
			}
			while(contentIndexEnd > contentIndex && ((char*)ptr)[contentIndexEnd] == ' ') {
				--contentIndexEnd;
			}
			if(contentIndexEnd >= contentIndex) {
				*gettaglen = contentIndexEnd - contentIndex + 1;
				return((char*)ptr + contentIndex);
			}
		}
	}
	*gettaglen = 0;
	return(NULL);
}

char * gettag_ext(const void *ptr, unsigned long len, ParsePacket::ppContentsX *parseContents,
		  const char *tag, unsigned long *gettaglen, unsigned long *limitLen) {
	return(gettag(ptr, len, parseContents,
		      tag, gettaglen, limitLen));
}

/* get SIP tag from memory pointed to *ptr length of len */
inline char * gettag(const void *ptr, unsigned long len, ParsePacket::ppContentsX *parseContents,
		     const char *tag, unsigned long *gettaglen, unsigned long *limitLen) {
 
	if(parseContents && parseContents->getParseData() == ptr) {
		u_int32_t l_pp;
		const char *rc_pp = parseContents->getContentData(tag, &l_pp);
		/*
		if((!rc_pp || l_pp <= 0) && tag[0] != '\n') {
			char _tag[1024];
			_tag[0] = '\n';
			strcpy(_tag + 1, tag);
			rc_pp = parseContents->getContentData(_tag, &l_pp);
		}
		*/
		if(rc_pp && l_pp > 0) {
			*gettaglen = l_pp;
			return((char*)rc_pp);
		} else {
			*gettaglen = 0;
			return(NULL);
		}
	}
	unsigned long register r, l, tl;
	char *rc = NULL;
	char *tmp;
	char tmp2;
	tmp = (char*)ptr;
	bool positionOK = true;
	unsigned long _limitLen = 0;

	if(len <= 0) {
		*gettaglen = 0;
		return NULL;
	}

	// put '\0' at the end of the packet so it can be used with string functions. then restore the character
	tmp2 = tmp[len - 1];
	tmp[len - 1] = '\0';

	tl = strlen(tag);
	//r = (unsigned long)memmem(ptr, len, tag, tl); memmem cannot be used because SIP headers are case insensitive
	r = (unsigned long)strcasestr(tmp, tag);
	if(r == 0){
		// tag did not match
		l = 0;
	} else {
		//check if position ok
		if(limitLen && *limitLen > 0) {
			_limitLen = *limitLen;
		} else {
			for(int pass = 0; pass < 2; ++pass) {
				char *contentLengthPos = strcasestr(tmp, 
								    pass ? 
								     LF_LINE_SEPARATOR "l:" : 
								     LF_LINE_SEPARATOR "Content-Length:");
				if(contentLengthPos) {
					contentLengthPos += (pass ? 2 : 15) + 1;
					while(*contentLengthPos == ' ') {
						++contentLengthPos;
					}
					int contentLength = atol(contentLengthPos);
					if(contentLength >= 0 && (unsigned)contentLength < len) {
						char *endHeaderSepPos = NULL;
						for(int pass_line_separator = 0; pass_line_separator < 2 && !endHeaderSepPos; pass_line_separator++) {
							endHeaderSepPos = (char*)memmem(tmp, len,
											SIP_DBLLINE_SEPARATOR(pass_line_separator == 1), 
											SIP_DBLLINE_SEPARATOR_SIZE(pass_line_separator == 1));
							if(endHeaderSepPos) {
								_limitLen = (endHeaderSepPos - tmp) + SIP_DBLLINE_SEPARATOR_SIZE(pass_line_separator == 1) + contentLength;
								if(limitLen) {
									*limitLen = _limitLen;
								}
								break;
							}
						}
					}
					break;
				}
			}
		}
		if(_limitLen &&
		   (unsigned long)(_limitLen + tmp) < r) {
			positionOK = false;
		}
		if(positionOK || verbosity > 0) {
			//tag matches move r pointer behind the tag name
			r += tl;
			tmp[len - 1] = tmp2;
			l = (unsigned long)memmem((void *)r, len - (r - (unsigned long)ptr), CR_STR, 1);
			if (l > 0){
				// remove trailing CR LF and set l to length of the tag
				l -= r;
			} else {
				// trailing CR not found try to find \n
				l = (unsigned long)memmem((void *)r, len - (r - (unsigned long)ptr), LF_STR, 1);
				if (l > 0){
					// remove trailing LF and set l to length of the tag
					l -= r;
				} else {
					// trailing not found
					l = 0;
				}
			}
		} else {
			l = 0;
		}
	}
	tmp[len - 1] = tmp2;
	// left trim spacees
	if(l > 0) {
		rc = (char*)r;
		if (rc) {
			while (((char *)ptr + len) > rc && rc[0] == ' '){
				rc++;
				l--;
			}
		}
	}
	if(!positionOK) {
		if(verbosity > 2 && l > 0) {
			char tagc[101];
			strncpy(tagc, rc, min(l, 100ul));
			tagc[min(l, 100ul)] = 0;
			syslog(LOG_NOTICE, "bad tag position - tag: %s, content: %s\n", tag, tagc);
		}
		*gettaglen = 0;
		rc = NULL;
	} else {
		*gettaglen = l;
	}
	
	/* test results from parse packet
	if(&& rc && l) {
		if(_parse_packet_global.getParseData() == ptr) {
			//cout << "." << flush;
			string content = string(rc_pp, l_pp);
			string content2 = string(rc, l);
			while(content2.length() && content2[content2.length() - 1] == ' ') {
				content2.resize(content2.length() - 1);
			}
			if(content != content2) {
				cout << "GETTAG ERR " << tag << " :: " << content << " // " << string(rc, l) << endl;
				//cout << (char*)ptr << endl << endl << endl << endl;
			}
		} else {
			cout << "GETTAG --- " << tag << " :: " << string(rc, l) << endl;
		}
	}
	*/
	
	return rc;
}

char * gettag_sip_ext(packet_s_process *packetS,
		      const char *tag, unsigned long *gettaglen) {
	return(gettag_sip(packetS, tag, gettaglen));
}

inline char * gettag_sip(packet_s_process *packetS,
			 const char *tag, unsigned long *gettaglen) {
	return(gettag(packetS->data_()+ packetS->sipDataOffset, packetS->sipDataLen, &packetS->parseContents,
		      tag, gettaglen));
}

char * gettag_sip_ext(packet_s_process *packetS,
		      const char *tag, const char *tag2, unsigned long *gettaglen) {
	return(gettag_sip(packetS, tag, tag2, gettaglen));
}

inline char * gettag_sip(packet_s_process *packetS,
			 const char *tag, const char *tag2, unsigned long *gettaglen) {
	char *rslt = gettag_sip(packetS, tag, gettaglen);
	if(!rslt && tag2) {
		rslt = gettag_sip(packetS, tag2, gettaglen);
	}
	return(rslt);
}

inline char * gettag_sip_from(packet_s_process *packetS, const char *from,
			      const char *tag, unsigned long *gettaglen) {
	return(gettag(from ? 
		       from : 
		       packetS->data_()+ packetS->sipDataOffset, 
		      from ?
		       packetS->sipDataLen - (from - (packetS->data_()+ packetS->sipDataOffset)) :
		       packetS->sipDataLen, 
		      &packetS->parseContents,
		      tag, gettaglen));
}

inline char * gettag_sip_from(packet_s_process *packetS, const char *from,
			      const char *tag, const char *tag2, unsigned long *gettaglen) {
	char *rslt = gettag_sip_from(packetS, from, tag, gettaglen);
	if(!rslt && tag2) {
		rslt = gettag_sip_from(packetS, from, tag2, gettaglen);
	}
	return(rslt);
}

inline char * gettag_sip_ua(packet_s_process *packetS, unsigned long *gettaglen) {
	return(gettag_sip(packetS, "\nUser-Agent:", "\nServer:", gettaglen));
}

enum peername_rslt_type {
	_prefer_domain = 1,
	_prefer_number = 2
};

enum peername_sip_tags_type {
	_peername = 1,
	_peercname = 2,
	_domain = 3,
	_tag = 4,
	_param = 5,
	_exists_param = 6,
	_sip = 7
};

static struct {
	const char *prefix;
	unsigned length;
	unsigned skip;
	int type;
} peername_sip_tags[] = {
	{ "sip:", 4, 4, _prefer_domain },
	{ "sips:", 5, 5, _prefer_domain },
	{ "urn:", 4, 0, _prefer_number },
	{ "tel:", 4, 4, _prefer_number }
};

inline const char* get_peername_begin_sip_tag(const char *peername_tag, unsigned int peername_tag_len, int *peer_sip_tags_index) {
	*peer_sip_tags_index = -1;
	for(unsigned i = 0; i < sizeof(peername_sip_tags) / sizeof(peername_sip_tags[0]); i++) {
		unsigned int offset = 0;
		do {
			const char *p;
			if((p = (const char*)memmem(peername_tag + offset, peername_tag_len - offset, peername_sip_tags[i].prefix, peername_sip_tags[i].length))) {
				if(p == peername_tag || *(p-1) == '<') {
					*peer_sip_tags_index = i;
					return(p);
				} else {
					offset = p - peername_tag + 1;
				}
			} else {
				break;
			}
		} while(true);
	}
	return(NULL);
}

inline bool _parse_peername(const char *peername_tag, unsigned int peername_tag_len,
			   int parse_type, const char *parse_type_param,
			   const char **rslt_str, unsigned int *rslt_str_length, 
			   eParsePeernameTagType /*tagType*/, eParsePeernameDestType destType) {
	int peer_sip_tags_index;
	const char *sip_tag = get_peername_begin_sip_tag(peername_tag, peername_tag_len, &peer_sip_tags_index);
	if(!sip_tag) {
		if(rslt_str) {
			*rslt_str = NULL;
			*rslt_str_length = 0;
		}
		return(false);
	}
	const char *begin = NULL;
	const char *end = NULL;
	bool ok = false;
	bool ok_exists = false;
	if(parse_type == _peername) {
		bool ok_if_exists_domain = false;
		begin = sip_tag + peername_sip_tags[peer_sip_tags_index].skip;
		for(end = begin; end < peername_tag + peername_tag_len; end++) {
			extern bool opt_callernum_numberonly;
			if(*end == '@') {
				--end;
				ok = true;
				break;
			} else if(*end == ';') {
				if(opt_enable_semicolon_in_number &&
				   end < peername_tag + peername_tag_len - 1 &&
				   (opt_enable_semicolon_in_number == 2 || isdigit(*(end+1)))) {
					bool exists_other_separator = false;
					const char *p = end + 1;
					while(p < peername_tag + peername_tag_len) {
						if(*p == '@' || *p == '>') {
							exists_other_separator = true;
							break;
						} else if(*p == '>') {
							break;
						}
						++p;
					}
					if(exists_other_separator) {
						continue;
					}
				}
				if(destType == ppndt_caller && opt_callernum_numberonly) {
					--end;
					ok = true;
					break;
				} else if(peername_sip_tags[peer_sip_tags_index].type & _prefer_number) {
					--end;
					ok = true;
					break;
				} else if(peername_sip_tags[peer_sip_tags_index].type & _prefer_domain) {
					--end;
					ok_if_exists_domain = true;
					break;
				}
			} else if(*end == '>') {
				if(peername_sip_tags[peer_sip_tags_index].type & _prefer_number) {
					--end;
					ok = true;
					break;
				} else if(peername_sip_tags[peer_sip_tags_index].type & _prefer_domain) {
					break;
				}
			}
		}
		if(!ok) {
			if(begin < end && end == peername_tag + peername_tag_len && peername_sip_tags[peer_sip_tags_index].type & _prefer_number) {
				--end;
				ok = true;
			} else if(ok_if_exists_domain) {
				for(const char *p = end + 1; p < peername_tag + peername_tag_len; p++) {
					if(*p == '@') {
						if(p < peername_tag + peername_tag_len - 1 && isalnum(*(p+1))) {
							ok = true;
						}
						break;
					} else if(*p == '>' || *p == ':' || *p == ' ') {
						break;
					}
				}
			}
		}
	} else if(parse_type == _peercname) {
		begin = peername_tag;
		end = sip_tag - 1;
		while(end > begin &&
		      (*end == '<' || *end == ' ')) {
			--end;
		}
		if(begin < end && *begin == '"' && *end == '"') {
			++begin;
			--end;
		}
		ok = begin < end;
	} else if(parse_type == _domain) {
		begin = sip_tag + peername_sip_tags[peer_sip_tags_index].skip;
		while(begin < peername_tag + peername_tag_len) {
			if(*begin == '@') {
				++begin;
				ok = true;
				break;
			} else if(*begin == '>') {
				if(peername_sip_tags[peer_sip_tags_index].type & _prefer_domain) {
					begin = sip_tag + peername_sip_tags[peer_sip_tags_index].skip;
					ok = true;
					break;
				} else if(peername_sip_tags[peer_sip_tags_index].type & _prefer_number) {
					break;
				}
			}
			++begin;
		}
		if(begin == (peername_tag + peername_tag_len) && (peername_sip_tags[peer_sip_tags_index].type & _prefer_domain)) {
			begin = sip_tag + peername_sip_tags[peer_sip_tags_index].skip;
			ok = true;
		}
		if(ok) {
			ok = false;
			for(end = begin; end < peername_tag + peername_tag_len; end++) {
				if(*end == '>' || *end == ';' || (*begin != '[' && *end == ':') || (*begin == '[' && *(end - 1) == ']' && *end == ':') || *end == ' ') {
					--end;
					ok = true;
					break;
				}
			}
			if(!ok && begin < end) {
				--end;
				ok = true;
			}
		}
	} else if(parse_type == _tag) {
		begin = sip_tag + peername_sip_tags[peer_sip_tags_index].skip;
		while(begin < peername_tag + peername_tag_len - 4) {
			if(*begin == ';' && strncasestr(begin + 1, "tag=", 4)) {
				begin += 5;
				ok = true;
				break;
			}
			++begin;
		}
		if(ok) {
			ok = false;
			for(end = begin; end < peername_tag + peername_tag_len; end++) {
				if(*end == ';' || *end == ':') {
					--end;
					ok = true;
					break;
				}
			}
			if(!ok && begin < end) {
				--end;
				ok = true;
			}
		}
	} else if(parse_type == _param || parse_type == _exists_param) {
		begin = sip_tag + peername_sip_tags[peer_sip_tags_index].skip;
		int parse_type_param_length = strlen(parse_type_param);
		while(begin < peername_tag + peername_tag_len - parse_type_param_length) {
			if(*begin == ';' && 
			   strncasestr(begin + 1, parse_type_param, parse_type_param_length)) {
				if(begin + parse_type_param_length + 1 < peername_tag + peername_tag_len) {
					begin += parse_type_param_length + 1;
					if(*begin == '=') {
						++begin;
						ok = true;
						ok_exists = true;
					} else if(parse_type == _exists_param &&
						  (*begin == ';' || *begin == ':')) {
						ok_exists = true;
					}
				} else if(parse_type == _exists_param) {
					begin += parse_type_param_length + 1;
					ok_exists = true;
				}
				break;
			}
			++begin;
		}
		if(ok) {
			ok = false;
			for(end = begin; end < peername_tag + peername_tag_len; end++) {
				if(*end == ';' || *end == ':') {
					--end;
					ok = true;
					break;
				}
			}
			if(!ok && begin < end) {
				--end;
				ok = true;
			}
		}
	} else if(parse_type == _sip) {
		begin = sip_tag;
		for(end = begin; end < peername_tag + peername_tag_len; end++) {
			if(*end == ';') {
				if(opt_enable_semicolon_in_number &&
				   end < peername_tag + peername_tag_len - 1 &&
				   (opt_enable_semicolon_in_number == 2 || isdigit(*(end+1)))) {
					bool exists_other_separator = false;
					const char *p = end + 1;
					while(p < peername_tag + peername_tag_len) {
						if(*p == '@' || *p == '>') {
							exists_other_separator = true;
							break;
						} else if(*p == '>') {
							break;
						}
						++p;
					}
					if(exists_other_separator) {
						continue;
					}
				}
				--end;
				ok = true;
				break;
			} else if(*end == '>' || *end == '"' || *end == ' ') {
				--end;
				ok = true;
				break;
			}
		}
		if(!ok && begin < end) {
			--end;
			ok = true;
		}
	}
	if(ok) {
		if(end >= begin && end - begin + 1 <= peername_tag_len) {
			if(rslt_str) {
				*rslt_str = begin;
				*rslt_str_length = end - begin + 1;
				/*
				memcpy(rslt, begin, MIN(end - begin + 1, rslt_max_len));
				rslt[MIN(end - begin + 1, rslt_max_len - 1)] = '\0';
				*/
			}
			return(true);
		}
	}
	if(rslt_str) {
		*rslt_str = NULL;
		*rslt_str_length = 0;
	}
	return(parse_type == _exists_param ? ok_exists : false);
}

inline bool parse_peername(const char *peername_tag, unsigned int peername_tag_len,
			   int parse_type, const char *parse_type_param,
			   char *rslt_str, unsigned int rslt_str_max_length, 
			   eParsePeernameTagType tagType, eParsePeernameDestType destType) {
	const char *_rslt_str;
	unsigned _rslt_str_length = 0;
	bool _rslt = _parse_peername(peername_tag, peername_tag_len,
				     parse_type, parse_type_param,
				     rslt_str ? &_rslt_str : NULL, &_rslt_str_length, 
				     tagType, destType);
	if(_rslt && _rslt_str && rslt_str) {
		unsigned rslt_str_length = MIN(_rslt_str_length, rslt_str_max_length - 1);
		memcpy(rslt_str, _rslt_str, rslt_str_length);
		rslt_str[rslt_str_length] = '\0';
	}
	return(_rslt);
}

inline bool parse_peername(const char *peername_tag, unsigned int peername_tag_len,
			   int parse_type, const char *parse_type_param,
			   string *rslt_str, 
			   eParsePeernameTagType tagType, eParsePeernameDestType destType) {
	const char *_rslt_str = NULL;
	unsigned _rslt_str_length = 0;
	bool _rslt = _parse_peername(peername_tag, peername_tag_len,
				     parse_type, parse_type_param,
				     rslt_str ? &_rslt_str : NULL, &_rslt_str_length, 
				     tagType, destType);
	if(_rslt && _rslt_str && rslt_str) {
		rslt_str->assign(_rslt_str, _rslt_str_length);
	}
	return(_rslt);
}

inline int get_sip_peername(packet_s_process *packetS, const char *tag, const char *tag2, 
			    char *peername, unsigned int peername_len, 
			    eParsePeernameTagType tagType, eParsePeernameDestType destType) {
	unsigned long peername_tag_len;
	char *peername_tag = gettag_sip(packetS, tag, tag2, &peername_tag_len);
	if(!peername_tag_len) {
		*peername = 0;
		return(1);
	}
	return(parse_peername(peername_tag, peername_tag_len,
			      _peername, NULL,
			      peername, peername_len, 
			      tagType, destType) ? 0 : 1);
} 

inline int get_sip_peername(packet_s_process *packetS, const char *tag, const char *tag2, 
			    string *peername, 
			    eParsePeernameTagType tagType, eParsePeernameDestType destType) {
	unsigned long peername_tag_len;
	char *peername_tag = gettag_sip(packetS, tag, tag2, &peername_tag_len);
	if(!peername_tag_len) {
		peername->clear();
		return(1);
	}
	return(parse_peername(peername_tag, peername_tag_len,
			      _peername, NULL,
			      peername,
			      tagType, destType) ? 0 : 1);
}

inline int get_sip_peercnam(packet_s_process *packetS, const char *tag, const char *tag2, 
			    char *peercnam, unsigned int peercnam_len,
			    eParsePeernameTagType tagType, eParsePeernameDestType destType) {
	unsigned long peercnam_tag_len;
	char *peername_tag = gettag_sip(packetS, tag, tag2, &peercnam_tag_len);
	if(!peercnam_tag_len) {
		*peercnam = 0;
		return(1);
	}
	return(parse_peername(peername_tag, peercnam_tag_len,
			      _peercname, NULL,
			      peercnam, peercnam_len,
			      tagType, destType) ? 0 : 1);
}

inline int get_sip_peercnam(packet_s_process *packetS, const char *tag, const char *tag2, 
			    string *peercnam,
			    eParsePeernameTagType tagType, eParsePeernameDestType destType) {
 
	unsigned long peercnam_tag_len;
	char *peercnam_tag = gettag_sip(packetS, tag, tag2, &peercnam_tag_len);
	if(!peercnam_tag_len) {
		peercnam->clear();
		return(1);
	}
	return(parse_peername(peercnam_tag, peercnam_tag_len,
			      _peercname, NULL,
			      peercnam,
			      tagType, destType) ? 0 : 1);
}

inline int get_sip_domain(packet_s_process *packetS, const char *tag, const char *tag2,
			  char *domain, unsigned int domain_len,
			  eParsePeernameTagType tagType, eParsePeernameDestType destType) {
	unsigned long domain_tag_len;
	char *domain_tag = gettag_sip(packetS, tag, tag2, &domain_tag_len);
	if(!domain_tag_len) {
		*domain = 0;
		return(1);
	}
	return(parse_peername(domain_tag, domain_tag_len,
			      _domain, NULL,
			      domain, domain_len,
			      tagType, destType) ? 0 : 1);
}

inline int get_sip_domain(packet_s_process *packetS, const char *tag, const char *tag2,
			  string *domain,
			  eParsePeernameTagType tagType, eParsePeernameDestType destType) {
	unsigned long domain_tag_len;
	char *domain_tag = gettag_sip(packetS, tag, tag2, &domain_tag_len);
	if(!domain_tag_len) {
		domain->clear();
		return(1);
	}
	return(parse_peername(domain_tag, domain_tag_len,
			      _domain, NULL,
			      domain,
			      tagType, destType) ? 0 : 1);
}

inline int get_sip_peertag(packet_s_process *packetS, const char *tag, const char *tag2,
			   char *peertag_content, unsigned int peertag_content_len,
			   eParsePeernameTagType tagType, eParsePeernameDestType destType) {
	unsigned long peertag_tag_len;
	char *peertag_tag = gettag_sip(packetS, tag, tag2, &peertag_tag_len);
	if(!peertag_tag_len) {
		*peertag_content = 0;
		return(1);
	}
	return(parse_peername(peertag_tag, peertag_tag_len,
			      _tag, NULL,
			      peertag_content, peertag_content_len,
			      tagType, destType) ? 0 : 1);
}

inline int get_sip_peertag(packet_s_process *packetS, const char *tag, const char *tag2,
			   string *peertag_content,
			   eParsePeernameTagType tagType, eParsePeernameDestType destType) {
	unsigned long peertag_tag_len;
	char *peertag_tag = gettag_sip(packetS, tag, tag2, &peertag_tag_len);
	if(!peertag_tag_len) {
		peertag_content->clear();
		return(1);
	}
	return(parse_peername(peertag_tag, peertag_tag_len,
			      _tag, NULL,
			      peertag_content,
			      tagType, destType) ? 0 : 1);
}

inline int get_sip_sip(packet_s_process *packetS, const char *tag, const char *tag2,
		       char *sip_content, unsigned int sip_content_len,
		       eParsePeernameTagType tagType, eParsePeernameDestType destType) {
	unsigned long peertag_tag_len;
	char *peertag_tag = gettag_sip(packetS, tag, tag2, &peertag_tag_len);
	if(!peertag_tag_len) {
		*sip_content = 0;
		return(1);
	}
	return(parse_peername(peertag_tag, peertag_tag_len,
			      _sip, NULL,
			      sip_content, sip_content_len,
			      tagType, destType) ? 0 : 1);
}

inline int get_sip_sip(packet_s_process *packetS, const char *tag, const char *tag2,
		       string *sip_content,
		       eParsePeernameTagType tagType, eParsePeernameDestType destType) {
	unsigned long peertag_tag_len;
	char *peertag_tag = gettag_sip(packetS, tag, tag2, &peertag_tag_len);
	if(!peertag_tag_len) {
		sip_content->clear();
		return(1);
	}
	return(parse_peername(peertag_tag, peertag_tag_len,
			      _sip, NULL,
			      sip_content,
			      tagType, destType) ? 0 : 1);
}

inline bool exists_sip_param(packet_s_process *packetS, const char *tag, const char *tag2, const char *param) {
	unsigned long content_len;
	char *content = gettag_sip(packetS, tag, tag2, &content_len);
	if(!content_len) {
		return(false);
	}
	return(parse_peername(content, content_len,
			      _exists_param, param,
			      NULL, 0,
			      ppntt_undefined, ppndt_undefined));
}

void testPN() {
	const char *e[] = {
		"<sip:706912@sip.odorik.cz>;tag=1645803335",
		"\"A. G. Bell\" <sip:agb@bell-telephone.com> ;tag=a48s",
		"Anonymous <sip:c8oqz84zk7z@privacy.org>;tag=hyh8",
		"sip:+12125551212@server.phone2net.com;tag=887s",
		"\"Call Manager\" <sip:10.45.55.17>;tag=486739~121a78c0-1834-4f45-9aef-960da02c9618-29204586",
		"sip:*@10.99.1.6:5060",
		"sip:1234@Abc",
		"<urn:service:sos>",
		"sip:ravsgc01.ims.opt.nc",
		"<sip:ravsgc01.ims.opt.nc>",
		"<tel:011444444;phone-context=ims.mnc010.mcc283.3gppnetwork.org>",
		"<tel:+33970660010>;tag=SDoduqd01-d87d01d6-0000-0bff-0000-0000",
		"tel:+971543274144;tag=p65545t1614290087m188413c29442s3_859345611-1187759289",
		"ů§jk§ůjsip:kljahfkjlahld",
		"klhkjlh",
		"\"sip:+971506416935@ims.mnc002.mcc424.3gppnetwork.org\" <sip:+971506416935@ims.mnc002.mcc424.3gppnetwork.org;user=phone>",
		"sip:+491987117;npdi;rn=+49D2821987117@next-id.de;user=phone SIP/2.0",
		"tel:+971506301206",
		"sip:424021412720144@[2001:8f8:3048:8fd0:16de:2829:964c:e0f]:6400;EriBindingId=110537898666928;eribind-generated-at=10.225.46.76;sitag=%22%3Curn:gsma:imei:35842514-375055-0%3E%22 SIP/2.0",
		"sip:123;456@Abc",
		"sip:123;a456@Abc"
	};
	for(unsigned i = 0; i < sizeof(e) / sizeof(e[0]); i++) {
		char rslt[1000];
		unsigned int rslt_len = sizeof(rslt);
		
		cout << endl << " *** " << e[i] << endl;
		
		if(parse_peername(e[i], strlen(e[i]),
				  _peername, NULL,
				  rslt, rslt_len,
				  ppntt_undefined, ppndt_undefined)) {
			cout << "peername: " << rslt << endl;
		}
		if(parse_peername(e[i], strlen(e[i]),
				  _peercname, NULL,
				  rslt, rslt_len,
				  ppntt_undefined, ppndt_undefined)) {
			cout << "peercname: " << rslt << endl;
		}
		if(parse_peername(e[i], strlen(e[i]),
				  _domain, NULL,
				  rslt, rslt_len,
				  ppntt_undefined, ppndt_undefined)) {
			cout << "domain: " << rslt << endl;
		}
		if(parse_peername(e[i], strlen(e[i]),
				  _tag, NULL,
				  rslt, rslt_len,
				  ppntt_undefined, ppndt_undefined)) {
			cout << "tag: " << rslt << endl;
		}
		if(parse_peername(e[i], strlen(e[i]),
				  _sip, NULL,
				  rslt, rslt_len,
				  ppntt_undefined, ppndt_undefined)) {
			cout << "sip: " << rslt << endl;
		}
		
	}
}

/*
int get_sip_peername(packet_s_process *packetS, const char *tag, const char *tag2, 
		     char *peername, unsigned int peername_len){
	struct {
		const char *prefix;
		unsigned length;
		unsigned skip;
		int type;
	} prefixes[] = {
		{ "sip:", 4, 4, 0 },
		{ "sips:", 5, 5, 0 },
		{ "urn:", 4, 0, 1 }
	};
	unsigned long r, r2, peername_tag_len;
	bool r2_ok = false;
	char *peername_tag = gettag_sip(packetS, tag, tag2, &peername_tag_len);
	if(!peername_tag_len) {
		goto fail_exit;
	}
	unsigned i_prefix;
	for(i_prefix = 0; i_prefix < sizeof(prefixes) / sizeof(prefixes[0]); i_prefix++) {
		if((r = (unsigned long)memmem(peername_tag, peername_tag_len, prefixes[i_prefix].prefix, prefixes[i_prefix].length))) {
			r += prefixes[i_prefix].skip;
			break;
		}
	}
	if(i_prefix == sizeof(prefixes) / sizeof(prefixes[0])) {
		goto fail_exit;
	}
	if ((r2 = (unsigned long)memmem((char*)r, peername_tag_len - (r - (unsigned long)peername_tag), prefixes[i_prefix].type == 0 ? "@" : ">", 1)) == 0){
		goto fail_exit;
	}
	if (r2 <= r || ((r2 - r) > (unsigned long)peername_len)  ){
		goto fail_exit;
	}
	memcpy(peername, (void*)r, MIN(r2 - r, peername_len));
	peername[MIN(r2 - r, peername_len - 1)] = '\0';
	return 0;
fail_exit:
	strcpy(peername, "");
	return 1;
}

int get_sip_peercnam(packet_s_process *packetS, const char *tag, const char *tag2, 
		     char *peername, unsigned int peername_len){
	unsigned long r, r2, peername_tag_len;
	char *peername_tag = gettag_sip(packetS, tag, tag2, &peername_tag_len);
	if(!peername_tag_len) {
		goto fail_exit;
	}

// three types of URI
// 1)     "A. G. Bell" <sip:agb@bell-telephone.com> ;tag=a48s
// 2)     Anonymous <sip:c8oqz84zk7z@privacy.org>;tag=hyh8
// 3)     sip:+12125551212@server.phone2net.com;tag=887s

	if ((r = (unsigned long)memmem(peername_tag, peername_tag_len, "\"", 1)) == 0){
		// try without ""
		if ((r = (unsigned long)memmem(peername_tag, peername_tag_len, "<", 1)) == 0){
			goto fail_exit;
		} else {
			// found case 2)     Anonymous <sip:c8oqz84zk7z@privacy.org>;tag=hyh8
			r = (unsigned long)peername_tag;
		}
	} else {
		// found case 1) "A. G. Bell" <sip:agb@bell-telephone.com> ;tag=a48s
		r += 1;
	}
	if ((r2 = (unsigned long)memmem(peername_tag, peername_tag_len, "\" <", 3)) == 0){
		// try without space ' '
		if ((r2 = (unsigned long)memmem(peername_tag, peername_tag_len, "\"<", 2)) == 0){
			// try without quotes
			if ((r2 = (unsigned long)memmem(peername_tag, peername_tag_len, " <", 2)) == 0){
				goto fail_exit;
			}
		}
	}
	if (r2 <= r || ((r2 - r) > (unsigned long)peername_len) ){
		goto fail_exit;
	}
	memcpy(peername, (void*)r, MIN(r2 - r, peername_len));
	peername[MIN(r2 - r, peername_len - 1)] = '\0';
	return 0;
fail_exit:
	strcpy(peername, "");
	return 1;
}

int get_sip_domain(packet_s_process *packetS, const char *tag, const char *tag2,
		   char *domain, unsigned int domain_len){
	unsigned long r, r2, peername_tag_len;
	char *peername_tag = gettag_sip(packetS, tag, tag2, &peername_tag_len);
	char *c;
	if(!peername_tag_len) {
		goto fail_exit;
	}
	if ((r = (unsigned long)memmem(peername_tag, peername_tag_len, "sip:", 4)) == 0){
		if ((r = (unsigned long)memmem(peername_tag, peername_tag_len, "sips:", 4)) == 0){
			goto fail_exit;
		} else {
			r += 4;
		}
	} else {
		r += 4;
	}
	
	if ((r = (unsigned long)memmem((char*)r, peername_tag_len, "@", 1)) == 0){
		goto fail_exit;
	}
	r += 1;
	if ((r2 = (unsigned long)memmem(peername_tag, peername_tag_len, ">", 1)) == 0){
		if ((r2 = (unsigned long)memmem(peername_tag, peername_tag_len + 1, CR_STR, 1)) == 0){
			goto fail_exit;
		}
	}
	if (r2 <= r || ((r2 - r) > (unsigned long)domain_len)  ){
		goto fail_exit;
	}
	memcpy(domain, (void*)r, MIN(r2 - r, domain_len));
	domain[MIN(r2 - r, domain_len - 1)] = '\0';

	// strip :port
	if(!opt_domainport) {
		c = strchr(domain, ':');
		if(c != NULL)
			*c = '\0';
	}
	// check if there is ; in the string (for example sip:<123@domain;user=phone>
	c = strchr(domain, ';');
	if(c != NULL)
		*c = '\0';
	

	return 0;
fail_exit:
	strcpy(domain, "");
	return 1;
}
*/

int get_sip_headerstr(packet_s_process *packetS, const char *tag, const char *tag2,
		      char *headerstr, unsigned int headerstr_len){
        unsigned long headerstr_tag_len;
        char *header_tag = gettag_sip(packetS, tag, tag2, &headerstr_tag_len);
        if(!headerstr_tag_len) {
                goto fail_exit;
        }
        memcpy(headerstr, header_tag, MIN(headerstr_tag_len, headerstr_len));
        headerstr[MIN(headerstr_tag_len, headerstr_len - 1)] = '\0';
        return 0;
fail_exit:
	strcpy(headerstr, "");
	return 1;
}

int get_sip_via_ip_hostname(packet_s_process *packetS, char *ip_hostname, unsigned int ip_hostname_len){
	if (!ip_hostname_len) {
		return 1;
	}
	unsigned long via_tag_len;
	char *p1, *p2;
	int len;
	char *via_tag = gettag_sip(packetS, "via:", "v:", &via_tag_len);
	if (!via_tag) {
		goto fail_exit;
	}
	if (!(p1 = (char*)memmem(via_tag, via_tag_len, " ", 1))) {
		goto fail_exit;
	}
	p1++;
	if (!(p2 = (char*)memmem(p1, (via_tag_len - (p1 - via_tag)), ":", 1))) {
		goto fail_exit;
	}
	len = (p2 - p1 > (ptrdiff_t)(ip_hostname_len - 1)) ? (int)(ip_hostname_len - 1) : (int)(p2 - p1);
	memcpy(ip_hostname, p1, len);
	*(ip_hostname + len) = '\0';
	return 0;
fail_exit:
	strcpy(ip_hostname, "");
	return 1;
}

int get_sip_branch(packet_s_process *packetS, const char *tag, char *branch, unsigned int branch_len){
	unsigned long branch_tag_len;
	char *branch_tag = gettag_sip(packetS, tag, &branch_tag_len);
	char *branchBegin = (char*)memmem(branch_tag, branch_tag_len, "branch=", 7);
	char *branchEnd;
	if(!branchBegin) {
		goto fail_exit;
	}
	branchBegin += 7;
	branchEnd = (char*)memmem(branchBegin, branch_tag_len - (branchBegin - branch_tag), ";", 1);
	if(!branchEnd) {
		branchEnd = branchBegin + branch_tag_len - (branchBegin - branch_tag);
	}
	if(branchEnd <= branchBegin || ((branchEnd - branchBegin) > branch_len)) {
		goto fail_exit;
	}
	memcpy(branch, branchBegin, MIN(branchEnd - branchBegin, branch_len));
	branch[MIN(branchEnd - branchBegin, branch_len - 1)] = '\0';
	return 0;
fail_exit:
	strcpy(branch, "");
	return 1;
}

int mimeSubtypeToInt(char *mimeSubtype) {
       if(strcasecmp(mimeSubtype,"G729") == 0)
	       return PAYLOAD_G729;
       else if(strcasecmp(mimeSubtype,"GSM") == 0)
	       return PAYLOAD_GSM;
       else if(strcasecmp(mimeSubtype,"G723") == 0)
	       return PAYLOAD_G723;
       else if(strcasecmp(mimeSubtype,"G7221") == 0)
	       return PAYLOAD_G7221;
       else if(strcasecmp(mimeSubtype,"PCMA") == 0)
	       return PAYLOAD_PCMA;
       else if(strcasecmp(mimeSubtype,"PCMU") == 0)
	       return PAYLOAD_PCMU;
       else if(strcasecmp(mimeSubtype,"iLBC") == 0)
	       return PAYLOAD_ILBC;
       else if(strcasecmp(mimeSubtype,"speex") == 0)
	       return PAYLOAD_SPEEX;
       else if(strcasecmp(mimeSubtype,"SPEEX") == 0)
	       return PAYLOAD_SPEEX;
       else if(strcasecmp(mimeSubtype,"SILK") == 0)
	       return PAYLOAD_SILK;
       else if(strcasecmp(mimeSubtype,"ISAC") == 0)
	       return PAYLOAD_ISAC;
       else if(strcasecmp(mimeSubtype,"CLEARMODE") == 0)
	       return PAYLOAD_CLEARMODE;
       else if(strcasecmp(mimeSubtype,"OPUS") == 0)
	       return PAYLOAD_OPUS;
       else if(strcasecmp(mimeSubtype,"X-OPUS") == 0)
	       return PAYLOAD_XOPUS;
       else if(strcasecmp(mimeSubtype,"VX-OPUS") == 0)
	       return PAYLOAD_VXOPUS;
       else if(strcasecmp(mimeSubtype,"AMR") == 0)
	       return PAYLOAD_AMR;
       else if(strcasecmp(mimeSubtype,"AMR-WB") == 0)
	       return PAYLOAD_AMRWB;
       else if(strcasecmp(mimeSubtype,"telephone-event") == 0)
	       return PAYLOAD_TELEVENT;
       else if(strcasecmp(mimeSubtype,"MP4A-LATM") == 0)
	       return PAYLOAD_MP4ALATM128;
       else if(strcasecmp(mimeSubtype,"G726-16") == 0)
	       return PAYLOAD_G72616;
       else if(strcasecmp(mimeSubtype,"G726-24") == 0)
	       return PAYLOAD_G72624;
       else if(strcasecmp(mimeSubtype,"G726-32") == 0)
	       return PAYLOAD_G72632;
       else if(strcasecmp(mimeSubtype,"G726-40") == 0)
	       return PAYLOAD_G72640;
       else if(strcasecmp(mimeSubtype,"AAL2-G726-16") == 0)
	       return PAYLOAD_AAL2_G72616;
       else if(strcasecmp(mimeSubtype,"AAL2-G726-24") == 0)
	       return PAYLOAD_AAL2_G72624;
       else if(strcasecmp(mimeSubtype,"AAL2-G726-32") == 0)
	       return PAYLOAD_AAL2_G72632;
       else if(strcasecmp(mimeSubtype,"AAL2-G726-40") == 0)
	       return PAYLOAD_AAL2_G72640;
       else if(strcasecmp(mimeSubtype,"EVS") == 0)
	       return PAYLOAD_EVS;
       else
	       return 0;
}

int get_rtpmap_from_sdp(char *sdp_text, unsigned long len, bool is_video, RTPMAP *rtpmap, bool *existsPayloadTelevent){
	unsigned long l = 0;
	char *s, *z;
	int payload;
	int codec;
	char mimeSubtype[255];
	int i = 0;
	int rate = 0;

	s = sdp_text;
	
	do {
		s = _gettag(s, len - (s - sdp_text), "a=rtpmap:", &l);
		
		char zchr;
		if(l && 
		   ((z = strnchr(s, CR_CHAR, len - (s - sdp_text))) ||
		    (z = strnchr(s, LF_CHAR, len - (s - sdp_text))))) {
			zchr = *z;
			*z = '\0';
		} else {
			break;
		}
		payload = 0;
		codec = 0;
		if (sscanf(s, "%30u %254[^/]/%d", &payload, mimeSubtype, &rate) == 3) {
			// store payload type and its codec into one integer with 1000 offset
			if(is_video) {
				codec = PAYLOAD_VIDEO;
			} else {
				codec = mimeSubtypeToInt(mimeSubtype);
				if(codec == PAYLOAD_G7221) {
					switch(rate) {
						case 8000:
							codec = PAYLOAD_G72218;
							break;
						case 12000:
							codec = PAYLOAD_G722112;
							break;
						case 16000:
							codec = PAYLOAD_G722116;
							break;
						case 24000:
							codec = PAYLOAD_G722124;
							break;
						case 32000:
							codec = PAYLOAD_G722132;
							break;
						case 48000:
							codec = PAYLOAD_G722148;
							break;
					}
				} else if(codec == PAYLOAD_SILK) {
					switch(rate) {
						case 8000:
							codec = PAYLOAD_SILK8;
							break;
						case 12000:
							codec = PAYLOAD_SILK12;
							break;
						case 16000:
							codec = PAYLOAD_SILK16;
							break;
						case 24000:
							codec = PAYLOAD_SILK24;
							break;
					}
				} else if(codec == PAYLOAD_ISAC) {
					switch(rate) {
						case 16000:
							codec = PAYLOAD_ISAC16;
							break;
						case 32000:
							codec = PAYLOAD_ISAC32;
							break;
					}
				} else if(codec == PAYLOAD_OPUS) {
					switch(rate) {
						case 8000:
							codec = PAYLOAD_OPUS8;
							break;
						case 12000:
							codec = PAYLOAD_OPUS12;
							break;
						case 16000:
							codec = PAYLOAD_OPUS16;
							break;
						case 24000:
							codec = PAYLOAD_OPUS24;
							break;
						case 48000:
							codec = PAYLOAD_OPUS48;
							break;
					}
				} else if(codec == PAYLOAD_XOPUS) {
					switch(rate) {
						case 8000:
							codec = PAYLOAD_XOPUS8;
							break;
						case 12000:
							codec = PAYLOAD_XOPUS12;
							break;
						case 16000:
							codec = PAYLOAD_XOPUS16;
							break;
						case 24000:
							codec = PAYLOAD_XOPUS24;
							break;
						case 48000:
							codec = PAYLOAD_XOPUS48;
							break;
					}
				} else if(codec == PAYLOAD_VXOPUS) {
					switch(rate) {
						case 8000:
							codec = PAYLOAD_VXOPUS8;
							break;
						case 12000:
							codec = PAYLOAD_VXOPUS12;
							break;
						case 16000:
							codec = PAYLOAD_VXOPUS16;
							break;
						case 24000:
							codec = PAYLOAD_VXOPUS24;
							break;
						case 48000:
							codec = PAYLOAD_VXOPUS48;
							break;
					}
				} else if(codec == PAYLOAD_MP4ALATM128) {
					switch(rate) {
						case 128000:
							codec = PAYLOAD_MP4ALATM128;
							break;
						case 64000:
							codec = PAYLOAD_MP4ALATM64;
							break;
					}
				} else if(codec == PAYLOAD_TELEVENT && existsPayloadTelevent) {
					*existsPayloadTelevent = true;
				}
			}
		}
		// return CR/LF into sdp_text
		*z = zchr;
		if(codec || payload) {
			rtpmap[i].codec = codec;
			rtpmap[i].payload = payload;
			if(codec == PAYLOAD_ILBC || (codec >= PAYLOAD_G72218 && codec <= PAYLOAD_G722148)) {
				char tagFmtpWithPayload[100];
				snprintf(tagFmtpWithPayload, sizeof(tagFmtpWithPayload), "a=fmtp:%i", payload);
				unsigned long l_fmtp = 0;
				char *s = _gettag(sdp_text, len, tagFmtpWithPayload , &l_fmtp);
				if(codec == PAYLOAD_ILBC) {
					rtpmap[i].frame_size = s && l_fmtp >= 7 && strncasestr(s, "mode=20", l_fmtp) ? 20 : 30;
				} else {
					if(s) {
						s = _gettag(s, len - (s - sdp_text), "bitrate=", &l_fmtp);
						if(s) {
							rtpmap[i].bit_rate = atoi(s);
						}
					}
				}
			}
			i++;
			//printf("PAYLOAD: rtpmap[%d]:%d payload:%d, mimeSubtype [%d] [%s]\n", i, rtpmap[i], payload, codec, mimeSubtype);
		}
	 } while(l && i < (MAX_RTPMAP - 2));
	 rtpmap[i].clear(); //terminate rtpmap field
	 return 0;
}

int get_ip_port_from_sdp(Call *call, packet_s_process *packetS, char *sdp_text, size_t sdp_text_len,
			 int sip_method, string *sessid, 
			 s_sdp_media_data *sdp_media_data,
			 list<s_sdp_media_data*> **next_sdp_media_data) {
 
	unsigned long l;
	char *s;

	if(!sdp_text || !sdp_text_len) {
		return 0;
	}
	
	s = _gettag(sdp_text,sdp_text_len, "o=", &l);
	if(l == 0) return 0;
	// o=<username> <sess-id> <sess-version> <nettype> <addrtype> <unicast-address>
	// RFC 4566: the tuple of all fields except <sess-version> is the globally unique session identifier;
	// <sess-id> alone is not unique (e.g. the answerer may reuse the offerer's sess-id)
	unsigned long line_len = 0;
	while(line_len < l && s[line_len] != '\r' && s[line_len] != '\n') {
		++line_len;
	}
	struct {
		unsigned long begin;
		unsigned long len;
	} tokens[32];
	unsigned token_count = 0;
	unsigned long sessid_pos = 0;
	while(sessid_pos < line_len && token_count < sizeof(tokens) / sizeof(tokens[0])) {
		while(sessid_pos < line_len && s[sessid_pos] == ' ') {
			++sessid_pos;
		}
		if(sessid_pos >= line_len) {
			break;
		}
		unsigned long field_begin = sessid_pos;
		while(sessid_pos < line_len && s[sessid_pos] != ' ') {
			++sessid_pos;
		}
		tokens[token_count].begin = field_begin;
		tokens[token_count].len = sessid_pos - field_begin;
		++token_count;
	}
	if(token_count < 2) return 0;
	// <sess-version> is normally field 2, but locate it relative to <nettype> ("IN") when present
	// to also tolerate spaces in <username> (token_count > 6) or empty <username> (o= <sess-id> ...)
	unsigned skip_field_index = 2;
	if(token_count >= 5 &&
	   tokens[token_count - 3].len == 2 &&
	   !strncasecmp(s + tokens[token_count - 3].begin, "IN", 2) &&
	   (token_count >= 6 || (s > sdp_text && s[-1] == ' '))) {
		skip_field_index = token_count - 4;
	}
	sessid->clear();
	sessid->reserve(sessid_pos);
	for(unsigned i = 0; i < token_count; ++i) {
		if(i != skip_field_index) {
			if(!sessid->empty()) {
				*sessid += ' ';
			}
			sessid->append(s + tokens[i].begin, tokens[i].len);
		}
	}
	
	s = _gettag(sdp_text,sdp_text_len, "s=", &l);
	if(s && l > 0 &&
	   strncasestr(s, "siprec", l)) {
		call->sip.siprec = true;
	}
	
	vmIP ip_c_in_default;
	unsigned sdp_media_start_max = 10;
	unsigned sdp_media_start_count = 0;
	char *sdp_media_start[sdp_media_start_max];
	char *sdp_media_stop[sdp_media_start_max];
	e_sdp_media_type sdp_media_type[sdp_media_start_max];
	vmPort sdp_media_port[sdp_media_start_max];
	char *sdp_text_pointer = sdp_text;
	unsigned sdp_media_start_i = 0; 
	while(sdp_media_start_count < sdp_media_start_max && sdp_text_pointer < sdp_text + sdp_text_len) {
		s = _gettag(sdp_text_pointer,
			    sdp_text_len - (sdp_text_pointer - sdp_text), 
			    "\nm=", &l);
		if(l > 0) {
			if(!sdp_media_start_i) {
				int v6_i = VM_IPV6_B && packetS->saddr_().is_v6() ? 0 : 1;
				for(int i = 0; i < (VM_IPV6_B ? 2 : 1); i++) {
					unsigned long l_c_in;
					char *s_c_in = _gettag(sdp_text, s - sdp_text,
							       i == v6_i ? "c=IN IP6 " : "c=IN IP4 ",
							       &l_c_in);
					if(l_c_in > 0) {
						char ip_str[IP_STR_MAX_LENGTH];
						unsigned ip_length = MIN(l_c_in, IP_STR_MAX_LENGTH - 1);
						memcpy(ip_str, s_c_in, ip_length);
						ip_str[ip_length] = 0;
						ip_c_in_default.setFromString(ip_str);
						break;
					}
				}
			}
			++sdp_media_start_i;
			if(sdp_media_start_count > 0 && !sdp_media_stop[sdp_media_start_count - 1]) {
				sdp_media_stop[sdp_media_start_count - 1] = s;
			}
			e_sdp_media_type media_type = l > 5 ? 
						       (!strncasecmp(s, "audio", 5) ? sdp_media_type_audio :
							!strncasecmp(s, "image", 5) ? sdp_media_type_image :
							!strncasecmp(s, "video", 5) ? sdp_media_type_video :
							l > 11 && !strncasecmp(s, "application", 11) ? sdp_media_type_application : sdp_media_type_na) :
						       sdp_media_type_na;
			char *sdp_end = sdp_text + sdp_text_len;
			if(media_type != sdp_media_type_na) {
				while(s < sdp_end && isalpha((unsigned char)*s)) {
					++s;
				}
				while(s < sdp_end && *s == ' ') {
					++s;
				}
				if(s < sdp_end) {
					char port_str[16];
					unsigned port_len = 0;
					while(s + port_len < sdp_end && port_len < sizeof(port_str) - 1 && isdigit((unsigned char)s[port_len])) {
						port_str[port_len] = s[port_len];
						++port_len;
					}
					port_str[port_len] = '\0';
					vmPort port;
					if(port_len > 0 && port.setFromString(port_str).isSet()) {
						sdp_media_start[sdp_media_start_count] = s;
						sdp_media_stop[sdp_media_start_count] = NULL;
						sdp_media_type[sdp_media_start_count] = media_type;
						sdp_media_port[sdp_media_start_count] = port;
						++sdp_media_start_count;
					}
				}
			}
			sdp_text_pointer = s < sdp_end ? s + 1 : sdp_end;
		} else {
			break;
		}
	}
	
	unsigned sdp_media_counter = 0;
	for(unsigned sdp_media_i = 0; sdp_media_i < sdp_media_start_count; sdp_media_i++) {
	 
		switch(sdp_media_type[sdp_media_i]) {
		case sdp_media_type_audio:
			call->sip.sdp_exists_audio = true;
			break;
		case sdp_media_type_image:
			call->sip.sdp_exists_image = true;
			break;
		case sdp_media_type_video:
			call->sip.sdp_exists_video = true;
			break;
		default:
			break;
		}
	 
		if(sdp_media_type[sdp_media_i] == sdp_media_type_video && !processing_rtp_video(call)) {
			continue;
		}
		
		char *sdp_media_text = sdp_media_start[sdp_media_i];
		unsigned sdp_media_text_len = sdp_media_i < sdp_media_start_count - 1 ?
					       (sdp_media_stop[sdp_media_i] ?
						 sdp_media_stop[sdp_media_i] - sdp_media_start[sdp_media_i] :
						 sdp_media_start[sdp_media_i + 1] - sdp_media_start[sdp_media_i]) :
					       sdp_text_len - (sdp_media_start[sdp_media_i] - sdp_text);
					       
		e_sdp_protocol sdp_protocol = sdp_proto_na;
		char *pointToBeginProtocol = strnchr(sdp_media_text, ' ', sdp_media_text_len);
		if(pointToBeginProtocol) {
			++pointToBeginProtocol;
			char *pointToEndProtocol = strnchr(pointToBeginProtocol, ' ', sdp_media_text_len - (pointToBeginProtocol - sdp_media_text));
			unsigned lengthProtocol = pointToEndProtocol ? 
						   pointToEndProtocol - pointToBeginProtocol : 
						   sdp_media_text_len - (pointToBeginProtocol - sdp_media_text);
			if(lengthProtocol > 0 && lengthProtocol < 100) {
				static struct {
					const char *protocol_str;
					e_sdp_protocol protocol;
				} sdp_protocols[] = {
					 { "RTP/AVP", sdp_proto_rtp }, // RFC 4566
					 { "UDPTL", sdp_proto_t38 }, // Note: IANA registry contains lower case
					 { "RTP/AVPF", sdp_proto_rtp }, // RFC 4585
					 { "RTP/SAVP", sdp_proto_srtp }, // RFC 3711
					 { "RTP/SAVPF", sdp_proto_srtp }, // RFC 5124
					 { "UDP/TLS/RTP/SAVP", sdp_proto_srtp }, // RFC 5764
					 { "UDP/TLS/RTP/SAVPF", sdp_proto_srtp }, // RFC 5764
					 { "msrp/tcp", sdp_proto_msrp }, // Not in IANA, where is this from?
					 { "UDPSPRT", sdp_proto_sprt }, // Not in IANA, but draft-rajeshkumar-avt-v150-registration-00
					 { "TCP/MRCPv2", sdp_proto_tcp_mrcpv2 },
					 { "UDP/BFCP", sdp_proto_bfcp }, // RFC 8855
					 { "TCP/BFCP", sdp_proto_bfcp } // RFC 8856
				};
				for(unsigned i = 0; i < sizeof(sdp_protocols) / sizeof(sdp_protocols[0]); i++) {
					if(!strncasecmp(pointToBeginProtocol, sdp_protocols[i].protocol_str, lengthProtocol) &&
					   lengthProtocol == strlen(sdp_protocols[i].protocol_str)) {
						sdp_protocol = sdp_protocols[i].protocol;
					}
				}
			}
		}
		
		if(sdp_media_type[sdp_media_i] == sdp_media_type_application) {
			if(sdp_protocol == sdp_proto_tcp_mrcpv2 && cFilters::saveMrcp()) {
				sdp_media_type[sdp_media_i] = sdp_media_type_mrcp;
			} else if(sdp_protocol == sdp_proto_bfcp && cFilters::saveBfcp()) {
				sdp_media_type[sdp_media_i] = sdp_media_type_bfcp;
			} else {
				continue;
			}
		}
					       
		s_sdp_media_data *sdp_media_data_item; 
		if(sdp_media_counter == 0) {
			sdp_media_data_item = sdp_media_data;
		} else {
			if(sdp_media_counter == 1) {
				*next_sdp_media_data = new FILE_LINE(0) list<s_sdp_media_data*>;
			}
			sdp_media_data_item = new FILE_LINE(0) s_sdp_media_data;
		}
		
		sdp_media_data_item->ip = ip_c_in_default;
		sdp_media_data_item->port = sdp_media_port[sdp_media_i];
		sdp_media_data_item->sdp_flags.media_type = sdp_media_type[sdp_media_i];
		
		sdp_media_data_item->sdp_flags.protocol = sdp_protocol;
		
		int v6_i = VM_IPV6_B && packetS->saddr_().is_v6() ? 0 : 1;
		for(int i = 0; i < (VM_IPV6_B ? 2 : 1); i++) {
			s = _gettag(sdp_media_text, sdp_media_text_len,
				    i == v6_i ? "c=IN IP6 " : "c=IN IP4 ",
				    &l);
			if(l > 0) {
				char ip_str[IP_STR_MAX_LENGTH];
				unsigned ip_length = MIN(l, IP_STR_MAX_LENGTH - 1);
				memcpy(ip_str, s, ip_length);
				ip_str[ip_length] = 0;
				vmIP ip;
				if(ip.setFromString(ip_str)) {
					sdp_media_data_item->ip = ip;
					break;
				}
			}
		}
		
		s = _gettag(sdp_media_text, sdp_media_text_len, "a=label:", &l);
		if(l > 0) {
			unsigned label_length = MIN(l, MAXLEN_SDP_LABEL - 1);
			memcpy(sdp_media_data_item->label, s, label_length);
			sdp_media_data_item->label[label_length] = 0;
		}
		
		if(sdp_media_data_item->sdp_flags.protocol == sdp_proto_rtp ||
		   sdp_media_data_item->sdp_flags.protocol == sdp_proto_srtp) {
			s = _gettag(sdp_media_text, sdp_media_text_len, "a=crypto:", &l);
			if(l > 0) {
				char *cryptoContent = s;
				unsigned cryptoContentLength = l;
				do {
					char *pointToParam = s;
					unsigned countParams = 0;
					srtp_crypto_config crypto;
					do {
						++countParams;
						char *pointToSeparator = strnchr(pointToParam, ' ', cryptoContentLength - (pointToParam - cryptoContent));
						unsigned lengthParam = pointToSeparator ? pointToSeparator - pointToParam : cryptoContentLength - (pointToParam - cryptoContent);
						switch(countParams) {
						case 1:
							crypto.tag = atoi(pointToParam);
							break;
						case 2:
							crypto.suite = string(pointToParam, lengthParam);
							break;
						case 3:
							if(lengthParam >= 7 && !strncasecmp(pointToParam, "inline:", 7)) {
								pointToParam += 7;
								lengthParam -= 7;
							}
							char *lifeTimeSeparator = lengthParam ? strnchr(pointToParam, '|', lengthParam) : NULL;
							crypto.key = string(pointToParam, lifeTimeSeparator ? (lifeTimeSeparator - pointToParam) : lengthParam);
							break;
						}
						pointToParam = pointToSeparator ? pointToSeparator + 1 : NULL;
					} while(pointToParam && countParams < 3);
					if(crypto.suite.length() && crypto.key.length() &&
					   RTPsecure::isOkCryptoSuite(crypto.suite.c_str())) {
						if(!sdp_media_data_item->srtp_crypto_config_list) {
							sdp_media_data_item->srtp_crypto_config_list = new FILE_LINE(0) list<srtp_crypto_config>;
						}
						sdp_media_data_item->srtp_crypto_config_list->push_back(crypto);
					}
					s = _gettag(s, sdp_media_text_len - (s - sdp_media_text), "a=crypto:", &l);
					if(l > 0) {
						cryptoContent = s;
						cryptoContentLength = l;
					} else {
						cryptoContent = NULL;
					}
				}
				while(cryptoContent);
				if(sdp_media_data_item->sdp_flags.protocol == sdp_proto_rtp) {
					sdp_media_data_item->sdp_flags.protocol = sdp_proto_srtp;
				}
			} else {
				s = _gettag(sdp_media_text, sdp_media_text_len, "a=fingerprint:", &l);
				if(l > 0) {
					if(!sdp_media_data_item->srtp_fingerprint) {
						sdp_media_data_item->srtp_fingerprint = new FILE_LINE(0) string;
					}
					*sdp_media_data_item->srtp_fingerprint =  string(s, l);
					if(sdp_media_data_item->sdp_flags.protocol == sdp_proto_rtp) {
						sdp_media_data_item->sdp_flags.protocol = sdp_proto_srtp;
					}
				} else {
					s = _gettag(sdp_text, sdp_media_start[0] - sdp_text, "a=fingerprint:", &l);
					if(l > 0) {
						if(!sdp_media_data_item->srtp_fingerprint) {
							sdp_media_data_item->srtp_fingerprint = new FILE_LINE(0) string;
						}
						*sdp_media_data_item->srtp_fingerprint =  string(s, l);
						if(sdp_media_data_item->sdp_flags.protocol == sdp_proto_rtp) {
							sdp_media_data_item->sdp_flags.protocol = sdp_proto_srtp;
						}
					}
				}
			}
		}
		
		if(memmem(sdp_media_text, sdp_media_text_len, "a=rtcp-mux", 10)) {
			sdp_media_data_item->sdp_flags.rtcp_mux = 1;
			VM_ATOMIC_STORE_RELAXED(call->proc.use_rtcp_mux, true);
		}
		
		if(!sdp_media_data_item->ip.isSet() && memmem(sdp_media_text, sdp_media_text_len, "a=inactive", 10)) {
			sdp_media_data_item->inactive_ip0 = true;
		}
		
		s = _gettag(sdp_media_text, sdp_media_text_len, "a=ptime:", &l);
		if(l > 0) {
			sdp_media_data_item->ptime =  atoi(s);
		}
		if(opt_sdp_use_candidate_srflx) {
			s = _gettag(sdp_media_text, sdp_media_text_len, "a=candidate:", &l);
			while(l > 0 && sdp_media_data_item->sdp_srflx_addr_count < sizeof(sdp_media_data_item->sdp_srflx_addr) / sizeof(sdp_media_data_item->sdp_srflx_addr[0])) {
				if(strncasestr(s, "typ srflx", l)) {
					char *pointer = s;
					char *end = s + l;
					char *fields[5];
					unsigned fields_count = 0;
					while(pointer < end && fields_count < 5) {
						fields[fields_count++] = pointer;
						char *separator = strnchr(pointer, ' ', end - pointer);
						pointer = separator ? separator + 1 : end;
					}
					if(fields_count >= 5 && !strncasecmp(fields[2], "udp", 3)) {
						char *ip_begin = fields[4];
						char *ip_separator = strnchr(ip_begin, ' ', end - ip_begin);
						unsigned ip_length = ip_separator ? ip_separator - ip_begin : end - ip_begin;
						char ip_str[64];
						if(ip_length > 0 && ip_length < sizeof(ip_str)) {
							memcpy(ip_str, ip_begin, ip_length);
							ip_str[ip_length] = 0;
							vmIP candidate_ip;
							if(candidate_ip.setFromString(ip_str) &&
							   candidate_ip != sdp_media_data_item->ip) {
								sdp_media_data_item->sdp_srflx_addr[sdp_media_data_item->sdp_srflx_addr_count++] = candidate_ip;
							}
						}
					}
				}
				s = _gettag(s, sdp_media_text_len - (s - sdp_media_text), "a=candidate:", &l);
			}
		}
		if(!(sdp_media_type[sdp_media_i] & sdp_media_type_application)) {
			get_rtpmap_from_sdp(sdp_media_text, sdp_media_text_len, sdp_media_type[sdp_media_i] == sdp_media_type_video, sdp_media_data_item->rtpmap, &sdp_media_data_item->exists_payload_televent);
		}

		if(sdp_media_counter > 0) {
			(*next_sdp_media_data)->push_back(sdp_media_data_item);
		}
		
		++sdp_media_counter;
		
	}
	
	bool sdp_sendonly = false;
	bool sdp_sendrecv = false;
	if(memmem(sdp_text, sdp_text_len, "a=sendonly", 10) || 
	   memmem(sdp_text, sdp_text_len, "a=inactive", 10)) {
		call->sip.use_sdp_sendonly = true;
		if(sip_method == INVITE) {
			sdp_sendonly = true;
		}
	}
	if(sip_method == INVITE) {
		if(memmem(sdp_text, sdp_text_len, "a=sendrecv", 10)) {
			sdp_sendrecv = true;
		}
		call->HandleHold(sdp_sendonly, sdp_sendrecv);
	}

	return sdp_media_counter;
}

struct sContactsPosLength {
	const char *pos;
	unsigned length;
};

void get_expires_from_contact(packet_s_process *packetS, const char *from, int *expires, CallBranch *c_branch){
	if(packetS->sipDataLen < 8) return;
	sContactsPosLength contacts[20];
	unsigned contacts_count = 0;
	unsigned contacts_max = sizeof(contacts) / sizeof(contacts[0]);
	while(contacts_count < contacts_max - 1) {
		char *s;
		unsigned long l;
		s = gettag_sip_from(packetS, from, "\nContact:", "\nm:", &l);
		if(s) {
			const char *pos = s;
			while(pos && contacts_count < contacts_max - 1) {
				const char *sep = strnchr(pos, ',', l - (pos - s));
				if(sep) {
					contacts[contacts_count].pos = pos;
					contacts[contacts_count].length = sep - pos;
					++contacts_count;
					pos = (sep - s) < (unsigned)(l - 1) ? sep + 1 : NULL;
				} else {
					contacts[contacts_count].pos = pos;
					contacts[contacts_count].length = l - (pos - s);
					++contacts_count;
					pos = NULL;
				}
			}
			from = s;
		} else {
			break;
		}
	}
	unsigned expires_int_max = 0;
	bool expires_set = false;
	if(contacts_count > 0) {
		for(unsigned i = 0; i < contacts_count; i++) {
			if(contacts[i].length <= 8) {
				continue;
			}
			const char *expires_pos = strncasestr(contacts[i].pos, "expires=", contacts[i].length);
			if(expires_pos) {
				expires_pos += 8;
				if((unsigned)(expires_pos - contacts[i].pos) < contacts[i].length) {
					unsigned expires_str_max = 10;
					char expires_str[expires_str_max + 1];
					unsigned expires_str_length = min(expires_str_max, contacts[i].length - (unsigned)(expires_pos - contacts[i].pos));
					strncpy(expires_str, expires_pos, expires_str_length);
					expires_str[expires_str_length] = 0;
					unsigned expires_int = atoi(expires_str);
					if(expires_int > 0) {
						if(contacts_count == 1) {
							*expires = expires_int;
							expires_set = true;
						} else if(c_branch) {
							string contact_num;
							string contact_domain;
							parse_peername(contacts[i].pos, contacts[i].length,
								       _peername, NULL,
								       &contact_num,
								       ppntt_contact, ppndt_contact);
							parse_peername(contacts[i].pos, contacts[i].length,
								       _domain, NULL,
								       &contact_domain,
								       ppntt_contact, ppndt_contact_domain);
							if(contact_num == c_branch->contact_num &&
							   contact_domain == c_branch->contact_domain) {
								*expires = expires_int;
								expires_set = true;
							}
						} else if(expires_int > expires_int_max) {
							expires_int_max = expires_int;
						}
					}
				}
			}
		}
	}
	if(!expires_set && expires_int_max > 0) {
		*expires = expires_int_max;
	}
}

int get_value_stringkeyval(const char *data, unsigned int data_len, const char *key, string *value) {
	unsigned long tag_len, r;
	char *tmp = gettag(data, data_len, NULL,
			   key, &tag_len);
	if(tag_len && 
	   (r = (unsigned long)memmem(tmp, tag_len, "\"", 1)) != 0) {
		value->assign(tmp, r - (unsigned long)tmp);
		return 0;
	} else {
		value->clear();
		return 1;
	}
}

static __attribute__((noinline, cold)) void add_to_rtp_thread_queue_bad_type(CallBranch *c_branch, packet_s_process_0 *&packetS, bool addSyncRtp) {
	static u_int64_t lastTimeSyslog = 0;
	u_int64_t actTime = getTimeMS();
	if(actTime - 1000 > lastTimeSyslog) {
		syslog(LOG_ERR, "incorrect call type in add_to_rtp_thread_queue: %i, saddr %s daddr %s sport %u dport %u",
		       c_branch->call->getTypeBase(),
		       packetS->saddr_().getString().c_str(), packetS->daddr_().getString().c_str(),
		       packetS->source_().getPort(), packetS->dest_().getPort());
		lastTimeSyslog = actTime;
	}
	if(!addSyncRtp) {
		__SYNC_INC(c_branch->call->queue.rtp_out);
	}
	PACKET_S_PROCESS_DESTROY(&packetS);
}

inline void add_to_rtp_thread_queue(CallBranch *c_branch, packet_s_process_0 *packetS,
				    int iscaller, bool find_by_dest, int is_rtcp, bool stream_in_multiple_calls, s_sdp_flags_base sdp_flags, int enable_save_packet, 
				    bool addSyncRtp, int threadIndex) {
	if(if_unlikely(is_terminating())) {
		if(!addSyncRtp) {
			__SYNC_INC(c_branch->call->queue.rtp_out);
		}
		PACKET_S_PROCESS_DESTROY(&packetS);
		return;
	}
	if(if_unlikely(c_branch->call->typeIsNot(INVITE) && c_branch->call->typeIsNot(SKINNY_NEW) && c_branch->call->typeIsNot(MGCP))) {
		add_to_rtp_thread_queue_bad_type(c_branch, packetS, addSyncRtp);
		return;
	}
	if(if_unlikely(addSyncRtp)) {
		__SYNC_INC(c_branch->call->queue.rtp_in);
	}
	rtp_read_thread *read_thread = &(rtp_threads[c_branch->call->proc.thread_num]);
	read_thread->push(c_branch, packetS, iscaller, find_by_dest, is_rtcp, stream_in_multiple_calls, sdp_flags, enable_save_packet, threadIndex);
}


static __attribute__((noinline, cold)) void rtp_read_thread_warn_bad_alloc_flag(Call *call) {
	if(!call->isAllocFlagOK() && !call->lifecycle.bad_flags_warning[2]) {
		syslog(LOG_WARNING, "WARNING: bad alloc flag in call: %s: alloc_flag: %i (rtp_read_thread)",
		       call->id.call_id.c_str(),
		       call->alloc_flag);
		call->lifecycle.bad_flags_warning[2] = true;
	}
}


static volatile int _sync_add_remove_rtp_threads;
void lock_add_remove_rtp_threads() {
	__SYNC_LOCK(_sync_add_remove_rtp_threads);
}

void unlock_add_remove_rtp_threads() {
	__SYNC_UNLOCK(_sync_add_remove_rtp_threads);
}

inline void rtp_read_thread::processPacketItem(rtp_packet_pcap_queue *item, RTP *hint_rtp, sBatchBlockUnlock *batch_unlock, bool check_ifname) {
	bool rslt_read_rtp = false;
	CallBranch *c_branch = item->c_branch;
	Call *call = item->call;
	packet_s_process_0 *packet = item->packet;
	if(if_likely(call->isAllocFlagOK() && !call->proc.stopProcessing)) {
		if(if_likely(!sverb.disable_read_rtp)) {
			if(if_unlikely(item->is_rtcp)) {
				rslt_read_rtp = call->read_rtcp(c_branch, packet, item->iscaller, item->save_packet);
			} else {
				char *ifname = (if_unlikely(check_ifname) && packet->block_store && packet->block_store->ifname[0]) ?
					       packet->block_store->ifname : NULL;
				rslt_read_rtp = call->read_rtp(c_branch, packet, item->iscaller, item->find_by_dest, item->stream_in_multiple_calls, item->sdp_flags, item->save_packet,
							       ifname, hint_rtp);
			}
		} else {
			rslt_read_rtp = true;
		}
		call->shift_destroy_call_at(c_branch, packet->getTime_s());
		if(if_likely(rslt_read_rtp)) {
			if(if_unlikely(item->is_rtcp)) {
				call->set_last_rtcp_packet_time_us(packet->getTimeUS());
			} else {
				call->set_last_rtp_packet_time_us(packet->getTimeUS());
			}
		}
	} else {
		rtp_read_thread_warn_bad_alloc_flag(call);
	}
	packet->blockstore_addflag(71 /*pb lock flag*/);
	#if DEBUG_DTLS_QUEUE
	if(packet->isDtlsHandshake()) {
		static unsigned _c = 0;
		cout << " * processing dtls " << (++_c) << " rc:" << ((int)packet->reuse_counter) << endl;
	}
	#endif
	PACKET_S_PROCESS_PUSH_TO_STACK(&item->packet, 60 + this->threadNum, batch_unlock);
	__SYNC_INC(call->queue.rtp_out);
}

inline void rtp_read_thread::prefetchPacketCall(rtp_packet_pcap_queue *item, bool save_packet_allowed, bool pcap_split) {
	__builtin_prefetch(item->packet, 0, 3);
	__builtin_prefetch((const char*)item->packet + 64, 0, 3);
	__builtin_prefetch((const char*)item->packet + 128, 0, 3);
	__builtin_prefetch(item->c_branch, 0, 3);
	item->call->prefetchForReadRtp(save_packet_allowed && item->save_packet, pcap_split);
}

inline void rtp_read_thread::prefetchPacketPayload(rtp_packet_pcap_queue *item, sPrefetchSlot *slot, bool allow_pcap_prefetch, bool pcap_split) {
	packet_s_process_0 *packet = item->packet;
	__builtin_prefetch(packet->data_(), 0, 3);
	__builtin_prefetch(packet->header_ip_(), 0, 3);
	__builtin_prefetch(packet->header_pt, 0, 3);
	FileZipHandler *pcap_handler = NULL;
	if(if_unlikely(allow_pcap_prefetch && item->save_packet)) {
		Call *call = item->call;
		if(if_likely(call->isAllocFlagOK() && !call->proc.stopProcessing && !call->media.recordstopped)) {
			PcapDumper *dumper = pcap_split ? call->getPcapRtp() : call->getPcap();
			pcap_handler = dumper->getFileZipHandler();
			if(pcap_handler) {
				pcap_handler->prefetchHeader();
			}
		}
	}
	slot->pcap_handler = pcap_handler;
	slot->target_stream = NULL;
	slot->graph_handler = NULL;
	slot->remove_generation = 0;
	slot->save_graph = false;
}

inline void rtp_read_thread::prefetchStreamState(rtp_packet_pcap_queue *item, sPrefetchSlot *slot, bool read_rtp_enabled, bool pcap_split) {
	Call *call = item->call;
	if(if_unlikely(slot->pcap_handler != NULL)) {
		PcapDumper *dumper = pcap_split ? call->getPcapRtp() : call->getPcap();
		if(if_likely(dumper->getFileZipHandler() == slot->pcap_handler)) {
			slot->pcap_handler->prefetchWriteBuffer();
		}
	}
	#if not EXPERIMENTAL_LITE_RTP_MOD
	if(if_likely(read_rtp_enabled && !item->is_rtcp &&
		     call->isAllocFlagOK() && !call->proc.stopProcessing &&
		     !call->rtp.remove_flag)) {
		packet_s_process_0 *packet = item->packet;
		char *pkt_data = packet->data_();
		u_int32_t pkt_datalen = packet->datalen_();
		if(if_likely(pkt_datalen >= sizeof(RTPFixedHeader) &&
			     IS_RTP(pkt_data, pkt_datalen) && RTP::getVersion(pkt_data) == 2)) {
			RTP *target_stream = call->findRtpStreamSlot(RTP::getSSRC(pkt_data), packet->source_(), packet->dest_());
			if(if_likely(target_stream != NULL)) {
				bool will_save_graph = ((call->flags & FLAG_SAVEGRAPH) && !sverb.disable_save_graph);
				slot->target_stream = target_stream;
				slot->remove_generation = call->rtp.remove_generation;
				slot->save_graph = will_save_graph;
				target_stream->prefetchHotState(will_save_graph);
			}
		}
	}
	#else
	(void)read_rtp_enabled;
	#endif
}

inline void rtp_read_thread::prefetchStreamTargets(Call *call, sPrefetchSlot *slot, bool use_fix1, bool use_fix2, bool use_adapt) {
	#if not EXPERIMENTAL_LITE_RTP_MOD
	RTP *target_stream = slot->target_stream;
	if(if_likely(target_stream != NULL && call->rtp.remove_generation == slot->remove_generation)) {
		if(if_unlikely(slot->save_graph)) {
			FileZipHandler *graph_handler = target_stream->graph.getFileZipHandler();
			slot->graph_handler = graph_handler;
			if(graph_handler) {
				graph_handler->prefetchHeader();
			}
		}
		#if not EXPERIMENTAL_SUPPRESS_AST_CHANNELS
		if(if_unlikely(use_fix1 || use_fix2 || use_adapt)) {
			target_stream->prefetchJitterbufferChannels(use_fix1, use_fix2, use_adapt);
		}
		#else
		(void)use_fix1;
		(void)use_fix2;
		(void)use_adapt;
		#endif
	}
	#else
	(void)call;
	(void)slot;
	(void)use_fix1;
	(void)use_fix2;
	(void)use_adapt;
	#endif
}

inline void rtp_read_thread::prefetchGraphWriteBuffer(Call *call, sPrefetchSlot *slot) {
	#if not EXPERIMENTAL_LITE_RTP_MOD
	if(if_unlikely(slot->graph_handler != NULL &&
		       call->rtp.remove_generation == slot->remove_generation &&
		       slot->target_stream->graph.getFileZipHandler() == slot->graph_handler)) {
		slot->graph_handler->prefetchWriteBuffer();
	}
	#else
	(void)call;
	(void)slot;
	#endif
}

void rtp_read_thread::processBatch(batch_packet_rtp *batch, sBatchBlockUnlock *batch_unlock) {
	unsigned count = batch->count;
	if(if_unlikely(count == 0 || is_readend())) {
		return;
	}
	extern int opt_rtp_check_timestamp;
	extern int opt_jitterbuffer_f1;
	extern int opt_jitterbuffer_f2;
	extern int opt_jitterbuffer_adapt;
	const bool check_ifname = (sverb.read_rtp || opt_rtp_check_timestamp);
	if(if_unlikely(count == 1)) {
		processPacketItem(&batch->batch[0], NULL, batch_unlock, check_ifname);
		return;
	}
	const bool save_packet_allowed = !sverb.disable_save_packet;
	const bool allow_pcap_prefetch = save_packet_allowed && !opt_norecord_header && !opt_norecord_dtmf;
	const bool read_rtp_enabled = !sverb.disable_read_rtp;
	const bool pcap_split = enable_pcap_split;
	const bool use_fix1 = (opt_jitterbuffer_f1 > 0);
	const bool use_fix2 = (opt_jitterbuffer_f2 > 0);
	const bool use_adapt = (opt_jitterbuffer_adapt > 0);

	// Rolling 5-stage software pipeline across the batch:
	//   step+0: packet CL 0..2, CallBranch, Call hot cache lines
	//   step+1: RTP/IP payload, pcap_pkthdr, pcap FileZipHandler header
	//   step+2: pcap write buffer, inline SSRC match -> RTP hot state
	//   step+3: graph FileZipHandler header, active jitterbuffer channels
	//   step+4: graph FileZipHandler write buffer
	//   step+5: processPacketItem with all dependent cache lines in L1D
	static const unsigned PIPELINE_DEPTH = 5;
	static const unsigned PIPELINE_RING_SIZE = 8;
	static const unsigned PIPELINE_RING_MASK = PIPELINE_RING_SIZE - 1;
	sPrefetchSlot slots[PIPELINE_RING_SIZE];
	rtp_packet_pcap_queue *items = batch->batch;
	unsigned total_steps = count + PIPELINE_DEPTH;
	for(unsigned step = 0; step < total_steps; step++) {
		if(if_unlikely(is_readend())) {
			break;
		}
		if(if_likely(step < count)) {
			prefetchPacketCall(&items[step], save_packet_allowed, pcap_split);
		}
		if(if_likely(step >= 1 && step - 1 < count)) {
			unsigned idx = step - 1;
			prefetchPacketPayload(&items[idx], &slots[idx & PIPELINE_RING_MASK], allow_pcap_prefetch, pcap_split);
		}
		if(if_likely(step >= 2 && step - 2 < count)) {
			unsigned idx = step - 2;
			prefetchStreamState(&items[idx], &slots[idx & PIPELINE_RING_MASK], read_rtp_enabled, pcap_split);
		}
		if(if_likely(step >= 3 && step - 3 < count)) {
			unsigned idx = step - 3;
			prefetchStreamTargets(items[idx].call, &slots[idx & PIPELINE_RING_MASK], use_fix1, use_fix2, use_adapt);
		}
		if(if_likely(step >= 4 && step - 4 < count)) {
			unsigned idx = step - 4;
			prefetchGraphWriteBuffer(items[idx].call, &slots[idx & PIPELINE_RING_MASK]);
		}
		if(if_likely(step >= PIPELINE_DEPTH)) {
			unsigned idx = step - PIPELINE_DEPTH;
			sPrefetchSlot *slot = &slots[idx & PIPELINE_RING_MASK];
			RTP *hint_rtp = slot->target_stream;
			#if not EXPERIMENTAL_LITE_RTP_MOD
			if(if_unlikely(hint_rtp && items[idx].call->rtp.remove_generation != slot->remove_generation)) {
				hint_rtp = NULL;
			}
			#endif
			processPacketItem(&items[idx], hint_rtp, batch_unlock, check_ifname);
		}
	}
}

void *rtp_read_thread_func(void *arg) {
	extern string opt_sched_pol_rtp_read;
	pthread_set_priority(opt_sched_pol_rtp_read);
	rtp_read_thread *read_thread = (rtp_read_thread*)arg;
	read_thread->threadId = get_unix_tid();
	read_thread->last_use_time_s = getTimeMS_rdtsc() / 1000;
	unsigned long usleepSumTime = 0;
	unsigned long usleepSumTime_lastPush = 0;
	bool locked_add_remove = false;
	while(!is_terminating() && !is_readend()) {
		if(ATOMIC_LOAD(read_thread->qring[read_thread->readit]->used) == 1) {
			rtp_read_thread::batch_packet_rtp *batch = read_thread->qring[read_thread->readit];
			__sync_synchronize();
			unsigned count = batch->count;
			sBatchBlockUnlock batch_unlock;
			if(if_likely(count > 0)) {
				read_thread->last_use_time_s = getTimeMS_rdtsc() / 1000;
			}
			read_thread->processBatch(batch, &batch_unlock);
			batch_unlock.flush();
			batch->count = 0;
			__SYNC_NULL(batch->used);
			__SYNC_INCR(read_thread->readit, read_thread->qring_length);
			read_thread->wake_free.notify();
			usleepSumTime = 0;
			usleepSumTime_lastPush = 0;
		} else {
			if(read_thread->remove_flag &&
				  ((getTimeMS_rdtsc() / 1000) > (read_thread->last_use_time_s + (opt_ipaccount ? 10 : 60)))) {
				lock_add_remove_rtp_threads();
				if(read_thread->remove_flag && !read_thread->calls) {
					locked_add_remove = true;
					break;
				}
				unlock_add_remove_rtp_threads();
				extern unsigned int opt_push_batch_limit_ms;
				if(!opt_t2_boost && read_thread->remove_flag &&
				   (opt_ipaccount || 
				    (usleepSumTime > usleepSumTime_lastPush + opt_push_batch_limit_ms * 1000))) {
					read_thread->push_batch();
					usleepSumTime_lastPush = usleepSumTime;
				}
			}
			// Hybrid spin-then-futex: absorb burst arrivals in ~0.6us, sleep at ~0% CPU when idle
			for(int sp = 0; sp < 16 && ATOMIC_LOAD(read_thread->qring[read_thread->readit]->used) != 1; sp++) {
				__ASM_PAUSE;
			}
			if(ATOMIC_LOAD(read_thread->qring[read_thread->readit]->used) != 1 && !is_terminating() && !is_readend()) {
				uint32_t wake_tok = read_thread->wake_filled.prepare_sleep();
				if(ATOMIC_LOAD(read_thread->qring[read_thread->readit]->used) != 1 && !is_terminating() && !is_readend()) {
					u_int64_t t0 = getTimeUS();
					unsigned int sleep_us = rtp_qring_usleep ? max((unsigned int)rtp_qring_usleep, 5000U) : 5000U;
					read_thread->wake_filled.sleep_if_marked(wake_tok, sleep_us);
					u_int64_t t1 = getTimeUS();
					if(t1 > t0) {
						usleepSumTime += (unsigned long)(t1 - t0);
					}
				} else {
					read_thread->wake_filled.cancel_sleep();
				}
			}
		}
	}
	
	read_thread->wake_free.notify_all();
	if(read_thread->remove_flag) {
		read_thread->remove_flag = false;
		read_thread->last_use_time_s = 0;
		read_thread->calls = 0;
		memset(read_thread->threadPstatData, 0, sizeof(read_thread->threadPstatData));
	}
	read_thread->thread = 0;
	read_thread->threadId = 0;
	
	if(locked_add_remove) {
		unlock_add_remove_rtp_threads();
	}
	
	if(verbosity) {
		syslog(LOG_NOTICE, "end rtp thread %i", read_thread->threadNum);
	}
	
	return NULL;
}

static volatile u_int32_t last_rtp_read_thread_operation_at = 0;

bool add_rtp_read_thread() {
	extern int num_threads_start;
	extern int num_threads_max;
	extern volatile int num_threads_active;
	if(num_threads_start == num_threads_max) {
		return(false);
	}
	bool rslt = false;
	lock_add_remove_rtp_threads();
	if(is_enable_rtp_threads() &&
	   num_threads_active > 0 && num_threads_max > 0 &&
	   num_threads_active < num_threads_max) {
		rtp_threads[num_threads_active].remove_flag = false;
		if(!rtp_threads[num_threads_active].threadId) {
			rtp_threads[num_threads_active].threadId = -1;
			rtp_threads[num_threads_active].alloc_qring();
			vm_pthread_create_autodestroy("rtp read",
						      &(rtp_threads[num_threads_active].thread), NULL, rtp_read_thread_func, (void*)&rtp_threads[num_threads_active], __FILE__, __LINE__);
			rslt = true;
		}
		__SYNC_INC(num_threads_active);
		last_rtp_read_thread_operation_at = getTimeS_rdtsc();
	}
	unlock_add_remove_rtp_threads();
	return(rslt);
}

bool set_remove_rtp_read_thread() {
	extern int num_threads_start;
	extern int num_threads_max;
	extern volatile int num_threads_active;
	if(num_threads_start == num_threads_max) {
		return(false);
	}
	bool rslt = false;
	lock_add_remove_rtp_threads();
	if(is_enable_rtp_threads() &&
	   num_threads_active > 1 &&
	   (num_threads_active == num_threads_max ||
	    (!rtp_threads[num_threads_active].remove_flag &&
	     !rtp_threads[num_threads_active].threadId)) &&
	   last_rtp_read_thread_operation_at + 60 < getTimeS_rdtsc()) {
		rtp_threads[num_threads_active - 1].remove_flag = true;
		__SYNC_DEC(num_threads_active);
		last_rtp_read_thread_operation_at = getTimeS_rdtsc();
		rslt = true;
	}
	unlock_add_remove_rtp_threads();
	return(rslt);
}

int get_index_rtp_read_thread_min_size() {
	lock_add_remove_rtp_threads();
	extern volatile int num_threads_active;
	size_t minSize = 0;
	int minSizeIndex = -1;
	for(int i = 0; i < num_threads_active; i++) {
		if(rtp_threads[i].threadId > 0 && !rtp_threads[i].remove_flag) {
			size_t size = rtp_threads[i].qring_size();
			if(minSizeIndex == -1 || minSize > size) {
				minSizeIndex = i;
				minSize = size;
			}
		}
	}
	unlock_add_remove_rtp_threads();
	return(minSizeIndex);
}

int get_index_rtp_read_thread_min_calls() {
	lock_add_remove_rtp_threads();
	extern volatile int num_threads_active;
	size_t minCalls = 0;
	int minCallsIndex = -1;
	for(int i = 0; i < num_threads_active; i++) {
		if(rtp_threads[i].threadId > 0 && !rtp_threads[i].remove_flag) {
			u_int32_t calls = rtp_threads[i].calls;
			if(minCallsIndex == -1 || minCalls > calls) {
				minCallsIndex = i;
				minCalls = calls;
			}
		}
	}
	if(minCallsIndex >= 0) {
		__SYNC_INC(rtp_threads[minCallsIndex].calls);
	}
	unlock_add_remove_rtp_threads();
	return(minCallsIndex);
}

int get_index_rtp_read_thread_min_cpu() {
	lock_add_remove_rtp_threads();
	extern volatile int num_threads_active;
	size_t minCpu = 0;
	int minCpuIndex = -1;
	for(int i = 0; i < num_threads_active; i++) {
		if(rtp_threads[i].threadId > 0 && !rtp_threads[i].remove_flag) {
			double cpu = rtp_threads[i].cpu;
			if(cpu > 120) {
				minCpuIndex = -1;
				break;
			}
			if(minCpuIndex == -1 || minCpu > cpu) {
				minCpuIndex = i;
				minCpu = cpu;
			}
		}
	}
	if(minCpuIndex >= 0) {
		__SYNC_INC(rtp_threads[minCpuIndex].calls);
	}
	unlock_add_remove_rtp_threads();
	return(minCpuIndex);
}

int get_index_rtp_rd_thread_min_calls() {
	ProcessRtpPacket::lockAddRtpRdThread();
	if(process_rtp_packets_distribute_threads_use == 0) {
		ProcessRtpPacket::unlockAddRtpRdThread();
		return(-1);
	} else if(process_rtp_packets_distribute_threads_use == 1) {
		processRtpPacketDistribute[0]->incCalls();
		ProcessRtpPacket::unlockAddRtpRdThread();
		return(0);
	} 
	size_t minCalls = 0;
	int minCallsIndex = -1;
	for(int i = 0; i < process_rtp_packets_distribute_threads_use; i++) {
		u_int32_t calls = processRtpPacketDistribute[i]->getCalls();
		if(minCallsIndex == -1 || minCalls > calls) {
			minCallsIndex = i;
			minCalls = calls;
		}
	}
	if(minCallsIndex >= 0) {
		processRtpPacketDistribute[minCallsIndex]->incCalls();
	}
	ProcessRtpPacket::unlockAddRtpRdThread();
	return(minCallsIndex);
}

double get_rtp_sum_cpu_usage(double *max, double *min, int pstatDataIndex) {
	extern int num_threads_max;
	extern volatile int num_threads_active;
	if(max) {
		*max = 0;
	}
	if(min) {
		*min = -1;
	}
	if(is_enable_rtp_threads() &&
	   num_threads_active > 0 && num_threads_max > 0) {
		bool set = false;
		double sum = 0;
		lock_add_remove_rtp_threads();
		int _num_threads_active = num_threads_active;
		unlock_add_remove_rtp_threads();
		for(int i = 0; i < _num_threads_active; i++) {
			if(rtp_threads[i].threadId) {
				if(rtp_threads[i].threadPstatData[pstatDataIndex][0].cpu_total_time) {
					rtp_threads[i].threadPstatData[pstatDataIndex][1] = rtp_threads[i].threadPstatData[pstatDataIndex][0];
				}
				pstat_get_data(rtp_threads[i].threadId, rtp_threads[i].threadPstatData[pstatDataIndex]);
				double ucpu_usage, scpu_usage;
				if(rtp_threads[i].threadPstatData[pstatDataIndex][0].cpu_total_time && rtp_threads[i].threadPstatData[pstatDataIndex][1].cpu_total_time) {
					pstat_calc_cpu_usage_pct(
						&rtp_threads[i].threadPstatData[pstatDataIndex][0], &rtp_threads[i].threadPstatData[pstatDataIndex][1],
						&ucpu_usage, &scpu_usage);
					if(pstatDataIndex == 1) {
						rtp_threads[i].cpu = ucpu_usage + scpu_usage;
					}
					sum += ucpu_usage + scpu_usage;
					if(max && ucpu_usage + scpu_usage > *max) {
						*max = ucpu_usage + scpu_usage;
					}
					if(max && (*min == -1 || ucpu_usage + scpu_usage < *min)) {
						*min = ucpu_usage + scpu_usage;
					}
					set = true;
				} else {
					if(min) {
						*min = 0;
					}
				}
			}
		}
		return(set ? sum : -1);
	} else {
		return(-1);
	}
}

string get_rtp_threads_cpu_usage(int pstatDataIndex, bool callPstat) {
	extern int num_threads_max;
	extern volatile int num_threads_active;
	if(is_enable_rtp_threads() &&
	   num_threads_active > 0 && num_threads_max > 0) {
		ostringstream outStr;
		outStr << fixed;
		int counter = 0;
		lock_add_remove_rtp_threads();
		int _num_threads_active = num_threads_active;
		unlock_add_remove_rtp_threads();
		for(int i = 0; i < _num_threads_active; i++) {
			if(rtp_threads[i].threadId) {
				if(callPstat) {
					if(rtp_threads[i].threadPstatData[pstatDataIndex][0].cpu_total_time) {
						rtp_threads[i].threadPstatData[pstatDataIndex][1] = rtp_threads[i].threadPstatData[pstatDataIndex][0];
					}
					pstat_get_data(rtp_threads[i].threadId, rtp_threads[i].threadPstatData[pstatDataIndex]);
				}
				double ucpu_usage, scpu_usage;
				if(rtp_threads[i].threadPstatData[pstatDataIndex][0].cpu_total_time && rtp_threads[i].threadPstatData[pstatDataIndex][1].cpu_total_time) {
					pstat_calc_cpu_usage_pct(
						&rtp_threads[i].threadPstatData[pstatDataIndex][0], &rtp_threads[i].threadPstatData[pstatDataIndex][1],
						&ucpu_usage, &scpu_usage);
					if(counter) {
						outStr << ';';
					}
					outStr << setprecision(1) << (ucpu_usage + scpu_usage) << '%';
					outStr << 'r' << rtp_threads[i].qring_size();
					outStr << 'c' << rtp_threads[i].calls;
					++counter;
				}
			}
		}
		return(outStr.str());
	} else {
		return("");
	}
}

struct s_detect_callerd {
	inline string &called() {
		return(!called_uri.empty() && opt_destination_number_mode == 2 ? called_uri : called_to);
	}
	inline string &called_domain() {
		return(!called_domain_uri.empty() && opt_destination_number_mode == 2 ? called_domain_uri : called_domain_to);
	}
	inline string branch_to_key() {
		return((opt_call_branches_find_by_called_number ?
			 ((opt_destination_number_mode == 2 && !called_uri.empty()) || called_to.empty() ?
			  called_uri :
			  called_to) :
			 "") + 
		       (opt_call_branches_find_by_called_number && opt_call_branches_find_by_called_domain ?
			 "@" :
			 "") +
		       (opt_call_branches_find_by_called_domain ?
			 ((opt_destination_number_mode == 2 && !called_domain_uri.empty()) || called_domain_to.empty() ?
			   called_domain_uri :
			   called_domain_to) :
			 ""));
	}
	inline string branch_to_key_by_to() {
		string key_to = (opt_call_branches_find_by_called_number ?
				  called_to :
				  "") +
				(opt_call_branches_find_by_called_number && opt_call_branches_find_by_called_domain ?
				  "@" :
				  "") +
				(opt_call_branches_find_by_called_domain ?
				  called_domain_to :
				  "");
		if(key_to.empty() || key_to == "@" || key_to == branch_to_key()) {
			return("");
		}
		return(key_to);
	}
	inline void __smart_norm_called_number(string &number, string *rslt) {
		if(number.length() > 2 && number[0] == '0' && number[1] == '0') {
			*rslt = number.substr(2);
		} else if(number.length() > 1 && number[0] == '+') {
			*rslt = number.substr(1);
		} else {
			*rslt = number;
		}
	}
	inline unsigned __smart_cmp_called_number(string &number_short, string &number_long) {
		if(number_short.length() < max(number_long.length() / 2, (size_t)6)) {
			return(0);
		}
		if(number_long.find(number_short) != string::npos) {
			return((unsigned)number_short.length());
		}
		return(0);
	}
	inline unsigned _smart_cmp_called_number(string &number1, string &number2) {
		if(number1.empty() || number2.empty()) {
			return(0);
		}
		if(number1 == number2) {
			return((unsigned)number1.length());
		}
		string norm1, norm2;
		__smart_norm_called_number(number1, &norm1);
		__smart_norm_called_number(number2, &norm2);
		if(norm1 == norm2) {
			return((unsigned)norm1.length());
		}
		return(norm1.length() < norm2.length() ?
			__smart_cmp_called_number(norm1, norm2) :
			__smart_cmp_called_number(norm2, norm1));
	}
	inline unsigned smart_cmp_called_number(CallBranch *c_branch) {
		unsigned rslt = _smart_cmp_called_number(this->called_to, c_branch->called_to);
		unsigned cmp = _smart_cmp_called_number(this->called_uri, c_branch->called_uri);
		if(cmp > rslt) {
			rslt = cmp;
		}
		cmp = _smart_cmp_called_number(this->called_to, c_branch->called_uri);
		if(cmp > rslt) {
			rslt = cmp;
		}
		cmp = _smart_cmp_called_number(this->called_uri, c_branch->called_to);
		if(cmp > rslt) {
			rslt = cmp;
		}
		return(rslt);
	}
	inline bool _smart_cmp_called_domain(string &domain1, string &domain2) {
		return(!domain1.empty() && domain1 == domain2);
	}
	inline bool smart_cmp_called_domain(CallBranch *c_branch) {
		return(_smart_cmp_called_domain(this->called_domain_to, c_branch->called_domain_to) ||
		       _smart_cmp_called_domain(this->called_domain_uri, c_branch->called_domain_uri) ||
		       _smart_cmp_called_domain(this->called_domain_to, c_branch->called_domain_uri) ||
		       _smart_cmp_called_domain(this->called_domain_uri, c_branch->called_domain_to));
	}
	string caller;
	string called_to;
	string called_uri;
	string caller_domain;
	string called_domain_to;
	string called_domain_uri;
	string caller_tag;
	string called_tag_to;
	string callername;
};

inline void detect_callerd(packet_s_process *packetS, int sip_method, s_detect_callerd *data) {
	
	bool anonymous_useRemotePartyID = false;
	bool anonymous_usePPreferredIdentity = false;
	bool anonymous_usePAssertedIdentity = false;
	bool anonymous_useFrom = false;
	bool caller_useRemotePartyID = false;
	bool caller_usePPreferredIdentity = false;
	bool caller_usePAssertedIdentity = false;
	bool caller_useFrom = false;
	
	// caller number
	
	if (opt_ppreferredidentity || opt_remotepartyid || opt_passertedidentity) {
		if (opt_remotepartypriority && opt_remotepartyid) {
			//Caller number is taken from headers (in this order) Remote-Party-ID,P-Asserted-Identity,P-Preferred-Identity,From,F
			if(!get_sip_peername(packetS, "\nRemote-Party-ID:", NULL, &data->caller, ppntt_remote_party, ppndt_caller) &&
			  data->caller[0] != '\0') {
				caller_useRemotePartyID = true;
			} else {
				if(opt_passertedidentity && !get_sip_peername(packetS, "\nP-Asserted-Identity:", NULL, &data->caller, ppntt_asserted_identity, ppndt_caller) &&
				  data->caller[0] != '\0') {
					caller_usePAssertedIdentity = true;
				} else {
					if(opt_ppreferredidentity && !get_sip_peername(packetS, "\nP-Preferred-Identity:", NULL, &data->caller, ppntt_preferred_identity, ppndt_caller) &&
					  data->caller[0] != '\0') {
						caller_usePPreferredIdentity = true;
					} else {
						caller_useFrom = true;
						get_sip_peername(packetS, "\nFrom:", "\nf:", &data->caller, ppntt_from, ppndt_caller);
					}
				}
			}
		} else {
			//Caller number is taken from headers (in this order) P-Asserted-Identity, P-Preferred-Identity, Remote-Party-ID,From, F
			if(opt_passertedidentity && !get_sip_peername(packetS, "\nP-Asserted-Identity:", NULL, &data->caller, ppntt_asserted_identity, ppndt_caller) &&
			  data->caller[0] != '\0') {
				caller_usePAssertedIdentity = true;
			} else {
				if(opt_ppreferredidentity && !get_sip_peername(packetS, "\nP-Preferred-Identity:", NULL, &data->caller, ppntt_preferred_identity, ppndt_caller) &&
				  data->caller[0] != '\0') {
					caller_usePPreferredIdentity = true;
				} else {
					if(opt_remotepartyid && !get_sip_peername(packetS, "\nRemote-Party-ID:", NULL, &data->caller, ppntt_remote_party, ppndt_caller) &&
					  data->caller[0] != '\0') {
						caller_useRemotePartyID = true;
					} else {
						caller_useFrom =  true;
						get_sip_peername(packetS, "\nFrom:", "\nf:", &data->caller, ppntt_from, ppndt_caller);
					}
				}
			}
		}
	} else {
		//Caller is taken from header From , F
		caller_useFrom =  true;
		get_sip_peername(packetS, "\nFrom:", "\nf:", &data->caller, ppntt_from, ppndt_caller);
	}

	if(caller_useFrom && !strcasecmp(data->caller.c_str(), "anonymous")) {
		//if caller is anonymous
		string _caller;
		if(opt_remotepartypriority && !get_sip_peername(packetS, "\nRemote-Party-ID:", NULL, &_caller, ppntt_remote_party, ppndt_caller) &&
		   !_caller.empty()) {
			data->caller = _caller;
			anonymous_useRemotePartyID = true;
		} else {
			if(opt_passertedidentity && !get_sip_peername(packetS, "\nP-Asserted-Identity:", NULL, &_caller, ppntt_asserted_identity, ppndt_caller) &&
			   !_caller.empty()) {
				data->caller = _caller;
				anonymous_usePAssertedIdentity = true;
			} else {
				if(opt_ppreferredidentity && !get_sip_peername(packetS, "\nP-Preferred-Identity:", NULL, &_caller, ppntt_preferred_identity, ppndt_caller) &&
				   !_caller.empty()) {
					data->caller = _caller;
					anonymous_usePPreferredIdentity = true;
				} else {
					if(!opt_remotepartypriority && !get_sip_peername(packetS, "\nRemote-Party-ID:", NULL, &_caller, ppntt_remote_party, ppndt_caller) &&
					   !_caller.empty()) {
						data->caller = _caller;
						anonymous_useRemotePartyID = true;
					} else {
						anonymous_useFrom = true;
					}
				}
			}
		}
		if(!anonymous_useFrom) {
			caller_useFrom = false;
		}
	}

	// called number
	
	bool parse_from_uri = opt_destination_number_mode == 2 || 
			      isSendCallInfoReady() || 
			      opt_conference_processing || 
			      (opt_call_branches && opt_call_branches_find_smart);
	
	get_sip_peername(packetS, "\nTo:", "\nt:", &data->called_to, ppntt_to, ppndt_called);
	if(sip_method == INVITE && parse_from_uri) {
		get_sip_peername(packetS, "INVITE ", NULL, &data->called_uri, ppntt_invite, ppndt_called);
	}
	
	// caller domain 
	
	if(anonymous_useFrom || caller_useFrom) {
		get_sip_domain(packetS, "\nFrom:", "\nf:", &data->caller_domain, ppntt_from, ppndt_caller_domain);
	} else {
		if(anonymous_useRemotePartyID || caller_useRemotePartyID) {
			get_sip_domain(packetS, "\nRemote-Party-ID:", NULL, &data->caller_domain, ppntt_remote_party, ppndt_caller_domain);
		} else {
			if (anonymous_usePPreferredIdentity || caller_usePPreferredIdentity) {
				get_sip_domain(packetS, "\nP-Preferred-Identity:", NULL, &data->caller_domain, ppntt_preferred_identity, ppndt_caller_domain);
			} else {
				if (anonymous_usePAssertedIdentity || caller_usePAssertedIdentity) {
					get_sip_domain(packetS, "\nP-Asserted-Identity:", NULL, &data->caller_domain, ppntt_asserted_identity, ppndt_caller_domain);
				}
			}
		}
	}

	// called domain 
	
	get_sip_domain(packetS, "\nTo:", "\nt:", &data->called_domain_to, ppntt_to, ppndt_called_domain);
	if(sip_method == INVITE && parse_from_uri) {
		get_sip_domain(packetS, "INVITE ", NULL, &data->called_domain_uri, ppntt_invite, ppndt_called_domain);
	}
	
	// callername
	
	if (caller_useFrom) {
		//try from header
		get_sip_peercnam(packetS, "\nFrom:", "\nf:", &data->callername, ppntt_from, ppndt_caller_name);
	} else {
		if (caller_useRemotePartyID) {
			//try Remote-Party-ID
			get_sip_peercnam(packetS, "\nRemote-Party-ID:", NULL, &data->callername, ppntt_remote_party, ppndt_caller_name);
		} else {
			if (caller_usePPreferredIdentity) {
				//try P-Preferred-Identity
				get_sip_peercnam(packetS, "\nP-Preferred-Identity:", NULL, &data->callername, ppntt_preferred_identity, ppndt_caller_name);
			} else {
				if (caller_usePAssertedIdentity) {
					//try P-Asserted-Identity
					get_sip_peercnam(packetS,  "\nP-Asserted-Identity:", NULL, &data->callername, ppntt_asserted_identity, ppndt_caller_name);
				} else {
					if(anonymous_useRemotePartyID || anonymous_usePPreferredIdentity || anonymous_usePAssertedIdentity) {
						data->callername = "anonymous";
					}
				}
			}
		}
	}
	
	get_sip_peertag(packetS, "\nFrom:", "\nf:", &data->caller_tag, ppntt_from, ppndt_caller_tag);
	get_sip_peertag(packetS, "\nTo:", "\nt:", &data->called_tag_to, ppntt_to, ppndt_called_tag);
	
}

inline void detect_to_uri(packet_s_process *packetS, char *to_uri, unsigned to_uri_length, bool *detected) {
	if((packetS->sip_method == INVITE || packetS->sip_method == MESSAGE) &&
	   (!detected || !*detected)) {
		get_sip_peername(packetS, packetS->sip_method == MESSAGE ? "MESSAGE " : "INVITE ", NULL,
				 to_uri, to_uri_length,
				 packetS->sip_method == MESSAGE ? ppntt_message : ppntt_invite, ppndt_called);
		if(detected) {
			*detected = true;
		}
	}
}

inline void detect_to(packet_s_process *packetS, char *to, unsigned to_length, bool *detected) {
	if(!detected || !*detected) {
		get_sip_peername(packetS, "\nTo:", "\nt:", to, to_length, ppntt_to, ppndt_called);
		if(detected) {
			*detected = true;
		}
	}
}

void detect_to_extern(packet_s_process *packetS, char *to, unsigned to_length, bool *detected) {
	detect_to(packetS, to, to_length, detected);
}

inline void detect_domain_to_uri(packet_s_process *packetS, char *domain_to_uri, unsigned domain_to_uri_length, bool *detected) {
	if((packetS->sip_method == INVITE || packetS->sip_method == MESSAGE) &&
	   (!detected || !*detected)) {
		get_sip_domain(packetS, packetS->sip_method == MESSAGE ? "MESSAGE " : "INVITE ", NULL,
			       domain_to_uri, domain_to_uri_length,
			       packetS->sip_method == MESSAGE ? ppntt_message : ppntt_invite, ppndt_called_domain);
		if(detected) {
			*detected = true;
		}
	}
}

inline void detect_domain_to(packet_s_process *packetS, char *domain_to, unsigned domain_to_length, bool *detected) {
	if(!detected || !*detected) {
		get_sip_domain(packetS, "\nTo:", "\nt:", domain_to, domain_to_length, ppntt_to, ppndt_called_domain);
		if(detected) {
			*detected = true;
		}
	}
}

void detect_domain_to_extern(packet_s_process *packetS, char *domain_to, unsigned domain_to_length, bool *detected) {
	detect_domain_to(packetS, domain_to, domain_to_length, detected);
}

inline void detect_branch(packet_s_process *packetS, char *branch, unsigned branch_length, bool *detected) {
	if(!detected || !*detected) {
		get_sip_branch(packetS, "via:", branch, branch_length);
		if(detected) {
			*detected = true;
		}
	}
}

void detect_branch_extern(packet_s_process *packetS, char *branch, unsigned branch_length, bool *detected) {
	detect_branch(packetS, branch, branch_length, detected);
}

inline unsigned int setCallFlags(unsigned long int flags, sNatAliases **nat_aliases,
				 vmIP ip_src, vmIP ip_dst,
				 const char *caller, const char *called,
				 const char *caller_domain, const char *called_domain,
				 ParsePacket::ppContentsX *parseContents,
				 int sensor_id,
				 bool reconfigure) {
	unsigned long int flags_old = flags;
	string nat_aliases_str_old = "";
	cFilters::applyReload();
	IPfilter::add_call_flags(&flags, nat_aliases, ip_src, ip_dst, sensor_id, reconfigure);
	if(sverb.dump_call_flags) {
		if(flags != flags_old) {
			cout << "set flags for ip " << ip_src.getString() << " -> " << ip_dst.getString() << " : " << printCallFlags(flags) << endl;
			flags_old = flags;
		}
		if(nat_aliases && *nat_aliases && (*nat_aliases)->isSet()) {
			string nat_aliases_str = (*nat_aliases)->getString("; ");
			if(nat_aliases_str != nat_aliases_str_old) {
				cout << "nat_aliases for ip " << ip_src.getString() << " -> " << ip_dst.getString() << " : ";
				cout << nat_aliases_str << endl;
				nat_aliases_str_old = nat_aliases_str;
			}
		}
	}
	TELNUMfilter::add_call_flags(&flags, nat_aliases, caller, called, sensor_id, reconfigure);
	if(sverb.dump_call_flags) {
		if(flags != flags_old) {
			cout << "set flags for number " << caller << " -> " << called << " : " << printCallFlags(flags) << endl;
			flags_old = flags;
		}
		if(nat_aliases && *nat_aliases && (*nat_aliases)->isSet()) {
			string nat_aliases_str = (*nat_aliases)->getString("; ");
			if(nat_aliases_str != nat_aliases_str_old) {
				cout << "nat_aliases for number " << caller << " -> " << called << " : ";
				cout << nat_aliases_str << endl;
				nat_aliases_str_old = nat_aliases_str;
			}
		}
	}
	DOMAINfilter::add_call_flags(&flags, nat_aliases, caller_domain, called_domain, sensor_id, reconfigure);
	if(sverb.dump_call_flags) {
		if(flags != flags_old) {
			cout << "set flags for domain " << caller_domain << " -> " << called_domain << " : " << printCallFlags(flags) << endl;
			flags_old = flags;
		}
		if(nat_aliases && *nat_aliases && (*nat_aliases)->isSet()) {
			string nat_aliases_str = (*nat_aliases)->getString("; ");
			if(nat_aliases_str != nat_aliases_str_old) {
				cout << "nat_aliases for domain " << caller_domain << " -> " << called_domain << " : ";
				cout << nat_aliases_str << endl;
				nat_aliases_str_old = nat_aliases_str;
			}
		}
	}
	SIP_HEADERfilter::add_call_flags(parseContents, &flags, nat_aliases, sensor_id, reconfigure);
	if(sverb.dump_call_flags) {
		if(flags != flags_old) {
			cout << "set flags for headers : " << printCallFlags(flags) << endl;
			flags_old = flags;
		}
		if(nat_aliases && *nat_aliases && (*nat_aliases)->isSet()) {
			string nat_aliases_str = (*nat_aliases)->getString("; ");
			if(nat_aliases_str != nat_aliases_str_old) {
				cout << "nat_aliases for headers : ";
				cout << nat_aliases_str << endl;
				nat_aliases_str_old = nat_aliases_str;
			}
		}
	}
	return(flags);
}

static inline void process_packet__parse_custom_headers(Call *call, CallBranch *c_branch, packet_s_process *packetS);
void process_ua(CallBranch *c_branch, packet_s_process *packetS, bool called_side, bool is_register = false);

inline bool init_call_branch(Call *call, CallBranch *c_branch, packet_s_process *packetS, int sip_method, s_detect_callerd *data_callerd) {

	call->setSipcallerip(c_branch, packetS->saddr_(), packetS->saddr_(true), packetS->header_ip_protocol(true), packetS->source_(), packetS->get_callid());
	call->setSipcalledip(c_branch, packetS->daddr_(), packetS->daddr_(true), packetS->header_ip_protocol(true), packetS->dest_(), packetS->get_callid());
	c_branch->lastsipcallerip = packetS->saddr_();
	c_branch->lastsrcip = packetS->saddr_();
	c_branch->lastdstip = packetS->daddr_();
	c_branch->lastsrcport = packetS->source_();
	c_branch->vlan_first = packetS->pid.vlan;

	if(sip_method == INVITE or sip_method == REGISTER or sip_method == MESSAGE) {
		char *s;
		unsigned long l;
		//geolocation 
		s = gettag_sip(packetS, "\nGeoPosition:", &l);
		if(l && l < 255) {
			char buf[255];
			memcpy(buf, s, l);
			buf[l] = '\0';
			if(verbosity > 2)
				syslog(LOG_NOTICE, "Seen GeoPosition header: [%s]\n", buf);
			call->sip.geoposition = buf;
		}

		c_branch->caller = data_callerd->caller;
		c_branch->called_to = data_callerd->called_to;
		c_branch->called_uri = data_callerd->called_uri;
		c_branch->caller_domain = data_callerd->caller_domain;
		c_branch->called_domain_to = data_callerd->called_domain_to;
		c_branch->called_domain_uri = data_callerd->called_domain_uri;
		c_branch->caller_tag = data_callerd->caller_tag;
		c_branch->called_tag_to = data_callerd->called_tag_to;
		c_branch->callername = data_callerd->callername;
		process_ua(c_branch, packetS, false, sip_method == REGISTER);

		if (opt_sipalg_detect) {
			char via_ip_hostname[100];
			if (!get_sip_via_ip_hostname(packetS, via_ip_hostname, sizeof(via_ip_hostname))) {
				vmIP via_ip;
				via_ip.setFromString(via_ip_hostname);
				if(via_ip == c_branch->sipcallerip[0]) {
					c_branch->is_sipalg_detected = true;
				}
			}
		}
		
		if(sip_method == REGISTER) {	
			// destroy all REGISTER from memory within 30 seconds 
			call->set_destroy_call_at(packetS->getTime_s(), opt_register_timeout);

			if(packetS->cseq.is_set()) {
				if(!call->reg.reg_request_us[packetS->cseq.number]) {
					call->reg.reg_request_us[packetS->cseq.number] = packetS->getTimeUS();
				}

/*				//Parse ether header for src mac else 0
				if(packetS->dlt == DLT_EN10MB) {
					ether_header *header_eth;
					u_int header_ip_offset;
					int protocol;
					u_int16_t vlan;
					parseEtherHeader(packetS->dlt, (u_char*)packetS->packet,
							 &header_eth, NULL,
							 header_ip_offset, protocol, vlan);
					call->regsrcmac = (convert_srcmac_ll(header_eth));
					//syslog(LOG_NOTICE,"srcmac from first register: [%llu]\n", call->regsrcmac);
				}
				//End parse ether header
*/			}

			// copy contact num <sip:num@domain>
			get_sip_peername(packetS, "\nContact:", "\nm:", &c_branch->contact_num, ppntt_contact, ppndt_contact);
			// copy contact domain <sip:num@domain>
			get_sip_domain(packetS, "\nContact:", "\nm:", &c_branch->contact_domain, ppntt_contact, ppndt_contact_domain);

			// copy Authorization
			for(int pass_authorization = 0; pass_authorization < 2; pass_authorization++) {
				s = gettag_sip(packetS, pass_authorization == 0 ? "\nAuthorization:" : "\nProxy-Authorization:", &l);
				if(s) {
					get_value_stringkeyval(s, packetS->datalen_() - (s - packetS->data_()), "username=\"", &c_branch->digest_username);
					get_value_stringkeyval(s, packetS->datalen_() - (s - packetS->data_()), "realm=\"", &c_branch->digest_realm);
					break;
				}
			}
			
			// get expires header
			s = gettag_sip(packetS, "\nExpires:", &l);
			if(s) {
				char buf[32];
				unsigned len = MIN(l, sizeof(buf) - 1);
				memcpy(buf, s, len);
				buf[len] = '\0';
				call->reg.register_expires = atoi(buf);
			}
			// the expire can be also in contact header Contact: 79438652 <sip:6600006@192.168.10.202:1026>;expires=240
			get_expires_from_contact(packetS, NULL, &call->reg.register_expires, NULL);
/*
			syslog(LOG_NOTICE, "contact_num[%s] contact_domain[%s] from_num[%s] from_name[%s] from_domain[%s] digest_username[%s] digest_realm[%s] expires[%d]\n", 
				call->contact_num, call->contact_domain, call->caller, call->callername, call->caller_domain, 
				call->digest_username, call->digest_realm, call->register_expires);
*/
			if(packetS->pflags.get_tcp()) {
				u_int32_t seq = packetS->tcp_seq();
				if(seq) {
					extern Registers registers;
					if(enable_register_engine && registers.existsDuplTcpSeqInRegOK(call, seq)) {
						if(sverb.dump_sip) {
							cout << " - skip duplicate tcp seq " << seq
							     << " in register " << call->id.call_id << endl;
						}
						((Calltable*)calltable)->lock_registers_listMAP();
						map<string, Call*>::iterator registerMAPIT = ((Calltable*)calltable)->registers_listMAP.find(call->id.call_id);
						bool erased = false;
						if(registerMAPIT != ((Calltable*)calltable)->registers_listMAP.end() && registerMAPIT->second == call) {
							((Calltable*)calltable)->registers_listMAP.erase(registerMAPIT);
							erased = true;
						}
						((Calltable*)calltable)->unlock_registers_listMAP();
						if(erased) {
							call->proc.stopProcessing = true;
							call->lifecycle.stopProcessingAt_s = getTimeS_rdtsc();
							call->getPcap()->close();
							call->getPcapSip()->close();
							((Calltable*)calltable)->lock_registers_deletequeue();
							if(!call->lifecycle.push_register_to_registers_queue) {
								call->lifecycle.push_register_to_registers_queue = 1;
								((Calltable*)calltable)->registers_deletequeue.push_back(call);
							}
							((Calltable*)calltable)->unlock_registers_deletequeue();
						}
						return(false);
					}
					call->addRegTcpSeq(seq);
				}
			}
		}
		
		if(sip_method == INVITE) {
			c_branch->seeninvite = true;
#ifdef DEBUG_INVITE
			syslog(LOG_NOTICE, "New call: srcip INET_NTOA[%u] dstip INET_NTOA[%u] From[%s] To[%s] Call-ID[%s]\n", 
				call->sipcallerip, call->sipcalledip, call->caller, call->called, call->fbasename);
#endif
			
		}
		
		if(sip_method == MESSAGE) {
			c_branch->seenmessage = true;
		}
	}
	
	if(packetS->cseq.is_set()) {
		if(sip_method == INVITE) {
			c_branch->invitecseq = packetS->cseq;
		} else if(sip_method == MESSAGE) {
			c_branch->messagecseq = packetS->cseq;
		} else if(sip_method == REGISTER) {
			call->reg.registercseq = packetS->cseq;
		}
	}
	
	#if CALL_DEBUG_RTP
	const char *_caller = "from";
	const char *_called = "to";
	if(sip_method == INVITE &&
	   c_branch->caller.find(_caller) != string::npos &&
	   strstr(call->get_called(c_branch), _called)) {
		call->proc.debug_rtp = true;
		cout << " CALL: " << call->id.call_id << endl;
	}
	#endif
	
	return(true);

}

inline void new_invite_register__set_fbasename(Call *call, packet_s_process *packetS, char *callidstr) {
	if(opt_fbasename_header[0]) {
		char *s;
		unsigned long l;
		s = gettag_sip(packetS, opt_fbasename_header, &l);
		if(l && l < 255) {
			if(l > MAX_FNAME - 1) {
				l = MAX_FNAME - 1;
			}
			strncpy(call->fbasename, s, l);
			call->fbasename[l] = 0;
			return;
		}
	}
	strcpy_null_term(call->fbasename, callidstr);
}

inline void new_invite_register__init_branch(CallBranch *c_branch, Call *call, s_detect_callerd *data_callerd) {
	c_branch->branch_call_id = call->id.call_id;
	c_branch->branch_fbasename = call->fbasename;
	string branch_to_key = (opt_callidmerge_force_separate_branches ? c_branch->branch_call_id + ':' : "") +
			       data_callerd->branch_to_key();
	call->branches.to_map[branch_to_key] = 0;
	if(opt_destination_number_mode == 2) {
		string branch_to_key_by_to = data_callerd->branch_to_key_by_to();
		if(!branch_to_key_by_to.empty()) {
			if(opt_callidmerge_force_separate_branches) {
				branch_to_key_by_to = c_branch->branch_call_id + ':' + branch_to_key_by_to;
			}
			if(call->branches.to_map.find(branch_to_key_by_to) == call->branches.to_map.end()) {
				call->branches.to_map[branch_to_key_by_to] = 0;
			} else if(sverb.call_branches) {
				cout << " * branch secondary (destination number mode 2) to-key collision:"
				     << " call_id: " << call->id.call_id
				     << " key: " << branch_to_key_by_to
				     << endl;
			}
		}
	}
	if(!data_callerd->caller_tag.empty()) {
		call->branches.tag_map[data_callerd->caller_tag] = 0;
	}
	if(!data_callerd->called_tag_to.empty()) {
		call->branches.tag_map[data_callerd->called_tag_to] = 0;
	}
}

inline void new_invite_register__copy_packet_flags(Call *call, packet_s_process *packetS) {
	call->proc.is_ssl = packetS->pflags.is_ssl();
	#if not EXPERIMENTAL_SUPPRESS_AUDIOCODES
	call->proc.is_audiocodes = packetS->audiocodes != NULL;
	#endif
}

inline void new_invite_register__no_record_header(Call *call, packet_s_process *packetS) {
	if(opt_norecord_header) {
		char *s;
		unsigned long l;
		s = gettag_sip(packetS, "\nX-VoipMonitor-norecord:", &l);
		if(s) {
			call->stoprecording();
		}
	}
}

inline void new_invite_register__fraud(Call *call, packet_s_process *packetS) {
	if(opt_enable_fraud && isFraudReady()) {
		if(needCustomHeadersForFraud()) {
			process_packet__parse_custom_headers(call, &call->branches.first, packetS);
		}
		fraudBeginCall(call, packetS->getTimeval());
	}
}

inline void new_invite_register__diameter(Call *call, packet_s_process *packetS) {
	if(opt_enable_diameter) {
		string sip_uri;
		string sip_to;
		string sip_from;
		get_sip_sip(packetS, "INVITE ", NULL, &sip_uri, ppntt_invite, ppndt_called);
		get_sip_sip(packetS, "\nTo:", "\nt:", &sip_to, ppntt_to, ppndt_called);
		get_sip_sip(packetS, "\nFrom:", "\nf:", &sip_from, ppntt_from, ppndt_caller);
		if(!sip_uri.empty()) {
			call->setDiameterToSip(sip_uri.c_str());
		}
		if(!sip_to.empty() && sip_to != sip_uri) {
			call->setDiameterToSip(sip_to.c_str());
		}
		if(!sip_from.empty()) {
			call->setDiameterFromSip(sip_from.c_str());
		}
		extern bool opt_diameter_match_user_session_id;
		if(opt_diameter_match_user_session_id) {
			const char *callidstr = packetS->callid_long ? packetS->callid_long : packetS->callid;
			if(callidstr && *callidstr) {
				call->setDiameterCallid(callidstr);
			}
		}
	}
}

inline void new_invite_register__conference(Call *call, s_detect_callerd *data_callerd) {
	if(opt_conference_processing) {
		string uri = data_callerd->called_uri[0] && data_callerd->called_domain_uri[0] ?
			      string(data_callerd->called_uri) + "@" + data_callerd->called_domain_uri :
			     data_callerd->called_uri[0] ?
			      data_callerd->called_uri : data_callerd->called_domain_uri;
		for(vector<string>::iterator iter = opt_conference_uri.begin(); iter != opt_conference_uri.end(); iter++) {
			if(uri == *iter) {
				call->merge.conference_is_main_leg = true;
				break;
			}
		}
	}
}

inline void new_invite_register__srvcc(CallBranch *c_branch, Call *call) {
	if(srvcc_set) {
		call->srvcc_check_post(c_branch);
		if(opt_srvcc_processing_only && call->merge.srvcc_flag != Call::_srvcc_post) {
			call->proc.stopProcessing = true;
			call->flags |= FLAG_SKIPCDR;
		}
	}
}

inline void new_invite_register__open_register_pcap(Call *call, u_int64_t time_us) {
	if(enable_save_register_pcap(call)) {
		call->fname_register = time_us;
		string pathfilename = call->get_pathfilename(tsf_reg);
		PcapDumper *dumper = enable_pcap_split ? call->getPcapSip() : call->getPcap();
		if(dumper->open(tsf_reg, pathfilename.c_str(), call->useHandle, call->useDlt)) {
			if(verbosity > 3) {
				syslog(LOG_NOTICE,"pcap_filename: [%s]\n", pathfilename.c_str());
			}
		}
	}
}
inline void new_invite_register__open_call_pcap(Call *call) {
	if(enable_save_sip_rtp(call) &&
	   (enable_pcap_split ? enable_save_sip(call) : enable_save_sip_rtp(call))) {
		string pathfilename = call->get_pathfilename(tsf_sip);
		PcapDumper *dumper = enable_pcap_split ? call->getPcapSip() : call->getPcap();
		if(dumper->open(tsf_sip, pathfilename.c_str(), call->useHandle, call->useDlt)) {
			if(verbosity > 3) {
				syslog(LOG_NOTICE,"pcap_filename: [%s]\n", pathfilename.c_str());
			}
		}
	}
}

inline Call *new_invite_register(packet_s_process *packetS, int sip_method, char *callidstr, int8_t ci = -1, map<string, Call*> *map_calls = NULL) {

	#if DEBUG_PACKET_COUNT
	__SYNC_INC(__xc_inv);
	__fc("inv", packetS->callid_long ? packetS->callid_long : packetS->callid);
	__SYNC_LOCK(__xmap_sync);
	if(__xmap_calls[packetS->callid]) {
		//Call *call = __xmap_cleanup_calls[ packetS->callid];
		cout << " XXX " << packetS->callid 
		     //<< " / " << call->id.call_id
		     << " / " << __xmap_calls[packetS->callid]
		     << " / " << packetS->getTimeUS()
		     //<< " / " << (int)call->lifecycle.oneway_timeout_exceeded
		     << endl;
	}
	__xmap_calls[packetS->callid] = packetS->getTimeUS();
	__SYNC_UNLOCK(__xmap_sync);
	#endif
 
	if(sverb.sipcallerip_filter[0] &&
	   packetS->saddr_().getString() != sverb.sipcallerip_filter) {
		return(NULL);
	}
	if(sverb.sipcalledip_filter[0] &&
	   packetS->daddr_().getString() != sverb.sipcalledip_filter) {
		return(NULL);
	}
 
	if(opt_callslimit != 0 and opt_callslimit < (calls_counter + registers_counter)) {
		if(verbosity > 0) {
			static u_int64_t lastTimeSyslog = 0;
			u_int64_t actTime = getTimeMS();
			if(actTime - 5 * 60000 > lastTimeSyslog) {
				syslog(LOG_NOTICE, "callslimit[%d] > calls[%d] ignoring call\n", opt_callslimit, calls_counter + registers_counter);
				lastTimeSyslog = actTime;
			}
		}
		return NULL;
	}
	
	extern bool opt_enable_content_type_application_csta_xml;
	if(!opt_enable_content_type_application_csta_xml) {
		unsigned long content_type_length;
		char *content_type = gettag_sip(packetS, "\nContent-Type:", "\nc:", &content_type_length);
		if(content_type && content_type_length <= 1023) {
			if(strncasestr(content_type, "application/csta+xml", content_type_length)) {
				return(NULL);
			}
		}
	}

	s_detect_callerd data_callerd;
	detect_callerd(packetS, sip_method, &data_callerd);
	
	//flags
	unsigned long int flags = 0;
	sNatAliases *nat_aliases = NULL;
	set_global_flags(flags);
	if(sverb.dump_call_flags) {
		cout << "flags init " << callidstr << " : " << printCallFlags(flags) << endl;
	}
	
	flags = setCallFlags(flags, &nat_aliases,
			     packetS->saddr_(), packetS->daddr_(),
			     data_callerd.caller.c_str(), data_callerd.called().c_str(),
			     data_callerd.caller_domain.c_str(), data_callerd.called_domain().c_str(),
			     &packetS->parseContents,
			     packetS->sensor_id_());
	
	if(flags & FLAG_SKIPCDR) {
		if(nat_aliases) {
			delete nat_aliases;
		}
		if(verbosity > 1)
			syslog(LOG_NOTICE, "%s skipped due to ip or tel capture rules\n",
			       sip_method == REGISTER ? "register" : "call");
		return NULL;
	}

	if(packetS->pflags.is_ssl()) {
		glob_ssl_calls++;
	}
	// store this call only if it starts with invite
	Call *call = calltable->add(sip_method, callidstr, min(strlen(callidstr), (size_t)MAX_FNAME), packetS->callid_alternative,
				    packetS->getTimeUS(), packetS->saddr_(), packetS->source_(), 
				    get_pcap_handle(packetS->handle_index), packetS->dlt, packetS->sensor_id_(), ci, map_calls);
	
	new_invite_register__set_fbasename(call, packetS, callidstr);

	CallBranch *c_branch = &call->branches.first;
	new_invite_register__init_branch(c_branch, call, &data_callerd);

	new_invite_register__copy_packet_flags(call, packetS);
	
	call->set_first_packet_time_us(packetS->getTimeUS());
	call->flags = flags;
	call->nat_aliases = nat_aliases;
	
	if(!init_call_branch(call, c_branch, packetS, sip_method, &data_callerd)) {
		return(NULL);
	}
	
	if(sip_method == INVITE || sip_method == MESSAGE) {
		++counter_calls;
	} else if(sip_method == REGISTER) {
		++counter_registers;
	}

	new_invite_register__no_record_header(call, packetS);
	
	if(sip_method == INVITE or sip_method == REGISTER or sip_method == MESSAGE) {
		new_invite_register__fraud(call, packetS);
	}

	// opening dump file
	if(call->typeIs(REGISTER)) {
		new_invite_register__open_register_pcap(call, packetS->getTimeUS());
	} else if(call->typeIs(INVITE) || call->typeIs(MESSAGE)) {
		new_invite_register__open_call_pcap(call);
	}
	
	new_invite_register__diameter(call, packetS);
	
	if(sip_method == INVITE) {
		new_invite_register__conference(call, &data_callerd);
		new_invite_register__srvcc(c_branch, call);
	}
	
	if(packetS->cseq.is_set()) {
		if(sip_method == INVITE) {
			if(verbosity > 2)
				syslog(LOG_NOTICE, "Seen INVITE, CSeq: %u\n", c_branch->invitecseq.number);
			if(sverb.new_invite) {
				ostringstream outStr;
				outStr << "time: "
				       << setw(10)
				       << sqlDateTimeString(packetS->getTime_s()) << " "
				       << packetS->getTime_s() << "."
				       << setw(6)
				       << packetS->getTime_us() << "  ";
				outStr << "ip / port: "
				       << setw(15) << packetS->saddr_().getString()
				       << " / "
				       << setw(5) << packetS->source_()
				       << " -> "
				       << setw(15) << packetS->daddr_().getString()
				       << " / "
				       << setw(5) << packetS->dest_() << "  ";
				outStr << "caller: "
				       << setw(15)
				       << c_branch->caller << "  ";
				outStr << "called: "
				       << setw(15)
				       << call->get_called(c_branch) << "  ";
				if(is_read_from_file()) {
					cout << outStr.str() << endl;
				} else {
					syslog(LOG_NOTICE, "%s", outStr.str().c_str());
				}
			}
		} else if(sip_method == MESSAGE) {
			if(verbosity > 2)
				syslog(LOG_NOTICE, "Seen MESSAGE, CSeq: %u\n", c_branch->messagecseq.number);
		} else if(sip_method == REGISTER) {
			if(verbosity > 2)
				syslog(LOG_NOTICE, "Seen REGISTER, CSeq: %u\n", call->reg.registercseq.number);
		} else if(sip_method == BYE) {
			unsigned indexSetByeCseq = call->setByeCseq(c_branch, &packetS->cseq);
			if(verbosity > 2)
				syslog(LOG_NOTICE, "Seen BYE, CSeq: %u\n", c_branch->byecseq[indexSetByeCseq].number);
		}
	}
	
	return call;
}

inline Call *new_premature_response_call_register(packet_s_process *packetS, int sip_method, int premature_type, char *callidstr, int8_t ci = -1, map<string, Call*> *map_calls = NULL) {
	if(opt_callslimit != 0 and opt_callslimit < (calls_counter + registers_counter)) {
		if(verbosity > 0) {
			static u_int64_t lastTimeSyslog = 0;
			u_int64_t actTime = getTimeMS();
			if(actTime - 5 * 60000 > lastTimeSyslog) {
				syslog(LOG_NOTICE, "callslimit[%d] > calls[%d] ignoring %s\n", opt_callslimit, calls_counter + registers_counter,
				       premature_type == REGISTER_RESPONSE_PREMATURE ? "register" : "call");
				lastTimeSyslog = actTime;
			}
		}
		return NULL;
	}
	s_detect_callerd data_callerd;
	detect_callerd(packetS, sip_method, &data_callerd);
	unsigned long int flags = 0;
	sNatAliases *nat_aliases = NULL;
	set_global_flags(flags);
	flags = setCallFlags(flags, &nat_aliases,
			     packetS->saddr_(), packetS->daddr_(),
			     data_callerd.caller.c_str(), data_callerd.called().c_str(),
			     data_callerd.caller_domain.c_str(), data_callerd.called_domain().c_str(),
			     &packetS->parseContents,
			     packetS->sensor_id_());
	if(nat_aliases) {
		delete nat_aliases;
	}
	if(flags & FLAG_SKIPCDR) {
		if(verbosity > 1)
			syslog(LOG_NOTICE, "%s skipped due to ip or tel capture rules\n",
			       premature_type == REGISTER_RESPONSE_PREMATURE ? "register" : "call");
		return NULL;
	}
	Call *call = calltable->add(premature_type, callidstr, min(strlen(callidstr), (size_t)MAX_FNAME), packetS->callid_alternative,
				    packetS->getTimeUS(), packetS->saddr_(), packetS->source_(),
				    get_pcap_handle(packetS->handle_index), packetS->dlt, packetS->sensor_id_(), ci, map_calls);
	new_invite_register__set_fbasename(call, packetS, callidstr);
	CallBranch *c_branch = &call->branches.first;
	c_branch->branch_call_id = call->id.call_id;
	c_branch->branch_fbasename = call->fbasename;
	call->set_destroy_call_at(packetS->getTime_s(), 5);
	return(call);
}

void process_sdp(Call *call, CallBranch *c_branch, packet_s_process *packetS, int iscaller, char *from_data, unsigned sdplen, 
		 char *callidstr, char *to, char *to_uri, char *domain_to, char *domain_to_uri, char *branch,
		 bool skip_close_check_due_to_reverse_direction,
		 bool batch_process) {
 
	extern bool opt_disable_process_sdp;
	if(opt_disable_process_sdp) {
		return;
	}
	
	if(sverb.ssl_stats && packetS->pflags.is_ssl()) {
		ssl_stats_add_delay_parseSdp(packetS->getTimeUS());
	}
 
	if(!from_data) {
		return;
	}
	char *sdp;
	if(sdplen) {
		sdp = from_data;
	} else {
		if(call->typeIs(MGCP)) {
			if(from_data < packetS->data_() || (size_t)(from_data - packetS->data_()) >= packetS->datalen_()) {
				return;
			}
			unsigned datalen = packetS->datalen_() - (from_data - packetS->data_());
			sdp = from_data;
			sdplen = datalen;
		} else {
			char *sip_data = packetS->data_() + packetS->sipDataOffset;
			if(from_data < sip_data || (size_t)(from_data - sip_data) >= packetS->sipDataLen) {
				return;
			}
			unsigned datalen = packetS->sipDataLen - (from_data - sip_data);
			sdp = NULL;
			for(int pass_line_separator = 0; pass_line_separator < 2 && !sdp; pass_line_separator++) {
				sdp = (char*)memmem(from_data, datalen, SIP_DBLLINE_SEPARATOR(pass_line_separator == 1), SIP_DBLLINE_SEPARATOR_SIZE(pass_line_separator == 1));
				if(sdp) {
					sdp += SIP_DBLLINE_SEPARATOR_SIZE(pass_line_separator == 1);
				}
			}
			if(!sdp) return;
			sdplen = datalen - (sdp - from_data);
			if(!sdplen) return;
		}
	}
	string sessid;
	s_sdp_media_data sdp_media_data;
	list<s_sdp_media_data*> *next_sdp_media_data = NULL;
	if(get_ip_port_from_sdp(call, packetS, sdp, sdplen,
				packetS->sip_method, &sessid,
				&sdp_media_data,
				&next_sdp_media_data)) {
		unsigned sdp_media_data_count = 1 + (next_sdp_media_data ? next_sdp_media_data->size() : 0);
		for(unsigned sdp_media_data_i = 0; sdp_media_data_i < sdp_media_data_count; sdp_media_data_i++) {
			s_sdp_media_data *sdp_media_data_item;
			if(sdp_media_data_i == 0) {
				 sdp_media_data_item = &sdp_media_data;
			} else {
				list<s_sdp_media_data*>::iterator iter = next_sdp_media_data->begin();
				for(unsigned i = 0; i < sdp_media_data_i - 1; i++) {
					iter++;
				}
				sdp_media_data_item = *iter;
			}
			if(sdp_media_data_item->ip.isSet() && sdp_media_data_item->port.isSet()) {
				bool ok_ip_port = true;
				if(opt_sdp_ignore_ip_port.size()) {
					for(vector<vmIPport>::iterator iter = opt_sdp_ignore_ip_port.begin(); iter != opt_sdp_ignore_ip_port.end(); iter++) {
						if(iter->ip == sdp_media_data_item->ip && iter->port == sdp_media_data_item->port) {
							ok_ip_port = false;
							break;
						}
					}
				}
				if((opt_sdp_ignore_ip.size() || opt_sdp_ignore_net.size()) &&
				   check_ip_in(sdp_media_data_item->ip, &opt_sdp_ignore_ip, &opt_sdp_ignore_net, false)) {
					ok_ip_port = false;
				}
				if(ok_ip_port) {
					if(sdp_media_data_item->sdp_flags.is_mt_image()) { 
						if(verbosity >= 2){
							syslog(LOG_ERR, "[%s] T38 detected", call->fbasename);
						}
						call->fax.isfax = T38FAX;
						if(!call->fax.seen_sdp_mt_image &&
						   !__SYNC_TEST_LOCK(call->fax.seen_sdp_mt_image)) {
							__SYNC_INC(counter_calls_with_sdp_mt_image);
						}
					} else {
						if(call->fax.isfax) {
							call->fax.isfax = NOFAX;
						}
					}
					// if rtp-firstleg enabled add RTP only in case the SIP msg belongs to first leg
					if(opt_rtp_firstleg == 0 || 
					   (opt_rtp_firstleg &&
					    ((c_branch->saddr == packetS->saddr_() && c_branch->sport == packetS->source_()) || 
					     (c_branch->saddr == packetS->daddr_() && c_branch->sport == packetS->dest_())))) {
						//printf("sdp [%u] port[%u]\n", tmp_addr, tmp_port);
						call->add_ip_port_hash(c_branch, packetS->saddr_(), sdp_media_data_item->ip, ip_port_call_info::_ta_base, sdp_media_data_item->port, packetS->getTimeval_pt(), 
								       sessid.c_str(), sdp_media_data_item->label, sdp_media_data_count > 1, 
								       sdp_media_data_item->srtp_crypto_config_list, sdp_media_data_item->srtp_fingerprint,
								       to, to_uri, domain_to, domain_to_uri, branch,
								       iscaller, sdp_media_data_item->rtpmap, sdp_media_data_item->sdp_flags, sdp_media_data_item->ptime, skip_close_check_due_to_reverse_direction, packetS->sip_rtp_sync_seq);
						// check if the IP address is listed in nat_aliases
						vmIP alias;
						if(call->nat_aliases) {
							call->nat_aliases->find(sdp_media_data_item->ip, &alias);
						}
						if(nat_aliases_default.isSet(!batch_process) && !alias.isSet()) {
							nat_aliases_default.find(sdp_media_data_item->ip, &alias, !batch_process);
						}
						if(alias.isSet()) {
							call->add_ip_port_hash(c_branch, packetS->saddr_(), alias, ip_port_call_info::_ta_natalias, sdp_media_data_item->port, packetS->getTimeval_pt(), 
									       sessid.c_str(), sdp_media_data_item->label, sdp_media_data_count > 1, 
									       sdp_media_data_item->srtp_crypto_config_list, sdp_media_data_item->srtp_fingerprint,
									       to, to_uri, domain_to, domain_to_uri, branch,
									       iscaller, sdp_media_data_item->rtpmap, sdp_media_data_item->sdp_flags, sdp_media_data_item->ptime, skip_close_check_due_to_reverse_direction, packetS->sip_rtp_sync_seq);
						}
						if(opt_sdp_reverse_ipport) {
							call->add_ip_port_hash(c_branch, packetS->saddr_(), packetS->saddr_(), ip_port_call_info::_ta_sdp_reverse_ipport, sdp_media_data_item->port, packetS->getTimeval_pt(),
									       sessid.c_str(), sdp_media_data_item->label, sdp_media_data_count > 1,
									       sdp_media_data_item->srtp_crypto_config_list, sdp_media_data_item->srtp_fingerprint,
									       to, to_uri, domain_to, domain_to_uri, branch,
									       iscaller, sdp_media_data_item->rtpmap, sdp_media_data_item->sdp_flags, sdp_media_data_item->ptime, skip_close_check_due_to_reverse_direction, packetS->sip_rtp_sync_seq);
						}
						for(unsigned srflx_i = 0; srflx_i < sdp_media_data_item->sdp_srflx_addr_count; srflx_i++) {
							for(int port_i = 0; port_i < c_branch->ipport_n; port_i++) {
								if(c_branch->ip_port[port_i].iscaller != iscaller &&
								   c_branch->ip_port[port_i].addr != sdp_media_data_item->sdp_srflx_addr[srflx_i]) {
									call->add_ip_port_hash(c_branch, packetS->saddr_(), sdp_media_data_item->sdp_srflx_addr[srflx_i], ip_port_call_info::_ta_sdp_candidate, c_branch->ip_port[port_i].port, packetS->getTimeval_pt(),
											       sessid.c_str(), sdp_media_data_item->label, sdp_media_data_count > 1,
											       sdp_media_data_item->srtp_crypto_config_list, sdp_media_data_item->srtp_fingerprint,
											       to, to_uri, domain_to, domain_to_uri, branch,
											       iscaller, sdp_media_data_item->rtpmap, sdp_media_data_item->sdp_flags, sdp_media_data_item->ptime, skip_close_check_due_to_reverse_direction, packetS->sip_rtp_sync_seq);
								}
							}
						}
					}
				}
			} else if(!sdp_media_data_item->ip.isSet()) {
				if(sdp_media_data_item->inactive_ip0) {
					u_int64_t _forcemark_time = packetS->getTimeUS();
					call->forcemark_lock();
					call->forcemark.time.push_back(_forcemark_time);
					__SYNC_INC(call->forcemark.time_size);
					if(sverb.forcemark) {
						cout << "add forcemark (inactive): " << _forcemark_time 
						     << " forcemarks size: " << call->forcemark.time.size() 
						     << endl;
					}
					call->forcemark_unlock();
				}
				int iscaller_index = iscaller_inv_index(iscaller);
				if(!call->sip.sdp_ip0_ports[iscaller_index].size() ||
				   find(call->sip.sdp_ip0_ports[iscaller_index].begin(), call->sip.sdp_ip0_ports[iscaller_index].end(), sdp_media_data_item->port) == call->sip.sdp_ip0_ports[iscaller_index].end()) {
					call->sip.sdp_ip0_ports[iscaller_index].push_back(sdp_media_data_item->port);
				}
			}
			if(packetS->cseq.method == INVITE && sdp_media_data_item->exists_payload_televent) {
				if(packetS->sip_method == INVITE) {
					call->sip.televent_exists_request = true;
				} else if(packetS->sip_method == RES2XX) {
					call->sip.televent_exists_response = true;
				}
			}
			if(sdp_media_data_item->srtp_crypto_config_list) {
				delete sdp_media_data_item->srtp_crypto_config_list;
			}
			if(sdp_media_data_item->srtp_fingerprint) {
				delete sdp_media_data_item->srtp_fingerprint;
			}
			if(sdp_media_data_i > 0) {
				delete sdp_media_data_item;
			}
		}
		if(next_sdp_media_data) {
			delete next_sdp_media_data;
		}
	} else {
		if(verbosity >= 2){
			syslog(LOG_ERR, "callid[%s] Can't get ip/port from SDP:\n%.*s\n\n", callidstr, (int)sdplen, sdp);
		}
	}
}

void fillSciPacketInfo(packet_s_process *packetS, int sip_method, sSciPacketInfo *packet_info) {
	s_detect_callerd data_callerd;
	detect_callerd(packetS, sip_method, &data_callerd);
	packet_info->caller_number = data_callerd.caller;
	packet_info->called_number_to = data_callerd.called_to;
	packet_info->called_number_uri = data_callerd.called_uri;
	packet_info->callername = data_callerd.callername;
	packet_info->caller_domain = data_callerd.caller_domain;
	packet_info->called_domain_to = data_callerd.called_domain_to;
	packet_info->called_domain_uri = data_callerd.called_domain_uri;
	packet_info->src_ip = packetS->saddr_();
	packet_info->dst_ip = packetS->daddr_();
	packet_info->src_port = packetS->source_();
	packet_info->dst_port = packetS->dest_();
}

static inline void process_packet__parse_rtcpxr(CallBranch *c_branch, packet_s_process *packetS, timeval tv);
static inline void process_packet__cleanup_calls(packet_s *packetS, u_int32_t time_s, const char *file, int line);
static inline void process_packet__cleanup_registers(packet_s *packetS, u_int32_t time_s = 0);
static inline void process_packet__cleanup_ss7(packet_s *packetS);
static inline int process_packet__parse_sip_method(packet_s_process *packetS, bool check_end_space, bool *sip_response);
static inline bool process_packet__parse_cseq(sCseq *cseq, char *cseqstr, unsigned int cseqlen);
static inline bool process_packet__parse_cseq(sCseq *cseq, packet_s_process *packetS);
static inline int parse_packet__last_sip_response(char *data, unsigned int datalen, int sip_method, bool sip_response,
						  char *lastSIPresponse, bool *call_cancel_lsr487);
static inline int parse_packet__last_sip_response(packet_s_process *packetS, int sip_method, bool sip_response,
						  char *lastSIPresponse, bool *call_cancel_lsr487);
static inline void parse_packet__message_content(char *message, unsigned int messageLength,
						 char **rsltMessage, char **rsltMessageInfo, string *rsltDestNumber, string *rsltSrcNumber,
						 unsigned int *rsltDcs, Call::eVoicemail *rsltVoicemail,
						 bool maskMessage = false);
static inline Call *process_packet__merge(packet_s_process *packetS, char *callidstr, int *merged, bool preprocess);
static inline bool checkEqNumbers(Call::sInviteSD_Addr *item1, Call::sInviteSD_Addr *item2);

void process_ua(CallBranch *c_branch, packet_s_process *packetS, bool called_side, bool is_register) {
	bool is_response = IS_SIP_RESXXX(packetS->sip_method);
	bool maybe_proxy_ua = is_response && (packetS->sip_method == RES10X || packetS->cseq.method == CANCEL);
	if(is_register ?
	    !c_branch->user_agents.needSet(is_response, maybe_proxy_ua) :
	    !c_branch->user_agents.needSet(packetS->saddr_(), packetS->source_(), is_response, maybe_proxy_ua)) {
		return;
	}
	unsigned long l;
	char *s = gettag_sip_ua(packetS, &l);
	if(s) {
		if(is_register) {
			c_branch->user_agents.set(is_response, maybe_proxy_ua, s, l);
		} else {
			c_branch->user_agents.set(packetS->saddr_(), packetS->source_(), is_response, maybe_proxy_ua, s, l, called_side);
		}
		if(sverb.set_ua) {
			cout << "set ua " << string(s, l)
			     << " for " << packetS->saddr_().getString() << ":" << packetS->source_().getString()
			     << (is_response ? (maybe_proxy_ua ? " (response maybe proxy)" : " (response)") : " (request)")
			     << (called_side ? " called side" : " caller side") << endl;
		}
	}
}

// parse of one reason-value of the Reason header (RFC 3326): protocol *(";" name "=" value), the text is a quoted string with backslash escapes or a bare token
static void parse_reason_value(const char *reason_value, unsigned long reason_value_length, char *protocol, unsigned protocol_size,
			    			   int *cause, char *text, unsigned text_size) {
	protocol[0] = 0;
	*cause = 0;
	text[0] = 0;
	bool cause_set = false;
	bool text_set = false;
	for(unsigned long pos = 0, param_index = 0; pos < reason_value_length; param_index++) {
		const char *param = reason_value + pos;
		const char *param_end = strnchr_outside_quotes(param, ';', reason_value_length - pos);
		size_t param_length = param_end ? param_end - param : reason_value_length - pos;
		pos += param_length + 1;
		trim(&param, &param_length);
		if(param_index == 0) {
			if(param_length < protocol_size) {
				memcpy(protocol, param, param_length);
				protocol[param_length] = 0;
			}
			continue;
		}
		const char *param_value = strnchr(param, '=', param_length);
		if(!param_value) {
			continue;
		}
		size_t param_name_length = param_value - param;
		++param_value;
		size_t param_value_length = param + param_length - param_value;
		trim(&param, &param_name_length);
		trim(&param_value, &param_value_length);
		if(!cause_set && param_name_length == 5 && !strncasecmp(param, "cause", 5)) {
			char cause_str[12];
			unsigned cause_str_length = MIN(param_value_length, sizeof(cause_str) - 1);
			memcpy(cause_str, param_value, cause_str_length);
			cause_str[cause_str_length] = 0;
			*cause = atoi(cause_str);
			cause_set = true;
		} else if(!text_set && param_name_length == 4 && !strncasecmp(param, "text", 4)) {
			bool quoted = param_value_length > 0 && param_value[0] == '"';
			unsigned text_length = 0;
			for(unsigned long i = quoted ? 1 : 0; i < param_value_length && text_length < text_size - 1; i++) {
				if(quoted && param_value[i] == '\\' && i + 1 < param_value_length) {
					++i;
				} else if(quoted && param_value[i] == '"') {
					break;
				}
				text[text_length++] = param_value[i];
			}
			text[text_length] = 0;
			text_set = true;
		}
	}
}

// the first value of the call wins, only a BYE / CANCEL overwrites it; without opt_get_reason_from_bye_cancel every value overwrites
static void set_reason(packet_s_process *packetS, int cause, const char *text, int *branch_cause, string *branch_text) {
	if((cause > 0 || text[0]) &&
	   (!opt_get_reason_from_bye_cancel || *branch_cause == 0 || packetS->sip_method == BYE || packetS->sip_method == CANCEL)) {
		*branch_cause = cause;
		*branch_text = text[0] ? string(text) : intToString(cause) + " (text missing)";
	}
}

void process_packet_sip_call(packet_s_process *packetS, bool batch_process) {
	
	Call *call = NULL;
	char *s;
	unsigned long l;
	char contenttypestr[1024] = "";
	char *contenttype_data_ptr = NULL;
	int contenttypetaglen = 0;
	int contenttypelen = 0;
	char content_boundary[1024] = "";
	int content_boundary_length = 0;
	bool contenttype_is_rtcpxr = false;
	bool contenttype_is_app_csta_xml = false;
	char lastSIPresponse[128];
	int lastSIPresponseNum = 0;
	bool existInviteSdaddr = false;
	bool existRInviteSdaddr = false;
	bool reverseInviteSdaddr = false;
	bool reverseInviteSdaddr_ignore_port = false;
	bool reverseInviteSdaddr_by_tag = false;
	bool reverseInviteConfirmSdaddr = false;
	bool skip_invite_reactivation_due_to_premature_response = false;
	int mainInviteForReverse_index = -1;
	int reverseInvite_index = -1;
	int inviteSdaddrIndex = -1;
	int iscaller = -1;
	int iscalled = -1;
	bool detectCallerd = false;
	const char *logPacketSipMethodCallDescr = NULL;
	int merged;
	char branch[100] = "";
	bool branch_detected = false;
	char to_uri[1024] = "";
	bool to_uri_detected = false;
	char to[1024] = "";
	bool to_detected = false;
	char domain_to_uri[1024] = "";
	bool domain_to_uri_detected = false;
	char domain_to[1024] = "";
	bool domain_to_detected = false;
	char tag_content_to[1024] = "";
	bool tag_content_to_detected = false;
	bool reverse_direction_by_to_tag = false;
	bool from_called_side = false;
	bool in_dialog_invite = false;
	bool dont_save = false;
	bool prematureResponsesProcess = false;
	u_int64_t packet_time_us = packetS->getTimeUS();
	
	s = gettag_sip(packetS, "\nContent-Type:", "\nc:", &l);
	if(s && l <= 1023) {
		strncpy(contenttypestr, s, l);
		contenttypestr[l] = 0;
		contenttype_data_ptr = s;
		contenttypetaglen = l;
		contenttypelen = l;
		char *pointerToSeparator = strchr(contenttypestr, ';');
		if(pointerToSeparator) {
			*pointerToSeparator = 0;
			contenttypelen = pointerToSeparator - contenttypestr;
			char *pointerToBoundary = strcasestr(pointerToSeparator + 1, "boundary=");
			if(pointerToBoundary) {
				char *boundary = pointerToBoundary + 9;
				while(*boundary && (*boundary == ' ' || *boundary == '"')) {
					++boundary;
				}
				char *boundaryEnd = boundary;
				while(*boundaryEnd && *boundaryEnd != ' ' && *boundaryEnd != '"' && *boundaryEnd != ';') {
					++boundaryEnd;
				}
				if(boundaryEnd > boundary) {
					content_boundary_length = MIN(sizeof(content_boundary) - 1, boundaryEnd - boundary);
					strncpy(content_boundary, boundary, content_boundary_length);
					content_boundary[content_boundary_length] = 0;
				}
			}
		}
		contenttype_is_rtcpxr = strcasestr(contenttypestr, "application/vq-rtcpxr") != NULL;
		contenttype_is_app_csta_xml = strcasestr(contenttypestr, "application/csta+xml") != NULL;
	}
	
#if 0
//this block was moved at the end so it will mirror only relevant SIP belonging to real calls 
	if(sipSendSocket && !opt_sip_send_before_packetbuffer) {
		u_int16_t header_length = datalen;
		sipSendSocket->addData(&header_length, 2,
				       data, datalen);
	}
#endif 

	if(packetS->is_message()) {
		counter_sip_message_packets++;
	}
	
	lastSIPresponseNum = packetS->lastSIPresponseNum;
	strcpy_null_term(lastSIPresponse, packetS->lastSIPresponse);

	// find call
	call = packetS->call ? packetS->call : packetS->call_created;
	merged = packetS->merged;
	
	CallBranch *c_branch = NULL;
	
	if(!call) {
		save_live_packet(packetS);
		if(opt_enable_fraud && isFraudReady()) {
			char *ua = NULL;
			unsigned long ua_len = 0;
			ua = gettag_sip_ua(packetS, &ua_len);
			fraudSipPacket(packetS->saddr_(), packetS->daddr_(), packetS->sip_method, packetS->getTimeval(), ua, ua_len);
		}
		if(logPacketSipMethodCall_enable) {
			logPacketSipMethodCallDescr = "SIP packet does not belong to any call and it is not INVITE";
		}
		goto endsip;
	}
	
	if(call->typeIs(INVITE_RESPONSE_PREMATURE) && packetS->sip_method != INVITE) {
		save_live_packet(packetS);
		if(packetS->sip_response) {
			call->addPrematureResponse(packetS, packetS->cseq);
		}
		goto endsip;
	}
	
	if(opt_call_branches == 0) {
		c_branch = &call->branches.first;
	} else if(!call->typeIs(INVITE_RESPONSE_PREMATURE)) {
	
		int c_branch_id = -1;
		int c_branch_id_by_from_tag = -1;
		int c_branch_id_by_to_tag = -1;
		
		string from_tag;
		string to_tag;
	
		get_sip_peertag(packetS, "\nFrom:", "\nf:", &from_tag, ppntt_from, ppndt_caller_tag);
		get_sip_peertag(packetS, "\nTo:", "\nt:", tag_content_to, sizeof(tag_content_to), ppntt_to, ppndt_called_tag);
		tag_content_to_detected = true;
		to_tag = tag_content_to;

		bool create_enable = to_tag.empty() && !from_tag.empty() &&
				     packetS->sip_method == INVITE;
		bool from_tag_fallback = false;
		call->branches_lock();
		if(!from_tag.empty()) {
			map<string, int>::iterator iter = call->branches.tag_map.find(from_tag);
			if(iter != call->branches.tag_map.end()) {
				c_branch_id_by_from_tag = iter->second;
			}
		}
		if(!to_tag.empty()) {
			map<string, int>::iterator iter = call->branches.tag_map.find(to_tag);
			if(iter != call->branches.tag_map.end()) {
				c_branch_id_by_to_tag = iter->second;
			}
		}
		if(!to_tag.empty()) {
			if(c_branch_id_by_to_tag >= 0) {
				if(c_branch_id_by_from_tag >= 0 && c_branch_id_by_from_tag != c_branch_id_by_to_tag) {
					if(to_tag == call->branches.first.caller_tag) {
						c_branch_id = c_branch_id_by_from_tag;
					} else if(from_tag == call->branches.first.caller_tag) {
						c_branch_id = c_branch_id_by_to_tag;
					} else {
						c_branch_id = c_branch_id_by_from_tag;
					}
				} else {
					c_branch_id = c_branch_id_by_to_tag;
				}
			} else if(c_branch_id_by_from_tag >= 0 &&
				  (call->branches.next.empty() || opt_call_branches_find_by_from_tag)) {
				c_branch_id = c_branch_id_by_from_tag;
			}
		} else if(c_branch_id_by_from_tag >= 0 &&
			  (opt_call_branches_find_by_from_tag ||
			   (!create_enable && call->branches.next.empty()))) {
			c_branch_id = c_branch_id_by_from_tag;
		}
		
		if(c_branch_id >= 0) {
			c_branch = c_branch_id > 0 ? call->branches.next[c_branch_id - 1] : &call->branches.first;
		} else {
			s_detect_callerd data_callerd;
			detect_callerd(packetS, packetS->sip_method, &data_callerd);
			string branch_to_key = (opt_callidmerge_force_separate_branches ? string(packetS->get_callid()) + ':' : "") +
					       data_callerd.branch_to_key();
			map<string, int>::iterator iter = call->branches.to_map.find(branch_to_key);
			if(iter != call->branches.to_map.end()) {
				c_branch_id = iter->second;
				c_branch = c_branch_id > 0 ? call->branches.next[c_branch_id - 1] : &call->branches.first;
			} else if(opt_call_branches_find_smart) {
				unsigned best_score = 0;
				for(map<string, int>::iterator iter = call->branches.to_map.begin(); iter != call->branches.to_map.end(); iter++) {
					CallBranch *comp_branch = iter->second > 0 ? call->branches.next[iter->second - 1] : &call->branches.first;
					if(opt_callidmerge_force_separate_branches &&
					   comp_branch->branch_call_id != packetS->get_callid()) {
						continue;
					}
					if(opt_call_branches_find_by_called_domain &&
					   !data_callerd.smart_cmp_called_domain(comp_branch)) {
						continue;
					}
					if(opt_call_branches_find_by_called_number) {
						unsigned score = data_callerd.smart_cmp_called_number(comp_branch);
						if(score > best_score) {
							best_score = score;
							c_branch_id = iter->second;
							c_branch = comp_branch;
						}
					} else {
						c_branch_id = iter->second;
						c_branch = comp_branch;
						break;
					}
				}
				if(sverb.call_branches && c_branch_id >= 0) {
					cout << " * branch smart match:"
					     << " call_id: " << call->id.call_id
					     << " branch_id: " << c_branch_id
					     << " score: " << best_score
					     << endl;
				}
			}
			if(c_branch_id < 0 && create_enable) {
				if((int)call->branches.next.size() < opt_call_branches_max) {
					if(sverb.call_branches) {
						cout << " * new branch:" 
						     << " call_id: " << call->id.call_id 
						     << " exists_to: " << (call->branches.to_map.size() ? call->branches.to_map.begin()->first : string())
						     << " new_to: " << branch_to_key
						     << endl;
					}
					c_branch_id = call->branches.next.size() + 1;
					c_branch = new FILE_LINE(0) CallBranch(call, c_branch_id);
					init_call_branch(call, c_branch, packetS, packetS->sip_method, &data_callerd);
					call->branches.next.push_back(c_branch);
					call->branches.to_map[branch_to_key] = c_branch_id;
					if(opt_destination_number_mode == 2) {
						string branch_to_key_by_to = data_callerd.branch_to_key_by_to();
						if(!branch_to_key_by_to.empty()) {
							if(opt_callidmerge_force_separate_branches) {
								branch_to_key_by_to = string(packetS->get_callid()) + ':' + branch_to_key_by_to;
							}
							if(call->branches.to_map.find(branch_to_key_by_to) == call->branches.to_map.end()) {
								call->branches.to_map[branch_to_key_by_to] = c_branch_id;
							} else if(sverb.call_branches) {
								cout << " * branch secondary (destination number mode 2) to-key collision:"
								     << " call_id: " << call->id.call_id
								     << " key: " << branch_to_key_by_to
								     << endl;
							}
						}
					}
					if(c_branch_id_by_from_tag < 0) {
						call->branches.tag_map[from_tag] = c_branch_id;
						c_branch_id_by_from_tag = c_branch_id;
					}
					if(!call->timing.connect_time_us) {
						CallBranch *main_branch = call->branches.main_id > 0 ? call->branches.next[call->branches.main_id - 1] : &call->branches.first;
						if(main_branch->is_closed()) {
							call->branches.main_id = c_branch_id;
						}
					}
					c_branch->branch_call_id = packetS->get_callid();
					bool use_fbasename_header = false;
					if(opt_fbasename_header[0]) {
						char *s;
						unsigned long l;
						s = gettag_sip(packetS, opt_fbasename_header, &l);
						if(s && l > 0) {
							c_branch->branch_fbasename = string(s, MIN(l, MAX_FNAME - 1));
							use_fbasename_header = true;
						}
					}
					if(!use_fbasename_header) {
						c_branch->branch_fbasename = c_branch->branch_call_id;
					}
				} else if(!call->branches.max_reached) {
					call->branches.max_reached = true;
					syslog(LOG_NOTICE, "call branches limit (%i) reached in call %s", opt_call_branches_max, call->id.call_id.c_str());
				}
			}
			if(c_branch_id < 0 && c_branch_id_by_from_tag >= 0) {
				c_branch_id = c_branch_id_by_from_tag;
				c_branch = c_branch_id > 0 ? call->branches.next[c_branch_id - 1] : &call->branches.first;
				from_tag_fallback = true;
				if(sverb.call_branches) {
					cout << " * branch from_tag fallback:"
					     << " call_id: " << call->id.call_id
					     << " branch_id: " << c_branch_id
					     << endl;
				}
			}
		}
		
		if(c_branch_id >= 0) {
			if(!from_tag.empty() && c_branch_id_by_from_tag < 0) {
				call->branches.tag_map[from_tag] = c_branch_id;
			}
			if(!to_tag.empty() && c_branch_id_by_to_tag < 0 && !from_tag_fallback) {
				call->branches.tag_map[to_tag] = c_branch_id;
			}
		}
		call->branches_unlock();
		
		if(!c_branch && opt_enable_premature_response &&
		   packetS->sip_response && packetS->cseq.method == INVITE && !from_tag.empty()) {
			detect_branch(packetS, branch, sizeof(branch), &branch_detected);
			if(branch[0]) {
				bool skip_premature_response_due_to_seen_invite = false;
				call->branches_lock();
				for(int i = (int)call->branches.next.size() - 1; i >= -1; i--) {
					CallBranch *o_branch = i >= 0 ? call->branches.next[i] : &call->branches.first;
					if(o_branch->called_invite_branch_map.find(branch) != o_branch->called_invite_branch_map.end()) {
						skip_premature_response_due_to_seen_invite = true;
						break;
					}
				}
				call->branches_unlock();
				if(!skip_premature_response_due_to_seen_invite &&
				   call->addPrematureResponseByFromTag(packetS, from_tag.c_str())) {
					save_live_packet(packetS);
					goto endsip;
				}
			}
		}
		if(!c_branch) {
			c_branch = call->branch_main();
			if(sverb.call_branches) {
				cout << " * branch main fallback:"
				     << " call_id: " << call->id.call_id
				     << " branch_id: " << c_branch->branch_id
				     << endl;
			}
		}
		if(merged && !c_branch->has_merged_leg) {
			c_branch->has_merged_leg = true;
		}
	
	}
	
	if(call->typeIs(INVITE_RESPONSE_PREMATURE) && packetS->sip_method == INVITE) {
		s_detect_callerd data_callerd;
		detect_callerd(packetS, INVITE, &data_callerd);
		unsigned long int flags = 0;
		sNatAliases *nat_aliases = NULL;
		set_global_flags(flags);
		flags = setCallFlags(flags, &nat_aliases,
				     packetS->saddr_(), packetS->daddr_(),
				     data_callerd.caller.c_str(), data_callerd.called().c_str(),
				     data_callerd.caller_domain.c_str(), data_callerd.called_domain().c_str(),
				     &packetS->parseContents,
				     packetS->sensor_id_());
		if(flags & FLAG_SKIPCDR) {
			if(nat_aliases) {
				delete nat_aliases;
			}
			goto endsip;
		}
		call->type_base = INVITE;
		call->timing.destroy_call_at = 0;
		call->set_first_packet_time_us(packetS->getTimeUS());
		call->flags = flags;
		call->nat_aliases = nat_aliases;
		c_branch = &call->branches.first;
		new_invite_register__init_branch(c_branch, call, &data_callerd);
		new_invite_register__copy_packet_flags(call, packetS);
		init_call_branch(call, c_branch, packetS, INVITE, &data_callerd);
		new_invite_register__no_record_header(call, packetS);
		new_invite_register__fraud(call, packetS);
		new_invite_register__diameter(call, packetS);
		new_invite_register__conference(call, &data_callerd);
		new_invite_register__srvcc(c_branch, call);
		new_invite_register__open_call_pcap(call);
		++counter_calls;
		prematureResponsesProcess = true;
	}
	
	if(sverb.dump_sip) {
		string dump_data(packetS->data_()+ packetS->sipDataOffset, packetS->sipDataLen);
		if(sverb.dump_sip_line) {
			find_and_replace(dump_data, CR_STR, CR_STR_ESC);
			find_and_replace(dump_data, LF_STR, LF_STR_ESC);
		}
		if(!sverb.dump_sip_without_counter) {
			cout << " * SIP "
			#if USE_PACKET_NUMBER
			<< packetS->packet_number
			#else
			<< (++glob_packet_number)
			#endif
			<< " "
			<< packetS->saddr_().getString() << ':' << packetS->source_() 
			<< " -> "
			<< packetS->daddr_().getString() << ':' << packetS->dest_() 
			<< " : "
			<< sqlDateTimeString(packetS->header_pt->ts.tv_sec) << " / " << sqlDateTimeString(getTimeS())
			<< endl
			<< c_branch->caller << " -> " << call->get_called(c_branch) << endl
			<< call->getSipcallerip(c_branch).getString() << " -> " << call->getSipcalledip(c_branch).getString() << endl;
		}
		cout << dump_data << endl;
	}
	
	call->updateTimeShift(packetS->getTimeUS());
	++call->sip.packets_counter;
	if(opt_max_sip_packets_in_call > 0 && call->sip.packets_counter > opt_max_sip_packets_in_call) {
		return;
	}
	
	if(processing_limitations.suppressRtpAllProcessing()) {
		call->proc.suppress_rtp_proc = true;
	}
	
	if(contenttype_is_app_csta_xml) {
		call->lifecycle.exclude_from_active_calls = true;
	}
	
	if(packetS->pid.flags & FLAG_FRAGMENTED) {
		call->proc.sip_fragmented = true;
	}
	
	#if not EXPERIMENTAL_SUPPRESS_AUDIOCODES
	if(packetS->audiocodes) {
		call->proc.is_audiocodes = true;
	}
	#endif
	
	if((packetS->sip_method == INVITE && call->typeIsOnly(MESSAGE)) ||
	   (opt_sip_message && packetS->sip_method == MESSAGE && call->typeIsOnly(INVITE))) {
		call->addNextType(packetS->sip_method);
		if(packetS->sip_method == INVITE) {
			c_branch->seeninvite = true;
		} else {
			c_branch->seenmessage = true;
		}
	}
	
	call->sip.max_length_data = max(call->sip.max_length_data, packetS->sipDataLen);
	call->sip.max_length_packet = max(call->sip.max_length_packet, packetS->header_pt->len);
	
	if(!packetS->_createCall) {
		unsigned long int flags = call->flags;
		if(SIP_HEADERfilter::add_call_flags(&packetS->parseContents, &flags, NULL, packetS->sensor_id_())) {
			if(sverb.dump_call_flags) {
				if(flags != call->flags) {
					cout << "set flags for headers (re-evaluation) " << call->id.call_id << " : " << printCallFlags(flags) << endl;
				}
			}
			call->flags = flags;
		}
	}
	 
	if(packetS->sip_method == INVITE && !call->timing.first_invite_time_us) {
		call->timing.first_invite_time_us = packet_time_us;
	} else if(opt_sip_message && packetS->sip_method == MESSAGE && !call->timing.first_message_time_us) {
		call->timing.first_message_time_us = packet_time_us;
	}
	
	if(!c_branch->caller_tag.empty()) {
		if(!tag_content_to_detected) {
			get_sip_peertag(packetS, "\nTo:", "\nt:", tag_content_to, sizeof(tag_content_to), ppntt_to, ppndt_called_tag);
			tag_content_to_detected = true;
		}
		reverse_direction_by_to_tag = tag_content_to[0] && c_branch->caller_tag == tag_content_to;
	}

	if(packetS->sip_method == INVITE || (opt_sip_message && packetS->sip_method == MESSAGE)) {
		extern int opt_vlan_siprtpsame;
		if(opt_vlan_siprtpsame == 2 && packetS->sip_method == INVITE && VLAN_IS_SET(packetS->pid.vlan)) {
			c_branch->vlanAllAdd(packetS->pid.vlan);
		}
		++call->sip.invite_packets_counter;
		if(opt_max_invite_packets_in_call > 0 && call->sip.invite_packets_counter > opt_max_invite_packets_in_call) {
			if(call->sip.invite_packets_counter == opt_max_invite_packets_in_call + 1) {
				syslog(LOG_NOTICE, "call %s has reached limit number of invite packets", call->id.call_id.c_str());
			}
			goto endsip_save_packet;
		}
		if(opt_reverse_invite_by_tag && c_branch->called_tag_to.empty() && reverse_direction_by_to_tag) {
			reverseInviteSdaddr_by_tag = true;
			if(sverb.reverse_invite) {
				cout << "reverse invite by tag: invite / " << call->id.call_id << endl;
			}
		}
		c_branch->invite_list_lock();
		map<vmIPportLink, unsigned>::iterator iter_index = c_branch->invite_sdaddr_map.find(vmIPportLink(packetS->saddr_(), packetS->source_(), packetS->daddr_(), packetS->dest_()));
		if(iter_index != c_branch->invite_sdaddr_map.end() && iter_index->second < c_branch->invite_sdaddr.size()) {
			vector<Call::sInviteSD_Addr>::iterator iter = c_branch->invite_sdaddr.begin() + iter_index->second;
			existInviteSdaddr = true;
			inviteSdaddrIndex = iter_index->second;
			++iter->counter;
			++iter->counter_by_cseq[packetS->cseq.number];
			if(iter->cseq_data.find(packetS->cseq.number) == iter->cseq_data.end()) {
				iter->cseq_data[packetS->cseq.number] = CallStructs::sInviteCseqData(packet_time_us);
			}
		} else {
			for(vector<Call::sInviteSD_Addr>::iterator iter = c_branch->invite_sdaddr.begin(); iter != c_branch->invite_sdaddr.end(); iter++) {
				if(packetS->daddr_() == iter->saddr && packetS->saddr_() == iter->daddr) {
					if(packetS->dest_() == iter->sport && packetS->source_() == iter->dport) {
						reverseInviteSdaddr = true;
						if(opt_sdp_check_direction_ext) {
							mainInviteForReverse_index = iter - c_branch->invite_sdaddr.begin();
						}
						++iter->counter_reverse;
						++iter->counter_reverse_by_cseq[packetS->cseq.number];
						if(sverb.reverse_invite) {
							cout << "reverse invite: invite / " << call->id.call_id << endl;
						}
						break;
					} else {
						if(packetS->cseq != c_branch->invitecseq) {
							if(!tag_content_to_detected) {
								get_sip_peertag(packetS, "\nTo:", "\nt:", tag_content_to, sizeof(tag_content_to), ppntt_to, ppndt_called_tag);
								tag_content_to_detected = true;
							}
							if(tag_content_to[0]) {
								in_dialog_invite = true;
							}
						}
						reverseInviteSdaddr_ignore_port = true;
					}
				}
			}
		}
		if(!reverseInviteSdaddr) {
			if(reverseInviteSdaddr_by_tag && !existInviteSdaddr && !(in_dialog_invite && reverseInviteSdaddr_ignore_port)) {
				map<vmIPportLink, unsigned>::iterator titer_index = c_branch->tag_rinvite_sdaddr_map.find(vmIPportLink(packetS->saddr_(), packetS->source_(), packetS->daddr_(), packetS->dest_()));
				if(titer_index != c_branch->tag_rinvite_sdaddr_map.end() && titer_index->second < c_branch->tag_rinvite_sdaddr.size()) {
					vector<Call::sInviteSD_Addr>::iterator titer = c_branch->tag_rinvite_sdaddr.begin() + titer_index->second;
					++titer->counter;
					++titer->counter_by_cseq[packetS->cseq.number];
				} else {
					Call::sInviteSD_Addr tag_rinvite_sd;
					tag_rinvite_sd.saddr = packetS->saddr_();
					tag_rinvite_sd.daddr = packetS->daddr_();
					tag_rinvite_sd.saddr_first = packetS->saddr_(true);
					tag_rinvite_sd.daddr_first = packetS->daddr_(true);
					tag_rinvite_sd.saddr_first_protocol =
					tag_rinvite_sd.daddr_first_protocol = packetS->header_ip_protocol(true);
					tag_rinvite_sd.sport = packetS->source_();
					tag_rinvite_sd.dport = packetS->dest_();
					tag_rinvite_sd.counter = 1;
					tag_rinvite_sd.counter_by_cseq[packetS->cseq.number] = 1;
					c_branch->tag_rinvite_sdaddr.push_back(tag_rinvite_sd);
					c_branch->tag_rinvite_sdaddr_map[vmIPportLink(tag_rinvite_sd.saddr, tag_rinvite_sd.sport, tag_rinvite_sd.daddr, tag_rinvite_sd.dport)] = c_branch->tag_rinvite_sdaddr.size() - 1;
				}
			} else if(!(existInviteSdaddr || (in_dialog_invite && reverseInviteSdaddr_ignore_port))) {
				Call::sInviteSD_Addr invite_sd;
				invite_sd.saddr = packetS->saddr_();
				invite_sd.daddr = packetS->daddr_();
				invite_sd.saddr_first = packetS->saddr_(true);
				invite_sd.daddr_first = packetS->daddr_(true);
				invite_sd.saddr_first_protocol =
				invite_sd.daddr_first_protocol = packetS->header_ip_protocol(true);
				invite_sd.sport = packetS->source_();
				invite_sd.dport = packetS->dest_();
				invite_sd.counter = 1;
				invite_sd.counter_by_cseq[packetS->cseq.number] = 1;
				if(opt_sdp_check_direction_ext) {
					get_sip_peername(packetS, "\nFrom:", "\nf:", &invite_sd.caller, ppntt_from, ppndt_caller);
					get_sip_peername(packetS, "\nTo:", "\nt:", &invite_sd.called, ppntt_to, ppndt_called);
					get_sip_peername(packetS, "INVITE ", NULL, &invite_sd.called_invite, ppntt_invite, ppndt_called);
					detect_branch(packetS, branch, sizeof(branch), &branch_detected);
					invite_sd.branch = branch;
				}
				if(opt_callidmerge_header[0] != '\0') {
					invite_sd.callid = packetS->get_callid();
				}
				invite_sd.cseq_data[packetS->cseq.number] = CallStructs::sInviteCseqData(packet_time_us);
				c_branch->invite_sdaddr.push_back(invite_sd);
				inviteSdaddrIndex = c_branch->invite_sdaddr.size() - 1;
				c_branch->invite_sdaddr_map[vmIPportLink(invite_sd.saddr, invite_sd.sport, invite_sd.daddr, invite_sd.dport)] = inviteSdaddrIndex;
				c_branch->invite_sdaddr_all_confirmed = -1;
			}
		} else if(opt_sdp_check_direction_ext) {
			if(!(existInviteSdaddr || (in_dialog_invite && reverseInviteSdaddr_ignore_port))) {
				map<vmIPportLink, unsigned>::iterator riter_index = c_branch->rinvite_sdaddr_map.find(vmIPportLink(packetS->saddr_(), packetS->source_(), packetS->daddr_(), packetS->dest_()));
				if(riter_index != c_branch->rinvite_sdaddr_map.end() && riter_index->second < c_branch->rinvite_sdaddr.size()) {
					vector<Call::sInviteSD_Addr>::iterator riter = c_branch->rinvite_sdaddr.begin() + riter_index->second;
					existRInviteSdaddr = true;
					reverseInvite_index = riter_index->second;
					++riter->counter;
					++riter->counter_by_cseq[packetS->cseq.number];
				}
				if(!existRInviteSdaddr) {
					Call::sInviteSD_Addr rinvite_sd;
					rinvite_sd.saddr = packetS->saddr_();
					rinvite_sd.daddr = packetS->daddr_();
					rinvite_sd.saddr_first = packetS->saddr_(true);
					rinvite_sd.daddr_first = packetS->daddr_(true);
					rinvite_sd.saddr_first_protocol =
					rinvite_sd.daddr_first_protocol = packetS->header_ip_protocol(true);
					rinvite_sd.sport = packetS->source_();
					rinvite_sd.dport = packetS->dest_();
					rinvite_sd.counter = 1;
					rinvite_sd.counter_by_cseq[packetS->cseq.number] = 1;
					get_sip_peername(packetS, "\nFrom:", "\nf:", &rinvite_sd.caller, ppntt_from, ppndt_caller);
					get_sip_peername(packetS, "\nTo:", "\nt:", &rinvite_sd.called, ppntt_to, ppndt_called);
					get_sip_peername(packetS, "INVITE ", NULL, &rinvite_sd.called_invite, ppntt_invite, ppndt_called);
					detect_branch(packetS, branch, sizeof(branch), &branch_detected);
					rinvite_sd.branch = branch;
					c_branch->rinvite_sdaddr.push_back(rinvite_sd);
					c_branch->rinvite_sdaddr_map[vmIPportLink(rinvite_sd.saddr, rinvite_sd.sport, rinvite_sd.daddr, rinvite_sd.dport)] = c_branch->rinvite_sdaddr.size() - 1;
					reverseInvite_index = c_branch->rinvite_sdaddr.size() - 1;
				}
			}
		}
		if(inviteSdaddrIndex >= 0) {
			c_branch->invite_sdaddr_order.push_back(Call::sInviteSD_OrderItem(inviteSdaddrIndex, packet_time_us));
			if(c_branch->invite_sdaddr_last_ts && packet_time_us < c_branch->invite_sdaddr_last_ts) {
				c_branch->invite_sdaddr_bad_order = true;
			}
			c_branch->invite_sdaddr_last_ts = packet_time_us;
			__SYNC_INC(c_branch->sip_addr_version);
		}
		c_branch->invite_list_unlock();
		if(opt_enable_diameter && call->sip.invite_packets_counter > 1) {
			string sip_uri;
			string sip_to;
			string sip_from;
			get_sip_sip(packetS, "INVITE ", NULL, &sip_uri, ppntt_invite, ppndt_called);
			get_sip_sip(packetS, "\nTo:", "\nt:", &sip_to, ppntt_to, ppndt_called);
			get_sip_sip(packetS, "\nFrom:", "\nf:", &sip_from, ppntt_from, ppndt_caller);
			if(!sip_uri.empty()) {
				call->setDiameterToSip(sip_uri.c_str());
			}
			if(!sip_to.empty() && sip_to != sip_uri) {
				call->setDiameterToSip(sip_to.c_str());
			}
			if(!sip_from.empty()) {
				call->setDiameterFromSip(sip_from.c_str());
			}
			extern bool opt_diameter_match_user_session_id;
			if(opt_diameter_match_user_session_id) {
				const char *callidstr = packetS->callid_long ? packetS->callid_long : packetS->callid;
				if(callidstr && *callidstr) {
					call->setDiameterCallid(callidstr);
				}
			}
		}
	} else if(lastSIPresponseNum && IS_SIP_RESXXX(packetS->sip_method)) {
		if(call->timing.first_invite_time_us || call->timing.first_message_time_us) {
			if(lastSIPresponseNum == 100) {
				if(!call->timing.first_response_100_time_us) {
					call->timing.first_response_100_time_us = packet_time_us;
				}
			} else {
				if(!call->timing.first_response_xxx_time_us) {
					call->timing.first_response_xxx_time_us = packet_time_us;
				}
			}
			if(lastSIPresponseNum == 200) {
				if(!call->timing.first_response_200_time_us) {
					call->timing.first_response_200_time_us = packet_time_us;
				}
			}
			c_branch->invite_list_lock();
			map<vmIPportLink, unsigned>::iterator iter_index = c_branch->invite_sdaddr_map.find(vmIPportLink(packetS->daddr_(), packetS->dest_(),  packetS->saddr_(), packetS->source_()));
			if(iter_index != c_branch->invite_sdaddr_map.end() && iter_index->second < c_branch->invite_sdaddr.size()) {
				vector<Call::sInviteSD_Addr>::iterator iter = c_branch->invite_sdaddr.begin() + iter_index->second;
				map<u_int32_t, CallStructs::sInviteCseqData>::iterator iter_cseq = iter->cseq_data.find(packetS->cseq.number);
				if(iter_cseq != iter->cseq_data.end()) {
					if(lastSIPresponseNum == 100) {
						if(!iter_cseq->second.first_response_100_time_us) {
							iter_cseq->second.first_response_100_time_us = packet_time_us;
						}
					} else {
						if(!iter_cseq->second.first_response_xxx_time_us) {
							iter_cseq->second.first_response_xxx_time_us = packet_time_us;
						}
					}
					if(lastSIPresponseNum == 200) {
						if(!iter_cseq->second.first_response_200_time_us) {
							iter_cseq->second.first_response_200_time_us = packet_time_us;
						}
					}
				}
			}
			c_branch->invite_list_unlock();
		}
	}
	
	if(opt_enable_fraud && isFraudReady()) {
		char *ua = NULL;
		unsigned long ua_len = 0;
		ua = gettag_sip_ua(packetS, &ua_len);
		fraudSipPacket(packetS->saddr_(), packetS->daddr_(),
			       packetS->sip_method == INVITE && (existInviteSdaddr || existRInviteSdaddr || reverseInviteSdaddr_by_tag) ? REINVITE : packetS->sip_method,
			       packetS->getTimeval(), ua, ua_len);
	}

	call->check_reset_oneway(c_branch, packetS->saddr_(), packetS->source_(), packetS->daddr_(), packetS->dest_());
	
	detectCallerd = call->check_is_caller_called(c_branch,
						     packetS->get_callid(), packetS->sip_method, packetS->cseq.method,
						     packetS->saddr_(), packetS->daddr_(), 
						     packetS->saddr_(true), packetS->daddr_(true), packetS->header_ip_protocol(true),
						     packetS->source_(), packetS->dest_(),
						     &iscaller, &iscalled, 
						     (packetS->sip_method == INVITE && !existInviteSdaddr && !reverseInviteSdaddr) ||
						     IS_SIP_RES18X(packetS->sip_method),
						     reverseInviteSdaddr_by_tag);
	if(!detectCallerd && packetS->sip_method == RES2XX && packetS->cseq.method == INVITE) {
		detectCallerd = call->check_is_caller_called(c_branch,
							     packetS->get_callid(), RES2XX_INVITE, 0,
							     packetS->saddr_(), packetS->daddr_(), 
							     packetS->saddr_(true), packetS->daddr_(true), packetS->header_ip_protocol(true),
							     packetS->source_(), packetS->dest_(),
							     &iscaller, &iscalled, 
							     true);
	}
	
	if(detectCallerd) {
		call->handle_dscp(packetS->header_ip_(), iscaller > 0);
		from_called_side = reverse_direction_by_to_tag ? !IS_SIP_RESXXX(packetS->sip_method) : iscaller > 0;
	}
	call->handle_ttl(packetS->header_ip_());
	
	if(opt_norecord_header) {
		s = gettag_sip(packetS, "\nX-VoipMonitor-norecord:", &l);
		if(s) {
			call->stoprecording();
		}
	}

	// we have packet, extend pending destroy requests
	call->shift_destroy_call_at(c_branch, packetS->getTime_s(), lastSIPresponseNum);

	call->set_last_signal_packet_time_us(packet_time_us);

	if(packetS->call_cancel_lsr487) {
		c_branch->cancel_lsr487 = true;
	}
	if(lastSIPresponseNum != 0 && lastSIPresponse[0] != '\0' && 
	   (call->typeIsOnly(MESSAGE) ?
		((c_branch->lastSIPresponseNum != 487 && lastSIPresponseNum > c_branch->lastSIPresponseNum) ||
		 ((c_branch->lastSIPresponseNum == 401 || c_branch->lastSIPresponseNum == 407) && lastSIPresponseNum / 100 == 2)) :
		((c_branch->lastSIPresponseNum != 487 || 
		  (c_branch->new_invite_after_lsr487 && lastSIPresponseNum == 200) ||
		  (c_branch->cancel_lsr487 && lastSIPresponseNum/10 == 48)) &&
		 !c_branch->seeninviteok &&
		 !(c_branch->lastSIPresponseNum / 100 == 5 && lastSIPresponseNum / 100 == 5) &&
		 !(opt_keep_final_last_sip_response && c_branch->lastSIPresponseNum / 100 >= 2 && lastSIPresponseNum / 100 == 1 &&
		   !(c_branch->lastSIPresponseNum == 401 || c_branch->lastSIPresponseNum == 407)))) &&
	   (lastSIPresponseNum != 200 || packetS->cseq.method == INVITE || (opt_sip_message && packetS->cseq.method == MESSAGE)) &&
	   !(c_branch->cancelcseq.is_set() && packetS->cseq.is_set() && packetS->cseq == c_branch->cancelcseq)) {
		c_branch->lastSIPresponse = lastSIPresponse;
		c_branch->lastSIPresponseNum = lastSIPresponseNum;
		if(lastSIPresponseNum / 100 == 3 && c_branch->new_invite_after_lsr3xx &&
		   packetS->cseq.is_set() &&
		   c_branch->invitecseq_next.size() && find(c_branch->invitecseq_next.begin(), c_branch->invitecseq_next.end(), packetS->cseq) != c_branch->invitecseq_next.end()) {
			c_branch->new_invite_after_lsr3xx = false;
		} else if(lastSIPresponseNum / 100 == 3 && c_branch->new_invite_after_lsr3xx &&
			  !c_branch->new_invite_after_lsr3xx_via_branch.empty()) {
			detect_branch(packetS, branch, sizeof(branch), &branch_detected);
			if(c_branch->new_invite_after_lsr3xx_via_branch == branch) {
				c_branch->new_invite_after_lsr3xx = false;
			}
		} else if(lastSIPresponseNum >= 400 && packetS->cseq.method == INVITE &&
			  c_branch->new_invite_after_lsr3xx && c_branch->is_closed()) {
			c_branch->new_invite_after_lsr3xx = false;
		}
	}
	if(lastSIPresponseNum != 0 && lastSIPresponse[0] != '\0') {
		c_branch->sip_resp_hist_lock();
		c_branch->SIPresponse.push_back(Call::sSipResponse(lastSIPresponse, lastSIPresponseNum));
		c_branch->sip_resp_hist_unlock();
	}
	
	if(existsColumns.cdr_reason &&
	   (!opt_get_reason_from_bye_cancel || 
	    c_branch->reason_sip_cause == 0 || c_branch->reason_q850_cause == 0 || 
	    (opt_get_reason_from_bye_cancel && (packetS->sip_method == BYE || packetS->sip_method == CANCEL))) &&
	   !(packetS->sip_method == CANCEL && c_branch->seeninviteok &&
	     (c_branch->called_invite_branch_map.size() > 1 || call->is_multiple_to_branch(c_branch)))) {
		char *reason = gettag_sip(packetS, "reason:", &l);
		// one value per protocol in a message (RFC 3326), the lines and the comma separated values are read until both are found
		bool reason_sip_set = false;
		bool reason_q850_set = false;
		while(reason) {
			for(unsigned long value_pos = 0, value_length; value_pos < l; value_pos += value_length + 1) {
				char *value = reason + value_pos;
				char *value_end = strnchr_outside_quotes(value, ',', l - value_pos);
				value_length = value_end ? value_end - value : l - value_pos;
				char protocol[16];
				int cause;
				char text[1024];
				parse_reason_value(value, value_length, protocol, sizeof(protocol), &cause, text, sizeof(text));
				if(!strcasecmp(protocol, "SIP") && !reason_sip_set) {
					reason_sip_set = true;
					set_reason(packetS, cause, text, &c_branch->reason_sip_cause, &c_branch->reason_sip_text);
				} else if(!strcasecmp(protocol, "Q.850") && !reason_q850_set) {
					reason_q850_set = true;
					set_reason(packetS, cause, text, &c_branch->reason_q850_cause, &c_branch->reason_q850_text);
				}
			}
			if(reason_sip_set && reason_q850_set) {
				break;
			}
			// parseContents keeps only the first Reason line, the next ones are searched up to the end of the headers
			char *headers_end = packetS->parseContents.doubleEndLine;
			char *from = reason + l;
			reason = headers_end && headers_end - from >= 8 ? strncasestr(from, "\nReason:", headers_end - from) : NULL;
			if(reason) {
				reason += 8;
				for(l = 0; reason + l < headers_end && reason[l] != '\r' && reason[l] != '\n'; l++);
			}
		}
	}
	
	if(opt_remoteparty_caller[0] || opt_remoteparty_called[0]) {
		unsigned long remotePartyLen = 0;
		char *remoteParty = gettag_sip(packetS, "\nRemote-Party-ID:", &remotePartyLen);
		map<string, string> partyNumber;
		if(remoteParty && remotePartyLen) {
			do {
				char number[1024] = "";
				char party[1024] = "";
				parse_peername(remoteParty, remotePartyLen,
					       1, NULL,
					       number, sizeof(number), 
					       ppntt_undefined, ppndt_undefined);
				char *partyBegin = remotePartyLen >= 6 ? strncasestr(remoteParty, "party=", remotePartyLen) : NULL;
				if(partyBegin) {
					partyBegin += 6;
					char *partyEnd = partyBegin;
					while((partyEnd - remoteParty) < (int)remotePartyLen && *partyEnd != ';') {
						++partyEnd;
					}
					unsigned partyLen = MIN(partyEnd - partyBegin, (int)sizeof(party) - 1);
					strncpy(party, partyBegin, partyLen);
					party[partyLen] = 0;
				}
				if(party[0] && number[0]) {
					partyNumber[party] = number;
				}
				remoteParty = gettag(remoteParty , packetS->sipDataLen - (remoteParty - (packetS->data_()+ packetS->sipDataOffset)), NULL,
						     "\nRemote-Party-ID:", &remotePartyLen);
			}
			while(remoteParty && remotePartyLen);
			if(partyNumber.size()) {
				if(opt_remoteparty_caller[0]) {
					for(unsigned i = 0; i < opt_remoteparty_caller_v.size(); i++) {
						if(partyNumber.find(opt_remoteparty_caller_v[i]) != partyNumber.end()) {
							c_branch->caller = partyNumber[opt_remoteparty_caller_v[i]].c_str();
						}
					}
				}
				if(opt_remoteparty_called[0]) {
					for(unsigned i = 0; i < opt_remoteparty_called_v.size(); i++) {
						if(partyNumber.find(opt_remoteparty_called_v[i]) != partyNumber.end()) {
							c_branch->called_final = partyNumber[opt_remoteparty_called_v[i]].c_str();
						}
					}
				}
			}
		}
	}

	// check if it is BYE or OK(RES2XX)
	if(packetS->sip_method == INVITE) {
		if(!c_branch->premature_response_via_branch.empty() && packetS->cseq == c_branch->premature_response_cseq) {
			detect_branch(packetS, branch, sizeof(branch), &branch_detected);
			skip_invite_reactivation_due_to_premature_response = c_branch->premature_response_via_branch == branch;
		}
		if(!skip_invite_reactivation_due_to_premature_response) {
			// festr - 14.03.2015 - this prevents some type of call to process call in case of call merging
			// if(!call->seenbye) {
			call->setSeenBye(c_branch, false, 0, packetS->get_callid());
			call->setSeenOkBye(c_branch, false, 0, packetS->get_callid());
			call->setSeenByeAndOk(c_branch, false, 0, packetS->get_callid());
			call->setSeenCancelAndOk(c_branch, false, 0, packetS->get_callid());
			call->setSeenAuthFailed(c_branch, false, 0, packetS->get_callid());
			call->timing.destroy_call_at = 0;
			call->timing.destroy_call_at_bye = 0;
			call->timing.destroy_call_at_bye_confirmed = 0;
			if(c_branch->lastSIPresponseNum == 487) {
				c_branch->new_invite_after_lsr487 = true;
			}
			if(c_branch->lastSIPresponseNum / 100 == 3) {
				c_branch->new_invite_after_lsr3xx = true;
				detect_branch(packetS, branch, sizeof(branch), &branch_detected);
				c_branch->new_invite_after_lsr3xx_via_branch = branch;
			}
		}
		//update called number for each invite due to overlap-dialling
		if(((opt_sipoverlap && packetS->saddr_() == call->getSipcallerip(c_branch)) || opt_last_dest_number) && !reverseInviteSdaddr) {
			detect_to(packetS, to, sizeof(to), &to_detected);
			if(c_branch->caller != to) {
				c_branch->called_to =  to;
				detect_domain_to(packetS, domain_to, sizeof(domain_to), &domain_to_detected);
				c_branch->called_domain_to = domain_to;
			}
			if(opt_destination_number_mode == 2 || isSendCallInfoReady()) {
				detect_to_uri(packetS, to_uri, sizeof(to_uri), &to_uri_detected);
				if(to_uri[0] != '\0' && c_branch->caller != to_uri) {
					c_branch->called_uri = to_uri;
					detect_domain_to_uri(packetS, domain_to_uri, sizeof(domain_to_uri), &domain_to_uri_detected);
					c_branch->called_domain_uri = domain_to_uri;
				}
			}
		}
		//check and save CSeq for later to compare with OK 
		if(packetS->cseq.is_set()) {
			if(!c_branch->invitecseq.is_set()) {
				c_branch->invitecseq = packetS->cseq;
			} else if(packetS->cseq != c_branch->invitecseq) {
				if(!tag_content_to_detected) {
					get_sip_peertag(packetS, "\nTo:", "\nt:", tag_content_to, sizeof(tag_content_to), ppntt_to, ppndt_called_tag);
					tag_content_to_detected = true;
				}
				if(tag_content_to[0]) {
					c_branch->invitecseq_in_dialog.push_back(packetS->cseq);
					if(c_branch->invitecseq_in_dialog.size() > 10) {
						c_branch->invitecseq_in_dialog.pop_front();
					}
					in_dialog_invite = true;
				} else {
					c_branch->invitecseq_next.push_back(packetS->cseq);
				}
			}
			if(verbosity > 2)
				syslog(LOG_NOTICE, "Seen INVITE, CSeq: %u\n", c_branch->invitecseq.number);
		}
		for(int pass_authorization = 0; pass_authorization < 2; pass_authorization++) {
			s = gettag_sip(packetS, pass_authorization == 0 ? "\nAuthorization:" : "\nProxy-Authorization:", &l);
			if(s) {
				get_value_stringkeyval(s, packetS->datalen_() - (s - packetS->data_()), "username=\"", &c_branch->digest_username);
				break;
			}
		}
		++call->sip.onInvite_counter;
		if(isSendCallInfoReady()) {
			if(call && c_branch && detectCallerd) {
				process_ua(c_branch, packetS, from_called_side);
			}
			sSciPacketInfo *packet_info = NULL;
			if(useAdditionalPacketInformationInSendCallInfo()) {
				packet_info = new FILE_LINE(0) sSciPacketInfo;
				fillSciPacketInfo(packetS, INVITE, packet_info);
			}
			process_packet__parse_custom_headers(call, c_branch, packetS);
			sendCallInfoEvCall(c_branch, sci_invite, packetS->getTimeval(), call->sip.onInvite_counter, packet_info);
			if(packet_info) {
				delete packet_info;
			}
		}
		if(opt_conference_processing) {
			if(!call->merge.conference_is_main_leg &&
			   !call->merge.conference_is_leg &&
			   exists_sip_param(packetS, "\nContact:", "\nm:", "isfocus")) {
				unsigned long referred_by_length;
				char *referred_by = gettag_sip(packetS, "referred-by:", &referred_by_length);
				if(referred_by) {
					char number[1024];
					char domain[1024];
					parse_peername(referred_by, referred_by_length,
						       _peername, NULL,
						       number, sizeof(number),
						       ppntt_invite, ppndt_called);
					parse_peername(referred_by, referred_by_length,
						       _domain, NULL,
						       domain, sizeof(domain),
						       ppntt_invite, ppndt_called_domain);
					string referred_by = /*number[0] && domain[0] ?
							      string(number) + "@" + domain :*/
							     number[0] ?
							      number :
							      domain;
					if(!referred_by.empty()) {
						call->merge.conference_is_leg = true;
						call->merge.conference_referred_by = referred_by;
						call->merge.conference_referred_by_cseq = packetS->cseq;
						#if DEBUG_CONFERENCE_PROCESSING
						cout << call->merge.conference_referred_by << endl;
						cout << endl;
						#endif
					}
				}
			}
		}
	} else if(opt_sip_message && packetS->sip_method == MESSAGE) {
	 
		call->set_destroy_call_at(packetS->getTime_s(), 60);
		c_branch->seenmessageok = false;

		//check and save CSeq for later to compare with OK 
		if(packetS->cseq.is_set()) {
			c_branch->messagecseq = packetS->cseq;
			if(verbosity > 2)
				syslog(LOG_NOTICE, "Seen MESSAGE, CSeq: %u\n", c_branch->messagecseq.number);
		}

		if(call->sip.contenttype) delete [] call->sip.contenttype;
		call->sip.contenttype = new FILE_LINE(26003) char[contenttypelen + 1];
		strcpy(call->sip.contenttype, contenttypestr);
		
		// UPDATE TEXT
		char *rsltMessage;
		char *rsltMessageInfo;
		string rsltDestNumber;
		string rsltSrcNumber;
		unsigned int rsltContentLength;
		unsigned int rsltDcs = 0;
		Call::eVoicemail rsltVoicemail = Call::voicemail_na;
		int rslt_parse_packet__message = 
			parse_packet__message(packetS, call->sip.message != NULL,
					      &rsltMessage, &rsltMessageInfo, &rsltDestNumber, &rsltSrcNumber, &rsltContentLength,
					      &rsltDcs, &rsltVoicemail);
		switch(rslt_parse_packet__message) {
		case 2:
			if(rsltMessage) {
				if(call->sip.message) {
					delete [] call->sip.message;
				}
				call->sip.message = rsltMessage;
			} else {
				if(!call->sip.message) {
					call->sip.message = new FILE_LINE(26004) char[1];
					call->sip.message[0] = '\0';
				}
			}
			if(rsltMessageInfo) {
				if(call->sip.message_info) {
					delete [] call->sip.message_info;
				}
				call->sip.message_info = rsltMessageInfo;
			}
		case 1:
			call->sip.dcs = rsltDcs;
			call->sip.voicemail = rsltVoicemail;
			break;
		}
		if(rslt_parse_packet__message != -1) {
			if(rsltDestNumber.length()) {
				c_branch->called_final = rsltDestNumber;
				c_branch->updateDstnumFromMessage = true;
			}
			if(rsltSrcNumber.length()) {
				c_branch->caller = rsltSrcNumber.c_str();
			}
			if(rsltContentLength != (unsigned int)-1) {
				call->sip.content_length = rsltContentLength;
			}
		}
		
	} else if(packetS->sip_method == BYE) {
		__SYNC_INC(count_sip_bye);
		if(call->is_enable_set_destroy_call_at_for_call(c_branch, NULL, merged)) {
			//do not set destroy for BYE which belongs to first leg in case of merged legs through sip header
			if(!opt_call_branches ||
			   !call->is_multibranch() || !call->merge.has_second_merged_leg ||
			   call->is_closed_other_branches(c_branch)) {
				call->set_destroy_call_at(packetS->getTime_s(), 60);
				call->timing.destroy_call_at_bye = packetS->getTime_s() + opt_bye_timeout;
			} else {
				call->set_destroy_call_at(packetS->getTime_s(), 300);
			}
		}
		//check and save CSeq for later to compare with OK 
		if(packetS->cseq.is_set()) {
			call->setByeCseq(c_branch, &packetS->cseq);
			call->setSeenBye(c_branch, true, packet_time_us, packetS->get_callid());
			if(verbosity > 2)
				syslog(LOG_NOTICE, "Seen bye\n");
			if(opt_enable_fraud && isFraudReady()) {
				if(needCustomHeadersForFraud()) {
					process_packet__parse_custom_headers(call, c_branch, packetS);
				}
				fraudSeenByeCall(call, packetS->getTimeval());
			}
		}
		// save who hanged up 
		if(detectCallerd) {
			c_branch->whohanged = iscaller ? 1 : 0;
		} else {
			if(call->getSipcallerip(c_branch) == packetS->saddr_()) {
				c_branch->whohanged = 0;
			} else if(c_branch->sipcalledip[0] == packetS->saddr_() || call->getSipcalledip(c_branch) == packetS->saddr_()) {
				c_branch->whohanged = 1;
			}
		}
		++call->sip.onHangup_counter;
		if(isSendCallInfoReady()) {
			sSciPacketInfo *packet_info = NULL;
			if(useAdditionalPacketInformationInSendCallInfo()) {
				packet_info = new FILE_LINE(0) sSciPacketInfo;
				fillSciPacketInfo(packetS, INVITE, packet_info);
			}
			sendCallInfoEvCall(c_branch, sci_hangup, packetS->getTimeval(), call->sip.onHangup_counter, packet_info);
			if(packet_info) {
				delete packet_info;
			}
		}
		if(opt_conference_processing) {
			__SYNC_LOCK_USLEEP(call->merge.conference_legs_sync, 10);
			for(map<Call::sConferenceLegId, Call::sConferenceLegs*>::iterator iter = call->merge.conference_legs.begin(); iter != call->merge.conference_legs.end(); iter++) {
				if(iter->second->isConnect()) {
					iter->second->setDisconnectTime(packetS->getTimeUS());
				}
			}
			__SYNC_UNLOCK(call->merge.conference_legs_sync);
		}
	} else if(packetS->sip_method == CANCEL) {
		__SYNC_INC(count_sip_cancel);
		call->setSeenCancel(c_branch, true, packet_time_us, packetS->get_callid());

		if((opt_call_branches && !c_branch->seeninviteok) || call->is_multiple_to_branch(c_branch)) {
			detect_to(packetS, to, sizeof(to), &to_detected);
			detect_branch(packetS, branch, sizeof(branch), &branch_detected);
			call->cancel_ip_port_hash(c_branch, packetS->saddr_(), to, branch);
		}
		
		// CANCEL continues with Status: 200 canceling; 200 OK; 487 Req. terminated; ACK. Lets wait max 10 seconds and destroy call
		if(call->is_enable_set_destroy_call_at_for_failed_call(c_branch, NULL, merged)) {
			//do not set destroy for CANCEL which belongs to first leg in case of merged legs through sip header 
			if((!opt_call_branches ||
			    !call->is_multibranch() || call->is_closed_other_branches(c_branch)) &&
			   (!call->is_multiple_to_branch(c_branch) || call->all_branches_is_canceled(c_branch, false))) {
				call->set_destroy_call_at(packetS->getTime_s(),
							  (opt_quick_save_cdr == 2 ? 0 :
							  (opt_quick_save_cdr ? 1 : 10)));
			}
		}
		
		//check and save CSeq for later to compare with OK 
		if(packetS->cseq.is_set()) {
			c_branch->cancelcseq = packetS->cseq;
		}
	} else if(packetS->sip_method == NOTIFY) {
		if(opt_conference_processing && call->merge.conference_is_main_leg) {
			char *xml_data = NULL;
			unsigned xml_data_length = 0;
			if(!strcasecmp(contenttypestr, "application/conference-info+xml")) {
				unsigned long event_length;
				char *event = gettag_sip(packetS, "\nevent:", &event_length);
				if(event && event_length >= 10 && !strncasecmp(event, "conference", 10)) {
					unsigned long subsription_state_length;
					char *subscription_state = gettag_sip(packetS, "\nsubscription-state:", &subsription_state_length);
					if(subscription_state && subsription_state_length >= 6 && !strncasecmp(subscription_state, "active", 6)) {
						unsigned long l;
						char *contLengthPos = NULL;
						for(int pass = 0; pass < 2 && !contLengthPos; ++pass) {
							contLengthPos = gettag_sip(packetS,
										   pass ? 
										    LF_LINE_SEPARATOR "l:" : 
										    LF_LINE_SEPARATOR "Content-Length:",
										   &l);
						}
						if(contLengthPos) {
							unsigned data_length = packetS->sipDataLen - (contLengthPos - (packetS->data_() + packetS->sipDataOffset));
							for(int pass_line_separator = 0; pass_line_separator < 2 && !xml_data; pass_line_separator++) {
								xml_data = strnstr(contLengthPos, SIP_DBLLINE_SEPARATOR(pass_line_separator == 1), data_length);
								if(xml_data) {
									xml_data += SIP_DBLLINE_SEPARATOR_SIZE(pass_line_separator == 1);
								}
							}
							if(xml_data) {
								xml_data_length = data_length - (xml_data - contLengthPos);
							}
						}
					}
				}
			}
			if(xml_data) {
				list<string> branch;
				if(getbranch_xml("users", (const char*)xml_data, xml_data_length, &branch)) {
					string user_entity;
					string endpoint_entity;
					string status;
					for(list<string>::iterator iter = branch.begin(); iter != branch.end(); iter++) {
						user_entity = gettag_xml("user entity", iter->c_str());
						endpoint_entity = gettag_xml("endpoint entity", iter->c_str());
						status = getvalue_xml("status", iter->c_str());
						if(!user_entity.empty() && !endpoint_entity.empty()) {
							break;
						}
					}
					if(!user_entity.empty() && !endpoint_entity.empty()) {
						char number[1024];
						char domain[1024];
						parse_peername(user_entity.c_str(), user_entity.length(),
							       _peername, NULL,
							       number, sizeof(number),
							       ppntt_invite, ppndt_called);
						parse_peername(user_entity.c_str(), user_entity.length(),
							       _domain, NULL,
							       domain, sizeof(domain),
							       ppntt_invite, ppndt_called_domain);
						user_entity = /*number[0] && domain[0] ?
							       string(number) + "@" + domain :*/
							      number[0] ?
							       number :
							       domain;
						parse_peername(endpoint_entity.c_str(), endpoint_entity.length(),
							       _peername, NULL,
							       number, sizeof(number),
							       ppntt_invite, ppndt_called);
						parse_peername(endpoint_entity.c_str(), endpoint_entity.length(),
							       _domain, NULL,
							       domain, sizeof(domain),
							       ppntt_invite, ppndt_called_domain);
						endpoint_entity = /*number[0] && domain[0] ?
								   string(number) + "@" + domain :*/
								  number[0] ?
								   number :
								   domain;
						#if DEBUG_CONFERENCE_PROCESSING
						cout << user_entity << endl;
						cout << endpoint_entity << endl;
						cout << status << endl;
						cout << endl;
						#endif
						__SYNC_LOCK_USLEEP(call->merge.conference_legs_sync, 10);
						Call::sConferenceLegs *legs = NULL;
						Call::sConferenceLegId legId;
						legId.user_entity = user_entity;
						legId.endpoint_entity = endpoint_entity;
						map<Call::sConferenceLegId, Call::sConferenceLegs*>::iterator iter = call->merge.conference_legs.find(legId);
						if(iter != call->merge.conference_legs.end()) {
							legs = iter->second;
						} else if(status != "disconnected") {
							legs = new FILE_LINE(0) Call::sConferenceLegs;
							call->merge.conference_legs[legId] = legs;
						}
						if(legs) {
							if(legs->isConnect()) {
								if(status == "disconnected") {
									legs->setDisconnectTime(packet_time_us);
								}
							} else {
								if(status != "disconnected") {
									legs->addLeg(user_entity.c_str(), endpoint_entity.c_str(), packet_time_us);
								}
							}
						}
						__SYNC_UNLOCK(call->merge.conference_legs_sync);
					}
				}
			}
		}
	} else if(IS_SIP_RESXXX(packetS->sip_method)) {
		if(packetS->sip_method == RES2XX) {
			c_branch->seenRES2XX = true;
			// if the progress time was not set yet set it here so PDD (Post Dial Delay) is accurate if no ringing is present
			if(packetS->cseq.method == BYE) {
				call->setSeenOkBye(c_branch, true, packet_time_us, packetS->get_callid());
				if(!call->existsByeCseq(c_branch, &packetS->cseq)) {
					call->setByeCseq(c_branch, &packetS->cseq);
					call->setSeenBye(c_branch, true, packet_time_us, packetS->get_callid());
				}
			}
			if(packetS->cseq.method != BYE ||
			   !call->existsByeCseq(c_branch, &packetS->cseq)) {
				c_branch->seenRES2XX_no_BYE = true;
				if(!call->timing.progress_time_us && packetS->cseq.method == INVITE) {
					call->timing.progress_time_us = packet_time_us;
				}
			}
			if(opt_call_id_alternative[0] &&
			   (packetS->cseq.method == INVITE || packetS->cseq.method == BYE) &&
			   c_branch->lastSIPresponseNum == 487) {
				call->call_id_alternative_lock();
				if(call->id.call_id_alternative && call->id.call_id_alternative->size()) {
					c_branch->lastSIPresponse = packetS->lastSIPresponse;
					c_branch->lastSIPresponseNum = packetS->lastSIPresponseNum;
				}
				call->call_id_alternative_unlock();
			}
			// if it is OK check for BYE
			if(packetS->cseq.is_set()) {
				if(verbosity > 2) {
					syslog(LOG_NOTICE, "Cseq: %i / %u\n", packetS->cseq.method, packetS->cseq.number);
				}
				if(packetS->cseq.method == BYE &&
				   call->existsByeCseq(c_branch, &packetS->cseq)) {
					__SYNC_INC(count_sip_bye_confirmed);
					// terminate successfully acked call, put it into mysql CDR queue and remove it from calltable 
					bool okByeRes2xx = true;
					if(call->is_multiple_to_branch(c_branch)) {
						detect_to(packetS, to, sizeof(to), &to_detected);
						if(call->to_is_canceled(c_branch, to)) {
							okByeRes2xx = false;
						}
					}
					if(okByeRes2xx) {
						call->setSeenByeAndOk(c_branch, true, packet_time_us, packetS->get_callid());
						c_branch->unconfirmed_bye = false;
						
						// update who hanged up 
						if(detectCallerd) {
							c_branch->whohanged = iscaller ? 0 : 1;
						} else {
							if(call->getSipcallerip(c_branch) == packetS->daddr_()) {
								c_branch->whohanged = 0;
							} else if(c_branch->sipcalledip[0] == packetS->daddr_() || call->getSipcalledip(c_branch) == packetS->daddr_()) {
								c_branch->whohanged = 1;
							}
						}

						// Whan voipmonitor listens for both SIP legs (with the same Call-ID it sees both BYE and should save both 200 OK after BYE so closing call after the 
						// first 200 OK will not save the second 200 OK. So rather wait for 5 seconds for some more messages instead of closing the call. 

						// destroy call after 5 seonds from now 
						if(call->is_enable_set_destroy_call_at_for_call(c_branch, &packetS->cseq, merged)) {
							if(!opt_call_branches ||
							   !call->is_multibranch() || !call->merge.has_second_merged_leg ||
							   call->is_closed_other_branches(c_branch)) {
								call->set_destroy_call_at(packetS->getTime_s(),
											  (opt_quick_save_cdr == 2 ? 0 :
											  (opt_quick_save_cdr ? 1 : 5)));
								call->timing.destroy_call_at_bye_confirmed = packetS->getTime_s() + opt_bye_confirmed_timeout;
							} else {
								call->set_destroy_call_at(packetS->getTime_s(), 300);
							}
						}
						#if EXPERIMENTAL_SEPARATE_PROCESSSING
						if(opt_ignore_rtp_after_bye_confirmed && separate_processing() == cSeparateProcessing::_sip) {
							sendCloseCall(call->id.call_id.c_str(), 
								      call->first_packet_time_us, 
								      call->flags,
								      cSeparateProcessing::_stop_processing, 
								      packetS->getTimeUS());
						}
						#endif
					}
					process_packet__parse_custom_headers(call, c_branch, packetS);
					goto endsip_save_packet;
				}
				else if((packetS->cseq.method == INVITE && 
					   (packetS->cseq == c_branch->invitecseq || 
					    (c_branch->invitecseq_next.size() && find(c_branch->invitecseq_next.begin(), c_branch->invitecseq_next.end(), packetS->cseq) != c_branch->invitecseq_next.end()) ||
					    (c_branch->invitecseq_in_dialog.size() && find(c_branch->invitecseq_in_dialog.begin(), c_branch->invitecseq_in_dialog.end(), packetS->cseq) != c_branch->invitecseq_in_dialog.end()))) ||
					  (opt_sip_message && packetS->cseq.method == MESSAGE && packetS->cseq == c_branch->messagecseq)) {
					c_branch->invite_list_lock();
					map<vmIPportLink, unsigned>::iterator iter_index = c_branch->invite_sdaddr_map.find(vmIPportLink(packetS->daddr_(), packetS->dest_(),  packetS->saddr_(), packetS->source_()));
					if(iter_index != c_branch->invite_sdaddr_map.end() && iter_index->second < c_branch->invite_sdaddr.size()) {
						vector<Call::sInviteSD_Addr>::iterator iter = c_branch->invite_sdaddr.begin() + iter_index->second;
						iter->confirmed = true;
						c_branch->invite_sdaddr_all_confirmed = -1;
						__SYNC_INC(c_branch->sip_addr_version);
					}
					vmIP tag_rinvite_confirmed_ip;
					vmPort tag_rinvite_confirmed_port;
					map<vmIPportLink, unsigned>::iterator titer_index = c_branch->tag_rinvite_sdaddr_map.find(vmIPportLink(packetS->daddr_(), packetS->dest_(), packetS->saddr_(), packetS->source_()));
					if(titer_index != c_branch->tag_rinvite_sdaddr_map.end() && titer_index->second < c_branch->tag_rinvite_sdaddr.size()) {
						vector<Call::sInviteSD_Addr>::iterator titer = c_branch->tag_rinvite_sdaddr.begin() + titer_index->second;
						titer->confirmed = true;
						tag_rinvite_confirmed_ip = titer->saddr;
						tag_rinvite_confirmed_port = titer->sport;
						__SYNC_INC(c_branch->sip_addr_version);
					}
					c_branch->invite_list_unlock();
					if(sverb.reverse_invite && tag_rinvite_confirmed_ip.isSet()) {
						cout << "reverse invite by tag: confirm / " << call->id.call_id << endl;
					}
					if(tag_rinvite_confirmed_ip.isSet() &&
					   (tag_rinvite_confirmed_port != call->getSipcallerport(c_branch) || tag_rinvite_confirmed_ip != call->getSipcallerip(c_branch)) &&
					   tag_rinvite_confirmed_ip != call->getSipcalledip(c_branch) &&
					   !c_branch->in_proxy(tag_rinvite_confirmed_ip, tag_rinvite_confirmed_port)) {
						c_branch->proxy_add(tag_rinvite_confirmed_ip, tag_rinvite_confirmed_port);
					}
					bool branch_answer_first = false;
					if(packetS->cseq.method == INVITE) {
						c_branch->seeninviteok = true;
						c_branch->seenbye_and_ok_permanent = false;
						if(!c_branch->connect_time_us) {
							c_branch->connect_time_us = packet_time_us;
							branch_answer_first = true;
						}
						if(!call->timing.connect_time_us) {
							call->timing.connect_time_us = c_branch->connect_time_us;
							if(opt_enable_fraud && isFraudReady()) {
								if(needCustomHeadersForFraud()) {
									process_packet__parse_custom_headers(call, c_branch, packetS);
								}
								fraudConnectCall(call, packetS->getTimeval());
							}
						}
					} else {
						if(!c_branch->seenmessageok) {
							branch_answer_first = true;
						}
						c_branch->seenmessageok = true;
					}
					
					if(opt_update_dstnum_onanswer &&
					   !c_branch->updateDstnumOnAnswer && !c_branch->updateDstnumFromMessage &&
					   c_branch->called_invite_branch_map.size() > 1) {
						detect_branch(packetS, branch, sizeof(branch), &branch_detected);
						if(branch[0] != '\0') {
							bool use_uri = false;
							if(opt_destination_number_mode == 2) {
								use_uri = 1;
							} else {
								map<string, bool> variants_to_uri;
								map<string, bool> variants_to;
								for(map<string, Call::sCalledInviteBranchItem>::iterator iter = c_branch->called_invite_branch_map.begin(); iter != c_branch->called_invite_branch_map.end(); iter++) {
									variants_to_uri[iter->second.to_uri] = true;
									variants_to[iter->second.to] = true;
								}
								use_uri = variants_to_uri.size() > variants_to.size();
							}
							map<string, Call::sCalledInviteBranchItem>::iterator iter = c_branch->called_invite_branch_map.find(branch);
							if(iter != c_branch->called_invite_branch_map.end() &&
							   c_branch->caller != (opt_destination_number_mode == 2 && iter->second.to_uri.length() ? iter->second.to_uri : iter->second.to)) {
								c_branch->called_to = iter->second.to;
								c_branch->called_uri = iter->second.to_uri;
								c_branch->called_final = use_uri ? iter->second.to_uri : iter->second.to;
								c_branch->called_domain_to = iter->second.domain_to;
								c_branch->called_domain_uri = iter->second.domain_to_uri;
								c_branch->called_domain_final = use_uri ? iter->second.domain_to_uri : iter->second.domain_to;
								c_branch->updateDstnumOnAnswer = true;
							}
						}
					}
					
					if(branch_answer_first) {
						call->branches.main_id = c_branch->branch_id;
						if(c_branch->connect_time_us) {
							call->timing.connect_time_us = c_branch->connect_time_us;
						}
					}
					
					if(verbosity > 2)
						syslog(LOG_NOTICE, "Call answered\n");
					++call->sip.onCall_2XX_counter;
					if(call->sip.onCall_2XX_counter == 1) {
						if(call->typeIs(INVITE)) {
							process_packet__parse_custom_headers(call, c_branch, packetS);
							ClientThreads.onCall(call->id.call_id.c_str(),
									     lastSIPresponseNum, c_branch->callername.c_str(), c_branch->caller.c_str(), call->get_called(c_branch),
									     call->getSipcallerip(c_branch), call->getSipcalledip(c_branch),
									     custom_headers_cdr ? custom_headers_cdr->getScreenPopupFieldsString(call, INVITE).c_str() : "");
						}
					}
					if(isSendCallInfoReady()) {
						sSciPacketInfo *packet_info = NULL;
						if(useAdditionalPacketInformationInSendCallInfo()) {
							packet_info = new FILE_LINE(0) sSciPacketInfo;
							fillSciPacketInfo(packetS, INVITE, packet_info);
						}
						sendCallInfoEvCall(c_branch, sci_200, packetS->getTimeval(), call->sip.onCall_2XX_counter, packet_info);
						if(packet_info) {
							delete packet_info;
						}
					}
					c_branch->invite_list_lock();
					if(opt_sdp_check_direction_ext) {
						map<vmIPportLink, unsigned>::iterator riter_index = c_branch->rinvite_sdaddr_map.find(vmIPportLink(packetS->daddr_(), packetS->dest_(),  packetS->saddr_(), packetS->source_()));
						if(riter_index != c_branch->rinvite_sdaddr_map.end() && riter_index->second < c_branch->rinvite_sdaddr.size()) {
							reverseInviteConfirmSdaddr = true;
							reverseInvite_index = riter_index->second;
							if(sverb.reverse_invite) {
								cout << "reverse invite: confirm / " << call->id.call_id << endl;
							}
							map<vmIPportLink, unsigned>::iterator iter_index = c_branch->invite_sdaddr_map.find(vmIPportLink(packetS->saddr_(), packetS->source_(), packetS->daddr_(), packetS->dest_()));
							if(iter_index != c_branch->invite_sdaddr_map.end() && iter_index->second < c_branch->invite_sdaddr.size()) {
								mainInviteForReverse_index = iter_index->second;
							}
						}
					} else {
						map<vmIPportLink, unsigned>::iterator iter_index = c_branch->invite_sdaddr_map.find(vmIPportLink(packetS->saddr_(), packetS->source_(), packetS->daddr_(), packetS->dest_()));
						if(iter_index != c_branch->invite_sdaddr_map.end() && iter_index->second < c_branch->invite_sdaddr.size()) {
							reverseInviteConfirmSdaddr = true;
							if(sverb.reverse_invite) {
								cout << "reverse invite: confirm / " << call->id.call_id << endl;
							}
						}
					}
					c_branch->invite_list_unlock();
				} else if(packetS->cseq.method == CANCEL &&
					  c_branch->cancelcseq.is_set() && packetS->cseq == c_branch->cancelcseq) {
					__SYNC_INC(count_sip_cancel_confirmed);
					call->setSeenCancelAndOk(c_branch, true, packet_time_us, packetS->get_callid());
					process_packet__parse_custom_headers(call, c_branch, packetS);
					#if EXPERIMENTAL_SEPARATE_PROCESSSING
					if(opt_ignore_rtp_after_cancel_confirmed && separate_processing() == cSeparateProcessing::_sip) {
						sendCloseCall(call->id.call_id.c_str(), 
							      call->first_packet_time_us, 
							      call->flags,
							      cSeparateProcessing::_stop_processing, 
							      packetS->getTimeUS());
					}
					#endif
					goto endsip_save_packet;
				}
			}
			if(opt_conference_processing &&
			   call->merge.conference_is_leg &&
			   packetS->cseq == call->merge.conference_referred_by_cseq) {
				call->merge.conference_referred_by_ok_time = packet_time_us;
			}
		} else if(IS_SIP_RES18X(packetS->sip_method)) {
			c_branch->seenRES18X = true;
			if(!call->timing.progress_time_us) {
				call->timing.progress_time_us = packet_time_us;
			}
			++call->sip.onCall_18X_counter;
			if(call->sip.onCall_18X_counter == 1) {
				if(call->typeIs(INVITE)) {
					process_packet__parse_custom_headers(call, c_branch, packetS);
					ClientThreads.onCall(call->id.call_id.c_str(),
							     lastSIPresponseNum, c_branch->callername.c_str(), c_branch->caller.c_str(), call->get_called(c_branch),
							     call->getSipcallerip(c_branch), call->getSipcalledip(c_branch),
							     custom_headers_cdr ? custom_headers_cdr->getScreenPopupFieldsString(call, INVITE).c_str() : "");
				}
			}
			if(isSendCallInfoReady()) {
				sSciPacketInfo *packet_info = NULL;
				if(useAdditionalPacketInformationInSendCallInfo()) {
					packet_info = new FILE_LINE(0) sSciPacketInfo;
					fillSciPacketInfo(packetS, INVITE, packet_info);
				}
				sendCallInfoEvCall(c_branch, sci_18X, packetS->getTimeval(), call->sip.onCall_18X_counter, packet_info);
				if(packet_info) {
					delete packet_info;
				}
			}
			call->timing.destroy_call_at = 0;
			call->timing.destroy_call_at_bye = 0;
			call->timing.destroy_call_at_bye_confirmed = 0;
		} else if((packetS->cseq.method == INVITE || 
			   (opt_sip_message && packetS->cseq.method == MESSAGE) || 
			   (packetS->cseq.method == PRACK && packetS->lastSIPresponseNum == 481)) &&
			  (IS_SIP_RES3XX(packetS->sip_method) || IS_SIP_RES4XX(packetS->sip_method) || packetS->sip_method == RES5XX || packetS->sip_method == RES6XX)) {
			if(opt_enable_premature_response && packetS->cseq.method == INVITE) {
				detect_branch(packetS, branch, sizeof(branch), &branch_detected);
				if(branch[0] && c_branch->called_invite_branch_map.find(branch) == c_branch->called_invite_branch_map.end()) {
					c_branch->premature_response_via_branch = branch;
					c_branch->premature_response_cseq = packetS->cseq;
				}
			}
			if((IS_SIP_RES4XX(packetS->sip_method) &&
			    packetS->lastSIPresponseNum != 401 && packetS->lastSIPresponseNum != 407 && packetS->lastSIPresponseNum != 491 &&
			    ((opt_call_branches && !c_branch->seeninviteok) || call->is_multiple_to_branch(c_branch))) ||
			   ((packetS->sip_method == RES5XX || packetS->sip_method == RES6XX) &&
			    packetS->lastSIPresponseNum != 501 &&
			    opt_call_branches && !c_branch->seeninviteok)) {
				detect_to(packetS, to, sizeof(to), &to_detected);
				detect_branch(packetS, branch, sizeof(branch), &branch_detected);
				call->cancel_ip_port_hash(c_branch, packetS->daddr_(), to, branch);
			}
			if(opt_ignore_rtp_after_response && !c_branch->ignore_rtp_after_response_time_usec) {
				if(opt_call_branches ||
				   !call->is_multiple_to_branch(c_branch) || call->all_branches_is_canceled(c_branch, false)) {
					vector<int>::iterator iter = std::lower_bound(opt_ignore_rtp_after_response_list.begin(), opt_ignore_rtp_after_response_list.end(), packetS->lastSIPresponseNum);
					if(iter != opt_ignore_rtp_after_response_list.end() && *iter == packetS->lastSIPresponseNum) {
						c_branch->ignore_rtp_after_response_time_usec = packet_time_us;
						#if EXPERIMENTAL_SEPARATE_PROCESSSING
						if(separate_processing() == cSeparateProcessing::_sip) {
							sendCloseCall(call->id.call_id.c_str(), 
								      call->first_packet_time_us, 
								      call->flags,
								      cSeparateProcessing::_stop_processing, 
								      packetS->getTimeUS());
						}
						#endif
					}
				}
			}
			if(lastSIPresponseNum == 487) {
				fraudSessionCanceledCall(call, packetS->getTimeval());
			}
			if(lastSIPresponseNum == 481) {
				// 481 CallLeg/Transaction doesnt exist - set timeout to 180 seconds
				if(!opt_call_branches ||
				   !call->is_multibranch() || call->is_closed_other_branches(c_branch)) {
					if(call->is_enable_set_destroy_call_at_for_failed_call(c_branch, &packetS->cseq, merged)) {
						call->set_destroy_call_at(packetS->getTime_s(), 180);
					} else if(c_branch->seenbye_and_ok_permanent) {
						call->set_destroy_call_at(packetS->getTime_s(), 60);
					}
				}
			} else if(lastSIPresponseNum == 491) {
				// do not set timeout for 491
			} else if(lastSIPresponseNum != 401 && lastSIPresponseNum != 407 && lastSIPresponseNum != 501) {
				// save packet 
				if(call->is_enable_set_destroy_call_at_for_failed_call(c_branch, &packetS->cseq, merged)) {
					if((!opt_call_branches ||
					    !call->is_multibranch() || call->is_closed_other_branches(c_branch)) &&
					   (!call->is_multiple_to_branch(c_branch) || call->all_branches_is_canceled(c_branch, false))) {
						call->set_destroy_call_at(packetS->getTime_s(), (packetS->sip_method == RES300 ? opt_redirect_response_300_timeout : opt_response_default_timeout));
					}
				}
				if(opt_call_branches && call->is_multibranch() &&
				   !call->timing.connect_time_us &&
				   !c_branch->seenmessageok &&
				   c_branch->branch_id == call->branches.main_id &&
				   c_branch->is_closed()) {
					call->branches_lock();
					for(int i = (int)call->branches.next.size() - 1; i >= -1; i--) {
						CallBranch *o_branch = i >= 0 ? call->branches.next[i] : &call->branches.first;
						if(o_branch->branch_id != c_branch->branch_id && !o_branch->is_closed()) {
							call->branches.main_id = o_branch->branch_id;
							break;
						}
					}
					call->branches_unlock();
				}
				if(lastSIPresponseNum == 488 || lastSIPresponseNum == 606) {
					call->fax.not_acceptable = true;
				} else if(lastSIPresponseNum == 403) {
					call->setSeenAuthFailed(c_branch, true, packet_time_us, packetS->get_callid());
					#if EXPERIMENTAL_SEPARATE_PROCESSSING
					if(opt_ignore_rtp_after_auth_failed && separate_processing() == cSeparateProcessing::_sip) {
						sendCloseCall(call->id.call_id.c_str(), 
							      call->first_packet_time_us, 
							      call->flags,
							      cSeparateProcessing::_stop_processing, 
							      packetS->getTimeUS());
					}
					#endif
				} else if(IS_SIP_RES3XX(packetS->sip_method)) {
					c_branch->invite_list_lock();
					map<vmIPportLink, unsigned>::iterator iter_index = c_branch->invite_sdaddr_map.find(vmIPportLink(packetS->daddr_(), packetS->dest_(), packetS->saddr_(), packetS->source_()));
					if(iter_index != c_branch->invite_sdaddr_map.end() && iter_index->second < c_branch->invite_sdaddr.size()) {
						vector<Call::sInviteSD_Addr>::iterator iter = c_branch->invite_sdaddr.begin() + iter_index->second;
						iter->redirect = true;
						__SYNC_INC(c_branch->sip_addr_version);
					}
					c_branch->invite_list_unlock();
					// remove all RTP  
					call->removeFindTables(c_branch);
					c_branch->ipport_n = 0;
					extern bool opt_remove_rtp_streams_after_resp3xx;
					if(opt_remove_rtp_streams_after_resp3xx) {
						call->setFlagForRemoveRTP(c_branch);
					}
				}
				process_packet__parse_custom_headers(call, c_branch, packetS);
				goto endsip_save_packet;
			} else if(!call->timing.destroy_call_at) {
				if(call->is_enable_set_destroy_call_at_for_failed_call(c_branch, &packetS->cseq, merged) &&
				   (!opt_call_branches ||
				    !call->is_multibranch() || call->is_closed_other_branches(c_branch))) {
					call->set_destroy_call_at(packetS->getTime_s(), 60);
				}
			}
		} else if(packetS->cseq.method == BYE &&
			  !c_branch->seenbye_and_ok &&
			  IS_SIP_RES4XX(packetS->sip_method) &&
			  call->existsByeCseq(c_branch, &packetS->cseq) &&
			  lastSIPresponseNum == 481) {
			c_branch->unconfirmed_bye = true;
		}
	}

	if(packetS->sip_method == INVITE || (opt_sip_message && packetS->sip_method == MESSAGE)) {
		detect_branch(packetS, branch, sizeof(branch), &branch_detected);
		if(branch[0] != '\0') {
			detect_to_uri(packetS, to_uri, sizeof(to_uri), &to_uri_detected);
			detect_to(packetS, to, sizeof(to), &to_detected);
			if(to_uri[0] != '\0' || to[0] != '\0') {
				detect_domain_to_uri(packetS, domain_to_uri, sizeof(domain_to_uri), &domain_to_uri_detected);
				detect_domain_to(packetS, domain_to, sizeof(domain_to), &domain_to_detected);
				Call::sCalledInviteBranchItem item;
				item.to = to;
				item.to_uri = to_uri;
				item.domain_to = domain_to;
				item.domain_to_uri = domain_to_uri;
				c_branch->called_invite_branch_map[branch] = item;
			}
		}
		if(!packetS->_createCall && !existInviteSdaddr && !reverseInviteSdaddr) {
			call->flags = setCallFlags(call->flags, &call->nat_aliases,
						   packetS->saddr_(), packetS->daddr_(),
						   c_branch->caller.c_str(), call->get_called(c_branch),
						   c_branch->caller_domain.c_str(), call->get_called_domain(c_branch),
						   &packetS->parseContents,
						   packetS->sensor_id_(),
						   true);
		}
		if(!(reverseInviteSdaddr || (in_dialog_invite && reverseInviteSdaddr_ignore_port) || reverseInviteSdaddr_by_tag)) {
			bool diff_src = packetS->source_() != call->getSipcallerport(c_branch) || packetS->saddr_() != call->getSipcallerip(c_branch);
			if(diff_src && !c_branch->in_proxy(packetS->saddr_(), packetS->source_())) {
				c_branch->proxy_add(packetS->saddr_(), packetS->source_());
			}
			if((diff_src || branch == c_branch->last_via_branch) &&
			   (packetS->dest_() != call->getSipcallerport(c_branch) || packetS->daddr_() != call->getSipcallerip(c_branch)) && 
			   (packetS->dest_() != call->getSipcalledport(c_branch) || packetS->daddr_() != call->getSipcalledip(c_branch)) && 
			   !c_branch->in_proxy(packetS->daddr_(), packetS->dest_())) {
				if(!(!opt_call_branches &&
				     opt_sdp_check_direction_ext &&
				     packetS->saddr_() == call->getSipcallerip(c_branch) && 
				     packetS->source_() == call->getSipcallerport(c_branch) &&
				     call->all_invite_is_multibranch(c_branch, packetS->saddr_(), packetS->source_()))) {
					c_branch->proxy_add(call->getSipcalledip(c_branch), call->getSipcalledport(c_branch));
					call->setSipcalledip(c_branch, packetS->daddr_(), packetS->daddr_(true), packetS->header_ip_protocol(true), packetS->dest_(), packetS->get_callid());
				}
			}
			c_branch->last_via_branch = branch;
		}
	}

	if(opt_norecord_header) {
		s = gettag_sip(packetS, "\nX-VoipMonitor-norecord:", &l);
		if(s) {
			call->stoprecording();
		}
	}

	// pause or unpause recording based on header defined in config by option pauserecordingheader = X-voipmponitor-pause-recording*/
	if(opt_silenceheader[0] != '\0') {
		char *silenceheaderval = gettag_sip(packetS, opt_silenceheader, &l);
		if(silenceheaderval) {
			syslog(LOG_DEBUG, "opt_silenceheader found, its val: %.*s", (int)l, silenceheaderval);
			if(strncmp(silenceheaderval, "pause", l) == 0) {
				call->media.silencerecording = 1;
				if (logPacketSipMethodCall_enable)
					 syslog(LOG_NOTICE, "opt_silenceheader PAUSED recording");
			} else {
				call->media.silencerecording = 0;
				if (logPacketSipMethodCall_enable)
					 syslog(LOG_NOTICE, "opt_silenceheader UNPAUSED recording");
			}
		} else {
			if (logPacketSipMethodCall_enable)
				 syslog(LOG_DEBUG, "No opt_silenceheader in SIP packet");
		}
	}

	if(opt_energylevelheader[0] != '\0') {
		char *energylevelheader_val = gettag_sip(packetS, opt_energylevelheader, &l);
		if(energylevelheader_val) {
			call->media.save_energylevels = true;
		}
	}
	
	// pause / unpause recording based on 182 queued / update & ok
	if (opt_182queuedpauserecording) {
		switch (packetS->sip_method) {
		case RES182:
			if (logPacketSipMethodCall_enable) 
				 syslog(LOG_DEBUG, "opt_182queuedpauserecording SIP 182 queued, pausing recording.");
			call->media.recordingpausedby182 = 1;
			call->media.silencerecording = 1;
			break;
		case UPDATE:
			if (call->media.recordingpausedby182) {
				if(packetS->cseq.is_set()) {
					if (logPacketSipMethodCall_enable) 
						 syslog(LOG_DEBUG, "opt_182queuedpauserecording UPDATE preparing unpausing recording, waiting for OK with same CSeq");
					c_branch->updatecseq = packetS->cseq;
					call->media.recordingpausedby182 = 2;
				} else {
					if (logPacketSipMethodCall_enable) 
						 syslog(LOG_WARNING, "opt_182queuedpauserecording WARNING Not recognized UPDATE's CSeq!");
				}
			} 
			break;
		case RES2XX:
			if (call->media.recordingpausedby182 == 2) {
				if(packetS->cseq.is_set()) {
					if(c_branch->updatecseq.is_set() && packetS->cseq == c_branch->updatecseq) {
						if (logPacketSipMethodCall_enable) 
							 syslog(LOG_DEBUG, "opt_182queuedpauserecording OK on UPDATE unpausing recording");
						call->media.recordingpausedby182 = 0;
						call->media.silencerecording = 0;
					}
				} else {
					if (logPacketSipMethodCall_enable) 
						 syslog(LOG_WARNING, "opt_182queuedpauserecording WARNING Not recognized OK's CSeq (received)");
				} 
			}
			break;
		}
	}

	if(packetS->sip_method == INFO) {
		s = gettag_sip(packetS, "\nSignal:", &l);
		if(s && l < 33) {
			unsigned i = 1;
			while(i < l && s[i] == ' ') ++i;
			if(i < l) {
				char ch = s[i];
				if((ch >= '0' && ch <= '9') || ch == '*' || ch == '#' || (ch >= 'A' && ch <= 'D')) {
					if(verbosity >= 2) syslog(LOG_NOTICE, "[%s] DTMF SIP INFO [%c]", call->fbasename, ch);
					call->handle_dtmf(ch, packetS->getTimeSF(), packetS->saddr_(), packetS->daddr_(), s_dtmf::sip_info);
					if(!enable_save_dtmf_pcap(call)) {
						dont_save = true;
					}
				}
			}
		}
		s = gettag_sip(packetS, "Signal=", &l);
		if(s && l < 33) {
			unsigned i = 0;
			while(i < l && s[i] == ' ') ++i;
			if(i < l) {
				char ch = s[i];
				if((ch >= '0' && ch <= '9') || ch == '*' || ch == '#' || (ch >= 'A' && ch <= 'D')) {
					if(verbosity >= 2)
						syslog(LOG_NOTICE, "[%s] DTMF SIP INFO [%c]", call->fbasename, ch);
					call->handle_dtmf(ch, packetS->getTimeSF(), packetS->saddr_(), packetS->daddr_(), s_dtmf::sip_info);
					if(!enable_save_dtmf_pcap(call)) {
						dont_save = true;
					}
				}
			}
		}
	}
	
	// check if we have X-VoipMonitor-Custom1
	s = gettag_sip(packetS, "\nX-VoipMonitor-Custom1:", &l);
	if(s && l < 255) {
		c_branch->custom_header1 = string(s, l);
		if(verbosity > 2)
			syslog(LOG_NOTICE, "Seen X-VoipMonitor-Custom1: %s\n", c_branch->custom_header1.c_str());
	}

	// check for opt_match_header
	if(opt_match_header[0] != '\0') {
		s = gettag_sip(packetS, opt_match_header, &l);
		if(l && l < 128) {
			c_branch->match_header = string(s, l);
			if(verbosity > 2)
				syslog(LOG_NOTICE, "Seen header %s: %s\n", opt_match_header, c_branch->match_header.c_str());
		}
	}

	// check if we have custom headers
	process_packet__parse_custom_headers(call, c_branch, packetS);
	
	// we have packet, extend pending destroy requests
	call->shift_destroy_call_at(c_branch, packetS->getTime_s(), lastSIPresponseNum);
	
	if(packetS->sip_method == PUBLISH && contenttype_is_rtcpxr) {
		process_packet__parse_rtcpxr(c_branch, packetS, packetS->getTimeval());
	}

	// SDP examination
	if(contenttypelen &&
	   call->typeIs(INVITE) && packetS->sip_method != MESSAGE &&
	   !skip_invite_reactivation_due_to_premature_response) {
	 
		char endchar = packetS->data_()[packetS->datalen_() - 1];
		packetS->data_()[packetS->datalen_() - 1] = 0;
	 
		bool is_application_sdp = false;
		bool is_multipart_mixed = false;
		if(strcasestr(contenttypestr, "application/sdp")) {
			is_application_sdp = true;
		} else if(strcasestr(contenttypestr, "multipart/mixed")) {
			is_multipart_mixed = true;
		}
		if(is_application_sdp || is_multipart_mixed) {
			int _iscaller_process_sdp = iscaller;
			if((reverseInviteSdaddr || reverseInviteConfirmSdaddr) && _iscaller_process_sdp >= 0) {
				if(opt_sdp_check_direction_ext) {
					c_branch->invite_list_lock();
					Call::sInviteSD_Addr *mainInviteForReverse = mainInviteForReverse_index >= 0 && (unsigned)mainInviteForReverse_index < c_branch->invite_sdaddr.size() ?
										      &c_branch->invite_sdaddr[mainInviteForReverse_index] :
										      NULL;
					Call::sInviteSD_Addr *reverseInvite = reverseInvite_index >= 0 && (unsigned)reverseInvite_index < c_branch->rinvite_sdaddr.size() ?
									       &c_branch->rinvite_sdaddr[reverseInvite_index] :
									       NULL;
					if(sverb.reverse_invite) {
						cout << "reverse invite: check sdp direction / " << call->id.call_id << endl;
						if(mainInviteForReverse) {
							cout << " main invite: " << mainInviteForReverse->caller << " / " << mainInviteForReverse->called << " / " << mainInviteForReverse->called_invite << endl;
						}
						if(reverseInvite) {
							cout << " reverse invite: " << reverseInvite->caller << " / " << reverseInvite->called << " / " << reverseInvite->called_invite << endl;
						}
					}
					if(mainInviteForReverse && reverseInvite) {
						if(checkEqNumbers(mainInviteForReverse, reverseInvite)) {
							_iscaller_process_sdp = !_iscaller_process_sdp;
							if(sverb.reverse_invite) {
								cout << "reverse invite: CHANGE SDP DIRECTION / " << call->id.call_id << endl;
							}
						}
					}
					c_branch->invite_list_unlock();
				} else {
					char _caller[1024];
					char _called[1024];
					get_sip_peername(packetS, "\nFrom:", "\nf:", _caller, sizeof(_caller), ppntt_from, ppndt_caller);
					get_sip_peername(packetS, "\nTo:", "\nt:", _called, sizeof(_called), ppntt_to, ppndt_called);
					bool eqCallerMinLength;
					bool eqCalledMinLength;
					size_t eqCallerLength = strCaseEqLengthR(_caller, c_branch->caller.c_str(), &eqCallerMinLength);
					size_t eqCalledLength = strCaseEqLengthR(_called, c_branch->called_to.c_str(), &eqCalledMinLength);
					if((eqCallerMinLength || eqCalledMinLength ||
					    eqCallerLength >= 3 || eqCalledLength >= 3) &&
					   (eqCallerLength != eqCalledLength ||
					    strcasecmp(_caller + strlen(_caller) - eqCallerLength, _called + strlen(_called) - eqCalledLength))) {
						_iscaller_process_sdp = !_iscaller_process_sdp;
						if(sverb.reverse_invite) {
							cout << "reverse invite: CHANGE SDP DIRECTION / " << call->id.call_id << endl;
						}
					}
				}
			}
			if(is_application_sdp) {
				detect_to(packetS, to, sizeof(to), &to_detected);
				detect_to_uri(packetS, to_uri, sizeof(to_uri), &to_uri_detected);
				detect_domain_to(packetS, domain_to, sizeof(domain_to), &domain_to_detected);
				detect_domain_to_uri(packetS, domain_to_uri, sizeof(domain_to_uri), &domain_to_uri_detected);
				detect_branch(packetS, branch, sizeof(branch), &branch_detected);
				process_sdp(call, c_branch, packetS, _iscaller_process_sdp, contenttype_data_ptr, 0,
					    packetS->get_callid(), to, to_uri, domain_to, domain_to_uri, branch,
					    reverse_direction_by_to_tag,
					    batch_process);
			} else if(is_multipart_mixed) {
				char *content_data = contenttype_data_ptr + contenttypetaglen;
				unsigned content_data_len = packetS->sipDataLen - (content_data - (packetS->data_()+ packetS->sipDataOffset));
				unsigned content_boundary_max = 10;
				unsigned content_boundary_count = 0;
				char *content_boundary_ptr[content_boundary_max];
				if(content_boundary[0] && content_boundary_length > 0) {
					while(content_boundary_count < content_boundary_max) {
						char *search_start = content_boundary_count ? content_boundary_ptr[content_boundary_count - 1] + content_boundary_length : content_data;
						if(search_start >= content_data + content_data_len) {
							break;
						}
						char *_content_boundary_ptr = strncasestr(search_start,
											  content_boundary,
											  content_data_len - (search_start - content_data));
						if(_content_boundary_ptr) {
							content_boundary_ptr[content_boundary_count] = _content_boundary_ptr;
							++content_boundary_count;
						} else {
							break;
						}
					}
				}
				if(content_boundary_count > 1) {
					for(unsigned content_boundary_i = 0; content_boundary_i < content_boundary_count - 1; content_boundary_i++) {
						char *content_data_item = content_boundary_ptr[content_boundary_i] + content_boundary_length;
						if(content_boundary_ptr[content_boundary_i + 1] <= content_data_item) {
							continue;
						}
						unsigned content_data_item_length = content_boundary_ptr[content_boundary_i + 1] - content_data_item;
						while(content_data_item_length > 0 && 
						      content_data_item[content_data_item_length - 1] == '-') {
							--content_data_item_length;
						}
						while(content_data_item_length > 0 && 
						      (content_data_item[content_data_item_length - 1] == CR_CHAR ||
						       content_data_item[content_data_item_length - 1] == LF_CHAR)) {
							--content_data_item_length;
						}
						if(!content_data_item_length) {
							continue;
						}
						char content_type[1024] = "";
						for(unsigned pass = 0; pass < 2; pass++) {
							long unsigned _content_type_length;
							char *_content_type = _gettag(content_data_item, content_data_item_length,
										      pass == 0 ? "\nContent-Type:" : "\nc:",
										      &_content_type_length);
							if(_content_type_length > 0) {
								_content_type_length = MIN(_content_type_length, sizeof(content_type) - 1);
								strncpy(content_type, _content_type, _content_type_length);
								content_type[_content_type_length] = 0;
								break;
							}
						}
						if(content_type[0]) {
							/*
							int content_length = -1;
							long unsigned _content_length_length;
							char *_content_length = gettag(content_data_item, content_data_item_length, NULL,
										       "\nContent-Length:",
										       &_content_length_length, NULL);
							if(_content_length_length > 0) {
								content_length = atoi(_content_length);
							}
							*/
							char *content_data_begin = NULL;
							for(int pass_line_separator = 0; pass_line_separator < 2 && !content_data_begin; pass_line_separator++) {
								content_data_begin = strnstr(content_data_item, SIP_DBLLINE_SEPARATOR(pass_line_separator == 1), content_data_item_length);
								if(content_data_begin) {
									content_data_begin += SIP_DBLLINE_SEPARATOR_SIZE(pass_line_separator == 1);
								}
							}
							if(content_data_begin) {
								unsigned content_data_offset = content_data_begin - content_data_item;
								unsigned content_data_length = content_data_item_length - content_data_offset;
								if(strcasestr(content_type, "application/sdp")) {
									detect_to(packetS, to, sizeof(to), &to_detected);
									detect_to_uri(packetS, to_uri, sizeof(to_uri), &to_uri_detected);
									detect_domain_to(packetS, domain_to, sizeof(domain_to), &domain_to_detected);
									detect_domain_to_uri(packetS, domain_to_uri, sizeof(domain_to_uri), &domain_to_uri_detected);
									detect_branch(packetS, branch, sizeof(branch), &branch_detected);
									process_sdp(call, c_branch, packetS, _iscaller_process_sdp, content_data_begin, content_data_length,
										    packetS->get_callid(), to, to_uri, domain_to, domain_to_uri, branch,
										    reverse_direction_by_to_tag,
										    batch_process);
								} else if(strcasestr(content_type, "application/rs-metadata+xml")) {
									call->add_txt(packet_time_us, Call::txt_type_sdp_xml, content_data_begin, content_data_length);
								}
							}
						}
					}
				} else {
					s = contenttype_data_ptr;
					while(1) {
						//continue searching  for another content-type
						char *s2;
						s2 = gettag_sip_from(packetS, s, "\nContent-Type:", "\nc:", &l);
						if(s2 and l > 0) {
							//Content-Type found try if it is SDP 
							if(l > 0 && strncasestr(s2, "application/sdp", l)){
								detect_to(packetS, to, sizeof(to), &to_detected);
								detect_to_uri(packetS, to_uri, sizeof(to_uri), &to_uri_detected);
								detect_domain_to(packetS, domain_to, sizeof(domain_to), &domain_to_detected);
								detect_domain_to_uri(packetS, domain_to_uri, sizeof(domain_to_uri), &domain_to_uri_detected);
								detect_branch(packetS, branch, sizeof(branch), &branch_detected);
								process_sdp(call, c_branch, packetS, _iscaller_process_sdp, s2, 0,
									    packetS->get_callid(), to, to_uri, domain_to, domain_to_uri, branch,
									    reverse_direction_by_to_tag,
									    batch_process);
								break;	// stop searching
							} else {
								// it is not SDP continue searching for another content-type 
								s = s2;
								continue;
							}
						} else {
							break;
						}
					}
				}
			}
		}
		
		packetS->data_()[packetS->datalen_() - 1] = endchar;
		
	}

endsip_save_packet:
	if (!dont_save) {
		save_packet(call, packetS, _t_packet_sip);
	}

endsip:
	if(_save_sip_history && call && c_branch) {
		bool save_request = IS_SIP_RESXXX(packetS->sip_method) ?
				     lastSIPresponseNum && _save_sip_history_all_responses :
				     packetS->sip_method && (_save_sip_history_all_requests || _save_sip_history_request_types[packetS->sip_method]);
		bool save_response = lastSIPresponseNum && _save_sip_history_all_responses;
		if(save_request || save_response) {
			char _request[20] = "";
			char *_lastSIPresponse = NULL;
			int _lastSIPresponseNum = 0;
			if(save_request) {
				const char *sip_request_name = sip_request_int_to_name(packetS->sip_method, false);
				if(sip_request_name) {
					strcpy_null_term(_request, sip_request_name);
				}
			}
			if(save_response) {
				_lastSIPresponse = lastSIPresponse;
				_lastSIPresponseNum = lastSIPresponseNum;
			}
			if(_request[0] ||
			   (_lastSIPresponse && _lastSIPresponse[0]) ||
			   _lastSIPresponseNum) {
				c_branch->sip_resp_hist_lock();
				if(c_branch->SIPhistory.size() < 1000) {
					c_branch->SIPhistory.push_back(Call::sSipHistory(
						packet_time_us,
						_request,
						_lastSIPresponse, _lastSIPresponseNum));
				}
				c_branch->sip_resp_hist_unlock();
			}
		}
	}
	if(opt_active_call_info && c_branch) {
		char *sip_data = packetS->data_()+ packetS->sipDataOffset;
		unsigned sip_data_len = packetS->sipDataLen;
		char *endFirstSipLine = NULL;
		for(int i = 0; i < 2; i++) {
			char *sep = strnchr(sip_data, i == 0 ? '\r' : '\n', sip_data_len);
			if(sep && (!endFirstSipLine || sep < endFirstSipLine)) {
				endFirstSipLine = sep;
			}
		}
		if(endFirstSipLine) {
			Call::sSipPacketInfo *sipPacketInfo = new FILE_LINE(0) Call::sSipPacketInfo;
			sipPacketInfo->time_us = packet_time_us;
			sipPacketInfo->src.ip = packetS->saddr_();
			sipPacketInfo->src.port = packetS->source_();
			sipPacketInfo->dst.ip = packetS->daddr_();
			sipPacketInfo->dst.port = packetS->dest_();
			sipPacketInfo->sip_first_line = string(sip_data, endFirstSipLine - sip_data);
			sipPacketInfo->sip_length = packetS->sipDataLen;
			sipPacketInfo->packet_length = packetS->header_pt->len;
			sipPacketInfo->cseq = packetS->cseq;
			c_branch->SIPpacketInfoList.push_back(sipPacketInfo);
		}
	}
	
	if(call && sipSendSocket && !opt_sip_send_before_packetbuffer) {
		// send packet to socket if enabled
		u_int16_t header_length = packetS->datalen_();
		sipSendSocket->addData(&header_length, 2,
				       packetS->data_(), packetS->datalen_());
	}

	if(call && c_branch && detectCallerd) {
		process_ua(c_branch, packetS, from_called_side);
	}

	if(logPacketSipMethodCall_enable) {
		logPacketSipMethodCall(
			#if USE_PACKET_NUMBER
			packetS->packet_number
			#else
			0
			#endif
			, packetS->sip_method, lastSIPresponseNum, packetS->getTimeval(), 
			packetS->saddr_(), packetS->source_(), packetS->daddr_(), packetS->dest_(),
			c_branch, logPacketSipMethodCallDescr);
	}
	
	if(prematureResponsesProcess && call) {
		call->processPrematureResponses(batch_process, packetS->cseq, packetS);
	}
	if(call && call->existsPrematureResponsesByFromTag() && packetS->sip_method == INVITE) {
		string from_tag;
		get_sip_peertag(packetS, "\nFrom:", "\nf:", &from_tag, ppntt_from, ppndt_caller_tag);
		if(!from_tag.empty()) {
			call->processPrematureResponsesByFromTag(batch_process, from_tag.c_str(), packetS);
		}
	}
}

void process_packet_diameter(packet_s_process *packetS) {
	cDiameter diameter((u_char*)packetS->data_(), packetS->datalen_());
	if(!diameter.lengthIsOk()) {
		PACKET_S_PROCESS_DESTROY(&packetS);
		return;
	}
	cDiameterAvpDataItems dataItems;
	diameter.parse(&dataItems);
	if(sverb.diameter_dump) {
		cout << "======" << endl;
		cout << "public identity: " << diameter.getPublicIdentity(&dataItems) << endl;
		cout << "session id: " << diameter.getSessionId(&dataItems) << endl;
		cout << "calling party address: " << diameter.getCallingPartyAddress(&dataItems) << endl;
		cout << "user session id: " << diameter.getUserSessionId(&dataItems) << endl;
		cout << "msisdn: " << diameter.getMsisdn(&dataItems) << endl;
		cout << "------" << endl;
		dataItems.print();
	}
	cDiameterPacketStack::sQueuePacketsId queue_packets_id;
	if(diameter.isRequest()) {
		queue_packets_id.set(&dataItems);
		if(!queue_packets_id.isSet()) {
			PACKET_S_PROCESS_DESTROY(&packetS);
			return;
		}
	}
	if(!diameter_packet_stack.add(packetS, diameter.isRequest(), diameter.hop_by_hop_id(), &queue_packets_id, packetS->getTimeUS())) {
		PACKET_S_PROCESS_DESTROY(&packetS);
	}
}

void process_packet_sip_alone_bye(packet_s_process *packetS) {
 
	if(sverb.dump_sip) {
		string dump_data(packetS->data_()+ packetS->sipDataOffset, packetS->sipDataLen);
		if(sverb.dump_sip_line) {
			find_and_replace(dump_data, CR_STR, CR_STR_ESC);
			find_and_replace(dump_data, LF_STR, LF_STR_ESC);
		}
		if(!sverb.dump_sip_without_counter) {
			#if USE_PACKET_NUMBER
			cout << packetS->packet_number
			#else
			cout << (++glob_packet_number)
			#endif
			<< " "
			<< packetS->saddr_().getString() << ':' << packetS->source_() 
			<< " -> "
			<< packetS->daddr_().getString() << ':' << packetS->dest_() 
			<< " : "
			<< sqlDateTimeString(packetS->header_pt->ts.tv_sec) << " / " << sqlDateTimeString(getTimeS())
			<< endl;
		}
		cout << dump_data << endl;
	}
	Call *call = packetS->call ? packetS->call : packetS->call_created;
	if(!call) {
		return;
	}
	call->set_destroy_call_at(packetS->getTime_s(), 60);
	CallBranch *c_branch = call->branch_main();
	if(IS_SIP_RESXXX(packetS->sip_method) && packetS->cseq.is_set() &&
	   packetS->cseq.method == BYE && 
	   call->existsByeCseq(c_branch, &packetS->cseq)) {
		c_branch->lastSIPresponseNum = packetS->lastSIPresponseNum;
	}
	
}

void process_packet_ipfix_qos(packet_s_process *packetS) {
	Call *call = packetS->call ? packetS->call : NULL;
	if(!call) {
		return;
	}
	sIPFixQosStatsExt ipfix_data;
	ipfix_data.load_from_json(packetS->data_() + IPFIX_QOS_PREFIX_LEN, packetS->datalen_() - IPFIX_QOS_PREFIX_LEN);
	ipfix_data.getRtpStreams(&call->qos.ipfix, call->id.call_id.c_str());
	/*
	cout << " * IPFIX STREAMS for: " << call->id.call_id << endl;
	for(vector<sIPFixQosStreamStat>::iterator iter = call->qos.ipfix.begin(); iter != call->qos.ipfix.end(); iter++) {
		cout << " *** " 
		     << iter->SrcIP.getString() << ":" << iter->SrcPort
		     << " -> " 
		     << iter->DstIP.getString() << ":" << iter->DstPort
		     << "  " << (iter->iscaller ? "iscaller" : "iscalled")
		     << endl;
	}
	cout << "---" << endl;
	*/
}

void process_packet_hep_log(packet_s_process *packetS) {
	Call *call = packetS->call ? packetS->call : NULL;
	if(!call) {
		return;
	}
	JsonItem json;
	string data(packetS->data_() + HEP_LOG_PREFIX_LEN, packetS->datalen_() - HEP_LOG_PREFIX_LEN);
	json.parse(data);
	string log_text = json.getValue("log");
	if(!log_text.empty()) {
		u_int64_t time = packetS->getTimeUS();
		vmIP ip_src;
		ip_src.setFromString(json.getValue("ip_src").c_str());
		vmIP ip_dst;
		ip_dst.setFromString(json.getValue("ip_dst").c_str());
		vmPort port_src;
		port_src.setPort(atoi(json.getValue("port_src").c_str()));
		vmPort port_dst;
		port_dst.setPort(atoi(json.getValue("port_dst").c_str()));
		call->addTextData(Call::_hep_log, time, ip_src, ip_dst, port_src, port_dst, log_text.c_str());
	}
}

void process_packet_sip_register(packet_s_process *packetS) {

	Call *call = NULL;
	CallBranch *c_branch = NULL;
	char *s;
	unsigned long l;
	bool goto_endsip = false;
	bool prematureRegisterResponsesProcess = false;
	const char *logPacketSipMethodCallDescr = NULL;

	++counter_sip_register_packets;

	if(opt_enable_fraud && isFraudReady()) {
		char *ua = NULL;
		unsigned long ua_len = 0;
		ua = gettag_sip_ua(packetS, &ua_len);
		fraudSipPacket(packetS->saddr_(), packetS->daddr_(), packetS->sip_method, packetS->getTimeval(), ua, ua_len);
	}
			
	if(sverb.dump_sip) {
		string dump_data(packetS->data_()+ packetS->sipDataOffset, packetS->sipDataLen);
		if(sverb.dump_sip_line) {
			find_and_replace(dump_data, CR_STR, CR_STR_ESC);
			find_and_replace(dump_data, LF_STR, LF_STR_ESC);
		}
		if(!sverb.dump_sip_without_counter) {
			#if USE_PACKET_NUMBER
			cout << packetS->packet_number
			#else
			cout << (++glob_packet_number)
			#endif
			<< " "
			<< packetS->saddr_().getString() << ':' << packetS->source_() 
			<< " -> "
			<< packetS->daddr_().getString() << ':' << packetS->dest_() 
			<< " : "
			<< sqlDateTimeString(packetS->header_pt->ts.tv_sec) << " / " << sqlDateTimeString(getTimeS())
			<< endl;
		}
		cout << dump_data << endl;
	}

	if(packetS->sip_method == REGISTER) {
		if(opt_enable_fraud && isFraudReady()) {
			char *ua = NULL;
			unsigned long ua_len = 0;
			ua = gettag_sip_ua(packetS, &ua_len);
			fraudRegister(packetS->saddr_(), packetS->daddr_(), packetS->getTimeval(), ua, ua_len,
				      packetS);
		}
	}
		
	bool call_created = false;
	call = calltable->find_by_register_id(packetS->get_callid(), 0);
	if(!call) {
		if(packetS->sip_method == REGISTER) {
			call = new_invite_register(packetS, packetS->sip_method, packetS->get_callid());
			call_created = true;
		} else {
			extern bool opt_enable_premature_response;
			if(opt_enable_premature_response && packetS->cseq.method == REGISTER) {
				call = new_premature_response_call_register(packetS, packetS->sip_method, REGISTER_RESPONSE_PREMATURE, packetS->get_callid());
				if(call) {
					call->addPrematureResponse(packetS, packetS->cseq);
				}
				goto endsip;
			}
		}
		if(!call) {
			goto endsip;
		}
	}
	if(call->typeIs(REGISTER_RESPONSE_PREMATURE)) {
		if(packetS->sip_method == REGISTER) {
			s_detect_callerd data_callerd;
			detect_callerd(packetS, REGISTER, &data_callerd);
			unsigned long int flags = 0;
			sNatAliases *nat_aliases = NULL;
			set_global_flags(flags);
			flags = setCallFlags(flags, &nat_aliases,
					     packetS->saddr_(), packetS->daddr_(),
					     data_callerd.caller.c_str(), data_callerd.called().c_str(),
					     data_callerd.caller_domain.c_str(), data_callerd.called_domain().c_str(),
					     &packetS->parseContents,
					     packetS->sensor_id_());
			if(flags & FLAG_SKIPCDR) {
				if(nat_aliases) {
					delete nat_aliases;
				}
				goto endsip;
			}
			call->type_base = REGISTER;
			call->timing.destroy_call_at = 0;
			call->set_first_packet_time_us(packetS->getTimeUS());
			call->flags = flags;
			call->nat_aliases = nat_aliases;
			c_branch = &call->branches.first;
			new_invite_register__init_branch(c_branch, call, &data_callerd);
			new_invite_register__copy_packet_flags(call, packetS);
			if(!init_call_branch(call, c_branch, packetS, REGISTER, &data_callerd)) {
				call = NULL;
				c_branch = NULL;
				goto endsip;
			}
			new_invite_register__no_record_header(call, packetS);
			new_invite_register__fraud(call, packetS);
			++counter_registers;
			new_invite_register__open_register_pcap(call, packetS->getTimeUS());
			call_created = true;
			prematureRegisterResponsesProcess = true;
		} else {
			call->addPrematureResponse(packetS, packetS->cseq);
			goto endsip;
		}
	}
	c_branch = call->branch_main();
	
	call->updateTimeShift(packetS->getTimeUS());
	
	call->set_last_signal_packet_time_us(packetS->getTimeUS());
	
	call->check_reset_oneway(c_branch, packetS->saddr_(), packetS->source_(), packetS->daddr_(), packetS->dest_());
	
	if(packetS->lastSIPresponseNum) {
		c_branch->lastSIPresponseNum = packetS->lastSIPresponseNum;
	}
	call->reg.msgcount++;
	if(packetS->sip_method == REGISTER) {
		call->reg.regcount++;
		if(IS_SIP_RES4XX(call->reg.last_sip_method)) {
			call->reg.regcount_after_4xx = 0;
		}
		call->reg.regcount_after_4xx++;
		if(verbosity > 3) syslog(LOG_DEBUG, "REGISTER Call-ID[%s] regcount[%d]", call->id.call_id.c_str(), call->reg.regcount);

		// update Authorization
		for(int pass_authorization = 0; pass_authorization < 2; pass_authorization++) {
			s = gettag_sip(packetS, pass_authorization == 0 ? "\nAuthorization:" : "\nProxy-Authorization:", &l);
			if(s) {
				get_value_stringkeyval(s, packetS->datalen_() - (s - packetS->data_()), "username=\"", &c_branch->digest_username);
				get_value_stringkeyval(s, packetS->datalen_() - (s - packetS->data_()), "realm=\"", &c_branch->digest_realm);
				break;
			}
		}

		if(call->reg.regstate == rs_Failed &&
		   (call->reg.last_sip_method == RES403 || call->reg.last_sip_method == RES404)) {
			call->saveregister(packetS->getTimeval_pt());
			call = new_invite_register(packetS, packetS->sip_method, packetS->get_callid());
			if(call == NULL) {
				c_branch = NULL;
				goto endsip;
			}
			c_branch = call->branch_main();
			call->reg.msgcount = 1;
			call->reg.regcount = 1;
			if(packetS->cseq.is_set()) {
				call->reg.registercseq = packetS->cseq;
				if(!call->reg.reg_request_us[packetS->cseq.number]) {
					call->reg.reg_request_us[packetS->cseq.number] = packetS->getTimeUS();
				}
			}
			goto endsip_save_packet;
		}
		if(call->reg.regcount > opt_register_max_registers && !call->reg.reg200count && !call->reg.reg401count_all) {
			// to much register attempts without OK or 401 responses
			call->reg.regstate = rs_ManyRegMessages;
			call->saveregister(packetS->getTimeval_pt());
			call = new_invite_register(packetS, packetS->sip_method, packetS->get_callid());
			if(call == NULL) {
				c_branch = NULL;
				goto endsip;
			}
			c_branch = call->branch_main();
			call->reg.msgcount = 1;
			call->reg.regcount = 1;
			if(packetS->cseq.is_set()) {
				call->reg.registercseq = packetS->cseq;
				if(!call->reg.reg_request_us[packetS->cseq.number]) {
					call->reg.reg_request_us[packetS->cseq.number] = packetS->getTimeUS();
				}
			}
			if(logPacketSipMethodCall_enable) {
				logPacketSipMethodCallDescr = "to much register attempts without OK or 401 responses";
			}
			goto endsip_save_packet;
		}
		if(packetS->cseq.is_set()) {
			call->reg.registercseq = packetS->cseq;
			if(!call->reg.reg_request_us[packetS->cseq.number]) {
				call->reg.reg_request_us[packetS->cseq.number] = packetS->getTimeUS();
			}
		}
		if(!call_created && packetS->pflags.get_tcp()) {
			u_int32_t seq = packetS->tcp_seq();
			if(seq) {
				call->addRegTcpSeq(packetS->tcp_seq());
			}
		}

	} else if(opt_register_fail_text[0] && packetS->lastSIPresponseNum / 100 == 2 &&
		  strcasestr(packetS->lastSIPresponse, opt_register_fail_text)) {
		// registration failed
		call->reg.regstate = rs_Failed;
		save_packet(call, packetS, _t_packet_sip);
		call->saveregister(packetS->getTimeval_pt());
		if(logPacketSipMethodCall_enable) {
			logPacketSipMethodCallDescr = "REGISTER 2xx response contains sip-register-fail-text";
		}
		goto_endsip = true;
	} else if(packetS->sip_method == RES2XX) {
		c_branch->seenRES2XX = true;
		call->reg.reg401count = 0;
		call->reg.reg401count_sipcallerip_vlan.clear();
		call->reg.reg403count = 0;
		call->reg.reg404count = 0;
		// update expires header from all REGISTER dialog messages (from 200 OK which can override the expire) but not if register_expires == 0
		if(call->reg.register_expires != 0) {
			s = gettag_sip(packetS, "\nExpires:", &l);
			if(s) {
				char buf[32];
				unsigned len = MIN(l, sizeof(buf) - 1);
				memcpy(buf, s, len);
				buf[len] = '\0';
				call->reg.register_expires = atoi(buf);
			}
			// the expire can be also in contact header Contact: 79438652 <sip:6600006@192.168.10.202:1026>;expires=240
			get_expires_from_contact(packetS, NULL, &call->reg.register_expires, c_branch);
			extern bool opt_esp_decrypt;
			if(opt_esp_decrypt && call->reg.register_expires > 0) {
				esp_decrypt_update_expires(call->id.call_id.c_str(), call->id.call_id.length(), call->reg.register_expires, packetS->getTime_s());
			}
		}
		if(opt_enable_fraud && isFraudReady()) {
			fraudConnectCall(call, packetS->getTimeval());
		}
		if(verbosity > 3) syslog(LOG_DEBUG, "REGISTER OK Call-ID[%s]", call->id.call_id.c_str());
		if(packetS->cseq.is_set()) {
			map<u_int32_t, u_int64_t>::iterator reg_request_iter = call->reg.reg_request_us.find(packetS->cseq.number);
			if(reg_request_iter != call->reg.reg_request_us.end()) {
				call->reg.reg200count++;
				call->reg.regstate = rs_OK;
				u_int64_t packet_time_us = packetS->getTimeUS();
				if(packet_time_us > reg_request_iter->second) {
					call->reg.regrrddiff_ms = (double)(packet_time_us - reg_request_iter->second) / 1000;
				} else if(call->reg.regrrddiff_ms < 0) {
					call->reg.regrrddiff_ms = 0;
				}
				call->reg.reg_request_us.erase(reg_request_iter);
			} else {
				if(call->reg.regstate != rs_OK) {
					call->reg.regstate = rs_UnknownMessageOK;
				}
			}
		} else {
			if(call->reg.regstate != rs_OK) {
				call->reg.regstate = rs_UnknownMessageOK;
			}
		}
		save_packet(call, packetS, _t_packet_sip);
		if(call->reg.regstate == rs_OK &&
		   call->reg.reg200count + call->reg.reg401count_all < call->reg.regcount) {
			call->set_destroy_call_at(packetS->getTime_s(), opt_register_timeout);
		} else {
			call->saveregister(packetS->getTimeval_pt());
		}
		if(logPacketSipMethodCall_enable) {
			logPacketSipMethodCallDescr = "update expires header from all REGISTER dialog messages (from 200 OK which can override the expire)";
		}
		goto_endsip = true;
	} else if(packetS->sip_method == RES401 or packetS->sip_method == RES403 or packetS->sip_method == RES404) {
		bool okres401 = false;
		switch(packetS->sip_method) {
		case RES401:
			if(opt_register_ignore_res_401) {
				break;
			} else if(opt_register_ignore_res_401_nonce_has_changed) {
				okres401 = true;
				char *pointToEndLine = (char*)memmem(packetS->data_()+ packetS->sipDataOffset, packetS->sipDataLen, "\n", 1);
				if(pointToEndLine) {
					*pointToEndLine = 0;
					if(strcasestr(packetS->data_()+ packetS->sipDataOffset, "nonce has changed")) {
						okres401 = false;
					}
					*pointToEndLine = '\n';
				}
			} else {
				okres401 = true;
			}
			if(!okres401) {
				break;
			}
			
			{
			++call->reg.reg401count;
			++call->reg.reg401count_all;
			bool find = false;
			for(list<d_item2<vmIP, u_int16_t> >::iterator iter = call->reg.reg401count_sipcallerip_vlan.begin(); iter != call->reg.reg401count_sipcallerip_vlan.end(); iter++) {
				if(iter->item1 == packetS->saddr_() &&
				   iter->item2 == packetS->pid.vlan) {
					find = true;
					break;
				}
			}
			if(!find) {
				call->reg.reg401count_sipcallerip_vlan.push_back(d_item2<vmIP, u_int16_t>(packetS->saddr_(), packetS->pid.vlan));
			}
			}
			if(verbosity > 3) syslog(LOG_DEBUG, "REGISTER 401 Call-ID[%s] reg401count[%d] reg401count_distinct[%zd]", 
						 call->id.call_id.c_str(), call->reg.reg401count, call->reg.reg401count_sipcallerip_vlan.size());
			break;
		case RES403:
			++call->reg.reg403count;
			break;
		case RES404:
			++call->reg.reg404count;
			break;
		}
		if((packetS->sip_method == RES401 && okres401 && call->reg.reg401count > (int)call->reg.reg401count_sipcallerip_vlan.size()) || 
		   packetS->sip_method == RES403 ||
		   packetS->sip_method == RES404) {
			// registration failed
			call->reg.regstate = rs_Failed;
			save_packet(call, packetS, _t_packet_sip);
			if(packetS->sip_method == RES401 ||
			   (packetS->sip_method == RES403 && call->reg.reg403count >= call->reg.regcount_after_4xx) ||
			   (packetS->sip_method == RES404 && call->reg.reg404count >= call->reg.regcount_after_4xx)) {
				call->saveregister(packetS->getTimeval_pt());
			} else {
				call->set_destroy_call_at(packetS->getTime_s(), 1);
			}
			if(logPacketSipMethodCall_enable) {
				logPacketSipMethodCallDescr =
					packetS->sip_method == RES401 ? "REGISTER 401 count > 1" :
					packetS->sip_method == RES403 ? "REGISTER 403 count > 1" :
					packetS->sip_method == RES404 ? "REGISTER 404" : NULL;
			}
			goto_endsip = true;
		}
	}
	if(call->reg.regstate && !call->reg.regresponse) {
		if(opt_enable_fraud && isFraudReady()) {
			string ua = call->get_a_ua(c_branch);
			if(ua.empty()) {
				ua = call->get_b_ua(c_branch);
			}
			fraudRegisterResponse(c_branch->sipcallerip[0], c_branch->sipcalledip[0], call->first_packet_time_us,
					      !ua.empty() ? ua.c_str() : NULL, -1);
		}
		call->reg.regresponse = true;
	}
	if(goto_endsip) {
		goto endsip;
	}
	if(call->reg.msgcount > opt_register_max_messages) {
		// too many REGISTER messages within the same callid
		call->reg.regstate = rs_ManyRegMessages;
		save_packet(call, packetS, _t_packet_sip);
		call->saveregister(packetS->getTimeval_pt());
		if(logPacketSipMethodCall_enable) {
			logPacketSipMethodCallDescr = "too many REGISTER messages within the same callid";
		}
		goto endsip;
	}
	
	call->check_reset_oneway(c_branch, packetS->saddr_(), packetS->source_(), packetS->daddr_(), packetS->dest_());
	
	if(opt_norecord_header) {
		s = gettag_sip(packetS, "\nX-VoipMonitor-norecord:", &l);
		if(s) {
			call->stoprecording();
		}
	}

	// we have packet, extend pending destroy requests
	call->shift_destroy_call_at(c_branch, packetS->getTime_s(), packetS->lastSIPresponseNum);

endsip_save_packet:
	save_packet(call, packetS, _t_packet_sip);

endsip:
	if(call && sipSendSocket && !opt_sip_send_before_packetbuffer) {
		// send packet to socket if enabled
		u_int16_t header_length = packetS->datalen_();
		sipSendSocket->addData(&header_length, 2,
				       packetS->data_(), packetS->datalen_());
	}
	
	if(call && c_branch && packetS->sip_method != REGISTER) {
		process_ua(c_branch, packetS, true, true);
	}
	if(call) {
		call->reg.last_sip_method = packetS->sip_method;
	}
	
	if(logPacketSipMethodCall_enable) {
		logPacketSipMethodCall(
			#if USE_PACKET_NUMBER
			packetS->packet_number
			#else
			0
			#endif
			, packetS->sip_method, packetS->lastSIPresponseNum, packetS->getTimeval(),
			packetS->saddr_(), packetS->source_(), packetS->daddr_(), packetS->dest_(),
			c_branch, logPacketSipMethodCallDescr);
	}
	if(prematureRegisterResponsesProcess && call) {
		call->processPrematureRegisterResponses(packetS->cseq);
	}
}

void process_packet_sip_other_sip_msg(packet_s_process *packetS) {
	extern cSipMsgRelations *sipMsgRelations;
	if(!sipMsgRelations || isCloud()) {
		return;
	}
	int sipMsgType = packetS->is_options() ? smt_options :
			 packetS->is_subscribe() ? smt_subscribe :
			 packetS->is_notify() ? smt_notify : 0;
	if(!sipMsgType) {
		return;
	}
	s_detect_callerd data_callerd;
	detect_callerd(packetS, packetS->sip_method, &data_callerd);
	cSipMsgItem *sipMsg = new FILE_LINE(0) cSipMsgItem;
	sipMsg->type = sipMsgType;
	sipMsg->time_us = packetS->getTimeUS();
	sipMsg->callid = packetS->get_callid();
	sipMsg->cseq_number = packetS->cseq.number;
	if(!IS_SIP_RESXXX(packetS->sip_method)) {
		sipMsg->ip_src = packetS->saddr_();
		sipMsg->ip_dst = packetS->daddr_();
		sipMsg->port_src = packetS->source_();
		sipMsg->port_dst = packetS->dest_();
	} else {
		sipMsg->ip_src = packetS->daddr_();
		sipMsg->ip_dst = packetS->saddr_();
		sipMsg->port_src = packetS->dest_();
		sipMsg->port_dst = packetS->source_();
	}
	sipMsg->vlan = packetS->pid.vlan;
	sipMsg->number_src = data_callerd.caller;
	sipMsg->number_dst = data_callerd.called();
	sipMsg->domain_src = data_callerd.caller_domain;
	sipMsg->domain_dst = data_callerd.called_domain();
	sipMsg->callername = data_callerd.callername;

	long unsigned int ua_len;
	char *ua = gettag_sip_ua(packetS, &ua_len);
	if(ua) {
		sipMsg->ua = string(ua, ua_len);
	}
	if(IS_SIP_RESXXX(packetS->sip_method)) {
		sipMsg->response = true;
		sipMsg->response_number = packetS->lastSIPresponseNum;
		sipMsg->response_string = packetS->lastSIPresponse;
	}
	sipMsg->id_sensor = packetS->sensor_id_();
	sipMsgRelations->addSipMsg(sipMsg, packetS);
}

void process_packet_sip_other(packet_s_process *packetS) {
	if(sverb.dump_sip) {
		string dump_data(packetS->data_()+ packetS->sipDataOffset, packetS->sipDataLen);
		if(sverb.dump_sip_line) {
			find_and_replace(dump_data, CR_STR, CR_STR_ESC);
			find_and_replace(dump_data, LF_STR, LF_STR_ESC);
		}
		if(!sverb.dump_sip_without_counter) {
			#if USE_PACKET_NUMBER
			cout << packetS->packet_number
			#else
			cout << (++glob_packet_number)
			#endif
			<< " "
			<< packetS->saddr_().getString() << ':' << packetS->source_() 
			<< " -> "
			<< packetS->daddr_().getString() << ':' << packetS->dest_() 
			<< " : "
			<< sqlDateTimeString(packetS->header_pt->ts.tv_sec) << " / " << sqlDateTimeString(getTimeS())
			<< endl;
		}
		cout << dump_data << endl;
	}
	if((packetS->is_options() && opt_sip_options) ||
	   (packetS->is_subscribe() && opt_sip_subscribe) ||
	   (packetS->is_notify() && opt_sip_notify)) {
		process_packet_sip_other_sip_msg(packetS);
	}
	save_live_packet(packetS);
}

static __attribute__((noinline, cold)) void process_packet__rtp_call_info_debug(Call *call, packet_s_process_calls_info *call_info,
										 packet_s_process_0 *packetS, int iscaller) {
	++call->rtp.process_counter;
	cout << "RTP - process_packet -"
	     << " callid: " << call->id.call_id
	     << (call_info->find_by_dest ? " src: " : " SRC: ") << packetS->saddr_().getString() << " : " << packetS->source_()
	     << (call_info->find_by_dest ? " DST: " : " dst: ") << packetS->daddr_().getString() << " : " << packetS->dest_()
	     << " direction: " << iscaller_description(iscaller)
	     << " find_by_dest: " << call_info->find_by_dest
	     << " counter: " << call->rtp.process_counter
	     << " time: " << (packetS->getTimeUS() / 1000 - call->first_packet_time_us / 1000)
	     << endl;
	#if CALL_DEBUG_RTP
	if(call->proc.debug_rtp == true && call->rtp.process_counter > 5) {
		call->proc.debug_rtp = -1;
	}
	#endif
}

static __attribute__((noinline, cold)) void process_packet__rtp_call_info_drop(packet_s_process_0 *&packetS,
										int threadIndex, int threadIndex2) {
	packetS->blockstore_addflag(58 /*pb lock flag*/);
	if(if_unlikely(packetS->insert_packets)) {
		list<packet_s_process_0*> *insert_packets = (list<packet_s_process_0*>*)packetS->insert_packets;
		for(list<packet_s_process_0*>::iterator iter = insert_packets->begin(); iter != insert_packets->end(); iter++) {
			packet_s_process_0 *packetS_i = *iter;
			packetS_i->blockstore_addflag(124 /*pb lock flag*/);
			int stack_idx = (opt_t2_boost && threadIndex) ? threadIndex : threadIndex2;
			if(stack_idx) {
				PACKET_S_PROCESS_PUSH_TO_STACK(&packetS_i, 50 + stack_idx - 1);
			} else {
				PACKET_S_PROCESS_DESTROY(&packetS_i);
			}
		}
	}
	int stack_idx = (opt_t2_boost && threadIndex) ? threadIndex : threadIndex2;
	if(stack_idx) {
		PACKET_S_PROCESS_PUSH_TO_STACK(&packetS, 50 + stack_idx - 1);
	} else {
		PACKET_S_PROCESS_DESTROY(&packetS);
	}
}

static __attribute__((noinline, cold)) void process_packet__rtp_call_info_queue_insert_packets(CallBranch *c_branch, Call *call, packet_s_process_0 *packetS,
											       int iscaller, bool find_by_dest,
											       bool stream_in_multiple_calls, s_sdp_flags sdp_flags, int threadIndex) {
	list<packet_s_process_0*> *insert_packets = (list<packet_s_process_0*>*)packetS->insert_packets;
	for(list<packet_s_process_0*>::iterator iter = insert_packets->begin(); iter != insert_packets->end(); iter++) {
		#if DEBUG_DTLS_QUEUE
		static unsigned _c = 0;
		cout << " * use dtls " << (++_c) << endl;
		#endif
		(*iter)->blockstore_addflag(123 /*pb lock flag*/);
		add_to_rtp_thread_queue(c_branch, *iter,
					iscaller, find_by_dest, false, stream_in_multiple_calls, sdp_flags, enable_save_rtp_media(call, sdp_flags, packetS),
					true, threadIndex);
	}
}

static inline void process_packet__rtp_call_info_queue(CallBranch *c_branch, Call *call, packet_s_process_0 *packetS,
						       int iscaller, bool find_by_dest, bool is_rtcp,
						       bool stream_in_multiple_calls, s_sdp_flags sdp_flags, int threadIndex) {
	packetS->blockstore_addflag(55 /*pb lock flag*/);
	if(if_unlikely(packetS->insert_packets)) {
		process_packet__rtp_call_info_queue_insert_packets(c_branch, call, packetS,
								   iscaller, find_by_dest, stream_in_multiple_calls, sdp_flags, threadIndex);
	}
	if(if_unlikely(is_rtcp)) {
		packetS->blockstore_addflag(56 /*pb lock flag*/);
		add_to_rtp_thread_queue(c_branch, packetS,
					iscaller, find_by_dest, is_rtcp, stream_in_multiple_calls, sdp_flags, enable_save_rtcp(call),
					false, threadIndex);
	} else {
		packetS->blockstore_addflag(57 /*pb lock flag*/);
		add_to_rtp_thread_queue(c_branch, packetS,
					iscaller, find_by_dest, is_rtcp, stream_in_multiple_calls, sdp_flags, enable_save_rtp_media(call, sdp_flags, packetS),
					false, threadIndex);
	}
}

static __attribute__((noinline)) void process_packet__rtp_call_info_direct(CallBranch *c_branch, Call *call, packet_s_process_0 *&packetS,
									   int iscaller, bool find_by_dest, bool is_rtcp,
									   bool stream_in_multiple_calls, s_sdp_flags sdp_flags) {
	bool rslt_read_rtp = false;
	extern int opt_process_pcap_type;
	if(if_likely(!sverb.disable_read_rtp)) {
		if(if_likely(!(opt_process_pcap_type & _pp_prepare_rtcp_data))) {
			if(if_unlikely(packetS->insert_packets)) {
				list<packet_s_process_0*> *insert_packets = (list<packet_s_process_0*>*)packetS->insert_packets;
				for(list<packet_s_process_0*>::iterator iter = insert_packets->begin(); iter != insert_packets->end(); iter++) {
					#if DEBUG_DTLS_QUEUE
					static unsigned _c = 0;
					cout << " * use dtls " << (++_c) << endl;
					#endif
					call->read_rtp(c_branch, *iter, iscaller, find_by_dest, stream_in_multiple_calls, sdp_flags, enable_save_rtp_media(call, sdp_flags, (*iter)), 
						       packetS->block_store && packetS->block_store->ifname[0] ? packetS->block_store->ifname : NULL);
				}
			}
			if(if_unlikely(is_rtcp)) {
				rslt_read_rtp = call->read_rtcp(c_branch, packetS, iscaller, enable_save_rtcp(call));
			} else {
				rslt_read_rtp = call->read_rtp(c_branch, packetS, iscaller, find_by_dest, stream_in_multiple_calls, sdp_flags, enable_save_rtp_media(call, sdp_flags, packetS), 
							       packetS->block_store && packetS->block_store->ifname[0] ? packetS->block_store->ifname : NULL);
			}
		} else if(is_rtcp) {
			extern bool opt_srtp_rtcp_decrypt;
			bool srtcp = false;
			if(call->existsSrtp() && opt_srtp_rtcp_decrypt) {
				int index_call_ip_port_by_src = call->get_index_by_ip_port_by_src(c_branch, packetS->saddr_(), packetS->source_(), iscaller, true);
				if(index_call_ip_port_by_src >= 0 && call->isSrtpInIpPort(c_branch, index_call_ip_port_by_src)) {
					srtcp = true;
				}
			}
			parse_rtcp((char*)packetS->data_(), packetS->datalen_(), packetS->getTimeval_pt(), c_branch,
				   packetS->saddr_(), packetS->source_(), packetS->daddr_(), packetS->dest_(), srtcp);
		}
	}
	if(if_likely(rslt_read_rtp)) {
		if(if_unlikely(is_rtcp)) {
			call->set_last_rtcp_packet_time_us(packetS->getTimeUS());
		} else {
			call->set_last_rtp_packet_time_us(packetS->getTimeUS());
		}
	}
	if(if_unlikely(packetS->insert_packets)) {
		list<packet_s_process_0*> *insert_packets = (list<packet_s_process_0*>*)packetS->insert_packets;
		for(list<packet_s_process_0*>::iterator iter = insert_packets->begin(); iter != insert_packets->end(); iter++) {
			packet_s_process_0 *packetS_i = *iter;
			packetS_i->blockstore_addflag(124 /*pb lock flag*/);
			PACKET_S_PROCESS_DESTROY(&packetS_i);
		}
	}
	packetS->blockstore_addflag(59 /*pb lock flag*/);
	PACKET_S_PROCESS_DESTROY(&packetS);
}

template<bool single_call>
static inline void process_packet__rtp_call_info_impl(packet_s_process_calls_info *call_info, int call_info_length,
						      packet_s_process_0 *packetS, int threadIndex, int threadIndex2,
						      packet_s_process_rtp_call_info *call_info_temp, bool *queued_to_rtp_thread,
						      Call **drop_calls) {
	Call *call;
	CallBranch *c_branch;
	int iscaller;
	bool is_rtcp;
	bool stream_in_multiple_calls;
	s_sdp_flags sdp_flags;
	int call_info_index;
	bool find_by_dest = call_info->find_by_dest;
	bool use_rtp_threads = rtp_threaded && !sverb.disable_threads_rtp;
	size_t call_info_temp_length = 0;
	for(call_info_index = 0; call_info_index < (single_call ? 1 : call_info_length); call_info_index++) {
		if(if_unlikely(threadIndex &&
		   call_info->calls[call_info_index].thread_num_rd != (threadIndex - 1))) {
			if(single_call) {
				return;
			}
			continue;
		}
		
		packetS->blockstore_addflag(52 /*pb lock flag*/);
		
		c_branch = call_info->calls[call_info_index].c_branch;
		call = c_branch->call;
		iscaller = call_info->calls[call_info_index].iscaller;
		sdp_flags = call_info->calls[call_info_index].sdp_flags;
		bool is_audio_or_video = sdp_flags.is_mt_audio() || sdp_flags.is_mt_video();
		is_rtcp = call_info->calls[call_info_index].is_rtcp;
		u_int32_t datalen = 0;
		if(if_likely(!is_rtcp && is_audio_or_video)) {
			datalen = packetS->datalen_();
			if(if_unlikely(datalen > 1 && RTP::isRTCP_enforce(packetS->data_()))) {
				is_rtcp = true;
			}
		}
		stream_in_multiple_calls = call_info->calls[call_info_index].multiple_calls;
		
		if(!find_by_dest && iscaller_is_set(iscaller)) {
			iscaller = iscaller_inv_index(iscaller);
		}
		
		if(if_unlikely(sverb.process_rtp
		   #if CALL_DEBUG_RTP
		   || call->proc.debug_rtp == true
		   #endif
		)) {
			process_packet__rtp_call_info_debug(call, call_info, packetS, iscaller);
		}

		if(if_unlikely(pcap_drop_flag)) {
			call->lifecycle.pcap_drop = pcap_drop_flag;
		}

		if(!is_rtcp && is_audio_or_video &&
		   if_unlikely(datalen < RTP_FIXED_HEADERLEN ||
			       packetS->header_pt->caplen <= (unsigned)(datalen - RTP_FIXED_HEADERLEN))) {
			if(single_call) {
				__SYNC_INC(call->queue.rtp_out);
				process_packet__rtp_call_info_drop(packetS, threadIndex, threadIndex2);
				return;
			}
			break;
		}

		if(if_unlikely(opt_ipaccount && packetS->block_store)) {
			packetS->block_store->setVoipPacket(packetS->block_store_index);
		}

		if(if_unlikely(sdp_flags.is_mt_image())) {
			call->fax.seenudptl = 1;
		}
		
		if(single_call) {
			call->shift_destroy_call_at(c_branch, packetS->getTime_s());
			if(if_likely(use_rtp_threads)) {
				process_packet__rtp_call_info_queue(c_branch, call, packetS,
								    iscaller, find_by_dest, is_rtcp,
								    stream_in_multiple_calls, sdp_flags, threadIndex);
			} else {
				process_packet__rtp_call_info_direct(c_branch, call, packetS,
								     iscaller, find_by_dest, is_rtcp,
								     stream_in_multiple_calls, sdp_flags);
				__SYNC_INC(call->queue.rtp_out);
			}
			return;
		} else {
			call_info_temp[call_info_temp_length].c_branch = c_branch;
			call_info_temp[call_info_temp_length].iscaller = iscaller;
			call_info_temp[call_info_temp_length].sdp_flags = sdp_flags;
			call_info_temp[call_info_temp_length].is_rtcp = is_rtcp;
			call_info_temp[call_info_temp_length].multiple_calls = stream_in_multiple_calls;
			queued_to_rtp_thread[call_info_index] = true;
			++call_info_temp_length;
			call->shift_destroy_call_at(c_branch, packetS->getTime_s());
		}
	}
	if(!single_call) {
		size_t drop_calls_count = 0;
		for(call_info_index = 0; call_info_index < call_info_length; call_info_index++) {
			if(threadIndex &&
			   call_info->calls[call_info_index].thread_num_rd != (threadIndex - 1)) {
				continue;
			}
			if(queued_to_rtp_thread[call_info_index]) {
				continue;
			}
			drop_calls[drop_calls_count++] = call_info->calls[call_info_index].c_branch->call;
		}
		for(size_t i = 0; i < drop_calls_count; i++) {
			__SYNC_INC(drop_calls[i]->queue.rtp_out);
			if(packetS) {
				process_packet__rtp_call_info_drop(packetS, threadIndex, threadIndex2);
			}
		}
		if(packetS &&
		   call_info_temp_length) {
			for(unsigned i = 0; i < call_info_temp_length; i++) {
				c_branch = call_info_temp[i].c_branch;
				call = c_branch->call;
				iscaller = call_info_temp[i].iscaller;
				sdp_flags = call_info_temp[i].sdp_flags;
				is_rtcp = call_info_temp[i].is_rtcp;
				stream_in_multiple_calls = call_info_temp[i].multiple_calls;
				if(if_likely(use_rtp_threads)) {
					process_packet__rtp_call_info_queue(c_branch, call, packetS,
									    iscaller, find_by_dest, is_rtcp,
									    stream_in_multiple_calls, sdp_flags, threadIndex);
				} else {
					if(packetS) {
						process_packet__rtp_call_info_direct(c_branch, call, packetS,
										     iscaller, find_by_dest, is_rtcp,
										     stream_in_multiple_calls, sdp_flags);
					}
					__SYNC_INC(call->queue.rtp_out);
				}
			}
		}
	}
}

static __attribute__((noinline, cold)) void process_packet__rtp_call_info_multi(packet_s_process_calls_info *call_info, int call_info_length,
										 packet_s_process_0 *packetS, int threadIndex, int threadIndex2) {
	packet_s_process_rtp_call_info call_info_temp[packet_s_process_calls_info::max_calls()];
	bool queued_to_rtp_thread[call_info_length];
	Call *drop_calls[call_info_length];
	for(int i = 0; i < call_info_length; i++) {
		queued_to_rtp_thread[i] = false;
	}
	process_packet__rtp_call_info_impl<false>(call_info, call_info_length, packetS, threadIndex, threadIndex2,
						  call_info_temp, queued_to_rtp_thread, drop_calls);
}

inline void process_packet__rtp_call_info(packet_s_process_calls_info *call_info, packet_s_process_0 *packetS,
					  int threadIndex, int threadIndex2) {
	packetS->blockstore_addflag(51 /*pb lock flag*/);
	int call_info_length = call_info->length;
	if(if_likely(call_info_length == 1)) {
		process_packet__rtp_call_info_impl<true>(call_info, 1, packetS, threadIndex, threadIndex2, NULL, NULL, NULL);
	} else if(call_info_length > 1) {
		process_packet__rtp_call_info_multi(call_info, call_info_length, packetS, threadIndex, threadIndex2);
	}
}

Call *process_packet__rtp_nosip(vmIP saddr, vmPort source, vmIP daddr, vmPort dest, 
				char *data, unsigned datalen, int /*dataoffset*/,
				pcap_pkthdr *header, const u_char */*packet*/, int /*istcp*/, struct iphdr2 *header_ip,
				pcap_block_store */*block_store*/, int /*block_store_index*/, int dlt, int sensor_id, vmIP sensor_ip,
				pcap_t *handle) {
 
#if not EXPERIMENTAL_LITE_RTP_MOD

	if(!data || datalen < sizeof(RTPFixedHeader)) {
		return NULL;
	}

	unsigned long int flags = 0;
	sNatAliases *nat_aliases = NULL;
	set_global_flags(flags);
	IPfilter::add_call_flags(&flags, &nat_aliases, saddr, daddr, sensor_id);
	if(flags & FLAG_SKIPCDR) {
		if(nat_aliases) {
			delete nat_aliases;
		}
		if(verbosity > 1)
			syslog(LOG_NOTICE, "call skipped due to ip or tel capture rules\n");
		return NULL;
	}

	// decoding RTP without SIP signaling is enabled. Check if it is port >= 1024 and if RTP version is == 2
	char s[256];
	RTP rtp(sensor_id, sensor_ip);
	RTPMAP rtpmap[MAX_RTPMAP];

	rtp.read(NULL, (unsigned char*)data, header_ip, &datalen, header, saddr, daddr, source, dest, sensor_id, sensor_ip);

	if(rtp.pkt.payload_len < 0 || rtp.getVersion() != 2 || rtp.getPayload() > 18) {
		if(nat_aliases) {
			delete nat_aliases;
		}
		return NULL;
	}
	snprintf(s, 256, "%u-%x", (unsigned int)time(NULL), rtp.getSSRC());

	//printf("ssrc [%x] ver[%d] src[%u] dst[%u]\n", rtp.getSSRC(), rtp.getVersion(), source, dest);

	Call *call = calltable->add(INVITE, s, strlen(s), NULL,
				    getTimeUS(header), saddr, source, 
				    handle, dlt, sensor_id);
	
	CallBranch *c_branch = &call->branches.first;
	
	call->set_first_packet_time_us(getTimeUS(header));
	call->setSipcallerip(c_branch, saddr, vmIP(0), 0xFF, source);
	call->setSipcalledip(c_branch, daddr, vmIP(0), 0xFF, dest);
	call->flags = flags;
	call->nat_aliases = nat_aliases;
	strcpy_null_term(call->fbasename, s);
	c_branch->seeninvite = true;
	c_branch->callername = "RTP";
	c_branch->caller = "RTP";
	c_branch->called_to = "RTP";

#ifdef DEBUG_INVITE
	syslog(LOG_NOTICE, "New RTP call: srcip INET_NTOA[%u] dstip INET_NTOA[%u] From[%s] To[%s]\n", call->sipcallerip, call->sipcalledip, call->caller, call->called);
#endif

	// opening dump file
	if(enable_save_any(call)) {
		spooldir_mkdir(call->get_pathname(tsf_rtp));
	}
	if(enable_save_packet(call)) {
		string pathfilename = call->get_pathfilename(tsf_rtp);
		if(call->getPcap()->open(tsf_rtp, pathfilename.c_str(), call->useHandle, call->useDlt)) {
			if(verbosity > 3) {
				syslog(LOG_NOTICE,"pcap_filename: [%s]\n", pathfilename.c_str());
			}
		}
	}

	call->add_ip_port_hash(c_branch,
			       saddr, daddr, ip_port_call_info::_ta_base, dest, &header->ts, 
			       NULL, NULL, false, 
			       NULL, NULL,
			       NULL, NULL, NULL, NULL, NULL,
			       1, rtpmap, s_sdp_flags(), 0);
	call->add_ip_port_hash(c_branch,
			       saddr, saddr, ip_port_call_info::_ta_base, source, &header->ts, 
			       NULL, NULL, false, 
			       NULL, NULL,
			       NULL, NULL, NULL, NULL, NULL,
			       0, rtpmap, s_sdp_flags(), 0);
	
	return(call);

#endif
	
	return(NULL);

}

inline bool call_confirmation_for_rtp_processing(Call *call, int8_t iscaller, u_int16_t is_rtcp, CallBranch *c_branch, packet_s_process_calls_info *call_info, packet_s_process_0 *packetS) {
	if(call->proc.suppress_rtp_proc) {
		return(false);
	}
	if(opt_call_branches && call->is_multibranch()) {
		for(int i = 0; i < call_info->length; i++) {
			if(call_info->calls[i].c_branch->call == call &&
			   call_info->calls[i].is_rtcp == is_rtcp) {
				return(false);
			}
		}
	}
	
	if(!(call->typeIs(SKINNY_NEW) ? opt_rtpfromsdp_onlysip_skinny : opt_rtpfromsdp_onlysip) ||
	   (call_info->find_by_dest ?
	     call->checkKnownIP_inSipCallerdIP(c_branch, packetS->saddr_()) :
	     call->checkKnownIP_inSipCallerdIP(c_branch, packetS->daddr_())) ||
	   (call_info->find_by_dest ?
	     calltable->check_call_in_hashfind_by_ip_port(call, c_branch, packetS->saddr_(), packetS->source_(), false) &&
	     call->checkKnownIP_inSipCallerdIP(c_branch, packetS->daddr_()) :
	     calltable->check_call_in_hashfind_by_ip_port(call, c_branch, packetS->daddr_(), packetS->dest_(), false) &&
	     call->checkKnownIP_inSipCallerdIP(c_branch, packetS->saddr_()))) {
		if(if_unlikely(
		   (opt_ignore_rtp_after_bye_confirmed && c_branch->seenbye_and_ok &&
		    c_branch->seenbye_and_ok_time_usec &&
		    packetS->getTimeUS() > c_branch->seenbye_and_ok_time_usec) ||
		   (opt_ignore_rtp_after_bye &&
		    ((c_branch->seenbye && c_branch->seenbye_time_usec &&
		      packetS->getTimeUS() > c_branch->seenbye_time_usec) ||
		     (c_branch->seenokbye && c_branch->seenokbye_time_usec &&
		      packetS->getTimeUS() > c_branch->seenokbye_time_usec))) ||
		   (opt_ignore_rtp_after_cancel_confirmed && c_branch->seencancel_and_ok &&
		    c_branch->seencancel_and_ok_time_usec &&
		    packetS->getTimeUS() > c_branch->seencancel_and_ok_time_usec) ||
		   (opt_ignore_rtp_after_auth_failed && c_branch->seenauthfailed &&
		    c_branch->seenauthfailed_time_usec &&
		    packetS->getTimeUS() > c_branch->seenauthfailed_time_usec) ||
		   (opt_ignore_rtp_after_response && c_branch->ignore_rtp_after_response_time_usec &&
		    packetS->getTimeUS() > c_branch->ignore_rtp_after_response_time_usec) ||
		   (opt_ignore_rtp_before_connect && !call->timing.connect_time_us) ||
		   (hash_modify_queue_length_ms && c_branch->end_call_rtp) ||
		   (call->flags & FLAG_SKIPCDR))) {
			return(false);
		}
		if(processing_limitations.suppressRtpSelectiveProcessing()) {
			call->proc.suppress_rtp_proc = true;
			return(false);
		}
		extern int opt_rtp_check_both_sides_by_sdp;
		if(opt_rtp_check_both_sides_by_sdp >= 3 &&
		   !is_rtcp &&
		   !(call->typeIs(SKINNY_NEW) ? opt_rtpfromsdp_onlysip_skinny : opt_rtpfromsdp_onlysip)) {
			if(!iscaller_is_set(iscaller)) {
				return(false);
			}
			if(call_info->find_by_dest ?
			    calltable->check_call_in_hashfind_by_ip_port(call, c_branch, packetS->saddr_(), packetS->source_(), false) :
			    calltable->check_call_in_hashfind_by_ip_port(call, c_branch, packetS->daddr_(), packetS->dest_(), false)) {
				if(opt_rtp_check_both_sides_by_sdp == 3) {
					call->set_callerd_confirm_rtp_by_both_sides_sdp(iscaller);
				}
				return(true);
			} else if(opt_rtp_check_both_sides_by_sdp == 3 &&
				  !call->get_callerd_confirm_rtp_by_both_sides_sdp(iscaller)) {
				return(true);
			} else {
				return(false);
			}
		}
		return(true);
	}
	
	return(false);
}

static bool _process_packet_rtp(packet_s_process_0 *packetS);

inline __attribute__((always_inline)) bool process_packet_rtp(packet_s_process_0 *packetS) {
	if(!opt_t2_boost_direct_rtp) {
		packetS->blockstore_addflag(21 /*pb lock flag*/);
		if(packetS->datalen_() <= 2) { // && (htons(*(unsigned int*)data) & 0xC000) == 0x8000) { // disable condition - failure for udptl (fax)
			packetS->init2_rtp();
			packetS->blockstore_addflag(22 /*pb lock flag*/);
			return(false);
		}
		#if not EXPERIMENTAL_SUPPRESS_AUDIOCODES
		if(packetS->audiocodes) {
			if(packetS->audiocodes->media_type != sAudiocodes::ac_mt_RTP &&
			   packetS->audiocodes->media_type != sAudiocodes::ac_mt_RTCP &&
			   packetS->audiocodes->media_type != sAudiocodes::ac_mt_RTP_RFC2833) {
				packetS->init2_rtp();
				packetS->blockstore_addflag(22 /*pb lock flag*/);
				return(false);
			}
		}
		#endif
	}
	if(processRtpPacketHash) {
		packetS->blockstore_addflag(23 /*pb lock flag*/);
		processRtpPacketHash->push_packet(packetS);
		return(true);
	}
	return(_process_packet_rtp(packetS));
}

bool _process_packet_rtp(packet_s_process_0 *packetS) {
	packetS->blockstore_addflag(24 /*pb lock flag*/);
	packetS->init2_rtp();
	packet_s_process_calls_info *call_info = packet_s_process_calls_info::create();
	call_info->length = 0;
	call_info->find_by_dest = false;
	calltable->lock_calls_hash();
	cCallsHash::sLookupResult hash_res;
	if((hash_res = calltable->hashfind_by_ip_port(packetS->daddr_(), packetS->dest_())).found()) {
		call_info->find_by_dest = true;
		packetS->blockstore_addflag(25 /*pb lock flag*/);
	} else {
		hash_res = calltable->hashfind_by_ip_port(packetS->saddr_(), packetS->source_());
		packetS->blockstore_addflag(26 /*pb lock flag*/);
	}
	if(!hash_res.found() && opt_sdp_use_candidate_srflx) {
		hash_res = calltable->hashfind_by_ip_port(packetS->saddr_(), packetS->dest_(), ip_port_call_info::_ta_sdp_candidate);
		if(!hash_res.found()) {
			hash_res = calltable->hashfind_by_ip_port(packetS->daddr_(), packetS->source_(), ip_port_call_info::_ta_sdp_candidate);
			if(hash_res.found()) {
				call_info->find_by_dest = true;
			}
		}
	}
	if(hash_res.found()) {
		unsigned counter_rtp_only_packets = 0;
		bool use_dtls_queue = false;
		++counter_rtp_packets[0];
		struct sCallMatchHelper {
			packet_s_process_0 *packetS;
			packet_s_process_calls_info *call_info;
			unsigned &counter_rtp_only_packets;
			bool &use_dtls_queue;
			inline bool addMatchedCall(CallBranch *c_branch, Call *call, int8_t iscaller, u_int16_t is_rtcp, const s_sdp_flags &sdp_flags) {
				if(call_confirmation_for_rtp_processing(call, iscaller, is_rtcp, c_branch, call_info, packetS)) {
					++counter_rtp_packets[1];
					if(!is_rtcp) {
						++counter_rtp_only_packets;
					}
					if(ENABLE_DTLS_QUEUE &&
					   sdp_flags.protocol == sdp_proto_srtp &&
					   !call->existsSrtpCryptoConfig() &&
					   call->existsSrtpFingerprint() &&
					   !use_dtls_queue &&
					   !call->dtls.queue_move) {
						if(dtls_queue.existsContent()) {
							dtls_queue.lock();
							if(dtls_queue.existsLink(packetS) && !packetS->insert_packets) {
								dtls_queue.moveToPacket(packetS, opt_ssl_dtls_queue_keep);
								call->dtls.queue_move = true;
							}
							dtls_queue.unlock();
							use_dtls_queue = true;
						}
					}
					packetS->blockstore_addflag(27 /*pb lock flag*/);
					call_info->calls[call_info->length].c_branch = c_branch;
					call_info->calls[call_info->length].iscaller = iscaller;
					call_info->calls[call_info->length].is_rtcp = is_rtcp;
					call_info->calls[call_info->length].sdp_flags = sdp_flags;
					if(VM_ATOMIC_LOAD_RELAXED(call->proc.use_rtcp_mux) && !call_info->calls[call_info->length].sdp_flags.rtcp_mux) {
						s_sdp_flags sdp_flags_other_side;
						bool has_other = call_info->find_by_dest ?
								 calltable->get_sdp_flags_in_hashfind_by_ip_port(call, c_branch, packetS->saddr_(), packetS->source_(), &sdp_flags_other_side, false) :
								 calltable->get_sdp_flags_in_hashfind_by_ip_port(call, c_branch, packetS->daddr_(), packetS->dest_(), &sdp_flags_other_side, false);
						if(has_other && sdp_flags_other_side.rtcp_mux) {
							call_info->calls[call_info->length].sdp_flags.rtcp_mux = true;
						}
					}
					call_info->calls[call_info->length].multiple_calls = false;
					call_info->calls[call_info->length].thread_num_rd = call->proc.thread_num_rd;
					__SYNC_INC(call->queue.rtp_in);
					__SYNC_INC(call_info->length);
					if(call_info->length >= packet_s_process_calls_info::max_calls()) {
						return(false);
					}
				}
				return(true);
			}
		} match_helper = { packetS, call_info, counter_rtp_only_packets, use_dtls_queue };
		if(hash_res.slot_ipv4) {
			sCallsHashSlotIPv4 *slot = hash_res.slot_ipv4;
			if(match_helper.addMatchedCall(slot->c_branch, slot->call, slot->iscaller, slot->is_rtcp, slot->sdp_flags) &&
			   slot->sdp_mul_idx != 0u) {
				const cCallsHash &calls_hash = calltable->getCallsHash();
				for(u_int32_t idx = slot->sdp_mul_idx; idx != 0u; ) {
					sSdpMultiplicationCallNode *mul_node = calls_hash.getSdpMultiplicationNode(idx);
					if(!match_helper.addMatchedCall(mul_node->c_branch, mul_node->call, mul_node->iscaller, mul_node->is_rtcp, mul_node->sdp_flags)) {
						break;
					}
					idx = mul_node->next_idx;
				}
			}
		} else if(hash_res.call_entry) {
			call_rtp *call_entry = hash_res.call_entry;
			if(match_helper.addMatchedCall(call_entry->c_branch, call_entry->call, call_entry->iscaller, call_entry->is_rtcp, call_entry->sdp_flags) &&
			   hash_res.next_sdp_mul_idx != 0u) {
				const cCallsHash &calls_hash = calltable->getCallsHash();
				for(u_int32_t idx = hash_res.next_sdp_mul_idx; idx != 0u; ) {
					sSdpMultiplicationCallNode *mul_node = calls_hash.getSdpMultiplicationNode(idx);
					if(!match_helper.addMatchedCall(mul_node->c_branch, mul_node->call, mul_node->iscaller, mul_node->is_rtcp, mul_node->sdp_flags)) {
						break;
					}
					idx = mul_node->next_idx;
				}
			}
		}
		if(counter_rtp_only_packets > 1
		   #if not EXPERIMENTAL_SUPPRESS_AUDIOCODES
		   && !packetS->audiocodes
		   #endif
		   ) {
			for(int i = 0; i < call_info->length; i++) {
				if(!call_info->calls[i].is_rtcp) {
					call_info->calls[i].multiple_calls = true;
				}
			}
		}
	}
	calltable->unlock_calls_hash();
	if(call_info->length) {
		if(call_info->length > 1) {
			packetS->set_reuse_counter_with_insert_packets(call_info->length,
								       call_info->length - (opt_ssl_dtls_queue_keep ? 1 : 0));
		}
		process_packet__rtp_call_info(call_info, packetS, 0, 0);
		packet_s_process_calls_info::free(call_info);
		return(true);
	} else if(ENABLE_DTLS_QUEUE && packetS->isDtlsHandshake()) {
		dtls_queue.push(packetS, opt_ssl_dtls_queue_keep, true);
		packet_s_process_calls_info::free(call_info);
		return(true);
	} else if(opt_rtpnosip) {
		process_packet__rtp_nosip(packetS->saddr_(), packetS->source_(), packetS->daddr_(), packetS->dest_(),
					  packetS->data_(), packetS->datalen_(), packetS->dataoffset_(),
					  packetS->header_pt, packetS->packet, packetS->pflags.get_tcp(), packetS->header_ip_(),
					  packetS->block_store, packetS->block_store_index, packetS->dlt, packetS->sensor_id_(), packetS->sensor_ip,
					  get_pcap_handle(packetS->handle_index));
	}
	packet_s_process_calls_info::free(call_info);
	return(false);
}

struct sDissectPart {
	size_t pos;
	Ss7::sParseData::eEncaps encaps;
};

void process_packet_other(packet_s_stack *packetS) {
	if(!packetS->pflags.get_tcp() && (ss7_rudp_portmatrix[packetS->source_()] || ss7_rudp_portmatrix[packetS->dest_()]) &&
	   packetS->datalen_() <= 5) {
		return;
	}
	process_packet__cleanup_ss7(packetS);
	vector<Ss7::sParseData> parse_data;
	vector<Ss7::sParseData> parse_data_retransmissions;
	if(opt_enable_ss7 == _ss7_mode_ws) {
		extern void ws_dissect_packet(pcap_pkthdr* header, const u_char* packet, int dlt, string *rslt);
		string dissect_rslt;
		ws_dissect_packet(packetS->header_pt, packetS->packet, packetS->dlt, &dissect_rslt);
		if(!dissect_rslt.empty()) {
			vector<sDissectPart> dissect_parts;
			for(int i = 0; i < 3; i++) {
				const char *tag = i == 0 ? "sctp" :
						  i == 1 ? "sonuscm" :
							   "rudp";
				size_t pos = 0;
				size_t _pos;
				do {
					_pos = string::npos;
					for(int j = 0; j < 2; j++) {
						string find_tag = string("\"") + tag + (j == 0 ? "\": {" : "\":{");
						size_t __pos = dissect_rslt.find(find_tag, pos);
						if(__pos != string::npos && (_pos == string::npos || __pos < _pos)) {
							_pos = __pos;
						}
					}
					if(_pos != string::npos) {
						sDissectPart part;
						part.pos = _pos;
						part.encaps = i == 0 ? Ss7::sParseData::_encaps_sctp :
							      i == 1 ? Ss7::sParseData::_encaps_sonus :
								       Ss7::sParseData::_encaps_rudp;
						dissect_parts.push_back(part);
						pos = _pos + 1;
					}
				} while(_pos != string::npos);
				if(dissect_parts.size()) {
					break;
				}
			}
			if(!dissect_parts.size()) {
				sDissectPart part;
				part.pos = 0;
				part.encaps = Ss7::sParseData::_encaps_other;
				dissect_parts.push_back(part);
			}
			for(size_t i = 0; i < dissect_parts.size(); i++) {
				Ss7::sParseData parseData;
				string dissect_part = dissect_rslt.substr(dissect_parts[i].pos,
									  i < dissect_parts.size() - 1 ? dissect_parts[i + 1].pos - dissect_parts[i].pos : string::npos);
				if(parseData.parse(packetS, dissect_part.c_str())) {
					parseData.encaps = dissect_parts[i].encaps;
					parse_data.push_back(parseData);
				}
			}
		}
		if(sverb.ss7_compare) {
			ss7_parser.compare(packetS, &parse_data);
		}
	} else if(opt_enable_ss7 == _ss7_mode_native) {
		ss7_parser.parse(packetS, &parse_data, &parse_data_retransmissions);
	}
	for(size_t i = 0; i < parse_data.size(); i++) {
		Ss7::sParseData *parseData = &parse_data[i];
		if(sverb.ss7) {
			cout << " * SS7 " << (opt_enable_ss7 == _ss7_mode_native ? "native" : "ws") << " * "
			     << Ss7::packetAddressesToString(packetS) << endl;
			parseData->debugOutput();
		}
		if(parseData->isOk()) {
			Ss7 *ss7 = NULL;
			string ss7_id = parseData->ss7_id();
			calltable->lock_process_ss7_listmap();
			ss7 = calltable->find_by_ss7_id(&ss7_id);
			bool retransmission_of_previous_call = false;
			if(ss7 && ss7->isRetransmission(packetS, parseData, &retransmission_of_previous_call)) {
				if(!retransmission_of_previous_call) {
					ss7->dumpPacket(packetS);
				}
			} else if(ss7 && parseData->isup_message_type == SS7_IAM) {
				Ss7 *new_ss7 = calltable->add_ss7(packetS, parseData);
				new_ss7->takeOverProcessedMessages(ss7);
				ss7->pushToQueue();
			} else if(ss7) {
				ss7->processData(packetS, parseData);
				if(parseData->isup_message_type == SS7_RLC && !opt_ss7timeout_rlc) {
					ss7->pushToQueue(&ss7_id);
				}
			} else if(parseData->isup_message_type == SS7_IAM) {
				calltable->add_ss7(packetS, parseData);
			}
			calltable->unlock_process_ss7_listmap();
		}
	}
	for(size_t i = 0; i < parse_data_retransmissions.size(); i++) {
		Ss7::sParseData *parseData = &parse_data_retransmissions[i];
		if(parseData->isOk()) {
			string ss7_id = parseData->ss7_id();
			calltable->lock_process_ss7_listmap();
			Ss7 *ss7 = calltable->find_by_ss7_id(&ss7_id);
			if(ss7) {
				bool retransmission_of_previous_call = false;
				ss7->isRetransmission(packetS, parseData, &retransmission_of_previous_call);
				if(!retransmission_of_previous_call) {
					ss7->dumpPacket(packetS);
				}
			}
			calltable->unlock_process_ss7_listmap();
		}
	}
}

inline void process_packet__parse_custom_headers(Call *call, CallBranch *c_branch, packet_s_process *packetS) {
	if(packetS->_customHeadersDone) {
		return;
	}
	if(call->typeIs(INVITE) && custom_headers_cdr) {
		custom_headers_cdr->parse(call, c_branch, INVITE, NULL, packetS,
					  IS_SIP_RESXXX(packetS->sip_method) ? CustomHeaders::dir_response : CustomHeaders::dir_request);
	}
	if(call->typeIs(MESSAGE) && custom_headers_message) {
		custom_headers_message->parse(call, c_branch, MESSAGE, NULL, packetS,
					      IS_SIP_RESXXX(packetS->sip_method) ? CustomHeaders::dir_response : CustomHeaders::dir_request);
	}
	packetS->_customHeadersDone = true;
}

inline void process_packet__parse_rtcpxr(CallBranch *c_branch, packet_s_process *packetS, timeval tv) {
	string ssrc;
	vmIP ipLocal;
	vmPort portLocal;
	vmIP ipRemote;
	vmPort portRemote;
	unsigned long localAddrLen;
	char *localAddrPtr = gettag_sip(packetS, "\nLocalAddr:", &localAddrLen);
	if(localAddrPtr && localAddrLen) {
		string localAddr(localAddrPtr, localAddrLen);
		const char *ssrcPtr = strcasestr(localAddr.c_str(), "SSRC=");
		if(ssrcPtr) {
			ssrcPtr += 5;
			int ssrcLen = 0;
			while(ssrcPtr[ssrcLen] && ssrcPtr[ssrcLen] != ' ' && ssrcPtr[ssrcLen] != CR_CHAR && ssrcPtr[ssrcLen] != LF_CHAR) {
				++ssrcLen;
			}
			if(ssrcLen) {
				ssrc = string(ssrcPtr, ssrcLen);
			}
		}
		const char *ipPtr = strcasestr(localAddr.c_str(), "IP=");
		if(ipPtr) {
			ipPtr += 3;
			int ipLen = 0;
			while(ipPtr[ipLen] && ipPtr[ipLen] != ' ' && ipPtr[ipLen] != CR_CHAR && ipPtr[ipLen] != LF_CHAR) {
				++ipLen;
			}
			if(ipLen) {
				ipLocal.setFromString(string(ipPtr, ipLen).c_str());
			}
		}
		const char *portPtr = strcasestr(localAddr.c_str(), "PORT=");
		if(portPtr) {
			portPtr += 5;
			portLocal = atoi(portPtr);
		}
	}
	if(ssrc.empty()) {
		return;
	}
	unsigned long remoteAddrLen;
	char *remoteAddrPtr = gettag_sip(packetS, "\nRemoteAddr:", &remoteAddrLen);
	if(remoteAddrPtr && remoteAddrLen) {
		string remoteAddr(remoteAddrPtr, remoteAddrLen);
		const char *ipPtr = strcasestr(remoteAddr.c_str(), "IP=");
		if(ipPtr) {
			ipPtr += 3;
			int ipLen = 0;
			while(ipPtr[ipLen] && ipPtr[ipLen] != ' ' && ipPtr[ipLen] != CR_CHAR && ipPtr[ipLen] != LF_CHAR) {
				++ipLen;
			}
			if(ipLen) {
				ipRemote.setFromString(string(ipPtr, ipLen).c_str());
			}
		}
		const char *portPtr = strcasestr(remoteAddr.c_str(), "PORT=");
		if(portPtr) {
			portPtr += 5;
			portRemote = atoi(portPtr);
		}
	}
	bool moslq_set = false;
	int16_t moslq = 0;
	unsigned long qualityEstLen;
	char *qualityEstPtr = gettag_sip(packetS, "\nQualityEst:", &qualityEstLen);
	if(qualityEstPtr && qualityEstLen) {
		string qualityEst(qualityEstPtr, qualityEstLen);
		const char *moslqPtr = strcasestr(qualityEst.c_str(), "MOSLQ=");
		if(moslqPtr) {
			moslq = round(atof(moslqPtr + 6) * 10);
			moslq_set = true;
		}
	}
	bool nlr_set = false;
	int16_t nlr = 0;
	unsigned long packetLossLen;
	char *packetLossPtr = gettag_sip(packetS, "\nPacketLoss:", &packetLossLen);
	if(packetLossPtr && packetLossLen) {
		string packetLoss(packetLossPtr, packetLossLen);
		const char *nlrPtr = strcasestr(packetLoss.c_str(), "NLR=");
		if(nlrPtr) {
			nlr= round(atof(nlrPtr + 4) * 255 / 100);
			nlr_set = true;
		}
	}
	int ssrc_is_hex = false;
	int ssrc_is_dec = false;
	u_int32_t ssrc_int[2];
	if(ssrc.length() > 2 && ssrc[0] == '0' && ssrc[1] == 'x') {
		ssrc_is_hex = 2;
	} else {
		for(unsigned i = 0; i < ssrc.length(); i++) {
			if(ssrc[i] > '9') {
				ssrc_is_hex = true;
				break;
			}
		}
	}
	if(!ssrc_is_hex && ssrc.length() > 8) {
		ssrc_is_dec = true;
	}
	ssrc_int[0] = ssrc_is_dec ? 0 : strtoul(ssrc.c_str() + (ssrc_is_hex == 2 ? 2 : 0), 0, 16);
	ssrc_int[1] = ssrc_is_hex ? 0 : atoll(ssrc.c_str());
	if(moslq_set || nlr_set) {
		c_branch->call->qos.rtcp.add_publish(c_branch->branch_id, vmIPport(ipLocal, portLocal), vmIPport(ipRemote, portRemote), ssrc_int, 
						     tv, moslq_set, moslq, nlr_set, nlr);
	}
}

bool process_packet__cleanup_calls__quick_save_cdr(bool commit = false) {
	if(commit) {
		process_packet__last_cleanup_calls__count_sip_bye = count_sip_bye;
		process_packet__last_cleanup_calls__count_sip_bye_confirmed = count_sip_bye_confirmed;
		process_packet__last_cleanup_calls__count_sip_cancel = count_sip_cancel;
		process_packet__last_cleanup_calls__count_sip_cancel_confirmed = count_sip_cancel_confirmed;
		return(true);
	} else {
		return(opt_quick_save_cdr == 2 &&
		       (count_sip_bye != process_packet__last_cleanup_calls__count_sip_bye ||
			count_sip_bye_confirmed != process_packet__last_cleanup_calls__count_sip_bye_confirmed ||
			count_sip_cancel != process_packet__last_cleanup_calls__count_sip_cancel ||
			count_sip_cancel_confirmed != process_packet__last_cleanup_calls__count_sip_cancel_confirmed));
	}
}

inline void process_packet__cleanup_calls(packet_s *packetS, u_int32_t time_s, const char *file, int line) {
	bool doQuickCleanup = process_packet__cleanup_calls__quick_save_cdr();
	u_int64_t actTimeMS = getTimeMS_rdtsc();
	if(!(actTimeMS > (process_packet__last_cleanup_calls_ms + (doQuickCleanup ? 100 : cleanup_calls_period() * 1000)))) {
		return;
	}
	if(verbosity > 0 && is_read_from_file_simple()) {
		if(opt_dup_check_type != _dedup_na) {
			syslog(LOG_NOTICE, "Active calls [%d] calls in sql queue [%d] skipped dupe pkts [%lu]\n", 
				(int)calltable->getCountCalls(), (int)calltable->calls_queue.size(), duplicate_counter);
		} else {
			syslog(LOG_NOTICE, "Active calls [%d] calls in sql queue [%d]\n", 
				(int)calltable->getCountCalls(), (int)calltable->calls_queue.size());
		}
	}
	if(packetS || time_s || opt_safe_cleanup_calls != 2) {
		process_packet__last_cleanup_calls_ms = actTimeMS;
		calltable->cleanup_calls(false, 
					 packetS ? packetS->getTime_s() : 
					 time_s ? time_s : 0,
					 file, line);
	}
	listening_cleanup();
	
	process_packet__cleanup_calls__quick_save_cdr(true);

	rss_purge_check();

}

inline void process_packet__cleanup_registers(packet_s *packetS, u_int32_t time_s) {
	u_int64_t actTimeS = getTimeS_rdtsc();
	if(actTimeS - process_packet__last_cleanup_registers < 10) {
		return;
	}
	if(packetS || opt_safe_cleanup_calls != 2) {
		calltable->cleanup_registers(false, packetS ? packetS->getTime_s() : time_s);
		if(enable_register_engine) {
			extern Registers registers;
			registers.cleanup(false, 30);
		}
		process_packet__last_cleanup_registers = actTimeS;
	}
}

inline void process_packet__cleanup_ss7(packet_s *packetS) {
	u_int64_t actTimeS = getTimeS_rdtsc();
	if(actTimeS - process_packet__last_cleanup_ss7 < 10) {
		return;
	}
	if(!packetS && is_read_from_file()) {
		return;
	}
	calltable->cleanup_ss7(false, packetS ? packetS->getTime_s() : 0);
	ss7_parser.cleanup(actTimeS);
	process_packet__last_cleanup_ss7 = actTimeS;
}

void reset_cleanup_variables() {
	process_packet__last_cleanup_calls_ms = 0;
	process_packet__last_destroy_calls = 0;
	process_packet__last_cleanup_registers = 0;
	process_packet__last_destroy_registers = 0;
	process_packet__last_cleanup_ss7 = 0;
	__last_memory_purge = 0;
	__last_memory_purge_test = 0;
	ss7_parser.clearStreams();
}

inline int process_packet__parse_sip_method(packet_s_process *packetS, bool check_end_space, bool *sip_response) {
	return(parse_sip_method(packetS->data_() + packetS->sipDataOffset, packetS->sipDataLen, check_end_space, sip_response));
}

inline bool process_packet__parse_cseq(sCseq *cseq, char *cseqstr, unsigned int cseqlen) {
	unsigned cseq_pos_method = 0;
	while(cseq_pos_method < cseqlen && (isdigit(cseqstr[cseq_pos_method]) || cseqstr[cseq_pos_method] == ' ')) {
		++cseq_pos_method;
	}
	if(cseq_pos_method < cseqlen) {
		cseq->method = parse_sip_method(cseqstr + cseq_pos_method, cseqlen - cseq_pos_method, false, NULL);
		cseq->number = atol(cseqstr);
		return(true);
	}
	return(false);
}

inline bool process_packet__parse_cseq(sCseq *cseq, packet_s_process *packetS) {
	unsigned long cseqlen;
	char *cseqstr = gettag_sip(packetS, "\nCSeq:", &cseqlen);
	if(cseq && cseqlen < 32) {
		return(process_packet__parse_cseq(cseq, cseqstr, cseqlen));
	}
	return(false);
}

inline int parse_packet__last_sip_response(char *data, unsigned int datalen, int sip_method, bool sip_response,
					   char *lastSIPresponse, bool *call_cancel_lsr487) {
	strcpy(lastSIPresponse, "NO RESPONSE");
	*call_cancel_lsr487 = false;
	int lastSIPresponseNum = 0;
	if(IS_SIP_RESXXX(sip_method) || sip_response) {
		char a = data[datalen - 1];
		data[datalen - 1] = 0;
		char *tmp = NULL;
		if(((tmp = strstr(data, CR_STR)) != NULL ||
		    (tmp = strstr(data, LF_STR)) != NULL) &&
		   tmp > data + 8) {
			// 8 is len of [SIP/2.0 ], 128 is max buffer size
			int lastSIPresponseLength = min((int)(tmp - (data + 8)), 127);
			strncpy(lastSIPresponse, data + 8, lastSIPresponseLength);
			lastSIPresponse[lastSIPresponseLength] = '\0';
			char num[4];
			strncpy(num, data + 8, 3);
			num[3] = '\0';
			lastSIPresponseNum = atoi(num);
			
/*
			if(lastSIPresponseNum == 0) {
				if(verbosity > 0) syslog(LOG_NOTICE, "lastSIPresponseNum = 0 [%s]\n", lastSIPresponse);
			}
*/
		} 
		data[datalen - 1] = a;
	} else if(sip_method == CANCEL) {
		if(!lastSIPresponseNum) {
			lastSIPresponseNum = 487;
			strcpy(lastSIPresponse, "487 Request Terminated CANCEL");
			*call_cancel_lsr487 = true;
		}
	} else if(sip_method == BYE) {
		strcpy(lastSIPresponse, "BYE");
		lastSIPresponseNum = 0;
	}
	return(lastSIPresponseNum);
}

inline int parse_packet__last_sip_response(packet_s_process *packetS, int sip_method, bool sip_response,
					   char *lastSIPresponse, bool *call_cancel_lsr487) {
	return(parse_packet__last_sip_response(packetS->data_()+ packetS->sipDataOffset, packetS->sipDataLen, sip_method, sip_response,
					       lastSIPresponse, call_cancel_lsr487));
}

inline int parse_packet__message(packet_s_process *packetS, bool strictCheckLength,
				 char **rsltMessage, char **rsltMessageInfo, string *rsltDestNumber, string *rsltSrcNumber, unsigned int *rsltContentLength,
				 unsigned int *rsltDcs, Call::eVoicemail *rsltVoicemail,
				 bool maskMessage) {
	if(rsltMessage) {
		*rsltMessage = NULL;
	}
	if(rsltMessageInfo) {
		*rsltMessageInfo = NULL;
	}
	if(rsltContentLength) {
		*rsltContentLength = (unsigned int)-1;
	}
	char *data = packetS->data_()+ packetS->sipDataOffset;
	unsigned int datalen = packetS->sipDataLen;
	int setMessage = 0;
	char endCharData = data[datalen - 1];
	data[datalen - 1] = 0;
	char *contentBegin = NULL;
	for(int pass_line_separator = 0; pass_line_separator < 2 && !contentBegin; pass_line_separator++) {
		char *endHeader = strstr(data, SIP_DBLLINE_SEPARATOR(pass_line_separator == 1));
		if(endHeader) {
			contentBegin = endHeader + SIP_DBLLINE_SEPARATOR_SIZE(pass_line_separator == 1);
		}
	}
	if(!contentBegin) {
		data[datalen - 1] = endCharData;
		return(-1);
	}
	int contentLength = 0;
	unsigned long l;
	char *contLengthPos = NULL;
	for(int pass = 0; pass < 2 && !contLengthPos; ++pass) {
		contLengthPos = gettag_sip(packetS,
					   pass ? 
					    LF_LINE_SEPARATOR "l:" : 
					    LF_LINE_SEPARATOR "Content-Length:",
					   &l);
	}
	if(contLengthPos) {
		char buf[32];
		unsigned len = MIN(l, sizeof(buf) - 1);
		memcpy(buf, contLengthPos, len);
		buf[len] = '\0';
		contentLength = atoi(buf);
		if(rsltContentLength) {
			*rsltContentLength = contentLength;
		}
	}
	if(contentLength > 0 && (unsigned)contentLength < packetS->sipDataLen) {
		char *contentEnd = strcasestr(contentBegin, "\n\nContent-Length:");
		if(!contentEnd) {
			contentEnd = strstr(contentBegin, CR_LF_LINE_SEPARATOR);
		}
		if(!contentEnd) {
			contentEnd = data + datalen;
		}
		if(!strictCheckLength || (contentEnd - contentBegin) == contentLength) {
			if((contentEnd - contentBegin) > contentLength) {
				contentEnd = contentBegin + contentLength;
			}
			data[datalen - 1] = endCharData;
			parse_packet__message_content(contentBegin, contentEnd - contentBegin,
						      rsltMessage, rsltMessageInfo, rsltDestNumber, rsltSrcNumber,
						      rsltDcs, rsltVoicemail,
						      maskMessage);
			setMessage = (rsltMessage && *rsltMessage) || (rsltMessageInfo && *rsltMessageInfo) ? 2 : 1;
		} else {
			data[datalen - 1] = endCharData;
		}
	} else {
		setMessage = contentLength == 0;
		data[datalen - 1] = endCharData;
	}
	return(setMessage);
}

inline Call *process_packet__merge(packet_s_process *packetS, char *callidstr, int *merged, bool preprocess) {
	Call *call = calltable->find_by_mergecall_id(callidstr, 0, preprocess ? packetS->getTime_s() : 0);
	if(!call) {
		// this call-id is not yet tracked either in calls list or callidmerge list 
		// check if there is SIP callidmerge_header which contains parent call-id call
		char *s2 = NULL;
		long unsigned int l2 = 0;
		unsigned char buf[1024];
		s2 = gettag_sip(packetS, opt_callidmerge_header, &l2);
		if(s2 && l2 && l2 < 1024) { // header exists
			if(opt_callidmerge_secret[0] != '\0') {
				// header is encoded - decode it 
				char enc_buf[1024];
				memcpy(enc_buf, s2, l2);
				enc_buf[l2] = '\0';
				int enclen = base64decode(buf, enc_buf, l2);
				static int keysize = strlen(opt_callidmerge_secret);
				for(int i = 0; i < enclen; i++) {
					buf[i] = buf[i] ^ opt_callidmerge_secret[i % keysize];
				}
				// s2 is now decrypted call-id
				s2 = (char*)buf;
				l2 = enclen;
			}
			call = calltable->find_by_call_id(s2, l2, NULL, preprocess ? packetS->getTime_s() : 0);
			if(!call) {
				// there is no call with the call-id in merge header - this call will be created as new
			} else {
				*merged = 1;
				calltable->lock_calls_mergeMAP();
				call->merge.has_second_merged_leg = true;
				calltable->calls_mergeMAP[callidstr] = call;
				calltable->unlock_calls_mergeMAP();
				call->mergecalls_lock();
				call->merge.calls[callidstr] = Call::sMergeLegInfo();
				call->mergecalls_unlock();
			}
		}
	} else {
		*merged = 1;
	}
	return(call);
}

struct sGsmMessage {
	enum eGsmMessageType {
		gsm_mt_na,
		gsm_mt_data_ms_to_net,
		gsm_mt_data_net_to_ms,
		gsm_mt_ack_ms_to_net,
		gsm_mt_ack_net_to_ms
	};
	sGsmMessage() {
		type = gsm_mt_na;
		originatorAddressLength = -1;
		destinationAddressLength = -1;
		userDataLength = -1;
	}
	unsigned int getLength() {
		switch(type) {
		case gsm_mt_data_ms_to_net:
		case gsm_mt_data_net_to_ms:
			return(2 + 
			       (originatorAddressLength >= 0 ? 1 + originatorAddressLength : 0) + 
			       (destinationAddressLength >= 0 ? 1 + destinationAddressLength : 0) +
			       (userDataLength >= 0 ? 1 + userDataLength : 0));
		case gsm_mt_ack_ms_to_net:
			return(2);
		case gsm_mt_ack_net_to_ms:
			return(2 + 
			       1 +
			       (userDataLength >= 0 ? 1 + userDataLength : 0));
		case gsm_mt_na:
			break;
		}
		return(0);
	}
	unsigned int getOffsetToUserData() {
		switch(type) {
		case gsm_mt_data_ms_to_net:
		case gsm_mt_data_net_to_ms:
			return(2 + 
			       1 + originatorAddressLength +
			       1 + destinationAddressLength +
			       1);
		case gsm_mt_ack_ms_to_net:
			return(0);
		case gsm_mt_ack_net_to_ms:
			return(4);
		case gsm_mt_na:
			break;
		}
		return(0);
	}
	bool load(char *message, unsigned int messageLength) {
		if(!messageLength) {
			return(false);
		}
		if(isDataMStoNET(message)) {
			type = gsm_mt_data_ms_to_net;
		} else if(isDataNETtoMS(message)) {
			type = gsm_mt_data_net_to_ms;
		} else if(isAckMStoNET(message)) {
			type = sGsmMessage::gsm_mt_ack_ms_to_net;
		} else if(isAckNETtoMS(message)) {
			type = sGsmMessage::gsm_mt_ack_net_to_ms;
		} else {
			return(false);
		}
		switch(type) {
		case gsm_mt_data_ms_to_net:
		case gsm_mt_data_net_to_ms:
			for(int pass = 0; pass < 3; pass++) {
				if(messageLength > getLength()) {
					int value = (unsigned char)message[getLength()];
					switch(pass) {
					case 0: originatorAddressLength = value; break;
					case 1: destinationAddressLength = value; break;
					case 2: userDataLength = value; break;
					}
				} else {
					return(false);
				}
			}
			break;
		case gsm_mt_ack_ms_to_net:
			break;
		case gsm_mt_ack_net_to_ms:
			if(messageLength > getLength()) {
				userDataLength = (unsigned char)message[getLength()];
			} else {
				return(false);
			}
			break;
		case gsm_mt_na:
			break;
		}
		return(messageLength == getLength());
	}
	bool isDataMStoNET(char *message) {
		return(message[0] == 0);
	}
	bool isDataNETtoMS(char *message) {
		return(message[0] == 1);
	}
	bool isAckMStoNET(char *message) {
		return(message[0] == 2);
	}
	bool isAckNETtoMS(char *message) {
		return(message[0] == 3);
	}
	eGsmMessageType type;
	int originatorAddressLength;
	int destinationAddressLength;
	int userDataLength;
};

struct sGsmMessageData {
	enum eGsmMessageDataType {
		gsm_mt_data_type_na,
		gsm_mt_data_type_deliver,
		gsm_mt_data_type_submit
	};
	struct sConcatenatedInfo {
		int parts;
		int part;
		bool ok;
	};
	sGsmMessageData() {
		type = gsm_mt_data_type_na;
		addressLength = -1;
		dcs = -1;
		userDataLength = -1;
		userDataHeaderLength = -1;
	}
	unsigned int getLength() {
		return((type == gsm_mt_data_type_deliver ? 1 : 2) + 
		       (addressLength >= 0 ? 2 + getAddressLength() + 1 : 0) + 
		       (dcs >= 0 ? (type == gsm_mt_data_type_deliver ? 8 : 1) : 0) + 
		       (userDataLength >= 0 ? 1 + getUserDataEncodeLength() : 0));
	}
	unsigned int getOffsetToAddress() {
		return((type == gsm_mt_data_type_deliver ? 1 : 2) + 
		       2);
	}
	unsigned int getOffsetToUserData() {
		return((type == gsm_mt_data_type_deliver ? 1 : 2) + 
		       2 + getAddressLength() + 1 + 
		       (type == gsm_mt_data_type_deliver ? 8 : 1) + 
		       1);
	}
	unsigned int getAddressLength() {
		return(addressLength / 2 + addressLength % 2);
	}
	unsigned int getUserDataEncodeLength() {
		if(dcs == 0 || (dcs & 0xC0) == 0xC0) {
			return(conv7bit::encode_length(userDataLength));
		}
		return(-1);
	}
	bool load(char *data, unsigned int dataLength) {
		if(!dataLength) {
			return(false);
		}
		if(isDeliver(data)) {
			type = gsm_mt_data_type_deliver;
		} else if(isSubmit(data)) {
			type = gsm_mt_data_type_submit;
		} else {
			return(false);
		}
		for(int pass = 0; pass < 3; pass++) {
			if(dataLength > getLength()) {
				unsigned int pos = getLength();
				int value = (unsigned char)data[pos];
				switch(pass) {
				case 0: addressLength = value; break;
				case 1: dcs = value; break;
				case 2: if(pos + 3 < dataLength &&
					   (unsigned char)data[pos + 2] == 0) {
						int _userDataHeaderLength = (unsigned char)data[pos + 1];
						if(_userDataHeaderLength < value) {
							userDataHeaderLength = _userDataHeaderLength;
						}
					}
					userDataLength = value;
					if(getUserDataEncodeLength() == (unsigned int)-1) {
						return(false);
					}
					break;
				}
			} else {
				return(false);
			}
		}
		return(dataLength == getLength());
	}
	string getAddress(char *data) {
		string address;
		char *addressData = data + getOffsetToAddress();
		if((addressData[-1] & 0x50) == 0x50) {
			unsigned int addressDecodeLength;
			unsigned char *addressDecode = conv7bit::decode((unsigned char*)addressData, getAddressLength(), addressDecodeLength);
			if(addressDecode) {
				address = string((char*)addressDecode, addressDecodeLength);
				delete [] addressDecode;
			}
		} else {
			for(int i = 0; i < addressLength; i++) {
				int addressNumber = (i % 2 ? (addressData[i / 2] >> 4) : addressData[i / 2]) & 0xF;
				address += '0' + addressNumber;
			}
		}
		return(address);
	}
	string getUserDataMessage(char *data) {
		if(userDataLength > 0) {
			if(dcs == 0 || (dcs & 0xC0) == 0xC0) {
				return(getUserData_7bit(data));
			}
		}
		return("");
	}
	sConcatenatedInfo getConcatenatedInfo(char *data) {
		sConcatenatedInfo concInfo;
		memset(&concInfo, 0, sizeof(concInfo));
		if(userDataHeaderLength == 5 && getUserDataEncodeLength() >= 6) {
			unsigned char *userDataSrc = (unsigned char*)data + getOffsetToUserData();
			if(userDataSrc[1] == 0 && userDataSrc[2] == 3 &&
			   userDataSrc[5] <= userDataSrc[4]) {
				concInfo.parts = userDataSrc[4];
				concInfo.part = userDataSrc[5];
				concInfo.ok = true;
			}
		}
		return(concInfo);
	}
	void maskUserData(char *data) {
		if(userDataLength > 0) {
			if(dcs == 0 || (dcs & 0xC0) == 0xC0) {
				return(maskUserData_7bit(data));
			}
		}
	}
	string getUserData_7bit(char *data) {
		unsigned char *userDataSrc = (unsigned char*)data + getOffsetToUserData();
		unsigned int userDataDecodeLength;
		unsigned char *userDataDecode = conv7bit::decode(userDataSrc, conv7bit::encode_length(userDataLength), userDataDecodeLength);
		if(userDataDecode) {
			string userDataDecodeString = string((char*)userDataDecode, userDataDecodeLength);
			delete [] userDataDecode;
			return(userDataHeaderLength >= 0 && (size_t)(1 + userDataHeaderLength + 1) <= userDataDecodeString.length() ?
				userDataDecodeString.substr(1 + userDataHeaderLength + 1) : 
				userDataDecodeString);
		} else {
			return("");
		}
	}
	void maskUserData_7bit(char *data) {
		unsigned char *userDataSrc = (unsigned char*)data + getOffsetToUserData();
		string maskData;
		for(int i = 0; i < userDataLength; i++) {
			maskData += 'x';
		}
		unsigned int userDataEncodeLength;
		unsigned char *userDataEncode = conv7bit::encode((unsigned char*)maskData.c_str(), maskData.length(), userDataEncodeLength);
		if(userDataEncode) {
			if(userDataHeaderLength >= 0 && userDataHeaderLength < (int)(userDataEncodeLength - 1)) {
				memcpy(userDataSrc + 1 + userDataHeaderLength, userDataEncode + 1 + userDataHeaderLength, userDataEncodeLength - 1 - userDataHeaderLength);
			} else {
				memcpy(userDataSrc, userDataEncode, userDataEncodeLength);
			}
			delete [] userDataEncode;
		}
	}
	bool isDeliver(char *data) {
		return((data[0] & 0x3) == 0);
	}
	bool isSubmit(char *data) {
		return((data[0] & 0x3) == 1);
	}
	eGsmMessageDataType type;
	int addressLength;
	int dcs;
	int userDataLength;
	int userDataHeaderLength;
};

struct sGsmMessageAck {
	sGsmMessageAck() {
		year = -1;
		month = -1;
		day = -1;
		hour = -1;
		minute = -1;
		second = -1;
		timezone = -1;
	}
	bool load(char *data, unsigned int dataLength) {
		if(dataLength != 9) {
			return(false);
		}
		for(int pass = 0; pass < 7; pass++) {
			int value = getValue(data[2 + pass]);
			switch(pass) {
			case 0: year = value; break;
			case 1: month = value; break;
			case 2: day = value; break;
			case 3: hour = value; break;
			case 4: minute = value; break;
			case 5: second = value; break;
			case 6: timezone = value; break;
			}
		}
		return(checkValues());
	}
	bool checkValues() {
		return(year >=0 && year < 99 &&
		       month >= 1 && month <= 12 &&
		       day >= 1 && day <= 31 &&
		       hour >= 0 && hour <= 23 &&
		       minute >= 0 && minute <= 59 &&
		       second >= 0 && second <= 59 &&
		       timezone >= 0);
	}
	unsigned char getValue(unsigned char value) {
		return((value & 0xF) * 10 + ((value & 0xF0) >> 4));
	}
	int year;
	int month;
	int day;
	int hour;
	int minute;
	int second;
	int timezone;
};

void parse_packet__message_content(char *message, unsigned int messageLength,
				   char **rsltMessage, char **rsltMessageInfo, string *rsltDestNumber, string *rsltSrcNumber,
				   unsigned int *rsltDcs, Call::eVoicemail *rsltVoicemail,
				   bool maskMessage) {
	if(rsltMessage) {
		*rsltMessage = NULL;
	}
	if(rsltMessageInfo) {
		*rsltMessageInfo = NULL;
	}
	if(rsltDcs) {
		*rsltDcs = 0;
	}
	if(rsltVoicemail) {
		*rsltVoicemail = Call::voicemail_na;
	}
	if(messageLength) {
		sGsmMessage gsmMessage;
		if(gsmMessage.load(message, messageLength)) {
			char *userData = message + gsmMessage.getOffsetToUserData();
			switch(gsmMessage.type) {
			case sGsmMessage::gsm_mt_data_net_to_ms:
			case sGsmMessage::gsm_mt_data_ms_to_net:{
				sGsmMessageData gsmMessageData;
				if(gsmMessage.userDataLength > 0 && gsmMessageData.load(userData, gsmMessage.userDataLength)) {
					if(gsmMessageData.addressLength > 0) {
						if(rsltDestNumber && gsmMessageData.type == sGsmMessageData::gsm_mt_data_type_submit) {
							*rsltDestNumber = gsmMessageData.getAddress(userData);
						} else if(rsltSrcNumber && gsmMessageData.type == sGsmMessageData::gsm_mt_data_type_deliver) {
							*rsltSrcNumber = gsmMessageData.getAddress(userData);
						}
					}
					if(rsltMessage) {
						string rslt_message = gsmMessageData.getUserDataMessage(userData);
						if(rslt_message.length()) {
							*rsltMessage = new FILE_LINE(26007) char[rslt_message.length() + 1];
							memcpy(*rsltMessage, rslt_message.c_str(), rslt_message.length());
							(*rsltMessage)[rslt_message.length()] = '\0';
						}
						if(rsltMessageInfo) {
							string rslt_message_info;
							if(gsmMessageData.userDataHeaderLength >= 0) {
								sGsmMessageData::sConcatenatedInfo concInfo = gsmMessageData.getConcatenatedInfo(userData);
								if(concInfo.ok) {
									rslt_message_info += "concatenated message: " + 
											     intToString(concInfo.part) + "/" + intToString(concInfo.parts);
								}
							}
							if(gsmMessageData.dcs & 0xC0) {
								if(rslt_message_info.length()) {
									rslt_message_info += "|";
								}
								rslt_message_info += string("dcs: voicemail ") + (gsmMessageData.dcs & 0x8 ? "active" : "inactive");
							}
							if(rslt_message_info.length()) {
								*rsltMessageInfo = new FILE_LINE(26008) char[rslt_message_info.length() + 1];
								strcpy(*rsltMessageInfo, rslt_message_info.c_str());
							}
							if(rsltDcs) {
								*rsltDcs = gsmMessageData.dcs;
							}
							if(rsltVoicemail) {
								*rsltVoicemail = gsmMessageData.dcs & 0xC0 ?
										  (gsmMessageData.dcs & 0x8 ? Call::voicemail_active : Call::voicemail_inactive) :
										  Call::voicemail_na;
							}
						}
					}
					if(maskMessage) {
						gsmMessageData.maskUserData(userData);
					}
				}
				}
				break;
			case sGsmMessage::gsm_mt_ack_net_to_ms: {
				sGsmMessageAck sGsmMessageAck;
				if(gsmMessage.userDataLength > 0 && sGsmMessageAck.load(userData, gsmMessage.userDataLength)) {
					if(rsltMessageInfo) {
						char rslt_message_info_buff[100];
						snprintf(rslt_message_info_buff, 100, 
							 "ACK 20%02i-%02i-%02i %02i:%02i:%02i (timezone code %i)",
							 sGsmMessageAck.year,
							 sGsmMessageAck.month,
							 sGsmMessageAck.day,
							 sGsmMessageAck.hour,
							 sGsmMessageAck.minute,
							 sGsmMessageAck.second,
							 sGsmMessageAck.timezone);
						*rsltMessageInfo = new FILE_LINE(26009) char[strlen(rslt_message_info_buff) + 1];
						strcpy(*rsltMessageInfo, rslt_message_info_buff);
					}
				}
				}
				break;
			case sGsmMessage::gsm_mt_ack_ms_to_net: {
				if(rsltMessageInfo) {
					char rslt_message_info_buff[100];
					snprintf(rslt_message_info_buff, 100, 
						 "ACK");
					*rsltMessageInfo = new FILE_LINE(26010) char[strlen(rslt_message_info_buff) + 1];
					strcpy(*rsltMessageInfo, rslt_message_info_buff);
				}
				}
				break;
			case sGsmMessage::gsm_mt_na:
				break;
			}
		} else {
			if(rsltMessage) {
				*rsltMessage = new FILE_LINE(26011) char[messageLength + 1];
				memcpy(*rsltMessage, message, messageLength);
				(*rsltMessage)[messageLength] = '\0';
			}
			if(maskMessage) {
				memset(message, 'x', messageLength);
			}
		}
	}
}

bool checkEqNumbers(Call::sInviteSD_Addr *item1, Call::sInviteSD_Addr *item2) {
	bool eqCallerMinLength;
	bool eqCalledMinLength;
	bool eqCalledInviteMinLength;
	size_t eqCallerLength = strCaseEqLengthR(item1->caller.c_str(), item2->caller.c_str(), &eqCallerMinLength);
	size_t eqCalledLength = strCaseEqLengthR(item1->called.c_str(), item2->called.c_str(), &eqCalledMinLength);
	size_t eqCalledInviteLength = strCaseEqLengthR(item1->called_invite.c_str(), item2->called_invite.c_str(), &eqCalledInviteMinLength);
	return((eqCallerMinLength || eqCallerLength >= 3) &&
	       (eqCalledMinLength || eqCalledLength >= 3) &&
	       (eqCalledInviteMinLength || eqCalledInviteLength >= 3) &&
	       (eqCallerLength != eqCalledLength ||
		strcasecmp(item1->caller.c_str() + item1->caller.length() - eqCallerLength, item1->called.c_str() + item1->called.length() - eqCalledLength)));
}


#ifdef HAS_NIDS
void
libnids_tcp_callback(struct tcp_stream *a_tcp, void **this_time_not_needed) {
	char buf[1024] = "";
//	return;
//	strcpy (buf, adres (a_tcp->addr)); // we put conn params into buf
	if (a_tcp->nids_state == NIDS_JUST_EST) {
		// connection described by a_tcp is established
		// here we decide, if we wish to follow this stream
		// sample condition: if (a_tcp->addr.dest!=23) return;
		// in this simple app we follow each stream, so..
		a_tcp->client.collect++; // we want data received by a client
		a_tcp->server.collect++; // and by a server, too
		a_tcp->server.collect_urg++; // we want urgent data received by a
		 // server
#ifdef WE_WANT_URGENT_DATA_RECEIVED_BY_A_CLIENT
		a_tcp->client.collect_urg++; // if we don't increase this value,
				 // we won't be notified of urgent data
				 // arrival
#endif
		fprintf (stderr, "%s established\n", buf);
		return;
		}
	if (a_tcp->nids_state == NIDS_CLOSE) {
		// connection has been closed normally
		fprintf (stderr, "%s closing\n", buf);
		return;
	}
	if (a_tcp->nids_state == NIDS_RESET) {
		// connection has been closed by RST
		fprintf (stderr, "%s reset\n", buf);
		return;
	}
	if (a_tcp->nids_state == NIDS_DATA){
		//printf("[%d] [%d]\n", a_tcp->client.count_new, a_tcp->server.count_new);
		// new data has arrived; gotta determine in what direction
		// and if it's urgent or not

		struct half_stream *hlf;

		if (a_tcp->server.count_new_urg) {
			// new byte of urgent data has arrived
			strcat(buf,"(urgent->)");
			buf[strlen(buf)+1]=0;
			buf[strlen(buf)]=a_tcp->server.urgdata;
			write(1,buf,strlen(buf));
			return;
		}
		// We don't have to check if urgent data to client has arrived,
		// because we haven't increased a_tcp->client.collect_urg variable.
		// So, we have some normal data to take care of.
		if (a_tcp->client.count_new) {
			//printf("CLIENT !!! \n");
			// new data for the client
			hlf = &a_tcp->client; // from now on, we will deal with hlf var,
					// which will point to client side of conn
			strcat (buf, "(<-)"); // symbolic direction of data
		} else {
			//printf("SERVER !!! \n");
			hlf = &a_tcp->server; // analogical
			strcat (buf, "(->)");
		}
		fprintf(stderr,"%s",buf); // we print the connection parameters
						// (saddr, daddr, sport, dport) accompanied
						// by data flow direction (-> or <-)

		 write(2,hlf->data,hlf->count_new); // we print the newly arrived data

	}
	return;
}
#endif

/* obsolete
#ifdef HAS_NIDS
void
libnids_udp_callback(struct tuple4 *addr, u_char *data, int len, struct ip *pkt) {
	int was_rtp;
	int voippacket;
	process_packet(false, addr->saddr, addr->source, addr->daddr, addr->dest, 
		       (char*)data, len, data - nids_last_pcap_data, 
		       handle, nids_last_pcap_header, nids_last_pcap_data, NULL,
		       0, &was_rtp, NULL, &voippacket, 0);
	return;
}

void readdump_libnids(pcap_t *handle) {
	struct pcap_pkthdr *header;	// The header that pcap gives us
	const u_char *packet = NULL;		// The actual packet 
	static struct nids_chksum_ctl ctl;
	int res;

	nids_params.pcap_desc = handle;
	if (!nids_init ()) {
	    fprintf (stderr, "%s\n", nids_errbuf);
	    exit (1);
	}

	// turn off TCP checksums
	ctl.netaddr = inet_addr("0.0.0.0");
	ctl.mask = inet_addr("0.0.0.0");
	ctl.action = NIDS_DONT_CHKSUM;
	nids_register_chksum_ctl(&ctl, 1);

	// register tcp and udp handlers
//	nids_register_tcp((void*)libnids_tcp_callback);
	nids_register_udp((void*)libnids_udp_callback);

	// read packets from libpcap in a loop
	while (!is_terminating()) {
		res = pcap_next_ex(handle, &header, &packet);

		if(!packet and res != -2) {
			if(verbosity > 2) {
				syslog(LOG_NOTICE,"NULL PACKET, pcap response is %d",res);
			}
			continue;
		}

		if(res == -1) {
			// error returned, sometimes it returs error 
			if(verbosity > 2) {
				syslog(LOG_NOTICE,"Error reading packets\n");
			}
			continue;
		} else if(res == -2) {
			//packets are being read from a ``savefile'', and there are no more packets to read from the savefile.
			if(opt_scanpcapdir[0] == '\0') {
				if(opt_fork) printf("End of pcap file, exiting\n");
			}
			break;
		} else if(res == 0) {
			//continue on timeout when reading live packets
			continue;
		}
		nids_pcap_handler(NULL, header, (u_char*)packet);
	}
}
#endif
*/

bool open_global_pcap_handle(const char *pcap, string *error) {
	char errbuf[PCAP_ERRBUF_SIZE];
	if(pcap == string("/dev/stdin")) {
		global_pcap_handle = pcap_open_offline("-", errbuf);
	} else {
		global_pcap_handle = pcap_open_offline_zip(pcap, errbuf);
	}
	if(global_pcap_handle == NULL) {
		if(error) {
			*error = errbuf;
		}
		return(false);
	}
	global_pcap_handle_index = register_pcap_handle(global_pcap_handle);
	global_pcap_dlink = pcap_datalink(global_pcap_handle);
	if(error) {
		*error = "";
	}
	return(true);
}

bool process_pcap(const char *pcap_source, const char *pcap_destination, int process_pcap_type, string *error) {
	if(!(process_pcap_type & _pp_prepare_rtcp_data) &&
	   !(process_pcap_type & _pp_srtp_decode) &&
	   (!pcap_destination || !*pcap_destination)) {
		string _error = "missing destination filename";
		if(error) {
			*error = _error;
		}
		fprintf(stderr, "Parameters are not complete: %s\n", _error.c_str());
		return(false);
	}
	if(error) {
		*error = "";
	}
	string pcap_error;
	if(!open_global_pcap_handle(pcap_source, &pcap_error)) {
		if(error) {
			*error = pcap_error;
		}
		fprintf(stderr, "Couldn't open source pcap file '%s': %s\n", pcap_source, pcap_error.c_str());
		return(false);
	}
	PcapDumper *destination = NULL;
	if(!(process_pcap_type & _pp_prepare_rtcp_data) &&
	   !(process_pcap_type & _pp_srtp_decode)) {
		destination = new PcapDumper;
		if(!destination->open(tsf_na, pcap_destination, global_pcap_handle, global_pcap_dlink, &pcap_error)) {
			if(error) {
				*error = pcap_error;
			}
			fprintf(stderr, "Couldn't open destination pcap file '%s': %s\n", pcap_source, pcap_error.c_str());
			delete destination;
			return(false);
		}
	}
	readdump_libpcap(global_pcap_handle, global_pcap_handle_index, global_pcap_dlink, destination, process_pcap_type);
	if(destination) {
		destination->close();
		delete destination;
	}
	return(true);
}

void readdump_libpcap(pcap_t *handle, u_int16_t handle_index, int handle_dlt, PcapDumper *destination, int process_pcap_type) {
 
	RTPsecure *rtp_secure = NULL;
 
	if(verbosity > 2) {
		syslog(LOG_NOTICE, "DLT: %i", handle_dlt);
	}

	if((process_pcap_type & _pp_process_calls) || (process_pcap_type & _pp_prepare_rtcp_data)) {
		init_hash();
	}
	
	if(process_pcap_type & _pp_prepare_rtcp_data) {
		extern string opt_rtcp_params;
		extern void parseRtcpParams(string &rtcp_params_string);
		parseRtcpParams(opt_rtcp_params);
	}
	
	if(process_pcap_type & _pp_srtp_decode) {
		extern char opt_srtp_crypto[];
		extern char opt_srtp_sdes[];
		extern char opt_srtp_mode[];
		rtp_secure = new FILE_LINE(0) RTPsecure(!strcasecmp(opt_srtp_mode, "native") ? RTPsecure::mode_native : RTPsecure::mode_libsrtp, 
							NULL, NULL, 0);
		rtp_secure->addCryptoConfig(0, opt_srtp_crypto, opt_srtp_sdes, 0);
	}

	pcap_dumper_t *tmppcap = NULL;
	if(opt_pcapdump) {
		char pname[2048];
		snprintf(pname, sizeof(pname), "%s/dump-%u.pcap", getPcapdumpDir(), (unsigned int)time(NULL));
		tmppcap = pcap_dump_open(handle, pname);
	}

	if(!(process_pcap_type & _pp_read_file) && (process_pcap_type & _pp_process_calls)) {
		manager_parse_command_enable();
		if(!sverb.pcap_stat_period) {
			sverb.pcap_stat_period = verbosityE > 0 ? 1 : 10;
		}
	}
	
	pcapProcessData ppd;
	#if USE_PACKET_NUMBER
	u_int64_t packet_counter = 0;
	#endif
	unsigned long lastStatTimeMS = 0;
	sHeaderPacket *header_packet = NULL;
	int ppf_params = ((process_pcap_type & _pp_process_calls) || 
			  (process_pcap_type & _pp_prepare_rtcp_data) ||
			  (process_pcap_type & _pp_srtp_decode)) ? ppf_all :
			 (process_pcap_type & _pp_dedup) ? (ppf_dedup | ppf_calcMD5) :
			 (process_pcap_type & _pp_anonymize_ip) ? ppf_na :
			 ppf_na;
	
	extern string extract_payload;
	extern string extract_rtp_payload;
	#if not EXPERIMENTAL_LITE_RTP_MOD
	bool _extract_payload = extract_payload.length();
	bool _extract_rtp_payload = extract_rtp_payload.length();
	#endif
	map<string, FILE*> payload_dump;
			 
	while(!is_terminating()) {
		pcap_pkthdr *pcap_next_ex_header;
		const u_char *pcap_next_ex_packet;
		int res = pcap_next_ex(handle, &pcap_next_ex_header, &pcap_next_ex_packet);
		if(res == -2) {
			//packets are being read from a ``savefile'', and there are no more packets to read from the savefile.
			if(opt_fork) printf("End of pcap file, exiting\n");
			break;
		} else if(!pcap_next_ex_packet || res <= 0) {
			if(!pcap_next_ex_packet) {
				if(verbosity > 2) {
					syslog(LOG_NOTICE, "NULL PACKET, pcap response is %d",res);
				}
			} else if(res == -1) {
				// error returned, sometimes it returs error 
				if(verbosity > 2) {
					syslog(LOG_NOTICE, "Error reading packets\n");
				}
			} else if(res == 0) {
				//continue on timeout when reading live packets
			}
			continue;
		}
		 
		if(header_packet && header_packet->packet_alloc_size != 0xFFFF) {
			DESTROY_HP(&header_packet);
		}
		if(header_packet) {
			header_packet->clearPcapProcessData();
		} else {
			header_packet = CREATE_HP(MAX(0xFFFF, get_pcap_snaplen()));
		}
		
		if(sverb.dump_packets_via_wireshark) {
			extern void ws_dissect_packet(pcap_pkthdr* header, const u_char* packet, int dlt, string *rslt);
			string dissect_rslt;
			ws_dissect_packet(pcap_next_ex_header, pcap_next_ex_packet, handle_dlt, &dissect_rslt);
			if(!dissect_rslt.empty()) {
				cout << dissect_rslt << endl;
			}
		}
		
		if(pcap_next_ex_header->caplen > get_pcap_snaplen()) {
			pcap_next_ex_header->caplen = get_pcap_snaplen();
		}
		if(pcap_next_ex_header->caplen > pcap_next_ex_header->len) {
			pcap_next_ex_header->caplen = pcap_next_ex_header->len;
		}
		
		memcpy_heapsafe(HPH(header_packet), header_packet,
				pcap_next_ex_header, NULL,
				sizeof(pcap_pkthdr));
		memcpy_heapsafe(HPP(header_packet), header_packet,
				pcap_next_ex_packet, NULL,
				pcap_next_ex_header->caplen);
		
		#if USE_PACKET_NUMBER
		++packet_counter;
		#endif
		
		if(!(process_pcap_type & _pp_read_file) && (process_pcap_type & _pp_process_calls)) {
			unsigned long timeMS = getTimeMS(HPH(header_packet));
			if(lastStatTimeMS) {
				if(timeMS > lastStatTimeMS &&
				   timeMS - lastStatTimeMS > (unsigned)(sverb.pcap_stat_period * 1000)) {
					if(rtp_threads) {
						extern int num_threads_max;
						for(int i = 0; i < num_threads_max; i++) {
							if(rtp_threads[i].threadId) {
								rtp_threads[i].push_batch();
							}
						}
					}
					void _process_packet__cleanup_calls(packet_s *packetS, u_int32_t time_s, const char *file, int line);
					_process_packet__cleanup_calls(NULL, 0, __FILE__, __LINE__);
					ostringstream outStr;
					outStr << fixed;
					outStr << "calls[" << calltable->getCountCalls() << ",r:" << calltable->registers_listMAP.size() << "]"
					       << "[" << calls_counter << ",r:" << registers_counter << "]";
					syslog(LOG_NOTICE, "%s", outStr.str().c_str());
					lastStatTimeMS = timeMS;
				}
			} else {
				lastStatTimeMS = timeMS;
			}
		}

		ppd.null();
		if(!pcapProcess(&header_packet, -1,
				NULL, 0,
				ppf_params,
				&ppd, handle_dlt, tmppcap, ifname)) {
			continue;
		}
		
		if(process_pcap_type & _pp_dedup) {
			destination->dump(HPH(header_packet), HPP(header_packet), handle_dlt);
			continue;
		} else if(process_pcap_type & _pp_anonymize_ip) {
			pcap_pkthdr *header_new = NULL;
			u_char *packet_new = NULL;
			extern cConfigItem_net_map::t_net_map opt_anonymize_ip_map;
			extern cConfigItem_domain_map::t_domain_map opt_anonymize_domain_map;
			convertAnonymousInPacket(header_packet, &ppd, &header_new, &packet_new, &opt_anonymize_ip_map, &opt_anonymize_domain_map);
			if(header_new && packet_new) {
				destination->dump(header_new, packet_new, handle_dlt);
				delete header_new;
				delete [] packet_new;
			} else {
				destination->dump(HPH(header_packet), HPP(header_packet), handle_dlt);
			}
			continue;
		} else if(process_pcap_type & _pp_srtp_decode) {
			if(ppd.header_ip && ppd.header_ip->get_protocol() == IPPROTO_UDP &&
			   IS_RTP((u_char*)ppd.data, ppd.datalen) &&
			   (unsigned)ppd.datalen > sizeof(RTPFixedHeader)) {
				unsigned data_len = ppd.datalen;
				unsigned payload_len = ppd.datalen - sizeof(RTPFixedHeader);
				u_char *data = new FILE_LINE(0) u_char[data_len];
				u_char *payload = data + sizeof(RTPFixedHeader);
				memcpy(data, ppd.data, data_len);
				cout << "---" << endl;
				hexdump(data, data_len);
				hexdump(payload, payload_len);
				bool rslt_decrypt = rtp_secure->decrypt_rtp(data, &data_len,
									    payload, &payload_len,
									    getTimeUS(HPH(header_packet)),
									    ppd.header_ip->get_saddr(), ppd.header_ip->get_daddr(), 
									    ppd.header_udp->get_source(), ppd.header_udp->get_dest(),
									    NULL);
				cout << "rslt_decrypt: " << (rslt_decrypt ? "✅" : "❌") << endl;
				if(rslt_decrypt) {
					hexdump(data, data_len);
					hexdump(payload, payload_len);
				}
				delete [] data;
			}
			continue;
		}
		
		if(opt_mirrorall || (opt_mirrorip && (sipportmatrix[ppd.header_udp->get_source()] || sipportmatrix[ppd.header_udp->get_dest()]))) {
			mirrorip->send((char *)ppd.header_ip, (int)(HPH(header_packet)->caplen - ((u_char*)ppd.header_ip - HPP(header_packet))));
		}
		if(!opt_mirroronly) {
			pcap_pkthdr *header = new FILE_LINE(26017) pcap_pkthdr;
			*header = *HPH(header_packet);
			u_char *packet = new FILE_LINE(26018) u_char[header->caplen];
			memcpy(packet, HPP(header_packet), header->caplen);
			unsigned dataoffset = (u_char*)ppd.data - HPP(header_packet);
			if(opt_enable_ssl && 
			   ppd.header_ip && ppd.header_ip->get_protocol() == IPPROTO_TCP &&
			   isSslIpPort(ppd.header_ip->get_saddr(), ppd.header_udp->get_source(), ppd.header_ip->get_daddr(), ppd.header_udp->get_dest())) {
				tcpReassemblySsl->push_tcp(header, (iphdr2*)(packet + ppd.header_ip_offset), packet, true,
							   NULL, 0, false,
							   0, handle_dlt, opt_id_sensor, 0, ppd.pid);
			} else {
				bool ssl_client_random = false;
				extern bool ssl_client_random_enable;
				extern char *ssl_client_random_portmatrix;
				extern bool ssl_client_random_portmatrix_set;
				extern bool ssl_client_random_tcp_set;
				extern vector<vmIP> ssl_client_random_ip;
				extern vector<vmIPmask> ssl_client_random_net;
				if(ppd.header_ip && ppd.header_ip->get_protocol() == IPPROTO_UDP &&
				   ssl_client_random_enable &&
				   ((ssl_client_random_portmatrix_set && ssl_client_random_portmatrix[ppd.header_udp->get_dest()]) ||
				    (!ssl_client_random_portmatrix_set && !ssl_client_random_tcp_set)) &&
				   ((!ssl_client_random_ip.size() && !ssl_client_random_net.size()) ||
				    check_ip_in(ppd.header_ip->get_daddr(), &ssl_client_random_ip, &ssl_client_random_net, true)) &&
				   ppd.datalen && ppd.data[0] == '{' && ppd.data[ppd.datalen - 1] == '}') {
					if(ssl_parse_client_random((u_char*)ppd.data, ppd.datalen)) {
						ssl_client_random = true;
					}
				} 
				if(!ssl_client_random) {
					preProcessPacket[PreProcessPacket::ppt_detach]->push_packet(
						#if USE_PACKET_NUMBER
						packet_counter,
						#endif
						ppd.header_ip ? ppd.header_ip->get_saddr() : 0, 
						ppd.header_ip ? ppd.header_udp->get_source() : vmPort(), 
						ppd.header_ip ? ppd.header_ip->get_daddr() : 0, 
						ppd.header_ip ? ppd.header_udp->get_dest() : vmPort(), 
						ppd.datalen, dataoffset, 
						handle_index, header, packet, _t_packet_alloc_header_std,
						ppd.flags, (iphdr2*)(packet + ppd.header_ip_encaps_offset), (iphdr2*)(packet + ppd.header_ip_offset),
						NULL, 0, handle_dlt, opt_id_sensor, 0, ppd.pid);
				} else {
					delete header;
					delete [] packet;
				}
			}
		}
		
		#if not EXPERIMENTAL_LITE_RTP_MOD
		if((_extract_payload || _extract_rtp_payload) && 
		   ppd.data && ppd.datalen) {
			if(_extract_payload) {
				if(!payload_dump[extract_payload] && payload_dump[extract_payload] != (FILE*)-1) {
					payload_dump[extract_payload] = fopen(extract_payload.c_str(), "w");
					if(!payload_dump[extract_payload]) {
						payload_dump[extract_payload] = (FILE*)-1;
					}
				}
				if(payload_dump[extract_payload] && payload_dump[extract_payload] != (FILE*)-1) {
					fwrite(ppd.data, 1, ppd.datalen, payload_dump[extract_payload]);
				}
			}
			if(_extract_rtp_payload && IS_RTP(ppd.data, ppd.datalen)) {
				RTP rtp(0, 0);
				rtp.fill_data((u_char*)ppd.data, ppd.datalen);
				int payload_len = rtp.get_payload_len();
				if(payload_len > 0) {
					RTPFixedHeader *rtp_header = (RTPFixedHeader*)ppd.data;
					if(!(rtp_header->marker &&
					     rtp_header->payload >= FIRST_RTCP_CONFLICT_PAYLOAD_TYPE && rtp_header->payload <= LAST_RTCP_CONFLICT_PAYLOAD_TYPE)) {
						ostringstream str_rtp_stream_filename_suffix;
						str_rtp_stream_filename_suffix
							<< ppd.header_ip->get_saddr().getString() << ":"
							<< ppd.header_udp->get_source().getString() << "_"
							<< ppd.header_ip->get_daddr().getString() << ":"
							<< ppd.header_udp->get_dest().getString() << "_"
							<< (int)rtp_header->payload << "_"
							<< hex << ntohl(rtp_header->sources[0]) << dec;
						string rtp_stream_filename = extract_rtp_payload + "_" + str_rtp_stream_filename_suffix.str();
						if(!payload_dump[rtp_stream_filename] && payload_dump[rtp_stream_filename] != (FILE*)-1) {
							payload_dump[rtp_stream_filename] = fopen(rtp_stream_filename.c_str(), "w");
							if(!payload_dump[rtp_stream_filename]) {
								payload_dump[rtp_stream_filename] = (FILE*)-1;
							}
						}
						if(payload_dump[rtp_stream_filename] && payload_dump[rtp_stream_filename] != (FILE*)-1) {
							fwrite(rtp.pkt.payload_data, 1, payload_len, payload_dump[rtp_stream_filename]);
						}
					}
				}
			}
		}
		#endif
	}
	
	if(header_packet) {
		DESTROY_HP(&header_packet);
	}
	
	if(!(process_pcap_type & _pp_read_file) && (process_pcap_type & _pp_process_calls)) {
		manager_parse_command_disable();
	}

	if(opt_pcapdump) {
		pcap_dump_close(tmppcap);
	}
	
	if(rtp_secure) {
		delete rtp_secure;
	}
	
	if(payload_dump.size()) {
		for(map<string, FILE*>::iterator iter = payload_dump.begin(); iter != payload_dump.end(); iter++) {
			if(iter->second != (FILE*)-1) {
				fclose(iter->second);
			}
		}
	}
}

int rtp_stream_analysis(const char *pcap, bool onlyRtp) {
	char errbuf[PCAP_ERRBUF_SIZE];
	pcap_t *handle;
	if(!(handle = pcap_open_offline_zip(pcap, errbuf))) {
		fprintf(stderr, "Couldn't open pcap file '%s': %s\n", pcap, errbuf);
		return(2);
	}
	extern sStreamAnalysisData *rtp_stream_analysis_data;
	rtp_stream_analysis_data = new sStreamAnalysisData;
	int dlink = pcap_datalink(handle);
	pcap_pkthdr *pcap_next_ex_header;
	const u_char *pcap_next_ex_packet;
	sHeaderPacket *header_packet = NULL;
	pcapProcessData ppd;
	packet_s_process_0 *packetS = NULL;
	Call *call = NULL;
	int res;
	while((res = pcap_next_ex(handle, &pcap_next_ex_header, &pcap_next_ex_packet)) > 0) {
		if(header_packet && header_packet->packet_alloc_size != 0xFFFF) {
			DESTROY_HP(&header_packet);
		}
		if(header_packet) {
			header_packet->clearPcapProcessData();
		} else {
			header_packet = CREATE_HP(0xFFFF);
		}
		memcpy_heapsafe(HPH(header_packet), header_packet,
				pcap_next_ex_header, NULL,
				sizeof(pcap_pkthdr));
		memcpy_heapsafe(HPP(header_packet), header_packet,
				pcap_next_ex_packet, NULL,
				pcap_next_ex_header->caplen);
		if(!pcapProcess(&header_packet, -1,
				NULL, 0,
				ppf_all,
				&ppd, dlink, NULL, NULL)) {
			continue;
		}
		pcap_pkthdr *header = new FILE_LINE(0) pcap_pkthdr;
		*header = *HPH(header_packet);
		u_char *packet = new FILE_LINE(26018) u_char[header->caplen];
		memcpy(packet, HPP(header_packet), header->caplen);
		unsigned dataoffset = (u_char*)ppd.data - HPP(header_packet);
		if(onlyRtp) {
			if(!packetS) {
				 packetS = new packet_s_process_0;
				 memset((void*)packetS, 0, sizeof(packet_s_process_0));
			}
			if(!call) {
				call = new FILE_LINE(0) Call(INVITE, (char*)"", 0, NULL, 0);
			}
			#if not EXPERIMENTAL_PACKETS_WITHOUT_IP
			packetS->_saddr = ppd.header_ip->get_saddr();
			packetS->_daddr = ppd.header_ip->get_daddr(); 
			#endif
			packetS->_source = ppd.header_udp->get_source();
			packetS->_dest = ppd.header_udp->get_dest();
			packetS->_datalen = ppd.datalen; 
			packetS->_datalen_set = 0; 
			packetS->_dataoffset = dataoffset;
			packetS->header_pt = header;
			packetS->packet = packet; 
			packetS->header_ip_offset = (u_char*)ppd.header_ip - packet; 
			#if not NOT_USE_SEPARATE_TIME_US
			packetS->time_us = ::getTimeUS(header);
			#endif
			packetS->dlt = dlink; 
			call->read_rtp(&call->branches.first, packetS, 1, true, false, s_sdp_flags_base(), false, (char*)"file");
			delete header;
			delete [] packet;
		} else {
			preProcessPacket[PreProcessPacket::ppt_detach]->push_packet(
				#if USE_PACKET_NUMBER
				0, //packet_counter,
				#endif
				ppd.header_ip ? ppd.header_ip->get_saddr() : 0, 
				ppd.header_ip ? ppd.header_udp->get_source() : vmPort(), 
				ppd.header_ip ? ppd.header_ip->get_daddr() : 0, 
				ppd.header_ip ? ppd.header_udp->get_dest() : vmPort(), 
				ppd.datalen, dataoffset, 
				0, header, packet, _t_packet_alloc_header_std,
				ppd.flags, (iphdr2*)(packet + ppd.header_ip_encaps_offset), (iphdr2*)(packet + ppd.header_ip_offset),
				NULL, 0, global_pcap_dlink, opt_id_sensor, 0, ppd.pid);
		}
	}
	if(packetS) {
		delete packetS;
	}
	if(call) {
		delete call;
	}
	if(header_packet) {
		DESTROY_HP(&header_packet);
	}
	pcap_close(handle);
	if(calltable) {
		calltable->cleanup_calls(true);
	}
	rtp_stream_analysis_data->exportCsvRows(true);
	delete rtp_stream_analysis_data;
	return(0);
}

void logPacketSipMethodCall(u_int64_t packet_number, int sip_method, int lastSIPresponseNum, timeval ts, 
			    vmIP saddr, vmPort source, vmIP daddr, vmPort dest,
			    CallBranch *c_branch, const char *descr) {
	static timeval firstPacketTime;
	if(!firstPacketTime.tv_sec) {
		firstPacketTime = ts;
	}
 
	if(!sip_method ||
	   (!is_read_from_file_simple() && descr && strstr(descr, "we are not interested"))) {
		return;
	}
	
	ostringstream outStr;

	outStr << "--- ";
	outStr << setw(5) << packet_number << " ";
	// ts
	outStr << "abstime: "
	       << setw(10)
	       << sqlDateTimeString(ts.tv_sec) << " "
	       << ts.tv_sec << "."
	       << setw(6)
	       << ts.tv_usec << "  ";
	outStr << "reltime: "
	       << setw(4) 
	       << TIME_US_TO_S(getTimeUS(ts) - getTimeUS(firstPacketTime)) << "."
	       << setw(6) << setfill('0')
	       << TIME_US_TO_DEC_US(getTimeUS(ts) - getTimeUS(firstPacketTime)) 
	       << setfill(' ')
	       << "  ";
	// ip / port
	outStr << "ip / port: "
	       << setw(15) << saddr.getString()
	       << " / "
	       << setw(5) << source
	       << " -> "
	       << setw(15) << daddr.getString()
	       << " / "
	       << setw(5) << dest;
	// sip metod
	outStr << endl << "    "
	       << "sip method: "
	       << setw(10);
	const char *sip_method_str = sip_request_int_to_name(sip_method, true);
	if(sip_method_str)
		outStr << sip_method_str;
	else
		outStr << sip_method;
	outStr << "  ";
	// calldate
	outStr << "calldate: "
	       << setw(19)
	       << (c_branch ? sqlDateTimeString(c_branch->call->calltime_s()) : "") << "  ";
	// duration
	outStr << "duration: "
	       << setw(5);
	if(c_branch)
		outStr << c_branch->call->duration_s() << "s";
	else
		outStr << "" << " ";
	outStr << "  ";
	// caller
	outStr << "caller: "
	       << setw(15)
	       << (c_branch ? c_branch->caller : "") << "  ";
	// called
	outStr << "called: "
	       << setw(15)
	       << (c_branch ? c_branch->call->get_called(c_branch) : "") << "  ";
	// lastSIPresponseNum
	outStr << "last response num: "
	       << setw(3)
	       << lastSIPresponseNum 
	       << "/"
	       << setw(3)
	       << (c_branch ? c_branch->lastSIPresponseNum : 0) << "  ";
	// fbasename
	outStr << endl << "    "
	       << "fbasename: "
	       << setw(40)
	       << (c_branch ? c_branch->call->fbasename : "") << "  ";
	// seenbye
	outStr << "seenbye: "
	       << (c_branch && c_branch->seenbye ? "seenbye  " : "         ") << "  ";
	// destroy_call_at
	outStr << "destroy call at: "
	       << setw(19)
	       << (c_branch && c_branch->call->timing.destroy_call_at ? sqlDateTimeString(c_branch->call->timing.destroy_call_at): "") << "  ";
	// descr
	if(descr) {
		outStr << endl << "    "
		       << "description: "
		       << descr;
	}
	
	if(is_read_from_file_simple()) {
		cout << outStr.str() << endl;
	} else {
		syslog(LOG_NOTICE, "%s", outStr.str().c_str());
	}
}


void _process_packet__cleanup_calls__new() {
	extern Calltable::sCleanupCallsData cc_data;
	switch(cc_data.state) {
	case Calltable::_cc_begin_finish:
		if(opt_safe_cleanup_calls != 2 || cc_data.packet_time_s || cc_data.closeAll) {
			cc_data.state = Calltable::_cc_load_all_calls;
			calltable->cleanup_calls__load_all_calls(&cc_data);
			__sync_synchronize();
			cc_data.state = Calltable::_cc_load_all_calls_finish;
		} else {
			cc_data.state = Calltable::_cc_goto_end;
		}
		break;
	case Calltable::_cc_process_calls_finish:
		__sync_synchronize();
		cc_data.state = Calltable::_cc_remove_calls_from_map;
		calltable->cleanup_calls__remove_calls_from_map(&cc_data);
		cc_data.state = Calltable::_cc_remove_calls_from_map_finish;
		break;
	default:
		break;
	}
}

void _process_packet__cleanup_registers__new() {
	extern Calltable::sCleanupRegistersData cr_data;
	switch(cr_data.state) {
	case Calltable::_cr_begin_finish:
		if(opt_safe_cleanup_calls != 2 || cr_data.packet_time_s || cr_data.closeAll) {
			cr_data.state = Calltable::_cr_load_all_registers;
			calltable->cleanup_registers__load_all_registers(&cr_data);
			__sync_synchronize();
			cr_data.state = Calltable::_cr_load_all_registers_finish;
		} else {
			cr_data.state = Calltable::_cr_goto_end;
		}
		break;
	case Calltable::_cr_process_registers_finish:
		__sync_synchronize();
		cr_data.state = Calltable::_cr_remove_registers_from_map;
		calltable->cleanup_registers__remove_registers_from_map(&cr_data);
		cr_data.state = Calltable::_cr_remove_registers_from_map_finish;
		break;
	default:
		break;
	}
}

void _process_packet__cleanup_calls(packet_s *packetS, u_int32_t time_s, const char *file, int line) {
	process_packet__cleanup_calls(packetS, time_s, file, line);
	u_int32_t actTimeS = getTimeS_rdtsc();
	if(actTimeS - process_packet__last_destroy_calls >= (unsigned)opt_destroy_calls_period) {
		calltable->destroyCallsIfPcapsClosed();
		process_packet__last_destroy_calls = actTimeS;
	}
}

void _process_packet__cleanup_registers(packet_s *packetS, u_int32_t time_s = 0) {
	process_packet__cleanup_registers(packetS, time_s);
	u_int32_t timeS = getTimeS_rdtsc();
	if(timeS - process_packet__last_destroy_registers >= 2) {
		calltable->destroyRegistersIfPcapsClosed();
		process_packet__last_destroy_registers = timeS;
	}
}

void _process_packet__cleanup_ss7(packet_s *packetS) {
	process_packet__cleanup_ss7(packetS);
}


TcpReassemblySip::TcpReassemblySip() {
	last_cleanup = 0;
	_sync = 0;
}

void TcpReassemblySip::processPacket(packet_s_process **packetS_ref, bool isSip, PreProcessPacket *processPacket) {
	packet_s_process *packetS = *packetS_ref;
	bool parallel_mode = (packetS->next_action == _ppna_set);
	packet_s_process *packetS_orig = parallel_mode ? packetS : NULL;
	lock();
	extern int opt_sip_tcp_reassembly_clean_period;
	if(packetS->getTime_s() - last_cleanup > opt_sip_tcp_reassembly_clean_period) {
		this->_clean(packetS->getTime_s());
		last_cleanup = packetS->getTime_s();
	}
	if(packetS->datalen_() < 2) {
		unlock();
		if(parallel_mode) {
			packetS->next_action = _ppna_destroy;
		} else {
			PACKET_S_PROCESS_DESTROY(&packetS);
		}
		return;
	}
 
	/*
	if(!((saddr.getString() == "31.47.138.44" &&
	      daddr.getString() == "81.88.86.11") ||
	     (daddr.getString() == "31.47.138.44" &&
	      saddr.getString() == "81.88.86.11"))) {
		 return;
	}
	*/
 
	bool usePacketS = false;
	tcphdr2 *header_tcp = (tcphdr2*)((char*)packetS->header_ip_() + packetS->header_ip_()->get_hdr_size());
	u_int32_t seq = htonl(header_tcp->seq);
	u_int32_t ack_seq = htonl(header_tcp->ack_seq);
	tcp_stream_id rev_id(packetS->daddr_(), packetS->dest_(), packetS->saddr_(), packetS->source_());
	map<tcp_stream_id, tcp_stream>::iterator rev_it = tcp_streams.find(rev_id);
	if(rev_it != tcp_streams.end()) {
		if(rev_it->second.packets) {
			if(isCompleteStream(&rev_it->second)) {
				if(sverb.reassembly_sip) {
					cout << " + call complete (reverse stream)" << endl;
				}
				complete(&rev_it->second, rev_id, processPacket, packetS_orig);
			} else {
				if(sverb.reassembly_sip) {
					cout << " + clean (reverse stream)" << endl;
				}
				cleanStream(&rev_it->second);
			}
		}
		if(rev_it->second.last_seq || rev_it->second.last_ack_seq) {
			if(sverb.reassembly_sip) {
				cout << " - reset last seq & ack (reverse stream)" << endl;
			}
			rev_it->second.last_seq = 0;
			rev_it->second.last_ack_seq = 0;
			rev_it->second.last_time_us = 0;
		}
	}
	tcp_stream_id id(packetS->saddr_(), packetS->source_(), packetS->daddr_(), packetS->dest_());
	map<tcp_stream_id, tcp_stream>::iterator it = tcp_streams.find(id);
	if(it != tcp_streams.end()) {
		if(it->second.packets && it->second.last_ack_seq &&
		   it->second.last_ack_seq != ack_seq) {
			if(isCompleteStream(&it->second)) {
				if(sverb.reassembly_sip) {
					cout << " + call complete (diff ack)" << endl;
				}
				complete(&it->second, id, processPacket, packetS_orig);
			} else {
				if(sverb.reassembly_sip) {
					cout << " + clean (diff ack)" << endl;
				}
				cleanStream(&it->second);
			}
		}
		if(it->second.packets && isSip) {
			bool existsSeqAck = false;
			for(tcp_stream_packet *packet = it->second.packets; packet; packet = packet->next) {
				if(packet->seq == seq &&
				   packet->ack_seq == ack_seq) {
					existsSeqAck = true;
				}
			}
			if(!existsSeqAck) {
				if(isCompleteStream(&it->second)) {
					if(sverb.reassembly_sip) {
						cout << " + call complete (next packet issip)" << endl;
					}
					complete(&it->second, id, processPacket, packetS_orig);
				} else {
					if(sverb.reassembly_sip) {
						cout << " + clean (next packet issip)" << endl;
					}
					cleanStream(&it->second);
				}
			}
		}
		if(it->second.packets || isSip) {
			if(addPacket(&it->second, &packetS, processPacket)) {
				usePacketS = true;
				if(isCompleteStream(&it->second)) {
					if(sverb.reassembly_sip) {
						cout << " + call complete (check complete after add 1)" << endl;
					}
					complete(&it->second, id, processPacket, packetS_orig);
				} else if(it->second.complete_data && it->second.complete_data->size() > 65535) {
					cleanStream(&it->second);
				}
			}
		}
	} else {
		if(isSip) {
			tcp_stream *stream = &tcp_streams[id];
			if(addPacket(stream, &packetS, processPacket)) {
				usePacketS = true;
				if(isCompleteStream(stream)) {
					if(sverb.reassembly_sip) {
						cout << " + call complete (check complete after add 2)" << endl;
					}
					complete(stream, id, processPacket, packetS_orig);
				}
			}
		}
	}
	unlock();
	if(parallel_mode) {
		packetS->next_action = _ppna_destroy;
	} else if(!usePacketS) {
		PACKET_S_PROCESS_DESTROY(&packetS);
	}
}

void TcpReassemblySip::clean(time_t ts) {
	lock();
	_clean(ts);
	unlock();
}

void TcpReassemblySip::_clean(time_t ts) {
	extern int opt_sip_tcp_reassembly_stream_timeout;
	map<tcp_stream_id, tcp_stream>::iterator it;
	for(it = tcp_streams.begin(); it != tcp_streams.end();) {
		if(!ts || ((u_int64_t)ts > TIME_US_TO_S(it->second.last_time_us) && (ts - TIME_US_TO_S(it->second.last_time_us)) > (unsigned)opt_sip_tcp_reassembly_stream_timeout)) {
			cleanStream(&it->second, true);
			tcp_streams.erase(it++);
		} else {
			++it;
		}
	}
}

bool TcpReassemblySip::addPacket(tcp_stream *stream, packet_s_process **packetS_ref, PreProcessPacket */*processPacket*/) {
	packet_s_process *packetS = *packetS_ref;
	if(!packetS->datalen_()) {
		return(false);
	}
	if(sverb.reassembly_sip) {
		cout << sqlDateTimeString(packetS->getTime_s()) << " "
		     << setw(6) << setfill('0') << packetS->getTime_us() << setfill(' ') << " / "
		     << string(packetS->data_(), MIN(string(packetS->data_(), packetS->datalen_()).find(CR_STR), MIN(packetS->datalen_(), 100))) << endl;
	}
	tcphdr2 *header_tcp = (tcphdr2*)((char*)packetS->header_ip_() + packetS->header_ip_()->get_hdr_size());
	u_int32_t seq = htonl(header_tcp->seq);
	u_int32_t ack_seq = htonl(header_tcp->ack_seq);
	if(stream->packets) {
		for(tcp_stream_packet *packet = stream->packets; packet; packet = packet->next) {
			if(packet->seq == seq &&
			   packet->ack_seq == ack_seq) {
				if(sverb.reassembly_sip) {
					cout << " - skip exists seq & ack" << endl;
				}
				return(false);
			}
		}
	} else {
		if((seq || header_tcp->check) && // check if not save by createSimpleTcpDataPacket
		   seq == stream->last_seq && 
		   ack_seq == stream->last_ack_seq &&
		   packetS->getTimeUS() != stream->last_time_us) {
			if(sverb.reassembly_sip) {
				cout << " - skip previous completed seq & ack (if different time)" << endl;
			}
			return(false);
		}
	}
	
	tcp_stream_packet *lastPacket = stream->packets ? getLastStreamPacket(stream) : NULL;
	
	packet_s_process *storePacketS = packetS;
	if(packetS->next_action == _ppna_set) {
		storePacketS = PACKET_S_PROCESS_SIP_CREATE();
		*storePacketS = *packetS;
		storePacketS->p_stack = NULL;
		storePacketS->next_action = _ppna_na;
		storePacketS->parseContents.clean();
		storePacketS->clone_sip_rtp_sync_from(packetS);
		packetS->complete_sip_rtp_sync();
		packetS->_packet_alloc_type = _t_packet_alloc_na;
		packetS->_blockstore_lock = false;
	}
	tcp_stream_packet *newPacket = new FILE_LINE(26019) tcp_stream_packet;
	newPacket->packetS = storePacketS;
	newPacket->next = NULL;
	newPacket->ts = storePacketS->getTime_s();

	newPacket->lastpsh = header_tcp->flags_bit.psh;
	newPacket->seq = seq;
	newPacket->ack_seq = ack_seq;
	newPacket->next_seq = newPacket->seq + (unsigned long int)storePacketS->header_pt->caplen - ((unsigned long int)header_tcp - (unsigned long int)storePacketS->packet + header_tcp->doff * 4);

	// append new created node at the end of list of TCP packets within this TCP connection
	if(lastPacket) {
		lastPacket->next = newPacket;
	}

	if(stream->packets) {
		if(stream->complete_data) {
			stream->complete_data->add(storePacketS->data_(), storePacketS->datalen_());
		} else {
			stream->complete_data =  new FILE_LINE(26020) SimpleBuffer(10000);
			stream->complete_data->add(stream->packets->packetS->data_(), stream->packets->packetS->datalen_());
			stream->complete_data->add(storePacketS->data_(), storePacketS->datalen_());
		}
	} else {
		stream->packets = newPacket;
	}
	stream->last_seq = seq;
	stream->last_ack_seq = ack_seq;
	stream->last_time_us = storePacketS->getTimeUS();
	
	return(true);
}

void TcpReassemblySip::complete(tcp_stream *stream, tcp_stream_id /*id*/, PreProcessPacket *processPacket, packet_s_process *packetS_orig) {
	if(!stream->packets) {
		return;
	}
	packet_s_process *completePacketS;
	if(stream->complete_data == NULL) {
		completePacketS = stream->packets->packetS;
		stream->packets->packetS = NULL;
	} else {
		completePacketS = stream->packets->packetS->clone(stream->complete_data->data(), stream->complete_data->size(), true);
	}
	completePacketS->next_action = _ppna_na;
	completePacketS->pflags.set_tcp(2);
	if(sverb.reassembly_sip || sverb.reassembly_sip_output) {
		if(sverb.reassembly_sip) {
			cout << " * COMPLETE ";
		}
		cout << sqlDateTimeString(completePacketS->getTime_s()) << " "
		     << setw(6) << setfill('0') << completePacketS->getTime_us() << setfill(' ') << " / "
		     << setw(15) << completePacketS->saddr_().getString() << " : "
		     << setw(5) << completePacketS->source_() << " / "
		     << setw(15) << completePacketS->daddr_().getString() << " : "
		     << setw(5) << completePacketS->dest_() << " / "
		     << setw(9) << stream->last_ack_seq << " / "
		     << string((char*)completePacketS->data_(), MIN(string((char*)completePacketS->data_(), completePacketS->datalen_()).find(CR_STR), MIN(completePacketS->datalen_(), 100))) << endl;
	}
	if(processPacket) {
		processPacket->process_parseSipDataExt(&completePacketS, packetS_orig);
	} else {
		preProcessPacket[PreProcessPacket::ppt_extend]->push_packet(completePacketS);
	}
	cleanStream(stream);
}

void TcpReassemblySip::cleanStream(tcp_stream* stream, bool /*callFromClean*/) {
	if(stream->packets) {
		tcp_stream_packet *packet = stream->packets;
		while(packet) {
			if(packet->packetS) {
				PACKET_S_PROCESS_DESTROY(&packet->packetS);
			}
			tcp_stream_packet *next = packet->next;
			delete packet;
			packet = next;
		}
		stream->packets = NULL;
	}
	if(stream->complete_data) {
		delete stream->complete_data;
		stream->complete_data = NULL;
	}
}


/* no need ?
ReassemblyWebsocket::websocket_stream::~websocket_stream() {
	clear();
}

void ReassemblyWebsocket::websocket_stream::add(packet_s_process *packet) {
	packets.push_back(packet);
}

u_char *ReassemblyWebsocket::websocket_stream::complete(unsigned *length) {
	if(packets.size()) {
		*length = this->length();
		if(*length) {
			unsigned pos = 0;
			u_char *compl_data = new FILE_LINE(0) u_char(*length);
			for(list<packet_s_process*>::iterator iter = packets.begin(); iter != packets.end(); iter++) {
				memcpy(compl_data + pos, (*iter)->data, (*iter)->datalen);
				pos += (*iter)->datalen;
			}
			return(compl_data);
		}
	} else {
		*length = 0;
	}
	return(NULL);
}

unsigned ReassemblyWebsocket::websocket_stream::length() {
	unsigned length = 0;
	for(list<packet_s_process*>::iterator iter = packets.begin(); iter != packets.end(); iter++) {
		length += (*iter)->datalen;
	}
	return(length);
}

void ReassemblyWebsocket::websocket_stream::clear() {
	while(packets.size()) {
		packet_s_process *packet = packets.front();
		PACKET_S_PROCESS_DESTROY(&packet);
		packets.pop_front();
	}
}

ReassemblyWebsocket::ReassemblyWebsocket() {
}

ReassemblyWebsocket::~ReassemblyWebsocket() {
	for(map<sStreamId, websocket_stream*>::iterator iter = streams.begin(); iter != streams.end(); iter++) {
		delete iter->second;
	}
}

int ReassemblyWebsocket::processPacket(packet_s_process **packetS_ref, bool createStream) {
	packet_s_process *packetS = *packetS_ref;
	websocket_stream *stream = NULL;
	sStreamId id(packetS->saddr_(), packetS->source_(), packetS->daddr_(), packetS->dest_());
	map<sStreamId, websocket_stream*>::iterator iter = streams.find(id);
	if(iter == streams.end()) {
		if(!createStream) {
			return(-1);
		}
		stream = new FILE_LINE(0) websocket_stream;
		streams[id] = stream;
	} else {
		stream = iter->second;
		if(createStream) {
			stream->clear();
		}
	}
	stream->add(packetS);
	unsigned compl_data_length;
	u_char *compl_data = stream->complete(&compl_data_length);
	if(compl_data) {
		if(check_websocket(compl_data, compl_data_length)) {
			return(1);
		}
		delete compl_data;
	}
	return(0);
}

bool ReassemblyWebsocket::existsStream(packet_s_process **packetS_ref) {
	if(!streams.size()) {
		return(false);
	}
	packet_s_process *packetS = *packetS_ref;
	sStreamId id(packetS->saddr_(), packetS->source_(), packetS->daddr_(), packetS->dest_());
	return(streams.find(id) != streams.end());
}
*/


ReassemblyBuffer::ReassemblyBuffer() {
	minTimeInStreams = 0;
}

ReassemblyBuffer::~ReassemblyBuffer() {
	for(map<sStreamId, sData>::iterator iter = streams.begin(); iter != streams.end(); iter++) {
		delete iter->second.ethHeader;
		delete iter->second.buffer;
	}
}

void ReassemblyBuffer::processPacket(u_char *ethHeader, unsigned ethHeaderLength,
				     vmIP saddr, vmPort sport, vmIP daddr, vmPort dport, 
				     ReassemblyBuffer::eType type, u_char *data, unsigned length, bool createStream,
				     timeval time, u_int32_t ack, u_int32_t seq,
				     u_int16_t handle_index, int dlt, int sensor_id, vmIP sensor_ip, sPacketInfoData pid,
				     list<sDataRslt> *dataRslt) {
	sStreamId id(saddr, sport, daddr, dport);
	map<sStreamId, sData>::iterator iter = streams.find(id);
	sData *b_data;
	bool b_data_update = false;
	if(iter == streams.end()) {
		if(!createStream) {
			return;
		}
		b_data = &streams[id];
		b_data->ethHeader = new FILE_LINE(0) SimpleBuffer;
		b_data->ethHeader->add(ethHeader, ethHeaderLength);
		b_data->buffer = new FILE_LINE(0) SimpleBuffer;
		b_data->type = (eType)(type & _type_mask);
		b_data_update = true;
	} else {
		b_data = &iter->second;
		if(createStream || 
		   (b_data->type == _sip && ack != b_data->ack)) {
			if(b_data->buffer->size() && b_data->time.tv_sec > time.tv_sec - 10) {
				dataRslt->push_back(complete(&id, b_data));
			}
			b_data->ethHeader->clear();
			b_data->ethHeader->add(ethHeader, ethHeaderLength);
			b_data->buffer->clear();
			if(type & _type_mask) {
				b_data->type = (eType)(type & _type_mask);
			}
			b_data_update = true;
		}
	}
	if(b_data_update) {
		b_data->time = time;
		b_data->ack = ack;
		b_data->seq = seq;
		b_data->handle_index = handle_index;
		b_data->dlt = dlt;
		b_data->sensor_id = sensor_id;
		b_data->sensor_ip = sensor_ip;
		b_data->pid = pid;
	}
	b_data->buffer->add(data, length);
	if(!createStream &&
	   ((b_data->type == _websocket && check_websocket(b_data->buffer->data(), b_data->buffer->size(), cWebSocketHeader::_chdst_ge_limit, true)) ||
	    (b_data->type == _sip && TcpReassemblySip::_checkSip(b_data->buffer->data(), b_data->buffer->size(), TcpReassemblySip::_chssm_na)))) {
		dataRslt->push_back(complete(&id, b_data));
		delete b_data->buffer;
		delete b_data->ethHeader;
		streams.erase(iter);
	} else {
		if(!minTimeInStreams ||
		   getTimeUS(time) < minTimeInStreams) {
			minTimeInStreams = getTimeUS(time);
		}
	}
}

bool ReassemblyBuffer::existsStream(vmIP saddr, vmPort sport, vmIP daddr, vmPort dport) {
	if(streams.size()) {
		sStreamId id(saddr, sport, daddr, dport);
		if(streams.find(id) != streams.end()) {
			return(true);
		}
	}
	return(false);
}

bool ReassemblyBuffer::existsStream(sStreamId *sid) {
	if(streams.size()) {
		if(streams.find(*sid) != streams.end()) {
			return(true);
		}
	}
	return(false);
}

void ReassemblyBuffer::cleanup(timeval time, list<sDataRslt> *dataRslt) {
	if(minTimeInStreams && minTimeInStreams < getTimeUS(time) - 500000ull) {
		minTimeInStreams = 0;
		for(map<sStreamId, sData>::iterator iter = streams.begin(); iter != streams.end(); ) {
			if(getTimeUS(iter->second.time) < getTimeUS(time) - 500000ull) {
				dataRslt->push_back(complete((sStreamId*)&iter->first, &iter->second));
				delete iter->second.ethHeader;
				delete iter->second.buffer;
				streams.erase(iter++);
			} else {
				if(!minTimeInStreams ||
				   getTimeUS(iter->second.time) < minTimeInStreams) {
					minTimeInStreams = getTimeUS(iter->second.time);
				}
				iter++;
			}
		}
	}
}

ReassemblyBuffer::sDataRslt ReassemblyBuffer::complete(sStreamId *streamId, sData *b_data) {
	sDataRslt dataRslt;
	*(sData_base*)&dataRslt = *(sData_base*)(b_data);
	dataRslt.ethHeaderLength = b_data->ethHeader->size();
	dataRslt.ethHeader = new FILE_LINE(0) u_char[dataRslt.ethHeaderLength];
	memcpy(dataRslt.ethHeader, b_data->ethHeader->data(), dataRslt.ethHeaderLength);
	dataRslt.ethHeaderAlloc = true;
	dataRslt.dataLength = b_data->buffer->size();
	dataRslt.data = new FILE_LINE(0) u_char[dataRslt.dataLength];
	memcpy(dataRslt.data, b_data->buffer->data(), dataRslt.dataLength);
	dataRslt.dataAlloc = true;
	dataRslt.saddr = streamId->s.ip;
	dataRslt.sport = streamId->s.port;
	dataRslt.daddr = streamId->c.ip;
	dataRslt.dport = streamId->c.port;
	return(dataRslt);
}


unsigned packet_s_process_calls_info::__size_of;
unsigned packet_s_process_0::__size_of;


void link_packets_queue::cleanup() {
	u_int64_t time_ms = getTimeMS_rdtsc();
	if(time_ms > last_cleanup_ms + cleanup_interval_ms) {
		lock();
		_cleanup(getTimeMS_rdtsc());
		unlock();
	}
}

void link_packets_queue::_cleanup(u_int64_t time_ms) {
	for(map<s_link_id, s_link*>::iterator iter_link = links.begin(); iter_link != links.end(); ) {
		s_link *link = iter_link->second;
		if(link->last_time_ms &&
		   time_ms >= link->last_time_ms + expiration_link_ms) {
			for(list<packet_s*>::iterator iter = link->queue.begin(); iter != link->queue.end(); iter++) {
				packet_s_process_0 *packetS = (packet_s_process_0*)*iter;
				packetS->blockstore_addflag(125 /*pb lock flag*/);
				PACKET_S_PROCESS_DESTROY(&packetS);
				__SYNC_DEC(packets_counter);
			}
			delete link;
			links.erase(iter_link++);
			#if DEBUG_DTLS_QUEUE
			cout << " * clean dtls" << endl;
			#endif
		} else {
			if((link->last_time_ms > link->first_time_ms &&
			    link->last_time_ms - link->first_time_ms > expiration_link_ms) ||
			   link->queue.size() > expiration_link_count) {
				bool destroy_packet = false;
				while(link->queue.size() > 0 &&
				      (time_ms >= ((packet_s_process_0*)link->queue.front())->getTimeUS() / 1000 + expiration_link_ms ||
				       link->queue.size() > expiration_link_count)) {
					packet_s_process_0 *packetS = (packet_s_process_0*)link->queue.front();
					packetS->blockstore_addflag(126 /*pb lock flag*/);
					PACKET_S_PROCESS_DESTROY(&packetS);
					link->queue.pop_front();
					__SYNC_DEC(packets_counter);
					destroy_packet = true;
				}
				if(destroy_packet) {
					if(link->queue.size() > 0) {
						link->first_time_ms = ((packet_s_process_0*)link->queue.front())->getTimeUS() / 1000;
					} else {
						link->first_time_ms = 0;
						link->last_time_ms = 0;
					}
				}
			}
			iter_link++;
		}
	}
	last_cleanup_ms = time_ms;
}

void link_packets_queue::destroyAll() {
	lock();
	for(map<s_link_id, s_link*>::iterator iter_link = links.begin(); iter_link != links.end(); iter_link++) {
		s_link *link = iter_link->second;
		for(list<packet_s*>::iterator iter = link->queue.begin(); iter != link->queue.end(); iter++) {
			packet_s_process_0 *packetS = (packet_s_process_0*)*iter;
			PreProcessPacket::destroy_packet(packetS);
			__SYNC_DEC(packets_counter);
		}
		delete link;
	}
	links.clear();
	last_cleanup_ms = 0;
	unlock();
}


packet_s_process *packet_s_process::clone(bool inherit_sip_sync) {
	packet_s_process *newPacketS = PACKET_S_PROCESS_SIP_CREATE();
	*newPacketS = *this;
	if(inherit_sip_sync) {
		newPacketS->clone_sip_rtp_sync_from(this);
	} else {
		newPacketS->sip_rtp_sync_seq = 0;
	}
	newPacketS->blockstore_clear();
	pcap_pkthdr *new_header = new FILE_LINE(0) pcap_pkthdr;
	*new_header = *newPacketS->header_pt;
	u_char *new_packet = new FILE_LINE(0) u_char[new_header->caplen];
	#if DEBUG_ALLOC_PACKETS
	debug_alloc_packet_alloc(new_packet, "PreProcessPacket::clonePacketS (2)");
	#endif
	memcpy(new_packet, newPacketS->packet, new_header->caplen);
	newPacketS->header_pt = new_header;
	newPacketS->packet = new_packet;
	newPacketS->_packet_alloc_type = _t_packet_alloc_header_std;
	newPacketS->rebase_parse_contents(this);
	return(newPacketS);
}

packet_s_process *packet_s_process::clone(u_char *newData, unsigned newDataLength, bool inherit_sip_sync) {
	packet_s_process *newPacketS = PACKET_S_PROCESS_SIP_CREATE();
	*newPacketS = *this;
	if(inherit_sip_sync) {
		newPacketS->clone_sip_rtp_sync_from(this);
	} else {
		newPacketS->sip_rtp_sync_seq = 0;
	}
	newPacketS->blockstore_clear();
	long newLen = newDataLength + newPacketS->dataoffset_();
	pcap_pkthdr *new_header = new FILE_LINE(0) pcap_pkthdr;
	*new_header = *newPacketS->header_pt;
	new_header->caplen = newLen;
	new_header->len = newLen;
	u_char *new_packet = new FILE_LINE(0) u_char[newLen];
	#if DEBUG_ALLOC_PACKETS
	debug_alloc_packet_alloc(new_packet, "PreProcessPacket::clonePacketS (1)");
	#endif
	memcpy(new_packet, newPacketS->packet, newPacketS->dataoffset_());
	memcpy(new_packet + newPacketS->dataoffset_(), newData, newDataLength);
	//u_char *newDataInNewPacket = new_packet + newPacketS->dataoffset_();
	iphdr2 *newHeaderIpInNewPacket = (iphdr2*)(new_packet + newPacketS->header_ip_offset);
	newHeaderIpInNewPacket->set_tot_len(newLen - newPacketS->header_ip_offset);
	//newPacketS->data = (char*)newDataInNewPacket;
	newPacketS->_datalen = newLen - newPacketS->_dataoffset;
	newPacketS->_datalen_set = 0;
	newPacketS->header_pt = new_header;
	newPacketS->packet = new_packet;
	//newPacketS->header_ip = newHeaderIpInNewPacket;
	newPacketS->_packet_alloc_type = _t_packet_alloc_header_std;
	newPacketS->parseContents.clean();
	return(newPacketS);
}


inline void *_PreProcessPacket_outThreadFunction(void *arg) {
	return(((PreProcessPacket*)arg)->outThreadFunction());
}

inline void *_PreProcessPacket_nextThreadFunction(void *arg) {
	PreProcessPacket::arg_next_thread *_arg = (PreProcessPacket::arg_next_thread*)arg;
	void *rsltThread = _arg->preProcessPacket->nextThreadFunction(_arg->next_thread_id);
	delete _arg;
	return(rsltThread);
}

PreProcessPacket::PreProcessPacket(eTypePreProcessThread typePreProcessThread, unsigned idPreProcessThread) {
	extern bool opt_ipfix;
	extern bool opt_hep;
	extern bool opt_ribbonsbc_listen;
	extern bool opt_ipfix_via_pb;
	extern bool opt_hep_via_pb;
	extern bool opt_ribbonsbc_via_pb;
	extern string opt_siprec_bind_ip;
	extern bool opt_siprec_via_pb;
	this->typePreProcessThread = typePreProcessThread;
	this->needLockPush = false;
	switch(typePreProcessThread) {
	case ppt_detach_x:
		if(opt_t2_boost_direct_rtp &&
		   ((opt_ipfix && !opt_ipfix_via_pb) ||
		    (opt_hep && !opt_hep_via_pb) ||
		    (opt_ribbonsbc_listen && !opt_ribbonsbc_via_pb) ||
		    (!opt_siprec_bind_ip.empty() && !opt_siprec_via_pb))) {
			this->needLockPush = true;
		}
		break;
	case ppt_detach:
		if(!opt_t2_boost_direct_rtp &&
		   (opt_enable_ssl ||
		    (opt_ipfix && !opt_ipfix_via_pb) ||
		    (opt_hep && !opt_hep_via_pb) ||
		    (opt_ribbonsbc_listen && !opt_ribbonsbc_via_pb) ||
		    (!opt_siprec_bind_ip.empty() && !opt_siprec_via_pb))) {
			this->needLockPush = true;
		}
		break;
	case ppt_sip:
		if(opt_t2_boost_direct_rtp &&
		   opt_enable_ssl) {
			this->needLockPush = true;
		}
		break;
	case ppt_extend:
		if(opt_enable_diameter) {
			this->needLockPush = true;
		}
		break;
	case ppt_pp_find_call:
		if(opt_pipeline_v2 && opt_enable_diameter) {
			this->needLockPush = true;
		}
		break;
	default:
		break;
	}
	this->idPreProcessThread = idPreProcessThread;
	this->qring_batch_item_length = opt_preprocess_packets_qring_item_length ?
					 opt_preprocess_packets_qring_item_length :
					 min(opt_preprocess_packets_qring_length / 10, 1000u);
	this->qring_length = opt_preprocess_packets_qring_item_length ?
			      opt_preprocess_packets_qring_length :
			      opt_preprocess_packets_qring_length / this->qring_batch_item_length;
	this->readit = 0;
	this->writeit = 0;
	this->qring_detach_x = NULL;
	this->qring_detach = NULL;
	this->qring = NULL;
	this->qring_detach_x_active_push_item = NULL;
	this->qring_detach_active_push_item = NULL;
	this->qring_active_push_item = NULL;
	if(typePreProcessThread == ppt_detach_x) {
		this->qring_detach_x = new FILE_LINE(0) batch_pcap_queue_packet_data*[this->qring_length];
		for(unsigned int i = 0; i < this->qring_length; i++) {
			this->qring_detach_x[i] = new FILE_LINE(0) batch_pcap_queue_packet_data(this->qring_batch_item_length);
			this->qring_detach_x[i]->used = 0;
		}
	} else if(typePreProcessThread == ppt_detach) {
		this->qring_detach = new FILE_LINE(26022) batch_packet_s*[this->qring_length];
		for(unsigned int i = 0; i < this->qring_length; i++) {
			this->qring_detach[i] = new FILE_LINE(26023) batch_packet_s(this->qring_batch_item_length);
			this->qring_detach[i]->used = 0;
		}
	} else {
		this->qring = new FILE_LINE(26024) batch_packet_s_process*[this->qring_length];
		for(unsigned int i = 0; i < this->qring_length; i++) {
			this->qring[i] = new FILE_LINE(26025) batch_packet_s_process(this->qring_batch_item_length);
			this->qring[i]->used = 0;
		}
	}
	this->items_flag = new FILE_LINE(0) volatile int8_t[max(this->qring_batch_item_length, opt_batch_length_sip_high_traffic)];
	this->items_thread_index = new FILE_LINE(0) volatile int8_t[max(this->qring_batch_item_length, opt_batch_length_sip_high_traffic)];
	this->tm_caplen_buf = NULL;
	this->tm_caplen_buf_size = 0;
	this->qring_push_index = 0;
	this->qring_push_index_count = 0;
	memset(this->threadPstatData, 0, sizeof(this->threadPstatData));
	this->outThreadId = 0;
	this->thread_data = NULL;
	this->_sync_push = 0;
	this->_sync_count = 0;
	this->_sync_nothread = 0;
	this->term_preProcess = false;
	this->stackSipBasic = NULL;
	this->stackRtpBasic = NULL;
	this->stackOtherBasic = NULL;
	#if ENABLE_MOODY_CAMEL
	this->stackSipMoodyCamel = NULL;
	this->stackRtpMoodyCamel = NULL;
	this->stackOtherMoodyCamel = NULL;
	#endif
	if(typePreProcessThread == ppt_detach) {
		if(opt_preprocess_packet_stack == 1) {
			this->stackSipBasic = 
				new FILE_LINE(0) cHeapItemsPointerStack(opt_preprocess_packets_qring_item_length ?
									 opt_preprocess_packets_qring_item_length * opt_preprocess_packets_qring_length :
									 opt_preprocess_packets_qring_length, 
									opt_t2_boost_direct_rtp ? 5 : 1,
									200,
									&cHeapItemsPointerStack::destroy_item_typed<packet_s_process>);
			this->stackRtpBasic =
				new FILE_LINE(0) cHeapItemsPointerStack((opt_preprocess_packets_qring_item_length ?
									  opt_preprocess_packets_qring_item_length * opt_preprocess_packets_qring_length :
									  opt_preprocess_packets_qring_length) * 10, 
									opt_t2_boost_direct_rtp ? 5 : 1,
									200);
			this->stackOtherBasic =
				new FILE_LINE(0) cHeapItemsPointerStack(opt_preprocess_packets_qring_item_length ?
									 opt_preprocess_packets_qring_item_length * opt_preprocess_packets_qring_length :
									 opt_preprocess_packets_qring_length, 
									opt_t2_boost_direct_rtp ? 5 : 1,
									200,
									&cHeapItemsPointerStack::destroy_item_typed<packet_s_stack>);
		#if ENABLE_MOODY_CAMEL
		} else if(opt_preprocess_packet_stack == 2) {
			this->stackSipMoodyCamel = 
				new FILE_LINE(0) BoundedMoodycamel<void*>(opt_preprocess_packets_qring_item_length ?
									   opt_preprocess_packets_qring_item_length * opt_preprocess_packets_qring_length :
									   opt_preprocess_packets_qring_length);
			this->stackRtpMoodyCamel = 
				new FILE_LINE(0) BoundedMoodycamel<void*>((opt_preprocess_packets_qring_item_length ?
									    opt_preprocess_packets_qring_item_length * opt_preprocess_packets_qring_length :
									    opt_preprocess_packets_qring_length) * 10);
			this->stackOtherMoodyCamel =
				new FILE_LINE(0) BoundedMoodycamel<void*>(opt_preprocess_packets_qring_item_length ?
									   opt_preprocess_packets_qring_item_length * opt_preprocess_packets_qring_length :
									   opt_preprocess_packets_qring_length);
		#endif
		}
	}
	this->outThreadState = 0;
	allocCounter[0] = allocCounter[1] = 0;
	allocStackCounter[0] = allocStackCounter[1] = 0;
	memset(allocCountersPerThread, 0, sizeof(allocCountersPerThread));
	getCpuUsagePerc_counter = 0;
	getCpuUsagePerc_counter_at_start_out_thread = 0;
	for(int i = 0; i < MAX_PRE_PROCESS_PACKET_NEXT_THREADS; i++) {
		this->next_threads[i].null();
	}
	int max_next_threads = get_opt_pre_process_packets_next_thread_max();
	max_next_threads = max_next_threads > 0 ? min(max_next_threads, MAX_PRE_PROCESS_PACKET_NEXT_THREADS) : MAX_PRE_PROCESS_PACKET_NEXT_THREADS;
	this->next_threads_count = opt_t2_boost &&
				   (typePreProcessThread == ppt_detach_x ||
				    typePreProcessThread == ppt_detach ||
				    typePreProcessThread == ppt_sip ||
				    typePreProcessThread == ppt_pp_find_call ||
				    typePreProcessThread == ppt_pp_process_call ||
				    typePreProcessThread == ppt_pp_register) ?
				    min(max(get_opt_pre_process_packets_next_thread(), 0), max_next_threads) :
				    0;
	this->next_threads_count_mod = 0;
	this->active_threads_for_batch = 0;
	extern int opt_preprocess_packets_next_thread_sem_sync;
	if(opt_preprocess_packets_next_thread_sem_sync == 2) {
		sem_init(&this->sem_items_ready, 0, 0);
	}
	for(int i = 0; i < this->next_threads_count; i++) {
		this->next_threads[i].sem_init();
		arg_next_thread *arg = new FILE_LINE(0) arg_next_thread;
		arg->preProcessPacket = this;
		arg->next_thread_id = i + 1;
		vm_pthread_create(("pre process next - " + getNameTypeThread()).c_str(),
				  &this->next_threads[i].thread_handle, NULL, _PreProcessPacket_nextThreadFunction, arg, __FILE__, __LINE__);
	}
	#if EXPERIMENTAL_CHECK_TID_IN_PUSH
	push_thread = 0;
	last_race_log[0] = 0;
	last_race_log[1] = 0;
	#endif
	extern int opt_t2_boost_rtp_delay_queue_ms;
	extern int opt_t2_boost_rtp_max_queue_length_ms;
	extern int opt_t2_boost_direct_rtp_delay_queue_ms;
	extern int opt_t2_boost_direct_rtp_max_queue_length_ms;
	rtp_delay_queue__delay_ms = opt_t2_boost ?
				     (opt_t2_boost_direct_rtp ?
				       opt_t2_boost_direct_rtp_delay_queue_ms :
				       opt_t2_boost_rtp_delay_queue_ms) :
				     0;
	rtp_delay_queue__max_length_ms = opt_t2_boost ?
					  (opt_t2_boost_direct_rtp ?
					    opt_t2_boost_direct_rtp_max_queue_length_ms :
					    opt_t2_boost_rtp_max_queue_length_ms) :
					  0;
	rtp_delay_queue__use = rtp_delay_queue__delay_ms > 0 && rtp_delay_queue__max_length_ms > 0;
	rtp_delay_queue_push_item = NULL;
	rtp_delay_queue_push_item_limit_us = 0;
	rtp_delay_queue_pop_item = NULL;
	rtp_delay_queue_last_time = 0;
}

PreProcessPacket::~PreProcessPacket() {
	terminate();
	if(this->qring_push_index && this->qring_push_index_count) {
		if(this->qring_detach_x && this->qring_detach_x_active_push_item && !this->qring_detach_x_active_push_item->used) {
			this->qring_detach_x_active_push_item->count = this->qring_push_index_count;
		} else if(this->qring_detach && this->qring_detach_active_push_item && !this->qring_detach_active_push_item->used) {
			this->qring_detach_active_push_item->count = this->qring_push_index_count;
		} else if(this->qring && this->qring_active_push_item && !this->qring_active_push_item->used) {
			this->qring_active_push_item->count = this->qring_push_index_count;
		}
		this->qring_push_index = 0;
		this->qring_push_index_count = 0;
	}
	if(this->qring_detach_x) {
		for(unsigned int i = 0; i < this->qring_length; i++) {
			delete this->qring_detach_x[i];
		}
		delete [] this->qring_detach_x;
	}
	if(this->qring_detach) {
		for(unsigned int i = 0; i < this->qring_length; i++) {
			delete this->qring_detach[i];
		}
		delete [] this->qring_detach;
	}
	if(this->qring) {
		for(unsigned int i = 0; i < this->qring_length; i++) {
			delete this->qring[i];
		}
		delete [] this->qring;
	}
	extern int opt_preprocess_packets_next_thread_sem_sync;
	if(opt_preprocess_packets_next_thread_sem_sync == 2) {
		sem_destroy(&this->sem_items_ready);
	}
	delete [] this->items_flag;
	delete [] this->items_thread_index;
	delete [] this->tm_caplen_buf;
	if(this->stackSipBasic) {
		this->stackSipBasic->destroyAll<packet_s_process>();
		delete this->stackSipBasic;
	}
	if(this->stackRtpBasic) {
		this->stackRtpBasic->destroyAll_u_char();
		delete this->stackRtpBasic;
	}
	if(this->stackOtherBasic) {
		this->stackOtherBasic->destroyAll<packet_s_stack>();
		delete this->stackOtherBasic;
	}
	#if ENABLE_MOODY_CAMEL
	if(this->stackSipMoodyCamel) {
		packet_s_process *p;
		while(this->stackSipMoodyCamel->pop((void**)&p)) {
			delete p;
		}
		delete this->stackSipMoodyCamel;
	}
	if(this->stackRtpMoodyCamel) {
		u_char *p;
		while(this->stackRtpMoodyCamel->pop((void**)&p)) {
			delete [] p;
		}
		delete this->stackRtpMoodyCamel;
	}
	if(this->stackOtherMoodyCamel) {
		packet_s_stack *p;
		while(this->stackOtherMoodyCamel->pop((void**)&p)) {
			delete p;
		}
		delete this->stackOtherMoodyCamel;
	}
	#endif
	if(rtp_delay_queue_push_item) {
		delete rtp_delay_queue_push_item;
		rtp_delay_queue_push_item = NULL;
	}
	if(rtp_delay_queue_pop_item) {
		delete rtp_delay_queue_pop_item;
		rtp_delay_queue_pop_item = NULL;
	}
	while(rtp_delay_queue.size()) {
		delete rtp_delay_queue.front();
		rtp_delay_queue.pop();
	}
}

void PreProcessPacket::runOutThread() {
	this->lock_nothread();
	if(!ATOMIC_LOAD(this->outThreadState)) {
		VM_ATOMIC_STORE_RELEASE(this->outThreadState, 2);
		getCpuUsagePerc_counter_at_start_out_thread = getCpuUsagePerc_counter;
		vm_pthread_create_autodestroy(("t2 sip preprocess " + getNameTypeThread()).c_str(),
					      &this->out_thread_handle, NULL, _PreProcessPacket_outThreadFunction, this, __FILE__, __LINE__);
	}
	this->unlock_nothread();
}

void PreProcessPacket::endOutThread(bool force) {
	if(isActiveOutThread() &&
	   (force || getCpuUsagePerc_counter > getCpuUsagePerc_counter_at_start_out_thread + 10)) {
		VM_ATOMIC_STORE_RELEASE(outThreadState, 1);
		this->wake_filled.notify_all();
	}
}

void *PreProcessPacket::nextThreadFunction(int next_thread_index_plus) {
	unsigned int tid = get_unix_tid();
	this->next_threads[next_thread_index_plus - 1].thread_id = tid;
	syslog(LOG_NOTICE, "start PreProcessPacket next thread %s/%i", this->getNameTypeThread().c_str(), this->next_threads[next_thread_index_plus - 1].thread_id);
	unsigned int usleepCounter = 0;
	s_next_thread *next_thread = &this->next_threads[next_thread_index_plus - 1];
	s_next_thread_data *next_thread_data = &next_thread->next_data;
	while(!next_thread->terminate) {
	 
		#if EXPERIMENTAL_T2_OUTTHREAD_SIP_MOD == 1
	 
		if(this->typePreProcessThread == ppt_sip) {
			s_next_thread_data *next_thread_data = &this->next_thread_data[next_thread_index_plus - 1];
			if(next_thread_data->batch && next_thread_data->processing) {
				batch_packet_s_process *batch = (batch_packet_s_process*)next_thread_data->batch;
				while(true) {
					int batch_index = -1;
					__SYNC_LOCK(this->_sync_count);
					if(this->items_processed < batch->count) {
						batch_index = this->items_processed;
						__SYNC_INC(this->items_processed);
					}
					__SYNC_UNLOCK(this->_sync_count);
					if(batch_index >= 0) {
						this->process_SIP(batch->batch[batch_index], true);
						this->items_flag[batch_index] = 1;
					} else {
						break;
					}
				}
				next_thread_data->batch = NULL;
				next_thread_data->processing = 0;
			} else {
				USLEEP(20);
			}
			continue;
		}
		
		#elif EXPERIMENTAL_T2_OUTTHREAD_SIP_MOD == 2
				
		if(this->typePreProcessThread == ppt_sip) {
			s_next_thread_data *next_thread_data = &this->next_thread_data[next_thread_index_plus - 1];
			if(next_thread_data->batch && next_thread_data->processing) {
				packet_s_process **batch = (packet_s_process**)next_thread_data->batch;
				unsigned batch_index_start = next_thread_data->start;
				unsigned batch_index_end = next_thread_data->end;
				unsigned batch_index_skip = next_thread_data->skip;
				for(unsigned batch_index = batch_index_start; 
				    batch_index < batch_index_end; 
				    batch_index += batch_index_skip) {
					this->process_SIP(batch[batch_index], true);
					this->items_flag[batch_index] = 1;
				}
				next_thread_data->batch = NULL;
				next_thread_data->processing = 0;
			} else {
				USLEEP(20);
			}
			continue;
		}
		
		#endif
	 
		if(opt_preprocess_packets_next_thread_sem_sync) {
			vm_sem_wait(&next_thread->sem_sync);
		} else {
			while(!next_thread_data->data_ready && !next_thread->terminate) {
				extern unsigned int opt_sip_batch_usleep;
				if(opt_sip_batch_usleep) {
					USLEEP(opt_sip_batch_usleep);
				} else {
					__ASM_PAUSE;
				}
			}
			next_thread_data->data_ready = 0;
		}
		if(next_thread->terminate && !next_thread_data->processing) {
			break;
		}
		if(next_thread_data->processing && next_thread_data->batch) {
			unsigned batch_index_start = next_thread_data->start;
			unsigned batch_index_end = next_thread_data->end;
			unsigned batch_index_skip = next_thread_data->skip;
			bool do_signal_done = next_thread_data->signal_done;
			bool sem_consume_mode = opt_preprocess_packets_next_thread_sem_sync == 2 && opt_use_sem_items_ready && !do_signal_done;
			switch(this->typePreProcessThread) {
			case ppt_detach_x: {
				pcap_queue_packet_data **batch = (pcap_queue_packet_data**)next_thread_data->batch;
				batch_packet_s *qring_detach_active_push_item = preProcessPacket[ppt_detach]->qring_detach_active_push_item;
				unsigned chunk_size = batch_chunk_size(batch_index_start, batch_index_end, batch_index_skip, 16u);
				for(unsigned chunk_base = batch_chunk_base(batch_index_start, batch_index_skip, chunk_size);
				    chunk_base < batch_index_end;
				    chunk_base += batch_index_skip * chunk_size) {
					unsigned chunk_end = chunk_base + chunk_size;
					if(chunk_end > batch_index_end) {
						chunk_end = batch_index_end;
					}
					for(unsigned batch_index = chunk_base; batch_index < chunk_end; batch_index++) {
						this->prefetch_DETACH_X(batch, qring_detach_active_push_item->batch, batch_index, chunk_end, 1);
						this->process_DETACH_X_1(batch[batch_index], qring_detach_active_push_item->batch[batch_index]);
						this->process_DETACH_X_2(qring_detach_active_push_item->batch[batch_index], next_thread_index_plus);
						this->items_flag[batch_index] = 1;
						if(if_unlikely(sem_consume_mode)) {
							sem_post(&this->sem_items_ready);
						}
					}
				} }
				break;
			case ppt_detach: {
				packet_s_plus_pointer **batch = (packet_s_plus_pointer**)next_thread_data->batch;
				unsigned chunk_size = batch_chunk_size(batch_index_start, batch_index_end, batch_index_skip, 16u);
				for(unsigned chunk_base = batch_chunk_base(batch_index_start, batch_index_skip, chunk_size);
				    chunk_base < batch_index_end;
				    chunk_base += batch_index_skip * chunk_size) {
					unsigned chunk_end = chunk_base + chunk_size;
					if(chunk_end > batch_index_end) {
						chunk_end = batch_index_end;
					}
					for(unsigned batch_index = chunk_base; batch_index < chunk_end; batch_index++) {
						this->prefetch_DETACH_plus(batch, batch_index, chunk_end);
						this->process_DETACH_plus(batch[batch_index], false);
						this->items_flag[batch_index] = 1;
						if(if_unlikely(sem_consume_mode)) {
							sem_post(&this->sem_items_ready);
						}
					}
				} }
				break;
			case ppt_sip: {
				packet_s_process **batch = (packet_s_process**)next_thread_data->batch;
				int my_thread_index = next_thread_data->thread_index;
				for(unsigned batch_index = 0;
				    batch_index < batch_index_end;
				    batch_index += batch_index_skip) {
					if(this->items_thread_index[batch_index] == my_thread_index &&
					   !this->items_flag[batch_index]) {
						packet_s_process *packetS = batch[batch_index];
						this->process_SIP(packetS, true);
						this->items_flag[batch_index] = 1;
						if(if_unlikely(sem_consume_mode)) {
							sem_post(&this->sem_items_ready);
						}
					}
				} }
				break;
			case ppt_pp_find_call: {
				if(next_thread_data->mode == 2) {
					packet_s_process **batch = (packet_s_process**)next_thread_data->batch;
					int my_thread_index = next_thread_data->thread_index;
					for(unsigned batch_index = 0;
					    batch_index < batch_index_end;
					    batch_index += batch_index_skip) {
						if(this->items_thread_index[batch_index] == my_thread_index &&
						   !this->items_flag[batch_index]) {
							packet_s_process *packetS = batch[batch_index];
							if(packetS->typeContentIsSip()) {
								packetS->call = calltable->find_by_call_id_simple(packetS->get_callid(), 0, packetS->getTime_s());
							}
						}
					}
					__SYNC_INC(this->next_threads_completed);
					if(if_unlikely(sem_consume_mode)) {
						sem_post(&this->sem_items_ready);
					}
					for(unsigned batch_index = 0;
					    batch_index < batch_index_end;
					    batch_index += batch_index_skip) {
						if(this->items_thread_index[batch_index] == my_thread_index &&
						   !this->items_flag[batch_index]) {
							packet_s_process *packetS = batch[batch_index];
							if(packetS->typeContentIsSip()) {
								if(!packetS->call) {
									packetS->call = calltable->find_by_call_id_alter_map(packetS->get_callid(), 0, packetS->getTime_s(), &next_thread_data->map_calls);
								}
								int enableCreateCallRslt;
								if((enableCreateCallRslt = packetS->enableCreateCall()) != 0) {
									packetS->call_created = enableCreateCallRslt == 1 ?
												 new_invite_register(packetS, packetS->sip_method, packetS->get_callid(), -1, &next_thread_data->map_calls) :
												 new_premature_response_call_register(packetS, packetS->sip_method, INVITE_RESPONSE_PREMATURE, packetS->get_callid(), -1, &next_thread_data->map_calls);
									packetS->_createCall = true;
								}
								packetS->_findCall = true;
							}
							this->items_flag[batch_index] = 1;
							if(if_unlikely(sem_consume_mode)) {
								sem_post(&this->sem_items_ready);
							}
						}
					}
				} else if(next_thread_data->mode == 1) {
					packet_s_process **batch = (packet_s_process**)next_thread_data->batch;
					int my_thread_index = next_thread_data->thread_index;
					for(unsigned batch_index = 0;
					    batch_index < batch_index_end;
					    batch_index += batch_index_skip) {
						if(this->items_thread_index[batch_index] == my_thread_index &&
						   !this->items_flag[batch_index]) {
							packet_s_process *packetS = batch[batch_index];
							if(packetS->typeContentIsSip()) {
								this->process_findSipCall(&packetS, &next_thread_data->map_calls);
								this->process_createSipCall(&packetS, &next_thread_data->map_calls);
							}
							this->items_flag[batch_index] = 1;
							if(if_unlikely(sem_consume_mode)) {
								sem_post(&this->sem_items_ready);
							}
						}
					}
				} else {
					packet_s_process **batch = (packet_s_process**)next_thread_data->batch;
					unsigned chunk_size = batch_chunk_size(batch_index_start, batch_index_end, batch_index_skip, 1u);
					for(unsigned chunk_base = batch_chunk_base(batch_index_start, batch_index_skip, chunk_size);
					    chunk_base < batch_index_end;
					    chunk_base += batch_index_skip * chunk_size) {
						unsigned chunk_end = chunk_base + chunk_size;
						if(chunk_end > batch_index_end) {
							chunk_end = batch_index_end;
						}
						for(unsigned batch_index = chunk_base; batch_index < chunk_end; batch_index++) {
							if(if_likely(batch_index + 4 < chunk_end)) {
								__builtin_prefetch(batch[batch_index + 4], 1, 1);
							}
							packet_s_process *packetS = batch[batch_index];
							if(packetS->typeContentIsSip()) {
								this->process_findSipCall(&packetS);
							}
							this->items_flag[batch_index] = 1;
							if(if_unlikely(sem_consume_mode)) {
								sem_post(&this->sem_items_ready);
							}
						}
					}
				} }
				break;
			case ppt_pp_process_call: {
				packet_s_process **batch = (packet_s_process**)next_thread_data->batch;
				int my_thread_index = next_thread_data->thread_index;
				for(unsigned batch_index = 0;
				    batch_index < batch_index_end;
				    batch_index += batch_index_skip) {
					if(this->items_thread_index[batch_index] == my_thread_index &&
					   !this->items_flag[batch_index]) {
						packet_s_process *packetS = batch[batch_index];
						this->process_PROCESS_CALL(packetS, my_thread_index, false, true);
						this->items_flag[batch_index] = 1;
						if(if_unlikely(sem_consume_mode)) {
							sem_post(&this->sem_items_ready);
						}
					}
				} }
				break;
			case ppt_pp_register: {
				packet_s_process **batch = (packet_s_process**)next_thread_data->batch;
				int my_thread_index = next_thread_data->thread_index;
				for(unsigned batch_index = 0;
				    batch_index < batch_index_end;
				    batch_index += batch_index_skip) {
					if(this->items_thread_index[batch_index] == my_thread_index &&
					   !this->items_flag[batch_index]) {
						this->process_REGISTER(batch[batch_index]);
						this->items_flag[batch_index] = 1;
						if(if_unlikely(sem_consume_mode)) {
							sem_post(&this->sem_items_ready);
						}
					}
				} }
				break;
			default:
				break;
			}
			next_thread_data->processing = 0;
			__SYNC_DEC(this->active_threads_for_batch);
			if(opt_preprocess_packets_next_thread_sem_sync == 2 && next_thread->sem_done_inited &&
			   do_signal_done) {
				sem_post(&next_thread->sem_done);
			}
			usleepCounter = 0;
		} else {
			extern unsigned int opt_sip_batch_usleep;
			if(opt_sip_batch_usleep) {
				USLEEP_C(opt_sip_batch_usleep, usleepCounter++);
			} else {
				__ASM_PAUSE;
			}
		}
	}
	syslog(LOG_NOTICE, "stop PreProcessPacket next thread %s/%i", this->getNameTypeThread().c_str(), tid);
	return(NULL);
}

template<PreProcessPacket::eTypePreProcessThread Stage>
inline void PreProcessPacket::process_batch_direct(batch_packet_s_process *batch, unsigned count) {
	for(unsigned batch_index = 0; batch_index < count; batch_index++) {
		if(if_likely(batch_index + 4 < count)) {
			__builtin_prefetch(batch->batch[batch_index + 4], 0, 1);
		}
		packet_s_process *packetS = batch->batch[batch_index];
		if(if_unlikely(sverb.sniffer_threads_ext > 1 && thread_data)) {
			thread_data->inc_packets_out(packetS->header_pt->caplen);
		}
		batch->batch[batch_index] = NULL;
		if(if_unlikely(is_terminating())) {
			PACKET_S_PROCESS_DESTROY(&packetS);
			continue;
		}
		if(Stage == ppt_sip) {
			this->process_SIP(packetS);
		} else if(Stage == ppt_extend) {
			this->process_SIP_EXTEND(packetS);
		} else if(Stage == ppt_pp_find_call) {
			this->process_FIND_CALL(packetS);
		} else if(Stage == ppt_pp_process_call) {
			this->process_PROCESS_CALL(packetS, 0, true);
		} else if(Stage == ppt_pp_register) {
			this->process_REGISTER(packetS, true);
		} else if(Stage == ppt_pp_sip_other) {
			this->process_SIP_OTHER(packetS);
		} else if(Stage == ppt_pp_diameter) {
			this->process_DIAMETER(packetS);
		} else if(Stage == ppt_pp_rtp) {
			this->process_RTP(packetS, batch_index == 0);
		} else if(Stage == ppt_pp_other) {
			this->process_OTHER(packetS);
		}
	}
	if(count && (opt_preprocess_packets_qring_force_push || opt_pipeline_v2) && !is_terminating()) {
		if(Stage == ppt_sip) {
			preProcessPacket[ppt_extend]->push_batch();
			if(opt_pipeline_v2) {
				preProcessPacket[ppt_pp_other]->push_batch();
			}
			if(opt_t2_boost && !opt_t2_boost_direct_rtp) {
				preProcessPacket[ppt_pp_rtp]->push_batch();
			}
		} else if(Stage == ppt_extend) {
			preProcessPacket[ppt_pp_find_call]->push_batch();
			preProcessPacket[ppt_pp_register]->push_batch();
			preProcessPacket[ppt_pp_diameter]->push_batch();
			if(!opt_t2_boost && !opt_t2_boost_direct_rtp) {
				preProcessPacket[ppt_pp_rtp]->push_batch();
			}
		} else if(Stage == ppt_pp_find_call) {
			preProcessPacket[ppt_pp_process_call]->push_batch();
			preProcessPacket[ppt_pp_sip_other]->push_batch();
		}
	}
}

static inline void dispatch_ppt_detach_direct_rtp(packet_s_process *p) {
	if(p->need_sip_process || !p->is_rtp) {
		if(use_sip_rtp_sync() && p->need_sip_process && !p->pflags.get_tcp()) {
			p->mark_sip_rtp_sync();
		}
		preProcessPacket[PreProcessPacket::ppt_sip]->push_packet(p);
	} else if(if_likely(use_sip_rtp_sync() && processRtpPacketHash &&
			    !ENABLE_DTLS_HANDSHAKE_SAFE_LINKS &&
			    !processing_limitations.suppressRtpAllProcessing())) {
		processRtpPacketHash->push_packet(p);
	} else {
		preProcessPacket[PreProcessPacket::ppt_pp_rtp]->push_packet(p);
	}
}

void *PreProcessPacket::outThreadFunction() {
	this->outThreadId = get_unix_tid();
	this->thread_data = cThreadMonitor::getSelfThreadData();
	syslog(LOG_NOTICE, "start PreProcessPacket out thread %s/%i", this->getNameTypeThread().c_str(), this->outThreadId);
	extern string opt_sched_pol_sip;
	pthread_set_priority(opt_sched_pol_sip);
	batch_pcap_queue_packet_data *batch_detach_x;
	batch_packet_s *batch_detach;
	batch_packet_s_process *batch;
	bool need_flush_downstream = false;
	const bool periodic_flush = (this->typePreProcessThread == ppt_pp_process_call ||
				     this->typePreProcessThread == ppt_pp_register ||
				     this->typePreProcessThread == ppt_pp_other ||
				     (this->typePreProcessThread == ppt_pp_rtp && this->rtp_delay_queue__use) ||
				     (opt_enable_ssl && opt_t2_boost_direct_rtp && this->typePreProcessThread == ppt_detach));
	u_int64_t last_periodic_flush_ms = getTimeMS_rdtsc();
	while(!this->term_preProcess) {
		if(this->next_threads_count_mod &&
		   (this->typePreProcessThread == ppt_detach_x ||
		    this->typePreProcessThread == ppt_detach ||
		    this->typePreProcessThread == ppt_sip ||
		    this->typePreProcessThread == ppt_pp_find_call ||
		    this->typePreProcessThread == ppt_pp_process_call ||
		    this->typePreProcessThread == ppt_pp_register)) {
			if(this->next_threads_count_mod > 0) {
				createNextThread();
			} else if(this->next_threads_count_mod < 0) {
				termNextThread();
			}
			this->next_threads_count_mod = 0;
		}
		if(this->typePreProcessThread == ppt_sip) {
			_parse_packet_global_process_packet.refreshIfNeed();
			if(opt_enable_ss7 && !preProcessPacket[ppt_pp_other]->outThreadState) {
				_process_packet__cleanup_ss7(NULL);
			}
		}
		if(this->typePreProcessThread == ppt_pp_find_call && opt_t2_boost_ht_cleanup_calls) {
			extern Calltable::sCleanupCallsData cc_data;
			if(cc_data.state == Calltable::_cc_begin_finish) {
				batch_packet_s_process *batch = this->qring[this->readit];
				if(ATOMIC_LOAD(batch->used) == 1) {
					__sync_synchronize();
					unsigned count = batch->count;
					if(count > 0) {
						cc_data.packet_time_s = batch->batch[count - 1]->getTime_s();
					}
				}
			}
			_process_packet__cleanup_calls__new();
		}
		if(this->typePreProcessThread == ppt_pp_register && opt_t2_boost_ht_cleanup_registers) {
			extern Calltable::sCleanupRegistersData cr_data;
			if(cr_data.state == Calltable::_cr_begin_finish) {
				batch_packet_s_process *batch = this->qring[this->readit];
				if(ATOMIC_LOAD(batch->used) == 1) {
					__sync_synchronize();
					unsigned count = batch->count;
					if(count > 0) {
						cr_data.packet_time_s = batch->batch[count - 1]->getTime_s();
					}
				}
			}
			_process_packet__cleanup_registers__new();
		}
		bool exists_used = false;
		bool exists_used_direct_rtp = false;
		if(this->typePreProcessThread == ppt_detach_x) {
			if(ATOMIC_LOAD(this->qring_detach_x[this->readit]->used) == 1) {
				exists_used = true;
				__sync_synchronize();
				batch_detach_x = this->qring_detach_x[this->readit];
				if(if_unlikely(!preProcessPacket[ppt_detach]->push_packet_detach__active__prepare())) {
					unsigned count = batch_detach_x->count;
					for(unsigned batch_index = 0; batch_index < count; batch_index++) {
						batch_detach_x->batch[batch_index]->hp.destroy_or_unlock_blockstore();
					}
					#if RQUEUE_SAFE
						__SYNC_NULL(batch_detach_x->count);
						__SYNC_NULL(batch_detach_x->used);
					#else
						batch_detach_x->count = 0;
						batch_detach_x->used = 0;
					#endif
					__SYNC_INCR(this->readit, this->qring_length);
					this->wake_free.notify();
					continue;
				}
				unsigned count = batch_detach_x->count;
				u_int32_t *tm_caplen = NULL;
				if(if_unlikely(sverb.sniffer_threads_ext > 1 && thread_data)) {
					tm_caplen = this->ensure_tm_caplen_buf(count);
					for(unsigned batch_index = 0; batch_index < count; batch_index++) {
						tm_caplen[batch_index] = batch_detach_x->batch[batch_index]->hp.header->get_caplen();
						thread_data->inc_packets_in(tm_caplen[batch_index]);
					}
				}
				batch_packet_s *qring_detach_active_push_item = preProcessPacket[ppt_detach]->qring_detach_active_push_item;
				if(this->next_threads[0].thread_handle) {
					unsigned completed = 0;
					int _next_threads_count = this->next_threads_count;
					bool _process_only_in_next_threads = _next_threads_count > 1;
					memset((void*)this->items_flag, 0, count * sizeof(this->items_flag[0]));
					__SYNC_SET_TO(this->active_threads_for_batch, _next_threads_count);
					for(int i = 0; i < _next_threads_count; i++) {
						this->next_threads[i].next_data.null();
						if(_process_only_in_next_threads) {
							this->next_threads[i].next_data.start = i;
							this->next_threads[i].next_data.end = count;
							this->next_threads[i].next_data.skip = _next_threads_count;
						} else {
							this->next_threads[i].next_data.start = count / (_next_threads_count + 1) * (i + 1);
							this->next_threads[i].next_data.end = i == (_next_threads_count - 1) ? count : count / (_next_threads_count + 1) * (i + 2);
							this->next_threads[i].next_data.skip = 1;
						}
						this->next_threads[i].next_data.batch = batch_detach_x->batch;
						this->next_threads[i].next_data.signal_done = !_process_only_in_next_threads;
						this->next_threads[i].next_data.processing = 1;
						if(opt_preprocess_packets_next_thread_sem_sync) {
							sem_post(&this->next_threads[i].sem_sync);
						} else {
							this->next_threads[i].next_data.data_ready = 1;
						}
					}
					if(_process_only_in_next_threads) {
						if(opt_preprocess_packets_next_thread_sem_sync == 2 && opt_use_sem_items_ready) {
							while(completed < count) {
								if(this->items_flag[completed] != 0) {
									if(sverb.sniffer_threads_ext > 1 && thread_data) {
										thread_data->inc_packets_out(tm_caplen[completed]);
									}
									++completed;
									sem_trywait(&this->sem_items_ready);
								} else {
									vm_sem_wait(&this->sem_items_ready);
								}
							}
							unsigned int wait_counter = 0;
							while(this->active_threads_for_batch > 0) {
								extern unsigned int opt_sip_batch_sync_usleep;
								BATCH_SYNC_WAIT(opt_sip_batch_sync_usleep, &wait_counter);
							}
							while(sem_trywait(&this->sem_items_ready) == 0);
						} else {
							unsigned int wait_counter = 0;
							while(this->active_threads_for_batch > 0) {
								if(completed < count &&
								   this->items_flag[completed] != 0) {
									if(sverb.sniffer_threads_ext > 1 && thread_data) {
										thread_data->inc_packets_out(tm_caplen[completed]);
									}
									++completed;
									wait_counter = 0;
								} else {
									extern unsigned int opt_sip_batch_sync_usleep;
									BATCH_SYNC_WAIT(opt_sip_batch_sync_usleep, &wait_counter);
								}
							}
						}
					} else {
						unsigned batch_index_end = count / (_next_threads_count + 1);
						for(unsigned batch_index = 0;
						    batch_index < batch_index_end;
						    batch_index++) {
							this->prefetch_DETACH_X(batch_detach_x->batch, qring_detach_active_push_item->batch, batch_index, batch_index_end, 1);
							this->process_DETACH_X_1(batch_detach_x->batch[batch_index], qring_detach_active_push_item->batch[batch_index]);
							this->process_DETACH_X_2(qring_detach_active_push_item->batch[batch_index]);
						}
					}
					if(!_process_only_in_next_threads) {
						if(opt_preprocess_packets_next_thread_sem_sync == 2) {
							for(int i = 0; i < _next_threads_count; i++) {
								vm_sem_wait(&this->next_threads[i].sem_done);
							}
						} else {
							unsigned int wait_counter = 0;
							while(this->active_threads_for_batch > 0) {
								extern unsigned int opt_sip_batch_sync_usleep;
								BATCH_SYNC_WAIT(opt_sip_batch_sync_usleep, &wait_counter);
							}
						}
					}
					for(unsigned batch_index = completed; batch_index < count; batch_index++) {
						if(sverb.sniffer_threads_ext > 1 && thread_data) {
							thread_data->inc_packets_out(tm_caplen[batch_index]);
						}
					}
				} else {
					for(unsigned batch_index = 0; batch_index < count; batch_index++) {
						this->prefetch_DETACH_X(batch_detach_x->batch, qring_detach_active_push_item->batch, batch_index, count, 1);
						if(sverb.sniffer_threads_ext > 1 && thread_data) {
							thread_data->inc_packets_out(tm_caplen[batch_index]);
						}
						this->process_DETACH_X_1(batch_detach_x->batch[batch_index], qring_detach_active_push_item->batch[batch_index]);
						this->process_DETACH_X_2(qring_detach_active_push_item->batch[batch_index]);
					}
				}
				#if RQUEUE_SAFE
					if(batch_length_high_traffic_need && batch_detach_x->max_count < opt_batch_length_sip_high_traffic) {
						batch_detach_x->realloc(opt_batch_length_sip_high_traffic);
					}
					__SYNC_NULL(batch_detach_x->count);
					__SYNC_NULL(batch_detach_x->used);
				#else
					batch_detach_x->count = 0;
					batch_detach_x->used = 0;
				#endif
				preProcessPacket[ppt_detach]->push_packet_detach__active__finish(count);
			}
		} else if(this->typePreProcessThread == ppt_detach) {
			if(ATOMIC_LOAD(this->qring_detach[this->readit]->used) == 1) {
				exists_used = true;
				__sync_synchronize();
				batch_detach = this->qring_detach[this->readit];
				unsigned count = batch_detach->count;
				u_int32_t *tm_caplen = NULL;
				if(if_unlikely(sverb.sniffer_threads_ext > 1 && thread_data)) {
					tm_caplen = this->ensure_tm_caplen_buf(count);
					for(unsigned batch_index = 0; batch_index < count; batch_index++) {
						if(!batch_detach->batch[batch_index]->skip && batch_detach->batch[batch_index]->header_pt) {
							tm_caplen[batch_index] = batch_detach->batch[batch_index]->header_pt->caplen;
							thread_data->inc_packets_in(tm_caplen[batch_index]);
						} else {
							tm_caplen[batch_index] = 0;
						}
					}
				}
				if(this->next_threads[0].thread_handle) {
					unsigned completed = 0;
					int _next_threads_count = this->next_threads_count;
					bool _process_only_in_next_threads = _next_threads_count > 1;
					memset((void*)this->items_flag, 0, count * sizeof(this->items_flag[0]));
					__SYNC_SET_TO(this->active_threads_for_batch, _next_threads_count);
					for(int i = 0; i < _next_threads_count; i++) {
						this->next_threads[i].next_data.null();
						if(_process_only_in_next_threads) {
							this->next_threads[i].next_data.start = i;
							this->next_threads[i].next_data.end = count;
							this->next_threads[i].next_data.skip = _next_threads_count;
						} else {
							this->next_threads[i].next_data.start = count / (_next_threads_count + 1) * (i + 1);
							this->next_threads[i].next_data.end = i == (_next_threads_count - 1) ? count : count / (_next_threads_count + 1) * (i + 2);
							this->next_threads[i].next_data.skip = 1;
						}
						this->next_threads[i].next_data.batch = batch_detach->batch;
						this->next_threads[i].next_data.signal_done = !_process_only_in_next_threads;
						this->next_threads[i].next_data.processing = 1;
						if(opt_preprocess_packets_next_thread_sem_sync) {
							sem_post(&this->next_threads[i].sem_sync);
						} else {
							this->next_threads[i].next_data.data_ready = 1;
						}
					}
					if(_process_only_in_next_threads) {
						#if not EXPERIMENTAL_T2_STOP_IN_PROCESS_DETACH
						if(opt_preprocess_packets_next_thread_sem_sync == 2 && opt_use_sem_items_ready) {
							while(completed < count) {
								if(this->items_flag[completed] != 0) {
									if(sverb.sniffer_threads_ext > 1 && thread_data) {
										thread_data->inc_packets_out(tm_caplen[completed]);
									}
									packet_s_process* p = (packet_s_process*)(batch_detach->batch[completed]->p_pointer[0]);
									if(p) {
										if(opt_t2_boost_direct_rtp) {
											dispatch_ppt_detach_direct_rtp(p);
										} else {
											preProcessPacket[ppt_sip]->push_packet(p);
										}
									}
									++completed;
									sem_trywait(&this->sem_items_ready);
								} else {
									vm_sem_wait(&this->sem_items_ready);
								}
							}
							unsigned int wait_counter = 0;
							while(this->active_threads_for_batch > 0) {
								extern unsigned int opt_sip_batch_sync_usleep;
								BATCH_SYNC_WAIT(opt_sip_batch_sync_usleep, &wait_counter);
							}
							while(sem_trywait(&this->sem_items_ready) == 0);
						} else {
							unsigned int wait_counter = 0;
							while(this->active_threads_for_batch > 0) {
								if(completed < count &&
								   this->items_flag[completed] != 0) {
									if(sverb.sniffer_threads_ext > 1 && thread_data) {
										thread_data->inc_packets_out(tm_caplen[completed]);
									}
									packet_s_process* p = (packet_s_process*)(batch_detach->batch[completed]->p_pointer[0]);
									if(p) {
										if(opt_t2_boost_direct_rtp) {
											dispatch_ppt_detach_direct_rtp(p);
										} else {
											preProcessPacket[ppt_sip]->push_packet(p);
										}
									}
									++completed;
									wait_counter = 0;
								} else {
									extern unsigned int opt_sip_batch_sync_usleep;
									BATCH_SYNC_WAIT(opt_sip_batch_sync_usleep, &wait_counter);
								}
							}
						}
						#endif
					} else {
						unsigned main_end = count / (_next_threads_count + 1);
						for(unsigned batch_index = 0; batch_index < main_end; batch_index++) {
							this->prefetch_DETACH_plus(batch_detach->batch, batch_index, main_end);
							this->process_DETACH_plus(batch_detach->batch[batch_index], false);
						}
					}
					if(!_process_only_in_next_threads) {
						if(opt_preprocess_packets_next_thread_sem_sync == 2) {
							for(int i = 0; i < _next_threads_count; i++) {
								vm_sem_wait(&this->next_threads[i].sem_done);
							}
						} else {
							unsigned int wait_counter = 0;
							while(this->active_threads_for_batch > 0) {
								extern unsigned int opt_sip_batch_sync_usleep;
								BATCH_SYNC_WAIT(opt_sip_batch_sync_usleep, &wait_counter);
							}
						}
					}
					#if not EXPERIMENTAL_T2_STOP_IN_PROCESS_DETACH
					for(unsigned batch_index = completed; batch_index < batch_detach->count; batch_index++) {
						packet_s_process* p = (packet_s_process*)(batch_detach->batch[batch_index]->p_pointer[0]);
						if(p) {
							if(sverb.sniffer_threads_ext > 1 && thread_data) {
								thread_data->inc_packets_out(tm_caplen[batch_index]);
							}
							if(opt_t2_boost_direct_rtp) {
								dispatch_ppt_detach_direct_rtp(p);
							} else {
								preProcessPacket[ppt_sip]->push_packet(p);
							}
						}
					}
					#endif
				} else {
					for(unsigned batch_index = 0; batch_index < batch_detach->count; batch_index++) {
						this->prefetch_DETACH_plus(batch_detach->batch, batch_index, batch_detach->count);
						if(sverb.sniffer_threads_ext > 1 && thread_data) {
							thread_data->inc_packets_out(tm_caplen[batch_index]);
						}
						if(opt_t2_boost_direct_rtp) {
							packet_s_process* p = (packet_s_process*)(batch_detach->batch[batch_index]->p_pointer[0]);
							if(p) {
								this->process_DETACH_plus(batch_detach->batch[batch_index], false);
								dispatch_ppt_detach_direct_rtp(p);
							}
						} else {
							this->process_DETACH_plus(batch_detach->batch[batch_index]);
						}
						batch_detach->batch[batch_index]->_packet_alloc_type = _t_packet_alloc_na;
					}
				}
				if(opt_t2_boost_direct_rtp) {
					counter_all_packets += batch_detach->count;
					if(use_sip_rtp_sync()) {
						preProcessPacket[ppt_sip]->push_batch();
					}
				}
				#if RQUEUE_SAFE
					if(batch_length_high_traffic_need && batch_detach->max_count < opt_batch_length_sip_high_traffic) {
						batch_detach->realloc(opt_batch_length_sip_high_traffic);
					}
					__SYNC_NULL(batch_detach->count);
					__SYNC_NULL(batch_detach->used);
				#else
					batch_detach->count = 0;
					batch_detach->used = 0;
				#endif
			}
		} else if(this->typePreProcessThread == ppt_sip && this->next_threads[0].thread_handle) {
			if(ATOMIC_LOAD(this->qring[this->readit]->used) == 1) {
				exists_used = true;
				__sync_synchronize();
				batch = this->qring[this->readit];
				unsigned count = batch->count;
				u_int32_t *tm_caplen = NULL;
				if(if_unlikely(sverb.sniffer_threads_ext > 1 && thread_data)) {
					tm_caplen = this->ensure_tm_caplen_buf(count);
					for(unsigned batch_index = 0; batch_index < count; batch_index++) {
						tm_caplen[batch_index] = batch->batch[batch_index]->header_pt->caplen;
						thread_data->inc_packets_in(tm_caplen[batch_index]);
					}
				}
				
				#if EXPERIMENTAL_T2_OUTTHREAD_SIP_MOD == 1
				
				this->items_processed = 0;
				unsigned completed = 0;
				for(unsigned batch_index = 0; batch_index < batch->count; batch_index++) {
					this->items_flag[batch_index] = 0;
				}
				int _next_threads = this->next_threads;
				for(int i = 0; i < _next_threads; i++) {
					this->next_thread_data[i].batch = batch;
					this->next_thread_data[i].processing = 1;
				}
				while(completed < batch->count) {
					if(this->items_flag[completed] != 0) {
						processNextAction(batch->batch[completed]);
						++completed;
					}
				}
				for(int i = 0; i < _next_threads; i++) {
					while(this->next_thread_data[i].processing);
				}
				
				#elif EXPERIMENTAL_T2_OUTTHREAD_SIP_MOD == 2
				
				this->items_processed = 0;
				unsigned completed = 0;
				for(unsigned batch_index = 0; batch_index < batch->count; batch_index++) {
					this->items_flag[batch_index] = 0;
				}
				int _next_threads = this->next_threads;
				for(int i = 0; i < _next_threads; i++) {
					this->next_thread_data[i].start = i;
					this->next_thread_data[i].end = batch->count;
					this->next_thread_data[i].skip = _next_threads;
				}
				for(int i = 0; i < _next_threads; i++) {
					this->next_thread_data[i].batch = batch->batch;
					this->next_thread_data[i].processing = 1;
				}
				while(completed < batch->count) {
					if(this->items_flag[completed] != 0) {
						processNextAction(batch->batch[completed]);
						++completed;
					}
				}
				for(int i = 0; i < _next_threads; i++) {
					while(this->next_thread_data[i].processing);
				}
				
				#else
				 
				unsigned completed = 0;
				int _next_threads_count = this->next_threads_count;
				bool _process_only_in_next_threads = _next_threads_count > 1;
				if(_next_threads_count > 0) {
					int port_modulo = _process_only_in_next_threads ? _next_threads_count : _next_threads_count + 1;
					memset((void*)this->items_flag, 0, count * sizeof(this->items_flag[0]));
					for(unsigned batch_index = 0; batch_index < count; batch_index++) {
						packet_s_process *packetS = batch->batch[batch_index];
						u_int32_t _saddr_hash_number = 
							#if not EXPERIMENTAL_PACKETS_WITHOUT_IP
								packetS->saddr_pt_()->getHashNumber();
							#else
								packetS->saddr_().getHashNumber();
							#endif
						u_int32_t _daddr_hash_number = 
							#if not EXPERIMENTAL_PACKETS_WITHOUT_IP
								packetS->daddr_pt_()->getHashNumber();
							#else
								packetS->daddr_().getHashNumber();
							#endif
						u_int16_t _source = packetS->source_();
						u_int16_t _dest = packetS->dest_();
						unsigned int thread_index = (unsigned int)(min(_saddr_hash_number, _daddr_hash_number) *
											   max(_saddr_hash_number, _daddr_hash_number) *
											   min(_source, _dest) * 
											   max(_source, _dest));
						thread_index += ~(thread_index << 15);
						thread_index ^=  (thread_index >> 10);
						thread_index +=  (thread_index << 3);
						thread_index ^=  (thread_index >> 6);
						thread_index += ~(thread_index << 11);
						thread_index ^=  (thread_index >> 16);
						thread_index %= port_modulo;
						this->items_thread_index[batch_index] = thread_index;
					}
					__SYNC_SET_TO(this->active_threads_for_batch, _next_threads_count);
					for(int i = 0; i < _next_threads_count; i++) {
						this->next_threads[i].next_data.null();
						if(_process_only_in_next_threads) {
							this->next_threads[i].next_data.start = 0;
							this->next_threads[i].next_data.end = count;
							this->next_threads[i].next_data.skip = 1;
							this->next_threads[i].next_data.thread_index = i;
						} else {
							this->next_threads[i].next_data.start = 0;
							this->next_threads[i].next_data.end = count;
							this->next_threads[i].next_data.skip = 1;
							this->next_threads[i].next_data.thread_index = i + 1;
						}
						this->next_threads[i].next_data.batch = batch->batch;
						this->next_threads[i].next_data.signal_done = !_process_only_in_next_threads;
						this->next_threads[i].next_data.processing = 1;
						if(opt_preprocess_packets_next_thread_sem_sync) {
							sem_post(&this->next_threads[i].sem_sync);
						} else {
							this->next_threads[i].next_data.data_ready = 1;
						}
					}
				}
				if(_process_only_in_next_threads) {
					if(opt_preprocess_packets_next_thread_sem_sync == 2 && opt_use_sem_items_ready) {
						while(completed < count) {
							if(this->items_flag[completed] != 0) {
								if(sverb.sniffer_threads_ext > 1 && thread_data) {
									thread_data->inc_packets_out(tm_caplen[completed]);
								}
								processNextAction(batch->batch[completed]);
								++completed;
								sem_trywait(&this->sem_items_ready);
							} else {
								vm_sem_wait(&this->sem_items_ready);
							}
						}
						unsigned int wait_counter = 0;
						while(this->active_threads_for_batch > 0) {
							extern unsigned int opt_sip_batch_sync_usleep;
							BATCH_SYNC_WAIT(opt_sip_batch_sync_usleep, &wait_counter);
						}
						while(sem_trywait(&this->sem_items_ready) == 0);
					} else {
						unsigned int wait_counter = 0;
						while(this->active_threads_for_batch > 0) {
							if(completed < count &&
							   this->items_flag[completed] != 0) {
								if(sverb.sniffer_threads_ext > 1 && thread_data) {
									thread_data->inc_packets_out(tm_caplen[completed]);
								}
								processNextAction(batch->batch[completed]);
								++completed;
								wait_counter = 0;
							} else {
								extern unsigned int opt_sip_batch_sync_usleep;
								BATCH_SYNC_WAIT(opt_sip_batch_sync_usleep, &wait_counter);
							}
						}
					}
				} else {
					if(_next_threads_count > 0) {
						for(unsigned batch_index = 0; batch_index < count; batch_index++) {
							if(this->items_thread_index[batch_index] == 0) {
								packet_s_process *packetS = batch->batch[batch_index];
								this->process_SIP(packetS, true);
							}
						}
					} else {
						for(unsigned batch_index = 0; batch_index < count; batch_index++) {
							this->process_SIP(batch->batch[batch_index], true);
						}
					}
				}
				if(_next_threads_count > 0) {
					if(!_process_only_in_next_threads) {
						if(opt_preprocess_packets_next_thread_sem_sync == 2) {
							for(int i = 0; i < _next_threads_count; i++) {
								vm_sem_wait(&this->next_threads[i].sem_done);
							}
						} else {
							unsigned int wait_counter = 0;
							while(this->active_threads_for_batch > 0) {
								extern unsigned int opt_sip_batch_sync_usleep;
								BATCH_SYNC_WAIT(opt_sip_batch_sync_usleep, &wait_counter);
							}
						}
					}
				}
				for(unsigned batch_index = completed; batch_index < count; batch_index++) {
					if(sverb.sniffer_threads_ext > 1 && thread_data) {
						thread_data->inc_packets_out(tm_caplen[batch_index]);
					}
					processNextAction(batch->batch[batch_index]);
					batch->batch[batch_index] = NULL;
				}
				if(!opt_t2_boost_direct_rtp) {
					counter_all_packets += count;
				}
				
				#endif
				
				if(opt_preprocess_packets_qring_force_push || opt_pipeline_v2) {
					preProcessPacket[ppt_extend]->push_batch();
					if(opt_pipeline_v2) {
						preProcessPacket[ppt_pp_other]->push_batch();
					}
					if(opt_t2_boost && !opt_t2_boost_direct_rtp) {
						preProcessPacket[ppt_pp_rtp]->push_batch();
					}
				}
				#if RQUEUE_SAFE
					if(batch_length_high_traffic_need && batch->max_count < opt_batch_length_sip_high_traffic) {
						batch->realloc(opt_batch_length_sip_high_traffic);
					}
					__SYNC_NULL(batch->count);
					__SYNC_NULL(batch->used);
				#else
					batch->count = 0;
					batch->used = 0;
				#endif
				
				extern bool opt_sip_tcp_reassembly_ext;
				extern int opt_sip_tcp_reassembly_ext_quick_mod;
				if(opt_sip_tcp_reassembly_ext && (opt_sip_tcp_reassembly_ext_quick_mod & 2)) {
					extern TcpReassembly *tcpReassemblySipExt;
					if(tcpReassemblySipExt) {
						tcpReassemblySipExt->cleanup_simple();
					}
				}
			}
		} else if(this->typePreProcessThread == ppt_pp_find_call) {
			if(ATOMIC_LOAD(this->qring[this->readit]->used) == 1) {
				exists_used = true;
				__sync_synchronize();
				batch = this->qring[this->readit];
				unsigned count = batch->count;
				u_int32_t *tm_caplen = NULL;
				if(if_unlikely(sverb.sniffer_threads_ext > 1 && thread_data)) {
					tm_caplen = this->ensure_tm_caplen_buf(count);
					for(unsigned batch_index = 0; batch_index < count; batch_index++) {
						tm_caplen[batch_index] = batch->batch[batch_index]->header_pt->caplen;
						thread_data->inc_packets_in(tm_caplen[batch_index]);
					}
				}
				if(this->next_threads[0].thread_handle) {
					bool enable_thread_distribution_by_callid = opt_callidmerge_header[0] == '\0' && opt_call_id_alternative[0] == '\0';
					unsigned completed = 0;
					int _next_threads_count = this->next_threads_count;
					bool _process_only_in_next_threads = _next_threads_count > 1;
					memset((void*)this->items_flag, 0, count * sizeof(this->items_flag[0]));
					if(enable_thread_distribution_by_callid) {
						map<string, Call*> map_calls;
						int thread_index_modulo = _process_only_in_next_threads ? _next_threads_count : _next_threads_count + 1;
						for(unsigned batch_index = 0; batch_index < count; batch_index++) {
							packet_s_process *packetS = batch->batch[batch_index];
							this->items_thread_index[batch_index] = packetS->get_callid_hash() % thread_index_modulo;
						}
						bool _lock_calls_listMAP = false;
						if(_process_only_in_next_threads) {
							__SYNC_NULL(this->next_threads_completed);
							calltable->lock_calls_listMAP();
							_lock_calls_listMAP = true;
						}
						__SYNC_SET_TO(this->active_threads_for_batch, _next_threads_count);
						for(int i = 0; i < _next_threads_count; i++) {
							this->next_threads[i].next_data.null(true);
							if(_process_only_in_next_threads) {
								this->next_threads[i].next_data.start = 0;
								this->next_threads[i].next_data.end = count;
								this->next_threads[i].next_data.skip = 1;
								this->next_threads[i].next_data.thread_index = i;
								this->next_threads[i].next_data.mode = 2;
							} else {
								this->next_threads[i].next_data.start = 0;
								this->next_threads[i].next_data.end = count;
								this->next_threads[i].next_data.skip = 1;
								this->next_threads[i].next_data.thread_index = i + 1;
								this->next_threads[i].next_data.mode = 1;
							}
							this->next_threads[i].next_data.batch = batch->batch;
							this->next_threads[i].next_data.signal_done = !_process_only_in_next_threads;
							this->next_threads[i].next_data.processing = 1;
							if(opt_preprocess_packets_next_thread_sem_sync) {
								sem_post(&this->next_threads[i].sem_sync);
							} else {
								this->next_threads[i].next_data.data_ready = 1;
							}
						}
						if(_process_only_in_next_threads) {
							if(opt_preprocess_packets_next_thread_sem_sync == 2 && opt_use_sem_items_ready) {
								if(_lock_calls_listMAP) {
									while(this->next_threads_completed < _next_threads_count) {
										vm_sem_wait(&this->sem_items_ready);
									}
									calltable->unlock_calls_listMAP();
									_lock_calls_listMAP = false;
								}
								while(completed < count) {
									if(this->items_flag[completed] != 0) {
										++completed;
										sem_trywait(&this->sem_items_ready);
									} else {
										vm_sem_wait(&this->sem_items_ready);
									}
								}
								unsigned int wait_counter = 0;
								while(this->active_threads_for_batch > 0) {
									extern unsigned int opt_sip_batch_sync_usleep;
									BATCH_SYNC_WAIT(opt_sip_batch_sync_usleep, &wait_counter);
								}
								while(sem_trywait(&this->sem_items_ready) == 0);
							} else {
								unsigned int wait_counter = 0;
								while(this->active_threads_for_batch > 0) {
									if(this->next_threads_completed == _next_threads_count &&
									   _lock_calls_listMAP) {
										calltable->unlock_calls_listMAP();
										_lock_calls_listMAP = false;
									}
									if(completed < count &&
									   this->items_flag[completed] != 0) {
										packet_s_process *packetS = batch->batch[completed];
										if(packetS->call || packetS->call_created) {
											++completed;
											wait_counter = 0;
											continue;
										}
									}
									extern unsigned int opt_sip_batch_sync_usleep;
									BATCH_SYNC_WAIT(opt_sip_batch_sync_usleep, &wait_counter);
								}
							}
						} else {
							if(_next_threads_count > 0) {
								for(unsigned batch_index = 0; batch_index < count; batch_index++) {
									if(this->items_thread_index[batch_index] == 0) {
										packet_s_process *packetS = batch->batch[batch_index];
										if(packetS->typeContentIsSip()) {
											this->process_findSipCall(&packetS, &map_calls);
											this->process_createSipCall(&packetS, &map_calls);
										}
									}
								}
							} else {
								for(unsigned batch_index = 0; batch_index < count; batch_index++) {
									packet_s_process *packetS = batch->batch[batch_index];
									if(packetS->typeContentIsSip()) {
										this->process_findSipCall(&packetS, &map_calls);
										this->process_createSipCall(&packetS, &map_calls);
									}
								}
							}
						}
						if(!_process_only_in_next_threads) {
							if(opt_preprocess_packets_next_thread_sem_sync == 2) {
								for(int i = 0; i < _next_threads_count; i++) {
									vm_sem_wait(&this->next_threads[i].sem_done);
								}
							} else {
								unsigned int wait_counter = 0;
								while(this->active_threads_for_batch > 0) {
									extern unsigned int opt_sip_batch_sync_usleep;
									BATCH_SYNC_WAIT(opt_sip_batch_sync_usleep, &wait_counter);
								}
							}
						}
						if(!_lock_calls_listMAP) {
							calltable->lock_calls_listMAP();
						}
						if(map_calls.size()) {
							for(map<string, Call*>::iterator iter = map_calls.begin();
							    iter != map_calls.end();
							    iter++) {
								calltable->calls_listMAP[iter->first] = iter->second;
							}
						}
						for(int i = 0; i < _next_threads_count; i++) {
							if(this->next_threads[i].next_data.map_calls.size()) {
								for(map<string, Call*>::iterator iter = this->next_threads[i].next_data.map_calls.begin();
								    iter != this->next_threads[i].next_data.map_calls.end();
								    iter++) {
									calltable->calls_listMAP[iter->first] = iter->second;
								}
							}
						}
						calltable->unlock_calls_listMAP();
						for(unsigned batch_index = 0; batch_index < count; batch_index++) {
							if(sverb.sniffer_threads_ext > 1 && thread_data) {
								thread_data->inc_packets_out(tm_caplen[batch_index]);
							}
							packet_s_process *packetS = batch->batch[batch_index];
							if(if_unlikely(packetS->typeContentIsIpFixQos())) {
								this->process_findIpfixQosCall(&packetS);
							} else if(if_unlikely(packetS->typeContentIsHepLog())) {
								this->process_findHepLogCall(&packetS);
							}
							this->_process_FIND_CALL_push(packetS);
						}
					} else {
						__SYNC_SET_TO(this->active_threads_for_batch, _next_threads_count);
						for(int i = 0; i < _next_threads_count; i++) {
							this->next_threads[i].next_data.null();
							if(_process_only_in_next_threads) {
								this->next_threads[i].next_data.start = i;
								this->next_threads[i].next_data.end = count;
								this->next_threads[i].next_data.skip = _next_threads_count;
							} else {
								this->next_threads[i].next_data.start = count / (_next_threads_count + 1) * (i + 1);
								this->next_threads[i].next_data.end = i == (_next_threads_count - 1) ? count : count / (_next_threads_count + 1) * (i + 2);
								this->next_threads[i].next_data.skip = 1;
							}
							this->next_threads[i].next_data.batch = batch->batch;
							this->next_threads[i].next_data.signal_done = !_process_only_in_next_threads;
							this->next_threads[i].next_data.processing = 1;
							if(opt_preprocess_packets_next_thread_sem_sync) {
								sem_post(&this->next_threads[i].sem_sync);
							} else {
								this->next_threads[i].next_data.data_ready = 1;
							}
						}
						if(_process_only_in_next_threads) {
							if(opt_preprocess_packets_next_thread_sem_sync == 2 && opt_use_sem_items_ready) {
								while(completed < count) {
									if(this->items_flag[completed] != 0) {
										++completed;
										sem_trywait(&this->sem_items_ready);
									} else {
										vm_sem_wait(&this->sem_items_ready);
									}
								}
								unsigned int wait_counter = 0;
								while(this->active_threads_for_batch > 0) {
									extern unsigned int opt_sip_batch_sync_usleep;
									BATCH_SYNC_WAIT(opt_sip_batch_sync_usleep, &wait_counter);
								}
								while(sem_trywait(&this->sem_items_ready) == 0);
							} else {
								unsigned int wait_counter = 0;
								while(this->active_threads_for_batch > 0) {
									if(completed < count &&
									   this->items_flag[completed] != 0) {
										packet_s_process *packetS = batch->batch[completed];
										if(packetS->call || packetS->call_created) {
											++completed;
											wait_counter = 0;
											continue;
										}
									}
									extern unsigned int opt_sip_batch_sync_usleep;
									BATCH_SYNC_WAIT(opt_sip_batch_sync_usleep, &wait_counter);
								}
							}
						} else {
							for(unsigned batch_index = 0;
							    batch_index < count / (_next_threads_count + 1);
							    batch_index++) {
								packet_s_process *packetS = batch->batch[batch_index];
								if(packetS->typeContentIsSip()) {
									this->process_findSipCall(&packetS);
								}
							}
						}
						if(!_process_only_in_next_threads) {
							if(opt_preprocess_packets_next_thread_sem_sync == 2) {
								for(int i = 0; i < _next_threads_count; i++) {
									vm_sem_wait(&this->next_threads[i].sem_done);
								}
							} else {
								unsigned int wait_counter = 0;
								while(this->active_threads_for_batch > 0) {
									extern unsigned int opt_sip_batch_sync_usleep;
									BATCH_SYNC_WAIT(opt_sip_batch_sync_usleep, &wait_counter);
								}
							}
						}
						for(unsigned batch_index = 0; batch_index < count; batch_index++) {
							if(sverb.sniffer_threads_ext > 1 && thread_data) {
								thread_data->inc_packets_out(tm_caplen[batch_index]);
							}
							packet_s_process *packetS = batch->batch[batch_index];
							if(packetS->typeContentIsSip()) {
								if(!packetS->call) {
									this->process_findSipCall(&packetS);
								}
								this->process_createSipCall(&packetS);
							} else if(if_unlikely(packetS->typeContentIsIpFixQos())) {
								this->process_findIpfixQosCall(&packetS);
							} else if(if_unlikely(packetS->typeContentIsHepLog())) {
								this->process_findHepLogCall(&packetS);
							}
							this->_process_FIND_CALL_push(packetS);
						}
					}
				} else {
					for(unsigned batch_index = 0; batch_index < count; batch_index++) {
						if(sverb.sniffer_threads_ext > 1 && thread_data) {
							thread_data->inc_packets_out(tm_caplen[batch_index]);
						}
						this->process_FIND_CALL(batch->batch[batch_index]);
					}
				}
				if(opt_preprocess_packets_qring_force_push || opt_pipeline_v2) {
					preProcessPacket[ppt_pp_process_call]->push_batch();
					preProcessPacket[ppt_pp_sip_other]->push_batch();
				}
				#if RQUEUE_SAFE
					if(batch_length_high_traffic_need && batch->max_count < opt_batch_length_sip_high_traffic) {
						batch->realloc(opt_batch_length_sip_high_traffic);
					}
					__SYNC_NULL(batch->count);
					__SYNC_NULL(batch->used);
				#else
					batch->count = 0;
					batch->used = 0;
				#endif
			}
		} else if(this->typePreProcessThread == ppt_pp_process_call) {
			if(ATOMIC_LOAD(this->qring[this->readit]->used) == 1) {
				exists_used = true;
				__sync_synchronize();
				batch = this->qring[this->readit];
				unsigned count = batch->count;
				u_int32_t *tm_caplen = NULL;
				if(if_unlikely(sverb.sniffer_threads_ext > 1 && thread_data)) {
					tm_caplen = this->ensure_tm_caplen_buf(count);
					for(unsigned batch_index = 0; batch_index < count; batch_index++) {
						tm_caplen[batch_index] = batch->batch[batch_index]->header_pt->caplen;
						thread_data->inc_packets_in(tm_caplen[batch_index]);
					}
				}
				u_int32_t last_time_s = count > 0 ? batch->batch[count - 1]->getTime_s() : 0;
				nat_aliases_default.lock();
				if(this->next_threads[0].thread_handle) {
					unsigned completed = 0;
					int _next_threads_count = this->next_threads_count;
					bool _process_only_in_next_threads = _next_threads_count > 1;
					int thread_index_modulo = _process_only_in_next_threads ? _next_threads_count : _next_threads_count + 1;
					memset((void*)this->items_flag, 0, count * sizeof(this->items_flag[0]));
					for(unsigned batch_index = 0; batch_index < count; batch_index++) {
						packet_s_process *packetS = batch->batch[batch_index];
						if(packetS->typeContentIsSip()) {
							Call *call = packetS->call ? packetS->call : packetS->call_created;
							this->items_thread_index[batch_index] = call ? call->id.counter % thread_index_modulo : -1;
						} else {
							this->items_thread_index[batch_index] = 0;
						}
					}
					__SYNC_SET_TO(this->active_threads_for_batch, _next_threads_count);
					for(int i = 0; i < _next_threads_count; i++) {
						this->next_threads[i].next_data.null();
						if(_process_only_in_next_threads) {
							this->next_threads[i].next_data.start = 0;
							this->next_threads[i].next_data.end = count;
							this->next_threads[i].next_data.skip = 1;
							this->next_threads[i].next_data.thread_index = i;
						} else {
							this->next_threads[i].next_data.start = 0;
							this->next_threads[i].next_data.end = count;
							this->next_threads[i].next_data.skip = 1;
							this->next_threads[i].next_data.thread_index = i + 1;
						}
						this->next_threads[i].next_data.batch = batch->batch;
						this->next_threads[i].next_data.signal_done = !_process_only_in_next_threads;
						this->next_threads[i].next_data.processing = 1;
						if(opt_preprocess_packets_next_thread_sem_sync) {
							sem_post(&this->next_threads[i].sem_sync);
						} else {
							this->next_threads[i].next_data.data_ready = 1;
						}
					}
					if(_process_only_in_next_threads) {
						if(opt_preprocess_packets_next_thread_sem_sync == 2 && opt_use_sem_items_ready) {
							while(completed < count) {
								if(this->items_flag[completed] != 0) {
									if(sverb.sniffer_threads_ext > 1 && thread_data) {
										thread_data->inc_packets_out(tm_caplen[completed]);
									}
									++completed;
									sem_trywait(&this->sem_items_ready);
								} else {
									vm_sem_wait(&this->sem_items_ready);
								}
							}
							unsigned int wait_counter = 0;
							while(this->active_threads_for_batch > 0) {
								extern unsigned int opt_sip_batch_sync_usleep;
								BATCH_SYNC_WAIT(opt_sip_batch_sync_usleep, &wait_counter);
							}
							while(sem_trywait(&this->sem_items_ready) == 0);
						} else {
							unsigned int wait_counter = 0;
							while(this->active_threads_for_batch > 0) {
								if(completed < count &&
								   this->items_flag[completed] != 0) {
									if(sverb.sniffer_threads_ext > 1 && thread_data) {
										thread_data->inc_packets_out(tm_caplen[completed]);
									}
									++completed;
									wait_counter = 0;
								} else {
									extern unsigned int opt_sip_batch_sync_usleep;
									BATCH_SYNC_WAIT(opt_sip_batch_sync_usleep, &wait_counter);
								}
							}
						}
					} else {
						if(_next_threads_count > 0) {
							for(unsigned batch_index = 0; batch_index < count; batch_index++) {
								if(this->items_thread_index[batch_index] == 0) {
									if(sverb.sniffer_threads_ext > 1 && thread_data) {
										thread_data->inc_packets_out(tm_caplen[batch_index]);
									}
									this->process_PROCESS_CALL(batch->batch[batch_index], 0, false, true);
								}
							}
						} else {
							for(unsigned batch_index = 0; batch_index < count; batch_index++) {
								if(sverb.sniffer_threads_ext > 1 && thread_data) {
									thread_data->inc_packets_out(tm_caplen[batch_index]);
								}
								this->process_PROCESS_CALL(batch->batch[batch_index], 0, false, true);
							}
						}
					}
					if(!_process_only_in_next_threads) {
						if(opt_preprocess_packets_next_thread_sem_sync == 2) {
							for(int i = 0; i < _next_threads_count; i++) {
								vm_sem_wait(&this->next_threads[i].sem_done);
							}
						} else {
							unsigned int wait_counter = 0;
							while(this->active_threads_for_batch > 0) {
								extern unsigned int opt_sip_batch_sync_usleep;
								BATCH_SYNC_WAIT(opt_sip_batch_sync_usleep, &wait_counter);
							}
						}
					}
				} else {
					for(unsigned batch_index = 0; batch_index < count; batch_index++) {
						if(sverb.sniffer_threads_ext > 1 && thread_data) {
							thread_data->inc_packets_out(tm_caplen[batch_index]);
						}
						this->process_PROCESS_CALL(batch->batch[batch_index], 0, false, true);
					}
				}
				nat_aliases_default.unlock();
				#if RQUEUE_SAFE
					if(batch_length_high_traffic_need && batch->max_count < opt_batch_length_sip_high_traffic) {
						batch->realloc(opt_batch_length_sip_high_traffic);
					}
					__SYNC_NULL(batch->count);
					__SYNC_NULL(batch->used);
				#else
					batch->count = 0;
					batch->used = 0;
				#endif
				if(!opt_t2_boost_ht_cleanup_calls) {
					_process_packet__cleanup_calls(NULL, last_time_s, __FILE__, __LINE__);
				}
				if(!opt_t2_boost_ht_hash_queue && hash_modify_queue_length_ms) {
					calltable->applyHashModifyQueue(true);
				}
			}
		} else if(this->typePreProcessThread == ppt_pp_register) {
			if(ATOMIC_LOAD(this->qring[this->readit]->used) == 1) {
				exists_used = true;
				__sync_synchronize();
				batch = this->qring[this->readit];
				unsigned count = batch->count;
				u_int32_t *tm_caplen = NULL;
				if(if_unlikely(sverb.sniffer_threads_ext > 1 && thread_data)) {
					tm_caplen = this->ensure_tm_caplen_buf(count);
					for(unsigned batch_index = 0; batch_index < count; batch_index++) {
						tm_caplen[batch_index] = batch->batch[batch_index]->header_pt->caplen;
						thread_data->inc_packets_in(tm_caplen[batch_index]);
					}
				}
				u_int32_t last_time_s = count > 0 ? batch->batch[count - 1]->getTime_s() : 0;
				if(this->next_threads[0].thread_handle) {
					unsigned completed = 0;
					int _next_threads_count = this->next_threads_count;
					bool _process_only_in_next_threads = _next_threads_count > 1;
					int thread_index_modulo = _process_only_in_next_threads ? _next_threads_count : _next_threads_count + 1;
					memset((void*)this->items_flag, 0, count * sizeof(this->items_flag[0]));
					for(unsigned batch_index = 0; batch_index < count; batch_index++) {
						this->items_thread_index[batch_index] = batch->batch[batch_index]->get_callid_hash() % thread_index_modulo;
					}
					__SYNC_SET_TO(this->active_threads_for_batch, _next_threads_count);
					for(int i = 0; i < _next_threads_count; i++) {
						this->next_threads[i].next_data.null();
						if(_process_only_in_next_threads) {
							this->next_threads[i].next_data.start = 0;
							this->next_threads[i].next_data.end = count;
							this->next_threads[i].next_data.skip = 1;
							this->next_threads[i].next_data.thread_index = i;
						} else {
							this->next_threads[i].next_data.start = 0;
							this->next_threads[i].next_data.end = count;
							this->next_threads[i].next_data.skip = 1;
							this->next_threads[i].next_data.thread_index = i + 1;
						}
						this->next_threads[i].next_data.batch = batch->batch;
						this->next_threads[i].next_data.signal_done = !_process_only_in_next_threads;
						this->next_threads[i].next_data.processing = 1;
						if(opt_preprocess_packets_next_thread_sem_sync) {
							sem_post(&this->next_threads[i].sem_sync);
						} else {
							this->next_threads[i].next_data.data_ready = 1;
						}
					}
					if(_process_only_in_next_threads) {
						if(opt_preprocess_packets_next_thread_sem_sync == 2 && opt_use_sem_items_ready) {
							while(completed < count) {
								if(this->items_flag[completed] != 0) {
									if(sverb.sniffer_threads_ext > 1 && thread_data) {
										thread_data->inc_packets_out(tm_caplen[completed]);
									}
									++completed;
									sem_trywait(&this->sem_items_ready);
								} else {
									vm_sem_wait(&this->sem_items_ready);
								}
							}
							unsigned int wait_counter = 0;
							while(this->active_threads_for_batch > 0) {
								extern unsigned int opt_sip_batch_sync_usleep;
								BATCH_SYNC_WAIT(opt_sip_batch_sync_usleep, &wait_counter);
							}
							while(sem_trywait(&this->sem_items_ready) == 0);
						} else {
							unsigned int wait_counter = 0;
							while(this->active_threads_for_batch > 0) {
								if(completed < count &&
								   this->items_flag[completed] != 0) {
									if(sverb.sniffer_threads_ext > 1 && thread_data) {
										thread_data->inc_packets_out(tm_caplen[completed]);
									}
									++completed;
									wait_counter = 0;
								} else {
									extern unsigned int opt_sip_batch_sync_usleep;
									BATCH_SYNC_WAIT(opt_sip_batch_sync_usleep, &wait_counter);
								}
							}
						}
					} else {
						for(unsigned batch_index = 0; batch_index < count; batch_index++) {
							if(this->items_thread_index[batch_index] == 0) {
								if(sverb.sniffer_threads_ext > 1 && thread_data) {
									thread_data->inc_packets_out(tm_caplen[batch_index]);
								}
								this->process_REGISTER(batch->batch[batch_index]);
							}
						}
					}
					if(!_process_only_in_next_threads) {
						if(opt_preprocess_packets_next_thread_sem_sync == 2) {
							for(int i = 0; i < _next_threads_count; i++) {
								vm_sem_wait(&this->next_threads[i].sem_done);
							}
						} else {
							unsigned int wait_counter = 0;
							while(this->active_threads_for_batch > 0) {
								extern unsigned int opt_sip_batch_sync_usleep;
								BATCH_SYNC_WAIT(opt_sip_batch_sync_usleep, &wait_counter);
							}
						}
					}
				} else {
					for(unsigned batch_index = 0; batch_index < count; batch_index++) {
						if(sverb.sniffer_threads_ext > 1 && thread_data) {
							thread_data->inc_packets_out(tm_caplen[batch_index]);
						}
						this->process_REGISTER(batch->batch[batch_index]);
					}
				}
				#if RQUEUE_SAFE
					if(batch_length_high_traffic_need && batch->max_count < opt_batch_length_sip_high_traffic) {
						batch->realloc(opt_batch_length_sip_high_traffic);
					}
					__SYNC_NULL(batch->count);
					__SYNC_NULL(batch->used);
				#else
					batch->count = 0;
					batch->used = 0;
				#endif
				if(!opt_t2_boost_ht_cleanup_registers) {
					_process_packet__cleanup_registers(NULL, last_time_s);
				}
			}
		} else {
			if(ATOMIC_LOAD(this->qring[this->readit]->used) == 1) {
				exists_used = true;
				__sync_synchronize();
				batch = this->qring[this->readit];
				unsigned count = batch->count;
				if(sverb.sniffer_threads_ext > 1 && thread_data) {
					for(unsigned batch_index = 0; batch_index < count; batch_index++) {
						thread_data->inc_packets_in(batch->batch[batch_index]->header_pt->caplen);
					}
				}
				switch(this->typePreProcessThread) {
				case ppt_sip:
					this->process_batch_direct<ppt_sip>(batch, count);
					{
						extern bool opt_sip_tcp_reassembly_ext;
						extern int opt_sip_tcp_reassembly_ext_quick_mod;
						if(opt_sip_tcp_reassembly_ext && (opt_sip_tcp_reassembly_ext_quick_mod & 2)) {
							extern TcpReassembly *tcpReassemblySipExt;
							if(tcpReassemblySipExt) {
								tcpReassemblySipExt->cleanup_simple();
							}
						}
					}
					break;
				case ppt_extend:
					this->process_batch_direct<ppt_extend>(batch, count);
					break;
				case ppt_pp_find_call:
					this->process_batch_direct<ppt_pp_find_call>(batch, count);
					break;
				case ppt_pp_process_call:
					this->process_batch_direct<ppt_pp_process_call>(batch, count);
					break;
				case ppt_pp_register:
					this->process_batch_direct<ppt_pp_register>(batch, count);
					break;
				case ppt_pp_sip_other:
					this->process_batch_direct<ppt_pp_sip_other>(batch, count);
					break;
				case ppt_pp_diameter:
					this->process_batch_direct<ppt_pp_diameter>(batch, count);
					break;
				case ppt_pp_rtp:
					this->process_batch_direct<ppt_pp_rtp>(batch, count);
					break;
				case ppt_pp_other:
					this->process_batch_direct<ppt_pp_other>(batch, count);
					break;
				default:
					break;
				}
				#if RQUEUE_SAFE
					if(batch_length_high_traffic_need && batch->max_count < opt_batch_length_sip_high_traffic) {
						batch->realloc(opt_batch_length_sip_high_traffic);
					}
					__SYNC_NULL(batch->count);
					__SYNC_NULL(batch->used);
				#else
					batch->count = 0;
					batch->used = 0;
				#endif
			}
		}
		if(exists_used) {
			__SYNC_INCR(this->readit, this->qring_length);
			this->wake_free.notify();
			need_flush_downstream = true;
			if(if_unlikely(periodic_flush)) {
				u_int64_t now_ms = getTimeMS_rdtsc();
				if(now_ms >= last_periodic_flush_ms + 50) {
					this->flushDownstream();
					last_periodic_flush_ms = now_ms;
				}
			}
		} else if(!exists_used_direct_rtp) {
			if(this->outThreadState == 1) {
				this->flushDownstream();
				break;
			}
			volatile int *used_ptr = this->typePreProcessThread == ppt_detach_x ? &this->qring_detach_x[this->readit]->used :
						 this->typePreProcessThread == ppt_detach   ? &this->qring_detach[this->readit]->used :
											      &this->qring[this->readit]->used;
			for(int sp = 0; sp < 16 && ATOMIC_LOAD(*used_ptr) != 1; sp++) {
				__ASM_PAUSE;
			}
			if(ATOMIC_LOAD(*used_ptr) != 1 && !this->term_preProcess && this->outThreadState != 1) {
				extern unsigned int opt_push_batch_limit_ms;
				unsigned int timeout_us = need_flush_downstream ?
					(opt_push_batch_limit_ms ? opt_push_batch_limit_ms * 1000U : 10000U) :
					50000U;
				uint32_t wake_tok = this->wake_filled.prepare_sleep();
				if(ATOMIC_LOAD(*used_ptr) != 1 && !this->term_preProcess && this->outThreadState != 1) {
					this->wake_filled.sleep_if_marked(wake_tok, timeout_us);
				} else {
					this->wake_filled.cancel_sleep();
				}
				if(ATOMIC_LOAD(*used_ptr) != 1 && (need_flush_downstream || periodic_flush)) {
					this->flushDownstream();
					need_flush_downstream = false;
					if(periodic_flush) {
						last_periodic_flush_ms = getTimeMS_rdtsc();
					}
				}
			}
		}
	}
	VM_ATOMIC_STORE_RELEASE(this->outThreadState, 0);
	this->wake_free.notify_all();
	syslog(LOG_NOTICE, "stop PreProcessPacket out thread %s/%i", this->getNameTypeThread().c_str(), this->outThreadId);
	return(NULL);
}

void PreProcessPacket::flushDownstream() {
	switch(this->typePreProcessThread) {
	case ppt_detach_x:
		preProcessPacket[ppt_detach]->push_batch();
		break;
	case ppt_detach:
		preProcessPacket[ppt_sip]->push_batch();
		if(opt_t2_boost_direct_rtp) {
			if(use_sip_rtp_sync() && processRtpPacketHash) {
				processRtpPacketHash->push_batch();
			} else {
				preProcessPacket[ppt_pp_rtp]->push_batch();
			}
		}
		break;
	case ppt_sip:
		preProcessPacket[ppt_extend]->push_batch();
		if(opt_t2_boost && !opt_t2_boost_direct_rtp) {
			preProcessPacket[ppt_pp_rtp]->push_batch();
		}
		preProcessPacket[ppt_pp_other]->push_batch();
		break;
	case ppt_extend:
		preProcessPacket[ppt_pp_find_call]->push_batch();
		preProcessPacket[ppt_pp_register]->push_batch();
		preProcessPacket[ppt_pp_diameter]->push_batch();
		if(!opt_t2_boost && !opt_t2_boost_direct_rtp) {
			preProcessPacket[ppt_pp_rtp]->push_batch();
		}
		if(opt_t2_boost && preProcessPacketCallX_state == PreProcessPacket::callx_find &&
		   preProcessPacketCallFindX[0]->isActiveOutThread()) {
			for(int i = 0; i < preProcessPacketCallX_count; i++) {
				preProcessPacketCallFindX[i]->push_batch();
			}
		}
		break;
	case ppt_pp_find_call:
		preProcessPacket[ppt_pp_process_call]->push_batch();
		preProcessPacket[ppt_pp_sip_other]->push_batch();
		break;
	case ppt_pp_process_call:
		if(!opt_t2_boost_ht_cleanup_calls) {
			_process_packet__cleanup_calls(NULL, 0, __FILE__, __LINE__);
		}
		if(!opt_t2_boost_ht_hash_queue && hash_modify_queue_length_ms) {
			calltable->applyHashModifyQueue(true);
		}
		break;
	case ppt_pp_register:
		if(!opt_t2_boost_ht_cleanup_registers) {
			_process_packet__cleanup_registers(NULL);
		}
		break;
	case ppt_pp_sip_other:
		break;
	case ppt_pp_diameter:
		break;
	case ppt_pp_rtp:
		if(rtp_delay_queue__use) {
			if(rtp_delay_queue_push_item) {
				if(rtp_delay_queue_push_item->count > 0) {
					rtp_delay_queue_push_item->batch_time_ms = getTimeMS_rdtsc();
					rtp_delay_queue.push(rtp_delay_queue_push_item);
					rtp_delay_queue_last_time = rtp_delay_queue_push_item->batch[rtp_delay_queue_push_item->count - 1]->getTimeUS();
				} else {
					delete rtp_delay_queue_push_item;
				}
				rtp_delay_queue_push_item = NULL;
			}
			_drain_expired_from_internal_rtp_delay_queue();
		}
		if(processRtpPacketHash) {
			processRtpPacketHash->push_batch();
		} else if(!opt_t2_boost) {
			if(rtp_threads) {
				extern int num_threads_max;
				for(int i = 0; i < num_threads_max; i++) {
					if(rtp_threads[i].threadId) {
						rtp_threads[i].push_batch();
					}
				}
			}
		}
		break;
	case ppt_pp_other:
		_process_packet__cleanup_ss7(NULL);
		break;
	case ppt_end_base:
		break;
	}
}

void PreProcessPacket::createNextThread() {
	if(!(this->next_threads_count < MAX_PRE_PROCESS_PACKET_NEXT_THREADS &&
	     (get_opt_pre_process_packets_next_thread_max() <= 0 || this->next_threads_count < get_opt_pre_process_packets_next_thread_max()))) {
		return;
	}
	this->next_threads[this->next_threads_count].null();
	this->next_threads[this->next_threads_count].sem_init();
	arg_next_thread *arg = new FILE_LINE(0) arg_next_thread;
	arg->preProcessPacket = this;
	arg->next_thread_id = this->next_threads_count + 1;
	vm_pthread_create(("pre process next - " + getNameTypeThread()).c_str(),
			  &this->next_threads[this->next_threads_count].thread_handle, NULL, _PreProcessPacket_nextThreadFunction, arg, __FILE__, __LINE__);
	while(!this->next_threads[this->next_threads_count].thread_id) {
		extern unsigned int opt_sip_batch_usleep;
		if(opt_sip_batch_usleep) {
			USLEEP(opt_sip_batch_usleep);
		} else {
			__ASM_PAUSE;
		}
	}
	__SYNC_INC(this->next_threads_count);
}

void PreProcessPacket::termNextThread() {
	if(!(this->next_threads_count > 0 &&
	     (get_opt_pre_process_packets_next_thread() <= 0 || this->next_threads_count > get_opt_pre_process_packets_next_thread()))) {
		return;
	}
	__SYNC_DEC(this->next_threads_count);
	this->next_threads[this->next_threads_count].terminate = true;
	if(this->next_threads[this->next_threads_count].sem_sync_inited) {
		sem_post(&this->next_threads[this->next_threads_count].sem_sync);
	}
	pthread_join(this->next_threads[this->next_threads_count].thread_handle, NULL);
	this->next_threads[this->next_threads_count].sem_term();
	this->next_threads[this->next_threads_count].null();
}

void PreProcessPacket::processNextAction(packet_s_process *packetS) {
	switch(packetS->next_action) {
	case _ppna_push_to_extend:
		preProcessPacket[ppt_extend]->push_packet(packetS);
		return;
	case _ppna_push_to_rtp:
		if(opt_t2_boost_direct_rtp) {
			packetS->next_action = _ppna_destroy;
		} else {
			preProcessPacket[ppt_pp_rtp]->push_packet(packetS);
			return;
		}
		break;
	case _ppna_push_to_other:
		preProcessPacket[ppt_pp_other]->push_packet(packetS);
		return;
	}
	if(packetS->__type == _t_packet_s_process && packetS->child_packets) {
		if(packetS->child_packets_type == packet_s_process::_tchp_packet) {
			processNextAction((packet_s_process*)packetS->child_packets);
		} else {
			for(list<packet_s_process*>::iterator iter = ((list<packet_s_process*>*)packetS->child_packets)->begin(); 
			    iter != ((list<packet_s_process*>*)packetS->child_packets)->end(); 
			    iter++) {
				processNextAction(*iter);
			}
		}
	}
	if(packetS->next_action == _ppna_destroy) {
		PACKET_S_PROCESS_DESTROY(&packetS);
	}
}

void PreProcessPacket::push_batch_nothread() {
	switch(this->typePreProcessThread) {
	case ppt_detach_x:
		break;
	case ppt_detach:
		if(!preProcessPacket[ppt_sip]->outThreadState) {
			preProcessPacket[ppt_sip]->push_batch();
		}
		break;
	case ppt_sip:
		if(!preProcessPacket[ppt_extend]->outThreadState) {
			preProcessPacket[ppt_extend]->push_batch();
		}
		if(opt_t2_boost && !opt_t2_boost_direct_rtp) {
			if(!preProcessPacket[ppt_pp_rtp]->outThreadState) {
				preProcessPacket[ppt_pp_rtp]->push_batch();
			}
		}
		if(!preProcessPacket[ppt_pp_other]->outThreadState) {
			preProcessPacket[ppt_pp_other]->push_batch();
		}
		break;
	case ppt_extend:
		if(opt_pipeline_v2 || !preProcessPacket[ppt_pp_find_call]->outThreadState) {
			preProcessPacket[ppt_pp_find_call]->push_batch();
		}
		if(opt_pipeline_v2 || !preProcessPacket[ppt_pp_register]->outThreadState) {
			preProcessPacket[ppt_pp_register]->push_batch();
		}
		if(opt_pipeline_v2 || !preProcessPacket[ppt_pp_diameter]->outThreadState) {
			preProcessPacket[ppt_pp_diameter]->push_batch();
		}
		if(!opt_t2_boost && !opt_t2_boost_direct_rtp) {
			if(!preProcessPacket[ppt_pp_rtp]->outThreadState) {
				preProcessPacket[ppt_pp_rtp]->push_batch();
			}
		}
		if(opt_t2_boost && preProcessPacketCallX_state == PreProcessPacket::callx_find) {
			for(int i = 0; i < preProcessPacketCallX_count; i++) {
				if(!preProcessPacketCallFindX[i]->outThreadState) {
					preProcessPacketCallFindX[i]->push_batch();
				}
			}
		}
		break;
	case ppt_pp_find_call:
		if(!preProcessPacket[ppt_pp_process_call]->outThreadState) {
			preProcessPacket[ppt_pp_process_call]->push_batch();
		}
		if(!preProcessPacket[ppt_pp_sip_other]->outThreadState) {
			preProcessPacket[ppt_pp_sip_other]->push_batch();
		}
		break;
	case ppt_pp_process_call:
		if(!opt_t2_boost_ht_cleanup_calls) {
			_process_packet__cleanup_calls(NULL, 0, __FILE__, __LINE__);
		}
		break;
	case ppt_pp_register:
		if(!opt_t2_boost_ht_cleanup_registers) {
			_process_packet__cleanup_registers(NULL);
		}
		break;
	case ppt_pp_sip_other:
		break;
	case ppt_pp_diameter:
		break;
	case ppt_pp_rtp:
		if(processRtpPacketHash) {
			processRtpPacketHash->push_batch();
		} else if(!opt_t2_boost) {
			if(rtp_threads) {
				extern int num_threads_max;
				for(int i = 0; i < num_threads_max; i++) {
					if(rtp_threads[i].threadId) {
						rtp_threads[i].push_batch();
					}
				}
			}
		}
		break;
	case ppt_pp_other:
		_process_packet__cleanup_ss7(NULL);
		break;
	case ppt_end_base:
		break;
	}
}

void PreProcessPacket::preparePstatData(int nextThreadIndexPlus, int pstatDataIndex) {
	int thread_id = nextThreadIndexPlus ? this->next_threads[nextThreadIndexPlus - 1].thread_id : this->outThreadId;
	if(thread_id) {
		pstat_data (*thread_pstat_data)[2] = nextThreadIndexPlus ? this->next_threads[nextThreadIndexPlus - 1].thread_pstat_data : this->threadPstatData;
		if(thread_pstat_data[pstatDataIndex][0].cpu_total_time) {
			thread_pstat_data[pstatDataIndex][1] = thread_pstat_data[pstatDataIndex][0];
		}
		pstat_get_data(thread_id, thread_pstat_data[pstatDataIndex]);
	}
}

double PreProcessPacket::getCpuUsagePerc(int nextThreadIndexPlus, int pstatDataIndex, bool preparePstatData) {
	++getCpuUsagePerc_counter;
	if(this->isActiveOutThread()) {
		if(preparePstatData) {
			this->preparePstatData(nextThreadIndexPlus, pstatDataIndex);
		}
		int thread_id = nextThreadIndexPlus ? this->next_threads[nextThreadIndexPlus - 1].thread_id : this->outThreadId;
		if(thread_id) {
			double ucpu_usage, scpu_usage;
			pstat_data (*thread_pstat_data)[2] = nextThreadIndexPlus ? this->next_threads[nextThreadIndexPlus - 1].thread_pstat_data : this->threadPstatData;
			if(thread_pstat_data[pstatDataIndex][0].cpu_total_time && thread_pstat_data[pstatDataIndex][1].cpu_total_time) {
				pstat_calc_cpu_usage_pct(
					&thread_pstat_data[pstatDataIndex][0], &thread_pstat_data[pstatDataIndex][1],
					&ucpu_usage, &scpu_usage);
				return(ucpu_usage + scpu_usage);
			}
		}
	}
	return(-1);
}

void PreProcessPacket::terminate() {
	this->term_preProcess = true;
	this->wake_filled.notify_all();
	this->wake_free.notify_all();
	g_sip_rtp_sync.wake.notify_all();
	unsigned int usleepCounter = 0;
	while(this->outThreadState) {
		USLEEP_C(10, usleepCounter++);
	}
	this->out_thread_handle = 0;
	for(int i = 0; i < this->next_threads_count; i++) {
		if(this->next_threads[i].thread_handle) {
			this->next_threads[i].terminate = true;
			if(this->next_threads[i].sem_sync_inited) {
				sem_post(&this->next_threads[i].sem_sync);
			}
			pthread_join(this->next_threads[i].thread_handle, NULL);
			this->next_threads[i].sem_term();
			this->next_threads[i].null();
		}
	}
}

void PreProcessPacket::addNextThread() {
	if(this->next_threads_count < MAX_PRE_PROCESS_PACKET_NEXT_THREADS &&
	   (get_opt_pre_process_packets_next_thread_max() <= 0 || this->next_threads_count < get_opt_pre_process_packets_next_thread_max())) {
		this->next_threads_count_mod = 1;
	}
}

void PreProcessPacket::removeNextThread() {
	if(this->next_threads_count > 0 &&
	   (get_opt_pre_process_packets_next_thread() <= 0 || this->next_threads_count > get_opt_pre_process_packets_next_thread())) {
		this->next_threads_count_mod = -1;
	}
}

void PreProcessPacket::process_SIP(packet_s_process *packetS, bool parallel_threads) {
	#if DEBUG_INVITE_TRACE
	if(packetS->_datalen > 6 && !memcmp(packetS->data_(), "INVITE", 6)) {
		string dump_data(packetS->data_(), packetS->_datalen);
		find_and_replace(dump_data, CR_STR, CR_STR_ESC);
		find_and_replace(dump_data, LF_STR, LF_STR_ESC);
		static int c = 0;
		cout << " *** INVITE / PreProcessPacket::process_SIP " << (++c) << " : " << dump_data << endl;
	}
	#endif
	#if EXPERIMENTAL_SEPARATE_PROCESSSING
	if(separate_processing() == cSeparateProcessing::_rtp) {
		if(parallel_threads) {
			packetS->next_action = _ppna_destroy;
		} else {
			PACKET_S_PROCESS_DESTROY(&packetS);
		}
		return;
	}
	#endif
	#if EXPERIMENTAL_T2_STOP_IN_PROCESS_SIP
		packetS->next_action = _ppna_destroy;
		return;
	#endif
	#if DEBUG_PACKET_DELAY_TEST
	int64_t system_time_ms = getTimeMS_rdtsc();
	int64_t system_time_ms_2 = getTimeMS();
	int64_t packet_time_ms = packetS->getTimeUS() / 1000;
	if(abs(system_time_ms - packet_time_ms) > DEBUG_PACKET_DELAY_TEST) {
		cout << " *process_SIP* "
		     << (packetS->block_store ? packetS->block_store->ifname : "--") << ", " 
		     << system_time_ms - packet_time_ms << ", "
		     << system_time_ms_2 - packet_time_ms << endl;
	}
	#endif
	
	#if INVITE_COUNTERS
	extern vmIP invite_counters_ip_src;
	extern vmIP invite_counters_ip_dst;
	extern volatile u_int64_t counter_4_process_sip;
	if((!invite_counters_ip_src.isSet() || invite_counters_ip_src == packetS->saddr_()) &&
	   (!invite_counters_ip_dst.isSet() || invite_counters_ip_dst == packetS->daddr_()) &&
	   packetS->datalen_() > 6 && !strncasecmp(packetS->data_(), "INVITE", 6)) {
		ATOMIC_INC_RELAXED(counter_4_process_sip);
	}
	#endif
	
	if(!opt_t2_boost_direct_rtp && !parallel_threads) {
		++counter_all_packets;
	}
	bool isSip = false;
	bool isMgcp = false;
	bool isDiameter = false;
	bool isIpfixQos = false;
	bool isHepLog = false;
	bool rtp = false;
	bool other = false;
	packetS->blockstore_addflag(11 /*pb lock flag*/);
	if(packetS->need_sip_process) {
	 
		#if DEBUG_PACKET_COUNT
		__SYNC_INC(__xc_sip);
		#endif
	 
		packetS->init2();
		packetS->next_action = parallel_threads ? _ppna_set : _ppna_na;
		if(check_sip(packetS->data_(), packetS->datalen_(), NULL, packetS->pflags.get_tcp())) {
			packetS->blockstore_addflag(12 /*pb lock flag*/);
			isSip = true;
		} else if(packetS->pflags.is_mgcp() && check_mgcp(packetS->data_(), packetS->datalen_())) {
			//packetS->blockstore_addflag(12 /*pb lock flag*/);
			isMgcp = true;
		} else if(packetS->pflags.is_diameter() && check_diameter((u_char*)packetS->data_(), packetS->datalen_())) {
			//packetS->blockstore_addflag(12 /*pb lock flag*/);
			isDiameter = true;
		} else if(packetS->pflags.is_ipfix_qos()) {
			isIpfixQos = true;
		} else if(packetS->pflags.is_hep_log()) {
			isHepLog = true;
		}
		if(packetS->pflags.get_tcp()) {
			extern int opt_sip_tcp_reassembly_ext_quick_mod;
			packetS->blockstore_addflag(13 /*pb lock flag*/);
			if(packetS->pflags.is_skinny()) {
				// call process_skinny before tcp reassembly - TODO !
				this->process_skinny(&packetS);
			} else if(packetS->pflags.is_mgcp() && isMgcp) {
				// call process_mgcp before tcp reassembly - TODO !
				this->process_mgcp(&packetS);
			} else if(packetS->pflags.is_diameter()) {
				tcpReassemblyDiameter->push_tcp(packetS->header_pt, packetS->header_ip_(), (u_char*)packetS->packet, packetS->_packet_alloc_type,
								packetS->block_store, packetS->block_store_index, packetS->_blockstore_lock,
								packetS->handle_index, packetS->dlt, packetS->sensor_id_(), packetS->sensor_ip, packetS->pid,
								this, packetS, isDiameter);
				packetS->_packet_alloc_type = _t_packet_alloc_na;
				packetS->_blockstore_lock = false;
				if(packetS->next_action == _ppna_set) {
					packetS->next_action = _ppna_destroy;
				} else {
					PACKET_S_PROCESS_DESTROY(&packetS);
				}
			} else if(no_sip_reassembly() || packetS->pflags.is_ssl() || packetS->pflags.get_tcp() == 2) {
				if(isSip) {
					this->process_parseSipData(&packetS, NULL);
				} else {
					if(packetS->next_action == _ppna_set) {
						packetS->next_action = _ppna_destroy;
					} else {
						PACKET_S_PROCESS_DESTROY(&packetS);
					}
				}
			} else if((opt_sip_tcp_reassembly_ext_quick_mod & 1) &&
				  (!packetS->datalen_() ||
				   (isSip && TcpReassemblySip::checkSip((u_char*)packetS->data_(), packetS->datalen_(), TcpReassemblySip::_chssm_strict | TcpReassemblySip::_chssm_content_length)))) {
				this->process_parseSipData(&packetS, NULL
							   #if DEBUG_PACKET_COUNT
							   , true
							   #endif
							   );
			} else {
				bool possibleWebSocketSip = false;
				if(!isSip && check_websocket(packetS->data_(), packetS->datalen_(), cWebSocketHeader::_chdst_na, true)) {
					cWebSocketHeader ws(packetS->data_(), packetS->datalen_());
					if(ws.isCompressed() ||
					   packetS->datalen_() - ws.getHeaderLength() < 11) {
						possibleWebSocketSip = true;
					}
				}
				extern bool opt_sip_tcp_reassembly_ext;
				extern TcpReassembly *tcpReassemblySipExt;
				if(opt_sip_tcp_reassembly_ext && tcpReassemblySipExt) {
				 
					#if DEBUG_PACKET_COUNT
					__SYNC_INC(__xc_reassembly[0]);
					#endif
				 
					tcpReassemblySipExt->push_tcp(packetS->header_pt, packetS->header_ip_(), (u_char*)packetS->packet, packetS->_packet_alloc_type,
								      packetS->block_store, packetS->block_store_index, packetS->_blockstore_lock,
								      packetS->handle_index, packetS->dlt, packetS->sensor_id_(), packetS->sensor_ip, packetS->pid,
								      this, packetS, isSip || possibleWebSocketSip);
					packetS->_packet_alloc_type = _t_packet_alloc_na;
					packetS->_blockstore_lock = false;
					if(packetS->next_action == _ppna_set) {
						packetS->next_action = _ppna_destroy;
					} else {
						PACKET_S_PROCESS_DESTROY(&packetS);
					}
				} else {
					tcpReassemblySip.processPacket(&packetS, isSip || possibleWebSocketSip, this);
				}
			}
		} else if(isSip) {
			extern bool opt_sip_only_tcp;
			if(!opt_sip_only_tcp) {
				packetS->blockstore_addflag(14 /*pb lock flag*/);
				this->process_parseSipData(&packetS, NULL);
			} else {
				if(packetS->next_action == _ppna_set) {
					packetS->next_action = _ppna_destroy;
				} else {
					PACKET_S_PROCESS_DESTROY(&packetS);
				}
			}
		} else if(isMgcp) {
			//packetS->blockstore_addflag(14 /*pb lock flag*/);
			this->process_mgcp(&packetS);
		} else if(isDiameter) {
			this->process_diameter(&packetS);
		} else if(isIpfixQos) {
			this->process_ipfix_qos(&packetS);
		} else if(isHepLog) {
			this->process_hep_log(&packetS);
		} else {
			packetS->blockstore_addflag(15 /*pb lock flag*/);
			rtp = true;
		}
	} else if(packetS->pflags.is_mrcp() || packetS->pflags.is_bfcp_tcp()) {
	 
		#if DEBUG_PACKET_COUNT
		__SYNC_INC(__xc_nosip);
		#endif
	 
		rtp = true;
	} else if(!packetS->pflags.other_processing()) {
	 
		#if DEBUG_PACKET_COUNT
		__SYNC_INC(__xc_nosip);
		#endif
	 
		packetS->blockstore_addflag(16 /*pb lock flag*/);
		rtp = true;
	} else {
	 
		#if DEBUG_PACKET_COUNT
		__SYNC_INC(__xc_nosip);
		#endif
	 
		other = true;
	}
	if(rtp) {
		packetS->blockstore_addflag(17 /*pb lock flag*/);
		if(opt_t2_boost_direct_rtp) {
			other = true;
		} else if(opt_t2_boost) {
			if(parallel_threads) {
				packetS->next_action = _ppna_push_to_rtp;
			} else {
				preProcessPacket[ppt_pp_rtp]->push_packet(packetS);
			}
		} else {
			packetS->type_content = _pptc_na;
			if(parallel_threads) {
				packetS->next_action = _ppna_push_to_extend;
			} else {
				preProcessPacket[ppt_extend]->push_packet(packetS);
			}
		}
	}
	if(other) {
		packetS->complete_sip_rtp_sync();
		packetS->init_reuse();
		packetS->blockstore_addflag(19 /*pb lock flag*/);
		if(parallel_threads) {
			packetS->next_action = _ppna_push_to_other;
		} else {
			preProcessPacket[ppt_pp_other]->push_packet(packetS);
		}
	}
}

static bool sip_body_is_sdp_slow(packet_s_process *packetS) __attribute__((noinline));
static bool sip_body_is_sdp_slow(packet_s_process *packetS) {
	unsigned long l = 0;
	char *s = gettag_sip(packetS, "\nContent-Type:", "\nc:", &l);
	if(!s || !l || l > 1023) {
		return false;
	}
	const char *sep = (const char*)memchr(s, ';', l);
	if(sep) {
		l = (unsigned long)(sep - s);
	}
	while(l && (*s == ' ' || *s == '\t')) {
		++s;
		--l;
	}
	return l >= 15 &&
	       (strncasecmp(s, "application/sdp", 15) == 0 ||
		strncasecmp(s, "multipart/mixed", 15) == 0);
}

static inline bool sip_packet_needs_rtp_sync(packet_s_process *packetS) {
	int m = packetS->sip_method;
	if(packetS->is_message() || packetS->is_register()) {
		return false;
	}
	extern u_int64_t opt_silence_detect_after_answer;
	if(opt_ignore_rtp_after_bye || opt_ignore_rtp_after_bye_confirmed ||
	   opt_ignore_rtp_after_cancel_confirmed || opt_ignore_rtp_after_response ||
	   opt_ignore_rtp_before_connect || opt_silence_detect_after_answer) {
		return true;
	}
	if(packetS->parseContents.contentLength == 0 ||
	   (packetS->parseContents.contentLength < 0 &&
	    packetS->parseContents.doubleEndLine &&
	    packetS->parseContents.doubleEndLine + packetS->parseContents.doubleEndLineSize >=
	    packetS->data_() + packetS->sipDataOffset + packetS->sipDataLen)) {
		return false;
	}
	// Fast path: standard offer/answer methods with a body almost always carry SDP;
	// avoid Content-Type header scanning (gettag_sip/strcasestr) on the hot SIP path.
	if(m == INVITE || m == RES18X || m == RES182 || m == RES2XX || m == RES2XX_INVITE ||
	   m == ACK || m == UPDATE || m == PRACK) {
		return true;
	}
	return sip_body_is_sdp_slow(packetS);
}

static bool mgcp_packet_may_have_sdp(packet_s_process *packetS) __attribute__((noinline));
static bool mgcp_packet_may_have_sdp(packet_s_process *packetS) {
	const char *data = packetS->data_();
	int datalen = packetS->datalen_();
	if(!data || datalen <= 4) {
		return false;
	}
	const char *sdp = (const char*)memmem(data, datalen, "\r\n\r\n", 4);
	if(sdp && (sdp - data) + 4 < datalen) {
		return true;
	}
	sdp = (const char*)memmem(data, datalen, "\n\n", 2);
	return sdp && (sdp - data) + 2 < datalen;
}

void PreProcessPacket::process_SIP_EXTEND(packet_s_process *packetS) {
	#if EXPERIMENTAL_T2_STOP_IN_PROCESS_SIP_EXTEND
		PACKET_S_PROCESS_PUSH_TO_STACK(&packetS, 6);
		return;
	#endif
	if(packetS->typeContentIsSip()) {
		packetS->blockstore_addflag(101 /*pb lock flag*/);
		if(!packetS->is_register()) {
			if(use_sip_rtp_sync() && sip_packet_needs_rtp_sync(packetS)) {
				packetS->mark_sip_rtp_sync();
			} else {
				packetS->complete_sip_rtp_sync();
			}
			preProcessPacket[ppt_pp_find_call]->push_packet(packetS);
		} else {
			packetS->complete_sip_rtp_sync();
			preProcessPacket[ppt_pp_register]->push_packet(packetS);
		}
	} else if(packetS->typeContentIsSkinny()) {
		packetS->blockstore_addflag(102 /*pb lock flag*/);
		if(use_sip_rtp_sync()) {
			packetS->mark_sip_rtp_sync();
		} else {
			packetS->complete_sip_rtp_sync();
		}
		preProcessPacket[ppt_pp_find_call]->push_packet(packetS);
	} else if(packetS->typeContentIsMgcp()) {
		//packetS->blockstore_addflag(102 /*pb lock flag*/);
		if(use_sip_rtp_sync() && mgcp_packet_may_have_sdp(packetS)) {
			packetS->mark_sip_rtp_sync();
		} else {
			packetS->complete_sip_rtp_sync();
		}
		preProcessPacket[ppt_pp_find_call]->push_packet(packetS);
	} else if(packetS->typeContentIsIpFixQos()) {
		//packetS->blockstore_addflag(102 /*pb lock flag*/);
		packetS->complete_sip_rtp_sync();
		preProcessPacket[ppt_pp_find_call]->push_packet(packetS);
	} else if(packetS->typeContentIsHepLog()) {
		packetS->complete_sip_rtp_sync();
		preProcessPacket[ppt_pp_find_call]->push_packet(packetS);
	} else if(packetS->typeContentIsDiameter()) {
		packetS->complete_sip_rtp_sync();
		preProcessPacket[ppt_pp_diameter]->push_packet(packetS);
	} else if(!opt_t2_boost) {
		packetS->blockstore_addflag(103 /*pb lock flag*/);
		packetS->complete_sip_rtp_sync();
		preProcessPacket[ppt_pp_rtp]->push_packet(packetS);
	}
}

void PreProcessPacket::process_FIND_CALL(packet_s_process *packetS) {
	if(packetS->typeContentIsSip()) {
		this->process_findSipCall(&packetS);
		this->process_createSipCall(&packetS);
	}
	if(packetS->typeContentIsIpFixQos()) {
		this->process_findIpfixQosCall(&packetS);
	}
	if(packetS->typeContentIsHepLog()) {
		this->process_findHepLogCall(&packetS);
	}
	_process_FIND_CALL_push(packetS);
}

void PreProcessPacket::_process_FIND_CALL_push(packet_s_process *packetS) {
	if(packetS->typeContentIsSip()) {
		int push_to_thread = -1;
		if(packetS->_findCall && packetS->call) {
			if(packetS->call->isAllocFlagOK() && !packetS->call->proc.stopProcessing) {
				push_to_thread = ppt_pp_process_call;
			} else {
				if(!packetS->call->proc.stopProcessing && !packetS->call->lifecycle.bad_flags_warning[0]) {
					syslog(LOG_WARNING, "WARNING: bad flags in call: %s: alloc_flag: %i, stop_processing: %i (process_SIP_EXTEND)", 
					       packetS->get_callid(),
					       packetS->call->alloc_flag, packetS->call->proc.stopProcessing);
					packetS->call->lifecycle.bad_flags_warning[0] = true;
				}
			}
			if(packetS->pflags.get_tcp()) {
				packetS->call->sip.protocol_is_tcp = true;
			} else {
				packetS->call->sip.protocol_is_udp = true;
			}
		} else if(packetS->_createCall && packetS->call_created) {
			push_to_thread = ppt_pp_process_call;
		}
		if(push_to_thread < 0) {
			if((packetS->is_options() && (opt_sip_options || livesnifferfilterUseSipTypes.u_options)) ||
			   (packetS->is_subscribe() && (opt_sip_subscribe || livesnifferfilterUseSipTypes.u_subscribe)) ||
			   (packetS->is_notify() && (opt_sip_notify || livesnifferfilterUseSipTypes.u_notify))) {
				packetS->complete_sip_rtp_sync();
				push_to_thread = ppt_pp_sip_other;
			}
		}
		if(push_to_thread >= 0) {
			preProcessPacket[push_to_thread]->push_packet(packetS);
		} else {
			PACKET_S_PROCESS_DESTROY(&packetS);
		}
	} else if(packetS->typeContentIsIpFixQos()) {
		int push_to_thread = -1;
		if(packetS->_findCall && packetS->call) {
			if(packetS->call->isAllocFlagOK() && !packetS->call->proc.stopProcessing) {
				push_to_thread = ppt_pp_process_call;
			} else {
				if(!packetS->call->proc.stopProcessing && !packetS->call->lifecycle.bad_flags_warning[0]) {
					syslog(LOG_WARNING, "WARNING: bad flags in call: %s: alloc_flag: %i, stop_processing: %i (process_SIP_EXTEND)", 
					       packetS->get_callid(),
					       packetS->call->alloc_flag, packetS->call->proc.stopProcessing);
					packetS->call->lifecycle.bad_flags_warning[0] = true;
				}
			}
		}
		if(push_to_thread >= 0) {
			preProcessPacket[push_to_thread]->push_packet(packetS);
		} else {
			PACKET_S_PROCESS_DESTROY(&packetS);
		}
	} else if(packetS->typeContentIsHepLog()) {
		int push_to_thread = -1;
		if(packetS->_findCall && packetS->call) {
			if(packetS->call->isAllocFlagOK() && !packetS->call->proc.stopProcessing) {
				push_to_thread = ppt_pp_process_call;
			} else {
				if(!packetS->call->proc.stopProcessing && !packetS->call->lifecycle.bad_flags_warning[0]) {
					syslog(LOG_WARNING, "WARNING: bad flags in call: %s: alloc_flag: %i, stop_processing: %i (process_SIP_EXTEND)",
					       packetS->get_callid(),
					       packetS->call->alloc_flag, packetS->call->proc.stopProcessing);
					packetS->call->lifecycle.bad_flags_warning[0] = true;
				}
			}
		}
		if(push_to_thread >= 0) {
			preProcessPacket[push_to_thread]->push_packet(packetS);
		} else {
			PACKET_S_PROCESS_DESTROY(&packetS);
		}
	} else {
		preProcessPacket[ppt_pp_process_call]->push_packet(packetS);
	}
}

void PreProcessPacket::process_PROCESS_CALL(packet_s_process *packetS, int threadIndex, bool callCleanupCalls, bool batch_process) {
	if(packetS->typeContentIsSip() && !packetS->is_register()) {
		if(opt_ipaccount && packetS->block_store) {
			packetS->block_store->setVoipPacket(packetS->block_store_index);
		}
		Call *call = packetS->call ? packetS->call : packetS->call_created;
		bool bad_flags = call && (call->alloc_flag != 1 || (opt_safe_cleanup_calls ? call->proc.stopProcessing : call->lifecycle.attemptsClose != 0));
		if(!bad_flags) {
			if(opt_detect_alone_bye && call && call->typeIs(BYE)) {
				process_packet_sip_alone_bye(packetS);
			} else {
				process_packet_sip_call(packetS, batch_process);
			}
			#if not PROCESS_PACKETS_INDIC_MOD_1
			if(packetS->_findCall && packetS->call) {
				__SYNC_DEC(packetS->call->queue.in_preprocess);
				#if DEBUG_PREPROCESS_QUEUE
					cout << " *** -- in_preprocess_queue_before_process_packet (1) : "
					     << packetS->call->id.call_id << " : "
					     << packetS->call->queue.in_preprocess << endl;
				#endif
			}
			if(packetS->_createCall && packetS->call_created) {
				__SYNC_DEC(packetS->call_created->queue.in_preprocess);
				#if DEBUG_PREPROCESS_QUEUE
					cout << " *** -- in_preprocess_queue_before_process_packet (2) : "
					     << packetS->call_created->id.call_id << " : "
					     << packetS->call_created->queue.in_preprocess << endl;
				#endif
			}
			#endif
		}
	} else if(packetS->typeContentIsSkinny()) {
		if(opt_ipaccount && packetS->block_store) {
			packetS->block_store->setVoipPacket(packetS->block_store_index);
		}
		handle_skinny(packetS->header_pt, packetS->packet, packetS->saddr_(), packetS->source_(), packetS->daddr_(), packetS->dest_(), packetS->data_(), packetS->datalen_(), packetS->dataoffset_(),
			      get_pcap_handle(packetS->handle_index), packetS->dlt, packetS->sensor_id_(), packetS->sensor_ip, packetS->sip_rtp_sync_seq);
	} else if(packetS->typeContentIsMgcp()) {
		if(opt_ipaccount && packetS->block_store) {
			packetS->block_store->setVoipPacket(packetS->block_store_index);
		}
		handle_mgcp(packetS, batch_process);
	} else if(packetS->typeContentIsIpFixQos()) {
		process_packet_ipfix_qos(packetS);
		#if not PROCESS_PACKETS_INDIC_MOD_1
		__SYNC_DEC(packetS->call->queue.in_preprocess);
		#endif
	} else if(packetS->typeContentIsHepLog()) {
		process_packet_hep_log(packetS);
		#if not PROCESS_PACKETS_INDIC_MOD_1
		__SYNC_DEC(packetS->call->queue.in_preprocess);
		#endif
	}
	if(callCleanupCalls) {
		_process_packet__cleanup_calls(packetS, 0, __FILE__, __LINE__);
	}
	packetS->complete_sip_rtp_sync();
	PACKET_S_PROCESS_PUSH_TO_STACK(&packetS, 10 + threadIndex);
}

void PreProcessPacket::process_REGISTER(packet_s_process *packetS, bool callCleanupRegisters) {
	if(packetS->typeContentIsSip() && packetS->is_register()) {
		if(opt_ipaccount && packetS->block_store) {
			packetS->block_store->setVoipPacket(packetS->block_store_index);
		}
		if(opt_sip_register) {
			process_packet_sip_register(packetS);
		} else if(livesnifferfilterUseSipTypes.u_register) {
			save_live_packet(packetS);
		}
	}
	if(callCleanupRegisters) {
		_process_packet__cleanup_registers(packetS);
	}
	PACKET_S_PROCESS_PUSH_TO_STACK(&packetS, 1);
}

void PreProcessPacket::process_SIP_OTHER(packet_s_process *packetS) {
	if(packetS->typeContentIsSip()) {
		if(opt_ipaccount && packetS->block_store) {
			packetS->block_store->setVoipPacket(packetS->block_store_index);
		}
		process_packet_sip_other(packetS);
	}
	PACKET_S_PROCESS_PUSH_TO_STACK(&packetS, 2);
}

void PreProcessPacket::process_DIAMETER(packet_s_process *packetS) {
	if(packetS->typeContentIsDiameter()) {
		process_packet_diameter(packetS->clone());
	}
	PACKET_S_PROCESS_DESTROY(&packetS);
}

void PreProcessPacket::process_RTP(packet_s_process_0 *packetS, bool maintain_delay_queue) {
	if(rtp_delay_queue__use) {
		if(maintain_delay_queue && _is_rtp_delay_queue_full()) {
			_drain_expired_from_internal_rtp_delay_queue();
		}
		_push_to_internal_rtp_delay_queue(packetS);
		if(maintain_delay_queue) {
			_drain_expired_from_internal_rtp_delay_queue();
		}
	} else {
		_process_RTP(packetS);
	}
}

bool PreProcessPacket::_is_rtp_delay_queue_full() {
	if(rtp_delay_queue__max_length_ms <= 0 ||
	   rtp_delay_queue.empty()) {
		return(false);
	}
	batch_packet_s_time *front = rtp_delay_queue.front();
	if(!front->count) {
		return(false);
	}
	return(rtp_delay_queue_last_time >
	       front->batch[front->count - 1]->getTimeUS() + (u_int64_t)rtp_delay_queue__max_length_ms * 1500);
}

void PreProcessPacket::_process_RTP(packet_s_process_0 *packetS) {
	if(ENABLE_DTLS_HANDSHAKE_SAFE_LINKS && packetS->pflags.is_dtls_handshake()) {
		packetS->init2_rtp();
		dtls_handshake_safe_links.processHandshake(packetS->saddr_(), packetS->source_(),
							   packetS->daddr_(), packetS->dest_(),
							   (u_char*)packetS->data_(), packetS->datalen_(),
							   packetS->getTimeUS());
		if(opt_ssl_dtls_handshake_safe == 3) {
			PACKET_S_PROCESS_PUSH_TO_STACK(&packetS, 3);
			return;
		}
	}
	#if EXPERIMENTAL_SEPARATE_PROCESSSING
	if(separate_processing() == cSeparateProcessing::_sip) {
		PACKET_S_PROCESS_DESTROY(&packetS);
		return;
	}
	#endif
	#if EXPERIMENTAL_T2_STOP_IN_PROCESS_RTP
		PACKET_S_PROCESS_PUSH_TO_STACK(&packetS, 3);
		return;
	#endif
	if(processing_limitations.suppressRtpAllProcessing() ||
	   !process_packet_rtp(packetS)) {
		PACKET_S_PROCESS_PUSH_TO_STACK(&packetS, 3);
	}
}

void PreProcessPacket::_push_to_internal_rtp_delay_queue(packet_s_process_0 *packetS) {
	extern bool use_push_batch_limit_ms;
	u_int64_t time_us = use_push_batch_limit_ms ? packetS->getTimeUS() : 0;
	if(!rtp_delay_queue_push_item) {
		extern unsigned int opt_preprocess_packets_qring_item_length;
		rtp_delay_queue_push_item = new FILE_LINE(0) batch_packet_s_time(opt_preprocess_packets_qring_item_length);
		extern unsigned int opt_push_batch_limit_ms;
		rtp_delay_queue_push_item_limit_us = use_push_batch_limit_ms ? time_us + opt_push_batch_limit_ms * 1000 : 0;
	}
	rtp_delay_queue_push_item->push((packet_s_process*)packetS);
	if(rtp_delay_queue_push_item->count == rtp_delay_queue_push_item->max_count ||
	   time_us > rtp_delay_queue_push_item_limit_us) {
		rtp_delay_queue_push_item->batch_time_ms = getTimeMS_rdtsc();
		rtp_delay_queue.push(rtp_delay_queue_push_item);
		rtp_delay_queue_last_time = rtp_delay_queue_push_item->batch[rtp_delay_queue_push_item->count - 1]->getTimeUS();
		rtp_delay_queue_push_item = NULL;
	}
}

void PreProcessPacket::_drain_expired_from_internal_rtp_delay_queue() {
	while(true) {
		if(!rtp_delay_queue_pop_item) {
			if(rtp_delay_queue.size()) {
				rtp_delay_queue_pop_item = rtp_delay_queue.front();
				rtp_delay_queue.pop();
			} else {
				break;
			}
		}
		u_int64_t time_ms = getTimeMS_rdtsc();
		unsigned last_i = rtp_delay_queue_pop_item->count - 1;
		if((rtp_delay_queue__delay_ms > 0 &&
		    time_ms > rtp_delay_queue_pop_item->batch_time_ms + rtp_delay_queue__delay_ms) ||
		   (rtp_delay_queue__max_length_ms > 0 &&
		    rtp_delay_queue_last_time >= rtp_delay_queue_pop_item->batch[last_i]->getTimeUS() + rtp_delay_queue__max_length_ms * 1000)) {
			for(unsigned i = 0; i < rtp_delay_queue_pop_item->count; i++) {
				_process_RTP(rtp_delay_queue_pop_item->batch[i]);
			}
			rtp_delay_queue_pop_item->count_processed = rtp_delay_queue_pop_item->count;
			delete rtp_delay_queue_pop_item;
			rtp_delay_queue_pop_item = NULL;
		} else {
			return;
		}
	}
}

void PreProcessPacket::process_OTHER(packet_s_stack *packetS) {
	#if not EXPERIMENTAL_T2_STOP_IN_PROCESS_OTHER
	if(packetS->pflags.other_processing()) {
		process_packet_other(packetS);
	}
	#endif
	PACKET_S_PROCESS_PUSH_TO_STACK(&packetS, 4);
}

void PreProcessPacket::process_parseSipDataExt(packet_s_process **packetS_ref, packet_s_process *packetS_orig) {
	if(packetS_orig && packetS_orig->next_action) {
		packetS_orig->register_child_packet(*packetS_ref);
		(*packetS_ref)->next_action = _ppna_set;
	}
	this->process_parseSipData(packetS_ref, packetS_orig);
}

void PreProcessPacket::process_parseSipData(packet_s_process **packetS_ref, packet_s_process *packetS_orig
					    #if DEBUG_PACKET_COUNT
					    , bool debug_packet_count
					    #endif
					    ) {
	packet_s_process *packetS = *packetS_ref;
	if(!packetS_orig) {
		packetS_orig = packetS;
	}
	if(check_websocket(packetS->data_(), packetS->datalen_())) {
		this->process_websocket(&packetS, packetS_orig);
		return;
	}
	if(packetS->pflags.is_skinny()) {
		this->process_skinny(&packetS);
		return;
	}
	if(packetS->pflags.is_mgcp()) {
		this->process_mgcp(&packetS);
		return;
	}
	bool isSip = false;
	bool multipleSip = false;
	do {
		packetS->sipDataLen = packetS->parseContents.parse(packetS->data_()+ packetS->sipDataOffset, 
								   packetS->datalen_() - packetS->sipDataOffset, true);
		if(packetS->parseContents.isSip()) {
			packetS->type_content = _pptc_sip;
			isSip = true;
			bool nextSip = false;
			u_int32_t nextSipDataOffset = 0;
			if((packetS->sipDataOffset + packetS->sipDataLen + 11) < packetS->datalen_()) {
				if(check_sip(packetS->data_() + packetS->sipDataOffset + packetS->sipDataLen,
					     packetS->datalen_() - packetS->sipDataOffset - packetS->sipDataLen,
					     NULL, packetS->pflags.get_tcp())) {
					nextSip = true;
					multipleSip = true;
				} else {
					char *pointToDoubleEndLine = NULL;
					unsigned doubleEndLineSize = 0;
					for(int pass_line_separator = 0; pass_line_separator < 2 && !pointToDoubleEndLine; pass_line_separator++) {
						pointToDoubleEndLine = (char*)memmem(packetS->data_()+ packetS->sipDataOffset + packetS->sipDataLen, 
										     packetS->datalen_() - (packetS->sipDataOffset + packetS->sipDataLen), 
										     SIP_DBLLINE_SEPARATOR(pass_line_separator == 1), 
										     SIP_DBLLINE_SEPARATOR_SIZE(pass_line_separator == 1));
						if(pointToDoubleEndLine) {
							doubleEndLineSize = SIP_DBLLINE_SEPARATOR_SIZE(pass_line_separator == 1);
						}
					}
					if(pointToDoubleEndLine) {
						u_int32_t offsetAfterDoubleEndLine = pointToDoubleEndLine - packetS->data_() + doubleEndLineSize;
						if(offsetAfterDoubleEndLine < (unsigned)packetS->datalen_() - 11) {
							if(check_sip(packetS->data_() + offsetAfterDoubleEndLine,
								     packetS->datalen_() - offsetAfterDoubleEndLine,
								     NULL, packetS->pflags.get_tcp())) {
								nextSip = true;
								multipleSip = true;
								nextSipDataOffset = offsetAfterDoubleEndLine;
							}
						}
					}
				}
			}
			if(multipleSip) {
				packet_s_process *partPacketS = PACKET_S_PROCESS_SIP_CREATE();
				*partPacketS = *packetS;
				partPacketS->clone_sip_rtp_sync_from(packetS);
				partPacketS->p_stack = NULL;
				partPacketS->blockstore_relock(18 /*pb lock flag*/);
				if(partPacketS->_packet_alloc_type > _t_packet_alloc_na) {
					partPacketS->new_alloc_packet_header();
					partPacketS->rebase_parse_contents(packetS);
				}
				if(packetS_orig && packetS_orig->next_action) {
					packetS_orig->register_child_packet(partPacketS);
					partPacketS->next_action = _ppna_set;
				}
				this->process_sip(&partPacketS);
			} else {
				this->process_sip(&packetS);
			}
			#if DEBUG_PACKET_COUNT
			if(debug_packet_count) {
				extern void __ftcp_sip(const char *callid, const char *req, const char *stat);
				extern char * gettag_ext(const void *ptr, unsigned long len, ParsePacket::ppContentsX *parseContents,
							 const char *tag, unsigned long *gettaglen, unsigned long *limitLen);
				unsigned long callid_length;
				u_char *_data = (u_char*)packetS->data_() + packetS->sipDataOffset;
				unsigned int _datalen = packetS->sipDataLen;
				char *callid = gettag_ext(_data, _datalen, NULL,
							  "\nCall-ID:", &callid_length, NULL);
				unsigned long cseq_length;
				char *cseq = gettag_ext(_data, _datalen, NULL,
							"\nCSeq:", &cseq_length, NULL);
				if(callid && cseq) {
					const char *first_cr = strnchr((char*)_data, '\r', _datalen);
					if(first_cr) {
						string req_stat = string((char*)_data, (u_char*)first_cr - _data);
						__ftcp_sip(string(callid, callid_length).c_str(), 
							   req_stat.substr(0, 3) == "SIP" ? "" : req_stat.c_str(), 
							   req_stat.substr(0, 3) == "SIP" ? req_stat.c_str() : "");
						extern cWsCalls *ws_calls;
						if(ws_calls) {
							ws_calls->setConfirm(string(callid, callid_length).c_str(),
									     req_stat.substr(0, 3) != "SIP",
									     req_stat.c_str(),
									     string(cseq, cseq_length).c_str());
						}
					}
				}
			}
			#endif
			if(nextSip) {
				if(nextSipDataOffset) {
					packetS->sipDataOffset = nextSipDataOffset;
				} else {
					packetS->sipDataOffset += packetS->sipDataLen;
				}
			} else {
				break;
			}
		} else {
			break;
		}
		
	} while(true);
	if(isSip) {
		__SYNC_INC(counter_sip_packets[0]);
		if(multipleSip) {
			if(packetS->next_action == _ppna_set) {
				packetS->next_action = _ppna_destroy;
			} else {
				PACKET_S_PROCESS_DESTROY(&packetS);
			}
		}
	} else if(packetS) {
		if(opt_t2_boost_direct_rtp) {
			if(packetS->next_action == _ppna_set) {
				packetS->next_action = _ppna_destroy;
			} else {
				PACKET_S_PROCESS_DESTROY(&packetS);
			}
		} else if(opt_t2_boost) {
			if(packetS->next_action == _ppna_set) {
				packetS->next_action = _ppna_push_to_rtp;
			} else {
				preProcessPacket[ppt_pp_rtp]->push_packet(packetS);
			}
		} else {
			if(packetS->next_action == _ppna_set) {
				packetS->next_action = _ppna_push_to_extend;
			} else {
				preProcessPacket[ppt_extend]->push_packet(packetS);
			}
		}
	}
}

void PreProcessPacket::process_sip(packet_s_process **packetS_ref) {
	packet_s_process *packetS = *packetS_ref;
	extern bool sip_data_subst;
	if(if_unlikely(sip_data_subst)) {
		#if not EXPERIMENTAL_SUPPRESS_AUDIOCODES
		extern map<u_int16_t, bool> opt_audiocodes_sip_ports;
		if(packetS->audiocodes &&
		   opt_audiocodes_sip_ports.size() &&
		   (opt_audiocodes_sip_ports.find(packetS->source_()) == opt_audiocodes_sip_ports.end() || !opt_audiocodes_sip_ports[packetS->source_()]) &&
		   (opt_audiocodes_sip_ports.find(packetS->dest_()) == opt_audiocodes_sip_ports.end() || !opt_audiocodes_sip_ports[packetS->dest_()])) {
			if(packetS->next_action == _ppna_set) {
				packetS->next_action = _ppna_destroy;
			} else {
				PACKET_S_PROCESS_DESTROY(&packetS);
			}
			return;
		}
		#endif
		#if not EXPERIMENTAL_SUPPRESS_KAMAILIO
		extern vmIP opt_kamailio_dstip;
		extern vmIP opt_kamailio_srcip;
		extern unsigned opt_kamailio_port;
		if(opt_kamailio_subst && 
		   (!opt_kamailio_dstip.isSet() || opt_kamailio_dstip == packetS->daddr_()) &&
		   (!opt_kamailio_srcip.isSet() || opt_kamailio_srcip == packetS->saddr_()) &&
		   (!opt_kamailio_port || opt_kamailio_port == packetS->dest_().port)) {
			vmIPport from_ip_port;
			vmIPport to_ip_port;
			bool from_ip_port_ok = false;
			bool to_ip_port_ok = false;
			bool from_is_tcp = false;
			bool to_is_tcp = false;
			unsigned long from_ip_port_l;
			char *from_ip_port_s = gettag_sip(packetS, "\nX-Siptrace-Fromip:", &from_ip_port_l);
			if(from_ip_port_s) {
				unsigned long to_ip_port_l;
				char *to_ip_port_s = gettag_sip(packetS, "\nX-Siptrace-Toip:", &to_ip_port_l);
				if(to_ip_port_s) {
					char *_from_ip_port_s = strnchr(from_ip_port_s, ':', from_ip_port_l);
					char *_to_ip_port_s = strnchr(to_ip_port_s, ':', to_ip_port_l);
					if(_from_ip_port_s && _to_ip_port_s) {
						string from_ip_port_str(_from_ip_port_s + 1, from_ip_port_l - (_from_ip_port_s - from_ip_port_s) - 1);
						if(from_ip_port.setFromString(from_ip_port_str.c_str())) {
							from_ip_port_ok = true;
							from_is_tcp = toupper(from_ip_port_s[0]) == 'T';
							string to_ip_port_str(_to_ip_port_s + 1, to_ip_port_l - (_to_ip_port_s - to_ip_port_s) - 1);
							if(to_ip_port.setFromString(to_ip_port_str.c_str())) {
								to_ip_port_ok = true;
								to_is_tcp = toupper(to_ip_port_s[0]) == 'T';
							}
						}
					}
				}
			}
			if(from_ip_port_ok && to_ip_port_ok) {
				packet_s_kamailio_subst *kamailio_subst = new FILE_LINE(0) packet_s_kamailio_subst;
				kamailio_subst->is_tcp = from_is_tcp || to_is_tcp;
				kamailio_subst->saddr = from_ip_port.ip;
				kamailio_subst->daddr = to_ip_port.ip;
				kamailio_subst->source = from_ip_port.port;
				kamailio_subst->dest = to_ip_port.port;
				unsigned long time_l;
				char *time = gettag_sip(packetS, "\nX-Siptrace-Time:", &time_l);
				bool time_ok = false;
				if(time && time_l > 0) {
					char timeBuf[64];
					unsigned copyLen = MIN(time_l, sizeof(timeBuf) - 1);
					memcpy(timeBuf, time, copyLen);
					timeBuf[copyLen] = '\0';
					u_int32_t tv_sec = atol(timeBuf);
					char *p_sep_us = strchr(timeBuf, ' ');
					if(p_sep_us &&
					   tv_sec > packetS->getTime_s() - 2 * 24 * 60 * 60 &&
					   tv_sec < packetS->getTime_s() + 2 * 24 * 60 * 60) {
						kamailio_subst->ts.tv_sec = tv_sec;
						kamailio_subst->ts.tv_usec = atol(p_sep_us + 1);
						extern char opt_pb_read_from_file[256];
						extern int opt_pb_read_from_file_acttime;
						extern u_int64_t opt_pb_read_from_file_acttime_diff;
						if(opt_pb_read_from_file[0]) {
							if(opt_pb_read_from_file_acttime) {
								u_int64_t packetTime = getTimeUS(kamailio_subst->ts);
								packetTime += opt_pb_read_from_file_acttime_diff;
								kamailio_subst->ts.tv_sec = TIME_US_TO_S(packetTime);
								kamailio_subst->ts.tv_usec = TIME_US_TO_DEC_US(packetTime);
							}
						}
						time_ok = true;
					}
				}
				if(!time_ok) {
					kamailio_subst->ts.tv_sec = 0;
					kamailio_subst->ts.tv_usec = 0;
				}
				packetS->kamailio_subst = kamailio_subst;
				#if not NOT_USE_SEPARATE_TIME_US
				if(time_ok) {
					packetS->time_us = ::getTimeUS(kamailio_subst->ts);
				}
				#endif
			}
		}
		#endif
		extern bool opt_ribbonsbc_subst;
		extern vmIP opt_ribbonsbc_dstip;
		extern vmIP opt_ribbonsbc_srcip;
		extern unsigned opt_ribbonsbc_port;
		if(opt_ribbonsbc_subst &&
		   (!opt_ribbonsbc_dstip.isSet() || opt_ribbonsbc_dstip == packetS->daddr_()) &&
		   (!opt_ribbonsbc_srcip.isSet() || opt_ribbonsbc_srcip == packetS->saddr_()) &&
		   (!opt_ribbonsbc_port || opt_ribbonsbc_port == packetS->dest_().port)) {
			vmIPport src_ip_port;
			vmIPport dst_ip_port;
			bool src_ip_port_ok = false;
			bool dst_ip_port_ok = false;
			unsigned long src_ip_port_l;
			char *src_ip_port_s = gettag_sip(packetS, "\nsrcIP:", &src_ip_port_l);
			if(src_ip_port_s) {
				unsigned long dst_ip_port_l;
				char *dst_ip_port_s = gettag_sip(packetS, "\ndstIP:", &dst_ip_port_l);
				if(dst_ip_port_s) {
					string src_ip_port_str(src_ip_port_s, src_ip_port_l);
					if(src_ip_port.setFromString(src_ip_port_str.c_str())) {
						src_ip_port_ok = true;
						string dst_ip_port_str(dst_ip_port_s, dst_ip_port_l);
						if(dst_ip_port.setFromString(dst_ip_port_str.c_str())) {
							dst_ip_port_ok = true;
						}
					}
				}
			}
			if(src_ip_port_ok && dst_ip_port_ok &&
			   (packetS->saddr_() != src_ip_port.ip ||
			    packetS->source_() != src_ip_port.port ||
			    packetS->daddr_() != dst_ip_port.ip ||
			    packetS->dest_() != dst_ip_port.port)) {
				packet_s_kamailio_subst *ribbonsbc_subst = new FILE_LINE(0) packet_s_kamailio_subst;
				ribbonsbc_subst->is_tcp = false;
				ribbonsbc_subst->saddr = src_ip_port.ip;
				ribbonsbc_subst->daddr = dst_ip_port.ip;
				ribbonsbc_subst->source = src_ip_port.port;
				ribbonsbc_subst->dest = dst_ip_port.port;
				ribbonsbc_subst->ts.tv_sec = 0;
				ribbonsbc_subst->ts.tv_usec = 0;
				packetS->kamailio_subst = ribbonsbc_subst;
			}
		}
	}
	this->process_getSipMethod(&packetS);
	packetS->_getCallID = true;
	if(!this->process_getCallID(&packetS)) {
		if(packetS->next_action == _ppna_set) {
			packetS->next_action = _ppna_destroy;
		} else {
			PACKET_S_PROCESS_DESTROY(&packetS);
		}
		return;
	}
	if(packetS->is_register() && !(opt_sip_register || livesnifferfilterUseSipTypes.u_register)) {
		if(packetS->next_action == _ppna_set) {
			packetS->next_action = _ppna_destroy;
		} else {
			PACKET_S_PROCESS_DESTROY(&packetS);
		}
		return;
	}
	this->process_getLastSipResponse(&packetS);
	__SYNC_INC(counter_sip_packets[1]);
	if(packetS) {
		if(packetS->next_action == _ppna_set) {
			packetS->next_action = _ppna_push_to_extend;
		} else {
			preProcessPacket[ppt_extend]->push_packet(packetS);
		}
	}
}

void PreProcessPacket::process_skinny(packet_s_process **packetS_ref) {
	packet_s_process *packetS = *packetS_ref;
	packetS->type_content = _pptc_skinny;
	__SYNC_INC(counter_sip_packets[1]);
	if(packetS->next_action == _ppna_set) {
		packetS->next_action = _ppna_push_to_extend;
	} else {
		preProcessPacket[ppt_extend]->push_packet(packetS);
	}
}

void PreProcessPacket::process_mgcp(packet_s_process **packetS_ref) {
	packet_s_process *packetS = *packetS_ref;
	packetS->type_content = _pptc_mgcp;
	__SYNC_INC(counter_sip_packets[1]);
	if(packetS->next_action == _ppna_set) {
		packetS->next_action = _ppna_push_to_extend;
	} else {
		preProcessPacket[ppt_extend]->push_packet(packetS);
	}
}

// #define WEBSOCKET_CLONE_PACKETS 3

void PreProcessPacket::process_websocket(packet_s_process **packetS_ref, packet_s_process *packetS_orig) {
	packet_s_process *packetS = *packetS_ref;
	if(!packetS_orig) {
		packetS_orig = packetS;
	}
	packet_s_process *newPacketS = NULL;
	#if WEBSOCKET_CLONE_PACKETS
	packet_s_process *newPacketS_clone[WEBSOCKET_CLONE_PACKETS];
	for(unsigned i = 0; i < WEBSOCKET_CLONE_PACKETS; i++) {
		newPacketS_clone[i] = NULL;
	}
	#endif
	cWebSocketHeader ws(packetS->data_(), packetS->datalen_());
	bool allocWsData;
	u_char *ws_data = ws.decodeData(&allocWsData);
	if(ws_data) {
		newPacketS = packetS->clone(ws_data, ws.getDataLength(), true);
		#if WEBSOCKET_CLONE_PACKETS
		string call_id;
		unsigned long l;
		char *s = gettag(newPacketS->data_(), newPacketS->datalen_(), NULL,
				 "\nCall-ID:", &l);
		if(s && l <= 1023) {
			call_id = string(s, l);
			char call_id_clone_first_char = call_id[0];
			for(unsigned i = 0; i < WEBSOCKET_CLONE_PACKETS; i++) {
				newPacketS_clone[i] = packetS->clone(ws_data, ws.getDataLength(), true);
				u_char *call_id_clone = (u_char*)memmem(newPacketS_clone[i]->data_(), newPacketS_clone[i]->datalen_(), call_id.c_str(), call_id.length());
				if(call_id_clone) {
					++call_id_clone_first_char;
					while(!isdigit(call_id_clone_first_char) && !isalpha(call_id_clone_first_char)) {
						++call_id_clone_first_char;
					}
					call_id_clone[0] = call_id_clone_first_char;
				}
			}
		}
		#endif
		if(allocWsData) {
			delete [] ws_data;
		}
		if(packetS_orig && packetS_orig->next_action) {
			packetS_orig->register_child_packet(newPacketS);
			newPacketS->next_action = _ppna_set;
		}
	}
	if(packetS->next_action == _ppna_set) {
		packetS->next_action = _ppna_destroy;
	} else {
		PACKET_S_PROCESS_DESTROY(&packetS);
	}
	if(newPacketS) {
		this->process_parseSipData(&newPacketS, packetS);
	}
	#if WEBSOCKET_CLONE_PACKETS
	for(unsigned i = 0; i < WEBSOCKET_CLONE_PACKETS; i++) {
		if(newPacketS_clone[i]) {
			this->process_parseSipData(&newPacketS_clone[i], NULL);
		}
	}
	#endif
}

void PreProcessPacket::process_diameterExt(packet_s_process **packetS_ref, packet_s_process *packetS_orig) {
	if(packetS_orig && packetS_orig->next_action) {
		packetS_orig->register_child_packet(*packetS_ref);
		(*packetS_ref)->next_action = _ppna_set;
	}
	this->process_diameter(packetS_ref);
}

void PreProcessPacket::process_diameter(packet_s_process **packetS_ref) {
	packet_s_process *packetS = *packetS_ref;
	packetS->type_content = _pptc_diameter;
	__SYNC_INC(counter_sip_packets[1]);
	if(packetS->next_action == _ppna_set) {
		packetS->next_action = _ppna_push_to_extend;
	} else {
		preProcessPacket[ppt_extend]->push_packet(packetS);
	}
}

void PreProcessPacket::process_ipfix_qos(packet_s_process **packetS_ref) {
	packet_s_process *packetS = *packetS_ref;
	packetS->type_content = _pptc_ipfix_qos;
	if(packetS->next_action == _ppna_set) {
		packetS->next_action = _ppna_push_to_extend;
	} else {
		preProcessPacket[ppt_extend]->push_packet(packetS);
	}
}

void PreProcessPacket::process_hep_log(packet_s_process **packetS_ref) {
	packet_s_process *packetS = *packetS_ref;
	packetS->type_content = _pptc_hep_log;
	if(packetS->next_action == _ppna_set) {
		packetS->next_action = _ppna_push_to_extend;
	} else {
		preProcessPacket[ppt_extend]->push_packet(packetS);
	}
}

bool PreProcessPacket::process_getCallID(packet_s_process **packetS_ref) {
	packet_s_process *packetS = *packetS_ref;
	bool exists_callid = false;
	char *s;
	unsigned long l;
	s = gettag_sip(packetS, "\nCall-ID:", "\ni:", &l);
	if(s && l <= 1023) {
		packetS->set_callid(s, l);
		exists_callid = true;
	}
	if(packetS->sip_method == PUBLISH && opt_redirect_publish_to_call && packetS->okContentLength()) {
		s = gettag_sip(packetS, "\nContent-Type:", "\nc:", &l);
		if(s && l <= 1023 && strncasestr(s, "application/vq-rtcpxr", l)) {
			s = _gettag(packetS->parseContents.doubleEndLine + packetS->parseContents.doubleEndLineSize, packetS->parseContents.contentLength, "\nCallID:", &l);
			if(s && l <= 1023) {
				packetS->set_callid(s, l);
				exists_callid = true;
			}
		}
	}
	if(opt_call_id_alternative[0]) {
		for(unsigned i = 0; i < opt_call_id_alternative_v.size(); i++) {
			s = gettag_sip(packetS, ("\n" + opt_call_id_alternative_v[i]).c_str(), &l);
			if(s && l <= 1023) {
				packetS->set_callid_alternative(s, l);
				exists_callid = true;
			}
		}
	}
	return(exists_callid);
}

void PreProcessPacket::process_getSipMethod(packet_s_process **packetS_ref) {
	packet_s_process *packetS = *packetS_ref;
	packetS->sip_method = process_packet__parse_sip_method(packetS, true, &packetS->sip_response);
	process_packet__parse_cseq(&packetS->cseq, packetS);
	packetS->_getSipMethod = true;
}

void PreProcessPacket::process_getLastSipResponse(packet_s_process **packetS_ref) {
	packet_s_process *packetS = *packetS_ref;
	packetS->lastSIPresponseNum = parse_packet__last_sip_response(packetS, packetS->sip_method, packetS->sip_response,
								      packetS->lastSIPresponse, &packetS->call_cancel_lsr487);
	packetS->_getLastSipResponse = true;
}

void PreProcessPacket::process_findSipCall(packet_s_process **packetS_ref, map<string, Call*> *map_calls) {
	packet_s_process *packetS = *packetS_ref;
	packetS->call = calltable->find_by_call_id(packetS->get_callid(), 0, packetS->callid_alternative, packetS->getTime_s());
	if(!packetS->call && map_calls) {
		packetS->call = calltable->find_by_call_id_alter_map(packetS->get_callid(), 0, packetS->getTime_s(), map_calls);
	}
	if(packetS->call) {
		if(pcap_drop_flag) {
			packetS->call->lifecycle.pcap_drop = pcap_drop_flag;
		}
	} else if(opt_callidmerge_header[0] != '\0') {
		packetS->call = process_packet__merge(packetS, packetS->get_callid(), &packetS->merged, true);
	}
	packetS->_findCall = true;
}

void PreProcessPacket::process_createSipCall(packet_s_process **packetS_ref, map<string, Call*> *map_calls) {
	packet_s_process *packetS = *packetS_ref;
	int enableCreateCallRslt;
	if(packetS->_findCall && (enableCreateCallRslt = packetS->enableCreateCall()) != 0) {
		packetS->call_created = enableCreateCallRslt == 1 ?
					 new_invite_register(packetS, packetS->sip_method, packetS->get_callid(), -1, map_calls) :
					 new_premature_response_call_register(packetS, packetS->sip_method, INVITE_RESPONSE_PREMATURE, packetS->get_callid(), -1, map_calls);
		packetS->_createCall = true;
	}
}

void PreProcessPacket::process_findIpfixQosCall(packet_s_process **packetS_ref) {
	packet_s_process *packetS = *packetS_ref;
	JsonItem json;
	string data(packetS->data_() + IPFIX_QOS_PREFIX_LEN, packetS->datalen_() - IPFIX_QOS_PREFIX_LEN);
	json.parse(data);
	string callid = json.getValue("CallID");
	if(!callid.empty()) {
		packetS->call = calltable->find_by_call_id((char*)callid.c_str(), 0, packetS->callid_alternative, packetS->getTime_s());
		packetS->_findCall = true;
	}
}

void PreProcessPacket::process_findHepLogCall(packet_s_process **packetS_ref) {
	packet_s_process *packetS = *packetS_ref;
	JsonItem json;
	string data(packetS->data_() + HEP_LOG_PREFIX_LEN, packetS->datalen_() - HEP_LOG_PREFIX_LEN);
	json.parse(data);
	string callid = json.getValue("correlation_id");
	if(!callid.empty()) {
		packetS->call = calltable->find_by_call_id((char*)callid.c_str(), 0, packetS->callid_alternative, packetS->getTime_s());
		packetS->_findCall = true;
	}
}

void PreProcessPacket::autoStartNextLevelPreProcessPacket() {
	int i = (opt_t2_boost_direct_rtp ? PreProcessPacket::ppt_detach_x : PreProcessPacket::ppt_detach);
	for(; i < PreProcessPacket::ppt_end_base; i++) {
		if(preProcessPacket[i]->isActiveOutThread()) {
			continue;
		}
		if(opt_pipeline_v2 &&
		   (i == PreProcessPacket::ppt_extend ||
		    (i == PreProcessPacket::ppt_pp_rtp && !preProcessPacket[i]->useRtpDelayQueue()))) {
			continue;
		}
		if(!opt_sip_register && preProcessPacket[i]->getTypePreProcessThread() == PreProcessPacket::ppt_pp_register) {
			continue;
		}
		break;
	}
	if(i < PreProcessPacket::ppt_end_base) {
		preProcessPacket[i]->startOutThread();
		autoStartNextLevelPreProcessPacket_last_time_s = getTimeS();
	}
}

void PreProcessPacket::_packetS_destroy(packet_s_process_0 *packetS) {
	PACKET_S_PROCESS_DESTROY(&packetS);
}

void PreProcessPacket::autoStopLastLevelPreProcessPacket(bool force) {
	if(autoStartNextLevelPreProcessPacket_last_time_s &&
	   getTimeS() < autoStartNextLevelPreProcessPacket_last_time_s + 30 * 60) {
		cout << "suppress stop t2 thread" << endl;
		return;
	}
	int min_i = opt_t2_boost_direct_rtp ? PreProcessPacket::ppt_detach : PreProcessPacket::ppt_detach_x;
	int i = 0;
	for(i = PreProcessPacket::ppt_end_base - 1; i > min_i && !preProcessPacket[i]->isActiveOutThread(); i--);
	if(i > min_i && preProcessPacket[i]->isActiveOutThread()) {
		preProcessPacket[i]->stopOutThread(force);
	}
}

u_long PreProcessPacket::autoStartNextLevelPreProcessPacket_last_time_s = 0;

inline void *_ProcessRtpPacket_outThreadFunction(void *arg) {
	return(((ProcessRtpPacket*)arg)->outThreadFunction());
}

inline void *_ProcessRtpPacket_nextThreadFunction(void *arg) {
	ProcessRtpPacket::arg_next_thread *_arg = (ProcessRtpPacket::arg_next_thread*)arg;
	void *rsltThread = _arg->processRtpPacket->nextThreadFunction(_arg->next_thread_id);
	delete _arg;
	return(rsltThread);
}

ProcessRtpPacket::ProcessRtpPacket(eType type, int indexThread) {
	this->type = type;
	this->indexThread = indexThread;
	this->qring_batch_item_length = opt_process_rtp_packets_qring_item_length ?
					 opt_process_rtp_packets_qring_item_length :
					 min(opt_process_rtp_packets_qring_length / 5, 1000u);
	this->qring_length = opt_process_rtp_packets_qring_item_length ?
			      opt_process_rtp_packets_qring_length :
			      opt_process_rtp_packets_qring_length / this->qring_batch_item_length;
	this->readit = 0;
	this->writeit = 0;
	this->qring = new FILE_LINE(26028) batch_packet_s_process*[this->qring_length];
	for(unsigned int i = 0; i < this->qring_length; i++) {
		this->qring[i] = new FILE_LINE(26029) batch_packet_s_process(this->qring_batch_item_length);
		this->qring[i]->used = 0;
	}
	this->hash_find_flag = new FILE_LINE(26030) volatile int8_t[max(this->qring_batch_item_length, opt_batch_length_rtp_high_traffic)];
	this->qring_push_index = 0;
	this->qring_push_index_count = 0;
	this->qring_active_push_item = NULL;
	memset(this->threadPstatData, 0, sizeof(this->threadPstatData));
	this->outThreadId = 0;
	this->thread_data = NULL;
	this->term_processRtp = false;
	this->last_rtp_threads_push = 0;
	this->_sync_count = 0;
	for(int i = 0; i < MAX_PROCESS_RTP_PACKET_HASH_NEXT_THREADS; i++) {
		this->hash_next_threads[i].null();
	}
	this->process_rtp_packets_hash_next_threads = max(opt_process_rtp_packets_hash_next_thread, 0);
	this->process_rtp_packets_hash_next_threads_mod = 0;
	this->active_threads_for_batch = 0;
	if(type == hash && opt_process_rtp_packets_hash_next_thread_sem_sync == 2) {
		sem_init(&this->sem_items_ready, 0, 0);
	}
	if(type == hash && this->process_rtp_packets_hash_next_threads) {
		for(int i = 0; i < this->process_rtp_packets_hash_next_threads; i++) {
			this->hash_next_threads[i].sem_init();
			arg_next_thread *arg = new FILE_LINE(26031) arg_next_thread;
			arg->processRtpPacket = this;
			arg->next_thread_id = i + 1;
			vm_pthread_create("hash next",
					  &this->hash_next_threads[i].thread_handle, NULL, _ProcessRtpPacket_nextThreadFunction, arg, __FILE__, __LINE__);
		}
	}
	this->calls = 0;
	this->last_rtp_rh_thread_operation_at = 0;
	if(type == hash) {
		this->rtp_wait_buffer.init();
		g_sip_rtp_sync.set_rtp_wait_target(this);
	}
	vm_pthread_create((string("t2 rtp preprocess ") + (type == hash ? "hash" : "distribute")).c_str(),
			  &this->out_thread_handle, NULL, _ProcessRtpPacket_outThreadFunction, this, __FILE__, __LINE__);
	#if EXPERIMENTAL_CHECK_TID_IN_PUSH
	push_thread = 0;
	last_race_log[0] = 0;
	last_race_log[1] = 0;
	#endif
}

ProcessRtpPacket::~ProcessRtpPacket() {
	terminate();
	this->rtp_wait_buffer.term();
	if(this->qring_push_index && this->qring_push_index_count &&
	   this->qring_active_push_item && !this->qring_active_push_item->used) {
		this->qring_active_push_item->count = this->qring_push_index_count;
		this->qring_push_index = 0;
		this->qring_push_index_count = 0;
	}
	for(unsigned int i = 0; i < this->qring_length; i++) {
		delete this->qring[i];
	}
	delete [] this->qring;
	extern int opt_process_rtp_packets_hash_next_thread_sem_sync;
	if(type == hash && opt_process_rtp_packets_hash_next_thread_sem_sync == 2) {
		sem_destroy(&this->sem_items_ready);
	}
	delete [] this->hash_find_flag;
}

void ProcessRtpPacket::destroy_batch_packets(packet_s_process_0 **packets, unsigned count) {
	for(unsigned batch_index = 0; batch_index < count; batch_index++) {
		packet_s_process_0 *packetS = packets[batch_index];
		packets[batch_index] = NULL;
		if(packetS) {
			PACKET_S_PROCESS_DESTROY(&packetS);
		}
	}
}

inline void ProcessRtpPacket::account_batch_packets_in(batch_packet_s_process *batch, unsigned count) {
	if(if_unlikely(sverb.sniffer_threads_ext > 1 && thread_data)) {
		for(unsigned batch_index = 0; batch_index < count; batch_index++) {
			thread_data->inc_packets_in(batch->batch[batch_index]->header_pt->caplen);
		}
	}
}

inline void ProcessRtpPacket::release_qring_batch(batch_packet_s_process *batch, bool check_realloc) {
	if(check_realloc && batch_length_high_traffic_need && batch->max_count < opt_batch_length_rtp_high_traffic) {
		batch->realloc(opt_batch_length_rtp_high_traffic);
	}
	batch->count = 0;
	batch->required_sip_seq = 0;
	__SYNC_NULL(batch->used);
	__SYNC_INCR(this->readit, this->qring_length);
	this->wake_free.notify();
}

void ProcessRtpPacket::sRtpWaitBuffer::init() {
	if(this->ring) {
		this->term();
	}
	extern int opt_t2_boost_direct_rtp_max_queue_length_ms;
	this->max_ms = opt_t2_boost_direct_rtp_max_queue_length_ms > 0 ?
		       (unsigned)opt_t2_boost_direct_rtp_max_queue_length_ms : 2000u;
	this->cap = INIT_CAP;
	this->ring = new FILE_LINE(0) sItem[this->cap];
	memset(this->ring, 0, sizeof(sItem) * this->cap);
	this->head = 0;
	this->tail = 0;
	VM_ATOMIC_STORE_RELAXED(this->count, 0u);
	this->last_pkt_time_us = 0;
}

void ProcessRtpPacket::sRtpWaitBuffer::term() {
	if(!this->ring) {
		return;
	}
	while(this->count > 0) {
		sItem &item = this->ring[this->head];
		if(item.batch_obj && item.count > 0) {
			ProcessRtpPacket::destroy_batch_packets(item.batch_obj->batch, item.count);
		}
		this->pop_head();
	}
	for(unsigned i = 0; i < this->cap; i++) {
		if(this->ring[i].batch_obj) {
			delete this->ring[i].batch_obj;
			this->ring[i].batch_obj = NULL;
		}
	}
	delete [] this->ring;
	this->ring = NULL;
	this->cap = 0;
	this->head = 0;
	this->tail = 0;
	VM_ATOMIC_STORE_RELAXED(this->count, 0u);
	this->last_pkt_time_us = 0;
}

void ProcessRtpPacket::sRtpWaitBuffer::grow() {
	unsigned new_cap = this->cap * 2;
	sItem *new_ring = new FILE_LINE(0) sItem[new_cap];
	memset(new_ring, 0, sizeof(sItem) * new_cap);
	unsigned mask = this->cap - 1;
	for(unsigned i = 0; i < this->cap; i++) {
		new_ring[i] = this->ring[(this->head + i) & mask];
	}
	delete [] this->ring;
	this->ring = new_ring;
	this->cap = new_cap;
	this->head = 0;
	this->tail = this->count;
}

void ProcessRtpPacket::sRtpWaitBuffer::enqueue(ProcessRtpPacket *owner, batch_packet_s_process *src_batch, unsigned batch_count) {
	if(if_unlikely(this->count >= this->cap)) {
		if(this->cap < MAX_BATCHES) {
			this->grow();
		} else {
			this->drain_one(owner, true);
		}
	}
	sItem &dst = this->ring[this->tail];
	if(if_unlikely(!dst.batch_obj)) {
		dst.batch_obj = new FILE_LINE(0) batch_packet_s_process(src_batch->max_count);
	} else if(if_unlikely(dst.batch_obj->max_count < src_batch->max_count)) {
		dst.batch_obj->realloc(src_batch->max_count);
	}
	// O(1) pointer swap: zero packet copying and zero steady-state allocations.
	packet_s_process_0 **tmp_arr = dst.batch_obj->batch;
	unsigned tmp_max = dst.batch_obj->max_count;
	dst.batch_obj->batch = src_batch->batch;
	dst.batch_obj->max_count = src_batch->max_count;
	src_batch->batch = tmp_arr;
	src_batch->max_count = tmp_max;

	dst.count = batch_count;
	dst.required_sip_seq = src_batch->required_sip_seq;
	dst.enqueue_ms = getTimeMS_rdtsc();
	dst.last_pkt_time_us = batch_count ? dst.batch_obj->batch[batch_count - 1]->getTimeUS() : 0;
	if(dst.last_pkt_time_us > this->last_pkt_time_us) {
		this->last_pkt_time_us = dst.last_pkt_time_us;
	}
	src_batch->count = 0;
	src_batch->required_sip_seq = 0;

	this->tail = (this->tail + 1) & (this->cap - 1);
	unsigned next_count = this->count + 1;
	VM_ATOMIC_STORE_RELEASE(this->count, next_count);
}

bool ProcessRtpPacket::sRtpWaitBuffer::drain_one(ProcessRtpPacket *owner, bool force_all) {
	while(this->count > 0) {
		sItem &f = this->ring[this->head];
		if(is_terminating()) {
			ProcessRtpPacket::destroy_batch_packets(f.batch_obj->batch, f.count);
			this->pop_head();
			continue;
		}
		bool ready = force_all || g_sip_rtp_sync.is_done(f.required_sip_seq);
		if(!ready) {
			u_int64_t now_ms = getTimeMS_rdtsc();
			bool wall_expired = this->max_ms > 0 && now_ms >= f.enqueue_ms + this->max_ms;
			bool pkt_expired = this->max_ms > 0 && f.last_pkt_time_us > 0 &&
					   this->last_pkt_time_us >= f.last_pkt_time_us + (u_int64_t)this->max_ms * 1000ULL;
			bool cap_full = this->is_full();
			if(wall_expired || pkt_expired || cap_full) {
				if((opt_t2_boost_ht_hash_queue || hash_modify_queue_length_ms) && calltable) {
					calltable->applyHashModifyQueue(true, true, true);
				}
				ready = true;
			}
		}
		if(!ready) {
			return false;
		}
		extern bool opt_hash_modify_queue_force_flush_on_sip_sync;
		if(opt_hash_modify_queue_force_flush_on_sip_sync &&
		   (opt_t2_boost_ht_hash_queue || hash_modify_queue_length_ms) && calltable &&
		   if_unlikely(calltable->hasPendingOrApplyingHashModifyQueue())) {
			calltable->applyHashModifyQueue(true, true, true);
		}
		owner->rtp_batch(f.batch_obj, f.count);
		this->pop_head();
		return true;
	}
	return false;
}

bool ProcessRtpPacket::_push_packet__new_batch(u_int64_t time_us, packet_s_process_0 **packetS_ref) {
	cThreadMonitor::sThread::buffer_push_account_all(thread_data);
	batch_packet_s_process *slot = this->qring[this->writeit];
	if(ATOMIC_LOAD(slot->used) != 0) {
		// Deadlock prevention for SIP-to-RTP sync: flush any partial SIP batch owned by this thread
		// before blocking on rh's ring buffer so SIP can advance completed_seq while we wait.
		if(use_sip_rtp_sync() && this->type == hash) {
			PreProcessPacket *sip_stage = opt_t2_boost_direct_rtp ?
				preProcessPacket[PreProcessPacket::ppt_sip] :
				preProcessPacket[PreProcessPacket::ppt_pp_find_call];
			if(sip_stage && sip_stage->hasPendingPushBatch()) {
				sip_stage->push_batch();
			}
		}
		for(int sp = 0; sp < 16 && ATOMIC_LOAD(slot->used) != 0; sp++) {
			__ASM_PAUSE;
		}
		while(ATOMIC_LOAD(slot->used) != 0) {
			if(is_terminating() || this->term_processRtp) {
				PACKET_S_PROCESS_DESTROY(packetS_ref);
				return(false);
			}
			if(this->type == hash) {
				g_sip_rtp_sync.wake.notify_all();
			}
			uint32_t wake_tok = this->wake_free.prepare_sleep();
			if(ATOMIC_LOAD(slot->used) != 0 && !is_terminating() && !this->term_processRtp) {
				u_int64_t us_start = cThreadMonitor::sThread::buffer_push_account_sem_full_begin(thread_data);
				this->wake_free.sleep_if_marked(wake_tok, 1000);
				cThreadMonitor::sThread::buffer_push_account_sem_full_end(thread_data, us_start);
			} else {
				this->wake_free.cancel_sleep();
			}
		}
	}
	extern bool use_push_batch_limit_ms;
	extern unsigned int opt_push_batch_limit_ms;
	qring_push_index = this->writeit + 1;
	qring_push_index_count = 0;
	qring_active_push_item = slot;
	qring_active_push_item_limit_us = use_push_batch_limit_ms ? time_us + opt_push_batch_limit_ms * 1000 : 0;
	return(true);
}

void ProcessRtpPacket::_push_packet__push_batch() {
	if(use_sip_rtp_sync() && this->type == hash) {
		// Ensure every SIP signaling packet stamped before this RTP batch is already published
		// into the SIP worker queue so rh can wait for SIP-to-RTP sync without any deadlock!
		PreProcessPacket *sip_stage = opt_t2_boost_direct_rtp ?
			preProcessPacket[PreProcessPacket::ppt_sip] :
			preProcessPacket[PreProcessPacket::ppt_pp_find_call];
		if(sip_stage && sip_stage->hasPendingPushBatch()) {
			sip_stage->push_batch();
		}
		qring_active_push_item->required_sip_seq = g_sip_rtp_sync.seal_for_rtp_batch();
	} else {
		qring_active_push_item->required_sip_seq = 0;
	}
	qring_active_push_item->count = qring_push_index_count;
	__SYNC_SET(qring_active_push_item->used);
	__SYNC_INCR(this->writeit, this->qring_length);
	this->wake_filled.notify();
	if(this->type == hash && this->qring_length > 1) {
		unsigned next_w = (this->writeit + 1) % this->qring_length;
		if(if_unlikely(ATOMIC_LOAD(this->qring[next_w]->used) == 1 ||
			       ATOMIC_LOAD(this->qring[this->writeit]->used) == 1)) {
			g_sip_rtp_sync.wake.notify_all();
		}
	}
	qring_push_index = 0;
	qring_push_index_count = 0;
}

void ProcessRtpPacket::sRtpWaitBuffer::process_next(ProcessRtpPacket *owner, bool &did_work, bool &need_flush_downstream) {
	extern bool opt_hash_modify_queue_force_flush_on_sip_sync;
	if(opt_hash_modify_queue_force_flush_on_sip_sync && (opt_t2_boost_ht_hash_queue || hash_modify_queue_length_ms) && calltable) {
		calltable->applyHashModifyQueue(true, true, true);
	}
	// Drain all ready batches from qring into rtp_wait_buffer first (O(1) pointer swap)
	// so ppt_detach never blocks on the 4-batch qring while we process queued RTP batches.
	while(ATOMIC_LOAD(owner->qring[owner->readit]->used) == 1) {
		__sync_synchronize();
		batch_packet_s_process *batch = owner->qring[owner->readit];
		unsigned batch_count = batch->count;
		owner->account_batch_packets_in(batch, batch_count);
		if(is_terminating()) {
			ProcessRtpPacket::destroy_batch_packets(batch->batch, batch_count);
		} else {
			this->enqueue(owner, batch, batch_count);
		}
		owner->release_qring_batch(batch, true);
		if(this->is_full()) {
			break;
		}
	}
	if(this->drain_one(owner, false)) {
		did_work = true;
		need_flush_downstream = true;
	}
}

bool ProcessRtpPacket::sRtpWaitBuffer::wait_or_enqueue(ProcessRtpPacket *owner, batch_packet_s_process *batch, unsigned batch_count, bool &did_work, bool &need_flush_downstream) {
	extern bool opt_hash_modify_queue_force_flush_on_sip_sync;
	extern unsigned int opt_push_batch_limit_ms;
	const u_int32_t req = batch->required_sip_seq;
	const bool hq_enabled = (opt_t2_boost_ht_hash_queue || hash_modify_queue_length_ms) && calltable;
	const bool force_hq_cfg = opt_hash_modify_queue_force_flush_on_sip_sync && hq_enabled;
	if(force_hq_cfg && if_unlikely(calltable->hasPendingOrApplyingHashModifyQueue())) {
		calltable->applyHashModifyQueue(true, true, true);
		if(g_sip_rtp_sync.is_done(req)) {
			return true;
		}
	}
	// Short spin (matches HEAD's 32-iter wait_for spin); skip spinning in non-force mode when
	// hash_modify_queue is already waiting out its millisecond timer.
	if(opt_hash_modify_queue_force_flush_on_sip_sync || !calltable || !calltable->hasPendingHashModifyQueue()) {
		for(int sp = 0; sp < 32; sp++) {
			__ASM_PAUSE;
			if(g_sip_rtp_sync.is_done(req)) {
				return true;
			}
		}
	}
	// While qring still has spare slots before filling up, wait inline on g_sip_rtp_sync.wake
	// (isolated from wake_filled so SIP completions and ppt_detach never bounce cache lines).
	// When qring fills to offload_slot (1 free slot left), ppt_detach wakes g_sip_rtp_sync.wake
	// and we offload to rtp_wait_buffer so ppt_detach never stalls.
	if(owner->qring_length > 1) {
		const unsigned offload_slot = (owner->readit + (owner->qring_length > 2 ? owner->qring_length - 2 : 1)) % owner->qring_length;
		if(ATOMIC_LOAD(owner->qring[offload_slot]->used) == 0) {
			u_int64_t wait_start_ms = 0;
			const u_int64_t flush_delay_ms = opt_push_batch_limit_ms ? opt_push_batch_limit_ms : 10;
			unsigned iter = 0;
			while(!owner->term_processRtp && !is_terminating()) {
				if(!opt_hash_modify_queue_force_flush_on_sip_sync && hq_enabled) {
					calltable->applyHashModifyQueue(true);
				}
				if(g_sip_rtp_sync.is_done(req)) {
					return true;
				}
				if(ATOMIC_LOAD(owner->qring[offload_slot]->used) == 1) {
					break;
				}
				unsigned int timeout_us = 1000U;
				bool long_hq_wait = false;
				if(!opt_hash_modify_queue_force_flush_on_sip_sync && hq_enabled) {
					u_int64_t hq_rem_ms = 0;
					if(calltable->getHashModifyQueueWaitMs(&hq_rem_ms)) {
						if(hq_rem_ms == 0) {
							calltable->applyHashModifyQueue(true, true, true);
							if(g_sip_rtp_sync.is_done(req)) {
								return true;
							}
							timeout_us = 100U;
						} else {
							long_hq_wait = true;
							timeout_us = (unsigned int)(hq_rem_ms > 50 ? 50000U : hq_rem_ms * 1000U);
						}
					}
				}
				if(if_unlikely(iter > 0 || long_hq_wait)) {
					u_int64_t now_ms = getTimeMS_rdtsc();
					if(!wait_start_ms) {
						wait_start_ms = now_ms;
					} else if(this->max_ms > 0 && now_ms >= wait_start_ms + this->max_ms) {
						if(hq_enabled) {
							calltable->applyHashModifyQueue(true, true, true);
						}
						return true;
					}
					if(need_flush_downstream && (long_hq_wait || now_ms >= wait_start_ms + flush_delay_ms)) {
						owner->flushDownstream();
						need_flush_downstream = false;
					}
					if(this->max_ms > 0) {
						u_int64_t exp_ms = wait_start_ms + this->max_ms;
						if(now_ms >= exp_ms) {
							continue;
						}
						u_int64_t rem_exp_us = (exp_ms - now_ms) * 1000ULL;
						if(rem_exp_us < timeout_us) {
							timeout_us = (unsigned int)rem_exp_us;
						}
					}
				}
				if(timeout_us == 0) {
					timeout_us = 100U;
				}
				uint32_t wake_tok = g_sip_rtp_sync.wake.prepare_sleep();
				if(ATOMIC_LOAD(owner->qring[offload_slot]->used) == 0 &&
				   !owner->term_processRtp &&
				   !is_terminating() &&
				   !g_sip_rtp_sync.is_done(req)) {
					g_sip_rtp_sync.wake.sleep_if_marked(wake_tok, timeout_us);
				} else {
					g_sip_rtp_sync.wake.cancel_sleep();
				}
				++iter;
			}
			if(is_terminating()) {
				ProcessRtpPacket::destroy_batch_packets(batch->batch, batch_count);
				owner->release_qring_batch(batch, false);
				return false;
			}
		}
	}
	this->enqueue(owner, batch, batch_count);
	owner->release_qring_batch(batch, true);
	if(g_sip_rtp_sync.is_done(this->front().required_sip_seq) &&
	   this->drain_one(owner, false)) {
		did_work = true;
		need_flush_downstream = true;
	}
	return false;
}

void ProcessRtpPacket::sRtpWaitBuffer::sleep_until_ready(ProcessRtpPacket *owner, bool &need_flush_downstream) {
	extern bool opt_hash_modify_queue_force_flush_on_sip_sync;
	extern unsigned int opt_push_batch_limit_ms;
	bool hq_managed_here = opt_t2_boost_ht_hash_queue || hash_modify_queue_length_ms;
	u_int64_t hq_rem_ms = 0;
	bool has_hq = hq_managed_here && calltable && calltable->getHashModifyQueueWaitMs(&hq_rem_ms);
	if(has_hq && (hq_rem_ms == 0 || opt_hash_modify_queue_force_flush_on_sip_sync)) {
		calltable->applyHashModifyQueue(true, true, true);
		return;
	}
	sItem &f = this->front();
	unsigned int timeout_us = has_hq ?
		(unsigned int)(hq_rem_ms > 50 ? 50000U : hq_rem_ms * 1000U) :
		2000U;
	u_int64_t now_ms = getTimeMS_rdtsc();
	if(this->max_ms > 0) {
		u_int64_t exp_ms = f.enqueue_ms + this->max_ms;
		if(now_ms >= exp_ms) {
			return;
		}
		u_int64_t rem_exp_us = (exp_ms - now_ms) * 1000ULL;
		if(rem_exp_us < timeout_us) {
			timeout_us = (unsigned int)rem_exp_us;
		}
	}
	if(timeout_us == 0) {
		timeout_us = 100U;
	}
	u_int64_t flush_delay_ms = opt_push_batch_limit_ms ? opt_push_batch_limit_ms : 10;
	bool long_hq_wait = !opt_hash_modify_queue_force_flush_on_sip_sync && has_hq;
	if(need_flush_downstream && !is_terminating() && (long_hq_wait || now_ms >= f.enqueue_ms + flush_delay_ms)) {
		owner->flushDownstream();
		need_flush_downstream = false;
	}
	u_int32_t front_req = f.required_sip_seq;
	uint32_t wake_tok = owner->wake_filled.prepare_sleep();
	if(ATOMIC_LOAD(owner->qring[owner->readit]->used) != 1 &&
	   !owner->term_processRtp &&
	   !is_terminating() &&
	   !g_sip_rtp_sync.is_done(front_req)) {
		owner->wake_filled.sleep_if_marked(wake_tok, timeout_us);
	} else {
		owner->wake_filled.cancel_sleep();
	}
}

void ProcessRtpPacket::sRtpWaitBuffer::flush_on_exit(ProcessRtpPacket *owner, bool &need_flush_downstream) {
	if(!is_terminating()) {
		if((opt_t2_boost_ht_hash_queue || hash_modify_queue_length_ms) && calltable) {
			calltable->applyHashModifyQueue(true, true, true);
		}
		while(ATOMIC_LOAD(owner->qring[owner->readit]->used) == 1) {
			__sync_synchronize();
			batch_packet_s_process *batch = owner->qring[owner->readit];
			unsigned batch_count = batch->count;
			owner->account_batch_packets_in(batch, batch_count);
			this->enqueue(owner, batch, batch_count);
			owner->release_qring_batch(batch, false);
		}
		if(!this->empty()) {
			if((opt_t2_boost_ht_hash_queue || hash_modify_queue_length_ms) && calltable) {
				calltable->applyHashModifyQueue(true, true, true);
			}
			while(this->drain_one(owner, true)) {
				need_flush_downstream = true;
			}
		}
		if(need_flush_downstream) {
			owner->flushDownstream();
		}
	} else {
		while(ATOMIC_LOAD(owner->qring[owner->readit]->used) == 1) {
			__sync_synchronize();
			batch_packet_s_process *batch = owner->qring[owner->readit];
			unsigned batch_count = batch->count;
			ProcessRtpPacket::destroy_batch_packets(batch->batch, batch_count);
			owner->release_qring_batch(batch, false);
		}
		while(this->drain_one(owner, false)) {}
	}
}

void *ProcessRtpPacket::outThreadFunction() {
	this->outThreadId = get_unix_tid();
	this->thread_data = cThreadMonitor::getSelfThreadData();
	syslog(LOG_NOTICE, "start ProcessRtpPacket out thread %s/%i", this->type == hash ? "hash" : "distribute", this->outThreadId);
	extern string opt_sched_pol_rtp_prep;
	pthread_set_priority(opt_sched_pol_rtp_prep);
	bool need_flush_downstream = false;
	u_int64_t last_fused_flush_ms = getTimeMS_rdtsc();
	while(!this->term_processRtp) {
		extern bool opt_hash_modify_queue_force_flush_on_sip_sync;
		if(opt_t2_boost_ht_hash_queue && this->type == hash &&
		   (!opt_hash_modify_queue_force_flush_on_sip_sync || ATOMIC_LOAD(this->qring[this->readit]->used) != 1)) {
			calltable->applyHashModifyQueue(true);
		}
		if(this->process_rtp_packets_hash_next_threads_mod && this->type == hash) {
			if(this->process_rtp_packets_hash_next_threads_mod > 0) {
				createNextHashThread();
			} else if(this->process_rtp_packets_hash_next_threads_mod < 0) {
				termNextHashThread();
			}
			this->process_rtp_packets_hash_next_threads_mod = 0;
		}
		bool did_work = false;
		if(if_unlikely(this->type == hash && !this->rtp_wait_buffer.empty())) {
			this->rtp_wait_buffer.process_next(this, did_work, need_flush_downstream);
		} else if(ATOMIC_LOAD(this->qring[this->readit]->used) == 1) {
			__sync_synchronize();
			batch_packet_s_process *batch = this->qring[this->readit];
			unsigned count = batch->count;
			this->account_batch_packets_in(batch, count);
			if(if_unlikely(is_terminating())) {
				ProcessRtpPacket::destroy_batch_packets(batch->batch, count);
				this->release_qring_batch(batch, false);
			} else {
				bool batch_ready = true;
				if(this->type == hash && !g_sip_rtp_sync.is_done(batch->required_sip_seq)) {
					batch_ready = this->rtp_wait_buffer.wait_or_enqueue(this, batch, count, did_work, need_flush_downstream);
				}
				if(if_likely(batch_ready)) {
					extern bool opt_hash_modify_queue_force_flush_on_sip_sync;
					if(this->type == hash && opt_hash_modify_queue_force_flush_on_sip_sync &&
					   (opt_t2_boost_ht_hash_queue || hash_modify_queue_length_ms) && calltable &&
					   if_unlikely(calltable->hasPendingOrApplyingHashModifyQueue())) {
						calltable->applyHashModifyQueue(true, true, true);
					}
					this->rtp_batch(batch, count);
					this->release_qring_batch(batch, true);
					did_work = true;
					need_flush_downstream = true;
				}
			}
		}
		if(did_work) {
			bool fused_rd = (this->type == hash && process_rtp_packets_distribute_threads_use == 0);
			if(fused_rd && rtp_threads) {
				extern unsigned int opt_push_batch_limit_ms;
				u_int64_t limit_ms = opt_push_batch_limit_ms ? opt_push_batch_limit_ms : 100;
				u_int64_t now_ms = getTimeMS_rdtsc();
				if(now_ms >= last_fused_flush_ms + limit_ms) {
					extern int num_threads_max;
					for(int i = 0; i < num_threads_max; i++) {
						if(rtp_threads[i].threadId && rtp_threads[i].qring_push_index_count &&
						   now_ms >= rtp_threads[i].qring_active_push_first_ms + limit_ms) {
							rtp_threads[i].push_batch();
						}
					}
					last_fused_flush_ms = now_ms;
				}
			}
			if((this->type == distribute || fused_rd) && rtp_threads) {
				u_int32_t now_s = getTimeS_rdtsc();
				if(last_rtp_threads_push + 10 < now_s) {
					extern int num_threads_max;
					for(int i = 0; i < num_threads_max; i++) {
						if(rtp_threads[i].threadId && rtp_threads[i].remove_flag &&
						   rtp_threads[i].last_use_time_s + 30 < now_s) {
							if(!opt_t2_boost || fused_rd) {
								rtp_threads[i].push_batch();
							} else {
								rtp_threads[i].push_thread_buffer(indexThread);
							}
						}
					}
					last_rtp_threads_push = now_s;
				}
			}
		} else if(if_unlikely(this->type == hash && !this->rtp_wait_buffer.empty())) {
			this->rtp_wait_buffer.sleep_until_ready(this, need_flush_downstream);
		} else {
			for(int sp = 0; sp < 16 && ATOMIC_LOAD(this->qring[this->readit]->used) != 1; sp++) {
				__ASM_PAUSE;
			}
			if(ATOMIC_LOAD(this->qring[this->readit]->used) != 1 && !this->term_processRtp) {
				extern unsigned int opt_push_batch_limit_ms;
				unsigned int timeout_us = need_flush_downstream ?
					(opt_push_batch_limit_ms ? opt_push_batch_limit_ms * 1000U : 10000U) :
					50000U;
				if(opt_t2_boost_ht_hash_queue && this->type == hash && calltable) {
					u_int64_t hq_rem_ms = 0;
					if(calltable->getHashModifyQueueWaitMs(&hq_rem_ms)) {
						if(hq_rem_ms == 0) {
							calltable->applyHashModifyQueue(true, true, true);
							continue;
						}
						unsigned int hq_us = (unsigned int)(hq_rem_ms > 50 ? 50000U : hq_rem_ms * 1000U);
						if(hq_us < timeout_us) {
							timeout_us = hq_us;
						}
					}
				}
				uint32_t wake_tok = this->wake_filled.prepare_sleep();
				if(ATOMIC_LOAD(this->qring[this->readit]->used) != 1 && !this->term_processRtp) {
					this->wake_filled.sleep_if_marked(wake_tok, timeout_us);
				} else {
					this->wake_filled.cancel_sleep();
				}
				if(ATOMIC_LOAD(this->qring[this->readit]->used) != 1 && need_flush_downstream && !is_terminating()) {
					this->flushDownstream();
					need_flush_downstream = false;
				}
			}
		}
	}
	if(this->type == hash) {
		this->rtp_wait_buffer.flush_on_exit(this, need_flush_downstream);
	}
	if((opt_t2_boost_ht_hash_queue || hash_modify_queue_length_ms) && this->type == hash && calltable) {
		calltable->applyHashModifyQueue(true, true, true);
	}
	syslog(LOG_NOTICE, "stop ProcessRtpPacket out thread %s/%i", this->getNameTypeThread().c_str(), this->outThreadId);
	return(NULL);
}

void ProcessRtpPacket::flushDownstream() {
	switch(this->type) {
	case hash:
		if(process_rtp_packets_distribute_threads_use == 0) {
			if(rtp_threads) {
				extern int num_threads_max;
				for(int i = 0; i < num_threads_max; i++) {
					if(rtp_threads[i].threadId) {
						rtp_threads[i].push_batch();
					}
				}
			}
		} else {
			for(int i = 0; i < process_rtp_packets_distribute_threads_use; i++) {
				processRtpPacketDistribute[i]->push_batch();
			}
		}
		break;
	case distribute:
		if(rtp_threads) {
			extern int num_threads_max;
			if(!opt_t2_boost) {
				for(int i = 0; i < num_threads_max; i++) {
					if(rtp_threads[i].threadId) {
						rtp_threads[i].push_batch();
					}
				}
			} else {
				for(int i = 0; i < num_threads_max; i++) {
					if(rtp_threads[i].threadId) {
						rtp_threads[i].push_thread_buffer(indexThread);
					}
				}
			}
		}
		break;
	}
}

inline bool ProcessRtpPacket::find_hash_add_call(packet_s_process_0 *packetS, CallBranch *c_branch, Call *call,
						 int8_t iscaller, u_int16_t is_rtcp, const s_sdp_flags &sdp_flags,
						 unsigned *counters, unsigned &counter_rtp_only_packets, bool &use_dtls_queue) {
	if(call->isAllocFlagOK() && !call->proc.stopProcessing) {
		#if not EXPERIMENTAL_SUPPRESS_CALL_CONFIRMATION_FOR_RTP_PROCESSING
		if(call_confirmation_for_rtp_processing(call, iscaller, is_rtcp, c_branch, &packetS->call_info, packetS)) {
		#endif
			if(packetS->call_info.length >= packetS->max_calls()) {
				return(false);
			}
			++counters[1];
			if(!is_rtcp) {
				++counter_rtp_only_packets;
			}
			if(ENABLE_DTLS_QUEUE &&
			   sdp_flags.protocol == sdp_proto_srtp &&
			   !call->existsSrtpCryptoConfig() &&
			   call->existsSrtpFingerprint() &&
			   !use_dtls_queue) {
				if(opt_ssl_enable_dtls_queue == 2) {
					if(dtls_queue.existsContent()) {
						unsigned c = dtls_queue.existsLink(packetS);
						bool needMove = false;
						call->dtls_queue_lock();
						if(call->dtls.queue_move < c) {
							call->dtls.queue_move = c;
							needMove = true;
						}
						call->dtls_queue_unlock();
						if(needMove && !packetS->insert_packets) {
							dtls_queue.moveToPacket(packetS, true);
							call->dtls.queue_move = c;
						}
						use_dtls_queue = true;
					}
				} else {
					if(!call->dtls.queue_move && dtls_queue.existsContent()) {
						dtls_queue.lock();
						if(dtls_queue.existsLink(packetS) && !packetS->insert_packets) {
							dtls_queue.moveToPacket(packetS, opt_ssl_dtls_queue_keep);
							call->dtls.queue_move = true;
						}
						dtls_queue.unlock();
						use_dtls_queue = true;
					}
				}
			}
			packetS->blockstore_addflag(34 /*pb lock flag*/);
			int idx = packetS->call_info.length;
			packetS->call_info.calls[idx].c_branch = c_branch;
			packetS->call_info.calls[idx].iscaller = iscaller;
			packetS->call_info.calls[idx].is_rtcp = is_rtcp;
			packetS->call_info.calls[idx].sdp_flags = sdp_flags;
			if(if_unlikely(VM_ATOMIC_LOAD_RELAXED(call->proc.use_rtcp_mux) && !packetS->call_info.calls[idx].sdp_flags.rtcp_mux)) {
				s_sdp_flags sdp_flags_other_side;
				bool has_other = packetS->call_info.find_by_dest ?
						 calltable->get_sdp_flags_in_hashfind_by_ip_port(call, c_branch, packetS->saddr_(), packetS->source_(), &sdp_flags_other_side, false) :
						 calltable->get_sdp_flags_in_hashfind_by_ip_port(call, c_branch, packetS->daddr_(), packetS->dest_(), &sdp_flags_other_side, false);
				if(has_other && sdp_flags_other_side.rtcp_mux) {
					packetS->call_info.calls[idx].sdp_flags.rtcp_mux = true;
				}
			}
			packetS->call_info.calls[idx].multiple_calls = false;
			packetS->call_info.calls[idx].thread_num_rd = call->proc.thread_num_rd;
			__SYNC_INC(call->queue.rtp_in);
			__SYNC_INC(packetS->call_info.length);
			if(packetS->call_info.length >= packetS->max_calls()) {
				return(false);
			}
		#if not EXPERIMENTAL_SUPPRESS_CALL_CONFIRMATION_FOR_RTP_PROCESSING
		}
		#endif
	} else if(!call->isAllocFlagOK() && !VM_ATOMIC_EXCHANGE_RELAXED(call->lifecycle.bad_flags_warning[1], true)) {
		syslog(LOG_WARNING, "WARNING: bad flags in call: %s: alloc_flag: %i, stop_processing: %i (find_hash)",
		       call->id.call_id.c_str(),
		       call->alloc_flag, call->proc.stopProcessing);
	}
	return(true);
}

inline void ProcessRtpPacket::find_hash_finalize(packet_s_process_0 *packetS, unsigned counter_rtp_only_packets) {
	if(if_unlikely(counter_rtp_only_packets > 1
	   #if not EXPERIMENTAL_SUPPRESS_AUDIOCODES
	   && !packetS->audiocodes
	   #endif
	   )) {
		for(int i = 0; i < packetS->call_info.length; i++) {
			if(!packetS->call_info.calls[i].is_rtcp) {
				packetS->call_info.calls[i].multiple_calls = true;
			}
		}
	}
}

template<bool SemConsumeMode>
inline void ProcessRtpPacket::find_hash_range(packet_s_process_0 **batch_packets, unsigned range_begin, unsigned range_end,
					      unsigned *counters, u_int16_t stack_queue_index,
					      bool enable_dtls_with_lock, bool enable_dtls_lockless,
					      sBatchBlockUnlock *batch_unlock) {
	const cCallsHash &calls_hash = calltable->getCallsHash();
	const bool ipv4_ready = calls_hash.isReadyIPv4();
	const bool check_end_call_rtp = (hash_modify_queue_length_ms != 0);
	struct sMiniBatch {
		packet_s_process_0 *packetS;
		u_int64_t h_dst;
		u_int64_t h_src;
		sCallsHashSlotIPv4 *slot;
		sSdpMultiplicationCallNode *sdp_mul_first;
		sSdpMultiplicationCallNode *sdp_mul_prefetch;
		u_int32_t d_ip;
		u_int32_t s_ip;
		int32_t slot_idx_dst;
		int32_t slot_idx_src;
		u_int16_t d_port;
		u_int16_t s_port;
		u_int8_t mode;    // 0 = skip, 1 = IPv4 fast path, 2 = IPv6 fallback
		u_int8_t find_by_dest;
	} items[16];
	for(unsigned mb_base = range_begin; mb_base < range_end; mb_base += 16u) {
		unsigned n = range_end - mb_base;
		if(n > 16u) {
			n = 16u;
		}
		// Pass 1: validate packets, compute IPv4 hashes, prefetch L3-resident ctrl[] groups
		for(unsigned k = 0; k < n; ++k) {
			if(if_likely(mb_base + k + 8u < range_end)) {
				__builtin_prefetch(batch_packets[mb_base + k + 8u], 1, 1);
			}
			packet_s_process_0 *packetS = batch_packets[mb_base + k];
			items[k].packetS = packetS;
			if(if_unlikely(!packetS)) {
				syslog(LOG_NOTICE, "NULL packetS in %s %i", __FILE__, __LINE__);
				items[k].mode = 0;
				continue;
			}
			if(if_unlikely(enable_dtls_lockless && packetS->isDtlsHandshake())) {
				items[k].mode = 0;
				continue;
			}
			packetS->init2_rtp();
			#if not EXPERIMENTAL_PACKETS_WITHOUT_IP
			const vmIP *da = packetS->daddr_pt_();
			const vmIP *sa = packetS->saddr_pt_();
			if(if_unlikely(!ipv4_ready || cCallsHashUtil::isVmIPv6(*da) || cCallsHashUtil::isVmIPv6(*sa))) {
				items[k].mode = 2;
				continue;
			}
			items[k].d_ip = da->getIPv4();
			items[k].s_ip = sa->getIPv4();
			#else
			vmIP da = packetS->daddr_();
			vmIP sa = packetS->saddr_();
			if(if_unlikely(!ipv4_ready || cCallsHashUtil::isVmIPv6(da) || cCallsHashUtil::isVmIPv6(sa))) {
				items[k].mode = 2;
				continue;
			}
			items[k].d_ip = da.getIPv4();
			items[k].s_ip = sa.getIPv4();
			#endif
			items[k].d_port = packetS->dest_().getPort();
			items[k].s_port = packetS->source_().getPort();
			items[k].h_dst = cCallsHashUtil::hashIPv4(items[k].d_ip, items[k].d_port);
			items[k].h_src = cCallsHashUtil::hashIPv4(items[k].s_ip, items[k].s_port);
			calls_hash.prefetchCtrlIPv4(items[k].h_dst);
			calls_hash.prefetchCtrlIPv4(items[k].h_src);
			items[k].mode = 1;
		}
		// Pass 2: SIMD match ctrl[] -> prefetch 32B slots[] ONLY on hash tag hit
		for(unsigned k = 0; k < n; ++k) {
			if(if_unlikely(items[k].mode != 1)) {
				continue;
			}
			int32_t slot_idx_dst = calls_hash.probeFirstGroupIPv4(items[k].h_dst);
			items[k].slot_idx_dst = slot_idx_dst;
			if(slot_idx_dst == 0) {
				items[k].slot_idx_src = calls_hash.probeFirstGroupIPv4(items[k].h_src);
			} else {
				items[k].slot_idx_src = -2; // src probe skipped; falls back to full lookup if dst fails key verify
			}
		}
		// Pass 3: verify slot key match, prefetch Call hot cache lines & first sdp_mul node
		bool any_sdp_mul = false;
		for(unsigned k = 0; k < n; ++k) {
			if(if_unlikely(items[k].mode != 1)) {
				continue;
			}
			sCallsHashSlotIPv4 *slot = NULL;
			u_int8_t find_by_dest = 0;
			int32_t slot_idx_dst = items[k].slot_idx_dst;
			if(slot_idx_dst > 0) {
				sCallsHashSlotIPv4 *dst_slot = calls_hash.getSlotIPv4ByIndex(slot_idx_dst);
				if(if_likely(dst_slot->ipv4 == items[k].d_ip && dst_slot->port == items[k].d_port)) {
					slot = dst_slot;
					find_by_dest = 1;
				}
			} else if(if_unlikely(slot_idx_dst < 0)) {
				sCallsHashSlotIPv4 *dst_slot = calls_hash.findIPv4ByHash(items[k].h_dst, items[k].d_ip, items[k].d_port);
				if(dst_slot) {
					slot = dst_slot;
					find_by_dest = 1;
				}
			}
			if(!slot) {
				int32_t slot_idx_src = items[k].slot_idx_src;
				if(slot_idx_src > 0) {
					sCallsHashSlotIPv4 *src_slot = calls_hash.getSlotIPv4ByIndex(slot_idx_src);
					if(if_likely(src_slot->ipv4 == items[k].s_ip && src_slot->port == items[k].s_port)) {
						slot = src_slot;
					}
				} else if(if_unlikely(slot_idx_src < 0)) {
					slot = calls_hash.findIPv4ByHash(items[k].h_src, items[k].s_ip, items[k].s_port);
				}
			}
			items[k].slot = slot;
			items[k].find_by_dest = find_by_dest;
			items[k].sdp_mul_first = NULL;
			items[k].sdp_mul_prefetch = NULL;
			if(slot) {
				Call *call = slot->call;
				__builtin_prefetch(call, 0, 1);
				__builtin_prefetch(&call->proc, 0, 1);
				__builtin_prefetch((void*)&call->queue.rtp_in, 1, 1);
				if(check_end_call_rtp) {
					__builtin_prefetch((void*)&slot->c_branch->end_call_rtp, 0, 1);
				}
				u_int32_t mul_idx = slot->sdp_mul_idx;
				if(mul_idx != 0u) {
					sSdpMultiplicationCallNode *mul_node = calls_hash.getSdpMultiplicationNode(mul_idx);
					items[k].sdp_mul_first = mul_node;
					items[k].sdp_mul_prefetch = mul_node;
					__builtin_prefetch(mul_node, 0, 1);
					any_sdp_mul = true;
				}
			}
		}
		// Pass 3b (only when any packet in mini-batch has SDP multiplication):
		// prefetch Call hot cache lines & next nodes across hops 2..5 in parallel
		for(unsigned depth = 0; any_sdp_mul && depth < 4u; ++depth) {
			any_sdp_mul = false;
			for(unsigned k = 0; k < n; ++k) {
				if(items[k].mode == 1 && items[k].sdp_mul_prefetch != NULL) {
					sSdpMultiplicationCallNode *mul_node = items[k].sdp_mul_prefetch;
					Call *mul_call = mul_node->call;
					__builtin_prefetch(mul_call, 0, 1);
					__builtin_prefetch(&mul_call->proc, 0, 1);
					__builtin_prefetch((void*)&mul_call->queue.rtp_in, 1, 1);
					if(check_end_call_rtp) {
						__builtin_prefetch((void*)&mul_node->c_branch->end_call_rtp, 0, 1);
					}
					u_int32_t next_idx = mul_node->next_idx;
					if(next_idx != 0u) {
						sSdpMultiplicationCallNode *next_mul_node = calls_hash.getSdpMultiplicationNode(next_idx);
						items[k].sdp_mul_prefetch = next_mul_node;
						__builtin_prefetch(next_mul_node, 0, 1);
						any_sdp_mul = true;
					} else {
						items[k].sdp_mul_prefetch = NULL;
					}
				}
			}
		}
		// Pass 4: complete confirmation, call_info & dispatch in exact order
		for(unsigned k = 0; k < n; ++k) {
			unsigned batch_index = mb_base + k;
			if(if_unlikely(items[k].mode == 0)) {
				this->hash_find_flag[batch_index] = -2;
				if(SemConsumeMode) {
					sem_post(&this->sem_items_ready);
				}
				continue;
			}
			packet_s_process_0 *packetS = items[k].packetS;
			if(if_unlikely(items[k].mode == 2)) {
				this->find_hash(packetS, counters, false);
			} else {
				packetS->blockstore_addflag(31 /*pb lock flag*/);
				packetS->call_info.length = 0;
				packetS->call_info.find_by_dest = false;
				sCallsHashSlotIPv4 *slot = items[k].slot;
				if(slot) {
					if(items[k].find_by_dest) {
						packetS->call_info.find_by_dest = true;
						packetS->blockstore_addflag(32 /*pb lock flag*/);
					} else {
						packetS->blockstore_addflag(33 /*pb lock flag*/);
					}
					unsigned counter_rtp_only_packets = 0;
					bool use_dtls_queue = false;
					++counters[0];
					if(this->find_hash_add_call(packetS, slot->c_branch, slot->call,
								    slot->iscaller, slot->is_rtcp, slot->sdp_flags,
								    counters, counter_rtp_only_packets, use_dtls_queue) &&
					   items[k].sdp_mul_first != NULL) {
						for(sSdpMultiplicationCallNode *mul_node = items[k].sdp_mul_first; mul_node != NULL; ) {
							u_int32_t next_idx = mul_node->next_idx;
							sSdpMultiplicationCallNode *next_mul_node = next_idx ? calls_hash.getSdpMultiplicationNode(next_idx) : NULL;
							if(next_mul_node) {
								__builtin_prefetch(next_mul_node, 0, 1);
							}
							if(!this->find_hash_add_call(packetS, mul_node->c_branch, mul_node->call,
										     mul_node->iscaller, mul_node->is_rtcp, mul_node->sdp_flags,
										     counters, counter_rtp_only_packets, use_dtls_queue)) {
								break;
							}
							mul_node = next_mul_node;
						}
					}
					this->find_hash_finalize(packetS, counter_rtp_only_packets);
				} else if(if_unlikely(opt_sdp_use_candidate_srflx)) {
					cCallsHash::sLookupResult sdp_cand_res = calltable->hashfind_by_ip_port(packetS->saddr_(), vmPort(items[k].d_port), ip_port_call_info::_ta_sdp_candidate);
					if(!sdp_cand_res.found()) {
						sdp_cand_res = calltable->hashfind_by_ip_port(packetS->daddr_(), vmPort(items[k].s_port), ip_port_call_info::_ta_sdp_candidate);
						if(sdp_cand_res.found()) {
							packetS->call_info.find_by_dest = true;
						}
					}
					if(sdp_cand_res.found()) {
						unsigned counter_rtp_only_packets = 0;
						bool use_dtls_queue = false;
						++counters[0];
						if(sdp_cand_res.slot_ipv4) {
							sCallsHashSlotIPv4 *cand_slot = sdp_cand_res.slot_ipv4;
							if(this->find_hash_add_call(packetS, cand_slot->c_branch, cand_slot->call,
										    cand_slot->iscaller, cand_slot->is_rtcp, cand_slot->sdp_flags,
										    counters, counter_rtp_only_packets, use_dtls_queue) &&
							   cand_slot->sdp_mul_idx != 0u) {
								for(u_int32_t idx = cand_slot->sdp_mul_idx; idx != 0u; ) {
									sSdpMultiplicationCallNode *mul_node = calls_hash.getSdpMultiplicationNode(idx);
									if(!this->find_hash_add_call(packetS, mul_node->c_branch, mul_node->call,
												     mul_node->iscaller, mul_node->is_rtcp, mul_node->sdp_flags,
												     counters, counter_rtp_only_packets, use_dtls_queue)) {
										break;
									}
									idx = mul_node->next_idx;
								}
							}
						} else if(sdp_cand_res.call_entry) {
							call_rtp *call_entry = sdp_cand_res.call_entry;
							if(this->find_hash_add_call(packetS, call_entry->c_branch, call_entry->call,
										    call_entry->iscaller, call_entry->is_rtcp, call_entry->sdp_flags,
										    counters, counter_rtp_only_packets, use_dtls_queue) &&
							   sdp_cand_res.next_sdp_mul_idx != 0u) {
								for(u_int32_t idx = sdp_cand_res.next_sdp_mul_idx; idx != 0u; ) {
									sSdpMultiplicationCallNode *mul_node = calls_hash.getSdpMultiplicationNode(idx);
									if(!this->find_hash_add_call(packetS, mul_node->c_branch, mul_node->call,
												     mul_node->iscaller, mul_node->is_rtcp, mul_node->sdp_flags,
												     counters, counter_rtp_only_packets, use_dtls_queue)) {
										break;
									}
									idx = mul_node->next_idx;
								}
							}
						}
						this->find_hash_finalize(packetS, counter_rtp_only_packets);
					}
				}
			}
			if(if_likely(packetS->call_info.length > 0)) {
				this->hash_find_flag[batch_index] = 1;
			} else if(enable_dtls_with_lock && packetS->isDtlsHandshake()) {
				dtls_queue.push(packetS, opt_ssl_dtls_queue_keep, true);
				this->hash_find_flag[batch_index] = -2;
			} else {
				PACKET_S_PROCESS_PUSH_TO_STACK(&packetS, stack_queue_index, batch_unlock);
				this->hash_find_flag[batch_index] = -1;
			}
			if(SemConsumeMode) {
				sem_post(&this->sem_items_ready);
			}
		}
	}
}

void *ProcessRtpPacket::nextThreadFunction(int next_thread_index_plus) {
	unsigned int tid = get_unix_tid();
	this->hash_next_threads[next_thread_index_plus - 1].thread_id = tid;
	syslog(LOG_NOTICE, "start ProcessRtpPacket next thread %s/%i", this->type == hash ? "hash" : "distribute", this->hash_next_threads[next_thread_index_plus - 1].thread_id);
	extern string opt_sched_pol_rtp_prep;
	pthread_set_priority(opt_sched_pol_rtp_prep);
	unsigned int usleepCounter = 0;
	s_hash_next_thread *hash_thread = &this->hash_next_threads[next_thread_index_plus - 1];
	s_hash_thread_data *hash_thread_data = &hash_thread->hash_data;
	while(!hash_thread->terminate) {
		if(opt_process_rtp_packets_hash_next_thread_sem_sync) {
			if(vm_sem_wait(&hash_thread->sem_sync) != 0) {
				continue;
			}
		} else {
			while(!hash_thread_data->data_ready && !hash_thread->terminate) {
				extern unsigned int opt_rtp_batch_usleep;
				if(opt_rtp_batch_usleep) {
					USLEEP(opt_rtp_batch_usleep);
				} else {
					__ASM_PAUSE;
				}
			}
			hash_thread_data->data_ready = 0;
		}
		if(hash_thread->terminate && !hash_thread_data->processing) {
			break;
		}
		if(hash_thread_data->processing && hash_thread_data->batch) {
			unsigned batch_index_start = hash_thread_data->start;
			unsigned batch_index_end = hash_thread_data->end;
			unsigned batch_index_skip = hash_thread_data->skip;
			bool ENABLE_DTLS_QUEUE_WITH_LOCK_ = ENABLE_DTLS_QUEUE_WITH_LOCK;
			bool ENABLE_DTLS_QUEUE_LOCKLESS_ = ENABLE_DTLS_QUEUE_LOCKLESS;
			bool do_signal_done = hash_thread_data->signal_done;
			bool sem_consume_mode = opt_process_rtp_packets_hash_next_thread_sem_sync == 2 && batch_index_skip > 1 && opt_use_sem_items_ready && !do_signal_done;
			sBatchBlockUnlock batch_unlock;
			const int rw_slot = next_thread_index_plus;
			packet_s_process_0 **batch_packets = hash_thread_data->batch->batch;
			u_int16_t stack_queue_index = 30 + next_thread_index_plus - 1;
			unsigned chunk_size = batch_chunk_size(batch_index_start, batch_index_end, batch_index_skip, 16u);
			for(unsigned chunk_base = batch_chunk_base(batch_index_start, batch_index_skip, chunk_size);
			    chunk_base < batch_index_end;
			    chunk_base += batch_index_skip * chunk_size) {
				unsigned chunk_end = chunk_base + chunk_size;
				if(chunk_end > batch_index_end) {
					chunk_end = batch_index_end;
				}
				calltable->lock_calls_hash_read_slot(rw_slot);
				if(if_unlikely(sem_consume_mode)) {
					this->find_hash_range<true>(batch_packets, chunk_base, chunk_end,
								    hash_thread_data->counters, stack_queue_index,
								    ENABLE_DTLS_QUEUE_WITH_LOCK_, ENABLE_DTLS_QUEUE_LOCKLESS_,
								    &batch_unlock);
				} else {
					this->find_hash_range<false>(batch_packets, chunk_base, chunk_end,
								     hash_thread_data->counters, stack_queue_index,
								     ENABLE_DTLS_QUEUE_WITH_LOCK_, ENABLE_DTLS_QUEUE_LOCKLESS_,
								     &batch_unlock);
				}
				calltable->unlock_calls_hash_read_slot(rw_slot);
			}
			batch_unlock.flush();
			hash_thread_data->processing = 0;
			__SYNC_DEC(this->active_threads_for_batch);
			if(opt_process_rtp_packets_hash_next_thread_sem_sync == 2 && hash_thread->sem_done_inited &&
			   do_signal_done) {
				sem_post(&hash_thread->sem_done);
			}
			usleepCounter = 0;
		} else {
			extern unsigned int opt_rtp_batch_usleep;
			if(opt_rtp_batch_usleep) {
				USLEEP_C(opt_rtp_batch_usleep, usleepCounter++);
			} else {
				__ASM_PAUSE;
			}
		}
	}
	syslog(LOG_NOTICE, "stop ProcessRtpPacket next thread %s/%i", this->getNameTypeThread().c_str(), tid);
	return(NULL);
}

void ProcessRtpPacket::rtp_batch(batch_packet_s_process *batch, unsigned count) {
	if(type == hash) {
		if(opt_t2_boost_ht_hash_queue && opt_pipeline_v2 && (!opt_t2_boost_direct_rtp || !use_sip_rtp_sync())) {
			calltable->applyHashModifyQueue(true, true, true);
		}
		int _process_rtp_packets_hash_next_threads = this->process_rtp_packets_hash_next_threads;
		int _process_rtp_packets_distribute_threads_use = process_rtp_packets_distribute_threads_use;
		int _find_hash_only_in_next_threads = opt_process_rtp_packets_hash_next_thread_sem_sync >= 1 && _process_rtp_packets_hash_next_threads > 1;
		unsigned batch_index_distribute = 0;
		memset((void*)this->hash_find_flag, 0, count * sizeof(this->hash_find_flag[0]));
		if(ENABLE_DTLS_QUEUE_LOCKLESS) {
			u_int64_t time_ms = getTimeMS_rdtsc();
			if(time_ms > dtls_queue.last_cleanup_ms + dtls_queue.cleanup_interval_ms) {
				dtls_queue._cleanup(time_ms);
			}
			for(unsigned i = 0; i < count; i++) {
				packet_s_process_0 *packetS = batch->batch[i];
				if(packetS && packetS->isDtlsHandshake()) {
					packetS->init2_rtp();
					dtls_queue.push(packetS, true, false);
				}
			}
		}
		// Reader slots of Calltable::calls_hash_rwlock (cDistributedRWLock) are acquired per-chunk
		// inside hash_next_threads / main thread (zero shared cache-line writes on the RTP read path).
		if(this->hash_next_threads[0].thread_handle && !this->term_processRtp) {
			__SYNC_SET_TO(this->active_threads_for_batch, _process_rtp_packets_hash_next_threads);
			for(int i = 0; i < _process_rtp_packets_hash_next_threads; i++) {
				this->hash_next_threads[i].hash_data.null();
				if(_find_hash_only_in_next_threads) {
					this->hash_next_threads[i].hash_data.start = i;
					this->hash_next_threads[i].hash_data.end = count;
					this->hash_next_threads[i].hash_data.skip = _process_rtp_packets_hash_next_threads;
				} else {
					this->hash_next_threads[i].hash_data.start = count / (_process_rtp_packets_hash_next_threads + 1) * (i + 1);
					this->hash_next_threads[i].hash_data.end = i == (_process_rtp_packets_hash_next_threads - 1) ? 
										    count : 
										    count / (_process_rtp_packets_hash_next_threads + 1) * (i + 2);
					this->hash_next_threads[i].hash_data.skip = 1;
				}
				this->hash_next_threads[i].hash_data.batch = batch;
				this->hash_next_threads[i].hash_data.signal_done = !_find_hash_only_in_next_threads;
				this->hash_next_threads[i].hash_data.processing = 1;
				if(opt_process_rtp_packets_hash_next_thread_sem_sync) {
					sem_post(&this->hash_next_threads[i].sem_sync);
				} else {
					this->hash_next_threads[i].hash_data.data_ready = 1;
				}
			}
			if(_find_hash_only_in_next_threads) {
				if(opt_process_rtp_packets_hash_next_thread_sem_sync == 2 && opt_use_sem_items_ready) {
					while(batch_index_distribute < count) {
						if(this->hash_find_flag[batch_index_distribute] != 0) {
							packet_s_process_0 *packetS = batch->batch[batch_index_distribute];
							batch->batch[batch_index_distribute] = NULL;
							if(this->hash_find_flag[batch_index_distribute] == 1) {
								if(sverb.sniffer_threads_ext > 1 && thread_data) {
									thread_data->inc_packets_out(packetS->header_pt->caplen);
								}
								this->rtp_packet_distr(packetS, _process_rtp_packets_distribute_threads_use);
							}
							++batch_index_distribute;
							sem_trywait(&this->sem_items_ready);
						} else {
							vm_sem_wait(&this->sem_items_ready);
						}
					}
					unsigned int wait_counter = 0;
					while(this->active_threads_for_batch > 0) {
						extern unsigned int opt_rtp_batch_usleep;
						BATCH_SYNC_WAIT(opt_rtp_batch_usleep, &wait_counter);
					}
					while(sem_trywait(&this->sem_items_ready) == 0);
				} else {
					unsigned int wait_counter = 0;
					while(this->active_threads_for_batch > 0) {
						if(batch_index_distribute < count &&
						   this->hash_find_flag[batch_index_distribute] != 0) {
							packet_s_process_0 *packetS = batch->batch[batch_index_distribute];
							batch->batch[batch_index_distribute] = NULL;
							if(this->hash_find_flag[batch_index_distribute] == 1) {
								if(sverb.sniffer_threads_ext > 1 && thread_data) {
									thread_data->inc_packets_out(packetS->header_pt->caplen);
								}
								this->rtp_packet_distr(packetS, _process_rtp_packets_distribute_threads_use);
							}
							++batch_index_distribute;
							wait_counter = 0;
						} else {
							extern unsigned int opt_rtp_batch_usleep;
							BATCH_SYNC_WAIT(opt_rtp_batch_usleep, &wait_counter);
						}
					}
				}
				for(int i = 0; i < _process_rtp_packets_hash_next_threads; i++) {
					counter_rtp_packets[0] += this->hash_next_threads[i].hash_data.counters[0];
					counter_rtp_packets[1] += this->hash_next_threads[i].hash_data.counters[1];
				}
			} else {
				unsigned rtp_counters[2] = { 0, 0 };
				bool ENABLE_DTLS_QUEUE_WITH_LOCK_ = ENABLE_DTLS_QUEUE_WITH_LOCK;
				bool ENABLE_DTLS_QUEUE_LOCKLESS_ = ENABLE_DTLS_QUEUE_LOCKLESS;
				sBatchBlockUnlock batch_unlock;
				unsigned main_end = count / (_process_rtp_packets_hash_next_threads + 1);
				for(unsigned chunk_base = 0; chunk_base < main_end; chunk_base += 64u) {
					unsigned chunk_end = chunk_base + 64u;
					if(chunk_end > main_end) chunk_end = main_end;
					calltable->lock_calls_hash_read_slot(0);
					this->find_hash_range<false>(batch->batch, chunk_base, chunk_end,
								     rtp_counters, 5, ENABLE_DTLS_QUEUE_WITH_LOCK_, ENABLE_DTLS_QUEUE_LOCKLESS_,
								     &batch_unlock);
					calltable->unlock_calls_hash_read_slot(0);
				}
				batch_unlock.flush();
				if(opt_process_rtp_packets_hash_next_thread_sem_sync == 2) {
					for(int i = 0; i < _process_rtp_packets_hash_next_threads; i++) {
						vm_sem_wait(&this->hash_next_threads[i].sem_done);
					}
				} else {
					unsigned int wait_counter = 0;
					while(this->active_threads_for_batch > 0) {
						extern unsigned int opt_rtp_batch_usleep;
						BATCH_SYNC_WAIT(opt_rtp_batch_usleep, &wait_counter);
					}
				}
				counter_rtp_packets[0] += rtp_counters[0];
				counter_rtp_packets[1] += rtp_counters[1];
				for(int i = 0; i < _process_rtp_packets_hash_next_threads; i++) {
					counter_rtp_packets[0] += this->hash_next_threads[i].hash_data.counters[0];
					counter_rtp_packets[1] += this->hash_next_threads[i].hash_data.counters[1];
				}
			}
		} else {
			unsigned rtp_counters[2] = { 0, 0 };
			bool ENABLE_DTLS_QUEUE_WITH_LOCK_ = ENABLE_DTLS_QUEUE_WITH_LOCK;
			bool ENABLE_DTLS_QUEUE_LOCKLESS_ = ENABLE_DTLS_QUEUE_LOCKLESS;
			sBatchBlockUnlock batch_unlock;
			for(unsigned chunk_base = 0; chunk_base < count; chunk_base += 64u) {
				unsigned chunk_end = chunk_base + 64u;
				if(chunk_end > count) chunk_end = count;
				calltable->lock_calls_hash_read_slot(0);
				this->find_hash_range<false>(batch->batch, chunk_base, chunk_end,
							     rtp_counters, 5, ENABLE_DTLS_QUEUE_WITH_LOCK_, ENABLE_DTLS_QUEUE_LOCKLESS_,
							     &batch_unlock);
				calltable->unlock_calls_hash_read_slot(0);
			}
			batch_unlock.flush();
			counter_rtp_packets[0] += rtp_counters[0];
			counter_rtp_packets[1] += rtp_counters[1];
		}
		for(;batch_index_distribute < count; batch_index_distribute++) {
			packet_s_process_0 *packetS = batch->batch[batch_index_distribute];
			batch->batch[batch_index_distribute] = NULL;
			if(this->hash_find_flag[batch_index_distribute] == 1) {
				if(sverb.sniffer_threads_ext > 1 && thread_data) {
					thread_data->inc_packets_out(packetS->header_pt->caplen);
				}
				this->rtp_packet_distr(packetS, _process_rtp_packets_distribute_threads_use);
			}
		}
	} else {
		unsigned rtp_counters[2] = { 0, 0 };
		for(unsigned batch_index = 0; batch_index < count; batch_index++) {
			if(if_likely(batch_index + 4 < count)) {
				__builtin_prefetch(batch->batch[batch_index + 4], 0, 1);
			}
			packet_s_process_0 *packetS = batch->batch[batch_index];
			batch->batch[batch_index] = NULL;
			if(packetS->call_info.length < 0) {
				this->find_hash(packetS, rtp_counters);
			}
			if(packetS->call_info.length) {
				if(sverb.sniffer_threads_ext > 1 && thread_data) {
					thread_data->inc_packets_out(packetS->header_pt->caplen);
				}
				process_packet__rtp_call_info(&packetS->call_info, packetS, 
							      opt_t2_boost ? indexThread + 1 : 0,
							      indexThread + 1);
			} else if(ENABLE_DTLS_QUEUE_WITH_LOCK && packetS->isDtlsHandshake()) {
				dtls_queue.push(packetS, opt_ssl_dtls_queue_keep, true);
			} else {
				if(opt_rtpnosip) {
					process_packet__rtp_nosip(packetS->saddr_(), packetS->source_(), packetS->daddr_(), packetS->dest_(), 
								  packetS->data_(), packetS->datalen_(), packetS->dataoffset_(),
								  packetS->header_pt, packetS->packet, packetS->pflags.get_tcp(), packetS->header_ip_(),
								  packetS->block_store, packetS->block_store_index, packetS->dlt, packetS->sensor_id_(), packetS->sensor_ip,
								  get_pcap_handle(packetS->handle_index));
				}
				PACKET_S_PROCESS_PUSH_TO_STACK(&packetS, 40 + indexThread);
			}
		}
		counter_rtp_packets[0] += rtp_counters[0];
		counter_rtp_packets[1] += rtp_counters[1];
	}
}

static __attribute__((noinline, cold)) void rtp_packet_distr_multi(packet_s_process_0 *packetS) {
	int threads_rd[MAX_PROCESS_RTP_PACKET_THREADS];
	threads_rd[0] = packetS->call_info.calls[0].thread_num_rd;
	int threads_rd_count = 1;
	#if DEBUG_RTP_PACKET_DISTR
	string log_str = " *** SDP MULTI: " + intToString(packetS->call_info.length);
	for(int i = 0; i < packetS->call_info.length; i++) {
		log_str += " " + packetS->call_info.calls[i].c_branch->call->id.call_id;
	}
	log_str += " " + intToString(packetS->call_info.length);
	#endif
	for(int i = 1; i < packetS->call_info.length; i++) {
		int thread_rd = packetS->call_info.calls[i].thread_num_rd;
		if(thread_rd != threads_rd[0]) {
			bool exists = false;
			for(int j = 1; j < threads_rd_count; j++) {
				if(threads_rd[j] == thread_rd) {
					exists = true;
					break;
				}
			}
			if(!exists) {
				threads_rd[threads_rd_count++] = thread_rd;
			}
		}
	}
	#if DEBUG_RTP_PACKET_DISTR
	if(packetS->insert_packets) {
		log_str += " exists insert_packets";
	}
	syslog(LOG_NOTICE, "%s", log_str.c_str());
	#endif
	packetS->set_reuse_counter_with_insert_packets(packetS->call_info.length,
						       packetS->call_info.length - (opt_ssl_dtls_queue_keep || opt_ssl_enable_dtls_queue == 2 ? 1 : 0));
	for(int i = 0; i < threads_rd_count; i++) {
		packetS->blockstore_addflag(46 /*pb lock flag*/);
		processRtpPacketDistribute[threads_rd[i]]->push_packet(packetS);
	}
}

inline void ProcessRtpPacket::rtp_packet_distr(packet_s_process_0 *packetS, int _process_rtp_packets_distribute_threads_use) {
	packetS->blockstore_addflag(41 /*pb lock flag*/);
	if(_process_rtp_packets_distribute_threads_use == 0) {
		// Fused hash+distribute: push directly to rtp_read_thread without crossing an rd queue hop!
		if(if_unlikely(packetS->call_info.length > 1)) {
			packetS->set_reuse_counter_with_insert_packets(packetS->call_info.length,
								       packetS->call_info.length - (opt_ssl_dtls_queue_keep || opt_ssl_enable_dtls_queue == 2 ? 1 : 0));
		}
		process_packet__rtp_call_info(&packetS->call_info, packetS, 0, 1);
		return;
	}
	if(if_likely(opt_t2_boost)) {
		if(if_likely(packetS->call_info.length == 1)) {
			packetS->blockstore_addflag(42 /*pb lock flag*/);
			processRtpPacketDistribute[packetS->call_info.calls[0].thread_num_rd]->push_packet(packetS);
		} else {
			rtp_packet_distr_multi(packetS);
		}
	} else {
		if(if_unlikely(packetS->call_info.length > 1)) {
			packetS->set_reuse_counter_with_insert_packets(packetS->call_info.length,
								       packetS->call_info.length - (opt_ssl_dtls_queue_keep || opt_ssl_enable_dtls_queue == 2 ? 1 : 0));
		}
		ProcessRtpPacket *_processRtpPacket = processRtpPacketDistribute[1] ?
						       processRtpPacketDistribute[min(packetS->source_().getPort(), packetS->dest_().getPort()) / 2 % _process_rtp_packets_distribute_threads_use] :
						       processRtpPacketDistribute[0];
		_processRtpPacket->push_packet(packetS);
	}
}

void ProcessRtpPacket::find_hash(packet_s_process_0 *packetS, unsigned *counters, bool lock) {
	packetS->blockstore_addflag(31 /*pb lock flag*/);
	packetS->call_info.length = 0;
	packetS->call_info.find_by_dest = false;
	#if not EXPERIMENTAL_PACKETS_WITHOUT_IP && EXPERIMENTAL_PRECREATION_RTP_HASH_INDEX
		u_int32_t h_dst = packetS->h[1];
		u_int32_t h_src = packetS->h[0];
	#endif
	// When called from rtp_batch/nextThreadFunction (lock == false), caller already holds
	// its core-private distributed read slot across the 64-packet chunk (zero per-packet atomics!).
	if(if_unlikely(lock)) {
		calltable->lock_calls_hash_read_all();
	}
	cCallsHash::sLookupResult hash_res;
	#if not EXPERIMENTAL_PACKETS_WITHOUT_IP
		#if EXPERIMENTAL_PRECREATION_RTP_HASH_INDEX
			hash_res = calltable->hashfind_by_ip_port(h_dst, packetS->daddr_pt_(), packetS->dest_());
		#else
			hash_res = calltable->hashfind_by_ip_port(packetS->daddr_pt_(), packetS->dest_());
		#endif
	#else
		hash_res = calltable->hashfind_by_ip_port(packetS->daddr_(), packetS->dest_());
	#endif
	if(hash_res.found()) {
		packetS->call_info.find_by_dest = true;
		packetS->blockstore_addflag(32 /*pb lock flag*/);
	} else {
		#if not EXPERIMENTAL_PACKETS_WITHOUT_IP
			#if EXPERIMENTAL_PRECREATION_RTP_HASH_INDEX
				hash_res = calltable->hashfind_by_ip_port(h_src, packetS->saddr_pt_(), packetS->source_());
			#else
				hash_res = calltable->hashfind_by_ip_port(packetS->saddr_pt_(), packetS->source_());
			#endif
		#else
			hash_res = calltable->hashfind_by_ip_port(packetS->saddr_(), packetS->source_());
		#endif
		if(hash_res.found()) {
			packetS->blockstore_addflag(33 /*pb lock flag*/);
		}
	}
	if(!hash_res.found() && opt_sdp_use_candidate_srflx) {
		hash_res = calltable->hashfind_by_ip_port(packetS->saddr_(), packetS->dest_(), ip_port_call_info::_ta_sdp_candidate);
		if(!hash_res.found()) {
			hash_res = calltable->hashfind_by_ip_port(packetS->daddr_(), packetS->source_(), ip_port_call_info::_ta_sdp_candidate);
			if(hash_res.found()) {
				packetS->call_info.find_by_dest = true;
			}
		}
	}
	packetS->call_info.length = 0;
	if(hash_res.found()) {
		unsigned counter_rtp_only_packets = 0;
		bool use_dtls_queue = false;
		++counters[0];
		if(hash_res.slot_ipv4) {
			sCallsHashSlotIPv4 *slot = hash_res.slot_ipv4;
			if(this->find_hash_add_call(packetS, slot->c_branch, slot->call,
						    slot->iscaller, slot->is_rtcp, slot->sdp_flags,
						    counters, counter_rtp_only_packets, use_dtls_queue) &&
			   slot->sdp_mul_idx != 0u) {
				const cCallsHash &calls_hash = calltable->getCallsHash();
				for(u_int32_t idx = slot->sdp_mul_idx; idx != 0u; ) {
					sSdpMultiplicationCallNode *mul_node = calls_hash.getSdpMultiplicationNode(idx);
					if(!this->find_hash_add_call(packetS, mul_node->c_branch, mul_node->call,
								     mul_node->iscaller, mul_node->is_rtcp, mul_node->sdp_flags,
								     counters, counter_rtp_only_packets, use_dtls_queue)) {
						break;
					}
					idx = mul_node->next_idx;
				}
			}
		} else if(hash_res.call_entry) {
			call_rtp *call_entry = hash_res.call_entry;
			if(this->find_hash_add_call(packetS, call_entry->c_branch, call_entry->call,
						    call_entry->iscaller, call_entry->is_rtcp, call_entry->sdp_flags,
						    counters, counter_rtp_only_packets, use_dtls_queue) &&
			   hash_res.next_sdp_mul_idx != 0u) {
				const cCallsHash &calls_hash = calltable->getCallsHash();
				for(u_int32_t idx = hash_res.next_sdp_mul_idx; idx != 0u; ) {
					sSdpMultiplicationCallNode *mul_node = calls_hash.getSdpMultiplicationNode(idx);
					if(!this->find_hash_add_call(packetS, mul_node->c_branch, mul_node->call,
								     mul_node->iscaller, mul_node->is_rtcp, mul_node->sdp_flags,
								     counters, counter_rtp_only_packets, use_dtls_queue)) {
						break;
					}
					idx = mul_node->next_idx;
				}
			}
		}
		this->find_hash_finalize(packetS, counter_rtp_only_packets);
	}
	if(if_unlikely(lock)) {
		calltable->unlock_calls_hash_read_all();
	}
}

void ProcessRtpPacket::createNextHashThread() {
	if(!(this->process_rtp_packets_hash_next_threads < MAX_PROCESS_RTP_PACKET_HASH_NEXT_THREADS &&
	     (opt_process_rtp_packets_hash_next_thread_max <= 0 || this->process_rtp_packets_hash_next_threads < opt_process_rtp_packets_hash_next_thread_max))) {
		return;
	}
	this->hash_next_threads[this->process_rtp_packets_hash_next_threads].null();
	this->hash_next_threads[this->process_rtp_packets_hash_next_threads].sem_init();
	arg_next_thread *arg = new FILE_LINE(0) arg_next_thread;
	arg->processRtpPacket = this;
	arg->next_thread_id = this->process_rtp_packets_hash_next_threads + 1;
	vm_pthread_create("hash next",
			  &this->hash_next_threads[this->process_rtp_packets_hash_next_threads].thread_handle, NULL, _ProcessRtpPacket_nextThreadFunction, arg, __FILE__, __LINE__);
	while(!this->hash_next_threads[this->process_rtp_packets_hash_next_threads].thread_id) {
		extern unsigned int opt_rtp_batch_usleep;
		if(opt_rtp_batch_usleep) {
			USLEEP(opt_rtp_batch_usleep);
		} else {
			__ASM_PAUSE;
		}
	}
	__SYNC_INC(this->process_rtp_packets_hash_next_threads);
}

void ProcessRtpPacket::termNextHashThread() {
	if(!(this->process_rtp_packets_hash_next_threads > 0 &&
	     (opt_process_rtp_packets_hash_next_thread <= 0 || this->process_rtp_packets_hash_next_threads > opt_process_rtp_packets_hash_next_thread))) {
		return;
	}
	__SYNC_DEC(this->process_rtp_packets_hash_next_threads);
	this->hash_next_threads[this->process_rtp_packets_hash_next_threads].terminate = true;
	if(this->hash_next_threads[this->process_rtp_packets_hash_next_threads].sem_sync_inited) {
		sem_post(&this->hash_next_threads[this->process_rtp_packets_hash_next_threads].sem_sync);
	}
	pthread_join(this->hash_next_threads[this->process_rtp_packets_hash_next_threads].thread_handle, NULL);
	this->hash_next_threads[this->process_rtp_packets_hash_next_threads].sem_term();
	this->hash_next_threads[this->process_rtp_packets_hash_next_threads].null();
}

void ProcessRtpPacket::preparePstatData(int nextThreadIndexPlus, int pstatDataIndex) {
	int thread_id = nextThreadIndexPlus ? this->hash_next_threads[nextThreadIndexPlus - 1].thread_id : this->outThreadId;
	if(thread_id) {
		pstat_data (*thread_pstat_data)[2] = nextThreadIndexPlus ? this->hash_next_threads[nextThreadIndexPlus - 1].thread_pstat_data : this->threadPstatData;
		if(thread_pstat_data[pstatDataIndex][0].cpu_total_time) {
			thread_pstat_data[pstatDataIndex][1] = thread_pstat_data[pstatDataIndex][0];
		}
		pstat_get_data(thread_id, thread_pstat_data[pstatDataIndex]);
	}
}

double ProcessRtpPacket::getCpuUsagePerc(int nextThreadIndexPlus, int pstatDataIndex, bool preparePstatData) {
	if(preparePstatData) {
		this->preparePstatData(nextThreadIndexPlus, pstatDataIndex);
	}
	int thread_id = nextThreadIndexPlus ? this->hash_next_threads[nextThreadIndexPlus - 1].thread_id : this->outThreadId;
	if(thread_id) {
		double ucpu_usage, scpu_usage;
		pstat_data (*thread_pstat_data)[2] = nextThreadIndexPlus ? this->hash_next_threads[nextThreadIndexPlus - 1].thread_pstat_data : this->threadPstatData;
		if(thread_pstat_data[pstatDataIndex][0].cpu_total_time && thread_pstat_data[pstatDataIndex][1].cpu_total_time) {
			pstat_calc_cpu_usage_pct(
				&thread_pstat_data[pstatDataIndex][0], &thread_pstat_data[pstatDataIndex][1],
				&ucpu_usage, &scpu_usage);
			return(ucpu_usage + scpu_usage);
		}
	}
	return(-1);
}

void ProcessRtpPacket::terminate() {
	VM_ATOMIC_STORE_RELEASE(this->term_processRtp, true);
	this->wake_filled.notify_all();
	this->wake_free.notify_all();
	g_sip_rtp_sync.wake.notify_all();
	if(this->out_thread_handle) {
		pthread_join(this->out_thread_handle, NULL);
		this->out_thread_handle = 0;
	}
	if(this->type == hash) {
		g_sip_rtp_sync.set_rtp_wait_target(NULL);
	}
	for(int i = 0; i < this->process_rtp_packets_hash_next_threads; i++) {
		if(this->hash_next_threads[i].thread_handle) {
			this->hash_next_threads[i].terminate = true;
			if(this->hash_next_threads[i].sem_sync_inited) {
				sem_post(&this->hash_next_threads[i].sem_sync);
			}
			pthread_join(this->hash_next_threads[i].thread_handle, NULL);
			this->hash_next_threads[i].sem_term();
			this->hash_next_threads[i].null();
		}
	}
}

void ProcessRtpPacket::autoStartProcessRtpPacket() {
	if(!processRtpPacketHash &&
	   opt_enable_process_rtp_packet && enable_pcap_split &&
	   !is_read_from_file_simple()) {
		ProcessRtpPacket *_processRtpPacketHash = new FILE_LINE(26032) ProcessRtpPacket(ProcessRtpPacket::hash, 0);
		lockAddRtpRdThread();
		if(opt_pipeline_v2 && opt_pipeline_v2_fuse_rd) {
			process_rtp_packets_distribute_threads_use = 0;
		} else {
			for(int i = 0; i < opt_enable_process_rtp_packet; i++) {
				processRtpPacketDistribute[i] = new FILE_LINE(26033) ProcessRtpPacket(ProcessRtpPacket::distribute, i);
			}
			process_rtp_packets_distribute_threads_use = opt_enable_process_rtp_packet;
		}
		unlockAddRtpRdThread();
		processRtpPacketHash = _processRtpPacketHash;
	}
}

void ProcessRtpPacket::addRtpRhThread() {
	if(this->process_rtp_packets_hash_next_threads < MAX_PROCESS_RTP_PACKET_HASH_NEXT_THREADS &&
	   (opt_process_rtp_packets_hash_next_thread_max <= 0 || this->process_rtp_packets_hash_next_threads < opt_process_rtp_packets_hash_next_thread_max)) {
		this->process_rtp_packets_hash_next_threads_mod = 1;
		last_rtp_rh_thread_operation_at = getTimeS_rdtsc();
	}
}

void ProcessRtpPacket::removeRtpRhThread() {
	if(this->process_rtp_packets_hash_next_threads > 0 &&
	   (opt_process_rtp_packets_hash_next_thread <= 0 || this->process_rtp_packets_hash_next_threads > opt_process_rtp_packets_hash_next_thread) &&
	   last_rtp_rh_thread_operation_at + 60 < getTimeS_rdtsc()) {
		this->process_rtp_packets_hash_next_threads_mod = -1;
		last_rtp_rh_thread_operation_at = getTimeS_rdtsc();
	}
}

void ProcessRtpPacket::addRtpRdThread() {
	if(opt_pipeline_v2 && opt_pipeline_v2_fuse_rd) {
		return;
	}
	if(process_rtp_packets_distribute_threads_use < MAX_PROCESS_RTP_PACKET_THREADS &&
	   !processRtpPacketDistribute[process_rtp_packets_distribute_threads_use]) {
		lockAddRtpRdThread();
		ProcessRtpPacket *_processRtpPacketDistribute = new FILE_LINE(26035) ProcessRtpPacket(ProcessRtpPacket::distribute, process_rtp_packets_distribute_threads_use);
		processRtpPacketDistribute[process_rtp_packets_distribute_threads_use] = _processRtpPacketDistribute;
		__SYNC_INC(process_rtp_packets_distribute_threads_use);
		unlockAddRtpRdThread();
		last_rtp_rd_thread_operation_at = getTimeS_rdtsc();
	}
}

volatile int ProcessRtpPacket::_sync_add_rtp_rd_threads = 0;
u_int32_t ProcessRtpPacket::last_rtp_rd_thread_operation_at = 0;

void rtp_read_thread::drop_packet_on_terminate(packet_s_process_0 *packet) {
	if(packet) {
		packet_s_process_0 *p = packet;
		PACKET_S_PROCESS_DESTROY(&p);
	}
}

void rtp_read_thread::flush_thread_buffer_locked(batch_packet_rtp_thread_buffer *thread_buffer) {
	this->push_lock_sync.lock(0);
	batch_packet_rtp *current_batch = this->qring[this->writeit];
	if(ATOMIC_LOAD(current_batch->used) != 0) {
		for(int sp = 0; sp < 16 && ATOMIC_LOAD(current_batch->used) != 0; sp++) {
			__ASM_PAUSE;
		}
		while(ATOMIC_LOAD(current_batch->used) != 0 && !is_terminating() && !is_readend()) {
			uint32_t wake_tok = this->wake_free.prepare_sleep();
			if(ATOMIC_LOAD(current_batch->used) != 0 && !is_terminating() && !is_readend()) {
				this->wake_free.sleep_if_marked(wake_tok, 1000);
			} else {
				this->wake_free.cancel_sleep();
			}
		}
		if(ATOMIC_LOAD(current_batch->used) != 0) {
			for(unsigned i = 0; i < thread_buffer->count; i++) {
				packet_s_process_0 *p_drop = thread_buffer->batch[i].packet;
				thread_buffer->batch[i].packet = NULL;
				if(p_drop) {
					PACKET_S_PROCESS_DESTROY(&p_drop);
				}
			}
			thread_buffer->count = 0;
			this->push_lock_sync.unlock();
			return;
		}
	}
	// O(1) pointer swap instead of copying up to 64 KB under push_lock_sync!
	if(if_likely(current_batch->max_count == thread_buffer->max_count)) {
		rtp_packet_pcap_queue *tmp_batch = current_batch->batch;
		current_batch->batch = thread_buffer->batch;
		thread_buffer->batch = tmp_batch;
	} else {
		memcpy(current_batch->batch, thread_buffer->batch, sizeof(rtp_packet_pcap_queue) * thread_buffer->count);
	}
	current_batch->count = thread_buffer->count;
	__SYNC_SET(current_batch->used);
	__SYNC_INCR(this->writeit, this->qring_length);
	this->wake_filled.notify();
	thread_buffer->count = 0;
	this->push_lock_sync.unlock();
}

bool rtp_read_thread::acquire_qring_slot_slow() {
	batch_packet_rtp *slot = this->qring[this->writeit];
	if(ATOMIC_LOAD(slot->used) != 0) {
		for(int sp = 0; sp < 16 && ATOMIC_LOAD(slot->used) != 0; sp++) {
			__ASM_PAUSE;
		}
		while(ATOMIC_LOAD(slot->used) != 0 && !is_terminating() && !is_readend()) {
			uint32_t wake_tok = this->wake_free.prepare_sleep();
			if(ATOMIC_LOAD(slot->used) != 0 && !is_terminating() && !is_readend()) {
				this->wake_free.sleep_if_marked(wake_tok, 1000);
			} else {
				this->wake_free.cancel_sleep();
			}
		}
		if(ATOMIC_LOAD(slot->used) != 0) {
			return(false);
		}
	}
	qring_push_index = this->writeit + 1;
	qring_push_index_count = 0;
	qring_active_push_item = slot;
	return(true);
}

void rtp_read_thread::init(int threadNum, size_t qring_length) {
	this->threadId = 0;
	this->threadNum = threadNum;
	memset(this->threadPstatData, 0, sizeof(this->threadPstatData));
	this->remove_flag = 0;
	this->last_use_time_s = 0;
	this->calls = 0;
	this->push_lock_sync.init();
	this->init_qring(qring_length);
	this->init_thread_buffer();
}

void rtp_read_thread::init_qring(size_t qring_length) {
	this->qring_batch_item_length = rtp_qring_batch_length;
	this->qring_length = qring_length / this->qring_batch_item_length;
	this->readit = 0;
	this->writeit = 0;
	this->qring = NULL;
	this->qring_active_push_item = NULL;
	this->qring_active_push_first_ms = 0;
	this->qring_push_index = 0;
	this->qring_push_index_count = 0;
}

void rtp_read_thread::alloc_qring() {
	if(!this->qring) {
		this->qring = new FILE_LINE(26036) batch_packet_rtp*[this->qring_length];
		for(unsigned int i = 0; i < this->qring_length; i++) {
			this->qring[i] = new FILE_LINE(26037) batch_packet_rtp(this->qring_batch_item_length);
			this->qring[i]->used = 0;
		}
	}
}

void rtp_read_thread::init_thread_buffer() {
	thread_buffer_length = MAX_PROCESS_RTP_PACKET_THREADS;
	this->thread_buffer = new FILE_LINE(26038) batch_packet_rtp_thread_buffer*[thread_buffer_length];
	for(unsigned int i = 0; i < thread_buffer_length; i++) {
		this->thread_buffer[i] = new FILE_LINE(26039) batch_packet_rtp_thread_buffer(this->qring_batch_item_length);
	}
	#if DEBUG_QUEUE_RTP_THREAD
	tdd = new FILE_LINE(26040) thread_debug_data[thread_buffer_length];
	memset(tdd, 0, thread_buffer_length * sizeof(thread_debug_data));
	#endif
}

void rtp_read_thread::term() {
	this->term_qring();
	this->term_thread_buffer();
}

void rtp_read_thread::term_qring() {
	if(this->qring) {
		this->wake_filled.notify_all();
		this->wake_free.notify_all();
		for(unsigned int i = 0; i < this->qring_length; i++) {
			delete this->qring[i];
		}
		delete [] this->qring;
		this->qring = NULL;
	}
}

void rtp_read_thread::term_thread_buffer() {
	for(unsigned int i = 0; i < thread_buffer_length; i++) {
		delete this->thread_buffer[i];
	}
	delete [] this->thread_buffer;
	#if DEBUG_QUEUE_RTP_THREAD
	delete tdd;
	#endif
}

size_t rtp_read_thread::qring_size() {
	return(writeit >= readit ? writeit - readit : writeit + this->qring_length - readit);
}


void trace_call(u_char *packet, unsigned caplen, int pcapLinkHeaderType,
		u_int16_t header_ip_offset, u_int64_t packet_time, 
		u_char *data, unsigned datalen,
		const char *file, unsigned line, const char *function, const char *descr) {
	if(!sverb.trace_call) {
		return;
	}
	if(!data) {
		if(!header_ip_offset) {
			u_int16_t protocol;
			u_int16_t vlan;
			if(!parseEtherHeader(pcapLinkHeaderType, packet, caplen,
					     NULL, NULL,
					     header_ip_offset, protocol, vlan)) {
				return;
			}
		}
		iphdr2 *header_ip = (iphdr2*)(packet + header_ip_offset);
		if(header_ip->get_protocol() == IPPROTO_UDP) {
			udphdr2 *header_udp = (udphdr2*)((char*)header_ip + header_ip->get_hdr_size());
			datalen = get_udp_data_len(header_ip, header_udp, (char**)&data, packet, caplen);
		} else if(header_ip->get_protocol() == IPPROTO_TCP) {
			tcphdr2 *header_tcp = (tcphdr2*)((char*)header_ip + header_ip->get_hdr_size());
			datalen = get_tcp_data_len(header_ip, header_tcp, (char**)&data, packet, caplen);
		}
		if(!data) {
			return;
		}
	}
	if(datalen > 6 && !strncasecmp((char*)data, "INVITE", 6)) {
		unsigned long callid_length; 
		unsigned long gettagLimitLen = 0;
		char *callid = gettag_ext(data, datalen, NULL,
					  "\nCall-ID:", &callid_length, &gettagLimitLen);
		if(callid && callid_length > 0) {
			ostringstream str;
			str << fixed;
			str << string(callid, callid_length) << " / "
			    << sqlDateString(packet_time / 1000000) << "." 
			    << setw(6) << (packet_time % 1000000) << " / "
			    << (getTimeUS() - packet_time) / 1e3 << " / "
			    << file << ":" << line << " / "
			    << function;
			if(descr) {
				str << " / " << descr;
			}
			static volatile int _sync = 0;
			__SYNC_LOCK(_sync);
			FILE *out_file = fopen(sverb.trace_call, "a");
			if(out_file) {
				fputs((str.str() + "\n").c_str(), out_file);
				fclose(out_file);
			}
			__SYNC_UNLOCK(_sync);
		}
	}
}

void *checkSizeOfLivepacketTables(void */*arg*/) {
	extern int opt_livesniffer_tablesize_max_mb;
	if(!opt_livesniffer_tablesize_max_mb) {
		usersniffer_checksize_sync = 0;
		return(NULL);
	}
	vector<unsigned int> uids;
	__SYNC_LOCK(usersniffer_sync);
	for(map<unsigned int, livesnifferfilter_s*>::iterator iter = usersniffer.begin(); iter != usersniffer.end(); iter++) {
		uids.push_back(iter->first);
	}
	__SYNC_UNLOCK(usersniffer_sync);
	if(uids.size()) {
		SqlDb *sqlDb = createSqlObject();
		sqlDb->setDisableLogError(true);
		sqlDb->setMaxQueryPass(1);
		cLogSensor *log = NULL;
		for(unsigned i = 0; i < uids.size(); i++) {
			string livepacketTableName = "livepacket_" + intToString(uids[i]);
			int64_t size = sqlDb->sizeOfTable(livepacketTableName);
			if(size > 0) {
				size /= (1024 * 1024);
				if(size > opt_livesniffer_tablesize_max_mb) {
					__SYNC_LOCK(usersniffer_sync);
					if(usersniffer.find(uids[i]) != usersniffer.end()) {
						string kill_reason = "table size limit (in sniffer configuration - " + intToString(opt_livesniffer_tablesize_max_mb) + "MB)";
						if(!log) {
							log = cLogSensor::begin(cLogSensor::notice, "live sniffer", "table size limit - terminate");
						}
						log->log(NULL, "uid: %u, state: %s, reason: %s", uids[i], usersniffer[uids[i]]->getStringState().c_str(), kill_reason.c_str());
						delete usersniffer[uids[i]];
						usersniffer.erase(uids[i]);
						if(!usersniffer.size()) {
							global_livesniffer = 0;
						}
						usersniffer_kill_reason[uids[i]] = kill_reason;
					}
					__SYNC_UNLOCK(usersniffer_sync);
				}
			}
		}
		if(log) {
			log->end();
		}
		delete sqlDb;
	}
	usersniffer_checksize_sync = 0;
	return(NULL);
}


void dtls_queue_cleanup() {
	if(ENABLE_DTLS_QUEUE) {
		dtls_queue.cleanup();
	}
}

void dtls_handshake_safe_links_cleanup() {
	if(ENABLE_DTLS_HANDSHAKE_SAFE_LINKS) {
		dtls_handshake_safe_links.cleanup();
	}
}

void dtls_queue_set_expiration_s(unsigned expiration_s) {
	dtls_queue.setExpirationLink_ms(expiration_s * 1000);
}

void dtls_queue_set_expiration_count(unsigned expiration_count) {
	dtls_queue.setExpirationLink_count(expiration_count);
}



