#ifndef SNIFF_PROC_CLASS_H
#define SNIFF_PROC_CLASS_H


#include <unistd.h>
#include <list>
#include <queue>
#include "sniff.h"
#include "calltable.h"
#include "hep.h"
#include "websocket.h"
#include "pcap_queue.h"

#if ENABLE_MOODY_CAMEL
#include "concurrentqueue/concurrentqueue_bounded.h"
#endif


#define LF_CHAR '\n'
#define CR_CHAR '\r'
#define LF_STR "\n"
#define CR_STR "\r"
#define LF_STR_ESC "\\n"
#define CR_STR_ESC "\\r"
#define LF_LINE_SEPARATOR "\n"
#define CR_LF_LINE_SEPARATOR "\r\n"
#define SIP_LINE_SEPARATOR(lf) (lf ? LF_LINE_SEPARATOR : CR_LF_LINE_SEPARATOR)
#define SIP_DBLLINE_SEPARATOR(lf) (lf ? LF_LINE_SEPARATOR LF_LINE_SEPARATOR :CR_LF_LINE_SEPARATOR CR_LF_LINE_SEPARATOR)
#define SIP_LINE_SEPARATOR_SIZE(lf) (lf ? 1 : 2)
#define SIP_DBLLINE_SEPARATOR_SIZE(lf) (lf ? 2 : 4)
#define SIP_LINE_SEPARATOR_STR(lf, str) (lf ? LF_LINE_SEPARATOR str: CR_LF_LINE_SEPARATOR str)


extern int opt_t2_boost_direct_rtp;


class TcpReassemblySip {
public:
	enum e_checksip_strict_mode {
		_chssm_na = 0,
		_chssm_strict = 1,
		_chssm_ext = 2,
		_chssm_content_length = 4
	};
	struct tcp_stream_packet {
		packet_s_process *packetS;
		time_t ts;
		u_int32_t seq;
		u_int32_t next_seq;
		u_int32_t ack_seq;
		tcp_stream_packet *next;
		int lastpsh;
	};
	struct tcp_stream {
		tcp_stream() {
			packets = NULL;
			complete_data = NULL;
			last_seq = 0;
			last_ack_seq = 0;
			last_time_us = 0;
		}
		tcp_stream_packet* packets;
		SimpleBuffer* complete_data;
		u_int32_t last_seq;
		u_int32_t last_ack_seq;
		u_int64_t last_time_us;
	};
	struct tcp_stream_id {
		tcp_stream_id(vmIP saddr = 0, vmPort source = 0, 
			      vmIP daddr = 0, vmPort dest = 0) {
			this->saddr = saddr;
			this->source = source;
			this->daddr = daddr; 
			this->dest = dest;
		}
		vmIP saddr;
		vmPort source;
		vmIP daddr;
		vmPort dest;
		bool operator < (const tcp_stream_id& other) const {
			return((this->saddr < other.saddr) ? 1 : (this->saddr > other.saddr) ? 0 :
			       (this->source < other.source) ? 1 : (this->source > other.source) ? 0 :
			       (this->daddr < other.daddr) ? 1 : (this->daddr > other.daddr) ? 0 :
			       (this->dest < other.dest));
		}
	};
public:
	TcpReassemblySip();
	void processPacket(packet_s_process **packetS_ref, bool isSip, class PreProcessPacket *processPacket);
	void clean(time_t ts = 0);
private:
	void _clean(time_t ts = 0);
	bool addPacket(tcp_stream *stream, packet_s_process **packetS_ref, PreProcessPacket *processPacket);
	void complete(tcp_stream *stream, tcp_stream_id id, PreProcessPacket *processPacket, packet_s_process *packetS_orig = NULL);
	void lock() {
		__SYNC_LOCK_USLEEP(_sync, 10);
	}
	void unlock() {
		__SYNC_UNLOCK(_sync);
	}
	tcp_stream_packet *getLastStreamPacket(tcp_stream *stream) {
		if(!stream->packets) {
			return(NULL);
		}
		tcp_stream_packet *packet = stream->packets;
		while(packet->next) {
			packet = packet->next;
		}
		return(packet);
	}
	bool isCompleteStream(tcp_stream *stream) {
		if(!stream->packets) {
			return(false);
		}
		int data_len;
		u_char *data;
		if(stream->complete_data) {
			data_len = stream->complete_data->size();
			data = stream->complete_data->data();
		} else {
			data_len = stream->packets->packetS->datalen_();
			data = (u_char*)stream->packets->packetS->data_();
		}
		return(this->checkSip(data, data_len, TcpReassemblySip::_chssm_na));
	}
	void cleanStream(tcp_stream *stream, bool callFromClean = false);
public:
	static inline int parseSipHeader(const u_char *data, int data_len,
					 bool &existsContentLength, u_int32_t &contentLength,
					 int &hdrTotalLen, int start_off = 0, int *next_scan_off = NULL) {
		const int MAX_SIP_HDR_LEN = 65536;
		const u_int32_t MAX_SIP_BODY_LEN = 16u * 1024u * 1024u;
		int limit = data_len < MAX_SIP_HDR_LEN ? data_len : MAX_SIP_HDR_LEN;
		int pos = start_off;
		while(pos < limit) {
			const u_char *nl = (const u_char*)memchr(data + pos, '\n', limit - pos);
			if(!nl) {
				if(next_scan_off) {
					*next_scan_off = pos;
				}
				if(data_len >= MAX_SIP_HDR_LEN ||
				   (limit > pos && memchr(data + pos, '\0', limit - pos) != NULL)) {
					return(-1);
				}
				return(0);
			}
			int line_end = (int)(nl - data);
			int line_len = line_end - pos;
			if(line_len > 0 && data[line_end - 1] == '\r') {
				--line_len;
			}
			if(line_len == 0) {
				hdrTotalLen = line_end + 1;
				if(memchr(data, '\0', hdrTotalLen) != NULL) {
					return(-1);
				}
				if(next_scan_off) {
					*next_scan_off = hdrTotalLen;
				}
				return(1);
			}
			if(pos > 0 && !existsContentLength && line_len >= 2) {
				u_char c0 = data[pos] | 0x20;
				int val_pos = -1;
				if(c0 == 'c' && line_len >= 15) {
					if(((data[pos + 1]  | 0x20) == 'o') &&
					   ((data[pos + 2]  | 0x20) == 'n') &&
					   ((data[pos + 3]  | 0x20) == 't') &&
					   ((data[pos + 4]  | 0x20) == 'e') &&
					   ((data[pos + 5]  | 0x20) == 'n') &&
					   ((data[pos + 6]  | 0x20) == 't') &&
					   (data[pos + 7] == '-') &&
					   ((data[pos + 8]  | 0x20) == 'l') &&
					   ((data[pos + 9]  | 0x20) == 'e') &&
					   ((data[pos + 10] | 0x20) == 'n') &&
					   ((data[pos + 11] | 0x20) == 'g') &&
					   ((data[pos + 12] | 0x20) == 't') &&
					   ((data[pos + 13] | 0x20) == 'h')) {
						int p = pos + 14;
						int le = pos + line_len;
						while(p < le && (data[p] == ' ' || data[p] == '\t')) ++p;
						if(p < le && data[p] == ':') {
							val_pos = p + 1;
						}
					}
				} else if(c0 == 'l') {
					int p = pos + 1;
					int le = pos + line_len;
					while(p < le && (data[p] == ' ' || data[p] == '\t')) ++p;
					if(p < le && data[p] == ':') {
						val_pos = p + 1;
					}
				}
				if(val_pos >= 0) {
					int le = pos + line_len;
					while(val_pos < le && (data[val_pos] == ' ' || data[val_pos] == '\t')) ++val_pos;
					u_int64_t val = 0;
					bool any_digit = false;
					while(val_pos < le && data[val_pos] >= '0' && data[val_pos] <= '9') {
						val = val * 10 + (u_int64_t)(data[val_pos] - '0');
						any_digit = true;
						if(val > MAX_SIP_BODY_LEN) {
							return(-1);
						}
						++val_pos;
					}
					if(any_digit) {
						contentLength = (u_int32_t)val;
						existsContentLength = true;
					}
				}
			}
			pos = line_end + 1;
		}
		if(next_scan_off) {
			*next_scan_off = pos;
		}
		return(data_len >= MAX_SIP_HDR_LEN ? -1 : 0);
	}
	static int checkSip(u_char *data, int data_len, int8_t strict_mode, list<d_u_int32_t> *offsets = NULL, int *data_len_used = NULL, unsigned ws_depth = 0) {
		if(data_len_used) {
			*data_len_used = 0;
		}
		if(!data || data_len <= 0) {
			return(false);
		}
		if(check_websocket(data, data_len)) {
			if(ws_depth >= 4) {
				return(false);
			}
			cWebSocketHeader ws(data, data_len);
			bool allocData;
			u_char *ws_data = ws.decodeData(&allocData);
			if(ws_data) {
				int rslt = checkSip(ws_data, (int)ws.getDataLength(), strict_mode, offsets, NULL, ws_depth + 1);
				if(rslt && offsets && offsets->size()) {
					unsigned count = 0;
					unsigned wsHdrLen = ws.getHeaderLength();
					for(list<d_u_int32_t>::iterator iter = offsets->begin(); iter != offsets->end(); iter++) {
						if(count == 0) {
							iter->val[1] += wsHdrLen;
						} else {
							iter->val[0] += wsHdrLen;
						}
						++count;
					}
				}
				if(rslt && data_len_used) {
					*data_len_used = (int)(ws.getHeaderLength() + ws.getDataLength());
				}
				if(allocData) {
					delete [] ws_data;
				}
				return(rslt);
			} else {
				return(false);
			}
		}
		if(data_len < 10 ||
		   !check_sip((char*)data, data_len, NULL, true)) {
			return(false);
		}
		return(_checkSip(data, data_len, strict_mode, offsets, data_len_used));
	}
	static int _checkSip(u_char *data, int data_len, int8_t strict_mode, list<d_u_int32_t> *offsets = NULL, int *data_len_used = NULL) {
		int count_ok = 0;
		u_int32_t offset = 0;
		int data_len_orig = data_len;
		if(data_len_used) {
			*data_len_used = 0;
		}
		while(data_len > 0) {
			while(data_len > 0 && (data[0] == CR_CHAR || data[0] == LF_CHAR)) {
				++data;
				--data_len;
				++offset;
			}
			if(data_len <= 0) {
				break;
			}
			bool existsContentLength = false;
			u_int32_t contentLength = 0;
			int hdrTotalLen = 0;
			int hdrRslt = parseSipHeader(data, data_len, existsContentLength, contentLength, hdrTotalLen);
			if(hdrRslt <= 0) {
				break;
			}
			if((strict_mode & _chssm_content_length) && !existsContentLength) {
				return(0);
			}
			u_int64_t sipDataLen64 = (u_int64_t)hdrTotalLen + (u_int64_t)contentLength;
			if(sipDataLen64 > (u_int64_t)data_len) {
				break;
			}
			int sipDataLen = (int)sipDataLen64;
			if(sipDataLen == data_len) {
				if((strict_mode & _chssm_ext) && !_checkSipExt(data, sipDataLen)) {
					return(0);
				}
				if(data_len_used) {
					*data_len_used = data_len_orig;
				}
				if(offsets) {
					offsets->push_back(d_u_int32_t(offset, sipDataLen));
				}
				return(count_ok + 1);
			} else if(sipDataLen > 0 && sipDataLen < data_len) {
				if(strict_mode & _chssm_strict) {
					int data_len_reduk = data_len;
					while(data_len_reduk > sipDataLen && 
					      (*(char*)(data + data_len_reduk - 1) == LF_CHAR ||
					       *(char*)(data + data_len_reduk - 1) == CR_CHAR)) {
						--data_len_reduk;
					}
					if(sipDataLen == data_len_reduk &&
					   (!(strict_mode & _chssm_ext) || _checkSipExt(data, sipDataLen))) {
						if(data_len_used) {
							*data_len_used = data_len_orig;
						}
						if(offsets) {
							offsets->push_back(d_u_int32_t(offset, sipDataLen));
						}
						return(count_ok + 1);
					}
				}
				int next_skip = sipDataLen;
				while(next_skip < data_len && (data[next_skip] == CR_CHAR || data[next_skip] == LF_CHAR)) {
					++next_skip;
				}
				if(next_skip == data_len) {
					if((strict_mode & _chssm_ext) && !_checkSipExt(data, sipDataLen)) {
						return(0);
					}
					if(data_len_used) {
						*data_len_used = data_len_orig;
					}
					if(offsets) {
						offsets->push_back(d_u_int32_t(offset, sipDataLen));
					}
					return(count_ok + 1);
				}
				if(!check_sip((char*)(data + next_skip), data_len - next_skip, NULL, true)) {
					if(data_len_used) {
						*data_len_used = (strict_mode & _chssm_strict) ? 0 : offset + next_skip;
					}
					if(offsets) {
						offsets->push_back(d_u_int32_t(offset, sipDataLen));
					}
					return((strict_mode & _chssm_strict) ? 0 : count_ok + 1);
				} else {
					if(offsets) {
						offsets->push_back(d_u_int32_t(offset, sipDataLen));
					}
					data += next_skip;
					data_len -= next_skip;
					offset += next_skip;
					++count_ok;
				}
			} else {
				break;
			}
		}
		if(data_len_used) {
			*data_len_used = (strict_mode & _chssm_strict) ? 0 : offset;
		}
		return((strict_mode & _chssm_strict) ? 0 : count_ok);
	}
	static int _checkSipExt(u_char *data, int data_len) {
		char *callIdPos = strncasestr((char*)data, LF_LINE_SEPARATOR "Call-ID:", data_len);
		if(callIdPos) {
			int callIdOffset = callIdPos - ((char*)data);
			char *callIdPos2 = strncasestr((char*)data + callIdOffset + 1, LF_LINE_SEPARATOR "Call-ID:", data_len - callIdOffset - 1);
			if(callIdPos2) {
				return(false);
			}
		}
		return(true);
	}
private:
	map<tcp_stream_id, tcp_stream> tcp_streams;
	time_t last_cleanup;
	volatile int _sync;
};


/* no need ?
class ReassemblyWebsocket {
public:
	class websocket_stream {
	public:
		~websocket_stream();
		void add(packet_s_process *packet);
		u_char *complete(unsigned *length);
		unsigned length();
		void clear();
	private:
		list<packet_s_process*> packets;
	};
public:
	ReassemblyWebsocket();
	~ReassemblyWebsocket();
	int processPacket(packet_s_process **packetS_ref, bool createStream);
	bool existsStream(packet_s_process **packetS_ref);
private:
	map<sStreamId, websocket_stream*> streams;
};
*/

class ReassemblyBuffer {
public:
	enum eType {
		_na                   = 0x00,
		_websocket            = 0x01,
		_sip                  = 0x02,
		_type_mask            = 0x0F,
		_incomplete_flag      = 0x10,
		_websocket_incomplete = _incomplete_flag | _websocket,
		_sip_incomplete       = _incomplete_flag | _sip
	};
	struct sData_base {
		eType type;
		timeval time;
		u_int32_t ack;
		u_int32_t seq;
		u_int16_t handle_index;
		int dlt;
		int sensor_id;
		vmIP sensor_ip;
		sPacketInfoData pid;
	};
	struct sData : sData_base {
		SimpleBuffer *ethHeader;
		SimpleBuffer *buffer;
	};
	struct sDataRslt : sData_base {
		u_char *ethHeader;
		unsigned ethHeaderLength;
		bool ethHeaderAlloc;
		u_char *data;
		unsigned dataLength;
		bool dataAlloc;
		vmIP saddr;
		vmPort sport;
		vmIP daddr;
		vmPort dport;
	};
public:
	ReassemblyBuffer();
	~ReassemblyBuffer();
	void processPacket(u_char *ethHeader, unsigned ethHeaderLength,
			   vmIP saddr, vmPort sport, vmIP daddr, vmPort dport, 
			   eType type, u_char *data, unsigned length, bool createStream,
			   timeval time, u_int32_t ack, u_int32_t seq,
			   u_int16_t handle_index, int dlt, int sensor_id, vmIP sensor_ip, sPacketInfoData pid,
			   list<sDataRslt> *dataRslt);
	bool existsStream(vmIP saddr, vmPort sport, vmIP daddr, vmPort dport);
	bool existsStream(sStreamId *sid);
	void cleanup(timeval time, list<sDataRslt> *dataRslt);
private:
	sDataRslt complete(sStreamId *streamId, sData *b_data);
private:
	map<sStreamId, sData> streams;
	u_int64_t minTimeInStreams;
};


#define PREFETCH_DETACH_X_DIST_STRUCT 8
#define PREFETCH_DETACH_X_DIST_DATA 4

class PreProcessPacket {
public:
	enum eTypePreProcessThread {
		ppt_detach_x,
		ppt_detach,
		ppt_sip,
		ppt_extend,
		ppt_pp_find_call,
		ppt_pp_process_call,
		ppt_pp_register,
		ppt_pp_sip_other,
		ppt_pp_diameter,
		ppt_pp_rtp,
		ppt_pp_other,
		ppt_end_base
	};
	enum eCallX_state {
		callx_na,
		callx_process,
		callx_find
	};
	struct pcap_queue_packet_data {
		u_int16_t header_ip_offset;
		u_int16_t header_ip_encaps_offset;
		u_int16_t data_offset;
		u_int32_t datalen;
		u_int16_t source;
		u_int16_t dest;
		packet_flags pflags;
		sHeaderPacketPQout hp;
		u_int16_t handle_index;
	};
	struct batch_pcap_queue_packet_data {
		batch_pcap_queue_packet_data(unsigned max_count) {
			count = 0;
			used = 0;
			batch = new FILE_LINE(0) pcap_queue_packet_data*[max_count];
			for(unsigned i = 0; i < max_count; i++) {
				batch[i] = new FILE_LINE(0) pcap_queue_packet_data;
			}
			this->max_count = max_count;
		}
		~batch_pcap_queue_packet_data() {
			for(unsigned i = 0; i < max_count; i++) {
				if(i < count) {
					batch[i]->hp.destroy_or_unlock_blockstore();
				}
				delete batch[i];
			}
			delete [] batch;
		}
		void realloc(unsigned new_max_count) {
			for(unsigned i = 0; i < max_count; i++) {
				delete batch[i];
			}
			delete [] batch;
			max_count = new_max_count;
			batch = new FILE_LINE(0) pcap_queue_packet_data*[max_count];
			for(unsigned i = 0; i < max_count; i++) {
				batch[i] = new FILE_LINE(0) pcap_queue_packet_data;
			}
		}
		pcap_queue_packet_data **batch;
		volatile unsigned count;
		volatile int used;
		unsigned max_count;
	};
	struct batch_packet_s {
		batch_packet_s(unsigned max_count) {
			count = 0;
			used = 0;
			batch = new FILE_LINE(28001) packet_s_plus_pointer*[max_count];
			for(unsigned i = 0; i < max_count; i++) {
				batch[i] = new FILE_LINE(28002) packet_s_plus_pointer;
			}
			this->max_count = max_count;
		}
		~batch_packet_s() {
			for(unsigned i = 0; i < max_count; i++) {
				if(i < count && !batch[i]->skip) {
					batch[i]->blockstore_unlock();
					batch[i]->packetdelete();
					batch[i]->term();
					if(batch[i]->p_pointer[0]) {
						packet_s *p = (packet_s*)batch[i]->p_pointer[0];
						if(p->__type == _t_packet_s_process) {
							delete (packet_s_process*)p;
						} else if(p->__type == _t_packet_s_process_0) {
							packet_s_process_0::free((packet_s_process_0*)p);
						} else if(p->__type == _t_packet_s_stack) {
							delete (packet_s_stack*)p;
						}
						batch[i]->p_pointer[0] = NULL;
					}
				}
				delete batch[i];
			}
			delete [] batch;
		}
		void realloc(unsigned new_max_count) {
			for(unsigned i = 0; i < max_count; i++) {
				delete batch[i];
			}
			delete [] batch;
			max_count = new_max_count;
			batch = new FILE_LINE(0) packet_s_plus_pointer*[max_count];
			for(unsigned i = 0; i < max_count; i++) {
				batch[i] = new FILE_LINE(0) packet_s_plus_pointer;
			}
		}
		packet_s_plus_pointer **batch;
		volatile unsigned count;
		volatile int used;
		unsigned max_count;
	};
	struct batch_packet_s_process {
		batch_packet_s_process(unsigned max_count) {
			count = 0;
			used = 0;
			batch = new FILE_LINE(28003) packet_s_process*[max_count];
			memset(batch, 0, sizeof(packet_s_process*) * max_count);
			this->max_count = max_count;
		}
		~batch_packet_s_process() {
			for(unsigned i = 0; i < count; i++) {
				if(batch[i]) {
					PreProcessPacket::destroy_packet(batch[i]);
					batch[i] = NULL;
				}
			}
			delete [] batch;
		}
		void realloc(unsigned new_max_count) {
			delete [] batch;
			max_count = new_max_count;
			batch = new FILE_LINE(0) packet_s_process*[max_count];
			memset(batch, 0, sizeof(packet_s_process*) * max_count);
		}
		packet_s_process **batch;
		volatile unsigned count;
		volatile int used;
		unsigned max_count;
	};
	struct batch_packet_s_time {
		inline batch_packet_s_time(unsigned max_count) {
			batch = new FILE_LINE(0) packet_s_process*[max_count];
			count = 0;
			count_processed = 0;
			batch_time_ms = 0;
			this->max_count = max_count;
		}
		inline ~batch_packet_s_time() {
			for(unsigned i = count_processed; i < count; i++) {
				if(batch[i]) {
					PreProcessPacket::destroy_packet(batch[i]);
					batch[i] = NULL;
				}
			}
			delete [] batch;
		}
		inline void push(packet_s_process *packet) {
			batch[count] = packet;
			__SYNC_INC(count);
		}
		packet_s_process **batch;
		u_int64_t batch_time_ms;
		volatile unsigned count;
		volatile unsigned count_processed;
		unsigned max_count;
	};
	struct arg_next_thread {
		PreProcessPacket *preProcessPacket;
		int next_thread_id;
	};
	struct s_next_thread_data {
		volatile void *batch;
		volatile unsigned start;
		volatile unsigned end;
		volatile unsigned skip;
		volatile int thread_index;
		volatile int processing;
		volatile int mode;
		map<string, Call*> map_calls;
		void null(bool null_map_calls = false) {
			batch = NULL;
			start = 0;
			end = 0;
			skip = 0;
			thread_index = 0;
			processing = 0;
			mode = 0;
			if(null_map_calls) {
				map_calls.clear();
			}
		}
	};
	struct s_next_thread {
		volatile int thread_id;
		pthread_t thread_handle;
		pstat_data thread_pstat_data[2][2];
		s_next_thread_data next_data;
		volatile int terminate;
		char _pad_end[VM_CACHELINE_SIZE];
		void null() {
			thread_id = 0;
			thread_handle = 0;
			memset(thread_pstat_data, 0, sizeof(thread_pstat_data));
			next_data.null();
			terminate = 0;
		}
	};
public:
	PreProcessPacket(eTypePreProcessThread typePreProcessThread, unsigned idPreProcessThread = 0);
	~PreProcessPacket();
	inline __attribute__((always_inline)) void push_packet(
				u_int16_t header_ip_offset,
				u_int16_t header_ip_encaps_offset,
				u_int16_t data_offset,
				u_int32_t datalen,
				u_int16_t source,
				u_int16_t dest,
				packet_flags pflags,
				sHeaderPacketPQout *hp,
				u_int16_t handle_index) {
		bool _lock = false;
		if(this->needLockPush) {
			this->lock_push();
			_lock = true;
		}
		pcap_queue_packet_data *packet_data;
		packet_data = push_packet_detach_x__get_pointer();
		if(if_unlikely(!packet_data)) {
			if(_lock) {
				this->unlock_push();
			}
			hp->destroy_or_unlock_blockstore();
			return;
		}
		packet_data->header_ip_offset = header_ip_offset;
		packet_data->header_ip_encaps_offset = header_ip_encaps_offset;
		packet_data->data_offset = data_offset;
		packet_data->datalen = datalen;
		packet_data->source = source;
		packet_data->dest = dest;
		packet_data->pflags = pflags;
		packet_data->hp = *hp;
		packet_data->handle_index = handle_index;
		extern bool use_push_batch_limit_ms;
		push_packet_detach_x__finish(use_push_batch_limit_ms ? hp->header->get_time_us() : 0);
		if(_lock) {
			this->unlock_push();
		}
	}
	inline __attribute__((always_inline)) void push_packet(
				#if USE_PACKET_NUMBER
				u_int64_t packet_number,
				#endif
				vmIP saddr, vmPort source, vmIP daddr, vmPort dest, 
				int datalen, int dataoffset,
				u_int16_t handle_index, pcap_pkthdr *header, const u_char *packet, e_packet_alloc_type packet_alloc_type,
				packet_flags pflags, struct iphdr2 *header_ip_encaps, struct iphdr2 *header_ip,
				pcap_block_store *block_store, int block_store_index, int dlt, int sensor_id, vmIP sensor_ip, sPacketInfoData pid,
				int blockstore_lock = 1) {
		extern int opt_t2_boost;
		extern char *sipportmatrix;
		setProtocolPflags(pflags, packet + dataoffset, datalen, saddr, daddr, source, dest);
		#if not EXPERIMENTAL_SUPPRESS_AUDIOCODES
		extern bool opt_audiocodes;
		sAudiocodes *audiocodes = NULL;
		if(if_unlikely(opt_audiocodes)) {
			extern unsigned opt_udp_port_audiocodes;
			extern unsigned opt_tcp_port_audiocodes;
			if(pflags.get_tcp() ?
			    (opt_tcp_port_audiocodes && 
			     (source.getPort() == opt_tcp_port_audiocodes || dest.getPort() == opt_tcp_port_audiocodes)) : 
			    (opt_udp_port_audiocodes && 
			     (source.getPort() == opt_udp_port_audiocodes || dest.getPort() == opt_udp_port_audiocodes))) {
				audiocodes = new FILE_LINE(0) sAudiocodes;
				if(!audiocodes->parse((u_char*)(packet + dataoffset), datalen)) {
					delete audiocodes;
					audiocodes = NULL;
				}
			}
		}
		#endif
		bool need_sip_process = (!pflags.other_processing() &&
					 (pflags.is_ssl() ||
					  pflags.is_ssl_redir_unencr_sip() ||
					  sipportmatrix[source] || sipportmatrix[dest] ||
					  pflags.is_skinny() ||
					  pflags.is_mgcp() ||
					  pflags.is_diameter() ||
					  pflags.is_ipfix_qos() ||
					  pflags.is_hep_log()))
					#if not EXPERIMENTAL_SUPPRESS_AUDIOCODES
					||
					(audiocodes && audiocodes->media_type == sAudiocodes::ac_mt_SIP)
					#endif
					;
		bool ok_push = !opt_t2_boost ||
			       need_sip_process ||
			       pflags.other_processing() ||
			       datalen > 2 ||
			       blockstore_lock != 1;
		if(!ok_push) {
			#if not EXPERIMENTAL_SUPPRESS_AUDIOCODES
			if(audiocodes) {
				delete audiocodes;
			}
			#endif
			if(packet_alloc_type > _t_packet_alloc_na) {
				if(packet_alloc_type &_t_packet_alloc_header_plus) {
					delete (pcap_pkthdr_plus*)header;
				} else if(packet_alloc_type &_t_packet_alloc_header_std) {
					delete (pcap_pkthdr*)header;
				}
				delete [] packet;
			}
			return;
		}
		bool _lock = false;
		packet_s *packetS;
		int _outThreadState = 0;
		if(typePreProcessThread == ppt_detach) {
			if(this->needLockPush) {
				this->lock_push();
				_lock = true;
			}
			_outThreadState = this->outThreadState;
			if(_outThreadState == 2) {
				packetS = push_packet_detach__get_pointer();
				if(if_unlikely(!packetS)) {
					if(_lock) {
						this->unlock_push();
					}
					#if not EXPERIMENTAL_SUPPRESS_AUDIOCODES
					if(audiocodes) {
						delete audiocodes;
					}
					#endif
					if(packet_alloc_type > _t_packet_alloc_na) {
						if(packet_alloc_type & _t_packet_alloc_header_plus) {
							delete (pcap_pkthdr_plus*)header;
						} else if(packet_alloc_type & _t_packet_alloc_header_std) {
							delete (pcap_pkthdr*)header;
						}
						delete [] packet;
					}
					return;
				}
			} else {
				static packet_s _packetS;
				packetS = &_packetS;
			}
		} else {
			static __thread packet_s *_packetS = NULL;
			if(!_packetS) {
				_packetS = new FILE_LINE(0) packet_s;
			}
			packetS = _packetS;
		}
		packetS->packet_s::init();
		#if USE_PACKET_NUMBER
		packetS->packet_number = packet_number;
		#endif
		#if not EXPERIMENTAL_PACKETS_WITHOUT_IP
		packetS->_saddr = saddr;
		packetS->_daddr = daddr; 
		#endif
		packetS->_source = source;
		packetS->_dest = dest;
		packetS->_datalen = datalen; 
		packetS->_datalen_set = 0; 
		packetS->_dataoffset = dataoffset;
		packetS->handle_index = handle_index; 
		packetS->header_pt = header;
		packetS->packet = packet; 
		packetS->_packet_alloc_type = packet_alloc_type; 
		packetS->pflags = pflags;
		packetS->header_ip_encaps_offset = header_ip_encaps ? ((u_char*)header_ip_encaps - packet) : 0xFFFF; 
		packetS->header_ip_offset = header_ip ? ((u_char*)header_ip - packet) : 0; 
		#if not NOT_USE_SEPARATE_TIME_US
		packetS->time_us = ::getTimeUS(header->ts);
		#endif
		packetS->block_store = block_store; 
		packetS->block_store_index =  block_store_index; 
		packetS->dlt = dlt; 
		packetS->sensor_id_u = (u_int16_t)sensor_id;
		packetS->sensor_ip = sensor_ip;
		packetS->pid = pid;
		#if not EXPERIMENTAL_SUPPRESS_AUDIOCODES
		packetS->audiocodes = audiocodes;
		if(audiocodes) {
			packetS->pid.flags |= FLAG_AUDIOCODES;
		}
		#endif
		packetS->need_sip_process = need_sip_process;
		if(blockstore_lock == 1) {
			packetS->blockstore_lock(3 /*pb lock flag*/);
		} else if(blockstore_lock == 2) {
			packetS->blockstore_setlock();
		}
		if(typePreProcessThread == ppt_detach) {
			if(_outThreadState == 2) {
				push_packet_detach__finish(packetS);
			} else {
				push_packet_detach(packetS);
			}
			if(_lock) {
				this->unlock_push();
			}
		} else {
			process_DETACH_type(packetS);
		}
	}
	inline pcap_queue_packet_data *push_packet_detach_x__get_pointer() {
		if(!qring_push_index) {
			cThreadMonitor::sThread::buffer_push_account_all(thread_data);
			batch_pcap_queue_packet_data *slot = this->qring_detach_x[this->writeit];
			if(ATOMIC_LOAD(slot->used) != 0) {
				for(int sp = 0; sp < 16 && ATOMIC_LOAD(slot->used) != 0; sp++) {
					__ASM_PAUSE;
				}
				while(ATOMIC_LOAD(slot->used) != 0 && !is_terminating() && !this->term_preProcess) {
					uint32_t wake_tok = this->wake_free.prepare_sleep();
					if(ATOMIC_LOAD(slot->used) != 0 && !is_terminating() && !this->term_preProcess) {
						u_int64_t us_start = cThreadMonitor::sThread::buffer_push_account_sem_full_begin(thread_data);
						this->wake_free.sleep_if_marked(wake_tok, 1000);
						cThreadMonitor::sThread::buffer_push_account_sem_full_end(thread_data, us_start);
					} else {
						this->wake_free.cancel_sleep();
					}
				}
				if(ATOMIC_LOAD(slot->used) != 0) {
					return(NULL);
				}
			}
			qring_push_index = this->writeit + 1;
			qring_push_index_count = 0;
			qring_detach_x_active_push_item = slot;
		}
		return((pcap_queue_packet_data*)qring_detach_x_active_push_item->batch[qring_push_index_count]);
	}
	inline void push_packet_detach_x__finish(u_int64_t time_us) {
		if(qring_push_index_count == 0) {
			extern bool use_push_batch_limit_ms;
			extern unsigned int opt_push_batch_limit_ms;
			qring_detach_x_active_push_item_limit_us = use_push_batch_limit_ms ? time_us + opt_push_batch_limit_ms * 1000 : 0;
		}
		++qring_push_index_count;
		if(qring_push_index_count == qring_detach_x_active_push_item->max_count ||
		   time_us > qring_detach_x_active_push_item_limit_us) {
			qring_detach_x_active_push_item->count = qring_push_index_count;
			__SYNC_SET(qring_detach_x_active_push_item->used);
			__SYNC_INCR(this->writeit, this->qring_length);
			this->wake_filled.notify();
			qring_push_index = 0;
			qring_push_index_count = 0;
		}
	}
	inline packet_s *push_packet_detach__get_pointer() {
		if(!qring_push_index) {
			cThreadMonitor::sThread::buffer_push_account_all(thread_data);
			batch_packet_s *slot = this->qring_detach[this->writeit];
			if(ATOMIC_LOAD(slot->used) != 0) {
				for(int sp = 0; sp < 16 && ATOMIC_LOAD(slot->used) != 0; sp++) {
					__ASM_PAUSE;
				}
				while(ATOMIC_LOAD(slot->used) != 0 && !is_terminating() && !this->term_preProcess) {
					uint32_t wake_tok = this->wake_free.prepare_sleep();
					if(ATOMIC_LOAD(slot->used) != 0 && !is_terminating() && !this->term_preProcess) {
						u_int64_t us_start = cThreadMonitor::sThread::buffer_push_account_sem_full_begin(thread_data);
						this->wake_free.sleep_if_marked(wake_tok, 1000);
						cThreadMonitor::sThread::buffer_push_account_sem_full_end(thread_data, us_start);
					} else {
						this->wake_free.cancel_sleep();
					}
				}
				if(ATOMIC_LOAD(slot->used) != 0) {
					return(NULL);
				}
			}
			qring_push_index = this->writeit + 1;
			qring_push_index_count = 0;
			qring_detach_active_push_item = slot;
		}
		return((packet_s_plus_pointer*)qring_detach_active_push_item->batch[qring_push_index_count]);
	}
	inline void push_packet_detach__finish(packet_s *packetS) {
		extern PreProcessPacket *preProcessPacket[PreProcessPacket::ppt_end_base];
		void **p = ((packet_s_plus_pointer*)packetS)->p_pointer;
		if(packetS->need_sip_process) {
			p[0] = preProcessPacket[PreProcessPacket::ppt_detach]->packetS_sip_pop_from_stack(this->typePreProcessThread);
			p[1] = opt_preprocess_packet_stack == 1 ? (void*)preProcessPacket[PreProcessPacket::ppt_detach]->stackSipBasic :
			       #if ENABLE_MOODY_CAMEL
			       opt_preprocess_packet_stack == 2 ? (void*)preProcessPacket[PreProcessPacket::ppt_detach]->stackSipMoodyCamel : 
			       #endif
			       NULL;
		} else if(!packetS->pflags.other_processing()) {
			p[0] = preProcessPacket[PreProcessPacket::ppt_detach]->packetS_rtp_pop_from_stack(this->typePreProcessThread);
			p[1] = opt_preprocess_packet_stack == 1 ? (void*)preProcessPacket[PreProcessPacket::ppt_detach]->stackRtpBasic :
			       #if ENABLE_MOODY_CAMEL
			       opt_preprocess_packet_stack == 2 ? (void*)preProcessPacket[PreProcessPacket::ppt_detach]->stackRtpMoodyCamel :
			       #endif
			       NULL;
		} else {
			p[0] = preProcessPacket[PreProcessPacket::ppt_detach]->packetS_other_pop_from_stack(this->typePreProcessThread);
			p[1] = opt_preprocess_packet_stack == 1 ? (void*)preProcessPacket[PreProcessPacket::ppt_detach]->stackOtherBasic :
			       #if ENABLE_MOODY_CAMEL
			       opt_preprocess_packet_stack == 2 ? (void*)preProcessPacket[PreProcessPacket::ppt_detach]->stackOtherMoodyCamel :
			       #endif
			       NULL;
		}
		extern bool use_push_batch_limit_ms;
		u_int64_t time_us = use_push_batch_limit_ms ? packetS->getTimeUS() : 0;
		if(qring_push_index_count == 0) {
			extern unsigned int opt_push_batch_limit_ms;
			qring_detach_active_push_item_limit_us = use_push_batch_limit_ms ? time_us + opt_push_batch_limit_ms * 1000 : 0;
		}
		++qring_push_index_count;
		if(qring_push_index_count == qring_detach_active_push_item->max_count ||
		   time_us > qring_detach_active_push_item_limit_us) {
			qring_detach_active_push_item->count = qring_push_index_count;
			__SYNC_SET(qring_detach_active_push_item->used);
			__SYNC_INCR(this->writeit, this->qring_length);
			this->wake_filled.notify();
			qring_push_index = 0;
			qring_push_index_count = 0;
		}
	}
	inline void push_packet_detach(packet_s *packetS) {
		while(true) {
			if(ATOMIC_LOAD(this->outThreadState) == 2) {
				packet_s *packetS_pointer = push_packet_detach__get_pointer();
				if(if_unlikely(!packetS_pointer)) {
					packetS->term();
					return;
				}
				*packetS_pointer = *packetS;
				push_packet_detach__finish(packetS_pointer);
				return;
			} else {
				this->lock_nothread();
				if(ATOMIC_LOAD(this->outThreadState) == 2) {
					this->unlock_nothread();
					continue;
				}
				unsigned int usleepCounter = 0;
				while(ATOMIC_LOAD(this->outThreadState)) {
					USLEEP_C(10, usleepCounter++);
				}
				this->drain_pending_qring_nothread();
				this->process_DETACH(packetS);
				this->unlock_nothread();
				return;
			}
		}
	}
	inline bool push_packet_detach__active__prepare() {
		if(!qring_push_index) {
			cThreadMonitor::sThread::buffer_push_account_all(thread_data);
			batch_packet_s *slot = this->qring_detach[this->writeit];
			if(ATOMIC_LOAD(slot->used) != 0) {
				for(int sp = 0; sp < 16 && ATOMIC_LOAD(slot->used) != 0; sp++) {
					__ASM_PAUSE;
				}
				while(ATOMIC_LOAD(slot->used) != 0 && !is_terminating() && !this->term_preProcess) {
					uint32_t wake_tok = this->wake_free.prepare_sleep();
					if(ATOMIC_LOAD(slot->used) != 0 && !is_terminating() && !this->term_preProcess) {
						u_int64_t us_start = cThreadMonitor::sThread::buffer_push_account_sem_full_begin(thread_data);
						this->wake_free.sleep_if_marked(wake_tok, 1000);
						cThreadMonitor::sThread::buffer_push_account_sem_full_end(thread_data, us_start);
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
			qring_detach_active_push_item = slot;
		}
		return(true);
	}
	inline void push_packet_detach__active__finish(unsigned count) {
		qring_detach_active_push_item->count = count;
		__SYNC_SET(qring_detach_active_push_item->used);
		__SYNC_INCR(this->writeit, this->qring_length);
		this->wake_filled.notify();
		qring_push_index = 0;
		qring_push_index_count = 0;
	}
	inline bool push_packet(packet_s_process *packetS) {
		#if EXPERIMENTAL_CHECK_TID_IN_PUSH
		static __thread unsigned _tid = 0;
		if(!_tid) {
			_tid = get_unix_tid();
		}
		if(!push_thread) {
			push_thread = _tid;
		} else if(push_thread != _tid) {
			u_int64_t time = getTimeMS_rdtsc();
			if(time > last_race_log[0] + 1000) {
				syslog(LOG_ERR, "race in %s %s %i (%i != %i)", getNameTypeThread().c_str(), __FILE__, __LINE__, push_thread, _tid);
				last_race_log[0] = time;
			}
			push_thread = _tid;
		}
		#endif
		if(is_terminating() || this->term_preProcess) {
			this->packetS_destroy(packetS);
			return(false);
		}
		extern bool use_push_batch_limit_ms;
		u_int64_t time_us = use_push_batch_limit_ms ? packetS->getTimeUS() : 0;
		bool _lock = false;
		if(this->needLockPush) {
			lock_push();
			_lock = true;
		}
		while(true) {
		if(ATOMIC_LOAD(this->outThreadState) == 2) {
			cThreadMonitor::sThread::buffer_push_account_all(thread_data);
			if(!qring_push_index) {
				batch_packet_s_process *slot = this->qring[this->writeit];
				if(ATOMIC_LOAD(slot->used) != 0) {
					for(int sp = 0; sp < 16 && ATOMIC_LOAD(slot->used) != 0; sp++) {
						__ASM_PAUSE;
					}
					while(ATOMIC_LOAD(slot->used) != 0) {
						if(is_terminating() || this->term_preProcess) {
							this->packetS_destroy(packetS);
							if(_lock) {
								unlock_push();
							}
							return(false);
						}
						uint32_t wake_tok = this->wake_free.prepare_sleep();
						if(ATOMIC_LOAD(slot->used) != 0 && !is_terminating() && !this->term_preProcess) {
							u_int64_t us_start = cThreadMonitor::sThread::buffer_push_account_sem_full_begin(thread_data);
							this->wake_free.sleep_if_marked(wake_tok, 1000);
							cThreadMonitor::sThread::buffer_push_account_sem_full_end(thread_data, us_start);
						} else {
							this->wake_free.cancel_sleep();
						}
					}
				}
				qring_push_index = this->writeit + 1;
				qring_push_index_count = 0;
				qring_active_push_item = slot;
				extern unsigned int opt_push_batch_limit_ms;
				qring_active_push_item_limit_us = use_push_batch_limit_ms ? time_us + opt_push_batch_limit_ms * 1000 : 0;
			}
			qring_active_push_item->batch[qring_push_index_count] = packetS;
			++qring_push_index_count;
			if(qring_push_index_count == qring_active_push_item->max_count ||
			   time_us > qring_active_push_item_limit_us) {
				qring_active_push_item->count = qring_push_index_count;
				__SYNC_SET(qring_active_push_item->used);
				__SYNC_INCR(this->writeit, this->qring_length);
				this->wake_filled.notify();
				qring_push_index = 0;
				qring_push_index_count = 0;
			}
			break;
		} else {
			this->lock_nothread();
			if(ATOMIC_LOAD(this->outThreadState) == 2) {
				this->unlock_nothread();
				continue;
			}
			extern ParsePacket _parse_packet_global_process_packet;
			extern int opt_enable_ss7;
			extern PreProcessPacket *preProcessPacket[PreProcessPacket::ppt_end_base];
			extern void _process_packet__cleanup_ss7(packet_s *packetS);
			unsigned int usleepCounter = 0;
			while(ATOMIC_LOAD(this->outThreadState)) {
				USLEEP_C(10, usleepCounter++);
			}
			this->drain_pending_qring_nothread();
			switch(this->typePreProcessThread) {
			case ppt_detach_x:
				break;
			case ppt_detach:
				break;
			case ppt_sip:
				_parse_packet_global_process_packet.refreshIfNeed();
				if(opt_enable_ss7 && !preProcessPacket[ppt_pp_other]->outThreadState) {
					_process_packet__cleanup_ss7(NULL);
				}
				this->process_SIP(packetS);
				break;
			case ppt_extend:
				this->process_SIP_EXTEND(packetS);
				break;
			case ppt_pp_find_call:
				this->process_FIND_CALL(packetS);
				break;
			case ppt_pp_process_call:
				this->process_PROCESS_CALL(packetS, 0, true);
				break;
			case ppt_pp_register:
				this->process_REGISTER(packetS, true);
				break;
			case ppt_pp_sip_other:
				this->process_SIP_OTHER(packetS);
				break;
			case ppt_pp_diameter:
				this->process_DIAMETER(packetS);
				break;
			case ppt_pp_rtp:
				this->process_RTP(packetS, true);
				break;
			case ppt_pp_other:
				this->process_OTHER(packetS);
				break;
			case ppt_end_base:
				break;
			}
			this->unlock_nothread();
			break;
		}
		}
		if(_lock) {
			unlock_push();
		}
		return(true);
	}
	inline void push_batch() {
		#if EXPERIMENTAL_CHECK_TID_IN_PUSH
		static __thread unsigned _tid = 0;
		if(!_tid) {
			_tid = get_unix_tid();
		}
		if(push_thread && push_thread != _tid) {
			u_int64_t time = getTimeMS_rdtsc();
			if(time > last_race_log[1] + 1000) {
				syslog(LOG_ERR, "race in %s %s %i (%i != %i)", getNameTypeThread().c_str(), __FILE__, __LINE__, push_thread, _tid);
				last_race_log[1] = time;
			}
			push_thread = _tid;
		}
		#endif
		bool _lock = false;
		if(this->needLockPush) {
			this->lock_push();
			_lock = true;
		}
		while(true) {
		if(ATOMIC_LOAD(this->outThreadState) == 2) {
			if(qring_push_index && qring_push_index_count) {
				if(typePreProcessThread == ppt_detach_x) {
					qring_detach_x_active_push_item->count = qring_push_index_count;
					__SYNC_SET(qring_detach_x_active_push_item->used);
				} else if(typePreProcessThread == ppt_detach) {
					qring_detach_active_push_item->count = qring_push_index_count;
					__SYNC_SET(qring_detach_active_push_item->used);
				} else {
					qring_active_push_item->count = qring_push_index_count;
					__SYNC_SET(qring_active_push_item->used);
				}
				__SYNC_INCR(this->writeit, this->qring_length);
				this->wake_filled.notify();
				qring_push_index = 0;
				qring_push_index_count = 0;
			}
			break;
		} else {
			this->lock_nothread();
			if(ATOMIC_LOAD(this->outThreadState) == 2) {
				this->unlock_nothread();
				continue;
			}
			unsigned int usleepCounter = 0;
			while(ATOMIC_LOAD(this->outThreadState)) {
				USLEEP_C(10, usleepCounter++);
			}
			this->drain_pending_qring_nothread();
			push_batch_nothread();
			this->unlock_nothread();
			break;
		}
		}
		if(_lock) {
			this->unlock_push();
		}
	}
	inline void drain_pending_qring_nothread() {
		if(this->typePreProcessThread == ppt_detach) {
			if(this->qring_detach) {
				while(ATOMIC_LOAD(this->qring_detach[this->readit]->used) == 1) {
					batch_packet_s *batch = this->qring_detach[this->readit];
					unsigned count = batch->count;
					for(unsigned int i = 0; i < count; i++) {
						this->process_DETACH_plus(batch->batch[i]);
						batch->batch[i]->_packet_alloc_type = _t_packet_alloc_na;
					}
					batch->count = 0;
					__SYNC_NULL(batch->used);
					__SYNC_INCR(this->readit, this->qring_length);
				}
				if(qring_push_index && qring_push_index_count) {
					batch_packet_s *batch = this->qring_detach[qring_push_index - 1];
					for(unsigned int i = 0; i < qring_push_index_count; i++) {
						this->process_DETACH_plus(batch->batch[i]);
						batch->batch[i]->_packet_alloc_type = _t_packet_alloc_na;
					}
					qring_push_index = 0;
					qring_push_index_count = 0;
				}
			}
		} else if(this->qring) {
			while(ATOMIC_LOAD(this->qring[this->readit]->used) == 1) {
				batch_packet_s_process *batch = this->qring[this->readit];
				unsigned count = batch->count;
				for(unsigned int i = 0; i < count; i++) {
					this->dispatch_nothread_packet(batch->batch[i], i == 0);
				}
				batch->count = 0;
				__SYNC_NULL(batch->used);
				__SYNC_INCR(this->readit, this->qring_length);
			}
			if(qring_push_index && qring_push_index_count) {
				batch_packet_s_process *batch = this->qring[qring_push_index - 1];
				for(unsigned int i = 0; i < qring_push_index_count; i++) {
					this->dispatch_nothread_packet(batch->batch[i], i == 0);
				}
				qring_push_index = 0;
				qring_push_index_count = 0;
			}
		}
	}
	inline void dispatch_nothread_packet(packet_s_process *_packetS, bool first_in_batch) {
		switch(this->typePreProcessThread) {
		case ppt_detach_x:
			break;
		case ppt_detach:
			break;
		case ppt_sip:
			this->process_SIP(_packetS);
			break;
		case ppt_extend:
			this->process_SIP_EXTEND(_packetS);
			break;
		case ppt_pp_find_call:
			this->process_FIND_CALL(_packetS);
			break;
		case ppt_pp_process_call:
			this->process_PROCESS_CALL(_packetS);
			break;
		case ppt_pp_register:
			this->process_REGISTER(_packetS);
			break;
		case ppt_pp_sip_other:
			this->process_SIP_OTHER(_packetS);
			break;
		case ppt_pp_diameter:
			this->process_DIAMETER(_packetS);
			break;
		case ppt_pp_rtp:
			this->process_RTP(_packetS, first_in_batch);
			break;
		case ppt_pp_other:
			this->process_OTHER(_packetS);
			break;
		case ppt_end_base:
			break;
		}
	}
	void push_batch_nothread();
	void preparePstatData(int nextThreadId, int pstatDataIndex);
	double getCpuUsagePerc(int nextThreadId, int pstatDataIndex, bool preparePstatData = true);
	void terminate();
	inline bool isTerminating() {
		return(this->term_preProcess);
	}
	inline void wakeAll() {
		wake_free.notify_all();
		wake_filled.notify_all();
	}
	void addNextThread();
	void removeNextThread();
	static void autoStartNextLevelPreProcessPacket();
	static void autoStopLastLevelPreProcessPacket(bool force = false);
	inline packet_s_process *packetS_sip_create() {
		packet_s_process *packetS = new FILE_LINE(28004) packet_s_process;
		return(packetS);
	}
	inline packet_s_process_0 *packetS_rtp_create() {
		packet_s_process_0 *packetS = packet_s_process_0::create();
		return(packetS);
	}
	inline packet_s_stack *packetS_other_create() {
		packet_s_stack *packetS = new FILE_LINE(0) packet_s_stack;
		return(packetS);
	}
	inline packet_s_process *packetS_sip_pop_from_stack(u_int16_t pop_queue_index, int alloc_slot = 0) {
		packet_s_process *packetS;
		if(opt_preprocess_packet_stack == 1) {
			if(opt_t2_boost_direct_rtp ?
			    this->stackSipBasic->pop((void**)&packetS, pop_queue_index) :
			    this->stackSipBasic->popq((void**)&packetS)) {
				++allocCountersPerThread[alloc_slot].alloc_stack;
				return(packetS);
			}
		#if ENABLE_MOODY_CAMEL
		} else if(opt_preprocess_packet_stack == 2) {
			if(this->stackSipMoodyCamel->pop((void**)&packetS)) {
				++allocCountersPerThread[alloc_slot].alloc_stack;
				return(packetS);
			}
		#endif
		}
		packetS = new FILE_LINE(28006) packet_s_process;
		++allocCountersPerThread[alloc_slot].alloc;
		return(packetS);
	}
	inline packet_s_process_0 *packetS_rtp_pop_from_stack(u_int16_t pop_queue_index, int alloc_slot = 0) {
		packet_s_process_0 *packetS;
		if(opt_preprocess_packet_stack == 1) {
			if(opt_t2_boost_direct_rtp ?
			    this->stackRtpBasic->pop((void**)&packetS, pop_queue_index) :
			    this->stackRtpBasic->popq((void**)&packetS)) {
				++allocCountersPerThread[alloc_slot].alloc_stack;
				return(packetS);
			}
		#if ENABLE_MOODY_CAMEL
		} else if(opt_preprocess_packet_stack == 2) {
			if(this->stackRtpMoodyCamel->pop((void**)&packetS)) {
				++allocCountersPerThread[alloc_slot].alloc_stack;
				return(packetS);
			}
		#endif
		}
		packetS = packet_s_process_0::create();
		++allocCountersPerThread[alloc_slot].alloc;
		return(packetS);
	}
	inline packet_s_stack *packetS_other_pop_from_stack(u_int16_t pop_queue_index, int alloc_slot = 0) {
		packet_s_stack *packetS;
		if(opt_preprocess_packet_stack == 1) {
			if(opt_t2_boost_direct_rtp ?
			    this->stackOtherBasic->pop((void**)&packetS, pop_queue_index) :
			    this->stackOtherBasic->popq((void**)&packetS)) {
				++allocCountersPerThread[alloc_slot].alloc_stack;
				return(packetS);
			}
		#if ENABLE_MOODY_CAMEL
		} else if(opt_preprocess_packet_stack == 2) {
			if(this->stackOtherMoodyCamel->pop((void**)&packetS)) {
				++allocCountersPerThread[alloc_slot].alloc_stack;
				return(packetS);
			}
		#endif
		}
		packetS = new FILE_LINE(0) packet_s_stack;
		++allocCountersPerThread[alloc_slot].alloc;
		return(packetS);
	}
	static inline void destroy_packet(packet_s *p) {
		if(!p) {
			return;
		}
		if(p->__type >= _t_packet_s_process_0) {
			packet_s_process_0 *p0 = (packet_s_process_0*)p;
			if(p0->insert_packets) {
				list<packet_s_process_0*> *insert_packets = (list<packet_s_process_0*>*)p0->insert_packets;
				for(list<packet_s_process_0*>::iterator iter = insert_packets->begin(); iter != insert_packets->end(); iter++) {
					destroy_packet(*iter);
				}
			}
			if(p0->is_use_reuse_counter()) {
				bool enable = false;
				p0->reuse_counter_lock();
				p0->reuse_counter_dec();
				enable = p0->reuse_counter_c == 0;
				if(enable) {
					p0->use_reuse_counter = 0;
				}
				p0->reuse_counter_unlock();
				if(!enable) {
					return;
				}
			}
		}
		p->blockstore_unlock();
		p->packetdelete();
		if(p->__type == _t_packet_s_process) {
			((packet_s_process*)p)->term();
			delete (packet_s_process*)p;
		} else if(p->__type == _t_packet_s_process_0) {
			((packet_s_process_0*)p)->term();
			packet_s_process_0::free((packet_s_process_0*)p);
		} else if(p->__type == _t_packet_s_stack) {
			((packet_s_stack*)p)->term();
			delete (packet_s_stack*)p;
		}
	}
	inline bool check_enable_destroy(packet_s_process_0 *packetS) {
		if(packetS->is_use_reuse_counter()) {
			bool enable = false;
			packetS->reuse_counter_lock();
			packetS->reuse_counter_dec();
			enable = packetS->reuse_counter_c == 0;
			if(enable) {
				packetS->use_reuse_counter = 0;
			}
			packetS->reuse_counter_unlock();
			return(enable);
		}
		return(true);
	}
	inline bool check_enable_push_to_stack(packet_s_process_0 *packetS) {
		return(check_enable_destroy(packetS));
	}
	inline void packetS_destroy(packet_s *packetS) {
		extern PreProcessPacket *preProcessPacket[PreProcessPacket::ppt_end_base];
		if(packetS->__type == _t_packet_s_process) {
			preProcessPacket[PreProcessPacket::ppt_detach]->packetS_destroy((packet_s_process**)&packetS);
		} else if(packetS->__type == _t_packet_s_process_0) {
			preProcessPacket[PreProcessPacket::ppt_detach]->packetS_destroy((packet_s_process_0**)&packetS);
		} else if(packetS->__type == _t_packet_s_stack) {
			preProcessPacket[PreProcessPacket::ppt_detach]->packetS_destroy((packet_s_stack**)&packetS);
		}
	}
	inline void packetS_destroy(packet_s_process **packetS) {
		if(!check_enable_destroy(*packetS)) {
			return;
		}
		(*packetS)->blockstore_unlock();
		(*packetS)->packetdelete();
		(*packetS)->term();
		delete *packetS;
		*packetS = NULL;
	}
	inline void packetS_destroy(packet_s_process_0 **packetS) {
		if(!check_enable_destroy(*packetS)) {
			return;
		}
		(*packetS)->blockstore_unlock();
		(*packetS)->packetdelete();
		if((*packetS)->__type == _t_packet_s_process) {
			((packet_s_process*)*packetS)->term();
			delete (packet_s_process*)*packetS;
		} else {
			(*packetS)->term();
			packet_s_process_0::free(*packetS);
		}
		*packetS = NULL;
	}
	inline void packetS_destroy(packet_s_stack **packetS) {
		(*packetS)->blockstore_unlock();
		(*packetS)->packetdelete();
		(*packetS)->term();
		delete *packetS;
		*packetS = NULL;
	}
	void _packetS_destroy(packet_s_process_0 *packetS);
	inline void packetS_push_to_stack(packet_s_process **packetS, u_int16_t queue_index, sBatchBlockUnlock *batch_unlock = NULL) {
		if(!opt_preprocess_packet_stack) {
			this->packetS_destroy(packetS);
			return;
		}
		if(!check_enable_push_to_stack(*packetS)) {
			return;
		}
		if((*packetS)->_blockstore_lock) {
			#if !DEBUG_SYNC_PCAP_BLOCK_STORE
			if(batch_unlock) {
				batch_unlock->unlock((*packetS)->block_store);
			} else
			#endif
			{
				(*packetS)->block_store->unlock_packet((*packetS)->block_store_index);
			}
		}
		if((*packetS)->_packet_alloc_type > _t_packet_alloc_na) {
			if((*packetS)->_packet_alloc_type &_t_packet_alloc_header_plus) {
				delete (pcap_pkthdr_plus*)(*packetS)->header_pt;
			} else if((*packetS)->_packet_alloc_type &_t_packet_alloc_header_std) {
				delete (pcap_pkthdr*)(*packetS)->header_pt;
			}
			#if DEBUG_ALLOC_PACKETS
			debug_alloc_packet_free((*packetS)->packet);
			#endif
			delete [] (*packetS)->packet;
		}
		(*packetS)->term();
		extern int opt_block_alloc_stack;
		if(opt_block_alloc_stack ||
		   !(*packetS)->p_stack ||
		   !_push_to_stack((packet_s_stack*)*packetS, queue_index)) {
			delete *packetS;
		}
		*packetS = NULL;
	}
	inline void packetS_push_to_stack(packet_s_process_0 **packetS, u_int16_t queue_index, sBatchBlockUnlock *batch_unlock = NULL) {
		if(!opt_preprocess_packet_stack) {
			this->packetS_destroy(packetS);
			return;
		}
		if(!check_enable_push_to_stack(*packetS)) {
			return;
		}
		if((*packetS)->_blockstore_lock) {
			#if !DEBUG_SYNC_PCAP_BLOCK_STORE
			if(batch_unlock) {
				batch_unlock->unlock((*packetS)->block_store);
			} else
			#endif
			{
				(*packetS)->block_store->unlock_packet((*packetS)->block_store_index);
			}
		}
		if((*packetS)->_packet_alloc_type > _t_packet_alloc_na) {
			if((*packetS)->_packet_alloc_type &_t_packet_alloc_header_plus) {
				delete (pcap_pkthdr_plus*)(*packetS)->header_pt;
			} else if((*packetS)->_packet_alloc_type &_t_packet_alloc_header_std) {
				delete (pcap_pkthdr*)(*packetS)->header_pt;
			}
			#if DEBUG_ALLOC_PACKETS
			debug_alloc_packet_free((*packetS)->packet);
			#endif
			delete [] (*packetS)->packet;
		}
		if(if_unlikely((*packetS)->__type == _t_packet_s_process)) {
			((packet_s_process*)*packetS)->term();
		} else {
			(*packetS)->term();
		}
		extern int opt_block_alloc_stack;
		if(opt_block_alloc_stack ||
		   !(*packetS)->p_stack ||
		   !_push_to_stack((packet_s_stack*)*packetS, queue_index)) {
			if(if_unlikely((*packetS)->__type == _t_packet_s_process)) {
				delete (packet_s_process*)*packetS;
			} else {
				packet_s_process_0::free(*packetS);
			}
		}
		*packetS = NULL;
	}
	inline void packetS_push_to_stack(packet_s_stack **packetS, u_int16_t queue_index, sBatchBlockUnlock *batch_unlock = NULL) {
		if(!opt_preprocess_packet_stack) {
			this->packetS_destroy(packetS);
			return;
		}
		if((*packetS)->_blockstore_lock) {
			#if !DEBUG_SYNC_PCAP_BLOCK_STORE
			if(batch_unlock) {
				batch_unlock->unlock((*packetS)->block_store);
			} else
			#endif
			{
				(*packetS)->block_store->unlock_packet((*packetS)->block_store_index);
			}
		}
		if((*packetS)->_packet_alloc_type > _t_packet_alloc_na) {
			if((*packetS)->_packet_alloc_type &_t_packet_alloc_header_plus) {
				delete (pcap_pkthdr_plus*)(*packetS)->header_pt;
			} else if((*packetS)->_packet_alloc_type &_t_packet_alloc_header_std) {
				delete (pcap_pkthdr*)(*packetS)->header_pt;
			}
			#if DEBUG_ALLOC_PACKETS
			debug_alloc_packet_free((*packetS)->packet);
			#endif
			delete [] (*packetS)->packet;
		}
		(*packetS)->term();
		extern int opt_block_alloc_stack;
		if(opt_block_alloc_stack ||
		   !(*packetS)->p_stack ||
		   !_push_to_stack((packet_s_stack*)*packetS, queue_index)) {
			delete *packetS;
		}
		*packetS = NULL;
	}
	inline bool _push_to_stack(packet_s_stack *packetS, u_int16_t queue_index) {
		if(opt_preprocess_packet_stack == 1) {
			return(((cHeapItemsPointerStack*)packetS->p_stack)->push((void*)packetS, queue_index));
		#if ENABLE_MOODY_CAMEL
		} else if(opt_preprocess_packet_stack == 2) {
			return(((BoundedMoodycamel<void*>*)packetS->p_stack)->push((void*)packetS));
		#endif
		}
		return(false);
	}
	inline bool useRtpDelayQueue() const {
		return(rtp_delay_queue__use);
	}
	inline bool hasPendingPushBatch() const {
		return(ATOMIC_LOAD(qring_push_index) != 0 && ATOMIC_LOAD(qring_push_index_count) != 0);
	}
	inline eTypePreProcessThread getTypePreProcessThread() {
		return(typePreProcessThread);
	}
	inline void startOutThread() {
		runOutThread();
	}
	inline void stopOutThread(bool force = false) {
		endOutThread(force);
	}
	inline bool isActiveOutThread() {
		return(outThreadState == 2);
	}
	inline unsigned long getAllocCounter(int index) {
		if(index == 0) {
			unsigned long sum = allocCounter[0];
			for(int i = 0; i <= MAX_PRE_PROCESS_PACKET_NEXT_THREADS; i++) {
				sum += allocCountersPerThread[i].alloc;
			}
			return(sum);
		}
		return(allocCounter[index]);
	}
	inline unsigned long getAllocStackCounter(int index) {
		if(index == 0) {
			unsigned long sum = allocStackCounter[0];
			for(int i = 0; i <= MAX_PRE_PROCESS_PACKET_NEXT_THREADS; i++) {
				sum += allocCountersPerThread[i].alloc_stack;
			}
			return(sum);
		}
		return(allocStackCounter[index]);
	}
	inline void setAllocCounter(unsigned long c, int index) {
		allocCounter[index] = c;
	}
	inline void setAllocStackCounter(unsigned long c, int index) {
		allocStackCounter[index] = c;
	}
	string getNameTypeThread() {
		switch(typePreProcessThread) {
		case ppt_detach_x:
			return("detachx");
		case ppt_detach:
			return("detach");
		case ppt_sip:
			return("sip");
		case ppt_extend:
			return("extend");
		case ppt_pp_find_call:
			return("find_call");
		case ppt_pp_process_call:
			return("process_call");
		case ppt_pp_register:
			return("register");
		case ppt_pp_sip_other:
			return("sip other");
		case ppt_pp_diameter:
			return("diameter");
		case ppt_pp_rtp:
			return("rtp");
		case ppt_pp_other:
			return("other");
		case ppt_end_base:
			break;
		}
		return("");
	}
	string getShortcatTypeThread() {
		switch(typePreProcessThread) {
		case ppt_detach_x:
			return("dx");
		case ppt_detach:
			return("d");
		case ppt_sip:
			return("s");
		case ppt_extend:
			return("e");
		case ppt_pp_find_call:
			return("cf");
		case ppt_pp_process_call:
			return("cp");
		case ppt_pp_register:
			return("g");
		case ppt_pp_sip_other:
			return("so");
		case ppt_pp_diameter:
			return("dm");
		case ppt_pp_rtp:
			return("r");
		case ppt_pp_other:
			return("o");
		case ppt_end_base:
			break;
		}
		return("");
	}
	bool existsNextThread(int next_thread_index) {
		return(next_thread_index < MAX_PRE_PROCESS_PACKET_NEXT_THREADS &&
		       this->next_threads[next_thread_index].thread_id);
	}
private:
	inline void prefetch_DETACH_X(pcap_queue_packet_data **in_batch, packet_s_plus_pointer **out_batch,
				      unsigned batch_index, unsigned batch_index_end, unsigned batch_index_skip) {
		#if PREFETCH_DETACH_X_DIST_STRUCT
		unsigned i_struct = batch_index + PREFETCH_DETACH_X_DIST_STRUCT * batch_index_skip;
		if(i_struct < batch_index_end) {
			__builtin_prefetch(in_batch[i_struct], 0, 3);
			__builtin_prefetch(out_batch[i_struct], 1, 3);
		}
		#endif
		#if PREFETCH_DETACH_X_DIST_DATA
		unsigned i_data = batch_index + PREFETCH_DETACH_X_DIST_DATA * batch_index_skip;
		if(i_data < batch_index_end) {
			pcap_queue_packet_data *pd = in_batch[i_data];
			__builtin_prefetch(pd->hp.header, 0, 3);
			__builtin_prefetch(pd->hp.packet + pd->header_ip_offset, 0, 3);
			__builtin_prefetch(pd->hp.packet + pd->data_offset, 0, 3);
		}
		#endif
	}
	inline void process_DETACH_X_1(pcap_queue_packet_data *packet_data, packet_s_plus_pointer *packetS_detach) {
		extern int opt_t2_boost;
		extern char *sipportmatrix;
		extern volatile u_int64_t counter_calls_with_sdp_mt_image;
		pcap_pkthdr *header = packet_data->hp.header->_getStdHeader();
		u_char *packet = packet_data->hp.packet;
		#if not EXPERIMENTAL_PACKETS_WITHOUT_IP
		vmIP saddr;
		vmIP daddr;
		if(packet_data->hp.header_ip_offset != 0xFFFF || !Ss7::isMtp2Dlt(packet_data->hp.dlt)) {
			saddr = ((iphdr2*)(packet + packet_data->header_ip_offset))->get_saddr();
			daddr = ((iphdr2*)(packet + packet_data->header_ip_offset))->get_daddr();
		}
		#endif
		int blockstore_lock = packet_data->hp.block_store_locked ? 2 : 1;
		setProtocolPflags(packet_data->pflags, packet + packet_data->data_offset, packet_data->datalen,
				  saddr, daddr, packet_data->source, packet_data->dest);
		#if not EXPERIMENTAL_SUPPRESS_AUDIOCODES
		extern bool opt_audiocodes;
		sAudiocodes *audiocodes = NULL;
		if(if_unlikely(opt_audiocodes)) {
			extern unsigned opt_udp_port_audiocodes;
			extern unsigned opt_tcp_port_audiocodes;
			if(packet_data->pflags.get_tcp() ?
			    (opt_tcp_port_audiocodes && 
			     (packet_data->source == opt_tcp_port_audiocodes || packet_data->dest == opt_tcp_port_audiocodes)) : 
			    (opt_udp_port_audiocodes && 
			     (packet_data->source == opt_udp_port_audiocodes || packet_data->dest == opt_udp_port_audiocodes))) {
				audiocodes = new FILE_LINE(0) sAudiocodes;
				if(!audiocodes->parse(packet + packet_data->data_offset, packet_data->datalen)) {
					delete audiocodes;
					audiocodes = NULL;
				}
			}
		}
		#endif
		bool need_sip_process = (!packet_data->pflags.other_processing() &&
					 (packet_data->pflags.is_ssl() ||
					  packet_data->pflags.is_ssl_redir_unencr_sip() ||
					  sipportmatrix[packet_data->source] || sipportmatrix[packet_data->dest] ||
					  packet_data->pflags.is_skinny() ||
					  packet_data->pflags.is_mgcp() ||
					  packet_data->pflags.is_diameter() ||
					  packet_data->pflags.is_ipfix_qos() ||
					  packet_data->pflags.is_hep_log()))
					#if not EXPERIMENTAL_SUPPRESS_AUDIOCODES
					||
					(audiocodes && audiocodes->media_type == sAudiocodes::ac_mt_SIP)
					#endif
					;
		bool is_rtp = opt_t2_boost_direct_rtp ?
			       (!packet_data->pflags.call_signalling() &&
				packet_data->datalen > 2 &&
				(IS_RTP(packet + packet_data->data_offset, packet_data->datalen) || 
				 IS_DTLS(packet + packet_data->data_offset, packet_data->datalen) ||
				 IS_STUN(packet + packet_data->data_offset, packet_data->datalen) ||
				 packet_data->pflags.other_rtp_processing() ||
				 #if not EXPERIMENTAL_SUPPRESS_AUDIOCODES
				 (audiocodes &&
				  (audiocodes->media_type == sAudiocodes::ac_mt_RTP ||
				   audiocodes->media_type == sAudiocodes::ac_mt_RTCP ||
				   audiocodes->media_type == sAudiocodes::ac_mt_RTP_RFC2833)) ||
				 #endif
				 (counter_calls_with_sdp_mt_image &&
				  !need_sip_process &&
				  !packet_data->pflags.get_tcp() &&
				  IS_UDPTL(packet + packet_data->data_offset,
					   min(packet_data->datalen, (u_int32_t)(header->caplen - packet_data->data_offset)))))) :
			       false;
		if(need_sip_process && is_rtp && opt_t2_boost_direct_rtp) {
			if(check_sip_start(packet + packet_data->data_offset, packet_data->datalen) == 1) {
				is_rtp = false;
			} else {
				need_sip_process = false;
			}
		}
		bool ok_push = !opt_t2_boost ||
			       need_sip_process ||
			       packet_data->pflags.other_processing() ||
			       (opt_t2_boost_direct_rtp ? is_rtp : packet_data->datalen > 2) ||
			       blockstore_lock != 1;
		if(!ok_push) {
			#if not EXPERIMENTAL_SUPPRESS_AUDIOCODES
			if(audiocodes) {
				delete audiocodes;
			}
			#endif
			if(!packet_data->hp.block_store) {
				delete (pcap_pkthdr_plus*)header;
				delete [] packet;
			}
			packetS_detach->header_pt = NULL;
			packetS_detach->p_pointer[0] = NULL;
			packetS_detach->p_pointer[1] = NULL;
			packetS_detach->skip = true;
			return;
		}
		packetS_detach->skip = false;
		packetS_detach->packet_s::init();
		#if USE_PACKET_NUMBER
		packetS_detach->packet_number = 0; //packet_number;
		#endif
		#if not EXPERIMENTAL_PACKETS_WITHOUT_IP
		packetS_detach->_saddr = saddr;
		packetS_detach->_daddr = daddr; 
		#endif
		packetS_detach->_source = packet_data->source;
		packetS_detach->_dest = packet_data->dest;
		packetS_detach->_datalen = packet_data->datalen; 
		packetS_detach->_datalen_set = 0; 
		packetS_detach->_dataoffset = packet_data->data_offset;
		packetS_detach->handle_index = packet_data->handle_index; 
		packetS_detach->header_pt = header;
		packetS_detach->packet = packet; 
		packetS_detach->_packet_alloc_type = packet_data->hp.block_store ? _t_packet_alloc_na : _t_packet_alloc_header_plus; 
		packetS_detach->pflags = packet_data->pflags;
		packetS_detach->header_ip_encaps_offset = packet_data->header_ip_encaps_offset; 
		packetS_detach->header_ip_offset = packet_data->header_ip_offset; 
		#if not NOT_USE_SEPARATE_TIME_US
		packetS_detach->time_us = ::getTimeUS(header->ts);
		#endif
		packetS_detach->block_store = packet_data->hp.block_store; 
		packetS_detach->block_store_index =  packet_data->hp.block_store_index; 
		packetS_detach->dlt = packet_data->hp.dlt; 
		packetS_detach->sensor_id_u = (u_int16_t)packet_data->hp.sensor_id;
		packetS_detach->sensor_ip = packet_data->hp.sensor_ip;
		packetS_detach->pid = packet_data->hp.header->pid;
		#if not EXPERIMENTAL_SUPPRESS_AUDIOCODES
		packetS_detach->audiocodes = audiocodes;
		if(audiocodes) {
			packetS_detach->pid.flags |= FLAG_AUDIOCODES;
		}
		#endif
		packetS_detach->need_sip_process = need_sip_process;
		packetS_detach->is_rtp = is_rtp;
		if(blockstore_lock == 1) {
			packetS_detach->blockstore_lock(3 /*pb lock flag*/);
		} else if(blockstore_lock == 2) {
			packetS_detach->blockstore_setlock();
		}
	}
	inline void process_DETACH_X_2(packet_s_plus_pointer *packetS_detach, int alloc_slot = 0) {
		if(packetS_detach->skip) {
			packetS_detach->p_pointer[0] = NULL;
			packetS_detach->p_pointer[1] = NULL;
			return;
		}
		extern PreProcessPacket *preProcessPacket[PreProcessPacket::ppt_end_base];
		if(packetS_detach->need_sip_process) {
			packetS_detach->p_pointer[0] = preProcessPacket[PreProcessPacket::ppt_detach]->packetS_sip_pop_from_stack(this->typePreProcessThread, alloc_slot);
			packetS_detach->p_pointer[1] = opt_preprocess_packet_stack == 1 ? (void*)preProcessPacket[PreProcessPacket::ppt_detach]->stackSipBasic :
						       #if ENABLE_MOODY_CAMEL
						       opt_preprocess_packet_stack == 2 ? (void*)preProcessPacket[PreProcessPacket::ppt_detach]->stackSipMoodyCamel :
						       #endif
						       NULL;
		} else if(!packetS_detach->pflags.other_processing()) {
			packetS_detach->p_pointer[0] = preProcessPacket[PreProcessPacket::ppt_detach]->packetS_rtp_pop_from_stack(this->typePreProcessThread, alloc_slot);
			packetS_detach->p_pointer[1] = opt_preprocess_packet_stack == 1 ? (void*)preProcessPacket[PreProcessPacket::ppt_detach]->stackRtpBasic :
						       #if ENABLE_MOODY_CAMEL
						       opt_preprocess_packet_stack == 2 ? (void*)preProcessPacket[PreProcessPacket::ppt_detach]->stackRtpMoodyCamel :
						       #endif
						       NULL;
		} else {
			packetS_detach->p_pointer[0] = preProcessPacket[PreProcessPacket::ppt_detach]->packetS_other_pop_from_stack(this->typePreProcessThread, alloc_slot);
			packetS_detach->p_pointer[1] = opt_preprocess_packet_stack == 1 ? (void*)preProcessPacket[PreProcessPacket::ppt_detach]->stackOtherBasic :
						       #if ENABLE_MOODY_CAMEL
						       opt_preprocess_packet_stack == 2 ? (void*)preProcessPacket[PreProcessPacket::ppt_detach]->stackOtherMoodyCamel :
						       #endif
						       NULL;
		}
	}
	inline void process_DETACH(packet_s *packetS_detach) {
		extern PreProcessPacket *preProcessPacket[PreProcessPacket::ppt_end_base];
		packet_s_process *packetS = packetS_detach->need_sip_process ?
					     preProcessPacket[PreProcessPacket::ppt_detach]->packetS_sip_pop_from_stack(this->typePreProcessThread) : 
					    !packetS_detach->pflags.other_processing() ?
					     (packet_s_process*)preProcessPacket[PreProcessPacket::ppt_detach]->packetS_rtp_pop_from_stack(this->typePreProcessThread) :
					     (packet_s_process*)preProcessPacket[PreProcessPacket::ppt_detach]->packetS_other_pop_from_stack(this->typePreProcessThread);
		u_int8_t __type = packetS->__type;
		*(packet_s*)packetS = *(packet_s*)packetS_detach;
		packetS->__type = __type;
		preProcessPacket[ppt_sip]->push_packet(packetS);
	}
	inline void process_DETACH_type(packet_s *packetS_detach) {
		extern PreProcessPacket *preProcessPacket[PreProcessPacket::ppt_end_base];
		packet_s_process *packetS = packetS_detach->need_sip_process ?
					     preProcessPacket[PreProcessPacket::ppt_detach]->packetS_sip_pop_from_stack(this->typePreProcessThread) : 
					    !packetS_detach->pflags.other_processing() ?
					     (packet_s_process*)preProcessPacket[PreProcessPacket::ppt_detach]->packetS_rtp_pop_from_stack(this->typePreProcessThread) :
					     (packet_s_process*)preProcessPacket[PreProcessPacket::ppt_detach]->packetS_other_pop_from_stack(this->typePreProcessThread);
		u_int8_t __type = packetS->__type;
		*(packet_s*)packetS = *(packet_s*)packetS_detach;
		packetS->__type = __type;
		preProcessPacket[typePreProcessThread]->push_packet(packetS);
	}
	inline void prefetch_DETACH_plus(packet_s_plus_pointer **batch, unsigned batch_index, unsigned batch_end) {
		if(if_likely(batch_index + 4 < batch_end)) {
			__builtin_prefetch(batch[batch_index + 4], 0, 1);
		}
		if(if_likely(batch_index + 2 < batch_end)) {
			void *dst = batch[batch_index + 2]->p_pointer[0];
			if(if_likely(dst)) {
				__builtin_prefetch(dst, 1, 1);
				__builtin_prefetch((char*)dst + 64, 1, 1);
			}
		}
	}
	inline void process_DETACH_plus(packet_s_plus_pointer *packetS_detach, bool push = true) {
		extern PreProcessPacket *preProcessPacket[PreProcessPacket::ppt_end_base];
		packet_s_process *packetS = (packet_s_process*)packetS_detach->p_pointer[0];
		if(!packetS) {
			return;
		}
		#if EXPERIMENTAL_T2_STOP_IN_PROCESS_DETACH
			_packetS_destroy(packetS);
			packetS_detach->blockstore_unlock();
			return;
		#endif
		u_int8_t __type = packetS->__type;
		*(packet_s*)packetS = *(packet_s*)packetS_detach;
		packetS->__type = __type;
		packetS->p_stack = (cHeapItemsPointerStack*)packetS_detach->p_pointer[1];
		#if EXPERIMENTAL_PRECREATION_RTP_HASH_INDEX
		if(__type >= _t_packet_s_process_0) {
			packetS->h[0] = 
				#if not EXPERIMENTAL_PACKETS_WITHOUT_IP
					tuplehash(packetS->saddr_pt_()->getHashNumber(), packetS->source_());
				#else
					tuplehash(packetS->saddr_().getHashNumber(), packetS->source_());
				#endif
				;
			packetS->h[1] =
				#if not EXPERIMENTAL_PACKETS_WITHOUT_IP
					tuplehash(packetS->daddr_pt_()->getHashNumber(), packetS->dest_());
				#else
					tuplehash(packetS->daddr_().getHashNumber(), packetS->dest_());
				#endif
				;
		}
		#endif
		if(push) {
			preProcessPacket[ppt_sip]->push_packet(packetS);
		}
	}
	inline __attribute__((always_inline))
	void setProtocolPflags(packet_flags &pflags,
			       const u_char *data, int datalen,
			       vmIP saddr, vmIP daddr,
			       vmPort source, vmPort dest) {
		if(pflags.is_ssl() || pflags.is_ssl_redir_unencr_sip()) {
			return;
		}
		extern int opt_skinny;
		extern int opt_mgcp;
		extern bool opt_enable_diameter;
		extern bool opt_ipfix;
		extern bool opt_hep;
		extern char *skinnyportmatrix;
		extern char *mgcp_gateway_tcp_portmatrix;
		extern char *mgcp_gateway_udp_portmatrix;
		extern char *mgcp_callagent_tcp_portmatrix;
		extern char *mgcp_callagent_udp_portmatrix;
		extern char *diameter_tcp_portmatrix;
		extern char *diameter_udp_portmatrix;
		if(pflags.get_tcp()) {
			if(opt_skinny) {
				pflags.set_skinny(skinnyportmatrix[source] || skinnyportmatrix[dest]);
			}
			if(opt_mgcp) {
				pflags.set_mgcp(mgcp_gateway_tcp_portmatrix[source] || mgcp_gateway_tcp_portmatrix[dest] ||
						mgcp_callagent_tcp_portmatrix[source] || mgcp_callagent_tcp_portmatrix[dest]);
			}
			if(opt_enable_diameter) {
				pflags.set_diameter(diameter_tcp_portmatrix[source] || diameter_tcp_portmatrix[dest]);
			}
		} else {
			if(if_unlikely(!IS_RTP(data, datalen))) {
				pflags.set_bfcp_udp(IS_BFCP(data, datalen));
				pflags.set_dtls_handshake(IS_DTLS_HANDSHAKE(data, datalen));
			}
			if(opt_mgcp) {
				pflags.set_mgcp(mgcp_gateway_udp_portmatrix[source] || mgcp_gateway_udp_portmatrix[dest] ||
						mgcp_callagent_udp_portmatrix[source] || mgcp_callagent_udp_portmatrix[dest]);
			}
			if(opt_enable_diameter) {
				pflags.set_diameter(diameter_udp_portmatrix[source] || diameter_udp_portmatrix[dest]);
			}
		}
		if(if_unlikely((opt_ipfix || opt_hep) &&
			       !saddr.isSet() && !daddr.isSet() && !source.isSet() && !dest.isSet())) {
			if(opt_ipfix) {
				pflags.set_ipfix_qos(datalen > IPFIX_QOS_PREFIX_LEN &&
						     !memcmp(data, IPFIX_QOS_PREFIX, IPFIX_QOS_PREFIX_LEN));
			}
			if(opt_hep) {
				pflags.set_hep_log(datalen > HEP_LOG_PREFIX_LEN &&
						   !memcmp(data, HEP_LOG_PREFIX, HEP_LOG_PREFIX_LEN));
			}
		}
	}
	void process_SIP(packet_s_process *packetS, bool parallel_threads = false);
	void process_SIP_EXTEND(packet_s_process *packetS);
	void process_FIND_CALL(packet_s_process *packetS);
	void _process_FIND_CALL_push(packet_s_process *packetS);
	void process_PROCESS_CALL(packet_s_process *packetS, int threadIndex = 0, bool callCleanupCalls = false, bool batch_process = false);
	void process_REGISTER(packet_s_process *packetS, bool callCleanupRegisters = false);
	void process_SIP_OTHER(packet_s_process *packetS);
	void process_DIAMETER(packet_s_process *packetS);
	void process_RTP(packet_s_process_0 *packetS, bool maintain_delay_queue = false);
	inline void _process_RTP(packet_s_process_0 *packetS);
	inline void _push_to_internal_rtp_delay_queue(packet_s_process_0 *packetS);
	inline void _drain_expired_from_internal_rtp_delay_queue();
	inline bool _is_rtp_delay_queue_full();
	void process_OTHER(packet_s_stack *packetS);
	void process_parseSipDataExt(packet_s_process **packetS_ref, packet_s_process *packetS_orig);
	inline void process_parseSipData(packet_s_process **packetS_ref, packet_s_process *packetS_orig
	#if DEBUG_PACKET_COUNT
	, bool debug_packet_count = false
	#endif
	);
	inline void process_sip(packet_s_process **packetS_ref);
	inline void process_skinny(packet_s_process **packetS_ref);
	inline void process_mgcp(packet_s_process **packetS_ref);
	inline void process_websocket(packet_s_process **packetS_ref, packet_s_process *packetS_orig);
	void process_diameterExt(packet_s_process **packetS_ref, packet_s_process *packetS_orig);
	inline void process_diameter(packet_s_process **packetS_ref);
	inline void process_ipfix_qos(packet_s_process **packetS_ref);
	inline void process_hep_log(packet_s_process **packetS_ref);
	inline bool process_getCallID(packet_s_process **packetS_ref);
	inline void process_getSipMethod(packet_s_process **packetS_ref);
	inline void process_getLastSipResponse(packet_s_process **packetS_ref);
	inline void process_findSipCall(packet_s_process **packetS_ref, map<string, Call*> *map_calls = NULL);
	inline void process_createSipCall(packet_s_process **packetS_ref, map<string, Call*> *map_calls = NULL);
	inline void process_findIpfixQosCall(packet_s_process **packetS_ref);
	inline void process_findHepLogCall(packet_s_process **packetS_ref);
	void runOutThread();
	void endOutThread(bool force = false);
	void *outThreadFunction();
	void *nextThreadFunction(int next_thread_index_plus);
	template<eTypePreProcessThread Stage>
	inline void process_batch_direct(batch_packet_s_process *batch, unsigned count);
	void createNextThread();
	void termNextThread();
	inline void processNextAction(packet_s_process *packetS);
	void flushDownstream();
	void lock_push() {
		__SYNC_LOCK(this->_sync_push);
	}
	void unlock_push() {
		__SYNC_UNLOCK(this->_sync_push);
	}
	int get_opt_pre_process_packets_next_thread() {
		extern int opt_pre_process_packets_next_thread;
		extern int opt_pre_process_packets_next_thread_find_call;
		extern int opt_pre_process_packets_next_thread_process_call;
		extern int opt_pre_process_packets_next_thread_register;
		return(typePreProcessThread == ppt_detach_x || 
		       typePreProcessThread == ppt_detach || 
		       typePreProcessThread == ppt_sip ? 
			opt_pre_process_packets_next_thread :
		       typePreProcessThread == ppt_pp_find_call ?
			opt_pre_process_packets_next_thread_find_call :
		       typePreProcessThread == ppt_pp_process_call ?
			opt_pre_process_packets_next_thread_process_call :
		       typePreProcessThread == ppt_pp_register ?
			opt_pre_process_packets_next_thread_register :
			-1);
	}
	int get_opt_pre_process_packets_next_thread_max() {
		extern int opt_pre_process_packets_next_thread_max;
		return(opt_pre_process_packets_next_thread_max);
	}
private:
	eTypePreProcessThread typePreProcessThread;
	bool needLockPush;
	unsigned idPreProcessThread;
	unsigned int qring_batch_item_length;
	unsigned int qring_length;
	batch_pcap_queue_packet_data **qring_detach_x;
	batch_pcap_queue_packet_data *qring_detach_x_active_push_item;
	u_int64_t qring_detach_x_active_push_item_limit_us;
	batch_packet_s **qring_detach;
	batch_packet_s *qring_detach_active_push_item;
	u_int64_t qring_detach_active_push_item_limit_us;
	batch_packet_s_process **qring;
	batch_packet_s_process *qring_active_push_item;
	u_int64_t qring_active_push_item_limit_us;
	unsigned qring_push_index;
	unsigned qring_push_index_count;
	char _pad_readit[VM_CACHELINE_SIZE];
	volatile unsigned int readit;
	char _pad_writeit[VM_CACHELINE_SIZE];
	volatile unsigned int writeit;
	cAdaptiveWake wake_free;
	cAdaptiveWake wake_filled;
	int outThreadId;
	pthread_t out_thread_handle;
	pstat_data threadPstatData[2][2];
	volatile int next_threads_count;
	volatile int next_threads_count_mod;
	s_next_thread next_threads[MAX_PRE_PROCESS_PACKET_NEXT_THREADS];
	cAdaptiveWake wake_next_start;
	cAdaptiveWake wake_next_done;
	char _pad_active_threads[64];
	volatile int active_threads_for_batch;
	volatile int next_threads_completed;
	char _pad_items_flag[64];
	volatile int8_t *items_flag;
	volatile int8_t *items_thread_index;
	inline void wait_next_threads_done() {
		if(VM_ATOMIC_LOAD_ACQUIRE(this->active_threads_for_batch) <= 0) {
			return;
		}
		for(int sp = 0; sp < 16 && VM_ATOMIC_LOAD_ACQUIRE(this->active_threads_for_batch) > 0; sp++) {
			__ASM_PAUSE;
		}
		while(VM_ATOMIC_LOAD_ACQUIRE(this->active_threads_for_batch) > 0) {
			uint32_t wake_tok = this->wake_next_done.prepare_sleep();
			if(VM_ATOMIC_LOAD_ACQUIRE(this->active_threads_for_batch) > 0) {
				this->wake_next_done.sleep_if_marked(wake_tok, 1000U);
			} else {
				this->wake_next_done.cancel_sleep();
			}
		}
	}
	inline void wait_next_threads_completed(int target_count) {
		if(VM_ATOMIC_LOAD_ACQUIRE(this->next_threads_completed) >= target_count) {
			return;
		}
		for(int sp = 0; sp < 16 && VM_ATOMIC_LOAD_ACQUIRE(this->next_threads_completed) < target_count; sp++) {
			__ASM_PAUSE;
		}
		while(VM_ATOMIC_LOAD_ACQUIRE(this->next_threads_completed) < target_count) {
			uint32_t wake_tok = this->wake_next_done.prepare_sleep();
			if(VM_ATOMIC_LOAD_ACQUIRE(this->next_threads_completed) < target_count) {
				this->wake_next_done.sleep_if_marked(wake_tok, 1000U);
			} else {
				this->wake_next_done.cancel_sleep();
			}
		}
	}
	u_int32_t *tm_caplen_buf;
	unsigned tm_caplen_buf_size;
	inline u_int32_t *ensure_tm_caplen_buf(unsigned count) {
		if(if_unlikely(count > tm_caplen_buf_size)) {
			delete [] tm_caplen_buf;
			tm_caplen_buf_size = count;
			tm_caplen_buf = new FILE_LINE(0) u_int32_t[tm_caplen_buf_size];
		}
		return(tm_caplen_buf);
	}
	void lock_nothread() {
		__SYNC_LOCK_USLEEP(this->_sync_nothread, 10);
	}
	void unlock_nothread() {
		__SYNC_UNLOCK(this->_sync_nothread);
	}
	volatile int items_processed;
	volatile int _sync_push;
	volatile int _sync_count;
	volatile int _sync_nothread;
	volatile bool term_preProcess;
	cHeapItemsPointerStack *stackSipBasic;
	cHeapItemsPointerStack *stackRtpBasic;
	cHeapItemsPointerStack *stackOtherBasic;
	#if ENABLE_MOODY_CAMEL
	BoundedMoodycamel<void*> *stackSipMoodyCamel;
	BoundedMoodycamel<void*> *stackRtpMoodyCamel;
	BoundedMoodycamel<void*> *stackOtherMoodyCamel;
	#endif
	volatile int outThreadState;
	unsigned long allocCounter[2];
	unsigned long allocStackCounter[2];
	struct sAllocCounterSlot {
		unsigned long alloc;
		unsigned long alloc_stack;
		char _pad[64 - 2 * sizeof(unsigned long)];
	};
	char _pad_alloc_counters[64];
	sAllocCounterSlot allocCountersPerThread[MAX_PRE_PROCESS_PACKET_NEXT_THREADS + 1];
	u_int64_t getCpuUsagePerc_counter;
	u_int64_t getCpuUsagePerc_counter_at_start_out_thread;
	static u_long autoStartNextLevelPreProcessPacket_last_time_s;
	#if EXPERIMENTAL_CHECK_TID_IN_PUSH
	unsigned push_thread;
	u_int64_t last_race_log[2];
	#endif
	int rtp_delay_queue__delay_ms;
	int rtp_delay_queue__max_length_ms;
	bool rtp_delay_queue__use;
	queue<batch_packet_s_time*> rtp_delay_queue;
	batch_packet_s_time* rtp_delay_queue_push_item;
	u_int64_t rtp_delay_queue_push_item_limit_us;
	batch_packet_s_time* rtp_delay_queue_pop_item;
	u_int64_t rtp_delay_queue_last_time;
	cThreadMonitor::sThread *thread_data;
friend inline void *_PreProcessPacket_outThreadFunction(void *arg);
friend inline void *_PreProcessPacket_nextThreadFunction(void *arg);
friend class TcpReassemblySip;
friend class SipTcpData;
friend class DiameterTcpData;
};

inline packet_s_process *PACKET_S_PROCESS_SIP_CREATE() {
	extern PreProcessPacket *preProcessPacket[PreProcessPacket::ppt_end_base];
	return(preProcessPacket[PreProcessPacket::ppt_detach]->packetS_sip_create());
}

inline packet_s_process_0 *PACKET_S_PROCESS_RTP_CREATE() {
	extern PreProcessPacket *preProcessPacket[PreProcessPacket::ppt_end_base];
	return(preProcessPacket[PreProcessPacket::ppt_detach]->packetS_rtp_create());
}

inline packet_s_stack *PACKET_S_PROCESS_OTHER_CREATE() {
	extern PreProcessPacket *preProcessPacket[PreProcessPacket::ppt_end_base];
	return(preProcessPacket[PreProcessPacket::ppt_detach]->packetS_other_create());
}

inline packet_s_process *PACKET_S_PROCESS_SIP_POP_FROM_STACK() {
	extern PreProcessPacket *preProcessPacket[PreProcessPacket::ppt_end_base];
	return(preProcessPacket[PreProcessPacket::ppt_detach]->packetS_sip_pop_from_stack(0));
}

inline packet_s_process_0 *PACKET_S_PROCESS_RTP_POP_FROM_STACK() {
	extern PreProcessPacket *preProcessPacket[PreProcessPacket::ppt_end_base];
	return(preProcessPacket[PreProcessPacket::ppt_detach]->packetS_rtp_pop_from_stack(0));
}

inline packet_s_stack *PACKET_S_PROCESS_OTHER_POP_FROM_STACK() {
	extern PreProcessPacket *preProcessPacket[PreProcessPacket::ppt_end_base];
	return(preProcessPacket[PreProcessPacket::ppt_detach]->packetS_other_pop_from_stack(0));
}

inline void PACKET_S_PROCESS_DESTROY(packet_s_process_0 **packet) {
	extern PreProcessPacket *preProcessPacket[PreProcessPacket::ppt_end_base];
	if((*packet)->__type == _t_packet_s_process_0) {
		preProcessPacket[PreProcessPacket::ppt_detach]->packetS_destroy(packet);
	} else if((*packet)->__type == _t_packet_s_process) {
		preProcessPacket[PreProcessPacket::ppt_detach]->packetS_destroy((packet_s_process**)packet);
	} else if((*packet)->__type == _t_packet_s_stack) {
		preProcessPacket[PreProcessPacket::ppt_detach]->packetS_destroy((packet_s_stack**)packet);
	}
}

inline void PACKET_S_PROCESS_DESTROY(packet_s_process **packet) {
	extern PreProcessPacket *preProcessPacket[PreProcessPacket::ppt_end_base];
	if((*packet)->__type == _t_packet_s_process) {
		preProcessPacket[PreProcessPacket::ppt_detach]->packetS_destroy(packet);
	} else if((*packet)->__type == _t_packet_s_process_0) {
		preProcessPacket[PreProcessPacket::ppt_detach]->packetS_destroy((packet_s_process_0**)packet);
	} else if((*packet)->__type == _t_packet_s_stack) {
		preProcessPacket[PreProcessPacket::ppt_detach]->packetS_destroy((packet_s_stack**)packet);
	}
}

inline void PACKET_S_PROCESS_DESTROY(packet_s_stack **packet) {
	extern PreProcessPacket *preProcessPacket[PreProcessPacket::ppt_end_base];
	if((*packet)->__type == _t_packet_s_stack) {
		preProcessPacket[PreProcessPacket::ppt_detach]->packetS_destroy(packet);
	} else if((*packet)->__type == _t_packet_s_process) {
		preProcessPacket[PreProcessPacket::ppt_detach]->packetS_destroy((packet_s_process**)packet);
	} else if((*packet)->__type == _t_packet_s_process_0) {
		preProcessPacket[PreProcessPacket::ppt_detach]->packetS_destroy((packet_s_process_0**)packet);
	}
}

inline void PACKET_S_PROCESS_PUSH_TO_STACK(packet_s_process_0 **packet, u_int16_t queue_index, sBatchBlockUnlock *batch_unlock = NULL) {
	extern PreProcessPacket *preProcessPacket[PreProcessPacket::ppt_end_base];
	if((*packet)->__type == _t_packet_s_process_0) {
		preProcessPacket[PreProcessPacket::ppt_detach]->packetS_push_to_stack(packet, queue_index, batch_unlock);
	} else if((*packet)->__type == _t_packet_s_process) {
		preProcessPacket[PreProcessPacket::ppt_detach]->packetS_push_to_stack((packet_s_process**)packet, queue_index, batch_unlock);
	} else if((*packet)->__type == _t_packet_s_stack) {
		preProcessPacket[PreProcessPacket::ppt_detach]->packetS_push_to_stack((packet_s_stack**)packet, queue_index, batch_unlock);
	}
}

inline void PACKET_S_PROCESS_PUSH_TO_STACK(packet_s_process **packet, u_int16_t queue_index, sBatchBlockUnlock *batch_unlock = NULL) {
	extern PreProcessPacket *preProcessPacket[PreProcessPacket::ppt_end_base];
	if((*packet)->__type == _t_packet_s_process) {
		preProcessPacket[PreProcessPacket::ppt_detach]->packetS_push_to_stack(packet, queue_index, batch_unlock);
	} else if((*packet)->__type == _t_packet_s_process_0) {
		preProcessPacket[PreProcessPacket::ppt_detach]->packetS_push_to_stack((packet_s_process_0**)packet, queue_index, batch_unlock);
	} else if((*packet)->__type == _t_packet_s_stack) {
		preProcessPacket[PreProcessPacket::ppt_detach]->packetS_push_to_stack((packet_s_stack**)packet, queue_index, batch_unlock);
	}
}

inline void PACKET_S_PROCESS_PUSH_TO_STACK(packet_s_stack **packet, u_int16_t queue_index, sBatchBlockUnlock *batch_unlock = NULL) {
	extern PreProcessPacket *preProcessPacket[PreProcessPacket::ppt_end_base];
	if((*packet)->__type == _t_packet_s_stack) {
		preProcessPacket[PreProcessPacket::ppt_detach]->packetS_push_to_stack(packet, queue_index, batch_unlock);
	} else if((*packet)->__type == _t_packet_s_process) {
		preProcessPacket[PreProcessPacket::ppt_detach]->packetS_push_to_stack((packet_s_process**)packet, queue_index, batch_unlock);
	} else if((*packet)->__type == _t_packet_s_process_0) {
		preProcessPacket[PreProcessPacket::ppt_detach]->packetS_push_to_stack((packet_s_process_0**)packet, queue_index, batch_unlock);
	}
}


class ProcessRtpPacket {
public:
	enum eType {
		hash,
		distribute
	};
public:
	struct batch_packet_s_process {
		batch_packet_s_process(unsigned max_count) {
			count = 0;
			used = 0;
			required_sip_seq = 0;
			batch = new FILE_LINE(28008) packet_s_process_0*[max_count];
			memset(batch, 0, sizeof(packet_s_process_0*) * max_count);
			this->max_count = max_count;
		}
		~batch_packet_s_process() {
			for(unsigned i = 0; i < count; i++) {
				if(batch[i]) {
					PreProcessPacket::destroy_packet(batch[i]);
					batch[i] = NULL;
				}
			}
			delete [] batch;
		}
		void realloc(unsigned new_max_count) {
			delete [] batch;
			max_count = new_max_count;
			batch = new FILE_LINE(0) packet_s_process_0*[max_count];
			memset(batch, 0, sizeof(packet_s_process_0*) * max_count);
		}
		packet_s_process_0 **batch;
		volatile unsigned count;
		volatile int used;
		volatile u_int32_t required_sip_seq;
		unsigned max_count;
	};
	struct arg_next_thread {
		ProcessRtpPacket *processRtpPacket;
		int next_thread_id;
	};
	struct s_hash_thread_data {
		volatile batch_packet_s_process *batch;
		volatile unsigned start;
		volatile unsigned end;
		volatile unsigned skip;
		volatile int processing;
		unsigned counters[2];
		void null() {
			batch = NULL;
			start = 0;
			end = 0;
			skip = 0;
			processing = 0;
			counters[0] = 0;
			counters[1] = 0;
		}
	};
	struct s_hash_next_thread {
		volatile int thread_id;
		pthread_t thread_handle;
		pstat_data thread_pstat_data[2][2];
		s_hash_thread_data hash_data;
		volatile int terminate;
		char _pad_end[VM_CACHELINE_SIZE];
		void null() {
			thread_id = 0;
			thread_handle = 0;
			memset(thread_pstat_data, 0, sizeof(thread_pstat_data));
			hash_data.null();
			terminate = 0;
		}
	};
public:
	ProcessRtpPacket(eType type, int indexThread);
	~ProcessRtpPacket();
	inline __attribute__((always_inline)) void push_packet(packet_s_process_0 *packetS) {
		#if EXPERIMENTAL_CHECK_TID_IN_PUSH
		static __thread unsigned _tid = 0;
		if(!_tid) {
			_tid = get_unix_tid();
		}
		if(!push_thread) {
			push_thread = _tid;
		} else if(push_thread != _tid) {
			u_int64_t time = getTimeMS_rdtsc();
			if(time > last_race_log[0] + 1000) {
				syslog(LOG_ERR, "race in %s %s %i (%i != %i)", getNameTypeThread().c_str(), __FILE__, __LINE__, push_thread, _tid);
				last_race_log[0] = time;
			}
			push_thread = _tid;
		}
		#endif
		if(is_terminating() || this->term_processRtp) {
			PACKET_S_PROCESS_DESTROY(&packetS);
			return;
		}
		if(!packetS) {
			syslog(LOG_NOTICE, "NULL packetS in %s %i", __FILE__, __LINE__);
			return;
		}
		extern bool use_push_batch_limit_ms;
		u_int64_t time_us = use_push_batch_limit_ms ? packetS->getTimeUS() : 0;
		if(!qring_push_index) {
			if(!_push_packet__new_batch(time_us, &packetS)) {
				return;
			}
		}
		qring_active_push_item->batch[qring_push_index_count] = packetS;
		++qring_push_index_count;
		if(qring_push_index_count == qring_active_push_item->max_count ||
		   time_us > qring_active_push_item_limit_us) {
			_push_packet__push_batch();
		}
	}
	bool _push_packet__new_batch(u_int64_t time_us, packet_s_process_0 **packetS_ref);
	void _push_packet__push_batch();
	inline void push_batch() {
		#if EXPERIMENTAL_CHECK_TID_IN_PUSH
		static __thread unsigned _tid = 0;
		if(!_tid) {
			_tid = get_unix_tid();
		}
		if(push_thread && push_thread != _tid) {
			u_int64_t time = getTimeMS_rdtsc();
			if(time > last_race_log[1] + 1000) {
				syslog(LOG_ERR, "race in %s %s %i (%i != %i)", getNameTypeThread().c_str(), __FILE__, __LINE__, push_thread, _tid);
				last_race_log[1] = time;
			}
			push_thread = _tid;
		}
		#endif
		if(is_terminating()) {
			return;
		}
		if(qring_push_index && qring_push_index_count) {
			_push_packet__push_batch();
		}
	}
	void preparePstatData(int nextThreadId, int pstatDataIndex);
	double getCpuUsagePerc(int nextThreadId, int pstatDataIndex, bool preparePstatData = true);
	void terminate();
	inline void wakeAll() {
		wake_free.notify_all();
		wake_filled.notify_all();
	}
	inline void wakeIfRtpWaiting() {
		if(if_unlikely(rtp_wait_buffer.has_waiting())) {
			wake_filled.notify();
		}
	}
	static void autoStartProcessRtpPacket();
	void addRtpRhThread();
	void removeRtpRhThread();
	static void addRtpRdThread();
	static void lockAddRtpRdThread() {
		__SYNC_LOCK(_sync_add_rtp_rd_threads);
	}
	static void unlockAddRtpRdThread() {
		__SYNC_UNLOCK(_sync_add_rtp_rd_threads);
	}
	bool existsNextThread(int next_thread_index) {
		return(next_thread_index < MAX_PROCESS_RTP_PACKET_HASH_NEXT_THREADS &&
		       this->hash_next_threads[next_thread_index].thread_id);
	}
	string getNameTypeThread() {
		switch(type) {
		case hash:
			return("hash");
		case distribute:
			return("distribute");
		}
		return("");
	}
	string getShortcatTypeThread() {
		switch(type) {
		case hash:
			return("h");
		case distribute:
			return("d");
		}
		return("");
	}
	inline int getCalls() {
		return(calls);
	}
	inline void incCalls() {
		__SYNC_INC(calls);
	}
	inline void decCalls() {
		if(calls > 0) __SYNC_DEC(calls);
	}
private:
	struct sRtpWaitBuffer {
		inline sRtpWaitBuffer()
			: count(0), ring(NULL), cap(0), head(0), tail(0), max_ms(0), last_pkt_time_us(0) {
		}
		inline ~sRtpWaitBuffer() {
			if(ring) {
				term();
			}
		}
		inline bool has_waiting() const {
			return ATOMIC_LOAD(count) > 0;
		}
		inline bool empty() const {
			return count == 0;
		}
		void init() __attribute__((noinline, cold));
		void term() __attribute__((noinline, cold));
		void process_next(ProcessRtpPacket *owner, bool &did_work, bool &need_flush_downstream) __attribute__((noinline, cold));
		bool wait_or_enqueue(ProcessRtpPacket *owner, batch_packet_s_process *batch, unsigned batch_count, bool &did_work, bool &need_flush_downstream) __attribute__((noinline));
		void sleep_until_ready(ProcessRtpPacket *owner, bool &need_flush_downstream) __attribute__((noinline, cold));
		void flush_on_exit(ProcessRtpPacket *owner, bool &need_flush_downstream) __attribute__((noinline, cold));
	private:
		static const unsigned INIT_CAP = 16;
		static const unsigned MAX_BATCHES = 65536;
		struct sItem {
			batch_packet_s_process *batch_obj;
			unsigned count;
			u_int32_t required_sip_seq;
			u_int64_t enqueue_ms;
			u_int64_t last_pkt_time_us;
		};
		inline bool is_full() const {
			return count >= MAX_BATCHES;
		}
		inline sItem &front() {
			return ring[head];
		}
		inline void pop_head() {
			sItem &f = ring[head];
			f.count = 0;
			f.required_sip_seq = 0;
			unsigned next_count = count - 1;
			if(next_count == 0) {
				head = 0;
				tail = 0;
				last_pkt_time_us = 0;
			} else {
				head = (head + 1) & (cap - 1);
			}
			VM_ATOMIC_STORE_RELEASE(count, next_count);
		}
		void grow() __attribute__((noinline, cold));
		void enqueue(ProcessRtpPacket *owner, batch_packet_s_process *src_batch, unsigned batch_count) __attribute__((noinline, cold));
		bool drain_one(ProcessRtpPacket *owner, bool force_all) __attribute__((noinline, cold));
		sRtpWaitBuffer(const sRtpWaitBuffer &);
		sRtpWaitBuffer &operator=(const sRtpWaitBuffer &);
		char _pad_wait[VM_CACHELINE_SIZE];
		volatile unsigned count;
		sItem *ring;
		unsigned cap;
		unsigned head;
		unsigned tail;
		unsigned max_ms;
		u_int64_t last_pkt_time_us;
	};
	void *outThreadFunction();
	void *nextThreadFunction(int next_thread_index_plus);
	inline void find_hash_range(packet_s_process_0 **batch_packets, unsigned range_begin, unsigned range_end,
				    unsigned *counters, u_int16_t stack_queue_index,
				    bool enable_dtls_with_lock, bool enable_dtls_lockless,
				    sBatchBlockUnlock *batch_unlock);
	void rtp_batch(batch_packet_s_process *batch, unsigned count);
	inline void rtp_packet_distr(packet_s_process_0 *packetS, int _process_rtp_packets_distribute_threads_use);
	inline void find_hash(packet_s_process_0 *packetS, unsigned *counters, bool lock = true);
	inline bool find_hash_add_call(packet_s_process_0 *packetS, CallBranch *c_branch, Call *call,
				       int8_t iscaller, u_int16_t is_rtcp, const s_sdp_flags &sdp_flags,
				       unsigned *counters, unsigned &counter_rtp_only_packets, bool &use_dtls_queue);
	inline void find_hash_finalize(packet_s_process_0 *packetS, unsigned counter_rtp_only_packets);
	void createNextHashThread();
	void termNextHashThread();
	void flushDownstream();
	static void destroy_batch_packets(packet_s_process_0 **packets, unsigned count) __attribute__((noinline, cold));
	inline void account_batch_packets_in(batch_packet_s_process *batch, unsigned count);
	inline void release_qring_batch(batch_packet_s_process *batch, bool check_realloc);
public:
	eType type;
	int indexThread;
	int outThreadId;
private:
	volatile int process_rtp_packets_hash_next_threads;
	volatile int process_rtp_packets_hash_next_threads_mod;
	unsigned int qring_batch_item_length;
	unsigned int qring_length;
	batch_packet_s_process **qring;
	batch_packet_s_process *qring_active_push_item;
	u_int64_t qring_active_push_item_limit_us;
	unsigned qring_push_index;
	unsigned qring_push_index_count;
	char _pad_readit[VM_CACHELINE_SIZE];
	volatile unsigned int readit;
	char _pad_writeit[VM_CACHELINE_SIZE];
	volatile unsigned int writeit;
	cAdaptiveWake wake_free;
	cAdaptiveWake wake_filled;
	pthread_t out_thread_handle;
	pstat_data threadPstatData[2][2];
	volatile bool term_processRtp;
	s_hash_next_thread hash_next_threads[MAX_PROCESS_RTP_PACKET_HASH_NEXT_THREADS];
	cAdaptiveWake wake_next_start;
	cAdaptiveWake wake_next_done;
	char _pad_active_threads[64];
	volatile int active_threads_for_batch;
	char _pad_hash_find_flag[64];
	volatile int8_t *hash_find_flag;
	inline void wait_next_threads_done() {
		if(VM_ATOMIC_LOAD_ACQUIRE(this->active_threads_for_batch) <= 0) {
			return;
		}
		for(int sp = 0; sp < 16 && VM_ATOMIC_LOAD_ACQUIRE(this->active_threads_for_batch) > 0; sp++) {
			__ASM_PAUSE;
		}
		while(VM_ATOMIC_LOAD_ACQUIRE(this->active_threads_for_batch) > 0) {
			uint32_t wake_tok = this->wake_next_done.prepare_sleep();
			if(VM_ATOMIC_LOAD_ACQUIRE(this->active_threads_for_batch) > 0) {
				this->wake_next_done.sleep_if_marked(wake_tok, 1000U);
			} else {
				this->wake_next_done.cancel_sleep();
			}
		}
	}
	u_int32_t last_rtp_threads_push;
	volatile int _sync_count;
	#if EXPERIMENTAL_CHECK_TID_IN_PUSH
	unsigned push_thread;
	u_int64_t last_race_log[2];
	#endif
	volatile u_int32_t calls;
	static volatile int _sync_add_rtp_rd_threads;
	cThreadMonitor::sThread *thread_data;
	u_int32_t last_rtp_rh_thread_operation_at;
	static u_int32_t last_rtp_rd_thread_operation_at;
	sRtpWaitBuffer rtp_wait_buffer;
friend struct sRtpWaitBuffer;
friend inline void *_ProcessRtpPacket_outThreadFunction(void *arg);
friend inline void *_ProcessRtpPacket_nextThreadFunction(void *arg);
};


#endif
