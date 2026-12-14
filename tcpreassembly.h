#ifndef TCP_REASSEMBLY_H
#define TCP_REASSEMBLY_H

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <algorithm>
#include <map>

#if __cplusplus >= 201103L
	#define TCPREASSEMBLY_FAST_LINKS 1
	#include <unordered_map>
#else
	#define TCPREASSEMBLY_FAST_LINKS 0
#endif

#include "sniff.h"
#include "pcap_queue_block.h"
#include "pstat.h"
#include "heap_safe.h"
#include "tools_global.h"


extern int isSslIpPort(vmIP sip, vmPort sport, vmIP dip, vmPort dport);
extern int isSslIpPort_server_side(vmIP sip, vmPort sport, vmIP dip, vmPort dport);

extern int opt_tcpreassembly_thread;


static inline int32_t tcp_seq_diff(u_int32_t a, u_int32_t b) {
	return((int32_t)(a - b));
}
static inline bool tcp_seq_lt(u_int32_t a, u_int32_t b) {
	return((int32_t)(a - b) < 0);
}
static inline bool tcp_seq_le(u_int32_t a, u_int32_t b) {
	return((int32_t)(a - b) <= 0);
}
static inline bool tcp_seq_gt(u_int32_t a, u_int32_t b) {
	return((int32_t)(a - b) > 0);
}
static inline bool tcp_seq_ge(u_int32_t a, u_int32_t b) {
	return((int32_t)(a - b) >= 0);
}

#define TCP_SEQ_CMP(seq1, seq2) (tcp_seq_lt((seq1), (seq2)) ? -1 : (tcp_seq_gt((seq1), (seq2)) ? 1 : 0))
#define TCP_SEQ_SUB(seq1, seq2) ((u_int32_t)((seq1) - (seq2)))


#define REMAIN_DATA_LIMIT_ITEMS 300
#define REMAIN_DATA_LIMIT_BYTES (2 * 1024 * 1024)
#define REMAIN_DATA_FAIL_LIMIT 50

#define WEBSOCKET_INFLATE_LINK_TIMEOUT (5 * 60)
#define WEBSOCKET_INFLATE_RETRANSMISSION_MAX_DISTANCE (1024 * 1024)


class TcpReassemblyDataItem {
public: 
	enum eDirection {
		DIRECTION_NA = 0,
		DIRECTION_TO_DEST,
		DIRECTION_TO_SOURCE
	};
	TcpReassemblyDataItem() {
		this->data = NULL;
		this->datalen = 0;
		this->time.tv_sec = 0;
		this->time.tv_usec = 0;
		this->ack = 0;
		this->seq = 0;
		this->direction = DIRECTION_NA;
	}
	TcpReassemblyDataItem(u_char *data, u_int32_t datalen, timeval time, 
			      u_int32_t ack = 0, u_int32_t seq = 0, eDirection direction = DIRECTION_NA) {
		if(data && datalen) {
			this->data = new FILE_LINE(37001) u_char[datalen + 1];
			memcpy_heapsafe(this->data, data, datalen, 
					__FILE__, __LINE__);
			this->data[datalen] = 0;
			this->datalen = datalen;
		} else {
			this->data = NULL;
			this->datalen = 0;
		}
		this->time = time;
		this->ack = ack;
		this->seq = seq;
		this->direction = direction;
	}
	TcpReassemblyDataItem(const TcpReassemblyDataItem &dataItem) {
		if(dataItem.data && dataItem.datalen) {
			this->data = new FILE_LINE(37002) u_char[dataItem.datalen + 1];
			memcpy_heapsafe(this->data, dataItem.data, dataItem.datalen, 
					__FILE__, __LINE__);
			this->data[dataItem.datalen] = 0;
			this->datalen = dataItem.datalen;
		} else {
			this->data = NULL;
			this->datalen = 0;
		}
		this->time = dataItem.time;
		this->ack = dataItem.ack;
		this->seq = dataItem.seq;
		this->direction = dataItem.direction;
	}
	~TcpReassemblyDataItem() {
		if(this->data) {
			delete [] this->data;
		}
	}
	TcpReassemblyDataItem& operator = (const TcpReassemblyDataItem &dataItem) {
		if(this == &dataItem) {
			return(*this);
		}
		if(this->data) {
			delete [] this->data;
		}
		if(dataItem.data && dataItem.datalen) {
			this->data = new FILE_LINE(37003) u_char[dataItem.datalen + 1];
			memcpy_heapsafe(this->data, dataItem.data, dataItem.datalen, 
					__FILE__, __LINE__);
			this->data[dataItem.datalen] = 0;
			this->datalen = dataItem.datalen;
		} else {
			this->data = NULL;
			this->datalen = 0;
		}
		this->time = dataItem.time;
		this->ack = dataItem.ack;
		this->seq = dataItem.seq;
		this->direction = dataItem.direction;
		return(*this);
	}
	void setData(u_char *data, u_int32_t datalen, bool newAlloc = true) {
		if(this->data) {
			delete [] this->data;
		}
		if(data && datalen) {
			if(newAlloc) {
				this->data = new FILE_LINE(37004) u_char[datalen + 1];
				memcpy_heapsafe(this->data, data, datalen, 
						__FILE__, __LINE__);
				this->data[datalen] = 0;
			} else {
				this->data = data;
			}
			this->datalen = datalen;
		} else {
			this->data = NULL;
			this->datalen = 0;
		}
	}
	void setTime(timeval time) {
		this->time = time;
	}
	void setAck(u_int32_t ack) {
		this->ack = ack;
	}
	void setSeq(u_int32_t seq) {
		this->seq = seq;
	}
	void setDirection(eDirection direction) {
		this->direction = direction;
	}
	void setDataTime(u_char *data, u_int32_t datalen, timeval time, bool newAlloc = true) {
		this->setData(data, datalen, newAlloc);
		this->setTime(time);
	}
	void clearData() {
		if(this->data) {
			delete [] this->data;
		}
		this->data = NULL;
		this->datalen = 0;
		this->ack = 0;
		this->seq = 0;
	}
	u_char *getData() {
		return(this->data);
	}
	string getDataString() {
		return(this->data ? (char*)this->data : "");
	}
	u_int32_t getDatalen() {
		return(this->datalen);
	}
	void setDatalen(u_int32_t datalen) {
		this->datalen = datalen;
	}
	timeval getTime() {
		return(this->time);
	}
	u_int64_t getTimeMS() {
		return(::getTimeMS(&this->time));
	}
	u_int32_t getAck() {
		return(this->ack);
	}
	u_int32_t getSeq() {
		return(this->seq);
	}
	eDirection getDirection() {
		return(this->direction);
	}
	bool isFill() {
		return(this->data != NULL);
	}
private:
	u_char *data;
	u_int32_t datalen;
	timeval time;
	u_int32_t ack;
	u_int32_t seq;
	eDirection direction;
};

class TcpReassemblyData {
public:
	TcpReassemblyData() {
		this->forceAppendExpectContinue = false;
	}
	void addData(u_char *data, u_int32_t datalen, timeval time, u_int32_t ack = 0, u_int32_t seq = 0, 
		     TcpReassemblyDataItem::eDirection direction = TcpReassemblyDataItem::DIRECTION_NA) {
		this->data.push_back(TcpReassemblyDataItem(data, datalen, time, ack, seq, direction));
	}
	void addRequest(u_char *data, u_int32_t datalen, timeval time, u_int32_t ack = 0, u_int32_t seq = 0) {
		request.push_back(TcpReassemblyDataItem(data, datalen, time, ack, seq));
	}
	void addResponse(u_char *data, u_int32_t datalen, timeval time, u_int32_t ack = 0, u_int32_t seq = 0) {
		response.push_back(TcpReassemblyDataItem(data, datalen, time, ack, seq));
	}
	void addExpectContinue(u_char *data, u_int32_t datalen, timeval time, u_int32_t ack = 0, u_int32_t seq = 0) {
		expectContinue.push_back(TcpReassemblyDataItem(data, datalen, time, ack, seq));
	}
	void addExpectContinueResponse(u_char *data, u_int32_t datalen, timeval time, u_int32_t ack = 0, u_int32_t seq = 0) {
		expectContinueResponse.push_back(TcpReassemblyDataItem(data, datalen, time, ack, seq));
	}
	bool isFill();
public:
	vector<TcpReassemblyDataItem> data;
	vector<TcpReassemblyDataItem> request;
	vector<TcpReassemblyDataItem> response;
	vector<TcpReassemblyDataItem> expectContinue;
	vector<TcpReassemblyDataItem> expectContinueResponse;
	bool forceAppendExpectContinue;
};

class TcpReassemblyProcessData {
public:
	struct sWebSocketInflateStream {
		class cWebSocketInflate *inflate;
		u_int32_t next_seq;
	};
public:
	TcpReassemblyProcessData() {
		this->_sync_websocket_inflate = 0;
		this->_websocket_inflate_count = 0;
	}
	virtual ~TcpReassemblyProcessData();
	virtual void processData(vmIP ip_src, vmIP ip_dst,
				 vmPort port_src, vmPort port_dst,
				 TcpReassemblyData *data,
				 u_char *ethHeader, u_int32_t ethHeaderLength,
				 u_int16_t handle_index, int dlt, int sensor_id, vmIP sensor_ip, sPacketInfoData pid,
				 void *uData, void *uData2, void *uData2_last,
				 class TcpReassemblyLink *reassemblyLink,
				 std::ostream *debugStream) = 0;
	virtual void writeToDb(bool /*all*/ = false) {}
	virtual void printContentSummary() {}
	u_char *decompressWebSocket(vmIP ip_src, vmIP ip_dst, vmPort port_src, vmPort port_dst,
				    u_char *data, u_int32_t datalen, u_int32_t *rslt_datalen,
				    bool skipRetransmission = false, u_int32_t seq = 0);
	bool existsWebSocketInflateContext(vmIP ip_src, vmIP ip_dst, vmPort port_src, vmPort port_dst);
	virtual void destroyWebSocketInflate(vmIP ip_src, vmIP ip_dst, vmPort port_src, vmPort port_dst);
	virtual void flushBatch() {}
private:
	void lock_websocket_inflate() {
		extern int opt_sip_tcp_reassembly_ext_usleep;
		__SYNC_LOCK_USLEEP(this->_sync_websocket_inflate, opt_sip_tcp_reassembly_ext_usleep);
	}
	void unlock_websocket_inflate() {
		__SYNC_UNLOCK(this->_sync_websocket_inflate);
	}
private:
	map<vmIPportLink, sWebSocketInflateStream> webSocketInflateStreams;
	volatile int _sync_websocket_inflate;
	volatile int _websocket_inflate_count;
};

struct TcpReassemblyLink_id {
	TcpReassemblyLink_id(vmIP ip_src = 0, vmIP ip_dst = 0,
			     vmPort port_src = 0, vmPort port_dst = 0) {
		this->ip_src = ip_src;
		this->ip_dst = ip_dst;
		this->port_src = port_src;
		this->port_dst = port_dst;
	}
	void reverse() {
		vmIP tmp_ip = this->ip_src;
		this->ip_src = this->ip_dst;
		this->ip_dst = tmp_ip;
		vmPort tmp_port = this->port_src;
		this->port_src = this->port_dst;
		this->port_dst = tmp_port;
	}
	vmIP ip_src;
	vmIP ip_dst;
	vmPort port_src;
	vmPort port_dst;
	bool operator < (const TcpReassemblyLink_id& other) const {
		int c = this->ip_src.compare(other.ip_src);
		if(c) return(c < 0);
		c = this->ip_dst.compare(other.ip_dst);
		if(c) return(c < 0);
		if(this->port_src != other.port_src) return(this->port_src < other.port_src);
		return(this->port_dst < other.port_dst);
	}
	bool operator == (const TcpReassemblyLink_id& other) const {
		return(this->port_src == other.port_src &&
		       this->port_dst == other.port_dst &&
		       this->ip_src == other.ip_src &&
		       this->ip_dst == other.ip_dst);
	}
	inline size_t hash() const {
		u_int64_t h = (u_int64_t)this->ip_src.hash();
		h = ((h << 13) | (h >> 51)) ^ (u_int64_t)this->ip_dst.hash();
		h = ((h << 7) | (h >> 57)) ^ (((u_int64_t)(u_int16_t)this->port_src.port << 16) | (u_int64_t)(u_int16_t)this->port_dst.port);
		h ^= h >> 33;
		h *= 0xff51afd7ed558ccdULL;
		h ^= h >> 33;
		return((size_t)h);
	}
	struct TcpReassemblyLink_id_hasher {
		inline size_t operator () (const TcpReassemblyLink_id &id) const {
			return(id.hash());
		}
	};
};

class TcpReassemblyStream_packet {
public:
	enum eState {
		NA = 0,
		CHECK,
		FAIL
	};
	struct sFlags {
		union {
			int8_t flags;
			struct {
				int8_t is_sip : 1;
			} flags_bit;
		};
	};
	TcpReassemblyStream_packet() {
		time.tv_sec = 0;
		time.tv_usec = 0;
		memset(&header_tcp, 0, sizeof(header_tcp));
		next_seq = 0;
		data = NULL;
		datalen = 0;
		datacaplen = 0;
		block_store = NULL;
		block_store_index = 0;
		state = NA;
		flags.flags = 0;
		//locked_packet = false;
	}
	TcpReassemblyStream_packet(const TcpReassemblyStream_packet &packet) {
		this->copyFrom(packet);
		if(packet.data && packet.datacaplen) {
			this->data = new FILE_LINE(37005) u_char[packet.datacaplen];
			memcpy_heapsafe(this->data, packet.data, packet.datacaplen, 
					__FILE__, __LINE__);
		} else {
			this->data = NULL;
		}
	}
	~TcpReassemblyStream_packet() {
		if(this->data) {
			delete [] this->data;
		}
	}
	TcpReassemblyStream_packet& operator = (const TcpReassemblyStream_packet &packet) {
		if(this == &packet) {
			return(*this);
		}
		if(this->data) {
			delete [] this->data;
			this->data = NULL;
		}
		this->copyFrom(packet);
		if(packet.data && packet.datacaplen) {
			this->data = new FILE_LINE(37006) u_char[packet.datacaplen];
			memcpy_heapsafe(this->data, packet.data, packet.datacaplen, 
					__FILE__, __LINE__);
		} else {
			this->data = NULL;
		}
		return(*this);
	}
	void setData(timeval time, tcphdr2 header_tcp,
		     u_char *data, u_int32_t datalen, u_int32_t datacaplen,
		     pcap_block_store *block_store, int block_store_index,
		     bool isSip) {
		if(this->data) {
			delete [] this->data;
			this->data = NULL;
		}
		this->time = time;
		this->header_tcp = header_tcp;
		this->next_seq = header_tcp.seq + datalen;
		if(data && datacaplen) {
			this->data = new FILE_LINE(37007) u_char[datacaplen];
			memcpy_heapsafe(this->data, this->data,
					data, block_store ? NULL : data,
					datacaplen, 
					__FILE__, __LINE__);
		} else {
			this->data = NULL;
		}
		this->datalen = datalen;
		this->datacaplen = datacaplen;
		this->block_store = block_store;
		this->block_store_index = block_store_index;
		this->flags.flags_bit.is_sip = isSip;
	}
private:
	void copyFrom(const TcpReassemblyStream_packet &packet) {
		this->time = packet.time;
		this->header_tcp = packet.header_tcp;
		this->next_seq = packet.next_seq;
		this->data = packet.data;
		this->datalen = packet.datalen;
		this->datacaplen = packet.datacaplen;
		this->block_store = packet.block_store;
		this->block_store_index = packet.block_store_index;
		this->state = packet.state;
		this->flags.flags = packet.flags.flags;
	}
	void cleanState() {
		this->state = NA;
	}
private:
	timeval time;
	tcphdr2 header_tcp;
	u_int32_t next_seq;
	u_char *data;
	u_int32_t datalen;
	u_int32_t datacaplen;
	pcap_block_store *block_store;
	int block_store_index;
	eState state;
	sFlags flags;
	//bool locked_packet;
friend class TcpReassemblyStream_packet_var;
friend class TcpReassemblyStream;
friend class TcpReassemblyLink;
friend class TcpReassembly;
};

class TcpReassemblyStream_packet_var {
public:
	TcpReassemblyStream_packet_var() {
		offset = 0;
		last_packet_at_from_header = 0;
	}
	void push(const TcpReassemblyStream_packet &packet);
	u_int32_t getNextSeqCheck() {
		map<uint32_t, TcpReassemblyStream_packet>::iterator iter;
		for(iter = this->queuePackets.begin(); iter != this->queuePackets.end(); iter++) {
			if(iter->second.datalen &&
			   (iter->second.state == TcpReassemblyStream_packet::NA ||
			    iter->second.state == TcpReassemblyStream_packet::CHECK)) {
				return(iter->second.next_seq);
			}
		}
		return(0);
	}
	u_int32_t isFail() {
		map<uint32_t, TcpReassemblyStream_packet>::iterator iter;
		for(iter = this->queuePackets.begin(); iter != this->queuePackets.end(); iter++) {
			if(iter->second.state != TcpReassemblyStream_packet::FAIL) {
				return(false);
			}
		}
		return(true);
	}
	TcpReassemblyStream_packet *getPacket(u_int32_t next_seq) {
		map<uint32_t, TcpReassemblyStream_packet>::iterator iter = queuePackets.find(next_seq);
		if(iter != queuePackets.end()) {
			return(&iter->second);
		}
		return(NULL);
	}
	TcpReassemblyStream_packet *getFirstPacket() {
		if(queuePackets.size()) {
			return(&(queuePackets.begin()->second));
		}
		return(NULL);
	}
private:
	void cleanState() {
		map<uint32_t, TcpReassemblyStream_packet>::iterator iter;
		for(iter = this->queuePackets.begin(); iter != this->queuePackets.end(); iter++) {
			iter->second.cleanState();
		}
	}
	u_int32_t getMaxNextSeq() {
		u_int32_t max_next_seq = 0;
		bool max_next_seq_set = false;
		map<uint32_t, TcpReassemblyStream_packet>::iterator iter;
		for(iter = this->queuePackets.begin(); iter != this->queuePackets.end(); iter++) {
			if(!max_next_seq_set ||
			   TCP_SEQ_CMP(iter->second.next_seq, max_next_seq) > 0) {
				max_next_seq = iter->second.next_seq;
				max_next_seq_set = true;
			}
		}
		return(max_next_seq);
	}
private:
	map<uint32_t, TcpReassemblyStream_packet> queuePackets;
	u_int32_t offset;
	u_int64_t last_packet_at_from_header;
friend class TcpReassemblyStream;
friend class TcpReassemblyLink;
friend class TcpReassembly;
};

class TcpReassemblyStream {
public:
	enum eDirection {
		DIRECTION_NA = 0,
		DIRECTION_TO_DEST,
		DIRECTION_TO_SOURCE
	};
	enum eType {
		TYPE_DATA,
		TYPE_SYN_SENT,
		TYPE_SYN_RECV,
		TYPE_FIN,
		TYPE_RST
	};
	enum eHttpType {
		HTTP_TYPE_NA = 0,
		HTTP_TYPE_POST,
		HTTP_TYPE_GET,
		HTTP_TYPE_HEAD,
		HTTP_TYPE_HTTP
	};
	struct s_index_item {
		inline s_index_item(u_int32_t seq, u_int32_t next_seq, u_int32_t len) {
			this->seq = seq;
			this->next_seq = next_seq;
			this->len = len;
		}
		u_int32_t seq;
		u_int32_t next_seq;
		u_int32_t len;
	};
	TcpReassemblyStream(class TcpReassemblyLink *link) {
		direction = DIRECTION_TO_DEST;
		type = TYPE_DATA;
		ack = 0;
		first_seq = 0;
		last_seq = 0;
		min_seq = 0;
		max_next_seq = 0;
		is_ok = false;
		completed_finally = false;
		exists_data = false;
		http_type = HTTP_TYPE_NA;
		http_header_length = 0;
		http_content_length = 0;
		http_ok = false;
		http_ok_data_complete = false;
		http_expect_continue = false;
		http_ok_expect_continue_post = false;
		http_ok_expect_continue_data = false;
		detect_ok_max_next_seq = 0;
		_ignore_expect_continue = false;
		_only_check_psh = false;
		_force_wait_for_next_psh = false;
		last_packet_at_from_header = 0;
		this->link = link;
		counterTryOk = 0;
	}
	void push(const TcpReassemblyStream_packet &packet);
	int ok(bool crazySequence = false, bool enableSimpleCmpMaxNextSeq = false, u_int32_t maxNextSeq = 0,
	       int enableValidateDataViaCheckData = -1, int needValidateDataViaCheckData = -1, int unlimitedReassemblyAttempts = -1,
	       TcpReassemblyStream *prevHttpStream = NULL, bool enableDebug = false,
	       u_int32_t forceFirstSeq = 0, int ignorePsh = -1);
	bool ok2_ec(u_int32_t nextAck, bool enableDebug = false);
	u_char *complete(u_int32_t *datalen, deque<s_index_item> *data_index, timeval *time, u_int32_t *seq, bool check = false,
			 size_t startIndex = 0, size_t *endIndex = NULL, bool breakIfPsh = false);
	bool saveCompleteData(bool check = false, TcpReassemblyStream *prevHttpStream = NULL);
	bool isSetCompleteData();
	void clearCompleteData();
	void cleanupCompleteData();
	void confirmCompleteData(u_int32_t datalen_confirmed, u_int32_t *last_seq = NULL);
	void printContent(int level  = 0);
	bool checkOkPost(TcpReassemblyStream *nextStream = NULL);
	TcpReassemblyStream_packet *getPacket(u_int32_t seq, u_int32_t next_seq) {
		map<uint32_t, TcpReassemblyStream_packet_var>::iterator iter = queuePacketVars.find(seq);
		if(iter != queuePacketVars.end()) {
			return(iter->second.getPacket(next_seq));
		}
		return(NULL);
	}
	TcpReassemblyStream_packet *getPacket(u_int32_t seq) {
		map<uint32_t, TcpReassemblyStream_packet_var>::iterator iter = queuePacketVars.find(seq);
		if(iter != queuePacketVars.end()) {
			return(iter->second.getFirstPacket());
		}
		return(NULL);
	}
	TcpReassemblyStream_packet_var *getPacketVars(u_int32_t seq) {
		map<uint32_t, TcpReassemblyStream_packet_var>::iterator iter = queuePacketVars.find(seq);
		if(iter != queuePacketVars.end()) {
			return(&iter->second);
		}
		return(NULL);
	}
	u_int32_t getPacketOffset(u_int32_t seq) {
		map<uint32_t, TcpReassemblyStream_packet_var>::iterator iter = queuePacketVars.find(seq);
		if(iter != queuePacketVars.end()) {
			return(iter->second.offset);
		}
		return(0);
	}
	void clearPacketOffset(u_int32_t seq) {
		map<uint32_t, TcpReassemblyStream_packet_var>::iterator iter = queuePacketVars.find(seq);
		if(iter != queuePacketVars.end()) {
			iter->second.offset = 0;
		}
	}
	inline eDirection getDirection() {
		return(direction);
	}
	inline TcpReassemblyLink *getLink() {
		return(link);
	}
private:
	bool checkCompleteContent();
	bool checkContentIsHttpRequest();
	void cleanPacketsState() {
		map<uint32_t, TcpReassemblyStream_packet_var>::iterator iter;
		for(iter = this->queuePacketVars.begin(); iter != this->queuePacketVars.end(); iter++) {
			iter->second.cleanState();
		}
		this->ok_packets.clear();
	}
	u_int32_t getLastSeqFromNextStream();
private:
	eDirection direction;
	eType type;
	u_int32_t ack;
	u_int32_t first_seq;
	u_int32_t last_seq;
	u_int32_t min_seq;
	u_int32_t max_next_seq;
	map<uint32_t, TcpReassemblyStream_packet_var> queuePacketVars;
	deque<d_u_int32_t> ok_packets;
	bool is_ok;
	bool completed_finally;
	bool exists_data;
	TcpReassemblyDataItem complete_data;
	deque<s_index_item> complete_data_index;
	eHttpType http_type;
	u_int32_t http_header_length;
	u_int32_t http_content_length;
	bool http_ok;
	bool http_ok_data_complete;
	bool http_expect_continue;
	bool http_ok_expect_continue_post;
	bool http_ok_expect_continue_data;
	u_int32_t detect_ok_max_next_seq;
	bool _ignore_expect_continue;
	bool _only_check_psh;
	bool _force_wait_for_next_psh;
	u_int64_t last_packet_at_from_header;
	TcpReassemblyLink *link;
	int counterTryOk;
friend class TcpReassemblyLink;
friend class TcpReassembly;
};

class TcpReassemblyLink {
public:
	enum eState {
		STATE_NA = 0,
		STATE_SYN_SENT,
		STATE_SYN_RECV,
		STATE_SYN_OK,
		STATE_SYN_FORCE_OK,
		STATE_RESET,
		STATE_CLOSE,
		STATE_CLOSED,
		STATE_CRAZY
	};
	class streamIterator {
		public:
			streamIterator(TcpReassemblyLink *link) {
				this->link = link;
				this->init();
			}
			bool init();
			bool next();
			bool nextAckInDirection();
			bool nextAckInReverseDirection();
			bool nextSeqInDirection();
			bool nextAckByMaxSeqInReverseDirection();
			void print();
			u_int32_t getMaxNextSeq();
		private:
			bool findSynSent();
			bool findFirstDataToDest();
		public:
			TcpReassemblyStream *stream;
			eState state;
		private:
			TcpReassemblyLink *link;
	};
	struct sRemainDataItem {
		u_int32_t ack;
		u_int32_t seq;
		u_char *data;
		u_int32_t datalen;
		u_int32_t time_s;
	};
	TcpReassemblyLink(class TcpReassembly *reassembly,
			  vmIP ip_src, vmIP ip_dst, 
			  vmPort port_src, vmPort port_dst,
			  u_char *packet, u_int32_t caplen, iphdr2 *header_ip,
			  u_int16_t handle_index, int dlt, int sensor_id, vmIP sensor_ip, sPacketInfoData pid,
			  void *uData, void *uData2) {
		this->reassembly = reassembly;
		this->ip_src = ip_src;
		this->ip_dst = ip_dst;
		this->port_src = port_src; 
		this->port_dst = port_dst;
		this->state = STATE_NA;
		this->forceOk = false;
		this->first_seq_to_dest = 0;
		this->first_seq_to_source = 0;
		this->rst = false;
		this->fin_to_dest = false;
		this->fin_to_source = false;
		this->_sync_queue = 0;
		this->_erase = 0;
		this->_cleanup_ref = 0;
		this->last_ok_seq_direction[0] = 0;
		this->last_ok_seq_direction[1] = 0;
		//this->created_at = getTimeMS();
		//this->last_packet_at = 0;
		this->created_at_from_header = 0;
		this->last_packet_at_from_header = 0;
		this->last_packet_process_cleanup_at = 0;
		this->last_ack = 0;
		this->exists_data = false;
		this->link_is_ok = 0;
		this->completed_offset = 0;
		this->direction_confirm = 0;
		this->ethHeader = NULL;
		this->ethHeaderLength = 0;
		if(packet && header_ip) {
			this->createEthHeader(packet, caplen, dlt);
		}
		this->handle_index = handle_index;
		this->dlt = dlt;
		this->sensor_id = sensor_id;
		this->sensor_ip = sensor_ip;
		this->pid = pid;
		this->uData = uData;
		this->uData2 = uData2;
		this->uData2_last = uData2;
		this->check_duplicity_seq[0] = NULL;
		this->check_duplicity_seq[1] = NULL;
		this->check_duplicity_seq_count[0] = 0;
		this->check_duplicity_seq_count[1] = 0;
		this->check_duplicity_seq_length = 10;
		this->counter = 0;
		this->exists_sip = false;
		this->remainDataSize[0] = 0;
		this->remainDataSize[1] = 0;
		this->remainDataFailCounter[0] = 0;
		this->remainDataFailCounter[1] = 0;
		this->skip_websocket_inflate_link_timeout_due_to_fin_rst = false;
		this->has_unencrypted_sip_state = false;
	}
	~TcpReassemblyLink();
	bool push(TcpReassemblyStream::eDirection direction,
		  timeval time, tcphdr2 header_tcp, 
		  u_char *data, u_int32_t datalen, u_int32_t datacaplen,
		  pcap_block_store *block_store, int block_store_index,
		  bool isSip) {
		if(datalen) {
			this->exists_data = true;
		}
		++this->counter;
		if(isSip) {
			this->exists_sip = true;
		}
		if(this->state == STATE_CRAZY) {
			return(this->push_crazy(
				direction, time, header_tcp, 
				data, datalen, datacaplen,
				block_store, block_store_index,
				isSip));
		} else {
			return(this->push_normal(
				direction, time, header_tcp, 
				data, datalen, datacaplen,
				block_store, block_store_index,
				isSip));
		}
	}
	bool push_normal(
		  TcpReassemblyStream::eDirection direction,
		  timeval time, tcphdr2 header_tcp, 
		  u_char *data, u_int32_t datalen, u_int32_t datacaplen,
		  pcap_block_store *block_store, int block_store_index,
		  bool isSip);
	bool push_crazy(
		  TcpReassemblyStream::eDirection direction,
		  timeval time, tcphdr2 header_tcp, 
		  u_char *data, u_int32_t datalen, u_int32_t datacaplen,
		  pcap_block_store *block_store, int block_store_index,
		  bool isSip);
	int okQueue(int final = 0, u_int32_t seq = 0, u_int32_t next_seq = 0, u_int32_t ack = 0, bool psh = false, bool enableDebug = false);
	int okQueue_normal(int final = 0, bool enableDebug = false);
	int okQueue_simple_by_ack(u_int32_t seq, u_int32_t ack, u_int32_t next_seq, bool psh, bool enableDebug = false);
	int okQueue_crazy(int final = 0, bool enableDebug = false);
	void complete(bool final = false, bool eraseCompletedStreams = false);
	void complete_normal(bool final = false);
	void complete_simple_by_ack();
	void complete_crazy(bool final = false, bool eraseCompletedStreams = false);
	streamIterator createIterator();
	TcpReassemblyStream *findStreamBySeq(u_int32_t seq) {
		for(size_t i = 0; i < this->queueStreams.size(); i++) {
			map<uint32_t, TcpReassemblyStream_packet_var>::iterator iter;
			iter = this->queueStreams[i]->queuePacketVars.find(seq);
			if(iter != this->queueStreams[i]->queuePacketVars.end()) {
				return(this->queueStreams[i]);
			}
		}
		return(NULL);
	}
	TcpReassemblyStream *findStreamByMinSeq(u_int32_t seq, bool dataOnly = false, 
						u_int32_t not_ack = 0, TcpReassemblyStream::eDirection direction = TcpReassemblyStream::DIRECTION_NA) {
		map<uint32_t, TcpReassemblyStream*>::iterator iter;
		for(iter = this->queue_by_ack.begin(); iter != this->queue_by_ack.end(); iter++) {
			if(iter->second &&
			   iter->second->min_seq == seq &&
			   (!not_ack || iter->second->ack != not_ack) &&
			   (direction == TcpReassemblyStream::DIRECTION_NA || iter->second->direction == direction)) {
				return(iter->second);
			}
		}
		if(!dataOnly && this->queue_nul_by_ack.size()) {
			iter = this->queue_nul_by_ack.end();
			do {
				--iter;
				if(iter->second->min_seq == seq &&
				   (!not_ack || iter->second->ack != not_ack) &&
				   (direction == TcpReassemblyStream::DIRECTION_NA || iter->second->direction == direction)) {
					return(iter->second);
				}
			} while(iter != this->queue_nul_by_ack.begin());
		}
		return(NULL);
	}
	TcpReassemblyStream *findStreamByMaxNextSeq(u_int32_t seq) {
		deque<TcpReassemblyStream*>::reverse_iterator iter;
		for(iter = this->queueStreams.rbegin(); iter != this->queueStreams.rend(); iter++) {
			if((*iter)->max_next_seq == seq) {
				return(*iter);
			}
		}
		return(NULL);
	}
	TcpReassemblyStream *findStreamByMaxNextSeq(u_int32_t seq_from, u_int32_t seq_to) {
		deque<TcpReassemblyStream*>::reverse_iterator iter;
		for(iter = this->queueStreams.rbegin(); iter != this->queueStreams.rend(); iter++) {
			if((*iter)->max_next_seq >= seq_from && (*iter)->max_next_seq <= seq_to) {
				return(*iter);
			}
		}
		return(NULL);
	}
	TcpReassemblyStream *findStreamByNextSeq(u_int32_t seq_from, u_int32_t seq_to, TcpReassemblyStream_packet **packet) {
		*packet = NULL;
		deque<TcpReassemblyStream*>::reverse_iterator iter;
		for(iter = this->queueStreams.rbegin(); iter != this->queueStreams.rend() && !*packet; iter++) {
			if(seq_to ?
			    (*iter)->min_seq <= seq_from && (*iter)->max_next_seq >= seq_to :
			    (*iter)->min_seq <= seq_from && (*iter)->max_next_seq >= seq_from) {
				TcpReassemblyStream *stream = *iter;
				map<uint32_t, TcpReassemblyStream_packet_var>::iterator iter2;
				for(iter2 = stream->queuePacketVars.begin(); iter2 != stream->queuePacketVars.end() && !*packet; iter2++) {
					map<uint32_t, TcpReassemblyStream_packet>::iterator iter3;
					for(iter3 = iter2->second.queuePackets.begin(); iter3 != iter2->second.queuePackets.end() && !*packet; iter3++) {
						if(seq_to ?
						    iter3->first >= seq_from && iter3->first <= seq_to :
						    iter3->first == seq_from) {
							*packet = &iter3->second;
						}
					}
				}
				if(*packet) {
					return(stream);
				}
			}
		}
		return(NULL);
	}
	TcpReassemblyStream *findFlagStreamByAck(u_int32_t ack) {
		map<uint32_t, TcpReassemblyStream*>::iterator iter;
		iter = this->queue_flags_by_ack.find(ack);
		if(iter != this->queue_flags_by_ack.end()) {
			return(iter->second);
		}
		return(NULL);
	}
	TcpReassemblyStream *findFinalFlagStreamByAck(u_int32_t ack, TcpReassemblyStream::eDirection direction) {
		map<uint32_t, TcpReassemblyStream*>::iterator iter;
		iter = this->queue_flags_by_ack.find(ack);
		if(iter != this->queue_flags_by_ack.end() &&
		   iter->second->direction == direction) {
			return(iter->second);
		}
		return(NULL);
	}
	TcpReassemblyStream *findFinalFlagStreamBySeq(u_int32_t seq, TcpReassemblyStream::eDirection direction) {
		map<uint32_t, TcpReassemblyStream*>::iterator iter;
		for(iter = this->queue_flags_by_ack.begin(); iter != this->queue_flags_by_ack.end(); iter++) {
			if(iter->second->direction == direction &&
			   iter->second->min_seq >= seq) {
				return(iter->second);
			}
		}
		return(NULL);
	}
	bool existsFinallyUncompletedDataStream() {
		map<uint32_t, TcpReassemblyStream*>::iterator iter;
		for(iter = this->queue_by_ack.begin(); iter != this->queue_by_ack.end(); iter++) {
			if(iter->second->exists_data &&
			   !iter->second->completed_finally) {
				return(true);
			}
		}
		return(false);
	}
	void cleanup(u_int64_t act_time);
	void printContent(int level  = 0);
	void addRemainData(TcpReassemblyDataItem::eDirection direction, u_int32_t ack, u_int32_t seq, u_char *data, u_int32_t datalen, u_int32_t time_s);
	void clearRemainData(TcpReassemblyDataItem::eDirection direction);
	void cleanupRemainData(TcpReassemblyDataItem::eDirection direction, u_int32_t time_s);
	u_char *completeRemainData(TcpReassemblyDataItem::eDirection direction, u_int32_t *rslt_datalen, u_int32_t ack, u_int32_t seq, u_char *data, u_int32_t datalen, u_int32_t skip_first_items,
				   u_int32_t *last_ack = NULL, u_int32_t *last_seq = NULL, u_int32_t *last_datalen = NULL);
	bool getFirstBytesOfCompleteRemainData(TcpReassemblyDataItem::eDirection direction, u_int32_t skip_first_items,
					       u_int32_t ack, u_int32_t seq, u_char *data, u_int32_t datalen,
					       u_char *first_bytes_data, u_int32_t *all_datalen);
	u_int32_t getRemainDataLength(TcpReassemblyDataItem::eDirection direction, u_int32_t skip_first_items);
	u_int32_t getRemainDataItems(TcpReassemblyDataItem::eDirection direction);
	bool existsRemainData(TcpReassemblyDataItem::eDirection direction);
	bool existsAllAckSeq(TcpReassemblyDataItem::eDirection direction);
	u_int32_t getRemainDataFailCounter(TcpReassemblyDataItem::eDirection direction) {
		int index = direction == TcpReassemblyDataItem::DIRECTION_TO_DEST ? 0 :
			    direction == TcpReassemblyDataItem::DIRECTION_TO_SOURCE ? 1 : -1;
		return(index >= 0 ? remainDataFailCounter[index] : 0);
	}
	u_int32_t incRemainDataFailCounter(TcpReassemblyDataItem::eDirection direction) {
		int index = direction == TcpReassemblyDataItem::DIRECTION_TO_DEST ? 0 :
			    direction == TcpReassemblyDataItem::DIRECTION_TO_SOURCE ? 1 : -1;
		return(index >= 0 ? ++remainDataFailCounter[index] : 0);
	}
	void resetRemainDataFailCounter(TcpReassemblyDataItem::eDirection direction) {
		int index = direction == TcpReassemblyDataItem::DIRECTION_TO_DEST ? 0 :
			    direction == TcpReassemblyDataItem::DIRECTION_TO_SOURCE ? 1 : -1;
		if(index >= 0) {
			remainDataFailCounter[index] = 0;
		}
	}
	list<d_u_int32_t> *getSipOffsets();
	void joinSipOffsets();
	void clearCompleteStreamsData();
	bool checkDuplicitySeq(TcpReassemblyDataItem::eDirection direction, u_int32_t newSeq);
	bool getHasUnencryptedSipState() {
		return(has_unencrypted_sip_state);
	}
	void setHasUnencryptedSipState(bool value) {
		has_unencrypted_sip_state = value;
	}
private:
	void lock_queue() {
		extern int opt_sip_tcp_reassembly_ext_usleep;
		__SYNC_LOCK_USLEEP(this->_sync_queue, opt_sip_tcp_reassembly_ext_usleep);
	}
	void unlock_queue() {
		__SYNC_UNLOCK(this->_sync_queue);
	}
	void pushpacket(TcpReassemblyStream::eDirection direction,
		        const TcpReassemblyStream_packet &packet,
			bool isSip);
	void setLastSeq(TcpReassemblyStream::eDirection direction, 
			u_int32_t lastSeq);
	void switchDirection();
	void createEthHeader(u_char *packet, u_int32_t caplen, int dlt);
	void extCleanup(int id, bool all);
private:
	TcpReassembly *reassembly;
	vmIP ip_src;
	vmIP ip_dst;
	vmPort port_src;
	vmPort port_dst;
	eState state;
	bool forceOk;
	u_int32_t first_seq_to_dest;
	u_int32_t first_seq_to_source;
	bool rst;
	bool fin_to_dest;
	bool fin_to_source;
	map<uint32_t, TcpReassemblyStream*> queue_by_ack;
	map<uint32_t, TcpReassemblyStream*> queue_flags_by_ack;
	map<uint32_t, TcpReassemblyStream*> queue_nul_by_ack;
	deque<TcpReassemblyStream*> queueStreams;
	uint32_t last_ok_seq_direction[2];
	volatile int _sync_queue;
	volatile int _erase;
	volatile int _cleanup_ref;
	//u_int64_t created_at;
	//u_int64_t last_packet_at;
	u_int64_t created_at_from_header;
	u_int64_t last_packet_at_from_header;
	u_int64_t last_packet_process_cleanup_at;
	u_int32_t last_ack;
	bool exists_data;
	int link_is_ok;
	size_t completed_offset;
	int direction_confirm;
	vector<TcpReassemblyStream*> ok_streams;
	u_char *ethHeader;
	u_int32_t ethHeaderLength;
	u_int16_t handle_index;
	int dlt; 
	int sensor_id;
	vmIP sensor_ip;
	sPacketInfoData pid;
	void *uData;
	void *uData2;
	void *uData2_last;
	deque<sRemainDataItem> remainData[2];
	u_int32_t remainDataSize[2];
	u_int32_t remainDataFailCounter[2];
	bool skip_websocket_inflate_link_timeout_due_to_fin_rst;
	u_int32_t *check_duplicity_seq[2];
	unsigned check_duplicity_seq_count[2];
	unsigned check_duplicity_seq_length;
	list<d_u_int32_t> sip_offsets;
	u_int64_t counter;
	bool exists_sip;
	bool has_unencrypted_sip_state;
friend class TcpReassembly;
friend class TcpReassemblyStream;
};

class TcpReassembly {
public:
	enum eType {
		http,
		webrtc,
		ssl,
		sip,
		diameter
	};
	struct sPacket {
		pcap_pkthdr *header; 
		iphdr2 *header_ip; 
		u_char *packet;
		e_packet_alloc_type alloc_packet;
		pcap_block_store *block_store; 
		int block_store_index;
		bool block_store_locked;
		u_int16_t handle_index; 
		int dlt; 
		int sensor_id;
		vmIP sensor_ip;
		sPacketInfoData pid;
		void *uData;
		void *uData2;
		bool isSip;
	};
public:
	TcpReassembly(eType type);
	~TcpReassembly();
	void push_tcp(pcap_pkthdr *header, iphdr2 *header_ip, u_char *packet, e_packet_alloc_type alloc_packet,
		      pcap_block_store *block_store, int block_store_index, bool block_store_locked,
		      u_int16_t handle_index, int dlt, int sensor_id, vmIP sensor_ip, sPacketInfoData pid,
		      void *uData = NULL, void *uData2 = NULL, bool isSip = false);
	void cleanup(bool all = false);
	void cleanup_simple(bool all = false, bool lock = false);
	void setEnableHttpForceInit(bool enableHttpForceInit = true) {
		this->enableHttpForceInit = enableHttpForceInit;
	}
	void setEnableCrazySequence(bool enableCrazySequence = true) {
		this->enableCrazySequence = enableCrazySequence;
	}
	void setEnableWildLink(bool enableWildLink = true) {
		this->enableWildLink = enableWildLink;
	}
	void setIgnoreTcpHandshake(bool ignoreTcpHandshake = true) {
		this->ignoreTcpHandshake = ignoreTcpHandshake;
	}
	void setEnableIgnorePairReqResp(bool enableIgnorePairReqResp = true) {
		this->enableIgnorePairReqResp = enableIgnorePairReqResp;
	}
	void setEnableDestroyStreamsInComplete(bool enableDestroyStreamsInComplete = true) {
		this->enableDestroyStreamsInComplete = enableDestroyStreamsInComplete;
	}
	void setEnableAllCompleteAfterZerodataAck(bool enableAllCompleteAfterZerodataAck = true) {
		this->enableAllCompleteAfterZerodataAck = enableAllCompleteAfterZerodataAck;
	}
	void setEnableValidateDataViaCheckData(bool enableValidateDataViaCheckData = true) {
		this->enableValidateDataViaCheckData = enableValidateDataViaCheckData;
	}
	void setUnlimitedReassemblyAttempts(bool unlimitedReassemblyAttempts = true) {
		this->unlimitedReassemblyAttempts = unlimitedReassemblyAttempts;
	}
	void setMaxReassemblyAttempts(int maxReassemblyAttempts = 50) {
		this->maxReassemblyAttempts = maxReassemblyAttempts;
	}
	void setMaxStreamLength(int maxStreamLength = 10000) {
		this->maxStreamLength = maxStreamLength;
	}
	void setEnableValidateLastQueueDataViaCheckData(bool enableValidateLastQueueDataViaCheckData = true) {
		this->enableValidateLastQueueDataViaCheckData = enableValidateLastQueueDataViaCheckData;
	}
	void setEnableStrictValidateDataViaCheckData(bool enableStrictValidateDataViaCheckData = true) {
		this->enableStrictValidateDataViaCheckData = enableStrictValidateDataViaCheckData;
	}
	void setNeedValidateDataViaCheckData(bool needValidateDataViaCheckData = true) {
		this->needValidateDataViaCheckData = needValidateDataViaCheckData;
	}
	void setSimpleByAck(bool simpleByAck = true) {
		this->simpleByAck = simpleByAck;
	}
	void setIgnorePshInCheckOkData(bool ignorePshInCheckOkData = true) {
		this->ignorePshInCheckOkData = ignorePshInCheckOkData;
	}
	void setSmartMaxSeq(bool smartMaxSeq = true) {
		this->smartMaxSeq = smartMaxSeq;
	}
	void setSmartMaxSeqByPsh(bool smartMaxSeqByPsh = true) {
		this->smartMaxSeqByPsh = smartMaxSeqByPsh;
	}
	void setSkipZeroData(bool skipZeroData = true) {
		this->skipZeroData = skipZeroData;
	}
	void setIgnoreZeroData(bool ignoreZeroData = true) {
		this->ignoreZeroData = ignoreZeroData;
	}
	void setEnableCleanupThread(bool enableCleanupThread = true) {
		this->enableCleanupThread = enableCleanupThread;
		this->createCleanupThread();
	}
	void setEnableAutoCleanup(bool enableAutoCleanup = true) {
		this->enableAutoCleanup = enableAutoCleanup;
	}
	void setCleanupPeriod(unsigned int cleanupPeriod = true) {
		this->cleanupPeriod = cleanupPeriod;
	}
	void setEnableHttpCleanupExt(bool enableHttpCleanupExt = true) {
		this->enableHttpCleanupExt = enableHttpCleanupExt;
	}
	void setEnablePacketThread(bool enablePacketThread = true) {
		this->enablePacketThread = enablePacketThread;
		this->createPacketThread();
	}
	void flushDataCallbackBatch() {
		if(!this->enablePacketThread && this->dataCallback) {
			this->dataCallback->flushBatch();
		}
	}
	void setDataCallback(TcpReassemblyProcessData *dataCallback) {
		this->dataCallback = dataCallback;
	}
	void setEnablePushLock(bool enablePushLock = true) {
		this->enablePushLock = enablePushLock;
	}
	void setEnableLinkLock(bool enableLinkLock = true) {
		this->enableLinkLock = enableLinkLock;
	}
	void setEnableSmartCompleteData(bool enableSmartCompleteData = true) {
		this->enableSmartCompleteData = enableSmartCompleteData;
	}
	void setCompleteMod(int completeMod) {
		this->completeMod = completeMod;
	}
	void setEnableExtStat(bool enableExtStat = true) {
		this->enableExtStat = enableExtStat;
	}
	void setEnableExtCleanupStreams(unsigned int extCleanupStreamsLimitStreams, unsigned int extCleanupStreamsLimitHeap) {
		this->extCleanupStreamsLimitStreams = extCleanupStreamsLimitStreams;
		this->extCleanupStreamsLimitHeap = extCleanupStreamsLimitHeap;
	}
	/*
	bool enableStop();
	*/
	void printContent();
	void printContentSummary();
	void setDoPrintContent() {
		this->doPrintContent = true;
	}
	void setIgnoreTerminating(bool ignoreTerminating);
	void addLog(string logString) {
		addLog(logString.c_str());
	}
	void addLog(const char *logString);
	bool isActiveLog() {
		return(this->log != NULL);
	}
	void prepareCleanupPstatData(int pstatDataIndex);
	double getCleanupCpuUsagePerc(int pstatDataIndex, bool preparePstatData = false);
	void preparePacketPstatData(int pstatDataIndex);
	double getPacketCpuUsagePerc(int pstatDataIndex, bool preparePstatData = false);
	string getCpuUsagePerc(int pstatDataIndex);
	bool check_ip(vmIP sip, vmIP dip, vmPort sport = 0, vmPort dport = 0) {
		if(type == http || type == webrtc) {
			extern vector<vmIP> httpip;
			extern vector<vmIPmask> httpnet;
			extern vector<vmIP> webrtcip;
			extern vector<vmIPmask> webrtcnet;
			return(check_ip_in(sip, (type == http ? &httpip : &webrtcip), (type == http ? &httpnet : &webrtcnet), true) ||
			       check_ip_in(dip, (type == http ? &httpip : &webrtcip), (type == http ? &httpnet : &webrtcnet), true));
		} else if(type == ssl) {
			return(isSslIpPort(sip, sport, dip, dport));
		}
		return(false);
	}
	bool check_dest_ip_port(vmIP sip, vmPort sport, vmIP dip, vmPort dport) {
		if(type == http || type == webrtc) {
			extern char *httpportmatrix;
			extern char *webrtcportmatrix;
			return(type == http ? httpportmatrix[dport] : webrtcportmatrix[dport]);
		} else if(type == ssl) {
			return(isSslIpPort_server_side(sip, sport, dip, dport));
		}
		return(false);
	}
	eType getType() {
		return(type);
	}
	string getTypeString(bool upper = false) {
		string str = type == http ? "http" :
			     type == webrtc ? "webrtc" : 
			     type == ssl ? "ssl" : 
			     type == sip ? "sip" : "";
		if(upper) {
			std::transform(str.begin(), str.end(), str.begin(), ::toupper);
		}
		return(str);
	}
	void setLinkTimeout(u_int32_t linkTimeout) {
		this->linkTimeout = linkTimeout;
	}
	u_int32_t getLinkTimeout() const {
		return(this->linkTimeout);
	}
	TcpReassemblyProcessData *getDataCallback() const {
		return(this->dataCallback);
	}
	void setEnableSipStreamEngine(bool enable = true);
	static inline bool extractTcpSegment(const pcap_pkthdr *header, iphdr2 *header_ip, const u_char *packet,
					     tcphdr2 **header_tcp_out, u_char **data_out,
					     u_int32_t *datalen_out, u_int32_t *datacaplen_out) {
		if(!header || !header_ip || !packet || (const u_char*)header_ip < packet) {
			return(false);
		}
		u_int32_t ip_offset = (u_int32_t)((const u_char*)header_ip - packet);
		if(ip_offset >= header->caplen) {
			return(false);
		}
		u_int8_t proto = 0;
		u_int16_t ip_hdr_size = header_ip->get_hdr_size(&proto);
		if(ip_hdr_size == (u_int16_t)-1 || ip_offset + ip_hdr_size + sizeof(tcphdr2) > header->caplen) {
			return(false);
		}
		tcphdr2 *tcp_ptr = (tcphdr2*)((u_char*)header_ip + ip_hdr_size);
		u_int32_t tcp_hdr_size = (u_int32_t)tcp_ptr->doff << 2;
		if(tcp_hdr_size < sizeof(tcphdr2) || ip_offset + ip_hdr_size + tcp_hdr_size > header->caplen) {
			return(false);
		}
		u_char *data = (u_char*)tcp_ptr + tcp_hdr_size;
		u_int32_t datacaplen = header->caplen - (ip_offset + ip_hdr_size + tcp_hdr_size);
		u_int32_t datalen = datacaplen;
		if(header->len > header->caplen) {
			datalen += (header->len - header->caplen);
		}
		u_int32_t ip_tot_len = header_ip->get_tot_len();
		u_int32_t ip_footer_size = 0;
		if(proto == IPPROTO_ESP) {
			if(ip_tot_len < (u_int32_t)ip_hdr_size + (u_int32_t)IPPROTO_ESP_FOOTER_SIZE || ip_offset + ip_tot_len > header->caplen) {
				return(false);
			}
			ip_footer_size = header_ip->get_footer_size(proto);
		}
		bool unspec_tot_len = (header_ip->version == 4 && ip_tot_len == 0 && proto != IPPROTO_ESP) ||
				      (header_ip->version == 6 && ip_tot_len == sizeof(ip6hdr2) && proto != IPPROTO_ESP);
		if(!unspec_tot_len) {
			if(ip_tot_len < (u_int32_t)ip_hdr_size + ip_footer_size + tcp_hdr_size) {
				return(false);
			}
			u_int32_t tcp_data_length = ip_tot_len - ip_hdr_size - ip_footer_size - tcp_hdr_size;
			if(datalen > tcp_data_length) {
				datalen = tcp_data_length;
			}
			if(datacaplen > tcp_data_length) {
				datacaplen = tcp_data_length;
			}
		}
		*header_tcp_out = tcp_ptr;
		*data_out = data;
		*datalen_out = datalen;
		*datacaplen_out = datacaplen;
		return(true);
	}
	bool checkOkData(u_char * data, u_int32_t datalen, int8_t strict_mode, list<d_u_int32_t> *sip_offsets, u_int32_t *datalen_used = NULL);
	void enableDumper(const char *fileName, const char *ports);
private:
	void _push(pcap_pkthdr *header, iphdr2 *header_ip, u_char *packet,
		   pcap_block_store *block_store, int block_store_index,
		   u_int16_t handle_index, int dlt, int sensor_id, vmIP sensor_ip, sPacketInfoData pid,
		   void *uData, void *uData2, bool isSip);
	void freePacket(pcap_pkthdr *header, u_char *packet, e_packet_alloc_type alloc_packet) {
		if(alloc_packet > _t_packet_alloc_na) {
			if(alloc_packet & _t_packet_alloc_header_plus) {
				delete (pcap_pkthdr_plus*)header;
			} else if(alloc_packet & _t_packet_alloc_header_std) {
				delete header;
			}
			#if DEBUG_ALLOC_PACKETS
			debug_alloc_packet_free(packet);
			#endif
			delete [] packet;
		}
	}
	void createCleanupThread();
	void createPacketThread();
	void *cleanupThreadFunction(void *);
	void *packetThreadFunction(void *);
	void lock_links() {
		extern int opt_sip_tcp_reassembly_ext_usleep;
		__SYNC_LOCK_USLEEP(this->_sync_links, opt_sip_tcp_reassembly_ext_usleep);
	}
	void unlock_links() {
		__SYNC_UNLOCK(this->_sync_links);
	}
	void lock_push() {
		extern int opt_sip_tcp_reassembly_ext_usleep;
		__SYNC_LOCK_USLEEP(this->_sync_push, opt_sip_tcp_reassembly_ext_usleep);
	}
	void unlock_push() {
		__SYNC_UNLOCK(this->_sync_push);
	}
	void lock_cleanup() {
		extern int opt_sip_tcp_reassembly_ext_usleep;
		__SYNC_LOCK_USLEEP(this->_sync_cleanup, opt_sip_tcp_reassembly_ext_usleep);
	}
	void unlock_cleanup() {
		__SYNC_UNLOCK(this->_sync_cleanup);
	}
public:
	#if TCPREASSEMBLY_FAST_LINKS
	typedef std::unordered_map<TcpReassemblyLink_id, TcpReassemblyLink*, TcpReassemblyLink_id::TcpReassemblyLink_id_hasher> tcp_links_map_t;
	#else
	typedef std::map<TcpReassemblyLink_id, TcpReassemblyLink*> tcp_links_map_t;
	#endif
private:
	eType type;
	tcp_links_map_t links;
	volatile int _sync_links;
	volatile int _sync_push;
	volatile int _sync_cleanup;
	bool enableHttpForceInit;
	bool enableCrazySequence;
	bool enableWildLink;
	bool ignoreTcpHandshake;
	bool enableIgnorePairReqResp;
	bool enableDestroyStreamsInComplete;
	bool enableAllCompleteAfterZerodataAck;
	bool enableValidateDataViaCheckData;
	bool unlimitedReassemblyAttempts;
	int maxReassemblyAttempts;
	int maxStreamLength;
	bool enableValidateLastQueueDataViaCheckData;
	bool enableStrictValidateDataViaCheckData;
	bool needValidateDataViaCheckData;
	bool simpleByAck;
	bool ignorePshInCheckOkData;
	bool smartMaxSeq;
	bool smartMaxSeqByPsh;
	bool skipZeroData;
	bool ignoreZeroData;
	bool enableCleanupThread;
	bool enableAutoCleanup;
	unsigned int cleanupPeriod;
	bool enableHttpCleanupExt;
	bool enablePacketThread;
	TcpReassemblyProcessData *dataCallback;
	bool enablePushLock;
	bool enableLinkLock;
	bool enableSmartCompleteData;
	int completeMod;
	bool enableExtStat;
	unsigned int extCleanupStreamsLimitStreams;
	unsigned int extCleanupStreamsLimitHeap;
	u_int64_t act_time_from_header;
	u_int64_t last_time;
	u_int64_t last_cleanup_call_time_from_header;
	u_int64_t last_erase_links_time;
	bool doPrintContent;
	pthread_t cleanupThreadHandle;
	pthread_t packetThreadHandle;
	int cleanupThreadId;
	int packetThreadId;
	bool terminated;
	bool ignoreTerminating;
	FILE *log;
	pstat_data cleanupThreadPstatData[2][2];
	pstat_data packetThreadPstatData[2][2];
	u_long _cleanupCounter;
	u_int32_t linkTimeout;
	SafeAsyncQueue<sPacket> *packetQueue;
	volatile bool initCleanupThreadOk;
	volatile bool initPacketThreadOk;
	volatile bool terminatingCleanupThread;
	volatile bool terminatingPacketThread;
	bool dumperEnable;
	list<u_int16_t> dumperPorts;
	string dumperFileName;
	PcapDumper *dumper;
	volatile int dumperSync;
	u_int64_t dumperFileCounter;
	u_int64_t dumperPacketCounter;
	class TcpSipStreamEngine *sipStreamEngine;
friend class TcpReassemblyLink;
friend class TcpReassemblyStream;
friend void *_TcpReassembly_cleanupThreadFunction(void* arg);
friend void *_TcpReassembly_packetThreadFunction(void* arg);
};

#endif
