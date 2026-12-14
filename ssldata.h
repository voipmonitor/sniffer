#ifndef SSLDATA_H
#define SSLDATA_H

#include "tcpreassembly.h"
#include "sniff_proc_class.h"


class SslData : public TcpReassemblyProcessData {
public:
	struct SslHeader {
		SslHeader(u_char *data, u_int32_t datalen) {
			header_version = 0;
			if(datalen >= 5) {
				content_type = *(u_int8_t*)(data);
				version = htons(*(u_int16_t*)(data + 1));
				length = htons(*(u_int16_t*)(data + 3));
				if(isOkV1()) {
					header_version = 1;
				}
			}
			if(!header_version && datalen >= 5 && (data[0] & 0x80) == 0x80) {
				length = htons(*(u_int16_t*)(data)) & 0x0FFF;
				content_type = *(u_int8_t*)(data + 2);
				version = htons(*(u_int16_t*)(data + 3));
				if(isOkV2()) {
					header_version = 2;
				}
			}
			if(!header_version) {
				content_type = 0;
				version = 0;
				length = 0;
			}
		}
		bool isOk() {
			return(header_version == 1 ? isOkV1() :
			       header_version == 2 ? isOkV2() : false);
		}
		bool isComplete(u_int32_t datalen) {
			return(isOk() && length && (u_int32_t)length + getDataOffsetLength() <= datalen);
		}
		bool isOkV1() {
			return(content_type >= 20 && content_type <= 23 &&
			       isOkVersion());
		}
		bool isOkV2() {
			return(content_type <= 5 &&
			       isOkVersion());
		}
		bool isOkVersion() {
			return(version >= 0x300 && version <= 0x303);
		}
		unsigned getDataOffsetLength() {
			return(header_version == 1 ? 5 :
			       header_version == 2 ? 2 : 0);
		}
		u_int8_t content_type;
		u_int16_t version;
		u_int16_t length;
		int header_version;
	};
public:
	SslData();
	virtual ~SslData();
	void processData(vmIP ip_src, vmIP ip_dst,
			 vmPort port_src, vmPort port_dst,
			 TcpReassemblyData *data,
			 u_char *ethHeader, u_int32_t ethHeaderLength,
			 u_int16_t handle_index, int dlt, int sensor_id, vmIP sensor_ip, sPacketInfoData pid,
			 void *uData, void *uData2, void *uData2_last, TcpReassemblyLink *reassemblyLink,
			 std::ostream *debugStream);
	void printContentSummary();
	void destroyWebSocketInflate(vmIP ip_src, vmIP ip_dst, vmPort port_src, vmPort port_dst);
	void flushBatch();
private:
	struct sUnencryptedSipRemain {
		string data;
		string ethHeader;
		timeval time;
		u_int32_t ack;
		u_int32_t seq;
		u_int16_t handle_index;
		int dlt;
		int sensor_id;
		vmIP sensor_ip;
		sPacketInfoData pid;
	};
	struct sUnencryptedWsInflate {
		class cWebSocketInflate *inflate;
		u_int32_t next_seq;
		bool has_next_seq;
		time_t last_sec;
	};
	void processPacket(ReassemblyBuffer::sDataRslt *dataRslt) {
		processPacket(dataRslt->ethHeader, dataRslt->ethHeaderLength, dataRslt->ethHeaderAlloc,
			      dataRslt->data, dataRslt->dataLength, dataRslt->type, dataRslt->dataAlloc,
			      dataRslt->saddr, dataRslt->daddr, dataRslt->sport, dataRslt->dport,
			      dataRslt->time, dataRslt->ack, dataRslt->seq,
			      dataRslt->handle_index, dataRslt->dlt, dataRslt->sensor_id, dataRslt->sensor_ip, dataRslt->pid);
	}
	void processPacket(u_char *ethHeader, unsigned ethHeaderLength, bool ethHeaderAlloc,
			   u_char *data, unsigned dataLength, ReassemblyBuffer::eType dataType, bool dataAlloc,
			   vmIP ip_src, vmIP ip_dst, vmPort port_src, vmPort port_dst,
			   timeval time, u_int32_t ack, u_int32_t seq,
			   u_int16_t handle_index, int dlt, int sensor_id, vmIP sensor_ip, sPacketInfoData pid);
	u_int32_t processWebSocketFrames(u_char *ethHeader, unsigned ethHeaderLength,
					 u_char *data, unsigned dataLength,
					 vmIP ip_src, vmIP ip_dst, vmPort port_src, vmPort port_dst,
					 timeval time, u_int32_t ack, u_int32_t seq,
					 u_int16_t handle_index, int dlt, int sensor_id, vmIP sensor_ip, sPacketInfoData pid);
	void pushTcpPacket(u_char *ethHeader, unsigned ethHeaderLength,
			   u_char *data, unsigned dataLength,
			   vmIP ip_src, vmIP ip_dst, vmPort port_src, vmPort port_dst,
			   timeval time, u_int32_t ack, u_int32_t seq,
			   u_int16_t handle_index, int dlt, int sensor_id, vmIP sensor_ip, sPacketInfoData pid,
			   bool is_ssl);
	void pushUnencryptedSipPacket(u_char *data, u_int32_t dataLength, u_int32_t msg_pos,
				      vmIP ip_src, vmIP ip_dst, vmPort port_src, vmPort port_dst,
				      const sUnencryptedSipRemain *remain, size_t orig_remain_len,
				      u_int32_t base_seq, TcpReassemblyDataItem *dataItem,
				      u_char *ethHeader, u_int32_t ethHeaderLength,
				      u_int16_t handle_index, int dlt, int sensor_id, vmIP sensor_ip, sPacketInfoData pid);
	bool processUnencryptedSip(vmIP ip_src, vmIP ip_dst, vmPort port_src, vmPort port_dst,
				   TcpReassemblyDataItem *dataItem,
				   u_char *ethHeader, u_int32_t ethHeaderLength,
				   u_int16_t handle_index, int dlt, int sensor_id, vmIP sensor_ip, sPacketInfoData pid,
				   TcpReassemblyLink *reassemblyLink);
	bool isUnencryptedWsStream(vmIP ip_src, vmPort port_src, vmIP ip_dst, vmPort port_dst);
	void markUnencryptedWsStream(vmIP ip_src, vmPort port_src, vmIP ip_dst, vmPort port_dst, time_t now_sec, TcpReassemblyLink *reassemblyLink);
	bool existsUnencryptedWsInflate(vmIP ip_src, vmPort port_src, vmIP ip_dst, vmPort port_dst);
	u_char *decompressUnencryptedWebSocket(vmIP ip_src, vmPort port_src, vmIP ip_dst, vmPort port_dst,
					       u_char *data, u_int32_t datalen, u_int32_t *rslt_datalen,
					       u_int32_t seq, time_t now_sec, TcpReassemblyLink *reassemblyLink);
	void eraseUnencryptedWsInflate(vmIP ip_src, vmPort port_src, vmIP ip_dst, vmPort port_dst);
	void clearUnencryptedSipState(vmIP ip_src, vmPort port_src, vmIP ip_dst, vmPort port_dst);
	bool canBeIncompleteUnencryptedSip(u_char *cur, u_int32_t rem_len, bool is_ws_stream, bool has_ws_ctx, bool allow_short_prefix, int known_sip);
	void maybeCleanupUnencryptedSipRemain(time_t now_sec) {
		if(now_sec > 0 &&
		   (!unencrypted_sip_remain.empty() || !unencrypted_ws_streams.empty() || !unencrypted_ws_inflate.empty())) {
			if(!last_cleanup_unencrypted_sip_remain) {
				last_cleanup_unencrypted_sip_remain = now_sec;
			} else if(now_sec >= last_cleanup_unencrypted_sip_remain + 5) {
				cleanupUnencryptedSipRemain(now_sec);
			}
		}
	}
	void cleanupUnencryptedSipRemain(time_t now_sec);
private:
	unsigned int counterProcessData;
	unsigned int counterDecryptData;
	ReassemblyBuffer reassemblyBuffer;
	map<sStreamId, string> incomplete_prev_rslt_decrypt;
	map<sStreamId, sUnencryptedSipRemain> unencrypted_sip_remain;
	map<sStreamId, time_t> unencrypted_ws_streams;
	map<sStreamId, sUnencryptedWsInflate> unencrypted_ws_inflate;
	time_t last_cleanup_unencrypted_sip_remain;
	bool pushed_packet;
};


bool checkOkSslData(u_char *data, u_int32_t datalen);
u_int32_t _checkOkSslData(u_char *data, u_int32_t datalen);
bool checkOkSslHeader(u_char *data, u_int32_t datalen);
bool checkOkSslUnencryptedSipData(u_char *data, u_int32_t datalen, int8_t strict_mode);
int isSslIpPort(vmIP sip, vmPort sport, vmIP dip, vmPort dport);

void ssl_ipport_lock();
void ssl_ipport_unlock();
string ssl_ipport_list();
bool ssl_ipport_set(const char *set);
bool ssl_ipport_add(const char *add, bool clear = false);
bool ssl_ipport_del(const char *del);
void fill_ssl_portmatrix(bool lock = true);


#endif
