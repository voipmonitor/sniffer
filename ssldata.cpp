#include <iomanip>

#include "ssldata.h"
#include "sniff_proc_class.h"
#include "sql_db.h"
#include "ssl_dssl.h"
#include "websocket.h"
#include "config_param.h"

#ifdef FREEBSD
#include <sys/socket.h>
#endif


using namespace std;

extern bool opt_ssl_enable_redirection_unencrypted_sip_content;
extern unsigned int opt_ssl_link_timeout;

extern map<vmIPport, string> ssl_ipport;
extern map<vmIPmask_port, string> ssl_netport;
extern bool opt_ssl_ipport_reverse_enable;
extern PreProcessPacket *preProcessPacket[PreProcessPacket::ppt_end_base];

extern char *ssl_portmatrix;

static volatile int ssl_ipport_sync = 0;


static inline bool canStartUnencryptedSipNoState(u_char *data, u_int32_t datalen) {
	u_int32_t pos = 0;
	while(pos < datalen && (data[pos] == '\r' || data[pos] == '\n')) {
		++pos;
	}
	if(pos == datalen) {
		return(true);
	}
	u_char *cur = data + pos;
	u_int32_t cur_len = datalen - pos;
	u_char b0 = cur[0];
	if(is_websocket_candidate_byte(b0)) {
		return(cur_len >= 2);
	}
	if(cur_len < 4) {
		return(false);
	}
	if((b0 == 'G' && cur_len >= 16 && memcmp(cur, "GET ", 4) == 0) ||
	   (b0 == 'H' && cur_len >= 16 && memcmp(cur, "HTTP/1.1 101", 12) == 0)) {
		return(true);
	}
	int sip_r = check_sip_start(cur, cur_len);
	return(sip_r == 1 || (sip_r == 0 && cur_len >= 8 && b0 == 'S' && cur[1] == 'I'));
}


SslData::SslData() {
	this->counterProcessData = 0;
	this->counterDecryptData = 0;
	this->last_cleanup_unencrypted_sip_remain = 0;
	this->pushed_packet = false;
}

SslData::~SslData() {
	for(map<sStreamId, sUnencryptedWsInflate>::iterator iter = unencrypted_ws_inflate.begin(); iter != unencrypted_ws_inflate.end(); ++iter) {
		delete iter->second.inflate;
	}
}

void SslData::processData(vmIP ip_src, vmIP ip_dst,
			  vmPort port_src, vmPort port_dst,
			  TcpReassemblyData *data,
			  u_char *ethHeader, u_int32_t ethHeaderLength,
			  u_int16_t handle_index, int dlt, int sensor_id, vmIP sensor_ip, sPacketInfoData pid,
			  void */*uData*/, void */*uData2*/, void */*uData2_last*/, TcpReassemblyLink *reassemblyLink,
			  std::ostream *debugStream) {
	++this->counterProcessData;
	if(debugStream) {
		(*debugStream) << "### SslData::processData " << this->counterProcessData << endl;
	}
	for(size_t i_data = 0; i_data < data->data.size(); i_data++) {
		TcpReassemblyDataItem *dataItem = &data->data[i_data];
		if(!dataItem->getData() || !dataItem->getDatalen()) {
			continue;
		}
		vmIP _ip_src = dataItem->getDirection() == TcpReassemblyDataItem::DIRECTION_TO_DEST ? ip_src : ip_dst;
		vmIP _ip_dst = dataItem->getDirection() == TcpReassemblyDataItem::DIRECTION_TO_DEST ? ip_dst : ip_src;
		vmPort _port_src = dataItem->getDirection() == TcpReassemblyDataItem::DIRECTION_TO_DEST ? port_src : port_dst;
		vmPort _port_dst = dataItem->getDirection() == TcpReassemblyDataItem::DIRECTION_TO_DEST ? port_dst : port_src;
		bool try_unencrypted_sip_after_ssl = false;
		if(opt_ssl_enable_redirection_unencrypted_sip_content) {
			maybeCleanupUnencryptedSipRemain(dataItem->getTime().tv_sec);
			if(reassemblyLink->getHasUnencryptedSipState()) {
				if(processUnencryptedSip(_ip_src, _ip_dst, _port_src, _port_dst,
							 dataItem,
							 ethHeader, ethHeaderLength,
							 handle_index, dlt, sensor_id, sensor_ip, pid,
							 reassemblyLink)) {
					continue;
				}
			} else if(canStartUnencryptedSipNoState(dataItem->getData(), dataItem->getDatalen())) {
				if(reassemblyLink->existsRemainData(dataItem->getDirection())) {
					if(reassemblyLink->getRemainDataFailCounter(dataItem->getDirection()) < REMAIN_DATA_FAIL_LIMIT) {
						try_unencrypted_sip_after_ssl = true;
					} else if(processUnencryptedSip(_ip_src, _ip_dst, _port_src, _port_dst,
									dataItem,
									ethHeader, ethHeaderLength,
									handle_index, dlt, sensor_id, sensor_ip, pid,
									reassemblyLink)) {
						reassemblyLink->clearRemainData(dataItem->getDirection());
						reassemblyLink->resetRemainDataFailCounter(dataItem->getDirection());
						continue;
					}
				} else if(processUnencryptedSip(_ip_src, _ip_dst, _port_src, _port_dst,
								dataItem,
								ethHeader, ethHeaderLength,
								handle_index, dlt, sensor_id, sensor_ip, pid,
								reassemblyLink)) {
					continue;
				}
			}
		}
		if(reassemblyLink->checkDuplicitySeq(dataItem->getDirection(), dataItem->getSeq())) {
			if(debugStream) {
				(*debugStream) << "SKIP SEQ " << dataItem->getSeq() << endl;
			}
			continue;
		}
		if(debugStream) {
			(*debugStream)
				<< "###"
				<< fixed
				<< setw(15) << ip_src.getString()
				<< " / "
				<< setw(5) << port_src
				<< (dataItem->getDirection() == TcpReassemblyDataItem::DIRECTION_TO_DEST ? " --> " : " <-- ")
				<< setw(15) << ip_dst.getString()
				<< " / "
				<< setw(5) << port_dst
				<< "  len: " << setw(4) << dataItem->getDatalen();
			u_int32_t ack = dataItem->getAck();
			u_int32_t seq = dataItem->getSeq();
			if(ack) {
				(*debugStream) << "  ack: " << setw(5) << ack;
			}
			if(seq) {
				(*debugStream) << "  seq: " << setw(5) << seq;
			}
			(*debugStream) << endl;
		}
		if(reassemblyLink->getRemainDataFailCounter(dataItem->getDirection()) >= REMAIN_DATA_FAIL_LIMIT) {
			SslHeader header(dataItem->getData(), dataItem->getDatalen());
			if(header.isOk() && header.length) {
				reassemblyLink->resetRemainDataFailCounter(dataItem->getDirection());
			} else {
				reassemblyLink->clearRemainData(dataItem->getDirection());
				if(debugStream) {
					(*debugStream) << "SKIP DATA - SSL PARSE FAIL LIMIT REACHED" << endl;
				}
				continue;
			}
		}
		vector<string> rslt_decrypt;
		bool ok_first_ssl_header = false;
		u_char *ssl_data = NULL;
		u_int32_t ssl_datalen;
		bool alloc_ssl_data = false;
		u_int32_t last_chunk_ack = dataItem->getAck();
		u_int32_t last_chunk_seq = dataItem->getSeq();
		u_int32_t last_chunk_datalen = dataItem->getDatalen();
		bool exists_remain_data = reassemblyLink->existsRemainData(dataItem->getDirection());
		bool ignore_remain_data = false;
		if(exists_remain_data) {
			reassemblyLink->cleanupRemainData(dataItem->getDirection(), dataItem->getTime().tv_sec);
			exists_remain_data = reassemblyLink->existsRemainData(dataItem->getDirection());
			if(exists_remain_data) {
				SslHeader header(dataItem->getData(), dataItem->getDatalen());
				if(header.isComplete(dataItem->getDatalen())) {
					ok_first_ssl_header = true;
					ignore_remain_data = true;
					ssl_data = dataItem->getData();
					ssl_datalen = dataItem->getDatalen();
					if(debugStream) {
						(*debugStream) << "SKIP REMAIN DATA" << endl;
					}
				}
			}
		}
		if(exists_remain_data && !ignore_remain_data) {
			u_int32_t remain_data_items = reassemblyLink->getRemainDataItems(dataItem->getDirection());
			for(u_int32_t skip_first_remain_data_items = 0; skip_first_remain_data_items < remain_data_items; skip_first_remain_data_items++) {
				u_char first_bytes_data[5];
				u_int32_t all_datalen;
				if(reassemblyLink->getFirstBytesOfCompleteRemainData(dataItem->getDirection(), skip_first_remain_data_items,
										     dataItem->getAck(), dataItem->getSeq(), dataItem->getData(), dataItem->getDatalen(),
										     first_bytes_data, &all_datalen)) {
					SslHeader header(first_bytes_data, 5);
					if(!header.isComplete(all_datalen)) {
						continue;
					}
				}
				if(alloc_ssl_data) {
					delete [] ssl_data;
					alloc_ssl_data = false;
				}
				u_int32_t remain_data_length = reassemblyLink->getRemainDataLength(dataItem->getDirection(), skip_first_remain_data_items);
				ssl_datalen = remain_data_length + dataItem->getDatalen();
				ssl_data = reassemblyLink->completeRemainData(dataItem->getDirection(), &ssl_datalen, dataItem->getAck(), dataItem->getSeq(), dataItem->getData(), dataItem->getDatalen(), skip_first_remain_data_items,
									      &last_chunk_ack, &last_chunk_seq, &last_chunk_datalen);
				alloc_ssl_data = true;
				SslHeader header(ssl_data, ssl_datalen);
				if(header.isComplete(ssl_datalen)) {
					ok_first_ssl_header = true;
					if(debugStream) {
						(*debugStream) << "APPLY PREVIOUS REMAIN DATA: " << remain_data_length << endl;
					}
					break;
				}
			}
		}
		if(!ok_first_ssl_header) {
			if(alloc_ssl_data) {
				delete [] ssl_data;
				alloc_ssl_data = false;
			}
			ssl_data = dataItem->getData();
			ssl_datalen = dataItem->getDatalen();
			last_chunk_ack = dataItem->getAck();
			last_chunk_seq = dataItem->getSeq();
			last_chunk_datalen = dataItem->getDatalen();
			SslHeader header(ssl_data, ssl_datalen);
			if(header.isComplete(ssl_datalen)) {
				ok_first_ssl_header = true;
				if(exists_remain_data) {
					ignore_remain_data = true;
				}
			}
		}
		if(ok_first_ssl_header) {
			reassemblyLink->resetRemainDataFailCounter(dataItem->getDirection());
			u_int32_t ssl_data_offset = 0;
			while(ssl_data_offset < ssl_datalen &&
			      ssl_datalen - ssl_data_offset >= 5) {
				SslHeader header(ssl_data + ssl_data_offset, ssl_datalen - ssl_data_offset);
				if(header.isComplete(ssl_datalen - ssl_data_offset)) {
					if(debugStream) {
						(*debugStream)
							<< "SSL HEADER "
							<< "content type: " << (int)header.content_type << " / "
							<< "version: " << hex << header.version << dec << " / "
							<< "length: " << header.length
							<< endl;
					}
					vector<string> rslt_decrypt_part;
					decrypt_ssl_dssl(&rslt_decrypt_part, (char*)(ssl_data + ssl_data_offset), header.length + header.getDataOffsetLength(), _ip_src, _ip_dst, _port_src, _port_dst, dataItem->getTime(), ignore_remain_data);
					if(rslt_decrypt_part.size()) {
						for(size_t i = 0; i < rslt_decrypt_part.size(); i++) {
							rslt_decrypt.push_back(rslt_decrypt_part[i]);
						}
					}
					ssl_data_offset += header.length + header.getDataOffsetLength();
				} else {
					break;
				}
			}
			if(exists_remain_data) {
				reassemblyLink->clearRemainData(dataItem->getDirection());
				if(debugStream) {
					(*debugStream) << "CLEAR REMAIN DATA" << endl;
				}
			}
			if(ssl_data_offset < ssl_datalen) {
				u_int32_t remain_len = ssl_datalen - ssl_data_offset;
				u_int32_t remain_ack = 0;
				u_int32_t remain_seq = 0;
				if(remain_len <= last_chunk_datalen) {
					remain_ack = last_chunk_ack;
					remain_seq = last_chunk_seq ? (u_int32_t)(last_chunk_seq + last_chunk_datalen - remain_len) : 0;
				}
				reassemblyLink->addRemainData(dataItem->getDirection(), remain_ack, remain_seq, ssl_data + ssl_data_offset, remain_len, dataItem->getTime().tv_sec);
				if(debugStream) {
					(*debugStream) << "SET REMAIN DATA: " << remain_len << endl;
				}
			}
		} else {
			if(try_unencrypted_sip_after_ssl &&
			   processUnencryptedSip(_ip_src, _ip_dst, _port_src, _port_dst,
						 dataItem,
						 ethHeader, ethHeaderLength,
						 handle_index, dlt, sensor_id, sensor_ip, pid,
						 reassemblyLink)) {
				reassemblyLink->clearRemainData(dataItem->getDirection());
				reassemblyLink->resetRemainDataFailCounter(dataItem->getDirection());
				if(alloc_ssl_data) {
					delete [] ssl_data;
				}
				continue;
			}
			reassemblyLink->addRemainData(dataItem->getDirection(), dataItem->getAck(), dataItem->getSeq(), ssl_data, ssl_datalen, dataItem->getTime().tv_sec);
			reassemblyLink->incRemainDataFailCounter(dataItem->getDirection());
			if(debugStream) {
				(*debugStream) << (exists_remain_data ? "ADD" : "SET") << " REMAIN DATA: " << ssl_datalen << endl;
			}
		}
		if(alloc_ssl_data) {
			delete [] ssl_data;
		}
		/* old version
		for(int pass = 0; pass < 2; pass++) {
			u_char *ssl_data;
			u_int32_t ssl_datalen;
			bool alloc_ssl_data = false;
			if(reassemblyLink->existsRemainData(dataItem->getDirection())) {
				ssl_datalen = reassemblyLink->getRemainDataLength(dataItem->getDirection()) + dataItem->getDatalen();
				ssl_data = reassemblyLink->completeRemainData(dataItem->getDirection(), &ssl_datalen, dataItem->getAck(), dataItem->getSeq(), dataItem->getData(), dataItem->getDatalen());
				alloc_ssl_data = true;
			} else {
				ssl_data = dataItem->getData();
				ssl_datalen = dataItem->getDatalen();
			}
			u_int32_t ssl_data_offset = 0;
			while(ssl_data_offset < ssl_datalen &&
			      ssl_datalen - ssl_data_offset >= 5) {
				SslHeader header(ssl_data + ssl_data_offset, ssl_datalen - ssl_data_offset);
				if(header.isOk() && header.length && (u_int32_t)header.length + header.getDataOffsetLength() <= ssl_datalen - ssl_data_offset) {
					if(debugStream) {
						(*debugStream)
							<< "SSL HEADER "
							<< "content type: " << (int)header.content_type << " / "
							<< "version: " << hex << header.version << dec << " / "
							<< "length: " << header.length
							<< endl;
					}
					vector<string> rslt_decrypt_part;
					if(opt_enable_ssl == 10) {
						#if defined(HAVE_SSL_WS)
						decrypt_ssl(&rslt_decrypt_part, (char*)(ssl_data + ssl_data_offset), header.length + header.getDataOffsetLength(), htonl(_ip_src), htonl(_ip_dst), _port_src, _port_dst);
						#endif
					} else {
						decrypt_ssl_dssl(&rslt_decrypt_part, (char*)(ssl_data + ssl_data_offset), header.length + header.getDataOffsetLength(), _ip_src, _ip_dst, _port_src, _port_dst, dataItem->getTime(),
								 pass == 1);
					}
					if(rslt_decrypt_part.size()) {
						for(size_t i = 0; i < rslt_decrypt_part.size(); i++) {
							rslt_decrypt.push_back(rslt_decrypt_part[i]);
						}
					}
					ssl_data_offset += header.length + header.getDataOffsetLength();
				} else {
					break;
				}
			}
			if(pass == 0) {
				bool ok = false;
				if(reassemblyLink->existsRemainData(dataItem->getDirection()) &&
				   !ssl_data_offset &&
				   (!checkOkSslHeader(dataItem->getData(), dataItem->getDatalen()) || 
				    _checkOkSslData(dataItem->getData(), dataItem->getDatalen()))) {
					// next pass with ignore remainData
					reassemblyLink->clearRemainData(dataItem->getDirection());
					if(debugStream) {
						(*debugStream) << "SKIP REMAIN DATA" << endl;
					}
				} else {
					if(ssl_data_offset < ssl_datalen) {
						reassemblyLink->clearRemainData(dataItem->getDirection());
						reassemblyLink->addRemainData(dataItem->getDirection(), dataItem->getAck(), dataItem->getSeq(), ssl_data + ssl_data_offset, ssl_datalen - ssl_data_offset, dataItem->getTime().tv_sec);
						if(debugStream) {
							(*debugStream) << "REMAIN DATA LENGTH: " << ssl_datalen - ssl_data_offset << endl;
						}
					} else {
						reassemblyLink->clearRemainData(dataItem->getDirection());
					}
					ok = true;
				}
				if(alloc_ssl_data) {
					delete [] ssl_data;
				}
				if(ok) {
					break;
				}
			}
		}
		*/
		if(rslt_decrypt.size() == 1 && rslt_decrypt[0].length() == 1) {
			sStreamId sid(_ip_src, _port_src, _ip_dst, _port_dst);
			if(!reassemblyBuffer.existsStream(&sid)) {
				incomplete_prev_rslt_decrypt[sid] = rslt_decrypt[0];
				continue;
			}
		}
		for(size_t i = 0; i < rslt_decrypt.size(); i++) {
			if(debugStream) {
				string out(rslt_decrypt[i], 0,100);
				std::replace(out.begin(), out.end(), '\n', ' ');
				std::replace(out.begin(), out.end(), '\r', ' ');
				if(out.length()) {
					(*debugStream) << "TS: " << dataItem->getTime().tv_sec << "." << dataItem->getTime().tv_usec << " " << _ip_src.getString() << " -> " << _ip_dst.getString() << " SIP " << rslt_decrypt[i].length() << " " << out << endl;
				}
				++this->counterDecryptData;
				(*debugStream) << "DECRYPT DATA " << this->counterDecryptData << " : " << rslt_decrypt[i] << endl;
			}
			if(!ethHeader || !ethHeaderLength) {
				if(dlt == DLT_RAW) {
					ethHeader = NULL;
					ethHeaderLength = 0;
				} else {
					continue;
				}
			}
			string dataComb;
			int dataCombUse = 0;
			if(i < rslt_decrypt.size() - 1 && rslt_decrypt[i].length() == 1) {
				dataComb = rslt_decrypt[i] + rslt_decrypt[i + 1];
				if(check_sip((char*)dataComb.c_str(), dataComb.length(), NULL, true) ||
				   check_websocket((char*)dataComb.c_str(), dataComb.length(), cWebSocketHeader::_chdst_na, true)) {
					dataCombUse = true;
				}
			} else if(i == 0 && incomplete_prev_rslt_decrypt.size()) {
				sStreamId sid(_ip_src, _port_src, _ip_dst, _port_dst);
				map<sStreamId, string>::iterator iter = incomplete_prev_rslt_decrypt.find(sid);
				if(iter != incomplete_prev_rslt_decrypt.end()) {
					dataComb = iter->second + rslt_decrypt[0];
					if(check_sip((char*)dataComb.c_str(), dataComb.length(), NULL, true) ||
					   check_websocket((char*)dataComb.c_str(), dataComb.length(), cWebSocketHeader::_chdst_na, true)) {
						dataCombUse = 2;
					}
					incomplete_prev_rslt_decrypt.erase(iter);
				}
			}
			u_char *data = NULL;
			unsigned dataLength = 0;
			ReassemblyBuffer::eType dataType = ReassemblyBuffer::_na;
			if(dataCombUse) {
				data = (u_char*)dataComb.c_str();
				dataLength = dataComb.size();
				if(dataCombUse != 2) {
					++i;
				}
			} else {
				data = (u_char*)rslt_decrypt[i].c_str();
				dataLength = rslt_decrypt[i].size();
			}
			/* diagnosis of bad length websocket data
			if(check_websocket(data, dataLength, cWebSocketHeader::_chdst_na) &&
			   !check_websocket(data, dataLength, cWebSocketHeader::_chdst_strict)) {
				print_websocket_check((char*)data, dataLength);
			}
			*/
			list<ReassemblyBuffer::sDataRslt> dataRslt;
			reassemblyBuffer.cleanup(dataItem->getTime(), &dataRslt);
			if(dataRslt.size()) {
				for(list<ReassemblyBuffer::sDataRslt>::iterator iter = dataRslt.begin(); iter != dataRslt.end(); iter++) {
					processPacket(&(*iter));
				}
				dataRslt.clear();
			}
			u_int32_t ws_offset = 0;
			if(!reassemblyBuffer.existsStream(_ip_src, _port_src, _ip_dst, _port_dst)) {
				ws_offset = processWebSocketFrames(ethHeader, ethHeaderLength,
								   data, dataLength,
								   _ip_src, _ip_dst, _port_src, _port_dst,
								   dataItem->getTime(), dataItem->getAck(), dataItem->getSeq(),
								   handle_index, dlt, sensor_id, sensor_ip, pid);
				if(ws_offset > 0) {
					if(ws_offset == dataLength ||
					   (dataLength - ws_offset <= 1 && !check_websocket_first_byte(data + ws_offset, dataLength - ws_offset, true))) {
						continue;
					}
					data += ws_offset;
					dataLength -= ws_offset;
				}
			}
			if(check_websocket(data, dataLength, cWebSocketHeader::_chdst_ge_limit, true)) {
				dataType = ReassemblyBuffer::_websocket;
			} else if(check_websocket(data, dataLength, cWebSocketHeader::_chdst_na, true) || 
				  (dataLength < websocket_header_length((char*)data, dataLength) && check_websocket_first_byte(data, dataLength, true))) {
				dataType = ReassemblyBuffer::_websocket_incomplete;
			} else if(check_sip((char*)data, dataLength, NULL, false)) {
				if(TcpReassemblySip::_checkSip(data, dataLength, TcpReassemblySip::_chssm_na)) {
					dataType = ReassemblyBuffer::_sip;
				} else {
					dataType = ReassemblyBuffer::_sip_incomplete;
				}
			}
			bool doProcessPacket = false;
			bool createStream = false;
			if(reassemblyBuffer.existsStream(_ip_src, _port_src, _ip_dst, _port_dst)) {
				doProcessPacket = true;
				createStream = false;
			} else {
				if(dataType == ReassemblyBuffer::_websocket_incomplete ||
				   dataType == ReassemblyBuffer::_sip_incomplete) {
					doProcessPacket = true;
					createStream = true;
				}
			}
			if(doProcessPacket) {
				reassemblyBuffer.processPacket(ethHeader, ethHeaderLength,
							       _ip_src, _port_src, _ip_dst, _port_dst,
							       dataType, data, dataLength, createStream, 
							       dataItem->getTime(), dataItem->getAck(), dataItem->getSeq() + ws_offset,
							       handle_index, dlt, sensor_id, sensor_ip, pid,
							       &dataRslt);
			}
			if(dataRslt.size()) {
				for(list<ReassemblyBuffer::sDataRslt>::iterator iter = dataRslt.begin(); iter != dataRslt.end(); iter++) {
					if(iter->type == ReassemblyBuffer::_websocket && iter->data && iter->dataLength) {
						u_int32_t rslt_ws_offset = processWebSocketFrames(iter->ethHeader, iter->ethHeaderLength,
												  iter->data, iter->dataLength,
												  iter->saddr, iter->daddr, iter->sport, iter->dport,
												  iter->time, iter->ack, iter->seq,
												  iter->handle_index, iter->dlt, iter->sensor_id, iter->sensor_ip, iter->pid);
						if(rslt_ws_offset > 0) {
							u_int32_t rem = iter->dataLength - rslt_ws_offset;
							u_char *rem_ptr = iter->data + rslt_ws_offset;
							if(rem > 0 &&
							   (check_websocket(rem_ptr, rem, cWebSocketHeader::_chdst_na, true) ||
							    (rem < websocket_header_length((char*)rem_ptr, rem) && check_websocket_first_byte(rem_ptr, rem, true)))) {
								list<ReassemblyBuffer::sDataRslt> tmpRslt;
								reassemblyBuffer.processPacket(iter->ethHeader, iter->ethHeaderLength,
											       iter->saddr, iter->sport, iter->daddr, iter->dport,
											       ReassemblyBuffer::_websocket_incomplete, rem_ptr, rem, true,
											       dataItem->getTime(), iter->ack, iter->seq + rslt_ws_offset,
											       iter->handle_index, iter->dlt, iter->sensor_id, iter->sensor_ip, iter->pid,
											       &tmpRslt);
							}
							if(iter->ethHeaderAlloc) delete [] iter->ethHeader;
							if(iter->dataAlloc) delete [] iter->data;
							continue;
						}
					}
					processPacket(&(*iter));
				}
			}
			if(!doProcessPacket) {
				processPacket(ethHeader, ethHeaderLength, false,
					      data, dataLength, dataType, false,
					      _ip_src, _ip_dst, _port_src, _port_dst,
					      dataItem->getTime(), dataItem->getAck(), dataItem->getSeq() + ws_offset,
					      handle_index, dlt, sensor_id, sensor_ip, pid);
			}
		}
	}
	delete data;
}
 
void SslData::printContentSummary() {
}

void SslData::destroyWebSocketInflate(vmIP ip_src, vmIP ip_dst, vmPort port_src, vmPort port_dst) {
	if(!is_terminating() &&
	   preProcessPacket[opt_t2_boost_direct_rtp ? PreProcessPacket::ppt_sip : PreProcessPacket::ppt_detach]) {
		list<ReassemblyBuffer::sDataRslt> dataRslt;
		reassemblyBuffer.cleanupStream(ip_src, port_src, ip_dst, port_dst, &dataRslt);
		reassemblyBuffer.cleanupStream(ip_dst, port_dst, ip_src, port_src, &dataRslt);
		if(dataRslt.size()) {
			for(list<ReassemblyBuffer::sDataRslt>::iterator iter = dataRslt.begin(); iter != dataRslt.end(); iter++) {
				processPacket(&(*iter));
			}
			flushBatch();
		}
	} else {
		reassemblyBuffer.cleanupStream(ip_src, port_src, ip_dst, port_dst);
		reassemblyBuffer.cleanupStream(ip_dst, port_dst, ip_src, port_src);
	}
	TcpReassemblyProcessData::destroyWebSocketInflate(ip_src, ip_dst, port_src, port_dst);
	clearUnencryptedSipState(ip_src, port_src, ip_dst, port_dst);
	if(!incomplete_prev_rslt_decrypt.empty()) {
		incomplete_prev_rslt_decrypt.erase(sStreamId(ip_src, port_src, ip_dst, port_dst));
		incomplete_prev_rslt_decrypt.erase(sStreamId(ip_dst, port_dst, ip_src, port_src));
	}
}

void SslData::flushBatch() {
	if(this->pushed_packet) {
		this->pushed_packet = false;
		PreProcessPacket *dst = preProcessPacket[opt_t2_boost_direct_rtp ?
							 PreProcessPacket::ppt_sip :
							 PreProcessPacket::ppt_detach];
		if(dst) {
			dst->push_batch();
		}
	}
}

void SslData::processPacket(u_char *ethHeader, unsigned ethHeaderLength, bool ethHeaderAlloc,
			    u_char *data, unsigned dataLength, ReassemblyBuffer::eType dataType, bool dataAlloc,
			    vmIP ip_src, vmIP ip_dst, vmPort port_src, vmPort port_dst,
			    timeval time, u_int32_t ack, u_int32_t seq,
			    u_int16_t handle_index, int dlt, int sensor_id, vmIP sensor_ip, sPacketInfoData pid) {
	if(dataType == ReassemblyBuffer::_websocket) {
		u_int32_t decompressedDataLength;
		u_char *decompressedData = decompressWebSocket(ip_src, ip_dst, port_src, port_dst, data, dataLength, &decompressedDataLength);
		if(decompressedData) {
			if(dataAlloc) {
				delete [] data;
			}
			data = decompressedData;
			dataLength = decompressedDataLength;
			dataAlloc = true;
		}
	}
	if(sverb.ssldecode) {
		hexdump(data, dataLength);
		cout << "--- begin ---" << endl;
		cout << ip_src.getString() << ":" << port_src.getString() << " -> "
		     << ip_dst.getString() << ":" << port_dst.getString() << endl;
		if(dataType == ReassemblyBuffer::_websocket) {
			cWebSocketHeader ws(data, dataLength);
			bool allocWsData;
			u_char *ws_data = ws.decodeData(&allocWsData);
			if(ws_data) {
				if(strncasestr((char*)ws_data, "Call-ID", ws.getDataLength())) {
					cout << string((char*)ws_data, ws.getDataLength()) << endl;
				}
				if(allocWsData) {
					delete [] ws_data;
				}
			}
		} else {
			if(strncasestr((char*)data, "Call-ID", dataLength)) {
				cout << string((char*)data, dataLength) << endl;
			}
		}
		cout << "--- end ---" << endl;
	}
	#if DEBUG_INVITE_TRACE
	if(dataLength > 6 && !memcmp(data, "INVITE", 6)) {
		string dump_data((char*)data, dataLength);
		find_and_replace(dump_data, CR_STR, CR_STR_ESC);
		find_and_replace(dump_data, LF_STR, LF_STR_ESC);
		static int c = 0;
		cout << " *** INVITE / SslData::processPacket " << (++c) << " " << port_src << "->" << port_dst << " : " << dump_data << endl;
	}
	#endif
	if(dataType == ReassemblyBuffer::_websocket) {
		pushTcpPacket(ethHeader, ethHeaderLength,
			      data, dataLength,
			      ip_src, ip_dst, port_src, port_dst,
			      time, ack, seq,
			      handle_index, dlt, sensor_id, sensor_ip, pid,
			      true);
	} else {
		pcap_pkthdr *udpHeader;
		u_char *udpPacket;
		createSimpleUdpDataPacket(ethHeaderLength, &udpHeader,  &udpPacket,
					  ethHeader, data, dataLength, 0,
					  ip_src, ip_dst, port_src, port_dst,
					  time.tv_sec, time.tv_usec);
		unsigned iphdrSize = ((iphdr2*)(udpPacket + ethHeaderLength))->get_hdr_size();
		unsigned dataOffset = ethHeaderLength + 
				      iphdrSize + 
				      sizeof(udphdr2);
		packet_flags pflags;
		pflags.init();
		pflags.set_ssl(true);
		preProcessPacket[opt_t2_boost_direct_rtp ?
				  PreProcessPacket::ppt_sip :
				  PreProcessPacket::ppt_detach]->push_packet(
			#if USE_PACKET_NUMBER
			0,
			#endif
			ip_src, port_src, ip_dst, port_dst, 
			dataLength, dataOffset,
			handle_index, udpHeader, udpPacket, _t_packet_alloc_header_std, 
			pflags, (iphdr2*)(udpPacket + ethHeaderLength), (iphdr2*)(udpPacket + ethHeaderLength),
			NULL, 0, dlt, sensor_id, sensor_ip, pid,
			false);
		this->pushed_packet = true;
	}
	if(sverb.ssl_stats) {
		ssl_stats_add_delay_processPacket(getTimeUS(time));
	}
	if(ethHeaderAlloc) {
		delete [] ethHeader;
	}
	if(dataAlloc) {
		delete [] data;
	}
}

static bool isWebSocketControlFrame(u_char *data, u_int32_t datalen, u_int32_t *frame_len) {
	if(!data || datalen < sizeof(cWebSocketHeader::sFixHeader)) {
		return(false);
	}
	cWebSocketHeader ws(data, datalen);
	if(!ws.isHeaderSizeOk() || !ws.isDataSizeOk(cWebSocketHeader::_chdst_ge_unlimited)) {
		return(false);
	}
	if(!ws.getFixHeader()->fin || ws.getFixHeader()->res ||
	   ws.getFixHeader()->opcode < 0x08 || ws.getFixHeader()->opcode > 0x0A ||
	   ws.getDataLength() > 125) {
		return(false);
	}
	u_int32_t len = ws.getHeaderLength() + (u_int32_t)ws.getDataLength();
	if(!len || len > datalen) {
		return(false);
	}
	if(frame_len) {
		*frame_len = len;
	}
	return(true);
}

u_int32_t SslData::processWebSocketFrames(u_char *ethHeader, unsigned ethHeaderLength,
					  u_char *data, unsigned dataLength,
					  vmIP ip_src, vmIP ip_dst, vmPort port_src, vmPort port_dst,
					  timeval time, u_int32_t ack, u_int32_t seq,
					  u_int16_t handle_index, int dlt, int sensor_id, vmIP sensor_ip, sPacketInfoData pid) {
	u_int32_t ws_offset = 0;
	while(ws_offset < dataLength) {
		u_char *cur = data + ws_offset;
		u_int32_t cur_len = dataLength - ws_offset;
		u_int32_t ctrl_len = 0;
		if(check_websocket(cur, cur_len, cWebSocketHeader::_chdst_ge_unlimited, true)) {
			cWebSocketHeader ws(cur, cur_len);
			u_int64_t frame_len = ws.getHeaderLength() + ws.getDataLength();
			if(!frame_len || frame_len > cur_len) {
				break;
			}
			processPacket(ethHeader, ethHeaderLength, false,
				      cur, (unsigned)frame_len, ReassemblyBuffer::_websocket, false,
				      ip_src, ip_dst, port_src, port_dst,
				      time, ack, seq + ws_offset,
				      handle_index, dlt, sensor_id, sensor_ip, pid);
			ws_offset += (u_int32_t)frame_len;
		} else if(isWebSocketControlFrame(cur, cur_len, &ctrl_len) &&
			  (ws_offset > 0 || (ctrl_len < cur_len && is_websocket_candidate_byte(cur[ctrl_len])))) {
			ws_offset += ctrl_len;
		} else {
			break;
		}
	}
	return(ws_offset);
}

static bool isWebSocketCrlfKeepalive(u_char *data, u_int32_t frame_len) {
	cWebSocketHeader ws(data, frame_len);
	if(!ws.isHeaderSizeOk() || !ws.isDataSizeOk(cWebSocketHeader::_chdst_ge_unlimited)) {
		return(false);
	}
	u_int64_t payload_len = ws.getDataLength();
	if(!payload_len || payload_len > 64) {
		return(false);
	}
	bool alloc_ws = false;
	u_char *ws_data = ws.decodeData(&alloc_ws);
	if(!ws_data) {
		return(false);
	}
	bool only_crlf = true;
	for(u_int64_t i = 0; i < payload_len; i++) {
		if(ws_data[i] != '\r' && ws_data[i] != '\n') {
			only_crlf = false;
			break;
		}
	}
	if(alloc_ws) {
		delete [] ws_data;
	}
	return(only_crlf);
}

static bool checkHttpWebSocketUpgrade(u_char *data, u_int32_t datalen, u_int32_t *http_len) {
	if(!data || datalen < 16) {
		return(false);
	}
	if(memcmp(data, "GET ", 4) != 0 &&
	   memcmp(data, "HTTP/1.1 101", 12) != 0) {
		return(false);
	}
	u_char *end_hdr = (u_char*)memmem(data, min(datalen, 8192u), "\r\n\r\n", 4);
	if(!end_hdr) {
		return(false);
	}
	u_int32_t hdr_len = (u_int32_t)(end_hdr - data) + 4;
	if(!strncasestr((char*)data, "upgrade:", hdr_len) ||
	   !strncasestr((char*)data, "websocket", hdr_len)) {
		return(false);
	}
	if(http_len) {
		*http_len = hdr_len;
	}
	return(true);
}

static bool isSipStartPrefix(u_char *data, u_int32_t len, bool require_full_prefix) {
	if(!data || !len) {
		return(false);
	}
	int sip_r = check_sip_start(data, len);
	if(sip_r < 0) {
		return(false);
	}
	if(sip_r == 0) {
		return(!require_full_prefix || (len >= 8 && data[0] == 'S' && data[1] == 'I'));
	}
	for(u_int32_t i = 0; i < len; i++) {
		if(data[i] < 0x20 || data[i] > 0x7E) {
			return(false);
		}
	}
	return(true);
}

static bool hasFollowingValidWsDataFrame(u_char *data, u_int32_t datalen, u_int32_t start_off, bool has_ws_ctx) {
	u_int32_t look = start_off;
	u_int32_t next_ctrl = 0;
	while(look < datalen && isWebSocketControlFrame(data + look, datalen - look, &next_ctrl)) {
		look += next_ctrl;
	}
	if(look >= datalen) {
		return(false);
	}
	u_char *next = data + look;
	u_int32_t next_len = datalen - look;
	if(next[0] == 0x81 && check_websocket(next, next_len, cWebSocketHeader::_chdst_ge_unlimited, false)) {
		cWebSocketHeader ws(next, next_len);
		u_int32_t flen = ws.getHeaderLength() + (u_int32_t)ws.getDataLength();
		return(flen > 0 && flen <= next_len &&
		       (TcpReassemblySip::checkSip(next, (int)flen, TcpReassemblySip::_chssm_na) > 0 ||
			isWebSocketCrlfKeepalive(next, flen)));
	}
	if(next[0] == 0xC1 && check_websocket(next, next_len, cWebSocketHeader::_chdst_ge_unlimited, true)) {
		cWebSocketHeader ws(next, next_len);
		u_int32_t flen = ws.getHeaderLength() + (u_int32_t)ws.getDataLength();
		if(flen > 0 && flen <= next_len) {
			if(has_ws_ctx) {
				return(true);
			}
			cWebSocketInflate test_inflate;
			u_int32_t test_len = 0;
			u_char *test_dec = test_inflate.decompressFrame(next, flen, &test_len);
			if(test_dec) {
				bool ok = (TcpReassemblySip::checkSip(test_dec, (int)test_len, TcpReassemblySip::_chssm_na) > 0) ||
					  isWebSocketCrlfKeepalive(test_dec, test_len);
				delete [] test_dec;
				return(ok);
			}
		}
	}
	return(false);
}

void SslData::pushTcpPacket(u_char *ethHeader, unsigned ethHeaderLength,
			    u_char *data, unsigned dataLength,
			    vmIP ip_src, vmIP ip_dst, vmPort port_src, vmPort port_dst,
			    timeval time, u_int32_t ack, u_int32_t seq,
			    u_int16_t handle_index, int dlt, int sensor_id, vmIP sensor_ip, sPacketInfoData pid,
			    bool is_ssl) {
	if(!ethHeader || !ethHeaderLength) {
		if(dlt == DLT_RAW) {
			ethHeader = NULL;
			ethHeaderLength = 0;
		} else {
			return;
		}
	}
	pcap_pkthdr *tcpHeader;
	u_char *tcpPacket;
	createSimpleTcpDataPacket(ethHeaderLength, &tcpHeader, &tcpPacket,
				  ethHeader, data, dataLength, 0,
				  ip_src, ip_dst, port_src, port_dst,
				  seq, ack, 0,
				  time.tv_sec, time.tv_usec, dlt);
	unsigned iphdrSize = ((iphdr2*)(tcpPacket + ethHeaderLength))->get_hdr_size();
	unsigned dataOffset = ethHeaderLength +
			      iphdrSize +
			      ((tcphdr2*)(tcpPacket + ethHeaderLength + iphdrSize))->doff * 4;
	packet_flags pflags;
	pflags.init();
	pflags.set_tcp(2);
	if(is_ssl) {
		pflags.set_ssl(true);
	} else {
		pflags.set_ssl_redir_unencr_sip(true);
	}
	preProcessPacket[opt_t2_boost_direct_rtp ?
			  PreProcessPacket::ppt_sip :
			  PreProcessPacket::ppt_detach]->push_packet(
		#if USE_PACKET_NUMBER
		0,
		#endif
		ip_src, port_src, ip_dst, port_dst,
		dataLength, dataOffset,
		handle_index, tcpHeader, tcpPacket, _t_packet_alloc_header_std,
		pflags, (iphdr2*)(tcpPacket + ethHeaderLength), (iphdr2*)(tcpPacket + ethHeaderLength),
		NULL, 0, dlt, sensor_id, sensor_ip, pid,
		false);
	this->pushed_packet = true;
}

void SslData::pushUnencryptedSipPacket(u_char *data, u_int32_t dataLength, u_int32_t msg_pos,
				       vmIP ip_src, vmIP ip_dst, vmPort port_src, vmPort port_dst,
				       const sUnencryptedSipRemain *remain, size_t orig_remain_len,
				       u_int32_t base_seq, TcpReassemblyDataItem *dataItem,
				       u_char *ethHeader, u_int32_t ethHeaderLength,
				       u_int16_t handle_index, int dlt, int sensor_id, vmIP sensor_ip, sPacketInfoData pid) {
	if(remain && msg_pos < orig_remain_len) {
		pushTcpPacket(remain->ethHeader.empty() ? NULL : (u_char*)remain->ethHeader.data(),
			      remain->ethHeader.size(),
			      data, dataLength,
			      ip_src, ip_dst, port_src, port_dst,
			      remain->time, remain->ack, (u_int32_t)(base_seq + msg_pos),
			      remain->handle_index, remain->dlt, remain->sensor_id, remain->sensor_ip, remain->pid,
			      false);
	} else {
		pushTcpPacket(ethHeader, ethHeaderLength,
			      data, dataLength,
			      ip_src, ip_dst, port_src, port_dst,
			      dataItem->getTime(), dataItem->getAck(), (u_int32_t)(base_seq + msg_pos),
			      handle_index, dlt, sensor_id, sensor_ip, pid,
			      false);
	}
}

bool SslData::isUnencryptedWsStream(vmIP ip_src, vmPort port_src, vmIP ip_dst, vmPort port_dst) {
	return(!unencrypted_ws_streams.empty() &&
	       unencrypted_ws_streams.find(sStreamId(ip_src, port_src, ip_dst, port_dst)) != unencrypted_ws_streams.end());
}

void SslData::markUnencryptedWsStream(vmIP ip_src, vmPort port_src, vmIP ip_dst, vmPort port_dst, time_t now_sec, TcpReassemblyLink *reassemblyLink) {
	sStreamId id_fwd(ip_src, port_src, ip_dst, port_dst);
	sStreamId id_rev(ip_dst, port_dst, ip_src, port_src);
	unencrypted_ws_streams[id_fwd] = now_sec;
	unencrypted_ws_streams[id_rev] = now_sec;
	reassemblyLink->setHasUnencryptedSipState(true);
	if(!unencrypted_ws_inflate.empty()) {
		map<sStreamId, sUnencryptedWsInflate>::iterator iter = unencrypted_ws_inflate.find(id_fwd);
		if(iter != unencrypted_ws_inflate.end()) {
			iter->second.last_sec = now_sec;
		}
		iter = unencrypted_ws_inflate.find(id_rev);
		if(iter != unencrypted_ws_inflate.end()) {
			iter->second.last_sec = now_sec;
		}
	}
}

bool SslData::existsUnencryptedWsInflate(vmIP ip_src, vmPort port_src, vmIP ip_dst, vmPort port_dst) {
	if(unencrypted_ws_inflate.empty()) {
		return(false);
	}
	for(int i = 0; i < 2; i++) {
		sStreamId id = i == 0 ?
			sStreamId(ip_src, port_src, ip_dst, port_dst) :
			sStreamId(ip_dst, port_dst, ip_src, port_src);
		map<sStreamId, sUnencryptedWsInflate>::iterator iter = unencrypted_ws_inflate.find(id);
		if(iter != unencrypted_ws_inflate.end() &&
		   iter->second.inflate &&
		   iter->second.inflate->existsContext()) {
			return(true);
		}
	}
	return(false);
}

u_char *SslData::decompressUnencryptedWebSocket(vmIP ip_src, vmPort port_src, vmIP ip_dst, vmPort port_dst,
						u_char *data, u_int32_t datalen, u_int32_t *rslt_datalen,
						u_int32_t seq, time_t now_sec, TcpReassemblyLink *reassemblyLink) {
	if(!check_websocket(data, datalen, cWebSocketHeader::_chdst_ge_unlimited, true) ||
	   !cWebSocketHeader(data, datalen).isCompressed()) {
		return(NULL);
	}
	sStreamId id(ip_src, port_src, ip_dst, port_dst);
	sUnencryptedWsInflate *inflateStream;
	map<sStreamId, sUnencryptedWsInflate>::iterator iter = unencrypted_ws_inflate.find(id);
	if(iter == unencrypted_ws_inflate.end()) {
		inflateStream = &unencrypted_ws_inflate[id];
		inflateStream->inflate = new FILE_LINE(0) cWebSocketInflate;
		inflateStream->next_seq = 0;
		inflateStream->has_next_seq = false;
		inflateStream->last_sec = now_sec;
		reassemblyLink->setHasUnencryptedSipState(true);
	} else {
		inflateStream = &iter->second;
		if(inflateStream->has_next_seq &&
		   seq != inflateStream->next_seq &&
		   (u_int32_t)(inflateStream->next_seq - seq) <= WEBSOCKET_INFLATE_RETRANSMISSION_MAX_DISTANCE) {
			return(NULL);
		}
	}
	inflateStream->next_seq = (u_int32_t)(seq + datalen);
	inflateStream->has_next_seq = true;
	inflateStream->last_sec = now_sec;
	return(inflateStream->inflate->decompressFrame(data, datalen, rslt_datalen));
}

void SslData::eraseUnencryptedWsInflate(vmIP ip_src, vmPort port_src, vmIP ip_dst, vmPort port_dst) {
	if(unencrypted_ws_inflate.empty()) {
		return;
	}
	for(int i = 0; i < 2; i++) {
		sStreamId id = i == 0 ?
			sStreamId(ip_src, port_src, ip_dst, port_dst) :
			sStreamId(ip_dst, port_dst, ip_src, port_src);
		map<sStreamId, sUnencryptedWsInflate>::iterator iter = unencrypted_ws_inflate.find(id);
		if(iter != unencrypted_ws_inflate.end()) {
			delete iter->second.inflate;
			unencrypted_ws_inflate.erase(iter);
		}
	}
}

void SslData::clearUnencryptedSipState(vmIP ip_src, vmPort port_src, vmIP ip_dst, vmPort port_dst) {
	if(unencrypted_sip_remain.empty() && unencrypted_ws_streams.empty() && unencrypted_ws_inflate.empty()) {
		return;
	}
	sStreamId id_fwd(ip_src, port_src, ip_dst, port_dst);
	sStreamId id_rev(ip_dst, port_dst, ip_src, port_src);
	if(!unencrypted_sip_remain.empty()) {
		unencrypted_sip_remain.erase(id_fwd);
		unencrypted_sip_remain.erase(id_rev);
	}
	if(!unencrypted_ws_streams.empty()) {
		unencrypted_ws_streams.erase(id_fwd);
		unencrypted_ws_streams.erase(id_rev);
	}
	eraseUnencryptedWsInflate(ip_src, port_src, ip_dst, port_dst);
}

bool SslData::canBeIncompleteUnencryptedSip(u_char *cur, u_int32_t rem_len, bool is_ws_stream, bool has_ws_ctx, bool allow_short_prefix, int known_sip) {
	static const u_int64_t UNENCRYPTED_SIP_REMAIN_MAX_LEN = 65536;
	if(!cur || !rem_len || rem_len > UNENCRYPTED_SIP_REMAIN_MAX_LEN) {
		return(false);
	}
	if(cur[0] == 0xC1) {
		if(!is_ws_stream && !has_ws_ctx) {
			return(false);
		}
		if(rem_len < websocket_header_length((char*)cur, rem_len)) {
			return(true);
		}
		cWebSocketHeader ws(cur, rem_len);
		if(ws.isHeaderSizeOk()) {
			u_int64_t data_len = ws.getDataLength();
			if(data_len <= UNENCRYPTED_SIP_REMAIN_MAX_LEN) {
				u_int64_t total_len = (u_int64_t)ws.getHeaderLength() + data_len;
				return(total_len > rem_len && total_len <= UNENCRYPTED_SIP_REMAIN_MAX_LEN);
			}
		}
		return(false);
	}
	if(cur[0] == 0x81) {
		if(rem_len < websocket_header_length((char*)cur, rem_len)) {
			return(is_ws_stream);
		}
		cWebSocketHeader ws(cur, rem_len);
		if(ws.isHeaderSizeOk()) {
			u_int64_t data_len = ws.getDataLength();
			if(data_len <= UNENCRYPTED_SIP_REMAIN_MAX_LEN) {
				u_int64_t total_len = (u_int64_t)ws.getHeaderLength() + data_len;
				if(total_len > rem_len && total_len <= UNENCRYPTED_SIP_REMAIN_MAX_LEN) {
					return(is_ws_stream || (rem_len >= 11 && check_sip((char*)cur, rem_len, NULL, true)));
				}
			}
		}
		return(false);
	}
	if(is_ws_stream && cur[0] >= 0x88 && cur[0] <= 0x8A) {
		if(rem_len < websocket_header_length((char*)cur, rem_len)) {
			return(true);
		}
		cWebSocketHeader ws(cur, rem_len);
		if(ws.isHeaderSizeOk() && ws.getDataLength() <= 125) {
			u_int64_t total_len = (u_int64_t)ws.getHeaderLength() + ws.getDataLength();
			return(total_len > rem_len);
		}
		return(false);
	}
	if(rem_len >= 11 &&
	   (known_sip == 1 || (known_sip < 0 && check_sip((char*)cur, rem_len, NULL, true)))) {
		bool existsContentLength = false;
		u_int32_t contentLength = 0;
		int hdrTotalLen = 0;
		int hdrRslt = TcpReassemblySip::parseSipHeader(cur, (int)rem_len, existsContentLength, contentLength, hdrTotalLen);
		if(hdrRslt == 0) {
			return(true);
		}
		if(hdrRslt > 0) {
			u_int64_t sip_total = (u_int64_t)hdrTotalLen + (u_int64_t)contentLength;
			return(sip_total > (u_int64_t)rem_len && sip_total <= UNENCRYPTED_SIP_REMAIN_MAX_LEN);
		}
		return(false);
	}
	if(rem_len < 11 && isSipStartPrefix(cur, rem_len, !allow_short_prefix)) {
		return(true);
	}
	return(false);
}

bool SslData::processUnencryptedSip(vmIP ip_src, vmIP ip_dst, vmPort port_src, vmPort port_dst,
				    TcpReassemblyDataItem *dataItem,
				    u_char *ethHeader, u_int32_t ethHeaderLength,
				    u_int16_t handle_index, int dlt, int sensor_id, vmIP sensor_ip, sPacketInfoData pid,
				    TcpReassemblyLink *reassemblyLink) {
	static const size_t UNENCRYPTED_SIP_REMAIN_MAX_LEN = 65536;
	time_t now_sec = dataItem->getTime().tv_sec;
	bool has_link_state = reassemblyLink->getHasUnencryptedSipState();
	sStreamId stream_id(ip_src, port_src, ip_dst, port_dst);
	map<sStreamId, sUnencryptedSipRemain>::iterator remain_iter = unencrypted_sip_remain.end();
	bool has_remain = false;
	if(has_link_state && !unencrypted_sip_remain.empty()) {
		remain_iter = unencrypted_sip_remain.find(stream_id);
		has_remain = (remain_iter != unencrypted_sip_remain.end());
	}
	u_char *append_data = dataItem->getData();
	u_int32_t append_len = dataItem->getDatalen();
	if(has_remain) {
		if(now_sec > remain_iter->second.time.tv_sec + 10) {
			unencrypted_sip_remain.erase(remain_iter);
			has_remain = false;
		} else {
			u_int32_t expected_seq = (u_int32_t)(remain_iter->second.seq + remain_iter->second.data.size());
			if(dataItem->getSeq() != expected_seq) {
				u_int32_t behind = (u_int32_t)(expected_seq - dataItem->getSeq());
				if(behind > 0 && behind <= UNENCRYPTED_SIP_REMAIN_MAX_LEN) {
					if(append_len <= behind) {
						return(true);
					}
					append_data += behind;
					append_len -= behind;
					if(remain_iter->second.data.size() + append_len > UNENCRYPTED_SIP_REMAIN_MAX_LEN) {
						unencrypted_sip_remain.erase(remain_iter);
						has_remain = false;
						append_data = dataItem->getData();
						append_len = dataItem->getDatalen();
					}
				} else {
					unencrypted_sip_remain.erase(remain_iter);
					has_remain = false;
				}
			} else if(remain_iter->second.data.size() + append_len > UNENCRYPTED_SIP_REMAIN_MAX_LEN) {
				unencrypted_sip_remain.erase(remain_iter);
				has_remain = false;
			}
		}
	}
	if(!has_remain && SslHeader(dataItem->getData(), dataItem->getDatalen()).header_version == 1) {
		if(has_link_state) {
			clearUnencryptedSipState(ip_src, port_src, ip_dst, port_dst);
			reassemblyLink->setHasUnencryptedSipState(false);
		}
		return(false);
	}
	size_t orig_remain_len = 0;
	u_int32_t base_seq = dataItem->getSeq();
	u_char *work_data = dataItem->getData();
	u_int32_t work_len = dataItem->getDatalen();
	const sUnencryptedSipRemain *remain_ptr = NULL;
	if(has_remain) {
		orig_remain_len = remain_iter->second.data.size();
		base_seq = remain_iter->second.seq;
		remain_iter->second.data.append((char*)append_data, append_len);
		work_data = (u_char*)remain_iter->second.data.data();
		work_len = remain_iter->second.data.size();
		remain_ptr = &remain_iter->second;
	}
	bool is_ws_stream = has_link_state && isUnencryptedWsStream(ip_src, port_src, ip_dst, port_dst);
	bool has_ws_ctx = has_link_state && existsUnencryptedWsInflate(ip_src, port_src, ip_dst, port_dst);
	u_int32_t pos = 0;
	unsigned dispatched = 0;
	unsigned consumed_meta = 0;
	int cur_sip = -1;
	while(pos < work_len) {
		while(pos < work_len && (work_data[pos] == '\r' || work_data[pos] == '\n')) {
			++pos;
		}
		if(pos == work_len) {
			break;
		}
		cur_sip = -1;
		u_char *cur = work_data + pos;
		u_int32_t cur_len = work_len - pos;
		if(cur_len > (u_int32_t)INT_MAX) {
			break;
		}
		u_int32_t http_len = 0;
		u_int32_t ctrl_len = 0;
		if(checkHttpWebSocketUpgrade(cur, cur_len, &http_len)) {
			if(memcmp(cur, "GET ", 4) == 0) {
				eraseUnencryptedWsInflate(ip_src, port_src, ip_dst, port_dst);
				has_ws_ctx = false;
			}
			markUnencryptedWsStream(ip_src, port_src, ip_dst, port_dst, now_sec, reassemblyLink);
			is_ws_stream = true;
			++consumed_meta;
			pos += http_len;
			continue;
		} else if(cur[0] == 0xC1 &&
			  check_websocket(cur, cur_len, cWebSocketHeader::_chdst_ge_unlimited, true)) {
			cWebSocketHeader ws(cur, cur_len);
			u_int32_t frame_len = ws.getHeaderLength() + (u_int32_t)ws.getDataLength();
			if(frame_len > 0 && frame_len <= cur_len) {
				bool should_decompress = has_ws_ctx || is_ws_stream;
				if(!should_decompress) {
					cWebSocketInflate test_inflate;
					u_int32_t test_len = 0;
					u_char *test_dec = test_inflate.decompressFrame(cur, frame_len, &test_len);
					if(test_dec) {
						should_decompress = (TcpReassemblySip::checkSip(test_dec, (int)test_len, TcpReassemblySip::_chssm_na) > 0) ||
								    isWebSocketCrlfKeepalive(test_dec, test_len);
						delete [] test_dec;
					}
				}
				if(should_decompress) {
					u_int32_t dec_len = 0;
					u_char *dec_data = decompressUnencryptedWebSocket(ip_src, port_src, ip_dst, port_dst, cur, frame_len, &dec_len, (u_int32_t)(base_seq + pos), now_sec, reassemblyLink);
					markUnencryptedWsStream(ip_src, port_src, ip_dst, port_dst, now_sec, reassemblyLink);
					is_ws_stream = true;
					has_ws_ctx = existsUnencryptedWsInflate(ip_src, port_src, ip_dst, port_dst);
					if(dec_data) {
						if(dec_len &&
						   !isWebSocketCrlfKeepalive(dec_data, dec_len) &&
						   TcpReassemblySip::checkSip(dec_data, (int)dec_len, TcpReassemblySip::_chssm_na) > 0) {
							pushUnencryptedSipPacket(dec_data, dec_len, pos,
										 ip_src, ip_dst, port_src, port_dst,
										 remain_ptr, orig_remain_len,
										 base_seq, dataItem,
										 ethHeader, ethHeaderLength,
										 handle_index, dlt, sensor_id, sensor_ip, pid);
							++dispatched;
						} else {
							++consumed_meta;
						}
						delete [] dec_data;
					} else {
						++consumed_meta;
					}
					pos += frame_len;
					continue;
				}
			}
			break;
		} else if(cur[0] == 0x81 &&
			  check_websocket(cur, cur_len, cWebSocketHeader::_chdst_ge_unlimited, false)) {
			cWebSocketHeader ws(cur, cur_len);
			u_int32_t frame_len = ws.getHeaderLength() + (u_int32_t)ws.getDataLength();
			if(frame_len > 0 && frame_len <= cur_len) {
				if(isWebSocketCrlfKeepalive(cur, frame_len)) {
					if(is_ws_stream || has_remain || dispatched > 0 || consumed_meta > 0 ||
					   !reassemblyLink->existsRemainData(dataItem->getDirection())) {
						if(is_ws_stream) {
							markUnencryptedWsStream(ip_src, port_src, ip_dst, port_dst, now_sec, reassemblyLink);
						}
						++consumed_meta;
						pos += frame_len;
						continue;
					}
				} else if(TcpReassemblySip::checkSip(cur, (int)frame_len, TcpReassemblySip::_chssm_na) > 0) {
					markUnencryptedWsStream(ip_src, port_src, ip_dst, port_dst, now_sec, reassemblyLink);
					is_ws_stream = true;
					pushUnencryptedSipPacket(cur, frame_len, pos,
								 ip_src, ip_dst, port_src, port_dst,
								 remain_ptr, orig_remain_len,
								 base_seq, dataItem,
								 ethHeader, ethHeaderLength,
								 handle_index, dlt, sensor_id, sensor_ip, pid);
					++dispatched;
					pos += frame_len;
					continue;
				} else if(is_ws_stream) {
					markUnencryptedWsStream(ip_src, port_src, ip_dst, port_dst, now_sec, reassemblyLink);
					++consumed_meta;
					pos += frame_len;
					continue;
				}
			}
			break;
		} else if(isWebSocketControlFrame(cur, cur_len, &ctrl_len) &&
			  (is_ws_stream || has_remain || dispatched > 0 || consumed_meta > 0 ||
			   hasFollowingValidWsDataFrame(cur, cur_len, ctrl_len, has_ws_ctx))) {
			if(is_ws_stream && (cur[0] == 0x89 || cur[0] == 0x8A)) {
				markUnencryptedWsStream(ip_src, port_src, ip_dst, port_dst, now_sec, reassemblyLink);
			}
			++consumed_meta;
			pos += ctrl_len;
			continue;
		} else if(cur_len >= 11 &&
			  !check_websocket_first_byte(cur, cur_len, true)) {
			cur_sip = check_sip((char*)cur, cur_len, NULL, true) ? 1 : 0;
			if(cur_sip) {
				list<d_u_int32_t> offsets;
				int sip_used = 0;
				if(TcpReassemblySip::checkSip(cur, (int)cur_len, TcpReassemblySip::_chssm_na, &offsets, &sip_used) &&
				   !offsets.empty() && sip_used > 0 && (u_int32_t)sip_used <= cur_len) {
					for(list<d_u_int32_t>::iterator iter = offsets.begin(); iter != offsets.end(); ++iter) {
						if(iter->val[1] > 0 && iter->val[0] + iter->val[1] <= cur_len) {
							pushUnencryptedSipPacket(cur + iter->val[0], iter->val[1], pos + iter->val[0],
										 ip_src, ip_dst, port_src, port_dst,
										 remain_ptr, orig_remain_len,
										 base_seq, dataItem,
										 ethHeader, ethHeaderLength,
										 handle_index, dlt, sensor_id, sensor_ip, pid);
							++dispatched;
						}
					}
					pos += (u_int32_t)sip_used;
					continue;
				}
			}
			break;
		} else {
			break;
		}
	}
	while(pos < work_len && (work_data[pos] == '\r' || work_data[pos] == '\n')) {
		++pos;
		cur_sip = -1;
	}
	bool handled_any = (dispatched > 0 || consumed_meta > 0);
	if(pos == work_len) {
		if(has_remain) {
			unencrypted_sip_remain.erase(remain_iter);
		}
		if(handled_any || has_remain || is_ws_stream || !reassemblyLink->existsRemainData(dataItem->getDirection())) {
			return(true);
		}
		return(false);
	}
	u_char *cur = work_data + pos;
	u_int32_t rem_len = work_len - pos;
	bool keep_remain = (rem_len <= UNENCRYPTED_SIP_REMAIN_MAX_LEN) &&
			   canBeIncompleteUnencryptedSip(cur, rem_len, is_ws_stream, has_ws_ctx, handled_any || has_remain, cur_sip);
	if(keep_remain) {
		if(has_remain && !handled_any) {
			if(pos > 0) {
				remain_iter->second.data.erase(0, pos);
				remain_iter->second.seq = (u_int32_t)(base_seq + pos);
			}
		} else {
			string next_rem((char*)cur, rem_len);
			sUnencryptedSipRemain &rem = has_remain ? remain_iter->second : unencrypted_sip_remain[stream_id];
			reassemblyLink->setHasUnencryptedSipState(true);
			rem.data = next_rem;
			if(!has_remain || pos >= orig_remain_len) {
				rem.time = dataItem->getTime();
				rem.ack = dataItem->getAck();
				rem.seq = (u_int32_t)(base_seq + pos);
				if(ethHeader && ethHeaderLength) {
					rem.ethHeader.assign((char*)ethHeader, ethHeaderLength);
				} else {
					rem.ethHeader.clear();
				}
				rem.handle_index = handle_index;
				rem.dlt = dlt;
				rem.sensor_id = sensor_id;
				rem.sensor_ip = sensor_ip;
				rem.pid = pid;
			} else {
				rem.seq = (u_int32_t)(base_seq + pos);
			}
		}
		return(true);
	}
	if(has_remain) {
		unencrypted_sip_remain.erase(remain_iter);
	}
	return(handled_any);
}

void SslData::cleanupUnencryptedSipRemain(time_t now_sec) {
	if(now_sec <= 0 ||
	   (unencrypted_sip_remain.empty() && unencrypted_ws_streams.empty() && unencrypted_ws_inflate.empty())) {
		return;
	}
	if(last_cleanup_unencrypted_sip_remain &&
	   now_sec < last_cleanup_unencrypted_sip_remain + 5) {
		return;
	}
	last_cleanup_unencrypted_sip_remain = now_sec;
	for(map<sStreamId, sUnencryptedSipRemain>::iterator iter = unencrypted_sip_remain.begin(); iter != unencrypted_sip_remain.end(); ) {
		if(now_sec > iter->second.time.tv_sec + 10) {
			unencrypted_sip_remain.erase(iter++);
		} else {
			++iter;
		}
	}
	time_t ws_stream_timeout = max((time_t)opt_ssl_link_timeout, (time_t)WEBSOCKET_INFLATE_LINK_TIMEOUT);
	for(map<sStreamId, time_t>::iterator iter = unencrypted_ws_streams.begin(); iter != unencrypted_ws_streams.end(); ) {
		if(now_sec > iter->second + ws_stream_timeout) {
			unencrypted_ws_streams.erase(iter++);
		} else {
			++iter;
		}
	}
	for(map<sStreamId, sUnencryptedWsInflate>::iterator iter = unencrypted_ws_inflate.begin(); iter != unencrypted_ws_inflate.end(); ) {
		if(now_sec > iter->second.last_sec + ws_stream_timeout) {
			delete iter->second.inflate;
			unencrypted_ws_inflate.erase(iter++);
		} else {
			++iter;
		}
	}
}


bool checkOkSslData(u_char *data, u_int32_t datalen) {
	if(!data) {
		return(false);
	}
	u_int32_t offset = 0;
	u_int32_t len;
	while(offset < datalen &&
	      datalen - offset >= 5 &&
	      (len = _checkOkSslData(data + offset, datalen - offset)) > 0) {
		offset += len;
		if(offset == datalen) {
			return(true);
		}
	}
	return(false);
}

u_int32_t _checkOkSslData(u_char *data, u_int32_t datalen) {
	if(!data) {
		return(false);
	}
	SslData::SslHeader header(data, datalen);
	return(header.length && (u_int32_t)header.length + header.getDataOffsetLength() <= datalen ? header.length + header.getDataOffsetLength() : 0);
}

bool checkOkSslHeader(u_char *data, u_int32_t datalen) {
	if(!data || datalen < 5) {
		return(false);
	}
	SslData::SslHeader header(data, datalen);
	return(header.isOk());
}

bool checkOkSslUnencryptedSipData(u_char *data, u_int32_t datalen, int8_t strict_mode) {
	if(!data || !datalen || datalen > (u_int32_t)INT_MAX) {
		return(false);
	}
	while(datalen >= 1 && (data[0] == '\r' || data[0] == '\n')) {
		data += 1;
		datalen -= 1;
	}
	if(!datalen || !canStartUnencryptedSipNoState(data, datalen)) {
		return(false);
	}
	u_int32_t offset = 0;
	bool has_valid = false;
	u_int32_t http_len = 0;
	if(checkHttpWebSocketUpgrade(data, datalen, &http_len)) {
		offset = http_len;
		has_valid = true;
		if(offset == datalen) {
			return(true);
		}
	}
	if(is_websocket_candidate_byte(data[offset])) {
		while(offset < datalen) {
			u_char *p = data + offset;
			u_int32_t rem = datalen - offset;
			u_int32_t flen = 0;
			if(p[0] == 0x81 &&
			   check_websocket(p, rem, cWebSocketHeader::_chdst_ge_unlimited, false)) {
				cWebSocketHeader ws(p, rem);
				flen = ws.getHeaderLength() + (u_int32_t)ws.getDataLength();
				if(flen > 0 && flen <= rem &&
				   (TcpReassemblySip::checkSip(p, (int)flen, strict_mode) > 0 ||
				    isWebSocketCrlfKeepalive(p, flen))) {
					has_valid = true;
					offset += flen;
					continue;
				}
				break;
			} else if(p[0] == 0xC1 &&
				  check_websocket(p, rem, cWebSocketHeader::_chdst_ge_unlimited, true)) {
				cWebSocketHeader ws(p, rem);
				flen = ws.getHeaderLength() + (u_int32_t)ws.getDataLength();
				if(flen > 0 && flen <= rem) {
					has_valid = true;
					offset += flen;
					continue;
				}
				break;
			} else if(isWebSocketControlFrame(p, rem, &flen)) {
				offset += flen;
				continue;
			} else {
				break;
			}
		}
		return(has_valid && offset == datalen);
	}
	return(TcpReassemblySip::checkSip(data + offset, (int)(datalen - offset), strict_mode) > 0);
}


int isSslIpPort(vmIP sip, vmPort sport, vmIP dip, vmPort dport) {
	if(!ssl_portmatrix[sport] && !ssl_portmatrix[dport]) {
		return(0);
	}
	ssl_ipport_lock();
	if(ssl_ipport.size()) {
		if(ssl_ipport.find(vmIPport(dip, dport)) != ssl_ipport.end()) {
			ssl_ipport_unlock();
			return(1);
		}
		if(ssl_ipport.find(vmIPport(sip, sport)) != ssl_ipport.end()) {
			ssl_ipport_unlock();
			return(2);
		}
		if(opt_ssl_ipport_reverse_enable) {
			if(ssl_ipport.find(vmIPport(sip, dport)) != ssl_ipport.end()) {
				ssl_ipport_unlock();
				return(1);
			}
			if(ssl_ipport.find(vmIPport(dip, sport)) != ssl_ipport.end()) {
				ssl_ipport_unlock();
				return(2);
			}
		}
	}
	if(ssl_netport.size()) {
		for(map<vmIPmask_port, string>::iterator iter = ssl_netport.begin(); iter != ssl_netport.end(); iter++) {
			if(dport == iter->first.port) {
				if(check_ip(dip, iter->first.ip_mask) ||
				   (opt_ssl_ipport_reverse_enable && check_ip(sip, iter->first.ip_mask))) {
					ssl_ipport_unlock();
					return(1);
				}
			}
			if(sport == iter->first.port) {
				if(check_ip(sip, iter->first.ip_mask) ||
				   (opt_ssl_ipport_reverse_enable && check_ip(dip, iter->first.ip_mask))) {
					ssl_ipport_unlock();
					return(2);
				}
			}
		}
	}
	ssl_ipport_unlock();
	return(0);
}

int isSslIpPort_server_side(vmIP sip, vmPort /*sport*/, vmIP dip, vmPort dport) {
	if(!ssl_portmatrix[dport]) {
		return(0);
	}
	ssl_ipport_lock();
	if(ssl_ipport.size()) {
		if(ssl_ipport.find(vmIPport(dip, dport)) != ssl_ipport.end()) {
			ssl_ipport_unlock();
			return(1);
		}
		if(opt_ssl_ipport_reverse_enable) {
			if(ssl_ipport.find(vmIPport(sip, dport)) != ssl_ipport.end()) {
				ssl_ipport_unlock();
				return(1);
			}
		}
	}
	if(ssl_netport.size()) {
		for(map<vmIPmask_port, string>::iterator iter = ssl_netport.begin(); iter != ssl_netport.end(); iter++) {
			if(dport == iter->first.port) {
				if(check_ip(dip, iter->first.ip_mask) ||
				   (opt_ssl_ipport_reverse_enable && check_ip(sip, iter->first.ip_mask))) {
					ssl_ipport_unlock();
					return(1);
				}
			}
		}
	}
	ssl_ipport_unlock();
	return(0);
}

string sslIpPort_get_keyfile(vmIP sip, vmPort sport, vmIP dip, vmPort dport) {
	if(!ssl_portmatrix[sport] && !ssl_portmatrix[dport]) {
		return("");
	}
	ssl_ipport_lock();
	if(ssl_ipport.size()) {
		map<vmIPport, string>::iterator iter = ssl_ipport.find(vmIPport(dip, dport));
		if(iter != ssl_ipport.end()) {
			string rslt = iter->second;
			ssl_ipport_unlock();
			return(rslt);
		}
		iter = ssl_ipport.find(vmIPport(sip, sport));
		if(iter != ssl_ipport.end()) {
			string rslt = iter->second;
			ssl_ipport_unlock();
			return(rslt);
		}
		if(opt_ssl_ipport_reverse_enable) {
			iter = ssl_ipport.find(vmIPport(sip, dport));
			if(iter != ssl_ipport.end()) {
				string rslt = iter->second;
				ssl_ipport_unlock();
				return(rslt);
			}
			iter = ssl_ipport.find(vmIPport(dip, sport));
			if(iter != ssl_ipport.end()) {
				string rslt = iter->second;
				ssl_ipport_unlock();
				return(rslt);
			}
		}
	}
	if(ssl_netport.size()) {
		for(map<vmIPmask_port, string>::iterator iter = ssl_netport.begin(); iter != ssl_netport.end(); iter++) {
			if(dport == iter->first.port) {
				if(check_ip(dip, iter->first.ip_mask) ||
				   (opt_ssl_ipport_reverse_enable && check_ip(sip, iter->first.ip_mask))) {
					string rslt = iter->second;
					ssl_ipport_unlock();
					return(rslt);
				}
			}
			if(sport == iter->first.port) {
				if(check_ip(sip, iter->first.ip_mask) ||
				   (opt_ssl_ipport_reverse_enable && check_ip(dip, iter->first.ip_mask))) {
					string rslt = iter->second;
					ssl_ipport_unlock();
					return(rslt);
				}
			}
		}
	}
	ssl_ipport_unlock();
	return("");
}

void ssl_ipport_lock() {
	__SYNC_LOCK_USLEEP(ssl_ipport_sync, 10);
}

void ssl_ipport_unlock() {
	__SYNC_UNLOCK(ssl_ipport_sync);
}

string ssl_ipport_list() {
	string rslt;
	ssl_ipport_lock();
	if(ssl_ipport.size()) {
		for(map<vmIPport, string>::iterator iter = ssl_ipport.begin(); iter != ssl_ipport.end(); iter++) {
			rslt += iter->first.getString(true);
			if(!iter->second.empty()) {
				rslt += " " + iter->second;
			}
			rslt += "\n";
		}
	}
	if(ssl_netport.size()) {
		for(map<vmIPmask_port, string>::iterator iter = ssl_netport.begin(); iter != ssl_netport.end(); iter++) {
			rslt += iter->first.getString(true);
			if(!iter->second.empty()) {
				rslt += " " + iter->second;
			}
			rslt += "\n";
		}
	}
	ssl_ipport_unlock();
	return rslt;
}

bool ssl_ipport_set(const char *set) {
	return(ssl_ipport_add(set, true));
}

bool ssl_ipport_add(const char *add, bool clear) {
	unsigned counter_ok = 0;
	vector<string> add_list = split(add, split(",|;|\n", "|"), true);
	ssl_ipport_lock();
	if(clear) {
		ssl_ipport.clear();
		ssl_netport.clear();
	}
	for(unsigned i = 0; i < add_list.size(); i++) {
		vmIP ip;
		u_int16_t mask = 0;
		unsigned port = 0;
		string str;
		if(cConfigItem_net_port_str_map::parse(add_list[i].c_str(), ip, mask, port, str, true)) {
			if(port > 0) {
				if(mask || !ip.isSet()) {
					ssl_netport[vmIPmask_port(vmIPmask(ip, mask), port)] = str;
					++counter_ok;
				} else {
					ssl_ipport[vmIPport(ip, port)] = str;
					++counter_ok;
				}
			}
		}
	}
	if(clear || counter_ok > 0) {
		fill_ssl_portmatrix(false);
	}
	ssl_ipport_unlock();
	return(counter_ok > 0);
}

bool ssl_ipport_del(const char *del) {
	unsigned counter_ok = 0;
	vector<string> add_list = split(del, split(",|;|\n", "|"), true);
	ssl_ipport_lock();
	for(unsigned i = 0; i < add_list.size(); i++) {
		vmIP ip;
		u_int16_t mask = 0;
		unsigned port = 0;
		string str;
		if(cConfigItem_net_port_str_map::parse(add_list[i].c_str(), ip, mask, port, str, true)) {
			if(port > 0) {
				if(mask || !ip.isSet()) {
					vmIPmask_port index(vmIPmask(ip, mask), port);
					if(ssl_netport.find(index) != ssl_netport.end()) {
						ssl_netport.erase(index);
						++counter_ok;
					}
				} else {
					vmIPport index(ip, port);
					if(ssl_ipport.find(index) != ssl_ipport.end()) {
						ssl_ipport.erase(index);
						++counter_ok;
					}
				}
			}
		}
	}
	if(counter_ok > 0) {
		fill_ssl_portmatrix(false);
	}
	ssl_ipport_unlock();
	return(counter_ok > 0);
}

void fill_ssl_portmatrix(bool lock) {
	map<unsigned, bool> ssl_ports;
	if(lock) {
		ssl_ipport_lock();
	}
	if(ssl_ipport.size()) {
		for(map<vmIPport, string>::iterator iter = ssl_ipport.begin(); iter != ssl_ipport.end(); iter++) {
			ssl_ports[iter->first.port] = true;
		}
	}
	if(ssl_netport.size()) {
		for(map<vmIPmask_port, string>::iterator iter = ssl_netport.begin(); iter != ssl_netport.end(); iter++) {
			ssl_ports[iter->first.port] = true;
		}
	}
	for(unsigned port = 0; port < 65536; port++) {
		ssl_portmatrix[port] = ssl_ports.find(port) != ssl_ports.end() && ssl_ports[port];
	}
	if(lock) {
		ssl_ipport_unlock();
	}
}
