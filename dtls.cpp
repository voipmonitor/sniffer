#include "dtls.h"

#include "tools.h"
#include "ssl_dssl.h"
#include "calltable.h"


static bool dtls_srtp_keys_block(SimpleBuffer *secret, const char *usage, SimpleBuffer* rnd1, SimpleBuffer* rnd2, SimpleBuffer* out, unsigned out_len,
				 u_int16_t dtls_version, u_int16_t tls_cipher_suite);


extern int opt_ssl_dtls_handshake_safe;
extern cDtls dtls_handshake_safe_links;
extern bool opt_ssl_dtls_find_by_server_side;
extern bool opt_ssl_dtls_find_by_client_side;


cDtlsLink::cDtlsLink(vmIP server_ip, vmPort server_port,
		     vmIP client_ip, vmPort client_port) 
	: server(server_ip, server_port),
	  client(client_ip, client_port) {
	init();
}

cDtlsLink::~cDtlsLink() {
}

void cDtlsLink::processHandshake(sHeaderHandshake *handshake, u_int64_t time_us) {
	last_time_s = getTimeS_rdtsc();
	sHeaderHandshake *defragmented_handshake= NULL;
	if((handshake->handshake_type == DTLS_HANDSHAKE_TYPE_CLIENT_HELLO ||
	    handshake->handshake_type == DTLS_HANDSHAKE_TYPE_SERVER_HELLO) &&
	   handshake->fragment_length_() &&
	   handshake->fragment_length_() < handshake->length_()) {
		if(handshake->length_() > 65536) {
			return;
		}
		if(defragmenter.empty() ||
		   defragmenter.handshake_type != handshake->handshake_type ||
		   defragmenter.message_sequence != handshake->message_sequence ||
		   defragmenter.length != handshake->length_()) {
			defragmenter.clear();
			defragmenter.handshake_type = handshake->handshake_type;
			defragmenter.message_sequence = handshake->message_sequence;
			defragmenter.length = handshake->length_();
		}
		if(defragmenter.fragments.size() >= 64 &&
		   defragmenter.fragments.find(handshake->fragment_offset_()) == defragmenter.fragments.end()) {
			return;
		}
		defragmenter.fragments[handshake->fragment_offset_()].set(handshake, sizeof(cDtlsLink::sHeaderHandshake) + handshake->fragment_length_());
		if(defragmenter.isComplete()) {
			defragmented_handshake = (sHeaderHandshake*)defragmenter.complete();
			defragmenter.clear();
			handshake = defragmented_handshake;
		} else {
			return;
		}
	}
	if(handshake->handshake_type == DTLS_HANDSHAKE_TYPE_CLIENT_HELLO) {
		cDtlsLink::sHeaderHandshakeHello *handshake_hello = (cDtlsLink::sHeaderHandshakeHello*)handshake;
		setClientRandom(handshake_hello->random, time_us);
		unsigned len = handshake->length_() + sizeof(cDtlsLink::sHeaderHandshake);
		unsigned offset = sizeof(sHeaderHandshakeHello);
		unsigned i = 0;
		while(offset < len) {
			switch(i) {
			case 0: // session id length;
				offset += 1 + *(u_int8_t*)((u_char*)handshake + offset);
				break;
			case 1: // cookie length
				offset += 1 + *(u_int8_t*)((u_char*)handshake + offset);
				break;
			case 2: // cipher suite length
				if(len - offset < 2) {
					offset = len;
					break;
				}
				offset += 2 + ntohs(*(u_int16_t*)((u_char*)handshake + offset));
				break;
			case 3: // compression method length
				offset += 1 + *(u_int8_t*)((u_char*)handshake + offset);
				break;
			}
			if(i == 3) {
				break;
			}
			++i;
		}
		if(i == 3 && offset + 2 <= len) {
			unsigned ext_len = ntohs(*(u_int16_t*)((u_char*)handshake + offset));
			if(ext_len > len - offset - 2) {
				ext_len = len - offset - 2;
			}
			if(ext_len >= 4) {
				u_char *ext = (u_char*)handshake + offset + 2;
				unsigned ext_offset = 0;
				while(ext_offset <= ext_len - 4) {
					u_int16_t e_type = ntohs(*(u_int16_t*)(ext + ext_offset));
					u_int16_t e_len = ntohs(*(u_int16_t*)(ext + ext_offset + 2));
					if(e_len > ext_len - ext_offset - 4) {
						break;
					}
					if(e_type == 14 && e_len >= 2) { // use_srtp
						u_int16_t prot_prof_len = ntohs(*(u_int16_t*)(ext + ext_offset + 4));
						if(prot_prof_len > e_len - 2) {
							prot_prof_len = 0;
						}
						u_int16_t prot_prof = _ct_na;
						if(prot_prof_len == 1) {
							prot_prof = *(u_int8_t*)(ext + ext_offset + 6);
							if(cipherIsSupported(prot_prof)) {
								handshake_data.addCipherType((eCipherType)prot_prof);
							}
						} else if(prot_prof_len == 2) {
							prot_prof = ntohs(*(u_int16_t*)(ext + ext_offset + 6));
							if(cipherIsSupported(prot_prof)) {
								handshake_data.addCipherType((eCipherType)prot_prof);
							}
						} else if(prot_prof_len > 2) {
							u_int16_t _offset = 0;
							while(_offset <= prot_prof_len - 2) {
								u_int16_t prot_prof = ntohs(*(u_int16_t*)(ext + ext_offset + 6 + _offset));
								if(cipherIsSupported(prot_prof)) {
									handshake_data.addCipherType((eCipherType)prot_prof);
								}
								_offset += 2;
							}
						}
						//u_int8_t mki_len = *(u_int8_t*)(ext + ext_offset + 6 + prot_prof_len);
					}
					ext_offset += 4 + e_len;
				}
			}
		}
	} else if(handshake->handshake_type == DTLS_HANDSHAKE_TYPE_SERVER_HELLO) {
		cDtlsLink::sHeaderHandshakeHello *handshake_hello = (cDtlsLink::sHeaderHandshakeHello*)handshake;
		setServerRandom(handshake_hello->random, time_us);
		handshake_data.dtls_version = ntohs(handshake_hello->version);
		unsigned len = handshake->length_() + sizeof(cDtlsLink::sHeaderHandshake);
		unsigned offset = sizeof(sHeaderHandshakeHello);
		if(offset < len) {
			offset += 1 + *(u_int8_t*)((u_char*)handshake + offset);
			if(offset + 2 <= len) {
				handshake_data.tls_cipher_suite = ntohs(*(u_int16_t*)((u_char*)handshake + offset));
			}
		}
	}
	if(sverb.dtls && ssl_sessionkey_enable()) {
		if((handshake->handshake_type == DTLS_HANDSHAKE_TYPE_CLIENT_HELLO && handshake_data.client_random_at_us) ||
		   (handshake->handshake_type == DTLS_HANDSHAKE_TYPE_SERVER_HELLO && handshake_data.server_random_at_us)) {
			string log_str;
			log_str += string(handshake->handshake_type == DTLS_HANDSHAKE_TYPE_CLIENT_HELLO ? "detect client random" : "detect server random");
			if(handshake_data.client_random_at_us) {
				log_str += "; client random: ";
				log_str += hexdump_to_string(handshake_data.client_random, DTLS_RANDOM_SIZE);
			}
			if(handshake_data.server_random_at_us) {
				log_str += "; server random: ";
				log_str += hexdump_to_string(handshake_data.server_random, DTLS_RANDOM_SIZE);
			}
			ssl_sessionkey_log(log_str);
		}
	}
	if(defragmented_handshake) {
		delete [] ((u_char*)defragmented_handshake);
	}
}

bool cDtlsLink::findSrtpKeys(list<sSrtpKeys*> *keys, Call *call, 
			     bool enable_handshake_safe, bool use_handshake_safe) {
	string log_str;
	if(sverb.dtls && ssl_sessionkey_enable()) {
		log_str += string("find srtp key for call: ") + (call ? call->id.call_id : "unknown");
		if(use_handshake_safe) {
			log_str += " (use safe handshake)";
		}
	}
	if(opt_ssl_dtls_handshake_safe && enable_handshake_safe) {
		if((opt_ssl_dtls_handshake_safe >= 2 || handshake_data.client_random_at_us || handshake_data.server_random_at_us) &&
		   (!handshake_data.client_random_at_us || !handshake_data.server_random_at_us)) {
			sHandshakeData handshake_data_;
			if(dtls_handshake_safe_links.getHandshakeData(server.ip, server.port,
								      client.ip, client.port,
								      &handshake_data_)) {
				if(handshake_data.client_random_at_us) {
					if(!memcmp(handshake_data.client_random, handshake_data_.client_random, DTLS_RANDOM_SIZE)) {
						handshake_data = handshake_data_;
						if(sverb.dtls && ssl_sessionkey_enable()) {
							log_str += "; apply server random from safe handshake";
						}
					}
				} else if(handshake_data.server_random_at_us) {
					if(!memcmp(handshake_data.server_random, handshake_data_.server_random, DTLS_RANDOM_SIZE)) {
						handshake_data = handshake_data_;
						if(sverb.dtls && ssl_sessionkey_enable()) {
							log_str += "; apply client random from safe handshake";
						}
					}
				} else if(opt_ssl_dtls_handshake_safe >= 2) {
					handshake_data = handshake_data_;
					if(sverb.dtls && ssl_sessionkey_enable()) {
						log_str += "; force apply safe handshake";
					}
				}
			}
		}
	}
	if(!handshake_data.client_random_at_us || !handshake_data.server_random_at_us) {
		if(sverb.dtls && ssl_sessionkey_enable()) {
			if(!handshake_data.client_random_at_us) {
				log_str += "; missing client_random";
			}
			if(!handshake_data.server_random_at_us) {
				log_str += "; missing server_random";
			}
			ssl_sessionkey_log(log_str);
		}
		return(false);
	}
	if(sverb.dtls && ssl_sessionkey_enable()) {
		log_str += "; client random: ";
		log_str += hexdump_to_string(handshake_data.client_random, DTLS_RANDOM_SIZE);
		log_str += "; server random: ";
		log_str += hexdump_to_string(handshake_data.server_random, DTLS_RANDOM_SIZE);
	}
	if(!handshake_data.cipher_types.size()) {
		if(sverb.dtls && ssl_sessionkey_enable()) {
			log_str += "; missing cipher_types";
			ssl_sessionkey_log(log_str);
		}
		return(false);
	}
	if(!master_secret_length && !findMasterSecret()) {
		if(sverb.dtls && ssl_sessionkey_enable()) {
			log_str += "; master secret not found";
			ssl_sessionkey_log(log_str);
		}
		return(false);
	}
	if(sverb.dtls && ssl_sessionkey_enable()) {
		log_str += "; master secret: ";
		log_str += hexdump_to_string(master_secret, master_secret_length);
	}
	if(keys_block_attempts > max_keys_block_attempts) {
		if(sverb.dtls && ssl_sessionkey_enable()) {
			log_str += "; the max_keys_block_attempts limit has been reached";
			ssl_sessionkey_log(log_str);
		}
		return(false);
	}
	SimpleBuffer secret;
	secret.set(master_secret, master_secret_length);
	SimpleBuffer rnd1;
	rnd1.set(handshake_data.client_random, DTLS_RANDOM_SIZE);
	SimpleBuffer rnd2;
	rnd2.set(handshake_data.server_random, DTLS_RANDOM_SIZE);
	SimpleBuffer out;
	size_t keys_size_orig = keys->size();
	for(list<eCipherType>::iterator iter_cipher_type = handshake_data.cipher_types.begin(); iter_cipher_type != handshake_data.cipher_types.end(); iter_cipher_type++) {
		eCipherType cipher_type = *iter_cipher_type;
		unsigned srtp_key_len = cipherSrtpKeyLen(cipher_type);
		unsigned srtp_salt_len = cipherSrtpSaltLen(cipher_type);
		if(!dtls_srtp_keys_block(&secret, "EXTRACTOR-dtls_srtp", &rnd1, &rnd2, &out, srtp_key_len * 2 + srtp_salt_len * 2,
					 handshake_data.dtls_version, handshake_data.tls_cipher_suite)) {
			++keys_block_attempts;
			if(sverb.dtls && ssl_sessionkey_enable()) {
				log_str += "; dtls_srtp_keys_block failed";
				ssl_sessionkey_log(log_str);
			}
			while(keys->size() > keys_size_orig) {
				delete keys->back();
				keys->pop_back();
			}
			return(false);
		}
		if(sverb.dtls && ssl_sessionkey_enable()) {
			log_str += "; out: ";
			log_str += hexdump_to_string(out.data(), srtp_key_len * 2 + srtp_salt_len * 2);
		}
		SimpleBuffer server_key;
		SimpleBuffer client_key;
		server_key.add(out.data(), srtp_key_len);
		client_key.add(out.data() + srtp_key_len, srtp_key_len);
		server_key.add(out.data() + srtp_key_len * 2, srtp_salt_len);
		client_key.add(out.data() + srtp_key_len * 2 + srtp_salt_len, srtp_salt_len);
		if(sverb.dtls && ssl_sessionkey_enable()) {
			log_str += "; server key: ";
			log_str += hexdump_to_string(server_key.data(), srtp_key_len + srtp_salt_len);
			log_str += "; client key: ";
			log_str += hexdump_to_string(client_key.data(), srtp_key_len + srtp_salt_len);
		}
		sSrtpKeys *keys_item = new FILE_LINE(0) sSrtpKeys;
		keys_item->server_key = base64_encode(server_key.data(), srtp_key_len + srtp_salt_len);
		keys_item->client_key = base64_encode(client_key.data(), srtp_key_len + srtp_salt_len);
		keys_item->server = server;
		keys_item->client = client;
		keys_item->cipher = cipherName(cipher_type);
		keys_item->client_random_at_us = handshake_data.client_random_at_us;
		bool exists = false;
		for(list<cDtlsLink::sSrtpKeys*>::iterator iter = keys->begin(); iter != keys->end(); iter++) {
			if(*(*iter) == *keys_item) {
				exists = true;
				break;
			}
		}
		if(!exists) {
			keys->push_back(keys_item);
			if(call) {
				call->dtls_keys_add(keys_item);
			}
		} else {
			delete keys_item;
		}
	}
	if(sverb.dtls && ssl_sessionkey_enable()) {
		ssl_sessionkey_log(log_str);
	}
	return(true);
}

void cDtlsLink::init() {
	handshake_data.init();
	master_secret_length = 0;
	keys_block_attempts = 0;
	max_keys_block_attempts = 20;
	last_time_s = 0;
}

void cDtlsLink::setClientRandom(u_char *client_random, u_int64_t time_us) {
	if(!handshake_data.client_random_at_us) {
		memcpy(handshake_data.client_random, client_random, DTLS_RANDOM_SIZE);
		handshake_data.client_random_at_us = time_us;
	} else if(memcmp(handshake_data.client_random, client_random, DTLS_RANDOM_SIZE)) {
		memcpy(handshake_data.client_random, client_random, DTLS_RANDOM_SIZE);
		handshake_data.client_random_at_us = time_us;
		if(handshake_data.server_random_at_us < time_us) {
			handshake_data.server_random_at_us = 0;
			handshake_data.dtls_version = 0;
			handshake_data.tls_cipher_suite = 0;
		}
		handshake_data.cipher_types.clear();
		master_secret_length = 0;
		keys_block_attempts = 0;
	}
}

void cDtlsLink::setServerRandom(u_char *server_random, u_int64_t time_us) {
	if(!handshake_data.server_random_at_us) {
		memcpy(handshake_data.server_random, server_random, DTLS_RANDOM_SIZE);
		handshake_data.server_random_at_us = time_us;
	} else if(memcmp(handshake_data.server_random, server_random, DTLS_RANDOM_SIZE)) {
		memcpy(handshake_data.server_random, server_random, DTLS_RANDOM_SIZE);
		handshake_data.server_random_at_us = time_us;
		master_secret_length = 0;
		keys_block_attempts = 0;
	}
}

bool cDtlsLink::findMasterSecret() {
	if(!handshake_data.client_random_at_us || !handshake_data.server_random_at_us) {
		return(false);
	}
	unsigned _master_secret_length;
	bool rslt = find_master_secret(handshake_data.client_random, master_secret, &_master_secret_length);
	if(rslt) {
		master_secret_length = _master_secret_length;
	}
	return(rslt);
}

cDtls::cDtls() {
	last_client_random_at_us = 0;
	memset(debug_flags, 0, sizeof(debug_flags));
	need_lock = false;
	_sync = 0;
	last_cleanup_at_s = 0;
	cleanup_interval_s = 120;
	link_expiration_s = 60;
}

cDtls::~cDtls() {
	for(list<cDtlsLink*>::iterator iter = links.begin(); iter != links.end(); iter++) {
		if(!need_lock && (*iter)->handshake_data.client_random_at_us) {
			erase_client_random((*iter)->handshake_data.client_random);
		}
		delete *iter;
	}
}

void cDtls::setNeedLock(bool need_lock) {
	this->need_lock = need_lock;
}

bool cDtls::processHandshake(vmIP src_ip, vmPort src_port,
			     vmIP dst_ip, vmPort dst_port,
			     u_char *data, unsigned data_len,
			     u_int64_t time_us) {
	if(!data || data_len < sizeof(cDtlsLink::sHeader) || data[0] != DTLS_CONTENT_TYPE_HANDSHAKE) {
		return(false);
	}
	unsigned offset = 0;
	while(offset < data_len - sizeof(cDtlsLink::sHeader)) {
		cDtlsLink::sHeader *header = (cDtlsLink::sHeader*)(data + offset);
		if(!header->length_() || header->length_() > data_len - offset - sizeof(cDtlsLink::sHeader)) {
			return(false);
		}
		if(header->content_type == DTLS_CONTENT_TYPE_HANDSHAKE && header->epoch == 0 && header->length_() >= sizeof(cDtlsLink::sHeaderHandshake)) {
			u_char *hs_begin = data + offset + sizeof(cDtlsLink::sHeader);
			unsigned hs_len = header->length_();
			unsigned hs_offset = 0;
			while(hs_offset < hs_len - sizeof(cDtlsLink::sHeaderHandshake)) {
				cDtlsLink::sHeaderHandshake *hs_header = (cDtlsLink::sHeaderHandshake*)(hs_begin + hs_offset);
				if(hs_header->content_length() > hs_len - hs_offset - sizeof(cDtlsLink::sHeaderHandshake) ||
				   hs_header->fragment_length_() > hs_header->length_() ||
				   hs_header->fragment_offset_() > hs_header->length_() - hs_header->fragment_length_()) {
					return(false);
				}
				if(hs_header->handshake_type == DTLS_HANDSHAKE_TYPE_CLIENT_HELLO &&
				   hs_header->length_() + sizeof(cDtlsLink::sHeaderHandshake) >= sizeof(cDtlsLink::sHeaderHandshakeHello)) {
					lock();
					cDtlsLink *link = NULL;
					cDtlsLink::sDtlsLinkId linkId(dst_ip, dst_port, src_ip, src_port);
					cDtlsLink::sDtlsServerId serverId(dst_ip, dst_port);
					cDtlsLink::sDtlsClientId clientId(src_ip, src_port);
					map<cDtlsLink::sDtlsLinkId, cDtlsLink*>::iterator link_iter = links_by_link_id.find(linkId);
					if(link_iter != links_by_link_id.end()) {
						link = link_iter->second;
					} else if(opt_ssl_dtls_find_by_server_side) {
						map<cDtlsLink::sDtlsServerId, cDtlsLink*>::iterator link_iter = links_by_server_id.find(serverId);
						if(link_iter != links_by_server_id.end() && !link_iter->second->handshake_data.client_random_at_us) {
							link = link_iter->second;
						} 
					}
					if(!link) {
						link = new FILE_LINE(0) cDtlsLink(dst_ip, dst_port, src_ip, src_port);
						links_by_link_id[linkId] = link;
						links_by_server_id[serverId] = link;
						links_by_client_id[clientId] = link;
						links.push_back(link);
					}
					link->processHandshake(hs_header, time_us);
					if(link->handshake_data.client_random_at_us > last_client_random_at_us) {
						last_client_random_at_us = link->handshake_data.client_random_at_us;
					}
					unlock();
				} else if(hs_header->handshake_type == DTLS_HANDSHAKE_TYPE_SERVER_HELLO &&
					  hs_header->length_() + sizeof(cDtlsLink::sHeaderHandshake) >= sizeof(cDtlsLink::sHeaderHandshakeHello)) {
					lock();
					cDtlsLink *link = NULL;
					cDtlsLink::sDtlsLinkId linkId(src_ip, src_port, dst_ip, dst_port);
					cDtlsLink::sDtlsServerId serverId(src_ip, src_port);
					cDtlsLink::sDtlsClientId clientId(dst_ip, dst_port);
					map<cDtlsLink::sDtlsLinkId, cDtlsLink*>::iterator link_iter = links_by_link_id.find(linkId);
					if(link_iter != links_by_link_id.end()) {
						link = link_iter->second;
					} else if(opt_ssl_dtls_find_by_server_side) {
						map<cDtlsLink::sDtlsServerId, cDtlsLink*>::iterator link_iter = links_by_server_id.find(serverId);
						if(link_iter != links_by_server_id.end() && !link_iter->second->handshake_data.server_random_at_us) {
							link = link_iter->second;
						}
					}
					if(!link) {
						link = new FILE_LINE(0) cDtlsLink(src_ip, src_port, dst_ip, dst_port);
						links_by_link_id[linkId] = link;
						links_by_server_id[serverId] = link;
						links_by_client_id[clientId] = link;
						links.push_back(link);
					}
					if(link) {
						link->processHandshake(hs_header, time_us);
						if(link->handshake_data.client_random_at_us > last_client_random_at_us) {
							last_client_random_at_us = link->handshake_data.client_random_at_us;
						}
					}
					unlock();
				}
				hs_offset += sizeof(cDtlsLink::sHeaderHandshake) + hs_header->content_length();
			}
		}
		offset += sizeof(cDtlsLink::sHeader) + header->length_();
	}
	return(true);
}

bool cDtls::findSrtpKeys(vmIP src_ip, vmPort src_port,
			 vmIP dst_ip, vmPort dst_port,
			 list<cDtlsLink::sSrtpKeys*> *keys,
			 int8_t *direction, int8_t *node,
			 Call *call,
			 bool enable_handshake_safe, bool use_handshake_safe) {
	bool existsLink = false;
	for(int pass_type = 0; pass_type < 3; pass_type++) {
		if(use_handshake_safe) {
			lock();
		}
		for(int pass_direction = 0; pass_direction < 2; pass_direction++) {
			cDtlsLink *link = NULL;
			if(pass_type == 0) {
				cDtlsLink::sDtlsLinkId linkId(pass_direction == 0 ? dst_ip : src_ip,
							      pass_direction == 0 ? dst_port : src_port,
							      pass_direction == 0 ? src_ip : dst_ip,
							      pass_direction == 0 ? src_port : dst_port);
				map<cDtlsLink::sDtlsLinkId, cDtlsLink*>::iterator link_iter = links_by_link_id.find(linkId);
				if(link_iter != links_by_link_id.end()) {
					link = link_iter->second;
					if(direction) {
						*direction = pass_direction;
					}
					if(node) {
						*node = 0;
					}
				}
			} else if(pass_type == 1 && opt_ssl_dtls_find_by_server_side) {
				cDtlsLink::sDtlsServerId serverId(pass_direction == 0 ? dst_ip : src_ip,
								  pass_direction == 0 ? dst_port : src_port);
				map<cDtlsLink::sDtlsServerId, cDtlsLink*>::iterator link_iter = links_by_server_id.find(serverId);
				if(link_iter != links_by_server_id.end()) {
					link = link_iter->second;
					if(direction) {
						*direction = pass_direction;
					}
					if(node) {
						*node = 1;
					}
				}
			} else if(pass_type == 2 && opt_ssl_dtls_find_by_client_side) {
				cDtlsLink::sDtlsClientId clientId(pass_direction == 0 ? src_ip : dst_ip,
								  pass_direction == 0 ? src_port : dst_port);
				map<cDtlsLink::sDtlsClientId, cDtlsLink*>::iterator link_iter = links_by_client_id.find(clientId);
				if(link_iter != links_by_client_id.end()) {
					link = link_iter->second;
					if(direction) {
						*direction = pass_direction;
					}
					if(node) {
						*node = 2;
					}
				}
			}
			if(link && (!use_handshake_safe || link->handshake_data.isComplete())) {
				existsLink = true;
				if(link->findSrtpKeys(keys, call, enable_handshake_safe, use_handshake_safe)) {
					if(use_handshake_safe) {
						unlock();
					}
					return(true);
				}
			}
		}
		if(use_handshake_safe) {
			unlock();
		}
	}
	if(sverb.dtls && ssl_sessionkey_enable()) {
		string log_str;
		log_str += string("failed findSrtpKeys for call: ") + (call ? call->id.call_id : "unknown");
		log_str += "; stream: " + src_ip.getString() + ":" + src_port.getString() + " -> " + dst_ip.getString() + ":" + dst_port.getString() +
			   "; exists_link: " + (existsLink ? "Y" : "N");
		ssl_sessionkey_log(log_str);
	}
	return(false);
}

bool cDtls::getHandshakeData(vmIP server_ip, vmPort server_port,
			     vmIP client_ip, vmPort client_port,
			     cDtlsLink::sHandshakeData *handshake_data) {
	bool rslt = false;
	lock();
	for(int pass_type = 0; pass_type < 3; pass_type++) {
		cDtlsLink *link = NULL;
		if(pass_type == 0) {
			cDtlsLink::sDtlsLinkId linkId(server_ip, server_port,
						      client_ip, client_port);
			map<cDtlsLink::sDtlsLinkId, cDtlsLink*>::iterator link_iter = links_by_link_id.find(linkId);
			if(link_iter != links_by_link_id.end()) {
				link = link_iter->second;
			}
		} else if(pass_type == 1 && opt_ssl_dtls_find_by_server_side) {
			cDtlsLink::sDtlsServerId serverId(server_ip, server_port);
			map<cDtlsLink::sDtlsServerId, cDtlsLink*>::iterator link_iter = links_by_server_id.find(serverId);
			if(link_iter != links_by_server_id.end()) {
				link = link_iter->second;
			}
		} else if(pass_type == 2 && opt_ssl_dtls_find_by_client_side) {
			cDtlsLink::sDtlsClientId clientId(client_ip, client_port);
			map<cDtlsLink::sDtlsClientId, cDtlsLink*>::iterator link_iter = links_by_client_id.find(clientId);
			if(link_iter != links_by_client_id.end()) {
				link = link_iter->second;
			}
		}
		if(link && link->handshake_data.isComplete()) {
			rslt = true;
			*handshake_data = link->handshake_data;
			break;
		}
	}
	unlock();
	return(rslt);
}

void cDtls::cleanup(bool all) {
	u_int32_t time_s = getTimeS_rdtsc();
	if(!all && last_cleanup_at_s + cleanup_interval_s > time_s) {
		return;
	}
	lock();
	for(list<cDtlsLink*>::iterator iter = links.begin(); iter != links.end(); ) {
		if(all || (*iter)->last_time_s + link_expiration_s < time_s) {
			cDtlsLink *link = *iter;
			cDtlsLink::sDtlsLinkId linkId(link);
			cDtlsLink::sDtlsServerId serverId(link);
			cDtlsLink::sDtlsClientId clientId(link);
			map<cDtlsLink::sDtlsLinkId, cDtlsLink*>::iterator link_iter = links_by_link_id.find(linkId);
			if(link_iter != links_by_link_id.end() && link_iter->second == link) {
				links_by_link_id.erase(link_iter);
			}
			map<cDtlsLink::sDtlsServerId, cDtlsLink*>::iterator link_iter_s = links_by_server_id.find(serverId);
			if(link_iter_s != links_by_server_id.end() && link_iter_s->second == link) {
				links_by_server_id.erase(link_iter_s);
			}
			map<cDtlsLink::sDtlsClientId, cDtlsLink*>::iterator link_iter_c = links_by_client_id.find(clientId);
			if(link_iter_c != links_by_client_id.end() && link_iter_c->second == link) {
				links_by_client_id.erase(link_iter_c);
			}
			links.erase(iter++);
			delete link;
		} else {
			iter++;
		}
	}
	last_cleanup_at_s = all ? 0 : time_s;
	if(all) {
		last_client_random_at_us = 0;
	}
	unlock();
}

void cDtls::lock() {
	if(need_lock) {
		__SYNC_LOCK(_sync);
	}
}

void cDtls::unlock() {
	if(need_lock) {
		__SYNC_UNLOCK(_sync);
	}
}


#if defined(HAVE_OPENSSL101)

#include <openssl/hmac.h>
extern "C" {
#include "dssl/ciphersuites.h"
}

static bool tls_hash(SimpleBuffer *secret, SimpleBuffer *seed, const EVP_MD *md, SimpleBuffer *out, unsigned out_len) {
	/* RFC 2246 5. HMAC and the pseudorandom function
	 * '+' denotes concatenation.
	 * P_hash(secret, seed) = HMAC_hash(secret, A(1) + seed) +
	 *                        HMAC_hash(secret, A(2) + seed) + ...
	 * A(0) = seed
	 * A(i) = HMAC_hash(secret, A(i - 1))
	 */
	u_char *ptr = out->data();
	unsigned left = out_len;
	unsigned seed_len = seed->data_capacity();
	u_char *A = seed->data();
	unsigned A_l = seed_len;
	u_char _A[EVP_MAX_MD_SIZE], tmp[EVP_MAX_MD_SIZE];
	unsigned tmp_l;
	SimpleBuffer a_seed;
	a_seed.set_data_capacity(EVP_MAX_MD_SIZE + seed_len);

	while (left) {
		/* A(i) = HMAC_hash(secret, A(i-1)) */
		if(!HMAC(md, secret->data(), secret->data_len(), A, A_l, _A, &A_l)) {
			return(false);
		}
		A = _A;

		/* HMAC_hash(secret, A(i) + seed) */
		memcpy(a_seed.data(), A, A_l);
		memcpy(a_seed.data() + A_l, seed->data(), seed_len);
		if(!HMAC(md, secret->data(), secret->data_len(), a_seed.data(), A_l + seed_len, tmp, &tmp_l)) {
			return(false);
		}

		unsigned tocpy = min(left, tmp_l);
		memcpy(ptr, tmp, tocpy);
		ptr += tocpy;
		left -= tocpy;
	}
	return(true);
}

#endif //defined(HAVE_OPENSSL101)

static bool dtls_srtp_keys_block(SimpleBuffer *secret, const char *label, SimpleBuffer* rnd1, SimpleBuffer* rnd2, SimpleBuffer* out, unsigned out_len,
				 u_int16_t dtls_version, u_int16_t tls_cipher_suite) {
	#if defined(HAVE_OPENSSL101)
	out->set_data_capacity(out_len);
	size_t label_len = strlen(label);
	SimpleBuffer label_seed;
	label_seed.set_data_capacity(label_len + rnd1->data_len() + (rnd2 ? rnd2->data_len() : 0));
	memcpy(label_seed.data(), label, label_len);
	memcpy(label_seed.data() + label_len, rnd1->data(), rnd1->data_len());
	if(rnd2) {
		memcpy(label_seed.data() + label_len+  rnd1->data_len(), rnd2->data(), rnd2->data_len());
	}
	if(sverb.dtls && !sverb.ssl_sessionkey_to_file) {
		string log_str;
		log_str += "seed: ";
		log_str += hexdump_to_string(label_seed.data(), label_seed.data_capacity());
		ssl_sessionkey_log(log_str);
	}
	if(dtls_version == 0xFEFF || dtls_version == 0x0100) {
		unsigned s_l = secret->data_len() / 2 + secret->data_len() % 2;
		SimpleBuffer s1, s2, md5_out, sha_out;
		s1.set(secret->data(), s_l);
		s2.set(secret->data() + (secret->data_len() - s_l), s_l);
		md5_out.set_data_capacity(out_len);
		sha_out.set_data_capacity(out_len);
		if(!tls_hash(&s1, &label_seed, EVP_md5(), &md5_out, out_len) ||
		   !tls_hash(&s2, &label_seed, EVP_sha1(), &sha_out, out_len)) {
			return(false);
		}
		for(unsigned i = 0; i < out_len; i++) {
			out->data()[i] = md5_out.data()[i] ^ sha_out.data()[i];
		}
		return(true);
	}
	const EVP_MD *md = EVP_sha256();
	if(tls_cipher_suite) {
		DSSL_CipherSuite *cs = DSSL_GetSSL3CipherSuite(tls_cipher_suite);
		if(cs && cs->digest && !strcmp(cs->digest, LN_sha384)) {
			md = EVP_sha384();
		}
	}
	return(tls_hash(secret, &label_seed, md, out, out_len));
	#else
	return(false);
	#endif
}
