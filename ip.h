#ifndef IP_H
#define IP_H

#if defined(CLOUD_ROUTER_SERVER) or defined(CLOUD_ROUTER_CLIENT)
#include "config.h"
#endif

extern bool useIPv6;
#define VM_IPV6 useIPv6
#define VM_IPV6_TYPE_MYSQL_COLUMN (VM_IPV6 ? "varbinary(16)" : "int unsigned")


#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/ip.h>
#include <netinet/ip6.h>
#include <arpa/inet.h>
#include <string>
#include <math.h>
#include <iostream>
#include <sstream>
#include <iomanip>
#include <string.h>
#include <stdlib.h>
#include <list>

#include "endian.h"
#include "md5.h"
#include "packet_dupl_check.h"


#ifdef FREEBSD
#define	__in6_u	__u6_addr
#endif
#define IP_STR_MAX_LENGTH 50
    
#define IPPROTO_ESP_HEADER_SIZE 8
#define IPPROTO_ESP_FOOTER_SIZE 14


struct vmIP {
	inline vmIP(u_int32_t ip = 0) {
		this->ip.v4.n = ip;
			v6 = false;
	}
	inline vmIP(in6_addr ip) {
		this->ip.v6 = ip;
		v6 = true;
	}
	void setIP(u_char *data_ip, unsigned data_ip_length, bool varbinary) {
		clear();
		if(varbinary) {
			switch(data_ip_length) {
			case 4:
				ip.v4.n = ntohl(*(u_int32_t*)data_ip);
				v6 = false;
				break;
			case 8:
			case 9:
			case 10:
				{
				unsigned int ipl = 0;
				for(unsigned i = 0; i < data_ip_length; i++) {
					ipl = ipl * 10 + (data_ip[i] - 0x30);
				}
				ip.v4.n = ipl;
				v6 = false;
				}
				break;
			case 16:
				memcpy((u_char*)&ip.v6 + (sizeof(ip.v6) - data_ip_length), data_ip, data_ip_length);
				for(unsigned i = 0; i < 4; i++) {
					 ip.v6.__in6_u.__u6_addr32[i] = ntohl(ip.v6.__in6_u.__u6_addr32[i]);
				}
				v6 = true;
				break;
			}
		} else {
			#if SIZEOF_LONG_IS_8
			ip.v4.n = atol((char*)data_ip);
			#else
			ip.v4.n = atoll((char*)data_ip);
			#endif
		}
	}
	void setIP(void *db_row, const char *field);
	inline void setIPv4(u_int32_t ip, bool ntoh = false) {
		this->ip.v4.n = ip;
		if(ntoh) {
			this->ip.v4.n = ntohl(this->ip.v4.n);
		}
			v6 = false;
	}
	inline void setIPv6(in6_addr ip, bool ntoh = false) {
		this->ip.v6 = ip;
		if(ntoh) {
			for(unsigned i = 0; i < 4; i++) {
				this->ip.v6.__in6_u.__u6_addr32[i] = ntohl(this->ip.v6.__in6_u.__u6_addr32[i]);
			}
		}
		v6 = true;
	}
	inline u_int32_t getIPv4(bool hton = false) const {
		return(hton ?
			htonl(this->ip.v4.n) :
			this->ip.v4.n);
	}
	inline in6_addr getIPv6(bool hton = false) const {
		if(hton) {
			in6_addr _ip = this->ip.v6;
			for(unsigned i = 0; i < 4; i++) {
				_ip.__in6_u.__u6_addr32[i] = htonl(_ip.__in6_u.__u6_addr32[i]);
			}
			return(_ip);
		} else {
			return(this->ip.v6);
		}
	}
	bool setFromString(const char *ip);
	bool setFromString(const char *ip, const char **end_ptr);
	std::string getString(bool ipv6_in_brackets = false) const;
	operator std::string() {
		return(getString());
	}
	std::string getStringForMysqlIpColumn(const char *table, const char *column) const;
	std::string _getStringForMysqlIpColumn(int IPv) const;
	inline bool isLocalhost() {
		if(!v6) {
			return((ip.v4.n >> 8) == 0x7F0000);
		} else {
			return((ip.v6.__in6_u.__u6_addr32[0] == 0 &&
				ip.v6.__in6_u.__u6_addr32[1] == 0 &&
				ip.v6.__in6_u.__u6_addr32[2] == 0 &&
				ip.v6.__in6_u.__u6_addr32[3] == 1) ||
			       (ip.v6.__in6_u.__u6_addr32[0] == 0 &&
				ip.v6.__in6_u.__u6_addr32[1] == 0 &&
				ip.v6.__in6_u.__u6_addr32[2] == 0xFFFF &&
				(ip.v6.__in6_u.__u6_addr32[3] >> 8) == 0x7F0000));
		}
	}
	bool isLocalIP();
	inline bool operator == (const vmIP& other) const {
		return(this->v6 == other.v6 &&
		       (this->v6 ?
			 !memcmp(&this->ip.v6, &other.ip.v6, sizeof(this->ip.v6)) :
			 this->ip.v4.n == other.ip.v4.n)); 
	}
	inline bool operator != (const vmIP& other) const {
		return(!(*this == other));
	}
	inline bool operator < (const vmIP& other) const {
		return(this->compare(other) < 0);
	}
	inline bool operator <= (const vmIP& other) const {
		return(this->compare(other) <= 0);
	}
	inline bool operator > (const vmIP& other) const {
		return(this->compare(other) > 0);
	}
	inline bool operator >= (const vmIP& other) const {
		return(this->compare(other) >= 0);
	}
	inline int compare(const vmIP& other) const {
		if(this->v6 != other.v6) {
			return(this->v6 ? 1 : -1);
		}
		if(this->v6) {
			return(memcmp(&this->ip.v6, &other.ip.v6, sizeof(this->ip.v6)));
		}
		return(this->ip.v4.n < other.ip.v4.n ? -1 :
		       this->ip.v4.n > other.ip.v4.n ? 1 : 0);
	}
	inline bool isSet() const {
		if(!v6) {
			return(ip.v4.n != 0);
		} else {
			return(ip.v6.__in6_u.__u6_addr32[0] != 0 ||
			       ip.v6.__in6_u.__u6_addr32[1] != 0 ||
			       ip.v6.__in6_u.__u6_addr32[2] != 0 ||
			       ip.v6.__in6_u.__u6_addr32[3] != 0);
		}
	}
	inline void clear(u_int32_t set = 0) {
		v6 = false;
		ip.v6.__in6_u.__u6_addr32[0] = set;
		ip.v6.__in6_u.__u6_addr32[1] = set;
		ip.v6.__in6_u.__u6_addr32[2] = set;
		ip.v6.__in6_u.__u6_addr32[3] = set;
	}
	inline void _inc() {
		if(!v6) {
			++this->ip.v4.n;
		} else {
			for(int i = 3; i >= 0; i--) {
				++this->ip.v6.__in6_u.__u6_addr32[i];
				if(this->ip.v6.__in6_u.__u6_addr32[i] != 0) {
					break;
				}
			}
		}
	}
	inline void _dec() {
		if(!v6) {
			--this->ip.v4.n;
		} else {
			for(int i = 3; i >= 0; i--) {
				if(this->ip.v6.__in6_u.__u6_addr32[i] != 0) {
					--this->ip.v6.__in6_u.__u6_addr32[i];
					break;
				}
				this->ip.v6.__in6_u.__u6_addr32[i] = 0xFFFFFFFF;
			}
		}
	}
	inline vmIP _not() {
		vmIP ip = *this;
		if(!v6) {
			ip.ip.v4.n = ~ip.ip.v4.n;
		} else {
			for(unsigned i = 0; i < 4; i++) {
				ip.ip.v6.__in6_u.__u6_addr32[i] = ~ip.ip.v6.__in6_u.__u6_addr32[i];
			}
		}
		return(ip);
	}
	inline vmIP _and(vmIP mask) {
		vmIP ip = *this;
		if(!v6) {
			ip.ip.v4.n &= mask.ip.v4.n;
		} else {
			for(unsigned i = 0; i < 4; i++) {
				ip.ip.v6.__in6_u.__u6_addr32[i] &= mask.ip.v6.__in6_u.__u6_addr32[i];
			}
		}
		return(ip);
	}
	inline vmIP _or(vmIP mask) {
		vmIP ip = *this;
		if(!v6) {
			ip.ip.v4.n |= mask.ip.v4.n;
		} else {
			for(unsigned i = 0; i < 4; i++) {
				ip.ip.v6.__in6_u.__u6_addr32[i] |= mask.ip.v6.__in6_u.__u6_addr32[i];
			}
		}
		return(ip);
	}
	inline vmIP mask(vmIP mask) {
		return(_and(mask));
	}
	inline vmIP network_mask(unsigned mask, bool enable_zero = false) {
		vmIP ip;
		if(!v6) {
			ip.v6 = false;
			if(!mask && !enable_zero) {
				mask = 32;
			}
			ip.ip.v4.n = mask == 0 ? 0 : ((u_int32_t)-1 << (32 - mask)) & (u_int32_t)-1;
		} else {
			if(!mask) {
				mask = 128;
			}
			ip.v6 = true;
			for(unsigned i = 0; i < 4; i++) {
				int _mask = mask - i * 32;
				if(mask == 0 || _mask <= 0) {
					ip.ip.v6.__in6_u.__u6_addr32[i] = 0;
				} else if(_mask >= 32) {
					ip.ip.v6.__in6_u.__u6_addr32[i] = (u_int32_t)-1;
				} else {
					ip.ip.v6.__in6_u.__u6_addr32[i] = ((u_int32_t)-1 << (32 - _mask)) & (u_int32_t)-1;
				}
			}
		}
		return(ip);
	}
	inline vmIP wildcard_mask(unsigned mask, bool enable_zero = false) {
		vmIP ip;
		if(!v6) {
			ip.v6 = false;
			if(!mask && !enable_zero) {
				mask = 32;
			}
			ip.ip.v4.n = mask == 0 ? (u_int32_t)-1 : (u_int32_t)(pow(2, 32 - mask) - 1);
		} else {
			if(!mask) {
				mask = 128;
			}
			ip.v6 = true;
			for(unsigned i = 0; i < 4; i++) {
				int _mask = mask - i * 32;
				if(mask == 0 || _mask <= 0) {
					ip.ip.v6.__in6_u.__u6_addr32[i] = (u_int32_t)-1;
				} else if(_mask >= 32) {
					ip.ip.v6.__in6_u.__u6_addr32[i] = 0;
				} else {
					ip.ip.v6.__in6_u.__u6_addr32[i] = (u_int32_t)(pow(2, 32 -_mask) - 1);
				}
			}
		}
		return(ip);
	}
	inline vmIP network(unsigned mask, bool enable_zero = false) {
		return(this->_and(this->network_mask(mask, enable_zero)));
	}
	inline vmIP broadcast(unsigned mask, bool enable_zero = false) {
		return(this->_or(this->wildcard_mask(mask, enable_zero)));
	}
	inline u_int32_t getHashNumber() {
		if(!v6) {
			return(ip.v4.n);
		} else {
			return(ip.v6.__in6_u.__u6_addr32[3]);
		}
	}
	inline size_t hash() const {
		if(v6) {
			const u_int32_t *p = ip.v6.__in6_u.__u6_addr32;
			#if SIZEOF_POINTER_IS_8
			return((size_t)p[0] ^ ((size_t)p[1] << 13) ^ ((size_t)p[2] << 27) ^ ((size_t)p[3] << 41));
			#else
			u_int64_t h = (u_int64_t)p[0] ^ ((u_int64_t)p[1] << 13) ^ ((u_int64_t)p[2] << 27) ^ ((u_int64_t)p[3] << 41);
			return((size_t)(h ^ (h >> 32)));
			#endif
		}
		return((size_t)ip.v4.n);
	}
	inline void *getPointerToIP() {
		if(!v6) {
			return(&ip.v4.n);
		} else {
			return(&ip.v6);
		}
	}
	inline u_char *getPointerToIP_u_char() {
		if(!v6) {
			return((u_char*)&ip.v4.n);
		} else {
			return((u_char*)&ip.v6.__in6_u.__u6_addr8);
		}
	}
	inline bool is_v6() {
			return(v6);
	}
	inline u_int8_t bits() const {
			return(v6 ? 128 : 32);
	}
	inline u_int8_t bytes() const {
			return(v6 ? 16 : 4);
	}
	inline u_int8_t v() const {
			return(v6 ? 6 : 4);
	}
	inline int vi() const {
		return(v());
	}
	inline bool is_net_mask(int bits) {
		return(bits > 0 && bits < this->bits());
	}
	inline void set_to_v6() {
		v6 = true;
		for(unsigned i = 0; i < sizeof(ip.v4.filler) / sizeof(ip.v4.filler[0]); i++) {
			ip.v4.filler[i] = 0;
		}
	}
	inline void set_to_v4() {
		v6 = false;
	}
		u_int8_t v6;
	union {
		struct {
			u_int32_t filler[3];
			u_int32_t n;
		} v4;
		in6_addr v6;
	} ip;
};


#define IP6_EXT_HEADERS_MAX 10


struct ip6hdr2 {
	inline vmIP get_saddr() {
		in6_addr __saddr = _saddr;
		for(unsigned i = 0; i < 4; i++) {
			__saddr.__in6_u.__u6_addr32[i] = ntohl(__saddr.__in6_u.__u6_addr32[i]);
		}
		return(__saddr);
	}
	inline vmIP get_daddr() {
		in6_addr __daddr = _daddr;
		for(unsigned i = 0; i < 4; i++) {
			__daddr.__in6_u.__u6_addr32[i] = ntohl(__daddr.__in6_u.__u6_addr32[i]);
		}
		return(__daddr);
	}
	inline void set_saddr(vmIP &ip) {
		_saddr = ip.getIPv6();
		for(unsigned i = 0; i < 4; i++) {
			_saddr.__in6_u.__u6_addr32[i] = htonl(_saddr.__in6_u.__u6_addr32[i]);
		}
	}
	inline void set_daddr(vmIP &ip) {
		_daddr = ip.getIPv6();
		for(unsigned i = 0; i < 4; i++) {
			_daddr.__in6_u.__u6_addr32[i] = htonl(_daddr.__in6_u.__u6_addr32[i]);
		}
	}
	static inline bool is_ext_header(u_int8_t header_id) {
		return(header_id == IPPROTO_HOPOPTS ||
		       header_id == IPPROTO_ROUTING ||
		       header_id == IPPROTO_FRAGMENT ||
		       header_id == IPPROTO_DSTOPTS
		       #ifdef IPPROTO_MH
		       || header_id == IPPROTO_MH
		       #endif
		       );
	}
	static inline u_int16_t get_ext_header_size(u_char *header, u_int8_t header_id) {
		return(header_id == IPPROTO_HOPOPTS ? (((u_int16_t)((ip6_hbh*)header)->ip6h_len) + 1) * 8 :
		       header_id == IPPROTO_ROUTING ? (((u_int16_t)((ip6_rthdr*)header)->ip6r_len) + 1) * 8 :
		       header_id == IPPROTO_FRAGMENT ? sizeof(ip6_frag) :
		       header_id == IPPROTO_DSTOPTS ? (((u_int16_t)((ip6_dest*)header)->ip6d_len) + 1) * 8 :
		       #ifdef IPPROTO_MH
		       header_id == IPPROTO_MH ? (((u_int16_t)((ip6_ext*)header)->ip6e_len) + 1) * 8 :
		       #endif
		       0);
	}
	static inline u_int16_t get_ext_header_nxt(u_char *header, u_int8_t header_id) {
		return(header_id == IPPROTO_HOPOPTS ? ((ip6_hbh*)header)->ip6h_nxt :
		       header_id == IPPROTO_ROUTING ? ((ip6_rthdr*)header)->ip6r_nxt :
		       header_id == IPPROTO_FRAGMENT ? ((ip6_frag*)header)->ip6f_nxt :
		       header_id == IPPROTO_DSTOPTS ? ((ip6_dest*)header)->ip6d_nxt :
		       #ifdef IPPROTO_MH
		       header_id == IPPROTO_MH ? ((ip6_ext*)header)->ip6e_nxt :
		       #endif
		       0);
	}
	inline u_int32_t get_tot_len() {
		return(sizeof(ip6hdr2) + ntohs(this->plen));
	}
	inline void set_tot_len(u_int32_t tot_len) {
		this->plen = htons(tot_len - sizeof(ip6hdr2));
	}
	inline u_int8_t get_tos() {
		return(0);
	}
	inline u_int32_t get_frag_id(unsigned max_len = 0) {
		ip6_frag *frag = (ip6_frag*)get_ext_header(IPPROTO_FRAGMENT, max_len);
		return(frag ? ntohl(frag->ip6f_ident) : 0);
	}
	inline u_int16_t get_frag_data(unsigned max_len = 0) {
		ip6_frag *frag = (ip6_frag*)get_ext_header(IPPROTO_FRAGMENT, max_len);
		return(frag ? ntohs(frag->ip6f_offlg) : 0);
	}
	inline bool is_more_frag(u_int16_t frag_data) {
		return(frag_data & 1);
	}
	inline u_int16_t get_frag_offset(u_int16_t frag_data) {
		return(frag_data >> 3 << 3);
	}
	inline void clear_frag_data(unsigned max_len = 0) {
		ip6_frag *frag = (ip6_frag*)get_ext_header(IPPROTO_FRAGMENT, max_len);
		if(frag) {
			frag->ip6f_offlg = 0;
		}
	}
	inline u_int8_t _get_protocol(unsigned max_len = 0) {
		return(get_ext_headers(NULL, 0, NULL, max_len));
	}
	inline u_int8_t get_protocol(unsigned max_len = 0) {
		u_int8_t proto = _get_protocol(max_len);
		if(if_unlikely(proto == IPPROTO_ESP)) {
			u_int32_t tot_len = get_tot_len();
			if(if_likely(tot_len >= IPPROTO_ESP_FOOTER_SIZE && (!max_len || tot_len <= max_len))) {
				proto = *(u_int8_t*)((u_char*)this + tot_len - IPPROTO_ESP_FOOTER_SIZE + 1);
			}
		}
		return(proto);
	}
	inline void set_protocol(u_int8_t protocol) {
		nxt = protocol;
	}
	inline u_int16_t _get_hdr_size(unsigned max_len = 0) {
		return(get_total_headers_len(NULL, max_len));
	}
	inline u_int16_t get_hdr_size(u_int8_t *proto_rslt = NULL, unsigned max_len = 0) {
		u_int8_t proto = 0;
		u_int16_t hdr_size = get_total_headers_len(&proto, max_len);
		if(proto_rslt) {
			*proto_rslt = proto;
		}
		if(if_unlikely(hdr_size == (u_int16_t)-1)) {
			return(-1);
		}
		if(if_unlikely(proto == IPPROTO_ESP)) {
			hdr_size += IPPROTO_ESP_HEADER_SIZE;
		}
		return(hdr_size);
	}
	inline bool is_ext_headers() {
		return(is_ext_header(nxt));
	}
	u_int8_t get_ext_headers(u_int8_t *ext_headers_type, u_int8_t ext_headers_max, u_int8_t *ext_headers_count, unsigned max_len = 0);
	u_int16_t get_ext_headers_len(u_int8_t *proto = NULL, unsigned max_len = 0);
	inline u_int16_t get_total_headers_len(u_int8_t *proto = NULL, unsigned max_len = 0) {
		u_int16_t ext_headers_len = get_ext_headers_len(proto, max_len);
		if(if_unlikely(ext_headers_len == (u_int16_t)-1)) {
			return(-1);
		}
		return(ext_headers_len + sizeof(ip6hdr2));
	}
	u_int16_t get_ext_header_offset(u_int8_t header_id, unsigned max_len = 0);
	inline u_char *get_ext_header(u_int8_t header_id, unsigned max_len = 0) {
		u_int16_t offset = get_ext_header_offset(header_id, max_len);
		return(offset == (u_int16_t)-1 ? NULL : (u_char*)this + offset);
	}
	inline void md5_update_ip(MD5_CTX *ctx) {
		MD5_Update(ctx, &_saddr , sizeof(_saddr));
		MD5_Update(ctx, &_daddr , sizeof(_daddr));
	}
	inline void md5_update_ip(sPacketDuplCheckProc *dcp) {
		dcp->data(&_saddr , sizeof(_saddr));
		dcp->data(&_daddr , sizeof(_daddr));
	}
	#if __BYTE_ORDER == __LITTLE_ENDIAN
	unsigned tc1:4;
	unsigned version:4;
	unsigned flow_id_1:4;
	unsigned tc2:4;
	unsigned flow_id_2:16;
	#elif __BYTE_ORDER == __BIG_ENDIAN
	unsigned version:4;
	unsigned tc1:4;
	unsigned tc2:4;
	unsigned flow_id_1:4;
	unsigned flow_id_2:16;
	#endif
	u_int16_t plen;
	u_int8_t  nxt;
	u_int8_t  hlim;
	in6_addr _saddr;
	in6_addr _daddr; 
};


struct iphdr2 {
	inline vmIP get_saddr() {
		if(version == 4) {
			return(ntohl(_saddr));
		} else {
			return(((ip6hdr2*)this)->get_saddr());
		}
	}
	inline vmIP get_daddr() {
		if(version == 4) {
			return(ntohl(_daddr));
		} else {
			return(((ip6hdr2*)this)->get_daddr());
		}
	}
	inline void set_saddr(vmIP &ip) {
		if(version == 4) {
			_saddr = htonl(ip.getIPv4());
		} else {
			((ip6hdr2*)this)->set_saddr(ip);
		}
	}
	inline void set_daddr(vmIP &ip) {
		if(version == 4) {
			_daddr = htonl(ip.getIPv4());
		} else {
			((ip6hdr2*)this)->set_daddr(ip);
		}
	}
	inline void _set_saddr(u_int32_t ip) {
		if(version == 4) {
			_saddr = ip;
		} else {
		}
	}
	inline void _set_daddr(u_int32_t ip) {
		if(version == 4) {
			_daddr = ip;
		} else {
		}
	}
	inline u_int32_t get_tot_len() {
		if(if_likely(version == 4)) {
			return(ntohs(_tot_len));
		} else {
			return(((ip6hdr2*)this)->get_tot_len());
		}
	}
	inline void set_tot_len(u_int32_t tot_len) {
		if(version == 4) {
			_tot_len = htons(tot_len);
		} else {
			((ip6hdr2*)this)->set_tot_len(tot_len);
		}
	}
	inline u_int8_t get_tos() {
		if(version == 4) {
			return(_tos);
		} else {
			return(((ip6hdr2*)this)->get_tos());
		}
	}
	inline u_int32_t get_frag_id(unsigned max_len = 0) {
		if(version == 4) {
			return(ntohs(_id));
		} else {
			return(((ip6hdr2*)this)->get_frag_id(max_len));
		}
	}
	inline u_int16_t get_frag_data(unsigned max_len = 0) {
		if(if_likely(version == 4)) {
			return(ntohs(_frag_off));
		} else {
			return(((ip6hdr2*)this)->get_frag_data(max_len));
		}
	}
	inline bool is_more_frag(u_int16_t frag_data) {
		if(if_likely(version == 4)) {
			return(frag_data & IP_MF);
		} else {
			return(((ip6hdr2*)this)->is_more_frag(frag_data));
		}
	}
	inline u_int16_t get_frag_offset(u_int16_t frag_data) {
		if(if_likely(version == 4)) {
			return((frag_data & IP_OFFMASK) << 3);
		} else {
			return(((ip6hdr2*)this)->get_frag_offset(frag_data));
		}
	}
	inline void clear_frag_data(unsigned max_len = 0) {
		if(version == 4) {
			_frag_off = 0;
		} else {
			((ip6hdr2*)this)->clear_frag_data(max_len);
		}
	}
	inline u_int8_t get_ttl() {
		if(version == 4) {
			return(_ttl);
		} else {
			return(((ip6hdr2*)this)->hlim);
		}
	}
	inline void set_ttl(u_int8_t ttl) {
		if(version == 4) {
			_ttl = ttl;
		} else {
		}
	}
	inline u_int8_t _get_protocol(unsigned max_len = 0) {
		if(if_likely(version == 4)) {
			return(_protocol);
		} else {
			return(((ip6hdr2*)this)->_get_protocol(max_len));
		}
	}
	u_int8_t get_protocol_slow(unsigned max_len = 0);
	inline u_int8_t get_protocol(unsigned max_len = 0) {
		if(if_likely(version == 4 && _protocol != IPPROTO_ESP)) {
			return(_protocol);
		}
		return(get_protocol_slow(max_len));
	}
	inline void set_protocol(u_int8_t protocol) {
		if(version == 4) {
			_protocol = protocol;
		} else {
			((ip6hdr2*)this)->set_protocol(protocol);
		}
	}
	inline u_int16_t get_hdr_size(u_int8_t *proto_rslt = NULL, unsigned max_len = 0) {
		if(if_likely(version == 4)) {
			u_int16_t hdr_size = sizeof(iphdr2);
			if(if_unlikely(_protocol == IPPROTO_ESP)) {
				hdr_size += IPPROTO_ESP_HEADER_SIZE;
			}
			if(proto_rslt) {
				*proto_rslt = _protocol;
			}
			return(hdr_size);
		} else {
			return(((ip6hdr2*)this)->get_hdr_size(proto_rslt, max_len));
		}
	}
	inline u_int16_t get_footer_size(u_int8_t proto = (u_int8_t)-1, unsigned max_len = 0) {
		if(proto == (u_int8_t)-1) {
			proto = _get_protocol(max_len);
		}
		if(if_unlikely(proto == IPPROTO_ESP)) {
			u_int32_t tot_len = get_tot_len();
			if(if_likely(tot_len >= IPPROTO_ESP_FOOTER_SIZE && (!max_len || tot_len <= max_len))) {
				u_int8_t padding = *(u_int8_t*)((u_char*)this + tot_len - IPPROTO_ESP_FOOTER_SIZE);
				return(IPPROTO_ESP_FOOTER_SIZE + padding);
			}
		}
		return(0);
	}
	inline u_int16_t get_check() {
		if(version == 4) {
			return(ntohs(_check));
		} else {
			return(0);
		}
	}
	inline void set_check(u_int16_t check) {
		if(version == 4) {
			_check = htons(check);
		} else {
		}
	}
	inline u_int8_t get_ihl() {
		if(version == 4) {
			return(_ihl);
		} else {
			return(0);
		}
	}
	inline bool version_is_ok() {
		return(version == 4
		|| version == 6
		);
	}
	static inline iphdr2* create(unsigned version, u_int16_t alloc_size = 0) {
		if(version == 4) {
			u_int16_t size = alloc_size > sizeof(iphdr2) ? alloc_size : sizeof(iphdr2);
			iphdr2 *iphdr = (iphdr2*)new u_char[size];
			memset(iphdr, 0, size);
			iphdr->version = 4;
			iphdr->_ihl = 5;
			iphdr->_ttl = 50;
			return(iphdr);
		} else {
			u_int16_t size = alloc_size > sizeof(ip6hdr2) ? alloc_size : sizeof(ip6hdr2);
			ip6hdr2 *iphdr = (ip6hdr2*)new u_char[size];
			memset(iphdr, 0, size);
			iphdr->version = 6;
			return((iphdr2*)iphdr);
		}
	}
	static inline void destroy(iphdr2 *iphdr) {
		delete [] (u_char*)iphdr;
	}
	inline void md5_update_ip(MD5_CTX *ctx) {
		if(version == 4) {
			MD5_Update(ctx, &_saddr , sizeof(_saddr));
			MD5_Update(ctx, &_daddr , sizeof(_daddr));
		} else {
			((ip6hdr2*)this)->md5_update_ip(ctx);
		}
	}
	inline void md5_update_ip(sPacketDuplCheckProc *dcp) {
		if(version == 4) {
			dcp->data(&_saddr , sizeof(_saddr));
			dcp->data(&_daddr , sizeof(_daddr));
		} else {
			((ip6hdr2*)this)->md5_update_ip(dcp);
		}
	}
#if __BYTE_ORDER == __LITTLE_ENDIAN
	unsigned int _ihl:4;
	unsigned int version:4;
#elif __BYTE_ORDER == __BIG_ENDIAN
	unsigned int version:4;
	unsigned int _ihl:4;
#else
# error "Please fix <bits/endian.h>"
#endif 
	u_int8_t _tos;
	u_int16_t _tot_len;
	u_int16_t _id;
	u_int16_t _frag_off;
	u_int8_t _ttl;
	u_int8_t _protocol;
	u_int16_t _check;
	u_int32_t _saddr;
	u_int32_t _daddr;
	/*The options start here. */
#ifdef PACKED
} __attribute__((packed));
#else
};
#endif


struct vmPort {
	inline vmPort(u_int16_t port = 0) {
		this->port = port;
	}
	inline void setPort(u_int16_t port, bool ntoh = false) {
		this->port = port;
		if(ntoh) {
			this->port = ntohs(this->port);
		}
	}
	inline u_int16_t getPort(bool hton = false) const {
		return(hton ?
			htons(this->port) :
			this->port);
	}
	inline operator int() const {
		return(port);
	}
	vmPort &setFromString(const char *port, bool inv = false) {
		this->port = atoi(port);
		if(inv) {
			this->port = htons(this->port);
		}
		return(*this);
	}
	std::string getString() const;
	inline bool operator == (const vmPort& other) const {
		return(this->port == other.port);
	}
	inline bool operator != (const vmPort& other) const {
		return(this->port != other.port);
	}
	inline bool operator < (const vmPort& other) const { 
		return(this->port < other.port);
	}
	inline bool operator > (const vmPort& other) const { 
		return(this->port > other.port);
	}
	inline bool isSet() const {
		return(port != 0);
	}
	inline void clear() {
		port = 0;
	}
	inline vmPort inc(int inc = 1) {
		vmPort port = *this;
		port.port += inc;
		return(port);
	}
	inline vmPort dec(int dec = 1) {
		vmPort port = *this;
		port.port -= dec;
		return(port);
	}
	u_int16_t port;
};

inline std::ostream& operator << (std::ostream& os, const vmPort &port) {
	os << port.getPort();
	return(os);
}

struct tcphdr2{ 
	inline vmPort get_source() {
		return(ntohs(_source));
	}
	inline vmPort get_dest() {
		return(ntohs(_dest));
	}
	inline void set_source(vmPort port) {
		_source = htons(port.port);
	}
	inline void set_dest(vmPort port) {
		_dest = htons(port.port);
	}
	u_int16_t _source;
	u_int16_t _dest;
	u_int32_t seq;
	u_int32_t ack_seq;
#  if __BYTE_ORDER == __LITTLE_ENDIAN
	u_int16_t res1:4;
	u_int16_t doff:4;
	union {
		struct {
			u_int16_t fin:1;
			u_int16_t syn:1;
			u_int16_t rst:1;
			u_int16_t psh:1;
			u_int16_t ack:1;
			u_int16_t urg:1;
			u_int16_t res2:2;
		} __attribute__((packed)) flags_bit;
		u_int8_t flags;
	};
#  elif __BYTE_ORDER == __BIG_ENDIAN
	u_int16_t doff:4;
	u_int16_t res1:4;
	union {
		struct {
			u_int16_t res2:2;
			u_int16_t urg:1;
			u_int16_t ack:1;
			u_int16_t psh:1;
			u_int16_t rst:1;
			u_int16_t syn:1;
			u_int16_t fin:1;
		} __attribute__((packed)) flags_bit;
		u_int8_t flags;
	};
#  else
#   error "Adjust your <bits/endian.h> defines"
#  endif
	u_int16_t window;
	u_int16_t check;
	u_int16_t urg_ptr;
} __attribute__((packed));

struct udphdr2 {
	inline vmPort get_source() {
		return(ntohs(_source));
	}
	inline vmPort get_dest() {
		return(ntohs(_dest));
	}
	inline void set_source(vmPort port) {
		_source = htons(port.port);
	}
	inline void set_dest(vmPort port) {
		_dest = htons(port.port);
	}
        uint16_t        _source;
        uint16_t        _dest;
        uint16_t        len;
        uint16_t        check;
} __attribute__((packed));


struct vmIPport {
	inline vmIPport() {
	}
	inline vmIPport(vmIP ip, vmPort port) {
		this->ip = ip;
		this->port = port;
	}
	inline bool operator == (const vmIPport& other) const {
		return(this->port == other.port &&
		       this->ip == other.ip);
	}
	inline bool operator < (const vmIPport& other) const { 
		return(this->ip < other.ip ||
		       (this->ip == other.ip && this->port < other.port));
	}
	inline bool operator > (const vmIPport& other) const { 
		return(this->ip > other.ip ||
		       (this->ip == other.ip && this->port > other.port));
	}
	bool setFromString(const char *ip_port);
	std::string getString(bool ipv6_in_brackets = false) const {
		return(ip.getString(ipv6_in_brackets) + ":" + port.getString());
	}
	vmIP ip;
	vmPort port;
};


struct vmIPportLink {
	inline vmIPportLink() {
	}
	inline vmIPportLink(vmIP src_ip, vmPort src_port,
			    vmIP dst_ip, vmPort dst_port) 
		: src(src_ip, src_port),
		  dst(dst_ip, dst_port) {
	}
	inline bool operator == (const vmIPportLink& other) const {
		return(this->src == other.src &&
		       this->dst == other.dst);
	}
	inline bool operator < (const vmIPportLink& other) const { 
		return(this->src < other.src ||
		       (this->src == other.src && this->dst < other.dst));
	}
	vmIPport src;
	vmIPport dst;
};


struct vmIPmask_ {
	vmIPmask_() {
		ip.clear();
		mask = 0;
	}
	std::string getString(bool ipv6_in_brackets =  false) const {
		std::ostringstream outStr;
		outStr << ip.getString(ipv6_in_brackets);
		if(mask > 0 && mask < ip.bits()) {
			outStr << "/" << mask;
		}
		return(outStr.str());
	}
	bool setFromString(const char *ip_mask, const char **end_ptr = NULL) {
		clear();
		if(ip.setFromString(ip_mask, end_ptr)) {
			const char *mask_separator = strchr(end_ptr ? *end_ptr : ip_mask, '/');
			if(mask_separator) {
				++mask_separator;
				while(*mask_separator == ' ') {
					++mask_separator;
				}
				int _mask = atoi(mask_separator);
				if(_mask >= 0 && _mask <= ip.bits()) {
					mask = _mask;
				} else {
					mask = ip.bits();
				}
				if(end_ptr) {
					*end_ptr = mask_separator;
					while(isdigit(**end_ptr)) {
						++*end_ptr;
					}
				}
			} else {
				mask = ip.bits();
			}
			return(true);
		}
		return(false);
	}
	void clear() {
		ip.clear();
		mask = 0;
	}
	vmIP ip;
	u_int16_t mask;
};

struct vmIPmask : vmIPmask_ {
	vmIPmask() {
		ip.clear();
		mask = 0;
	}
	vmIPmask(vmIP ip, u_int16_t mask) {
		this->ip = ip;
		this->mask = mask;
	}
	vmIP network() {
		return(ip.network(mask));
	}
	vmIP broadcast() {
		return(ip.broadcast(mask));
	}
	void ip_list(std::list<vmIP> *ips) {
		vmIP network = this->network();
		vmIP broadcast = this->broadcast();
		vmIP ip_from = network;
		vmIP ip_to = broadcast;
		vmIP ip = ip_from;
		unsigned size = ip_list_size();
		for(unsigned i = 0; i < size; i++) {
			ips->push_back(ip);
			if(ip == ip_to) {
				break;
			}
			ip._inc();
		}
	}
	unsigned ip_list_size() {
		if(mask == ip.bits()) {
			return(1);
		} else if(mask < ip.bits()) {
			return(pow(2, ip.bits() - mask));
		}
		return(0);
	}
	u_int8_t host_bits() {
		return(mask <= ip.bits() ? ip.bits() - mask : 0);
	}
	inline bool operator < (const vmIPmask& other) const { 
		return(this->ip != other.ip ? this->ip < other.ip : this->mask < other.mask); 
	}
	inline bool operator > (const vmIPmask& other) const { 
		return(this->ip != other.ip ? this->ip > other.ip : this->mask > other.mask); 
	}
	inline bool operator == (const vmIPmask& other) const { 
		return(this->ip == other.ip && this->mask == other.mask); 
	}
};

struct vmIPmask_order2 : vmIPmask_ {
	vmIPmask_order2() {
		ip.clear();
		mask = 0;
	}
	vmIPmask_order2(vmIP ip, u_int16_t mask) {
		this->ip = ip;
		this->mask = mask;
	}
	inline bool operator < (const vmIPmask_order2& other) const { 
		return(this->mask != other.mask ? this->mask < other.mask : this->ip < other.ip); 
	}
};

struct vmIPmask_port {
	inline vmIPmask_port() {
	}
	inline vmIPmask_port(vmIPmask ip_mask, vmPort port) {
		this->ip_mask = ip_mask;
		this->port = port;
	}
	inline bool operator == (const vmIPmask_port& other) const {
		return(this->port == other.port &&
		       this->ip_mask == other.ip_mask);
	}
	inline bool operator < (const vmIPmask_port& other) const { 
		return(this->ip_mask < other.ip_mask ||
		       (this->ip_mask == other.ip_mask && this->port < other.port));
	}
	inline bool operator > (const vmIPmask_port& other) const { 
		return(this->ip_mask > other.ip_mask ||
		       (this->ip_mask == other.ip_mask && this->port > other.port));
	}
	std::string getString(bool ipv6_in_brackets = false) const {
		return(ip_mask.getString(ipv6_in_brackets) + ":" + port.getString());
	}
	vmIPmask ip_mask;
	vmPort port;
};


inline vmIP str_2_vmIP(const char *str) {
	vmIP vm_ip;
	vm_ip.setFromString(str);
	return(vm_ip);
}

bool str_2_vmIP_scope(const char *str, vmIP *ip, std::string *scope);


inline vmIP ipv4_2_vmIP(u_int32_t ip, bool ntoh = false) {
	vmIP vm_ip;
	vm_ip.setIPv4(ip, ntoh);
	return(vm_ip);
}

inline bool ip_is_v4(const char *ips) {
	sockaddr_in sa;
	return(inet_pton(AF_INET, ips, &sa.sin_addr) != 0);
}

inline bool ip_is_v6(const char *ips) {
	struct sockaddr_in6 sa;
	return(inet_pton(AF_INET6, ips, &sa.sin6_addr) != 0);
}

inline int ip_is_valid(const char *ips) {
	return(ip_is_v4(ips) ? 4 :
	       ip_is_v6(ips) ? 6 : 0);
}

inline bool string_is_look_like_ipv4(const char *str) {
	return(isdigit(str[0]) && (str[1] == '.' ||
	       (isdigit(str[1]) && (str[2] == '.' ||
	       (isdigit(str[2]) && str[3] == '.')))));
}

inline bool string_is_look_like_ipv6(const char *str) {
	if(str[0] == '[') {
		return(string_is_look_like_ipv6(str + 1));
	}
	return((isxdigit(str[0]) && (str[1] == ':' ||
	       (isxdigit(str[1]) && (str[2] == ':' ||
	       (isxdigit(str[2]) && (str[3] == ':' ||
	       (isxdigit(str[3]) && str[4] == ':'))))))) ||
	       (str[0] == ':' && (isxdigit(str[1]) ||
	       (str[1] == ':' && isxdigit(str[2])))));
}

inline int string_is_look_like_ip(const char *str) {
	return(string_is_look_like_ipv4(str) ? 4 :
	       string_is_look_like_ipv6(str) ? 6 : 0);
}

vmIP mysql_ip_2_vmIP(void *row, const char *column);

void socket_set_saddr(sockaddr_in *addr, vmIP ip, vmPort port);
void socket_set_saddr(sockaddr_in6 *addr, vmIP ip, vmPort port);
int socket_create(vmIP ip, int type, int protocol);
int socket_connect(int socket, vmIP ip, vmPort port, const char *scope = NULL);
int socket_bind(int socket, vmIP ip, vmPort port, const char *scope = NULL);
int socket_accept(int socket, vmIP *ip, vmPort *port);


#endif //IP_H
