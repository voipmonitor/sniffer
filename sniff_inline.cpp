#ifndef SNIFF_INLINE_C
#define SNIFF_INLINE_C

#include "voipmonitor.h"

#ifdef FREEBSD
#include <sys/types.h>
#endif

#include <syslog.h>
#include <net/ethernet.h>
#include <iomanip>

#include "tcpreassembly.h"
#include "sniff.h"
#include "sniff_inline.h"
#include "audiocodes.h"
#include "filter_mysql.h"
#include "esp_decrypt.h"


#ifndef DEBUG_ALL_PACKETS
#define DEBUG_ALL_PACKETS false
#endif

#ifndef MAX
#define MAX(x,y) ((x) > (y) ? (x) : (y))
#endif

#ifndef MIN
#define MIN(x,y) ((x) < (y) ? (x) : (y))
#endif


extern int isSslIpPort(vmIP sip, vmPort sport, vmIP dip, vmPort dport);


extern int opt_udpfrag;
extern int opt_ipaccount;
extern int opt_skinny;
extern int opt_mgcp;
extern bool opt_enable_diameter;
extern char *mgcp_gateway_tcp_portmatrix;
extern char *mgcp_gateway_udp_portmatrix;
extern char *mgcp_callagent_tcp_portmatrix;
extern char *mgcp_callagent_udp_portmatrix;
extern int opt_dup_check_type;
extern int opt_dup_check_ipheader;
extern int opt_dup_check_ipheader_ignore_ttl;
extern int opt_dup_check_udpheader_ignore_checksum;
extern bool opt_dup_check_collision_test;
extern bool opt_esp_decrypt;
extern char *sipportmatrix;
extern char *httpportmatrix;
extern char *webrtcportmatrix;
extern char *skinnyportmatrix;
extern char *ss7portmatrix;
extern char *ss7_rudp_portmatrix;
extern char *diameter_tcp_portmatrix;
extern TcpReassembly *tcpReassemblyHttp;
extern TcpReassembly *tcpReassemblyWebrtc;
extern u_int64_t defrag_counter;
extern int opt_save_ip_from_encaps_ipheader_only_gre;


#if SNIFFER_INLINE_FUNCTIONS
inline 
#endif
unsigned get_udp_header_len(udphdr2 */*header_udp*/) {
	return(sizeof(udphdr2));
}

#if SNIFFER_INLINE_FUNCTIONS
inline 
#endif
unsigned get_udp_data_len(iphdr2 *header_ip, udphdr2 *header_udp, char** data, u_char *packet, unsigned caplen) {
	unsigned udp_hdr_len = get_udp_header_len(header_udp);
	u_char *udp_ptr = (u_char*)header_udp;
	if(if_unlikely(udp_ptr < packet || (unsigned)(udp_ptr - packet) > caplen ||
	   caplen - (unsigned)(udp_ptr - packet) < udp_hdr_len)) {
		*data = (char*)header_udp;
		return(0);
	}
	*data = (char*)header_udp + udp_hdr_len;
	unsigned cap_rem = caplen - (unsigned)((u_char*)*data - packet);
	u_int8_t proto = 0;
	unsigned ip_rem = if_likely((u_char*)header_ip >= packet && (unsigned)((u_char*)header_ip - packet) <= caplen) ?
			  caplen - (unsigned)((u_char*)header_ip - packet) : 0;
	u_int16_t ip_hdr_size = header_ip->get_hdr_size(&proto, ip_rem);
	if(if_unlikely(ip_hdr_size == (u_int16_t)-1)) {
		return(0);
	}
	u_int16_t ip_footer_size = if_unlikely(proto == IPPROTO_ESP) ? header_ip->get_footer_size(proto, ip_rem) : 0;
	u_int32_t tot_len = header_ip->get_tot_len();
	u_int32_t hdr_total = (u_int32_t)ip_hdr_size + (u_int32_t)ip_footer_size + udp_hdr_len;
	bool unspec_tot_len = if_unlikely(tot_len == 0) ? (header_ip->version == 4) :
			      (if_unlikely(tot_len == sizeof(ip6hdr2)) && header_ip->version == 6 && proto != IPPROTO_ESP);
	unsigned tot_rem = if_unlikely(unspec_tot_len) ? cap_rem : (tot_len > hdr_total ? (unsigned)(tot_len - hdr_total) : 0);
	u_int16_t udp_len = ntohs(header_udp->len);
	unsigned udp_rem = if_unlikely(!udp_len) ? cap_rem : (udp_len > sizeof(udphdr2) ? (unsigned)(udp_len - sizeof(udphdr2)) : 0);
	return(MIN(tot_rem, MIN(udp_rem, cap_rem)));
}

#if SNIFFER_INLINE_FUNCTIONS
inline 
#endif
unsigned get_tcp_header_len(tcphdr2 *header_tcp) {
	return(header_tcp->doff * 4);
}

#if SNIFFER_INLINE_FUNCTIONS
inline 
#endif
unsigned get_tcp_data_len(iphdr2 *header_ip, tcphdr2 *header_tcp, char** data, u_char *packet, unsigned caplen) {
	u_char *tcp_ptr = (u_char*)header_tcp;
	if(if_unlikely(tcp_ptr < packet || (unsigned)(tcp_ptr - packet) > caplen ||
	   caplen - (unsigned)(tcp_ptr - packet) < sizeof(tcphdr2))) {
		*data = (char*)header_tcp;
		return(0);
	}
	unsigned tcp_hdr_len = get_tcp_header_len(header_tcp);
	if(if_unlikely(tcp_hdr_len < sizeof(tcphdr2) ||
	   caplen - (unsigned)(tcp_ptr - packet) < tcp_hdr_len)) {
		*data = (char*)header_tcp;
		return(0);
	}
	*data = (char*)header_tcp + tcp_hdr_len;
	unsigned cap_rem = caplen - (unsigned)((u_char*)*data - packet);
	u_int8_t proto = 0;
	unsigned ip_rem = if_likely((u_char*)header_ip >= packet && (unsigned)((u_char*)header_ip - packet) <= caplen) ?
			  caplen - (unsigned)((u_char*)header_ip - packet) : 0;
	u_int16_t ip_hdr_size = header_ip->get_hdr_size(&proto, ip_rem);
	if(if_unlikely(ip_hdr_size == (u_int16_t)-1)) {
		return(0);
	}
	u_int16_t ip_footer_size = if_unlikely(proto == IPPROTO_ESP) ? header_ip->get_footer_size(proto, ip_rem) : 0;
	u_int32_t tot_len = header_ip->get_tot_len();
	u_int32_t hdr_total = (u_int32_t)ip_hdr_size + (u_int32_t)ip_footer_size + tcp_hdr_len;
	bool unspec_tot_len = if_unlikely(tot_len == 0) ? (header_ip->version == 4) :
			      (if_unlikely(tot_len == sizeof(ip6hdr2)) && header_ip->version == 6 && proto != IPPROTO_ESP);
	unsigned tot_rem = if_unlikely(unspec_tot_len) ? cap_rem : (tot_len > hdr_total ? (unsigned)(tot_len - hdr_total) : 0);
	return(MIN(tot_rem, cap_rem));
}

#if SNIFFER_INLINE_FUNCTIONS
inline 
#endif
unsigned get_sctp_data_len(iphdr2 *header_ip, char** data, u_char *packet, unsigned caplen) {
	unsigned sizeOfSctpHeader = 12;
	u_char *ip_ptr = (u_char*)header_ip;
	if(if_unlikely(ip_ptr < packet || (unsigned)(ip_ptr - packet) >= caplen)) {
		*data = NULL;
		return(0);
	}
	unsigned ip_rem = caplen - (unsigned)(ip_ptr - packet);
	u_int16_t ip_hdr_size = header_ip->get_hdr_size(NULL, ip_rem);
	if(if_unlikely(ip_hdr_size == (u_int16_t)-1 || ip_rem < ip_hdr_size + sizeOfSctpHeader)) {
		*data = NULL;
		return(0);
	}
	*data = (char*)header_ip + ip_hdr_size + sizeOfSctpHeader;
	u_int32_t tot_len = header_ip->get_tot_len();
	unsigned tot_rem = tot_len > (u_int32_t)ip_hdr_size + sizeOfSctpHeader ?
			   (unsigned)(tot_len - ip_hdr_size - sizeOfSctpHeader) : 0;
	return(MIN(tot_rem, ip_rem - ip_hdr_size - sizeOfSctpHeader));
}

#if SNIFFER_INLINE_FUNCTIONS
inline 
#endif
iphdr2 *convertHeaderIP_GRE(iphdr2 *header_ip, unsigned max_len) {
	u_int16_t ip_hdr_size = header_ip->get_hdr_size(NULL, max_len);
	if(if_unlikely(ip_hdr_size == (u_int16_t)-1 || max_len < ip_hdr_size + sizeof(gre_hdr))) {
		return(NULL);
	}
	gre_hdr *grehdr = (gre_hdr*)((char*)header_ip + ip_hdr_size);
	u_int16_t grehdr_protocol = ntohs(grehdr->protocol);
	if(grehdr->version == 0 && (grehdr_protocol == 0x6558 || grehdr_protocol == 0x88BE || grehdr_protocol == 0x22EB)) {
		// 0x6558 - GRE          - header size 8 bytes
		// 0x88BE - GRE & ERSPAN - headers size 4 bytes (GRE ERSPAN) 
		//                         + 4 (if seq - sequence number) 
		//                         + 4 (if key - key) 
		//                         + 8 (if seq - Encapsulated Remote Switch Packet ANalysis)
		unsigned header_eth_offset = 0;
		bool erspan_2_3 = false;
		switch(grehdr_protocol) {
		case 0x6558:
			header_eth_offset = 4 + 
					    (grehdr->seq ? 4 : 0) + 
					    (grehdr->key ? 4 : 0);
			break;
		case 0x88BE:
			header_eth_offset = 4 + 
					    (grehdr->seq ? 4 : 0) + 
					    (grehdr->key ? 4 : 0);
			if(grehdr->seq) {
				erspan_2_3 = true;
			}
			break;
		case 0x22EB:
			header_eth_offset = 4 + 
					    (grehdr->seq ? 4 : 0) + 
					    (grehdr->key ? 4 : 0);
			erspan_2_3 = true;
			break;
		default:
			header_eth_offset = 8;
		}
		if(erspan_2_3) {
			if(if_unlikely(ip_hdr_size + header_eth_offset + 1 > max_len)) {
				return(NULL);
			}
			u_char *erspan_pointer = (u_char*)((char*)header_ip + ip_hdr_size + header_eth_offset);
			u_int8_t erspan_version = (*(u_int8_t*)erspan_pointer >> 4) & 0x0F;
			if(erspan_version == 2) {
				if(if_unlikely(ip_hdr_size + header_eth_offset + 12 > max_len)) {
					return(NULL);
				}
				header_eth_offset += 12;
				u_int8_t erspan_subheader = *(u_int8_t*)(erspan_pointer + 11) & 0x01;
				if(erspan_subheader) {
					header_eth_offset += 8;
				}
			} else {
				header_eth_offset += 8;
			}
		}
		if(if_unlikely(ip_hdr_size + header_eth_offset + sizeof(ether_header) > max_len)) {
			return(NULL);
		}
		struct ether_header *header_eth = (struct ether_header *)((char*)header_ip + ip_hdr_size + header_eth_offset);
		unsigned int vlanoffset;
		u_int16_t protocol = 0;
		if(header_eth->ether_type == 129) {
			// VLAN tag
			vlanoffset = 0;
			do {
				if(if_unlikely(ip_hdr_size + header_eth_offset + sizeof(ether_header) + vlanoffset + 4 > max_len)) {
					return(NULL);
				}
				protocol = *(u_int16_t*)((char*)header_eth + sizeof(ether_header) + vlanoffset + 2);
				vlanoffset += 4;
			} while(protocol == 129);
			//XXX: this is very ugly hack, please do it right! (it will work for "08 00" which is IPV4 but not for others! (find vlan_header or something)
		} else {
			vlanoffset = 0;
			protocol = header_eth->ether_type;
		}
		unsigned inner_offset = ip_hdr_size + header_eth_offset + sizeof(ether_header) + vlanoffset;
		if((htons(protocol) == ETHERTYPE_IP && inner_offset + sizeof(iphdr2) <= max_len) ||
		   (VM_IPV6 && htons(protocol) == ETHERTYPE_IPV6 && inner_offset + sizeof(ip6hdr2) <= max_len)) {
			header_ip = (iphdr2*)((char*)header_eth + sizeof(ether_header) + vlanoffset);
		} else {
			return(NULL);
		}
	} else if(grehdr->version == 0 && grehdr_protocol == 0x800 &&
		  ip_hdr_size + 4 + sizeof(iphdr2) <= max_len &&
		  ((iphdr2*)((char*)header_ip + ip_hdr_size + 4))->version_is_ok()) {
		header_ip = (iphdr2*)((char*)header_ip + ip_hdr_size + 4);
	} else if(grehdr->version == 0 &&
		  (grehdr_protocol == 0x8847 ||
		   (grehdr_protocol == 0x800 &&
		    ip_hdr_size + 4 + sizeof(iphdr2) <= max_len &&
		    !((iphdr2*)((char*)header_ip + ip_hdr_size + 4))->version_is_ok()))) {
		// 0x88BE - GRE & MPLS - + 4 bytes (GRE) + N * 4 bytes (MPLS)
		u_int header_ip_offset = ip_hdr_size + 4;
		if(if_unlikely(header_ip_offset + 4 + sizeof(iphdr2) > max_len)) {
			return(NULL);
		}
		u_int8_t mpls_bottomOfLabelStackFlag;
		do {
			mpls_bottomOfLabelStackFlag = *((u_int8_t*)header_ip + header_ip_offset + 2) & 1;
			header_ip_offset += 4;
		} while(mpls_bottomOfLabelStackFlag == 0 && header_ip_offset + 4 + sizeof(iphdr2) <= max_len);
		if(header_ip_offset + sizeof(iphdr2) <= max_len &&
		   ((iphdr2*)((char*)header_ip + header_ip_offset))->version_is_ok()) {
			header_ip = (iphdr2*)((char*)header_ip + header_ip_offset);
		} else {
			return(NULL);
		}
	} else {
		return(NULL);
	}
	return(header_ip);
}

#if SNIFFER_INLINE_FUNCTIONS
inline __attribute__((noinline))
#else
static __attribute__((noinline))
#endif
bool parseEtherHeader_slow(int pcapLinklayerHeaderType, u_char* packet, u_int32_t caplen,
			   ether_header **header_eth, u_char **header_ppp_o_e,
			   u_int16_t &header_ip_offset, u_int16_t &protocol, u_int16_t &vlan,
			   bool *bad_dlt) {
	header_ip_offset = 0;
	protocol = 0;
	vlan = VLAN_NOSET;
	if(header_eth) {
		*header_eth = NULL;
	}
	if(header_ppp_o_e) {
		*header_ppp_o_e = NULL;
	}
	if(bad_dlt) {
		*bad_dlt = false;
	}
	if(if_unlikely(!packet)) {
		return(false);
	}
	bool exists_vlan = false;
	switch(pcapLinklayerHeaderType) {
		case DLT_LINUX_SLL:
		case DLT_LINUX_SLL2:
			{
			const u_int32_t sll_hdr_size = pcapLinklayerHeaderType == DLT_LINUX_SLL ?
						       sizeof(sll_header) :
						       sizeof(sll2_header);
			if(if_unlikely(caplen < sll_hdr_size)) {
				return(false);
			}
			const u_int32_t rem = caplen - sll_hdr_size;
			u_int32_t ip_offset = 0;
			u_int16_t _protocol = htons(pcapLinklayerHeaderType == DLT_LINUX_SLL ?
						     ((sll_header*)packet)->sll_protocol :
						     ((sll2_header*)packet)->sll2_protocol);
			if(_protocol == 0x8100) {
				// VLAN tag
				exists_vlan = true;
			} else {
				protocol = _protocol;
			}
			if(exists_vlan) {
				u_int16_t _protocol;
				do {
					if(if_unlikely(rem - ip_offset < 4)) {
						return(false);
					}
					vlan = htons(*(u_int16_t*)(packet + sll_hdr_size + ip_offset)) & 0xFFF;
					_protocol = htons(*(u_int16_t*)(packet + sll_hdr_size + ip_offset + 2));
					ip_offset += 4;
				} while(_protocol == 0x8100);
				protocol = _protocol;
			}
			ip_offset += sll_hdr_size;
			if(if_unlikely(ip_offset >= 0xFFFF)) {
				return(false);
			}
			header_ip_offset = (u_int16_t)ip_offset;
			}
			break;
		case DLT_ATM_RFC1483:
		case DLT_EN10MB:
			{
			u_int32_t link_header_offset = pcapLinklayerHeaderType == DLT_ATM_RFC1483 ? 10 : 0;
			if(if_unlikely(caplen < link_header_offset + sizeof(ether_header))) {
				return(false);
			}
			ether_header *_header_eth = (ether_header*)((char*)packet + link_header_offset);
			u_int16_t ether_type = htons(_header_eth->ether_type);
			if(ether_type == 0x8903) { // Cisco FabricPath
				link_header_offset += 20;
				if(if_unlikely(caplen < link_header_offset + sizeof(ether_header))) {
					return(false);
				}
				_header_eth = (ether_header*)((char*)packet + link_header_offset);
				ether_type = htons(_header_eth->ether_type);
			}
			const u_int32_t eth_end = link_header_offset + sizeof(ether_header);
			const u_int32_t rem = caplen - eth_end;
			u_int32_t ip_offset = 0;
			switch(ether_type) {
			case 0x8100:
				// VLAN tag
				exists_vlan = true;
				//XXX: this is very ugly hack, please do it right! (it will work for "08 00" which is IPV4 but not for others! (find vlan_header or something)
				break;
			case 0x88A8:
				// IEEE 8021ad
				if(if_unlikely(rem < 4)) {
					return(false);
				}
				ip_offset = 4;
				protocol = htons(*(u_int16_t*)(packet + eth_end + 2));
				if(protocol == 0x8100) {
					// VLAN tag
					exists_vlan = true;
				}
				break;
			case 0x8926:
				// VN-Tag
				if(if_unlikely(rem < 6)) {
					return(false);
				}
				ip_offset = 6;
				protocol = htons(*(u_int16_t*)(packet + eth_end + 4));
				if(protocol == 0x8100) {
					// VLAN tag
					exists_vlan = true;
				}
				break;
			case 0x8864:
				// PPPoE
				if(if_unlikely(rem < 8)) {
					return(false);
				}
				if(htons(*(u_int16_t*)(packet + eth_end + 6)) == 0x0021) { // Point To Point protocol IPv4
					if(header_ppp_o_e) {
						*header_ppp_o_e = packet + eth_end;
					}
					ip_offset = 8;
					protocol = ETHERTYPE_IP;
				} else {
					ip_offset = 0;
					protocol = 0;
				}
				break;
			case 0x8847:
				// MPLS
				u_int8_t mpls_bottomOfLabelStackFlag;
				do {
					if(if_unlikely(rem - ip_offset < 4)) {
						return(false);
					}
					mpls_bottomOfLabelStackFlag = *((u_int8_t*)packet + eth_end + ip_offset + 2) & 1;
					ip_offset += 4;
				} while(mpls_bottomOfLabelStackFlag == 0);
				protocol = ETHERTYPE_IP;
				break;
			default:
				protocol = ether_type;
			}
			if(exists_vlan) {
				u_int16_t _protocol;
				do {
					if(if_unlikely(rem - ip_offset < 4)) {
						return(false);
					}
					vlan = htons(*(u_int16_t*)(packet + eth_end + ip_offset)) & 0xFFF;
					_protocol = htons(*(u_int16_t*)(packet + eth_end + ip_offset + 2));
					ip_offset += 4;
				} while(_protocol == 0x8100);
				if(_protocol == 0x8864) { // PPPoE
					if(if_unlikely(rem - ip_offset < 8)) {
						return(false);
					}
					if(htons(*(u_int16_t*)(packet + eth_end + ip_offset + 6)) == 0x0021) { // Point To Point protocol IPv4
						if(header_ppp_o_e) {
							*header_ppp_o_e = packet + eth_end + ip_offset;
						}
						ip_offset += 8;
						protocol = ETHERTYPE_IP;
					} else {
						protocol = _protocol;
					}
				} else {
					protocol = _protocol;
				}
			}
			ip_offset += eth_end;
			if(if_unlikely(ip_offset >= 0xFFFF)) {
				return(false);
			}
			header_ip_offset = (u_int16_t)ip_offset;
			if(header_eth) {
				*header_eth = _header_eth;
			}
			}
			break;
		case DLT_RAW:
			header_ip_offset = 0;
			protocol = ETHERTYPE_IP;
			break;
		case DLT_IEEE802_11_RADIO:
			if(if_unlikely(caplen < 52)) {
				return(false);
			}
			header_ip_offset = 52;
			protocol = ETHERTYPE_IP;
			break;
		case DLT_MTP2_WITH_PHDR:
		case DLT_MTP2:
			header_ip_offset = 0xFFFF;
			protocol = 0;
			break;
		case DLT_NULL:
			if(if_unlikely(caplen < 4)) {
				return(false);
			}
			header_ip_offset = 4;
			protocol = ETHERTYPE_IP;
			break;
		default:
			if(bad_dlt) {
				*bad_dlt = true;
			}
			return(false);
	}
	return(true);
}

#if SNIFFER_INLINE_FUNCTIONS
inline 
#endif
bool parseEtherHeader(int pcapLinklayerHeaderType, u_char* packet, u_int32_t caplen,
		      ether_header **header_eth, u_char **header_ppp_o_e,
		      u_int16_t &header_ip_offset, u_int16_t &protocol, u_int16_t &vlan,
		      bool *bad_dlt) {
	if(if_likely(pcapLinklayerHeaderType == DLT_EN10MB && packet && caplen >= sizeof(ether_header))) {
		ether_header *_header_eth = (ether_header*)packet;
		if(if_likely(_header_eth->ether_type == htons(ETHERTYPE_IP))) {
			if(header_eth) {
				*header_eth = _header_eth;
			}
			if(header_ppp_o_e) {
				*header_ppp_o_e = NULL;
			}
			if(bad_dlt) {
				*bad_dlt = false;
			}
			header_ip_offset = sizeof(ether_header);
			protocol = ETHERTYPE_IP;
			vlan = VLAN_NOSET;
			return(true);
		}
	}
	return(parseEtherHeader_slow(pcapLinklayerHeaderType, packet, caplen,
				     header_eth, header_ppp_o_e,
				     header_ip_offset, protocol, vlan, bad_dlt));
}

#if SNIFFER_INLINE_FUNCTIONS
inline __attribute__((noinline))
#else
static __attribute__((noinline))
#endif
int findNextHeaderIp_slow(iphdr2 *header_ip, unsigned header_ip_offset, u_char *packet, unsigned caplen, u_int8_t *flags) {
	extern unsigned opt_udp_port_l2tp;
	extern unsigned opt_udp_port_tzsp;
	extern unsigned opt_udp_port_vxlan;
	extern unsigned opt_udp_port_hperm;
	extern bool opt_icmp_process_data;
	extern bool opt_audiocodes;
	extern unsigned opt_udp_port_audiocodes;
	extern unsigned opt_tcp_port_audiocodes;
	if(if_unlikely(caplen <= header_ip_offset)) {
		return(0);
	}
	unsigned ip_caplen = caplen - header_ip_offset;
	if(if_unlikely(ip_caplen < sizeof(iphdr2) ||
	   (header_ip->version == 6 && ip_caplen < sizeof(ip6hdr2)))) {
		return(0);
	}
	u_int8_t raw_proto = 0;
	u_int16_t ip_hdr_size = header_ip->get_hdr_size(&raw_proto, ip_caplen);
	if(if_unlikely(ip_hdr_size == (u_int16_t)-1 || ip_hdr_size > ip_caplen)) {
		return(0);
	}
	u_int8_t ip_protocol = if_likely(raw_proto != IPPROTO_ESP) ? raw_proto : header_ip->get_protocol(ip_caplen);
	int rslt_offset = 0;
	if(ip_protocol == IPPROTO_IPIP) {
		// ip in ip protocol
		rslt_offset = ip_hdr_size;
	} else if(ip_protocol == IPPROTO_GRE) {
		// gre protocol
		iphdr2 *header_ip_next = convertHeaderIP_GRE(header_ip, ip_caplen);
		if(header_ip_next) {
			rslt_offset = (u_char*)header_ip_next - (u_char*)header_ip;
		} else {
			return(-1);
		}
	} else if(ip_protocol == IPPROTO_UDP &&
		  header_ip->get_tot_len() + header_ip_offset == caplen &&
		  header_ip->get_tot_len() > ip_hdr_size + sizeof(udphdr2) &&
		  IS_RTP((char*)header_ip + ip_hdr_size + sizeof(udphdr2), header_ip->get_tot_len() - ip_hdr_size - sizeof(udphdr2))) {
		return(0);
	} else if(opt_udp_port_l2tp &&
		  ip_protocol == IPPROTO_UDP &&									// Layer 2 Tunelling protocol / UDP
		  ip_caplen >= ip_hdr_size + sizeof(udphdr2) + 10 &&
		  (unsigned)((udphdr2*)((char*)header_ip + ip_hdr_size))->get_dest() == opt_udp_port_l2tp &&	// check destination port (default 1701)
		  (unsigned)((udphdr2*)((char*)header_ip + ip_hdr_size))->get_source() == opt_udp_port_l2tp &&	// check source port (default 1701)
		  htons(((udphdr2*)((char*)header_ip + ip_hdr_size))->len) > (sizeof(udphdr2) + 10)) {		// check minimal length
		unsigned int l2tp_length = 6;	// flags (2) + tunel id (2) + session id (2)
		unsigned int ptp_length = 4;	// address (1) + control (1) + protocol (2)
		unsigned int l2tp_offset = ip_hdr_size + sizeof(udphdr2);
		u_int16_t l2tp_flags = htons(*(u_int16_t*)((unsigned char*)header_ip + l2tp_offset));
		if(l2tp_flags & 0x4000) {	// length bit - length field is present
			l2tp_length += 2;
		}
		unsigned int ptp_offset = l2tp_offset + l2tp_length;
		unsigned int next_header_ip_offset = 0;
		if(ptp_offset + ptp_length <= ip_caplen &&
		   *((unsigned char*)header_ip + ptp_offset + 1) == 0x03 &&				// check control (0x03)
		   htons(*(u_int16_t*)((unsigned char*)header_ip + ptp_offset + 2)) == 0x0021) {	// check ptp protocol IPv4 (0x0021)
			next_header_ip_offset = ptp_offset + ptp_length;
		}
		rslt_offset = next_header_ip_offset;
	} else if(opt_udp_port_tzsp &&
		  ip_protocol == IPPROTO_UDP &&									// TZSP
		  ip_caplen >= ip_hdr_size + sizeof(udphdr2) + 5 + sizeof(ether_header) &&
		  ((unsigned)((udphdr2*)((char*)header_ip + ip_hdr_size))->get_dest() == opt_udp_port_tzsp ||	// check destination port (default 0x9090)
		   (unsigned)((udphdr2*)((char*)header_ip + ip_hdr_size))->get_source() == opt_udp_port_tzsp) &&	// check source port (default 0x9090)
		  htons(((udphdr2*)((char*)header_ip + ip_hdr_size))->len) > 
							 (sizeof(udphdr2) + 5 + sizeof(ether_header))) {	// check minimal length
		unsigned int tzsp_length = 5;									// version (1) + type (1) + protocol (2) + ... + end (1)
		unsigned int tzsp_offset = ip_hdr_size + sizeof(udphdr2);
		unsigned int next_header_ip_offset = 0;
		if(*((unsigned char*)header_ip + tzsp_offset) == 1 &&						// check version (1)
		   htons(*(u_int16_t*)((unsigned char*)header_ip + tzsp_offset + 2)) == 1) {			// check ethernet protocol (1)
			while(*((unsigned char*)header_ip + tzsp_offset + tzsp_length - 1) != 1 &&		// find end (1)
			      tzsp_length < 10) {
				if(tzsp_offset + tzsp_length + sizeof(ether_header) < ip_caplen) {
					++tzsp_length;
				} else {
					break;
				}
			}
			if(*((unsigned char*)header_ip + tzsp_offset + tzsp_length - 1) == 1) {			// check find end (1)
				next_header_ip_offset = tzsp_offset + tzsp_length + sizeof(ether_header);
			}
		}
		rslt_offset = next_header_ip_offset;
	} else if(opt_udp_port_vxlan &&
		  ip_protocol == IPPROTO_UDP &&									// VXLAN
		  ip_caplen >= ip_hdr_size + sizeof(udphdr2) + 8 + sizeof(ether_header) + sizeof(iphdr2) &&
		  (unsigned)((udphdr2*)((char*)header_ip + ip_hdr_size))->get_dest() == opt_udp_port_vxlan &&	// check source port (default 0x9090)
		  htons(((udphdr2*)((char*)header_ip + ip_hdr_size))->len) > 
							 (sizeof(udphdr2) + 8 + sizeof(ether_header) + sizeof(iphdr2))) {	// check minimal length
		unsigned int vxlan_length = 8;
		unsigned int vxlan_offset = ip_hdr_size + sizeof(udphdr2);
		unsigned int next_header_ip_offset = 0;
		if(*((unsigned char*)((char*)header_ip + vxlan_offset)) == 0x08 &&				// check first vxlan byte
		   (htons(((ether_header*)((char*)header_ip + vxlan_offset + vxlan_length))->ether_type) == ETHERTYPE_IP ||
		    (VM_IPV6 && htons(((ether_header*)((char*)header_ip + vxlan_offset + vxlan_length))->ether_type) == ETHERTYPE_IPV6))) {
			unsigned int _next_header_ip_offset = vxlan_offset + vxlan_length + sizeof(ether_header);
			if(((iphdr2*)((char*)header_ip + _next_header_ip_offset))->version_is_ok()) {
				next_header_ip_offset = _next_header_ip_offset;
			}
		}
		rslt_offset = next_header_ip_offset;
	} else if(opt_udp_port_hperm &&
		  ip_protocol == IPPROTO_UDP &&									// HP ERM
		  ip_caplen >= ip_hdr_size + sizeof(udphdr2) + 12 + sizeof(ether_header) + sizeof(iphdr2) &&
		  (unsigned)((udphdr2*)((char*)header_ip + ip_hdr_size))->get_dest() == opt_udp_port_hperm &&	// check source port (default 0x9090)
		  htons(((udphdr2*)((char*)header_ip + ip_hdr_size))->len) >
							 (sizeof(udphdr2) + 10 + sizeof(ether_header) + sizeof(iphdr2))) {	// check minimal length
		unsigned int hperm_length = 12;
		unsigned int hperm_offset = ip_hdr_size + sizeof(udphdr2);
		unsigned int next_header_ip_offset = 0;
		if (htons(((ether_header*)((char*)header_ip + hperm_offset + hperm_length))->ether_type) == ETHERTYPE_IP ||
		    (VM_IPV6 && htons(((ether_header*)((char*)header_ip + hperm_offset + hperm_length))->ether_type) == ETHERTYPE_IPV6)) {
			unsigned int _next_header_ip_offset = hperm_offset + hperm_length + sizeof(ether_header);
			if(((iphdr2*)((char*)header_ip + _next_header_ip_offset))->version_is_ok()) {
				next_header_ip_offset = _next_header_ip_offset;
			}
		}
		rslt_offset = next_header_ip_offset;
	} else if(opt_audiocodes &&
		  ((opt_udp_port_audiocodes &&
		    ip_protocol == IPPROTO_UDP &&
		    ip_caplen >= ip_hdr_size + sizeof(udphdr2) &&
		    ((unsigned)((udphdr2*)((char*)header_ip + ip_hdr_size))->get_source() == opt_udp_port_audiocodes ||
		     (unsigned)((udphdr2*)((char*)header_ip + ip_hdr_size))->get_dest() == opt_udp_port_audiocodes)) ||
		   (opt_tcp_port_audiocodes &&
		    ip_protocol == IPPROTO_TCP &&
		    ip_caplen >= ip_hdr_size + sizeof(tcphdr2) &&
		    ((unsigned)((tcphdr2*)((char*)header_ip + ip_hdr_size))->get_source() == opt_tcp_port_audiocodes ||
		     (unsigned)((tcphdr2*)((char*)header_ip + ip_hdr_size))->get_dest() == opt_tcp_port_audiocodes)))) {
		u_char *data = NULL;
		int datalen = 0;
		unsigned udp_tcp_header_length;
		if(ip_protocol == IPPROTO_UDP) {
			udphdr2 *header_udp = (udphdr2*)((char*)header_ip + ip_hdr_size);
			datalen =  get_udp_data_len(header_ip, header_udp,
						    (char**)&data, packet, caplen);
			udp_tcp_header_length = sizeof(udphdr2); 
		} else {
			tcphdr2 *header_tcp = (tcphdr2*)((char*)header_ip + ip_hdr_size);
			datalen =  get_tcp_data_len(header_ip, header_tcp,
						    (char**)&data, packet, caplen);
			udp_tcp_header_length = header_tcp->doff * 4; 
		}
		sAudiocodes audiocodes;
		if(data && datalen > 0 &&
		   data >= packet && data <= packet + caplen &&
		   (unsigned)datalen <= (unsigned)(packet + caplen - data) &&
		   audiocodes.parse(data, datalen) && 
		   (audiocodes.ip_protocol_type == IPPROTO_UDP ||
		    audiocodes.ip_protocol_type == IPPROTO_TCP)) {
			if(flags) {
				*flags |= FLAG_AUDIOCODES;
			}
			rslt_offset = ip_hdr_size + udp_tcp_header_length + audiocodes.header_length_total;
		}
	} else if(opt_icmp_process_data &&
		  ip_protocol == IPPROTO_ICMP) {
		// icmp protocol
		unsigned int icmp_length = 8;
		if(ip_caplen >= ip_hdr_size + icmp_length + sizeof(iphdr2) &&
		   header_ip->get_tot_len() > ip_hdr_size + icmp_length + sizeof(iphdr2) &&
		   *(u_char*)((unsigned char*)header_ip + ip_hdr_size) == 3 &&
		   ((iphdr2*)((unsigned char*)header_ip + ip_hdr_size + icmp_length))->version_is_ok()) {
			rslt_offset = ip_hdr_size + icmp_length;
		} else {
			return(-1);
		}
	}
	if(rslt_offset > 0) {
		if(if_unlikely((unsigned)rslt_offset > ip_caplen || ip_caplen - (unsigned)rslt_offset < sizeof(iphdr2))) {
			return(-1);
		}
		u_int8_t ipv = ((iphdr2*)((char*)header_ip + rslt_offset))->version;
		if(if_unlikely(!(ipv == 4 || (VM_IPV6 && ipv == 6 && ip_caplen - (unsigned)rslt_offset >= sizeof(ip6hdr2))))) {
			return(-1);
		}
	}
	return(rslt_offset);
}

#if SNIFFER_INLINE_FUNCTIONS
inline 
#endif
int findNextHeaderIp(iphdr2 *header_ip, unsigned header_ip_offset, u_char *packet, unsigned caplen, u_int8_t *flags) {
	if(if_unlikely(caplen <= header_ip_offset)) {
		return(0);
	}
	unsigned ip_caplen = caplen - header_ip_offset;
	if(if_unlikely(ip_caplen < sizeof(iphdr2))) {
		return(0);
	}
	if(if_likely(header_ip->version == 4)) {
		u_int8_t proto = header_ip->_protocol;
		if(if_likely(proto == IPPROTO_UDP)) {
			if(if_unlikely(ip_caplen < sizeof(iphdr2) + sizeof(udphdr2))) {
				return(0);
			}
			extern unsigned opt_udp_port_l2tp;
			extern unsigned opt_udp_port_tzsp;
			extern unsigned opt_udp_port_vxlan;
			extern unsigned opt_udp_port_hperm;
			extern bool opt_audiocodes;
			extern unsigned opt_udp_port_audiocodes;
			udphdr2 *udp = (udphdr2*)((char*)header_ip + sizeof(iphdr2));
			u_int16_t dst = udp->get_dest();
			u_int16_t src = udp->get_source();
			if(if_likely(dst != opt_udp_port_vxlan &&
				     dst != opt_udp_port_tzsp &&
				     src != opt_udp_port_tzsp &&
				     dst != opt_udp_port_l2tp &&
				     dst != opt_udp_port_hperm &&
				     (!opt_audiocodes || (dst != opt_udp_port_audiocodes && src != opt_udp_port_audiocodes)))) {
				return(0);
			}
		} else if(proto == IPPROTO_TCP) {
			extern bool opt_audiocodes;
			extern unsigned opt_tcp_port_audiocodes;
			if(if_likely(!opt_audiocodes || !opt_tcp_port_audiocodes)) {
				return(0);
			}
		} else if(proto == IPPROTO_ICMP) {
			extern bool opt_icmp_process_data;
			if(if_likely(!opt_icmp_process_data)) {
				return(0);
			}
		} else if(proto != IPPROTO_IPIP && proto != IPPROTO_GRE && proto != IPPROTO_ESP) {
			return(0);
		}
	}
	return(findNextHeaderIp_slow(header_ip, header_ip_offset, packet, caplen, flags));
}

enum error_type {
	_na,
	bad_datalink,
	bad_eth_protocol,
	bad_ip_version,
	bad_ip_length
};

void pcapProcessEvalError(error_type error, pcap_pkthdr header, u_char *packet,
			  pcapProcessData *ppd, int pcapLinklayerHeaderType, pcap_dumper_t *pcapDumpHandle, const char *interfaceName);
void pcapProcessEvalError(error_type error, pcap_pkthdr_plus2 *header, u_char *packet,
			  pcapProcessData *ppd, int pcapLinklayerHeaderType, pcap_dumper_t *pcapDumpHandle, const char *interfaceName);

#if SNIFFER_INLINE_FUNCTIONS
inline 
#endif
int pcapProcess(sHeaderPacket **header_packet, int pushToStack_queue_index,
		pcap_block_store *block_store, int block_store_index,
		int ppf,
		pcapProcessData *ppd, int pcapLinklayerHeaderType, pcap_dumper_t *pcapDumpHandle, const char *interfaceName) {
	pcap_pkthdr_plus2 *pcap_header_plus2 = NULL;
	u_char *packet = NULL;
	if(header_packet) {
		if((*header_packet)->detect_headers & 0x01) {
			ppd->header_ip_encaps_offset = (*header_packet)->header_ip_encaps_offset;
			ppd->header_ip_offset = (*header_packet)->header_ip_offset;
			ppd->protocol = (*header_packet)->eth_protocol;
			ppd->header_ip = ppd->header_ip_offset == 0xFFFF ? NULL : (iphdr2*)(HPP(*header_packet) + ppd->header_ip_offset);
			ppd->pid = (*header_packet)->pid;
		} else {
			ppd->pid.clear();
			bool bad_dlt = false;
			if(if_likely(parseEtherHeader(pcapLinklayerHeaderType, HPP(*header_packet), HPH(*header_packet)->caplen,
					    &ppd->header_eth, NULL,
					    ppd->header_ip_offset, ppd->protocol, ppd->pid.vlan, &bad_dlt))) {
				ppd->header_ip_encaps_offset = 0xFFFF;
				(*header_packet)->detect_headers |= 0x01;
				(*header_packet)->header_ip_encaps_offset = ppd->header_ip_encaps_offset;
				(*header_packet)->header_ip_offset = ppd->header_ip_offset;
				(*header_packet)->eth_protocol = ppd->protocol;
				(*header_packet)->pid = ppd->pid;
				if(if_unlikely(!(ppd->protocol == ETHERTYPE_IP ||
				     (VM_IPV6 && ppd->protocol == ETHERTYPE_IPV6) ||
				     ppd->header_ip_offset == 0xFFFF))) {
					if(sverb.tcpreplay) {
						if(ppd->protocol == 0) {
							ppd->header_ip_offset += 2;
							ppd->protocol = ETHERTYPE_IP;
						} else {
							return(0);
						}
					} else {
						pcapProcessEvalError(bad_eth_protocol, *HPH(*header_packet), HPP(*header_packet),
								     ppd, pcapLinklayerHeaderType, pcapDumpHandle, interfaceName);
						return(0);
					}
				}
				if(if_unlikely(ppd->header_ip_offset == 0xFFFF)) {
					ppd->header_ip = NULL;
				} else {
					if(if_unlikely(HPH(*header_packet)->caplen < ppd->header_ip_offset + sizeof(iphdr2))) {
						pcapProcessEvalError(bad_ip_length, *HPH(*header_packet), HPP(*header_packet),
								     ppd, pcapLinklayerHeaderType, pcapDumpHandle, interfaceName);
						return(0);
					}
					ppd->header_ip = (iphdr2*)(HPP(*header_packet) + ppd->header_ip_offset);
					if(if_unlikely(!(((iphdr2*)ppd->header_ip)->version == 4 ||
					     (VM_IPV6 && ((iphdr2*)ppd->header_ip)->version == 6)))) {
						pcapProcessEvalError(bad_ip_version, *HPH(*header_packet), HPP(*header_packet),
								     ppd, pcapLinklayerHeaderType, pcapDumpHandle, interfaceName);
						return(0);
					}
					if(if_unlikely(VM_IPV6 && ((iphdr2*)ppd->header_ip)->version == 6 &&
					   HPH(*header_packet)->caplen < ppd->header_ip_offset + sizeof(ip6hdr2))) {
						pcapProcessEvalError(bad_ip_length, *HPH(*header_packet), HPP(*header_packet),
								     ppd, pcapLinklayerHeaderType, pcapDumpHandle, interfaceName);
						return(0);
					}
					if(if_unlikely((ppd->header_ip->get_tot_len() + ppd->header_ip_offset > HPH(*header_packet)->len) && !sverb.process_rtp_header))  {
						pcapProcessEvalError(bad_ip_length, *HPH(*header_packet), HPP(*header_packet),
								     ppd, pcapLinklayerHeaderType, pcapDumpHandle, interfaceName);
						return(0);
					}
				}
			} else {
				ppd->header_ip = NULL;
				pcapProcessEvalError(bad_dlt ? bad_datalink : bad_ip_length, *HPH(*header_packet), HPP(*header_packet),
						     ppd, pcapLinklayerHeaderType, pcapDumpHandle, interfaceName);
				return(0);
			}
		}
	} else {
		pcap_header_plus2 = (pcap_pkthdr_plus2*)block_store->get_header(block_store_index);
		packet = block_store->get_packet(block_store_index);
		if(pcap_header_plus2->detect_headers & 0x01) {
			ppd->header_ip_encaps_offset = pcap_header_plus2->header_ip_encaps_offset;
			ppd->header_ip_offset = pcap_header_plus2->header_ip_offset;
			ppd->protocol = pcap_header_plus2->eth_protocol;
			ppd->header_ip = ppd->header_ip_offset == 0xFFFF ? NULL : (iphdr2*)(packet + ppd->header_ip_offset);
			ppd->pid = pcap_header_plus2->pid;
		} else {
			ppd->pid.clear();
			bool bad_dlt = false;
			if(if_likely(parseEtherHeader(pcapLinklayerHeaderType, packet, pcap_header_plus2->get_caplen(),
					    &ppd->header_eth, NULL,
					    ppd->header_ip_offset, ppd->protocol, ppd->pid.vlan, &bad_dlt))) {
				ppd->header_ip_encaps_offset = 0xFFFF;
				pcap_header_plus2->detect_headers |= 0x01;
				pcap_header_plus2->header_ip_encaps_offset = ppd->header_ip_encaps_offset;
				pcap_header_plus2->header_ip_offset = ppd->header_ip_offset;
				pcap_header_plus2->eth_protocol = ppd->protocol;
				pcap_header_plus2->pid = ppd->pid;
				if(if_unlikely(!(ppd->protocol == ETHERTYPE_IP ||
				     (VM_IPV6 && ppd->protocol == ETHERTYPE_IPV6) ||
				     ppd->header_ip_offset == 0xFFFF))) {
					if(sverb.tcpreplay) {
						if(ppd->protocol == 0) {
							ppd->header_ip_offset += 2;
							ppd->protocol = ETHERTYPE_IP;
						} else {
							pcap_header_plus2->ignore = true;
							return(0);
						}
					} else {
						pcapProcessEvalError(bad_eth_protocol, pcap_header_plus2, packet,
								     ppd, pcapLinklayerHeaderType, pcapDumpHandle, interfaceName);
						pcap_header_plus2->ignore = true;
						return(0);
					}
				}
				if(if_unlikely(ppd->header_ip_offset == 0xFFFF)) {
					ppd->header_ip = NULL;
				} else {
					if(if_unlikely(pcap_header_plus2->get_caplen() < ppd->header_ip_offset + sizeof(iphdr2))) {
						pcapProcessEvalError(bad_ip_length, pcap_header_plus2, packet,
								     ppd, pcapLinklayerHeaderType, pcapDumpHandle, interfaceName);
						pcap_header_plus2->ignore = true;
						return(0);
					}
					ppd->header_ip = (iphdr2*)(packet + ppd->header_ip_offset);
					if(if_unlikely(!(((iphdr2*)ppd->header_ip)->version == 4 ||
					     (VM_IPV6 && ((iphdr2*)ppd->header_ip)->version == 6)))) {
						pcapProcessEvalError(bad_ip_version, pcap_header_plus2, packet,
								     ppd, pcapLinklayerHeaderType, pcapDumpHandle, interfaceName);
						pcap_header_plus2->ignore = true;
						return(0);
					}
					if(if_unlikely(VM_IPV6 && ((iphdr2*)ppd->header_ip)->version == 6 &&
					   pcap_header_plus2->get_caplen() < ppd->header_ip_offset + sizeof(ip6hdr2))) {
						pcapProcessEvalError(bad_ip_length, pcap_header_plus2, packet,
								     ppd, pcapLinklayerHeaderType, pcapDumpHandle, interfaceName);
						pcap_header_plus2->ignore = true;
						return(0);
					}
					if(if_unlikely(ppd->header_ip->get_tot_len() + ppd->header_ip_offset > pcap_header_plus2->get_len())) {
						pcapProcessEvalError(bad_ip_length, pcap_header_plus2, packet,
								     ppd, pcapLinklayerHeaderType, pcapDumpHandle, interfaceName);
						pcap_header_plus2->ignore = true;
						return(0);
					}
				}
			} else {
				ppd->header_ip = NULL;
				pcapProcessEvalError(bad_dlt ? bad_datalink : bad_ip_length, pcap_header_plus2, packet,
						     ppd, pcapLinklayerHeaderType, pcapDumpHandle, interfaceName);
				pcap_header_plus2->ignore = true;
				return(0);
			}
	}
	}
	
	int is_ip_frag = 0;
	u_int32_t pkt_caplen = 0;
	if(ppd->header_ip) {
		pkt_caplen = header_packet ? HPH(*header_packet)->caplen : pcap_header_plus2->get_caplen();
		u_int32_t ip_rem_init = if_likely(pkt_caplen > ppd->header_ip_offset) ? pkt_caplen - ppd->header_ip_offset : 0;
		if(if_unlikely(ip_rem_init < sizeof(iphdr2) ||
		   (ppd->header_ip->version == 6 && ip_rem_init < sizeof(ip6hdr2)))) {
			if(pcap_header_plus2) {
				pcap_header_plus2->ignore = true;
			}
			return(0);
		}
		u_int16_t frag_data = ppd->header_ip->get_frag_data(ip_rem_init);
		if(if_unlikely(ppd->header_ip->is_more_frag(frag_data) || ppd->header_ip->get_frag_offset(frag_data))) {
			is_ip_frag = 1;
			if((ppf & ppf_defrag) && opt_udpfrag) {
				if(ppd->header_ip->get_tot_len() + ppd->header_ip_offset > HPH(*header_packet)->caplen) {
					if(interfaceName) {
						extern TrafficDumper * volatile trafficDumper;
						static u_int64_t lastTimeLogErrBadIpHeader = 0;
						if(trafficDumper) {
							trafficDumper->dumpMalformed(HPH(*header_packet), HPP(*header_packet), pcapLinklayerHeaderType, interfaceName, TrafficDumper::_msBadFragHeader);
						}
						u_int64_t actTime = getTimeMS(HPH(*header_packet));
						if(actTime - 1000 > lastTimeLogErrBadIpHeader) {
							syslog(LOG_ERR, "BAD FRAGMENTED HEADER_IP: %s: bogus ip header length %i, caplen %i", interfaceName, ppd->header_ip->get_tot_len(), HPH(*header_packet)->caplen);
							lastTimeLogErrBadIpHeader = actTime;
						}
					}
					//cout << "pcapProcess exit 001" << endl;
					return(0);
				}
				// packet is fragmented
				if(ppd->get_ip_defrag()->defrag(ppd->header_ip, header_packet, NULL, 0, pushToStack_queue_index) > 0) {
					// packets are reassembled
					pkt_caplen = HPH(*header_packet)->caplen;
					ppd->header_ip = (iphdr2*)(HPP(*header_packet) + ppd->header_ip_offset);
					ppd->pid.flags |= FLAG_FRAGMENTED;
					if(sverb.defrag) {
						defrag_counter++;
						cout << "*** DEFRAG (sniff_inline) 1 " << defrag_counter << endl;
					}
					is_ip_frag = 2;
				} else {
					//cout << "pcapProcess exit 002" << endl;
					return(0);
				}
			}
		}
		bool skip_headers_ip = false;
		if(if_unlikely(opt_esp_decrypt &&
		   pkt_caplen >= ppd->header_ip_offset + sizeof(iphdr2) &&
		   ppd->header_ip->_get_protocol(pkt_caplen - ppd->header_ip_offset) == IPPROTO_ESP)) {
			extern PcapQueue_outputThread *pcapQueueQ_outThread_esp;
			if(!pcapQueueQ_outThread_esp &&
			   esp_decrypt_packet(ppd->header_ip, pkt_caplen - ppd->header_ip_offset)) {
				unsigned esp_caplen_new = ppd->header_ip_offset + ppd->header_ip->get_tot_len();
				if(esp_caplen_new <= pkt_caplen) {
					if(header_packet) {
						HPH(*header_packet)->caplen = esp_caplen_new;
						HPH(*header_packet)->len = esp_caplen_new;
					} else {
						pcap_header_plus2->set_caplen(esp_caplen_new);
						pcap_header_plus2->set_len(esp_caplen_new);
					}
					pkt_caplen = esp_caplen_new;
				}
			}
			skip_headers_ip = pkt_caplen >= ppd->header_ip_offset + sizeof(iphdr2) &&
					  ppd->header_ip->_get_protocol(pkt_caplen - ppd->header_ip_offset) == IPPROTO_ESP;
			if(skip_headers_ip &&
			   ppd->header_ip_encaps_offset == 0xFFFF &&
			   !opt_save_ip_from_encaps_ipheader_only_gre) {
				ppd->header_ip_encaps_offset = ppd->header_ip_offset;
			}
		}
		unsigned headers_ip_counter = 0;
		unsigned headers_ip_offset[20];
		while(!skip_headers_ip &&
		      headers_ip_counter < sizeof(headers_ip_offset) / sizeof(headers_ip_offset[0]) - 1) {
			if(ppd->header_ip_encaps_offset == 0xFFFF &&
			   (!opt_save_ip_from_encaps_ipheader_only_gre || 
			    ppd->header_ip->get_protocol(pkt_caplen - ppd->header_ip_offset) == IPPROTO_GRE)) {
				ppd->header_ip_encaps_offset = ppd->header_ip_offset;
			}
			int next_header_ip_offset = findNextHeaderIp(ppd->header_ip, ppd->header_ip_offset,
								     header_packet ? HPP(*header_packet) : packet,
								     pkt_caplen,
								     &ppd->pid.flags);
			if(if_likely(next_header_ip_offset == 0)) {
				break;
			} else if(next_header_ip_offset < 0) {
				if(ppf & ppf_returnZeroInCheckData) {
					//cout << "pcapProcess exit 0041" << endl;
					if(pcap_header_plus2) {
						pcap_header_plus2->ignore = true;
					}
					return(0);
				} else {
					break;
				}
			} else {
				headers_ip_offset[headers_ip_counter] = ppd->header_ip_offset;
				++headers_ip_counter;
				u_int32_t new_offset = (u_int32_t)ppd->header_ip_offset + (u_int32_t)next_header_ip_offset;
				iphdr2 *next_header_ip = if_likely(new_offset < 0xFFFF && new_offset <= pkt_caplen && pkt_caplen - new_offset >= sizeof(iphdr2)) ?
							 (iphdr2*)((u_char*)ppd->header_ip + next_header_ip_offset) : NULL;
				if(if_unlikely(!next_header_ip ||
				   !(next_header_ip->version == 4 || (next_header_ip->version == 6 && VM_IPV6 && pkt_caplen - new_offset >= sizeof(ip6hdr2))))) {
					if(ppf & ppf_returnZeroInCheckData) {
						if(pcap_header_plus2) {
							pcap_header_plus2->ignore = true;
						}
						return(0);
					} else {
						break;
					}
				}
				ppd->header_ip = next_header_ip;
				ppd->header_ip_offset = (u_int16_t)new_offset;
			}
			u_int16_t frag_data = ppd->header_ip->get_frag_data(pkt_caplen - ppd->header_ip_offset);
			if(if_unlikely(ppd->header_ip->is_more_frag(frag_data) || ppd->header_ip->get_frag_offset(frag_data))) {
				is_ip_frag = 1;
				if((ppf & ppf_defrag) && opt_udpfrag) {
					if(ppd->header_ip->get_tot_len() + ppd->header_ip_offset > HPH(*header_packet)->caplen) {
						if(interfaceName) {
							extern TrafficDumper * volatile trafficDumper;
							static u_int64_t lastTimeLogErrBadIpHeader_encaps = 0;
							if(trafficDumper) {
								trafficDumper->dumpMalformed(HPH(*header_packet), HPP(*header_packet), pcapLinklayerHeaderType, interfaceName, TrafficDumper::_msBadFragHeaderEncaps);
							}
							u_int64_t actTime = getTimeMS(HPH(*header_packet));
							if(actTime - 1000 > lastTimeLogErrBadIpHeader_encaps) {
								syslog(LOG_ERR, "BAD FRAGMENTED HEADER_IP (encaps): %s: bogus ip header length %i, caplen %i", interfaceName, ppd->header_ip->get_tot_len(), HPH(*header_packet)->caplen);
								lastTimeLogErrBadIpHeader_encaps = actTime;
							}
						}
						return(0);
					}
					if(ppd->get_ip_defrag()->defrag(ppd->header_ip, header_packet, NULL, 0, pushToStack_queue_index) > 0) {
						pkt_caplen = HPH(*header_packet)->caplen;
						ppd->header_ip = (iphdr2*)(HPP(*header_packet) + ppd->header_ip_offset);
						ppd->header_ip->clear_frag_data();
						for(unsigned i = 0; i < headers_ip_counter; i++) {
							iphdr2 *header_ip_prev = (iphdr2*)(HPP(*header_packet) + headers_ip_offset[i]);
							header_ip_prev->set_tot_len(ppd->header_ip->get_tot_len() + (ppd->header_ip_offset - headers_ip_offset[i]));
							header_ip_prev->clear_frag_data();
							extern unsigned opt_udp_port_vxlan;
							if(opt_udp_port_vxlan &&
							   header_ip_prev->get_protocol() == IPPROTO_UDP) {
								udphdr2 *udphdr = (udphdr2*)((char*)header_ip_prev + header_ip_prev->get_hdr_size());
								if((unsigned)udphdr->get_dest() == opt_udp_port_vxlan) {
									udphdr->len = htons(header_ip_prev->get_tot_len() - header_ip_prev->get_hdr_size());
								}
							}
							extern unsigned opt_udp_port_hperm;
							if(opt_udp_port_hperm &&
							   header_ip_prev->get_protocol() == IPPROTO_UDP) {
								udphdr2 *udphdr = (udphdr2*)((char*)header_ip_prev + header_ip_prev->get_hdr_size());
								if((unsigned)udphdr->get_dest() == opt_udp_port_hperm) {
									udphdr->len = htons(header_ip_prev->get_tot_len() - header_ip_prev->get_hdr_size());
								}
							}
						}
						ppd->pid.flags |= FLAG_FRAGMENTED;
						if(sverb.defrag) {
							defrag_counter++;
							cout << "*** DEFRAG (sniff_inline) 2 " << defrag_counter << endl;
						}
						is_ip_frag = 2;
					} else {
						//cout << "pcapProcess exit 003" << endl;
						return(0);
					}
				}
			}
		}
	}

	if(header_packet) {
		(*header_packet)->header_ip_offset = ppd->header_ip_offset;
		(*header_packet)->header_ip_encaps_offset = ppd->header_ip_encaps_offset;
		(*header_packet)->pid.flags = ppd->pid.flags;
	} else {
		pcap_header_plus2->header_ip_offset = ppd->header_ip_offset;
		pcap_header_plus2->header_ip_encaps_offset = ppd->header_ip_encaps_offset;
		pcap_header_plus2->pid.flags = ppd->pid.flags;
	}
	
	if((ppf & ppf_defrag) && ppd->header_ip) {
		// if IP defrag is enabled, run each 10 seconds cleaning 
		if(opt_udpfrag && (ppd->ipfrag_lastprune + 10) < HPH(*header_packet)->ts.tv_sec) {
			if(ppd->ip_defrag) {
				ppd->ip_defrag->cleanup(HPH(*header_packet)->ts.tv_sec, false, pushToStack_queue_index, -1);
			}
			ppd->ipfrag_lastprune = HPH(*header_packet)->ts.tv_sec;
			//TODO it would be good to still pass fragmented packets even it does not contain the last semant, the ipgrad_prune just wipes all unfinished frags
		}
	}
	
	const bool need_l4_parse = (header_packet != NULL) ||
				   (ppf & (ppf_calcMD5 | ppf_dedup | ppf_returnZeroInCheckData)) ||
				   opt_esp_decrypt;
	if(need_l4_parse && !((ppf & ppf_defragInPQout) && is_ip_frag == 1)) {
		if(header_packet) {
			packet = HPP(*header_packet);
		}
		if(ppd->header_ip) {
			u_int32_t caplen = pkt_caplen;
			if(if_unlikely(caplen < ppd->header_ip_offset + sizeof(iphdr2) ||
			   (ppd->header_ip->version == 6 && caplen < ppd->header_ip_offset + sizeof(ip6hdr2)))) {
				if(pcap_header_plus2) {
					pcap_header_plus2->ignore = true;
				}
				return(0);
			}
			u_int32_t ip_rem = caplen - ppd->header_ip_offset;
			ppd->header_udp = &ppd->header_udp_tmp;
			u_int8_t raw_proto = 0;
			u_int16_t ip_hdr_size = ppd->header_ip->get_hdr_size(&raw_proto, ip_rem);
			extern PcapQueue_outputThread *pcapQueueQ_outThread_esp;
			bool esp_to_decrypt = if_unlikely(opt_esp_decrypt && pcapQueueQ_outThread_esp &&
					      raw_proto == IPPROTO_ESP);
			u_int8_t protocol = esp_to_decrypt ?
					     IPPROTO_ESP :
					     (if_likely(raw_proto != IPPROTO_ESP) ? raw_proto : ppd->header_ip->get_protocol(ip_rem));
			u_int32_t ip_tot_len = ppd->header_ip->get_tot_len();
			bool unspec_tot_len = if_unlikely(ip_tot_len == 0) ? (ppd->header_ip->version == 4) :
					      (if_unlikely(ip_tot_len == sizeof(ip6hdr2)) && ppd->header_ip->version == 6 && raw_proto != IPPROTO_ESP);
			if (if_likely(protocol == IPPROTO_UDP)) {
				if(if_unlikely(ip_hdr_size == (u_int16_t)-1 || ip_rem < ip_hdr_size + sizeof(udphdr2))) {
					if(pcap_header_plus2) {
						pcap_header_plus2->ignore = true;
					}
					return(0);
				}
				// prepare packet pointers 
				ppd->header_udp = (udphdr2*) ((char*) ppd->header_ip + ip_hdr_size);
				ppd->data = (char*) ppd->header_udp + sizeof(udphdr2);
				unsigned cap_rem = ip_rem - ip_hdr_size - sizeof(udphdr2);
				u_int16_t ip_footer_size = if_unlikely(raw_proto == IPPROTO_ESP) ? ppd->header_ip->get_footer_size(raw_proto, ip_rem) : 0;
				u_int32_t hdr_total = (u_int32_t)ip_hdr_size + (u_int32_t)ip_footer_size + sizeof(udphdr2);
				unsigned tot_rem = if_unlikely(unspec_tot_len) ? cap_rem : (ip_tot_len > hdr_total ? (unsigned)(ip_tot_len - hdr_total) : 0);
				u_int16_t udp_len = ntohs(ppd->header_udp->len);
				unsigned udp_rem = if_unlikely(!udp_len) ? cap_rem : (udp_len > sizeof(udphdr2) ? (unsigned)(udp_len - sizeof(udphdr2)) : 0);
				ppd->datalen = (int32_t)MIN(tot_rem, MIN(udp_rem, cap_rem));
				ppd->flags.init();
				ppd->flags.set_ss7(opt_enable_ss7 && (ss7_rudp_portmatrix[ppd->header_udp->get_source()] || ss7_rudp_portmatrix[ppd->header_udp->get_dest()]));
			} else if (protocol == IPPROTO_TCP) {
				if(if_unlikely(ip_hdr_size == (u_int16_t)-1 || ip_rem < ip_hdr_size + sizeof(tcphdr2))) {
					if(pcap_header_plus2) {
						pcap_header_plus2->ignore = true;
					}
					return(0);
				}
				ppd->flags.init();
				ppd->flags.set_tcp(1);
				// prepare packet pointers 
				ppd->header_tcp = (tcphdr2*) ((char*) ppd->header_ip + ip_hdr_size);
				unsigned tcp_hdr_len = get_tcp_header_len(ppd->header_tcp);
				if(if_unlikely(tcp_hdr_len < sizeof(tcphdr2) || ip_rem < ip_hdr_size + tcp_hdr_len)) {
					if(pcap_header_plus2) {
						pcap_header_plus2->ignore = true;
					}
					return(0);
				}
				ppd->datalen = get_tcp_data_len(ppd->header_ip, ppd->header_tcp, &ppd->data, packet, caplen);
				if((sipportmatrix[ppd->header_tcp->get_source()] || sipportmatrix[ppd->header_tcp->get_dest()]) ||
				   (opt_enable_http && (httpportmatrix[ppd->header_tcp->get_source()] || httpportmatrix[ppd->header_tcp->get_dest()]) &&
				    tcpReassemblyHttp->check_ip(ppd->header_ip->get_saddr(), ppd->header_ip->get_daddr())) ||
				   (opt_enable_webrtc && (webrtcportmatrix[ppd->header_tcp->get_source()] || webrtcportmatrix[ppd->header_tcp->get_dest()]) &&
				    tcpReassemblyWebrtc->check_ip(ppd->header_ip->get_saddr(), ppd->header_ip->get_daddr())) ||
				   (opt_enable_ssl && 
				    isSslIpPort(ppd->header_ip->get_saddr(), ppd->header_tcp->get_source(), ppd->header_ip->get_daddr(), ppd->header_tcp->get_dest())) ||
				   (opt_skinny && (skinnyportmatrix[ppd->header_tcp->get_source()] || skinnyportmatrix[ppd->header_tcp->get_dest()])) ||
				   (opt_mgcp && 
				    (mgcp_gateway_tcp_portmatrix[ppd->header_tcp->get_source()] || mgcp_gateway_tcp_portmatrix[ppd->header_tcp->get_dest()] ||
				     mgcp_callagent_tcp_portmatrix[ppd->header_tcp->get_source()] || mgcp_callagent_tcp_portmatrix[ppd->header_tcp->get_dest()])) ||
				   (opt_enable_diameter && (diameter_tcp_portmatrix[ppd->header_tcp->get_source()] || diameter_tcp_portmatrix[ppd->header_tcp->get_dest()]))) {
					// OK
				} else if(opt_enable_ss7 && (ss7portmatrix[ppd->header_tcp->get_source()] || ss7portmatrix[ppd->header_tcp->get_dest()])) {
					ppd->flags.set_ss7(true);
				} else if(cFilters::saveMrcp() && IS_MRCP(ppd->data, ppd->datalen)) {
					ppd->flags.set_mrcp(true);
				} else if(cFilters::saveBfcp() && IS_BFCP(ppd->data, ppd->datalen)) {
					ppd->flags.set_bfcp_tcp(true);
				} else {
					// not interested in TCP packet other than SIP port
					if(!opt_ipaccount && !DEBUG_ALL_PACKETS && (ppf & ppf_returnZeroInCheckData)) {
						//cout << "pcapProcess exit 005" << endl;
						if(pcap_header_plus2) {
							pcap_header_plus2->ignore = true;
						}
						return(0);
					}
				}
				ppd->header_udp->_source = ppd->header_tcp->_source;
				ppd->header_udp->_dest = ppd->header_tcp->_dest;
			} else if (opt_enable_ss7 && protocol == IPPROTO_SCTP) {
				if(if_unlikely(ip_hdr_size == (u_int16_t)-1 || ip_rem < (u_int32_t)ip_hdr_size + 12)) {
					if(pcap_header_plus2) {
						pcap_header_plus2->ignore = true;
					}
					return(0);
				}
				ppd->flags.init();
				ppd->flags.set_ss7(true);
				ppd->datalen = get_sctp_data_len(ppd->header_ip, &ppd->data, packet, caplen);
			} else {
				//packet is not UDP and is not TCP, we are not interested, go to the next packet (but if ipaccount is enabled, do not skip IP
				ppd->flags.init();
				ppd->header_tcp = NULL;
				ppd->datalen = 0;
				if(!esp_to_decrypt && !opt_ipaccount && !DEBUG_ALL_PACKETS && (ppf & ppf_returnZeroInCheckData)) {
					//cout << "pcapProcess exit 006 / protocol: " << (int)ppd->header_ip->protocol << endl;
					if(pcap_header_plus2) {
						pcap_header_plus2->ignore = true;
					}
					return(0);
				}
			}
			if(if_unlikely(opt_esp_decrypt && ppd->datalen > 0 &&
			   (protocol == IPPROTO_TCP || protocol == IPPROTO_UDP) &&
			   (sipportmatrix[ppd->header_udp->get_source()] || sipportmatrix[ppd->header_udp->get_dest()]))) {
				u_int8_t *detect_headers = header_packet ?
							    &(*header_packet)->detect_headers :
							    &pcap_header_plus2->detect_headers;
				if(!(*detect_headers & 0x02)) {
					*detect_headers |= 0x02;
					esp_collect_keys((u_char*)ppd->data, ppd->datalen,
							 ppd->header_ip->get_saddr(), ppd->header_udp->get_source(),
							 ppd->header_ip->get_daddr(), ppd->header_udp->get_dest(),
							 protocol == IPPROTO_TCP ? ntohl(ppd->header_tcp->seq) : 0,
							 protocol == IPPROTO_TCP ? ntohl(ppd->header_tcp->ack_seq) : 0,
							 header_packet ? HPH(*header_packet)->ts : pcap_header_plus2->get_ts());
				}
			}
			if(if_unlikely(ppd->datalen < 0 && (ppf & ppf_returnZeroInCheckData))) {
				//cout << "pcapProcess exit 007" << endl;
				if(pcap_header_plus2) {
					pcap_header_plus2->ignore = true;
				}
				return(0);
			}
			if(!unspec_tot_len && ip_rem > ip_tot_len) {
				ppd->traillen = (int32_t)(ip_rem - ip_tot_len);
			} else {
				ppd->traillen = 0;
			}
		} else if(opt_enable_ss7) {
			u_int32_t caplen = header_packet ? HPH(*header_packet)->caplen : pcap_header_plus2->get_caplen();
			ppd->flags.init();
			ppd->flags.set_ss7(true);
			ppd->data = (char*)packet;
			ppd->datalen = caplen;
			ppd->traillen = 0;
		} else {
			ppd->flags.init();
			ppd->header_tcp = NULL;
			ppd->data = NULL;
			ppd->datalen = 0;
			ppd->traillen = 0;
		}
	} else if(need_l4_parse) {
		ppd->flags.init();
		ppd->header_tcp = NULL;
		ppd->data = NULL;
		ppd->datalen = 0;
		ppd->traillen = 0;
	}

	#ifdef DEDUP_DEBUG
	static long counter = 0;
	cout << "packet " << (++counter) << " ";
	if(header_packet) {
		cout << HPH(*header_packet)->ts.tv_sec << "." << setw(6) << setfill('0') << HPH(*header_packet)->ts.tv_usec;
	} else {
		cout << pcap_header_plus2->get_tv_sec() << "." << setw(6) << setfill('0') << pcap_header_plus2->get_tv_usec();
	}
	#endif
	if(((ppf & ppf_calcMD5) || (ppf & ppf_dedup)) && ppd->header_ip) {
		// check for duplicate packets (md5 is expensive operation - enable only if you really need it
		if(opt_dup_check_type != _dedup_na && 
		   (((ppf & ppf_defragInPQout) && is_ip_frag == 1) ||
		    (ppd->datalen > 0 && (opt_dup_check_ipheader || ppd->traillen < ppd->datalen))) &&
		   !(ppd->flags.get_tcp() && opt_enable_http && (httpportmatrix[ppd->header_tcp->get_source()] || httpportmatrix[ppd->header_tcp->get_dest()])) &&
		   !(ppd->flags.get_tcp() && opt_enable_webrtc && (webrtcportmatrix[ppd->header_tcp->get_source()] || webrtcportmatrix[ppd->header_tcp->get_dest()])) &&
		   !(ppd->flags.get_tcp() && opt_enable_ssl && isSslIpPort(ppd->header_ip->get_saddr(), ppd->header_tcp->get_source(), ppd->header_ip->get_daddr(), ppd->header_tcp->get_dest()))) {
			sPacketDuplCheck *_dc = header_packet ? &(*header_packet)->dc : &pcap_header_plus2->dc;
			#if DEDUPLICATE_COLLISION_TEST
			sPacketDuplCheck *_dc_ct_md5 = header_packet ? &(*header_packet)->dc_ct_md5 : &pcap_header_plus2->dc_ct_md5;
			#endif
			if(ppf & ppf_calcMD5) {
				bool header_ip_set_orig = false;
				u_int8_t header_ip_ttl_orig;
				u_int16_t header_ip_check_orig;
				if(opt_dup_check_ipheader_ignore_ttl &&
				   (((ppf & ppf_defragInPQout) && is_ip_frag == 1) ||
				    opt_dup_check_ipheader == 1)) {
					header_ip_ttl_orig = ppd->header_ip->get_ttl();
					header_ip_check_orig = ppd->header_ip->get_check();
					ppd->header_ip->set_ttl(0);
					ppd->header_ip->set_check(0);
					header_ip_set_orig = true;
				}
				bool header_udp_set_orig = false;
				u_int16_t header_udp_checksum_orig;
				udphdr2 *header_udp = NULL; 
				if(opt_dup_check_udpheader_ignore_checksum &&
				   (((ppf & ppf_defragInPQout) && is_ip_frag == 1) ||
				    opt_dup_check_ipheader)) {
					u_int32_t udp_caplen = header_packet ? HPH(*header_packet)->caplen : pcap_header_plus2->get_caplen();
					if(if_likely(udp_caplen > ppd->header_ip_offset)) {
						u_int32_t udp_ip_rem = udp_caplen - ppd->header_ip_offset;
						u_int8_t protocol = ppd->header_ip->get_protocol(udp_ip_rem);
						if(protocol == IPPROTO_UDP &&
						   !ppd->header_ip->get_frag_offset(ppd->header_ip->get_frag_data(udp_ip_rem))) {
							u_int16_t udp_ip_hdr_size = ppd->header_ip->get_hdr_size(NULL, udp_ip_rem);
							if(if_likely(udp_ip_hdr_size != (u_int16_t)-1 && udp_ip_rem >= udp_ip_hdr_size + sizeof(udphdr2))) {
								header_udp = (udphdr2*)((char*) ppd->header_ip + udp_ip_hdr_size);
								header_udp_checksum_orig = header_udp->check;
								header_udp->check = 0;
								header_udp_set_orig = true;
							}
						}
					}
				}
				sPacketDuplCheckProc dcp(_dc, (eDedupType)opt_dup_check_type);
				#if DEDUPLICATE_COLLISION_TEST
				sPacketDuplCheckProc dcp_ct_md5(_dc_ct_md5, _dedup_md5);
				#endif
				if((ppf & ppf_defragInPQout) && is_ip_frag == 1) {
					u_int32_t caplen = header_packet ? HPH(*header_packet)->caplen : pcap_header_plus2->get_caplen();
					u_int32_t ip_tot_len = ppd->header_ip->get_tot_len();
					bool unspec_tot_len = (ppd->header_ip->version == 4 && ip_tot_len == 0) ||
							      (ppd->header_ip->version == 6 && ip_tot_len == sizeof(ip6hdr2));
					int data_dedup_size = if_likely(caplen > ppd->header_ip_offset) ?
							      (if_unlikely(unspec_tot_len) ? (int)(caplen - ppd->header_ip_offset) :
										(int)MIN(caplen - ppd->header_ip_offset, ip_tot_len)) : 0;
					if(if_unlikely(data_dedup_size < 0 || data_dedup_size > 0xFFFFF)) {
						if(pcap_header_plus2) {
							pcap_header_plus2->ignore = true;
						}
						return(0);
					}
					dcp.data(ppd->header_ip, data_dedup_size);
					#if DEDUPLICATE_COLLISION_TEST
					if(opt_dup_check_collision_test) {
						dcp_ct_md5.data(ppd->header_ip, data_dedup_size);
					}
					#endif
				} else if(opt_dup_check_ipheader == 1) {
					u_int32_t ip_tot_len = ppd->header_ip->get_tot_len();
					bool unspec_tot_len = (ppd->header_ip->version == 4 && ip_tot_len == 0) ||
							      (ppd->header_ip->version == 6 && ip_tot_len == sizeof(ip6hdr2));
					int pkt_ip_len = ppd->datalen + (ppd->data - (char*)ppd->header_ip);
					int data_dedup_size = if_unlikely(unspec_tot_len) ? pkt_ip_len : MIN(pkt_ip_len, (int)ip_tot_len);
					if(if_unlikely(data_dedup_size < 0 || data_dedup_size > 0xFFFFF)) {
						if(pcap_header_plus2) {
							pcap_header_plus2->ignore = true;
						}
						return(0);
					}
					dcp.data(ppd->header_ip, data_dedup_size);
					#if DEDUPLICATE_COLLISION_TEST
					if(opt_dup_check_collision_test) {
						dcp_ct_md5.data(ppd->header_ip, data_dedup_size);
					}
					#endif
				} else if(opt_dup_check_ipheader == 2) {
					u_int32_t dedup_caplen = header_packet ? HPH(*header_packet)->caplen : pcap_header_plus2->get_caplen();
					u_int16_t header_ip_size = if_likely(dedup_caplen > ppd->header_ip_offset) ?
								   ppd->header_ip->get_hdr_size(NULL, dedup_caplen - ppd->header_ip_offset) :
								   (u_int16_t)-1;
					if(if_unlikely(header_ip_size == (u_int16_t)-1)) {
						if(pcap_header_plus2) {
							pcap_header_plus2->ignore = true;
						}
						return(0);
					}
					u_char *data_dedup = (u_char*)ppd->header_ip;
					u_int32_t ip_tot_len = ppd->header_ip->get_tot_len();
					bool unspec_tot_len = (ppd->header_ip->version == 4 && ip_tot_len == 0) ||
							      (ppd->header_ip->version == 6 && ip_tot_len == sizeof(ip6hdr2));
					int pkt_ip_len = ppd->datalen + (ppd->data - (char*)ppd->header_ip);
					int data_dedup_size = if_unlikely(unspec_tot_len) ? pkt_ip_len : MIN(pkt_ip_len, (int)ip_tot_len);
					if(data_dedup_size > header_ip_size) {
						data_dedup += header_ip_size;
						data_dedup_size -= header_ip_size;
					}
					if(if_unlikely(data_dedup_size < 0 || data_dedup_size > 0xFFFFF)) {
						if(pcap_header_plus2) {
							pcap_header_plus2->ignore = true;
						}
						return(0);
					}
					dcp.data(data_dedup , data_dedup_size);
					ppd->header_ip->md5_update_ip(&dcp);
					#if DEDUPLICATE_COLLISION_TEST
					if(opt_dup_check_collision_test) {
						dcp_ct_md5.data(data_dedup , data_dedup_size);
						ppd->header_ip->md5_update_ip(&dcp_ct_md5);
					}
					#endif
				} else {
					// check duplicates based only on data (without ip header and without UDP/TCP header). Duplicate packets 
					// will be matched regardless on IP 
					int data_dedup_size = ppd->datalen - ppd->traillen;
					if(data_dedup_size < 0 || data_dedup_size > 0xFFFFF) {
						if(pcap_header_plus2) {
							pcap_header_plus2->ignore = true;
						}
						return(0);
					}
					dcp.data(ppd->data, data_dedup_size);
					#if DEDUPLICATE_COLLISION_TEST
					if(opt_dup_check_collision_test) {
						dcp_ct_md5.data(ppd->data, data_dedup_size);
					}
					#endif
				}
				dcp.final();
				#if DEDUPLICATE_COLLISION_TEST
				if(opt_dup_check_collision_test) {
					dcp_ct_md5.final();
				}
				#endif
				if(header_ip_set_orig) {
					ppd->header_ip->set_ttl(header_ip_ttl_orig);
					ppd->header_ip->set_check(header_ip_check_orig);
				}
				if(header_udp_set_orig) {
					header_udp->check = header_udp_checksum_orig;
				}
				#ifdef DEDUP_DEBUG
				cout << " " << MD5_String((unsigned char*)_dc->md5);
				#endif
			}
			if((ppf & ppf_dedup) && !_dc->is_empty()) {
				#if DEDUPLICATE_COLLISION_TEST
				/*
				if(!memcmp(_dc_ct_md5, "\x4d\x75\xec\x34\x5c\x76\x21\x90\x55\x83\x9c\x8c\xca\x5f\x9d\x6b", 16)) {
					cout << " *** DUPL ***" << endl;
					timeval ts = header_packet ? HPH(*header_packet)->ts : pcap_header_plus2->get_ts();
					cout << ts.tv_sec << " . " << ts.tv_usec << endl;
					int data_dedup_size = MIN(ppd->datalen + (ppd->data - (char*)ppd->header_ip), ppd->header_ip->get_tot_len());
					hexdump((u_char*)ppd->header_ip, data_dedup_size);
				}
				*/
				bool dupl_ct_md5 = false;
				if(opt_dup_check_collision_test) {
					dupl_ct_md5 = ppd->get_dedup_buffer_ct_md5()->check_dupl(_dc_ct_md5, (eDedupType)opt_dup_check_type);
				}
				#endif
				if(ppd->get_dedup_buffer()->check_dupl(_dc, (eDedupType)opt_dup_check_type)) {
					#if DEDUPLICATE_COLLISION_TEST
					if(opt_dup_check_collision_test && !dupl_ct_md5) {
						extern u_int64_t duplicate_counter_collisions;
						++duplicate_counter_collisions;
						if(sverb.dedup_collision) {
							cout << " *** COLLISION A *** " << duplicate_counter_collisions << endl;
							ppd->dedup_buffer->print_hash(_dc);
						}
					}
					#endif
					//printf("dropping duplicate md5[%s]\n", md5);
					extern u_int64_t duplicate_counter;
					duplicate_counter++;
					if(sverb.dedup) {
						cout << "*** DEDUP (pcapProcess) " << duplicate_counter << endl;
					}
					if(pcap_header_plus2) {
						pcap_header_plus2->ignore = true;
					}
					#ifdef DEDUP_DEBUG
					cout << " DUPL" << endl;
					#endif
					return(0);
				}
			}
		}
	}
	#ifdef DEDUP_DEBUG
	cout << endl;
	#endif
	
	if((ppf & ppf_dump) && ppd->header_ip) {
		if(pcapDumpHandle) {
			if(header_packet) {
				pcap_dump((u_char*)pcapDumpHandle, HPH(*header_packet), HPP(*header_packet));
			} else {
				pcap_pkthdr header = pcap_header_plus2->getStdHeader();
				pcap_dump((u_char*)pcapDumpHandle, &header, packet);
			}
		}
	}
	
	return(1);
}

void pcapProcessEvalError(error_type error, pcap_pkthdr header, u_char *packet, 
			  pcapProcessData *ppd, int pcapLinklayerHeaderType, pcap_dumper_t */*pcapDumpHandle*/, const char *interfaceName) {
	switch(error) {
	case bad_eth_protocol: {
		static int info_tcpreplay = 0;
		if(ppd->protocol == 0 && !info_tcpreplay && interfaceName && !strcmp(interfaceName, "lo")) {
			syslog(LOG_ERR, "BAD PROTOCOL (not ipv4) IN %s (dlt %d) - TRY VERBOSE OPTION tcpreplay", interfaceName, pcapLinklayerHeaderType);
			info_tcpreplay = 1;
		}
		}
		break;
	case bad_ip_version:
		if(interfaceName) {
			extern TrafficDumper * volatile trafficDumper;
			static u_int64_t lastTimeLogErrBadIpHeader = 0;
			if(trafficDumper) {
				trafficDumper->dumpMalformed(&header, packet, pcapLinklayerHeaderType, interfaceName, TrafficDumper::_msBadIpVersion);
			}
			u_int64_t actTime = getTimeMS(&header);
			if(actTime - 1000 > lastTimeLogErrBadIpHeader) {
				syslog(LOG_ERR, "BAD HEADER_IP: %s: bogus ip header version %i", interfaceName, ppd->header_ip ? ppd->header_ip->version : 0);
				lastTimeLogErrBadIpHeader = actTime;
			}
		}
		break;
	case bad_ip_length:
		if(interfaceName) {
			extern TrafficDumper * volatile trafficDumper;
			static u_int64_t lastTimeLogErrBadIpHeader = 0;
			if(trafficDumper) {
				trafficDumper->dumpMalformed(&header, packet, pcapLinklayerHeaderType, interfaceName, TrafficDumper::_msBadIpLength);
			}
			u_int64_t actTime = getTimeMS(&header);
			if(actTime - 1000 > lastTimeLogErrBadIpHeader) {
				u_int32_t ip_tot_len = (ppd->header_ip &&
							header.caplen >= ppd->header_ip_offset + sizeof(iphdr2) &&
							(ppd->header_ip->version == 4 || (VM_IPV6 && ppd->header_ip->version == 6 && header.caplen >= ppd->header_ip_offset + sizeof(ip6hdr2)))) ?
						       ppd->header_ip->get_tot_len() : 0;
				syslog(LOG_ERR, "BAD HEADER_IP: %s: bogus ip header length %i, len %i", interfaceName, ip_tot_len, header.len);
				lastTimeLogErrBadIpHeader = actTime;
			}
		}
		break;
	case bad_datalink:
		syslog(LOG_ERR, "BAD DATALINK %s: datalink number [%d] is not supported", interfaceName ? interfaceName : "---", pcapLinklayerHeaderType);
		break;
	default:
		break;
	}
}

void pcapProcessEvalError(error_type error, pcap_pkthdr_plus2 *header, u_char *packet,
			  pcapProcessData *ppd, int pcapLinklayerHeaderType, pcap_dumper_t *pcapDumpHandle, const char *interfaceName) {
	pcapProcessEvalError(error, header->getStdHeader(), packet,
			     ppd, pcapLinklayerHeaderType, pcapDumpHandle, interfaceName);
}


#endif
