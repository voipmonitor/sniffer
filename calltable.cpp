/* Martin Vit support@voipmonitor.org
 * This program is free software, distributed under the terms of
 * the GNU General Public License Version 2. 
*/

/**
  * This file implements Calltable and Call class. Calltable implements operations 
  * on Call list. Call class implements operations on one call. 
*/


#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <syslog.h>
#include <math.h>
#include <sys/ioctl.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/resource.h>
#include <net/if.h>
#include <dirent.h>
#include <mysqld_error.h>

#include <iostream>
#include <iomanip>
#include <sstream>
#include <vector>
#include <list>
#include <set>
#include <iterator>

//#include <.h>

#include "voipmonitor.h"
#include "calltable.h"
#include "codecs.h"
#include "codec_alaw.h"
#include "codec_ulaw.h"
#include "mos_g729.h"
#include "jitterbuffer/asterisk/time.h"
#include "odbc.h"
#include "sql_db.h"
#include "rtcp.h"
#include "ipaccount.h"
#include "cleanspool.h"
#include "regcache.h"
#include "fraud.h"
#include "billing.h"
#include "tar.h"
#include "filter_mysql.h"
#include "sniff_inline.h"
#include "register.h"
#include "manager.h"
#include "srtp.h"
#include "dtls.h"
#include "filter_call.h"
#include "options.h"
#include "sniff_proc_class.h"
#include "charts.h"
#include "server.h"
#include "separate_processing.h"
#include "ssl_dssl.h"
#include "diameter.h"
#include "transcribe.h"
#include "heap_chunk.h"
#include "audio_convert.h"

#if HAVE_LIBJEMALLOC
#include <jemalloc/jemalloc.h>
#endif


#define MIN(x,y) ((x) < (y) ? (x) : (y))

using namespace std;

extern int verbosity;
extern int verbosityE;
extern bool opt_sip_message;
extern int opt_sip_register;
extern int opt_saveRTP;
extern int opt_onlyRTPheader;
extern bool opt_save_all_rtp_streams_to_db;
extern int opt_saveSIP;
extern int opt_use_libsrtp;
extern int opt_rtcp;
extern int opt_saveRAW;                // save RTP payload RAW data?
extern int opt_saveWAV;                // save RTP payload RAW data?
extern int opt_saveGRAPH;	// save GRAPH data to graph file? 
extern FileZipHandler::eTypeCompress opt_gzipGRAPH;	// compress GRAPH data to graph file? 
extern bool opt_srtp_rtp_decrypt;
extern bool opt_srtp_rtp_dtls_decrypt;
extern bool opt_srtp_rtp_audio_decrypt;
extern bool opt_srtp_rtp_dtmf_decrypt;
extern bool opt_srtp_rtp_verify_tag;
extern bool opt_srtp_rtcp_decrypt;
extern int opt_savewav_force;
extern int opt_save_sdp_ipport;
extern int opt_save_ip_from_first_header;
extern int opt_mos_g729;
extern int opt_nocdr;
extern NoStoreCdrRules nocdr_rules;
extern int opt_only_cdr_next;
extern char opt_cachedir[1024];
extern char sql_cdr_table[256];
extern char sql_cdr_table_last30d[256];
extern char sql_cdr_table_last7d[256];
extern char sql_cdr_table_last1d[256];
extern char sql_cdr_next_table[256];
extern char sql_cdr_ua_table[256];
extern char sql_cdr_sip_response_table[256];
extern char sql_cdr_sip_request_table[256];
extern char sql_cdr_reason_table[256];
extern int opt_callend;
extern int opt_id_sensor;
extern int opt_id_sensor_cleanspool;
extern int rtptimeout;
extern int sipwithoutrtptimeout;
extern int absolute_timeout;
extern int opt_bye_timeout;
extern int opt_bye_confirmed_timeout;
extern bool opt_ss7_use_sam_subsequent_number;
extern int opt_ss7timeout_rlc;
extern int opt_ss7timeout_rel;
extern int opt_ss7timeout;
extern unsigned opt_max_sip_packets_in_call;
extern unsigned opt_max_invite_packets_in_call;
extern unsigned int gthread_num;
extern volatile int num_threads_active;
extern int opt_printinsertid;
extern int opt_cdronlyanswered;
extern int opt_cdronlyrtp;
extern int opt_newdir;
extern char opt_keycheck[1024];
extern char opt_vmcodecs_path[1024];
extern int opt_norecord_dtmf;
extern char opt_silencedtmfseq[16];
extern int opt_pauserecordingdtmf_timeout;
extern char get_customers_pn_query[1024];
extern int opt_saverfc2833;
extern int opt_dscp;
extern int opt_cdrproxy;
extern int opt_messageproxy;
extern int opt_cdr_country_code;
extern int opt_message_country_code;
extern int opt_pcap_dump_tar;
extern struct pcap_stat pcapstat;
extern int opt_filesclean;
extern int opt_allow_zerossrc;
extern int opt_cdr_sip_response_number_max_length;
extern vector<string> opt_cdr_sip_response_reg_remove;
extern bool opt_cdr_sip_response_normalisation;
extern int opt_cdr_reason_string_enable;
extern vector<string> opt_cdr_reason_reg_remove;
extern bool opt_cdr_reason_normalisation;
extern int opt_cdr_ua_enable;
extern vector<string> opt_cdr_ua_reg_remove;
extern vector<string> opt_cdr_ua_reg_whitelist;
extern bool opt_cdr_ua_normalisation;
extern unsigned int graph_delimiter;
extern int opt_mosmin_f2;
extern char opt_mos_lqo_bin[1024];
extern char opt_mos_lqo_ref[1024];
extern char opt_mos_lqo_ref16[1024];
extern int opt_mos_lqo;
extern regcache *regfailedcache;
extern MySqlStore *sqlStore;
extern int global_pcap_dlink;
extern pcap_t *global_pcap_handle;
extern int opt_mysqlstore_max_threads_cdr;
extern int opt_mysqlstore_max_threads_message;
extern int opt_mysqlstore_max_threads_register;
extern int opt_mysqlstore_max_threads_http;
extern int opt_mysqlstore_max_threads_charts_cache;
extern int opt_mysqlstore_limit_queue_register;
extern Calltable *calltable;
extern int opt_silencedetect;
extern u_int64_t opt_silence_detect_after_answer;
extern int opt_clippingdetect;
extern CustomHeaders *custom_headers_cdr;
extern CustomHeaders *custom_headers_message;
extern int opt_custom_headers_last_value;
extern int opt_custom_headers_max_size;
extern bool _save_sip_history;
extern int opt_saveudptl;
extern int opt_rtpip_find_endpoints;
extern rtp_read_thread *rtp_threads;
extern bool opt_rtpmap_by_callerd;
extern bool opt_rtpmap_combination;
extern bool opt_rtpmap_indirect;
extern int opt_register_timeout_disable_save_failed;
extern int opt_rtpfromsdp_onlysip;
extern int opt_rtpfromsdp_onlysip_skinny;
extern int opt_rtp_streams_max_in_call;
extern int opt_rtp_check_both_sides_by_sdp;
extern int hash_modify_queue_length_ms;
extern int opt_mysql_enable_multiple_rows_insert;
extern int opt_mysql_max_multiple_rows_insert;
extern PreProcessPacket **preProcessPacketCallX;
extern int preProcessPacketCallX_count;
extern volatile PreProcessPacket::eCallX_state preProcessPacketCallX_state;
extern bool opt_disable_sdp_multiplication_warning;
extern bool opt_save_energylevels;
extern bool opt_disable_cdr_fields_rtp;

volatile int calls_counter = 0;
volatile int calls_for_store_counter = 0;
volatile int registers_counter = 0;

extern char mac[32];

unsigned int last_register_clean = 0;

extern int opt_onewaytimeout;
extern int opt_saveaudio_reversestereo;
extern int opt_saveaudio_stereo;
extern int opt_saveaudio_reversestereo;
extern float opt_saveaudio_oggquality;
extern int opt_saveaudio_mp3quality;
extern bool opt_saveaudio_filteripbysipip;
extern bool opt_saveaudio_filter_ext;
extern bool opt_saveaudio_wav_mix;
extern bool opt_saveaudio_from_first_invite;
extern bool opt_saveaudio_afterconnect;
extern bool opt_saveaudio_from_rtp;
extern int opt_skinny;
extern int opt_enable_fraud;
extern bool opt_call_branches;
extern char opt_call_id_alternative[256];
extern char opt_callidmerge_header[128];
extern bool opt_sdp_check_direction_ext;
extern int opt_sdp_multiplication;
extern int opt_hide_message_content;
extern char opt_hide_message_content_secret[1024];
extern vector<string> opt_message_body_url_reg;

SqlDb *sqlDbSaveCall = NULL;
SqlDb *sqlDbSaveSs7 = NULL;
extern sExistsColumns existsColumns;

extern int opt_pcap_dump_tar_sip_use_pos;
extern int opt_pcap_dump_tar_rtp_use_pos;
extern int opt_pcap_dump_tar_graph_use_pos;

extern unsigned int glob_ssl_calls;
extern bool opt_cdr_partition;
extern bool opt_cdr_partition_by_hours;
extern int opt_t2_boost;
extern int opt_t2_boost_call_find_threads;
extern int opt_t2_boost_call_threads;
extern bool opt_t2_boost_ht_hash_queue;
extern bool opt_time_precision_in_ms;

extern cBilling *billing;

extern cSqlDbData *dbData;

extern sStreamAnalysisData *rtp_stream_analysis_data;

extern int opt_charts_cache_max_threads;
extern bool opt_charts_cache_ip_boost;
extern bool opt_charts_cache_log_ext;
extern int terminating_charts_cache;
extern volatile int terminating;

extern sSnifferClientOptions snifferClientOptions;
extern sSnifferServerOptions snifferServerOptions;
extern sSnifferServerClientOptions snifferServerClientOptions;

extern char opt_curl_hook_wav[256];

extern bool opt_processing_limitations;
extern bool opt_processing_limitations_active_calls_cache;
extern int opt_processing_limitations_active_calls_cache_type;
extern cProcessingLimitations processing_limitations;

extern bool opt_conference_processing;
extern vector<string> opt_mo_mt_identification_prefix;
extern int opt_separate_storage_ipv6_ipv4_address;
extern int opt_cdr_flag_bit;
extern bool srvcc_set;
extern ListCheckString *srvcc_numbers;
extern bool opt_srvcc_processing_only;
extern bool opt_save_srvcc_cdr;
extern bool opt_srvcc_correlation;
extern int opt_safe_cleanup_calls;
extern int opt_quick_save_cdr;
extern bool opt_srtp_rtp_local_instances;

extern bool opt_ipfix_qos_fill_codec;
extern bool opt_ipfix_qos_fill_jitter;
extern bool opt_ipfix_qos_fill_rtp_streams;

static node_call_rtp_ip_port *calls_hash_static[MAXNODE];


sCallField callFields[] = {
	{ cf_callreference, "callreference" },
	{ cf_callid, "callid" },
	{ cf_calldate, "calldate" },
	{ cf_calldate_num, "calldate_num" },
	{ cf_lastpackettime, "lastpackettime" },
	{ cf_duration, "duration" },
	{ cf_connect_duration, "connect_duration" },
	{ cf_caller, "caller" },
	{ cf_called, "called" },
	{ cf_caller_country, "caller_country" },
	{ cf_called_country, "called_country" },
	{ cf_caller_international, "caller_international" },
	{ cf_called_international, "called_international" },
	{ cf_callername, "callername" },
	{ cf_callerdomain, "callerdomain" },
	{ cf_calleddomain, "calleddomain" },
	{ cf_calleragent, "calleragent" },
	{ cf_calledagent, "calledagent" },
	{ cf_callerip, "callerip" },
	{ cf_calledip, "calledip" },
	{ cf_callerip_country, "callerip_country" },
	{ cf_calledip_country, "calledip_country" },
	{ cf_callerip_encaps, "callerip_encaps" },
	{ cf_calledip_encaps, "calledip_encaps" },
	{ cf_callerip_encaps_prot, "callerip_encaps_prot" },
	{ cf_calledip_encaps_prot, "calledip_encaps_prot" },
	{ cf_sipproxies, "sipproxies" },
	{ cf_lastSIPresponseNum, "lastSIPresponseNum" },
	{ cf_rtp_src, "rtp_src" },
	{ cf_rtp_dst, "rtp_dst" },
	{ cf_rtp_src_country, "rtp_src_country" },
	{ cf_rtp_dst_country, "rtp_dst_country" },
	{ cf_callercodec, "callercodec" },
	{ cf_calledcodec, "calledcodec" },
	{ cf_src_mosf1, "src_mosf1" },
	{ cf_src_mosf1_avg, "src_mosf1_avg" },
	{ cf_src_mosf1_min, "src_mosf1_min" },
	{ cf_src_mosf2, "src_mosf2" },
	{ cf_src_mosf2_avg, "src_mosf2_avg" },
	{ cf_src_mosf2_min, "src_mosf2_min" },
	{ cf_src_mosAD, "src_mosAD" },
	{ cf_src_mosAD_avg, "src_mosAD_avg" },
	{ cf_src_mosAD_min, "src_mosAD_min" },
	{ cf_dst_mosf1, "dst_mosf1" },
	{ cf_dst_mosf1_avg, "dst_mosf1_avg" },
	{ cf_dst_mosf1_min, "dst_mosf1_min" },
	{ cf_dst_mosf2, "dst_mosf2" },
	{ cf_dst_mosf2_avg, "dst_mosf2_avg" },
	{ cf_dst_mosf2_min, "dst_mosf2_min" },
	{ cf_dst_mosAD, "dst_mosAD" },
	{ cf_dst_mosAD_avg, "dst_mosAD_avg" },
	{ cf_dst_mosAD_min, "dst_mosAD_min" },
	{ cf_src_jitter, "src_jitter" },
	{ cf_src_jitter_avg, "src_jitter_avg" },
	{ cf_src_jitter_max, "src_jitter_max" },
	{ cf_dst_jitter, "dst_jitter" },
	{ cf_dst_jitter_avg, "dst_jitter_avg" },
	{ cf_dst_jitter_max, "dst_jitter_max" },
	{ cf_src_received, "src_received" },
	{ cf_dst_received, "dst_received" },
	{ cf_src_loss_abs, "src_loss_abs" },
	{ cf_dst_loss_abs, "dst_loss_abs" },
	{ cf_src_loss, "src_loss" },
	{ cf_dst_loss, "dst_loss" },
	{ cf_src_loss_last10sec, "src_loss_last10sec" },
	{ cf_dst_loss_last10sec, "dst_loss_last10sec" },
	{ cf_id_sensor, "id_sensor" },
	{ cf_vlan, "vlan" }
};


Call_abstract::Call_abstract(int call_type, u_int64_t time_us) {
	alloc_flag = 1;
	type_base = call_type;
	type_next = 0;
	first_packet_time_us = time_us;
	time_shift_ms = time_us > 1000000000ull * 1000000ull ? (int64_t)getTimeMS_rdtsc() - (int64_t)(time_us / 1000) : 0;
	fbasename[0] = 0;
	fbasename_safe[0] = 0;
	fname_register = 0;
	useSensorId = opt_id_sensor;
	useDlt = global_pcap_dlink;
	useHandle = global_pcap_handle;
	flags = 0;
	nat_aliases = NULL;
	user_data = NULL;
	user_data_type = 0;
	#if DEBUG_ASYNC_TAR_WRITE
	chunkBuffersCount_sync = 0;
	for(unsigned i = 0; i < P_FLAGS_IMAX; i++) {
		p_flags_count[i] = 0;
	}
	#else
	chunkBuffersCount = 0;
	#endif
	this->created_at = getTimeUS();
	this->closed = false;
	this->_sync_tarPos = 0;
}

Call_abstract::~Call_abstract() {
	alloc_flag = 0;
	if(nat_aliases) {
		delete nat_aliases;
	}
}
	
bool 
Call_abstract::addNextType(int type) {
	if(!type_next &&
	   ((type_base == INVITE && type == MESSAGE) ||
	    (type_base == MESSAGE && type == INVITE))) {
		type_next = type;
		if(type == INVITE) {
			((Call*)this)->setRtpThreadNum();
		}
		return(true);
	}
	return(false);
}

string
Call_abstract::get_sensordir() {
	string sensorDir;
	extern int opt_spooldir_by_sensor;
	extern int opt_spooldir_by_sensorname;
	if((opt_spooldir_by_sensor && useSensorId > 0) || 
	   opt_spooldir_by_sensorname) {
		if(opt_spooldir_by_sensorname) {
			extern SensorsMap sensorsMap;
			sensorDir = sensorsMap.getSensorNameFile(useSensorId);
		} else if(opt_spooldir_by_sensor) {
			sensorDir = intToString(useSensorId);
		}
	}
	return(sensorDir);
}

string
Call_abstract::get_pathname(eTypeSpoolFile typeSpoolFile, const char *substSpoolDir) {
	if(!force_spool_path.empty()) {
		return(force_spool_path);
	}
	string spoolDir;
	string sensorDir;
	string typeDir;
	spoolDir = substSpoolDir ?
		    substSpoolDir :
		    (opt_cachedir[0] ? opt_cachedir : getSpoolDir(typeSpoolFile));
	sensorDir = get_sensordir();
	struct tm t = time_r(first_packet_time_us);
	char timeDir_buffer[100];
	if(opt_newdir) {
		static volatile int timeDirCache_sync = 0;
		static volatile u_int32_t timeDirCache_index[60];
		static volatile char timeDirCache_buffer[60][100];
		timeDir_buffer[0] = 0;
		u_int8_t _time_index_arr[4];
		_time_index_arr[0] = t.tm_mon;
		_time_index_arr[1] = t.tm_mday;
		_time_index_arr[2] = t.tm_hour;
		_time_index_arr[3] = t.tm_min;
		u_int32_t *_time_index = (u_int32_t*)_time_index_arr;
		__SYNC_LOCK(timeDirCache_sync);
		if(*_time_index == timeDirCache_index[t.tm_min]) {
			strcpy_null_term(timeDir_buffer, (const char*)timeDirCache_buffer[t.tm_min]);
		}
		__SYNC_UNLOCK(timeDirCache_sync);
		if(!timeDir_buffer[0]) {
			snprintf(timeDir_buffer, sizeof(timeDir_buffer), 
				 "%04d-%02d-%02d/%02d/%02d", 
				 t.tm_year + 1900, t.tm_mon + 1, t.tm_mday, t.tm_hour, t.tm_min);
			__SYNC_LOCK(timeDirCache_sync);
			timeDirCache_index[t.tm_min] = *_time_index;
			strncpy_null_term((char*)timeDirCache_buffer[t.tm_min], timeDir_buffer, sizeof(timeDir_buffer));
			__SYNC_UNLOCK(timeDirCache_sync);
		}
	} else {
		snprintf(timeDir_buffer, sizeof(timeDir_buffer), 
			 "%04d-%02d-%02d", 
			 t.tm_year + 1900, t.tm_mon + 1, t.tm_mday);
	}
	typeDir = opt_newdir ? getSpoolTypeDir(typeSpoolFile) : "";
	return(spoolDir + (spoolDir.length() ? "/" : "") +
	       sensorDir + (sensorDir.length() ? "/" : "") +
	       timeDir_buffer + "/" +
	       typeDir + (typeDir.length() ? "/" : ""));
}

string 
Call_abstract::get_filename(eTypeSpoolFile typeSpoolFile, const char *fileExtension) {
	string extension = fileExtension ? fileExtension : getFileTypeExtension(typeSpoolFile);
	if(((typeIs(OPTIONS) && user_data_type == OPTIONS) ||
	    (typeIs(SUBSCRIBE) && user_data_type == SUBSCRIBE) ||
	    (typeIs(NOTIFY) && user_data_type == NOTIFY)) && 
	   user_data) {
		 cSipMsgRequestResponse *sipMsgRequestResponse = (cSipMsgRequestResponse*)user_data;
		 return(sipMsgRequestResponse->getPcapFileName() +
			(extension.length() ? "." : "") + extension);
	}
	return((typeIs(REGISTER) ?
		 intToString(fname_register) :
		 get_fbasename_safe()) + 
	       (extension.length() ? "." : "") + extension);
}

string
Call_abstract::get_pathfilename(eTypeSpoolFile typeSpoolFile, const char *fileExtension) {
	string pathname = get_pathname(typeSpoolFile);
	string filename = get_filename(typeSpoolFile, fileExtension);
	return(pathname + (pathname.length() && pathname[pathname.length() - 1] != '/' ? "/" : "") +
	       filename);
}

/* returns name of the directory in format YYYY-MM-DD */
string
Call_abstract::dirnamesqlfiles() {
	char sdirname[50];
	struct tm t = time_r(first_packet_time_us);
	snprintf(sdirname, sizeof(sdirname), "%04d%02d%02d%02d", t.tm_year + 1900, t.tm_mon + 1, t.tm_mday, t.tm_hour);
	return(sdirname);
}

char *
Call_abstract::get_fbasename_safe() {
	strcpy_null_term(fbasename_safe, fbasename);
	prepare_string_to_filename(fbasename_safe);
	return fbasename_safe;
}

void
Call_abstract::addTarPos(u_int64_t pos, int type) {
	__SYNC_LOCK(this->_sync_tarPos);
	switch(type) {
	case FileZipHandler::pcap_sip:
		if(opt_pcap_dump_tar_sip_use_pos) {
			this->tarPosSip.push_back(pos);
		}
		break;
	case FileZipHandler::pcap_rtp:
		if(opt_pcap_dump_tar_rtp_use_pos) {
			this->tarPosRtp.push_back(pos);
		}
		break;
	case FileZipHandler::graph_rtp:
		if(opt_pcap_dump_tar_graph_use_pos) {
			this->tarPosGraph.push_back(pos);
		}
		break;
	}
	__SYNC_UNLOCK(this->_sync_tarPos);
}

string
Call_abstract::getTarPosStr(int type) {
	string rslt;
	__SYNC_LOCK(this->_sync_tarPos);
	list<u_int64_t> *tarPos = type == FileZipHandler::pcap_sip ? &this->tarPosSip :
				  type == FileZipHandler::pcap_rtp ? &this->tarPosRtp :
				  type == FileZipHandler::graph_rtp ? &this->tarPosGraph : NULL;
	if(tarPos) {
		for(list<u_int64_t>::iterator it = tarPos->begin(); it != tarPos->end(); it++) {
			if(!rslt.empty()) {
				rslt += ",";
			}
			rslt += intToString((long long)*it);
		}
	}
	__SYNC_UNLOCK(this->_sync_tarPos);
	return(rslt);
}

string CallStructs::sSipPacketInfo::getJson() {
	JsonExport json;
	json.add("time", time_us);
	json.add("src_ip", src.ip.getString());
	json.add("src_port", src.port.getString());
	json.add("dst_ip", dst.ip.getString());
	json.add("dst_port", dst.port.getString());
	json.add("sip", sip_first_line);
	json.add("sip_len", sip_length);
	json.add("packet_len", packet_length);
	json.add("cseq_m", cseq.method);
	json.add("cseq_n", cseq.number);
	return(json.getJson());
}

CallBranch::CallBranch(Call *call, unsigned branch_id) {
	this->call = call;
	this->branch_id = branch_id;
	has_merged_leg = false;
	connect_time_us = 0;
	_custom_headers_content_sync = 0;
	invite_sdaddr_last_ts = 0;
	invite_sdaddr_all_confirmed = -1;
	invite_sdaddr_bad_order = false;
	
	saddr.clear();
	sport.clear();
	daddr.clear();
	dport.clear();
	
	invitecseq.null();
	premature_response_cseq.null();
	for(unsigned i = 0; i < (sizeof(byecseq) / sizeof(byecseq[0])); i++) {
		byecseq[i].null();
	}
	messagecseq.null();
	cancelcseq.null();
	updatecseq.null();
	
	sipcallerip_encaps_prot = 0xFF;
	sipcalledip_encaps_prot = 0xFF;
	sipcallerip_encaps_prot_rslt = 0xFF;
	sipcalledip_encaps_prot_rslt = 0xFF;
	sipcallerdip_reverse = false;
	
	sip_addr_version = 0;
	_sip_addr_cache_corrected_lock = 0;
	sipcallerip_cache_corrected_version = (u_int32_t)-1;
	sipcalledip_cache_corrected_version = (u_int32_t)-1;

	_proxies_lock = 0;
	_sip_resp_hist_lock = 0;
	
	whohanged = -1;
	oneway = 1;
	lastSIPresponseNum = 0;
	new_invite_after_lsr487 = false;
	new_invite_after_lsr3xx = false;
	cancel_lsr487 = false;
	reason_sip_cause = 0;
	reason_q850_cause = 0;
	
	seeninvite = false;
	seeninviteok = false;
	seenmessage = false;
	seenmessageok = false;
	seenbye = false;
	seenbye_time_usec = 0;
	seenokbye = false;
	seenokbye_time_usec = 0;
	seenbye_and_ok = false;
	seenbye_and_ok_permanent = false;
	seenbye_and_ok_time_usec = 0;
	seencancel = false;
	seencancel_time_usec = 0;
	seencancel_and_ok = false;
	seencancel_and_ok_time_usec = 0;
	seenauthfailed = false;
	seenauthfailed_time_usec = 0;
	ignore_rtp_after_response_time_usec = 0;
	unconfirmed_bye = false;
	seenRES2XX = false;
	seenRES2XX_no_BYE = false;
	seenRES18X = false;
	
	vlan_first = VLAN_UNSET;
	_vlan_all_lock = 0;
	is_sipalg_detected = false;
	
	ipport_n = 0;
	logged_max_ip_per_call = false;
	
	end_call_rtp = 0;
	end_call_hash_removed = 0;
	
	memset(rtpmap, 0, sizeof(rtpmap));
	memset(rtpmap_used_flags, 0, sizeof(rtpmap_used_flags));
	rtpmap_televent_mask[0] = 0;
	rtpmap_televent_mask[1] = 0;
	
	rtp_ip_port_counter = 0;
	#if CHECK_HASHTABLE_FOR_ALL_CALLS
	rtp_ip_port_counter_add = 0;
	#endif
	
	_invite_list_lock = 0;
	
	updateDstnumOnAnswer = false;
	updateDstnumFromMessage = false;
}

CallBranch::~CallBranch() {
	for(list<sSipPacketInfo*>::iterator iter = SIPpacketInfoList.begin(); iter != SIPpacketInfoList.end(); iter++) {
		delete *iter;
	}
	for(map<int, class RTPsecure*>::iterator iter = rtp_secure_map.begin(); iter != rtp_secure_map.end(); iter++) {
		delete iter->second;
	}
}

void CallBranch::proxies_undup(set<vmIP> *proxies_undup, list<vmIPport> *proxies, vmIPport *exclude) {
	bool need_lock = !proxies;
	if(need_lock) proxies_lock();
	if(!proxies) {
		proxies = &this->proxies;
	}
	for(list<vmIPport>::iterator iter = proxies->begin(); iter != proxies->end(); iter++) {
		if((!exclude || !(*iter == *exclude)) &&
		   proxies_undup->find(iter->ip) == proxies_undup->end()) {
			proxies_undup->insert(iter->ip);
		}
	}
	if(need_lock) proxies_unlock();
	extern bool opt_reverse_invite_by_tag;
	if(opt_reverse_invite_by_tag) {
		vmIP sipcalledip_act = sipcalledip_mod.isSet() ? sipcalledip_mod : sipcalledip[0];
		invite_list_lock();
		for(vector<sInviteSD_Addr>::iterator iter = tag_rinvite_sdaddr.begin(); iter != tag_rinvite_sdaddr.end(); iter++) {
			if(iter->confirmed &&
			   (iter->sport != sipcallerport[0] || iter->saddr != sipcallerip[0]) &&
			   iter->saddr != sipcalledip_act &&
			   (!exclude || !(vmIPport(iter->saddr, iter->sport) == *exclude))) {
				proxies_undup->insert(iter->saddr);
			}
		}
		invite_list_unlock();
	}
}

string cUserAgents::get(vmIP ip, vmPort port, bool called_side, vmIP other_side_ip, vmPort other_side_port) {
	if(simple_data) {
		return(get(called_side));
	}
	if(!ua_map) {
		return("");
	}
	string rslt;
	lock();
	map<vmIPport, sUaData>::iterator iter = ua_map->find(vmIPport(ip, port));
	if(iter == ua_map->end()) {
		vmIPport other_side(other_side_ip, other_side_port);
		for(iter = ua_map->begin(); iter != ua_map->end(); iter++) {
			if(iter->first.ip == ip &&
			   !(iter->first == other_side) &&
			   (other_side_ip != ip ||
			    (called_side ? iter->second.from_called_side : iter->second.from_caller_side))) {
				break;
			}
		}
	}
	if(iter != ua_map->end()) {
		if(called_side) {
			rslt = !iter->second.ua_resp.empty() ? iter->second.ua_resp : iter->second.ua_req;
		} else {
			rslt = !iter->second.ua_req.empty() ? iter->second.ua_req : iter->second.ua_resp;
		}
	}
	unlock();
	return(rslt);
}

int64_t CallBranch::get_min_response_100_time_us() {
	int64_t rslt = -1;
	invite_list_lock();
	for(vector<Call::sInviteSD_Addr>::iterator iter = invite_sdaddr.begin(); iter != invite_sdaddr.end(); iter++) {
		for(map<u_int32_t, sInviteCseqData>::iterator iter2 = iter->cseq_data.begin(); iter2 != iter->cseq_data.end(); iter2++) {
			if(iter2->second.time_us && iter2->second.first_response_100_time_us && 
			   iter2->second.first_response_100_time_us >= iter2->second.time_us) {
				int64_t diff_us = iter2->second.first_response_100_time_us - iter2->second.time_us;
				if(rslt == -1 || diff_us < rslt) {
					rslt = diff_us;
				}
			}
		}
	}
	invite_list_unlock();
	return(rslt);
}

int64_t CallBranch::get_min_response_xxx_time_us(){
	int64_t rslt = -1;
	invite_list_lock();
	for(vector<Call::sInviteSD_Addr>::iterator iter = invite_sdaddr.begin(); iter != invite_sdaddr.end(); iter++) {
		for(map<u_int32_t, sInviteCseqData>::iterator iter2 = iter->cseq_data.begin(); iter2 != iter->cseq_data.end(); iter2++) {
			if(iter2->second.time_us && iter2->second.first_response_xxx_time_us && 
			   iter2->second.first_response_xxx_time_us >= iter2->second.time_us) {
				int64_t diff_us = iter2->second.first_response_xxx_time_us - iter2->second.time_us;
				if(rslt == -1 || diff_us < rslt) {
					rslt = diff_us;
				}
			}
		}
	}
	invite_list_unlock();
	return(rslt);
}

string CallBranch::get_sip_packets_info_json() {
	string rslt = "[";
	unsigned counter = 0;
	for(list<sSipPacketInfo*>::iterator iter = SIPpacketInfoList.begin(); iter != SIPpacketInfoList.end(); iter++) {
		if(counter) {
			rslt += ",";
		}
		rslt += (*iter)->getJson();
		++counter;
	}
	rslt += "]";
	return(rslt);
}

/* constructor */
Call::Call(int call_type, char *call_id, unsigned long call_id_len, vector<string> *call_id_alternative, u_int64_t time_us) :
 Call_abstract(call_type, time_us),
 branches(this),
 pcap_dump(this) {

	proc.init();
	queue.init();
	timing.init(time_us);
	media.init();
	save_flags.init();
	fax.init();
	srtp.init();
	forcemark.init();
	dtls.init();
	rtp.init();

	id.init();
	if(call_id_len) {
		this->id.call_id = string(call_id, call_id_len);
		this->id.call_id_len = call_id_len;
	} else {
		this->id.call_id = string(call_id);
		this->id.call_id_len = this->id.call_id.length();
	}
	if(opt_call_id_alternative[0]) {
		this->id.call_id_alternative = new FILE_LINE(0) map<string, bool>;
		if(call_id_alternative) {
			for(unsigned i = 0; i < call_id_alternative->size(); i++) {
				(*this->id.call_id_alternative)[(*call_id_alternative)[i]] = true;
			}
		}
	}
	id.counter = ++counter_s;

	sip.init();
	audio.init();
	pthread_mutex_init(&audio.listening_worker_run_lock, NULL);
	dtmf.init();
	ttl.init();
	lifecycle.init();
	lifecycle.ps_ifdrop = pcapstat.ps_ifdrop;
	lifecycle.ps_drop = pcapstat.ps_drop;
	merge.init();
	mgcp.init();
	skinny.init();
	txt_store.init();
	cdr_result.init();
	sip_aux.init();
	cdr_store.init();

	setRtpThreadNum();

	if(verbosity && verbosityE > 1) {
		syslog(LOG_NOTICE, "CREATE CALL %s", this->id.call_id.c_str());
	}
}

u_int64_t Call::counter_s = 0;

void Call::hashRemove(CallBranch *c_branch, bool useHashQueueCounter) {
    
	if(!c_branch) {
		hashRemove(&branches.first, useHashQueueCounter);
		if(branches.next.size()) {
			branches_lock();
			for(unsigned i = 0; i < branches.next.size(); i++) {
				hashRemove(branches.next[i], useHashQueueCounter);
			}
			branches_unlock();
		}
		return;
	}
 
	#if EXPERIMENTAL_SEPARATE_PROCESSSING
	if(separate_processing() == cSeparateProcessing::_rtp) {
		for(set<vmIPport>::iterator iter = lifecycle.sp_rtp_ipport.begin(); iter != lifecycle.sp_rtp_ipport.end(); iter++) {
			calltable->hashRemove(this, c_branch, iter->ip, iter->port, false, true, useHashQueueCounter);
			// TODO: evDestroyIpPortRtpStream ?
		}
		return;
	}
	#endif
 
	for(int i = 0; i < c_branch->ipport_n; i++) {
		calltable->hashRemove(c_branch, c_branch->ip_port[i].addr, c_branch->ip_port[i].port, false, true, useHashQueueCounter);
		if(opt_rtcp) {
			calltable->hashRemove(c_branch, c_branch->ip_port[i].addr, c_branch->ip_port[i].port.inc(), true, true, useHashQueueCounter);
		}
		this->evDestroyIpPortRtpStream(c_branch, i);
	}
	
	if(!hash_modify_queue_length_ms) {
		int rest = calltable->hashRemove(c_branch, useHashQueueCounter);
		if(rest) {
			syslog(LOG_WARNING, "WARNING: rest after hash cleanup for callid: %s: %i", this->fbasename, rest);
		}
	}
}

void Call::skinnyTablesRemove() {
	if(opt_skinny) {
		calltable->lock_skinny_maps();
		if(skinny.partyid) {
			calltable->skinny_partyID.erase(skinny.partyid);
			skinny.partyid = 0;
		}
		for (map<d_item<vmIP>, Call*>::iterator skinny_ipTuplesIT = calltable->skinny_ipTuples.begin(); skinny_ipTuplesIT != calltable->skinny_ipTuples.end();) {
			if(skinny_ipTuplesIT->second == this) {
				calltable->skinny_ipTuples.erase(skinny_ipTuplesIT++);
			} else {
				++skinny_ipTuplesIT;
			}
		}
		calltable->unlock_skinny_maps();
	}
}

void Call::removeFindTables(CallBranch *c_branch, bool set_end_call, bool destroy, bool callFromAllBranch) {
	if(!c_branch) {
		removeFindTables(&branches.first, set_end_call, destroy);
		if(branches.next.size()) {
			branches_lock();
			for(unsigned i = 0; i < branches.next.size(); i++) {
				removeFindTables(branches.next[i], set_end_call, destroy, true);
			}
			branches_unlock();
		}
		this->skinnyTablesRemove();
		return;
	}
	
	if(set_end_call) {
		hash_add_lock();
		c_branch->end_call_rtp = 1;
		if(!(hash_modify_queue_length_ms && c_branch->end_call_hash_removed)) {
			this->hashRemove(c_branch, true);
			c_branch->end_call_hash_removed = 1;
		}
		hash_add_unlock();
	} else if(destroy) {
		if(hash_modify_queue_length_ms) {
			calltable->hashRemoveForce(c_branch);
			if(!c_branch->end_call_hash_removed) {
				for(int i = 0; i < c_branch->ipport_n; i++) {
					this->evDestroyIpPortRtpStream(c_branch, i);
				}
				c_branch->end_call_hash_removed = 1;
			}
		} else {
			this->hashRemove(c_branch);
		}
	} else {
		this->hashRemove(c_branch, true);
	}
	
	if(!callFromAllBranch) {
		this->skinnyTablesRemove();
	}
}

void Call::destroyCall() {
	this->removeFindTables(NULL, false, true);
	this->atFinish();
	this->calls_counter_dec();
}

void Call::addtofilesqueue(eTypeSpoolFile typeSpoolFile, string file, long long writeBytes) {
	_addtofilesqueue(typeSpoolFile, file, dirnamesqlfiles(), writeBytes, getSpoolIndex());
}

void Call::_addtofilesqueue(eTypeSpoolFile typeSpoolFile, string file, string dirnamesqlfiles, long long writeBytes, int spoolIndex) {
 
	if(!opt_filesclean or opt_nocdr or file == "" or !isSqlDriver("mysql") or
	   !CleanSpool::isSetCleanspool(spoolIndex) or
	   !CleanSpool::check_datehour(dirnamesqlfiles.c_str())) {
		return;
	}

	string dst_file_cachedir;
	if(opt_cachedir[0] != '\0') {
		int cachedir_length = strlen(opt_cachedir);
		if(!strncmp(file.c_str(), opt_cachedir, cachedir_length)) {
			while(file[cachedir_length] == '/') {
				++cachedir_length;
			}
			dst_file_cachedir = string(::getSpoolDir(typeSpoolFile, spoolIndex)) + '/' + file.substr(cachedir_length);
		}
	}
	
	bool fileExists = file_exists((char*)file.c_str());
	bool fileCacheExists = false;
	string fileCache;
	if(opt_cachedir[0] != '\0') {
		fileCache = string(opt_cachedir) + "/" + file;
		fileCacheExists = file_exists((char*)fileCache.c_str());
	}
	if(!fileExists && !fileCacheExists) return;

	long long size = 0;
	if(fileExists) {
		size = GetFileSizeDU(file, typeSpoolFile, spoolIndex);
	}
	if(!size && fileCacheExists) {
		size = GetFileSizeDU(fileCache, typeSpoolFile, spoolIndex);
	}
	if(writeBytes) {
		writeBytes = GetDU(writeBytes, typeSpoolFile, spoolIndex);
		if(writeBytes > size) {
			size = writeBytes;
		}
	}

	if(size == (long long)-1) {
		//error or file does not exists
		char buf[4092];
		buf[0] = '\0';
		const char *errstr = strerror_r(errno, buf, sizeof(buf));
		if(!errstr || !errstr[0]) {
			errstr = "unknown error";
		}
		syslog(LOG_ERR, "addtofilesqueue ERROR file[%s] - error[%d][%s]", file.c_str(), errno, errstr);
		return;
	}

	if(size == 0) {
		// if the file has 0 size we still need to add it to cleaning procedure
		size = 1;
	}

	extern CleanSpool *cleanSpool[2];
	if(cleanSpool[spoolIndex]) {
		cleanSpool[spoolIndex]->addFile(dirnamesqlfiles.c_str(), typeSpoolFile, dst_file_cachedir.empty() ? file.c_str() : dst_file_cachedir.c_str(), size);
	}
}

void Call::evStartRtpStream(CallBranch */*c_branch*/, int /*index_ip_port*/, vmIP saddr, vmPort sport, vmIP daddr, vmPort dport, time_t time) {
	/*cout << "start rtp stream : "
	     << saddr.getString() << ":" << sport << " -> " 
	     << daddr.getString() << ":" << dport << endl;*/
	if(opt_enable_fraud) {
		fraudBeginRtpStream(saddr, sport, daddr, dport, this, time);
	}
}

void Call::evEndRtpStream(CallBranch */*c_branch*/, int /*index_ip_port*/, vmIP saddr, vmPort sport, vmIP daddr, vmPort dport, time_t time) {
	/*cout << "stop rtp stream : "
	     << saddr.getString() << ":" << sport << " -> " 
	     << daddr.getString() << ":" << dport << endl;*/
	if(opt_enable_fraud) {
		fraudEndRtpStream(saddr, sport, daddr, dport, this, time);
	}
}

void Call::addtocachequeue(string file) {
	_addtocachequeue(file);
}

void Call::_addtocachequeue(string file) {
	int cachedir_length = strlen(opt_cachedir);
	if(!strncmp(file.c_str(), opt_cachedir, cachedir_length)) {
		while(file[cachedir_length] == '/') {
			++cachedir_length;
		}
		file = file.substr(cachedir_length);
	}
	calltable->lock_files_queue();
	calltable->files_queue.push(file);
	calltable->unlock_files_queue();
}

void Call::setFlagForRemoveRTP(CallBranch *c_branch) {
	u_int64_t startTimeMS = getTimeMS_rdtsc();
	while(isRtpPacketsInQueue()) {
		if(!opt_t2_boost && rtp_threads) {
			extern volatile int num_threads_active;
			for(int i = 0; i < num_threads_active; i++) {
				if(rtp_threads[i].threadId) {
					rtp_threads[i].push_batch();
				}
			}
		}
		u_int64_t timeMS = getTimeMS_rdtsc();
		if(timeMS > startTimeMS && timeMS - startTimeMS > 5000) {
			break;
		}
		USLEEP(100);
	}
	rtp_remove_lock();
	if(c_branch && is_multibranch()) {
		rtp.remove_branches.insert(c_branch);
	} else {
		rtp.remove_all = true;
	}
	rtp_remove_unlock();
	rtp.remove_flag = true;
}

void Call::_removeRTP() {
	closeRawFiles();
	if(!rtp.canceled) {
		rtp.canceled = new FILE_LINE(0) list<RTP*>;
	}
	#if not EXPERIMENTAL_LITE_RTP_MOD
	for(int i = 0; i < MAX_SSRC_PER_CALL_FIX; i++) {
		if(rtp.fix[i]) {
			rtp.canceled->push_back(rtp.fix[i]);
			rtp.fix[i] = NULL;
		}
	}
	#if CALL_RTP_DYNAMIC_ARRAY
	if(rtp.dynamic) {
		for(CALL_RTP_DYNAMIC_ARRAY_TYPE::iterator iter = rtp.dynamic->begin(); iter != rtp.dynamic->end(); iter++) {
			rtp.canceled->push_back(*iter);
		}
		rtp.dynamic->clear();
	}
	#endif
	#endif
	rtp.ssrc_n = 0;
	for(int i = 0; i < 2; i++) {
		rtp.cur[i] = NULL;
		rtp.prev[i] = NULL;
	}
	rtp.last_caller = NULL;
	rtp.last_called = NULL;
	rtp.last_active_caller = NULL;
	rtp.last_active_called = NULL;
}

void Call::_removeRTP_branch() {
	rtp_remove_lock();
	set<CallBranch*> b_branches;
	b_branches.swap(rtp.remove_branches);
	bool remove_all = rtp.remove_all;
	rtp.remove_all = false;
	rtp.remove_flag = false;
	rtp_remove_unlock();
	#if not EXPERIMENTAL_LITE_RTP_MOD
	if(remove_all || b_branches.empty() ||
	   (flags & (FLAG_SAVEAUDIO | FLAG_SAVEGRAPH | FLAG_SAVEAUDIOGRAPH))) {
		_removeRTP();
		return;
	}
	if(!rtp.canceled) {
		rtp.canceled = new FILE_LINE(0) list<RTP*>;
	}
	vector<RTP*> rtp_keep;
	for(int i = 0; i < rtp.ssrc_n; i++) {
		RTP *rtp_i = rtp_stream_by_index(i);
		if(b_branches.find(rtp_i->link.c_branch_created) != b_branches.end()) {
			rtp.canceled->push_back(rtp_i);
		} else {
			rtp_keep.push_back(rtp_i);
		}
	}
	if((int)rtp_keep.size() < rtp.ssrc_n) {
		refill_rtp_streams(rtp_keep);
	}
	#else
	_removeRTP();
	#endif
}

void Call::refill_rtp_streams(vector<RTP*> &rtp_keep) {
	#if not EXPERIMENTAL_LITE_RTP_MOD
	for(int i = 0; i < MAX_SSRC_PER_CALL_FIX; i++) {
		rtp.fix[i] = NULL;
	}
	#if CALL_RTP_DYNAMIC_ARRAY
	if(rtp.dynamic) {
		rtp.dynamic->clear();
	}
	#endif
	rtp.ssrc_n = 0;
	for(unsigned i = 0; i < rtp_keep.size(); i++) {
		rtp_keep[i]->sdp.ssrc_index = rtp.ssrc_n;
		add_rtp_stream(rtp_keep[i]);
	}
	for(int i = 0; i < 2; i++) {
		rtp.cur[i] = NULL;
		rtp.prev[i] = NULL;
	}
	rtp.last_caller = NULL;
	rtp.last_called = NULL;
	rtp.last_active_caller = NULL;
	rtp.last_active_called = NULL;
	#endif
}

/* destructor */
Call::~Call(){
 
	#if DEBUG_ASYNC_TAR_WRITE
 	extern cDestroyCallsInfo *destroy_calls_info;
	if(destroy_calls_info) {
		destroy_calls_info->add(this);
	}
	#endif
 
	alloc_flag = 0;
	
	if(opt_call_id_alternative[0] && id.call_id_alternative) {
		delete id.call_id_alternative;
	}
	if(cdr_result.saved_data) {
		delete cdr_result.saved_data;
	}
 
	removeMergeCalls();
	
	if(proc.is_ssl) {
		glob_ssl_calls--;
	}
	if(fax.seen_sdp_mt_image) {
		extern volatile u_int64_t counter_calls_with_sdp_mt_image;
		__SYNC_DEC(counter_calls_with_sdp_mt_image);
	}

	if(sip.contenttype) delete [] sip.contenttype;
	
	#if not EXPERIMENTAL_LITE_RTP_MOD
	for(int i = 0; i < MAX_SSRC_PER_CALL_FIX; i++) {
		if(rtp.fix[i]) {
			delete rtp.fix[i];
		}
	}
	#if CALL_RTP_DYNAMIC_ARRAY
	if(rtp.dynamic) {
		for(CALL_RTP_DYNAMIC_ARRAY_TYPE::iterator iter = rtp.dynamic->begin(); iter != rtp.dynamic->end(); iter++) {
			delete *iter;
		}
		delete rtp.dynamic;
	}
	#endif
	#endif
	
	if(rtp.canceled) {
		for(list<RTP*>::iterator iter = rtp.canceled->begin(); iter != rtp.canceled->end(); iter++) {
			delete *iter;
		}
		delete rtp.canceled;
	}
	
	if(dtls.ctx) {
		delete dtls.ctx;
	}
	
	// tell listening_worker to stop listening
	if(audio.listening_worker_run) {
		*audio.listening_worker_run = 0;
	}
	destroyListeningBuffers();
	listening_remove_worker(this);
	pthread_mutex_destroy(&audio.listening_worker_run_lock);
	
	if(this->sip.message) {
		delete [] sip.message;
	}
	if(this->sip.message_info) {
		delete [] sip.message_info;
	}
	//decreaseTartimemap(this->first_packet_time);
	//printf("caller s[%u] n[%u] ls[%u]  called s[%u] n[%u] ls[%u]\n", audio.caller_silence, audio.caller_noise, audio.caller_lastsilence, audio.called_silence, audio.called_noise, audio.called_lastsilence);
	//printf("caller_clipping_8k [%u] [%u]\n", audio.caller_clipping_8k, audio.called_clipping_8k);
	
	if((typeIs(INVITE) || typeIs(INVITE_RESPONSE_PREMATURE)) && is_enable_rtp_threads() && num_threads_active > 0 && rtp_threads) {
		extern void lock_add_remove_rtp_threads();
		extern void unlock_add_remove_rtp_threads();
		lock_add_remove_rtp_threads();
		if(rtp_threads[proc.thread_num].calls > 0) {
			__SYNC_DEC(rtp_threads[proc.thread_num].calls);
		}
		unlock_add_remove_rtp_threads();
		extern volatile int process_rtp_packets_distribute_threads_use;
		extern ProcessRtpPacket *processRtpPacketDistribute[MAX_PROCESS_RTP_PACKET_THREADS];
		int _distribute_threads_use = process_rtp_packets_distribute_threads_use;
		if(_distribute_threads_use > 0 &&
		   proc.thread_num_rd >= 0 && proc.thread_num_rd < _distribute_threads_use) {
			ProcessRtpPacket *processRtpPacket_rd = processRtpPacketDistribute[proc.thread_num_rd];
			if(processRtpPacket_rd) {
				processRtpPacket_rd->decCalls();
			}
		}
	}
	
	if(reg.reg_tcp_seq) {
		delete reg.reg_tcp_seq;
	}
	
	for(map<sStreamId, sUdptlDumper*>::iterator iter = pcap_dump.udptl.begin(); iter != pcap_dump.udptl.end(); iter++) {
		delete iter->second;
	}
	
	if(cdr_store.set_call_counter) {
		calls_counter_dec();
	}
	if(cdr_store.set_register_counter) {
		registers_counter_dec();
	}
	
	for(map<sConferenceLegId, sConferenceLegs*>::iterator iter = merge.conference_legs.begin(); iter != merge.conference_legs.end(); iter++) {
		delete iter->second;
	}
	
	dtls_keys_clear();
	
	for(unsigned i = 0; i < branches.next.size(); i++) {
		delete branches.next[i];
	}

	clearPrematureResponses();
	for(list<sTextDataItem*>::iterator iter = txt_store.data.begin(); iter != txt_store.data.end(); iter++) {
		delete *iter;
	}
}

void
Call::closeRawFiles() {
	for(int i = 0; i < rtp_size(); i++) { RTP *rtp_i = rtp_stream_by_index(i);
		if(!rtp_i) {
			continue;
		}
		#if not EXPERIMENTAL_SUPPRESS_AST_CHANNELS and not EXPERIMENTAL_LITE_RTP_MOD
		// close RAW files
		if(rtp_i->raw.gfile || rtp_i->raw.init_done) {
			if(!rtp_i->channel_record_is_adaptive()) {
				rtp_i->jitterbuffer_fixed_flush(rtp_i->jb.channel_record);
			}
			__SYNC_LOCK(rtp_i->raw.gfile_lock);
			FILE *tmp_gfileRAW = rtp_i->raw.gfile;
			rtp_i->raw.gfile = NULL;
			__SYNC_UNLOCK(rtp_i->raw.gfile_lock);
			if(tmp_gfileRAW) {
				fclose(tmp_gfileRAW);
			}
			rtp_i->raw.init_done = false;
		}
		#endif
		#if not EXPERIMENTAL_LITE_RTP_MOD
		// close GRAPH files
		if(opt_saveGRAPH || (flags & FLAG_SAVEGRAPH)) {
			if(rtp_i->graph.isOpen()) {
				if(!rtp_i->mos.last_call_save_graph_ms or (rtp_i->mos.last_call_save_graph_ms + 1000 < TIME_US_TO_MS(rtp_i->timing.last_packet_time_us))) {
					rtp_i->save_mos_graph(true);
				}
				rtp_i->graph.close();
			} else {
				rtp_i->graph.clearAutoOpen();
			}
		} else if(rtp_stream_analysis_data) {
			rtp_i->save_mos_graph(true);
		} else if(!rtp_i->is_video() && rtp_i->media.first_codec >= 0 &&
			  !proc.suppress_rtp_read &&
			  rtp_i->stats.received > rtp_i->mos.last_stat_received &&
			  (rtp_i->mos.last_call_save_graph_ms ? rtp_i->mos.last_call_save_graph_ms : TIME_US_TO_MS(rtp_i->timing.first_packet_time_us)) + 1000 < TIME_US_TO_MS(rtp_i->timing.last_packet_time_us)) {
			rtp_i->save_mos_graph(true);
			rtp_i->mos.last_call_save_graph_ms = TIME_US_TO_MS(rtp_i->timing.last_packet_time_us);
		}
		#endif
	}
}

int Call::add_ip_port(CallBranch *c_branch,
		      vmIP sip_src_addr, vmIP addr, ip_port_call_info::eTypeAddr type_addr, vmPort port, struct timeval *ts, 
		      const char *sessid, char *sdp_label, 
		      list<srtp_crypto_config> *srtp_crypto_config_list, string *srtp_fingerprint,
		      char *to, char *to_uri, char *domain_to, char *domain_to_uri, char *branch, 
		      int iscaller, RTPMAP *rtpmap, s_sdp_flags sdp_flags, u_int16_t ptime,
		      bool skip_close_check_due_to_reverse_direction) {
	/*
	cout << "** add_ip_port "
	     << addr.getString() << ":" << port.getString() << " -> "
	     << (iscaller ? "caller" : "called") << " - "
	     << ptime
	     << endl;
	*/
	if(c_branch->end_call_rtp) {
		return(-1);
	}
 
	if(verbosity >= 4) {
		printf("call:[%p] ip:[%s] port:[%d] iscaller:[%d]\n", this, addr.getString().c_str(), port.getPort(), iscaller);
	}

	if(c_branch->ipport_n > 0) {
		if(this->refresh_data_ip_port(c_branch,
					      addr, port, ts, 
					      srtp_crypto_config_list, srtp_fingerprint,
					      iscaller, rtpmap, sdp_flags, ptime)) {
			return 1;
		}
	}
	
	if(sverb.process_rtp) {
		cout << "RTP - add_ip_port: " << addr.getString() << " / " << port << " " << iscaller_description(iscaller) << endl;
	}

	if(c_branch->ipport_n == MAX_IP_PER_CALL && !c_branch->logged_max_ip_per_call){
		syslog(LOG_ERR,"callid [%s]: to much INVITEs in this call [%s:%d], raise MAX_IP_PER_CALL and recompile sniffer", id.call_id.c_str(), addr.getString().c_str(), port.getPort());
		c_branch->logged_max_ip_per_call = true;
	}
	// add ip and port
	if(c_branch->ipport_n >= MAX_IP_PER_CALL){
		return -1;
	}

	c_branch->ip_port[c_branch->ipport_n].sip_src_addr = sip_src_addr;
	c_branch->ip_port[c_branch->ipport_n].addr = addr;
	c_branch->ip_port[c_branch->ipport_n].type_addr = type_addr;
	c_branch->ip_port[c_branch->ipport_n].port = port;
	c_branch->ip_port[c_branch->ipport_n].iscaller = iscaller;
	c_branch->ip_port[c_branch->ipport_n].sdp_flags = sdp_flags;
	c_branch->ip_port[c_branch->ipport_n].ptime = ptime;
	if(sessid) {
		c_branch->ip_port[c_branch->ipport_n].sessid = sessid;
	}
	if(sdp_label) {
		c_branch->ip_port[c_branch->ipport_n].sdp_label = sdp_label;
	}
	if(sdp_flags.protocol == sdp_proto_srtp) {
		c_branch->ip_port[c_branch->ipport_n].setSrtp();
		this->srtp.exists = true;
	}
	if(srtp_crypto_config_list && srtp_crypto_config_list->size()) {
		c_branch->ip_port[c_branch->ipport_n].setSrtpCryptoConfig(srtp_crypto_config_list, getTimeUS(ts));
		this->srtp.exists_crypto_config = true;
	}
	if(srtp_fingerprint) {
		c_branch->ip_port[c_branch->ipport_n].setSrtpFingerprint(srtp_fingerprint);
		this->srtp.exists_fingerprint = true;
	}
	if(to) {
		c_branch->ip_port[c_branch->ipport_n].to = to;
	}
	if(to_uri) {
		c_branch->ip_port[c_branch->ipport_n].to_uri = to_uri;
	}
	if(domain_to) {
		c_branch->ip_port[c_branch->ipport_n].domain_to = domain_to;
	}
	if(domain_to_uri) {
		c_branch->ip_port[c_branch->ipport_n].domain_to_uri = domain_to_uri;
	}
	if(branch) {
		c_branch->ip_port[c_branch->ipport_n].branch = branch;
	}
	c_branch->ip_port[c_branch->ipport_n].canceled = false;
	c_branch->ip_port[c_branch->ipport_n].skip_close_check_due_to_reverse_direction = skip_close_check_due_to_reverse_direction;
	nullIpPortInfoRtpStream(c_branch, c_branch->ipport_n);
	
	if(!opt_rtpmap_by_callerd || iscaller_is_set(iscaller)) {
		memcpy(c_branch->rtpmap[opt_rtpmap_by_callerd ? iscaller : c_branch->ipport_n], rtpmap, MAX_RTPMAP * sizeof(RTPMAP));
		c_branch->update_rtpmap_televent_mask(rtpmap);
	}
	
	c_branch->ipport_n++;
	return 0;
}

bool Call::refresh_data_ip_port(CallBranch *c_branch,
				vmIP addr, vmPort port, struct timeval *ts, 
				list<srtp_crypto_config> *srtp_crypto_config_list, string *srtp_fingerprint,
				int iscaller, RTPMAP *rtpmap, s_sdp_flags sdp_flags, u_int16_t ptime,
				u_int32_t sip_seq) {
	for(int i = 0; i < c_branch->ipport_n; i++) {
		if(c_branch->ip_port[i].addr == addr && c_branch->ip_port[i].port == port) {
			// reinit rtpmap
			if(!opt_rtpmap_by_callerd || iscaller_is_set(iscaller)) {
				if(opt_rtpmap_combination) {
					RTPMAP *rtpmap_src = rtpmap;
					RTPMAP *rtpmap_dst = c_branch->rtpmap[opt_rtpmap_by_callerd ? iscaller : i];
					for(int i_src = 0; i_src < MAX_RTPMAP - 1; i_src++) {
						if(rtpmap_src[i_src].is_set()) {
							int indexEqPayload = -1;
							int indexZero = -1;
							for(int i_dst = 0; i_dst < MAX_RTPMAP - 2; i_dst++) {
								if(!rtpmap_dst[i_dst].is_set()) {
									if(indexZero == -1) {
										indexZero = i_dst;
										break;
									}
								} else if(rtpmap_dst[i_dst].payload == rtpmap_src[i_src].payload) {
									if(indexEqPayload == -1) {
										indexEqPayload = i_dst;
										break;
									}
								}
							}
							if(indexEqPayload >= 0) {
								rtpmap_dst[indexEqPayload] = rtpmap_src[i_src];
							} else if(indexZero >= 0) {
								rtpmap_dst[indexZero] = rtpmap_src[i_src];
								rtpmap_dst[indexZero + 1].clear();
							}
						}
					}
					c_branch->update_rtpmap_televent_mask(rtpmap_dst);
				} else {
					memcpy(c_branch->rtpmap[opt_rtpmap_by_callerd ? iscaller : i], rtpmap, MAX_RTPMAP * sizeof(RTPMAP));
					c_branch->update_rtpmap_televent_mask(rtpmap);
				}
			}
			// force mark bit for reinvite for both direction
			u_int64_t _forcemark_time_us = getTimeUS(ts);
			forcemark_lock();
			forcemark.time.push_back(_forcemark_time_us);
			__SYNC_INC(forcemark.time_size);
			if(sverb.forcemark) {
				cout << "add forcemark: " << _forcemark_time_us 
				     << " forcemarks size: " << forcemark.time.size() 
				     << endl;
			}
			forcemark_unlock();
			if(sdp_flags != c_branch->ip_port[i].sdp_flags) {
				if(c_branch->ip_port[i].sdp_flags.is_mt_image()) {
					sdp_flags.media_type |= sdp_media_type_image;
				}
				c_branch->ip_port[i].sdp_flags = sdp_flags;
				c_branch->ip_port[i].ptime = ptime;
				calltable->hashRefresh(addr, port, c_branch, sdp_flags, sip_seq);
			}
			if(sdp_flags.protocol == sdp_proto_srtp) {
				c_branch->ip_port[i].setSrtp();
				this->srtp.exists = true;
			}
			if(srtp_crypto_config_list && srtp_crypto_config_list->size()) {
				c_branch->ip_port[i].setSrtpCryptoConfig(srtp_crypto_config_list, getTimeUS(ts));
				this->srtp.exists_crypto_config = true;
			}
			if(srtp_fingerprint) {
				c_branch->ip_port[i].setSrtpFingerprint(srtp_fingerprint);
				this->srtp.exists_fingerprint = true;
			}
			return true;
		}
	}
	return false;
}

void Call::add_ip_port_hash(CallBranch *c_branch,
			    vmIP sip_src_addr, vmIP addr, ip_port_call_info::eTypeAddr type_addr, vmPort port, struct timeval *ts, 
			    const char *sessid, char *sdp_label, bool multipleSdpMedia, 
			    list<srtp_crypto_config> *srtp_crypto_config_list, string *srtp_fingerprint,
			    char *to, char *to_uri, char *domain_to, char *domain_to_uri, char *branch,
			    int iscaller, RTPMAP *rtpmap, s_sdp_flags sdp_flags, u_int16_t ptime,
			    bool skip_close_check_due_to_reverse_direction, u_int32_t sip_seq) {
	if(c_branch->end_call_rtp) {
		return;
	}

	if(sessid && !multipleSdpMedia) {
		int sessidIndex = get_index_by_sessid_to(c_branch, sessid, to, sip_src_addr, type_addr, iscaller, addr, port);
		if(sessidIndex >= 0) {
			int new_iscaller = iscaller_is_set(iscaller) ? iscaller : c_branch->ip_port[sessidIndex].iscaller;
			if(c_branch->ip_port[sessidIndex].sip_src_addr == sip_src_addr &&
			   (c_branch->ip_port[sessidIndex].addr != addr ||
			    c_branch->ip_port[sessidIndex].port != port ||
			    c_branch->ip_port[sessidIndex].iscaller != new_iscaller)) {
				((Calltable*)calltable)->hashRemove(c_branch, c_branch->ip_port[sessidIndex].addr, c_branch->ip_port[sessidIndex].port);
				((Calltable*)calltable)->hashAdd(addr, port, getTimeUS(ts), c_branch, new_iscaller, 0, sdp_flags, type_addr, sip_seq);
				if(opt_rtcp) {
					((Calltable*)calltable)->hashRemove(c_branch, c_branch->ip_port[sessidIndex].addr, c_branch->ip_port[sessidIndex].port.inc(), true);
					if(!sdp_flags.rtcp_mux && !sdp_flags.is_mt_application()) {
						((Calltable*)calltable)->hashAdd(addr, port.inc(), getTimeUS(ts), c_branch, new_iscaller, 1, sdp_flags, type_addr, sip_seq);
					}
				}
				//cout << "change ip/port for sessid " << sessid << " ip:" << addr.getString() << "/" << this->ip_port[sessidIndex].addr.getString() << " port:" << port << "/" <<  this->ip_port[sessidIndex].port << endl;
				if(c_branch->ip_port[sessidIndex].addr != addr ||
				   c_branch->ip_port[sessidIndex].port != port) {
					evDestroyIpPortRtpStream(c_branch, sessidIndex);
					c_branch->ip_port[sessidIndex].addr = addr;
					c_branch->ip_port[sessidIndex].port = port;
				}
				c_branch->ip_port[sessidIndex].iscaller = new_iscaller;
			}
			this->refresh_data_ip_port(c_branch, addr, port, ts, 
						   srtp_crypto_config_list, srtp_fingerprint,
						   new_iscaller, rtpmap, sdp_flags, ptime, sip_seq);
			return;
		}
	}
	if(this->add_ip_port(c_branch, sip_src_addr, addr, type_addr, port, ts, 
			     sessid, sdp_label, 
			     srtp_crypto_config_list, srtp_fingerprint,
			     to, to_uri, domain_to, domain_to_uri, branch,
			     iscaller, rtpmap, sdp_flags, ptime,
			     skip_close_check_due_to_reverse_direction) != -1) {
		((Calltable*)calltable)->hashAdd(addr, port, getTimeUS(ts), c_branch, iscaller, 0, sdp_flags, type_addr, sip_seq);
		if(opt_rtcp && !sdp_flags.rtcp_mux) {
			((Calltable*)calltable)->hashAdd(addr, port.inc(), getTimeUS(ts), c_branch, iscaller, 1, sdp_flags, type_addr, sip_seq);
		}
	}
}

void Call::cancel_ip_port_hash(CallBranch *c_branch, vmIP sip_src_addr, char *to, char *branch) {
	for(int i = 0; i < c_branch->ipport_n; i++) {
		if(c_branch->ip_port[i].sip_src_addr == sip_src_addr &&
		   (!branch || !strcmp(c_branch->ip_port[i].branch.c_str(), branch)) &&
		   (!to || !strcmp(c_branch->ip_port[i].to.c_str(), to))) {
			c_branch->ip_port[i].canceled = true;
			((Calltable*)calltable)->hashRemove(c_branch, c_branch->ip_port[i].addr, c_branch->ip_port[i].port);
			if(opt_rtcp) {
				((Calltable*)calltable)->hashRemove(c_branch, c_branch->ip_port[i].addr, c_branch->ip_port[i].port.inc(), true);
			}
		}
	}
}

int Call::get_index_by_ip_port(CallBranch *c_branch, vmIP addr, vmPort port, bool use_sip_src_addr, bool rtcp, bool *rtcp_mux) {
	if(!c_branch) {
		int rslt = get_index_by_ip_port(&branches.first, addr, port, use_sip_src_addr, rtcp, rtcp_mux);
		if(rslt >= 0) {
			return(rslt);
		}
		if(branches.next.size()) {
			branches_lock();
			for(unsigned i = 0; i < branches.next.size(); i++) {
				rslt = get_index_by_ip_port(branches.next[i], addr, port, use_sip_src_addr, rtcp, rtcp_mux);
				if(rslt >= 0) {
					break;
				}
			}
			branches_unlock();
		}
		return(rslt);
	}
	for(int i = 0; i < c_branch->ipport_n; i++) {
		if((use_sip_src_addr ? c_branch->ip_port[i].sip_src_addr : c_branch->ip_port[i].addr) == addr &&
		   c_branch->ip_port[i].port == (rtcp && !c_branch->ip_port[i].sdp_flags.rtcp_mux ? port.dec() : port)) {
			// we have found it
			if(rtcp_mux) {
				*rtcp_mux = rtcp && c_branch->ip_port[i].sdp_flags.rtcp_mux;
			}
			return i;
		}
	}
	// not found
	return -1;
}

int Call::get_index_by_sessid_to(CallBranch *c_branch, const char *sessid, const char *to, vmIP sip_src_addr, ip_port_call_info::eTypeAddr type_addr, int iscaller, vmIP addr, vmPort port) {
	int match_fallback = -1;
	for(int i = 0; i < c_branch->ipport_n; i++) {
		if(!strcmp(c_branch->ip_port[i].sessid.c_str(), sessid) &&
		   (!to || !strcmp(c_branch->ip_port[i].to.c_str(), to)) &&
		   c_branch->ip_port[i].sip_src_addr == sip_src_addr &&
		   c_branch->ip_port[i].type_addr == type_addr) {
			if(c_branch->ip_port[i].iscaller == iscaller) {
				// exact match including direction
				return i;
			}
			if(c_branch->ip_port[i].addr == addr && c_branch->ip_port[i].port == port) {
				// same media endpoint (e.g. direction refined from -1 or 183 -> 200 OK)
				match_fallback = i;
			} else if(match_fallback < 0 && !iscaller_is_set(c_branch->ip_port[i].iscaller)) {
				// existing entry had unknown direction (-1)
				match_fallback = i;
			}
		}
	}
	return match_fallback;
}

int Call::get_index_by_iscaller(CallBranch *c_branch, int iscaller) {
	for(int i = 0; i < c_branch->ipport_n; i++) {
		if(c_branch->ip_port[i].iscaller == iscaller) {
			// we have found it
			return i;
		}
	}
	// not found
	return -1;
}

bool Call::is_multiple_to_branch(CallBranch *c_branch) {
	for(int i = 0; i < c_branch->ipport_n; i++) {
		if(c_branch->sipcallerip[0] == c_branch->ip_port[i].sip_src_addr &&
		   !c_branch->ip_port[i].skip_close_check_due_to_reverse_direction) {
			for(int j = 0; j < c_branch->ipport_n; j++) {
				if(j != i &&
				   c_branch->sipcallerip[0] == c_branch->ip_port[j].sip_src_addr &&
				   !c_branch->ip_port[j].skip_close_check_due_to_reverse_direction &&
				   c_branch->ip_port[i].to.length() && c_branch->ip_port[j].to.length() &&
				   c_branch->ip_port[i].to != c_branch->ip_port[j].to &&
				   c_branch->ip_port[i].branch.length() && c_branch->ip_port[j].branch.length() &&
				   c_branch->ip_port[i].branch != c_branch->ip_port[j].branch) {
					return(true);
				}
			}
		}
	}
	return(false);
}

bool Call::all_invite_is_multibranch(CallBranch *c_branch, vmIP saddr, vmPort sport, bool use_lock) {
	if(use_lock) c_branch->invite_list_lock();
	if(c_branch->invite_sdaddr.size() < 2) {
		if(use_lock) c_branch->invite_list_unlock();
		return(false);
	}
	vector<Call::sInviteSD_Addr>::iterator iter1;
	vector<Call::sInviteSD_Addr>::iterator iter2;
	unsigned int counter1 = 0;
	unsigned int counter2 = 0;
	for(iter1 = c_branch->invite_sdaddr.begin(); iter1 != c_branch->invite_sdaddr.end(); iter1++) {
		if(iter1->saddr == saddr && iter1->sport == sport) {
			++counter1;
			counter2 = 0;
			for(iter2 = c_branch->invite_sdaddr.begin(); iter2 != c_branch->invite_sdaddr.end(); iter2++) {
				if(iter2->saddr == saddr && iter2->sport == sport) {
					++counter2;
					if(counter2 > counter1) {
						if(iter1->called == iter2->called || iter1->branch == iter2->branch) {
							if(use_lock) c_branch->invite_list_unlock();
							return(false);
						}
					}
				}
			}
		}
	}
	if(use_lock) c_branch->invite_list_unlock();
	return(counter1 >= 1);
}

bool Call::to_is_canceled(CallBranch *c_branch, const char *to) {
	for(int i = 0; i < c_branch->ipport_n; i++) {
		if(c_branch->sipcallerip[0] == c_branch->ip_port[i].sip_src_addr &&
		   !strcmp(c_branch->ip_port[i].to.c_str(), to) &&
		   c_branch->ip_port[i].canceled) {
			return(true);
		}
	}
	return(false);
}

bool Call::all_branches_is_canceled(CallBranch *c_branch, bool check_ip) {
	map<cBranchInfo, bool> branches;
	for(int i = 0; i < c_branch->ipport_n; i++) {
		if(!c_branch->ip_port[i].to.empty() && !c_branch->ip_port[i].branch.empty() &&
		   !c_branch->ip_port[i].skip_close_check_due_to_reverse_direction) {
			cBranchInfo bi;
			if(check_ip) {
				bi.sip_src_addr = c_branch->ip_port[i].sip_src_addr;
			}
			bi.to = c_branch->ip_port[i].to;
			bi.branch = c_branch->ip_port[i].branch;
			map<cBranchInfo, bool>::iterator bi_it = branches.find(bi);
			if(bi_it == branches.end()) {
				branches[bi] = c_branch->ip_port[i].canceled;
			} else {
				if(c_branch->ip_port[i].canceled) {
					branches[bi] = true;
				}
			}
		}
	}
	for(map<cBranchInfo, bool>::iterator bi_it = branches.begin(); bi_it != branches.end(); bi_it++) {
		if(!bi_it->second) {
			return(false);
		}
	}
	return(true);
}

const char* Call::get_to_not_canceled(CallBranch *c_branch, bool uri) {
	for(int i = 0; i < c_branch->ipport_n; i++) {
		if(c_branch->sipcallerip[0] == c_branch->ip_port[i].sip_src_addr &&
		   c_branch->ip_port[i].to.length() &&
		   !c_branch->ip_port[i].canceled &&
		   !c_branch->ip_port[i].skip_close_check_due_to_reverse_direction) {
			return(uri && c_branch->ip_port[i].to_uri.length() ?
				c_branch->ip_port[i].to_uri.c_str() :
				c_branch->ip_port[i].to.c_str());
		}
	}
	return(NULL);
}

const char* Call::get_domain_to_not_canceled(CallBranch *c_branch, bool uri) {
	for(int i = 0; i < c_branch->ipport_n; i++) {
		if(c_branch->sipcallerip[0] == c_branch->ip_port[i].sip_src_addr &&
		   c_branch->ip_port[i].domain_to.length() &&
		   !c_branch->ip_port[i].canceled &&
		   !c_branch->ip_port[i].skip_close_check_due_to_reverse_direction) {
			return(uri && c_branch->ip_port[i].domain_to_uri.length() ?
				c_branch->ip_port[i].domain_to_uri.c_str() :
				c_branch->ip_port[i].domain_to.c_str());
		}
	}
	return(NULL);
}

/* analyze rtcp packet */
bool Call::read_rtcp(CallBranch *c_branch, packet_s_process_0 *packetS, int iscaller, char enable_save_packet) {
 
	if(c_branch->vlanRtpReject(packetS->pid.vlan, false)) {
		return(false);
	}

#if not EXPERIMENTAL_SUPPRESS_AUDIOCODES
	extern bool opt_audiocodes;
	if(if_unlikely(opt_audiocodes)) {
		extern int opt_audiocodes_rtcp;
		if(packetS->audiocodes) {
			if(opt_audiocodes_rtcp == 0 ||
			   (opt_audiocodes_rtcp == 3 && !this->proc.is_audiocodes)) {
				return(false);
			}
		} else {
			if(opt_audiocodes_rtcp == 2 ||
			   (opt_audiocodes_rtcp == 3 && this->proc.is_audiocodes)) {
				return(false);
			}
		}
	}
#endif

	if((opt_bye_timeout <= 10 && this->timing.destroy_call_at_bye &&
	    packetS->getTime_s() > this->timing.destroy_call_at_bye) ||
	   (opt_bye_confirmed_timeout <= 10 && this->timing.destroy_call_at_bye_confirmed &&
	    packetS->getTime_s() > this->timing.destroy_call_at_bye_confirmed)) {
		return(false);
	}

	this->rtp.rtcp_exists = true;

	RTPsecure *srtp_decrypt = NULL;
	if(srtp.exists && opt_srtp_rtcp_decrypt) {
		int index_call_ip_port_by_src = get_index_by_ip_port_by_src(c_branch, packetS->saddr_(), packetS->source_(), iscaller, true);
		if(index_call_ip_port_by_src >= 0 && 
		   c_branch->ip_port[index_call_ip_port_by_src].srtp) {
			if(!c_branch->rtp_secure_map[index_call_ip_port_by_src]) {
				c_branch->rtp_secure_map[index_call_ip_port_by_src] = 
					new FILE_LINE(0) RTPsecure(opt_use_libsrtp ? RTPsecure::mode_libsrtp : RTPsecure::mode_native,
								   this, c_branch, index_call_ip_port_by_src);
				if(sverb.log_srtp_callid && !srtp.log_callid) {
					syslog(LOG_INFO, "SRTCP exists in call %s", id.call_id.c_str());
					srtp.log_callid = true;
				}
			}
			srtp_decrypt = c_branch->rtp_secure_map[index_call_ip_port_by_src];
		}
	}
	
	unsigned datalen_orig = packetS->datalen_();
	if(srtp_decrypt && opt_srtp_rtcp_decrypt) {
		u_int32_t datalen = packetS->datalen_();
		if(srtp_decrypt->need_prepare_decrypt()) {
			srtp_decrypt->prepare_decrypt(packetS->saddr_(), packetS->daddr_(), packetS->source_(), packetS->dest_(), true, packetS->getTimeUS());
		}
		srtp_decrypt->decrypt_rtcp((u_char*)packetS->data_(), &datalen, packetS->getTimeUS());
		packetS->set_datalen_(datalen);
	}

	parse_rtcp((char*)packetS->data_(), packetS->datalen_(), packetS->getTimeval_pt(), c_branch, 
		   packetS->saddr_(), packetS->source_(), packetS->daddr_(), packetS->dest_());
	
	if(enable_save_packet) {
		save_packet(this, packetS, _t_packet_rtcp, packetS->datalen_() != datalen_orig, 0, __FILE__, __LINE__);
	}
	return(true);
}

/* analyze rtp packet */
bool Call::read_rtp(CallBranch *c_branch, packet_s_process_0 *packetS, int iscaller, bool find_by_dest, bool stream_in_multiple_calls, s_sdp_flags_base sdp_flags, char enable_save_packet, char *ifname) {
 
#if not EXPERIMENTAL_SUPPRESS_AUDIOCODES
	extern bool opt_audiocodes;
	if(if_unlikely(opt_audiocodes)) {
		extern int opt_audiocodes_rtp;
		if(packetS->audiocodes) {
			if(opt_audiocodes_rtp == 0 ||
			   (opt_audiocodes_rtp == 3 && !this->proc.is_audiocodes)) {
				return(false);
			}
		} else {
			if(opt_audiocodes_rtp == 2 ||
			   (opt_audiocodes_rtp == 3 && this->proc.is_audiocodes)) {
				return(false);
			}
		}
	}
#endif

	if((opt_bye_timeout <= 10 && this->timing.destroy_call_at_bye &&
	    packetS->getTime_s() > this->timing.destroy_call_at_bye) ||
	   (opt_bye_confirmed_timeout <= 10 && this->timing.destroy_call_at_bye_confirmed &&
	    packetS->getTime_s() > this->timing.destroy_call_at_bye_confirmed)) {
		return(false);
	}
 
#if EXPERIMENTAL_LITE_RTP_MOD
 
	if(timing.first_rtp_time_us == 0) {
		timing.first_rtp_time_us = packetS->getTimeUS();
	}
	
	RTPFixedHeader* rtp_header = RTP::getHeader(packetS->data_());
	
	RTP *rtp_find = NULL;
	
	if(rtp.ssrc_n > 0) {
		for(int i = 0; i < rtp.ssrc_n; i++) {
			if(rtp_header->sources[0] == rtp.fix[i].id.ssrc) {
				if(packetS->source_() == rtp.fix[i].id.sport && packetS->dest_() == rtp.fix[i].id.dport) {
					if(packetS->saddr_() == rtp.fix[i].id.saddr && packetS->daddr_() == rtp.fix[i].id.daddr) {
						rtp_find = &rtp.fix[i];
						break;
					}
				}
			}
		}
	}
	
	if(!rtp_find && rtp.ssrc_n < MAX_SSRC_PER_CALL_FIX) {
		if(iscaller < 0) {
			if(this->is_sipcaller(c_branch, packetS->saddr_(), packetS->source_(), packetS->daddr_(), packetS->dest_()) || 
			   this->is_sipcalled(c_branch, packetS->daddr_(), packetS->dest_(), packetS->saddr_(), packetS->source_()) ||
			   this->is_sipcaller(c_branch, packetS->saddr_(), packetS->source_(), 0, 0) || 
			   this->is_sipcalled(c_branch, packetS->daddr_(), packetS->dest_(), 0, 0)) {
				iscaller = 1;
			} else {
				iscaller = 0;
			}
		}
		rtp_find = &rtp.fix[rtp.ssrc_n];
		rtp_find->init(this);
		rtp_find->sdp.ssrc_index = rtp.ssrc_n;
		rtp_find->id.ssrc = rtp_header->sources[0];
		rtp_find->id.saddr = packetS->saddr_();
		rtp_find->id.daddr = packetS->daddr_();
		rtp_find->id.sport = packetS->source_();
		rtp_find->id.dport = packetS->dest_();
		rtp_find->id.iscaller = iscaller;
		rtp_find->timing.first_packet_time_us = packetS->getTimeUS();
		++rtp.ssrc_n;
	}
	
	if(rtp_find) {
		if(rtp_find->media.codec == -1) {
			int codec = -1;
			if(rtp_header->payload >= 96 && rtp_header->payload <= 127) {
				for(int pass = 0; pass < 2 && codec == -1; pass++) {
					int index_call_ip_port = pass == 0 ? 
								  // find side
								  this->get_index_by_ip_port(c_branch,
											     find_by_dest ? packetS->daddr_() : packetS->saddr_(),
											     find_by_dest ? packetS->dest_() : packetS->source_()) :
								  // other side
								  this->get_index_by_ip_port(c_branch,
											     find_by_dest ? packetS->saddr_() : packetS->daddr_(),
											     find_by_dest ? packetS->source_() : packetS->dest_());
					if(index_call_ip_port >= 0 && isFillRtpMap(c_branch, index_call_ip_port)) {
						for(int i = 0; i < MAX_RTPMAP; i++) {
							if(c_branch->rtpmap[index_call_ip_port][i].is_set() && rtp_header->payload == c_branch->rtpmap[index_call_ip_port][i].payload) {
								codec = c_branch->rtpmap[index_call_ip_port][i].codec;
								break;
							}
						}
					}
				}
			} else {
				codec = rtp_header->payload;
			}
			if(codec >= 0 && codec != PAYLOAD_TELEVENT) {
				rtp_find->media.codec = codec;
			}
		}
		++rtp_find->stats.received;
		rtp_find->timing.last_packet_time_us = packetS->getTimeUS();
	}
	
	_save_rtp(packetS, sdp_flags, enable_save_packet, false, false);
	return(true);
 
#else
 
	extern int opt_enable_ssl;
	extern bool opt_srtp_rtp_dtls_decrypt;
	if(if_unlikely(opt_enable_ssl && opt_srtp_rtp_dtls_decrypt && packetS->isDtlsHandshake())) {
		read_dtls(packetS);
		if(enable_save_packet) {
			save_packet(this, packetS, _t_packet_dtls, 0, 0, __FILE__, __LINE__);
		}
		return(true);
	} else if(if_unlikely(sdp_flags.is_mt_mrcp() && packetS->pflags.is_mrcp())) {
		if(enable_save_packet) {
			save_packet(this, packetS, _t_packet_mrcp, 0, 0, __FILE__, __LINE__);
		}
		return(true);
	} else if(if_unlikely(sdp_flags.is_mt_bfcp() && packetS->pflags.is_bfcp())) {
		if(enable_save_packet) {
			save_packet(this, packetS, _t_packet_bfcp, 0, 0, __FILE__, __LINE__);
		}
		return(true);
	}
	extern bool opt_null_rtppayload;
	if(if_unlikely(opt_null_rtppayload)) {
		RTP tmprtp(0, 0);
		tmprtp.fill_data((u_char*)packetS->data_(), packetS->datalen_());
		int payload_len = tmprtp.get_payload_len();
		if(payload_len > 0) {
			memset(tmprtp.pkt.payload_data, 0, payload_len);
		}
	}
	bool record_dtmf = false;
	bool disable_save = false;
	bool may_save_rtp = enable_save_packet || sdp_flags.is_mt_image();
	unsigned datalen_orig = may_save_rtp ? packetS->datalen_orig_() : 0;
	bool rtp_read_rslt = _read_rtp(c_branch, packetS, iscaller, sdp_flags, find_by_dest, stream_in_multiple_calls, ifname, &record_dtmf, &disable_save);
	if(if_unlikely(may_save_rtp && !disable_save)) {
		_save_rtp(packetS, sdp_flags, enable_save_packet, record_dtmf, packetS->datalen_() != datalen_orig);
	}
	if(if_unlikely(packetS->pid.flags & FLAG_FRAGMENTED)) {
		this->proc.rtp_fragmented = true;
	}
	return(rtp_read_rslt);
	
#endif
	
}
 
#if not EXPERIMENTAL_LITE_RTP_MOD

void Call::_read_rtp_srtp(CallBranch *c_branch, packet_s_process_0 *packetS, RTP *rtp, int iscaller, bool new_rtp) {
	bool srtp_decrypt_full = opt_srtp_rtp_decrypt ||
				 (opt_srtp_rtp_dtmf_decrypt && rtp->media.codec == PAYLOAD_TELEVENT) ||
				 (opt_srtp_rtp_dtls_decrypt && (srtp.exists_fingerprint || !srtp.exists_crypto_config)) ||
				 (opt_srtp_rtp_audio_decrypt && enable_audio_any(this)) ||
				 opt_saveRAW || opt_savewav_force;
	if((new_rtp ||
	    (!rtp->srtp.decrypt &&
	     rtp->sdp.find_by_dest &&
	     (rtp->link.call_ipport_n_orig != c_branch->ipport_n ||
	      (opt_srtp_rtp_dtmf_decrypt && rtp->media.codec == PAYLOAD_TELEVENT)))) &&
	   (srtp_decrypt_full || opt_srtp_rtp_verify_tag)) {
		int index_call_ip_port_by_src = get_index_by_ip_port_by_src(c_branch, packetS->saddr_(), packetS->source_(), iscaller);
		CallBranch *rtp_branch = rtp->link.c_branch_created ? rtp->link.c_branch_created : c_branch;
		if(opt_srtp_rtp_local_instances) {
			if((index_call_ip_port_by_src >= 0 && c_branch->ip_port[index_call_ip_port_by_src].srtp) ||
			   (rtp->link.index_call_ip_port >= 0 && rtp_branch->ip_port[rtp->link.index_call_ip_port].srtp) ||
			   (rtp->link.index_call_ip_port_other_side >= 0 && rtp_branch->ip_port[rtp->link.index_call_ip_port_other_side].srtp)) {
				RTPsecure *rtp_secure = new FILE_LINE(0) RTPsecure(opt_use_libsrtp ? RTPsecure::mode_libsrtp : RTPsecure::mode_native,
										   this, c_branch, index_call_ip_port_by_src, true, !srtp_decrypt_full);
				rtp->setSRtpDecrypt(rtp_secure, -1, true);
			}
		} else {
			if(index_call_ip_port_by_src >= 0 && c_branch->ip_port[index_call_ip_port_by_src].srtp) {
				if(!c_branch->rtp_secure_map[index_call_ip_port_by_src]) {
					c_branch->rtp_secure_map[index_call_ip_port_by_src] =
						new FILE_LINE(0) RTPsecure(opt_use_libsrtp ? RTPsecure::mode_libsrtp : RTPsecure::mode_native,
									   this, c_branch, index_call_ip_port_by_src, false, !srtp_decrypt_full);
					if(sverb.log_srtp_callid && !srtp.log_callid) {
						syslog(LOG_INFO, "SRTP exists in call %s", id.call_id.c_str());
						srtp.log_callid = true;
					}
				}
				rtp->setSRtpDecrypt(c_branch->rtp_secure_map[index_call_ip_port_by_src], index_call_ip_port_by_src);
			}
		}
	}
	if(new_rtp ||
	   (!rtp->srtp.is_srtp &&
	    rtp->sdp.find_by_dest)) {
		int srtp_index_ip_port = -1;
		CallBranch *srtp_index_branch = c_branch;
		int index_call_ip_port_by_src = get_index_by_ip_port_by_src(c_branch, packetS->saddr_(), packetS->source_(), iscaller);
		CallBranch *rtp_branch = rtp->link.c_branch_created ? rtp->link.c_branch_created : c_branch;
		if(opt_srtp_rtp_local_instances) {
			if(index_call_ip_port_by_src >= 0 && c_branch->ip_port[index_call_ip_port_by_src].srtp) {
				srtp_index_ip_port = index_call_ip_port_by_src;
			} else if(rtp->link.index_call_ip_port >= 0 && rtp_branch->ip_port[rtp->link.index_call_ip_port].srtp) {
				srtp_index_ip_port = rtp->link.index_call_ip_port;
				srtp_index_branch = rtp_branch;
			} else if(rtp->link.index_call_ip_port_other_side >= 0 && rtp_branch->ip_port[rtp->link.index_call_ip_port_other_side].srtp) {
				srtp_index_ip_port = rtp->link.index_call_ip_port_other_side;
				srtp_index_branch = rtp_branch;
			}
		} else {
			if(index_call_ip_port_by_src >= 0 && c_branch->ip_port[index_call_ip_port_by_src].srtp) {
				srtp_index_ip_port = index_call_ip_port_by_src;
			}
		}
		if(srtp_index_ip_port >= 0) {
			rtp->srtp.is_srtp = true;
			list<srtp_crypto_config> *srtp_crypto_config_list = srtp_index_branch->ip_port[srtp_index_ip_port].srtp_crypto_config_list;
			if(srtp_crypto_config_list && srtp_crypto_config_list->size()) {
				for(list<srtp_crypto_config>::iterator iter = srtp_crypto_config_list->begin(); iter != srtp_crypto_config_list->end(); iter++) {
					int tag_size = RTPsecure::getTagSize(iter->suite.c_str());
					if(tag_size > 0) {
						rtp->srtp.auth_tag_size = tag_size;
						break;
					}
				}
			}
		}
	}
}

bool Call::_read_rtp(CallBranch *c_branch, packet_s_process_0 *packetS, int iscaller, s_sdp_flags_base sdp_flags, bool find_by_dest, bool stream_in_multiple_calls, char *ifname, bool *record_dtmf, bool *disable_save) {
 
	removeRTP_ifSetFlag();
 
	vmIP packet_saddr = packetS->saddr_();
	vmIP packet_daddr = packetS->daddr_();
	vmPort packet_source = packetS->source_();
	vmPort packet_dest = packetS->dest_();
	if(iscaller < 0) {
		if(this->is_sipcaller(c_branch, packet_saddr, packet_source, packet_daddr, packet_dest) ||
		   this->is_sipcalled(c_branch, packet_daddr, packet_dest, packet_saddr, packet_source) ||
		   this->is_sipcaller(c_branch, packet_saddr, packet_source, 0, 0) ||
		   this->is_sipcalled(c_branch, packet_daddr, packet_dest, 0, 0)) {
			iscaller = 1;
		} else {
			iscaller = 0;
		}
	}
	
	bool rtp_read_rslt = false;
	int curpayload;
	
	*record_dtmf = false;
	*disable_save = false;
	
	if(if_unlikely(c_branch->vlanRtpReject(packetS->pid.vlan, true))) {
		*disable_save = true;
		return(false);
	}

	if(if_unlikely(timing.first_rtp_time_us == 0)) {
		timing.first_rtp_time_us = packetS->getTimeUS();
	}
	
	char *pkt_data = packetS->data_();
	u_int32_t pkt_datalen = packetS->datalen_();
	unsigned int curSSRC;
	bool udptl = false;
	if(if_likely(IS_RTP(pkt_data, pkt_datalen))) {
		if(if_likely(RTP::getVersion(pkt_data) == 2)) {
			curSSRC = RTP::getSSRC(pkt_data);
			if(if_unlikely(curSSRC == 0)) {
				rtp.is_zerossrc_detected = true;
				if(!opt_allow_zerossrc) {
					return(false);
				}
			}
			curpayload = sdp_flags.is_mt_video() ? PAYLOAD_VIDEO : RTP::getPayload(pkt_data);
		} else {
			return(false);
		}
	} else if(this->fax.seenudptl || this->fax.isfax) {
		udptl = true;
		curSSRC = -1;
		curpayload = -1;
	} else {
		return(false);
	}
	if(if_unlikely(curpayload == 101)) {
		if (!enable_save_dtmf_pcap(this)) {
			*disable_save = true;
		}
		// chekc if packet is DTMF and saverfc2833 is enabled 
		if(opt_saverfc2833) {
			*record_dtmf = true;
		}
	}
	
	if(if_unlikely((udptl ? pkt_datalen <= 3 : pkt_datalen <= 12) && !opt_save_all_rtp_streams_to_db && !sverb.process_rtp_header)) {
		//Ignoring RTP packets without data
		if (sverb.read_rtp) syslog(LOG_DEBUG,"RTP packet skipped because of its datalen: %i", pkt_datalen);
		return(false);
	}

	/* TODO:IPHDR ?
	if(opt_dscp && packetS->header_ip_offset) {
		packetS->header_ip_offset = packetS->dataoffset - sizeof(struct iphdr2) - sizeof(udphdr2);
	}
	*/

	/*
	static int _rtp_c;
	++_rtp_c;
	cout << "RTP " << _rtp_c << endl
	     << " * " << hex << curSSRC << dec
	     << " " << packetS->saddr_().getString() << ":" << packetS->source_().getString() << " -> "
	     << packetS->daddr_().getString() << ":" << packetS->dest_().getString() << endl;
	for(int i = 0; i < rtp_size(); i++) { RTP *rtp_i = rtp_stream_by_index(i);
		cout << " - " << hex << rtp_i->id.ssrc2 << dec
		     << " " << rtp_i->id.saddr.getString() << ":" << rtp_i->id.sport.getString() << " -> "
		     << rtp_i->id.daddr.getString() << ":" << rtp_i->id.dport.getString() << endl;
	}
	*/
	
	for(int i = 0; i < rtp_size(); i++) { RTP *rtp_i = rtp_stream_by_index(i);
		if(rtp_i->id.ssrc2 == curSSRC) {
/*
			if(rtp_i->pkt.last_seq == tmprtp.getSeqNum()) {
				//ignore duplicated RTP with the same sequence
				//if(verbosity > 1) printf("ignoring lastseq[%u] seq[%u] saddr[%u] dport[%u]\n", rtp_stream_by_index(i)->pkt.last_seq, tmprtp.getSeqNum(), packetS->saddr_(), packetS->dest_());
				if(rtp_locked) rtp_unlock();
				return(false);
			}
*/

			if (if_unlikely((opt_saverfc2833 || !enable_save_dtmf_pcap(this)) &&
					(unsigned)curpayload < 128 &&
					((c_branch->rtpmap_televent_mask[curpayload >> 6] >> (curpayload & 63)) & 1ULL))) { // DTMF in dynamic payload types (rfc4733)
				RTPMAP *_rtpmap = rtp_i->get_rtpmap(this, c_branch);
				if(_rtpmap) {
					for(int j = 0; j < MAX_RTPMAP; j++) {
						if(_rtpmap[j].is_set() && _rtpmap[j].codec == PAYLOAD_TELEVENT && _rtpmap[j].payload == curpayload) {
							if (!enable_save_dtmf_pcap(this)) {
								*disable_save = true;
							}
							if (opt_saverfc2833) {
								*record_dtmf = true;
							}
							break;
						}
					}
				}
			}
			if(rtp_i->eqAddrPort(packet_saddr, packet_daddr, packet_source, packet_dest)) {
				//if(verbosity > 1) printf("found seq[%u] saddr[%u] dport[%u]\n", tmprtp.getSeqNum(), packetS->saddr_(), packetS->dest_());
				// found 
			 
				if(rtp_i->id.iscaller) {
					timing.last_rtp_a_packet_time_us = packetS->getTimeUS();
				} else {
					timing.last_rtp_b_packet_time_us = packetS->getTimeUS();
				}

				if(rtp_i->link.stopReadProcessing && opt_rtp_check_both_sides_by_sdp == 1) {
					*disable_save = true;
					return(false);
				}
			 
				if(opt_dscp) {
					rtp_i->sdp.dscp = packetS->header_ip_()->get_tos() >> 2;
					if(sverb.dscp) {
						cout << "rtpdscp " << (int)(packetS->header_ip_()->get_tos()>>2) << endl;
					}
				}
				
				if(udptl) {
					++rtp_i->s.received;
					++rtp_i->stats.received;
					return(true);
				}
				
				// check if codec did not changed but ignore payload 13 and 19 which is CNG and 101 which is DTMF
				int oldcodec = rtp_i->media.codec;
				if(curpayload == 13 or curpayload == 19 or rtp_i->media.codec == PAYLOAD_TELEVENT or rtp_i->media.payload2 == curpayload) {
					goto read;
				} else if((rtp_i->media.payload2 == 0 && curpayload == 8) || (rtp_i->media.payload2 == 8 && curpayload == 0)) {
					rtp_i->media.changing_codec = true;
					this->proc.changing_codec_in_stream = true;
					goto read;
				} else {
					// check if the stream started with DTMF
					if(rtp_i->media.payload2 >= 96 && rtp_i->media.payload2 <= 127) {
						for(int pass_find_rtpmap = 0; pass_find_rtpmap < 2; pass_find_rtpmap++) {
							RTPMAP *_rtpmap = rtp_i->get_rtpmap(this, c_branch, pass_find_rtpmap);
							if(_rtpmap) {
								for(int j = 0; j < MAX_RTPMAP; j++) {
									if(_rtpmap[j].is_set() && rtp_i->media.payload2 == _rtpmap[j].payload) {
										if(_rtpmap[j].codec == PAYLOAD_TELEVENT) {
											//it is DTMF 
											rtp_i->media.payload2 = curpayload;
											goto read;
										}
									}
								}
							}
						}
					}

					//codec changed, check if it is not DTMF 
					if(curpayload >= 96 && curpayload <= 127) {
						bool found = false;
						for(int pass_find_rtpmap = 0; pass_find_rtpmap < 2 && !found; pass_find_rtpmap++) {
							RTPMAP *_rtpmap = rtp_i->get_rtpmap(this, c_branch, pass_find_rtpmap);
							if(_rtpmap) {
								for(int j = 0; j < MAX_RTPMAP; j++) {
									if(_rtpmap[j].is_set() && curpayload == _rtpmap[j].payload) {
										rtp_i->media.codec = _rtpmap[j].codec;
										found = true;
									}
								}
							}
						}
						if(!found) {
							// dynamic type codec changed but was not negotiated - do not create new RTP stream
							return(rtp_read_rslt);
						}
					} else {
						rtp_i->media.codec = curpayload;
					}
					if(rtp_i->media.codec == PAYLOAD_TELEVENT) {
read:

						if(if_unlikely(srtp.exists)) {
							_read_rtp_srtp(c_branch, packetS, rtp_i, iscaller, false);
						}
						
						if(rtp_i->link.index_call_ip_port >= 0) {
							evProcessRtpStream(rtp_i->link.c_branch_created ? rtp_i->link.c_branch_created : c_branch, rtp_i->link.index_call_ip_port, rtp_i->link.index_call_ip_port_by_dest,
									   packet_saddr, packet_source, packet_daddr, packet_dest, packetS->header_pt->ts.tv_sec);
						}
						if(rtp_i->id.iscaller) {
							if(if_unlikely(!rtp.last_active_caller || 
							   (rtp.last_active_caller != rtp_i && rtp.last_active_caller->timing.last_packet_time_us + 500000 < rtp_i->timing.last_packet_time_us))) {
								rtp.last_active_caller = rtp_i;
							}
						} else {
							if(if_unlikely(!rtp.last_active_called || 
							   (rtp.last_active_called != rtp_i && rtp.last_active_called->timing.last_packet_time_us + 500000 < rtp_i->timing.last_packet_time_us))) {
								rtp.last_active_called = rtp_i;
							}
						}
						u_int32_t datalen = pkt_datalen;
						bool decrypt_ok = packetS->flags.s.decrypt_ok;
						if(rtp_i->read(c_branch,
							       (u_char*)pkt_data, packetS->header_ip_(), &datalen, packetS->header_pt, packet_saddr, packet_daddr, packet_source, packet_dest,
							       packetS->sensor_id_(), packetS->sensor_ip, ifname, &decrypt_ok, &packetS->decrypt_sync)) {
							rtp_read_rslt = true;
							if(if_unlikely(stream_in_multiple_calls)) {
								rtp_i->link.stream_in_multiple_calls = true;
							}
							packetS->flags.s.decrypt_ok = decrypt_ok;
						}
						if(if_unlikely(rtp_stream_analysis_data)) {
							rtp_i->rtp_stream_analysis_output();
						}
						if(if_unlikely(datalen != pkt_datalen)) {
							packetS->set_datalen_(datalen);
						}
						if(rtp_i->id.iscaller) {
							rtp.last_caller = rtp_i;
						} else {
							rtp.last_called = rtp_i;
						}
						return(rtp_read_rslt);
					} else if(oldcodec != rtp_i->media.codec){
						rtp_i->media.changing_codec = true;
						this->proc.changing_codec_in_stream = true;
						if((oldcodec == 0 && rtp_i->media.codec == 8) || (oldcodec == 8 && rtp_i->media.codec == 0)) {
							goto read;
						} else {
							for(int j = 0; j < rtp_size(); j++) { RTP *rtp_j = rtp_stream_by_index(j);
								if(rtp_j->id.ssrc2 == curSSRC &&
								   rtp_j->eqAddrPort(packet_saddr, packet_daddr, packet_source, packet_dest) &&
								   rtp_j->media.payload2 == curpayload) {
									 i = j;
									 rtp_i = rtp_j;
									 goto read;
								}
							}
						}
						/*
						//codec changed and it is not DTMF, reset ssrc so the stream will not match and new one is used
						if(verbosity > 1) printf("mchange [%d] [%d]?\n", rtp_i->media.codec, oldcodec);
						rtp_i->id.ssrc2 = 0;
						*/
					} else {
						//if(verbosity > 1) printf("wtf lastseq[%u] seq[%u] saddr[%u] dport[%u] oldcodec[%u] rtp_stream_by_index(i)->codec[%u] rtp_stream_by_index(i)->payload2[%u] curpayload[%u]\n", rtp_stream_by_index(i)->pkt.last_seq, tmprtp.getSeqNum(), packetS->saddr_(), packetS->dest_(), oldcodec, rtp_stream_by_index(i)->media.codec, rtp_stream_by_index(i)->media.payload2, curpayload);
					}
				}
			}
		}
	}
	// adding new RTP source
	#if CALL_RTP_DYNAMIC_ARRAY
	if(rtp_size() < opt_rtp_streams_max_in_call) {
	#else
	if(rtp_size() < MAX_SSRC_PER_CALL_FIX) {
	#endif
	
		for(int i = 0; i < rtp_size(); i++) { RTP *rtp_i = rtp_stream_by_index(i);
			if(rtp_i->id.saddr == packetS->daddr_() &&
			   rtp_i->id.daddr == packetS->saddr_() &&
			   rtp_i->id.sport == packetS->dest_() &&
			   rtp_i->id.dport == packetS->source_() &&
			   rtp_i->id.iscaller == iscaller) {
				iscaller = !rtp_i->id.iscaller;
			}
		}
		
		if(iscaller) {
			timing.last_rtp_a_packet_time_us = packetS->getTimeUS();
		} else {
			timing.last_rtp_b_packet_time_us = packetS->getTimeUS();
		}
		
		if(udptl) {
			RTP *rtp_new = new FILE_LINE(0) RTP(packetS->sensor_id_(), packetS->sensor_ip); 
			rtp_new->sdp.ssrc_index = rtp_size();
			rtp_new->id.call_owner = this;
			rtp_new->link.c_branch_created = c_branch;
			rtp_new->id.ssrc2 = curSSRC;
			rtp_new->id.iscaller = iscaller; 
			rtp_new->sdp.find_by_dest = find_by_dest;
			rtp_new->id.saddr = packetS->saddr_();
			rtp_new->id.daddr = packetS->daddr_();
			rtp_new->id.sport = packetS->source_();
			rtp_new->id.dport = packetS->dest_();
			++rtp_new->s.received;
			++rtp_new->stats.received;
			add_rtp_stream(rtp_new);
			return(true);
		}
		
		bool confirm_both_sides_by_sdp = false;
		int index_call_ip_port_find_side = this->get_index_by_ip_port(c_branch, find_by_dest ? packetS->daddr_() : packetS->saddr_(),
									      find_by_dest ? packetS->dest_() : packetS->source_());
		int index_call_ip_port_other_side = this->get_index_by_ip_port(c_branch, find_by_dest ? packetS->saddr_() : packetS->daddr_(),
									       find_by_dest ? packetS->source_() : packetS->dest_());
		if(this->txt_store.list_txt.size()) {
			const char *sdp_label = NULL;
			if(index_call_ip_port_find_side >= 0 && !c_branch->ip_port[index_call_ip_port_find_side].sdp_label.empty()) {
				sdp_label = c_branch->ip_port[index_call_ip_port_find_side].sdp_label.c_str();
			} else if(index_call_ip_port_other_side >= 0 && !c_branch->ip_port[index_call_ip_port_other_side].sdp_label.empty()) {
				sdp_label = c_branch->ip_port[index_call_ip_port_other_side].sdp_label.c_str();
			}
			if(sdp_label && *sdp_label) {
				int _iscaller = this->detectCallerdByLabelInXml(sdp_label);
				if(_iscaller >= 0) {
					iscaller = _iscaller;
				}
			}
		}
		if((opt_rtp_check_both_sides_by_sdp == 1 || opt_rtp_check_both_sides_by_sdp == 2) && 
		   index_call_ip_port_find_side >= 0 && iscaller_is_set(iscaller)) {
			/*
			cout << " * new rtp stream " 
			     << packetS->saddr_().getString() << " : " << packetS->source_().getString() 
			     << " -> "
			     << packetS->daddr_().getString() << " : " << packetS->dest_().getString() 
			     << endl;
			*/
			if(index_call_ip_port_other_side < 0) {
				index_call_ip_port_other_side = this->get_index_by_ip_port(c_branch, 
											   find_by_dest ? packetS->saddr_() : packetS->daddr_(),
											   find_by_dest ? packetS->source_() : packetS->dest_(),
											   true);
			}
			if(index_call_ip_port_other_side < 0 &&
			   srtp.confirm_by_both_sides_sdp[iscaller_index(iscaller)]) {
				if(opt_rtp_check_both_sides_by_sdp == 1) {
					*disable_save = true;
				}
				return(false);
			}
			if(index_call_ip_port_other_side >= 0) {
				srtp.confirm_by_both_sides_sdp[iscaller_index(iscaller)] = true;
				confirm_both_sides_by_sdp = true;
				for(int i = 0; i < rtp_size(); i++) { RTP *rtp_i = rtp_stream_by_index(i);
					if(rtp_i->id.iscaller == iscaller && !rtp_i->sdp.confirm_both_sides_by_sdp) {
						rtp_i->link.stopReadProcessing = true;
					}
				}
			}
		}
		
		// if previouse RTP streams are present it should be filled by silence to keep it in sync
		if(iscaller) {
			audio.buffer_data[0].clearLast();
			if(rtp.last_caller) {
				rtp.last_caller->jt_tail(packetS->header_pt);
			}
		} else { 
			audio.buffer_data[1].clearLast();
			if(rtp.last_called) {
				rtp.last_called->jt_tail(packetS->header_pt);
			}
		}
		
		/*
		if(index_call_ip_port_find_side >= 0) {
			unsigned counter_active_streams_with_eq_sdp_node = 0;
			for(int i = 0; i < ssrc_n; i++) {
				if(curSSRC != rtp_stream_by_index(i)->id.ssrc &&
				   getTimeUS(rtp_stream_by_index(i)->pkt.header_ts) > getTimeUS(packetS->header_pt->ts) - 1000000 &&
				   rtp_stream_by_index(i)->id.iscaller == iscaller &&
				   rtp_stream_by_index(i)->link.index_call_ip_port == index_call_ip_port_find_side) {
					++counter_active_streams_with_eq_sdp_node;
					cout << "multiple streams with eq sdp node" << endl
					     << " - new stream " << hex << curSSRC << dec << endl
					     << " - old stream " << hex << rtp_stream_by_index(i)->id.ssrc << dec << endl;
				}
			}
		}
		*/
		
		RTP *rtp_new = new FILE_LINE(1001) RTP(packetS->sensor_id_(), packetS->sensor_ip);
		rtp_new->sdp.ssrc_index = rtp_size();
		rtp_new->id.call_owner = this;
		rtp_new->link.c_branch_created = c_branch;
		rtp_new->id.iscaller = iscaller;
		rtp_new->sdp.find_by_dest = find_by_dest;
		rtp_new->sdp.ok_other_ip_side_by_sip = typeIs(MGCP) || 
						   (typeIs(SKINNY_NEW) ? opt_rtpfromsdp_onlysip_skinny : opt_rtpfromsdp_onlysip) ||
						   this->checkKnownIP_inSipCallerdIP(NULL, find_by_dest ? packetS->saddr_() : packetS->daddr_()) ||
						   (this->get_index_by_ip_port(c_branch, find_by_dest ? packetS->saddr_() : packetS->daddr_(), find_by_dest ? packetS->source_() : packetS->dest_()) >= 0 &&
						    this->checkKnownIP_inSipCallerdIP(NULL,find_by_dest ? packetS->daddr_() : packetS->saddr_()));
		rtp_new->link.index_call_ip_port = index_call_ip_port_find_side;
		rtp_new->link.index_call_ip_port_other_side = index_call_ip_port_other_side;
		rtp_new->sdp.ptime = find_by_dest && index_call_ip_port_other_side >= 0 ? c_branch->ip_port[index_call_ip_port_other_side].ptime :
				     !find_by_dest && index_call_ip_port_find_side >= 0 ? c_branch->ip_port[index_call_ip_port_find_side].ptime : 0;
		/*
		cout << "** RTP " << rtp_new->sdp.ssrc_index << " "
		     << packetS->saddr_().getString() << ":" << packetS->source_().getString() << " -> "
		     << packetS->daddr_().getString() << ":" << packetS->dest_().getString() << " - "
		     << index_call_ip_port_find_side << " / " << index_call_ip_port_other_side << " - "
		     << (iscaller ? "caller" : "called") << " - "
		     << "find_by_dest: " << find_by_dest << " - "
		     << rtp_new->sdp.ptime
		     << endl;
		*/
		if(rtp_new->link.index_call_ip_port >= 0) {
			rtp_new->link.index_call_ip_port_by_dest = find_by_dest;
		}
		rtp_new->sdp.confirm_both_sides_by_sdp = confirm_both_sides_by_sdp;
		rtp_new->media.sdp_flags = sdp_flags;
		rtp_new->link.call_ipport_n_orig = c_branch->ipport_n;
		if(rtp.cur[iscaller]) {
			rtp.prev[iscaller] = rtp.cur[iscaller];
		}
		rtp.cur[iscaller] = rtp_new; 
		
		if(srtp.exists) {
			_read_rtp_srtp(c_branch, packetS, rtp_new, iscaller, true);
		}
		
		if(opt_dscp) {
			rtp_new->sdp.dscp = packetS->header_ip_()->get_tos() >> 2;
			if(sverb.dscp) {
				cout << "rtpdscp " << (int)(packetS->header_ip_()->get_tos()>>2) << endl;
			}
		}

		if((flags & FLAG_SAVEGRAPH) && !sverb.disable_save_graph) {
			char graph_extension[100];
			snprintf(graph_extension, sizeof(graph_extension), "%d.graph%s", rtp_new->sdp.ssrc_index, opt_gzipGRAPH == FileZipHandler::gzip ? ".gz" : "");
			string graph_pathfilename = get_pathfilename(tsf_graph, graph_extension);
			strcpy_null_term(rtp_new->files.gfilename, graph_pathfilename.c_str());
			rtp_new->graph.auto_open(tsf_graph, graph_pathfilename.c_str());
		}
		
		#if not EXPERIMENTAL_SUPPRESS_AST_CHANNELS
		char ird_extension[100];
		snprintf(ird_extension, sizeof(ird_extension), "i%d", !iscaller);
		string ird_pathfilename = get_pathfilename(tsf_audio, ird_extension);
		strncpy(rtp_new->files.basefilename, ird_pathfilename.c_str(), 1023);
		rtp_new->files.basefilename[1023] = 0;
		#endif

		if(rtp_new->link.index_call_ip_port >= 0) {
			evProcessRtpStream(c_branch, rtp_new->link.index_call_ip_port, rtp_new->link.index_call_ip_port_by_dest, 
					   packetS->saddr_(), packetS->source_(), packetS->daddr_(), packetS->dest_(), packetS->header_pt->ts.tv_sec);
		}
		if(opt_rtpmap_by_callerd) {
			unsigned index_rtpmap = isFillRtpMap(c_branch, iscaller) ? iscaller : !iscaller;
			if(opt_rtpmap_indirect) {
				rtp_new->sdp.rtpmap_call_index = index_rtpmap;
			} else {
				memcpy(rtp_new->rtpmap.local, c_branch->rtpmap[index_rtpmap], MAX_RTPMAP * sizeof(RTPMAP));
			}
			c_branch->rtpmap_used_flags[index_rtpmap] = true;
		} else {
			if(rtp_new->link.index_call_ip_port >= 0 && isFillRtpMap(c_branch, rtp_new->link.index_call_ip_port)) {
				if(opt_rtpmap_indirect) {
					rtp_new->sdp.rtpmap_call_index = rtp_new->link.index_call_ip_port;
				} else {
					memcpy(rtp_new->rtpmap.local, c_branch->rtpmap[rtp_new->link.index_call_ip_port], MAX_RTPMAP * sizeof(RTPMAP));
				}
				c_branch->rtpmap_used_flags[rtp_new->link.index_call_ip_port] = true;
				if(index_call_ip_port_other_side >= 0 && isFillRtpMap(c_branch, index_call_ip_port_other_side)) {
					if(opt_rtpmap_indirect) {
						rtp_new->sdp.rtpmap_other_side_call_index = index_call_ip_port_other_side;
					} else {
						memcpy(rtp_new->rtpmap.other_side, c_branch->rtpmap[index_call_ip_port_other_side], MAX_RTPMAP * sizeof(RTPMAP));
					}
					c_branch->rtpmap_used_flags[index_call_ip_port_other_side] = true;
				}
			} else {
				for(int j = 0; j < 2; j++) {
					int index_ip_port_first_for_callerd = getFillRtpMapByCallerd(c_branch, j ? !iscaller : iscaller);
					if(index_ip_port_first_for_callerd >= 0) {
						if(opt_rtpmap_indirect) {
							rtp_new->sdp.rtpmap_call_index = index_ip_port_first_for_callerd;
						} else {
							memcpy(rtp_new->rtpmap.local, c_branch->rtpmap[index_ip_port_first_for_callerd], MAX_RTPMAP * sizeof(RTPMAP));
						}
						c_branch->rtpmap_used_flags[index_ip_port_first_for_callerd] = true;
						break;
					}
				}
			}
		}

		if(iscaller) {
			rtp.last_active_caller = rtp_new;
		} else {
			rtp.last_active_called = rtp_new;
		}
		
		u_int32_t datalen = packetS->datalen_();
		bool decrypt_ok = packetS->flags.s.decrypt_ok;
		if(rtp_new->read(c_branch,
				 (u_char*)packetS->data_(), packetS->header_ip_(), &datalen, packetS->header_pt, packetS->saddr_(), packetS->daddr_(), packetS->source_(), packetS->dest_(),
				 packetS->sensor_id_(), packetS->sensor_ip, ifname, &decrypt_ok, &packetS->decrypt_sync)) {
			rtp_read_rslt = true;
			if(stream_in_multiple_calls) {
				rtp_new->link.stream_in_multiple_calls = true;
			}
			packetS->flags.s.decrypt_ok = decrypt_ok;
		}
		if(rtp_stream_analysis_data) {
			rtp_new->rtp_stream_analysis_output();
		}
		packetS->set_datalen_(datalen);
		for(int i = 0; i < rtp_size(); i++) { RTP *rtp_i = rtp_stream_by_index(i);
			if(rtp_i->id.ssrc2 == curSSRC &&
			   rtp_i->id.saddr == packetS->saddr_() && rtp_i->id.daddr == packetS->daddr_() &&
			   (find_by_dest ?
			     rtp_i->id.dport == packetS->dest_() && rtp_i->id.sport != packetS->source_() :
			     rtp_i->id.sport == packetS->source_() && rtp_i->id.dport != packetS->dest_())) {
				if(find_by_dest) {
					rtp_new->sdp.change_src_port = true;
				} else {
					rtp_new->sdp.change_dst_port = true;
				}
				break;
			}
		}
		if(sverb.check_is_caller_called) printf("new rtp[%p] ssrc[%x] seq[%u] saddr[%s] dport[%u] iscaller[%u]\n", rtp_new, curSSRC, rtp_new->pkt.seq, packetS->saddr_().getString().c_str(), packetS->dest_().getPort(), rtp_new->id.iscaller);
		rtp_new->id.ssrc = rtp_new->id.ssrc2 = curSSRC;
		rtp_new->media.payload2 = curpayload;

		//set codec
		if(curpayload >= 96 && curpayload <= 127) {
			RTPMAP *_rtpmap = rtp_new->get_rtpmap(this, c_branch);
			if(_rtpmap) {
				for(int i = 0; i < MAX_RTPMAP; i++) {
					if(_rtpmap[i].is_set() && curpayload == _rtpmap[i].payload) {
						rtp_new->media.codec = _rtpmap[i].codec;
						rtp_new->sdp.frame_size = _rtpmap[i].frame_size;
						if(_rtpmap[i].is_set() && _rtpmap[i].codec == PAYLOAD_TELEVENT) {
							if (!enable_save_dtmf_pcap(this)) {
								*disable_save = true;
							}
							if (opt_saverfc2833) {
								*record_dtmf = true;
							}
						}
					}
				}
			}
		} else {
			rtp_new->media.codec = curpayload;
			if(curpayload == PAYLOAD_ILBC) {
				RTPMAP *_rtpmap = rtp_new->get_rtpmap(this, c_branch);
				if(_rtpmap) {
					for(int i = 0; i < MAX_RTPMAP; i++) {
						if(_rtpmap[i].is_set() && curpayload == _rtpmap[i].payload) {
							rtp_new->sdp.frame_size = _rtpmap[i].frame_size;
						}
					}
				}
			}
                }
		
		if(iscaller) {
			rtp.last_caller = rtp_new;
		} else {
			rtp.last_called = rtp_new;
		}
		
		add_rtp_stream(rtp_new);
		
	}
	
	return(rtp_read_rslt);
}
#endif

void 
Call::read_dtls(packet_s_process_0 *packetS) {
	dtls.exists = true;
	if(!dtls.ctx) {
		dtls.ctx = new FILE_LINE(0) cDtls;
	}
	if(sverb.dtls && ssl_sessionkey_enable() && packetS->isDtlsHandshake()) {
		string log_str;
		log_str += string("process handshake for call: ") + id.call_id;
		log_str += "; stream: " + packetS->saddr_().getString() + ":" + packetS->source_().getString() + " -> " + packetS->daddr_().getString() + ":" + packetS->dest_().getString() + " datalen: " + intToString(packetS->datalen_());
		ssl_sessionkey_log(log_str);
	}
	dtls.ctx->processHandshake(packetS->saddr_(), packetS->source_(),
			       packetS->daddr_(), packetS->dest_(),
			       (u_char*)packetS->data_(), packetS->datalen_(),
			       packetS->getTimeUS());
}

void
Call::_save_rtp(packet_s_process_0 *packetS, s_sdp_flags_base sdp_flags, char enable_save_packet, bool record_dtmf, u_int8_t forceVirtualUdp) {
	extern int opt_fax_create_udptl_streams;
	extern int opt_fax_dup_seq_check;
	if(opt_fax_create_udptl_streams) {
		if(sdp_flags.is_mt_image() && packetS->okDataLenForUdptl()) {
			sUdptlDumper *udptlDumper;
			sStreamId streamId(packetS->saddr_(), packetS->source_(), packetS->daddr_(), packetS->dest_());
			map<sStreamId, sUdptlDumper*>::iterator iter = pcap_dump.udptl.find(streamId);
			if(iter == pcap_dump.udptl.end()) {
				udptlDumper = new FILE_LINE(0) sUdptlDumper();
				udptlDumper->dumper = new FILE_LINE(0) PcapDumper();
				extern pcap_t *global_pcap_handle;
				string filename = "udptl_stream_" + 
						  packetS->saddr_().getString() + "_" + 
						  intToString(packetS->source_().getPort()) + "_" + 
						  packetS->daddr_().getString() + "_" + 
						  intToString(packetS->dest_().getPort()) + ".pcap";
				udptlDumper->dumper->open(tsf_na, (get_pathname(tsf_rtp) + "/" + filename).c_str(), global_pcap_handle, DLT_EN10MB);
				pcap_dump.udptl[streamId] = udptlDumper;
			} else {
				udptlDumper = iter->second;
			}
			bool enableDump;
			if(packetS->isRtp()) {
				enableDump = false;
			} else {
				enableDump = true;
				UDPTLFixedHeader *udptl = (UDPTLFixedHeader*)packetS->data_();
				if(udptl->data_field) {
					unsigned seq = htons(udptl->sequence);
					if(seq <= udptlDumper->last_seq) {
						enableDump = false;
					}
					udptlDumper->last_seq = seq;
				}
			}
			if(enableDump) {
				ether_header *header_eth = NULL;
				u_int16_t header_ip_offset = 0;
				u_int16_t protocol = 0;
				u_int16_t vlan = VLAN_UNSET;
				if(parseEtherHeader(packetS->dlt, (u_char*)packetS->packet, 
						    &header_eth, NULL,
						    header_ip_offset, protocol, vlan)) {
					pcap_pkthdr *header = NULL;
					u_char *packet = NULL;
					u_int16_t old_ether_type = 0;
					ether_header eth_header_tmp;
					if(packetS->dlt == DLT_EN10MB) {
						old_ether_type = header_eth->ether_type;
					} else {
						memset(&eth_header_tmp, 0, sizeof(eth_header_tmp));
						header_eth = &eth_header_tmp;
					}
					header_eth->ether_type = htons(0x800);
					unsigned dataLen = // eliminate padding
						htons(((udphdr2*)(packetS->packet + packetS->header_ip_offset + packetS->header_ip_()->get_hdr_size()))->len) - 
						sizeof(udphdr2);
					createSimpleUdpDataPacket(sizeof(ether_header), &header, &packet,
								  (u_char*)header_eth, (u_char*)packetS->data_(), dataLen, 0,
								  packetS->saddr_(), packetS->daddr_(), packetS->source_(), packetS->dest_(),
								  packetS->header_pt->ts.tv_sec, packetS->header_pt->ts.tv_usec);
					udptlDumper->dumper->dump(header, packet, DLT_EN10MB);
					if(packetS->dlt == DLT_EN10MB) {
						header_eth->ether_type = old_ether_type;
					}
					delete [] packet;
					delete header;
					enable_save_packet = false;
				}
			}
		}
	} else if(opt_fax_dup_seq_check) {
		if(sdp_flags.is_mt_image() && packetS->isUdptlOkDataLen()) {
			UDPTLFixedHeader *udptl = (UDPTLFixedHeader*)packetS->data_();
			if(udptl->data_field) {
				unsigned seq = htons(udptl->sequence);
				d_item<vmIPport> last_udptl_seq_index = d_item<vmIPport>(vmIPport(packetS->saddr_(), packetS->source_()), vmIPport(packetS->daddr_(), packetS->dest_()));
				if(seq <= this->qos.last_udptl_seq[last_udptl_seq_index]) {
					enable_save_packet = false;
				}
				this->qos.last_udptl_seq[last_udptl_seq_index] = seq;
			}
		}
	} else {
		if(sdp_flags.is_mt_image() && packetS->isUdptlOkDataLen()) {
			UDPTLFixedHeader *udptl = (UDPTLFixedHeader*)packetS->data_();
			if(udptl->data_field) {
				this->fax.exists_udptl_data = true;
			}
		}
	}
	if(enable_save_packet) {
		if((this->media.silencerecording || (this->flags & (sdp_flags.is_mt_video() ? FLAG_SAVERTP_VIDEO_HEADER : FLAG_SAVERTPHEADER))) && 
		   !(this->is_fax() && this->is_fax_packet(packetS)) && 
		   !record_dtmf) {
			if(packetS->isStun()) {
				save_packet(this, packetS, _t_packet_rtp, forceVirtualUdp, 0, __FILE__, __LINE__);
			} else if(packetS->datalen_() >= RTP_FIXED_HEADERLEN &&
				  packetS->header_pt->caplen > (unsigned)(packetS->datalen_() - RTP_FIXED_HEADERLEN)) {
				unsigned int caplen_new = min(packetS->header_pt->caplen - (packetS->datalen_() - RTP_FIXED_HEADERLEN),
							      packetS->dataoffset_() + RTP_FIXED_HEADERLEN);
				if(caplen_new < packetS->header_pt->caplen) {
					unsigned int caplen_old = packetS->header_pt->caplen;
					packetS->header_pt->caplen = caplen_new;
					save_packet(this, packetS, _t_packet_rtp, forceVirtualUdp, RTP_FIXED_HEADERLEN, __FILE__, __LINE__);
					packetS->header_pt->caplen = caplen_old;
				} else {
					save_packet(this, packetS, _t_packet_rtp, forceVirtualUdp, 0, __FILE__, __LINE__);
				}
			}
		} else if((this->flags & (sdp_flags.is_mt_video() ? FLAG_SAVERTP_VIDEO : FLAG_SAVERTP)) || 
			  (this->is_fax() && this->is_fax_packet(packetS)) || 
			  record_dtmf) {
			save_packet(this, packetS, _t_packet_rtp_payload, forceVirtualUdp, 0, __FILE__, __LINE__);
		}
	}
}

bool Call::is_fax_packet(struct packet_s_process_0 *packetS) {
	return(fax.seenudptl ? packetS->isUdptlOkDataLen() : fax.isfax);
}

void Call::stoprecording() {
	if(media.recordstopped == 0) {

		this->flags = 0;
		this->pcap_dump.all.remove();
		this->pcap_dump.sip.remove();
		this->pcap_dump.rtp.remove();

		this->media.recordstopped = 1;
		if(verbosity >= 1) {
			syslog(LOG_ERR,"Call %s was stopped due to dtmf or norecord sip header. ", this->get_pathfilename(tsf_main).c_str());
		}
	} else {
		if(verbosity >= 1) {
			syslog(LOG_ERR,"Call %s was stopped before. Ignoring now. ", this->get_pathfilename(tsf_main).c_str());
		}
	}
}
		
int convertALAW2WAV(const char *fname1, char *fname3, int maxsamplerate) {
	unsigned char *bitstream_buf1;
	int16_t buf_out1;
	unsigned char *p1;
	unsigned char *f1;
	long file_size1;

	//TODO: move it to main program to not init it overtimes or make alaw_init not reinitialize
	alaw_init();
 
	int inFrameSize = 1;
	int outFrameSize = 2;
 
	FILE *f_in1 = fopen(fname1, "r");
	if(!f_in1) {
		syslog(LOG_ERR,"File [%s] cannot be opened for read", fname1);
		return -1;
	}

	FILE *f_out = fopen(fname3, "a"); // THIS HAS TO BE APPEND!
	if(f_out) {
		spooldir_file_chmod_own(f_out);
	} else {
		fclose(f_in1);
		syslog(LOG_ERR,"File [%s] cannot be opened for write", fname3);
		return -1;
	}
	char f_out_buffer[32768];
	setvbuf(f_out, f_out_buffer, _IOFBF, 32768);
 
	// wav_write_header(f_out);
 
	fseek(f_in1, 0, SEEK_END);
	file_size1 = ftell(f_in1);
	fseek(f_in1, 0, SEEK_SET);
 
	bitstream_buf1 = new FILE_LINE(1002) unsigned char[file_size1];
	if(!bitstream_buf1) {
		syslog(LOG_ERR,"Cannot malloc bitsream_buf1[%ld]", file_size1);
		fclose(f_in1);
		fclose(f_out);
		return 1;
	}
	fread(bitstream_buf1, file_size1, 1, f_in1);
	p1 = bitstream_buf1;
	f1 = bitstream_buf1 + file_size1;
	while(p1 < f1) {
		buf_out1 = ALAW(*p1);
		p1 += inFrameSize;
		for(int i = 0; i < maxsamplerate / 8000; i++) {
			fwrite(&buf_out1, outFrameSize, 1, f_out);
		}
	}
 
	// wav_update_header(f_out);
 
	delete [] bitstream_buf1;
 
	fclose(f_out);
	fclose(f_in1);

	return 0;
}
 
int convertULAW2WAV(const char *fname1, char *fname3, int maxsamplerate) {
	unsigned char *bitstream_buf1;
	int16_t buf_out1;
	unsigned char *p1;
	unsigned char *f1;
	long file_size1;
 
	//TODO: move it to main program to not init it overtimes or make ulaw_init not reinitialize
	ulaw_init();
 
	int inFrameSize = 1;
	int outFrameSize = 2;
 
	FILE *f_in1 = fopen(fname1, "r");
	if(!f_in1) {
		syslog(LOG_ERR,"File [%s] cannot be opened for read", fname1);
		return -1;
	}
		
	FILE *f_out = fopen(fname3, "a"); // THIS HAS TO BE APPEND!
	if(f_out) {
		spooldir_file_chmod_own(f_out);
	} else {
		fclose(f_in1);
		syslog(LOG_ERR,"File [%s] cannot be opened for write", fname3);
		return -1;
	}
	char f_out_buffer[32768];
	setvbuf(f_out, f_out_buffer, _IOFBF, 32768);
 
	// wav_write_header(f_out);
 
	fseek(f_in1, 0, SEEK_END);
	file_size1 = ftell(f_in1);
	fseek(f_in1, 0, SEEK_SET);
 
	bitstream_buf1 = new FILE_LINE(1003) unsigned char[file_size1];
	if(!bitstream_buf1) {
		fclose(f_in1);
		fclose(f_out);
		syslog(LOG_ERR,"Cannot malloc bitsream_buf1[%ld]", file_size1);
		return 1;
	}
	fread(bitstream_buf1, file_size1, 1, f_in1);
	p1 = bitstream_buf1;
	f1 = bitstream_buf1 + file_size1;
 
	while(p1 < f1) {
		buf_out1 = ULAW(*p1);
		p1 += inFrameSize;
		for(int i = 0; i < maxsamplerate / 8000; i++) {
			fwrite(&buf_out1, outFrameSize, 1, f_out);
		}
	}
 
	// wav_update_header(f_out);
 
	if(bitstream_buf1)
		delete [] bitstream_buf1;
 
	fclose(f_out);
	fclose(f_in1);
 
	return 0;
}

float
Call::mos_lqo(char *deg, int samplerate) {
	char buf[4092];
	switch(samplerate) {
	case 8000:
		snprintf(buf, 4091, "PATH=/bin:/sbin:/usr/bin:/usr/sbin:/usr/local/sbin:/usr/local/bin %s +%d %s %s", opt_mos_lqo_bin, samplerate, opt_mos_lqo_ref, deg);
		break;
	case 16000:
		snprintf(buf, 4091, "PATH=/bin:/sbin:/usr/bin:/usr/sbin:/usr/local/sbin:/usr/local/bin %s +%d %s %s", opt_mos_lqo_bin, samplerate, opt_mos_lqo_ref16, deg);
		break;
	default:
		if(verbosity > 0) syslog(LOG_INFO, "MOS_LQO unsupported samplerate:[%d] only 8000 and 16000 are supported\n", samplerate);
		return -1;
	}
	buf[4091] = 0;
	if(verbosity > 1) syslog(LOG_INFO, "MOS_LQO CMD [%s]\n", buf);
	string out;
	out = pexec(buf);
	if(out == "ERROR") {
		syslog(LOG_ERR, "mos_lqo exec failed: %s\n", buf);
		return -1;
	}
	float mos, mos_lqo;

	char *tmp = new FILE_LINE(1004) char[out.length() + 1];
	char *a = NULL;

	strcpy(tmp, out.c_str());

	a = strstr(tmp, "P.862 Prediction (Raw MOS, MOS-LQO):");

	if(a) {
		if(sscanf(a, "P.862 Prediction (Raw MOS, MOS-LQO):  = %f   %f", &mos, &mos_lqo) != EOF) {
			if(mos_lqo > 0 and mos_lqo < 5) {
				delete [] tmp;
				return mos_lqo;
			}
			//printf("mos[%f] [%f]\n", mos, mos_lqo);
		}
	}

	delete [] tmp;
	
//	cout << out << "\n";
	return -1;
}

void
Call::HandleHold(bool sdp_sendonly, bool sdp_sendrecv) {

	if (media.hold_status) {
		if (sdp_sendrecv or (!sdp_sendrecv and !sdp_sendonly)) {
			media.hold_status = false;
			ostringstream o;
			o << "-" << duration_s() << ",";
			sip.hold_times.append(o.str());
		}
	} else {
		if (sdp_sendonly) {
			media.hold_status = true;
			ostringstream o;
			o << "+" << duration_s() << ",";
			sip.hold_times.append(o.str());
		}
	}
	return;
}


class cWavMix {
public:
	class cWav {
	public:
		cWav(u_int64_t start, unsigned bytes_per_sample, unsigned samplerate);
		~cWav();
		bool load(const char *wavFileName, unsigned samplerate_dst);
		u_int64_t getEnd(bool withoutEndSilence) {
			return(start + 
			       get_length_samples(withoutEndSilence) * 1000000ull / samplerate);
		}
		u_int32_t get_length_samples(bool withoutEndSilence) {
			return(withoutEndSilence ? length_data_samples() : length_samples);
		}
		u_int32_t length_data_samples() {
			return(length_samples - end_silence_samples);
		}
		bool is_silence_sample(u_int32_t i) {
			for(unsigned j = 0; j < bytes_per_sample; j++) {
				if(wav_buffer[i * bytes_per_sample + j]) {
					return(false);
				}
			}
			return(true);
		}
		d_u_int32_t is_in_silence_interval(u_int32_t i) {
			for(unsigned j = 0; j < silence_samples_intervals.size(); j++) {
				if(i >= silence_samples_intervals[j][0] &&
				   i <= silence_samples_intervals[j][1]) {
					return(silence_samples_intervals[j]);
				}
			}
			return(d_u_int32_t());
		}
		d_u_int32_t get_next_silence_interval(u_int32_t i) {
			for(unsigned j = 0; j < silence_samples_intervals.size(); j++) {
				if(i < silence_samples_intervals[j][0]) {
					return(silence_samples_intervals[j]);
				}
			}
			return(d_u_int32_t());
		}
	private:
		u_int64_t start;
		unsigned bytes_per_sample;
		unsigned samplerate;
		u_char *wav_buffer;
		u_int32_t length_samples;
		u_int32_t end_silence_samples;
		bool use_in_mix;
		vector<d_u_int32_t> silence_samples_intervals;
	friend class cWavMix;
	};
public:
	cWavMix(unsigned bytes_per_sample, unsigned samplerate);
	~cWavMix();
	void setStartTime(u_int64_t start_time);
	bool addWav(const char *wavFileName, u_int64_t start,
		    unsigned bytes_per_sample = 0, unsigned samplerate = 0);
	void mixToFile(const char *wavOutFileName, bool withoutEndSilence, bool withoutEndSilenceInRslt);
	void mixToBuffer(bool withoutEndSilence, bool withoutEndSilenceInRslt);
	u_char *getMixBuffer(u_int32_t *mix_buffer_length_samples);
	unsigned getSampleRate();
	unsigned getBytesPerSample();
private:
	void mix(bool withoutEndSilence, bool withoutEndSilenceInRslt);
	void mix(cWav *wav, bool withoutEndSilence);
	u_int64_t getMinStartTime();
	u_int64_t getMaxEndTime(bool withoutEndSilence);
	u_int32_t getAllSamples(bool withoutEndSilence);
	cWav *getWavNoMix(bool withoutEndSilence);
private:
        list<cWav*> wavs;
	unsigned bytes_per_sample;
	unsigned samplerate;
	u_int64_t start_time;
	u_char *mix_buffer;
	u_int32_t mix_buffer_length_samples;
};

cWavMix::cWav::cWav(u_int64_t start, unsigned bytes_per_sample, unsigned samplerate) {
	this->start = start;
	this->bytes_per_sample = bytes_per_sample;
	this->samplerate = samplerate;
	this->wav_buffer = NULL;
	this->length_samples = 0;
	this->end_silence_samples = 0;
	this->use_in_mix = false;
}

cWavMix::cWav::~cWav() {
	if(wav_buffer) {
		delete [] wav_buffer;
	}
}

bool cWavMix::cWav::load(const char *wavFileName, unsigned samplerate_dst) {
	u_int32_t fileSize = GetFileSize(wavFileName);
	if(!fileSize) {
		return(false);
	}
	FILE *file = fopen(wavFileName, "r");
	if(!file) {
		return(false);
	}
	u_int32_t wav_buffer_pos = 0;
	unsigned samplerate_orig = samplerate;
	if(samplerate_dst > samplerate) {
		u_int32_t wav_buffer_length = (u_int64_t)fileSize * samplerate_dst / samplerate;
		wav_buffer = new FILE_LINE(0) u_char[wav_buffer_length + 100];
		unsigned read_buffer_length = 16 * 1024;
		u_char *read_buffer = new FILE_LINE(0) u_char[read_buffer_length];
		u_int32_t read_pos = 0;
		u_int32_t readLength;
		while((readLength = fread(read_buffer, 1, read_buffer_length, file)) > 0) {
			for(u_int32_t i = 0; i < readLength; i++) {
				wav_buffer[wav_buffer_pos++] = read_buffer[i];
				if(!((i + 1) % bytes_per_sample)) {
					while((u_int64_t)(read_pos + i) * samplerate_dst / samplerate > wav_buffer_pos) {
						for(int j = bytes_per_sample - 1; j >= 0; j--) {
							wav_buffer[wav_buffer_pos++] = read_buffer[i - j];
						}
					}
				}
				if(wav_buffer_pos >= wav_buffer_length) {
					break;
				}
			}
			read_pos += readLength;
			if(wav_buffer_pos >= wav_buffer_length) {
				break;
			}
		}
		delete [] read_buffer;
		samplerate = samplerate_dst;
	} else {
		wav_buffer = new FILE_LINE(0) u_char[fileSize];
		u_int32_t readLength;
		while((readLength = fread(wav_buffer + wav_buffer_pos, 1, min(fileSize - wav_buffer_pos, (u_int32_t)1024 * 16), file)) > 0) {
			wav_buffer_pos += readLength;
			if(wav_buffer_pos >= fileSize) {
				break;
			}
		}
	}
	fclose(file);
	if(wav_buffer_pos > 0) {
		length_samples = wav_buffer_pos / bytes_per_sample;
	} else {
		delete [] wav_buffer;
		wav_buffer = NULL;
		return(false);
	}
	while(end_silence_samples < length_samples) {
		u_int32_t check_pos = (length_samples - end_silence_samples - 1) * bytes_per_sample;
		bool silence = true;
		for(unsigned i = 0; i < bytes_per_sample; i++) {
			if(wav_buffer[check_pos + i]) {
				silence = false;
				break;
			}
		}
		if(silence) {
			++end_silence_samples;
		} else {
			break;
		}
	}
	for(u_int32_t i = 0; i < length_data_samples(); i++) {
		if(is_silence_sample(i)) {
			u_int32_t j = i;
			while(j < length_data_samples() - 1 && is_silence_sample(j + 1)) {
				++j;
			}
			if(j > i) {
				if(j - i > samplerate) {
					silence_samples_intervals.push_back(d_u_int32_t(i, j));
				}
				i = j;
			}
		}
	}
	if(sverb.wavmix) {
		cout << "load wav"
		     << " " << wavFileName
		     << " start " << start
		     << " samplerate " << samplerate_orig
		     << " samplerate_dst " << samplerate_dst
		     << " length_samples " << length_samples << " " << ((float)length_samples/samplerate)
		     << " end_silence_samples " << end_silence_samples << " " << ((float)end_silence_samples/samplerate)
		     << endl;
		for(unsigned i = 0; i < silence_samples_intervals.size(); i++) {
			cout << "si "
			     << silence_samples_intervals[i][0] << " " << ((float)silence_samples_intervals[i][0]/samplerate)
			     << " - " << silence_samples_intervals[i][1] << " " << ((float)silence_samples_intervals[i][1]/samplerate)
			     << endl;
		}
	}
	return(true);
}

cWavMix::cWavMix(unsigned bytes_per_sample, unsigned samplerate) {
	this->bytes_per_sample = bytes_per_sample;
	this->samplerate = samplerate;
	this->start_time = 0;
	this->mix_buffer = NULL;
	this->mix_buffer_length_samples = 0;
}

cWavMix::~cWavMix() {
	while(wavs.size()) {
		list<cWav*>::iterator iter = wavs.begin();
		cWav *wav = *iter;
		delete wav;
		wavs.erase(iter);
	}
	if(mix_buffer) {
		delete [] mix_buffer;
	}
}

void cWavMix::setStartTime(u_int64_t start_time) {
	this->start_time = start_time;
}

bool cWavMix::addWav(const char *wavFileName, u_int64_t start,
		     unsigned bytes_per_sample, unsigned samplerate) {
	cWav *wav = new FILE_LINE(0) cWav(start,
					  bytes_per_sample ? bytes_per_sample : this->bytes_per_sample, 
					  samplerate ? samplerate : this->samplerate);
	if(wav->load(wavFileName, this->samplerate)) {
		wavs.push_back(wav);
		return(true);
	} else {
		delete wav;
		return(false);
	}
}

void cWavMix::mixToFile(const char *wavOutFileName, bool withoutEndSilence, bool withoutEndSilenceInRslt) {
	mix(withoutEndSilence, withoutEndSilenceInRslt);
	if(mix_buffer_length_samples) {
		FILE *file = fopen(wavOutFileName, "w");
		if(file) {
			u_int32_t pos = 0;
			while(pos < (mix_buffer_length_samples * bytes_per_sample)) {
				size_t writeLength = fwrite(mix_buffer + pos, 1, min(mix_buffer_length_samples * bytes_per_sample - pos, (u_int32_t)1024 * 16), file);
				pos += writeLength;
			}
			fclose(file);
		}
	}
}

void cWavMix::mixToBuffer(bool withoutEndSilence, bool withoutEndSilenceInRslt) {
	mix(withoutEndSilence, withoutEndSilenceInRslt);
}

u_char *cWavMix::getMixBuffer(u_int32_t *mix_buffer_length_samples) {
	*mix_buffer_length_samples = this->mix_buffer_length_samples;
	return(mix_buffer);
}

unsigned cWavMix::getSampleRate() {
	return(samplerate);
}

unsigned cWavMix::getBytesPerSample() {
	return(bytes_per_sample);
}

void cWavMix::mix(bool withoutEndSilence, bool withoutEndSilenceInRslt) {
	mix_buffer_length_samples = getAllSamples(withoutEndSilenceInRslt);
	if(!mix_buffer_length_samples) {
		return;
	}
	mix_buffer = new FILE_LINE(0) u_char[mix_buffer_length_samples * bytes_per_sample];
	memset(mix_buffer, 0, mix_buffer_length_samples * bytes_per_sample);
	cWav *wav;
	while((wav = getWavNoMix(withoutEndSilence)) != NULL) {
		mix(wav, withoutEndSilence);
		wav->use_in_mix = true;
	}
}

void cWavMix::mix(cWav *wav, bool withoutEndSilence) {
	if(sverb.wavmix) {
		cout << "mix " << wav->silence_samples_intervals.size() << endl;
	}
	u_int64_t startTime = getMinStartTime();
	u_int32_t startSamples = 0;
	int32_t offsetSamples = 0;
	if(startTime > wav->start) {
		startSamples = (startTime - wav->start) * samplerate / 1000000ull;
		offsetSamples = -startSamples;
	} else if(wav->start > startTime) {
		offsetSamples = (wav->start - startTime) * samplerate / 1000000ull;
	}
	u_int32_t lengthSamples = wav->get_length_samples(withoutEndSilence);
	d_u_int32_t silence_interval = wav->is_in_silence_interval(startSamples);
	if(!silence_interval.isSet()) {
		silence_interval = wav->get_next_silence_interval(startSamples);
	}
	if(sverb.wavmix && silence_interval.isSet()) {
		 cout << "first si " << silence_interval[0] << " - " << silence_interval[1] << endl;
	}
	for(u_int32_t i = startSamples; i < lengthSamples; i++) {
		if(i + offsetSamples < mix_buffer_length_samples) {
			if(silence_interval.isSet() && silence_interval.isIn(i)) {
				i = silence_interval[1];
				silence_interval = wav->get_next_silence_interval(i + 1);
				if(sverb.wavmix && silence_interval.isSet()) {
					cout << "next si " << silence_interval[0] << " - " << silence_interval[1] << endl;
				}
			} else {
				for(unsigned j = 0; j < bytes_per_sample; j++) {
					mix_buffer[(i + offsetSamples) * bytes_per_sample + j] = wav->wav_buffer[i * bytes_per_sample + j];
				}
			}
		}
	}
}

u_int64_t cWavMix::getMinStartTime() {
	if(this->start_time) {
		return(this->start_time);
	}
	u_int64_t minStartTime = 0;
	for(list<cWav*>::iterator iter = wavs.begin(); iter != wavs.end(); iter++) {
		if(minStartTime == 0 ||
		   (*iter)->start < minStartTime) {
			minStartTime = (*iter)->start;
		}
	}
	return(minStartTime);
}

u_int64_t cWavMix::getMaxEndTime(bool withoutEndSilence) {
	u_int64_t maxEndTime = 0;
	for(list<cWav*>::iterator iter = wavs.begin(); iter != wavs.end(); iter++) {
		if(maxEndTime == 0 ||
		   (*iter)->getEnd(withoutEndSilence) > maxEndTime) {
			maxEndTime = (*iter)->getEnd(withoutEndSilence);
		}
	}
	return(maxEndTime);
}

u_int32_t cWavMix::getAllSamples(bool withoutEndSilence) {
	u_int64_t startTime = getMinStartTime();
	u_int64_t endTime = getMaxEndTime(withoutEndSilence);
	if(startTime && endTime && startTime < endTime) {
		return((endTime - startTime) * samplerate / 1000000ull);
	}
	return(0);
}

cWavMix::cWav *cWavMix::getWavNoMix(bool withoutEndSilence) {
	u_int32_t max_length_samples = 0;
	cWav *wav_max_length_samples = NULL;
	for(list<cWav*>::iterator iter = wavs.begin(); iter != wavs.end(); iter++) {
		if(!(*iter)->use_in_mix &&
		   (max_length_samples == 0 ||
		    (*iter)->get_length_samples(withoutEndSilence) > max_length_samples)) {
			max_length_samples = (*iter)->get_length_samples(withoutEndSilence);
			wav_max_length_samples = *iter;
		}
	}
	return(wav_max_length_samples);
}

struct s_vmcodecs_callback {
	inline void init() {
		detect_keycheck = false;
		ok = false;
		invalid = false;
		error = false;
	}
	bool detect_keycheck;
	bool ok;
	bool invalid;
	bool error;
	string error_str;
};

void convertRawToWav_vmcodecs_callback(SimpleBuffer *out, string str, int fd, void *data) {
	//cout << "*** " << str << "###" << endl;
	if(!((s_vmcodecs_callback*)data)->detect_keycheck) {
		char *keycheck_pos = strstr((char*)*out, "keycheck:");
		if(keycheck_pos) {
			((s_vmcodecs_callback*)data)->detect_keycheck = 1;
			string output;
			string error;
			bool remote_keycheck(string input, string *output, string *error);
			bool rslt_keycheck =  remote_keycheck(keycheck_pos + 9, &output, &error);
			//cout << " *** keycheck output: " << output << endl;
			//cout << " *** keycheck error: " << error << endl;
			if(rslt_keycheck) {
				write(fd, output.c_str(), output.length());
				write(fd, "\n", 1);
			} else {
				((s_vmcodecs_callback*)data)->error_str = error;
				write(fd, "error\n", 6);
			}
		}
	}
	if(strcasestr((char*)*out, "OK license")) {
		((s_vmcodecs_callback*)data)->ok = true;
	} else if(strcasestr((char*)*out, "Invalid")) {
		((s_vmcodecs_callback*)data)->invalid = true;
	} else if(strcasestr((char*)*out, "Error")) {
		((s_vmcodecs_callback*)data)->error = true;
	}
}

int
Call::convertRawToWav(void **transcribe_call, int thread_index) {
 
#if not EXPERIMENTAL_LITE_RTP_MOD
 
	if(transcribe_call) {
		*transcribe_call = NULL;
	}
	
	char rawInfo[1024];
	FILE *pl;
	char line[1024];
	int ssrc_index, codec, frame_size, bit_rate;
	struct timeval tv0, tv1;
	unsigned long int rawiterator;
	
	extern int opt_audio_transcribe_connect_duration_min;
	if(!enable_save_audio(this) && !enable_save_audiograph(this) &&
	   enable_audio_transcribe(this) && transcribe_call &&
	   this->connect_duration_s() < (unsigned)opt_audio_transcribe_connect_duration_min) {
		for(int i = 0; i <= 1; i++) {
			char rawinfo_extension[100];
			snprintf(rawinfo_extension, sizeof(rawinfo_extension), "i%d.rawInfo", i);
			strcpy_null_term(rawInfo, get_pathfilename(tsf_audio, rawinfo_extension).c_str());
			pl = fopen(rawInfo, "r");
			if(!pl) {
				continue;
			}
			while(fgets(line, 256, pl)) {
				line[strlen(line)] = '\0'; // remove '\n' which is last character
				sscanf(line, "%d:%lu:%d:%d:%ld:%ld:%d", &ssrc_index, &rawiterator, &codec, &frame_size, &tv0.tv_sec, &tv0.tv_usec, &bit_rate);
				char raw_extension[1024];
				snprintf(raw_extension, sizeof(raw_extension), "i%d.%d.%lu.%d.%ld.%ld.raw", i, ssrc_index, rawiterator, codec, tv0.tv_sec, tv0.tv_usec);
				string raw_pathfilename = this->get_pathfilename(tsf_audio, raw_extension);
				if(file_exists(raw_pathfilename)) {
					unlink(raw_pathfilename.c_str());
				}
			}
			fclose(pl);
			unlink(rawInfo);
		}
		return(0);
	}
	
	char wav0[1024] = "";
	char wav1[1024] = "";
	char out[1024];
	FILE *wav = NULL;
	int adir = 0;
	int bdir = 0;
	
	bool useWavMix = opt_saveaudio_wav_mix;
	if(useWavMix && connect_duration_s() > 3600) {
		int maxsamplerate = 0;
		for(int i = 0; i <= 1; i++) {
			/* open playlist */
			char rawinfo_extension[100];
			snprintf(rawinfo_extension, sizeof(rawinfo_extension), "i%d.rawInfo", i);
			strcpy_null_term(rawInfo, get_pathfilename(tsf_audio, rawinfo_extension).c_str());
			pl = fopen(rawInfo, "r");
			if(pl) {
				while(fgets(line, 256, pl)) {
					line[strlen(line)] = '\0'; // remove '\n' which is last character
					sscanf(line, "%d:%lu:%d:%d:%ld:%ld:%d", &ssrc_index, &rawiterator, &codec, &frame_size, &tv0.tv_sec, &tv0.tv_usec, &bit_rate);
					int samplerate = 1000 * get_ticks_bycodec(codec);
					if(codec == PAYLOAD_G722) samplerate = 1000 * 16;
					if(maxsamplerate < samplerate) {
						maxsamplerate = samplerate;
					}
				}
				fclose(pl);
			}
		}
		if(connect_duration_s() * maxsamplerate * 2 > 512 * 1024 * 1024) {
			useWavMix = false;
		}
	}
	bool force_convert_raw_to_wav = this->id.call_id == string("conv-raw-info") &&
					!force_spool_path.empty();

	if(!force_convert_raw_to_wav) {
		bool okSelect = false;
		if(opt_saveaudio_filteripbysipip) {
			if(selectRtpStreams_bySipcallerip()) {
				okSelect = true;
			}
		}
		if(!useWavMix) {
			if(!okSelect) {
				this->selectRtpStreams();
				if(opt_saveaudio_filter_ext &&
				   (this->existsConcurenceInSelectedRtpStream(-1, 200) ||
				    TIME_US_TO_S(this->getLengthStreams_us()) >= duration_s() + 2)) {
					if(!selectRtpStreams_byMaxLengthInLink()) {
						this->selectRtpStreams();
					}
				}
			}
			this->setSkipConcurenceStreams(-1);
		}
	
		if(sverb.read_rtp || sverb.rtp_streams) {
			this->printSelectedRtpStreams(-1, false);
		}
	} else {
		DIR* dp = opendir(get_pathname(tsf_audio).c_str());
		if(dp) {
			dirent* de;
			while((de = readdir(dp)) != NULL) {
				if(de->d_type != 4 && string(de->d_name) != ".." && string(de->d_name) != ".") {
					if(strstr(de->d_name, ".i0.rawInfo") ||
					   strstr(de->d_name, ".i1.rawInfo")) {
						this->id.call_id = de->d_name;
						this->id.call_id.resize(this->id.call_id.length() - 11);
						strcpy_null_term(this->fbasename, this->id.call_id.c_str());
						this->fbasename[sizeof(this->fbasename) - 1] = 0;
						break;
					}
				}
			}
			closedir(dp);
		}
	}
	
	cAudioConvert::eFormatType audio_format = (flags & FLAG_FORMATAUDIO_OGG) ? cAudioConvert::_format_ogg :
						  (flags & FLAG_FORMATAUDIO_MP3) ? 
										   #if HAVE_LIBLAME && HAVE_LIBMPG123
										   cAudioConvert::_format_mp3
										   #else
										   cAudioConvert::_format_ogg
										   #endif
						  : cAudioConvert::_format_wav;
	strcpy_null_term(out, get_pathfilename(tsf_audio, cAudioConvert::getExtension(audio_format)).c_str());

	/* caller direction */
	strcpy_null_term(rawInfo, get_pathfilename(tsf_audio, "i0.rawInfo").c_str());
	pl = fopen(rawInfo, "r");
	if(pl) {
		while(fgets(line, sizeof(line), pl)) {
			sscanf(line, "%d:%lu:%d:%d:%ld:%ld:%d", &ssrc_index, &rawiterator, &codec, &frame_size, &tv0.tv_sec, &tv0.tv_usec, &bit_rate);
			if(!force_convert_raw_to_wav &&
			   (ssrc_index < 0 || ssrc_index >= rtp_size() || !rtp_stream_by_index(ssrc_index) || 
			    rtp_stream_by_index(ssrc_index)->sdp.skip || !rtp_stream_by_index(ssrc_index)->stats.received)) {
				continue;
			}
			adir = 1;
			strcpy_null_term(wav0, get_pathfilename(tsf_audio, "i0.wav").c_str());
			break;
		}
		fclose(pl);
	}

	/* called direction */
	strcpy_null_term(rawInfo, get_pathfilename(tsf_audio, "i1.rawInfo").c_str());
	pl = fopen(rawInfo, "r");
	if(pl) {
		while(fgets(line, sizeof(line), pl)) {
			sscanf(line, "%d:%lu:%d:%d:%ld:%ld:%d", &ssrc_index, &rawiterator, &codec, &frame_size, &tv1.tv_sec, &tv1.tv_usec, &bit_rate);
			if(!force_convert_raw_to_wav &&
			   (ssrc_index < 0 || ssrc_index >= rtp_size() || !rtp_stream_by_index(ssrc_index) || 
			    rtp_stream_by_index(ssrc_index)->sdp.skip || !rtp_stream_by_index(ssrc_index)->stats.received)) {
				continue;
			}
			bdir = 1;
			strcpy_null_term(wav1, get_pathfilename(tsf_audio, "i1.wav").c_str());
			break;
		}
		fclose(pl);
	}

	if(adir == 0 && bdir == 0) {
		syslog(LOG_ERR, "PCAP file %s cannot be decoded to WAV probably missing RTP\n", get_pathfilename(tsf_sip).c_str());
		return 1;
	}
	
	u_int64_t minStartTime = 0;
	if(useWavMix) {
		if(opt_saveaudio_from_first_invite && !opt_saveaudio_from_rtp) {
			minStartTime = this->first_packet_time_us;
		}
		for(int i = 0; i < rtp_size(); i++) { RTP *rtp_i = rtp_stream_by_index(i);
			if(!minStartTime ||
			   rtp_i->timing.first_packet_time_us < minStartTime) {
				minStartTime = rtp_i->timing.first_packet_time_us;
			}
		}
	}

	/* do synchronisation - calculate difference between start of both RTP direction and put silence to achieve proper synchronisation */
	if(!useWavMix && (adir && bdir)) {
		/* calculate difference in milliseconds */
		int msdiff = ast_tvdiff_ms(tv1, tv0);
		char *fileNameWav = msdiff < 0 ? wav0 : wav1;
		for(int passOpen = 0; passOpen < 2; passOpen++) {
			if(passOpen == 1) {
				char *pointToLastDirSeparator = strrchr(fileNameWav, '/');
				if(pointToLastDirSeparator) {
					*pointToLastDirSeparator = 0;
					spooldir_mkdir(fileNameWav);
					*pointToLastDirSeparator = '/';
				} else {
					break;
				}
			}
			wav = fopen(fileNameWav, "w");
			if(wav) {
				spooldir_file_chmod_own(fileNameWav);
				break;
			}
		}
		if(!wav) {
			syslog(LOG_ERR, "Cannot open %s or %s\n", wav0, wav1);
			return 1;
		}
		char wav_buffer[32768];
		setvbuf(wav, wav_buffer, _IOFBF, 32768);

		/* write silence of msdiff duration */
		short int zero = 0;
		int samplerate = 8000;
		switch(this->media.first_codec) {
			case PAYLOAD_SILK8:
				samplerate = 8000;
				break;
			case PAYLOAD_SILK12:
				samplerate = 12000;
				break;
			case PAYLOAD_SILK16:
				samplerate = 16000;
				break;
			case PAYLOAD_SILK24:
				samplerate = 24000;
				break;
			case PAYLOAD_ISAC16:
				samplerate = 16000;
				break;
			case PAYLOAD_ISAC32:
				samplerate = 32000;
				break;
			case PAYLOAD_VXOPUS8:
			case PAYLOAD_XOPUS8:
			case PAYLOAD_OPUS8:
				samplerate = 8000;
				break;
			case PAYLOAD_VXOPUS12:
			case PAYLOAD_XOPUS12:
			case PAYLOAD_OPUS12:
				samplerate = 12000;
				break;
			case PAYLOAD_VXOPUS16:
			case PAYLOAD_XOPUS16:
			case PAYLOAD_OPUS16:
				samplerate = 16000;
				break;
			case PAYLOAD_VXOPUS24:
			case PAYLOAD_XOPUS24:
			case PAYLOAD_OPUS24:
				samplerate = 24000;
				break;
			case PAYLOAD_VXOPUS48:
			case PAYLOAD_XOPUS48:
			case PAYLOAD_OPUS48:
				samplerate = 48000;
				break;
			case PAYLOAD_G722:
			case PAYLOAD_G722116:
				samplerate = 16000;
				break;
			case PAYLOAD_G722132:
				samplerate = 32000;
				break;
			case PAYLOAD_AMRWB:
			case PAYLOAD_EVS:
				samplerate = 16000;
				break;
		}
		for(int i = 0; i < (abs(msdiff) / 20) * samplerate / 50; i++) {
			fwrite(&zero, 1, 2, wav);
		}
		fclose(wav);
		/* end synchronisation */
	}

	int maxsamplerate = 0;

	/* get max sample rate */
	int samplerate = 8000;
	for(int i = 0; i <= 1; i++) {
		if(i == 0 and adir == 0) continue;
		if(i == 1 and bdir == 0) continue;

		/* open playlist */
		char rawinfo_extension[100];
		snprintf(rawinfo_extension, sizeof(rawinfo_extension), "i%d.rawInfo", i);
		strcpy_null_term(rawInfo, get_pathfilename(tsf_audio, rawinfo_extension).c_str());
		pl = fopen(rawInfo, "r");
		if(pl) {
			while(fgets(line, 256, pl)) {
				line[strlen(line)] = '\0'; // remove '\n' which is last character
				sscanf(line, "%d:%lu:%d:%d:%ld:%ld:%d", &ssrc_index, &rawiterator, &codec, &frame_size, &tv0.tv_sec, &tv0.tv_usec, &bit_rate);
				samplerate = 1000 * get_ticks_bycodec(codec);
				if(codec == PAYLOAD_G722) samplerate = 1000 * 16;
				if(maxsamplerate < samplerate) {
					maxsamplerate = samplerate;
				}
			}
			fclose(pl);
		}
	}

	cPng *spectrogram[2] = { NULL, NULL };
	u_int8_t *peaks[2] = { NULL, NULL };
	size_t peaks_count[2] = { 0, 0 };
	double wav_duration_s[2] = { 0, 0 };
	extern int opt_audiograph_ms_per_pixel;
	int ms_per_pixel = opt_audiograph_ms_per_pixel ?
			    opt_audiograph_ms_per_pixel :
			    get_audiograph_ms_per_pixel(duration_sf());
	/* process all files in playlist for each direction */
	for(int i = 0; i <= 1; i++) {
		char *wav = NULL;
		if(i == 0 and adir == 0) continue;
		if(i == 1 and bdir == 0) continue;
		wav = i == 0 ? wav0 : wav1;

		/* open playlist */
		char rawinfo_extension[100];
		snprintf(rawinfo_extension, sizeof(rawinfo_extension), "i%d.rawInfo", i);
		strcpy_null_term(rawInfo, get_pathfilename(tsf_audio, rawinfo_extension).c_str());
		pl = fopen(rawInfo, "r");
		if(!pl) {
			syslog(LOG_ERR, "Cannot open %s\n", rawInfo);
			return 1;
		}
		// get max sample rate 
		list<raws_t> raws;
		struct timeval lasttv;
		lasttv.tv_sec = 0;
		lasttv.tv_usec = 0;
		int iter = 0;
		unsigned int last_ssrc_index = 0;
		long long last_size = 0;
		unsigned int unknown_codec_counter = 0;
		RTP *last_rtp = NULL;
		/* 
			read rawInfo file where there are stored raw files (rtp streams) 
			if any of such stream has same SSRC as previous stream and it starts at the same time with 500ms tolerance that stream is eliminated (it is probably duplicate stream)
		*/
		while(fgets(line, 256, pl)) {
			line[strlen(line)] = '\0'; // remove '\n' which is last character
			sscanf(line, "%d:%lu:%d:%d:%ld:%ld", &ssrc_index, &rawiterator, &codec, &frame_size, &tv0.tv_sec, &tv0.tv_usec);
			char raw_extension[1024];
			snprintf(raw_extension, sizeof(raw_extension), "i%d.%d.%lu.%d.%ld.%ld.raw", i, ssrc_index, rawiterator, codec, tv0.tv_sec, tv0.tv_usec);
			string raw_pathfilename = this->get_pathfilename(tsf_audio, raw_extension);
			samplerate = 1000 * get_ticks_bycodec(codec);
			if(codec == PAYLOAD_G722) samplerate = 1000 * 16;
			if(!force_convert_raw_to_wav &&
			   (ssrc_index < 0 || ssrc_index >= rtp_size() || last_ssrc_index >= (unsigned)rtp_size())) {
				if(!sverb.noaudiounlink) unlink(raw_pathfilename.c_str());
				if(verbosity > 1 || sverb.wavmix) {
					syslog(LOG_NOTICE, "ignoring rtp stream - bad ssrc_index[%i] or bad last_ssrc_index[%i] ssrc_n[%i]; call [%s] stream[%s] ssrc[%x] ssrc/last[%x]", 
					       ssrc_index, last_ssrc_index, rtp_size(), 
					       fbasename, raw_pathfilename.c_str(), 
					       ssrc_index >= rtp_size() ? 0 : rtp_stream_by_index(ssrc_index)->id.ssrc,
					       last_ssrc_index >= (unsigned)rtp_size() ? 0 : rtp_stream_by_index(last_ssrc_index)->id.ssrc);
				}
			} else {
				struct raws_t rawl;
				rawl.ssrc_index = ssrc_index;
				rawl.rawiterator = rawiterator;
				rawl.tv.tv_sec = tv0.tv_sec;
				rawl.tv.tv_usec = tv0.tv_usec;
				rawl.codec = codec;
				rawl.frame_size = frame_size;
				rawl.bit_rate = bit_rate;
				rawl.filename = raw_pathfilename.c_str();
				rawl.rtp = rtp_stream_by_index(ssrc_index);
				if(!rawl.rtp) {
					if(!sverb.noaudiounlink) unlink(raw_pathfilename.c_str());
					if(verbosity > 1 || sverb.wavmix) {
						syslog(LOG_NOTICE, "ignoring rtp stream - unknown ssrc_index[%i]; call [%s] stream[%s]", 
						       ssrc_index, 
						       fbasename, raw_pathfilename.c_str());
					}
					continue;
				}
				if(!rawl.rtp->stats.received) {
					if(!sverb.noaudiounlink) unlink(raw_pathfilename.c_str());
					if(verbosity > 1 || sverb.wavmix) {
						syslog(LOG_NOTICE, "ignoring stream ssrc_index[%i]; call [%s] stream[%s] ssrc[%x] [skip becose zero received packets]", 
						       ssrc_index,
						       fbasename, raw_pathfilename.c_str(), 
						       rawl.rtp->id.ssrc);
					}
					continue;
				}
				if(iter > 0) {
					if(!force_convert_raw_to_wav &&
					   (last_rtp &&
					    rawl.rtp->id.ssrc == last_rtp->id.ssrc && rawl.rtp->media.codec == last_rtp->media.codec &&
					    abs(ast_tvdiff_ms(tv0, lasttv)) < 200 &&
					    abs((long)rawl.rtp->stats.received - (long)last_rtp->stats.received) < max(rawl.rtp->stats.received, last_rtp->stats.received) * 0.02 &&
					    last_size > 10000)) {
						// ignore this raw file it is duplicate 
						if(!sverb.noaudiounlink) unlink(raw_pathfilename.c_str());
						if(verbosity > 1 || sverb.wavmix) {
							syslog(LOG_NOTICE, "ignoring duplicate stream ssrc_index[%i] last_ssrc_index[%i]; call [%s] stream[%s] ssrc[%x] ssrc/last[%x] ast_tvdiff_ms(tv0, lasttv)=[%d]", 
							       ssrc_index, last_ssrc_index,
							       fbasename, raw_pathfilename.c_str(), 
							       rawl.rtp->id.ssrc, last_rtp->id.ssrc, 
							       ast_tvdiff_ms(tv0, lasttv));
						}
					} else {
						if(force_convert_raw_to_wav || !rawl.rtp->sdp.skip) {
							bool skip_becose_too_big_loss = false;
							if(useWavMix) {
								if(rawl.rtp->lost_ratio_() > 1) {
									RTP *up_stream = NULL;
									for(list<raws_t>::iterator iter = raws.begin(); iter != raws.end(); iter++) {
										if(iter->rtp->timing.first_packet_time_us < rawl.rtp->timing.first_packet_time_us &&
										   iter->rtp->timing.last_packet_time_us > rawl.rtp->timing.last_packet_time_us) {
											if(!up_stream ||
											   ((up_stream->timing.last_packet_time_us - up_stream->timing.first_packet_time_us) > 
											    (iter->rtp->timing.last_packet_time_us - iter->rtp->timing.first_packet_time_us))) {
												up_stream = iter->rtp;
											}
										}
									}
									if(up_stream && 
									   rawl.rtp->lost_ratio_() > up_stream->lost_ratio_() * 2) {
										skip_becose_too_big_loss = true;
									}
								}
							}
							if(!skip_becose_too_big_loss) {
								raws.push_back(rawl);
							} else {
								if(!sverb.noaudiounlink) unlink(raw_pathfilename.c_str());
								if(verbosity > 1 || sverb.wavmix) {
									syslog(LOG_NOTICE, "ignoring stream ssrc_index[%i]; call [%s] stream[%s] ssrc[%x] [skip becose too big loss]", 
									       ssrc_index,
									       fbasename, raw_pathfilename.c_str(), 
									       rawl.rtp->id.ssrc);
								}
							}
						} else {
							if(!sverb.noaudiounlink) unlink(raw_pathfilename.c_str());
							if(verbosity > 1 || sverb.wavmix) {
								syslog(LOG_NOTICE, "ignoring stream ssrc_index[%i]; call [%s] stream[%s] ssrc[%x] [skip==1]", 
								       ssrc_index,
								       fbasename, raw_pathfilename.c_str(), 
								       rawl.rtp->id.ssrc);
							}
						}
					}
				} else {
					if(force_convert_raw_to_wav || !rawl.rtp->sdp.skip) {
						raws.push_back(rawl);
					} else {
						if(!sverb.noaudiounlink) unlink(raw_pathfilename.c_str());
						if(verbosity > 1 || sverb.wavmix) {
							syslog(LOG_NOTICE, "ignoring stream ssrc_index[%i]; call [%s] stream[%s] ssrc[%x] [skip==1]", 
							       ssrc_index,
							       fbasename, raw_pathfilename.c_str(), 
							       rawl.rtp->id.ssrc);
						}
					}
				}
				lasttv.tv_sec = tv0.tv_sec;
				lasttv.tv_usec = tv0.tv_usec;
				last_ssrc_index = ssrc_index;
				last_rtp = rawl.rtp;
				iter++;
				last_size = GetFileSize(raw_pathfilename.c_str());
			}
		}
		fclose(pl);
		
		cWavMix *wavMix = NULL;
		if(useWavMix) {
			wavMix = new FILE_LINE(0) cWavMix(2, maxsamplerate);
			if(opt_saveaudio_afterconnect && !opt_saveaudio_from_rtp && this->timing.connect_time_us > minStartTime) {
				minStartTime = this->timing.connect_time_us;
			}
			wavMix->setStartTime(minStartTime);
		}

		for (std::list<raws_t>::const_iterator rawf = raws.begin(), end = raws.end(); rawf != end; ++rawf) {
			if(wavMix) {
				unlink(wav);
			}
			string codec_decoder_name;
			int codec_decoder_samplerate = 0;
			int codec_bit_rate = 0;
			switch(rawf->codec) {
			case PAYLOAD_PCMA:
				codec_decoder_name = "pcma";
				samplerate = max(8000, maxsamplerate);
				break;
			case PAYLOAD_PCMU:
				codec_decoder_name = "pcmu";
				samplerate = max(8000, maxsamplerate);
				break;
		/* following decoders are not included in free version. Please contact support@voipmonitor.org */
			case PAYLOAD_G722:
				codec_decoder_name = "g722";
				codec_decoder_samplerate = 64000;
				samplerate = 16000;
				break;
			case PAYLOAD_G7221:
				codec_decoder_name = "siren";
				codec_decoder_samplerate = 16000;
				samplerate = 32000;
				break;
			case PAYLOAD_G722116:
				codec_decoder_name = "siren";
				codec_decoder_samplerate = 16000;
				samplerate = 16000;
				break;
			case PAYLOAD_G722132:
				codec_decoder_name = "siren";
				codec_decoder_samplerate = 32000;
				codec_bit_rate = bit_rate ? bit_rate : 0;
				samplerate = 32000;
				break;
			case PAYLOAD_GSM:
				codec_decoder_name = "gsm";
				samplerate = 8000;
				break;
			case PAYLOAD_G729:
				codec_decoder_name = "g729";
				samplerate = 8000;
				break;
			case PAYLOAD_G723:
				codec_decoder_name = "g723";
				samplerate = 8000;
				break;
			case PAYLOAD_ILBC:
				codec_decoder_name = "ilbc";
				codec_decoder_samplerate = frame_size ? frame_size : 30;
				samplerate = 8000;
				break;
			case PAYLOAD_SPEEX:
				codec_decoder_name = "speex";
				samplerate = 8000;
				break;
			case PAYLOAD_SILK8:
				codec_decoder_name = "silk";
				codec_decoder_samplerate = 8000;
				samplerate = 8000;
				break;
			case PAYLOAD_SILK12:
				codec_decoder_name = "silk";
				codec_decoder_samplerate = 12000;
				samplerate = 12000;
				break;
			case PAYLOAD_SILK16:
				codec_decoder_name = "silk";
				codec_decoder_samplerate = 16000;
				samplerate = 16000;
				break;
			case PAYLOAD_SILK24:
				codec_decoder_name = "silk";
				codec_decoder_samplerate = 24000;
				samplerate = 24000;
				break;
			case PAYLOAD_ISAC16:
				codec_decoder_name = "isac";
				codec_decoder_samplerate = 16000;
				samplerate = 16000;
				break;
			case PAYLOAD_ISAC32:
				codec_decoder_name = "isac";
				codec_decoder_samplerate = 32000;
				samplerate = 32000;
				break;
			case PAYLOAD_OPUS8:
				codec_decoder_name = "opus";
				codec_decoder_samplerate = 8000;
				samplerate = 8000;
				break;
			case PAYLOAD_OPUS12:
				codec_decoder_name = "opus";
				codec_decoder_samplerate = 12000;
				samplerate = 12000;
				break;
			case PAYLOAD_OPUS16:
				codec_decoder_name = "opus";
				codec_decoder_samplerate = 16000;
				samplerate = 16000;
				break;
			case PAYLOAD_OPUS24:
				codec_decoder_name = "opus";
				codec_decoder_samplerate = 24000;
				samplerate = 24000;
				break;
			case PAYLOAD_OPUS48:
				codec_decoder_name = "opus";
				codec_decoder_samplerate = 48000;
				samplerate = 48000;
				break;
			case PAYLOAD_AMR:
				codec_decoder_name = "amrnb";
				codec_decoder_samplerate = 8000;
				samplerate = 8000;
				break;
			case PAYLOAD_AMRWB:
				codec_decoder_name = "amrwb";
				codec_decoder_samplerate = 16000;
				samplerate = 16000;
				break;
			case PAYLOAD_G72616:
				codec_decoder_name = "g726";
				codec_decoder_samplerate = 16000;
				samplerate = 8000;
				break;
			case PAYLOAD_G72624:
				codec_decoder_name = "g726";
				codec_decoder_samplerate = 24000;
				samplerate = 8000;
				break;
			case PAYLOAD_G72632:
				codec_decoder_name = "g726";
				codec_decoder_samplerate = 32000;
				samplerate = 8000;
				break;
			case PAYLOAD_G72640:
				codec_decoder_name = "g726";
				codec_decoder_samplerate = 40000;
				samplerate = 8000;
				break;
			case PAYLOAD_AAL2_G72616:
				codec_decoder_name = "aal2g726";
				codec_decoder_samplerate = 16000;
				samplerate = 8000;
				break;
			case PAYLOAD_AAL2_G72624:
				codec_decoder_name = "aal2g726";
				codec_decoder_samplerate = 24000;
				samplerate = 8000;
				break;
			case PAYLOAD_AAL2_G72632:
				codec_decoder_name = "aal2g726";
				codec_decoder_samplerate = 32000;
				samplerate = 8000;
				break;
			case PAYLOAD_AAL2_G72640:
				codec_decoder_name = "aal2g726";
				codec_decoder_samplerate = 40000;
				samplerate = 8000;
				break;
			case PAYLOAD_EVS:
				codec_decoder_name = "evs";
				codec_decoder_samplerate = 16000;
				samplerate = 16000;
				break;
			default:
				if (++unknown_codec_counter > 2) {
					syslog(LOG_ERR, "Call [%s] has more than 2 parts with the unsupported codec [%s][%d].\n", rawf->filename.c_str(), codec2text(rawf->codec), rawf->codec);
				}
			}
			
			if(!codec_decoder_name.empty()) {
				if(verbosity > 1) {
					syslog(LOG_NOTICE, "Converting %s to WAV ssrc[%x] wav[%s] index[%u]\n", 
					       codec2text(rawf->codec), rtp_stream_by_index(rawf->ssrc_index)->id.ssrc, wav, rawf->ssrc_index);
				}
				switch(rawf->codec) {
				case PAYLOAD_PCMA:
					convertALAW2WAV(rawf->filename.c_str(), wav, maxsamplerate);
					break;
				case PAYLOAD_PCMU:
					convertULAW2WAV(rawf->filename.c_str(), wav, maxsamplerate);
					break;
				default:
					static string vmcodecs_path_static;
					static bool vmcodecs_path_static_ok = false;
					static volatile int vmcodecs_path_sync = 0;
					string vmcodecs_path;
					bool keycheck_remote = false;
					if(isCloud() || snifferClientOptions.isEnable()) {
						if(opt_vmcodecs_path[0] && file_exists((string(opt_vmcodecs_path) + "/vmcodecs").c_str()) ) {
							vmcodecs_path = opt_vmcodecs_path;
						} else {
							__SYNC_LOCK_USLEEP(vmcodecs_path_sync, 100);
							if(vmcodecs_path_static_ok) {
								vmcodecs_path = vmcodecs_path_static;
							} else {
								VmCodecs *vmCodecs = new FILE_LINE(0) VmCodecs;
								string vmcodecs_find_path;
								if(vmCodecs->findVersionOK(&vmcodecs_find_path)) {
									vmcodecs_path_static = vmcodecs_path = vmcodecs_find_path;
									vmcodecs_path_static_ok = true;
								} else {
									for(int pass = 0; pass < 5; pass++) {
										if(vmCodecs->download(&vmcodecs_find_path)) {
											vmcodecs_path_static = vmcodecs_path = vmcodecs_find_path;
											vmcodecs_path_static_ok = true;
											break;
										} else if(pass < 4) {
											syslog(LOG_ERR, "vmcodecs download failed - try next after 5s");
											for(int i = 0; i < 5 && !is_terminating(); i++) {
												sleep(1);
											}
										}
									}
								}
								delete vmCodecs;
							}
							__SYNC_UNLOCK(vmcodecs_path_sync);
							if(!vmcodecs_path_static_ok) {
								syslog(LOG_ERR, "missing vmcodecs - skip convert audio for %s", id.call_id.c_str());
								break;
							}
						}
						keycheck_remote = true;
					} else {
						if(opt_vmcodecs_path[0]) {
							vmcodecs_path = opt_vmcodecs_path;
						}
					}
					string vmcodecs_cmd;
					if(!vmcodecs_path.empty()) {
						vmcodecs_cmd = vmcodecs_path;
						if(vmcodecs_cmd[vmcodecs_cmd.length() - 1] != '/') {
							vmcodecs_cmd += '/';
						}
					}
					vmcodecs_cmd += "vmcodecs";
					string cmd;
					if(opt_keycheck[0] != '\0' || keycheck_remote) {
						cmd += vmcodecs_cmd + " -k " + (keycheck_remote ? "remote" : opt_keycheck) + " -c " + codec_decoder_name + " ";
					} else {
						cmd = string("voipmonitor-") + codec_decoder_name + " ";
					}
					cmd += "-s " + escapeShellArgument(rawf->filename) + " -d " + escapeShellArgument(wav);
					if(codec_decoder_samplerate > 0) {
						cmd += " -r " + intToString(codec_decoder_samplerate);
					}
					if(codec_bit_rate > 0) {
						cmd += " -b " + intToString(codec_bit_rate);
					}
					if(keycheck_remote) {
						cmd += " --remote_keycheck";
					}
					if(verbosity > 2) {
						syslog(LOG_NOTICE, "Converting %s to WAV ssrc[%x] wav[%s] index[%u] cmd[%s]\n", 
						       codec2text(rawf->codec), rtp_stream_by_index(rawf->ssrc_index)->id.ssrc, wav, rawf->ssrc_index,
						       cmd.c_str());
					}
					if(keycheck_remote) {
						SimpleBuffer out, err;
						int exitCode;
						s_vmcodecs_callback callback_data;
						do {
							callback_data.init();
							vm_pexec(cmd.c_str(), &out, &err, &exitCode, 
								 2 * 60, 1, 1,
								 true, true,
								 convertRawToWav_vmcodecs_callback, &callback_data);
							if(callback_data.invalid) {
								syslog(LOG_ERR, "vmcodecs: invalid license");
							} else if(callback_data.error) {
								string error = (char*)err;
								if(error.empty()) {
									error = "error when checking license";
									if(!callback_data.error_str.empty()) {
										error += " : " + callback_data.error_str;
									}
								}
								syslog(LOG_ERR, "vmcodecs: error[%s] - try next after 5s", error.c_str());
								for(int i = 0; i < 5 && !is_terminating(); i++) {
									sleep(1);
								}
							}
						}
						while(callback_data.error && !is_terminating());
					} else {
						system(cmd.c_str());
					}
					break;
				}
			}
			
			if(!sverb.noaudiounlink) unlink(rawf->filename.c_str());
			
			if(wavMix && file_exists(wav)) {
				wavMix->addWav(wav, getTimeUS(rawf->tv), 0, samplerate);
			}
		}
		if(!sverb.noaudiounlink) unlink(rawInfo);
		
		if(wavMix) {
			if(enable_save_audio(this) || enable_audio_transcribe(this)) {
				wavMix->mixToFile(wav, true, false);
			} else if(enable_save_audiograph(this)) {
				wavMix->mixToBuffer(true, false);
			}
			if(enable_save_audiograph(this)) {
				u_char *wav_raw;
				u_int32_t wav_raw_samples;
				wav_raw = wavMix->getMixBuffer(&wav_raw_samples);
				if(wav_raw && wav_raw_samples) {
					spectrogram[i] = new FILE_LINE(0) cPng;
					extern int opt_audiograph_spectrogram_height;
					if(!create_spectrogram_from_raw(wav_raw, wav_raw_samples, maxsamplerate, 2, 
									ms_per_pixel, opt_audiograph_spectrogram_height, spectrogram[i],
									thread_index)) {
						delete spectrogram[i];
						spectrogram[i] = NULL;
					}
					create_waveform_from_raw(wav_raw, wav_raw_samples, maxsamplerate, 2,
								 ms_per_pixel, &peaks[i], &peaks_count[i]);
					wav_duration_s[i] = (double)wav_raw_samples / maxsamplerate;
				}
			}
			delete wavMix;
			wavMix = NULL;
		} else if(enable_save_audiograph(this)) {
			size_t rawSamples = 0;
			spectrogram[i] = new FILE_LINE(0) cPng;
			extern int opt_audiograph_spectrogram_height;
			if(!create_spectrogram_from_raw(wav, samplerate, 2,
							ms_per_pixel, opt_audiograph_spectrogram_height, spectrogram[i],
							thread_index, false)) {
				delete spectrogram[i];
				spectrogram[i] = NULL;
			}
			create_waveform_from_raw(wav, samplerate, 2,
						 ms_per_pixel, &peaks[i], &peaks_count[i],
						 false, &rawSamples);
			wav_duration_s[i] = (double)rawSamples / samplerate;
		}
		
		if(opt_mos_lqo) {
			int _samplerate = wavMix ? maxsamplerate : samplerate;
			if(_samplerate == 8000 || _samplerate == 16000) {
				if(i == 0 && (flags & FLAG_RUNAMOSLQO) && file_exists(wav0)) {
					media.a_mos_lqo = mos_lqo(wav0, _samplerate);
				}
				if(i == 1 && (flags & FLAG_RUNBMOSLQO) && file_exists(wav1)) {
					media.b_mos_lqo = mos_lqo(wav1, _samplerate);
				}
			}
		}
	}
	
	if(enable_save_audiograph(this)) {
		SimpleBuffer complete;
		for(int i = 0; i <= 1; i++) {
			if(spectrogram[i]) {
				bool write_rslt = false;
				string write_error;
				SimpleBuffer buffer;
				#ifdef HAVE_LIBJPEG
				extern int opt_audiograph_spectrogram_jpeg_quality;
				write_rslt = spectrogram[i]->write_jpeg(&buffer, opt_audiograph_spectrogram_jpeg_quality, &write_error);
				#else
				write_rslt = spectrogram[i]->write(&buffer, &write_error);
				#endif
				if(write_rslt) {
					if(buffer.size() > 0) {
						complete.add(("S" + intToString(i + 1) + ":" +
							      intToString(buffer.size()) + "/" +
							      floatToString(wav_duration_s[i]) + "/" +
							      intToString(ms_per_pixel) + ":").c_str());
						complete.add(&buffer);
					}
				} else {
					syslog(LOG_ERR, "jpeg error %s in create audiograph for %s", write_error.c_str(), id.call_id.c_str());
				}
				delete spectrogram[i];
			}
			if(peaks[i]) {
				if(peaks_count[i] > 0) {
					complete.add(("P" + intToString(i + 1) + ":" +
						      intToString(peaks_count[i]) + "/" +
						      floatToString(wav_duration_s[i]) + "/" +
						      intToString(ms_per_pixel) + ":").c_str());
					complete.add(peaks[i], peaks_count[i]);
				}
				delete [] peaks[i];
			}
		}
		if(complete.size() > 0 && !sverb.test_fftw) {
			extern int opt_pcap_dump_bufflength;
			extern FileZipHandler::eTypeCompress opt_gzip_audiograph;
			FileZipHandler *handle = new FILE_LINE(0) FileZipHandler(opt_pcap_dump_bufflength, -1, opt_gzip_audiograph,
										 false, this,
										 FileZipHandler::audiograph, 0);
			string audiograph_extension = string("audiograph") + (opt_gzip_audiograph == FileZipHandler::gzip ? ".gz" : "");
			handle->open(tsf_audiograph, this->get_pathfilename(tsf_audiograph, audiograph_extension.c_str()).c_str());
			if(opt_pcap_dump_tar) {
				handle->initTarbuffer();
			}
			handle->write((char*)complete.data(), complete.size());
			if(handle->enableAsyncWrite) {
				extern AsyncClose *asyncClose;
				asyncClose->add(handle);
			} else {
				handle->close();
				delete handle;
			}
		}
	}

	if(adir == 1 && bdir == 1) {
		if(!file_exists(wav0)) {
			adir = 0;
		}
		if(!file_exists(wav1)) {
			bdir = 0;
		}
	}
	
	bool _enable_save_audio = enable_save_audio(this);
	bool _enable_audio_transcribe = enable_audio_transcribe(this) && transcribe_call && (adir || bdir) &&
					(!opt_audio_transcribe_connect_duration_min ||
					 this->connect_duration_s() >= (unsigned)opt_audio_transcribe_connect_duration_min);
	
	if(_enable_save_audio) {
		double audio_quality = audio_format == cAudioConvert::_format_ogg ? opt_saveaudio_oggquality :
				       #if HAVE_LIBLAME && HAVE_LIBMPG123
				       audio_format == cAudioConvert::_format_mp3 ? opt_saveaudio_mp3quality :
				       #endif
				       0;
		if(adir == 1 && bdir == 1) {
			// merge caller and called
			ac_file_mix(opt_saveaudio_reversestereo ? wav1 : wav0, 
				    opt_saveaudio_reversestereo ? wav0 : wav1,
				    out, audio_format,
				    maxsamplerate, opt_saveaudio_stereo, false,
				    audio_quality, true);
			if(!sverb.noaudiounlink && !_enable_audio_transcribe) unlink(wav0);
			if(!sverb.noaudiounlink && !_enable_audio_transcribe) unlink(wav1);
		} else if(adir == 1) {
			// there is only caller sound
			ac_file_mix(wav0, NULL,out, audio_format,
				    maxsamplerate, opt_saveaudio_stereo, false,
				    audio_quality, true);
			if(!sverb.noaudiounlink && !_enable_audio_transcribe) unlink(wav0);
		} else if(bdir == 1) {
			// there is only called sound
			ac_file_mix(wav1, NULL,out, audio_format,
				    maxsamplerate, opt_saveaudio_stereo, true,
				    audio_quality, true);
			if(!sverb.noaudiounlink && !_enable_audio_transcribe) unlink(wav1);
		}
		
		string tmp;
		tmp.append(out);
		addtofilesqueue(tsf_audio, tmp, 0);
		if(opt_cachedir[0] != '\0') {
			Call::_addtocachequeue(tmp);
		}
		// Here we put our CURL hook
		// And use it only if cacheing is turned off
		if (opt_curl_hook_wav[0] != '\0' && opt_cachedir[0] == '\0') {
			SimpleBuffer responseBuffer;
			s_get_curl_response_params curl_params(s_get_curl_response_params::_rt_json);
			curl_params.addParam("voipmonitor", "true");
			curl_params.addParam("stereo", opt_saveaudio_stereo ? "false" : "true");
			curl_params.addParam("wav_file_name_with_path", out);
			curl_params.addParam("call_id", this->id.call_id.c_str());
			if (!get_curl_response(opt_curl_hook_wav, &responseBuffer, &curl_params)) {
				if(verbosity > 1) syslog(LOG_ERR, "FAIL: Send event to hook[%s] for call_id[%s], error[%s]\n", opt_curl_hook_wav, this->id.call_id.c_str(), curl_params.error.c_str());
			} else {
				if(verbosity > 1) syslog(LOG_INFO, "SUCCESS: Send event to hook[%s] for call_id[%s], response[%s]\n", opt_curl_hook_wav, this->id.call_id.c_str(), (char*)responseBuffer);
			}
		}
	}
	
	if(_enable_audio_transcribe) {
		const char *stereo_wav_for_transcribe = NULL;
		if(_enable_save_audio && adir == 1 && bdir == 1 && opt_saveaudio_stereo) {
			stereo_wav_for_transcribe = out;
		}
		*transcribe_call = Transcribe::createTranscribeCall(this, adir ? wav0 : NULL, bdir ? wav1 : NULL, maxsamplerate, stereo_wav_for_transcribe);
	}
	
	if(!_enable_save_audio && !_enable_audio_transcribe) {
		if(adir == 1) {
			if(!sverb.noaudiounlink && !_enable_audio_transcribe) unlink(wav0);
		}
		if(bdir == 1) {
			if(!sverb.noaudiounlink && !_enable_audio_transcribe) unlink(wav1);
		}
	}
	
#endif

	return 0;

}

bool Call::selectRtpStreams() {
	for(int i = 0; i < rtp_size(); i++) { RTP *rtp_i = rtp_stream_by_index(i);
		rtp_i->sdp.skip = false;
	}
	// decide which RTP streams should be skipped 
	for(int i = 0; i < rtp_size(); i++) { RTP *rtp_i = rtp_stream_by_index(i);
		Call *owner = (Call*)rtp_i->id.call_owner;
		if(!owner) continue;
		//check for SSRC duplicity  - walk all RTP 
		RTP *A = rtp_i;
		RTP *B = NULL;
		RTP *C = NULL;
		for(int k = 0; k < rtp_size(); k++) { RTP *rtp_k = rtp_stream_by_index(k);
			B = rtp_k;
			if((!B->media.had_audio or B->received_() == 0) and B->silence.tailedframes < 2) {
				if(verbosity > 1) syslog(LOG_ERR, "Removing stream with SSRC[%x] srcip[%s]:[%u]->[%s]:[%u] iscaller[%u] index[%u] codec is comfortnoise received[%u] tailedframes[%u] had_audio[%u]\n", 
					B->id.ssrc, B->id.saddr.getString().c_str(), B->id.sport.getPort(), B->id.daddr.getString().c_str(), B->id.dport.getPort(), B->id.iscaller, k, B->received_(), B->silence.tailedframes, B->media.had_audio);
				B->sdp.skip = true;
			}

			if(A == B or A->sdp.skip or B->sdp.skip or A->received_() < 50 or B->received_() < 50) continue; // do not compare with ourself or already removed RTP or with RTP with <20 packets

			// check if A or B time overlaps - if not we cannot treat it as duplicate stream 
			u_int64_t Astart = A->timing.first_packet_time_us;
			u_int64_t Astop = A->timing.last_packet_time_us;
			u_int64_t Bstart = B->timing.first_packet_time_us;
			u_int64_t Bstop = B->timing.last_packet_time_us;
			if(((Bstart > Astart) and (Bstart > Astop)) or ((Astart > Bstart) and (Astart > Bstop))) {
				if(verbosity > 1) syslog(LOG_ERR, "Not removing SSRC[%x][%p] and SSRC[%x][%p] %" int_64_format_prefix "lu %" int_64_format_prefix "lu\n", A->id.ssrc, A, B->id.ssrc, B, Astart, Bstop);
				continue;
				
			}

			if(A->id.ssrc == B->id.ssrc) {
				if(A->id.daddr == B->id.daddr and A->id.saddr == B->id.saddr and A->id.sport == B->id.sport and A->id.dport == B->id.dport){
					// A and B have the same SSRC but both is identical ips and ports
					continue;
				}
				// found another stream with the same SSRC 

				if(owner->get_index_by_ip_port(NULL, A->id.daddr, A->id.dport) >= 0) {
					//A.daddr is in SDP
					if(owner->get_index_by_ip_port(NULL, B->id.daddr, B->id.dport) >= 0) {
						//B.daddr is also in SDP now we have to decide if A or B will be removed. Check if we remove B if there will be still B.dst in some other RTP stream 
						bool test = false;
						for(int l = 0; l < rtp_size(); i++) { RTP *rtp_l = rtp_stream_by_index(l);
							C = rtp_l;
							if(C->sdp.skip or C == B or C->media.codec != B->media.codec) continue; 
							if(B->id.daddr == C->id.daddr){
								// we have found another stream C with the same B.daddr so we can remove the stream B
								test = true;
								break;
							}
						}
						if(test) {
							B->sdp.skip = true;
							if(verbosity > 1) syslog(LOG_ERR, "Removing stream with SSRC[%x][%p] srcip[%s]:[%u]->[%s]:[%u] iscaller[%u] index[%u] 0\n", 
								B->id.ssrc, B, B->id.saddr.getString().c_str(), B->id.sport.getPort(), B->id.daddr.getString().c_str(), B->id.dport.getPort(), B->id.iscaller, k);
						} else {
							// test is not true which means that if we remove B there will be no other stream with the B.daddr so we can remove A
							A->sdp.skip = true;
							if(verbosity > 1) syslog(LOG_ERR, "Removing stream with SSRC[%x][%p] srcip[%s]:[%u]->[%s]:[%u] iscaller[%u] index[%u] 1\n", 
								A->id.ssrc, A, A->id.saddr.getString().c_str(), A->id.sport.getPort(), A->id.daddr.getString().c_str(), A->id.dport.getPort(), A->id.iscaller, k);
						}
					} else {
						// B.daddr is not in SDP but A.dst is in SDP - but lets check if removing B will not remove all caller/called streams 
						int caller_called = B->id.iscaller;
						bool test = false;
						for(int l = 0; l < rtp_size(); i++) { RTP *rtp_l = rtp_stream_by_index(l);
							C = rtp_l;
							if(C == B or C->sdp.skip) continue;
							if(C->id.iscaller == caller_called) {
								test = true;
							}
						}
						if(test) {
							// B can be removed because removing it will still leave some caller/called stream
							B->sdp.skip = 1;
							if(verbosity > 1) syslog(LOG_ERR, "Removing stream with SSRC[%x] srcip[%s]:[%u]->[%s]:[%u] iscaller[%u] index[%u] 2B\n", 
								B->id.ssrc, B->id.saddr.getString().c_str(), B->id.sport.getPort(), B->id.daddr.getString().c_str(), B->id.dport.getPort(), B->id.iscaller, k);
						} else {
							// B cannot be removed because the B is the last caller/called stream
							A->sdp.skip = 1;
							if(verbosity > 1) syslog(LOG_ERR, "Removing stream with SSRC[%x] srcip[%s]:[%u]->[%s]:[%u] iscaller[%u] index[%u] 2A\n", 
								A->id.ssrc, A->id.saddr.getString().c_str(), A->id.sport.getPort(), A->id.daddr.getString().c_str(), A->id.dport.getPort(), A->id.iscaller, k);
						}
					}
				} else {
					//A.daddr is not in SDP so we can remove that stream 
					A->sdp.skip = 1;
					if(verbosity > 1) syslog(LOG_ERR, "Removing stream with SSRC[%x] srcip[%s]:[%u]->[%s]:[%u] iscaller[%u] index[%u] 33\n", 
						A->id.ssrc, A->id.saddr.getString().c_str(), A->id.sport.getPort(), A->id.daddr.getString().c_str(), A->id.dport.getPort(), A->id.iscaller, k);
				}
			}
		}
	}
	return(true);
}

bool Call::selectRtpStreams_bySipcallerip() {
	for(int i = 0; i < rtp_size(); i++) { RTP *rtp_i = rtp_stream_by_index(i);
		rtp_i->sdp.skip = false;
	}
	unsigned countSelectStreams = 0;
	CallBranch *c_branch = branch_main();
	for(int i = 0; i < rtp_size(); i++) { RTP *rtp_i = rtp_stream_by_index(i);
		if(rtp_i->id.saddr != c_branch->sipcallerip[0] && rtp_i->id.daddr != c_branch->sipcallerip[0]) {
			rtp_i->sdp.skip = true;
		} else {
			++countSelectStreams;
		}
	}
	if(!countSelectStreams) {
		for(int i = 0; i < rtp_size(); i++) { RTP *rtp_i = rtp_stream_by_index(i);
			rtp_i->sdp.skip = false;
		}
	}
	return(countSelectStreams > 0);
}

struct selectRtpStreams_byMaxLengthInLink_sLink {
	selectRtpStreams_byMaxLengthInLink_sLink() {
		bad = false;
	}
	u_int64_t getLength(Call *call) {
		return(call->getLengthStreams_us(&streams_i));
	}
	list<int> streams_i;
	bool bad;
};
bool Call::selectRtpStreams_byMaxLengthInLink() {
	for(int i = 0; i < rtp_size(); i++) { RTP *rtp_i = rtp_stream_by_index(i);
		rtp_i->sdp.skip = false;
	}
	map<d_item<vmIP>, selectRtpStreams_byMaxLengthInLink_sLink> links;
	for(int i = 0; i < rtp_size(); i++) { RTP *rtp_i = rtp_stream_by_index(i);
		d_item<vmIP> linkIndex = d_item<vmIP>(MIN(rtp_i->id.saddr, rtp_i->id.daddr),
						      MAX(rtp_i->id.saddr, rtp_i->id.daddr));
		links[linkIndex].streams_i.push_back(i);
	}
	while(true) {
		unsigned max_count_streams = 0;
		for(map<d_item<vmIP>, selectRtpStreams_byMaxLengthInLink_sLink>::iterator iter = links.begin(); iter != links.end(); iter++) {
			if(!iter->second.bad &&
			   iter->second.streams_i.size() > max_count_streams) {
				max_count_streams = iter->second.streams_i.size();
			}
		}
		if(!max_count_streams) {
			break;
		}
		u_int64_t max_length = 0;
		d_item<vmIP> max_length_linkIndex;
		for(map<d_item<vmIP>, selectRtpStreams_byMaxLengthInLink_sLink>::iterator iter = links.begin(); iter != links.end(); iter++) {
			if(!iter->second.bad &&
			   iter->second.streams_i.size() == max_count_streams &&
			   iter->second.getLength(this) > max_length) {
				max_length = iter->second.getLength(this);
				max_length_linkIndex = iter->first;
			}
		}
		if(!max_length) {
			break;
		}
		for(int i = 0; i < rtp_size(); i++) { RTP *rtp_i = rtp_stream_by_index(i);
			rtp_i->sdp.skip = true;
		}
		for(list<int>::iterator iter = links[max_length_linkIndex].streams_i.begin(); iter != links[max_length_linkIndex].streams_i.end(); iter++) {
			rtp_stream_by_index(*iter)->sdp.skip = false;
		}
		if(!this->existsConcurenceInSelectedRtpStream(-1, 200) &&
		   this->existsBothDirectionsInSelectedRtpStream()) {
			return(true);
		} else {
			links[max_length_linkIndex].bad = true;
		}
	}
	for(int i = 0; i < rtp_size(); i++) { RTP *rtp_i = rtp_stream_by_index(i);
		rtp_i->sdp.skip = false;
	}
	return(false);
}

u_int64_t Call::getLengthStreams_us(list<int> *streams_i) {
	u_int64_t minStart = 0;
	u_int64_t maxEnd = 0;
	for(list<int>::iterator iter = streams_i->begin(); iter != streams_i->end(); ++iter) {
		if(!minStart ||
		   minStart > rtp_stream_by_index(*iter)->timing.first_packet_time_us) {
			minStart = rtp_stream_by_index(*iter)->timing.first_packet_time_us;
		}
		if(!maxEnd ||
		   maxEnd < rtp_stream_by_index(*iter)->timing.last_packet_time_us) {
			maxEnd = rtp_stream_by_index(*iter)->timing.last_packet_time_us;
		}
	}
	return(maxEnd - minStart);
}

u_int64_t Call::getLengthStreams_us() {
	list<int> streams_i;
	for(int i = 0; i < rtp_size(); i++) {
		streams_i.push_back(i);
	}
	return(getLengthStreams_us(&streams_i));
}

void Call::setSkipConcurenceStreams(int caller) {
	if(caller == -1) {
		setSkipConcurenceStreams(0);
		setSkipConcurenceStreams(1);
		return;
	}
	for(int i = 0; i < rtp_size(); i++) { RTP *rtp_i = rtp_stream_by_index(i);
		if(rtp_i->id.iscaller == caller && !rtp_i->sdp.skip) {
			u_int64_t a_start = rtp_i->timing.first_packet_time_us;
			u_int64_t a_stop = rtp_i->timing.last_packet_time_us;
			u_int64_t a_length = a_stop - a_start;
			for(int j = 0; j < rtp_size(); j++) { RTP *rtp_j = rtp_stream_by_index(j);
				if(rtp_j != rtp_i && rtp_j->id.iscaller == caller && !rtp_j->sdp.skip &&
				   !rtp_i->eqAddrPort(rtp_j)) {
					u_int64_t b_start = rtp_j->timing.first_packet_time_us;
					u_int64_t b_stop = rtp_j->timing.last_packet_time_us;
					u_int64_t b_length = b_stop - b_start;
					if(b_start > a_start && b_start < a_stop &&
					   a_length > 0 && b_length > 0 &&
					   a_length / b_length > 0.8 && a_length / b_length < 1.25 &&
					   b_start - a_start < a_length / 10) {
						rtp_j->sdp.skip = true;
					}
				}
			}
		}
	}
}

u_int64_t Call::getFirstTimeInRtpStreams_us(int caller, bool selected) {
	u_int64_t firstTime = 0;
	for(int i = 0; i < rtp_size(); i++) { RTP *rtp_i = rtp_stream_by_index(i);
		if((caller == -1 || rtp_i->id.iscaller == caller) &&
		   (!selected || !rtp_i->sdp.skip)) {
			if(!firstTime || rtp_i->timing.first_packet_time_us < firstTime) {
				firstTime = rtp_i->timing.first_packet_time_us;
			}
		}
	}
	return(firstTime);
}

void Call::printSelectedRtpStreams(int caller, bool selected) {
	u_int64_t firstTime = this->getFirstTimeInRtpStreams_us(caller, selected);
	for(int pass_caller = 1; pass_caller >= 0; pass_caller--) {
		for(int i = 0; i < rtp_size(); i++) { RTP *rtp_i = rtp_stream_by_index(i);
			if((caller == -1 || pass_caller == caller) && 
			   rtp_i->id.iscaller == pass_caller &&
			   (!selected || !rtp_i->sdp.skip)) {
				u_int64_t start = rtp_i->timing.first_packet_time_us - firstTime;
				u_int64_t stop = rtp_i->timing.last_packet_time_us - firstTime;
				cout << hex << setw(10) << rtp_i->id.ssrc << dec << "   "
				     << iscaller_description(rtp_i->id.iscaller) << "   "
				     << setw(10) << (start / 1000000.) << " - "
				     << setw(10) << (stop / 1000000.) <<  "   "
				     << setw(15) << rtp_i->id.saddr.getString() << " -> " << setw(15) << rtp_i->id.daddr.getString() << "   "
				     << setw(10) << rtp_i->received_() <<  "   "
				     << (rtp_i->sdp.skip ? "SKIP" : "")
				     << endl;
			}
		}
	}
}

bool Call::existsConcurenceInSelectedRtpStream(int caller, unsigned tolerance_ms) {
	if(caller == -1) {
		return(existsConcurenceInSelectedRtpStream(0, tolerance_ms) ||
		       existsConcurenceInSelectedRtpStream(1, tolerance_ms));
	}
	for(int i = 0; i < rtp_size(); i++) { RTP *rtp_i = rtp_stream_by_index(i);
		if(rtp_i->id.iscaller == caller && !rtp_i->sdp.skip) {
			u_int64_t a_start = rtp_i->timing.first_packet_time_us;
			u_int64_t a_stop = rtp_i->timing.last_packet_time_us;
			for(int j = 0; j < rtp_size(); j++) { RTP *rtp_j = rtp_stream_by_index(j);
				if(rtp_j != rtp_i && rtp_j->id.iscaller == caller && !rtp_j->sdp.skip &&
				   !rtp_i->eqAddrPort(rtp_j)) {
					u_int64_t b_start = rtp_j->timing.first_packet_time_us;
					u_int64_t b_stop = rtp_j->timing.last_packet_time_us;
					if(!(b_start + tolerance_ms * 1000 > a_stop ||
					     a_start + tolerance_ms * 1000 > b_stop)) {
						return(true);
					}
				}
			}
		}
	}
	return(false);
}

bool Call::existsBothDirectionsInSelectedRtpStream() {
	bool existsCalllerDirection = false;
	bool existsCallledDirection = false;
	for(int i = 0; i < rtp_size(); i++) { RTP *rtp_i = rtp_stream_by_index(i);
		if(!rtp_i->sdp.skip) {
			if(rtp_i->id.iscaller) {
				existsCalllerDirection = true;
			} else {
				existsCallledDirection = true;
			}
		}
	}
	return(existsCalllerDirection && existsCallledDirection);
}

void Call::removeCallIdMap() {
	if(opt_call_id_alternative[0]) {
		map<string, Call*>::iterator callMAPIT;
		callMAPIT = ((Calltable*)calltable)->calls_listMAP.find(id.call_id);
		if(callMAPIT != ((Calltable*)calltable)->calls_listMAP.end()) {
			((Calltable*)calltable)->calls_listMAP.erase(callMAPIT);
		}
		if(id.call_id_alternative) {
			for(map<string, bool>::iterator iter = id.call_id_alternative->begin(); iter != id.call_id_alternative->end(); iter++) {
				callMAPIT = ((Calltable*)calltable)->calls_listMAP.find(iter->first);
				if(callMAPIT != ((Calltable*)calltable)->calls_listMAP.end()) {
					((Calltable*)calltable)->calls_listMAP.erase(callMAPIT);
				}
			}
		}
	}
}

void Call::removeMergeCalls() {
	if(isSetCallidMergeHeader()) {
		((Calltable*)calltable)->lock_calls_mergeMAP();
		mergecalls_lock();
		for(map<string, sMergeLegInfo>::iterator it = merge.calls.begin(); it != merge.calls.end(); ++it) {
			((Calltable*)calltable)->calls_mergeMAP.erase(it->first);
		}
		mergecalls_unlock();
		((Calltable*)calltable)->unlock_calls_mergeMAP();
	}
}

void Call::getValue(eCallField field, RecordArrayField *rfield, CallBranch *c_branch) {
	if(!c_branch) {
		c_branch = branch_main();
	}
	switch(field) {
	case cf_callreference:
		rfield->set(this);
		break;
	case cf_callid:
		rfield->set(id.call_id.c_str());
		break;
	case cf_calldate:
		if(opt_time_precision_in_ms || existsColumns.cdr_calldate_ms) {
			rfield->set(calltime_us(), RecordArrayField::tf_time_ms);
		} else {
			rfield->set(calltime_s(), RecordArrayField::tf_time);
		}
		break;
	case cf_calldate_num:
		rfield->set(calltime_s());
		break;
	case cf_lastpackettime:
		rfield->set(get_last_packet_time_s());
		break;
	case cf_duration:
		rfield->set(duration_active_s());
		break;
	case cf_connect_duration:
		rfield->set(connect_duration_active_s());
		break;
	case cf_caller:
		{
		extern bool opt_pii_enable;
		string numb_caller = c_branch->caller;
		if(opt_pii_enable) {
			numb_caller = pii_masking(numb_caller.c_str());
		}
		rfield->set(numb_caller.c_str());
		}
		break;
	case cf_called:
		{
		extern bool opt_pii_enable;
		string numb_called = get_called(c_branch);
		if(opt_pii_enable) {
			numb_called = pii_masking(numb_called.c_str());
		}
		rfield->set(numb_called.c_str());
		}
		break;
	case cf_caller_country:
		rfield->set(getCountryByPhoneNumber(c_branch->caller.c_str(), getSipcallerip_corrected(c_branch), true).c_str());
		break;
	case cf_called_country:
		rfield->set(getCountryByPhoneNumber(get_called(c_branch), getSipcalledip_corrected(c_branch), true).c_str());
		break;
	case cf_caller_international:
		rfield->set(!isLocalByPhoneNumber(c_branch->caller.c_str(), getSipcallerip_corrected(c_branch)));
		break;
	case cf_called_international:
		rfield->set(!isLocalByPhoneNumber(get_called(c_branch), getSipcalledip_corrected(c_branch)));
		break;
	case cf_callername:
		{
		extern bool opt_pii_enable;
		extern bool opt_pii_anonymize_callername;
		string callername = c_branch->callername;
		if(opt_pii_enable && opt_pii_anonymize_callername) {
			callername = pii_masking(callername.c_str());
		}
		rfield->set(callername.c_str());
		}
		break;
	case cf_callerdomain:
		rfield->set(c_branch->caller_domain.c_str());
		break;
	case cf_calleddomain:
		rfield->set(get_called_domain(c_branch));
		break;
	case cf_calleragent:
		rfield->set(get_a_ua(c_branch).c_str());
		break;
	case cf_calledagent:
		rfield->set(get_b_ua(c_branch).c_str());
		break;
	case cf_callerip:
		rfield->set(getSipcallerip_corrected(c_branch), RecordArrayField::tf_ip_n4_cmpstr);
		break;
	case cf_calledip:
		rfield->set(getSipcalledip_corrected(c_branch), RecordArrayField::tf_ip_n4_cmpstr);
		break;
	case cf_callerip_country:
		rfield->set(getCountryByIP(getSipcallerip_corrected(c_branch), true).c_str());
		break;
	case cf_calledip_country:
		rfield->set(getCountryByIP(getSipcalledip_corrected(c_branch), true).c_str());
		break;
	case cf_callerip_encaps:
		rfield->set(getSipcallerip_encaps(c_branch, true), RecordArrayField::tf_ip_n4_cmpstr);
		break;
	case cf_calledip_encaps:
		rfield->set(getSipcalledip_encaps(c_branch, true, true), RecordArrayField::tf_ip_n4_cmpstr);
		break;
	case cf_callerip_encaps_prot:
		rfield->set(getSipcallerip_encaps_prot(c_branch, true));
		break;
	case cf_calledip_encaps_prot:
		rfield->set(getSipcalledip_encaps_prot(c_branch, true, true));
		break;
	case cf_sipproxies:
		rfield->set(getProxies_str(c_branch).c_str());
		break;
	case cf_lastSIPresponseNum:
		rfield->set(c_branch->lastSIPresponseNum);
		break;
	case cf_callercodec:
		rfield->set(media.last_caller_codec);
		break;
	case cf_calledcodec:
		rfield->set(media.last_called_codec);
		break;
	case cf_id_sensor:
		rfield->set(useSensorId);
		break;
	case cf_vlan:
		rfield->set(c_branch->getVlan());
		break;
	default:
		break;
	};
	if(rtp.last_active_caller) {
		switch(field) {
		case cf_rtp_src:
			rfield->set(rtp.last_active_caller->id.saddr, RecordArrayField::tf_ip_n4_cmpstr);
			break;
		case cf_rtp_dst:
			rfield->set(rtp.last_active_caller->id.daddr, RecordArrayField::tf_ip_n4_cmpstr);
			break;
		case cf_rtp_src_country:
			rfield->set(getCountryByIP(rtp.last_active_caller->id.saddr, true).c_str());
			break;
		case cf_rtp_dst_country:
			rfield->set(getCountryByIP(rtp.last_active_caller->id.daddr, true).c_str());
			break;
		default:
			break;
		}
	} else if(rtp.last_active_called) {
		switch(field) {
		case cf_rtp_src:
			rfield->set(rtp.last_active_called->id.daddr, RecordArrayField::tf_ip_n4_cmpstr);
			break;
		case cf_rtp_dst:
			rfield->set(rtp.last_active_called->id.saddr, RecordArrayField::tf_ip_n4_cmpstr);
			break;
		case cf_rtp_src_country:
			rfield->set(getCountryByIP(rtp.last_active_called->id.daddr, true).c_str());
			break;
		case cf_rtp_dst_country:
			rfield->set(getCountryByIP(rtp.last_active_called->id.saddr, true).c_str());
			break;
		default:
			break;
		}
	}
	#if not EXPERIMENTAL_LITE_RTP_MOD
	if(rtp.last_active_caller) {
		switch(field) {
		case cf_src_mosf1:
			rfield->set(rtp.last_active_caller->mos.last_interval_f1);
			break;
		case cf_src_mosf1_avg:
			rfield->set((int)rtp.last_active_caller->mos.f1_avg);
			break;
		case cf_src_mosf1_min:
			rfield->set((int)rtp.last_active_caller->mos.f1_min);
			break;
		case cf_src_mosf2:
			rfield->set(rtp.last_active_caller->mos.last_interval_f2);
			break;
		case cf_src_mosf2_avg:
			rfield->set((int)rtp.last_active_caller->mos.f2_avg);
			break;
		case cf_src_mosf2_min:
			rfield->set((int)rtp.last_active_caller->mos.f2_min);
			break;
		case cf_src_mosAD:
			rfield->set(rtp.last_active_caller->mos.last_interval_AD);
			break;
		case cf_src_mosAD_avg:
			rfield->set((int)rtp.last_active_caller->mos.AD_avg);
			break;
		case cf_src_mosAD_min:
			rfield->set((int)rtp.last_active_caller->mos.AD_min);
			break;
		case cf_src_jitter:
			rfield->set(rtp.last_active_caller->timing.jitter);
			break;
		case cf_src_jitter_avg:
			rfield->set((double)rtp.last_active_caller->stats.avgjitter);
			break;
		case cf_src_jitter_max:
			rfield->set((double)rtp.last_active_caller->stats.maxjitter);
			break;
		case cf_src_received:
			rfield->set(rtp.last_active_caller->stats.received);
			break;
		case cf_src_loss_abs:
			rfield->set(rtp.last_active_caller->stats.lost);
			break;
		case cf_src_loss:
			if(rtp.last_active_caller->stats.received + rtp.last_active_caller->stats.lost) {
				rfield->set((double)rtp.last_active_caller->stats.lost / (rtp.last_active_caller->stats.received + rtp.last_active_caller->stats.lost) * 100.0);
			}
			break;
		case cf_src_loss_last10sec:
			rfield->set(rtp.last_active_caller->mos.last_stat_loss_perc_mult10);
			break;
		default:
			break;
		}
	}
	if(rtp.last_active_called) {
		switch(field) {
		case cf_dst_mosf1:
			rfield->set(rtp.last_active_called->mos.last_interval_f1);
			break;
		case cf_dst_mosf1_avg:
			rfield->set((int)rtp.last_active_called->mos.f1_avg);
			break;
		case cf_dst_mosf1_min:
			rfield->set((int)rtp.last_active_called->mos.f1_min);
			break;
		case cf_dst_mosf2:
			rfield->set(rtp.last_active_called->mos.last_interval_f2);
			break;
		case cf_dst_mosf2_avg:
			rfield->set((int)rtp.last_active_called->mos.f2_avg);
			break;
		case cf_dst_mosf2_min:
			rfield->set((int)rtp.last_active_called->mos.f2_min);
			break;
		case cf_dst_mosAD:
			rfield->set(rtp.last_active_called->mos.last_interval_AD);
			break;
		case cf_dst_mosAD_avg:
			rfield->set((int)rtp.last_active_called->mos.AD_avg);
			break;
		case cf_dst_mosAD_min:
			rfield->set((int)rtp.last_active_called->mos.AD_min);
			break;
		case cf_dst_jitter:
			rfield->set(rtp.last_active_called->timing.jitter);
			break;
		case cf_dst_jitter_avg:
			rfield->set((double)rtp.last_active_called->stats.avgjitter);
			break;
		case cf_dst_jitter_max:
			rfield->set((double)rtp.last_active_called->stats.maxjitter);
			break;
		case cf_dst_received:
			rfield->set(rtp.last_active_called->stats.received);
			break;
		case cf_dst_loss_abs:
			rfield->set(rtp.last_active_called->stats.lost);
			break;
		case cf_dst_loss:
			if(rtp.last_active_called->stats.received + rtp.last_active_called->stats.lost) {
				rfield->set((double)rtp.last_active_called->stats.lost / (rtp.last_active_called->stats.received + rtp.last_active_called->stats.lost) * 100.0);
			}
			break;
		case cf_dst_loss_last10sec:
			rfield->set(rtp.last_active_called->mos.last_stat_loss_perc_mult10);
			break;
		default:
			break;
		}
	}
	#endif
	if(!rfield->isSet()) {
		switch(field) {
		case cf_src_mosf1:
		case cf_src_mosf2:
		case cf_src_mosAD:
		case cf_dst_mosf1:
		case cf_dst_mosf2:
		case cf_dst_mosAD:
			rfield->set(45);
		default:
			break;
		}
	}
}

string Call::getJsonHeader() {
	vector<string> header;
	getJsonHeader(&header);
	string header_str = "[";
	for(unsigned i = 0; i < header.size(); i++) {
		if(i) {
			header_str += ",";
		}
		header_str += '"' + header[i] + '"';
	}
	header_str += "]";
	return(header_str);
}

void Call::getJsonHeader(vector<string> *header) {
	for(unsigned i = 0; i < sizeof(callFields) / sizeof(callFields[0]); i++) {
		header->push_back(callFields[i].fieldName);
	}
	if(custom_headers_cdr) {
		list<string> headers;
		custom_headers_cdr->getHeaders(&headers);
		for(list<string>::iterator iter = headers.begin(); iter != headers.end(); iter++) {
			header->push_back(*iter);
		}
	}
}

void Call::getRecordData(RecordArray *rec, bool setCountry) {
	unsigned i;
	CallBranch *c_branch = branch_main();
	for(i = 0; i < sizeof(callFields) / sizeof(callFields[0]); i++) {
		if(!setCountry && isCountryCallField(callFields[i].fieldType)) {
			continue;
		}
		getValue(callFields[i].fieldType, &rec->fields[i], c_branch);
	}
	if(custom_headers_cdr) {
		list<string> values;
		custom_headers_cdr->getValues(this, INVITE, &values);
		for(list<string>::iterator iter = values.begin(); iter != values.end() && i < rec->max_fields; iter++) {
			rec->fields[i++].set(iter->c_str());
		}
	}
}

void Call::setRecordDataCountry(RecordArray *rec) {
	int caller_index = convCallFieldToFieldIndex(cf_caller);
	int called_index = convCallFieldToFieldIndex(cf_called);
	int callerip_index = convCallFieldToFieldIndex(cf_callerip);
	int calledip_index = convCallFieldToFieldIndex(cf_calledip);
	int rtp_src_index = convCallFieldToFieldIndex(cf_rtp_src);
	int rtp_dst_index = convCallFieldToFieldIndex(cf_rtp_dst);
	rec->fields[convCallFieldToFieldIndex(cf_caller_country)].set(getCountryByPhoneNumber(rec->fields[caller_index].get_string(), rec->fields[callerip_index].get_ip(), true).c_str());
	rec->fields[convCallFieldToFieldIndex(cf_called_country)].set(getCountryByPhoneNumber(rec->fields[called_index].get_string(), rec->fields[calledip_index].get_ip(), true).c_str());
	rec->fields[convCallFieldToFieldIndex(cf_caller_international)].set(!isLocalByPhoneNumber(rec->fields[caller_index].get_string(), rec->fields[callerip_index].get_ip()));
	rec->fields[convCallFieldToFieldIndex(cf_called_international)].set(!isLocalByPhoneNumber(rec->fields[called_index].get_string(), rec->fields[calledip_index].get_ip()));
	rec->fields[convCallFieldToFieldIndex(cf_callerip_country)].set(getCountryByIP(rec->fields[callerip_index].get_ip(), true).c_str());
	rec->fields[convCallFieldToFieldIndex(cf_calledip_country)].set(getCountryByIP(rec->fields[calledip_index].get_ip(), true).c_str());
	rec->fields[convCallFieldToFieldIndex(cf_rtp_src_country)].set(getCountryByIP(rec->fields[rtp_src_index].get_ip(), true).c_str());
	rec->fields[convCallFieldToFieldIndex(cf_rtp_dst_country)].set(getCountryByIP(rec->fields[rtp_dst_index].get_ip(), true).c_str());
}

bool Call::isCountryCallField(eCallField field) {
	switch(field) {
	case cf_caller_country:
	case cf_called_country:
	case cf_caller_international:
	case cf_called_international:
	case cf_callerip_country:
	case cf_calledip_country:
	case cf_rtp_src_country:
	case cf_rtp_dst_country:
		return(true);
	default:
		return(false);
	}
}

string Call::getJsonData() {
	unsigned custom_headers_size = 0;
	unsigned custom_headers_reserve = 0;
	if(custom_headers_cdr) {
		custom_headers_size = custom_headers_cdr->getSize();
		custom_headers_reserve = 5;
	}
	RecordArray rec(sizeof(callFields) / sizeof(callFields[0]) + custom_headers_size + custom_headers_reserve);
	getRecordData(&rec);
	vector<string> header;
	getJsonHeader(&header);
	string data = rec.getJson(&header);
	rec.free();
	return(data);
}

void Call::setRtpThreadNum() {
	if((typeIs(INVITE) || typeIs(INVITE_RESPONSE_PREMATURE)) && is_enable_rtp_threads() && num_threads_active > 0) {
		proc.thread_num = get_index_rtp_read_thread_min_calls();
		if(proc.thread_num < 0) {
			extern void lock_add_remove_rtp_threads();
			extern void unlock_add_remove_rtp_threads();
			lock_add_remove_rtp_threads();
			proc.thread_num = gthread_num % num_threads_active;
			__SYNC_INC(rtp_threads[proc.thread_num].calls);
			unlock_add_remove_rtp_threads();
		}
		proc.thread_num_rd = get_index_rtp_rd_thread_min_calls();
		if(proc.thread_num_rd < 0) {
			extern volatile int process_rtp_packets_distribute_threads_use;
			ProcessRtpPacket::lockAddRtpRdThread();
			if(process_rtp_packets_distribute_threads_use) {
				proc.thread_num_rd = gthread_num % process_rtp_packets_distribute_threads_use;
				extern ProcessRtpPacket *processRtpPacketDistribute[MAX_PROCESS_RTP_PACKET_THREADS];
				processRtpPacketDistribute[proc.thread_num_rd]->incCalls();
			} else {
				proc.thread_num_rd = 0;
			}
			ProcessRtpPacket::unlockAddRtpRdThread();
		}
		gthread_num++;
	}
}

void Call::add_txt(u_int64_t time, eTxtType type, const char *txt, unsigned txt_length) {
	sTxt txt_item;
	txt_item.time = time;
	txt_item.txt = string(txt, txt_length);
	txt_item.type = type;
	txt_lock();
	this->txt_store.list_txt.push_back(txt_item);
	txt_unlock();
}

void Call::getChartCacheValue(int type, double *value, string *value_str, bool *null, cCharts *chartsCache) {
	CallBranch *c_branch = branch_main();
	bool setNull = false;
	double v = 0;
	string v_str;
	switch(type) {
	case _chartType_total:
	case _chartType_count:
	case _chartType_cps:
	case _chartType_minutes:
	case _chartType_minutes_all:
	case _chartType_count_perc_short:
		v = 1;
		break;
	case _chartType_response_time_100:
		extern bool opt_response_time_from_first_invite;
		{
		int64_t response_time_100_us = -1;
		if(timing.first_invite_time_us && timing.first_response_100_time_us) {
			response_time_100_us = opt_response_time_from_first_invite ?
						(int64_t)(timing.first_response_100_time_us - timing.first_invite_time_us) :
						c_branch->get_min_response_100_time_us();
		}
		if(response_time_100_us >= 0) {
			v = MIN(65535, round(response_time_100_us / 1000.0));
		} else {
			setNull = true;
		}
		}
		break;
	case _chartType_mos:
	case _chartType_mos_caller:
	case _chartType_mos_called:
	case _chartType_mos_xr_avg:
	case _chartType_mos_xr_avg_caller:
	case _chartType_mos_xr_avg_called:
	case _chartType_mos_xr_min:
	case _chartType_mos_xr_min_caller:
	case _chartType_mos_xr_min_called:
	case _chartType_mos_silence_avg:
	case _chartType_mos_silence_avg_caller:
	case _chartType_mos_silence_avg_called:
	case _chartType_mos_silence_min:
	case _chartType_mos_silence_min_caller:
	case _chartType_mos_silence_min_called:
	case _chartType_mos_lqo_caller:
	case _chartType_mos_lqo_called:
	case _chartType_packet_lost:
	case _chartType_packet_lost_connected:
	case _chartType_packet_lost_caller:
	case _chartType_packet_lost_caller_connected:
	case _chartType_packet_lost_called:
	case _chartType_packet_lost_called_connected:
	case _chartType_jitter:
	case _chartType_jitter_caller:
	case _chartType_jitter_called:
	case _chartType_delay:
	case _chartType_delay_caller:
	case _chartType_delay_called:
	case _chartType_rtcp_avgjitter:
	case _chartType_rtcp_maxjitter:
	case _chartType_rtcp_avgfr:
	case _chartType_rtcp_maxfr:
	case _chartType_rtcp_avgrtd:
	case _chartType_rtcp_maxrtd:
	case _chartType_silence:
	case _chartType_silence_caller:
	case _chartType_silence_called:
	case _chartType_silence_end:
	case _chartType_silence_end_caller:
	case _chartType_silence_end_called:
	case _chartType_clipping:
	case _chartType_clipping_caller:
	case _chartType_clipping_called:
	case _chartType_RTP_IP_src:
	case _chartType_RTP_IP_dst:
		if(!rtp.ab[0] && !rtp.ab[1]) {
			setNull = true;
			break;
		}
		if(!rtp.ab[0] &&
		   (type == _chartType_mos_caller ||
		    type == _chartType_mos_xr_avg_caller ||
		    type == _chartType_mos_xr_min_caller ||
		    type == _chartType_mos_silence_avg_caller ||
		    type == _chartType_mos_silence_min_caller ||
		    type == _chartType_mos_lqo_caller ||
		    type == _chartType_packet_lost_caller ||
		    type == _chartType_packet_lost_caller_connected ||
		    type == _chartType_silence_caller ||
		    type == _chartType_silence_end_caller ||
		    type == _chartType_clipping_caller ||
		    type == _chartType_jitter_caller ||
		    type == _chartType_delay_caller ||
		    type == _chartType_RTP_IP_src)) {
			setNull = true;
			break;
		}
		if(!rtp.ab[1] &&
		   (type == _chartType_mos_called ||
		    type == _chartType_mos_xr_avg_called ||
		    type == _chartType_mos_xr_min_called ||
		    type == _chartType_mos_silence_avg_called ||
		    type == _chartType_mos_silence_min_called ||
		    type == _chartType_mos_lqo_called ||
		    type == _chartType_packet_lost_called ||
		    type == _chartType_packet_lost_called_connected ||
		    type == _chartType_silence_called ||
		    type == _chartType_silence_end_called ||
		    type == _chartType_clipping_called ||
		    type == _chartType_jitter_called ||
		    type == _chartType_delay_called ||
		    type == _chartType_RTP_IP_dst)) {
			setNull = true;
			break;
		}
		switch(type) {
		#if not EXPERIMENTAL_LITE_RTP_MOD
		case _chartType_mos:
		case _chartType_mos_xr_avg:
		case _chartType_mos_xr_min:
		case _chartType_mos_silence_avg:
		case _chartType_mos_silence_min:;
			setNull = true;
			for(unsigned i = 0; i < 2; i++) {
				if(rtp.ab[i]) {
					double _v = 0; bool _null = false;
					switch(type) {
					case _chartType_mos:
						_v = rtp.ab[i]->mos_min_from_avg(&_null, opt_mosmin_f2);
						break;
					case _chartType_mos_xr_avg:
						_v = rtp.ab[i]->mos_xr_avg(&_null);
						break;
					case _chartType_mos_xr_min:
						_v = rtp.ab[i]->mos_xr_min(&_null);
						break;
					case _chartType_mos_silence_avg:
						_v = rtp.ab[i]->mos_silence_avg(&_null);
						break;
					case _chartType_mos_silence_min:
						_v = rtp.ab[i]->mos_silence_min(&_null);
						break;
					}
					if(!_null) {
						setNull = false;
						if(!v || _v < v) {
							v = _v;
						}
					}
				}
			}
			break;
		case _chartType_mos_caller:
			v = rtp.ab[0]->mos_min_from_avg(&setNull, opt_mosmin_f2);
			break;
		case _chartType_mos_called:
			v = rtp.ab[1]->mos_min_from_avg(&setNull, opt_mosmin_f2);
			break;
		case _chartType_mos_xr_avg_caller:
			v = rtp.ab[0]->mos_xr_avg(&setNull);
			break;
		case _chartType_mos_xr_avg_called:
			v = rtp.ab[1]->mos_xr_avg(&setNull);
			break;
		case _chartType_mos_xr_min_caller:
			v = rtp.ab[0]->mos_xr_min(&setNull);
			break;
		case _chartType_mos_xr_min_called:
			v = rtp.ab[1]->mos_xr_min(&setNull);
			break;
		case _chartType_mos_silence_avg_caller:
			v = rtp.ab[0]->mos_silence_avg(&setNull);
			break;
		case _chartType_mos_silence_avg_called:
			v = rtp.ab[1]->mos_silence_avg(&setNull);
			break;
		case _chartType_mos_silence_min_caller:
			v = rtp.ab[0]->mos_silence_min(&setNull);
			break;
		case _chartType_mos_silence_min_called:
			v = rtp.ab[1]->mos_silence_min(&setNull);
			break;
		case _chartType_mos_lqo_caller:
			if(media.a_mos_lqo > 0) {
				v = media.a_mos_lqo;
			} else {
				setNull = true;
			}
			break;
		case _chartType_mos_lqo_called:
			if(media.b_mos_lqo > 0) {
				v = media.b_mos_lqo;
			} else {
				setNull = true;
			}
			break;
		case _chartType_packet_lost:
		case _chartType_packet_lost_connected:
		case _chartType_jitter:
			setNull = true;
			for(unsigned i = 0; i < 2; i++) {
				if(rtp.ab[i]) {
					double _v = 0; bool _null = false;
					switch(type) {
					case _chartType_packet_lost:
						_v = rtp.ab[i]->packet_loss(&_null);
						break;
					case _chartType_packet_lost_connected:
						if(timing.connect_time_us) {
							_v = rtp.ab[i]->packet_loss(&_null);
						} else {
							_null = true;
						}
						break;
					case _chartType_jitter:
						_v = rtp.ab[i]->jitter_avg(&_null);
						if(!_null) {
							_v = ceil(_v * 10) / 10;
						}
						break;
					}
					if(!_null) {
						setNull = false;
						if(_v > v) {
							v = _v;
						}
					}
				}
			}
			break;
		case _chartType_packet_lost_caller:
			v = rtp.ab[0]->packet_loss(&setNull);
			break;
		case _chartType_packet_lost_caller_connected:
			if(timing.connect_time_us) {
				v = rtp.ab[0]->packet_loss(&setNull);
			} else {
				setNull = true;
			}
			break;
		case _chartType_packet_lost_called:
			v = rtp.ab[1]->packet_loss(&setNull);
			break;
		case _chartType_packet_lost_called_connected:
			if(timing.connect_time_us) {
				v = rtp.ab[1]->packet_loss(&setNull);
			} else {
				setNull = true;
			}
			break;
		case _chartType_jitter_caller:	
			v = rtp.ab[0]->jitter_avg(&setNull);
			if(!setNull) {
				v = ceil(v * 10) / 10;
			}
			break;
		case _chartType_jitter_called:	
			v = rtp.ab[1]->jitter_avg(&setNull);
			if(!setNull) {
				v = ceil(v * 10) / 10;
			}
			break;
		case _chartType_delay:
			setNull = true;
			for(unsigned i = 0; i < 2; i++) {
				if(rtp.ab[i]) {
					bool _null_s = false;
					bool _null_c = false;
					double _v_s = rtp.ab[i]->delay_sum(&_null_s);
					double _v_c = rtp.ab[i]->delay_cnt(&_null_c);
					if(!_null_s && !_null_c) {
						setNull = false;
						double _v = _v_c != 0 ? _v_s / _v_c : 0;
						_v = round(_v * 100) / 100;
						if(_v > v) {
							v = _v;
						}
					}
				}
			}
			/* xPDV v2
			setNull = true;
			if(connect_duration_s()) {
				for(unsigned i = 0; i < 2; i++) {
					if(rtp.ab[i]) {
						bool _null = false;
						double _v = rtp.ab[i]->delay_sum(&_null);
						if(!_null) {
							setNull = false;
							if(_v > v) {
								v = _v;
							}
						}
					}
				}
				if(!setNull) {
					v /= connect_duration_s();
				}
			}
			*/
			break;
		case _chartType_delay_caller:
			{
			setNull = true;
			bool _null_s = false;
			bool _null_c = false;
			double _v_s = rtp.ab[0]->delay_sum(&_null_s);
			double _v_c = rtp.ab[0]->delay_cnt(&_null_c);
			if(!_null_s && !_null_c) {
				setNull = false;
				v = _v_c != 0 ? _v_s / _v_c : 0;
				v = round(v * 100) / 100;
			}
			}
			break;
		case _chartType_delay_called:
			{
			setNull = true;
			bool _null_s = false;
			bool _null_c = false;
			double _v_s = rtp.ab[1]->delay_sum(&_null_s);
			double _v_c = rtp.ab[1]->delay_cnt(&_null_c);
			if(!_null_s && !_null_c) {
				setNull = false;
				v = _v_c != 0 ? _v_s / _v_c : 0;
				v = round(v * 100) / 100;
			}
			}
			break;
		case _chartType_rtcp_avgjitter:
		case _chartType_rtcp_avgfr:
			{
			setNull = true;
			int v_mult10[2] = { -1, -1 };
			for(unsigned i = 0; i < 2; i++) {
				if(rtp.ab[i] && rtp.ab[i]->rtcp.counter > 0) {
					if(type == _chartType_rtcp_avgjitter) {
						v_mult10[i] = (int)round(rtp.ab[i]->rtcp.avgjitter / get_ticks_bycodec(rtp.ab[i]->media.first_codec) * 10);
					} else {
						v_mult10[i] = (int)round(rtp.ab[i]->rtcp.avgfr * 10);
					}
				}
			}
			if(v_mult10[0] >= 0 && v_mult10[1] >= 0) {
				setNull = false;
				v = round((v_mult10[0] + v_mult10[1]) / 2.);
			} else if(v_mult10[0] >= 0 || v_mult10[1] >= 0) {
				setNull = false;
				v = v_mult10[0] >= 0 ? v_mult10[0] : v_mult10[1];
			}
			if(!setNull) {
				v /= type == _chartType_rtcp_avgjitter ? 10 : 10 * 2.56;
			}
			}
			break;
		case _chartType_rtcp_maxjitter:
		case _chartType_rtcp_maxfr:
		case _chartType_rtcp_maxrtd:
			setNull = true;
			for(unsigned i = 0; i < 2; i++) {
				if(rtp.ab[i]) {
					double _v = 0; bool _null = false;
					switch(type) {
					case _chartType_rtcp_maxjitter:
						_v = rtp.ab[i]->jitter_rtcp_max(&_null);
						break;
					case _chartType_rtcp_maxfr:
						_v = rtp.ab[i]->fr_rtcp_max(&_null);
						break;
					case _chartType_rtcp_maxrtd:
						if(rtp.ab[i]->rtcp.rtd_rfc_count > 0) {
							_v = rtp.ab[i]->rtcp.rtd_rfc_max;
						} else if(rtp.ab[i]->rtcp.rtd_ws_count > 0) {
							_v = rtp.ab[i]->rtcp.rtd_ws_max;
						} else {
							_null = true;
						}
						break;
					}
					if(!_null) {
						setNull = false;
						if(_v > v) {
							v = _v;
						}
					}
				}
			}
			break;
		case _chartType_rtcp_avgrtd:
			if(!rtp.ab[0] || !rtp.ab[1]) {
				setNull = true;
				break;
			}
			for(unsigned i = 0; i < 2; i++) {
				if(rtp.ab[i]->rtcp.rtd_rfc_count > 0) {
					v += (double)rtp.ab[i]->rtcp.rtd_rfc_sum / rtp.ab[i]->rtcp.rtd_rfc_count;
				} else if(rtp.ab[i]->rtcp.rtd_ws_count > 0) {
					v += (double)rtp.ab[i]->rtcp.rtd_ws_sum / rtp.ab[i]->rtcp.rtd_ws_count;
				} else {
					setNull = true;
					break;
				}
			}
			if(!setNull) {
				v /= 2;
			}
			break;
		#endif
		case _chartType_silence:
		case _chartType_silence_caller:
		case _chartType_silence_called:
			{
			setNull = true;
			bool use_caller = type == _chartType_silence || type == _chartType_silence_caller;
			bool use_called = type == _chartType_silence || type == _chartType_silence_called;
			if(use_caller && audio.caller_silence + audio.caller_noise > 0) {
				double _v = LIMIT_TINYINT_UNSIGNED(audio.caller_silence * 100 / (audio.caller_silence + audio.caller_noise));
				setNull = false;
				if(_v > v) {
					v = _v;
				}
			}
			if(use_called && audio.called_silence + audio.called_noise > 0) {
				double _v = LIMIT_TINYINT_UNSIGNED(audio.called_silence * 100 / (audio.called_silence + audio.called_noise));
				setNull = false;
				if(_v > v) {
					v = _v;
				}
			}
			}
			break;
		case _chartType_silence_end:
		case _chartType_silence_end_caller:
		case _chartType_silence_end_called:
			{
			setNull = true;
			bool use_caller = type == _chartType_silence_end || type == _chartType_silence_end_caller;
			bool use_called = type == _chartType_silence_end || type == _chartType_silence_end_called;
			if(use_caller && audio.caller_silence + audio.caller_noise > 0) {
				double _v = LIMIT_SMALLINT_UNSIGNED(audio.caller_lastsilence / 1000);
				setNull = false;
				if(_v > v) {
					v = _v;
				}
			}
			if(use_called && audio.called_silence + audio.called_noise > 0) {
				double _v = LIMIT_SMALLINT_UNSIGNED(audio.called_lastsilence / 1000);
				setNull = false;
				if(_v > v) {
					v = _v;
				}
			}
			}
			break;
		case _chartType_clipping:
		case _chartType_clipping_caller:
		case _chartType_clipping_called:
			{
			setNull = true;
			bool use_caller = type == _chartType_clipping || type == _chartType_clipping_caller;
			bool use_called = type == _chartType_clipping || type == _chartType_clipping_called;
			if(use_caller && audio.caller_clipping_8k > 0) {
				double _v = LIMIT_SMALLINT_UNSIGNED(audio.caller_clipping_8k / 3) * 3;
				setNull = false;
				if(_v > v) {
					v = _v;
				}
			}
			if(use_called && audio.called_clipping_8k > 0) {
				double _v = LIMIT_SMALLINT_UNSIGNED(audio.called_clipping_8k / 3) * 3;
				setNull = false;
				if(_v > v) {
					v = _v;
				}
			}
			}
			break;
		case _chartType_RTP_IP_src:
			if(rtp.ab[0]->id.saddr.isSet()) {
				*value_str = rtp.ab[0]->id.saddr.getString();
			} else {
				setNull = true;
			}
			break;
		case _chartType_RTP_IP_dst:
			if(rtp.ab[1]->id.saddr.isSet()) {
				*value_str = rtp.ab[1]->id.saddr.getString();
			} else {
				setNull = true;
			}
			break;
		}
		break;
	case _chartType_pdd:
		if(timing.progress_time_us) {
			v = storedDurationS(timing.progress_time_us - first_packet_time_us, existsColumns.cdr_progress_time_ms);
		} else {
			setNull = true;
		}
		break;
	case _chartType_pbd:
		{
		if(c_branch->seenbye_time_usec && c_branch->seenbye_and_ok_time_usec &&
		   c_branch->seenbye_and_ok_time_usec > c_branch->seenbye_time_usec) {
			v = storedDurationS(c_branch->seenbye_and_ok_time_usec - c_branch->seenbye_time_usec, existsColumns.cdr_post_bye_delay_ms);
		} else {
			setNull = true;
		}
		}
		break;
	case _chartType_acd_avg:
	case _chartType_acd:
	case _chartType_asr_avg:
	case _chartType_asr:
	case _chartType_ner_avg:
	case _chartType_ner:
	case _chartType_seer_avg:
	case _chartType_seer:
		v = 1;
		break;
	case _chartType_sipResp:
		if(c_branch->lastSIPresponseNum) {
			v = c_branch->lastSIPresponseNum;
		} else {
			setNull = true;
		}
		break;
	case _chartType_sipResponse:
		if(!c_branch->lastSIPresponse.empty()) {
			v_str = c_branch->lastSIPresponse;
			if(chartsCache && chartsCache->maxLengthSipResponseText && v_str.length() > chartsCache->maxLengthSipResponseText) {
				v_str.resize(chartsCache->maxLengthSipResponseText);
			}
		} else {
			v_str = "000 not response";
		}
		break;
	case _chartType_sipResponse_base:
		{
		int lsr = c_branch->lastSIPresponseNum;
		while(lsr >= 10) lsr /= 10;
		v = lsr;
		}
		break;
	case _chartType_codecs:
		if(cdr_store.payload_rslt >= 0) {
			v = cdr_store.payload_rslt;
		} else {
			setNull = true;
		}
		break;
	case _chartType_IP_src:
		v_str = getSipcallerip(c_branch).getString();
		break;
	case _chartType_IP_dst:
		v_str = c_branch->sipcalledip_rslt.getString();
		break;
	case _chartType_domain_src:
		v_str = c_branch->caller_domain;
		break;
	case _chartType_domain_dst:
		v_str = get_called_domain(c_branch);
		break;
	case _chartType_caller_countries:
		v_str = opt_cdr_country_code == 2 ?
			 intToString(getCountryIdByPhoneNumber(c_branch->caller.c_str(), getSipcallerip(c_branch))) :
			 getCountryByPhoneNumber(c_branch->caller.c_str(), getSipcallerip(c_branch), true);
		break;
	case _chartType_called_countries:
		v_str = opt_cdr_country_code == 2 ?
			 intToString(getCountryIdByPhoneNumber(get_called(c_branch), c_branch->sipcalledip_rslt)) :
			 getCountryByPhoneNumber(get_called(c_branch), c_branch->sipcalledip_rslt, true);
		break;
	case _chartType_SIP_src_IP_countries:
		v_str = opt_cdr_country_code == 2 ?
			 intToString(getCountryIdByIP(getSipcallerip(c_branch))) :
			 getCountryByIP(getSipcallerip(c_branch), true);
		break;
	case _chartType_SIP_dst_IP_countries:
		v_str = opt_cdr_country_code == 2 ?
			 intToString(getCountryIdByIP(c_branch->sipcalledip_rslt)) :
			 getCountryByIP(c_branch->sipcalledip_rslt, true);
		break;
	case _chartType_price_customer:
		if(cdr_store.price_customer > 0) {
			v = cdr_store.price_customer;
		} else {
			setNull = 0;
		}
		break;
	case _chartType_price_operator:
		if(cdr_store.price_operator > 0) {
			v = cdr_store.price_operator;
		} else {
			setNull = 0;
		}
		break;
	}
	if(setNull) {
		v = 0; 
		v_str = "";
	}
	if(value) *value = v;
	if(value_str) *value_str = v_str;
	if(null) {
		*null = setNull;
	}
}

void Call::getChartCacheValue(cDbTablesContent *tablesContent,
			      int type, double *value, string *value_str, bool *null, cCharts *chartsCache) {
	bool setNull = false;
	double v = 0;
	string v_str;
	switch(type) {
	case _chartType_total:
	case _chartType_count:
	case _chartType_cps:
	case _chartType_minutes:
	case _chartType_minutes_all:
	case _chartType_count_perc_short:
		v = 1;
		break;
	case _chartType_response_time_100:
		v = tablesContent->getValue_float(_t_cdr, "response_time_100", false, &setNull);
		break;
	case _chartType_mos:
		v = tablesContent->getValue_float(_t_cdr, "mos_min_mult10", true, &setNull);
		if(!setNull && v) v /= 10;
		break;
	case _chartType_mos_caller:
		v = tablesContent->getValue_float(_t_cdr, "a_mos_min_mult10", true, &setNull);
		if(!setNull && v) v /= 10;
		/*
		{
		const char *c[] = { "a_mos_f1_mult10", "a_mos_f2_mult10", "a_mos_adapt_mult10", NULL };
		v = tablesContent->getMinMaxValue(_t_cdr, c, true, true, &setNull);
		if(!setNull && v) v /= 10;
		}
		*/
		break;
	case _chartType_mos_called:
		v = tablesContent->getValue_float(_t_cdr, "b_mos_min_mult10", true, &setNull);
		if(!setNull && v) v /= 10;
		/*
		{
		const char *c[] = { "b_mos_f1_mult10", "b_mos_f2_mult10", "b_mos_adapt_mult10", NULL };
		v = tablesContent->getMinMaxValue(_t_cdr, c, true, true, &setNull);
		if(!setNull && v) v /= 10;
		}
		*/
		break;
	case _chartType_mos_xr_avg:
		{
		const char *c[] = { "a_mos_xr_mult10", "b_mos_xr_mult10", NULL };
		v = tablesContent->getMinMaxValue(_t_cdr, c, true, true, &setNull);
		if(!setNull && v) v /= 10;
		}
		break;
	case _chartType_mos_xr_avg_caller:
		v = tablesContent->getValue_float(_t_cdr, "a_mos_xr_mult10", true, &setNull);
		if(!setNull && v) v /= 10;
		break;
	case _chartType_mos_xr_avg_called:
		v = tablesContent->getValue_float(_t_cdr, "b_mos_xr_mult10", true, &setNull);
		if(!setNull && v) v /= 10;
		break;
	case _chartType_mos_xr_min:
		{
		const char *c[] = { "a_mos_xr_min_mult10", "b_mos_xr_min_mult10", NULL };
		v = tablesContent->getMinMaxValue(_t_cdr, c, true, true, &setNull);
		if(!setNull && v) v /= 10;
		}
		break;
	case _chartType_mos_xr_min_caller:
		v = tablesContent->getValue_float(_t_cdr, "a_mos_xr_min_mult10", true, &setNull);
		if(!setNull && v) v /= 10;
		break;
	case _chartType_mos_xr_min_called:
		v = tablesContent->getValue_float(_t_cdr, "b_mos_xr_min_mult10", true, &setNull);
		if(!setNull && v) v /= 10;
		break;
	case _chartType_mos_silence_avg:
		{
		const char *c[] = { "a_mos_silence_mult10", "b_mos_silence_mult10", NULL };
		v = tablesContent->getMinMaxValue(_t_cdr, c, true, true, &setNull);
		if(!setNull && v) v /= 10;
		}
		break;
	case _chartType_mos_silence_avg_caller:
		v = tablesContent->getValue_float(_t_cdr, "a_mos_silence_mult10", true, &setNull);
		if(!setNull && v) v /= 10;
		break;
	case _chartType_mos_silence_avg_called:
		v = tablesContent->getValue_float(_t_cdr, "b_mos_silence_mult10", true, &setNull);
		if(!setNull && v) v /= 10;
		break;
	case _chartType_mos_silence_min:
		{
		const char *c[] = { "a_mos_silence_min_mult10", "b_mos_silence_min_mult10", NULL };
		v = tablesContent->getMinMaxValue(_t_cdr, c, true, true, &setNull);
		if(!setNull && v) v /= 10;
		}
		break;
	case _chartType_mos_silence_min_caller:
		v = tablesContent->getValue_float(_t_cdr, "a_mos_silence_min_mult10", true, &setNull);
		if(!setNull && v) v /= 10;
		break;
	case _chartType_mos_silence_min_called:
		v = tablesContent->getValue_float(_t_cdr, "b_mos_silence_min_mult10", true, &setNull);
		if(!setNull && v) v /= 10;
		break;
	case _chartType_mos_lqo_caller:
		v = tablesContent->getValue_float(_t_cdr, "a_mos_lqo_mult10", true, &setNull);
		if(!setNull && v) v /= 10;
		break;
	case _chartType_mos_lqo_called:
		v = tablesContent->getValue_float(_t_cdr, "b_mos_lqo_mult10", true, &setNull);
		if(!setNull && v) v /= 10;
		break;
	case _chartType_packet_lost:
		v = tablesContent->getValue_float(_t_cdr, "packet_loss_perc_mult1000", false, &setNull);
		if(!setNull && v) v /= 1000;
		break;
	case _chartType_packet_lost_connected: {
		bool connect_duration_null;
		tablesContent->getValue_float(_t_cdr, "connect_duration", false, &connect_duration_null);
		if(!connect_duration_null) {
			v = tablesContent->getValue_float(_t_cdr, "packet_loss_perc_mult1000", false, &setNull);
			if(!setNull && v) v /= 1000;
		} else {
			setNull = true;
		}}
		break;
	case _chartType_packet_lost_caller:
		v = tablesContent->getValue_float(_t_cdr, "a_packet_loss_perc_mult1000", false, &setNull);
		if(!setNull && v) v /= 1000;
		break;
	case _chartType_packet_lost_caller_connected: {
		bool connect_duration_null;
		tablesContent->getValue_float(_t_cdr, "connect_duration", false, &connect_duration_null);
		if(!connect_duration_null) {
			v = tablesContent->getValue_float(_t_cdr, "a_packet_loss_perc_mult1000", false, &setNull);
			if(!setNull && v) v /= 1000;
		} else {
			setNull = true;
		}}
		break;
	case _chartType_packet_lost_called:
		v = tablesContent->getValue_float(_t_cdr, "b_packet_loss_perc_mult1000", false, &setNull);
		if(!setNull && v) v /= 1000;
		break;
	case _chartType_packet_lost_called_connected: {
		bool connect_duration_null;
		tablesContent->getValue_float(_t_cdr, "connect_duration", false, &connect_duration_null);
		if(!connect_duration_null) {
			v = tablesContent->getValue_float(_t_cdr, "b_packet_loss_perc_mult1000", false, &setNull);
			if(!setNull && v) v /= 1000;
		} else {
			setNull = true;
		}}
		break;
	case _chartType_jitter:
		v = tablesContent->getValue_float(_t_cdr, "jitter_mult10", false, &setNull);
		if(!setNull && v) v /= 10;
		break;
	case _chartType_jitter_caller:
		v = tablesContent->getValue_float(_t_cdr, "a_avgjitter_mult10", false, &setNull);
		if(!setNull && v) v /= 10;
		break;
	case _chartType_jitter_called:
		v = tablesContent->getValue_float(_t_cdr, "b_avgjitter_mult10", false, &setNull);
		if(!setNull && v) v /= 10;
		break;
	case _chartType_delay:
		v = tablesContent->getValue_float(_t_cdr, "delay_avg_mult100", false, &setNull);
		if(!setNull && v) v /= 100;
		/* xPDV v2
		{
		bool delay_sum_null;
		double delay_sum = tablesContent->getValue_float(_t_cdr, "delay_sum", false, &delay_sum_null);
		bool connect_duration_null;
		double connect_duration = tablesContent->getValue_float(_t_cdr, "connect_duration", false, &connect_duration_null);
		if(!delay_sum_null && !connect_duration_null && connect_duration > 0) {
			v = delay_sum / connect_duration;
		} else {
			setNull = true;
		}
		}
		*/
		break;
	case _chartType_delay_caller:
		v = tablesContent->getValue_float(_t_cdr, "a_delay_avg_mult100", false, &setNull);
		if(!setNull && v) v /= 100;
		break;
	case _chartType_delay_called:
		v = tablesContent->getValue_float(_t_cdr, "b_delay_avg_mult100", false, &setNull);
		if(!setNull && v) v /= 100;
		break;
	case _chartType_rtcp_avgjitter:
		v = tablesContent->getValue_float(_t_cdr, "rtcp_avgjitter_mult10", false, &setNull);
		if(!setNull && v) v /= 10;
		break;
	case _chartType_rtcp_maxjitter:
		{
		const char *c[] = { "a_rtcp_maxjitter", "b_rtcp_maxjitter", NULL };
		v = tablesContent->getMinMaxValue(_t_cdr, c, false, false, &setNull);
		}
		break;
	case _chartType_rtcp_avgfr:
		v = tablesContent->getValue_float(_t_cdr, "rtcp_avgfr_mult10", false, &setNull);
		if(!setNull && v) v /= (10 * 2.56);
		break;
	case _chartType_rtcp_maxfr:
		{
		const char *c[] = { "a_rtcp_maxfr", "b_rtcp_maxfr", NULL };
		v = tablesContent->getMinMaxValue(_t_cdr, c, false, false, &setNull);
		if(!setNull && v) v /= 2.56;
		}
		break;
	case _chartType_rtcp_maxrtd:
		{
		const char *c[] = { "a_rtcp_maxrtd_mult10", "b_rtcp_maxrtd_mult10", NULL };
		v = tablesContent->getMinMaxValue(_t_cdr, c, false, false, &setNull);
		if(!setNull && v) v /= 10;
		}
		break;
	case _chartType_rtcp_avgrtd:
		{
		const char *c[] = { "a_rtcp_avgrtd_mult10", "b_rtcp_avgrtd_mult10", NULL };
		v = tablesContent->getAvgValue(_t_cdr, c, true, false, &setNull);
		if(!setNull && v) v /= 10;
		}
		break;
	case _chartType_silence:
		{
		const char *c[] = { "caller_silence", "called_silence", NULL };
		v = tablesContent->getMinMaxValue(_t_cdr, c, false, false, &setNull);
		}
		break;
	case _chartType_silence_caller:
		v = tablesContent->getValue_float(_t_cdr, "caller_silence", false, &setNull);
		break;
	case _chartType_silence_called:
		v = tablesContent->getValue_float(_t_cdr, "called_silence", false, &setNull);
		break;
	case _chartType_silence_end:
		{
		const char *c[] = { "caller_silence_end", "called_silence_end", NULL };
		v = tablesContent->getMinMaxValue(_t_cdr, c, false, false, &setNull);
		}
		break;
	case _chartType_silence_end_caller:
		v = tablesContent->getValue_float(_t_cdr, "caller_silence_end", false, &setNull);
		break;
	case _chartType_silence_end_called:
		v = tablesContent->getValue_float(_t_cdr, "called_silence_end", false, &setNull);
		break;
	case _chartType_clipping:
		{
		const char *c[] = { "caller_clipping_div3", "called_clipping_div3", NULL };
		v = tablesContent->getMinMaxValue(_t_cdr, c, false, false, &setNull);
		if(!setNull && v) v *= 3;
		}
		break;
	case _chartType_clipping_caller:
		v = tablesContent->getValue_float(_t_cdr, "caller_clipping_div3", false, &setNull);
		if(!setNull && v) v *= 3;
		break;
	case _chartType_clipping_called:
		v = tablesContent->getValue_float(_t_cdr, "called_clipping_div3", false, &setNull);
		if(!setNull && v) v *= 3;
		break;
	case _chartType_pdd:
		v = tablesContent->getValue_float(_t_cdr, "progress_time", false, &setNull);
		break;
	case _chartType_pbd:
		v = tablesContent->getValue_float(_t_cdr, "post_bye_delay", false, &setNull);
		break;
	case _chartType_acd_avg:
	case _chartType_acd:
	case _chartType_asr_avg:
	case _chartType_asr:
	case _chartType_ner_avg:
	case _chartType_ner:
	case _chartType_seer_avg:
	case _chartType_seer:
		v = 1;
		break;
	case _chartType_sipResp:
		v = tablesContent->getValue_int(_t_cdr, "lastSIPresponseNum", false, &setNull);
		break;
	case _chartType_sipResponse:
		v_str = tablesContent->getValue_string(_t_cdr, "lastSIPresponse_id", &setNull);
		if(!setNull) {
			if(v_str[0]) {
				if(chartsCache && chartsCache->maxLengthSipResponseText && v_str.length() > chartsCache->maxLengthSipResponseText) {
					v_str.resize(chartsCache->maxLengthSipResponseText);
				}
			} else {
				v_str = "000 not response";
			}
		}
		break;
	case _chartType_sipResponse_base:
		v = tablesContent->getValue_int(_t_cdr, "lastSIPresponseNum", false, &setNull);
		if(!setNull && v) { while(v >= 10) v = (int)(v / 10); }
		break;
	case _chartType_codecs:
		v = tablesContent->getValue_int(_t_cdr, "payload", false, &setNull);
		break;
	case _chartType_IP_src:
		v_str = tablesContent->getValue_string(_t_cdr, "sipcallerip");
		break;
	case _chartType_IP_dst:
		v_str = tablesContent->getValue_string(_t_cdr, "sipcallerip");
		break;
	case _chartType_RTP_IP_src:
		v_str = tablesContent->getValue_string(_t_cdr, "a_saddr");
		break;
	case _chartType_RTP_IP_dst:
		v_str = tablesContent->getValue_string(_t_cdr, "b_saddr");
		break;
	case _chartType_domain_src:
		v_str = tablesContent->getValue_string(_t_cdr, "caller_domain");
		break;
	case _chartType_domain_dst:
		v_str = tablesContent->getValue_string(_t_cdr, "called_domain");
		break;
	case _chartType_caller_countries:
		v_str = tablesContent->getValue_string(_t_cdr_country_code, "caller_number_country_code");
		break;
	case _chartType_called_countries:
		v_str = tablesContent->getValue_string(_t_cdr_country_code, "called_number_country_code");
		break;
	case _chartType_SIP_src_IP_countries:
		v_str = tablesContent->getValue_string(_t_cdr_country_code, "sipcallerip_country_code");
		break;
	case _chartType_SIP_dst_IP_countries:
		v_str = tablesContent->getValue_string(_t_cdr_country_code, "sipcalledip_country_code");
		break;
	case _chartType_price_customer:
		if(tablesContent->existsColumn(_t_cdr, "price_customer_mult1000000")) {
			v = tablesContent->getValue_float(_t_cdr, "price_customer_mult1000000", false, &setNull);
			if(!setNull && v) v /= 1e6;
		} else if(tablesContent->existsColumn(_t_cdr, "price_customer_mult100")) {
			v = tablesContent->getValue_float(_t_cdr, "price_customer_mult100", false, &setNull);
			if(!setNull && v) v /= 1e2;
		} else {
			setNull = 0;
		}
		break;
	case _chartType_price_operator:
		if(tablesContent->existsColumn(_t_cdr, "price_operator_mult1000000")) {
			v = tablesContent->getValue_float(_t_cdr, "price_operator_mult1000000", false, &setNull);
			if(!setNull && v) v /= 1e6;
		} else if(tablesContent->existsColumn(_t_cdr, "price_operator_mult100")) {
			v = tablesContent->getValue_float(_t_cdr, "price_operator_mult100", false, &setNull);
			if(!setNull && v) v /= 1e2;
		} else {
			setNull = 0;
		}
		break;
	}
	if(setNull) {
		v = 0; 
		v_str = "";
	}
	if(value) *value = v;
	if(value_str) *value_str = v_str;
	if(null) {
		*null = setNull;
	}
}

bool Call::sqlFormulaOperandReplace(cEvalFormula::sValue *value, string *table, string *column, void *_callData, 
				    string *child_table, unsigned child_index, cEvalFormula::sOperandReplaceData *ord) {
	//sChartsCacheCallData *callData = (sChartsCacheCallData*)_callData;
 
	/*
	*value = cEvalFormula::sValue(1);
	//value->null();
	return(true);
	*/
 
	int table_enum = 0;
	int child_table_enum = 0;
	SqlDb_row::SqlDb_rowField *field = NULL;
	if(child_table) {
		if(*column == "cdr_id" || *column == "id") {
			*value = cEvalFormula::sValue(1);
			value->v_id = true;
			if(ord) {
				ord->u.s.column = 1;
			}
			return(true);
		}
		child_table_enum = getDbTableEnumIndex(child_table);
		if(child_table_enum >= _t_cdr_next && child_table_enum < _t_cdr_next_end) {
			table = child_table;
			child_table = NULL;
			table_enum = child_table_enum;
		} else {
			int column_index = 0;
			switch(child_table_enum) {
			case _t_cdr_proxy:
				{
				vmIPport proxy;
				if(branch_main()->proxies_at(child_index, &proxy) && *column == "dst") {
					*value = cEvalFormula::sValue(proxy.ip);
					column_index = 1;
					return(true);
				}
				}
				break;
			case _t_cdr_sipresp:
				{
				sSipResponse sipresp;
				if(branch_main()->SIPresponse_at(child_index, &sipresp) && *column == "lastsipresponse") {
					*value = cEvalFormula::sValue(sipresp.SIPresponse);
					column_index = 1;
					return(true);
				}
				}
				break;
			case _t_cdr_siphistory:
				{
				sSipHistory siphistory;
				if(branch_main()->SIPhistory_at(child_index, &siphistory)) {
					if(*column == "lastsipresponse") {
						*value = cEvalFormula::sValue(siphistory.SIPresponse);
						column_index = 1;
						return(true);
					}
					if(*column == "request") {
						*value = cEvalFormula::sValue(siphistory.SIPrequest);
						column_index = 2;
						return(true);
					}
				}
				}
				break;
			case _t_cdr_rtp:
				if(*column == "saddr") {
					*value = cEvalFormula::sValue(rtp_stream_by_index(cdr_store.rtp_rows_indexes[child_index])->id.saddr);
					column_index = 1;
					return(true);
				}
				if(*column == "daddr") {
					*value = cEvalFormula::sValue(rtp_stream_by_index(cdr_store.rtp_rows_indexes[child_index])->id.daddr);
					column_index = 2;
					return(true);
				}
				if(*column == "sport") {
					*value = cEvalFormula::sValue(rtp_stream_by_index(cdr_store.rtp_rows_indexes[child_index])->id.sport.getPort());
					column_index = 3;
					return(true);
				}
				if(*column == "dport") {
					*value = cEvalFormula::sValue(rtp_stream_by_index(cdr_store.rtp_rows_indexes[child_index])->id.dport.getPort());
					column_index = 4;
					return(true);
				}
				if(*column == "received") {
					*value = cEvalFormula::sValue(rtp_stream_by_index(cdr_store.rtp_rows_indexes[child_index])->received_());
					column_index = 5;
					return(true);
				}
				break;
			case _t_cdr_sdp:
				if(*column == "ip") {
					*value = cEvalFormula::sValue(cdr_store.sdp_rows_list[child_index].ip_port.ip);
					column_index = 1;
					return(true);
				}
				if(*column == "port") {
					*value = cEvalFormula::sValue(cdr_store.sdp_rows_list[child_index].ip_port.port);
					column_index = 2;
					return(true);
				}
				if(*column == "is_caller") {
					*value = cEvalFormula::sValue(cdr_store.sdp_rows_list[child_index].is_caller);
					column_index = 3;
					return(true);
				}
				break;
			case _t_cdr_text_data:
				break;
			case _t_cdr_conference:
				break;
			}
			if(column_index && ord) {
				ord->u.s.child_table = child_table_enum;
				ord->u.s.child_index = child_index;
				ord->u.s.column = column_index;
			}
		}
	}
	if(*column == "id" && (table->empty() || *table == "cdr")) {
		*value = cEvalFormula::sValue(1);
		value->v_id = true;
		if(ord) {
			ord->u.s.column = 1;
		}
		return(true);
	}
	if(*column == "lastsipresponse") {
		*value = cEvalFormula::sValue(branch_main()->lastSIPresponse);
		if(ord) {
			ord->u.s.column = 2;
		}
		return(true);
	} else if(*column == "reason") {
		*value = cEvalFormula::sValue(table->find("sip") != string::npos ? branch_main()->reason_sip_text : branch_main()->reason_q850_text);
		if(ord) {
			ord->u.s.column = table->find("sip") != string::npos ? 3 : 4;
		}
		return(true);
	} else if(*column == "ua") {
		*value = cEvalFormula::sValue(table->find("a_ua") != string::npos ?
					       (cdr_result.saved_data ? cdr_result.saved_data->a_ua : get_a_ua(branch_main())) :
					       (cdr_result.saved_data ? cdr_result.saved_data->b_ua : get_b_ua(branch_main())));
		if(ord) {
			ord->u.s.column = table->find("a_ua") != string::npos ? 5 : 6;
		}
		return(true);
	}
	if(!table_enum) {
		table_enum = getDbTableEnumIndex(table);
	}
	int indexField = 0;
	if(table_enum == _t_cdr) {
		field = this->cdr_store.cdr.getField(*column, &indexField);
	} else if(table_enum == _t_cdr_next) {
		field = this->cdr_store.cdr_next.getField(*column, &indexField);
	} else if(table_enum > _t_cdr_next && table_enum < _t_cdr_next_end) {
		int ch_index = table_enum - _t_cdr_next;
		if(ch_index > 0 && ch_index <= CDR_NEXT_MAX) {
			field = this->cdr_store.cdr_next_ch[ch_index - 1].getField(*column, &indexField);
		}
	} else if(table_enum == _t_cdr_country_code) {
		field = this->cdr_store.cdr_country_code.getField(*column, &indexField);
	}
	if(!field) {
		field = this->cdr_store.cdr.getField(*column, &indexField);
		if(field) {
			table_enum = _t_cdr;
		} else {
			field = this->cdr_store.cdr_next.getField(*column, &indexField);
			if(field) {
				table_enum = _t_cdr_next;
			} else {
				for(unsigned i = 0; i < CDR_NEXT_MAX; i++) {
					field = this->cdr_store.cdr_next_ch[i].getField(*column, &indexField);
					if(field) {
						table_enum = _t_cdr_next + i + 1;
						break;
					}
				}
			}
		}
		if(!field) {
			field = this->cdr_store.cdr_country_code.getField(*column, &indexField);
			if(field) {
				table_enum = _t_cdr_country_code;
			}
		}
	}
	if(field) {
		value->setFromField(field);
		if(ord) {
			ord->u.s.table = table_enum;
			ord->u.s.column = indexField + 1;
		}
		return(true);
	} else {
		value->null();
	}
	return(false);
}

bool Call::sqlFormulaOperandReplace(cDbTablesContent *tablesContent,
				    cEvalFormula::sValue *value, string *table, string *column, void *callData, 
				    string *child_table, unsigned child_index, cEvalFormula::sOperandReplaceData *ord) {
	int table_enum = 0;
	int child_table_enum = 0;
	sDbString *column_str = NULL;
	if(child_table) {
		if(*column == "cdr_id" || *column == "id") {
			*value = cEvalFormula::sValue(1);
			value->v_id = true;
			if(ord) {
				ord->u.s.column = 1;
			}
			return(true);
		}
 		child_table_enum = getDbTableEnumIndex(child_table);
		if(child_table_enum >= _t_cdr_next && child_table_enum < _t_cdr_next_end) {
			table = child_table;
			table_enum = child_table_enum;
		}
	}
	if(*column == "id" && (table->empty() || *table == "cdr")) {
		*value = cEvalFormula::sValue(1);
		value->v_id = true;
		if(ord) {
			ord->u.s.column = 1;
		}
		return(true);
	}
	unsigned table_enum_subst = 0;
	string column_subst;
	if(*column == "lastsipresponse") {
		if(child_table_enum) {
			table_enum_subst = child_table_enum;
			column_subst = "SIPresponse_id";
		} else {
			table_enum_subst = _t_cdr;
			column_subst = "lastSIPresponse_id";
		}
	} else if(*column == "request") {
		if(child_table_enum) {
			table_enum_subst = child_table_enum;
			column_subst = "SIPrequest_id";
		}
	} else if(*column == "reason") {
		table_enum_subst = _t_cdr;
		column_subst = table->find("sip") != string::npos ? "reason_sip_id" : "reason_q850_id";
	} else if(*column == "ua") {
		table_enum_subst = _t_cdr;
		column_subst = table->find("a_ua") != string::npos ? "a_ua_id" : "b_ua_id";
	} else if(child_table_enum) {
		table_enum_subst = child_table_enum;
	}
	int columnIndex = 0;
	if(table_enum_subst) {
		column_str = tablesContent->findColumn(table_enum_subst, !column_subst.empty() ? column_subst.c_str() : column->c_str(), child_index, &columnIndex);
	} else {
		if(!table_enum) {
			table_enum = getDbTableEnumIndex(table);
		}
		column_str = tablesContent->findColumn(table_enum, column->c_str(), child_index, &columnIndex);
		if(!column_str) {
			column_str = tablesContent->findColumn(_t_cdr, column->c_str(), child_index, &columnIndex);
			if(column_str) {
				table_enum = _t_cdr;
			} else {
				column_str = tablesContent->findColumn(_t_cdr_next, column->c_str(), child_index, &columnIndex);
				if(column_str) {
					table_enum = _t_cdr_next;
				} else {
					for(unsigned i = 0; i < CDR_NEXT_MAX; i++) {
						column_str = tablesContent->findColumn(_t_cdr_next + i + 1, column->c_str(), child_index, &columnIndex);
						if(column_str) {
							table_enum = _t_cdr_next + i + 1;
							break;
						}
					}
				}
			}
			if(!column_str) {
				column_str = tablesContent->findColumn(_t_cdr_country_code, column->c_str(), child_index, &columnIndex);
				if(column_str) {
					table_enum = _t_cdr_country_code;
				}
			}
		}
	}
	if(column_str) {
		value->setFromDbString(column_str);
	} else {
		value->v_type = cEvalFormula::_v_int;
		value->v._int = 0;
		value->v_null = true;
	}
	if(ord) {
		ord->u.s.table = table_enum;
		ord->u.s.column = columnIndex + 1;
		ord->u.s.child_table = child_table_enum;
		ord->u.s.child_index = child_index;
	}
	return(true);
}

int Call::sqlChildTableSize(string *child_table, void */*_callData*/) {
	//sChartsCacheCallData *callData = (sChartsCacheCallData*)_callData;
	int enumTable = getDbTableEnumIndex(child_table);
	if(enumTable < _t_cdr_next_end) {
		return(1);
	} else {
		switch(enumTable) {
		case _t_cdr_proxy:
			return(branch_main()->proxies_size());
		case _t_cdr_sipresp:
			return(branch_main()->SIPresponse_size());
		case _t_cdr_siphistory:
			return(branch_main()->SIPhistory_size());
		case _t_cdr_rtp:
			return(cdr_store.rtp_rows_count);
		case _t_cdr_sdp:
			return(cdr_store.sdp_rows_list.size());
		case _t_cdr_text_data:
			return(txt_store.data.size());
		case _t_cdr_conference:
			return(merge.conference_legs.size());
		}
	}
	return(-1);
}

int Call::detectCallerdByLabelInXml(const char *label) {
	int rslt = -1;
	txt_lock();
	for(list<sTxt>::iterator iter = txt_store.list_txt.begin(); iter != txt_store.list_txt.end(); iter++) {
		if(iter->type == txt_type_sdp_xml) {
			map<string, string> streams; // label -> stream_id
			map<string, string> participantstreamassoc; // stream_id -> participant_id
			vector<dstring> participants; // participant_id, stream_id
			list<string> streams_br;
			if(!getbranch_xml("stream", iter->txt.c_str(), &streams_br)) {
				continue;
			}
			for(list<string>::iterator iter = streams_br.begin(); iter != streams_br.end(); iter++) {
				string stream_id = gettag_xml("stream_id", iter->c_str());
				if(stream_id.empty()) {
					stream_id = gettag_xml("id", iter->c_str());
				}
				string label = getvalue_xml("label", iter->c_str());
				if(!stream_id.empty() && !label.empty()) {
					streams[label] = stream_id;
				}
			}
			list<string> participantstreamassoc_br;
			if(getbranch_xml("participantstreamassoc", iter->txt.c_str(), &participantstreamassoc_br)) {
				for(list<string>::iterator iter = participantstreamassoc_br.begin(); iter != participantstreamassoc_br.end(); iter++) {
					string participant_id = gettag_xml("participant_id", iter->c_str());
					string stream_id = getvalue_xml("send", iter->c_str());
					if(!participant_id.empty() && !stream_id.empty()) {
						participantstreamassoc[stream_id] = participant_id;
					}
				}
			}
			list<string> participants_br;
			if(!getbranch_xml("participant", iter->txt.c_str(), &participants_br)) {
				continue;
			}
			for(list<string>::iterator iter = participants_br.begin(); iter != participants_br.end(); iter++) {
				string participant_id;
				string stream_id;
				participant_id = gettag_xml("participant_id", iter->c_str());
				if(participant_id.empty()) {
					participant_id = gettag_xml("id", iter->c_str());
				}
				if(!participant_id.empty()) {
					stream_id = getvalue_xml("send", iter->c_str());
					participants.push_back(dstring(participant_id, stream_id));
				}
			}
			string stream_id = streams[label];
			if(stream_id.empty()) {
				continue;
			}
			string participant_id = participantstreamassoc[stream_id];
			for(unsigned participant_i = 0; participant_i < participants.size(); participant_i++) {
				if(participants[participant_i][0] == participant_id ||
				   participants[participant_i][1] == stream_id) {
					rslt = participant_i == 0 ? 0 : 1;
					break;
				}
			}
			if(rslt >= 0) {
				break;
			}
		}
	}
	txt_unlock();
	return(rslt);
}

unsigned Call::rtp_streams_size() {
	return(cdr_store.rtp_rows_count > 0 ? cdr_store.rtp_rows_count :
	       qos.ipfix.size() > 0 && opt_ipfix_qos_fill_rtp_streams ? qos.ipfix.size() : 0);
}

bool Call::getRtpStreamData(unsigned index, sSavedData::sRtpStream *stream) {
	if(!cdr_store.rtp_rows_count) {
		if(index >= qos.ipfix.size() || !opt_ipfix_qos_fill_rtp_streams) {
			return(false);
		}
		stream->src = vmIPport(qos.ipfix[index].SrcIP, qos.ipfix[index].SrcPort);
		stream->dst = vmIPport(qos.ipfix[index].DstIP, qos.ipfix[index].DstPort);
		stream->received = qos.ipfix[index].RtpPackets > 0 ?
				    LIMIT_MEDIUMINT_UNSIGNED(qos.ipfix[index].RtpPackets + 2) :
				    -1;
		stream->rtp_ptime = 0;
		stream->sdp_ptime = 0;
		stream->is_caller = false;
		stream->in_multiple_calls = false;
		stream->flags_null = true;
		return(true);
	}
	RTP *rtp_i = rtp_rows_stream_by_index(index);
	if(!rtp_i) {
		return(false);
	}
	int codec = rtp_i->first_codec_();
	stream->flags_null = false;
	stream->src = vmIPport(rtp_i->id.saddr, rtp_i->id.sport);
	stream->dst = vmIPport(rtp_i->id.daddr, rtp_i->id.dport);
	stream->received = rtp_i->received_() > 0 || codec < 0 ?
			    LIMIT_MEDIUMINT_UNSIGNED(rtp_i->received_() + (codec >= 0 ? 2 : 0)) :
			    -1;
	stream->is_caller = rtp_i->id.iscaller;
	#if not EXPERIMENTAL_LITE_RTP_MOD
	stream->rtp_ptime = LIMIT_TINYINT_UNSIGNED(round(rtp_i->media.avg_ptime));
	stream->sdp_ptime = LIMIT_TINYINT_UNSIGNED(rtp_i->sdp.ptime);
	stream->in_multiple_calls = rtp_i->link.stream_in_multiple_calls;
	#else
	stream->rtp_ptime = 0;
	stream->sdp_ptime = 0;
	stream->in_multiple_calls = false;
	#endif
	return(true);
}

unsigned Call::sdp_rows_size() {
	return(opt_save_sdp_ipport ? cdr_store.sdp_rows_list.size() : 0);
}

void Call::selectRtpAB() {
	if(!rtp_size()) {
		return;
	}
	classifyMediaLegs();
	if(sverb.rtp_streams) {
		cout << "call " << id.call_id << endl;
		for(int i = 0; i < rtp_size(); i++) { RTP *rtp_i = rtp_stream_by_index(i);
			cout << "RTP stream: " 
			     << hex << rtp_i->id.ssrc << dec << " : "
			     << rtp_i->id.saddr.getString() << " -> "
			     << rtp_i->id.daddr.getString() << " /"
			     << " iscaller: " << rtp_i->id.iscaller << " " 
			     #if not EXPERIMENTAL_LITE_RTP_MOD
			     << " packets received: " << rtp_i->s.received << " "
			     << " packets lost: " << rtp_i->s.lost << " "
			     << " ssrc index: " << rtp_i->sdp.ssrc_index << " "
			     << " ok_other_ip_side_by_sip: " << rtp_i->sdp.ok_other_ip_side_by_sip << " " 
			     << " payload: " << rtp_i->media.first_codec << " "
			     << " rtcp.counter_mos: " << rtp_i->rtcp_xr.counter_mos << " "
			     #endif
			     << endl;
		}
	}
	
	map<unsigned, unsigned> indexes;
	bool rtpab_ok = false;
	
	if(rtp_size() == 1) {
		if(rtp_stream_by_index(0)->allowed_for_ab()) {
			rtp.ab[rtp_stream_by_index(0)->id.iscaller ? 0 : 1] = rtp_stream_by_index(0);
			rtpab_ok = true;
		}
	} else if(rtp_size() == 2) {
		if(rtp_stream_by_index(0)->allowed_for_ab() &&
		   rtp_stream_by_index(1)->allowed_for_ab()) {
			if(rtp_stream_by_index(0)->id.iscaller != rtp_stream_by_index(1)->id.iscaller) {
				if(rtp_stream_by_index(0)->id.iscaller) {
					rtp.ab[0] = rtp_stream_by_index(0);
					rtp.ab[1] = rtp_stream_by_index(1);
				} else {
					rtp.ab[0] = rtp_stream_by_index(1);
					rtp.ab[1] = rtp_stream_by_index(0);
				}
				rtpab_ok = true;
			} else if(rtp_stream_by_index(0)->id.saddr == rtp_stream_by_index(1)->id.daddr &&
				  rtp_stream_by_index(1)->id.saddr == rtp_stream_by_index(0)->id.daddr) {
				rtp.ab[0] = rtp_stream_by_index(0);
				rtp.ab[1] = rtp_stream_by_index(1);
				rtp.ab[1]->id.iscaller = !rtp.ab[0]->id.iscaller;
				rtpab_ok = true;
			}
		}
	}
	
	int rtp_size_reduct = rtp_size();
	if(!rtpab_ok) {
		// init indexex
		int j = 0;
		for(int i = 0; i < rtp_size(); i++) {
			if(rtp_stream_by_index(i)->allowed_for_ab()) {
				indexes[j++] = i;
			}
		}
		rtp_size_reduct = j;
		// bubble sort
		for(int i = 0; i < rtp_size_reduct - 1; i++) {
			for(int j = 0; j < rtp_size_reduct - i - 1; j++) {
				if((rtp_stream_by_index(indexes[j + 1])->received_() + rtp_stream_by_index(indexes[j + 1])->lost_()) > (rtp_stream_by_index(indexes[j])->received_() + rtp_stream_by_index(indexes[j])->lost_())) {
					int tmp = indexes[j];
					indexes[j] = indexes[j + 1];
					indexes[j + 1] = tmp;
				}
			}
		}
		if(rtp_size_reduct > 2 &&
		   ((rtp_stream_by_index(indexes[2])->received_() + rtp_stream_by_index(indexes[2])->lost_()) == 0 ||
		    (rtp_stream_by_index(indexes[1])->received_() + rtp_stream_by_index(indexes[1])->lost_()) / (rtp_stream_by_index(indexes[2])->received_() + rtp_stream_by_index(indexes[2])->lost_()) > 10) &&
		   rtp_stream_by_index(indexes[0])->first_codec_() >= 0 && rtp_stream_by_index(indexes[1])->first_codec_() >= 0) {
			if(rtp_stream_by_index(indexes[0])->id.iscaller != rtp_stream_by_index(indexes[1])->id.iscaller) {
				if(rtp_stream_by_index(indexes[0])->id.iscaller) {
					rtp.ab[0] = rtp_stream_by_index(indexes[0]);
					rtp.ab[1] = rtp_stream_by_index(indexes[1]);
				} else {
					rtp.ab[0] = rtp_stream_by_index(indexes[1]);
					rtp.ab[1] = rtp_stream_by_index(indexes[0]);
				}
				rtpab_ok = true;
			} else if(rtp_stream_by_index(indexes[0])->id.saddr == rtp_stream_by_index(indexes[1])->id.daddr &&
				  rtp_stream_by_index(indexes[1])->id.saddr == rtp_stream_by_index(indexes[0])->id.daddr) {
				rtp.ab[0] = rtp_stream_by_index(indexes[0]);
				rtp.ab[1] = rtp_stream_by_index(indexes[1]);
				rtp.ab[1]->id.iscaller = !rtp.ab[0]->id.iscaller;
				rtpab_ok = true;
			}
		}
	}
	
	if(!rtpab_ok && opt_rtpip_find_endpoints) {
		selectRtpAB_by_legs(&rtpab_ok);
	}
	if(!rtpab_ok) {
		if(opt_rtpip_find_endpoints) {
			for(int i = 0; i < 2; i++) {
				bool _iscaller = i == 0 ? 1 : 0;
				map<unsigned, bool> skip_stream;
				unsigned count_streams = 0;
				for(int j = 0; j < rtp_size_reduct; j++) {
					if(rtp_stream_by_index(indexes[j])->id.iscaller == _iscaller && 
					   rtp_stream_by_index(indexes[j])->id.saddr != rtp_stream_by_index(indexes[j])->id.daddr) {
						++count_streams;
						for(int k = 0; k < rtp_size_reduct; k++) {
							if(k != j &&
							   rtp_stream_by_index(indexes[k])->id.iscaller == _iscaller &&
							   rtp_stream_by_index(indexes[k])->id.saddr != rtp_stream_by_index(indexes[k])->id.daddr &&
							   rtp_stream_by_index(indexes[k])->id.daddr == rtp_stream_by_index(indexes[j])->id.saddr) {
								skip_stream[indexes[j]] = true;
								if(sverb.process_rtp || sverb.read_rtp || sverb.rtp_streams) {
									cout << "RTP - stream over proxy: " 
									     << hex << rtp_stream_by_index(indexes[j])->id.ssrc << dec << " : "
									     << rtp_stream_by_index(indexes[j])->id.saddr.getString() << " -> "
									     << rtp_stream_by_index(indexes[j])->id.daddr.getString() << " /"
									     << " iscaller: " << rtp_stream_by_index(indexes[j])->id.iscaller << " " 
									     << " packets received: " << rtp_stream_by_index(indexes[j])->received_() << " "
									     << " packets lost: " << rtp_stream_by_index(indexes[j])->lost_() << " "
									     #if not EXPERIMENTAL_LITE_RTP_MOD
									     << " ssrc index: " << rtp_stream_by_index(indexes[j])->sdp.ssrc_index << " "
									     << " ok_other_ip_side_by_sip: " << rtp_stream_by_index(indexes[j])->sdp.ok_other_ip_side_by_sip << " " 
									     << " payload: " << rtp_stream_by_index(indexes[j])->media.first_codec << " "
									     << " rtcp.counter_mos: " << rtp_stream_by_index(indexes[j])->rtcp_xr.counter_mos << " "
									     #endif
									     << endl;
								}
								break;
							}
						}
					}
				}
				if(skip_stream.size()) {
					if(skip_stream.size() < count_streams) {
						int _rtp_size_reduct = 0;
						for(int i = 0; i < rtp_size_reduct; i++) {
							if(!skip_stream[indexes[i]]) {
								indexes[_rtp_size_reduct++] = indexes[i];
							}
						}
						rtp_size_reduct = _rtp_size_reduct;
					} else {
						if(sverb.process_rtp || sverb.read_rtp || sverb.rtp_streams) {
							cout << "RTP - suppress skip streams over proxy (LOOP)" 
							     << " iscaller: " << _iscaller
							     << " skip streams: " << skip_stream.size()
							     << " count streams: " << count_streams
							     << endl;
						}
					}
				}
			}
		}
	 
		// find first caller and first called
		bool rtpab_ok[2] = {false, false};
		bool pass_rtpab_simple = typeIs(MGCP) ||
					 (typeIs(SKINNY_NEW) ? opt_rtpfromsdp_onlysip_skinny : opt_rtpfromsdp_onlysip);
		if(!pass_rtpab_simple && typeIs(INVITE) && rtp_size_reduct >= 2) {
			if(rtp_size_reduct == 2) {
				if((rtp_stream_by_index(indexes[0])->id.iscaller + rtp_stream_by_index(indexes[1])->id.iscaller) == 1 &&
				   rtp_stream_by_index(indexes[0])->first_codec_() >= 0 && rtp_stream_by_index(indexes[1])->first_codec_() >= 0) {
					pass_rtpab_simple = true;
				}
			} else {
				vector<RTP*> callerStreams;
				vector<RTP*> calledStreams;
				for(int k = 0; k < rtp_size_reduct; k++) {
					if(rtp_stream_by_index(indexes[k])->id.iscaller) {
						callerStreams.push_back(rtp_stream_by_index(indexes[k]));
					} else {
						calledStreams.push_back(rtp_stream_by_index(indexes[k]));
					}
				}
				if((!callerStreams.size() ||
				    (callerStreams[0]->first_codec_() >= 0 &&
				     (callerStreams.size() < 2 || 
				      callerStreams[1]->received_() == 0 || 
				      (callerStreams[0]->received_() / callerStreams[1]->received_()) > 5))) &&
				   (!calledStreams.size() ||
				    (calledStreams[0]->first_codec_() >= 0 &&
				     (calledStreams.size() < 2 || 
				      calledStreams[1]->received_() == 0 ||
				      (calledStreams[0]->received_() / calledStreams[1]->received_()) > 5)))) {
					pass_rtpab_simple = true;
				}
			}
		}
		for(int pass_rtpab = 0; pass_rtpab < (pass_rtpab_simple ? 1 : 3); pass_rtpab++) {
			for(int k = 0; k < rtp_size_reduct; k++) {
				if(pass_rtpab == 0) {
					if(sverb.process_rtp || sverb.read_rtp || sverb.rtp_streams) {
						cout << "RTP - final stream: " 
						     << hex << rtp_stream_by_index(indexes[k])->id.ssrc << dec << " : "
						     << rtp_stream_by_index(indexes[k])->id.saddr.getString() << " -> "
						     << rtp_stream_by_index(indexes[k])->id.daddr.getString() << " /"
						     << " iscaller: " << rtp_stream_by_index(indexes[k])->id.iscaller << " " 
						     << " packets received: " << rtp_stream_by_index(indexes[k])->received_() << " "
						     << " packets lost: " << rtp_stream_by_index(indexes[k])->lost_() << " "
						     #if not EXPERIMENTAL_LITE_RTP_MOD
						     << " ssrc index: " << rtp_stream_by_index(indexes[k])->sdp.ssrc_index << " "
						     << " ok_other_ip_side_by_sip: " << rtp_stream_by_index(indexes[k])->sdp.ok_other_ip_side_by_sip << " " 
						     << " payload: " << rtp_stream_by_index(indexes[k])->media.first_codec << " "
						     << " rtcp.counter_mos: " << rtp_stream_by_index(indexes[k])->rtcp_xr.counter_mos << " "
						     << " ok_other_ip_side_by_sip: " << rtp_stream_by_index(indexes[k])->ok_other_ip_side_by_sip_() << " "
						     << " first_codec: " <<rtp_stream_by_index(indexes[k])->first_codec_() << " "
						     #endif
						     << endl;
					}
				}
				if(pass_rtpab_simple || rtp_stream_by_index(indexes[k])->ok_other_ip_side_by_sip_() || 
				   (pass_rtpab == 1 && rtp_stream_by_index(indexes[k])->first_codec_() >= 0) ||
				   pass_rtpab == 2) {
					if(!rtpab_ok[0] &&
					   rtp_stream_by_index(indexes[k])->id.iscaller && 
					   (!rtp.ab[0] || rtp_stream_by_index(indexes[k])->received_() > rtp.ab[0]->received_())) {
						rtp.ab[0] = rtp_stream_by_index(indexes[k]);
					}
					if(!rtpab_ok[1] &&
					   !rtp_stream_by_index(indexes[k])->id.iscaller && 
					   (!rtp.ab[1] || rtp_stream_by_index(indexes[k])->received_() > rtp.ab[1]->received_())) {
						rtp.ab[1] = rtp_stream_by_index(indexes[k]);
					}
				}
			}
			if(!pass_rtpab_simple && pass_rtpab == 0) {
				if(rtp.ab[0]) {
					rtpab_ok[0] = true;
				}
				if(rtp.ab[1]) {
					rtpab_ok[1] = true;
				}
				if(rtpab_ok[0] && rtpab_ok[1]) {
					break;
				}
			}
		}
	}
	
	if(sverb.rtp_streams) {
		for(int k = 0; k < 2; k++) {
			if(rtp.ab[k]) {
				cout << "RTP - select stream: " 
				     << hex << rtp.ab[k]->id.ssrc << dec << " : "
				     << rtp.ab[k]->id.saddr.getString() << " -> "
				     << rtp.ab[k]->id.daddr.getString() << " /"
				     << " iscaller: " << rtp.ab[k]->id.iscaller << " "
				     << " packets received: " << rtp.ab[k]->received_() << " "
				     << " packets lost: " << rtp.ab[k]->lost_() << " "
				     #if not EXPERIMENTAL_LITE_RTP_MOD
				     << " ssrc index: " << rtp.ab[k]->sdp.ssrc_index << " "
				     << " ok_other_ip_side_by_sip: " << rtp.ab[k]->sdp.ok_other_ip_side_by_sip << " " 
				     << " payload: " << rtp.ab[k]->media.first_codec << " "
				     << " rtcp.counter_mos: " << rtp.ab[k]->rtcp_xr.counter_mos << " "
				     #endif
				     << endl;
			}
		}
	}
}

void Call::selectRtpAB_by_legs(bool *rtpab_ok) {
	CallBranch *c_branch = branch_main();
	classifyMediaLegs();
	unsigned legs_count = sip_aux.media_legs.size();
	if(!legs_count) {
		return;
	}
	vector<RTP*> best_caller(legs_count, (RTP*)NULL);
	vector<RTP*> best_called(legs_count, (RTP*)NULL);
	for(int i = 0; i < rtp_size(); i++) {
		RTP *rtp_i = rtp_stream_by_index(i);
		if(!rtp_i->allowed_for_ab()) {
			continue;
		}
		int leg = rtp_i->link.leg_index;
		if(leg < 0 || leg >= (int)legs_count) {
			continue;
		}
		RTP **best = rtp_i->id.iscaller ? &best_caller[leg] : &best_called[leg];
		if(!*best || selectRtpAB_better_candidate(rtp_i, *best)) {
			*best = rtp_i;
		}
	}
	if(opt_rtpip_find_endpoints == 2) {
		int sel = -1;
		bool sel_has_sipcaller = false;
		u_int64_t sel_received = 0;
		for(unsigned l = 0; l < legs_count; l++) {
			if(!best_caller[l] || !best_called[l]) {
				continue;
			}
			bool has_sipcaller = sip_aux.media_legs[l].sip_addr_a == c_branch->saddr ||
					     sip_aux.media_legs[l].sip_addr_b == c_branch->saddr;
			u_int64_t received = (u_int64_t)best_caller[l]->received_() + best_called[l]->received_();
			if(sel < 0 ||
			   (has_sipcaller && !sel_has_sipcaller) ||
			   (has_sipcaller == sel_has_sipcaller && received > sel_received)) {
				sel = l;
				sel_has_sipcaller = has_sipcaller;
				sel_received = received;
			}
		}
		if(sel >= 0) {
			rtp.ab[0] = best_caller[sel];
			rtp.ab[1] = best_called[sel];
			*rtpab_ok = true;
		}
	} else {
		RTP *a_cand = NULL;
		RTP *b_cand = NULL;
		for(unsigned l = 0; l < legs_count; l++) {
			if(best_caller[l] &&
			   (sip_aux.media_legs[l].sip_addr_a == c_branch->saddr ||
			    sip_aux.media_legs[l].sip_addr_b == c_branch->saddr)) {
				a_cand = best_caller[l];
				break;
			}
		}
		if(!a_cand) {
			for(unsigned l = 0; l < legs_count; l++) {
				if(best_caller[l]) {
					a_cand = best_caller[l];
					break;
				}
			}
		}
		for(unsigned l = 0; l < legs_count; l++) {
			if(!best_called[l]) {
				continue;
			}
			bool has_saddr = sip_aux.media_legs[l].sip_addr_a == c_branch->saddr ||
					 sip_aux.media_legs[l].sip_addr_b == c_branch->saddr;
			bool has_daddr = sip_aux.media_legs[l].sip_addr_a == c_branch->daddr ||
					 sip_aux.media_legs[l].sip_addr_b == c_branch->daddr;
			if(has_daddr && !has_saddr) {
				b_cand = best_called[l];
			}
		}
		if(!b_cand) {
			for(unsigned l = 0; l < legs_count; l++) {
				if(best_called[l] &&
				   sip_aux.media_legs[l].sip_addr_a != c_branch->saddr &&
				   sip_aux.media_legs[l].sip_addr_b != c_branch->saddr) {
					b_cand = best_called[l];
				}
			}
		}
		if(!b_cand) {
			for(unsigned l = 0; l < legs_count; l++) {
				if(best_called[l]) {
					b_cand = best_called[l];
				}
			}
		}
		if(a_cand && b_cand) {
			rtp.ab[0] = a_cand;
			rtp.ab[1] = b_cand;
			*rtpab_ok = true;
		}
	}
	if(*rtpab_ok && (sverb.process_rtp || sverb.read_rtp || sverb.rtp_streams)) {
		cout << "RTP - select by legs (" << (opt_rtpip_find_endpoints == 2 ? "leg" : "endpoints") << " mode)" << endl;
	}
}

bool Call::selectRtpAB_better_candidate(RTP *cand, RTP *best) {
	if(cand->ok_other_ip_side_by_sip_() != best->ok_other_ip_side_by_sip_()) {
		return(cand->ok_other_ip_side_by_sip_());
	}
	if((cand->first_codec_() >= 0) != (best->first_codec_() >= 0)) {
		return(cand->first_codec_() >= 0);
	}
	return(cand->received_() > best->received_());
}

void Call::classifyMediaLegs() {
	if(sip_aux.media_legs_classified) {
		return;
	}
	sip_aux.media_legs_classified = true;
	sip_aux.media_legs.clear();
	vector<sMediaLegGroup> groups;
	for(int i = 0; i < rtp_size(); i++) {
		RTP *rtp_i = rtp_stream_by_index(i);
		rtp_i->link.leg_index = -1;
		u_int16_t p_lo = MIN(rtp_i->id.sport.getPort(), rtp_i->id.dport.getPort());
		u_int16_t p_hi = MAX(rtp_i->id.sport.getPort(), rtp_i->id.dport.getPort());
		int g = -1;
		for(unsigned k = 0; k < groups.size(); k++) {
			u_int16_t g_lo = MIN(groups[k].port_a.getPort(), groups[k].port_b.getPort());
			u_int16_t g_hi = MAX(groups[k].port_a.getPort(), groups[k].port_b.getPort());
			if(g_lo == p_lo && g_hi == p_hi) {
				g = k;
				break;
			}
		}
		if(g < 0) {
			sMediaLegGroup new_group;
			new_group.port_a = rtp_i->id.sport;
			new_group.port_b = rtp_i->id.dport;
			groups.push_back(new_group);
			g = groups.size() - 1;
		}
		sMediaLegGroup *gr = &groups[g];
		if(gr->port_a.getPort() != gr->port_b.getPort()) {
			if(rtp_i->id.sport == gr->port_a) {
				gr->addAddr(true, rtp_i->id.saddr);
				gr->addAddr(false, rtp_i->id.daddr);
			} else {
				gr->addAddr(false, rtp_i->id.saddr);
				gr->addAddr(true, rtp_i->id.daddr);
			}
		} else {
			if(gr->addrContains(false, rtp_i->id.saddr)) {
				gr->addAddr(false, rtp_i->id.saddr);
				gr->addAddr(true, rtp_i->id.daddr);
			} else {
				gr->addAddr(true, rtp_i->id.saddr);
				gr->addAddr(false, rtp_i->id.daddr);
			}
		}
		gr->streams.push_back(i);
	}
	int legs_count = 0;
	for(unsigned k = 0; k < groups.size(); k++) {
		if(groups[k].final_leg >= 0) {
			continue;
		}
		groups[k].final_leg = legs_count;
		for(unsigned m = k + 1; m < groups.size(); m++) {
			if(groups[m].final_leg >= 0) {
				continue;
			}
			if((groups[k].addrsOverlap(true, &groups[m], true) &&
			    groups[k].addrsOverlap(false, &groups[m], false)) ||
			   (groups[k].addrsOverlap(true, &groups[m], false) &&
			    groups[k].addrsOverlap(false, &groups[m], true))) {
				groups[m].final_leg = legs_count;
			}
		}
		++legs_count;
	}
	sip_aux.media_legs.resize(legs_count);
	for(unsigned k = 0; k < groups.size(); k++) {
		sMediaLeg *ml = &sip_aux.media_legs[groups[k].final_leg];
		if(!ml->addr_a.size() && !ml->addr_b.size()) {
			ml->port_a = groups[k].port_a;
			ml->port_b = groups[k].port_b;
		}
		for(unsigned i = 0; i < groups[k].addr_a.size(); i++) {
			ml->addAddr(true, groups[k].addr_a[i]);
		}
		for(unsigned i = 0; i < groups[k].addr_b.size(); i++) {
			ml->addAddr(false, groups[k].addr_b[i]);
		}
		for(unsigned i = 0; i < groups[k].streams.size(); i++) {
			rtp_stream_by_index(groups[k].streams[i])->link.leg_index = groups[k].final_leg;
		}
	}
	vector<vector<sMediaLegViewKey> > leg_views;
	leg_views.resize(sip_aux.media_legs.size());
	for(int i = 0; i < rtp_size(); i++) {
		RTP *rtp_i = rtp_stream_by_index(i);
		rtp_i->link.leg_view_index = -1;
		if(rtp_i->link.leg_index < 0) {
			continue;
		}
		sMediaLegViewKey view;
		if(rtp_i->id.saddr < rtp_i->id.daddr ||
		   (rtp_i->id.saddr == rtp_i->id.daddr && rtp_i->id.sport.getPort() < rtp_i->id.dport.getPort())) {
			view.addr_1 = rtp_i->id.saddr;
			view.port_1 = rtp_i->id.sport;
			view.addr_2 = rtp_i->id.daddr;
			view.port_2 = rtp_i->id.dport;
		} else {
			view.addr_1 = rtp_i->id.daddr;
			view.port_1 = rtp_i->id.dport;
			view.addr_2 = rtp_i->id.saddr;
			view.port_2 = rtp_i->id.sport;
		}
		vector<sMediaLegViewKey> *views = &leg_views[rtp_i->link.leg_index];
		int v = -1;
		for(unsigned k = 0; k < views->size(); k++) {
			if((*views)[k].addr_1 == view.addr_1 && (*views)[k].port_1 == view.port_1 &&
			   (*views)[k].addr_2 == view.addr_2 && (*views)[k].port_2 == view.port_2) {
				v = k;
				break;
			}
		}
		if(v < 0) {
			v = views->size();
			views->push_back(view);
		}
		rtp_i->link.leg_view_index = v;
	}
	CallBranch *c_branch = branch_main();
	for(int i = 0; i < c_branch->ipport_n; i++) {
		c_branch->ip_port[i].leg_index = -1;
		for(int pass = 0; pass < 2 && c_branch->ip_port[i].leg_index < 0; pass++) {
			int leg = -1;
			bool side_a = false;
			int count = 0;
			vector<int> seen_legs;
			for(unsigned k = 0; k < groups.size(); k++) {
				bool match_a = groups[k].port_a == c_branch->ip_port[i].port &&
					       (pass == 1 || groups[k].addrContains(true, c_branch->ip_port[i].addr));
				bool match_b = groups[k].port_b == c_branch->ip_port[i].port &&
					       (pass == 1 || groups[k].addrContains(false, c_branch->ip_port[i].addr));
				if(match_a || match_b) {
					bool seen = false;
					for(unsigned s = 0; s < seen_legs.size(); s++) {
						if(seen_legs[s] == groups[k].final_leg) {
							seen = true;
							break;
						}
					}
					if(!seen) {
						seen_legs.push_back(groups[k].final_leg);
						leg = groups[k].final_leg;
						side_a = match_a;
						++count;
					}
				}
			}
			if(count == 1) {
				c_branch->ip_port[i].leg_index = LIMIT_TINYINT_SIGNED(leg);
				if(side_a) {
					if(!sip_aux.media_legs[leg].sip_addr_a.isSet()) {
						sip_aux.media_legs[leg].sip_addr_a = c_branch->ip_port[i].sip_src_addr;
					}
				} else {
					if(!sip_aux.media_legs[leg].sip_addr_b.isSet()) {
						sip_aux.media_legs[leg].sip_addr_b = c_branch->ip_port[i].sip_src_addr;
					}
				}
			}
		}
	}
	if(sverb.rtp_streams) {
		for(unsigned l = 0; l < sip_aux.media_legs.size(); l++) {
			cout << "media leg " << l << " : port " << sip_aux.media_legs[l].port_a.getString() << " <-> " << sip_aux.media_legs[l].port_b.getString() << " addr";
			for(unsigned i = 0; i < sip_aux.media_legs[l].addr_a.size(); i++) {
				cout << (i ? "," : " ") << sip_aux.media_legs[l].addr_a[i].getString();
			}
			cout << " <->";
			for(unsigned i = 0; i < sip_aux.media_legs[l].addr_b.size(); i++) {
				cout << (i ? "," : " ") << sip_aux.media_legs[l].addr_b[i].getString();
			}
			cout << " sip " << sip_aux.media_legs[l].sip_addr_a.getString() << " <-> " << sip_aux.media_legs[l].sip_addr_b.getString() << endl;
		}
	}
}

volatile u_int64_t counter_calls_save_1;
volatile u_int64_t counter_calls_save_2;

int Call::rtp_stream_leg_index(RTP *rtp_i) {
	classifyMediaLegs();
	return(rtp_i->link.leg_index);
}

#if not EXPERIMENTAL_LITE_RTP_MOD
void Call::prepareDbRow_cdr_rtp_ext_stats(SqlDb_row &rtps, RTP *rtp_i) {
	if(existsColumns.cdr_rtp_leg) {
		int leg = rtp_stream_leg_index(rtp_i);
		rtps.add(leg >= 0 ? LIMIT_TINYINT_UNSIGNED(leg) : 0, "leg", leg < 0);
	}
	if(existsColumns.cdr_rtp_leg_view) {
		rtp_stream_leg_index(rtp_i);
		rtps.add(rtp_i->link.leg_view_index >= 0 ? LIMIT_TINYINT_UNSIGNED(rtp_i->link.leg_view_index) : 0, "leg_view", rtp_i->link.leg_view_index < 0);
	}
	if(existsColumns.cdr_rtp_ext_jitter) {
		rtps.add(LIMIT_MEDIUMINT_UNSIGNED((int)ceil(rtp_i->stats.avgjitter * 10)), "avgjitter_mult10");
		rtps.add(LIMIT_MEDIUMINT_UNSIGNED(rtp_i->stats.reordered), "reordered");
		rtps.add(LIMIT_MEDIUMINT_UNSIGNED((int)round((double)rtp_i->lost_() /
							(rtp_i->received_() + 2 + rtp_i->lost_()) * 100 * 1000)), "packet_loss_perc_mult1000");
		unsigned delay_sum = rtp_i->stats.d50 * 60 +
				     rtp_i->stats.d70 * 80 +
				     rtp_i->stats.d90 * 105 +
				     rtp_i->stats.d120 * 135 +
				     rtp_i->stats.d150 * 175 +
				     rtp_i->stats.d200 * 250 +
				     rtp_i->stats.d300 * 300;
		unsigned delay_cnt = rtp_i->stats.d50 +
				     rtp_i->stats.d70 +
				     rtp_i->stats.d90 +
				     rtp_i->stats.d120 +
				     rtp_i->stats.d150 +
				     rtp_i->stats.d200 +
				     rtp_i->stats.d300;
		unsigned delay_avg_mult100 = delay_cnt != 0 ? (unsigned)round((double)delay_sum / delay_cnt * 100) : 0;
		rtps.add(LIMIT_MEDIUMINT_UNSIGNED(delay_sum), "delay_sum");
		rtps.add(LIMIT_MEDIUMINT_UNSIGNED(delay_avg_mult100), "delay_avg_mult100");
		rtps.add(LIMIT_MEDIUMINT_UNSIGNED(delay_cnt), "delay_cnt");
		if(rtp_i->timing.last_packet_time_us) {
			rtps.add_duration((int64_t)((typeIs(MGCP) ? mgcp.last_connect_packet_time_us : timing.last_signal_packet_time_us) - rtp_i->timing.last_packet_time_us),
					  "last_rtp_from_end", existsColumns.cdr_rtp_ext_last_rtp_from_end_ms,
					  false, existsColumns.cdr_rtp_ext_last_rtp_from_end_ms ? 999999 : 32767);
		} else {
			rtps.add(0, "last_rtp_from_end", true);
		}
	}
	if(existsColumns.cdr_rtp_ext_sl_d) {
		for(int j = 1; j < 11; j++) {
			char str_j[3];
			snprintf(str_j, sizeof(str_j), "%d", j);
			rtps.add(LIMIT_MEDIUMINT_UNSIGNED(rtp_i->stats.slost[j]), string("sl") + str_j);
		}
		rtps.add(LIMIT_MEDIUMINT_UNSIGNED(rtp_i->stats.d50), "d50");
		rtps.add(LIMIT_MEDIUMINT_UNSIGNED(rtp_i->stats.d70), "d70");
		rtps.add(LIMIT_MEDIUMINT_UNSIGNED(rtp_i->stats.d90), "d90");
		rtps.add(LIMIT_MEDIUMINT_UNSIGNED(rtp_i->stats.d120), "d120");
		rtps.add(LIMIT_MEDIUMINT_UNSIGNED(rtp_i->stats.d150), "d150");
		rtps.add(LIMIT_MEDIUMINT_UNSIGNED(rtp_i->stats.d200), "d200");
		rtps.add(LIMIT_MEDIUMINT_UNSIGNED(rtp_i->stats.d300), "d300");
	}
	if(existsColumns.cdr_rtp_ext_mos) {
		bool mos_f1_ok = rtp_i->mos.f1_avg > 0;
		rtps.add(LIMIT_TINYINT_UNSIGNED(mos_f1_ok ? (int)round(rtp_i->mos.f1_avg) : 0), "mos_f1_mult10", !mos_f1_ok);
		bool mos_f1_min_ok = rtp_i->mos.f1_avg > 0 && rtp_i->mos.f1_min > 0 && rtp_i->mos.f1_min != (uint8_t)-1;
		rtps.add(LIMIT_TINYINT_UNSIGNED(mos_f1_min_ok ? rtp_i->mos.f1_min : 0), "mos_f1_min_mult10", !mos_f1_min_ok);
		bool mos_f2_ok = rtp_i->mos.f2_avg > 0;
		rtps.add(LIMIT_TINYINT_UNSIGNED(mos_f2_ok ? (int)round(rtp_i->mos.f2_avg) : 0), "mos_f2_mult10", !mos_f2_ok);
		bool mos_f2_min_ok = rtp_i->mos.f2_avg > 0 && rtp_i->mos.f2_min > 0 && rtp_i->mos.f2_min != (uint8_t)-1;
		rtps.add(LIMIT_TINYINT_UNSIGNED(mos_f2_min_ok ? rtp_i->mos.f2_min : 0), "mos_f2_min_mult10", !mos_f2_min_ok);
		bool mos_adapt_ok = rtp_i->mos.AD_avg > 0;
		rtps.add(LIMIT_TINYINT_UNSIGNED(mos_adapt_ok ? (int)round(rtp_i->mos.AD_avg) : 0), "mos_adapt_mult10", !mos_adapt_ok);
		bool mos_adapt_min_ok = rtp_i->mos.AD_avg > 0 && rtp_i->mos.AD_min > 0 && rtp_i->mos.AD_min != (uint8_t)-1;
		rtps.add(LIMIT_TINYINT_UNSIGNED(mos_adapt_min_ok ? rtp_i->mos.AD_min : 0), "mos_adapt_min_mult10", !mos_adapt_min_ok);
		bool mos_silence_valid = rtp_i->mos.Silence_min != (uint8_t)-1;
		int mos_silence_mult10 = mos_silence_valid ? (int)round(rtp_i->mos.Silence_avg) : 0;
		rtps.add(LIMIT_TINYINT_UNSIGNED(mos_silence_mult10 > 0 ? mos_silence_mult10 : 0), "mos_silence_mult10", !(mos_silence_valid && mos_silence_mult10 > 0));
		bool mos_silence_min_ok = mos_silence_valid && rtp_i->mos.Silence_min > 0;
		rtps.add(LIMIT_TINYINT_UNSIGNED(mos_silence_min_ok ? rtp_i->mos.Silence_min : 0), "mos_silence_min_mult10", !mos_silence_min_ok);
		bool mos_xr_valid = rtp_i->rtcp_xr.counter_mos > 0;
		int mos_xr_mult10 = mos_xr_valid ? (int)round(rtp_i->rtcp_xr.avgmos) : 0;
		rtps.add(LIMIT_TINYINT_UNSIGNED(mos_xr_mult10 > 0 ? mos_xr_mult10 : 0), "mos_xr_mult10", !(mos_xr_valid && mos_xr_mult10 > 0));
		bool mos_xr_min_ok = mos_xr_valid && rtp_i->rtcp_xr.minmos > 0;
		rtps.add(LIMIT_TINYINT_UNSIGNED(mos_xr_min_ok ? rtp_i->rtcp_xr.minmos : 0), "mos_xr_min_mult10", !mos_xr_min_ok);
	}
	if(existsColumns.cdr_rtp_ext_rtcp) {
		bool rtcp_ok = rtp_i->rtcp.counter != 0;
		rtps.add(rtcp_ok ? LIMIT_MEDIUMINT_SIGNED(rtp_i->rtcp.loss) : 0, "rtcp_loss", !rtcp_ok);
		rtps.add(rtcp_ok ? LIMIT_SMALLINT_UNSIGNED(rtp_i->rtcp.maxfr) : 0, "rtcp_maxfr", !rtcp_ok);
		rtps.add(rtcp_ok ? LIMIT_SMALLINT_UNSIGNED((int)round(rtp_i->rtcp.avgfr * 10)) : 0, "rtcp_avgfr_mult10", !rtcp_ok);
		int rtcp_maxjitter = 0;
		int rtcp_avgjitter_mult10 = 0;
		if(rtcp_ok) {
			rtcp_maxjitter = (int)round((double)rtp_i->rtcp.maxjitter / get_ticks_bycodec(rtp_i->media.first_codec));
			rtcp_avgjitter_mult10 = (int)round(rtp_i->rtcp.avgjitter / get_ticks_bycodec(rtp_i->media.first_codec) * 10);
			if(rtcp_maxjitter * 10 < rtcp_avgjitter_mult10) {
				++rtcp_maxjitter;
			}
		}
		rtps.add(LIMIT_SMALLINT_UNSIGNED(rtcp_maxjitter), "rtcp_maxjitter", !rtcp_ok);
		rtps.add(LIMIT_SMALLINT_UNSIGNED(rtcp_avgjitter_mult10), "rtcp_avgjitter_mult10", !rtcp_ok);
		bool rtd_rfc_ok = rtcp_ok && rtp_i->rtcp.rtd_rfc_count > 0;
		bool rtd_ws_ok = rtcp_ok && !rtd_rfc_ok && rtp_i->rtcp.rtd_ws_count > 0;
		rtps.add(rtd_rfc_ok ? LIMIT_SMALLINT_UNSIGNED(rtp_i->rtcp.rtd_rfc_max * 10) :
			 rtd_ws_ok ? LIMIT_SMALLINT_UNSIGNED(rtp_i->rtcp.rtd_ws_max * 10) : 0,
			 "rtcp_maxrtd_mult10", !rtd_rfc_ok && !rtd_ws_ok);
		rtps.add(rtd_rfc_ok ? LIMIT_SMALLINT_UNSIGNED(rtp_i->rtcp.rtd_rfc_sum * 10 / rtp_i->rtcp.rtd_rfc_count) :
			 rtd_ws_ok ? LIMIT_SMALLINT_UNSIGNED(rtp_i->rtcp.rtd_ws_sum * 10 / rtp_i->rtcp.rtd_ws_count) : 0,
			 "rtcp_avgrtd_mult10", !rtd_rfc_ok && !rtd_ws_ok);
		rtps.add(rtcp_ok ? rtp_i->rtcp.fraclost_pkt_counter : 0, "rtcp_fraclost_pktcount", !rtcp_ok);
	}
}
#endif

/* TODO: implement failover -> write INSERT into file */
int
Call::saveToDb(bool enableBatchIfPossible) {

	#if DEBUG_PACKET_COUNT
	extern volatile int __xc_callsave;
	extern void __fc(const char *type, const char *callid);
	__SYNC_INC(__xc_callsave);
	__fc("callsave", id.call_id.c_str());
	#endif
 
	if(sverb.disable_save_call) {
		return(0);
	}
	
	__SYNC_INC(counter_calls_save_1);
	
	CallBranch *c_branch = branch_main();
	
	if((flags & FLAG_SKIPCDR) ||
	   (c_branch->lastSIPresponseNum >= 0 && nocdr_rules.isSet() && nocdr_rules.check(this, c_branch))) {
		return(0);
	}
	
	if(srvcc_set) {
		if(merge.srvcc_flag == _srvcc_post && !opt_save_srvcc_cdr) {
			return(0);
		}
		if(merge.srvcc_flag == _srvcc_na) {
			srvcc_check_pre(c_branch);
		}
	}
	
	/*
	strcpy(this->caller, "ěščřžý");
	this->proxies.push_back(1);
	this->proxies.push_back(2);
	*/
 
	if(!sqlDbSaveCall) {
		sqlDbSaveCall = createSqlObject();
		sqlDbSaveCall->setEnableSqlStringInContent(true);
	}
	
	removeRTP_ifSetFlag();

	if((opt_cdronlyanswered and !timing.connect_time_us) or 
	   (opt_cdronlyrtp and !rtp_size())) {
		// skip this CDR 
		return 1;
	}
	
	__SYNC_INC(counter_calls_save_2);

	if(useChartsCacheInProcessCall()) {
		cdr_store.cdr.enableFieldsMap();
	}

	/* only needed to tune storage speed
	cdr.clear();
	cdr_next.clear();
	for(int i = 0; i < CDR_NEXT_MAX; i++) {
		cdr_next_ch[i].clear();
	}
	cdr_country_code.clear();
	*/
	
	adjustReason(c_branch);
	
	if(opt_only_cdr_next) {
		static u_int32_t last_id_cdr_next = 0;
		if(!last_id_cdr_next) {
			sqlDbSaveCall->query("select max(cdr_ID) from cdr_next");
			SqlDb_row rslt = sqlDbSaveCall->fetchRow();
			if(rslt) {
				last_id_cdr_next = atol(rslt[0].c_str());
			}
		}
		SqlDb_row cdr_next;
		cdr_next.add(++last_id_cdr_next, "cdr_ID");
		cdr_next.add(sqlEscapeString(fbasename), "fbasename");
		cdr_next.add_calldate(calltime_us(), "calldate", existsColumns.cdr_child_next_calldate_ms);
		if(enableBatchIfPossible && isSqlDriver("mysql")) {
			string query_str = MYSQL_ADD_QUERY_END(MYSQL_MAIN_INSERT + 
					   sqlDbSaveCall->insertQuery(sql_cdr_next_table, cdr_next));
			
			static unsigned int counterSqlStore = 0;
			sqlStore->query_lock(query_str.c_str(), 
					     STORE_PROC_ID_CDR,
					     opt_mysqlstore_max_threads_cdr > 1 &&
					     sqlStore->getSize(STORE_PROC_ID_CDR, 0) > 1000 ? 
					      counterSqlStore % opt_mysqlstore_max_threads_cdr : 
					      0);
			++counterSqlStore;
		} else {
			sqlDbSaveCall->insert(sql_cdr_next_table, cdr_next);
		}
		return(0);
	}

	string sql_cdr_proxy_table = "cdr_proxy";
	string sql_cdr_next_branches_table = "cdr_next_branches";
	string sql_cdr_rtp_table = "cdr_rtp";
	string sql_cdr_rtp_energylevels_table = "cdr_rtp_energylevels";
	string sql_cdr_sdp_table = "cdr_sdp";
	string sql_cdr_text_data_table = "cdr_text_data";
	string sql_cdr_conference_table = "cdr_conference";
	string sql_cdr_txt_table = "cdr_txt";
	string sql_cdr_dtmf_table = "cdr_dtmf";
	
	char _cdr_next_ch_name[CDR_NEXT_MAX][100];
	char *cdr_next_ch_name[CDR_NEXT_MAX];
	for(unsigned i = 0; i < CDR_NEXT_MAX; i++) {
		_cdr_next_ch_name[i][0] = 0;
		cdr_next_ch_name[i] = _cdr_next_ch_name[i];
	}
	unsigned int /*
			caller_id = 0,
			called_id = 0,
			callername_id = 0,
			caller_domain_id = 0,
			called_domain_id = 0,
			*/
			lastSIPresponse_id = 0,
			reason_sip_id = 0,
			reason_q850_id = 0,
			a_ua_id = 0,
			b_ua_id = 0;
	u_int64_t cdr_flags = opt_cdr_flag_bit ? ((u_int64_t)1 << opt_cdr_flag_bit) : 0;
	if (c_branch->unconfirmed_bye)
		cdr_flags |= CDR_UNCONFIRMED_BYE;
	if (media.is_fas_detected)
		cdr_flags |= CDR_FAS_DETECTED;
	//voice reached before answer - the times are compared here because RTP can be processed
	//before the SIP thread sets connect_time_us; onCall_18X_counter excludes calls without 18x
	//(progress_time_us cannot be used, the 200 OK sets it too)
	if (audio.ivr_voice_reached_us && !audio.ivr_ringback_detected && sip.onCall_18X_counter &&
	    (!timing.connect_time_us || audio.ivr_voice_reached_us < timing.connect_time_us))
		cdr_flags |= CDR_IVR_DETECTED;
	if (rtp.is_zerossrc_detected)
		cdr_flags |= CDR_ZEROSSRC_DETECTED;
	if (c_branch->is_sipalg_detected)
		cdr_flags |= CDR_SIPALG_DETECTED;
	if (is_multibranch())
		cdr_flags |= CDR_NEXT_BRANCHES;
	if (sip.protocol_is_tcp)
		cdr_flags |= CDR_PROTO_TCP;
	if (sip.protocol_is_udp)
		cdr_flags |= CDR_PROTO_UDP;
	if (proc.is_ssl) {
		cdr_flags |= CDR_PROTO_TLS;
	}
	#if not EXPERIMENTAL_LITE_RTP_MOD
	if(opt_srtp_rtp_local_instances) {
		for(int i = 0; i < rtp_size(); i++) {
			RTP *rtp_i = rtp_stream_by_index(i);
			if(rtp_i->srtp.decrypt && !rtp_i->srtp.decrypt->isVerifyOnly() && !rtp_i->srtp.probably_unencrypted_payload &&
			   rtp_i->stats.received > 0 && !rtp_i->srtp.decrypt->isOK_decrypt_rtp(10)) {
				cdr_flags |= CDR_SRTP_WITHOUT_KEY;
				if(sverb.dtls && ssl_sessionkey_enable()) {
					string log_str;
					log_str += "failed decrypt rtp stream " + intToString(i+1) + " in call " + id.call_id + " " +
						   rtp_i->id.saddr.getString() + ":" + rtp_i->id.sport.getString() + " -> " + 
						   rtp_i->id.daddr.getString() + ":" + rtp_i->id.dport.getString() + 
						   "; index_call_ip_port: " + intToString(rtp_i->link.index_call_ip_port) + 
						   "; received: " + intToString(rtp_i->stats.received) + 
						   "; ok/f: " + intToString(rtp_i->srtp.decrypt_ok) + "/" + intToString(rtp_i->srtp.decrypt_failed);
					ssl_sessionkey_log(log_str);
				} else {
					break;
				}
			} else if(srtp.exists && srtp.exists_crypto_config) {
				bool exists_srtp_in_stream = false;
				bool exists_srtp_crypto_config_in_stream = false;
				CallBranch *rtp_i_branch = rtp_i->link.c_branch_created ? rtp_i->link.c_branch_created : c_branch;
				for(int i = 0; i < 2; i++) {
					int _index_call_ip_port = i == 0 ? rtp_i->link.index_call_ip_port : rtp_i->link.index_call_ip_port_other_side;
					if(_index_call_ip_port >= 0 && rtp_i_branch->ip_port[_index_call_ip_port].srtp) {
						exists_srtp_in_stream = true;
						if(rtp_i_branch->ip_port[_index_call_ip_port].srtp_crypto_config_list) {
							exists_srtp_crypto_config_in_stream = true;
						}
					}
				}
				if(exists_srtp_in_stream && !exists_srtp_crypto_config_in_stream) {
					cdr_flags |= CDR_SRTP_WITHOUT_KEY;
					if(!(sverb.dtls && ssl_sessionkey_enable())) {
						break;
					}
				}
			}
		}
	} else {
		for(int i = 0; i < c_branch->ipport_n; i++) {
			if(c_branch->ip_port[i].srtp) {
				bool stream_is_used =  false;
				int srtp_decrypt_index_call_ip_port = -1;
				for(int j = 0; j < rtp_size(); j++) {
					if(rtp_stream_by_index(j)->link.index_call_ip_port == i &&
					   rtp_stream_by_index(j)->link.c_branch_created == c_branch &&
					   rtp_stream_by_index(j)->stats.received > 0) {
						stream_is_used = true;
						srtp_decrypt_index_call_ip_port = rtp_stream_by_index(j)->srtp.decrypt_index_call_ip_port;
						break;
					}
				}
				if(stream_is_used &&
				   !(c_branch->ip_port[i].srtp_crypto_config_list ||
				     (c_branch->rtp_secure_map[srtp_decrypt_index_call_ip_port >= 0 ? srtp_decrypt_index_call_ip_port : i] && 
				      c_branch->rtp_secure_map[srtp_decrypt_index_call_ip_port >= 0 ? srtp_decrypt_index_call_ip_port : i]->isOK_decrypt_rtp()))) {
					cdr_flags |= CDR_SRTP_WITHOUT_KEY;
					if(sverb.dtls && ssl_sessionkey_enable()) {
						string log_str;
						log_str += string("set flag CDR_SRTP_WITHOUT_KEY for call: ") + id.call_id;
						for(int k = 0; k < c_branch->ipport_n; k++) {
							log_str += "\nip_port " + intToString(k) + " " +
								   c_branch->ip_port[k].addr.getString() + ":" + c_branch->ip_port[k].port.getString() + 
								   "; exist srtp_crypto_config_list: " + (c_branch->ip_port[k].srtp_crypto_config_list ? "Y" : "n") + 
								   "; exist rtp_secure_map: " + (c_branch->rtp_secure_map[k] ? "Y" : "n") + 
								   (c_branch->rtp_secure_map[k] ?
								     string("; isOK_decrypt_rtp: ") + (c_branch->rtp_secure_map[k]->isOK_decrypt_rtp() ? "Y" : "n") :
								     "") + 
								   (c_branch->rtp_secure_map[k] && !c_branch->rtp_secure_map[k]->isOK_decrypt_rtp() ?
								     string("; ok/f: ") + intToString(c_branch->rtp_secure_map[k]->decrypt_rtp_ok) + "/" + intToString(c_branch->rtp_secure_map[k]->decrypt_rtp_failed) :
								     "");
						}
						for(int k = 0; k < rtp_size(); k++) {
							RTP *_rtp = rtp_stream_by_index(k);
							log_str += "\nrtp stream " + intToString(k) + " " +
								   _rtp->id.saddr.getString() + ":" + _rtp->id.sport.getString() + " -> " + 
								   _rtp->id.daddr.getString() + ":" + _rtp->id.dport.getString() + 
								   "; index_call_ip_port: " + intToString(_rtp->link.index_call_ip_port) + 
								   "; received: " + intToString(_rtp->stats.received) + 
								   "; ok/f: " + intToString(_rtp->srtp.decrypt_ok) + "/" + intToString(_rtp->srtp.decrypt_failed);
						}
						ssl_sessionkey_log(log_str);
					}
				}
			}
		}
	}
	#endif
	if (sip.televent_exists_request) {
		cdr_flags |= CDR_TELEVENT_EXISTS_REQUEST;
	}
	if (sip.televent_exists_response) {
		cdr_flags |= CDR_TELEVENT_EXISTS_RESPONSE;
	}
	if (proc.sip_fragmented) {
		cdr_flags |= CDR_SIP_FRAGMENTED;
	}
	if (proc.rtp_fragmented) {
		cdr_flags |= CDR_RTP_FRAGMENTED;
	}
	if (sip.sdp_exists_audio) {
		cdr_flags |= CDR_SDP_EXISTS_MEDIA_TYPE_AUDIO;
	}
	if (sip.sdp_exists_image) {
		cdr_flags |= CDR_SDP_EXISTS_MEDIA_TYPE_IMAGE;
	}
	if (sip.sdp_exists_video) {
		cdr_flags |= CDR_SDP_EXISTS_MEDIA_TYPE_VIDEO;
	}
	
	if(proc.suppress_rtp_proc) {
		cdr_flags |= CDR_PROCLIM_SUPPRESS_RTP_PROC;
	} else if(proc.suppress_rtp_read) {
		cdr_flags |= CDR_PROCLIM_SUPPRESS_RTP_READ;
	}
	
	if(this->rtp.rtcp_exists) {
		cdr_flags |= CDR_RTCP_EXISTS;
	}
	
	if(this->pcap_dump.error) {
		if(this->pcap_dump.error & PcapDumper::error_dlt) {
			cdr_flags |= CDR_PCAP_DUMP_ERROR_DLT;
		}
		if(this->pcap_dump.error & PcapDumper::error_maxcapsize) {
			cdr_flags |= CDR_PCAP_DUMP_ERROR_MAXPCAPSIZE;
		}
		if(this->pcap_dump.error & PcapDumper::error_caplen) {
			cdr_flags |= CDR_PCAP_DUMP_ERROR_CAPLEN;
		}
	}
	
	#if not EXPERIMENTAL_LITE_RTP_MOD
	bool rtp_dupl_seq = false;
	for(int i = 0; i < rtp_size(); i++) {
		RTP *rtp_i = rtp_stream_by_index(i);
		if((rtp_i->sdp.find_by_dest && rtp_i->link.index_call_ip_port >= 0) || 
		   (!rtp_i->sdp.find_by_dest && rtp_i->link.index_call_ip_port_other_side >= 0)) {
			CallBranch *rtp_i_branch = rtp_i->link.c_branch_created ? rtp_i->link.c_branch_created : c_branch;
			u_int16_t sdp_ptime = rtp_i->sdp.find_by_dest && rtp_i->link.index_call_ip_port_other_side >= 0 ? rtp_i_branch->ip_port[rtp_i->link.index_call_ip_port_other_side].ptime :
					      !rtp_i->sdp.find_by_dest && rtp_i->link.index_call_ip_port >= 0 ? rtp_i_branch->ip_port[rtp_i->link.index_call_ip_port].ptime : 0;
			if(sdp_ptime > 0 && sdp_ptime != rtp_i->sdp.ptime) {
				rtp_i->sdp.ptime = sdp_ptime;
			}
		}
		if(rtp_i->dupl_check_seq.exists_dupl) {
			rtp_dupl_seq = true;
			break;
		}
	}
	if(rtp_dupl_seq) {
		cdr_flags |= CDR_RTP_DUPL_SEQ;
	}
	#endif
	
	if(proc.stopped_jb_due_to_high_ooo) {
		cdr_flags |= CDR_STOPPED_JB_DUE_TO_HIGH_OOO;
	}
	if(proc.changing_codec_in_stream) {
		cdr_flags |= CDR_CHANGING_CODEC_IN_STREAM;
	}
	
	cdr_flags |= CDR_SAVE_FLAGS;
	if(this->save_flags.sip_pcap) {
		cdr_flags |= CDR_SAVE_SIP_PCAP;
	}
	if(this->save_flags.rtp_pcap) {
		cdr_flags |= CDR_SAVE_RTP_PCAP;
	}
	if(this->save_flags.rtp_payload_pcap) {
		cdr_flags |= CDR_SAVE_RTP_PAYLOAD_PCAP;
	}
	if(this->save_flags.rtcp_pcap) {
		cdr_flags |= CDR_SAVE_RTCP_PCAP;
	}
	if(this->save_flags.rtp_graph) {
		cdr_flags |= CDR_SAVE_RTP_GRAPH;
	}
	if(enable_save_audio(this)) {
		cdr_flags |= CDR_SAVE_AUDIO;
	}
	if(enable_save_audiograph(this)) {
		cdr_flags |= CDR_SAVE_AUDIOGRAPH;
	}
	
	sSavedData *_saved_data = !cdr_result.saved_data && useChartsCacheOrCdrStatInProcessCall() ? new FILE_LINE(0) sSavedData : NULL;
	set<vmIP> proxies_undup;
	prepareSipIpForSave(c_branch, &proxies_undup);
	adjustUA_rslt(c_branch);
	if(_saved_data) {
		if(opt_cdrproxy) {
			_saved_data->proxies = proxies_undup;
		}
		if(opt_cdr_ua_enable) {
			_saved_data->a_ua = c_branch->a_ua_rslt;
			_saved_data->b_ua = c_branch->b_ua_rslt;
		}
	}

	list<sSipResponse> SIPresponseUnique;
	for(list<Call::sSipResponse>::iterator iterSipresp = c_branch->SIPresponse.begin(); iterSipresp != c_branch->SIPresponse.end(); iterSipresp++) {
		bool existsInUnique = false;
		for(list<sSipResponse>::iterator iterSiprespUnique = SIPresponseUnique.begin(); iterSiprespUnique != SIPresponseUnique.end(); iterSiprespUnique++) {
			if(iterSiprespUnique->SIPresponseNum == iterSipresp->SIPresponseNum &&
			   iterSiprespUnique->SIPresponse == iterSipresp->SIPresponse) {
				existsInUnique = true;
				break;
			}
		}
		if(!existsInUnique) {
			SIPresponseUnique.push_back(*iterSipresp);
		}
	}
	
	if(opt_save_sdp_ipport) {
		classifyMediaLegs();
		bool save_iscaller = false;
		bool save_iscalled = false;
		for(int i = c_branch->ipport_n - 1; i >= 0; i--) {
			if(c_branch->ip_port[i].addr.isSet() &&
			   c_branch->ip_port[i].type_addr == ip_port_call_info::_ta_base &&
			   (opt_save_sdp_ipport == 2 ||
			    (c_branch->ip_port[i].iscaller ? !save_iscaller : !save_iscalled))) {
				s_sdp_store_data sdp_s_data;
				sdp_s_data.ip_port = vmIPport(c_branch->ip_port[i].addr, c_branch->ip_port[i].port);
				sdp_s_data.is_caller = c_branch->ip_port[i].iscaller;
				sdp_s_data.ptime = c_branch->ip_port[i].ptime;
				sdp_s_data.leg_index = c_branch->ip_port[i].leg_index;
				if(std::find(cdr_store.sdp_rows_list.begin(), cdr_store.sdp_rows_list.end(), sdp_s_data) == cdr_store.sdp_rows_list.end()) {
					cdr_store.sdp_rows_list.push_back(sdp_s_data);
					if(opt_save_sdp_ipport == 1) {
						if(c_branch->ip_port[i].iscaller) {
							save_iscaller = true;
						} else {
							save_iscalled = true;
						}
						if(save_iscaller && save_iscalled) {
							break;
						}
					}
				}
			}
		}
		for(int i = 0; i < 2; i++) {
			for(list<vmPort>::iterator iter = sip.sdp_ip0_ports[i].begin(); iter != sip.sdp_ip0_ports[i].end(); iter++) {
				s_sdp_store_data sdp_s_data;
				sdp_s_data.ip_port = vmIPport(0, *iter);
				sdp_s_data.is_caller = iscaller_inv_index(i);
				sdp_s_data.ptime = 0;
			}
		}
	}
	
	if(useSensorId > -1) {
		cdr_store.cdr.add(useSensorId, "id_sensor");
	}
	if(is_server() && existsColumns.cdr_next_id_server && opt_id_sensor > -1 && opt_id_sensor != useSensorId) {
		cdr_store.cdr_next.add(opt_id_sensor, "id_server");
	}

	string num_caller = c_branch->caller;
	string num_caller_reverse = reverseString(num_caller.c_str());
	string num_called = get_called(c_branch);
	string num_called_reverse = reverseString(num_called.c_str());
	string callername = c_branch->callername;
	string callername_reverse = reverseString(callername.c_str());
	extern bool opt_pii_enable;
	extern bool opt_pii_anonymize_callername;
	if(opt_pii_enable) {
		num_caller = pii_masking(num_caller.c_str());
		num_caller_reverse = pii_masking(num_caller_reverse.c_str());
		num_called = pii_masking(num_called.c_str());
		num_called_reverse = pii_masking(num_called_reverse.c_str());
		if(opt_pii_anonymize_callername) {
			callername = pii_masking(callername.c_str());
			callername_reverse = pii_masking(callername_reverse.c_str());
		}
	}
	if(_saved_data) {
		_saved_data->caller = num_caller;
		_saved_data->called = num_called;
		_saved_data->called_domain = get_called_domain(c_branch);
		_saved_data->callername = callername;
	}
	cdr_store.cdr.add(sqlEscapeString_limit(num_caller, 255), "caller");
	cdr_store.cdr.add(sqlEscapeString_limit(num_caller_reverse, 255), "caller_reverse");
	cdr_store.cdr.add(sqlEscapeString_limit(num_called, 255), "called");
	cdr_store.cdr.add(sqlEscapeString_limit(num_called_reverse, 255), "called_reverse");
	cdr_store.cdr.add(sqlEscapeString_limit(c_branch->caller_domain, 255), "caller_domain");
	cdr_store.cdr.add(sqlEscapeString_limit(get_called_domain(c_branch), 255), "called_domain");
	cdr_store.cdr.add(sqlEscapeString_limit(callername, 255), "callername");
	cdr_store.cdr.add(sqlEscapeString_limit(callername_reverse, 255), "callername_reverse");
	/*
	cdr_phone_number_caller.add(sqlEscapeString(caller), "number");
	cdr_phone_number_caller.add(sqlEscapeString(reverseString(caller).c_str()), "number_reverse");
	cdr_phone_number_called.add(sqlEscapeString(called), "number");
	cdr_phone_number_called.add(sqlEscapeString(reverseString(called).c_str()), "number_reverse");
	cdr_domain_caller.add(sqlEscapeString(caller_domain), "domain");
	cdr_domain_called.add(sqlEscapeString(called_domain), "domain");
	cdr_name.add(sqlEscapeString(callername), "name");
	cdr_name.add(sqlEscapeString(reverseString(callername).c_str()), "name_reverse");
	*/
	
	unsigned int dscp_a = sip.caller_dscp,
		     dscp_b = sip.called_dscp,
		     dscp_c = 0,
		     dscp_d = 0;
	
	cdr_store.cdr.add(c_branch->sipcallerip_rslt, "sipcallerip", false, sqlDbSaveCall, sql_cdr_table);
	cdr_store.cdr.add(c_branch->sipcalledip_rslt, "sipcalledip", false, sqlDbSaveCall, sql_cdr_table);
	if(existsColumns.cdr_sipport) {
		cdr_store.cdr.add(c_branch->sipcallerport_rslt.getPort(), "sipcallerport");
		cdr_store.cdr.add(c_branch->sipcalledport_rslt.getPort(), "sipcalledport");
	}
	if(existsColumns.cdr_sipcallerdip_encaps) {
		cdr_store.cdr.add(c_branch->sipcallerip_encaps_rslt, "sipcallerip_encaps", !c_branch->sipcallerip_encaps_rslt.isSet(), sqlDbSaveCall, sql_cdr_table);
		cdr_store.cdr.add(c_branch->sipcallerip_encaps_rslt.isSet() && c_branch->sipcallerip_encaps_prot_rslt != 0xFF ? c_branch->sipcallerip_encaps_prot_rslt : 0, 
			"sipcallerip_encaps_prot", 
			!c_branch->sipcallerip_encaps_rslt.isSet() || c_branch->sipcallerip_encaps_prot_rslt == 0xFF);
		cdr_store.cdr.add(c_branch->sipcalledip_encaps_rslt, "sipcalledip_encaps", !c_branch->sipcalledip_encaps_rslt.isSet(), sqlDbSaveCall, sql_cdr_table);
		cdr_store.cdr.add(c_branch->sipcalledip_encaps_rslt.isSet() && c_branch->sipcalledip_encaps_prot_rslt != 0xFF ? c_branch->sipcalledip_encaps_prot_rslt : 0, 
			"sipcalledip_encaps_prot", 
			!c_branch->sipcalledip_encaps_rslt.isSet() || c_branch->sipcalledip_encaps_prot_rslt == 0xFF);
	}
	
	if(opt_separate_storage_ipv6_ipv4_address && existsColumns.cdr_sipcallerdip_v6) {
		vmIP ipv4[2], ipv6[2];
		vmPort ipv4_port[2], ipv6_port[2];
		bool onlyConfirmed = opt_separate_storage_ipv6_ipv4_address == 2 || opt_separate_storage_ipv6_ipv4_address == 4;
		bool onlyFirst = opt_separate_storage_ipv6_ipv4_address == 3 || opt_separate_storage_ipv6_ipv4_address == 4;
		ipv4[0] = getSipcalleripFromInviteList(c_branch, &ipv4_port[0], NULL, NULL, onlyConfirmed, false, onlyFirst, 4);
		ipv4[1] = getSipcalledipFromInviteList(c_branch, &ipv4_port[1], NULL, NULL, NULL, onlyConfirmed, false, onlyFirst, 4);
		ipv6[0] = getSipcalleripFromInviteList(c_branch, &ipv6_port[0], NULL, NULL, onlyConfirmed, false, onlyFirst, 6);
		ipv6[1] = getSipcalledipFromInviteList(c_branch, &ipv6_port[1], NULL, NULL, NULL, onlyConfirmed, false, onlyFirst, 6);
		if(ipv4[0].isSet()) {
			cdr_store.cdr.add(ipv4[0], "sipcallerip_v4", false, sqlDbSaveCall, sql_cdr_table);
			cdr_store.cdr.add(ipv4_port[0].getPort(), "sipcallerport_v4");
		} else {
			cdr_store.cdr.add(0, "sipcallerip_v4", true);
			cdr_store.cdr.add(0, "sipcallerport_v4", true);
		}
		if(ipv4[1].isSet()) {
			cdr_store.cdr.add(ipv4[1], "sipcalledip_v4", false, sqlDbSaveCall, sql_cdr_table);
			cdr_store.cdr.add(ipv4_port[1].getPort(), "sipcalledport_v4");
		} else {
			cdr_store.cdr.add(0, "sipcalledip_v4", true);
			cdr_store.cdr.add(0, "sipcalledport_v4", true);
		}
		if(ipv6[0].isSet()) {
			cdr_store.cdr.add(ipv6[0], "sipcallerip_v6", false, sqlDbSaveCall, sql_cdr_table);
			cdr_store.cdr.add(ipv6_port[0].getPort(), "sipcallerport_v6");
		} else {
			cdr_store.cdr.add(0, "sipcallerip_v6", true);
			cdr_store.cdr.add(0, "sipcallerport_v6", true);
		}
		if(ipv6[1].isSet()) {
			cdr_store.cdr.add(ipv6[1], "sipcalledip_v6", false, sqlDbSaveCall, sql_cdr_table);
			cdr_store.cdr.add(ipv6_port[1].getPort(), "sipcalledport_v6");
		} else {
			cdr_store.cdr.add(0, "sipcalledip_v6", true);
			cdr_store.cdr.add(0, "sipcalledport_v6", true);
		}
	}
	
	cdr_store.cdr.add_duration(duration_us(), "duration", existsColumns.cdr_duration_ms);
	if(timing.progress_time_us) {
		cdr_store.cdr.add_duration(timing.progress_time_us - first_packet_time_us, "progress_time", existsColumns.cdr_progress_time_ms);
	} else {
		cdr_store.cdr.add(0, "progress_time", true);
	}
	if(timing.first_rtp_time_us) {
		cdr_store.cdr.add_duration(timing.first_rtp_time_us  - first_packet_time_us, "first_rtp_time", existsColumns.cdr_first_rtp_time_ms);
	} else {
		cdr_store.cdr.add(0, "first_rtp_time", true);
	}
	if(timing.connect_time_us) {
		cdr_store.cdr.add_duration(connect_duration_us(), "connect_duration", existsColumns.cdr_connect_duration_ms);
	} else {
		cdr_store.cdr.add(0, "connect_duration", true);
	}
	if(existsColumns.cdr_post_bye_delay) {
		if(c_branch->seenbye_time_usec && c_branch->seenbye_and_ok_time_usec && 
		   c_branch->seenbye_and_ok_time_usec > c_branch->seenbye_time_usec) {
			cdr_store.cdr.add_duration(c_branch->seenbye_and_ok_time_usec - c_branch->seenbye_time_usec, "post_bye_delay", existsColumns.cdr_post_bye_delay_ms);
		} else {
			cdr_store.cdr.add(0, "post_bye_delay", true);
		}
	}
	if(existsColumns.cdr_vlan) {
		u_int16_t vlan = c_branch->getVlan();
		if(VLAN_IS_SET(vlan)) {
			cdr_store.cdr.add(vlan, "vlan");
		} else {
			cdr_store.cdr.add(0, "vlan", true);
		}
	}
	if(existsColumns.cdr_last_rtp_from_end && !sip.use_sdp_sendonly) {
		if(timing.last_rtp_a_packet_time_us) {
			if(existsColumns.cdr_a_last_rtp_from_end_unsigned) {
				cdr_store.cdr.add_duration((typeIs(MGCP) ? mgcp.last_connect_packet_time_us : timing.last_signal_packet_time_us) - timing.last_rtp_a_packet_time_us,
						 "a_last_rtp_from_end", existsColumns.cdr_a_last_rtp_from_end_time_ms,
						 false, existsColumns.cdr_a_last_rtp_from_end_time_ms ? 999999 : 65535);
			} else {
				cdr_store.cdr.add_duration((int64_t)((typeIs(MGCP) ? mgcp.last_connect_packet_time_us : timing.last_signal_packet_time_us) - timing.last_rtp_a_packet_time_us),
						 "a_last_rtp_from_end", existsColumns.cdr_a_last_rtp_from_end_time_ms,
						 false, existsColumns.cdr_a_last_rtp_from_end_time_ms ? 999999 : 32767);
			}
		}
		if(timing.last_rtp_b_packet_time_us) {
			if(existsColumns.cdr_b_last_rtp_from_end_unsigned) {
				cdr_store.cdr.add_duration((typeIs(MGCP) ? mgcp.last_connect_packet_time_us : timing.last_signal_packet_time_us) - timing.last_rtp_b_packet_time_us,
						 "b_last_rtp_from_end", existsColumns.cdr_b_last_rtp_from_end_time_ms,
						 false, existsColumns.cdr_a_last_rtp_from_end_time_ms ? 999999 : 65535);
			} else {
				cdr_store.cdr.add_duration((int64_t)(typeIs(MGCP) ? mgcp.last_connect_packet_time_us : timing.last_signal_packet_time_us) - timing.last_rtp_b_packet_time_us,
						 "b_last_rtp_from_end", existsColumns.cdr_b_last_rtp_from_end_time_ms,
						 false, existsColumns.cdr_a_last_rtp_from_end_time_ms ? 999999 : 32767);
			}
		}
	}
	cdr_store.cdr.add_calldate(calltime_us(), "calldate", existsColumns.cdr_calldate_ms);
	if(opt_callend) {
		cdr_store.cdr.add_calldate(callend_us(), "callend", existsColumns.cdr_callend_ms);
	}
	
	cdr_store.cdr_next.add(sqlEscapeString(fbasename), "fbasename");
	if(existsColumns.cdr_next_digest_username && !c_branch->digest_username.empty()) {
		cdr_store.cdr_next.add(sqlEscapeString_limit(c_branch->digest_username, 255), "digest_username");
	}
	if(!sip.geoposition.empty()) {
		cdr_store.cdr_next.add(sqlEscapeString_limit(sip.geoposition, 255), "GeoPosition");
	}
	if(existsColumns.cdr_next_hold && !sip.hold_times.empty()) {
		sip.hold_times.erase(sip.hold_times.end() - 1);
		cdr_store.cdr_next.add(sqlEscapeString_limit(sip.hold_times, 1024), "hold");
	}
	cdr_store.cdr.add(lifecycle.sighup ? 1 : 0, "sighup");
	
	cdr_store.cdr.add(c_branch->lastSIPresponseNum, "lastSIPresponseNum");
	if(existsColumns.cdr_reason) {
		if(c_branch->reason_sip_cause) {
			cdr_store.cdr.add(c_branch->reason_sip_cause, "reason_sip_cause");
		}
		if(c_branch->reason_q850_cause) {
			cdr_store.cdr.add(c_branch->reason_q850_cause, "reason_q850_cause");
		}
	}
	
	if(this->timing.first_invite_time_us) {
		extern bool opt_response_time_from_first_invite;
		if(existsColumns.cdr_response_time_100 && this->timing.first_response_100_time_us) {
			int64_t response_time_100_us = opt_response_time_from_first_invite ?
							(int64_t)(this->timing.first_response_100_time_us - this->timing.first_invite_time_us) :
							c_branch->get_min_response_100_time_us();
			if(response_time_100_us >= 0) {
				double response_time_100 = MIN(65535, round(response_time_100_us / 1000.0));
				cdr_store.cdr.add(response_time_100, "response_time_100");
				if(_saved_data) {
					_saved_data->response_time_100 = response_time_100;
					_saved_data->response_time_100_null = false;
				}
			}
		}
		if(existsColumns.cdr_response_time_xxx && this->timing.first_response_xxx_time_us) {
			int64_t response_time_xxx_us = opt_response_time_from_first_invite ?
							(int64_t)(this->timing.first_response_xxx_time_us - this->timing.first_invite_time_us) :
							c_branch->get_min_response_xxx_time_us();
			if(response_time_xxx_us >= 0) {
				cdr_store.cdr.add(MIN(65535, round(response_time_xxx_us / 1000.0)), "response_time_xxx");
			}
		}
	}

	int bye = 0;
	if(lifecycle.force_terminate) {
		bye = 110;
	} else if(lifecycle.absolute_timeout_exceeded) {
		bye = 102;
	} else if(lifecycle.bye_timeout_exceeded) {
		bye = 103;
	} else if(lifecycle.rtp_timeout_exceeded) {
		bye = 104;
	} else if(lifecycle.oneway_timeout_exceeded) {
		bye = 105;
	} else if(lifecycle.zombie_timeout_exceeded) {
		bye = 107;
	} else if(lifecycle.sipwithoutrtp_timeout_exceeded && !timing.first_rtp_time_us) {
		bye = 108;
	} else if(lifecycle.max_sip_packets_exceeded || lifecycle.max_invite_packets_exceeded) {
		bye = 109;
	} else if(oneway_in_branches() && typeIsNot(SKINNY_NEW) && typeIsNot(MGCP)) {
		bye = 101;
	} else if(lifecycle.pcap_drop) {
		bye = 100;
	} else if(!c_branch->seenRES2XX_no_BYE && !c_branch->seenRES18X && c_branch->seenbye) {
		bye = 106;
	} else {
		bye = c_branch->seeninviteok ? (c_branch->seenbye ? (c_branch->seenbye_and_ok ? 3 : 2) : 1) : 0;
	}
	cdr_result.rslt_bye = bye;
	cdr_store.cdr.add(bye, "bye");

	if(!c_branch->match_header.empty()) {
		cdr_store.cdr_next.add(sqlEscapeString_limit(c_branch->match_header, 128), "match_header");
	}
	if(!c_branch->custom_header1.empty()) {
		cdr_store.cdr_next.add(sqlEscapeString_limit(c_branch->custom_header1, 255), "custom_header1");
	}
	
	/* obsolete
	for(map<string, string>::iterator iCustHeadersIter = custom_headers.begin(); iCustHeadersIter != custom_headers.end(); iCustHeadersIter++) {
		cdr_next.add(sqlEscapeString(iCustHeadersIter->second), iCustHeadersIter->first);
	}
	*/
	
	if(existsColumns.cdr_next_calldate) {
		cdr_store.cdr_next.add_calldate(calltime_us(), "calldate", existsColumns.cdr_child_next_calldate_ms);
	}
	
	if(opt_conference_processing) {
		if(existsColumns.cdr_next_conference_flag) {
			if(merge.conference_is_main_leg) {
				cdr_store.cdr_next.add("main", "conference_flag");
			} else if(merge.conference_is_leg) {
				cdr_store.cdr_next.add("leg", "conference_flag");
			}
		}
		if(merge.conference_is_leg) {
			if(existsColumns.cdr_next_conference_referred_by &&
			   !merge.conference_referred_by.empty()) {
				cdr_store.cdr_next.add(sqlEscapeString(merge.conference_referred_by), "conference_referred_by");
			}
			if(existsColumns.cdr_next_conference_referred_by_ok_time &&
			   merge.conference_referred_by_ok_time) {
				cdr_store.cdr_next.add_calldate(merge.conference_referred_by_ok_time, "conference_referred_by_ok_time", existsColumns.cdr_next_conference_referred_by_ok_time_ms);
			}
		}
	}
	if(opt_mo_mt_identification_prefix.size()) {
		if(existsColumns.cdr_next_leg_flag) {
			eMoMtLegFlag momt_leg = momt_get();
			if(momt_leg != _momt_na) {
				cdr_store.cdr_next.add(momt_leg == _momt_mt ? "mt" : "mo", "leg_flag");
			}
		}
	}
	if(srvcc_set) {
		if(existsColumns.cdr_next_srvcc_call_id) {
			if(merge.srvcc_flag != _srvcc_na) {
				cdr_store.cdr_next.add(merge.srvcc_flag == _srvcc_post ? "post_srvcc" : "pre_srvcc", "srvcc_flag");
			}
		}
		if(existsColumns.cdr_next_srvcc_flag) {
			if(merge.srvcc_flag == _srvcc_pre && !merge.srvcc_call_id.empty()) {
				cdr_store.cdr_next.add(merge.srvcc_call_id, "srvcc_call_id");
			}
		}
	}
	
	if(custom_headers_cdr) {
		custom_headers_cdr->prepareSaveRows(this, c_branch, INVITE, NULL, 0, &cdr_store.cdr_next, cdr_store.cdr_next_ch, cdr_next_ch_name);
	}

	if(c_branch->whohanged == 0 || c_branch->whohanged == 1) {
		cdr_store.cdr.add(c_branch->whohanged ? 2/*"callee"*/ : 1/*"caller"*/, "whohanged");
	}
	
	if(get_customers_pn_query[0]) {
		CustPhoneNumberCache *custPnCache = getCustPnCache();
		if(custPnCache) {
			cust_reseller cr;
			cr = custPnCache->getCustomerByPhoneNumber(c_branch->caller.c_str());
			if(cr.cust_id) {
				cdr_store.cdr.add(cr.cust_id, "caller_customer_id");
				cdr_store.cdr.add(cr.reseller_id, "caller_reseller_id");
			}
			cr = custPnCache->getCustomerByPhoneNumber(get_called(c_branch));
			if(cr.cust_id) {
				cdr_store.cdr.add(cr.cust_id, "called_customer_id");
				cdr_store.cdr.add(cr.reseller_id, "called_reseller_id");
			}
		}
	}

	if(media.a_mos_lqo != -1 && existsColumns.cdr_mos_lqo) {
		int mos = media.a_mos_lqo * 10;
		cdr_store.cdr.add(LIMIT_TINYINT_UNSIGNED(mos), "a_mos_lqo_mult10");
	}
	if(media.b_mos_lqo != -1 && existsColumns.cdr_mos_lqo) {
		int mos = media.b_mos_lqo * 10;
		cdr_store.cdr.add(LIMIT_TINYINT_UNSIGNED(mos), "b_mos_lqo_mult10");
	}
	
	sRtcpXrStreams rtcp_xr_streams;
	sRtcpXrStreamData *rtcp_xr_streams_ab[2] = { NULL, NULL };
	if(rtp_size() > 0) {
		selectRtpAB();
	} else if(qos.rtcp.size() > 0) {
		prepareRtcpXrData(&rtcp_xr_streams, true);
		rtcp_xr_streams.findAB(rtcp_xr_streams_ab);
	}
	
	cdr_store.rtp_rows_count = 0;
	for(int i = 0; i < rtp_size(); i++) { RTP *rtp_i = rtp_stream_by_index(i);
		if(rtp_i &&
		   #if not EXPERIMENTAL_LITE_RTP_MOD
		   !(rtp_i->link.stopReadProcessing && opt_rtp_check_both_sides_by_sdp == 1) &&
		   #endif
		   (opt_save_all_rtp_streams_to_db ||
		    ((rtp_i->received_() or !existsColumns.cdr_rtp_index || (rtp_i->received_() == 0 && rtp.zeropackets_stored == false)) &&
		     (sverb.process_rtp_header || rtp_i->first_codec_() != -1)))) {
			if(rtp_i->received_() == 0 and rtp.zeropackets_stored == false) rtp.zeropackets_stored = true;
			cdr_store.rtp_rows_indexes[cdr_store.rtp_rows_count++] = i;
		}
	}
	
	cdr_store.payload_rslt = -1;
	
	// first caller and called
	if(rtp_size() > 0) {
	 
		this->applyRtcpXrDataToRtp();
		
		if(!opt_disable_cdr_fields_rtp) {
			if(opt_silencedetect && existsColumns.cdr_silencedetect) {
				if(audio.caller_silence > 0 or audio.caller_noise > 0) {
					cdr_store.cdr.add(LIMIT_TINYINT_UNSIGNED(audio.caller_silence * 100 / (audio.caller_silence + audio.caller_noise)), "caller_silence");
					cdr_store.cdr.add(LIMIT_SMALLINT_UNSIGNED(audio.caller_lastsilence / 1000), "caller_silence_end");
				}
				if(audio.called_silence > 0 or audio.called_noise > 0) {
					cdr_store.cdr.add(LIMIT_TINYINT_UNSIGNED(audio.called_silence * 100 / (audio.called_silence + audio.called_noise)), "called_silence");
					cdr_store.cdr.add(LIMIT_SMALLINT_UNSIGNED(audio.called_lastsilence / 1000), "called_silence_end");
				}
			}
			if(opt_silence_detect_after_answer && existsColumns.cdr_silence_afteranswer && timing.connect_time_us) {
				u_int64_t dead_air_us = 0;
				if(audio.silence_afteranswer_noise_start_us > timing.connect_time_us) {
					dead_air_us = audio.silence_afteranswer_noise_start_us - timing.connect_time_us;
				} else if(!audio.silence_afteranswer_noise_start_us && audio.silence_afteranswer_rtp_seen &&
					  callend_us() > timing.connect_time_us) {
					//called party never produced audible sound for the whole call
					dead_air_us = connect_duration_us();
				}
				if(dead_air_us) {
					//stored in 10 ms units - plain ms would saturate smallint (~65 s)
					//in the whole-call (callee never audible) case
					cdr_store.cdr.add(LIMIT_SMALLINT_UNSIGNED(TIME_US_TO_MS(dead_air_us) / 10), "silence_afteranswer");
					if(dead_air_us >= opt_silence_detect_after_answer) {
						cdr_flags |= CDR_SILENCE_AFTERANSWER;
					}
				}
			}
			if(opt_clippingdetect && existsColumns.cdr_clippingdetect) {
				if(audio.caller_clipping_8k) {
					cdr_store.cdr.add(LIMIT_SMALLINT_UNSIGNED(round(audio.caller_clipping_8k / 3)), "caller_clipping_div3");
				}
				if(audio.called_clipping_8k) {
					cdr_store.cdr.add(LIMIT_SMALLINT_UNSIGNED(round(audio.called_clipping_8k / 3)), "called_clipping_div3");
				}
			}
		}

		// save only two streams with the biggest received packets
		int payload[2] = { -1, -1 };
		int jitter_mult10[2] = { -1, -1 };
		int mos_min_mult10[2] = { -1, -1 };
		int packet_loss_perc_mult1000[2] = { -1, -1 };
		int delay_sum[2] = { -1, -1 };
		int delay_cnt[2] = { -1, -1 };
		int delay_avg_mult100[2] = { -1, -1 };
		int rtcp_avgfr_mult10[2] = { -1, -1 };
		int rtcp_avgjitter_mult10[2] = { -1, -1 };
		int lost[2] = { -1, -1 };
		
		for(int i = 0; i < 2; i++) {
			if(!rtp.ab[i]) continue;
			
			#if not EXPERIMENTAL_LITE_RTP_MOD
			if(i) {
				dscp_d = rtp.ab[i]->sdp.dscp;
			} else {
				dscp_c = rtp.ab[i]->sdp.dscp;
			}
			#endif

			string c = i == 0 ? "a" : "b";
			
			cdr_store.cdr.add(LIMIT_TINYINT_UNSIGNED(rtp.ab[i]->sdp.ssrc_index), c+"_index");
			
			cdr_store.cdr.add(LIMIT_MEDIUMINT_UNSIGNED(rtp.ab[i]->received_() + (rtp.ab[i]->first_codec_() >= 0 ? 2 : 0)), c+"_received"); // received is always 2 packet less compared to wireshark (add it here)
			lost[i] = rtp.ab[i]->lost_();
			cdr_store.cdr.add(LIMIT_MEDIUMINT_UNSIGNED(lost[i]), c+"_lost");
			packet_loss_perc_mult1000[i] = (int)round((double)rtp.ab[i]->lost_() / 
									(rtp.ab[i]->received_() + 2 + rtp.ab[i]->lost_()) * 100 * 1000);
			#if not EXPERIMENTAL_LITE_RTP_MOD
			if(existsColumns.cdr_reordered) {
				cdr_store.cdr.add(LIMIT_MEDIUMINT_UNSIGNED(rtp.ab[i]->stats.reordered), c+"_reordered");
			}
			if(!opt_disable_cdr_fields_rtp) {
				cdr_store.cdr.add(LIMIT_MEDIUMINT_UNSIGNED(packet_loss_perc_mult1000[i]), c+"_packet_loss_perc_mult1000");
				jitter_mult10[i] = ceil(rtp.ab[i]->stats.avgjitter * 10);
				cdr_store.cdr.add(LIMIT_MEDIUMINT_UNSIGNED(jitter_mult10[i]), c+"_avgjitter_mult10");
				cdr_store.cdr.add(LIMIT_SMALLINT_UNSIGNED(int(ceil(rtp.ab[i]->stats.maxjitter))), c+"_maxjitter");
			}
			#endif
			
			payload[i] = rtp.ab[i]->first_codec_();
			if(payload[i] >= 0) {
				cdr_store.cdr.add(payload[i], c+"_payload");
				if(_saved_data) {
					_saved_data->payload_ab[i] = payload[i];
				}
			} else if(sverb.process_rtp_header) {
				cdr_store.cdr.add(0, c+"_payload");
			}
			
			#if not EXPERIMENTAL_LITE_RTP_MOD
			if(!opt_disable_cdr_fields_rtp) {
				// build a_sl1 - b_sl10 fields
				for(int j = 1; j < 11; j++) {
					char str_j[3];
					snprintf(str_j, sizeof(str_j), "%d", j);
					cdr_store.cdr.add(LIMIT_MEDIUMINT_UNSIGNED(rtp.ab[i]->stats.slost[j]), c+"_sl"+str_j);
				}
				// build a_d50 - b_d300 fileds
				cdr_store.cdr.add(LIMIT_MEDIUMINT_UNSIGNED(rtp.ab[i]->stats.d50), c+"_d50");
				cdr_store.cdr.add(LIMIT_MEDIUMINT_UNSIGNED(rtp.ab[i]->stats.d70), c+"_d70");
				cdr_store.cdr.add(LIMIT_MEDIUMINT_UNSIGNED(rtp.ab[i]->stats.d90), c+"_d90");
				cdr_store.cdr.add(LIMIT_MEDIUMINT_UNSIGNED(rtp.ab[i]->stats.d120), c+"_d120");
				cdr_store.cdr.add(LIMIT_MEDIUMINT_UNSIGNED(rtp.ab[i]->stats.d150), c+"_d150");
				cdr_store.cdr.add(LIMIT_MEDIUMINT_UNSIGNED(rtp.ab[i]->stats.d200), c+"_d200");
				cdr_store.cdr.add(LIMIT_MEDIUMINT_UNSIGNED(rtp.ab[i]->stats.d300), c+"_d300");
				delay_sum[i] = rtp.ab[i]->stats.d50 * 60 + 
						rtp.ab[i]->stats.d70 * 80 + 
						rtp.ab[i]->stats.d90 * 105 + 
						rtp.ab[i]->stats.d120 * 135 +
						rtp.ab[i]->stats.d150 * 175 + 
						rtp.ab[i]->stats.d200 * 250 + 
						rtp.ab[i]->stats.d300 * 300;
				delay_cnt[i] = rtp.ab[i]->stats.d50 + 
						rtp.ab[i]->stats.d70 + 
						rtp.ab[i]->stats.d90 + 
						rtp.ab[i]->stats.d120 +
						rtp.ab[i]->stats.d150 + 
						rtp.ab[i]->stats.d200 + 
						rtp.ab[i]->stats.d300;
				delay_avg_mult100[i] = (delay_cnt[i] != 0  ? (int)round((double)delay_sum[i] / delay_cnt[i] * 100) : 0);
				cdr_store.cdr.add(LIMIT_MEDIUMINT_UNSIGNED(delay_sum[i]), c+"_delay_sum");
				cdr_store.cdr.add(LIMIT_MEDIUMINT_UNSIGNED(delay_cnt[i]), c+"_delay_cnt");
				cdr_store.cdr.add(LIMIT_MEDIUMINT_UNSIGNED(delay_avg_mult100[i]), c+"_delay_avg_mult100");
			}
			#endif
			
			// store source addr
			cdr_store.cdr.add(rtp.ab[i]->id.saddr, c+"_saddr", false, sqlDbSaveCall, sql_cdr_table);
			if(_saved_data) {
				_saved_data->saddr_exists[i] = true;
				_saved_data->saddr[i] = rtp.ab[i]->id.saddr;
			}

			#if not EXPERIMENTAL_LITE_RTP_MOD
			if(!opt_disable_cdr_fields_rtp) {
				// calculate MOS score for fixed 50ms 
				//double burstr, lossr;
				//burstr_calculate(rtp.ab[i]->jb.channel_fix1, rtp.ab[i]->stats.received, &burstr, &lossr, 0);
				//int mos_f1_mult10 = (int)round(calculate_mos(lossr, burstr, rtp.ab[i]->media.first_codec, rtp.ab[i]->stats.received) * 10);
				if(rtp.ab[i]->mos.f1_avg > 0) {
					int mos_f1_mult10 = (int)round(rtp.ab[i]->mos.f1_avg);
					cdr_store.cdr.add(LIMIT_TINYINT_UNSIGNED(mos_f1_mult10), c+"_mos_f1_mult10");
				}
				if(existsColumns.cdr_mos_min && rtp.ab[i]->mos.f1_avg > 0 && rtp.ab[i]->mos.f1_min > 0 && rtp.ab[i]->mos.f1_min != (uint8_t)-1) {
					cdr_store.cdr.add(LIMIT_TINYINT_UNSIGNED(rtp.ab[i]->mos.f1_min), c+"_mos_f1_min_mult10");
				}

				// calculate MOS score for fixed 200ms 
				//burstr_calculate(rtp.ab[i]->jb.channel_fix2, rtp.ab[i]->stats.received, &burstr, &lossr, 0);
				//int mos_f2_mult10 = (int)round(calculate_mos(lossr, burstr, rtp.ab[i]->media.first_codec, rtp.ab[i]->stats.received) * 10);
				if(rtp.ab[i]->mos.f2_avg > 0) {
					int mos_f2_mult10 = (int)round(rtp.ab[i]->mos.f2_avg);
					cdr_store.cdr.add(LIMIT_TINYINT_UNSIGNED(mos_f2_mult10), c+"_mos_f2_mult10");
					if(_saved_data) {
						_saved_data->mos_f2_ab[i] = LIMIT_TINYINT_UNSIGNED(mos_f2_mult10);
					}
				}
				if(existsColumns.cdr_mos_min && rtp.ab[i]->mos.f2_avg > 0 && rtp.ab[i]->mos.f2_min > 0 && rtp.ab[i]->mos.f2_min != (uint8_t)-1) {
					cdr_store.cdr.add(LIMIT_TINYINT_UNSIGNED(rtp.ab[i]->mos.f2_min), c+"_mos_f2_min_mult10");
				}

				// calculate MOS score for adaptive 500ms 
				//burstr_calculate(rtp.ab[i]->jb.channel_adapt, rtp.ab[i]->stats.received, &burstr, &lossr, 0);
				//int mos_adapt_mult10 = (int)round(calculate_mos(lossr, burstr, rtp.ab[i]->media.first_codec, rtp.ab[i]->stats.received) * 10);
				if(rtp.ab[i]->mos.AD_avg > 0) {
					int mos_adapt_mult10 = (int)round(rtp.ab[i]->mos.AD_avg);
					cdr_store.cdr.add(LIMIT_TINYINT_UNSIGNED(mos_adapt_mult10), c+"_mos_adapt_mult10");
				}
				if(existsColumns.cdr_mos_min && rtp.ab[i]->mos.AD_avg > 0 && rtp.ab[i]->mos.AD_min > 0 && rtp.ab[i]->mos.AD_min != (uint8_t)-1) {
					cdr_store.cdr.add(LIMIT_TINYINT_UNSIGNED(rtp.ab[i]->mos.AD_min), c+"_mos_adapt_min_mult10");
				}

				// silence MOS 
				if(existsColumns.cdr_mos_silence and rtp.ab[i]->mos.Silence_min != (uint8_t)-1) {
					int mos_silence_mult10 = (int)round(rtp.ab[i]->mos.Silence_avg);
					if(mos_silence_mult10 > 0) {
						cdr_store.cdr.add(LIMIT_TINYINT_UNSIGNED(mos_silence_mult10), c+"_mos_silence_mult10");
					}
					if(rtp.ab[i]->mos.Silence_min > 0) {
						cdr_store.cdr.add(LIMIT_TINYINT_UNSIGNED(rtp.ab[i]->mos.Silence_min), c+"_mos_silence_min_mult10");
					}
				}

				// XR MOS 
				if(existsColumns.cdr_mos_xr and rtp.ab[i]->rtcp_xr.counter_mos > 0) {
					int mos_xr_mult10 = (int)round(rtp.ab[i]->rtcp_xr.avgmos);
					if(mos_xr_mult10 > 0) {
						cdr_store.cdr.add(LIMIT_TINYINT_UNSIGNED(mos_xr_mult10), c+"_mos_xr_mult10");
					}
					if(rtp.ab[i]->rtcp_xr.minmos > 0) {
						cdr_store.cdr.add(LIMIT_TINYINT_UNSIGNED(rtp.ab[i]->rtcp_xr.minmos), c+"_mos_xr_min_mult10");
					}
				}

				mos_min_mult10[i] = rtp.ab[i]->mos_min_mult10_from_avg(opt_mosmin_f2);
				if(mos_min_mult10[i] >= 0) {
					cdr_store.cdr.add(LIMIT_TINYINT_UNSIGNED(mos_min_mult10[i]), c+"_mos_min_mult10");
				}

				if(rtp.ab[i]->rtcp.counter) {
					if(existsColumns.cdr_ab_rtcp_loss_is_smallint_type[i]) {
						cdr_store.cdr.add(LIMIT_SMALLINT_SIGNED_TO_UNSIGNED(rtp.ab[i]->rtcp.loss), c+"_rtcp_loss");
					} else if(existsColumns.cdr_ab_rtcp_loss_is_signed_type[i]) {
						cdr_store.cdr.add(LIMIT_MEDIUMINT_SIGNED(rtp.ab[i]->rtcp.loss), c+"_rtcp_loss");
					} else {
						cdr_store.cdr.add(LIMIT_MEDIUMINT_SIGNED_TO_UNSIGNED(rtp.ab[i]->rtcp.loss), c+"_rtcp_loss");
					}
					cdr_store.cdr.add(LIMIT_SMALLINT_UNSIGNED(rtp.ab[i]->rtcp.maxfr), c+"_rtcp_maxfr");
					rtcp_avgfr_mult10[i] = (int)round(rtp.ab[i]->rtcp.avgfr * 10);
					cdr_store.cdr.add(LIMIT_SMALLINT_UNSIGNED(rtcp_avgfr_mult10[i]), c+"_rtcp_avgfr_mult10");
					/* max jitter (interarrival jitter) may be 32bit unsigned int, so use MIN for sure (we use smallint unsigned) */
					int rtcp_maxjitter = (int)round((double)rtp.ab[i]->rtcp.maxjitter / get_ticks_bycodec(rtp.ab[i]->media.first_codec));
					rtcp_avgjitter_mult10[i] = (int)round(rtp.ab[i]->rtcp.avgjitter / get_ticks_bycodec(rtp.ab[i]->media.first_codec) * 10);
					if(rtcp_maxjitter * 10 < rtcp_avgjitter_mult10[i]) {
						++rtcp_maxjitter;
					}
					cdr_store.cdr.add(LIMIT_SMALLINT_UNSIGNED(rtcp_maxjitter), c+"_rtcp_maxjitter");
					cdr_store.cdr.add(LIMIT_SMALLINT_UNSIGNED(rtcp_avgjitter_mult10[i]), c+"_rtcp_avgjitter_mult10");
					if (existsColumns.cdr_rtcp_fraclost_pktcount)
						cdr_store.cdr.add(rtp.ab[i]->rtcp.fraclost_pkt_counter, c+"_rtcp_fraclost_pktcount");
				}
				if(existsColumns.cdr_rtp_ptime) {
					cdr_store.cdr.add(LIMIT_TINYINT_UNSIGNED(round(rtp.ab[i]->media.avg_ptime)), c+"_rtp_ptime", round(rtp.ab[i]->media.avg_ptime) == 0);
				}
				if(existsColumns.cdr_rtcp_rtd) {
					if(rtp.ab[i]->rtcp.rtd_rfc_count > 0) {
						cdr_store.cdr.add(LIMIT_SMALLINT_UNSIGNED(rtp.ab[i]->rtcp.rtd_rfc_max * 10), c+"_rtcp_maxrtd_mult10");
						cdr_store.cdr.add(LIMIT_SMALLINT_UNSIGNED(rtp.ab[i]->rtcp.rtd_rfc_sum * 10 / rtp.ab[i]->rtcp.rtd_rfc_count), c+"_rtcp_avgrtd_mult10");
					} else if(rtp.ab[i]->rtcp.rtd_ws_count > 0) {
						cdr_store.cdr.add(LIMIT_SMALLINT_UNSIGNED(rtp.ab[i]->rtcp.rtd_ws_max * 10), c+"_rtcp_maxrtd_mult10");
						cdr_store.cdr.add(LIMIT_SMALLINT_UNSIGNED(rtp.ab[i]->rtcp.rtd_ws_sum * 10 / rtp.ab[i]->rtcp.rtd_ws_count), c+"_rtcp_avgrtd_mult10");
						cdr_flags |= CDR_RTCP_RTD_USE_WS_METHOD;
					}
				}
			}
			if(existsColumns.cdr_ttl && rtp.ab[i]->ttl.count > 0) {
				cdr_store.cdr.add(rtp.ab[i]->ttl.min, c+"_ttl_min");
				cdr_store.cdr.add(rtp.ab[i]->ttl.max, c+"_ttl_max");
				cdr_store.cdr.add((int)round((double)rtp.ab[i]->ttl.sum / rtp.ab[i]->ttl.count * 10), c+"_ttl_avg_mult10");
			}
			#endif

		}
		if(fax.seenudptl && (fax.exists_udptl_data || !fax.not_acceptable)) {
			// T.38
			cdr_store.payload_rslt = 1000;
		} else if(fax.isfax == T30FAX && !fax.not_acceptable) {
			// T.30
			cdr_store.payload_rslt = 1001;
		} else if(payload[0] >= 0 || payload[1] >= 0) {
			cdr_store.payload_rslt = payload[0] >= 0 ? payload[0] : payload[1];
		}
		cdr_store.cdr.add(cdr_store.payload_rslt, "payload");
		if(_saved_data) {
			_saved_data->payload = cdr_store.payload_rslt;
			_saved_data->payload_null = false;
		}
		if(!opt_disable_cdr_fields_rtp) {
			if(jitter_mult10[0] >= 0 || jitter_mult10[1] >= 0) {
				cdr_store.cdr.add(LIMIT_MEDIUMINT_UNSIGNED(max(jitter_mult10[0], jitter_mult10[1])), 
					"jitter_mult10");
			}
			if(mos_min_mult10[0] >= 0 || mos_min_mult10[1] >= 0) {
				cdr_store.cdr.add(LIMIT_TINYINT_UNSIGNED(mos_min_mult10[0] >= 0 && mos_min_mult10[1] >= 0 ?
								min(mos_min_mult10[0], mos_min_mult10[1]) :
								(mos_min_mult10[0] >= 0 ? mos_min_mult10[0] : mos_min_mult10[1])),
					"mos_min_mult10");
				/* DEBUG
				unsigned mos = mos_min_mult10[0] >= 0 && mos_min_mult10[1] >= 0 ?
						min(mos_min_mult10[0], mos_min_mult10[1]) :
						(mos_min_mult10[0] >= 0 ? mos_min_mult10[0] : mos_min_mult10[1]);
				double v;
				string v_str;
				bool v_null;
				getChartCacheValue(_chartType_mos, &v, &v_str, &v_null, NULL);
				if((unsigned)(v * 10) != mos) {
					cout << "** MOS ** " << mos << " / " << (unsigned)(v * 10) << " / " << v << " / " << round(v * 10) / 10 << endl;
				}
				*/
			}
			if(packet_loss_perc_mult1000[0] >= 0 || packet_loss_perc_mult1000[1] >= 0) {
				cdr_store.cdr.add(LIMIT_MEDIUMINT_UNSIGNED(max(packet_loss_perc_mult1000[0], packet_loss_perc_mult1000[1])), 
					"packet_loss_perc_mult1000");
				/* DEBUG
				unsigned pl = max(packet_loss_perc_mult1000[0], packet_loss_perc_mult1000[1]);
				double v;
				string v_str;
				bool v_null;
				getChartCacheValue(_chartType_packet_lost, &v, &v_str, &v_null, NULL);
				if((unsigned)round(v * 1000) != pl) {
					cout << "** PL ** " << pl << " / " << (unsigned)(v * 1000) << " / " << v << " / " << round(v * 1000) / 1000 << endl;
				}
				*/
			}
			if(delay_sum[0] >= 0 || delay_sum[1] >= 0) {
				cdr_store.cdr.add(LIMIT_MEDIUMINT_UNSIGNED(max(delay_sum[0], delay_sum[1])), 
					"delay_sum");
			}
			if(delay_cnt[0] >= 0 || delay_cnt[1] >= 0) {
				cdr_store.cdr.add(LIMIT_MEDIUMINT_UNSIGNED(max(delay_cnt[0], delay_cnt[1])), 
					"delay_cnt");
			}
			if(delay_avg_mult100[0] >= 0 || delay_avg_mult100[1] >= 0) {
				cdr_store.cdr.add(LIMIT_MEDIUMINT_UNSIGNED(max(delay_avg_mult100[0], delay_avg_mult100[1])), 
					"delay_avg_mult100");
			}
			if(rtcp_avgfr_mult10[0] >= 0 || rtcp_avgfr_mult10[1] >= 0) {
				cdr_store.cdr.add(LIMIT_SMALLINT_UNSIGNED(rtcp_avgfr_mult10[0] >= 0 && rtcp_avgfr_mult10[1] >= 0 ?
								(int)round((rtcp_avgfr_mult10[0] + rtcp_avgfr_mult10[1]) / 2.) :
								(rtcp_avgfr_mult10[0] >= 0 ? rtcp_avgfr_mult10[0] : rtcp_avgfr_mult10[1])),
					"rtcp_avgfr_mult10");
			}
			if(rtcp_avgjitter_mult10[0] >= 0 || rtcp_avgjitter_mult10[1] >= 0) {
				cdr_store.cdr.add(LIMIT_SMALLINT_UNSIGNED(rtcp_avgjitter_mult10[0] >= 0 && rtcp_avgjitter_mult10[1] >= 0 ?
								(int)round((rtcp_avgjitter_mult10[0] + rtcp_avgjitter_mult10[1]) / 2.) :
								(rtcp_avgjitter_mult10[0] >= 0 ? rtcp_avgjitter_mult10[0] : rtcp_avgjitter_mult10[1])),
					"rtcp_avgjitter_mult10");
			}
		}
		
		if(lost[0] >= 0 || lost[1] >= 0) {
			cdr_store.cdr.add(LIMIT_MEDIUMINT_UNSIGNED(max(lost[0], lost[1])), 
				"lost");
		}

		#if not EXPERIMENTAL_LITE_RTP_MOD
		for(int i = 0; i < rtp_size(); i++) { RTP *rtp_i = rtp_stream_by_index(i);
			if(rtp_i->sdp.change_src_port) {
				cdr_flags |= rtp_i->id.iscaller ? CDR_CHANGE_SRC_PORT_CALLER : CDR_CHANGE_SRC_PORT_CALLED;
			}
			if(rtp_i->sdp.change_dst_port) {
				cdr_flags |= rtp_i->id.iscaller ? CDR_CHANGE_SRC_PORT_CALLED : CDR_CHANGE_SRC_PORT_CALLER;
			}
		}
		#endif
	} else if(rtcp_xr_streams_ab[0] || rtcp_xr_streams_ab[1]) {
		for(int i = 0; i < 2; i++) {
			if(!rtcp_xr_streams_ab[i]) continue;
			string c = i == 0 ? "a" : "b";
			cdr_store.cdr.add(rtcp_xr_streams_ab[i]->ip_port_src.ip, c+"_saddr", false, sqlDbSaveCall, sql_cdr_table);
			if(_saved_data) {
				_saved_data->saddr_exists[i] = true;
				_saved_data->saddr[i] = rtcp_xr_streams_ab[i]->ip_port_src.ip;
			}
			sRtcpXrStreamData *streams[2] = { rtcp_xr_streams_ab[i], NULL };
			streams[1] = rtcp_xr_streams.getOtherType(rtcp_xr_streams_ab[i]);
			for(int j = 0; j < 2; j++) {
				if(!streams[j]) continue;
				if(streams[j]->type == _rtcp_data_type_publish || streams[j]->type == _rtcp_data_type_rtcp_xr) {
					if(existsColumns.cdr_mos_xr and streams[j]->mos_lq_counter > 0) {
						if(streams[j]->mos_lq_min > 0) {
							cdr_store.cdr.add(LIMIT_TINYINT_UNSIGNED(streams[j]->mos_lq_min), c+"_mos_xr_min_mult10");
						}
						if(streams[j]->mos_lq_avg > 0) {
							cdr_store.cdr.add(LIMIT_TINYINT_UNSIGNED(streams[j]->mos_lq_avg), c+"_mos_xr_mult10");
						}
					}
				} else if(streams[j]->type == _rtcp_data_type_rtcp_sr_rr) {
					if(streams[j]->loss_counter > 0) {
						if(existsColumns.cdr_ab_rtcp_loss_is_smallint_type[i]) {
							cdr_store.cdr.add(LIMIT_SMALLINT_SIGNED_TO_UNSIGNED(streams[j]->loss), c+"_rtcp_loss");
						} else if(existsColumns.cdr_ab_rtcp_loss_is_signed_type[i]) {
							cdr_store.cdr.add(LIMIT_MEDIUMINT_SIGNED(streams[j]->loss), c+"_rtcp_loss");
						} else {
							cdr_store.cdr.add(LIMIT_MEDIUMINT_SIGNED_TO_UNSIGNED(streams[j]->loss), c+"_rtcp_loss");
						}
					}
					if(streams[j]->fr_lost_counter > 0) {
						cdr_store.cdr.add(LIMIT_SMALLINT_UNSIGNED(streams[j]->fr_lost_max), c+"_rtcp_maxfr");
						cdr_store.cdr.add(LIMIT_SMALLINT_UNSIGNED((int)round(streams[j]->fr_lost_avg * 10)), c+"_rtcp_avgfr_mult10");
					}
					if(streams[j]->jitter_counter > 0 && streams[j]->ticks_bycodec > 0) {
						int rtcp_maxjitter = (int)round((double)streams[j]->jitter_max / streams[j]->ticks_bycodec);
						int rtcp_avgjitter_mult10 = (int)round(streams[j]->jitter_avg / streams[j]->ticks_bycodec * 10);
						if(rtcp_maxjitter * 10 < rtcp_avgjitter_mult10) {
							++rtcp_maxjitter;
						}
						cdr_store.cdr.add(LIMIT_SMALLINT_UNSIGNED(rtcp_maxjitter), c+"_rtcp_maxjitter");
						cdr_store.cdr.add(LIMIT_SMALLINT_UNSIGNED(rtcp_avgjitter_mult10), c+"_rtcp_avgjitter_mult10");
					}
				}
			}
		}
		if(!rtcp_xr_streams_ab[0] || !rtcp_xr_streams_ab[1]) {
			for(int i = 0; i < 2; i++) {
				if(!rtcp_xr_streams_ab[i]) continue;
				string c = i == 0 ? "b" : "a";
				cdr_store.cdr.add(rtcp_xr_streams_ab[i]->ip_port_dst.ip, c+"_saddr", false, sqlDbSaveCall, sql_cdr_table);
				if(_saved_data) {
					_saved_data->saddr_exists[i == 0 ? 1 : 0] = true;
					_saved_data->saddr[i == 0 ? 1 : 0] = rtcp_xr_streams_ab[i]->ip_port_dst.ip;
				}
			}
		}
	} else if(qos.ipfix.size() > 0) {
		if(sverb.rtp_streams) {
			cout << "IPFIX RTP STREAMS - " << id.call_id << endl;
			for(vector<sIPFixQosStreamStat>::iterator iter = qos.ipfix.begin(); iter != qos.ipfix.end(); iter++) {
				cout << " *** " 
				     << iter->SrcIP.getString() << ":" << iter->SrcPort
				     << " -> " 
				     << iter->DstIP.getString() << ":" << iter->DstPort
				     << "  " << (iter->iscaller ? "iscaller" : "iscalled")
				     << endl;
			}
		}
		sIPFixQosStreamStat *ipfix_qos_streams_ab[2] = { NULL, NULL };
		qos.ipfix.findAB(ipfix_qos_streams_ab);
		int payload_rslt = -1;
		int mos_mult10_min = -1;
		int packet_loss_perc_mult1000_max = -1;
		int jitter_mult10_max = -1;
		for(int i = 0; i < 2; i++) {
			if(!ipfix_qos_streams_ab[i]) continue;
			string c = i == 0 ? "a" : "b";
			if(opt_ipfix_qos_fill_codec) {
				cdr_store.cdr.add(ipfix_qos_streams_ab[i]->CodecType, c+"_payload");
				if(_saved_data) {
					_saved_data->payload_ab[i] = ipfix_qos_streams_ab[i]->CodecType;
				}
				if(payload_rslt < 0) {
					payload_rslt = ipfix_qos_streams_ab[i]->CodecType;
				}
			}
			cdr_store.cdr.add(ipfix_qos_streams_ab[i]->SrcIP, c+"_saddr", false, sqlDbSaveCall, sql_cdr_table);
			if(_saved_data) {
				_saved_data->saddr_exists[i] = true;
				_saved_data->saddr[i] = ipfix_qos_streams_ab[i]->SrcIP;
			}
			cdr_store.cdr.add(LIMIT_MEDIUMINT_UNSIGNED(ipfix_qos_streams_ab[i]->RtpPackets), c+"_received");
			cdr_store.cdr.add(LIMIT_MEDIUMINT_UNSIGNED(ipfix_qos_streams_ab[i]->RtpLostPackets), c+"_lost");
			if(ipfix_qos_streams_ab[i]->Mos > 0) {
				cdr_store.cdr.add(LIMIT_TINYINT_UNSIGNED((int)round((double)ipfix_qos_streams_ab[i]->Mos/10)), c+"_mos_f2_mult10");
				if(_saved_data) {
					_saved_data->mos_f2_ab[i] = LIMIT_TINYINT_UNSIGNED((int)round((double)ipfix_qos_streams_ab[i]->Mos/10));
				}
			}
			int ticks_bycodec = 8;
			if(opt_ipfix_qos_fill_jitter) {
				ticks_bycodec = get_ticks_bycodec(ipfix_qos_streams_ab[i]->CodecType);
				cdr_store.cdr.add(LIMIT_SMALLINT_UNSIGNED(round((double)ipfix_qos_streams_ab[i]->RtpMaxJitter / ticks_bycodec)), c+"_maxjitter");
				cdr_store.cdr.add(LIMIT_MEDIUMINT_UNSIGNED(round((double)ipfix_qos_streams_ab[i]->RtpAvgJitter / ticks_bycodec) * 10), c+"_avgjitter_mult10");
				cdr_store.cdr.add(LIMIT_SMALLINT_UNSIGNED(round((double)ipfix_qos_streams_ab[i]->RtcpMaxJitter / ticks_bycodec)), c+"_rtcp_maxjitter");
				cdr_store.cdr.add(LIMIT_SMALLINT_UNSIGNED(round((double)ipfix_qos_streams_ab[i]->RtcpAvgJitter / ticks_bycodec) * 10), c+"_rtcp_avgjitter_mult10");
			}
			if(ipfix_qos_streams_ab[i]->Mos > 0) {
				int _mos_mult_10 = (int)round((double)ipfix_qos_streams_ab[i]->Mos/10);
				if(mos_mult10_min < 0 || _mos_mult_10 < mos_mult10_min) {
					mos_mult10_min = _mos_mult_10;
				}
			}
			u_int32_t total_packets = ipfix_qos_streams_ab[i]->RtpPackets + ipfix_qos_streams_ab[i]->RtpLostPackets;
			if(total_packets > 0) {
				int _packet_loss_perc_mult1000 = (int)round((double)ipfix_qos_streams_ab[i]->RtpLostPackets / total_packets * 100 * 1000);
				if(_packet_loss_perc_mult1000 > packet_loss_perc_mult1000_max) {
					packet_loss_perc_mult1000_max = _packet_loss_perc_mult1000;
				}
			}
			if(opt_ipfix_qos_fill_jitter) {
				int _jitter_mult10 = (int)(round((double)ipfix_qos_streams_ab[i]->RtpAvgJitter / ticks_bycodec) * 10);
				if(_jitter_mult10 > jitter_mult10_max) {
					jitter_mult10_max = _jitter_mult10;
				}
			}
		}
		if(mos_mult10_min >= 0) {
			cdr_store.cdr.add(LIMIT_TINYINT_UNSIGNED(mos_mult10_min), "mos_min_mult10");
		}
		if(packet_loss_perc_mult1000_max >= 0) {
			cdr_store.cdr.add(LIMIT_MEDIUMINT_UNSIGNED(packet_loss_perc_mult1000_max), "packet_loss_perc_mult1000");
		}
		if(jitter_mult10_max >= 0) {
			cdr_store.cdr.add(LIMIT_MEDIUMINT_UNSIGNED(jitter_mult10_max), "jitter_mult10");
		}
		if(payload_rslt >= 0) {
			cdr_store.cdr.add(payload_rslt, "payload");
			if(_saved_data) {
				_saved_data->payload = payload_rslt;
				_saved_data->payload_null = false;
			}
		}
	}

	if(opt_dscp && existsColumns.cdr_dscp) {
		cdr_store.cdr.add((dscp_a << 24) + (dscp_b << 16) + (dscp_c << 8) + dscp_d, "dscp");
		if(_saved_data) {
			_saved_data->dscp_rtp[0] = dscp_c;
			_saved_data->dscp_rtp[1] = dscp_d;
		}
	}
	if(existsColumns.cdr_ttl && ttl.count > 0) {
		cdr_store.cdr.add(ttl.min, "ttl_min");
		cdr_store.cdr.add(ttl.max, "ttl_max");
		cdr_store.cdr.add((int)round((double)ttl.sum / ttl.count * 10), "ttl_avg_mult10");
	}

	cdr_result.rslt_flags = cdr_flags;
	if(cdr_flags && existsColumns.cdr_flags) {
		cdr_store.cdr.add(cdr_flags, "flags");
	}
	
	if(existsColumns.cdr_max_retransmission_invite) {
		unsigned max_retrans = getMaxRetransmissionInvite(c_branch);
		if(max_retrans > 0) {
			cdr_store.cdr.add(max_retrans, "max_retransmission_invite");
		}
		if(_saved_data) {
			_saved_data->max_retransmission_invite = max_retrans;
		}
	}
	
	list<string> billingAggregationsInserts;
	if(timing.connect_time_us && billing && billing->isSet()) {
		double operator_price = 0; 
		double customer_price = 0;
		unsigned operator_currency_id = 0;
		unsigned customer_currency_id = 0;
		unsigned operator_id = 0;
		unsigned customer_id = 0;
		if(billing->billing(calltime_s(), connect_duration_s(),
				    getSipcallerip(c_branch), c_branch->sipcalledip_rslt,
				    c_branch->caller.c_str(), get_called(c_branch),
				    c_branch->caller_domain.c_str(), get_called_domain(c_branch),
				    c_branch->digest_username.c_str(),
				    &operator_price, &customer_price,
				    NULL, NULL,
				    &operator_currency_id, &customer_currency_id,
				    &operator_id, &customer_id)) {
			if(existsColumns.cdr_price_operator_mult1000000) {
				cdr_store.cdr.add(round(operator_price * 1000000), "price_operator_mult1000000", operator_id == 0);
			} else if(existsColumns.cdr_price_operator_mult100) {
				cdr_store.cdr.add(round(operator_price * 100), "price_operator_mult100", operator_id == 0);
			}
			if(existsColumns.cdr_price_customer_mult1000000) {
				cdr_store.cdr.add(round(customer_price * 1000000), "price_customer_mult1000000", customer_id == 0);
			} else if(existsColumns.cdr_price_customer_mult100) {
				cdr_store.cdr.add(round(customer_price * 100), "price_customer_mult100", customer_id == 0);
			}
			if(existsColumns.cdr_price_operator_currency_id) {
				cdr_store.cdr.add(operator_currency_id, "price_operator_currency_id", operator_currency_id == 0);
			}
			if(existsColumns.cdr_price_customer_currency_id) {
				cdr_store.cdr.add(customer_currency_id, "price_customer_currency_id", customer_currency_id == 0);
			}
			if(operator_price > 0 || customer_price > 0) {
				billing->saveAggregation(calltime_s(),
							 getSipcallerip(c_branch), c_branch->sipcalledip_rslt,
							 c_branch->caller.c_str(), get_called(c_branch),
							 c_branch->caller_domain.c_str(), get_called_domain(c_branch),
							 operator_price, customer_price,
							 operator_currency_id, customer_currency_id,
							 &billingAggregationsInserts);
				this->cdr_store.price_customer = customer_price;
				this->cdr_store.price_operator = operator_price;
			}
		} else {
			if(existsColumns.cdr_price_operator_currency_id) {
				cdr_store.cdr.add(255, "price_operator_currency_id");
			}
			if(existsColumns.cdr_price_customer_currency_id) {
				cdr_store.cdr.add(255, "price_customer_currency_id");
			}
		}
	}
	
	if(getSpoolIndex() && existsColumns.cdr_next_spool_index) {
		cdr_store.cdr_next.add(getSpoolIndex(), "spool_index");
	}
	
	if(opt_cdr_country_code) {
		CountryDetectApplyReload();
		string sipcallerip_country_code = getCountryByIP(getSipcallerip(c_branch), true);
		string sipcalledip_country_code = getCountryByIP(c_branch->sipcalledip_rslt, true);
		string caller_number_country_code = getCountryByPhoneNumber(c_branch->caller.c_str(), getSipcallerip(c_branch), true);
		string called_number_country_code = getCountryByPhoneNumber(get_called(c_branch), c_branch->sipcalledip_rslt, true);
		if(opt_cdr_country_code == 2) {
			cdr_store.cdr_country_code.add(getCountryIdByCode(sipcallerip_country_code.c_str()), "sipcallerip_country_code");
			cdr_store.cdr_country_code.add(getCountryIdByCode(sipcalledip_country_code.c_str()), "sipcalledip_country_code");
			cdr_store.cdr_country_code.add(getCountryIdByCode(caller_number_country_code.c_str()), "caller_number_country_code");
			cdr_store.cdr_country_code.add(getCountryIdByCode(called_number_country_code.c_str()), "called_number_country_code");
		} else {
			cdr_store.cdr_country_code.add(sipcallerip_country_code, "sipcallerip_country_code");
			cdr_store.cdr_country_code.add(sipcalledip_country_code, "sipcalledip_country_code");
			cdr_store.cdr_country_code.add(caller_number_country_code, "caller_number_country_code");
			cdr_store.cdr_country_code.add(called_number_country_code, "called_number_country_code");
		}
		if(_saved_data) {
			_saved_data->countries_set = true;
			_saved_data->caller_country = caller_number_country_code;
			_saved_data->called_country = called_number_country_code;
			_saved_data->callerip_country = sipcallerip_country_code;
			_saved_data->calledip_country = sipcalledip_country_code;
		}
		if(existsColumns.cdr_country_code_calldate) {
			cdr_store.cdr_country_code.add_calldate(calltime_us(), "calldate", existsColumns.cdr_child_country_code_calldate_ms);
		}
	}
	
	adjustSipResponse(c_branch->lastSIPresponse);
	if(_saved_data) {
		if(cdr_store.rtp_rows_count > 0) {
			for(unsigned i = 0; i < cdr_store.rtp_rows_count; i++) {
				RTP *rtp_i = rtp_rows_stream_by_index(i);
				int codec = rtp_i ? rtp_i->first_codec_() : -1;
				if(codec >= 0) {
					_saved_data->rtp_rows_payloads.insert(codec);
				}
			}
		} else if(qos.ipfix.size() > 0 && opt_ipfix_qos_fill_rtp_streams && opt_ipfix_qos_fill_codec) {
			for(unsigned i = 0; i < qos.ipfix.size(); i++) {
				_saved_data->rtp_rows_payloads.insert(qos.ipfix[i].CodecType);
			}
		}
		for(unsigned i = 0; i < rtp_streams_size(); i++) {
			sSavedData::sRtpStream stream;
			if(getRtpStreamData(i, &stream)) {
				_saved_data->rtp_streams.push_back(stream);
			}
		}
		if(opt_save_sdp_ipport) {
			_saved_data->sdp_streams = cdr_store.sdp_rows_list;
		}
		cdr_result.saved_data = _saved_data;
	}
	
	if((useChartsCacheInProcessCall() && sverb.charts_cache_only) ||
	   (useCdrStatInProcessCall() && sverb.cdr_stat_only) ||
	   (useCdrProblemsInProcessCall() && sverb.cdr_problems_only) ||
	   (useCdrSummaryInProcessCall() && sverb.cdr_summary_only)) {
		return(0);
	}
	
	if(enableBatchIfPossible && isSqlDriver("mysql")) {
		string query_str;
		
		if(useSetId()) {
			cdr_store.cdr.add_cb_string(c_branch->lastSIPresponse, "lastSIPresponse_id", cSqlDbCodebook::_cb_sip_response);
		} else {
			unsigned _cb_id = dbData->getCbId(cSqlDbCodebook::_cb_sip_response, c_branch->lastSIPresponse, false, true);
			if(_cb_id) {
				cdr_store.cdr.add(_cb_id, "lastSIPresponse_id");
			} else {
				query_str += cdr_store.cdr.add_id_or_insert("lastSIPresponse_id", "getIdOrInsertSIPRES", "lSresp_id", "", c_branch->lastSIPresponse, "cdr_sip_response", "lastSIPresponse");
			}
		}
		if(opt_cdr_reason_string_enable && existsColumns.cdr_reason) {
			if(!c_branch->reason_sip_text.empty()) {
				if(useSetId()) {
					cdr_store.cdr.add_cb_string(c_branch->reason_sip_text, "reason_sip_text_id", cSqlDbCodebook::_cb_reason_sip);
				} else {
					unsigned _cb_id = dbData->getCbId(cSqlDbCodebook::_cb_reason_sip, c_branch->reason_sip_text.c_str(), false, true);
					if(_cb_id) {
						cdr_store.cdr.add(_cb_id, "reason_sip_text_id");
					} else {
						query_str += cdr_store.cdr.add_id_or_insert("reason_sip_text_id", "getIdOrInsertREASON", "r_sip_tid", "1,", c_branch->reason_sip_text, "cdr_reason", "reason");
					}
				}
			}
			if(!c_branch->reason_q850_text.empty()) {
				if(useSetId()) {
					cdr_store.cdr.add_cb_string(c_branch->reason_q850_text, "reason_q850_text_id", cSqlDbCodebook::_cb_reason_q850);
				} else {
					unsigned _cb_id = dbData->getCbId(cSqlDbCodebook::_cb_reason_q850, c_branch->reason_q850_text.c_str(), false, true);
					if(_cb_id) {
						cdr_store.cdr.add(_cb_id, "reason_q850_text_id");
					} else {
						query_str += cdr_store.cdr.add_id_or_insert("reason_q850_text_id", "getIdOrInsertREASON", "r_q850_tid", "2,", c_branch->reason_q850_text, "cdr_reason", "reason");
					}
				}
			}
		}
		if(opt_cdr_ua_enable) {
			if(!c_branch->a_ua_rslt.empty()) {
				if(useSetId()) {
					cdr_store.cdr.add_cb_string(c_branch->a_ua_rslt, "a_ua_id", cSqlDbCodebook::_cb_ua);
				} else {
					unsigned _cb_id = dbData->getCbId(cSqlDbCodebook::_cb_ua, c_branch->a_ua_rslt, false, true);
					if(_cb_id) {
						cdr_store.cdr.add(_cb_id, "a_ua_id");
					} else {
						query_str += cdr_store.cdr.add_id_or_insert("a_ua_id", "getIdOrInsertUA", "uaA_id", "", c_branch->a_ua_rslt, "cdr_ua", "ua");
					}
				}
			}
			if(!c_branch->b_ua_rslt.empty()) {
				if(useSetId()) {
					cdr_store.cdr.add_cb_string(c_branch->b_ua_rslt, "b_ua_id", cSqlDbCodebook::_cb_ua);
				} else {
					unsigned _cb_id = dbData->getCbId(cSqlDbCodebook::_cb_ua, c_branch->b_ua_rslt, false, true);
					if(_cb_id) {
						cdr_store.cdr.add(_cb_id, "b_ua_id");
					} else {
						query_str += cdr_store.cdr.add_id_or_insert("b_ua_id", "getIdOrInsertUA", "uaB_id", "", c_branch->b_ua_rslt, "cdr_ua", "ua");
					}
				}
			}
		}
		
		extern int opt_cdr_check_exists_callid;
		extern string opt_cdr_check_unique_callid_in_sensors;
		extern set<int> opt_cdr_check_unique_callid_in_sensors_list;
		extern bool opt_cdr_check_duplicity_callid_in_next_pass_insert;
		string cdr_callid_lock_name;
		if(!useNewStore() &&
		   (opt_cdr_check_exists_callid ||
		    opt_cdr_check_unique_callid_in_sensors_list.size() ||
		    opt_cdr_check_duplicity_callid_in_next_pass_insert)) {
			// check if exists call-id & rtp records - begin if
			if(opt_cdr_check_exists_callid ||
			   opt_cdr_check_unique_callid_in_sensors_list.size()) {
				if(opt_cdr_check_exists_callid == 2) {
					cdr_callid_lock_name = "vm_cdr_callid_";
					if(opt_cdr_check_unique_callid_in_sensors_list.size()) {
						cdr_callid_lock_name += GetStringMD5(fbasename + opt_cdr_check_unique_callid_in_sensors);
					} else {
						cdr_callid_lock_name += GetStringMD5(fbasename);
					}
					query_str +=
						"do get_lock('" + cdr_callid_lock_name + "', 60);\n";
				}
				string condIdSensor;
				if(opt_cdr_check_unique_callid_in_sensors_list.size()) {
					string inSensors;
					bool nullSensor = false;
					for(set<int>::iterator iter = opt_cdr_check_unique_callid_in_sensors_list.begin();
					    iter != opt_cdr_check_unique_callid_in_sensors_list.end();
					    iter++) {
						if(*iter > -1) {
							if(!inSensors.empty()) {
								inSensors += ',';
							}
							inSensors += intToString(*iter);
						} else {
							nullSensor = true;
						}
					}
					if(!inSensors.empty()) {
						condIdSensor = "id_sensor in (" + inSensors + ")";
					}
					if(nullSensor) {
						string condNullSensor = "id_sensor is null";
						if(!condIdSensor.empty()) {
							condIdSensor = "(" + condIdSensor + " or " + condNullSensor + ")";
						} else {
							condIdSensor = condNullSensor;
						}
					}
				} else if(opt_cdr_check_exists_callid != 2) {
					condIdSensor = useSensorId > -1 ? 
							"id_sensor = " + intToString(useSensorId) : 
							"id_sensor is null";
				}
				query_str += string(
					"set @exists_call_id = coalesce(\n") +
					"(select cdr.ID from cdr\n" +
					" join cdr_next on (cdr_next.cdr_ID = cdr.ID and cdr_next.calldate = cdr.calldate)\n" +
					" where cdr.calldate > ('" + sqlDateTimeString(calltime_s()) + "' - interval 1 hour) and\n" +
					"       cdr.calldate < ('" + sqlDateTimeString(calltime_s()) + "' + interval 1 hour) and\n" +
					"       " + (!condIdSensor.empty() ? (condIdSensor + " and\n") : "") +
					"       fbasename = BINARY '" + sqlEscapeString(fbasename) + "' limit 1), 0);\n";
				query_str += string(
					"set @exists_rtp =\n") +
					"if(@exists_call_id,\n" +
					"   exists (select * from cdr_rtp where cdr_id = @exists_call_id),\n" +
					"   0);\n";
				bool existsRtp = false;
				for(int i = 0; i < rtp_size(); i++) { RTP *rtp_i = rtp_stream_by_index(i);
					if(rtp_i and rtp_i->received_()) {
						existsRtp = true;
						break;
					}
				}
				query_str += string(
					"if @exists_call_id and not @exists_rtp and ") + (existsRtp ? "1" : "0") + " then\n" +
					"  delete from cdr where id = @exists_call_id;\n" +
					"  delete from cdr_next where cdr_id = @exists_call_id;\n";
				if(custom_headers_cdr) {
					query_str += custom_headers_cdr->getDeleteQuery("@exists_call_id", "  ", ";\n");
				}
				query_str += string("") +
					(opt_cdr_country_code ? "  delete from cdr_country_code where cdr_id = @exists_call_id;\n" : "") +
					"  delete from cdr_rtp where cdr_id = @exists_call_id;\n" +
					(opt_save_energylevels ? "  delete from cdr_rtp_energylevels where cdr_id = @exists_call_id;\n" : "") +
					(enable_save_dtmf_db ? "  delete from cdr_dtmf where cdr_id = @exists_call_id;\n" : "") +
					"  delete from cdr_sipresp where cdr_id = @exists_call_id;\n" +
					(opt_pcap_dump_tar ? "  delete from cdr_tar_part where cdr_id = @exists_call_id;\n" : "") +
					(opt_save_sdp_ipport ? "  delete from cdr_sdp where cdr_id = @exists_call_id;\n" : "") +
					"  delete from cdr_text_data where cdr_id = @exists_call_id;\n" +
					"  set @exists_call_id = 0;\n" +
					"end if;\n";
				query_str += "if not @exists_call_id then\n";
			} else if(opt_cdr_check_duplicity_callid_in_next_pass_insert) {
				query_str += "__NEXT_PASS_QUERY_BEGIN__";
				query_str += string(
					"set @exists_call_id = coalesce(\n") +
					"(select cdr.ID from cdr\n" +
					" join cdr_next on (cdr_next.cdr_ID = cdr.ID and cdr_next.calldate = cdr.calldate)\n" +
					" where cdr.calldate > ('" + sqlDateTimeString(calltime_s()) + "' - interval 1 minute) and\n" +
					"       cdr.calldate < ('" + sqlDateTimeString(calltime_s()) + "' + interval 1 minute) and\n" +
					"       " + (useSensorId > -1 ? 
						      "id_sensor = " + intToString(useSensorId) : 
						      "id_sensor is null") + " and\n" +
					"       fbasename = BINARY '" + sqlEscapeString(fbasename) + "' limit 1), 0);\n";
				query_str += "if not @exists_call_id then\n";
				query_str += "__NEXT_PASS_QUERY_END__";
			}
		}
		
		if(useNewStore()) {
			if(useSetId()) {
				cdr_store.cdr.add(MYSQL_VAR_PREFIX + MYSQL_MAIN_INSERT_ID, "ID");
			} else {
				query_str += MYSQL_GET_MAIN_INSERT_ID_OLD;
			}
		}
		if(!useCsvStoreFormat()) {
			query_str += MYSQL_ADD_QUERY_END(MYSQL_MAIN_INSERT + 
				     sqlDbSaveCall->insertQuery(sql_cdr_table, cdr_store.cdr));
		}
		if(useNewStore()) {
			if(!useSetId()) {
				query_str += MYSQL_GET_MAIN_INSERT_ID + 
					     MYSQL_IF_MAIN_INSERT_ID;
			}
		} else {
			query_str += "if row_count() > 0 then\n" +
				     MYSQL_GET_MAIN_INSERT_ID;
		}
		
		cdr_store.cdr_next.add(MYSQL_VAR_PREFIX + MYSQL_MAIN_INSERT_ID, "cdr_ID");
		if(useCsvStoreFormat()) {
			query_str += MYSQL_MAIN_INSERT_CSV_HEADER("cdr_next") + cdr_store.cdr_next.implodeFields(",", "\"") + MYSQL_CSV_END +
				     MYSQL_MAIN_INSERT_CSV_ROW("cdr_next") + cdr_store.cdr_next.implodeContentTypeToCsv(true) + MYSQL_CSV_END;
		} else {
			query_str += MYSQL_ADD_QUERY_END(MYSQL_NEXT_INSERT_GROUP + 
				     sqlDbSaveCall->insertQuery(sql_cdr_next_table, cdr_store.cdr_next));
		}
		
		if(!cdr_callid_lock_name.empty()) {
			query_str +=
				"do release_lock('" + cdr_callid_lock_name + "');\n";
		}
		
		bool existsNextCh = false;
		for(unsigned i = 0; i < CDR_NEXT_MAX; i++) {
			if(cdr_next_ch_name[i][0]) {
				cdr_store.cdr_next_ch[i].add(MYSQL_VAR_PREFIX + MYSQL_MAIN_INSERT_ID, "cdr_ID");
				if(useCsvStoreFormat()) {
					query_str += MYSQL_MAIN_INSERT_CSV_HEADER(cdr_next_ch_name[i]) + cdr_store.cdr_next_ch[i].implodeFields(",", "\"") + MYSQL_CSV_END +
						     MYSQL_MAIN_INSERT_CSV_ROW(cdr_next_ch_name[i]) + cdr_store.cdr_next_ch[i].implodeContentTypeToCsv(true) + MYSQL_CSV_END;
				} else {
					query_str += MYSQL_ADD_QUERY_END(MYSQL_NEXT_INSERT_GROUP + 
						     sqlDbSaveCall->insertQuery(cdr_next_ch_name[i], cdr_store.cdr_next_ch[i]));
				}
				existsNextCh = true;
			}
		}
		if(existsNextCh && custom_headers_cdr) {
			if(useCsvStoreFormat()) {
				// TODO
			} else {
				string queryForSaveUseInfo = custom_headers_cdr->getQueryForSaveUseInfo(this, INVITE, NULL);
				if(!queryForSaveUseInfo.empty()) {
					vector<string> queryForSaveUseInfo_vect = split(queryForSaveUseInfo.c_str(), ";");
					for(unsigned i = 0; i < queryForSaveUseInfo_vect.size(); i++) {
						query_str += MYSQL_ADD_QUERY_END(queryForSaveUseInfo_vect[i]);
					}
				}
			}
		}
		
		if(opt_cdr_country_code) {
			cdr_store.cdr_country_code.add(MYSQL_VAR_PREFIX + MYSQL_MAIN_INSERT_ID, "cdr_ID");
			if(useCsvStoreFormat()) {
				query_str += MYSQL_MAIN_INSERT_CSV_HEADER("cdr_country_code") + cdr_store.cdr_country_code.implodeFields(",", "\"") + MYSQL_CSV_END +
					     MYSQL_MAIN_INSERT_CSV_ROW("cdr_country_code") + cdr_store.cdr_country_code.implodeContentTypeToCsv(true) + MYSQL_CSV_END;
			} else {
				query_str += MYSQL_ADD_QUERY_END(MYSQL_NEXT_INSERT_GROUP + 
					     sqlDbSaveCall->insertQuery("cdr_country_code", cdr_store.cdr_country_code));
			}
		}

		if(!useNewStore() &&
		   (sql_cdr_table_last30d[0] ||
		    sql_cdr_table_last7d[0] ||
		    sql_cdr_table_last1d[0])) {
			cdr_store.cdr.add(MYSQL_VAR_PREFIX + MYSQL_MAIN_INSERT_ID, "ID");
			if(sql_cdr_table_last30d[0]) {
				query_str += sqlDbSaveCall->insertQuery(sql_cdr_table_last30d, cdr_store.cdr) + ";\n";
			}
			if(sql_cdr_table_last7d[0]) {
				query_str += sqlDbSaveCall->insertQuery(sql_cdr_table_last7d, cdr_store.cdr) + ";\n";
			}
			if(sql_cdr_table_last1d[0]) {
				query_str += sqlDbSaveCall->insertQuery(sql_cdr_table_last1d, cdr_store.cdr) + ";\n";
			}
		}
		
		if(opt_cdrproxy) {
			vector<SqlDb_row> cdrproxy_rows;
			for(set<vmIP>::iterator iter_undup = proxies_undup.begin(); iter_undup != proxies_undup.end(); iter_undup++) {
				SqlDb_row cdrproxy;
				cdrproxy.setIgnoreCheckExistsField();
				cdrproxy.add(MYSQL_VAR_PREFIX + MYSQL_MAIN_INSERT_ID, "cdr_ID");
				cdrproxy.add_calldate(calltime_us(), "calldate", existsColumns.cdr_child_proxy_calldate_ms);
				cdrproxy.add((vmIP)(*iter_undup), "dst", false, sqlDbSaveCall, sql_cdr_proxy_table.c_str() );
				if(opt_mysql_enable_multiple_rows_insert) {
					cdrproxy_rows.push_back(cdrproxy);
				} else {
					query_str += MYSQL_ADD_QUERY_END(MYSQL_NEXT_INSERT_GROUP + 
						     sqlDbSaveCall->insertQuery(sql_cdr_proxy_table, cdrproxy));
				}
			}
			if(opt_mysql_enable_multiple_rows_insert && cdrproxy_rows.size()) {
				if(useCsvStoreFormat()) {
					query_str += MYSQL_MAIN_INSERT_CSV_HEADER("cdr_proxy") + cdrproxy_rows[0].implodeFields(",", "\"") + MYSQL_CSV_END;
					for(unsigned i = 0; i < cdrproxy_rows.size(); i++) {
						query_str += MYSQL_MAIN_INSERT_CSV_ROW("cdr_proxy") + cdrproxy_rows[i].implodeContentTypeToCsv(true) + MYSQL_CSV_END;
					}
				} else {
					query_str += MYSQL_ADD_QUERY_END(MYSQL_NEXT_INSERT_GROUP + 
						     sqlDbSaveCall->insertQueryWithLimitMultiInsert(sql_cdr_proxy_table, &cdrproxy_rows, opt_mysql_max_multiple_rows_insert, 
												    MYSQL_QUERY_END.c_str(), MYSQL_QUERY_END_SUBST.c_str()), false);
				}
			}
		}
		
		if(is_multibranch() && existsColumns.cdr_next_branches) {
			vector<CallBranch*> next_branches;
			if(branches.first.branch_id != c_branch->branch_id) {
				next_branches.push_back(&branches.first);
			}
			for(unsigned i = 0; i < this->branches.next.size(); i++) {
				if(this->branches.next[i]->branch_id != c_branch->branch_id) {
					next_branches.push_back(this->branches.next[i]);
				}
			}
			vector<SqlDb_row> next_branches_rows;
			for(unsigned i = 0; i < next_branches.size(); i++) {
				CallBranch *n_branch = next_branches[i];
				SqlDb_row next_branch_row;
				prepareDbRow_cdr_next_branches(next_branch_row, n_branch, i, sql_cdr_next_branches_table, true, &query_str);
				if(opt_mysql_enable_multiple_rows_insert) {
					next_branches_rows.push_back(next_branch_row);
				} else {
					query_str += MYSQL_ADD_QUERY_END(MYSQL_NEXT_INSERT + 
						     sqlDbSaveCall->insertQuery(sql_cdr_next_branches_table, next_branch_row));
				}
			}
			if(opt_mysql_enable_multiple_rows_insert && next_branches_rows.size()) {
				if(useCsvStoreFormat()) {
					query_str += MYSQL_MAIN_INSERT_CSV_HEADER(sql_cdr_next_branches_table) + next_branches_rows[0].implodeFields(",", "\"") + MYSQL_CSV_END;
					for(unsigned i = 0; i < next_branches_rows.size(); i++) {
						query_str += MYSQL_MAIN_INSERT_CSV_ROW(sql_cdr_next_branches_table) + next_branches_rows[i].implodeContentTypeToCsv(true) + MYSQL_CSV_END;
					}
				} else {
					query_str += MYSQL_ADD_QUERY_END(MYSQL_NEXT_INSERT_GROUP + 
						     sqlDbSaveCall->insertQueryWithLimitMultiInsert(sql_cdr_next_branches_table, &next_branches_rows, opt_mysql_max_multiple_rows_insert, 
												    MYSQL_QUERY_END.c_str(), MYSQL_QUERY_END_SUBST.c_str()), false);
				}
			}
		}

		vector<SqlDb_row> rtp_rows;
		if(cdr_store.rtp_rows_count > 0) {
			for(unsigned ir = 0; ir < cdr_store.rtp_rows_count; ir++) {
				int i = cdr_store.rtp_rows_indexes[ir];
				RTP *rtp_i = rtp_stream_by_index(i);
				double stime = TIME_US_TO_SF(this->first_packet_time_us);
				double rtime = TIME_US_TO_SF(rtp_i->timing.first_packet_time_us);
				double diff = TIME_DIFF_FIX_OVERFLOW(rtime, stime);

				SqlDb_row rtps;
				rtps.setIgnoreCheckExistsField();
				rtps.add(MYSQL_VAR_PREFIX + MYSQL_MAIN_INSERT_ID, "cdr_ID");
				if(rtp_i->first_codec_() >= 0) {
					rtps.add(rtp_i->first_codec_(), "payload");
				} else {
					rtps.add(0, "payload", true);
				}
				rtps.add(rtp_i->id.saddr, "saddr", false, sqlDbSaveCall, sql_cdr_rtp_table.c_str());
				rtps.add(rtp_i->id.daddr, "daddr", false, sqlDbSaveCall, sql_cdr_rtp_table.c_str());
				if(existsColumns.cdr_rtp_sport) {
					rtps.add(rtp_i->id.sport.getPort(), "sport");
				}
				if(existsColumns.cdr_rtp_dport) {
					rtps.add(rtp_i->id.dport.getPort(), "dport");
				}
				rtps.add(rtp_i->id.ssrc, "ssrc");
				if(rtp_i->received_() > 0 || rtp_i->first_codec_() < 0) {
					rtps.add(LIMIT_MEDIUMINT_UNSIGNED(rtp_i->received_() + (rtp_i->first_codec_() >= 0 ? 2 : 0)), "received");
				} else {
					rtps.add(0, "received", true);
				}
				rtps.add(LIMIT_MEDIUMINT_UNSIGNED(rtp_i->lost_()), "loss");
				#if not EXPERIMENTAL_LITE_RTP_MOD
				rtps.add(LIMIT_SMALLINT_UNSIGNED((unsigned int)(rtp_i->stats.maxjitter * 10)), "maxjitter_mult10");
				#endif
				rtps.add(diff, "firsttime");
				if(existsColumns.cdr_rtp_index) {
					rtps.add(i + 1, "index");
				}
				#if not EXPERIMENTAL_LITE_RTP_MOD
				if(existsColumns.cdr_rtp_sdp_ptime) {
					rtps.add(LIMIT_TINYINT_UNSIGNED(rtp_i->sdp.ptime), "sdp_ptime", !rtp_i->sdp.ptime);
					rtps.add(LIMIT_TINYINT_UNSIGNED(round(rtp_i->media.avg_ptime)), "rtp_ptime", round(rtp_i->media.avg_ptime) == 0);
				}
				#endif
				if(existsColumns.cdr_rtp_flags) {
					u_int64_t flags = 0;
					#if not EXPERIMENTAL_LITE_RTP_MOD
					if(rtp_i->link.stream_in_multiple_calls) {
						flags |= CDR_RTP_STREAM_IN_MULTIPLE_CALLS;
					}
					#endif
					// mark used rtp stream in a/b
					if (rtp_stream_by_index(i) == rtp.ab[0] or rtp_stream_by_index(i) == rtp.ab[1]) {
						flags |= CDR_RTP_STREAM_IS_AB;
					}
					flags |= rtp_i->id.iscaller ? CDR_RTP_STREAM_IS_CALLER : CDR_RTP_STREAM_IS_CALLED;
					#if not EXPERIMENTAL_LITE_RTP_MOD
					if (rtp_i->srtp.decrypt) {
						flags |=  CDR_RTP_STREAM_IS_SRTP;
					}
					if(rtp_i->media.stopped_jb_due_to_high_ooo) {
						flags |=  CDR_RTP_STOPPED_JB_DUE_TO_HIGH_OOO;
					}
					if(rtp_i->media.changing_codec) {
						flags |=  CDR_RTP_CHANGING_CODEC;
					}
					#endif
					rtps.add(flags, "flags", !flags);
				}
				if(existsColumns.cdr_rtp_duration) {
					double ltime = TIME_US_TO_SF(rtp_i->timing.last_packet_time_us);
					double duration = ltime - rtime;
					rtps.add(duration, "duration");
				}
				#if not EXPERIMENTAL_LITE_RTP_MOD
				if(existsColumns.cdr_rtp_ttl) {
					rtps.add(rtp_i->ttl.count > 0 ? rtp_i->ttl.min : 0, "ttl_min", rtp_i->ttl.count == 0);
					rtps.add(rtp_i->ttl.count > 0 ? rtp_i->ttl.max : 0, "ttl_max", rtp_i->ttl.count == 0);
					rtps.add(rtp_i->ttl.count > 0 ? (int)round((double)rtp_i->ttl.sum / rtp_i->ttl.count * 10) : 0, "ttl_avg_mult10", rtp_i->ttl.count == 0);
				}
				prepareDbRow_cdr_rtp_ext_stats(rtps, rtp_i);
				#endif
				if(existsColumns.cdr_rtp_calldate) {
					rtps.add_calldate(calltime_us(), "calldate", existsColumns.cdr_child_rtp_calldate_ms);
				}
				if(opt_mysql_enable_multiple_rows_insert) {
					rtp_rows.push_back(rtps);
				} else {
					query_str += MYSQL_ADD_QUERY_END(MYSQL_NEXT_INSERT + 
						     sqlDbSaveCall->insertQuery(sql_cdr_rtp_table, rtps));
				}
			}
		} else if(qos.ipfix.size() > 0 && opt_ipfix_qos_fill_rtp_streams) {
			for(unsigned stream_i = 0; stream_i < qos.ipfix.size(); stream_i++) {
				double stime = TIME_US_TO_SF(this->first_packet_time_us);
				double rtime = TIME_US_TO_SF(qos.ipfix[stream_i].BeginTimeUS);
				double diff = TIME_DIFF_FIX_OVERFLOW(rtime, stime);
				SqlDb_row rtps;
				rtps.setIgnoreCheckExistsField();
				rtps.add(MYSQL_VAR_PREFIX + MYSQL_MAIN_INSERT_ID, "cdr_ID");
				if(opt_ipfix_qos_fill_codec) {
					rtps.add(qos.ipfix[stream_i].CodecType, "payload");
				} else {
					rtps.add(0, "payload", true);
				}
				rtps.add(qos.ipfix[stream_i].SrcIP, "saddr", false, sqlDbSaveCall, sql_cdr_rtp_table.c_str());
				rtps.add(qos.ipfix[stream_i].DstIP, "daddr", false, sqlDbSaveCall, sql_cdr_rtp_table.c_str());
				if(existsColumns.cdr_rtp_sport) {
					rtps.add(qos.ipfix[stream_i].SrcPort, "sport");
				}
				if(existsColumns.cdr_rtp_dport) {
					rtps.add(qos.ipfix[stream_i].DstPort, "dport");
				}
				rtps.add(0, "ssrc", true);
				if(qos.ipfix[stream_i].RtpPackets > 0) {
					rtps.add(LIMIT_MEDIUMINT_UNSIGNED(qos.ipfix[stream_i].RtpPackets + 2), "received");
					rtps.add(LIMIT_MEDIUMINT_UNSIGNED(qos.ipfix[stream_i].RtpLostPackets), "loss");
				} else {
					rtps.add(0, "received", true);
					rtps.add(0, "loss", true);
				}
				#if not EXPERIMENTAL_LITE_RTP_MOD
				int ticks_bycodec = get_ticks_bycodec(qos.ipfix[stream_i].CodecType);
				if(opt_ipfix_qos_fill_jitter) {
					rtps.add(LIMIT_SMALLINT_UNSIGNED(round((double)qos.ipfix[stream_i].RtpMaxJitter / ticks_bycodec) * 10), "maxjitter_mult10");
				} else {
					rtps.add(0, "maxjitter_mult10", true);
				}
				#endif
				rtps.add(diff, "firsttime");
				if(existsColumns.cdr_rtp_index) {
					rtps.add(stream_i + 1, "index");
				}
				if(existsColumns.cdr_rtp_sdp_ptime) {
					rtps.add(0, "sdp_ptime", true);
					rtps.add(0, "rtp_ptime", true);
				}
				if(existsColumns.cdr_rtp_flags) {
					rtps.add(0, "flags", true);
				}
				if(existsColumns.cdr_rtp_duration) {
					double ltime = TIME_US_TO_SF(qos.ipfix[stream_i].EndTimeUS);
					double duration = ltime - rtime;
					rtps.add(duration, "duration");
				}
				if(existsColumns.cdr_rtp_calldate) {
					rtps.add_calldate(calltime_us(), "calldate", existsColumns.cdr_child_rtp_calldate_ms);
				}
				if(opt_mysql_enable_multiple_rows_insert) {
					rtp_rows.push_back(rtps);
				} else {
					query_str += MYSQL_ADD_QUERY_END(MYSQL_NEXT_INSERT + 
						     sqlDbSaveCall->insertQuery(sql_cdr_rtp_table, rtps));
				}
			}
		}
		if(opt_mysql_enable_multiple_rows_insert && rtp_rows.size()) {
			if(useCsvStoreFormat()) {
				query_str += MYSQL_MAIN_INSERT_CSV_HEADER(sql_cdr_rtp_table) + rtp_rows[0].implodeFields(",", "\"") + MYSQL_CSV_END;
				for(unsigned i = 0; i < rtp_rows.size(); i++) {
					query_str += MYSQL_MAIN_INSERT_CSV_ROW(sql_cdr_rtp_table) + rtp_rows[i].implodeContentTypeToCsv(true) + MYSQL_CSV_END;
				}
			} else {
				query_str += MYSQL_ADD_QUERY_END(MYSQL_NEXT_INSERT_GROUP + 
					     sqlDbSaveCall->insertQueryWithLimitMultiInsert(sql_cdr_rtp_table, &rtp_rows, opt_mysql_max_multiple_rows_insert, 
											    MYSQL_QUERY_END.c_str(), MYSQL_QUERY_END_SUBST.c_str()), false);
			}
		}
		
		#if not EXPERIMENTAL_LITE_RTP_MOD
		if(opt_save_energylevels) {
			vector<SqlDb_row> rtp_el_rows;
			for(unsigned ir = 0; ir < cdr_store.rtp_rows_count; ir++) {
				int i = cdr_store.rtp_rows_indexes[ir];
				RTP *rtp_i = rtp_stream_by_index(i);
				if(rtp_i->energy.buf && rtp_i->energy.buf->size()) {
					u_int32_t data_el_length = rtp_i->energy.buf->size();
					u_char *data_el = rtp_i->energy.buf->data();
					cGzip *zip = new FILE_LINE(0) cGzip;
					size_t data_el_zip_length;
					u_char *data_el_zip;
					if(zip->compress(data_el, data_el_length, &data_el_zip, &data_el_zip_length) && data_el_zip_length > 0) {
						SqlDb_row rtp_el;
						rtp_el.setIgnoreCheckExistsField();
						rtp_el.add(MYSQL_VAR_PREFIX + MYSQL_MAIN_INSERT_ID, "cdr_ID");
						rtp_el.add(i + 1, "index");
						rtp_el.add(MYSQL_VAR_PREFIX +
							   "from_base64('" + 
							   base64_encode((u_char*)data_el_zip, data_el_zip_length) +
							   "')",
							   "energylevels");
						/*
						string data_el_zip_e = _sqlEscapeString((char*)data_el_zip, data_el_zip_length, NULL);
						rtp_el.add(data_el_zip_e, "energylevels");
						*/
						if(existsColumns.cdr_rtp_energylevels_calldate) {
							rtp_el.add_calldate(calltime_us(), "calldate", existsColumns.cdr_child_rtp_energylevels_calldate_ms);
						}
						if(opt_mysql_enable_multiple_rows_insert) {
							rtp_el_rows.push_back(rtp_el);
						} else {
							query_str += MYSQL_ADD_QUERY_END(MYSQL_NEXT_INSERT + 
								     sqlDbSaveCall->insertQuery(sql_cdr_rtp_energylevels_table, rtp_el));
						}
						delete [] data_el_zip;
					}
					delete zip;
					delete [] data_el;
				}
			}
			if(opt_mysql_enable_multiple_rows_insert && rtp_el_rows.size()) {
				if(useCsvStoreFormat()) {
					query_str += MYSQL_MAIN_INSERT_CSV_HEADER("cdr_rtp_energylevels") + rtp_el_rows[0].implodeFields(",", "\"") + MYSQL_CSV_END;
					for(unsigned i = 0; i < rtp_el_rows.size(); i++) {
						query_str += MYSQL_MAIN_INSERT_CSV_ROW("cdr_rtp_energylevels") + rtp_el_rows[i].implodeContentTypeToCsv(true) + MYSQL_CSV_END;
					}
				} else {
					query_str += MYSQL_ADD_QUERY_END(MYSQL_NEXT_INSERT_GROUP + 
						     sqlDbSaveCall->insertQueryWithLimitMultiInsert(sql_cdr_rtp_energylevels_table, &rtp_el_rows, opt_mysql_max_multiple_rows_insert, 
												    MYSQL_QUERY_END.c_str(), MYSQL_QUERY_END_SUBST.c_str()), false);
				}
			}
		}
		#endif
		
		if(opt_save_sdp_ipport) {
			vector<SqlDb_row> sdp_rows;
			if(cdr_store.sdp_rows_list.size()) {
				for(vector<s_sdp_store_data>::iterator iter = cdr_store.sdp_rows_list.begin(); iter != cdr_store.sdp_rows_list.end(); iter++) {
					SqlDb_row sdp;
					sdp.setIgnoreCheckExistsField();
					sdp.add(MYSQL_VAR_PREFIX + MYSQL_MAIN_INSERT_ID, "cdr_ID");
					sdp.add(iter->ip_port.ip, "ip", false, sqlDbSaveCall, sql_cdr_sdp_table.c_str());
					sdp.add(iter->ip_port.port.getPort(), "port");
					sdp.add(iter->is_caller, "is_caller");
					if(existsColumns.cdr_sdp_ptime) {
						sdp.add(LIMIT_TINYINT_UNSIGNED(iter->ptime), "ptime", !iter->ptime);
					}
					if(existsColumns.cdr_sdp_leg_index) {
						sdp.add(iter->leg_index, "leg_index", iter->leg_index < 0);
					}
					if(existsColumns.cdr_sdp_calldate) {
						sdp.add_calldate(calltime_us(), "calldate", existsColumns.cdr_child_sdp_calldate_ms);
					}
					if(opt_mysql_enable_multiple_rows_insert) {
						sdp_rows.push_back(sdp);
					} else {
						query_str += MYSQL_ADD_QUERY_END(MYSQL_NEXT_INSERT + 
							     sqlDbSaveCall->insertQuery(sql_cdr_sdp_table, sdp));
					}
				}
			}
			if(opt_mysql_enable_multiple_rows_insert && sdp_rows.size()) {
				if(useCsvStoreFormat()) {
					query_str += MYSQL_MAIN_INSERT_CSV_HEADER(sql_cdr_sdp_table) + sdp_rows[0].implodeFields(",", "\"") + MYSQL_CSV_END;
					for(unsigned i = 0; i < sdp_rows.size(); i++) {
						query_str += MYSQL_MAIN_INSERT_CSV_ROW(sql_cdr_sdp_table) + sdp_rows[i].implodeContentTypeToCsv(true) + MYSQL_CSV_END;
					}
				} else {
					query_str += MYSQL_ADD_QUERY_END(MYSQL_NEXT_INSERT_GROUP + 
						     sqlDbSaveCall->insertQueryWithLimitMultiInsert(sql_cdr_sdp_table, &sdp_rows, opt_mysql_max_multiple_rows_insert, 
												    MYSQL_QUERY_END.c_str(), MYSQL_QUERY_END_SUBST.c_str()), false);
				}
			}
		}
		
		if(txt_store.data.size()) {
			vector<SqlDb_row> text_data_rows;
			for(list<sTextDataItem*>::iterator iter = txt_store.data.begin(); iter != txt_store.data.end(); iter++) {
				SqlDb_row text_data_row;
				text_data_row.setIgnoreCheckExistsField();
				text_data_row.add(MYSQL_VAR_PREFIX + MYSQL_MAIN_INSERT_ID, "cdr_ID");
				text_data_row.add((*iter)->time > first_packet_time_us ? (*iter)->time - first_packet_time_us : 0, "time");
				text_data_row.add((*iter)->src.ip, "saddr", false, sqlDbSaveCall, sql_cdr_text_data_table.c_str());
				text_data_row.add((*iter)->src.port.getPort(), "sport");
				text_data_row.add((*iter)->dst.ip, "daddr", false, sqlDbSaveCall, sql_cdr_text_data_table.c_str());
				text_data_row.add((*iter)->dst.port.getPort(), "dport");
				text_data_row.add(sTextDataItem::getTypeStr((*iter)->type), "type");
				text_data_row.add(sqlEscapeString((*iter)->log), "text");
				if(existsColumns.cdr_text_data_calldate) {
					text_data_row.add_calldate(calltime_us(), "calldate", existsColumns.cdr_child_text_data_calldate_ms);
				}
				if(opt_mysql_enable_multiple_rows_insert) {
					text_data_rows.push_back(text_data_row);
				} else {
					query_str += MYSQL_ADD_QUERY_END(MYSQL_NEXT_INSERT +
						     sqlDbSaveCall->insertQuery(sql_cdr_text_data_table, text_data_row));
				}
			}
			if(opt_mysql_enable_multiple_rows_insert && text_data_rows.size()) {
				if(useCsvStoreFormat()) {
					query_str += MYSQL_MAIN_INSERT_CSV_HEADER(sql_cdr_text_data_table) + text_data_rows[0].implodeFields(",", "\"") + MYSQL_CSV_END;
					for(unsigned i = 0; i < text_data_rows.size(); i++) {
						query_str += MYSQL_MAIN_INSERT_CSV_ROW(sql_cdr_text_data_table) + text_data_rows[i].implodeContentTypeToCsv(true) + MYSQL_CSV_END;
					}
				} else {
					query_str += MYSQL_ADD_QUERY_END(MYSQL_NEXT_INSERT_GROUP +
						     sqlDbSaveCall->insertQueryWithLimitMultiInsert(sql_cdr_text_data_table, &text_data_rows, opt_mysql_max_multiple_rows_insert,
												    MYSQL_QUERY_END.c_str(), MYSQL_QUERY_END_SUBST.c_str()), false);
				}
			}
		}
		
		if(opt_conference_processing) {
			vector<SqlDb_row> conference_rows;
			if(merge.conference_legs.size()) {
				for(map<sConferenceLegId, sConferenceLegs*>::iterator iter_legs = merge.conference_legs.begin(); iter_legs != merge.conference_legs.end(); iter_legs++) {
					for(vector<sConferenceLeg*>::iterator iter = iter_legs->second->legs.begin(); iter != iter_legs->second->legs.end(); iter++) {
						SqlDb_row conf_leg;
						conf_leg.setIgnoreCheckExistsField();
						conf_leg.add(MYSQL_VAR_PREFIX + MYSQL_MAIN_INSERT_ID, "cdr_ID");
						if(!(*iter)->user_entity.empty()) {
							conf_leg.add(sqlEscapeString((*iter)->user_entity), "user_entity");
						} else {
							conf_leg.add(0, "user_entity", true);
						}
						if(!(*iter)->endpoint_entity.empty()) {
							conf_leg.add(sqlEscapeString((*iter)->endpoint_entity), "endpoint_entity");
						} else {
							conf_leg.add(0, "endpoint_entity", true);
						}
						if((*iter)->connect_time) {
							conf_leg.add_calldate((*iter)->connect_time, "connect_time", existsColumns.cdr_conference_connect_time_ms);
						} else {
							conf_leg.add(0, "connect_time", true);
						}
						if((*iter)->disconnect_time) {
							conf_leg.add_calldate((*iter)->disconnect_time, "disconnect_time", existsColumns.cdr_conference_disconnect_time_ms);
						} else {
							conf_leg.add(0, "disconnect_time", true);
						}
						if(existsColumns.cdr_conference_calldate) {
							conf_leg.add_calldate(calltime_us(), "calldate", existsColumns.cdr_child_conference_calldate_ms);
						}
						if(opt_mysql_enable_multiple_rows_insert) {
							conference_rows.push_back(conf_leg);
						} else {
							query_str += MYSQL_ADD_QUERY_END(MYSQL_NEXT_INSERT + 
								     sqlDbSaveCall->insertQuery(sql_cdr_conference_table, conf_leg));
						}
					}
				}
			}
			if(opt_mysql_enable_multiple_rows_insert && conference_rows.size()) {
				if(useCsvStoreFormat()) {
					query_str += MYSQL_MAIN_INSERT_CSV_HEADER(sql_cdr_conference_table) + conference_rows[0].implodeFields(",", "\"") + MYSQL_CSV_END;
					for(unsigned i = 0; i < conference_rows.size(); i++) {
						query_str += MYSQL_MAIN_INSERT_CSV_ROW(sql_cdr_conference_table) + conference_rows[i].implodeContentTypeToCsv(true) + MYSQL_CSV_END;
					}
				} else {
					query_str += MYSQL_ADD_QUERY_END(MYSQL_NEXT_INSERT_GROUP + 
						     sqlDbSaveCall->insertQueryWithLimitMultiInsert(sql_cdr_conference_table, &conference_rows, opt_mysql_max_multiple_rows_insert, 
												    MYSQL_QUERY_END.c_str(), MYSQL_QUERY_END_SUBST.c_str()), false);
				}
			}
		}
		
		if(txt_store.list_txt.size()) {
			vector<SqlDb_row> txt_rows;
			for(list<sTxt>::iterator iter = txt_store.list_txt.begin(); iter != txt_store.list_txt.end(); iter++) {
				SqlDb_row txt;
				txt.setIgnoreCheckExistsField();
				txt.add(MYSQL_VAR_PREFIX + MYSQL_MAIN_INSERT_ID, "cdr_ID");
				txt.add(TIME_DIFF_FIX_OVERFLOW(iter->time, this->first_packet_time_us), "time");
				txt.add(iter->type, "type");
				txt.add(sqlEscapeString(iter->txt), "content");
				if(existsColumns.cdr_txt_calldate) {
					txt.add_calldate(calltime_us(), "calldate", existsColumns.cdr_child_txt_calldate_ms);
				}
				if(opt_mysql_enable_multiple_rows_insert) {
					txt_rows.push_back(txt);
				} else {
					query_str += MYSQL_ADD_QUERY_END(MYSQL_NEXT_INSERT + 
						     sqlDbSaveCall->insertQuery(sql_cdr_txt_table, txt));
				}
			}
			if(opt_mysql_enable_multiple_rows_insert && txt_rows.size()) {
				if(useCsvStoreFormat()) {
					query_str += MYSQL_MAIN_INSERT_CSV_HEADER(sql_cdr_txt_table) + txt_rows[0].implodeFields(",", "\"") + MYSQL_CSV_END;
					for(unsigned i = 0; i < txt_rows.size(); i++) {
						query_str += MYSQL_MAIN_INSERT_CSV_ROW(sql_cdr_txt_table) + txt_rows[i].implodeContentTypeToCsv(true) + MYSQL_CSV_END;
					}
				} else {
					query_str += MYSQL_ADD_QUERY_END(MYSQL_NEXT_INSERT_GROUP + 
						     sqlDbSaveCall->insertQueryWithLimitMultiInsert(sql_cdr_txt_table, &txt_rows, opt_mysql_max_multiple_rows_insert, 
												    MYSQL_QUERY_END.c_str(), MYSQL_QUERY_END_SUBST.c_str()), false);
				}
			}
		}

		if(enable_save_dtmf_db) {
			vector<SqlDb_row> dtmf_rows;
			for(std::deque<s_dtmf>::iterator iter = dtmf.history.begin(); iter != dtmf.history.end(); iter++) {
				s_dtmf q = *iter;
				SqlDb_row dtmf;
				dtmf.setIgnoreCheckExistsField();
				string tmp;
				tmp = q.dtmf;
				dtmf.add(MYSQL_VAR_PREFIX + MYSQL_MAIN_INSERT_ID, "cdr_ID");
				dtmf.add(q.saddr, "saddr", false, sqlDbSaveCall, sql_cdr_dtmf_table.c_str());
				dtmf.add(q.daddr, "daddr", false, sqlDbSaveCall, sql_cdr_dtmf_table.c_str());
				dtmf.add(sqlEscapeString(tmp), "dtmf");
				dtmf.add(q.ts, "firsttime");
				if(existsColumns.cdr_dtmf_type) {
					dtmf.add(q.type, "type");
				}
				if(existsColumns.cdr_dtmf_calldate) {
					dtmf.add_calldate(calltime_us(), "calldate", existsColumns.cdr_child_dtmf_calldate_ms);
				}
				if(opt_mysql_enable_multiple_rows_insert) {
					dtmf_rows.push_back(dtmf);
				} else {
					query_str += MYSQL_ADD_QUERY_END(MYSQL_NEXT_INSERT + 
						     sqlDbSaveCall->insertQuery(sql_cdr_dtmf_table, dtmf));
				}
			}
			if(opt_mysql_enable_multiple_rows_insert && dtmf_rows.size()) {
				if(useCsvStoreFormat()) {
					query_str += MYSQL_MAIN_INSERT_CSV_HEADER(sql_cdr_dtmf_table) + dtmf_rows[0].implodeFields(",", "\"") + MYSQL_CSV_END;
					for(unsigned i = 0; i < dtmf_rows.size(); i++) {
						query_str += MYSQL_MAIN_INSERT_CSV_ROW(sql_cdr_dtmf_table) + dtmf_rows[i].implodeContentTypeToCsv(true) + MYSQL_CSV_END;
					}
				} else {
					query_str += MYSQL_ADD_QUERY_END(MYSQL_NEXT_INSERT_GROUP + 
						     sqlDbSaveCall->insertQueryWithLimitMultiInsert(sql_cdr_dtmf_table, &dtmf_rows, opt_mysql_max_multiple_rows_insert, 
												    MYSQL_QUERY_END.c_str(), MYSQL_QUERY_END_SUBST.c_str()), false);
				}
			}
		}

		extern bool opt_cdr_sipresp;	
		if(opt_cdr_sipresp) {
			vector<SqlDb_row> sipresp_rows;
			for(list<Call::sSipResponse>::iterator iterSiprespUnique = SIPresponseUnique.begin(); iterSiprespUnique != SIPresponseUnique.end(); iterSiprespUnique++) {
				bool enableMultiInsert = true;
				SqlDb_row sipresp;
				sipresp.setIgnoreCheckExistsField();
				sipresp.add(MYSQL_VAR_PREFIX + MYSQL_MAIN_INSERT_ID, "cdr_ID");
				if(useSetId()) {
					sipresp.add(MYSQL_CODEBOOK_ID(cSqlDbCodebook::_cb_sip_response, iterSiprespUnique->SIPresponse), "SIPresponse_id");
				} else {
					unsigned _cb_id = dbData->getCbId(cSqlDbCodebook::_cb_sip_response, iterSiprespUnique->SIPresponse.c_str(), false, true);
					if(_cb_id) {
						sipresp.add(_cb_id, "SIPresponse_id");
					} else {
						query_str += sipresp.add_id_or_insert("SIPresponse_id", "getIdOrInsertSIPRES", "sip_resp_id", "", iterSiprespUnique->SIPresponse.c_str(), "cdr_sip_response", "lastSIPresponse");
						enableMultiInsert = false;
					}
				}
				sipresp.add(iterSiprespUnique->SIPresponseNum, "SIPresponseNum");
				if(existsColumns.cdr_sipresp_calldate) {
					sipresp.add_calldate(calltime_us(), "calldate", existsColumns.cdr_child_sipresp_calldate_ms);
				}
				if(opt_mysql_enable_multiple_rows_insert && enableMultiInsert) {
					sipresp_rows.push_back(sipresp);
				} else {
					query_str += MYSQL_ADD_QUERY_END(MYSQL_NEXT_INSERT + 
						     sqlDbSaveCall->insertQuery("cdr_sipresp", sipresp));
				}
			}
			if(opt_mysql_enable_multiple_rows_insert && sipresp_rows.size()) {
				if(useCsvStoreFormat()) {
					query_str += MYSQL_MAIN_INSERT_CSV_HEADER("cdr_sipresp") + sipresp_rows[0].implodeFields(",", "\"") + MYSQL_CSV_END;
					for(unsigned i = 0; i < sipresp_rows.size(); i++) {
						query_str += MYSQL_MAIN_INSERT_CSV_ROW("cdr_sipresp") + sipresp_rows[i].implodeContentTypeToCsv(true) + MYSQL_CSV_END;
					}
				} else {
					query_str += MYSQL_ADD_QUERY_END(MYSQL_NEXT_INSERT_GROUP + 
						     sqlDbSaveCall->insertQueryWithLimitMultiInsert("cdr_sipresp", &sipresp_rows, opt_mysql_max_multiple_rows_insert, 
												    MYSQL_QUERY_END.c_str(), MYSQL_QUERY_END_SUBST.c_str()), false);
				}
			}
		}
		
		if(_save_sip_history) {
			vector<SqlDb_row> siphist_rows;
			u_int64_t _first_packet_time_us = first_packet_time_us;
			for(list<Call::sSipHistory>::iterator iterSiphistory = c_branch->SIPhistory.begin(); iterSiphistory != c_branch->SIPhistory.end(); iterSiphistory++) {
				if(iterSiphistory->time_us < _first_packet_time_us) {
					_first_packet_time_us = iterSiphistory->time_us;
				}
			}
			for(list<Call::sSipHistory>::iterator iterSiphistory = c_branch->SIPhistory.begin(); iterSiphistory != c_branch->SIPhistory.end(); iterSiphistory++) {
				bool enableMultiInsert = true;
				SqlDb_row siphist;
				siphist.setIgnoreCheckExistsField();
				siphist.add(MYSQL_VAR_PREFIX + MYSQL_MAIN_INSERT_ID, "cdr_ID");
				siphist.add(iterSiphistory->time_us - _first_packet_time_us, "time");
				if(iterSiphistory->SIPrequest.length()) {
					if(useSetId()) {
						siphist.add_cb_string(iterSiphistory->SIPrequest, "SIPrequest_id", cSqlDbCodebook::_cb_sip_request);
					} else {
						unsigned _cb_id = dbData->getCbId(cSqlDbCodebook::_cb_sip_request, iterSiphistory->SIPrequest.c_str(), false, true);
						if(_cb_id) {
							siphist.add(_cb_id, "SIPrequest_id");
						} else {
							query_str += siphist.add_id_or_insert("SIPrequest_id", "getIdOrInsertSIPREQUEST", "sip_req_id", "", iterSiphistory->SIPrequest.c_str(), "cdr_sip_request", "request");
							enableMultiInsert = false;
						}
					}
				} else {
					siphist.add((const char*)NULL, "SIPrequest_id");
				}
				if(iterSiphistory->SIPresponseNum && iterSiphistory->SIPresponse.length()) {
					siphist.add(iterSiphistory->SIPresponseNum, "SIPresponseNum");
					if(useSetId()) {
						siphist.add_cb_string(iterSiphistory->SIPresponse, "SIPresponse_id", cSqlDbCodebook::_cb_sip_response);
					} else {
						unsigned _cb_id = dbData->getCbId(cSqlDbCodebook::_cb_sip_response, iterSiphistory->SIPresponse.c_str(), false, true);
						if(_cb_id) {
							siphist.add(_cb_id, "SIPresponse_id");
						} else {
							query_str += siphist.add_id_or_insert("SIPresponse_id", "getIdOrInsertSIPRES", "sip_resp_id", "", iterSiphistory->SIPresponse.c_str(), "cdr_sip_response", "lastSIPresponse");
							enableMultiInsert = false;
						}
					}
				} else {
					siphist.add((const char*)NULL, "SIPresponseNum");
					siphist.add((const char*)NULL, "SIPresponse_id");
				}
				if(existsColumns.cdr_siphistory_calldate) {
					siphist.add_calldate(calltime_us(), "calldate", existsColumns.cdr_child_siphistory_calldate_ms);
				}
				if(opt_mysql_enable_multiple_rows_insert && enableMultiInsert/* && indexMultiInsert*/) {
					siphist_rows.push_back(siphist);
				} else {
					query_str += MYSQL_ADD_QUERY_END(MYSQL_NEXT_INSERT + 
						     sqlDbSaveCall->insertQuery("cdr_siphistory", siphist));
				}
			}
			if(opt_mysql_enable_multiple_rows_insert && siphist_rows.size()) {
				if(useCsvStoreFormat()) {
					query_str += MYSQL_MAIN_INSERT_CSV_HEADER("cdr_siphistory") + siphist_rows[0].implodeFields(",", "\"") + MYSQL_CSV_END;
					for(unsigned i = 0; i < siphist_rows.size(); i++) {
						query_str += MYSQL_MAIN_INSERT_CSV_ROW("cdr_siphistory") + siphist_rows[i].implodeContentTypeToCsv(true) + MYSQL_CSV_END;
					}
				} else {
					query_str += MYSQL_ADD_QUERY_END(MYSQL_NEXT_INSERT_GROUP + 
						     sqlDbSaveCall->insertQueryWithLimitMultiInsert("cdr_siphistory", &siphist_rows, opt_mysql_max_multiple_rows_insert, 
												    MYSQL_QUERY_END.c_str(), MYSQL_QUERY_END_SUBST.c_str()), false);
				}
			}
		}
		
		if(opt_pcap_dump_tar) {
			vector<SqlDb_row> tar_part_rows;
			for(int i = 1; i <= 3; i++) {
				if(!(i == 1 ? opt_pcap_dump_tar_sip_use_pos :
				     i == 2 ? opt_pcap_dump_tar_rtp_use_pos :
					      opt_pcap_dump_tar_graph_use_pos)) {
					continue;
				}
				list<u_int64_t> *tarPos = i == 1 ? &this->tarPosSip :
							  i == 2 ? &this->tarPosRtp :
								   &this->tarPosGraph;
				for(list<u_int64_t>::iterator it = tarPos->begin(); it != tarPos->end(); it++) {
					SqlDb_row tar_part;
					tar_part.setIgnoreCheckExistsField();
					tar_part.add(MYSQL_VAR_PREFIX + MYSQL_MAIN_INSERT_ID, "cdr_ID");
					tar_part.add(i, "type");
					tar_part.add(*it, "pos");
					if(existsColumns.cdr_tar_part_calldate) {
						tar_part.add_calldate(calltime_us(), "calldate", existsColumns.cdr_child_tar_part_calldate_ms);
					}
					if(opt_mysql_enable_multiple_rows_insert) {
						tar_part_rows.push_back(tar_part);
					} else {
						query_str += MYSQL_ADD_QUERY_END(MYSQL_NEXT_INSERT + 
							     sqlDbSaveCall->insertQuery("cdr_tar_part", tar_part));
					}
				}
			}
			if(opt_mysql_enable_multiple_rows_insert && tar_part_rows.size()) {
				if(useCsvStoreFormat()) {
					query_str += MYSQL_MAIN_INSERT_CSV_HEADER("cdr_tar_part") + tar_part_rows[0].implodeFields(",", "\"") + MYSQL_CSV_END;
					for(unsigned i = 0; i < tar_part_rows.size(); i++) {
						query_str += MYSQL_MAIN_INSERT_CSV_ROW("cdr_tar_part") + tar_part_rows[i].implodeContentTypeToCsv(true) + MYSQL_CSV_END;
					}
				} else {
					query_str += MYSQL_ADD_QUERY_END(MYSQL_NEXT_INSERT_GROUP + 
						     sqlDbSaveCall->insertQueryWithLimitMultiInsert("cdr_tar_part", &tar_part_rows, opt_mysql_max_multiple_rows_insert, 
												    MYSQL_QUERY_END.c_str(), MYSQL_QUERY_END_SUBST.c_str()), false);
				}
			}
		}
		
		if(billingAggregationsInserts.size()) {
			if(useCsvStoreFormat()) {
				// TODO
			} else {
				for(list<string>::iterator iter = billingAggregationsInserts.begin(); iter != billingAggregationsInserts.end(); iter++) {
					query_str += MYSQL_ADD_QUERY_END(*iter);
				}
			}
		}
		
		if(useNewStore()) {
			if(!useSetId()) {
				query_str += MYSQL_ENDIF_QE;
			}
		} else {
			query_str += "end if";
		}
		
		if(!useNewStore() &&
		   (opt_cdr_check_exists_callid ||
		    opt_cdr_check_unique_callid_in_sensors_list.size() ||
		    opt_cdr_check_duplicity_callid_in_next_pass_insert)) {
			// check if exists call-id & rtp records - end if
			if(opt_cdr_check_exists_callid ||
			   opt_cdr_check_unique_callid_in_sensors_list.size()) {
				query_str += ";\nend if";
				if(!cdr_callid_lock_name.empty()) {
					query_str +=
						";\ndo release_lock('" + cdr_callid_lock_name + "')";
				}
			} else if(opt_cdr_check_duplicity_callid_in_next_pass_insert) {
				query_str += "__NEXT_PASS_QUERY_BEGIN__";
				query_str += ";\nend if";
				query_str += "__NEXT_PASS_QUERY_END__";
			}
		}
		
		static unsigned int counterSqlStore = 0;
		int storeId2 = opt_mysqlstore_max_threads_cdr > 1 &&
			       sqlStore->getSize(STORE_PROC_ID_CDR, 0) > 1000 ? 
				counterSqlStore % opt_mysqlstore_max_threads_cdr : 
				0;
		++counterSqlStore;
		if(!sverb.suppress_cdr_insert) {
			if(useCsvStoreFormat()) {
				if(existsChartsCacheServer()) {
					SqlDb_row::SqlDb_rowField *f_store_flags = cdr_store.cdr.add(_sf_db, "store_flags");
					string query_str_cdr = MYSQL_MAIN_INSERT_CSV_HEADER("cdr") + cdr_store.cdr.implodeFields(",", "\"") + MYSQL_CSV_END +
							       MYSQL_MAIN_INSERT_CSV_ROW("cdr") + cdr_store.cdr.implodeContentTypeToCsv(true) + MYSQL_CSV_END;
					sqlStore->query_lock((query_str_cdr + query_str).c_str(), STORE_PROC_ID_CDR, storeId2);
					f_store_flags->content = intToString(_sf_charts_cache);
					f_store_flags->ifv.v._int = _sf_charts_cache;
					query_str_cdr = MYSQL_MAIN_INSERT_CSV_HEADER("cdr") + cdr_store.cdr.implodeFields(",", "\"") + MYSQL_CSV_END +
							MYSQL_MAIN_INSERT_CSV_ROW("cdr") + cdr_store.cdr.implodeContentTypeToCsv(true) + MYSQL_CSV_END;
					sqlStore->query_lock((query_str_cdr + query_str).c_str(),
							     STORE_PROC_ID_CHARTS_CACHE,
							     opt_mysqlstore_max_threads_charts_cache > 1 &&
							     sqlStore->getSize(STORE_PROC_ID_CHARTS_CACHE, 0) > 1000 ? 
							      counterSqlStore % opt_mysqlstore_max_threads_charts_cache : 
							      0);
				} else {
					cdr_store.cdr.add(_sf_db | (useChartsCacheOrCdrStatInStore() ? _sf_charts_cache : 0), "store_flags");
					string query_str_cdr = MYSQL_MAIN_INSERT_CSV_HEADER("cdr") + cdr_store.cdr.implodeFields(",", "\"") + MYSQL_CSV_END +
							       MYSQL_MAIN_INSERT_CSV_ROW("cdr") + cdr_store.cdr.implodeContentTypeToCsv(true) + MYSQL_CSV_END;
					sqlStore->query_lock((query_str_cdr + query_str).c_str(), STORE_PROC_ID_CDR, storeId2);
				}
			} else {
				sqlStore->query_lock(query_str.c_str(), STORE_PROC_ID_CDR, storeId2);
			}
		}
		
		//cout << endl << endl << query_str << endl << endl << endl;
		
		/*
		sChartsCacheCallData chartsCacheCallData;
		sChartsCallData _call(sChartsCallData::_call, this);
		chartsCacheAndCdrStatAddCall(&_call, &chartsCacheCallData, NULL, 0);
		*/
		
		return(0);
	}
	
	lastSIPresponse_id = dbData->getCbId(cSqlDbCodebook::_cb_sip_response, c_branch->lastSIPresponse, true);
	if(opt_cdr_reason_string_enable && existsColumns.cdr_reason) {
		if(c_branch->reason_sip_text.length()) {
			reason_sip_id = dbData->getCbId(cSqlDbCodebook::_cb_reason_sip, c_branch->reason_sip_text.c_str(), true);
		}
		if(c_branch->reason_q850_text.length()) {
			reason_q850_id = dbData->getCbId(cSqlDbCodebook::_cb_reason_q850, c_branch->reason_q850_text.c_str(), true);
		}
	}
	if(opt_cdr_ua_enable) {
		if(!c_branch->a_ua_rslt.empty()) {
			a_ua_id = dbData->getCbId(cSqlDbCodebook::_cb_ua, c_branch->a_ua_rslt, true);
		}
		if(!c_branch->b_ua_rslt.empty()) {
			b_ua_id = dbData->getCbId(cSqlDbCodebook::_cb_ua, c_branch->b_ua_rslt, true);
		}
	}
		
	/*
	cdr.add(caller_id, "caller_id", true);
	cdr.add(called_id, "called_id", true);
	cdr.add(callername_id, "callername_id", true);
	cdr.add(caller_domain_id, "caller_domain_id", true);
	cdr.add(called_domain_id, "called_domain_id", true);
	*/
	
	cdr_store.cdr.add(lastSIPresponse_id, "lastSIPresponse_id", true);
	if(existsColumns.cdr_reason) {
		cdr_store.cdr.add(reason_sip_id, "reason_sip_text_id", true);
		cdr_store.cdr.add(reason_q850_id, "reason_q850_text_id", true);
	}
	cdr_store.cdr.add(a_ua_id, "a_ua_id", true);
	cdr_store.cdr.add(b_ua_id, "b_ua_id", true);
	
	int64_t cdrID = sqlDbSaveCall->insert(sql_cdr_table, cdr_store.cdr);
	if (is_read_from_file_simple()) {
		ostringstream outStr;
		outStr << "Found new call. Added to db with cdr.ID:" << cdrID ;
		cout << outStr.str() << endl;
	}

	if(cdrID > 0) {

		if(opt_cdrproxy) {
			for(set<vmIP>::iterator iter_undup = proxies_undup.begin(); iter_undup != proxies_undup.end(); iter_undup++) {
				SqlDb_row cdrproxy;
				cdrproxy.add(cdrID, "cdr_ID");
				cdrproxy.add_calldate(calltime_us(), "calldate", existsColumns.cdr_child_proxy_calldate_ms);
				cdrproxy.add((vmIP)(*iter_undup), "dst", false, sqlDbSaveCall, sql_cdr_proxy_table.c_str());
				sqlDbSaveCall->insert(sql_cdr_proxy_table, cdrproxy);
			}
		}
		
		if(is_multibranch() && existsColumns.cdr_next_branches) {
			vector<CallBranch*> next_branches;
			if(branches.first.branch_id != c_branch->branch_id) {
				next_branches.push_back(&branches.first);
			}
			for(unsigned i = 0; i < this->branches.next.size(); i++) {
				if(this->branches.next[i]->branch_id != c_branch->branch_id) {
					next_branches.push_back(this->branches.next[i]);
				}
			}
			vector<SqlDb_row> next_branches_rows;
			for(unsigned i = 0; i < next_branches.size(); i++) {
				CallBranch *n_branch = next_branches[i];
				SqlDb_row next_branch_row;
				next_branch_row.add(cdrID, "cdr_ID");
				prepareDbRow_cdr_next_branches(next_branch_row, n_branch, i, sql_cdr_next_branches_table, false, NULL);
				sqlDbSaveCall->insert(sql_cdr_next_branches_table, next_branch_row);
			}
		}

		for(unsigned ir = 0; ir < cdr_store.rtp_rows_count; ir++) {
			int i = cdr_store.rtp_rows_indexes[ir];
			RTP *rtp_i = rtp_stream_by_index(i);
			double stime = TIME_US_TO_SF(this->first_packet_time_us);
			double rtime = TIME_US_TO_SF(rtp_i->timing.first_packet_time_us);
			double diff = TIME_DIFF_FIX_OVERFLOW(rtime, stime);
			SqlDb_row rtps;
			rtps.add(cdrID, "cdr_ID");
			if(rtp_i->first_codec_() >= 0) {
				rtps.add(rtp_i->first_codec_(), "payload");
			} else {
				rtps.add(0, "payload", true);
			}
			rtps.add(rtp_i->id.saddr, "saddr", false, sqlDbSaveCall, sql_cdr_rtp_table.c_str());
			rtps.add(rtp_i->id.daddr, "daddr", false, sqlDbSaveCall, sql_cdr_rtp_table.c_str());
			if(existsColumns.cdr_rtp_sport) {
				rtps.add(rtp_i->id.sport.getPort(), "sport");
			}
			if(existsColumns.cdr_rtp_dport) {
				rtps.add(rtp_i->id.dport.getPort(), "dport");
			}
			rtps.add(rtp_i->id.ssrc, "ssrc");
			if(rtp_i->received_() > 0 || rtp_i->first_codec_() < 0) {
				rtps.add(LIMIT_MEDIUMINT_UNSIGNED(rtp_i->received_() + (rtp_i->first_codec_() >= 0 ? 2 : 0)), "received");
			} else {
				rtps.add(0, "received", true);
			}
			rtps.add(LIMIT_MEDIUMINT_UNSIGNED(rtp_i->lost_()), "loss");
			#if not EXPERIMENTAL_LITE_RTP_MOD
			rtps.add(LIMIT_SMALLINT_UNSIGNED((unsigned int)(rtp_i->stats.maxjitter * 10)), "maxjitter_mult10");
			#endif
			rtps.add(diff, "firsttime");
			if(existsColumns.cdr_rtp_index) {
				rtps.add(i + 1, "index");
			}
			#if not EXPERIMENTAL_LITE_RTP_MOD
			if(existsColumns.cdr_rtp_sdp_ptime) {
				rtps.add(LIMIT_TINYINT_UNSIGNED(rtp_i->sdp.ptime), "sdp_ptime", !rtp_i->sdp.ptime);
				rtps.add(LIMIT_TINYINT_UNSIGNED(round(rtp_i->media.avg_ptime)), "rtp_ptime", round(rtp_i->media.avg_ptime) == 0);
			}
			#endif
			if(existsColumns.cdr_rtp_flags) {
				u_int64_t flags = 0;
				#if not EXPERIMENTAL_LITE_RTP_MOD
				if(rtp_i->link.stream_in_multiple_calls) {
					flags |= CDR_RTP_STREAM_IN_MULTIPLE_CALLS;
				}
				#endif
				// mark used rtp stream in a/b
				if (rtp_i == rtp.ab[0] or rtp_i == rtp.ab[1]) {
					flags |= CDR_RTP_STREAM_IS_AB;
				}
				flags |= rtp_i->id.iscaller ? CDR_RTP_STREAM_IS_CALLER : CDR_RTP_STREAM_IS_CALLED;
				#if not EXPERIMENTAL_LITE_RTP_MOD
				if (rtp_i->srtp.decrypt) {
					flags |=  CDR_RTP_STREAM_IS_SRTP;
				}
				if(rtp_i->media.stopped_jb_due_to_high_ooo) {
					flags |=  CDR_RTP_STOPPED_JB_DUE_TO_HIGH_OOO;
				}
				if(rtp_i->media.changing_codec) {
					flags |=  CDR_RTP_CHANGING_CODEC;
				}
				#endif
				if(flags) {
					rtps.add(flags, "flags");
				}
			}
			if(existsColumns.cdr_rtp_duration) {
				double ltime = TIME_US_TO_SF(rtp_i->timing.last_packet_time_us);
				double duration = ltime - rtime;
				rtps.add(duration, "duration");
			}
			#if not EXPERIMENTAL_LITE_RTP_MOD
			if(existsColumns.cdr_rtp_ttl) {
				rtps.add(rtp_i->ttl.count > 0 ? rtp_i->ttl.min : 0, "ttl_min", rtp_i->ttl.count == 0);
				rtps.add(rtp_i->ttl.count > 0 ? rtp_i->ttl.max : 0, "ttl_max", rtp_i->ttl.count == 0);
				rtps.add(rtp_i->ttl.count > 0 ? (int)round((double)rtp_i->ttl.sum / rtp_i->ttl.count * 10) : 0, "ttl_avg_mult10", rtp_i->ttl.count == 0);
			}
			prepareDbRow_cdr_rtp_ext_stats(rtps, rtp_i);
			#endif
			if(existsColumns.cdr_rtp_calldate) {
				rtps.add_calldate(calltime_us(), "calldate", existsColumns.cdr_child_rtp_calldate_ms);
			}
			sqlDbSaveCall->insert(sql_cdr_rtp_table, rtps);
		}
		
		#if not EXPERIMENTAL_LITE_RTP_MOD
		if(opt_save_energylevels) {
			for(unsigned ir = 0; ir < cdr_store.rtp_rows_count; ir++) {
				int i = cdr_store.rtp_rows_indexes[ir];
				RTP *rtp_i = rtp_stream_by_index(i);
				if(rtp_i->energy.buf && rtp_i->energy.buf->size()) {
					u_int32_t data_el_length = rtp_i->energy.buf->size();
					u_char *data_el = rtp_i->energy.buf->data();
					cGzip *zip = new FILE_LINE(0) cGzip;
					size_t data_el_zip_length;
					u_char *data_el_zip;
					if(zip->compress(data_el, data_el_length, &data_el_zip, &data_el_zip_length) && data_el_zip_length > 0) {
						SqlDb_row rtp_el;
						rtp_el.add(cdrID, "cdr_ID");
						rtp_el.add(i + 1, "index");
						rtp_el.add(MYSQL_VAR_PREFIX +
							   "from_base64('" + 
							   base64_encode((u_char*)data_el_zip, data_el_zip_length) + 
							   "')",
							   "energylevels");
						/*
						string data_el_zip_e = _sqlEscapeString((char*)data_el_zip, data_el_zip_length, NULL);
						rtp_el.add(data_el_zip_e, "energylevels");
						*/
						if(existsColumns.cdr_rtp_energylevels_calldate) {
							rtp_el.add_calldate(calltime_us(), "calldate", existsColumns.cdr_child_rtp_energylevels_calldate_ms);
						}
						sqlDbSaveCall->insert(sql_cdr_rtp_energylevels_table, rtp_el);
						delete [] data_el_zip;
					}
					delete zip;
					delete [] data_el;
				}
			}
		}
		#endif

		if(opt_save_sdp_ipport) {
			if(cdr_store.sdp_rows_list.size()) {
				for(vector<s_sdp_store_data>::iterator iter = cdr_store.sdp_rows_list.begin(); iter != cdr_store.sdp_rows_list.end(); iter++) {
					SqlDb_row sdp;
					sdp.add(cdrID, "cdr_ID");
					sdp.add(iter->ip_port.ip, "ip", false, sqlDbSaveCall, sql_cdr_sdp_table.c_str());
					sdp.add(iter->ip_port.port.getPort(), "port");
					sdp.add(iter->is_caller, "is_caller");
					if(existsColumns.cdr_sdp_ptime) {
						sdp.add(LIMIT_TINYINT_UNSIGNED(iter->ptime), "ptime", !iter->ptime);
					}
					if(existsColumns.cdr_sdp_leg_index) {
						sdp.add(iter->leg_index, "leg_index", iter->leg_index < 0);
					}
					if(existsColumns.cdr_sdp_calldate) {
						sdp.add_calldate(calltime_us(), "calldate", existsColumns.cdr_child_sdp_calldate_ms);
					}
					sqlDbSaveCall->insert(sql_cdr_sdp_table, sdp);
				}
			}
		}
		
		if(txt_store.data.size()) {
			for(list<sTextDataItem*>::iterator iter = txt_store.data.begin(); iter != txt_store.data.end(); iter++) {
				SqlDb_row text_data_row;
				text_data_row.add(cdrID, "cdr_ID");
				text_data_row.add((*iter)->time > first_packet_time_us ? (*iter)->time - first_packet_time_us : 0, "time");
				text_data_row.add((*iter)->src.ip, "saddr", false, sqlDbSaveCall, sql_cdr_text_data_table.c_str());
				text_data_row.add((*iter)->src.port.getPort(), "sport");
				text_data_row.add((*iter)->dst.ip, "daddr", false, sqlDbSaveCall, sql_cdr_text_data_table.c_str());
				text_data_row.add((*iter)->dst.port.getPort(), "dport");
				text_data_row.add(sTextDataItem::getTypeStr((*iter)->type), "type");
				text_data_row.add(sqlEscapeString((*iter)->log), "text");
				if(existsColumns.cdr_text_data_calldate) {
					text_data_row.add_calldate(calltime_us(), "calldate", existsColumns.cdr_child_text_data_calldate_ms);
				}
				sqlDbSaveCall->insert(sql_cdr_text_data_table, text_data_row);
			}
		}
		if(txt_store.list_txt.size()) {
			for(list<sTxt>::iterator iter = txt_store.list_txt.begin(); iter != txt_store.list_txt.end(); iter++) {
				SqlDb_row txt;
				txt.add(cdrID, "cdr_ID");
				txt.add(TIME_DIFF_FIX_OVERFLOW(iter->time, this->first_packet_time_us), "time");
				txt.add(iter->type, "type");
				txt.add(sqlEscapeString(iter->txt), "content");
				if(existsColumns.cdr_txt_calldate) {
					txt.add_calldate(calltime_us(), "calldate", existsColumns.cdr_child_txt_calldate_ms);
				}
				sqlDbSaveCall->insert(sql_cdr_txt_table, txt);
			}
		}
		
		if(enable_save_dtmf_db) {
			for(std::deque<s_dtmf>::iterator iter = dtmf.history.begin(); iter != dtmf.history.end(); iter++) {
				s_dtmf q = *iter;
				SqlDb_row dtmf;
				string tmp;
				tmp = q.dtmf;
				dtmf.add(cdrID, "cdr_ID");
				dtmf.add(q.saddr, "saddr", false, sqlDbSaveCall, sql_cdr_dtmf_table.c_str());
				dtmf.add(q.daddr, "daddr", false, sqlDbSaveCall, sql_cdr_dtmf_table.c_str());
				dtmf.add(tmp, "dtmf");
				dtmf.add(q.ts, "firsttime");
				if(existsColumns.cdr_dtmf_type) {
					dtmf.add(q.type, "type");
				}
				if(existsColumns.cdr_dtmf_calldate) {
					dtmf.add_calldate(calltime_us(), "calldate", existsColumns.cdr_child_dtmf_calldate_ms);
				}
				sqlDbSaveCall->insert(sql_cdr_dtmf_table, dtmf);
			}
		}
		
		for(list<Call::sSipResponse>::iterator iterSiprespUnique = SIPresponseUnique.begin(); iterSiprespUnique != SIPresponseUnique.end(); iterSiprespUnique++) {
			SqlDb_row sipresp;
			sipresp.add(cdrID, "cdr_ID");
			sipresp.add(dbData->getCbId(cSqlDbCodebook::_cb_sip_response, iterSiprespUnique->SIPresponse.c_str(), true), "SIPresponse_id");
			sipresp.add(iterSiprespUnique->SIPresponseNum, "SIPresponseNum");
			if(existsColumns.cdr_sipresp_calldate) {
				sipresp.add_calldate(calltime_us(), "calldate", existsColumns.cdr_child_sipresp_calldate_ms);
			}
			sqlDbSaveCall->insert("cdr_sipresp", sipresp);
		}

		if(_save_sip_history) {
			u_int64_t _first_packet_time_us = first_packet_time_us;
			for(list<Call::sSipHistory>::iterator iterSiphistory = c_branch->SIPhistory.begin(); iterSiphistory != c_branch->SIPhistory.end(); iterSiphistory++) {
				if(iterSiphistory->time_us < _first_packet_time_us) {
					_first_packet_time_us = iterSiphistory->time_us;
				}
			}
			for(list<Call::sSipHistory>::iterator iterSiphistory = c_branch->SIPhistory.begin(); iterSiphistory != c_branch->SIPhistory.end(); iterSiphistory++) {
				SqlDb_row siphist;
				siphist.add(cdrID, "cdr_ID");
				siphist.add(iterSiphistory->time_us - _first_packet_time_us, "time");
				if(iterSiphistory->SIPrequest.length()) {
					 siphist.add(dbData->getCbId(cSqlDbCodebook::_cb_sip_request, iterSiphistory->SIPrequest.c_str(), true), "SIPrequest_id");
				}
				if(iterSiphistory->SIPresponseNum && iterSiphistory->SIPresponse.length()) {
					 siphist.add(iterSiphistory->SIPresponseNum, "SIPresponseNum");
					 siphist.add(dbData->getCbId(cSqlDbCodebook::_cb_sip_response, iterSiphistory->SIPresponse.c_str(), true), "SIPresponse_id");
				}
				if(existsColumns.cdr_siphistory_calldate) {
					siphist.add_calldate(calltime_us(), "calldate", existsColumns.cdr_child_siphistory_calldate_ms);
				}
				sqlDbSaveCall->insert("cdr_siphistory", siphist);
			}
		}
		
		if(billingAggregationsInserts.size()) {
			for(list<string>::iterator iter = billingAggregationsInserts.begin(); iter != billingAggregationsInserts.end(); iter++) {
				sqlDbSaveCall->query(*iter);
			}
		}
		
		if(opt_printinsertid) {
			printf("CDRID:%" int_64_format_prefix "li\n", cdrID);
		}

		cdr_store.cdr_next.add(cdrID, "cdr_ID");
		sqlDbSaveCall->insert(sql_cdr_next_table, cdr_store.cdr_next);
		
		for(unsigned i = 0; i < CDR_NEXT_MAX; i++) {
			if(cdr_next_ch_name[i][0]) {
				cdr_store.cdr_next_ch[i].add(cdrID, "cdr_ID");
				sqlDbSaveCall->insert(cdr_next_ch_name[i], cdr_store.cdr_next_ch[i]);
			}
		}
		
		if(opt_cdr_country_code) {
			cdr_store.cdr_country_code.add(cdrID, "cdr_ID");
			sqlDbSaveCall->insert("cdr_country_code", cdr_store.cdr_country_code);
		}
		
		if(sql_cdr_table_last30d[0] ||
		   sql_cdr_table_last7d[0] ||
		   sql_cdr_table_last1d[0]) {
			cdr_store.cdr.add(cdrID, "ID");
			if(sql_cdr_table_last30d[0]) {
				sqlDbSaveCall->insert(sql_cdr_table_last30d, cdr_store.cdr);
			}
			if(sql_cdr_table_last7d[0]) {
				sqlDbSaveCall->insert(sql_cdr_table_last7d, cdr_store.cdr);
			}
			if(sql_cdr_table_last1d[0]) {
				sqlDbSaveCall->insert(sql_cdr_table_last1d, cdr_store.cdr);
			}
		}
	}
	
	return(cdrID <= 0);
	
}

void Call::prepareDbRow_cdr_next_branches(SqlDb_row &next_branch_row, CallBranch *n_branch, int indexRow, string &table, bool batch, string *query_str) {
	string n_branch_var_suffix = "_nb_" + intToString(indexRow + 1);
	
	adjustSipResponse(n_branch->lastSIPresponse);
	adjustReason(n_branch);
	
	set<vmIP> n_branch_proxies_undup;
	prepareSipIpForSave(n_branch, &n_branch_proxies_undup);
	adjustUA_rslt(n_branch);
	
	if(batch) {
		next_branch_row.setIgnoreCheckExistsField();
		next_branch_row.add(MYSQL_VAR_PREFIX + MYSQL_MAIN_INSERT_ID, "cdr_ID");
	}
	
	string num_caller = n_branch->caller;
	string num_caller_reverse = reverseString(num_caller.c_str());
	string num_called = get_called(n_branch);
	string num_called_reverse = reverseString(num_called.c_str());
	string callername = n_branch->callername;
	string callername_reverse = reverseString(callername.c_str());
	extern bool opt_pii_enable;
	extern bool opt_pii_anonymize_callername;
	if(opt_pii_enable) {
		num_caller = pii_masking(num_caller.c_str());
		num_caller_reverse = pii_masking(num_caller_reverse.c_str());
		num_called = pii_masking(num_called.c_str());
		num_called_reverse = pii_masking(num_called_reverse.c_str());
		if(opt_pii_anonymize_callername) {
			callername = pii_masking(callername.c_str());
			callername_reverse = pii_masking(callername_reverse.c_str());
		}
	}
	next_branch_row.add(sqlEscapeString_limit(num_caller, 255), "caller");
	next_branch_row.add(sqlEscapeString_limit(num_caller_reverse, 255), "caller_reverse");
	next_branch_row.add(sqlEscapeString_limit(num_called, 255), "called");
	next_branch_row.add(sqlEscapeString_limit(num_called_reverse, 255), "called_reverse");
	next_branch_row.add(sqlEscapeString_limit(n_branch->caller_domain, 255), "caller_domain");
	next_branch_row.add(sqlEscapeString_limit(get_called_domain(n_branch), 255), "called_domain");
	next_branch_row.add(sqlEscapeString_limit(callername, 255), "callername");
	next_branch_row.add(sqlEscapeString_limit(callername_reverse, 255), "callername_reverse");
	
	next_branch_row.add(n_branch->sipcallerip_rslt, "sipcallerip", false, sqlDbSaveCall, table.c_str());
	next_branch_row.add(n_branch->sipcalledip_rslt, "sipcalledip", false, sqlDbSaveCall, table.c_str());
	if(existsColumns.cdr_next_branches_sipport) {
		next_branch_row.add(n_branch->sipcallerport_rslt.getPort(), "sipcallerport");
		next_branch_row.add(n_branch->sipcalledport_rslt.getPort(), "sipcalledport");
	}
	if(existsColumns.cdr_next_branches_sipcallerdip_encaps) {
		next_branch_row.add(n_branch->sipcallerip_encaps_rslt, "sipcallerip_encaps", !n_branch->sipcallerip_encaps_rslt.isSet(), sqlDbSaveCall, table.c_str());
		next_branch_row.add(n_branch->sipcallerip_encaps_rslt.isSet() && n_branch->sipcallerip_encaps_prot_rslt != 0xFF ? n_branch->sipcallerip_encaps_prot_rslt : 0, 
				    "sipcallerip_encaps_prot", 
				    !n_branch->sipcallerip_encaps_rslt.isSet() || n_branch->sipcallerip_encaps_prot_rslt == 0xFF);
		next_branch_row.add(n_branch->sipcalledip_encaps_rslt, "sipcalledip_encaps", !n_branch->sipcalledip_encaps_rslt.isSet(), sqlDbSaveCall, table.c_str());
		next_branch_row.add(n_branch->sipcalledip_encaps_rslt.isSet() && n_branch->sipcalledip_encaps_prot_rslt != 0xFF ? n_branch->sipcalledip_encaps_prot_rslt : 0, 
				    "sipcalledip_encaps_prot", 
				    !n_branch->sipcalledip_encaps_rslt.isSet() || n_branch->sipcalledip_encaps_prot_rslt == 0xFF);
	}
	
	if(opt_cdr_country_code && existsColumns.cdr_next_branches_country_code) {
		if(opt_cdr_country_code == 2) {
			next_branch_row.add(getCountryIdByIP(getSipcallerip(n_branch)), "sipcallerip_country_code");
			next_branch_row.add(getCountryIdByIP(n_branch->sipcalledip_rslt), "sipcalledip_country_code");
			next_branch_row.add(getCountryIdByPhoneNumber(n_branch->caller.c_str(), getSipcallerip(n_branch)), "caller_number_country_code");
			next_branch_row.add(getCountryIdByPhoneNumber(get_called(n_branch), n_branch->sipcalledip_rslt), "called_number_country_code");
		} else {
			next_branch_row.add(getCountryByIP(getSipcallerip(n_branch), true), "sipcallerip_country_code");
			next_branch_row.add(getCountryByIP(n_branch->sipcalledip_rslt, true), "sipcalledip_country_code");
			next_branch_row.add(getCountryByPhoneNumber(n_branch->caller.c_str(), getSipcallerip(n_branch), true), "caller_number_country_code");
			next_branch_row.add(getCountryByPhoneNumber(get_called(n_branch), n_branch->sipcalledip_rslt, true), "called_number_country_code");
		}
	}
	
	unsigned proxies_index = 0;
	for(set<vmIP>::iterator iter = n_branch_proxies_undup.begin(); iter != n_branch_proxies_undup.end() && proxies_index < 3; iter++) {
		++proxies_index;
		next_branch_row.add(*iter, ("proxyip_" + intToString(proxies_index)).c_str(), true, sqlDbSaveCall, table.c_str());
	}
	while(proxies_index < 3) {
		++proxies_index;
		next_branch_row.add(0, ("proxyip_" + intToString(proxies_index)).c_str(), true, sqlDbSaveCall, table.c_str());
	}
	
	if(opt_separate_storage_ipv6_ipv4_address && existsColumns.cdr_next_branches_sipcallerdip_v6) {
		vmIP ipv4[2], ipv6[2];
		vmPort ipv4_port[2], ipv6_port[2];
		bool onlyConfirmed = opt_separate_storage_ipv6_ipv4_address == 2 || opt_separate_storage_ipv6_ipv4_address == 4;
		bool onlyFirst = opt_separate_storage_ipv6_ipv4_address == 3 || opt_separate_storage_ipv6_ipv4_address == 4;
		ipv4[0] = getSipcalleripFromInviteList(n_branch, &ipv4_port[0], NULL, NULL, onlyConfirmed, false, onlyFirst, 4);
		ipv4[1] = getSipcalledipFromInviteList(n_branch, &ipv4_port[1], NULL, NULL, NULL, onlyConfirmed, false, onlyFirst, 4);
		ipv6[0] = getSipcalleripFromInviteList(n_branch, &ipv6_port[0], NULL, NULL, onlyConfirmed, false, onlyFirst, 6);
		ipv6[1] = getSipcalledipFromInviteList(n_branch, &ipv6_port[1], NULL, NULL, NULL, onlyConfirmed, false, onlyFirst, 6);
		if(ipv4[0].isSet()) {
			next_branch_row.add(ipv4[0], "sipcallerip_v4", false, sqlDbSaveCall, table.c_str());
			next_branch_row.add(ipv4_port[0].getPort(), "sipcallerport_v4");
		} else {
			next_branch_row.add(0, "sipcallerip_v4", true);
			next_branch_row.add(0, "sipcallerport_v4", true);
		}
		if(ipv4[1].isSet()) {
			next_branch_row.add(ipv4[1], "sipcalledip_v4", false, sqlDbSaveCall, table.c_str());
			next_branch_row.add(ipv4_port[1].getPort(), "sipcalledport_v4");
		} else {
			next_branch_row.add(0, "sipcalledip_v4", true);
			next_branch_row.add(0, "sipcalledport_v4", true);
		}
		if(ipv6[0].isSet()) {
			next_branch_row.add(ipv6[0], "sipcallerip_v6", false, sqlDbSaveCall, table.c_str());
			next_branch_row.add(ipv6_port[0].getPort(), "sipcallerport_v6");
		} else {
			next_branch_row.add(0, "sipcallerip_v6", true);
			next_branch_row.add(0, "sipcallerport_v6", true);
		}
		if(ipv6[1].isSet()) {
			next_branch_row.add(ipv6[1], "sipcalledip_v6", false, sqlDbSaveCall, table.c_str());
			next_branch_row.add(ipv6_port[1].getPort(), "sipcalledport_v6");
		} else {
			next_branch_row.add(0, "sipcalledip_v6", true);
			next_branch_row.add(0, "sipcalledport_v6", true);
		}
	}

	if(n_branch->whohanged == 0 || n_branch->whohanged == 1) {
		next_branch_row.add(n_branch->whohanged ? 2/*"callee"*/ : 1/*"caller"*/, "whohanged");
	} else {
		next_branch_row.add_null("whohanged");
	}
	
	int bye = -1;
	if(n_branch->oneway && typeIsNot(SKINNY_NEW) && typeIsNot(MGCP)) {
		bye = 101;
	} else if(!n_branch->seenRES2XX_no_BYE && !n_branch->seenRES18X && n_branch->seenbye) {
		bye = 106;
	} else {
		bye = n_branch->seeninviteok ? (n_branch->seenbye ? (n_branch->seenbye_and_ok ? 3 : 2) : 1) : 0;
	}
	if(bye > 0) {
		next_branch_row.add(bye, "bye");
	} else {
		next_branch_row.add(0, "bye", true);
	}
	
	next_branch_row.add(n_branch->lastSIPresponseNum, "lastSIPresponseNum");
	next_branch_row.add(n_branch->reason_sip_cause, "reason_sip_cause", !n_branch->reason_sip_cause);
	next_branch_row.add(n_branch->reason_q850_cause, "reason_q850_cause", !n_branch->reason_q850_cause);
	
	if(batch) {
		if(useSetId()) {
			next_branch_row.add_cb_string(n_branch->lastSIPresponse, "lastSIPresponse_id", cSqlDbCodebook::_cb_sip_response);
		} else {
			unsigned _cb_id = dbData->getCbId(cSqlDbCodebook::_cb_sip_response, n_branch->lastSIPresponse, false, true);
			if(_cb_id) {
				next_branch_row.add(_cb_id, "lastSIPresponse_id");
			} else {
				*query_str += next_branch_row.add_id_or_insert("lastSIPresponse_id", "getIdOrInsertSIPRES", "lSresp_id" + n_branch_var_suffix, "", n_branch->lastSIPresponse, "cdr_sip_response", "lastSIPresponse");
			}
		}
	} else {
		next_branch_row.add(dbData->getCbId(cSqlDbCodebook::_cb_sip_response, n_branch->lastSIPresponse, true), "lastSIPresponse_id");
	}
		
	if(opt_cdr_reason_string_enable) {
		if(!n_branch->reason_sip_text.empty()) {
			if(batch) {
				if(useSetId()) {
					next_branch_row.add_cb_string(n_branch->reason_sip_text, "reason_sip_text_id", cSqlDbCodebook::_cb_reason_sip);
				} else {
					unsigned _cb_id = dbData->getCbId(cSqlDbCodebook::_cb_reason_sip, n_branch->reason_sip_text.c_str(), false, true);
					if(_cb_id) {
						next_branch_row.add(_cb_id, "reason_sip_text_id");
					} else {
						*query_str += next_branch_row.add_id_or_insert("reason_sip_text_id", "getIdOrInsertREASON", "r_sip_tid" + n_branch_var_suffix, "1,", n_branch->reason_sip_text, "cdr_reason", "reason");
					}
				}
			} else {
				next_branch_row.add(dbData->getCbId(cSqlDbCodebook::_cb_reason_sip, n_branch->reason_sip_text.c_str(), true), "reason_sip_text_id");
			}
		} else {
			next_branch_row.add_null("reason_sip_text_id");
		}
		if(!n_branch->reason_q850_text.empty()) {
			if(batch) {
				if(useSetId()) {
					next_branch_row.add_cb_string(n_branch->reason_q850_text, "reason_q850_text_id", cSqlDbCodebook::_cb_reason_q850);
				} else {
					unsigned _cb_id = dbData->getCbId(cSqlDbCodebook::_cb_reason_q850, n_branch->reason_q850_text.c_str(), false, true);
					if(_cb_id) {
						next_branch_row.add(_cb_id, "reason_q850_text_id");
					} else {
						*query_str += next_branch_row.add_id_or_insert("reason_q850_text_id", "getIdOrInsertREASON", "r_q850_tid" + n_branch_var_suffix, "2,", n_branch->reason_q850_text, "cdr_reason", "reason");
					}
				}
			} else {
				next_branch_row.add(dbData->getCbId(cSqlDbCodebook::_cb_reason_q850, n_branch->reason_q850_text.c_str(), true), "reason_q850_text_id");
			}
		} else {
			next_branch_row.add_null("reason_q850_text_id");
		}
	}
	
	if(opt_cdr_ua_enable) {
		if(!n_branch->a_ua_rslt.empty()) {
			if(batch) {
				if(useSetId()) {
					next_branch_row.add_cb_string(n_branch->a_ua_rslt, "a_ua_id", cSqlDbCodebook::_cb_ua);
				} else {
					unsigned _cb_id = dbData->getCbId(cSqlDbCodebook::_cb_ua, n_branch->a_ua_rslt, false, true);
					if(_cb_id) {
						next_branch_row.add(_cb_id, "a_ua_id");
					} else {
						*query_str += next_branch_row.add_id_or_insert("a_ua_id", "getIdOrInsertUA", "uaA_id" + n_branch_var_suffix, "", n_branch->a_ua_rslt, "cdr_ua", "ua");
					}
				}
			} else {
				next_branch_row.add(dbData->getCbId(cSqlDbCodebook::_cb_ua, n_branch->a_ua_rslt, true), "a_ua_id");
			}
		} else {
			next_branch_row.add_null("a_ua_id");
		}
		if(!n_branch->b_ua_rslt.empty()) {
			if(batch) {
				if(useSetId()) {
					next_branch_row.add_cb_string(n_branch->b_ua_rslt, "b_ua_id", cSqlDbCodebook::_cb_ua);
				} else {
					unsigned _cb_id = dbData->getCbId(cSqlDbCodebook::_cb_ua, n_branch->b_ua_rslt, false, true);
					if(_cb_id) {
						next_branch_row.add(_cb_id, "b_ua_id");
					} else {
						*query_str += next_branch_row.add_id_or_insert("b_ua_id", "getIdOrInsertUA", "uaB_id" + n_branch_var_suffix, "", n_branch->b_ua_rslt, "cdr_ua", "ua");
					}
				}
			} else {
				next_branch_row.add(dbData->getCbId(cSqlDbCodebook::_cb_ua, n_branch->b_ua_rslt, true), "b_ua_id");
			}
		} else {
			next_branch_row.add_null("b_ua_id");
		}
	}
	 
	next_branch_row.add(sqlEscapeString_limit(n_branch->branch_call_id, 255), "call_id");
	if(!n_branch->branch_fbasename.empty() && n_branch->branch_fbasename != n_branch->branch_call_id) {
		next_branch_row.add(sqlEscapeString_limit(n_branch->branch_fbasename, 255), "fbasename");
	} else {
		next_branch_row.add_null("fbasename");
	}
	
	if(!n_branch->match_header.empty()) {
		next_branch_row.add(sqlEscapeString_limit(n_branch->match_header, 128), "match_header");
	} else {
		next_branch_row.add_null("match_header");
	}
	if(!n_branch->custom_header1.empty()) {
		next_branch_row.add(sqlEscapeString_limit(n_branch->custom_header1, 255), "custom_header1");
	} else {
		next_branch_row.add_null("custom_header1");
	}
	
	if(existsColumns.cdr_next_branches_calldate) {
		next_branch_row.add_calldate(calltime_us(), "calldate", existsColumns.cdr_child_next_branches_calldate_ms);
	}
}

int
Call::saveAloneByeToDb(bool enableBatchIfPossible) {
 
	CallBranch *c_branch = branch_main();
 
	if(c_branch->lastSIPresponseNum != 481 ||
	   !existsColumns.cdr_next_calldate ||
	   !existsColumns.cdr_flags) {
		return(0);
	}
	
	if(!sqlDbSaveCall) {
		sqlDbSaveCall = createSqlObject();
		sqlDbSaveCall->setEnableSqlStringInContent(true);
	}
	
	string updateFlagsQuery =
	       "update cdr \
		set flags = coalesce(flags, 0) | " + intToString(CDR_ALONE_UNCONFIRMED_BYE) + " \
		where id = ( \
			select cdr_id \
			from cdr_next \
			where calldate > '" + sqlDateTimeString(calltime_s() - 60 * 60) + "' and \
			      fbasename = '" + fbasename + "' \
			limit 1)";
	if(enableBatchIfPossible) {
		static unsigned int counterSqlStore = 0;
		sqlStore->query_lock(MYSQL_ADD_QUERY_END(updateFlagsQuery).c_str(),
				     STORE_PROC_ID_CDR, 
				     opt_mysqlstore_max_threads_cdr > 1 &&
				     sqlStore->getSize(STORE_PROC_ID_CDR, 0) > 1000 ? 
				      counterSqlStore % opt_mysqlstore_max_threads_cdr : 
				      0);
		++counterSqlStore;
	} else {
		sqlDbSaveCall->query(updateFlagsQuery);
	}
	
	return(0);
	
}

/* TODO: implement failover -> write INSERT into file */
int
Call::saveRegisterToDb(bool enableBatchIfPossible) {
 
	if(sverb.disable_save_register) {
		return(0);
	}
	
	CallBranch *c_branch = branch_main();
	
	if(this->reg.msgcount <= 1 or 
	   c_branch->lastSIPresponseNum == 401 or c_branch->lastSIPresponseNum == 403 or c_branch->lastSIPresponseNum == 404) {
		this->reg.regstate = rs_Failed;
	}
	
	if(sqlStore->getSize(STORE_PROC_ID_REGISTER, -1) > opt_mysqlstore_limit_queue_register) {
		static u_int64_t lastTimeSyslog = 0;
		u_int64_t actTime = getTimeMS();
		if(actTime - 1000 > lastTimeSyslog) {
			syslog(LOG_NOTICE, "size of register queue exceeded limit - register record ignored");
			lastTimeSyslog = actTime;
		}
		return(0);
	}

	if(!sqlDbSaveCall) {
		sqlDbSaveCall = createSqlObject();
		sqlDbSaveCall->setEnableSqlStringInContent(true);
	}
	
	string adj_ua = get_a_ua(c_branch);
	if(!adj_ua.empty()) {
		::adjustUA(adj_ua);
	}

	const char *register_table = "register";
	
	string query;

	unsigned int now = time(NULL);

	string qp;
	
	static unsigned int counterSqlStore = 0;
	int storeId2 = opt_mysqlstore_max_threads_register > 1 &&
		       sqlStore->getSize(STORE_PROC_ID_REGISTER, 0) > 1000 ? 
			counterSqlStore % opt_mysqlstore_max_threads_register : 
			0;
	++counterSqlStore;

	if(last_register_clean == 0) {
		// on first run the register table has to be deleted 
		if(enableBatchIfPossible && isTypeDb("mysql")) {
			qp += "DELETE FROM register";
			sqlStore->query_lock(qp.c_str(), STORE_PROC_ID_REGISTER, storeId2);
		} else {
			sqlDbSaveCall->query("DELETE FROM register");
		}
		last_register_clean = now;
	} else if((last_register_clean + REGISTER_CLEAN_PERIOD) < now){
		// last clean was done older than CLEAN_PERIOD seconds
		string calldate_str = sqlDateTimeString(calltime_s());

		query = "INSERT INTO register_state \
			 (created_at, \
			  sipcallerip, \
			  from_num, \
			  to_num, \
			  to_domain, \
			  contact_num, \
			  contact_domain, \
			  digestusername, \
			  expires, \
			  state, \
			  ua_id) \
			 SELECT expires_at, \
				sipcallerip, \
				from_num, \
				to_num, \
				to_domain, \
				contact_num, \
				contact_domain, \
				digestusername, \
				expires, \
				5, \
				ua_id \
			FROM register \
			WHERE expires_at <= '" + calldate_str + "'";
		if(enableBatchIfPossible && isTypeDb("mysql")) {
			qp = query + "; ";
			qp += "DELETE FROM register WHERE expires_at <= '" + calldate_str + "'";
			sqlStore->query_lock(qp.c_str(), STORE_PROC_ID_REGISTER, storeId2);
		} else {
			sqlDbSaveCall->query(query);
			sqlDbSaveCall->query("DELETE FROM register WHERE expires_at <= '"+ calldate_str + "'");
		}
		last_register_clean = now;
	}

	switch(reg.regstate) {
	case 1:
	case 3:
		if(enableBatchIfPossible && isTypeDb("mysql")) {
			//stored procedure is much faster and eliminates latency reducing uuuuuuuuuuuuu
			query = "CALL PROCESS_SIP_REGISTER(" + sqlEscapeStringBorder(sqlDateTimeString(calltime_s())) + ", " +
				sqlEscapeStringBorder(c_branch->caller) + "," +
				sqlEscapeStringBorder(c_branch->callername) + "," +
				sqlEscapeStringBorder(c_branch->caller_domain) + "," +
				sqlEscapeStringBorder(get_called(c_branch)) + "," +
				sqlEscapeStringBorder(get_called_domain(c_branch)) + ",'" +
				getSipcallerip(c_branch).getStringForMysqlIpColumn("register", "sipcallerip") + "','" +
				getSipcalledip(c_branch).getStringForMysqlIpColumn("register", "sipcalledip") + "'," +
				sqlEscapeStringBorder(c_branch->contact_num) + "," +
				sqlEscapeStringBorder(c_branch->contact_domain) + "," +
				sqlEscapeStringBorder(c_branch->digest_username) + "," +
				sqlEscapeStringBorder(c_branch->digest_realm) + ",'" +
				intToString(reg.regstate) + "'," +
				sqlEscapeStringBorder(sqlDateTimeString(calltime_s() + reg.register_expires).c_str()) + ",'" + //mexpires_at
				intToString(reg.register_expires) + "', " +
				sqlEscapeStringBorder(adj_ua) + ", " +
				sqlEscapeStringBorder(intToString(fname_register)) + ", " +
				intToString(useSensorId);
				//srcmac ;
			if (existsColumns.register_rrd_count) {
				query = query + ", " + intToString((int)reg.regrrddiff_ms) + ")";
			} else {
				query = query + ")";
			}
			sqlStore->query_lock(query.c_str(), STORE_PROC_ID_REGISTER, storeId2);
		} else {
			if (existsColumns.register_rrd_count) {
				query = string(
					"SELECT ID, state, rrd_avg, rrd_count, ") +
					       "UNIX_TIMESTAMP(expires_at) AS expires_at, " +
					       "_LC_[(UNIX_TIMESTAMP(expires_at) < UNIX_TIMESTAMP(" + sqlEscapeStringBorder(sqlDateTimeString(calltime_s())) + "))] AS expired " +
					"FROM " + register_table + " " +
					"WHERE to_num = " + sqlEscapeStringBorder(get_called(c_branch)) + " AND to_domain = " + sqlEscapeStringBorder(get_called_domain(c_branch)) + " AND " +
					      "contact_num = " + sqlEscapeStringBorder(c_branch->contact_num) + " AND contact_domain = " + sqlEscapeStringBorder(c_branch->contact_domain) + 
					      //" AND digestusername = " + sqlEscapeStringBorder(digest_username) + " " +
					"ORDER BY ID DESC"; // LIMIT 1 
	//			if(verbosity > 2) cout << query << "\n";
			} else {
				query = string(
					"SELECT ID, state, ") +
					       "UNIX_TIMESTAMP(expires_at) AS expires_at, " +
					       "_LC_[(UNIX_TIMESTAMP(expires_at) < UNIX_TIMESTAMP(" + sqlEscapeStringBorder(sqlDateTimeString(calltime_s())) + "))] AS expired " +
					"FROM " + register_table + " " +
					"WHERE to_num = " + sqlEscapeStringBorder(get_called(c_branch)) + " AND to_domain = " + sqlEscapeStringBorder(get_called_domain(c_branch)) + " AND " +
					      "contact_num = " + sqlEscapeStringBorder(c_branch->contact_num) + " AND contact_domain = " + sqlEscapeStringBorder(c_branch->contact_domain) + 
					"ORDER BY ID DESC";
			}

			{
				if(!sqlDbSaveCall->query(query)) {
					syslog(LOG_ERR, "Error: Query [%s] failed.", query.c_str());
					break;
				}

				SqlDb_row rsltRow = sqlDbSaveCall->fetchRow();
				int rrd_avg = (int)reg.regrrddiff_ms;
				int rrd_count = 1;
				//char srcmac[24];
				//snprintf(srcmac, 23, "%lu", regsrcmac);
				//srcmac[23] = 0;

				if(rsltRow) {
					// REGISTER message is already in register table, delete old REGISTER and save the new one
					int expired = atoi(rsltRow["expired"].c_str()) == 1;
					time_t expires_at = atoi(rsltRow["expires_at"].c_str());

					// compute rrdavgtime [RFC-6076] from regrrddiff - REGISTER->OK and increase count if less than 10.
					if (existsColumns.register_rrd_count) {
						rrd_count = atoi(rsltRow["rrd_count"].c_str());
						if (rrd_count < 10) rrd_count ++;
						rrd_avg = (int)((atoi(rsltRow["rrd_avg"].c_str()) * (rrd_count - 1) + reg.regrrddiff_ms) / rrd_count);
					}

					string query = "DELETE FROM " + (string)register_table + " WHERE ID = '" + (rsltRow["ID"]).c_str() + "'";
					if(!sqlDbSaveCall->query(query)) {
						syslog(LOG_WARNING, "Query [%s] failed.", query.c_str());
					}

					if(expired) {
						// the previous REGISTER expired, save to register_state
						SqlDb_row reg;
						reg.add(sqlEscapeString(sqlDateTimeString(expires_at).c_str()), "created_at");
						reg.add(getSipcallerip(c_branch), "sipcallerip", false, sqlDbSaveCall, "register_state");
						reg.add(getSipcalledip(c_branch), "sipcalledip", false, sqlDbSaveCall, "register_state");
						if(existsColumns.register_state_sipcallerport && existsColumns.register_state_sipcalledport) {
							reg.add(getSipcallerport(c_branch), "sipcallerport");
							reg.add(getSipcalledport(c_branch), "sipcalledport");
						}
						reg.add(sqlEscapeString(c_branch->caller), "from_num");
						reg.add(sqlEscapeString(get_called(c_branch)), "to_num");
						reg.add(sqlEscapeString(get_called_domain(c_branch)), "to_domain");
						reg.add(sqlEscapeString(c_branch->contact_num), "contact_num");
						reg.add(sqlEscapeString(c_branch->contact_domain), "contact_domain");
						reg.add(sqlEscapeString(c_branch->digest_username), "digestusername");
						reg.add(this->reg.register_expires, "expires");
						reg.add(5, "state");
						reg.add(intToString(fname_register), "fname");
						reg.add(useSensorId, "id_sensor");
						if(!adj_ua.empty()) {
							reg.add(dbData->getCbId(cSqlDbCodebook::_cb_ua, adj_ua, true), "ua_id");
						}
						sqlDbSaveCall->insert("register_state", reg);
					}

					if(atoi(rsltRow["state"].c_str()) != reg.regstate || reg.register_expires == 0) {
						// state changed or device unregistered, store to register_state
						SqlDb_row reg;
						reg.add(sqlEscapeString(sqlDateTimeString(calltime_s()).c_str()), "created_at");
						reg.add(getSipcallerip(c_branch), "sipcallerip", false, sqlDbSaveCall, "register_state");
						reg.add(getSipcalledip(c_branch), "sipcalledip", false, sqlDbSaveCall, "register_state");
						if(existsColumns.register_state_sipcallerport && existsColumns.register_state_sipcalledport) {
							reg.add(getSipcallerport(c_branch), "sipcallerport");
							reg.add(getSipcalledport(c_branch), "sipcalledport");
						}
						reg.add(sqlEscapeString(c_branch->caller), "from_num");
						reg.add(sqlEscapeString(get_called(c_branch)), "to_num");
						reg.add(sqlEscapeString(get_called_domain(c_branch)), "to_domain");
						reg.add(sqlEscapeString(c_branch->contact_num), "contact_num");
						reg.add(sqlEscapeString(c_branch->contact_domain), "contact_domain");
						reg.add(sqlEscapeString(c_branch->digest_username), "digestusername");
						reg.add(this->reg.register_expires, "expires");
						reg.add(this->reg.regstate, "state");
						if(!adj_ua.empty()) {
							reg.add(dbData->getCbId(cSqlDbCodebook::_cb_ua, adj_ua, true), "ua_id");
						}
						reg.add(intToString(fname_register), "fname");
						reg.add(useSensorId, "id_sensor");
						sqlDbSaveCall->insert("register_state", reg);
					}
				} else {
					// REGISTER message is new, store it to register_state
					SqlDb_row reg;
					reg.add(sqlEscapeString(sqlDateTimeString(calltime_s()).c_str()), "created_at");
					reg.add(getSipcallerip(c_branch), "sipcallerip", false, sqlDbSaveCall, "register_state");
					reg.add(getSipcalledip(c_branch), "sipcalledip", false, sqlDbSaveCall, "register_state");
					if(existsColumns.register_state_sipcallerport && existsColumns.register_state_sipcalledport) {
						reg.add(getSipcallerport(c_branch), "sipcallerport");
						reg.add(getSipcalledport(c_branch), "sipcalledport");
					}
					reg.add(sqlEscapeString(c_branch->caller), "from_num");
					reg.add(sqlEscapeString(get_called(c_branch)), "to_num");
					reg.add(sqlEscapeString(get_called_domain(c_branch)), "to_domain");
					reg.add(sqlEscapeString(c_branch->contact_num), "contact_num");
					reg.add(sqlEscapeString(c_branch->contact_domain), "contact_domain");
					reg.add(sqlEscapeString(c_branch->digest_username), "digestusername");
					reg.add(this->reg.register_expires, "expires");
					reg.add(this->reg.regstate, "state");
					if(!adj_ua.empty()) {
						reg.add(dbData->getCbId(cSqlDbCodebook::_cb_ua, adj_ua, true), "ua_id");
					}
					reg.add(intToString(fname_register), "fname");
					reg.add(useSensorId, "id_sensor");
					sqlDbSaveCall->insert("register_state", reg);
				}

				// save successfull REGISTER to register table in case expires is not negative
				if(reg.register_expires > 0) {


					SqlDb_row reg;
					reg.add(sqlEscapeString(sqlDateTimeString(calltime_s()).c_str()), "calldate");
					reg.add(getSipcallerip(c_branch), "sipcallerip", false, sqlDbSaveCall, register_table);
					reg.add(getSipcalledip(c_branch), "sipcalledip", false, sqlDbSaveCall, register_table);
					reg.add(getSipcallerport(c_branch), "sipcallerport");
					reg.add(getSipcalledport(c_branch), "sipcalledport");
					//reg.add(sqlEscapeString(fbasename), "fbasename");
					reg.add(sqlEscapeString(c_branch->caller), "from_num");
					reg.add(sqlEscapeString(c_branch->callername), "from_name");
					reg.add(sqlEscapeString(c_branch->caller_domain), "from_domain");
					reg.add(sqlEscapeString(get_called(c_branch)), "to_num");
					reg.add(sqlEscapeString(get_called_domain(c_branch)), "to_domain");
					reg.add(sqlEscapeString(c_branch->contact_num), "contact_num");
					reg.add(sqlEscapeString(c_branch->contact_domain), "contact_domain");
					reg.add(sqlEscapeString(c_branch->digest_username), "digestusername");
					reg.add(sqlEscapeString(c_branch->digest_realm), "digestrealm");
					if(!adj_ua.empty()) {
						reg.add(dbData->getCbId(cSqlDbCodebook::_cb_ua, adj_ua, true), "ua_id");
					}
					reg.add(this->reg.register_expires, "expires");
					reg.add(sqlEscapeString(sqlDateTimeString(calltime_s() + this->reg.register_expires).c_str()), "expires_at");
					reg.add(intToString(fname_register), "fname");
					reg.add(useSensorId, "id_sensor");
					reg.add(this->reg.regstate, "state");
					//reg.add(srcmac, "src_mac");

					if (existsColumns.register_rrd_count) {
						char rrdavg[12];
						char rrdcount[12];
						snprintf(rrdavg, sizeof(rrdavg), "%d", rrd_avg);
						snprintf(rrdcount, sizeof(rrdcount), "%d", rrd_count);
						reg.add(rrdavg,"rrd_avg");
						reg.add(rrdcount,"rrd_count");
					}
					int res = sqlDbSaveCall->insert(register_table, reg) <= 0;
					return res;
				}
			}
		}
		break;
	case 2:
		// REGISTER failed. Check if there is already in register_failed table failed register within last hour 

		if(enableBatchIfPossible && isTypeDb("mysql")) {

			stringstream ssipcallerip;
			stringstream ssipcalledip;
			ssipcallerip << getSipcallerip(c_branch).getString();
			ssipcalledip << getSipcalledip(c_branch).getString();

			unsigned int count = 1;
			int res = regfailedcache->check(getSipcallerip(c_branch), getSipcalledip(c_branch), calltime_s(), &count);
			if(res) {
				break;
			}

			stringstream cnt;
			cnt << count;

			string calldate_str = sqlDateTimeString(calltime_s());

			string q1 = string(
				"SELECT counter FROM register_failed ") +
				"WHERE sipcallerip = " + ssipcallerip.str() + " AND sipcalledip = " + ssipcalledip.str() + 
				" AND created_at >= SUBTIME('" + calldate_str + "', '01:00:00') LIMIT 1";

			string q2 = string(
				"UPDATE register_failed SET created_at = '" + calldate_str + "', fname = " + sqlEscapeStringBorder(intToString(fname_register)) + ", counter = counter + " + cnt.str()) +
				", to_num = " + sqlEscapeStringBorder(get_called(c_branch)) + ", from_num = " + sqlEscapeStringBorder(get_called(c_branch)) + ", digestusername = " + sqlEscapeStringBorder(c_branch->digest_username) +
				"WHERE sipcallerip = " + ssipcallerip.str() + " AND sipcalledip = " + ssipcalledip.str() + 
				" AND created_at >= SUBTIME('" + calldate_str + "', '01:00:00')";

			SqlDb_row reg;
			reg.add(sqlEscapeString(sqlDateTimeString(calltime_s()).c_str()), "created_at");
			reg.add(getSipcallerip(c_branch), "sipcallerip", false, sqlDbSaveCall, "register_failed");
			reg.add(getSipcalledip(c_branch), "sipcalledip", false, sqlDbSaveCall, "register_failed");
			if(existsColumns.register_failed_sipcallerport && existsColumns.register_failed_sipcalledport) {
				reg.add(getSipcallerport(c_branch), "sipcallerport");
				reg.add(getSipcalledport(c_branch), "sipcalledport");
			}
			reg.add(sqlEscapeString(c_branch->caller), "from_num");
			reg.add(sqlEscapeString(get_called(c_branch)), "to_num");
			reg.add(sqlEscapeString(get_called_domain(c_branch)), "to_domain");
			reg.add(sqlEscapeString(c_branch->contact_num), "contact_num");
			reg.add(sqlEscapeString(c_branch->contact_domain), "contact_domain");
			reg.add(sqlEscapeString(c_branch->digest_username), "digestusername");
			//reg.add(MYSQL_VAR_PREFIX + "getIdOrInsertUA(" + sqlEscapeStringBorder(a_ua) + ")", "ua_id");
			reg.add(MYSQL_VAR_PREFIX + "@ua_id", "ua_id");

			reg.add(intToString(fname_register), "fname");
			if(useSensorId > -1) {
				reg.add(useSensorId, "id_sensor");
			}
			string q3 = string("set @ua_id = ") +  "getIdOrInsertUA(" + sqlEscapeStringBorder(adj_ua) + ");\n";
			q3 += sqlDbSaveCall->insertQuery("register_failed", reg);

			string query = "SET @mcounter = (" + q1 + ");";
			query += "IF @mcounter IS NOT NULL THEN " + q2 + "; ELSE " + q3 + "; END IF";

			sqlStore->query_lock(query.c_str(), STORE_PROC_ID_REGISTER, storeId2);
		} else {
			string calldate_str = sqlDateTimeString(calltime_s());
			query = string(
				"SELECT counter FROM register_failed ") +
				"WHERE to_num = " + sqlEscapeStringBorder(get_called(c_branch)) + " AND to_domain = " + sqlEscapeStringBorder(get_called_domain(c_branch)) + 
					" AND digestusername = " + sqlEscapeStringBorder(c_branch->digest_username) + " AND created_at >= SUBTIME('" + calldate_str+ "', '01:00:00')";
			if(sqlDbSaveCall->query(query)) {
				SqlDb_row rsltRow = sqlDbSaveCall->fetchRow();
				if(rsltRow) {
					// there is already failed register, update counter and do not insert
					string query = string(
						"UPDATE register_failed SET created_at = '" + calldate_str+ "', fname = " + sqlEscapeStringBorder(intToString(fname_register)) + ", counter = counter + 1 ") +
						"WHERE to_num = " + sqlEscapeStringBorder(get_called(c_branch)) + " AND digestusername = " + sqlEscapeStringBorder(c_branch->digest_username) + 
							" AND created_at >= SUBTIME('" + calldate_str+ "', '01:00:00');";
					sqlDbSaveCall->query(query);
				} else {
					// this is new failed attempt within hour, insert
					SqlDb_row reg;
					reg.add(sqlEscapeString(sqlDateTimeString(calltime_s()).c_str()), "created_at");
					reg.add(getSipcallerip(c_branch), "sipcallerip", false, sqlDbSaveCall, "register_failed");
					reg.add(getSipcalledip(c_branch), "sipcalledip", false, sqlDbSaveCall, "register_failed");
					if(existsColumns.register_failed_sipcallerport && existsColumns.register_failed_sipcalledport) {
						reg.add(getSipcallerport(c_branch), "sipcallerport");
						reg.add(getSipcalledport(c_branch), "sipcalledport");
					}
					reg.add(sqlEscapeString(c_branch->caller), "from_num");
					reg.add(sqlEscapeString(get_called(c_branch)), "to_num");
					reg.add(sqlEscapeString(get_called_domain(c_branch)), "to_domain");
					reg.add(sqlEscapeString(c_branch->contact_num), "contact_num");
					reg.add(sqlEscapeString(c_branch->contact_domain), "contact_domain");
					reg.add(sqlEscapeString(c_branch->digest_username), "digestusername");
					if(!adj_ua.empty()) {
						reg.add(dbData->getCbId(cSqlDbCodebook::_cb_ua, adj_ua, true), "ua_id");
					}
					reg.add(intToString(fname_register), "fname");
					if(useSensorId > -1) {
						reg.add(useSensorId, "id_sensor");
					}
					sqlDbSaveCall->insert("register_failed", reg);
				}
			}
		}
		break;
	}
	
	return 1;
	
}

int
Call::saveMessageToDb(bool enableBatchIfPossible) {
 
	#if DEBUG_PACKET_COUNT
	extern volatile int __xc_callsave;
	extern void __fc(const char *type, const char *callid);
	__SYNC_INC(__xc_callsave);
	__fc("callsave", id.call_id.c_str());
	#endif
 
	if(sverb.disable_save_message || !opt_sip_message) {
		return(0);
	}
	
	/*
	strcpy(this->caller, "ěščřžý");
	this->proxies.push_back(1);
	this->proxies.push_back(2);
	*/
	
	CallBranch *c_branch = branch_main();
	
	if(!sqlDbSaveCall) {
		sqlDbSaveCall = createSqlObject();
		sqlDbSaveCall->setEnableSqlStringInContent(true);
	}
	
	c_branch->a_ua_rslt = get_a_ua(c_branch);
	c_branch->b_ua_rslt = get_b_ua(c_branch);
	adjustUA_rslt(c_branch);
	
	string sql_message_table = "message";
	string sql_message_proxy_table = "message_proxy";

	SqlDb_row msg,
		  msg_next_ch[CDR_NEXT_MAX],
		  msg_country_code;
	char _msg_next_ch_name[CDR_NEXT_MAX][100];
	char *msg_next_ch_name[CDR_NEXT_MAX];
	for(unsigned i = 0; i < CDR_NEXT_MAX; i++) {
		_msg_next_ch_name[i][0] = 0;
		msg_next_ch_name[i] = _msg_next_ch_name[i];
	}

	string query_str_messageproxy;

	if(opt_messageproxy) {
		set<vmIP> proxies_undup;
		c_branch->proxies_undup(&proxies_undup);
		set<vmIP>::iterator iter_undup = proxies_undup.begin();
		while (iter_undup != proxies_undup.end()) {
			if(*iter_undup == getSipcalledip(c_branch)) { ++iter_undup; continue; };
			SqlDb_row messageproxy;
			messageproxy.add(MYSQL_VAR_PREFIX + MYSQL_MAIN_INSERT_ID, "message_ID");
			messageproxy.add_calldate(calltime_us(), "calldate", existsColumns.message_child_proxy_calldate_ms);
			messageproxy.add((vmIP)(*iter_undup), "dst", false, sqlDbSaveCall, sql_message_proxy_table.c_str());
			query_str_messageproxy += MYSQL_ADD_QUERY_END(MYSQL_NEXT_INSERT_GROUP + 
						  sqlDbSaveCall->insertQuery(sql_message_proxy_table, messageproxy));
			++iter_undup;
		}
	}
	
	if(useSensorId > -1) {
		msg.add(useSensorId, "id_sensor");
	}
	string num_caller = c_branch->caller;
	string num_caller_reverse = reverseString(num_caller.c_str());
	string num_called = get_called(c_branch);
	string num_called_reverse = reverseString(num_called.c_str());
	string callername = c_branch->callername;
	string callername_reverse = reverseString(callername.c_str());
	extern bool opt_pii_enable;
	extern bool opt_pii_anonymize_callername;
	if(opt_pii_enable) {
		num_caller = pii_masking(num_caller.c_str());
		num_caller_reverse = pii_masking(num_caller_reverse.c_str());
		num_called = pii_masking(num_called.c_str());
		num_called_reverse = pii_masking(num_called_reverse.c_str());
		if(opt_pii_anonymize_callername) {
			callername = pii_masking(callername.c_str());
			callername_reverse = pii_masking(callername_reverse.c_str());
		}
	}
	msg.add(sqlEscapeString_limit(num_caller, 255), "caller");
	msg.add(sqlEscapeString_limit(num_caller_reverse, 255), "caller_reverse");
	msg.add(sqlEscapeString_limit(num_called, 255), "called");
	msg.add(sqlEscapeString_limit(num_called_reverse, 255), "called_reverse");
	msg.add(sqlEscapeString_limit(c_branch->caller_domain, 255), "caller_domain");
	msg.add(sqlEscapeString_limit(get_called_domain(c_branch), 255), "called_domain");
	msg.add(sqlEscapeString_limit(callername, 255), "callername");
	msg.add(sqlEscapeString_limit(callername_reverse, 255), "callername_reverse");
	msg.add(getSipcallerip(c_branch), "sipcallerip", false, sqlDbSaveCall, sql_message_table.c_str());
	msg.add(getSipcalledip(c_branch), "sipcalledip", false, sqlDbSaveCall, sql_message_table.c_str());
	msg.add_calldate(calltime_us(), "calldate", existsColumns.message_calldate_ms);
	if(!sip.geoposition.empty()) {
		msg.add(sqlEscapeString(sip.geoposition), "GeoPosition");
	}
	msg.add(sqlEscapeString(fbasename), "fbasename");
	if((sip.message && sip.message[0]) || (sip.message_info && sip.message_info[0])) {
		string message_save;
		bool message_is_url = false;
		if(sip.message && sip.message[0]) {
			for(unsigned i = 0; i < opt_message_body_url_reg.size(); i++) {
				if(reg_match(sip.message, opt_message_body_url_reg[i].c_str(), __FILE__, __LINE__)) {
					message_is_url = true;
					break;
				}
			}
			extern NoHashMessageRules *no_hash_message_rules;
			if((flags & FLAG_HIDEMESSAGE) && !message_is_url && 
			   (!no_hash_message_rules ||
			    !no_hash_message_rules->checkNoHash(this))) {
				message_save = "SHA256: " + GetStringSHA256(trim_str(sip.message) + trim_str(opt_hide_message_content_secret));
			} else {
				message_save = sip.message;
			}
		}
		if(message_is_url || (sip.message_info && sip.message_info[0])) {
			if(sip.message) {
				message_save += '\n';
			}
			message_save += string("_INF:") + (message_is_url ? "URL" : sip.message_info);
		}
		msg.add(sqlEscapeString(message_save), "message");
	}
	if(existsColumns.message_content_length && sip.content_length) {
		msg.add(sip.content_length, "content_length");
	}

	if(existsColumns.message_vlan && VLAN_IS_SET(c_branch->vlan_first)) {
		msg.add(c_branch->vlan_first, "vlan");
	}

	msg.add(c_branch->lastSIPresponseNum, "lastSIPresponseNum");
	
	if(existsColumns.message_response_time && this->timing.first_message_time_us) {
		if(this->timing.first_response_200_time_us) {
			msg.add(MIN(65535, round((this->timing.first_response_200_time_us - this->timing.first_message_time_us) / 1000.0)), "response_time");
		}
	}

	if(getSpoolIndex() && existsColumns.message_spool_index) {
		msg.add(getSpoolIndex(), "spool_index");
	}

	if(custom_headers_message) {
		custom_headers_message->prepareSaveRows(this, c_branch, MESSAGE, NULL, 0, &msg, msg_next_ch, msg_next_ch_name);
	}

	if(opt_message_country_code) {
		CountryDetectApplyReload();
		if(opt_message_country_code == 2) {
			msg_country_code.add(getCountryIdByIP(getSipcallerip(c_branch)), "sipcallerip_country_code");
			msg_country_code.add(getCountryIdByIP(getSipcalledip(c_branch)), "sipcalledip_country_code");
			msg_country_code.add(getCountryIdByPhoneNumber(c_branch->caller.c_str(), getSipcallerip(c_branch)) , "caller_number_country_code");
			msg_country_code.add(getCountryIdByPhoneNumber(get_called(c_branch), getSipcalledip(c_branch)), "called_number_country_code");
		} else {
			msg_country_code.add(getCountryByIP(getSipcallerip(c_branch), true), "sipcallerip_country_code");
			msg_country_code.add(getCountryByIP(getSipcalledip(c_branch), true), "sipcalledip_country_code");
			msg_country_code.add(getCountryByPhoneNumber(c_branch->caller.c_str(), getSipcallerip(c_branch), true), "caller_number_country_code");
			msg_country_code.add(getCountryByPhoneNumber(get_called(c_branch), getSipcalledip(c_branch), true), "called_number_country_code");
		}
		msg_country_code.add_calldate(calltime_us(), "calldate", existsColumns.message_child_country_code_calldate_ms);
	}
	
	if(enableBatchIfPossible && isSqlDriver("mysql")) {
		string query_str;
		
		if(useSetId()) {
			msg.add(MYSQL_CODEBOOK_ID(cSqlDbCodebook::_cb_sip_response, c_branch->lastSIPresponse), "lastSIPresponse_id");
		} else {
			unsigned _cb_id = dbData->getCbId(cSqlDbCodebook::_cb_sip_response, c_branch->lastSIPresponse, false, true);
			if(_cb_id) {
				msg.add(_cb_id, "lastSIPresponse_id");
			} else {
				query_str += msg.add_id_or_insert("lastSIPresponse_id", "getIdOrInsertSIPRES", "lSresp_id", "", c_branch->lastSIPresponse, "cdr_sip_response", "lastSIPresponse");
			}
		}
		if(opt_cdr_ua_enable) {
			if(!c_branch->a_ua_rslt.empty()) {
				if(useSetId()) {
					msg.add(MYSQL_CODEBOOK_ID(cSqlDbCodebook::_cb_ua, c_branch->a_ua_rslt), "a_ua_id");
				} else {
					unsigned _cb_id = dbData->getCbId(cSqlDbCodebook::_cb_ua, c_branch->a_ua_rslt, false, true);
					if(_cb_id) {
						msg.add(_cb_id, "a_ua_id");
					} else {
						query_str += msg.add_id_or_insert("a_ua_id", "getIdOrInsertUA", "uaA_id", "", c_branch->a_ua_rslt, "cdr_ua", "ua");
					}
				}
			}
			if(!c_branch->b_ua_rslt.empty()) {
				if(useSetId()) {
					msg.add(MYSQL_CODEBOOK_ID(cSqlDbCodebook::_cb_ua, c_branch->b_ua_rslt), "b_ua_id");
				} else {
					unsigned _cb_id = dbData->getCbId(cSqlDbCodebook::_cb_ua, c_branch->b_ua_rslt, false, true);
					if(_cb_id) {
						msg.add(_cb_id, "b_ua_id");
					} else {
						query_str += msg.add_id_or_insert("b_ua_id", "getIdOrInsertUA", "uaB_id", "", c_branch->b_ua_rslt, "cdr_ua", "ua");
					}
				}
			}
		}
		if(sip.contenttype && sip.contenttype[0]) {
			if(useSetId()) {
				msg.add(MYSQL_CODEBOOK_ID(cSqlDbCodebook::_cb_contenttype, sip.contenttype), "id_contenttype");
			} else {
				unsigned _cb_id = dbData->getCbId(cSqlDbCodebook::_cb_contenttype, sip.contenttype, false, true);
				if(_cb_id) {
					msg.add(_cb_id, "id_contenttype");
				} else {
					query_str += msg.add_id_or_insert("id_contenttype", "getIdOrInsertCONTENTTYPE", "cntt_id", "", sip.contenttype, "contenttype", "contenttype");
				}
			}
		}
		
		extern bool opt_message_check_duplicity_callid_in_next_pass_insert;
		if(!useNewStore() &&
		   opt_message_check_duplicity_callid_in_next_pass_insert) {
			// check if exists call-id - begin if
			query_str += "__NEXT_PASS_QUERY_BEGIN__";
			query_str += string("set @exists_call_id = coalesce(\n") +
				     "(select ID from message\n" +
				     " where calldate > ('" + sqlDateTimeString(calltime_s()) + "' - interval 1 minute) and\n" +
				     "       calldate < ('" + sqlDateTimeString(calltime_s()) + "' + interval 1 minute) and\n" +
				     "       " + (useSensorId > -1 ? 
						   "id_sensor = " + intToString(useSensorId) : 
						   "id_sensor is null") + " and\n" +
				     "       fbasename = BINARY '" + sqlEscapeString(fbasename) + "' limit 1), 0);\n";
			query_str += "if not @exists_call_id then\n";
			query_str += "__NEXT_PASS_QUERY_END__";
		}
		
		if(useNewStore()) {
			if(useSetId()) {
				msg.add(MYSQL_VAR_PREFIX + MYSQL_MAIN_INSERT_ID, "ID");
			} else {
				query_str += MYSQL_GET_MAIN_INSERT_ID_OLD;
			}
		}
		query_str += MYSQL_ADD_QUERY_END(MYSQL_MAIN_INSERT + 
			     sqlDbSaveCall->insertQuery(sql_message_table, msg));
		if(useNewStore()) {
			if(!useSetId()) {
				query_str += MYSQL_GET_MAIN_INSERT_ID + 
					     MYSQL_IF_MAIN_INSERT_ID;
			}
		} else {
			query_str += "if row_count() > 0 then\n" +
				     MYSQL_GET_MAIN_INSERT_ID;
		}
		
		bool existsNextCh = false;
		for(unsigned i = 0; i < CDR_NEXT_MAX; i++) {
			if(msg_next_ch_name[i][0]) {
				msg_next_ch[i].add(MYSQL_VAR_PREFIX + MYSQL_MAIN_INSERT_ID, "message_ID");
				query_str += MYSQL_ADD_QUERY_END(MYSQL_NEXT_INSERT_GROUP + 
					     sqlDbSaveCall->insertQuery(msg_next_ch_name[i], msg_next_ch[i]));
				existsNextCh = true;
			}
		}
		if(existsNextCh && custom_headers_message) {
			string queryForSaveUseInfo = custom_headers_message->getQueryForSaveUseInfo(this, MESSAGE, NULL);
			if(!queryForSaveUseInfo.empty()) {
				vector<string> queryForSaveUseInfo_vect = split(queryForSaveUseInfo.c_str(), ";");
				for(unsigned i = 0; i < queryForSaveUseInfo_vect.size(); i++) {
					query_str += MYSQL_ADD_QUERY_END(queryForSaveUseInfo_vect[i]);
				}
			}
		}
		
		if(opt_message_country_code) {
			msg_country_code.add(MYSQL_VAR_PREFIX + MYSQL_MAIN_INSERT_ID, "message_ID");
			query_str += MYSQL_ADD_QUERY_END(MYSQL_NEXT_INSERT_GROUP + 
				     sqlDbSaveCall->insertQuery("message_country_code", msg_country_code));
		}
		
		query_str += query_str_messageproxy;
		
		if(useNewStore()) {
			if(!useSetId()) {
				query_str += MYSQL_ENDIF_QE;
			}
		} else {
			query_str += "end if";
		}
		
		if(!useNewStore() &&
		   opt_message_check_duplicity_callid_in_next_pass_insert) {
			// check if exists call-id - end if
			query_str += "__NEXT_PASS_QUERY_BEGIN__";
			query_str += ";\nend if";
			query_str += "__NEXT_PASS_QUERY_END__";
		}
		
		static unsigned int counterSqlStore = 0;
		sqlStore->query_lock(query_str.c_str(),
				     STORE_PROC_ID_MESSAGE,
				     opt_mysqlstore_max_threads_message > 1 &&
				     sqlStore->getSize(STORE_PROC_ID_MESSAGE, 0) > 1000 ? 
				      counterSqlStore % opt_mysqlstore_max_threads_message : 
				      0);
		++counterSqlStore;
		
		//cout << endl << endl << query_str << endl << endl << endl;
		return(0);
	}
	
	unsigned int 
			lastSIPresponse_id = 0,
			a_ua_id = 0,
			b_ua_id = 0;

	lastSIPresponse_id = dbData->getCbId(cSqlDbCodebook::_cb_sip_response, c_branch->lastSIPresponse, true);
	if(!c_branch->a_ua_rslt.empty()) {
		a_ua_id = dbData->getCbId(cSqlDbCodebook::_cb_ua, c_branch->a_ua_rslt, true);
	}
	if(!c_branch->b_ua_rslt.empty()) {
		b_ua_id = dbData->getCbId(cSqlDbCodebook::_cb_ua, c_branch->b_ua_rslt, true);
	}
	if(sip.contenttype && sip.contenttype[0]) {
		msg.add(dbData->getCbId(cSqlDbCodebook::_cb_contenttype, sip.contenttype, true), "id_contenttype");
	}

	msg.add(lastSIPresponse_id, "lastSIPresponse_id", true);
	msg.add(a_ua_id, "a_ua_id", true);
	msg.add(b_ua_id, "b_ua_id", true);

	int msgID = sqlDbSaveCall->insert("message", msg);
	
	if(msgID > 0) {
	
		if(opt_messageproxy) {
			set<vmIP> proxies_undup;
			c_branch->proxies_undup(&proxies_undup);
			set<vmIP>::iterator iter_undup = proxies_undup.begin();
			while(iter_undup != proxies_undup.end()) {
				SqlDb_row messageproxy;
				messageproxy.add(msgID, "message_ID");
				messageproxy.add_calldate(calltime_us(), "calldate", existsColumns.message_child_proxy_calldate_ms);
				messageproxy.add((vmIP)(*iter_undup), "dst", false, sqlDbSaveCall, sql_message_proxy_table.c_str());
				sqlDbSaveCall->insert(sql_message_proxy_table, messageproxy);
				++iter_undup;
			}
		}
		
		for(unsigned i = 0; i < CDR_NEXT_MAX; i++) {
			if(msg_next_ch_name[i][0]) {
				msg_next_ch[i].add(msgID, "message_ID");
				sqlDbSaveCall->insert(msg_next_ch_name[i], msg_next_ch[i]);
			}
		}
	
		if(opt_message_country_code) {
			msg_country_code.add(msgID, "message_ID");
			sqlDbSaveCall->insert("message_country_code", msg_country_code);
		}
		
	}

	return(msgID <= 0);

}

/* for debug purpose */
void
Call::dump(){
 
	CallBranch *c_branch = branch_main();
 
	//print call_id
	printf("cidl:%lu\n", id.call_id_len);
	printf("-call dump %p---------------------------------\n", this);
	printf("callid:%s\n", id.call_id.c_str());
	printf("last packet time:%d\n", (int)get_last_packet_time_s());
	printf("last SIP response [%d] [%s]\n", c_branch->lastSIPresponseNum, c_branch->lastSIPresponse.c_str());
	
	// print assigned IP:port 
	if(c_branch->ipport_n > 0) {
		printf("ipport_n:%d\n", c_branch->ipport_n);
		for(int i = 0; i < c_branch->ipport_n; i++) 
			printf("addr: %s, port: %d\n", c_branch->ip_port[i].addr.getString().c_str(), c_branch->ip_port[i].port.getPort());
	} else {
		printf("no IP:port assigned\n");
	}
	if(c_branch->seeninvite || c_branch->seenmessage) {
		printf("From:%s\n", c_branch->caller.c_str());
		printf("To:%s\n", get_called(c_branch));
	}
	printf("First packet: %d, Last packet: %d\n", (int)get_first_packet_time_s(), (int)get_last_packet_time_s());
	if(rtp_size() > 0) {
		printf("ssrc_n:%d\n", rtp_size());
		#if not EXPERIMENTAL_LITE_RTP_MOD
		printf("Call statistics:\n");
		for(int i = 0; i < rtp_size(); i++) { RTP *rtp_i = rtp_stream_by_index(i);
			rtp_i->dump();
		}
		#endif
	}
	printf("-end call dump  %p----------------------------\n", this);
	
}

void Call::atFinish() {
 
	CallBranch *c_branch = branch_main();
 
	if(!(typeIs(INVITE) || typeIs(MESSAGE))) {
		return;
	}
	extern char pcapcommand[4092];
	if(pcapcommand[0]) {
		string source(pcapcommand);
		string find1 = "%pcap%";
		string find2 = "%basename%";
		string find3 = "%dirname%";
		find_and_replace(source, find1, escapeShellArgument(this->get_pathfilename(tsf_sip)));
		find_and_replace(source, find2, escapeShellArgument(this->fbasename));
		find_and_replace(source, find3, escapeShellArgument(this->get_pathname(tsf_sip)));
		if(verbosity >= 2) printf("command: [%s]\n", source.c_str());
		calltable->addSystemCommand(source.c_str());
	};
	extern char filtercommand[4092];
	if(filtercommand[0] && this->flags & FLAG_RUNSCRIPT) {
		string source(filtercommand);
		find_and_replace(source, string("%callid%"), escapeShellArgument(this->fbasename));
		find_and_replace(source, string("%dirname%"), escapeShellArgument(this->get_pathname(tsf_sip)));
		find_and_replace(source, string("%calldate%"), escapeShellArgument(sqlDateTimeString(this->calltime_s())));
		find_and_replace(source, string("%caller%"), escapeShellArgument(c_branch->caller));
		find_and_replace(source, string("%called%"), escapeShellArgument(this->get_called(c_branch)));
		if(verbosity >= 2) printf("command: [%s]\n", source.c_str());
		calltable->addSystemCommand(source.c_str());
	}
	
}

u_int32_t 
Call::getAllReceivedRtpPackets() {
	u_int32_t receivedPackets = 0;
	for(int i = 0; i < rtp_size(); i++) { RTP *rtp_i = rtp_stream_by_index(i);
		receivedPackets += rtp_i->received_();
	}
	return(receivedPackets);
}

void
Call::applyRtcpXrDataToRtp() {
	#if not EXPERIMENTAL_LITE_RTP_MOD
	for(int i = 0; i < rtp_size(); i++) { RTP *rtp_i = rtp_stream_by_index(i);
		bool exists_rtcp_xr_mos = rtp_i->rtcp_xr.counter_mos > 0;
		bool exists_rtcp_xr_fr = rtp_i->rtcp_xr.counter_fr > 0;
		if(!exists_rtcp_xr_mos || !exists_rtcp_xr_fr) {
			for(list<sRtcpDataItem>::iterator iter_rtcp = this->qos.rtcp.begin(); iter_rtcp != this->qos.rtcp.end(); iter_rtcp++) {
				if(rtp_i->id.ssrc && (iter_rtcp->ssrc[0] || iter_rtcp->ssrc[1]) ?
				    ((rtp_i->id.ssrc == iter_rtcp->ssrc[0] || rtp_i->id.ssrc == iter_rtcp->ssrc[1]) &&
				     ((!iter_rtcp->ip_port_src.ip.isSet() || iter_rtcp->ip_port_src.ip == rtp_i->id.saddr) ||
				      (!iter_rtcp->ip_port_dst.ip.isSet() || iter_rtcp->ip_port_dst.ip == rtp_i->id.daddr))) :
				    ((iter_rtcp->ip_port_src.ip.isSet() || iter_rtcp->ip_port_dst.ip.isSet()) &&
				     ((!iter_rtcp->ip_port_src.ip.isSet() || (iter_rtcp->ip_port_src.ip == rtp_i->id.saddr && iter_rtcp->ip_port_src.port == rtp_i->id.sport)) ||
				      (!iter_rtcp->ip_port_dst.ip.isSet() || (iter_rtcp->ip_port_dst.ip == rtp_i->id.daddr && iter_rtcp->ip_port_dst.port == rtp_i->id.dport))))) {
					if(!exists_rtcp_xr_mos && iter_rtcp->mos_lq_set) {
						rtp_i->rtcp_xr.counter_mos++;
						if(iter_rtcp->mos_lq < rtp_i->rtcp_xr.minmos) {
							rtp_i->rtcp_xr.minmos = iter_rtcp->mos_lq;
						}
						rtp_i->rtcp_xr.avgmos = (rtp_i->rtcp_xr.avgmos * (rtp_i->rtcp_xr.counter_mos - 1) + iter_rtcp->mos_lq) / rtp_i->rtcp_xr.counter_mos;
					}
					if(!exists_rtcp_xr_fr && iter_rtcp->fr_lost_set) {
						rtp_i->rtcp_xr.counter_fr++;
						if(iter_rtcp->fr_lost > rtp_i->rtcp_xr.maxfr) {
							rtp_i->rtcp_xr.maxfr = iter_rtcp->fr_lost;
						}
						rtp_i->rtcp_xr.avgfr = (rtp_i->rtcp_xr.avgfr * (rtp_i->rtcp_xr.counter_fr - 1) + iter_rtcp->fr_lost) / rtp_i->rtcp_xr.counter_fr;
					}
				}
			}
		}
	}
	#endif
}

void Call::sRtcpXrStreamData::add_mos_lq(int16_t mos_lq) {
	mos_lq_counter++;
	if(mos_lq < mos_lq_min) {
		mos_lq_min = mos_lq;
	}
	mos_lq_avg = (mos_lq_avg * (mos_lq_counter - 1) + mos_lq) / mos_lq_counter;
}

void Call::sRtcpXrStreamData::add_fr_lost(int16_t fr_lost) {
	fr_lost_counter++;
	if(fr_lost > fr_lost_max) {
		fr_lost_max = fr_lost;
	}
	fr_lost_avg = (fr_lost_avg * (fr_lost_counter - 1) + fr_lost) / fr_lost_counter;
}

void Call::sRtcpXrStreamData::add_loss(int32_t loss) {
	loss_counter++;
	if(loss > this->loss) {
		this->loss = loss;
	}
}

void Call::sRtcpXrStreamData::add_jitter(u_int32_t jitter) {
	jitter_counter++;
	if(jitter > jitter_max) {
		jitter_max = jitter;
	}
	jitter_avg = (jitter_avg * (jitter_counter - 1) + jitter) / jitter_counter;
}

void Call::sRtcpXrStreams::findAB(sRtcpXrStreamData *ab[]) {
	if(by_type.size() == 0) {
		return;
	}
	unsigned data_size = 0;
	for(map<sRtcpStreamIndex, sRtcpXrStreamDataByType>::iterator iter_index = by_type.begin(); iter_index != by_type.end(); iter_index++) {
		for(map<eRtcpDataItemType, sRtcpXrStreamData>::iterator iter_type = iter_index->second.data.begin(); iter_type != iter_index->second.data.end(); iter_type++) {
			++data_size;
		}
	}
	if(data_size == 0) {
		return;
	}
	sRtcpXrStreamData *data[data_size];
	unsigned data_c = 0;
	for(map<sRtcpStreamIndex, sRtcpXrStreamDataByType>::iterator iter_index = by_type.begin(); iter_index != by_type.end(); iter_index++) {
		for(map<eRtcpDataItemType, sRtcpXrStreamData>::iterator iter_type = iter_index->second.data.begin(); iter_type != iter_index->second.data.end(); iter_type++) {
			data[data_c++] = &iter_type->second;
		}
	}
	if(data_size == 1) {
		ab[data[0]->iscaller ? 0 : 1] = data[0];
		return;
	}
	if(data_size == 2) {
		if(data[0]->iscaller != data[1]->iscaller) {
			if(data[0]->iscaller) {
				ab[0] = data[0];
				ab[1] = data[1];
			} else {
				ab[0] = data[1];
				ab[1] = data[0];
			}
			return;
		} else if(data[0]->ip_port_src.ip == data[1]->ip_port_dst.ip &&
			  data[1]->ip_port_src.ip == data[0]->ip_port_dst.ip) {
			ab[0] = data[0];
			ab[1] = data[1];
			ab[1]->iscaller = !ab[0]->iscaller;
			return;
		}
	}
	map<unsigned, unsigned> indexes;
	int j = 0;
	for(unsigned i = 0; i < data_size; i++) {
		indexes[j++] = i;
	}
	for(unsigned i = 0; i < data_size - 1; i++) {
		for(unsigned j = 0; j < data_size - i - 1; j++) {
			if(data[indexes[j + 1]]->counter > data[indexes[j]]->counter) {
				int tmp = indexes[j];
				indexes[j] = indexes[j + 1];
				indexes[j + 1] = tmp;
			}
		}
	}
	if(data[indexes[0]]->iscaller != data[indexes[1]]->iscaller) {
		if(data[indexes[0]]->iscaller) {
			ab[0] = data[indexes[0]];
			ab[1] = data[indexes[1]];
		} else {
			ab[0] = data[indexes[1]];
			ab[1] = data[indexes[0]];
		}
		return;
	} else if(data[indexes[0]]->ip_port_src.ip == data[indexes[1]]->ip_port_dst.ip &&
		  data[indexes[1]]->ip_port_src.ip == data[indexes[0]]->ip_port_dst.ip) {
		ab[0] = data[indexes[0]];
		ab[1] = data[indexes[1]];
		ab[1]->iscaller = !ab[0]->iscaller;
		return;
	}
	for(int i = 0; i < 2; i++) {
		bool _iscaller = i == 0 ? 1 : 0;
		for(unsigned j = 0; j < data_size; j++) {
			if(data[indexes[j]]->iscaller == _iscaller) {
				ab[i] = data[indexes[j]];
				break;
			}
		}
	}
}

Call::sRtcpXrStreamData *Call::sRtcpXrStreams::getOtherType(sRtcpXrStreamData *stream) {
	sRtcpStreamIndex index(stream->ip_port_src_orig, stream->ip_port_dst_orig, stream->ssrc);
	map<sRtcpStreamIndex, sRtcpXrStreamDataByType>::iterator iter_index = by_type.find(index);
	if(iter_index == by_type.end()) {
		return(NULL);
	}
	for(map<eRtcpDataItemType, sRtcpXrStreamData>::iterator iter_type = iter_index->second.data.begin(); iter_type != iter_index->second.data.end(); iter_type++) {
		if((iter_type->second.type == _rtcp_data_type_rtcp_sr_rr ? 1 : 0) != (stream->type == _rtcp_data_type_rtcp_sr_rr ? 1 : 0)) {
			return(&iter_type->second);
		}
	}
	return(NULL);
}

void Call::sIPFixStreamData::findAB(sIPFixQosStreamStat *ab[]) {
	if(!size()) {
		return;
	}
	if(size() == 1) {
		ab[(*this)[0].iscaller ? 0 : 1] = &(*this)[0];
		return;
	}
	if(size() == 2 &&
	   (*this)[0].iscaller != (*this)[1].iscaller) {
		if((*this)[0].iscaller) {
			ab[0] = &(*this)[0];
			ab[1] = &(*this)[1];
		} else {
			ab[0] = &(*this)[1];
			ab[1] = &(*this)[0];
		}
		return;
	}
	for(int pass = 0; pass < 2; pass++) {
		for(int i = 0; i < 2; i++) {
			if(!ab[i]) {
				bool _iscaller = i == 0 ? 1 : 0;
				unsigned max_packets = 0;
				int max_packets_index = -1;
				for(unsigned j = 0; j < size(); j++) {
					if((*this)[j].iscaller == _iscaller &&
					   (pass == 0 ?
					     ((*this)[j].SrcIP.isSet() && (*this)[j].DstIP.isSet() &&
					      (*this)[j].SrcPort.isSet() && (*this)[j].DstPort.isSet()) :
					     ((*this)[j].SrcIP.isSet() || (*this)[j].DstIP.isSet())) &&
					   (max_packets_index == -1 ||
					    (*this)[j].RtpPackets > max_packets)) {
						max_packets = (*this)[j].RtpPackets;
						max_packets_index = j;
					}
				}
				if(max_packets_index >= 0) {
					ab[i] = &(*this)[max_packets_index];
				}
			}
		}
	}
	if(ab[0] && ab[1]) {
		for(int i = 0; i < 2; i++) {
			int j = i == 0 ? 1 : 0;
			if(!ab[i]->SrcIP.isSet() && ab[j]->DstIP.isSet() &&
			   ab[i]->DstIP == ab[j]->SrcIP) {
				ab[i]->SrcIP = ab[j]->DstIP;
				ab[i]->SrcPort = ab[j]->DstPort;
			}
			if(!ab[i]->DstIP.isSet() && ab[j]->SrcIP.isSet() &&
			   ab[i]->SrcIP == ab[j]->DstIP) {
				ab[i]->DstIP = ab[j]->SrcIP;
				ab[i]->DstPort = ab[j]->SrcPort;
			}
		}
	}
}

void Call::prepareRtcpXrData(sRtcpXrStreams *streams, bool checkOK) {
	CallBranch *c_branch = branch_main();
	if(sverb.debug_rtcp) {
		cout << "prepareRtcpXrData" << endl;
	}
	for(list<sRtcpDataItem>::iterator iter_rtcp = this->qos.rtcp.begin(); iter_rtcp != this->qos.rtcp.end(); iter_rtcp++) {
		if(iter_rtcp->branch_id == c_branch->branch_id) {
			if(sverb.debug_rtcp) {
				iter_rtcp->dump();
				cout << endl;
			}
			sRtcpStreamIndex index(iter_rtcp->ip_port_src, iter_rtcp->ip_port_dst, iter_rtcp->ssrc);
			sRtcpXrStreamDataByType *data_by_type = &streams->by_type[index];
			sRtcpXrStreamData *data = &data_by_type->data[iter_rtcp->type];
			if(iter_rtcp->mos_lq_set) {
				data->add_mos_lq(iter_rtcp->mos_lq);
			}
			if(iter_rtcp->fr_lost_set) {
				data->add_fr_lost(iter_rtcp->fr_lost);
			}
			if(iter_rtcp->loss_set) {
				data->add_loss(iter_rtcp->loss);
			}
			if(iter_rtcp->jitter_set) {
				data->add_jitter(iter_rtcp->jitter);
			}
			++data->counter;
		}
	}
	for(map<sRtcpStreamIndex, sRtcpXrStreamDataByType>::iterator iter_index = streams->by_type.begin(); iter_index != streams->by_type.end(); iter_index++) {
		for(map<eRtcpDataItemType, sRtcpXrStreamData>::iterator iter_type = iter_index->second.data.begin(); iter_type != iter_index->second.data.end(); iter_type++) {
			bool is_rtcp = iter_type->first == _rtcp_data_type_rtcp_xr || iter_type->first == _rtcp_data_type_rtcp_sr_rr;
			bool rtcp_mux;
			int index_ip_port = get_index_by_ip_port(c_branch, iter_index->first.ip_port_dst.ip, iter_index->first.ip_port_dst.port, false, is_rtcp, &rtcp_mux);
			if(index_ip_port >= 0) {
				iter_type->second.ok_by_sdp = true;
				iter_type->second.iscaller = c_branch->ip_port[index_ip_port].iscaller;
			} else {
				index_ip_port = get_index_by_ip_port(c_branch, iter_index->first.ip_port_src.ip, iter_index->first.ip_port_src.port, false, is_rtcp, &rtcp_mux);
				if(index_ip_port >= 0) {
					iter_type->second.ok_by_sdp = true;
					iter_type->second.iscaller = iscaller_is_set(c_branch->ip_port[index_ip_port].iscaller) ?
								      iscaller_inv_index(c_branch->ip_port[index_ip_port].iscaller) :
								      -1;
				}
			}
			iter_type->second.ip_port_src_orig = iter_index->first.ip_port_src;
			iter_type->second.ip_port_dst_orig = iter_index->first.ip_port_dst;
			iter_type->second.ip_port_src = iter_index->first.ip_port_src;
			iter_type->second.ip_port_dst = iter_index->first.ip_port_dst;
			iter_type->second.ssrc[0] = iter_index->first.ssrc[0];
			iter_type->second.ssrc[1] = iter_index->first.ssrc[1];
			iter_type->second.type = iter_type->first;
			if(is_rtcp) {
				if(!rtcp_mux) {
					iter_type->second.ip_port_src.port.port--;
					iter_type->second.ip_port_dst.port.port--;
				} else {
					iter_type->second.rtcp_mux = true;
				}
			}
			if(index_ip_port >= 0) {
				if(opt_rtpmap_by_callerd) {
					if(iscaller_is_set(iter_type->second.iscaller)) {
						iter_type->second.ticks_bycodec = getTicksByCodecIfEq(c_branch, iter_type->second.iscaller);
					}
				} else {
					iter_type->second.ticks_bycodec = getTicksByCodecIfEq(c_branch, index_ip_port);
				}
			}
		}
	}
	if(checkOK) {
		for(map<sRtcpStreamIndex, sRtcpXrStreamDataByType>::iterator iter_index = streams->by_type.begin(); iter_index != streams->by_type.end(); ) {
			for(map<eRtcpDataItemType, sRtcpXrStreamData>::iterator iter_type = iter_index->second.data.begin(); iter_type != iter_index->second.data.end(); ) {
				if(iter_type->second.ok_by_sdp && iter_type->second.iscaller >= 0) {
					++iter_type;
				} else {
					iter_index->second.data.erase(iter_type++);
				}
			}
			if(iter_index->second.data.size()) {
				++iter_index;
			} else {
				streams->by_type.erase(iter_index++);
			}
		}
	}
}

string Call::get_a_ua(CallBranch *c_branch) {
	if(c_branch->user_agents.empty()) {
		return("");
	}
	if(c_branch->user_agents.isSimpleMode()) {
		return(c_branch->user_agents.get(false));
	}
	vmPort port;
	vmIP ip = getSipcallerip_corrected(c_branch, &port);
	vmPort called_port;
	vmIP called_ip = getSipcalledip_corrected(c_branch, &called_port);
	return(c_branch->user_agents.get(ip, port, false, called_ip, called_port));
}

string Call::get_b_ua(CallBranch *c_branch) {
	if(c_branch->user_agents.empty()) {
		return("");
	}
	if(c_branch->user_agents.isSimpleMode()) {
		return(c_branch->user_agents.get(true));
	}
	vmPort port;
	vmIP ip = getSipcalledip_corrected(c_branch, &port);
	vmPort caller_port;
	vmIP caller_ip = getSipcallerip_corrected(c_branch, &caller_port);
	return(c_branch->user_agents.get(ip, port, true, caller_ip, caller_port));
}

void Call::adjustUA_rslt(CallBranch *c_branch) {
	if(!c_branch->a_ua_rslt.empty()) {
		::adjustUA(c_branch->a_ua_rslt);
	}
	if(!c_branch->b_ua_rslt.empty()) {
		::adjustUA(c_branch->b_ua_rslt);
	}
}

void Call::adjustReason(CallBranch *c_branch) {
	if(!c_branch->reason_sip_text.empty()) {
		::adjustReason(c_branch->reason_sip_text);
	}
	if(!c_branch->reason_q850_text.empty()) {
		::adjustReason(c_branch->reason_q850_text);
	}
}

void Call::createListeningBuffers() {
	pthread_mutex_lock(&audio.listening_worker_run_lock);
	for(int i = 0; i < 2; i++) {
		if(audio.buffer_data[i].audiobuffer) {
			audio.buffer_data[i].audiobuffer->enable();
		} else {
			audio.buffer_data[i].audiobuffer = new FILE_LINE(1005) FifoBuffer((string("audiobuffer") + intToString(i+1) + " for call " + id.call_id).c_str());
			audio.buffer_data[i].audiobuffer->setMinItemBufferLength(1000);
			audio.buffer_data[i].audiobuffer->setMaxSize(1000000);
			if(sverb.call_listening) {
			       audio.buffer_data[i].audiobuffer->setDebugOut((string("/tmp/audiobuffer") + intToString(i+1)).c_str());
			}
		}
	}
	pthread_mutex_unlock(&audio.listening_worker_run_lock);
}

void Call::destroyListeningBuffers() {
	pthread_mutex_lock(&audio.listening_worker_run_lock);
	for(int i = 0; i < 2; i++) {
		if(audio.buffer_data[i].audiobuffer) {
			delete audio.buffer_data[i].audiobuffer;
			audio.buffer_data[i].audiobuffer = NULL;
			audio.buffer_data[i].clearLast();
		}
	}
	pthread_mutex_unlock(&audio.listening_worker_run_lock);
}

void Call::disableListeningBuffers() {
	pthread_mutex_lock(&audio.listening_worker_run_lock);
	for(int i = 0; i < 2; i++) {
		if(audio.buffer_data[i].audiobuffer) {
			audio.buffer_data[i].audiobuffer->clean_and_disable();
			audio.buffer_data[i].clearLast();
		}
	}
	pthread_mutex_unlock(&audio.listening_worker_run_lock);
}

void Call::getInviteConfirmedLegs(CallBranch *c_branch, set<string> *confirmed_legs) {
	for(vector<sInviteSD_Addr>::iterator iter = c_branch->invite_sdaddr.begin(); iter != c_branch->invite_sdaddr.end(); iter++) {
		if(iter->confirmed && iter->callid.length()) {
			confirmed_legs->insert(iter->callid);
		}
	}
}

vmIP Call::getSipcalleripFromInviteList(CallBranch *c_branch,
					vmPort *sport, vmIP *saddr_encaps, u_int8_t *saddr_encaps_protocol, 
					bool onlyConfirmed, bool skipRedirected,
					bool /*onlyFirst*/, u_int8_t only_ipv) {
	if(sport) {
		sport->clear();
	}
	if(saddr_encaps) {
		saddr_encaps->clear();
	}
	if(saddr_encaps_protocol) {
		*saddr_encaps_protocol = 0xFF;
	}
	if(!(c_branch->invite_sdaddr_bad_order || onlyConfirmed || skipRedirected || only_ipv)) {
		return(vmIP(0));
	}
	c_branch->invite_list_lock();
	set<string> confirmed_legs;
	bool check_confirmed_legs = false;
	if(onlyConfirmed && merge.has_second_merged_leg) {
		getInviteConfirmedLegs(c_branch, &confirmed_legs);
		check_confirmed_legs = true;
	}
	map<unsigned, unsigned> sort_indexes;
	unsigned invite_sdaddr_order_size = c_branch->invite_sdaddr_order.size();
	if(c_branch->invite_sdaddr_bad_order) {
		for(unsigned i = 0; i < invite_sdaddr_order_size; i++) {
			sort_indexes[i] = i;
		}
		for(unsigned i = 0; i < invite_sdaddr_order_size - 1; i++) {
			for(unsigned j = 0; j < invite_sdaddr_order_size - i - 1; j++) {
				if(c_branch->invite_sdaddr_order[sort_indexes[j]].ts > c_branch->invite_sdaddr_order[sort_indexes[j + 1]].ts) {
					unsigned tmp = sort_indexes[j];
					sort_indexes[j] = sort_indexes[j + 1];
					sort_indexes[j + 1] = tmp;
				}
			}
		}
	}
	vmIP ip;
	for(unsigned index = 0; index < invite_sdaddr_order_size; index++) {
		unsigned _index = c_branch->invite_sdaddr_bad_order ? sort_indexes[index] : index;
		if(_index >= invite_sdaddr_order_size) {
			continue;
		}
		vector<sInviteSD_Addr>::iterator iter = c_branch->invite_sdaddr.begin() + c_branch->invite_sdaddr_order[_index].order;
		if((!onlyConfirmed || iter->confirmed || (check_confirmed_legs && confirmed_legs.find(iter->callid) == confirmed_legs.end())) &&
		   (!skipRedirected || !iter->redirect || iter->confirmed) &&
		   (!only_ipv || iter->saddr.v() == only_ipv)) { 
			ip = iter->saddr;
			if(sport) {
				*sport = iter->sport;
			}
			if(saddr_encaps) {
				*saddr_encaps = iter->saddr_first;
			}
			if(saddr_encaps_protocol) {
				*saddr_encaps_protocol = iter->saddr_first_protocol;
			}
			break;
		}
	}
	c_branch->invite_list_unlock();
	return(ip);
}

vmIP Call::getSipcalledipFromInviteList(CallBranch *c_branch,
					vmPort *dport, vmIP *daddr_encaps, u_int8_t *daddr_encaps_protocol, list<vmIPport> *proxies, 
					bool onlyConfirmed, bool skipRedirected,
					bool onlyFirst, u_int8_t only_ipv) {
	if(dport) {
		dport->clear();
	}
	if(daddr_encaps) {
		daddr_encaps->clear();
	}
	if(daddr_encaps_protocol) {
		*daddr_encaps_protocol = 0xFF;
	}
	if(proxies) {
		proxies->clear();
	}
	if(!(c_branch->invite_sdaddr_bad_order || onlyConfirmed || skipRedirected || only_ipv)) {
		return(vmIP(0));
	}
	c_branch->invite_list_lock();
	set<string> confirmed_legs;
	bool check_confirmed_legs = false;
	if(onlyConfirmed && merge.has_second_merged_leg) {
		getInviteConfirmedLegs(c_branch, &confirmed_legs);
		check_confirmed_legs = true;
	}
	map<unsigned, unsigned> sort_indexes;
	unsigned invite_sdaddr_order_size = c_branch->invite_sdaddr_order.size();
	if(c_branch->invite_sdaddr_bad_order) {
		for(unsigned i = 0; i < invite_sdaddr_order_size; i++) {
			sort_indexes[i] = i;
		}
		for(unsigned i = 0; i < invite_sdaddr_order_size - 1; i++) {
			for(unsigned j = 0; j < invite_sdaddr_order_size - i  - 1; j++) {
				if(c_branch->invite_sdaddr_order[sort_indexes[j]].ts > c_branch->invite_sdaddr_order[sort_indexes[j + 1]].ts) {
					unsigned tmp = sort_indexes[j];
					sort_indexes[j] = sort_indexes[j + 1];
					sort_indexes[j + 1] = tmp;
				}
			}
		}
	}
	vmIP _saddr, _daddr;
	vmPort _sport, _dport;
	list<vmIPport> _proxies;
	string last_via_branch;
	vector<sInviteSD_Addr>::iterator iter_rslt = c_branch->invite_sdaddr.end();
	for(unsigned index = 0; index < invite_sdaddr_order_size; index++) {
		unsigned _index = c_branch->invite_sdaddr_bad_order ? sort_indexes[index] : index;
		if(_index >= invite_sdaddr_order_size) {
			continue;
		}
		vector<sInviteSD_Addr>::iterator iter = c_branch->invite_sdaddr.begin() + c_branch->invite_sdaddr_order[_index].order;
		if((!onlyConfirmed || iter->confirmed || (check_confirmed_legs && confirmed_legs.find(iter->callid) == confirmed_legs.end())) &&
		   (!skipRedirected || !iter->redirect || iter->confirmed) &&
		   (!only_ipv || iter->daddr.v() == only_ipv)) { 
			if(!_saddr.isSet() && !_daddr.isSet()) {
				_saddr = iter->saddr;
				_sport = iter->sport;
				_daddr = iter->daddr;
				_dport = iter->dport;
				iter_rslt = iter;
				if(onlyFirst) {
					break;
				}
			}
			bool diff_src = iter->sport != _sport || iter->saddr != _saddr;
			if(diff_src &&
			   !CallBranch::in_proxy_list(&_proxies, iter->saddr, iter->sport)) {
				_proxies.push_back(vmIPport(iter->saddr, iter->sport));
			}
			if((onlyConfirmed || diff_src || iter->branch == last_via_branch) &&
			   (iter->dport != _sport || iter->daddr != _saddr) &&
			   (iter->dport != _dport || iter->daddr != _daddr) &&
			   !CallBranch::in_proxy_list(&_proxies, iter->daddr, iter->dport)) {
				if(!(!opt_call_branches &&
				     opt_sdp_check_direction_ext &&
				     iter->saddr == _saddr && iter->sport == _sport && 
				     all_invite_is_multibranch(c_branch, iter->saddr, iter->sport, false))) {
					_proxies.push_back(vmIPport(_daddr, _dport));
					_daddr = iter->daddr;
					_dport = iter->dport;
					iter_rslt = iter;
				}
			}
			last_via_branch = iter->branch;
		}
	}
	if(_daddr.isSet()) {
		if(dport) {
			*dport = _dport;
		}
		if(daddr_encaps) {
			*daddr_encaps = iter_rslt->daddr_first;
		}
		if(daddr_encaps_protocol) {
			*daddr_encaps_protocol = iter_rslt->daddr_first_protocol;
		}
		if(proxies) {
			*proxies = _proxies;
		}
	}
	c_branch->invite_list_unlock();
	return(_daddr);
}

void Call::prepareSipIpForSave(CallBranch *c_branch, set<vmIP> *proxies_undup) {
	bool set_sipcallerip = false;
	bool set_sipcalledip = false;
	bool set_proxies = false;
	 
	if(!set_sipcallerip && (!isAllInviteConfirmed(c_branch) || isAnyInviteRedirected(c_branch) || c_branch->invite_sdaddr_bad_order)) {
		vmIP sipcallerip;
		vmPort sipcallerport;
		vmIP sipcallerip_encaps;
		u_int8_t sipcallerip_encaps_prot;
		sipcallerip = getSipcalleripFromInviteList(c_branch, &sipcallerport, &sipcallerip_encaps, &sipcallerip_encaps_prot, false, true);
		if(sipcallerip.isSet()) {
			set_sipcallerip = true;
			c_branch->sipcallerip_rslt = sipcallerip;
			c_branch->sipcallerport_rslt = sipcallerport;
			c_branch->sipcallerip_encaps_rslt = sipcallerip_encaps;
			c_branch->sipcallerip_encaps_prot_rslt = sipcallerip_encaps_prot;
		}
	}
	if(!set_sipcallerip) {
		c_branch->sipcallerip_rslt = getSipcallerip(c_branch);
		c_branch->sipcallerip_encaps_rslt = getSipcallerip_encaps(c_branch);
		c_branch->sipcallerip_encaps_prot_rslt = getSipcallerip_encaps_prot(c_branch);
		c_branch->sipcallerport_rslt = getSipcallerport(c_branch);
	}
	if(!set_sipcalledip && (!isAllInviteConfirmed(c_branch) || isAnyInviteRedirected(c_branch) || c_branch->invite_sdaddr_bad_order)) {
		for(int i = 0; i < 2; i++) {
			vmIP sipcalledip_confirmed;
			vmIP sipcalledip_encaps_confirmed;
			u_int8_t sipcalledip_encaps_prot_confirmed;
			vmPort sipcalledport_confirmed;
			list<vmIPport> proxies;
			sipcalledip_confirmed = getSipcalledipFromInviteList(c_branch, &sipcalledport_confirmed, &sipcalledip_encaps_confirmed, &sipcalledip_encaps_prot_confirmed, &proxies, i == 0, true);
			if(sipcalledip_confirmed.isSet()) {
				set_sipcalledip = true;
				c_branch->sipcalledip_rslt = sipcalledip_confirmed;
				c_branch->sipcalledip_encaps_rslt = sipcalledip_encaps_confirmed.isSet() ? sipcalledip_encaps_confirmed : getSipcalledip_encaps(c_branch);
				c_branch->sipcalledip_encaps_prot_rslt = sipcalledip_encaps_confirmed.isSet() ? sipcalledip_encaps_prot_confirmed : getSipcalledip_encaps_prot(c_branch);
				c_branch->sipcalledport_rslt = sipcalledport_confirmed.isSet() ? sipcalledport_confirmed : getSipcalledport(c_branch);
				vmIPport proxy_exclude(c_branch->sipcalledip_rslt, c_branch->sipcalledport_rslt);
				c_branch->proxies_undup(proxies_undup, &proxies, &proxy_exclude);
				set_proxies = true;
				break;
			}
		}
	}
	if(!set_sipcalledip) {
		c_branch->sipcalledip_rslt = getSipcalledip(c_branch);
		c_branch->sipcalledip_encaps_rslt = getSipcalledip_encaps(c_branch);
		c_branch->sipcalledip_encaps_prot_rslt = getSipcalledip_encaps_prot(c_branch);
		c_branch->sipcalledport_rslt = getSipcalledport(c_branch);
	}
	if(!set_proxies) {
		vmIPport proxy_exclude(c_branch->sipcalledip_rslt, c_branch->sipcalledport_rslt);
		c_branch->proxies_undup(proxies_undup, NULL, &proxy_exclude);
	}
	c_branch->a_ua_rslt = c_branch->user_agents.get(c_branch->sipcallerip_rslt, c_branch->sipcallerport_rslt, false, c_branch->sipcalledip_rslt, c_branch->sipcalledport_rslt);
	c_branch->b_ua_rslt = c_branch->user_agents.get(c_branch->sipcalledip_rslt, c_branch->sipcalledport_rslt, true, c_branch->sipcallerip_rslt, c_branch->sipcallerport_rslt);
}

unsigned Call::getMaxRetransmissionInvite(CallBranch *c_branch) {
	unsigned max_retrans = 0;
	c_branch->invite_list_lock();
	for(vector<sInviteSD_Addr>::iterator iter = c_branch->invite_sdaddr.begin(); iter != c_branch->invite_sdaddr.end(); iter++) {
		for(map<u_int32_t, u_int32_t>::iterator iter_c = iter->counter_by_cseq.begin(); iter_c != iter->counter_by_cseq.end(); iter_c++) {
			if(iter_c->second > 1 && (iter_c->second - 1) > max_retrans) {
				max_retrans = iter_c->second - 1;
			}
		}
		for(map<u_int32_t, u_int32_t>::iterator iter_c = iter->counter_reverse_by_cseq.begin(); iter_c != iter->counter_reverse_by_cseq.end(); iter_c++) {
			if(iter_c->second > 1 && (iter_c->second - 1) > max_retrans) {
				max_retrans = iter_c->second - 1;
			}
		}
	}
	c_branch->invite_list_unlock();
	return(max_retrans);
}

void adjustSipResponse(string &sipResponse) {
	if(opt_cdr_sip_response_reg_remove.size()) {
		bool use_reg_remove = false;
		for(unsigned i = 0; i < opt_cdr_sip_response_reg_remove.size(); i++) {
			vector<string> matches;
			if(reg_match(sipResponse.c_str(), opt_cdr_sip_response_reg_remove[i].c_str(), &matches, true, __FILE__, __LINE__)) {
				for(unsigned j = 0; j < matches.size(); j++) {
					size_t pos;
					while((pos = sipResponse.find(matches[j].c_str())) != string::npos) {
						sipResponse = sipResponse.substr(0, pos) + sipResponse.substr(pos + matches[j].length());
						use_reg_remove = true;
					}
				}
			}
		}
		if(use_reg_remove) {
			size_t pos;
			while((pos = sipResponse.find("  ")) != string::npos) {
				sipResponse = sipResponse.substr(0, pos + 1) + sipResponse.substr(pos + 2);
			}
			trim(sipResponse);
		}
	}
	if(opt_cdr_sip_response_number_max_length && !opt_cdr_sip_response_normalisation) {
		unsigned l = sipResponse.length();
		for(unsigned i = 4; i < l; i++) {
			if((isdigit(sipResponse[i]) || strchr("+*#", sipResponse[i])) && !isalnum(sipResponse[i - 1])) {
				unsigned numb_length = 1;
				while(i + numb_length < l && (isdigit(sipResponse[i + numb_length]) || strchr("+*#", sipResponse[i + numb_length]))) {
					++numb_length;
				}
				if(i + numb_length < l && numb_length > (unsigned)opt_cdr_sip_response_number_max_length && !isalnum(sipResponse[i + numb_length])) {
					sipResponse = sipResponse.substr(0, i + opt_cdr_sip_response_number_max_length) + "..." + sipResponse.substr(i + numb_length);
					i += numb_length;
					l = sipResponse.length(); 
				}
			}
		}
	}
	if(opt_cdr_sip_response_normalisation) {
		cNormReftabs::sParams params;
		params.number_max_length = opt_cdr_sip_response_number_max_length ? opt_cdr_sip_response_number_max_length : 3;
		sipResponse = cNormReftabs::sip_response(sipResponse, &params);
	}
	if(sipResponse.length() > 255) {
		sipResponse.resize(255);
	}
}

void adjustReason(string &reason) {
	if(opt_cdr_reason_reg_remove.size()) {
		bool use_reg_remove = false;
		for(unsigned i = 0; i < opt_cdr_reason_reg_remove.size(); i++) {
			vector<string> matches;
			if(reg_match(reason.c_str(), opt_cdr_reason_reg_remove[i].c_str(), &matches, true, __FILE__, __LINE__)) {
				for(unsigned j = 0; j < matches.size(); j++) {
					size_t pos;
					while((pos = reason.find(matches[j].c_str())) != string::npos) {
						reason = reason.substr(0, pos) + reason.substr(pos + matches[j].length());
						use_reg_remove = true;
					}
				}
			}
		}
		if(use_reg_remove) {
			size_t pos;
			while((pos = reason.find("  ")) != string::npos) {
				reason = reason.substr(0, pos + 1) + reason.substr(pos + 2);
			}
			trim(reason);
		}
	}
	if(opt_cdr_reason_normalisation) {
		reason = cNormReftabs::reason(reason);
	}
}

void adjustUA(string &ua) {
	if(opt_cdr_ua_reg_remove.size()) {
		bool use_reg_remove = false;
		for(unsigned i = 0; i < opt_cdr_ua_reg_remove.size(); i++) {
			vector<string> matches;
			if(reg_match(ua.c_str(), opt_cdr_ua_reg_remove[i].c_str(), &matches, true, __FILE__, __LINE__)) {
				for(unsigned j = 0; j < matches.size(); j++) {
					size_t pos;
					while((pos = ua.find(matches[j].c_str())) != string::npos) {
						ua = ua.substr(0, pos) + ua.substr(pos + matches[j].length());
						use_reg_remove = true;
					}
				}
			}
		}
		if(use_reg_remove) {
			size_t pos;
			while((pos = ua.find("  ")) != string::npos) {
				ua = ua.substr(0, pos + 1) + ua.substr(pos + 2);
			}
			trim(ua);
		}
	}
	if(opt_cdr_ua_reg_whitelist.size()) {
		bool match = false;
		for(unsigned i = 0; i < opt_cdr_ua_reg_whitelist.size(); i++) {
			if(reg_match(ua.c_str(), opt_cdr_ua_reg_whitelist[i].c_str(),  __FILE__, __LINE__)) {
				match = true;
				break;
			}
		}
		if(!match) {
			ua = "banned UA";
			return;
		}
	}
	if(opt_cdr_ua_normalisation) {
		ua = cNormReftabs::ua(ua);
	}
}


bool Ss7::sParseData::parse(packet_s_stack *packetS, const char *dissect_rslt) {
	extern void ws_dissect_packet(pcap_pkthdr* header, const u_char* packet, int dlt, string *rslt);
	string dissect_rslt_str;
	if(!dissect_rslt) {
		ws_dissect_packet(packetS->header_pt, packetS->packet, packetS->dlt, &dissect_rslt_str);
		if(!dissect_rslt_str.empty()) {
			dissect_rslt = dissect_rslt_str.c_str();
		}
	}
	if(dissect_rslt) {
		gettag_json(dissect_rslt, "isup.message_type", &isup_message_type, UINT_MAX);
		gettag_json(dissect_rslt, "isup.cic", &isup_cic, UINT_MAX);
		gettag_json(dissect_rslt, "isup.satellite_indicator", &isup_satellite_indicator, UINT_MAX);
		gettag_json(dissect_rslt, "isup.echo_control_device_indicator", &isup_echo_control_device_indicator, UINT_MAX);
		gettag_json(dissect_rslt, "isup.calling_partys_category", &isup_calling_partys_category, UINT_MAX);
		gettag_json(dissect_rslt, "isup.calling_party_nature_of_address_indicator", &isup_calling_party_nature_of_address_indicator, UINT_MAX);
		gettag_json(dissect_rslt, "isup.ni_indicator", &isup_ni_indicator, UINT_MAX);
		gettag_json(dissect_rslt, "isup.address_presentation_restricted_indicator", &isup_address_presentation_restricted_indicator, UINT_MAX);
		gettag_json(dissect_rslt, "isup.screening_indicator", &isup_screening_indicator, UINT_MAX);
		gettag_json(dissect_rslt, "isup.transmission_medium_requirement", &isup_transmission_medium_requirement, UINT_MAX);
		gettag_json(dissect_rslt, "isup.called_party_nature_of_address_indicator", &isup_called_party_nature_of_address_indicator, UINT_MAX);
		gettag_json(dissect_rslt, "isup.inn_indicator", &isup_inn_indicator, UINT_MAX);
		gettag_json(dissect_rslt, "m3ua.protocol_data_opc", &m3ua_protocol_data_opc, UINT_MAX);
		gettag_json(dissect_rslt, "m3ua.protocol_data_dpc", &m3ua_protocol_data_dpc, UINT_MAX);
		gettag_json(dissect_rslt, "mtp3.opc", &mtp3_opc, UINT_MAX);
		gettag_json(dissect_rslt, "mtp3.dpc", &mtp3_dpc, UINT_MAX);
		gettag_json(dissect_rslt, "isup.called", &e164_called_party_number_digits);
		gettag_json(dissect_rslt, "isup.calling", &e164_calling_party_number_digits);
		gettag_json(dissect_rslt, "isup.subsequent_number", &isup_subsequent_number);
		if(!gettag_json(dissect_rslt, "isup.cause_indicator", &isup_cause_indicator, UINT_MAX)) {
			gettag_json(dissect_rslt, "ansi_isup.cause_indicator", &isup_cause_indicator, UINT_MAX);
		}
		if(!gettag_json(dissect_rslt, "sctp.data_tsn_raw", &transport_seq, UINT_MAX) &&
		   !gettag_json(dissect_rslt, "sonusimf.seq", &transport_seq, UINT_MAX) &&
		   !gettag_json(dissect_rslt, "rudp.seq", &transport_seq, UINT_MAX) &&
		   !gettag_json(dissect_rslt, "mtp2.fsn", &transport_seq, UINT_MAX)) {
			gettag_json(dissect_rslt, "tcp.seq_raw", &transport_seq, UINT_MAX);
		}
		unsigned link_id = 0;
		unsigned link_apc = 0;
		unsigned link_na = 0;
		if(gettag_json(dissect_rslt, "m2ua.interface_identifier_int", &link_id, UINT_MAX) ||
		   gettag_json(dissect_rslt, "sm.channel", &link_id, UINT_MAX)) {
			transport_link = link_id;
		} else if(gettag_json(dissect_rslt, "sonusimf.slc", &link_id, UINT_MAX) &&
			  gettag_json(dissect_rslt, "sonusimf.apc", &link_apc, UINT_MAX)) {
			gettag_json(dissect_rslt, "sonusimf.na", &link_na, 0);
			transport_link = ((u_int64_t)link_na << 32) | (link_id << 24) | link_apc;
		} else if(gettag_json(dissect_rslt, "sonusimf.aspid", &link_id, UINT_MAX)) {
			gettag_json(dissect_rslt, "sonusimf.aspslot", &link_na, 0);
			transport_link = ((u_int64_t)link_na << 32) | link_id;
		}
		return(true);
	}
	return(false);
}

void Ss7::sParseData::getDebugFields(vector<sDebugField> *fields) {
	fields->push_back(sDebugField("isup.message_type", debugValue(isup_message_type)));
	fields->push_back(sDebugField("isup.cic", debugValue(isup_cic)));
	fields->push_back(sDebugField("isup.satellite_indicator", debugValue(isup_satellite_indicator)));
	fields->push_back(sDebugField("isup.echo_control_device_indicator", debugValue(isup_echo_control_device_indicator)));
	fields->push_back(sDebugField("isup.calling_partys_category", debugValue(isup_calling_partys_category)));
	fields->push_back(sDebugField("isup.calling_party_nature_of_address_indicator", debugValue(isup_calling_party_nature_of_address_indicator)));
	fields->push_back(sDebugField("isup.ni_indicator", debugValue(isup_ni_indicator)));
	fields->push_back(sDebugField("isup.address_presentation_restricted_indicator", debugValue(isup_address_presentation_restricted_indicator)));
	fields->push_back(sDebugField("isup.screening_indicator", debugValue(isup_screening_indicator)));
	fields->push_back(sDebugField("isup.transmission_medium_requirement", debugValue(isup_transmission_medium_requirement)));
	fields->push_back(sDebugField("isup.called_party_nature_of_address_indicator", debugValue(isup_called_party_nature_of_address_indicator)));
	fields->push_back(sDebugField("isup.inn_indicator", debugValue(isup_inn_indicator)));
	fields->push_back(sDebugField("m3ua.protocol_data_opc", debugValue(m3ua_protocol_data_opc)));
	fields->push_back(sDebugField("m3ua.protocol_data_dpc", debugValue(m3ua_protocol_data_dpc)));
	fields->push_back(sDebugField("mtp3.opc", debugValue(mtp3_opc)));
	fields->push_back(sDebugField("mtp3.dpc", debugValue(mtp3_dpc)));
	fields->push_back(sDebugField("isup.called", e164_called_party_number_digits));
	fields->push_back(sDebugField("isup.calling", e164_calling_party_number_digits));
	fields->push_back(sDebugField("isup.subsequent_number", isup_subsequent_number));
	fields->push_back(sDebugField("isup.cause_indicator", debugValue(isup_cause_indicator)));
	fields->push_back(sDebugField("transport_seq", debugValue(transport_seq)));
	fields->push_back(sDebugField("encaps", debugValue(encaps)));
}

void Ss7::sParseData::debugOutput() {
	vector<sDebugField> fields;
	getDebugFields(&fields);
	for(unsigned i = 0; i < fields.size(); i++) {
		cout << fields[i].name << ": " << fields[i].value << endl;
	}
	cout << "---" << endl;
}

Ss7::Ss7(u_int64_t time_us) :
 Call_abstract(SS7, time_us),
 pcap(PcapDumper::sip, this) {
	init();
}

string Ss7::packetAddressesToString(packet_s_stack *packetS) {
	if(isMtp2Dlt(packetS->dlt)) {
		return("mtp2");
	}
	return(packetS->saddr_().getString() + " -> " + packetS->daddr_().getString());
}

bool Ss7::isRetransmission(packet_s_stack *packetS, sParseData *data, bool *matched_previous_call) {
	if(data->isup_message_type == SS7_IAM && last_message_type == rlc) {
		return(false);
	}
	u_int64_t time_us = packetS->getTimeUS();
	sTransportInstance transport_instance;
	getTransportInstance(packetS, data, &transport_instance);
	for(unsigned i = 0; i < processed_messages.size(); i++) {
		sProcessedMessage *processed_message = &processed_messages[i];
		if(processed_message->isup_message_type != data->isup_message_type ||
		   processed_message->subsequent_number != data->isup_subsequent_number ||
		   !processed_message->transport_instance.sameDirection(transport_instance)) {
			continue;
		}
		bool same_path = processed_message->transport_instance.samePath(transport_instance);
		if((same_path &&
		    isset_unsigned(data->transport_seq) &&
		    processed_message->encaps == data->encaps &&
		    processed_message->transport_seq == data->transport_seq &&
		    time_us < processed_message->time_us + SS7_RETRANSMISSION_WINDOW_MS * 1000) ||
		   (!same_path &&
		    data->isup_message_type != SS7_IAM &&
		    !processed_message->previous_call &&
		    time_us < processed_message->time_us + SS7_OTHER_PATH_DUPLICATE_WINDOW_MS * 1000)) {
			if(matched_previous_call) {
				*matched_previous_call = processed_message->previous_call;
			}
			return(true);
		}
	}
	return(false);
}

void Ss7::processData(packet_s_stack *packetS, sParseData *data) {
	switch(data->isup_message_type) {
	case SS7_IAM:
		last_message_type = iam;
		iam_data = *data;
		if(!isMtp2Dlt(packetS->dlt)) {
			iam_src_ip = packetS->saddr_();
			iam_dst_ip = packetS->daddr_();
		}
		if(!iam_time_us) {
			iam_time_us = packetS->getTimeUS();
		}
		strcpy_null_term(fbasename, filename().c_str());
		break;
	case SS7_SAM:
		last_message_type = iam;
		sam_subsequent_number += data->isup_subsequent_number;
		break;
	case SS7_ACM:
		last_message_type = acm;
		if(!acm_time_us) {
			acm_time_us = packetS->getTimeUS();
		}
		break;
	case SS7_CPG:
		last_message_type = cpg;
		if(!cpg_time_us) {
			cpg_time_us = packetS->getTimeUS();
		}
		break;
	case SS7_ANM:
	case SS7_CON:
		last_message_type = anm;
		if(data->isup_message_type == SS7_CON && !acm_time_us) {
			acm_time_us = packetS->getTimeUS();
		}
		if(!anm_time_us) {
			anm_time_us = packetS->getTimeUS();
		}
		break;
	case SS7_REL:
		last_message_type = rel;
		rel_time_us = packetS->getTimeUS();
		rlc_time_us = 0;
		destroy_at_s = getTimeS(packetS->header_pt) + opt_ss7timeout_rel;
		if(isset_unsigned(data->isup_cause_indicator)) {
			rel_cause_indicator = data->isup_cause_indicator;
		}
		break;
	case SS7_RLC:
		last_message_type = rlc;
		rlc_time_us = packetS->getTimeUS();
		destroy_at_s = getTimeS(packetS->header_pt) + opt_ss7timeout_rlc;
		break;
	}
	u_int64_t time_us = packetS->getTimeUS();
	while(!processed_messages.empty() &&
	      processed_messages[0].time_us + max(SS7_RETRANSMISSION_WINDOW_MS, SS7_OTHER_PATH_DUPLICATE_WINDOW_MS) * 1000 <= time_us) {
		processed_messages.erase(processed_messages.begin());
	}
	sProcessedMessage processed_message;
	processed_message.encaps = data->encaps;
	processed_message.transport_seq = data->transport_seq;
	processed_message.isup_message_type = data->isup_message_type;
	processed_message.subsequent_number = data->isup_subsequent_number;
	getTransportInstance(packetS, data, &processed_message.transport_instance);
	processed_message.previous_call = false;
	processed_message.time_us = time_us;
	processed_messages.push_back(processed_message);
	last_time_us = time_us;
	dumpPacket(packetS);
}

void Ss7::takeOverProcessedMessages(Ss7 *previous) {
	vector<sProcessedMessage> previous_messages = previous->processed_messages;
	for(unsigned i = 0; i < previous_messages.size(); i++) {
		previous_messages[i].previous_call = true;
	}
	processed_messages.insert(processed_messages.begin(), previous_messages.begin(), previous_messages.end());
}

void Ss7::getTransportInstance(packet_s_stack *packetS, sParseData *data, sTransportInstance *transport_instance) {
	transport_instance->opc = isset_unsigned(data->m3ua_protocol_data_opc) ? data->m3ua_protocol_data_opc : data->mtp3_opc;
	transport_instance->dpc = isset_unsigned(data->m3ua_protocol_data_dpc) ? data->m3ua_protocol_data_dpc : data->mtp3_dpc;
	transport_instance->sctp_vtag = 0;
	transport_instance->mtp2_phdr = 0;
	transport_instance->transport_link = data->transport_link;
	if(isMtp2Dlt(packetS->dlt)) {
		if(packetS->dlt == DLT_MTP2_WITH_PHDR && packetS->datalen_() >= 4) {
			u_char *phdr = (u_char*)packetS->data_();
			transport_instance->mtp2_phdr = (phdr[0] << 16) | (phdr[2] << 8) | phdr[3];
		}
	} else if(packetS->header_ip_protocol() == IPPROTO_SCTP) {
		u_char *header_sctp = (u_char*)packetS->header_ip_() + packetS->header_ip_()->get_hdr_size();
		transport_instance->sport = ntoh16(header_sctp);
		transport_instance->dport = ntoh16(header_sctp + 2);
		transport_instance->sctp_vtag = ntoh32(header_sctp + 4);
	} else {
		transport_instance->saddr = packetS->saddr_();
		transport_instance->daddr = packetS->daddr_();
		transport_instance->sport = packetS->source_();
		transport_instance->dport = packetS->dest_();
	}
}

void Ss7::dumpPacket(packet_s_stack *packetS) {
	if(!pcap.isOpen()) {
		string pathfilename = get_pathfilename(tsf_ss7);
		pcap.open(tsf_ss7, pathfilename.c_str(), useHandle, useDlt);
	}
	if(pcap.isOpen()) {
		if(packetS->packet != last_dump_packet ||
		   packetS->header_pt->ts.tv_sec != last_dump_ts.tv_sec ||
		   packetS->header_pt->ts.tv_usec != last_dump_ts.tv_usec) {
			pcap.dump(packetS->header_pt, packetS->packet, packetS->dlt);
			last_dump_packet = packetS->packet;
			last_dump_ts = packetS->header_pt->ts;
		}
	}
}

void Ss7::pushToQueue(string *ss7_id) {
	calltable->lock_process_ss7_queue();
	calltable->ss7_queue.push_back(this);
	calltable->unlock_process_ss7_queue();
	if(ss7_id) {
		calltable->lock_ss7_listMAP();
		calltable->ss7_listMAP.erase(*ss7_id);
		calltable->unlock_ss7_listMAP();
	}
}

int Ss7::saveToDb(bool enableBatchIfPossible) {
	if(!sqlDbSaveSs7) {
		sqlDbSaveSs7 = createSqlObject();
		sqlDbSaveSs7->setEnableSqlStringInContent(true);
	}
	string sql_ss7_table = "ss7";
	SqlDb_row ss7;
	ss7.add_calldate(iam_time_us, "time_iam", existsColumns.ss7_time_iam_ms);
	if(acm_time_us) {
		ss7.add_calldate(acm_time_us, "time_acm", existsColumns.ss7_time_acm_ms);
	}
	if(cpg_time_us) {
		ss7.add_calldate(cpg_time_us, "time_cpg", existsColumns.ss7_time_cpg_ms);
	}
	if(anm_time_us) {
		ss7.add_calldate(anm_time_us, "time_anm", existsColumns.ss7_time_anm_ms);
	}
	if(rel_time_us) {
		ss7.add_calldate(rel_time_us, "time_rel", existsColumns.ss7_time_rel_ms);
	}
	if(rlc_time_us) {
		ss7.add_calldate(rlc_time_us, "time_rlc", existsColumns.ss7_time_rlc_ms);
	}
	if(rel_time_us || rlc_time_us) {
		ss7.add_duration(max(rel_time_us, rlc_time_us) - iam_time_us, "duration", existsColumns.ss7_duration_ms, true);
		if(anm_time_us) {
			ss7.add_duration(max(rel_time_us, rlc_time_us) - anm_time_us, "connect_duration", existsColumns.ss7_connect_duration_ms, true);
		}
	}
	if(anm_time_us) {
		ss7.add_duration(anm_time_us - iam_time_us, "progress_time", existsColumns.ss7_progress_time_ms, true);
	}
	if(isset_unsigned(iam_data.isup_cic)) {
		ss7.add(iam_data.isup_cic, "cic");
	}
	if(isset_unsigned(iam_data.isup_satellite_indicator)) {
		ss7.add(iam_data.isup_satellite_indicator, "satellite_indicator");
	}
	if(isset_unsigned(iam_data.isup_echo_control_device_indicator)) {
		ss7.add(iam_data.isup_echo_control_device_indicator, "echo_control_device_indicator");
	}
	if(isset_unsigned(iam_data.isup_calling_partys_category)) {
		ss7.add(iam_data.isup_calling_partys_category, "caller_partys_category");
	}
	if(isset_unsigned(iam_data.isup_calling_party_nature_of_address_indicator)) {
		ss7.add(iam_data.isup_calling_party_nature_of_address_indicator, "caller_party_nature_of_address_indicator");
	}
	if(isset_unsigned(iam_data.isup_ni_indicator)) {
		ss7.add(iam_data.isup_ni_indicator, "ni_indicator");
	}
	if(isset_unsigned(iam_data.isup_address_presentation_restricted_indicator)) {
		ss7.add(iam_data.isup_address_presentation_restricted_indicator, "address_presentation_restricted_indicator");
	}
	if(isset_unsigned(iam_data.isup_screening_indicator)) {
		ss7.add(iam_data.isup_screening_indicator, "screening_indicator");
	}
	if(isset_unsigned(iam_data.isup_transmission_medium_requirement)) {
		ss7.add(iam_data.isup_transmission_medium_requirement, "transmission_medium_requirement");
	}
	if(isset_unsigned(iam_data.isup_called_party_nature_of_address_indicator)) {
		ss7.add(iam_data.isup_called_party_nature_of_address_indicator, "called_party_nature_of_address_indicator");
	}
	if(isset_unsigned(iam_data.isup_inn_indicator)) {
		ss7.add(iam_data.isup_inn_indicator, "inn_indicator");
	}
	if(isset_unsigned(iam_data.m3ua_protocol_data_opc)) {
		ss7.add(iam_data.m3ua_protocol_data_opc, "m3ua_protocol_data_opc");
	}
	if(isset_unsigned(iam_data.m3ua_protocol_data_dpc)) {
		ss7.add(iam_data.m3ua_protocol_data_dpc, "m3ua_protocol_data_dpc");
	}
	if(isset_unsigned(iam_data.mtp3_opc)) {
		ss7.add(iam_data.mtp3_opc, "mtp3_opc");
	}
	if(isset_unsigned(iam_data.mtp3_dpc)) {
		ss7.add(iam_data.mtp3_dpc, "mtp3_dpc");
	}
	if(isset_unsigned(iam_data.m3ua_protocol_data_opc) ||
	   isset_unsigned(iam_data.mtp3_opc)) {
		ss7.add(isset_unsigned(iam_data.m3ua_protocol_data_opc) ? iam_data.m3ua_protocol_data_opc : iam_data.mtp3_opc, "opc");
	}
	if(isset_unsigned(iam_data.m3ua_protocol_data_dpc) ||
	   isset_unsigned(iam_data.mtp3_dpc)) {
		ss7.add(isset_unsigned(iam_data.m3ua_protocol_data_dpc) ? iam_data.m3ua_protocol_data_dpc : iam_data.mtp3_dpc, "dpc");
	}
	extern bool opt_pii_enable;
	if(!iam_data.e164_called_party_number_digits.empty()) {
		string called_number = iam_data.e164_called_party_number_digits;
		if(opt_ss7_use_sam_subsequent_number && !sam_subsequent_number.empty()) {
			called_number += sam_subsequent_number;
		}
		string called_number_reverse = reverseString(called_number.c_str());
		ss7.add(getCountryByPhoneNumber(called_number.c_str(), iam_dst_ip, true), "called_number_country_code");
		if(opt_pii_enable) {
			called_number = pii_masking(called_number.c_str());
			called_number_reverse = pii_masking(called_number_reverse.c_str());
		}
		ss7.add(sqlEscapeString_limit(called_number, 255), "called_number");
		ss7.add(sqlEscapeString_limit(called_number_reverse, 255), "called_number_reverse");
	}
	if(!iam_data.e164_calling_party_number_digits.empty()) {
		string caller_number = iam_data.e164_calling_party_number_digits;
		string caller_number_reverse = reverseString(caller_number.c_str());
		ss7.add(getCountryByPhoneNumber(caller_number.c_str(), iam_src_ip, true), "caller_number_country_code");
		if(opt_pii_enable) {
			caller_number = pii_masking(caller_number.c_str());
			caller_number_reverse = pii_masking(caller_number_reverse.c_str());
		}
		ss7.add(sqlEscapeString_limit(caller_number, 255), "caller_number");
		ss7.add(sqlEscapeString_limit(caller_number_reverse, 255), "caller_number_reverse");
	}
	if(isset_unsigned(rel_cause_indicator)) {
		ss7.add(rel_cause_indicator, "rel_cause_indicator");
	}
	ss7.add(sqlEscapeString(getStateToString()), "state");
	ss7.add(sqlEscapeString(lastMessageTypeToString()), "last_message_type");
	if(iam_src_ip.isSet()) {
		ss7.add(iam_src_ip, "src_ip", false, sqlDbSaveSs7, sql_ss7_table.c_str());
		ss7.add(getCountryByIP(iam_src_ip, true), "src_ip_country_code");
	}
	if(iam_dst_ip.isSet()) {
		ss7.add(iam_dst_ip, "dst_ip", false, sqlDbSaveSs7, sql_ss7_table.c_str());
		ss7.add(getCountryByIP(iam_dst_ip, true), "dst_ip_country_code");
	}
	ss7.add(sqlEscapeString(ss7_id()), "ss7_id");
	ss7.add(sqlEscapeString(filename()), "pcap_filename");
	if(useSensorId > -1) {
		ss7.add(useSensorId, "id_sensor");
	}
	if(existsColumns.ss7_flags) {
		u_int64_t flags = 0;
		if(iam_data.encaps == sParseData::_encaps_sonus) {
			flags |= SS7_FLAG_SONUS;
		} else if(iam_data.encaps == sParseData::_encaps_rudp) {
			flags |= SS7_FLAG_RUDP;
		}
		if(flags) {
			ss7.add(flags, "flags");
		}
	}
	if(enableBatchIfPossible && isSqlDriver("mysql")) {
		string query_str = MYSQL_ADD_QUERY_END(MYSQL_MAIN_INSERT + 
				   sqlDbSaveSs7->insertQuery("ss7", ss7));
		sqlStore->query_lock(query_str.c_str(), STORE_PROC_ID_SS7, 0);
	} else {
		sqlDbSaveSs7->insert("ss7", ss7);
	}
	return(0);
}

void Ss7::init() {
	last_message_type = iam;
	iam_src_ip.clear();
	iam_dst_ip.clear();
	iam_time_us = 0;
	acm_time_us = 0;
	cpg_time_us = 0;
	anm_time_us = 0;
	rel_time_us = 0;
	rlc_time_us = 0;
	last_time_us = 0;
	rel_cause_indicator = UINT_MAX;
	destroy_at_s = 0;
	last_dump_packet = NULL;
	last_dump_ts.tv_sec = 0;
	last_dump_ts.tv_usec = 0;
}


/* constructor */
Calltable::Calltable(SqlDb *sqlDb) {
	/*
	pthread_mutex_init(&qlock, NULL);
	pthread_mutex_init(&qaudiolock, NULL);
	pthread_mutex_init(&qcharts_chache_lock, NULL);
	pthread_mutex_init(&qdellock, NULL);
	pthread_mutex_init(&flock, NULL);
	pthread_mutex_init(&calls_listMAPlock, NULL);
	pthread_mutex_init(&calls_mergeMAPlock, NULL);
	pthread_mutex_init(&registers_listMAPlock, NULL);
	*/

	memset(calls_hash_static, 0x0, sizeof(calls_hash_static));
	calls_hash = calls_hash_static;

	calls_hash_rwlock.init();
	_sync_lock_calls_listMAP.init();
	_sync_lock_calls_mergeMAP.init();
	_sync_lock_calls_diameter_from_sip_listMAP.init();
	_sync_lock_calls_diameter_to_sip_listMAP.init();
	_sync_lock_calls_diameter_callid_listMAP.init();
	_sync_lock_registers_listMAP.init();
	_sync_lock_calls_queue.init();
	_sync_lock_calls_audioqueue.init();
	_sync_lock_calls_charts_cache_queue.init();
	_sync_lock_calls_deletequeue.init();
	_sync_lock_registers_queue.init();
	_sync_lock_registers_deletequeue.init();
	_sync_lock_skinny_maps.init();
	_sync_lock_files_queue.init();
	_sync_lock_ss7_listMAP.init();
	_sync_lock_process_ss7_listmap.init();
	_sync_lock_process_ss7_queue.init();
	
	extern int opt_audioqueue_threads_max;
	audioQueueThreadsMax = min(max(2l, sysconf( _SC_NPROCESSORS_ONLN ) - 1), (long)opt_audioqueue_threads_max);
	audioQueueTerminating = 0;
	
	extern char pcapcommand[4092];
	extern char filtercommand[4092];
	if(pcapcommand[0] || filtercommand[0]) {
		asyncSystemCommand = new FILE_LINE(0) AsyncSystemCommand;
	} else {
		asyncSystemCommand = NULL;
	}

	hash_modify_queue.reserve(1024);
	hash_modify_queue_apply.reserve(1024);
	hash_modify_queue_begin_ms = 0;
	hash_modify_queue_begin_ms_lo = 0;
	hash_modify_queue_pending = 0;
	hash_modify_queue_applying = 0;
	_sync_lock_hash_modify_queue.init();
	_sync_lock_hash_modify_apply.init();
	
	if(useChartsCacheOrCdrStatProcessThreads()) {
		chc_threads = new FILE_LINE(0) sChcThreadData[opt_charts_cache_max_threads];
		for(int i = 0; i < opt_charts_cache_max_threads; i++) {
			chc_threads[i].tid = 0;
			chc_threads[i].thread = 0;
			memset(chc_threads[i].pstat, 0, sizeof(chc_threads[i].pstat));
			chc_threads[i].init = false;
			chc_threads[i].cache = NULL;
		}
		chc_threads_count = 0;
		chc_threads_count_mod = 0;
		chc_threads_count_mod_request = 0;
		chc_threads_count_sync = 0;
		chc_threads_count_last_change = 0;
		chc_batch_pos = 0;
		chc_store_thread = 0;
		chc_store_thread_tid = 0;
		memset(chc_store_thread_pstat, 0, sizeof(chc_store_thread_pstat));
	}
	
	active_calls_cache = NULL;
	active_calls_cache_size = 0;
	active_calls_cache_count = 0;
	active_calls_cache_fill_at_ms = 0;
	active_calls_cache_sync = 0;
	
};

/* destructor */
Calltable::~Calltable() {
	/*
	pthread_mutex_destroy(&qlock);
	pthread_mutex_destroy(&qaudiolock);
	pthread_mutex_destroy(&qcharts_chache_lock);
	pthread_mutex_destroy(&qdellock);
	pthread_mutex_destroy(&flock);
	pthread_mutex_destroy(&calls_listMAPlock);
	pthread_mutex_destroy(&calls_mergeMAPlock);
	pthread_mutex_destroy(&registers_listMAPlock);
	*/
	
	if(asyncSystemCommand) {
		delete asyncSystemCommand;
	}
	
	if(useChartsCacheOrCdrStatProcessThreads()) {
		for(int i = 0; i < opt_charts_cache_max_threads; i++) {
			if(chc_threads[i].cache) {
				delete chc_threads[i].cache; 
			}
		}
		delete [] chc_threads;
	}
	
	for(size_t i = 0; i < hash_modify_queue.size(); i++) {
		if(hash_modify_queue[i].sip_seq) {
			g_sip_rtp_sync.release_ref(hash_modify_queue[i].sip_seq);
		}
	}
	hash_modify_queue.clear();
	for(size_t i = 0; i < hash_modify_queue_apply.size(); i++) {
		if(hash_modify_queue_apply[i].sip_seq) {
			g_sip_rtp_sync.release_ref(hash_modify_queue_apply[i].sip_seq);
		}
	}
	hash_modify_queue_apply.clear();
	
};

/* add node to hash. collisions are linked list of nodes*/
void Calltable::hashAdd(vmIP addr, vmPort port, u_int64_t time_us, CallBranch *c_branch, int iscaller, int is_rtcp, s_sdp_flags sdp_flags, u_int8_t type_addr, u_int32_t sip_seq) {
 
	if(sverb.hash_rtp
	   #if CALL_DEBUG_RTP
	   || c_branch->call->proc.debug_rtp == true
	   #endif
	) {
		cout << "hashAdd: "
		     << c_branch->call->id.call_id << " " << addr.getString() << ":" << port << " "
		     << (is_rtcp ? "rtcp " : "")
		     << iscaller_description(iscaller) << " "
		     << (type_addr == ip_port_call_info::_ta_sdp_candidate ? "sdp_candidate " : "")
		     << endl;
	}
	
	#if EXPERIMENTAL_SEPARATE_PROCESSSING
	if(separate_processing() == cSeparateProcessing::_sip) {
		cSeparateProcessing::sDataRtpIpPort dataRtpIpPort;
		memset((void*)&dataRtpIpPort, 0, sizeof(dataRtpIpPort));
		dataRtpIpPort.add = true;
		dataRtpIpPort.ip = addr;
		dataRtpIpPort.port = port;
		dataRtpIpPort.is_caller = iscaller;
		dataRtpIpPort.is_rtcp = is_rtcp;
		dataRtpIpPort.sdp_flags = sdp_flags;
		sendRtpIpPort(call->call_id.c_str(), 
			      call->first_packet_time_us, 
			      call->flags,
			      time_us,
			      &dataRtpIpPort);
		return;
	}
	#endif
 
	c_branch->call->hash_add_lock();
	if(c_branch->end_call_rtp) {
		c_branch->call->hash_add_unlock();
		return;
	}
	
	if(useHashModifyQueue()) {
		sHashModifyData hmd;
		hmd.oper = hmo_add;
		hmd.addr = addr;
		hmd.port = port;
		hmd.time_s = TIME_US_TO_S(time_us);
		hmd.c_branch = c_branch;
		hmd.iscaller = iscaller;
		hmd.is_rtcp = is_rtcp;
		hmd.ignore_rtcp_check = false;
		hmd.sdp_flags = sdp_flags;
		hmd.use_hash_queue_counter = true;
		hmd.type_addr = type_addr;
		hmd.sip_seq = sip_seq;
		enqueueHashModify(hmd);
	} else {
		_hashAdd(addr, port, TIME_US_TO_S(time_us), c_branch, iscaller, is_rtcp, sdp_flags, type_addr);
	}
	
	c_branch->call->hash_add_unlock();
	
}
 
void Calltable::hashRefresh(vmIP addr, vmPort port, CallBranch *c_branch, s_sdp_flags sdp_flags, u_int32_t sip_seq) {
	if(useHashModifyQueue()) {
		sHashModifyData hmd;
		hmd.oper = hmo_refresh;
		hmd.addr = addr;
		hmd.port = port;
		hmd.c_branch = c_branch;
		hmd.sdp_flags = sdp_flags;
		hmd.use_hash_queue_counter = false;
		hmd.sip_seq = sip_seq;
		enqueueHashModify(hmd);
	} else {
		u_int32_t h = tuplehash(addr.getHashNumber(), port);
		lock_calls_hash_write(h);
		_hashRefresh(addr, port, c_branch, sdp_flags);
		unlock_calls_hash_write(h);
	}
}

inline void Calltable::_hashRefresh(vmIP addr, vmPort port, CallBranch *c_branch, s_sdp_flags sdp_flags) {
	node_call_rtp *n_call = hashfind_by_ip_port(addr, port, false);
	for(; n_call; n_call = n_call->next) {
		if(n_call->c_branch == c_branch) {
			n_call->sdp_flags = sdp_flags;
		}
	}
}

inline node_call_rtp *create_node_call() {
	node_call_rtp *node;
	#if SEPARATE_HEAP_FOR_HASHTABLE
		extern int opt_hashtable_heap_size;
		extern cHeap *heap_hashtable;
		if(opt_hashtable_heap_size) {
			node = (node_call_rtp*)heap_hashtable->MAlloc(sizeof(node_call_rtp));
		} else {
			#if HAVE_LIBJEMALLOC
				extern unsigned arena_index_hashtable;
				node = (node_call_rtp*)mallocx(sizeof(node_call_rtp), MALLOCX_ARENA(arena_index_hashtable));
			#else
				node = new FILE_LINE(0) node_call_rtp;
			#endif
		}
	#else
		node = new FILE_LINE(0) node_call_rtp;
	#endif //SEPARATE_HEAP_FOR_HASHTABLE
	return(node);
}

inline void destroy_node_call(node_call_rtp *node) {
	#if SEPARATE_HEAP_FOR_HASHTABLE
		extern int opt_hashtable_heap_size;
		extern cHeap *heap_hashtable;
		if(opt_hashtable_heap_size) {
			heap_hashtable->Free(node);
		} else {
			#if HAVE_LIBJEMALLOC
				extern unsigned arena_index_hashtable;
				dallocx(node, MALLOCX_ARENA(arena_index_hashtable));
			#else
				delete node;
			#endif
		}
	#else
		delete node;
	#endif //SEPARATE_HEAP_FOR_HASHTABLE
}

inline node_call_rtp_ip_port *create_node() {
	node_call_rtp_ip_port *node;
	#if SEPARATE_HEAP_FOR_HASHTABLE
		extern int opt_hashtable_heap_size;
		extern cHeap *heap_hashtable;
		if(opt_hashtable_heap_size) {
			node = (node_call_rtp_ip_port*)heap_hashtable->MAlloc(sizeof(node_call_rtp_ip_port));
		} else {
			#if HAVE_LIBJEMALLOC
				extern unsigned arena_index_hashtable;
				node = (node_call_rtp_ip_port*)mallocx(sizeof(node_call_rtp_ip_port), MALLOCX_ARENA(arena_index_hashtable));
			#else
				node = new FILE_LINE(0) node_call_rtp_ip_port;
			#endif
		}
	#else
		node = new FILE_LINE(0) node_call_rtp_ip_port;
	#endif //SEPARATE_HEAP_FOR_HASHTABLE
	return(node);
}

inline void destroy_node(node_call_rtp_ip_port *node) {
	#if SEPARATE_HEAP_FOR_HASHTABLE
		extern int opt_hashtable_heap_size;
		extern cHeap *heap_hashtable;
		if(opt_hashtable_heap_size) {
			heap_hashtable->Free(node);
		} else {
			#if HAVE_LIBJEMALLOC
				extern unsigned arena_index_hashtable;
				dallocx(node, MALLOCX_ARENA(arena_index_hashtable));
			#else
				delete node;
			#endif
		}
	#else
		delete node;
	#endif //SEPARATE_HEAP_FOR_HASHTABLE
}

inline node_call_rtp *insert_node_call(node_call_rtp *&begin, CallBranch *c_branch, int iscaller, int is_rtcp, s_sdp_flags *sdp_flags, u_int8_t type_addr = 0) {
	__SYNC_INC(c_branch->rtp_ip_port_counter);
	#if CHECK_HASHTABLE_FOR_ALL_CALLS
	__SYNC_INC(c_branch->rtp_ip_port_counter_add);
	#endif
	node_call_rtp *node_new = create_node_call();
	node_new->next = begin;
	node_new->c_branch = c_branch;
	node_new->iscaller = iscaller;
	node_new->is_rtcp = is_rtcp;
	node_new->sdp_flags = *sdp_flags;
	node_new->type_addr = type_addr;
	begin = node_new;
	return(node_new);
}

inline void replace_node_call(node_call_rtp *node, CallBranch *c_branch, int iscaller, int is_rtcp, s_sdp_flags *sdp_flags, u_int8_t type_addr = 0) {
	__SYNC_INC(c_branch->rtp_ip_port_counter);
	__SYNC_DEC(node->c_branch->rtp_ip_port_counter);
	#if CHECK_HASHTABLE_FOR_ALL_CALLS
	__SYNC_INC(c_branch->rtp_ip_port_counter_add);
	#endif
	node->c_branch = c_branch;
	node->iscaller = iscaller;
	node->is_rtcp = is_rtcp;
	node->sdp_flags = *sdp_flags;
	node->type_addr = type_addr;
}

inline node_call_rtp *delete_node_call(node_call_rtp *&begin, node_call_rtp *node, node_call_rtp *prev) {
	node_call_rtp *next = node->next;
	if(prev) {
		prev->next = next;
	} else {
		begin = next;
	}
	__SYNC_DEC(node->c_branch->rtp_ip_port_counter);
	destroy_node_call(node);
	return(next);
}

inline node_call_rtp_ip_port *delete_node(node_call_rtp_ip_port *&begin, node_call_rtp_ip_port *node, node_call_rtp_ip_port *prev) {
	node_call_rtp_ip_port *next = node->next;
	if(prev) {
		prev->next = node->next;
	} else {
		begin = node->next;
	}
	destroy_node(node);
	return(next);
}

void Calltable::_hashAdd(vmIP addr, vmPort port, long int time_s, CallBranch *c_branch, int iscaller, int is_rtcp, s_sdp_flags sdp_flags, u_int8_t type_addr, bool useLock) {
 
	if(c_branch->end_call_rtp) {
		return;
	}
	
	u_int32_t h;
	node_call_rtp_ip_port *node = NULL;
	node_call_rtp *node_call = NULL;

	h = tuplehash(addr.getHashNumber(), port);
	if (useLock) lock_calls_hash_write(h);
	// check if there is not already call in hash 
	for (node = calls_hash[h]; node != NULL; node = node->next) {
		if ((node->port == port) && (node->addr == addr)) {
			// there is already some call which is receiving packets to the same IP:port
			// this can happen if the old call is waiting for hangup and is still in memory or two SIP different sessions shares the same call.
			int found = 0;
			int count = 0;
			node_call_rtp *prev_node_call = NULL;
			node_call = node->calls;
			while(node_call != NULL) {
				if(node_call->c_branch->call->timing.destroy_call_at != 0 &&
				   (node_call->c_branch->seenbye ||
				    node_call->c_branch->lastSIPresponseNum / 10 == 48 ||
				    (time_s != 0 && time_s > node_call->c_branch->call->timing.destroy_call_at))) {
					if(sverb.hash_rtp) {
						cout << "remove call with destroy_call_at: " 
						     << node_call->c_branch->call->id.call_id << " " << addr.getString() << ":" << port.getString() << " " 
						     << endl;
					}
					node_call = delete_node_call(node->calls, node_call, prev_node_call);
					continue;
				}
				prev_node_call = node_call;
				count++;
				if(node_call->c_branch == c_branch) {
					found = 1;
					node_call->sdp_flags = sdp_flags;
				}
				node_call = node_call->next;
			}
			if(!found) {
				if(opt_sdp_multiplication == 0 && count == 1 && node->calls && node->calls->c_branch) {
					replace_node_call(node->calls, c_branch, iscaller, is_rtcp, &sdp_flags, type_addr);
				} else {
					if(opt_sdp_multiplication > 0 && count >= opt_sdp_multiplication) {
						// this port/ip combination is already in (opt_sdp_multiplication) calls - do not add to (opt_sdp_multiplication+1)th to not cause multiplication attack. 
						if(!opt_disable_sdp_multiplication_warning && !c_branch->call->sip.syslog_sdp_multiplication) {
							static u_int64_t lastTimeSyslog = 0;
							u_int64_t actTime = getTimeMS();
							if(actTime - 10 * 1000 > lastTimeSyslog) {
								string call_ids;
								node_call = node->calls;
								while(node_call != NULL) {
									if(!call_ids.empty()) {
										call_ids += " ";
									}
									call_ids += string("[") + node_call->c_branch->call->fbasename + "]";
									node_call = node_call->next;
								}
								syslog(LOG_NOTICE, "call-id[%s] SDP: %s:%u is already in calls %s. Limit is %u to not cause multiplication DDOS. You can increase it sdp_multiplication = N\n", 
								       c_branch->call->fbasename, addr.getString().c_str(), (int)port,
								       call_ids.c_str(),
								       opt_sdp_multiplication);
								c_branch->call->sip.syslog_sdp_multiplication = true;
								lastTimeSyslog = actTime;
							}
						}
						if (useLock) unlock_calls_hash_write(h);
						return;
					}
				 
					// the same ip/port is shared with some other call which is not yet in node - add it
					insert_node_call(node->calls, c_branch, iscaller, is_rtcp, &sdp_flags, type_addr);
				}
			}
			if (useLock) unlock_calls_hash_write(h);
			return;
		}
	}

	// addr / port combination not found - add it to hash at first position

	node = create_node();
	node->addr = addr;
	node->port = port;
	node->next = calls_hash[h];
	node->calls = NULL;
	calls_hash[h] = node;

	insert_node_call(node->calls, c_branch, iscaller, is_rtcp, &sdp_flags, type_addr);
	
	if (useLock) unlock_calls_hash_write(h);
	
}

void Calltable::_hashAddExt(vmIP addr, vmPort port, long int time_s, CallBranch *c_branch, int iscaller, int is_rtcp, s_sdp_flags sdp_flags, u_int8_t type_addr, bool useLock) {
	_hashAdd(addr, port, time_s, c_branch, iscaller, is_rtcp, sdp_flags, type_addr, useLock);
}

/* remove node from hash */
void Calltable::hashRemove(CallBranch *c_branch, vmIP addr, vmPort port, bool rtcp, bool ignore_rtcp_check, bool useHashQueueCounter) {
 
	if(sverb.hash_rtp
	   #if CALL_DEBUG_RTP
	   || c_branch->call->proc.debug_rtp == true
	   #endif
	) {
		cout << "hashRemove: " 
		     << c_branch->call->id.call_id << " " 
		     << addr.getString() << ":" << port << " "
		     << (rtcp ? "rtcp" : "") << " "
		     << endl;
	}
	
	#if EXPERIMENTAL_SEPARATE_PROCESSSING
	if(separate_processing() == cSeparateProcessing::_sip) {
		cSeparateProcessing::sDataRtpIpPort dataRtpIpPort;
		memset((void*)&dataRtpIpPort, 0, sizeof(dataRtpIpPort));
		dataRtpIpPort.add = false;
		dataRtpIpPort.ip = addr;
		dataRtpIpPort.port = port;
		dataRtpIpPort.is_rtcp = rtcp;
		dataRtpIpPort.ignore_rtcp_check = ignore_rtcp_check;
		sendRtpIpPort(call->call_id.c_str(), 
			      call->first_packet_time_us, 
			      call->flags,
			      0,
			      &dataRtpIpPort);
		return;
	}
	#endif
	
	if(useHashModifyQueue()) {
		sHashModifyData hmd;
		hmd.oper = hmo_remove;
		hmd.addr = addr;
		hmd.port = port;
		hmd.c_branch = c_branch;
		hmd.is_rtcp = rtcp;
		hmd.ignore_rtcp_check = ignore_rtcp_check;
		hmd.use_hash_queue_counter = useHashQueueCounter;
		hmd.sip_seq = 0;
		enqueueHashModify(hmd);
	} else {
		_hashRemove(c_branch, addr, port, rtcp, ignore_rtcp_check);
	}
	
}

int Calltable::_hashRemove(CallBranch *c_branch, vmIP addr, vmPort port, bool rtcp, bool ignore_rtcp_check, bool use_lock) {
	int removeCounter = 0;
	node_call_rtp_ip_port *node = NULL, *prev_node = NULL;
	node_call_rtp *node_call = NULL, *prev_node_call = NULL;
	int h = tuplehash(addr.getHashNumber(), port);
	if (use_lock) lock_calls_hash_write(h);
	for (node = calls_hash[h]; node != NULL; node = node->next) {
		if (node->port == port && node->addr == addr) {
			for (node_call = node->calls; node_call != NULL; node_call = node_call->next) {
				// walk through all calls under the node and check if the call matches
				if(node_call->c_branch == c_branch &&
				   (ignore_rtcp_check || !rtcp || (rtcp && (node_call->is_rtcp || !node_call->sdp_flags.rtcp_mux)))) {
					delete_node_call(node->calls, node_call, prev_node_call);
					++removeCounter;
					break;
				}
				prev_node_call = node_call;
			}
			if(node->calls == NULL) {
				delete_node(calls_hash[h], node, prev_node);
			}
			break;
		}
		prev_node = node;
	}
	if (use_lock) unlock_calls_hash_write(h);
	return(removeCounter);
}

int Calltable::_hashRemoveExt(CallBranch *c_branch, vmIP addr, vmPort port, bool rtcp, bool ignore_rtcp_check, bool use_lock) {
	return(_hashRemove(c_branch, addr, port, rtcp, ignore_rtcp_check, use_lock));
}

int
Calltable::hashRemove(CallBranch *c_branch, bool useHashQueueCounter) {

	if(useHashModifyQueue()) {
		sHashModifyData hmd;
		hmd.oper = hmo_remove_call;
		hmd.c_branch = c_branch;
		hmd.use_hash_queue_counter = useHashQueueCounter;
		hmd.sip_seq = 0;
		enqueueHashModify(hmd);
		return(-1);
	} else {
		return(_hashRemove(c_branch));
	}

}

int
Calltable::hashRemoveForce(CallBranch *c_branch) {
	return(_hashRemove(c_branch));
}

int Calltable::_hashRemove(CallBranch *c_branch, bool use_lock) {
	int removeCounter = 0;
	#if CHECK_HASHTABLE_FOR_ALL_CALLS
	if(c_branch->rtp_ip_port_counter_add) {
	#else
	if(c_branch->rtp_ip_port_counter) {
	#endif
		node_call_rtp_ip_port *node = NULL, *prev_node = NULL;
		node_call_rtp *node_call = NULL, *prev_node_call = NULL;
		if (use_lock) lock_calls_hash();
		for(int h = 0; h < MAXNODE; h++) {
			if(!calls_hash[h]) continue;
			prev_node = NULL;
			for(node = calls_hash[h]; node != NULL;) {
				prev_node_call = NULL;
				for(node_call = node->calls; node_call != NULL;) {
					if(node_call->c_branch == c_branch) {
						node_call = delete_node_call(node->calls, node_call, prev_node_call);
						++removeCounter;
					} else {
						prev_node_call = node_call;
						node_call = node_call->next;
					}
				}
				if(node->calls == NULL) {
					node = delete_node(calls_hash[h], node, prev_node);
				} else {
					prev_node = node;
					node = node->next;
				}
			}
		}
		if (use_lock) unlock_calls_hash();
		c_branch->rtp_ip_port_counter = 0;
	}
	return(removeCounter);
}

bool
Calltable::useHashModifyQueue() const {
	extern ProcessRtpPacket *processRtpPacketHash;
	return(hash_modify_queue_length_ms && !is_terminating() && (!opt_t2_boost_ht_hash_queue || processRtpPacketHash != NULL));
}

static inline u_int32_t
hash_modify_queue_ms_lo(u_int64_t ms) {
	u_int32_t lo = (u_int32_t)ms;
	return lo ? lo : 1u;
}

void
Calltable::enqueueHashModify(const sHashModifyData &hmd) {
	extern bool opt_hash_modify_queue_force_flush_on_sip_sync;
	// When force_flush_on_sip_sync is enabled, rh forces applyHashModifyQueue() once after
	// SIP processing finishes (completed_seq >= req). Deferring apply until SIP completes
	// avoids extra sip_seq add_ref/release_ref, eliminates premature wakeups mid-INVITE
	// (between RTP and RTCP hashAdd), and batches all SDP entries under a single hash lock.
	const bool track_sip_seq = hmd.sip_seq && !opt_hash_modify_queue_force_flush_on_sip_sync;
	if(track_sip_seq) {
		g_sip_rtp_sync.add_ref(hmd.sip_seq);
	}
	bool need_apply = false;
	lock_hash_modify_queue();
	hash_modify_queue.push_back(hmd);
	if(!track_sip_seq) {
		hash_modify_queue.back().sip_seq = 0;
	}
	if(hmd.use_hash_queue_counter) {
		__SYNC_INC(hmd.c_branch->call->lifecycle.hash_queue_counter);
	}
	u_int64_t now_ms = 0;
	if(!hash_modify_queue_begin_ms) {
		now_ms = getTimeMS_rdtsc();
		hash_modify_queue_begin_ms = now_ms;
		VM_ATOMIC_STORE_RELEASE(hash_modify_queue_begin_ms_lo, hash_modify_queue_ms_lo(now_ms));
	}
	VM_ATOMIC_STORE_RELEASE(hash_modify_queue_pending, (unsigned int)hash_modify_queue.size());
	if(!opt_t2_boost_ht_hash_queue) {
		if(!now_ms) {
			now_ms = getTimeMS_rdtsc();
		}
		if(now_ms >= hash_modify_queue_begin_ms + (u_int64_t)hash_modify_queue_length_ms) {
			need_apply = true;
		}
	}
	unlock_hash_modify_queue();
	if(need_apply) {
		applyHashModifyQueue(false);
	}
}

bool
Calltable::getHashModifyQueueWaitMs(u_int64_t *remaining_ms_out) const {
	if(!hash_modify_queue_length_ms || ATOMIC_LOAD(hash_modify_queue_pending) == 0u) {
		if(remaining_ms_out) {
			*remaining_ms_out = 0;
		}
		return false;
	}
	if(remaining_ms_out) {
		u_int32_t begin_lo = ATOMIC_LOAD(hash_modify_queue_begin_ms_lo);
		if(!begin_lo) {
			*remaining_ms_out = (u_int64_t)hash_modify_queue_length_ms;
		} else {
			int32_t elapsed = (int32_t)((u_int32_t)getTimeMS_rdtsc() - begin_lo);
			if(elapsed < 0) {
				*remaining_ms_out = (u_int64_t)hash_modify_queue_length_ms;
			} else if(elapsed >= hash_modify_queue_length_ms) {
				*remaining_ms_out = 0;
			} else {
				*remaining_ms_out = (u_int64_t)(hash_modify_queue_length_ms - elapsed);
			}
		}
	}
	return true;
}

void
Calltable::applyHashModifyQueue(bool setBegin, bool use_lock_calls_hash, bool force) {
	// Fast lockless skip when idle: check pending BEFORE applying (paired with full fence below)
	// so a force=true caller never skips while another thread is mid-apply.
	if(if_likely(ATOMIC_LOAD(hash_modify_queue_pending) == 0u)) {
		if(if_likely(ATOMIC_LOAD(hash_modify_queue_applying) == 0u)) {
			return;
		}
	}
	// Fast lockless timer skip for non-forced callers so high-rate RTP batches never take
	// _sync_lock_hash_modify_apply / _sync_lock_hash_modify_queue while waiting out hash_queue_length_ms.
	if(!force && hash_modify_queue_length_ms) {
		u_int32_t begin_lo = ATOMIC_LOAD(hash_modify_queue_begin_ms_lo);
		if(begin_lo && (int32_t)((u_int32_t)getTimeMS_rdtsc() - begin_lo) < hash_modify_queue_length_ms) {
			return;
		}
	}
	extern unsigned int opt_lock_calls_usleep;
	_sync_lock_hash_modify_apply.lock(opt_lock_calls_usleep);
	lock_hash_modify_queue();
	bool do_apply = false;
	if(!hash_modify_queue.empty()) {
		if(force || (hash_modify_queue_begin_ms && getTimeMS_rdtsc() >= hash_modify_queue_begin_ms + (u_int64_t)hash_modify_queue_length_ms)) {
			hash_modify_queue_apply.clear();
			hash_modify_queue.swap(hash_modify_queue_apply);
			hash_modify_queue_begin_ms = 0;
			VM_ATOMIC_STORE_RELEASE(hash_modify_queue_begin_ms_lo, 0u);
			VM_ATOMIC_STORE_RELEASE(hash_modify_queue_applying, 1u);
			__sync_synchronize();
			VM_ATOMIC_STORE_RELEASE(hash_modify_queue_pending, 0u);
			do_apply = true;
		} else if(!hash_modify_queue_begin_ms && setBegin) {
			u_int64_t now_ms = getTimeMS_rdtsc();
			hash_modify_queue_begin_ms = now_ms;
			VM_ATOMIC_STORE_RELEASE(hash_modify_queue_begin_ms_lo, hash_modify_queue_ms_lo(now_ms));
		}
	} else {
		hash_modify_queue_begin_ms = 0;
		VM_ATOMIC_STORE_RELEASE(hash_modify_queue_begin_ms_lo, 0u);
		VM_ATOMIC_STORE_RELEASE(hash_modify_queue_pending, 0u);
	}
	unlock_hash_modify_queue();
	if(do_apply) {
		if(use_lock_calls_hash) {
			lock_calls_hash();
		}
		const size_t n = hash_modify_queue_apply.size();
		for(size_t i = 0; i < n; i++) {
			const sHashModifyData &hmd = hash_modify_queue_apply[i];
			switch(hmd.oper) {
			case hmo_add:
				_hashAdd(hmd.addr, hmd.port, hmd.time_s, hmd.c_branch, hmd.iscaller, hmd.is_rtcp, hmd.sdp_flags, hmd.type_addr, false);
				break;
			case hmo_remove:
				_hashRemove(hmd.c_branch, hmd.addr, hmd.port, hmd.is_rtcp, hmd.ignore_rtcp_check, false);
				break;
			case hmo_remove_call:
				_hashRemove(hmd.c_branch, false);
				break;
			case hmo_refresh:
				_hashRefresh(hmd.addr, hmd.port, hmd.c_branch, hmd.sdp_flags);
				break;
			}
			if(hmd.use_hash_queue_counter) {
				__SYNC_DEC(hmd.c_branch->call->lifecycle.hash_queue_counter);
			}
		}
		if(use_lock_calls_hash) {
			unlock_calls_hash();
		}
		u_int32_t last_release_seq = 0;
		int32_t last_release_cnt = 0;
		for(size_t i = 0; i < n; i++) {
			u_int32_t seq = hash_modify_queue_apply[i].sip_seq;
			if(seq) {
				if(seq == last_release_seq) {
					++last_release_cnt;
				} else {
					if(last_release_seq) {
						g_sip_rtp_sync.release_ref(last_release_seq, last_release_cnt);
					}
					last_release_seq = seq;
					last_release_cnt = 1;
				}
			}
		}
		if(last_release_seq) {
			g_sip_rtp_sync.release_ref(last_release_seq, last_release_cnt);
		}
		hash_modify_queue_apply.clear();
		VM_ATOMIC_STORE_RELEASE(hash_modify_queue_applying, 0u);
	}
	_sync_lock_hash_modify_apply.unlock();
}

string Calltable::getHashStats() {
	lock_calls_hash_read_all();
	unsigned count_use_nodes = 0;
	unsigned max_node_size = 0;
	unsigned sum_nodes_size = 0;
	for(unsigned i = 0; i < MAXNODE; i++) {
		if(calls_hash[i]) {
			++count_use_nodes;
			unsigned node_size = 0;
			for(node_call_rtp_ip_port *node_ip_port = calltable->calls_hash[i]; node_ip_port; node_ip_port = node_ip_port->next) {
				++node_size;
			}
			if(node_size > max_node_size) {
				max_node_size = node_size;
			}
			sum_nodes_size += node_size;
		}
	}
	unlock_calls_hash_read_all();
	return("nodes: " + intToString(count_use_nodes) + "\n" +
	       "max size: " + intToString(max_node_size) + "\n" +
	       "sum size: " + intToString(sum_nodes_size) + "\n" + 
	       "avg size: " + (count_use_nodes ? floatToString((double)sum_nodes_size / count_use_nodes, 1) : "-") + "\n");
}

void Calltable::processCallsInAudioQueue(bool lock) {
	if(lock) {
		lock_calls_audioqueue();
	}
	unsigned countActiveThreads = getCountActiveAudioQueueThreads(false);
	if(audio_queue.size() && 
	   (audio_queue.size() > countActiveThreads * 2 || sverb.test_fftw) &&
	   countActiveThreads < audioQueueThreadsMax) {
		int threadIndex = -1;
		for(unsigned i = 0; i < audioQueueThreads.size(); i++) {
			if(!audioQueueThreads[i]) {
				threadIndex = i;
			}
		}
		if(threadIndex < 0 && audioQueueThreads.size() < audioQueueThreadsMax) {
			threadIndex = audioQueueThreads.size();
		}
		if(threadIndex >= 0 && threadIndex < (int)audioQueueThreadsMax) {
			sAudioQueueThread *audioQueueThread = new FILE_LINE(1010) sAudioQueueThread(threadIndex);
			while(threadIndex >= (int)audioQueueThreads.size()) {
				audioQueueThreads.push_back(NULL);
			}
			audioQueueThreads[threadIndex] = audioQueueThread;
			vm_pthread_create_autodestroy("audio convert",
						      &audioQueueThread->thread_handle, NULL, this->processAudioQueueThread, audioQueueThread, __FILE__, __LINE__);
		}
	}
	if(lock) {
		unlock_calls_audioqueue();
	}
}

void *Calltable::processAudioQueueThread(void *audioQueueThread) {
	((sAudioQueueThread*)audioQueueThread)->thread_id = get_unix_tid();
	setpriority(PRIO_PROCESS, ((sAudioQueueThread*)audioQueueThread)->thread_id, 20);
	int thread_index = ((sAudioQueueThread*)audioQueueThread)->thread_index;
	u_long last_use_at = getTimeS();
	while(!calltable->audioQueueTerminating) {
		calltable->lock_calls_audioqueue();
		Call *call = NULL;
		if(calltable->audio_queue.size()) {
			call = calltable->audio_queue.front();
			if(!sverb.test_fftw) {
				calltable->audio_queue.pop_front();
			}
		}
		calltable->unlock_calls_audioqueue();
		if(call) {
			if(verbosity > 0) printf("converting RAW file to WAV %s\n", call->fbasename);
			if(enable_audio_transcribe(call)) {
				Transcribe::sCall *transcribe_call = NULL;
				if(!call->convertRawToWav((void**)&transcribe_call, thread_index) && transcribe_call) {
					transcribePushCall(transcribe_call);
				}
			} else {
				call->convertRawToWav(NULL, thread_index);
			}
			if(!sverb.test_fftw) {
				if(useChartsCacheOrCdrStatInProcessCall()) {
					calltable->lock_calls_charts_cache_queue();
					calltable->calls_charts_cache_queue.push_back(sChartsCallData(sChartsCallData::_call, call));
					calltable->unlock_calls_charts_cache_queue();
				} else {
					calltable->lock_calls_deletequeue();
					calltable->calls_deletequeue.push_back(call);
					calltable->unlock_calls_deletequeue();
				}
			}
			last_use_at = getTimeS();
		} else {
			if((getTimeS() - last_use_at) > 5 * 60) {
				break;
			} else {
				USLEEP(1000);
			}
		}
	}
	calltable->lock_calls_audioqueue();
	calltable->audioQueueThreads[thread_index] = NULL;
	calltable->unlock_calls_audioqueue();
	delete (sAudioQueueThread*)audioQueueThread;
	return(NULL);
}

size_t Calltable::getCountActiveAudioQueueThreads(bool lock) {
	unsigned count = 0;
	if(lock) {
		lock_calls_audioqueue();
	}
	for(unsigned i = 0; i < audioQueueThreads.size(); i++) {
		if(audioQueueThreads[i]) {
			++count;
		}
	}
	if(lock) {
		unlock_calls_audioqueue();
	}
	return(count);
}

void Calltable::processCallsInChartsCache_start() {
	chc_threads[0].init = true;
	chc_threads_count = 1;
	vm_pthread_create("charts cache - main thread",
			  &chc_threads[0].thread, NULL, _processCallsInChartsCache_thread, (void*)(long)0, __FILE__, __LINE__);
	vm_pthread_create("charts cache - store thread",
			  &chc_store_thread, NULL, _processCallsInChartsCache_store_thread, NULL, __FILE__, __LINE__);
}

bool Calltable::chartsCacheThreadIsRunning() {
	return(chc_threads_count > 0 && !terminating_charts_cache);
}

void Calltable::processCallsInChartsCache_stop() {
	if(!chc_threads_count) {
		return;
	}
	terminating_charts_cache = 1;
	pthread_join(chc_threads[0].thread, NULL);
	__SYNC_LOCK(chc_threads_count_sync);
	for(int i = 1; i < chc_threads_count; i++) {
		sem_post(&chc_threads[i].sem[0]);
		pthread_join(chc_threads[i].thread, NULL);
		for(int j = 0; j < 2; j++) {
			sem_destroy(&chc_threads[i].sem[j]);
		}
	}
	__SYNC_UNLOCK(chc_threads_count_sync);
	if(chc_store_thread) {
		pthread_join(chc_store_thread, NULL);
		chc_store_thread = 0;
	}
}

u_int32_t counter_charts_cache;
u_int64_t counter_charts_cache_delay_us;
u_int64_t counter_charts_cache_ext_calls;
u_int64_t counter_charts_cache_ext_total_ticks;
u_int64_t counter_charts_cache_ext_filters_ticks;
u_int64_t counter_charts_cache_ext_native_cache_ticks;
u_int64_t counter_charts_cache_ext_native_cache_lookups;
u_int64_t counter_charts_cache_ext_native_cache_hits;

void Calltable::processCallsInChartsCache_thread(int threadIndex) {
	chc_threads[threadIndex].tid = get_unix_tid();
	if(!chc_threads[threadIndex].cache && opt_charts_cache_ip_boost) {
		chc_threads[threadIndex].cache = new FILE_LINE(0) cFiltersCache(2000, 10000);
	}
	if(threadIndex == 0) {
		bool filters_time_report = false;
		while(1) {
			__SYNC_LOCK(chc_threads_count_sync);
			chc_threads_count_mod = chc_threads_count_mod_request;
			chc_threads_count_mod_request = 0;
			if((chc_threads_count_mod > 0 && chc_threads_count == opt_charts_cache_max_threads) ||
			   (chc_threads_count_mod < 0 && chc_threads_count == 1)) {
				chc_threads_count_mod = 0;
			}
			if(chc_threads_count_mod > 0) {
				syslog(LOG_NOTICE, "charts cache - creating next thread %i", chc_threads_count);
				if(!chc_threads[chc_threads_count].init) {
					for(int i = 0; i < 2; i++) {
						sem_init(&chc_threads[chc_threads_count].sem[i], 0, 0);
					}
					chc_threads[chc_threads_count].init = true;
				}
				memset(chc_threads[chc_threads_count].pstat, 0, sizeof(chc_threads[chc_threads_count].pstat));
				vm_pthread_create(("charts cache - next thread " + intToString(chc_threads_count)).c_str(),
						  &chc_threads[chc_threads_count].thread, NULL, _processCallsInChartsCache_thread, (void*)(long)(chc_threads_count), __FILE__, __LINE__);
				while(chc_threads_count_mod > 0) {
					USLEEP(100000);
				}
				__SYNC_INC(chc_threads_count);
				USLEEP(250000);
			}
			calltable->lock_calls_charts_cache_queue();
			size_t chc_count = 0;
			size_t chc_size = calltable->calls_charts_cache_queue.size();
			chc_batch.clear();
			while(chc_size > 0) {
				chc_batch.push_back(calltable->calls_charts_cache_queue.front());
				++chc_count;
				calltable->calls_charts_cache_queue.pop_front();
				--chc_size;
				if(chc_count >= 5000) {
					break;
				}
			}
			calltable->unlock_calls_charts_cache_queue();
			if(chc_count) {
				u_int64_t _start = getTimeUS();
				chc_batch_pos = 0;
				if(chc_threads_count > 1) {
					for(int i = 1; i < chc_threads_count; i++) {
						sem_post(&chc_threads[i].sem[0]);
					}
				}
				processCallsInChartsCache_batch(threadIndex);
				if(chc_threads_count > 1) {
					for(int i = 1; i < chc_threads_count; i++) {
						sem_wait(&chc_threads[i].sem[1]);
					}
				}
				u_int64_t _end = getTimeUS();
				counter_charts_cache += chc_count * max(sverb.charts_cache_multiply, 1);
				counter_charts_cache_delay_us += _end - _start;
				if(opt_charts_cache_log_ext) {
					counter_charts_cache_ext_calls += chc_count * max(sverb.charts_cache_multiply, 1);
				}
				filters_time_report = sverb.charts_cache_filters_time;
				if(chc_threads_count_mod < 0) {
					__SYNC_DEC(chc_threads_count);
					chc_threads_count_mod = 0;
				}
			}
			__SYNC_UNLOCK(chc_threads_count_sync);
			chartsCacheReload();
			if(chartsCacheGetAndResetFiltersRemoved()) {
				for(int i = 0; i < opt_charts_cache_max_threads; i++) {
					if(chc_threads[i].cache) {
						chc_threads[i].cache->clear();
					}
				}
			}
			if(!chc_size) {
				if(filters_time_report) {
					string report = chartsCacheFiltersTimeReport();
					if(!report.empty()) {
						cout << report << endl;
					}
					filters_time_report = false;
				}
				USLEEP(100000);
			}
			if(terminating_charts_cache && (!chc_count || terminating > 1)) {
				break;
			}
		}
		terminating_charts_cache = 2;
	} else {
		if(chc_threads_count_mod > 0 &&
		   threadIndex == chc_threads_count) {
			 chc_threads_count_mod = 0;
		}
		while(terminating_charts_cache < 2) {
			sem_wait(&chc_threads[threadIndex].sem[0]);
			if(terminating_charts_cache == 2) {
				break;
			}
			processCallsInChartsCache_batch(threadIndex);
			bool stop = false;
			if(chc_threads_count_mod < 0 &&
			   (threadIndex + 1) == chc_threads_count) {
				stop = true;
			}
			sem_post(&chc_threads[threadIndex].sem[1]);
			if(stop) {
				syslog(LOG_NOTICE, "charts cache - stop next thread %i", threadIndex);
				break;
			}
		}
	}
	chc_threads[threadIndex].tid = 0;
	chc_threads[threadIndex].thread = 0;
}

string sChartsCallData::call_id() {
	switch(type) {
	case _call:
		return(call()->id.call_id);
	case _tables_content:
		return(tables_content()->getValue_string(_t_cdr_next, "fbasename"));
	default:
		return("");
	}
}

void Calltable::processCallsInChartsCache_batch(int threadIndex) {
	list<Call*> calls_for_delete;
	u_int32_t batch_index;
	while((batch_index = __sync_fetch_and_add(&chc_batch_pos, 1)) < chc_batch.size()) {
		sChartsCallData *batch_item = &chc_batch[batch_index];
		u_int64_t ext_start_ticks = opt_charts_cache_log_ext ? rdtsc() : 0;
		switch(batch_item->type) {
		case sChartsCallData::_call:
			{
			Call *call = (Call*)batch_item->data;
			if(!call->isEmptyCdrRow()) {
				processCallsInChartsCache_add(batch_item, threadIndex);
			}
			calls_for_delete.push_back(call);
			}
			break;
		case sChartsCallData::_tables_content:
			{
			cDbTablesContent *tablesContent = (cDbTablesContent*)batch_item->data;
			if(sverb.charts_cache_filters_time) {
				cout << "charts cache filters time : call " << batch_item->call_id()
				     << " : rows cdr " << tablesContent->getCountRows(_t_cdr)
				     << " / cdr_next " << tablesContent->getCountRows(_t_cdr_next)
				     << " / cdr_rtp " << tablesContent->getCountRows(_t_cdr_rtp)
				     << " / cdr_sdp " << tablesContent->getCountRows(_t_cdr_sdp)
				     << " / cdr_dtmf " << tablesContent->getCountRows(_t_cdr_dtmf)
				     << endl;
			}
			processCallsInChartsCache_add(batch_item, threadIndex);
			delete tablesContent;
			}
			break;
		case sChartsCallData::_csv:
			{
			string *csv = (string*)batch_item->data;
			cDbTablesContent *tablesContent = new FILE_LINE(0) cDbTablesContent;
			vector<string> query_vect = split(csv->c_str(), "\n", false, false);
			for(unsigned i = 0; i < query_vect.size(); i++) {
				tablesContent->addCsvRow(query_vect[i].c_str());
			}
			sChartsCallData call_data(sChartsCallData::_tables_content, tablesContent);
			processCallsInChartsCache_add(&call_data, threadIndex);
			delete tablesContent;
			delete csv;
			}
			break;
		}
		if(ext_start_ticks) {
			__sync_fetch_and_add(&counter_charts_cache_ext_total_ticks, rdtsc() - ext_start_ticks);
		}
	}
	if(calls_for_delete.size()) {
		calltable->lock_calls_deletequeue();
		for(list<Call*>::iterator iter_call = calls_for_delete.begin(); iter_call != calls_for_delete.end(); iter_call++) {
			calltable->calls_deletequeue.push_back(*iter_call);
		}
		calltable->unlock_calls_deletequeue();
	}
}

void Calltable::processCallsInChartsCache_add(sChartsCallData *call_data, int threadIndex) {
	int multiply = max(sverb.charts_cache_multiply, 1);
	for(int i = 0; i < multiply; i++) {
		if(i) {
			if(call_data->type == sChartsCallData::_tables_content) {
				((cDbTablesContent*)call_data->data)->clearColumnValues();
			} else if(call_data->type == sChartsCallData::_call) {
				((Call*)call_data->data)->clearCdrFieldValues();
			}
		}
		sChartsCacheCallData chartsCacheCallData;
		chartsCacheAndCdrStatAddCall(call_data, &chartsCacheCallData,
					     sverb.charts_cache_filters_cache_disable ? NULL : chc_threads[threadIndex].cache,
					     threadIndex);
	}
}

void *Calltable::_processCallsInChartsCache_thread(void *_threadIndex) {
	calltable->processCallsInChartsCache_thread((int)(long)_threadIndex);
	return(NULL);
}

void Calltable::processCallsInChartsCache_store_thread() {
	chc_store_thread_tid = get_unix_tid();
	while(terminating_charts_cache < 2) {
		chartsCacheAndCdrStatStore();
		chartsCacheAndCdrStatCleanup();
		chartsCacheProcessRequestAll();
		chartsCacheReloadPrepare();
		chartsCacheInitIntervals();
		USLEEP(100000);
	}
	chc_store_thread_tid = 0;
}

void *Calltable::_processCallsInChartsCache_store_thread(void *) {
	calltable->processCallsInChartsCache_store_thread();
	return(NULL);
}

void Calltable::processCallsInChartsCache_thread_add() {
	if(getTimeS() > chc_threads_count_last_change + 30) {
		if(chc_threads_count < opt_charts_cache_max_threads &&
		   chc_threads_count_mod == 0 &&
		   chc_threads_count_mod_request == 0) {
			chc_threads_count_mod_request = 1;
			chc_threads_count_last_change = getTimeS();
		}
	}
}

void Calltable::processCallsInChartsCache_thread_remove() {
 
	return;
	// suppress - unstable !
 
	if(getTimeS() > chc_threads_count_last_change + 300) {
		if(chc_threads_count > 1 &&
		   chc_threads_count_mod == 0 &&
		   chc_threads_count_mod_request == 0) {
			chc_threads_count_mod_request = -1;
			chc_threads_count_last_change = getTimeS();
		}
	}
}

string Calltable::processCallsInChartsCache_cpuUsagePerc(double *avg, int pstatDataIndex) {
	if(!useChartsCacheOrCdrStatProcessThreads()) {
		return("");
	}
	ostringstream cpuStr;
	cpuStr << fixed;
	double cpu_sum = 0;
	unsigned cpu_count = 0;
	int threads_count = chc_threads_count;
	for(int i = 0; i < threads_count; i++) {
		if(!chc_threads[i].tid) {
			continue;
		}
		double cpu = get_cpu_usage_perc(chc_threads[i].tid, chc_threads[i].pstat[pstatDataIndex]);
		if(cpu > 0) {
			if(cpu_count) {
				cpuStr << '/';
			}
			cpuStr << setprecision(1) << cpu;
			cpu_sum += cpu;
			++cpu_count;
		}
	}
	if(avg) {
		*avg = cpu_count ? cpu_sum / cpu_count : 0;
	}
	return(cpuStr.str());
}

double Calltable::processCallsInChartsCache_store_thread_cpuUsagePerc(int pstatDataIndex) {
	if(!useChartsCacheOrCdrStatProcessThreads()) {
		return(-1);
	}
	return(get_cpu_usage_perc(chc_store_thread_tid, chc_store_thread_pstat[pstatDataIndex]));
}

void
Calltable::destroyCallsIfPcapsClosed() {
	this->lock_calls_deletequeue();
	if(this->calls_deletequeue.size() > 0) {
		u_int32_t currTimeS = getTimeS_rdtsc();
		size_t size = this->calls_deletequeue.size();
		for(size_t i = 0; i < size;) {
			Call *call = this->calls_deletequeue[i];
			if(currTimeS >= call->lifecycle.stopProcessingAt_s + (opt_safe_cleanup_calls == 2 ? 15 : 5)) {
				if(call->isPcapsClose() && call->isEmptyChunkBuffersCount()) {
					call->destroyCall();
					delete call;
					this->calls_deletequeue.erase(this->calls_deletequeue.begin() + i);
					--size;
				} else {
					i++;
				}
			} else {
				i++;
			}
		}
	}
	this->unlock_calls_deletequeue();
}

void
Calltable::destroyRegistersIfPcapsClosed() {
	this->lock_registers_deletequeue();
	if(this->registers_deletequeue.size() > 0) {
		u_int32_t currTimeS = getTimeS_rdtsc();
		size_t size = this->registers_deletequeue.size();
		for(size_t i = 0; i < size;) {
			Call *reg = this->registers_deletequeue[i];
			if(currTimeS >= reg->lifecycle.stopProcessingAt_s + (opt_safe_cleanup_calls == 2 ? 15 : 5)) {
				if(!reg->isPcapsClose()) {
					if(opt_enable_diameter) {
						reg->moveDiameterPacketsToPcap();
					}
					reg->closePcaps();
					i++;
				} else if(reg->isEmptyChunkBuffersCount()) {
					if(opt_enable_diameter) {
						reg->moveDiameterPacketsToPcap(false);
					}
					reg->atFinish();
					reg->registers_counter_dec();
					delete reg;
					this->registers_deletequeue.erase(this->registers_deletequeue.begin() + i);
					--size;
				} else {
					i++;
				}
			} else {
				i++;
			}
		}
	}
	this->unlock_registers_deletequeue();
}

void 
Calltable::mgcpCleanupTransactions(Call *call) {
	CallBranch *c_branch = call->branch_main();
	for(list<u_int32_t>::iterator iter_transactions = call->mgcp.transactions.begin(); iter_transactions != call->mgcp.transactions.end(); iter_transactions++) {
		sStreamId2 streamId2(c_branch->saddr, c_branch->sport, c_branch->daddr, c_branch->dport, *iter_transactions, true);
		map<sStreamId2, Call*>::iterator iter_streamid2 = calls_by_stream_id2_listMAP.find(streamId2);
		if(iter_streamid2 != calls_by_stream_id2_listMAP.end() && iter_streamid2->second == call) {
			calls_by_stream_id2_listMAP.erase(iter_streamid2);
		}
	}
}

void 
Calltable::mgcpCleanupStream(Call *call) {
	CallBranch *c_branch = call->branch_main();
	sStreamId streamId(c_branch->saddr, c_branch->sport, c_branch->daddr, c_branch->dport, true);
	map<sStreamId, Call*>::iterator iter_stream = calls_by_stream_listMAP.find(streamId);
	if(iter_stream != calls_by_stream_listMAP.end() && iter_stream->second == call) {
		calls_by_stream_listMAP.erase(iter_stream);
	}
}

string 
Calltable::getCallTableJson(char *params, bool *zip) {
 
	unsigned int now = time(NULL);
	u_int64_t now_ms = getTimeMS();
	
	if(opt_processing_limitations && opt_processing_limitations_active_calls_cache &&
	   opt_processing_limitations_active_calls_cache_type == 2) {
		__SYNC_LOCK(active_calls_cache_sync);
		for(map<string, d_item2<u_int32_t, string> >::iterator iter = active_calls_cache_map.begin();
		    iter != active_calls_cache_map.end();) {
			if(now > iter->second.item1 && now - iter->second.item1 > processing_limitations.activeCallsCacheTimeout()) {
				active_calls_cache_map.erase(iter++);
			} else {
				iter++;
			}
		}
		map<string, d_item2<u_int32_t, string> >::iterator iter = active_calls_cache_map.find(params);
		if(iter != active_calls_cache_map.end()) {
			string rslt = iter->second.item2;
			__SYNC_UNLOCK(active_calls_cache_sync);
			return(rslt);
		}
		__SYNC_UNLOCK(active_calls_cache_sync);
	}
 
	vector<cCallFilter*> callFilters;
	int limit = -1;
	int sortByIndex = convCallFieldToFieldIndex(cf_calldate_num);
	bool sortDesc = true;
	bool needSensorMap = false;
	bool needIpMap = false;
	bool needMapSipResponses = false;
	if(params && *params) {
		JsonItem jsonParams;
		jsonParams.parse(params);
		if(jsonParams.getItem("limit")) {
			limit = atol(jsonParams.getValue("limit").c_str());
		}
		if(jsonParams.getItem("sort_field")) {
			string sortBy = jsonParams.getValue("sort_field");
			int _sortByIndex = convCallFieldToFieldIndex(convCallFieldToFieldId(sortBy.c_str()));
			if(_sortByIndex >= 0) {
				sortByIndex = _sortByIndex;
			} else {
				int _sortByIndex = convCallFieldToFieldIndex(sortBy.c_str());
				if(_sortByIndex >= 0) {
					sortByIndex = _sortByIndex;
				}
			}
		}
		if(jsonParams.getItem("sort_dir")) {
			string sortDir = jsonParams.getValue("sort_dir");
			std::transform(sortDir.begin(), sortDir.end(), sortDir.begin(), ::tolower);
			sortDesc = sortDir.substr(0, 4) == "desc";
		}
		if(zip && jsonParams.getItem("zip")) {
			string zipParam = jsonParams.getValue("zip");
			std::transform(zipParam.begin(), zipParam.end(), zipParam.begin(), ::tolower);
			*zip = zipParam == "yes";
		}
		if(jsonParams.getItem("sensor_map")) {
			string sensor_map = jsonParams.getValue("sensor_map");
			std::transform(sensor_map.begin(), sensor_map.end(), sensor_map.begin(), ::tolower);
			needSensorMap = sensor_map == "yes";
		}
		if(jsonParams.getItem("ip_map")) {
			string ip_map = jsonParams.getValue("ip_map");
			std::transform(ip_map.begin(), ip_map.end(), ip_map.begin(), ::tolower);
			needIpMap = ip_map == "yes";
		}
		if(jsonParams.getItem("map_sip_responses")) {
			string map_sip_responses = jsonParams.getValue("map_sip_responses");
			std::transform(map_sip_responses.begin(), map_sip_responses.end(), map_sip_responses.begin(), ::tolower);
			needMapSipResponses = map_sip_responses == "yes";
		}
		string filter = jsonParams.getValue("filter");
		if(!filter.empty()) {
			if(filter[0] == '[') {
				JsonItem jsonFilter;
				jsonFilter.parse(filter);
				for(unsigned i = 0; i < jsonFilter.getLocalCount(); i++) {
					JsonItem *item = jsonFilter.getLocalItem(i);
					string filter = item->getLocalValue();
					callFilters.push_back(new FILE_LINE(0) cCallFilter(filter.c_str()));
				}
			} else {
				callFilters.push_back(new FILE_LINE(0) cCallFilter(filter.c_str()));
			}
		}
		string form_filters = jsonParams.getValue("form_filters");
		if(!form_filters.empty()) {
			callFilters.push_back(new FILE_LINE(0) cCallFilter(form_filters.c_str()));
		}
	} else {
		if(zip) {
			*zip = false;
		}
	}
	bool sort_by_country = sortByIndex >= 0 &&
			       sortByIndex < (int)(sizeof(callFields) / sizeof(callFields[0])) &&
			       Call::isCountryCallField(callFields[sortByIndex].fieldType);
	extern bool opt_pii_enable;
	bool lazy_country = !opt_pii_enable && !sort_by_country;

	Call **active_calls = NULL;
	u_int32_t active_calls_size = 0;
	u_int32_t active_calls_count = 0;
	bool need_refresh_active_calls_cache = false;

	if(opt_processing_limitations && opt_processing_limitations_active_calls_cache &&
	   opt_processing_limitations_active_calls_cache_type == 1) {
		__SYNC_LOCK(active_calls_cache_sync);
		if(active_calls_cache && now_ms > active_calls_cache_fill_at_ms &&
		   now_ms - active_calls_cache_fill_at_ms > processing_limitations.activeCallsCacheTimeout() * 1000) {
			need_refresh_active_calls_cache = true;
		} else if(active_calls_cache) {
			active_calls_size = active_calls_cache_size;
			active_calls_count = active_calls_cache_count;
			active_calls = new FILE_LINE(0) Call*[active_calls_size];
			memcpy(active_calls, active_calls_cache, active_calls_count * sizeof(Call*));
		}
	}
	
	if(!active_calls) {
		active_calls_size = getCountCalls();
		if(active_calls_size) {
			active_calls_size += active_calls_size / 4;
			active_calls = new FILE_LINE(0) Call*[active_calls_size];
			active_calls_count = 0;
			for(int passTypeCall = 0; passTypeCall < 2; passTypeCall++) {
				int typeCall = passTypeCall == 0 ? INVITE : MGCP;
				map<string, Call*> *_calls_listMAP = NULL;
				list<Call*>::iterator callIT1;
				map<string, Call*>::iterator callMAPIT1;
				map<sStreamIds2, Call*>::iterator callMAPIT2;
				if(typeCall == INVITE) {
					if(opt_call_id_alternative[0]) {
						lock_calls_listMAP();
						callIT1 = calltable->calls_list.begin();
					} else {
						lock_calls_listMAP();
						_calls_listMAP = &calls_listMAP;
						callMAPIT1 = _calls_listMAP->begin();
					}
				} else {
					lock_calls_listMAP();
					callMAPIT2 = calltable->calls_by_stream_callid_listMAP.begin();
				}
				while(typeCall == INVITE ? 
				       (opt_call_id_alternative[0] ?
					 callIT1 != calltable->calls_list.end() :
					 callMAPIT1 != _calls_listMAP->end()) : 
				       callMAPIT2 != calltable->calls_by_stream_callid_listMAP.end()) {
					Call *call;
					if(typeCall == INVITE) {
						call = opt_call_id_alternative[0] ? *callIT1 : callMAPIT1->second;
					} else {
						call = (*callMAPIT2).second;
					}
					CallBranch *c_branch = call->branch_main();
					extern int opt_blockcleanupcalls;
					if(!(call->lifecycle.exclude_from_active_calls or
					     call->lifecycle.attemptsClose or
					     call->typeIs(REGISTER) or call->typeIsOnly(MESSAGE) or 
					     (c_branch->seenbye and c_branch->seenbye_and_ok) or
					     (!opt_blockcleanupcalls &&
					      ((call->timing.destroy_call_at and call->timing.destroy_call_at < now) or 
					       (call->timing.destroy_call_at_bye and call->timing.destroy_call_at_bye < now) or 
					       (call->timing.destroy_call_at_bye_confirmed and call->timing.destroy_call_at_bye_confirmed < now))))) {
						if(active_calls_count < active_calls_size) {
							active_calls[active_calls_count++] = call;
							__SYNC_INC(call->lifecycle.useInListCalls);
						}
					}
					if(typeCall == INVITE) {
						if(opt_call_id_alternative[0]) {
							++callIT1;
						} else {
							++callMAPIT1;
						}
					} else {
						++callMAPIT2;
					}
				}
				if(typeCall == INVITE) {
					if(opt_call_id_alternative[0]) {
						unlock_calls_listMAP();
					} else {
						unlock_calls_listMAP();
					}
				} else {
					unlock_calls_listMAP();
				}
			}
		}
	}
	
	if(opt_processing_limitations && opt_processing_limitations_active_calls_cache &&
	   opt_processing_limitations_active_calls_cache_type == 1) {
		if(active_calls_count) {
			for(unsigned i = 0; i < active_calls_count; i++) {
				__SYNC_INC(active_calls[i]->lifecycle.useInListCalls);
			}
		}
		if(need_refresh_active_calls_cache) {
			for(unsigned i = 0; i < active_calls_cache_count; i++) {
				__SYNC_DEC(active_calls_cache[i]->lifecycle.useInListCalls);
			}
			delete [] active_calls_cache;
			active_calls_cache = NULL;
			active_calls_cache_size = 0;
			active_calls_cache_count = 0;
		}
		if(active_calls_count) {
			if(!active_calls_cache) {
				active_calls_cache_size = active_calls_size;
				active_calls_cache_count = active_calls_count;
				active_calls_cache = new FILE_LINE(0) Call*[active_calls_cache_size];
				memcpy(active_calls_cache, active_calls, active_calls_cache_count * sizeof(Call*));
				active_calls_cache_fill_at_ms = now_ms;
			}
		}
		__SYNC_UNLOCK(active_calls_cache_sync);
	}
	
	unsigned custom_headers_size = 0;
	unsigned custom_headers_reserve = 0;
	if(custom_headers_cdr) {
		custom_headers_size = custom_headers_cdr->getSize();
		custom_headers_reserve = 5;
	}
	list<RecordArray> records;
	u_int32_t counter = 0;
	map<int32_t, u_int32_t> sensor_map;
	map<vmIP, item_sip_states> ip_src_map;
	map<vmIP, item_sip_states> ip_dst_map;
	map<vmIP, item_sip_states> rtp_ip_src_map;
	map<vmIP, item_sip_states> rtp_ip_dst_map;
	map<string, item_sip_states> caller_map;
	map<string, item_sip_states> called_map;
	u_int32_t sip_code[7] = {0};
	int ip_src_index = -1;
	int ip_dst_index = -1;
	int rtp_ip_src_index = -1;
	int rtp_ip_dst_index = -1;
	int caller_index = -1;
	int called_index = -1;
	int lastSIPresponseNum_index = -1;
	if(needIpMap) {
		ip_src_index = convCallFieldToFieldIndex(cf_callerip);
		ip_dst_index = convCallFieldToFieldIndex(cf_calledip);
		rtp_ip_src_index = convCallFieldToFieldIndex(cf_rtp_src);
		rtp_ip_dst_index = convCallFieldToFieldIndex(cf_rtp_dst);
		caller_index = convCallFieldToFieldIndex(cf_caller);
		called_index = convCallFieldToFieldIndex(cf_called);
		lastSIPresponseNum_index = convCallFieldToFieldIndex(cf_lastSIPresponseNum);
	}
	for(unsigned i = 0; i < active_calls_count; i++) {	
		Call *call = active_calls[i];
		bool okCallFilters = true;
		if(callFilters.size()) {
			sChartsCallData call_data(sChartsCallData::_call, call);
			for(unsigned i = 0; i < callFilters.size(); i++) {
				if(!callFilters[i]->check(&call_data)) {
					okCallFilters = false;
					break;
				}
			}
		}
		if(okCallFilters) {
			vmIP ip_src;
			vmIP ip_dst;
			vmIP rtp_ip_src;
			vmIP rtp_ip_dst;
			string caller;
			string called;
			int sipResp = 0;
			CallBranch *c_branch = NULL;
			set<vmIP> proxies;
			if(needIpMap) {
				c_branch = call->branch_main();
			}
			if(limit != 0) {
				RecordArray rec(sizeof(callFields) / sizeof(callFields[0]) + custom_headers_size + custom_headers_reserve);
				call->getRecordData(&rec, !lazy_country);
				rec.sortBy = sortByIndex;
				rec.sortBy2 = convCallFieldToFieldIndex(cf_calldate_num);
				records.push_back(rec);
				if(needIpMap) {
					ip_src = rec.fields[ip_src_index].get_ip();
					ip_dst = rec.fields[ip_dst_index].get_ip();
					rtp_ip_src = rec.fields[rtp_ip_src_index].get_ip();
					rtp_ip_dst = rec.fields[rtp_ip_dst_index].get_ip();
					caller = rec.fields[caller_index].get_string();
					called = rec.fields[called_index].get_string();
					sipResp = (int)rec.fields[lastSIPresponseNum_index].get_int();
				}
			} else {
				++counter;
				if(needIpMap) {
					ip_src = call->getSipcallerip_corrected(c_branch);
					ip_dst = call->getSipcalledip(c_branch, true, true, NULL, &proxies);
					if(call->rtp.last_active_caller) {
						rtp_ip_src = call->rtp.last_active_caller->id.saddr;
						rtp_ip_dst = call->rtp.last_active_caller->id.daddr;
					} else if(call->rtp.last_active_called) {
						rtp_ip_src = call->rtp.last_active_called->id.daddr;
						rtp_ip_dst = call->rtp.last_active_called->id.saddr;
					}
					caller = c_branch->caller;
					called = call->get_called(c_branch);
					sipResp = c_branch->lastSIPresponseNum;
				}
			}
			if(needSensorMap) {
				if(sensor_map.find(call->useSensorId) == sensor_map.end()) {
					sensor_map[call->useSensorId] = 1;
				} else {
					++sensor_map[call->useSensorId];
				}
			}
			if(needIpMap) {
				if(limit != 0) {
					call->getSipcalledip(c_branch, true, true, NULL, &proxies);
				}
				int sipClass = sipResp / 100;
				if(ip_src.isSet()) {
					ip_src_map[ip_src].inc(sipClass);
				}
				if(ip_dst.isSet()) {
					ip_dst_map[ip_dst].inc(sipClass);
				}
				if(proxies.size()) {
					for(set<vmIP>::iterator iter = proxies.begin(); iter != proxies.end(); ++iter) {
						ip_dst_map[*iter].inc(sipClass);
					}
				}
				if(rtp_ip_src.isSet()) {
					rtp_ip_src_map[rtp_ip_src].inc(sipClass);
				}
				if(rtp_ip_dst.isSet()) {
					rtp_ip_dst_map[rtp_ip_dst].inc(sipClass);
				}
				if(!caller.empty()) {
					caller_map[caller].inc(sipClass);
				}
				if(!called.empty()) {
					called_map[called].inc(sipClass);
				}
				if(sipClass >= 0 && sipClass <= 6) {
					++sip_code[sipClass];
				}
			}
		}
		__SYNC_DEC(call->lifecycle.useInListCalls);
	}
	
	delete [] active_calls;
	
	string table;
	JsonExport jsonExport;
	jsonExport.add("total", limit != 0 ? records.size() : counter);
	jsonExport.add("is_receiver", is_receiver());
	jsonExport.add("is_server", is_server());
	jsonExport.add("id_sensor", opt_id_sensor);
	if(needSensorMap) {
		JsonExport *jsonExport_sensor_map = jsonExport.addObject("sensors");
		for(map<int32_t, u_int32_t>::iterator iter = sensor_map.begin(); iter != sensor_map.end(); iter++) {
			jsonExport_sensor_map->add(intToString(iter->first).c_str(), iter->second);
		}
	}
	if(needIpMap) {
		if(needMapSipResponses) {
			JsonExport *jsonExport_ip_src_sip_states = jsonExport.addObject("ip_src_sip_states_map");
			conv_item_map_sip_states_to_json_export<vmIP>(&ip_src_map, NULL, jsonExport_ip_src_sip_states, 100);
			JsonExport *jsonExport_ip_dst_sip_states = jsonExport.addObject("ip_dst_sip_states_map");
			conv_item_map_sip_states_to_json_export<vmIP>(&ip_dst_map, NULL, jsonExport_ip_dst_sip_states, 100);
			JsonExport *jsonExport_rtp_ip_src_sip_states = jsonExport.addObject("rtp_ip_src_sip_states_map");
			conv_item_map_sip_states_to_json_export<vmIP>(&rtp_ip_src_map, NULL, jsonExport_rtp_ip_src_sip_states, 100);
			JsonExport *jsonExport_rtp_ip_dst_sip_states = jsonExport.addObject("rtp_ip_dst_sip_states_map");
			conv_item_map_sip_states_to_json_export<vmIP>(&rtp_ip_dst_map, NULL, jsonExport_rtp_ip_dst_sip_states, 100);
			JsonExport *jsonExport_caller_sip_states = jsonExport.addObject("caller_numbers_sip_states_map");
			conv_item_map_sip_states_to_json_export<string>(&caller_map, NULL, jsonExport_caller_sip_states, 100);
			JsonExport *jsonExport_called_sip_states = jsonExport.addObject("called_numbers_sip_states_map");
			conv_item_map_sip_states_to_json_export<string>(&called_map, NULL, jsonExport_called_sip_states, 100);
		} else {
			JsonExport *jsonExport_ip_src_map = jsonExport.addObject("ip_src");
			conv_item_map_sip_states_to_json_export<vmIP>(&ip_src_map, jsonExport_ip_src_map, NULL, 100);
			JsonExport *jsonExport_ip_dst_map = jsonExport.addObject("ip_dst");
			conv_item_map_sip_states_to_json_export<vmIP>(&ip_dst_map, jsonExport_ip_dst_map, NULL, 100);
			JsonExport *jsonExport_rtp_ip_src_map = jsonExport.addObject("rtp_ip_src");
			conv_item_map_sip_states_to_json_export<vmIP>(&rtp_ip_src_map, jsonExport_rtp_ip_src_map, NULL, 100);
			JsonExport *jsonExport_rtp_ip_dst_map = jsonExport.addObject("rtp_ip_dst");
			conv_item_map_sip_states_to_json_export<vmIP>(&rtp_ip_dst_map, jsonExport_rtp_ip_dst_map, NULL, 100);
			JsonExport *jsonExport_caller_map = jsonExport.addObject("caller_numbers");
			conv_item_map_sip_states_to_json_export<string>(&caller_map, jsonExport_caller_map, NULL, 100);
			JsonExport *jsonExport_called_map = jsonExport.addObject("called_numbers");
			conv_item_map_sip_states_to_json_export<string>(&called_map, jsonExport_called_map, NULL, 100);
		}
		JsonExport *jsonExport_sip_states = jsonExport.addObject("sip_states");
		static const char *sip_state_keys[] = {"000", "100", "200", "300", "400", "500", "600"};
		for(int i = 0; i <= 6; i++) {
			jsonExport_sip_states->add(sip_state_keys[i], sip_code[i]);
		}
	}
	string total = jsonExport.getJson();
	if(limit != 0) {
		table = "[" + 
			Call::getJsonHeader();
		if(params && *params) {
			table += ",[" + total + "]";
		}
		if(sortByIndex >= 0) {
			records.sort();
		}
		list<RecordArray>::iterator iter_rec = sortDesc ? records.end() : records.begin();
		if(sortDesc) {
			iter_rec--;
		}
		u_int32_t counter = 0;
		while(counter < records.size() && iter_rec != records.end()) {
			if(lazy_country) {
				Call::setRecordDataCountry(&(*iter_rec));
			}
			string rec_json = iter_rec->getJson();
			extern cUtfConverter utfConverter;
			if(!utfConverter.check(rec_json.c_str())) {
				rec_json = utfConverter.remove_no_ascii(rec_json.c_str());
			}
			table += "," + rec_json;
			if(sortDesc) {
				if(iter_rec != records.begin()) {
					iter_rec--;
				} else {
					break;
				}
			} else {
				iter_rec++;
			}
			++counter;
			if(limit > 0 && counter >= (unsigned)limit) {
				break;
			}
		}
		table += "]";
	} else {
		table = total;
	}
	for(list<RecordArray>::iterator iter_rec = records.begin(); iter_rec != records.end(); iter_rec++) {
		iter_rec->free();
	}
	if(callFilters.size()) {
		for(unsigned i = 0; i < callFilters.size(); i++) {
			delete callFilters[i];
		}
	}
	
	if(opt_processing_limitations && opt_processing_limitations_active_calls_cache &&
	   opt_processing_limitations_active_calls_cache_type == 2) {
		__SYNC_LOCK(active_calls_cache_sync);
		d_item2<u_int32_t, string> cache_data(now, table);
		active_calls_cache_map[params] = cache_data;
		__SYNC_UNLOCK(active_calls_cache_sync);
	}
	
	return(table);
}

Call*
Calltable::add(int call_type, char *call_id, unsigned long call_id_len, vector<string> *call_id_alternative,
	       u_int64_t time_us, vmIP saddr, vmPort port,
	       pcap_t *handle, int dlt, int sensorId, int8_t ci, map<string, Call*> *map_calls) {
	Call *newcall = new FILE_LINE(1011) Call(call_type, call_id, call_id_len, call_id_alternative, time_us);
	#if not PROCESS_PACKETS_INDIC_MOD_1
	newcall->queue.in_preprocess = is_enable_packetbuffer() ? 1 : 0;
	#if DEBUG_PREPROCESS_QUEUE
		if(newcall->queue.in_preprocess) {
			cout << " *** ** in_preprocess_queue_before_process_packet (0) : "
			     << call_id << " : "
			     << newcall->queue.in_preprocess << endl;
		}
	#endif
	newcall->queue.in_preprocess_at[0] = TIME_US_TO_S(time_us);
	newcall->queue.in_preprocess_at[1] = getTimeMS_rdtsc() / 1000;
	#endif

	if(handle) {
		newcall->useHandle = handle;
	}
	if(dlt) {
		newcall->useDlt = dlt;
	}
	
	if(sensorId > -1 && enable_set_sensor_id_by_client_or_sender()) {
		newcall->useSensorId = sensorId;
	}

	newcall->branches.first.saddr = saddr;
	newcall->branches.first.sport = port;
	
	//flags
	set_global_flags(newcall->flags);

	string call_idS = call_id_len ? string(call_id, call_id_len) : string(call_id);
	if(call_type == REGISTER || call_type == REGISTER_RESPONSE_PREMATURE) {
		lock_registers_listMAP();
		registers_listMAP[call_idS] = newcall;
		newcall->registers_counter_inc();
		unlock_registers_listMAP();
	} else {
		if(map_calls) {
			(*map_calls)[call_idS] = newcall;
			newcall->calls_counter_inc();
		} else {
			lock_calls_listMAP();
			calls_listMAP[call_idS] = newcall;
			if(opt_call_id_alternative[0]) {
				calls_list.push_back(newcall);
				if(call_id_alternative) {
					for(unsigned i = 0; i < call_id_alternative->size(); i++) {
						calls_listMAP[(*call_id_alternative)[i]] = newcall;
					}
				}
			}
			newcall->calls_counter_inc();
			unlock_calls_listMAP();
		}
	}
	return newcall;
}

Ss7 *
Calltable::add_ss7(packet_s_stack *packetS, Ss7::sParseData *data) {
	Ss7 *newss7 = new FILE_LINE(0) Ss7(packetS->getTimeUS());
	newss7->useHandle = get_pcap_handle(packetS->handle_index);
	newss7->useDlt = packetS->dlt;
	if(packetS->sensor_id_() > -1 && enable_set_sensor_id_by_client_or_sender()) {
		newss7->useSensorId = packetS->sensor_id_();
	}
	newss7->processData(packetS, data);
	string ss7_id = data->ss7_id();
	lock_ss7_listMAP();
	ss7_listMAP[ss7_id] = newss7;
	unlock_ss7_listMAP();
	return(newss7);
}

Call *
Calltable::add_mgcp(sMgcpRequest *request, u_int64_t time_us, vmIP saddr, vmPort sport, vmIP daddr, vmPort dport,
		    pcap_t *handle, int dlt, int sensorId) {
 
	string call_id = request->call_id();
	Call *newcall = new FILE_LINE(0) Call(MGCP, (char*)call_id.c_str(), call_id.length(), NULL, time_us);

	if(handle) {
		newcall->useHandle = handle;
	}
	if(dlt) {
		newcall->useDlt = dlt;
	}
	
	if(sensorId > -1 && enable_set_sensor_id_by_client_or_sender()) {
		newcall->useSensorId = sensorId;
	}
	newcall->mgcp.callid = request->parameters.call_id;
	
	newcall->branches.first.saddr = saddr;
	newcall->branches.first.sport = sport;
	newcall->branches.first.daddr = daddr;
	newcall->branches.first.dport = dport;
	newcall->branches.first.oneway = 0;
	
	//flags
	set_global_flags(newcall->flags);
	
	lock_calls_listMAP();
	calls_by_stream_callid_listMAP[sStreamIds2(saddr, sport, daddr, dport, request->parameters.call_id.c_str(), true)] = newcall;
	calls_by_stream_id2_listMAP[sStreamId2(saddr, sport, daddr, dport, request->transaction_id, true)] = newcall;
	calls_by_stream_listMAP[sStreamId(saddr, sport, daddr, dport, true)] = newcall;
	newcall->calls_counter_inc();
	newcall->mgcp.transactions.push_back(request->transaction_id);
	unlock_calls_listMAP();
	
	return(newcall);
	
}


/* iterate all calls in table which are 5 minutes inactive and save them into SQL 
 * ic currtime = 0, save it immediatly
*/

int
Calltable::cleanup_calls(bool closeAll, u_int32_t packet_time_s, const char *file, int line ) {
 
	#if EXPERIMENTAL_SEPARATE_PROCESSSING
	if(separate_processing() == cSeparateProcessing::_rtp) {
		return(0);
	}
	#endif
 
	u_int64_t beginTimeMS = getTimeMS_rdtsc();
	
	if(!packet_time_s && opt_safe_cleanup_calls == 2 && !closeAll) {
		return(0);
	}
	
	if(sverb.cleanup_calls) {
		cout << "*** cleanup_calls begin";
		if(file) {
			cout << " from: " << file;
			if(line) {
				cout << " : " << line;
			}
			cout << " tid: " << get_unix_tid();
		}
		cout << endl;
	}
 
	extern int opt_blockcleanupcalls;
	if(opt_blockcleanupcalls) {
		return 0;
	}

	if(verbosity && verbosityE > 1) {
		syslog(LOG_NOTICE, "call Calltable::cleanup_calls");
	}
	
	sCleanupCallsData cc_data;
	cc_data.closeAll = closeAll;
	cc_data.packet_time_s = packet_time_s;
	
	cleanup_calls__begin(&cc_data);
	cleanup_calls__load_all_calls(&cc_data);
	if(!cc_data.allCalls) {
		return(0);
	}
	cleanup_calls__process_calls(&cc_data);
	cleanup_calls__remove_calls_from_map(&cc_data);
	cleanup_calls__close_calls(&cc_data);
	
	if(closeAll && is_terminating()) {
		extern int terminated_cleanup_calls;
		terminated_cleanup_calls = 1;
		syslog(LOG_NOTICE, "terminated - cleanup calls");
	}
	
	if(sverb.cleanup_calls) {
		cout << "*** cleanup_calls end "
		     << setprecision(3) << (getTimeMS_rdtsc() - beginTimeMS) / 1000. << "s" << endl;
	}
	
	return cc_data.rejectedCallsCount;
}

void Calltable::cleanup_calls__begin(sCleanupCallsData *cc_data) {
	if(opt_processing_limitations && opt_processing_limitations_active_calls_cache &&
	   opt_processing_limitations_active_calls_cache_type == 1) {
		u_int64_t now_ms = getTimeMS();
		__SYNC_LOCK(active_calls_cache_sync);
		if(active_calls_cache && now_ms > active_calls_cache_fill_at_ms &&
		   now_ms - active_calls_cache_fill_at_ms > processing_limitations.activeCallsCacheTimeout() * 1000) {
			for(unsigned i = 0; i < active_calls_cache_count; i++) {
				__SYNC_DEC(active_calls_cache[i]->lifecycle.useInListCalls);
			}
			delete [] active_calls_cache;
			active_calls_cache = NULL;
			active_calls_cache_size = 0;
			active_calls_cache_count = 0;
		}
		__SYNC_UNLOCK(active_calls_cache_sync);
	}
}

void Calltable::cleanup_calls__load_all_calls(sCleanupCallsData *cc_data) {
	cc_data->allCallsMax = getCountCalls();
	if(!cc_data->allCallsMax) {
		return;
	}
	cc_data->allCallsMax += cc_data->allCallsMax / 4;
	cc_data->allCalls = new FILE_LINE(0) Call*[cc_data->allCallsMax];
	cc_data->allCallsCount = 0;
	lock_calls_listMAP();
	if(!opt_call_id_alternative[0]) {
		for(map<string, Call*>::iterator iter = calls_listMAP.begin(); iter != calls_listMAP.end(); iter++) {
			cc_data->allCalls[cc_data->allCallsCount++] = iter->second;
			if(cc_data->allCallsCount >= cc_data->allCallsMax) break;
		}
	} else {
		for(list<Call*>::iterator iter = calltable->calls_list.begin(); iter != calltable->calls_list.end(); iter++) {
			cc_data->allCalls[cc_data->allCallsCount++] = *iter;
			if(cc_data->allCallsCount >= cc_data->allCallsMax) break;
		}
	 
	}
	if(calls_by_stream_callid_listMAP.size() && cc_data->allCallsCount < cc_data->allCallsMax - 1) {
		for(map<sStreamIds2, Call*>::iterator iter = calls_by_stream_callid_listMAP.begin(); iter != calls_by_stream_callid_listMAP.end(); iter++) {
			cc_data->allCalls[cc_data->allCallsCount++] = iter->second;
			if(cc_data->allCallsCount >= cc_data->allCallsMax) break;
		}
	}
	unlock_calls_listMAP();
}

void Calltable::cleanup_calls__process_calls(sCleanupCallsData *cc_data) {
	u_int64_t currTimeMS = getTimeMS_rdtsc();
	u_int32_t currTimeS = currTimeMS / 1000;
	bool isReadFromFile = is_read_from_file();
	bool usePacketTime = isReadFromFile || opt_safe_cleanup_calls == 2;
	cc_data->closeCalls = new FILE_LINE(0) Call*[cc_data->allCallsMax];
	cc_data->closeCallsCount = 0;
	cc_data->rejectedCallsCount = 0;
	for(unsigned iCalls = 0; iCalls < cc_data->allCallsCount; iCalls++) {
		Call *call = cc_data->allCalls[iCalls];
		++cc_data->stat.all;
		u_int32_t currTimeS_unshift = usePacketTime && cc_data->packet_time_s ?
					       cc_data->packet_time_s :
					       call->unshiftSystemTime_s(currTimeS);
		if(verbosity > 2) {
			call->dump();
		}
		if(verbosity && verbosityE > 1) {
			syslog(LOG_NOTICE, "Calltable::cleanup - try callid %s", call->id.call_id.c_str());
		}
		// rtptimeout seconds of inactivity will save this call and remove from call table
		bool closeCall = false;
		if(cc_data->closeAll || call->lifecycle.force_close) {
			closeCall = true;
			if(!isReadFromFile) {
				call->lifecycle.force_terminate = true;
			}
		} else if(call->typeIs(SKINNY_NEW) ||
			  call->typeIs(MGCP) ||
			  #if PROCESS_PACKETS_INDIC_MOD_1
			  call->get_created_at() < TIME_S_TO_US(currTimeS - 1)
			  #else
			  call->queue.in_preprocess <= 0 ||
			  (!isReadFromFile &&
			   (call->queue.in_preprocess_at[0] && call->queue.in_preprocess_at[0] < currTimeS_unshift - 300 &&
			    call->queue.in_preprocess_at[1] && call->queue.in_preprocess_at[1] < (getTimeMS_rdtsc() / 1000) - 300))
			  #endif
			  ) {
			if(call->timing.destroy_call_at != 0 && call->timing.destroy_call_at <= currTimeS_unshift) {
				closeCall = true;
				++cc_data->stat.close_destroy_at;
			} else if((call->timing.destroy_call_at_bye != 0 && call->timing.destroy_call_at_bye <= currTimeS_unshift) ||
				  (call->timing.destroy_call_at_bye_confirmed != 0 && call->timing.destroy_call_at_bye_confirmed <= currTimeS_unshift)) {
				closeCall = true;
				call->lifecycle.bye_timeout_exceeded = true;
				++cc_data->stat.close_bye_timeout;
			} else if(
				  #if EXPERIMENTAL_SEPARATE_PROCESSSING
				  separate_processing() != cSeparateProcessing::_sip &&
				  #endif
				  call->timing.first_rtp_time_us &&
				  currTimeS_unshift > call->get_last_packet_time_s() + rtptimeout) {
				closeCall = true;
				call->lifecycle.rtp_timeout_exceeded = true;
				++cc_data->stat.close_rtp_timeout;
			} else if(!call->timing.first_rtp_time_us &&
				  currTimeS_unshift > call->get_first_packet_time_s() + sipwithoutrtptimeout) {
				closeCall = true;
				call->lifecycle.sipwithoutrtp_timeout_exceeded = true;
				++cc_data->stat.close_sipwithoutrtp_timeout;
			} else if(currTimeS_unshift > call->get_first_packet_time_s() + absolute_timeout) {
				closeCall = true;
				call->lifecycle.absolute_timeout_exceeded = true;
				++cc_data->stat.close_absolute_timeout;
			} else if(currTimeS_unshift > call->get_first_packet_time_s() + 300 &&
				  !call->seenRES18X_or_2XX_in_branches() && !call->timing.first_rtp_time_us) {
				closeCall = true;
				call->lifecycle.zombie_timeout_exceeded = true;
				++cc_data->stat.close_zombie_timeout;
			} else if(opt_max_sip_packets_in_call > 0 && call->sip.packets_counter > opt_max_sip_packets_in_call) {
				closeCall = true;
				call->lifecycle.max_sip_packets_exceeded = true;
				++cc_data->stat.close_max_sip_packets;
			} else if(opt_max_invite_packets_in_call > 0 && call->sip.invite_packets_counter > opt_max_invite_packets_in_call) {
				closeCall = true;
				call->lifecycle.max_invite_packets_exceeded = true;
				++cc_data->stat.close_max_invite_packets;
			}
			if(!closeCall &&
			   (call->oneway_in_branches() && currTimeS_unshift > call->get_last_packet_time_s() + opt_onewaytimeout)) {
				/*
				if(abs(call->time_shift_ms) > 2000) {
					cout << " *** " << call->id.call_id << endl
					     << " * time_shift_ms : " << call->time_shift_ms << endl
					     << " * packet_time_s : " << packet_time_s << endl
					     << " * currTimeS : " << currTimeS << endl
					     << " * currTimeS_unshift : " << currTimeS_unshift << endl
					     << " * call->get_last_packet_time_s() : " << call->get_last_packet_time_s() << endl
					     << " * currTimeS_unshift - currTimeS : " << (int64_t)currTimeS_unshift - (int64_t)currTimeS << endl
					     << " * currTimeS_unshift - call->get_last_packet_time_s() : " << (int64_t)currTimeS_unshift - (int64_t)call->get_last_packet_time_s() << endl
					     << " * call->get_last_packet_time_us() - call->first_packet_time_us : " << (int64_t)call->get_last_packet_time_us() - (int64_t)call->first_packet_time_us << endl
					     //<< " * " << currTimeS - call->_time / 1000 << endl
					     << " * packet_time_s - call->first_packet_time_us : " << (int64_t)packet_time_s - (int64_t)call->first_packet_time_us / 1000000 << endl
					     << " * getTimeMS_rdtsc() - currTimeMS : " << (int64_t)getTimeMS_rdtsc() - (int64_t)currTimeMS << endl;
				}
				*/
				closeCall = true;
				call->lifecycle.oneway_timeout_exceeded = true;
				++cc_data->stat.close_oneway_timeout;
			}
		} else {
			++cc_data->stat.in_preprocess_issue;
		}
		if(closeCall) {
			if(opt_enable_fraud && !cc_data->closeAll) {
				fraudEndCall(call, call->unshiftSystemTime_ms(currTimeMS));
			}
			if(sverb.cleanup_calls_log) {
				ostringstream str;
				str << " *** closeCall " << call->id.call_id
				    << " " << (call->timing.destroy_call_at != 0 && call->timing.destroy_call_at <= currTimeS_unshift ?
						"destroy_call_at" :
					       call->lifecycle.bye_timeout_exceeded ?
						"bye timeout" :
					       call->lifecycle.rtp_timeout_exceeded ?
						"rtp timeout" :
					       call->lifecycle.sipwithoutrtp_timeout_exceeded ?
						"sip without rtp" :
					       call->lifecycle.absolute_timeout_exceeded ?
						"absolute timeout" :
					       call->lifecycle.zombie_timeout_exceeded ?
						"zombie timeout" :
					       call->lifecycle.oneway_timeout_exceeded ?
						"oneway timeout" :
						"other");
				if(call->proc.stopProcessing) {
					str << " / stop processing";
				}
				#if EXPERIMENTAL_SEPARATE_PROCESSSING
				if(separate_processing()) {
					if(call->lifecycle.sp_sent_close_call) {
						str << " / sent close";
					}
					if(call->lifecycle.sp_arrived_rtp_streams) {
						str << " / arrived rtp streams";
					}
				}
				#endif
				cout << str.str() << endl;
			}
			#if EXPERIMENTAL_SEPARATE_PROCESSSING
			if(separate_processing()) {
				if(!call->lifecycle.sp_sent_close_call) {
					sendCloseCall(call->id.call_id.c_str(), 
						      call->first_packet_time_us, 
						      call->flags,
						      call->lifecycle.sipwithoutrtp_timeout_exceeded ||
						      call->lifecycle.zombie_timeout_exceeded ? 
						       cSeparateProcessing::_destroy_call_if_not_exists_rtp :
						       cSeparateProcessing::_destroy_call, 
						      packet_time_s ? packet_time_s * 1000000ull :  currTimeMS * 1000ull);
					call->lifecycle.sp_sent_close_call = true;
					closeCall = false;
					++cc_data->stat.sp_sent_close_call;
				} else if(!call->lifecycle.sp_arrived_rtp_streams) {
					closeCall =  false;
					++cc_data->stat.sp_arrived_rtp_streams;
				}
			} else {
				call->removeFindTables(NULL, true);
			}
			#else
				call->removeFindTables(NULL, true);
			#endif
			__SYNC_INC(call->lifecycle.attemptsClose);
			if(!cc_data->closeAll) {
				if(!(opt_safe_cleanup_calls && !opt_quick_save_cdr) &&
				   hash_modify_queue_length_ms && call->lifecycle.hash_queue_counter > 0) {
					closeCall = false;
					++cc_data->rejectedCallsCount;
					++cc_data->stat.rejected_hash;
				} else if(call->isRtpPacketsInQueue()) {
					closeCall = false;
					++cc_data->rejectedCallsCount;
					++cc_data->stat.rejected_rtppacketsinqueue;
				} else if(call->lifecycle.useInListCalls) {
					closeCall = false;
					++cc_data->rejectedCallsCount;
					++cc_data->stat.rejected_use_in_list_calls;
				}
			}
			if(opt_safe_cleanup_calls && !opt_quick_save_cdr && !cc_data->closeAll && closeCall) {
				if(!call->proc.stopProcessing) {
					call->proc.stopProcessing = true;
					call->lifecycle.stopProcessingAt_s = currTimeS;
					closeCall = false;
					++cc_data->rejectedCallsCount;
					++cc_data->stat.rejected_set_stop_processing;
					/*
					cout << " *** set stop processing" << endl;
					*/
				} else if(hash_modify_queue_length_ms && call->lifecycle.hash_queue_counter > 0) {
					closeCall = false;
					++cc_data->rejectedCallsCount;
					++cc_data->stat.rejected_hash;
				} else if(currTimeS < call->lifecycle.stopProcessingAt_s + (opt_safe_cleanup_calls == 2 ? 15 : 5) ||
					  (opt_safe_cleanup_calls == 2 && TIME_US_TO_S(call->first_packet_time_us) / 60 >= currTimeS_unshift / 60)) {
					closeCall = false;
					++cc_data->rejectedCallsCount;
					++cc_data->stat.rejected_wait_for_stop_processing;
					/*
					cout << " *** wait for stop processing" << endl;
					*/
				} else {
					/*
					cout << " *** ok for stop processing" << endl;
					*/
				}
			}
		}
		if(closeCall) {
			++cc_data->stat.ok;
			#if DEBUG_PACKET_COUNT
			extern map<string, Call*> __xmap_cleanup_calls;
			extern volatile int __xmap_sync;
			__SYNC_LOCK(__xmap_sync);
			__xmap_cleanup_calls[call->id.call_id] = call;
			__SYNC_UNLOCK(__xmap_sync);
			#endif
			if(call->audio.listening_worker_run) {
				*call->audio.listening_worker_run = 0;
			}
			cc_data->closeCalls[cc_data->closeCallsCount++] = call;
			call->setClosed();
		}
	}
	delete [] cc_data->allCalls;
	
	if(sverb.cleanup_calls_stat) {
		cc_data->stat.print();
	}
}

void Calltable::cleanup_calls__remove_calls_from_map(sCleanupCallsData *cc_data) {
	if(cc_data->closeCallsCount) {
		lock_calls_listMAP();
		if(!opt_call_id_alternative[0]) {
			for(map<string, Call*>::iterator iter = calls_listMAP.begin(); iter != calls_listMAP.end(); ) {
				if(iter->second->isClosed()) {
					calls_listMAP.erase(iter++);
				} else {
					iter++;
				}
			}
		} else {
			for(list<Call*>::iterator iter = calltable->calls_list.begin(); iter != calltable->calls_list.end(); ) {
				if((*iter)->isClosed()) {
					calltable->calls_list.erase(iter++);
				} else {
					iter++;
				}
			}
		}
		if(calls_by_stream_callid_listMAP.size()) {
			for(map<sStreamIds2, Call*>::iterator iter = calls_by_stream_callid_listMAP.begin(); iter != calls_by_stream_callid_listMAP.end(); ) {
				if(iter->second->isClosed()) {
					calls_by_stream_callid_listMAP.erase(iter++);
				} else {
					iter++;
				}
			}
		}
		if(opt_call_id_alternative[0]) {
			for(unsigned i = 0; i < cc_data->closeCallsCount; i++) {
				if(!cc_data->closeCalls[i]->typeIs(MGCP)) {
					cc_data->closeCalls[i]->removeCallIdMap();
				}
			}
		}
		for(unsigned i = 0; i < cc_data->closeCallsCount; i++) {
			Call *call = cc_data->closeCalls[i];
			if(call->typeIs(MGCP)) {
				mgcpCleanupTransactions(call);
				mgcpCleanupStream(call);
			}
		}
		unlock_calls_listMAP();
		for(unsigned i = 0; i < cc_data->closeCallsCount; i++) {
			Call *call = cc_data->closeCalls[i];
			if(!call->typeIs(MGCP)) {
				call->removeMergeCalls();
			}
		}
	}
}

void Calltable::cleanup_calls__close_calls(sCleanupCallsData *cc_data) {
	u_int64_t currTimeMS = getTimeMS_rdtsc();
	for(unsigned i = 0; i < cc_data->closeCallsCount; i++) {
		Call *call = cc_data->closeCalls[i];
		if(verbosity && verbosityE > 1) {
			syslog(LOG_NOTICE, "Calltable::cleanup - callid %s", call->id.call_id.c_str());
		}
		if(opt_enable_diameter) {
			call->moveDiameterPacketsToPcap();
		}
		// Close RTP dump file ASAP to save file handles
		if(cc_data->closeAll && is_terminating()) {
			call->getPcap()->close();
			call->getPcapSip()->close();
		}
		call->getPcapRtp()->close();

		if(cc_data->closeAll) {
			/* we are saving calls because of terminating SIGTERM and we dont know 
			 * if the call ends successfully or not. So we dont want to confuse monitoring
			 * applications which reports unterminated calls so mark this call as sighup */
			call->lifecycle.sighup = true;
			if(verbosity > 2)
				syslog(LOG_NOTICE, "Set call->sighup\n");
		}
		// we have to close all raw files as there can be data in buffers 
		call->closeRawFiles();
		
		if(opt_enable_fraud && !cc_data->closeAll) {
			fraudEndCall(call, call->unshiftSystemTime_ms(currTimeMS));
		}
		extern u_int64_t counter_calls_clean;
		++counter_calls_clean;
	}
	/* move call to queue for mysql processing */
	lock_calls_queue();
	for(unsigned i = 0; i < cc_data->closeCallsCount; i++) {
		Call *call = cc_data->closeCalls[i];
		if(call->lifecycle.push_call_to_calls_queue) {
			syslog(LOG_WARNING,"try to duplicity push call %s / %i to calls_queue", call->id.call_id.c_str(), call->getTypeBase());
		} else {
			call->lifecycle.push_call_to_calls_queue = 1;
			calls_queue.push_back(call);
		}
	}
	unlock_calls_queue();
	delete [] cc_data->closeCalls;
}

void Calltable::cleanup_calls__end(sCleanupCallsData */*cc_data*/) {
	listening_cleanup();
	rss_purge_check();
}

#if EXPERIMENTAL_SEPARATE_PROCESSSING
void
Calltable::cleanup_calls_separate_processing_rtp() {

	if(separate_processing() == cSeparateProcessing::_sip) {
		return;
	}

	u_int64_t currTimeMS = getTimeMS_rdtsc();
	u_int32_t currTimeS = currTimeMS / 1000;
	list<Call*> close_calls;
	lock_calls_listMAP();
	for(map<string, Call*>::iterator iter = calls_listMAP.begin(); iter != calls_listMAP.end(); ) {
		Call *call = iter->second;
		bool closeCall = false;
		if(call->lifecycle.sp_do_destroy_call_at && currTimeS > call->lifecycle.sp_do_destroy_call_at + 5) {
			closeCall = true;
		} else if(call->timing.first_rtp_time_us && currTimeS > call->get_last_packet_time_s() + rtptimeout) {
			call->lifecycle.sp_do_destroy_call_at = currTimeS;
		}
		if(closeCall) {
			call->removeFindTables(NULL, true);
			if((hash_modify_queue_length_ms && call->lifecycle.hash_queue_counter > 0) ||
			   call->isRtpPacketsInQueue()) {
				closeCall = false;
			}
		}
		if(closeCall) {
			close_calls.push_back(call);
			calls_listMAP.erase(iter++);
		} else {
			iter++;
		}
	}
	unlock_calls_listMAP();
	lock_calls_queue();
	for(list<Call*>::iterator iter = close_calls.begin(); iter != close_calls.end(); iter++) {
		Call *call = *iter;
		call->closePcaps();
		call->closeGraphs();
		calls_queue.push_back(call);
	}
	unlock_calls_queue();
	if(!calls_queue.size()) {
		return;
	}
	lock_calls_queue();
	size_t calls_queue_size = calls_queue.size();
	size_t calls_queue_position = 0;
	while(calls_queue_position < calls_queue_size) {
		Call *call = calls_queue[calls_queue_position];
		unlock_calls_queue();
		if(currTimeS > call->lifecycle.sp_do_destroy_call_at + 10 &&
		   !call->closePcaps() && !call->closeGraphs() &&
		   call->isEmptyChunkBuffersCount()) {
			call->removeFindTables(NULL, false, true);
			sendRtpStreams(call);
			delete call;
			lock_calls_queue();
			calls_queue.erase(calls_queue.begin() + calls_queue_position);
			--calls_queue_size;
			--calls_queue_position;
		} else {
			lock_calls_queue();
		}
		++calls_queue_position;
	}
	unlock_calls_queue();
}
#endif

int
Calltable::cleanup_registers(bool closeAll, u_int32_t packet_time_s) {
 
	if(!packet_time_s && opt_safe_cleanup_calls == 2 && !closeAll) {
		return(0);
	}
	
	if(verbosity && verbosityE > 1) {
		syslog(LOG_NOTICE, "call Calltable::cleanup_registers");
	}
	
	sCleanupRegistersData cr_data;
	cr_data.closeAll = closeAll;
	cr_data.packet_time_s = packet_time_s;
	
	cleanup_registers__begin(&cr_data);
	cleanup_registers__load_all_registers(&cr_data);
	if(!cr_data.allRegisters) {
		return(0);
	}
	cleanup_registers__process_registers(&cr_data);
	cleanup_registers__remove_registers_from_map(&cr_data);
	cleanup_registers__close_registers(&cr_data);
	
	if(closeAll && is_terminating()) {
		extern int terminated_cleanup_registers;
		terminated_cleanup_registers = 1;
		syslog(LOG_NOTICE, "terminated - cleanup registers");
	}
	
	return 0;
}

void Calltable::cleanup_registers__begin(sCleanupRegistersData */*cr_data*/) {
}

void Calltable::cleanup_registers__load_all_registers(sCleanupRegistersData *cr_data) {
	cr_data->allRegistersMax = registers_listMAP.size();
	if(!cr_data->allRegistersMax) {
		return;
	}
	cr_data->allRegistersMax += cr_data->allRegistersMax / 4;
	cr_data->allRegisters = new FILE_LINE(0) Call*[cr_data->allRegistersMax];
	cr_data->allRegistersCount = 0;
	lock_registers_listMAP();
	for(map<string, Call*>::iterator iter = registers_listMAP.begin(); iter != registers_listMAP.end(); iter++) {
		cr_data->allRegisters[cr_data->allRegistersCount++] = iter->second;
		if(cr_data->allRegistersCount >= cr_data->allRegistersMax) break;
	}
	unlock_registers_listMAP();
}

void Calltable::cleanup_registers__process_registers(sCleanupRegistersData *cr_data) {
	u_int64_t currTimeMS = getTimeMS_rdtsc();
	u_int32_t currTimeS = currTimeMS / 1000;
	bool isReadFromFile = is_read_from_file();
	bool usePacketTime = isReadFromFile || opt_safe_cleanup_calls == 2;
	cr_data->closeRegisters = new FILE_LINE(0) Call*[cr_data->allRegistersMax];
	cr_data->closeregistersCount = 0;
	for(unsigned iRegisters = 0; iRegisters < cr_data->allRegistersCount; iRegisters++) {
		Call *reg = cr_data->allRegisters[iRegisters];
		CallBranch *r_branch = reg->branch_main();
		u_int32_t currTimeS_unshift = usePacketTime && cr_data->packet_time_s ?
					       cr_data->packet_time_s :
					       reg->unshiftSystemTime_s(currTimeS);
		if(verbosity > 2) {
			reg->dump();
		}
		if(verbosity && verbosityE > 1) {
			syslog(LOG_NOTICE, "Calltable::cleanup - try callid %s", reg->id.call_id.c_str());
		}
		bool closeReg = false;
		if(cr_data->closeAll || reg->lifecycle.force_close) {
			closeReg = true;
			if(!isReadFromFile) {
				reg->lifecycle.force_terminate = true;
			}
		} else {
			if(reg->timing.destroy_call_at != 0 && reg->timing.destroy_call_at <= currTimeS_unshift) {
				closeReg = true;
			} else if(currTimeS_unshift > reg->get_first_packet_time_s() + absolute_timeout) {
				closeReg = true;
				reg->lifecycle.absolute_timeout_exceeded = true;
			} else if(currTimeS_unshift > reg->get_first_packet_time_s() + 300 &&
				  !r_branch->seenRES18X && !r_branch->seenRES2XX) {
				closeReg = true;
				reg->lifecycle.zombie_timeout_exceeded = true;
			}
			if(!closeReg &&
			   (r_branch->oneway == 1 && currTimeS_unshift > reg->get_last_packet_time_s() + opt_onewaytimeout)) {
				closeReg = true;
				reg->lifecycle.oneway_timeout_exceeded = true;
			}
		}
		if(closeReg) {
			if(opt_safe_cleanup_calls && !opt_quick_save_cdr && !cr_data->closeAll && closeReg) {
				if(!reg->proc.stopProcessing) {
					reg->proc.stopProcessing = true;
					reg->lifecycle.stopProcessingAt_s = currTimeS;
					closeReg = false;
				} else if(currTimeS < reg->lifecycle.stopProcessingAt_s + (opt_safe_cleanup_calls == 2 ? 15 : 5)) {
					closeReg = false;
				}
			}
		}
		if(closeReg) {
			cr_data->closeRegisters[cr_data->closeregistersCount++] = reg;
			reg->setClosed();
		}
	}
	delete [] cr_data->allRegisters;
}

void Calltable::cleanup_registers__remove_registers_from_map(sCleanupRegistersData *cr_data) {
	if(cr_data->closeregistersCount) {
		lock_registers_listMAP();
		for(map<string, Call*>::iterator iter = registers_listMAP.begin(); iter != registers_listMAP.end(); ) {
			if(iter->second->isClosed()) {
				registers_listMAP.erase(iter++);
			} else {
				iter++;
			}
		}
		unlock_registers_listMAP();
	}
}

void Calltable::cleanup_registers__close_registers(sCleanupRegistersData *cr_data) {
	u_int64_t currTimeMS = getTimeMS_rdtsc();
	for(unsigned i = 0; i < cr_data->closeregistersCount; i++) {
		Call *reg = cr_data->closeRegisters[i];
		if(reg->lifecycle.push_register_to_registers_queue) {
			continue;
		}
		CallBranch *r_branch = reg->branch_main();
		if(verbosity && verbosityE > 1) {
			syslog(LOG_NOTICE, "Calltable::cleanup - callid %s", reg->id.call_id.c_str());
		}
		if(opt_enable_diameter) {
			reg->moveDiameterPacketsToPcap();
		}
		// Close RTP dump file ASAP to save file handles
		if(cr_data->closeAll && is_terminating()) {
			reg->getPcap()->close();
			reg->getPcapSip()->close();
		}
		if(cr_data->closeAll) {
			/* we are saving calls because of terminating SIGTERM and we dont know 
			 * if the call ends successfully or not. So we dont want to confuse monitoring
			 * applications which reports unterminated calls so mark this call as sighup */
			reg->lifecycle.sighup = true;
			if(verbosity > 2)
				syslog(LOG_NOTICE, "Set call->sighup\n");
		}
		if(enable_register_engine && !__SYNC_TEST_LOCK(reg->lifecycle.push_register_to_registers_engine)) {
			extern Registers registers;
			if(reg->reg.msgcount <= 1 ||
			   !r_branch->lastSIPresponseNum ||
			   r_branch->lastSIPresponseNum == 401 || r_branch->lastSIPresponseNum == 403 || r_branch->lastSIPresponseNum == 404) {
				reg->reg.regstate = rs_Failed;
			}
			if(reg->reg.regstate != rs_Failed ||
			   !opt_register_timeout_disable_save_failed) {
				registers.add(reg);
			}
			reg->getPcap()->close();
			reg->getPcapSip()->close();
		}
		if(opt_enable_fraud && !cr_data->closeAll) {
			fraudEndCall(reg, reg->unshiftSystemTime_ms(currTimeMS));
		}
		extern u_int64_t counter_registers_clean;
		++counter_registers_clean;
	}
	/* move registers to queue for mysql processing */
	if(enable_register_engine) {
		lock_registers_deletequeue();
		for(unsigned i = 0; i < cr_data->closeregistersCount; i++) {
			Call *reg = cr_data->closeRegisters[i];
			if(reg->lifecycle.push_register_to_registers_queue) {
				if(verbosity && verbosityE > 1) {
					syslog(LOG_NOTICE, "skip already-saved register %s", reg->id.call_id.c_str());
				}
				continue;
			}
			reg->lifecycle.push_register_to_registers_queue = 1;
			registers_deletequeue.push_back(reg);
		}
		unlock_registers_deletequeue();
	} else {
		lock_registers_queue();
		for(unsigned i = 0; i < cr_data->closeregistersCount; i++) {
			Call *reg = cr_data->closeRegisters[i];
			if(reg->lifecycle.push_register_to_registers_queue) {
				if(verbosity && verbosityE > 1) {
					syslog(LOG_NOTICE, "skip already-saved register %s", reg->id.call_id.c_str());
				}
				continue;
			}
			reg->lifecycle.push_register_to_registers_queue = 1;
			registers_queue.push_back(reg);
		}
		unlock_registers_queue();
	}
	delete [] cr_data->closeRegisters;
}

void Calltable::cleanup_registers__end(sCleanupRegistersData */*cr_data*/) {
	if(enable_register_engine) {
		extern Registers registers;
		registers.cleanup(false, 30);
	}
}

int Calltable::cleanup_ss7(bool closeAll, u_int32_t packet_time_s) {
	u_int64_t currTimeMS = getTimeMS_rdtsc();
	u_int32_t currTimeS = currTimeMS / 1000;
	bool isReadFromFile = is_read_from_file();
	lock_process_ss7_listmap();
	lock_ss7_listMAP();
	map<string, Ss7*>::iterator iter;
	for(iter = ss7_listMAP.begin(); iter != ss7_listMAP.end(); ) {
		u_int32_t currTimeS_unshift = isReadFromFile && packet_time_s ?
					       packet_time_s :
					       iter->second->unshiftSystemTime_s(currTimeS);
		if((iter->second->destroy_at_s &&
		    ((iter->second->last_message_type == Ss7::rel || iter->second->last_message_type == Ss7::rlc) && 
		     iter->second->destroy_at_s <= currTimeS_unshift)) || 
		   closeAll ||
		   currTimeS_unshift > TIME_US_TO_S(iter->second->last_time_us) + (opt_ss7timeout ? opt_ss7timeout : absolute_timeout)) {
			iter->second->pushToQueue();
			ss7_listMAP.erase(iter++);
			continue;
		}
		iter++;
	}
	unlock_ss7_listMAP();
	unlock_process_ss7_listmap();
	lock_process_ss7_queue();
	for(unsigned i = 0; i < ss7_queue.size(); i++) {
		if(ss7_queue[i]->pcap.isOpen()) {
			ss7_queue[i]->pcap.close();
		}
	}
	Ss7 *ss7;
	while(ss7_queue.size() &&
	      (ss7 = ss7_queue.front()) &&
	      ss7->pcap.isClose() &&
	      ss7->isEmptyChunkBuffersCount()) {
		ss7->saveToDb();
		delete ss7;
		ss7_queue.pop_front();
	}
	unlock_process_ss7_queue();
	return(0);
}

void Calltable::addSystemCommand(const char *command) {
	if(asyncSystemCommand) {
		asyncSystemCommand->addSystemCommand(command);
	}
}

size_t Calltable::getCountCalls() {
	size_t count = 0;
	for(int passTypeCall = 0; passTypeCall < 2; passTypeCall++) {
		int typeCall = passTypeCall == 0 ? INVITE : MGCP;
		if(typeCall == INVITE) {
			if(opt_call_id_alternative[0]) {
				count += calls_list.size();
			} else {
				count += calls_listMAP.size();
			}
		} else {
			count += calls_by_stream_callid_listMAP.size();
		}
	}
	return(count);
}

void Calltable::cSrvccCalls::cleanup() {
	u_int32_t actTimeS = getTimeS_rdtsc();
	if(actTimeS <= cleanup_last_time_s + cleanup_period_s) {
		return;
	}
	__SYNC_LOCK(_sync_calls);
	for(map<string, sSrvccPostCalls*>::iterator iter = calls.begin(); iter != calls.end(); ) {
		sSrvccPostCalls *post_calls = iter->second;
		while(post_calls->calls.size()) {
			sSrvccPostCall *post_call = post_calls->calls.front();
			if(TIME_US_TO_S(post_call->first_packet_time_us) + absolute_timeout < actTimeS) {
				delete post_call;
				post_calls->calls.pop_front();
			} else {
				break;
			}
		}
		if(post_calls->calls.size()) {
			iter++;
		} else {
			calls.erase(iter++);
			delete post_calls;
		}
	}
	__SYNC_UNLOCK(_sync_calls);
}


void Call::saveregister(struct timeval *currtime) {
	((Calltable*)calltable)->lock_registers_listMAP();
        map<string, Call*>::iterator registerMAPIT = ((Calltable*)calltable)->registers_listMAP.find(id.call_id);
	if(registerMAPIT == ((Calltable*)calltable)->registers_listMAP.end()) {
		syslog(LOG_ERR,"Fatal error REGISTER call_id[%s] not found in registerMAPIT", id.call_id.c_str());
		((Calltable*)calltable)->unlock_registers_listMAP();
		return;
	} else {
		((Calltable*)calltable)->registers_listMAP.erase(registerMAPIT);
	}
	((Calltable*)calltable)->unlock_registers_listMAP();
	extern u_int64_t counter_registers_clean;
	++counter_registers_clean;
	removeFindTables(NULL);
	proc.stopProcessing = true;
	lifecycle.stopProcessingAt_s = getTimeS_rdtsc();
	if(opt_enable_diameter) {
		moveDiameterPacketsToPcap();
	} else {
		this->pcap_dump.all.close();
		this->pcap_dump.sip.close();
	}
	/* move call to queue for mysql processing */
	if(enable_register_engine) {
		extern Registers registers;
		if(!__SYNC_TEST_LOCK(lifecycle.push_register_to_registers_engine)) {
			registers.add(this);
		}
		((Calltable*)calltable)->lock_registers_deletequeue();
		if(lifecycle.push_register_to_registers_queue) {
			if(verbosity && verbosityE > 1) {
				syslog(LOG_NOTICE, "skip already-saved register %s / %i", id.call_id.c_str(), getTypeBase());
			}
		} else {
			lifecycle.push_register_to_registers_queue = 1;
			((Calltable*)calltable)->registers_deletequeue.push_back(this);
		}
		((Calltable*)calltable)->unlock_registers_deletequeue();
	} else {
		((Calltable*)calltable)->lock_registers_queue();
		if(lifecycle.push_register_to_registers_queue) {
			if(verbosity && verbosityE > 1) {
				syslog(LOG_NOTICE, "skip already-saved register %s / %i", id.call_id.c_str(), getTypeBase());
			}
		} else {
			lifecycle.push_register_to_registers_queue = 1;
			((Calltable*)calltable)->registers_queue.push_back(this);
		}
		((Calltable*)calltable)->unlock_registers_queue();
	}
}

void
Call::handle_dtmf(char dtmf, double dtmf_time, vmIP saddr, vmIP daddr, s_dtmf::e_type dtmf_type) {
 
	__SYNC_LOCK_USLEEP(this->dtmf.sync, 50);

	if(enable_save_dtmf_db) {
		s_dtmf q;
		q.dtmf = dtmf;
		q.ts = dtmf_time - TIME_US_TO_SF(first_packet_time_us);
		q.type = dtmf_type;
		q.saddr = saddr;
		q.daddr = daddr;

		//printf("push [%c] [%f] [%f] [%f]\n", q.dtmf, q.ts, dtmf_time, ts2double(first_packet_time, first_packet_usec));
		this->dtmf.history.push_back(q);
	}

	if(opt_norecord_dtmf) {
		if(this->dtmf.flag == 0) { 
			if(dtmf == '*') {
				// received ftmf '*', set flag so if next dtmf will be '0' stop recording
				this->dtmf.flag = 1;
			}
		} else {
			if(dtmf == '0') {
				// we have complete *0 sequence
				stoprecording();
				this->dtmf.flag = 0;
			} else {
				// reset flag because we did not received '0' after '*'
				this->dtmf.flag = 0;
			}       
		}       
	}
	if(opt_silencedtmfseq[0] != '\0') {
		unsigned int dtmfflag2_index = dtmf_type == s_dtmf::sip_info ? 0 : 1;
		const char *dtmf_type_string = "";
		if(sverb.dtmf) {
			dtmf_type_string = dtmf_type == s_dtmf::sip_info ? "sip_info" :
					   dtmf_type == s_dtmf::inband ? "inband" :
					   dtmf_type == s_dtmf::rfc2833 ? "rfc2833" : "";
		}

		if (this->dtmf.flag2[dtmfflag2_index] == 0) {
			if (sverb.dtmf)
				syslog(LOG_NOTICE, "[%s] initial DTMF detected %s ", fbasename, dtmf_type_string);
		} else {
			if (dtmf_time - this->dtmf.last_time > opt_pauserecordingdtmf_timeout) {	//timeout reset flag
				this->dtmf.flag2[dtmfflag2_index] = 0;
				if (sverb.dtmf)
					syslog(LOG_NOTICE, "[%s] DTMF detected %s / Diff from last DTMF: %lf s / possible timeout %i s. Too late, resetting dtmf flag",
					    fbasename, dtmf_type_string, dtmf_time - this->dtmf.last_time, opt_pauserecordingdtmf_timeout);
			} else {
				if (sverb.dtmf)
					syslog(LOG_NOTICE, "[%s] DTMF detected %s / Diff from last DTMF: %lf s.", fbasename, dtmf_type_string, dtmf_time - this->dtmf.last_time);
			}
		}
		this->dtmf.last_time = dtmf_time;

		if(this->dtmf.flag2[dtmfflag2_index] == 0) {
			if(dtmf == opt_silencedtmfseq[this->dtmf.flag2[dtmfflag2_index]]) {
				// received ftmf '*', set flag so if next dtmf will be '0' stop recording
				this->dtmf.flag2[dtmfflag2_index]++;
			}
		} else {
			if(dtmf == opt_silencedtmfseq[this->dtmf.flag2[dtmfflag2_index]]) {
				// we have complete *0 sequence
				if(this->dtmf.flag2[dtmfflag2_index] + 1 == strlen(opt_silencedtmfseq)) {
					if(media.silencerecording == 0) {
						if(sverb.dtmf)
							syslog(LOG_NOTICE, "[%s] pause DTMF sequence detected - pausing recording - %s / %lf s", fbasename, 
							       dtmf_type_string, dtmf_time - TIME_US_TO_SF(this->first_packet_time_us));
						media.silencerecording = 1;
					} else {
						if(sverb.dtmf)
							syslog(LOG_NOTICE, "[%s] pause DTMF sequence detected - unpausing recording - %s / %lf s", fbasename, 
							       dtmf_type_string, dtmf_time - TIME_US_TO_SF(this->first_packet_time_us));
						media.silencerecording = 0;
					}       
					this->dtmf.flag2[dtmfflag2_index] = 0;
				} else {
					this->dtmf.flag2[dtmfflag2_index]++;
				}       
			} else {
				// reset flag 
				this->dtmf.flag2[dtmfflag2_index] = 0;
			}       
		}       
	}
	
	__SYNC_UNLOCK(this->dtmf.sync);
	
}

void
Call::handle_dscp(struct iphdr2 *header_ip, bool iscaller) {
	if(iscaller) {
		this->sip.called_dscp = header_ip->get_tos() >> 2;
		if(sverb.dscp) {
			cout << "called_sipdscp " << (int)(header_ip->get_tos()>>2) << endl;
		}
	} else {
		this->sip.caller_dscp = header_ip->get_tos() >> 2;
		if(sverb.dscp) {
			cout << "caller_sipdscp " << (int)(header_ip->get_tos()>>2) << endl;
		}
	}
}

void
Call::handle_ttl(struct iphdr2 *header_ip) {
	u_int8_t ttl = header_ip->get_ttl();
	if(this->ttl.min < 0 || ttl < this->ttl.min) {
		this->ttl.min = ttl;
	}
	if(this->ttl.max < 0 || ttl > this->ttl.max) {
		this->ttl.max = ttl;
	}
	this->ttl.sum += ttl;
	++this->ttl.count;
}

bool Call::check_is_caller_called(CallBranch *c_branch,
				  const char *call_id, int sip_method, int cseq_method,
				  vmIP saddr, vmIP daddr, 
				  vmIP saddr_first, vmIP daddr_first, u_int8_t first_protocol,
				  vmPort sport, vmPort dport,
				  int *iscaller, int *iscalled, bool enableSetSipcallerdip, bool reverse_direction_by_tag) {
	extern bool opt_reverse_invite_by_tag;
	bool reverse_direction = reverse_direction_by_tag && opt_reverse_invite_by_tag;
	*iscaller = 0;
	bool _iscalled = 0;
	string debug_str_set;
	string debug_str_cmp;
	if(this->typeIsOnly(MESSAGE) || sip_method == MESSAGE || cseq_method == MESSAGE) {
		if(sip_method == MESSAGE) {
			_iscalled = 1;
			debug_str_cmp = string(" / == MSG");
		} else {
			*iscaller = 1;
			debug_str_cmp = string(" / != MSG");
		}
	} else if(this->typeIsOnly(REGISTER)) {
		if(sip_method == REGISTER) {
			_iscalled = 1;
			debug_str_cmp = string(" / == REGISTER");
		} else {
			*iscaller = 1;
			debug_str_cmp = string(" / != REGISTER");
		}
	} else {
		vmIP *sipcallerip;
		vmIP *sipcalledip;
		vmPort *sipcallerport;
		vmPort *sipcalledport;
		if(isSetCallidMergeHeader(true)) {
			if(call_id) {
				sipcallerip = c_branch->map_sipcallerdip[call_id].sipcallerip;
				sipcalledip = c_branch->map_sipcallerdip[call_id].sipcalledip;
				sipcallerport = c_branch->map_sipcallerdip[call_id].sipcallerport;
				sipcalledport = c_branch->map_sipcallerdip[call_id].sipcalledport;
			} else {
				sipcallerip = c_branch->map_sipcallerdip.begin()->second.sipcallerip;
				sipcalledip = c_branch->map_sipcallerdip.begin()->second.sipcalledip;
				sipcallerport = c_branch->map_sipcallerdip.begin()->second.sipcallerport;
				sipcalledport = c_branch->map_sipcallerdip.begin()->second.sipcalledport;
			}
			if(!sipcallerip[0].isSet() && !sipcalledip[0].isSet()) {
				sipcallerip[0] = saddr;
				sipcalledip[0] = daddr;
				c_branch->sipcallerip_encaps = saddr_first;
				c_branch->sipcalledip_encaps = daddr_first;
				c_branch->sipcallerip_encaps_prot = first_protocol;
				c_branch->sipcalledip_encaps_prot = first_protocol;
				sipcallerport[0] = sport;
				sipcalledport[0] = dport;
			}
		} else {
			sipcallerip = c_branch->sipcallerip;
			sipcalledip = c_branch->sipcalledip;
			sipcallerport = c_branch->sipcallerport;
			sipcalledport = c_branch->sipcalledport;
		}
		int i;
		for(i = 0; i < MAX_SIPCALLERDIP; i++) {
			if(enableSetSipcallerdip && i > 0 && !sipcallerip[i].isSet() && saddr.isSet() && daddr.isSet()) {
				if(sip_method == INVITE && !reverse_direction) {
					sipcallerip[i] = saddr;
					sipcalledip[i] = daddr;
					sipcallerport[i] = sport;
					sipcalledport[i] = dport;
					if(sverb.check_is_caller_called) {
						debug_str_set += string(" / set sipcaller/dip[") + intToString(i) + "]: " + 
								 saddr.getString() + ':' + sport.getString() + " -> " +
								 daddr.getString() + ':' + dport.getString();
					}
				} else if(IS_SIP_RES18X(sip_method) || sip_method == RES2XX_INVITE ||
					  (sip_method == INVITE && reverse_direction))  {
					sipcallerip[i] = daddr;
					sipcalledip[i] = saddr;
					sipcallerport[i] = dport;
					sipcalledport[i] = sport;
					if(sverb.check_is_caller_called) {
						debug_str_set += string(" / set sipcaller/dip[") + intToString(i) + "]: " + 
								 daddr.getString() + ':' + dport.getString() + " -> " + 
								 saddr.getString() + ':' + sport.getString();
					}
				}
			}
			if(sipcallerip[i].isSet()) {
				if((use_both_side_for_check_direction() ?
				     sipcallerip[i] == saddr && sipcalledip[i] == daddr : 
				     sipcallerip[i] == saddr) &&
				   (sipcallerip[i] != sipcalledip[i] ||
				    (use_both_side_for_check_direction() ?
				      sipcallerport[i] == sport && sipcalledport[i] == dport :
				      sipcallerport[i] == sport))) {
					// SDP message is coming from the first IP address seen in first INVITE thus incoming stream to ip/port in this 
					// SDP will be stream from called
					_iscalled = 1;
					if(sverb.check_is_caller_called) {
						debug_str_cmp += string(" / cmp sipcallerip[") + intToString(i) + "] " + 
								 (use_both_side_for_check_direction() ?
								   "(sipcaller/dip) " + sipcallerip[i].getString() + ':' + sipcallerport[i].getString() + " -> " +
								   sipcalledip[i].getString() + ':' + sipcalledport[i].getString() +
								   " == " + 
								   "(s/daddr) " + saddr.getString() + ':' + sport.getString() + " -> " + 
								   daddr.getString() + ':' + dport.getString()
								   :
								   "(sipcallerip) " + sipcallerip[i].getString() + ':' + sipcallerport[i].getString() + 
								   " == " + 
								   "(saddr) " + saddr.getString() + ':' + sport.getString());
					}
					break;
				} else {
					// The IP address is different, check if the request matches one of the address from the first invite
					if((use_both_side_for_check_direction() ?
					     sipcallerip[i] == daddr && sipcalledip[i] == saddr :
					     sipcallerip[i] == daddr) &&
					   (sipcallerip[i] != sipcalledip[i] ||
					    (use_both_side_for_check_direction() ?
					      sipcallerport[i] == dport && sipcalledport[i] == sport :
					      sipcallerport[i] == dport))) {
						// SDP message is addressed to caller and announced IP/port in SDP will be from caller. Thus set called = 0;
						*iscaller = 1;
						if(sverb.check_is_caller_called) {
							debug_str_cmp += string(" / cmp sipcallerip[") + intToString(i) + "] " + 
									 (use_both_side_for_check_direction() ?
									   "(sipcaller/dip) " + sipcallerip[i].getString() + ':' + sipcallerport[i].getString() + " -> " +
									   sipcalledip[i].getString() + ':' + sipcalledport[i].getString() +
									   " == " + 
									   "(d/saddr) " + daddr.getString() + ':' + dport.getString() + " -> " + 
									   saddr.getString() + ':' + sport.getString()
									   :
									   "(sipcallerip) " + sipcallerip[i].getString() + ':' + sipcallerport[i].getString() + 
									   " == " + 
									   "(daddr) " + daddr.getString() + ':' + dport.getString());
						}
						break;
					}
				}
			} else {
				break;
			}
		}
		if(i == MAX_SIPCALLERDIP && !*iscaller && !_iscalled) {
			*iscaller = 1;
			if(sverb.check_is_caller_called) {
				debug_str_cmp += " / last set";
			}
		}
	}
	if(sverb.check_is_caller_called) {
		cout << "check_is_caller_called: " 
		     << "call_id: " << call_id  << " "
		     << "sip_method: " << sip_method << " "
		     << saddr.getString() << " -> " << daddr.getString()
		     << " = " << (*iscaller ? "CALLER" : (_iscalled ? "CALLED" : "UNDEFINED"))
		     << debug_str_set
		     << debug_str_cmp
		     << endl;
		
	}
	if(*iscaller || _iscalled) {
		if(iscalled) {
			*iscalled = _iscalled;
		}
		return(true);
	} else {
		*iscaller = -1;
		if(iscalled) {
			*iscalled = -1;
		}
		return(false);
	}
}

bool Call::is_sipcaller(CallBranch *c_branch, vmIP saddr, vmPort sport, vmIP daddr, vmPort dport) {
	vmIP *sipcallerip;
	vmIP *sipcalledip;
	vmPort *sipcallerport;
	vmPort *sipcalledport;
	if(isSetCallidMergeHeader(true)) {
		sipcallerip = c_branch->map_sipcallerdip.begin()->second.sipcallerip;
		sipcalledip = c_branch->map_sipcallerdip.begin()->second.sipcalledip;
		sipcallerport = c_branch->map_sipcallerdip.begin()->second.sipcallerport;
		sipcalledport = c_branch->map_sipcallerdip.begin()->second.sipcalledport;
	} else {
		sipcallerip = c_branch->sipcallerip;
		sipcalledip = c_branch->sipcalledip;
		sipcallerport = c_branch->sipcallerport;
		sipcalledport = c_branch->sipcalledport;
	}
	for(int i = 0; i < MAX_SIPCALLERDIP; i++) {
		if((use_both_side_for_check_direction() && daddr.isSet() ?
		     saddr == sipcallerip[i] && daddr == sipcalledip[i] :
		     saddr == sipcallerip[i]) &&
		   (sipcallerip[i] != sipcalledip[i] ||
		    (use_both_side_for_check_direction() && dport.isSet() ?
		      sport == sipcallerport[i] && dport == sipcalledport[i] :
		      sport == sipcallerport[i]))) {
			return(true);
		}
	}
	return(false);
}

bool Call::is_sipcalled(CallBranch *c_branch, vmIP daddr, vmPort dport, vmIP saddr, vmPort sport) {
	vmIP *sipcallerip;
	vmIP *sipcalledip;
	vmPort *sipcallerport;
	vmPort *sipcalledport;
	if(isSetCallidMergeHeader(true)) {
		sipcallerip = c_branch->map_sipcallerdip.begin()->second.sipcallerip;
		sipcalledip = c_branch->map_sipcallerdip.begin()->second.sipcalledip;
		sipcallerport = c_branch->map_sipcallerdip.begin()->second.sipcallerport;
		sipcalledport = c_branch->map_sipcallerdip.begin()->second.sipcalledport;
	} else {
		sipcallerip = c_branch->sipcallerip;
		sipcalledip = c_branch->sipcalledip;
		sipcallerport = c_branch->sipcallerport;
		sipcalledport = c_branch->sipcalledport;
	}
	for(int i = 0; i < MAX_SIPCALLERDIP; i++) {
		if((use_both_side_for_check_direction() && saddr.isSet() ?
		     daddr == sipcalledip[i] && saddr == sipcallerip[i] :
		     daddr == sipcalledip[i]) &&
		   (sipcallerip[i] != sipcalledip[i] ||
		    (use_both_side_for_check_direction() && sport.isSet() ?
		      dport == sipcalledport[i] && sport == sipcallerport[i] :
		      dport == sipcalledport[i]))) {
			return(true);
		}
	}
	return(false);
}

Call::eMoMtLegFlag Call::momt_get() {
	if(opt_mo_mt_identification_prefix.size()) {
		bool mt = false;
		for(unsigned i = 0; i < opt_mo_mt_identification_prefix.size(); i++) {
			if(!strncasecmp(id.call_id.c_str(), opt_mo_mt_identification_prefix[i].c_str(), opt_mo_mt_identification_prefix[i].length())) {
				mt = true;
				break;
			}
		}
		return(mt ? _momt_mt : _momt_mo);
	}
	return(_momt_na);
}

void Call::srvcc_check_post(CallBranch *c_branch) {
	if(!srvcc_set || !srvcc_numbers) {
		return;
	}
	if(srvcc_numbers->check(get_called(c_branch))) {
		merge.srvcc_flag = _srvcc_post;
		calltable->srvcc_calls.set(c_branch->caller.c_str(), id.call_id.c_str(), first_packet_time_us);
	}
}

void Call::srvcc_check_pre(CallBranch *c_branch) {
	if(!srvcc_set || !opt_srvcc_correlation || merge.srvcc_flag == _srvcc_post) {
		return;
	}
	u_int64_t last_time_us = get_last_time_us();
	eMoMtLegFlag momt_leg = momt_get();
	string call_id;
	if(momt_leg == _momt_na || momt_leg == _momt_mo) {
		call_id = calltable->srvcc_calls.get(c_branch->caller.c_str(), first_packet_time_us, last_time_us);
	}
	if(call_id.empty() &&
	   (momt_leg == _momt_na || momt_leg == _momt_mt)) {
		call_id = calltable->srvcc_calls.get(get_called(c_branch), first_packet_time_us, last_time_us);
	}
	if(!call_id.empty()) {
		merge.srvcc_flag = _srvcc_pre;
		merge.srvcc_call_id = call_id;
	}
}

string Call::get_rtp_streams_info_json() {
	string rslt = "[";
	#if not EXPERIMENTAL_LITE_RTP_MOD
	unsigned counter = 0;
	for(int i = 0; i < min(rtp.ssrc_n, MAX_SSRC_PER_CALL_FIX); i++) {
		RTP *rtp = this->rtp.fix[i];
		if(rtp) {
			if(counter) {
				rslt += ",";
			}
			rslt += rtp->getJson();
			++counter;
		}
	}
	#endif
	rslt += "]";
	return(rslt);
}

void Call::dtls_keys_add(cDtlsLink::sSrtpKeys* keys_item) {
	dtls_keys_lock();
	bool exists = false;
	for(vector<cDtlsLink::sSrtpKeys*>::iterator iter = dtls.keys.begin(); iter != dtls.keys.end(); iter++) {
		if(*(*iter) == *keys_item) {
			exists = true;
			break;
		}
	}
	if(!exists) {
		cDtlsLink::sSrtpKeys* keys_new = new FILE_LINE(0) cDtlsLink::sSrtpKeys(*keys_item);
		dtls.keys.push_back(keys_new);
	}
	dtls_keys_unlock();
}

unsigned Call::dtls_keys_count() {
	unsigned count;
	dtls_keys_lock();
	count = dtls.keys.size();
	dtls_keys_unlock();
	return(count);
}

cDtlsLink::sSrtpKeys* Call::dtls_keys_get(unsigned index) {
	cDtlsLink::sSrtpKeys *rslt = NULL;
	dtls_keys_lock();
	if(index < dtls.keys.size()) {
		rslt = dtls.keys[index];
	}
	dtls_keys_unlock();
	return(rslt);
}

void Call::dtls_keys_clear() {
	dtls_keys_lock();
	for(vector<cDtlsLink::sSrtpKeys*>::iterator iter = dtls.keys.begin(); iter != dtls.keys.end(); iter++) {
		cDtlsLink::sSrtpKeys* keys_item = *iter;
		delete keys_item;
	}
	dtls.keys.clear();
	dtls_keys_unlock();
}

void Call::dtls_keys_lock() {
	__SYNC_LOCK(dtls.keys_sync);
}

void Call::dtls_keys_unlock() {
	__SYNC_UNLOCK(dtls.keys_sync);
}

void Call::setDiameterFromSip(const char *from_sip) {
	extern bool opt_diameter_ignore_domain;
	if(opt_diameter_ignore_domain) {
		char *pointerToDomainSeparator = (char*)strchr(from_sip, '@');
		if(pointerToDomainSeparator && pointerToDomainSeparator > from_sip) {
			*pointerToDomainSeparator = 0;
		}
	}
	extern bool opt_diameter_ignore_prefix;
	if(opt_diameter_ignore_prefix) {
		char *pointerToPrefixSeparator = (char*)strchr(from_sip, ':');
		if(pointerToPrefixSeparator && *(pointerToPrefixSeparator + 1)) {
			from_sip = pointerToPrefixSeparator + 1;
		}
	}
	extern bool opt_diameter_ignore_leading_plus;
	if(opt_diameter_ignore_leading_plus && *from_sip == '+') {
		from_sip += 1;
	}
	calltable->lock_calls_diameter_from_sip_listMAP();
	diameter.from_sip[from_sip] = true;
	calltable->calls_diameter_from_sip_listMAP[from_sip] = this;
	calltable->unlock_calls_diameter_from_sip_listMAP();
}

void Call::setDiameterToSip(const char *to_sip) {
	extern bool opt_diameter_ignore_domain;
	if(opt_diameter_ignore_domain) {
		char *pointerToDomainSeparator = (char*)strchr(to_sip, '@');
		if(pointerToDomainSeparator && pointerToDomainSeparator > to_sip) {
			*pointerToDomainSeparator = 0;
		}
	}
	extern bool opt_diameter_ignore_prefix;
	if(opt_diameter_ignore_prefix) {
		char *pointerToPrefixSeparator = (char*)strchr(to_sip, ':');
		if(pointerToPrefixSeparator && *(pointerToPrefixSeparator + 1)) {
			to_sip = pointerToPrefixSeparator + 1;
		}
	}
	extern bool opt_diameter_ignore_leading_plus;
	if(opt_diameter_ignore_leading_plus && *to_sip == '+') {
		to_sip += 1;
	}
	calltable->lock_calls_diameter_to_sip_listMAP();
	diameter.to_sip[to_sip] = true;
	calltable->calls_diameter_to_sip_listMAP[to_sip] = this;
	calltable->unlock_calls_diameter_to_sip_listMAP();
}

void Call::setDiameterCallid(const char *callid) {
	extern string opt_diameter_callid_strip_regex;
	string callid_normalized;
	if(!opt_diameter_callid_strip_regex.empty()) {
		callid_normalized = reg_strip(callid, opt_diameter_callid_strip_regex.c_str(), __FILE__, __LINE__);
		callid = callid_normalized.c_str();
	}
	if(!*callid) {
		return;
	}
	calltable->lock_calls_diameter_callid_listMAP();
	diameter.callid[callid] = true;
	calltable->calls_diameter_callid_listMAP[callid] = this;
	calltable->unlock_calls_diameter_callid_listMAP();
}

void Call::getDiameterFromSip(list<string> *from_sip) {
	for(map<string, bool>::iterator iter = diameter.from_sip.begin(); iter != diameter.from_sip.end(); iter++) {
		from_sip->push_back(iter->first);
	}
}

void Call::getDiameterToSip(list<string> *to_sip) {
	for(map<string, bool>::iterator iter = diameter.to_sip.begin(); iter != diameter.to_sip.end(); iter++) {
		to_sip->push_back(iter->first);
	}
}

void Call::getDiameterCallid(list<string> *callid) {
	for(map<string, bool>::iterator iter = diameter.callid.begin(); iter != diameter.callid.end(); iter++) {
		callid->push_back(iter->first);
	}
}

void Call::clearDiameterFromSip() {
	calltable->lock_calls_diameter_from_sip_listMAP();
	for(map<string, bool>::iterator iter = diameter.from_sip.begin(); iter != diameter.from_sip.end(); iter++) {
		map<string, Call*>::iterator iter_c = calltable->calls_diameter_from_sip_listMAP.find(iter->first);
		if(iter_c != calltable->calls_diameter_from_sip_listMAP.end()) {
			calltable->calls_diameter_from_sip_listMAP.erase(iter_c);
		}
	}
	calltable->unlock_calls_diameter_from_sip_listMAP();
}

void Call::clearDiameterToSip() {
	calltable->lock_calls_diameter_to_sip_listMAP();
	for(map<string, bool>::iterator iter = diameter.to_sip.begin(); iter != diameter.to_sip.end(); iter++) {
		map<string, Call*>::iterator iter_c = calltable->calls_diameter_to_sip_listMAP.find(iter->first);
		if(iter_c != calltable->calls_diameter_to_sip_listMAP.end()) {
			calltable->calls_diameter_to_sip_listMAP.erase(iter_c);
		}
	}
	calltable->unlock_calls_diameter_to_sip_listMAP();
}

void Call::clearDiameterCallid() {
	calltable->lock_calls_diameter_callid_listMAP();
	for(map<string, bool>::iterator iter = diameter.callid.begin(); iter != diameter.callid.end(); iter++) {
		map<string, Call*>::iterator iter_c = calltable->calls_diameter_callid_listMAP.find(iter->first);
		if(iter_c != calltable->calls_diameter_callid_listMAP.end()) {
			calltable->calls_diameter_callid_listMAP.erase(iter_c);
		}
	}
	calltable->unlock_calls_diameter_callid_listMAP();
}

void Call::moveDiameterPacketsToPcap(bool enableSave) {
	bool use_retrieve_from_sip = false;
	bool use_retrieve_to_sip = false;
	bool use_retrieve_callid = false;
	string retrieve_from_sip_hbh_str;
	string retrieve_to_sip_hbh_str;
	string retrieve_callid_hbh_str;
	list<string> from_sip;
	getDiameterFromSip(&from_sip);
	if(from_sip.size()) {
		extern cDiameterPacketStack diameter_packet_stack;
		cDiameterPacketStack::cQueuePackets packets;
		if(diameter_packet_stack.retrieve_from_sip(&from_sip, &packets, first_packet_time_us, get_last_packet_time_us()) && packets.packets.size()) {
			if(sverb.diameter_assign) {
				retrieve_from_sip_hbh_str = packets.hbh_str();
			}
			for(list<cDiameterPacketStack::sPacket>::iterator iter = packets.packets.begin(); iter != packets.packets.end(); iter++) {
				if(enableSave) {
					packet_s_process *packetS = (packet_s_process*)iter->packet;
					save_packet(this, packetS, _t_packet_diameter);
				}
			}
			packets.destroy_packets();
			use_retrieve_from_sip = true;
		}
	}
	list<string> to_sip;
	getDiameterToSip(&to_sip);
	if(to_sip.size()) {
		extern cDiameterPacketStack diameter_packet_stack;
		cDiameterPacketStack::cQueuePackets packets;
		if(diameter_packet_stack.retrieve_to_sip(&to_sip, &packets, first_packet_time_us, get_last_packet_time_us()) && packets.packets.size()) {
			if(sverb.diameter_assign) {
				retrieve_to_sip_hbh_str = packets.hbh_str();
			}
			for(list<cDiameterPacketStack::sPacket>::iterator iter = packets.packets.begin(); iter != packets.packets.end(); iter++) {
				if(enableSave) {
					packet_s_process *packetS = (packet_s_process*)iter->packet;
					save_packet(this, packetS, _t_packet_diameter);
				}
			}
			packets.destroy_packets();
			use_retrieve_to_sip = true;
		}
	}
	list<string> callid;
	getDiameterCallid(&callid);
	if(callid.size()) {
		extern cDiameterPacketStack diameter_packet_stack;
		cDiameterPacketStack::cQueuePackets packets;
		if(diameter_packet_stack.retrieve_callid(&callid, &packets, first_packet_time_us, get_last_packet_time_us()) && packets.packets.size()) {
			if(sverb.diameter_assign) {
				retrieve_callid_hbh_str = packets.hbh_str();
			}
			for(list<cDiameterPacketStack::sPacket>::iterator iter = packets.packets.begin(); iter != packets.packets.end(); iter++) {
				if(enableSave) {
					packet_s_process *packetS = (packet_s_process*)iter->packet;
					save_packet(this, packetS, _t_packet_diameter);
				}
			}
			packets.destroy_packets();
			use_retrieve_callid = true;
		}
	}
	clearDiameterFromSip();
	clearDiameterToSip();
	clearDiameterCallid();
	if(sverb.diameter_assign &&
	   (use_retrieve_from_sip || use_retrieve_to_sip || use_retrieve_callid)) {
		cout << "diameters in call " << id.call_id << " "
		     << (use_retrieve_from_sip ? "FROM " + retrieve_from_sip_hbh_str + " " : "")
		     << (use_retrieve_to_sip ? "TO " + retrieve_to_sip_hbh_str + " " : "")
		     << (use_retrieve_callid ? "CALLID " + retrieve_callid_hbh_str + " " : "")
		     << endl;
	}
}

void Call::addPrematureResponse(packet_s_process *packetS, sCseq cseq) {
	if(!sip_aux.premature_responses) {
		sip_aux.premature_responses = new FILE_LINE(0) list<sPrematureResponse>;
	}
	sPrematureResponse item;
	item.cseq = cseq;
	item.packet = packetS->clone();
	item.packet->call = this;
	sip_aux.premature_responses->push_back(item);
}

void Call::processPrematureResponses(bool batch_process, sCseq cseq, const packet_s_process *src_packet) {
	if(sip_aux.premature_responses) {
		extern void process_packet_sip_call(packet_s_process *packetS, bool batch_process);
		for(list<sPrematureResponse>::iterator iter = sip_aux.premature_responses->begin(); iter != sip_aux.premature_responses->end(); ) {
			if(iter->cseq == cseq) {
				if(src_packet && src_packet->sip_rtp_sync_seq) {
					iter->packet->clone_sip_rtp_sync_from(src_packet);
				}
				process_packet_sip_call(iter->packet, batch_process);
				PACKET_S_PROCESS_DESTROY(&iter->packet);
				iter = sip_aux.premature_responses->erase(iter);
			} else {
				++iter;
			}
		}
		if(sip_aux.premature_responses->empty()) {
			delete sip_aux.premature_responses;
			sip_aux.premature_responses = NULL;
		}
	}
}

void Call::processPrematureRegisterResponses(sCseq cseq) {
	if(sip_aux.premature_responses) {
		extern void process_packet_sip_register(packet_s_process *packetS);
		for(list<sPrematureResponse>::iterator iter = sip_aux.premature_responses->begin(); iter != sip_aux.premature_responses->end(); ) {
			if(iter->cseq == cseq) {
				process_packet_sip_register(iter->packet);
				PACKET_S_PROCESS_DESTROY(&iter->packet);
				iter = sip_aux.premature_responses->erase(iter);
			} else {
				++iter;
			}
		}
		if(sip_aux.premature_responses->empty()) {
			delete sip_aux.premature_responses;
			sip_aux.premature_responses = NULL;
		}
	}
}

bool Call::addPrematureResponseByFromTag(packet_s_process *packetS, const char *from_tag) {
	if(!sip_aux.premature_responses_by_from_tag) {
		sip_aux.premature_responses_by_from_tag = new FILE_LINE(0) list<sPrematureResponseByFromTag>;
	} else if(sip_aux.premature_responses_by_from_tag->size() >= 10) {
		return(false);
	}
	sPrematureResponseByFromTag item;
	item.from_tag = from_tag;
	item.packet = packetS->clone();
	item.packet->call = this;
	sip_aux.premature_responses_by_from_tag->push_back(item);
	return(true);
}

void Call::processPrematureResponsesByFromTag(bool batch_process, const char *from_tag, const packet_s_process *src_packet) {
	if(sip_aux.premature_responses_by_from_tag) {
		extern void process_packet_sip_call(packet_s_process *packetS, bool batch_process);
		list<sPrematureResponseByFromTag> items;
		for(list<sPrematureResponseByFromTag>::iterator iter = sip_aux.premature_responses_by_from_tag->begin(); iter != sip_aux.premature_responses_by_from_tag->end(); ) {
			if(iter->from_tag == from_tag) {
				items.push_back(*iter);
				iter = sip_aux.premature_responses_by_from_tag->erase(iter);
			} else {
				++iter;
			}
		}
		if(sip_aux.premature_responses_by_from_tag->empty()) {
			delete sip_aux.premature_responses_by_from_tag;
			sip_aux.premature_responses_by_from_tag = NULL;
		}
		for(list<sPrematureResponseByFromTag>::iterator iter = items.begin(); iter != items.end(); iter++) {
			if(src_packet && src_packet->sip_rtp_sync_seq) {
				iter->packet->clone_sip_rtp_sync_from(src_packet);
			}
			process_packet_sip_call(iter->packet, batch_process);
			PACKET_S_PROCESS_DESTROY(&iter->packet);
		}
	}
}

void Call::clearPrematureResponses() {
	if(sip_aux.premature_responses) {
		for(list<sPrematureResponse>::iterator iter = sip_aux.premature_responses->begin(); iter != sip_aux.premature_responses->end(); iter++) {
			PACKET_S_PROCESS_DESTROY(&iter->packet);
		}
		delete sip_aux.premature_responses;
		sip_aux.premature_responses = NULL;
	}
	if(sip_aux.premature_responses_by_from_tag) {
		for(list<sPrematureResponseByFromTag>::iterator iter = sip_aux.premature_responses_by_from_tag->begin(); iter != sip_aux.premature_responses_by_from_tag->end(); iter++) {
			PACKET_S_PROCESS_DESTROY(&iter->packet);
		}
		delete sip_aux.premature_responses_by_from_tag;
		sip_aux.premature_responses_by_from_tag = NULL;
	}
}

void Call::addTextData(eTextDataType type, u_int64_t time, vmIP ip_src, vmIP ip_dst, vmPort port_src, vmPort port_dst, const char *log) {
	sTextDataItem *item = new FILE_LINE(0) sTextDataItem;
	item->type = type;
	item->time = time;
	item->src.ip = ip_src;
	item->src.port = port_src;
	item->dst.ip = ip_dst;
	item->dst.port = port_dst;
	item->log = log;
	txt_store.data.push_back(item);
}


string CustomHeaders::sCustomHeaderData::dump(const char *prefix) {
	ostringstream outStr;
	outStr << prefix << "specialType: " << specialType << endl
	       << prefix << "header: " << implode(header, "; ") << endl
	       << prefix << "header_find: " << implode(header_find, "; ") << endl
	       << prefix << "doNotAddColon: " << doNotAddColon << endl
	       << prefix << "db_id: " << db_id << endl
	       << prefix << "leftBorder: " << leftBorder << endl
	       << prefix << "rightBorder: " << rightBorder << endl
	       << prefix << "regularExpression: " << regularExpression << endl
	       << prefix << "screenPopupField: " << screenPopupField << endl
	       << prefix << "reqRespDirection: " << reqRespDirection << endl
	       << prefix << "selectOccurrence: " << selectOccurrence << endl
	       << prefix << "nthOccurrence: " << nthOccurrence << endl
	       << prefix << "cseqMethod: " << implode(cseqMethod, "q ") << endl;
	string sipResponseCodeInfoImpl;
	for(std::vector<pair<int, int> >::iterator iter = sipResponseCodeInfo.begin(); iter != sipResponseCodeInfo.end(); iter++) {
		if(!sipResponseCodeInfoImpl.empty()) {
			sipResponseCodeInfoImpl += "; ";
		}
		sipResponseCodeInfoImpl += intToString(iter->first) + ":" + intToString(iter->second);
	}
	outStr << prefix << "sipResponseCodeInfoImpl: " << sipResponseCodeInfoImpl << endl;
	return(outStr.str());
}

void CustomHeaders::sCH_ContentData::addContent(sCH_ContentDataItem *content, u_int64_t time_us) {
	if(selectOccurrence == so_nth_value) {
		timecontent[time_us] = *content;
	} else if(selectOccurrence == so_last_value) {
		if(!content_time || time_us > content_time) {
			this->content = *content;
			content_time = time_us;
		}
	} else {
		if(!content_time || time_us < content_time) {
			this->content = *content;
			content_time = time_us;
		}
	}
}

CustomHeaders::sCH_ContentDataItem CustomHeaders::sCH_ContentData::getContent() {
	sCH_ContentDataItem rslt;
	if(selectOccurrence == so_nth_value) {
		if(nthOccurrence > 0) {
			unsigned i = 0;
			for(map<u_int64_t, sCH_ContentDataItem>::iterator iter =  timecontent.begin(); iter != timecontent.end(); iter++) {
				++i;
				if(i == (unsigned)nthOccurrence) {
					rslt = iter->second;
					break;
				}
			}
		}
	} else {
		rslt = content;
	}
	return(rslt);
}

bool CustomHeaders::sCH_ContentData::isSet() {
	return(selectOccurrence == so_nth_value ?
		timecontent.size() > 0 :
		content_time > 0);
}

CustomHeaders::sCH_Content::~sCH_Content() {
	for(map<sCH_index, sCH_ContentData*>::iterator iter = data.begin(); iter != data.end(); iter++) {
		delete iter->second;
	}
}

void CustomHeaders::sCH_Content::addContent(int i1, int i2, sCH_ContentDataItem *content, u_int64_t time_us, eSelectOccurrence selectOccurrence, int nthOccurrence) {
	sCH_index index(i1, i2);
	map<sCH_index, sCH_ContentData*>::iterator iter = data.find(index);
	sCH_ContentData *contentData;
	if(iter != data.end()) {
		contentData = iter->second;
	} else {
		contentData = new FILE_LINE(0) sCH_ContentData;
		contentData->content_time = 0;
		contentData->selectOccurrence = selectOccurrence;
		contentData->nthOccurrence = nthOccurrence;
		data[index] = contentData;
	}
	contentData->addContent(content, time_us);
}

CustomHeaders::sCH_ContentDataItem CustomHeaders::sCH_Content::getContent(int i1, int i2) {
	sCH_ContentDataItem rslt;
	sCH_index index(i1, i2);
	map<sCH_index, sCH_ContentData*>::iterator iter = data.find(index);
	if(iter != data.end()) {
		rslt = iter->second->getContent();
	}
	return(rslt);
}

void CustomHeaders::sCH_Content::incParseCounter(int i1, int i2) {
	sCH_index index(i1, i2);
	++parse_counter[index];
}

unsigned CustomHeaders::sCH_Content::getParseCounter(int i1, int i2) {
	sCH_index index(i1, i2);
	map<sCH_index, unsigned>::iterator iter = parse_counter.find(index);
	if(iter != parse_counter.end()) {
		return(iter->second);
	}
	return(0);
}

CustomHeaders::CustomHeaders(eType type, SqlDb *sqlDb) {
	this->type = type;
	switch(type) {
	case cdr:
		this->configTable = "cdr_custom_headers"; 
		this->mainTable = "cdr";
		this->nextTablePrefix = "cdr_next_";
		this->fixedTable = "cdr_next";
		this->relIdColumn = "cdr_ID";
		this->relTimeColumn = "calldate";
		break;
	case message:
		this->configTable = "message_custom_headers"; 
		this->mainTable = "message";
		this->nextTablePrefix = "message_next_";
		this->fixedTable = "message";
		this->relIdColumn = "message_ID";
		this->relTimeColumn = "calldate";
		break;
	case sip_msg:
		this->configTable = "sip_msg_custom_headers";
		this->mainTable = "sip_msg";
		this->nextTablePrefix = "sip_msg_next_";
		this->fixedTable = "";
		this->relIdColumn = "sip_msg_ID";
		this->relTimeColumn = "time";
		break;
	}
	this->loadTime = 0;
	this->lastTimeSaveUseInfo = 0;
	this->_sync_refresh = 0;
	this->load(sqlDb);
}

void CustomHeaders::load(SqlDb *sqlDb, bool enableCreatePartitions) {
	if(sverb.disable_custom_headers) {
		clear();
		return;
	}
	map<sCH_index, sCustomHeaderData> custom_headers_new;
	list<string> allNextTables_new;
	bool _createSqlObject = false;
	if(!sqlDb) {
		sqlDb = createSqlObject();
		_createSqlObject = true;
	}
	bool existsConfigTable = false;
	if(sqlDb->existsTable(this->configTable)) {
		existsConfigTable = true;
		if(sqlDb->existsColumn(this->configTable, "state")) {
			sqlDb->query("SELECT * FROM " + this->configTable + " \
				      where state is null or state='active'");
			list<sCustomHeaderDataPlus> customHeaderData;
			SqlDb_rows rows;
			sqlDb->fetchRows(&rows);
			SqlDb_row row;
			while((row = rows.fetchRow())) {
				sCustomHeaderDataPlus ch_data;
				string specialType = row["special_type"];
				ch_data.specialType = specialType == "max_length_sip_data" ? max_length_sip_data :
						      specialType == "max_length_sip_packet" ? max_length_sip_packet :
						      specialType == "gsm_dcs" ? gsm_dcs :
						      specialType == "gsm_voicemail" ? gsm_voicemail : 
						      specialType == "digest_username" ? digest_username : st_na;
				ch_data.db_id = atoi(row["id"].c_str());
				ch_data.type = row.getIndexField("type") < 0 || row.isNull("type") ? "fixed" : row["type"];
				if(ch_data.specialType == st_na) {
					ch_data.header = split(row["header_field"].c_str(), split("\n|\r", '|'), true);
				}
				ch_data.doNotAddColon = atoi(row["do_not_add_colon"].c_str());
				ch_data.header_find = ch_data.header;
				if(!ch_data.doNotAddColon) {
					ch_data.setHeaderFindSuffix();
				}
				ch_data.name = row["name"];
				ch_data.leftBorder = row["left_border"];
				ch_data.rightBorder = row["right_border"];
				ch_data.regularExpression = row["regular_expression"];
				if(!ch_data.regularExpression.empty() && reg_pattern_contain_subresult(ch_data.regularExpression.c_str())) {
					size_t posSeparatorReplacePattern = ch_data.regularExpression.find("=>");
					if(posSeparatorReplacePattern != string::npos) {
						string replacePattern = ch_data.regularExpression.substr(posSeparatorReplacePattern + 2);
						if(reg_match(replacePattern.c_str(), "\\$[0-9]")) {
							ch_data.regularExpression = ch_data.regularExpression.substr(0, posSeparatorReplacePattern);
							ch_data.regularExpressionReplacePattern = replacePattern;
						}
					}
				}
				ch_data.screenPopupField = atoi(row["screen_popup_field"].c_str());
				ch_data.reqRespDirection = row["direction"] == "request" ? dir_request :
							   row["direction"] == "response" ? dir_response :
							   row["direction"] == "both" ? dir_both : dir_na;
				ch_data.selectOccurrence = (eSelectOccurrence)atoi(row["select_occurrence"].c_str());
				if(ch_data.selectOccurrence == so_sensor_setting) {
					ch_data.selectOccurrence = opt_custom_headers_last_value ?
								   so_last_value :
								   so_first_value;
				}
				ch_data.nthOccurrence = atoi(row["nth_occurrence"].c_str());
				ch_data.allowMissingHeader = atoi(row["allow_missing_header"].c_str());
				ch_data.cseqMethod = split2int(row["cseq_method"], ',');
				std::vector<int> tmpvect = split2int(row["sip_response_code"], split(",|;| |", "|"), true);
				if (!tmpvect.empty()) {
					ch_data.sipResponseCodeInfo = getResponseCodeSizes(tmpvect);
				}
				ch_data.dynamic_table = atoi(row["dynamic_table"].c_str());
				ch_data.dynamic_column = atoi(row["dynamic_column"].c_str());
				customHeaderData.push_back(ch_data);
			}
			int fixed_column_index = 0;
			for(list<sCustomHeaderDataPlus>::iterator iter = customHeaderData.begin(); iter != customHeaderData.end(); iter++) {
				if(iter->type == "fixed") {
					if(!this->fixedTable.empty()) {
						if(sqlDb->existsColumn(this->fixedTable, "custom_header__" + iter->first_header())) {
							custom_headers_new[sCH_index(0, fixed_column_index++)] = *iter;
						}
					}
				} else {
					custom_headers_new[sCH_index(iter->dynamic_table, iter->dynamic_column)] = *iter;
				}
			}
			set<int> addedTables;
			for(map<sCH_index, sCustomHeaderData>::iterator iter = custom_headers_new.begin(); iter != custom_headers_new.end(); iter++) {
				if(iter->first.i1 && addedTables.find(iter->first.i1) == addedTables.end()) {
					char nextTable[100];
					snprintf(nextTable, sizeof(nextTable), "%s%i", this->nextTablePrefix.c_str(), iter->first.i1);
					allNextTables_new.push_back(nextTable);
					addedTables.insert(iter->first.i1);
				}
			}
		}
	}
	extern vector<dstring> opt_custom_headers_cdr;
	extern vector<dstring> opt_custom_headers_message;
	extern vector<dstring> opt_custom_headers_sip_msg;
	vector<dstring> *_customHeaders = type == cdr ? &opt_custom_headers_cdr : 
					  type == message ? &opt_custom_headers_message :
					  type == sip_msg ? &opt_custom_headers_sip_msg : NULL;
	for(vector<dstring>::iterator iter = _customHeaders->begin(); iter != _customHeaders->end(); iter++) {
		SqlDb_row row;
		if(existsConfigTable) {
			sqlDb->query("SELECT * FROM " + this->configTable + " \
				      where header_field = '" + (*iter)[0] + "'");
			row = sqlDb->fetchRow();
		}
		if(!existsConfigTable ||
		   !row || row.getIndexField("state") < 0 || row["state"] != "delete") {
			sCustomHeaderData ch_data;
			ch_data.header.push_back((*iter)[0]);
			ch_data.header_find = ch_data.header;
			ch_data.setHeaderFindSuffix();
			bool exists = false;
			int max_fixed_index = -1;
			for(map<sCH_index, sCustomHeaderData>::iterator it = custom_headers_new.begin(); it != custom_headers_new.end() && !exists; it++) {
				if(it->first.i1 == 0) {
					if(it->first.i2 > max_fixed_index) {
						max_fixed_index = it->first.i2;
					}
					for(unsigned j = 0; j < it->second.header.size() && !exists; j++) {
						if(!strcasecmp(it->second.header[j].c_str(), ch_data.first_header().c_str())) {
							exists = true;
							break;
						}
					}
				}
			}
			if(!exists) {
				custom_headers_new[sCH_index(0, max_fixed_index + 1)] = ch_data;
			}
		}
	}
	if(enableCreatePartitions) {
		this->createTablesIfNotExists(sqlDb, true, &allNextTables_new);
		extern bool opt_disable_partition_operations;
		extern bool opt_disable_partition_operations_create;
		if(!opt_disable_partition_operations && !opt_disable_partition_operations_create && !is_client()) {
			sqlDb->setIgnoreErrorCode(ER_SAME_NAME_PARTITION);
			sqlDb->setIgnoreErrorCode(ER_RANGE_NOT_INCREASING_ERROR);
			sqlDb->setIgnoreErrorCode(ER_NO_SUCH_TABLE);
			this->createMysqlPartitions(sqlDb, &allNextTables_new);
			if(!_createSqlObject) {
				sqlDb->clearIgnoreErrorCodes();
			}
		}
	}
	map<int, bool> calldate_ms_new;
	for(list<string>::iterator iter = allNextTables_new.begin(); iter != allNextTables_new.end(); iter++) {
		calldate_ms_new[tableNameToIndex(iter->c_str())] = opt_time_precision_in_ms && this->relTimeColumnIsMs(iter->c_str(), sqlDb);
	}
	lock_custom_headers();
	custom_headers.swap(custom_headers_new);
	allNextTables.swap(allNextTables_new);
	calldate_ms.swap(calldate_ms_new);
	unlock_custom_headers();
	if(_createSqlObject) {
		delete sqlDb;
	}
	loadTime = getTimeMS();
}

void CustomHeaders::clear() {
	lock_custom_headers();
	custom_headers.clear();
	allNextTables.clear();
	calldate_ms.clear();
	unlock_custom_headers();
}

void CustomHeaders::refresh(SqlDb *sqlDb, bool enableCreatePartitions) {
	lock_refresh();
	load(sqlDb, enableCreatePartitions);
	extern int opt_disable_dbupgradecheck;
	checkTablesColumns(sqlDb, !opt_disable_dbupgradecheck);
	unlock_refresh();
}

void CustomHeaders::prepareCustomNodes(ParsePacket *parsePacket) {
	lock_custom_headers();
	for(map<sCH_index, sCustomHeaderData>::iterator iter = custom_headers.begin(); iter != custom_headers.end(); iter++) {
		for(unsigned i = 0; i < iter->second.header_find.size(); i++) {
			if(iter->second.header_find[i].length()) {
				parsePacket->prepareCustomNode(iter->second.header_find[i].c_str());
			}
		}
	}
	unlock_custom_headers();
}

extern char * gettag_ext(const void *ptr, unsigned long len, ParsePacket::ppContentsX *parseContents, 
			 const char *tag, unsigned long *gettaglen, unsigned long *limitLen = NULL);
void CustomHeaders::parse(Call *call, CallBranch *c_branch, int type, sCH_Content *ch_content, packet_s_process *packetS, eReqRespDirection reqRespDirection) {
	if(!ch_content) {
		if(c_branch) {
			ch_content = getCustomHeadersCallContent(c_branch, type);
		}
		if(!ch_content) {
			return;
		}
	}
	char *data = packetS->data_() + packetS->sipDataOffset;
	int datalen = packetS->sipDataLen;
	ParsePacket::ppContentsX *parseContents = &packetS->parseContents;
	lock_custom_headers();
	if(c_branch) {
		c_branch->custom_headers_content_lock();
	}
	unsigned long gettagLimitLen = 0;
	for(map<sCH_index, sCustomHeaderData>::iterator iter = custom_headers.begin(); iter != custom_headers.end(); iter++) {
		if(iter->second.specialType) {
			string content;
			switch(iter->second.specialType) {
			case max_length_sip_data:
				if(call && call->sip.max_length_data) {
					content = intToString(call->sip.max_length_data);
				}
				break;
			case max_length_sip_packet:
				if(call && call->sip.max_length_packet) {
					content = intToString(call->sip.max_length_packet);
				}
				break;
			case gsm_dcs:
				if(call && call->sip.dcs) {
					content = intToString(call->sip.dcs);
				}
				break;
			case gsm_voicemail:
				if(call) {
					switch(call->sip.voicemail) {
					case Call::voicemail_active:
						content = "active";
						break;
					case Call::voicemail_inactive:
						content = "inactive";
						break;
					case Call::voicemail_na:
						break;
					}
				}
				break;
			case max_retransmission_invite:
				if(call) {
					unsigned max_retrans = call->getMaxRetransmissionInvite(call->branch_main());
					if(max_retrans > 0) {
						content = intToString(max_retrans);
					}
				}
				break;
			case digest_username:
				if(call && !call->branch_main()->digest_username.empty()) {
					content = call->branch_main()->digest_username;
				}
				break;
			case st_na:
				break;
			}
			sCH_ContentDataItem ds_content(iter->second.first_header().c_str(), content.c_str());
			this->setCustomHeaderContent(call, type, ch_content, iter->first.i1, iter->first.i2, &ds_content, packetS->getTimeUS(), so_last_value, 0);
		} else {
			if(reqRespDirection != dir_na && iter->second.reqRespDirection != dir_na &&
			   !(reqRespDirection & iter->second.reqRespDirection)) {
				continue;
			}
			if (!iter->second.sipResponseCodeInfo.empty() &&
			    !matchResponseCodes(iter->second.sipResponseCodeInfo, packetS->lastSIPresponseNum)) {
				continue;
			}
			if (!iter->second.cseqMethod.empty() &&
			    std::find(iter->second.cseqMethod.begin(), iter->second.cseqMethod.end(), packetS->cseq.method) == iter->second.cseqMethod.end()) {
				continue;
			}
			if(iter->second.allowMissingHeader && ch_content->getParseCounter(iter->first.i1, iter->first.i2) > 0) {
				continue;
			}
			for(unsigned i = 0; i < iter->second.header_find.size(); i++) {
				if(iter->second.header_find[i].length()) {
					unsigned long l;
					char *s = gettag_ext(data, datalen, parseContents,
							     iter->second.header_find[i].c_str(), &l, &gettagLimitLen);
					if(l) {
						int customHeaderContent_length = min(getCustomHeaderMaxSize(), (int)l);
						char *customHeaderContent = new FILE_LINE(0) char[customHeaderContent_length + 1];
						memcpy(customHeaderContent, s, customHeaderContent_length);
						customHeaderContent[customHeaderContent_length] = '\0';
						char *customHeaderBegin = customHeaderContent;
						if(!iter->second.leftBorder.empty()) {
							customHeaderBegin = strcasestr(customHeaderBegin, iter->second.leftBorder.c_str());
							if(customHeaderBegin) {
								customHeaderBegin += iter->second.leftBorder.length();
							} else {
								delete [] customHeaderContent;
								continue;
							}
						}
						if(!iter->second.rightBorder.empty()) {
							char *customHeaderEnd = strcasestr(customHeaderBegin, iter->second.rightBorder.c_str());
							if(customHeaderEnd) {
								*customHeaderEnd = 0;
							} else {
								delete [] customHeaderContent;
								continue;
							}
						}
						if(!iter->second.regularExpression.empty()) {
							if(!iter->second.regularExpressionReplacePattern.empty() ||
							   reg_pattern_contain_subresult(iter->second.regularExpression.c_str())) {
								string customHeader = reg_replace(customHeaderBegin, iter->second.regularExpression.c_str(),
												  !iter->second.regularExpressionReplacePattern.empty() ? iter->second.regularExpressionReplacePattern.c_str() : "$1",
												  __FILE__, __LINE__);
								if(customHeader.empty()) {
									delete [] customHeaderContent;
									continue;
								} else {
									sCH_ContentDataItem content(iter->second.header[i].c_str(), customHeader.c_str());
									this->setCustomHeaderContent(call, type, ch_content, iter->first.i1, iter->first.i2, &content, packetS->getTimeUS(), iter->second.selectOccurrence, iter->second.nthOccurrence);
								}
							} else {
								vector<string> matches;
								int rslt_match = reg_match(customHeaderBegin, iter->second.regularExpression.c_str(), &matches, false);
								if(rslt_match > 0 && matches.size() > 0) {
									sCH_ContentDataItem content(iter->second.header[i].c_str(), matches[0].c_str());
									this->setCustomHeaderContent(call, type, ch_content, iter->first.i1, iter->first.i2, &content, packetS->getTimeUS(), iter->second.selectOccurrence, iter->second.nthOccurrence);
								} else {
									delete [] customHeaderContent;
									continue;
								}
							}
						} else {
							sCH_ContentDataItem content(iter->second.header[i].c_str(), customHeaderBegin);
							this->setCustomHeaderContent(call, type, ch_content, iter->first.i1, iter->first.i2, &content, packetS->getTimeUS(), iter->second.selectOccurrence, iter->second.nthOccurrence);
						}
						delete [] customHeaderContent;
					}
				}
			}
			ch_content->incParseCounter(iter->first.i1, iter->first.i2);
		}
	}
	if(c_branch) {
		c_branch->custom_headers_content_unlock();
	}
	unlock_custom_headers();
}

void CustomHeaders::setCustomHeaderContent(Call *call, int type, sCH_Content *ch_content, int i1, int i2, sCH_ContentDataItem *content, u_int64_t time_us,
					   eSelectOccurrence selectOccurrence, int nthOccurrence) {
	if(!ch_content) {
		if(call) {
			ch_content = getCustomHeadersCallContent(call->branch_main(), type);
		}
		if(!ch_content) {
			return;
		}
	}
	ch_content->addContent(i1, i2, content, time_us, selectOccurrence, nthOccurrence);
}

void CustomHeaders::prepareSaveRows(Call *call, CallBranch *c_branch, int type, sCH_Content *ch_content, u_int64_t time_us, SqlDb_row *cdr_next, SqlDb_row cdr_next_ch[], char *cdr_next_ch_name[]) {
	if(call && !c_branch) {
		c_branch = call->branch_main();
	}
	if(!ch_content) {
		if(c_branch) {
			ch_content = getCustomHeadersCallContent(c_branch, type);
		}
		if(!ch_content) {
			return;
		}
	}
	map<int, bool> calldate_ms_copy;
	if(opt_cdr_partition) {
		lock_custom_headers();
		calldate_ms_copy = calldate_ms;
		unlock_custom_headers();
	}
	if(c_branch) {
		c_branch->custom_headers_content_lock();
	}
	for(map<sCH_index, sCH_ContentData*>::iterator iter = ch_content->data.begin(); iter != ch_content->data.end(); iter++) {
		if(iter->first.i1 >= 0 && iter->first.i1 <= CDR_NEXT_MAX) {
			sCH_ContentDataItem content = iter->second->getContent();
			if(!content.content.empty()) {
				if(!iter->first.i1) {
					if(cdr_next) {
						cdr_next->add(sqlEscapeString(content.content), "custom_header__" + content.header);
					}
				} else {
					if(!cdr_next_ch_name[iter->first.i1 - 1][0]) {
						sprintf(cdr_next_ch_name[iter->first.i1 - 1], "%s%i", this->nextTablePrefix.c_str(), iter->first.i1);
						if(opt_cdr_partition) {
							bool use_ms = false;
							map<int, bool>::iterator calldate_ms_iter = calldate_ms_copy.find(iter->first.i1 - 1);
							if(calldate_ms_iter != calldate_ms_copy.end() && calldate_ms_iter->second) {
								use_ms = true;
							}
							cdr_next_ch[iter->first.i1 - 1].add_calldate(call ? call->calltime_us() : time_us, this->relTimeColumn, use_ms);
						}
					}
					char fieldName[20];
					snprintf(fieldName, sizeof(fieldName), "custom_header_%i", iter->first.i2);
					cdr_next_ch[iter->first.i1 - 1].add(sqlEscapeString(content.content), fieldName);
				}
			}
		}
	}
	if(c_branch) {
		c_branch->custom_headers_content_unlock();
	}
}

string CustomHeaders::getScreenPopupFieldsString(Call *call, int type) {
	string fields;
	CallBranch *c_branch = call->branch_main();
	sCH_Content *ch_content = getCustomHeadersCallContent(c_branch, type);
	if(!ch_content) {
		return(fields);
	}
	lock_custom_headers();
	c_branch->custom_headers_content_lock();
	for(map<sCH_index, sCH_ContentData*>::iterator iter = ch_content->data.begin(); iter != ch_content->data.end(); iter++) {
		map<sCH_index, sCustomHeaderData>::iterator ch_iter = custom_headers.find(iter->first);
		if(ch_iter != custom_headers.end() && ch_iter->second.screenPopupField) {
			sCH_ContentDataItem content = iter->second->getContent();
			if(!content.content.empty()) {
				if(!fields.empty()) {
					fields += "||";
				}
				string name = content.header;
				std::transform(name.begin(), name.end(), name.begin(), ::toupper);
				fields += name;
				fields += "::";
				fields += content.content;
			}
		}
	}
	c_branch->custom_headers_content_unlock();
	unlock_custom_headers();
	return(fields);
}

string CustomHeaders::getDeleteQuery(const char *id, const char *prefix, const char *suffix) {
	string deleteQuery;
	list<string>::iterator iter;
	lock_custom_headers();
	for(iter = allNextTables.begin(); iter != allNextTables.end(); iter++) {
		 deleteQuery += string(prefix ? prefix : "") +
				"delete from " + *iter +
				" where " + this->relIdColumn + " = " + id +
				(suffix ? suffix : "");
	}
	unlock_custom_headers();
	return(deleteQuery);
}

void CustomHeaders::createMysqlPartitions(SqlDb *sqlDb, list<string> *tables) {
	extern bool cloud_db;
	list<string> _tables;
	if(!tables) {
		_tables = getAllNextTables();
		tables = &_tables;
	}
	unsigned int maxQueryPassOld = sqlDb->getMaxQueryPass();
	char type = opt_cdr_partition_by_hours ? 'h' : 'd';
	for(int next_day = 0; next_day < LIMIT_DAY_PARTITIONS; next_day++) {
		if((!next_day && type == 'd') ||
		   isCloud() || cloud_db) {
			sqlDb->setMaxQueryPass(1);
		} else {
			sqlDb->setMaxQueryPass(10);
		}
		this->createMysqlPartitions(sqlDb, type, next_day, tables);
		sqlDb->setMaxQueryPass(maxQueryPassOld);
	}
}

void CustomHeaders::createMysqlPartitions(class SqlDb *sqlDb, char type, int next_day, list<string> *tables) {
	extern bool opt_cdr_partition_oldver;
	list<string>::iterator iter;
	for(iter = tables->begin(); iter != tables->end(); iter++) {
		_createMysqlPartition(*iter, type, next_day, opt_cdr_partition_oldver, NULL, sqlDb);
	}
}

void CustomHeaders::createMysqlPartitions(class SqlDb *sqlDb, const char *tableName, char type, int next_day) {
	extern bool opt_cdr_partition_oldver;
	_createMysqlPartition(tableName, type, next_day, opt_cdr_partition_oldver, NULL, sqlDb);
}

string CustomHeaders::getQueryForSaveUseInfo(Call* call, int type, sCH_Content *ch_content) {
	CallBranch *c_branch = call->branch_main();
	if(!ch_content) {
		ch_content = getCustomHeadersCallContent(c_branch, type);
		if(!ch_content) {
			return("");
		}
	}
	return(getQueryForSaveUseInfo(call->calltime_us(), ch_content, c_branch));
}

string CustomHeaders::getQueryForSaveUseInfo(u_int64_t time_us, sCH_Content *ch_content, CallBranch *c_branch) {
	string query = "";
	if(TIME_US_TO_S(time_us) > this->lastTimeSaveUseInfo + 60) {
		if(c_branch) {
			c_branch->custom_headers_content_lock();
		}
		for(map<sCH_index, sCH_ContentData*>::iterator iter = ch_content->data.begin(); iter != ch_content->data.end(); iter++) {
			if(iter->first.i1 > 0 && iter->first.i1 <= CDR_NEXT_MAX) {
				sCH_ContentDataItem content = iter->second->getContent();
				if(!content.content.empty()) {
					if(!query.empty()) {
						query += ";";
					}
					char queryBuff[200];
					snprintf(queryBuff, sizeof(queryBuff),
						 "update %s set use_at = '%s' where dynamic_table=%i and dynamic_column=%i",
						 this->configTable.c_str(),
						 sqlDateTimeString(TIME_US_TO_S(time_us)).c_str(),
						 iter->first.i1,
						 iter->first.i2);
					query += queryBuff;
				}
			}
		}
		if(c_branch) {
			c_branch->custom_headers_content_unlock();
		}
		this->lastTimeSaveUseInfo = TIME_US_TO_S(time_us);
	}
	return(query);
}

void CustomHeaders::createTablesIfNotExists(SqlDb *sqlDb, bool enableOldPartition, list<string> *tables) {
	list<string> _tables;
	if(!tables) {
		_tables = getAllNextTables();
		tables = &_tables;
	}
	for(list<string>::iterator it = tables->begin(); it != tables->end(); it++) {
		createTableIfNotExists(it->c_str(), sqlDb, enableOldPartition);
	}
}

void CustomHeaders::createTableIfNotExists(const char *tableName, SqlDb *sqlDb, bool enableOldPartition) {
	bool _createSqlObject = false;
	if(!sqlDb) {
		sqlDb = createSqlObject();
		_createSqlObject = true;
	}
	
	if(sqlDb->existsTable(tableName)) {
		if(_createSqlObject) {
			delete sqlDb;
		}
		return;
	}
	
	extern bool opt_cdr_partition;
	extern bool opt_cdr_partition_oldver;
	extern int opt_create_old_partitions;
	
	string limitDay;
	string partDayName;
	string limitHour;
	string partHourName;
	string limitHourNext;
	string partHourNextName;
	if(opt_cdr_partition) {
		partDayName = (dynamic_cast<SqlDb_mysql*>(sqlDb))->getPartDayName(&limitDay, opt_create_old_partitions > 0 ? -opt_create_old_partitions : 0);
		if(opt_cdr_partition_by_hours) {
			partHourName = (dynamic_cast<SqlDb_mysql*>(sqlDb))->getPartHourName(&limitHour);
			partHourNextName = (dynamic_cast<SqlDb_mysql*>(sqlDb))->getPartHourName(&limitHourNext, 1);
		}
	}
	
	SqlDb_mysql *sqlDb_mysql = dynamic_cast<SqlDb_mysql*>(sqlDb);
	string compress = sqlDb_mysql->getOptimalCompressType();
	sqlDb->query(string(
	"CREATE TABLE IF NOT EXISTS `") + tableName + "` (\
			`" + this->relIdColumn + "` bigint unsigned NOT NULL," +
			(opt_cdr_partition ?
				"`" + this->relTimeColumn + "` " + sqlDb_mysql->column_type_datetime_ms() + " NOT NULL," :
				"") + 
			"`custom_header_1` varchar(" + intToString(getCustomHeaderMaxSize()) + ") DEFAULT NULL,\
			`custom_header_2` varchar(" + intToString(getCustomHeaderMaxSize()) + ") DEFAULT NULL,\
			`custom_header_3` varchar(" + intToString(getCustomHeaderMaxSize()) + ") DEFAULT NULL,\
			`custom_header_4` varchar(" + intToString(getCustomHeaderMaxSize()) + ") DEFAULT NULL,\
			`custom_header_5` varchar(" + intToString(getCustomHeaderMaxSize()) + ") DEFAULT NULL,\
			`custom_header_6` varchar(" + intToString(getCustomHeaderMaxSize()) + ") DEFAULT NULL,\
			`custom_header_7` varchar(" + intToString(getCustomHeaderMaxSize()) + ") DEFAULT NULL,\
			`custom_header_8` varchar(" + intToString(getCustomHeaderMaxSize()) + ") DEFAULT NULL,\
			`custom_header_9` varchar(" + intToString(getCustomHeaderMaxSize()) + ") DEFAULT NULL,\
			`custom_header_10` varchar(" + intToString(getCustomHeaderMaxSize()) + ") DEFAULT NULL," +
		(opt_cdr_partition ? 
			"PRIMARY KEY (`" + this->relIdColumn + "`, `" + this->relTimeColumn + "`)" :
			"PRIMARY KEY (`" + this->relIdColumn + "`)") +
		(opt_cdr_partition ?
			"" :
			(string(",CONSTRAINT `") + tableName + "_ibfk_1` FOREIGN KEY (`" + this->relIdColumn + "`) REFERENCES `" + this->mainTable + "` (`ID`) ON DELETE CASCADE ON UPDATE CASCADE").c_str()) +
	") ENGINE=InnoDB DEFAULT CHARSET=latin1 " + compress +  
	(opt_cdr_partition ?
		(opt_cdr_partition_by_hours ?
			string(" PARTITION BY RANGE COLUMNS(") + this->relTimeColumn + ")(\
				 PARTITION " + partHourName + " VALUES LESS THAN ('" + limitHour + "') engine innodb,\
				 PARTITION " + partHourNextName + " VALUES LESS THAN ('" + limitHourNext + "') engine innodb)" :
		 opt_cdr_partition_oldver ? 
			string(" PARTITION BY RANGE (to_days(" + this->relTimeColumn + "))(\
				 PARTITION ") + partDayName + " VALUES LESS THAN (to_days('" + limitDay + "')) engine innodb)" :
			string(" PARTITION BY RANGE COLUMNS(" + this->relTimeColumn + ")(\
				 PARTITION ") + partDayName + " VALUES LESS THAN ('" + limitDay + "') engine innodb)") :
		""));
	
	if(enableOldPartition && opt_cdr_partition && opt_create_old_partitions > 0) {
		unsigned int maxQueryPassOld = sqlDb->getMaxQueryPass();
		sqlDb->setMaxQueryPass(10);
		for(int i = opt_create_old_partitions - 1; i > 0; i--) {
			this->createMysqlPartitions(sqlDb, tableName, 'd', -i);
		}
		for(int next_day = 0; next_day < LIMIT_DAY_PARTITIONS_INIT; next_day++) {
			this->createMysqlPartitions(sqlDb, tableName, opt_cdr_partition_by_hours ? 'h' : 'd', next_day);
		}
		sqlDb->setMaxQueryPass(maxQueryPassOld);
	}
	
	if(_createSqlObject) {
		delete sqlDb;
	}
}

void CustomHeaders::checkTablesColumns(SqlDb *sqlDb, bool enableAlter) {
	list<string> tables = getAllNextTables();
	for(list<string>::iterator it = tables.begin(); it != tables.end(); it++) {
		checkTableColumns(it->c_str(), tableNameToIndex(it->c_str()), sqlDb, enableAlter);
	}
}

bool CustomHeaders::relTimeColumnIsMs(const char *tableName, SqlDb *sqlDb) {
	return(sqlDb->getTypeColumn(tableName, this->relTimeColumn).find("(3)") != string::npos);
}

int CustomHeaders::tableNameToIndex(const char *tableName) {
	return(atoi(tableName + this->nextTablePrefix.length()) - 1);
}

void CustomHeaders::checkTableColumns(const char *tableName, int tableIndex, SqlDb *sqlDb, bool enableAlter) {
	bool _createSqlObject = false;
	if(!sqlDb) {
		sqlDb = createSqlObject();
		_createSqlObject = true;
	}
	SqlDb_mysql *sqlDb_mysql = dynamic_cast<SqlDb_mysql*>(sqlDb);
	map<string, u_int64_t> tableSize;
	for(int pass = 0; pass < (enableAlter ? 2 : 1); pass++) {
		string alter_ms;
		bool col_is_high_prec = this->relTimeColumnIsMs(tableName, sqlDb);
		lock_custom_headers();
		calldate_ms[tableIndex] = col_is_high_prec && opt_time_precision_in_ms;
		unlock_custom_headers();
		if(opt_time_precision_in_ms && !col_is_high_prec && pass == 0 && enableAlter) {
			alter_ms = "modify column " + this->relTimeColumn + " " + sqlDb_mysql->column_type_datetime_ms() + " not null";
			if(sqlDb_mysql->isSupportForDatetimeMs()) {
				sqlDb->tryAlterAndLog(tableName,
						      "time accuracy in milliseconds",
						      string("ALTER TABLE ") + tableName + " " + alter_ms + ";",
						      &tableSize, NULL);
				continue;
			} else {
				cLogSensor::log(cLogSensor::error, "Your database version does not support time accuracy in milliseconds.");
				opt_time_precision_in_ms = false;
			}
		}
		break;
	}
	if(opt_custom_headers_max_size && enableAlter) {
		vector<string> alters_ch;
		for(int ch_i = 0; ch_i < 10; ch_i++) {
			string type = sqlDb->getTypeColumn(tableName, ("custom_header_" + intToString(ch_i + 1)).c_str());
			size_t pos_bracket = type.find('(');
			if(pos_bracket != string::npos) {
				int length = atoi(type.substr(pos_bracket + 1).c_str());
				if(length < getCustomHeaderMaxSize()) {
					alters_ch.push_back("modify column `" + ("custom_header_" + intToString(ch_i + 1)) + "` varchar(" + intToString(getCustomHeaderMaxSize()) + ") default null");
				}
			}
		}
		if(alters_ch.size()) {
			sqlDb->tryAlterAndLog(tableName,
					      "extended columns size for custom headers",
					      string("ALTER TABLE ") + tableName + " " + implode(alters_ch, ", ") + ";",
					      &tableSize, NULL);
		}
	}
	if(_createSqlObject) {
		delete sqlDb;
	}
}

void CustomHeaders::createColumnsForFixedHeaders(SqlDb *sqlDb) {
	if(this->fixedTable.empty()) {
		return;
	}
	bool _createSqlObject = false;
	if(!sqlDb) {
		sqlDb = createSqlObject();
		_createSqlObject = true;
	}
	list<string> fixedHeaders;
	lock_custom_headers();
	for(map<sCH_index, sCustomHeaderData>::iterator iter = custom_headers.begin(); iter != custom_headers.end(); iter++) {
		if(iter->first.i1 == 0) {
			fixedHeaders.push_back(iter->second.first_header());
		}
	}
	unlock_custom_headers();
	for(list<string>::iterator iter = fixedHeaders.begin(); iter != fixedHeaders.end(); iter++) {
		if(!sqlDb->existsColumn(this->fixedTable, "custom_header__" + *iter)) {
			sqlDb->query(string("ALTER TABLE `") + this->fixedTable + "` ADD COLUMN `custom_header__" + *iter + "` VARCHAR(255);");
		}
	}
	if(_createSqlObject) {
		delete sqlDb;
	}
}

bool CustomHeaders::getPosForDbId(unsigned db_id, d_u_int32_t *pos) {
	lock_custom_headers();
	bool find = false;
	for(map<sCH_index, sCustomHeaderData>::iterator iter = custom_headers.begin(); iter != custom_headers.end() && !find; iter++) {
		if(iter->second.db_id == db_id) {
			pos->val[0] = iter->first.i1;
			pos->val[1] = iter->first.i2;
			find = true;
		}
	}
	unlock_custom_headers();
	if(!find) {
		pos->val[0] = 0;
		pos->val[1] = 0;
	}
	return(find);
}

CustomHeaders::sCH_Content *CustomHeaders::getCustomHeadersCallContent(CallBranch *c_branch, int type) {
	return(type == INVITE ?
		&c_branch->custom_headers_content_cdr :
	       type == MESSAGE ?
		&c_branch->custom_headers_content_message :
		NULL);
}

string CustomHeaders::getHeaderKeyForDbId(unsigned db_id) {
	string key;
	lock_custom_headers();
	for(map<sCH_index, sCustomHeaderData>::iterator iter = custom_headers.begin(); iter != custom_headers.end() && key.empty(); iter++) {
		if(iter->second.db_id == db_id) {
			key = !iter->first.i1 ?
			       "custom_header__" + iter->second.first_header() :
			       "custom_header_" + intToString(iter->first.i1) + "_" + intToString(iter->first.i2);
		}
	}
	unlock_custom_headers();
	return(key);
}

string CustomHeaders::getHeaderKeyForSpecialType(eSpecialType specialType) {
	string key;
	lock_custom_headers();
	for(map<sCH_index, sCustomHeaderData>::iterator iter = custom_headers.begin(); iter != custom_headers.end() && key.empty(); iter++) {
		if(iter->second.specialType == specialType) {
			key = !iter->first.i1 ?
			       "custom_header__" + iter->second.first_header() :
			       "custom_header_" + intToString(iter->first.i1) + "_" + intToString(iter->first.i2);
		}
	}
	unlock_custom_headers();
	return(key);
}

void CustomHeaders::getHeaders(list<string> *rslt) {
	lock_custom_headers();
	for(map<sCH_index, sCustomHeaderData>::iterator iter = custom_headers.begin(); iter != custom_headers.end(); iter++) {
		if(!iter->first.i1) {
			rslt->push_back("custom_header__" + iter->second.first_header());
		} else {
			rslt->push_back("custom_header_" + intToString(iter->first.i1) + "_" + intToString(iter->first.i2));
		}
	}
	unlock_custom_headers();
}

void CustomHeaders::getValues(Call *call, int type, list<string> *rslt) {
	CallBranch *c_branch = call->branch_main();
	lock_custom_headers();
	c_branch->custom_headers_content_lock();
	sCH_Content *ch_content = getCustomHeadersCallContent(c_branch, type);
	for(map<sCH_index, sCustomHeaderData>::iterator iter = custom_headers.begin(); iter != custom_headers.end(); iter++) {
		rslt->push_back(getCH_Content_value(ch_content, iter->first.i1, iter->first.i2));
	}
	c_branch->custom_headers_content_unlock();
	unlock_custom_headers();
}

void CustomHeaders::getHeaderValues(Call *call, int type, map<string, string> *rslt) {
	CallBranch *c_branch = call->branch_main();
	lock_custom_headers();
	c_branch->custom_headers_content_lock();
	sCH_Content *ch_content = getCustomHeadersCallContent(c_branch, type);
	for(map<sCH_index, sCustomHeaderData>::iterator iter = custom_headers.begin(); iter != custom_headers.end(); iter++) {
		if(!iter->first.i1) {
			(*rslt)["custom_header__" + iter->second.first_header()] = getCH_Content_value(ch_content, iter->first.i1, iter->first.i2);
		} else {
			(*rslt)["custom_header_" + intToString(iter->first.i1) + "_" + intToString(iter->first.i2)] = getCH_Content_value(ch_content, iter->first.i1, iter->first.i2);
		}
	}
	c_branch->custom_headers_content_unlock();
	unlock_custom_headers();
}

void CustomHeaders::getNameValues(Call *call, int type, map<string, string> *rslt) {
	CallBranch *c_branch = call->branch_main();
	lock_custom_headers();
	c_branch->custom_headers_content_lock();
	sCH_Content *ch_content = getCustomHeadersCallContent(c_branch, type);
	for(map<sCH_index, sCustomHeaderData>::iterator iter = custom_headers.begin(); iter != custom_headers.end(); iter++) {
		(*rslt)[iter->second.name] = getCH_Content_value(ch_content, iter->first.i1, iter->first.i2);
	}
	c_branch->custom_headers_content_unlock();
	unlock_custom_headers();
}

string CustomHeaders::getValue(Call *call, int type, const char *header) {
	string rslt;
	CallBranch *c_branch = call->branch_main();
	lock_custom_headers();
	c_branch->custom_headers_content_lock();
	sCH_Content *ch_content = getCustomHeadersCallContent(c_branch, type);
	for(map<sCH_index, sCustomHeaderData>::iterator iter = custom_headers.begin(); iter != custom_headers.end() && rslt.empty(); iter++) {
		string cmpHeaderName = !iter->first.i1 ?
					"custom_header__" + iter->second.first_header() :
					"custom_header_" + intToString(iter->first.i1) + "_" + intToString(iter->first.i2);
		if(header == cmpHeaderName) {
			rslt = getCH_Content_value(ch_content, iter->first.i1, iter->first.i2);
		}
	}
	c_branch->custom_headers_content_unlock();
	unlock_custom_headers();
	return(rslt);
}

string CustomHeaders::getCH_Content_value(sCH_Content *ch_content, int i1, int i2) {
	return(ch_content->getContent(i1, i2).content);
}

string CustomHeaders::getTablesContent_value(cDbTablesContent *tablesContent, int i1, int i2, string header) {
	if(!i1) {
		return(tablesContent->getValue_string(_t_cdr_next, ("custom_header__" + header).c_str()));
	}
	if(i1 > CDR_NEXT_MAX) {
		return("");
	}
	return(tablesContent->getValue_string(_t_cdr_next + i1, ("custom_header_" + intToString(i2)).c_str()));
}

void CustomHeaders::getHeaderValues(cDbTablesContent *tablesContent, int /*type*/, map<string, string> *rslt) {
	lock_custom_headers();
	for(map<sCH_index, sCustomHeaderData>::iterator iter = custom_headers.begin(); iter != custom_headers.end(); iter++) {
		string value = getTablesContent_value(tablesContent, iter->first.i1, iter->first.i2, iter->second.first_header());
		if(!iter->first.i1) {
			(*rslt)["custom_header__" + iter->second.first_header()] = value;
		} else {
			(*rslt)["custom_header_" + intToString(iter->first.i1) + "_" + intToString(iter->first.i2)] = value;
		}
	}
	unlock_custom_headers();
}

string CustomHeaders::getValue(cDbTablesContent *tablesContent, int /*type*/, const char *header) {
	string rslt;
	lock_custom_headers();
	for(map<sCH_index, sCustomHeaderData>::iterator iter = custom_headers.begin(); iter != custom_headers.end() && rslt.empty(); iter++) {
		string cmpHeaderName = !iter->first.i1 ?
					"custom_header__" + iter->second.first_header() :
					"custom_header_" + intToString(iter->first.i1) + "_" + intToString(iter->first.i2);
		if(header == cmpHeaderName) {
			rslt = getTablesContent_value(tablesContent, iter->first.i1, iter->first.i2, iter->second.first_header());
		}
	}
	unlock_custom_headers();
	return(rslt);
}

unsigned CustomHeaders::getSize() {
	lock_custom_headers();
	unsigned size = custom_headers.size();
	unlock_custom_headers();
	return(size);
}

int CustomHeaders::getCustomHeaderMaxSize() {
	return(max(opt_custom_headers_max_size, 1024));
}

string CustomHeaders::dump() {
	ostringstream outStr;
	outStr << "type: " << type << endl
	       << "configTable: " << configTable << endl
	       << "mainTable: " << mainTable << endl
	       << "nextTablePrefix: " << nextTablePrefix << endl
	       << "fixedTable: " << fixedTable << endl
	       << "relIdColumn: " << relIdColumn << endl
	       << "relTimeColumn: " << relTimeColumn << endl;
	lock_custom_headers();
	outStr << "custom_headers: " << endl;
	for(map<sCH_index, sCustomHeaderData>::iterator iter = custom_headers.begin(); iter != custom_headers.end(); iter++) {
		outStr << "   " << iter->first.i1 << " / " << iter->first.i2 << endl;
		outStr << iter->second.dump("      ");
	}
	outStr << "allNextTables: " << implode(allNextTables, "; ") << endl;
	string calldate_ms_mpl;
	for(map<int, bool>::iterator iter = calldate_ms.begin(); iter != calldate_ms.end(); iter++) {
		if(!calldate_ms_mpl.empty()) {
			calldate_ms_mpl += "; ";
		}
		calldate_ms_mpl += intToString(iter->first) + ":" + intToString(iter->second);
	}
	unlock_custom_headers();
	outStr << "calldate_ms: " << calldate_ms_mpl << endl;
	outStr << "loadTime: " << loadTime << endl
	       << "lastTimeSaveUseInfo: " << lastTimeSaveUseInfo << endl
	       << "_sync_custom_headers: " << ATOMIC_LOAD(_sync_custom_headers.sync)
	       << " / owner: " << (unsigned long)ATOMIC_LOAD(_sync_custom_headers.owner)
	       << " / depth: " << ATOMIC_LOAD(_sync_custom_headers.depth) << endl;
	return(outStr.str());
}


NoHashMessageRule::NoHashMessageRule() {
	customHeader_db_id = 0;
	customHeader_ok = false;
}

NoHashMessageRule::~NoHashMessageRule() {
	clean_list_regexp();
}

bool NoHashMessageRule::checkNoHash(Call *call) {
	if(!this->customHeader_ok &&
	   !this->content_regexp.size()) {
		return(false);
	}
	bool noHashByHeader = false;
	if(this->customHeader_ok) {
		CallBranch *c_branch = call->branch_main();
		c_branch->custom_headers_content_lock();
		string header = c_branch->custom_headers_content_message.getContent(this->customHeader_pos[0], this->customHeader_pos[1]).content;
		c_branch->custom_headers_content_unlock();
		if(header.length()) {
			if(this->header_regexp.size()) {
				list<cRegExp*>::iterator iter_header_regexp;
				for(iter_header_regexp = this->header_regexp.begin(); iter_header_regexp != this->header_regexp.end(); iter_header_regexp++) {
					if((*iter_header_regexp)->match(header.c_str()) > 0) {
						noHashByHeader = true;
						break;
					}
				}
			} else {
				noHashByHeader = true;
			}
		}
	}
	bool noHashByContent = false;
	if(call->sip.message) {
		list<cRegExp*>::iterator iter_content_regexp;
		for(iter_content_regexp = this->content_regexp.begin(); iter_content_regexp != this->content_regexp.end(); iter_content_regexp++) {
			if((*iter_content_regexp)->match(call->sip.message) > 0) {
				noHashByContent = true;
				break;
			}
		}
	}
	return((!this->customHeader_ok || noHashByHeader) &&
	       (!this->content_regexp.size() || noHashByContent));
}

void NoHashMessageRule::load(const char *name, 
			     unsigned customHeader_db_id, const char *customHeader_name, 
			     const char *header_regexp, const char *content_regexp) {
	this->name = name;
	if(customHeader_db_id) {
		this->customHeader_db_id = customHeader_db_id;
		this->customHeader_name = customHeader_name;
		extern CustomHeaders *custom_headers_message;
		this->customHeader_ok = custom_headers_message->getPosForDbId(this->customHeader_db_id, &this->customHeader_pos);
		
	} else {
		this->customHeader_db_id = 0;
		this->customHeader_pos.val[0] = 0;
		this->customHeader_pos.val[1] = 0;
		this->customHeader_ok = false;
	}
	clean_list_regexp();
	if(header_regexp && *header_regexp) {
		vector<string> header_regexp_a = split(header_regexp, "\n", true);
		for(unsigned i = 0; i < header_regexp_a.size(); i++) {
			cRegExp *regExp = new FILE_LINE(1013) cRegExp(header_regexp_a[i].c_str());
			if(!regExp->isOK()) {
				syslog(LOG_NOTICE, "invalid regexp %s in no hash message rule - never matches", header_regexp_a[i].c_str());
			}
			this->header_regexp.push_back(regExp);
		}
	}
	if(content_regexp && *content_regexp) {
		vector<string> content_regexp_a = split(content_regexp, "\n", true);
		for(unsigned i = 0; i < content_regexp_a.size(); i++) {
			cRegExp *regExp = new FILE_LINE(1014) cRegExp(content_regexp_a[i].c_str());
			if(!regExp->isOK()) {
				syslog(LOG_NOTICE, "invalid regexp %s in no hash message rule - never matches", content_regexp_a[i].c_str());
			}
			this->content_regexp.push_back(regExp);
		}
	}
}

void NoHashMessageRule::clean_list_regexp() {
	while(header_regexp.size()) {
		list<cRegExp*>::iterator iter = header_regexp.begin();
		delete *iter;
		header_regexp.erase(iter);
	}
	while(content_regexp.size()) {
		list<cRegExp*>::iterator iter = content_regexp.begin();
		delete *iter;
		content_regexp.erase(iter);
	}
}

NoHashMessageRules::NoHashMessageRules(SqlDb *sqlDb) {
	loadTime = 0;
	_sync_no_hash = 0;
	load(sqlDb);
}

NoHashMessageRules::~NoHashMessageRules() {
	clear();
}

bool NoHashMessageRules::checkNoHash(Call *call) {
	bool noHash = false;
	lock_no_hash();
	list<NoHashMessageRule*>::iterator rules_iter;
	for(rules_iter = rules.begin(); rules_iter != rules.end(); ++rules_iter) {
		if((*rules_iter)->checkNoHash(call)) {
			noHash = true;
			break;
		}
	}
	unlock_no_hash();
	return(noHash);
}

void NoHashMessageRules::load(SqlDb *sqlDb, bool lock) {
	if(lock) lock_no_hash();
	clear(false);
	bool _createSqlObject = false;
	if(!sqlDb) {
		sqlDb = createSqlObject();
		_createSqlObject = true;
	}
	if(sqlDb->existsTable("message_no_hash_rules")) {
		sqlDb->query("SELECT nhr.*, \
				     ch.name as msg_custom_headers_name \
			      FROM message_no_hash_rules nhr \
			      JOIN message_custom_headers ch on (ch.id = nhr.msg_custom_headers_id)");
		SqlDb_rows rows;
		sqlDb->fetchRows(&rows);
		SqlDb_row row;
		while((row = rows.fetchRow())) {
			NoHashMessageRule *rule = new FILE_LINE(1015) NoHashMessageRule;
			rule->load(row["name"].c_str(), 
				   atoi(row["msg_custom_headers_id"].c_str()),
				   row["msg_custom_headers_name"].c_str(),
				   row["header_regexp"].c_str(), 
				   row["content_regexp"].c_str());
			rules.push_back(rule);
		}
	}
	if(_createSqlObject) {
		delete sqlDb;
	}
	loadTime = getTimeMS();
	if(lock) unlock_no_hash();
}

void NoHashMessageRules::clear(bool lock) {
	if(lock) lock_no_hash();
	while(rules.size()) {
		list<NoHashMessageRule*>::iterator iter = rules.begin();
		delete *iter;
		rules.erase(iter);
	}
	if(lock) unlock_no_hash();
}

void NoHashMessageRules::refresh(SqlDb *sqlDb) {
	lock_no_hash();
	clear(false);
	load(sqlDb, false);
	unlock_no_hash();
}


NoStoreCdrRule::NoStoreCdrRule() {
	lastResponseNum = 0;
	lastResponseNumLength = 0;
	ip.clear();
	ip_mask_length = 0;
	number_check = NULL;
	number_regexp = NULL;
	name_check = NULL;
	name_regexp = NULL;
	lsr_check = NULL;
	lsr_regexp = NULL;
}

NoStoreCdrRule::~NoStoreCdrRule() {
	if(number_check) {
		delete number_check;
	}
	if(number_regexp) {
		delete number_regexp;
	}
	if(name_check) {
		delete name_check;
	}
	if(name_regexp) {
		delete name_regexp;
	}
	if(lsr_check) {
		delete lsr_check;
	}
	if(lsr_regexp) {
		delete lsr_regexp;
	}
}

bool NoStoreCdrRule::check(Call *call, CallBranch *c_branch) {
	bool ok = matchResponseCode(lastResponseNum, lastResponseNumLength, c_branch->lastSIPresponseNum);
 	if(ok && ip.isSet()) {
		if(!check_ip(call->getSipcallerip(c_branch), ip, ip_mask_length) &&
		   !check_ip(call->getSipcalledip(c_branch), ip, ip_mask_length) &&
		   !check_ip(call->getSipcalledip_corrected(c_branch), ip, ip_mask_length)) {
			ok = false;
		}
	}
	if(ok && number.length()) {
		if(!check_number(c_branch->caller.c_str()) &&
		   !check_number(call->get_called(c_branch))) {
			ok = false;
		}
	}
	if(ok && name.length()) {
		if(!check_name(c_branch->callername.c_str())) {
			ok = false;
		}
	}
	if(ok && lsr.length()) {
		if(!check_lsr(c_branch->lastSIPresponse.c_str())) {
			ok = false;
		}
	}
	return(ok);
}

void NoStoreCdrRule::set(const char *pattern) {
	while(*pattern == ' ') {
		++pattern;
	}
	lastResponseNum = atoi(pattern);
	if(lastResponseNum > 0) {
		lastResponseNumLength = log10int(lastResponseNum) + 1;
	} else if(lastResponseNum == 0) {
		lastResponseNumLength = 1;
	} else {
		return;
	}
	//cout << "* " << lastResponseNum << "/" << lastResponseNumLength << endl;
	const char *cond_prefix[] = {
		"ip",
		"number",
		"name",
		"lsr"
	};
	for(unsigned i = 0; i < sizeof(cond_prefix) / sizeof(cond_prefix[0]); i++) {
		const char *cond_prefix_pos = strcasestr(pattern, cond_prefix[i]);
		if(cond_prefix_pos) {
			const char *cond_data_pos = cond_prefix_pos + strlen(cond_prefix[i]);
			if(*cond_data_pos == ' ' || *cond_data_pos == ':' || *cond_data_pos == '=') {
				bool ok_cond_data_sep = false;
				while(*cond_data_pos == ' ' || *cond_data_pos == ':' || *cond_data_pos == '=') {
					if(*cond_data_pos == ':' || *cond_data_pos == '=') {
						ok_cond_data_sep = true;
					}
					++cond_data_pos;
				}
				if(*cond_data_pos && ok_cond_data_sep) {
					const char *cond_data_pos_end = cond_data_pos;
					while(*(cond_data_pos_end + 1) && *(cond_data_pos_end + 1) != ' ') {
						++cond_data_pos_end;
					}
					string cond_data = string(cond_data_pos, cond_data_pos_end - cond_data_pos + 1);
					//cout << "* " << cond_prefix[i] << " : " << cond_data << endl;
					if(i == 0) {
						size_t posMaskSep = cond_data.find('/');
						if(posMaskSep != string::npos) {
							ip.setFromString(cond_data.substr(0, posMaskSep).c_str());
							ip_mask_length = atoi(cond_data.substr(posMaskSep + 1).c_str());
						} else {
							ip.setFromString(cond_data.c_str());
						}
					} else if(i == 1) {
						number = cond_data;
						number_check = new FILE_LINE(0) CheckString(number.c_str());
						if(!string_is_alphanumeric(number.c_str())) {
							number_regexp = create_regexp(number.c_str());
							if(!number_regexp) {
								syslog(LOG_NOTICE, "invalid regexp %s in no store cdr rule - used as string", number.c_str());
							}
						}
					} else if(i == 2) {
						name = cond_data;
						name_check = new FILE_LINE(0) CheckString(name.c_str());
						if(!string_is_alphanumeric(name.c_str())) {
							name_regexp = create_regexp(name.c_str());
							if(!name_regexp) {
								syslog(LOG_NOTICE, "invalid regexp %s in no store cdr rule - used as string", name.c_str());
							}
						}
					} else if(i == 3) {
						lsr = cond_data;
						lsr_check = new FILE_LINE(0) CheckString(lsr.c_str());
						if(!string_is_alphanumeric(lsr.c_str())) {
							lsr_regexp = create_regexp(lsr.c_str());
							if(!lsr_regexp) {
								syslog(LOG_NOTICE, "invalid regexp %s in no store cdr rule - used as string", lsr.c_str());
							}
						}
					}
				}
			}
		}
	}
}

bool NoStoreCdrRule::isSet() {
	return(lastResponseNumLength > 0);
}

bool NoStoreCdrRule::check_number(const char *number) {
	return((number_check && number_check->check(number)) ||
	       (number_regexp && number_regexp->match(number) > 0));
}

bool NoStoreCdrRule::check_name(const char *name) {
	return((name_check && name_check->check(name)) ||
	       (name_regexp && name_regexp->match(name) > 0));
}

bool NoStoreCdrRule::check_lsr(const char *lsr) {
	return((lsr_check && lsr_check->check(lsr)) ||
	       (lsr_regexp && lsr_regexp->match(lsr) > 0));
}

NoStoreCdrRules::~NoStoreCdrRules() {
	for(list<NoStoreCdrRule*>::iterator iter = rules.begin(); iter != rules.end(); iter++) {
		delete (*iter);
	}
}

bool NoStoreCdrRules::check(Call *call, CallBranch *c_branch) {
	for(list<NoStoreCdrRule*>::iterator iter = rules.begin(); iter != rules.end(); iter++) {
		if((*iter)->check(call, c_branch)) {
			return(true);
		}
	}
	return(false);
}

void NoStoreCdrRules::set(const char *pattern) {
	NoStoreCdrRule *rule = new FILE_LINE(0) NoStoreCdrRule; 
	rule->set(pattern);
	if(rule->isSet()) {
		rules.push_back(rule);
	} else {
		delete rule;
	}
}

bool NoStoreCdrRules::isSet() {
	return(rules.size() > 0);
}


AsyncSystemCommand::AsyncSystemCommand() {
	threadPopSystemCommand = 0;
	termPopSystemCommand = false;
	initPopSystemCommandThread();
}

AsyncSystemCommand::~AsyncSystemCommand() {
	stopPopSystemCommandThread();
}

void AsyncSystemCommand::stopPopSystemCommandThread() {
	termPopSystemCommand = true;
	pthread_join(this->threadPopSystemCommand, NULL);
}

void AsyncSystemCommand::addSystemCommand(const char *command) {
	string command_str = command;
	systemCommandQueue.push(command_str);
}

void AsyncSystemCommand::initPopSystemCommandThread() {
	vm_pthread_create("async system command",
			  &this->threadPopSystemCommand, NULL, AsyncSystemCommand::popSystemCommandThread, this, __FILE__, __LINE__);
}

void AsyncSystemCommand::popSystemCommandThread() {
	while(!is_terminating() && !termPopSystemCommand) {
		bool okPop = false;
		string command;
		if(systemCommandQueue.pop(&command)) {
			if(sverb.system_command) {
				syslog(LOG_NOTICE, "call system command: %s (queue size: %i)", command.c_str(), systemCommandQueue.getSize());
			}
			SimpleBuffer out, err;
			int exit_code;
			vm_pexec(command.c_str(), &out, &err, &exit_code);
			okPop = true;
		}
		if(!okPop) {
			USLEEP(1000);
		}
	}
}

void *AsyncSystemCommand::popSystemCommandThread(void *arg) {
	((AsyncSystemCommand*)arg)->popSystemCommandThread();
	return(NULL);
}


struct sRequestNameCode {
	const char *name;
	int code;
	bool response;
} requestNameCode[] = {
	{ "INVITE", INVITE, 0 },
	{ "BYE", BYE, 0 },
	{ "CANCEL", CANCEL, 0 },
	{ "RES10X" , RES10X, 1 },
	{ "RES18X", RES18X, 1 },
	{ "RES182", RES182, 1 },
	{ "RES2XX", RES2XX, 1 },
	{ "RES300", RES300, 1 },
	{ "RES3XX", RES3XX, 1 },
	{ "RES401", RES401, 1 },
	{ "RES403", RES403, 1 },
	{ "RES404", RES404, 1 },
	{ "RES4XX", RES4XX, 1 },
	{ "RES5XX", RES5XX, 1 },
	{ "RES6XX", RES6XX, 1 },
	{ "REGISTER", REGISTER, 0 },
	{ "MESSAGE", MESSAGE, 0 },
	{ "INFO", INFO, 0 },
	{ "SUBSCRIBE", SUBSCRIBE, 0 },
	{ "OPTIONS", OPTIONS, 0 },
	{ "NOTIFY", NOTIFY, 0 },
	{ "ACK", ACK, 0 },
	{ "PRACK", PRACK, 0 },
	{ "PUBLISH", PUBLISH, 0 },
	{ "REFER" , REFER, 0 },
	{ "UPDATE", UPDATE, 0 }
};

int sip_request_name_to_int(const char *requestName, bool withResponse) {
	if(!requestName || !requestName[0]) {
		return(0);
	}
	for(size_t i = 0; i < sizeof(requestNameCode) / sizeof(requestNameCode[0]); i++) {
		if(!withResponse && requestNameCode[i].response) {
			continue;
		}
		if(requestName[0] == requestNameCode[i].name[0] && !strcmp(requestName, requestNameCode[i].name)) {
			return(requestNameCode[i].code);
		}
	}
	return(0);
}

const char *sip_request_int_to_name(int requestCode, bool withResponse) {
	if(!requestCode) {
		return(NULL);
	}
	for(size_t i = 0; i < sizeof(requestNameCode) / sizeof(requestNameCode[0]); i++) {
		if(!withResponse && requestNameCode[i].response) {
			continue;
		}
		if(requestCode == requestNameCode[i].code) {
			return(requestNameCode[i].name);
		}
	}
	return(NULL);
}


string printCallFlags(unsigned long int flags) {
	ostringstream outStr;
	if(flags & FLAG_SAVERTP)			outStr << "savertp ";
	if(flags & FLAG_SAVERTP_VIDEO)			outStr << "savertp_video ";
	if(flags & FLAG_SAVERTCP)			outStr << "savertcp ";
	if(flags & FLAG_SAVEMRCP)			outStr << "savemrcp ";
	if(flags & FLAG_SAVEBFCP)			outStr << "savebfcp ";
	if(flags & FLAG_SAVESIP)			outStr << "savesip ";
	if(flags & FLAG_SAVEREGISTERPCAP)		outStr << "saveregisterpcap ";
	if(flags & FLAG_SAVEREGISTERDB)			outStr << "saveregisterdb ";
	if(flags & FLAG_SAVEAUDIO)			outStr << "saveaudio ";
	if(flags & FLAG_FORMATAUDIO_WAV)		outStr << "format_wav ";
	if(flags & FLAG_FORMATAUDIO_OGG)		outStr << "format_ogg ";
	if(flags & FLAG_FORMATAUDIO_MP3)		outStr << "format_mp3 ";
	if(flags & FLAG_SAVEAUDIOGRAPH)			outStr << "save_audio_graph";
	if(flags & FLAG_AUDIOTRANSCRIBE)		outStr << "audio_transcribe ";
	if(flags & FLAG_SAVEGRAPH)			outStr << "savegraph ";
	if(flags & FLAG_SAVERTPHEADER)			outStr << "savertpheader ";
	if(flags & FLAG_SAVERTP_VIDEO_HEADER)		outStr << "savertp_video_header ";
	if(flags & FLAG_PROCESSING_RTP_VIDEO)		outStr << "processing_rtp_video ";
	if(flags & FLAG_SKIPCDR)			outStr << "skipcdr ";
	if(flags & FLAG_RUNSCRIPT)			outStr << "runscript ";
	if(flags & FLAG_RUNAMOSLQO)			outStr << "runamoslqo ";
	if(flags & FLAG_RUNBMOSLQO)			outStr << "runbmoslqo ";
	if(flags & FLAG_HIDEMESSAGE)			outStr << "hidemessage ";
	if(flags & FLAG_USE_SPOOL_2)			outStr << "use_spool_2 ";
	if(flags & FLAG_SAVEDTMFDB)			outStr << "savedtmfdb ";
	if(flags & FLAG_SAVEDTMFPCAP)			outStr << "savedtmfpcap ";
	if(flags & FLAG_SAVEOPTIONSDB)			outStr << "saveoptionsdb ";
	if(flags & FLAG_SAVEOPTIONSPCAP)		outStr << "saveoptionspcap ";
	if(flags & FLAG_SAVENOTIFYDB)			outStr << "savenotifydb ";
	if(flags & FLAG_SAVENOTIFYPCAP)			outStr << "savenotifypcap ";
	if(flags & FLAG_SAVESUBSCRIBEDB)		outStr << "savesubscribedb ";
	if(flags & FLAG_SAVESUBSCRIBEPCAP)		outStr << "savesubscribepcap ";
	return(outStr.str());
}

eCallField convCallFieldToFieldId(const char *field) {
	for(unsigned i = 0; i < sizeof(callFields) / sizeof(callFields[0]); i++) {
		if(!strcasecmp(field, callFields[i].fieldName)) {
			return(callFields[i].fieldType);
		}
	}
	return(cf_na);
}

int convCallFieldToFieldIndex(eCallField field) {
	for(unsigned i = 0; i < sizeof(callFields) / sizeof(callFields[0]); i++) {
		if(callFields[i].fieldType == field) {
			return(i);
		}
	}
	return(-1);
}

int convCallFieldToFieldIndex(const char *field) {
	unsigned i = 0;
	for(; i < sizeof(callFields) / sizeof(callFields[0]); i++) {
		if(!strcasecmp(field, callFields[i].fieldName)) {
			return(i);
		}
	}
	if(custom_headers_cdr) {
		list<string> headers;
		custom_headers_cdr->getHeaders(&headers);
		for(list<string>::iterator iter = headers.begin(); iter != headers.end(); iter++) {
			if(!strcasecmp(field, iter->c_str())) {
				return(i);
			}
			++i;
		}
	}
	return(-1);
}


void reset_counters() {
	calls_counter = 0;
	registers_counter = 0;
}


#if DEBUG_ASYNC_TAR_WRITE
cDestroyCallsInfo::~cDestroyCallsInfo() {
	lock();
	while(queue.size() > 0) {
		sCallInfo *ci = queue.front();
		q_map.erase(ci->fbasename);
		queue.pop_front();
		delete ci;
	}
	unlock();
}

void cDestroyCallsInfo::add(Call *call) {
	lock();
	if(q_map.find(call->fbasename) == q_map.end()) {
		sCallInfo *ci = new FILE_LINE(0) sCallInfo(call);
		queue.push_back(ci);
		q_map[call->fbasename] = ci;
		while(queue.size() > limit) {
			sCallInfo *ci = queue.front();
			q_map.erase(ci->fbasename);
			queue.pop_front();
			delete ci;
		}
	}
	unlock();
}

string cDestroyCallsInfo::find(string fbasename, int index) {
	lock();
	map<string, sCallInfo*>::iterator iter = q_map.find(fbasename);
	if(iter == q_map.end()) {
		unlock();
		return("");
	}
	sCallInfo ci = *iter->second;
	unlock();
	ostringstream outStr;
	outStr << "pt: " << hex << ci.pointer_to_call << dec << ", "
	       << "dt: " << ci.destroy_time << ", "
	       << "tid: " << ci.tid << ", "
	       << "cnt: " << ci.chunk_buffers_count << ", "
	       << "ss: " << ci.dump_sip_state;
	if(index >= 0 && index < P_FLAGS_IMAX) {
	       outStr << ", pf: ";
	       for(unsigned i = 0; i < ci.p_flags_count[index]; i++) {
		       if(i) outStr << ',';
		       outStr << (int)(ci.p_flags[index][i]);
	       }
	}
	outStr  << " / ";
	return(outStr.str());
}
#endif


bool remote_keycheck(string input, string *output, string *error) {
	if(isCloud() || snifferClientOptions.isEnable()) {
		static cSocketBlock *remote_socket = NULL;
		static volatile int sync = 0;
		__SYNC_LOCK_USLEEP(sync, 100);
		string last_error;
		unsigned max_pass = 10;
		for(unsigned pass = 0; pass < max_pass; pass++) {
			last_error = "";
			if(pass > max_pass / 2) {
				if(remote_socket) {
					delete remote_socket;
					remote_socket = NULL;
				}
			}
			if(!remote_socket) {
				remote_socket = new FILE_LINE(0) cSocketBlock("keycheck", true);
				if(isCloud()) {
					extern char cloud_host[256];
					extern unsigned cloud_router_port;
					remote_socket->setHostPort(cloud_host, cloud_router_port);
				} else {
					remote_socket->setHostsPort(snifferClientOptions.hosts, snifferClientOptions.port);
				}
				if(!remote_socket->connect()) {
					last_error = "failed connect to server";
					continue;
				}
				string cmd = "{\"type_connection\":\"keycheck\"}\r\n";
				if(!remote_socket->write(cmd)) {
					last_error = "failed send command";
					continue;
				}
				string rsltRsaKey;
				if(!remote_socket->readBlock(&rsltRsaKey) || rsltRsaKey.find("key") == string::npos) {
					last_error = "failed read rsa key";
					continue;
				}
				JsonItem jsonRsaKey;
				jsonRsaKey.parse(rsltRsaKey);
				string rsa_key = jsonRsaKey.getValue("rsa_key");
				remote_socket->set_rsa_pub_key(rsa_key);
				remote_socket->generate_aes_keys();
				JsonExport json_keys;
				if(isCloud()) {
					extern char cloud_token[256];
					json_keys.add("token", cloud_token);
				} else {
					json_keys.add("password", snifferServerClientOptions.password);
				}
				string aes_ckey, aes_ivec;
				remote_socket->get_aes_keys(&aes_ckey, &aes_ivec);
				json_keys.add("aes_ckey", aes_ckey);
				json_keys.add("aes_ivec", aes_ivec);
				if(!remote_socket->writeBlock(json_keys.getJson(), cSocket::_te_rsa)) {
					last_error = "failed send token & aes keys";
					continue;
				}
				string connectResponse;
				if(!remote_socket->readBlock(&connectResponse) || connectResponse != "OK") {
					if(!remote_socket->isError() && connectResponse != "OK") {
						last_error = string("failed response from ") + (isCloud() ? "cloud router" : "server") + 
							     " - " + connectResponse;
						delete remote_socket;
						remote_socket = NULL;
						continue;
					} else {
						last_error = "failed read ok";
						continue;
					}
				}
			}
			if(!remote_socket->writeBlock(input, cSocket::_te_aes)) {
				last_error = "failed send keycheck request";
				continue;
			}
			if(!remote_socket->readBlock(output, cSocket::_te_aes) || output->empty()) {
				last_error = "failed read keycheck response";
				continue;
			}
			break;
		}
		__SYNC_UNLOCK(sync);
		if(!last_error.empty()) {
			*output = "error: " + last_error;
			*error = last_error;
			return(false);
		} else if(output->substr(0, 7) == "error: ") {
			*error = output->substr(7);
			return(false);
		} else {
			return(true);
		}
	} else if(snifferServerOptions.isEnable()) {
		bool php_keycheck(string keycheck, string input, string *output, string *error);
		bool rslt = php_keycheck(opt_keycheck, input, output, error);
		return(rslt);
	}
	return(true);
}

bool php_keycheck(string keycheck, string input, string *output, string *error) {
	if(keycheck.empty()) {
		*error = string("undefined keycheck") + (is_server() ? " on server side" : "");
		return(false);
	}
	if(!file_exists(keycheck)) {
		*error = string("missing '") + keycheck + "'" + (is_server() ? " on server side" : "");
		return(false);
	}
	size_t pos_endl = input.find("\n");
	if(pos_endl != string::npos) {
		input.resize(pos_endl);
	}
	string cmd = "php " + escapeShellPath(keycheck) + " " + escapeShellArgument(input);
	FILE *fp = popen(cmd.c_str(), "r"); // TODO: create an alternative using vm_pexec
	if(fp == NULL) {
		*error = "failed to run command [" +  ("php " + keycheck) + "]";
		return(false);
	}
	int counterLines = 0;
	char bufline[1024];
	while(fgets(bufline, sizeof(bufline) - 1, fp)) {
		*output += bufline;
		++counterLines;
	}
	pclose(fp);
	if(counterLines == 0) {
		*error = "error when checking license";
		return(false);
	}
	return(true);
}
