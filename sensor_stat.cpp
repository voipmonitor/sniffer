#include "sensor_stat.h"

#include <algorithm>
#include <math.h>
#include <string.h>
#include <time.h>

#include "sql_db.h"
#include "sync.h"
#include "tools_global.h"
#include "voipmonitor.h"
#include "voipmonitor_define.h"

using namespace std;

extern int opt_id_sensor;
extern int opt_nocdr;
extern bool opt_save_sensor_stat;
extern double opt_save_sensor_stat_min_cpu;
extern bool opt_save_sensor_stat_threads_ext;

cSensorStatStore sensorStatStore;


cSensorStatLegend::cSensorStatLegend() {
	_sync = 0;
	initialized = false;
	id_cache = 0;
}

const string &cSensorStatLegend::getJson() {
	ensureInitialized();
	return(json_cache);
}

u_int64_t cSensorStatLegend::getId() {
	ensureInitialized();
	return(id_cache);
}

u_int64_t cSensorStatLegend::hash64(const string &str) const {
	u_int64_t hash = 14695981039346656037ULL;
	for(size_t i = 0; i < str.size(); i++) {
		hash ^= (unsigned char)str[i];
		hash *= 1099511628211ULL;
	}
	return(hash);
}

void cSensorStatLegend::ensureInitialized() {
	if(initialized) {
		return;
	}
	lock();
	if(!initialized) {
		json_cache = build();
		id_cache = hash64(json_cache);
		initialized = true;
	}
	unlock();
}

string cSensorStatLegend::cleanHelpDescr(const string &descr) const {
	size_t cut = string::npos;
	const char *markers[] = { " - format:", "; format:", " - in the log line" };
	for(size_t i = 0; i < sizeof(markers) / sizeof(markers[0]); i++) {
		size_t pos = descr.find(markers[i]);
		if(pos != string::npos && (cut == string::npos || pos < cut)) {
			cut = pos;
		}
	}
	return(cut != string::npos ? descr.substr(0, cut) : descr);
}

string cSensorStatLegend::findHelpItem(const sPcapStatData::sHelp *help, const char *help_tag) const {
	if(!help || !help_tag || !help_tag[0]) {
		return("");
	}
	for(size_t i = 0; i < help->items.size(); i++) {
		if(help->items[i].name == help_tag) {
			return(help->items[i].value);
		}
	}
	return("");
}

void cSensorStatLegend::addItem(
	JsonExport *items,
	const char *key,
	const char *label,
	const char *unit,
	const char *type,
	const sPcapStatData::sHelp *help,
	const char *help_tag,
	const char *descr) const {
	JsonExport *it = items->addObject(key);
	it->add("label", label);
	if(unit && unit[0]) {
		it->add("unit", unit);
	}
	it->add("type", type);
	if(help_tag && help_tag[0]) {
		const char *tag = (help_tag[0] == '-' && help_tag[1] == ' ') ? (help_tag + 2) : help_tag;
		if(tag[0]) {
			it->add("log_tag", tag);
		}
	}
	if(descr && descr[0]) {
		it->add("descr", descr);
	} else {
		string help_descr = findHelpItem(help, help_tag);
		if(!help_descr.empty()) {
			it->add("descr", help_descr);
		}
	}
}

JsonExport *cSensorStatLegend::addSection(
	JsonExport *sections,
	const char *key,
	const char *title,
	const char *group,
	const char *descr,
	const char *section_type) const {
	JsonExport *sec = sections->addObject(key);
	sec->add("title", title);
	sec->add("group", group);
	if(section_type && section_type[0]) {
		sec->add("type", section_type);
	}
	if(descr && descr[0]) {
		sec->add("descr", descr);
	}
	return(sec->addObject("items"));
}

template<typename T>
JsonExport *cSensorStatLegend::addStatSection(
	JsonExport *sections,
	const char *key,
	const char *fallback_title,
	const T &stat_section,
	const char *group,
	sPcapStatData::sHelp *help_out,
	const char *section_type) const {
	*help_out = sPcapStatData::sHelp();
	stat_section.get_help(*help_out);
	string title = stat_section.title();
	if(title.empty() || title == "...") {
		title = fallback_title;
	}
	string descr = cleanHelpDescr(help_out->descr);
	return(addSection(sections, key, title.c_str(), group, descr.c_str(), section_type));
}

string cSensorStatLegend::build() const {
	sPcapStatData data;
	sPcapStatData::sHelp h;
	JsonExport root;
	root.add("schema_ver", SENSOR_STAT_SCHEMA_VER);
	JsonExport *sections = root.addObject("sections");

	// stat.calls
	{
		JsonExport *items = addStatSection(sections, "stat.calls", "calls", data.calls, "calls", &h);
		addItem(items, "active", "Active calls", "", "gauge", &h, "calls1");
		addItem(items, "registers_active", "Active registers", "", "gauge", &h, "reg1");
		addItem(items, "total", "Total calls in memory", "", "gauge", &h, "calls2");
		addItem(items, "storing", "Calls to storing", "", "counter", &h, "storing");
		addItem(items, "registers_total", "Total registers in memory", "", "gauge", &h, "reg2");
	}
	// stat.audio
	{
		JsonExport *items = addStatSection(sections, "stat.audio", "audio", data.audio, "media", &h);
		addItem(items, "queue_size", "Audio queue", "", "gauge", &h, "queue");
		addItem(items, "threads", "Audio threads", "", "gauge", &h, "threads");
	}
	// stat.transcribe
	{
		JsonExport *items = addStatSection(sections, "stat.transcribe", "transcribe", data.transcribe, "media", &h);
		addItem(items, "queue_size", "Transcribe queue", "", "gauge", &h, "queue");
		addItem(items, "count_threads", "Transcribe threads", "", "gauge", &h, "threads");
	}
	// stat.ss7
	{
		JsonExport *items = addStatSection(sections, "stat.ss7", "ss7", data.ss7, "signaling", &h);
		addItem(items, "listmap_size", "SS7 sessions", "", "gauge", &h, "sessions");
		addItem(items, "queue_size", "SS7 queue", "", "gauge", &h, "queue");
	}
	// stat.ps
	{
		JsonExport *items = addStatSection(sections, "stat.ps", "PS", data.ps, "calls", &h);
		addItem(items, "calls_new", "New calls/s", "1/s", "rate", &h, "cnew");
		addItem(items, "calls_cleanup", "Cleaned calls/s", "1/s", "rate", &h, "cclean");
		addItem(items, "calls_for_save", "Calls queued for save/s", "1/s", "rate", &h, "csave");
		addItem(items, "calls_saved", "Calls saved/s", "1/s", "rate", &h, "csaved");
		addItem(items, "registers_new", "New registers/s", "1/s", "rate", &h, "rnew");
		addItem(items, "registers_cleanup", "Cleaned registers/s", "1/s", "rate", &h, "rclean");
		addItem(items, "packets_sip_all", "SIP packets/s", "p/s", "rate", &h, "sip");
		addItem(items, "packets_sip_all_parsed", "Parsed SIP packets/s", "p/s", "rate", &h, "sipok");
		addItem(items, "packets_sip_register", "SIP REGISTER/s", "p/s", "rate", &h, "sipreg");
		addItem(items, "packets_sip_message", "SIP MESSAGE/s", "p/s", "rate", &h, "sipmsg");
		addItem(items, "packets_rtp", "RTP packets/s", "p/s", "rate", &h, "rtp");
		addItem(items, "packets_rtp_sdp_multi", "RTP call assignments/s", "p/s", "rate", &h, "rtpcall");
		addItem(items, "packets_all", "All packets/s", "p/s", "rate", &h, "all");
		addItem(items, "packets_debug", "User debug counters", "p/s", "array_rate", &h, "user");
	}
	// stat.sqlf
	{
		JsonExport *items = addStatSection(sections, "stat.sqlf", "SQLf", data.sqlf, "database", &h);
		addItem(items, "queues", "Queue files by type", "files", "map_gauge", &h, "files");
		addItem(items, "queues_proc", "Processing queue files", "files", "map_gauge", NULL, NULL, "Per-queue processing counters (verbose)");
		addItem(items, "avg_delay", "Avg store query delay", "s", "gauge", &h, "delay");
		addItem(items, "query_count", "SQL files query count", "", "counter", NULL, NULL, "SQL store query count in period");
	}
	// stat.sqlq
	{
		JsonExport *items = addStatSection(sections, "stat.sqlq", "SQLq", data.sqlq, "database", &h);
		addItem(items, "cloud_size", "Cloud queue sum", "rows", "gauge", &h, "rows", "Sum of all SQL queues in cloud mode");
		addItem(items, "queues", "Rows per queue/thread", "rows", "map_gauge", &h, "rows");
		addItem(items, "avg_delay_std", "Avg query delay", "s", "gauge", &h, "delay");
		addItem(items, "count_std", "Queries/s", "q/s", "rate", &h, "queries");
		addItem(items, "avg_delay_redirect", "Avg redirect query delay", "s", "gauge", &h, "rdelay");
		addItem(items, "count_redirect", "Redirect queries/s", "q/s", "rate", &h, "rqueries");
		addItem(items, "insert_count", "Inserted rows/s", "i/s", "rate", &h, "inserts");
	}
	// stat.heap
	{
		JsonExport *items = addStatSection(sections, "stat.heap", "heap", data.heap, "buffers", &h);
		addItem(items, "all_perc", "Total packet buffer", "%", "gauge", NULL, NULL, "Combined packet buffer fill");
		addItem(items, "used_perc", "Used packet buffer", "%", "gauge", &h, "used");
		addItem(items, "trash_perc", "Trash packet buffer", "%", "gauge", &h, "trash");
		addItem(items, "trash_min_time", "Trash min time", "ms", "gauge", NULL, NULL, "Min block age in trash");
		addItem(items, "trash_max_time", "Trash max time", "ms", "gauge", NULL, NULL, "Max block age in trash");
		addItem(items, "pool_perc", "DPDK pool usage", "%", "gauge", &h, "pool");
		addItem(items, "async_write_perc", "Async write buffer", "%", "gauge", &h, "async");
	}
	// stat.deq
	{
		JsonExport *items = addStatSection(sections, "stat.deq", "deq", data.deq, "buffers", &h);
		addItem(items, "used_perc", "Dequeue buffer used", "%", "gauge", &h, "used");
		addItem(items, "window", "Dequeue time window", "ms", "gauge", &h, "window");
	}
	// stat.drop
	{
		JsonExport *items = addStatSection(sections, "stat.drop", "drop", data.drop, "capture", &h);
		addItem(items, "bypass_buffer_exceeded", "Bypass buffer exceeded", "", "counter", &h, "bypass");
		addItem(items, "ifaces", "Drops per interface", "packets", "map_counter", &h, "dropped");
		addItem(items, "packet_drops_count", "Total interface drops", "packets", "counter", NULL, NULL, "Total packets dropped across interfaces");
	}
	// stat.pb_disk_buffer
	{
		JsonExport *items = addStatSection(sections, "stat.pb_disk_buffer", "fileq", data.pb_disk_buffer, "buffers", &h);
		addItem(items, "mb", "Overflow file size", "MB", "gauge", &h, "used");
		addItem(items, "perc", "Overflow fill", "%", "gauge", &h, "fill");
	}
	// stat.pb_compress
	{
		JsonExport *items = addStatSection(sections, "stat.pb_compress", "comp", data.pb_compress, "buffers", &h);
		addItem(items, "value", "Compression ratio", "%", "gauge", &h, "ratio");
	}
	// stat.traffic
	{
		JsonExport *items = addStatSection(sections, "stat.traffic", "traffic", data.traffic, "traffic", &h);
		addItem(items, "mbps_in", "Input throughput", "Mb/s", "rate", &h, "in");
		addItem(items, "mbps_out", "Output throughput", "Mb/s", "rate", &h, "out");
		addItem(items, "pps_in", "Input packets/s", "p/s", "rate", NULL, NULL, "Input packet rate");
		addItem(items, "pps_out", "Output packets/s", "p/s", "rate", NULL, NULL, "Output packet rate");
		addItem(items, "packets_in_sum", "Input packets sum", "packets", "counter", NULL, NULL, "Total input packets");
		addItem(items, "packets_out_sum", "Output packets sum", "packets", "counter", NULL, NULL, "Total output packets");
	}
	// stat.disk_io
	{
		JsonExport *items = addStatSection(sections, "stat.disk_io", "IO", data.disk_io, "disk_io", &h);
		addItem(items, "base_ms", "Baseline write latency", "ms", "gauge", &h, "base");
		addItem(items, "lat_ms", "Write latency", "ms", "gauge", &h, "lat");
		addItem(items, "qdepth", "I/O queue depth", "", "gauge", &h, "queue");
		addItem(items, "util", "Disk utilization", "%", "gauge", &h, "util");
		addItem(items, "cap", "Used capacity", "%", "gauge", &h, "capacity");
		addItem(items, "write_mbs", "Write throughput", "MB/s", "rate", &h, "write");
		addItem(items, "read_mbs", "Read throughput", "MB/s", "rate", &h, "read");
		addItem(items, "wiops", "Write IOPS", "IOPS", "rate", &h, "wiops", "Write operations per second");
		addItem(items, "riops", "Read IOPS", "IOPS", "rate", &h, "riops", "Read operations per second");
		addItem(items, "state", "Saturation state", "", "string", &h, "state");
		addItem(items, "recal_pend", "Recalibration pending", "", "flag", &h, "RECAL_PEND");
		addItem(items, "calibrating", "Calibrating", "", "flag", NULL, NULL, "1 while disk I/O calibration is running");
		addItem(items, "cal_pct", "Calibration progress", "%", "gauge", NULL, NULL, "Disk calibration progress percentage");
	}
	// stat.cdq
	{
		JsonExport *items = addStatSection(sections, "stat.cdq", "cdq", data.cdq, "disk_io", &h);
		addItem(items, "files_queue", "Files queued", "files", "gauge", &h, "files");
		addItem(items, "mBps", "Transfer rate", "MB/s", "rate", &h, "rate");
	}
	// stat.tar_queue
	{
		JsonExport *items = addStatSection(sections, "stat.tar_queue", "tarQ", data.tar_queue, "compression", &h);
		addItem(items, "count", "Tar queue length", "files", "gauge", &h, "files");
	}
	// stat.tar_copy_queue
	{
		JsonExport *items = addStatSection(sections, "stat.tar_copy_queue", "tarMq", data.tar_copy_queue, "compression", &h);
		addItem(items, "length", "Tar copy queue", "files", "gauge", &h, "files");
	}
	// stat.tar_chunk_buffer
	{
		JsonExport *items = addStatSection(sections, "stat.tar_chunk_buffer", "tarB", data.tar_chunk_buffer, "compression", &h);
		addItem(items, "mb", "Tar chunk buffer", "MB", "gauge", &h, "size");
	}
	// stat.file_buffer
	{
		JsonExport *items = addStatSection(sections, "stat.file_buffer", "fileB", data.file_buffer, "compression", &h);
		addItem(items, "mb", "File buffer", "MB", "gauge", &h, "size");
	}
	// stat.tar_cpu
	{
		JsonExport *items = addStatSection(sections, "stat.tar_cpu", "tarCPU", data.tar_cpu, "compression", &h);
		addItem(items, "spool1", "Spool 1 tar threads", "%", "array_gauge", &h, "cpu");
		addItem(items, "spool1_threads", "Spool 1 tar thread count", "", "gauge", NULL, NULL, "Total tar worker threads on primary spool (including 0% idle)");
		addItem(items, "spool2", "Spool 2 tar threads", "%", "array_gauge", &h, "cpu");
		addItem(items, "spool2_threads", "Spool 2 tar thread count", "", "gauge", NULL, NULL, "Total tar worker threads on secondary spool (including 0% idle)");
	}
	// stat.read_threads
	{
		JsonExport *items = addStatSection(sections, "stat.read_threads", "t0i_<iface>_CPU", data.read_threads, "capture", &h, "map_by_iface");
		addItem(items, "mbps", "Interface throughput", "Mb/s", "rate", &h, "traffic");
		addItem(items, "cpu_main", "Read main CPU", "%", "gauge", &h, "main");
		addItem(items, "cpu_dpdk_worker", "DPDK worker CPU", "%", "gauge", &h, "dpdk_worker");
		addItem(items, "cpu_dpdk_rte_read", "DPDK RTE read CPUs", "%", "array_gauge", &h, "dpdk_rte_read");
		addItem(items, "dpdk_rte_read_count", "DPDK RTE read thread count", "", "gauge", NULL, NULL, "Total DPDK RTE read threads");
		addItem(items, "cpu_dpdk_rte_worker", "DPDK RTE worker CPU", "%", "gauge", &h, "dpdk_rte_worker");
		addItem(items, "cpu_dpdk_rte_worker_slave", "DPDK RTE worker slave CPU", "%", "gauge", &h, "dpdk_rte_worker_slave");
		addItem(items, "cpu_dpdk_rte_worker2", "DPDK RTE worker2 CPU", "%", "gauge", &h, "dpdk_rte_worker2");
		addItem(items, "cpu_detach", "Detach CPU", "%", "gauge", &h, "detach");
		addItem(items, "cpu_pcap_process", "pcap_process CPU", "%", "gauge", &h, "pcap_process");
		addItem(items, "cpu_defrag", "Defrag CPU", "%", "gauge", &h, "defrag");
		addItem(items, "cpu_md1", "md1 CPU", "%", "gauge", &h, "md1");
		addItem(items, "cpu_md2", "md2 CPU", "%", "gauge", &h, "md2");
		addItem(items, "cpu_dedup", "Dedup CPU", "%", "gauge", &h, "dedup");
		addItem(items, "cpu_service", "Service CPU", "%", "gauge", &h, "service");
		addItem(items, "aloc_stack", "Stack allocs", "", "counter");
		addItem(items, "alloc_alloc", "Heap allocs", "", "counter");
		addItem(items, "detach_aloc_stack", "Detach stack allocs", "", "counter");
		addItem(items, "detach_alloc_alloc", "Detach heap allocs", "", "counter");
	}
	// stat.t0
	{
		JsonExport *items = addStatSection(sections, "stat.t0", "t0CPU", data.t0, "capture", &h);
		addItem(items, "cpu_capture", "Capture CPU", "%", "gauge", &h, "capture");
		addItem(items, "cpu_write", "Write CPU", "%", "gauge", &h, "write");
		addItem(items, "cpu_next", "Next thread CPUs", "%", "array_gauge", &h, "next");
		addItem(items, "next_threads_count", "Next thread count", "", "gauge", NULL, NULL, "Total active t0 next threads");
	}
	// stat.t1
	{
		JsonExport *items = addStatSection(sections, "stat.t1", "t1CPU", data.t1, "pipeline", &h);
		addItem(items, "cpu_perc", "t1 CPU", "%", "gauge", &h, "cpu");
		addItem(items, "cpu_string", "t1 CPU string", "", "string");
	}
	// stat.t2
	{
		JsonExport *items = addStatSection(sections, "stat.t2", "t2CPU", data.t2, "pipeline", &h);
		addItem(items, "mirror", "Mirror CPU", "%", "gauge");
		addItem(items, "pb", "Packetbuffer dequeue CPU", "%", "gauge", &h, "pb");
		addItem(items, "detach", "Detach thread CPUs", "%", "array_gauge", &h, "- detach");
		addItem(items, "detach_next_count", "Detach next threads", "", "gauge", NULL, NULL, "Active detach next thread count");
		addItem(items, "defrag", "Defrag thread CPUs", "%", "array_gauge", &h, "- defrag");
		addItem(items, "defrag_next_count", "Defrag next threads", "", "gauge", NULL, NULL, "Active defrag next thread count");
		addItem(items, "esp", "ESP decrypt CPU", "%", "gauge", &h, "- esp");
		addItem(items, "dedup", "Dedup CPU", "%", "gauge", &h, "- dedup");
		addItem(items, "detach2", "Detach2 thread CPUs", "%", "array_gauge", &h, "- detach2");
		addItem(items, "detach2_next_count", "Detach2 next threads", "", "gauge", NULL, NULL, "Active detach2 next thread count");
		addItem(items, "ipacc", "IP accounting CPU", "%", "gauge", &h, "- ipacc");
		addItem(items, "preproc", "SIP preprocess stages", "%", "map_array_gauge", NULL, NULL, "Per-stage [main, next...] CPU (dx, d, s, cf, cp, o)");
		addItem(items, "preproc_next_count", "SIP preprocess next threads", "", "map_gauge", NULL, NULL, "Active next thread count per preprocess stage");
		addItem(items, "preproc_alloc", "SIP preprocess allocs", "", "map_array_counter", NULL, NULL, "Per-stage [stack, heap] alloc counters");
		addItem(items, "rh", "RTP hash thread CPUs", "%", "array_gauge", &h, "- rh");
		addItem(items, "rh_next_count", "RTP hash next threads", "", "gauge", NULL, NULL, "Active RTP hash next thread count");
		addItem(items, "rd", "RTP distribute thread CPUs", "%", "array_gauge", &h, "- rd");
		addItem(items, "rd_count", "RTP distribute threads", "", "gauge", NULL, NULL, "Total active RTP distribute threads");
		addItem(items, "sum", "t2 total CPU sum", "%", "gauge", &h, "sum");
	}
	// stat.rtp
	{
		JsonExport *items = addStatSection(sections, "stat.rtp", "tRTP_CPU", data.rtp, "rtp", &h);
		addItem(items, "cpu_sum", "RTP CPU sum", "%", "gauge", &h, "sum");
		addItem(items, "cpu_max", "RTP max thread CPU", "%", "gauge", &h, "max");
		addItem(items, "cpu_min", "RTP min thread CPU", "%", "gauge", NULL, NULL, "Lowest single RTP thread CPU");
		addItem(items, "threads_active", "Active RTP threads", "", "gauge", &h, "threads");
		addItem(items, "extend", "Extended RTP CPU string", "", "string");
	}
	// stat.http, webrtc, ssl, dtls, esp, sip_tcp, ipfix, hep, ribbonsbc
	{
		JsonExport *items = addStatSection(sections, "stat.http", "thttpCPU", data.http, "protocols", &h);
		addItem(items, "cpu_perc", "HTTP CPU", "%", "string");
	}
	{
		JsonExport *items = addStatSection(sections, "stat.webrtc", "twebrtcCPU", data.webrtc, "protocols", &h);
		addItem(items, "cpu_perc", "WebRTC CPU", "%", "string");
	}
	{
		JsonExport *items = addStatSection(sections, "stat.ssl", "tsslCPU", data.ssl, "protocols", &h);
		addItem(items, "cpu_perc", "SSL CPU", "%", "string");
	}
	{
		JsonExport *items = addStatSection(sections, "stat.dtls", "dtls", data.dtls, "protocols", &h);
		addItem(items, "queue_links", "DTLS queue links", "", "gauge", &h, "links");
		addItem(items, "queue_packets", "DTLS queue packets", "", "gauge", &h, "packets");
	}
	{
		JsonExport *items = addStatSection(sections, "stat.esp", "ESP", data.esp, "protocols", &h);
		addItem(items, "decrypt_ok", "Decrypted OK", "", "counter", &h, "decrypted");
		addItem(items, "decrypt_no_key", "No key", "", "counter", &h, "nokey");
		addItem(items, "decrypt_failed", "Decrypt failed", "", "counter", &h, "failed");
		addItem(items, "packet_bad", "Bad packets", "", "counter", &h, "bad");
		addItem(items, "key_found", "Keys found", "", "counter", &h, "keys");
		addItem(items, "sa_created", "SAs created", "", "counter", &h, "keysets");
		addItem(items, "decrypt_learned_spi", "Learned SPI", "", "counter", &h, "learned");
		addItem(items, "reassembly_used", "Reassembly used", "", "counter", &h, "segments");
		addItem(items, "incomplete_header", "Incomplete header", "", "counter", &h, "noheader");
		addItem(items, "expires_updated", "Expires updated", "", "counter", &h, "expires");
	}
	{
		JsonExport *items = addStatSection(sections, "stat.sip_tcp", "tsip_tcpCPU", data.sip_tcp, "signaling", &h);
		addItem(items, "cpu_perc", "SIP TCP stat", "", "string");
	}
	{
		JsonExport *items = addStatSection(sections, "stat.ipfix", "ipfix", data.ipfix, "protocols", &h);
		addItem(items, "value", "IPFIX counters", "", "string");
	}
	{
		JsonExport *items = addStatSection(sections, "stat.hep", "hep", data.hep, "protocols", &h);
		addItem(items, "value", "HEP counters", "", "string");
	}
	{
		JsonExport *items = addStatSection(sections, "stat.ribbonsbc", "ribbonsbc", data.ribbonsbc, "protocols", &h);
		addItem(items, "value", "Ribbon SBC counters", "", "string");
	}
	// stat.async_close_cpu, async_close_queue, storing
	{
		JsonExport *items = addStatSection(sections, "stat.async_close_cpu", "tacCPU", data.async_close_cpu, "disk_io", &h);
		addItem(items, "cpu", "Async close CPUs", "%", "array_gauge", &h, "cpu");
		addItem(items, "threads_count", "Async close thread count", "", "gauge", NULL, NULL, "Total async close worker threads");
	}
	{
		JsonExport *items = addStatSection(sections, "stat.async_close_queue", "tacQ", data.async_close_queue, "disk_io", &h);
		addItem(items, "queue", "Async close queues", "", "array_gauge", &h, "queue");
	}
	{
		JsonExport *items = addStatSection(sections, "stat.storing", "storing", data.storing, "database", &h);
		addItem(items, "cpu", "Storing thread CPUs", "%", "array_gauge", &h, "cpu");
		addItem(items, "threads_count", "Storing thread count", "", "gauge", NULL, NULL, "Total storing threads (main + next)");
		addItem(items, "next_count", "Storing next threads", "", "gauge", NULL, NULL, "Active storing next thread count");
	}
	// stat.charts, charts_ext, charts_store
	{
		JsonExport *items = addStatSection(sections, "stat.charts", "charts", data.charts, "charts", &h);
		addItem(items, "cpu_perc", "Charts CPU", "%", "string", &h, "cpu");
		addItem(items, "threads_count", "Charts thread count", "", "gauge", NULL, NULL, "Total charts worker threads (main + next)");
		addItem(items, "next_count", "Charts next threads", "", "gauge", NULL, NULL, "Active charts next thread count");
		addItem(items, "requests", "Charts requests", "", "counter", &h, "requests");
		addItem(items, "requests_per_s", "Charts requests/s", "1/s", "rate", &h, "rate");
		addItem(items, "queue_size", "Charts queue", "", "gauge", &h, "queue");
		addItem(items, "remote_queue_size", "Remote charts queue", "", "gauge", &h, "remote");
	}
	{
		JsonExport *items = addStatSection(sections, "stat.charts_ext", "charts_ext", data.charts_ext, "charts", &h);
		addItem(items, "calls", "Evaluated calls", "", "counter");
		addItem(items, "filters", "Filter time/call", "us", "gauge", &h, "filters");
		addItem(items, "other", "Other time/call", "us", "gauge", &h, "other");
		addItem(items, "native", "Native filter time/call", "us", "gauge", &h, "native");
		addItem(items, "sql", "SQL filter time/call", "us", "gauge", &h, "sql");
		addItem(items, "native_cache", "Native cache time/call", "us", "gauge", &h, "native_cache");
		addItem(items, "native_cache_hit", "Native cache hit rate", "%", "gauge", &h, "native_cache_hit");
		addItem(items, "sql_cache_hit", "SQL cache hit rate", "%", "gauge", &h, "sql_cache_hit");
		addItem(items, "native_evals", "Native evals/call", "", "gauge", &h, "native_evals");
		addItem(items, "sql_evals", "SQL evals/call", "", "gauge", &h, "sql_evals");
		addItem(items, "diff_ids", "Diff series IDs", "", "string", &h, "diff_ids");
	}
	{
		JsonExport *items = addStatSection(sections, "stat.charts_store", "chartsStoreCPU", data.charts_store, "charts", &h);
		addItem(items, "cpu_perc", "Charts store CPU", "%", "gauge", &h, "cpu");
	}
	// stat.ipacc, ipacc_buffer, rrd, dedup
	{
		JsonExport *items = addStatSection(sections, "stat.ipacc", "tipaccCPU", data.ipacc, "ipacc", &h);
		addItem(items, "cpu_perc", "IPacc CPU", "%", "string");
		addItem(items, "save_threads_count", "IPacc save thread count", "", "gauge", NULL, NULL, "Total ipacc save threads (main + next)");
		addItem(items, "next_count", "IPacc next save threads", "", "gauge", NULL, NULL, "Active ipacc next save thread count");
	}
	{
		JsonExport *items = addStatSection(sections, "stat.ipacc_buffer", "ipacc_buffer", data.ipacc_buffer, "ipacc", &h);
		addItem(items, "buffer_length", "Buffer length", "", "gauge", &h, "records");
		addItem(items, "buffer_size", "Buffer size", "", "gauge", &h, "buffers");
	}
	{
		JsonExport *items = addStatSection(sections, "stat.rrd", "RRD", data.rrd, "charts", &h);
		addItem(items, "cpu_perc", "RRD CPU", "%", "gauge", &h, "cpu");
	}
	{
		JsonExport *items = addStatSection(sections, "stat.dedup", "DUPL", data.dedup, "pipeline", &h);
		addItem(items, "counter", "Duplicates", "", "counter", &h, "duplicates");
		addItem(items, "collisions", "Hash collisions", "", "counter", &h, "collisions");
	}
	// stat.rss_vsz, hugepages, tcm_alloc, heap_hashtable
	{
		JsonExport *items = addStatSection(sections, "stat.rss_vsz", "RSS/VSZ", data.rss_vsz, "memory", &h);
		addItem(items, "rss_mb", "RSS memory", "MB", "gauge", &h, "rss");
		addItem(items, "vsz_mb", "VSZ memory", "MB", "gauge", &h, "vsz");
	}
	{
		JsonExport *items = addStatSection(sections, "stat.hugepages", "HP", data.hugepages, "memory", &h);
		addItem(items, "base_mb", "Hugepages allocated", "MB", "gauge", &h, "size");
	}
	{
		JsonExport *items = addStatSection(sections, "stat.tcm_alloc", "TCM", data.tcm_alloc, "memory", &h);
		addItem(items, "heap", "Heap size", "MB", "gauge", &h, "heap");
		addItem(items, "alloc", "Allocated bytes", "MB", "gauge", &h, "alloc");
		addItem(items, "free", "Pageheap free", "MB", "gauge", &h, "free");
		addItem(items, "unmapped", "Pageheap unmapped", "MB", "gauge", &h, "unmapped");
		addItem(items, "thread_cache", "Thread caches", "MB", "gauge", &h, "cache");
	}
	{
		JsonExport *items = addStatSection(sections, "stat.heap_hashtable", "HEAP_HASHTABLE", data.heap_hashtable, "memory", &h);
		addItem(items, "alloc_mb", "Allocated memory", "MB", "gauge", &h, "alloc");
		addItem(items, "size_mb", "Heap size", "MB", "gauge", &h, "size");
	}
	// stat.load_avg, tlb, external_error
	{
		JsonExport *items = addStatSection(sections, "stat.load_avg", "LA", data.load_avg, "cpu_system", &h);
		addItem(items, "la1", "Load average 1m", "", "gauge", &h, "la1");
		addItem(items, "la5", "Load average 5m", "", "gauge", &h, "la5");
		addItem(items, "la15", "Load average 15m", "", "gauge", &h, "la15");
		addItem(items, "cpu_count", "Logical CPU count", "", "gauge", &h, "cpus");
		addItem(items, "cpu_ht", "Hyperthreading", "", "flag", &h, "h");
		addItem(items, "uptime_hours", "System uptime", "h", "gauge");
		addItem(items, "overload", "Overload indicator", "", "flag", &h, "*");
	}
	{
		JsonExport *items = addStatSection(sections, "stat.tlb", "TLB", data.tlb, "cpu_system", &h);
		addItem(items, "count", "TLB shootdowns/s", "1/s", "rate", &h, "rate");
		addItem(items, "high", "High TLB indicator", "", "flag", &h, "*");
	}
	{
		JsonExport *items = addStatSection(sections, "stat.external_error", "external_error", data.external_error, "system", &h);
		addItem(items, "message", "Error message", "", "string", &h, "message");
	}
	// threads
	{
		JsonExport *items = addSection(sections, "threads", "threads", "cpu_threads",
			"CPU summary of all voipmonitor threads split into log-line threads vs grouped other threads (cThreadMonitor)");
		addItem(items, "cpu_all", "Total sniffer CPU", "%", "gauge", NULL, "ALL", "Sum of CPU % across all registered sniffer threads");
		addItem(items, "cpu_logged", "Logged threads CPU", "%", "gauge", NULL, NULL, "Sum of CPU % of threads already detailed in stat.*");
		addItem(items, "cpu_other", "Other threads CPU", "%", "gauge", NULL, NULL, "Sum of CPU % of sniffer threads not detailed in stat.*");
		addItem(items, "d_state", "Threads in D state", "", "gauge", NULL, "D", "Sniffer threads blocked in uninterruptible I/O sleep");
		addItem(items, "count", "Total registered threads", "", "gauge");
		addItem(items, "count_logged", "Logged thread count", "", "gauge", NULL, NULL, "Registered threads covered by stat.*");
		addItem(items, "count_other", "Other thread count", "", "gauge", NULL, NULL, "Registered threads not covered by stat.*");
		addItem(items, "min_cpu", "Filter threshold", "%", "meta", NULL, NULL, "Min group CPU % for single-thread other entries (multi-thread pools and D-state always included)");
		JsonExport *other_item = items->addObject("other");
		other_item->add("label", "Grouped non-logged threads");
		other_item->add("unit", "%");
		other_item->add("type", "list_object");
		other_item->add("descr", "Non-logged sniffer threads grouped by role (e.g. manager connections, sql store, cleanup_calls)");
		JsonExport *other_fields = other_item->addObject("fields");
		other_fields->add("name", "Normalized thread group name");
		other_fields->add("cpu", "Thread CPU % (single-thread entry, count == 1)");
		other_fields->add("count", "Total registered threads in group including 0% idle (grouped entry, count > 1)");
		other_fields->add("sum", "Sum of CPU % across group (grouped entry, count > 1)");
		other_fields->add("min", "Minimum thread CPU % in group (grouped entry, count > 1)");
		other_fields->add("max", "Maximum thread CPU % in group (grouped entry, count > 1)");
		other_fields->add("avg", "Average thread CPU % in group, sum / count (grouped entry, count > 1)");
		other_fields->add("d", "Threads in D state in group (included when > 0)");
		JsonExport *list_item = items->addObject("list");
		list_item->add("label", "Per-thread extended list");
		list_item->add("unit", "%");
		list_item->add("type", "list_object");
		list_item->add("descr", "Detailed per-TID list emitted only when save_sensor_stat_threads_ext = yes");
		JsonExport *fields = list_item->addObject("fields");
		fields->add("name", "Thread description");
		fields->add("tid", "Linux TID");
		fields->add("cpu", "Thread CPU %");
		fields->add("state", "Process state (omitted when S or R)");
		fields->add("cs_nv", "Non-voluntary context switches (ext)");
		fields->add("cs_v", "Voluntary context switches (ext)");
		fields->add("usl", "Usleep time % (ext)");
		fields->add("tr", "Thread packet/byte traffic stats (ext)");
		fields->add("bp", "Buffer push stats (ext)");
	}
	// sys
	{
		JsonExport *items = addSection(sections, "sys", "other_processes", "cpu_system",
			"Host-wide CPU breakdown and top non-voipmonitor processes (cProcessMonitor)");
		addItem(items, "cpu_all", "All processes CPU", "%", "gauge", NULL, "ALL", "Sum of voipmonitor + other processes CPU %");
		addItem(items, "cpu_self", "voipmonitor process CPU", "%", "gauge", NULL, "self", "Total CPU % of voipmonitor process from /proc/<pid>/stat");
		addItem(items, "cpu_other", "Other processes CPU", "%", "gauge", NULL, "other", "Sum of CPU % of all non-voipmonitor processes");
		addItem(items, "d_state", "Other procs in D state", "", "gauge", NULL, "D", "Non-voipmonitor processes in uninterruptible sleep");
		addItem(items, "us", "System user CPU", "%", "gauge", NULL, "us", "System-wide user CPU (scaled by cpu_count * 100%)");
		addItem(items, "sy", "System kernel CPU", "%", "gauge", NULL, "sy", "System-wide kernel CPU (scaled by cpu_count * 100%)");
		addItem(items, "id", "System idle CPU", "%", "gauge", NULL, "id", "System-wide idle CPU (scaled by cpu_count * 100%)");
		addItem(items, "wa", "System iowait CPU", "%", "gauge", NULL, "wa", "System-wide iowait CPU (scaled by cpu_count * 100%)");
		addItem(items, "min_cpu", "Filter threshold", "%", "meta", NULL, NULL, "Min CPU % used to filter procs (D-state processes always included)");
		JsonExport *procs_item = items->addObject("procs");
		procs_item->add("label", "Top external processes");
		procs_item->add("unit", "%");
		procs_item->add("type", "list_object");
		JsonExport *fields = procs_item->addObject("fields");
		fields->add("comm", "Process name");
		fields->add("pid", "PID");
		fields->add("cpu", "Process CPU %");
		fields->add("state", "Process state (included when D)");
	}

	return(root.getJson());
}


bool cSensorStatExport::sOtherThreadGroup::operator < (const sOtherThreadGroup &other) const {
	if(sum != other.sum) {
		return(sum > other.sum);
	}
	if(count != other.count) {
		return(count > other.count);
	}
	return(name < other.name);
}

double cSensorStatExport::normalizeFloat(double val, unsigned decimals) const {
	if(!isfinite(val)) {
		return(0.0);
	}
	double scale = 1.0;
	for(unsigned i = 0; i < decimals; i++) {
		scale *= 10.0;
	}
	val = round(val * scale) / scale;
	if(!isfinite(val) || val == 0.0) {
		val = 0.0;
	}
	return(val);
}

void cSensorStatExport::addFloat(JsonExport *obj, const char *name, double val, unsigned decimals) const {
	obj->add(name, floatToString(normalizeFloat(val, decimals), decimals, true), JsonExport::_number);
}

void cSensorStatExport::addUInt(JsonExport *obj, const char *name, u_int64_t val) const {
	obj->add(name, intToString(val), JsonExport::_number);
}

void cSensorStatExport::addInt(JsonExport *obj, const char *name, int64_t val) const {
	obj->add(name, intToString(val), JsonExport::_number);
}

void cSensorStatExport::addFloatArray(JsonExport *obj, const char *name, const vector_simple<double> &vec, unsigned decimals) const {
	JsonExport *arr = obj->addArray(name);
	for(size_t i = 0; i < vec.size(); i++) {
		if(vec.isSet(i)) {
			addFloat(arr, NULL, vec[i], decimals);
		}
	}
}

void cSensorStatExport::addMainAndNextFloatArray(JsonExport *obj, const char *name, double main_val, const vector_simple<double> &next_vec, unsigned decimals) const {
	JsonExport *arr = obj->addArray(name);
	addFloat(arr, NULL, main_val, decimals);
	for(size_t i = 0; i < next_vec.size(); i++) {
		if(next_vec.isSet(i)) {
			addFloat(arr, NULL, next_vec[i], decimals);
		}
	}
}

string cSensorStatExport::safeKey(const string &key) const {
	return(json_string_escape(key.c_str()));
}

bool cSensorStatExport::startsWith(const string &str, const char *prefix) const {
	size_t len = strlen(prefix);
	return(str.size() >= len && str.compare(0, len, prefix) == 0);
}

string cSensorStatExport::normalizeOtherThreadGroup(const string &name) const {
	if(startsWith(name, "sql store ")) {
		return("sql store");
	}
	if(startsWith(name, "query cache - load ")) {
		return("query cache - load");
	}
	if(startsWith(name, "pb - client ")) {
		return("pb - client");
	}
	return(name);
}

void cSensorStatExport::exportPcapStat(const sPcapStatData &stat, JsonExport *out) const {
	// calls
	if(stat.calls.valid) {
		JsonExport *o = out->addObject("calls");
		addUInt(o, "active", stat.calls.active);
		addUInt(o, "registers_active", stat.calls.registers_active);
		addUInt(o, "total", stat.calls.total);
		if(stat.calls.storing) {
			addUInt(o, "storing", stat.calls.storing);
		}
		addUInt(o, "registers_total", stat.calls.registers_total);
	}
	// audio
	if(stat.audio.valid) {
		JsonExport *o = out->addObject("audio");
		addUInt(o, "queue_size", stat.audio.queue_size);
		addUInt(o, "threads", stat.audio.threads);
	}
	// transcribe
	if(stat.transcribe.valid) {
		JsonExport *o = out->addObject("transcribe");
		addUInt(o, "queue_size", stat.transcribe.queue_size);
		addUInt(o, "count_threads", stat.transcribe.count_threads);
	}
	// ss7
	if(stat.ss7.valid) {
		JsonExport *o = out->addObject("ss7");
		addUInt(o, "listmap_size", stat.ss7.listmap_size);
		addUInt(o, "queue_size", stat.ss7.queue_size);
	}
	// ps
	if(stat.ps.valid) {
		JsonExport *o = out->addObject("ps");
		if(stat.ps.calls_new_valid) addUInt(o, "calls_new", stat.ps.calls_new);
		if(stat.ps.calls_cleanup_valid) addUInt(o, "calls_cleanup", stat.ps.calls_cleanup);
		if(stat.ps.calls_for_save_valid) addUInt(o, "calls_for_save", stat.ps.calls_for_save);
		if(stat.ps.calls_saved_valid) addUInt(o, "calls_saved", stat.ps.calls_saved);
		if(stat.ps.registers_new_valid) addUInt(o, "registers_new", stat.ps.registers_new);
		if(stat.ps.registers_cleanup_valid) addUInt(o, "registers_cleanup", stat.ps.registers_cleanup);
		if(stat.ps.packets_sip_all_valid) addUInt(o, "packets_sip_all", stat.ps.packets_sip_all);
		if(stat.ps.packets_sip_all_parsed_valid) addUInt(o, "packets_sip_all_parsed", stat.ps.packets_sip_all_parsed);
		if(stat.ps.packets_sip_register_valid) addUInt(o, "packets_sip_register", stat.ps.packets_sip_register);
		if(stat.ps.packets_sip_message_valid) addUInt(o, "packets_sip_message", stat.ps.packets_sip_message);
		if(stat.ps.packets_rtp_valid) addUInt(o, "packets_rtp", stat.ps.packets_rtp);
		if(stat.ps.packets_rtp_sdp_multi_valid) addUInt(o, "packets_rtp_sdp_multi", stat.ps.packets_rtp_sdp_multi);
		if(stat.ps.packets_all_valid) addUInt(o, "packets_all", stat.ps.packets_all);
		bool has_dbg = false;
		for(size_t i = 0; i < stat.ps.packets_debug.size(); i++) {
			if(stat.ps.packets_debug.isSet(i)) {
				has_dbg = true;
				break;
			}
		}
		if(has_dbg) {
			JsonExport *arr = o->addArray("packets_debug");
			for(size_t i = 0; i < stat.ps.packets_debug.size(); i++) {
				if(stat.ps.packets_debug.isSet(i)) {
					addUInt(arr, NULL, stat.ps.packets_debug[i]);
				}
			}
		}
	}
	// sqlf
	if(stat.sqlf.valid) {
		JsonExport *o = out->addObject("sqlf");
		bool has_items = false;
		for(size_t i = 0; i < stat.sqlf.items.size(); i++) {
			if(stat.sqlf.items.isSet(i)) {
				has_items = true;
				break;
			}
		}
		if(has_items) {
			JsonExport *q = o->addObject("queues");
			for(size_t i = 0; i < stat.sqlf.items.size(); i++) {
				if(stat.sqlf.items.isSet(i)) {
					addInt(q, safeKey(string(stat.sqlf.items[i].id_main_str)).c_str(), stat.sqlf.items[i].count);
				}
			}
		}
		if(stat.sqlf.avg_delay) {
			addFloat(o, "avg_delay", (double)stat.sqlf.avg_delay / 1000.0, 3);
		}
		if(stat.sqlf.query_count) {
			addUInt(o, "query_count", stat.sqlf.query_count);
		}
		bool has_proc = false;
		for(size_t i = 0; i < stat.sqlf.items_proc.size(); i++) {
			if(stat.sqlf.items_proc.isSet(i)) {
				has_proc = true;
				break;
			}
		}
		if(has_proc) {
			JsonExport *qp = o->addObject("queues_proc");
			for(size_t i = 0; i < stat.sqlf.items_proc.size(); i++) {
				if(stat.sqlf.items_proc.isSet(i)) {
					string k = intToString(stat.sqlf.items_proc[i].id_main) + "_" + intToString(stat.sqlf.items_proc[i].id_2);
					addInt(qp, k.c_str(), stat.sqlf.items_proc[i].count);
				}
			}
		}
	}
	// sqlq
	if(stat.sqlq.valid) {
		JsonExport *o = out->addObject("sqlq");
		if(stat.sqlq.cloud_mode) {
			addInt(o, "cloud_size", stat.sqlq.cloud_size);
		} else {
			bool has_items = false;
			for(size_t i = 0; i < stat.sqlq.items.size(); i++) {
				if(stat.sqlq.items.isSet(i)) {
					has_items = true;
					break;
				}
			}
			if(has_items) {
				JsonExport *q = o->addObject("queues");
				for(size_t i = 0; i < stat.sqlq.items.size(); i++) {
					if(stat.sqlq.items.isSet(i)) {
						string k = string(stat.sqlq.items[i].id_main_str) + intToString(stat.sqlq.items[i].id_2);
						addInt(q, safeKey(k).c_str(), stat.sqlq.items[i].size);
					}
				}
			}
		}
		if(stat.sqlq.avg_delay_std) addFloat(o, "avg_delay_std", (double)stat.sqlq.avg_delay_std / 1000.0, 3);
		if(stat.sqlq.count_std) addUInt(o, "count_std", stat.sqlq.count_std);
		if(stat.sqlq.avg_delay_redirect) addFloat(o, "avg_delay_redirect", (double)stat.sqlq.avg_delay_redirect / 1000.0, 3);
		if(stat.sqlq.count_redirect) addUInt(o, "count_redirect", stat.sqlq.count_redirect);
		if(stat.sqlq.insert_count) addUInt(o, "insert_count", stat.sqlq.insert_count);
	}
	// heap
	if(stat.heap.valid) {
		JsonExport *o = out->addObject("heap");
		addFloat(o, "all_perc", stat.heap.all_perc, 2);
		addFloat(o, "used_perc", stat.heap.used_perc, 2);
		addFloat(o, "trash_perc", stat.heap.trash_perc, 2);
		if(stat.heap.trash_time_valid) {
			addUInt(o, "trash_min_time", stat.heap.trash_min_time);
			addUInt(o, "trash_max_time", stat.heap.trash_max_time);
		}
		if(stat.heap.pool_valid) addFloat(o, "pool_perc", stat.heap.pool_perc, 2);
		if(stat.heap.async_valid) addFloat(o, "async_write_perc", stat.heap.async_write_perc, 2);
	}
	// deq
	if(stat.deq.valid) {
		JsonExport *o = out->addObject("deq");
		addFloat(o, "used_perc", stat.deq.used_perc, 2);
		addUInt(o, "window", stat.deq.window);
	}
	// drop
	if(stat.drop.valid) {
		JsonExport *o = out->addObject("drop");
		if(stat.drop.bypass_buffer_exceeded) {
			addUInt(o, "bypass_buffer_exceeded", stat.drop.bypass_buffer_exceeded);
		}
		bool has_drops = false;
		for(size_t i = 0; i < stat.drop.packet_drops.size(); i++) {
			if(stat.drop.packet_drops.isSet(i)) {
				has_drops = true;
				break;
			}
		}
		if(has_drops) {
			JsonExport *ifaces = o->addObject("ifaces");
			for(size_t i = 0; i < stat.drop.packet_drops.size(); i++) {
				if(stat.drop.packet_drops.isSet(i)) {
					addUInt(ifaces, safeKey(string(stat.drop.packet_drops[i].interface_alias)).c_str(), stat.drop.packet_drops[i].count);
				}
			}
		}
		if(stat.drop.packet_drops_count) {
			addUInt(o, "packet_drops_count", stat.drop.packet_drops_count);
		}
	}
	// pb_disk_buffer
	if(stat.pb_disk_buffer.valid) {
		JsonExport *o = out->addObject("pb_disk_buffer");
		addFloat(o, "mb", stat.pb_disk_buffer.mb, 2);
		addFloat(o, "perc", stat.pb_disk_buffer.perc, 2);
	}
	// pb_compress
	if(stat.pb_compress.valid) {
		JsonExport *o = out->addObject("pb_compress");
		addFloat(o, "value", stat.pb_compress.value, 2);
	}
	// traffic
	if(stat.traffic.valid) {
		JsonExport *o = out->addObject("traffic");
		if(stat.traffic.mbps_in_valid) addFloat(o, "mbps_in", stat.traffic.mbps_in, 2);
		if(stat.traffic.mbps_out_valid) addFloat(o, "mbps_out", stat.traffic.mbps_out, 2);
		if(stat.traffic.pps_in_valid) addFloat(o, "pps_in", stat.traffic.pps_in, 0);
		if(stat.traffic.pps_out_valid) addFloat(o, "pps_out", stat.traffic.pps_out, 0);
		if(stat.traffic.packets_sum_valid) {
			addUInt(o, "packets_in_sum", stat.traffic.packets_in_sum);
			addUInt(o, "packets_out_sum", stat.traffic.packets_out_sum);
		}
	}
	// disk_io
	if(stat.disk_io.active || stat.disk_io.calibrating) {
		JsonExport *o = out->addObject("disk_io");
		if(stat.disk_io.active) {
			const sIOMetrics &m = stat.disk_io.metrics;
			addFloat(o, "base_ms", m.baseline_latency_ms, 2);
			addFloat(o, "lat_ms", m.write_latency_ms, 2);
			addFloat(o, "qdepth", m.queue_depth, 2);
			addFloat(o, "util", m.utilization_pct, 2);
			addFloat(o, "cap", m.capacity_pct, 2);
			addFloat(o, "write_mbs", m.write_throughput_mbs, 2);
			addFloat(o, "read_mbs", m.read_throughput_mbs, 2);
			addFloat(o, "wiops", m.write_iops, 0);
			addFloat(o, "riops", m.read_iops, 0);
			const char *state_str = m.getStateString();
			if(state_str && state_str[0] && m.state != STATE_CALIBRATING) {
				o->add("state", state_str);
			}
			if(!stat.disk_io.status_string.empty() &&
			   strstr(stat.disk_io.status_string.c_str(), "RECAL_PEND") != NULL) {
				addInt(o, "recal_pend", 1);
			}
		}
		if(stat.disk_io.calibrating) {
			addInt(o, "calibrating", 1);
			if(stat.disk_io.calibration_progress) {
				addInt(o, "cal_pct", stat.disk_io.calibration_progress);
			}
		}
	}
	// cdq
	if(stat.cdq.valid) {
		JsonExport *o = out->addObject("cdq");
		addUInt(o, "files_queue", stat.cdq.files_queue);
		addFloat(o, "mBps", stat.cdq.mBps, 2);
	}
	// tar_queue
	if(stat.tar_queue.valid) {
		JsonExport *o = out->addObject("tar_queue");
		addUInt(o, "count", stat.tar_queue.count);
	}
	// tar_copy_queue
	if(stat.tar_copy_queue.valid) {
		JsonExport *o = out->addObject("tar_copy_queue");
		addUInt(o, "length", stat.tar_copy_queue.length);
	}
	// tar_chunk_buffer
	if(stat.tar_chunk_buffer.valid) {
		JsonExport *o = out->addObject("tar_chunk_buffer");
		addFloat(o, "mb", stat.tar_chunk_buffer.mb, 2);
	}
	// file_buffer
	if(stat.file_buffer.valid) {
		JsonExport *o = out->addObject("file_buffer");
		addFloat(o, "mb", stat.file_buffer.mb, 2);
	}
	// tar_cpu
	{
		bool has_s1 = false, has_s2 = false;
		for(size_t i = 0; i < stat.tar_cpu.cpu_spool1.size(); i++) {
			if(stat.tar_cpu.cpu_spool1.isSet(i)) { has_s1 = true; break; }
		}
		for(size_t i = 0; i < stat.tar_cpu.cpu_spool2.size(); i++) {
			if(stat.tar_cpu.cpu_spool2.isSet(i)) { has_s2 = true; break; }
		}
		if(has_s1 || has_s2 || stat.tar_cpu.threads_spool1 > 0 || stat.tar_cpu.threads_spool2 > 0) {
			JsonExport *o = out->addObject("tar_cpu");
			if(has_s1) addFloatArray(o, "spool1", stat.tar_cpu.cpu_spool1, 3);
			if(stat.tar_cpu.threads_spool1 > 0) addInt(o, "spool1_threads", stat.tar_cpu.threads_spool1);
			if(has_s2) addFloatArray(o, "spool2", stat.tar_cpu.cpu_spool2, 3);
			if(stat.tar_cpu.threads_spool2 > 0) addInt(o, "spool2_threads", stat.tar_cpu.threads_spool2);
		}
	}
	// read_threads
	{
		bool has_rt = false;
		for(size_t i = 0; i < stat.read_threads.threads.size(); i++) {
			if(stat.read_threads.threads.isSet(i)) { has_rt = true; break; }
		}
		if(has_rt) {
			JsonExport *o = out->addObject("read_threads");
			for(size_t i = 0; i < stat.read_threads.threads.size(); i++) {
				if(!stat.read_threads.threads.isSet(i)) continue;
				const sPcapStatData::sReadThreads::sReadThread &rt = stat.read_threads.threads[i];
				JsonExport *iface = o->addObject(safeKey(string(rt.interface_alias)).c_str());
				addFloat(iface, "mbps", rt.mbps, 2);
				if(rt.cpu_main_valid) addFloat(iface, "cpu_main", rt.cpu_main, 3);
				if(rt.aloc_stack || rt.alloc_alloc) {
					addUInt(iface, "aloc_stack", rt.aloc_stack);
					addUInt(iface, "alloc_alloc", rt.alloc_alloc);
				}
				if(rt.cpu_dpdk_worker_valid) addFloat(iface, "cpu_dpdk_worker", rt.cpu_dpdk_worker, 3);
				bool has_rte_read = false;
				for(size_t j = 0; j < rt.cpu_dpdk_rte_read.size(); j++) {
					if(rt.cpu_dpdk_rte_read.isSet(j)) { has_rte_read = true; break; }
				}
				if(has_rte_read) addFloatArray(iface, "cpu_dpdk_rte_read", rt.cpu_dpdk_rte_read, 3);
				if(rt.dpdk_rte_read_count > 0) addInt(iface, "dpdk_rte_read_count", rt.dpdk_rte_read_count);
				if(rt.cpu_dpdk_rte_worker_valid) addFloat(iface, "cpu_dpdk_rte_worker", rt.cpu_dpdk_rte_worker, 3);
				if(rt.cpu_dpdk_rte_worker_slave_valid) addFloat(iface, "cpu_dpdk_rte_worker_slave", rt.cpu_dpdk_rte_worker_slave, 3);
				if(rt.cpu_dpdk_rte_worker2_valid) addFloat(iface, "cpu_dpdk_rte_worker2", rt.cpu_dpdk_rte_worker2, 3);
				if(rt.cpu_detach_valid) addFloat(iface, "cpu_detach", rt.cpu_detach, 3);
				if(rt.detach_aloc_stack || rt.detach_alloc_alloc) {
					addUInt(iface, "detach_aloc_stack", rt.detach_aloc_stack);
					addUInt(iface, "detach_alloc_alloc", rt.detach_alloc_alloc);
				}
				if(rt.cpu_pcap_process_valid) addFloat(iface, "cpu_pcap_process", rt.cpu_pcap_process, 3);
				if(rt.cpu_defrag_valid) addFloat(iface, "cpu_defrag", rt.cpu_defrag, 3);
				if(rt.cpu_md1_valid) addFloat(iface, "cpu_md1", rt.cpu_md1, 3);
				if(rt.cpu_md2_valid) addFloat(iface, "cpu_md2", rt.cpu_md2, 3);
				if(rt.cpu_dedup_valid) addFloat(iface, "cpu_dedup", rt.cpu_dedup, 3);
				if(rt.cpu_service_valid) addFloat(iface, "cpu_service", rt.cpu_service, 3);
			}
		}
	}
	// t0
	if(stat.t0.valid) {
		JsonExport *o = out->addObject("t0");
		addFloat(o, "cpu_capture", stat.t0.cpu_capture, 3);
		if(stat.t0.cpu_write_valid) addFloat(o, "cpu_write", stat.t0.cpu_write, 3);
		bool has_next = false;
		for(size_t i = 0; i < stat.t0.cpu_next.size(); i++) {
			if(stat.t0.cpu_next.isSet(i)) { has_next = true; break; }
		}
		if(has_next) addFloatArray(o, "cpu_next", stat.t0.cpu_next, 3);
		if(stat.t0.next_threads_count > 0) addInt(o, "next_threads_count", stat.t0.next_threads_count);
	}
	// t1
	if(stat.t1.valid) {
		JsonExport *o = out->addObject("t1");
		if(!stat.t1.cpu_string.empty()) {
			o->add("cpu_string", string(stat.t1.cpu_string));
		} else {
			addFloat(o, "cpu_perc", stat.t1.cpu_perc, 3);
		}
	}
	// t2
	if(stat.t2.valid && (stat.t2.cpu_mirror_valid || stat.t2.cpu_pb_valid)) {
		JsonExport *o = out->addObject("t2");
		if(stat.t2.cpu_mirror_valid) {
			addFloat(o, "mirror", stat.t2.cpu_mirror, 3);
		} else if(stat.t2.cpu_pb_valid) {
			addFloat(o, "pb", stat.t2.cpu_pb, 3);
			if(stat.t2.cpu_detach_valid) {
				addMainAndNextFloatArray(o, "detach", stat.t2.cpu_detach, stat.t2.cpu_detach_next, 3);
				addInt(o, "detach_next_count", stat.t2.detach_next_count);
			}
			if(stat.t2.cpu_defrag_valid) {
				addMainAndNextFloatArray(o, "defrag", stat.t2.cpu_defrag, stat.t2.cpu_defrag_next, 3);
				addInt(o, "defrag_next_count", stat.t2.defrag_next_count);
			}
			if(stat.t2.cpu_esp_valid) addFloat(o, "esp", stat.t2.cpu_esp, 3);
			if(stat.t2.cpu_dedup_valid) addFloat(o, "dedup", stat.t2.cpu_dedup, 3);
			if(stat.t2.cpu_detach2_valid) {
				addMainAndNextFloatArray(o, "detach2", stat.t2.cpu_detach2, stat.t2.cpu_detach2_next, 3);
				addInt(o, "detach2_next_count", stat.t2.detach2_next_count);
			}
			if(stat.t2.cpu_ipacc_valid) addFloat(o, "ipacc", stat.t2.cpu_ipacc, 3);
			bool has_preproc = false;
			bool has_preproc_alloc = false;
			for(size_t i = 0; i < stat.t2.preproc.size(); i++) {
				if(stat.t2.preproc.isSet(i)) {
					has_preproc = true;
					if(stat.t2.preproc[i].aloc_stack || stat.t2.preproc[i].alloc_alloc) {
						has_preproc_alloc = true;
					}
				}
			}
			if(has_preproc) {
				JsonExport *pp = o->addObject("preproc");
				JsonExport *ppn = o->addObject("preproc_next_count");
				for(size_t i = 0; i < stat.t2.preproc.size(); i++) {
					if(!stat.t2.preproc.isSet(i)) continue;
					const sPcapStatData::sT2::sPreproc &p = stat.t2.preproc[i];
					string pkey = safeKey(string(p.name));
					addMainAndNextFloatArray(pp, pkey.c_str(), p.cpu, p.cpu_next, 3);
					addInt(ppn, pkey.c_str(), p.next_count);
				}
			}
			if(has_preproc_alloc) {
				JsonExport *ppa = o->addObject("preproc_alloc");
				for(size_t i = 0; i < stat.t2.preproc.size(); i++) {
					if(!stat.t2.preproc.isSet(i)) continue;
					const sPcapStatData::sT2::sPreproc &p = stat.t2.preproc[i];
					if(p.aloc_stack || p.alloc_alloc) {
						JsonExport *arr = ppa->addArray(safeKey(string(p.name)).c_str());
						addUInt(arr, NULL, p.aloc_stack);
						addUInt(arr, NULL, p.alloc_alloc);
					}
				}
			}
			if(stat.t2.cpu_rtp_rh_main_valid || stat.t2.rtp_rh_next_count > 0) {
				if(stat.t2.cpu_rtp_rh_main_valid) {
					addMainAndNextFloatArray(o, "rh", stat.t2.cpu_rtp_rh_main, stat.t2.cpu_rtp_rh_next, 3);
				}
				addInt(o, "rh_next_count", stat.t2.rtp_rh_next_count);
			}
			bool has_rd = false;
			for(size_t i = 0; i < stat.t2.cpu_rtp_rd.size(); i++) {
				if(stat.t2.cpu_rtp_rd.isSet(i)) { has_rd = true; break; }
			}
			if(has_rd || stat.t2.rtp_rd_count > 0) {
				if(has_rd) {
					addFloatArray(o, "rd", stat.t2.cpu_rtp_rd, 3);
				}
				addInt(o, "rd_count", stat.t2.rtp_rd_count);
			}
			if(stat.t2.threads_count > 1) {
				addFloat(o, "sum", stat.t2.cpu_sum, 3);
			}
		}
	}
	// rtp
	if(stat.rtp.valid) {
		JsonExport *o = out->addObject("rtp");
		addFloat(o, "cpu_sum", stat.rtp.cpu_sum, 3);
		addFloat(o, "cpu_max", stat.rtp.cpu_max, 3);
		addFloat(o, "cpu_min", stat.rtp.cpu_min, 3);
		if(!stat.rtp.extend.empty()) {
			o->add("extend", string(stat.rtp.extend));
		}
		addInt(o, "threads_active", stat.rtp.threads_active);
	}
	// http, webrtc, ssl, dtls, esp, sip_tcp, ipfix, hep, ribbonsbc
	if(stat.http.valid) {
		JsonExport *o = out->addObject("http");
		o->add("cpu_perc", string(stat.http.cpu_perc));
	}
	if(stat.webrtc.valid) {
		JsonExport *o = out->addObject("webrtc");
		o->add("cpu_perc", string(stat.webrtc.cpu_perc));
	}
	if(stat.ssl.valid) {
		JsonExport *o = out->addObject("ssl");
		o->add("cpu_perc", string(stat.ssl.cpu_perc));
	}
	if(stat.dtls.valid) {
		JsonExport *o = out->addObject("dtls");
		addUInt(o, "queue_links", stat.dtls.queue_links);
		addUInt(o, "queue_packets", stat.dtls.queue_packets);
	}
	if(stat.esp.valid) {
		JsonExport *o = out->addObject("esp");
		if(stat.esp.decrypt_ok) addUInt(o, "decrypt_ok", stat.esp.decrypt_ok);
		if(stat.esp.decrypt_no_key) addUInt(o, "decrypt_no_key", stat.esp.decrypt_no_key);
		if(stat.esp.decrypt_failed) addUInt(o, "decrypt_failed", stat.esp.decrypt_failed);
		if(stat.esp.packet_bad) addUInt(o, "packet_bad", stat.esp.packet_bad);
		if(stat.esp.key_found) addUInt(o, "key_found", stat.esp.key_found);
		if(stat.esp.sa_created) addUInt(o, "sa_created", stat.esp.sa_created);
		if(stat.esp.decrypt_learned_spi) addUInt(o, "decrypt_learned_spi", stat.esp.decrypt_learned_spi);
		if(stat.esp.reassembly_used) addUInt(o, "reassembly_used", stat.esp.reassembly_used);
		if(stat.esp.incomplete_header) addUInt(o, "incomplete_header", stat.esp.incomplete_header);
		if(stat.esp.expires_updated) addUInt(o, "expires_updated", stat.esp.expires_updated);
	}
	if(stat.sip_tcp.valid) {
		JsonExport *o = out->addObject("sip_tcp");
		o->add("cpu_perc", string(stat.sip_tcp.cpu_perc));
	}
	if(!stat.ipfix.value.empty()) {
		JsonExport *o = out->addObject("ipfix");
		o->add("value", string(stat.ipfix.value));
	}
	if(!stat.hep.value.empty()) {
		JsonExport *o = out->addObject("hep");
		o->add("value", string(stat.hep.value));
	}
	if(!stat.ribbonsbc.value.empty()) {
		JsonExport *o = out->addObject("ribbonsbc");
		o->add("value", string(stat.ribbonsbc.value));
	}
	// async_close_cpu
	if(stat.async_close_cpu.valid || stat.async_close_cpu.threads_count > 0) {
		bool has_val = false;
		for(size_t i = 0; i < stat.async_close_cpu.cpu_perc.size(); i++) {
			if(stat.async_close_cpu.cpu_perc.isSet(i)) { has_val = true; break; }
		}
		if(has_val || stat.async_close_cpu.threads_count > 0) {
			JsonExport *o = out->addObject("async_close_cpu");
			if(has_val) addFloatArray(o, "cpu", stat.async_close_cpu.cpu_perc, 3);
			if(stat.async_close_cpu.threads_count > 0) addInt(o, "threads_count", stat.async_close_cpu.threads_count);
		}
	}
	// async_close_queue
	if(stat.async_close_queue.valid) {
		bool has_val = false;
		for(size_t i = 0; i < stat.async_close_queue.queue.size(); i++) {
			if(stat.async_close_queue.queue.isSet(i)) { has_val = true; break; }
		}
		if(has_val) {
			JsonExport *o = out->addObject("async_close_queue");
			JsonExport *arr = o->addArray("queue");
			for(size_t i = 0; i < stat.async_close_queue.queue.size(); i++) {
				if(stat.async_close_queue.queue.isSet(i)) {
					addUInt(arr, NULL, stat.async_close_queue.queue[i]);
				}
			}
		}
	}
	// storing
	if(stat.storing.valid || stat.storing.threads_count > 0) {
		bool has_val = false;
		for(size_t i = 0; i < stat.storing.cpu_perc.size(); i++) {
			if(stat.storing.cpu_perc.isSet(i)) { has_val = true; break; }
		}
		if(has_val || stat.storing.threads_count > 0) {
			JsonExport *o = out->addObject("storing");
			if(has_val) addFloatArray(o, "cpu", stat.storing.cpu_perc, 3);
			if(stat.storing.threads_count > 0) {
				addInt(o, "threads_count", stat.storing.threads_count);
				addInt(o, "next_count", stat.storing.next_threads_count);
			}
		}
	}
	// charts
	if(stat.charts.valid || stat.charts.threads_count > 0) {
		JsonExport *o = out->addObject("charts");
		if(stat.charts.cpu_valid) o->add("cpu_perc", string(stat.charts.cpu_perc));
		if(stat.charts.threads_count > 0) {
			addInt(o, "threads_count", stat.charts.threads_count);
			addInt(o, "next_count", stat.charts.threads_count - 1);
		}
		if(stat.charts.requests_valid) {
			addUInt(o, "requests", stat.charts.requests);
			addUInt(o, "requests_per_s", stat.charts.delay_us > 0 ? stat.charts.requests * 1000000ULL / stat.charts.delay_us : 0);
		}
		if(stat.charts.queue_valid) addUInt(o, "queue_size", stat.charts.queue_size);
		if(stat.charts.remote_queue_valid) addUInt(o, "remote_queue_size", stat.charts.remote_queue_size);
	}
	// charts_ext
	if(stat.charts_ext.valid) {
		JsonExport *o = out->addObject("charts_ext");
		addUInt(o, "calls", stat.charts_ext.calls);
		addFloat(o, "filters", stat.charts_ext.filters_us, 1);
		addFloat(o, "other", stat.charts_ext.other_us, 1);
		if(stat.charts_ext.native_sql_valid) {
			addFloat(o, "native", stat.charts_ext.native_us, 1);
			addFloat(o, "sql", stat.charts_ext.sql_us, 1);
		}
		if(stat.charts_ext.native_cache_valid) {
			addFloat(o, "native_cache", stat.charts_ext.native_cache_us, 1);
			addFloat(o, "native_cache_hit", stat.charts_ext.native_cache_hit_perc, 0);
		}
		if(stat.charts_ext.sql_cache_valid) {
			addFloat(o, "sql_cache_hit", stat.charts_ext.sql_cache_hit_perc, 0);
		}
		if(stat.charts_ext.evals_valid) {
			addFloat(o, "native_evals", stat.charts_ext.native_evals, 1);
			addFloat(o, "sql_evals", stat.charts_ext.sql_evals, 1);
		}
		if(!stat.charts_ext.diff_ids.empty()) {
			o->add("diff_ids", string(stat.charts_ext.diff_ids));
		}
	}
	// charts_store
	if(stat.charts_store.valid) {
		JsonExport *o = out->addObject("charts_store");
		addFloat(o, "cpu_perc", stat.charts_store.cpu_perc, 3);
	}
	// ipacc
	if(stat.ipacc.valid || stat.ipacc.save_threads_count > 0) {
		JsonExport *o = out->addObject("ipacc");
		if(stat.ipacc.valid) o->add("cpu_perc", string(stat.ipacc.cpu_perc));
		if(stat.ipacc.save_threads_count > 0) {
			addInt(o, "save_threads_count", stat.ipacc.save_threads_count);
			addInt(o, "next_count", stat.ipacc.save_threads_count - 1);
		}
	}
	// ipacc_buffer
	if(stat.ipacc_buffer.valid) {
		JsonExport *o = out->addObject("ipacc_buffer");
		addUInt(o, "buffer_length", stat.ipacc_buffer.buffer_length);
		addUInt(o, "buffer_size", stat.ipacc_buffer.buffer_size);
	}
	// rrd
	if(stat.rrd.valid) {
		JsonExport *o = out->addObject("rrd");
		addFloat(o, "cpu_perc", stat.rrd.cpu_perc, 3);
	}
	// dedup
	if(stat.dedup.valid) {
		JsonExport *o = out->addObject("dedup");
		addUInt(o, "counter", stat.dedup.counter);
		addUInt(o, "collisions", stat.dedup.collisions);
	}
	// rss_vsz
	if(stat.rss_vsz.valid) {
		JsonExport *o = out->addObject("rss_vsz");
		if(stat.rss_vsz.rss_mb > 0) addUInt(o, "rss_mb", stat.rss_vsz.rss_mb);
		if(stat.rss_vsz.vsz_mb > 0) addUInt(o, "vsz_mb", stat.rss_vsz.vsz_mb);
	}
	// hugepages
	if(stat.hugepages.valid) {
		JsonExport *o = out->addObject("hugepages");
		addUInt(o, "base_mb", stat.hugepages.base_mb);
	}
	// tcm_alloc
	if(stat.tcm_alloc.valid) {
		JsonExport *o = out->addObject("tcm_alloc");
		if(stat.tcm_alloc.heap > 0) addUInt(o, "heap", stat.tcm_alloc.heap);
		if(stat.tcm_alloc.alloc > 0) addUInt(o, "alloc", stat.tcm_alloc.alloc);
		if(stat.tcm_alloc.free > 0) addUInt(o, "free", stat.tcm_alloc.free);
		if(stat.tcm_alloc.unmapped > 0) addUInt(o, "unmapped", stat.tcm_alloc.unmapped);
		if(stat.tcm_alloc.thread_cache > 0) addUInt(o, "thread_cache", stat.tcm_alloc.thread_cache);
	}
	// heap_hashtable
	if(stat.heap_hashtable.valid) {
		JsonExport *o = out->addObject("heap_hashtable");
		addUInt(o, "alloc_mb", stat.heap_hashtable.alloc_mb);
		addUInt(o, "size_mb", stat.heap_hashtable.size_mb);
	}
	// load_avg
	if(stat.load_avg.valid) {
		JsonExport *o = out->addObject("load_avg");
		addFloat(o, "la1", stat.load_avg.la1, 2);
		addFloat(o, "la5", stat.load_avg.la5, 2);
		addFloat(o, "la15", stat.load_avg.la15, 2);
		addInt(o, "cpu_count", stat.load_avg.cpu_count);
		addInt(o, "cpu_ht", stat.load_avg.cpu_ht ? 1 : 0);
		addUInt(o, "uptime_hours", stat.load_avg.uptime_hours);
		if(stat.load_avg.overload_indicator) {
			addInt(o, "overload", 1);
		}
	}
	// tlb
	if(stat.tlb.valid) {
		JsonExport *o = out->addObject("tlb");
		addUInt(o, "count", stat.tlb.count);
		if(stat.tlb.tlb_high_indicator) {
			addInt(o, "high", 1);
		}
	}
	// external_error
	if(!stat.external_error.value.empty()) {
		JsonExport *o = out->addObject("external_error");
		o->add("message", string(stat.external_error.value));
	}
}

void cSensorStatExport::exportThreads(const cThreadMonitor::sSnapshot &snap, const set<int> *logged_tids, JsonExport *out, double min_cpu, bool with_ext) const {
	int count_logged = 0;
	int count_other = 0;
	double cpu_logged = 0;
	double cpu_other = 0;
	map<string, sOtherThreadGroup> other_map;

	for(map<int, string>::const_iterator it = snap.all_tids.begin(); it != snap.all_tids.end(); ++it) {
		if(logged_tids && logged_tids->count(it->first) > 0) {
			count_logged++;
		} else {
			count_other++;
			string gname = normalizeOtherThreadGroup(it->second);
			sOtherThreadGroup &g = other_map[gname];
			g.name = gname;
			g.count++;
		}
	}

	for(list<cThreadMonitor::sDescrCpuPerc>::const_iterator it = snap.threads.begin(); it != snap.threads.end(); ++it) {
		if(logged_tids && logged_tids->count(it->tid) > 0) {
			cpu_logged += it->cpu_perc;
		} else {
			cpu_other += it->cpu_perc;
			string gname = normalizeOtherThreadGroup(string(it->description));
			sOtherThreadGroup &g = other_map[gname];
			g.name = gname;
			g.sum += it->cpu_perc;
			if(g.seen_in_list == 0 || it->cpu_perc < g.min_seen) {
				g.min_seen = it->cpu_perc;
			}
			if(it->cpu_perc > g.max_seen) {
				g.max_seen = it->cpu_perc;
			}
			g.seen_in_list++;
			if(it->state == 'D') {
				g.d_state++;
			}
		}
	}

	vector<sOtherThreadGroup> other_groups;
	other_groups.reserve(other_map.size());
	for(map<string, sOtherThreadGroup>::iterator it = other_map.begin(); it != other_map.end(); ++it) {
		if(it->second.count < it->second.seen_in_list) {
			it->second.count = it->second.seen_in_list;
		}
		if(it->second.sum >= min_cpu || it->second.d_state > 0 || it->second.count > 1) {
			other_groups.push_back(it->second);
		}
	}
	std::sort(other_groups.begin(), other_groups.end());

	addFloat(out, "cpu_all", snap.sum_cpu, 3);
	addFloat(out, "cpu_logged", cpu_logged, 3);
	addFloat(out, "cpu_other", cpu_other, 3);
	addInt(out, "d_state", snap.d_state_count);
	addInt(out, "count", snap.threads_total);
	addInt(out, "count_logged", count_logged);
	addInt(out, "count_other", count_other);
	addFloat(out, "min_cpu", min_cpu, 3);

	JsonExport *other_arr = out->addArray("other");
	for(size_t i = 0; i < other_groups.size(); i++) {
		const sOtherThreadGroup &g = other_groups[i];
		JsonExport *go = other_arr->addObject(NULL);
		go->add("name", g.name);
		if(g.count <= 1) {
			addFloat(go, "cpu", g.sum, 3);
		} else {
			double g_min = (g.seen_in_list < g.count) ? 0.0 : g.min_seen;
			double g_max = g.max_seen;
			double g_avg = g.sum / g.count;
			addInt(go, "count", g.count);
			addFloat(go, "sum", g.sum, 3);
			addFloat(go, "min", g_min, 3);
			addFloat(go, "max", g_max, 3);
			addFloat(go, "avg", g_avg, 3);
		}
		if(g.d_state > 0) {
			addInt(go, "d", g.d_state);
		}
	}

	if(with_ext) {
		JsonExport *list_arr = out->addArray("list");
		for(list<cThreadMonitor::sDescrCpuPerc>::const_iterator it = snap.threads.begin(); it != snap.threads.end(); ++it) {
			if(it->cpu_perc < min_cpu && it->state != 'D') {
				continue;
			}
			JsonExport *t = list_arr->addObject(NULL);
			t->add("name", it->description);
			addInt(t, "tid", it->tid);
			addFloat(t, "cpu", it->cpu_perc, 3);
			if(it->state && it->state != 'S' && it->state != 'R') {
				t->add("state", string(1, it->state));
			}
			if(it->cs.non_voluntary || it->cs.voluntary) {
				addUInt(t, "cs_nv", it->cs.non_voluntary);
				addUInt(t, "cs_v", it->cs.voluntary);
			}
			if(it->usleep && it->time_us) {
				addFloat(t, "usl", (double)it->usleep / it->time_us * 100.0, 3);
			}
			if(it->traffic.packets_cnt_in > 0 || it->traffic.packets_cnt_out > 0) {
				JsonExport *tr = t->addObject("tr");
				addUInt(tr, "p_in", it->traffic.packets_cnt_in);
				addUInt(tr, "p_out", it->traffic.packets_cnt_out);
				addUInt(tr, "b_in", it->traffic.packets_size_in);
				addUInt(tr, "b_out", it->traffic.packets_size_out);
			}
			if(it->buffer_push.cnt_all > 0) {
				JsonExport *bp = t->addObject("bp");
				addUInt(bp, "cnt", it->buffer_push.cnt_all);
				if(it->buffer_push.time_us) {
					addFloat(bp, "full_perc", (double)it->buffer_push.sum_usleep_full_loop / it->buffer_push.time_us * 100.0, 3);
				}
			}
		}
	}
}

void cSensorStatExport::exportSys(const cProcessMonitor::sSnapshot &snap, JsonExport *out, double min_cpu) const {
	addFloat(out, "cpu_all", snap.sum_cpu, 3);
	addFloat(out, "cpu_self", snap.sum_self, 3);
	addFloat(out, "cpu_other", snap.sum_other, 3);
	addInt(out, "d_state", snap.d_state_count);
	if(snap.sys_valid) {
		addFloat(out, "us", snap.sys_us, 3);
		addFloat(out, "sy", snap.sys_sy, 3);
		addFloat(out, "id", snap.sys_id, 3);
		addFloat(out, "wa", snap.sys_wa, 3);
	}
	addFloat(out, "min_cpu", min_cpu, 3);
	JsonExport *procs_arr = out->addArray("procs");
	for(list<cProcessMonitor::sProcessCpuPerc>::const_iterator it = snap.processes.begin(); it != snap.processes.end(); ++it) {
		if(it->cpu_perc < min_cpu && it->state != 'D') {
			continue;
		}
		JsonExport *p = procs_arr->addObject(NULL);
		p->add("comm", it->comm);
		addInt(p, "pid", it->pid);
		addFloat(p, "cpu", it->cpu_perc, 3);
		if(it->state == 'D') {
			p->add("state", "D");
		}
	}
}

string cSensorStatExport::build(
	const sPcapStatData &stat,
	int period_s,
	const cThreadMonitor::sSnapshot *threads_snap,
	const set<int> *logged_tids,
	const cProcessMonitor::sSnapshot *procs_snap,
	double min_cpu,
	bool threads_ext,
	u_int64_t ts_ms) const {
	JsonExport root;
	addInt(&root, "v", SENSOR_STAT_SCHEMA_VER);
	root.add("ver", !stat.version.value.empty() ? string(stat.version.value) : string(RTPSENSOR_VERSION));
	addInt(&root, "period", period_s);
	if(ts_ms) {
		addUInt(&root, "ts_ms", ts_ms);
	}
	if(stat.mode == sPcapStatData::_mode_database_backup) {
		root.add("mode", "database_backup");
	}
	JsonExport *stat_obj = root.addObject("stat");
	exportPcapStat(stat, stat_obj);
	if(threads_snap && threads_snap->valid) {
		JsonExport *threads_obj = root.addObject("threads");
		exportThreads(*threads_snap, logged_tids, threads_obj, min_cpu, threads_ext);
	}
	if(procs_snap && procs_snap->valid) {
		JsonExport *sys_obj = root.addObject("sys");
		exportSys(*procs_snap, sys_obj, min_cpu);
	}
	return(root.getJson());
}


cSensorStatStore::cSensorStatStore() {
	last_legend_save_time = 0;
}

void cSensorStatStore::save(
	const sPcapStatData &stat,
	int period_s,
	const cThreadMonitor::sSnapshot *threads_snap,
	const set<int> *logged_tids,
	const cProcessMonitor::sSnapshot *procs_snap) {
	if(!opt_save_sensor_stat || opt_nocdr || is_read_from_file_simple() ||
	   is_sender() || is_client_packetbuffer_sender() || is_terminating()) {
		return;
	}
	extern MySqlStore *sqlStore;
	if(!sqlStore) {
		return;
	}
	u_int64_t now_ms = getTimeMS();
	time_t now = (time_t)(now_ms / 1000ULL);

	string data_json = exporter.build(
		stat,
		period_s,
		threads_snap,
		logged_tids,
		procs_snap,
		opt_save_sensor_stat_min_cpu,
		opt_save_sensor_stat_threads_ext,
		now_ms);
	u_int64_t legend_id = legend.getId();
	string now_str = sqlDateTimeString(now);

	SqlDb *sqlDb = createSqlObject();
	string query_str;
	if(!last_legend_save_time || now < last_legend_save_time || (now - last_legend_save_time) >= 86400) {
		SqlDb_row legendRow;
		legendRow.add(legend_id, "legend_id");
		legendRow.add(SENSOR_STAT_SCHEMA_VER, "schema_ver");
		legendRow.add(!stat.version.value.empty() ? string(stat.version.value) : string(RTPSENSOR_VERSION), "sniffer_version");
		legendRow.add(now_str, "created_at");
		legendRow.add(legend.getJson(), "legend");
		query_str += MYSQL_ADD_QUERY_END(sqlDb->insertQuery("sensor_stat_legend", legendRow, false, true, true));
		last_legend_save_time = now;
	}

	SqlDb_row statRow;
	statRow.add(opt_id_sensor > 0 ? opt_id_sensor : 0, "id_sensor");
	statRow.add(now_str, "time");
	statRow.add(legend_id, "legend_id");
	statRow.add(data_json, "data");
	query_str += MYSQL_ADD_QUERY_END(sqlDb->insertQuery("sensor_stat", statRow, false, true, true));

	sqlStore->query_lock(query_str, STORE_PROC_ID_LOG_SENSOR, 0);
	delete sqlDb;
}
