#include <net/ethernet.h>
#include <arpa/inet.h>
#include <net/if.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <poll.h>
#include <fcntl.h>
#include <signal.h>
#include <errno.h>
#include <math.h>
#include <pthread.h>
#include <sched.h>
#include <iomanip>
#include <algorithm>

#ifdef __linux__
#include <linux/if_packet.h>
#endif

#if defined(__x86_64__) || defined(__i386__)
#include <cpuid.h>
#endif

#include "rtp.h"

#include "sipgen.h"


#define SIPGEN_DEBUG 0
#define SUPPRESS_DUMP 0
#define PACKETS_COUNTER 1


static sgParams sg_params;


void sgParams::parse(const char *params) {
	if(!params) {
		cout << "need params in json notation" << endl
		     << "example: voipmonitor --sipgen='{\"interface\":\"eth1\"}'" << endl << endl;
		printParams();
		exit(1);
	}
	JsonItem jsonData;
	jsonData.parse(params);
	if(jsonData.getItem("pcap")) pcap = jsonData.getValue("pcap");
	if(jsonData.getItem("interface")) interface = jsonData.getValue("interface");
	if(jsonData.getItem("calls")) calls = (unsigned)max(0, atoi(jsonData.getValue("calls").c_str()));
	if(jsonData.getItem("rtp")) rtp = yesno(jsonData.getValue("rtp").c_str());
	if(jsonData.getItem("threads")) threads = (unsigned)max(0, atoi(jsonData.getValue("threads").c_str()));
	if(jsonData.getItem("max_time")) max_time = (unsigned)max(0, atoi(jsonData.getValue("max_time").c_str()));
	if(jsonData.getItem("dur_rtp_min")) dur_rtp_min = (unsigned)max(0, atoi(jsonData.getValue("dur_rtp_min").c_str()));
	if(jsonData.getItem("dur_rtp_max")) dur_rtp_max = (unsigned)max(0, atoi(jsonData.getValue("dur_rtp_max").c_str()));
	if(jsonData.getItem("time_183_ms_min")) time_183_ms_min = (unsigned)max(0, atoi(jsonData.getValue("time_183_ms_min").c_str()));
	if(jsonData.getItem("time_183_ms_max")) time_183_ms_max = (unsigned)max(0, atoi(jsonData.getValue("time_183_ms_max").c_str()));
	if(jsonData.getItem("time_200_ms_min")) time_200_ms_min = (unsigned)max(0, atoi(jsonData.getValue("time_200_ms_min").c_str()));
	if(jsonData.getItem("time_200_ms_max")) time_200_ms_max = (unsigned)max(0, atoi(jsonData.getValue("time_200_ms_max").c_str()));
	if(jsonData.getItem("log_period")) log_period = (unsigned)max(0, atoi(jsonData.getValue("log_period").c_str()));
	if(jsonData.getItem("sdp_multiplication")) sdp_multiplication = (unsigned)max(0, atoi(jsonData.getValue("sdp_multiplication").c_str()));
	if(jsonData.getItem("sdp_multiplication_pct")) sdp_multiplication_pct = (unsigned)max(0, atoi(jsonData.getValue("sdp_multiplication_pct").c_str()));
}

void sgParams::check() {
	if(pcap.empty() && interface.empty()) {
		cout << "need set pcap or interface" << endl
		     << "example: voipmonitor --sipgen='{\"interface\":\"eth1\"}'" << endl << endl;
		printParams();
		exit(1);
	}
	if(calls < 1) {
		cout << "this is wrong: calls < 1 !!!" << endl;
		exit(1);
	}
	if(threads < 1) {
		cout << "this is wrong: threads < 1 !!!" << endl;
		exit(1);
	}
	if(sdp_multiplication < 1) {
		cout << "this is wrong: sdp_multiplication < 1 !!!" << endl;
		exit(1);
	}
	if(sdp_multiplication_pct > 100) {
		cout << "this is wrong: sdp_multiplication_pct > 100 !!!" << endl;
		exit(1);
	}
	unsigned max_calls_per_thread = (calls + threads - 1u) / threads;
	if(max_calls_per_thread > 55535u) {
		cout << "this is wrong: calls/threads (" << max_calls_per_thread
		     << ") exceeds max 55535 SIP source ports per thread (increase threads) !!!" << endl;
		exit(1);
	}
	auto calc_rtp_ports = [&](unsigned thread_calls) -> unsigned {
		unsigned mul_calls = (sdp_multiplication > 1u && sdp_multiplication_pct > 0u) ?
				     (unsigned)((((u_int64_t)thread_calls * sdp_multiplication_pct) / 100ULL) / sdp_multiplication * sdp_multiplication) : 0u;
		return((thread_calls - mul_calls) + (mul_calls / sdp_multiplication));
	};
	unsigned needed_rtp_ports = calc_rtp_ports(max_calls_per_thread);
	if(calls % threads != 0u) {
		unsigned min_calls_per_thread = calls / threads;
		needed_rtp_ports = max(needed_rtp_ports, calc_rtp_ports(min_calls_per_thread));
	}
	if(needed_rtp_ports > 27767u) {
		cout << "this is wrong: needed RTP ports per thread (" << needed_rtp_ports
		     << ") exceeds max 27767 even RTP ports per thread (increase threads) !!!" << endl;
		exit(1);
	}
	if(dur_rtp_min > dur_rtp_max) {
		cout << "this is wrong: dur_rtp_min > dur_rtp_max !!!" << endl;
		exit(1);
	}
	if(time_183_ms_min > time_183_ms_max) {
		cout << "this is wrong: time_183_ms_min > time_183_ms_max !!!" << endl;
		exit(1);
	}
	if(time_200_ms_min > time_200_ms_max) {
		cout << "this is wrong: time_200_ms_min > time_200_ms_max !!!" << endl;
		exit(1);
	}
}

void sgParams::printParams() {
	cout
	<< "params:" << endl
	<< " - pcap" << endl
	<< " - interface" << endl
	<< " - calls (default 80)" << endl
	<< " - rtp (yes/no - default yes)" << endl
	<< " - threads (default 4)" << endl
	<< " - max_time (default 0)" << endl
	<< " - dur_rtp_min (default 2s)" << endl
	<< " - dur_rtp_max (default 30s)" << endl
	<< " - time_183_ms_min (default 50ms)" << endl
	<< " - time_183_ms_max (default 1000ms)" << endl
	<< " - time_200_ms_min (default 100ms)" << endl
	<< " - time_200_ms_max (default 5000ms)" << endl
	<< " - log_period (default 2s)" << endl
	<< " - sdp_multiplication (default 1; >1 shares RTP IP:port across N concurrent calls)" << endl
	<< " - sdp_multiplication_pct (default 100; 0..100% of calls sharing RTP IP:port)" << endl;
}

sgPackets::sgPackets() {
	max_time = TIME_MS_TO_US(100);
	pos = 0;
	first_time = 0;
	full = false;
}

sgPackets::~sgPackets() {
	for(vector<u_char*>::iterator iter = packets.begin(); iter != packets.end(); iter++) {
		delete [] *iter;
	}
}

sgPacketsQueue::sgPacketsQueue() {
	packets_in = NULL;
	sync = 0;
}

sgPacketsQueue::~sgPacketsQueue() {
	delete packets_in;
	packets_in = NULL;
	for(list<sgPackets*>::iterator iter = queue.begin(); iter != queue.end(); iter++) {
		delete *iter;
	}
}

void sgPacketsQueue::push(sgPackets *packets) {
	__SYNC_LOCK(sync);
	queue.push_back(packets);
	__SYNC_UNLOCK(sync);
}

sgPackets *sgPacketsQueue::pop() {
	sgPackets *rslt = NULL;
	__SYNC_LOCK(sync);
	if(queue.size()) {
		rslt = queue.front();
		queue.pop_front();
	}
	__SYNC_UNLOCK(sync);
	return(rslt);
}

sgPacketsDestroyQueue::sgPacketsDestroyQueue() {
	sync = 0;
}

sgPacketsDestroyQueue::~sgPacketsDestroyQueue() {
	while(destroy()) {}
}

void sgPacketsDestroyQueue::push(sgPackets *packets) {
	__SYNC_LOCK(sync);
	queue.push_back(packets);
	__SYNC_UNLOCK(sync);
}

bool sgPacketsDestroyQueue::destroy() {
	bool rslt = false;
	__SYNC_LOCK(sync);
	if(queue.size()) {
		delete queue.front();
		queue.pop_front();
		rslt = true;
	}
	__SYNC_UNLOCK(sync);
	return(rslt);
}

void sgMaster::onSignal(int sig) {
	(void)sig;
	set_terminating();
}

sgMaster::sgMaster(unsigned count_calls_instances) 
 : count_calls_instances(count_calls_instances) {
	sgCalls::init_clock();
	sgStream::init_pcma_melody();
	calls_instances = new FILE_LINE(0) sgCalls*[count_calls_instances];
	for(unsigned i = 0; i < count_calls_instances; i++) {
		string ip_prefix;
		if(i < 254) {
			ip_prefix = "192.168." + intToString(i + 1) + ".";
		} else {
			unsigned k = i - 254;
			ip_prefix = "10." + intToString(1 + (k / 250) % 254) + "." + intToString(1 + k % 250) + ".";
		}
		calls_instances[i] = new FILE_LINE(0) sgCalls(
			this, i,
			("test_" + intToString(i + 1)).c_str(),
			str_2_vmIP((ip_prefix + "12").c_str()),
			str_2_vmIP((ip_prefix + "13").c_str()),
			str_2_vmIP((ip_prefix + "14").c_str()),
			str_2_vmIP((ip_prefix + "15").c_str()),
			5060);
	}
	stats = new FILE_LINE(0) sStat[count_calls_instances];
	print_stat_last_at = 0;
	packets_pool = new FILE_LINE(0) sgPacketsPool(count_calls_instances * 2);
	time_delay = TIME_MS_TO_US(500);
	max_calls = 10;
	remainder_calls = 0;
	max_time = 10;
	dumper = NULL;
	end = false;
	destroy_queue_thread = 0;
	destroy_thread_started = false;
	stat_thread = 0;
	stat_thread_started = false;
	terminating = false;
	failed = false;
}

sgMaster::~sgMaster() {
	__atomic_store_n(&terminating, true, __ATOMIC_RELEASE);
	if(destroy_thread_started) {
		pthread_join(destroy_queue_thread, NULL);
		destroy_thread_started = false;
	}
	if(stat_thread_started) {
		pthread_join(stat_thread, NULL);
		stat_thread_started = false;
	}
	for(unsigned i = 0; i < count_calls_instances; i++) {
		delete calls_instances[i];
	}
	delete [] calls_instances;
	delete [] stats;
	delete packets_pool;
}

void sgMaster::set_start_params(unsigned max_calls, unsigned max_time, unsigned remainder_calls) {
	this->max_calls = max_calls;
	this->remainder_calls = remainder_calls;
	this->max_time = max_time;
}

void sgMaster::set_dst_pcap(const char *pcap_filename) {
	this->pcap_filename = pcap_filename;
}

void sgMaster::set_interface(const char *interface) {
	this->interface = interface;
}

void sgMaster::start() {
	struct sigaction sa_new, sa_old_int, sa_old_term;
	memset(&sa_new, 0, sizeof(sa_new));
	sa_new.sa_handler = sgMaster::onSignal;
	sigemptyset(&sa_new.sa_mask);
	sigaction(SIGINT, &sa_new, &sa_old_int);
	sigaction(SIGTERM, &sa_new, &sa_old_term);

	process();

	sigaction(SIGINT, &sa_old_int, NULL);
	sigaction(SIGTERM, &sa_old_term, NULL);
}

bool sgMaster::has_failed() const {
	return(__atomic_load_n(&failed, __ATOMIC_ACQUIRE));
}

void sgMaster::set_failed() {
	__atomic_store_n(&failed, true, __ATOMIC_RELEASE);
}

void sgMaster::process() {
	__atomic_store_n(&terminating, false, __ATOMIC_RELEASE);
	__atomic_store_n(&end, false, __ATOMIC_RELEASE);
	__atomic_store_n(&failed, false, __ATOMIC_RELEASE);
	for(unsigned i = 0; i < count_calls_instances; i++) {
		stats[i] = sStat();
	}
	print_stat_last_at = 0;
	if(!pcap_filename.empty()) {
		int test_fd = ::open(pcap_filename.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0666);
		if(test_fd < 0) {
			cerr << "failed open " << pcap_filename << " (" << strerror(errno) << ")" << endl;
			set_failed();
			return;
		}
		::close(test_fd);
		dumper = new FILE_LINE(0) PcapDumper(PcapDumper::na, NULL);
		dumper->setEnableAsyncWrite(false);
		dumper->setTypeCompress(FileZipHandler::compress_na);
		if(!dumper->open(tsf_na, pcap_filename.c_str(), DLT_EN10MB)) {
			cerr << "failed open " << pcap_filename << endl;
			delete dumper;
			dumper = NULL;
			set_failed();
			return;
		}
	}
	if(!interface.empty()) {
		// Assign distinct physical cores first (across all NUMA nodes) so Linux XPS gives
		// each TX thread its own hardware TX queue without lock contention.
		vector<int> worker_cpus;
		cCpuCoreInfo core_info;
		if(core_info.ok_loaded()) {
			int count_nodes = max(1, core_info.getCountNode());
			for(int pass = 0; pass < 2 && worker_cpus.size() < count_calls_instances; pass++) {
				bool no_ht = (pass == 0);
				for(int node = 0; node < count_nodes && worker_cpus.size() < count_calls_instances; node++) {
					while(worker_cpus.size() < count_calls_instances) {
						int cpu = core_info.getFreeCpu(node, no_ht, true);
						if(cpu < 0) break;
						worker_cpus.push_back(cpu);
					}
				}
			}
		}
		for(unsigned i = 0; i < count_calls_instances; i++) {
			calls_instances[i]->set_interface(interface.c_str());
			if(i < worker_cpus.size()) {
				calls_instances[i]->cpu_core = worker_cpus[i];
			}
		}
	}
	if(dumper) {
		if(vm_pthread_create("destroy queue", &destroy_queue_thread, NULL, sgMaster::start_destroy_thread, this, __FILE__, __LINE__, false) == 0) {
			destroy_thread_started = true;
		}
	}
	if(sg_params.log_period > 0) {
		if(vm_pthread_create("stat", &stat_thread, NULL, sgMaster::start_stat_thread, this, __FILE__, __LINE__, false) == 0) {
			stat_thread_started = true;
		}
	}
	// Reset all worker end flags before spawning any worker so checkEnd() cannot race.
	for(unsigned i = 0; i < count_calls_instances; i++) {
		__atomic_store_n(&calls_instances[i]->end, false, __ATOMIC_RELAXED);
	}
	for(unsigned i = 0; i < count_calls_instances; i++) {
		unsigned thread_calls = max_calls + (i < remainder_calls ? 1u : 0u);
		if(thread_calls > 0) {
			calls_instances[i]->start(thread_calls, max_time, true);
		} else {
			__atomic_store_n(&calls_instances[i]->end, true, __ATOMIC_SEQ_CST);
			evEnd();
		}
	}
	if(dumper) {
		vector<bool> ci_in_pool(count_calls_instances, false);
		vector<bool> ci_done(count_calls_instances, false);
		vector<unsigned> pool_owner(count_calls_instances * 2, 0);
		unsigned active_workers = count_calls_instances;
		unsigned in_pool_count = 0;
		while(true) {
			bool popped_any = false;
			for(unsigned i = 0; i < count_calls_instances; i++) {
				if(ci_in_pool[i] || ci_done[i]) {
					continue;
				}
				// Sample worker end BEFORE popping: workers call force_push() before publishing end=true.
				bool worker_end = __atomic_load_n(&calls_instances[i]->end, __ATOMIC_ACQUIRE);
				sgPackets *packets = calls_instances[i]->packets_queue.pop();
				if(packets) {
					int new_item_index = packets_pool->new_item();
					packets_pool->set(new_item_index, packets);
					pool_owner[new_item_index] = i;
					sgPacketsPool::sMinHeapData minHeapData(new_item_index);
					packets_pool->minHeap->insert(minHeapData);
					ci_in_pool[i] = true;
					++in_pool_count;
					popped_any = true;
				} else if(worker_end) {
					ci_done[i] = true;
					--active_workers;
				}
			}
			// Drain from the K-way min-heap only while every still-active worker has a block in the heap,
			// guaranteeing globally monotonic PCAP timestamps across all threads.
			while(in_pool_count > 0 && in_pool_count == active_workers) {
				int min_block_info_index = packets_pool->minHeap->getMin();
				if(min_block_info_index < 0) {
					break;
				}
				sgPackets *packets = packets_pool->items[min_block_info_index].packets;
				u_char *packet;
				u_int16_t size;
				u_int64_t time;
				packet = packets->get_packet(size, time);
				if(packet) {
					process_packet(packet, size, time);
				}
				if(packets->completed()) {
					unsigned owner = pool_owner[min_block_info_index];
					packets_pool->minHeap->extractMin();
					packets_pool->free_item(min_block_info_index);
					if(destroy_thread_started) {
						destroy_queue.push(packets);
					} else {
						delete packets;
					}
					ci_in_pool[owner] = false;
					--in_pool_count;
					bool worker_end = __atomic_load_n(&calls_instances[owner]->end, __ATOMIC_ACQUIRE);
					sgPackets *next_packets = calls_instances[owner]->packets_queue.pop();
					if(next_packets) {
						int new_item_index = packets_pool->new_item();
						packets_pool->set(new_item_index, next_packets);
						pool_owner[new_item_index] = owner;
						sgPacketsPool::sMinHeapData minHeapData(new_item_index);
						packets_pool->minHeap->insert(minHeapData);
						ci_in_pool[owner] = true;
						++in_pool_count;
					} else if(worker_end) {
						ci_done[owner] = true;
						--active_workers;
					}
				} else {
					packets_pool->minHeap->doHeapify();
				}
			}
			if(active_workers == 0 && in_pool_count == 0) {
				break;
			}
			if(!popped_any) {
				usleep(100);
			}
		}
		delete dumper;
		dumper = NULL;
	} else {
		while(!__atomic_load_n(&end, __ATOMIC_ACQUIRE)) {
			usleep(10000);
		}
	}
	for(unsigned i = 0; i < count_calls_instances; i++) {
		calls_instances[i]->join();
	}
	__atomic_store_n(&terminating, true, __ATOMIC_RELEASE);
	if(destroy_thread_started) {
		pthread_join(destroy_queue_thread, NULL);
		destroy_thread_started = false;
	}
	if(stat_thread_started) {
		pthread_join(stat_thread, NULL);
		stat_thread_started = false;
	}
}

void sgMaster::process_packet(u_char *packet, u_int16_t size, u_int64_t time) {
	if(dumper) {
		pcap_pkthdr header;
		header.ts.tv_sec = time / 1000000ULL;
		header.ts.tv_usec = time % 1000000ULL;
		header.caplen = size;
		header.len = size;
		#if not SUPPRESS_DUMP
		dumper->dump(&header, packet, DLT_EN10MB);
		#endif
	}
}

void sgMaster::evEnd() {
	checkEnd();
}

void sgMaster::evStat(unsigned index, unsigned calls, u_int64_t packets_per_sec, u_int64_t bytes_per_sec, u_int64_t tx_drops) {
	__atomic_store_n(&stats[index].calls, calls, __ATOMIC_RELAXED);
	__atomic_store_n(&stats[index].packets_per_sec, packets_per_sec, __ATOMIC_RELAXED);
	__atomic_store_n(&stats[index].bytes_per_sec, bytes_per_sec, __ATOMIC_RELAXED);
	__atomic_store_n(&stats[index].tx_drops, tx_drops, __ATOMIC_RELAXED);
}

void sgMaster::printStat() {
	vector<unsigned> snap_calls(count_calls_instances, 0);
	vector<u_int64_t> snap_pps(count_calls_instances, 0);
	unsigned total_calls = 0;
	u_int64_t total_pps = 0;
	u_int64_t total_bps = 0;
	u_int64_t total_drops = 0;
	for(unsigned i = 0; i < count_calls_instances; i++) {
		snap_calls[i] = __atomic_load_n(&stats[i].calls, __ATOMIC_RELAXED);
		snap_pps[i] = __atomic_load_n(&stats[i].packets_per_sec, __ATOMIC_RELAXED);
		total_calls += snap_calls[i];
		total_pps += snap_pps[i];
		total_bps += __atomic_load_n(&stats[i].bytes_per_sec, __ATOMIC_RELAXED);
		total_drops += __atomic_load_n(&stats[i].tx_drops, __ATOMIC_RELAXED);
	}
	if(!total_calls && !total_pps) {
		return;
	}
	ios::fmtflags old_flags = cout.flags();
	streamsize old_prec = cout.precision();
	double l2_gbps = ((double)total_bps * 8.0) / 1e9;
	double l1_gbps = (((double)total_bps + (double)total_pps * 24.0) * 8.0) / 1e9;
	cout << "TOTAL: " << total_calls << " calls / " << total_pps << " p/s"
	     << " | L2: " << fixed << setprecision(2) << l2_gbps << " Gb/s"
	     << " L1: " << l1_gbps << " Gb/s";
	if(total_drops) {
		cout << " | drops: " << total_drops;
	}
	cout << " || ";
	for(unsigned i = 0; i < count_calls_instances; i++) {
		if(i) cout << "; ";
		cout << "T" << (i + 1) << ": " << snap_calls[i] << " / " << snap_pps[i];
	}
	cout << endl;
	cout.flags(old_flags);
	cout.precision(old_prec);
}

void sgMaster::checkEnd() {
	unsigned count_end = 0;
	for(unsigned i = 0; i < count_calls_instances; i++) {
		if(__atomic_load_n(&calls_instances[i]->end, __ATOMIC_SEQ_CST)) {
			++count_end;
		}
	}
	if(count_end == count_calls_instances) {
		__atomic_store_n(&end, true, __ATOMIC_RELEASE);
	}
}

void *sgMaster::start_destroy_thread(void *arg) {
	sgMaster *me = (sgMaster*)arg;
	me->destroy_thread();
	return(NULL);
}

void sgMaster::destroy_thread() {
	while(!__atomic_load_n(&terminating, __ATOMIC_ACQUIRE)) {
		if(!destroy_queue.destroy()) {
			usleep(100);
		}
	}
}

void *sgMaster::start_stat_thread(void *arg) {
	sgMaster *me = (sgMaster*)arg;
	me->stat_thread_proc();
	return(NULL);
}

void sgMaster::stat_thread_proc() {
	while(!__atomic_load_n(&terminating, __ATOMIC_ACQUIRE)) {
		u_int64_t time = sgCalls::now_us();
		if(!print_stat_last_at) {
			print_stat_last_at = time;
		} else if(time >= print_stat_last_at + TIME_S_TO_US(sg_params.log_period)) {
			printStat();
			print_stat_last_at = time;
		}
		usleep(10000);
	}
}

pthread_once_t sgCalls::clock_once = PTHREAD_ONCE_INIT;
u_int64_t sgCalls::clock_base_tsc = 0;
u_int64_t sgCalls::clock_base_mono_us = 0;
u_int64_t sgCalls::clock_us_mul = 0;
u_int64_t sgCalls::clock_epoch_offset_us = 0;

void sgCalls::init_clock() {
	pthread_once(&clock_once, sgCalls::init_clock_once);
}

void sgCalls::init_clock_once() {
	timespec ts_mono, ts_real;
	clock_gettime(CLOCK_MONOTONIC, &ts_mono);
	clock_gettime(CLOCK_REALTIME, &ts_real);
	u_int64_t mono_us = (u_int64_t)ts_mono.tv_sec * 1000000ULL + (u_int64_t)ts_mono.tv_nsec / 1000ULL;
	u_int64_t real_us = (u_int64_t)ts_real.tv_sec * 1000000ULL + (u_int64_t)ts_real.tv_nsec / 1000ULL;
	u_int64_t off = real_us >= mono_us ? (real_us - mono_us) : 0ULL;

	#if defined(__x86_64__) && defined(__SIZEOF_INT128__)
	bool invariant_tsc = false;
	unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
	if(__get_cpuid(0x80000000u, &eax, &ebx, &ecx, &edx) && eax >= 0x80000007u) {
		if(__get_cpuid(0x80000007u, &eax, &ebx, &ecx, &edx)) {
			invariant_tsc = (edx & (1u << 8)) != 0;
		}
	}
	if(invariant_tsc) {
		init_rdtsc_interval();
		u_int64_t ticks_250ms = __atomic_load_n(&rdtsc_by_250ms, __ATOMIC_ACQUIRE);
		if(ticks_250ms > 1000ULL) {
			u_int64_t mul = (u_int64_t)((((__uint128_t)250000ULL << CLOCK_US_SHIFT) + (ticks_250ms / 2ULL)) / ticks_250ms);
			clock_base_mono_us = monotonic_us();
			__atomic_store_n(&clock_base_tsc, rdtsc(), __ATOMIC_RELAXED);
			__atomic_store_n(&clock_us_mul, mul, __ATOMIC_RELEASE);
		}
	}
	#endif
	__atomic_store_n(&clock_epoch_offset_us, off, __ATOMIC_RELEASE);
}

sgCalls::sgCalls(sgMaster *master, unsigned master_index,
		 const char *callid_prefix,
		 vmIP sip_src_ip,
		 vmIP sip_dst_ip,
		 vmIP rtp_src_ip,
		 vmIP rtp_dst_ip,
		 vmPort sip_dst_port,
		 int cpu_core) 
 : master(master),
   master_index(master_index),
   callid_prefix(callid_prefix),
   sip_src_ip(sip_src_ip),
   sip_dst_ip(sip_dst_ip),
   rtp_src_ip(rtp_src_ip),
   rtp_dst_ip(rtp_dst_ip),
   sip_dst_port(sip_dst_port),
   cpu_core(cpu_core) {
	// Locally administered unicast defaults (src_mac auto-read from NIC when interface is opened)
	src_mac[0] = 0x02; src_mac[1] = 0x56; src_mac[2] = 0x4d;
	src_mac[3] = 0x00; src_mac[4] = 0x00; src_mac[5] = 0x01;
	dst_mac[0] = 0x02; dst_mac[1] = 0x56; dst_mac[2] = 0x4d;
	dst_mac[3] = 0x00; dst_mac[4] = 0x00; dst_mac[5] = 0x02;
	sip_src_port_used.init(10000, 65534, 1);
	rtp_src_port_used.init(10000, 65532, 2);
	rtp_dst_port_used.init(10000, 65532, 2);
	ssrc_seq = 0;
	call_seq = 0;
	rng_state = (monotonic_us() ^ ((u_int64_t)getpid() << 16) ^ ((u_int64_t)(master_index + 1u) * 0x9E3779B97F4A7C15ULL));
	if(!rng_state) rng_state = 1;
	active_calls = 0;
	shared_rtp_group_size = 1u;
	shared_rtp_slots = 0u;
	wheel_fine_tick = 0;
	wheel_coarse_tick = 0;
	for(unsigned i = 0; i < WHEEL_FINE_BUCKETS; i++) {
		wheel_fine_head[i] = -1;
		wheel_fine_tail[i] = -1;
	}
	for(unsigned i = 0; i < WHEEL_COARSE_BUCKETS; i++) {
		wheel_coarse_head[i] = -1;
		wheel_coarse_tail[i] = -1;
	}
	max_calls = 0;
	max_time = 0;
	stop_time_us = 0;
	dumper = NULL;
	pcap = NULL;
	tx_fd = -1;
	tx_ring = NULL;
	tx_ring_size = 0;
	tx_frame_nr = 0;
	tx_ring_mask = 0;
	tx_ring_idx = 0;
	tx_pending = 0;
	tx_cur_hdr = NULL;
	tx_drops = 0;
	thread = 0;
	thread_started = false;
	end = false;
	packets_counter = 0;
	bytes_counter = 0;
	packets_counter_last_time = 0;
}

sgCalls::~sgCalls() {
	join();
	close_tx_ring();
	for(size_t i = 0; i < call_slots.size(); i++) {
		delete call_slots[i];
	}
	call_slots.clear();
	shared_rtp_groups.clear();
	shared_rtp_group_size = 1u;
	shared_rtp_slots = 0u;
}

void sgCalls::start(unsigned max_calls, unsigned max_time, bool run_in_thread) {
	join();
	this->max_calls = max_calls;
	this->max_time = max_time;
	if(!master) {
		__atomic_store_n(&end, false, __ATOMIC_RELAXED);
	}
	if(run_in_thread) {
		if(vm_pthread_create("sgCalls process", &thread, NULL, sgCalls::start_process, this, __FILE__, __LINE__, false) == 0) {
			thread_started = true;
		} else {
			cerr << "sipgen failed to create worker thread " << master_index << endl;
			if(master) {
				master->set_failed();
			}
			set_terminating();
			__atomic_store_n(&end, true, __ATOMIC_SEQ_CST);
			if(master) {
				master->evEnd();
			}
		}
	} else {
		process();
	}
}

void sgCalls::join() {
	if(thread_started) {
		pthread_join(thread, NULL);
		thread_started = false;
	}
}

void *sgCalls::start_process(void *arg) {
	sgCalls *calls = (sgCalls*)arg;
	calls->process();
	return(NULL);
}

int sgCalls::open_tx_ring() {
	#ifdef __linux__
	// Protocol 0 prevents kernel RX packet handler registration (eliminates N-thread clone storm).
	tx_fd = socket(AF_PACKET, SOCK_RAW, 0);
	if(tx_fd < 0) {
		return(0);
	}
	int ver = TPACKET_V2;
	if(setsockopt(tx_fd, SOL_PACKET, PACKET_VERSION, &ver, sizeof(ver)) < 0) {
		close_tx_ring();
		return(0);
	}
	int one = 1;
	#ifdef PACKET_QDISC_BYPASS
	(void)setsockopt(tx_fd, SOL_PACKET, PACKET_QDISC_BYPASS, &one, sizeof(one));
	#endif
	#ifdef PACKET_LOSS
	(void)setsockopt(tx_fd, SOL_PACKET, PACKET_LOSS, &one, sizeof(one));
	#endif

	struct ifreq ifr;
	memset(&ifr, 0, sizeof(ifr));
	strncpy(ifr.ifr_name, interface.c_str(), IFNAMSIZ - 1);
	if(ioctl(tx_fd, SIOCGIFINDEX, &ifr) < 0) {
		close_tx_ring();
		return(0);
	}
	int ifindex = ifr.ifr_ifindex;
	if(ioctl(tx_fd, SIOCGIFFLAGS, &ifr) == 0 && !(ifr.ifr_flags & IFF_UP)) {
		cerr << "sipgen interface " << interface << " is DOWN" << endl;
		close_tx_ring();
		return(-1);
	}
	if(ioctl(tx_fd, SIOCGIFHWADDR, &ifr) == 0) {
		memcpy(src_mac, ifr.ifr_hwaddr.sa_data, 6);
	}

	struct tpacket_req req;
	memset(&req, 0, sizeof(req));
	req.tp_block_size = TX_RING_BLOCK_SIZE;
	req.tp_block_nr = TX_RING_BLOCK_NR;
	req.tp_frame_size = TX_RING_FRAME_SIZE;
	req.tp_frame_nr = (TX_RING_BLOCK_SIZE / TX_RING_FRAME_SIZE) * TX_RING_BLOCK_NR;
	if(setsockopt(tx_fd, SOL_PACKET, PACKET_TX_RING, &req, sizeof(req)) < 0) {
		close_tx_ring();
		return(0);
	}
	tx_frame_nr = req.tp_frame_nr;
	tx_ring_mask = tx_frame_nr - 1u;
	tx_ring_size = (size_t)req.tp_block_size * (size_t)req.tp_block_nr;

	int sndbuf = (int)tx_ring_size;
	(void)setsockopt(tx_fd, SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));

	tx_ring = (u_char*)mmap(NULL, tx_ring_size, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_LOCKED, tx_fd, 0);
	if(tx_ring == MAP_FAILED) {
		tx_ring = (u_char*)mmap(NULL, tx_ring_size, PROT_READ | PROT_WRITE, MAP_SHARED, tx_fd, 0);
	}
	if(tx_ring == MAP_FAILED) {
		tx_ring = NULL;
		close_tx_ring();
		return(0);
	}

	struct sockaddr_ll sll;
	memset(&sll, 0, sizeof(sll));
	sll.sll_family = AF_PACKET;
	sll.sll_protocol = 0;
	sll.sll_ifindex = ifindex;
	if(bind(tx_fd, (struct sockaddr*)&sll, sizeof(sll)) < 0) {
		close_tx_ring();
		return(0);
	}
	tx_ring_idx = 0;
	tx_pending = 0;
	tx_cur_hdr = NULL;
	return(1);
	#else
	return(0);
	#endif
}

void sgCalls::close_tx_ring() {
	#ifdef __linux__
	if(tx_fd >= 0 && tx_ring) {
		// Briefly drain queued TX frames before unmapping.
		u_int64_t deadline = monotonic_us() + 50000ULL;
		while(monotonic_us() < deadline) {
			ssize_t r = sendto(tx_fd, NULL, 0, MSG_DONTWAIT, NULL, 0);
			if(r < 0 && errno != EAGAIN && errno != ENOBUFS && errno != EINTR) {
				break;
			}
			bool busy = false;
			for(unsigned i = 0; i < tx_frame_nr; i++) {
				struct tpacket2_hdr *hdr = (struct tpacket2_hdr*)(tx_ring + (size_t)i * TX_RING_FRAME_SIZE);
				u_int32_t st = __atomic_load_n(&hdr->tp_status, __ATOMIC_ACQUIRE);
				if(st == TP_STATUS_SEND_REQUEST || st == TP_STATUS_SENDING) {
					busy = true;
					break;
				}
			}
			if(!busy) break;
			struct pollfd pfd;
			pfd.fd = tx_fd;
			pfd.events = POLLOUT;
			pfd.revents = 0;
			int pr = poll(&pfd, 1, 2);
			if(pr > 0 && (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) {
				break;
			}
		}
	}
	if(tx_ring) {
		munmap(tx_ring, tx_ring_size);
		tx_ring = NULL;
		tx_ring_size = 0;
	}
	if(tx_fd >= 0) {
		close(tx_fd);
		tx_fd = -1;
	}
	tx_cur_hdr = NULL;
	tx_pending = 0;
	#endif
}

u_char *sgCalls::acquire_tx_frame(unsigned max_len) {
	#ifdef __linux__
	const size_t tx_hdr_len = TPACKET_ALIGN(sizeof(struct tpacket2_hdr));
	if(max_len > TX_RING_FRAME_SIZE - tx_hdr_len) {
		++tx_drops;
		tx_cur_hdr = NULL;
		return(NULL);
	}
	struct tpacket2_hdr *hdr = (struct tpacket2_hdr*)(tx_ring + (size_t)tx_ring_idx * TX_RING_FRAME_SIZE);
	u_int32_t st = __atomic_load_n(&hdr->tp_status, __ATOMIC_ACQUIRE);
	if(__builtin_expect(st != TP_STATUS_AVAILABLE, 0)) {
		if(st == TP_STATUS_WRONG_FORMAT) {
			__atomic_store_n(&hdr->tp_status, TP_STATUS_AVAILABLE, __ATOMIC_RELEASE);
			++tx_drops;
		} else {
			u_int64_t wait_start = now_us();
			unsigned spins = 0;
			while(__atomic_load_n(&hdr->tp_status, __ATOMIC_ACQUIRE) != TP_STATUS_AVAILABLE) {
				u_int64_t cur_us = now_us();
				if(is_terminating() || (stop_time_us && cur_us >= stop_time_us)) {
					tx_cur_hdr = NULL;
					return(NULL);
				}
				if((spins & 127u) == 0) {
					if(flush_tx_ring(true) < 0) {
						++tx_drops;
						tx_cur_hdr = NULL;
						return(NULL);
					}
				}
				u_int64_t waited_us = cur_us > wait_start ? (cur_us - wait_start) : 0ULL;
				if((spins & 127u) != 127u || waited_us < 500ULL) {
					#if defined(__x86_64__) || defined(__i386__)
					__asm__ __volatile__ ("pause" ::: "memory");
					#endif
				} else {
					if(waited_us >= 100000ULL) {
						++tx_drops;
						tx_cur_hdr = NULL;
						return(NULL);
					}
					struct pollfd pfd;
					pfd.fd = tx_fd;
					pfd.events = POLLOUT;
					pfd.revents = 0;
					int pr = poll(&pfd, 1, 1);
					if(pr > 0 && (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) {
						usleep(1000);
					}
				}
				++spins;
				if(__atomic_load_n(&hdr->tp_status, __ATOMIC_ACQUIRE) == TP_STATUS_WRONG_FORMAT) {
					__atomic_store_n(&hdr->tp_status, TP_STATUS_AVAILABLE, __ATOMIC_RELEASE);
					++tx_drops;
					break;
				}
			}
		}
	}
	tx_cur_hdr = hdr;
	return((u_char*)hdr + tx_hdr_len);
	#else
	(void)max_len;
	return(NULL);
	#endif
}

void sgCalls::commit_tx_frame(u_int16_t len) {
	#ifdef __linux__
	struct tpacket2_hdr *hdr = (struct tpacket2_hdr*)tx_cur_hdr;
	if(!hdr) {
		return;
	}
	hdr->tp_len = len;
	hdr->tp_snaplen = len;
	__atomic_store_n(&hdr->tp_status, TP_STATUS_SEND_REQUEST, __ATOMIC_RELEASE);
	tx_cur_hdr = NULL;
	tx_ring_idx = (tx_ring_idx + 1u) & tx_ring_mask;
	if(++tx_pending >= TX_BATCH_SIZE) {
		flush_tx_ring();
	}
	#else
	(void)len;
	#endif
}

int sgCalls::flush_tx_ring(bool force) {
	#ifdef __linux__
	if(tx_fd < 0 || (!force && !tx_pending)) {
		return(0);
	}
	ssize_t r = sendto(tx_fd, NULL, 0, MSG_DONTWAIT, NULL, 0);
	if(r >= 0) {
		unsigned last_idx = (tx_ring_idx - 1u) & tx_ring_mask;
		struct tpacket2_hdr *last_hdr = (struct tpacket2_hdr*)(tx_ring + (size_t)last_idx * TX_RING_FRAME_SIZE);
		if(__atomic_load_n(&last_hdr->tp_status, __ATOMIC_ACQUIRE) != TP_STATUS_SEND_REQUEST) {
			tx_pending = 0;
		} else if(!tx_pending) {
			tx_pending = 1;
		}
		return(0);
	} else if(errno == EAGAIN || errno == ENOBUFS || errno == EINTR) {
		return(0);
	} else {
		return(-1);
	}
	#else
	(void)force;
	return(0);
	#endif
}

void sgCalls::wheel_init(u_int64_t start_us) {
	wheel_fine_tick = start_us / WHEEL_FINE_TICK_US;
	wheel_coarse_tick = start_us / WHEEL_COARSE_TICK_US;
	for(unsigned i = 0; i < WHEEL_FINE_BUCKETS; i++) {
		wheel_fine_head[i] = -1;
		wheel_fine_tail[i] = -1;
	}
	for(unsigned i = 0; i < WHEEL_COARSE_BUCKETS; i++) {
		wheel_coarse_head[i] = -1;
		wheel_coarse_tail[i] = -1;
	}
}

void sgCalls::wheel_schedule(int32_t slot_idx, u_int64_t due_us) {
	sgCall *c = call_slots[slot_idx];
	c->wheel_next = -1;
	// Ceiling division prevents premature sub-tick pops when due_us is not a 100 us multiple.
	u_int64_t target_fine = (due_us + WHEEL_FINE_TICK_US - 1ULL) / WHEEL_FINE_TICK_US;
	if(target_fine < wheel_fine_tick) {
		target_fine = wheel_fine_tick;
	}
	if(target_fine - wheel_fine_tick < WHEEL_FINE_BUCKETS) {
		unsigned b = (unsigned)(target_fine & WHEEL_FINE_MASK);
		if(wheel_fine_tail[b] < 0) {
			wheel_fine_head[b] = slot_idx;
			wheel_fine_tail[b] = slot_idx;
		} else {
			call_slots[wheel_fine_tail[b]]->wheel_next = slot_idx;
			wheel_fine_tail[b] = slot_idx;
		}
		return;
	}
	u_int64_t target_coarse = due_us / WHEEL_COARSE_TICK_US;
	if(target_coarse < wheel_coarse_tick) {
		target_coarse = wheel_coarse_tick;
	}
	if(target_coarse - wheel_coarse_tick >= WHEEL_COARSE_BUCKETS) {
		target_coarse = wheel_coarse_tick + (WHEEL_COARSE_BUCKETS - 1u);
	}
	unsigned b = (unsigned)(target_coarse & WHEEL_COARSE_MASK);
	if(wheel_coarse_tail[b] < 0) {
		wheel_coarse_head[b] = slot_idx;
		wheel_coarse_tail[b] = slot_idx;
	} else {
		call_slots[wheel_coarse_tail[b]]->wheel_next = slot_idx;
		wheel_coarse_tail[b] = slot_idx;
	}
}

int32_t sgCalls::wheel_pop_fine() {
	unsigned b = (unsigned)(wheel_fine_tick & WHEEL_FINE_MASK);
	int32_t head = wheel_fine_head[b];
	wheel_fine_head[b] = -1;
	wheel_fine_tail[b] = -1;
	++wheel_fine_tick;
	return(head);
}

int32_t sgCalls::wheel_pop_coarse() {
	unsigned b = (unsigned)(wheel_coarse_tick & WHEEL_COARSE_MASK);
	int32_t head = wheel_coarse_head[b];
	wheel_coarse_head[b] = -1;
	wheel_coarse_tail[b] = -1;
	++wheel_coarse_tick;
	return(head);
}

u_int64_t sgCalls::wheel_next_due_us() const {
	for(unsigned d = 0; d < WHEEL_FINE_BUCKETS; d++) {
		unsigned b = (unsigned)((wheel_fine_tick + d) & WHEEL_FINE_MASK);
		if(wheel_fine_head[b] >= 0) {
			return((wheel_fine_tick + d) * WHEEL_FINE_TICK_US);
		}
	}
	for(unsigned d = 0; d < WHEEL_COARSE_BUCKETS; d++) {
		unsigned b = (unsigned)((wheel_coarse_tick + d) & WHEEL_COARSE_MASK);
		if(wheel_coarse_head[b] >= 0) {
			u_int64_t coarse_us = (wheel_coarse_tick + d) * WHEEL_COARSE_TICK_US;
			return(coarse_us > 30000ULL ? (coarse_us - 30000ULL) : 0ULL);
		}
	}
	return(UINT64_MAX);
}

void sgCalls::process() {
	init_clock();
	sgStream::init_pcma_melody();
	#ifdef __linux__
	if(cpu_core >= 0 && cpu_core < CPU_SETSIZE) {
		cpu_set_t cpuset;
		CPU_ZERO(&cpuset);
		CPU_SET((unsigned)cpu_core, &cpuset);
		(void)pthread_setaffinity_np(pthread_self(), sizeof(cpu_set_t), &cpuset);
	}
	#endif
	if(!pcap_filename.empty()) {
		int test_fd = ::open(pcap_filename.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0666);
		if(test_fd < 0) {
			cerr << "failed open: " << pcap_filename << " (" << strerror(errno) << ")" << endl;
			if(master) master->set_failed();
			set_terminating();
			__atomic_store_n(&end, true, __ATOMIC_SEQ_CST);
			if(master) master->evEnd();
			return;
		}
		::close(test_fd);
		dumper = new FILE_LINE(0) PcapDumper(PcapDumper::na, NULL);
		dumper->setEnableAsyncWrite(false);
		dumper->setTypeCompress(FileZipHandler::compress_na);
		if(!dumper->open(tsf_na, pcap_filename.c_str(), DLT_EN10MB)) {
			cerr << "failed open: " << pcap_filename << endl;
			delete dumper;
			dumper = NULL;
			if(master) master->set_failed();
			set_terminating();
			__atomic_store_n(&end, true, __ATOMIC_SEQ_CST);
			if(master) master->evEnd();
			return;
		}
	} else if(!interface.empty()) {
		int ring_rc = open_tx_ring();
		if(ring_rc < 0) {
			if(master) master->set_failed();
			set_terminating();
			__atomic_store_n(&end, true, __ATOMIC_SEQ_CST);
			if(master) master->evEnd();
			return;
		}
		if(ring_rc == 0) {
			char errbuf[PCAP_ERRBUF_SIZE];
			pcap = pcap_open_live(interface.c_str(), 64, 0, 1000, errbuf);
			if(!pcap) {
				cerr << "failed open: " << interface << " (" << errbuf << ")" << endl;
				if(master) master->set_failed();
				set_terminating();
				__atomic_store_n(&end, true, __ATOMIC_SEQ_CST);
				if(master) master->evEnd();
				return;
			}
			#ifdef __linux__
			struct bpf_program fp;
			struct bpf_insn drop_all = { BPF_RET | BPF_K, 0, 0, 0 };
			fp.bf_len = 1;
			fp.bf_insns = &drop_all;
			(void)pcap_setfilter(pcap, &fp);
			#endif
		}
	}

	u_int64_t begin_time = now_us();
	stop_time_us = max_time ? (begin_time + TIME_S_TO_US(max_time)) : 0ULL;
	u_int64_t stop_time = stop_time_us;
	packets_counter_last_time = begin_time;

	// Stagger initial call starts evenly so RTP packets distribute uniformly across the 20 ms window.
	unsigned total_threads = master ? max(1u, master->count_calls_instances) : 1u;
	unsigned est_total_calls = max_calls * total_threads;
	u_int64_t ramp_us = (u_int64_t)min(3000u, max(100u, est_total_calls / 10u)) * 1000ULL;
	if(max_time > 0) {
		u_int64_t cap_ramp = (u_int64_t)max_time * 250000ULL;
		if(ramp_us > cap_ramp) ramp_us = cap_ramp;
	}
	if(ramp_us < 20000ULL) ramp_us = 20000ULL;

	for(size_t i = 0; i < call_slots.size(); i++) {
		delete call_slots[i];
	}
	call_slots.clear();
	shared_rtp_groups.clear();
	shared_rtp_group_size = 1u;
	shared_rtp_slots = 0u;
	active_calls = 0;
	packets_counter = 0;
	bytes_counter = 0;
	tx_drops = 0;

	unsigned mul = sg_params.sdp_multiplication;
	unsigned mul_pct = sg_params.sdp_multiplication_pct;
	if(mul > 1u && mul_pct > 0u) {
		unsigned mul_calls = (unsigned)(((u_int64_t)max_calls * mul_pct) / 100ULL);
		unsigned num_groups = mul_calls / mul;
		if(num_groups > 0u) {
			shared_rtp_groups.assign(num_groups, sSharedRtpGroup());
			shared_rtp_group_size = mul;
			shared_rtp_slots = num_groups * mul;
		}
	}

	call_slots.assign(max_calls, (sgCall*)NULL);
	wheel_init(begin_time);
	for(unsigned s = 0; s < max_calls; s++) {
		u_int64_t offset_us = max_calls > 1 ? ((ramp_us * (u_int64_t)s) / (u_int64_t)max_calls) : 0ULL;
		offset_us += ((u_int64_t)master_index * WHEEL_FINE_TICK_US) / total_threads;
		sgCall *c = newCall((int32_t)s, begin_time + offset_us);
		if(!c) {
			break;
		}
		wheel_schedule((int32_t)s, c->next_state_at);
	}

	const bool use_packets_queue = (tx_fd < 0 && !pcap && !dumper && interface.empty());
	while(!is_terminating()) {
		u_int64_t time = now_us();
		if(stop_time && time >= stop_time) {
			break;
		}

		// Drain due fine buckets BEFORE cascading coarse buckets so wheel_fine_tick
		// is caught up to time (prevents coarse-bucket bounce storms after any stall).
		u_int64_t target_fine = time / WHEEL_FINE_TICK_US;
		bool exists_process = false;
		while(wheel_fine_tick <= target_fine) {
			int32_t idx = wheel_pop_fine();
			if(idx < 0) {
				continue;
			}
			while(idx >= 0) {
				sgCall *c = call_slots[idx];
				int32_t next_idx = c->wheel_next;
				sgCall::eRsltProcess rslt = c->process_state(time);
				if(rslt != sgCall::rslt_na) {
					exists_process = true;
				}
				if(rslt == sgCall::rslt_end || c->next_state == sgCall::state_end) {
					delete c;
					call_slots[idx] = NULL;
					if(active_calls > 0) --active_calls;
					sgCall *nc = newCall(idx, time + (u_int64_t)rand_range(20000u, 200000u));
					if(nc) {
						wheel_schedule(idx, nc->next_state_at);
					}
				} else {
					wheel_schedule(idx, c->next_state_at);
				}
				idx = next_idx;
				if(is_terminating()) {
					break;
				}
			}
			if(is_terminating()) {
				break;
			}
		}
		if(is_terminating()) {
			break;
		}

		// Cascade coarse wheel buckets within 30 ms lookahead into the now-caught-up fine wheel.
		u_int64_t cascade_coarse = (time + 30000ULL) / WHEEL_COARSE_TICK_US;
		while(wheel_coarse_tick <= cascade_coarse) {
			int32_t idx = wheel_pop_coarse();
			while(idx >= 0) {
				sgCall *c = call_slots[idx];
				int32_t next_idx = c->wheel_next;
				wheel_schedule(idx, c->next_state_at);
				if(c->next_state_at <= time) {
					exists_process = true;
				}
				idx = next_idx;
			}
		}

		#if PACKETS_COUNTER
		if(time >= packets_counter_last_time + TIME_S_TO_US(1)) {
			u_int64_t elapsed = time - packets_counter_last_time;
			u_int64_t pps = elapsed ? (packets_counter * 1000000ULL) / elapsed : 0ULL;
			u_int64_t bps = elapsed ? (bytes_counter * 1000000ULL) / elapsed : 0ULL;
			if(master) {
				master->evStat(master_index, active_calls, pps, bps, tx_drops);
			} else {
				cout << "calls: " << active_calls << " / p/s: " << pps << endl;
			}
			packets_counter = 0;
			bytes_counter = 0;
			packets_counter_last_time = time;
		}
		#endif

		if(use_packets_queue) {
			packets_queue.flush_if_aged(time + realtime_offset_us());
		}

		if(!exists_process) {
			u_int64_t next_due = wheel_next_due_us();
			u_int64_t cur_now = now_us();
			if(next_due == UINT64_MAX) {
				if(tx_fd >= 0) {
					flush_tx_ring();
				}
				usleep(10000);
			} else if(next_due > cur_now) {
				u_int64_t diff = next_due - cur_now;
				if(tx_fd >= 0 && diff > 50ULL) {
					flush_tx_ring();
				}
				if(diff > 1500ULL) {
					u_int64_t sleep_us = min<u_int64_t>(diff - 500ULL, 10000ULL);
					if(stop_time && cur_now + sleep_us > stop_time) {
						sleep_us = stop_time > cur_now ? (stop_time - cur_now) : 0ULL;
					}
					if(sleep_us > 0) {
						usleep((useconds_t)sleep_us);
					}
				} else if(diff > 200ULL) {
					struct timespec ts;
					ts.tv_sec = 0;
					ts.tv_nsec = (long)(min<u_int64_t>(diff / 2ULL, 150ULL) * 1000ULL);
					nanosleep(&ts, NULL);
				} else {
					#if defined(__x86_64__) || defined(__i386__)
					__asm__ __volatile__ ("pause" ::: "memory");
					#endif
				}
			} else {
				#if defined(__x86_64__) || defined(__i386__)
				__asm__ __volatile__ ("pause" ::: "memory");
				#endif
			}
		}
	}

	if(tx_fd >= 0) {
		flush_tx_ring();
		close_tx_ring();
	}
	if(dumper) {
		delete dumper;
		dumper = NULL;
	} else if(pcap) {
		pcap_close(pcap);
		pcap = NULL;
	} else if(interface.empty()) {
		packets_queue.force_push();
	}
	for(size_t i = 0; i < call_slots.size(); i++) {
		delete call_slots[i];
	}
	call_slots.clear();
	shared_rtp_groups.clear();
	shared_rtp_group_size = 1u;
	shared_rtp_slots = 0u;
	active_calls = 0;
	__atomic_store_n(&end, true, __ATOMIC_SEQ_CST);
	if(master) {
		master->evEnd();
	}
}

void sgCalls::set_dst_pcap(const char *pcap_filename) {
	this->pcap_filename = pcap_filename;
}

void sgCalls::set_interface(const char *interface) {
	this->interface = interface;
}

u_char *sgCalls::create_udp_packet(const u_char *data, unsigned int data_len,
				   vmIPport *src, vmIPport *dst,
				   u_int16_t ip_id,
				   unsigned *packet_len,
				   u_char *dst_buf) {
	unsigned iphdr_size = 
		#if VM_IPV6
		src->ip.is_v6() ? 
		 sizeof(ip6hdr2) : 
		#endif
		 sizeof(iphdr2);
	*packet_len = sizeof(ether_header) + iphdr_size + sizeof(udphdr2) + data_len;
	u_char *packet = dst_buf ? dst_buf : new FILE_LINE(38022) u_char[*packet_len];
	ether_header *header_eth = (ether_header*)packet;
	memcpy(header_eth->ether_dhost, dst_mac, 6);
	memcpy(header_eth->ether_shost, src_mac, 6);

	u_int16_t udp_len_be = htons((u_int16_t)(sizeof(udphdr2) + data_len));
	u_int32_t pseudo_sum = 0;

	#if VM_IPV6
	if(src->ip.is_v6()) {
		header_eth->ether_type = htons(ETHERTYPE_IPV6);
		ip6hdr2 iphdr;
		memset(&iphdr, 0, sizeof(iphdr));
		iphdr.version = 6;
		iphdr.nxt = IPPROTO_UDP;
		iphdr.hlim = 64;
		iphdr.set_saddr(src->ip);
		iphdr.set_daddr(dst->ip);
		iphdr.set_tot_len(iphdr_size + sizeof(udphdr2) + data_len);
		memcpy(packet + sizeof(ether_header), &iphdr, sizeof(iphdr));
		pseudo_sum = csum_sum(&iphdr._saddr, 16) + csum_sum(&iphdr._daddr, 16) +
			     (u_int32_t)udp_len_be + (u_int32_t)htons(IPPROTO_UDP);
	} else  {
	#endif
		header_eth->ether_type = htons(ETHERTYPE_IP);
		iphdr2 iphdr;
		memset(&iphdr, 0, sizeof(iphdr));
		iphdr.version = 4;
		iphdr._ihl = 5;
		iphdr._protocol = IPPROTO_UDP;
		iphdr._id = htons(ip_id);
		iphdr._frag_off = htons(0x4000u);
		iphdr.set_saddr(src->ip);
		iphdr.set_daddr(dst->ip);
		iphdr.set_tot_len(iphdr_size + sizeof(udphdr2) + data_len);
		iphdr._ttl = 64;
		iphdr._check = 0;
		iphdr._check = csum_finalize(csum_sum(&iphdr, sizeof(iphdr)));
		memcpy(packet + sizeof(ether_header), &iphdr, sizeof(iphdr));
		pseudo_sum = csum_ipv4_pseudo(iphdr._saddr, iphdr._daddr, udp_len_be);
	#if VM_IPV6
	}
	#endif
	udphdr2 udphdr;
	memset(&udphdr, 0, sizeof(udphdr));
	udphdr.set_source(src->port);
	udphdr.set_dest(dst->port);
	udphdr.len = udp_len_be;
	udphdr.check = 0;
	memcpy(packet + sizeof(ether_header) + iphdr_size + sizeof(udphdr2), data, data_len);
	u_int32_t us = pseudo_sum + csum_sum(&udphdr, sizeof(udphdr)) + csum_sum(data, data_len);
	udphdr.check = csum_finalize_udp(us);
	memcpy(packet + sizeof(ether_header) + iphdr_size, &udphdr, sizeof(udphdr));
	return(packet);
}

sgCall *sgCalls::newCall(int32_t slot_idx, u_int64_t start_us) {
	if(sip_src_port_used.empty()) {
		return(NULL);
	}
	int32_t group_idx = -1;
	u_int16_t rtp_src_port = 0;
	u_int16_t rtp_dst_port = 0;
	if(slot_idx >= 0 && (unsigned)slot_idx < shared_rtp_slots) {
		group_idx = slot_idx / (int32_t)shared_rtp_group_size;
		sSharedRtpGroup &grp = shared_rtp_groups[group_idx];
		if(grp.refcount == 0u) {
			if(rtp_src_port_used.empty() || rtp_dst_port_used.empty()) {
				return(NULL);
			}
			grp.rtp_src_port = rtp_src_port_used.get();
			grp.rtp_dst_port = rtp_dst_port_used.get();
		}
		++grp.refcount;
		rtp_src_port = grp.rtp_src_port;
		rtp_dst_port = grp.rtp_dst_port;
	} else {
		if(rtp_src_port_used.empty() || rtp_dst_port_used.empty()) {
			return(NULL);
		}
		rtp_src_port = rtp_src_port_used.get();
		rtp_dst_port = rtp_dst_port_used.get();
	}
	sgCall *call = new FILE_LINE(0) sgCall(this, start_us, slot_idx, group_idx, rtp_src_port, rtp_dst_port);
	call_slots[slot_idx] = call;
	++active_calls;
	return(call);
}

void sgCalls::release_shared_rtp_group(int32_t group_idx) {
	if(group_idx < 0 || (size_t)group_idx >= shared_rtp_groups.size()) {
		return;
	}
	sSharedRtpGroup &grp = shared_rtp_groups[group_idx];
	if(grp.refcount > 0u) {
		--grp.refcount;
		if(grp.refcount == 0u) {
			rtp_src_port_used.free(grp.rtp_src_port);
			rtp_dst_port_used.free(grp.rtp_dst_port);
			grp.rtp_src_port = 0;
			grp.rtp_dst_port = 0;
		}
	}
}

bool sgCalls::is_shared_rtp_emitter(int32_t slot_idx, int32_t group_idx) const {
	if(group_idx < 0) {
		return(true);
	}
	int32_t base = group_idx * (int32_t)shared_rtp_group_size;
	for(int32_t s = base; s < slot_idx; ++s) {
		sgCall *other = call_slots[s];
		if(other && other->state == sgCall::state_streams) {
			return(false);
		}
	}
	return(true);
}

void sgCalls::sendPacket(const u_char *data, unsigned data_len,
			 vmIPport *src, vmIPport *dst, u_int16_t ip_id, u_int64_t time) {
	unsigned iphdr_size =
		#if VM_IPV6
		src->ip.is_v6() ? sizeof(ip6hdr2) :
		#endif
		sizeof(iphdr2);
	unsigned est_len = sizeof(ether_header) + iphdr_size + sizeof(udphdr2) + data_len;
	unsigned packet_len = 0;
	if(tx_fd >= 0) {
		u_char *frame = acquire_tx_frame(est_len);
		if(!frame) {
			return;
		}
		create_udp_packet(data, data_len, src, dst, ip_id, &packet_len, frame);
		commit_tx_frame((u_int16_t)packet_len);
		++packets_counter;
		bytes_counter += packet_len;
	} else if(pcap) {
		u_char stack_buf[2048];
		if(est_len > sizeof(stack_buf)) {
			++tx_drops;
			return;
		}
		create_udp_packet(data, data_len, src, dst, ip_id, &packet_len, stack_buf);
		if(pcap_sendpacket(pcap, stack_buf, (int)packet_len) != 0) {
			++tx_drops;
		} else {
			++packets_counter;
			bytes_counter += packet_len;
		}
	} else if(dumper) {
		u_char stack_buf[2048];
		if(est_len > sizeof(stack_buf)) {
			++tx_drops;
			return;
		}
		create_udp_packet(data, data_len, src, dst, ip_id, &packet_len, stack_buf);
		pcap_pkthdr header;
		u_int64_t wall_us = time + realtime_offset_us();
		header.ts.tv_sec = wall_us / 1000000ULL;
		header.ts.tv_usec = wall_us % 1000000ULL;
		header.caplen = packet_len;
		header.len = packet_len;
		#if not SUPPRESS_DUMP
		dumper->dump(&header, stack_buf, DLT_EN10MB);
		#endif
		++packets_counter;
		bytes_counter += packet_len;
	} else {
		u_char *packet = create_udp_packet(data, data_len, src, dst, ip_id, &packet_len);
		packets_queue.add(packet, (u_int16_t)packet_len, time + realtime_offset_us());
		++packets_counter;
		bytes_counter += packet_len;
	}
}

bool sgCalls::sendPrebuiltRtp(sgStream *stream, u_int64_t time) {
	if(tx_fd >= 0) {
		u_char *frame = acquire_tx_frame(sgStream::RTP_FRAME_SIZE);
		if(!frame) {
			return(false);
		}
		u_int16_t len = stream->emit_ipv4_frame(frame);
		commit_tx_frame(len);
		++packets_counter;
		bytes_counter += len;
		return(true);
	} else if(pcap) {
		u_char frame[sgStream::RTP_FRAME_SIZE];
		u_int16_t len = stream->emit_ipv4_frame(frame);
		if(pcap_sendpacket(pcap, frame, (int)len) != 0) {
			++tx_drops;
			return(false);
		}
		++packets_counter;
		bytes_counter += len;
		return(true);
	} else if(dumper) {
		u_char frame[sgStream::RTP_FRAME_SIZE];
		u_int16_t len = stream->emit_ipv4_frame(frame);
		pcap_pkthdr header;
		u_int64_t wall_us = time + realtime_offset_us();
		header.ts.tv_sec = wall_us / 1000000ULL;
		header.ts.tv_usec = wall_us % 1000000ULL;
		header.caplen = len;
		header.len = len;
		#if not SUPPRESS_DUMP
		dumper->dump(&header, frame, DLT_EN10MB);
		#endif
		++packets_counter;
		bytes_counter += len;
		return(true);
	} else {
		u_char *frame = new FILE_LINE(38022) u_char[sgStream::RTP_FRAME_SIZE];
		u_int16_t len = stream->emit_ipv4_frame(frame);
		packets_queue.add(frame, len, time + realtime_offset_us());
		++packets_counter;
		bytes_counter += len;
		return(true);
	}
}

sgCall::sgCall(sgCalls *calls, u_int64_t start_us, int32_t slot_idx, int32_t shared_group_idx,
	       u_int16_t rtp_src_port, u_int16_t rtp_dst_port)
 : calls(calls),
   slot_idx(slot_idx),
   shared_group_idx(shared_group_idx),
   wheel_next(-1) {
	callid = create_callid();
	from = create_number();
	from_domain = create_domain();
	from_tag = create_tag();
	to = create_number();
	to_domain = create_domain();
	to_tag = create_tag();
	branch_invite = create_tag();
	branch_ack = create_tag();
	branch_bye = create_tag();
	ua_src = "Linphone";
	cseq_invite = (u_int16_t)calls->rand_range(1, 1000);
	cseq_bye = (u_int16_t)(cseq_invite + 1u);
	sip_ip_id_a = (u_int16_t)calls->next_rand();
	sip_ip_id_b = (u_int16_t)calls->next_rand();
	sip_src = vmIPport(calls->sip_src_ip, calls->sip_src_port_used.get());
	sip_dst = vmIPport(calls->sip_dst_ip, calls->sip_dst_port);
	rtp_src = vmIPport(calls->rtp_src_ip, rtp_src_port);
	rtp_dst = vmIPport(calls->rtp_dst_ip, rtp_dst_port);
	stream_a = new FILE_LINE(0) sgStream(this, 0);
	stream_b = new FILE_LINE(0) sgStream(this, 1);
	state = state_na;
	last_state_at = 0;
	next_state = state_invite;
	next_state_at = start_us;
	invite_at = 0;
	begin_streams_at = 0;
	streams_duration = TIME_S_TO_US(calls->rand_range(sg_params.dur_rtp_min, sg_params.dur_rtp_max));
}

sgCall::~sgCall() {
	calls->sip_src_port_used.free(sip_src.port.getPort());
	if(shared_group_idx >= 0) {
		calls->release_shared_rtp_group(shared_group_idx);
	} else {
		calls->rtp_src_port_used.free(rtp_src.port.getPort());
		calls->rtp_dst_port_used.free(rtp_dst.port.getPort());
	}
	delete stream_a;
	delete stream_b;
}

string sgCall::create_callid() {
	const char charset[] = "abcdefghijklmnopqrstuvwxyz"
			       "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
			       "0123456789";
	return(calls->callid_prefix + "_" + intToString(++calls->call_seq) + "_" + rand_str(charset, sizeof(charset) - 1, 8, 12));
}

string sgCall::create_number() {
	const char charset[] = "0123456789";
	return(rand_str(charset, sizeof(charset) - 1, 6, 12));
}

string sgCall::create_domain() {
	const char charset[] = "abcdefghijklmnopqrstuvwxyz";
	return("sip." + rand_str(charset, sizeof(charset) - 1, 4, 10) + ".net");
}

string sgCall::create_tag() {
	const char charset[] = "abcdefghijklmnopqrstuvwxyz"
			       "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
			       "0123456789";
	return(rand_str(charset, sizeof(charset) - 1, 10, 20));
}

sgCall::eRsltProcess sgCall::process_state(u_int64_t time) {
	if(next_state == state_end) {
		return(rslt_end);
	}
	if(next_state_at && time < next_state_at) {
		return(rslt_na);
	}
	eRsltProcess rslt = rslt_na;
	state = next_state;
	last_state_at = time;
	if(state == state_streams) {
		if(!begin_streams_at) {
			begin_streams_at = next_state_at ? next_state_at : time;
		}
		if(sg_params.rtp) {
			if(calls->is_shared_rtp_emitter(slot_idx, shared_group_idx)) {
				create_rtp_packets(time);
				rslt = rslt_rtp;
			} else {
				rslt = rslt_rtp_skip;
			}
		} else {
			rslt = rslt_rtp_skip;
		}
	} else {
		create_sip_packet(time);
		rslt = rslt_sip;
	}
	set_next_state();
	return(rslt);
}

void sgCall::set_next_state() {
	switch(state) {
	case state_na:
		last_state_at = sgCalls::now_us();
		next_state = state_invite;
		next_state_at = last_state_at;
		break;
	case state_invite:
		next_state = state_100;
		next_state_at = last_state_at + calls->rand_range(5000, 15000);
		break;
	case state_100:
		next_state = state_183;
		next_state_at = last_state_at + TIME_MS_TO_US(calls->rand_range(sg_params.time_183_ms_min, sg_params.time_183_ms_max));
		break;
	case state_183:
		next_state = state_invite_ok;
		next_state_at = last_state_at + TIME_MS_TO_US(calls->rand_range(sg_params.time_200_ms_min, sg_params.time_200_ms_max));
		break;
	case state_invite_ok:
		next_state = state_ack;
		next_state_at = last_state_at + calls->rand_range(5000, 15000);
		break;
	case state_ack:
		next_state = state_streams;
		next_state_at = last_state_at + calls->rand_range(10000, 20000);
		break;
	case state_streams: {
		u_int64_t next_rtp = (next_state_at ? next_state_at : last_state_at) + TIME_MS_TO_US(20);
		if(__builtin_expect(last_state_at > next_rtp + 200000ULL, 0)) {
			next_rtp = last_state_at + TIME_MS_TO_US(20);
		}
		if(next_rtp >= begin_streams_at + streams_duration) {
			next_state = state_bye;
			next_state_at = last_state_at + calls->rand_range(5000, 20000);
		} else {
			next_state = state_streams;
			next_state_at = next_rtp;
		}
		break;
	}
	case state_bye:
		next_state = state_bye_ok;
		next_state_at = last_state_at + calls->rand_range(5000, 20000);
		break;
	case state_bye_ok:
		next_state = state_end;
		next_state_at = 0;
		break;
	case state_end:
	default:
		break;
	}
}

void sgCall::create_sip_packet(u_int64_t time) {
	string sip = create_sip(state);
	u_int8_t dir = direction(state);
	u_int16_t ip_id = dir ? sip_ip_id_b++ : sip_ip_id_a++;
	calls->sendPacket((const u_char*)sip.c_str(), sip.length(),
			  dir ? &sip_dst : &sip_src,
			  dir ? &sip_src : &sip_dst,
			  ip_id,
			  time);
	#if SIPGEN_DEBUG
	cout << sip << endl;
	#endif
}

void sgCall::create_rtp_packets(u_int64_t time) {
	stream_a->create_rtp_packet(time);
	stream_b->create_rtp_packet(time);
}

string sgCall::create_sip_invite() {
	string rtp_addr_type =
		#if VM_IPV6
		rtp_src.ip.is_v6() ? "IN IP6 " :
		#endif
		"IN IP4 ";
	string content =
string("v=0\r\n") +
"o=" + from + " 1477 2440 " + rtp_addr_type + rtp_src.ip.getString() + "\r\n" +
"s=Talk\r\n" +
"c=" + rtp_addr_type + rtp_src.ip.getString() + "\r\n" +
"t=0 0\r\n" +
"m=audio " + rtp_src.port.getString() + " RTP/AVP 8 0 101\r\n" +
"a=rtpmap:8 PCMA/8000\r\n" +
"a=rtpmap:0 PCMU/8000\r\n" +
"a=rtpmap:101 telephone-event/8000\r\n" +
"a=fmtp:101 0-16\r\n" +
"a=ptime:20\r\n" +
"a=sendrecv\r\n";
	return(
"INVITE sip:" + to + "@" + to_domain + " SIP/2.0\r\n" +
"Via: SIP/2.0/UDP " + sip_src.getString(true) + ";rport;branch=z9hG4bK" + branch_invite + "\r\n" +
"From: <sip:" + from + "@" + from_domain + ">;tag=" + from_tag + "\r\n" +
"To: <sip:" + to + "@" + to_domain + ">\r\n" +
"Call-ID: " + callid + "\r\n" +
"CSeq: " + intToString(cseq_invite) + " INVITE\r\n" +
"Contact: <sip:" + from + "@" + sip_src.getString(true) + ">\r\n" +
"Content-Type: application/sdp\r\n" + 
"Allow: INVITE, ACK, CANCEL, OPTIONS, BYE, REFER, NOTIFY, MESSAGE, SUBSCRIBE, INFO\r\n" + 
"Max-Forwards: 70\r\n" + 
"User-Agent: " + ua_src + "\r\n" + 
"Subject: Phone call\r\n" + 
"Content-Length: " + intToString(content.size()) + "\r\n" + 
"\r\n" + 
content);
}

string sgCall::create_sip_100() {
	return(
string("SIP/2.0 100 Trying\r\n") +
"Via: SIP/2.0/UDP " + sip_src.getString(true) + ";rport=" + sip_src.port.getString() + ";branch=z9hG4bK" + branch_invite + ";received=" + sip_src.ip.getString() + "\r\n" +
"From: <sip:" + from + "@" + from_domain + ">;tag=" + from_tag + "\r\n" +
"To: <sip:" + to + "@" + to_domain + ">\r\n" +
"Call-ID: " + callid + "\r\n" +
"CSeq: " + intToString(cseq_invite) + " INVITE\r\n" +
"Content-Length: 0\r\n" +
"\r\n");
}

string sgCall::create_sip_183() {
	return(
string("SIP/2.0 183 Session Progress\r\n") +
"Via: SIP/2.0/UDP " + sip_src.getString(true) + ";received=" + sip_src.ip.getString() + ";rport=" + sip_src.port.getString() + ";branch=z9hG4bK" + branch_invite + "\r\n" +
"From: <sip:" + from + "@" + from_domain + ">;tag=" + from_tag + "\r\n" +
"To: <sip:" + to + "@" + to_domain + ">;tag=" + to_tag + "\r\n" +
"Call-ID: " + callid + "\r\n" +
"CSeq: " + intToString(cseq_invite) + " INVITE\r\n" +
"Allow: INVITE, ACK, CANCEL, OPTIONS, BYE, REFER, SUBSCRIBE, NOTIFY, INFO, PUBLISH\r\n" +
"Supported: replaces\r\n" +
"Contact: <sip:" + to + "@" + sip_dst.getString(true) + ">\r\n" +
"Content-Length: 0\r\n" +
"\r\n");
}

string sgCall::create_sip_invite_ok() {
	string rtp_addr_type =
		#if VM_IPV6
		rtp_dst.ip.is_v6() ? "IN IP6 " :
		#endif
		"IN IP4 ";
	string content =
string("v=0\r\n") +
"o=root 1314528731 1314528732 " + rtp_addr_type + rtp_dst.ip.getString() + "\r\n" +
"s=Talk\r\n" +
"c=" + rtp_addr_type + rtp_dst.ip.getString() + "\r\n" +
"t=0 0\r\n" +
"m=audio " + rtp_dst.port.getString() + " RTP/AVP 8 101\r\n" +
"a=rtpmap:8 PCMA/8000\r\n" +
"a=rtpmap:101 telephone-event/8000\r\n" +
"a=fmtp:101 0-16\r\n" +
"a=silenceSupp:off - - - -\r\n" +
"a=ptime:20\r\n" +
"a=sendrecv\r\n";
	return(
string("SIP/2.0 200 OK\r\n") + 
"Via: SIP/2.0/UDP " + sip_src.getString(true) + ";received=" + sip_src.ip.getString() + ";rport=" + sip_src.port.getString() + ";branch=z9hG4bK" + branch_invite + "\r\n" +
"From: <sip:" + from + "@" + from_domain + ">;tag=" + from_tag + "\r\n" +
"To: <sip:" + to + "@" + to_domain + ">;tag=" + to_tag + "\r\n" +
"Call-ID: " + callid + "\r\n" +
"CSeq: " + intToString(cseq_invite) + " INVITE\r\n" +
"Allow: INVITE, ACK, CANCEL, OPTIONS, BYE, REFER, SUBSCRIBE, NOTIFY, INFO, PUBLISH\r\n" +
"Supported: replaces\r\n" +
"Contact: <sip:" + to + "@" + sip_dst.getString(true) + ">\r\n" +
"Content-Type: application/sdp\r\n" +
"Content-Length: " + intToString(content.size()) + "\r\n" + 
"\r\n" + 
content);
}

string sgCall::create_sip_ack() {
	return(
"ACK sip:" + to + "@" + sip_dst.getString(true) + " SIP/2.0\r\n" +
"Via: SIP/2.0/UDP " + sip_src.getString(true) + ";rport;branch=z9hG4bK" + branch_ack + "\r\n" +
"From: <sip:" + from + "@" + from_domain + ">;tag=" + from_tag + "\r\n" +
"To: <sip:" + to + "@" + to_domain + ">;tag=" + to_tag + "\r\n" +
"Call-ID: " + callid + "\r\n" +
"CSeq: " + intToString(cseq_invite) + " ACK\r\n" +
"Contact: <sip:" + from + "@" + sip_src.getString(true) + ">\r\n" +
"Max-Forwards: 70\r\n" +
"User-Agent: " + ua_src + "\r\n" +
"Content-Length: 0\r\n" +
"\r\n");
}

string sgCall::create_sip_bye() {
	return(
"BYE sip:" + to + "@" + sip_dst.getString(true) + " SIP/2.0\r\n" +
"Via: SIP/2.0/UDP " + sip_src.getString(true) + ";rport;branch=z9hG4bK" + branch_bye + "\r\n" +
"From: <sip:" + from + "@" + from_domain + ">;tag=" + from_tag + "\r\n" +
"To: <sip:" + to + "@" + to_domain + ">;tag=" + to_tag + "\r\n" +
"Call-ID: " + callid + "\r\n" +
"CSeq: " + intToString(cseq_bye) + " BYE\r\n" +
"Contact: <sip:" + from + "@" + sip_src.getString(true) + ">\r\n" +
"Max-Forwards: 70\r\n" +
"User-Agent: " + ua_src + "\r\n" +
"Content-Length: 0\r\n" +
"\r\n");
}

string sgCall::create_sip_bye_ok() {
	return(
string("SIP/2.0 200 OK\r\n") +
"Via: SIP/2.0/UDP " + sip_src.getString(true) + ";received=" + sip_src.ip.getString() + ";rport=" + sip_src.port.getString() + ";branch=z9hG4bK" + branch_bye + "\r\n" +
"From: <sip:" + from + "@" + from_domain + ">;tag=" + from_tag + "\r\n" +
"To: <sip:" + to + "@" + to_domain + ">;tag=" + to_tag + "\r\n" +
"Call-ID: " + callid + "\r\n" +
"CSeq: " + intToString(cseq_bye) + " BYE\r\n" +
"Allow: INVITE, ACK, CANCEL, OPTIONS, BYE, REFER, SUBSCRIBE, NOTIFY, INFO, PUBLISH\r\n" +
"Supported: replaces\r\n" +
"Content-Length: 0\r\n" +
"\r\n");
}

string sgCall::create_sip(eState state) {
	switch(state) {
	case state_invite:
		return(create_sip_invite());
	case state_100:
		return(create_sip_100());
	case state_183:
		return(create_sip_183());
	case state_invite_ok:
		return(create_sip_invite_ok());
	case state_ack:
		return(create_sip_ack());
	case state_bye:
		return(create_sip_bye());
	case state_bye_ok:
		return(create_sip_bye_ok());
	default:
		break;
	}
	return("");
}

u_int8_t sgCall::direction(eState state) {
	switch(state) {
	case state_100:
	case state_183:
	case state_invite_ok:
	case state_bye_ok:
		return(1);
	default:
		break;
	}
	return(0);
}

pthread_once_t sgStream::pcma_once = PTHREAD_ONCE_INIT;
u_char sgStream::pcma_buf[2][sgStream::MELODY_FRAMES][sgStream::RTP_PAYLOAD_SIZE];
u_int16_t sgStream::pcma_csum[2][sgStream::MELODY_FRAMES];

u_char sgStream::linear_to_alaw(int16_t pcm_val) {
	int sign = (pcm_val >= 0) ? 0x80 : 0x00;
	int val = (pcm_val >= 0) ? (int)pcm_val : -(int)pcm_val;
	if(val > 32767) val = 32767;
	int seg = 0;
	if(val >= 256) {
		int v = val >> 8;
		seg = 1;
		while(v > 1 && seg < 7) {
			v >>= 1;
			++seg;
		}
	}
	int mant = (seg == 0) ? (val >> 4) : ((val >> (seg + 3)) & 0x0F);
	return((u_char)((sign | (seg << 4) | mant) ^ 0x55));
}

void sgStream::init_pcma_melody() {
	pthread_once(&pcma_once, sgStream::init_pcma_melody_once);
}

void sgStream::init_pcma_melody_once() {
	// Precompute a 4-bar (7.68 s @ 125 BPM, 64 x 16th steps, 6 RTP frames/step)
	// retro 8-bit Atari POKEY chiptune rendition of the Ghostbusters main theme in B major.
	// Channel 0 (caller): Atari 25% pulse lead riff + subtle 4-bit bass + percussion.
	// Channel 1 (callee): Atari square bassline + 50 Hz chord arpeggio + percussion.
	static const double R = 0.0;
	static const double S = -1.0;
	static const double E3 = 164.81, Fs3 = 185.00, Gs3 = 207.65, A3 = 220.00, B3 = 246.94;
	static const double A4 = 440.00, B4 = 493.88, Cs5 = 554.37, Ds5 = 622.25;
	static const double E4 = 329.63, Fs4 = 369.99, Gs4 = 415.30, As4 = 466.16, E5 = 659.25, Fs5 = 739.99;

	// 64 sixteenth-note steps (4 bars x 16 steps) — iconic Ghostbusters main riff
	static const double lead_steps[64] = {
		// Bar 1: B4 . B4 D#5 | B4 - C#5 - | A4 - - - - . . .
		B4, R, B4, Ds5,  B4, S, Cs5, S,  A4, S, S, S,  S, R, R, R,
		// Bar 2: . . B4 B4 | B4 B4 A4 - | B4 - - - - . . .
		R, R, B4, B4,    B4, B4, A4, S,  B4, S, S, S,  S, R, R, R,
		// Bar 3: B4 . B4 D#5 | B4 - C#5 - | A4 - - - - . . .
		B4, R, B4, Ds5,  B4, S, Cs5, S,  A4, S, S, S,  S, R, R, R,
		// Bar 4: . . B4 B4 | B4 B4 A4 - | C#5 - B4 - | B4 - . .
		R, R, B4, B4,    B4, B4, A4, S,  Cs5, S, B4, S,  B4, S, R, R
	};
	// 32 eighth-note steps (4 bars x 8 steps) — driving synth bass
	static const double bass_steps[32] = {
		B3, B3, B3, B3,  A3, A3, Gs3, A3,
		E3, E3, Fs3, Fs3, B3, B3, B3, A3,
		B3, B3, B3, B3,  A3, A3, Gs3, A3,
		E3, E3, Fs3, Fs3, B3, B3, B3, A3
	};
	// 4 chord triads for classic 50 Hz Atari arpeggio (0=Bmaj, 1=Amaj, 2=Emaj, 3=F#maj)
	static const double chords[4][3] = {
		{ B4,  Ds5, Fs5 },
		{ A4,  Cs5, E5  },
		{ E4,  Gs4, B4  },
		{ Fs4, As4, Cs5 }
	};
	static const int chord_steps[32] = {
		0, 0, 0, 0,  1, 1, 1, 1,
		2, 2, 3, 3,  0, 0, 0, 1,
		0, 0, 0, 0,  1, 1, 1, 1,
		2, 2, 3, 3,  0, 0, 0, 1
	};

	const double sr = 8000.0;
	const unsigned samples_per_step = 960u; // 120 ms = 6 RTP frames of 20 ms
	double lead_phase = 0.0, bass_phase = 0.0, arp_phase = 0.0;
	double cur_lead_freq = 0.0;
	unsigned lead_age = 0;
	u_int32_t lfsr = 0xACE1u;

	for(unsigned f = 0; f < MELODY_FRAMES; f++) {
		for(unsigned i = 0; i < RTP_PAYLOAD_SIZE; i++) {
			unsigned global_s = f * RTP_PAYLOAD_SIZE + i;
			unsigned step16 = (global_s / samples_per_step) & 63u;
			unsigned step16_pos = global_s % samples_per_step;
			unsigned step8 = step16 >> 1;
			unsigned step8_pos = global_s % (samples_per_step * 2u);

			// Update lead note on 16th boundary
			if(step16_pos == 0) {
				double nf = lead_steps[step16];
				if(nf > 0.0) {
					cur_lead_freq = nf;
					lead_age = 0;
				} else if(nf == 0.0) {
					cur_lead_freq = 0.0;
				}
			}

			// Atari POKEY 25% pulse-width lead with crisp chiptune envelope
			double lead_sig = 0.0;
			if(cur_lead_freq > 0.0) {
				lead_phase += cur_lead_freq / sr;
				if(lead_phase >= 1.0) lead_phase -= 1.0;
				double env = exp(-(double)lead_age / 2400.0);
				if(env < 0.18) env = 0.18;
				// Quantize envelope to 4-bit Atari POKEY volume steps (0..15)
				double qenv = floor(env * 15.0 + 0.5) / 15.0;
				lead_sig = (lead_phase < 0.25 ? 1.0 : -1.0) * qenv;
				++lead_age;
			}

			// Atari 50% square bass (staccato punch on each 8th note)
			double bass_freq = bass_steps[step8];
			double bass_sig = 0.0;
			if(step8_pos < (samples_per_step * 17u) / 10u) {
				bass_phase += bass_freq / sr;
				if(bass_phase >= 1.0) bass_phase -= 1.0;
				double benv = exp(-(double)step8_pos / 1400.0);
				double qben = floor(benv * 12.0 + 0.5) / 15.0;
				bass_sig = (bass_phase < 0.5 ? 1.0 : -1.0) * qben;
			}

			// Classic 50 Hz Atari chord arpeggio (switches chord tone every 20 ms frame)
			int ch_idx = chord_steps[step8];
			double arp_freq = chords[ch_idx][f % 3u];
			arp_phase += arp_freq / sr;
			if(arp_phase >= 1.0) arp_phase -= 1.0;
			double arp_sig = (arp_phase < 0.25 ? 1.0 : -1.0) * 0.45;

			// 4-bit LFSR Atari POKEY snare/hi-hat burst on backbeats (steps 4, 12, ...) and 8ths
			double noise_sig = 0.0;
			if((i & 1u) == 0) {
				u_int32_t bit = ((lfsr >> 0) ^ (lfsr >> 2) ^ (lfsr >> 3) ^ (lfsr >> 5)) & 1u;
				lfsr = (lfsr >> 1) | (bit << 15);
			}
			bool is_snare = ((step16 & 7u) == 4u) && (step16_pos < 280u);
			bool is_hat = ((step16 & 1u) == 0u) && (step16_pos < 90u);
			if(is_snare) {
				double nenv = 1.0 - (double)step16_pos / 280.0;
				noise_sig = ((lfsr & 1u) ? 1.0 : -1.0) * 0.55 * nenv;
			} else if(is_hat) {
				double nenv = 1.0 - (double)step16_pos / 90.0;
				noise_sig = ((lfsr & 1u) ? 1.0 : -1.0) * 0.22 * nenv;
			}

			// Channel 0 (caller): Lead + subtle bass + drums
			double mix0 = lead_sig * 8000.0 + bass_sig * 2600.0 + noise_sig * 1800.0;
			// Channel 1 (callee): Bass + 50 Hz arpeggio + drums
			double mix1 = bass_sig * 6200.0 + arp_sig * 4800.0 + noise_sig * 2200.0;

			if(mix0 > 15000.0) mix0 = 15000.0;
			if(mix0 < -15000.0) mix0 = -15000.0;
			if(mix1 > 15000.0) mix1 = 15000.0;
			if(mix1 < -15000.0) mix1 = -15000.0;

			pcma_buf[0][f][i] = linear_to_alaw((int16_t)mix0);
			pcma_buf[1][f][i] = linear_to_alaw((int16_t)mix1);
		}
		pcma_csum[0][f] = sgCalls::csum_fold16(sgCalls::csum_sum(pcma_buf[0][f], RTP_PAYLOAD_SIZE));
		pcma_csum[1][f] = sgCalls::csum_fold16(sgCalls::csum_sum(pcma_buf[1][f], RTP_PAYLOAD_SIZE));
	}
}

const u_char *sgStream::pcma_frame(u_int8_t channel, unsigned frame_idx) {
	return(pcma_buf[channel & 1u][frame_idx % MELODY_FRAMES]);
}

u_int16_t sgStream::pcma_frame_csum(u_int8_t channel, unsigned frame_idx) {
	return(pcma_csum[channel & 1u][frame_idx % MELODY_FRAMES]);
}

sgStream::sgStream(sgCall *call, u_int8_t direction) 
 : call(call),
   direction(direction) {
	ssrc = call->calls->alloc_ssrc();
	seq = (u_int16_t)call->calls->rand_range(1, 32767);
	ts = call->calls->next_rand() & 0x0FFFFFFFu;
	ip_id = (u_int16_t)call->calls->next_rand();
	melody_pos = 0;
	first_pkt = true;
	ip_csum_base = 0;
	udp_csum_base = 0;
	memset(hdr_tpl, 0, sizeof(hdr_tpl));
	#if VM_IPV6
	is_ipv4 = !call->rtp_src.ip.is_v6() && !call->rtp_dst.ip.is_v6();
	#else
	is_ipv4 = true;
	#endif
	if(is_ipv4) {
		init_ipv4_template();
	}
}

sgStream::~sgStream() {
}

void sgStream::init_ipv4_template() {
	vmIPport *src = direction ? &call->rtp_dst : &call->rtp_src;
	vmIPport *dst = direction ? &call->rtp_src : &call->rtp_dst;
	u_int32_t saddr_be = htonl(src->ip.getIPv4());
	u_int32_t daddr_be = htonl(dst->ip.getIPv4());

	// Ethernet header (14 bytes)
	memcpy(hdr_tpl + 0, call->calls->dst_mac, 6);
	memcpy(hdr_tpl + 6, call->calls->src_mac, 6);
	u_int16_t eth_type = htons(ETHERTYPE_IP);
	memcpy(hdr_tpl + 12, &eth_type, 2);

	// IPv4 header (20 bytes)
	u_char *ip_p = hdr_tpl + 14;
	ip_p[0] = 0x45;
	ip_p[1] = 0xB8; // DSCP EF (46)
	u_int16_t ip_tot_len = htons((u_int16_t)(20u + 8u + 12u + RTP_PAYLOAD_SIZE));
	memcpy(ip_p + 2, &ip_tot_len, 2);
	u_int16_t frag_df = htons(0x4000u);
	memcpy(ip_p + 6, &frag_df, 2);
	ip_p[8] = 64;
	ip_p[9] = IPPROTO_UDP;
	memcpy(ip_p + 12, &saddr_be, 4);
	memcpy(ip_p + 16, &daddr_be, 4);
	ip_csum_base = sgCalls::csum_fold16(sgCalls::csum_sum(ip_p, 20));

	// UDP header (8 bytes)
	u_char *udp_p = hdr_tpl + 34;
	u_int16_t sport_be = htons(src->port.getPort());
	u_int16_t dport_be = htons(dst->port.getPort());
	u_int16_t udp_len_be = htons((u_int16_t)(8u + 12u + RTP_PAYLOAD_SIZE));
	memcpy(udp_p + 0, &sport_be, 2);
	memcpy(udp_p + 2, &dport_be, 2);
	memcpy(udp_p + 4, &udp_len_be, 2);

	// RTP fixed header (12 bytes)
	u_char *rtp_p = hdr_tpl + 42;
	rtp_p[0] = 0x80; // V=2, P=0, X=0, CC=0
	u_int32_t ssrc_be = htonl(ssrc);
	memcpy(rtp_p + 8, &ssrc_be, 4);

	// Prefold constant parts of UDP checksum (pseudo-header + UDP header + RTP SSRC).
	// Payload partial checksum is added per frame in emit_ipv4_frame().
	u_int32_t us = sgCalls::csum_ipv4_pseudo(saddr_be, daddr_be, udp_len_be);
	us += sgCalls::csum_sum(udp_p, 8);
	us += sgCalls::csum_sum(rtp_p + 8, 4);
	udp_csum_base = sgCalls::csum_fold16(us);
}

void sgStream::create_rtp_packet(u_int64_t time) {
	if(__builtin_expect(is_ipv4, 1)) {
		call->calls->sendPrebuiltRtp(this, time);
		return;
	}
	u_char rtp_data[sizeof(RTPFixedHeader) + RTP_PAYLOAD_SIZE];
	RTPFixedHeader header;
	memset(&header, 0, sizeof(header));
	header.version = 2;
	header.marker = first_pkt ? 1 : 0;
	first_pkt = false;
	header.payload = 8;
	header.sequence = htons(seq);
	header.timestamp = htonl(ts);
	header.sources[0] = htonl(ssrc);
	memcpy(rtp_data, &header, sizeof(header));
	unsigned f = melody_pos;
	if(++melody_pos >= MELODY_FRAMES) melody_pos = 0;
	memcpy(rtp_data + sizeof(RTPFixedHeader), pcma_frame(direction ? 1u : 0u, f), RTP_PAYLOAD_SIZE);
	call->calls->sendPacket(rtp_data, sizeof(rtp_data),
				direction ? &call->rtp_dst : &call->rtp_src,
				direction ? &call->rtp_src : &call->rtp_dst,
				ip_id++,
				time);
	#if SIPGEN_DEBUG
	cout << "RTP" 
	     << " ssrc:" << hex << ssrc << dec
	     << " seq:" << seq 
	     << " ts:" << ts
	     << endl;
	#endif     
	++seq;
	ts += RTP_PAYLOAD_SIZE;
}

void sg(const char *params) {
	sg_params.parse(params);
	sg_params.check();
	sverb.thread_create = true;
	sgMaster *sg_master = new FILE_LINE(0) sgMaster(sg_params.threads);
	if(!sg_params.pcap.empty()) {
		sg_master->set_dst_pcap(sg_params.pcap.c_str());
	} else if(!sg_params.interface.empty()) {
		sg_master->set_interface(sg_params.interface.c_str());
	}
	sg_master->set_start_params(sg_params.calls / sg_params.threads, sg_params.max_time,
				    sg_params.calls % sg_params.threads);
	sg_master->start();
	bool failed = sg_master->has_failed();
	delete sg_master;
	if(failed) {
		exit(1);
	}
}

void sg_test() {
	sverb.thread_create = true;
	bool single_process = false;
	if(single_process) {
		sgCalls *sgc = new FILE_LINE(0) sgCalls(
			NULL, 0,
			"test01",
			str_2_vmIP("192.168.1.12"),
			str_2_vmIP("192.168.1.13"),
			str_2_vmIP("192.168.1.14"),
			str_2_vmIP("192.168.1.15"),
			5060);
		//sgc->set_dst_pcap("/home/jumbox/Plocha/test01.pcap");
		sgc->set_interface("eth1");
		sgc->start(5000, 300, false);
		delete sgc;
	} else {
		sgMaster *sg_master = new FILE_LINE(0) sgMaster(6);
		//sg_master->set_dst_pcap("/home/jumbox/Plocha/test01.pcap");
		sg_master->set_interface("eth1");
		sg_master->set_start_params(2000, 300);
		sg_master->start();
		delete sg_master;
	}
}
