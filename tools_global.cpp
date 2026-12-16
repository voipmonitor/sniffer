#include <netdb.h>
#include <json.h>
#include <limits.h>
#include <sstream>
#include <fstream>
#include <syslog.h>
#include <errno.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/resource.h>
#include <sys/statfs.h>
#include <unicode/utf8.h>
#include <unicode/ustring.h>
#include <execinfo.h>
#include <dlfcn.h>
#include <dirent.h>

#include "tools_global.h"

#ifdef CLOUD_ROUTER_CLIENT
#include "tools.h"
#include "common.h"
cThreadMonitor threadMonitor;
#endif

#ifdef CARESRESOLVER
#include <ares.h>
#endif

#ifdef CARESRESOLVER
static volatile int ares_flag = 0;
pthread_mutex_t resolve_mutex = PTHREAD_MUTEX_INITIALIZER;
#endif

#if not defined SIZE_MAX
#define SIZE_MAX ((size_t)-1)
#endif


struct vm_pthread_struct {
	void *(*start_routine)(void *arg);
	void *arg;
	string description;
};
void *vm_pthread_create_start_routine(void *arg) {
	vm_pthread_struct thread_data = *(vm_pthread_struct*)arg;
	delete (vm_pthread_struct*)arg;
	#ifdef CLOUD_ROUTER_CLIENT
	int tid = get_unix_tid();
	pthread_t thread = pthread_self();
	#ifndef __i686__
	extern bool opt_use_thread_setname;
	if(opt_use_thread_setname && !thread_data.description.empty()) {
		char thread_name[16];
		strncpy(thread_name, thread_data.description.c_str(), sizeof(thread_name) - 1);
		thread_name[sizeof(thread_name) - 1] = 0;
		pthread_setname_np(thread, thread_name);
	}
	#endif
	pthread_set_default_thread_affinity(thread);
	if(sverb.thread_create) {
		syslog(LOG_NOTICE, "start thread '%s' %i", 
		       thread_data.description.c_str(), tid);
	}
	threadMonitor.registerThread(tid, thread_data.description.c_str());
	#endif
	void *rslt = thread_data.start_routine(thread_data.arg);
	vm_thread_destruct_item(NULL);
	#ifdef CLOUD_ROUTER_CLIENT
	termTimeCacheForThread();
	threadMonitor.unregisterThread(tid);
	if(sverb.thread_create) {
		syslog(LOG_NOTICE, "end thread '%s'", 
		       thread_data.description.c_str());
	}
	#endif
	return(rslt);
}
int vm_pthread_create(const char *thread_description,
		      pthread_t *thread, pthread_attr_t *attr,
		      void *(*start_routine) (void *), void *arg,
		      const char *src_file, int src_file_line, bool autodestroy) {
	#ifdef CLOUD_ROUTER_CLIENT
	if(sverb.thread_create && src_file && src_file_line) {
		syslog(LOG_NOTICE, "create thread '%s' %sfrom %s : %i", 
		       thread_description, autodestroy ? "(autodestroy) " : "", src_file, src_file_line);
	}
	#endif
	bool create_attr = false;
	pthread_attr_t _attr;
	if(!attr && autodestroy) {
		pthread_attr_init(&_attr);
		pthread_attr_setdetachstate(&_attr, PTHREAD_CREATE_DETACHED);
		create_attr = true;
		attr = &_attr;
	}
	vm_pthread_struct *thread_data = new FILE_LINE(0) vm_pthread_struct;
	thread_data->start_routine = start_routine;
	thread_data->arg = arg;
	thread_data->description = thread_description;
	int rslt = pthread_create(thread, attr, vm_pthread_create_start_routine, thread_data);
	if(create_attr) {
		pthread_attr_destroy(&_attr);
	}
	if(rslt != 0) {
		syslog(LOG_ERR, "failed to create thread '%s': %s (errno=%d)",
		       thread_description ? thread_description : "unknown",
		       strerror(rslt), rslt);
		delete thread_data;
		return(rslt);
	}
	return(rslt);
}

void vm_thread_destruct_item(cVmThreadDestructItem *item) {
	static __thread void *list_items;
	if(item && !list_items) {
		list_items = new FILE_LINE(0) list<cVmThreadDestructItem*>;
	}
	list<cVmThreadDestructItem*> *_list_items = (list<cVmThreadDestructItem*>*)list_items;
	if(item) {
		_list_items->push_back(item);
	} else if(_list_items) {
		for(list<cVmThreadDestructItem*>::iterator iter = _list_items->begin(); iter != _list_items->end(); iter++) {
			delete *iter;
		}
		delete _list_items;
	}
}

bool pthread_set_affinity(pthread_t thread, vector<int> *cores_set, vector<int> *cores_unset) {
	map<int, bool> cpuset_map;
	for(unsigned i = 0; i < cores_set->size(); i++) {
		cpuset_map[(*cores_set)[i]] = true;
	}
	if(cores_unset) {
		for(unsigned i = 0; i < cores_unset->size(); i++) {
			cpuset_map[(*cores_unset)[i]] = false;
		}
	}
	cpu_set_t cpuset;
	CPU_ZERO(&cpuset);
	for(map<int, bool>::iterator iter = cpuset_map.begin(); iter != cpuset_map.end(); iter++) {
		if(iter->second) {
			CPU_SET(iter->first, &cpuset);
		}
	}
	if(CPU_COUNT(&cpuset) == 0) {
		return(false);
	}
	return(pthread_setaffinity_np(thread, sizeof(cpu_set_t), &cpuset) == 0);
}

bool pthread_set_default_thread_affinity(pthread_t thread) {
	#ifdef CLOUD_ROUTER_CLIENT
	extern string opt_cpu_cores;
	extern bool opt_use_dpdk;
	if(opt_cpu_cores.empty() && !opt_use_dpdk) {
		return(true);
	}
	vector<int> cpu_cores;
	get_list_cores(!opt_cpu_cores.empty() ? opt_cpu_cores : "all", cpu_cores);
	if(cpu_cores.empty()) {
		return(false);
	}
	if(opt_use_dpdk) {
		extern string get_dpdk_cpu_cores(bool without_main, bool detect_ht);
		extern bool opt_thread_affinity_ht;
		string dpdk_cpu_cores_str = get_dpdk_cpu_cores(true, opt_thread_affinity_ht);
		if(!dpdk_cpu_cores_str.empty()) {
			vector<int> dpdk_cpu_cores;
			get_list_cores(dpdk_cpu_cores_str, dpdk_cpu_cores);
			if(!dpdk_cpu_cores.empty() &&
			   pthread_set_affinity(thread, &cpu_cores, &dpdk_cpu_cores)) {
				return(true);
			}
		}
	}
	if(!opt_cpu_cores.empty()) {
		return(pthread_set_affinity(thread, &cpu_cores, NULL));
	}
	#endif
	return(true);
}

bool pthread_set_priority(pthread_t thread, int tid, int sched_type, int priority) {
	if(sched_type == 100) {
		int rslt_set = setpriority(PRIO_PROCESS, tid, priority);
		if(rslt_set != 0) {
			syslog(LOG_NOTICE, "failed (error %i) to set priority for thread %i", rslt_set, tid);
			return(false);
		} else {
			return(true);
		}
	}
	if(priority == -1) {
		priority = sched_get_priority_max(sched_type);
		if(priority == -1) {
			syslog(LOG_NOTICE, "failed to get max priority for '%s' for thread %i", get_sched_type_str(sched_type).c_str(), tid);
			return(false);
		}
	}
	sched_param sch_param; 
	sch_param.sched_priority = priority;
	int rslt_set = pthread_setschedparam(thread, sched_type, &sch_param);
	if(rslt_set != 0) {
		syslog(LOG_NOTICE, "failed (error %i) to set scheduler parameters for thread %i", rslt_set, tid);
		return(false);
	} else {
		return(true);
	}
}

bool pthread_set_priority(int sched_type, int priority) {
	return(pthread_set_priority(pthread_self(), get_unix_tid(), sched_type, priority));
}

bool pthread_set_priority(const char *sched_type_priority) {
	if(!sched_type_priority || !*sched_type_priority) {
		return(false);
	}
	int sched_type;
	int priority;
	if(!parse_sched_type_priority(sched_type_priority, &sched_type, &priority)) {
		return(false);
	}
	return(pthread_set_priority(pthread_self(), get_unix_tid(), sched_type, priority));
}

bool parse_sched_type_priority(const char *sched_type_priority, int *sched_type_out, int *priority_out) {
	string sched_type_str;
	string priority_str;
	const char *p = sched_type_priority;
	while(*p) {
		if(isalpha(*p)) {
			sched_type_str += *p;
		} else if(isdigit(*p) || *p == '-') {
			priority_str += *p;
		}
		++p;
	}
	int sched_type = get_sched_type_from_str(sched_type_str.c_str());
	if(sched_type == -1) {
		syslog(LOG_NOTICE, "unknown schedule policy %s", sched_type_str.c_str());
		*sched_type_out = -1;
		*priority_out = -1;
		return(false);
	}
	*sched_type_out = sched_type;
	*priority_out = atoi(priority_str.c_str());
	return(true);
}

string get_sched_type_str(int sched_type) {
	if (sched_type == 100) return "prio";
	#ifdef SCHED_OTHER
	if (sched_type == SCHED_OTHER) return "other";
	#endif
	#ifdef SCHED_FIFO
	if (sched_type == SCHED_FIFO) return "fifo";
	#endif
	#ifdef SCHED_RR
	if (sched_type == SCHED_RR) return "rr";
	#endif
	#ifdef SCHED_BATCH
	if (sched_type == SCHED_BATCH) return "batch";
	#endif
	#ifdef SCHED_ISO
	if (sched_type == SCHED_ISO) return "iso";
	#endif
	#ifdef SCHED_IDLE
	if (sched_type == SCHED_IDLE) return "idle";
	#endif
	#ifdef SCHED_DEADLINE
	if (sched_type == SCHED_DEADLINE) return "deadl";
	#endif
	return "?";
}

int get_sched_type_from_str(const char *sched_type) {
	if (strcasestr(sched_type, "prio")) return 100;
	#ifdef SCHED_OTHER
	if (strcasestr(sched_type, "other")) return SCHED_OTHER;
	#endif
	#ifdef SCHED_FIFO
	if (strcasestr(sched_type, "fifo")) return SCHED_FIFO;
	#endif
	#ifdef SCHED_RR
	if (strcasestr(sched_type, "rr")) return SCHED_RR;
	#endif
	#ifdef SCHED_BATCH
	if (strcasestr(sched_type, "batch")) return SCHED_BATCH;
	#endif
	#ifdef SCHED_ISO
	if (strcasestr(sched_type, "iso")) return SCHED_ISO;
	#endif
	#ifdef SCHED_IDLE
	if (strcasestr(sched_type, "idle")) return SCHED_IDLE;
	#endif
	#ifdef SCHED_DEADLINE
	if (strcasestr(sched_type, "deadl")) return SCHED_DEADLINE;
	#endif
	return -1;
}

void get_list_cores(string input, vector<int> &list) {
	int count_cores = sysconf(_SC_NPROCESSORS_CONF);
	if(count_cores <= 0) {
		count_cores = sysconf(_SC_NPROCESSORS_ONLN);
	}
	if(count_cores <= 0 || count_cores > CPU_SETSIZE) {
		count_cores = CPU_SETSIZE;
	}
	if(input == "all") {
		for(int i = 0; i < count_cores; i++) {
			list.push_back(i);
		}
		return;
	}
	while(input.length() && (input[0] == '(' || input[0] == ' ')) {
		input = input.substr(1);
	}
	while(input.length() && (input[input.length() - 1] == ')' || input[input.length() - 1] == ' ')) {
		input = input.substr(0, input.length() - 1);
	}
	map<int, bool> list_map;
	vector<string> input_v;
	split(input.c_str(), ",", input_v, true);
	for(unsigned i = 0; i < input_v.size(); i++) {
		vector<string> input_item_v;
		split(input_v[i].c_str(), "-", input_item_v, true);
		if(input_item_v.size() == 1) {
			int core = atoi(input_item_v[0].c_str());
			if(core >= 0 && core < count_cores) {
				list_map[core] = true;
			}
		} else if(input_item_v.size() == 2) {
			int core_from = atoi(input_item_v[0].c_str());
			int core_to = atoi(input_item_v[1].c_str());
			if(core_from <= core_to) {
				for(int core = core_from; core <= core_to; core++) {
					if(core >= 0 && core < count_cores) {
						list_map[core] = true;
					}
				}
			}
		}
	}
	for(map<int, bool>::iterator iter = list_map.begin(); iter != list_map.end(); iter++) {
		if(iter->second) {
			list.push_back(iter->first);
		}
	}
}

void get_list_cores(string input, list<int> &list) {
	vector<int> _list;
	get_list_cores(input, _list);
	for(unsigned i = 0; i < _list.size(); i++) {
		list.push_back(_list[i]);
	}
}


volatile int cCpuCoreInfo::cache_sync = 0;
bool cCpuCoreInfo::cache_loaded = false;
map<int, cCpuCoreInfo::sCpuCoreInfo> cCpuCoreInfo::cached_map;

cCpuCoreInfo::cCpuCoreInfo() {
	load();
}

bool cCpuCoreInfo::readSysfsInt(const char *path, int *value_out) {
	FILE *f = fopen(path, "r");
	if(!f) {
		return(false);
	}
	int val = 0;
	bool ok = (fscanf(f, "%d", &val) == 1);
	fclose(f);
	if(ok && value_out) {
		*value_out = val;
	}
	return(ok);
}

bool cCpuCoreInfo::parseMinCpuIdFromList(const char *list_str, int *min_cpu_out) {
	if(!list_str) {
		return(false);
	}
	bool found = false;
	int min_cpu = 0;
	const char *p = list_str;
	while(*p) {
		while(*p && !isdigit((unsigned char)*p)) {
			++p;
		}
		if(!*p) {
			break;
		}
		char *end = NULL;
		errno = 0;
		long val = strtol(p, &end, 10);
		if(end == p) {
			break;
		}
		if(errno != ERANGE && val >= 0 && val <= INT_MAX) {
			if(!found || (int)val < min_cpu) {
				min_cpu = (int)val;
				found = true;
			}
		}
		p = end;
	}
	if(found && min_cpu_out) {
		*min_cpu_out = min_cpu;
	}
	return(found);
}

bool cCpuCoreInfo::loadFromSysfs(map<int, sCpuCoreInfo> *out) {
	out->clear();
	DIR *dir = opendir("/sys/devices/system/cpu");
	if(!dir) {
		return(false);
	}
	struct dirent *ent;
	while((ent = readdir(dir)) != NULL) {
		if(strncmp(ent->d_name, "cpu", 3) != 0 || !isdigit((unsigned char)ent->d_name[3])) {
			continue;
		}
		bool all_digits = true;
		for(const char *p = ent->d_name + 3; *p; ++p) {
			if(!isdigit((unsigned char)*p)) {
				all_digits = false;
				break;
			}
		}
		if(!all_digits) {
			continue;
		}
		int cpu_id = atoi(ent->d_name + 3);
		char path[128];
		int online = 1;
		snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%d/online", cpu_id);
		if(readSysfsInt(path, &online) && online == 0) {
			continue;
		}
		sCpuCoreInfo ci;
		ci.CPU = cpu_id;
		int pkg_id = 0;
		snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%d/topology/physical_package_id", cpu_id);
		if(readSysfsInt(path, &pkg_id) && pkg_id >= 0) {
			ci.Socket = pkg_id;
		}
		// Derive unique physical core ID from thread_siblings_list (lowest CPU ID in sibling group)
		// so multi-die CPUs with overlapping core_id values remain distinct without running lscpu/fork().
		bool core_set = false;
		snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%d/topology/thread_siblings_list", cpu_id);
		FILE *f_sib = fopen(path, "r");
		if(f_sib) {
			char sib_buf[256];
			if(fgets(sib_buf, sizeof(sib_buf), f_sib)) {
				int len = strlen(sib_buf);
				while(len > 0 && (sib_buf[len - 1] == '\n' || sib_buf[len - 1] == '\r')) {
					sib_buf[--len] = 0;
				}
				int min_sib_cpu = 0;
				if(parseMinCpuIdFromList(sib_buf, &min_sib_cpu)) {
					ci.Core = min_sib_cpu;
					core_set = true;
				}
			}
			fclose(f_sib);
		}
		if(!core_set) {
			int core_id = cpu_id;
			snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%d/topology/core_id", cpu_id);
			if(readSysfsInt(path, &core_id) && core_id >= 0) {
				ci.Core = core_id;
			} else {
				ci.Core = cpu_id;
			}
		}
		// Detect NUMA node via /sys/devices/system/cpu/cpuN/node<K> symlink.
		snprintf(path, sizeof(path), "/sys/devices/system/cpu/cpu%d", cpu_id);
		DIR *cpu_dir = opendir(path);
		if(cpu_dir) {
			struct dirent *cent;
			while((cent = readdir(cpu_dir)) != NULL) {
				if(strncmp(cent->d_name, "node", 4) == 0 && isdigit((unsigned char)cent->d_name[4])) {
					ci.Node = atoi(cent->d_name + 4);
					break;
				}
			}
			closedir(cpu_dir);
		}
		(*out)[ci.CPU] = ci;
	}
	closedir(dir);
	return(!out->empty());
}

void cCpuCoreInfo::load() {
	map_cpu_core_info.clear();
	__SYNC_LOCK(cache_sync);
	if(!cache_loaded) {
		if(!loadFromSysfs(&cached_map)) {
			FILE *cmd_pipe = popen("lscpu -p", "r");
			if(cmd_pipe) {
				vector<string> columns;
				char bufRslt[512];
				while(fgets(bufRslt, sizeof(bufRslt), cmd_pipe)) {
					int length = strlen(bufRslt);
					while(length > 0 && bufRslt[length - 1] == '\n') {
						bufRslt[length - 1] = 0;
						--length;
					}
					if(bufRslt[0] == '#') {
						if(!strncasecmp(bufRslt, "# CPU", 5)) {
							columns = split(bufRslt + 2, ',');
						}
					} else if(isdigit((unsigned char)bufRslt[0])) {
						vector<string> row = split(bufRslt, ',');
						sCpuCoreInfo ci;
						bool setCpu = false;
						for(unsigned i = 0; i < min(columns.size(), row.size()); i++) {
							int columnValue = atoi(row[i].c_str());
							if(!strcasecmp(columns[i].c_str(), "cpu")) {
								ci.CPU = columnValue;
								setCpu = true;
							} else if(!strcasecmp(columns[i].c_str(), "core")) {
								ci.Core = columnValue;
							} else if(!strcasecmp(columns[i].c_str(), "socket")) {
								ci.Socket = columnValue;
							} else if(!strcasecmp(columns[i].c_str(), "node")) {
								ci.Node = columnValue;
							} else if(!strcasecmp(columns[i].c_str(), "l1d")) {
								ci.L1d = columnValue;
							} else if(!strcasecmp(columns[i].c_str(), "l1i")) {
								ci.L1i = columnValue;
							} else if(!strcasecmp(columns[i].c_str(), "l2")) {
								ci.L2 = columnValue;
							} else if(!strcasecmp(columns[i].c_str(), "l3")) {
								ci.L3 = columnValue;
							}
						}
						if(setCpu) {
							cached_map[ci.CPU] = ci;
						}
					}
				}
				pclose(cmd_pipe);
			}
		}
		if(!cached_map.empty()) {
			cache_loaded = true;
		}
	}
	map_cpu_core_info = cached_map;
	__SYNC_UNLOCK(cache_sync);
}

bool cCpuCoreInfo::ok_loaded() {
	return(map_cpu_core_info.size() > 0);
}

cCpuCoreInfo::sCpuCoreInfo *cCpuCoreInfo::get(int cpu) {
	map<int, sCpuCoreInfo>::iterator iter = map_cpu_core_info.find(cpu); 
	if(iter != map_cpu_core_info.end()) {
		return(&iter->second);
	}
	return(NULL);
}

bool cCpuCoreInfo::getHT_cpus(int cpu, vector<int> *ht_cpus) {
	sCpuCoreInfo *cpu_core_info = get(cpu);
	if(!cpu_core_info) {
		return(false);
	}
	for(map<int, sCpuCoreInfo>::iterator iter = map_cpu_core_info.begin(); iter != map_cpu_core_info.end(); iter++) {
		if(cpu_core_info->Core == iter->second.Core &&
		   cpu_core_info->Socket == iter->second.Socket) {
			ht_cpus->push_back(iter->second.CPU);
		}
	}
	return(ht_cpus->size() > 0);
}

int cCpuCoreInfo::getHT_index(int cpu) {
	vector<int> ht_cpus;
	if(!getHT_cpus(cpu, &ht_cpus)) {
		return(-1);
	}
	for(unsigned i = 0; i < ht_cpus.size(); i++) {
		if(ht_cpus[i] == cpu) {
			return(i);
		}
	}
	return(-1);
}

int cCpuCoreInfo::getFreeCpu(int node, bool no_ht, bool set_use) {
	for(map<int, sCpuCoreInfo>::iterator iter = map_cpu_core_info.begin(); iter != map_cpu_core_info.end(); iter++) {
		if((used.find(iter->first) == used.end() || !used[iter->first]) &&
		   iter->second.Node == node &&
		   (!no_ht || getHT_index(iter->first) == 0)) {
			if(set_use) {
				used[iter->first] = true;
			}
			return(iter->first);
		}
	}
	return(-1);
}

void cCpuCoreInfo::setUseCpu(int cpu) {
	used[cpu] = true;
}

void cCpuCoreInfo::clearUsed() {
	used.clear();
}

int cCpuCoreInfo::getCountNode() {
	int node_max = 0;
	for(map<int, sCpuCoreInfo>::iterator iter = map_cpu_core_info.begin(); iter != map_cpu_core_info.end(); iter++) {
		if(iter->second.Node > node_max) {
			node_max = iter->second.Node;
		}
	}
	return(node_max + 1);
}


int setAffinityForOtherProcesses(vector<int> *excluded_cpus, bool only_check, bool log, const char *log_prefix, bool isolcpus_advice) {
	int main_pid = getpid();
	int count_cores = sysconf(_SC_NPROCESSORS_CONF);
	if(count_cores <= 0 || count_cores > CPU_SETSIZE) {
		count_cores = CPU_SETSIZE;
	}
	vector<int> other_processes;
	// Scan /proc directly instead of popen("ps ...") to avoid fork() TLB shootdowns
	// in large-RSS DPDK processes.
	DIR *proc_dir = opendir("/proc");
	if(proc_dir) {
		struct dirent *ent;
		while((ent = readdir(proc_dir)) != NULL) {
			if(!isdigit((unsigned char)ent->d_name[0])) {
				continue;
			}
			int pid = atoi(ent->d_name);
			if(pid <= 1 || pid == main_pid) {
				continue;
			}
			// Kernel threads have empty /proc/<pid>/cmdline (same filter as cmd[0] != '[' in ps).
			char path[128];
			snprintf(path, sizeof(path), "/proc/%d/cmdline", pid);
			FILE *f_cmd = fopen(path, "rb");
			if(!f_cmd) {
				continue;
			}
			int ch = fgetc(f_cmd);
			fclose(f_cmd);
			if(ch == EOF) {
				continue;
			}
			snprintf(path, sizeof(path), "/proc/%d/task", pid);
			DIR *task_dir = opendir(path);
			if(task_dir) {
				struct dirent *tent;
				while((tent = readdir(task_dir)) != NULL) {
					if(isdigit((unsigned char)tent->d_name[0])) {
						int tid = atoi(tent->d_name);
						if(tid > 0) {
							other_processes.push_back(tid);
						}
					}
				}
				closedir(task_dir);
			} else {
				other_processes.push_back(pid);
			}
		}
		closedir(proc_dir);
	} else {
		return(-1);
	}
	int conflict_processes_count = 0;
	int conflict_processes_ok_set_count = 0;
	if(other_processes.size()) {
		for(unsigned i = 0; i < other_processes.size(); i++) {
			cpu_set_t cpuset;
			CPU_ZERO(&cpuset);
			if(!sched_getaffinity(other_processes[i], sizeof(cpu_set_t), &cpuset)) {
				map<int, bool> affinity;
				for(int c = 0; c < count_cores; c++) {
					if(CPU_ISSET(c, &cpuset)) {
						affinity[c] = true;
					}
				}
				if(affinity.size() > 1) {
					bool conflict = false;
					for(unsigned j = 0; j < excluded_cpus->size(); j++) {
						if(affinity[(*excluded_cpus)[j]]) {
							conflict = true;
							if(!only_check) {
								affinity[(*excluded_cpus)[j]] = false;
							}
						}
					}
					if(conflict) {
						++conflict_processes_count;
						if(!only_check) {
							CPU_ZERO(&cpuset);
							for(map<int, bool>::iterator iter = affinity.begin(); iter != affinity.end(); iter++) {
								if(iter->second) {
									CPU_SET(iter->first, &cpuset);
								}
							}
							if(CPU_COUNT(&cpuset) > 0 &&
							   !sched_setaffinity(other_processes[i], sizeof(cpu_set_t), &cpuset)) {
								++conflict_processes_ok_set_count;
							}
						}
					}
				}
			}
		}
	}
	if(log && conflict_processes_count) {
		ostringstream ostr;
		if(log_prefix) {
			ostr << log_prefix;
		}
		ostr << conflict_processes_count << " other processes seem to have conflicting cpu affinity settings";
		if(conflict_processes_ok_set_count) {
			ostr << "; " << conflict_processes_ok_set_count << " of them have had cpu affinity adjusted";
		}
		if(isolcpus_advice) {
			ostr << "; we recommend setting the kernel parameter isolcpus=";
			for(unsigned i = 0; i < excluded_cpus->size(); i++) {
				if(i > 0) ostr << ",";
				ostr << (*excluded_cpus)[i];
			}
		}
		syslog(LOG_WARNING, "%s", ostr.str().c_str());
	}
	return(only_check ? 
		conflict_processes_count == 0 :
		conflict_processes_count == 0 || conflict_processes_ok_set_count == conflict_processes_count);
}

int getNumaNodeForPciDevice(const char *pci_device) {
	cCpuCoreInfo coreInfo;
	if(coreInfo.getCountNode() <= 1) {
		return(0);
	}
	int numa_node = -1;
	string path = string("/sys/bus/pci/devices/") + pci_device + "/numa_node";
	ifstream numa_node_file(path.c_str(), ios::binary);
	if(numa_node_file.is_open()) {
		numa_node_file >> numa_node;
		numa_node_file.close();
	}
	return(-1);
}

bool cHugePagesTools::initHugePages(int *hugetlb_fd, u_int64_t *page_size) {
	char path[PATH_MAX];
	strcpy(path, "/dev/hugepages/voipmonitor");
	strcat(path, ".XXXXXX");
	int fd = mkstemp(path);
	if(fd == -1) {
		syslog(LOG_WARNING, "hugepages error: unable to create memfs_malloc_path");
		return(false);
	}
	if(unlink(path) == -1) {
		syslog(LOG_WARNING, "hugepages error: failed unlinking memfs_malloc_path '%s' error: '%s'", path, strerror(errno));
		return(false);
	}
	if(hugetlb_fd) {
		*hugetlb_fd = fd;
	}
	if(page_size) {
		struct statfs sfs;
		if(fstatfs(fd, &sfs) == -1) {
			syslog(LOG_WARNING, "hugepages error: failed fstatfs of memfs_malloc_path '%s'", strerror(errno));
			return(false);
		}
		*page_size = sfs.f_bsize;
	}
	return(true);
}

bool cHugePagesTools::setHugePagesNumber(map<unsigned, unsigned> number_by_numa_node, bool gtIsOk, unsigned page_size_kb) {
	bool rslt = true;
	for(map<unsigned, unsigned>::iterator iter = number_by_numa_node.begin(); iter != number_by_numa_node.end(); iter++) {
		if(!setHugePagesNumber(iter->second, gtIsOk, iter->first, false, page_size_kb)) {
			rslt = false;
		}
	}
	return(rslt);
}

bool cHugePagesTools::setHugePagesNumber(unsigned number, bool gtIsOk, int numa_node, bool overcommit, unsigned page_size_kb) {
	string config_file = getHugePagesConfigFile(numa_node, overcommit, page_size_kb);
	unsigned _number = getHugePagesNumber(numa_node, overcommit, page_size_kb);
	if(gtIsOk ? _number >= number : _number == number) {
		syslog(LOG_INFO, "hugepages info: ok hugepages number (%u >= %u) in file %s", _number, number, config_file.c_str());
		return(true);
	}
	bool rslt = false;
	syslog(LOG_INFO, "hugepages info: try drop caches and compact memory");
	dropCachesAndCompactMemory();
	syslog(LOG_INFO, "hugepages info: try set hugepages number (%u) to file %s", number, config_file.c_str());
	ofstream file_stream(config_file.c_str(), ios::binary);
	if(file_stream.is_open()) {
		file_stream << number;
		file_stream.close();
		if(!file_stream.fail()) {
			rslt = getHugePagesNumber(numa_node, overcommit, page_size_kb) >= number;
		}
	}
	if(rslt) {
		syslog(LOG_INFO, "hugepages info: ok set hugepages number (%u) to file %s", number, config_file.c_str());
	} else {
		syslog(LOG_ERR, "hugepages error: failed set hugepages number (%u) to file %s", number, config_file.c_str());
	}
	return(rslt);
}

int64_t cHugePagesTools::getHugePagesNumber(int numa_node, bool overcommit, unsigned page_size_kb) {
	int64_t rslt = -1;
	string config_file = getHugePagesConfigFile(numa_node, overcommit, page_size_kb);
	ifstream file_stream(config_file.c_str(), ios::binary);
	if(file_stream.is_open()) {
		file_stream >> rslt;
		file_stream.close();
	}
	if(rslt < 0) {
		syslog(LOG_WARNING, "hugepages error: failed get hugepages number from file %s", config_file.c_str());
	}
	return(rslt);
}

string cHugePagesTools::getHugePagesConfigFile(int numa_node, bool overcommit, unsigned page_size_kb) {
	if(numa_node >= 0 && !page_size_kb) {
		page_size_kb = getHugePageSize_kB();
	}
	return(numa_node < 0 ?
		(!overcommit ?
		  "/proc/sys/vm/nr_hugepages" :
		  "/proc/sys/vm/nr_overcommit_hugepages") :
		"/sys/devices/system/node/node" + intToString(numa_node) + "/hugepages/hugepages-" + intToString(page_size_kb) + "kB/nr_hugepages");
}

unsigned cHugePagesTools::getHugePageSize_kB() {
	ifstream meminfo_stream("/proc/meminfo");
	if(!meminfo_stream.is_open()) {
		return(0);
	}
	unsigned rslt = 0;
	string line;
	while(getline(meminfo_stream, line) && !rslt) {
		if(strcasestr(line.c_str(), "Hugepagesize:")) {
			string::size_type pos = line.find(':');
			if(pos != string::npos) {
				while(pos < line.size() - 1 && !isdigit(line[pos])) {
					++pos;
				}
				if(pos < line.size() - 1 && isdigit(line[pos])) {
					rslt = atoi(line.c_str() + pos);
				}
			}
		}
	}
	meminfo_stream.close();
	return(rslt);
}

void cHugePagesTools::dropCaches() {
	system("echo 3 > /proc/sys/vm/drop_caches");
}

void cHugePagesTools::compactMemory() {
	system("echo 1 > /proc/sys/vm/compact_memory");
}

void cHugePagesTools::dropCachesAndCompactMemory() {
	dropCaches();
	compactMemory();
}


JsonItem::JsonItem(string name, string value, bool null) {
	this->name = name;
	this->value = value;
	this->type = json_type_null;
	this->null = null;
	this->parse(value);
}

void JsonItem::parse(string valStr) {
	////cerr << "valStr: " << valStr << endl;
	while(valStr.length() && (valStr[valStr.length() - 1] == '\r' || valStr[valStr.length() - 1] == '\n')) {
		valStr.resize(valStr.length() - 1);
	}
	if(!((valStr[0] == '{' && valStr[valStr.length() - 1] == '}') ||
	     (valStr[0] == '[' && valStr[valStr.length() - 1] == ']'))) {
		return;
	}
	json_object * object = json_tokener_parse(valStr.c_str());
	if(!object) {
		return;
	}
	type = json_object_get_type(object);
	////cerr << "type: " << objectType << endl;
	if(type == json_type_object) {
		lh_table *objectItems = json_object_get_object(object);
		struct lh_entry *objectItem = objectItems->head;
		while(objectItem) {
			string fieldName = (char*)objectItem->k;
			string value;
			bool null = false;
			if(objectItem->v) {
				if(json_object_get_type((json_object*)objectItem->v) == json_type_null) {
					null = true;
				} else {
					value = json_object_get_string((json_object*)objectItem->v);
				}
			} else {
				null = true;
			}
			////cerr << "objectItem: " << fieldName << " - " << (null ? "NULL" : value) << endl;
			JsonItem newItem(fieldName, value, null);
			this->items.push_back(newItem);
			objectItem = objectItem->next;
		}
	} else if(type == json_type_array) {
		int length = json_object_array_length(object);
		for(int i = 0; i < length; i++) {
			json_object *obj = json_object_array_get_idx(object, i);
			string value;
			bool null = false;
			if(obj) {
				if(json_object_get_type(obj) == json_type_null) {
					null = true;
				} else {
					value = json_object_get_string(obj);
				}
				////cerr << "arrayItem: " << i << " - " << (null ? "NULL" : value) << endl;
			} else {
				null = true;
			}
			stringstream streamIndexName;
			streamIndexName << i;
			JsonItem newItem(streamIndexName.str(), value, null);
			this->items.push_back(newItem);
		}
	}
	json_object_put(object);
}

JsonItem *JsonItem::getItem(string path, int index) {
	if(index >= 0) {
		stringstream streamIndexName;
		streamIndexName << index;
		path += '/' + streamIndexName.str();
	}
	JsonItem *item = this->getPathItem(path);
	if(item) {
		string pathItemName = this->getPathItemName(path);
		if(path.length()>pathItemName.length()) {
			return(item->getItem(path.substr(pathItemName.length()+1)));
		} else {
			return(item);
		}
	}
	return(NULL);
}

string JsonItem::getValue(string path, int index) {
	JsonItem *item = this->getItem(path, index);
	return(item ? item->value : "");
}

int JsonItem::getCount(string path) {
	JsonItem *item = this->getItem(path);
	return(item ? item->items.size() : 0);
}

JsonItem *JsonItem::getPathItem(string path) {
	string pathItemName = this->getPathItemName(path);
	for(int i = 0; i < (int)this->items.size(); i++) {
		if(this->items[i].name == pathItemName) {
			return(&this->items[i]);
		}
	}
	return(NULL);
}

string JsonItem::getPathItemName(string path) {
	string pathItemName = path;
	int sepPos = pathItemName.find('/');
	if(sepPos > 0) {
		pathItemName.resize(sepPos);
	}
	return(pathItemName);
}


JsonExport::JsonExport() {
	typeItem = _object;
}

JsonExport::~JsonExport() {
	for(size_t i = 0; i < items.size(); i++) {
		delete items[i];
	}
	items.clear();
}

string JsonExport::getJson(JsonExport */*parent*/) {
	ostringstream outStr;
	if(!name.empty()) {
		outStr << '\"' << name << "\":";
	}
	if(typeItem == _object) {
		outStr << '{';
	} else if(typeItem == _array) {
		outStr << '[';
	}
	vector<JsonExport*>::iterator iter;
	for(iter = items.begin(); iter != items.end(); iter++) {
		if(iter != items.begin()) {
			outStr << ',';
		}
		outStr << (*iter)->getJson(this);
	}
	if(typeItem == _object) {
		outStr << '}';
	} else if(typeItem == _array) {
		outStr << ']';
	}
	return(outStr.str());
}

string JsonExport::getText(string prefix) {
	string out;
	string child_prefix = prefix;
	if(!name.empty()) {
		child_prefix += name + "_";
	}
	vector<JsonExport*>::iterator iter;
	for(iter = items.begin(); iter != items.end(); iter++) {
		out += (*iter)->getText(child_prefix);
	}
	return(out);
}

void JsonExport::add(const char *name, string content, eTypeItem typeItem) {
	this->add(name, content.c_str(), typeItem);
}

void JsonExport::add(const char *name, const char *content, eTypeItem typeItem) {
	JsonExport_template<string> *item = new FILE_LINE(38010) JsonExport_template<string>;
	item->setTypeItem(typeItem);
	item->setName(name);
	item->setContent(json_string_escape(content));
	items.push_back(item);
}

void JsonExport::add_int(const char *name, int64_t content) {
	JsonExport_template<int64_t> *item = new FILE_LINE(0) JsonExport_template<int64_t>;
	item->setTypeItem(_number);
	item->setName(name);
	item->setContent(content);
	items.push_back(item);
}

void JsonExport::add_float(const char *name, double content) {
	JsonExport_template<double> *item = new FILE_LINE(0) JsonExport_template<double>;
	item->setTypeItem(_number);
	item->setName(name);
	item->setContent(content);
	items.push_back(item);
}

void JsonExport::add(const char *name) {
	JsonExport_template<string> *item = new FILE_LINE(38011) JsonExport_template<string>;
	item->setTypeItem(_null);
	item->setName(name);
	item->setContent("null");
	items.push_back(item);
}

JsonExport *JsonExport::addArray(const char *name) {
	JsonExport *item = new FILE_LINE(38012) JsonExport;
	item->setTypeItem(_array);
	item->setName(name);
	items.push_back(item);
	return(item);
}

JsonExport *JsonExport::addObject(const char *name) {
	JsonExport *item = new FILE_LINE(38013) JsonExport;
	item->setTypeItem(_object);
	item->setName(name);
	items.push_back(item);
	return(item);
}

void JsonExport::addJson(const char *name, const string &content) {
	this->addJson(name, content.c_str());
}

void JsonExport::addJson(const char *name, const char *content) {
	JsonExport_template<string> *item = new FILE_LINE(38014) JsonExport_template<string>;
	item->setTypeItem(_json);
	item->setName(name);
	item->setContent(string(content));
	items.push_back(item);
}

template <class type_item>
string JsonExport_template<type_item>::getJson(JsonExport *parent) {
	ostringstream outStr;
	if(parent->getTypeItem() != _array || !name.empty()) {
		outStr << '\"' << name << "\":";
	}
	if(typeItem == _null) {
		outStr << "null";
	} else {
		if(typeItem == _string) {
			outStr << '\"';
		}
		outStr << content;
		if(typeItem == _string) {
			outStr << '\"';
		}
	}
	return(outStr.str());
}

template <class type_item>
string JsonExport_template<type_item>::getText(string prefix) {
	string out;
	out += prefix + name + "=";
	if(typeItem != _null) {
		ostringstream o;
		o << content;
		out += o.str();
	}
	out += "\n";
	return(out);
}


string json_string_escape(const char *str) {
	string str_esc;
	const char *ptr = str;
	while(*ptr) {
		switch (*ptr) {
		case '\\':	str_esc += "\\\\"; break;
		case '"':	str_esc += "\\\""; break;
		case '/':	str_esc += "\\/"; break;
		case '\b':	str_esc += "\\b"; break;
		case '\f':	str_esc += "\\f"; break;
		case '\n':	str_esc += "\\n"; break;
		case '\r':	str_esc += "\\r"; break;
		case '\t':	str_esc += "\\t"; break;
		default:	str_esc += *ptr; break;
		}
		++ptr;
	}
	return(str_esc);
}


string escapeShellArgument(string str) {
	string rslt = "'";
	for(unsigned i = 0; i < str.length(); i++) {
		switch(str[i]) {
		case '\'':
			rslt += "'\\''";
			break;
		default:
			rslt += str[i];
		}
	}
	rslt += "'";
	return(rslt);
}

bool needShellEscape(const string &str) {
	for(unsigned i = 0; i < str.length(); i++) {
		unsigned char c = str[i];
		if(!(isalnum(c) || c == '/' || c == '.' || c == '_' || c == '-')) {
			return(true);
		}
	}
	return(false);
}

string escapeShellPath(const string &str) {
	if(str.empty() || !needShellEscape(str)) {
		return(str);
	}
	return(escapeShellArgument(str));
}


string intToString(short int i) {
	ostringstream outStr;
	outStr << i;
	return(outStr.str());
}

string intToString(int i) {
	ostringstream outStr;
	outStr << i;
	return(outStr.str());
}

string intToString(long int i) {
	ostringstream outStr;
	outStr << i;
	return(outStr.str());
}

string intToString(long long int i) {
	ostringstream outStr;
	outStr << i;
	return(outStr.str());
}

string intToString(unsigned short int i) {
	ostringstream outStr;
	outStr << i;
	return(outStr.str());
}

string intToString(unsigned int i) {
	ostringstream outStr;
	outStr << i;
	return(outStr.str());
}

string intToString(unsigned long int i) {
	ostringstream outStr;
	outStr << i;
	return(outStr.str());
}

string intToString(unsigned long long int i) {
	ostringstream outStr;
	outStr << i;
	return(outStr.str());
}

string intToStringHex(int i) {
	ostringstream outStr;
	outStr << hex << i;
	return(outStr.str());
}

string floatToString(double d) {
	ostringstream outStr;
	outStr << fixed;
	outStr << d;
	return(outStr.str());
}

string floatToString(double d, unsigned precision, bool adjustDec) {
	ostringstream outStr;
	outStr << fixed << setprecision(precision);
	outStr << d;
	string rslt = outStr.str();
	if(adjustDec && rslt.find('.') != string::npos) {
		while(rslt[rslt.length() - 1] == '0') {
			rslt.resize(rslt.length() - 1);
		}
		if(rslt[rslt.length() - 1] == '.') {
			rslt.resize(rslt.length() - 1);
		}
	}
	return(rslt);
}

string pointerToString(void *p) {
	char buff[100];
	snprintf(buff, sizeof(buff), "%p", p);
	buff[sizeof(buff) - 1] = 0;
	return(buff);
}

string boolToString(bool b) {
	if (b) {
		return("true");
	} else  {
		return("false");
	}
}


void xorData(u_char *data, size_t dataLen, const char *key, size_t keyLength, size_t initPos) {
	for(size_t i = 0; i < dataLen; i++) {
		data[i] = data[i] ^ key[(initPos + i) % keyLength];
	}
}


#ifdef CLOUD_ROUTER_CLIENT
struct sUsleepStatsId {
	string file;
	int line;
	int tid;
	unsigned int us;
	bool operator < (const sUsleepStatsId& other) const { 
		return(this->file < other.file ? 1 : this->file > other.file ? 0 :
		       this->line < other.line ? 1 : this->line > other.line ? 0 :
		       this->tid < other.tid ? 1 : this->tid > other.tid ? 0 :
		       this->us < other.us); 
	}
};
struct sUsleepStatsIdCnt {
	sUsleepStatsId id;
	unsigned int cnt;
	bool operator < (const sUsleepStatsIdCnt& other) const { 
		return(this->cnt < other.cnt); 
	}
};

static map<sUsleepStatsId, unsigned int> usleepStats;
static volatile int usleepStatsSync;

void usleep_stats_add(unsigned int useconds, unsigned int useconds_real, bool fix, const char *file, int line) {
	extern bool opt_usleep_stats;
	if(opt_usleep_stats) {
		static __thread unsigned int tid = 0;
		if(!tid) {
			tid = get_unix_tid();
		}
		sUsleepStatsId id;
		id.file = file;
		id.line = line;
		id.tid = tid;
		id.us = fix ? 
			 useconds :
			 (useconds < 10 ? useconds :
			  useconds < 100 ? useconds / 10 * 10 :
			  useconds / 100 * 100);
		__SYNC_LOCK_QUICK(usleepStatsSync);
		++usleepStats[id];
		__SYNC_UNLOCK(usleepStatsSync);
	}
	if(sverb.sniffer_threads_ext) {
		static __thread cThreadMonitor::sThread *thread = NULL;
		if(!thread) {
			thread = threadMonitor.getSelfThread();
		}
		if(thread) {
			thread->usleep_sum += useconds_real;
		}
	}
}

string usleep_stats(unsigned int useconds_lt) {
	extern bool opt_usleep_stats;
	if(opt_usleep_stats) {
		list<sUsleepStatsIdCnt> _usleepStat;
		__SYNC_LOCK(usleepStatsSync);
		for(map<sUsleepStatsId, unsigned int>::iterator iter = usleepStats.begin(); iter != usleepStats.end(); iter++) {
			if(useconds_lt && iter->first.us >= useconds_lt) {
				continue;
			}
			sUsleepStatsIdCnt idCnt;
			idCnt.id = iter->first;
			idCnt.cnt = iter->second;
			_usleepStat.push_back(idCnt);
		}
		__SYNC_UNLOCK(usleepStatsSync);
		if(_usleepStat.size()) {
			_usleepStat.sort();
			ostringstream outStr;
			list<sUsleepStatsIdCnt>::iterator iter = _usleepStat.end();
			do {
				--iter;
				outStr << fixed
				       << left << setw(20) << iter->id.file << " : " 
				       << right << setw(6) << iter->id.line << " (" 
				       << right << setw(6) << iter->id.tid << ") " 
				       << right << setw(7) << iter->id.us << "us" 
				       << right << setw(20) << iter->cnt
				       << endl;
			} while(iter != _usleepStat.begin());
			return(outStr.str());
		} else  {
			return("usleep stat is empty\n");
		}
	} else {
		return("usleep stat is not activated\n");
	}
}

void usleep_stats_clear() {
	__SYNC_LOCK(usleepStatsSync);
	usleepStats.clear();
	__SYNC_UNLOCK(usleepStatsSync);
}
#endif


char *strnstr(const char *haystack, const char *needle, size_t len) {
        size_t i;
        size_t needle_len;

        if (!haystack || !needle)
                return NULL;

        if (0 == (needle_len = strlen(needle)))
                return (char *)haystack;

        if (needle_len > len)
                return NULL;

        size_t limit = len - needle_len;
        for (i=0; i<=limit; i++)
        {
                if ((haystack[0] == needle[0]) &&
                        (0 == strncmp(haystack, needle, needle_len)))
                        return (char *)haystack;

                haystack++;
        }
        return NULL;
}

char *strncasestr(const char *haystack, const char *needle, size_t len) {
        size_t i;
        size_t needle_len;

        if (!haystack || !needle)
                return NULL;

        if (0 == (needle_len = strlen(needle)))
                return (char *)haystack;

        if (needle_len > len)
                return NULL;

        char firstNeedleUpperChar = toupper((unsigned char)*needle);
	char firstNeedleLowerChar = tolower((unsigned char)*needle);
	
        size_t limit = len - needle_len;
        for (i=0; i<=limit; i++)
        {
                if ((haystack[0] == firstNeedleUpperChar || haystack[0] == firstNeedleLowerChar) &&
                    (0 == strncasecmp(haystack, needle, needle_len)))
                        return (char *)haystack;

                haystack++;
        }
        return NULL;
}

char *strnchr(const char *haystack, char needle, size_t len) {
        int i;

        for (i=0; i<=(int)(len-1); i++)
        {
                if (haystack[0] == needle)
                        return (char *)haystack;

                haystack++;
        }
        return NULL;
}

// a backslash inside the quotes escapes the next character
char *strnchr_outside_quotes(const char *haystack, char needle, size_t len) {
	if(!memchr(haystack, needle, len)) {
		return(NULL);
	}
	bool in_quotes = false;
	for(size_t i = 0; i < len; i++) {
		if(haystack[i] == '\\' && in_quotes) {
			++i;
		} else if(haystack[i] == '"') {
			in_quotes = !in_quotes;
		} else if(haystack[i] == needle && !in_quotes) {
			return((char*)(haystack + i));
		}
	}
	return(NULL);
}

char *strnrchr(const char *haystack, char needle, size_t len) {
        int i;

        for (i=(int)(len-1); i>=0; i--)
        {
                if (haystack[i] == needle)
                        return (char *)(haystack + i);
        }
        return NULL;
}

char *strncasechr(const char *haystack, char needle, size_t len) {
        int i;
	
	needle = toupper(needle);

        for (i=0; i<=(int)(len-1); i++)
        {
                if (toupper(haystack[0]) == needle)
                        return (char *)haystack;

                haystack++;
        }
        return NULL;
}

size_t strCaseEqLengthR(const char *str1, const char *str2, bool *eqMinLength) {
	if(eqMinLength) {
		*eqMinLength = false;
	}
	size_t str1_len = strlen(str1);
	size_t str2_len = strlen(str2);
	if(!str1_len || !str2_len) {
		return(0);
	}
	for(size_t i = 0; i < min(str1_len, str2_len); i++) {
		if(toupper(str1[str1_len - i - 1]) != toupper(str2[str2_len - i - 1])) {
			return(i);
		}
	}
	if(eqMinLength) {
		*eqMinLength = true;
	}
	return(min(str1_len, str2_len));
}

const char *strrstr(const char *haystack, const char *needle) {
	if(*needle == '\0') {
		return((char *)haystack + strlen(haystack));
	}
	const char *result = NULL;
	const char *current;
	while((current = strstr(haystack, needle)) != NULL) {
		result = current;
		haystack = current + 1;
	}
	return result;
}


static inline int wildmatch_n(const char *s, size_t slen, const char *p, size_t plen,
			      const char *one_wc, size_t onelen, const char *multi_wc, size_t multilen,
			      int ignore_case) {
	size_t si = 0, pi = 0;
	size_t last_star_pi = SIZE_MAX;
	size_t last_star_si = 0;
	while(si < slen) {
		unsigned char pc = (pi < plen) ? p[pi] : 0;
		if(pi < plen && multilen && multi_wc && memchr(multi_wc, pc, multilen) != NULL) {
			last_star_pi = pi++;
			last_star_si = si;
			continue;
		}
		if(pi < plen) {
			unsigned char sc = s[si];
			int chars_equal = ignore_case ?
					   toupper((unsigned char)sc) == toupper((unsigned char)pc) :
					   sc == pc;
			int pc_is_one = (onelen && one_wc && memchr(one_wc, pc, onelen) != NULL);
			if(chars_equal || pc_is_one) {
				++si; ++pi;
				continue;
			}
		}
		if(last_star_pi != SIZE_MAX) {
			pi = last_star_pi + 1;
			if(++last_star_si > slen) return 0;
			si = last_star_si;
			continue;
		}
		return(0);
	}
	while(pi < plen && multilen && multi_wc && memchr(multi_wc, (unsigned char)p[pi], multilen) != NULL) ++pi;
	return(pi == plen);
}

int strncmp_wildcard(const char *s, const char *pattern, size_t len,
                     const char *one_wc, const char *multi_wc,
                     bool ignore_case) {
	if(!s || !pattern) return(-1);
	size_t one_wc_len   = one_wc   ? strlen(one_wc)   : 0;
	size_t multi_wc_len = multi_wc ? strlen(multi_wc) : 0;
	size_t s_vis_len = 0;
	while(s_vis_len < len && s[s_vis_len] != '\0') ++s_vis_len;
	size_t pattern_len = strlen(pattern);
	return(wildmatch_n(s, s_vis_len, pattern, pattern_len,
			   one_wc, one_wc_len, multi_wc, multi_wc_len, ignore_case) ? 0 : -1);
}

int strcmp_wildcard(const char *s, const char *pattern,
                    const char *one_wc, const char *multi_wc,
                    bool ignore_case) {
	return(strncmp_wildcard(s, pattern, SIZE_MAX, one_wc, multi_wc, ignore_case));
}

char *strnstr_wildcard(const char *s, const char *pattern, size_t len,
                       const char *one_wc, const char *multi_wc,
                       bool ignore_case) {
	if(!s || !pattern) return(NULL);
	if(!*pattern) return((char*)s);
	size_t one_wc_len   = one_wc   ? strlen(one_wc)   : 0;
	size_t multi_wc_len = multi_wc ? strlen(multi_wc) : 0;
	size_t s_vis_len = 0;
	while(s_vis_len < len && s[s_vis_len] != '\0') ++s_vis_len;
	size_t pattern_len = strlen(pattern);
	bool has_multi = false;
	if(multi_wc_len) {
		for(size_t i = 0; i < pattern_len; ++i) {
			if(memchr(multi_wc, (unsigned char)pattern[i], multi_wc_len) != NULL) {
				has_multi = true;
				break;
			}
		}
	}
	string _pattern;
	if(has_multi) {
		_pattern = pattern;
		if(memchr(multi_wc, (unsigned char)_pattern[_pattern.size() - 1], multi_wc_len) == NULL) {
			_pattern += multi_wc[0];
			pattern = _pattern.c_str();
			pattern_len = _pattern.length();
		}
	} else {
		if(pattern_len > s_vis_len) return(NULL);
	}
	for (size_t i = 0; i <= s_vis_len; ++i) {
		if(!has_multi &&
		   i + pattern_len > s_vis_len) {
			break;
		}
		if(wildmatch_n(s + i, has_multi ? (s_vis_len - i) : pattern_len, pattern, pattern_len,
			       one_wc, one_wc_len, multi_wc, multi_wc_len, ignore_case)) {
			return (char*)s + i;
		}
	}
	return(NULL);
}

char *strstr_wildcard(const char *s, const char *pattern,
                      const char *one_wc, const char *multi_wc,
                      bool ignore_case) {
	return(strnstr_wildcard(s, pattern, SIZE_MAX, one_wc, multi_wc, ignore_case));
}


static char base64[64];
static char b2a[256];

void base64_init(void)
{
        int x;
        memset(b2a, -1, sizeof(b2a));
        /* Initialize base-64 Conversion table */
        for (x = 0; x < 26; x++) {
                /* A-Z */
                base64[x] = 'A' + x;
                b2a['A' + x] = x;
                /* a-z */
                base64[x + 26] = 'a' + x;
                b2a['a' + x] = x + 26;
                /* 0-9 */
                if (x < 10) {
                        base64[x + 52] = '0' + x;
                        b2a['0' + x] = x + 52;
                }      
        }      
        base64[62] = '+';
        base64[63] = '/';
        b2a[(int)'+'] = 62;
        b2a[(int)'/'] = 63;
}      

/*! \brief decode BASE64 encoded text */
int base64decode(unsigned char *dst, const char *src, int max)
{
        int cnt = 0;
        unsigned int byte = 0;
        unsigned int bits = 0;
        while(*src && *src != '=' && (cnt < max)) {
                /* Shift in 6 bits of input */
                byte <<= 6;
                byte |= (b2a[(unsigned char)(*src)]) & 0x3f;
                bits += 6;
                src++;
                /* If we have at least 8 bits left over, take that character 
                   off the top */
                if (bits >= 8)  {
                        bits -= 8;
                        *dst = (byte >> bits) & 0xff;
                        dst++;
                        cnt++;
                }
        }
        /* Dont worry about left over bits, they're extra anyway */
        return cnt;
}

u_char *base64decode(const char *src, int *dst_length) {
	int src_length = strlen(src);
	unsigned char *dst = new FILE_LINE(0) u_char[src_length * 3];
	*dst_length = base64decode(dst, src, src_length);
	return(dst);
}

string base64_decode(const char *src) {
	int dst_length;
	char *dst = (char*)base64decode(src, &dst_length);
	string rslt = string(dst, dst_length);
	delete [] dst;
	return(rslt);
}

string base64_encode(const unsigned char *data, size_t input_length) {
	if(!input_length) {
		input_length = strlen((char*)data);
	}
	size_t output_length;
	char *encoded_data = base64_encode(data, input_length, &output_length);
	if(encoded_data) {
		string encoded_string = encoded_data;
		delete [] encoded_data;
		return(encoded_string);
	} else {
		return("");
	}
}

char *base64_encode(const unsigned char *data, size_t input_length, size_t *output_length) {
	*output_length = 4 * ((input_length + 2) / 3);
	char *encoded_data = new FILE_LINE(38028) char[*output_length + 1];
	if(encoded_data == NULL) return NULL;
	_base64_encode(data, input_length, encoded_data, *output_length);
	return encoded_data;
}

void _base64_encode(const unsigned char *data, size_t input_length, char *encoded_data, size_t output_length) {
	char encoding_table[] = {'A', 'B', 'C', 'D', 'E', 'F', 'G', 'H',
				 'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P',
				 'Q', 'R', 'S', 'T', 'U', 'V', 'W', 'X',
				 'Y', 'Z', 'a', 'b', 'c', 'd', 'e', 'f',
				 'g', 'h', 'i', 'j', 'k', 'l', 'm', 'n',
				 'o', 'p', 'q', 'r', 's', 't', 'u', 'v',
				 'w', 'x', 'y', 'z', '0', '1', '2', '3',
				 '4', '5', '6', '7', '8', '9', '+', '/'};
	int mod_table[] = {0, 2, 1};
	for(size_t i = 0, j = 0; i < input_length;) {
	    uint32_t octet_a = i < input_length ? (unsigned char)data[i++] : 0;
	    uint32_t octet_b = i < input_length ? (unsigned char)data[i++] : 0;
	    uint32_t octet_c = i < input_length ? (unsigned char)data[i++] : 0;
	    uint32_t triple = (octet_a << 0x10) + (octet_b << 0x08) + octet_c;
	    encoded_data[j++] = encoding_table[(triple >> 3 * 6) & 0x3F];
	    encoded_data[j++] = encoding_table[(triple >> 2 * 6) & 0x3F];
	    encoded_data[j++] = encoding_table[(triple >> 1 * 6) & 0x3F];
	    encoded_data[j++] = encoding_table[(triple >> 0 * 6) & 0x3F];
	}
	if(!output_length) {
		output_length = 4 * ((input_length + 2) / 3);
	}
	for(int i = 0; i < mod_table[input_length % 3]; i++)
		encoded_data[output_length - 1 - i] = '=';
	encoded_data[output_length] = 0;
}


string &find_and_replace(string &source, const string find, string replace, unsigned *counter_replace) {
	if(counter_replace) {
		*counter_replace = 0;
	}
	if(find.empty()) {
		return(source);
	}
	size_t pos = source.find(find, 0);
	if(pos == string::npos) {
		return(source);
	}
	if(find.length() == replace.length()) {
		do {
			source.replace(pos, find.length(), replace);
			pos += replace.length();
			if(counter_replace) {
				++*counter_replace;
			}
		} while((pos = source.find(find, pos)) != string::npos);
		return(source);
	}
	string result;
	result.reserve(replace.length() > find.length() ? source.length() + (source.length() >> 3) : source.length());
	size_t last = 0;
	do {
		result.append(source, last, pos - last);
		result.append(replace);
		last = pos + find.length();
		if(counter_replace) {
			++*counter_replace;
		}
	} while((pos = source.find(find, last)) != string::npos);
	result.append(source, last, source.length() - last);
	source.swap(result);
	return(source);
}

string find_and_replace(const char *source, const char *find, const char *replace, unsigned *counter_replace) {
	string s_source = source;
	find_and_replace(s_source, find, replace, counter_replace);
	return(s_source);
}

string &find_and_replace_all(string &source, const string find, string replace) {
	unsigned counter_replace;
	do {
		find_and_replace(source, find, replace, &counter_replace);
	} while(counter_replace > 0);
	return(source);
}


std::string &trim(std::string &s, const char *trimChars) {
	if(!s.length()) {
		 return(s);
	}
	if(!trimChars) {
		trimChars = "\r\n\t \x0B";
	}
	size_t length = s.length();
	size_t trimCharsLeft = 0;
	while(trimCharsLeft < length && strchr(trimChars, s[trimCharsLeft])) {
		++trimCharsLeft;
	}
	if(trimCharsLeft) {
		s = s.substr(trimCharsLeft);
		length = s.length();
	}
	size_t trimCharsRight = 0;
	while(trimCharsRight < length && strchr(trimChars, s[length - trimCharsRight - 1])) {
		++trimCharsRight;
	}
	if(trimCharsRight) {
		s = s.substr(0, length - trimCharsRight);
	}
	return(s);
}

// trim of a span of bytes (pointer + length) in place: the pointer moves forward and the length shrinks, nothing is copied or written
void trim(const char **str, size_t *length, const char *trimChars) {
	if(!trimChars) {
		trimChars = "\r\n\t \x0B";
	}
	while(*length > 0 && strchr(trimChars, (*str)[0])) {
		++*str;
		--*length;
	}
	while(*length > 0 && strchr(trimChars, (*str)[*length - 1])) {
		--*length;
	}
}

std::string trim_str(std::string s, const char *trimChars) {
	return(trim(s, trimChars));
}

std::vector<std::string> &split(const std::string &s, char delim, std::vector<std::string> &elems) {
    std::stringstream ss(s);
    std::string item;
    while (std::getline(ss, item, delim)) {
        elems.push_back(item);
    }
    return elems;
}

std::vector<std::string> split(const std::string &s, char delim) {
    std::vector<std::string> elems;
    split(s, delim, elems);
    return elems;
}

std::vector<std::string> &split(const char *s, const char *delim, std::vector<std::string> &elems, bool enableTrim, bool useEmptyItems) {
	if(!s) {
		return elems;
	}
	const char *p = s;
	size_t delim_length = delim ? strlen(delim) : 0;
	if(!delim_length) {
		string elem(p);
		if(enableTrim) {
			trim(elem);
		}
		if(useEmptyItems || elem.length()) {
			elems.push_back(elem);
		}
		return elems;
	}
	while(p) {
		const char *next_delim = strstr(p, delim);
		string elem = next_delim ?
			       std::string(p, (size_t)(next_delim - p)) :
			       std::string(p);
		if(enableTrim) {
			trim(elem);
		}
		if(useEmptyItems || elem.length()) {
			elems.push_back(elem);
		}
		p = next_delim ? next_delim + delim_length : NULL;
	}
	return elems;
}

std::vector<std::string> split(const char *s, const char *delim, bool enableTrim, bool useEmptyItems) {
	std::vector<std::string> elems;
	split(s, delim, elems, enableTrim, useEmptyItems);
	return elems;
}

std::vector<std::string> split(const char *s, std::vector<std::string> delim, bool enableTrim, bool useEmptyItems, bool enableTrimString) {
	vector<std::string> elems;
	string elem = s ? s : "";
	if(enableTrimString) {
		trim(elem);
	}
	elems.push_back(elem);
	for(size_t i = 0; i < delim.size(); i++) {
		if(delim[i].empty()) continue; 
		vector<std::string> _elems;
		_elems.reserve(elems.size());
		for(size_t j = 0; j < elems.size(); j++) {
			split(elems[j].c_str(), delim[i].c_str(), _elems, enableTrim, useEmptyItems);
		}
		elems.swap(_elems);
	}
	return(elems);
}

std::vector<int> split2int(const std::string &s, std::vector<std::string> delim, bool enableTrim) {
    std::vector<std::string> tmpelems = split(s.c_str(), delim, enableTrim);
    std::vector<int> elems;
    for (uint i = 0; i < tmpelems.size(); i++) {
	elems.push_back(atoi(tmpelems.at(i).c_str()));
    }
    return elems;
}

std::vector<int> split2int(const std::string &s, char delim) {
    std::vector<std::string> tmpelems;
    split(s, delim, tmpelems);
    std::vector<int> elems;
    for (uint i = 0; i < tmpelems.size(); i++) {
	elems.push_back(atoi(tmpelems.at(i).c_str()));
    }
    return elems;
}

void split2int(const std::string &s, std::vector<std::string> delim, set<int> *dst) {
    std::vector<std::string> tmpelems = split(s.c_str(), delim, true);
    for (uint i = 0; i < tmpelems.size(); i++) {
	dst->insert(atoi(tmpelems.at(i).c_str()));
    }
}

std::vector<std::string> split2chars(const std::string &s) {
	std::vector<std::string> elems;
	string _s = trim_str(s);
	for(unsigned i = 0; i < _s.length(); i++) {
		elems.push_back(_s.substr(i, 1));
	}
	return(elems);
}

vector<string> split_ext(const char *str, vector<string> &delimiters, vector<sNoSplitBorders> *no_split_borders, bool enableTrim, bool useEmptyItems) {
	vector<string> rslt;
	string delims;
	for(vector<string>::iterator iter = delimiters.begin(); iter != delimiters.end(); iter++) {
		if(!iter->empty()) delims += iter[0];
	}
	const char *p = str;
	const char *p_start_item = str;
	bool pushed_no_split_borders = false;
	while(*p) {
		int delim_length = 0;
		if(delims.find(*p) != string::npos) {
			for(vector<string>::iterator iter = delimiters.begin(); iter != delimiters.end(); iter++) {
				if(!iter->empty() && !strncmp(p, iter->c_str(), iter->length())) {
					delim_length = iter->length();
					break;
				}
			}
		}
		bool inc_p = false;
		if(delim_length) {
			if(!pushed_no_split_borders) {
				string item = string(p_start_item, p - p_start_item);
				if(enableTrim) item = trim(item);
				if(useEmptyItems || !item.empty()) {
					rslt.push_back(item);
				}
			}
			p += delim_length;
			p_start_item = p;
			inc_p = true;
			pushed_no_split_borders = false;
		}
		if(no_split_borders && (delim_length || p == str)) {
			bool neg = false;
			const char *_p = p;
			if(_p[0] == '!') {
				++_p;
				neg = true;
			}
			for(vector<sNoSplitBorders>::iterator iter_b = no_split_borders->begin(); iter_b != no_split_borders->end(); iter_b++) {
				const char *pos_right = NULL;
				bool pos_right_ok = false;
				if(!strncmp(_p, iter_b->left.c_str(), iter_b->left.length())) {
					do {
						pos_right = strstr(pos_right ? pos_right + 1 : _p + iter_b->left.length(), iter_b->right.c_str());
						if(pos_right) {
							if(*(pos_right + iter_b->right.length()) == 0) {
								pos_right_ok = true;
							} else {
								for(vector<string>::iterator iter_d = delimiters.begin(); iter_d != delimiters.end(); iter_d++) {
									if(!iter_d->empty() &&
									   !strncmp(pos_right + iter_b->right.length(), iter_d->c_str(), iter_d->length())) {
										pos_right_ok = true;
										break;
									}
								}
							}
						}
					} while(pos_right && !pos_right_ok);
					if(pos_right_ok) {
						string item_b = string(_p, pos_right - _p + iter_b->right.length());
						if(neg) {
							item_b = "!" + item_b;
						}
						if(enableTrim) item_b = trim(item_b);
						if(useEmptyItems || !item_b.empty()) {
							rslt.push_back(item_b);
						}
						pushed_no_split_borders = true;
						p = pos_right + iter_b->right.length();
						inc_p = true;
						break;
					}
				}
			}
		}
		if(!inc_p) {
			++p;
		}
	}
	if(*p_start_item && !pushed_no_split_borders) {
		string item = string(p_start_item);
		if(enableTrim) item = trim(item);
		if(useEmptyItems || !item.empty()) {
			rslt.push_back(item);
		}
	}
	if(no_split_borders) {
		vector<string> rslt_borders_removed;
		for(vector<string>::iterator iter = rslt.begin(); iter != rslt.end(); iter++) {
			string item = *iter;
			size_t pos_left = !item.empty() && item[0] == '!' ? 1 : 0;
			bool borders_removed = false;
			for(vector<sNoSplitBorders>::iterator iter_b = no_split_borders->begin(); iter_b != no_split_borders->end(); iter_b++) {
				if(iter_b->remove_borders &&
				   item.length() >= pos_left + iter_b->left.length() + iter_b->right.length() &&
				   !item.compare(pos_left, iter_b->left.length(), iter_b->left) &&
				   !item.compare(item.length() - iter_b->right.length(), iter_b->right.length(), iter_b->right)) {
					item = item.substr(0, pos_left) + item.substr(pos_left + iter_b->left.length(), item.length() - pos_left - iter_b->left.length() - iter_b->right.length());
					borders_removed = true;
					break;
				}
			}
			if(useEmptyItems || !item.empty() || borders_removed) {
				rslt_borders_removed.push_back(item);
			}
		}
		rslt = rslt_borders_removed;
	}
	return(rslt);
}

vector<string> split_filter(const char *str, const char *delimiters, const char *delimitersSeparator) {
	vector<string> delimiters_list = split(delimiters, delimitersSeparator);
	vector<sNoSplitBorders> no_split_borders;
	no_split_borders.push_back(sNoSplitBorders("R(", ")"));
	no_split_borders.push_back(sNoSplitBorders("[", "]", true));
	return(split_ext(str, delimiters_list, &no_split_borders, true));
}

static bool is_numeric_php(const char *str) {
	const char *p = str;
	while(*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' || *p == '\v' || *p == '\f') {
		++p;
	}
	if(*p == '+' || *p == '-') {
		++p;
	}
	bool digits = false;
	while(isdigit(*p)) {
		++p;
		digits = true;
	}
	if(*p == '.') {
		++p;
		while(isdigit(*p)) {
			++p;
			digits = true;
		}
	}
	if(!digits) {
		return(false);
	}
	if(*p == 'e' || *p == 'E') {
		++p;
		if(*p == '+' || *p == '-') {
			++p;
		}
		if(!isdigit(*p)) {
			return(false);
		}
		while(isdigit(*p)) {
			++p;
		}
	}
	while(*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' || *p == '\v' || *p == '\f') {
		++p;
	}
	return(*p == 0);
}

double atof_numval(const char *str) {
	if(is_numeric_php(str)) {
		return(atof(str));
	}
	if(!strcasecmp(str, "true")) {
		return(1);
	}
	if(!strcasecmp(str, "false")) {
		return(0);
	}
	string s = str;
	trim(s);
	unsigned num_chars = 0;
	while(num_chars < s.length() && (isdigit(s[num_chars]) || s[num_chars] == '-' || s[num_chars] == '.')) {
		++num_chars;
	}
	if(num_chars) {
		string prefix = s.substr(0, num_chars);
		if(is_numeric_php(prefix.c_str())) {
			return(atof(prefix.c_str()));
		}
	}
	return(0);
}

double atof_mysql(const char *str) {
	const char *p = str;
	while(*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' || *p == '\v' || *p == '\f') {
		++p;
	}
	if(*p == '+' || *p == '-') {
		++p;
	}
	if(!isdigit(*p) && *p != '.') {
		return(0);
	}
	if(*p == '0' && (p[1] == 'x' || p[1] == 'X')) {
		return(0);
	}
	return(atof(str));
}


bool check_regexp(const char *pattern) {
	regex_t re;
	if(regcomp(&re, pattern, REG_EXTENDED | REG_ICASE) != 0) {
		return(false);
	}
	regfree(&re);
	return(true);
}

cRegExp *create_regexp(const char *pattern) {
	cRegExp *regexp = new FILE_LINE(0) cRegExp(pattern);
	if(!regexp->isOK()) {
		delete regexp;
		return(NULL);
	}
	return(regexp);
}

int reg_match(const char *string, const char *pattern, const char *file, int line) {
	int status;
	regex_t re;
	if(regcomp(&re, pattern, REG_EXTENDED | REG_NOSUB | REG_ICASE) != 0) {
		static u_int64_t lastTimeSyslog = 0;
		u_int64_t actTime = getTimeMS();
		if(actTime - 1000 > lastTimeSyslog) {
			if(file) {
				syslog(LOG_ERR, "regcomp %s error in reg_match - call from %s : %i", pattern, file, line);
			} else {
				syslog(LOG_ERR, "regcomp %s error in reg_match", pattern);
			}
			lastTimeSyslog = actTime;
		}
		return(0);
	}
	status = regexec(&re, string, (size_t)0, NULL, 0);
	regfree(&re);
	return(status == 0);
}

int reg_match(const char *str, const char *pattern, vector<string> *matches, bool ignoreCase, const char *file, int line) {
	matches->clear();
	int status;
	regex_t re;
	if(regcomp(&re, pattern, REG_EXTENDED | (ignoreCase ? REG_ICASE: 0)) != 0) {
		static u_int64_t lastTimeSyslog = 0;
		u_int64_t actTime = getTimeMS();
		if(actTime - 1000 > lastTimeSyslog) {
			if(file) {
				syslog(LOG_ERR, "regcomp %s error in reg_replace - call from %s : %i", pattern, file, line);
			} else {
				syslog(LOG_ERR, "regcomp %s error in reg_match", pattern);
			}
			lastTimeSyslog = actTime;
		}
		return(-1);
	}
	int match_max = 20;
	regmatch_t match[match_max];
	memset(match, 0, sizeof(match));
	status = regexec(&re, str, match_max, match, 0);
	regfree(&re);
	if(status == 0) {
		int match_count = 0;
		for(int i = 0; i < match_max; i ++) {
			if(match[i].rm_so == -1 && match[i].rm_eo == -1) {
				break;
			}
			if(match[i].rm_eo > match[i].rm_so) {
				matches->push_back(string(str).substr(match[i].rm_so, match[i].rm_eo - match[i].rm_so));
				++match_count;
			}
		}
		return(match_count);
	}
	return(0);
}

string reg_replace(const char *str, const char *pattern, const char *replace, const char *file, int line) {
	int status;
	regex_t re;
	if(regcomp(&re, pattern, REG_EXTENDED | REG_ICASE) != 0) {
		static u_int64_t lastTimeSyslog = 0;
		u_int64_t actTime = getTimeMS();
		if(actTime - 1000 > lastTimeSyslog) {
			if(file) {
				syslog(LOG_ERR, "regcomp %s error in reg_replace - call from %s : %i", pattern, file, line);
			} else {
				syslog(LOG_ERR, "regcomp %s error in reg_replace", pattern);
			}
			lastTimeSyslog = actTime;
		}
		return("");
	}
	int match_max = 20;
	regmatch_t match[match_max];
	memset(match, 0, sizeof(match));
	status = regexec(&re, str, match_max, match, 0);
	regfree(&re);
	if(status == 0) {
		string rslt = replace;
		int match_count = 0;
		for(int i = 0; i < match_max; i ++) {
			if(match[i].rm_so == -1 && match[i].rm_eo == -1) {
				break;
			}
			++match_count;
		}
		for(int i = match_count - 1; i > 0; i--) {
			for(int j = 0; j < 2; j++) {
				char findStr[10];
				snprintf(findStr, sizeof(findStr), j ? "{$%i}" : "$%i", i);
				size_t findPos;
				while((findPos = rslt.find(findStr)) != string::npos) {
					rslt.replace(findPos, strlen(findStr), string(str).substr(match[i].rm_so, match[i].rm_eo - match[i].rm_so));
				}
			}
		}
		return(rslt);
	}
	return("");
}

string reg_strip(const char *str, const char *pattern, const char *file, int line) {
	if(!str || !*str) {
		return(str ? str : "");
	}
	regex_t re;
	if(regcomp(&re, pattern, REG_EXTENDED | REG_ICASE) != 0) {
		static u_int64_t lastTimeSyslog = 0;
		u_int64_t actTime = getTimeMS();
		if(actTime - 1000 > lastTimeSyslog) {
			if(file) {
				syslog(LOG_ERR, "regcomp %s error in reg_strip - call from %s : %i", pattern, file, line);
			} else {
				syslog(LOG_ERR, "regcomp %s error in reg_strip", pattern);
			}
			lastTimeSyslog = actTime;
		}
		return(str);
	}
	regmatch_t match[1];
	memset(match, 0, sizeof(match));
	int status = regexec(&re, str, 1, match, 0);
	regfree(&re);
	if(status != 0 || match[0].rm_so < 0 || match[0].rm_eo <= match[0].rm_so) {
		return(str);
	}
	string rslt = str;
	rslt.erase(match[0].rm_so, match[0].rm_eo - match[0].rm_so);
	return(rslt);
}

bool reg_pattern_contain_subresult(const char *pattern) {
	const char *begin = NULL;
	while((begin = strchr(begin ? begin + 1 : pattern, '(')) != NULL) {
		if(begin == pattern || *(begin - 1) != '\\') {
			break;
		}
	}
	if(begin) {
		const char *end = NULL;
		while((end = strchr(end ? end + 1 : begin + 1, ')')) != NULL) {
			if(end == pattern || *(end - 1) != '\\') {
				break;
			}
		}
		if(begin && end && begin && end > begin) {
			return(true);
		}
	}
	return(false);
}


cRegExp::cRegExp(const char *pattern, eFlags flags,
		 const char *file, int line) {
	this->pattern = pattern ? pattern : "";
	this->flags = flags;
	regex_create();
	if(regex_error) {
		static u_int64_t lastTimeSyslog = 0;
		u_int64_t actTime = getTimeMS();
		if(actTime - 1000 > lastTimeSyslog) {
			if(file) {
				syslog(LOG_ERR, "regcomp %s error in cRegExp - call from %s : %i", pattern, file, line);
			} else {
				syslog(LOG_ERR, "regcomp %s error in cRegExp", pattern);
			}
			lastTimeSyslog = actTime;
		}
	}
}

cRegExp::~cRegExp() {
	regex_delete();
}

bool cRegExp::regex_create() {
	string _pattern = convertPerlEscapes(pattern);
	if(regcomp(&regex, _pattern.c_str(), REG_EXTENDED | ((flags & _regexp_icase) ? REG_ICASE : 0) | ((flags & _regexp_sub) ? 0 : REG_NOSUB)) == 0) {
		regex_init = true;
		regex_error = false;
	} else {
		regex_error = true;
		regex_init = false;
	}
	return(regex_init);
}

void cRegExp::regex_delete() {
	if(regex_init) {
		regfree(&regex);
		regex_init = false;
	}
	regex_error = false;
}

string cRegExp::convertPerlEscapes(const string &pattern) {
	if(pattern.find('\\') == string::npos && cUtfConverter::is_ascii(pattern.c_str())) {
		return(pattern);
	}
	unsigned max_backref = 0;
	for(size_t j = 0; j + 1 < pattern.length(); j++) {
		if(pattern[j] == '\\') {
			if(pattern[j + 1] >= '1' && pattern[j + 1] <= '9' && (unsigned)(pattern[j + 1] - '0') > max_backref) {
				max_backref = pattern[j + 1] - '0';
			}
			++j;
		}
	}
	unsigned groups = 0;
	string rslt;
	for(unsigned i = 0; i < pattern.length(); i++) {
		if(pattern[i] == '\\' && i < pattern.length() - 1) {
			char escape = pattern[i + 1];
			if(escape == 'd') {
				rslt += "[0-9]";
			} else if(escape == 'D') {
				rslt += "[^0-9]";
			} else {
				rslt += pattern[i];
				rslt += escape;
			}
			++i;
		} else if(pattern[i] == '[') {
			size_t bracket_end = bracketEnd(pattern, i);
			if(bracket_end == string::npos) {
				rslt += pattern.substr(i);
				break;
			} else {
				rslt += convertBracket(pattern.substr(i, bracket_end - i + 1), groups >= max_backref ? flags : (eFlags)(flags | _regexp_sub));
				i = bracket_end;
			}
		} else {
			if(pattern[i] == '(') {
				++groups;
			}
			rslt += pattern[i];
		}
	}
	return(rslt);
}

size_t cRegExp::bracketEnd(const string &pattern, size_t start) {
	size_t i = start + 1;
	if(i < pattern.length() && pattern[i] == '^') {
		++i;
	}
	if(i < pattern.length() && pattern[i] == ']') {
		++i;
	}
	while(i < pattern.length()) {
		size_t class_end;
		if(pattern[i] == '\\' && i + 1 < pattern.length()) {
			i += 2;
		} else if(pattern[i] == '[' && (class_end = bracketClassEnd(pattern, i)) != string::npos) {
			i = class_end + 2;
		} else if(pattern[i] == ']') {
			return(i);
		} else {
			++i;
		}
	}
	return(string::npos);
}

string cRegExp::convertBracket(const string &bracket, eFlags flags) {
	bool icase = flags & _regexp_icase;
	size_t content_end = bracket.length() - 1;
	size_t i = 1;
	bool neg = false;
	if(i < content_end && bracket[i] == '^') {
		neg = true;
		++i;
	}
	if(bracket.find('\\', i) == string::npos && bracket.find('[', i) == string::npos && cUtfConverter::is_ascii(bracket.c_str())) {
		return(bracket);
	}
	string literals;
	string ranges;
	string classes;
	bool literal_rbracket = false;
	bool literal_lbracket = false;
	bool literal_caret = false;
	bool literal_minus = false;
	bool covered[256];
	memset(covered, 0, sizeof(covered));
	bool exists_D = false;
	bool exists_class_digits = false;
	bool exists_class_unknown = false;
	int ligature = -1;
	bool first = true;
	while(i < content_end) {
		int from = -1;
		string from_text;
		size_t class_end;
		if(first && bracket[i] == ']') {
			from = ']';
			from_text = "]";
			++i;
		} else if(bracket[i] == '\\' && i + 1 < content_end) {
			unsigned char escape = bracket[i + 1];
			if(escape == 'd') {
				ranges += "0-9";
				for(unsigned d = '0'; d <= '9'; d++) {
					covered[d] = true;
				}
				i += 2;
			} else if(escape == 'D') {
				exists_D = true;
				i += 2;
			} else if(isalnum(escape)) {
				literals += bracket.substr(i, 2);
				covered[(unsigned char)'\\'] = true;
				covered[escape] = true;
				if(escape == 'w' || escape == 'S') {
					exists_class_digits = true;
				}
				i += 2;
			} else {
				size_t length = utf8CharLength(bracket, i + 1, content_end, &from);
				from_text = bracket.substr(i + 1, length);
				i += 1 + length;
			}
		} else if(bracket[i] == '[' &&
			  (class_end = bracketClassEnd(bracket, i)) != string::npos && class_end + 1 < content_end) {
			string class_name = bracket.substr(i + 2, class_end - i - 2);
			if(bracket[i + 1] == ':') {
				if(class_name == "digit" || class_name == "alnum" || class_name == "xdigit" ||
				   class_name == "print" || class_name == "graph") {
					exists_class_digits = true;
				} else if(class_name != "alpha" && class_name != "upper" && class_name != "lower" &&
					  class_name != "space" && class_name != "blank" && class_name != "punct" &&
					  class_name != "cntrl") {
					exists_class_unknown = true;
				}
			} else if(class_name.length() == 1) {
				covered[(unsigned char)class_name[0]] = true;
			} else {
				exists_class_unknown = true;
			}
			classes += bracket.substr(i, class_end - i + 2);
			i = class_end + 2;
		} else {
			size_t length = utf8CharLength(bracket, i, content_end, &from);
			from_text = bracket.substr(i, length);
			i += length;
		}
		first = false;
		if(from < 0) {
			continue;
		}
		int to = from;
		string to_text = from_text;
		if(i + 1 < content_end && bracket[i] == '-') {
			if(bracket[i + 1] == '\\') {
				if(i + 2 < content_end) {
					unsigned char escape = bracket[i + 2];
					if(escape == 'd' || escape == 'D' || escape == 'w' || escape == 'W' || escape == 's' || escape == 'S') {
						return("[[:invalid:]]");
					}
					if(!isalnum(escape)) {
						size_t length = utf8CharLength(bracket, i + 2, content_end, &to);
						to_text = bracket.substr(i + 2, length);
						i += 2 + length;
					}
				}
			} else if(!(bracket[i + 1] == '[' && bracketClassEnd(bracket, i + 1) != string::npos)) {
				size_t length = utf8CharLength(bracket, i + 1, content_end, &to);
				to_text = bracket.substr(i + 1, length);
				i += 1 + length;
			}
		}
		if(from > to) {
			return("[[:invalid:]]");
		}
		for(int c = from; c <= to && c < 256; c++) {
			covered[c] = true;
		}
		if(icase && from <= 0x17F && to >= 0x17F) {
			literals += 's';
		}
		if(icase && from <= 0x212A && to >= 0x212A) {
			literals += 'k';
		}
		if(from >= 128) {
			if(from_text == to_text) {
				if(literals.empty() && from >= 0xFB00 && from <= 0xFB04) {
					ligature = from;
				}
				if(from != ligature || literals != from_text) {
					literals += from_text;
				}
			} else if((unsigned char)from_text[from_text.length() - 1] <= (unsigned char)to_text[0]) {
				ranges += from_text + "-" + to_text;
			} else {
				literals += from_text + to_text;
			}
			continue;
		}
		if(to >= 128) {
			ranges += "\xC2\x80-" + to_text;
			to = 127;
		}
		if(from < to &&
		   ((isdigit(from) && isdigit(to)) || (islower(from) && islower(to)) || (isupper(from) && isupper(to)))) {
			ranges += (char)from;
			ranges += '-';
			ranges += (char)to;
		} else {
			for(int c = from; c <= to; c++) {
				switch(c) {
				case ']':
					literal_rbracket = true;
					break;
				case '[':
					literal_lbracket = true;
					break;
				case '^':
					literal_caret = true;
					break;
				case '-':
					literal_minus = true;
					break;
				default:
					literals += (char)c;
					break;
				}
			}
		}
	}
	if(!exists_D) {
		if(ligature >= 0 && literals.length() == 3 && icase && !(flags & _regexp_sub) && !neg &&
		   ranges.empty() && classes.empty() &&
		   !literal_rbracket && !literal_lbracket && !literal_caret && !literal_minus) {
			static const char *ligature_folds[] = {
				"ff",
				"fi",
				"fl",
				"ffi|f\xEF\xAC\x81|\xEF\xAC\x80i",
				"ffl|f\xEF\xAC\x82|\xEF\xAC\x80l"
			};
			return(string("(") + ligature_folds[ligature - 0xFB00] + "|" + literals + ")");
		}
		string items;
		if(literal_rbracket) {
			items += ']';
		}
		items += literals + ranges + classes;
		if(literal_lbracket) {
			items += '[';
		}
		if(literal_caret) {
			items += '^';
		}
		if(literal_minus) {
			items += '-';
		}
		if(!neg && items.length() && items[0] == '^') {
			if(items.length() == 1) {
				return("\\^");
			}
			items = items.substr(1) + "^";
		}
		return(string("[") + (neg ? "^" : "") + items + "]");
	}
	if(exists_class_unknown) {
		return(bracket);
	}
	string digits;
	if(!exists_class_digits) {
		for(unsigned d = '0'; d <= '9'; d++) {
			if(!covered[d]) {
				digits += (char)d;
			}
		}
	}
	if(digits.empty()) {
		return(neg ? string("[^\x01-\xff]") : string("."));
	}
	return(string("[") + (neg ? "" : "^") + digits + "]");
}

size_t cRegExp::bracketClassEnd(const string &pattern, size_t start) {
	if(start + 1 >= pattern.length() ||
	   (pattern[start + 1] != ':' && pattern[start + 1] != '=' && pattern[start + 1] != '.')) {
		return(string::npos);
	}
	char terminator[3] = { pattern[start + 1], ']', 0 };
	size_t class_end = pattern.find(terminator, start + 2);
	if(class_end == string::npos || class_end == start + 2 ||
	   pattern.find(']', start + 2) < class_end) {
		return(string::npos);
	}
	if(pattern[start + 1] == ':') {
		for(size_t j = start + 2; j < class_end; j++) {
			if(!isalpha((unsigned char)pattern[j])) {
				return(string::npos);
			}
		}
	}
	return(class_end);
}

size_t cRegExp::utf8CharLength(const string &str, size_t pos, size_t end, int *code) {
	unsigned char c = str[pos];
	size_t length = 1;
	unsigned char second_min = 0x80;
	unsigned char second_max = 0xBF;
	if(c >= 0xC2 && c <= 0xDF) {
		length = 2;
	} else if(c >= 0xE0 && c <= 0xEF) {
		length = 3;
		if(c == 0xE0) {
			second_min = 0xA0;
		} else if(c == 0xED) {
			second_max = 0x9F;
		}
	} else if(c >= 0xF0 && c <= 0xF4) {
		length = 4;
		if(c == 0xF0) {
			second_min = 0x90;
		} else if(c == 0xF4) {
			second_max = 0x8F;
		}
	}
	*code = c < 0x80 ? c : 0xFFFD;
	int value = c & (0xFF >> (length + 1));
	for(size_t j = 1; j < length; j++) {
		unsigned char next = pos + j < end ? (unsigned char)str[pos + j] : 0;
		if(next < (j == 1 ? second_min : 0x80) || next > (j == 1 ? second_max : 0xBF)) {
			return(j);
		}
		value = (value << 6) | (next & 0x3F);
	}
	if(length > 1) {
		*code = value;
	}
	return(length);
}

int cRegExp::match(const char *subject, vector<string> *matches) {
	if(matches) {
		matches->clear();
	}
	if(regex_init) {
		int match_max = 20;
		regmatch_t match[match_max];
		memset(match, 0, sizeof(match));
		if(regexec(&regex, subject, match_max, match, 0) == 0) {
			if(flags & _regexp_matches) {
				int match_count = 0;
				for(int i = 0; i < match_max; i ++) {
					if(match[i].rm_so == -1 && match[i].rm_eo == -1) {
						break;
					}
					if(match[i].rm_eo > match[i].rm_so) {
						if(matches) {
							matches->push_back(string(subject).substr(match[i].rm_so, match[i].rm_eo - match[i].rm_so));
						}
						++match_count;
					}
				}
				return(match_count);
			} else  {
				return(1);
			}
		} else {
			return(0);
		}
	}
	return(-1);
}


cGzip::cGzip() {
	operation = _na;
	zipStream = NULL;
	destBuffer = NULL;
}

cGzip::~cGzip() {
	term();
}

bool cGzip::compress(u_char *buffer, size_t bufferLength, u_char **cbuffer, size_t *cbufferLength) {
	bool ok = true;
	initCompress();
	unsigned compressBufferLength = 1024 * 16;
	u_char *compressBuffer = new FILE_LINE(0) u_char[compressBufferLength];
	zipStream->avail_in = bufferLength;
	zipStream->next_in = buffer;
	do {
		zipStream->avail_out = compressBufferLength;
		zipStream->next_out = compressBuffer;
		int deflateRslt = deflate(zipStream, Z_FINISH);
		if(deflateRslt == Z_OK || deflateRslt == Z_STREAM_END) {
			unsigned have = compressBufferLength - zipStream->avail_out;
			destBuffer->add(compressBuffer, have);
		} else {
			ok = false;
			break;
		}
	} while(this->zipStream->avail_out == 0);
	delete [] compressBuffer;
	if(destBuffer->size() && ok) {
		*cbufferLength = destBuffer->size();
		*cbuffer = new FILE_LINE(0) u_char[*cbufferLength];
		memcpy(*cbuffer, destBuffer->data(), *cbufferLength);
	} else {
		*cbuffer = NULL;
		*cbufferLength = 0;
	}
	return(ok);
}

bool cGzip::compressString(string &str, u_char **cbuffer, size_t *cbufferLength) {
	return(compress((u_char*)str.c_str(), str.length(), cbuffer, cbufferLength));
}

bool cGzip::decompress(u_char *buffer, size_t bufferLength, u_char **dbuffer, size_t *dbufferLength) {
	bool ok = true;
	initDecompress();
	unsigned decompressBufferLength = 1024 * 16;
	u_char *decompressBuffer = new FILE_LINE(0) u_char[decompressBufferLength];
	zipStream->avail_in = bufferLength;
	zipStream->next_in = buffer;
	do {
		zipStream->avail_out = decompressBufferLength;
		zipStream->next_out = decompressBuffer;
		int inflateRslt = inflate(zipStream, Z_NO_FLUSH);
		if(inflateRslt == Z_OK || inflateRslt == Z_STREAM_END || inflateRslt == Z_BUF_ERROR) {
			int have = decompressBufferLength - zipStream->avail_out;
			destBuffer->add(decompressBuffer, have);
		} else {
			ok = false;
			break;
		}
	} while(zipStream->avail_out == 0);
	delete [] decompressBuffer;
	if(destBuffer->size() && ok) {
		*dbufferLength = destBuffer->size();
		*dbuffer = new FILE_LINE(0) u_char[*dbufferLength];
		memcpy(*dbuffer, destBuffer->data(), *dbufferLength);
	} else {
		*dbuffer = NULL;
		*dbufferLength = 0;
	}
	return(ok);
}

string cGzip::decompressString(u_char *buffer, size_t bufferLength) {
	u_char *dbuffer;
	size_t dbufferLength;
	if(decompress(buffer, bufferLength, &dbuffer, &dbufferLength)) {
		string rslt = string((char*)dbuffer, dbufferLength);
		delete [] dbuffer;
		return(rslt);
	} else {
		return("");
	}
}

bool cGzip::isCompress(u_char *buffer, size_t bufferLength) {
	return(bufferLength > 2 && buffer && buffer[0] == 0x1F && buffer[1] == 0x8B);
}

void cGzip::initCompress() {
	term();
	destBuffer = new FILE_LINE(0) SimpleBuffer;
	zipStream =  new FILE_LINE(0) z_stream;
	zipStream->zalloc = Z_NULL;
	zipStream->zfree = Z_NULL;
	zipStream->opaque = Z_NULL;
	deflateInit2(zipStream, 5, Z_DEFLATED, MAX_WBITS + 16, 8, Z_DEFAULT_STRATEGY);
	operation = _compress;
}

void cGzip::initDecompress() {
	term();
	destBuffer = new FILE_LINE(0) SimpleBuffer;
	zipStream =  new FILE_LINE(0) z_stream;
	zipStream->zalloc = Z_NULL;
	zipStream->zfree = Z_NULL;
	zipStream->opaque = Z_NULL;
	zipStream->avail_in = 0;
	zipStream->next_in = Z_NULL;
	inflateInit2(zipStream, MAX_WBITS + 16);
	operation = _decompress;
}

void cGzip::term() {
	if(zipStream) {
		switch(operation) {
		case _compress:
			deflateEnd(zipStream);
			break;
		case _decompress:
			inflateEnd(zipStream);
			break;
		case _na:
			break;
		}
		delete zipStream;
		zipStream = NULL;
	}
	if(destBuffer) {
		delete destBuffer;
		destBuffer = NULL;
	}
}


#ifdef HAVE_LIBLZO
cLzo::cLzo() {
	use_1_11 = true;
	wrkmem = NULL;
}

cLzo::~cLzo() {
	term();
}

bool cLzo::compress(u_char *buffer, size_t bufferLength, u_char **cbuffer, size_t *cbufferLength, bool withHeader) {
	size_t header_length = 0;
	size_t compress_buffer_length = bufferLength + bufferLength/16 + 64 + 3;
	if(withHeader) {
		header_length = LZO_HEADER_LEN + sizeof(u_int32_t);
		compress_buffer_length += header_length;
	}
	*cbuffer = new FILE_LINE(0) u_char[compress_buffer_length];
	init();
	lzo_uint lzo_dst_len;
	int lzoRslt = use_1_11 ?
		       lzo1x_1_11_compress(buffer, bufferLength, *cbuffer + header_length, &lzo_dst_len, wrkmem) :
		       lzo1x_1_compress(buffer, bufferLength, *cbuffer + header_length, &lzo_dst_len, wrkmem);
	if(lzoRslt == LZO_E_OK) {
		*cbufferLength = lzo_dst_len;
		if(withHeader) {
			memcpy(*cbuffer, LZO_HEADER, LZO_HEADER_LEN);
			*(u_int32_t*)(*cbuffer + LZO_HEADER_LEN) = bufferLength;
			*cbufferLength += header_length;
		}
		return(true);
	} else {
		delete [] *cbuffer;
		return(false);
	}
}

bool cLzo::decompress(u_char *buffer, size_t bufferLength, u_char **dbuffer, size_t *dbufferLength) {
	size_t header_length = LZO_HEADER_LEN + sizeof(u_int32_t);
	if(bufferLength < header_length) {
		return(false);
	}
	*dbufferLength = *(u_int32_t*)(buffer + LZO_HEADER_LEN);
	*dbuffer = new FILE_LINE(0) u_char[*dbufferLength];
	init();
	lzo_uint lzo_dst_len = *dbufferLength;
	int lzoRslt = lzo1x_decompress_safe(buffer + header_length, bufferLength - header_length, *dbuffer, &lzo_dst_len, wrkmem);
	if(lzoRslt == LZO_E_OK) {
		*dbufferLength= lzo_dst_len;
		return(true);
	} else {
		delete [] *dbuffer;
		return(false);
	}
}

string cLzo::decompressString(u_char *buffer, size_t bufferLength) {
	u_char *dbuffer;
	size_t dbufferLength;
	if(decompress(buffer, bufferLength, &dbuffer, &dbufferLength)) {
		string rslt = string((char*)dbuffer, dbufferLength);
		delete [] dbuffer;
		return(rslt);
	} else {
		return("");
	}
}

void cLzo::init() {
	if(!wrkmem) {
		wrkmem = new FILE_LINE(0) u_char[use_1_11 ? LZO1X_1_11_MEM_COMPRESS : LZO1X_1_MEM_COMPRESS];
	}
}

void cLzo::term() {
	if(wrkmem) {
		delete [] wrkmem;
		wrkmem = NULL;
	}
}

bool cLzo::isCompress(u_char *buffer, size_t bufferLength) {
	return(isLzo(buffer, bufferLength));
}
#endif


#ifdef HAVE_LIBZSTD
cZstd::cZstd() {
	cctx = NULL;
	dctx = NULL;
	compressBuffer = NULL;
	compressBufferLength = 0;
	decompressBuffer = NULL;
	decompressBufferLength = 0;
	level = 1;
	strategy = 0;
}

cZstd::~cZstd() {
	term();
}

bool cZstd::compress(u_char *buffer, size_t bufferLength, u_char **cbuffer, size_t *cbufferLength) {
	if(!initCompress()) {
		*cbuffer = NULL;
		*cbufferLength = 0;
		return(false);
	}
	SimpleBuffer destBuffer;
	bool ok = true;
	ZSTD_inBuffer inBuffer = { buffer, bufferLength, 0 };
        do {
		ZSTD_outBuffer outBuffer = { compressBuffer, compressBufferLength, 0 };
		size_t const rslt = ZSTD_compressStream(cctx, &outBuffer , &inBuffer);
		if(!ZSTD_isError(rslt)) {
			if(outBuffer.pos > 0) {
				destBuffer.add(compressBuffer, outBuffer.pos);
			}
		} else {
			ok = false;
			break;
		}
        } while(inBuffer.pos < inBuffer.size);
	if(ok) {
		size_t remaining = 0;
		do {
			ZSTD_outBuffer outBuffer = { compressBuffer, compressBufferLength, 0 };
			remaining = ZSTD_endStream(cctx, &outBuffer);
			if(!ZSTD_isError(remaining)) {
				if(outBuffer.pos > 0) {
					destBuffer.add(compressBuffer, outBuffer.pos);
				}
			} else {
				ok = false;
				break;
			}
		} while(remaining);
	}
	if(destBuffer.size() && ok) {
		*cbufferLength = destBuffer.size();
		*cbuffer = new FILE_LINE(0) u_char[*cbufferLength];
		memcpy(*cbuffer, destBuffer.data(), *cbufferLength);
	} else {
		*cbuffer = NULL;
		*cbufferLength = 0;
	}
	return(ok);
}

bool cZstd::compress_simple(u_char *buffer, size_t bufferLength, u_char **cbuffer, size_t *cbufferLength) {
	size_t cbufferCapacity = ZSTD_compressBound(bufferLength);
	*cbuffer = new u_char[cbufferCapacity];
	size_t compressedSize = ZSTD_compress(*cbuffer, cbufferCapacity,
					      buffer, bufferLength,
					      level);
	if(ZSTD_isError(compressedSize)) {
		delete [] *cbuffer;
		*cbuffer = NULL;
		*cbufferLength = 0;
		return(false);
	} else {
		*cbufferLength = compressedSize;
	}
	return(true);
}

bool cZstd::compressString(string &str, u_char **cbuffer, size_t *cbufferLength) {
	return(compress((u_char*)str.c_str(), str.length(), cbuffer, cbufferLength));
}

bool cZstd::decompress(u_char *buffer, size_t bufferLength, u_char **dbuffer, size_t *dbufferLength) {
	if(!initDecompress()) {
		*dbuffer = NULL;
		*dbufferLength = 0;
		return(false);
	}
	SimpleBuffer destBuffer;
	bool ok = true;
	ZSTD_inBuffer inBuffer = { buffer, bufferLength, 0 };
	ZSTD_outBuffer outBuffer = { decompressBuffer, decompressBufferLength, 0 };
	while(inBuffer.pos < inBuffer.size) {
		outBuffer.pos = 0;
		size_t result = ZSTD_decompressStream(dctx, &outBuffer, &inBuffer);
		if(!ZSTD_isError(result)) {
			destBuffer.add(outBuffer.dst, outBuffer.pos);
		} else {
			ok = false;
			break;
		}
	}
	if(destBuffer.size() && ok) {
		*dbufferLength = destBuffer.size();
		*dbuffer = new FILE_LINE(0) u_char[*dbufferLength];
		memcpy(*dbuffer, destBuffer.data(), *dbufferLength);
	} else {
		*dbuffer = NULL;
		*dbufferLength = 0;
	}
	return(ok);
}

bool cZstd::decompress_simple(u_char *buffer, size_t bufferLength, u_char **dbuffer, size_t *dbufferLength, size_t originalSize) {
	if(!originalSize) {
		originalSize = ZSTD_getFrameContentSize(buffer, bufferLength);
		if(originalSize == ZSTD_CONTENTSIZE_ERROR ||
		   originalSize == ZSTD_CONTENTSIZE_UNKNOWN) {
			*dbuffer = NULL;
			*dbufferLength = 0;
			return(false);
		}
	}
	*dbuffer = new u_char[originalSize];
	size_t decompressSize = ZSTD_decompress(*dbuffer, originalSize,
						buffer, bufferLength);
	if(ZSTD_isError(decompressSize)) {
		delete [] *dbuffer;
		*dbuffer = NULL;
		*dbufferLength = 0;
		return(false);
	} else {
		*dbufferLength = decompressSize;
	}
	return(true);
}

string cZstd::decompressString(u_char *buffer, size_t bufferLength) {
	u_char *dbuffer;
	size_t dbufferLength;
	if(decompress(buffer, bufferLength, &dbuffer, &dbufferLength)) {
		string rslt = string((char*)dbuffer, dbufferLength);
		delete [] dbuffer;
		return(rslt);
	} else {
		return("");
	}
}

void cZstd::setLevel(int level) {
	this->level = level;
}

void cZstd::setStrategy(int strategy) {
	this->strategy = strategy;
}

bool cZstd::isCompress(u_char *buffer, size_t bufferLength) {
	return(isZstd(buffer, bufferLength));
}

bool cZstd::initCompress() {
	if(!cctx) {
		cctx = ZSTD_createCCtx();
		if(!cctx) {
			return(false);
		}
		int rslt;
		rslt = ZSTD_CCtx_setParameter(cctx, ZSTD_c_strategy, strategy);
		if(ZSTD_isError(rslt)) {
			//syslog(LOG_NOTICE, "bad zstd strategy %i", ZSTD_fast);
		}
		rslt = ZSTD_CCtx_setParameter(cctx, ZSTD_c_compressionLevel, level);
		if(ZSTD_isError(rslt)) {
			//syslog(LOG_NOTICE, "bad zstd level %i", zstdlevel);
		}
	}
	if(!compressBuffer) {
		compressBufferLength = ZSTD_DStreamOutSize();
		compressBuffer = new u_char[compressBufferLength];
	}
	return(true);
}

bool cZstd::initDecompress() {
	if(!dctx) {
		dctx = ZSTD_createDCtx();
		if(!dctx) {
			return(false);
		}
	}
	if(!decompressBuffer) {
		decompressBufferLength = ZSTD_DStreamOutSize();
		decompressBuffer = new u_char[decompressBufferLength];
	}
	return(true);
}

void cZstd::term() {
	if(cctx) {
		ZSTD_freeCCtx(cctx);
		cctx = NULL;
	}
	if(compressBuffer) {
		delete [] compressBuffer;
		compressBuffer = NULL;
	}
	if(dctx) {
		ZSTD_freeDCtx(dctx);
		dctx = NULL;
	}
	if(decompressBuffer) {
		delete [] decompressBuffer;
		decompressBuffer = NULL;
	}
}
#endif


cResolver::cResolver() {
	use_lock = true;
	res_timeout = 120;
	_sync_lock = 0;
}


#ifdef CARESRESOLVER
// c-ares callback function to process DNS query results
static void resolve_callback(void *arg, int status, int timeouts, struct hostent *host) {
    (void)timeouts;  // unused

    auto *data = static_cast<std::tuple<vector<vmIP>*, vmIP*, const char*>*>(arg);
    auto *ips = std::get<0>(*data);
    auto *ip = std::get<1>(*data);
    const char* hostname = std::get<2>(*data);

    if (status == ARES_SUCCESS) {
        for (int i = 0; host->h_addr_list[i] != NULL; ++i) {
            vmIP _ip;
            if (host->h_addrtype == AF_INET) {
                _ip.setIPv4(*((in_addr_t*) host->h_addr_list[i]), true);
            }
            else if (VM_IPV6 && host->h_addrtype == AF_INET6) {
                _ip.setIPv6(*((struct in6_addr*) host->h_addr_list[i]), true);
            }
            if(_ip.isSet()) {
                syslog(LOG_NOTICE, "c-ares resolved host %s to %s", hostname, _ip.getString().c_str());
                if (!ip->isSet()) {
                    *ip = _ip;
                }
                if (ips) {
                    ips->push_back(_ip);
                } else {
                    break;
                }
            }
        }
    }
    // Indicate that the query is done
    ++ares_flag;
}
#endif

#ifdef CARESRESOLVER
vmIP cResolver::resolve_std(const char *host, vector<vmIP> *ips) {
    vmIP ip;
    ares_channel channel;
    int status;
    struct ares_options options;
    int optmask = 0;

    pthread_mutex_lock(&resolve_mutex);

    // Initialize the c-ares library
    status = ares_library_init(ARES_LIB_INIT_ALL);
    if (status != ARES_SUCCESS) {
        syslog(LOG_ERR, "ares_library_init failed: %s", ares_strerror(status));
        pthread_mutex_unlock(&resolve_mutex);
        return ip;
    }

    // Initialize a channel to the c-ares library
    status = ares_init_options(&channel, &options, optmask);
    if(status != ARES_SUCCESS) {
        syslog(LOG_ERR, "ares_init_options failed: %s", ares_strerror(status));
        ares_library_cleanup();
        pthread_mutex_unlock(&resolve_mutex);
        return ip;
    }

    // Start the DNS query
    auto data = std::make_tuple(ips, &ip, host);
    ares_gethostbyname(channel, host, ips ? AF_INET : AF_UNSPEC, resolve_callback, &data);
    int queries = 1;
    if (ips && VM_IPV6) {
        ares_gethostbyname(channel, host, AF_INET6, resolve_callback, &data);
        ++queries;
    }

    // Wait for the query to complete
    while (ares_flag < queries) {
        struct timeval *tvp, tv;
        fd_set read_fds, write_fds;
        int nfds;

        FD_ZERO(&read_fds);
        FD_ZERO(&write_fds);
        nfds = ares_fds(channel, &read_fds, &write_fds);
        if (nfds == 0)
            break;

        tvp = ares_timeout(channel, NULL, &tv);
        select(nfds, &read_fds, &write_fds, NULL, tvp);

        ares_process(channel, &read_fds, &write_fds);
    }

    // Clean up the c-ares library
    ares_destroy(channel);
    ares_library_cleanup();

    if (ips && ips->size() > 1) {
        sort_ips_by_type(ips);
        ip = (*ips)[0];
    }
    
    ares_flag = 0;
    pthread_mutex_unlock(&resolve_mutex);

    return ip;
}
#endif


vmIP cResolver::resolve(const char *host, vector<vmIP> *ips, unsigned timeout, eTypeResolve typeResolve, unsigned negativeTimeout, std::string *scope) {
	vmIP ip;
	if(scope) {
		scope->clear();
	}
	if(host && (strchr(host, '%') || host[0] == '[')) {
		std::string parsed_scope;
		if(str_2_vmIP_scope(host, &ip, &parsed_scope)) {
			if(scope) {
				*scope = parsed_scope;
			}
			if(ips) {
				ips->push_back(ip);
			}
			return(ip);
		}
		return(ip);
	}
	if(ip_is_valid(host)) {
		ip.setFromString(host);
		if(ips) {
			ips->push_back(ip);
		}
		return(ip);
	}
	if(!strcasecmp(host, "localhost")) {
		ip.setFromString("127.0.0.1");
		if(ips) {
			ips->clear();
			ips->push_back(ip);
			if(useIPv6) {
				vmIP ipv6;
				ipv6.setFromString("::1");
				ips->push_back(ipv6);
			}
		}
		return(ip);
	}
	if(use_lock) {
		lock();
	}
	time_t now = time(NULL);
	map<string, sIP_time>::iterator iter_find = res_table.find(host);
	if(iter_find != res_table.end() &&
	   (iter_find->second.timeout == UINT_MAX ||
	    iter_find->second.at + (time_t)iter_find->second.timeout > now) &&
	   (!ips || iter_find->second.all_ips) &&
	   iter_find->second.ips.size()) {
		ip = iter_find->second.ips[0];
		if(ips) {
			*ips = iter_find->second.ips;
		}
		if(use_lock) {
			unlock();
		}
		return(ip);
	}
	if(negativeTimeout) {
		map<string, time_t>::iterator iter_negative = res_table_negative.find(host);
		if(iter_negative != res_table_negative.end() &&
		   iter_negative->second > now && iter_negative->second <= now + (time_t)negativeTimeout) {
			if(use_lock) {
				unlock();
			}
			return(ip);
		}
	}
	if(typeResolve == _typeResolve_default) {
		#if defined(__arm__)
			typeResolve = _typeResolve_system_host;
		#else
			typeResolve = _typeResolve_std;
		#endif
	}
	if(typeResolve == _typeResolve_std) {
		ip = resolve_std(host, ips);
	} else if(typeResolve == _typeResolve_system_host) {
		ip = resolve_by_system_host(host, ips);
	}
	now = time(NULL);
	if(ip.isSet()) {
		res_table[host].ips.clear();
		if(ips && ips->size()) {
			res_table[host].ips = *ips;
		} else {
			res_table[host].ips.push_back(ip);
		}
		res_table[host].at = now;
		res_table[host].timeout = timeout ? timeout : 120;
		res_table[host].all_ips = ips != NULL;
		res_table_negative.erase(host);
	} else if(negativeTimeout) {
		for(map<string, time_t>::iterator iter = res_table_negative.begin(); iter != res_table_negative.end();) {
			if(iter->second <= now || iter->second > now + (time_t)negativeTimeout) {
				res_table_negative.erase(iter++);
			} else {
				++iter;
			}
		}
		res_table_negative[host] = now + negativeTimeout;
	}
	if(use_lock) {
		unlock();
	}
	return(ip);
}

vmIP cResolver::resolve_n(const char *host, unsigned timeout, eTypeResolve typeResolve, std::string *scope) {
	extern cResolver resolver;
	return(resolver.resolve(host, NULL, timeout, typeResolve, 0, scope));
}

string cResolver::resolve_str(const char *host, unsigned timeout, eTypeResolve typeResolve) {
	extern cResolver resolver;
	vmIP ip = resolver.resolve(host, NULL, timeout, typeResolve);
	if(ip.isSet()) {
		return(ip.getString());
	}
	return("");
}

#ifndef CARESRESOLVER
vmIP cResolver::resolve_std(const char *host, vector<vmIP> *ips) {
	vmIP ip;
	struct addrinfo req, *res, *res_main;
	memset(&req, 0, sizeof(req));
	req.ai_family = AF_UNSPEC;
	req.ai_socktype = SOCK_STREAM;
	if(getaddrinfo(host, NULL, &req, &res) == 0) {
		res_main = res;
		while(res) {
			if(res->ai_family == AF_INET) {
				vmIP _ip;
				_ip.setIPv4(((sockaddr_in*)res->ai_addr)->sin_addr.s_addr, true);
				if(_ip.isSet()) {
					syslog(LOG_NOTICE, "getaddrinfo resolve host %s to IPV4 %s", host, _ip.getString().c_str());
					if (!ip.isSet()) {
						ip = _ip;
					}
					if (ips) {
						ips->push_back(_ip);
					} else {
						break;
					}
				}
			} 
			else if(VM_IPV6 && res->ai_family == AF_INET6) {
				vmIP _ip;
				_ip.setIPv6(((sockaddr_in6*)res->ai_addr)->sin6_addr, true);
				if(_ip.isSet()) {
					syslog(LOG_NOTICE, "getaddrinfo resolve host %s to IPV6 %s", host, _ip.getString().c_str());
					if (!ip.isSet()) {
						ip = _ip;
					}
					if (ips) {
						ips->push_back(_ip);
					} else {
						break;
					}
				}
			}
			res = res->ai_next;
		}
		freeaddrinfo(res_main);
	}
	if (ips && ips->size() > 1) {
		sort_ips_by_type(ips);
		ip = (*ips)[0];
	}
	return(ip);
}
#endif

vmIP cResolver::resolve_by_system_host(const char *host, vector<vmIP> *ips) {
	vmIP ip;
	const char *types[] = { "A", "AAAA" };
	for(unsigned type_index = 0; type_index < (VM_IPV6 ? 2u : 1u) && (ips || !ip.isSet()); type_index++) {
		string cmd = string("host -t ") + types[type_index] + " " + escapeShellArgument(host);
		int exit_code = -1;
		bool nxdomain = false;
		#if PREFER_VM_PEXEC
		SimpleBuffer out;
		if(vm_pexec(cmd.c_str(), &out, NULL, &exit_code) && out.size()) {
			nxdomain = strstr((char*)out, "(NXDOMAIN)") != NULL;
			vector<string> try_ip = split((char*)out, split(",|;|\t| |\n", '|'), true);
			bool okIP = false;
			for(unsigned i = 0; !okIP && i < try_ip.size(); i++) {
				vmIP _ip;
				if (_ip.setFromString(try_ip[i].c_str())) {
					syslog(LOG_NOTICE, "cmd host resolve host %s to %s", host, _ip.getString().c_str());
					if (!ip.isSet()) {
						ip = _ip;
					}
					if (ips) {
						ips->push_back(_ip);
					} else {
						okIP = true;
					}
				}
			}
		}
		#else
		FILE *cmd_pipe = popen((cmd + " 2>/dev/null").c_str(), "r");
		if(cmd_pipe) {
			char bufRslt[512];
			bool okIP = false;
			while(!okIP && fgets(bufRslt, sizeof(bufRslt), cmd_pipe)) {
				if(strstr(bufRslt, "(NXDOMAIN)")) {
					nxdomain = true;
				}
				vector<string> try_ip = split(bufRslt, split(",|;|\t| |\n", '|'), true);
				for(unsigned i = 0; !okIP && i < try_ip.size(); i++) {
					vmIP _ip;
					if (_ip.setFromString(try_ip[i].c_str())) {
						syslog(LOG_NOTICE, "cmd host resolve host %s to %s", host, _ip.getString().c_str());
						if (!ip.isSet()) {
							ip = _ip;
						}
						if (ips) {
							ips->push_back(_ip);
						} else {
							okIP = true;
						}
					}
				}
			}
			int status = pclose(cmd_pipe);
			if(status != -1 && WIFEXITED(status)) {
				exit_code = WEXITSTATUS(status);
			}
		}
		#endif
		if(exit_code > 0 && nxdomain) {
			break;
		}
	}
	if (ips && ips->size() > 1) {
		sort_ips_by_type(ips);
		ip = (*ips)[0];
	}
	return(ip);
}

void cResolver::sort_ips_by_type(vector<vmIP> *ips) {
	vector<vmIP> ip_rslt;
	for(unsigned v6 = 0; v6 < 2; v6++) {
		for(unsigned i = 0; i < ips->size(); i++) {
			if((*ips)[i].is_v6() ? v6 : !v6) {
				ip_rslt.push_back((*ips)[i]);
			}
		}
	}
	*ips = ip_rslt;
}

std::vector<string> cResolver::resolve_allips_str(const char *host, unsigned timeout, eTypeResolve typeResolve) {
	std::vector<vmIP> vmips;
	resolve(host, &vmips, timeout, typeResolve);
	std::vector<string> ips;
	if (vmips.size()) {
		for (uint i = 0; i < vmips.size(); ++i) {
			ips.push_back(vmips[i].getString());
		}
	}
	return(ips);
}

cUtfConverter::cUtfConverter() {
	cnv_utf8 = NULL;
	init_ok = false;
	_sync_lock = 0;
	init();
	initMojibakeRevMap();
}

void cUtfConverter::initMojibakeRevMap() {
	static const int cp1252[32] = {
		0x20AC, 0x0081, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021,
		0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x008D, 0x017D, 0x008F,
		0x0090, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014,
		0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x009D, 0x017E, 0x0178
	};
	for(int byte = 0x80; byte <= 0xFF; byte++) {
		int codePoint = byte <= 0x9F ? cp1252[byte - 0x80] : byte;
		string utf8;
		if(codePoint < 0x800) {
			utf8 += (char)(0xC0 | (codePoint >> 6));
			utf8 += (char)(0x80 | (codePoint & 0x3F));
		} else {
			utf8 += (char)(0xE0 | (codePoint >> 12));
			utf8 += (char)(0x80 | ((codePoint >> 6) & 0x3F));
			utf8 += (char)(0x80 | (codePoint & 0x3F));
		}
		mojibakeRevMap[utf8] = string(1, (char)byte);
	}
}

string cUtfConverter::fixMojibakeUtf8(const char *str) {
	if(!str || !*str || is_ascii(str) || get_max_mb(str) < 0) {
		return(str ? str : "");
	}
	string rslt;
	const unsigned char *p = (const unsigned char*)str;
	while(*p) {
		int len = *p < 0x80 ? 1 :
			  (*p & 0xe0) == 0xc0 ? 2 :
			  (*p & 0xf0) == 0xe0 ? 3 :
			  (*p & 0xf8) == 0xf0 ? 4 : 1;
		if(len == 1) {
			rslt += (char)*p;
			p++;
		} else {
			map<string, string>::iterator iter = mojibakeRevMap.find(string((const char*)p, len));
			if(iter == mojibakeRevMap.end()) {
				return(str);
			}
			rslt += iter->second;
			p += len;
		}
	}
	if(is_ascii(rslt.c_str()) || get_max_mb(rslt.c_str()) < 0) {
		return(str);
	}
	return(rslt);
}

string cUtfConverter::toUpper(const char *str) {
	if(!str || !*str) {
		return(str ? str : "");
	}
	if(is_ascii(str) || !init_ok) {
		string rslt = str;
		for(size_t i = 0; i < rslt.length(); i++) {
			if((unsigned char)rslt[i] < 0x80) {
				rslt[i] = (char)toupper((unsigned char)rslt[i]);
			}
		}
		return(rslt);
	}
	string rslt = str;
	unsigned strLen = strlen(str);
	unsigned strUtfLimit = strLen * 2 + 10;
	UChar *strUtf = new FILE_LINE(0) UChar[strUtfLimit + 1];
	UErrorCode status = U_ZERO_ERROR;
	lock();
	int32_t utfLen = ucnv_toUChars(cnv_utf8, strUtf, strUtfLimit, str, -1, &status);
	unlock();
	if(status == U_ZERO_ERROR) {
		UChar *strUpper = new FILE_LINE(0) UChar[strUtfLimit + 1];
		int32_t upperLen = u_strToUpper(strUpper, strUtfLimit, strUtf, utfLen, "", &status);
		if(status == U_ZERO_ERROR) {
			unsigned strLimit = upperLen * 3 + 10;
			char *strUpperUtf8 = new FILE_LINE(0) char[strLimit + 1];
			lock();
			ucnv_fromUChars(cnv_utf8, strUpperUtf8, strLimit, strUpper, upperLen, &status);
			unlock();
			if(status == U_ZERO_ERROR) {
				rslt = strUpperUtf8;
			}
			delete [] strUpperUtf8;
		}
		delete [] strUpper;
	}
	delete [] strUtf;
	return(rslt);
}

cUtfConverter::~cUtfConverter() {
	term();
}

bool cUtfConverter::check(const char *str) {
	if(!str || !*str || is_ascii(str)) {
		return(true);
	}
	bool okUtf = false;
	if(init_ok) {
		unsigned strLen = strlen(str);
		unsigned strLimit = strLen * 2 + 10;
		unsigned strUtfLimit = strLen * 2 + 10;
		UChar *strUtf = new FILE_LINE(0) UChar[strUtfLimit + 1];
		UErrorCode status = U_ZERO_ERROR;
		lock();
		ucnv_toUChars(cnv_utf8, strUtf, strUtfLimit, str, -1, &status);
		unlock();
		if(status == U_ZERO_ERROR) {
			char *str_check = new FILE_LINE(0) char[strLimit + 1];
			lock();
			ucnv_fromUChars(cnv_utf8, str_check, strLimit, strUtf, -1, &status);
			unlock();
			if(status == U_ZERO_ERROR && !strcmp(str, str_check)) {
				okUtf = true;
			}
			delete [] str_check;
		}
		delete [] strUtf;
	}
	return(okUtf);
}


bool cUtfConverter::check2(const char *str) {
	if(!str || !*str || is_ascii(str)) {
		return(true);
	}
	UErrorCode status = U_ZERO_ERROR;
	u_strFromUTF8(NULL, 0, NULL, str, -1, &status);
	return(status == U_BUFFER_OVERFLOW_ERROR);
}

string cUtfConverter::reverse(const char *str) {
	if(!str || !*str) {
		return("");
	}
	int length = strlen(str);
	string rslt;
	rslt.reserve(length);
	int i = length;
	while(i > 0) {
		int start = i - 1;
		while(start > 0 && ((unsigned char)str[start] & 0xc0) == 0x80) {
			start--;
		}
		rslt.append(str + start, i - start);
		i = start;
	}
	return(rslt);
}

bool cUtfConverter::is_ascii(const char *str) {
	if(!str) {
		return(true);
	}
	while(*str) {
		if((unsigned)*str > 127) {
			return(false);
		}
		++str;
	}
	return(true);
}

string cUtfConverter::remove_no_ascii(const char *str, const char subst) {
	if(!str || !*str) {
		return("");
	}
	string rslt;
	while(*str) {
		rslt += (unsigned)*str > 127 ? subst : *str;
		++str;
	}
	return(rslt);
}

void cUtfConverter::_remove_no_ascii(const char *str, const char subst) {
	if(!str) {
		return;
	}
	while(*str) {
		if((unsigned)*str > 127) {
			*(char*)str = subst;
		}
		++str;
	}
}

int cUtfConverter::get_max_mb(const char *str) {
	unsigned max_mb = 0;
	unsigned char *p = (unsigned char *)str;
	while(*p) {
	       if(*p < 0x80) {
			// 1 byte (ASCII)
			if(max_mb < 1) max_mb = 1;
			p++;
		} else if((*p & 0xe0) == 0xc0) {
			// 2 bytes
			if((*(p + 1) & 0xc0) != 0x80) return(-1);
			if(max_mb < 2) max_mb = 2;
			p += 2;
		} else if ((*p & 0xf0) == 0xe0) {
			// 3 bytes
			if((*(p + 1) & 0xc0) != 0x80 || 
			   (*(p + 2) & 0xc0) != 0x80) return (-1);
			if(max_mb < 3) max_mb = 3;
			p += 3;
		} else if ((*p & 0xf8) == 0xf0) {
			// 4 bytes
			if((*(p + 1) & 0xc0) != 0x80 || 
			   (*(p + 2) & 0xc0) != 0x80 ||
			   (*(p + 3) & 0xc0) != 0x80) return (-1);
			if(max_mb < 4) max_mb = 4;
			p += 4;
		} else {
			// Invalid UTF-8 sequence
			return(-1);
		}
	}
	return(max_mb);
}

void cUtfConverter::_replace_exceeding_utf8_mb(const char *str, unsigned max_mb, const char subst) {
	unsigned char *p = (unsigned char *)str;
	unsigned char *output = p;
	while(*p) {
		if(*p < 0x80) {
			// 1 byte (ASCII)
			if(max_mb < 1) {
				*output++ = subst;
			} else {
				*output++ = *p;
			}
			p++;
		} else if((*p & 0xe0) == 0xc0) {
			// 2 bytes
			if((*(p + 1) & 0xc0) != 0x80) {
				*output++ = subst;
				p++;
			} else if(max_mb < 2) {
				*output++ = subst;
				p += 2;
			} else {
				*output++ = *p;
				*output++ = *(p + 1);
				p += 2;
			}
		} else if ((*p & 0xf0) == 0xe0) {
			// 3 bytes
			if((*(p + 1) & 0xc0) != 0x80 ||
			   (*(p + 2) & 0xc0) != 0x80) {
				*output++ = subst;
				p++;
			} else if(max_mb < 3) {
				*output++ = subst;
				p += 3;
			} else {
				*output++ = *p;
				*output++ = *(p + 1);
				*output++ = *(p + 2);
				p += 3;
			}
		} else if ((*p & 0xf8) == 0xf0) {
			// 4 bytes
			if((*(p + 1) & 0xc0) != 0x80 ||
			   (*(p + 2) & 0xc0) != 0x80 ||
			   (*(p + 3) & 0xc0) != 0x80) {
				*output++ = subst;
				p++;
			} else if(max_mb < 4) {
				*output++ = subst;
				p += 4;
			} else {
				*output++ = *p;
				*output++ = *(p + 1);
				*output++ = *(p + 2);
				*output++ = *(p + 3);
				p += 4;
			}
		} else {
			*output++ = '_';
			p++;
		}
	}
	*output = '\0';
}

string cUtfConverter::replace_exceeding_utf8_mb(const char *str, unsigned max_mb, const char subst) {
	if(!str || !*str) {
		return("");
	}
	char *str_new = new FILE_LINE(0) char[strlen(str) + 1];
	strcpy(str_new, str);
	_replace_exceeding_utf8_mb(str_new, max_mb, subst);
	string str_rslt = str_new;
	delete [] str_new;
	return(str_rslt);
}

bool cUtfConverter::init() {
	UErrorCode status = U_ZERO_ERROR;
	cnv_utf8 = ucnv_open("utf-8", &status);
	if(status == U_ZERO_ERROR) {
		init_ok = true;
	} else {
		if(cnv_utf8) {
			ucnv_close(cnv_utf8);
		}
	}
	return(init_ok);
}

void cUtfConverter::term() {
	if(cnv_utf8) {
		ucnv_close(cnv_utf8);
	}
	init_ok = false;
}


#if CLOUD_ROUTER_CLIENT
#define DB_CALLS_MAX_CALLS_DEFAULT 1000000
#elif CLOUD_ROUTER_SERVER
#define DB_CALLS_MAX_CALLS_DEFAULT 100000
#else
#define DB_CALLS_MAX_CALLS_DEFAULT 100000
#endif
#define DB_CALLS_MAX_AGE_CALLS_DEFAULT ((4*60+10)*60)

cDbCalls::cDbCalls(unsigned max_calls, unsigned max_age_calls) {
	this->max_calls = max_calls ? max_calls : DB_CALLS_MAX_CALLS_DEFAULT;
	this->max_age_calls = max_age_calls ? max_age_calls : DB_CALLS_MAX_AGE_CALLS_DEFAULT;
	_sync = 0;
}

void cDbCalls::push(const char *callid, u_int64_t calldate, int32_t sensor_id, bool exists_rtp) {
	sDbCall dbCall;
	dbCall.id = 0;
	dbCall.callid = callid;
	dbCall.calldate = calldate;
	dbCall.sensor_id = sensor_id;
	dbCall.exists_rtp = exists_rtp;
	push(&dbCall);
}

void cDbCalls::push(sDbCall *dbCall) {
	calls_queue.push(*dbCall);
	calls_map[dbCall->callid] = *dbCall;
}

void cDbCalls::pop() {
	u_int64_t time_s = getTimeS_rdtsc();
	while(!calls_queue.empty() &&
	      (calls_queue.size() > max_calls ||
	       calls_queue.front().calldate / 1000000ull + max_age_calls < time_s)) {
		sDbCall call = calls_queue.front();
		calls_queue.pop();
		map<string, sDbCallInfo>::iterator iter = calls_map.find(call.callid);
		if(iter != calls_map.end() && iter->second.id == call.id && iter->second == call) {
			/*
			cout << "pop callid " << call.callid << endl;
			*/
			calls_map.erase(iter);
		}
	}
}

bool cDbCalls::exists(const char *callid, sDbCallInfo *db_call_info) {
	bool rslt = false;
	map<string, sDbCallInfo>::iterator iter = calls_map.find(callid);
	if(iter != calls_map.end()) {
		rslt = true;
		if(db_call_info) {
			*db_call_info = iter->second;
		}
	}
	return(rslt);
}


string cNormReftabs::sip_response(string value, sParams *params, bool cmp_log) {
	if(cmp_log) cout << value << " / ";
	//
	if(value.length() > 5 && 
	   isdigit(value[0]) && isdigit(value[1]) && isdigit(value[2]) &&
	   value[3] == ' ' && value[4] == '(') {
		value = value.substr(0, 4) + value.substr(5);
		rtrim(value, ")");
	}
	//
	rtrim(value, "-_");
	//
	string rslt;
	if(value.length() > 5 && 
	   (value[0] == '4' || value[0] == '5') && isdigit(value[1]) && isdigit(value[2]) &&
	   value[3] == ' ' &&
	   !strncasecmp(value.c_str() + 4, "No target nodes for callid", 26)) {
		rslt = value.substr(0, 3) +  " No target nodes for callid";
	} else 
	if(value.length() > 5 && 
	   (value[0] == '4' || value[0] == '5') && isdigit(value[1]) && isdigit(value[2]) &&
	   value[3] == ' ' &&
	   !strncasecmp(value.c_str() + 4, "No target for callid", 20)) {
		rslt = value.substr(0, 3) +  " No target for callid";
	} else
	if(value.length() > 5 && 
	   value[0] == '4' && isdigit(value[1]) && isdigit(value[2]) &&
	   value[3] == ' ' &&
	   !strncasecmp(value.c_str() + 4, "Bad syntax", 10)) {
		rslt = value.substr(0, 3) +  " Bad syntax";
	} else
	if(value.length() > 5 && 
	   value[0] == '4' && isdigit(value[1]) && isdigit(value[2]) &&
	   value[3] == ' ' &&
	   !strncasecmp(value.c_str() + 4, "Content Length is Incorrect", 27)) {
		rslt = value.substr(0, 3) +  " Content Length is Incorrect";
	}
	if(!rslt.empty()) {
		if(cmp_log) cout << rslt << endl;
		trim(rslt);
		return(rslt);
	}
	//
	vector<sStringDelim> sd;
	split_string_with_delim(value, " ()", &sd);
	unsigned c = sd.size();
	bool x = false;
	for(unsigned i = 2; i < c; i++) {
		if(is_telnum(sd[i].str)) {
			if(params && params->number_max_length) {
				char border = 0;
				if(sd[i].str[0] == '"') {
					border = sd[i].str[0];
				}
				if(sd[i].str.length() - (border ? 2 : 0) > params->number_max_length) {
					if(border) {
						sd[i].str = border + sd[i].str.substr(1, params->number_max_length) + "..." + border;
						x = true;
					} else {
						sd[i].str = sd[i].str.substr(0, params->number_max_length) + "...";
						x = true;
					}
				}
			} else {
				sd[i].str = "";
				x = true;
			}
		} else if(is_sip_uri(sd[i].str)) {
			sd[i].str = "";
			x = true;
		} else if(is_ip(sd[i].str)) {
			sd[i].str = "IP";
			x = true;
		} else if(is_ip_port(sd[i].str)) {
			sd[i].str = "IP:port";
			x = true;
		}
	}
	if(x) {
		value = join_string_with_delim(&sd);
	}
	//
	rtrim(value, " -_:?");
	trim(value);
	if(cmp_log) cout << value << endl;
	return(value);
}

string cNormReftabs::reason(string value, bool cmp_log) {
	if(cmp_log) cout << value << " / ";
	vector<sStringDelim> sd;
	split_string_with_delim(value, " ;()", &sd);
	unsigned c = sd.size();
	bool x = false;
	for(unsigned i = 0; i < c; i++) {
		if(is_reason_tag(sd[i].str)) {
			sd[i].str = "";
			x = true;
		}
	}
	if(x) {
		value = join_string_with_delim(&sd);
	}
	rtrim(value, " -_:?");
	trim(value);
	if(cmp_log) cout << value << endl;
	return(value);
}

string cNormReftabs::ua(string value, bool cmp_log) {
	//value = "MidstreamRidge123|4347!00|20220504-166077/";
	//value = "MidstreamRidge 20220504-166077-4554455-2454454-sdgsdgg-245";
	//value = "CornwallHillEstate|356-b|20230119-17777/";
	//value = "ENSR3.0.100.3-IS2-RMRG31-RG6102-CPI1-CPO11945";
	//value = "Grandstream HT814 1.0.1-04-DF-C1-45-7D";
	//value = "Yealink SIP-T26P 6.60.23.16 00:15:65:16:ea:60";
	//value = "ENSR2.5.47.18-IS1-RMRG2551-RG8290-CPO10004";
	//value = "PolycomVVX-VVX_250-UA/5.8.2.4732_64167feecc76";
	if(!is_ok_ua(value)) return("");
	if(cmp_log) cout << value << " / ";
	//
	const char *pos_rmr = strrstr(value.c_str(), "RMR");
	if(pos_rmr) {
		string rmr = pos_rmr + 3;
		if(check_string(rmr, true, true, false, "-")) {
			value = value.substr(0, pos_rmr - value.c_str());
			rtrim(value, " -");
		}
	}
	//
	unsigned l = value.length();
	while(l > 0 && (isdigit(value[l - 1]) || isalpha(value[l - 1]) || strchr("-_@", value[l - 1]))) --l;
	if(l > 0) {
		bool ok_sep = false;
		if(strchr(" .,;/()", value[l - 1])) {
			ok_sep = true;
			--l;
		} else if(l > 1 && value[l - 1] == '.' && isdigit(value[l - 2]) && isdigit(value[l])) {
			unsigned l2 = l;
			while(l2 < value.length() && isdigit(value[l2])) ++l2;
			if(l2 - l < 5) {
				l = l2;
				ok_sep = true;
			}
		}
		if(ok_sep) {
			unsigned match_length = value.length() - l;
			if(match_length >= 14) {
				value = value.substr(0, l);
				rtrim(value);
			}
		}
	}
	//
	size_t pos;
	if((pos = value.find('|')) != string::npos && pos > 0) {
		l = value.length() - 1;
		bool existsSep = false;
		while(l > pos && (isdigit(value[l - 1]) || strchr("-|/", value[l - 1]))) {
			if(value[l - 1] == '|') existsSep = true;
			--l;
		}
		if(existsSep) {
			if(l > 0) {
				while(l < value.length() && value[l - 1] != '|') ++l;
			}
			if(l > 0 && value[l - 1] == '|' && l < value.length()) {
				--l;
				unsigned match_length = value.length() - l;
				if(match_length >= 10) {
					value = value.substr(0, l);
					while(value.length() && value[value.length() - 1] == ' ') {
						value = value.substr(0, value.length() - 1);
						while(value.length() && value[value.length() - 1] == ' ') {
							value = value.substr(0, value.length() - 1);
						}
					}
				}
			}
		}
	}
	//
	vector<sStringDelim> sd;
	split_string_with_delim(value, " ()", &sd);
	unsigned c = sd.size();
	bool x = false;
	if(c >= 3 && 
	   (!strcasecmp(sd[c - 2].str.c_str(), "build") || 
	    !strcasecmp(sd[c - 2].str.c_str(), "stamp") || 
	    !strcasecmp(sd[c - 2].str.c_str(), "tag"))) {
		sd.erase(sd.begin() + c - 1);
		sd.erase(sd.begin() + c - 2);
		x = true;
		c = sd.size();
	}
	for(unsigned i = 1; i < c; i++) {
		if((sd[i].str.length() >= 20 && check_string(sd[i].str, true, true, false, "@_-.:")) ||
		   is_mac(sd[i].str) ||
		   is_mac_with_prefix(sd[i].str) ||
		   is_ip(sd[i].str) ||
		   is_ip_port(sd[i].str) ||
		   is_sn(sd[i].str)) {
			sd[i].str = "";
			x = true;
		}
	}
	if(x) {
		value = join_string_with_delim(&sd);
	}
	rtrim(value, " -_:?");
	trim(value);
	if(cmp_log) cout << value << endl;
	return(value);
}

bool cNormReftabs::is_ok_ua(string &/*ua*/) {
	return(true);
	//return(ua.length() > 10 && isalpha(ua[0]));
}

void cNormReftabs::split_string_with_delim(string &str, const char *delims, vector<sStringDelim> *string_delim) {
	unsigned len = str.length();
	unsigned pos_begin = 0;
	for(unsigned i = 0; i < len; i++) {
		const char ch = str[i];
		if(strchr(delims, ch)) {
			unsigned pos_end = i - 1;
			string delim;
			delim += ch;
			while(i < len - 1 && strchr(delims, str[i + 1])) {
				delim += str[i + 1];
				++i;
			}
			string_delim->push_back(sStringDelim(str.substr(pos_begin, pos_end - pos_begin + 1).c_str(), delim.c_str()));
			pos_begin = i + 1;
		}
	}
	if(pos_begin < len) {
		string_delim->push_back(sStringDelim(str.substr(pos_begin).c_str(), NULL));
	}
}

string cNormReftabs::join_string_with_delim(vector<sStringDelim> *string_delim) {
	string rslt;
	unsigned c = string_delim->size();
	vector<string> delims;
	string lastDelim;
	for(unsigned i = 0; i < c; i++) {
		if(!(*string_delim)[i].str.empty()) {
			if(delims.size() && !rslt.empty()) {
				rslt += delims[delims.size() - 1];
				lastDelim = delims[delims.size() - 1];
			}
			delims.clear();
			rslt += (*string_delim)[i].str;
		}
		if(!(*string_delim)[i].delim.empty()) {
			delims.push_back((*string_delim)[i].delim);
		}
	}
	if(delims.size() && !rslt.empty() &&
	   (!(*string_delim)[c - 1].str.empty() ||
	    (!lastDelim.empty() && lastDelim[lastDelim.length() - 1] == '(' && delims[delims.size() - 1] == ")"))) {
		rslt += delims[delims.size() - 1];
	}
	return(rslt);
}

bool cNormReftabs::is_telnum(string v) {
	unsigned l = v.length();
	const char *enable_chars = "+*#";
	if(l >= 8 && v[0] == '"' && v[l - 1] == '"') {
		string v2 = v.substr(1, l - 2);
		return(check_string(v2, false, true, false, enable_chars));
	} else if(l >= 6) {
		return(check_string(v, false, true, false, enable_chars));
	}
	return(false);
}

bool cNormReftabs::is_sip_uri(string &v) {
	if(strncmp(v.c_str(), "sip:", 4)) {
		return(false);
	}
	if(v.length() >= 20 && check_string(v, true, true, false, "@_-.:")) {
		return(true);
	}
	return(false);
}

bool cNormReftabs::is_reason_tag(string &v) {
	if(v.length() >= 20) {
		bool check1 = v.find('-') != string::npos;
		bool check2 = v.find('.') != string::npos;
		if((check1 || check2) &&
		   check_string(v, true, true, false, check1 ? "-" : ".")) {
			return(true);
		}
	}
	return(false);
}

bool cNormReftabs::is_mac(string &v) {
	unsigned l = v.length();
	if(l == 12 && check_string(v, false, true, true, NULL) && check_exists(v, false, true, false, NULL)) {
		return(true);
	} else if(l == 17 && check_string(v, false, true, true, ":")) {
		for(unsigned i = 0; i < l; i++) {
			if(((i + 1) % 3) ? v[i] == ':' : v[i] != ':') {
				return(false);
			}
		}
		return(true);
	}
	return(false);
}

bool cNormReftabs::is_mac_with_prefix(string &v) {
	unsigned l = v.length();
	unsigned p = 0;
	while(p < l && (isalpha(v[p]) || strchr("-_/", v[p]))) ++p;
	if(p <= 4) {
		string v2 = v.substr(p);
		return(is_mac(v2));
	}
	return(false);
}

bool cNormReftabs::is_ip(string &v) {
	vmIP ip;
	return(ip.setFromString(v.c_str()));
}

bool cNormReftabs::is_ip_port(string &v) {
	vmIPport ip;
	return(ip.setFromString(v.c_str()));
}

bool cNormReftabs::is_sn(string &v) {
	return(!strncasecmp(v.c_str(), "sn", 2) && strchr("/-", v[2]) && check_string(v.c_str() + 3, true, true));
}

bool cNormReftabs::check_string(const char *v, bool alpha, bool digit, bool hexalpha, const char *other) {
	unsigned l = strlen(v);
	for(unsigned i = 0; i < l; i++) {
		if(!((digit && isdigit(v[i])) ||
		     (alpha && isalpha(v[i])) ||
		     (hexalpha && toupper(v[i]) >= 'A' && toupper(v[i]) <= 'F') ||
		     (other && strchr(other, v[i])))) {
			return(false);
		}
	}
	return(true);
}

bool cNormReftabs::check_string(string &v, bool alpha, bool digit, bool hexalpha, const char *other) {
	unsigned l = v.length();
	for(unsigned i = 0; i < l; i++) {
		if(!((digit && isdigit(v[i])) ||
		     (alpha && isalpha(v[i])) ||
		     (hexalpha && toupper(v[i]) >= 'A' && toupper(v[i]) <= 'F') ||
		     (other && strchr(other, v[i])))) {
			return(false);
		}
	}
	return(true);
}

bool cNormReftabs::check_exists(string &v, bool alpha, bool digit, bool hexalpha, const char *other) {
	unsigned l = v.length();
	for(unsigned i = 0; i < l; i++) {
		if((digit && isdigit(v[i])) ||
		   (alpha && isalpha(v[i])) ||
		   (hexalpha && toupper(v[i]) >= 'A' && toupper(v[i]) <= 'F') ||
		   (other && strchr(other, v[i]))) {
			return(true);
		}
	}
	return(false);
}

void cNormReftabs::ltrim(string &v, const char *trim_chars) {
	unsigned l = v.length();
	unsigned t = 0;
	while(t < l && strchr(trim_chars, v[t])) ++t;
	if(t) {
		v = v.substr(t);
	}
}

void cNormReftabs::rtrim(string &v, const char *trim_chars) {
	unsigned l = v.length();
	unsigned t = 0;
	while(t < l && strchr(trim_chars, v[l - t - 1])) ++t;
	if(t) {
		v = v.substr(0, l - t);
	}
}


string get_backtrace(bool resolve_lines) {
	void *buffer[100];
	int nptrs = backtrace(buffer, sizeof(buffer) / sizeof(buffer[0]));
	if(!resolve_lines) {
		char **symbols = backtrace_symbols(buffer, nptrs);
		if(symbols == NULL) {
			return("backtrace_symbols() failed");
		}
		string result;
		for(int i = 0; i < nptrs; i++) {
			result += symbols[i];
			result += "\n";
		}
		free(symbols);
		return(result);
	}
	static volatile int cache_lock = 0;
	static map<void*, string> bt_cache;
	vector<int> missing;
	__SYNC_LOCK(cache_lock);
	for(int i = 0; i < nptrs; i++) {
		if(bt_cache.find(buffer[i]) == bt_cache.end()) {
			missing.push_back(i);
		}
	}
	__SYNC_UNLOCK(cache_lock);
	if(!missing.empty()) {
		vector<void*> miss_addrs(missing.size());
		for(size_t k = 0; k < missing.size(); k++) {
			miss_addrs[k] = buffer[missing[k]];
		}
		char **symbols = backtrace_symbols(&miss_addrs[0], miss_addrs.size());
		if(symbols != NULL) {
			map<string, vector<int> > by_module;
			vector<unsigned long> offsets(missing.size(), 0);
			vector<string> resolved(missing.size());
			vector<string> raw(missing.size());
			for(size_t k = 0; k < missing.size(); k++) {
				raw[k] = symbols[k];
				Dl_info info;
				if(dladdr(miss_addrs[k], &info) && info.dli_fname) {
					offsets[k] = (unsigned long)miss_addrs[k] - (unsigned long)info.dli_fbase;
					by_module[info.dli_fname].push_back(k);
				}
			}
			free(symbols);
			for(map<string, vector<int> >::iterator it = by_module.begin(); it != by_module.end(); ++it) {
				if(it->first.find("libc.so") != string::npos ||
				   it->first.find("libasan") != string::npos ||
				   it->first.find("libstdc++") != string::npos ||
				   it->first.find("libpthread") != string::npos ||
				   it->first.find("ld-linux") != string::npos) {
					continue;
				}
				string cmd = "addr2line -f -C -i -e \"" + it->first + "\"";
				for(size_t k = 0; k < it->second.size(); k++) {
					char b[32];
					snprintf(b, sizeof(b), " 0x%lx", offsets[it->second[k]]);
					cmd += b;
				}
				cmd += " 2>/dev/null";
				FILE *pf = popen(cmd.c_str(), "r");
				if(!pf) continue;
				for(size_t k = 0; k < it->second.size(); k++) {
					char fn[1024] = {0}, fl[1024] = {0};
					if(!fgets(fn, sizeof(fn), pf)) break;
					if(!fgets(fl, sizeof(fl), pf)) break;
					size_t l;
					l = strlen(fn);
					while(l && (fn[l-1] == '\n' || fn[l-1] == '\r')) fn[--l] = 0;
					l = strlen(fl);
					while(l && (fl[l-1] == '\n' || fl[l-1] == '\r')) fl[--l] = 0;
					if(fl[0] && strcmp(fl, "??:0") != 0 && strcmp(fl, "??:?") != 0) {
						resolved[it->second[k]] = string(" ") + fn + " at " + fl;
					}
				}
				pclose(pf);
			}
			__SYNC_LOCK(cache_lock);
			for(size_t k = 0; k < missing.size(); k++) {
				bt_cache[miss_addrs[k]] = raw[k] + resolved[k];
			}
			__SYNC_UNLOCK(cache_lock);
		}
	}
	string result;
	__SYNC_LOCK(cache_lock);
	for(int i = 0; i < nptrs; i++) {
		map<void*, string>::iterator it = bt_cache.find(buffer[i]);
		if(it != bt_cache.end()) {
			result += it->second;
		} else {
			char b[64];
			snprintf(b, sizeof(b), "[unresolved %p]", buffer[i]);
			result += b;
		}
		result += "\n";
	}
	__SYNC_UNLOCK(cache_lock);
	return(result);
}
