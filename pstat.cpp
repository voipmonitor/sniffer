#include <stdlib.h> 
#include <sys/types.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <fstream>
#include <algorithm>
#include <errno.h>

#include "voipmonitor.h"
#include "pstat.h"


using namespace std;

extern bool opt_interrupts_counters;
bool pstat_quietly_errors = false;
static __thread set<int> *pstat_collect_tids = NULL;


bool pstat_get_data(const int tid, pstat_data* result) {
	if(tid > 0 && pstat_collect_tids) {
		pstat_collect_tids->insert(tid);
	}
	char stat_filepath[100]; 
	//snprintf(stat_filepath, sizeof(stat_filepath), "/proc/%u/stat", tid);
	
	if(tid) {
		snprintf(stat_filepath, sizeof(stat_filepath), "/proc/%u/task/%u/stat", getpid(), tid);
	} else {
		snprintf(stat_filepath, sizeof(stat_filepath), "/proc/%u/stat", getpid());
	}
	
	FILE *fpstat = fopen(stat_filepath, "r");
	if(fpstat == NULL) {
		#ifndef FREEBSD
		if(!pstat_quietly_errors && errno != ENOENT) {
			perror("pstat fopen error (/proc/[pid]/task/[taskid]/stat) ");
		}
		#endif
		return(false);
	}
	FILE *fstat = fopen("/proc/stat", "r");
	if(fstat == NULL) {
		#ifndef FREEBSD
		if(!pstat_quietly_errors && errno != ENOENT) {
			perror("pstat fopen error (/proc/stat) ");
		}
		#endif
		fclose(fpstat);
		return(false);
	}
	memset(result, 0, sizeof(pstat_data));
	long long int rss = 0;
	if(fscanf(fpstat,
		  "%*d %*s %c %*d %*d %*d %*d %*d %*u %*u %*u %*u %*u %llu"
		  "%llu %lld %lld %*d %*d %*d %*d %*u %llu %lld",
			&result->state,
			&result->utime_ticks, &result->stime_ticks,
			&result->cutime_ticks, &result->cstime_ticks, &result->vsize,
			&rss) == EOF) {
		fclose(fpstat);
		fclose(fstat);
		return(false);
	}
	fclose(fpstat);
	result->rss = rss * getpagesize();
	unsigned long long int usertime, nicetime, systemtime, idletime;
	unsigned long long int ioWait, irq, softIrq, steal, guest, guestnice;
	if(fscanf(fstat, 
		  "cpu  %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu",
			&usertime, &nicetime, &systemtime, &idletime, 
			&ioWait, &irq, &softIrq, &steal, &guest, &guestnice) == EOF) {
		fclose(fstat);
		return(false);
	}
	fclose(fstat);
	unsigned long long int idlealltime = idletime + ioWait;
	unsigned long long int systemalltime = systemtime + irq + softIrq;
	unsigned long long int virtalltime = guest + guestnice;
	unsigned long long int totaltime = usertime + nicetime + systemalltime + idlealltime + steal + virtalltime;
	result->cpu_total_time = totaltime;
	return(true);
}

bool pstat_get_data_pid(const int pid, pstat_data* result, char *comm, unsigned comm_size) {
	char stat_filepath[100];
	snprintf(stat_filepath, sizeof(stat_filepath), "/proc/%u/stat", pid);
	FILE *fpstat = fopen(stat_filepath, "r");
	if(fpstat == NULL) {
		#ifndef FREEBSD
		if(!pstat_quietly_errors && errno != ENOENT) {
			perror("pstat fopen error (/proc/[pid]/stat) ");
		}
		#endif
		return(false);
	}
	char line[4096];
	if(!fgets(line, sizeof(line), fpstat)) {
		fclose(fpstat);
		return(false);
	}
	fclose(fpstat);
	char *comm_begin = strchr(line, '(');
	char *comm_end = strrchr(line, ')');
	if(!comm_begin || !comm_end || comm_end < comm_begin) {
		return(false);
	}
	if(comm && comm_size) {
		unsigned comm_length = comm_end - comm_begin - 1;
		if(comm_length > comm_size - 1) {
			comm_length = comm_size - 1;
		}
		memcpy(comm, comm_begin + 1, comm_length);
		comm[comm_length] = 0;
	}
	memset(result, 0, sizeof(pstat_data));
	long long int rss = 0;
	if(sscanf(comm_end + 1,
		  " %c %*d %*d %*d %*d %*d %*u %*u %*u %*u %*u %llu"
		  "%llu %lld %lld %*d %*d %*d %*d %*u %llu %lld",
			&result->state,
			&result->utime_ticks, &result->stime_ticks,
			&result->cutime_ticks, &result->cstime_ticks, &result->vsize,
			&rss) < 3) {
		return(false);
	}
	result->rss = rss * getpagesize();
	return(true);
}

unsigned long long int pstat_get_total_cpu_time() {
	FILE *fstat = fopen("/proc/stat", "r");
	if(fstat == NULL) {
		#ifndef FREEBSD
		if(!pstat_quietly_errors && errno != ENOENT) {
			perror("pstat fopen error (/proc/stat) ");
		}
		#endif
		return(0);
	}
	unsigned long long int usertime, nicetime, systemtime, idletime;
	unsigned long long int ioWait, irq, softIrq, steal, guest, guestnice;
	if(fscanf(fstat,
		  "cpu  %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu",
			&usertime, &nicetime, &systemtime, &idletime,
			&ioWait, &irq, &softIrq, &steal, &guest, &guestnice) == EOF) {
		fclose(fstat);
		return(0);
	}
	fclose(fstat);
	unsigned long long int idlealltime = idletime + ioWait;
	unsigned long long int systemalltime = systemtime + irq + softIrq;
	unsigned long long int virtalltime = guest + guestnice;
	return(usertime + nicetime + systemalltime + idlealltime + steal + virtalltime);
}

bool pstat_get_cpu_times(cpu_times_data* result) {
	FILE *fstat = fopen("/proc/stat", "r");
	if(fstat == NULL) {
		#ifndef FREEBSD
		if(!pstat_quietly_errors && errno != ENOENT) {
			perror("pstat fopen error (/proc/stat) ");
		}
		#endif
		return(false);
	}
	unsigned long long int usertime, nicetime, systemtime, idletime;
	unsigned long long int ioWait, irq, softIrq, steal, guest, guestnice;
	if(fscanf(fstat,
		  "cpu  %llu %llu %llu %llu %llu %llu %llu %llu %llu %llu",
			&usertime, &nicetime, &systemtime, &idletime,
			&ioWait, &irq, &softIrq, &steal, &guest, &guestnice) == EOF) {
		fclose(fstat);
		return(false);
	}
	fclose(fstat);
	result->user = usertime + nicetime;
	result->system = systemtime + irq + softIrq;
	result->idle = idletime;
	result->iowait = ioWait;
	result->total = usertime + nicetime + systemtime + irq + softIrq + idletime + ioWait + steal;
	return(true);
}

bool context_switches_get_data(const int tid, context_switches_data* result) {
	char filepath[100]; 
	snprintf(filepath, sizeof(filepath), "/proc/%u/task/%u/status", getpid(), tid);
	
	FILE *fp = fopen(filepath, "r");
	if(fp == NULL) {
		#ifndef FREEBSD
		if(!pstat_quietly_errors && errno != ENOENT) {
			perror("fopen error (/proc/[pid]/task/[taskid]/satus) ");
		}
		#endif
		return(false);
	}
	char line[256];
	while(fgets(line, sizeof(line), fp)) {
		if(strstr(line, "voluntary_ctxt_switches:")) {
			const char *sep = strchr(line, ':');
			if(sep) {
				++sep;
				while(*sep == ' ' || *sep == '\t') {
					++sep;
				}
				if(isdigit(*sep)) {
					bool non = strstr(line, "nonvoluntary");
					if(non) {
						result->non_voluntary = atoll(sep);
					} else {
						result->voluntary = atoll(sep);
					}
				}
			}
		}
	}
	fclose(fp);
	return(true);
}

void pstat_calc_cpu_usage_pct(const pstat_data* cur_usage,
			      const pstat_data* last_usage,
			      double* ucpu_usage, double* scpu_usage) {
	const long unsigned int total_time_diff = cur_usage->cpu_total_time - last_usage->cpu_total_time;
	static int cpuCore = 0;
	if(cpuCore == 0) {
		cpuCore = sysconf(_SC_NPROCESSORS_ONLN);
	}
	static double jiffy = 0.0;
	if(jiffy == 0.0) {
		jiffy = sysconf(_SC_CLK_TCK);
	}
	double jiffytime = 1.0 / jiffy * 100;
	double _ucpu_usage = 100 * ((cur_usage->utime_ticks - last_usage->utime_ticks) / (double) total_time_diff) * jiffytime * cpuCore;
	double _scpu_usage = 100 * ((cur_usage->stime_ticks - last_usage->stime_ticks) / (double) total_time_diff) * jiffytime * cpuCore;
	*ucpu_usage = _ucpu_usage < 200 ? _ucpu_usage : 0;
	*scpu_usage = _scpu_usage < 200 ? _scpu_usage : 0;
}

double get_cpu_usage_perc(const int tid, pstat_data *data) {
	if(tid) {
		if(data[0].cpu_total_time) {
			data[1] = data[0];
		}
		pstat_get_data(tid, data);
		double ucpu_usage, scpu_usage;
		if(data[0].cpu_total_time && data[1].cpu_total_time) {
			pstat_calc_cpu_usage_pct(&data[0], &data[1], &ucpu_usage, &scpu_usage);
			return(ucpu_usage + scpu_usage);
		}
	}
	return(-1);
}

context_switches_data get_context_switches(const context_switches_data* cur, const context_switches_data* last) {
	context_switches_data rslt = { 0, 0 };
	if(cur->voluntary >= last->voluntary) {
		rslt.voluntary = cur->voluntary - last->voluntary;
	}
	if(cur->non_voluntary >= last->non_voluntary) {
		rslt.non_voluntary = cur->non_voluntary - last->non_voluntary;
	}
	return(rslt);
}

long unsigned int getRss() {
	pstat_data pstatData;
	if(pstat_get_data(0, &pstatData)) {
		return(pstatData.rss);
	} else {
		return(0);
	}
}

void getLoadAvg(double *la_1, double *la_5, double *la_15) {
	if(la_1) *la_1 = 0;
	if(la_5) *la_5 = 0;
	if(la_15) *la_15 = 0;
	FILE *fla_stat = fopen("/proc/loadavg", "r");
	if(fla_stat) {
		double _la_1, _la_5, _la_15;
		int rslt_fscanf = fscanf(fla_stat, "%lf %lf %lf", &_la_1, &_la_5, &_la_15);
		if(rslt_fscanf >= 3 && la_15) *la_15 = _la_15;
		if(rslt_fscanf >= 2 && la_5) *la_5 = _la_5;
		if(rslt_fscanf >= 1 && la_1) *la_1 = _la_1;
		fclose(fla_stat);
	}
}

bool get_cpu_ht() {
	static int vm_cpu_ht = -1;
        if(vm_cpu_ht < 0) {
		vm_cpu_ht=0;
		std::ifstream input("/proc/cpuinfo");
		std::string line;
		std::string needle("ht");
		while( std::getline( input, line ))
			if (!line.compare( 0, 5, "flags" )) {
				std::size_t found = line.find(needle);
				if(found == std::string::npos) continue;
				vm_cpu_ht=1;
			}
	}
        return(vm_cpu_ht);
}

int get_cpu_count() {
	static int vm_cpu_count = -1;
	if(vm_cpu_count < 0) {
		vm_cpu_count = sysconf(_SC_NPROCESSORS_ONLN);
	}
	return(vm_cpu_count);
	
}

bool get_interrupts_counters(map<string, pair<string, u_int64_t> > *counters) {
	// If interrupt counters are disabled from config do nothing
	if(!opt_interrupts_counters)
	    return false;

	FILE *fint = fopen("/proc/interrupts", "r");
	if(fint == NULL) {
		#ifndef FREEBSD
		if(!pstat_quietly_errors && errno != ENOENT) {
			perror("pstat fopen error (/proc/interrupts) ");
		}
		#endif
		return(false);
	}
	char line[10000];
	unsigned linesCounter = 0;
	unsigned countCpu = 0;
	while(fgets(line, sizeof(line), fint)) {
		++linesCounter;
		unsigned lineLength = strlen(line);
		if(line[lineLength - 1] == '\n') {
			line[lineLength - 1] = 0;
			--lineLength;
		}
		if(linesCounter == 1) {
			char *ptr = line;
			while(*ptr) {
				while(*ptr == ' ' || *ptr == '\t') {
					++ptr;
				}
				if(!strncasecmp(ptr, "CPU", 3)) {
					++countCpu;
				}
				++ptr;
			}
		} else {
			string typeInt;
			string descrInt;
			u_int64_t count = 0;
			unsigned countItems = 0;
			char *ptr = line;
			while(*ptr) {
				while(*ptr == ' ' || *ptr == '\t') {
					++ptr;
				}
				char *ptrEnd = ptr;
				while(*ptrEnd &&
				      !(*ptrEnd == ' ' || *ptrEnd == '\t')) {
					++ptrEnd;
				}
				if(countItems == 0) {
					typeInt = string(ptr, ptrEnd - ptr);
					if(typeInt[typeInt.length() - 1] == ':') {
						typeInt.resize(typeInt.length() - 1);
					}
					std::transform(typeInt.begin(), typeInt.end(), typeInt.begin(), ::tolower);
				} else if(countItems <= countCpu) {
					count += atoll(ptr);
				} else {
					descrInt = string(ptr);
					break;
				}
				++countItems;
				ptr = ptrEnd + 1;
			}
			pair<string, u_int64_t> descrCount;
			descrCount.first = descrInt;
			descrCount.second  = count;
			(*counters)[typeInt] = descrCount;
		}
	}
	fclose(fint);
	return(true);
}


void pstat_set_collect_tids(set<int> *tids) {
	pstat_collect_tids = tids;
}
