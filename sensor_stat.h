#ifndef SENSOR_STAT_H
#define SENSOR_STAT_H

#include <set>
#include <string>
#include <sys/types.h>

#include "pcap_queue.h"
#include "sync.h"
#include "tools.h"

#define SENSOR_STAT_SCHEMA_VER 1

class cSensorStatLegend {
public:
	cSensorStatLegend();
	const std::string &getJson();
	u_int64_t getId();
	u_int64_t hash64(const std::string &str) const;
private:
	void ensureInitialized();
	std::string build() const;
	std::string cleanHelpDescr(const std::string &descr) const;
	std::string findHelpItem(const sPcapStatData::sHelp *help, const char *help_tag) const;
	void addItem(
		JsonExport *items,
		const char *key,
		const char *label,
		const char *unit,
		const char *type,
		const sPcapStatData::sHelp *help = NULL,
		const char *help_tag = NULL,
		const char *descr = NULL) const;
	JsonExport *addSection(
		JsonExport *sections,
		const char *key,
		const char *title,
		const char *group,
		const char *descr,
		const char *section_type = NULL) const;
	template<typename T>
	JsonExport *addStatSection(
		JsonExport *sections,
		const char *key,
		const char *fallback_title,
		const T &stat_section,
		const char *group,
		sPcapStatData::sHelp *help_out,
		const char *section_type = NULL) const;
	void lock() { __SYNC_LOCK(_sync); }
	void unlock() { __SYNC_UNLOCK(_sync); }
private:
	volatile int _sync;
	bool initialized;
	std::string json_cache;
	u_int64_t id_cache;
};

class cSensorStatExport {
public:
	std::string build(
		const sPcapStatData &stat,
		int period_s,
		const cThreadMonitor::sSnapshot *threads_snap,
		const std::set<int> *logged_tids,
		const cProcessMonitor::sSnapshot *procs_snap,
		double min_cpu,
		bool threads_ext,
		u_int64_t ts_ms = 0) const;
private:
	struct sOtherThreadGroup {
		std::string name;
		int count;
		int seen_in_list;
		int d_state;
		double sum;
		double min_seen;
		double max_seen;
		sOtherThreadGroup() : count(0), seen_in_list(0), d_state(0), sum(0), min_seen(0), max_seen(0) {}
		bool operator < (const sOtherThreadGroup &other) const;
	};
private:
	void exportPcapStat(const sPcapStatData &stat, JsonExport *out) const;
	void exportThreads(const cThreadMonitor::sSnapshot &snap, const std::set<int> *logged_tids, JsonExport *out, double min_cpu, bool with_ext) const;
	void exportSys(const cProcessMonitor::sSnapshot &snap, JsonExport *out, double min_cpu) const;
	double normalizeFloat(double val, unsigned decimals) const;
	void addFloat(JsonExport *obj, const char *name, double val, unsigned decimals = 1) const;
	void addUInt(JsonExport *obj, const char *name, u_int64_t val) const;
	void addInt(JsonExport *obj, const char *name, int64_t val) const;
	void addFloatArray(JsonExport *obj, const char *name, const vector_simple<double> &vec, unsigned decimals = 1) const;
	void addMainAndNextFloatArray(JsonExport *obj, const char *name, double main_val, const vector_simple<double> &next_vec, unsigned decimals = 1) const;
	std::string safeKey(const std::string &key) const;
	bool startsWith(const std::string &str, const char *prefix) const;
	std::string normalizeOtherThreadGroup(const std::string &name) const;
};

class cSensorStatStore {
public:
	cSensorStatStore();
	void save(
		const sPcapStatData &stat,
		int period_s,
		const cThreadMonitor::sSnapshot *threads_snap,
		const std::set<int> *logged_tids,
		const cProcessMonitor::sSnapshot *procs_snap);
	const std::string &getLegendJson() { return(legend.getJson()); }
	u_int64_t getLegendId() { return(legend.getId()); }
	std::string buildDataJson(
		const sPcapStatData &stat,
		int period_s,
		const cThreadMonitor::sSnapshot *threads_snap,
		const std::set<int> *logged_tids,
		const cProcessMonitor::sSnapshot *procs_snap,
		double min_cpu,
		bool threads_ext,
		u_int64_t ts_ms = 0) const {
		return(exporter.build(stat, period_s, threads_snap, logged_tids, procs_snap, min_cpu, threads_ext, ts_ms));
	}
private:
	cSensorStatLegend legend;
	cSensorStatExport exporter;
	time_t last_legend_save_time;
};

extern cSensorStatStore sensorStatStore;

#endif
