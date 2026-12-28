#ifndef TOOLS_H
#define TOOLS_H

#include "config.h"

#include "tools_global.h"

#include <pthread.h>
#include <string>
#include <vector>
#include <queue>
#include <sstream>
#include <utility>
#include <arpa/inet.h>
#include <string.h>
#include <stdlib.h>
#include <ctime>
#include <limits.h>
#include <list>
#include <sys/types.h>
#include <iostream>
#include <zlib.h>
#ifdef HAVE_LIBLZ4
#include <lz4.h>
#endif //HAVE_LIBLZ4
#include <pcap.h>
#include <netdb.h>
#include <net/ethernet.h>
#include <map>
#include <set>
#include <time.h>
#include <regex.h>
#include <dirent.h>

#include "pstat.h"
#include "tools_dynamic_buffer.h"
#include "buffers_control.h"
#include "heap_safe.h"
#include "rqueue.h"
#include "voipmonitor.h"
#include "tar_data.h"
#include "tools_tables_content.h"

using namespace std;

struct TfileListElem {
    string filename;
    time_t mtime;
};

class string_simple {
public:
	string_simple() {
		ptr = NULL;
	}
	string_simple(const char *s) {
		ptr = NULL;
		set(s);
	}
	string_simple(const string &s) {
		ptr = NULL;
		set(s.c_str());
	}
	string_simple(const string_simple &other) {
		ptr = NULL;
		set(other.ptr);
	}
	~string_simple() {
		if(ptr) {
			delete [] ptr;
		}
	}
	string_simple &operator = (const char *s) {
		set(s);
		return(*this);
	}
	string_simple &operator = (const string &s) {
		set(s.c_str());
		return(*this);
	}
	string_simple &operator = (const string_simple &other) {
		if(this != &other) {
			set(other.ptr);
		}
		return(*this);
	}
	const char *c_str() const {
		return(ptr ? ptr : "");
	}
	bool empty() const {
		return(!ptr || !*ptr);
	}
	size_t length() const {
		return(ptr ? strlen(ptr) : 0);
	}
	void clear() {
		if(ptr) {
			delete [] ptr;
			ptr = NULL;
		}
	}
	operator string() const {
		return(string(ptr ? ptr : ""));
	}
private:
	void set(const char *s) {
		clear();
		if(s && *s) {
			ptr = new FILE_LINE(0) char[strlen(s) + 1];
			strcpy(ptr, s);
		}
	}
	char *ptr;
};
inline std::ostream &operator << (std::ostream &os, const string_simple &s) {
	if(!s.empty()) {
		os << s.c_str();
	}
	return(os);
}

template <class T>
class vector_simple {
public:
	vector_simple() {
		ptr = NULL;
		count = 0;
	}
	vector_simple(const vector_simple &other) {
		ptr = NULL;
		count = 0;
		copy_from(other);
	}
	vector_simple(const std::vector<T> &v) {
		ptr = NULL;
		count = 0;
		copy_from_vector(v);
	}
	~vector_simple() {
		clear();
	}
	vector_simple &operator = (const vector_simple &other) {
		if(this != &other) {
			copy_from(other);
		}
		return(*this);
	}
	vector_simple &operator = (const std::vector<T> &v) {
		copy_from_vector(v);
		return(*this);
	}
	void push_back(const T &val) {
		extend(count + 1);
		ptr[count - 1] = new T(val);
	}
	T &operator [] (size_t i) {
		extend(i + 1);
		if(!ptr[i]) {
			ptr[i] = new T();
		}
		return(*ptr[i]);
	}
	const T &operator [] (size_t i) const {
		return(*ptr[i]);
	}
	bool isSet(size_t i) const {
		return(i < count && ptr[i] != NULL);
	}
	size_t size() const {
		return(count);
	}
	bool empty() const {
		return(count == 0);
	}
	void clear() {
		if(ptr) {
			for(size_t i = 0; i < count; i++) {
				if(ptr[i]) {
					delete ptr[i];
				}
			}
			delete[] ptr;
			ptr = NULL;
		}
		count = 0;
	}
private:
	void extend(size_t new_count) {
		if(new_count <= count) {
			return;
		}
		T **new_ptr = new T*[new_count];
		for(size_t i = 0; i < count; i++) {
			new_ptr[i] = ptr[i];
		}
		for(size_t i = count; i < new_count; i++) {
			new_ptr[i] = NULL;
		}
		if(ptr) {
			delete[] ptr;
		}
		ptr = new_ptr;
		count = new_count;
	}
	void copy_from(const vector_simple &other) {
		clear();
		if(other.count > 0) {
			ptr = new T*[other.count];
			for(size_t i = 0; i < other.count; i++) {
				ptr[i] = other.ptr[i] ? new T(*other.ptr[i]) : NULL;
			}
			count = other.count;
		}
	}
	void copy_from_vector(const std::vector<T> &v) {
		clear();
		if(!v.empty()) {
			ptr = new T*[v.size()];
			for(size_t i = 0; i < v.size(); i++) {
				ptr[i] = new T(v[i]);
			}
			count = v.size();
		}
	}
	T **ptr;
	size_t count;
};

struct string_icase : public string
{
	string_icase() {
	}
	string_icase(std::string str) {
		this->str = str;
	}
	string_icase(const char *str) {
		this->str = str;
	}
	bool operator == (const string_icase& other) const { 
		return(!strcasecmp(this->str.c_str(), other.str.c_str())); 
	}
	bool operator < (const string_icase& other) const { 
		return(strcasecmp(this->str.c_str(), other.str.c_str()) < 0); 
	}
	string str;
};

struct dstring
{
	dstring() {
	}
	dstring(std::string str1, std::string str2) {
		str[0] = str1;
		str[1] = str2;
	}
	std::string operator [] (int indexStr) {
		return(str[indexStr]);
	}
	bool operator == (const dstring& other) const { 
		return(this->str[0] == other.str[0] &&
		       this->str[1] == other.str[1]); 
	}
	bool operator < (const dstring& other) const { 
		return(this->str[0] < other.str[0] ||
		       (this->str[0] == other.str[0] && this->str[1] < other.str[1])); 
	}
	std::string str[2];
};

struct d_u_int32_t
{
	d_u_int32_t(u_int32_t val1 = 0, u_int32_t val2 = 0) {
		val[0] = val1;
		val[1] = val2;
	}
	u_int32_t operator [] (int indexVal) {
		return(val[indexVal]);
	}
	bool operator == (const d_u_int32_t& other) const { 
		return(this->val[0] == other.val[0] &&
		       this->val[1] == other.val[1]); 
	}
	bool operator < (const d_u_int32_t& other) const { 
		return(this->val[0] < other.val[0] ||
		       (this->val[0] == other.val[0] && this->val[1] < other.val[1])); 
	}
	bool isSet() {
		return(val[0] || val[1]);
	}
	bool isIn(u_int32_t val) {
		return(val >= this->val[0] && val <= this->val[1]);
	}
	u_int32_t val[2];
};

template <class type_item>
struct d_item
{
	d_item() {
	}
	d_item(type_item item1, type_item item2) {
		items[0] = item1;
		items[1] = item2;
	}
	d_item operator [] (int indexItem) {
		return(items[indexItem]);
	}
	bool operator == (const d_item<type_item>& other) const { 
		return(this->items[0] == other.items[0] &&
		       this->items[1] == other.items[1]); 
	}
	bool operator < (const d_item<type_item>& other) const { 
		return(this->items[0] < other.items[0] ||
		       (this->items[0] == other.items[0] && this->items[1] < other.items[1])); 
	}
	type_item items[2];
};

template <class type_item1, class type_item2>
struct d_item2
{
	d_item2() {
	}
	d_item2(type_item1 item1, type_item2 item2) {
		this->item1 = item1;
		this->item2 = item2;
	}
	bool operator == (const d_item2<type_item1, type_item2>& other) const { 
		return(this->item1 == other.item1 &&
		       this->item2 == other.item2); 
	}
	bool operator < (const d_item2<type_item1, type_item2>& other) const { 
		return(this->item1 < other.item1 ||
		       (this->item1 == other.item1 && this->item2 < other.item2)); 
	}
	type_item1 item1;
	type_item2 item2;
};

template <class type_item>
struct item_count
{
	item_count() {
		count = 0;
	}
	item_count(type_item item, u_int32_t count) {
		this->item = item;
		this->count = count;
	}
	bool operator == (const item_count<type_item>& other) const { 
		return(this->item == other.item &&
		       this->count == other.count); 
	}
	bool operator < (const item_count<type_item>& other) const { 
		return(this->count < other.count ||
		       (this->count == other.count && this->item < other.item)); 
	}
	type_item item;
	u_int32_t count;
};

struct item_sip_states
{
	item_sip_states() {
		total = 0;
		for(int i = 0; i < 7; i++) sip_code[i] = 0;
	}
	void inc(int sipClass) {
		++total;
		if(sipClass >= 0 && sipClass <= 6) {
			++sip_code[sipClass];
		}
	}
	u_int32_t total;
	u_int32_t sip_code[7];
};

template <class type_item>
void conv_item_map_sip_states_to_json_export(map<type_item, item_sip_states> *src_map, JsonExport *json_count, JsonExport *json_sip_states, unsigned top_n) {
	list<item_count<type_item> > dst_list;
	for(typename map<type_item, item_sip_states>::iterator iter = src_map->begin(); iter != src_map->end(); iter++) {
		dst_list.push_back(item_count<type_item>(iter->first, iter->second.total));
	}
	dst_list.sort();
	static const char *sip_state_keys[] = {"000", "100", "200", "300", "400", "500", "600"};
	unsigned counter = 0;
	for(typename list<item_count<type_item> >::reverse_iterator iter = dst_list.rbegin(); iter != dst_list.rend(); iter++) {
		string key = (string)iter->item;
		if(json_count) {
			json_count->add(key.c_str(), iter->count);
		}
		if(json_sip_states) {
			JsonExport *json_entry = json_sip_states->addObject(key.c_str());
			typename map<type_item, item_sip_states>::iterator src_iter = src_map->find(iter->item);
			if(src_iter != src_map->end()) {
				for(int i = 0; i <= 6; i++) {
					json_entry->add(sip_state_keys[i], src_iter->second.sip_code[i]);
				}
			}
		}
		++counter;
		if(top_n && counter >= top_n) {
			break;
		}
	}
}

struct sStreamId {
	sStreamId(vmIP sip, vmPort sport, vmIP cip, vmPort cport, bool sortSc = false) {
		s = vmIPport(sip, sport);
		c = vmIPport(cip, cport);
		if(sortSc && c < s) {
			vmIPport t = s;
			s = c;
			c = t;
		}
	}
	bool operator == (const sStreamId& other) const { 
		return(this->s == other.s &&
		       this->c == other.c); 
	}
	bool operator < (const sStreamId& other) const { 
		return(this->s < other.s ||
		       (this->s == other.s && this->c < other.c)); 
	}
	vmIPport s;
	vmIPport c;
};

struct sStreamId2 {
	sStreamId2(vmIP sip, vmPort sport, vmIP cip, vmPort cport, u_int64_t id, bool sortSc = false) {
		s = vmIPport(sip, sport);
		c = vmIPport(cip, cport);
		if(sortSc && c < s) {
			vmIPport t = s;
			s = c;
			c = t;
		}
		this->id = id;
	}
	bool operator == (const sStreamId2& other) const { 
		return(this->s == other.s &&
		       this->c == other.c &&
		       this->id == other.id); 
	}
	bool operator < (const sStreamId2& other) const { 
		return((this->s < other.s) ? true : !(this->s == other.s) ? false :
		       (this->c < other.c) ? true : !(this->c == other.c) ? false :
		       (this->id < other.id)); 
	}
	vmIPport s;
	vmIPport c;
	u_int64_t id;
};

struct sStreamIds2 {
	sStreamIds2(vmIP sip, vmPort sport, vmIP cip, vmPort cport, const char *ids, bool sortSc = false) {
		s = vmIPport(sip, sport);
		c = vmIPport(cip, cport);
		if(sortSc && c < s) {
			vmIPport t = s;
			s = c;
			c = t;
		}
		this->ids = ids;
	}
	sStreamIds2(vmIP sip, vmPort sport, vmIP cip, vmPort cport, u_int64_t id, bool sortSc = false) {
		s = vmIPport(sip, sport);
		c = vmIPport(cip, cport);
		if(sortSc && c < s) {
			vmIPport t = s;
			s = c;
			c = t;
		}
		this->ids = intToString(id);
	}
	bool operator == (const sStreamIds2& other) const { 
		return(this->s == other.s &&
		       this->c == other.c &&
		       this->ids == other.ids); 
	}
	bool operator < (const sStreamIds2& other) const { 
		return((this->s < other.s) ? true : !(this->s == other.s) ? false :
		       (this->c < other.c) ? true : !(this->c == other.c) ? false :
		       (this->ids < other.ids)); 
	}
	vmIPport s;
	vmIPport c;
	string ids;
};

template <class type_atomic>
class vm_atomic {
public:
	vm_atomic() {
		_sync = 0;
	}
	vm_atomic(vm_atomic& atomicClass) {
		_sync = 0;
		lock();
		this->atomicValue = atomicClass.atomicValue;
		unlock();
	}
	vm_atomic(type_atomic atomicValue) {
		_sync = 0;
		lock();
		this->atomicValue = atomicValue;
		unlock();
	}
	vm_atomic& operator = (const vm_atomic& atomicClass) {
		lock();
		this->atomicValue = atomicClass.atomicValue;
		unlock();
		return(*this);
	}
	vm_atomic& operator = (type_atomic atomicValue) {
		lock();
		this->atomicValue = atomicValue;
		unlock();
		return(*this);
	}
	operator type_atomic() {
		type_atomic tempAtomicValue;
		lock();
		tempAtomicValue = this->atomicValue;
		unlock();
		return(tempAtomicValue);
	}
	friend std::ostream& operator << (std::ostream& stream, vm_atomic& atomicClass) {
		type_atomic tempAtomicValue;
		atomicClass.lock();
		tempAtomicValue = atomicClass.atomicValue;
		atomicClass.unlock();
		stream << tempAtomicValue;
		return(stream);
	}
private:
	void lock() {
		__SYNC_LOCK_USLEEP(this->_sync, 10);
	}
	void unlock() {
		__SYNC_UNLOCK(this->_sync);
	}
private:
	type_atomic atomicValue;
	volatile int _sync;
};

queue<string> listFilesDir(char * dir);
vector<string> listDir(string path, bool withDir = false);
vector<string> explode(const char *, const char);
vector<string> explode(const string&, const char);
string implode(vector<string> &vect, const char *sep);
string implode(list<string> &items, const char *sep);
string implode(vector<int> &vect, const char *sep);
string implode(list<int> &vect, const char *sep);
string implode(list<u_int64_t> *items, const char *sep);
string implode(list<unsigned> *items, const char *sep);
int getUpdDifTime(struct timeval *before);
int getDifTime(struct timeval *before);
int msleep(long msec);
bool file_exists(const char * fileName, int *error_code = NULL);
bool file_exists(char * fileName, int *error_code = NULL) { return(file_exists((const char*)fileName, error_code)); }
bool file_exists(string fileName, int *error_code = NULL) { return(file_exists(fileName.c_str(), error_code)); }
u_int64_t file_size(const char * fileName);
u_int64_t file_size(char * fileName) { return(file_size((const char*)fileName)); }
u_int64_t file_size(string fileName) { return(file_size(fileName.c_str())); }
bool is_dir(const char * fileName);
bool is_dir(char * fileName) { return(is_dir((const char*)fileName)); }
bool is_dir(string fileName) { return(is_dir(fileName.c_str())); }
bool is_dir(dirent *de, const char *path);
bool isPSrightVersion(void);
bool binaryFileExists(const char *cmd);
bool isBashPresent(void);
void set_mac();
bool existsAnotherInstance();
bool existsPidProcess(int pid);
int mkdir_r(std::string, mode_t, unsigned uid = 0, unsigned gid = 0);
int rmdir_r(const char *dir, bool enableSubdir = false, bool withoutRemoveRoot = false, const char *file_src_code =  NULL, int line_src_code = 0);
int rmdir_r(std::string dir, bool enableSubdir = false, bool withoutRemoveRoot = false, const char *file_src_code = NULL, int line_src_code = 0);
int rmdir_if_r(std::string dir, bool if_r, bool enableSubdir = false, bool withoutRemoveRoot = false, const char *file_src_code = NULL, int line_src_code = 0);
int unlink(const char *pathname, const char *file_src_code, int line_src_code);
int rmdir(const char *path, const char *file_src_code, int line_src_code);
cRegExp * number2Regex(const char *number);
int64_t cp_r(const char *src, const char *dst, bool move = false);
inline int64_t mv_r(const char *src, const char *dst) { return(cp_r(src, dst, true)); }  


enum eCopyFileErrType {
	_copyfile_src_missing = -1,
	_copyfile_src_open_failed = -2,
	_copyfile_dst_open_failed = -3,
	_copyfile_sendfile_failed = -4,
	_copyfile_dst_write_failed = -5
};
int64_t copy_file(const char *src, const char *dst, bool move = false, bool auto_create_dst_dir = false, string *syserror = NULL);
inline int64_t move_file(const char *src, const char *dst, bool auto_create_dst_dir = false) { return(copy_file(src, dst, true, auto_create_dst_dir)); }
string copy_file_err_type_str(int err_type);

bool get_url_file(const char *url, const char *toFile, string *error = NULL);

// Runtime & compile-time CPU ISA architecture detection (x86-64 v1/v2/v3/v4, arm64, armv6k, i686)
int get_cpu_isa_level_from_regs(uint32_t max_basic, uint32_t max_ext,
				uint32_t ecx1, uint32_t ebx7,
				uint32_t ecx_ext, uint32_t xcr0);
int get_cpu_isa_level();
const char *get_compiled_isa_str();
const char *get_cpu_isa_str();
//uint64_t convert_srcmac_ll(ether_header *header_eth);
void handleInterfaceOptions(void);
void checkSwapUsage(void);
void checkMysqlSwapUsage(void);

/* obsolete
void cloud_activecheck_success();
void cloud_activecheck_start();
void cloud_activecheck_stop();
void cloud_activecheck_set();
bool cloud_now_activecheck();
bool cloud_now_timeout();
//void cloud_activecheck_start();
*/

struct s_get_curl_response_params {
	enum eRequestType {
		_rt_get,
		_rt_post,
		_rt_json,
		_rt_multipart
	};
	struct sMultipartFile {
		string field_name;
		string file_path;
		sMultipartFile(const string &field, const string &path) : field_name(field), file_path(path) {}
	};
	typedef size_t (*curl_write_callback)(void *contents, size_t size, size_t nmemb, void *userp);
	eRequestType request_type;
	unsigned timeout_sec;
	string *auth_user;
	string *auth_password;
	vector<dstring> *headers;
	vector<dstring> *params_array;
	string *params_string;
	vector<sMultipartFile> *multipart_files;
	curl_write_callback custom_write_function;
	void *custom_write_data;
	bool suppress_parameters_encoding;
	string error;
	s_get_curl_response_params(eRequestType request_type = _rt_get) {
		this->request_type = request_type;
		timeout_sec = 0;
		auth_user = NULL;
		auth_password = NULL;
		headers = NULL;
		params_array = NULL;
		params_string = NULL;
		multipart_files = NULL;
		custom_write_function = NULL;
		custom_write_data = NULL;
		suppress_parameters_encoding = request_type == _rt_json;
	}
	~s_get_curl_response_params() {
		if(headers) {
			delete headers;
		}
		if(params_array) {
			delete params_array;
		}
		if(params_string) {
			delete params_string;
		}
		if(multipart_files) {
			delete multipart_files;
		}
	}
	void addHeader(const char *header, const char *content) {
		if(!headers) {
			headers = new FILE_LINE(0) vector<dstring>;
		}
		headers->push_back(dstring(header, content));
	}
	void setHeaders(vector<dstring> *headers_set) {
		if(!headers) {
			headers = new FILE_LINE(0) vector<dstring>;
		}
		*headers = *headers_set;
	}
	void addParam(const char *name, const char *value) {
		if(!params_array) {
			params_array = new FILE_LINE(0) vector<dstring>;
		}
		params_array->push_back(dstring(name, value));
	}
	void setParams(vector<dstring> *params_set) {
		if(!params_array) {
			params_array = new FILE_LINE(0) vector<dstring>;
		}
		*params_array = *params_set;
	}
	void setParams(const char *params) {
		if(!params_string) {
			params_string = new FILE_LINE(0) string;
		}
		*params_string = params;
	}
	void addMultipartFile(const char *field_name, const char *file_path) {
		if(!multipart_files) {
			multipart_files = new FILE_LINE(0) vector<sMultipartFile>;
		}
		multipart_files->push_back(sMultipartFile(field_name, file_path));
	}
};
bool get_curl_response(const char *url, SimpleBuffer *response, s_get_curl_response_params *params = NULL);
/*
bool post_url_response(const char *url, SimpleBuffer *response, string *postData, string *error = NULL,
		      s_get_url_response_params *params = NULL);
*/
long long GetFileSize(std::string filename);
time_t GetFileCreateTime(std::string filename);
long long GetFileSizeDU(std::string filename, eTypeSpoolFile typeSpoolFile, int spool_index, int dirItemSize = -1);
long long GetDirSizeDU(unsigned countFiles);
long long GetDU(long long fileSize, eTypeSpoolFile typeSpoolFile, int spool_index, int dirItemSize = -1);
long long GetFreeDiskSpace(const char* absoluteFilePath);
double GetFreeDiskSpace_GB(const char* absoluteFilePath);
double GetFreeDiskSpace_perc(const char* absoluteFilePath);
long long GetTotalDiskSpace(const char* absoluteFilePath);
double GetTotalDiskSpace_GB(const char* absoluteFilePath);
bool lseek(int fd, u_int64_t seekPos);
string GetStringMD5(std::string str);
string GetFileMD5(std::string filename);
string GetDataMD5(u_char *data, u_int32_t datalen);
string GetDataMD5(u_char *data, u_int32_t datalen,
		  u_char *data2, u_int32_t data2len,
		  u_char *data3 = NULL, u_int32_t data3len = 0);
string GetStringSHA256(std::string str);
u_int32_t checksum32buf(char *buf, size_t len);
inline u_int32_t checksum32buf(u_char *buf, size_t len) {
	return(checksum32buf((char*)buf, len));
}
tm stringToTm(const char *timeStr);
time_t stringToTime(const char *timeStr, bool useGlobalTimeCache = false);
struct tm getDateTime(u_int64_t us);
struct tm getDateTime(time_t time);
struct tm getDateTime(const char *timeStr);
int getNumberOfDayToNow(const char *date);
int getNumberOfDayFromNow(const char *date);
int getNumberOfHourToNow(const char *date, int hour);
string getActDateTimeF(bool useT_symbol = false);
tm getEasterMondayDate(unsigned year, int decDays = 0, const char *timezone = NULL);
bool isEasterMondayDate(tm &date, int decDays = 0, const char *timezone = NULL);
tm getBeginDate(tm dateTime, const char *timezone = NULL);
tm getNextBeginMonth(tm dateTime, const char *timezone = NULL);
tm getNextBeginDate(tm dateTime, const char *timezone = NULL);
tm getPrevBeginDate(tm dateTime, const char *timezone = NULL);
tm getNextBeginHour(tm dateTime, const char *timezone = NULL);
tm dateTimeAdd(tm dateTime, unsigned add_s, const char *timezone = NULL);
double diffTime(tm time1, tm time0, const char *timezone = NULL);
unsigned long getUptime();

inline char* strncpy_null_term(char *dst, const char *src, size_t size) {
	if(src) {
		#if __GNUC__ >= 8
		#pragma GCC diagnostic push
		#pragma GCC diagnostic ignored "-Wstringop-truncation"
		#endif
		strncpy(dst, src, size - 1);
		#if __GNUC__ >= 8
		#pragma GCC diagnostic pop
		#endif
		dst[size - 1] = 0;
	} else {
		dst[0] = 0;
	}
	return(dst);
}
#define strcpy_null_term(dst, src) strncpy_null_term(dst, src, sizeof(dst))
#define strncpy_null_term(dst, src, size) strncpy_null_term(dst, src, size)

std::string string_size(const char *s, unsigned size);
bool string_is_numeric(const char *s);
bool string_is_alphanumeric(const char *s);

bool str_like(const char *str, const char *pattern);

bool matchResponseCodes(std::vector<pair<int, int> > & sipInfoCodes, int testCode);
bool matchResponseCode(int code, int size, int testCode);
std::vector<pair<int,int> > getResponseCodeSizes(std::vector<int> & Codes);
int log10int(int v);
int log10int(long int v);

bool check_ip_in(vmIP ip, vector<vmIP> *vect_ip, vector<vmIPmask> *vect_net, bool trueIfVectEmpty);
bool check_ip(vmIP ip, vmIP net, unsigned mask_length);
bool check_ip(vmIP ip, vmIPmask net) {
	return(check_ip(ip, net.ip, net.mask));
}
inline bool ip_is_localhost(vmIP ip) { return(ip.isLocalhost()); }
string hexencode(unsigned char *src, int src_length);
int hexdecode(unsigned char *dst, const char *src, int max);
char *strlwr(char *string, u_int32_t maxLength = 0);
string strlwr(string str);
bool isJsonObject(string str, bool check = false);

class CircularBuffer
{
public:
	 CircularBuffer(size_t capacity);
	 ~CircularBuffer();

	 size_t size() const { return size_; }
	 size_t capacity() const { return capacity_; }
	 // Return number of bytes written.
	 size_t write(const char *data, size_t bytes);
	 // Return number of bytes read.
	 size_t read(char *data, size_t bytes);

private:
	 size_t beg_index_, end_index_, size_, capacity_;
	 char *data_;
};

struct ip_port
{
	ip_port() {
		port = 0;
	}
	ip_port(string ip, int port) {
		this->ip = ip;
		this->port = port;
	}
	void set_ip(string ip) {
		this->ip = ip;
	}
	void set_port(int port) {
		this->port = port;
	}
	string get_ip() {
		return(ip);
	}
	int get_port() {
		return(port);
	}
	void clear() {
		ip = "";
		port = 0;
	}
	operator int() {
		return(ip.length() && port);
	}
	bool operator == (const ip_port& other) const { 
		return(this->ip == other.ip &&
		       this->port == other.port); 
	}
	bool operator < (const ip_port& other) const { 
		return(this->ip < other.ip ||
		       (this->ip == other.ip && this->port < other.port)); 
	}
	std::string ip;
	int port;
};

class FileZipHandler : public CompressStream_baseEv {
public:
	enum eMode {
		mode_na,
		mode_read,
		mode_write
	};
	enum eTypeFile {
		na,
		pcap_sip,
		pcap_rtp,
		graph_rtp,
		audiograph
	};
	enum eTypeCompress {
		compress_na,
		compress_default,
		gzip,
		_gzip,
		lzma,
		zstd,
		snappy,
		lzo,
		lz4
	};
	struct sReadBufferItem {
		u_char *buff;
		u_int32_t length;
	};
public:
	FileZipHandler(int bufferLength = 0, int enableAsyncWrite = 0, eTypeCompress typeCompress = compress_na,
		       bool dumpHandler = false, class Call_abstract *call = NULL,
		       eTypeFile typeFile = na, unsigned indexFile = 0);
	virtual ~FileZipHandler();
	bool open(eTypeSpoolFile typeSpoolFile, const char *fileName, 
		  int permission_file = 0, int permission_dir = 0, unsigned uid = 0, unsigned gid = 0);
	void close(bool removeFile = false);
	bool write(char *data, int length, bool isHeader = false) {
		if(if_unlikely(enableAsyncWrite && this->useBuffer &&
			       (!ATOMIC_LOAD(this->buffer) || ATOMIC_LOAD(this->useBufferLength) + length > this->bufferLength))) {
			extern cBuffersControl buffersControl;
			while(!buffersControl.check__asyncwrite__add(length) && !is_terminating()) {
				USLEEP(1000);
			}
		}
		#if not EXPERIMENTAL_SUPPRESS_FILEZIPHANDLER_WRITELOCK
		lock_write();
		#endif
		mode = mode_write;
		if(!isHeader && length) {
			existsData = true;
		}
		bool rslt;
		if(if_likely(this->buffer && this->useBufferLength + length <= this->bufferLength)) {
			memcpy_heapsafe(this->buffer + this->useBufferLength, this->buffer,
					data, NULL,
					length,
					__FILE__, __LINE__);
			VM_ATOMIC_STORE_RELAXED(this->useBufferLength, this->useBufferLength + length);
			rslt = true;
		} else {
			rslt = this->useBuffer ?
			       this->_writeToBuffer(data, length) :
			       this->_writeToFile(data, length);
		}
		#if not EXPERIMENTAL_SUPPRESS_FILEZIPHANDLER_WRITELOCK
		unlock_write();
		#endif
		return(rslt);
	}
	bool writePair(char *data1, int length1, char *data2, int length2) {
		if(if_unlikely(length1 < 0 || length2 < 0 || length1 > INT_MAX - length2)) {
			return(false);
		}
		int totalLength = length1 + length2;
		if(if_unlikely(enableAsyncWrite && this->useBuffer &&
			       (!ATOMIC_LOAD(this->buffer) || (int64_t)ATOMIC_LOAD(this->useBufferLength) + totalLength > (int64_t)this->bufferLength))) {
			extern cBuffersControl buffersControl;
			while(!buffersControl.check__asyncwrite__add(totalLength) && !is_terminating()) {
				USLEEP(1000);
			}
		}
		#if not EXPERIMENTAL_SUPPRESS_FILEZIPHANDLER_WRITELOCK
		lock_write();
		#endif
		mode = mode_write;
		if(totalLength) {
			existsData = true;
		}
		bool rslt;
		if(if_likely(this->buffer && (int64_t)this->useBufferLength + totalLength <= (int64_t)this->bufferLength)) {
			char *dest = this->buffer + this->useBufferLength;
			if(length1 > 0) {
				memcpy_heapsafe(dest, this->buffer,
						data1, NULL,
						length1,
						__FILE__, __LINE__);
			}
			if(length2 > 0) {
				memcpy_heapsafe(dest + length1, this->buffer,
						data2, NULL,
						length2,
						__FILE__, __LINE__);
			}
			VM_ATOMIC_STORE_RELAXED(this->useBufferLength, this->useBufferLength + totalLength);
			rslt = true;
		} else if(this->useBuffer) {
			rslt = (length1 <= 0 || this->_writeToBuffer(data1, length1)) &&
			       (length2 <= 0 || this->_writeToBuffer(data2, length2));
		} else {
			rslt = (length1 <= 0 || this->_writeToFile(data1, length1)) &&
			       (length2 <= 0 || this->_writeToFile(data2, length2));
		}
		#if not EXPERIMENTAL_SUPPRESS_FILEZIPHANDLER_WRITELOCK
		unlock_write();
		#endif
		return(rslt);
	}
	inline void prefetchHeader() {
		__builtin_prefetch(this, 1, 3);
	}
	inline void prefetchWriteBuffer() {
		char *buf = ATOMIC_LOAD(this->buffer);
		int offset = ATOMIC_LOAD(this->useBufferLength);
		if(buf && offset >= 0 && offset < this->bufferLength) {
			__builtin_prefetch(buf + offset, 1, 3);
		}
	}
	bool directWriteToFile(char *data, int length, bool flush = false) {
		#if not EXPERIMENTAL_SUPPRESS_FILEZIPHANDLER_WRITELOCK
		lock_write();
		#endif
		bool rslt = _directWriteToFile(data, length, flush);
		#if not EXPERIMENTAL_SUPPRESS_FILEZIPHANDLER_WRITELOCK
		unlock_write();
		#endif
		return(rslt);
	}
	bool directWriteToFileAdopt(char **dataPtr, int length, int capacity, bool fromPool, bool flush = false) {
		#if not EXPERIMENTAL_SUPPRESS_FILEZIPHANDLER_WRITELOCK
		lock_write();
		#endif
		bool rslt = _directWriteToFileAdopt(dataPtr, length, capacity, fromPool, flush);
		#if not EXPERIMENTAL_SUPPRESS_FILEZIPHANDLER_WRITELOCK
		unlock_write();
		#endif
		return(rslt);
	}
	bool flushBuffer(bool force = false) {
		#if not EXPERIMENTAL_SUPPRESS_FILEZIPHANDLER_WRITELOCK
		lock_write();
		#endif
		bool rslt = _flushBuffer(force);
		#if not EXPERIMENTAL_SUPPRESS_FILEZIPHANDLER_WRITELOCK
		unlock_write();
		#endif
		return(rslt);
	}
	bool flushToTar(volatile bool *donePtr);
	bool flushToDisk(volatile bool *donePtr);
	bool read(unsigned length);
	bool is_ok_decompress();
	bool is_eof();
	bool _writeReady() {
		if(tarBuffer) {
			return(!tarBuffer->isFull());
		} else {
			return(true);
		}
	}
	void initCompress();
	void initDecompress();
	void initTarbuffer(bool useFileZipHandlerCompress = false);
	bool _open_write();
	bool _open_read();
	void setError(const char *error = NULL);
	bool okHandle() {
		return(this->tar ? true : fh > 0);
	}
	static eTypeCompress convTypeCompress(const char *typeCompress);
	static const char *convTypeCompress(eTypeCompress typeCompress);
	static string getConfigMenuString();
	bool getLineFromReadBuffer(string *line);
	bool needTarPos();
	static u_int64_t getBuffersSumcapacity() {
		return(buffers_sumcapacity);
	}
private:
	bool _flushBuffer(bool force = false);
	void _flushTarBuffer();
	bool _writeToBuffer(char *data, int length);
	bool _writeToFile(char *data, int length, bool force = false);
	bool _directWriteToFile(char *data, int length, bool flush = false);
	bool _directWriteToFileAdopt(char **dataPtr, int length, int capacity, bool fromPool, bool flush = false);
	bool __directWriteToFile(char *data, int length);
	virtual bool compress_ev(char *data, u_int32_t len, u_int32_t decompress_len, bool format_data = false);
	virtual bool decompress_ev(char *data, u_int32_t len);
	void setTypeCompressDefault();
	eTypeCompress getTypeCompressDefault();
	eTypeCompress checkCompressType(eTypeCompress compressType);
	void addReadBuffer(char *data, u_int32_t len);
	void lock_write() {
		__SYNC_LOCK_USLEEP(_sync_write_lock, 10);
	}
	void unlock_write() {
		__SYNC_UNLOCK(_sync_write_lock);
	}
	// Hot per-write fields packed into CL 0 (bytes 8..39 alongside vptr)
	volatile int _sync_write_lock;
public:
	int bufferLength;
	volatile int useBufferLength;
	eMode mode;
	char *buffer;
	bool useBuffer;
	bool enableAsyncWrite;
	bool existsData;
	bool bufferFromPool;
	// Warm / cold metadata & read state
	eTypeSpoolFile typeSpoolFile;
	string fileName;
	int permission_file;
	int permission_dir;
	unsigned uid;
	unsigned gid;
	int fh;
	int tar;
	data_tar tar_data;
	CompressStream *compressStream;
	string error;
	ChunkBuffer *tarBuffer;
	bool tarBufferCreated;
	bool dumpHandler;
	eTypeCompress typeCompress;
	Call_abstract *call;
	int time;
	unsigned indexFile;
	u_int64_t size;
	u_int32_t userData;
	eTypeFile typeFile;
	deque<sReadBufferItem> readBuffer;
	uint32_t readBufferBeginPos;
	bool eof;
	volatile int _sync_userData_lock;
private:
	static volatile u_int64_t buffers_sumcapacity;
} __attribute__((aligned(64)));

bool changePacketPayload(u_char *packet, pcap_pkthdr *header,
			 u_char *payload_new, unsigned payload_new_len,
			 u_char **packet_new, pcap_pkthdr **header_new,
			 u_int16_t dlt, u_int16_t header_ip_encaps_offset, u_int16_t header_ip_offset,
			 bool sip);

class PcapDumper {
public:
	enum eTypePcapDump {
		na,
		sip,
		rtp
	};
	enum eState {
		state_na,
		state_open,
		state_dump,
		state_do_close,
		state_close
	};
	enum eError {
		error_na,
		error_dlt = 1,
		error_maxcapsize = 2,
		error_caplen = 4
	};
	PcapDumper(eTypePcapDump type = na, class Call_abstract *call = NULL);
	~PcapDumper();
	void setBuffLength(int bufflength) {
		_bufflength = bufflength;
	}
	void setEnableAsyncWrite(int asyncwrite) {
		_asyncwrite = asyncwrite;
	}
	bool getEnableAsyncWrite();
	void setTypeCompress(FileZipHandler::eTypeCompress typeCompress) {
		_typeCompress = typeCompress;
	}
	bool open(eTypeSpoolFile typeSpoolFile, const char *fileName, pcap_t *useHandle, int useDlt, string *error = NULL);
	bool open(eTypeSpoolFile typeSpoolFile, const char *fileName, int dlt) {
		return(this->open(typeSpoolFile, fileName, NULL, dlt));
	}
	bool dump(pcap_pkthdr* header, const u_char *packet, int dlt, bool allPackets = false, 
		  u_char *data = NULL, unsigned int datalen = 0, u_int32_t forceDatalen = 0,
		  vmIP saddr = 0, vmIP daddr = 0, vmPort source = 0, vmPort dest = 0,
		  bool istcp = false, u_int8_t forceVirtualUdp = false, timeval *ts = NULL, int *error = NULL);
	void close(bool updateFilesQueue = true, bool removeFile = false);
	void flush();
	bool flushToTar(volatile bool *donePtr);
	bool flushToDisk(volatile bool *donePtr);
	void remove();
	bool isOpen() {
		return(ATOMIC_LOAD(this->handle) != NULL);
	}
	inline FileZipHandler *getFileZipHandler() {
		extern int opt_pcap_dump_bufflength;
		return(opt_pcap_dump_bufflength ? (FileZipHandler*)ATOMIC_LOAD(this->handle) : NULL);
	}
	bool isClose() {
		eState current_state = ATOMIC_LOAD(this->state);
		return(current_state == state_na || current_state == state_close);
	}
	bool isTar() {
		extern int opt_pcap_dump_bufflength;
		return(this->handle && opt_pcap_dump_bufflength && ((FileZipHandler*)this->handle)->tar > 0);
	}
	bool isExistsContent() {
		return(this->existsContent);
	}
	void setStateClose();
	eState getState() {
		return(ATOMIC_LOAD(this->state));
	}
	string getFileName() {
		return(fileName);
	}
	static inline bool enable_convert_dlt_sll_to_en10(int dlt) {
		extern int opt_convert_dlt_sll_to_en10;
		extern pcap_t *global_pcap_handle_dead_EN10MB;
		return((dlt == DLT_LINUX_SLL || dlt == DLT_LINUX_SLL2) && opt_convert_dlt_sll_to_en10 && global_pcap_handle_dead_EN10MB);
	}
	static inline int convert_dlt_sll_to_en10(int dlt) {
		return(enable_convert_dlt_sll_to_en10(dlt) ? DLT_EN10MB : dlt);
	}
	static inline int get_global_pcap_dlink() {
		extern int global_pcap_dlink;
		return(convert_dlt_sll_to_en10(global_pcap_dlink));
	}
	static inline int get_global_handle_index() {
		extern int global_pcap_dlink;
		extern u_int16_t global_pcap_handle_index;
		extern u_int16_t global_pcap_handle_index_dead_EN10MB;
		return(enable_convert_dlt_sll_to_en10(global_pcap_dlink) ? global_pcap_handle_index_dead_EN10MB : global_pcap_handle_index);
	}
	static inline int get_global_pcap_dlink_en10() {
		extern int global_pcap_dlink;
		extern pcap_t *global_pcap_handle_dead_EN10MB;
		if(global_pcap_dlink != DLT_EN10MB &&
		   global_pcap_handle_dead_EN10MB) {
			return(DLT_EN10MB);
		}
		return(get_global_pcap_dlink());
	}
	static inline int get_global_handle_index_en10() {
		extern int global_pcap_dlink;
		extern pcap_t *global_pcap_handle_dead_EN10MB;
		extern u_int16_t global_pcap_handle_index_dead_EN10MB;
		if(global_pcap_dlink != DLT_EN10MB &&
		   global_pcap_handle_dead_EN10MB) {
			return(global_pcap_handle_index_dead_EN10MB);
		}
		return(get_global_handle_index());
	}
	static inline void packet_convert_dlt_sll_to_en10(const u_char *packet_src, u_char *packet_dest, 
							  const pcap_pkthdr *header_src, pcap_pkthdr *header_dest,
							  u_int32_t packet_dst_maxlen = 0) {
		memset(packet_dest, 0, 6); // clear destination mac
		memcpy(packet_dest + 6, packet_src + 6, 6); // copy source mac
		memcpy(packet_dest + 12, packet_src + 14, 2); // copy type
		memcpy(packet_dest + 14, packet_src + 16, 
		       packet_dst_maxlen ? 
			(header_src ? min(packet_dst_maxlen - 14, header_src->caplen - 16) :  packet_dst_maxlen - 14) :
			(header_src ? header_src->caplen - 16 : 0));
		if(header_src && header_dest) {
			memcpy(header_dest, header_src, sizeof(pcap_pkthdr));
			header_dest->caplen -= 2;
			header_dest->len -= 2;
		}
	}
private:
	bool fixSyntheticTcpSeqAck(int dlt, const u_char *packet, pcap_pkthdr *header,
				   u_char **packet_new, pcap_pkthdr **header_new);
private:
	// Hot per-packet dump fields packed in first cache line
	pcap_dumper_t *handle;
	u_int64_t capsize;
	u_int64_t size;
	int dlt;
	eTypePcapDump type;
	volatile eState state;
	bool existsContent;
	// Cold open/close & TCP sequence metadata
	eTypeSpoolFile typeSpoolFile;
	string fileName;
	class Call_abstract *call;
	bool openError;
	int openAttempts;
	u_int64_t lastTimeSyslog;
	int _bufflength;
	int _asyncwrite;
	FileZipHandler::eTypeCompress _typeCompress;
	volatile int _sync_tcp_seq;
	std::map<vmIPportLink, u_int32_t> tcp_seq_by_dir;
};

pcap_dumper_t *__pcap_dump_open(pcap_t *p, eTypeSpoolFile typeSpoolFile, const char *fname, int linktype, string *errorString = NULL,
				int _bufflength = -1 , int _asyncwrite = -1, FileZipHandler::eTypeCompress _typeCompress = FileZipHandler::compress_na,
				Call_abstract *call = NULL, PcapDumper::eTypePcapDump type = PcapDumper::na);
void __pcap_dump(u_char *user, const struct pcap_pkthdr *h, const u_char *sp, bool allPackets = false);
void __pcap_dump_close(pcap_dumper_t *p, bool removeFile = false);
void __pcap_dump_flush(pcap_dumper_t *p);
char *__pcap_geterr(pcap_t *p, pcap_dumper_t *pd = NULL);
void createSimpleUdpDataPacket(u_int header_ip_offset, pcap_pkthdr **header, u_char **packet,
			       u_char *source_packet, u_char *data, unsigned int datalen, unsigned int hdrs_datalen,
			       vmIP saddr, vmIP daddr, vmPort source, vmPort dest,
			       u_int32_t time_sec, u_int32_t time_usec);
void createSimpleTcpDataPacket(u_int header_ip_offset, pcap_pkthdr **header, u_char **packet,
			       u_char *source_packet, u_char *data, unsigned int datalen,  unsigned int hdrs_datalen,
			       vmIP saddr, vmIP daddr, vmPort source, vmPort dest,
			       u_int32_t seq, u_int32_t ack_seq, u_int8_t flags,
			       u_int32_t time_sec, u_int32_t time_usec, int dlt);
void convertAnonymousInPacket(struct sHeaderPacket *header_packet, struct pcapProcessData *ppd, 
			pcap_pkthdr **header, u_char **packet,
			void *net_map, void *domain_map);
bool convertAnonymous_sip(u_char *sip_src, u_char **sip_dst, unsigned *sip_dst_length, void *_net_map, void *_domain_map);
bool convertIPs_string(string &src, string *dst, void *_net_map);
bool convertDomains_string(string &src, string &dst, void *_domain_map);
int convertIPs_header_ip(iphdr2 *src, iphdr2 **dst, void *_net_map, bool force_create = false, unsigned src_max_len = 0, u_int16_t *dst_hdr_size = NULL);

class RtpGraphSaver {
public:
	enum eStateAsyncClose {
		_sac_na,
		_sac_sent,
		_sac_completed
	};
public:
	RtpGraphSaver(class RTP *rtp);
	~RtpGraphSaver();
	bool open(eTypeSpoolFile typeSpoolFile, const char *fileName);
	void auto_open(eTypeSpoolFile typeSpoolFile, const char *fileName);
	void write(char *buffer, int length);
	void close(bool updateFilesQueue = true);
	void clearAutoOpen();
	bool isOpen() {
		return(ATOMIC_LOAD(this->handle) != NULL);
	}
	inline FileZipHandler *getFileZipHandler() {
		return(ATOMIC_LOAD(this->handle));
	}
	bool isClose() {
		return(!this->enableAutoOpen && ATOMIC_LOAD(this->handle) == NULL && ATOMIC_LOAD(state_async_close) != _sac_sent);
	}
	void setCompleteAsyncClose() {
		VM_ATOMIC_STORE_RELEASE(state_async_close, _sac_completed);
	}
	bool isOpenOrEnableAutoOpen() {
		return(isOpen() || this->enableAutoOpen);
	}
	bool isExistsContent() {
		return(this->existsContent);
	}
private:
	// Hot per-packet graph write fields first (kept in single cache line with RTP::graph)
	FileZipHandler *handle;
	bool existsContent;
	bool enableAutoOpen;
	volatile eStateAsyncClose state_async_close;
	// Cold open/close metadata
	class RTP *rtp;
	eTypeSpoolFile typeSpoolFile;
	string fileName;
};

#define AsyncClose_maxPcapThreads 32

class AsyncClose {
public:
	class AsyncCloseItem {
	public:
		AsyncCloseItem(Call_abstract *call = NULL, PcapDumper *pcapDumper = NULL, RtpGraphSaver *graphSaver = NULL,
			       eTypeSpoolFile typeSpoolFile = tsf_na, const char *file = NULL,
			       long long writeBytes = 0);
		virtual ~AsyncCloseItem() {}
		virtual void process() = 0;
		virtual bool process_ready() = 0;
		virtual void processClose() {}
		virtual FileZipHandler *getHandler() = 0;
	protected:
		void addtofilesqueue();
	protected:
		Call_abstract *call;
		string call_dirnamesqlfiles;
		int call_spoolindex;
		string call_spooldir;
		PcapDumper *pcapDumper;
		RtpGraphSaver *graphSaver;
		eTypeSpoolFile typeSpoolFile;
		string file;
		long long writeBytes;
		int dataLength;
	friend class AsyncClose;
	};
	class AsyncCloseItem_pcap : public AsyncCloseItem {
	public:
		AsyncCloseItem_pcap(pcap_dumper_t *handle, bool updateFilesQueue = false,
				    Call_abstract *call = NULL, PcapDumper *pcapDumper = NULL, 
				    eTypeSpoolFile typeSpoolFile = tsf_na, const char *file = NULL,
				    long long writeBytes = 0, bool removeFile = false)
		 : AsyncCloseItem(call, pcapDumper, NULL,
				  typeSpoolFile, file, 
				  writeBytes) {
			this->handle = handle;
			this->updateFilesQueue = updateFilesQueue;
			this->removeFile = removeFile;
			extern int opt_pcap_dump_bufflength;
			if(opt_pcap_dump_bufflength) {
				this->dataLength = ((FileZipHandler*)handle)->useBufferLength;
			}
		}
		void process() {
			__pcap_dump_close(handle, removeFile);
			if(removeFile) {
				extern int opt_pcap_dump_bufflength;
				if(!opt_pcap_dump_bufflength && !file.empty()) {
					unlink(file.c_str());
				}
			} else if(updateFilesQueue) {
				this->addtofilesqueue();
			}
			if(pcapDumper) {
				pcapDumper->setStateClose();
			}
		}
		bool process_ready() {
			return(true);
		}
		void processClose() {
			__pcap_dump_close(handle, removeFile);
			if(removeFile) {
				extern int opt_pcap_dump_bufflength;
				if(!opt_pcap_dump_bufflength && !file.empty()) {
					unlink(file.c_str());
				}
			}
		}
		FileZipHandler *getHandler() {
			return((FileZipHandler*)handle);
		}
	private:
		pcap_dumper_t *handle;
		bool updateFilesQueue;
		bool removeFile;
	};
	class AsyncWriteItem_pcap : public AsyncCloseItem {
	public:
		AsyncWriteItem_pcap(pcap_dumper_t *handle,
				    char *data, int length) {
			this->handle = handle;
			this->data = new FILE_LINE(39007) char[length];
			memcpy(this->data, data, length);
			this->dataLength = length;
			this->dataCapacity = length;
			this->ownedFromPool = false;
		}
		AsyncWriteItem_pcap(pcap_dumper_t *handle,
				    char *adoptedData, int length, int capacity, bool ownedFromPool) {
			this->handle = handle;
			this->data = adoptedData;
			this->dataLength = length;
			this->dataCapacity = capacity;
			this->ownedFromPool = ownedFromPool;
		}
		~AsyncWriteItem_pcap() {
			if(data) {
				cFixedBufferPool::release(data, dataCapacity, ownedFromPool);
				data = NULL;
			}
		}
		void process() {
			if(ownedFromPool) {
				((FileZipHandler*)handle)->directWriteToFileAdopt(&data, dataLength, dataCapacity, true);
			} else {
				((FileZipHandler*)handle)->directWriteToFile(data, dataLength);
			}
		}
		bool process_ready() {
			return(((FileZipHandler*)handle)->_writeReady());
		}
		FileZipHandler *getHandler() {
			return((FileZipHandler*)handle);
		}
	private:
		pcap_dumper_t *handle;
		char *data;
		int dataCapacity;
		bool ownedFromPool;
	};
	class AsyncCloseItem_fileZipHandler  : public AsyncCloseItem{
	public:
		AsyncCloseItem_fileZipHandler(FileZipHandler *handle, bool updateFilesQueue = false,
					      Call_abstract *call = NULL, RtpGraphSaver *graphSaver = NULL,
					      eTypeSpoolFile typeSpoolFile = tsf_na, const char *file = NULL,
					      long long writeBytes = 0)
		 : AsyncCloseItem(call, NULL, graphSaver,
				  typeSpoolFile, file, 
				  writeBytes) {
			this->handle = handle;
			this->updateFilesQueue = updateFilesQueue;
			this->dataLength = handle->useBufferLength;
		}
		void process() {
			handle->close();
			delete handle;
			if(this->updateFilesQueue) {
				this->addtofilesqueue();
			}
			if(graphSaver) {
				graphSaver->setCompleteAsyncClose();
			}
		}
		bool process_ready() {
			return(true);
		}
		void processClose() {
			handle->close();
			delete handle;
		}
		FileZipHandler *getHandler() {
			return(handle);
		}
	private:
		FileZipHandler *handle;
		bool updateFilesQueue;
	};
	class AsyncWriteItem_fileZipHandler : public AsyncCloseItem {
	public:
		AsyncWriteItem_fileZipHandler(FileZipHandler *handle,
					      char *data, int length) {
			this->handle = handle;
			this->data = new FILE_LINE(39008) char[length];
			memcpy(this->data, data, length);
			this->dataLength = length;
			this->dataCapacity = length;
			this->ownedFromPool = false;
		}
		AsyncWriteItem_fileZipHandler(FileZipHandler *handle,
					      char *adoptedData, int length, int capacity, bool ownedFromPool) {
			this->handle = handle;
			this->data = adoptedData;
			this->dataLength = length;
			this->dataCapacity = capacity;
			this->ownedFromPool = ownedFromPool;
		}
		~AsyncWriteItem_fileZipHandler() {
			if(data) {
				cFixedBufferPool::release(data, dataCapacity, ownedFromPool);
				data = NULL;
			}
		}
		void process() {
			if(ownedFromPool) {
				handle->directWriteToFileAdopt(&data, dataLength, dataCapacity, true);
			} else {
				handle->directWriteToFile(data, dataLength);
			}
		}
		bool process_ready() {
			return(handle->_writeReady());
		}
		FileZipHandler *getHandler() {
			return(handle);
		}
	private:
		FileZipHandler *handle;
		char *data;
		int dataCapacity;
		bool ownedFromPool;
	};
	class AsyncFlushMarkerItem : public AsyncCloseItem {
	public:
		AsyncFlushMarkerItem(FileZipHandler *handle, volatile bool *donePtr, bool forTar) {
			this->handle = handle;
			this->donePtr = donePtr;
			this->forTar = forTar;
			this->transferred = false;
		}
		~AsyncFlushMarkerItem() {
			if(!transferred && donePtr) {
				*donePtr = true;
			}
		}
		void process() {
			handle->flushBuffer(true);
			if(forTar && handle->tarBuffer) {
				handle->tarBuffer->forceCreateNewEmptyChunk();
				handle->tarBuffer->setForceFlush(donePtr);
			} else if(donePtr) {
				*donePtr = true;
			}
			transferred = true;
		}
		bool process_ready() {
			return(true);
		}
		FileZipHandler *getHandler() {
			return(handle);
		}
	private:
		FileZipHandler *handle;
		volatile bool *donePtr;
		bool forTar;
		bool transferred;
	};
	struct StartThreadData {
		int threadIndex;
		AsyncClose *asyncClose;
	};
public:
	AsyncClose();
	~AsyncClose();
	void startThreads(int countPcapThreads, int maxPcapThreads);
	bool addThread();
	bool removeThread();
	void add(pcap_dumper_t *handle, bool updateFilesQueue = false,
		 Call_abstract *call = NULL, PcapDumper *pcapDumper = NULL, 
		 eTypeSpoolFile typeSpoolFile = tsf_na, const char *file = NULL,
		 long long writeBytes = 0, bool removeFile = false) {
		extern int opt_pcap_dump_bufflength;
		if(!opt_pcap_dump_bufflength) {
			add(new FILE_LINE(39009) AsyncCloseItem_pcap(handle, updateFilesQueue, call, pcapDumper,
								     typeSpoolFile, file,
								     writeBytes, removeFile),
			    0, 0);
			return;
		}
		for(int pass = 0; pass < 2; pass++) {
			int useThreadOper = 0;
			unsigned int useDataIdx = 0;
			__SYNC_LOCK_USLEEP(((FileZipHandler*)handle)->_sync_userData_lock, 10);
			if(pass) {
				((FileZipHandler*)handle)->userData = 0;
			}
			if(opt_pcap_dump_bufflength) {
				if(((FileZipHandler*)handle)->userData) {
					useThreadOper = -1;
				} else {
					unsigned int size;
					unsigned int minSize = UINT_MAX;
					int minSizeIndex = 0;
					for(int i = 0; i < countPcapThreads; i++) {
						if(activeThread[i]) {
							size = q[i].size();
							if(size < minSize) {
								minSize = size;
								minSizeIndex = i;
							}
						}
					}
					((FileZipHandler*)handle)->userData = minSizeIndex + 1;
				}
			}
			useDataIdx = ((FileZipHandler*)handle)->userData;
			bool added = add(new FILE_LINE(39009) AsyncCloseItem_pcap(handle, updateFilesQueue, call, pcapDumper,
										 typeSpoolFile, file,
										 writeBytes, removeFile),
					 opt_pcap_dump_bufflength ?
					  useDataIdx - 1 :
					  0,
					 useThreadOper);
			__SYNC_UNLOCK(((FileZipHandler*)handle)->_sync_userData_lock);
			if(added) {
				break;
			}
		}
	}
	void addWrite(pcap_dumper_t *handle,
		      char *data, int length) {
		extern int opt_pcap_dump_bufflength;
		for(int pass = 0; pass < 2; pass++) {
			int useThreadOper = 0;
			unsigned int useDataIdx = 0;
			__SYNC_LOCK_USLEEP(((FileZipHandler*)handle)->_sync_userData_lock, 10);
			if(pass) {
				((FileZipHandler*)handle)->userData = 0;
			}
			if(opt_pcap_dump_bufflength) {
				if(!((FileZipHandler*)handle)->userData) {
					useThreadOper = 1;
					unsigned int size;
					unsigned int minSize = UINT_MAX;
					int minSizeIndex = 0;
					for(int i = 0; i < countPcapThreads; i++) {
						if(activeThread[i]) {
							size = q[i].size();
							if(size < minSize) {
								minSize = size;
								minSizeIndex = i;
							}
						}
					}
					((FileZipHandler*)handle)->userData = minSizeIndex + 1;
				}
			}
			useDataIdx = ((FileZipHandler*)handle)->userData;
			bool added = add(new FILE_LINE(39010) AsyncWriteItem_pcap(handle, data, length),
					 opt_pcap_dump_bufflength ?
					  useDataIdx - 1 :
					  0,
					 useThreadOper);
			__SYNC_UNLOCK(((FileZipHandler*)handle)->_sync_userData_lock);
			if(added) {
				break;
			}
		}
	}
	void add(FileZipHandler *handle, bool updateFilesQueue = false,
		 Call_abstract *call = NULL, RtpGraphSaver *graphSaver = NULL,
		 eTypeSpoolFile typeSpoolFile = tsf_na, const char *file = NULL,
		 long long writeBytes = 0) {
		for(int pass = 0; pass < 2; pass++) {
			int useThreadOper = 0;
			unsigned int useDataIdx = 0;
			__SYNC_LOCK_USLEEP(handle->_sync_userData_lock, 10);
			if(pass) {
				handle->userData = 0;
			}
			if(handle->userData) {
				useThreadOper = -1;
			} else {
				unsigned int size;
				unsigned int minSize = UINT_MAX;
				int minSizeIndex = 0;
				for(int i = 0; i < countPcapThreads; i++) {
					if(activeThread[i]) {
						size = q[i].size();
						if(size < minSize) {
							minSize = size;
							minSizeIndex = i;
						}
					}
				}
				handle->userData = minSizeIndex + 1;
			}
			useDataIdx = handle->userData;
			bool added = add(new FILE_LINE(39011) AsyncCloseItem_fileZipHandler(handle, updateFilesQueue, call, graphSaver,
											   typeSpoolFile, file,
											   writeBytes),
					 useDataIdx - 1,
					 useThreadOper);
			__SYNC_UNLOCK(handle->_sync_userData_lock);
			if(added) {
				break;
			}
		}
	}
	void addWrite(FileZipHandler *handle,
		      char *data, int length) {
		for(int pass = 0; pass < 2; pass++) {
			int useThreadOper = 0;
			unsigned int useDataIdx = 0;
			__SYNC_LOCK_USLEEP(handle->_sync_userData_lock, 10);
			if(pass) {
				handle->userData = 0;
			}
			if(!handle->userData) {
				useThreadOper = 1;
				unsigned int size;
				unsigned int minSize = UINT_MAX;
				int minSizeIndex = 0;
				for(int i = 0; i < countPcapThreads; i++) {
					if(activeThread[i]) {
						size = q[i].size();
						if(size < minSize) {
							minSize = size;
							minSizeIndex = i;
						}
					}
				}
				handle->userData = minSizeIndex + 1;
			}
			useDataIdx = handle->userData;
			bool added = add(new FILE_LINE(39012) AsyncWriteItem_fileZipHandler(handle, data, length),
					 useDataIdx - 1,
					 useThreadOper);
			__SYNC_UNLOCK(handle->_sync_userData_lock);
			if(added) {
				break;
			}
		}
	}
	void addWriteAdopt(FileZipHandler *handle,
			   char *adoptedData, int length, int capacity, bool isPcapDumper) {
		extern int opt_pcap_dump_bufflength;
		AsyncCloseItem *item = isPcapDumper ?
			(AsyncCloseItem*)(new FILE_LINE(39010) AsyncWriteItem_pcap((pcap_dumper_t*)handle, adoptedData, length, capacity, true)) :
			(AsyncCloseItem*)(new FILE_LINE(39012) AsyncWriteItem_fileZipHandler(handle, adoptedData, length, capacity, true));
		bool added = false;
		for(int pass = 0; pass < 2; pass++) {
			int useThreadOper = 0;
			unsigned int useDataIdx = 0;
			__SYNC_LOCK_USLEEP(handle->_sync_userData_lock, 10);
			if(pass) {
				handle->userData = 0;
			}
			if(!isPcapDumper || opt_pcap_dump_bufflength) {
				if(!handle->userData) {
					useThreadOper = 1;
					unsigned int size;
					unsigned int minSize = UINT_MAX;
					int minSizeIndex = 0;
					for(int i = 0; i < countPcapThreads; i++) {
						if(activeThread[i]) {
							size = q[i].size();
							if(size < minSize) {
								minSize = size;
								minSizeIndex = i;
							}
						}
					}
					handle->userData = minSizeIndex + 1;
				}
			}
			useDataIdx = handle->userData;
			int targetIdx = (!isPcapDumper || opt_pcap_dump_bufflength) ? (int)(useDataIdx - 1) : 0;
			added = add_keep_on_fail(item, targetIdx, useThreadOper);
			__SYNC_UNLOCK(handle->_sync_userData_lock);
			if(added) {
				break;
			}
		}
		if(!added) {
			delete item;
		}
	}
	bool addFlushMarker(FileZipHandler *handle, volatile bool *donePtr, bool forTar) {
		__SYNC_LOCK_USLEEP(handle->_sync_userData_lock, 10);
		unsigned int useDataIdx = handle->userData;
		if(!useDataIdx) {
			__SYNC_UNLOCK(handle->_sync_userData_lock);
			return(false);
		}
		add(new FILE_LINE(0) AsyncFlushMarkerItem(handle, donePtr, forTar), useDataIdx - 1, 0);
		__SYNC_UNLOCK(handle->_sync_userData_lock);
		return(true);
	}
	bool add_keep_on_fail(AsyncCloseItem *item, int threadIndex, int useThreadOper = 0) {
		lock(threadIndex);
		if(!activeThread[threadIndex]) {
			unlock(threadIndex);
			return(false);
		}
		if(useThreadOper) {
			useThread[threadIndex] += useThreadOper;
		}
		q[threadIndex].push_back(item);
		add_sizeOfDataInMemory(item->dataLength);
		unlock(threadIndex);
		_wake[threadIndex].notify();
		return(true);
	}
	bool add(AsyncCloseItem *item, int threadIndex, int useThreadOper = 0) {
		if(!add_keep_on_fail(item, threadIndex, useThreadOper)) {
			delete item;
			return(false);
		}
		return(true);
	}
	void processTask(int threadIndex);
	void processAll(int threadIndex);
	void processAll() {
		for(int i = 0; i < getCountThreads(); i++) {
			processAll(i);
		}
	}
	void safeTerminate();
	void preparePstatData(int threadIndex, int pstatDataIndex);
	double getCpuUsagePerc(int threadIndex, int pstatDataIndex, bool preparePstatData = true);
	int getCountThreads() {
		return(countPcapThreads);
	}
	void getQueueSize(vector<unsigned> *size, bool only_non_empty = false);
private:
	void lock(int threadIndex) {
		this->_sync[threadIndex].lock(10);
	}
	void unlock(int threadIndex) {
		this->_sync[threadIndex].unlock();
	}
	void add_sizeOfDataInMemory(size_t size) {
		extern cBuffersControl buffersControl;
		buffersControl.add__asyncwrite_size(size);
	}
	void sub_sizeOfDataInMemory(size_t size) {
		extern cBuffersControl buffersControl;
		buffersControl.sub__asyncwrite_size(size);
	}
private:
	int maxPcapThreads;
	int minPcapThreads;
	volatile int countPcapThreads;
	deque<AsyncCloseItem*> q[AsyncClose_maxPcapThreads];
	pthread_t thread[AsyncClose_maxPcapThreads];
	cPaddedSpinLock _sync[AsyncClose_maxPcapThreads];
	cAdaptiveWake _wake[AsyncClose_maxPcapThreads];
	int threadId[AsyncClose_maxPcapThreads];
	pstat_data threadPstatData[AsyncClose_maxPcapThreads][2][2];
	StartThreadData startThreadData[AsyncClose_maxPcapThreads];
	volatile uint64_t removeThreadProcessedAt_ms;
	volatile uint32_t lastThreadOperationAt_s;
	volatile uint64_t useThread[AsyncClose_maxPcapThreads];
	volatile int activeThread[AsyncClose_maxPcapThreads];
	volatile int cpuPeak[AsyncClose_maxPcapThreads];
};

#define SYSTEMD_DEFAULT_UNIT_NAME "voipmonitor.service"
class cSystemdService {
public:
	static bool isService();
	static string getUnitName();
	static string safeRestartServiceStr();
	static void detect();
private:
	static bool verifyUnit(const char *unit);
	static volatile bool detected;
	static volatile bool is_service;
	static string unit_name;
};

class RestartUpgrade {
public:
	struct sUpgradeManifestEntry {
		string filename;
		string md5;
	};
public:
	RestartUpgrade(bool upgrade = false, const char *version = NULL, const char *build = NULL, const char *url = NULL,
		       const char *md5_32 = NULL, const char *md5_64 = NULL, const char *md5_arm = NULL, const char *md5_64_ws = NULL,
		       const char *md5_arm64 = NULL, bool via_server = false);
	~RestartUpgrade();
	bool runUpgrade();
	bool createRestartScript();
	bool createSafeRunScript();
	bool checkReadyRestart();
	bool checkReadySafeRun();
	bool runRestart(int socket1, int socket2, class cClient *c_client);
	bool runGitUpgrade(const char *cmd);
	bool isOk();
	string getErrorString();
	string getRsltString();
	static bool deriveUpgradeUrls(const string &url, string *urlHttps, string *urlHttp);
	static int parseRequestedIsaLevel(const char *archOpt);
	static vector<int> getCandidateIsaLevels(int cpuIsaLevel, const char *archOpt);
	static bool parseManifest(const string &content, map<string, sUpgradeManifestEntry> *entries);
	static bool verifyBinaryRunnable(const string &binaryPath, bool strictExitZero, string *reason);
private:
	bool checkShellSafeStr(const char *str);
	bool downloadUpgradeFile(string urlHttps, string urlHttp, string destFilepathName, bool optional = false);
	bool downloadUpgradeFileViaServer(string urlForServer, string destFilepathName, bool optional = false);
	bool getUpgradeFile(const string &urlSuffix, const string &urlHttpBase, const string &destFilepathName, bool optional = false);
	bool getUpgradeTempFileName();
	bool getRestartTempScriptFileName();
	bool getSafeRunTempScriptFileName();
	string getMD5() {
		return(_arm64 ? md5_arm64 :
		       _arm ? md5_arm :
		       _64bit_ws ? md5_64_ws :
		       _64bit ? md5_64 : md5_32);
	}
	string getArchStr() {
		return(_arm64 ? "arm64" :
		       _arm ? "arm" :
		       _64bit_ws ? "64_ws" :
		       _64bit ? "64" : "32");
	}
	string getCmdLine();
	string getRunDir();
private:
	bool upgrade;
	string version;
	string build;
	string url;
	string md5_32;
	string md5_64;
	string md5_64_ws;
	string md5_arm;
	string md5_arm64;
	bool via_server;
	string upgradeTempFileName;
	string restartTempScriptFileName;
	string safeRunTempScriptFileName;
	string errorString;
	string selectedArchStr;
	bool _64bit;
	bool _64bit_ws;
	bool _arm;
	bool _arm64;
};

class VmCodecs {
public:
	bool download(string *path);
	bool findVersionOK(string *path);
private:
	int getVersion(string path);
	string pathForDownload();
	void getPaths(vector<string> *paths, bool with_opt_vmcodecs_path);
	void addPath(string path, vector<string> *paths);
};

class DownloadFile {
public:
	DownloadFile(const char *url, const char *folder, const char *filename);
	~DownloadFile();
	void setUrlMd5(const char *url_md5);
	void setGz(bool gz);
	void setExecutable(bool executable);
	void setSyslogPrefix(const char *syslog_prefix);
	bool download();
	bool createTmpFolder();
	void destroyTmpFolder();
	bool download(const char *url, const char *dst_file);
	bool unzip(const char *src, const char *dst);
	bool read_md5(const char *filename, string *md5);
	bool check_md5(const char *filename, string md5);
	bool copy(const char *src, const char *dst);
	bool chmod_executable(const char *filename);
private:
	void syslog(int type, const char *str = NULL);
private:
	string url;
	string url_md5;
	string folder;
	string filename;
	bool gz;
	bool executable;
	string syslog_prefix;
	string tmp_folder;
	string error;
	
};

class WDT {
public:
	WDT();
	~WDT();
private:
	void runScript();
	bool runScript_systemdScope();
	bool runScript_direct();
	bool runScript_bash();
	void killScript();
	void killOtherScript();
	bool createScript();
	void unlinkScript();
	string getScriptName();
	string getScriptFileName();
	string getCmdLine();
	string getRunDir();
	string getConfigFile();
private:
	pid_t pid;
};

std::string pexec(char*, int *exitCode = NULL);

class IP {
public:
	IP(vmIP ip, int mask_length = -1) {
		valid = true;
		mask_all = false;
		mask_range = false;
		this->ip = ip;
		this->mask_length = mask_length == -1 ? 0 : mask_length;
		if(mask_length > 0 && mask_length < ip.bits()) {
			this->ip = this->ip.network(mask_length);
		}
	}
	IP(const char *ip, bool autoMask = true) {
		valid = true;
		mask_all = false;
		mask_range = false;
		mask_length = 0;
		char *maskSeparator =(char*)strchr(ip, '/');
		if(maskSeparator) {
			const char *mask_str = maskSeparator + 1;
			vmIP mask_ip;
			int mask_length_num = -1;
			if(strchr(mask_str, '.') || strchr(mask_str, ':')) {
				if(mask_ip.setFromString(mask_str)) {
					for(int i = 0; i <= mask_ip.bits(); i++) {
						if(mask_ip == mask_ip.network_mask(i, true)) {
							mask_length = i;
							mask_all = i == 0;
							break;
						}
					}
					mask_range = true;
				} else {
					valid = false;
				}
			} else if(*mask_str && strlen(mask_str) <= 3 && strspn(mask_str, "0123456789") == strlen(mask_str)) {
				mask_length_num = atoi(mask_str);
			} else {
				valid = false;
			}
			*maskSeparator = 0;
			if(!this->ip.setFromString(ip)) {
				valid = false;
			}
			*maskSeparator = '/';
			if(valid) {
				if(mask_range) {
					if(mask_ip.bits() != this->ip.bits()) {
						valid = false;
					} else {
						ip_to = this->ip._or(mask_ip._not());
						this->ip = this->ip._and(mask_ip);
					}
				} else if(mask_length_num > this->ip.bits()) {
					valid = false;
				} else {
					mask_length = mask_length_num;
					if(mask_length > 0 && mask_length < this->ip.bits()) {
						this->ip = this->ip.network(mask_length);
					}
				}
			}
			if(!valid) {
				mask_all = false;
				mask_range = false;
				mask_length = 0;
			}
		} else {
			if(!this->ip.setFromString(ip)) {
				valid = false;
			}
			if(valid && autoMask) {
				for(int i = 8; i <= this->ip.bits() - 8; i += 8) {
					if(this->ip == this->ip.network(i)) {
						mask_length = i;
						break;
					}
				}
			}
		}
	}
	bool checkIP(vmIP check_ip) {
		if(!valid) {
			return(false);
		}
		if(mask_all) {
			return(true);
		}
		if(mask_range) {
			return(check_ip >= ip && check_ip <= ip_to);
		}
		if(!mask_length || mask_length == this->ip.bits()) {
			return(check_ip == ip);
		} else {
			return(ip == check_ip.network(mask_length));
		}
		return(false);
	}
	bool checkIP(const char *check_ip) {
		return(checkIP(str_2_vmIP(check_ip)));
	}
	bool isNet() {
		return(mask_all || mask_range || this->ip.is_net_mask(mask_length));
	}
	bool operator < (const IP &ip) const {
		return(this->ip < ip.ip);
	}
public:
	vmIP ip;
	vmIP ip_to;
	u_int16_t mask_length;
	bool mask_all;
	bool mask_range;
	bool valid;
};

bool needDecodePhoneNumber(const char *number);
bool decodePhoneNumber(const char *number, string *decoded);

class PhoneNumber {
public:
	enum eTypeNumber {
		_tn_norm,
		_tn_prefix,
		_tn_suffix,
		_tn_part,
		_tn_regexp,
		_tn_prefix_auto
	};
	enum eTypeInterval {
		_ti_std,
		_ti_none,
		_ti_filter
	};
public:
	PhoneNumber(const char *number, eTypeNumber type, eTypeInterval typeInterval = _ti_std) {
		if(type == _tn_prefix_auto) {
			type = strchr(number, '%') ? _tn_norm : _tn_prefix;
		}
		this->number = number;
		interval = false;
		interval_num_length = -1;
		interval_from = -1;
		interval_to = -1;
		interval_filter = false;
		interval_filter_suffix = false;
		interval_filter_from_set = false;
		interval_filter_to_set = false;
		interval_filter_from = 0;
		interval_filter_to = 0;
		if(typeInterval == _ti_filter && type == _tn_norm && setIntervalFilter()) {
			return;
		}
		size_t intervalSeparator;
		if(typeInterval == _ti_std &&
		   (intervalSeparator = this->number.find('-')) != string::npos &&
		   intervalSeparator > 0 && intervalSeparator < this->number.length() - 2) {
			string from = this->number.substr(0, intervalSeparator);
			string to = this->number.substr(intervalSeparator + 1);
			from = trim(from);
			to = trim(to);
			unsigned eqLength = 0;
			while(eqLength < from.length() && eqLength < to.length() &&
			      from[eqLength] == to[eqLength]) {
				++eqLength;
			}
			bool okOnlyDigit = true;
			for(unsigned i = eqLength; i < from.length(); i++) {
				if(!isdigit(from[i])) {
					okOnlyDigit = false;
				}
			}
			if(okOnlyDigit) {
				for(unsigned i = eqLength; i < to.length(); i++) {
					if(!isdigit(to[i])) {
						okOnlyDigit = false;
					}
				}
			}
			if(okOnlyDigit) {
				number_length = this->number.length();
				boundLeft = true;
				boundRight = true;
				wildcard = 0;
				interval = true;
				interval_eq = from.substr(0, eqLength);
				if(interval_eq.length() && interval_eq[0] == '%') {
					interval_eq = interval_eq.substr(1);
					boundLeft = false;
				}
				interval_num_length = max(from.length(), to.length()) - eqLength;
				if(from.length() > eqLength) {
					interval_from = atoi(from.c_str() + eqLength);
				}
				if(to.length() > eqLength) {
					interval_to = atoi(to.c_str() + eqLength);
				}
				return;
			}
		}
		if(this->number.size() > 1) {
			if(type == _tn_prefix) {
				if(this->number[0] != '%') {
					while(this->number.size() > 1 && this->number[this->number.size() - 1] == '%') {
						this->number.erase(this->number.length() - 1, 1);
					}
				}
			} else if(type == _tn_suffix) {
				if(this->number[this->number.size() - 1] != '%') {
					while(this->number.size() > 1 && this->number[0] == '%') {
						this->number.erase(0, 1);
					}
				}
			} else if(type == _tn_part) {
				while(this->number.size() > 1 && this->number[0] == '%') {
					this->number.erase(0, 1);
				}
				while(this->number.size() > 1 && this->number[this->number.size() - 1] == '%') {
					this->number.erase(this->number.length() - 1, 1);
				}
			}
		}
		number_length = this->number.length();
		if(this->number.find_first_of("_%") == string::npos) {
			boundLeft = type == _tn_norm || type == _tn_prefix;
			boundRight = type == _tn_norm || type == _tn_suffix;
			wildcard = 0;
		} else {
			if(this->number.size()) {
				if(type == _tn_prefix) {
					if(this->number[this->number.size() - 1] != '%') {
						this->number += '%';
					}
				} else if(type == _tn_suffix) {
					if(this->number[0] != '%') {
						this->number = '%' + this->number;
					}
				} else if(type == _tn_part) {
					if(this->number[0] != '%') {
						this->number = '%' + this->number;
					}
					if(this->number[this->number.size() - 1] != '%') {
						this->number += '%';
					}
				}
			}
			string _number = this->number;
			boundLeft = true;
			boundRight = true;
			if(_number.size() && _number[0] == '%') {
				_number.erase(0, 1);
				boundLeft = false;
			}
			if(_number.size() && _number[_number.size() - 1] == '%') {
				_number.erase(_number.length() - 1, 1);
				boundRight = false;
			}
			if(_number.find('%') == string::npos) {
				this->number = _number;
				number_length = this->number.length();
				wildcard = this->number.find('_') != string::npos ? 1 : 0;
			} else {
				wildcard = 2;
			}
		}
	}
	bool checkNumber(const char *check_number) {
		if(interval_filter) {
			return(checkIntervalFilter(check_number));
		}
		if(interval) {
			unsigned check_length = strlen(check_number);
			if(check_length <= interval_eq.length()) {
				return(false);
			}
			if(interval_eq.length()) {
				if(boundLeft && interval_num_length > 0) {
					string strCmp = check_number;
					strCmp = strCmp.substr(0, strCmp.length() - interval_num_length);
					strCmp = strCmp.substr(strCmp.length() - interval_eq.length());
					if(strcasecmp(interval_eq.c_str(), strCmp.c_str())) {
						return(false);
					}
				} else {
					if(strncasecmp(check_number, interval_eq.c_str(), interval_eq.length())) {
						return(false);
					}
				}
			}
			if(boundLeft && interval_num_length > 0) {
				if(check_length <= (unsigned)interval_num_length) {
					return(false);
				}
				int checkNum = atoi(check_number + check_length - interval_num_length);
				if(checkNum < interval_from || checkNum > interval_to) {
					return(false);
				}
			} else {
				int checkNum = atoi(string(check_number).substr(interval_eq.length(), interval_num_length).c_str());
				if((interval_from >= 0 && checkNum < interval_from) ||
				   (interval_to >= 0 && checkNum > interval_to)) {
					return(false);
				}
			}
			return(true);
		}
		if((boundLeft && boundRight) || wildcard == 2) {
			return(wildcard ?
				!strcasecmp_wildcard(check_number, number.c_str(), "_", "%") :
				!strcasecmp(check_number, number.c_str()));
		} else if(boundLeft) {
			return(wildcard ?
				!strncasecmp_wildcard(check_number, number.c_str(), number_length, "_", "%") :
				!strncasecmp(check_number, number.c_str(), number_length));
		} else if(boundRight) {
			uint length = strlen(check_number);
			if(length >= number_length) {
				return(wildcard ?
					!strcasecmp_wildcard(check_number + length - number_length, number.c_str(), "_", "%") :
					!strcasecmp(check_number + length - number_length, number.c_str()));
			} else {
				return(false);
			}
		} else {
			return(wildcard ?
				strcasestr_wildcard(check_number, number.c_str(), "_", "%") :
				strcasestr(check_number, number.c_str()));
		}
	}
	bool operator < (const PhoneNumber &phoneNumber) const {
		return(strcasecmp(this->number.c_str(), phoneNumber.number.c_str()) < 0);
	}
	struct sCmpNumber {
		bool operator () (const PhoneNumber &phoneNumber, const char *number) const {
			return(strcasecmp(phoneNumber.number.c_str(), number) < 0);
		}
	};
	struct sCmpPrefix {
		sCmpPrefix(unsigned length) {
			this->length = length;
		}
		bool operator () (const char *number, const PhoneNumber &phoneNumber) const {
			int cmp = strncasecmp(number, phoneNumber.number.c_str(), length);
			return(cmp ? cmp < 0 : phoneNumber.number.length() > length);
		}
		unsigned length;
	};
private:
	bool setIntervalFilter() {
		size_t separator = 0;
		size_t pos = 0;
		for(int i = 0; i < 2; i++) {
			while(pos < number.length() && number[pos] != '-' && !isdigit(number[pos])) {
				++pos;
			}
			size_t digits_start = pos;
			while(pos < number.length() && isdigit(number[pos])) {
				++pos;
			}
			if(pos == digits_start) {
				return(false);
			}
			if(i == 0) {
				if(pos >= number.length() || number[pos] != '-') {
					return(false);
				}
				separator = pos;
				++pos;
			} else if(pos != number.length()) {
				return(false);
			}
		}
		string from = number.substr(0, separator);
		string to = number.substr(separator + 1);
		from = trim(from);
		to = trim(to);
		unsigned eqLength = 0;
		while(eqLength < from.length() && eqLength < to.length() &&
		      from[eqLength] == to[eqLength]) {
			++eqLength;
		}
		for(unsigned i = eqLength; i < from.length(); i++) {
			if(!isdigit(from[i])) {
				return(false);
			}
		}
		for(unsigned i = eqLength; i < to.length(); i++) {
			if(!isdigit(to[i])) {
				return(false);
			}
		}
		number_length = number.length();
		boundLeft = true;
		boundRight = true;
		wildcard = 0;
		interval = true;
		interval_filter = true;
		interval_eq = from.substr(0, eqLength);
		interval_num_length = max(from.length(), to.length()) - eqLength;
		interval_filter_suffix = from[0] == '%';
		interval_filter_from_set = interval_filter_suffix || from.length() > eqLength;
		interval_filter_to_set = interval_filter_suffix || to.length() > eqLength;
		interval_filter_from = atof(from.c_str() + eqLength);
		interval_filter_to = atof(to.c_str() + eqLength);
		interval_filter_like = interval_filter_suffix || !eqLength ? interval_eq : interval_eq + "%";
		return(true);
	}
	bool checkIntervalFilter(const char *check_number) {
		unsigned check_length = strlen(check_number);
		string check_part;
		if(interval_filter_suffix) {
			unsigned left_length = check_length > (unsigned)interval_num_length ? check_length - interval_num_length : 0;
			if(strcasecmp_wildcard(string(check_number, left_length).c_str(), interval_filter_like.c_str(), "_", "%")) {
				return(false);
			}
			if(interval_num_length > 0 && check_length >= (unsigned)interval_num_length) {
				check_part = check_number + check_length - interval_num_length;
			}
		} else {
			if(interval_filter_like.length() &&
			   strcasecmp_wildcard(check_number, interval_filter_like.c_str(), "_", "%")) {
				return(false);
			}
			if(check_length > interval_eq.length()) {
				check_part = string(check_number + interval_eq.length()).substr(0, interval_num_length);
			}
		}
		double check_value = sqlNumber(check_part.c_str());
		return((!interval_filter_from_set || check_value >= interval_filter_from) &&
		       (!interval_filter_to_set || check_value <= interval_filter_to));
	}
	double sqlNumber(const char *str) {
		const char *start = str;
		while(isspace(*start)) {
			++start;
		}
		const char *end = start;
		if(*end == '+' || *end == '-') {
			++end;
		}
		bool digits = false;
		while(isdigit(*end)) {
			++end;
			digits = true;
		}
		if(*end == '.') {
			++end;
			while(isdigit(*end)) {
				++end;
				digits = true;
			}
		}
		if(!digits) {
			return(0);
		}
		if(*end == 'e' || *end == 'E') {
			const char *exponent = end + 1;
			if(*exponent == '+' || *exponent == '-') {
				++exponent;
			}
			if(isdigit(*exponent)) {
				while(isdigit(*exponent)) {
					++exponent;
				}
				end = exponent;
			}
		}
		return(atof(string(start, end - start).c_str()));
	}
public:
	std::string number;
	unsigned number_length;
	bool boundLeft;
	bool boundRight;
	int wildcard;
	bool interval;
	std::string interval_eq;
	int interval_num_length;
	int interval_from;
	int interval_to;
	bool interval_filter;
	bool interval_filter_suffix;
	bool interval_filter_from_set;
	bool interval_filter_to_set;
	double interval_filter_from;
	double interval_filter_to;
	std::string interval_filter_like;
};

class UA {
public:
	UA(const char *ua) {
		this->ua = ua;
		if(this->ua.length() && this->ua[0] == '%') {
			this->ua.erase(0, 1);
			boundLeft = false;
		} else {
			boundLeft = true;
		}
		if(this->ua.length() && this->ua[this->ua.length() - 1] == '%') {
			this->ua.erase(this->ua.length() - 1, 1);
			boundRight = false;
		} else {
			boundRight = true;
		}
		this->ua_length = this->ua.length();
	}
	bool checkUA(const char *ua) {
		if(!this->ua_length) {
			return(false);
		}
		if(boundLeft && boundRight) {
			return(!strcasecmp(ua, this->ua.c_str()));
		} else if(boundLeft) {
			return(!strncasecmp(ua, this->ua.c_str(), this->ua_length));
		} else if(boundRight) {
			uint length = strlen(ua);
			if(length >= this->ua_length) {
				return(!strcasecmp(ua + length - this->ua_length, this->ua.c_str()));
			} else {
				return(false);
			}
		} else {
			return(strcasestr(ua, this->ua.c_str()));
		}
	}
public:
	std::string ua;
	uint ua_length;
	bool boundLeft;
	bool boundRight;
};

class CheckString {
public:
	CheckString(const char *checkString, bool enableInterval = true) {
		this->checkString = checkString;
		checkString_length = this->checkString.length();
		boundLeft = false;
		boundRight = false;
		wildcard = 0;
		interval = false;
		interval_num_length = -1;
		interval_from = -1;
		interval_to = -1;
		size_t intervalSeparator;
		if(enableInterval &&
		   (intervalSeparator = this->checkString.find('-')) != string::npos &&
		   intervalSeparator > 0 && intervalSeparator < this->checkString.length() - 2) {
			string from = this->checkString.substr(0, intervalSeparator);
			string to = this->checkString.substr(intervalSeparator + 1);
			from = trim(from);
			to = trim(to);
			unsigned eqLength = 0;
			while(eqLength < from.length() && eqLength < to.length() &&
			      from[eqLength] == to[eqLength]) {
				++eqLength;
			}
			bool okOnlyDigit = true;
			for(unsigned i = eqLength; i < from.length(); i++) {
				if(!isdigit(from[i])) {
					okOnlyDigit = false;
				}
			}
			if(okOnlyDigit) {
				for(unsigned i = eqLength; i < to.length(); i++) {
					if(!isdigit(to[i])) {
						okOnlyDigit = false;
					}
				}
			}
			if(okOnlyDigit) {
				boundLeft = true;
				boundRight = true;
				interval = true;
				interval_eq = from.substr(0, eqLength);
				if(interval_eq.length() && interval_eq[0] == '%') {
					interval_eq = interval_eq.substr(1);
					boundLeft = false;
				}
				interval_num_length = max(from.length(), to.length()) - eqLength;
				if(from.length() > eqLength) {
					interval_from = atoi(from.c_str() + eqLength);
				}
				if(to.length() > eqLength) {
					interval_to = atoi(to.c_str() + eqLength);
				}
				return;
			}
		}
		string _checkString = this->checkString;
		boundLeft = true;
		boundRight = true;
		if(_checkString.size() && _checkString[0] == '%') {
			_checkString.erase(0, 1);
			boundLeft = false;
		}
		if(_checkString.size() && _checkString[_checkString.size() - 1] == '%') {
			_checkString.erase(_checkString.length() - 1, 1);
			boundRight = false;
		}
		if(_checkString.find('%') == string::npos) {
			this->checkString = _checkString;
			checkString_length = this->checkString.length();
			wildcard = this->checkString.find('_') != string::npos ? 1 : 0;
		} else {
			wildcard = 2;
		}
	}
	bool check(const char *checkString) {
		if(!checkString_length) {
			return(boundLeft && boundRight ? !checkString[0] : true);
		}
		if(interval) {
			unsigned checkStringLength = strlen(checkString);
			if(checkStringLength <= interval_eq.length()) {
				return(false);
			}
			if(interval_eq.length()) {
				if(boundLeft && interval_num_length > 0) {
					string strCmp = checkString;
					strCmp = strCmp.substr(0, strCmp.length() - interval_num_length);
					strCmp = strCmp.substr(strCmp.length() - interval_eq.length());
					if(strcasecmp(interval_eq.c_str(), strCmp.c_str())) {
						return(false);
					}
				} else {
					if(strncasecmp(checkString, interval_eq.c_str(), interval_eq.length())) {
						return(false);
					}
				}
			}
			if(boundLeft && interval_num_length > 0) {
				if(checkStringLength <= (unsigned)interval_num_length) {
					return(false);
				}
				int checkNum = atoi(checkString + checkStringLength - interval_num_length);
				if(checkNum < interval_from ||
				   checkNum > interval_to) {
					return(false);
				}
			} else {
				int checkNum = atoi(string(checkString).substr(interval_eq.length(), interval_num_length).c_str());
				if((interval_from >= 0 && checkNum < interval_from) ||
				   (interval_to >= 0 && checkNum > interval_to)) {
					return(false);
				}
			}
			return(true);
		}
		if((boundLeft && boundRight) || wildcard == 2) {
			return(wildcard ?
				!strcasecmp_wildcard(checkString, this->checkString.c_str(), "_", "%") :
				!strcasecmp(checkString, this->checkString.c_str()));
		} else if(boundLeft) {
			return(wildcard ?
				!strncasecmp_wildcard(checkString, this->checkString.c_str(), checkString_length, "_", "%") :
				!strncasecmp(checkString, this->checkString.c_str(), checkString_length));
		} else if(boundRight) {
			uint length = strlen(checkString);
			if(length >= checkString_length) {
				return(wildcard ?
					!strcasecmp_wildcard(checkString + length - checkString_length, this->checkString.c_str(), "_", "%") :
					!strcasecmp(checkString + length - checkString_length, this->checkString.c_str()));
			} else {
				return(false);
			}
		} else {
			return(wildcard ?
				strcasestr_wildcard(checkString, this->checkString.c_str(), "_", "%") :
				strcasestr(checkString, this->checkString.c_str()));
		}
	}
public:
	std::string checkString;
	uint checkString_length;
	bool boundLeft;
	bool boundRight;
	int wildcard;
	bool interval;
	std::string interval_eq;
	int interval_num_length;
	int interval_from;
	int interval_to;
};

class ListIP {
public:
	ListIP(bool autoLock = true) {
		this->autoLock = autoLock;
		_sync = 0;
		_listIP_sorted = 0;
		_listNet_sorted = 0;
		all = false;
		min_mask_length = -1;
		skip_invalid = false;
		invalid_net = false;
	}
	void setSkipInvalid() {
		skip_invalid = true;
	}
	void add(vmIP ip, int mask_length = -1) {
		if(autoLock) lock();
		IP _ip(ip, mask_length);
		if(!_ip.isNet()) {
			listIP.push_back(_ip);
		} else {
			listNet.push_back(_ip);
			if(min_mask_length < 0 || _ip.mask_length < min_mask_length) {
				min_mask_length = _ip.mask_length;
			}
		}
		if(autoLock) unlock();
	}
	void add(vmIPmask ip) {
		add(ip.ip, ip.mask);
	}
	void add(const char *ip, bool autoMask = true) {
		IP _ip(ip, autoMask);
		struct in_addr ip_numeric;
		if(!_ip.valid && skip_invalid && !strpbrk(ip, "/:%") && !inet_aton(ip, &ip_numeric)) {
			extern cResolver resolver;
			vector<vmIP> resolved_ips;
			resolver.resolve(ip, &resolved_ips, 0, cResolver::_typeResolve_default, 60);
			if(resolved_ips.size()) {
				for(unsigned i = 0; i < resolved_ips.size(); i++) {
					add(resolved_ips[i]);
				}
				return;
			}
		}
		if(autoLock) lock();
		if(_ip.valid || !skip_invalid) {
			if(_ip.mask_all) {
				all = true;
			}
			if(!_ip.isNet()) {
				listIP.push_back(_ip);
			} else {
				listNet.push_back(_ip);
				if(min_mask_length < 0 || _ip.mask_length < min_mask_length) {
					min_mask_length = _ip.mask_length;
				}
			}
		} else {
			const char *maskSeparator = strchr(ip, '/');
			if(maskSeparator && maskSeparator > ip) {
				invalid_net = true;
			}
		}
		if(autoLock) unlock();
	}
	void addComb(string &ip, ListIP *negList = NULL, bool autoMask = true);
	void addComb(const char *ip, ListIP *negList = NULL, bool autoMask = true);
	void add(vector<vmIP> *ip);
	void add(vector<vmIPmask> *net, int limit_host_bits_for_convert_to_ips = 0);
	void add_hosts(vmIPmask *net);
	bool checkIP(vmIP check_ip) {
		if(all) {
			return(true);
		}
		bool rslt =  false;
		if(autoLock) lock();
		if(listIP.size()) {
			if(!_listIP_sorted) {
				std::sort(listIP.begin(), listIP.end());
				_listIP_sorted = true;
			}
			std::vector<IP>::iterator it_ip = std::lower_bound(listIP.begin(), listIP.end(), IP(check_ip));
			if(it_ip != listIP.end() && it_ip->checkIP(check_ip)) {
				rslt = true;
			}
		}
		if(!rslt && listNet.size()) {
			if(!_listNet_sorted) {
				std::sort(listNet.begin(), listNet.end());
				_listNet_sorted = true;
			}
			std::vector<IP>::iterator it_net = std::lower_bound(listNet.begin(), listNet.end(), IP(check_ip));
			if(it_net != listNet.end() && it_net->checkIP(check_ip)) {
				rslt = true;
			} else {
				vmIP min_net = min_mask_length > 0 ? check_ip.network(min_mask_length) : vmIP();
				while(it_net != listNet.begin()) {
					--it_net;
					if(it_net->ip.bits() == check_ip.bits() && it_net->ip < min_net) {
						break;
					}
					if(it_net->checkIP(check_ip)) {
						rslt = true;
						break;
					}
				}
			}
		}
		if(autoLock) unlock();
		return(rslt);
	}
	bool checkIP(const char *check_ip) {
		return(checkIP(str_2_vmIP(check_ip)));
	}
	void clear() {
		if(autoLock) lock();
		listIP.clear();
		listNet.clear();
		all = false;
		min_mask_length = -1;
		invalid_net = false;
		if(autoLock) unlock();
	}
	bool is_empty() {
		return(!listIP.size() && !listNet.size() && !invalid_net);
	}
	bool has_invalid_net() {
		return(invalid_net);
	}
	void setNoLock() {
		lock();
		if(listIP.size() && !_listIP_sorted) {
			std::sort(listIP.begin(), listIP.end());
			_listIP_sorted = true;
		}
		if(listNet.size() && !_listNet_sorted) {
			std::sort(listNet.begin(), listNet.end());
			_listNet_sorted = true;
		}
		autoLock = false;
		unlock();
	}
	void lock() {
		__SYNC_LOCK(this->_sync);
	}
	void unlock() {
		__SYNC_UNLOCK(this->_sync);
	}
	std::vector<IP> *get_list_ip() {
		return(&listIP);
	}
private:
	std::vector<IP> listIP;
	std::vector<IP> listNet;
	bool all;
	int min_mask_length;
	bool skip_invalid;
	bool invalid_net;
	bool autoLock;
	volatile int _sync;
	volatile int _listIP_sorted;
	volatile int _listNet_sorted;
friend class GroupsIP;
};

class GroupIP {
public:
	GroupIP();
	GroupIP(unsigned id, const char *descr, const char *ip);
	unsigned getId() {
		return(id);
	}
	const char *getDescr() {
		return(descr.c_str());
	}
private:
	unsigned id;
	string descr;
	ListIP white;
	ListIP black;
friend class GroupsIP;
};

class GroupsIP {
public:
	GroupsIP();
	~GroupsIP();
	void load(class SqlDb *sqlDb = NULL);
	GroupIP *getGroup(vmIP ip);
	GroupIP *getGroup(const char *ip) {
		return(getGroup(str_2_vmIP(ip)));
	}
	unsigned getGroupId(vmIP ip) {
		GroupIP *group = getGroup(ip);
		return(group ? group->id : 0);
	}
	unsigned getGroupId(const char *ip) {
		return(getGroupId(str_2_vmIP(ip)));
	}
	string getGroupName(uint id) {
		map<unsigned, GroupIP*>::iterator it = groups.find(id);
		if(it != groups.end()) {
			return(it->second->getDescr());
		}
		return("");
	}
private:
	map<unsigned, GroupIP*> groups;
	std::map<IP, unsigned> listIP;
	std::map<IP, unsigned> listNet;
	int min_mask_length;
};

class ListPhoneNumber {
public:
	ListPhoneNumber(bool autoLock = true) {
		this->autoLock = autoLock;
		_sync = 0;
		_listPhoneNumber_sorted = 0;
		_listPrefixes_sorted = 0;
		null = false;
		need_decode_phone_number = false;
	}
	~ListPhoneNumber() {
		for(std::list<cRegExp*>::iterator iter = listRegExp.begin(); iter != listRegExp.end(); iter++) {
			delete *iter;
		}
	}
	void add(const char *number, PhoneNumber::eTypeNumber type, PhoneNumber::eTypeInterval typeInterval = PhoneNumber::_ti_std) {
		if(autoLock) lock();
		if(needDecodePhoneNumber(number)) {
			need_decode_phone_number = true;
		}
		bool regexp_format = number[0] == 'R' && number[1] == '(' && number[strlen(number) - 1] == ')';
		cRegExp *regexp = regexp_format ?
				   create_regexp(string(number).substr(2, strlen(number) - 3).c_str()) :
				   (type == PhoneNumber::_tn_regexp ? create_regexp(number) : NULL);
		if(regexp) {
			listRegExp.push_back(regexp);
		} else {
			if(regexp_format) {
				syslog(LOG_NOTICE, "invalid regexp %s - used as number", number);
			}
			PhoneNumber pn(number, type, typeInterval);
			if(!pn.wildcard && !pn.interval && pn.boundLeft) {
				if(pn.boundRight) {
					listPhoneNumber.push_back(pn);
				} else {
					listPrefixes.push_back(pn);
				}
			} else {
				listWildcards.push_back(pn);
			}
		}
		if(autoLock) unlock();
	}
	void addComb(string &number, ListPhoneNumber *negList, PhoneNumber::eTypeNumber type, bool enableNull = false, bool filterInterval = false);
	void addComb(const char *number, ListPhoneNumber *negList, PhoneNumber::eTypeNumber type, bool enableNull = false, bool filterInterval = false);
	bool checkNumber(const char *check_number) {
		if(checkNumberStr(check_number)) {
			return(true);
		}
		if(need_decode_phone_number) {
			string check_number_decoded;
			if(decodePhoneNumber(check_number, &check_number_decoded)) {
				return(checkNumberStr(check_number_decoded.c_str()));
			}
		}
		return(false);
	}
	bool checkNumberStr(const char *check_number) {
		bool rslt =  false;
		if(autoLock) lock();
		if(listPhoneNumber.size()) {
			if(!_listPhoneNumber_sorted) {
				std::sort(listPhoneNumber.begin(), listPhoneNumber.end());
				_listPhoneNumber_sorted = true;
			}
			std::vector<PhoneNumber>::iterator it_number = std::lower_bound(listPhoneNumber.begin(), listPhoneNumber.end(), check_number, PhoneNumber::sCmpNumber());
			if(it_number != listPhoneNumber.end() && it_number->checkNumber(check_number)) {
				rslt = true;
			}
		}
		if(!rslt && listPrefixes.size() <= 8) {
			for(unsigned i = 0; i < listPrefixes.size(); i++) {
				if(!listPrefixes[i].number_length || listPrefixes[i].checkNumber(check_number)) {
					rslt = true;
					break;
				}
			}
		} else if(!rslt && listPrefixes.size()) {
			if(!_listPrefixes_sorted) {
				std::sort (listPrefixes.begin(), listPrefixes.end());
				_listPrefixes_sorted = true;
			}
			if(listPrefixes[0].number.empty()) {
				rslt = true;
			}
			unsigned check_prefix_length = strlen(check_number);
			while(!rslt && check_prefix_length) {
				std::vector<PhoneNumber>::iterator it_prefix = std::upper_bound(listPrefixes.begin(), listPrefixes.end(), check_number, PhoneNumber::sCmpPrefix(check_prefix_length));
				if(it_prefix == listPrefixes.begin()) {
					break;
				}
				--it_prefix;
				if(it_prefix->checkNumber(check_number)) {
					rslt = true;
				} else {
					unsigned eq_length = 0;
					while(eq_length < check_prefix_length && eq_length < it_prefix->number.length() &&
					      tolower(check_number[eq_length]) == tolower(it_prefix->number[eq_length])) {
						++eq_length;
					}
					check_prefix_length = eq_length;
				}
			}
		}
		if(!rslt && listWildcards.size()) {
			for(std::vector<PhoneNumber>::iterator iter = listWildcards.begin(); iter != listWildcards.end(); iter++) {
				if(iter->checkNumber(check_number)) {
					rslt = true;
					break;
				}
			}
		}
		if(!rslt && listRegExp.size()) {
			for(std::list<cRegExp*>::iterator iter = listRegExp.begin(); iter != listRegExp.end(); iter++) {
				if((*iter)->match(check_number) > 0) {
					rslt = true;
					break;
				}
			}
		}
		if(!rslt && null && !check_number[strspn(check_number, " ")]) {
			rslt = true;
		}
		if(autoLock) unlock();
		return(rslt);
	}
	void clear() {
		if(autoLock) lock();
		listPhoneNumber.clear();
		listPrefixes.clear();
		listWildcards.clear();
		for(std::list<cRegExp*>::iterator iter = listRegExp.begin(); iter != listRegExp.end(); iter++) {
			delete *iter;
		}
		listRegExp.clear();
		null = false;
		need_decode_phone_number = false;
		if(autoLock) unlock();
	}
	bool is_empty() {
		return(!listPhoneNumber.size() && !listPrefixes.size() && !listWildcards.size() && !listRegExp.size() && !null);
	}
	void setNoLock() {
		lock();
		if(listPhoneNumber.size() && !_listPhoneNumber_sorted) {
			std::sort(listPhoneNumber.begin(), listPhoneNumber.end());
			_listPhoneNumber_sorted = true;
		}
		if(listPrefixes.size() && !_listPrefixes_sorted) {
			std::sort(listPrefixes.begin(), listPrefixes.end());
			_listPrefixes_sorted = true;
		}
		autoLock = false;
		unlock();
	}
	void lock() {
		__SYNC_LOCK(this->_sync);
	}
	void unlock() {
		__SYNC_UNLOCK(this->_sync);
	}
private:
	std::vector<PhoneNumber> listPhoneNumber;
	std::vector<PhoneNumber> listPrefixes;
	std::vector<PhoneNumber> listWildcards;
	std::list<cRegExp*> listRegExp;
	bool null;
	bool need_decode_phone_number;
	bool autoLock;
	volatile int _sync;
	volatile int _listPhoneNumber_sorted;
	volatile int _listPrefixes_sorted;
};

class ListUA {
public:
	ListUA(bool autoLock = true) {
		this->autoLock = autoLock;
		_sync = 0;
	}
	void add(const char *ua) {
		if(autoLock) lock();
		listUA.push_back(UA(ua));
		if(autoLock) unlock();
	}
	void addComb(string &ua, ListUA *negList = NULL,
		     bool enableSpaceSeparator = false, const char *separators = NULL, const char *separatorsSeparator = NULL);
	void addComb(const char *ua, ListUA *negList = NULL,
		     bool enableSpaceSeparator = false, const char *separators = NULL, const char *separatorsSeparator = NULL);
	bool checkUA(const char *check_ua) {
		bool rslt =  false;
		if(autoLock) lock();
		for(size_t i = 0; i < listUA.size(); i++) {
			if(listUA[i].checkUA(check_ua)) {
				rslt = true;
				break;
			}
		}
		if(autoLock) unlock();
		return(rslt);
	}
	void clear() {
		if(autoLock) lock();
		listUA.clear();
		if(autoLock) unlock();
	}
	size_t size() {
		return(listUA.size());
	}
	bool is_empty() {
		return(!listUA.size());
	}
	void lock() {
		__SYNC_LOCK(this->_sync);
	}
	void unlock() {
		__SYNC_UNLOCK(this->_sync);
	}
private:
	std::vector<UA> listUA;
	bool autoLock;
	volatile int _sync;
};

class ListCheckString {
public:
	ListCheckString(bool autoLock = true) {
		this->autoLock = autoLock;
		_sync = 0;
		null = false;
	}
	ListCheckString(const ListCheckString &other) {
		autoLock = other.autoLock;
		_sync = 0;
		listCheckString = other.listCheckString;
		null = other.null;
		regExpCopy(other);
	}
	~ListCheckString() {
		regExpClear();
	}
	ListCheckString &operator=(const ListCheckString &other) {
		if(this != &other) {
			listCheckString = other.listCheckString;
			null = other.null;
			regExpClear();
			regExpCopy(other);
		}
		return(*this);
	}
	void add(const char *checkString, bool enableInterval = true) {
		if(autoLock) lock();
		unsigned length = strlen(checkString);
		if(length > 3 && checkString[0] == 'R' && checkString[1] == '(' && checkString[length - 1] == ')') {
			cRegExp *regexp = create_regexp(string(checkString).substr(2, length - 3).c_str());
			if(regexp) {
				listRegExp.push_back(regexp);
			} else {
				syslog(LOG_NOTICE, "invalid regexp %s - used as string", checkString);
				listCheckString.push_back(CheckString(checkString, enableInterval));
			}
		} else {
			listCheckString.push_back(CheckString(checkString, enableInterval));
		}
		if(autoLock) unlock();
	}
	void addComb(string &checkString, ListCheckString *negList = NULL, 
		     bool enableSpaceSeparator = true, const char *separators = NULL, const char *separatorsSeparator = NULL,
		     bool enableNoSplitBorders = false, bool enableNull = false, bool enableInterval = true);
	void addComb(const char *checkString, ListCheckString *negList = NULL, 
		     bool enableSpaceSeparator = true, const char *separators = NULL, const char *separatorsSeparator = NULL,
		     bool enableNoSplitBorders = false, bool enableNull = false, bool enableInterval = true);
	bool check(const char *checkString) {
		bool rslt =  false;
		if(autoLock) lock();
		for(size_t i = 0; i < listCheckString.size(); i++) {
			if(listCheckString[i].check(checkString)) {
				rslt = true;
				break;
			}
		}
		if(!rslt && listRegExp.size()) {
			for(std::list<cRegExp*>::iterator iter = listRegExp.begin(); iter != listRegExp.end(); iter++) {
				if((*iter)->match(checkString) > 0) {
					rslt = true;
					break;
				}
			}
		}
		if(!rslt && null && !checkString[strspn(checkString, " ")]) {
			rslt = true;
		}
		if(autoLock) unlock();
		return(rslt);
	}
	void clear() {
		if(autoLock) lock();
		listCheckString.clear();
		regExpClear();
		null = false;
		if(autoLock) unlock();
	}
	size_t size() {
		return(listCheckString.size() + listRegExp.size() + (null ? 1 : 0));
	}
	bool is_empty() {
		return(!listCheckString.size() && !listRegExp.size() && !null);
	}
	void setNoLock() {
		lock();
		autoLock = false;
		unlock();
	}
	void lock() {
		__SYNC_LOCK(this->_sync);
	}
	void unlock() {
		__SYNC_UNLOCK(this->_sync);
	}
private:
	void regExpClear() {
		for(std::list<cRegExp*>::iterator iter = listRegExp.begin(); iter != listRegExp.end(); iter++) {
			delete *iter;
		}
		listRegExp.clear();
	}
	void regExpCopy(const ListCheckString &other) {
		for(std::list<cRegExp*>::const_iterator iter = other.listRegExp.begin(); iter != other.listRegExp.end(); iter++) {
			listRegExp.push_back(new FILE_LINE(0) cRegExp((*iter)->getPattern()));
		}
	}
private:
	std::vector<CheckString> listCheckString;
	std::list<cRegExp*> listRegExp;
	bool null;
	bool autoLock;
	volatile int _sync;
};

class ListIP_wb {
public:
	ListIP_wb(bool autoLock = true);
	void addWhite(string &ip, bool autoMask = true);
	void addWhite(const char *ip, bool autoMask = true);
	void addBlack(string &ip, bool autoMask = true);
	void addBlack(const char *ip, bool autoMask = true);
	void setSkipInvalid() {
		white.setSkipInvalid();
		black.setSkipInvalid();
	}
	bool checkIP(vmIP check_ip, bool *findInBlackList = NULL) {
		if(findInBlackList) {
			*findInBlackList = false;
		}
		if(!white.is_empty() && !white.checkIP(check_ip)) {
			return(false);
		}
		if(checkBlack(check_ip)) {
			if(findInBlackList) {
				*findInBlackList = true;
			}
			return(false);
		}
		return(true);
	}
	bool checkIP(const char *check_ip) {
		return(checkIP(str_2_vmIP(check_ip)));
	}
	bool checkWhite(vmIP check_ip) {
		return(!white.is_empty() && white.checkIP(check_ip));
	}
	bool checkBlack(vmIP check_ip) {
		return(!black.is_empty() &&
		       (black.checkIP(check_ip) || (black.has_invalid_net() && check_ip.isSet())));
	}
	int checkIP_sql(vmIP check_ip) {
		if(black.checkIP(check_ip)) {
			return(0);
		}
		if(!white.is_empty() && !white.checkIP(check_ip)) {
			return(white.has_invalid_net() ? -1 : 0);
		}
		return(black.has_invalid_net() && check_ip.isSet() ? -1 : 1);
	}
	bool whiteIsEmpty() {
		return(white.is_empty());
	}
	bool is_empty() {
		return(white.is_empty() && black.is_empty());
	}
	void setNoLock() {
		white.setNoLock();
		black.setNoLock();
	}
private:
	ListIP white;
	ListIP black;
};

class ListPhoneNumber_wb {
public:
	ListPhoneNumber_wb(bool autoLock = true);
	void addWhite(string &number, PhoneNumber::eTypeNumber type, bool enableNull = false, bool filterInterval = false);
	void addWhite(const char *number, PhoneNumber::eTypeNumber type, bool enableNull = false, bool filterInterval = false);
	void addBlack(string &number, PhoneNumber::eTypeNumber type, bool enableNull = false, bool filterInterval = false);
	void addBlack(const char *number, PhoneNumber::eTypeNumber type, bool enableNull = false, bool filterInterval = false);
	bool checkNumber(const char *check_number, bool *findInBlackList = NULL) {
		if(findInBlackList) {
			*findInBlackList = false;
		}
		if(!white.is_empty() && !white.checkNumber(check_number)) {
			return(false);
		}
		if(!black.is_empty() && black.checkNumber(check_number)) {
			if(findInBlackList) {
				*findInBlackList = true;
			}
			return(false);
		}
		return(true);
	}
	bool checkWhite(const char *check_number) {
		return(!white.is_empty() && white.checkNumber(check_number));
	}
	bool checkBlack(const char *check_number) {
		return(!black.is_empty() && black.checkNumber(check_number));
	}
	bool whiteIsEmpty() {
		return(white.is_empty());
	}
	bool is_empty() {
		return(white.is_empty() && black.is_empty());
	}
	void setNoLock() {
		white.setNoLock();
		black.setNoLock();
	}
private:
	ListPhoneNumber white;
	ListPhoneNumber black;
};

class ListUA_wb {
public:
	ListUA_wb(bool autoLock = true);
	void addWhite(string &ua,
		      bool enableSpaceSeparator = false, const char *separators = NULL, const char *separatorsSeparator = NULL);
	void addWhite(const char *ua,
		      bool enableSpaceSeparator = false, const char *separators = NULL, const char *separatorsSeparator = NULL);
	void addBlack(string &ua,
		      bool enableSpaceSeparator = false, const char *separators = NULL, const char *separatorsSeparator = NULL);
	void addBlack(const char *ua,
		      bool enableSpaceSeparator = false, const char *separators = NULL, const char *separatorsSeparator = NULL);
	bool checkUA(const char *check_ua, bool *findInBlackList = NULL) {
		if(findInBlackList) {
			*findInBlackList = false;
		}
		if(white.size() && !white.checkUA(check_ua)) {
			return(false);
		}
		if(black.size() && black.checkUA(check_ua)) {
			if(findInBlackList) {
				*findInBlackList = true;
			}
			return(false);
		}
		return(true);
	}
private:
	ListUA white;
	ListUA black;
};

class ListCheckString_wb {
public:
	ListCheckString_wb(bool autoLock = true);
	void addWhite(string &checkString, 
		      bool enableSpaceSeparator = true, const char *separators = NULL, const char *separatorsSeparator = NULL,
		      bool enableNoSplitBorders = false, bool enableNull = false, bool enableInterval = true);
	void addWhite(const char *checkString, 
		      bool enableSpaceSeparator = true, const char *separators = NULL, const char *separatorsSeparator = NULL,
		      bool enableNoSplitBorders = false, bool enableNull = false, bool enableInterval = true);
	void addBlack(string &checkString, 
		      bool enableSpaceSeparator = true, const char *separators = NULL, const char *separatorsSeparator = NULL,
		      bool enableNoSplitBorders = false, bool enableNull = false, bool enableInterval = true);
	void addBlack(const char *checkString, 
		      bool enableSpaceSeparator = true, const char *separators = NULL, const char *separatorsSeparator = NULL,
		      bool enableNoSplitBorders = false, bool enableNull = false, bool enableInterval = true);
	bool check(const char *checkString, bool *findInBlackList = NULL) {
		if(findInBlackList) {
			*findInBlackList = false;
		}
		if(white.size() && !white.check(checkString)) {
			return(false);
		}
		if(black.size() && black.check(checkString)) {
			if(findInBlackList) {
				*findInBlackList = true;
			}
			return(false);
		}
		return(true);
	}
	bool checkWhite(const char *checkString) {
		return(white.size() && white.check(checkString));
	}
	bool checkBlack(const char *checkString) {
		return(black.size() && black.check(checkString));
	}
	bool whiteIsEmpty() {
		return(!white.size());
	}
	bool is_empty() {
		return(white.is_empty() && black.is_empty());
	}
	void setNoLock() {
		white.setNoLock();
		black.setNoLock();
	}
private:
	ListCheckString white;
	ListCheckString black;
};

#define ParsePacket_std_max 100
#define ParsePacket_custom_max 100

class ParsePacket {
public:
	enum eTypeNode {
		typeNode_std,
		typeNode_checkSip,
		typeNode_custom
	};
	struct ppContentItemX {
		ppContentItemX() {
			offset = 0;
			length = 0;
		}
		void trim(const char *data) {
			while(length && data[offset + length - 1] == ' ') {
				--length;
			}
			while(length && data[offset] == ' ') {
				++offset;
				--length;
			}
		}
		u_int32_t offset;
		u_int32_t length;
	};
	struct ppContentsX {
		ppContentsX() {
			clean();
		}
		inline void clean() {
			memset(&std, 0, sizeof(std));
			memset(&custom, 0, sizeof(custom));
			doubleEndLine = NULL;
			doubleEndLineSize = 0;
			contentLength = -1;
			parseDataPtr = NULL;
			sip = false;
		}
		inline u_int32_t parse(char *data, unsigned long datalen, bool clean) {
			extern ParsePacket _parse_packet_global_process_packet;
			if(clean) {
				this->clean();
			}
			return(_parse_packet_global_process_packet.parseData(data, datalen, this));
		}
		inline const char *getContentData(const char *nodeName, u_int32_t *dataLength) {
			extern ParsePacket _parse_packet_global_process_packet;
			while(*nodeName == '\n') {
				++nodeName;
			}
			unsigned nodeLength = 0;
			while(nodeName[nodeLength]) {
				++nodeLength;
			}
			ppNode *node = _parse_packet_global_process_packet.getNode(nodeName, nodeLength, NULL);
			if(node) {
				ppContentItemX *contentItem = node->getPointerToItem(this);
				if(contentItem->length) {
					*dataLength = contentItem->length;
					return(parseDataPtr + contentItem->offset);
				}
			}
			*dataLength = 0;
			return(NULL);
		}
		inline std::string getContentString(const char *nodeName) {
			u_int32_t dataLength = 0;
			const char *contentData = getContentData(nodeName, &dataLength);
			if(contentData && dataLength) {
				return(std::string(contentData, dataLength));
			}
			return("");
		}
		inline const char *getParseData() {
			return(parseDataPtr);
		}
		inline bool isSip() {
			return(sip);
		}
		void debugData() {
			extern ParsePacket _parse_packet_global_process_packet;
			_parse_packet_global_process_packet.debugData(this);
		}
		ppContentItemX std[ParsePacket_std_max];
		ppContentItemX custom[ParsePacket_custom_max];
		char *doubleEndLine;
		u_int8_t doubleEndLineSize;
		int32_t contentLength;
		const char *parseDataPtr;
		bool sip;
	};
	struct ppNode {
		ppNode();
		~ppNode();
		void addNode(const char *nodeName, eTypeNode typeNode, int nodeIndex, bool isContentLength);
		void removeNode(const char *nodeName);
		ppContentItemX *getContent(const char *nodeName, ppContentsX *contents, ppNode **node_rslt, u_int32_t *namelength_rslt = NULL, 
					   u_int32_t namelength = 0, u_int32_t namelength_limit = UINT_MAX) {
			if(!leaf) {
				if(!*nodeName) {
					return(NULL);
				}
				unsigned char nodeChar = (unsigned char)*nodeName;
				if(nodeChar >= 'A' && nodeChar <= 'Z') {
					nodeChar -= 'A' - 'a';
				}
				if(nodes[nodeChar]) {
					++namelength;
					if(namelength > namelength_limit) {
						return(NULL);
					}
					ppNode *node = (ppNode*)nodes[nodeChar];
					return(node->getContent(nodeName + 1, contents, node_rslt, namelength_rslt, 
								namelength, namelength_limit));
				} else {
					return(NULL);
				}
			} else {
				if(namelength_rslt) {
					*namelength_rslt = namelength;
				}
				if(node_rslt) {
					*node_rslt = this;
				}
				if(contents) {
					switch(typeNode) {
					case typeNode_std:
						return(contents->std[nodeIndex].offset ? &contents->std[nodeIndex] : NULL);
					case typeNode_custom:
						return(contents->custom[nodeIndex].offset ? &contents->custom[nodeIndex] : NULL);
					case typeNode_checkSip:
						return(NULL);
					}
				} else {
					return((ppContentItemX*)true);
				}
			}
			return(NULL);
		}
		bool isSetNode(ppContentsX *contents) {
			return((typeNode == typeNode_std && contents->std[this->nodeIndex].length) ||
			       (typeNode == typeNode_custom && contents->custom[this->nodeIndex].length));
		}
		ppContentItemX *getPointerToItem(ppContentsX *contents) {
			return(typeNode == typeNode_std ? &contents->std[this->nodeIndex] :
			       typeNode == typeNode_custom ? &contents->custom[this->nodeIndex] : NULL);
		}
		void init_node();
		void init_subnodes();
		void debugData(ppContentsX *contents, ParsePacket *parsePacket);
		volatile ppNode *nodes[256];
		bool leaf;
		eTypeNode typeNode;
		int nodeIndex;
		bool isContentLength;
	};
public:
	ParsePacket();
	~ParsePacket();
	void setStdParse();
	void clearNodes();
	void addNode(const char *nodeName, bool isContentLength = false);
	void addCustomNode(const char *nodeName);
	void prepareCustomNode(const char *nodeName);
	void applyCustomNodes();
	void removeCustomNode(const char *nodeName);
	void addNodeCheckSip(const char *nodeName);
	ppNode *getNode(const char *data, u_int32_t datalength, u_int32_t *namelength_rslt) {
		ppNode *node;
		if(root->getContent(data, NULL, &node, namelength_rslt, 
				    0, datalength)) {
			return(node);
		}
		return(NULL);
	}
	bool isSipContent(const char *data, u_int32_t datalength) {
		if(rootCheckSip &&
		   rootCheckSip->getContent(data, NULL, NULL, NULL,
					    0, datalength)) {
			return(true);
		}
		return(false);
	}
	u_int32_t parseData(char *data, unsigned long datalen, ppContentsX *contents);
	void free();
	void debugData(ppContentsX *contents);
	void refreshIfNeed();
	void setSkipFreeOnTermination() { skipFreeOnTermination = true; }
private:
	std::vector<string> nodesStd;
	std::vector<string> nodesCheckSip;
	std::vector<string> nodesCustom;
	std::vector<string> nodesCustom_prepare;
	ppNode *root;
	ppNode *rootCheckSip;
	bool skipFreeOnTermination;
	unsigned long timeSync_SIP_HEADERfilter;
	unsigned long timeSync_custom_headers_cdr;
	unsigned long timeSync_custom_headers_message;
	unsigned long timeSync_custom_headers_sip_msg;
};

class SafeAsyncQueue_base {
public:
	SafeAsyncQueue_base();
	virtual ~SafeAsyncQueue_base();
	static bool isRunTimerThread();
	static void stopTimerThread(bool wait = false);
protected:
	void addToSaq();
	void removeFromSaq();
	virtual void timerEv(u_int64_t time_ms) = 0;
private:
	static void timerThread();
	static void lock_list_saq() {
		__SYNC_LOCK(_sync_list_saq);
	}
	static void unlock_list_saq() {
		__SYNC_UNLOCK(_sync_list_saq);
	}
private:
	static list<SafeAsyncQueue_base*> list_saq;
	static pthread_t timer_thread;
	static volatile int _sync_list_saq;
	static bool runTimerThread;
	static bool terminateTimerThread;
friend void *_SafeAsyncQueue_timerThread(void *arg);
};

template<class type_queue_item>
class SafeAsyncQueue : public SafeAsyncQueue_base {
public:
	SafeAsyncQueue(unsigned shiftInterval_ms = 500);
	~SafeAsyncQueue();
	void push(type_queue_item &item);
	bool pop(type_queue_item *item, bool remove = true);
	void shiftPush();
	u_int32_t getSize() {
		return(size);
	}
protected:
	void timerEv(u_int64_t time_ms);
private:
	void incSize() {
		lock_size();
		__SYNC_INC(size);
		unlock_size();
	}
	void decSize() {
		lock_size();
		if(size > 0) {
			__SYNC_DEC(size);
		}
		unlock_size();
	}
	void lock_queue() {
		__SYNC_LOCK(_sync_queue);
	}
	void unlock_queue() {
		__SYNC_UNLOCK(_sync_queue);
	}
	void lock_push_queue() {
		__SYNC_LOCK(_sync_push_queue);
	}
	void unlock_push_queue() {
		__SYNC_UNLOCK(_sync_push_queue);
	}
	void lock_pop_queue() {
		__SYNC_LOCK(_sync_pop_queue);
	}
	void unlock_pop_queue() {
		__SYNC_UNLOCK(_sync_pop_queue);
	}
	void lock_size() {
		__SYNC_LOCK(_sync_size);
	}
	void unlock_size() {
		__SYNC_UNLOCK(_sync_size);
	}
private:
	deque<type_queue_item> *push_queue;
	deque<type_queue_item> *pop_queue;
	deque<deque<type_queue_item>*> queueItems;
	unsigned shiftInterval_ms;
	unsigned long long lastShiftTime_ms;
	volatile u_int32_t size;
	volatile int _sync_queue;
	volatile int _sync_push_queue;
	volatile int _sync_pop_queue;
	volatile int _sync_size;
};

template<class type_queue_item>
SafeAsyncQueue<type_queue_item>::SafeAsyncQueue(unsigned shiftInterval_ms) {
	push_queue = NULL;
	pop_queue = NULL;
	this->shiftInterval_ms = shiftInterval_ms;
	lastShiftTime_ms = 0;
	size = 0;
	_sync_queue = 0;
	_sync_push_queue = 0;
	_sync_pop_queue = 0;
	_sync_size = 0;
	addToSaq();
}

template<class type_queue_item>
SafeAsyncQueue<type_queue_item>::~SafeAsyncQueue() {
	removeFromSaq();
	lock_queue();
	lock_push_queue();
	lock_pop_queue();
	while(queueItems.size()) {
		delete queueItems.front();
		queueItems.pop_front();
	}
	if(push_queue) {
		delete push_queue;
	}
	if(pop_queue) {
		delete pop_queue;
	}
	unlock_pop_queue();
	unlock_push_queue();
	unlock_queue();
}

template<class type_queue_item>
void SafeAsyncQueue<type_queue_item>::push(type_queue_item &item) {
	lock_push_queue();
	if(!push_queue) {
		push_queue = new FILE_LINE(39013) deque<type_queue_item>;
	}
	push_queue->push_back(item);
	incSize();
	unlock_push_queue();
}

template<class type_queue_item>
bool SafeAsyncQueue<type_queue_item>::pop(type_queue_item *item, bool remove) {
	bool rslt = false;
	lock_pop_queue();
	if(!pop_queue || !pop_queue->size()) {
		if(pop_queue) {
			delete pop_queue;
			pop_queue = NULL;
		}
		lock_queue();
		if(queueItems.size()) {
			pop_queue = queueItems.front();
			queueItems.pop_front();
		}
		unlock_queue();
	}
	if(pop_queue && pop_queue->size()) {
		*item = pop_queue->front();
		rslt = true;
		if(remove) {
			pop_queue->pop_front();
			if(!pop_queue->size()) {
				delete pop_queue;
				pop_queue = NULL;
			}
			decSize();
		}
	}
	unlock_pop_queue();
	return(rslt);
}

template<class type_queue_item>
void SafeAsyncQueue<type_queue_item>::timerEv(u_int64_t time_ms) {
	if(time_ms >= lastShiftTime_ms + shiftInterval_ms) {
		shiftPush();
		lastShiftTime_ms = time_ms;
	}
}

template<class type_queue_item>
void SafeAsyncQueue<type_queue_item>::shiftPush() {
	lock_queue();
	lock_push_queue();
	if(push_queue && push_queue->size()) {
		queueItems.push_back(push_queue);
		push_queue = NULL;
	}
	unlock_push_queue();
	unlock_queue();
}


class AutoDeleteAtExit {
public:
	void add(const char *file);
	~AutoDeleteAtExit();
private:
	vector<string> files;
};

pcap_t* pcap_open_offline_zip(const char *filename, char *errbuff, string *tempFileName = NULL);
string gunzipToTemp(const char *zipFilename, string *error, bool autoDeleteAtExit, string *tempFileName = NULL);
string _gunzip_s(const char *zipFilename, const char *unzipFilename);
string __gunzip_s(FILE *zip, FILE *unzip);
int __gunzip(FILE *zip, FILE *unzip);
bool isGzip(const char *zipFilename);
bool isZstd(const char *zipFilename);

string url_encode(const string &value);
string json_encode(const char *str);
string json_encode(const string &value);

char * gettag_json(const char *data, const char *tag, unsigned *contentlen, char *dest, unsigned destlen);
char * gettag_json(const char *data, const char *tag, string *dest);
char * gettag_json(const char *data, const char *tag, unsigned *dest, unsigned dest_not_exists = 0);

int getbranch_xml(const char *branch, const char *str, list<string> *rslt);
int getbranch_xml(const char *branch, const char *str, unsigned str_length, list<string> *rslt);
string gettag_xml(const char *tag, const char *str);
string gettag_xml(const char *tag, const char *str, unsigned str_length);
string getvalue_xml(const char *branch, const char *str);
string getvalue_xml(const char *branch, const char *str, unsigned str_length);

class SocketSimpleBufferWrite {
public:
	SocketSimpleBufferWrite(const char *name, ip_port ipPort, bool udp = false, uint64_t maxSize = 100ul * 1024 * 1024);
	~SocketSimpleBufferWrite();
	void startWriteThread();
	void stopWriteThread();
	void addData(void *data1, u_int32_t dataLength1,
		     void *data2 = NULL, u_int32_t dataLength2 = 0);
private:
	void write();
	bool socketGetHost();
	bool socketConnect();
	bool socketClose();
	bool socketWrite(void *data, u_int32_t dataLength);
	void flushData();
	void lock_data() {
		__SYNC_LOCK(this->_sync_data);
	}
	void unlock_data() {
		__SYNC_UNLOCK(this->_sync_data);
	}
	void add_size(size_t size) {
		__SYNC_ADD(this->_size_all, size);
	}
	void sub_size(size_t size) {
		__SYNC_SUB(this->_size_all, size);
	}
private:
	string name;
	ip_port ipPort;
	bool udp;
	u_int64_t maxSize;
	queue<SimpleBuffer*> data;
	vmIP socketHostIP;
	string socketHostScope;
	int socketHandle;
	pthread_t writeThreadHandle;
	volatile int _sync_data;
	volatile uint64_t _size_all;
	u_int64_t lastTimeSyslogFullData;
friend void *_SocketSimpleBufferWrite_writeFunction(void *arg);
};

class TrafficDumper {
public:
	enum eBy {
		_byDlt,
		_byInterface
	};
	enum eMalformedSource {
		_msNone = 0,
		_msBadFragHeader,
		_msBadFragHeaderEncaps,
		_msBadFragHeaderPq,
		_msBadFragHeaderEncapsPq,
		_msBadIpVersion,
		_msBadIpLength,
		_msCaplenGtLen,
		_msDataOffset
	};
	struct sDumperKeyByDlt {
		eMalformedSource source;
		int dlt;
		sDumperKeyByDlt(eMalformedSource source, int dlt) {
			this->source = source;
			this->dlt = dlt;
		}
		inline bool operator < (const sDumperKeyByDlt &other) const {
			if(source != other.source) {
				return(source < other.source);
			}
			return(dlt < other.dlt);
		}
	};
	struct sDumperKeyByInterface {
		eMalformedSource source;
		string interface_name;
		sDumperKeyByInterface(eMalformedSource source, const char *interface_name) {
			this->source = source;
			this->interface_name = interface_name ? interface_name : "";
		}
		inline bool operator < (const sDumperKeyByInterface &other) const {
			if(source != other.source) {
				return(source < other.source);
			}
			return(interface_name < other.interface_name);
		}
	};
	struct sDumperDef {
		string prefix;
		string path;
		u_int32_t time;
		u_int32_t rotate_interval;
		eBy by;
		set<vmIP> src_ips;
		vector<vmIPmask> src_nets;
		set<vmIP> dst_ips;
		vector<vmIPmask> dst_nets;
		set<vmIP> ips;
		vector<vmIPmask> nets;
		set<vmPort> src_ports;
		set<vmPort> dst_ports;
		set<vmPort> ports;
		bool only_fragmented;
		bool malformed;
		map<sDumperKeyByDlt, PcapDumper*> dumpers_by_dlt;
		map<sDumperKeyByInterface, PcapDumper*> dumpers_by_interface;
		bool enabled;
		sDumperDef(const char *prefix) {
			this->prefix = prefix;
			this->time = 0;
			this->rotate_interval = 0;
			this->by = _byDlt;
			only_fragmented = false;
			malformed = false;
			enabled = false;
		}
		~sDumperDef();
		bool hasFilter() {
			return(!src_ips.empty() || !src_nets.empty() ||
			       !dst_ips.empty() || !dst_nets.empty() ||
			       !ips.empty() || !nets.empty() ||
			       !src_ports.empty() ||
			       !dst_ports.empty() ||
			       !ports.empty() ||
			       only_fragmented);
		}
		void clearFilter() {
			src_ips.clear(); src_nets.clear();
			dst_ips.clear(); dst_nets.clear();
			ips.clear(); nets.clear();
			src_ports.clear(); dst_ports.clear();
			ports.clear();
			only_fragmented = false;
		}
	};
public:
	TrafficDumper(const char *path, eBy by = _byDlt, bool force_flush = false);
	~TrafficDumper();
	void setDefinedDefaultDumper() { default_dumper_is_defined = true; }
	bool isDefinedDefaultDumper() { return(default_dumper_is_defined); }
	void setForceFlush(bool ff) { force_flush = ff; }
	bool getForceFlush() { return force_flush; }
	void dump(pcap_pkthdr* header, u_char* packet, int dlt, const char *interfaceName, u_int16_t header_ip_offset);
	void dumpMalformed(pcap_pkthdr* header, u_char* packet, int dlt, const char *interfaceName, eMalformedSource source);
	sDumperDef *addDumper(const char *prefix);
	bool removeDumper(const char *prefix);
	sDumperDef *getDumper(const char *prefix);
	sDumperDef *getDefaultDumper() { return(&default_dumper); }
	bool addFilterSrcIP(const char *ip_str, const char *prefix = NULL, unsigned net_to_ip_bits_limit = 0);
	bool addFilterDstIP(const char *ip_str, const char *prefix = NULL, unsigned net_to_ip_bits_limit = 0);
	bool addFilterIP(const char *ip_str, const char *prefix = NULL, unsigned net_to_ip_bits_limit = 0);
	bool addFilterSrcPort(const char *port_str, const char *prefix = NULL);
	bool addFilterDstPort(const char *port_str, const char *prefix = NULL);
	bool addFilterPort(const char *port_str, const char *prefix = NULL);
	void setFilterFragmented(bool frag, const char *prefix = NULL);
	void setDumperPath(const char *path, const char *prefix = NULL);
	bool setRotateInterval(u_int32_t interval, const char *prefix = NULL);
	void enableDumper(const char *prefix = NULL);
	void disableDumper(const char *prefix = NULL);
	void clearFilter(const char *prefix = NULL);
	void clearFilterIPs(const char *prefix = NULL);
	void clearFilterNets(const char *prefix = NULL);
	void clearFilterPorts(const char *prefix = NULL);
	void setByDlt(const char *prefix = NULL);
	void setByInterface(const char *prefix = NULL);
	eBy getBy(const char *prefix = NULL);
	bool setMalformed(bool malformed, const char *prefix = NULL);
	string printDumpers();
private:
	void dump(sDumperDef *dumper, pcap_pkthdr *header, u_char *packet, int dlt, const char *interfaceName, eMalformedSource source = _msNone);
	bool _addFilterIP(const char *ip_str, set<vmIP> *ips, vector<vmIPmask> *nets, unsigned net_to_ip_bits_limit = 0);
	bool _addFilterPort(const char *port_str, set<vmPort> *ports);
	sDumperDef *findDumper(const char *prefix);
	bool passFilter(sDumperDef *dumper, vmIP saddr, vmIP daddr, vmIP saddr_encaps, vmIP daddr_encaps, vmPort sport, vmPort dport, bool is_fragmented, bool has_ports);
	inline bool matchSrcIP(sDumperDef *dumper, vmIP ip) {
		if(dumper->src_ips.find(ip) != dumper->src_ips.end()) {
			return(true);
		}
		for(size_t i = 0; i < dumper->src_nets.size(); i++) {
			if(ip.network(dumper->src_nets[i].mask) == dumper->src_nets[i].network()) {
				return(true);
			}
		}
		return(false);
	}
	inline bool matchDstIP(sDumperDef *dumper, vmIP ip) {
		if(dumper->dst_ips.find(ip) != dumper->dst_ips.end()) {
			return(true);
		}
		for(size_t i = 0; i < dumper->dst_nets.size(); i++) {
			if(ip.network(dumper->dst_nets[i].mask) == dumper->dst_nets[i].network()) {
				return(true);
			}
		}
		return(false);
	}
	inline bool matchIP(sDumperDef *dumper, vmIP ip) {
		if(dumper->ips.find(ip) != dumper->ips.end()) {
			return(true);
		}
		for(size_t i = 0; i < dumper->nets.size(); i++) {
			if(ip.network(dumper->nets[i].mask) == dumper->nets[i].network()) {
				return(true);
			}
		}
		return(false);
	}
	void printDumper(ostringstream &out, sDumperDef *dumper, const char *indent = "");
	void updateIsEnabled();
	void lock() {
		__SYNC_LOCK(this->_sync);
	}
	void unlock() {
		__SYNC_UNLOCK(this->_sync);
	}
	const char *malformedSourceName(eMalformedSource s);
private:
	sDumperDef default_dumper;
	bool default_dumper_is_defined;
	map<string, sDumperDef*> dumpers;
	bool force_flush;
	string default_path;
	volatile bool is_enabled;
	volatile int _sync;
};


#define LOCALTIME_MINCACHE_LENGTH 6
#define LOCALTIME_TIMEZONE_LENGTH 10
struct sLocalTimeHourCacheItem {
	sLocalTimeHourCacheItem() {
		timestamp_ymdhm15 = 0;
		ymdhm15 = 0;
	}
	void getTime(time_t timestamp, struct tm *time) {
		u_int64_t min15sec = timestamp % (15 * 60);
		time->tm_year = year;
		time->tm_mon = month;
		time->tm_mday = day;
		time->tm_wday = wday;
		time->tm_yday = yday;
		time->tm_hour = hour;
		time->tm_min = min15 * 15 + min15sec / 60;
		time->tm_sec = min15sec % 60;
		time->tm_isdst = isdst;
		time->tm_zone = (char *)zone;
	}
	time_t getTimestamp(struct tm *time) {
		return(timestamp_ymdhm15 * (15 * 60) +
		       (time->tm_min - min15 * 15) * 60 +
		       time->tm_sec);
	}
	void setTime(time_t timestamp, struct tm *time) {
		timestamp_ymdhm15 = timestamp / (15 * 60);
		ymdhm15 = time->tm_year * 10000000ull +
			  time->tm_mon * 100000ull+
			  time->tm_mday * 1000ull +
			  time->tm_hour * 10ull +
			  time->tm_min / 15;
		year = time->tm_year;
		month = time->tm_mon;
		day = time->tm_mday;
		wday = time->tm_wday;
		yday = time->tm_yday;
		hour = time->tm_hour;
		min15 = time->tm_min / 15;
		isdst = time->tm_isdst;
		zone = time->tm_zone;
	}
	u_int64_t timestamp_ymdhm15;
	u_int64_t ymdhm15;
	u_int16_t year;
	u_int16_t month;
	u_int16_t day;
	u_int16_t wday;
	u_int16_t yday;
	u_int16_t hour;
	u_int16_t min15;
	bool isdst;
	const char *zone;
};
struct sLocalTimeHourCacheItems {
	sLocalTimeHourCacheItems(bool gmt = false, const char *timezone = NULL) {
		this->setTimezone(gmt, timezone);
		cache_insert_index = 0;
	}
	void setTimezone(bool gmt, const char *timezone) {
		this->gmt = gmt;
		if(timezone && timezone[0]) {
			strcpy_null_term(this->timezone, timezone);
		} else {
			this->timezone[0] = 0;
		}
	}
	void getTime(time_t timestamp, struct tm *time) {
		u_int64_t timestamp_ymdhm15 = timestamp / (15 * 60);
		for(int i = 0; i < LOCALTIME_MINCACHE_LENGTH; i++) {
			if(timestamp_ymdhm15 == cacheItems[i].timestamp_ymdhm15) {
				cacheItems[i].getTime(timestamp, time);
				return;
			}
		}
		if(gmt) {
			::gmtime_r(&timestamp, time);
			if(sverb.timezones) {
				cout << " *** get gmt time " << timestamp 
				     << " / thread " << get_unix_tid() << endl;
			}
		} else {
			extern volatile int _tz_sync;
			__SYNC_LOCK(_tz_sync);
			char oldTZ[1024] = "";
			if(timezone[0]) {
				const char *_oldTZ = getenv("TZ");
				if(_oldTZ) {
					strcpy_null_term(oldTZ, _oldTZ);
				} else {
					oldTZ[0] = 0;
				}
				setenv("TZ", timezone, 1);
				tzset();
			}
			::localtime_r(&timestamp, time);
			if(timezone[0]) {
				if(oldTZ[0]) {
					setenv("TZ", oldTZ, 1);
				} else {
					unsetenv("TZ");
				}
				tzset();
			}
			__SYNC_UNLOCK(_tz_sync);
			if(sverb.timezones) {
				cout << " *** get " << (timezone[0] ? (string("tz ") + timezone) : "local") << " time " << timestamp 
				     << " / thread " << get_unix_tid() << endl;
			}
		}
		addToCache(timestamp, time);
	}
	time_t getTimestamp(struct tm *time) {
		u_int64_t ymdhm15 = time->tm_year * 10000000ull +
				    time->tm_mon * 100000ull+
				    time->tm_mday * 1000ull +
				    time->tm_hour * 10ull +
				    time->tm_min / 15;
		for(int i = 0; i < LOCALTIME_MINCACHE_LENGTH; i++) {
			if(ymdhm15 && ymdhm15 == cacheItems[i].ymdhm15) {
				return(cacheItems[i].getTimestamp(time));
			}
		}
		time_t timestamp;
		if(gmt) {
			timestamp = timegm(time);
		} else {
			extern volatile int _tz_sync;
			__SYNC_LOCK(_tz_sync);
			char oldTZ[1024] = "";
			if(timezone[0]) {
				const char *_oldTZ = getenv("TZ");
				if(_oldTZ) {
					strcpy_null_term(oldTZ, _oldTZ);
				} else {
					oldTZ[0] = 0;
				}
				setenv("TZ", timezone, 1);
				tzset();
			}
			timestamp = mktime(time);
			if(timezone[0]) {
				if(oldTZ[0]) {
					setenv("TZ", oldTZ, 1);
				} else {
					unsetenv("TZ");
				}
				tzset();
			}
			__SYNC_UNLOCK(_tz_sync);
		}
		if(timestamp >= 0) {
			addToCache(timestamp, time);
		}
		return(timestamp);
	}
	void addToCache(time_t timestamp, struct tm *time) {
		cacheItems[cache_insert_index].setTime(timestamp, time);
		++cache_insert_index;
		if(cache_insert_index >= LOCALTIME_MINCACHE_LENGTH) {
			cache_insert_index = 0;
		}
	}
	sLocalTimeHourCacheItem cacheItems[LOCALTIME_MINCACHE_LENGTH];
	u_int16_t cache_insert_index;
	bool gmt;
	char timezone[128];
};
struct sLocalTimeHourCache {
	sLocalTimeHourCache() {
		gmt.setTimezone(true, NULL);
		local_timezones_count = 0;
	}
	void getTime(time_t timestamp, struct tm *time, bool gmt, const char *timezone) {
		if(gmt) {
			this->gmt.getTime(timestamp, time);
		} else if(!timezone || !*timezone) {
			this->local.getTime(timestamp, time);
		} else {
			int tz_index = -1;
			for(unsigned i = 0; i < local_timezones_count; i++) {
				if(!strncmp(timezone, timezones[i].timezone, sizeof(timezones[i].timezone))) {
					tz_index = i;
					break;
				}
			}
			if(tz_index == -1) {
				if(local_timezones_count < LOCALTIME_TIMEZONE_LENGTH - 1) {
					tz_index = local_timezones_count;
					timezones[tz_index].setTimezone(false, timezone);
					++local_timezones_count;
				} else {
					syslog(LOG_ERR, "too much timezones - use localtime");
					this->local.getTime(timestamp, time);
					return;
				}
			}
			this->timezones[tz_index].getTime(timestamp, time);
		}
	}
	time_t getTimestamp(struct tm *time, bool gmt, const char *timezone) {
		if(gmt) {
			return(this->gmt.getTimestamp(time));
		} else if(!timezone || !*timezone) {
			return(this->local.getTimestamp(time));
		} else {
			int tz_index = -1;
			for(unsigned i = 0; i < local_timezones_count; i++) {
				if(!strncmp(timezone, timezones[i].timezone, sizeof(timezones[i].timezone))) {
					tz_index = i;
					break;
				}
			}
			if(tz_index == -1) {
				if(local_timezones_count < LOCALTIME_TIMEZONE_LENGTH - 1) {
					tz_index = local_timezones_count;
					timezones[tz_index].setTimezone(false, timezone);
					++local_timezones_count;
				} else {
					syslog(LOG_ERR, "too much timezones - use localtime");
					return(this->local.getTimestamp(time));
				}
			}
			return(this->timezones[tz_index].getTimestamp(time));
		}
	}
	sLocalTimeHourCacheItems gmt;
	sLocalTimeHourCacheItems local;
	sLocalTimeHourCacheItems timezones[LOCALTIME_TIMEZONE_LENGTH];
	u_int16_t local_timezones_count;
};

inline void conv_tz(time_t *timestamp, struct tm *time, const char *timezone = NULL, bool useGlobalTimeCache = false) {
	sLocalTimeHourCache *timeCache = NULL;
	static volatile int timeCache_global_sync = 0;
	static sLocalTimeHourCache *timeCache_global = NULL;
	if(useGlobalTimeCache) {
		__SYNC_LOCK(timeCache_global_sync);
		if(!timeCache_global) {
			timeCache_global = new FILE_LINE(39014) sLocalTimeHourCache();
		}
		timeCache = timeCache_global;
	} else {
		#if not defined(__arm__)
		static __thread sLocalTimeHourCache *timeCache_thread = NULL;
		if(timeCache_thread) {
			timeCache = timeCache_thread;
		} else {
		#endif
			extern map<unsigned int, sLocalTimeHourCache*> timeCacheMap;
			extern volatile int timeCacheMap_sync;
			unsigned int tid = get_unix_tid();
			__SYNC_LOCK(timeCacheMap_sync);
			if(!timeCacheMap[tid]) {
				timeCache = new FILE_LINE(39014) sLocalTimeHourCache();
				timeCacheMap[tid] = timeCache;
			} else {
				timeCache = timeCacheMap[tid];
			}
			__SYNC_UNLOCK(timeCacheMap_sync);
		#if not defined(__arm__)
			timeCache_thread = timeCache;
		}
		#endif
	}
	bool force_gmt = false;
	bool force_local = false;
	if(timezone && timezone[0]) {
		if((timezone[0] == 'G' && !strcmp(timezone, "GMT")) || 
		   (timezone[0] == 'U' && !strcmp(timezone, "UTC"))) {
			force_gmt = true;
		} else if(timezone[0] == 'l' && !strcmp(timezone, "local")) {
			force_local = true;
		}
	}
	if(*timestamp) {
		if(timezone && timezone[0] && !force_gmt && !force_local) {
			timeCache->getTime(*timestamp, time, false, timezone);
		} else {
			extern bool opt_sql_time_utc;
			timeCache->getTime(*timestamp, time, (opt_sql_time_utc || isCloud() || force_gmt) && !force_local, NULL);
		}
	} else {
		if(timezone && timezone[0] && !force_gmt && !force_local) {
			*timestamp = timeCache->getTimestamp(time, false, timezone);
		} else {
			extern bool opt_sql_time_utc;
			*timestamp = timeCache->getTimestamp(time, (opt_sql_time_utc || isCloud() || force_gmt) && !force_local, NULL);
		}
	}
	if(useGlobalTimeCache) {
		__SYNC_UNLOCK(timeCache_global_sync);
	}
}
inline struct tm time_r(u_int64_t timestamp_us, const char *timezone = NULL, bool useGlobalTimeCache = false) {
	struct tm time;
	time_t timestamp_s = TIME_US_TO_S(timestamp_us);
	conv_tz(&timestamp_s, &time, timezone, useGlobalTimeCache);
	return(time);
}
inline struct tm time_r(time_t *timestamp, const char *timezone = NULL, bool useGlobalTimeCache = false) {
	struct tm time;
	conv_tz(timestamp, &time, timezone, useGlobalTimeCache);
	return(time);
}
inline string time_r_str(time_t *timestamp, const char *timezone = NULL) {
	struct tm time = time_r(timestamp, timezone);
	char dateTimeBuffer[50];
	strftime(dateTimeBuffer, sizeof(dateTimeBuffer), "%Y-%m-%d %H:%M:%S", &time);
	return(string(dateTimeBuffer));
}
inline string time_r_str(time_t timestamp, const char *timezone = NULL) {
	return(time_r_str(&timestamp, timezone));
}
inline long int mktime(tm* time, const char *timezone) {
	if(timezone) {
		time_t timestamp = 0;
		conv_tz(&timestamp, time, timezone);
		return(timestamp);
	} else {
		return(mktime(time));
	}
}
inline long int mktime(const char *str_time, const char *timezone) {
	struct tm time;
	memset(&time, 0, sizeof(struct tm));
	if(!strptime(str_time, "%Y-%m-%d %H:%M:%S", &time)) {
		return(0);
	}
	time.tm_isdst = -1;
	return(mktime(&time, timezone));
}

void termTimeCacheForThread();

string getGuiTimezone(class SqlDb *sqlDb = NULL);

u_int32_t octal_decimal(u_int32_t n);

typedef void (*exec_callback_fce)(SimpleBuffer *out, string str, int fd, void *data);
bool vm_pexec(const char *cmdLine, SimpleBuffer *out, SimpleBuffer *err = NULL, int *exitCode = NULL, 
	      unsigned timeout_sec = 10, unsigned timout_select_msec = 1 * 1000, unsigned usleep_msec = 10,
	      bool closeAllFdAfterFork = false, bool needStdin = false,
	      exec_callback_fce exec_callback = NULL, void *exec_callback_data = NULL);
std::vector<std::string> parse_cmd_line(const char *cmdLine);

u_int64_t getTotalMemory();

string ascii_str(string str);
int yesno(const char *arg);
int is_true(const char *arg);
int is_yes_or_true(const char *arg);

class SensorsMap {
public:
	struct sSensorData {
		int table_id;
		string name;
		string name_file;
		bool name_announced;
	};
public:
	SensorsMap();
	void fillSensors(class SqlDb *sqlDb = NULL);
	void setSensorName(int sensorId, const char *sensorName);
	int getSensorTableId(int sensorId);
	void getSensorsIdByTableId(const set<int> &tableIds, set<int> *sensorsId);
	string getSensorName(int sensorId, bool file = false);
	string getSensorNameFile(int sensorId) {
		return(getSensorName(sensorId, true));
	}
private:
	void lock() {
		__SYNC_LOCK(this->_sync);
	}
	void unlock() {
		__SYNC_UNLOCK(this->_sync);
	}
private:
	map<int, sSensorData> sensors;
	volatile int _sync;
};

void prepare_string_to_filename(char *str, unsigned int str_length = 0);
void prepare_string_to_filename(string *str);

class conv7bit {
public:
	static unsigned char *encode(unsigned char *data, unsigned int length, unsigned int &rsltLength);
	static unsigned char *decode(unsigned char *data, unsigned int length, unsigned int &rsltLength);
	static unsigned int encode_length(unsigned int length);
	static unsigned int decode_length(unsigned int length);
};


class cPng {
public:
	struct pixel_hsv {
		pixel_hsv(u_int16_t h = 0, u_int8_t s = 0, u_int8_t v = 0) {
			hue = h;
			saturation = s;
			value = v;
		}
		u_int16_t hue;
		u_int8_t saturation;
		u_int8_t value;
	};
	struct pixel {
		pixel(u_int8_t r = 0, u_int8_t g = 0, u_int8_t b = 0) {
			red = r;
			green = g;
			blue = b;
		}
		void setFromHsv(pixel_hsv p_hsv);
		u_int8_t red;
		u_int8_t green;
		u_int8_t blue;
	};
public:
	cPng(size_t width = 0, size_t height = 0);
	~cPng();
	void setWidthHeight(size_t width, size_t height, bool use_mmap = false);
	void setPixel(size_t x, size_t y, u_int8_t red, u_int8_t green, u_int8_t blue);
	void setPixel(size_t x, size_t y, pixel p);
	pixel getPixel(size_t x, size_t y);
	pixel *getPixelPointer(size_t x, size_t y);
	bool write(const char *filePathName, std::string *error = NULL) {
		return(_write(filePathName, NULL, error));
	}
	bool write(SimpleBuffer *png, std::string *error = NULL) {
		return(_write(NULL, png, error));
	}
	bool _write(const char *filePathName, SimpleBuffer *png, std::string *error = NULL);
	bool write_jpeg(const char *filePathName, int quality, std::string *error = NULL) {
		return(_write_jpeg(filePathName, NULL, quality, error));
	}
	bool write_jpeg(SimpleBuffer *jpeg, int quality, std::string *error = NULL) {
		return(_write_jpeg(NULL, jpeg, quality, error));
	}
	bool _write_jpeg(const char *filePathName, SimpleBuffer *jpeg, int quality, string *error = NULL);
	size_t getWidth() {
		return(width);
	}
	size_t getHeight() {
		return(height);
	}
private:
	size_t width;
	size_t height;
	pixel *pixels;
	bool pixels_mmap;
	int pixel_size;
	int depth;
};

bool create_waveform_from_raw(const char *rawInput,
			      size_t sampleRate, size_t msPerPixel, unsigned channels,
			      const char waveformOutput[][1024]);
bool create_waveform_from_raw(u_char *raw, size_t rawSamples, unsigned sampleRate, unsigned bytesPerSample,
			      unsigned msPerPixel, u_int16_t **peaks, size_t *peaks_count);
bool create_waveform_from_raw(u_char *raw, size_t rawSamples, unsigned sampleRate, unsigned bytesPerSample,
			      unsigned msPerPixel, u_int8_t **peaks, size_t *peaks_count);
bool create_waveform_from_raw(const char *rawInput, unsigned sampleRate, unsigned bytesPerSample,
			      unsigned msPerPixel, u_int8_t **peaks, size_t *peaks_count,
			      bool loadFullRawToMemory = false, size_t *rawSamplesOutput = NULL);
bool create_spectrogram_from_raw(const char *rawInput,
				 size_t sampleRate, size_t msPerPixel, size_t height, unsigned channels,
				 const char spectrogramOutput[][1024],
				 int thread_index);
bool create_spectrogram_from_raw(u_char *raw, size_t rawSamples, unsigned sampleRate, unsigned bytesPerSample,
				 unsigned msPerPixel, unsigned height, cPng *png,
				 int thread_index);
bool create_spectrogram_from_raw(const char *rawInput, unsigned sampleRate, unsigned bytesPerSample,
				 unsigned msPerPixel, unsigned height, cPng *png,
				 int thread_index,
				 bool loadFullRawToMemory = false, size_t *rawSamplesOutput = NULL);
void set_spectrogram_palette(cPng::pixel palette[]);
u_char *load_raw(const char *rawInput, unsigned bytesPerSample, size_t *rawSamples);
bool load_raw(const char *rawInput, unsigned bytesPerSample, unsigned channels, u_char *raw[], size_t *rawSamples);
unsigned get_audiograph_ms_per_pixel(size_t samples, unsigned sampleRate);
unsigned get_audiograph_ms_per_pixel(double duration_s);
void fftw_multithread_term();

string getSystemTimezone(int method = 0);


#define HEAP_ITEM_DEAFULT_SIZE 0xFFFFFFFF
#define HEAP_ITEM_POOL_SIZE 200
#define HEAP_ITEM_STACK_TYPE_DYNAMIC 0
#define HEAP_ITEM_STACK_TYPE_STATIC 0
#define HEAP_ITEM_STACK_TYPE_VOID 1

#if HEAP_ITEM_STACK_TYPE_DYNAMIC
class cHeapItemsStack {
public:
	struct sHeapItem {
		sHeapItem() {
			item = NULL;
		}
		sHeapItem(const sHeapItem &hi) {
			item = hi.item;
			((sHeapItem*)&hi)->item = NULL;
		}
		sHeapItem & operator = (const sHeapItem &hi) {
			item = hi.item;
			((sHeapItem*)&hi)->item = NULL;
			return(*this);
		}
		void copyFrom(const sHeapItem &hi) {
			item = hi.item;
		}
		~sHeapItem() {
			if(item) {
				delete [] item;
			}
		}
		int pushToStack(cHeapItemsStack *stack, u_int16_t push_queue_index, bool destroyIfFalse) {
			if(stack && isUseStack()) {
				return(stack->push(this, push_queue_index, destroyIfFalse));
			} else if(destroyIfFalse) {
				destroy();
				return(2);
			}
			return(0);
		}
		int popFromStack(cHeapItemsStack *stack, u_int16_t pop_queue_index, u_int32_t createSizeIfFalse) {
			if(stack) {
				return(stack->pop(this, pop_queue_index, createSizeIfFalse));
			} else {
				if(!createSizeIfFalse ||
				   createSizeIfFalse == HEAP_ITEM_DEAFULT_SIZE) {
					return(-2);
				} else {
					this->create(createSizeIfFalse, false);
					return(2);
				}
			}
			return(0);
		}
		void create(u_int32_t size, bool use_stack) {
			destroy();
			item = new FILE_LINE(39015) u_char[size + 1];
			item[0] = use_stack;
		}
		void destroy() {
			if(item) {
				delete [] item;
				item = NULL;
			}
		}
		void clean() {
			item = NULL;
		}
		operator int() {
			return(item ? 1 : 0);
		}
		u_char* getMemory() {
			return(item);
		}
		u_char* getItem() {
			return(item ? item + 1 : NULL);
		}
		bool isUseStack() {
			return(item && item[0]);
		}
	private:
		u_char *item;
	friend class cHeapItemsStack;
	};
	template <class type1, class type2>
	struct sHeapItemT : public sHeapItem {
		sHeapItemT() : sHeapItem() {
		}
		operator type1*() {
			return(item ? (type1*)(item + 1): 0);
		}
		operator type2*() {
			return(item ? (type2*)(item + sizeof(type1) + 1) : 0);
		}
	};
private:
	struct sHeapItemsPool {
		sHeapItemsPool(u_int16_t pool_size_max) {
			this->pool_size = 0;
			this->pool_size_max = pool_size_max;
			this->pool = new FILE_LINE(39016) sHeapItem[pool_size_max];
		}
		~sHeapItemsPool() {
			delete [] this->pool;
		}
		void destroyAll() {
			for(unsigned i = 0; i < pool_size; i++) {
				pool[i].destroy();
			}
		}
		u_int16_t pool_size;
		u_int16_t pool_size_max;
		sHeapItem *pool;
	};
public:
	cHeapItemsStack(u_int32_t size_max, u_int16_t pool_size_max,
			u_int16_t pop_queues_max, u_int16_t push_queues_max) {
		this->size_max = size_max;
		this->pool_size_max = pool_size_max ? pool_size_max : HEAP_ITEM_POOL_SIZE;
		this->pop_queues_max = pop_queues_max;
		this->push_queues_max = push_queues_max;
		this->pop_queues = new FILE_LINE(39017) sHeapItemsPool*[this->pop_queues_max];
		for(unsigned i = 0; i < this->pop_queues_max; i++) {
			this->pop_queues[i] = NULL;
		}
		this->push_queues = new FILE_LINE(39018) sHeapItemsPool*[this->push_queues_max];
		for(unsigned i = 0; i < this->push_queues_max; i++) {
			this->push_queues[i] = NULL;
		}
		this->stack = new FILE_LINE(39019) rqueue_quick<sHeapItemsPool*>(this->size_max / this->pool_size_max, 0, 0, NULL, false, __FILE__, __LINE__);
		this->default_item_size = 0;
	}
	~cHeapItemsStack() {
		for(unsigned i = 0; i < this->pop_queues_max; i++) {
			if(this->pop_queues[i]) {
				this->pop_queues[i]->destroyAll();
				delete this->pop_queues[i];
				this->pop_queues[i] = NULL;
			}
		}
		delete [] this->pop_queues;
		for(unsigned i = 0; i < this->push_queues_max; i++) {
			if(this->push_queues[i]) {
				this->push_queues[i]->destroyAll();
				delete this->push_queues[i];
				this->push_queues[i] = NULL;
			}
		}
		delete [] this->push_queues;
		sHeapItemsPool *pool;
		while(stack->pop(&pool, false, true)) {
			pool->destroyAll();
			delete pool;
		}
		delete this->stack;
	}
	void setDefaultItemSize(u_int32_t default_item_size) {
		this->default_item_size = default_item_size;
	}
	int push(sHeapItem *heapItem, u_int16_t push_queue_index, bool destroyIfFalse) {
		if(!heapItem->item) {
			return(-1);
		}
		if(this->push_queues[push_queue_index] &&
		   this->push_queues[push_queue_index]->pool_size == this->push_queues[push_queue_index]->pool_size_max) {
			if(stack->push(&this->push_queues[push_queue_index], false, true)) {
				//cout << "+" << flush;
				this->push_queues[push_queue_index] = NULL;
			} else {
				if(destroyIfFalse) {
					heapItem->destroy();
					return(2);
				}
				return(0);
			}
		}
		if(!this->push_queues[push_queue_index]) {
			this->push_queues[push_queue_index] = new FILE_LINE(39020) sHeapItemsPool(this->pool_size_max);
		}
		if(this->push_queues[push_queue_index]->pool_size < this->push_queues[push_queue_index]->pool_size_max) {
			this->push_queues[push_queue_index]->pool[this->push_queues[push_queue_index]->pool_size] = *heapItem;
			++this->push_queues[push_queue_index]->pool_size;
			heapItem->clean();
		}
		return(1);
	}
	int pop(sHeapItem *heapItem, u_int16_t pop_queue_index, u_int32_t createSizeIfFalse) {
		if(!this->pop_queues[pop_queue_index]) {
			if(stack->pop(&this->pop_queues[pop_queue_index], false, true)) {
				//cout << "P" << flush;
			} else {
				if(createSizeIfFalse == HEAP_ITEM_DEAFULT_SIZE) {
					createSizeIfFalse = default_item_size;
				}
				if(createSizeIfFalse > 0) {
					heapItem->create(createSizeIfFalse, true);
					return(2);
				}
				return(0);
			}
		}
		if(this->pop_queues[pop_queue_index]->pool_size > 0) {
			--this->pop_queues[pop_queue_index]->pool_size;
			*heapItem = this->pop_queues[pop_queue_index]->pool[this->pop_queues[pop_queue_index]->pool_size];
			this->pop_queues[pop_queue_index]->pool[this->pop_queues[pop_queue_index]->pool_size].clean();
		}
		if(this->pop_queues[pop_queue_index]->pool_size == 0) {
			delete this->pop_queues[pop_queue_index];
			this->pop_queues[pop_queue_index]= NULL;
		}
		return(1);
	}
public:
	u_int32_t size_max;
	u_int16_t pool_size_max;
	u_int16_t pop_queues_max;
	u_int16_t push_queues_max;
	sHeapItemsPool **pop_queues;
	sHeapItemsPool **push_queues;
	rqueue_quick<sHeapItemsPool*> *stack;
	u_int32_t default_item_size;
};
#endif

#if HEAP_ITEM_STACK_TYPE_STATIC
class cHeapItemsStack {
public:
	struct sHeapItem {
		sHeapItem() {
			item = NULL;
		}
		sHeapItem(const sHeapItem &hi) {
			item = hi.item;
			((sHeapItem*)&hi)->item = NULL;
		}
		sHeapItem & operator = (const sHeapItem &hi) {
			item = hi.item;
			((sHeapItem*)&hi)->item = NULL;
			return(*this);
		}
		void copyFrom(const sHeapItem &hi) {
			item = hi.item;
		}
		~sHeapItem() {
			if(item) {
				delete [] item;
			}
		}
		int pushToStack(cHeapItemsStack *stack, u_int16_t push_queue_index, bool destroyIfFalse) {
			if(stack && isUseStack()) {
				return(stack->push(this, push_queue_index, destroyIfFalse));
			} else if(destroyIfFalse) {
				destroy();
				return(2);
			}
			return(0);
		}
		int popFromStack(cHeapItemsStack *stack, u_int16_t pop_queue_index, u_int32_t createSizeIfFalse) {
			if(stack) {
				return(stack->pop(this, pop_queue_index, createSizeIfFalse));
			} else {
				if(!createSizeIfFalse ||
				   createSizeIfFalse == HEAP_ITEM_DEAFULT_SIZE) {
					return(-2);
				} else {
					this->create(createSizeIfFalse, false);
					return(2);
				}
			}
			return(0);
		}
		void create(u_int32_t size, bool use_stack) {
			destroy();
			item = new FILE_LINE(39021) u_char[size + 1];
			item[0] = use_stack;
		}
		void destroy() {
			if(item) {
				delete [] item;
				item = NULL;
			}
		}
		void clean() {
			item = NULL;
		}
		operator int() {
			return(item ? 1 : 0);
		}
		u_char* getMemory() {
			return(item);
		}
		u_char* getItem() {
			return(item ? item + 1 : NULL);
		}
		bool isUseStack() {
			return(item && item[0]);
		}
	private:
		u_char *item;
	friend class cHeapItemsStack;
	};
	template <class type1, class type2>
	struct sHeapItemT : public sHeapItem {
		sHeapItemT() : sHeapItem() {
		}
		operator type1*() {
			return(item ? (type1*)(item + 1): 0);
		}
		operator type2*() {
			return(item ? (type2*)(item + sizeof(type1) + 1) : 0);
		}
	};
private:
	struct sHeapItemsPool {
		sHeapItemsPool() {
			this->pool_size = 0;
		}
		~sHeapItemsPool() {
		}
		void destroyAll() {
			for(unsigned i = 0; i < pool_size; i++) {
				pool[i].destroy();
			}
		}
		u_int16_t pool_size;
		sHeapItem pool[HEAP_ITEM_POOL_SIZE];
	};
public:
	cHeapItemsStack(u_int32_t size_max, u_int16_t filler,
			u_int16_t pop_queues_max, u_int16_t push_queues_max) {
		this->size_max = size_max;
		this->pop_queues_max = pop_queues_max;
		this->push_queues_max = push_queues_max;
		this->pop_queues = new FILE_LINE(39022) sHeapItemsPool[this->pop_queues_max];
		this->push_queues = new FILE_LINE(39023) sHeapItemsPool[this->push_queues_max];
		this->stack = new FILE_LINE(39024) rqueue_quick<sHeapItemsPool>(this->size_max / HEAP_ITEM_POOL_SIZE, 0, 0, NULL, false, __FILE__, __LINE__);
		this->default_item_size = 0;
	}
	~cHeapItemsStack() {
		for(unsigned i = 0; i < this->pop_queues_max; i++) {
			this->pop_queues[i].destroyAll();
		}
		delete [] this->pop_queues;
		for(unsigned i = 0; i < this->push_queues_max; i++) {
			this->push_queues[i].destroyAll();
		}
		delete [] this->push_queues;
		sHeapItemsPool pool;
		while(stack->pop(&pool, false, true)) {
			pool.destroyAll();
		}
		delete this->stack;
	}
	void setDefaultItemSize(u_int32_t default_item_size) {
		this->default_item_size = default_item_size;
	}
	int push(sHeapItem *heapItem, u_int16_t push_queue_index, bool destroyIfFalse) {
		if(!heapItem->item) {
			return(-1);
		}
		if(this->push_queues[push_queue_index].pool_size == HEAP_ITEM_POOL_SIZE) {
			if(stack->push(&this->push_queues[push_queue_index], false, true)) {
				this->push_queues[push_queue_index].pool_size = 0;
				//cout << "+" << flush;
			} else {
				if(destroyIfFalse) {
					heapItem->destroy();
					return(2);
				}
				return(0);
			}
		}
		if(this->push_queues[push_queue_index].pool_size < HEAP_ITEM_POOL_SIZE) {
			this->push_queues[push_queue_index].pool[this->push_queues[push_queue_index].pool_size] = *heapItem;
			++this->push_queues[push_queue_index].pool_size;
		}
		return(1);
	}
	int pop(sHeapItem *heapItem, u_int16_t pop_queue_index, u_int32_t createSizeIfFalse) {
		if(!this->pop_queues[pop_queue_index].pool_size) {
			if(stack->pop(&this->pop_queues[pop_queue_index], false, true)) {
				//cout << "P" << flush;
			} else {
				if(createSizeIfFalse == HEAP_ITEM_DEAFULT_SIZE) {
					createSizeIfFalse = default_item_size;
				}
				if(createSizeIfFalse > 0) {
					heapItem->create(createSizeIfFalse, true);
					return(2);
				}
				return(0);
			}
		}
		if(this->pop_queues[pop_queue_index].pool_size > 0) {
			--this->pop_queues[pop_queue_index].pool_size;
			*heapItem = this->pop_queues[pop_queue_index].pool[this->pop_queues[pop_queue_index].pool_size];
		}
		return(1);
	}
public:
	u_int32_t size_max;
	u_int16_t pop_queues_max;
	u_int16_t push_queues_max;
	sHeapItemsPool *pop_queues;
	sHeapItemsPool *push_queues;
	rqueue_quick<sHeapItemsPool> *stack;
	u_int32_t default_item_size;
};
#endif

#if HEAP_ITEM_STACK_TYPE_VOID

#define HEAP_ITEM_STACK_TLS true
#define HEAP_ITEM_STACK_TLS_MAX_SLOTS 50

class cHeapItemsPointerStack {
public:
	typedef void (*t_destroy_item)(void *);
	template <class type_pool>
	static void destroy_item_typed(void *item) {
		delete (type_pool*)item;
	}
private:
	struct sHeapItemsPool {
		inline sHeapItemsPool() {
			this->pool_size = 0;
		}
		inline ~sHeapItemsPool() {
		}
		template <class type_pool>
		inline void destroyAll() {
			for(unsigned i = 0; i < pool_size; i++) {
				delete (type_pool*)pool[i];
			}
		}
		inline void destroyAll_u_char() {
			for(unsigned i = 0; i < pool_size; i++) {
				delete [] (u_char*)pool[i];
			}
		}
		inline void destroyAll(t_destroy_item destroy_item_fn) {
			if(destroy_item_fn) {
				for(unsigned i = 0; i < pool_size; i++) {
					destroy_item_fn(pool[i]);
				}
			} else {
				destroyAll_u_char();
			}
		}
		u_int16_t pool_size;
		void *pool[HEAP_ITEM_POOL_SIZE];
	};
	#if HEAP_ITEM_STACK_TLS
	class cHeapItemsPoolAutoDestruct : public cVmThreadDestructItem {
	public:
		cHeapItemsPoolAutoDestruct(sHeapItemsPool *hip, t_destroy_item destroy_item_fn) {
			this->hip = hip;
			this->destroy_item_fn = destroy_item_fn;
		}
		~cHeapItemsPoolAutoDestruct() {
			hip->destroyAll(destroy_item_fn);
			delete hip;
		}
	private:
		sHeapItemsPool *hip;
		t_destroy_item destroy_item_fn;
	};
	#endif
public:
	cHeapItemsPointerStack(u_int32_t size_max,
			       u_int16_t pop_queues_max = 10, u_int16_t push_queues_max = 10,
			       t_destroy_item destroy_item_fn = NULL) {
		this->size_max = size_max;
		this->destroy_item_fn = destroy_item_fn;
		#if not HEAP_ITEM_STACK_TLS
		this->pop_queues_max = pop_queues_max;
		this->push_queues_max = push_queues_max;
		this->pop_queues = new FILE_LINE(39025) sHeapItemsPool[this->pop_queues_max];
		this->push_queues = new FILE_LINE(39026) sHeapItemsPool[this->push_queues_max];
		#else
		slot_id_lock();
		if(slot_id_used >= HEAP_ITEM_STACK_TLS_MAX_SLOTS) {
			syslog(LOG_ERR, "cHeapItemsPointerStack: exceeded HEAP_ITEM_STACK_TLS_MAX_SLOTS (%d)", HEAP_ITEM_STACK_TLS_MAX_SLOTS);
			slot_id_unlock();
			abort();
		}
		slot_id = slot_id_used;
		__SYNC_INC(slot_id_used);
		slot_id_unlock();
		#endif
		this->pop_qp = NULL;
		this->pop_qp_size = 0;
		this->stack = new FILE_LINE(39027) rqueue_quick<sHeapItemsPool>(this->size_max / HEAP_ITEM_POOL_SIZE, 0, 0, NULL, false);
	}
	~cHeapItemsPointerStack() {
		#if not HEAP_ITEM_STACK_TLS
		delete [] this->pop_queues;
		delete [] this->push_queues;
		#endif
		delete this->stack;
	}
	inline bool push(void *item, u_int16_t push_queue_index) {
		sHeapItemsPool *pool;
		#if HEAP_ITEM_STACK_TLS
		static __thread sHeapItemsPool *pool_slots[HEAP_ITEM_STACK_TLS_MAX_SLOTS];
		if(!pool_slots[slot_id]) {
			pool_slots[slot_id] = new FILE_LINE(0) sHeapItemsPool;
			vm_thread_destruct_item(new cHeapItemsPoolAutoDestruct(pool_slots[slot_id], this->destroy_item_fn));
		}
		pool = pool_slots[slot_id];
		#else
		if(push_queue_index >= push_queues_max) {
			return(false);
		}
		pool = &this->push_queues[push_queue_index];
		#endif
		if(pool->pool_size < HEAP_ITEM_POOL_SIZE) {
			pool->pool[pool->pool_size] = item;
			++pool->pool_size;
		} else {
			if(stack->push(pool, false, 
				#if HEAP_ITEM_STACK_TLS
				true
				#else
				push_queues_max > 1
				#endif
				)) {
				pool->pool[0] = item;
				pool->pool_size = 1;
				//cout << "+" << flush;
			} else {
				return(false);
			}
		}
		return(true);
	}
	inline bool pop(void **item, u_int16_t pop_queue_index) {
		sHeapItemsPool *pool;
		#if HEAP_ITEM_STACK_TLS
		static __thread sHeapItemsPool *pool_slots[HEAP_ITEM_STACK_TLS_MAX_SLOTS];
		if(!pool_slots[slot_id]) {
			pool_slots[slot_id] = new FILE_LINE(0) sHeapItemsPool;
			vm_thread_destruct_item(new cHeapItemsPoolAutoDestruct(pool_slots[slot_id], this->destroy_item_fn));
		}
		pool = pool_slots[slot_id];
		#else
		/* disable - speed optimize
		if(pop_queue_index >= pop_queues_max) {
			syslog(LOG_ERR, "too big pop_queue_index");
			return(false);
		}
		*/
		pool = &this->pop_queues[pop_queue_index];
		#endif
		if(pool->pool_size > 0) {
			--pool->pool_size;
			*item = pool->pool[pool->pool_size];
		} else {
			if(stack->pop(pool, false,
				#if HEAP_ITEM_STACK_TLS
				true
				#else
				push_queues_max > 1
				#endif
				)) {
				pool->pool_size = HEAP_ITEM_POOL_SIZE - 1;
				*item = pool->pool[pool->pool_size];
				//cout << "P" << flush;
			} else {
				return(false);
			}
		}
		return(true);
	}
	inline bool popq(void **item) {
		#if HEAP_ITEM_STACK_TLS
		return(pop(item, 0));
		#else
		if(this->pop_queues->pool_size > 0) {
			--this->pop_queues->pool_size;
			*item = this->pop_queues->pool[this->pop_queues->pool_size];
		} else {
			if(stack->popq(&this->pop_queues[0])) {
				this->pop_queues->pool_size = HEAP_ITEM_POOL_SIZE - 1;
				*item = this->pop_queues->pool[this->pop_queues->pool_size];
			} else {
				return(false);
			}
		}
		return(true);
		#endif
	}
	template <class type_pool>
	void destroyAll() {
		#if not HEAP_ITEM_STACK_TLS
		for(unsigned i = 0; i < this->pop_queues_max; i++) {
			this->pop_queues[i].destroyAll<type_pool>();
		}
		for(unsigned i = 0; i < this->push_queues_max; i++) {
			this->push_queues[i].destroyAll<type_pool>();
		}
		#endif
		sHeapItemsPool pool;
		while(stack->pop(&pool, false, true)) {
			pool.destroyAll<type_pool>();
		}
	}
	void destroyAll_u_char() {
		#if not HEAP_ITEM_STACK_TLS
		for(unsigned i = 0; i < this->pop_queues_max; i++) {
			this->pop_queues[i].destroyAll_u_char();
		}
		for(unsigned i = 0; i < this->push_queues_max; i++) {
			this->push_queues[i].destroyAll_u_char();
		}
		#endif
		sHeapItemsPool pool;
		while(stack->pop(&pool, false, true)) {
			pool.destroyAll_u_char();
		}
	}
	#if HEAP_ITEM_STACK_TLS
	static void slot_id_lock() { __SYNC_LOCK(slot_id_sync); }
	static void slot_id_unlock() { __SYNC_UNLOCK(slot_id_sync); }
	#endif
public:
	u_int32_t size_max;
	t_destroy_item destroy_item_fn;
	#if not HEAP_ITEM_STACK_TLS
	u_int16_t pop_queues_max;
	u_int16_t push_queues_max;
	sHeapItemsPool *pop_queues;
	sHeapItemsPool *push_queues;
	#else
	unsigned slot_id;
	static volatile unsigned slot_id_used;
	static volatile int slot_id_sync;
	#endif
	u_int16_t pop_qp_size;
	sHeapItemsPool *pop_qp;
	rqueue_quick<sHeapItemsPool> *stack;
};
#endif

class cThreadMonitor {
public:
	enum eOutputFlags {
		_of_no_sort = (1 << 0),
		_of_only_traffic = (1 << 1),
		_of_all = (1 << 2),
		_of_line = (1 << 3),
		_of_json = (1 << 4)
	};
public:
	struct sThreadStatData {
		sThreadStatData() {
			memset(pstat, 0, sizeof(pstat));
			memset(cs, 0, sizeof(cs));
			last_time_us[0] = 0;
			last_time_us[1] = 0;
			u_int64_t time_us = ::getTimeUS();
			usleep_sum_last = 0;
			packets_cnt_in_last = 0;
			packets_cnt_out_last = 0;
			packets_size_in_last = 0;
			packets_size_out_last = 0;
			packets_last_time_us = time_us;
			buffer_push_cnt_all_last = 0;
			buffer_push_sum_usleep_full_loop_last = 0;
			buffer_push_last_time_us = time_us;
		}
		pstat_data pstat[2];
		context_switches_data cs[2];
		u_int64_t last_time_us[2];
		u_int64_t usleep_sum_last;
		u_int64_t packets_cnt_in_last;
		u_int64_t packets_cnt_out_last;
		u_int64_t packets_size_in_last;
		u_int64_t packets_size_out_last;
		u_int64_t packets_last_time_us;
		u_int64_t buffer_push_cnt_all_last;
		u_int64_t buffer_push_sum_usleep_full_loop_last;
		u_int64_t buffer_push_last_time_us;
	};
	struct sThread {
		int tid;
		pthread_t thread;
		string description;
		int orig_scheduler;
		int orig_priority;
		volatile u_int64_t usleep_sum;
		volatile u_int64_t packets_cnt_in;
		volatile u_int64_t packets_cnt_out;
		volatile u_int64_t packets_size_in;
		volatile u_int64_t packets_size_out;
		inline void inc_packets_in(u_int64_t size, u_int64_t cnt = 1) {
			packets_size_in += size;
			packets_cnt_in += cnt;
		}
		inline void inc_packets_out(u_int64_t size, u_int64_t cnt = 1) {
			packets_size_out += size;
			packets_cnt_out += cnt;
		}
		volatile u_int64_t buffer_push_cnt_all;
		volatile u_int64_t buffer_push_sum_usleep_full_loop;
		sThreadStatData stat[5];
		static void buffer_push_account_all(sThread *thread_data) {
			extern sVerbose sverb;
			if(sverb.sniffer_threads_ext && thread_data) {
				__SYNC_INC(thread_data->buffer_push_cnt_all);
			}
		}
		static u_int64_t buffer_push_account_sem_full_begin(sThread *thread_data) {
			extern sVerbose sverb;
			if(sverb.sniffer_threads_ext && thread_data) {
				return(::getTimeUS());
			}
			return(0);
		}
		static void buffer_push_account_sem_full_end(sThread *thread_data, u_int64_t us_start) {
			if(us_start && thread_data) {
				thread_data->buffer_push_sum_usleep_full_loop += ::getTimeUS() - us_start;
			}
		}
		static void buffer_push_account_busy_full(sThread *thread_data, unsigned us) {
			extern sVerbose sverb;
			if(sverb.sniffer_threads_ext && thread_data) {
				thread_data->buffer_push_sum_usleep_full_loop += us;
			}
		}
	};
	struct sTraffic {
		sTraffic() {
			memset((void*)this, 0, sizeof(*this));
		}
		u_int64_t packets_cnt_in;
		u_int64_t packets_cnt_out;
		u_int64_t packets_size_in;
		u_int64_t packets_size_out;
		u_int64_t time_us;
	};
	struct sBufferPush {
		sBufferPush() {
			memset((void*)this, 0, sizeof(*this));
		}
		u_int64_t cnt_all;
		u_int64_t cnt_full;
		u_int64_t cnt_full_loop;
		u_int64_t sum_usleep_full_loop;
		u_int64_t time_us;
	};
	struct sDescrCpuPerc {
		sDescrCpuPerc() {
			memset((void*)this, 0, sizeof(*this));
		}
		char description[100];
		int tid;
		double cpu_perc;
		char state;
		context_switches_data cs;
		u_int64_t time_us;
		bool operator < (const sDescrCpuPerc& other) const {
			return(this->cpu_perc > other.cpu_perc);
		}
		u_int64_t usleep;
		sTraffic traffic;
		sBufferPush buffer_push;
	};
	struct sSnapshot {
		sSnapshot() : sum_cpu(0), d_state_count(0), threads_total(0), valid(false) {}
		double sum_cpu;
		int d_state_count;
		int threads_total;
		bool valid;
		list<sDescrCpuPerc> threads;
		map<int, string> all_tids;
	};
private:
	struct sSession {
		sSession() : last_access_us(0) {}
		~sSession() {
			for(std::map<int, sThreadStatData*>::iterator it = thread_data.begin();
			    it != thread_data.end(); ++it) {
				delete it->second;
			}
		}
		std::map<int, sThreadStatData*> thread_data;  // tid -> data
		u_int64_t last_access_us;
	};
public:
	cThreadMonitor();
	~cThreadMonitor();
	void registerThread(int tid, const char *description);
	void unregisterThread(int tid);
	sThread *getSelfThread();
	static sThread *getSelfThreadData();
	void setSchedPolPriority(int indexPstat);
	void collect(int indexPstat, sSnapshot *out, int outputFlags = 0, bool collectExt = true);
	string formatOutput(const sSnapshot &snap, int outputFlags, int cpu_perc_min = 0, int columns = 1);
	string output(int indexPstat, int outputFlags, int cpu_perc_min = 0, int columns = 1);
	string output(int uid, int outputFlags, bool useSession, int columns = 1);  // session-based version
	void cleanupSessions(u_int64_t max_age_us = 120000000ULL);  // 120 sec default
private:
	double getCpuUsagePerc(sThread *thread, sThreadStatData *stat);
	context_switches_data getContextSwitches(sThread *thread, sThreadStatData *stat);
	u_int64_t getUsleep(sThread *thread, sThreadStatData *stat);
	u_int64_t getTimeUS(sThread *thread, sThreadStatData *stat);
	bool evalTraffic(sThread *thread, sTraffic *traffic, sThreadStatData *stat, u_int64_t time_us);
	bool evalBufferPush(sThread *thread, sBufferPush *buffer_push, sThreadStatData *stat, u_int64_t time_us);
	int evalThreadStat(sThread *thread, sThreadStatData *stat, sDescrCpuPerc *dp, int outputFlags, u_int64_t time_us, double *cpu_perc, bool collectExt = true);
	sSession* getOrCreateSession(int uid);
	sThreadStatData* getOrCreateSessionThreadData(sSession *session, int tid);
	void tm_lock() {
		__SYNC_LOCK_QUICK(this->_sync);
	}
	void tm_unlock() {
		__SYNC_UNLOCK(this->_sync);
	}
	void sessions_lock() {
		__SYNC_LOCK_QUICK(this->_sync_sessions);
	}
	void sessions_unlock() {
		__SYNC_UNLOCK(this->_sync_sessions);
	}
private:
	map<int, sThread*> threads;
	map<int, sSession*> sessions;  // uid -> session
	volatile int _sync;
	volatile int _sync_sessions;
};

class cProcessMonitor {
public:
	struct sProcessStatData {
		sProcessStatData() {
			memset(&pstat_curr, 0, sizeof(pstat_curr));
			memset(&pstat_prev, 0, sizeof(pstat_prev));
			seen = false;
		}
		pstat_data pstat_curr;
		pstat_data pstat_prev;
		string comm;
		bool seen;
	};
	struct sProcessCpuPerc {
		int pid;
		string comm;
		double cpu_perc;
		char state;
		bool operator < (const sProcessCpuPerc& other) const {
			return(this->cpu_perc > other.cpu_perc);
		}
	};
	struct sSnapshot {
		sSnapshot() : sum_cpu(0), sum_self(0), sum_other(0), d_state_count(0),
			      sys_us(0), sys_sy(0), sys_id(0), sys_wa(0),
			      cpu_count(0), sys_valid(false), valid(false) {}
		double sum_cpu;
		double sum_self;
		double sum_other;
		int d_state_count;
		double sys_us;
		double sys_sy;
		double sys_id;
		double sys_wa;
		int cpu_count;
		bool sys_valid;
		bool valid;
		list<sProcessCpuPerc> processes;
	};
	cProcessMonitor();
	bool collect(sSnapshot *out, int outputFlags = 0);
	string formatOutput(const sSnapshot &snap, int outputFlags, int cpu_perc_min = 0);
	string output(int outputFlags, int cpu_perc_min = 0);
private:
	map<int, sProcessStatData> processes;
	cpu_times_data prev_cpu_times;
	bool prev_cpu_times_valid;
};

class cCsv {
public:
	enum eExplodeRowResult {
		elr_ok,
		elr_incomplete,
		elr_fail
	};
	struct sRow: public vector<string> {
		void dump();
	};
	struct sTable : public vector<sRow> {
		void dump();
	};
public:
	cCsv();
	~cCsv();
	void setFirstRowContainFieldNames(bool firstRowContainFieldNames = true);
	void setFieldSeparator(char fieldSeparator);
	int load(const char *fileName, sTable *table = NULL);
	eExplodeRowResult explodeRow(const char *line, sRow *row);
	void normalizeCellWithQuotationBorder(string *cell);
	unsigned getRowsCount();
	void getRow(unsigned numRow, list<string> *row);
	void getRow(unsigned numRow, map<string, string> *row);
	void dump();
private:
	bool firstRowContainFieldNames;
	char fieldSeparator;
	sTable table;
};


void read_pcap(const char *pcapFileName);

void close_all_fd();


int spooldir_file_chmod_own(string filename);
int spooldir_file_chmod_own(const char *filename);
int spooldir_dir_chmod_own(const char *filename);
int spooldir_file_chmod_own(FILE *file);
int spooldir_file_chmod_own(int filehandle);
int spooldir_file_chmod(const char *filename);
int spooldir_dir_chmod(const char *filename);
int spooldir_chown(const char *filename);
int spooldir_file_chmod(int filehandle);
int spooldir_chown(int filehandle);
int spooldir_mkdir(std::string dir);

void hexdump(u_char *data, unsigned size);
inline void hexdump(const char *data, unsigned size) {
	hexdump((u_char*)data, size);
}

string hexdump_to_string(u_char *data, unsigned size);
inline string hexdump_to_string(const char *data, unsigned size) {
	return(hexdump_to_string((u_char*)data, size));
}
inline string hexdump_to_string(SimpleBuffer *buffer) {
	return(hexdump_to_string(buffer->data(), buffer->data_len()));
}
string hexdump_to_string_from_base64(const char *data);
unsigned file_get_rows(const char *filename, vector<string> *rows);
unsigned file_get_rows(string, vector<string> *rows);

vector<string> findCoredumps(int pid);


class cStringCache {
public:
	class cItem {
	public:
		bool operator == (const cItem& other) const {
			return(*str == *other.str);
		}
		bool operator < (const cItem& other) const {
			return(*str < *other.str);
		}
	public:
		string *str;
	};
public:
	cStringCache();
	~cStringCache();
	u_int32_t getId(const char *str);
	const char *getStr(u_int32_t id);
	string getString(u_int32_t id) {
		const char *str = getStr(id);
		return(str ? str : "");
	}
	void clear();
private:
	void lock() {
		__SYNC_LOCK(_sync);
	}
	void unlock() {
		__SYNC_UNLOCK(_sync);
	}
private:
	map<cItem, u_int32_t> map_items;
	map<u_int32_t, cItem> map_ids;
	volatile int _sync;
};


#define EF_VECTOR_VALUES(ptr) ((vector<cEvalFormula::sValue>*)ptr)

#define EVAL_FORMULA_FAST_CHILD_CHECK 1

class cEvalFormula {
public:
	enum eEvalSpecType {
		_est_na,
		_est_sql
	};
	enum eEvalSqlTypeData {
		_estd_na,
		_estd_call
	};
	enum eValueType {
		_v_na      = 0x00,
		_v_int     = 0x01,
		_v_float   = 0x02,
		_v_dynamic = 0x10,
		_v_string  = 0x11,
		_v_ip      = 0x12,
		_v_list    = 0x13
	};
	struct sValueStr {
		sValueStr() {
			this->str = NULL;
			this->pos = 0;
			this->length = 0;
		}
		sValueStr(const char *str, unsigned pos, unsigned length) {
			this->str = str;
			this->pos = pos;
			this->length = length;
		}
		const char *str_pos() {
			return(str ? str + pos : NULL);
		}
		bool isEmpty() {
			return(!str);
		}
		string getString() {
			if(isEmpty()) {
				return("");
			} else {
				return(string(str_pos(), length));
			}
		}
		const char *str;
		unsigned pos;
		unsigned length;
	};
	struct sValue_data {
		eValueType v_type : 8;
		bool v_null : 1;
		bool v_id : 1;
		bool v_dyn : 1;
		unsigned int v_str_wildcard : 2;
		union {
			int64_t _int;
			double _float;
			string *_string;
			vmIP *_ip;
			void *_list;
			void *__pt;
		} v;
	};
	struct sValue : public sValue_data {
		inline sValue() {
			null();
		}
		inline ~sValue() {
			if(v_dyn) {
				free_dynamic_items();
			}
		}
		inline sValue(int v) {
			null();
			v_type = _v_int;
			this->v._int = v;
		}
		inline sValue(unsigned int v) {
			null();
			v_type = _v_int;
			this->v._int = v;
		}
		inline sValue(int64_t v) {
			null();
			v_type = _v_int;
			this->v._int = v;
		}
		inline sValue(double v) {
			null();
			v_type = _v_float;
			this->v._float = v;
		}
		inline sValue(string v) {
			null();
			v_type = _v_string;
			this->v._string = new FILE_LINE(0) string(v);
			this->v_dyn = true;
		}
		inline sValue(vmIP v) {
			null();
			v_type = _v_ip;
			this->v._ip = new FILE_LINE(0) vmIP(v);
			this->v_dyn = true;
		}
		inline sValue(const sValue &from) {
			copy(&from);
			if(from.v_dyn) {
				clone_dynamic_items(&from);
			}
		}
		inline sValue& operator = (const sValue& from) {
			if(v_dyn) {
				free_dynamic_items();
			}
			copy(&from);
			if(from.v_dyn) {
				clone_dynamic_items(&from);
			}
			return(*this);
		}
		inline void null() {
			memset(this, 0, sizeof(*this));
		}
		inline void copy(const sValue *from) {
			*(sValue_data*)this = *(sValue_data*)from;
		}
		inline void free_dynamic_items() {
			switch(v_type) {
			case _v_string:
				delete v._string;
				break;
			case _v_ip:
				delete v._ip;
				break;
			case _v_list:
				delete EF_VECTOR_VALUES(v._list);
				break;
			default:
				break;
			}
		}
		inline void clone_dynamic_items(const sValue *from) {
			switch(from->v_type) {
			case _v_string:
				v._string = new FILE_LINE(0) string(*from->v._string);
				break;
			case _v_ip:
				v._ip = new FILE_LINE(0) vmIP(*from->v._ip);
				break;
			case _v_list:
				v._list = new FILE_LINE(0) vector<sValue>;
				*(EF_VECTOR_VALUES(v._list)) = *(EF_VECTOR_VALUES(from->v._list));
				break;
			default:
				break;
			}
		}
		inline void moveFrom(sValue *from) {
			copy(from);
			from->null();
		}
		void setFromField(void *field);
		void setFromDbString(sDbString *dbString);
		inline bool isEmpty() {
			return(v_type == _v_na);
		}
		inline bool getBool() {
			return(v_type == _v_int ? v._int != 0 :
			       v_type == _v_float ? v._float != 0 :
			       v_type == _v_string && v._string ? !v._string->empty() : 
			       v_type == _v_ip && v._ip ? v._ip->isSet() : 
			       false);
		}
		inline int64_t getInteger() {
			return(v_type == _v_int ? v._int :
			       v_type == _v_float ? (int64_t)v._float :
			       v_type == _v_string && v._string ? atoll(v._string->c_str()) : 
			       0);
		}
		inline double getFloat() {
			return(v_type == _v_int ? (double)v._int :
			       v_type == _v_float ? v._float :
			       v_type == _v_string && v._string ? atof(v._string->c_str()) : 
			       0);
		}
		inline string getString() {
			return(v_type == _v_int ? intToString((long long)v._int) :
			       v_type == _v_float ? floatToString(v._float) :
			       v_type == _v_string && v._string ? *v._string : 
			       v_type == _v_ip && v._ip ? v._ip->getString() : 
			       "");
		}
		inline vmIP getIP() {
			return(v_type == _v_int ? ipv4_2_vmIP(v._int) :
			       v_type == _v_string && v._string ? str_2_vmIP(v._string->c_str()) : 
			       v_type == _v_ip && v._ip ? *v._ip : 
			       vmIP());
		}
		sValue arithm(sValue &v2, string oper);
		inline sValue like(sValue &pattern_v);
		inline friend sValue operator << (sValue &v1, sValue &v2) {
			return(sValue(v1.getInteger() << v2.getInteger()));
		}
		inline friend sValue operator >> (sValue &v1, sValue &v2) {
			return(sValue(v1.getInteger() >> v2.getInteger()));
		}
		inline friend sValue operator & (sValue &v1, sValue &v2) {
			return(sValue(v1.getInteger() & v2.getInteger()));
		}
		inline friend sValue operator | (sValue &v1, sValue &v2) {
			return(sValue(v1.getInteger() | v2.getInteger()));
		}
		inline friend sValue operator ! (sValue &v) {
			sValue rslt;
			if(v.v_type != _v_na) {
				rslt.v_type = _v_int;
				rslt.v._int = !v.getBool();
				rslt.v_null = !v.v_null;
			}
			return(rslt);
		}
		inline friend sValue operator * (sValue &v1, sValue &v2) {
			return(v1.arithm(v2, "*"));
		}
		inline friend sValue operator / (sValue &v1, sValue &v2) {
			return(v1.arithm(v2, "/"));
		}
		inline friend sValue operator + (sValue &v1, sValue &v2) {
			return(v1.arithm(v2, "+"));
		}
		inline friend sValue operator - (sValue &v1, sValue &v2) {
			return(v1.arithm(v2, "-"));
		}
		inline friend sValue operator < (sValue &v1, sValue &v2) {
			if(v1.v_null || v2.v_null) {
				return(sValue(0));
			}
			return(v1.v_type == _v_ip || v2.v_type == _v_ip ? sValue(v1.getIP() < v2.getIP() ? 1 : 0) :
			       v1.v_type == _v_float || v2.v_type == _v_float ? sValue(v1.getFloat() < v2.getFloat() ? 1 : 0) :
			       v1.v_type == _v_int || v2.v_type == _v_int ? sValue(v1.getInteger() < v2.getInteger() ? 1 : 0) :
			       v1.v_type == _v_string || v2.v_type == _v_string ? sValue(v1.getString() < v2.getString() ? 1 : 0) :
			       v1.v_type != _v_na && v2.v_type != _v_na ? sValue(v1.getInteger() < v2.getInteger() ? 1 : 0) :
				sValue());
		}
		inline friend sValue operator <= (sValue &v1, sValue &v2) {
			if(v1.v_null || v2.v_null) {
				return(sValue(0));
			}
			return(v1.v_type == _v_ip || v2.v_type == _v_ip ? sValue(v1.getIP() <= v2.getIP() ? 1 : 0) :
			       v1.v_type == _v_float || v2.v_type == _v_float ? sValue(v1.getFloat() <= v2.getFloat() ? 1 : 0) :
			       v1.v_type == _v_int || v2.v_type == _v_int ? sValue(v1.getInteger() <= v2.getInteger() ? 1 : 0) :
			       v1.v_type == _v_string || v2.v_type == _v_string ? sValue(v1.getString() <= v2.getString() ? 1 : 0) :
			       v1.v_type != _v_na && v2.v_type != _v_na ? sValue(v1.getInteger() <= v2.getInteger() ? 1 : 0) :
				sValue());
		}
		inline friend sValue operator > (sValue &v1, sValue &v2) {
			if(v1.v_null || v2.v_null) {
				return(sValue(0));
			}
			return(v1.v_type == _v_ip || v2.v_type == _v_ip ? sValue(v1.getIP() > v2.getIP() ? 1 : 0) :
			       v1.v_type == _v_float || v2.v_type == _v_float ? sValue(v1.getFloat() > v2.getFloat() ? 1 : 0) :
			       v1.v_type == _v_int || v2.v_type == _v_int ? sValue(v1.getInteger() > v2.getInteger() ? 1 : 0) :
			       v1.v_type == _v_string || v2.v_type == _v_string ? sValue(v1.getString() > v2.getString() ? 1 : 0) :
			       v1.v_type != _v_na && v2.v_type != _v_na ? sValue(v1.getInteger() > v2.getInteger() ? 1 : 0) :
				sValue());
		}
		inline friend sValue operator >= (sValue &v1, sValue &v2) {
			if(v1.v_null || v2.v_null) {
				return(sValue(0));
			}
			return(v1.v_type == _v_ip || v2.v_type == _v_ip ? sValue(v1.getIP() >= v2.getIP() ? 1 : 0) :
			       v1.v_type == _v_float || v2.v_type == _v_float ? sValue(v1.getFloat() >= v2.getFloat() ? 1 : 0) :
			       v1.v_type == _v_int || v2.v_type == _v_int ? sValue(v1.getInteger() >= v2.getInteger() ? 1 : 0) :
			       v1.v_type == _v_string || v2.v_type == _v_string ? sValue(v1.getString() >= v2.getString() ? 1 : 0) :
			       v1.v_type != _v_na && v2.v_type != _v_na ?sValue(v1.getInteger() >= v2.getInteger() ? 1 : 0) :
				sValue());
		}
		inline friend sValue operator == (sValue &v1, sValue &v2) {
			if(v1.v_null || v2.v_null) {
				return(sValue(0));
			}
			return(v1.v_type == _v_ip && v2.v_type == _v_ip ? sValue(*v1.v._ip == *v2.v._ip ? 1 : 0) :
			       v1.v_type == _v_ip || v2.v_type == _v_ip ? sValue(v1.getIP() == v2.getIP() ? 1 : 0) :
			       v1.v_type == _v_float || v2.v_type == _v_float ? sValue(v1.getFloat() == v2.getFloat() ? 1 : 0) :
			       v1.v_type == _v_int || v2.v_type == _v_int ? sValue(v1.getInteger() == v2.getInteger() ? 1 : 0) :
			       v1.v_type == _v_string || v2.v_type == _v_string ? sValue(v1.getString() == v2.getString() ? 1 : 0) :
			       v1.v_type != _v_na && v2.v_type != _v_na ? sValue(v1.getInteger() == v2.getInteger() ? 1 : 0) :
				sValue());
		}
		inline friend sValue operator != (sValue &v1, sValue &v2) {
			if(v1.v_null || v2.v_null) {
				return(sValue(0));
			}
			return(v1.v_type == _v_ip || v2.v_type == _v_ip ? sValue(v1.getIP() != v2.getIP() ? 1 : 0) :
			       v1.v_type == _v_float || v2.v_type == _v_float ? sValue(v1.getFloat() != v2.getFloat() ? 1 : 0) :
			       v1.v_type == _v_int || v2.v_type == _v_int ? sValue(v1.getInteger() != v2.getInteger() ? 1 : 0) :
			       v1.v_type == _v_string || v2.v_type == _v_string ? sValue(v1.getString() != v2.getString() ? 1 : 0) :
			       v1.v_type != _v_na && v2.v_type != _v_na ? sValue(v1.getInteger() != v2.getInteger() ? 1 : 0) :
				sValue());
		}
		inline friend sValue operator && (sValue &v1, sValue &v2) {
			return(v1.v_type != _v_na && v2.v_type != _v_na ?
				sValue(v1.getInteger() && v2.getInteger() ? 1 : 0) :
				sValue());
		}
		inline friend sValue operator || (sValue &v1, sValue &v2) {
			return(v1.v_type != _v_na && v2.v_type != _v_na ?
				sValue(v1.getInteger() || v2.getInteger() ? 1 : 0) :
				sValue());
		}
	};
	enum eOperator {
		_o_na,
		_o_shift_l,
		_o_shift_r,
		_o_b_and,
		_o_b_or,
		_o_mult,
		_o_div,
		_o_add,
		_o_sub,
		_o_cmp_lt,
		_o_cmp_le,
		_o_cmp_gt,
		_o_cmp_ge,
		_o_cmp_eq,
		_o_cmp_neq,
		_o_like,
		_o_not_like,
		_o_and,
		_o_or,
		_o_not,
		_o_sql_div,
		_o_sql_is,
		_o_sql_is_not,
		_o_sql_eq,
		_o_sql_in,
		_o_sql_not_in,
		_o_sql_comma,
		_o_sql_inet_aton,
		_o_sql_inet6_aton,
		_o_sql_coalesce,
		_o_sql_greatest,
		_o_sql_least,
		_o_sql_if
	};
	struct sOperator {
		enum eFlags {
			_need_end = 1,
			_short_eval_and = 2,
			_short_eval_or = 4
		};
		unsigned level;
		const char *oper;
		eOperator e_oper;
		int flags;
		unsigned length;
	};
	struct sOperandReplaceData {
		sOperandReplaceData() {
			u.i = 0;
		}
		union {
			u_int32_t i;
			struct {
				u_int8_t table;
				u_int8_t column;
				u_int8_t child_table;
				u_int8_t child_index;
			} s;
		} u;
	};
	struct sSplitOperands {
		enum eSubType {
			_st_field,
			_st_subselect
		};
		enum eColumnType {
			_ct_na,
			_ct_id,
			_ct_count,
			_ct_max,
			_ct_min
		};
		sSplitOperands(int type) {
			this->type = type;
			operands_count = 0;
			operands = NULL;
			u_operators = NULL;
			b_operators = NULL;
			cond_s = NULL;
			#if EVAL_FORMULA_FAST_CHILD_CHECK
			child_types = NULL;
			child_op_counts = NULL;
			#endif
		}
		~sSplitOperands() {
			clearOperands();
			if(cond_s) {
				delete cond_s;
			}
		}
		inline sValue e_opt(cEvalFormula *f, unsigned level, bool *existsSpecType, bool *opt);
		inline sValue e(cEvalFormula *f, unsigned level = 0);
		void addOperand(sSplitOperands *operand);
		void clearOperands();
		int type;
		sValue value;
		sSplitOperands** operands;
		unsigned operands_count;
		eOperator *u_operators;
		eOperator *b_operators;
		eSubType subType;
		eColumnType columnType;
		string table;
		string column;
		string cond;
		cEvalFormula::sSplitOperands *cond_s;
		cEvalFormula::sOperandReplaceData ord;
		#if EVAL_FORMULA_FAST_CHILD_CHECK
		int *child_types;
		unsigned *child_op_counts;
		#endif
	};
public:
	cEvalFormula(eEvalSpecType evalSpecType, bool debug = false) {
		this->debug = debug;
		this->evalSpecType = evalSpecType;
		sql_data = NULL;
		sql_data2 = NULL;
		sql_child_table = NULL;
		sql_child_index = 0;
	}
	sValue e(const char *formula, unsigned pos = 0, unsigned length = 0, unsigned level = 0, sSplitOperands *splitOperands = NULL,
		 int operator_level_lt = -1, int *pos_return = NULL);
	bool e_opt(sSplitOperands *splitOperands);
	sValue e(sSplitOperands *splitOperands);
	inline sValue e_u_operator(sValue &operand, eOperator oper);
	inline sValue e_u_operator(sValue &operand, sOperator *oper);
	inline sValue e_b_operator(sValue &operand1, sValue &operand2, eOperator oper);
	inline sValue e_b_operator(sValue &operand1, sValue &operand2, sOperator *oper);
	inline sValue getOperand(const char *formula, unsigned pos, unsigned pos_max, unsigned *pos_end, sOperator **u_operator, sSplitOperands **splitOperands);
	inline sValueStr getBracketsBlock(const char *formula, unsigned pos, unsigned pos_max, unsigned *pos_end, sOperator **oper);
	inline sOperator *getU_Operator(const char *formula, unsigned pos, unsigned pos_max, unsigned *pos_end);
	inline sOperator *getB_Operator(const char *formula, unsigned pos, unsigned pos_max, unsigned *pos_end);
	inline bool isOperator_u(const char *try_operator, sOperator **oper);
	inline bool isOperator_b(const char *try_operator, sOperator **oper);
	inline void _isOperator(sOperator *table, const char *try_operator, sOperator **oper);
	inline bool specEvalBB(sValueStr *bb, sValue *bb_rslt, unsigned level, sSplitOperands **splitOperands);
	inline bool isSpace(char ch) {
		return(ch == ' ' || ch == '\t' || ch == '\r' || ch == '\n');
	}
	inline bool isAlpha(char ch) {
		return((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z'));
	}
	inline bool isDigit(char ch) {
		return((ch >= '0' && ch <= '9') || ch == '.');
	}
	inline bool isLeftBracket(char ch) {
		return(ch == '(');
	}
	inline bool isRightBracket(char ch) {
		return(ch == ')');
	}
	inline bool isBrackets(char ch) {
		return(isLeftBracket(ch) || isRightBracket(ch));
	}
	inline bool isEndOperator(char ch) {
		return(!ch ||
		       isSpace(ch) ||
		       isBrackets(ch));
	}
	inline bool enableSqlOperandReplace() {
		return(evalSpecType == _est_sql);
	}
	inline bool isOperandChar(char ch, unsigned pos) {
		if(evalSpecType == _est_sql) {
			return((pos > 0 &&
				(isDigit(ch) || ch == '-' || ch == '.')) ||
			       (isAlpha(ch) || ch == '_' || ch == '`'));
		}
		return(false);
	}
	inline void debug_output(unsigned level, string debug_str) {
		if(debug) {
			for(unsigned i = 0; i < level * 3; i++) {
				cout << ' ';
			}
			cout << debug_str << endl;
		}
	}
	void setSqlData(eEvalSqlTypeData sql_data_type, void *sql_data, void *sql_data2) {
		this->sql_data_type = sql_data_type;
		this->sql_data = sql_data;
		this->sql_data2 = sql_data2;
	}
	void setSqlChildIndex(string *sql_child_table, unsigned sql_child_index) {
		this->sql_child_table = sql_child_table;
		this->sql_child_index = sql_child_index;
	}
	void clearSqlChildIndex() {
		this->sql_child_table = NULL;
		this->sql_child_index = 0;
	}
	inline bool sqlOperandReplace(sValue *value, string operand, sSplitOperands **splitOperands);
	inline bool evalSqlSubselect(string *table, string *column, string *cond, sSplitOperands::eColumnType column_type, sValue *rslt, unsigned level,
				     cEvalFormula::sSplitOperands **cond_s);
public:
	static sOperator b_operators[];
	static sOperator u_operators[];
	static sOperator b_operators_sql[];
	static sOperator u_operators_sql[];
	eEvalSpecType evalSpecType;
	bool debug;
	eEvalSqlTypeData sql_data_type;
	void *sql_data;
	void *sql_data2;
	string *sql_child_table;
	unsigned sql_child_index;
};


unsigned RTPSENSOR_VERSION_INT();

void rss_purge();
int rss_purge_needed(bool full_period);
void rss_purge_check();

void parse_cmd_str(const char *cmd_str, vector<string> *args);

string tmpnam();
bool file_get_contents(const char *filename, SimpleBuffer *content, string *error);
bool file_put_contents(const char *filename, SimpleBuffer *content, string *error);


#if 0 // podpora pro různé délky v node struktuře

template <class NODE_DATA>
class cNodeData {
public:
	class cNodeItem {
	public:
		cNodeItem(cNodeItem *parent = NULL) {
			this->parent = parent;
			type = 0;
			use_counter = 0;
		}
		~cNodeItem();
	public:
		cNodeItem *parent;
		u_int8_t type;
		volatile u_int32_t use_counter;
	};
	class cNodeItem_nodes_1 : public cNodeItem {
	public:
		cNodeItem_nodes_1(cNodeItem *parent = NULL) {
			this->parent = parent;
			this->type = 1;
			memset(nodes, 0, sizeof(nodes));
		}
		void destruct() {
			for(unsigned i = 0; i < sizeof(nodes) / sizeof(nodes[0]); i++) {
				if(nodes[i]) {
					delete nodes[i];
				}
			}
		}
	public:
		cNodeItem *nodes[256];
	};
	class cNodeItem_nodes_2 : public cNodeItem {
	public:
		cNodeItem_nodes_2(cNodeItem *parent = NULL) {
			this->parent = parent;
			this->type = 2;
			memset(nodes, 0, sizeof(nodes));
		}
		void destruct() {
			for(unsigned i = 0; i < sizeof(nodes) / sizeof(nodes[0]); i++) {
				if(nodes[i]) {
					delete nodes[i];
				}
			}
		}
	public:
		cNodeItem *nodes[65536];
	};
	class cNodeItem_data : public cNodeItem {
	public:
		cNodeItem_data(cNodeItem *parent = NULL) {
			this->parent = parent;
			this->type = 3;
		}
	public:
		NODE_DATA node_data;
	};
public:
	cNodeData() {
		first = NULL;
	}
	~cNodeData() {
		if(first) {
			delete first;
		}
	}
	NODE_DATA *add(u_char *bytes, u_int8_t bytes_length, u_int8_t type, 
		       u_char *bytes_2 = NULL, u_int8_t bytes_2_length = 0, u_int8_t type_2 = 0, 
		       cNodeItem **endNode = NULL) {
		cNodeItem **node = &first;
		cNodeItem *prev = NULL;
		for(u_int8_t pass = 0; pass < (type_2 ? 2 : 1); pass++) {
			if(pass) {
				bytes = bytes_2;
				bytes_length = bytes_2_length;
				type = type_2;
			}
			for(u_int8_t i = 0; i < bytes_length; i += type) {
				if(!*node) {
					if(prev) {
						++prev->use_counter;
					}
					inc_counter_user_packets(pass == 0 ? 0 : 1);
					*node = type == 1 ?
						 (cNodeItem*)new FILE_LINE(0) cNodeItem_nodes_1(prev) :
						 (cNodeItem*)new FILE_LINE(0) cNodeItem_nodes_2(prev);
				}
				prev = *node;
				node = type == 1 ?
					&(((cNodeItem_nodes_1*)*node)->nodes[bytes[i]]) :
					&(((cNodeItem_nodes_2*)*node)->nodes[*(u_int16_t*)(bytes + i)]);
			}
		}
		if(!*node) {
			++prev->use_counter;
			inc_counter_user_packets(2);
			*node = (cNodeItem*)new FILE_LINE(0) cNodeItem_data(prev);
		}
		if(endNode) {
			*endNode = *node;
		}
		return(&(((cNodeItem_data*)*node)->node_data));
	}
	NODE_DATA *find(u_char *bytes, u_int8_t bytes_length, u_int8_t type, 
			u_char *bytes_2 = NULL, u_int8_t bytes_2_length = 0, u_int8_t type_2 = 0, 
			cNodeItem **endNode = NULL) {
		cNodeItem **node = &first;
		for(u_int8_t pass = 0; pass < (type_2 ? 2 : 1); pass++) {
			if(pass) {
				bytes = bytes_2;
				bytes_length = bytes_2_length;
				type = type_2;
			}
			for(u_int8_t i = 0; i < bytes_length; i += type) {
				if(!*node) {
					return(NULL);
				}
				node = type == 1 ?
					&(((cNodeItem_nodes_1*)*node)->nodes[bytes[i]]) :
					&(((cNodeItem_nodes_2*)*node)->nodes[*(u_int16_t*)(bytes + i)]);
			}
		}
		if(!*node) {
			return(NULL);
		}
		if(endNode) {
			*endNode = *node;
		}
		return(&(((cNodeItem_data*)*node)->node_data));
	}
private:
	cNodeItem *first;
};

template <class NODE_DATA>
inline cNodeData<NODE_DATA>::cNodeItem::~cNodeItem() {
	if(type == 1) {
		((cNodeItem_nodes_1*)this)->destruct();
	} else if(type == 2) {
		((cNodeItem_nodes_2*)this)->destruct();
	}
}

#endif

template <class NODE_DATA>
class cNodeData {
public:
	class cNodeItem {
	public:
		cNodeItem(cNodeItem *parent = NULL) {
			this->parent = parent;
			type = 0;
			use_counter = 0;
		}
		~cNodeItem();
	public:
		cNodeItem *parent;
		u_int8_t type;
		volatile u_int32_t use_counter;
	};
	class cNodeItem_nodes : public cNodeItem {
	public:
		cNodeItem_nodes(cNodeItem *parent = NULL) {
			this->parent = parent;
			this->type = 1;
			memset(nodes, 0, sizeof(nodes));
		}
		void destruct() {
			for(unsigned i = 0; i < sizeof(nodes) / sizeof(nodes[0]); i++) {
				if(nodes[i]) {
					delete nodes[i];
				}
			}
		}
	public:
		cNodeItem *nodes[256];
	};
	class cNodeItem_data : public cNodeItem {
	public:
		cNodeItem_data(cNodeItem *parent = NULL) {
			this->parent = parent;
			this->type = 3;
		}
	public:
		NODE_DATA node_data;
	};
public:
	cNodeData() {
		first = NULL;
	}
	~cNodeData() {
		if(first) {
			delete first;
		}
	}
	NODE_DATA *add(u_char *bytes, u_int8_t bytes_length,
		       u_char *bytes_2 = NULL, u_int8_t bytes_2_length = 0/*,
		       cNodeItem **endNode = NULL*/) {
		cNodeItem **node = &first;
		cNodeItem *prev = NULL;
		for(u_int8_t i = 0; i < bytes_length; ++i) {
			if(!*node) {
				if(prev) {
					++prev->use_counter;
				}
				//inc_counter_user_packets(0);
				*node = (cNodeItem*)new FILE_LINE(0) cNodeItem_nodes(prev);
			}
			prev = *node;
			node = &(((cNodeItem_nodes*)*node)->nodes[bytes[i]]);
		}
		for(u_int8_t i = 0; i < bytes_2_length; ++i) {
			if(!*node) {
				if(prev) {
					++prev->use_counter;
				}
				//inc_counter_user_packets(1);
				*node = (cNodeItem*)new FILE_LINE(0) cNodeItem_nodes(prev);
			}
			prev = *node;
			node = &(((cNodeItem_nodes*)*node)->nodes[bytes_2[i]]);
		}
		if(!*node) {
			++prev->use_counter;
			//inc_counter_user_packets(2);
			*node = (cNodeItem*)new FILE_LINE(0) cNodeItem_data(prev);
		}
		/*
		if(endNode) {
			*endNode = *node;
		}
		*/
		return(&(((cNodeItem_data*)*node)->node_data));
	}
	void **_add(u_char *bytes, u_int8_t bytes_length) {
		cNodeItem **node = &first;
		cNodeItem *prev = NULL;
		for(u_int8_t i = 0; i < bytes_length; ++i) {
			if(!*node) {
				*node = (cNodeItem*)new FILE_LINE(0) cNodeItem_nodes(prev);
			}
			prev = *node;
			node = &(((cNodeItem_nodes*)*node)->nodes[bytes[i]]);
		}
		return((void**)node);
	}
	NODE_DATA *find(u_char *bytes, u_int8_t bytes_length,
			u_char *bytes_2 = NULL, u_int8_t bytes_2_length = 0/*,
			cNodeItem **endNode = NULL*/) {
		cNodeItem *node = first;
		for(u_int8_t i = 0; i < bytes_length; ++i) {
			if(!node) {
				return(NULL);
			}
			node = ((cNodeItem_nodes*)node)->nodes[bytes[i]];
		}
		for(u_int8_t i = 0; i < bytes_2_length; ++i) {
			if(!node) {
				return(NULL);
			}
			node = ((cNodeItem_nodes*)node)->nodes[bytes_2[i]];
		}
		if(!node) {
			return(NULL);
		}
		/*
		if(endNode) {
			*endNode = *node;
		}
		*/
		return(&(((cNodeItem_data*)node)->node_data));
	}
	void *_find(u_char *bytes, u_int8_t bytes_length) {
		cNodeItem *node = first;
		for(u_int8_t i = 0; i < bytes_length; ++i) {
			if(!node) {
				return(NULL);
			}
			node = ((cNodeItem_nodes*)node)->nodes[bytes[i]];
		}
		return(node);
	}
	void **_find_ptr(u_char *bytes, u_int8_t bytes_length) {
		cNodeItem **node = &first;
		for(u_int8_t i = 0; i < bytes_length; ++i) {
			if(!*node) {
				return(NULL);
			}
			node = &(((cNodeItem_nodes*)*node)->nodes[bytes[i]]);
		}
		return((void**)node);
	}
private:
	cNodeItem *first;
};

template <class NODE_DATA>
inline cNodeData<NODE_DATA>::cNodeItem::~cNodeItem() {
	if(type == 1) {
		((cNodeItem_nodes*)this)->destruct();
	}
}

class cTimer {
public:
	enum eTypeTimer {
		_tt_sec = 1,
		_tt_min = 2,
		_tt_every_ms = 4
	};
public:
	cTimer(void *data);
	~cTimer();
	void setEveryMS(unsigned every_ms);
	void start();
	void stop();
protected:
	virtual void evTimer(u_int32_t time_s, int typeTimer, void *data) = 0;
private:
	static void *_timerFce(void *arg);
	void timerFce();
protected:
	void *data;
private:
	pthread_t timer_thread;
	bool terminating;
	u_int32_t every_ms;
};

class cWsCalls {
public:
	struct sSip {
		sSip() {
			confirm = false;
		}
		bool request;
		string info;
		string str;
		string cseq;
		string src;
		string src_port;
		string dst;
		string dst_port;
		bool confirm;
		friend bool operator == (const sSip &s1, const sSip &s2) {
			return(s1.str == s2.str &&
			       s1.cseq == s2.cseq &&
			       s1.src == s2.src &&
			       s1.src_port == s2.src_port &&
			       s1.dst == s2.dst &&
			       s1.dst_port == s2.dst_port);
		}
	};
	struct sCall {
		bool isConfirmed() {
			for(unsigned i = 0; i < sip.size(); i++) {
				if(!sip[i].confirm) {
					return(false);
				}
			}
			return(true);
		}
		string callid;
		vector<sSip> sip;
	};
public:
	cWsCalls();
	~cWsCalls();
	void load(const char *filename);
	void setConfirm(const char *callid, bool request, const char *str, const char *cseq);
	string printUnconfirmed();
public:
	map<string, sCall> calls;
	cCsv *csv;
};

template <class TYPE>
class cMinHeap {
public:
	cMinHeap(int capacity, void *cmp_data) {
		size = 0;
		this->capacity = capacity;
		data = new FILE_LINE(0) TYPE[capacity];
		this->cmp_data = cmp_data;
	}
	~cMinHeap() {
		delete [] data;
	}
	bool insert(TYPE new_data) {
		if(size >= capacity) {
			return(false);
		}
		data[size] = new_data;
		int current = size;
		size++;
		while(current != 0 && TYPE::gt(data[parent(current)], data[current], cmp_data)) {
			swap(&data[current], &data[parent(current)]);
			current = parent(current);
		}
		return(true);
	}
	int getMin() {
		if(size <= 0) {
			return(-1);
		}
		return data[0].getIndex();
	}
	int extractMin() {
		if(size <= 0) {
			return(-1);
		}
		if(size == 1) {
			size--;
			return data[0].getIndex();
		}
		int rslt = data[0].getIndex();
		data[0] = data[size - 1];
		size--;
		heapify(0);
		return(rslt);
	}
	int extractMinAndInsert(TYPE new_data) {
		if(size <= 0) {
			return(-1);
		}
		int rslt = data[0].getIndex();
		data[0] = new_data;
		heapify(0);
		return(rslt);
	}
	void doHeapify() {
		heapify(0);
	}
private:
	void heapify(int i) {
		int smallest = i;
		int left = leftChild(i);
		int right = rightChild(i);
		if(left < size && TYPE::lt(data[left], data[smallest], cmp_data)) {
			smallest = left;
		}
		if(right < size && TYPE::lt(data[right], data[smallest], cmp_data)) {
			smallest = right;
		}
		if(smallest != i) {
			swap(&data[i], &data[smallest]);
			heapify(smallest);
		}
	}
	void swap(TYPE* a, TYPE* b) {
		TYPE temp = *a;
		*a = *b;
		*b = temp;
	}
	int parent(int i) { 
		return (i - 1) / 2;
	}
	int leftChild(int i) {
		return (2 * i) + 1;
	}
	int rightChild(int i) {
		return (2 * i) + 2;
	}
private:
	int size;
	int capacity;
	TYPE *data;
	void *cmp_data;
};

string jeMallocStat(bool full);
void jeMallocStat_save();

#if defined(__x86_64__)
int check_sse3();
int check_ssse3();
int check_avx();
int check_f16c();
int check_fma();
int check_avx2();
bool is_vmware();
#endif


string format_metric(double value, int sig_digits, const char *zero = "0");

bool files_name_cmp(const string &a, const string &b);


class cPiiMasking {
public:
	class cKey {
	public:
		cKey(const char *secret);
		const unsigned char *getKey() { return(key); }
		const unsigned char *getIv() { return(iv); }
	private:
		unsigned char key[16];
		unsigned char iv[16];
	};
	enum eMainMaskingMode {
		_mmode_redact,
		_mmode_hmac
	};
	enum eMaskingMode {
		_mode_redact,
		_mode_hash,
		_mode_encrypt
	};
	enum eRedactMode {
		_redact_char,
		_redact_text
	};
	cPiiMasking(eMaskingMode mode, const char *secret = NULL, bool do_normalize = true,
		    cKey *key = NULL);
	~cPiiMasking();
	void setRedactChar(char c = 'X');
	void setRedactText(const char *text = "REDACTED");
	void setHashPrefix(const char *prefix = "piih_");
	void setEncryptPrefix(const char *prefix = "piie_");
	string normalize(const char *number);
	string mask(const char *number);
	string unmask(const char *masked);
	string redact(const char *number);
	string hash(const char *number);
	string encrypt(const char *number);
	string decrypt(const char *encrypted);
	bool isEncrypted(const char *str);
private:
	string hmacSha256(const char *data);
	string aesEncrypt(const char *data);
	string aesDecrypt(const char *data);
	string toBase64Url(const unsigned char *data, size_t len);
	string fromBase64Url(const char *data, size_t *out_len);
	void initKey();
	cKey *getKey();
private:
	eMaskingMode mode;
	string secret;
	bool do_normalize;
	eRedactMode redact_mode;
	char redact_char;
	string redact_text;
	string hash_prefix;
	string encrypt_prefix;
	cKey *key;
	bool key_is_ext;
};

string pii_masking(const char *number);

class cPiiMaskingSipPacket {
public:
	static string mask(const char *sip_content, size_t len, const char **headers = NULL);
	static void setAnonymizeCallername(bool anonymize) { anonymize_callername = anonymize; }
	static void setAnonymizeUsername(bool anonymize) { anonymize_username = anonymize; }
	static void setHeaders(const char *headers_str);
	static vector<string> *getHeaders() { return(all_headers ? NULL : &headers); }
private:
	static bool lineMatchesHeader(const char *line_start, size_t line_len, const char **headers);
	static string maskLine(const char *line, size_t len);
	static string maskCallername(const string &cname);
	static string maskUsername(const char *line, size_t len);
	inline static bool isSipUri(const char *s, size_t len, size_t pos) {
		return(pos + 4 <= len &&
		       (s[pos] == 's' || s[pos] == 'S') &&
		       (s[pos+1] == 'i' || s[pos+1] == 'I') &&
		       (s[pos+2] == 'p' || s[pos+2] == 'P') &&
		       s[pos+3] == ':');
	}
	inline static bool isTelUri(const char *s, size_t len, size_t pos) {
		return(pos + 4 <= len &&
		       (s[pos] == 't' || s[pos] == 'T') &&
		       (s[pos+1] == 'e' || s[pos+1] == 'E') &&
		       (s[pos+2] == 'l' || s[pos+2] == 'L') &&
		       s[pos+3] == ':');
	}
	static string maskUriUserPart(const char *s, size_t len, size_t &pos, bool is_sip);
	static vector<string> headers;
	static bool all_headers;
	static bool anonymize_callername;
	static bool anonymize_username;
};

string pii_sip_packet_masking(const char *sip_content, size_t len);
string pii_sip_packet_masking(const char *sip_content, size_t len, const char **headers);
string pii_sip_packet_masking(const char *sip_content, size_t len, vector<string> *headers);

#endif
