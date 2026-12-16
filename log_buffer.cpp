#include <syslog.h>
#include <stdio.h>
#include "tools_global.h"

#include "log_buffer.h"


using namespace std;


string cLogBuffer_var::getStr() {
	char var_buffer[20];
	switch(type) {
	case _int:
		snprintf(var_buffer, sizeof(var_buffer), "%li", var_int);
		return(var_buffer);
	case _str:
		return(var_str);
	}
	return("");
}


string cLogBuffer_item::getStr() {
	string rslt = str;
	for(unsigned i = 0; i < sizeof(vars) / sizeof(vars[0]); i++) {
		size_t pos = rslt.find('%');
		if(pos != string::npos) {
			rslt = rslt.substr(0, pos) + vars[i].getStr() + rslt.substr(pos + 1);
		}
	}
	return(rslt);
}


void cLogBuffer::apply() {
	if(!ATOMIC_LOAD(count)) {
		return;
	}
	cLogBuffer_item local_items[sizeof(items) / sizeof(items[0])];
	unsigned local_count;
	lock();
	local_count = count;
	unsigned copy_count = min(local_count, (unsigned)(sizeof(items) / sizeof(items[0])));
	for(unsigned i = 0; i < copy_count; i++) {
		local_items[i] = items[i];
	}
	count = 0;
	unlock();
	for(unsigned i = 0; i < copy_count; i++) {
		syslog(local_items[i].type, "%s", local_items[i].getStr().c_str());
	}
	if(local_count > (unsigned)(sizeof(items) / sizeof(items[0]))) {
		syslog(LOG_NOTICE, "hidden %u logs", (unsigned)(local_count - sizeof(items) / sizeof(items[0])));
	}
}
