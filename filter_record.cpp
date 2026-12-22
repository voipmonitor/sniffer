#include "filter_record.h"
#include "sql_db.h"


string cCodebookCache::sColumn::get(u_int32_t id, bool *found) {
	map<u_int32_t, string>::iterator iter = values.find(id);
	if(found) {
		*found = iter != values.end();
	}
	return(iter != values.end() ? iter->second : "");
}

void cCodebookCache::sColumn::getList(vector<string> *values) {
	values->clear();
	for(map<u_int32_t, string>::iterator iter = this->values.begin(); iter != this->values.end(); iter++) {
		values->push_back(iter->second);
	}
}

string cCodebookCache::columnKey(const char *column, const char *condition) {
	return(condition && *condition ? string(column) + ":" + condition : column);
}

cCodebookCache::sColumn *cCodebookCache::findColumn(const char *table, const string &key) {
	map<string, sTable>::iterator iterTable = tables.find(table);
	if(iterTable == tables.end()) {
		return(NULL);
	}
	map<string, sColumn>::iterator iterColumn = iterTable->second.columns.find(key);
	return(iterColumn != iterTable->second.columns.end() ? &iterColumn->second : NULL);
}

cCodebookCache::sColumn *cCodebookCache::initColumn(const char *table, const char *column, const char *condition) {
	sColumn *columnData = &tables[table].columns[columnKey(column, condition)];
	if(columnData->column.empty()) {
		columnData->column = column;
		if(condition) {
			columnData->condition = condition;
		}
	}
	return(columnData);
}

string cCodebookCache::getValue(const char *table, const char *column, u_int32_t id, bool *loaded, bool *found) {
	if(found) {
		*found = false;
	}
	lock();
	sColumn *columnData = findColumn(table, column);
	*loaded = columnData && columnData->loaded;
	string rslt = *loaded ? columnData->get(id, found) : "";
	unlock();
	return(rslt);
}

bool cCodebookCache::getListValues(const char *table, const char *column, const char *condition, vector<string> *values, bool *loaded) {
	lock();
	sColumn *columnData = findColumn(table, columnKey(column, condition));
	*loaded = columnData && columnData->loaded;
	if(*loaded) {
		columnData->getList(values);
	}
	unlock();
	return(*loaded);
}

bool cCodebookCache::isLoaded(const char *table, const char *column, const char *condition) {
	lock();
	sColumn *columnData = findColumn(table, columnKey(column, condition));
	bool rslt = columnData && columnData->loaded;
	unlock();
	return(rslt);
}

bool cCodebookCache::loadQuery(const string &query, bool key_by_id, const char **columns, unsigned columns_count, vector<map<u_int32_t, string> > *values, bool singlePass, SqlDb *sqlDb) {
	bool _createSqlObject = false;
	if(!sqlDb) {
		sqlDb = createSqlObject();
		_createSqlObject = true;
	}
	unsigned int maxQueryPassOld = sqlDb->getMaxQueryPass();
	if(singlePass) {
		sqlDb->setMaxQueryPass(1);
	}
	values->clear();
	values->resize(columns_count);
	bool rslt = false;
	if(sqlDb->query(query)) {
		sqlDb->clearLastError();
		SqlDb_row row;
		unsigned index = 0;
		while((row = sqlDb->fetchRow())) {
			u_int32_t key = key_by_id ? atol(row["id"].c_str()) : index++;
			for(unsigned i = 0; i < columns_count; i++) {
				(*values)[i][key] = row[columns[i]];
			}
		}
		rslt = !sqlDb->isError();
	}
	if(singlePass) {
		sqlDb->setMaxQueryPass(maxQueryPassOld);
	}
	if(_createSqlObject) {
		delete sqlDb;
	}
	return(rslt);
}

bool cCodebookCache::loadValues(const char *table, const char *column, const char *condition, map<u_int32_t, string> *values, bool singlePass, SqlDb *sqlDb) {
	bool is_list = condition && *condition;
	vector<map<u_int32_t, string> > values_columns;
	if(!loadQuery(is_list ?
		       string("select ") + column + " from " + table + " where " + condition :
		       string("select id, ") + column + " from " + table,
		      !is_list, &column, 1, &values_columns, singlePass, sqlDb)) {
		return(false);
	}
	values->swap(values_columns[0]);
	return(true);
}

bool cCodebookCache::getValues(cCodebookCache *cache, const char *table, const char *column, vector<int> *ids, map<u_int32_t, string> *values) {
	vector<map<u_int32_t, string> > values_columns;
	if(!getValues(cache, table, &column, 1, ids, &values_columns)) {
		return(false);
	}
	values->swap(values_columns[0]);
	return(true);
}

bool cCodebookCache::getValues(cCodebookCache *cache, const char *table, const char **columns, unsigned columns_count, vector<int> *ids, vector<map<u_int32_t, string> > *values) {
	values->clear();
	values->resize(columns_count);
	if(cache) {
		for(unsigned i = 0; i < columns_count; i++) {
			for(unsigned j = 0; j < ids->size(); j++) {
				bool found;
				string value = cache->get(table, columns[i], (*ids)[j], &found);
				if(found) {
					(*values)[i][(*ids)[j]] = value;
				}
			}
		}
		return(true);
	}
	if(!ids->size()) {
		return(true);
	}
	string ids_str;
	for(unsigned i = 0; i < ids->size(); i++) {
		ids_str += (ids_str.empty() ? "" : ",") + intToString((*ids)[i]);
	}
	string columns_str;
	for(unsigned i = 0; i < columns_count; i++) {
		columns_str += string(", ") + columns[i];
	}
	return(loadQuery(string("select id") + columns_str + " from " + table + " where id in (" + ids_str + ")",
			 true, columns, columns_count, values, false, NULL));
}

bool cCodebookCache::loadList(const char *table, const char *column, const char *condition, vector<string> *values) {
	map<u_int32_t, string> values_map;
	if(!loadValues(table, column, condition, &values_map, false)) {
		return(false);
	}
	values->clear();
	for(map<u_int32_t, string>::iterator iter = values_map.begin(); iter != values_map.end(); iter++) {
		values->push_back(iter->second);
	}
	return(true);
}

void cCodebookCache::setValues(const char *table, const char *column, const char *condition, map<u_int32_t, string> *values) {
	lock();
	sColumn *columnData = initColumn(table, column, condition);
	columnData->values.swap(*values);
	columnData->loaded = true;
	unlock();
}

string cCodebookCache::get(const char *table, const char *column, u_int32_t id, bool *found) {
	bool loaded;
	string rslt = getValue(table, column, id, &loaded, found);
	if(loaded) {
		return(rslt);
	}
	lock_load();
	if(!isLoaded(table, column, NULL)) {
		map<u_int32_t, string> values;
		if(loadValues(table, column, NULL, &values, true)) {
			setValues(table, column, NULL, &values);
		}
	}
	unlock_load();
	return(getValue(table, column, id, &loaded, found));
}

bool cCodebookCache::getList(const char *table, const char *column, const char *condition, vector<string> *values) {
	bool loaded;
	if(getListValues(table, column, condition, values, &loaded)) {
		return(true);
	}
	lock_load();
	if(!isLoaded(table, column, condition)) {
		map<u_int32_t, string> values_map;
		if(loadValues(table, column, condition, &values_map, true)) {
			setValues(table, column, condition, &values_map);
		}
	}
	unlock_load();
	return(getListValues(table, column, condition, values, &loaded));
}

void cCodebookCache::reload(bool singlePass, SqlDb *sqlDb) {
	static const char *codebooks[][3] = {
		{ "cb_ip_groups", "ip", NULL },
		{ "cb_number_groups", "number", NULL },
		{ "cb_domain_groups", "domain", NULL },
		{ "cb_ua_groups", "ua", NULL },
		{ "cb_ip_groups", "ip", "trunk" },
		{ "cb_domain_groups", "side", NULL },
		{ "sensors", "id_sensor", NULL },
		{ "cb_custhead_cdr_groups", "cdr_custom_headers_id", NULL },
		{ "cb_custhead_cdr_groups", "content", NULL }
	};
	vector<sName> names;
	lock();
	for(unsigned i = 0; i < sizeof(codebooks) / sizeof(codebooks[0]); i++) {
		initColumn(codebooks[i][0], codebooks[i][1], codebooks[i][2]);
	}
	for(map<string, sTable>::iterator iterTable = tables.begin(); iterTable != tables.end(); iterTable++) {
		for(map<string, sColumn>::iterator iterColumn = iterTable->second.columns.begin(); iterColumn != iterTable->second.columns.end(); iterColumn++) {
			sName name;
			name.table = iterTable->first;
			name.column = iterColumn->second.column;
			name.condition = iterColumn->second.condition;
			names.push_back(name);
		}
	}
	unlock();
	bool _createSqlObject = false;
	if(!sqlDb) {
		sqlDb = createSqlObject();
		_createSqlObject = true;
	}
	lock_load();
	for(unsigned i = 0; i < names.size(); i++) {
		map<u_int32_t, string> values;
		if(loadValues(names[i].table.c_str(), names[i].column.c_str(), names[i].condition.c_str(), &values, singlePass, sqlDb)) {
			setValues(names[i].table.c_str(), names[i].column.c_str(), names[i].condition.c_str(), &values);
		}
	}
	unlock_load();
	if(_createSqlObject) {
		delete sqlDb;
	}
}

void cRecordFilterItem_base::getCodebookValues(const char *table, const char *column, const char *idstr, vector<string> *values) {
	vector<int> ids = split2int(idstr, ',');
	map<u_int32_t, string> values_map;
	cCodebookCache::getValues(parent ? parent->getCodebookCache() : NULL, table, column, &ids, &values_map);
	values->clear();
	for(unsigned i = 0; i < ids.size(); i++) {
		map<u_int32_t, string>::iterator iter = values_map.find(ids[i]);
		values->push_back(iter != values_map.end() ? iter->second : "");
	}
}

cRecordFilterItems::cRecordFilterItems(eCond cond) {
	this->cond = cond;
}

void cRecordFilterItems::addFilter(cRecordFilterItem_base *filter1, cRecordFilterItem_base *filter2, cRecordFilterItem_base *filter3) {
	if(!filter2 && !filter3) {
		fItems.push_back(filter1);
	} else {
		cRecordFilterItems fSubItems;
		fSubItems.addFilter(filter1);
		if(filter2) {
			fSubItems.addFilter(filter2);
		}
		if(filter3) {
			fSubItems.addFilter(filter3);
		}
		gItems.push_back(fSubItems);
	}
}

void cRecordFilterItems::addFilter(cRecordFilterItems *group) {
	while(!group->fItems.size() && group->gItems.size() == 1) {
		group = &group->gItems.front();
	}
	if(group->fItems.size() == 1 && !group->gItems.size()) {
		fItems.push_back(group->fItems.front());
		return;
	}
	gItems.push_back(*group);
}

void cRecordFilterItems::free() {
	for(unsigned i = 0; i < fItems.size(); i++) {
		delete fItems[i];
	}
	for(unsigned i = 0; i < gItems.size(); i++) {
		gItems[i].free();
	}
}

cRecordFilter::cRecordFilter(eCond cond, bool useRecordArray) {
	this->cond = cond;
	this->useRecordArray = useRecordArray;
	this->single_item = NULL;
	this->codebookCache = NULL;
}

cRecordFilter::~cRecordFilter() {
	for(unsigned i = 0; i < gItems.size(); i++) {
		gItems[i].free();
	}
}

void cRecordFilter::setCond(eCond cond) {
	this->cond = cond;
}

void cRecordFilter::setUseRecordArray(bool useRecordArray) {
	this->useRecordArray = useRecordArray;
}

void cRecordFilter::addFilter(cRecordFilterItem_base *filter1, cRecordFilterItem_base *filter2, cRecordFilterItem_base *filter3) {
	cRecordFilterItems fSubItems;
	fSubItems.addFilter(filter1);
	if(filter2) {
		fSubItems.addFilter(filter2);
	}
	if(filter3) {
		fSubItems.addFilter(filter3);
	}
	gItems.push_back(fSubItems);
	updateSingleItem();
}

void cRecordFilter::addFilter(cRecordFilterItems *group) {
	while(!group->fItems.size() && group->gItems.size() == 1) {
		group = &group->gItems.front();
	}
	gItems.push_back(*group);
	updateSingleItem();
}

void cRecordFilter::updateSingleItem() {
	single_item = gItems.size() == 1 && !gItems.front().gItems.size() && gItems.front().fItems.size() == 1 ?
		       gItems.front().fItems.front() :
		       NULL;
}


cRecordUserRestrFilter::sPattern::sPattern(const char *str) {
	string s = str ? str : "";
	boundLeft = true;
	boundRight = true;
	if(!s.empty() && s[0] == '%') {
		s.erase(0, 1);
		boundLeft = false;
	}
	if(!s.empty() && s[s.size() - 1] == '%') {
		s.erase(s.size() - 1, 1);
		boundRight = false;
	}
	pattern = s;
}

bool cRecordUserRestrFilter::sPattern::match(const string &val) const {
	if(pattern.empty()) {
		return((boundLeft && boundRight) ? val.empty() : true);
	}
	if(boundLeft && boundRight) {
		return(val == pattern);
	} else if(boundLeft) {
		return(val.size() >= pattern.size() &&
		       memcmp(val.data(), pattern.data(), pattern.size()) == 0);
	} else if(boundRight) {
		return(val.size() >= pattern.size() &&
		       memcmp(val.data() + val.size() - pattern.size(), pattern.data(), pattern.size()) == 0);
	} else {
		return(val.find(pattern) != string::npos);
	}
}

bool cRecordUserRestrFilter::sNumInterval::parse(const string &str, sNumInterval *out) {
	size_t pos = 0;
	while(pos < str.size() && str[pos] != '-' && !isdigit((unsigned char)str[pos])) {
		++pos;
	}
	size_t d1 = pos;
	while(pos < str.size() && isdigit((unsigned char)str[pos])) {
		++pos;
	}
	if(pos == d1 || pos >= str.size() || str[pos] != '-') {
		return(false);
	}
	size_t sep = pos++;
	while(pos < str.size() && str[pos] != '-' && !isdigit((unsigned char)str[pos])) {
		++pos;
	}
	size_t d2 = pos;
	while(pos < str.size() && isdigit((unsigned char)str[pos])) {
		++pos;
	}
	if(pos == d2 || pos != str.size()) {
		return(false);
	}
	string from = trim_str(str.substr(0, sep));
	string to = trim_str(str.substr(sep + 1));
	size_t eqLength = 0;
	while(eqLength < from.size() && eqLength < to.size() && from[eqLength] == to[eqLength]) {
		++eqLength;
	}
	for(size_t i = eqLength; i < from.size(); i++) {
		if(!isdigit((unsigned char)from[i])) {
			return(false);
		}
	}
	for(size_t i = eqLength; i < to.size(); i++) {
		if(!isdigit((unsigned char)to[i])) {
			return(false);
		}
	}
	out->eq_length = eqLength;
	out->num_length = max(from.size(), to.size()) - eqLength;
	out->suffix = (eqLength > 0 && from[0] == '%');
	out->eq_str = out->suffix ? from.substr(1, eqLength - 1) : from.substr(0, eqLength);
	out->has_from = (eqLength < from.size());
	out->has_to = (eqLength < to.size());
	out->interval_from = out->has_from ? strtoll(from.c_str() + eqLength, NULL, 10) : 0;
	out->interval_to = out->has_to ? strtoll(to.c_str() + eqLength, NULL, 10) : 0;
	return(true);
}

bool cRecordUserRestrFilter::sNumInterval::match(const string &val) const {
	if(val.size() <= eq_length) {
		return(false);
	}
	if(suffix) {
		if(val.size() <= num_length) {
			return(false);
		}
		if(!eq_str.empty()) {
			size_t prefix_len = val.size() - num_length;
			if(prefix_len < eq_str.size() ||
			   memcmp(val.data() + prefix_len - eq_str.size(), eq_str.data(), eq_str.size()) != 0) {
				return(false);
			}
		}
		long long check_num = parseNumvalInt(val.data() + val.size() - num_length, num_length);
		return(check_num >= interval_from && check_num <= interval_to);
	} else {
		if(eq_length > 0 && memcmp(val.data(), eq_str.data(), eq_length) != 0) {
			return(false);
		}
		size_t sub_len = min(num_length, val.size() - eq_length);
		long long check_num = parseNumvalInt(val.data() + eq_length, sub_len);
		return((!has_from || check_num >= interval_from) &&
		       (!has_to || check_num <= interval_to));
	}
}

cRecordUserRestrFilter::sIpRules::sIpRules()
 : enabled(false), has_white(false), has_black(false) {
	white.setSkipInvalid();
	black.setSkipInvalid();
}

void cRecordUserRestrFilter::sIpRules::parse(const string &str) {
	if(trim_str(str).empty()) {
		return;
	}
	enabled = true;
	vector<string> elems = split(str.c_str(), split(" |,|;|\t|\r|\n", "|"), true);
	for(size_t i = 0; i < elems.size(); i++) {
		if(elems[i][0] == '!') {
			if(elems[i].size() > 1) {
				has_black = true;
				black.add(elems[i].substr(1).c_str(), false);
			}
		} else {
			has_white = true;
			white.add(elems[i].c_str(), false);
		}
	}
	white.setNoLock();
	black.setNoLock();
}

bool cRecordUserRestrFilter::sIpRules::match(const RecordArray *rec, const int ipFields[2]) {
	bool any_set = false;
	bool matched_white = false;
	for(unsigned i = 0; i < 2; i++) {
		if(ipFields[i] < 0 || !rec->fields[ipFields[i]].isSet()) {
			continue;
		}
		vmIP ip = rec->fields[ipFields[i]].get_ip();
		if(!ip.isSet()) {
			continue;
		}
		any_set = true;
		if(has_black && !black.is_empty() && (black.checkIP(ip) || black.has_invalid_net())) {
			return(false);
		}
		if(has_white && !matched_white && !white.is_empty() && white.checkIP(ip)) {
			matched_white = true;
		}
	}
	return(has_white ? matched_white : (has_black && any_set));
}

cRecordUserRestrFilter::sStringRules::sStringRules()
 : enabled(false), has_white(false), has_black(false) {
}

void cRecordUserRestrFilter::sStringRules::parse(const string &str, bool enableIntervals) {
	if(trim_str(str).empty()) {
		return;
	}
	enabled = true;
	vector<string> elems = split(str.c_str(), split(" |,|;|\t|\r|\n", "|"), true);
	for(size_t i = 0; i < elems.size(); i++) {
		bool isBlack = false;
		string tok = elems[i];
		if(tok[0] == '!') {
			if(tok.size() <= 1) {
				continue;
			}
			isBlack = true;
			tok = tok.substr(1);
			has_black = true;
		} else {
			has_white = true;
		}
		sNumInterval iv;
		if(enableIntervals && sNumInterval::parse(tok, &iv)) {
			(isBlack ? black_iv : white_iv).push_back(iv);
		} else {
			(isBlack ? black : white).push_back(sPattern(tok.c_str()));
		}
	}
}

bool cRecordUserRestrFilter::sStringRules::match(const vector<string> &values) const {
	bool any_val = false;
	bool matched_white = false;
	for(size_t i = 0; i < values.size(); i++) {
		string val = stripPercentAndTrim(values[i]);
		if(val.empty()) {
			continue;
		}
		any_val = true;
		if(has_black) {
			for(size_t j = 0; j < black_iv.size(); j++) {
				if(black_iv[j].match(val)) {
					return(false);
				}
			}
			for(size_t j = 0; j < black.size(); j++) {
				if(black[j].match(val)) {
					return(false);
				}
			}
		}
		if(has_white && !matched_white) {
			for(size_t j = 0; j < white_iv.size() && !matched_white; j++) {
				if(white_iv[j].match(val)) {
					matched_white = true;
				}
			}
			for(size_t j = 0; j < white.size() && !matched_white; j++) {
				if(white[j].match(val)) {
					matched_white = true;
				}
			}
		}
	}
	return(has_white ? matched_white : (has_black && any_val));
}

cRecordUserRestrFilter::cRecordUserRestrFilter(const char *filterJson, const sFieldMap &fieldMap)
 : fields(fieldMap), use_or(false) {
	if(!filterJson || !*filterJson) {
		return;
	}
	JsonItem jsonData;
	jsonData.parse(filterJson);
	if(fields.key_ip) {
		ip_rules.parse(jsonData.getValue(fields.key_ip));
	}
	if(fields.key_num) {
		num_rules.parse(jsonData.getValue(fields.key_num), true);
	}
	if(fields.key_domain) {
		dom_rules.parse(jsonData.getValue(fields.key_domain), false);
	}
	vlan_rules.parse(jsonData.getValue("vlan"), false);
	string orVal = jsonData.getValue("OR");
	use_or = !orVal.empty() && atoi(orVal.c_str()) != 0;
}

bool cRecordUserRestrFilter::collectStrings(const RecordArray *rec, const int fieldIdx[3], vector<string> *out) {
	bool anySet = false;
	for(unsigned i = 0; i < 3; i++) {
		if(fieldIdx[i] < 0) {
			continue;
		}
		const char *s = rec->fields[fieldIdx[i]].get_string();
		if(s && *s) {
			anySet = true;
			out->push_back(s);
		}
	}
	return(anySet);
}

string cRecordUserRestrFilter::stripPercentAndTrim(const string &src) {
	string out;
	out.reserve(src.size());
	for(size_t i = 0; i < src.size(); i++) {
		if(src[i] != '%') {
			out.push_back(src[i]);
		}
	}
	size_t start = 0;
	while(start < out.size() && (out[start] == ' ' || out[start] == '\t' || out[start] == '\n' || out[start] == '\r' || out[start] == '\0' || out[start] == '\v')) {
		++start;
	}
	size_t end = out.size();
	while(end > start && (out[end - 1] == ' ' || out[end - 1] == '\t' || out[end - 1] == '\n' || out[end - 1] == '\r' || out[end - 1] == '\0' || out[end - 1] == '\v')) {
		--end;
	}
	return(out.substr(start, end - start));
}

long long cRecordUserRestrFilter::parseNumvalInt(const char *s, size_t len) {
	string tmp(s, len);
	size_t start = 0;
	while(start < tmp.size() && (tmp[start] == ' ' || tmp[start] == '\t' || tmp[start] == '\n' || tmp[start] == '\r' || tmp[start] == '\v')) {
		++start;
	}
	return(start < tmp.size() ? strtoll(tmp.c_str() + start, NULL, 10) : 0);
}

bool cRecordUserRestrFilter::check(const RecordArray *rec) {
	unsigned countCond = 0;
	unsigned countCondOK = 0;
	if(ip_rules.enabled) {
		++countCond;
		if(ip_rules.match(rec, fields.ip)) {
			++countCondOK;
		}
	}
	if(num_rules.enabled) {
		++countCond;
		vector<string> vals;
		collectStrings(rec, fields.num, &vals);
		if(num_rules.match(vals)) {
			++countCondOK;
		}
	}
	if(dom_rules.enabled) {
		vector<string> vals;
		if(collectStrings(rec, fields.domain, &vals)) {
			++countCond;
			if(dom_rules.match(vals)) {
				++countCondOK;
			}
		}
	}
	if(vlan_rules.enabled && fields.vlan >= 0 && rec->fields[fields.vlan].isSet()) {
		++countCond;
		vector<string> vals(1, intToString(rec->fields[fields.vlan].get_int()));
		if(vlan_rules.match(vals)) {
			++countCondOK;
		}
	}
	if(countCond && (use_or ? !countCondOK : countCondOK < countCond)) {
		return(false);
	}
	return(true);
}

