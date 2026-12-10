#include "config.h"

#include "sql_db.h"
#include "sql_db_global.h"
#include "tools_tables_content.h"


void sDbString::setNextData() {
	const char *p = begin + offset;
	flags = length > 0 ? (*p - '0') : 0;
	if(length >= 2 && *(p + 1) == ':') {
		str = p + 2;
	} else {
		str = NULL;
		flags = (flags & SqlDb_row::_ift_null) ? SqlDb_row::_ift_null : 0;
	}
	cb_id = 0;
	ai_id = 0;
}

void sDbString::substCB(cSqlDbData *dbData, list<string> *cb_inserts, SqlDb *sqlDb) {
	if(!(flags & SqlDb_row::_ift_null) && str && (flags & SqlDb_row::_ift_base) >= SqlDb_row::_ift_cb_string) {
		string cb_insert;
		cb_id = dbData->getCbId((cSqlDbCodebook::eTypeCodebook)((flags & SqlDb_row::_ift_base) - SqlDb_row::_ift_cb_string), str, true, false,
					&cb_insert, sqlDb);
		if(!cb_insert.empty()) {
			cb_inserts->push_back(cb_insert);
		}
		//cout << "CB: " << flags << " / " << str << " / " << cb_id << endl;
	}
}

bool sDbString::substAI(cSqlDbData *dbData, u_int64_t *ai_id, const char *table_name, SqlDb *sqlDb) {
	if(flags == SqlDb_row::_ift_sql && str &&
	   !strcmp(str, MYSQL_MAIN_INSERT_ID.c_str())) {
		if(!*ai_id) {
			*ai_id = dbData->getAiId(table_name, NULL, sqlDb);
			if(!*ai_id) {
				return(false);
			}
		}
		this->ai_id = *ai_id;
		//cout << "AI: " << flags << " / " << str << " / " << *ai_id << endl;
	}
	return(true);
}

cDbStrings::cDbStrings(unsigned capacity, unsigned capacity_inc) {
	if(capacity) {
		strings = new FILE_LINE(0) sDbString[capacity];
		this->capacity = capacity;
		this->capacity_inc = capacity_inc ? capacity_inc : capacity;
	} else {
		strings = NULL;
		this->capacity = 0;
		this->capacity_inc = capacity_inc ? capacity_inc : 1;
	}
	size = 0;
	strings_map = NULL;
	zero_term_set = false;
}

cDbStrings::~cDbStrings() {
	if(strings_map) {
		delete strings_map;
	}
	if(strings) {
		delete [] strings;
	}
}

void cDbStrings::add(const char *begin, unsigned offset, unsigned length, bool needUnescape) {
	if(size == capacity) {
		sDbString *strings_new = new FILE_LINE(0) sDbString[capacity + capacity_inc];
		if(strings) {
			memcpy(strings_new, strings, size * sizeof(sDbString));
			delete [] strings;
		}
		strings = strings_new;
		capacity += capacity_inc;
	}
	if(needUnescape && length >= 3) {
		const char *_begin = begin + offset;
		for(unsigned i = 0; i + 2 < length; i++) {
			if(_begin[i] == '\\' && _begin[i + 1] == '"' && _begin[i + 2] == ',') {
				for(unsigned j = i; j < length - 1; j++) {
					((char*)_begin)[j] = _begin[j + 1];
				}
				--length;
			}
		}
	}
	strings[size].begin = begin;
	strings[size].offset = offset;
	strings[size].length = length;
	++size;
}

void cDbStrings::explodeCsv(const char *csv, bool header) {
	unsigned lengthCsv = strlen(csv);
	while(lengthCsv &&
	      (csv[lengthCsv - 1] == '\r' || csv[lengthCsv - 1] == '\n')) {
		--lengthCsv;
	}
	unsigned pos = 0;
	while(pos < lengthCsv) {
		bool is_string = csv[pos] == '"';
		const char *nextSep = strstr(csv + pos, is_string ? "\"," : ",");
		bool needUnescape = false;
		if(nextSep && is_string) {
			while(nextSep) {
				if(nextSep > csv && *(nextSep - 1) == '\\') {
					needUnescape = true;
				} else if(!header) {
					unsigned posNextSep = nextSep - csv;
					if((posNextSep + 2 < lengthCsv && 
					    *(nextSep + 2) == ('0' + SqlDb_row::_ift_null)) ||
					   (posNextSep + 4 < lengthCsv && 
					    *(nextSep + 2) == '"' && *(nextSep + 4) == ':' && *(nextSep + 3) >= '0' && *(nextSep + 3) < ('0' + SqlDb_row::_ift_null))) {
						break;
					}
				} else {
					break;
				}
				nextSep = strstr(nextSep + 1, is_string ? "\"," : ",");
			}
		}
		if(nextSep) {
			unsigned nextSepPos = nextSep - csv;
			if(is_string) {
				add(csv, pos + 1, nextSepPos > pos ? nextSepPos - pos - 1 : 0, needUnescape);
			} else {
				add(csv, pos, nextSepPos - pos);
			}
			pos = nextSepPos + (is_string ? 2 : 1);
		} else {
			if(is_string) {
				add(csv, pos + 1, lengthCsv >= pos + 2 ? lengthCsv - pos - 2 : 0, needUnescape);
			} else {
				add(csv, pos, lengthCsv - pos);
			}
			break;
		}
	}
}

void cDbStrings::setZeroTerm() {
	for(unsigned i = 0; i < size; i++) {
		strings[i].setZeroTerm();
	}
	zero_term_set = true;
}

void cDbStrings::setNextData() {
	for(unsigned i = 0; i < size; i++) {
		strings[i].setNextData();
	}
}

void cDbStrings::createMap(bool icase) {
	strings_map = new FILE_LINE(0) map<sDbString, unsigned>;
	for(unsigned i = 0; i < size; i++) {
		strings[i].setStr();
		strings[i].icase = icase;
		(*strings_map)[strings[i]] = i;
	}
	icase_map = icase;
}

void cDbStrings::print() {
	for(unsigned i = 0; i < size; i++) {
		if(zero_term_set) {
			cout << '|' << string(strings[i].begin + strings[i].offset, strings[i].length) << '|' << endl;
		} else {
			cout << '|' << (strings[i].begin + strings[i].offset) << '|' << endl;
		}
	}
}

void cDbStrings::substCB(cSqlDbData *dbData, list<string> *cb_inserts, SqlDb *sqlDb) {
	for(unsigned i = 0; i < size; i++) {
		strings[i].substCB(dbData, cb_inserts, sqlDb);
	}
}

bool cDbStrings::substAI(cSqlDbData *dbData, u_int64_t *ai_id, const char *table_name, SqlDb *sqlDb) {
	for(unsigned i = 0; i < size; i++) {
		if(!strings[i].substAI(dbData, ai_id, table_name, sqlDb)) {
			return(false);
		}
	}
	return(true);
}

string cDbStrings::implodeInsertColumns() {
	string separator = ",";
	string border = "`";
	string rslt;
	unsigned counter = 0;
	for(size_t i = 0; i < size; i++) {
		if(!strings[i].begin) {
			continue;
		}
		if(counter) { rslt += separator; }
		rslt += border + (strings[i].begin + strings[i].offset) + border;
		++counter;
	}
	return(rslt);
}

string cDbStrings::implodeInsertValues(const char *table, cDbStrings *header, SqlDb *sqlDb) {
	string separator = ",";
	string string_border = "'";
	string rslt = "( ";
	unsigned counter = 0;
	for(size_t i = 0; i < size; i++) {
		if(!strings[i].begin) {
			continue;
		}
		if(counter) { rslt += separator; }
		if(strings[i].flags & SqlDb_row::_ift_null) {
			rslt += "NULL";
		} else {
			switch(strings[i].flags & SqlDb_row::_ift_base) {
			case SqlDb_row::_ift_string: {
				#ifdef CLOUD_ROUTER_CLIENT
				extern bool opt_mysql_latin1_utf_bytes;
				extern cUtfConverter utfConverter;
				if(opt_mysql_latin1_utf_bytes && header && i < header->size &&
				   !utfConverter.is_ascii(strings[i].str) &&
				   SqlDb::getColumnCharset(table, header->strings[i].getStr()) == "latin1") {
					string content = utfConverter.get_max_mb(strings[i].str) < 0 ?
							 utfConverter.replace_exceeding_utf8_mb(strings[i].str, 4) :
							 string(strings[i].str);
					int content_max_mb = utfConverter.get_max_mb(content.c_str());
					if(content_max_mb >= 1 && content_max_mb <= mysqlCharsetMaxMb()) {
						rslt += "UNHEX(HEX('" + content + "'))";
					} else {
						string content_raw = sqlUnescapeString(content);
						rslt += "UNHEX('" + hexencode((unsigned char*)content_raw.c_str(), content_raw.length()) + "')";
					}
				} else
				#endif
				{
					rslt += string_border + strings[i].str + string_border;
				}
				break;
				}
			case SqlDb_row::_ift_int:
			case SqlDb_row::_ift_int_u:
			case SqlDb_row::_ift_double:
				rslt += strings[i].str;
				break;
			case SqlDb_row::_ift_ip:
				if(VM_IPV6 && header && i < header->size &&
				   #ifdef CLOUD_ROUTER_CLIENT
				   (sqlDb ? sqlDb->isIPv6Column(table, header->strings[i].getStr()) : SqlDb::_isIPv6Column(table, header->strings[i].getStr()))
				   #else
				   (sqlDb && sqlDb->isIPv6Column(table, header->strings[i].getStr()))
				   #endif
				  ) {
					rslt += string("inet6_aton('") + strings[i].str + "')";
				} else {
					rslt += intToString(str_2_vmIP(strings[i].str).getIPv4());
				}
				break;
			case SqlDb_row::_ift_calldate:
				rslt += string_border + sqlEscapeString(sqlDateTimeString_us2ms(atoll(strings[i].str))) + string_border;
				break;
			case SqlDb_row::_ift_sql:
				if(strings[i].ai_id) {
					rslt += intToString(strings[i].ai_id);
				} else {
					rslt += strings[i].str;
				}
				break;
			default:
				if((strings[i].flags & SqlDb_row::_ift_base) >= SqlDb_row::_ift_cb_string && strings[i].cb_id) {
					rslt += intToString(strings[i].cb_id);
				} else {
					rslt += "NULL";
				}
			}
		}
		++counter;
	}
	rslt += " )";
	return(rslt);
}

cDbTableContent::cDbTableContent(const char *table_name) {
	this->table_name = table_name;
}

cDbTableContent::~cDbTableContent() {
	header.destroy();
	for(vector<sRow>::iterator iter = rows.begin(); iter != rows.end(); iter++) {
		iter->destroy();
	}
	clearColumnValues();
}

void cDbTableContent::addHeader(const char *source) {
	header.destroy();
	char *content = new FILE_LINE(0) char[strlen(source) + 1];
	strcpy(content, source);
	header.content = content;
	header.items = new FILE_LINE(0) cDbStrings(100);
	header.items->explodeCsv(content, true);
	header.items->setZeroTerm();
	header.items->createMap(true);
}

void cDbTableContent::addRow(const char *source) {
	char *content = new FILE_LINE(0) char[strlen(source) + 1];
	strcpy(content, source);
	sRow row;
	row.content = content;
	row.items = new FILE_LINE(0) cDbStrings(100);
	row.items->explodeCsv(content);
	row.items->setZeroTerm();
	row.items->setNextData();
	rows.push_back(row);
}

void cDbTableContent::substCB(class cSqlDbData *dbData, list<string> *cb_inserts, SqlDb *sqlDb) {
	for(vector<sRow>::iterator iter = rows.begin(); iter != rows.end(); iter++) {
		iter->items->substCB(dbData, cb_inserts, sqlDb);
	}
}

bool cDbTableContent::substAI(class cSqlDbData *dbData, u_int64_t *ai_id, SqlDb *sqlDb) {
	//cout << "TABLE: " << table_name << endl;
	for(vector<sRow>::iterator iter = rows.begin(); iter != rows.end(); iter++) {
		if(!iter->items->substAI(dbData, ai_id, table_name.c_str(), sqlDb)) {
			return(false);
		}
	}
	return(true);
}

string cDbTableContent::insertQuery(SqlDb *sqlDb) {
	if(!header.items || rows.empty()) {
		return("");
	}
	string insert_str = "INSERT INTO " + table_name + " ( ";
	insert_str += header.items->implodeInsertColumns();
	insert_str += " ) VALUES ";
	unsigned counter = 0;
	for(vector<sRow>::iterator iter = rows.begin(); iter != rows.end(); iter++) {
		if(counter) {
			insert_str += ",";
		}
		insert_str += iter->items->implodeInsertValues(table_name.c_str(), header.items, sqlDb);
		++counter;
	}
	return(insert_str);
}

cDbTableContent::sColumnValues *cDbTableContent::getColumnValues_slow(int columnIndex, eColumnValues type) {
	if(columnIndex < 0) {
		return(NULL);
	}
	if((int)values_cache.size() <= columnIndex) {
		values_cache.resize(columnIndex + 1, NULL);
	}
	sColumnValues *values = values_cache[columnIndex];
	if(!values) {
		values = new FILE_LINE(0) sColumnValues(rows.size());
		values_cache[columnIndex] = values;
		values_filled.push_back(columnIndex);
	}
	if((type == _cv_int && values->int_set) ||
	   (type == _cv_float && values->float_set) ||
	   (type == _cv_ip && values->ip_set) ||
	   (type == _cv_str && values->str_set)) {
		return(values);
	}
	for(unsigned i = 0; i < rows.size(); i++) {
		bool absent = columnIndex >= (int)rows[i].items->size;
		values->setValue(absent ? NULL : rows[i].items->strings[columnIndex].str,
				 absent ? true : (rows[i].items->strings[columnIndex].flags & SqlDb_row::_ift_null) != 0,
				 type);
	}
	values->null_set = true;
	switch(type) {
	case _cv_int:
		values->int_set = true;
		break;
	case _cv_float:
		values->float_set = true;
		break;
	case _cv_ip:
		values->ip_set = true;
		break;
	case _cv_str:
		values->str_set = true;
		break;
	}
	return(values);
}

void cDbTableContent::clearColumnValues() {
	for(unsigned i = 0; i < values_filled.size(); i++) {
		delete values_cache[values_filled[i]];
		values_cache[values_filled[i]] = NULL;
	}
	values_filled.clear();
}

cDbTablesContent::cDbTablesContent() {
	slots_used = cdr_column_slots_used < CDR_COLUMN_SLOTS ? cdr_column_slots_used : CDR_COLUMN_SLOTS;
	memset(slots, 0, slots_used * sizeof(sColumnSlot));
}

cDbTablesContent::~cDbTablesContent() {
	for(vector<cDbTableContent*>::iterator iter = tables.begin(); iter != tables.end(); iter++) {
		delete *iter;
	}
}

cDbTableContent::sColumnValues *cDbTablesContent::getColumnValues(unsigned table_enum, const char *column, cDbTableContent::eColumnValues type, int *columnIndex) {
	map<unsigned, cDbTableContent*>::iterator iter = tables_enum_map.find(table_enum);
	if(iter == tables_enum_map.end() || !iter->second->header.items) {
		if(columnIndex) {
			*columnIndex = -2;
		}
		return(NULL);
	}
	int _columnIndex = iter->second->header.items->findIndex(column);
	if(columnIndex) {
		*columnIndex = _columnIndex;
	}
	return(iter->second->getColumnValues(_columnIndex, type));
}

cDbTableContent::sColumnValues *cDbTablesContent::getColumnValues_slot_slow(unsigned slot, unsigned table_enum, const char *column, cDbTableContent::eColumnValues type, int *columnIndex) {
	if(slot >= slots_used) {
		if(slot >= CDR_COLUMN_SLOTS) {
			return(getColumnValues(table_enum, column, type, columnIndex));
		}
		unsigned slots_used_new = cdr_column_slots_used > slot + 1 ? cdr_column_slots_used : slot + 1;
		if(slots_used_new > CDR_COLUMN_SLOTS) {
			slots_used_new = CDR_COLUMN_SLOTS;
		}
		memset(slots + slots_used, 0, (slots_used_new - slots_used) * sizeof(sColumnSlot));
		slots_used = slots_used_new;
	}
	sColumnSlot *columnSlot = &slots[slot];
	columnSlot->table = NULL;
	columnSlot->columnIndex = -2;
	map<unsigned, cDbTableContent*>::iterator iter = tables_enum_map.find(table_enum);
	if(iter != tables_enum_map.end() && iter->second->header.items) {
		columnSlot->table = iter->second;
		columnSlot->columnIndex = iter->second->header.items->findIndex(column);
	}
	columnSlot->resolved = true;
	if(columnIndex) {
		*columnIndex = columnSlot->columnIndex;
	}
	return(columnSlot->table ? columnSlot->table->getColumnValues(columnSlot->columnIndex, type) : NULL);
}

void cDbTablesContent::addCsvRow(const char *source) {
	bool header = false;
	bool row = false;
	string table;
	if(!strncmp(source, "csv_header:", 11)) {
		header = true;
		source += 11;
	} else if(!strncmp(source, "csv_row:", 8)) {
		row = true;
		source += 8;
	}
	if(row || header) {
		const char *tableEndSeparator = strchr(source, ':');
		if(tableEndSeparator) {
			table = string(source, tableEndSeparator - source);
			source = tableEndSeparator + 1;
			cDbTableContent *tableContent;
			map<string, cDbTableContent*>::iterator iter = tables_map.find(table);
			if(iter != tables_map.end()) {
				tableContent = iter->second;
			} else {
				tableContent = new FILE_LINE(0) cDbTableContent(table.c_str());
				tables.push_back(tableContent);
				tables_map[table] = tableContent;
				unsigned table_enum = getDbTableEnumIndex(&table);
				if(table_enum) {
					tables_enum_map[table_enum] = tableContent;
				}
			}
			if(header) {
				tableContent->addHeader(source);
			} else if(row) {
				tableContent->addRow(source);
			}
		}
	}
}

void cDbTablesContent::substCB(class cSqlDbData *dbData, list<string> *cb_inserts, SqlDb *sqlDb) {
	for(vector<cDbTableContent*>::iterator iter = tables.begin(); iter != tables.end(); iter++) {
		(*iter)->substCB(dbData, cb_inserts, sqlDb);
	}
}

bool cDbTablesContent::substAI(class cSqlDbData *dbData, u_int64_t *ai_id, SqlDb *sqlDb) {
	for(vector<cDbTableContent*>::iterator iter = tables.begin(); iter != tables.end(); iter++) {
		if(!(*iter)->substAI(dbData, ai_id, sqlDb)) {
			return(false);
		}
	}
	return(true);
}

string cDbTablesContent::getMainTable() {
	if(tables.size()) {
		return(tables[0]->table_name);
	}
	return("");
}

void cDbTablesContent::insertQuery(list<string> *dst, SqlDb *sqlDb) {
	for(vector<cDbTableContent*>::iterator iter = tables.begin(); iter != tables.end(); iter++) {
		string q = (*iter)->insertQuery(sqlDb);
		if(!q.empty()) {
			dst->push_back(q);
		}
	}
}

sDbString *cDbTablesContent::findColumn(const char *table, const char *column, unsigned rowIndex, int *columnIndex) {
	map<string, cDbTableContent*>::iterator iter = tables_map.find(table);
	if(iter != tables_map.end() && iter->second->header.items && rowIndex < iter->second->rows.size()) {
		int _columnIndex = iter->second->header.items->findIndex(column);
		if(columnIndex) {
			*columnIndex = _columnIndex;
		}
		if(_columnIndex >= 0 && _columnIndex < (int)iter->second->rows[rowIndex].items->size) {
			return(&iter->second->rows[rowIndex].items->strings[_columnIndex]);
		}
	} else {
		if(columnIndex) {
			*columnIndex = -2;
		}
	}
	return(NULL);
}

sDbString *cDbTablesContent::findColumn(unsigned table_enum, const char *column, unsigned rowIndex, int *columnIndex) {
	map<unsigned, cDbTableContent*>::iterator iter = tables_enum_map.find(table_enum);
	if(iter != tables_enum_map.end() && iter->second->header.items && rowIndex < iter->second->rows.size()) {
		int _columnIndex = iter->second->header.items->findIndex(column);
		if(columnIndex) {
			*columnIndex = _columnIndex;
		}
		if(_columnIndex >= 0 && _columnIndex < (int)iter->second->rows[rowIndex].items->size) {
			return(&iter->second->rows[rowIndex].items->strings[_columnIndex]);
		}
	} else {
		if(columnIndex) {
			*columnIndex = -2;
		}
	}
	return(NULL);
}

int cDbTablesContent::getCountRows(const char *table) {
	map<string, cDbTableContent*>::iterator iter = tables_map.find(table);
	if(iter != tables_map.end()) {
		return(iter->second->rows.size());
	}
	return(-1);
}

int cDbTablesContent::getCountRows(unsigned table_enum) {
	map<unsigned, cDbTableContent*>::iterator iter = tables_enum_map.find(table_enum);
	if(iter != tables_enum_map.end()) {
		return(iter->second->rows.size());
	}
	return(-1);
}

bool cDbTablesContent::existsColumn(unsigned table_enum, const char *column, unsigned rowIndex) {
	map<unsigned, cDbTableContent*>::iterator iter = tables_enum_map.find(table_enum);
	if(iter != tables_enum_map.end() && iter->second->header.items && rowIndex < iter->second->rows.size()) {
		int _columnIndex = iter->second->header.items->findIndex(column);
		if(_columnIndex >= 0 && _columnIndex < (int)iter->second->rows[rowIndex].items->size) {
			return(true);
		}
	}
	return(false);
}

const char *cDbTablesContent::getValue_str(unsigned table_enum, const char *column, bool *null, unsigned rowIndex, int *columnIndex) {
	map<unsigned, cDbTableContent*>::iterator iter = tables_enum_map.find(table_enum);
	if(iter != tables_enum_map.end() && iter->second->header.items && rowIndex < iter->second->rows.size()) {
		int _columnIndex = iter->second->header.items->findIndex(column);
		if(columnIndex) {
			*columnIndex = _columnIndex;
		}
		if(_columnIndex >= 0 && _columnIndex < (int)iter->second->rows[rowIndex].items->size) {
			if(null) {
				*null = iter->second->rows[rowIndex].items->strings[_columnIndex].flags & SqlDb_row::_ift_null;
			}
			return(iter->second->rows[rowIndex].items->strings[_columnIndex].str);
		} else {
			if(null) {
				*null = true;
			}
		}
	} else {
		if(null) {
			*null = true;
		}
		if(columnIndex) {
			*columnIndex = -2;
		}
	}
	return(NULL);
}

double cDbTablesContent::getMinMaxValue(unsigned table_enum, const char *columns[], bool min, bool onlyNotZero, bool *null) {
	double rslt = nan("0");
	if(null) {
		*null = true;
	}
	for(unsigned i = 0; columns[i]; i++) {
		double v;
		bool v_null;
		v = getValue_float(table_enum, columns[i], false, &v_null);
		if(!v_null &&
		   (!onlyNotZero || v != 0) &&
		   (isnan(rslt) ||
		    (min ? v < rslt : v > rslt))) {
			rslt = v;
			if(null) {
				*null = false;
			}
		}
	}
	return(rslt);
}

double cDbTablesContent::getAvgValue(unsigned table_enum, const char *columns[], bool nullIfAnyNull, bool onlyNotZero, bool *null) {
	double sum = 0;
	unsigned count = 0;
	for(unsigned i = 0; columns[i]; i++) {
		double v;
		bool v_null;
		v = getValue_float(table_enum, columns[i], false, &v_null);
		if(v_null || (onlyNotZero && v == 0)) {
			if(nullIfAnyNull) {
				if(null) {
					*null = true;
				}
				return(nan("0"));
			}
		} else {
			sum += v;
			count++;
		}
	}
	if(null) {
		*null = !count;
	}
	return(count ? sum / count : nan("0"));
}

void cDbTablesContent::removeColumn(unsigned table_enum, const char *column) {
	map<unsigned, cDbTableContent*>::iterator iter = tables_enum_map.find(table_enum);
	if(iter != tables_enum_map.end() && iter->second->header.items) {
		int columnIndex = iter->second->header.items->findIndex(column);
		if(columnIndex >= 0 && columnIndex < (int)iter->second->header.items->size) {
			iter->second->header.items->strings[columnIndex].begin = NULL;
			for(unsigned i = 0; i < iter->second->rows.size(); i++) {
				if(columnIndex < (int)iter->second->rows[i].items->size) {
					iter->second->rows[i].items->strings[columnIndex].begin = NULL;
				}
			}
			iter->second->clearColumnValues();
		}
	}
}

void cDbTablesContent::removeColumn(unsigned table_enum, unsigned columnIndex) {
	map<unsigned, cDbTableContent*>::iterator iter = tables_enum_map.find(table_enum);
	if(iter != tables_enum_map.end() && iter->second->header.items && columnIndex < iter->second->header.items->size) {
		iter->second->header.items->strings[columnIndex].begin = NULL;
		for(unsigned i = 0; i < iter->second->rows.size(); i++) {
			if(columnIndex < iter->second->rows[i].items->size) {
				iter->second->rows[i].items->strings[columnIndex].begin = NULL;
			}
		}
		iter->second->clearColumnValues();
	}
}


int getDbTableEnumIndex(string *table) {
	if(!strcasecmp(table->c_str(), "cdr")) {
		return(_t_cdr);
	} else if(!strncasecmp(table->c_str(), "cdr_next", 8)) {
		if(table->length() > 8 && (*table)[8] == '_') {
			int ch_index = atoi(table->c_str() + 9);
			if(ch_index > 0 && ch_index <= CDR_NEXT_MAX) {
				return(_t_cdr_next + ch_index);
			}
		} else if(table->length() == 8) {
			return(_t_cdr_next);
		}
	}
	return(!strcasecmp(table->c_str(), "cdr_country_code") ? _t_cdr_country_code :
	       !strcasecmp(table->c_str(), "cdr_proxy") ? _t_cdr_proxy :
	       !strcasecmp(table->c_str(), "cdr_sipresp") ? _t_cdr_sipresp :
	       !strcasecmp(table->c_str(), "cdr_siphistory") ? _t_cdr_siphistory :
	       !strcasecmp(table->c_str(), "cdr_rtp") ? _t_cdr_rtp :
	       !strcasecmp(table->c_str(), "cdr_sdp") ? _t_cdr_sdp :
	       !strcasecmp(table->c_str(), "cdr_text_data") ? _t_cdr_text_data :
	       !strcasecmp(table->c_str(), "cdr_conference") ? _t_cdr_conference :
	       !strcasecmp(table->c_str(), "cdr_dtmf") ? _t_cdr_dtmf : 0);
}
