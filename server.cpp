#include <mysqld_error.h>
#include <sys/stat.h>

#include "voipmonitor.h"

#include "server.h"
#include "sql_db.h"
#include "pcap_queue.h"
#include "manager.h"
#include "tools.h"


extern int opt_id_sensor;
extern Calltable *calltable;

sSnifferServerOptions snifferServerOptions;
sSnifferServerClientOptions snifferServerClientOptions;
sSnifferServerGuiTasks snifferServerGuiTasks;
sSnifferServerServices *snifferServerServices;
cSnifferServer *snifferServer;

extern int opt_server_log_suppress;

static bool opt_enable_responses_sender;


sSnifferServerVerbose SS_VERBOSE() {
	sSnifferServerVerbose v;
	return(v);
}


sSnifferServerGuiTasks::sSnifferServerGuiTasks() {
	_sync_lock = 0;
}

void sSnifferServerGuiTasks::add(sSnifferServerGuiTask *task) {
	lock();
	tasks[task->id] = *task;
	unlock();
}

void sSnifferServerGuiTasks::remove(sSnifferServerGuiTask *task) {
	remove(task->id);
}

void sSnifferServerGuiTasks::remove(string id) {
	lock();
	map<string, sSnifferServerGuiTask>::iterator iter = tasks.find(id);
	if(iter != tasks.end()) {
		tasks.erase(iter);
	}
	unlock();
}

sSnifferServerGuiTask sSnifferServerGuiTasks::getTask(string id) {
	sSnifferServerGuiTask task;
	lock();
	map<string, sSnifferServerGuiTask>::iterator iter = tasks.find(id);
	if(iter != tasks.end()) {
		task = iter->second;
	}
	unlock();
	return(task);
}

cSnifferServerConnection *sSnifferServerGuiTasks::getGuiConnection(string id) {
	return(getTask(id).gui_connection);
}

int32_t sSnifferServerGuiTasks::getSensorId(string id) {
	return(getTask(id).sensor_id);
}

sSnifferServerGuiTask::eTaskState sSnifferServerGuiTasks::getTaskState(string id) {
	sSnifferServerGuiTask task = getTask(id);
	return(task.id.empty() ? sSnifferServerGuiTask::_na : task.state);
}

void sSnifferServerGuiTasks::setTaskState(string id, sSnifferServerGuiTask::eTaskState state) {
	lock();
	map<string, sSnifferServerGuiTask>::iterator iter = tasks.find(id);
	if(iter != tasks.end()) {
		iter->second.state = state;
	}
	unlock();
}


sSnifferServerServices::sSnifferServerServices() {
	_sync_lock = 0;
	remote_chart_server = 0;
	_sync_rchs = 0;
	extern int opt_charts_cache_remote_queue_limit;
	rchs_query_queue_max_size = opt_charts_cache_remote_queue_limit;
}

void sSnifferServerServices::add(sSnifferServerService *service) {
	lock();
	string id = getIdService(service->sensor_id, service->sensor_string.c_str());
	map<string, sSnifferServerService>::iterator iter = services.find(id);
	if(iter != services.end()) {
		iter->second.service_connection->setOrphan();
		iter->second.service_connection->doTerminate();
	}
	services[id] = *service;
	if(service->remote_chart_server) {
		__SYNC_INC(remote_chart_server);
	}
	unlock();
}

void sSnifferServerServices::remove(sSnifferServerService *service) {
	lock();
	string id = getIdService(service->sensor_id, service->sensor_string.c_str());
	map<string, sSnifferServerService>::iterator iter = services.find(id);
	if(iter != services.end()) {
		if(iter->second.remote_chart_server) {
			__SYNC_DEC(remote_chart_server);
		}
		services.erase(iter);
	}
	unlock();
}

string sSnifferServerServices::getIdService(int32_t sensor_id, const char *sensor_string) {
	return(intToString(sensor_id) + 
	       (sensor_string && *sensor_string ? string("/") + sensor_string : ""));
}

bool sSnifferServerServices::existsService(int32_t sensor_id, const char *sensor_string) {
	lock();
	string id = getIdService(sensor_id, sensor_string);
	map<string, sSnifferServerService>::iterator iter = services.find(id);
	bool exists = iter != services.end();
	unlock();
	return(exists);
}

sSnifferServerService sSnifferServerServices::getService(int32_t sensor_id, const char *sensor_string) {
	sSnifferServerService service;
	lock();
	string id = getIdService(sensor_id, sensor_string);
	map<string, sSnifferServerService>::iterator iter = services.find(id);
	if(iter != services.end()) {
		service = iter->second;
	}
	unlock();
	return(service);
}

void sSnifferServerServices::stopServiceBySensorId(int32_t sensor_id) {
	lock();
	for(map<string, sSnifferServerService>::iterator iter = services.begin(); iter != services.end(); iter++) {
		if(iter->second.sensor_id == sensor_id) {
			iter->second.service_connection->doStop();
			break;
		}
	}
	unlock();
}

cSnifferServerConnection *sSnifferServerServices::getServiceConnection(int32_t sensor_id, const char *sensor_string) {
	return(getService(sensor_id, sensor_string).service_connection);
}

bool sSnifferServerServices::getAesKeys(int32_t sensor_id, const char *sensor_string, string *ckey, string *ivec) {
	sSnifferServerService service = getService(sensor_id, sensor_string);
	if(!service.aes_ckey.empty() && !service.aes_ivec.empty()) {
		*ckey = service.aes_ckey;
		*ivec = service.aes_ivec;
		return(true);
	} else {
		return(false);
	}
}

string sSnifferServerServices::listJsonServices() {
	JsonExport expServices;
	lock();
	expServices.add("count", services.size());
	JsonExport *expAr = NULL;
	if(services.size()) {
		expAr = expServices.addArray("services");
	}
	for(map<string, sSnifferServerService>::iterator iter = services.begin(); iter != services.end(); iter++) {
		sSnifferServerService *service = &(iter->second);
		JsonExport *expSer = expAr->addObject(NULL);
		expSer->add("ip", service->connect_ip.getString());
		expSer->add("port", service->connect_port);
		expSer->add("sensor_id", service->sensor_id);
		if(!service->sensor_name.empty()) {
			expSer->add("sensor_name", service->sensor_name);
		}
		if(!service->sensor_string.empty()) {
			expSer->add("sensor_string", service->sensor_string);
		}
	}
	unlock();
	return(expServices.getJson());
}

bool sSnifferServerServices::add_rchs_query(const char *query, bool checkMaxSize) {
	if(checkMaxSize && rchs_query_queue.size() >= rchs_query_queue_max_size) {
		return(false);
	}
	bool rslt;
	string *query_string = new FILE_LINE(0) string(query);
	lock_rchs();
	if(checkMaxSize && rchs_query_queue.size() >= rchs_query_queue_max_size) {
		rslt = false;
	} else {
		rchs_query_queue.push(query_string);
		rslt = true;
	}
	unlock_rchs();
	if(!rslt) {
		delete query_string;
	}
	return(rslt);
}

bool sSnifferServerServices::add_rchs_query(string *query, bool checkMaxSize) {
	bool rslt;
	lock_rchs();
	if(checkMaxSize && rchs_query_queue.size() >= rchs_query_queue_max_size) {
		rslt = false;
	} else {
		rchs_query_queue.push(query);
		rslt = true;
	}
	unlock_rchs();
	return(rslt);
}

string *sSnifferServerServices::get_rchs_query() {
	string *query_string = NULL;
	if(rchs_query_queue.size()) {
		lock_rchs();
		if(rchs_query_queue.size()) {
			query_string = rchs_query_queue.front();
			if(query_string) {
				rchs_query_queue.pop();
			}
		}
		unlock_rchs();
	}
	return(query_string);
}


cSnifferSharedRsaKey::cSnifferSharedRsaKey() {
	_sync_lock = 0;
	last_rotation_s = 0;
	rotating = false;
	stopped = false;
	active_callers = 0;
}

cSnifferSharedRsaKey::~cSnifferSharedRsaKey() {
	lock();
	stopped = true;
	while(active_callers > 0) {
		unlock();
		USLEEP(1000);
		lock();
	}
	current_key.clear();
	unlock();
}

void cSnifferSharedRsaKey::stop() {
	lock();
	stopped = true;
	unlock();
}

bool cSnifferSharedRsaKey::tryEnter() {
	lock();
	if(stopped) {
		unlock();
		return(false);
	}
	++active_callers;
	unlock();
	return(true);
}

void cSnifferSharedRsaKey::assignToEntered(cSocketBlock *sock, unsigned keylen, int rotation_s) {
	bool do_generate = false;
	lock();
	while(!stopped && !current_key.isSetKeys() && rotating) {
		unlock();
		USLEEP(1000);
		lock();
	}
	if(!stopped) {
		u_int64_t now_s = getTimeS_rdtsc();
		if(current_key.isSetKeys()) {
			if(now_s + 5 < last_rotation_s) {
				last_rotation_s = now_s;
			}
			if(!rotating && now_s >= last_rotation_s && (now_s - last_rotation_s) >= (u_int64_t)rotation_s) {
				rotating = true;
				do_generate = true;
			} else {
				sock->set_rsa_keys(current_key);
			}
		} else if(!rotating) {
			rotating = true;
			do_generate = true;
		}
	}
	if(!do_generate) {
		--active_callers;
		unlock();
		return;
	}
	unlock();

	cRsa new_key;
	new_key.generate_keys(keylen);

	lock();
	if(!stopped) {
		if(new_key.isSetKeys()) {
			current_key = new_key;
			last_rotation_s = getTimeS_rdtsc();
		}
		if(current_key.isSetKeys()) {
			sock->set_rsa_keys(current_key);
		}
	}
	rotating = false;
	--active_callers;
	unlock();
}


static volatile int sniffer_server_connection_threads_sync = 0;

void cSnifferServer::lock_connection_threads() {
	__SYNC_LOCK(sniffer_server_connection_threads_sync);
}

void cSnifferServer::unlock_connection_threads() {
	__SYNC_UNLOCK(sniffer_server_connection_threads_sync);
}

cSnifferServer::cSnifferServer() {
	sqlStore = NULL;
	terminate = false;
	active_server_ops = 0;
	for(int i = 0; i < 2; i++) {
		sql_queue_size_size[i] = 0;
		sql_queue_size_time_ms[i] = 0;
	}
}

cSnifferServer::~cSnifferServer() {
	terminate = true;
	listen_stop_all();
	shared_rsa_key_2048.stop();
	shared_rsa_key_4096.stop();
	terminateSocketInConnectionThreads();
	unsigned counter = 0;
	unsigned max_wait = is_terminating() >= 2 ? 20 : 100;
	while(existConnectionThread() && counter < max_wait) {
		USLEEP(100000);
		++counter;
	}
	lock_connection_threads();
	size_t remaining = connection_threads.size();
	for(map<cSnifferServerConnection*, bool>::iterator iter = connection_threads.begin(); iter != connection_threads.end(); iter++) {
		iter->first->doTerminate();
		iter->first->setTerminateSocket();
		iter->first->server = NULL;
	}
	connection_threads.clear();
	unlock_connection_threads();
	while(true) {
		lock_connection_threads();
		unsigned ops = active_server_ops;
		unlock_connection_threads();
		if(ops == 0) {
			break;
		}
		USLEEP(1000);
	}
	if(remaining) {
		syslog(LOG_WARNING, "cSnifferServer: %zu connection thread(s) still active on shutdown", remaining);
	}
}

void cSnifferServer::setSqlStore(MySqlStore *sqlStore) {
	this->sqlStore = sqlStore;
}

void cSnifferServer::sql_query_lock(const char *query_str, int id_main, int id_2) {
	sqlStore->query_lock(query_str, id_main, id_2);
}

void cSnifferServer::sql_query_lock(list<string> *query_str, int id_main, int id_2) {
	sqlStore->query_lock(query_str, id_main, id_2);
}

int cSnifferServer::findMinStoreId2(int id_main) {
	return(sqlStore->findMinId2(id_main, false));
}

unsigned int cSnifferServer::sql_queue_size(bool redirect) {
	while(!sqlStore) {
		if(is_terminating() || terminate) {
			return(0);
		}
		USLEEP(1000);
	}
	u_int64_t act_time_ms = getTimeMS_rdtsc();
	int size_index = redirect ? 1 : 0;
	if(act_time_ms > sql_queue_size_time_ms[size_index] + 200) {
		sql_queue_size_size[size_index] = redirect ?
						   sqlStore->getAllRedirectSize(false) :
						   sqlStore->getAllSize(false) + 
						   (calltable ? calltable->calls_charts_cache_queue.size() : 0);
		sql_queue_size_time_ms[size_index] = act_time_ms;
	}
	return(sql_queue_size_size[size_index]);
}
 
void cSnifferServer::createConnection(cSocket *socket) {
	if(is_terminating() || terminate) {
		if(socket) {
			socket->close();
			delete socket;
		}
		return;
	}
	cSnifferServerConnection *connection = new FILE_LINE(0) cSnifferServerConnection(socket, this);
	registerConnectionThread(connection);
	if(!connection->connection_start()) {
		delete connection;
	}
}

void cSnifferServer::registerConnectionThread(class cSnifferServerConnection *connectionThread) {
	lock_connection_threads();
	connection_threads[connectionThread] = true;
	unlock_connection_threads();
}

void cSnifferServer::unregisterConnection(class cSnifferServerConnection *connectionThread) {
	lock_connection_threads();
	if(connectionThread->server) {
		connectionThread->server->connection_threads.erase(connectionThread);
		connectionThread->server = NULL;
	}
	unlock_connection_threads();
}

bool cSnifferServer::existConnectionThread() {
	bool exists = false;
	lock_connection_threads();
	if(connection_threads.size() > 0) {
		exists = true;
	}
	unlock_connection_threads();
	return(exists);
}

void cSnifferServer::terminateSocketInConnectionThreads() {
	lock_connection_threads();
	for(map<cSnifferServerConnection*, bool>::iterator iter = connection_threads.begin(); iter != connection_threads.end(); iter++) {
		iter->first->doTerminate();
		iter->first->setTerminateSocket();
	}
	unlock_connection_threads();
}

cSnifferServer *cSnifferServer::acquireServer(class cSnifferServerConnection *connection) {
	cSnifferServer *srv = NULL;
	lock_connection_threads();
	if(connection->server && !connection->server->terminate) {
		srv = connection->server;
		++srv->active_server_ops;
	}
	unlock_connection_threads();
	return(srv);
}

void cSnifferServer::releaseServer(cSnifferServer *server) {
	if(!server) {
		return;
	}
	lock_connection_threads();
	if(server->active_server_ops > 0) {
		--server->active_server_ops;
	}
	unlock_connection_threads();
}

void cSnifferServer::assignRsaKey(class cSnifferServerConnection *connection, cSocketBlock *sock, unsigned keylen) {
	int rotation_s = snifferServerOptions.rsa_key_rotation_s;
	if(rotation_s <= 0 || (keylen != 2048 && keylen != 4096)) {
		if(!connection->isServerTerminate()) {
			sock->generate_rsa_keys(keylen);
		}
		return;
	}
	cSnifferSharedRsaKey *shared_key = NULL;
	lock_connection_threads();
	if(connection->server && !connection->server->terminate) {
		cSnifferSharedRsaKey *cand = (keylen == 4096) ? &connection->server->shared_rsa_key_4096 : &connection->server->shared_rsa_key_2048;
		if(cand->tryEnter()) {
			shared_key = cand;
		}
	}
	unlock_connection_threads();
	if(shared_key) {
		shared_key->assignToEntered(sock, keylen, rotation_s);
	}
}


cSnifferServerConnection::cSnifferServerConnection(cSocket *socket, cSnifferServer *server) 
 : cServerConnection(socket) {
	thread = 0;
	_sync_tasks = 0;
	stop = false;
	terminate = false;
	orphan = false;
	typeConnection = _tc_na;
	pb_id_sensor = 0;
	this->server = server;
}

cSnifferServerConnection::~cSnifferServerConnection() {
	cSnifferServer::unregisterConnection(this);
	if(!opt_server_log_suppress) {
		syslog(LOG_NOTICE, "close connection from %s:%i, socket: %i, type connection: %s",
		       socket->getIP().c_str(), socket->getPort(), socket->getHandle(),
		       getTypeConnectionStr().c_str());
	}
}

void cSnifferServerConnection::connection_process() {
	JsonItem jsonData;
	u_char *remainder = NULL;
	size_t remainder_length = 0;
	size_t bufferLength = 10 * 1024;
	u_char *buffer = new FILE_LINE(0) u_char[bufferLength];
	bool rsltRead = true;
	SimpleBuffer readBuffer;
	size_t readLength = bufferLength;
	int endPos = -1;
	while(!isServerTerminate() &&
	      (rsltRead = socket->read(buffer, &readLength))) {
		if(readLength) {
			readBuffer.add(buffer, readLength);
			if(cManagerAes::existsEnd(&readBuffer, &endPos) ||
			   (readBuffer.data()[0] == '{' && isJsonObject(trim_str((char*)readBuffer, "\r\n"), true))) {
				break;
			}
		} else {
			USLEEP(1000);
		}
		readLength = bufferLength;
	}
	delete [] buffer;
	if(isServerTerminate()) {
		delete this;
		return;
	}
	bool is_aes = cManagerAes::isAes(&readBuffer);
	if(endPos >= 0) {
		unsigned beginRemainderPos = endPos;
		if(is_aes) beginRemainderPos += 4;
		while(beginRemainderPos < readBuffer.size() &&
		      (readBuffer.data()[beginRemainderPos] == '\n' || readBuffer.data()[beginRemainderPos] == '\r')) {
			++beginRemainderPos;
		}
		if(beginRemainderPos < readBuffer.size()) {
			remainder_length = readBuffer.size() - beginRemainderPos;
			remainder = new FILE_LINE(0) u_char[remainder_length];
			memcpy(remainder, readBuffer.data() + beginRemainderPos, remainder_length);
		}
	}
	string str;
	cAesKey aes_key;
	string aes_cipher;
	if(is_aes) {
		if(endPos > 0) {
			cManagerAes::decrypt(&readBuffer, &str, &aes_key, &aes_cipher);
		}
	} else {
		str = string((char*)readBuffer.data(), endPos > 0 ? endPos : readBuffer.size());
	}
	if(!str.empty()) {
		jsonData.parse(str.c_str());
		typeConnection = convTypeConnection(jsonData.getValue("type_connection"));
	}
	if(SS_VERBOSE().connect_command) {
		ostringstream verbstr;
		verbstr << "CONNECTION PROCESS CMD: " << str;
		syslog(LOG_INFO, "%s", verbstr.str().c_str());
	}
	if(typeConnection != _tc_response && remainder) {
		delete [] remainder;
	}
	switch(typeConnection) {
	case _tc_gui_command:
		cp_gui_command(atol(jsonData.getValue("sensor_id").c_str()), jsonData.getValue("command"), 
			       is_aes ? &aes_key : NULL, is_aes ? aes_cipher.c_str() : NULL);
		break;
	case _tc_service:
		cp_service();
		break;
	case _tc_response:
		cp_respone(jsonData.getValue("gui_task_id"), remainder, remainder_length);
		break;
	case _tc_responses:
		cp_responses();
		break;
	case _tc_query:
		cp_query();
		break;
	case _tc_store:
		cp_store();
		break;
	case _tc_packetbuffer_block:
		cp_packetbuffer_block();
		break;
	case _tc_manager_command:
		cp_manager_command(jsonData.getValue("command"));
		break;
	case _tc_keycheck:
		cp_keycheck();
		break;
	case _tc_sensor_upgrade:
		cp_sensor_upgrade();
		break;
	default:
		delete this;
		return;
	}
}

void cSnifferServerConnection::evData(u_char */*data*/, size_t /*dataLen*/) {
}

void cSnifferServerConnection::addTask(sSnifferServerGuiTask task) {
	lock_tasks();
	tasks.push(task);
	unlock_tasks();
}

sSnifferServerGuiTask cSnifferServerConnection::getTask() {
	sSnifferServerGuiTask task;
	lock_tasks();
	if(tasks.size()) {
		task = tasks.front();
		tasks.pop();
	}
	unlock_tasks();
	return(task);
}

bool cSnifferServerConnection::checkPassword(string password, string *rsltStr) {
	if(password == snifferServerClientOptions.password ||
	   (!snifferServerOptions.password_2.empty() && password == snifferServerOptions.password_2)) {
		*rsltStr = "";
		return(true);
	} else {
		*rsltStr = "bad password";
		return(false);
	}
}

void cSnifferServerConnection::cp_gui_command(int32_t sensor_id, string command, cAesKey *aes_key, const char *aes_cipher) {
	if(SS_VERBOSE().connect_info) {
		ostringstream verbstr;
		verbstr << "GUI COMAND: "
			<< "sensor_id: " << sensor_id << ", "
			<< "command: " << command;
		syslog(LOG_INFO, "%s", verbstr.str().c_str());
	}
	bool need_aes = !aes_key && !cManagerAes::notNeedAesForCommand((char*)command.c_str()) && cManagerAes::checkExistsAesKey();
	cSnifferServerConnection *service_connection = snifferServerServices->getServiceConnection(sensor_id, NULL);
	if(!service_connection) {
		socket->write("missing sniffer service - connect sensor?");
		delete this;
		return;
	}
	if(SS_VERBOSE().connect_info_ext) {
		ostringstream verbstr;
		verbstr << "FIND SERVICE CONNECTION: "
			<< "addr: " << service_connection;
		syslog(LOG_INFO, "%s", verbstr.str().c_str());
	}
	sSnifferServerGuiTask task;
	task.sensor_id = sensor_id;
	if(need_aes) {
		syslog(LOG_INFO, "Need AES for command %s", command.c_str());
		task.command = "need_aes";
	} else {
		task.command = command;
	}
	task.setTimeId();
	if(aes_key) {
		task.aes_key = *aes_key;
		if(aes_cipher && *aes_cipher) {
			task.aes_cipher = aes_cipher;
		}
	}
	task.gui_connection = this;
	snifferServerGuiTasks.add(&task);
	service_connection->addTask(task);
	u_int64_t startTime = getTimeUS();
	while(snifferServerGuiTasks.getTaskState(task.id) != sSnifferServerGuiTask::_complete &&
	      !is_terminating() && !isServerTerminate()) {
		USLEEP(1000);
		if(getTimeUS() > startTime + 5 * 60 * 1000000ull) {
			socket->write("timeout");
			break;
		}
	}
	snifferServerGuiTasks.remove(&task);
	delete this;
}

void cSnifferServerConnection::cp_service() {
	if(isServerTerminate()) {
		delete this;
		return;
	}
	cSnifferServer::assignRsaKey(this, socket, 4096);
	if(socket->get_rsa_pub_key().empty()) {
		socket->setError("failed generate rsa key");
		delete this;
		return;
	}
	JsonExport json_rsa_key;
	json_rsa_key.add("rsa_key", socket->get_rsa_pub_key());
	if(!socket->writeBlock(json_rsa_key.getJson())) {
		socket->setError("failed send rsa key");
		delete this;
		return;
	}
	string rsltPasswordAesKeys;
	if(!socket->readBlock(&rsltPasswordAesKeys, cSocket::_te_rsa) || rsltPasswordAesKeys.find("password") == string::npos) {
		socket->setError("failed read password & aes keys");
		delete this;
		return;
	}
	socket->clear_rsa_keys();
	JsonItem jsonPasswordAesKeys;
	jsonPasswordAesKeys.parse(rsltPasswordAesKeys);
	string password = jsonPasswordAesKeys.getValue("password");
	int32_t sensor_id = atol(jsonPasswordAesKeys.getValue("sensor_id").c_str());
	string sensor_name = jsonPasswordAesKeys.getValue("sensor_name");
	string sensor_string = jsonPasswordAesKeys.getValue("sensor_string");
	string aes_ckey = jsonPasswordAesKeys.getValue("aes_ckey");
	string aes_ivec = jsonPasswordAesKeys.getValue("aes_ivec");
	unsigned int sensor_version = atol(jsonPasswordAesKeys.getValue("sensor_version").c_str());
	if((useNewStore() || useSetId()) &&
	   sensor_version < 23007000) {
		string error = "need upgrade sensor!!!";
		socket->writeBlock(error);
		socket->setError(error.c_str());
		delete this;
		return;
	}
	string checkPasswordRsltStr;
	if(!checkPassword(password, &checkPasswordRsltStr)) {
		socket->writeBlock(checkPasswordRsltStr);
		socket->setError(checkPasswordRsltStr.c_str());
		delete this;
		return;
	}
	if(sensor_id == max(opt_id_sensor, 0) && sensor_string.empty()) {
		string error = "client sensor_id must be different from receiver sensor_id";
		socket->writeBlock(error);
		socket->setError(error.c_str());
		delete this;
		return;
	}
	if(jsonPasswordAesKeys.getValue("restore").empty() &&
	   snifferServerServices->existsService(sensor_id, sensor_string.c_str())) {
		for(int i = 0; i < 50 && !isServerTerminate() && !is_terminating(); i++) {
			USLEEP(100000);
		}
		if(isServerTerminate() || is_terminating()) {
			delete this;
			return;
		}
		string error = "client with sensor_id " + intToString(sensor_id) + " is already connected, refusing connection";
		socket->writeBlock(error);
		socket->setError(error.c_str());
		delete this;
		return;
	}
	bool checkPingResponse = atoi(jsonPasswordAesKeys.getValue("check_ping_response").c_str()) > 0;
	bool autoParameters = atoi(jsonPasswordAesKeys.getValue("auto_parameters").c_str()) > 0;
	bool remote_chart_server = atoi(jsonPasswordAesKeys.getValue("remote_chart_server").c_str()) > 0; 
	bool use_encode_data = atoi(jsonPasswordAesKeys.getValue("use_encode_data").c_str()) > 0;
	if(use_encode_data) {
		socket->set_aes_keys(aes_ckey, aes_ivec);
	}
	eServerClientTypeCompress type_compress = snifferServerOptions.type_compress;
	string compress_types = jsonPasswordAesKeys.getValue("compress_types");
	if((type_compress == _cs_compress_lzo && compress_types.find("lzo") == string::npos) ||
	   (type_compress == _cs_compress_zstd && compress_types.find("zstd") == string::npos)) {
		type_compress = _cs_compress_gzip;
	}
	string okAndParameters;
	if(autoParameters) {
		JsonExport ok_parameters;
		ok_parameters.add("result", "OK");
		extern int opt_pcap_queue_use_blocks;
		extern int opt_dup_check_type;
		extern int opt_dup_check_ipheader;
		if(opt_pcap_queue_use_blocks) {
			ok_parameters.add("use_blocks_pb", true);
		}
		if(opt_dup_check_type != _dedup_na) {
			ok_parameters.add("deduplicate", opt_dup_check_type);
			ok_parameters.add("deduplicate_ipheader", opt_dup_check_ipheader);
		}
		if(useNewStore()) {
			ok_parameters.add("mysql_new_store", useNewStore());
		}
		if(useSetId()) {
			ok_parameters.add("mysql_set_id", useSetId());
		}
		if(snifferServerOptions.mysql_concat_limit) {
			ok_parameters.add("mysql_concat_limit", snifferServerOptions.mysql_concat_limit);
		}
		if(useCsvStoreFormat()) {
			ok_parameters.add("csv_store_format", useCsvStoreFormat());
		}
		extern bool opt_charts_cache_store;
		if(opt_charts_cache_store) {
			ok_parameters.add("charts_cache_store", true);
		}
		ok_parameters.add("type_compress", type_compress);
		ok_parameters.add("type_compress_query", type_compress);
		ok_parameters.add("type_compress_store", type_compress);
		ok_parameters.add("enable_responses_sender", true);
		okAndParameters = ok_parameters.getJson();
	} else {
		okAndParameters = "OK";
	}
	if(!socket->writeBlock(okAndParameters)) {
		socket->setError("failed send ok");
		delete this;
		return;
	}
	if(SS_VERBOSE().connect_info) {
		ostringstream verbstr;
		verbstr << "SERVER SERVICE START: "
			<< "sensor_id: " << sensor_id;
		if(!sensor_name.empty()) {
			verbstr << ", " << "sensor_name: " << sensor_name;
		}
		if(!sensor_string.empty()) {
			verbstr << ", " << "sensor_string: " << sensor_string;
		}
		syslog(LOG_INFO, "%s", verbstr.str().c_str());
	}
	if(isServerTerminate()) {
		delete this;
		return;
	}
	if(!is_read_from_file_simple() && !is_load_pcap_via_client(sensor_string.c_str())) {
		updateSensorState(sensor_id, sensor_name.c_str());
	}
	if(isServerTerminate()) {
		delete this;
		return;
	}
	sSnifferServerService service;
	service.connect_ip = socket->getIPL();
	service.connect_port = socket->getPort();
	service.sensor_id = sensor_id;
	service.sensor_name = sensor_name;
	service.sensor_string = sensor_string;
	service.service_connection = this;
	service.aes_ckey = aes_ckey;
	service.aes_ivec = aes_ivec;
	service.remote_chart_server = remote_chart_server;
	snifferServerServices->add(&service);
	u_int64_t lastWriteTimeUS = 0;
	u_int64_t wait_remote_chart_server_processing_to_time_ms = 0;
	unsigned errors_counter = 0;
	while(!isServerTerminate()) {
		u_int64_t time_us = getTimeUS();
		if(stop || !socket->checkHandleRead()) {
			if(SS_VERBOSE().connect_info) {
				ostringstream verbstr;
				verbstr << "SNIFFER SERVICE STOP: "
					<< "sensor_id: " << sensor_id;
				if(!sensor_name.empty()) {
					verbstr << ", " << "sensor_name: " << sensor_name;
				}
				if(!sensor_string.empty()) {
					verbstr << ", " << "sensor_string: " << sensor_string;
				}
				syslog(LOG_INFO, "%s", verbstr.str().c_str());
			}
			break;
		}
		if(errors_counter > 100) {
			if(!opt_server_log_suppress) {
				ostringstream verbstr;
				verbstr << "SNIFFER SERVICE STOP (because too many errors): "
					<< "sensor_id: " << sensor_id;
				if(!sensor_name.empty()) {
					verbstr << ", " << "sensor_name: " << sensor_name;
				}
				if(!sensor_string.empty()) {
					verbstr << ", " << "sensor_string: " << sensor_string;
				}
				syslog(LOG_INFO, "%s", verbstr.str().c_str());
			}
			break;
		}
		sSnifferServerGuiTask task = getTask();
		if(!task.id.empty()) {
			string idCommand = task.id + "/" + task.command;
			socket->writeBlock(idCommand, use_encode_data ? cSocket::_te_aes : cSocket::_te_na);
			lastWriteTimeUS = time_us;
			continue;
		}
		if(remote_chart_server &&
		   (!wait_remote_chart_server_processing_to_time_ms ||
		    getTimeMS() > wait_remote_chart_server_processing_to_time_ms)) {
			wait_remote_chart_server_processing_to_time_ms = 0;
			string *rchs_query = snifferServerServices->get_rchs_query();
			if(rchs_query) {
				bool okSend = true;
				if(type_compress == _cs_compress_gzip) {
					cGzip gzipCompressQuery;
					u_char *queryGzip;
					size_t queryGzipLength;
					if(gzipCompressQuery.compressString(*rchs_query, &queryGzip, &queryGzipLength)) {
						if(!socket->writeBlock((u_char*)("rch:" + string((char*)queryGzip, queryGzipLength)).c_str(), queryGzipLength + 4, 
								       use_encode_data ? cSocket::_te_aes : cSocket::_te_na)) {
							okSend = false;
						}
						delete [] queryGzip;
					}
				#ifdef HAVE_LIBZSTD
				} else if(type_compress == _cs_compress_zstd) {
					cZstd zstdCompressQuery;
					u_char *queryZstd;
					size_t queryZtdLength;
					if(zstdCompressQuery.compress((u_char*)rchs_query->c_str(), rchs_query->length(), &queryZstd, &queryZtdLength)) {
						if(!socket->writeBlock((u_char*)("rch:" + string((char*)queryZstd, queryZtdLength)).c_str(), queryZtdLength + 4, 
								       use_encode_data ? cSocket::_te_aes : cSocket::_te_na)) {
							okSend = false;
						}
						delete [] queryZstd;
					}
				#endif
				#ifdef HAVE_LIBLZO
				} else if(type_compress == _cs_compress_lzo) {
					cLzo lzoCompressQuery;
					u_char *queryLzo;
					size_t queryLzoLength;
					if(lzoCompressQuery.compress((u_char*)rchs_query->c_str(), rchs_query->length(), &queryLzo, &queryLzoLength)) {
						if(!socket->writeBlock((u_char*)("rch:" + string((char*)queryLzo, queryLzoLength)).c_str(), queryLzoLength + 4, 
								       use_encode_data ? cSocket::_te_aes : cSocket::_te_na)) {
							okSend = false;
						}
						delete [] queryLzo;
					}
				#endif
				} else {
					if(!socket->writeBlock(("rch:" + *rchs_query).c_str(), use_encode_data ? cSocket::_te_aes : cSocket::_te_na)) {
						okSend = false;
					}
				}
				if(!okSend) {
					add_rchs_query(rchs_query, false);
					if(opt_server_log_suppress < 2) {
						syslog(LOG_NOTICE, "failed send data to remote chart client - try again after 1s");
					}
					wait_remote_chart_server_processing_to_time_ms = getTimeMS() + 1000;
					++errors_counter;
					continue;
				}
				string response;
				if(socket->readBlockTimeout(&response, 30) &&
				   response == "OK") {
					delete rchs_query;
					errors_counter = 0;
				} else {
					add_rchs_query(rchs_query, false);
					if(response.empty()) {
						if(opt_server_log_suppress < 2) {
							syslog(LOG_NOTICE, "failed receive confirmation from remote chart client - try again after 1s");
						}
						wait_remote_chart_server_processing_to_time_ms = getTimeMS() + 1000;
					} else {
						if(opt_server_log_suppress < 2) {
							syslog(LOG_NOTICE, "remote chart client sent error '%s' - try again after 1s", response.c_str());
						}
						wait_remote_chart_server_processing_to_time_ms = getTimeMS() + 1000;
					}
					++errors_counter;
				}
				continue;
			}
		}
		if(time_us > lastWriteTimeUS + 5000000ull) {
			socket->writeBlock("ping", use_encode_data ? cSocket::_te_aes : cSocket::_te_na);
			if(checkPingResponse) {
				string pingResponse;
				if(!socket->readBlockTimeout(&pingResponse, 5) ||
				   pingResponse != "pong") {
					if(SS_VERBOSE().connect_info) {
						ostringstream verbstr;
						verbstr << "SNIFFER SERVICE " << (pingResponse == "stop" ? "STOPPED" : "DISCONNECT") << ": "
							<< "sensor_id: " << sensor_id;
						if(!sensor_name.empty()) {
							verbstr << ", " << "sensor_name: " << sensor_name;
						}
						if(!sensor_string.empty()) {
							verbstr << ", " << "sensor_string: " << sensor_string;
						}
						syslog(LOG_INFO, "%s", verbstr.str().c_str());
					}
					break;
				}
			}
			lastWriteTimeUS = time_us;
		}
		USLEEP(1000);
	}
	if(!orphan) {
		snifferServerServices->remove(&service);
	}
	delete this;
}

void cSnifferServerConnection::cp_respone(string gui_task_id, u_char *remainder, size_t remainder_length) {
	if(isServerTerminate()) {
		if(remainder) {
			delete [] remainder;
		}
		delete this;
		return;
	}
	cSnifferServerConnection *gui_connection = snifferServerGuiTasks.getGuiConnection(gui_task_id);
	if(SS_VERBOSE().connect_info) {
		ostringstream verbstr;
		verbstr << "RESPONSE: "
			<< "gui_task_id: " << gui_task_id << ", "
			<< "gui_connection: " << gui_connection;
		syslog(LOG_INFO, "%s", verbstr.str().c_str());
	}
	if(!gui_connection) {
		if(remainder) {
			delete [] remainder;
		}
		delete this;
		return;
	}
	sSnifferServerGuiTask task = snifferServerGuiTasks.getTask(gui_task_id);
	int32_t sensor_id = snifferServerGuiTasks.getSensorId(gui_task_id);
	string aes_ckey, aes_ivec;
	snifferServerServices->getAesKeys(sensor_id, NULL, &aes_ckey, &aes_ivec);
	if(aes_ckey.empty() || aes_ivec.empty()) {
		if(remainder) {
			delete [] remainder;
		}
		delete this;
		return;
	}
	socket->set_aes_keys(aes_ckey, aes_ivec);
	bool needStopServiceIfResponseOk = !strncasecmp(task.command.c_str(), "set_json_config", 15) || 
					   !strncasecmp(task.command.c_str(), "hot_restart", 11);
	SimpleBuffer rsltBuffer;
	socket->readDecodeAesAndResendTo(gui_connection->socket, remainder, remainder_length, 0,
					 needStopServiceIfResponseOk ? &rsltBuffer : NULL,
					 &task.aes_key, task.aes_cipher.c_str());
	if(!isServerTerminate() && needStopServiceIfResponseOk &&
	   rsltBuffer.data_len() >= 2 && !strncasecmp(rsltBuffer, "ok", 2)) {
		snifferServerServices->stopServiceBySensorId(sensor_id);
	}
	snifferServerGuiTasks.setTaskState(gui_task_id, sSnifferServerGuiTask::_complete);
	delete this;
}

void cSnifferServerConnection::cp_responses() {
	if(!rsaAesInit()) {
		delete this;
		return;
	}
	if(SS_VERBOSE().connect_info_ext) {
		ostringstream verbstr;
		verbstr << "RESPONSES";
		syslog(LOG_INFO, "%s", verbstr.str().c_str());
	}
	u_char *response;
	size_t responseLength;
	unsigned counter = 0;
	while(!isServerTerminate() &&
	      (response = socket->readBlock(&responseLength, cSocket::_te_aes, "", counter > 0, 0, 1024 * 1024)) != NULL) {
		u_char *response_task_id_separator = (u_char*)memchr(response, '#', responseLength);
		if(!response_task_id_separator) {
			socket->writeBlock("missing gui task id", cSocket::_te_aes);
			continue;
		}
		string gui_task_id = string((char*)response, response_task_id_separator - response);
		cSnifferServerConnection *gui_connection = snifferServerGuiTasks.getGuiConnection(gui_task_id);
		if(!gui_connection) {
			socket->writeBlock("unknown gui task id", cSocket::_te_aes);
			continue;
		}
		if(gui_connection->socket->write(response_task_id_separator + 1,
						 responseLength - (response_task_id_separator - response) - 1)) {
			if(socket->writeBlock("OK", cSocket::_te_aes)) {
				snifferServerGuiTasks.setTaskState(gui_task_id, sSnifferServerGuiTask::_complete);
			}
		}
	}
	delete this;
}

void cSnifferServerConnection::cp_query() {
	if(!rsaAesInit()) {
		delete this;
		return;
	}
	if(SS_VERBOSE().connect_info_ext) {
		ostringstream verbstr;
		verbstr << "SQL QUERY";
		syslog(LOG_INFO, "%s", verbstr.str().c_str());
	}
	SqlDb *sqlDb = createSqlObject();
	u_char *query;
	size_t queryLength;
	unsigned counter = 0;
	int timeout = 60;
	while(!isServerTerminate() &&
	      (query = socket->readBlock(&queryLength, cSocket::_te_aes, "", counter > 0, timeout, 1024 * 1024)) != NULL) {
		string queryStr;
		eServerClientTypeCompress queryTypeCompress = _cs_compress_na;
		if(isGzip(query, queryLength)) {
			cGzip gzipDecompressQuery;
			queryStr = gzipDecompressQuery.decompressString(query, queryLength);
			queryTypeCompress = _cs_compress_gzip;
		#ifdef HAVE_LIBZSTD
		} else if(isZstd(query, queryLength)) {
			cZstd zstdDecompressQuery;
			queryStr = zstdDecompressQuery.decompressString(query, queryLength);
			queryTypeCompress = _cs_compress_zstd;
		#endif
		#ifdef HAVE_LIBLZO
		} else if(isLzo(query, queryLength)) {
			cLzo lzoDecompressQuery;
			queryStr = lzoDecompressQuery.decompressString(query, queryLength);
			queryTypeCompress = _cs_compress_lzo;
		#endif
		} else {
			queryStr = string((char*)query, queryLength);
		}
		if(queryStr == SOCKET_END_STR) {
			break;
		}
		if(!queryStr.empty()) {
			sqlDb->setMaxQueryPass(1);
			bool useCsvRslt = false;
			if(queryStr.substr(0, 4) == "CSV:") {
				queryStr = queryStr.substr(4);
				useCsvRslt = true;
			}
			if(sqlDb->query(queryStr)) {
				string rsltQuery = useCsvRslt ? sqlDb->getCsvResult() : sqlDb->getJsonResult();
				if(queryTypeCompress == _cs_compress_gzip) {
					cGzip gzipCompressResult;
					u_char *rsltQueryGzip;
					size_t rsltQueryGzipLength;
					if(gzipCompressResult.compressString(rsltQuery, &rsltQueryGzip, &rsltQueryGzipLength)) {
						socket->writeBlock(rsltQueryGzip, rsltQueryGzipLength, cSocket::_te_aes);
						delete [] rsltQueryGzip;
					}
				#ifdef HAVE_LIBZSTD
				} else if(queryTypeCompress == _cs_compress_zstd) {
					cZstd zstdCompressResult;
					u_char *rsltQueryZstd;
					size_t rsltQueryZstdLength;
					if(zstdCompressResult.compressString(rsltQuery, &rsltQueryZstd, &rsltQueryZstdLength)) {
						socket->writeBlock(rsltQueryZstd, rsltQueryZstdLength, cSocket::_te_aes);
						delete [] rsltQueryZstd;
					}
				#endif
				#ifdef HAVE_LIBLZO
				} else if(queryTypeCompress == _cs_compress_lzo) {
					cLzo lzoCompressResult;
					u_char *rsltQueryLzo;
					size_t rsltQueryLzoLength;
					if(lzoCompressResult.compress((u_char*)rsltQuery.c_str(), rsltQuery.length(), &rsltQueryLzo, &rsltQueryLzoLength)) {
						socket->writeBlock(rsltQueryLzo, rsltQueryLzoLength, cSocket::_te_aes);
						delete [] rsltQueryLzo;
					}
				#endif
				} else {
					socket->writeBlock(rsltQuery, cSocket::_te_aes);
				}
			} else {
				if(sqlDb->getLastError() == ER_SP_ALREADY_EXISTS &&
				   queryStr.find("create procedure ") == 0 &&
				   queryStr.find("(") != string::npos) {
					string procedureName = queryStr.substr(17, queryStr.find("(") - 17);
					if(sqlDb->existsTable("mysql.proc")) {
						sqlDb->query("repair table mysql.proc");
					}
					sqlDb->query("drop procedure if exists " + procedureName);
				}
				string rsltError = sqlDb->getJsonError();
				socket->writeBlock(rsltError, cSocket::_te_aes);
			}
		}
		++counter;
	}
	delete sqlDb;
	delete this;
}

void cSnifferServerConnection::cp_store() {
	while(!dbDataIsSet()) {
		if(is_terminating() || isServerTerminate()) {
			delete this;
			return;
		}
		USLEEP(1000);
	}
	if(!rsaAesInit(false)) {
		delete this;
		return;
	}
	if(!snifferServerOptions.cp_store_simple_connect_response) {
		JsonExport json_ok;
		json_ok.add("rslt", "OK");
		json_ok.add("check_store", 1);
		json_ok.add("check_time", 1);
		if(!socket->writeBlock(json_ok.getJson())) {
			socket->setError("failed send ok");
			delete this;
			return;
		}
	} else {
		if(!socket->writeBlock("OK")) {
			socket->setError("failed send ok");
			delete this;
			return;
		}
	}
	u_char *query;
	size_t queryLength;
	unsigned counter = 0;
	while(!isServerTerminate() &&
	      (query = socket->readBlock(&queryLength, cSocket::_te_aes, "", counter > 0, 0, 1024 * 1024)) != NULL) {
		if(queryLength == 5 && !strncmp((char*)query, "check", 5)) {
			if(cp_store_check()) {
				socket->writeBlock("OK", cSocket::_te_aes);
			}
			continue;
		}
		if(cp_store_check()) {
			string queryStr;
			cGzip gzipDecompressQuery;
			#ifdef HAVE_LIBZSTD
			cZstd zstdDecompressQuery;
			#endif
			#ifdef HAVE_LIBLZO
			cLzo lzoDecompressQuery;
			#endif
			if(gzipDecompressQuery.isCompress(query, queryLength)) {
				queryStr = gzipDecompressQuery.decompressString(query, queryLength);
			#ifdef HAVE_LIBZSTD
			} else if(zstdDecompressQuery.isCompress(query, queryLength)) {
				queryStr = zstdDecompressQuery.decompressString(query, queryLength);
			#endif
			#ifdef HAVE_LIBLZO
			} else if(lzoDecompressQuery.isCompress(query, queryLength)) {
				queryStr = lzoDecompressQuery.decompressString(query, queryLength);
			#endif
			} else {
				queryStr = string((char*)query, queryLength);
			}
			if(!queryStr.empty()) {
				size_t posStoreIdSeparator = queryStr.find('|');
				if(posStoreIdSeparator != string::npos) {
					int storeIdMain = atoi(queryStr.c_str());
					while(!is_terminating() && !isServerTerminate()) {
						cSnifferServer *srv = cSnifferServer::acquireServer(this);
						if(!srv) {
							delete this;
							return;
						}
						bool set = srv->isSetSqlStore();
						cSnifferServer::releaseServer(srv);
						if(set) {
							break;
						}
						USLEEP(1000);
					}
					if(is_terminating() || isServerTerminate()) {
						delete this;
						return;
					}
					size_t posBeginQuery = posStoreIdSeparator + 1;
					if(queryStr[posBeginQuery] == 'T' && isdigit(queryStr[posBeginQuery + 1])) {
						size_t posTimeSeparator = queryStr.find('|', posBeginQuery);
						if(posTimeSeparator != string::npos && posTimeSeparator - posBeginQuery <= 20) {
							string query_time_str = queryStr.substr(posBeginQuery + 1, posTimeSeparator - posBeginQuery - 1);
							time_t query_time = stringToTime(query_time_str.c_str());
							time_t act_time = time(NULL);
							if(query_time > act_time && query_time - act_time > 24 * 60 * 60) {
								static uint64_t lastTimeSyslog =0;
								u_int64_t actTime = getTimeMS();
								if(actTime - 30000 > lastTimeSyslog) {
									cLogSensor::log(cLogSensor::error, "client/server problem", "client time of %s is too greater than server time", socket->getHost().c_str());
									lastTimeSyslog = actTime;
								}
								JsonExport exp;
								exp.add("error", "client time is too greater than server time");
								exp.add("next_attempt", false);
								socket->writeBlock(exp.getJson(), cSocket::_te_aes);
								delete this;
								return;
							}
							posBeginQuery = posTimeSeparator + 1;
						}
					}
					list<string> queriesStr;
					bool isList = (queryStr[posBeginQuery] == 'L' && isdigit(queryStr[posBeginQuery + 1]));
					if(isList) {
						size_t pos = posBeginQuery;
						do {
							if(queryStr[pos] != 'L') {
								syslog(LOG_ERR, "cSnifferServerConnection::cp_store: missing 'L' separator");
								break;
							}
							unsigned length = atoi(queryStr.c_str() + pos + 1);
							size_t pos_sep = queryStr.find(':', pos);
							if(pos_sep == string::npos) {
								syslog(LOG_ERR, "cSnifferServerConnection::cp_store: missing ':' separator");
								break;
							}
							pos = pos_sep + 1;
							queriesStr.push_back(queryStr.substr(pos, length));
							pos += length + 1;
						} while(pos < queryStr.length());
					}
					if(!sverb.suppress_server_store) {
						cSnifferServer *srv = cSnifferServer::acquireServer(this);
						if(!srv || !srv->isSetSqlStore()) {
							if(srv) {
								cSnifferServer::releaseServer(srv);
							}
							delete this;
							return;
						}
						int storeId2 = srv->findMinStoreId2(storeIdMain);
						if(isList) {
							srv->sql_query_lock(&queriesStr, storeIdMain, storeId2);
						} else {
							srv->sql_query_lock(queryStr.substr(posBeginQuery).c_str(), storeIdMain, storeId2);
						}
						cSnifferServer::releaseServer(srv);
					}
					socket->writeBlock("OK", cSocket::_te_aes);
				}
			}
		}
		++counter;
	}
	delete this;
}

bool cSnifferServerConnection::cp_store_check() {
	if(isServerTerminate()) {
		return(false);
	}
	cSnifferServer *srv = cSnifferServer::acquireServer(this);
	if(!srv) {
		return(false);
	}
	extern int opt_mysql_redirect_cdr_queue;
	bool full = (snifferServerOptions.mysql_queue_limit &&
		     srv->sql_queue_size(false) > snifferServerOptions.mysql_queue_limit) ||
		    (opt_mysql_redirect_cdr_queue &&
		     (snifferServerOptions.mysql_redirect_queue_limit || snifferServerOptions.mysql_queue_limit) &&
		     srv->sql_queue_size(true) > (snifferServerOptions.mysql_redirect_queue_limit ? 
						  snifferServerOptions.mysql_redirect_queue_limit : 
						  snifferServerOptions.mysql_queue_limit / (opt_mysql_redirect_cdr_queue == 2 ? 5 : 1)));
	cSnifferServer::releaseServer(srv);
	if(full) {
		extern int opt_client_server_sleep_ms_if_queue_is_full;
		JsonExport exp;
		exp.add("error", "sql queue is full");
		exp.add("next_attempt", true);
		exp.add("usleep", opt_client_server_sleep_ms_if_queue_is_full * (300 + (rand() % 100)) / 400 * 1000ul);
		exp.add("quietly", true);
		exp.add("keep_connect", true);
		socket->writeBlock(exp.getJson(), cSocket::_te_aes);
		return(false);
	}
	return(true);
}

void cSnifferServerConnection::cp_packetbuffer_block() {
	if(!opt_server_log_suppress) {
		syslog(LOG_NOTICE, "accept new connection from %s:%i, socket: %i",
		       socket->getIP().c_str(), socket->getPort(), socket->getHandle());
	}
	extern PcapQueue_readFromFifo *pcapQueueQ;
	while(!isServerTerminate() && !is_terminating() && (!pcapQueueQ || !pcapQueueQ->isInitOk())) {
		USLEEP(10000);
	}
	if(isServerTerminate() || is_terminating()) {
		delete this;
		return;
	}
	if(!rsaAesInit()) {
		delete this;
		return;
	}
	u_char *block;
	size_t blockLength;
	unsigned counter = 0;
	u_int32_t block_counter = 0;
	extern cBuffersControl buffersControl;
	extern uint64_t opt_pcap_queue_store_queue_max_disk_size;
	extern string opt_pcap_queue_disk_folder;
	while(!isServerTerminate() &&
	      (block = socket->readBlock(&blockLength, cSocket::_te_aes, "", counter > 0, 0, 1024 * 1024)) != NULL) {
		if(is_readend() || !pcapQueueQ) {
			break;
		}
		if(!(opt_pcap_queue_store_queue_max_disk_size && !opt_pcap_queue_disk_folder.empty())) {
			double heapPerc = buffersControl.getPerc_pb();
			if(heapPerc > 90) {
				if(opt_server_log_suppress < 2) {
					syslog(LOG_NOTICE, "enforce close connection (heap is almost full) from %s:%i",
					       socket->getIP().c_str(), socket->getPort());
				}
				USLEEP(500000);
				break;
			} else if(heapPerc > 85) {
				USLEEP(10000);
			} else if(heapPerc > 80) {
				USLEEP(1000);
			}
		}
		string errorAddBlock;
		string warningAddBlock;
		bool require_confirmation = true;
		bool rsltAddBlock = pcapQueueQ->addBlockStoreToPcapStoreQueue(block, socket->getReadBufferAllocBegin(), blockLength, &errorAddBlock, &warningAddBlock, &block_counter, &require_confirmation);
		if(require_confirmation) {
			if(rsltAddBlock) {
				socket->writeBlock("OK", cSocket::_te_aes);
			} else {
				socket->writeBlock(errorAddBlock, cSocket::_te_aes);
			}
		}
		++counter;
		if(!errorAddBlock.empty()) {
			cLogSensor::log(cLogSensor::error,
					"error in receiving packets from client",
					"connection from %s, error: %s",
					socket->getIP().c_str(),
					errorAddBlock.c_str());
		}
		if(!warningAddBlock.empty()) {
			cLogSensor::log(cLogSensor::warning,
					"warning in receiving packets from client",
					"connection from %s, warning: %s", 
					socket->getIP().c_str(),
					warningAddBlock.c_str());
		}
	}
	delete this;
}

void cSnifferServerConnection::cp_manager_command(string command) {
	if(SS_VERBOSE().connect_info) {
		ostringstream verbstr;
		verbstr << "MANAGER COMAND: "
			<< "command: " << command;
		syslog(LOG_INFO, "%s", verbstr.str().c_str());
	}
	string rslt;
	if(command == "active") {
		rslt = snifferServerServices->listJsonServices();
	} else {
		rslt = "unknown command: " + command;
	}
	socket->write(rslt);
	delete this;
}

#define NUM_UPGRADE_CACHE_MUTEXES 16
static pthread_mutex_t upgradeCacheMutexPool[NUM_UPGRADE_CACHE_MUTEXES];
static volatile bool upgradeCacheMutexPoolInited = false;
static volatile int upgradeCacheMutexPoolInitSync = 0;
static volatile time_t upgradeCacheLastCleanup = 0;
static volatile int upgradeCacheCleanupSync = 0;

static pthread_mutex_t *upgradeCacheLock(const string &urlMd5) {
	if(!upgradeCacheMutexPoolInited) {
		__SYNC_LOCK(upgradeCacheMutexPoolInitSync);
		if(!upgradeCacheMutexPoolInited) {
			for(int i = 0; i < NUM_UPGRADE_CACHE_MUTEXES; i++) {
				pthread_mutex_init(&upgradeCacheMutexPool[i], NULL);
			}
			upgradeCacheMutexPoolInited = true;
		}
		__SYNC_UNLOCK(upgradeCacheMutexPoolInitSync);
	}
	unsigned slot = (unsigned)strtol(urlMd5.substr(0, 2).c_str(), NULL, 16) % NUM_UPGRADE_CACHE_MUTEXES;
	pthread_mutex_t *mtx = &upgradeCacheMutexPool[slot];
	pthread_mutex_lock(mtx);
	return(mtx);
}

static void maybeUpgradeCacheCleanup(const string &cacheDir, unsigned maxAgeDays) {
	if(!maxAgeDays) {
		return;
	}
	time_t now = time(NULL);
	bool doIt = false;
	__SYNC_LOCK(upgradeCacheCleanupSync);
	if(now - upgradeCacheLastCleanup > 3600) {
		upgradeCacheLastCleanup = now;
		doIt = true;
	}
	__SYNC_UNLOCK(upgradeCacheCleanupSync);
	if(!doIt) {
		return;
	}
	DIR *dp = opendir(cacheDir.c_str());
	if(!dp) {
		return;
	}
	time_t maxAge = (time_t)maxAgeDays * 24 * 60 * 60;
	struct dirent *de;
	while((de = readdir(dp)) != NULL) {
		if(de->d_name[0] == '.') {
			continue;
		}
		size_t nameLen = strlen(de->d_name);
		if(nameLen >= 4 && strcmp(de->d_name + nameLen - 4, ".tmp") == 0) {
			continue;
		}
		string path = cacheDir + "/" + de->d_name;
		struct stat st;
		if(::stat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode)) {
			if(now > st.st_mtime && (now - st.st_mtime) > maxAge) {
				unlink(path.c_str());
			}
		}
	}
	closedir(dp);
}

static void sendUpgradeError(cSocketBlock *socket, const char *msg) {
	JsonExport errExp;
	errExp.add("error", msg);
	socket->writeBlock(errExp.getJson(), cSocket::_te_aes);
}

void cSnifferServerConnection::cp_sensor_upgrade() {
	if(!rsaAesInit()) {
		delete this;
		return;
	}
	string requestStr;
	if(!socket->readBlock(&requestStr, cSocket::_te_aes)) {
		socket->setError("failed read sensor_upgrade request");
		delete this;
		return;
	}
	JsonItem requestJson;
	requestJson.parse(requestStr);
	string version = requestJson.getValue("version");
	string build = requestJson.getValue("build");
	string arch = requestJson.getValue("arch");
	string url = requestJson.getValue("url");
	if(version.empty() || arch.empty()) {
		sendUpgradeError(socket, "missing version/arch");
		delete this;
		return;
	}
	if(!RestartUpgrade::deriveUpgradeUrls(url, NULL, NULL)) {
		sendUpgradeError(socket, "url not allowed");
		delete this;
		return;
	}
	extern char opt_spooldir_main[1024];
	string cacheDir = snifferServerOptions.upgrade_cache_dir;
	if(cacheDir.empty() && opt_spooldir_main[0]) {
		cacheDir = string(opt_spooldir_main) + "/sensor_upgrade_cache";
	}
	if(cacheDir.empty()) {
		sendUpgradeError(socket, "server upgrade cache disabled");
		delete this;
		return;
	}
	if(mkdir_r(cacheDir, 0755) != 0 && errno != EEXIST) {
		sendUpgradeError(socket, "failed create cache dir");
		delete this;
		return;
	}
	maybeUpgradeCacheCleanup(cacheDir, snifferServerOptions.upgrade_cache_max_age_days);
	string urlMd5 = GetStringMD5(url);
	string cachePath = cacheDir + "/" + urlMd5;
	pthread_mutex_t *mtx = upgradeCacheLock(urlMd5);
	if(isServerTerminate() || is_terminating()) {
		pthread_mutex_unlock(mtx);
		delete this;
		return;
	}
	long long fileSize = GetFileSize(cachePath);
	if(fileSize <= 0) {
		string downloadTmp = cachePath + ".tmp";
		unlink(downloadTmp.c_str());
		string urlHttps;
		string urlHttp;
		RestartUpgrade::deriveUpgradeUrls(url, &urlHttps, &urlHttp);
		extern int opt_upgrade_try_http_if_https_fail;
		string downloadError;
		bool downloaded = false;
		for(int pass = 0; pass < (opt_upgrade_try_http_if_https_fail ? 2 : 1) && !isServerTerminate(); pass++) {
			string _url = pass == 1 ? urlHttp : urlHttps;
			if(!opt_server_log_suppress) {
				syslog(LOG_NOTICE, "sensor_upgrade: download %s", _url.c_str());
			}
			if(get_url_file(_url.c_str(), downloadTmp.c_str(), &downloadError)) {
				long long sz = GetFileSize(downloadTmp);
				if(sz > 0) {
					downloaded = true;
					break;
				}
				downloadError = "zero size";
			}
			unlink(downloadTmp.c_str());
		}
		if(!downloaded) {
			pthread_mutex_unlock(mtx);
			sendUpgradeError(socket, ("download failed: " + downloadError).c_str());
			delete this;
			return;
		}
		if(rename(downloadTmp.c_str(), cachePath.c_str()) != 0) {
			unlink(downloadTmp.c_str());
			pthread_mutex_unlock(mtx);
			sendUpgradeError(socket, "failed move file into cache");
			delete this;
			return;
		}
		fileSize = GetFileSize(cachePath);
	}
	pthread_mutex_unlock(mtx);
	FILE *fh = fopen(cachePath.c_str(), "rb");
	if(!fh) {
		sendUpgradeError(socket, "failed open cached file");
		delete this;
		return;
	}
	JsonExport okExp;
	okExp.add("rslt", "OK");
	okExp.add("size", (long long unsigned)fileSize);
	if(!socket->writeBlock(okExp.getJson(), cSocket::_te_aes)) {
		fclose(fh);
		delete this;
		return;
	}
	if(!opt_server_log_suppress) {
		syslog(LOG_NOTICE, "sensor_upgrade: stream version=%s build=%s arch=%s size=%lli",
		       version.c_str(), build.c_str(), arch.c_str(), fileSize);
	}
	size_t chunkSize = 1024 * 1024;
	u_char *chunkBuf = new FILE_LINE(0) u_char[chunkSize];
	bool ok = true;
	while(!isServerTerminate()) {
		size_t nread = fread(chunkBuf, 1, chunkSize, fh);
		if(nread > 0) {
			if(!socket->writeBlock(chunkBuf, nread, cSocket::_te_aes)) {
				ok = false;
				break;
			}
			string ack;
			if(!socket->readBlock(&ack, cSocket::_te_aes) || ack != "OK") {
				ok = false;
				break;
			}
		}
		if(nread < chunkSize) {
			break;
		}
	}
	delete [] chunkBuf;
	fclose(fh);
	if(ok && !isServerTerminate()) {
		JsonExport eofExp;
		eofExp.add("eof", (long long unsigned)1);
		socket->writeBlock(eofExp.getJson(), cSocket::_te_aes);
	}
	delete this;
}

void cSnifferServerConnection::cp_keycheck() {
	if(!rsaAesInit()) {
		delete this;
		return;
	}
	unsigned counter = 0;
	string input;
	while(!isServerTerminate() &&
	      socket->readBlock(&input, cSocket::_te_aes, "", counter > 0)) {
		if(is_readend()) {
			break;
		}
		extern bool remote_keycheck(string input, string *output, string *error);
		string output;
		string error;
		if(remote_keycheck(input, &output, &error)) {
			socket->writeBlock(output, cSocket::_te_aes);
		} else {
			socket->writeBlock("error: " + error, cSocket::_te_aes);
		}
	}
	delete this;
}

bool cSnifferServerConnection::rsaAesInit(bool writeRsltOK) {
	if(isServerTerminate()) {
		return(false);
	}
	cSnifferServer::assignRsaKey(this, socket, 2048);
	if(socket->get_rsa_pub_key().empty()) {
		socket->setError("failed generate rsa key");
		return(false);
	}
	JsonExport json_rsa_key;
	json_rsa_key.add("rsa_key", socket->get_rsa_pub_key());
	if(!socket->writeBlock(json_rsa_key.getJson())) {
		socket->setError("failed send rsa key");
		return(false);
	}
	string rsltTokenAesKeys;
	if(!socket->readBlock(&rsltTokenAesKeys, cSocket::_te_rsa) || rsltTokenAesKeys.find("password") == string::npos) {
		socket->setError("failed read password & aes keys");
		return(false);
	}
	socket->clear_rsa_keys();
	JsonItem jsonTokenAesKeys;
	jsonTokenAesKeys.parse(rsltTokenAesKeys);
	string password = jsonTokenAesKeys.getValue("password");
	string aes_ckey = jsonTokenAesKeys.getValue("aes_ckey");
	string aes_ivec = jsonTokenAesKeys.getValue("aes_ivec");
	socket->set_aes_keys(aes_ckey, aes_ivec);
	string checkPasswordRsltStr;
	if(!checkPassword(password, &checkPasswordRsltStr)) {
		socket->writeBlock(checkPasswordRsltStr);
		return(false);
	}
	if(typeConnection == _tc_packetbuffer_block) {
		int sensorId = atoi(jsonTokenAesKeys.getValue("sensor_id").c_str());
		pb_id_sensor = sensorId;
		string sensorName = jsonTokenAesKeys.getValue("sensor_name");
		if(sensorId > 0 && sensorName.length()) {
			extern SensorsMap sensorsMap;
			sensorsMap.setSensorName(sensorId, sensorName.c_str());
			if(!opt_server_log_suppress) {
				syslog(LOG_NOTICE, "detect sensor name: '%s' for sensor id: %i", sensorName.c_str(), sensorId);
			}
		}
		string sensorTime = jsonTokenAesKeys.getValue("time");
		if(sensorTime.length()) {
			if(!opt_server_log_suppress) {
				syslog(LOG_NOTICE, "reported sensor time: %s for sensor id: %i", sensorTime.c_str(), sensorId);
			}
			time_t actualTimeSec = time(NULL);
			time_t sensorTimeSec = stringToTime(sensorTime.c_str(), true);
			extern int opt_client_server_connect_maximum_time_diff_s;
			int timeDiff = abs((int64_t)actualTimeSec - (int64_t)sensorTimeSec) % (3600/2);
			if(timeDiff > opt_client_server_connect_maximum_time_diff_s) {
				cLogSensor::log(cLogSensor::error,
						"sensor is not allowed to connect because of different time",
						"Time difference between server and client (id_sensor:%i) is too big (%is). Please synchronise time on both server and client. Or the data was delayed due some network problems.",
						sensorId,
						timeDiff);
				socket->writeBlock("bad time");
				return(false);
			}
		}
	}
	if(writeRsltOK) {
		if(!socket->writeBlock("OK")) {
			socket->setError("failed send ok");
			return(false);
		}
	}
	return(true);
}

cSnifferServerConnection::eTypeConnection cSnifferServerConnection::convTypeConnection(string typeConnection) {
	if(typeConnection == "gui_command") {
		return(_tc_gui_command);
	} else if(typeConnection == "service") {
		return(_tc_service);
	} else if(typeConnection == "response") {
		return(_tc_response);
	} else if(typeConnection == "responses") {
		return(_tc_responses);
	} else if(typeConnection == "query") {
		return(_tc_query);
	} else if(typeConnection == "store") {
		return(_tc_store);
	} else if(typeConnection == "packetbuffer block") {
		return(_tc_packetbuffer_block);
	} else if(typeConnection == "manager_command") {
		return(_tc_manager_command);
	} else if(typeConnection == "keycheck") {
		return(_tc_keycheck);
	} else if(typeConnection == "sensor_upgrade") {
		return(_tc_sensor_upgrade);
	} else {
		return(_tc_na);
	}
}

void cSnifferServerConnection::updateSensorState(int32_t sensor_id, const char *sensor_name) {
	SqlDb *sqlDb = createSqlObject();
	if(sqlDb->existsIndex("sensors", "id_sensor", 1)) {
		SqlDb_row rowI;
		rowI.add(sensor_id, "id_sensor");
		rowI.add(sensor_name && *sensor_name ? sensor_name : "auto insert id " + intToString(sensor_id), "name");
		rowI.add(socket->getIP(), "host");
		SqlDb_row rowU;
		if(sensor_name && *sensor_name) {
			rowU.add(sensor_name, "name");
		}
		rowU.add(socket->getIP(), "host");
		sqlDb->query(sqlDb->insertOrUpdateQuery("sensors", rowI, rowU));
	} else {
		sqlDb->query("select * from `sensors` where id_sensor=" + intToString(sensor_id));
		bool existsRowSensor = sqlDb->fetchRow();
		if(existsRowSensor) {
			SqlDb_row rowU;
			if(sensor_name && *sensor_name) {
				rowU.add(sensor_name, "name");
			}
			rowU.add(socket->getIP(), "host");
			sqlDb->update("sensors", rowU, ("id_sensor=" + intToString(sensor_id)).c_str());
		} else {
			SqlDb_row rowI;
			rowI.add(sensor_id, "id_sensor");
			rowI.add(sensor_name && *sensor_name ? sensor_name : "auto insert id " + intToString(sensor_id), "name");
			rowI.add(socket->getIP(), "host");
			sqlDb->insert("sensors", rowI);
		}
	}
	delete sqlDb;
}

string cSnifferServerConnection::getTypeConnectionStr() {
	switch(typeConnection) {
	case _tc_na: return("na");
	case _tc_gui_command: return("gui_command");
	case _tc_service: return("service");
	case _tc_response: return("response");
	case _tc_responses: return("responses");
	case _tc_query: return("query");
	case _tc_store: return("store");
	case _tc_packetbuffer_block: return("packetbuffer_block");
	case _tc_manager_command: return("manager_command");
	case _tc_keycheck: return("keycheck");
	case _tc_sensor_upgrade: return("sensor_upgrade");
	}
	return("");
}


cSnifferClientService::cSnifferClientService(int32_t sensor_id, const char *sensor_name, const char *sensor_string, unsigned sensor_version) {
	this->sensor_id = sensor_id;
	this->sensor_name = sensor_name ? sensor_name : "";
	this->sensor_string = sensor_string ? sensor_string : "";
	this->sensor_version = sensor_version;
	port = 0;
	connection_ok = false;
	connection_lost_counter = 0;
	connection_lost_last_log_s = 0;
	client_options = NULL;
	response_sender = NULL;
}

cSnifferClientService::~cSnifferClientService() {
	if(response_sender) {
		 delete response_sender;
	}
}

void cSnifferClientService::setClientOptions(sSnifferClientOptions *client_options) {
	this->client_options = client_options;
	if(client_options->remote_chart_server) {
		use_encode_data = true;
	}
}

void cSnifferClientService::createResponseSender() {
	response_sender = new FILE_LINE(0) cSnifferClientResponseSender();
	response_sender->start(client_options->hosts, client_options->port);
}

void cSnifferClientService::stopResponseSender() {
	if(response_sender) {
		response_sender->stop();
	}
}

bool cSnifferClientService::start(sHosts hosts, u_int16_t port) {
	this->hosts = hosts;
	this->port = port;
	_receive_start();
	return(true);
}

int cSnifferClientService::receive_process_loop_begin() {
	if(connection_ok) {
		if(receive_socket->isError()) {
			_close();
			connection_ok = false;
			++connection_lost_counter;
		} else {
			// logged while connected (the row goes through the server) and checked every loop, so the count is reported once the 10 minutes elapse even when the losses have stopped
			extern cSnifferClientService *snifferClientService;
			if(this == snifferClientService &&
			   connection_lost_counter &&
			   getTimeS() >= connection_lost_last_log_s + 10 * 60) {
				cLogSensor::log(cLogSensor::warning,
						"connection to the server has been lost",
						"count of lost connections since the last report: %u",
						connection_lost_counter);
				connection_lost_counter = 0;
				connection_lost_last_log_s = getTimeS();
			}
			return(true);
		}
	}
	if(!receive_socket) {
		_connect(hosts, port, 5);
	}
	if(!receive_socket) {
		return(false);
	}
	this->client_options->host_ip = receive_socket->getIPL();
	string connectCmd = "{\"type_connection\":\"service\"}\r\n";
	if(!receive_socket->write(connectCmd)) {
		if(!receive_socket->isError()) {
			receive_socket->setError("failed send command service");
		}
		_close();
		return(false);
	}
	string rsltRsaKeyIP;
	if(!receive_socket->readBlock(&rsltRsaKeyIP) || rsltRsaKeyIP.find("rsa_key") == string::npos) {
		if(!receive_socket->isError()) {
			receive_socket->setError("failed read rsa key");
		}
		_close();
		return(false);
	}
	JsonItem jsonRsaKey;
	jsonRsaKey.parse(rsltRsaKeyIP);
	string rsa_key = jsonRsaKey.getValue("rsa_key");
	connect_from = jsonRsaKey.getValue("ip");
	receive_socket->set_rsa_pub_key(rsa_key);
	receive_socket->generate_aes_keys();
	JsonExport json_keys;
	json_keys.add("sensor_id", sensor_id);
	if(!sensor_name.empty()) {
		json_keys.add("sensor_name", sensor_name);
	}
	if(!sensor_string.empty()) {
		json_keys.add("sensor_string", sensor_string);
	}
	json_keys.add("password", snifferServerClientOptions.password);
	string aes_ckey, aes_ivec;
	receive_socket->get_aes_keys(&aes_ckey, &aes_ivec);
	json_keys.add("aes_ckey", aes_ckey);
	json_keys.add("aes_ivec", aes_ivec);
	json_keys.add("sensor_version", sensor_version);
	if(start_ok) {
		json_keys.add("restore", true);
	}
	json_keys.add("check_ping_response", true);
	json_keys.add("auto_parameters", true);
	string compress_types = "gzip";
	#ifdef HAVE_LIBZSTD
	compress_types += ",zstd";
	#endif
	#ifdef HAVE_LIBLZO
	compress_types += ",lzo";
	#endif
	json_keys.add("compress_types", compress_types);
	if(client_options->remote_chart_server) {
		json_keys.add("remote_chart_server", client_options->remote_chart_server);
	}
	if(use_encode_data) {
		json_keys.add("use_encode_data", use_encode_data);
	}
	if(!receive_socket->writeBlock(json_keys.getJson(), cSocket::_te_rsa)) {
		if(!receive_socket->isError()) {
			receive_socket->setError("failed send sensor_id & aes keys");
		}
		_close();
		return(false);
	}
	string rsltConnectData;
	bool rsltConnectData_okRead = false;
	if(!receive_socket->readBlock(&rsltConnectData)) {
		if(!receive_socket->isError()) {
			receive_socket->setError("failed read ok");
		}
	} else {
		if(rsltConnectData == "OK") {
			rsltConnectData_okRead = true;
		} else {
			if(rsltConnectData.empty() || rsltConnectData[0] != '{') {
				if(!receive_socket->isError()) {
					receive_socket->setError(rsltConnectData.empty() ? "failed read ok" : rsltConnectData.c_str());
				}
			} else {
				JsonItem rsltConnectData_json;
				rsltConnectData_json.parse(rsltConnectData);
				if(rsltConnectData_json.getValue("result") == "OK") {
					rsltConnectData_okRead = true;
					if(is_client_packetbuffer_sender()) {
						extern int opt_pcap_queue_use_blocks;
						extern int opt_dup_check_type;
						extern int opt_dup_check_ipheader;
						bool change_config = false;
						if(!rsltConnectData_json.getValue("use_blocks_pb").empty() &&
						   !opt_pcap_queue_use_blocks) {
							opt_pcap_queue_use_blocks = true;
							if(opt_server_log_suppress < 2) {
								syslog(LOG_NOTICE, "enabling pcap_queue_use_blocks because it is enabled on server");
							}
							change_config = true;
						}
						if(!rsltConnectData_json.getValue("deduplicate").empty()) {
							int server_dup_check_type = atoi(rsltConnectData_json.getValue("deduplicate").c_str());
							if(server_dup_check_type >= _dedup_na && server_dup_check_type < _dedup_last) {
								#if defined(__x86_64__) or defined(__i386__)
								if(server_dup_check_type == _dedup_crc32_hw && !crc32_sse_is_available()) server_dup_check_type = _dedup_crc32_sw; // do not force SSE 4.2 version if we do not have it
								#endif
								if(opt_dup_check_type != server_dup_check_type) {
									if(opt_server_log_suppress < 2) {
										syslog(LOG_NOTICE,
										       opt_dup_check_type ?
											"change the deduplication type because it is set differently on the server" :
											"enabling deduplicate because it is enabled on server");
									}
									opt_dup_check_type = server_dup_check_type;
									change_config = true;
								}
							}
							if(!rsltConnectData_json.getValue("deduplicate_ipheader").empty()) {
								opt_dup_check_ipheader = atoi(rsltConnectData_json.getValue("deduplicate_ipheader").c_str());
							}
						}
						if(change_config) {
							extern void set_context_config();
							set_context_config();
						}
					} else {
						client_options->mysql_new_store = !rsltConnectData_json.getValue("mysql_new_store").empty() ?
										   atoi(rsltConnectData_json.getValue("mysql_new_store").c_str()) :
										   0;
						client_options->mysql_set_id = !rsltConnectData_json.getValue("mysql_set_id").empty() &&
									       atoi(rsltConnectData_json.getValue("mysql_set_id").c_str());
						if(!rsltConnectData_json.getValue("mysql_concat_limit").empty()) {
							client_options->mysql_concat_limit = atoi(rsltConnectData_json.getValue("mysql_concat_limit").c_str());
						}
						client_options->csv_store_format = !rsltConnectData_json.getValue("csv_store_format").empty() &&
										   atoi(rsltConnectData_json.getValue("csv_store_format").c_str());
						client_options->charts_cache_store = !rsltConnectData_json.getValue("charts_cache_store").empty() &&
										     atoi(rsltConnectData_json.getValue("charts_cache_store").c_str());
						eServerClientTypeCompress _type_compress = _cs_compress_gzip;
						if(!rsltConnectData_json.getValue("type_compress").empty()) {
							_type_compress = (eServerClientTypeCompress)atoi(rsltConnectData_json.getValue("type_compress").c_str());
						}
						if(!rsltConnectData_json.getValue("type_compress_query").empty()) {
							client_options->type_compress_query = (eServerClientTypeCompress)atoi(rsltConnectData_json.getValue("type_compress_query").c_str());
						} else {
							client_options->type_compress_query = _cs_compress_gzip;
						}
						if(!rsltConnectData_json.getValue("type_compress_store").empty()) {
							client_options->type_compress_store = (eServerClientTypeCompress)atoi(rsltConnectData_json.getValue("type_compress_store").c_str());
						} else {
							client_options->type_compress_store = _type_compress;
						}
						client_options->type_compress_confirmed = true;
					}
					opt_enable_responses_sender = !rsltConnectData_json.getValue("enable_responses_sender").empty();
				} else {
					if(!receive_socket->isError()) {
						receive_socket->setError(rsltConnectData.c_str());
					}
				}
			}
		}
	}
	if(!rsltConnectData_okRead) {
		_close();
		return(-1);
	}
	connection_ok = true;
	if(SS_VERBOSE().start_client) {
		ostringstream verbstr;
		verbstr << "START SNIFFER SERVICE";
		vector<string> params;
		if(client_options->remote_query) {
			params.push_back("remote_query: yes");
		}
		if(client_options->remote_store) {
			params.push_back("remote_store: yes");
		}
		if(client_options->packetbuffer_sender) {
			params.push_back("packetbuffer_sender: yes");
		}
		if(client_options->mysql_new_store) {
			params.push_back("mysql_new_store(s): yes");
		}
		if(client_options->mysql_set_id) {
			params.push_back("mysql_set_id(s): yes");
		}
		if(client_options->mysql_concat_limit) {
			params.push_back("mysql_concat_limit(s): " + intToString(client_options->mysql_concat_limit));
		}
		if(client_options->csv_store_format) {
			params.push_back("csv_store_format(s): yes");
		}
		if(client_options->charts_cache_store) {
			params.push_back("charts_cache_store(s): yes");
		}
		params.push_back(string("type_compress_query: ") + serverClientTypeCompressToStr(client_options->type_compress_query));
		params.push_back(string("type_compress_store: ") + serverClientTypeCompressToStr(client_options->type_compress_store));
		if(params.size()) {
			verbstr << ' ' << implode(params, ", ");
		}
		syslog(LOG_INFO, "%s", verbstr.str().c_str());
	}
	return(true);
}

void cSnifferClientService::evSetTerminating() {
	set_terminating();
}

bool cSnifferClientService::isSetTerminating() {
	return(is_terminating());
}

void cSnifferClientService::evData(u_char *data, size_t dataLen) {
	if(dataLen > 4 && !strncmp((char*)data, "rch:", 4)) {
		if(!calltable) {
			while(!calltable) {
				USLEEP(100000);
			}
			USLEEP(100000);
		}
		extern int opt_charts_cache_queue_limit;
		if(calltable->calls_charts_cache_queue.size() > (unsigned)opt_charts_cache_queue_limit) {
			receive_socket->writeBlock("queue is full");
			return;
		}
		string queryStr;
		cGzip gzipDecompressQuery;
		#ifdef HAVE_LIBZSTD
		cZstd zstdDecompressQuery;
		#endif
		#ifdef HAVE_LIBLZO
		cLzo lzoDecompressQuery;
		#endif
		if(gzipDecompressQuery.isCompress(data + 4, dataLen - 4)) {
			queryStr = gzipDecompressQuery.decompressString(data + 4, dataLen - 4);
			if(queryStr.empty()) {
				receive_socket->writeBlock("error in decompress zip");
				return;
			}
		#ifdef HAVE_LIBZSTD
		} else if(zstdDecompressQuery.isCompress(data + 4, dataLen - 4)) {
			queryStr = zstdDecompressQuery.decompressString(data + 4, dataLen - 4);
			if(queryStr.empty()) {
				receive_socket->writeBlock("error in decompress zstd");
				return;
			}
		#endif
		#ifdef HAVE_LIBLZO
		} else if(lzoDecompressQuery.isCompress(data + 4, dataLen - 4)) {
			queryStr = lzoDecompressQuery.decompressString(data + 4, dataLen - 4);
			if(queryStr.empty()) {
				receive_socket->writeBlock("error in decompress lzo");
				return;
			}
		#endif
		} else {
			queryStr = string((char*)data + 4, dataLen - 4);
		}
		if(!receive_socket->writeBlock("OK")) {
			return;
		}
		list<string*> csv_list;
		if(queryStr[0] == 'L' && isdigit(queryStr[1])) {
			size_t pos = 0;
			do {
				if(queryStr[pos] != 'L') {
					syslog(LOG_ERR, "cSnifferClientService::evData: missing 'L' separator");
					break;
				}
				unsigned length = atoi(queryStr.c_str() + pos + 1);
				size_t pos_sep = queryStr.find(':', pos);
				if(pos_sep == string::npos) {
					syslog(LOG_ERR, "cSnifferClientService::evData: missing ':' separator");
					break;
				}
				pos = pos_sep + 1;
				csv_list.push_back(new FILE_LINE(0) string(queryStr.substr(pos, length)));
				pos += length + 1;
			} while(pos < queryStr.length());
		} else {
			csv_list.push_back(new FILE_LINE(0) string(queryStr));
		}
		calltable->lock_calls_charts_cache_queue();
		for(list<string*>::iterator iter = csv_list.begin(); iter != csv_list.end(); iter++) {
			calltable->calls_charts_cache_queue.push_back(sChartsCallData(sChartsCallData::_csv, *iter));
		}
		calltable->unlock_calls_charts_cache_queue();
	} else {
		string idCommand = string((char*)data, dataLen);
		size_t idCommandSeparatorPos = idCommand.find('/'); 
		if(idCommandSeparatorPos != string::npos) {
			cSnifferClientResponse *response = new FILE_LINE(0) cSnifferClientResponse(
					idCommand.substr(0, idCommandSeparatorPos), 
					idCommand.substr(idCommandSeparatorPos + 1),
					opt_enable_responses_sender ? response_sender : NULL);
			response->start(receive_socket->getHost(), receive_socket->getPort());
		}
	}
}


cSnifferClientResponse::cSnifferClientResponse(string gui_task_id, string command, cSnifferClientResponseSender *response_sender) {
	this->gui_task_id = gui_task_id;
	this->command = command;
	if(command.find("file_exists") != string::npos ||
	   command.find("fileexists") != string::npos) {
		this->response_sender = response_sender;
	} else {
		this->response_sender = NULL;
	}
}

bool cSnifferClientResponse::start(string host, u_int16_t port) {
	if(response_sender) {
		this->writeToBuffer();
	} else {
		if(!_connect(host, port)) {
			return(false);
		}
	}
	if(!response_sender) {
		string connectCmd = "{\"type_connection\":\"response\",\"gui_task_id\":\"" + gui_task_id + "\"}\r\n";
		if(!client_socket->write(connectCmd)) {
			delete client_socket;
			client_socket = NULL;
			return(false);
		}
	}
	_client_start();
	return(true);
}

void cSnifferClientResponse::client_process() {
	extern int parse_command(string cmd, sClientInfo client, cClient *c_client, cAesKey *aes_key, const char *aes_cipher, bool aes_missing);
	parse_command(command, 0, this, NULL, NULL, false);
	if(response_sender) {
		response_sender->add(gui_task_id, buffer);
		buffer = NULL;
	} else {
		client_socket->writeAesEnc(NULL, 0, true);
	}
	delete this;
}


cSnifferClientResponseSender::cSnifferClientResponseSender() {
	terminate = false;
	socket = NULL;
	send_process_thread = 0;
	_sync_data = 0;
}

cSnifferClientResponseSender::~cSnifferClientResponseSender() {
	stop();
}

void cSnifferClientResponseSender::add(string task_id, SimpleBuffer *buffer) {
	lock_data();
	sDataForSend data;
	data.task_id = task_id;
	data.buffer = buffer;
	data_for_send.push(data);
	unlock_data();
}

void cSnifferClientResponseSender::start(sHosts hosts, u_int16_t port) {
	this->hosts = hosts;
	this->port = port;
	vm_pthread_create("cSnifferClientResponseSender::start", &send_process_thread, NULL, cSnifferClientResponseSender::sendProcess, this, __FILE__, __LINE__);
}

void cSnifferClientResponseSender::stop() {
	terminate = true;
	if(send_process_thread) {
		pthread_join(send_process_thread, NULL);
		send_process_thread = 0;
	}
}

void *cSnifferClientResponseSender::sendProcess(void *arg) {
	((cSnifferClientResponseSender*)arg)->sendProcess();
	return(NULL);
}

void cSnifferClientResponseSender::sendProcess() {
	while(!terminate) {
		lock_data();
		unsigned data_for_send_size = data_for_send.size();
		unlock_data();
		if(!data_for_send_size) {
			USLEEP(100000);
			continue;
		}
		if(!socket) {
			socket = new FILE_LINE(0) cSocketBlock("responses", true);
			socket->setHostsPort(hosts, port);
			if(!socket->connect()) {
				delete socket;
				socket = NULL;
				// log "failed connect"
				sleep(5);
				continue;
			}
			string cmd = "{\"type_connection\":\"responses\"}\r\n";
			if(!socket->write(cmd)) {
				delete socket;
				socket = NULL;
				// log "failed send command"
				sleep(1);
				continue;
			}
			string rsltRsaKey;
			if(!socket->readBlock(&rsltRsaKey) || rsltRsaKey.find("key") == string::npos) {
				delete socket;
				socket = NULL;
				// log "failed read rsa key"
				sleep(1);
				continue;
			}
			JsonItem jsonRsaKey;
			jsonRsaKey.parse(rsltRsaKey);
			string rsa_key = jsonRsaKey.getValue("rsa_key");
			socket->set_rsa_pub_key(rsa_key);
			socket->generate_aes_keys();
			JsonExport json_keys;
			json_keys.add("password", snifferServerClientOptions.password);
			string aes_ckey, aes_ivec;
			socket->get_aes_keys(&aes_ckey, &aes_ivec);
			json_keys.add("aes_ckey", aes_ckey);
			json_keys.add("aes_ivec", aes_ivec);
			if(!socket->writeBlock(json_keys.getJson(), cSocket::_te_rsa)) {
				delete socket;
				socket = NULL;
				// log "failed send password & aes keys"
				sleep(1);
				continue;
			}
			string connectResponse;
			if(!socket->readBlock(&connectResponse) || connectResponse != "OK") {
				delete socket;
				socket = NULL;
				// log "failed read response after send password & aes keys"
				sleep(1);
				continue;
			}
		}
		sDataForSend data;
		lock_data();
		data = data_for_send.front();
		unlock_data();
		unsigned data_buffer_size = data.task_id.length() + 1 + data.buffer->size();
		u_char *data_buffer = new u_char[data_buffer_size];
		memcpy(data_buffer, data.task_id.c_str(), data.task_id.length());
		memcpy(data_buffer + data.task_id.length(), "#", 1);
		memcpy(data_buffer + data.task_id.length() + 1, data.buffer->data(), data.buffer->size());
		if(!socket->writeBlock(data_buffer,data_buffer_size, cSocket::_te_aes)) {
			delete [] data_buffer;
			delete socket;
			socket = NULL;
			// log "failed write response"
			continue;
		}
		string dataResponse;
		if(!socket->readBlock(&dataResponse, cSocket::_te_aes, "", true) || dataResponse != "OK") {
			if(dataResponse.find("missing gui task id") != string::npos || 
			   dataResponse.find("unknown gui task id") != string::npos) {
				lock_data();
				data_for_send.pop();
				unlock_data();
			}
			delete [] data_buffer;
			delete socket;
			socket = NULL;
			// log "failed read response after send data"
			continue;
		}
		delete data.buffer;
		delete [] data_buffer;
		lock_data();
		data_for_send.pop();
		unlock_data();
	}
	if(socket) {
		delete socket;
		socket = NULL;
	}
}


void snifferServerInit() {
	if(!snifferServerServices) {
		snifferServerServices = new FILE_LINE(0) sSnifferServerServices;
	}
}

void snifferServerTerm() {
	if(snifferServerServices) {
		delete snifferServerServices;
		snifferServerServices = NULL;
	}
}


void snifferServerStart() {
	if(snifferServer) {
		delete snifferServer;
	}
	snifferServer =  new FILE_LINE(0) cSnifferServer;
	snifferServer->listen_start("sniffer_server", snifferServerOptions.host, snifferServerOptions.port);
}

void snifferServerStop() {
	if(snifferServer) {
		delete snifferServer;
		snifferServer = NULL;
	}
}


void snifferServerSetSqlStore(MySqlStore *sqlStore) {
	if(snifferServer) {
		snifferServer->setSqlStore(sqlStore);
	}
}


cSnifferClientService *snifferClientStart(sSnifferClientOptions *clientOptions, 
					  const char *sensorString,
					  cSnifferClientService *snifferClientServiceOld) {
	if(snifferClientServiceOld) {
		snifferClientStop(snifferClientServiceOld);
	}
	extern char opt_name_sensor[256];
	extern char opt_sensor_string[128];
	cSnifferClientService *snifferClientService = new FILE_LINE(0) cSnifferClientService(opt_id_sensor > 0 ? opt_id_sensor : 0, 
											     opt_name_sensor,
											     sensorString ? sensorString : opt_sensor_string, 
											     RTPSENSOR_VERSION_INT());
	snifferClientService->setClientOptions(clientOptions);
	//snifferClientService->setMaxFirstConnectAttempts(10); // 0 (default) is infinite number of attempts
	snifferClientService->createResponseSender();
	snifferClientService->setErrorTypeString(cSocket::_se_loss_connection, "connection to the server has been lost - trying again");
	snifferClientService->start(clientOptions->hosts, clientOptions->port);
	while(!snifferClientService->isStartOk() && !is_terminating()) {
		USLEEP(100000);
	}
	return(snifferClientService);
}


void snifferClientStop(cSnifferClientService *snifferClientService) {
	if(snifferClientService) {
		snifferClientService->stopResponseSender();
		snifferClientService->receive_stop();
		delete snifferClientService;
	}
}


bool existsRemoteChartServer() {
	extern bool opt_charts_cache_remote_only;
	return(snifferServerServices->remote_chart_server || opt_charts_cache_remote_only);
}


size_t getRemoteChartServerQueueSize() {
	return(snifferServerServices->rchs_query_queue.size());
}


bool add_rchs_query(const char *query, bool checkMaxSize) {
	return(snifferServerServices->add_rchs_query(query, checkMaxSize));
}

bool add_rchs_query(string *query, bool checkMaxSize) {
	return(snifferServerServices->add_rchs_query(query, checkMaxSize));
}
