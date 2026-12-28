#include "config.h"
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <dirent.h>
#include <poll.h>
#include <unistd.h>
#include <string>
#include <fcntl.h>
#include <errno.h>
#include <syslog.h>
#include <netdb.h>
#include <resolv.h>
#include <regex.h>
#include <sys/time.h>
#include <string.h>
#include <net/ethernet.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <net/if.h>
#include <syslog.h>
#include <sys/ioctl.h> 
#include <sys/statvfs.h>
#include <cerrno>
#include <iomanip>
#include <json.h>
#ifdef HAVE_OPENSSL
#include <openssl/sha.h>
#include <openssl/hmac.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#endif
#include <fcntl.h>
#include <math.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/mman.h>
#include <sys/wait.h>

#include "voipmonitor.h"

#ifdef HAVE_LIBPNG
#include <png.h>
#endif //HAVE_LIBPNG
#ifdef HAVE_LIBJPEG
#include <jpeglib.h>
#endif //HAVE_LIBJPEG
#ifdef HAVE_LIBFFT
#include <fftw3.h>
#endif //HAVE_LIBFFT
#ifdef HAVE_LIBCURL
#include <curl/curl.h>
#endif //HAVE_LIBCURL

#ifdef FREEBSD
#include <sys/uio.h>
#include <sys/thr.h>
#include <sys/sysctl.h>
#define SCRIPT_SHELL "#!/usr/local/bin/bash\n"
#else
#include <sys/sendfile.h>
#include <sys/sysinfo.h>
#define SCRIPT_SHELL "#!/bin/bash\n"
#endif

#include <algorithm> // for std::min
#include <iostream>

#ifndef FREEBSD
#include <malloc.h>
#include <linux/ethtool.h>
#include <linux/sockios.h>
#endif

#if HAVE_LIBTCMALLOC    
#include <gperftools/malloc_extension.h>
#endif

#if HAVE_LIBJEMALLOC
#include <jemalloc/jemalloc.h>
#endif

#ifndef SIZE_MAX
# ifdef __SIZE_MAX__
#  define SIZE_MAX __SIZE_MAX__
# else
#  define SIZE_MAX (static_cast<size_t>(-1))
# endif
#endif

#include "calltable.h"
#include "rtp.h"
#include "tools.h"
#include "md5.h"
#include "pcap_queue.h"
#include "sql_db.h"
#include "tar.h"
#include "filter_mysql.h"
#include "sniff_inline.h"
#include "sql_db.h"
#include "config_param.h"
#include "websocket.h"
#include "mgcp.h"
#include "pcap_queue.h"
#include "sniff_proc_class.h"
#include "server.h"

#ifndef SIZE_MAX
# ifdef __SIZE_MAX__
#  define SIZE_MAX __SIZE_MAX__
# else
#  define SIZE_MAX (static_cast<size_t>(-1))
# endif
#endif

extern char mac[32];
extern int verbosity;
extern int opt_pcap_dump_bufflength;
extern int opt_pcap_dump_asyncwrite;
extern FileZipHandler::eTypeCompress opt_pcap_dump_zip_sip;
extern FileZipHandler::eTypeCompress opt_pcap_dump_zip_rtp;
extern FileZipHandler::eTypeCompress opt_pcap_dump_zip_graph;
extern FileZipHandler::eTypeCompress opt_pcap_dump_zip_audiograph;
extern int opt_pcap_dump_compresslevel_sip;
extern int opt_pcap_dump_compresslevel_rtp;
extern int opt_pcap_dump_compresslevel_graph;
extern int opt_pcap_dump_compresslevel_audiograph;
extern int opt_pcap_dump_compresslevel_sip_gzip;
extern int opt_pcap_dump_compresslevel_sip_lzma;
extern int opt_pcap_dump_compresslevel_sip_zstd;
extern int opt_pcap_dump_compresslevel_rtp_gzip;
extern int opt_pcap_dump_compresslevel_rtp_lzma;
extern int opt_pcap_dump_compresslevel_rtp_zstd;
extern int opt_pcap_dump_compresslevel_graph_gzip;
extern int opt_pcap_dump_compresslevel_graph_lzma;
extern int opt_pcap_dump_compresslevel_graph_zstd;
extern int opt_pcap_dump_compresslevel_audiograph_gzip;
extern int opt_pcap_dump_compresslevel_audiograph_lzma;
extern int opt_pcap_dump_compresslevel_audiograph_zstd;
extern int opt_pcap_dump_compress_sip_zstdstrategy;
extern int opt_pcap_dump_compress_rtp_zstdstrategy;
extern int opt_pcap_dump_compress_graph_zstdstrategy;
extern int opt_pcap_dump_compress_audiograph_zstdstrategy;
extern int opt_pcap_dump_tar;
extern int opt_active_check;
extern int opt_cloud_activecheck_period;
extern int cloud_activecheck_timeout;
extern volatile bool cloud_activecheck_inprogress;
extern timeval cloud_last_activecheck;
extern string appname;
extern string binaryNameWithPath;
extern char configfile[1024];
extern int ownPidStart;
extern int ownPidFork;
extern bool opt_pcap_dump_tar_bypass;
pid_t mysqlPid = 0;

extern TarQueue *tarQueue[2];
using namespace std;

AsyncClose *asyncClose;

//Sort files in given directory using mtime from oldest (files not already openned for write).
queue<string> listFilesDir (char * dir) {
	struct privListDir {          //sort by mtime asc. function
		static bool files_sorter_asc(TfileListElem const& lhs, TfileListElem const& rhs) {
			return lhs.mtime < rhs.mtime;
		}
		static bool file_mtimer(TfileListElem elem, int timeout) {
			time_t  actualTS;
			time(&actualTS);
			if ((elem.mtime + timeout) < actualTS) { //file is old enough
				return 1;
			}
			return 0;
		}
	};

	char filename[1024];
	vector<TfileListElem> tmpVec;   //vector for sorting
	TfileListElem elem;             //element of sorting
	queue<string> outQueue;         //sorted filenames list
	struct stat fileStats;          //for file stat
	struct dirent * ent;            //for dir ent
	DIR *dirP;
	unsigned char isFile =0x8;

	if ((dirP = opendir (dir)) != NULL) {
		while ((ent = readdir (dirP)) != NULL) {
			if ( ent->d_type != isFile) {
				//directory skipping
				continue;
			}
            snprintf (filename, sizeof(filename), "%s/%s", dir, ent->d_name);
			int fd = open(filename, O_RDONLY);
			if (fd < 0) {
				//skiping if unable to open a file
				syslog(LOG_ERR, "listFilesDir: unable to open %s.",filename);
				continue;
			}
			//elem.filename = ent->d_name;      //result are filenames only
			stat(filename,&fileStats);
			elem.filename = filename;           //result are pathnames
			elem.mtime = fileStats.st_mtime;
#ifndef FREEBSD
			if (fcntl(fd, F_SETLEASE, F_WRLCK) && EAGAIN == errno)  //this test not work on tmpfs,nfs,ramfs as a workaround check mtime and actual date
#endif
			{
                                                                            //if used one of fs above, test only mtime of a file and given timeout (120)
				if (!privListDir::file_mtimer(elem, 120)) {
					//skip this file, because it is already write locked
					close(fd);
					continue;
				}
			}
#ifndef FREEBSD
			fcntl(fd, F_SETLEASE, F_UNLCK);
#endif
			//add this file to list
			close(fd);
			tmpVec.push_back(elem);
		}
		closedir(dirP);
	}
	sort( tmpVec.begin(), tmpVec.begin() + tmpVec.size(), &privListDir::files_sorter_asc);
	for (unsigned n=0; n<tmpVec.size(); ++n) {
		outQueue.push(tmpVec.at(n).filename);
	}
	return outQueue;
}

vector<string> listDir(string path, bool withDir) {
	vector<string> rslt;
	DIR* dp = opendir(path.c_str());
	if(dp) {
		dirent* de;
		while((de = readdir(dp)) != NULL && !is_terminating()) {
			if(string(de->d_name) == ".." or string(de->d_name) == ".") continue;
			if(de->d_type != DT_DIR || withDir) {
				rslt.push_back(de->d_name);
			}
		}
		closedir(dp);
	}
	return(rslt);
}

vector<string> explode(const char *str, const char ch) {
	vector<string> result;
	if(!str) {
		return(result);
	} else {
		return(explode(string(str), ch));
	}
}

vector<string> explode(const string& str, const char ch) {
	string next;
	vector<string> result;

	for (string::const_iterator it = str.begin(); it != str.end(); it++) {
		if (*it == ch) {
			if (!next.empty()) {
				result.push_back(next);
				next.clear();
			}
		} else {
			next += *it;
		}
	}
	if (!next.empty())
		result.push_back(next);
	return result;
}

string implode(vector<string> &vect, const char *sep) {
	string rslt;
	for(unsigned i = 0; i < vect.size(); i++) {
		if(i) {
			rslt += sep;
		}
		rslt += vect[i];
	}
	return(rslt);
}

string implode(list<string> &items, const char *sep) {
	string rslt;
	unsigned i = 0;
	for(list<string>::iterator iter = items.begin(); iter != items.end(); iter++) {
		if(i) {
			rslt += sep;
		}
		rslt += *iter;
		++i;
	}
	return(rslt);
}

string implode(vector<int> &vect, const char *sep) {
	string rslt;
	for(unsigned i = 0; i < vect.size(); i++) {
		if(i) {
			rslt += sep;
		}
		rslt += intToString(vect[i]);
	}
	return(rslt);
}

string implode(list<int> &items, const char *sep) {
	string rslt;
	unsigned i = 0;
	for(list<int>::iterator iter = items.begin(); iter != items.end(); iter++) {
		if(i) {
			rslt += sep;
		}
		rslt += intToString(*iter);
		++i;
	}
	return(rslt);
}

string implode(list<u_int64_t> *items, const char *sep) {
	string rslt;
	unsigned i = 0;
	for(list<u_int64_t>::iterator iter = items->begin(); iter != items->end(); iter++) {
		if(i) {
			rslt += sep;
		}
		rslt += intToString(*iter);
		++i;
	}
	return(rslt);
}

string implode(list<unsigned> *items, const char *sep) {
	string rslt;
	unsigned i = 0;
	for(list<unsigned>::iterator iter = items->begin(); iter != items->end(); iter++) {
		if(i) {
			rslt += sep;
		}
		rslt += intToString(*iter);
		++i;
	}
	return(rslt);
}

int getUpdDifTime(struct timeval *before)
{
	int dif = getDifTime(before);

	gettimeofday(before,0);

	return dif;
}

int getDifTime(struct timeval *before)
{
	struct timeval now;
	gettimeofday(&now,0);

	return (((int)now.tv_sec)*1000000+now.tv_usec) - (((int)before->tv_sec)*1000000+before->tv_usec);
}

int msleep(long msec)
{
	struct timeval tv;

	tv.tv_sec=(int)((float)msec/1000000);
	tv.tv_usec=msec-tv.tv_sec*1000000;
	return select(0,0,0,0,&tv);
}

bool file_exists(const char * fileName, int *error_code) {
	struct stat buf;
	int rsltStat = stat(fileName, &buf);
	if(rsltStat == 0) {
		if(error_code) {
			*error_code = 0;
		}
		return(true);
	}
	if(error_code) {
		*error_code = errno;
	}
	return(false);
}

u_int64_t file_size(const char * fileName) {
	long long size = GetFileSize(fileName);
	return(size > 0 ? size : 0);
}

bool is_dir(const char * fileName) {
	struct stat buf;
	if(stat(fileName, &buf) == 0) {
		return(S_ISDIR(buf.st_mode));
	}
	return(false);
}

bool is_dir(dirent *de, const char *path) {
	return(de->d_type == DT_DIR ||
	       (de->d_type == DT_UNKNOWN && is_dir(string(path) + '/' + de->d_name)));
}

void
set_mac() {   
#ifndef FREEBSD
	int s;
	struct ifreq buffer;

	s = socket(PF_INET, SOCK_DGRAM, 0);
	if(s == -1) {
		printf("Opening socket failed\n");
		return;
	}
	memset(&buffer, 0x00, sizeof(buffer));
	strcpy(buffer.ifr_name, "eth0");
	ioctl(s, SIOCGIFHWADDR, &buffer);
	close(s);

	snprintf(mac, sizeof(mac), "%02x:%02x:%02x:%02x:%02x:%02x",
		0xff & buffer.ifr_hwaddr.sa_data[0],
		0xff & buffer.ifr_hwaddr.sa_data[1],
		0xff & buffer.ifr_hwaddr.sa_data[2],
		0xff & buffer.ifr_hwaddr.sa_data[3],
		0xff & buffer.ifr_hwaddr.sa_data[4],
		0xff & buffer.ifr_hwaddr.sa_data[5]);
#endif
}

int
mkdir_r(std::string s, mode_t mode, unsigned uid, unsigned gid)
{
	size_t pre = 0, pos;
	std::string dir;
	int mdret = 0;

	if(s[s.size() - 1 ] != '/'){
		// force trailing / so we can handle everything in loop
		s += '/';
	}

	while((pos = s.find_first_of('/', pre)) != std::string::npos) {
		dir = s.substr(0, pos++);
		pre = pos;
		if(dir.size() == 0) continue; // if leading / first time is 0 length
		if((mdret = mkdir(dir.c_str(), mode))) {
			if(errno != EEXIST) {
				return mdret;
			}
		} else {
			if(uid || gid) {
				chown(dir.c_str(), uid, gid);
			}
		}
	}
	return mdret;
}

int rmdir_r(const char *dir, bool enableSubdir, bool withoutRemoveRoot, const char *file_src_code, int line_src_code) {
	if(!file_exists((char*)dir)) {
		return(0);
	}
	DIR* dp = opendir(dir);
	if (!dp) {
		return(1);
	}
	dirent* de;
	while (true) {
		de = readdir(dp);
		if (de == NULL) break;
		if (string(de->d_name) == ".." or string(de->d_name) == ".") continue;
		if(de->d_type == DT_DIR) {
			if(enableSubdir) {
				string dirWithSubdir = string(dir) + "/" + de->d_name;
				rmdir_r(dirWithSubdir.c_str(), enableSubdir);
			}
		} else {
			unlink((string(dir) + "/" + de->d_name).c_str(), file_src_code, line_src_code);
		}
	}
	closedir(dp);
	if(withoutRemoveRoot) {
		return(0);
	} else {
		return(rmdir(dir, file_src_code, line_src_code));
	}
}

int rmdir_r(std::string dir, bool enableSubdir, bool withoutRemoveRoot, const char *file_src_code, int line_src_code) {
	return(rmdir_r(dir.c_str(), enableSubdir, withoutRemoveRoot, file_src_code, line_src_code));
}

int rmdir_if_r(std::string dir, bool if_r, bool enableSubdir, bool withoutRemoveRoot, const char *file_src_code, int line_src_code) {
	return(if_r ?
		rmdir_r(dir, enableSubdir, withoutRemoveRoot, file_src_code, line_src_code) :
		rmdir(dir.c_str(), file_src_code, line_src_code));
}

int unlink(const char *pathname, const char *file_src_code, int line_src_code) {
	int rslt = unlink(pathname);
	extern bool opt_all_unlink_log;
	if(opt_all_unlink_log) {
		ostringstream str;
		str << "unlink: " << pathname
		    << " rslt: " << rslt;
		if(file_src_code) {
			str << " code: " << file_src_code << ":" << line_src_code;
		}
		syslog(LOG_NOTICE, "%s", str.str().c_str());
	}
	return(rslt);
}

int rmdir(const char *path, const char *file_src_code, int line_src_code) {
	int rslt = rmdir(path);
	extern bool opt_all_unlink_log;
	if(opt_all_unlink_log) {
		ostringstream str;
		str << "rmdir: " << path
		    << " rslt: " << rslt;
		if(file_src_code) {
			str << " code: " << file_src_code << ":" << line_src_code;
		}
		syslog(LOG_NOTICE, "%s", str.str().c_str());
	}
	return(rslt);
}

int64_t cp_r(const char *src, const char *dst, bool move) {
	if(!file_exists((char*)src)) {
		return(0);
	}
	DIR* dp = opendir(src);
	if (!dp) {
		return(0);
	}
	int64_t bytestransfered = 0;
	dirent* de;
	while (true) {
		de = readdir(dp);
		if (de == NULL) break;
		if (string(de->d_name) == ".." or string(de->d_name) == ".") continue;
		if(de->d_type == DT_DIR) {
			string srcWithSubdir = string(src) + "/" + de->d_name;
			string dstWithSubdir = string(dst) + "/" + de->d_name;
			mkdir(dstWithSubdir.c_str(), 0777);
			bytestransfered += cp_r(srcWithSubdir.c_str(), dstWithSubdir.c_str(), move);
			if(move) {
				rmdir(srcWithSubdir.c_str());
			}
		} else {
			int64_t _bytestransfered = copy_file((string(src) + "/" + de->d_name).c_str(), (string(dst) + "/" + de->d_name).c_str(), move);
			if(_bytestransfered > 0) {
				bytestransfered += _bytestransfered;
			}
		}
	}
	closedir(dp);
	return(bytestransfered);
}

int64_t copy_file(const char *src, const char *dst, bool move, bool auto_create_dst_dir, string *syserror) {
	int read_fd = 0;
	int write_fd = 0;
	struct stat stat_buf;
	int renamedebug = 0;
	
	if(syserror) {
		*syserror = "";
	}

	//check if the file exists
	if(!file_exists(src)) {
		syslog(LOG_ERR, "Missing source file [%s]\n", src);
		return(_copyfile_src_missing);
	}

	/* Open the input file. */
	read_fd = open (src, O_RDONLY);
	if(read_fd == -1) {
		char buf[4092];
		const char *errstr = strerror_r(errno, buf, sizeof(buf));
		if(!errstr || !errstr[0]) {
			errstr = "unknown error";
		}
		syslog(LOG_ERR, "Cannot open file for reading [%s] error[%s]\n", src, errstr);
		if(syserror) {
			*syserror = errstr;
		}
		return(_copyfile_src_open_failed);
	}
		
	/* Stat the input file to obtain its size. */
	if(fstat (read_fd, &stat_buf) != 0) {
		char buf[4092];
		const char *errstr = strerror_r(errno, buf, sizeof(buf));
		if(!errstr || !errstr[0]) {
			errstr = "unknown error";
		}
		syslog(LOG_ERR, "Cannot stat file [%s] error[%s]\n", src, errstr);
		if(syserror) {
			*syserror = errstr;
		}
		close(read_fd);
		return(_copyfile_src_open_failed);
	}
	/*
As you can see we are calling fdatasync right before calling posix_fadvise, this makes sure that all data associated with the file handle has been committed to disk. This is not done because there is any danger of loosing data. But it makes sure that that the posix_fadvise has an effect. Since the posix_fadvise function is advisory, the OS will simply ignore it, if it can not comply. At least with Linux, the effect of calling posix_fadvise(fd,0,0,POSIX_FADV_DONTNEED) is immediate. This means if you write a file and call posix_fadvise right after writing a chunk of data, it will probably have no effect at all since the data in question has not been committed to disk yet, and therefore can not be released from cache.
	*/
#ifndef FREEBSD
	fdatasync(read_fd);
#endif
	posix_fadvise(read_fd, 0, 0, POSIX_FADV_DONTNEED);

	/* Open the output file for writing, with the same permissions as the source file. */
	for(int passOpen = 0; passOpen < 2; passOpen++) {
		if(passOpen == 1) {
			const char *pointToLastDirSeparator = strrchr(dst, '/');
			if(pointToLastDirSeparator && pointToLastDirSeparator > dst) {
				mkdir_r(string(dst, pointToLastDirSeparator - dst), 0777);
			} else {
				break;
			}
		}
		write_fd = open (dst, O_WRONLY | O_CREAT | O_TRUNC, stat_buf.st_mode);
		if(write_fd >= 0 || !auto_create_dst_dir) {
			break;
		}
	}
	if(write_fd == -1) {
		char buf[4092];
		const char *errstr = strerror_r(errno, buf, sizeof(buf));
		if(!errstr || !errstr[0]) {
			errstr = "unknown error";
		}
		syslog(LOG_ERR, "Cannot open file for writing [%s] (error:[%s]) leaving the source file [%s] undeleted\n", dst, errstr, src);
		if(syserror) {
			*syserror = errstr;
		}
		close(read_fd);
		return(_copyfile_dst_open_failed);
	}
#ifndef FREEBSD
	fdatasync(write_fd);
#endif
	posix_fadvise(write_fd, 0, 0, POSIX_FADV_DONTNEED);
	/* Blast the bytes from one file to the other. */
	
	int64_t bytestransfered = -1;
#ifndef FREEBSD
	off_t offset = 0;
	ssize_t sendfile_result = 0;
	int sendfile_errno = 0;
	while(offset < stat_buf.st_size) {
		sendfile_result = sendfile(write_fd, read_fd, &offset, (size_t)(stat_buf.st_size - offset));
		if(sendfile_result < 0 && errno == EINTR) {
			continue;
		}
		if(sendfile_result <= 0) {
			if(sendfile_result < 0) {
				sendfile_errno = errno;
			}
			break;
		}
	}
	if(offset == stat_buf.st_size) {
		bytestransfered = stat_buf.st_size;
	} else if(sendfile_result < 0 && sendfile_errno != EINVAL && sendfile_errno != ENOSYS && sendfile_errno != EOPNOTSUPP) {
		char buf[4092];
		const char *errstr = strerror_r(sendfile_errno, buf, sizeof(buf));
		if(!errstr || !errstr[0]) {
			errstr = "unknown error";
		}
		syslog(LOG_ERR, "sendfile(copy_file) failed src[%s] dst[%s] error[%s]", src, dst, errstr);
		if(syserror) {
			*syserror = errstr;
		}
		close (read_fd);
		close (write_fd);
		return(_copyfile_sendfile_failed);
	}
#endif
	if(bytestransfered == -1) {
		bytestransfered = 0;
#ifndef FREEBSD
		if(offset > 0) {
			if(lseek(read_fd, offset, SEEK_SET) == (off_t)-1) {
				char errbuf[4092];
				const char *errstr = strerror_r(errno, errbuf, sizeof(errbuf));
				if(!errstr || !errstr[0]) {
					errstr = "unknown error";
				}
				syslog(LOG_ERR, "lseek failed src[%s] error[%s]", src, errstr);
				if(syserror) {
					*syserror = errstr;
				}
				close(read_fd);
				close(write_fd);
				return(_copyfile_dst_write_failed);
			}
			bytestransfered = offset;
		}
#endif
		if(renamedebug) {
			syslog(LOG_ERR, "sendfile failed src[%s]", src);
			
		}
		// fall back to portable way if sendfile fails 
		char buf[8192];	// if this is 8kb it will stay in L1 cache on most CPUs. Dont know if higher buffer is better for sequential write	
		ssize_t result;
		while (1) {
			do {
				result = read(read_fd, &buf[0], sizeof(buf));
			} while(result < 0 && errno == EINTR);
			if(result == 0) {
				break;
			}
			if(result < 0) {
				char errbuf[4092];
				const char *errstr = strerror_r(errno, errbuf, sizeof(errbuf));
				if(!errstr || !errstr[0]) {
					errstr = "unknown error";
				}
				syslog(LOG_ERR, "read failed src[%s] error[%s]", src, errstr);
				if(syserror) {
					*syserror = errstr;
				}
				close (read_fd);
				close (write_fd);
				return(_copyfile_dst_write_failed);
			}
			ssize_t written = 0;
			while(written < result) {
				ssize_t res = write(write_fd, &buf[0] + written, (size_t)(result - written));
				if(res < 0) {
					if(errno == EINTR) {
						continue;
					}
					char errbuf[4092];
					const char *errstr = strerror_r(errno, errbuf, sizeof(errbuf));
					if(!errstr || !errstr[0]) {
						errstr = "unknown error";
					}
					syslog(LOG_ERR, "write failed src[%s] error[%s]", src, errstr);
					if(syserror) {
						*syserror = errstr;
					}
					close (read_fd);
					close (write_fd);
					return(_copyfile_dst_write_failed);
				}
				if(res == 0) {
					syslog(LOG_ERR, "write failed src[%s] error[zero-byte write]", src);
					if(syserror) {
						*syserror = "zero-byte write";
					}
					close (read_fd);
					close (write_fd);
					return(_copyfile_dst_write_failed);
				}
				written += res;
				bytestransfered += res;
			}
		}
	}
	
	/* clean */
	close (read_fd);
	if(close (write_fd) != 0) {
		char errbuf[4092];
		const char *errstr = strerror_r(errno, errbuf, sizeof(errbuf));
		if(!errstr || !errstr[0]) {
			errstr = "unknown error";
		}
		syslog(LOG_ERR, "close failed dst[%s] error[%s]", dst, errstr);
		if(syserror) {
			*syserror = errstr;
		}
		return(_copyfile_dst_write_failed);
	}
	if(move) {
		unlink(src);
	}
	return(bytestransfered);
}

string copy_file_err_type_str(int err_type) {
	switch(err_type) {
	case _copyfile_src_missing:
		return("missing src file");
	case _copyfile_src_open_failed:
		return("failed open src file");
	case _copyfile_dst_open_failed:
		return("failed open dst file");
	case _copyfile_sendfile_failed:
		return("failed call sendfile");
	case _copyfile_dst_write_failed:
		return("failed write to dst file");
	}
	return("");
}

size_t _get_url_file_writer_function(void *ptr, size_t size, size_t nmemb, FILE *stream) {
	size_t written = fwrite(ptr, size, nmemb, stream);
	return written;
}
bool get_url_file(const char *url, const char *toFile, string *error) {
#ifdef HAVE_LIBCURL
	if(error) {
		*error = "";
	}
	bool rslt = false;
	CURL *curl = curl_easy_init();
	if(curl) {
		struct curl_slist *headers = NULL;
		FILE *fp = fopen(toFile, "wb");
		if(!fp) {
			if(error) {
				*error = string("open / create file ") + toFile + " failed";
			}
		} else {
			char errorBuffer[1024];
			errorBuffer[0] = '\0';
			curl_easy_setopt(curl, CURLOPT_ERRORBUFFER, errorBuffer);
			curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, _get_url_file_writer_function);
			curl_easy_setopt(curl, CURLOPT_WRITEDATA, fp);
			curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, false);
			curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, false);
			//curl_easy_setopt(curl, CURLOPT_SSLVERSION, 3);
			curl_easy_setopt(curl, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_0);
			curl_easy_setopt(curl, CURLOPT_DNS_USE_GLOBAL_CACHE, 1);
			curl_easy_setopt(curl, CURLOPT_DNS_CACHE_TIMEOUT, -1);
			curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1);
			char *urlPathSeparator = (char*)strchr(url + 8, '/');
			string path = urlPathSeparator ? urlPathSeparator : "/";
			string host = urlPathSeparator ? string(url).substr(0, urlPathSeparator - url) : url;
			string hostProtPrefix;
			size_t posEndHostProtPrefix = host.rfind('/');
			if(posEndHostProtPrefix != string::npos) {
				hostProtPrefix = host.substr(0, posEndHostProtPrefix + 1);
				host = host.substr(posEndHostProtPrefix + 1);
			}
			extern char opt_curlproxy[256];
			if(opt_curlproxy[0]) {
				curl_easy_setopt(curl, CURLOPT_PROXY, opt_curlproxy);
			}
			extern cResolver resolver;
			std::vector<string> hostIPs = resolver.resolve_allips_str(host.c_str(), 0, cResolver::_typeResolve_default);
			if(hostIPs.size()) {
				headers = curl_slist_append(headers, ("Host: " + host).c_str());
				curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
				for (std::size_t i = 0; i < hostIPs.size(); i++) {
					if(i > 0) {
						rewind(fp);
						if(ftruncate(fileno(fp), 0) != 0) {}
					}
					string ipurl;
					if (hostIPs[i].find(':') != std::string::npos) {
						ipurl = hostProtPrefix + "[" + hostIPs[i] + "]" + path;
					} else {
						ipurl = hostProtPrefix + hostIPs[i] + path;
					}
					curl_easy_setopt(curl, CURLOPT_URL, ipurl.c_str());
					if(verbosity > 1) {
						syslog(LOG_NOTICE, "get_url_file %s", ipurl.c_str());
					}
					if(curl_easy_perform(curl) == CURLE_OK) {
						long http_code = 0;
						curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
						if(http_code >= 400) {
							if(error) {
								*error = "HTTP error " + intToString(http_code);
							}
							break;
						}
						rslt = true;
						break;
					}
				}
			} else {
				curl_easy_setopt(curl, CURLOPT_URL, url);
				if(verbosity > 1) {
					syslog(LOG_NOTICE, "get_url_file %s", url);
				}
				if(curl_easy_perform(curl) == CURLE_OK) {
					long http_code = 0;
					curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &http_code);
					if(http_code >= 400) {
						if(error) {
							*error = "HTTP error " + intToString(http_code);
						}
					} else {
						rslt = true;
					}
				}
			}
			if (!rslt) {
				if(error && error->empty()) {
					*error = errorBuffer;
				}
			}
			fclose(fp);
			if(!rslt) {
				unlink(toFile);
			}
		}
		if(headers) {
			curl_slist_free_all(headers);
		}
		curl_easy_cleanup(curl);
	} else {
		if(error) {
			*error = "initialize curl failed";
		}
	}
	return(rslt);
#else
	if(error) {
		*error = "";
	}
	if(!binaryFileExists("wget")) {
		if(error) {
			*error = "wget not found (curl library not available and wget is not installed)";
		}
		return(false);
	}
	string wget_cmd = "wget";
	wget_cmd += " --no-check-certificate"; // equivalent to CURLOPT_SSL_VERIFYPEER = false
	wget_cmd += " --timeout=60"; // reasonable timeout
	wget_cmd += " --tries=3"; // retry a few times
	wget_cmd += " -q"; // quiet mode
	wget_cmd += " -O "; // output file
	wget_cmd += escapeShellArgument(toFile);
	extern char opt_curlproxy[256];
	if(opt_curlproxy[0]) {
		string proxy = opt_curlproxy;
		if(proxy.find("http://") == 0 || proxy.find("https://") == 0) {
			wget_cmd += " --proxy=on";
			wget_cmd += " -e http_proxy=" + escapeShellArgument(proxy);
			wget_cmd += " -e https_proxy=" + escapeShellArgument(proxy);
		}
	}
	wget_cmd += " ";
	wget_cmd += escapeShellArgument(url);
	if(verbosity > 1) {
		syslog(LOG_NOTICE, "get_url_file using wget: %s", wget_cmd.c_str());
	}
	SimpleBuffer wget_out, wget_err;
	int ret = -1;
	vm_pexec(wget_cmd.c_str(), &wget_out, &wget_err, &ret, 0);
	if(ret == 0) {
		struct stat st;
		if(stat(toFile, &st) == 0 && st.st_size > 0) {
			return(true);
		} else {
			if(error) {
				*error = "wget succeeded but file is empty or missing";
			}
			unlink(toFile);
			return(false);
		}
	} else {
		if(error) {
			if(ret > 0) {
				switch(ret) {
					case 1:
						*error = "wget: Generic error code";
						break;
					case 2:
						*error = "wget: Parse error";
						break;
					case 3:
						*error = "wget: File I/O error";
						break;
					case 4:
						*error = "wget: Network failure";
						break;
					case 5:
						*error = "wget: SSL verification failure";
						break;
					case 6:
						*error = "wget: Username/password authentication failure";
						break;
					case 7:
						*error = "wget: Protocol error";
						break;
					case 8:
						*error = "wget: Server issued an error response";
						break;
					default:
						*error = "wget failed with exit code " + intToString(ret);
						break;
				}
			} else {
				*error = "wget command failed to execute properly";
			}
		}
		unlink(toFile);
		return(false);
	}
#endif //HAVE_LIBCURL
}

size_t _get_curl_response_writer_function(void *ptr, size_t size, size_t nmemb, SimpleBuffer *response) {
	response->add(ptr, size * nmemb);
	return size * nmemb;
}

bool get_curl_response(const char *url, SimpleBuffer *response, s_get_curl_response_params *params) {
#ifdef HAVE_LIBCURL
	if(params && !params->error.empty()) {
		params->error.clear();
	}
	bool rslt = false;
	CURL *curl = curl_easy_init();
	if(curl) {
		struct curl_slist *headers = NULL;
		struct curl_httppost *formpost = NULL;
		struct curl_httppost *lastptr = NULL;
		char errorBuffer[1024];
		errorBuffer[0] = 0;
		curl_easy_setopt(curl, CURLOPT_ERRORBUFFER, errorBuffer);
		if(params && params->custom_write_function) {
			curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, params->custom_write_function);
			curl_easy_setopt(curl, CURLOPT_WRITEDATA, params->custom_write_data);
		} else {
			curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, _get_curl_response_writer_function);
			curl_easy_setopt(curl, CURLOPT_WRITEDATA, response);
		}
		curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, false);
		curl_easy_setopt(curl, CURLOPT_SSL_VERIFYHOST, false);
		curl_easy_setopt(curl, CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_0);
		curl_easy_setopt(curl, CURLOPT_DNS_USE_GLOBAL_CACHE, 1);
		curl_easy_setopt(curl, CURLOPT_DNS_CACHE_TIMEOUT, -1);
		curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1);
		if(params && params->timeout_sec) {
			curl_easy_setopt(curl, CURLOPT_TIMEOUT, params->timeout_sec);
		}
		string url_prot_prefix;
		string url_host;
		string url_path;
		string url_params;
		string _url = url;
		size_t pos_url_host = 0;
		if(!strncasecmp("http:", _url.c_str(), 5)) {
			pos_url_host = 5;
		} else if(!strncasecmp("https:", _url.c_str(), 6)) {
			pos_url_host = 6;
		}
		if(pos_url_host) {
			while(_url[pos_url_host] == '/') {
				++pos_url_host;
			}
			url_prot_prefix = _url.substr(0, pos_url_host);
			_url = _url.substr(pos_url_host);
		}
		size_t posUrlParams = _url.find('?');
		if(posUrlParams != string::npos) {
			url_params = _url.substr(posUrlParams);
			_url = _url.substr(0, posUrlParams);
		}
		size_t posUrlPath = _url.find('/', pos_url_host ? 0 : 8);
		if(posUrlPath != string::npos) {
			url_path = _url.substr(posUrlPath);
			_url = _url.substr(0, posUrlPath);
		} else {
			url_path = '/';
		}
		if(!pos_url_host) {
			pos_url_host = _url.rfind('/');
			if(pos_url_host != string::npos) {
				++pos_url_host;
				url_prot_prefix = _url.substr(0, pos_url_host);
				_url = _url.substr(pos_url_host);
			}
		}
		url_host = _url;
		bool build_url_params = false;
		if(params && params->request_type == s_get_curl_response_params::_rt_get && 
		   url_params.empty() && (params->params_array->size() || params->params_string)) {
			if(params->params_array->size()) {
				for(unsigned i = 0; i < params->params_array->size(); i++) {
					url_params.append(i == 0 ? "?" : "&");
					url_params.append((*params->params_array)[i][0]);
					url_params.append("=");
					url_params.append(params->suppress_parameters_encoding ? 
							   (*params->params_array)[i][1] : 
							   url_encode((*params->params_array)[i][1]));
				}
			} else {
				url_params = "?" + *params->params_string;
			}
			build_url_params = true;
		}
		string url_host_IP = cResolver::resolve_str(url_host, 0, 
							    is_read_from_file_by_pb() ? cResolver::_typeResolve_default : cResolver::_typeResolve_system_host); 
		string url_new;
		if(!url_host_IP.empty()) {
			headers = curl_slist_append(headers, ("Host: " + url_host).c_str());
			url_new = url_prot_prefix + url_host_IP + url_path + url_params;
			curl_easy_setopt(curl, CURLOPT_URL, url_new.c_str());
		} else {
			if(build_url_params) {
				url_new = url + url_params;
				curl_easy_setopt(curl, CURLOPT_URL, url_new.c_str());
			} else {
				curl_easy_setopt(curl, CURLOPT_URL, url);
			}
		}
		if(params && params->headers) {
			for(unsigned i = 0; i < params->headers->size(); i++) {
				headers = curl_slist_append(headers, ((*params->headers)[i][0] + ": " + (*params->headers)[i][1]).c_str());
			}
		}
		if(params && params->request_type == s_get_curl_response_params::_rt_json) {
			headers = curl_slist_append(headers, "Content-Type: application/json");
		}
		if(headers) {
			curl_easy_setopt(curl, CURLOPT_HTTPHEADER, headers);
		}
		extern char opt_curlproxy[256];
		if(opt_curlproxy[0]) {
			curl_easy_setopt(curl, CURLOPT_PROXY, opt_curlproxy);
		}
		if(params && (params->auth_user || params->auth_password)) {
			curl_easy_setopt(curl, CURLOPT_HTTPAUTH, CURLAUTH_ANY);
			curl_easy_setopt(curl, CURLOPT_USERPWD, 
					 ((params->auth_user ? *params->auth_user : "") + 
					  ":" + 
					  (params->auth_password ? *params->auth_password : "")).c_str());
		}
		if(params && params->request_type == s_get_curl_response_params::_rt_multipart && params->multipart_files) {
			static const char expect_header[] = "Expect:";
			headers = curl_slist_append(headers, expect_header);
			for(size_t i = 0; i < params->multipart_files->size(); i++) {
				curl_formadd(&formpost,
					     &lastptr,
					     CURLFORM_COPYNAME, (*params->multipart_files)[i].field_name.c_str(),
					     CURLFORM_FILE, (*params->multipart_files)[i].file_path.c_str(),
					     CURLFORM_END);
			}
			if(params->params_array) {
				for(size_t i = 0; i < params->params_array->size(); i++) {
					curl_formadd(&formpost,
						     &lastptr,
						     CURLFORM_COPYNAME, (*params->params_array)[i][0].c_str(),
						     CURLFORM_COPYCONTENTS, (*params->params_array)[i][1].c_str(),
						     CURLFORM_END);
				}
			}
			curl_easy_setopt(curl, CURLOPT_HTTPPOST, formpost);
		}
		string postFields;
		if(params && 
		   (params->request_type == s_get_curl_response_params::_rt_post ||
		    params->request_type == s_get_curl_response_params::_rt_json) &&
		   (params->params_array->size() || params->params_string)) {
			if(params->params_array) {
				if(params->request_type == s_get_curl_response_params::_rt_post) {
					for(size_t i = 0; i < params->params_array->size(); i++) {
						if(!postFields.empty()) {
							postFields.append("&");
						}
						postFields.append((*params->params_array)[i][0]);
						postFields.append("=");
						postFields.append(params->suppress_parameters_encoding ? 
								   (*params->params_array)[i][1] : 
								   url_encode((*params->params_array)[i][1]));
					}
				} else {
					JsonExport jsonExport;
					for(size_t i = 0; i < params->params_array->size(); i++) {
						jsonExport.add((*params->params_array)[i][0].c_str(),
							       params->suppress_parameters_encoding ? 
								(*params->params_array)[i][1] : 
								url_encode((*params->params_array)[i][1]));
					}
					postFields = jsonExport.getJson();
				}
			} else if(params->params_string) {
				postFields = *params->params_string;
			}
			if(!postFields.empty()) {
				curl_easy_setopt(curl, CURLOPT_POST, 1);
				curl_easy_setopt(curl, CURLOPT_POSTFIELDS, postFields.c_str());
			}
		}
		CURLcode res = curl_easy_perform(curl);
		if(res == CURLE_OK) {
			rslt = true;
		} else {
			if(params) {
				if(errorBuffer[0]) {
					params->error = errorBuffer;
				} else {
					params->error = curl_easy_strerror(res);
				}
			}
		}
		if(headers) {
			curl_slist_free_all(headers);
		}
		if(formpost) {
			curl_formfree(formpost);
		}
		curl_easy_cleanup(curl);
	} else {
		if(params) {
			params->error = "initialize curl failed";
		}
	}
	return(rslt);
#else
	if(params) {
		params->error = "this is a build without curl / curl library not available";
	}
	return(false);
#endif //HAVE_LIBCURL
}

/* circular buffer implementation */
CircularBuffer::CircularBuffer(size_t capacity)
	: beg_index_(0)
	, end_index_(0)
	, size_(0)
	, capacity_(capacity)
{
	data_ = new FILE_LINE(38001) char[capacity];
}

CircularBuffer::~CircularBuffer()
{
	delete [] data_;
}

size_t CircularBuffer::write(const char *data, size_t bytes)
{
	if (bytes == 0) return 0;

	size_t capacity = capacity_;
	size_t bytes_to_write = std::min(bytes, capacity - size_);

	// Write in a single step
	if (bytes_to_write <= capacity - end_index_)
	{
		memcpy(data_ + end_index_, data, bytes_to_write);
		end_index_ += bytes_to_write;
		if (end_index_ == capacity) end_index_ = 0;
	}
	// Write in two steps
	else
	{
		size_t size_1 = capacity - end_index_;
		memcpy(data_ + end_index_, data, size_1);
		size_t size_2 = bytes_to_write - size_1;
		memcpy(data_, data + size_1, size_2);
		end_index_ = size_2;
	}

	size_ += bytes_to_write;
	return bytes_to_write;
}

size_t CircularBuffer::read(char *data, size_t bytes)
{
	if (bytes == 0) return 0;

	size_t capacity = capacity_;
	size_t bytes_to_read = std::min(bytes, size_);

	// Read in a single step
	if (bytes_to_read <= capacity - beg_index_)
	{
		memcpy(data, data_ + beg_index_, bytes_to_read);
		beg_index_ += bytes_to_read;
		if (beg_index_ == capacity) beg_index_ = 0;
	}
	// Read in two steps
	else
	{
		size_t size_1 = capacity - beg_index_;
		memcpy(data, data_ + beg_index_, size_1);
		size_t size_2 = bytes_to_read - size_1;
		memcpy(data + size_1, data_, size_2);
		beg_index_ = size_2;
	}

	size_ -= bytes_to_read;
	return bytes_to_read;
}

long long GetFileSize(std::string filename)
{
	struct stat stat_buf;
	int rc = stat(filename.c_str(), &stat_buf);
	return rc == 0 ? stat_buf.st_size : -1;
}

time_t GetFileCreateTime(std::string filename)
{
	struct stat stat_buf;
	int rc = stat(filename.c_str(), &stat_buf);
	return rc == 0 ? stat_buf.st_ctime : -1;
}

long long GetFileSizeDU(std::string filename, eTypeSpoolFile typeSpoolFile, int spool_index, int dirItemSize)
{
	return(GetDU(GetFileSize(filename), typeSpoolFile, spool_index, dirItemSize));
}

long long GetDirSizeDU(unsigned countFiles)
{
	return(max(4096u, countFiles * 100));
}

long long GetDU(long long fileSize, eTypeSpoolFile typeSpoolFile, int spool_index, int dirItemSize) {
	static int block_size[MAX_COUNT_TYPE_SPOOL_FILE][MAX_COUNT_SPOOL_INDEX];
	if(!block_size[typeSpoolFile][spool_index]) {
		extern char opt_spooldir_main[1024];
		struct stat fi;
		if(!stat(opt_spooldir_main, &fi)) {
			block_size[typeSpoolFile][spool_index] = fi.st_blksize;
		} else {
			block_size[typeSpoolFile][spool_index] = -1;
		}
	}
	if(fileSize >= 0) {
		if(block_size[typeSpoolFile][spool_index] > 0) {
			int bs = block_size[typeSpoolFile][spool_index];
			if(fileSize == 0) {
				fileSize = bs;
			} else {
				fileSize = (fileSize / bs * bs) + (fileSize % bs ? bs : 0);
			}
		}
		fileSize += (dirItemSize == -1 ? 100 : dirItemSize); // inode / directory item size
	}
	return(fileSize);
}

long long GetFreeDiskSpace(const char* absoluteFilePath) {
	struct statvfs buf;
	if(!statvfs(absoluteFilePath, &buf)) {
		unsigned long long blksize, freeblks, free;
		blksize = buf.f_bsize;
		freeblks = buf.f_bavail;
		free = freeblks*blksize;
		return free;
	} else {
		return -1;
	}
}

double GetFreeDiskSpace_GB(const char* absoluteFilePath) {
	struct statvfs buf;
	if(!statvfs(absoluteFilePath, &buf)) {
		return (double)buf.f_bavail * buf.f_bsize / (1024 * 1024 * 1024);
	} else {
		return -1;
	}
}

double GetFreeDiskSpace_perc(const char* absoluteFilePath) {
	struct statvfs buf;
	if(!statvfs(absoluteFilePath, &buf) && buf.f_blocks > 0) {
		return (double)buf.f_bavail / buf.f_blocks * 100;
	} else {
		return -1;
	}
}

long long GetTotalDiskSpace(const char* absoluteFilePath) {
	struct statvfs buf;
	if(!statvfs(absoluteFilePath, &buf)) {
		unsigned long long blksize, blocks, disk_size;
		blksize = buf.f_bsize;
		blocks = buf.f_blocks;
		disk_size = blocks*blksize;
		return disk_size;
	} else {
		return -1;
	}
}

double GetTotalDiskSpace_GB(const char* absoluteFilePath) {
	struct statvfs buf;
	if(!statvfs(absoluteFilePath, &buf)) {
		return((double)buf.f_blocks * buf.f_bsize / (1024 * 1024 * 1024));
	} else {
		return -1;
	}
}

bool lseek(int fd, u_int64_t seekPos) {
	#if !SIZEOF_POINTER_IS_8
		if(!seekPos) {
			if(lseek(fd, 0, SEEK_SET) == -1) {
				return(false);
			}
			return(true);
		}
		int counterSeek = 0;
		while(seekPos) {
			u_int64_t _seek = min((unsigned long long)seekPos, 2000000000ull);
			if(lseek(fd, _seek, counterSeek ? SEEK_CUR : SEEK_SET) == -1) {
				return(false);
			}
			seekPos -= _seek;
			++counterSeek;
		}
	#else
		if(lseek(fd, seekPos, SEEK_SET) == -1) {
			return(false);
		}
	#endif
	return(true);
}

string GetStringMD5(std::string str) {
	MD5_CTX ctx;
	MD5_Init(&ctx);
	MD5_Update(&ctx, (void*)str.c_str(), str.length());
	unsigned char _md5[MD5_DIGEST_LENGTH];
	MD5_Final(_md5, &ctx);
	return(MD5_String(_md5));
}

string GetFileMD5(std::string filename) {
	long long fileSize = GetFileSize(filename);
	if(!fileSize) {
		return("");
	}
	FILE *fileHandle = fopen(filename.c_str(), "rb");
	if(!fileHandle) {
		return("");
	}
	MD5_CTX ctx;
	MD5_Init(&ctx);
	char *fileBuffer = new FILE_LINE(38002) char[fileSize];
	fread(fileBuffer, 1, fileSize, fileHandle);
	fclose(fileHandle);
	MD5_Update(&ctx, fileBuffer, fileSize);
	delete [] fileBuffer;
	unsigned char _md5[MD5_DIGEST_LENGTH];
	MD5_Final(_md5, &ctx);
	return(MD5_String(_md5));
}

string GetDataMD5(u_char *data, u_int32_t datalen) {
	MD5_CTX ctx;
	MD5_Init(&ctx);
	MD5_Update(&ctx, data, datalen);
	unsigned char _md5[MD5_DIGEST_LENGTH];
	MD5_Final(_md5, &ctx);
	return(MD5_String(_md5));
}

string GetDataMD5(u_char *data, u_int32_t datalen,
		  u_char *data2, u_int32_t data2len,
		  u_char *data3, u_int32_t data3len) {
	MD5_CTX ctx;
	MD5_Init(&ctx);
	MD5_Update(&ctx, data, datalen);
	if(data2 && data2len) {
		MD5_Update(&ctx, data2, data2len);
	}
	if(data3 && data3len) {
		MD5_Update(&ctx, data3, data3len);
	}
	unsigned char _md5[MD5_DIGEST_LENGTH];
	MD5_Final(_md5, &ctx);
	return(MD5_String(_md5));
}

string GetStringSHA256(std::string str) {
	#ifdef HAVE_OPENSSL
	unsigned char hash[SHA256_DIGEST_LENGTH];
	SHA256_CTX sha256;
	SHA256_Init(&sha256);
	SHA256_Update(&sha256, str.c_str(), str.length());
	SHA256_Final(hash, &sha256);
	char outputBuffer[65];
	for(int i = 0; i < SHA256_DIGEST_LENGTH; i++) {
		sprintf(outputBuffer + (i * 2), "%02x", hash[i]);
	}
	outputBuffer[64] = 0;
	return(outputBuffer);
	#else
	return("");
	#endif
}

#pragma GCC push_options
#pragma GCC optimize ("-O3")
u_int32_t checksum32buf(char *buf, size_t len) {
	register u_int16_t cheksum32 = 0;
	for(size_t i = 0; i < len; i++, buf++) {
		cheksum32 += (signed char)*buf;
	}
	return(cheksum32);
}
#pragma GCC pop_options

tm stringToTm(const char *timeStr) {
	int year, month, day, hour, min, sec;
	hour = min = sec = 0;
	sscanf(timeStr, "%d-%d-%d %d:%d:%d", &year, &month, &day, &hour, &min, &sec);
	struct tm dateTime;
	memset(&dateTime, 0, sizeof(dateTime));
	dateTime.tm_year = year - 1900;
	dateTime.tm_mon = month - 1;  
	dateTime.tm_mday = day;
	dateTime.tm_wday = 0;
	dateTime.tm_hour = hour; 
	dateTime.tm_min = min; 
	dateTime.tm_sec = sec;
	mktime(&dateTime);
	return(dateTime);
}

time_t stringToTime(const char *timeStr, bool useGlobalTimeCache) {
	int year, month, day, hour, min, sec;
	hour = min = sec = 0;
	sscanf(timeStr, "%d-%d-%d %d:%d:%d", &year, &month, &day, &hour, &min, &sec);
	time_t now;
	time(&now);
	struct tm dateTime = time_r(&now, NULL, useGlobalTimeCache);
	dateTime.tm_year = year - 1900;
	dateTime.tm_mon = month - 1;  
	dateTime.tm_mday = day;
	dateTime.tm_wday = 0;
	dateTime.tm_hour = hour; 
	dateTime.tm_min = min;
	dateTime.tm_sec = sec;
	dateTime.tm_isdst = -1;
	return(mktime(&dateTime));
}

struct tm getDateTime(u_int64_t us) {
	return(getDateTime((time_t)(us / 1000000)));
}

struct tm getDateTime(time_t time) {
	return(time_r(&time));
}

struct tm getDateTime(const char *timeStr) {
	return(getDateTime(stringToTime(timeStr)));
}

int getNumberOfDayToNow(const char *date) {
	int year, month, day;
	sscanf(date, "%d-%d-%d", &year, &month, &day);
	time_t now;
	time(&now);
	struct tm dateTime = time_r(&now);
	dateTime.tm_year = year - 1900;
	dateTime.tm_mon = month - 1;  
	dateTime.tm_mday = day;
	dateTime.tm_wday = 0;
	dateTime.tm_hour = 0; 
	dateTime.tm_min = 0; 
	dateTime.tm_sec = 0;
	return(difftime(now, mktime(&dateTime)) / (24 * 60 * 60));
}

int getNumberOfDayFromNow(const char *date) {
	int year, month, day;
	sscanf(date, "%d-%d-%d", &year, &month, &day);
	time_t now;
	time(&now);
	struct tm dateTime = time_r(&now);
	dateTime.tm_year = year - 1900;
	dateTime.tm_mon = month - 1;  
	dateTime.tm_mday = day;
	dateTime.tm_wday = 0;
	dateTime.tm_hour = 0; 
	dateTime.tm_min = 0; 
	dateTime.tm_sec = 0;
	return(difftime(mktime(&dateTime), now) / (24 * 60 * 60));
}

int getNumberOfHourToNow(const char *date, int hour) {
	int year, month, day;
	sscanf(date, "%d-%d-%d", &year, &month, &day);
	time_t now;
	time(&now);
	struct tm dateTime = time_r(&now);
	dateTime.tm_year = year - 1900;
	dateTime.tm_mon = month - 1;  
	dateTime.tm_mday = day;
	dateTime.tm_wday = 0;
	dateTime.tm_hour = hour; 
	dateTime.tm_min = 0; 
	dateTime.tm_sec = 0;
	return(difftime(now, mktime(&dateTime)) / (60 * 60));
}

string getActDateTimeF(bool useT_symbol) {
	time_t actTime = time(NULL);
	struct tm actTimeInfo = time_r(&actTime);
	char dateTimeF[20];
	strftime(dateTimeF, 20, 
		 useT_symbol ? "%Y-%m-%dT%T" : "%Y-%m-%d %T", 
		 &actTimeInfo);
	return(dateTimeF);
}

tm getEasterMondayDate(unsigned year, int decDays, const char *timezone) {
	tm rslt;
	memset(&rslt, 0, sizeof(rslt));
	if(year < 1900 || year > 2099) {
		return(rslt);
	}
	int m = 24;
	int n = 5;
	int a = year % 19;
	int b = year % 4;
	int c = year % 7;
	int d = (19 * a + m) % 30;
	int e = (2 * b + 4 * c + 6 * d + n) % 7;
	int v = 81 + d + e;
	if(v > 115 || (v == 115 && d == 28 && e == 6 && a > 10)) {
		v = v - 7;
	}
	if(!(year % 4) && (year % 100 || !(year % 400))) {
		v++;
	}
	rslt.tm_year = year - 1900;
	rslt.tm_mon = 0;  
	rslt.tm_mday = 1;
	rslt.tm_wday = 0;
	rslt.tm_hour = 0; 
	rslt.tm_min = 0; 
	rslt.tm_sec = 0;
	time_t time_s = mktime(&rslt, timezone);
	time_s += (v - decDays) * 60 * 60 * 24;
	rslt = time_r(&time_s, timezone ? timezone : "local");
	return(rslt);
}

bool isEasterMondayDate(tm &date, int decDays, const char *timezone) {
	tm ed = getEasterMondayDate(date.tm_year + 1900, decDays, timezone);
	return(ed.tm_year == date.tm_year &&
	       ed.tm_mon == date.tm_mon &&
	       ed.tm_mday == date.tm_mday);
}

tm getBeginDate(tm dateTime, const char *timezone) {
	tm rslt = dateTime;
	rslt.tm_hour = 0;
	rslt.tm_min = 0;
	rslt.tm_sec = 0;
	time_t time_s = mktime(&rslt, timezone);
	rslt = time_r(&time_s, timezone ? timezone : "local");
	rslt.tm_hour = 0;
	rslt.tm_min = 0;
	rslt.tm_sec = 0;
	return(rslt);
}

tm getNextBeginMonth(tm dateTime, const char *timezone) {
	tm rslt = dateTime;
	rslt.tm_hour = 0;
	rslt.tm_min = 0;
	rslt.tm_sec = 0;
	if(rslt.tm_mon < 11) {
		++rslt.tm_mon;
	} else {
		rslt.tm_mon = 0;
		++rslt.tm_year;
	}
	rslt.tm_mday = 1;
	return(rslt);
}

tm getNextBeginDate(tm dateTime, const char *timezone) {
	tm rslt = dateTime;
	rslt.tm_hour = 0;
	rslt.tm_min = 0;
	rslt.tm_sec = 0;
	time_t time_s = mktime(&rslt, timezone);
	time_s += 60 * 60 * 36;
	rslt = time_r(&time_s, timezone ? timezone : "local");
	rslt.tm_hour = 0;
	rslt.tm_min = 0;
	rslt.tm_sec = 0;
	return(rslt);
}

tm getPrevBeginDate(tm dateTime, const char *timezone) {
	tm rslt = dateTime;
	rslt.tm_hour = 0;
	rslt.tm_min = 0;
	rslt.tm_sec = 0;
	time_t time_s = mktime(&rslt, timezone);
	time_s -= 60 * 60 * 12;
	rslt = time_r(&time_s, timezone ? timezone : "local");
	rslt.tm_hour = 0;
	rslt.tm_min = 0;
	rslt.tm_sec = 0;
	return(rslt);
}

tm getNextBeginHour(tm dateTime, const char *timezone) {
	tm rslt = dateTime;
	rslt.tm_min = 0;
	rslt.tm_sec = 0;
	time_t time_s = mktime(&rslt, timezone);
	time_s += 60 * 60;
	rslt = time_r(&time_s, timezone ? timezone : "local");
	rslt.tm_min = 0;
	rslt.tm_sec = 0;
	return(rslt);
}

tm dateTimeAdd(tm dateTime, unsigned add_s, const char *timezone) {
	time_t time_s = mktime(&dateTime, timezone);
	time_s += add_s;
	return(time_r(&time_s, timezone ? timezone : "local"));
}

double diffTime(tm time1, tm time0, const char *timezone) {
	return(difftime(mktime(&time1, timezone), mktime(&time0, timezone)));
}

unsigned long getUptime() {
	extern time_t startTime;
	time_t actTime;
	time(&actTime);
	return(actTime - startTime);
}


bool changePacketPayload(u_char *packet, pcap_pkthdr *header,
			 u_char *payload_new, unsigned payload_new_len,
			 u_char **packet_new, pcap_pkthdr **header_new,
			 u_int16_t dlt, u_int16_t header_ip_encaps_offset, u_int16_t header_ip_offset,
			 bool sip) {
	*packet_new = NULL;
	*header_new = NULL;
	if(!packet || !header || (payload_new_len > 0 && !payload_new)) {
		return(false);
	}
	unsigned caplen = header->caplen;
	if(header_ip_encaps_offset == 0 || header_ip_encaps_offset == 0xFFFF) {
		u_int16_t protocol = 0;
		u_int16_t vlan = VLAN_UNSET;
		if(!parseEtherHeader(dlt, packet, caplen,
				     NULL, NULL,
				     header_ip_encaps_offset, protocol, vlan)) {
			return(false);
		}
		if(protocol != ETHERTYPE_IP
		   && protocol != ETHERTYPE_IPV6
		   ) {
			return(false);
		}
	}
	if(header_ip_encaps_offset == 0xFFFF ||
	   caplen <= header_ip_encaps_offset ||
	   caplen - header_ip_encaps_offset < sizeof(iphdr2)) {
		return(false);
	}
	bool has_target_offset = (header_ip_offset != 0 && header_ip_offset != 0xFFFF);
	if(has_target_offset && header_ip_encaps_offset > header_ip_offset) {
		return(false);
	}
	unsigned h_ip_counter = 0;
	unsigned h_ip_offsets[20];
	unsigned h_ip_offset = header_ip_encaps_offset;
	iphdr2 *first_ip = (iphdr2*)(packet + h_ip_offset);
	if(!first_ip->version_is_ok() ||
	   (first_ip->version == 6 && caplen - h_ip_offset < sizeof(ip6hdr2))) {
		return(false);
	}
	while(h_ip_counter < sizeof(h_ip_offsets) / sizeof(h_ip_offsets[0])) {
		h_ip_offsets[h_ip_counter] = h_ip_offset;
		++h_ip_counter;
		if((has_target_offset && h_ip_offset >= header_ip_offset) ||
		   h_ip_counter >= sizeof(h_ip_offsets) / sizeof(h_ip_offsets[0])) {
			break;
		}
		int next_h_ip_offset = findNextHeaderIp((iphdr2*)(packet + h_ip_offset), h_ip_offset,
							packet, caplen, NULL);
		if(next_h_ip_offset > 0 &&
		   (unsigned)next_h_ip_offset <= caplen - h_ip_offset &&
		   caplen - h_ip_offset - (unsigned)next_h_ip_offset >= sizeof(iphdr2) &&
		   (!has_target_offset || h_ip_offset + (unsigned)next_h_ip_offset <= header_ip_offset)) {
			unsigned next_off = h_ip_offset + (unsigned)next_h_ip_offset;
			iphdr2 *next_ip = (iphdr2*)(packet + next_off);
			if(!next_ip->version_is_ok() ||
			   (next_ip->version == 6 && caplen - next_off < sizeof(ip6hdr2))) {
				break;
			}
			h_ip_offset = next_off;
		} else {
			break;
		}
	}
	unsigned target_ip_offset = has_target_offset ? header_ip_offset : h_ip_offset;
	if(!h_ip_counter || h_ip_offsets[h_ip_counter - 1] != target_ip_offset) {
		return(false);
	}
	iphdr2 *h_ip = (iphdr2*)(packet + target_ip_offset);
	unsigned ip_rem = caplen - target_ip_offset;
	u_int8_t ip_proto = 0;
	u_int16_t ip_hdr_size = h_ip->get_hdr_size(&ip_proto, ip_rem);
	if(ip_hdr_size == (u_int16_t)-1 || ip_rem < ip_hdr_size) {
		return(false);
	}
	u_int8_t proto = (ip_proto != IPPROTO_ESP) ? ip_proto : h_ip->get_protocol(ip_rem);
	udphdr2 *h_udp = NULL;
	tcphdr2 *h_tcp = NULL;
	u_char *data = NULL;
	unsigned datalen = 0;
	if(proto == IPPROTO_UDP) {
		if(ip_rem < (unsigned)ip_hdr_size + sizeof(udphdr2)) {
			return(false);
		}
		h_udp = (udphdr2*)((u_char*)h_ip + ip_hdr_size);
		datalen = get_udp_data_len(h_ip, h_udp, (char**)&data, packet, caplen);
	} else if(proto == IPPROTO_TCP) {
		if(ip_rem < (unsigned)ip_hdr_size + sizeof(tcphdr2)) {
			return(false);
		}
		h_tcp = (tcphdr2*)((u_char*)h_ip + ip_hdr_size);
		unsigned tcp_hdr_len = get_tcp_header_len(h_tcp);
		if(tcp_hdr_len < sizeof(tcphdr2) || ip_rem < (unsigned)ip_hdr_size + tcp_hdr_len) {
			return(false);
		}
		datalen = get_tcp_data_len(h_ip, h_tcp, (char**)&data, packet, caplen);
	} else {
		return(false);
	}
	if(!data || data < packet || (unsigned)(data - packet) > caplen) {
		return(false);
	}
	unsigned data_offset = (unsigned)(data - packet);
	if(datalen > caplen - data_offset) {
		return(false);
	}
	if(payload_new_len != datalen) {
		int64_t diffLen = (int64_t)payload_new_len - (int64_t)datalen;
		int64_t packet_new_len_64 = (int64_t)caplen + diffLen;
		if(packet_new_len_64 < (int64_t)data_offset || packet_new_len_64 > 0xFFFFFFFFLL) {
			return(false);
		}
		unsigned packet_new_len = (unsigned)packet_new_len_64;
		unsigned packet_new_data_len = packet_new_len - data_offset;
		*header_new = new FILE_LINE(0) pcap_pkthdr;
		memcpy(*header_new, header, sizeof(pcap_pkthdr));
		*packet_new = new FILE_LINE(0) u_char[packet_new_len];
		memset(*packet_new, 0, packet_new_len);
		if(data_offset > 0) {
			memcpy(*packet_new, packet, data_offset);
		}
		if(payload_new_len > 0) {
			memcpy(*packet_new + data_offset, payload_new, min(payload_new_len, packet_new_data_len));
		}
		for(unsigned i = 0; i < h_ip_counter; i++) {
			if(h_ip_offsets[i] >= packet_new_len || packet_new_len - h_ip_offsets[i] < sizeof(iphdr2)) {
				continue;
			}
			iphdr2 *h_ip_orig = (iphdr2*)(packet + h_ip_offsets[i]);
			unsigned orig_ip_rem = caplen - h_ip_offsets[i];
			iphdr2 *h_ip_new = (iphdr2*)(*packet_new + h_ip_offsets[i]);
			unsigned new_ip_rem = packet_new_len - h_ip_offsets[i];
			if(!h_ip_new->version_is_ok() ||
			   (h_ip_new->version == 6 && new_ip_rem < sizeof(ip6hdr2))) {
				continue;
			}
			u_int8_t cur_proto = 0;
			u_int16_t cur_hdr_size = h_ip_orig->get_hdr_size(&cur_proto, orig_ip_rem);
			u_int8_t cur_l4_proto = (cur_proto != IPPROTO_ESP) ? cur_proto : h_ip_orig->get_protocol(orig_ip_rem);
			u_int32_t old_tot_len = h_ip_new->get_tot_len();
			bool unspec_tot_len = (h_ip_new->version == 4 && old_tot_len == 0) ||
					      (h_ip_new->version == 6 && old_tot_len == sizeof(ip6hdr2) && cur_proto != IPPROTO_ESP);
			if(!unspec_tot_len) {
				u_int32_t min_tot_len = (h_ip_new->version == 6) ? sizeof(ip6hdr2) : sizeof(iphdr2);
				u_int32_t max_tot_len = (h_ip_new->version == 6) ? (0xFFFFu + sizeof(ip6hdr2)) : 0xFFFFu;
				int64_t new_tot_len = (int64_t)old_tot_len + diffLen;
				if(new_tot_len >= (int64_t)min_tot_len && new_tot_len <= (int64_t)max_tot_len) {
					h_ip_new->set_tot_len((u_int32_t)new_tot_len);
				}
			}
			h_ip_new->set_check(0);
			if(cur_hdr_size != (u_int16_t)-1) {
				if(cur_l4_proto == IPPROTO_UDP && new_ip_rem >= (unsigned)cur_hdr_size + sizeof(udphdr2)) {
					udphdr2* h_udp_new = (udphdr2*)((u_char*)h_ip_new + cur_hdr_size);
					u_int16_t old_udp_len = ntohs(h_udp_new->len);
					if(old_udp_len != 0) {
						int64_t new_udp_len = (int64_t)old_udp_len + diffLen;
						if(new_udp_len >= (int64_t)sizeof(udphdr2) && new_udp_len <= 0xFFFF) {
							h_udp_new->len = htons((u_int16_t)new_udp_len);
						}
					}
					h_udp_new->check = 0;
				} else if(cur_l4_proto == IPPROTO_TCP && new_ip_rem >= (unsigned)cur_hdr_size + sizeof(tcphdr2)) {
					tcphdr2* h_tcp_new = (tcphdr2*)((u_char*)h_ip_new + cur_hdr_size);
					h_tcp_new->check = 0;
				}
			}
		}
		(*header_new)->caplen = packet_new_len;
		int64_t new_hdr_len = (int64_t)(*header_new)->len + diffLen;
		(*header_new)->len = (new_hdr_len >= (int64_t)packet_new_len && new_hdr_len <= 0xFFFFFFFFLL) ?
				     (u_int32_t)new_hdr_len :
				     packet_new_len;
	} else {
		if(payload_new_len > 0) {
			memcpy(data, payload_new, min(caplen - data_offset, payload_new_len));
		}
	}
	return(true);
}


PcapDumper::PcapDumper(eTypePcapDump type, Call_abstract *call) {
	this->typeSpoolFile = tsf_na;
	this->type = type;
	this->call = call;
	this->capsize = 0;
	this->size = 0;
	this->handle = NULL;
	this->openError = false;
	this->openAttempts = 0;
	this->state = state_na;
	this->existsContent = false;
	this->dlt = -1;
	this->lastTimeSyslog = 0;
	this->_bufflength = -1;
	this->_asyncwrite = type == na && !call ? 0 : -1;
	this->_typeCompress = FileZipHandler::compress_default;
	this->_sync_tcp_seq = 0;
}

PcapDumper::~PcapDumper() {
	if(this->handle) {
		this->close();
	}
}

bool PcapDumper::open(eTypeSpoolFile typeSpoolFile, const char *fileName, pcap_t *useHandle, int useDlt, string *error) {
	#if DEBUG_ASYNC_TAR_WRITE
	if((this->type == sip || this->type == rtp) && call) {
		call->addPFlag(this->type - 1, Call_abstract::_p_flag_dumper_open);
	}
	#endif
	if(this->type == rtp && this->openAttempts >= 10) {
		return(false);
	}
	if(this->handle) {
		this->close();
		syslog(LOG_NOTICE, "pcapdumper: reopen %s -> %s", this->fileName.c_str(), fileName);
	}
	/* disable - too slow
	if(file_exists((char*)fileName)) {
		if(verbosity > 2) {
			syslog(LOG_NOTICE,"pcapdumper: [%s] already exists, not overwriting", fileName);
		}
	}
	*/
	extern pcap_t *global_pcap_handle_dead_EN10MB;
	pcap_t *_handle = enable_convert_dlt_sll_to_en10(useDlt) || !useHandle ?
			   global_pcap_handle_dead_EN10MB : 
			   useHandle;
	this->capsize = 0;
	this->size = 0;
	string errorString;
	this->dlt = convert_dlt_sll_to_en10(useDlt);
	pcap_dumper_t *opened_handle = __pcap_dump_open(_handle, typeSpoolFile, fileName, this->dlt, &errorString,
							_bufflength, _asyncwrite, _typeCompress,
							call, this->type);
	++this->openAttempts;
	this->typeSpoolFile = typeSpoolFile;
	this->fileName = fileName;
	if(!opened_handle) {
		if(this->type != rtp || !this->openError) {
			const char *openError = opt_pcap_dump_bufflength ?
						 errorString.c_str() : 
						 __pcap_geterr(_handle);
			if(error) {
				*error = openError;
			} else {
				syslog(LOG_NOTICE, "pcapdumper: error open dump handle to file %s - %s", fileName, openError);
			}
		}
		this->openError = true;
		VM_ATOMIC_STORE_RELEASE(this->handle, (pcap_dumper_t*)NULL);
		return(false);
	}
	this->state = state_open;
	VM_ATOMIC_STORE_RELEASE(this->handle, opened_handle);
	#if DEBUG_ASYNC_TAR_WRITE
	if((this->type == sip || this->type == rtp) && call) {
		call->addPFlag(this->type - 1, Call_abstract::_p_flag_dumper_open_ok);
	}
	#endif
	return(true);
}

bool PcapDumper::getEnableAsyncWrite() {
	if(this->_asyncwrite < 0) {
		if(opt_pcap_dump_bufflength) {
			FileZipHandler *handler = (FileZipHandler*)this->handle;
			return(handler->enableAsyncWrite);
		} else {
			return(opt_pcap_dump_asyncwrite);
		}
	} else {
		return(this->_asyncwrite);
	}
}

#define PCAP_DUMPER_PACKET_HEADER_SIZE 16
#define PCAP_DUMPER_HEADER_SIZE 24

bool incorrectCaplenDetected = false;

bool PcapDumper::dump(pcap_pkthdr* header, const u_char *packet, int dlt, bool allPackets,
		      u_char *data, unsigned int datalen, u_int32_t forceDatalen,
		      vmIP saddr, vmIP daddr, vmPort source, vmPort dest,
		      bool istcp, u_int8_t forceVirtualUdp, timeval *ts, int *error) {
	extern int opt_convert_dlt_sll_to_en10;
	if(if_unlikely(convert_dlt_sll_to_en10(dlt) != this->dlt)) {
		static u_int64_t lastTimeDltSyslog = 0;
		u_int64_t actTime = getTimeMS();
		if(actTime - 1000 > lastTimeSyslog &&
		   actTime - 10000 > lastTimeDltSyslog) {
			syslog(LOG_NOTICE, "warning - use dlt (%i) for pcap %s created for dlt (%i) - packet will not be saved%s",
			       dlt, this->fileName.c_str(), this->dlt,
			       !opt_convert_dlt_sll_to_en10 && 
			       (((dlt == DLT_LINUX_SLL || dlt == DLT_LINUX_SLL2) && this->dlt == DLT_EN10MB) || 
				(dlt == DLT_EN10MB && (this->dlt == DLT_LINUX_SLL || this->dlt == DLT_LINUX_SLL2))) ?
			        "; try configuration option convert_dlt_sll2en10 = yes" :
				"");
			lastTimeSyslog = actTime;
			lastTimeDltSyslog = actTime;
		}
		if(error) *error = error_dlt;
		return(false);
	}
	#if DEBUG_ASYNC_TAR_WRITE
	if((this->type == sip || this->type == rtp) && call) {
		call->addPFlag(this->type - 1, Call_abstract::_p_flag_dumper_dump);
	}
	#endif
	bool rslt = true;
	if(error) *error = error_na;
	extern unsigned int opt_maxpcapsize_mb;
	if(if_likely(this->handle)) {
		if(if_likely(allPackets ||
			     (header->caplen > 0 && header->caplen <= header->len))) {
			if(if_likely(!opt_maxpcapsize_mb || this->capsize < opt_maxpcapsize_mb * 1024 * 1024)) {
				this->existsContent = true;
				extern bool opt_virtualudppacket;
				u_char *packets_alloc[3];
				pcap_pkthdr *headers_alloc[3];
				int packets_alloc_counter = 0;
				bool createdVirtualUdpPacket = false;
				if(if_unlikely(enable_convert_dlt_sll_to_en10(dlt) && header->caplen > 16)) {
					u_char *packet_mod = new FILE_LINE(0) u_char[header->caplen + 1000]; // allocation reserve due to ticket VS-1508
					pcap_pkthdr *header_mod = new FILE_LINE(0) pcap_pkthdr;
					packet_convert_dlt_sll_to_en10(packet, packet_mod, header, header_mod);
					packet = packet_mod;
					header = header_mod;
					dlt = DLT_EN10MB;
					packets_alloc[packets_alloc_counter] = (u_char*)packet;
					headers_alloc[packets_alloc_counter] = header;
					++packets_alloc_counter;
				}
				if(if_unlikely((opt_virtualudppacket || forceVirtualUdp) && packet && data && datalen)) {
					u_int16_t header_ip_offset = 0;
					u_int16_t protocol = 0;
					u_int16_t vlan = VLAN_UNSET;
					if(parseEtherHeader(dlt, (u_char*)packet, header->caplen,
							    NULL, NULL,
							    header_ip_offset, protocol, vlan) &&
					   header_ip_offset != 0xFFFF &&
					   header_ip_offset <= header->caplen) {
						bool need_virtual_udp = (forceDatalen && forceDatalen < datalen) || forceVirtualUdp == 2;
						if(!need_virtual_udp) {
							unsigned ip_rem = header->caplen - header_ip_offset;
							if(ip_rem < sizeof(iphdr2)) {
								need_virtual_udp = true;
							} else {
								iphdr2 *header_ip = (iphdr2*)(packet + header_ip_offset);
								if(!header_ip->version_is_ok() ||
								   (header_ip->version == 6 && ip_rem < sizeof(ip6hdr2))) {
									need_virtual_udp = true;
								} else {
									u_int16_t iphdrSize = header_ip->get_hdr_size(NULL, ip_rem);
									if(iphdrSize == (u_int16_t)-1 ||
									   iphdrSize > ip_rem) {
										need_virtual_udp = true;
									} else if(istcp) {
										if(ip_rem - iphdrSize < sizeof(tcphdr2)) {
											need_virtual_udp = true;
										} else {
											unsigned tcpHdrSize = ((tcphdr2*)(packet + header_ip_offset + iphdrSize))->doff * 4;
											if(tcpHdrSize < sizeof(tcphdr2) ||
											   tcpHdrSize > ip_rem - iphdrSize ||
											   (u_int64_t)header_ip_offset + iphdrSize + tcpHdrSize + datalen != header->caplen) {
												need_virtual_udp = true;
											}
										}
									} else {
										if(ip_rem - iphdrSize < sizeof(udphdr2) ||
										   (u_int64_t)header_ip_offset + iphdrSize + sizeof(udphdr2) + datalen != header->caplen) {
											need_virtual_udp = true;
										}
									}
								}
							}
						}
						if(need_virtual_udp) {
							unsigned datalen_orig = datalen;
							if(forceDatalen && forceDatalen < datalen) {
								datalen = forceDatalen;
							}
							u_char *packet_mod;
							pcap_pkthdr *header_mod;
							createSimpleUdpDataPacket(header_ip_offset,  &header_mod, &packet_mod,
										  (u_char*)packet, data, datalen, datalen_orig,
										  saddr, daddr, source, dest,
										  ts && isSetTimeval(ts) ? ts->tv_sec : header->ts.tv_sec, 
										  ts && isSetTimeval(ts) ? ts->tv_usec : header->ts.tv_usec);
							packet = packet_mod;
							header = header_mod;
							packets_alloc[packets_alloc_counter] = (u_char*)packet;
							headers_alloc[packets_alloc_counter] = header;
							++packets_alloc_counter;
							createdVirtualUdpPacket = true;
							extern bool opt_check_sip_complete_in_virtual_packet;
							extern char *sipportmatrix;
							if(opt_check_sip_complete_in_virtual_packet && data && datalen > 0 &&
							   (sipportmatrix[source] || sipportmatrix[dest]) &&
							   check_sip((char*)data, datalen, NULL, istcp) &&
							   !TcpReassemblySip::_checkSip(data, datalen, TcpReassemblySip::_chssm_strict)) {
								syslog(LOG_NOTICE, "pcapdumper: pcap file %s contains incomplete sip packet (datalen %u, %s:%u -> %s:%u)",
								       fileName.c_str(), datalen,
								       saddr.getString().c_str(), source.getPort(),
								       daddr.getString().c_str(), dest.getPort());
							}
						}
					}
				}
				extern bool opt_pcap_dump_fix_tcp_seq_ack;
				if(if_unlikely(opt_pcap_dump_fix_tcp_seq_ack && this->type == sip && istcp && !createdVirtualUdpPacket)) {
					u_char *packet_mod;
					pcap_pkthdr *header_mod;
					if(fixSyntheticTcpSeqAck(dlt, packet, header, &packet_mod, &header_mod)) {
						packet = packet_mod;
						header = header_mod;
						packets_alloc[packets_alloc_counter] = (u_char*)packet;
						headers_alloc[packets_alloc_counter] = header;
						++packets_alloc_counter;
					}
				}
				__pcap_dump((u_char*)this->handle, header, packet, allPackets);
				extern int opt_packetbuffered;
				if(if_unlikely(opt_packetbuffered)) {
					this->flush();
				}
				this->capsize += header->caplen + PCAP_DUMPER_PACKET_HEADER_SIZE;
				this->size += header->len + PCAP_DUMPER_PACKET_HEADER_SIZE;
				if(if_unlikely(packets_alloc_counter)) {
					for(int i = 0; i < packets_alloc_counter; i++) {
						delete [] packets_alloc[i];
						delete headers_alloc[i];
					}
				}
			} else {
				rslt = false;
				if(error) *error = error_maxcapsize;
			}
		} else {
			syslog(LOG_NOTICE, "pcapdumper: incorrect caplen/len (%u/%u) in %s", header->caplen, header->len, fileName.c_str());
			incorrectCaplenDetected = true;
			rslt = false;
			if(error) *error = error_caplen;
		}
		this->state = state_dump;
		#if DEBUG_ASYNC_TAR_WRITE
		if((this->type == sip || this->type == rtp) && call) {
			call->addPFlag(this->type - 1, Call_abstract::_p_flag_dumper_dump_end);
		}
		#endif
	}
	return(rslt);
}

bool PcapDumper::fixSyntheticTcpSeqAck(int dlt, const u_char *packet, pcap_pkthdr *header,
				       u_char **packet_new, pcap_pkthdr **header_new) {
	if(!packet || !header) {
		return(false);
	}
	u_int16_t header_ip_offset = 0;
	u_int16_t protocol = 0;
	u_int16_t vlan = VLAN_UNSET;
	if(!parseEtherHeader(dlt, (u_char*)packet, header->caplen, NULL, NULL, header_ip_offset, protocol, vlan) ||
	   header_ip_offset == 0xFFFF ||
	   header_ip_offset > header->caplen) {
		return(false);
	}
	unsigned ip_rem = header->caplen - header_ip_offset;
	if(ip_rem < sizeof(iphdr2)) {
		return(false);
	}
	iphdr2 *header_ip = (iphdr2*)(packet + header_ip_offset);
	if(!header_ip->version_is_ok() ||
	   (header_ip->version == 6 && ip_rem < sizeof(ip6hdr2))) {
		return(false);
	}
	if(header_ip->get_protocol(ip_rem) != IPPROTO_TCP) {
		return(false);
	}
	u_int16_t iphdrSize = header_ip->get_hdr_size(NULL, ip_rem);
	if(iphdrSize == (u_int16_t)-1 ||
	   iphdrSize > ip_rem ||
	   ip_rem - iphdrSize < sizeof(tcphdr2)) {
		return(false);
	}
	tcphdr2 *header_tcp = (tcphdr2*)((u_char*)header_ip + iphdrSize);
	unsigned tcp_hdr_size = header_tcp->doff * 4;
	if(tcp_hdr_size < sizeof(tcphdr2) ||
	   tcp_hdr_size > ip_rem - iphdrSize) {
		return(false);
	}
	if(header_tcp->seq || header_tcp->ack_seq) {
		return(false);
	}
	vmIPportLink dir(header_ip->get_saddr(), header_tcp->get_source(),
			 header_ip->get_daddr(), header_tcp->get_dest());
	vmIPportLink dir_rev(header_ip->get_daddr(), header_tcp->get_dest(),
			     header_ip->get_saddr(), header_tcp->get_source());
	unsigned tcp_data_len = ip_rem - iphdrSize - tcp_hdr_size;
	*packet_new = new FILE_LINE(0) u_char[header->caplen];
	*header_new = new FILE_LINE(0) pcap_pkthdr;
	memcpy(*packet_new, packet, header->caplen);
	**header_new = *header;
	tcphdr2 *header_tcp_new = (tcphdr2*)(*packet_new + header_ip_offset + iphdrSize);
	__SYNC_LOCK(this->_sync_tcp_seq);
	u_int32_t seq = this->tcp_seq_by_dir[dir];
	std::map<vmIPportLink, u_int32_t>::iterator iter_rev = this->tcp_seq_by_dir.find(dir_rev);
	u_int32_t ack = iter_rev != this->tcp_seq_by_dir.end() ? iter_rev->second : 0;
	this->tcp_seq_by_dir[dir] = seq + tcp_data_len;
	__SYNC_UNLOCK(this->_sync_tcp_seq);
	header_tcp_new->seq = htonl(seq);
	header_tcp_new->ack_seq = htonl(ack);
	return(true);
}

void PcapDumper::close(bool updateFilesQueue, bool removeFile) {
	#if DEBUG_ASYNC_TAR_WRITE
	if((this->type == sip || this->type == rtp) && call) {
		call->addPFlag(this->type - 1, Call_abstract::_p_flag_dumper_dump_close);
	}
	#endif
	pcap_dumper_t *closing_handle = this->handle;
	if(closing_handle) {
		#if DEBUG_ASYNC_TAR_WRITE
		if((this->type == sip || this->type == rtp) && call) {
			call->addPFlag(this->type - 1, Call_abstract::_p_flag_dumper_dump_close_2);
		}
		#endif
		bool is_async = this->getEnableAsyncWrite();
		if(!is_async) {
			VM_ATOMIC_STORE_RELEASE(this->handle, (pcap_dumper_t*)NULL);
			#if DEBUG_ASYNC_TAR_WRITE
			if((this->type == sip || this->type == rtp) && call) {
				call->addPFlag(this->type - 1, Call_abstract::_p_flag_dumper_dump_close_not_async);
			}
			#endif
			__pcap_dump_close(closing_handle, removeFile);
			if(removeFile && !opt_pcap_dump_bufflength && !this->fileName.empty()) {
				unlink(this->fileName.c_str());
			}
			VM_ATOMIC_STORE_RELEASE(this->state, state_close);
		} else {
			#if DEBUG_ASYNC_TAR_WRITE
			if((this->type == sip || this->type == rtp) && call) {
				call->addPFlag(this->type - 1, Call_abstract::_p_flag_dumper_dump_close_3);
			}
			#endif
			VM_ATOMIC_STORE_RELEASE(this->state, asyncClose ? state_do_close : state_close);
			VM_ATOMIC_STORE_RELEASE(this->handle, (pcap_dumper_t*)NULL);
			if(asyncClose) {
				#if DEBUG_ASYNC_TAR_WRITE
				if((this->type == sip || this->type == rtp) && call) {
					call->addPFlag(this->type - 1, Call_abstract::_p_flag_dumper_dump_close_4);
				}
				#endif
				if(this->call) {
					asyncClose->add(closing_handle, updateFilesQueue,
							this->call, this,
							this->typeSpoolFile, this->fileName.c_str(),
							0, removeFile);
					#if DEBUG_ASYNC_TAR_WRITE
					if((this->type == sip || this->type == rtp) && call) {
						call->addPFlag(this->type - 1, Call_abstract::_p_flag_dumper_dump_close_5);
					}
					#endif
				} else {
					asyncClose->add(closing_handle, false, NULL, NULL, tsf_na, this->fileName.c_str(), 0, removeFile);
				}
			}
			#if DEBUG_ASYNC_TAR_WRITE
			if((this->type == sip || this->type == rtp) && call) {
				call->addPFlag(this->type - 1, Call_abstract::_p_flag_dumper_dump_close_end);
			}
			#endif
		}
	}
}

void PcapDumper::flush() {
	__pcap_dump_flush(this->handle);
}

bool PcapDumper::flushToTar(volatile bool *donePtr) {
	extern int opt_pcap_dump_bufflength;
	if(!this->handle || !opt_pcap_dump_bufflength) {
		return(false);
	}
	return(((FileZipHandler*)this->handle)->flushToTar(donePtr));
}

bool PcapDumper::flushToDisk(volatile bool *donePtr) {
	if(!this->handle) {
		return(false);
	}
	extern int opt_pcap_dump_bufflength;
	if(!opt_pcap_dump_bufflength) {
		__pcap_dump_flush(this->handle);
		if(donePtr) {
			*donePtr = true;
		}
		return(true);
	}
	return(((FileZipHandler*)this->handle)->flushToDisk(donePtr));
}

void PcapDumper::remove() {
	if(this->handle) {
		this->close(false, true);
	}
}

void PcapDumper::setStateClose() {
	#if DEBUG_ASYNC_TAR_WRITE
	if((this->type == sip || this->type == rtp) && call) {
		call->addPFlag(this->type - 1, Call_abstract::_p_flag_dumper_set_state_close);
	}
	#endif
	VM_ATOMIC_STORE_RELEASE(this->state, state_close);
}


extern FileZipHandler::eTypeCompress opt_gzipGRAPH;

RtpGraphSaver::RtpGraphSaver(RTP *rtp) {
	this->typeSpoolFile = tsf_na;
	this->rtp = rtp;
	this->handle = NULL;
	this->existsContent = false;
	this->enableAutoOpen = false;
	this->state_async_close = _sac_na;
}

RtpGraphSaver::~RtpGraphSaver() {
	if(this->isOpen()) {
		this->close();
	}
}

bool RtpGraphSaver::open(eTypeSpoolFile typeSpoolFile, const char *fileName) {
	if(this->handle) {
		this->close();
		syslog(LOG_NOTICE, "graphsaver: reopen %s -> %s", this->fileName.c_str(), fileName);
	}
	/* disable - too slow
	if(file_exists((char*)fileName)) {
		if(verbosity > 2) {
			syslog(LOG_NOTICE,"graphsaver: [%s] already exists, not overwriting", fileName);
		}
	}
	*/
	FileZipHandler *opened_handle = new FILE_LINE(38003) FileZipHandler(opt_pcap_dump_bufflength, -1, opt_gzipGRAPH,
									    false, rtp && rtp->id.call_owner ? (Call*)rtp->id.call_owner : 0,
									    FileZipHandler::graph_rtp, rtp ? rtp->sdp.ssrc_index : 0);
	if(!opened_handle->open(typeSpoolFile, fileName)) {
		syslog(LOG_NOTICE, "graphsaver: error open file %s - %s", fileName, opened_handle->error.c_str());
		delete opened_handle;
		opened_handle = NULL;
	}
	this->typeSpoolFile = typeSpoolFile;
	this->fileName = fileName;
	VM_ATOMIC_STORE_RELEASE(this->handle, opened_handle);
	return(opened_handle != NULL);

}

void RtpGraphSaver::auto_open(eTypeSpoolFile typeSpoolFile, const char *fileName) {
	this->typeSpoolFile = typeSpoolFile;
	this->fileName = fileName;
	this->enableAutoOpen = true;
}

void RtpGraphSaver::write(char *buffer, int length) {
	if(if_unlikely(!this->isOpen())) {
		if(this->enableAutoOpen) {
			bool rsltOpen = this->open(this->typeSpoolFile, this->fileName.c_str());
			this->enableAutoOpen = false;
			if(rsltOpen) {
				extern unsigned int graph_version;
				this->write((char*)&graph_version, 4);
			} else {
				return;
			}
		} else {
			return;
		}
	}
	if(if_unlikely(!this->existsContent)) {
		this->existsContent = true;
	}
	this->handle->write(buffer, length);
}

void RtpGraphSaver::close(bool updateFilesQueue) {
	this->enableAutoOpen = false;
	if(this->isOpen()) {
		#if not EXPERIMENTAL_LITE_RTP_MOD
		uint16_t packetization = uint16_t(this->rtp->media.packetization);
		this->write((char*)&packetization, 2);
		#endif
		FileZipHandler *closing_handle = this->handle;
		if(!closing_handle->enableAsyncWrite) {
			VM_ATOMIC_STORE_RELEASE(this->handle, (FileZipHandler*)NULL);
			closing_handle->close();
			delete closing_handle;
		} else {
			long long closing_size = closing_handle->size;
			VM_ATOMIC_STORE_RELEASE(state_async_close, _sac_sent);
			VM_ATOMIC_STORE_RELEASE(this->handle, (FileZipHandler*)NULL);
			Call *call = (Call*)this->rtp->id.call_owner;
			if(call) {
				asyncClose->add(closing_handle, updateFilesQueue,
						call, this,
						this->typeSpoolFile, this->fileName.c_str(),
						closing_size);
			} else {
				asyncClose->add(closing_handle);
			}
			if(updateFilesQueue && !call) {
				syslog(LOG_ERR, "graphsaver: gfilename[%s] does not have owner", this->fileName.c_str());
			}
		}
	}
}

void RtpGraphSaver::clearAutoOpen() {
	this->enableAutoOpen = false;
}

AsyncClose::AsyncCloseItem::AsyncCloseItem(Call_abstract *call, PcapDumper *pcapDumper, RtpGraphSaver *graphSaver,
					   eTypeSpoolFile typeSpoolFile, const char *file, 
					   long long writeBytes) {
	this->call = call;
	if(call) {
		this->call_dirnamesqlfiles = call->dirnamesqlfiles();
		this->call_spoolindex =  call->getSpoolIndex();
		this->call_spooldir =  call->getSpoolDir(typeSpoolFile);
	} else {
		this->call_spoolindex = 0;
	}
	this->pcapDumper = pcapDumper;
	this->graphSaver = graphSaver;
	this->typeSpoolFile = typeSpoolFile;
	if(file) {
		this->file = file;
	}
	this->writeBytes = writeBytes;
	this->dataLength = 0;
}

void AsyncClose::AsyncCloseItem::addtofilesqueue() {
	if(!call) {
		return;
	}
	Call::_addtofilesqueue(this->typeSpoolFile, this->file, call_dirnamesqlfiles, this->writeBytes, call_spoolindex);
	extern char opt_cachedir[1024];
	if(opt_cachedir[0] != '\0') {
		Call::_addtocachequeue(this->file);
	}
}

void *AsyncClose_process(void *_startThreadData) {
	AsyncClose::StartThreadData *startThreadData = (AsyncClose::StartThreadData*)_startThreadData;
	startThreadData->asyncClose->processTask(startThreadData->threadIndex);
	return(NULL);
}

AsyncClose::AsyncClose() {
	maxPcapThreads = min((int)sysconf(_SC_NPROCESSORS_ONLN), AsyncClose_maxPcapThreads);
	countPcapThreads = 1;
	minPcapThreads = 1;
	for(int i = 0; i < AsyncClose_maxPcapThreads; i++) {
		_sync[i].init();
		threadId[i] = 0;
		memset(this->threadPstatData[i], 0, sizeof(this->threadPstatData[i]));
		useThread[i] = 0;
		activeThread[i] = 0;
		cpuPeak[i] = 0;
	}
	removeThreadProcessedAt_ms = 0;
	lastThreadOperationAt_s = 0;
}

AsyncClose::~AsyncClose() {
	for(int i = 0; i < AsyncClose_maxPcapThreads; i++) {
		while(q[i].size()) {
			AsyncCloseItem *item = q[i].front();
			item->processClose();
			delete item;
			q[i].pop_front();
		}
	}
}

void AsyncClose::startThreads(int countPcapThreads, int maxPcapThreads) {
	if(maxPcapThreads < this->maxPcapThreads) {
		this->maxPcapThreads = maxPcapThreads;
	}
	this->countPcapThreads = opt_pcap_dump_bufflength ?
				  min(this->maxPcapThreads, countPcapThreads) :
				  1;
	this->minPcapThreads = this->countPcapThreads;
	for(int i = 0; i < this->countPcapThreads; i++) {
		startThreadData[i].threadIndex = i;
		startThreadData[i].asyncClose = this;
		activeThread[i] = 1;
		vm_pthread_create("async store",
				  &this->thread[i], NULL, AsyncClose_process, &startThreadData[i], __FILE__, __LINE__);
	}
}

bool AsyncClose::addThread() {
	bool rslt = false;
	if(opt_pcap_dump_bufflength && countPcapThreads < maxPcapThreads &&
	   !removeThreadProcessedAt_ms) {
		startThreadData[countPcapThreads].threadIndex = countPcapThreads;
		startThreadData[countPcapThreads].asyncClose = this;
		useThread[countPcapThreads] = 0;
		activeThread[countPcapThreads] = 1;
		cpuPeak[countPcapThreads] = 0;
		memset(this->threadPstatData[countPcapThreads], 0, sizeof(this->threadPstatData[countPcapThreads]));
		vm_pthread_create("async store",
				  &this->thread[countPcapThreads], NULL, AsyncClose_process, &startThreadData[countPcapThreads], __FILE__, __LINE__);
		__SYNC_INC(countPcapThreads);
		lastThreadOperationAt_s = getTimeS_rdtsc();
		rslt = true;
	}
	return(rslt);
}

bool AsyncClose::removeThread() {
	bool rslt = false;
	if(opt_pcap_dump_bufflength && countPcapThreads > minPcapThreads &&
	   !removeThreadProcessedAt_ms && cpuPeak[countPcapThreads - 1] > 10 &&
	   lastThreadOperationAt_s + 60 < getTimeS_rdtsc()) {
		removeThreadProcessedAt_ms = getTimeMS_rdtsc();
		__SYNC_DEC(countPcapThreads);
		lastThreadOperationAt_s = getTimeS_rdtsc();
		rslt = true;
	}
	return(rslt);
}

void AsyncClose::processTask(int threadIndex) {
	extern int terminated_storing;
	this->threadId[threadIndex] = get_unix_tid();
	do {
		processAll(threadIndex);
		if(removeThreadProcessedAt_ms && removeThreadProcessedAt_ms + 1000 < getTimeMS_rdtsc() && 
		   threadIndex >= countPcapThreads) {
			lock(threadIndex);
			if(!useThread[threadIndex] || !q[threadIndex].size()) {
				activeThread[threadIndex] = 0;
				unlock(threadIndex);
				removeThreadProcessedAt_ms = 0;
				break;
			}
			unlock(threadIndex);
		}
		if(!terminated_storing) {
			uint32_t wake_tok = _wake[threadIndex].prepare_sleep();
			lock(threadIndex);
			bool is_empty = q[threadIndex].empty();
			unlock(threadIndex);
			if(is_empty && !terminated_storing) {
				_wake[threadIndex].sleep_if_marked(wake_tok, 50000);
			} else {
				_wake[threadIndex].cancel_sleep();
			}
		}
	} while(!terminated_storing);
}

void AsyncClose::processAll(int threadIndex) {
	extern unsigned opt_pcap_dump_asyncwrite_batch_limit;
	while(true) {
		lock(threadIndex);
		if(q[threadIndex].size()) {
			AsyncCloseItem *front_item = q[threadIndex].front();
			if(is_terminating() || front_item->process_ready()) {
				q[threadIndex].pop_front();
				sub_sizeOfDataInMemory(front_item->dataLength);
				unlock(threadIndex);
				front_item->process();
				delete front_item;
			} else {
				AsyncCloseItem *readyItem = NULL;
				FileZipHandler *readyHandler = NULL;
				unsigned counter = 0;
				bool batch_limit_stop = false;
				deque<AsyncCloseItem*>::iterator iter;
				for(iter = q[threadIndex].begin(); iter != q[threadIndex].end(); iter++) {
					if((*iter)->process_ready() && (*iter)->getHandler() != front_item->getHandler()) {
						readyHandler = (*iter)->getHandler();
						break;
					}
					if(opt_pcap_dump_asyncwrite_batch_limit && ++counter >= opt_pcap_dump_asyncwrite_batch_limit) {
						batch_limit_stop = true;
						break;
					}
				}
				if(readyHandler) {
					for(iter = q[threadIndex].begin(); iter != q[threadIndex].end();) {
						if((*iter)->getHandler() == readyHandler) {
							readyItem = *iter;
							q[threadIndex].erase(iter++);
							sub_sizeOfDataInMemory(readyItem->dataLength);
							break;
						} else {
							iter++;
						}
					}
				}
				unlock(threadIndex);
				if(readyItem) {
					readyItem->process();
					delete readyItem;
				} else {
					USLEEP(batch_limit_stop ? 1000 : 100000);
				}
			}
		} else {
			unlock(threadIndex);
			break;
		}
	}
}

void AsyncClose::safeTerminate() {
	extern int terminated_storing;
	while(!terminated_storing) {
		USLEEP(100000);
	}
	for(int i = 0; i < getCountThreads(); i++) {
		_wake[i].notify_all();
	}
	for(int i = 0; i < getCountThreads(); i++) {
		pthread_join(this->thread[i], NULL);
	}
	processAll();
	extern int terminated_async;
	terminated_async = 1;
	syslog(LOG_NOTICE, "terminated - async");
}

void AsyncClose::preparePstatData(int threadIndex, int pstatDataIndex) {
	if(this->threadId[threadIndex]) {
		if(this->threadPstatData[threadIndex][pstatDataIndex][0].cpu_total_time) {
			this->threadPstatData[threadIndex][pstatDataIndex][1] = this->threadPstatData[threadIndex][pstatDataIndex][0];
		}
		pstat_get_data(this->threadId[threadIndex], this->threadPstatData[threadIndex][pstatDataIndex]);
	}
}

double AsyncClose::getCpuUsagePerc(int threadIndex, int pstatDataIndex, bool preparePstatData) {
	if(preparePstatData) {
		this->preparePstatData(threadIndex, pstatDataIndex);
	}
	if(this->threadId[threadIndex]) {
		double ucpu_usage, scpu_usage;
		if(this->threadPstatData[threadIndex][pstatDataIndex][0].cpu_total_time && this->threadPstatData[threadIndex][pstatDataIndex][1].cpu_total_time) {
			pstat_calc_cpu_usage_pct(
				&this->threadPstatData[threadIndex][pstatDataIndex][0], &this->threadPstatData[threadIndex][pstatDataIndex][1],
				&ucpu_usage, &scpu_usage);
			double rslt = ucpu_usage + scpu_usage;
			if(pstatDataIndex == 1 && rslt > cpuPeak[threadIndex]) {
				cpuPeak[threadIndex] = rslt;
			}
			return(rslt);
		}
	}
	return(-1);
}

void AsyncClose::getQueueSize(vector<unsigned> *size, bool only_non_empty) {
	for(int i = 0; i < this->countPcapThreads; i++) {
		lock(i);
		unsigned i_size = q[i].size();
		if(!only_non_empty || i_size > 0) {
			size->push_back(i_size);
		}
		unlock(i);
	}
}

bool cSystemdService::isService() {
#ifdef FREEBSD
	return(false);
#else
	detect();
	return(is_service);
#endif
}

string cSystemdService::getUnitName() {
#ifdef FREEBSD
	return("");
#else
	detect();
	return(unit_name);
#endif
}

string cSystemdService::safeRestartServiceStr() {
	string unit = getUnitName();
	return("systemctl kill --signal=SIGKILL " + unit + " 2>/dev/null; "
	       "sleep 2; "
	       "timeout 10 systemctl stop " + unit + " 2>/dev/null; "
	       "systemctl reset-failed " + unit + " 2>/dev/null; "
	       "systemctl start " + unit);
}

void cSystemdService::detect() {
	if(detected) {
		return;
	}
#ifndef FREEBSD
	if(!file_exists("/run/systemd/system") || !getenv("INVOCATION_ID")) {
		detected = true;
		return;
	}
	extern string systemd_unit_name;
	if(systemd_unit_name.empty()) {
		bool unit_detected = false;
		FILE *f = fopen("/proc/self/cgroup", "r");
		if(f) {
			char line[1024];
			while(fgets(line, sizeof(line), f)) {
				string sline = line;
				while(!sline.empty() && (sline[sline.length() - 1] == '\n' || sline[sline.length() - 1] == '\r')) {
					sline.erase(sline.length() - 1);
				}
				size_t pos = sline.rfind('/');
				if(pos != string::npos) {
					string unit = sline.substr(pos + 1);
					if(unit.length() > 8 && unit.substr(unit.length() - 8) == ".service") {
						unit_name = unit;
						unit_detected = true;
						break;
					}
				}
			}
			fclose(f);
		}
		if(!unit_detected) {
			unit_name = SYSTEMD_DEFAULT_UNIT_NAME;
			if(verbosity > 0) {
				syslog(LOG_NOTICE, "unable to detect systemd unit name from cgroup, using default: %s", unit_name.c_str());
			}
		} else {
			if(verbosity > 0) {
				syslog(LOG_NOTICE, "detected systemd service unit: %s", unit_name.c_str());
			}
		}
	} else {
		unit_name = systemd_unit_name;
		if(verbosity > 0) {
			syslog(LOG_NOTICE, "using configured systemd unit name: %s", unit_name.c_str());
		}
	}
	if(verifyUnit(unit_name.c_str())) {
		is_service = true;
		if(verbosity > 0) {
			syslog(LOG_NOTICE, "systemd unit '%s' verified", unit_name.c_str());
		}
	} else {
		syslog(LOG_WARNING, "systemd unit '%s' not found or not loaded, disabling systemd integration", unit_name.c_str());
		unit_name.clear();
	}
#endif
	detected = true;
}

bool cSystemdService::verifyUnit(const char *unit) {
	const char *verify_cmds[] = {
		"systemctl show -p LoadState %s 2>/dev/null",
		"systemctl show %s 2>/dev/null",
		"systemctl cat %s",
		"systemctl is-active --quiet %s",
		NULL
	};
	const char *verify_types[] = {
		"popen",
		"popen",
		"exit_code",
		"exit_code",
		NULL
	};
	for(int i = 0; verify_cmds[i]; i++) {
		char cmd[512];
		snprintf(cmd, sizeof(cmd), verify_cmds[i], unit);
		if(strcmp(verify_types[i], "popen") == 0) {
			FILE *pf = popen(cmd, "r");
			if(pf) {
				bool found = false;
				char buf[1024];
				while(fgets(buf, sizeof(buf), pf)) {
					if(strcasestr(buf, "LoadState=loaded")) {
						found = true;
						break;
					}
				}
				pclose(pf);
				if(found) {
					return(true);
				}
			}
		} else {
			SimpleBuffer out, err;
			int exit_code = -1;
			vm_pexec(cmd, &out, &err, &exit_code);
			if(exit_code == 0) {
				return(true);
			}
		}
	}
	return(false);
}

volatile bool cSystemdService::detected = false;
volatile bool cSystemdService::is_service = false;
string cSystemdService::unit_name;

#if defined(__x86_64__)
static inline void vm_cpuid_x86_64(uint32_t leaf, uint32_t subleaf,
				   uint32_t *eax, uint32_t *ebx,
				   uint32_t *ecx, uint32_t *edx) {
	uint32_t a = 0, c = 0, d = 0;
	uint64_t b64 = 0;
	// Use xchgq with rsi (never touches red-zone stack and never collides with rbx)
	__asm__ volatile(
		"xchgq %%rbx, %%rsi\n\t"
		"cpuid\n\t"
		"xchgq %%rbx, %%rsi\n\t"
		: "=a"(a), "=&S"(b64), "=c"(c), "=d"(d)
		: "a"(leaf), "c"(subleaf)
		: "cc"
	);
	if(eax) *eax = a;
	if(ebx) *ebx = (uint32_t)b64;
	if(ecx) *ecx = c;
	if(edx) *edx = d;
}

static inline uint32_t vm_xgetbv0_x86_64() {
	uint32_t eax = 0, edx = 0;
	// Raw opcode for xgetbv (0f 01 d0) for compatibility with older binutils/GCC 4.4.5
	__asm__ volatile(
		".byte 0x0f, 0x01, 0xd0"
		: "=a"(eax), "=d"(edx)
		: "c"(0)
	);
	return(eax);
}
#endif

int get_cpu_isa_level_from_regs(uint32_t max_basic, uint32_t max_ext,
				uint32_t ecx1, uint32_t ebx7,
				uint32_t ecx_ext, uint32_t xcr0) {
	// System V AMD64 psABI microarchitecture levels (v1..v4)
	const uint32_t v2_ecx1 = (1u << 0)  | // SSE3
				 (1u << 9)  | // SSSE3
				 (1u << 13) | // CMPXCHG16B
				 (1u << 19) | // SSE4.1
				 (1u << 20) | // SSE4.2
				 (1u << 23);  // POPCNT
	const uint32_t v2_ecx_ext = (1u << 0); // LAHF/SAHF in 64-bit mode
	if(max_basic < 1 || max_ext < 0x80000001u ||
	   (ecx1 & v2_ecx1) != v2_ecx1 ||
	   (ecx_ext & v2_ecx_ext) != v2_ecx_ext) {
		return(1);
	}

	const uint32_t v3_ecx1 = (1u << 12) | // FMA
				 (1u << 22) | // MOVBE
				 (1u << 27) | // OSXSAVE
				 (1u << 28) | // AVX
				 (1u << 29);  // F16C
	const uint32_t v3_ebx7 = (1u << 3)  | // BMI1
				 (1u << 5)  | // AVX2
				 (1u << 8);   // BMI2
	const uint32_t v3_ecx_ext = (1u << 5); // LZCNT (ABM)
	const uint32_t v3_xcr0 = 0x06u;        // XMM + YMM enabled by OS
	if(max_basic < 7 ||
	   (ecx1 & v3_ecx1) != v3_ecx1 ||
	   (xcr0 & v3_xcr0) != v3_xcr0 ||
	   (ebx7 & v3_ebx7) != v3_ebx7 ||
	   (ecx_ext & v3_ecx_ext) != v3_ecx_ext) {
		return(2);
	}

	const uint32_t v4_ebx7 = (1u << 16) | // AVX512F
				 (1u << 17) | // AVX512DQ
				 (1u << 28) | // AVX512CD
				 (1u << 30) | // AVX512BW
				 (1u << 31);  // AVX512VL
	const uint32_t v4_xcr0 = 0xE6u;        // XMM + YMM + opmask + ZMM_Hi256 + Hi16_ZMM enabled by OS
	if((xcr0 & v4_xcr0) != v4_xcr0 ||
	   (ebx7 & v4_ebx7) != v4_ebx7) {
		return(3);
	}
	return(4);
}

int get_cpu_isa_level() {
	#if defined(__x86_64__)
	static int cached_level = -1;
	if(cached_level > 0) {
		return(cached_level);
	}
	uint32_t max_basic = 0, max_ext = 0;
	uint32_t ecx1 = 0, ebx7 = 0, ecx_ext = 0, xcr0 = 0;
	vm_cpuid_x86_64(0, 0, &max_basic, NULL, NULL, NULL);
	if(max_basic >= 1) {
		vm_cpuid_x86_64(1, 0, NULL, NULL, &ecx1, NULL);
	}
	if(max_basic >= 7) {
		vm_cpuid_x86_64(7, 0, NULL, &ebx7, NULL, NULL);
	}
	vm_cpuid_x86_64(0x80000000u, 0, &max_ext, NULL, NULL, NULL);
	if(max_ext >= 0x80000001u) {
		vm_cpuid_x86_64(0x80000001u, 0, NULL, NULL, &ecx_ext, NULL);
	}
	// Only execute XGETBV if OSXSAVE (leaf 1 ECX bit 27) is enabled
	if(ecx1 & (1u << 27)) {
		xcr0 = vm_xgetbv0_x86_64();
	}
	cached_level = get_cpu_isa_level_from_regs(max_basic, max_ext, ecx1, ebx7, ecx_ext, xcr0);
	return(cached_level);
	#else
	return(0);
	#endif
}

const char *get_compiled_isa_str() {
	#if defined(__aarch64__)
		return("arm64");
	#elif defined(__arm__)
		return("armv6k");
	#elif defined(__x86_64__)
		#if defined(__AVX512F__) && defined(__AVX512BW__) && defined(__AVX512CD__) && defined(__AVX512DQ__) && defined(__AVX512VL__)
			return("x86-64-v4");
		#elif defined(__AVX2__) && defined(__FMA__) && defined(__BMI__) && defined(__BMI2__) && defined(__F16C__)
			return("x86-64-v3");
		#elif defined(__SSE4_2__) && defined(__POPCNT__) && defined(__SSSE3__)
			return("x86-64-v2");
		#else
			return("x86-64");
		#endif
	#elif defined(__i386__)
		return("i686");
	#else
		return("unknown");
	#endif
}

const char *get_cpu_isa_str() {
	#if defined(__x86_64__)
		switch(get_cpu_isa_level()) {
		case 4: return("x86-64-v4");
		case 3: return("x86-64-v3");
		case 2: return("x86-64-v2");
		default: return("x86-64");
		}
	#else
		return(get_compiled_isa_str());
	#endif
}

RestartUpgrade::RestartUpgrade(bool upgrade, const char *version, const char *build, const char *url, const char *md5_32, const char *md5_64, const char *md5_arm, const char *md5_64_ws, const char *md5_arm64, bool via_server) {
	this->upgrade = upgrade;
	if(version) {
		this->version = version;
	}
	if(build) {
		this->build = build;
	}
	if(url) {
		this->url = url;
	}
	if(md5_32) {
		this->md5_32 = md5_32;
	}
	if(md5_64) {
		this->md5_64 = md5_64;
	}
	if(md5_64_ws) {
		this->md5_64_ws = md5_64_ws;
	}
	if(md5_arm) {
		this->md5_arm = md5_arm;
	}
	if(md5_arm64) {
		this->md5_arm64 = md5_arm64;
	}
	this->via_server = via_server;
	this->_64bit = false;
	this->_64bit_ws = false;
	this->_arm = false;
	this->_arm64 = false;
	#if defined(__aarch64__)
		this->_arm64 = true;
	#elif defined(__arm__)
		this->_arm = true;
	#else
		#if SIZEOF_POINTER_IS_8
			extern int opt_enable_ss7;
			if(opt_enable_ss7 == _ss7_mode_ws) {
				this->_64bit_ws = true;
			} else {
				this->_64bit = true;
			}
		#endif
	#endif
}

RestartUpgrade::~RestartUpgrade() {
	if(!this->upgradeTempFileName.empty() && file_exists(this->upgradeTempFileName)) {
		rmdir_r(this->upgradeTempFileName.c_str());
	}
	if(!this->restartTempScriptFileName.empty() && file_exists(this->restartTempScriptFileName)) {
		unlink(this->restartTempScriptFileName.c_str());
	}
	if(!this->safeRunTempScriptFileName.empty() && file_exists(this->safeRunTempScriptFileName)) {
		unlink(this->safeRunTempScriptFileName.c_str());
	}
}

bool RestartUpgrade::getUpgradeFile(const string &urlSuffix, const string &urlHttpBase, const string &destFilepathName, bool optional) {
	if(via_server) {
		return(downloadUpgradeFileViaServer(url + urlSuffix, destFilepathName, optional));
	}
	return(downloadUpgradeFile(url + urlSuffix, urlHttpBase + urlSuffix, destFilepathName, optional));
}

bool RestartUpgrade::deriveUpgradeUrls(const string &url, string *urlHttps, string *urlHttp) {
	string https;
	string http;
	if(url.find("http://voipmonitor.org") == 0 ||
	   url.find("http://www.voipmonitor.org") == 0 ||
	   url.find("http://download.voipmonitor.org") == 0) {
		http = url;
		https = "https" + url.substr(4);
	} else if(url.find("https://voipmonitor.org") == 0 ||
		  url.find("https://www.voipmonitor.org") == 0 ||
		  url.find("https://download.voipmonitor.org") == 0) {
		https = url;
		http = "http" + url.substr(5);
	#ifdef VM_TEST_ALLOW_LOCALHOST_UPGRADE
	} else if(url.find("http://127.0.0.1") == 0) {
		https = url;
		http = url;
	#endif
	} else {
		return(false);
	}
	if(urlHttps) *urlHttps = https;
	if(urlHttp) *urlHttp = http;
	return(true);
}

int RestartUpgrade::parseRequestedIsaLevel(const char *archOpt) {
	if(!archOpt) {
		return(-1);
	}
	string s = archOpt;
	size_t start = 0;
	while(start < s.length() && (s[start] == ' ' || s[start] == '\t' || s[start] == '\r' || s[start] == '\n')) {
		start++;
	}
	size_t end = s.length();
	while(end > start && (s[end - 1] == ' ' || s[end - 1] == '\t' || s[end - 1] == '\r' || s[end - 1] == '\n')) {
		end--;
	}
	s = s.substr(start, end - start);
	for(size_t i = 0; i < s.length(); i++) {
		if(s[i] >= 'A' && s[i] <= 'Z') {
			s[i] = (char)(s[i] - 'A' + 'a');
		}
	}
	if(s.empty() || s == "auto") {
		return(-1);
	}
	if(s == "v1" || s == "1" || s == "x86-64" || s == "x86_64" || s == "amd64" || s == "legacy" || s == "generic") {
		return(1);
	}
	if(s == "v2" || s == "2" || s == "x86-64-v2" || s == "x86_64-v2") {
		return(2);
	}
	if(s == "v3" || s == "3" || s == "x86-64-v3" || s == "x86_64-v3") {
		return(3);
	}
	if(s == "v4" || s == "4" || s == "x86-64-v4" || s == "x86_64-v4") {
		return(4);
	}
	syslog(LOG_WARNING, "upgrade_arch: unknown value '%s', falling back to auto", archOpt);
	return(-1);
}

vector<int> RestartUpgrade::getCandidateIsaLevels(int cpuIsaLevel, const char *archOpt) {
	vector<int> levels;
	int req = parseRequestedIsaLevel(archOpt);
	int maxLevel = (cpuIsaLevel > 0) ? cpuIsaLevel : 1;
	if(req > 0) {
		if(cpuIsaLevel > 0 && req > cpuIsaLevel) {
			syslog(LOG_WARNING, "upgrade_arch requested x86-64-v%d, but host CPU supports x86-64-v%d; capping to v%d",
			       req, cpuIsaLevel, cpuIsaLevel);
			maxLevel = cpuIsaLevel;
		} else {
			maxLevel = req;
		}
	}
	if(maxLevel < 1) {
		maxLevel = 1;
	}
	if(maxLevel > 4) {
		maxLevel = 4;
	}
	for(int lvl = maxLevel; lvl >= 1; lvl--) {
		levels.push_back(lvl);
	}
	return(levels);
}

static bool isValidManifestToken(const string &s, bool forbidDotDot) {
	if(s.empty()) {
		return(false);
	}
	if(forbidDotDot && s.find("..") != string::npos) {
		return(false);
	}
	for(size_t i = 0; i < s.length(); i++) {
		char c = s[i];
		bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
			  (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-';
		if(!ok) {
			return(false);
		}
	}
	return(true);
}

static bool normalizeMd5Hex(const string &in, string *out) {
	if(in.length() != 32) {
		return(false);
	}
	string res;
	res.reserve(32);
	for(size_t i = 0; i < 32; i++) {
		char c = in[i];
		if(c >= '0' && c <= '9') {
			res.push_back(c);
		} else if(c >= 'a' && c <= 'f') {
			res.push_back(c);
		} else if(c >= 'A' && c <= 'F') {
			res.push_back((char)(c - 'A' + 'a'));
		} else {
			return(false);
		}
	}
	if(out) {
		*out = res;
	}
	return(true);
}

bool RestartUpgrade::parseManifest(const string &content, map<string, sUpgradeManifestEntry> *entries) {
	if(!entries) {
		return(false);
	}
	entries->clear();
	size_t pos = 0;
	while(pos < content.length()) {
		size_t nl = content.find('\n', pos);
		string line = (nl == string::npos) ? content.substr(pos) : content.substr(pos, nl - pos);
		pos = (nl == string::npos) ? content.length() : nl + 1;
		// Trim CR and surrounding whitespace
		size_t s = 0;
		while(s < line.length() && (line[s] == ' ' || line[s] == '\t' || line[s] == '\r')) {
			s++;
		}
		size_t e = line.length();
		while(e > s && (line[e - 1] == ' ' || line[e - 1] == '\t' || line[e - 1] == '\r')) {
			e--;
		}
		if(s >= e || line[s] == '#') {
			continue;
		}
		// Extract whitespace-separated tokens: <variant> <filename> <md5>
		vector<string> toks;
		size_t i = s;
		while(i < e && toks.size() < 4) {
			while(i < e && (line[i] == ' ' || line[i] == '\t')) {
				i++;
			}
			if(i >= e) {
				break;
			}
			size_t tstart = i;
			while(i < e && line[i] != ' ' && line[i] != '\t') {
				i++;
			}
			toks.push_back(line.substr(tstart, i - tstart));
		}
		if(toks.size() < 3) {
			continue;
		}
		string md5Norm;
		if(!isValidManifestToken(toks[0], false) ||
		   !isValidManifestToken(toks[1], true) ||
		   !normalizeMd5Hex(toks[2], &md5Norm)) {
			continue;
		}
		sUpgradeManifestEntry entry;
		entry.filename = toks[1];
		entry.md5 = md5Norm;
		(*entries)[toks[0]] = entry;
	}
	return(!entries->empty());
}

bool RestartUpgrade::verifyBinaryRunnable(const string &binaryPath, bool strictExitZero, string *reason) {
	if(reason) {
		reason->clear();
	}
	if(chmod(binaryPath.c_str(), 0755) != 0) {
		if(reason) {
			*reason = string("chmod failed: ") + strerror(errno);
		}
		return(false);
	}
	pid_t pid = fork();
	if(pid < 0) {
		if(reason) {
			*reason = string("fork failed: ") + strerror(errno);
		}
		return(false);
	}
	if(pid == 0) {
		close_all_fd();
		int devnull = open("/dev/null", O_RDWR);
		if(devnull >= 0) {
			if(devnull != 0) dup2(devnull, 0);
			if(devnull != 1) dup2(devnull, 1);
			if(devnull != 2) dup2(devnull, 2);
			if(devnull > 2) close(devnull);
		}
		execl(binaryPath.c_str(), binaryPath.c_str(), "--version", (char*)NULL);
		_exit(127);
	}
	int status = 0;
	bool exited = false;
	for(int i = 0; i < 1000; i++) {
		pid_t wr = waitpid(pid, &status, WNOHANG);
		if(wr == pid) {
			exited = true;
			break;
		}
		if(wr < 0) {
			if(errno == EINTR) {
				continue;
			}
			if(reason) {
				*reason = string("waitpid failed: ") + strerror(errno);
			}
			return(false);
		}
		usleep(10000);
	}
	if(!exited) {
		kill(pid, SIGKILL);
		waitpid(pid, &status, 0);
		if(reason) {
			*reason = "self-test timed out";
		}
		return(false);
	}
	if(WIFSIGNALED(status)) {
		if(reason) {
			*reason = "terminated by signal " + intToString(WTERMSIG(status));
		}
		return(false);
	}
	if(WIFEXITED(status)) {
		int code = WEXITSTATUS(status);
		if(code == 0) {
			return(true);
		}
		if(code == 127) {
			if(reason) {
				*reason = "failed to exec binary";
			}
			return(false);
		}
		if(strictExitZero) {
			if(reason) {
				*reason = "self-test exited with code " + intToString(code);
			}
			return(false);
		}
		return(true);
	}
	if(reason) {
		*reason = "unexpected child status";
	}
	return(false);
}

static const char *isaLevelLabel(int isaLevel) {
	switch(isaLevel) {
	case 4: return("x86-64-v4");
	case 3: return("x86-64-v3");
	case 2: return("x86-64-v2");
	default: return("x86-64");
	}
}

struct sReleaseUpgradeAttempt {
	int isaLevel;
	string archTag;
	string label;
	string urlSuffix;
	string expectedMd5;
};

bool RestartUpgrade::runUpgrade() {
	extern char opt_upgrade_arch[32];
	if(verbosity > 0) {
		syslog(LOG_NOTICE, "start upgrade from: '%s'%s (compiled: %s, cpu: %s, upgrade_arch: %s)",
		       url.c_str(), via_server ? " (via server)" : "",
		       get_compiled_isa_str(), get_cpu_isa_str(),
		       opt_upgrade_arch[0] ? opt_upgrade_arch : "auto");
	}
	string urlHttp;
	if(via_server) {
		urlHttp = url;
	} else {
		string urlHttps;
		if(!deriveUpgradeUrls(url, &urlHttps, &urlHttp)) {
			this->errorString = "url " + url + " not allowed";
			syslog(LOG_ERR, "upgrade failed - %s", this->errorString.c_str());
			return(false);
		}
		url = urlHttps;
	}
	if(!this->upgradeTempFileName.length() && !this->getUpgradeTempFileName()) {
		this->errorString = "failed create temp name for new binary";
		syslog(LOG_ERR, "upgrade failed - %s", this->errorString.c_str());
		return(false);
	}
	if(mkdir(this->upgradeTempFileName.c_str(), 0700)) {
		this->errorString = "failed create folder " + this->upgradeTempFileName;
		syslog(LOG_ERR, "upgrade failed - %s", this->errorString.c_str());
		return(false);
	}
	string binaryFilepathName = this->upgradeTempFileName + "/" + appname;
	if(build.empty()) {
		vector<sReleaseUpgradeAttempt> attempts;
		if(this->_64bit && !this->_64bit_ws && !this->_arm && !this->_arm64) {
			vector<int> isaCandidates = getCandidateIsaLevels(get_cpu_isa_level(), opt_upgrade_arch);
			if(!isaCandidates.empty() && isaCandidates[0] > 1) {
				string manifestPath = this->upgradeTempFileName + "/manifest.txt";
				this->selectedArchStr = "manifest";
				if(this->getUpgradeFile("/manifest.txt", urlHttp, manifestPath, true)) {
					FILE *mf = fopen(manifestPath.c_str(), "rb");
					string manifestContent;
					if(mf) {
						char buf[4096];
						size_t n;
						while((n = fread(buf, 1, sizeof(buf), mf)) > 0) {
							manifestContent.append(buf, n);
							if(manifestContent.size() > 65536) {
								break;
							}
						}
						fclose(mf);
					}
					unlink(manifestPath.c_str());
					map<string, sUpgradeManifestEntry> manifestEntries;
					if(parseManifest(manifestContent, &manifestEntries)) {
						for(size_t i = 0; i < isaCandidates.size(); i++) {
							int lvl = isaCandidates[i];
							if(lvl <= 1) {
								continue;
							}
							string variantKey = "64-v" + intToString(lvl);
							map<string, sUpgradeManifestEntry>::const_iterator it = manifestEntries.find(variantKey);
							if(it != manifestEntries.end()) {
								sReleaseUpgradeAttempt att;
								att.isaLevel = lvl;
								att.archTag = variantKey;
								att.label = isaLevelLabel(lvl);
								att.urlSuffix = "/" + it->second.filename;
								att.expectedMd5 = it->second.md5;
								attempts.push_back(att);
							}
						}
					} else if(verbosity > 0) {
						syslog(LOG_NOTICE, "upgrade: manifest.txt contained no valid entries, falling back to legacy x86-64");
					}
				} else if(verbosity > 0) {
					syslog(LOG_NOTICE, "upgrade: manifest.txt not available (%s), falling back to legacy x86-64",
					       this->errorString.c_str());
				}
				this->errorString.clear();
			}
			// Always append legacy x86-64 (v1) as guaranteed final fallback
			sReleaseUpgradeAttempt legacyAtt;
			legacyAtt.isaLevel = 1;
			legacyAtt.archTag = "64";
			legacyAtt.label = "x86-64";
			legacyAtt.urlSuffix = "/voipmonitor.gz.64";
			legacyAtt.expectedMd5 = this->md5_64;
			attempts.push_back(legacyAtt);
		} else {
			sReleaseUpgradeAttempt att;
			att.isaLevel = 0;
			att.archTag = this->getArchStr();
			att.label = this->getArchStr();
			att.urlSuffix = "/voipmonitor" +
					(this->_64bit_ws ?
						string("-wireshark.gz.64") :
						(string(".gz.") + (this->_arm64 ? "arm64" :
								   this->_arm ? "armv6k" :
								   this->_64bit ? "64" : "32")));
			att.expectedMd5 = this->getMD5();
			attempts.push_back(att);
		}

		string binaryGzFilepathName = this->upgradeTempFileName + "/" + appname + ".gz";
		bool attemptOk = false;
		for(size_t aIdx = 0; aIdx < attempts.size(); aIdx++) {
			const sReleaseUpgradeAttempt &att = attempts[aIdx];
			bool isLast = (aIdx + 1 == attempts.size());
			this->errorString.clear();
			this->selectedArchStr = att.archTag;
			unlink(binaryGzFilepathName.c_str());
			unlink(binaryFilepathName.c_str());

			if(!this->getUpgradeFile(att.urlSuffix, urlHttp, binaryGzFilepathName, !isLast)) {
				if(!isLast) {
					syslog(LOG_WARNING, "upgrade candidate %s (%s) download failed (%s), falling back",
					       att.label.c_str(), att.urlSuffix.c_str(), this->errorString.c_str());
					continue;
				}
				return(false);
			}
			if(verbosity > 0) {
				syslog(LOG_NOTICE, "try unzip (%s)", att.label.c_str());
			}
			string unzip_rslt = _gunzip_s(binaryGzFilepathName.c_str(), binaryFilepathName.c_str());
			if(unzip_rslt.empty()) {
				if(verbosity > 0) {
					syslog(LOG_NOTICE, "unzip finished");
				}
			} else {
				this->errorString = unzip_rslt;
				if(!isLast) {
					syslog(LOG_WARNING, "upgrade candidate %s unzip failed (%s), falling back",
					       att.label.c_str(), this->errorString.c_str());
					unlink(binaryGzFilepathName.c_str());
					unlink(binaryFilepathName.c_str());
					continue;
				}
				if(verbosity > 1) {
					FILE *f = fopen(binaryGzFilepathName.c_str(), "rt");
					if(f) {
						char buff[10000];
						while(fgets(buff, sizeof(buff), f)) {
							cout << buff << endl;
						}
						fclose(f);
					}
				}
				if(verbosity < 2) {
					rmdir_r(this->upgradeTempFileName.c_str());
				}
				syslog(LOG_ERR, "upgrade failed - %s", this->errorString.c_str());
				return(false);
			}
			if(!att.expectedMd5.empty()) {
				string md5 = GetFileMD5(binaryFilepathName);
				if(att.expectedMd5 != md5) {
					this->errorString = "failed download - bad md5: " + md5 + " <> " + att.expectedMd5;
					if(!isLast) {
						syslog(LOG_WARNING, "upgrade candidate %s failed md5 check (%s), falling back",
						       att.label.c_str(), this->errorString.c_str());
						unlink(binaryGzFilepathName.c_str());
						unlink(binaryFilepathName.c_str());
						continue;
					}
					rmdir_r(this->upgradeTempFileName.c_str());
					syslog(LOG_ERR, "upgrade failed - %s", this->errorString.c_str());
					return(false);
				}
			}
			string verifyReason;
			if(!verifyBinaryRunnable(binaryFilepathName, att.isaLevel > 1, &verifyReason)) {
				this->errorString = "binary self-test failed (" + att.label + "): " + verifyReason;
				if(!isLast) {
					syslog(LOG_WARNING, "upgrade candidate %s failed self-test (%s), falling back to lower ISA",
					       att.label.c_str(), verifyReason.c_str());
					unlink(binaryGzFilepathName.c_str());
					unlink(binaryFilepathName.c_str());
					continue;
				}
				rmdir_r(this->upgradeTempFileName.c_str());
				syslog(LOG_ERR, "upgrade failed - %s", this->errorString.c_str());
				return(false);
			}
			syslog(LOG_NOTICE, "upgrade: verified %s binary (%s)", att.label.c_str(), att.urlSuffix.c_str());
			this->errorString.clear();
			attemptOk = true;
			break;
		}
		if(!attemptOk) {
			rmdir_r(this->upgradeTempFileName.c_str());
			return(false);
		}
	} else {
		vector<int> isaAttempts;
		if(this->_64bit && !this->_64bit_ws && !this->_arm && !this->_arm64) {
			isaAttempts = getCandidateIsaLevels(get_cpu_isa_level(), opt_upgrade_arch);
		} else {
			isaAttempts.push_back(0);
		}
		bool attemptOk = false;
		for(size_t aIdx = 0; aIdx < isaAttempts.size(); aIdx++) {
			int lvl = isaAttempts[aIdx];
			bool isLast = (aIdx + 1 == isaAttempts.size());
			this->errorString.clear();
			string isaSuffix = (lvl > 1) ? ("-v" + intToString(lvl)) : "";
			string label = (lvl > 0) ? string(isaLevelLabel(lvl)) : this->getArchStr();
			this->selectedArchStr = (lvl > 1) ? ("64-v" + intToString(lvl)) : this->getArchStr();
			string tarBaseName = appname + "-" +
					     (this->_64bit_ws ? "wireshark-" : "") +
					     (this->_arm64 ? "arm64" : this->_arm ? "armv6k" : (this->_64bit || this->_64bit_ws ? "amd64" : "i686")) + "-" +
					     version + isaSuffix + "-static";
			string tarFileName = tarBaseName + ".tar.gz";
			string tarFilepathName = this->upgradeTempFileName + "/" + tarFileName;
			string tarBinaryFilepathName = tarBaseName + "/usr/local/sbin/voipmonitor";
			string urlSuffix = "build-" + build + "/tarballdevel/" + tarFileName;
			unlink(tarFilepathName.c_str());
			unlink(binaryFilepathName.c_str());

			if(!this->getUpgradeFile(urlSuffix, urlHttp, tarFilepathName, !isLast)) {
				if(!isLast) {
					if(verbosity > 0) {
						syslog(LOG_NOTICE, "upgrade devel candidate %s (%s) not available (%s), trying lower ISA",
						       label.c_str(), tarFileName.c_str(), this->errorString.c_str());
					}
					continue;
				}
				return(false);
			}
			if(verbosity > 0) {
				syslog(LOG_NOTICE, "try untar (%s)", label.c_str());
			}
			FILE *outputFileHandle = fopen(binaryFilepathName.c_str(), "wb");
			if(!outputFileHandle) {
				this->errorString = "open output file failed";
				rmdir_r(this->upgradeTempFileName.c_str());
				syslog(LOG_ERR, "upgrade failed - %s", this->errorString.c_str());
				return(false);
			}
			Tar tar;
			tar.tar_read_save_parameters(outputFileHandle);
			tar.tar_open(tarFilepathName, O_RDONLY);
			tar.tar_read(tarBinaryFilepathName.c_str());
			fclose(outputFileHandle);
			if(!tar.isReadError()) {
				if(verbosity > 0) {
					syslog(LOG_NOTICE, "untar finished");
				}
			} else {
				this->errorString = "untar failed";
				if(!isLast) {
					syslog(LOG_WARNING, "upgrade devel candidate %s untar failed, trying lower ISA", label.c_str());
					unlink(tarFilepathName.c_str());
					unlink(binaryFilepathName.c_str());
					continue;
				}
				rmdir_r(this->upgradeTempFileName.c_str());
				syslog(LOG_ERR, "upgrade failed - %s", this->errorString.c_str());
				return(false);
			}
			if(!file_exists(binaryFilepathName)) {
				this->errorString = "untar failed - missing destination file";
				if(!isLast) {
					syslog(LOG_WARNING, "upgrade devel candidate %s missing binary in tarball, trying lower ISA", label.c_str());
					unlink(tarFilepathName.c_str());
					continue;
				}
				rmdir_r(this->upgradeTempFileName.c_str());
				syslog(LOG_ERR, "upgrade failed - %s", this->errorString.c_str());
				return(false);
			}
			long long binaryFileSize = GetFileSize(binaryFilepathName.c_str());
			if(!binaryFileSize) {
				this->errorString = "untar failed - zero size of destination file";
				if(!isLast) {
					syslog(LOG_WARNING, "upgrade devel candidate %s zero-size binary, trying lower ISA", label.c_str());
					unlink(tarFilepathName.c_str());
					unlink(binaryFilepathName.c_str());
					continue;
				}
				rmdir_r(this->upgradeTempFileName.c_str());
				syslog(LOG_ERR, "upgrade failed - %s", this->errorString.c_str());
				return(false);
			}
			string verifyReason;
			if(!verifyBinaryRunnable(binaryFilepathName, lvl > 1, &verifyReason)) {
				this->errorString = "binary self-test failed (" + label + "): " + verifyReason;
				if(!isLast) {
					syslog(LOG_WARNING, "upgrade devel candidate %s failed self-test (%s), falling back to lower ISA",
					       label.c_str(), verifyReason.c_str());
					unlink(tarFilepathName.c_str());
					unlink(binaryFilepathName.c_str());
					continue;
				}
				rmdir_r(this->upgradeTempFileName.c_str());
				syslog(LOG_ERR, "upgrade failed - %s", this->errorString.c_str());
				return(false);
			}
			syslog(LOG_NOTICE, "upgrade: verified devel %s binary (%s)", label.c_str(), tarFileName.c_str());
			this->errorString.clear();
			attemptOk = true;
			break;
		}
		if(!attemptOk) {
			rmdir_r(this->upgradeTempFileName.c_str());
			return(false);
		}
	}
	string binaryTmpPath = binaryNameWithPath + ".upgrade_tmp";
	unlink(binaryTmpPath.c_str());
	if(copy_file(binaryFilepathName.c_str(), binaryTmpPath.c_str(), true) <= 0) {
		this->errorString = "failed copy new binary to " + binaryTmpPath;
		unlink(binaryTmpPath.c_str());
		rmdir_r(this->upgradeTempFileName.c_str());
		syslog(LOG_ERR, "upgrade failed - %s", this->errorString.c_str());
		return(false);
	}
	if(chmod(binaryTmpPath.c_str(), 0755)) {
		this->errorString = "failed chmod 0755 " + binaryTmpPath;
		unlink(binaryTmpPath.c_str());
		rmdir_r(this->upgradeTempFileName.c_str());
		syslog(LOG_ERR, "upgrade failed - %s", this->errorString.c_str());
		return(false);
	}
	if(rename(binaryTmpPath.c_str(), binaryNameWithPath.c_str())) {
		this->errorString = "failed rename " + binaryTmpPath + " to " + binaryNameWithPath;
		unlink(binaryTmpPath.c_str());
		rmdir_r(this->upgradeTempFileName.c_str());
		syslog(LOG_ERR, "upgrade failed - %s", this->errorString.c_str());
		return(false);
	}
	rmdir_r(this->upgradeTempFileName.c_str());
	return(true);
}

bool RestartUpgrade::createRestartScript() {
	extern string wdt_run_command;
	if(verbosity > 0) {
		syslog(LOG_NOTICE, "create restart script");
	}
	if(!this->restartTempScriptFileName.length() && !this->getRestartTempScriptFileName()) {
		this->errorString = "failed create temp name for restart script";
		syslog(LOG_ERR, "create restart script failed - %s", this->errorString.c_str());
		return(false);
	}
	FILE *fileHandle = fopen(this->restartTempScriptFileName.c_str(), "wt");
	if(fileHandle) {
		fputs(SCRIPT_SHELL, fileHandle);
		if(!wdt_run_command.empty()) {
			fprintf(fileHandle, "%s\n", wdt_run_command.c_str());
		} else if(cSystemdService::isService()) {
			fprintf(fileHandle, "%s\n", cSystemdService::safeRestartServiceStr().c_str());
		} else {
			fprintf(fileHandle, "cd '%s'\n%s\n", getRunDir().c_str(), getCmdLine().c_str());
		}
		fprintf(fileHandle, "rm '%s'\n", this->restartTempScriptFileName.c_str());
		fclose(fileHandle);
		if(chmod(this->restartTempScriptFileName.c_str(), 0755)) {
			this->errorString = "failed chmod 0755 for restart script";
			syslog(LOG_ERR, "create restart script failed - %s", this->errorString.c_str());
			unlink(this->restartTempScriptFileName.c_str());
			return(false);
		}
		return(true);
	} else {
		this->errorString = "failed create restart script";
		syslog(LOG_ERR, "create restart script failed - %s", this->errorString.c_str());
	}
	return(false);
}

bool RestartUpgrade::createSafeRunScript() {
	extern string wdt_run_command;
	extern char configfile[1024];
	if(verbosity > 0) {
		syslog(LOG_NOTICE, "create safe run script");
	}
	if(!this->safeRunTempScriptFileName.length() && !this->getSafeRunTempScriptFileName()) {
		this->errorString = "failed create temp name for safe run script";
		syslog(LOG_ERR, "create safe run script failed - %s", this->errorString.c_str());
		return(false);
	}
	FILE *fileHandle = fopen(this->safeRunTempScriptFileName.c_str(), "wt");
	if(fileHandle) {
		fputs(SCRIPT_SHELL, fileHandle);
		fputs("sleep 60\n", fileHandle);
		fprintf(fileHandle, 
			"if [[ \"`ps -A -o comm,pid | grep %i`\" == \"%s\"* ]]; "
			"then kill -9 %i; sleep 1; "
			"fi\n",
			getpid(), appname.c_str(), getpid());
		string run_command;
		if(!wdt_run_command.empty()) {
			run_command = wdt_run_command;
		} else if(cSystemdService::isService()) {
			run_command = cSystemdService::safeRestartServiceStr();
		} else {
			run_command = "cd '" + getRunDir() + "'; " + getCmdLine();
		}
#ifdef FREEBSD
		fprintf(fileHandle,
			"if [ -z \"`ps -a -w -x -o pid,comm,args | grep -E '^ {0,}[[:digit:]]+ %s ' | grep '%s'`\" ]; "
			"then %s; "
			"fi\n",
			appname.c_str(), configfile,
			run_command.c_str());
#else
		fprintf(fileHandle,
			"if [ -z \"`ps -C '%s' -o pid,args | grep '%s'`\" ]; "
			"then %s; "
			"fi\n",
			appname.substr(0, 15).c_str(), configfile,
			run_command.c_str());
#endif
		fprintf(fileHandle, "rm '%s'\n", this->safeRunTempScriptFileName.c_str());
		fclose(fileHandle);
		if(chmod(this->safeRunTempScriptFileName.c_str(), 0755)) {
			this->errorString = "failed chmod 0755 for safe run script";
			syslog(LOG_ERR, "create safe run script failed - %s", this->errorString.c_str());
			unlink(this->safeRunTempScriptFileName.c_str());
			return(false);
		}
		return(true);
	} else {
		this->errorString = "failed create safe run script";
		syslog(LOG_ERR, "create safe run script failed - %s", this->errorString.c_str());
	}
	return(false);
}

bool RestartUpgrade::checkReadyRestart() {
	if(!file_exists(this->restartTempScriptFileName)) {
		this->errorString = "failed check restart script - script missing";
		return(false);
	}
	if(!file_size(this->restartTempScriptFileName)) {
		this->errorString = "failed check restart script - zero size of restart script";
		unlink(this->restartTempScriptFileName.c_str());
		return(false);
	}
	return(true);
}

bool RestartUpgrade::checkReadySafeRun() {
	if(!file_exists(this->safeRunTempScriptFileName)) {
		this->errorString = "failed check safe run script - script missing";
		return(false);
	}
	if(!file_size(this->safeRunTempScriptFileName)) {
		this->errorString = "failed check safe run script - zero size of safe run script";
		unlink(this->safeRunTempScriptFileName.c_str());
		return(false);
	}
	return(true);
}

bool RestartUpgrade::runRestart(int socket1, int socket2, cClient *c_client) {
	if(!this->checkReadyRestart()) {
		syslog(LOG_ERR, "restart failed - %s", this->errorString.c_str());
		return(false);
	}
	pid_t pidSafeRunScript = 0;
	if(!this->safeRunTempScriptFileName.empty() && this->checkReadySafeRun()) {
		pidSafeRunScript = fork();
		if(pidSafeRunScript == 0) {
			setsid();
			if(verbosity > 0) {
				syslog(LOG_NOTICE, "run safe run script (%s)", this->safeRunTempScriptFileName.c_str());
			}
			close_all_fd();
			if(cSystemdService::isService()) {
				if(execlp("systemd-run", "systemd-run", "--scope", "--quiet",
					  this->safeRunTempScriptFileName.c_str(), NULL) == -1) {
					syslog(LOG_ERR, "run safe run script via systemd-run failed - %s, trying direct exec", strerror(errno));
				}
			}
			if(execl(this->safeRunTempScriptFileName.c_str(), "Command-line", NULL) == -1) {
				syslog(LOG_ERR, "run safe run script (%s) failed - %s", this->safeRunTempScriptFileName.c_str(), strerror(errno));
			}
			_exit(1);
		}
		if(pidSafeRunScript < 0) {
			syslog(LOG_ERR, "fork safe run script failed - %s", strerror(errno));
			pidSafeRunScript = 0;
		}
	}
	if(pidSafeRunScript <= 0) {
		this->errorString = "safe run script is not running, restart aborted" +
				    (!this->errorString.empty() ? ": " + this->errorString : "");
		syslog(LOG_ERR, "%s", this->errorString.c_str());
		return(false);
	}
	extern WDT *wdt;
	if(wdt) {
		delete wdt;
		wdt = NULL;
	}
	extern void semaphoreUnlink(int index = -1, bool force = false);
	extern void semaphoreClose(int index = -1, bool force = false);
	semaphoreUnlink();
	semaphoreClose();
	close(socket1);
	close(socket2);
	if(c_client) {
		c_client->writeFinal();
		delete c_client;
	}
	extern int opt_nocdr;
	extern bool opt_autoload_from_sqlvmexport;
	if(!opt_nocdr) {
		extern MySqlStore *sqlStore;
		if(sqlStore) {
			if(opt_autoload_from_sqlvmexport) {
				sqlStore->exportToFile(NULL, "auto", false, true);
			}
			sqlStore->queryToFilesTerminate();
		}
	}
	set_readend();
	if(is_read_from_file_by_pb()) {
		vm_terminate();
	}
	sleep(2);
	terminate_packetbuffer();
	sleep(2);
	extern void stop_cloud_or_client();
	stop_cloud_or_client();
	sleep(2);
	if(verbosity > 0) {
		syslog(LOG_NOTICE, "run restart script (%s)", this->restartTempScriptFileName.c_str());
	}
	close_all_fd();
	if(cSystemdService::isService()) {
		pid_t pidRestart = fork();
		if(pidRestart == 0) {
			setsid();
			close_all_fd();
			if(execlp("systemd-run", "systemd-run", "--scope", "--quiet",
				  this->restartTempScriptFileName.c_str(), NULL) == -1) {
				syslog(LOG_ERR, "systemd-run for restart script failed - %s, trying direct exec", strerror(errno));
				execl(this->restartTempScriptFileName.c_str(), "Command-line", NULL);
				syslog(LOG_ERR, "restart failed - exec restart script: %s", strerror(errno));
			}
			_exit(1);
		}
		if(pidRestart < 0) {
			syslog(LOG_ERR, "restart failed - fork for systemd restart: %s, safe run script will recover", strerror(errno));
			_exit(1);
		}
		if(verbosity > 0) {
			syslog(LOG_NOTICE, "systemd restart initiated, exiting main process");
		}
		sleep(1);
		_exit(0);
	} else {
		int rsltExec = execl(this->restartTempScriptFileName.c_str(), "Command-line", NULL);
		if(rsltExec) {
			syslog(LOG_ERR, "restart failed - exec restart script: %s, safe run script will recover", strerror(errno));
			_exit(1);
		} else {
			return(true);
		}
	}
}

bool RestartUpgrade::runGitUpgrade(const char *cmd) {
	if(verbosity > 0) {
		syslog(LOG_NOTICE, "call runGitUpgrade command %s", cmd);
	}
	extern char opt_git_folder[1024];
	extern char opt_configure_param[1024];
	extern bool opt_upgrade_by_git;
	SimpleBuffer out;
	SimpleBuffer err;
	int exitCode;
	if(!opt_upgrade_by_git) {
		this->errorString = "not enable upgrade by git";
		return(false);
	}
	if(!checkShellSafeStr(opt_git_folder)) {
		this->errorString = "git folder path contains unsafe characters";
		syslog(LOG_ERR, "runGitUpgrade command %s FAILED: %s", cmd, this->errorString.c_str());
		return(false);
	}
	if(!checkShellSafeStr(opt_configure_param)) {
		this->errorString = "configure param contains unsafe characters";
		syslog(LOG_ERR, "runGitUpgrade command %s FAILED: %s", cmd, this->errorString.c_str());
		return(false);
	}
	string pexecCmd = string("sh -c 'cd \"") + opt_git_folder + "\";";
	if(cmd == string("check_git_directory")) {
		if(!file_exists(opt_git_folder)) {
			this->errorString = string("not exists git directory ") + opt_git_folder;
			syslog(LOG_ERR, "runGitUpgrade command %s FAILED: %s", cmd, this->errorString.c_str());
			return(false);
		}
		if(!file_exists(string(opt_git_folder) + "/.git")) {
			this->errorString = string("missing .git folder in ") + opt_git_folder;
			syslog(LOG_ERR, "runGitUpgrade command %s FAILED: %s", cmd, this->errorString.c_str());
			return(false);
		}
		if(verbosity > 0) {
			syslog(LOG_NOTICE, "runGitUpgrade command %s OK", cmd);
		}
		return(true);
	} else if(cmd == string("git_pull") ||
		  cmd == string("configure") ||
		  cmd == string("make_clean") ||
		  cmd == string("make") ||
		  cmd == string("install")) {
		if(cmd == string("git_pull")) {
			pexecCmd += "git pull";
		} else if(cmd == string("configure")) {
			pexecCmd += "./configure " + string(opt_configure_param);
		} else if(cmd == string("make_clean")) {
			pexecCmd += "make clean";
		} else if(cmd == string("make")) {
			pexecCmd += "make -j4";
		} else if(cmd == string("install")) {
			pexecCmd += "make install";
		}
		pexecCmd += ";'";
		vm_pexec(pexecCmd.c_str(), &out, &err, &exitCode, 
			 600, 600 * 1000, 10, 
			 true, true);
		if(exitCode == 0) {
			if(verbosity > 0) {
				syslog(LOG_NOTICE, "runGitUpgrade command %s (%s) OK", cmd, pexecCmd.c_str());
			}
			return(true);
		} else {
			this->errorString = string(out) + "\n" + string(err);
			syslog(LOG_ERR, "runGitUpgrade command %s (%s) FAILED: %s", cmd, pexecCmd.c_str(), this->errorString.c_str());
			return(false);
		}
	}
	this->errorString = string("unknown command ") + cmd;
	syslog(LOG_ERR, "runGitUpgrade command %s FAILED: %s", cmd, this->errorString.c_str());
	return(false);
}

bool RestartUpgrade::isOk() {
	return(!this->errorString.length());
}

string RestartUpgrade::getErrorString() {
	return(this->errorString);
}

string RestartUpgrade::getRsltString() {
	return(this->isOk() ?
		(this->upgrade ? "upgraded" : "restarted") :
		this->errorString);
}

bool RestartUpgrade::checkShellSafeStr(const char *str) {
	for(const char *c = str; *c; c++) {
		if(*c == '\'' || *c == '"' || *c == '$' || *c == '`' || *c == '\\' || *c == ';' || *c == '|' || *c == '&' || *c == '\n' || *c == '>' || *c == '<' || *c == '(' || *c == ')') {
			return(false);
		}
	}
	return(true);
}

bool RestartUpgrade::downloadUpgradeFile(string urlHttps, string urlHttp, string destFilepathName, bool optional) {
	extern int opt_upgrade_try_http_if_https_fail;
	for(int pass = 0; pass < (opt_upgrade_try_http_if_https_fail ? 2 : 1); pass++) {
		string error;
		string _url = (pass == 1 ? urlHttp : urlHttps);
		if(verbosity > 0) {
			syslog(LOG_NOTICE, "try download file: '%s'", _url.c_str());
		}
		bool get_url_file_rslt = get_url_file(_url.c_str(), destFilepathName.c_str(), &error);
		long long int get_url_file_size = 0;
		if(get_url_file_rslt) {
			get_url_file_size = GetFileSize(destFilepathName);
			if(get_url_file_size <= 0) {
				get_url_file_rslt = false;
			} else if(get_url_file_size < 10000) {
				FILE *check_file_handle = fopen(destFilepathName.c_str(), "r");
				if(check_file_handle) {
					char *check_file_buffer = new FILE_LINE(0) char[get_url_file_size + 1];
					if(fread(check_file_buffer, 1, get_url_file_size, check_file_handle) == (unsigned)get_url_file_size) {
						check_file_buffer[get_url_file_size] = 0;
						vector<string> matches;
						if(reg_match(check_file_buffer, "<title>(.*)</title>", &matches, true) ||
						   reg_match(check_file_buffer, "<h1>(.*)</h1>", &matches, true)) {
							error = matches[1];
							get_url_file_rslt = false;
						}
					} else {
						get_url_file_rslt = false;
					}
					delete [] check_file_buffer;
					fclose(check_file_handle);
				} else {
					error = "failed check of the download file";
					get_url_file_rslt = false;
				}
			}
		}
		if(get_url_file_rslt) {
			if(verbosity > 0) {
				syslog(LOG_NOTICE, "download file '%s' finished (size: %lli)", _url.c_str(), GetFileSize(destFilepathName));
			}
			this->errorString = "";
			break;
		} else {
			this->errorString = "failed download upgrade";
			if(!error.empty()) {
				this->errorString += ": " + error;
			}
			if(pass || !opt_upgrade_try_http_if_https_fail) {
				unlink(destFilepathName.c_str());
				if(!optional) {
					rmdir_r(this->upgradeTempFileName.c_str());
					syslog(LOG_ERR, "upgrade failed - %s", this->errorString.c_str());
				} else if(verbosity > 0) {
					syslog(LOG_NOTICE, "optional upgrade file not downloaded (%s) - %s", _url.c_str(), this->errorString.c_str());
				}
				return(false);
			}
		}
	}
	if(!file_exists(destFilepathName)) {
		this->errorString = "failed download - missing destination file";
		if(!optional) {
			rmdir_r(this->upgradeTempFileName.c_str());
			syslog(LOG_ERR, "upgrade failed - %s", this->errorString.c_str());
		}
		return(false);
	}
	long long destFileSize = GetFileSize(destFilepathName.c_str());
	if(!destFileSize) {
		this->errorString = "failed download - zero size of destination file";
		unlink(destFilepathName.c_str());
		if(!optional) {
			rmdir_r(this->upgradeTempFileName.c_str());
			syslog(LOG_ERR, "upgrade failed - %s", this->errorString.c_str());
		}
		return(false);
	}
	return(true);
}

bool RestartUpgrade::downloadUpgradeFileViaServer(string urlForServer, string destFilepathName, bool optional) {
	extern sSnifferClientOptions snifferClientOptions;
	extern sSnifferServerClientOptions snifferServerClientOptions;
	cSocketBlock *sock = NULL;
	FILE *fh = NULL;
	bool destWritten = false;
	long long expectedSize = 0;
	long long totalReceived = 0;
	bool ok = false;
	if(!snifferClientOptions.isSetHostPort()) {
		this->errorString = "via-server upgrade requires sniffer client/server mode";
		goto cleanup;
	}
	if(verbosity > 0) {
		syslog(LOG_NOTICE, "try download file via server: '%s'", urlForServer.c_str());
	}
	sock = new FILE_LINE(0) cSocketBlock("sensor_upgrade", true);
	sock->setHostsPort(snifferClientOptions.hosts, snifferClientOptions.port);
	if(!sock->connect()) {
		this->errorString = "failed connect to server for upgrade";
		goto cleanup;
	}
	if(!sock->write("{\"type_connection\":\"sensor_upgrade\"}\r\n")) {
		this->errorString = "failed send connect command";
		goto cleanup;
	}
	{
		string rsltRsaKey;
		if(!sock->readBlock(&rsltRsaKey) || rsltRsaKey.find("rsa_key") == string::npos) {
			this->errorString = "failed read rsa key from server";
			goto cleanup;
		}
		JsonItem jsonRsaKey;
		jsonRsaKey.parse(rsltRsaKey);
		sock->set_rsa_pub_key(jsonRsaKey.getValue("rsa_key"));
		sock->generate_aes_keys();
		JsonExport jsonKeys;
		jsonKeys.add("password", snifferServerClientOptions.password);
		string aes_ckey, aes_ivec;
		sock->get_aes_keys(&aes_ckey, &aes_ivec);
		jsonKeys.add("aes_ckey", aes_ckey);
		jsonKeys.add("aes_ivec", aes_ivec);
		if(!sock->writeBlock(jsonKeys.getJson(), cSocket::_te_rsa)) {
			this->errorString = "failed send password & aes keys";
			goto cleanup;
		}
		string handshakeOk;
		if(!sock->readBlock(&handshakeOk) || handshakeOk != "OK") {
			this->errorString = "handshake rejected by server: " + handshakeOk;
			goto cleanup;
		}
		JsonExport reqExp;
		reqExp.add("version", this->version);
		reqExp.add("build", this->build);
		reqExp.add("arch", this->selectedArchStr.empty() ? this->getArchStr() : this->selectedArchStr);
		reqExp.add("url", urlForServer);
		if(!sock->writeBlock(reqExp.getJson(), cSocket::_te_aes)) {
			this->errorString = "failed send upgrade request";
			goto cleanup;
		}
		string statusStr;
		if(!sock->readBlock(&statusStr, cSocket::_te_aes)) {
			this->errorString = "failed read status from server";
			goto cleanup;
		}
		JsonItem statusJson;
		statusJson.parse(statusStr);
		string errFromServer = statusJson.getValue("error");
		if(!errFromServer.empty()) {
			this->errorString = "server error: " + errFromServer;
			goto cleanup;
		}
		expectedSize = atoll(statusJson.getValue("size").c_str());
	}
	fh = fopen(destFilepathName.c_str(), "wb");
	if(!fh) {
		this->errorString = "failed open destination file " + destFilepathName;
		goto cleanup;
	}
	destWritten = true;
	while(true) {
		string blockStr;
		if(!sock->readBlock(&blockStr, cSocket::_te_aes)) {
			this->errorString = "connection dropped during transfer";
			goto cleanup;
		}
		if(blockStr.length() > 0 && blockStr[0] == '{') {
			JsonItem ctrlJson;
			ctrlJson.parse(blockStr);
			if(!ctrlJson.getValue("eof").empty()) {
				break;
			}
			if(!ctrlJson.getValue("error").empty()) {
				this->errorString = "server error during transfer: " + ctrlJson.getValue("error");
				goto cleanup;
			}
		}
		if(fwrite(blockStr.data(), 1, blockStr.length(), fh) != blockStr.length()) {
			this->errorString = "failed write to destination file";
			goto cleanup;
		}
		totalReceived += blockStr.length();
		if(!sock->writeBlock("OK", cSocket::_te_aes)) {
			this->errorString = "failed ack chunk";
			goto cleanup;
		}
	}
	if(expectedSize > 0 && totalReceived != expectedSize) {
		this->errorString = "size mismatch: received " + intToString(totalReceived) +
				    " vs expected " + intToString(expectedSize);
		goto cleanup;
	}
	ok = true;
cleanup:
	if(fh) {
		fclose(fh);
	}
	if(sock) {
		delete sock;
	}
	if(!ok) {
		if(destWritten) {
			unlink(destFilepathName.c_str());
		}
		if(!optional) {
			rmdir_r(this->upgradeTempFileName.c_str());
			syslog(LOG_ERR, "upgrade failed - %s", this->errorString.c_str());
		} else if(verbosity > 0) {
			syslog(LOG_NOTICE, "optional upgrade file via server not downloaded (%s) - %s", urlForServer.c_str(), this->errorString.c_str());
		}
		return(false);
	}
	if(verbosity > 0) {
		syslog(LOG_NOTICE, "download via server finished (size: %lli)", totalReceived);
	}
	this->errorString = "";
	return(true);
}

bool RestartUpgrade::getUpgradeTempFileName() {
	this->upgradeTempFileName = tmpnam();
	return(!this->upgradeTempFileName.empty());
}

bool RestartUpgrade::getRestartTempScriptFileName() {
	this->restartTempScriptFileName = tmpnam();
	return(!this->restartTempScriptFileName.empty());
}

bool RestartUpgrade::getSafeRunTempScriptFileName() {
	this->safeRunTempScriptFileName = tmpnam();
	return(!this->safeRunTempScriptFileName.empty());
}

string RestartUpgrade::getCmdLine() {
	extern string cmdline;
	return(cmdline);
}

string RestartUpgrade::getRunDir() {
	extern string rundir;
	return(rundir);
}

bool VmCodecs::download(string *path) {
	string path_for_download = pathForDownload();
	if(path_for_download.empty()) {
		return(false);
	}
	string url = string("https://www.voipmonitor.org/vmcodecs/vmcodecs_") + "JhdLtvQY" + "_" + 
		     intToString(VMCODECS_MIN_VERSION / 1000) + "." + intToString(VMCODECS_MIN_VERSION % 1000);
	string url_gz = url + ".gz";
	string url_md5 = url + ".md5";
	DownloadFile *downloadFile = new FILE_LINE(0) DownloadFile(url_gz.c_str(), path_for_download.c_str(), "vmcodecs");
	downloadFile->setUrlMd5(url_md5.c_str());
	downloadFile->setGz(true);
	downloadFile->setExecutable(true);
	downloadFile->setSyslogPrefix("download vmcodecs");
	bool ok = downloadFile->download();
	delete downloadFile;
	if(ok) {
		*path = path_for_download;
	}
	return(ok);
}

bool VmCodecs::findVersionOK(string *path) {
	if(getVersion("") >= VMCODECS_MIN_VERSION) {
		*path = "";
		return(true);
	}
	vector<string> paths;
	getPaths(&paths, false);
	for(unsigned i = 0; i < paths.size(); i++) {
		if(getVersion(paths[i]) >= VMCODECS_MIN_VERSION) {
			*path = paths[i];
			return(true);
		}
	}
	return(false);
}

int VmCodecs::getVersion(string path) {
	if(!path.empty() &&
	   !file_exists((path + (path.empty() ? "" : "/") + "vmcodecs").c_str())) {
		return(-1);
	}
	int rslt = -1;
	FILE *cmd_pipe = popen((path + (path.empty() ? "" : "/") + "vmcodecs --version 2>&1").c_str(), "r"); // TODO: create an alternative using vm_pexec
	if(cmd_pipe) {
		char buffRslt[512] = "";
		if(fgets(buffRslt, 512, cmd_pipe)) {
			const char *version_prefix = "ver ";
			const char *version_prefix_pos = strstr(buffRslt, version_prefix);
			if(version_prefix_pos) {
				int version_major = 0;
				int version_minor = 0;
				if(sscanf(version_prefix_pos + strlen(version_prefix), "%i.%i", &version_major, &version_minor) == 2) {
					rslt = version_major * 1000 + version_minor;
				}
			}
		}
		pclose(cmd_pipe);
	}
	return(rslt);
}

string VmCodecs::pathForDownload() {
	vector<string> paths;
	getPaths(&paths, false);
	for(unsigned i = 0; i < paths.size(); i++) {
		if(access(paths[i].c_str(), F_OK) == 0) {
			return(paths[i]);
		}
	}
	return("");
}

void VmCodecs::getPaths(vector<string> *paths, bool with_opt_vmcodecs_path) {
	paths->clear();
	if(with_opt_vmcodecs_path) {
		extern char opt_vmcodecs_path[1024];
		if(opt_vmcodecs_path[0]) {
			addPath(opt_vmcodecs_path, paths);
		}
	}
	extern string binaryPath;
	if(!binaryPath.empty()) {
		addPath(binaryPath, paths);
	}
	addPath("/usr/local/sbin", paths);
	addPath("/tmp", paths);
}

void VmCodecs::addPath(string path, vector<string> *paths) {
	if(path.empty()) {
		return;
	}
	for(unsigned i = 0; i < paths->size(); i++) {
		if(path == (*paths)[i]) {
			return;
		}
	}
	paths->push_back(path);
}


DownloadFile::DownloadFile(const char *url, const char *folder, const char *filename) {
	this->url = url;
	this->filename = filename;
	this->folder = folder;
	gz = false;
	executable = false;
}

DownloadFile::~DownloadFile() {
	destroyTmpFolder();
}

void DownloadFile::setUrlMd5(const char *url_md5) {
	this->url_md5 = url_md5;
}

void DownloadFile::setGz(bool gz) {
	this->gz = gz;
}

void DownloadFile::setExecutable(bool executable) {
	this->executable = executable;
}

void DownloadFile::setSyslogPrefix(const char *syslog_prefix) {
	this->syslog_prefix = syslog_prefix;
}

bool DownloadFile::download() {
	if(!createTmpFolder()) {
		return(false);
	}
	string md5;
	if(!url_md5.empty()) {
		string download_file_md5 = tmp_folder + "/" + filename + ".md5";
		if(!download(url_md5.c_str(), download_file_md5.c_str())) {
			return(false);
		}
		if(!read_md5(download_file_md5.c_str(), &md5)) {
			return(false);
		}
	}
	string download_file = tmp_folder + "/" + filename + (gz ? ".gz" : "");
	if(!download(url.c_str(), download_file.c_str())) {
		return(false);
	}
	if(gz) {
		string download_unzip_file = tmp_folder + "/" + filename;
		if(!unzip(download_file.c_str(), download_unzip_file.c_str())) {
			return(false);
		}
		download_file = download_unzip_file;
	}
	if(!md5.empty()) {
		if(!check_md5(download_file.c_str(), md5)) {
			return(false);
		}
	}
	string dst_file = folder + "/" + filename;
	if(!copy(download_file.c_str(), dst_file.c_str())) {
		return(false);
	}
	if(executable) {
		if(!chmod_executable(dst_file.c_str())) {
			return(false);
		}
	}
	return(true);
}

bool DownloadFile::createTmpFolder() {
	tmp_folder = tmpnam();
	if(tmp_folder.empty()) {
		error = "failed create name for temp folder";
		syslog(LOG_ERR);
		return(false);
	}
	unlink(tmp_folder.c_str());
	if(mkdir(tmp_folder.c_str(), 0700)) {
		error = "failed create temp folder";
		syslog(LOG_ERR);
		return(false);
	}
	return(true);
}

void DownloadFile::destroyTmpFolder() {
	if(!tmp_folder.empty()) {
		rmdir_r(tmp_folder.c_str());
	}
}

bool DownloadFile::download(const char *url, const char *dst_file) {
	if(file_exists(dst_file)) {
		unlink(dst_file);
	}
	syslog(LOG_NOTICE, (string("try download file '") + url + "' to '" + dst_file + "'").c_str());
	string error_download;
	bool get_url_file_rslt = get_url_file(url, dst_file, &error_download);
	long long int get_url_file_size = 0;
	if(get_url_file_rslt) {
		get_url_file_size = GetFileSize(dst_file);
		if(get_url_file_size <= 0) {
			error_download = "failed store to the download file";
			get_url_file_rslt = false;
		} else if(get_url_file_size < 10000) {
			FILE *check_file_handle = fopen(dst_file, "r");
			if(check_file_handle) {
				char *check_file_buffer = new FILE_LINE(0) char[get_url_file_size + 1];
				if(fread(check_file_buffer, 1, get_url_file_size, check_file_handle) == (unsigned)get_url_file_size) {
					check_file_buffer[get_url_file_size] = 0;
					vector<string> matches;
					if(reg_match(check_file_buffer, "<title>(.*)</title>", &matches, true) ||
					   reg_match(check_file_buffer, "<h1>(.*)</h1>", &matches, true)) {
						error_download = matches[1];
						get_url_file_rslt = false;
					}
				} else {
					error_download = "failed access to the download file";
					get_url_file_rslt = false;
				}
				delete [] check_file_buffer;
				fclose(check_file_handle);
			} else {
				error_download = "failed check of the download file";
				get_url_file_rslt = false;
			}
		}
	}
	if(get_url_file_rslt) {
		syslog(LOG_NOTICE, (string("download file '") + url + "' finished (size: " + intToString(GetFileSize(dst_file)) + ")").c_str());
		return(true);
	} else {
		error = string("failed download file '") + url + "' : " + (error_download.empty() ? "unknown error" : error_download);
		syslog(LOG_ERR);
		return(false);
	}
}

bool DownloadFile::unzip(const char *src, const char *dst) {
	if(file_exists(dst)) {
		unlink(dst);
	}
	string error_unzip = _gunzip_s(src, dst);
	if(error_unzip.empty()) {
		syslog(LOG_NOTICE, "unzip finished");
		return(true);
	} else {
		error = "unzip failed : " + error_unzip;
		syslog(LOG_ERR);
		return(false);
	}
}

bool DownloadFile::read_md5(const char *filename, string *md5) {
	FILE *file = fopen(filename, "r");
	if(file) {
		bool ok = false;
		char buffer[512];
		if(fgets(buffer, sizeof(buffer), file)) {
			unsigned row_length = strlen(buffer);
			while(buffer[row_length - 1] == '\n') {
				buffer[row_length - 1] = 0;
				row_length--;
			}
			if(row_length == 32) {
				*md5 = buffer;
				ok = true;
			}
		}
		if(!ok) {
			error = string("failed read md5 from file '") + filename + "'";
			syslog(LOG_ERR);
		}
		fclose(file);
		return(ok);
	} else {
		error = string("failed read md5 - missing file '") + filename + "'";
		syslog(LOG_ERR);
		return(false);
	}
}

bool DownloadFile::check_md5(const char *filename, string md5) {
	string file_md5 = GetFileMD5(filename);
	if(file_md5 == md5) {
		syslog(LOG_NOTICE, "check md5 finished");
		return(true);
	} else {
		error = string("bad md5: ") + file_md5 + " <> " + md5;
		syslog(LOG_ERR);
		return(false);
	}
}

bool DownloadFile::copy(const char *src, const char *dst) {
	if(file_exists(dst)) {
		unlink(dst);
	}
	if(copy_file(src, dst, true) > 0) {
		syslog(LOG_NOTICE, "copy finished");
		return(true);
	} else {
		error = string("failed copy download content to '") + dst + "'";
		syslog(LOG_ERR);
		return(false);
	}
}

bool DownloadFile::chmod_executable(const char *filename) {
	if(!chmod(filename, 0755)) {
		syslog(LOG_NOTICE, "chmod 0755 finished");
		return(true);
	} else {
		error = string("failed chmod 0755 to '") + filename + "'";
		syslog(LOG_ERR);
		return(false);
	}
}

void DownloadFile::syslog(int type, const char *str) {
	if(!syslog_prefix.empty()) {
		::syslog(type, "%s: %s", syslog_prefix.c_str(), str ? str : error.c_str());
	}
}


int findPIDinPSline (char *line) {
	while(*line && !isdigit(*line)) {
		++line;
	}
	return(atoi(line));
}

bool binaryFileExists(const char *cmd) {
	#if PREFER_VM_PEXEC
	SimpleBuffer out, err;
	vm_pexec((string("which ") + escapeShellArgument(cmd)).c_str(), &out, &err);
	return(strstr((char*)out, "which:") || strstr((char*)err, "which:") ? false : true);
	#else
	FILE *cmd_pipe = popen((string("which ") + escapeShellArgument(cmd) + " 2>&1").c_str(), "r");
	char buffRslt[512];
	fgets(buffRslt, 512, cmd_pipe);
	pclose(cmd_pipe);
	return(strstr(buffRslt, "which:") ? false : true);
	#endif
}

bool binaryFilePresence(const char *cmd, const char *not_exist_searchstr) {
	#if PREFER_VM_PEXEC
	SimpleBuffer out, err;
	if(!vm_pexec(cmd, &out, &err)) {
		return(false);
	}
	return(strstr((char*)out, not_exist_searchstr) || strstr((char*)err, not_exist_searchstr) ? false : true);
	#else
	FILE *cmd_pipe = popen((string(cmd) + " 2>&1").c_str(), "r");
	char buffRslt[512];
	fgets(buffRslt, 512, cmd_pipe);
	pclose(cmd_pipe);
	return(strstr(buffRslt, not_exist_searchstr) ? false : true);
	#endif
}

bool isBashPresent(void) {
	return(binaryFilePresence("bash --version", " bash:"));
}

bool isPSrightVersion(void) {
	return(binaryFilePresence("ps -V", "ps:"));
}

bool isEthtoolInstalled(void) {
	return(binaryFilePresence("ethtool --version", " ethtool:"));
}

list<int> getPids(string app, string grep_search) {
	list<int> pids;
	#if PREFER_VM_PEXEC && !defined FREEBSD
	string cmd = "ps -w -C '" + app.substr(0, 15) + "' -o pid,args";
	SimpleBuffer out;
	if(vm_pexec(cmd.c_str(), &out) && out.size()) {
		vector<string> out_v = split((char*)out, '\n');
		for(unsigned i = 0; i < out_v.size(); i++) {
			if(reg_match(out_v[i].c_str(), grep_search.c_str()) &&
			   !strcasestr(out_v[i].c_str(), "<defunct>")) {
				int pid = findPIDinPSline((char*)out_v[i].c_str());
				if(pid) {
					pids.push_back(pid);
				}
			}
		}
	}
	#else
	string cmd;
	char buffRslt[512];
#ifdef FREEBSD
	cmd = "ps -a -w -x -o pid,comm,args | grep -E '^ {0,}[[:digit:]]+ " + app + " ' | grep '" + grep_search + "'";
#else
	cmd = "ps -C '" + app.substr(0, 15) + "' -o pid,args | grep '" + grep_search + "'";
#endif
	FILE *cmd_pipe = popen(cmd.c_str(), "r");
	while(fgets(buffRslt, 512, cmd_pipe)) {
		if(!strcasestr(buffRslt, "<defunct>")) {
			int pid = findPIDinPSline(buffRslt);
			if(pid) {
				pids.push_back(pid);
			}
		}
	}
	pclose(cmd_pipe);
	#endif
	return(pids);
}

bool existsPidProcess(int pid) {
	bool exists = false;
	string cmd = "ps -p " + intToString(pid) + " -o pid";
	#if PREFER_VM_PEXEC
	SimpleBuffer out;
	if(vm_pexec(cmd.c_str(), &out) && out.size()) {
		vector<string> out_v = split((char*)out, '\n');
		for(unsigned i = 0; i < out_v.size(); i++) {
			if(findPIDinPSline((char*)out_v[i].c_str()) == pid) {
				exists = true;
				break;
			}
		}
	}
	#endif
	FILE *cmd_pipe = popen(cmd.c_str(), "r");
	char buffRslt[512];
	while(fgets(buffRslt, 512, cmd_pipe)) {
		if(findPIDinPSline(buffRslt) == pid) {
			exists = true;
			break;
		}
	}
	pclose(cmd_pipe);
	return(exists);
}

bool existsAnotherInstance() {
	bool exists = false;
	list<int> pids = getPids(appname, configfile);
	for (list<int>::iterator checkPid = pids.begin(); checkPid != pids.end(); checkPid++) {
		if(*checkPid != ownPidStart && *checkPid != ownPidFork) {
			exists = true;
			break;
		}
	}
	return(exists);
}

WDT::WDT() {
	pid = 0;
	killOtherScript();
	if(createScript()) {
		runScript();
	}
}

WDT::~WDT() {
	killScript();
	unlinkScript();
}

void WDT::runScript() {
	pid = fork();
	if(pid == 0) {
		if(verbosity > 0) {
			syslog(LOG_NOTICE, "run watchdog script (pid %i)", getpid());
		}
		close_all_fd();
		if(cSystemdService::isService() && runScript_systemdScope()) {
			return;
		}
		if(runScript_direct()) {
			return;
		}
		if(runScript_bash()) {
			return;
		}
		kill(getpid(), SIGKILL);
	}
}

bool WDT::runScript_systemdScope() {
	if(execlp("systemd-run", "systemd-run", "--scope", "--quiet",
		  getScriptFileName().c_str(), NULL) == -1) {
		syslog(LOG_NOTICE, "run watchdog script via systemd-run failed - %s (%i)", strerror(errno), errno);
	}
	return(false);
}

bool WDT::runScript_direct() {
	if(execl(getScriptFileName().c_str(), "Command-line", NULL) == -1) {
		syslog(LOG_NOTICE, "run watchdog script (%s) failed - %s (%i)", getScriptFileName().c_str(), strerror(errno), errno);
	}
	return(false);
}

bool WDT::runScript_bash() {
	syslog(LOG_NOTICE, "try run watchdog script via bash");
	if(execlp("bash", "bash", getScriptFileName().c_str(), NULL) == -1) {
		syslog(LOG_NOTICE, "run watchdog script via bash (%s) failed - %s (%i)", getScriptFileName().c_str(), strerror(errno), errno);
	}
	return(false);
}

void WDT::killScript() {
	if(pid) {
		syslog(LOG_NOTICE, "kill watchdog script (pid %i)", pid);
		kill(pid, 9);
	}
}

void WDT::killOtherScript() {
	for(int pass = 0; pass < 2; pass++) {
		list<int> pids = getPids(pass == 0 ? getScriptName() : "bash", pass == 0 ? getScriptName() +  "$" : getScriptFileName() + "$");
		for (list<int>::iterator pidOther = pids.begin(); pidOther != pids.end(); pidOther++) {
			syslog(LOG_NOTICE, "kill old watchdog script (pid %i)", *pidOther);
			kill(*pidOther, 9);
		}
	}
}

bool WDT::createScript() {
	extern string wdt_run_command;
	FILE *fileHandle = fopen(getScriptFileName().c_str(), "wt");
	if(fileHandle) {
		fputs(SCRIPT_SHELL, fileHandle);
		fprintf(fileHandle, "rm '%s'\n", getScriptFileName().c_str());
		fputs("while [ true ]\n", fileHandle);
		fputs("do\n", fileHandle);
		fputs("sleep 5\n", fileHandle);
		string run_command;
		if(!wdt_run_command.empty()) {
			run_command = wdt_run_command;
		} else if(cSystemdService::isService()) {
			run_command = cSystemdService::safeRestartServiceStr();
		} else {
			run_command = "cd '" + getRunDir() + "'; " + getCmdLine();
		}
#ifdef FREEBSD
		fprintf(fileHandle,
			"if [ -z \"`ps -a -w -x -o pid,comm,args | grep -E '^ {0,}[[:digit:]]+ %s ' | grep '%s'`\" ]; "
			"then %s; "
			"fi\n",
			appname.c_str(), configfile,
			run_command.c_str());
#else
		fprintf(fileHandle,
			"if [ -z \"`ps -C '%s' -o pid,args | grep '%s'`\" ]; "
			"then %s; "
			"fi\n",
			appname.substr(0, 15).c_str(), configfile,
			run_command.c_str());
#endif
		fputs("done\n", fileHandle);
		fclose(fileHandle);
		if(!chmod(getScriptFileName().c_str(), 0755)) {
			return(true);
		} else {
			if(verbosity > 0) {
				syslog(LOG_ERR, "chmod 0755 for watchdog script failed");
			}
		}
	} else {
		if(verbosity > 0) {
			syslog(LOG_ERR, "create watchdog script failed");
		}
	}
	return(false);
}

void WDT::unlinkScript() {
	unlink(getScriptFileName().c_str());
}

string WDT::getScriptName() {
	string scriptName = appname + "_watchdog";
	if(getConfigFile().length()) {
		scriptName += '_' + getConfigFile();
	}
	return(scriptName);
}

string WDT::getScriptFileName() {
	char const *tmpPath = getenv("TMPDIR");
	if(!tmpPath) {
		tmpPath = "/tmp";
	}
	return(string(tmpPath) + '/' + getScriptName());
}

string WDT::getCmdLine() {
	extern string cmdline;
	return(cmdline);
}

string WDT::getRunDir() {
	extern string rundir;
	return(rundir);
}

string WDT::getConfigFile() {
	extern string configfilename;
	return(configfilename);
}

std::string pexec(char* cmd, int *exitCode) {
	FILE* pipe = popen(cmd, "r");
	if (!pipe) return "ERROR";
	char buffer[128];
	std::string result = "";
	while(!feof(pipe)) {
		if(fgets(buffer, 128, pipe) != NULL)
			result += buffer;
	}
	int _exitCode = pclose(pipe);
	if(exitCode) {
		*exitCode = _exitCode;
	}
	return result;
}

std::string string_size(const char *s, unsigned size) {
	std::string str(s);
	if(str.length() > size) {
		str.resize(size);
	}
	return(str);
}

bool string_is_numeric(const char *s) {
	if(!*s) {
		return(false);
	}
	while(*s) {
		if(!isdigit(*s)) {
			return(false);
		}
		++s;
	}
	return(true);
}

bool string_is_alphanumeric(const char *s) {
	if(!*s) {
		return(false);
	}
	while(*s) {
		if(!isdigit(*s) && !isalpha(*s)) {
			return(false);
		}
		++s;
	}
	return(true);
}


bool str_like(const char *str, const char *pattern) {
	unsigned pattern_length = strlen(pattern);
	if(!pattern_length) return(false);
	bool boundLeft = true;
	bool boundRight = true;
	int wildcard = 0;
	string pattern_str = pattern;
	if(pattern_str.size() && pattern_str[0] == '%') {
		pattern_str.erase(0, 1);
		boundLeft = false;
	}
	if(pattern_str.size() && pattern_str[pattern_str.size() - 1] == '%') {
		pattern_str.erase(pattern_str.length() - 1, 1);
		boundRight = false;
	}
	if(pattern_str.find('%') == string::npos) {
		pattern_length = pattern_str.length();
		wildcard = pattern_str.find('_') != string::npos ? 1 : 0;
	} else {
		pattern_str = pattern;
		wildcard = 2;
	}
	if((boundLeft && boundRight) || wildcard == 2) {
		return(wildcard ?
			!strcasecmp_wildcard(str, pattern_str.c_str(), "_", "%") :
			!strcasecmp(str, pattern_str.c_str()));
	} else if(boundLeft) {
		return(wildcard ?
			!strncasecmp_wildcard(str, pattern_str.c_str(), pattern_length, "_", "%") :
			!strncasecmp(str, pattern_str.c_str(), pattern_length));
	} else if(boundRight) {
		unsigned str_length = strlen(str);
		if(str_length >= pattern_length) {
			return(wildcard ?
				!strcasecmp_wildcard(str + str_length - pattern_length, pattern_str.c_str(), "_", "%") :
				!strcasecmp(str + str_length - pattern_length, pattern_str.c_str()));
		} else {
			return(false);
		}
	} else {
		return(wildcard ?
			strcasestr_wildcard(str, pattern_str.c_str(), "_", "%") :
			strcasestr(str, pattern_str.c_str()));
	}
}


bool check_ip_in(vmIP ip, vector<vmIP> *vect_ip, vector<vmIPmask> *vect_net, bool trueIfVectEmpty) {
	if(!vect_ip->size() && !vect_net->size()) {
		return(trueIfVectEmpty);
	}
	if(vect_ip->size()) {
		vector<vmIP>::iterator iterIp;
		iterIp = std::lower_bound(vect_ip->begin(), vect_ip->end(), ip);
		if(iterIp != vect_ip->end() && iterIp->mask(ip) == *iterIp) {
			return(true);
		}
	}
	if(vect_net->size()) {
		for(size_t i = 0; i < vect_net->size(); i++) {
			if((*vect_net)[i].ip.network((*vect_net)[i].mask) == ip.network((*vect_net)[i].mask)) {
				return(true);
			}
		}
	}
	return(false);
}

bool check_ip(vmIP ip, vmIP net, unsigned mask_length) {
	if(!net.isSet() && mask_length == 0) {
		return(true);
	}
	if(ip.is_v6() != net.is_v6()) {
		return(false);
	}
	return(mask_length == 0 || mask_length >= net.bits() ?
		ip == net :
		ip.network(mask_length) == net.network(mask_length));
}


void ListIP::addComb(string &ip, ListIP *negList, bool autoMask) {
	addComb(ip.c_str(), negList, autoMask);
}

void ListIP::addComb(const char *ip, ListIP *negList, bool autoMask) {
	vector<string>ip_elems = split(ip, split(" |,|;|\t|\r|\n", "|"), true);
	for(size_t i = 0; i < ip_elems.size(); i++) {
		if(ip_elems[i][0] == '!') {
			if(negList) {
				negList->add(ip_elems[i].substr(1).c_str(), autoMask);
			}
		} else {
			add(ip_elems[i].c_str(), autoMask);
		}
	}
}

void ListIP::add(vector<vmIP> *ip) {
	for(unsigned i = 0; i < ip->size(); i++) {
		add((*ip)[i]);
	}
}

void ListIP::add(vector<vmIPmask> *net, int limit_host_bits_for_convert_to_ips) {
	for(unsigned i = 0; i < net->size(); i++) {
		if(limit_host_bits_for_convert_to_ips > 0 &&
		   (*net)[i].host_bits() <= limit_host_bits_for_convert_to_ips) {
			add_hosts(&(*net)[i]);
		} else {
			add((*net)[i].ip, (*net)[i].mask);
		}
	}
}

void ListIP::add_hosts(vmIPmask *net) {
	list<vmIP> list_ip;
	net->ip_list(&list_ip);
	for(list<vmIP>::iterator iter = list_ip.begin(); iter != list_ip.end(); iter++) {
		add(*iter);
	}
}

GroupIP::GroupIP() {
	this->id = 0;
}

GroupIP::GroupIP(unsigned id, const char *descr, const char *ip) {
	this->id = id;
	this->descr = descr;
	this->white.addComb(ip, &this->black);
}

GroupsIP::GroupsIP() {
	min_mask_length = -1;
}

GroupsIP::~GroupsIP() {
	for(map<unsigned, GroupIP*>::iterator it = groups.begin(); it != groups.end(); it++) {
		delete it->second;
	}
}

void GroupsIP::load(SqlDb *sqlDb) {
	for(map<unsigned, GroupIP*>::iterator it = groups.begin(); it != groups.end(); it++) {
		delete it->second;
	}
	groups.clear();
	listIP.clear();
	listNet.clear();
	min_mask_length = -1;
	bool _createSqlObject = false;
	if(!sqlDb) {
		sqlDb = createSqlObject();
		_createSqlObject = true;
	}
	sqlDb->query("select * from cb_ip_groups");
	SqlDb_rows rows;
	sqlDb->fetchRows(&rows);
	SqlDb_row row;
	while((row = rows.fetchRow())) {
		unsigned id = atoi(row["id"].c_str());
		GroupIP *group = new FILE_LINE(38004) GroupIP(id, row["descr"].c_str(), row["ip"].c_str());
		groups[id] = group;
	}
	if(_createSqlObject) {
		delete sqlDb;
	}
	for(map<unsigned, GroupIP*>::iterator it = groups.begin(); it != groups.end(); it++) {
		std::vector<IP> *src_IP = &it->second->white.listIP;
		std::vector<IP>::iterator it_src_IP = src_IP->begin();
		while(it_src_IP != src_IP->end()) {
			IP ip = *it_src_IP;
			listIP[ip] = it->first;
			++it_src_IP;
		}
		std::vector<IP> *src_Net = &it->second->white.listNet;
		std::vector<IP>::iterator it_src_Net = src_Net->begin();
		while(it_src_Net != src_Net->end()) {
			IP net = *it_src_Net;
			listNet[net] = it->first;
			if(min_mask_length < 0 || net.mask_length < min_mask_length) {
				min_mask_length = net.mask_length;
			}
			++it_src_Net;
		}
	}
}

GroupIP *GroupsIP::getGroup(vmIP ip) {
	if(listIP.size()) {
		std::map<IP, unsigned>::iterator it_ip = listIP.lower_bound(IP(ip));
		if(it_ip != listIP.end()) {
			IP *_ip = (IP*)&it_ip->first;
			if(_ip->checkIP(ip)) {
				return(groups[it_ip->second]);
			}
		}
	}
	if(listNet.size()) {
		std::map<IP, unsigned>::iterator it_net = listNet.lower_bound(IP(ip));
		if(it_net != listNet.end() && ((IP*)&it_net->first)->checkIP(ip)) {
			return(groups[it_net->second]);
		}
		vmIP min_net = min_mask_length > 0 ? ip.network(min_mask_length) : vmIP();
		while(it_net != listNet.begin()) {
			--it_net;
			IP *_net = (IP*)&it_net->first;
			if(_net->ip.bits() == ip.bits() && _net->ip < min_net) {
				break;
			}
			if(_net->checkIP(ip)) {
				return(groups[it_net->second]);
			}
		}
	}
	return(NULL);
}

bool needDecodePhoneNumber(const char *number) {
	return(strchr(number, '#') != NULL);
}

bool decodePhoneNumber(const char *number, string *decoded) {
	const char *pos_enc = strstr(number, "%23");
	if(!pos_enc) {
		return(false);
	}
	decoded->clear();
	decoded->reserve(strlen(number));
	decoded->append(number, pos_enc - number);
	for(const char *p = pos_enc; *p; p++) {
		if(*p == '%' && !strncmp(p, "%23", 3)) {
			*decoded += '#';
			p += 2;
		} else {
			*decoded += *p;
		}
	}
	return(true);
}

void ListPhoneNumber::addComb(string &number, ListPhoneNumber *negList, PhoneNumber::eTypeNumber type, bool enableNull, bool filterInterval) {
	addComb(number.c_str(), negList, type, enableNull, filterInterval);
}

void ListPhoneNumber::addComb(const char *number, ListPhoneNumber *negList, PhoneNumber::eTypeNumber type, bool enableNull, bool filterInterval) {
	vector<string> delimiters = split(" |,|;|\t|\r|\n", "|");
	vector<sNoSplitBorders> no_split_borders;
	no_split_borders.push_back(sNoSplitBorders("R(", ")"));
	no_split_borders.push_back(sNoSplitBorders("[", "]", true));
	vector<string>number_elems = split_ext(number, delimiters, &no_split_borders, true);
	for(size_t i = 0; i < number_elems.size(); i++) {
		if(number_elems[i][0] == '!') {
			if(negList) {
				negList->add(number_elems[i].substr(1).c_str(), type, filterInterval ? PhoneNumber::_ti_filter : PhoneNumber::_ti_std);
			}
		} else if(enableNull && number_elems[i] == "NULL") {
			null = true;
		} else {
			add(number_elems[i].c_str(), type, filterInterval ? PhoneNumber::_ti_filter : PhoneNumber::_ti_std);
		}
	}
}

void ListUA::addComb(string &ua, ListUA *negList,
		     bool enableSpaceSeparator, const char *separators, const char *separatorsSeparator) {
	addComb(ua.c_str(), negList,
		enableSpaceSeparator, separators, separatorsSeparator);
}

void ListUA::addComb(const char *ua, ListUA *negList,
		     bool enableSpaceSeparator, const char *separators, const char *separatorsSeparator) {
	if(!separators) {
		separators = enableSpaceSeparator ? " |,|;|\t|\r|\n" : ",|;|\t|\r|\n";
	}
	if(!separatorsSeparator) {
		separatorsSeparator = "|";
	}
	vector<string>ua_elems = split(ua, split(separators, separatorsSeparator), true);
	for(size_t i = 0; i < ua_elems.size(); i++) {
		if(ua_elems[i][0] == '!') {
			if(negList) {
				negList->add(ua_elems[i].substr(1).c_str());
			}
		} else {
			add(ua_elems[i].c_str());
		}
	}
}

void ListCheckString::addComb(string &checkString, ListCheckString *negList,
			      bool enableSpaceSeparator, const char *separators, const char *separatorsSeparator,
			      bool enableNoSplitBorders, bool enableNull, bool enableInterval) {
	addComb(checkString.c_str(), negList,
		enableSpaceSeparator, separators, separatorsSeparator,
		enableNoSplitBorders, enableNull, enableInterval);
}

void ListCheckString::addComb(const char *checkString, ListCheckString *negList,
			      bool enableSpaceSeparator, const char *separators, const char *separatorsSeparator,
			      bool enableNoSplitBorders, bool enableNull, bool enableInterval) {
	if(!separators) {
		separators = enableSpaceSeparator ? " |,|;|\t|\r|\n" : ",|;|\t|\r|\n";
	}
	if(!separatorsSeparator) {
		separatorsSeparator = "|";
	}
	vector<string>checkString_elems = enableNoSplitBorders ?
					  split_filter(checkString, separators, separatorsSeparator) :
					  split(checkString, split(separators, separatorsSeparator), true);
	for(size_t i = 0; i < checkString_elems.size(); i++) {
		if(checkString_elems[i][0] == '!') {
			if(negList) {
				negList->add(checkString_elems[i].substr(1).c_str(), enableInterval);
			}
		} else if(enableNull && checkString_elems[i] == "NULL") {
			null = true;
		} else {
			add(checkString_elems[i].c_str(), enableInterval);
		}
	}
}

ListIP_wb::ListIP_wb(bool autoLock)
 : white(autoLock),
   black(autoLock) {
}

void ListIP_wb::addWhite(string &ip, bool autoMask) {
	white.addComb(ip, &black, autoMask);
}

void ListIP_wb::addWhite(const char *ip, bool autoMask) {
	white.addComb(ip, &black, autoMask);
}

void ListIP_wb::addBlack(string &ip, bool autoMask) {
	black.addComb(ip, &white, autoMask);
}

void ListIP_wb::addBlack(const char *ip, bool autoMask) {
	black.addComb(ip, &white, autoMask);
}

ListPhoneNumber_wb::ListPhoneNumber_wb(bool autoLock)
 : white(autoLock),
   black(autoLock) {
}

void ListPhoneNumber_wb::addWhite(string &number, PhoneNumber::eTypeNumber type, bool enableNull, bool filterInterval) {
	white.addComb(number, &black, type, enableNull, filterInterval);
}

void ListPhoneNumber_wb::addWhite(const char *number, PhoneNumber::eTypeNumber type, bool enableNull, bool filterInterval) {
	white.addComb(number, &black, type, enableNull, filterInterval);
}

void ListPhoneNumber_wb::addBlack(string &number, PhoneNumber::eTypeNumber type, bool enableNull, bool filterInterval) {
	black.addComb(number, &white, type, enableNull, filterInterval);
}

void ListPhoneNumber_wb::addBlack(const char *number, PhoneNumber::eTypeNumber type, bool enableNull, bool filterInterval) {
	black.addComb(number, &white, type, enableNull, filterInterval);
}

ListUA_wb::ListUA_wb(bool autoLock)
 : white(autoLock),
   black(autoLock) {
}

void ListUA_wb::addWhite(string &ua,
			 bool enableSpaceSeparator, const char *separators, const char *separatorsSeparator) {
	white.addComb(ua, &black,
		      enableSpaceSeparator, separators, separatorsSeparator);
}

void ListUA_wb::addWhite(const char *ua,
			 bool enableSpaceSeparator, const char *separators, const char *separatorsSeparator) {
	white.addComb(ua, &black,
		      enableSpaceSeparator, separators, separatorsSeparator);
}

void ListUA_wb::addBlack(string &ua,
			 bool enableSpaceSeparator, const char *separators, const char *separatorsSeparator) {
	black.addComb(ua, &white,
		      enableSpaceSeparator, separators, separatorsSeparator);
}

void ListUA_wb::addBlack(const char *ua,
			 bool enableSpaceSeparator, const char *separators, const char *separatorsSeparator) {
	black.addComb(ua, &white,
		      enableSpaceSeparator, separators, separatorsSeparator);
}

ListCheckString_wb::ListCheckString_wb(bool autoLock)
 : white(autoLock),
   black(autoLock) {
}

void ListCheckString_wb::addWhite(string &checkString,
				  bool enableSpaceSeparator, const char *separators, const char *separatorsSeparator,
				  bool enableNoSplitBorders, bool enableNull, bool enableInterval) {
	white.addComb(checkString, &black,
		      enableSpaceSeparator, separators, separatorsSeparator,
		      enableNoSplitBorders, enableNull, enableInterval);
}

void ListCheckString_wb::addWhite(const char *checkString,
				  bool enableSpaceSeparator, const char *separators, const char *separatorsSeparator,
				  bool enableNoSplitBorders, bool enableNull, bool enableInterval) {
	white.addComb(checkString, &black,
		      enableSpaceSeparator, separators, separatorsSeparator,
		      enableNoSplitBorders, enableNull, enableInterval);
}

void ListCheckString_wb::addBlack(string &checkString,
				  bool enableSpaceSeparator, const char *separators, const char *separatorsSeparator,
				  bool enableNoSplitBorders, bool enableNull, bool enableInterval) {
	black.addComb(checkString, &white,
		      enableSpaceSeparator, separators, separatorsSeparator,
		      enableNoSplitBorders, enableNull, enableInterval);
}

void ListCheckString_wb::addBlack(const char *checkString,
				  bool enableSpaceSeparator, const char *separators, const char *separatorsSeparator,
				  bool enableNoSplitBorders, bool enableNull, bool enableInterval) {
	black.addComb(checkString, &white,
		      enableSpaceSeparator, separators, separatorsSeparator,
		      enableNoSplitBorders, enableNull, enableInterval);
}


ParsePacket::ppNode::ppNode() {
	init_node();
	init_subnodes();
}

ParsePacket::ppNode::~ppNode() {
	for(int i = 0; i < 256; i++) {
		if(nodes[i]) {
			delete nodes[i];
		}
	}
}

void ParsePacket::ppNode::addNode(const char *nodeName, eTypeNode typeNode, int nodeIndex, bool isContentLength) {
	while(*nodeName == '\n') {
		 ++nodeName;
	}
	if(*nodeName) {
		unsigned char nodeChar = (unsigned char)*nodeName;
		if(nodeChar >= 'A' && nodeChar <= 'Z') {
			nodeChar -= 'A' - 'a';
		}
		ppNode *node = (ppNode*)nodes[nodeChar];
		if(!node) {
			node = new FILE_LINE(38005) ppNode;
		}
		node->addNode(nodeName + 1, typeNode, nodeIndex, isContentLength);
		if(!nodes[nodeChar]) {
			nodes[nodeChar] = node;
		}
	} else {
		leaf = true;
		this->typeNode = typeNode;
		this->nodeIndex = nodeIndex;
		this->isContentLength = isContentLength;
	}
}

void ParsePacket::ppNode::removeNode(const char *nodeName) {
	while(*nodeName == '\n') {
		 ++nodeName;
	}
	if(*nodeName) {
		unsigned char nodeChar = (unsigned char)*nodeName;
		if(nodeChar >= 'A' && nodeChar <= 'Z') {
			nodeChar -= 'A' - 'a';
		}
		ppNode *node = (ppNode*)nodes[nodeChar];
		if(!node) {
			return;
		}
		node->removeNode(nodeName + 1);
	} else {
		init_node();
	}
}

void ParsePacket::ppNode::init_node() {
	for(int i = 0; i < 256; i++) {
		nodes[i] = 0;
	}
	leaf = false;
	typeNode = typeNode_std;
	nodeIndex = 0;
	isContentLength = false;
}

void ParsePacket::ppNode::init_subnodes() {
	for(int i = 0; i < 256; i++) {
		nodes[i] = 0;
	}
}

void ParsePacket::ppNode::debugData(ppContentsX *contents, ParsePacket *parsePacket) {
	if(leaf) {
		if(typeNode == typeNode_std && contents->std[nodeIndex].length > 0) {
			cout << "S " << parsePacket->nodesStd[nodeIndex] 
			     << " : " << string(contents->parseDataPtr +  contents->std[nodeIndex].offset, contents->std[nodeIndex].length)
			     << " : L " << contents->std[nodeIndex].length
			     << endl;
		} else if(typeNode == typeNode_custom && contents->custom[nodeIndex].length > 0) {
			cout << "C " << parsePacket->nodesCustom[nodeIndex] 
			     << " : " << string(contents->parseDataPtr +  contents->custom[nodeIndex].offset, contents->custom[nodeIndex].length)
			     << " : L " << contents->custom[nodeIndex].length
			     << endl;
		}
	} else {
		for(int i = 0; i < 256; i++) {
			if(nodes[i]) {
				ppNode *node = (ppNode*)nodes[i];
				node->debugData(contents, parsePacket);
			}
		}
	}
}

ParsePacket::ParsePacket() {
	root = NULL;
	rootCheckSip = NULL;
	skipFreeOnTermination = false;
	timeSync_SIP_HEADERfilter = 0;
	timeSync_custom_headers_cdr = 0;
	timeSync_custom_headers_message = 0;
	timeSync_custom_headers_sip_msg = 0;
}

ParsePacket::~ParsePacket() {
	free();
}
	
void ParsePacket::setStdParse() {
	if(!root) {
		root = new FILE_LINE(38006) ppNode;
	}
	if(!rootCheckSip) {
		rootCheckSip = new FILE_LINE(38007) ppNode;
	}
	addNode("content-length:", true);
	addNode("l:", true);
	addNode("INVITE ");
	addNode("MESSAGE ");
	addNode("call-id:");
	addNode("i:");
	addNode("from:");
	addNode("f:");
	addNode("to:");
	addNode("t:");
	addNode("contact:");
	addNode("m:");
	addNode("remote-party-id:");
	extern int opt_passertedidentity;
	if(opt_passertedidentity) {
		addNode("P-Asserted-Identity:");
	}
	extern int opt_ppreferredidentity;
	if(opt_ppreferredidentity) {
		addNode("P-Preferred-Identity:");
	}
	addNode("geoposition:");
	addNode("user-agent:");
	addNode("server:");
	addNode("authorization:");
	addNode("proxy-authorization:");
	addNode("expires:");
	addNode("x-voipmonitor-norecord:");
	addNode("signal:");
	addNode("signal=");
	addNode("x-voipmonitor-custom1:");
	addNode("content-type:");
	addNode("c:");
	addNode("cseq:");
	addNode("supported:");
	addNode("proxy-authenticate:");
	addNode("via:");
	addNode("v:");
	extern sExistsColumns existsColumns;
	if(existsColumns.cdr_reason) {
		addNode("reason:");
	}
	addNode("m=audio ");
	addNode("a=rtpmap:");
	addNode("o=");
	addNode("c=IN IP4 ");
	addNode("expires=");
	addNode("username=\"");
	addNode("realm=\"");
	
	addNode("CallID:");
	addNode("LocalAddr:");
	addNode("RemoteAddr:");
	addNode("QualityEst:");
	addNode("PacketLoss:");
	
	extern char opt_call_id_alternative[256];
	extern vector<string> opt_call_id_alternative_v;
	if(opt_call_id_alternative[0] && opt_call_id_alternative_v.size()) {
		for(unsigned i = 0; i < opt_call_id_alternative_v.size(); i++) {
			addNode(opt_call_id_alternative_v[i].c_str());
		}
	}
	
	extern char opt_fbasename_header[128];
	if(opt_fbasename_header[0] != '\0') {
		string findHeader = opt_fbasename_header;
		if(findHeader[findHeader.length() - 1] != ':') {
			findHeader.append(":");
		}
		addNode(findHeader.c_str());
	}
	
	extern char opt_match_header[128];
	if(opt_match_header[0] != '\0') {
		string findHeader = opt_match_header;
		if(findHeader[findHeader.length() - 1] != ':') {
			findHeader.append(":");
		}
		addNode(findHeader.c_str());
	}
	
	extern char opt_callidmerge_header[128];
	if(opt_callidmerge_header[0] != '\0') {
		string findHeader = opt_callidmerge_header;
		if(findHeader[findHeader.length() - 1] != ':') {
			findHeader.append(":");
		}
		addNode(findHeader.c_str());
	}
	
	extern char opt_energylevelheader[128];
	if(opt_energylevelheader[0] != '\0') {
		string findHeader = opt_energylevelheader;
		if(findHeader[findHeader.length() - 1] != ':') {
			findHeader.append(":");
		}
		addNode(findHeader.c_str());
	}

	extern char opt_silenceheader[128];
	if(opt_silenceheader[0] != '\0') {
		string findHeader = opt_silenceheader;
		if(findHeader[findHeader.length() - 1] != ':') {
			findHeader.append(":");
		}
		addNode(findHeader.c_str());
	}
	
	extern CustomHeaders *custom_headers_cdr;
	extern CustomHeaders *custom_headers_message;
	extern CustomHeaders *custom_headers_sip_msg;
	if(custom_headers_cdr) {
		custom_headers_cdr->prepareCustomNodes(this);
		this->timeSync_custom_headers_cdr = custom_headers_cdr->getLoadTime();
	}
	if(custom_headers_message) {
		custom_headers_message->prepareCustomNodes(this);
		this->timeSync_custom_headers_message = custom_headers_message->getLoadTime();
	}
	if(custom_headers_sip_msg) {
		custom_headers_sip_msg->prepareCustomNodes(this);
		this->timeSync_custom_headers_sip_msg = custom_headers_sip_msg->getLoadTime();
	}
	
	extern bool opt_kamailio_subst;
	if(if_unlikely(opt_kamailio_subst)) {
		addNode("X-Siptrace-Fromip:");
		addNode("X-Siptrace-Toip:");
		addNode("X-Siptrace-Time:");
	}
	extern bool opt_ribbonsbc_subst;
	if(if_unlikely(opt_ribbonsbc_subst)) {
		addNode("srcIP:");
		addNode("dstIP:");
	}
	
	/* obsolete
	extern vector<dstring> opt_custom_headers_cdr;
	extern vector<dstring> opt_custom_headers_message;
	for(int i = 0; i < 2; i++) {
		vector<dstring> *_customHeaders = i == 0 ? &opt_custom_headers_cdr : &opt_custom_headers_message;
		for(size_t iCustHeaders = 0; iCustHeaders < _customHeaders->size(); iCustHeaders++) {
			string findHeader = (*_customHeaders)[iCustHeaders][0];
			if(findHeader.length()) {
				if(findHeader[findHeader.length() - 1] != ':') {
					findHeader.append(":");
				}
				addNode(findHeader.c_str());
			}
		}
	}
	*/
	
	//RFC 3261
	addNodeCheckSip("SIP/2.0");
	addNodeCheckSip("INVITE");
	addNodeCheckSip("ACK");
	addNodeCheckSip("BYE");
	addNodeCheckSip("CANCEL");
	addNodeCheckSip("OPTIONS");
	addNodeCheckSip("REGISTER");
	//RFC 3262
	addNodeCheckSip("PRACK");
	addNodeCheckSip("SUBSCRIBE");
	addNodeCheckSip("NOTIFY");
	addNodeCheckSip("PUBLISH");
	addNodeCheckSip("INFO");
	addNodeCheckSip("REFER");
	addNodeCheckSip("MESSAGE");
	addNodeCheckSip("UPDATE");
	
	SIP_HEADERfilter::prepareCustomNodes(this);
	this->timeSync_SIP_HEADERfilter = SIP_HEADERfilter::getLoadTime();
	
	extern bool opt_conference_processing;
	if(opt_conference_processing) {
		addNode("event:");
		addNode("subscription-state:");
		addNode("referred-by:");
	}
	
	applyCustomNodes();
}

void ParsePacket::clearNodes() {
	nodesStd.clear();
	nodesCheckSip.clear();
	nodesCustom.clear();
	if(root) {
		delete root;
		root = NULL;
	}
	if(rootCheckSip) {
		delete rootCheckSip;
		rootCheckSip = NULL;
	}
}

void ParsePacket::addNode(const char *nodeName, bool isContentLength) {
	string nodeNameUpper = string(*nodeName == '\n' ? nodeName + 1 : nodeName);
	std::transform(nodeNameUpper.begin(), nodeNameUpper.end(), nodeNameUpper.begin(), ::toupper);
	if(std::find(nodesStd.begin(), nodesStd.end(), nodeNameUpper) == nodesStd.end() &&
	   std::find(nodesCustom.begin(), nodesCustom.end(), nodeNameUpper) == nodesCustom.end()) {
		if(nodesStd.size() < ParsePacket_std_max) {
			if(!root) {
				root = new FILE_LINE(38008) ppNode;
			}
			nodesStd.push_back(nodeNameUpper);
			root->addNode(nodeName, typeNode_std, nodesStd.size() - 1, isContentLength);
		} else {
			syslog(LOG_WARNING, "too much sip nodes for ParsePacket");
		}
	}
}

void ParsePacket::addCustomNode(const char *nodeName) {
	string nodeNameUpper = string(*nodeName == '\n' ? nodeName + 1 : nodeName);
	std::transform(nodeNameUpper.begin(), nodeNameUpper.end(), nodeNameUpper.begin(), ::toupper);
	if(std::find(nodesStd.begin(), nodesStd.end(), nodeNameUpper) == nodesStd.end() &&
	   std::find(nodesCustom.begin(), nodesCustom.end(), nodeNameUpper) == nodesCustom.end()) {
		int indexFreeNode = -1;
		int countNodes = 0;
		for(unsigned i = 0; i < nodesCustom.size(); i++) {
			if(!nodesCustom[i].empty()) {
				++countNodes;
			} else if(indexFreeNode < 0) {
				indexFreeNode = i;
			}
		}
		if(countNodes < ParsePacket_custom_max) {
			if(!root) {
				root = new FILE_LINE(38008) ppNode;
			}
			if(indexFreeNode >= 0) {
				nodesCustom[indexFreeNode] = nodeNameUpper;
			} else {
				nodesCustom.push_back(nodeNameUpper);
				indexFreeNode = nodesCustom.size() - 1;
			}
			root->addNode(nodeName, typeNode_custom, indexFreeNode, false);
		} else {
			syslog(LOG_WARNING, "too much sip custom nodes for ParsePacket");
		}
	}
}

void ParsePacket::prepareCustomNode(const char *nodeName) {
	string nodeNameUpper = string(*nodeName == '\n' ? nodeName + 1 : nodeName);
	std::transform(nodeNameUpper.begin(), nodeNameUpper.end(), nodeNameUpper.begin(), ::toupper);
	if(std::find(nodesCustom_prepare.begin(), nodesCustom_prepare.end(), nodeNameUpper) == nodesCustom_prepare.end()) {
		nodesCustom_prepare.push_back(nodeNameUpper);
	}
}

void ParsePacket::applyCustomNodes() {
	vector<string> removeNodes;
	for(unsigned i = 0; i < nodesCustom.size(); i++) {
		if(std::find(nodesCustom_prepare.begin(), nodesCustom_prepare.end(), nodesCustom[i]) == nodesCustom_prepare.end()) {
			removeNodes.push_back(nodesCustom[i]);
		}
	}
	for(unsigned i = 0; i < removeNodes.size(); i++) {
		removeCustomNode(removeNodes[i].c_str());
	}
	for(unsigned i = 0; i < nodesCustom_prepare.size(); i++) {
		if(std::find(nodesCustom.begin(), nodesCustom.end(), nodesCustom_prepare[i]) == nodesCustom.end()) {
			addCustomNode(nodesCustom_prepare[i].c_str());
		}
	}
	nodesCustom_prepare.clear();
}

void ParsePacket::removeCustomNode(const char *nodeName) {
	if(!root) {
		return;
	}
	string nodeNameUpper = string(*nodeName == '\n' ? nodeName + 1 : nodeName);
	std::transform(nodeNameUpper.begin(), nodeNameUpper.end(), nodeNameUpper.begin(), ::toupper);
	int indexInListNodes = -1;
	for(unsigned i = 0; i < nodesCustom.size(); i++) {
		if(nodesCustom[i] == nodeNameUpper) {
			indexInListNodes = i;
			break;
		}
	}
	if(indexInListNodes < 0) {
		return;
	}
	root->removeNode(nodeNameUpper.c_str());
	nodesCustom[indexInListNodes] = "";
}

void ParsePacket::addNodeCheckSip(const char *nodeName) {
	if(std::find(nodesCheckSip.begin(), nodesCheckSip.end(), nodeName) == nodesCheckSip.end()) {
		nodesCheckSip.push_back(nodeName);
		if(!rootCheckSip) {
			rootCheckSip = new FILE_LINE(38009) ppNode;
		}
		rootCheckSip->addNode(nodeName, typeNode_checkSip, nodesCheckSip.size() - 1, false);
	}
}

u_int32_t ParsePacket::parseData(char *data, unsigned long datalen, ppContentsX *contents) {
	unsigned long rsltDataLen = datalen;
	contents->sip = datalen ? isSipContent(data, datalen - 1) : false;
	unsigned int namelength;
	for(unsigned long i = 0; i < datalen; i++) {
		if(!contents->doubleEndLine && 
		   datalen > 3 &&
		   ((data[i] == '\r' &&
		     i < datalen - 3 && data[i + 1] == '\n' && data[i + 2] == '\r' && data[i + 3] == '\n') ||
		    (data[i] == '\n' &&
		     i < datalen - 1 && data[i + 1] == '\n'))) {
			contents->doubleEndLine = data + i;
			contents->doubleEndLineSize = data[i] == '\r' ? 4 : 2;
			if(contents->contentLength > -1) {
				unsigned long modify_datalen = contents->doubleEndLine + contents->doubleEndLineSize - data + contents->contentLength;
				if(modify_datalen < datalen) {
					datalen = modify_datalen;
					rsltDataLen = datalen;
				}
			} else {
				rsltDataLen = contents->doubleEndLine + contents->doubleEndLineSize - data;
				break;
			}
			i += 2;
		} else if(i == 0 || data[i - 1] == '\n' || (data[i - 1] == '\r' && data[i] != '\n')) {
			ppNode *node = getNode(data + i, datalen - i - 1, &namelength);
			if(node && !node->isSetNode(contents)) {
				ppContentItemX *contentItem = node->getPointerToItem(contents);
				contentItem->offset = i + namelength;
				i += namelength;
				bool endLine = false;
				for(; i < datalen; i++) {
					if(data[i] == '\r' || data[i] == '\n') {
						endLine = true;
						break;
					}
				}
				if(endLine || i == datalen) {
					contentItem->length = i - contentItem->offset;
					contentItem->trim(data);
					if(node->isContentLength && contentItem->length) {
						if(contentItem->offset + contentItem->length == datalen) {
							char tempLength[10];
							int maxLengthLength = MIN(sizeof(tempLength) - 1, contentItem->length);
							strncpy(tempLength, data + contentItem->offset, maxLengthLength);
							tempLength[maxLengthLength] = 0;
							contents->contentLength = atoi(tempLength);
						} else {
							contents->contentLength = atoi(data + contentItem->offset);
						}
					}
					if(endLine) {
						--i;
					}
				}
			}
		}
	}
	contents->parseDataPtr = data;
	return(rsltDataLen);
}

void ParsePacket::free() {
	if(skipFreeOnTermination) {
		return;
	}
	if(root) {
		delete root;
		root = NULL;
	}
	if(rootCheckSip) {
		delete rootCheckSip;
		rootCheckSip = NULL;
	}
}

void ParsePacket::debugData(ppContentsX *contents) {
	root->debugData(contents, this);
}

void ParsePacket::refreshIfNeed() {
	extern CustomHeaders *custom_headers_cdr;
	extern CustomHeaders *custom_headers_message;
	extern CustomHeaders *custom_headers_sip_msg;
	if(!this->timeSync_SIP_HEADERfilter) {
		this->timeSync_SIP_HEADERfilter = SIP_HEADERfilter::getLoadTime();
	}
	bool reload_for_sipheaderfilter = false;
	bool reload_for_custom_headers_cdr = false;
	bool reload_for_custom_headers_message = false;
	bool reload_for_custom_headers_sip_msg = false;
	if(SIP_HEADERfilter::getLoadTime() > this->timeSync_SIP_HEADERfilter) {
		reload_for_sipheaderfilter = true;
	}
	if(custom_headers_cdr && custom_headers_cdr->getLoadTime() > this->timeSync_custom_headers_cdr) {
		reload_for_custom_headers_cdr = true;
	}
	if(custom_headers_message && custom_headers_message->getLoadTime() > this->timeSync_custom_headers_message) {
		reload_for_custom_headers_message = true;
	}
	if(custom_headers_sip_msg && custom_headers_sip_msg->getLoadTime() > this->timeSync_custom_headers_sip_msg) {
		reload_for_custom_headers_sip_msg = true;
	}
	if(reload_for_sipheaderfilter ||
	   reload_for_custom_headers_cdr ||
	   reload_for_custom_headers_message ||
	   reload_for_custom_headers_sip_msg) {
		this->setStdParse();
		if(reload_for_sipheaderfilter) {
			this->timeSync_SIP_HEADERfilter = SIP_HEADERfilter::getLoadTime();
			if(sverb.capture_filter) {
				syslog(LOG_NOTICE, "SIP_HEADERfilter - reload ParsePacket::parseData after load SIP_HEADERfilter");
			}
		}
		if(reload_for_custom_headers_cdr) {
			 this->timeSync_custom_headers_cdr = custom_headers_cdr->getLoadTime();
		}
		if(reload_for_custom_headers_message) {
			 this->timeSync_custom_headers_message = custom_headers_message->getLoadTime();
		}
		if(reload_for_custom_headers_sip_msg) {
			 this->timeSync_custom_headers_sip_msg = custom_headers_sip_msg->getLoadTime();
		}
	}
}


void *_SafeAsyncQueue_timerThread(void *arg) {
	((SafeAsyncQueue_base*)arg)->timerThread();
	return(NULL);
}

SafeAsyncQueue_base::SafeAsyncQueue_base() {
	if(!timer_thread) {
		vm_pthread_create("async queue",
				  &timer_thread, NULL, _SafeAsyncQueue_timerThread, NULL, __FILE__, __LINE__);
	}
}

SafeAsyncQueue_base::~SafeAsyncQueue_base() {
	removeFromSaq();
}

void SafeAsyncQueue_base::addToSaq() {
	lock_list_saq();
	list_saq.push_back(this);
	unlock_list_saq();
}

void SafeAsyncQueue_base::removeFromSaq() {
	lock_list_saq();
	list_saq.remove(this);
	unlock_list_saq();
}

bool SafeAsyncQueue_base::isRunTimerThread() {
	return(runTimerThread);
}

void SafeAsyncQueue_base::stopTimerThread(bool wait) {
	terminateTimerThread = true;
	if(wait) {
		while(runTimerThread) {
			USLEEP(100000);
		}
		terminateTimerThread = false;
	}
}

void SafeAsyncQueue_base::timerThread() {
	runTimerThread = true;
	while(!terminateTimerThread) {
		USLEEP(1000);
		u_int64_t time_ms = getTimeMS_rdtsc();
		lock_list_saq();
		list<SafeAsyncQueue_base*>::iterator iter;
		for(iter = list_saq.begin(); iter != list_saq.end(); iter++) {
			(*iter)->timerEv(time_ms);
		}
		unlock_list_saq();
	}
	runTimerThread = false;
	timer_thread = 0;
}

list<SafeAsyncQueue_base*> SafeAsyncQueue_base::list_saq;

pthread_t SafeAsyncQueue_base::timer_thread = 0;

volatile int SafeAsyncQueue_base::_sync_list_saq = 0;

bool SafeAsyncQueue_base::runTimerThread = false;

bool SafeAsyncQueue_base::terminateTimerThread = false;


//------------------------------------------------------------------------------
// pcap_dump_open with set buffer

#define DEFAULT_BUFFER_LENGTH		8192

FileZipHandler::FileZipHandler(int bufferLength, int enableAsyncWrite, eTypeCompress typeCompress,
			       bool dumpHandler, Call_abstract *call,
			       eTypeFile typeFile, unsigned indexFile) {
	this->mode = mode_na;
	this->typeSpoolFile = tsf_na;
	if(bufferLength <= 0) {
		enableAsyncWrite = 0;
		typeCompress = compress_na;
	}
	this->permission_file = 0;
	this->permission_dir = 0;
	this->uid = 0;
	this->gid = 0;
	this->fh = 0;
	this->tar = opt_pcap_dump_tar && call && typeFile != FileZipHandler::na ? 
		     (call->getSpoolIndex() + 1) :
		     0;
	this->tar_data.clear();
	this->compressStream = NULL;
	this->bufferLength = this->tar ?
			      (bufferLength ? bufferLength : DEFAULT_BUFFER_LENGTH) :
			      bufferLength;
	this->useBuffer = (bufferLength > 0);
	this->bufferFromPool = false;
	if(this->useBuffer) {
		this->buffer = cFixedBufferPool::alloc(this->bufferLength, &this->bufferFromPool);
		__SYNC_ADD(FileZipHandler::buffers_sumcapacity, this->bufferLength);
	} else {
		this->buffer = NULL;
	}
	this->useBufferLength = 0;
	this->tarBuffer = NULL;
	this->tarBufferCreated = false;
	if(enableAsyncWrite < 0) {
		enableAsyncWrite = opt_pcap_dump_asyncwrite &&
				   !(this->tar && opt_pcap_dump_tar_bypass);
	}
	this->enableAsyncWrite = enableAsyncWrite && !is_read_from_file_simple();
	this->typeCompress = checkCompressType(typeCompress);
	this->dumpHandler = dumpHandler;
	this->call = call;
	this->time = call ? call->calltime_s() : 0;
	this->size = 0;
	this->existsData = false;
	this->userData = 0;
	this->typeFile = typeFile;
	this->indexFile = indexFile;
	if(typeCompress == compress_default) {
		this->setTypeCompressDefault();
	}
	this->readBufferBeginPos = 0;
	this->eof = false;
	this->_sync_write_lock = 0;
	this->_sync_userData_lock = 0;
}

FileZipHandler::~FileZipHandler() {
	this->close();
	if(this->buffer) {
		cFixedBufferPool::release(this->buffer, this->bufferLength, this->bufferFromPool);
		this->buffer = NULL;
		this->bufferFromPool = false;
		__SYNC_SUB(FileZipHandler::buffers_sumcapacity, bufferLength);
	}
	if(this->tarBuffer) {
		delete this->tarBuffer;
	}
	if(this->compressStream) {
		delete this->compressStream;
	}
	if(this->tar && !this->tarBufferCreated) {
		if(this->tar_data.year) {
			tarQueue[this->tar - 1]->decreaseTartimemap(&this->tar_data, this->fileName.c_str());
			if(sverb.tar > 2) {
				syslog(LOG_NOTICE, "tartimemap decrease2: %s %s",
				       this->fileName.c_str(), this->tar_data.getTimeString().c_str());
			}
		}
	}
	for(unsigned i = 0; i < this->readBuffer.size(); i++) {
		delete [] this->readBuffer[i].buff;
	}
}

bool FileZipHandler::open(eTypeSpoolFile typeSpoolFile, const char *fileName, 
			  int permission_file, int permission_dir, unsigned uid, unsigned gid) {
	this->typeSpoolFile = typeSpoolFile;
	this->fileName = fileName;
	this->permission_file = permission_file ? permission_file : spooldir_file_permission();
	this->permission_dir = permission_dir ? permission_dir : spooldir_dir_permission();
	this->uid = uid ? uid : spooldir_owner_id();
	this->gid = gid ? gid : spooldir_group_id();
	if(this->tar) {
		if(this->call) {
			this->tar_data.set(typeSpoolFile, this->call, this->fileName.c_str());
			tarQueue[this->tar - 1]->increaseTartimemap(&this->tar_data, this->fileName.c_str());
		}
		if(sverb.tar > 2) {
			syslog(LOG_NOTICE, "FileZipHandler open: %s %s", 
			       fileName, this->tar_data.getTimeString().c_str());
			syslog(LOG_NOTICE, "tartimemap increase: %s %s", 
			       fileName, this->tar_data.getTimeString().c_str());
		}
	}
	return(true);
}

void FileZipHandler::close(bool removeFile) {
	if(this->mode == mode_read) {
		if(this->okHandle()) {
			::close(this->fh);
			this->fh = 0;
		}
	} else {
		if(removeFile) {
			VM_ATOMIC_STORE_RELAXED(this->useBufferLength, 0);
			this->existsData = false;
			if(this->tar) {
				this->_flushTarBuffer();
			} else if(this->okHandle()) {
				::close(this->fh);
				this->fh = 0;
				unlink(this->fileName.c_str());
			}
			return;
		}
		if(this->tar) {
			#if DEBUG_ASYNC_TAR_WRITE
			if(call) {
				call->addPFlag(typeFile - 1 + indexFile, Call_abstract::_p_flag_fzh_close);
			}
			#endif
			this->_flushBuffer(true);
			this->_flushTarBuffer();
		} else  {
			if(this->okHandle() || this->useBufferLength) {
				this->_flushBuffer(true);
				if(this->okHandle()) {
					::close(this->fh);
					this->fh = 0;
				}
			}
		}
	}
}

bool FileZipHandler::read(unsigned length) {
	this->mode = mode_read;
	if(!this->okHandle()) {
		if(!this->error.empty() || !this->_open_read()) {
			return(false);
		}
	}
	if(this->eof) {
		return(true);
	}
	u_char *buffer = new FILE_LINE(38016) u_char[length];
	ssize_t read_length = ::read(this->fh, buffer, length);
	if(read_length > 0) {
		if(!this->compressStream) {
			this->initDecompress();
		}
		this->compressStream->decompress((char*)buffer, read_length, 0, false, this);
	} else if(read_length == 0) {
		if(this->compressStream) {
			this->compressStream->decompress(NULL, 0, 0, true, this);
		}
		this->eof = true;
	}
	delete [] buffer;
	return(read_length >= 0 && (!this->compressStream || this->compressStream->isOk()));
}

bool FileZipHandler::is_ok_decompress() {
	return(!this->compressStream || this->compressStream->isOk());
}

bool FileZipHandler::is_eof() {
	return(this->eof);
}

bool FileZipHandler::_flushBuffer(bool force) {
	if(!this->buffer || !this->useBufferLength) {
		#if DEBUG_ASYNC_TAR_WRITE
		if(call) {
			call->addPFlag(typeFile - 1 + indexFile, Call_abstract::_p_flag_fzh_flushbuffer_1);
		}
		#endif
		if(force && this->existsData && !this->tar && this->okHandle() &&
		   this->compressStream && this->compressStream->getTypeCompress() != CompressStream::compress_na) {
			#if DEBUG_ASYNC_TAR_WRITE
			if(call) {
				call->addPFlag(typeFile - 1 + indexFile, Call_abstract::_p_flag_fzh_flushbuffer_2);
			}
			#endif
			this->compressStream->compress(NULL, 0, true, this);
		}
		return(true);
	}
	#if DEBUG_ASYNC_TAR_WRITE
	if(call) {
		call->addPFlag(typeFile - 1 + indexFile, Call_abstract::_p_flag_fzh_flushbuffer_3);
	}
	#endif
	if(this->existsData && this->bufferFromPool) {
		if(enableAsyncWrite && !force) {
			char *detached = this->buffer;
			int detached_len = this->useBufferLength;
			int detached_cap = this->bufferLength;
			VM_ATOMIC_STORE_RELEASE(this->buffer, (char*)NULL);
			this->bufferFromPool = false;
			VM_ATOMIC_STORE_RELAXED(this->useBufferLength, 0);
			__SYNC_SUB(FileZipHandler::buffers_sumcapacity, detached_cap);
			asyncClose->addWriteAdopt(this, detached, detached_len, detached_cap, dumpHandler);
			return(true);
		} else if(force && this->tar && this->typeCompress == compress_na && this->error.empty()) {
			char *detached = this->buffer;
			int detached_len = this->useBufferLength;
			int detached_cap = this->bufferLength;
			VM_ATOMIC_STORE_RELEASE(this->buffer, (char*)NULL);
			this->bufferFromPool = false;
			VM_ATOMIC_STORE_RELAXED(this->useBufferLength, 0);
			__SYNC_SUB(FileZipHandler::buffers_sumcapacity, detached_cap);
			bool rsltWrite = this->_directWriteToFileAdopt(&detached, detached_len, detached_cap, true, true);
			if(detached) {
				cFixedBufferPool::release(detached, detached_cap, true);
			}
			return(rsltWrite);
		}
	}
	bool rsltWrite = this->_writeToFile(this->buffer, this->useBufferLength, force);
	VM_ATOMIC_STORE_RELAXED(this->useBufferLength, 0);
	return(rsltWrite);
}

bool FileZipHandler::flushToTar(volatile bool *donePtr) {
	if(!this->tar) {
		return(false);
	}
	if(this->enableAsyncWrite && asyncClose &&
	   asyncClose->addFlushMarker(this, donePtr, true)) {
		return(true);
	}
	this->flushBuffer(true);
	if(this->tarBuffer) {
		this->tarBuffer->forceCreateNewEmptyChunk();
		this->tarBuffer->setForceFlush(donePtr);
		return(true);
	}
	return(false);
}

bool FileZipHandler::flushToDisk(volatile bool *donePtr) {
	if(this->tar || this->typeCompress != compress_na) {
		if(donePtr) {
			*donePtr = true;
		}
		return(false);
	}
	if(this->enableAsyncWrite && asyncClose &&
	   asyncClose->addFlushMarker(this, donePtr, false)) {
		return(true);
	}
	this->flushBuffer(true);
	if(donePtr) {
		*donePtr = true;
	}
	return(true);
}

void FileZipHandler::_flushTarBuffer() {
	#if DEBUG_ASYNC_TAR_WRITE
	if(call) {
		call->addPFlag(typeFile - 1 + indexFile, Call_abstract::_p_flag_fzh_flushtar_1);
	}
	#endif
	if(!this->tarBuffer)
		return;
	#if DEBUG_ASYNC_TAR_WRITE
	if(call) {
		call->addPFlag(typeFile - 1 + indexFile, Call_abstract::_p_flag_fzh_flushtar_2);
	}
	#endif
	this->tarBuffer->close();
	#if DEBUG_ASYNC_TAR_WRITE
	if(call) {
		call->addPFlag(typeFile - 1 + indexFile, Call_abstract::_p_flag_fzh_flushtar_3);
	}
	#endif
	this->tarBuffer = NULL;
}

bool FileZipHandler::_writeToBuffer(char *data, int length) {
	if(!this->useBuffer) {
		return(false);
	}
	if(this->buffer && this->useBufferLength + length <= this->bufferLength) {
		memcpy_heapsafe(this->buffer + this->useBufferLength, this->buffer,
				data, NULL,
				length,
				__FILE__, __LINE__);
		VM_ATOMIC_STORE_RELAXED(this->useBufferLength, this->useBufferLength + length);
		return(true);
	} else {
		if(this->buffer && this->useBufferLength) {
			_flushBuffer();
		}
		if(length <= this->bufferLength) {
			if(!this->buffer) {
				char *new_buf = cFixedBufferPool::alloc(this->bufferLength, &this->bufferFromPool);
				VM_ATOMIC_STORE_RELEASE(this->buffer, new_buf);
				__SYNC_ADD(FileZipHandler::buffers_sumcapacity, this->bufferLength);
			}
			memcpy_heapsafe(this->buffer, this->buffer,
					data, NULL,
					length,
					__FILE__, __LINE__);
			VM_ATOMIC_STORE_RELAXED(this->useBufferLength, length);
			return(true);
		} else {
			return(this->_writeToFile(data, length));
		}
	}
}

bool FileZipHandler::_writeToFile(char *data, int length, bool force) {
	if(!existsData) {
		return(true);
	}
	if(enableAsyncWrite && !force) {
		if(dumpHandler) {
			asyncClose->addWrite((pcap_dumper_t*)this, data, length);
		} else {
			asyncClose->addWrite(this, data, length);
		}
		return(true);
	} else {
		return(this->_directWriteToFile(data, length, force));
	}
}

bool FileZipHandler::_directWriteToFileAdopt(char **dataPtr, int length, int capacity, bool fromPool, bool flush) {
	if(!existsData) {
		return(true);
	}
	if(!this->error.empty()) {
		return(false);
	}
	if(fromPool && this->typeCompress == compress_na && this->tar && dataPtr && *dataPtr) {
		if(!this->tarBuffer) {
			this->initTarbuffer();
		}
		#if DEBUG_ASYNC_TAR_WRITE
		if(call) {
			call->addPFlag(typeFile - 1 + indexFile, Call_abstract::_p_flag_fzh_write_1);
		}
		#endif
		if(this->tarBuffer && this->tarBuffer->adoptPoolBuffer(*dataPtr, (u_int32_t)length, (u_int32_t)capacity)) {
			*dataPtr = NULL;
			#if DEBUG_ASYNC_TAR_WRITE
			if(call) {
				call->addPFlag(typeFile - 1 + indexFile, Call_abstract::_p_flag_fzh_write_2);
			}
			#endif
			return(true);
		}
	}
	return(this->_directWriteToFile(dataPtr ? *dataPtr : NULL, length, flush));
}

bool FileZipHandler::_directWriteToFile(char *data, int length, bool flush) {
	if(!existsData) {
		return(true);
	}
	if(!this->error.empty()) {
		return(false);
	}
	switch(this->typeCompress) {
	case compress_na:
		if(this->tar) {
			if(!this->tarBuffer) {
				this->initTarbuffer();
			}
			#if DEBUG_ASYNC_TAR_WRITE
			if(call) {
				call->addPFlag(typeFile - 1 + indexFile, Call_abstract::_p_flag_fzh_write_1);
			}
			#endif
			this->tarBuffer->add(data, length, flush);
			#if DEBUG_ASYNC_TAR_WRITE
			if(call) {
				call->addPFlag(typeFile - 1 + indexFile, Call_abstract::_p_flag_fzh_write_2);
			}
			#endif
			return(true);
		}
		{
		int rsltWrite = this->__directWriteToFile(data, length);
		if(rsltWrite <= 0) {
			this->setError();
			return(false);
		} else {
			this->size += length;
			return(true);
		}
		}
		break;
	case compress_default:
		this->setTypeCompressDefault();
	case gzip:
	case lzma:
	case zstd:
	case snappy:
	case lzo:
	case lz4:
		if(!this->compressStream) {
			this->initCompress();
		}
		#if DEBUG_ASYNC_TAR_WRITE
		if(call) {
			call->addPFlag(typeFile - 1 + indexFile, Call_abstract::_p_flag_fzh_write_1);
		}
		#endif
		this->compressStream->compress(data, length, flush, this);
		#if DEBUG_ASYNC_TAR_WRITE
		if(call) {
			call->addPFlag(typeFile - 1 + indexFile, Call_abstract::_p_flag_fzh_write_2);
		}
		#endif
		break;
	case _gzip:
		// _gzip converted to gzip
		break;
	}
	return(false);
}

bool FileZipHandler::__directWriteToFile(char *data, int length) {
	if(!this->okHandle()) {
		if(!this->error.empty() || !this->_open_write()) {
			return(false);
		}
	}
	if(::write(this->fh, data, length) == length) {
		return(true);
	} else {
		bool oldError = !error.empty();
		this->setError();
		if(!oldError) {
			syslog(LOG_NOTICE, "error write to file %s - %s", fileName.c_str(), error.c_str());
		}
		return(false);
	}
}

void FileZipHandler::initCompress() {
	this->compressStream =  new FILE_LINE(38017) CompressStream(this->typeCompress == gzip ? CompressStream::gzip :
								    this->typeCompress == lzma ? CompressStream::lzma :
								    this->typeCompress == zstd ? CompressStream::zstd :
								    this->typeCompress == snappy ? CompressStream::snappy :
								    this->typeCompress == lzo ? CompressStream::lzo : 
								    this->typeCompress == lz4 ? CompressStream::lz4 : CompressStream::compress_na,
								    this->typeCompress == snappy || this->typeCompress == lzo || this->typeCompress == lz4 ?
								     this->bufferLength :
								     8 * 1024, 
								    0);
	this->compressStream->setCompressLevel(typeFile == pcap_sip ?
						(opt_pcap_dump_compresslevel_sip != INT_MIN ? opt_pcap_dump_compresslevel_sip :
						 this->typeCompress == gzip ? opt_pcap_dump_compresslevel_sip_gzip :
						 this->typeCompress == lzma ? opt_pcap_dump_compresslevel_sip_lzma :
						 this->typeCompress == zstd ? opt_pcap_dump_compresslevel_sip_zstd : INT_MIN) :
					       typeFile == pcap_rtp ?
						(opt_pcap_dump_compresslevel_rtp != INT_MIN ? opt_pcap_dump_compresslevel_rtp :
						 this->typeCompress == gzip ? opt_pcap_dump_compresslevel_rtp_gzip :
						 this->typeCompress == lzma ? opt_pcap_dump_compresslevel_rtp_lzma :
						 this->typeCompress == zstd ? opt_pcap_dump_compresslevel_rtp_zstd : INT_MIN) :
					       typeFile == graph_rtp ?
						(opt_pcap_dump_compresslevel_graph != INT_MIN ? opt_pcap_dump_compresslevel_graph :
						 this->typeCompress == gzip ? opt_pcap_dump_compresslevel_graph_gzip :
						 this->typeCompress == lzma ? opt_pcap_dump_compresslevel_graph_lzma :
						 this->typeCompress == zstd ? opt_pcap_dump_compresslevel_graph_zstd : INT_MIN) :
					       typeFile == audiograph ?
						(opt_pcap_dump_compresslevel_audiograph != INT_MIN ? opt_pcap_dump_compresslevel_audiograph :
						 this->typeCompress == gzip ? opt_pcap_dump_compresslevel_audiograph_gzip :
						 this->typeCompress == lzma ? opt_pcap_dump_compresslevel_audiograph_lzma :
						 this->typeCompress == zstd ? opt_pcap_dump_compresslevel_audiograph_zstd : INT_MIN) :
						INT_MIN);
	this->compressStream->setCompressZstdStrategy(typeFile == pcap_sip ? opt_pcap_dump_compress_sip_zstdstrategy : 
						      typeFile == pcap_rtp ? opt_pcap_dump_compress_rtp_zstdstrategy : 
						      typeFile == graph_rtp ? opt_pcap_dump_compress_graph_zstdstrategy : 
						      typeFile == audiograph ? opt_pcap_dump_compress_audiograph_zstdstrategy : INT_MIN);
	this->compressStream->enableAutoPrefixFile();
	this->compressStream->enableForceStream();
}

void FileZipHandler::initDecompress() {
	this->compressStream =  new FILE_LINE(38018) CompressStream(this->typeCompress == gzip ? CompressStream::gzip :
								    this->typeCompress == lzma ? CompressStream::lzma :
								    this->typeCompress == zstd ? CompressStream::zstd :
								    this->typeCompress == snappy ? CompressStream::snappy :
								    this->typeCompress == lzo ? CompressStream::lzo : 
								    this->typeCompress == lz4 ? CompressStream::lz4 : CompressStream::compress_na,
								    8 * 1024,
								    0);
}

void FileZipHandler::initTarbuffer(bool useFileZipHandlerCompress) {
	#if DEBUG_ASYNC_TAR_WRITE
	if(call) {
		call->addPFlag(typeFile - 1 + indexFile, Call_abstract::_p_flag_init_tar_buffer);
	}
	#endif
	this->tarBufferCreated = true;
	this->tarBuffer = new FILE_LINE(38019) ChunkBuffer(this->time, this->tar_data, this->needTarPos(),
							   typeFile == pcap_sip ? 8 * 1024 : 
							   typeFile == pcap_rtp ? 32 * 1024 : 
							   typeFile == graph_rtp ? 16 * 1024 : 
							   typeFile == audiograph ? 16 * 1024 : 8 * 1024,
							   call, typeFile, indexFile,
							   this->fileName.c_str());
	if(sverb.tar > 2) {
		syslog(LOG_NOTICE, "chunkbufer create: %s %lx %s",
		       this->fileName.c_str(), (long)this->tarBuffer,
		       this->tar_data.getTimeString().c_str());
	}
	if(!useFileZipHandlerCompress) {
		extern CompressStream::eTypeCompress opt_pcap_dump_tar_internalcompress_sip;
		extern CompressStream::eTypeCompress opt_pcap_dump_tar_internalcompress_rtp;
		extern CompressStream::eTypeCompress opt_pcap_dump_tar_internalcompress_graph;
		extern CompressStream::eTypeCompress opt_pcap_dump_tar_internalcompress_audiograph;
		extern int opt_pcap_dump_tar_internal_gzip_sip_level;
		extern int opt_pcap_dump_tar_internal_gzip_rtp_level;
		extern int opt_pcap_dump_tar_internal_gzip_graph_level;
		extern int opt_pcap_dump_tar_internal_gzip_audiograph_level;
		switch(typeFile) {
		case pcap_sip:
			if(opt_pcap_dump_tar_internalcompress_sip != CompressStream::compress_na) {
				this->tarBuffer->setTypeCompress(opt_pcap_dump_tar_internalcompress_sip, 8 * 1024, this->bufferLength);
				this->tarBuffer->setCompressLevel(opt_pcap_dump_tar_internal_gzip_sip_level);
			}
			break;
		case pcap_rtp:
			if(opt_pcap_dump_tar_internalcompress_rtp != CompressStream::compress_na) {
				this->tarBuffer->setTypeCompress(opt_pcap_dump_tar_internalcompress_rtp, 8 * 1024, this->bufferLength);
				this->tarBuffer->setCompressLevel(opt_pcap_dump_tar_internal_gzip_rtp_level);
			}
			break;
		case graph_rtp:
			if(opt_pcap_dump_tar_internalcompress_graph != CompressStream::compress_na) {
				this->tarBuffer->setTypeCompress(opt_pcap_dump_tar_internalcompress_graph, 8 * 1024, this->bufferLength);
				this->tarBuffer->setCompressLevel(opt_pcap_dump_tar_internal_gzip_graph_level);
			}
			break;
		case audiograph:
			if(opt_pcap_dump_tar_internalcompress_audiograph != CompressStream::compress_na) {
				this->tarBuffer->setTypeCompress(opt_pcap_dump_tar_internalcompress_audiograph, 8 * 1024, this->bufferLength);
				this->tarBuffer->setCompressLevel(opt_pcap_dump_tar_internal_gzip_audiograph_level);
			}
			break;
		case na:
			break;
		}
	}
	if(tarQueue[this->tar - 1]) {
		tarQueue[this->tar - 1]->add(&this->tar_data, this->tarBuffer, this->time);
	}
	#if DEBUG_ASYNC_TAR_WRITE
	if(call) {
		call->addPFlag(typeFile - 1 + indexFile, Call_abstract::_p_flag_init_tar_buffer_end);
	}
	#endif
}

bool FileZipHandler::_open_write() {
	if(this->tar) {
		return(true);
	}
	for(int passOpen = 0; passOpen < 2; passOpen++) {
		if(passOpen == 1) {
			size_t posLastDirSeparator = fileName.rfind('/');
			if(posLastDirSeparator != string::npos && posLastDirSeparator > 0) {
				mkdir_r(fileName.substr(0, posLastDirSeparator), permission_dir, this->uid, this->gid);
			} else {
				break;
			}
		}
		this->fh = ::open(fileName.c_str(), O_WRONLY | O_CREAT | O_TRUNC, permission_file);
		if(this->okHandle()) {
			if(this->uid || this->gid) {
				fchown(this->fh, this->uid, this->gid);
			}
			break;
		}
	}
	if(this->okHandle()) {
		return(true);
	} else {
		this->setError();
		syslog(LOG_NOTICE, "error open handle to file %s - %s", fileName.c_str(), error.c_str());
		return(false);
	}
}

bool FileZipHandler::_open_read() {
	this->fh = ::open(fileName.c_str(), O_RDONLY);
	if(this->okHandle()) {
		return(true);
	} else {
		this->setError();
		syslog(LOG_NOTICE, "error open handle to file %s - %s", fileName.c_str(), error.c_str());
		return(false);
	}
}

void FileZipHandler::setError(const char *error) {
	if(error) {
		this->error = error;
	} else if(errno) {
		this->error = strerror(errno);
	}
}

FileZipHandler::eTypeCompress FileZipHandler::convTypeCompress(const char *typeCompress) {
	char _compress_method[20];
	strcpy_null_term(_compress_method, typeCompress);
	strlwr(_compress_method, sizeof(_compress_method));
	if(yesno(_compress_method)) {
		return(FileZipHandler::compress_default);
	} else if(!strcasecmp(_compress_method, "zip") ||
		  !strcasecmp(_compress_method, "gzip")) {
		return(FileZipHandler::gzip);
	} else if(!strcasecmp(_compress_method, "lzma")) {
		return(FileZipHandler::lzma);
	} else if(!strcasecmp(_compress_method, "zstd")) {
		return(FileZipHandler::zstd);
	} else if(!strcasecmp(_compress_method, "snappy")) {
		return(FileZipHandler::snappy);
	} else if(!strcasecmp(_compress_method, "lzo")) {
		return(FileZipHandler::lzo);
	} else if(!strcasecmp(_compress_method, "lz4")) {
		return(FileZipHandler::lz4);
	}
	return(FileZipHandler::compress_na);
}

const char *FileZipHandler::convTypeCompress(eTypeCompress typeCompress) {
	switch(typeCompress) {
	case gzip:
		return("zip");
	case _gzip:
		return("gzip");
	case lzma:
		return("lzma");
	case zstd:
		return("zstd");
	case snappy:
		return("snappy");
	case lzo:
		return("lzo");
	case lz4:
		return("lz4");
	case compress_default:
		return("yes");
	default:
		return("no");
	}
	return("no");
}

string FileZipHandler::getConfigMenuString() {
	ostringstream outStr;
	outStr << convTypeCompress(compress_default) << ':' << compress_default << '|'
	       << convTypeCompress(gzip) << ':' << gzip << '|'
	       << convTypeCompress(_gzip) << ':' << gzip << '|'
	       << convTypeCompress(lzma) << ':' << lzma << '|'
	       << convTypeCompress(zstd) << ':' << zstd << '|'
	       << convTypeCompress(snappy) << ':' << snappy << '|'
	       << convTypeCompress(lzo) << ':' << lzo << '|'
	       << convTypeCompress(lz4) << ':' << lz4 << '|'
	       << "no:0";
	return(outStr.str());
}

void FileZipHandler::setTypeCompressDefault() {
	if(typeCompress == compress_default) {
		typeCompress = getTypeCompressDefault();
	}
}

FileZipHandler::eTypeCompress FileZipHandler::getTypeCompressDefault() {
	switch(typeFile) {
	case pcap_sip:
		return(gzip);
	case pcap_rtp:
	case graph_rtp:
		#if HAVE_LIBLZO
		return(lzo);
		#else
		return(gzip);
		#endif
	case audiograph:
		return(gzip);
	default:
		return(gzip);
	}
}

FileZipHandler::eTypeCompress FileZipHandler::checkCompressType(eTypeCompress compressType) {
	switch(compressType) {
	case lzma:
		#if HAVE_LIBLZMA
		return(compressType);
		#else
		return(gzip);
		#endif
	case zstd:
		#if HAVE_LIBZSTD
		return(compressType);
		#elif HAVE_LIBLZO
		return(lzo);
		#else
		return(gzip);
		#endif
	case lzo:
		#if HAVE_LIBLZO
		return(compressType);
		#else
		return(gzip);
		#endif
	case lz4:
		#if HAVE_LIBLZ4
		return(compressType);
		#else
		return(gzip);
		#endif
	default:
		return(compressType);
	}
}

bool FileZipHandler::needTarPos() {
	return(tar &&
	       (typeCompress == lzma ||
		(typeCompress == compress_default && getTypeCompressDefault() == lzma) ||
		typeCompress == zstd ||
		(typeCompress == compress_default && getTypeCompressDefault() == zstd) ||
		typeCompress == snappy ||
		(typeCompress == compress_default && getTypeCompressDefault() == snappy) ||
		typeCompress == lzo ||
		(typeCompress == compress_default && getTypeCompressDefault() == lzo) ||
		typeCompress == lz4 ||
		(typeCompress == compress_default && getTypeCompressDefault() == lz4)));
}

bool FileZipHandler::compress_ev(char *data, u_int32_t len, u_int32_t /*decompress_len*/, bool /*format_data*/) {
	if(this->tar) {
		#if DEBUG_ASYNC_TAR_WRITE
		if(call) {
			call->addPFlag(typeFile - 1 + indexFile, Call_abstract::_p_flag_fzh_compress_ev_1);
		}
		#endif
		if(!this->tarBuffer) {
			this->initTarbuffer(true);
		}
		this->tarBuffer->add(data, len, false);
		#if DEBUG_ASYNC_TAR_WRITE
		if(call) {
			call->addPFlag(typeFile - 1 + indexFile, Call_abstract::_p_flag_fzh_compress_ev_2);
		}
		#endif
		return(true);
	}
	if(this->__directWriteToFile(data, len) <= 0) {
		this->setError();
		return(false);
	}
	return(true);
}

bool FileZipHandler::decompress_ev(char *data, u_int32_t len) {
	if(len) {
		this->addReadBuffer(data, len);
	}
	return(true);
}

void FileZipHandler::addReadBuffer(char *data, u_int32_t len) {
	sReadBufferItem readBufferItem;
	readBufferItem.buff = new FILE_LINE(38020) u_char[len];
	readBufferItem.length = len;
	memcpy(readBufferItem.buff, data, len);
	this->readBuffer.push_back(readBufferItem);
}

bool FileZipHandler::getLineFromReadBuffer(string *line) {
	u_char *endLinePos = NULL;
	unsigned endLinePosIndex = 0;
	for(unsigned i = 0; i < this->readBuffer.size(); i++) {
		u_char *findEndLinePos = (u_char*)memmem(this->readBuffer[i].buff + (i == 0 ? this->readBufferBeginPos : 0),
							 this->readBuffer[i].length - (i == 0 ? this->readBufferBeginPos : 0),
							 "\n", 1);
		if(findEndLinePos) {
			endLinePos = findEndLinePos;
			endLinePosIndex = i;
			break;
		}
	}
	if(!endLinePos && this->eof && this->readBuffer.size()) {
		endLinePos = (u_char*)-1;
		endLinePosIndex = this->readBuffer.size() - 1;
	}
	if(endLinePos) {
		SimpleBuffer tempBuffer;
		for(unsigned i = 0; i <= endLinePosIndex; i++) {
			u_char *buff = this->readBuffer[i].buff;
			u_int32_t length = this->readBuffer[i].length;
			if(i == endLinePosIndex && endLinePos != (u_char*)-1) {
				length = endLinePos - buff + 1;
			}
			if(i == 0 && this->readBufferBeginPos) {
				buff += this->readBufferBeginPos;
				length -= this->readBufferBeginPos;
			}
			tempBuffer.add(buff, length);
		}
		if(endLinePosIndex) {
			for(unsigned i = 0; i < endLinePosIndex; i++) {
				delete [] this->readBuffer[0].buff;
				this->readBuffer.pop_front();
			}
		}
		if(endLinePos != (u_char*)-1) {
			this->readBufferBeginPos = endLinePos - this->readBuffer[0].buff + 1;
		} else {
			this->readBufferBeginPos = 0;
			delete [] this->readBuffer[0].buff;
			this->readBuffer.pop_front();
		}
		if(tempBuffer.size()) {
			*line = string((char*)tempBuffer.data(), tempBuffer.size());
			return(true);
		}
	}
	return(false);
}

volatile u_int64_t FileZipHandler::buffers_sumcapacity = 0;

#define TCPDUMP_MAGIC		0xa1b2c3d4
#define NSEC_TCPDUMP_MAGIC	0xa1b23c4d

pcap_dumper_t *__pcap_dump_open(pcap_t *p, eTypeSpoolFile typeSpoolFile, const char *fname, int linktype, string *errorString,
				int _bufflength, int _asyncwrite, FileZipHandler::eTypeCompress _typeCompress,
				Call_abstract *call, PcapDumper::eTypePcapDump type) {
	if(opt_pcap_dump_bufflength) {
		FileZipHandler *handler = new FILE_LINE(38021) FileZipHandler(_bufflength < 0 ? opt_pcap_dump_bufflength : _bufflength, 
									      _asyncwrite,
									      _typeCompress == FileZipHandler::compress_default ? 
									       (type == PcapDumper::sip ? opt_pcap_dump_zip_sip :
										type == PcapDumper::rtp ? opt_pcap_dump_zip_rtp :
													  opt_pcap_dump_zip_sip) :
									       _typeCompress, 
									      true, call,
									      type == PcapDumper::sip ? FileZipHandler::pcap_sip :
									      type == PcapDumper::rtp ? FileZipHandler::pcap_rtp :
													FileZipHandler::na);
		if(handler->open(typeSpoolFile, fname)) {
			struct pcap_file_header hdr;
			hdr.magic = TCPDUMP_MAGIC;
			hdr.version_major = PCAP_VERSION_MAJOR;
			hdr.version_minor = PCAP_VERSION_MINOR;
			hdr.thiszone = 0;
			hdr.snaplen = 10000;
			hdr.sigfigs = 0;
			hdr.linktype = linktype;
			handler->write((char *)&hdr, sizeof(hdr), true);
			return((pcap_dumper_t*)handler);
		} else {
			handler->setError();
			if(errorString) {
				*errorString = handler->error;
			}
			delete handler;
			return(NULL);
		}
	} else {
		return(pcap_dump_open(p, fname));
	}
}

struct pcap_timeval {
    bpf_int32 tv_sec;		/* seconds */
    bpf_int32 tv_usec;		/* microseconds */
};
struct pcap_sf_pkthdr {
    pcap_timeval ts;		/* time stamp */
    bpf_u_int32 caplen;		/* length of portion present */
    bpf_u_int32 len;		/* length this packet (off wire) */
};

void __pcap_dump(u_char *user, const struct pcap_pkthdr *h, const u_char *sp, bool allPackets) {
	if(if_likely(opt_pcap_dump_bufflength)) {
		FileZipHandler *handler = (FileZipHandler*)user;
		if(if_likely(allPackets ||
			     (h->caplen > 0 && h->caplen <= h->len))) {
			pcap_sf_pkthdr sf_hdr;
			sf_hdr.ts.tv_sec  = h->ts.tv_sec;
			sf_hdr.ts.tv_usec = h->ts.tv_usec;
			sf_hdr.caplen     = h->caplen;
			sf_hdr.len        = h->len;
			handler->writePair((char*)&sf_hdr, sizeof(sf_hdr), (char*)sp, sf_hdr.caplen);
		} else {
			syslog(LOG_NOTICE, "__pcap_dump: incorrect caplen/len (%u/%u) in %s", h->caplen, h->len, handler->fileName.c_str());
			incorrectCaplenDetected = true;
		}
	} else {
		pcap_dump(user, h, sp);
	}
}

void __pcap_dump_close(pcap_dumper_t *p, bool removeFile) {
	if(opt_pcap_dump_bufflength) {
		FileZipHandler *handler = (FileZipHandler*)p;
		handler->close(removeFile);
		delete handler;
	} else {
		pcap_dump_close(p);
	}
}

void __pcap_dump_flush(pcap_dumper_t *p) {
	if(opt_pcap_dump_bufflength) {
		FileZipHandler *handler = (FileZipHandler*)p;
		handler->flushBuffer(true);
	} else {
		pcap_dump_flush(p);
	}
}

char *__pcap_geterr(pcap_t *p, pcap_dumper_t *pd) {
	if(opt_pcap_dump_bufflength && pd) {
		return((char*)((FileZipHandler*)pd)->error.c_str());
	} else {
		return(pcap_geterr(p));
	}
}

void createSimpleUdpDataPacket(u_int ether_header_length, pcap_pkthdr **header, u_char **packet,
			       u_char *source_packet, u_char *data, unsigned int datalen, unsigned int hdrs_datalen,
			       vmIP saddr, vmIP daddr, vmPort source, vmPort dest,
			       u_int32_t time_sec, u_int32_t time_usec) {
	if(!hdrs_datalen) {
		hdrs_datalen = datalen;
	}
	unsigned iphdr_size = 
		saddr.is_v6() ? 
		 sizeof(ip6hdr2) : 
		 sizeof(iphdr2);
	u_int32_t packet_length = ether_header_length + iphdr_size + sizeof(udphdr2) + datalen;
	u_int32_t packet_length_hdr = ether_header_length + iphdr_size + sizeof(udphdr2) + hdrs_datalen;
	*packet = new FILE_LINE(38022) u_char[packet_length];
	if(ether_header_length) {
		if(source_packet) {
			memcpy(*packet, source_packet, ether_header_length);
		} else {
			memset(*packet, 0, ether_header_length);
		}
	}
	ether_header *header_eth = ether_header_length >= sizeof(ether_header) ? (ether_header*)*packet : NULL;
	if(saddr.is_v6()) {
		if(header_eth && header_eth->ether_type == htons(ETHERTYPE_IP)) {
			header_eth->ether_type = htons(ETHERTYPE_IPV6);
		}
		ip6hdr2 iphdr;
		memset(&iphdr, 0, iphdr_size);
		iphdr.version = 6;
		iphdr.nxt = IPPROTO_UDP;
		iphdr.set_saddr(saddr);
		iphdr.set_daddr(daddr);
		iphdr.set_tot_len(iphdr_size + sizeof(udphdr2) + hdrs_datalen);
		memcpy(*packet + ether_header_length, &iphdr, iphdr_size);
	} else  {
		if(header_eth && header_eth->ether_type == htons(ETHERTYPE_IPV6)) {
			header_eth->ether_type = htons(ETHERTYPE_IP);
		}
		iphdr2 iphdr;
		memset(&iphdr, 0, iphdr_size);
		iphdr.version = 4;
		iphdr._ihl = 5;
		iphdr._protocol = IPPROTO_UDP;
		iphdr.set_saddr(saddr);
		iphdr.set_daddr(daddr);
		iphdr.set_tot_len(iphdr_size + sizeof(udphdr2) + hdrs_datalen);
		iphdr._ttl = 50;
		memcpy(*packet + ether_header_length, &iphdr, iphdr_size);
	}
	udphdr2 udphdr;
	memset(&udphdr, 0, sizeof(udphdr2));
	udphdr.set_source(source);
	udphdr.set_dest(dest);
	udphdr.len = htons(sizeof(udphdr2) + hdrs_datalen);
	memcpy(*packet + ether_header_length + iphdr_size, &udphdr, sizeof(udphdr2));
	memcpy(*packet + ether_header_length + iphdr_size + sizeof(udphdr2), data, datalen);
	*header = new FILE_LINE(38023) pcap_pkthdr;
	memset(*header, 0, sizeof(pcap_pkthdr));
	(*header)->ts.tv_sec = time_sec;
	(*header)->ts.tv_usec = time_usec;
	(*header)->caplen = packet_length;
	(*header)->len = packet_length_hdr;
}

void createSimpleTcpDataPacket(u_int ether_header_length, pcap_pkthdr **header, u_char **packet,
			       u_char *source_packet, u_char *data, unsigned int datalen, unsigned int hdrs_datalen,
			       vmIP saddr, vmIP daddr, vmPort source, vmPort dest,
			       u_int32_t seq, u_int32_t ack_seq, u_int8_t flags,
			       u_int32_t time_sec, u_int32_t time_usec, int dlt) {
	if(!hdrs_datalen) {
		hdrs_datalen = datalen;
	}
	unsigned tcp_options_length = 12;
	unsigned tcp_doff = (sizeof(tcphdr2) + tcp_options_length) / 4 + ((sizeof(tcphdr2) + tcp_options_length) % 4 ? 1 : 0);
	unsigned iphdr_size = 
		saddr.is_v6() ? 
		 sizeof(ip6hdr2) : 
		 sizeof(iphdr2);
	u_int32_t packet_length = ether_header_length + iphdr_size + tcp_doff * 4 + datalen;
	u_int32_t packet_length_hdr = ether_header_length + iphdr_size + tcp_doff * 4 + hdrs_datalen;
	*packet = new FILE_LINE(38024) u_char[packet_length];
	if(ether_header_length) {
		if(source_packet) {
			memcpy(*packet, source_packet, ether_header_length);
		} else {
			memset(*packet, 0, ether_header_length);
		}
	}
	ether_header *header_eth = ether_header_length >= sizeof(ether_header) ? (ether_header*)*packet : NULL;
	if(saddr.is_v6()) {
		if(header_eth && header_eth->ether_type == htons(ETHERTYPE_IP)) {
			header_eth->ether_type = htons(ETHERTYPE_IPV6);
		}
		ip6hdr2 iphdr;
		memset(&iphdr, 0, iphdr_size);
		iphdr.version = 6;
		iphdr.nxt = IPPROTO_TCP;
		iphdr.set_saddr(saddr);
		iphdr.set_daddr(daddr);
		iphdr.set_tot_len(min(iphdr_size + tcp_doff * 4 + hdrs_datalen, iphdr_size + 0xFFFFu));
		memcpy(*packet + ether_header_length, &iphdr, iphdr_size);
	} else {
		if(header_eth && header_eth->ether_type == htons(ETHERTYPE_IPV6)) {
			header_eth->ether_type = htons(ETHERTYPE_IP);
		}
		iphdr2 iphdr;
		memset(&iphdr, 0, iphdr_size);
		iphdr.version = 4;
		iphdr._ihl = 5;
		iphdr._protocol = IPPROTO_TCP;
		iphdr.set_saddr(saddr);
		iphdr.set_daddr(daddr);
		iphdr.set_tot_len(min(iphdr_size + tcp_doff * 4 + hdrs_datalen, 0xFFFFu));
		iphdr._ttl = 50;
		memcpy(*packet + ether_header_length, &iphdr, iphdr_size);
	}
	tcphdr2 tcphdr;
	memset(&tcphdr, 0, sizeof(tcphdr2));
	tcphdr.set_source(source);
	tcphdr.set_dest(dest);
	tcphdr.seq = htonl(seq);
	tcphdr.ack_seq = htonl(ack_seq);
	tcphdr.doff = tcp_doff;
	if(flags) {
		tcphdr.flags = flags;
	} else {
		tcphdr.flags_bit.ack = 1;
	}
	tcphdr.window = htons(0x8000);
	memcpy(*packet + ether_header_length + iphdr_size, &tcphdr, sizeof(tcphdr2));
	memset(*packet + ether_header_length + iphdr_size + sizeof(tcphdr2), 0, tcp_options_length);
	*(u_char*)(*packet + ether_header_length + iphdr_size + sizeof(tcphdr2)) = 1;
	*(u_char*)(*packet + ether_header_length + iphdr_size + sizeof(tcphdr2) + 1) = 1;
	*(u_char*)(*packet + ether_header_length + iphdr_size + sizeof(tcphdr2) + 2) = 8;
	*(u_char*)(*packet + ether_header_length + iphdr_size + sizeof(tcphdr2) + 3) = 10;
	memcpy(*packet + ether_header_length + iphdr_size + sizeof(tcphdr2) + tcp_options_length, data, datalen);
	*header = new FILE_LINE(38025) pcap_pkthdr;
	memset(*header, 0, sizeof(pcap_pkthdr));
	(*header)->ts.tv_sec = time_sec;
	(*header)->ts.tv_usec = time_usec;
	(*header)->caplen = packet_length;
	(*header)->len = packet_length_hdr;
	if(ether_header_length > sizeof(ether_header)) {
		u_char *header_ppp_o_e = NULL;
		u_int16_t header_ip_offset = 0;
		u_int16_t protocol = 0;
		u_int16_t vlan = VLAN_UNSET;
		if(parseEtherHeader(dlt, (u_char*)*packet, packet_length,
				    NULL, &header_ppp_o_e,
				    header_ip_offset, protocol, vlan) &&
		   header_ppp_o_e) {
			*(u_int16_t*)(header_ppp_o_e + 4) = htons(iphdr_size + tcp_doff * 4 + hdrs_datalen + 2);
		}
	}
}

void convertAnonymousInPacket(sHeaderPacket *header_packet, pcapProcessData *ppd,
			pcap_pkthdr **header_new, u_char **packet_new,
			void *_net_map, void *_domain_map) {
	if(!ppd->header_ip) {
		return;
	}
	cConfigItem_net_map::t_net_map *net_map = (cConfigItem_net_map::t_net_map*)_net_map;
	cConfigItem_domain_map::t_domain_map *domain_map = (cConfigItem_domain_map::t_domain_map*)_domain_map;
	unsigned caplen = HPH(header_packet)->caplen;
	unsigned header_ip_encaps_offset = (header_packet->header_ip_encaps_offset != 0xFFFF &&
					    header_packet->header_ip_encaps_offset <= ppd->header_ip_offset) ?
					   header_packet->header_ip_encaps_offset :
					   ppd->header_ip_offset;
	if(caplen < header_ip_encaps_offset + sizeof(iphdr2)) {
		*header_new = NULL;
		*packet_new = NULL;
		return;
	}
	unsigned headers_ip_counter = 0;
	unsigned headers_ip_offset[20];
	unsigned header_ip_offset = header_ip_encaps_offset;
	while(headers_ip_counter < sizeof(headers_ip_offset) / sizeof(headers_ip_offset[0]) - 1) {
		headers_ip_offset[headers_ip_counter] = header_ip_offset;
		++headers_ip_counter;
		if(header_ip_offset >= ppd->header_ip_offset) {
			break;
		}
		int next_header_ip_offset = findNextHeaderIp((iphdr2*)(HPP(header_packet) + header_ip_offset), header_ip_offset,
							     HPP(header_packet), caplen, NULL);
		if(next_header_ip_offset > 0 &&
		   header_ip_offset + (unsigned)next_header_ip_offset <= ppd->header_ip_offset &&
		   header_ip_offset + (unsigned)next_header_ip_offset + sizeof(iphdr2) <= caplen) {
			header_ip_offset += next_header_ip_offset;
		} else {
			break;
		}
	}
	if(!headers_ip_counter || headers_ip_offset[headers_ip_counter - 1] != ppd->header_ip_offset) {
		*header_new = NULL;
		*packet_new = NULL;
		return;
	}
	iphdr2 *header_ip = ppd->header_ip;
	header_ip_offset = ppd->header_ip_offset;
	u_char *payload_tcp_udp = NULL;
	u_char *payload_ip = NULL;
	u_int8_t proto = 0;
	unsigned ip_rem = caplen > header_ip_offset ? caplen - header_ip_offset : 0;
	if(ip_rem < sizeof(iphdr2)) {
		*header_new = NULL;
		*packet_new = NULL;
		return;
	}
	u_int16_t header_ip_size = header_ip->get_hdr_size(&proto, ip_rem);
	if(header_ip_size == (u_int16_t)-1 || ip_rem < header_ip_size) {
		*header_new = NULL;
		*packet_new = NULL;
		return;
	}
	u_int8_t l4_proto = (proto != IPPROTO_ESP) ? proto : header_ip->get_protocol(ip_rem);
	tcphdr2 *header_tcp = (l4_proto == IPPROTO_TCP && ppd->flags.get_tcp()) ? ppd->header_tcp : NULL;
	udphdr2 *header_udp = (l4_proto == IPPROTO_UDP && !ppd->flags.get_tcp() && ppd->header_udp != &ppd->header_udp_tmp) ? ppd->header_udp : NULL;
	unsigned cap_ip_payload_length = ip_rem - header_ip_size;
	u_int32_t ip_tot_len = header_ip->get_tot_len();
	bool unspec_tot_len = (header_ip->version == 4 && ip_tot_len == 0) ||
			      (header_ip->version == 6 && ip_tot_len == sizeof(ip6hdr2) && proto != IPPROTO_ESP);
	unsigned tot_ip_payload_length = unspec_tot_len ? cap_ip_payload_length :
					 (ip_tot_len > header_ip_size ? ip_tot_len - header_ip_size : 0);
	unsigned payload_ip_length = MIN(tot_ip_payload_length, cap_ip_payload_length);
	bool mod = false;
	unsigned header_tcp_udp_length = 0;
	if(header_tcp && payload_ip_length >= sizeof(tcphdr2)) {
		header_tcp_udp_length = get_tcp_header_len(header_tcp);
		if(header_tcp_udp_length < sizeof(tcphdr2) || header_tcp_udp_length > payload_ip_length) {
			header_tcp_udp_length = 0;
		}
	} else if(header_udp && payload_ip_length >= sizeof(udphdr2)) {
		header_tcp_udp_length = get_udp_header_len(header_udp);
		if(header_tcp_udp_length < sizeof(udphdr2) || header_tcp_udp_length > payload_ip_length) {
			header_tcp_udp_length = 0;
		}
	}
	if(header_tcp_udp_length) {
		unsigned payload_tcp_udp_length = payload_ip_length - header_tcp_udp_length;
		payload_tcp_udp = new FILE_LINE(0) u_char[payload_tcp_udp_length + 1];
		memcpy(payload_tcp_udp, (u_char*)header_ip + header_ip_size + header_tcp_udp_length, payload_tcp_udp_length);
		payload_tcp_udp[payload_tcp_udp_length] = 0;
		bool do_convert_sip = false;
		if(check_sip((char*)payload_tcp_udp, payload_tcp_udp_length, NULL, ppd->flags.get_tcp())) {
			if(check_websocket(payload_tcp_udp, payload_tcp_udp_length, ppd->flags.get_tcp() ? cWebSocketHeader::_chdst_na : cWebSocketHeader::_chdst_ge_limit)) {
				cWebSocketHeader ws(payload_tcp_udp, payload_tcp_udp_length);
				if(payload_tcp_udp_length > ws.getHeaderLength()) {
					bool allocData;
					u_char *ws_data = ws.decodeData(&allocData, payload_tcp_udp_length);
					if(ws_data) {
						u_int64_t ws_data_len = min((u_int64_t)(payload_tcp_udp_length - ws.getHeaderLength()),
									    ws.getDataLength());
						u_char *new_payload = new FILE_LINE(0) u_char[ws_data_len + 1];
						memcpy(new_payload, ws_data, ws_data_len);
						new_payload[ws_data_len] = 0;
						if(allocData) {
							delete [] ws_data;
						}
						delete [] payload_tcp_udp;
						payload_tcp_udp = new_payload;
						payload_tcp_udp_length = ws_data_len;
					} else {
						delete [] payload_tcp_udp;
						payload_tcp_udp = NULL;
					}
				}
			}
			if(payload_tcp_udp) {
				do_convert_sip = true;
			}
		} else if((ppd->flags.get_tcp() ?
			    (mgcp_gateway_tcp_portmatrix[header_tcp->get_source()] || mgcp_gateway_tcp_portmatrix[header_tcp->get_dest()] ||
			     mgcp_callagent_tcp_portmatrix[header_tcp->get_source()] || mgcp_callagent_tcp_portmatrix[header_tcp->get_dest()]) :
			    (mgcp_gateway_udp_portmatrix[header_udp->get_source()] || mgcp_gateway_udp_portmatrix[header_udp->get_dest()] ||
			     mgcp_callagent_udp_portmatrix[header_udp->get_source()] || mgcp_callagent_udp_portmatrix[header_udp->get_dest()])) &&
			  check_mgcp((char*)payload_tcp_udp, payload_tcp_udp_length) &&
			  (strstr((char*)payload_tcp_udp, "\r\n\r\n") ||
			   strstr((char*)payload_tcp_udp, "\n\n"))) {
			do_convert_sip = true;
		}
		if(do_convert_sip) {
			u_char *payload_tcp_udp_mod;
			unsigned payload_tcp_udp_mod_length;
			if(convertAnonymous_sip(payload_tcp_udp, &payload_tcp_udp_mod, &payload_tcp_udp_mod_length, net_map, domain_map)) {
				delete [] payload_tcp_udp;
				payload_tcp_udp = payload_tcp_udp_mod;
				payload_tcp_udp_length = payload_tcp_udp_mod_length;
				mod = true;
			}
			payload_ip_length = header_tcp_udp_length + payload_tcp_udp_length;
			payload_ip = new FILE_LINE(0) u_char[payload_ip_length];
			memcpy(payload_ip, ppd->flags.get_tcp() ? (void*)header_tcp : (void*)header_udp, header_tcp_udp_length);
			memcpy(payload_ip + header_tcp_udp_length, payload_tcp_udp, payload_tcp_udp_length);
			if(!ppd->flags.get_tcp()) {
				((udphdr2*)payload_ip)->len = htons(payload_ip_length);
			}
		}
		delete [] payload_tcp_udp;
	} 
	if(!payload_ip) {
		payload_ip = new FILE_LINE(0) u_char[payload_ip_length];
		memcpy(payload_ip, (u_char*)header_ip + header_ip_size, payload_ip_length);
	}
	iphdr2 *header_ip_dst = NULL;
	u_int16_t header_ip_dst_size = 0;
	int header_ip_dst_mod = false;
	iphdr2 *header_ip_src = NULL;
	for(int header_ip_i = headers_ip_counter - 1; header_ip_i >= 0; header_ip_i--) {
		if(header_ip_dst) {
			iphdr2 *header_ip_src_next = (iphdr2*)(HPP(header_packet) + headers_ip_offset[header_ip_i]);
			unsigned src_next_rem = caplen > headers_ip_offset[header_ip_i] ? caplen - headers_ip_offset[header_ip_i] : 0;
			if(src_next_rem < sizeof(iphdr2)) {
				mod = false;
				break;
			}
			u_int16_t src_next_hdr_size = header_ip_src_next->get_hdr_size(NULL, src_next_rem);
			if(src_next_hdr_size == (u_int16_t)-1 ||
			   (u_char*)header_ip_src < (u_char*)header_ip_src_next + src_next_hdr_size) {
				mod = false;
				break;
			}
			unsigned between_ip_payload_length = (u_char*)header_ip_src - (u_char*)header_ip_src_next - src_next_hdr_size;
			unsigned payload_ip_next_length = payload_ip_length + header_ip_dst_size + between_ip_payload_length;
			u_char *payload_ip_next = new u_char[payload_ip_next_length];
			unsigned payload_ip_next_pos = 0;
			if(between_ip_payload_length > 0) {
				memcpy(payload_ip_next, (u_char*)header_ip_src_next + src_next_hdr_size, between_ip_payload_length);
				payload_ip_next_pos += between_ip_payload_length;
				if(header_ip_dst_mod == 2 && payload_ip_next_pos >= 2) {
					if(*(u_int16_t*)(payload_ip_next + payload_ip_next_pos - 2) == htons((header_ip_dst->version == 4 ? ETHERTYPE_IPV6 : ETHERTYPE_IP))) {
						*(u_int16_t*)(payload_ip_next + payload_ip_next_pos - 2) = htons(header_ip_dst->version == 4 ? ETHERTYPE_IP : ETHERTYPE_IPV6);
					}
				}
			}
			memcpy(payload_ip_next + payload_ip_next_pos, header_ip_dst, header_ip_dst_size);
			payload_ip_next_pos += header_ip_dst_size;
			memcpy(payload_ip_next + payload_ip_next_pos, payload_ip, payload_ip_length);
			delete [] payload_ip;
			payload_ip = payload_ip_next;
			payload_ip_length = payload_ip_next_length;
			iphdr2::destroy(header_ip_dst);
			header_ip_dst = NULL;
			header_ip_dst_size = 0;
			if(header_ip_src_next->get_protocol(src_next_rem) == IPPROTO_UDP && payload_ip_length >= sizeof(udphdr2)) {
				((udphdr2*)payload_ip)->len = htons(payload_ip_length);
			}
		}
		header_ip_src = (iphdr2*)(HPP(header_packet) + headers_ip_offset[header_ip_i]);
		unsigned src_rem = caplen > headers_ip_offset[header_ip_i] ? caplen - headers_ip_offset[header_ip_i] : 0;
		if(src_rem < sizeof(iphdr2)) {
			mod = false;
			break;
		}
		int conv_rslt = convertIPs_header_ip(header_ip_src, &header_ip_dst, net_map, true, src_rem, &header_ip_dst_size);
		if(!header_ip_dst || !header_ip_dst_size) {
			mod = false;
			break;
		}
		if((header_ip_dst_mod = conv_rslt)) {
			mod = true;
		}
		header_ip_dst->set_tot_len(payload_ip_length + header_ip_dst_size);
	}
	if(mod && payload_ip && header_ip_dst) {
		unsigned packet_new_length = header_ip_encaps_offset + header_ip_dst_size + payload_ip_length;
		*packet_new = new FILE_LINE(0) u_char[packet_new_length];
		unsigned packet_new_pos = 0;
		memcpy(*packet_new, HPP(header_packet), header_ip_encaps_offset);
		packet_new_pos += header_ip_encaps_offset;
		if(header_ip_dst_mod == 2 && packet_new_pos >= 2) {
			if(*(u_int16_t*)((*packet_new) + packet_new_pos - 2) == htons((header_ip_dst->version == 4 ? ETHERTYPE_IPV6 : ETHERTYPE_IP))) {
				*(u_int16_t*)((*packet_new) + packet_new_pos - 2) = htons(header_ip_dst->version == 4 ? ETHERTYPE_IP : ETHERTYPE_IPV6);
			}
		}
		memcpy(*packet_new + packet_new_pos, header_ip_dst, header_ip_dst_size);
		packet_new_pos += header_ip_dst_size;
		memcpy(*packet_new + packet_new_pos, payload_ip, payload_ip_length);
		*header_new = new FILE_LINE(0) pcap_pkthdr;
		memcpy(*header_new, HPH(header_packet), sizeof(pcap_pkthdr));
		(*header_new)->caplen = packet_new_length;
		(*header_new)->len = packet_new_length;
	} else {
		*header_new = NULL;
		*packet_new = NULL;
	}
	if(payload_ip) {
		delete [] payload_ip;
	}
	if(header_ip_dst) {
		iphdr2::destroy(header_ip_dst);
	}
}

bool convertAnonymous_sip(u_char *sip_src, u_char **sip_dst, unsigned *sip_dst_length, void *_net_map, void *_domain_map) {
	cConfigItem_net_map::t_net_map *net_map = (cConfigItem_net_map::t_net_map*)_net_map;
	cConfigItem_domain_map::t_domain_map *domain_map = (cConfigItem_domain_map::t_domain_map*)_domain_map;
	bool mod = false;
	vector<string> payload_lines = split((char*)sip_src, '\n');
	int i_line_content_length = -1;
	int i_line_content = -1;
	for(unsigned i_line = 0; i_line < payload_lines.size(); i_line++) {
		if(i_line_content == -1 &&
		   i_line < payload_lines.size() - 1 &&
		   (payload_lines[i_line] == "" || payload_lines[i_line] == "\r")) {
			i_line_content = i_line + 1;
		}
		if(i_line_content == -1 && i_line_content_length == -1 &&
		   (!strncasecmp(payload_lines[i_line].c_str(), "Content-Length:", 15) ||
		    !strncasecmp(payload_lines[i_line].c_str(), "l:", 2))) {
			i_line_content_length = i_line;
		}
		string payload_line_mod;
		if(convertIPs_string(payload_lines[i_line], &payload_line_mod, net_map)) {
			payload_lines[i_line] = payload_line_mod;
			mod = true;
		}
		if(convertDomains_string(payload_lines[i_line], payload_line_mod, domain_map)) {
			payload_lines[i_line] = payload_line_mod;
			mod = true;
		}
	}
	if(mod) {
		if(i_line_content_length != -1 && i_line_content != -1) {
			string content;
			for(unsigned i_line = i_line_content; i_line < payload_lines.size(); i_line++) {
				content += payload_lines[i_line];
				content += '\n';
			}
			string header;
			for(unsigned i_line = 0; (int)i_line < i_line_content; i_line++) {
				if((int)i_line == i_line_content_length) { 
					if(tolower(payload_lines[i_line][0]) == 'l' && payload_lines[i_line][1] == ':') {
						header += "l:" + intToString(content.length());
					} else {
						header += "Content-Length:" + intToString(content.length());
					}
					if(payload_lines[i_line][payload_lines[i_line].length() - 1] == '\r') {
						header += '\r';
					}
				} else {
					header += payload_lines[i_line];
				}
				header += '\n';
			}
			*sip_dst_length = header.length() + content.length();
			*sip_dst = new FILE_LINE(0) u_char[*sip_dst_length + 1];
			memcpy((*sip_dst), header.c_str(), header.length());
			memcpy((*sip_dst) + header.length(), content.c_str(), content.length());
			(*sip_dst)[*sip_dst_length] = 0;
		} else {
			string content;
			for(unsigned i_line = 0; i_line < payload_lines.size(); i_line++) {
				content += payload_lines[i_line];
				content += '\n';
			}
			*sip_dst_length = content.length();
			*sip_dst = new FILE_LINE(0) u_char[*sip_dst_length + 1];
			memcpy(*sip_dst, content.c_str(), content.length());
			(*sip_dst)[*sip_dst_length] = 0;
		}
	}
	return(mod);
}

bool convertIPs_string(string &src, string *dst, void *_net_map) {
	cConfigItem_net_map::t_net_map *net_map = (cConfigItem_net_map::t_net_map*)_net_map;
	bool mod = false;
	const char *src_p = src.c_str();
	unsigned src_length = src.length();
	unsigned src_i = 0;
	while(src_i < src_length && *src_p) {
		if(string_is_look_like_ip(src_p)) {
			vmIP ip;
			const char *ip_end;
			if(ip.setFromString(src_p, &ip_end)) {
				unsigned ip_length = ip_end - src_p;
				vmIP ip_mod = cConfigItem_net_map::convIP(ip, net_map);
				if(ip_mod != ip) {
					if(!mod) {
						*dst = src.substr(0, src_i);
						mod = true;
					}
					*dst += ip_mod.getString(*src_p == '[');
				} else if(mod) {
					*dst += src.substr(src_i, ip_length);
				}
				src_i += ip_length;
				src_p += ip_length;
				continue;
			}
		}
		if(mod) {
			*dst += *src_p;
		}
		++src_i;
		++src_p;
	}
	return(mod);
}

bool convertDomains_string(string &src, string &dst, void *_domain_map) {
	cConfigItem_domain_map::t_domain_map *domain_map = (cConfigItem_domain_map::t_domain_map*)_domain_map;
	bool mod = false;
	dst = src;
	for(cConfigItem_domain_map::t_domain_map::iterator iter = domain_map->begin(); iter != domain_map->end(); iter++) {
		string key = string(iter->first.c_str());
		string val = string(iter->second.c_str());
		while (true) {
			size_t pos = dst.find(key);
			if (pos == std::string::npos) {
				break;
			}
			dst.replace(pos, key.size(), val);
			mod = true;
		}
	}
	return(mod);
}

int convertIPs_header_ip(iphdr2 *src, iphdr2 **dst, void *_net_map, bool force_create, unsigned src_max_len, u_int16_t *dst_hdr_size) {
	cConfigItem_net_map::t_net_map *net_map = (cConfigItem_net_map::t_net_map*)_net_map;
	int mod = false;
	if(dst_hdr_size) {
		*dst_hdr_size = 0;
	}
	if(src_max_len && src_max_len < sizeof(iphdr2)) {
		*dst = NULL;
		return(0);
	}
	unsigned src_version = src->version;
	u_int16_t src_hdr_size = src->get_hdr_size(NULL, src_max_len);
	if(src_hdr_size == (u_int16_t)-1 || (src_max_len && src_hdr_size > src_max_len)) {
		*dst = NULL;
		return(0);
	}
	vmIP ip_src_src = src->get_saddr();
	vmIP ip_src_dst = src->get_daddr();
	vmIP ip_dst_src = cConfigItem_net_map::convIP(ip_src_src, net_map);
	vmIP ip_dst_dst = cConfigItem_net_map::convIP(ip_src_dst, net_map);
	unsigned dst_version = ip_dst_src.is_v6() || ip_dst_dst.is_v6() ? 6 : 4;
	if(ip_dst_src == ip_src_src && ip_dst_dst == ip_src_dst) {
		if(force_create) {
			*dst = iphdr2::create(dst_version, src_hdr_size);
			memcpy(*dst, src, src_hdr_size);
			if(dst_hdr_size) {
				*dst_hdr_size = src_hdr_size;
			}
		}
	} else {
		mod = true;
		if(dst_version == src_version) {
			mod = true;
			*dst = iphdr2::create(dst_version, src_hdr_size);
			memcpy(*dst, src, src_hdr_size);
			if(dst_hdr_size) {
				*dst_hdr_size = src_hdr_size;
			}
		} else {
			u_int8_t dst_proto = src->get_protocol(src_max_len);
			if(dst_version == 6 && ip6hdr2::is_ext_header(dst_proto)) {
				*dst = NULL;
				return(0);
			}
			mod = 2;
			u_int16_t dst_alloc_size = (dst_version == 4 ? sizeof(iphdr2) : sizeof(ip6hdr2)) +
						   (dst_proto == IPPROTO_ESP ? IPPROTO_ESP_HEADER_SIZE : 0);
			*dst = iphdr2::create(dst_version, dst_alloc_size);
			(*dst)->set_protocol(dst_proto);
			if(dst_hdr_size) {
				*dst_hdr_size = dst_alloc_size;
			}
		}
		(*dst)->set_saddr(ip_dst_src);
		(*dst)->set_daddr(ip_dst_dst);
	}
	return(mod);
}

int hexdecode(unsigned char *dst, const char *src, int max)
{
	unsigned src_length = strlen(src);
	char buff[3];
	buff[2] = 0;
	int cnt = 0;
	for(unsigned i = 0; i < src_length; i+=2) {
		buff[0] = src[i];
		buff[1] = src[i + 1];
		dst[cnt++] = strtol(buff, NULL, 16);
		if(cnt >= max) {
			break;
		}
	}
	return cnt;
}

string hexencode(unsigned char *src, int src_length)
{
	string rslt;
	for(int i = 0; i < src_length; i++) {
		for(unsigned j = 0; j < 2; j++) {
			unsigned char x = j == 0 ? src[i] >> 4 : src[i]  & 15;
			rslt += x < 10 ? '0' + x : 'A' + x - 10;
		}
	}
	return(rslt);
}

char *strlwr(char *string, u_int32_t maxLength) {
	char *string_pos = string;
	u_int32_t length = 0;
	while((!maxLength || length < maxLength) && *string_pos) {
		if(isupper(*string_pos)) {
			*string_pos = tolower(*string_pos);
		}
		string_pos++;
		++length;
	}
	return(string);
}

string strlwr(string str) {
	string rslt = str;
	for(size_t i = 0; i < rslt.length(); i++) {
		if(isupper(rslt[i])) {
			rslt[i] = tolower(rslt[i]);
		}
	}
	return(rslt);
}

bool isJsonObject(string str, bool check) {
	if(!str.empty() && str[0] == '{' && str[str.length() - 1] == '}') {
		if(check) {
			json_object * object = json_tokener_parse(str.c_str());
			if(!object) {
				return(false);
			}
			json_object_put(object);
		}
		return(true);
	}
	return(false);
}

AutoDeleteAtExit GlobalAutoDeleteAtExit;

void AutoDeleteAtExit::add(const char *file) {
	files.push_back(file);
}

AutoDeleteAtExit::~AutoDeleteAtExit() {
	vector<string>::iterator iter;
	for(iter = files.begin(); iter != files.end(); ++iter) {
		unlink((*iter).c_str());
	}
}

pcap_t* pcap_open_offline_zip(const char *filename, char *errbuff, string *tempFileName) {
	if(isGzip(filename)) {
		string error;
		string unzip = gunzipToTemp(filename, &error, !tempFileName, tempFileName);
		if(!unzip.empty()) {
			return(pcap_open_offline(unzip.c_str(), errbuff));
		} else {
			strncpy(errbuff, error.c_str(), PCAP_ERRBUF_SIZE);
			return(NULL);
		}
	} else {
		return(pcap_open_offline(filename, errbuff));
	}
}

string gunzipToTemp(const char *zipFilename, string *error, bool autoDeleteAtExit, string *tempFileName) {
	string unzipTempFileName = tmpnam();
	if(!unzipTempFileName.empty()) {
		if(autoDeleteAtExit) {
			GlobalAutoDeleteAtExit.add(unzipTempFileName.c_str());
		}
		if(tempFileName) {
			*tempFileName = unzipTempFileName;
		}
		string _error = _gunzip_s(zipFilename, unzipTempFileName.c_str());
		if(error) {
		       *error = _error;
		}
		return(_error.empty() ? unzipTempFileName : "");
	} else {
		if(error) {
			*error = "create template file for unzip failed";
		}
		return("");
	}
}

string _gunzip_s(const char *zipFilename, const char *unzipFilename) {
	string error = "";
	FILE *zip = fopen(zipFilename, "r");
	if(zip) {
		FILE *unzip = fopen(unzipFilename, "w");
		if(unzip) {
			error = __gunzip_s(zip, unzip);
			fclose(unzip);
			fclose(zip);
		} else {
			char buf[4092];
			char *errstr = strerror_r(errno, buf, sizeof(buf));
			fclose(zip);
			if(errstr && errstr[0]) {
				error = errstr;
			} else {
				error = string("open output file ") + unzipFilename + " failed";
			}
		}
	} else {
		char buf[4092];
		char *errstr = strerror_r(errno, buf, sizeof(buf));
		if(errstr && errstr[0]) {
			error = errstr;
		} else {
			error = string("open inut file ") + zipFilename + " failed";
		}
	}
	return(error.empty() ? "" : ("unzip failed: " + error));
}

string __gunzip_s(FILE *zip, FILE *unzip) {
	int ret = __gunzip(zip, unzip);
	return ret ? zError(ret) : "";
}

#define GUNZIP_CHUNK 16384
int __gunzip(FILE *zip, FILE *unzip) {
	int ret;
	unsigned have;
	z_stream strm;
	unsigned char in[GUNZIP_CHUNK];
	unsigned char out[GUNZIP_CHUNK];

	/* allocate inflate state */
	strm.zalloc = Z_NULL;
	strm.zfree = Z_NULL;
	strm.opaque = Z_NULL;
	strm.avail_in = 0;
	strm.next_in = Z_NULL;
	ret = inflateInit2(&strm, MAX_WBITS + 16);
	if (ret != Z_OK)
		return ret;

	/* decompress until deflate stream ends or end of file */
	do {
		strm.avail_in = fread(in, 1, GUNZIP_CHUNK, zip);
		if (ferror(zip)) {
			(void)inflateEnd(&strm);
			return Z_ERRNO;
		}
		if (strm.avail_in == 0)
			break;
		strm.next_in = in;

		/* run inflate() on input until output buffer not full */
		do {
			strm.avail_out = GUNZIP_CHUNK;
			strm.next_out = out;
			ret = inflate(&strm, Z_NO_FLUSH);
			switch (ret) {
			case Z_NEED_DICT:
				ret = Z_DATA_ERROR;     /* and fall through */
			case Z_DATA_ERROR:
			case Z_MEM_ERROR:
			case Z_STREAM_ERROR:
				(void)inflateEnd(&strm);
				return ret;
			}
			have = GUNZIP_CHUNK - strm.avail_out;
			if (fwrite(out, 1, have, unzip) != have || ferror(unzip)) {
				(void)inflateEnd(&strm);
				return Z_ERRNO;
			}
		} while (strm.avail_out == 0);

		/* done when inflate() says it's done */
	} while (ret != Z_STREAM_END);

	/* clean up and return */
	(void)inflateEnd(&strm);
	return ret == Z_STREAM_END ? Z_OK : Z_DATA_ERROR;
}

bool isGzip(const char *zipFilename) {
	bool ret = false;
	FILE *zip = fopen(zipFilename, "r");
	if(zip) {
		unsigned char buff[2];
		if(fread(buff, 1, 2, zip) == 2) {
			ret = isGzip(buff, 2);
		}
		fclose(zip);
	}
	return(ret);
}
bool isZstd(const char *zipFilename) {
	bool ret = false;
	FILE *zip = fopen(zipFilename, "r");
	if(zip) {
		unsigned char buff[4];
		if(fread(buff, 1, 4, zip) == 4) {
			ret = isZstd(buff, 4);
		}
		fclose(zip);
	}
	return(ret);
}

string url_encode(const string &value) {
	ostringstream escaped;
	escaped.fill('0');
	escaped << hex;
	for (string::const_iterator i = value.begin(), n = value.end(); i != n; ++i) {
		string::value_type c = (*i);
		if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
			escaped << c;
		}
		else if (c == ' ')  {
			escaped << '+';
		}
		else {
			escaped << '%' << setw(2) << ((int) c) << setw(0);
		}
	}
	return escaped.str();
}

string json_encode(const char *str) {
	string _str = str;
	return(json_encode(_str));
}

string json_encode(const string &value) {
	ostringstream escaped;
	for (string::const_iterator i = value.begin(), n = value.end(); i != n; ++i) {
		switch (*i) {
			case '\\':	escaped << "\\\\"; break;
			case '"':	escaped << "\\\""; break;
			case '/':	escaped << "\\/"; break;
			case '\b':	escaped << "\\b"; break;
			case '\f':	escaped << "\\f"; break;
			case '\n':	escaped << "\\n"; break;
			case '\r':	escaped << "\\r"; break;
			case '\t':	escaped << "\\t"; break;
			default:	escaped << *i; break;
		}
	}
	return escaped.str();
}

char * gettag_json(const char *data, const char *tag, unsigned *contentlen, char *dest, unsigned destlen) {
	string _tag = "\"" + string(tag) + "\":";
	const char *ptrToBegin = data;
	while((ptrToBegin = strcasestr(ptrToBegin, _tag.c_str()))) {
		ptrToBegin += _tag.length();
		while(*ptrToBegin == ' ') {
			++ptrToBegin;
		}
		const char *ptrToEnd = NULL;
		if(*ptrToBegin == '"') {
			++ptrToBegin;
			ptrToEnd = ptrToBegin;
			while(*ptrToEnd && *ptrToEnd != '"' && *(ptrToEnd - 1) != '\\') {
				++ptrToEnd;
			}
		} else if(*ptrToBegin == '{') {
			ptrToEnd = ptrToBegin + 1;
			int countBrackets = 1;
			bool quotation = false;
			while(*ptrToEnd) {
				if(*ptrToEnd == '"' && *(ptrToEnd - 1) != '\\') {
					quotation = !quotation;
				} else if(!quotation) {
					if(*ptrToEnd == '{') {
						++countBrackets;
					} else if(*ptrToEnd == '}' && countBrackets > 0) {
						--countBrackets;
					}
				}
				++ptrToEnd;
				if(!countBrackets) {
					break;
				}
			}
		}
		if(ptrToEnd && ptrToEnd > ptrToBegin) {
			*contentlen = ptrToEnd - ptrToBegin;
			if(dest) {
				strncpy(dest, ptrToBegin, min(*contentlen, destlen - 1));
				dest[min(*contentlen, destlen - 1)] = 0;
			}
			return((char*)ptrToBegin);
		}
	}
	*contentlen = 0;
	if(dest) {
		*dest = 0;
	}
	return(NULL);
}

char * gettag_json(const char *data, const char *tag, string *dest) {
	unsigned contentlen;
	char *content = gettag_json(data, tag, &contentlen, NULL, 0);
	if(content && dest) {
		*dest = string(content, contentlen);
	}
	return(content);
}

char * gettag_json(const char *data, const char *tag, unsigned *dest, unsigned dest_not_exists) {
	unsigned contentlen;
	char *content = gettag_json(data, tag, &contentlen, NULL, 0);
	if(content) {
		if(dest) {
			*dest = strtoul(string(content, contentlen).c_str(), NULL, 0);
		}
	} else if(dest && dest_not_exists) {
		*dest = dest_not_exists;
	}
	return(content);
}

int getbranch_xml(const char *branch, const char *str, list<string> *rslt) {
	return(getbranch_xml(branch, str, strlen(str), rslt));
}

int getbranch_xml(const char *branch, const char *str, unsigned str_length, list<string> *rslt) {
	const char *pos = str;
	while(pos) {
		const char *_pos_next_1 = strncasestr(pos, (string("<") + branch + " ").c_str(), str_length - (pos - str));
		const char *_pos_next_2 = strncasestr(pos, (string("<") + branch + ">").c_str(), str_length - (pos - str));
		pos = _pos_next_1 && _pos_next_2 ? min(_pos_next_1, _pos_next_2) : max(_pos_next_1, _pos_next_2);
		if(pos) {
			const char *pos_end = strncasestr(pos, (string("</") + branch + ">").c_str(), str_length - (pos - str));
			if(pos_end) {
				rslt->push_back(string(pos, pos_end - pos + strlen(branch) + 3));
				pos = pos_end + 1;
			} else {
				break;
			}
		}
	}
	return(rslt->size());
}

string gettag_xml(const char *tag, const char *str) {
	return(gettag_xml(tag, str, strlen(str)));
}

string gettag_xml(const char *tag, const char *str, unsigned str_length) {
	const char *begin = strncasestr(str, (string(tag) + "=\"").c_str(), str_length);
	if(begin) {
		begin += strlen(tag) + 2;
		const char *end = strncasestr(begin, "\"", str_length - (begin - str));
		if(end) {
			return(string(begin, end - begin));
		}
	}
	return("");
}

string getvalue_xml(const char *branch, const char *str) {
	return(getvalue_xml(branch, str, strlen(str)));
}

string getvalue_xml(const char *branch, const char *str, unsigned str_length) {
	list<string> rslt;
	if(getbranch_xml(branch, str, str_length, &rslt)) {
		string branch = *rslt.begin();
		size_t begin = branch.find('>');
		if(begin != string::npos) {
			size_t end = branch.find('<', begin);
			if(end != string::npos) {
				return(branch.substr(begin + 1, end - begin - 1));
			}
		}
	}
	return("");
}

SocketSimpleBufferWrite::SocketSimpleBufferWrite(const char *name, ip_port ipPort, bool udp, uint64_t maxSize) {
	this->name = name;
	this->ipPort = ipPort;
	this->udp = udp;
	this->maxSize = maxSize;
	socketHostIP.clear();
	socketHandle = 0;
	writeThreadHandle = 0;
	_sync_data = 0;
	_size_all = 0;
	lastTimeSyslogFullData = 0;
}

SocketSimpleBufferWrite::~SocketSimpleBufferWrite() {
	stopWriteThread();
	flushData();
	socketClose();
}

void *_SocketSimpleBufferWrite_writeFunction(void *arg) {
	USLEEP(1000);
	((SocketSimpleBufferWrite*)arg)->write();
	return(NULL);
}
void SocketSimpleBufferWrite::startWriteThread() {
	vm_pthread_create("socket write",
			  &writeThreadHandle, NULL, _SocketSimpleBufferWrite_writeFunction, this, __FILE__, __LINE__);
}

void SocketSimpleBufferWrite::stopWriteThread() {
	if(writeThreadHandle) {
		pthread_t _writeThreadHandle = writeThreadHandle;
		writeThreadHandle = 0;
		pthread_join(_writeThreadHandle, NULL);
	}
}

void SocketSimpleBufferWrite::addData(void *data1, u_int32_t dataLength1,
				      void *data2, u_int32_t dataLength2) {
	if(!data1 || !dataLength1) {
		return;
	}
	if(_size_all + (dataLength1 + dataLength2) > maxSize) {
		u_int64_t actTime = getTimeMS();
		if(!lastTimeSyslogFullData || actTime > lastTimeSyslogFullData + 1000) {
			syslog(LOG_NOTICE, "socketwrite %s: data buffer is full", name.c_str());
			lastTimeSyslogFullData = actTime;
		}
	}
	SimpleBuffer *simpleBuffer = new FILE_LINE(38026) SimpleBuffer(dataLength2);
	simpleBuffer->add(data1, dataLength1);
	simpleBuffer->add(data2, dataLength2);
	lock_data();
	this->data.push(simpleBuffer);
	add_size(dataLength1 + dataLength2);
	unlock_data();
}

void SocketSimpleBufferWrite::write() {
	socketConnect();
	while(!is_terminating() && writeThreadHandle) {
		SimpleBuffer *simpleBuffer = NULL;
		lock_data();
		if(data.size()) {
			simpleBuffer = data.front();
			data.pop();
			sub_size(simpleBuffer->size());
		}
		unlock_data();
		if(simpleBuffer) {
			socketWrite(simpleBuffer->data(), simpleBuffer->size());
			delete simpleBuffer;
		} else {
			USLEEP(1000);
		}
	}
}

bool SocketSimpleBufferWrite::socketGetHost() {
	socketHostIP.clear();
	socketHostScope.clear();
	while(!socketHostIP.isSet()) {
		socketHostIP = cResolver::resolve_n(ipPort.get_ip().c_str(), 0, cResolver::_typeResolve_default, &socketHostScope);
		if(!socketHostIP.isSet()) {
			syslog(LOG_ERR, "socketwrite %s: cannot resolv: %s: host [%s] - trying again", name.c_str(), hstrerror(h_errno), ipPort.get_ip().c_str());  
			sleep(1);
		}
	}
	return(true);
}

bool SocketSimpleBufferWrite::socketConnect() {
	if(!socketHostIP.isSet()) {
		socketGetHost();
	}
	if((socketHandle = socket_create(socketHostIP, udp ? SOCK_DGRAM : SOCK_STREAM, udp ? IPPROTO_UDP : IPPROTO_TCP)) == -1) {
		syslog(LOG_NOTICE, "socketwrite %s: cannot create socket", name.c_str());
		return(false);
	}
	while(socket_connect(socketHandle, socketHostIP, ipPort.get_port(), socketHostScope.c_str()) == -1 && !is_terminating()) {
		syslog(LOG_NOTICE, "socketwrite %s: failed to connect to server [%s%s%s] error:[%s] - trying again", name.c_str(), socketHostIP.getString().c_str(), socketHostScope.empty() ? "" : "%", socketHostScope.c_str(), strerror(errno));
		sleep(1);
	}
	return(true);
}

bool SocketSimpleBufferWrite::socketClose() {
	if(socketHandle) {
		close(socketHandle);
		socketHandle = 0;
	}
	return(true);
}

bool SocketSimpleBufferWrite::socketWrite(void *data, u_int32_t dataLength) {
	if(!socketHandle) {
		socketConnect();
	}
	size_t dataLengthWrited = 0;
	while(dataLengthWrited < dataLength && !is_terminating()) {
		ssize_t _dataLengthWrited = send(socketHandle, (u_char*)data + dataLengthWrited, dataLength - dataLengthWrited, 0);
		if(_dataLengthWrited == -1) {
			socketClose();
			socketConnect();
		} else {
			dataLengthWrited += _dataLengthWrited;
		}
	}
	return(true);
}

void SocketSimpleBufferWrite::flushData() {
	SimpleBuffer *simpleBuffer = NULL;
	lock_data();
	while(data.size()) {
		simpleBuffer = data.front();
		data.pop();
		delete simpleBuffer;
	}
	unlock_data();
}


TrafficDumper::sDumperDef::~sDumperDef() {
	for(map<sDumperKeyByDlt, PcapDumper*>::iterator iter = dumpers_by_dlt.begin(); iter != dumpers_by_dlt.end(); iter++) {
		iter->second->close();
		delete iter->second;
	}
	for(map<sDumperKeyByInterface, PcapDumper*>::iterator iter = dumpers_by_interface.begin(); iter != dumpers_by_interface.end(); iter++) {
		iter->second->close();
		delete iter->second;
	}
}

TrafficDumper::TrafficDumper(const char *path, eBy by, bool force_flush)
 : default_dumper("traffic") {
	if(path && path[0]) {
		this->default_path = path;
	} else {
		this->default_path = string(getSpoolDir(tsf_main, 0)) + "/traffic_dumper";
	}
	default_dumper.path = this->default_path;
	default_dumper.by = by;
	default_dumper_is_defined = false;
	this->force_flush = force_flush;
	this->is_enabled = false;
	this->_sync = 0;
}

TrafficDumper::~TrafficDumper() {
	for(map<string, sDumperDef*>::iterator iter = dumpers.begin(); iter != dumpers.end(); iter++) {
		delete iter->second;
	}
}

void TrafficDumper::dump(pcap_pkthdr* header, u_char* packet, int dlt, const char *interfaceName, u_int16_t header_ip_offset) {
	if(!is_enabled || !header || !packet) {
		return;
	}
	if(header_ip_offset == 0 || header_ip_offset == 0xFFFF || header_ip_offset >= header->caplen) {
		u_int16_t protocol = 0;
		u_int16_t vlan = VLAN_UNSET;
		if(!parseEtherHeader(dlt, packet, header->caplen, NULL, NULL, header_ip_offset, protocol, vlan)) {
			return;
		}
		if(protocol != ETHERTYPE_IP
		   && protocol != ETHERTYPE_IPV6
		   ) {
			return;
		}
		if(header_ip_offset == 0xFFFF || header_ip_offset >= header->caplen) {
			return;
		}
	}
	unsigned cur_ip_offset = header_ip_offset;
	unsigned ip_rem = header->caplen - cur_ip_offset;
	if(ip_rem < sizeof(iphdr2)) {
		return;
	}
	iphdr2 *header_ip_encaps = (iphdr2*)(packet + cur_ip_offset);
	if(!header_ip_encaps->version_is_ok() ||
	   (header_ip_encaps->version == 6 && ip_rem < sizeof(ip6hdr2))) {
		return;
	}
	iphdr2 *header_ip = header_ip_encaps;
	bool is_frag = false;
	bool frag_offset = false;
	while(true) {
		u_int16_t frag_data = header_ip->get_frag_data(ip_rem);
		if(header_ip->is_more_frag(frag_data)) {
			is_frag = true;
		}
		if(header_ip->get_frag_offset(frag_data) > 0) {
			is_frag = true;
			frag_offset = true;
		}
		int next_header_ip_offset = findNextHeaderIp(header_ip, cur_ip_offset,
							     packet, header->caplen);
		if(next_header_ip_offset <= 0 ||
		   (unsigned)next_header_ip_offset > ip_rem ||
		   ip_rem - (unsigned)next_header_ip_offset < sizeof(iphdr2)) {
			break;
		}
		unsigned next_ip_offset = cur_ip_offset + (unsigned)next_header_ip_offset;
		unsigned next_ip_rem = header->caplen - next_ip_offset;
		iphdr2 *next_header_ip = (iphdr2*)(packet + next_ip_offset);
		if(!next_header_ip->version_is_ok() ||
		   (next_header_ip->version == 6 && next_ip_rem < sizeof(ip6hdr2))) {
			break;
		}
		header_ip = next_header_ip;
		cur_ip_offset = next_ip_offset;
		ip_rem = next_ip_rem;
	}
	vmIP saddr = header_ip->get_saddr();
	vmIP daddr = header_ip->get_daddr();
	vmIP saddr_encaps;
	vmIP daddr_encaps;
	if(header_ip_encaps != header_ip) {
		saddr_encaps = header_ip_encaps->get_saddr();
		daddr_encaps = header_ip_encaps->get_daddr();
	}
	vmPort sport, dport;
	bool has_ports = false;
	u_int8_t ip_protocol = header_ip->get_protocol(ip_rem);
	if((ip_protocol == IPPROTO_TCP || ip_protocol == IPPROTO_UDP) &&
	   (!is_frag || !frag_offset)) {
		u_int16_t ip_hdr_size = header_ip->get_hdr_size(NULL, ip_rem);
		if(ip_hdr_size != (u_int16_t)-1 &&
		   ip_rem >= (u_int32_t)ip_hdr_size + 4u) {
			if(ip_protocol == IPPROTO_UDP) {
				udphdr2 *header_udp = (udphdr2*)((char*)header_ip + ip_hdr_size);
				sport = header_udp->get_source();
				dport = header_udp->get_dest();
			} else {
				tcphdr2 *header_tcp = (tcphdr2*)((char*)header_ip + ip_hdr_size);
				sport = header_tcp->get_source();
				dport = header_tcp->get_dest();
			}
			has_ports = true;
		}
	}
	this->lock();
	if(default_dumper_is_defined &&
	   default_dumper.enabled && !default_dumper.malformed &&
	   (!default_dumper.hasFilter() || passFilter(&default_dumper, saddr, daddr, saddr_encaps, daddr_encaps, sport, dport, is_frag, has_ports))) {
		dump(&default_dumper, header, packet, dlt, interfaceName);
	}
	for(map<string, sDumperDef*>::iterator iter = dumpers.begin(); iter != dumpers.end(); iter++) {
		sDumperDef *dumper = iter->second;
		if(!dumper->enabled || dumper->malformed) {
			continue;
		}
		if(dumper->hasFilter()) {
			if(!passFilter(dumper, saddr, daddr, saddr_encaps, daddr_encaps, sport, dport, is_frag, has_ports)) {
				continue;
			}
		}
		dump(dumper, header, packet, dlt, interfaceName);
	}
	this->unlock();
}

void TrafficDumper::dumpMalformed(pcap_pkthdr* header, u_char* packet, int dlt, const char *interfaceName, eMalformedSource source) {
	if(!is_enabled) {
		return;
	}
	this->lock();
	if(default_dumper_is_defined &&
	   default_dumper.enabled && default_dumper.malformed) {
		dump(&default_dumper, header, packet, dlt, interfaceName, source);
	}
	for(map<string, sDumperDef*>::iterator iter = dumpers.begin(); iter != dumpers.end(); iter++) {
		sDumperDef *dumper = iter->second;
		if(!dumper->enabled || !dumper->malformed) {
			continue;
		}
		dump(dumper, header, packet, dlt, interfaceName, source);
	}
	this->unlock();
}

TrafficDumper::sDumperDef *TrafficDumper::addDumper(const char *prefix) {
	this->lock();
	sDumperDef *dumper = new FILE_LINE(0) sDumperDef(prefix);
	dumpers[prefix] = dumper;
	this->unlock();
	return(dumper);
}

bool TrafficDumper::removeDumper(const char *prefix) {
	this->lock();
	map<string, sDumperDef*>::iterator iter = dumpers.find(prefix);
	if(iter == dumpers.end()) {
		this->unlock();
		return(false);
	}
	iter->second->enabled = false;
	updateIsEnabled();
	delete iter->second;
	dumpers.erase(iter);
	this->unlock();
	return(true);
}

TrafficDumper::sDumperDef *TrafficDumper::getDumper(const char *prefix) {
	this->lock();
	sDumperDef *dumper = findDumper(prefix);
	this->unlock();
	return(dumper);
}

bool TrafficDumper::addFilterSrcIP(const char *ip_str, const char *prefix, unsigned net_to_ip_bits_limit) {
	this->lock();
	sDumperDef *dumper = findDumper(prefix);
	bool rslt = false;
	if(dumper && !dumper->malformed) {
		rslt = _addFilterIP(ip_str, &dumper->src_ips, &dumper->src_nets, net_to_ip_bits_limit);
	}
	this->unlock();
	return(rslt);
}

bool TrafficDumper::addFilterDstIP(const char *ip_str, const char *prefix, unsigned net_to_ip_bits_limit) {
	this->lock();
	sDumperDef *dumper = findDumper(prefix);
	bool rslt = false;
	if(dumper && !dumper->malformed) {
		rslt = _addFilterIP(ip_str, &dumper->dst_ips, &dumper->dst_nets, net_to_ip_bits_limit);
	}
	this->unlock();
	return(rslt);
}

bool TrafficDumper::addFilterIP(const char *ip_str, const char *prefix, unsigned net_to_ip_bits_limit) {
	this->lock();
	sDumperDef *dumper = findDumper(prefix);
	bool rslt = false;
	if(dumper && !dumper->malformed) {
		rslt = _addFilterIP(ip_str, &dumper->ips, &dumper->nets, net_to_ip_bits_limit);
	}
	this->unlock();
	return(rslt);
}

bool TrafficDumper::addFilterSrcPort(const char *port_str, const char *prefix) {
	this->lock();
	sDumperDef *dumper = findDumper(prefix);
	bool rslt = false;
	if(dumper && !dumper->malformed) {
		rslt = _addFilterPort(port_str, &dumper->src_ports);
	}
	this->unlock();
	return(rslt);
}

bool TrafficDumper::addFilterDstPort(const char *port_str, const char *prefix) {
	this->lock();
	sDumperDef *dumper = findDumper(prefix);
	bool rslt = false;
	if(dumper && !dumper->malformed) {
		rslt = _addFilterPort(port_str, &dumper->dst_ports);
	}
	this->unlock();
	return(rslt);
}

bool TrafficDumper::addFilterPort(const char *port_str, const char *prefix) {
	this->lock();
	sDumperDef *dumper = findDumper(prefix);
	bool rslt = false;
	if(dumper && !dumper->malformed) {
		rslt = _addFilterPort(port_str, &dumper->ports);
	}
	this->unlock();
	return(rslt);
}

void TrafficDumper::setFilterFragmented(bool frag, const char *prefix) {
	this->lock();
	sDumperDef *dumper = findDumper(prefix);
	if(dumper && !dumper->malformed) {
		dumper->only_fragmented = frag;
	}
	this->unlock();
}

void TrafficDumper::setDumperPath(const char *path, const char *prefix) {
	this->lock();
	sDumperDef *dumper = findDumper(prefix);
	if(dumper) {
		dumper->path = path;
	}
	this->unlock();
}

bool TrafficDumper::setRotateInterval(u_int32_t interval, const char *prefix) {
	this->lock();
	sDumperDef *dumper = findDumper(prefix);
	bool rslt = false;
	if(dumper) {
		dumper->rotate_interval = interval;
		rslt = true;
	}
	this->unlock();
	return(rslt);
}

void TrafficDumper::enableDumper(const char *prefix) {
	this->lock();
	sDumperDef *dumper = findDumper(prefix);
	if(dumper) {
		if(dumper->path.empty()) {
			dumper->path = default_path;
		}
		dumper->time = getTimeS_rdtsc();
		dumper->enabled = true;
		updateIsEnabled();
	}
	this->unlock();
}

void TrafficDumper::disableDumper(const char *prefix) {
	this->lock();
	sDumperDef *dumper = findDumper(prefix);
	if(dumper) {
		dumper->enabled = false;
		updateIsEnabled();
	}
	this->unlock();
}

void TrafficDumper::clearFilter(const char *prefix) {
	this->lock();
	sDumperDef *dumper = findDumper(prefix);
	if(dumper) {
		dumper->clearFilter();
	}
	this->unlock();
}

void TrafficDumper::clearFilterIPs(const char *prefix) {
	this->lock();
	sDumperDef *dumper = findDumper(prefix);
	if(dumper) {
		dumper->src_ips.clear();
		dumper->dst_ips.clear();
		dumper->ips.clear();
	}
	this->unlock();
}

void TrafficDumper::clearFilterNets(const char *prefix) {
	this->lock();
	sDumperDef *dumper = findDumper(prefix);
	if(dumper) {
		dumper->src_nets.clear();
		dumper->dst_nets.clear();
		dumper->nets.clear();
	}
	this->unlock();
}

void TrafficDumper::clearFilterPorts(const char *prefix) {
	this->lock();
	sDumperDef *dumper = findDumper(prefix);
	if(dumper) {
		dumper->src_ports.clear();
		dumper->dst_ports.clear();
		dumper->ports.clear();
	}
	this->unlock();
}

void TrafficDumper::setByDlt(const char *prefix) {
	this->lock();
	sDumperDef *dumper = findDumper(prefix);
	if(dumper) {
		dumper->by = _byDlt;
	}
	this->unlock();
}

void TrafficDumper::setByInterface(const char *prefix) {
	this->lock();
	sDumperDef *dumper = findDumper(prefix);
	if(dumper) {
		dumper->by = _byInterface;
	}
	this->unlock();
}

TrafficDumper::eBy TrafficDumper::getBy(const char *prefix) {
	this->lock();
	sDumperDef *dumper = findDumper(prefix);
	eBy rslt = dumper ? dumper->by : _byDlt;
	this->unlock();
	return(rslt);
}

bool TrafficDumper::setMalformed(bool malformed, const char *prefix) {
	this->lock();
	sDumperDef *dumper = findDumper(prefix);
	bool rslt = false;
	if(dumper && !dumper->hasFilter()) {
		dumper->malformed = malformed;
		rslt = true;
	}
	this->unlock();
	return(rslt);
}

string TrafficDumper::printDumpers() {
	ostringstream out;
	out << "default_path: " << default_path << endl;
	out << "force_flush: " << (force_flush ? "yes" : "no") << endl;
	this->lock();
	if(default_dumper_is_defined) {
		out << "--- default dumper (prefix: " << default_dumper.prefix << ") ---" << endl;
		printDumper(out, &default_dumper, "  ");
	}
	if(!dumpers.empty()) {
		int i = 1;
		for(map<string, sDumperDef*>::iterator iter = dumpers.begin(); iter != dumpers.end(); iter++) {
			out << "--- dumper " << i << " (prefix: " << iter->first << ") ---" << endl;
			printDumper(out, iter->second, "  ");
			++i;
		}
	}
	this->unlock();
	return(out.str());
}

void TrafficDumper::dump(sDumperDef *dumper, pcap_pkthdr *header, u_char *packet, int dlt, const char *interfaceName, eMalformedSource source) {
	if(dumper->rotate_interval > 0) {
		u_int32_t now_s = getTimeS_rdtsc();
		if(now_s >= dumper->time + dumper->rotate_interval) {
			for(map<sDumperKeyByDlt, PcapDumper*>::iterator it = dumper->dumpers_by_dlt.begin(); it != dumper->dumpers_by_dlt.end(); it++) {
				it->second->close();
				delete it->second;
			}
			dumper->dumpers_by_dlt.clear();
			for(map<sDumperKeyByInterface, PcapDumper*>::iterator it = dumper->dumpers_by_interface.begin(); it != dumper->dumpers_by_interface.end(); it++) {
				it->second->close();
				delete it->second;
			}
			dumper->dumpers_by_interface.clear();
			dumper->time = now_s;
		}
	}
	PcapDumper *pcap_dumper = NULL;
	if(dumper->by == _byDlt) {
		sDumperKeyByDlt key(source, dlt);
		map<sDumperKeyByDlt, PcapDumper*>::iterator iter = dumper->dumpers_by_dlt.find(key);
		if(iter != dumper->dumpers_by_dlt.end()) {
			pcap_dumper = iter->second;
		}
	} else {
		if(!strncmp(interfaceName, "interface", 9)) {
			interfaceName += 9;
		}
		while(*interfaceName == ' ') {
			++interfaceName;
		}
		sDumperKeyByInterface key(source, interfaceName);
		map<sDumperKeyByInterface, PcapDumper*>::iterator iter = dumper->dumpers_by_interface.find(key);
		if(iter != dumper->dumpers_by_interface.end()) {
			pcap_dumper = iter->second;
		}
	}
	if(!pcap_dumper) {
		string source_token = source != _msNone ? string("_") + malformedSourceName(source) : "";
		char time_buf[20];
		time_t t = dumper->time;
		struct tm tm_val;
		::localtime_r(&t, &tm_val);
		strftime(time_buf, sizeof(time_buf), "%Y-%m-%dT%T", &tm_val);
		string dumpFileName = dumper->path + "/" + dumper->prefix + "_" +
				      (dumper->by == _byDlt ?
					"dlt_" + intToString(dlt) :
					"iface_" + find_and_replace(find_and_replace(interfaceName, " ", "").c_str(), "/", "|")) +
				      source_token +
				      "_" + time_buf + ".pcap";
		pcap_dumper = new FILE_LINE(0) PcapDumper(PcapDumper::na, NULL);
		pcap_dumper->setEnableAsyncWrite(false);
		pcap_dumper->setTypeCompress(FileZipHandler::compress_na);
		if(pcap_dumper->open(tsf_na, dumpFileName.c_str(), dlt)) {
			if(dumper->by == _byDlt) {
				sDumperKeyByDlt key(source, dlt);
				dumper->dumpers_by_dlt[key] = pcap_dumper;
			} else {
				sDumperKeyByInterface key(source, interfaceName);
				dumper->dumpers_by_interface[key] = pcap_dumper;
			}
		} else {
			delete pcap_dumper;
			pcap_dumper = NULL;
		}
	}
	if(pcap_dumper) {
		pcap_dumper->dump(header, packet, dlt, true);
		if(force_flush || source != _msNone) {
			pcap_dumper->flush();
		}
	}
}

bool TrafficDumper::_addFilterIP(const char *ip_str, set<vmIP> *ips, vector<vmIPmask> *nets, unsigned net_to_ip_bits_limit) {
	vector<string> items = split(ip_str, split(",|;", '|'), true);
	bool ok = true;
	bool any = false;
	for(size_t i = 0; i < items.size(); i++) {
		if(items[i].empty()) {
			continue;
		}
		any = true;
		vmIPmask net;
		if(net.setFromString(items[i].c_str())) {
			if(net.mask >= net.ip.bits() && items[i].find('/') == string::npos) {
				for(int m = 8; m <= net.ip.bits() - 8; m += 8) {
					if(net.ip == net.ip.network(m)) {
						net.mask = m;
						break;
					}
				}
			}
			if(net.mask >= net.ip.bits()) {
				ips->insert(net.ip);
			} else if(net_to_ip_bits_limit > 0 &&
				  (unsigned)(net.ip.bits() - net.mask) <= net_to_ip_bits_limit) {
				vmIP from = net.network();
				vmIP to = net.broadcast();
				for(vmIP ip = from; ip <= to; ip._inc()) {
					ips->insert(ip);
				}
			} else {
				nets->push_back(net);
			}
		} else {
			ok = false;
		}
	}
	return(ok && any);
}

bool TrafficDumper::_addFilterPort(const char *port_str, set<vmPort> *ports) {
	vector<string> items = split(port_str, split(",|;", '|'), true);
	bool ok = true;
	bool any = false;
	for(size_t i = 0; i < items.size(); i++) {
		if(items[i].empty()) {
			continue;
		}
		any = true;
		size_t dash = items[i].find('-');
		if(dash != string::npos) {
			string s_from = trim_str(items[i].substr(0, dash));
			string s_to = trim_str(items[i].substr(dash + 1));
			if(s_from.empty() || !isdigit(s_from[0]) || s_to.empty() || !isdigit(s_to[0])) {
				ok = false;
			} else {
				int from = atoi(s_from.c_str());
				int to = atoi(s_to.c_str());
				if(from >= 0 && to >= from && to <= 65535) {
					for(int p = from; p <= to; p++) {
						ports->insert(vmPort(p));
					}
				} else {
					ok = false;
				}
			}
		} else {
			if(!isdigit(items[i][0])) {
				ok = false;
			} else {
				int p = atoi(items[i].c_str());
				if(p >= 0 && p <= 65535) {
					ports->insert(vmPort(p));
				} else {
					ok = false;
				}
			}
		}
	}
	return(ok && any);
}

TrafficDumper::sDumperDef *TrafficDumper::findDumper(const char *prefix) {
	if(!prefix) {
		return(&default_dumper);
	}
	map<string, sDumperDef*>::iterator iter = dumpers.find(prefix);
	if(iter != dumpers.end()) {
		return(iter->second);
	}
	return(NULL);
}

bool TrafficDumper::passFilter(sDumperDef *dumper, vmIP saddr, vmIP daddr, vmIP saddr_encaps, vmIP daddr_encaps, vmPort sport, vmPort dport, bool is_fragmented, bool has_ports) {
	if(dumper->only_fragmented && !is_fragmented) {
		return(false);
	}
	bool has_ip_filter = !dumper->src_ips.empty() || !dumper->src_nets.empty() ||
			     !dumper->dst_ips.empty() || !dumper->dst_nets.empty() ||
			     !dumper->ips.empty() || !dumper->nets.empty();
	if(has_ip_filter) {
		bool ip_match = false;
		if(!dumper->src_ips.empty() || !dumper->src_nets.empty()) {
			if(matchSrcIP(dumper, saddr) ||
			   (saddr_encaps.isSet() && matchSrcIP(dumper, saddr_encaps))) {
				ip_match = true;
			}
		}
		if(!ip_match && (!dumper->dst_ips.empty() || !dumper->dst_nets.empty())) {
			if(matchDstIP(dumper, daddr) ||
			   (daddr_encaps.isSet() && matchDstIP(dumper, daddr_encaps))) {
				ip_match = true;
			}
		}
		if(!ip_match && (!dumper->ips.empty() || !dumper->nets.empty())) {
			if(matchIP(dumper, saddr) || 
			   matchIP(dumper, daddr) ||
			   (saddr_encaps.isSet() && matchIP(dumper, saddr_encaps)) ||
			   (daddr_encaps.isSet() && matchIP(dumper, daddr_encaps))) {
				ip_match = true;
			}
		}
		if(!ip_match) {
			return(false);
		}
	}
	bool has_port_filter = !dumper->src_ports.empty() || !dumper->dst_ports.empty() || !dumper->ports.empty();
	if(has_port_filter) {
		if(!has_ports) {
			return(false);
		}
		bool port_match = false;
		if(!dumper->src_ports.empty()) {
			if(dumper->src_ports.find(sport) != dumper->src_ports.end()) {
				port_match = true;
			}
		}
		if(!port_match && !dumper->dst_ports.empty()) {
			if(dumper->dst_ports.find(dport) != dumper->dst_ports.end()) {
				port_match = true;
			}
		}
		if(!port_match && !dumper->ports.empty()) {
			if(dumper->ports.find(sport) != dumper->ports.end() ||
			   dumper->ports.find(dport) != dumper->ports.end()) {
				port_match = true;
			}
		}
		if(!port_match) {
			return(false);
		}
	}
	return(true);
}

void TrafficDumper::printDumper(ostringstream &out, TrafficDumper::sDumperDef *dumper, const char *indent) {
	out << indent << "enabled: " << (dumper->enabled ? "yes" : "no") << endl;
	out << indent << "path: " << (dumper->path.empty() ? "(default)" : dumper->path) << endl;
	out << indent << "by: " << (dumper->by == TrafficDumper::_byDlt ? "dlt" : "interface") << endl;
	out << indent << "rotate_interval: ";
	if(dumper->rotate_interval) {
		out << dumper->rotate_interval << "s";
	} else {
		out << "(off)";
	}
	out << endl;
	out << indent << "malformed: " << (dumper->malformed ? "yes" : "no") << endl;
	if(dumper->malformed) {
		return;
	}
	out << indent << "fragmented_only: " << (dumper->only_fragmented ? "yes" : "no") << endl;
	out << indent << "src_ips: ";
	if(dumper->src_ips.empty()) {
		out << "(none)";
	} else {
		bool first = true;
		for(set<vmIP>::iterator iter = dumper->src_ips.begin(); iter != dumper->src_ips.end(); ++iter) {
			if(!first) out << ", ";
			out << iter->getString();
			first = false;
		}
	}
	out << endl;
	out << indent << "src_nets: ";
	if(dumper->src_nets.empty()) {
		out << "(none)";
	} else {
		bool first = true;
		for(size_t i = 0; i < dumper->src_nets.size(); i++) {
			if(!first) out << ", ";
			out << dumper->src_nets[i].getString();
			first = false;
		}
	}
	out << endl;
	out << indent << "dst_ips: ";
	if(dumper->dst_ips.empty()) {
		out << "(none)";
	} else {
		bool first = true;
		for(set<vmIP>::iterator iter = dumper->dst_ips.begin(); iter != dumper->dst_ips.end(); ++iter) {
			if(!first) out << ", ";
			out << iter->getString();
			first = false;
		}
	}
	out << endl;
	out << indent << "dst_nets: ";
	if(dumper->dst_nets.empty()) {
		out << "(none)";
	} else {
		bool first = true;
		for(size_t i = 0; i < dumper->dst_nets.size(); i++) {
			if(!first) out << ", ";
			out << dumper->dst_nets[i].getString();
			first = false;
		}
	}
	out << endl;
	out << indent << "ips: ";
	if(dumper->ips.empty()) {
		out << "(none)";
	} else {
		bool first = true;
		for(set<vmIP>::iterator iter = dumper->ips.begin(); iter != dumper->ips.end(); ++iter) {
			if(!first) out << ", ";
			out << iter->getString();
			first = false;
		}
	}
	out << endl;
	out << indent << "nets: ";
	if(dumper->nets.empty()) {
		out << "(none)";
	} else {
		bool first = true;
		for(size_t i = 0; i < dumper->nets.size(); i++) {
			if(!first) out << ", ";
			out << dumper->nets[i].getString();
			first = false;
		}
	}
	out << endl;
	out << indent << "src_ports: ";
	if(dumper->src_ports.empty()) {
		out << "(none)";
	} else {
		bool first = true;
		for(set<vmPort>::iterator iter = dumper->src_ports.begin(); iter != dumper->src_ports.end(); ++iter) {
			if(!first) out << ", ";
			out << iter->getString();
			first = false;
		}
	}
	out << endl;
	out << indent << "dst_ports: ";
	if(dumper->dst_ports.empty()) {
		out << "(none)";
	} else {
		bool first = true;
		for(set<vmPort>::iterator iter = dumper->dst_ports.begin(); iter != dumper->dst_ports.end(); ++iter) {
			if(!first) out << ", ";
			out << iter->getString();
			first = false;
		}
	}
	out << endl;
	out << indent << "ports: ";
	if(dumper->ports.empty()) {
		out << "(none)";
	} else {
		bool first = true;
		for(set<vmPort>::iterator iter = dumper->ports.begin(); iter != dumper->ports.end(); ++iter) {
			if(!first) out << ", ";
			out << iter->getString();
			first = false;
		}
	}
	out << endl;
}

void TrafficDumper::updateIsEnabled() {
	if(default_dumper.enabled) {
		is_enabled = true;
		return;
	}
	for(map<string, sDumperDef*>::iterator iter = dumpers.begin(); iter != dumpers.end(); iter++) {
		if(iter->second->enabled) {
			is_enabled = true;
			return;
		}
	}
	is_enabled = false;
}

const char *TrafficDumper::malformedSourceName(eMalformedSource s) {
	switch(s) {
	case _msBadFragHeader: return("bad_frag_header");
	case _msBadFragHeaderEncaps: return("bad_frag_header_encaps");
	case _msBadFragHeaderPq: return("bad_frag_header_pq");
	case _msBadFragHeaderEncapsPq: return("bad_frag_header_encaps_pq");
	case _msBadIpVersion: return("bad_ip_version");
	case _msBadIpLength: return("bad_ip_length");
	case _msCaplenGtLen: return("caplen_gt_len");
	case _msDataOffset: return("data_offset");
	default: return("unknown");
	}
}


volatile int _tz_sync;
map<unsigned int, sLocalTimeHourCache*> timeCacheMap;
volatile int timeCacheMap_sync;

void termTimeCacheForThread() {
	unsigned int tid = get_unix_tid();
	__SYNC_LOCK(timeCacheMap_sync);
	map<unsigned int, sLocalTimeHourCache*>::iterator iter = timeCacheMap.find(tid);
	if(iter != timeCacheMap.end()) {
		delete iter->second;
		timeCacheMap.erase(iter);
	}
	__SYNC_UNLOCK(timeCacheMap_sync);
}

string getGuiTimezone(SqlDb *sqlDb) {
	bool _createSqlObject = false;
	if(!sqlDb) {
		sqlDb = createSqlObject();
		_createSqlObject = true;
	}
	string gui_timezone;
	if(sqlDb->existsTable("system") && sqlDb->existsColumn("system", "content")) {
		sqlDb->select("system", "content", "type", "gui_timezone");
		SqlDb_row row = sqlDb->fetchRow();
		if(row) {
			gui_timezone = row["content"];
		}
	}
	if(_createSqlObject) {
		delete sqlDb;
	}
	return(gui_timezone);
}

u_int32_t octal_decimal(u_int32_t n) {
	u_int32_t decimal = 0, 
		  i = 0, 
		  rem;
	while(n != 0) {
		rem = n % 10;
		n /= 10;
		decimal += rem * pow(8, i);
		++i;
	}
	return decimal;
}

bool vm_pexec(const char *cmdLine, SimpleBuffer *out, SimpleBuffer *err, int *exitCode, 
	      unsigned timeout_sec, unsigned timout_select_msec, unsigned usleep_msec,
	      bool closeAllFdAfterFork, bool needStdin,
	      exec_callback_fce exec_callback, void *exec_callback_data) {
	if(exitCode) {
		*exitCode = -1;
	}
	std::vector<std::string> parseCmdLine = parse_cmd_line(cmdLine);
	if(parseCmdLine.empty()) {
		syslog(LOG_ERR, "vm_pexec: empty command line");
		return(false);
	}
	std::vector<char*> exec_args(parseCmdLine.size() + 1);
	for(unsigned i = 0; i < parseCmdLine.size(); i++) {
		exec_args[i] = (char*)parseCmdLine[i].c_str();
	}
	exec_args[parseCmdLine.size()] = NULL;
	int pipe_stdin[2];
	int pipe_stdout[2];
	int pipe_stderr[2];
	int *pipes[] = { needStdin ? pipe_stdin : NULL, pipe_stdout, pipe_stderr };
	for(unsigned j = 0; j < sizeof(pipes) / sizeof(pipes[0]); j++) {
		if(pipes[j] && pipe2(pipes[j], O_CLOEXEC)) {
			syslog(LOG_ERR, "vm_pexec: failed create pipe: %s", strerror(errno));
			while(j > 0) {
				--j;
				if(pipes[j]) {
					close(pipes[j][0]);
					close(pipes[j][1]);
				}
			}
			return(false);
		}
	}
	extern unsigned getChildPidExitSeq();
	unsigned child_pid_exit_seq = getChildPidExitSeq();
	int fork_rslt = closeAllFdAfterFork ? fork() : vfork();
	if(fork_rslt == 0) {
		int child_fd[3] = { needStdin ? pipe_stdin[0] : -1, pipe_stdout[1], pipe_stderr[1] };
		if(needStdin) {
			close(pipe_stdin[1]);
		}
		close(pipe_stdout[0]);
		close(pipe_stderr[0]);
		for(unsigned j = 0; j < sizeof(child_fd) / sizeof(child_fd[0]); j++) {
			if(child_fd[j] >= 0 && child_fd[j] < 3 && child_fd[j] != (int)j) {
				int fd_above_std = fcntl(child_fd[j], F_DUPFD, 3);
				if(fd_above_std >= 0) {
					close(child_fd[j]);
					child_fd[j] = fd_above_std;
				}
			}
		}
		for(unsigned j = 0; j < sizeof(child_fd) / sizeof(child_fd[0]); j++) {
			if(child_fd[j] < 0) {
				continue;
			}
			if(child_fd[j] != (int)j) {
				dup2(child_fd[j], j);
				close(child_fd[j]);
			} else {
				fcntl(j, F_SETFD, fcntl(j, F_GETFD) & ~FD_CLOEXEC);
			}
		}
		if(closeAllFdAfterFork) {
			close_all_fd();
		}
		if(execvp(exec_args[0], &exec_args[0]) == -1) {
			char errmessage[1000];
			snprintf(errmessage, sizeof(errmessage), "exec failed: %s: command not found", exec_args[0]);
			write(2, errmessage, strlen(errmessage));
			kill(getpid(), SIGKILL);
		}
	} else if(fork_rslt > 0) {
		u_int64_t start_time = getTimeMS();
		SimpleBuffer bufferStdout;
		SimpleBuffer bufferStderr;
		if(needStdin) {
			close(pipe_stdin[0]);
		}
		close(pipe_stdout[1]);
		close(pipe_stderr[1]);
		bool breakAfterNextRead = false;
		while(true) {
			pollfd fds[3];
			memset(fds, 0 , sizeof(fds));
			fds[0].fd = pipe_stdout[0];
			fds[0].events = POLLIN;
			fds[1].fd = pipe_stderr[0];
			fds[1].events = POLLIN;
			int rsltPool = poll(fds, 2, timout_select_msec);
			if(rsltPool < 0 && errno != EINTR) {
				break;
			}
			char buffer[1024];
			unsigned readStdoutLength = 0;
			unsigned readStderrLength = 0;
			if(rsltPool > 0) {
				if(fds[0].revents) {
					if((readStdoutLength = read(pipe_stdout[0], buffer, sizeof(buffer))) > 0) {
						bufferStdout.add(buffer, readStdoutLength);
						if(readStdoutLength) {
							//cout << readStdoutLength << " " << string(buffer, readStdoutLength) << endl;
							if(exec_callback) {
								exec_callback(&bufferStdout, string(buffer, readStdoutLength), pipe_stdin[1], exec_callback_data);
							}
						}
					}
				}
				if(fds[1].revents) {
					if((readStderrLength = read(pipe_stderr[0], buffer, sizeof(buffer))) > 0) {
						bufferStderr.add(buffer, readStderrLength);
					}
				}
			}
			if(breakAfterNextRead) {
				break;
			}
			if(readStderrLength) {
				if(bufferStderr.size() && reg_match((char*)bufferStderr, "^exec failed", __FILE__, __LINE__)) {
					break;
				}
			} else if(!readStdoutLength) {
				bool isChildPidExit(unsigned pid, unsigned seq);
				int getChildPidExitCode(unsigned pid, unsigned seq);
				int child_status;
				bool child_exit = true;
				if(waitpid(fork_rslt, &child_status, WNOHANG) == fork_rslt) {
					if(exitCode) {
						*exitCode = WIFEXITED(child_status) ? WEXITSTATUS(child_status) : -1;
					}
				} else if(isChildPidExit(fork_rslt, child_pid_exit_seq)) {
					if(exitCode) {
						*exitCode = getChildPidExitCode(fork_rslt, child_pid_exit_seq);
					}
				} else {
					child_exit = false;
				}
				if(child_exit) {
					if(exec_callback) {
						breakAfterNextRead = true;
					} else {
						break;
					}
				} else {
					USLEEP(usleep_msec * 1000);
				}
			}
			if(timeout_sec && (getTimeMS() - start_time) > timeout_sec * 1000) {
				kill(fork_rslt, 9);
				waitpid(fork_rslt, NULL, 0);
				break;
			}
		}
		if(needStdin) {
			close(pipe_stdin[1]);
		}
		close(pipe_stdout[0]);
		close(pipe_stderr[0]);
		int child_status_end;
		if(waitpid(fork_rslt, &child_status_end, WNOHANG) == fork_rslt &&
		   exitCode && *exitCode == -1) {
			*exitCode = WIFEXITED(child_status_end) ? WEXITSTATUS(child_status_end) : -1;
		}
		if(out) {
			if(reg_match((char*)bufferStdout, "PID([0-9]+)\n", __FILE__, __LINE__)) {
				char *pointerToPidSeparator = strchr((char*)bufferStdout, '\n');
				out->clear();
				out->add(pointerToPidSeparator + 1, bufferStdout.size() - ((u_char*)pointerToPidSeparator - bufferStdout.data() + 1));
			} else {
				*out = bufferStdout;
			}
		}
		if(err) {
			*err = bufferStderr;
		}
		return(!(bufferStderr.size() && reg_match((char*)bufferStderr, "^exec failed", __FILE__, __LINE__)));
	} else {
		return(false);
	}
	return(true);
}

std::vector<std::string> parse_cmd_line(const char *cmdLine) {
	const char *cmdLinePointer = cmdLine;
	string param;
	bool param_set = false;
	char paramBracket = 0;
	std::vector<std::string> parse;
	while(*cmdLinePointer) {
		if(paramBracket && *cmdLinePointer == paramBracket) {
			if(paramBracket == '\'' && !strncmp(cmdLinePointer, "'\\''", 4)) {
				param += '\'';
				cmdLinePointer += 4;
			} else {
				paramBracket = 0;
				++cmdLinePointer;
			}
		} else if(*cmdLinePointer == ' ' && !paramBracket) {
			if(param_set) {
				parse.push_back(param);
			}
			param = "";
			param_set = false;
			paramBracket = 0;
			++cmdLinePointer;
			while(*cmdLinePointer == ' ') {
				++cmdLinePointer;
			}
		} else {
			param_set = true;
			if(!paramBracket && (*cmdLinePointer == '\'' || *cmdLinePointer == '"')) {
				paramBracket = *cmdLinePointer;
			} else {
				char appString[2];
				appString[0] = *cmdLinePointer;
				appString[1] = 0;
				param.append(appString);
			}
			++cmdLinePointer;
		}
	}
	if(param_set) {
		parse.push_back(param);
	}
	return(parse);
}

u_int64_t getTotalMemory() {
	#ifndef FREEBSD
	struct sysinfo sysInfo;
	sysinfo(&sysInfo);
	return((u_int64_t)sysInfo.totalram * (sysInfo.mem_unit ? sysInfo.mem_unit : 1));
	#else
	int mib[2];
	mib[0] = CTL_HW;
	mib[1] = HW_REALMEM;
	unsigned long rslt;
	size_t rslt_len = sizeof(rslt);
	sysctl(mib, 2, &rslt, &rslt_len, NULL, 0);
	return(rslt);
	#endif
}

string ascii_str(string str) {
	size_t last = 0;
	while(last < str.length() && str[last] >= ' ' && str[last] <= 127) {
		++last;
	}
	return(str.substr(0, last));
}

int yesno(const char *arg) {
	if(arg[0] == 'y' or arg[0] == 'Y' or arg[0] == '1') 
		return 1;
	else
		return 0;
}

int is_true(const char *arg) {
	if(!strcasecmp(arg, "true") or atoi(arg) > 0) 
		return 1;
	else
		return 0;
}

int is_yes_or_true(const char *arg) {
	return(yesno(arg) || is_true(arg));
}

SensorsMap::SensorsMap() {
	_sync = 0;
}

void SensorsMap::fillSensors(SqlDb *sqlDb) {
	bool _createSqlObject = false;
	if(!sqlDb) {
		sqlDb = createSqlObject();
		sqlDb->setSilentConnect();
		if(!sqlDb->connect()) {
			delete sqlDb;
			return;
		}
		_createSqlObject = true;
	}
	if(sqlDb->existsTable("sensors") && sqlDb->existsColumn("sensors", "id")) {
		sqlDb->query("select id_sensor, id, name from sensors");
		SqlDb_rows rows;
		sqlDb->fetchRows(&rows);
		SqlDb_row row;
		map<int, sSensorData> sensors_new;
		while((row = rows.fetchRow())) {
			int idSensor = atoi(row["id_sensor"].c_str());
			sSensorData data;
			data.table_id = atoi(row["id"].c_str());
			data.name = row["name"];
			data.name_file = row["name"];
			prepare_string_to_filename(&data.name_file);
			data.name_announced = false;
			sensors_new[idSensor] = data;
		}
		lock();
		for(map<int, sSensorData>::iterator iter = sensors.begin(); iter != sensors.end(); iter++) {
			map<int, sSensorData>::iterator iter_new = sensors_new.find(iter->first);
			if(iter_new == sensors_new.end()) {
				// keep sensors announced only by the connection handshake (missing in the sensors table)
				sensors_new[iter->first] = iter->second;
				sensors_new[iter->first].table_id = 0;
			} else if(iter->second.name_announced) {
				// the name announced by the sensor connection has precedence over the sensors table
				iter_new->second.name = iter->second.name;
				iter_new->second.name_file = iter->second.name_file;
				iter_new->second.name_announced = true;
			}
		}
		sensors.swap(sensors_new);
		unlock();
	}
	if(_createSqlObject) {
		delete sqlDb;
	}
}

void SensorsMap::setSensorName(int sensorId, const char *sensorName) {
	lock();
	// update in place - preserve table_id filled by fillSensors
	sSensorData &data = sensors[sensorId];
	data.name = sensorName;
	data.name_file = sensorName;
	prepare_string_to_filename(&data.name_file);
	data.name_announced = true;
	unlock();
}

int SensorsMap::getSensorTableId(int sensorId) {
	if(sensorId <= 0) {
		return(sensorId);
	}
	int sensorTableId = 0;
	lock();
	if(sensors.find(sensorId) != sensors.end()) {
		sensorTableId = sensors[sensorId].table_id;
	}
	unlock();
	return(sensorTableId);
}

void SensorsMap::getSensorsIdByTableId(const set<int> &tableIds, set<int> *sensorsId) {
	// reverse of getSensorTableId for a set of sensors.id - unknown ids are skipped
	lock();
	for(map<int, sSensorData>::iterator iter = sensors.begin(); iter != sensors.end(); iter++) {
		if(iter->first > 0 && iter->second.table_id > 0 && tableIds.find(iter->second.table_id) != tableIds.end()) {
			sensorsId->insert(iter->first);
		}
	}
	unlock();
}

string SensorsMap::getSensorName(int sensorId, bool file) {
	extern int opt_id_sensor;
	extern char opt_name_sensor[256];
	if(sensorId == opt_id_sensor && opt_name_sensor[0]) {
		return(opt_name_sensor);
	}
	if(sensorId <= 0) {
		return(opt_name_sensor[0] ? opt_name_sensor : "local");
	}
	string sensorName;
	lock();
	if(sensors.find(sensorId) != sensors.end()) {
		sensorName = file ? sensors[sensorId].name_file : sensors[sensorId].name;
	} else {
		char sensorName_str[10];
		snprintf(sensorName_str, sizeof(sensorName_str), "%i", sensorId);
		sensorName = sensorName_str;
	}
	unlock();
	return(sensorName);
}

void prepare_string_to_filename(char *str, unsigned int str_length) {
	extern char opt_convert_char[64];
	if(!str_length) {
		str_length = strlen(str);
	}
	for(unsigned int i = 0; i < str_length; i++) {
		if(strchr(opt_convert_char, str[i]) || 
		   !(str[i] == ':' || str[i] == '-' || str[i] == '.' || str[i] == '@' || 
		     isalnum((unsigned char)str[i]))) {
			str[i] = '_';
		}
	}
}

void prepare_string_to_filename(string *str) {
	if(str->empty()) {
		return;
	}
	char *str_temp = new FILE_LINE(38029) char[str->length() + 1];
	strcpy(str_temp, str->c_str());
	prepare_string_to_filename(str_temp);
	*str = str_temp;
	delete [] str_temp;
}

unsigned char *conv7bit::encode(unsigned char *data, unsigned int length, unsigned int &rsltLength) {
	if(!length) {
		rsltLength = 0;
		return(NULL);
	}
	rsltLength = conv7bit::encode_length(length);
	unsigned char *rsltData = new FILE_LINE(38030) unsigned char[rsltLength + 1];
	memset(rsltData, 0, rsltLength + 1);
	for(unsigned int i = 0; i < length; i++) {
		int mainByteIndex = (i + 1) * 7 / 8;
		int mainByteBits = (i + 1) * 7 % 8;
		int prevByteIndex = mainByteIndex > 0 ? mainByteIndex - 1 : 0;
		int prevByteBits = 7 - mainByteBits;
		if(mainByteBits) {
			rsltData[mainByteIndex] |= (data[i] >> (7 - mainByteBits)) & 0xFF;
		}
		if(prevByteBits) {
			rsltData[prevByteIndex] |= (data[i] << (8 - prevByteBits)) & 0xFF;
		}
	}
	return(rsltData);
}

unsigned char *conv7bit::decode(unsigned char *data, unsigned int length, unsigned int &rsltLength) {
	if(!length) {
		rsltLength = 0;
		return(NULL);
	}
	rsltLength = conv7bit::decode_length(length);
	unsigned char *rsltData = new FILE_LINE(38031) unsigned char[rsltLength + 1];
	memset(rsltData, 0, rsltLength + 1);
	for(unsigned int i = 0; i < rsltLength; i++) {
		int mainByteIndex = (i + 1) * 7 / 8;
		int mainByteBits = (i + 1) * 7 % 8;
		int prevByteIndex = mainByteIndex > 0 ? mainByteIndex - 1 : 0;
		int prevByteBits = 7 - mainByteBits;
		unsigned char ch = 0;
		if(mainByteBits) {
			ch |= (data[mainByteIndex] & (0xFF >> (8 - mainByteBits))) & 0xFF;
		}
		if(prevByteBits) {
			ch <<= prevByteBits;
			ch |= (data[prevByteIndex] >> (8 - prevByteBits)) & 0xFF;
		}
		rsltData[i] = ch;
	}
	return(rsltData);
}

unsigned int conv7bit::encode_length(unsigned int length) {
	return(length * 7 / 8 + (length * 7 % 8 ? 1 : 0));
}

unsigned int conv7bit::decode_length(unsigned int length) {
	return(length * 8 / 7);
}


void cPng::pixel::setFromHsv(pixel_hsv p_hsv) {
	pixel pix;
	double h, s, v, f, p, q, t;
	u_int16_t hi;
	h = p_hsv.hue;
	s = (double)p_hsv.saturation / 100;
	v = (double)p_hsv.value / 100;
	hi = (int)(h/60) % 6;
	f = (h / 60) - hi;
	p = v * (1 - s);
	q = v * (1 - f * s);
	t = v * (1 - (1 - f) * s);
	switch(hi) {
		case 0: *this = pixel(v * 255, t * 255, p * 255); break;
		case 1: *this = pixel(q * 255, v * 255, p * 255); break;
		case 2: *this = pixel(p * 255, v * 255, t * 255); break;
		case 3: *this = pixel(p * 255, q * 255, v * 255); break;
		case 4: *this = pixel(t * 255 ,p * 255, v * 255); break;
		case 5: *this = pixel(v * 255, p * 255, q * 255); break;
	}
}

cPng::cPng(size_t width, size_t height) {
	pixels = NULL;
	pixels_mmap = false;
	if(width && height) {
		setWidthHeight(width, height);
	} else {
		this->width = 0;
		this->height = 0;
	}
	pixel_size = 3;
	depth = 8;
}

cPng::~cPng() {
	if(pixels) {
		if(pixels_mmap) {
			munmap(pixels, width * height * sizeof(pixel));
		} else {
			delete [] pixels;
		}
	}
}

void cPng::setWidthHeight(size_t width, size_t height, bool use_mmap) {
	if(pixels) {
		if(width == this->width && height == this->height && use_mmap == pixels_mmap) {
			return;
		} else {
			if(pixels_mmap) {
				munmap(pixels, width * height * sizeof(pixel));
			} else {
				delete [] pixels;
			}
		}
	}
	this->width = width;
	this->height = height;
	if(use_mmap) {
		pixels = (pixel*)mmap(NULL, width * height * sizeof(pixel), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
		pixels_mmap = true;
	} else {
		pixels = new FILE_LINE(0) pixel[width * height];
		pixels_mmap = false;
	}
}

void cPng::setPixel(size_t x, size_t y, u_int8_t red, u_int8_t green, u_int8_t blue) {
	*getPixelPointer(x, y) = pixel(red, green, blue);
}

void cPng::setPixel(size_t x, size_t y, pixel p) {
	*getPixelPointer(x, y) = p;
}

cPng::pixel cPng::getPixel(size_t x, size_t y) {
	return(*getPixelPointer(x, y));
}

cPng::pixel *cPng::getPixelPointer(size_t x, size_t y) {
	return(pixels + width * y + x);
}

#ifdef HAVE_LIBPNG
static void _png_write_to_buffer(png_structp png_ptr, png_bytep data, png_size_t length) {
	SimpleBuffer *png = (SimpleBuffer*)png_get_io_ptr(png_ptr);
	png->add(data, length);
}
#endif

bool cPng::_write(const char *filePathName, SimpleBuffer *png, string *error) {
#ifdef HAVE_LIBPNG
	FILE *fp = NULL;
	if(filePathName) {
		fp = fopen (filePathName, "wb");
		if(!fp) {
			if(error) {
				*error = string("open file ") + filePathName + " failed";
			}
			return(false);
		}
	}
	png_structp png_ptr = png_create_write_struct(PNG_LIBPNG_VER_STRING, NULL, NULL, NULL);
	if(png_ptr == NULL) {
		if(error) {
			*error = "png_create_write_struct failed";
		}
		if(fp) fclose(fp);
		return(false);
	}
	png_infop info_ptr = png_create_info_struct (png_ptr);
	if(info_ptr == NULL) {
		if(error) {
			*error = "png_create_info_struct failed";
		}
		png_destroy_write_struct(&png_ptr, NULL);
		if(fp) fclose(fp);
		return(false);
	}
	png_set_IHDR(png_ptr,
		     info_ptr,
		     this->width,
		     this->height,
		     depth,
		     PNG_COLOR_TYPE_RGB,
		     PNG_INTERLACE_NONE,
		     PNG_COMPRESSION_TYPE_DEFAULT,
		     PNG_FILTER_TYPE_DEFAULT);
	png_byte ** row_pointers = (png_byte**)png_malloc(png_ptr, this->height * sizeof(png_byte*));
	for(size_t y = 0; y < this->height; y++) {
		png_byte *row_p = (png_byte*)png_malloc (png_ptr, sizeof (u_int8_t) * this->width * pixel_size);
		row_pointers[y] = row_p;
		for(size_t x = 0; x < this->width; x++) {
			pixel *pp = this->getPixelPointer(x, y);
			*row_p++ = pp->red;
			*row_p++ = pp->green;
			*row_p++ = pp->blue;
		}
	}
	if(fp) {
		png_init_io(png_ptr, fp);
	} else {
		png_set_write_fn(png_ptr, png, _png_write_to_buffer, NULL);
	}
	png_set_rows(png_ptr, info_ptr, row_pointers);
	png_write_png(png_ptr, info_ptr, PNG_TRANSFORM_IDENTITY, NULL);
	for(size_t y = 0; y < this->height; y++) {
		png_free(png_ptr, row_pointers[y]);
	}
	png_free(png_ptr, row_pointers);
	png_destroy_write_struct(&png_ptr, &info_ptr);
	if(fp) {
		fclose(fp);
	}
	return(true);
#else
	if(error) {
		*error = "missing png library";
	}
	return(false);
#endif //HAVE_LIBPNG
}

#ifdef HAVE_LIBJPEG
struct _jpeg_dest_buffer : jpeg_destination_mgr {
	SimpleBuffer *buffer;
};

static void _jpeg_init_destination(j_compress_ptr jpeg_ptr) {
	SimpleBuffer *buffer = ((_jpeg_dest_buffer*)jpeg_ptr->dest)->buffer;
	buffer->set_data_capacity(16 * 1024);
	jpeg_ptr->dest->next_output_byte = buffer->data();
	jpeg_ptr->dest->free_in_buffer = buffer->data_capacity();
}

static boolean _jpeg_empty_output_buffer(j_compress_ptr jpeg_ptr) {
	SimpleBuffer *buffer = ((_jpeg_dest_buffer*)jpeg_ptr->dest)->buffer;
	buffer->set_data_len(buffer->data_capacity());
	buffer->set_data_capacity(buffer->data_capacity() + 16 * 1024);
	jpeg_ptr->dest->next_output_byte = buffer->data() + buffer->size();
	jpeg_ptr->dest->free_in_buffer = buffer->data_capacity() - buffer->size();
	return true;
}

static void _jpeg_term_destination(j_compress_ptr jpeg_ptr) {
	SimpleBuffer *buffer = ((_jpeg_dest_buffer*)jpeg_ptr->dest)->buffer;
	buffer->set_data_len(buffer->data_capacity() - jpeg_ptr->dest->free_in_buffer);
}

struct _jpeg_error_mgr {
	struct jpeg_error_mgr pub;
	jmp_buf setjmp_buffer;
	char last_error[JMSG_LENGTH_MAX];
};

METHODDEF(void) _jpeg_error_exit(j_common_ptr cinfo) {
	_jpeg_error_mgr *err = (_jpeg_error_mgr*)cinfo->err;
	(*cinfo->err->format_message)(cinfo, err->last_error);
	longjmp(err->setjmp_buffer, 1);
}

#endif

bool cPng::_write_jpeg(const char *filePathName, SimpleBuffer *jpeg, int quality, string *error) {
	if(!width || !height) {
		if(error) {
			*error = "empty jpeg image";
		}
		return(false);
	}
#ifdef HAVE_LIBJPEG
	FILE *fp = NULL;
	if(filePathName) {
		fp = fopen (filePathName, "wb");
		if(!fp) {
			if(error) {
				*error = string("open file ") + filePathName + " failed";
			}
			return(false);
		}
	}
	jpeg_compress_struct jpeg_ptr;
	jpeg_create_compress(&jpeg_ptr);
	struct _jpeg_error_mgr jpeg_err;
	jpeg_ptr.err = jpeg_std_error(&jpeg_err.pub);
	jpeg_err.pub.error_exit = _jpeg_error_exit;
	if(setjmp(jpeg_err.setjmp_buffer)) {
		jpeg_destroy_compress(&jpeg_ptr);
		if(error) {
			*error = jpeg_err.last_error;
		}
		return(false);
	}
	_jpeg_dest_buffer dest_buffer;
	if(fp) {
		jpeg_stdio_dest(&jpeg_ptr, fp);
	} else {
		dest_buffer.buffer = jpeg;
		jpeg_ptr.dest = &dest_buffer;
		jpeg_ptr.dest->init_destination = _jpeg_init_destination;
		jpeg_ptr.dest->empty_output_buffer = _jpeg_empty_output_buffer;
		jpeg_ptr.dest->term_destination = _jpeg_term_destination;
	}
	jpeg_ptr.image_width = this->width;
	jpeg_ptr.image_height = this->height;
	jpeg_ptr.input_components = 3;
	jpeg_ptr.in_color_space = JCS_RGB;
	jpeg_set_defaults(&jpeg_ptr);
	jpeg_set_quality(&jpeg_ptr, quality, TRUE);
	jpeg_start_compress(&jpeg_ptr, TRUE);
	u_char *row_buffer = new FILE_LINE(0) u_char[this->width * 3];
	for(size_t y = 0; y < this->height; y++) {
		u_char *row_p = row_buffer;
		for(size_t x = 0; x < this->width; x++) {
			pixel *pp = this->getPixelPointer(x, y);
			*row_p++ = pp->red;
			*row_p++ = pp->green;
			*row_p++ = pp->blue;
		}
		jpeg_write_scanlines(&jpeg_ptr, &row_buffer, 1);
	}
	delete [] row_buffer;
	jpeg_finish_compress(&jpeg_ptr);
	jpeg_destroy_compress(&jpeg_ptr);
	if(fp) {
		fclose(fp);
	}
	return(true);
#else
	if(error) {
		*error = "missing jpeg library";
	}
	return(false);
#endif //HAVE_LIBJPEG
}


bool create_waveform_from_raw(const char *rawInput,
			      size_t sampleRate, size_t msPerPixel, unsigned channels,
			      const char waveformOutput[][1024]) {
	unsigned bytesPerSample = 2;
	size_t rawSamples = 0;
	u_char *raw[2] = { NULL, NULL };
	if(load_raw(rawInput, bytesPerSample, channels, raw, &rawSamples)) {
		bool rsltWrite = false;
		for(unsigned ch = 0; ch < channels; ch++) {
			u_int16_t *peaks;
			size_t peaks_count = 0;
			if(!create_waveform_from_raw(raw[ch], rawSamples, sampleRate, bytesPerSample,
						     msPerPixel, &peaks, &peaks_count)) {
				break;
			}
			FILE *waveformOutputHandle = fopen(waveformOutput[ch], "wb");
			if(waveformOutputHandle) {
				fwrite(peaks, sizeof(u_int16_t), peaks_count, waveformOutputHandle);
				fclose(waveformOutputHandle);
				rsltWrite = true;
			} else {
				rsltWrite = false;
			}
			delete [] peaks;
			if(!rsltWrite) {
				break;
			}
		}
		for(unsigned ch = 0; ch < channels; ch++) {
			delete [] raw[ch];
		}
		return(rsltWrite);
	}
	return(false);
}

bool create_waveform_from_raw(u_char *raw, size_t rawSamples, unsigned sampleRate, unsigned bytesPerSample,
			      unsigned msPerPixel, u_int16_t **peaks, size_t *peaks_count) {
	if(rawSamples < 1) {
		return(false);
	}
	if(!msPerPixel) {
		msPerPixel = get_audiograph_ms_per_pixel(rawSamples, sampleRate);
	}
	size_t stepSamples = sampleRate * msPerPixel / 1000;
	size_t width = rawSamples / stepSamples;
	*peaks = new FILE_LINE(0) u_int16_t[width + 10];
	*peaks_count = 0;
	u_int16_t peak = 0;
	int16_t v;
	for(size_t i = 0; i < rawSamples; i++) {
		if(!(i % stepSamples) && i) {
			(*peaks)[(*peaks_count)++] = peak;
			peak = 0;
		}
		u_char *raw_p = raw + i * bytesPerSample;
		v = (bytesPerSample == 1 ? *(int8_t*)raw_p : *(int16_t*)raw_p);
		if(v < 0) {
			v = -v;
		}
		if(v > peak) {
			peak = v;
		}
	}
	return(true);
}

bool create_waveform_from_raw(u_char *raw, size_t rawSamples, unsigned sampleRate, unsigned bytesPerSample,
			      unsigned msPerPixel, u_int8_t **peaks, size_t *peaks_count) {
	if(rawSamples < 1) {
		return(false);
	}
	if(!msPerPixel) {
		msPerPixel = get_audiograph_ms_per_pixel(rawSamples, sampleRate);
	}
	size_t stepSamples = sampleRate * msPerPixel / 1000;
	size_t width = rawSamples / stepSamples;
	*peaks = new FILE_LINE(0) u_int8_t[width + 10];
	*peaks_count = 0;
	u_int16_t peak = 0;
	int16_t v;
	for(size_t i = 0; i < rawSamples; i++) {
		if(!(i % stepSamples) && i) {
			if(bytesPerSample == 2) {
				peak = peak * 0x7F / 0x7FFF;
			}
			(*peaks)[(*peaks_count)++] = peak;
			peak = 0;
		}
		u_char *raw_p = raw + i * bytesPerSample;
		v = (bytesPerSample == 1 ? *(int8_t*)raw_p : *(int16_t*)raw_p);
		if(v < 0) {
			v = -v;
		}
		if(v > peak) {
			peak = v;
		}
	}
	return(true);
}

bool create_waveform_from_raw(const char *rawInput, unsigned sampleRate, unsigned bytesPerSample,
			      unsigned msPerPixel, u_int8_t **peaks, size_t *peaks_count,
			      bool loadFullRawToMemory, size_t *rawSamplesOutput) {
	if(rawSamplesOutput) {
		*rawSamplesOutput = 0;
	}
	if(loadFullRawToMemory) {
		size_t rawSamples = 0;
		u_char *raw = load_raw(rawInput, bytesPerSample, &rawSamples);
		if(!raw) {
			return(false);
		}
		bool rslt = create_waveform_from_raw(raw, rawSamples, sampleRate, bytesPerSample,
						     msPerPixel, peaks, peaks_count);
		delete [] raw;
		if(rawSamplesOutput) {
			*rawSamplesOutput = rawSamples;
		}
		return(rslt);
	} else {
		size_t rawSamples = 0;
		long long int rawInputSize = GetFileSize(rawInput);
		if(rawInputSize <= 0) {
			return(false);
		}
		rawSamples = rawInputSize / bytesPerSample;
		if(rawSamples < 1) {
			return(false);
		}
		FILE *inputRawHandle = fopen(rawInput, "rb");
		if(!inputRawHandle) {
			return(false);
		}
		if(!msPerPixel) {
			msPerPixel = get_audiograph_ms_per_pixel(rawSamples, sampleRate);
		}
		size_t stepSamples = sampleRate * msPerPixel / 1000;
		size_t width = rawSamples / stepSamples;
		*peaks = new FILE_LINE(0) u_int8_t[width + 10];
		*peaks_count = 0;
		u_int16_t peak = 0;
		int16_t v;
		u_char inputBuff[16 * 1024];
		size_t readLen;
		size_t counterSamples = 0;
		while((readLen = fread(inputBuff, 1, sizeof(inputBuff), inputRawHandle)) > 0) {
			for(size_t i = 0; i < readLen / bytesPerSample; ++i) {
				if(counterSamples < rawSamples) {
					if(!(i % stepSamples) && i) {
						if(bytesPerSample == 2) {
							peak = peak * 0x7F / 0x7FFF;
						}
						(*peaks)[(*peaks_count)++] = peak;
						peak = 0;
					}
					u_char *raw_p = inputBuff + i * bytesPerSample;
					v = (bytesPerSample == 1 ? *(int8_t*)raw_p : *(int16_t*)raw_p);
					if(v < 0) {
						v = -v;
					}
					if(v > peak) {
						peak = v;
					}
				}
				++counterSamples;
			}
		}
		fclose(inputRawHandle);
		if(rawSamplesOutput) {
			*rawSamplesOutput = rawSamples;
		}
		return(true);
	}
}


bool create_spectrogram_from_raw(const char *rawInput,
				 size_t sampleRate, size_t msPerPixel, size_t height, unsigned channels,
				 const char spectrogramOutput[][1024],
				 int thread_index) {
#ifdef HAVE_LIBFFT
	unsigned bytesPerSample = 2;
	size_t rawSamples = 0;
	u_char *raw[2] = { NULL, NULL };
	if(load_raw(rawInput, bytesPerSample, channels, raw, &rawSamples)) {
		bool rsltWrite = false;
		for(unsigned ch = 0; ch < channels; ch++) {
			cPng png;
			if(!create_spectrogram_from_raw((u_char*)raw[ch], rawSamples, sampleRate, bytesPerSample,
							msPerPixel, height, &png,
							thread_index)) {
				break;
			}
			rsltWrite = png.write(spectrogramOutput[ch]);
			if(!rsltWrite) {
				break;
			}
		}
		for(unsigned ch = 0; ch < channels; ch++) {
			delete [] raw[ch];
		}
		return(rsltWrite);
	}
	return(false);
#else
	return(false);
#endif //HAVE_LIBFFT
}

struct s_fftw_thread_data {
	unsigned height;
	size_t fftSize;
	#ifdef HAVE_LIBFFT
	double *fftw_in;
	fftw_complex *fftw_out;
	fftw_plan fftw_pl;
	#endif
	void init(unsigned height);
	void term();
};

void s_fftw_thread_data::init(unsigned height) {
	#ifdef HAVE_LIBFFT
	if(height) {
		fftSize = height * 2;
	} else {
		fftSize = 128;
		height = fftSize / 2;
	}
	this->height = height;
	fftw_in = (double*)fftw_malloc(sizeof(double) * fftSize);
	fftw_out = (fftw_complex*)fftw_malloc(sizeof(fftw_complex) * fftSize);
	fftw_pl = fftw_plan_dft_r2c_1d(fftSize, fftw_in, fftw_out, FFTW_ESTIMATE);
	#endif
}

void s_fftw_thread_data::term() {
	#ifdef HAVE_LIBFFT
	fftw_destroy_plan(fftw_pl);
	fftw_free(fftw_in); 
	fftw_free(fftw_out);
	#endif
}

static s_fftw_thread_data *fftw_thread_data = NULL;
static unsigned fftw_thread_data_size = 0;
static volatile int fftw_init = 0;
static volatile int fftw_lock_init_sync = 0;
static volatile int fftw_planner_sync = 0;

static void fftw_multithread_init() {
	extern bool is_set_gui_params();
	if(is_read_from_file_simple() || is_set_gui_params()) {
		return;
	}
	__SYNC_LOCK_USLEEP(fftw_lock_init_sync, 50);
	if(!fftw_init) {
		extern Calltable *calltable;
		unsigned max_audio_threads = calltable->getAudioQueueThreadsMax();
		if(calltable && max_audio_threads > 1) {
			#ifdef HAVE_LIBFFT
			fftw_init_threads();
			fftw_plan_with_nthreads(max_audio_threads);
			extern bool opt_fftw_multithread_mode;
			if(opt_fftw_multithread_mode) {
				fftw_thread_data = new FILE_LINE(0) s_fftw_thread_data[max_audio_threads];
				for(unsigned i = 0; i < max_audio_threads; i++) {
					extern int opt_audiograph_spectrogram_height;
					fftw_thread_data[i].init(opt_audiograph_spectrogram_height);
				}
				fftw_thread_data_size = max_audio_threads;
			} else {
				fftw_thread_data = NULL;
				fftw_thread_data_size = 0;
			}
			#endif
		}
		__SYNC_SET(fftw_init);
	}
	__SYNC_UNLOCK(fftw_lock_init_sync);
}

void fftw_multithread_term() {
	#ifdef HAVE_LIBFFT
	if(fftw_thread_data) {
		for(unsigned i = 0; i < fftw_thread_data_size; i++) {
			fftw_thread_data[i].term();
		}
		delete [] fftw_thread_data;
	}
	fftw_thread_data_size = 0;
	fftw_cleanup_threads();
	#endif
	fftw_init = 0;
}

bool create_spectrogram_from_raw(u_char *raw, size_t rawSamples, unsigned sampleRate, unsigned bytesPerSample,
				 unsigned msPerPixel, unsigned height, cPng *png,
				 int thread_index) {
#ifdef HAVE_LIBFFT
	if(rawSamples < 1) {
		return(false);
	}
	if(!msPerPixel) {
		msPerPixel = get_audiograph_ms_per_pixel(rawSamples, sampleRate);
	}
	size_t stepSamples = sampleRate * msPerPixel / 1000;
	size_t width = rawSamples / stepSamples;
	if(width < 2) {
		return(false);
	}
	extern bool opt_fftw_fork_mode;
	if(!opt_fftw_fork_mode) {
		fftw_multithread_init();
	}
	cPng::pixel palette[256];
	set_spectrogram_palette(palette);
	size_t palette_size = sizeof(palette) / sizeof(cPng::pixel);
	size_t fftSize;
	double *fftw_in;
	fftw_complex *fftw_out;
	if(!opt_fftw_fork_mode) {
		fftw_plan *fftw_pl, _fftw_pl;
		if(fftw_thread_data && thread_index >= 0 && thread_index < (int)fftw_thread_data_size) {
			height = fftw_thread_data[thread_index].height;
			fftSize = fftw_thread_data[thread_index].fftSize;
			fftw_in = fftw_thread_data[thread_index].fftw_in;
			fftw_out = fftw_thread_data[thread_index].fftw_out;
			fftw_pl = &fftw_thread_data[thread_index].fftw_pl;
		} else {
			if(height) {
				fftSize = height * 2;
			} else {
				fftSize = 128;
				height = fftSize / 2;
			}
			fftw_in = (double*)fftw_malloc(sizeof(double) * fftSize);
			fftw_out = (fftw_complex*)fftw_malloc(sizeof(fftw_complex) * fftSize);
			__SYNC_LOCK_USLEEP(fftw_planner_sync, 20);
			_fftw_pl = fftw_plan_dft_r2c_1d(fftSize, fftw_in, fftw_out, FFTW_ESTIMATE);
			fftw_pl = &_fftw_pl;
		}
		double *multipliers = new FILE_LINE(0) double[fftSize];
		for(size_t i = 0; i < fftSize; i++) {
			multipliers[i] = 0.5 * (1 - cos(2. * M_PI * i / (fftSize - 1)));
		}
		png->setWidthHeight(width, height);
		for(size_t x = 0; x < width; x++) {
			if((x * stepSamples + (fftSize - 1)) >= rawSamples) {
				break;
			}
			for(size_t i = 0; i < fftSize; i++) {
				u_char *raw_p = raw + (x * stepSamples + i) * bytesPerSample;
				fftw_in[i] = (bytesPerSample == 1 ? *(int8_t*)raw_p : *(int16_t*)raw_p) * multipliers[i];
			}
			fftw_execute(*fftw_pl);
			for(size_t i = 0; i < height; i++) {
				double out = sqrt(fftw_out[i][0]*fftw_out[i][0] + fftw_out[i][1]*fftw_out[i][1]);
				out = log(max(1., out));
				png->setPixel(x, height - (i + 1), palette[(int)min((int)(out / 13.86 * palette_size), (int)palette_size - 1)]);
			}
		}
		if(!(thread_index >= 0 && thread_index < (int)fftw_thread_data_size)) {
			fftw_destroy_plan(*fftw_pl);
			fftw_cleanup_threads();
			__SYNC_UNLOCK(fftw_planner_sync);
			fftw_free(fftw_in); 
			fftw_free(fftw_out);
		}
		delete [] multipliers;
	} else {
		if(height) {
			fftSize = height * 2;
		} else {
			fftSize = 128;
			height = fftSize / 2;
		}
		png->setWidthHeight(width, height, true);
		pid_t pid = fork();
		if(pid < 0) {
		    return(false);
		}
		if(pid == 0) {
			close_all_fd();
			fftw_in = (double*)fftw_malloc(sizeof(double) * fftSize);
			fftw_out = (fftw_complex*)fftw_malloc(sizeof(fftw_complex) * fftSize);
			double *multipliers = new FILE_LINE(0) double[fftSize];
			for(size_t i = 0; i < fftSize; i++) {
				multipliers[i] = 0.5 * (1 - cos(2. * M_PI * i / (fftSize - 1)));
			}
			fftw_plan fftw_pl = fftw_plan_dft_r2c_1d(fftSize, fftw_in, fftw_out, FFTW_ESTIMATE);
			for(size_t x = 0; x < width; x++) {
				if((x * stepSamples + (fftSize - 1)) >= rawSamples) {
					break;
				}
				for(size_t i = 0; i < fftSize; i++) {
					u_char *raw_p = raw + (x * stepSamples + i) * bytesPerSample;
					fftw_in[i] = (bytesPerSample == 1 ? *(int8_t*)raw_p : *(int16_t*)raw_p) * multipliers[i];
				}
				fftw_execute(fftw_pl);
				for(size_t i = 0; i < height; i++) {
					double out = sqrt(fftw_out[i][0]*fftw_out[i][0] + fftw_out[i][1]*fftw_out[i][1]);
					out = log(max(1., out));
					png->setPixel(x, height - (i + 1), palette[(int)min((int)(out / 13.86 * palette_size), (int)palette_size - 1)]);
				}
			}
			fftw_destroy_plan(fftw_pl);
			fftw_free(fftw_in); 
			fftw_free(fftw_out);
			delete [] multipliers;
			_exit(0);
		} else {
			int status;
			wait(&status);
			if(!(WIFEXITED(status) && WEXITSTATUS(status) == 0)) {
				return(false);
			}
		}
	}
	return(true);
#else
	return(false);
#endif //HAVE_LIBFFT
}

bool create_spectrogram_from_raw(const char *rawInput, unsigned sampleRate, unsigned bytesPerSample,
				 unsigned msPerPixel, unsigned height, cPng *png,
				 int thread_index,
				 bool loadFullRawToMemory, size_t *rawSamplesOutput) {
	if(rawSamplesOutput) {
		*rawSamplesOutput = 0;
	}
#ifdef HAVE_LIBFFT
	if(loadFullRawToMemory) {
		size_t rawSamples = 0;
		u_char *raw = load_raw(rawInput, bytesPerSample, &rawSamples);
		if(!raw) {
			return(false);
		}
		bool rslt = create_spectrogram_from_raw(raw, rawSamples, sampleRate, bytesPerSample,
							msPerPixel, height, png,
							thread_index);
		delete [] raw;
		if(rawSamplesOutput) {
			*rawSamplesOutput = rawSamples;
		}
		return(rslt);
	} else {
		size_t rawSamples = 0;
		long long int rawInputSize = GetFileSize(rawInput);
		if(rawInputSize <= 0) {
			return(false);
		}
		rawSamples = rawInputSize / bytesPerSample;
		if(rawSamples < 1) {
			return(false);
		}
		if(!msPerPixel) {
			msPerPixel = get_audiograph_ms_per_pixel(rawSamples, sampleRate);
		}
		size_t stepSamples = sampleRate * msPerPixel / 1000;
		size_t width = rawSamples / stepSamples;
		if(width < 2) {
			return(false);
		}
		FILE *inputRawHandle = fopen(rawInput, "rb");
		if(!inputRawHandle) {
			return(false);
		}
		extern bool opt_fftw_fork_mode;
		if(!opt_fftw_fork_mode) {
			fftw_multithread_init();
		}
		cPng::pixel palette[256];
		set_spectrogram_palette(palette);
		size_t palette_size = sizeof(palette) / sizeof(cPng::pixel);
		size_t fftSize;
		double *fftw_in;
		fftw_complex *fftw_out;
		if(!opt_fftw_fork_mode) {
			fftw_plan *fftw_pl, _fftw_pl;
			if(fftw_thread_data && thread_index >= 0 && thread_index < (int)fftw_thread_data_size) {
				height = fftw_thread_data[thread_index].height;
				fftSize = fftw_thread_data[thread_index].fftSize;
				fftw_in = fftw_thread_data[thread_index].fftw_in;
				fftw_out = fftw_thread_data[thread_index].fftw_out;
				fftw_pl = &fftw_thread_data[thread_index].fftw_pl;
			} else {
				if(height) {
					fftSize = height * 2;
				} else {
					fftSize = 128;
					height = fftSize / 2;
				}
				fftw_in = (double*)fftw_malloc(sizeof(double) * fftSize);
				fftw_out = (fftw_complex*)fftw_malloc(sizeof(fftw_complex) * fftSize);
				__SYNC_LOCK_USLEEP(fftw_planner_sync, 20);
				_fftw_pl = fftw_plan_dft_r2c_1d(fftSize, fftw_in, fftw_out, FFTW_ESTIMATE);
				fftw_pl = &_fftw_pl;
			}
			double *multipliers = new FILE_LINE(0) double[fftSize];
			for(size_t i = 0; i < fftSize; i++) {
				multipliers[i] = 0.5 * (1 - cos(2. * M_PI * i / (fftSize - 1)));
			}
			png->setWidthHeight(width, height);
			for(size_t x = 0; x < width; x++) {
				if((x * stepSamples + (fftSize - 1)) >= rawSamples) {
					break;
				}
				fseek(inputRawHandle, x * stepSamples * bytesPerSample, SEEK_SET);
				u_char inputBuff[fftSize * bytesPerSample];
				if(fread(inputBuff, 1, sizeof(inputBuff), inputRawHandle) == fftSize * bytesPerSample) {
					for(size_t i = 0; i < fftSize; i++) {
						u_char *raw_p = inputBuff + i * bytesPerSample;
						fftw_in[i] = (bytesPerSample == 1 ? *(int8_t*)raw_p : *(int16_t*)raw_p) * multipliers[i];
					}
					fftw_execute(*fftw_pl);
					for(size_t i = 0; i < height; i++) {
						double out = sqrt(fftw_out[i][0]*fftw_out[i][0] + fftw_out[i][1]*fftw_out[i][1]);
						out = log(max(1., out));
						png->setPixel(x, height - (i + 1), palette[(int)min((int)(out / 13.86 * palette_size), (int)palette_size - 1)]);
					}
				} else {
					break;
				}
			}
			if(!(thread_index >= 0 && thread_index < (int)fftw_thread_data_size)) {
				fftw_destroy_plan(*fftw_pl);
				fftw_cleanup_threads();
				__SYNC_UNLOCK(fftw_planner_sync);
				fftw_free(fftw_in); 
				fftw_free(fftw_out);
			}
			delete [] multipliers;
			fclose(inputRawHandle);
		} else {
			fclose(inputRawHandle);
			if(height) {
				fftSize = height * 2;
			} else {
				fftSize = 128;
				height = fftSize / 2;
			}
			png->setWidthHeight(width, height, true);
			pid_t pid = fork();
			if(pid == 0) {
				close_all_fd();
				FILE *inputRawHandle = fopen(rawInput, "rb");
				if(!inputRawHandle) {
					_exit(1);
				}
				fftw_in = (double*)fftw_malloc(sizeof(double) * fftSize);
				fftw_out = (fftw_complex*)fftw_malloc(sizeof(fftw_complex) * fftSize);
				double *multipliers = new FILE_LINE(0) double[fftSize];
				for(size_t i = 0; i < fftSize; i++) {
					multipliers[i] = 0.5 * (1 - cos(2. * M_PI * i / (fftSize - 1)));
				}
				fftw_plan fftw_pl = fftw_plan_dft_r2c_1d(fftSize, fftw_in, fftw_out, FFTW_ESTIMATE);
				for(size_t x = 0; x < width; x++) {
					if((x * stepSamples + (fftSize - 1)) >= rawSamples) {
						break;
					}
					fseek(inputRawHandle, x * stepSamples * bytesPerSample, SEEK_SET);
					u_char inputBuff[fftSize * bytesPerSample];
					if(fread(inputBuff, 1, sizeof(inputBuff), inputRawHandle) == fftSize * bytesPerSample) {
						for(size_t i = 0; i < fftSize; i++) {
							u_char *raw_p = inputBuff + i * bytesPerSample;
							fftw_in[i] = (bytesPerSample == 1 ? *(int8_t*)raw_p : *(int16_t*)raw_p) * multipliers[i];
						}
						fftw_execute(fftw_pl);
						for(size_t i = 0; i < height; i++) {
							double out = sqrt(fftw_out[i][0]*fftw_out[i][0] + fftw_out[i][1]*fftw_out[i][1]);
							out = log(max(1., out));
							png->setPixel(x, height - (i + 1), palette[(int)min((int)(out / 13.86 * palette_size), (int)palette_size - 1)]);
						}
					} else {
						break;
					}
				}
				fftw_destroy_plan(fftw_pl);
				fftw_free(fftw_in); 
				fftw_free(fftw_out);
				delete [] multipliers;
				fclose(inputRawHandle);
				_exit(0);
			} else {
				int status;
				wait(&status);
				if(!(WIFEXITED(status) && WEXITSTATUS(status) == 0)) {
					return(false);
				}
			}
		}
		if(rawSamplesOutput) {
			*rawSamplesOutput = rawSamples;
		}
		return(true);
	}
#else
	return(false);
#endif //HAVE_LIBFFT
}

void set_spectrogram_palette(cPng::pixel palette[]) {
	for(int i = 0; i < 32; i++)  {
		palette[i    ].red = 0;
		palette[i    ].green = 0;
		palette[i    ].blue = i * 4;
		palette[i+ 32].red = 0;
		palette[i+ 32].green = 0;
		palette[i+ 32].blue = 128 + i * 4;
		palette[i+ 64].red = 0;
		palette[i+ 64].green = i * 4;
		palette[i+ 64].blue = 255;
		palette[i+ 96].red = 0;
		palette[i+ 96].green = 128 + i * 4;
		palette[i+ 96].blue = 255;
		palette[i+128].red = 0;
		palette[i+128].green = 255;
		palette[i+128].blue = 255 - i * 8;
		palette[i+160].red = i * 8;
		palette[i+160].green = 255;
		palette[i+160].blue = 0;
		palette[i+192].red = 255;
		palette[i+192].green = 255 - i * 8;
		palette[i+192].blue = 0;
		palette[i+224].red = 255;
		palette[i+224].green = 0;
		palette[i+224].blue = 0;
	}
}


u_char *load_raw(const char *rawInput, unsigned bytesPerSample, size_t *rawSamples) {
	long long int rawInputSize = GetFileSize(rawInput);
	if(rawInputSize <= 0) {
		*rawSamples = 0;
		return(NULL);
	}
	*rawSamples = rawInputSize / bytesPerSample;
	if(*rawSamples < 1) {
		return(NULL);
	}
	FILE *inputRawHandle = fopen(rawInput, "rb");
	if(!inputRawHandle) {
		*rawSamples = 0;
		return(NULL);
	}
	u_char *raw = new FILE_LINE(0) u_char[*rawSamples * bytesPerSample];
	u_char inputBuff[16 * 1024];
	size_t readLen;
	size_t counterSamples = 0;
	while((readLen = fread(inputBuff, 1, sizeof(inputBuff), inputRawHandle)) > 0) {
		for(size_t i = 0; i < readLen / bytesPerSample; ++i) {
			if(counterSamples < *rawSamples) {
				if(bytesPerSample == 2) {
					((int16_t*)raw)[counterSamples] = *(int16_t*)(inputBuff + i * bytesPerSample);
				} else {
					((int8_t*)raw)[counterSamples] = *(int8_t*)(inputBuff + i * bytesPerSample);
				}
			}
			++counterSamples;
		}
	}
	fclose(inputRawHandle);
	return(raw);
}

bool load_raw(const char *rawInput, unsigned bytesPerSample, unsigned channels, u_char *raw[], size_t *rawSamples) {
	long long int rawInputSize = GetFileSize(rawInput);
	if(rawInputSize <= 0) {
		for(unsigned i = 0; i < channels; i++) {
			raw[i] = NULL;
		}
		*rawSamples = 0;
		return(false);
	}
	*rawSamples = rawInputSize / bytesPerSample / channels;
	if(*rawSamples < 1) {
		for(unsigned i = 0; i < channels; i++) {
			raw[i] = NULL;
		}
		return(false);
	}
	FILE *inputRawHandle = fopen(rawInput, "rb");
	if(!inputRawHandle) {
		for(unsigned i = 0; i < channels; i++) {
			raw[i] = NULL;
		}
		*rawSamples = 0;
		return(false);
	}
	for(unsigned i = 0; i < channels; i++) {
		raw[i] = new FILE_LINE(0) u_char[*rawSamples * bytesPerSample];
	}
	u_char inputBuff[16 * 1024];
	size_t readLen;
	size_t counterSamples = 0;
	while((readLen = fread(inputBuff, 1, sizeof(inputBuff), inputRawHandle)) > 0) {
		for(size_t i = 0; i < readLen / bytesPerSample; i += channels) {
			if(counterSamples < *rawSamples) {
				for(unsigned ch = 0; ch < channels; ch++) {
					if(bytesPerSample == 2) {
						((int16_t*)(raw)[ch])[counterSamples] = *(int16_t*)(inputBuff + (i + ch) * bytesPerSample);
					} else {
						((int8_t*)(raw)[ch])[counterSamples] = *(int8_t*)(inputBuff + (i + ch) * bytesPerSample);
					}
				}
			}
			++counterSamples;
		}
	}
	fclose(inputRawHandle);
	return(true);
}


unsigned get_audiograph_ms_per_pixel(size_t samples, unsigned sampleRate) {
	return(get_audiograph_ms_per_pixel((double)samples / sampleRate));
}

unsigned get_audiograph_ms_per_pixel(double duration_s) {
	return(duration_s > 30 * 60 ? 160 :
	       duration_s > 10 * 60 ? 80 :
	       duration_s > 5 * 60 ? 40 : 20);
}


/*uint64_t convert_srcmac_ll(ether_header *header_eth) {
	if (header_eth != NULL) {
		uint64_t converted = 0;
		converted += (unsigned char) header_eth->ether_shost[0];
		for (int i = 1; i < 6; i++) {
			converted <<= 8;
			converted += (unsigned char) header_eth->ether_shost[i];
		}
		return (converted);
	}
	//No ether header = src mac 0
	return (0);
}
*/


/* obsolete
bool cloud_now_activecheck() {
	struct timeval timenow;
	gettimeofday(&timenow,NULL);
	if (getDifTime(&cloud_last_activecheck) / 1000000 >= opt_cloud_activecheck_period) {	//in sec
		return(true);
	}
	return(false);
}

void cloud_activecheck_set() {
	gettimeofday(&cloud_last_activecheck, NULL);
}

void cloud_activecheck_start() {
	cloud_activecheck_inprogress = true;
}

void cloud_activecheck_stop() {
	cloud_activecheck_inprogress = false;
}
bool cloud_now_timeout() {
	if (!cloud_activecheck_inprogress) return false;				//check not started yet, thus no timeout possible

	struct timeval timenow;
	gettimeofday(&timenow,NULL);
	if (getDifTime(&cloud_last_activecheck) / 1000000 >= cloud_activecheck_timeout) {//in sec
		return(true);
	}
	return(false);
}

void cloud_activecheck_success() {
	if (verbosity) syslog(LOG_DEBUG, "Cloud activecheck Success - disabling activecheck for next %isec.",opt_cloud_activecheck_period);
	cloud_activecheck_stop();
}
*/


string getSystemTimezone(int method) {
	string timezone;
	for(int _method = 1; _method <= 3; _method++) {
		if(method && method != _method) {
			continue;
		}
		switch(_method) {
		case 1: {
			char link[1000];
			ssize_t sizeLink = readlink("/etc/localtime", link, sizeof(link));
			if(sizeLink > 0) {
				link[sizeLink] = 0;
				timezone = reg_replace(link, ".*zoneinfo/(.*)", "$1", __FILE__, __LINE__);
			}
			}
			break;
		case 2: {
			FILE *timezone_file = fopen("/etc/timezone", "r");
			if(timezone_file) {
				char tz[1000];
				if(fgets(tz, sizeof(tz), timezone_file)) {
					if(tz[strlen(tz) - 1] == '\n') {
						tz[strlen(tz) - 1] = 0;
					}
					if(tz[0]) {
						timezone  = tz;
					}
				}
				fclose(timezone_file);
			}
			}
			break;
		case 3: {
			FILE *clock_file = fopen("/etc/sysconfig/clock", "r");
			if(clock_file) {
				char line[1000];
				while(fgets(line, sizeof(line), clock_file)) {
					if(line[strlen(line) - 1] == '\n') {
						line[strlen(line) - 1] = 0;
					}
					if(!strncmp(line, "ZONE=", 5)) {
						timezone = reg_replace(line, "ZONE=\"(.*)\"", "$1", __FILE__, __LINE__);
						if(timezone.length()) {
							break;
						}
					}
				}
				fclose(clock_file);
			}
			}
			break;
		}
		if(timezone.length()) {
			timezone = trim(timezone);
			find_and_replace(timezone, " ", "_");
			break;
		}
	}
	return(timezone);
}


#if HEAP_ITEM_STACK_TYPE_VOID && HEAP_ITEM_STACK_TLS
volatile unsigned cHeapItemsPointerStack::slot_id_used = 0;
volatile int cHeapItemsPointerStack::slot_id_sync = 0;
#endif


cThreadMonitor::cThreadMonitor() {
	_sync = 0;
	_sync_sessions = 0;
}

cThreadMonitor::~cThreadMonitor() {
	for(std::map<int, sSession*>::iterator it = sessions.begin();
	    it != sessions.end(); ++it) {
		delete it->second;
	}
}

void cThreadMonitor::registerThread(int tid, const char *description) {
	sThread *thread = new FILE_LINE(0) sThread;
	thread->tid = tid;
	thread->thread = pthread_self();
	thread->description = description;
	thread->orig_scheduler = -1;
	thread->orig_priority = -1;
	thread->usleep_sum = 0;
	thread->packets_cnt_in = 0;
	thread->packets_cnt_out = 0;
	thread->packets_size_in = 0;
	thread->packets_size_out = 0;
	thread->buffer_push_cnt_all = 0;
	thread->buffer_push_sum_usleep_full_loop = 0;
	tm_lock();
	threads[thread->tid] = thread;
	tm_unlock();
}

void cThreadMonitor::unregisterThread(int tid) {
	tm_lock();
	map<int, sThread*>::iterator iter = threads.find(tid);
	if(iter != threads.end()) {
		bool enable_sniffer_threads_ext = false;
		if(sverb.sniffer_threads_ext) {
			enable_sniffer_threads_ext = true;
		}
		if(!enable_sniffer_threads_ext) {
			delete iter->second;
		}
		threads.erase(iter);
	}
	tm_unlock();
}

cThreadMonitor::sThread *cThreadMonitor::getSelfThread() {
	sThread *thread = NULL;
	tm_lock();
	map<int, sThread*>::iterator iter = threads.find(get_unix_tid());
	if(iter != threads.end()) {
		thread = iter->second;
	}
	tm_unlock();
	return(thread);
}

cThreadMonitor::sThread *cThreadMonitor::getSelfThreadData() {
	extern cThreadMonitor threadMonitor;
	return(threadMonitor.getSelfThread());
}

void cThreadMonitor::setSchedPolPriority(int indexPstat) {
	extern string opt_sched_pol_auto;
	extern int opt_sched_pol_auto_heap_limit;
	extern int opt_sched_pol_auto_cpu_limit;
	extern cBuffersControl buffersControl;
	if(buffersControl.getPerc_pb_used() + buffersControl.getPerc_pb_trash() < opt_sched_pol_auto_heap_limit) {
		return;
	}
	int sched_type;
	int priority;
	if(!parse_sched_type_priority(opt_sched_pol_auto.c_str(), &sched_type, &priority)) {
		return;
	}
	list<sDescrCpuPerc> descrPerc;
	tm_lock();
	map<int, sThread*>::iterator iter;
	for(iter = threads.begin(); iter != threads.end(); iter++) {
		double cpu_perc = this->getCpuUsagePerc(iter->second, &iter->second->stat[indexPstat]);
		if(cpu_perc > 0) {
			sDescrCpuPerc dp;
			strcpy_null_term(dp.description, iter->second->description.c_str());
			dp.tid = iter->second->tid;
			dp.cpu_perc = cpu_perc;
			descrPerc.push_back(dp);
		}
	}
	tm_unlock();
	ostringstream outStr;
	descrPerc.sort();
	list<sDescrCpuPerc>::iterator iter_dp;
	for(iter_dp = descrPerc.begin(); iter_dp != descrPerc.end(); iter_dp++) {
		if(iter_dp->cpu_perc >= opt_sched_pol_auto_cpu_limit) {
			tm_lock();
			map<int, sThread*>::iterator iter = threads.find(iter_dp->tid);
			if(iter != threads.end()) {
				sThread *thread = iter->second;
				if(thread->orig_scheduler == -1 && thread->orig_priority == -1) {
					thread->orig_scheduler = sched_getscheduler(thread->tid);
					sched_param sch_param;
					sched_getparam(thread->tid, &sch_param);
					thread->orig_priority = sch_param.sched_priority;
				}
				sched_param sch_param;
				sched_getparam(thread->tid, &sch_param);
				if(sched_type != sched_getscheduler(thread->tid) ||
				   priority != sch_param.sched_priority) {
					pthread_set_priority(thread->thread, thread->tid, sched_type, priority);
				}
			}
			tm_unlock();
		} else {
			break;
		}
	}
}

void cThreadMonitor::collect(int indexPstat, sSnapshot *out, int outputFlags, bool collectExt) {
	if(!out) {
		return;
	}
	*out = sSnapshot();
	u_int64_t time_us = ::getTimeUS();
	bool has_delta = false;
	tm_lock();
	out->threads_total = (int)threads.size();
	map<int, sThread*>::iterator iter;
	for(iter = threads.begin(); iter != threads.end(); iter++) {
		out->all_tids[iter->second->tid] = iter->second->description;
		sDescrCpuPerc dp;
		double cpu_perc = 0;
		int use_counter = evalThreadStat(iter->second, &iter->second->stat[indexPstat], &dp, outputFlags, time_us, &cpu_perc, collectExt);
		if(cpu_perc >= 0) {
			has_delta = true;
		}
		if(use_counter > 0) {
			out->sum_cpu += dp.cpu_perc;
			if(dp.state == 'D') {
				out->d_state_count++;
			}
			out->threads.push_back(dp);
		}
	}
	tm_unlock();
	if(!(outputFlags & _of_no_sort)) {
		out->threads.sort();
	}
	out->valid = has_delta;
}

string cThreadMonitor::output(int indexPstat, int outputFlags, int cpu_perc_min, int columns) {
	sSnapshot snap;
	bool collectExt = !(outputFlags & _of_line) || (outputFlags & _of_json) || (outputFlags & _of_only_traffic);
	collect(indexPstat, &snap, outputFlags, collectExt);
	return(formatOutput(snap, outputFlags, cpu_perc_min, columns));
}

// Session-based output method
string cThreadMonitor::output(int uid, int outputFlags, bool useSession, int columns) {
	if(!useSession || uid <= 0) {
		// Fallback to legacy method with slot 0
		return output(0, outputFlags, 0, columns);
	}

	// Clean up old sessions periodically
	cleanupSessions();

	sSnapshot snap;
	u_int64_t time_us = ::getTimeUS();

	tm_lock();
	sessions_lock();

	sSession *session = getOrCreateSession(uid);
	session->last_access_us = time_us;
	snap.threads_total = (int)threads.size();
	
	for(std::map<int, sThread*>::iterator iter = threads.begin(); iter != threads.end(); ++iter) {
		sThreadStatData *stat = getOrCreateSessionThreadData(session, iter->second->tid);
		sDescrCpuPerc dp;
		double cpu_perc = 0;
		int use_counter = evalThreadStat(iter->second, stat, &dp, outputFlags, time_us, &cpu_perc);
		if(cpu_perc >= 0) {
			snap.valid = true;
		}
		if(use_counter > 0) {
			snap.sum_cpu += dp.cpu_perc;
			if(dp.state == 'D') {
				snap.d_state_count++;
			}
			snap.threads.push_back(dp);
		}
	}

	sessions_unlock();
	tm_unlock();
	if(!(outputFlags & _of_no_sort)) {
		snap.threads.sort();
	}
	
	return(formatOutput(snap, outputFlags, 0, columns));
}

string cThreadMonitor::formatOutput(const sSnapshot &snap, int outputFlags, int cpu_perc_min, int columns) {
	double sum_cpu = snap.sum_cpu;
	int d_count = snap.d_state_count;
	if(outputFlags & _of_json) {
		JsonExport json;
		json.add("cpu_all", sum_cpu);
		json.add("d_state_count", d_count);
		json.add("cpu_count", get_cpu_count());
		json.add("cpu_ht", get_cpu_ht());
		double la_1, la_5, la_15;
		getLoadAvg(&la_1, &la_5, &la_15);
		json.add("la_1", la_1);
		json.add("la_5", la_5);
		json.add("la_15", la_15);
		JsonExport *threads = json.addArray("threads");
		for(list<sDescrCpuPerc>::const_iterator iter_dp = snap.threads.begin(); iter_dp != snap.threads.end(); iter_dp++) {
			if(iter_dp->cpu_perc < cpu_perc_min && iter_dp->state != 'D') {
				continue;
			}
			if((outputFlags & _of_only_traffic) &&
			   !(iter_dp->traffic.packets_cnt_in > 0 || iter_dp->traffic.packets_cnt_out > 0)) {
				continue;
			}
			JsonExport *thread = threads->addObject(NULL);
			thread->add("description", iter_dp->description);
			thread->add("tid", iter_dp->tid);
			thread->add("cpu_perc", iter_dp->cpu_perc);
			if(iter_dp->state) {
				thread->add("state", string(1, iter_dp->state));
			}
			int sched_type = sched_getscheduler(iter_dp->tid);
			sched_param sch_param;
			sched_getparam(iter_dp->tid, &sch_param);
			thread->add("sched_type", get_sched_type_str(sched_type));
			thread->add("sched_priority", sch_param.sched_priority);
			if(sched_type == SCHED_OTHER && sch_param.sched_priority == 0) {
				thread->add("nice", getpriority(PRIO_PROCESS, iter_dp->tid));
			}
			thread->add("cs_non_voluntary", iter_dp->cs.non_voluntary);
			thread->add("cs_voluntary", iter_dp->cs.voluntary);
			if(iter_dp->cs.voluntary) {
				thread->add("cs_ratio", (double)iter_dp->cs.non_voluntary / iter_dp->cs.voluntary);
			}
			if(iter_dp->usleep && iter_dp->time_us) {
				thread->add("usleep_perc", (double)iter_dp->usleep / iter_dp->time_us * 100);
			}
			const sTraffic *iter_tr = &iter_dp->traffic;
			if(iter_tr->packets_cnt_in > 0 || iter_tr->packets_cnt_out > 0) {
				JsonExport *traffic = thread->addObject("traffic");
				traffic->add("packets_in", iter_tr->packets_cnt_in);
				traffic->add("packets_out", iter_tr->packets_cnt_out);
				traffic->add("bytes_in", iter_tr->packets_size_in);
				traffic->add("bytes_out", iter_tr->packets_size_out);
				traffic->add("time_us", iter_tr->time_us);
			}
			const sBufferPush *iter_bp = &iter_dp->buffer_push;
			if(iter_bp->cnt_all > 0) {
				JsonExport *buffer_push = thread->addObject("buffer_push");
				buffer_push->add("cnt_all", iter_bp->cnt_all);
				buffer_push->add("sum_usleep_full_loop", iter_bp->sum_usleep_full_loop);
				buffer_push->add("time_us", iter_bp->time_us);
			}
		}
		return(json.getJson());
	}
	ostringstream outStr;
	int counter = 0;
	int maxDescrLength = 45;
	for(list<sDescrCpuPerc>::const_iterator iter_dp = snap.threads.begin(); iter_dp != snap.threads.end(); iter_dp++) {
		if(iter_dp->cpu_perc < cpu_perc_min && iter_dp->state != 'D') {
			continue;
		}
		if((outputFlags & _of_only_traffic) &&
		   !(iter_dp->traffic.packets_cnt_in > 0 || iter_dp->traffic.packets_cnt_out > 0)) {
			continue;
		}
		if(!(outputFlags & _of_line)) {
			outStr << fixed
			       << setw(maxDescrLength) << left << string(iter_dp->description).substr(0, maxDescrLength)
			       << " (" << setw(7) << right << iter_dp->tid << ") : "
			       << setprecision(1) << setw(5) << right << iter_dp->cpu_perc;
			// scheduler / priority
			int sched_type;
			sched_param sch_param;
			sched_type = sched_getscheduler(iter_dp->tid);
			sched_getparam(iter_dp->tid, &sch_param);
			if(sched_type != SCHED_OTHER || sch_param.sched_priority != 0) {
				outStr << "  " << setw(5) << left << get_sched_type_str(sched_type)
				       << " " << setw(3) << right << sch_param.sched_priority;
			} else {
				int priority = getpriority(PRIO_PROCESS, iter_dp->tid);
				if(priority != 0) {
					outStr << "  " << setw(5) << left << priority << setw(4) << " ";
				} else {
					outStr << setw(11) << " ";
				}
			}
			// nonvoluntary / voluntary
			outStr << "  ";
			if(iter_dp->cs.non_voluntary > 1e9) {
				outStr << right << scientific << setprecision(2)
				       << (double)iter_dp->cs.non_voluntary;
			} else {
				outStr << right << setw(8)
				       << iter_dp->cs.non_voluntary;
			}
			outStr << " / ";
			if(iter_dp->cs.voluntary > 1e9) {
				outStr << right << scientific << setprecision(2)
				       << (double)iter_dp->cs.voluntary;
			} else {
				outStr << right << setw(8)
				       << iter_dp->cs.voluntary;
			}
			if(iter_dp->cs.voluntary) {
				outStr << " / "
				       << right << setprecision(3) << setw(7)
				       << ((double)iter_dp->cs.non_voluntary / iter_dp->cs.voluntary);
			} else {
				outStr << setw(10) << " ";
			}
			if(sverb.sniffer_threads_ext) {
				// usleep
				outStr << "  ";
				if(iter_dp->usleep && iter_dp->time_us) {
					outStr << "us " << right << setw(5) << setprecision(1) 
					       << ((double)iter_dp->usleep / iter_dp->time_us * 100) << "% ";
				} else {
					outStr << setw(10) << " ";
				}
				// buffer push
				outStr << "  ";
				const sBufferPush *iter_bp = &iter_dp->buffer_push;
				if(iter_bp->cnt_all > 0) {
				       outStr << "bf" << right << setw(6) << setprecision(1) << ((double)iter_bp->sum_usleep_full_loop / iter_bp->time_us * 100) << "%";
				} else {
					outStr << setw(9) << " ";
				}
				if(sverb.sniffer_threads_ext > 1) {
					// traffic
					outStr << "  ";
					const sTraffic *iter_tr = &iter_dp->traffic;
					if(iter_tr->packets_cnt_in > 0 || iter_tr->packets_cnt_out > 0) {
					       outStr << " " << setw(5) << right << format_metric((double)iter_tr->packets_cnt_in / iter_tr->time_us * 1e6, 3, "--- ") << "p"
						      << " " << setw(5) << right << format_metric((double)iter_tr->packets_size_in * 8 / iter_tr->time_us * 1e6, 3, "--- ") << "b"
						      << " -> "
						      << " " << setw(5) << right << format_metric((double)iter_tr->packets_cnt_out / iter_tr->time_us * 1e6, 3, "--- ") << "p"
						      << " " << setw(5) << right << format_metric((double)iter_tr->packets_size_out * 8 / iter_tr->time_us * 1e6, 3, "--- ") << "b";
					} else {
						outStr << setw(32) << " ";
					}
				}
			}
			//
			++counter;
			if(!(counter % columns)) {
				outStr << endl;
			} else {
				outStr << "  |  ";
			}
		} else {
			if(counter) {
				outStr << "; ";
			}
			outStr << string(iter_dp->description).substr(0, maxDescrLength)
			       << " (" << iter_dp->tid << "): "
			       << fixed << setprecision(1) << iter_dp->cpu_perc;
			if(iter_dp->state == 'D') {
				outStr << " D";
			}
			++counter;
		}
	}
	if(!(outputFlags & _of_line)) {
		if(counter % 2) {
			outStr << endl;
		}
		outStr << "CPU ALL : " << setprecision(1) << setw(5) << sum_cpu;
		if(d_count) {
			outStr << "  D:" << d_count;
		}
		outStr << endl;
	} else {
		ostringstream outStrComplete;
		if(sum_cpu) {
			outStrComplete << "ALL: " << fixed << setprecision(1) << sum_cpu;
			if(d_count) {
				outStrComplete << " D: " << d_count;
			}
			outStrComplete << "; " << outStr.str();
			return(outStrComplete.str());
		}
	}
	return(outStr.str());
}

cThreadMonitor::sSession* cThreadMonitor::getOrCreateSession(int uid) {
	std::map<int, sSession*>::iterator it = sessions.find(uid);
	if(it != sessions.end()) {
		return it->second;
	}
	sSession *session = new sSession();
	sessions[uid] = session;
	return session;
}

cThreadMonitor::sThreadStatData* cThreadMonitor::getOrCreateSessionThreadData(sSession *session, int tid) {
	std::map<int, sThreadStatData*>::iterator it = session->thread_data.find(tid);
	if(it != session->thread_data.end()) {
		return it->second;
	}
	sThreadStatData *data = new sThreadStatData();
	session->thread_data[tid] = data;
	return data;
}

void cThreadMonitor::cleanupSessions(u_int64_t max_age_us) {
	u_int64_t now = ::getTimeUS();
	sessions_lock();
	std::map<int, sSession*>::iterator it = sessions.begin();
	while(it != sessions.end()) {
		if(now - it->second->last_access_us > max_age_us) {
			delete it->second;
			sessions.erase(it++);
		} else {
			++it;
		}
	}
	sessions_unlock();
}

int cThreadMonitor::evalThreadStat(sThread *thread, sThreadStatData *stat, sDescrCpuPerc *dp, int outputFlags, u_int64_t time_us, double *cpu_perc, bool collectExt) {
	int use_counter = (outputFlags & _of_all) ? 1 : 0;
	*cpu_perc = this->getCpuUsagePerc(thread, stat);
	if(*cpu_perc > 0) {
		++use_counter;
	}
	strcpy_null_term(dp->description, thread->description.c_str());
	dp->tid = thread->tid;
	dp->cpu_perc = *cpu_perc > 0 ? *cpu_perc : 0;
	dp->state = stat->pstat[0].state;
	if(dp->state == 'D') {
		++use_counter;
	}
	if(collectExt) {
		dp->cs = this->getContextSwitches(thread, stat);
		dp->time_us = this->getTimeUS(thread, stat);
		dp->usleep = this->getUsleep(thread, stat);
		if(evalTraffic(thread, &dp->traffic, stat, time_us)) {
			++use_counter;
		}
		if(evalBufferPush(thread, &dp->buffer_push, stat, time_us)) {
			++use_counter;
		}
	}
	return(use_counter);
}

double cThreadMonitor::getCpuUsagePerc(sThread *thread, sThreadStatData *stat) {
	if(stat->pstat[0].cpu_total_time) {
		stat->pstat[1] = stat->pstat[0];
	}
	pstat_get_data(thread->tid, stat->pstat);
	double ucpu_usage, scpu_usage;
	if(stat->pstat[0].cpu_total_time && stat->pstat[1].cpu_total_time) {
		pstat_calc_cpu_usage_pct(
			&stat->pstat[0], &stat->pstat[1],
			&ucpu_usage, &scpu_usage);
		return(ucpu_usage + scpu_usage);
	}
	return(-1);
}

cProcessMonitor::cProcessMonitor() {
	memset(&prev_cpu_times, 0, sizeof(prev_cpu_times));
	prev_cpu_times_valid = false;
}

bool cProcessMonitor::collect(sSnapshot *out, int outputFlags) {
	if(!out) {
		return(false);
	}
	*out = sSnapshot();
	unsigned long long int total_cpu_time = pstat_get_total_cpu_time();
	if(!total_cpu_time) {
		return(false);
	}
	int self_pid = getpid();
	DIR *dp = opendir("/proc");
	if(!dp) {
		return(false);
	}
	for(map<int, sProcessStatData>::iterator iter = processes.begin(); iter != processes.end(); iter++) {
		iter->second.seen = false;
	}
	dirent *de;
	while((de = readdir(dp)) != NULL) {
		if(de->d_name[0] < '0' || de->d_name[0] > '9') {
			continue;
		}
		int pid = atoi(de->d_name);
		if(pid <= 0) {
			continue;
		}
		char comm[256];
		pstat_data pstat;
		if(!pstat_get_data_pid(pid, &pstat, comm, sizeof(comm))) {
			continue;
		}
		pstat.cpu_total_time = total_cpu_time;
		sProcessStatData *data = &processes[pid];
		data->pstat_prev = data->pstat_curr;
		data->pstat_curr = pstat;
		data->comm = comm;
		data->seen = true;
	}
	closedir(dp);
	static double jiffytime = 0;
	if(jiffytime == 0) {
		jiffytime = 1.0 / sysconf(_SC_CLK_TCK) * 100;
	}
	int cpu_count = get_cpu_count();
	out->cpu_count = cpu_count;
	bool has_delta = false;
	map<int, sProcessStatData>::iterator iter = processes.begin();
	while(iter != processes.end()) {
		if(!iter->second.seen) {
			processes.erase(iter++);
			continue;
		}
		sProcessStatData *data = &iter->second;
		if(data->pstat_prev.cpu_total_time &&
		   data->pstat_curr.cpu_total_time > data->pstat_prev.cpu_total_time) {
			has_delta = true;
			unsigned long long int total_time_diff = data->pstat_curr.cpu_total_time - data->pstat_prev.cpu_total_time;
			double cpu_perc = 100 *
				((double)(data->pstat_curr.utime_ticks + data->pstat_curr.stime_ticks -
					  data->pstat_prev.utime_ticks - data->pstat_prev.stime_ticks) / total_time_diff) *
				jiffytime * cpu_count;
			if(cpu_perc < 0) {
				cpu_perc = 0;
			}
			if(iter->first == self_pid) {
				out->sum_self += cpu_perc;
			} else if(cpu_perc > 0 || data->pstat_curr.state == 'D' || (outputFlags & cThreadMonitor::_of_all)) {
				sProcessCpuPerc pc;
				pc.pid = iter->first;
				pc.comm = data->comm;
				pc.cpu_perc = cpu_perc;
				pc.state = data->pstat_curr.state;
				if(pc.state == 'D') {
					out->d_state_count++;
				}
				out->processes.push_back(pc);
				out->sum_other += pc.cpu_perc;
			}
		}
		iter++;
	}
	out->sum_cpu = out->sum_self + out->sum_other;
	cpu_times_data cpu_times;
	if(pstat_get_cpu_times(&cpu_times)) {
		if(prev_cpu_times_valid && cpu_times.total > prev_cpu_times.total) {
			double total_diff = cpu_times.total - prev_cpu_times.total;
			out->sys_us = (double)(cpu_times.user - prev_cpu_times.user) / total_diff * 100 * cpu_count;
			out->sys_sy = (double)(cpu_times.system - prev_cpu_times.system) / total_diff * 100 * cpu_count;
			out->sys_id = (double)(cpu_times.idle - prev_cpu_times.idle) / total_diff * 100 * cpu_count;
			out->sys_wa = (double)(cpu_times.iowait - prev_cpu_times.iowait) / total_diff * 100 * cpu_count;
			out->sys_valid = true;
		}
		prev_cpu_times = cpu_times;
		prev_cpu_times_valid = true;
	}
	if(!(outputFlags & cThreadMonitor::_of_no_sort)) {
		out->processes.sort();
	}
	out->valid = has_delta || out->sys_valid;
	return(true);
}

string cProcessMonitor::formatOutput(const sSnapshot &snap, int outputFlags, int cpu_perc_min) {
	if(outputFlags & cThreadMonitor::_of_json) {
		JsonExport json;
		json.add("cpu_all", snap.sum_cpu);
		json.add("cpu_self", snap.sum_self);
		json.add("cpu_other", snap.sum_other);
		json.add("d_state_count", snap.d_state_count);
		if(snap.sys_valid) {
			json.add("sys_us", snap.sys_us);
			json.add("sys_sy", snap.sys_sy);
			json.add("sys_id", snap.sys_id);
			json.add("sys_wa", snap.sys_wa);
		}
		json.add("cpu_count", snap.cpu_count);
		double la_1, la_5, la_15;
		getLoadAvg(&la_1, &la_5, &la_15);
		json.add("la_1", la_1);
		json.add("la_5", la_5);
		json.add("la_15", la_15);
		JsonExport *processes_json = json.addArray("processes");
		for(list<sProcessCpuPerc>::const_iterator iter_pc = snap.processes.begin(); iter_pc != snap.processes.end(); iter_pc++) {
			if(iter_pc->cpu_perc < cpu_perc_min && iter_pc->state != 'D') {
				continue;
			}
			JsonExport *process_json = processes_json->addObject(NULL);
			process_json->add("comm", iter_pc->comm);
			process_json->add("pid", iter_pc->pid);
			process_json->add("cpu_perc", iter_pc->cpu_perc);
			if(iter_pc->state) {
				process_json->add("state", string(1, iter_pc->state));
			}
		}
		return(json.getJson());
	}
	ostringstream outStr;
	int counter = 0;
	for(list<sProcessCpuPerc>::const_iterator iter_pc = snap.processes.begin(); iter_pc != snap.processes.end(); iter_pc++) {
		if(iter_pc->cpu_perc < cpu_perc_min && iter_pc->state != 'D') {
			continue;
		}
		if(counter) {
			outStr << "; ";
		}
		outStr << iter_pc->comm
		       << " (" << iter_pc->pid << "): "
		       << fixed << setprecision(1) << iter_pc->cpu_perc;
		if(iter_pc->state == 'D') {
			outStr << " D";
		}
		counter++;
	}
	if(snap.sum_cpu) {
		ostringstream outStrComplete;
		outStrComplete << fixed << setprecision(1) << "other: " << snap.sum_other << " + self: " << snap.sum_self << " = ALL: " << snap.sum_cpu;
		if(snap.sys_valid) {
			outStrComplete << setprecision(0) << " | sys us: " << snap.sys_us << " sy: " << snap.sys_sy << " (us+sy: " << (snap.sys_us + snap.sys_sy) << ") id: " << snap.sys_id << " wa: " << snap.sys_wa;
		}
		if(snap.d_state_count) {
			outStrComplete << " D: " << snap.d_state_count;
		}
		outStrComplete << "; " << outStr.str();
		return(outStrComplete.str());
	}
	return(outStr.str());
}

string cProcessMonitor::output(int outputFlags, int cpu_perc_min) {
	sSnapshot snap;
	if(!collect(&snap, outputFlags)) {
		return("");
	}
	return(formatOutput(snap, outputFlags, cpu_perc_min));
}

context_switches_data cThreadMonitor::getContextSwitches(sThread *thread, sThreadStatData *stat) {
	if(stat->cs[0].voluntary || stat->cs[0].non_voluntary) {
		stat->cs[1] = stat->cs[0];
	}
	context_switches_get_data(thread->tid, stat->cs);
	context_switches_data rslt = { 0, 0 };
	if(stat->cs[0].voluntary || stat->cs[0].non_voluntary) {
		rslt = get_context_switches(&stat->cs[0], &stat->cs[1]);
	}
	return(rslt);
}

u_int64_t cThreadMonitor::getUsleep(sThread *thread, sThreadStatData *stat) {
	u_int64_t rslt = thread->usleep_sum - stat->usleep_sum_last;
	stat->usleep_sum_last = thread->usleep_sum;
	return(rslt);
}

u_int64_t cThreadMonitor::getTimeUS(sThread *thread, sThreadStatData *stat) {
	if(stat->last_time_us[0]) {
		stat->last_time_us[1] = stat->last_time_us[0];
	}
	stat->last_time_us[0] = ::getTimeUS();
	return(stat->last_time_us[1] ?
		stat->last_time_us[0] - stat->last_time_us[1] :
		0);
}

bool cThreadMonitor::evalTraffic(sThread *thread, sTraffic *traffic, sThreadStatData *stat, u_int64_t time_us) {
	bool rslt = false;
	if(thread->packets_cnt_in > 0 || thread->packets_cnt_out > 0) {
		traffic->packets_cnt_in = thread->packets_cnt_in - stat->packets_cnt_in_last;
		traffic->packets_cnt_out = thread->packets_cnt_out - stat->packets_cnt_out_last;
		if(traffic->packets_cnt_in > 0 || traffic->packets_cnt_out > 0) {
			traffic->packets_size_in = thread->packets_size_in - stat->packets_size_in_last;
			traffic->packets_size_out = thread->packets_size_out - stat->packets_size_out_last;
			traffic->time_us = time_us - stat->packets_last_time_us;
			stat->packets_cnt_in_last = thread->packets_cnt_in;
			stat->packets_cnt_out_last = thread->packets_cnt_out;
			stat->packets_size_in_last = thread->packets_size_in;
			stat->packets_size_out_last = thread->packets_size_out;
			rslt = true;
		}
	}
	stat->packets_last_time_us = time_us;
	return(rslt);
}

bool cThreadMonitor::evalBufferPush(sThread *thread, sBufferPush *buffer_push, sThreadStatData *stat, u_int64_t time_us) {
	bool rslt = false;
	if(thread->buffer_push_cnt_all > 0) {
		buffer_push->cnt_all = thread->buffer_push_cnt_all - stat->buffer_push_cnt_all_last;
		buffer_push->sum_usleep_full_loop = thread->buffer_push_sum_usleep_full_loop - stat->buffer_push_sum_usleep_full_loop_last;
		if(buffer_push->cnt_all > 0) {
			buffer_push->time_us = time_us - stat->buffer_push_last_time_us;
			stat->buffer_push_cnt_all_last = thread->buffer_push_cnt_all;
			stat->buffer_push_sum_usleep_full_loop_last = thread->buffer_push_sum_usleep_full_loop;
			rslt = true;
		}
	}
	stat->buffer_push_last_time_us = time_us;
	return(rslt);
}


void cCsv::sRow::dump() {
	for(unsigned i = 0; i < this->size(); i++) {
		cout << (*this)[i];
		cout << " | ";
	}
}

void cCsv::sTable::dump() {
	for(unsigned i = 0; i < this->size(); i++) {
		cout << (i + 1) << " : ";
		(*this)[i].dump();
		cout << endl;
	}
}

cCsv::cCsv() {
	fieldSeparator = ',';
	firstRowContainFieldNames = false;
}

cCsv::~cCsv() {
	table.clear();
}

void cCsv::setFirstRowContainFieldNames(bool firstRowContainFieldNames) {
	this->firstRowContainFieldNames = firstRowContainFieldNames;
}

void cCsv::setFieldSeparator(char fieldSeparator) {
	this->fieldSeparator = fieldSeparator;
}

int cCsv::load(const char *fileName, sTable *table) {
	if(!table) {
		table = &this->table;
	}
	table->clear();
	FILE *file = fopen(fileName, "r");
	if(!file) {
		return(-1);
	}
	unsigned inputRowBuffLength = 100000;
	char *inputRowBuff = new FILE_LINE(38037) char[inputRowBuffLength + 1];
	inputRowBuff[inputRowBuffLength] = 0;
	string inputRow;
	unsigned counterLines = 0;
	while(fgets(inputRowBuff, inputRowBuffLength, file)) {
		if(!counterLines) {
			if(strlen(inputRowBuff) > 4 && !strncmp(inputRowBuff, "sep=", 4) &&
			   (inputRowBuff[4] == ',' || inputRowBuff[4] == ';')) {
				fieldSeparator = inputRowBuff[4];
				++counterLines;
				continue;
			}
		}
		inputRow += inputRowBuff;
		sRow row;
		eExplodeRowResult elr = this->explodeRow(inputRow.c_str(), &row);
		switch(elr) {
		case elr_ok:
			table->push_back(row);
			inputRow.resize(0);
		case elr_incomplete:
			break;
		case elr_fail:
			inputRow.resize(0);
			break;
		}
		++counterLines;
	}
	delete [] inputRowBuff;
	fclose(file);
	return(table->size());
}

cCsv::eExplodeRowResult cCsv::explodeRow(const char *line, sRow *row) {
	bool incomplete = false;
	row->clear();
	unsigned lengthLine = strlen(line);
	while(lengthLine &&
	      (line[lengthLine - 1] == '\r' || line[lengthLine - 1] == '\n')) {
		--lengthLine;
	}
	unsigned pos = 0;
	while(pos < lengthLine) {
		string cell;
		string separator = string(1, fieldSeparator);
		if(line[pos] == '"') {
			separator = string(1, '"') + string(1, fieldSeparator);
			++pos;
		}
		const char *posSep_ptr = strstr(line + pos, separator.c_str());
		if(posSep_ptr) {
			unsigned posSep = posSep_ptr - line;
			cell = string(line + pos, posSep - pos);
			if(separator[0] == '"') {
				this->normalizeCellWithQuotationBorder(&cell);
			}
			row->push_back(cell);
			pos = posSep + separator.length();
		} else {
			cell = string(line + pos, lengthLine - pos);
			if(separator[0] == '"') {
				if(cell[cell.length() - 1] == '"') {
					cell.resize(cell.length() - 1);
				} else {
					incomplete = true;
				}
				this->normalizeCellWithQuotationBorder(&cell);
			}
			row->push_back(cell);
			break;
		}
	}
	return(row->size() ?
		(incomplete ? elr_incomplete : elr_ok) :
		elr_fail);
}

void cCsv::normalizeCellWithQuotationBorder(string *cell) {
	find_and_replace(*cell, "“", "\"");
	find_and_replace(*cell, "\"\"", "\"");
	if(cell->length() >= 3 &&
	   cell->substr(0, 2) == "=\"" &&
	   (*cell)[cell->length() - 1] == '"') {
		*cell = cell->substr(2, cell->length() - 3);
	}
}

unsigned cCsv::getRowsCount() {
	return(firstRowContainFieldNames ?
		(table.size() > 1 ? table.size() - 1 : 0) :
		table.size());
}

void cCsv::getRow(unsigned numRow, list<string> *row) {
	row->clear();
	if(numRow > getRowsCount()) {
		return;
	}
	sRow *selectedRow = &table[numRow - 1];
	for(unsigned i = 0; i < selectedRow->size(); i++) {
		row->push_back((*selectedRow)[i]);
	}
}

void cCsv::getRow(unsigned numRow, map<string, string> *row) {
	row->clear();
	if(numRow > getRowsCount() ||
	   !firstRowContainFieldNames) {
		return;
	}
	sRow *headerRow = &table[0];
	sRow *selectedRow = &table[numRow];
	for(unsigned i = 0; i < headerRow->size(); i++) {
		(*row)[(*headerRow)[i]] = i < selectedRow->size() ? (*selectedRow)[i] : "";
	}
}

void cCsv::dump() {
	table.dump();
}


bool is_ok_pcap_header(pcap_sf_pkthdr *header, pcap_sf_pkthdr *prev_header) {
	return(header->ts.tv_sec >= prev_header->ts.tv_sec && 
	       header->ts.tv_sec < prev_header->ts.tv_sec + 60 * 60 && 
	       header->caplen > 0 && header->caplen <= 65535 &&
	       header->len > 0 && header->len <= 65535);
}

void print_pcap_header(pcap_sf_pkthdr *header, const char *head, unsigned counter, unsigned filePos) {
	cout << head << ": "
	     << counter << ";"
	     << " time: " << fixed << setprecision(6) << header->ts.tv_sec + (double)header->ts.tv_usec / 1000000 << ";"
	     << " length: " << header->caplen << " / " << header->len << ";"
	     << " filepos: " << filePos << ";"
	     << endl;
}

void read_pcap(const char *pcapFileName) {
	FILE *pcapFile = fopen(pcapFileName, "r");
	if(!pcapFile) {
		return;
	}
	unsigned long filePos = 0;
	pcap_file_header hdr;
	unsigned c = fread(&hdr, 1, sizeof(hdr), pcapFile);
	if(!c) {
		fclose(pcapFile);
		return;
	}
	filePos += sizeof(hdr);
	cout << "HEADER:"
	     << " magic: " << hdr.magic << ";"
	     << " version: " << hdr.version_major << " / " << hdr.version_minor  << ";"
	     << " snaplen: " << hdr.snaplen  << ";"
	     << " linktype: " << hdr.linktype << ";"
	     << endl;
	unsigned packetBufferLengthMax = 1000000;
	unsigned packetBufferLength = 0;
	char *packetBuffer = new FILE_LINE(38038) char[packetBufferLengthMax];
	char *packetBufferPos = packetBuffer;
	unsigned int packetCounter = 0;
	while(true) {
		if(packetBufferLength < packetBufferLengthMax / 2) {
			char *packetBufferCopy = new FILE_LINE(38039) char[packetBufferLengthMax];
			memcpy(packetBufferCopy, packetBufferPos, packetBufferLength);
			delete [] packetBuffer;
			packetBuffer = packetBufferCopy;
			packetBufferPos = packetBuffer;
			c = fread(packetBuffer + packetBufferLength, 1, packetBufferLengthMax - packetBufferLength, pcapFile);
			packetBufferLength += c;
		}
		if(packetBufferLength < sizeof(pcap_sf_pkthdr)) {
			break;
		}
		pcap_sf_pkthdr *phdr = (pcap_sf_pkthdr*)packetBufferPos;
		++packetCounter;
		print_pcap_header(phdr, "PACKET", packetCounter, filePos);
		unsigned ph_length = sizeof(pcap_sf_pkthdr) + phdr->caplen;
		if(packetBufferLength > ph_length) {
			pcap_sf_pkthdr *phdr_next = (pcap_sf_pkthdr*)(packetBufferPos + ph_length);
			if(!is_ok_pcap_header(phdr_next, phdr)) {
				bool find_xphdr = false;
				for(unsigned i = 1; i < packetBufferLength; i++) {
					pcap_sf_pkthdr *xphdr = (pcap_sf_pkthdr*)(packetBufferPos + i);
					if(is_ok_pcap_header(xphdr, phdr)) {
						print_pcap_header(xphdr, "find packet", i, filePos + i);
						cout << "correct caplen to: " 
						     << i - sizeof(pcap_sf_pkthdr) 
						     << " diff: " << ((int)ph_length - (int)i)
						     << endl;
						ph_length = i;
						find_xphdr = true;
						break;
					}
				}
				if(!find_xphdr) {
					cout << "bad next packet" << endl;
					print_pcap_header(phdr_next, "bad_packet", packetCounter + 1, filePos + ph_length);
				}
			}
			packetBufferPos += ph_length;
			packetBufferLength -= ph_length;
			filePos += ph_length;
		} else {
			break;
		}
	}
	fclose(pcapFile);
	delete [] packetBuffer;
}

void close_all_fd() {
	long maxfd = sysconf(_SC_OPEN_MAX);
	int flags;
	for(int fd = 3; fd < maxfd; fd++) {
		if((flags = fcntl(fd, F_GETFD)) != -1) {
			fcntl(fd, F_SETFD, flags | FD_CLOEXEC);
		}
		close(fd);
	}
}


int spooldir_file_chmod_own(string filename) {
	return(spooldir_file_chmod_own(filename.c_str()));
}

int spooldir_file_chmod_own(const char *filename) {
	int rslt_chmod = spooldir_file_chmod(filename);
	int rslt_chown = spooldir_chown(filename);
	return(rslt_chmod ? rslt_chmod : rslt_chown);
}

int spooldir_dir_chmod_own(const char *filename) {
	int rslt_chmod = spooldir_dir_chmod(filename);
	int rslt_chown = spooldir_chown(filename);
	return(rslt_chmod ? rslt_chmod : rslt_chown);
}

int spooldir_file_chmod_own(FILE *file) {
	return(spooldir_file_chmod_own(fileno(file)));
}

int spooldir_file_chmod_own(int filehandle) {
	int rslt_chmod = spooldir_file_chmod(filehandle);
	int rslt_chown = spooldir_chown(filehandle);
	return(rslt_chmod ? rslt_chmod : rslt_chown);
}

int spooldir_file_chmod(const char *filename) {
	return(chmod(filename, spooldir_file_permission()));
}

int spooldir_dir_chmod(const char *filename) {
	return(chmod(filename, spooldir_dir_permission()));
}

int spooldir_chown(const char *filename) {
	if(spooldir_owner_id() || spooldir_group_id()) {
		return(chown(filename, spooldir_owner_id(), spooldir_group_id()));
	}
	return(0);
}

int spooldir_file_chmod(int filehandle) {
	return(fchmod(filehandle, spooldir_file_permission()));
}

int spooldir_chown(int filehandle) {
	if(spooldir_owner_id() || spooldir_group_id()) {
		return(fchown(filehandle, spooldir_owner_id(), spooldir_group_id()));
	}
	return(0);
}

int spooldir_mkdir(std::string dir) {
	return(mkdir_r(dir, spooldir_dir_permission(), spooldir_owner_id(), spooldir_group_id()));
}


void hexdump(u_char *data, unsigned size) {
	if(!data) {
		size = 0;
	}
	unsigned i, j;
	for(i = 0; i < size; i += 16) {
		printf("| ");
		for (j = 0; j < 16 && (i+j) < size; ++j) {
			printf("%.2x ", data[i+j]&255);
		}
		for (; j < 16; ++j) {
			printf("   ");
		}
		printf("| |");
		for (j = 0; j < 16 && (i+j) < size; ++j) {
			if(isprint(data[i+j])) {
				printf("%c", data[i+j]);
			} else {
				printf(".");
			}
		}
		for (; j < 16; ++j) {
			printf(" ");
		}
		printf("|\n");
	}
}

string hexdump_to_string(u_char *data, unsigned size) {
	string rslt;
	if(!data) {
		size = 0;
	}
	unsigned i;
	for(i = 0; i < size; i ++) {
		char _rslt[10];
		snprintf(_rslt, sizeof(_rslt), "%.2x ", data[i]&255);
		rslt += _rslt;
	}
	return(rslt);
}

string hexdump_to_string_from_base64(const char *data) {
	int dst_length;
	u_char *dst = base64decode(data, &dst_length);
	string rslt = hexdump_to_string(dst, dst_length);
	delete [] dst;
	return(rslt);
}

unsigned file_get_rows(const char *filename, vector<string> *rows) {
	unsigned countRows = 0;
	FILE *fh = fopen(filename, "r");
	if(fh) {
		char rowbuff[10000];
		while(fgets(rowbuff, sizeof(rowbuff), fh)) {
			char *lf = strchr(rowbuff, '\n');
			if(lf) {
				*lf = 0;
			}
			rows->push_back(rowbuff);
			++countRows;
		}
		fclose(fh);
	}
	return(countRows);
}

unsigned file_get_rows(string filename, vector<string> *rows) {
	return(file_get_rows(filename.c_str(), rows));
}

vector<string> findCoredumps(int pid) {
	vector<string> coredumps;
	FILE *corePatternFile = fopen("/proc/sys/kernel/core_pattern", "r");
	if(corePatternFile) {
		char buff[1000];
		if(fgets(buff, sizeof(buff), corePatternFile)) {
			if(strchr(buff, '\n')) {
				*strchr(buff, '\n') = 0;
			}
			string corePattern = buff;
			if(corePattern.length()) {
				if(corePattern == "core") {
					extern char opt_spooldir_main[1024];
					vector<string> files = listDir(opt_spooldir_main);
					for(unsigned i = 0; i < files.size(); i++) {
						vector<string> matches;
						if(files[i] == "core" ||
						   (reg_match(files[i].c_str(), "^core\\.([0-9]+)$", &matches, true) && matches.size() &&
						    matches[1] == intToString(pid))) {
							coredumps.push_back(string(opt_spooldir_main) + "/" + files[i]);
						}
					}
				} else if(corePattern[0] == '/') {
					size_t endDirSeparatorPos = corePattern.rfind('/');
					if(endDirSeparatorPos != string::npos) {
						string corePatternDir = corePattern.substr(0, endDirSeparatorPos);
						string corePatternFile = corePattern.substr(endDirSeparatorPos + 1);
						if(corePatternDir.length() && corePatternFile.length() &&
						   (corePatternFile.find("%p") != string::npos || corePatternFile.find("%P") != string::npos)) {
							vector<string> files = listDir(corePatternDir);
							for(unsigned i = 0; i < files.size(); i++) {
								if(files[i].find(intToString(pid)) != string::npos) {
									coredumps.push_back(corePatternDir + "/" + files[i]);
								}
							}
						}
					}
				}
			}
		}
		fclose(corePatternFile);
	}
	return(coredumps);
}


cStringCache::cStringCache() {
	_sync = 0;
}

cStringCache::~cStringCache() {
	clear();
}

u_int32_t cStringCache::getId(const char *str) {
	if(!str || !*str) {
		return(0);
	}
	u_int32_t rslt = 0;
	cItem str_item;
	str_item.str = new FILE_LINE(0) string(str);
	lock();
	map<cItem, u_int32_t>::iterator iter = map_items.find(str_item);
	if(iter != map_items.end()) {
		rslt = iter->second;
	} else {
		rslt = map_items.size() + 1;
		map_items[str_item] = rslt;
		map_ids[rslt] = str_item;
		str_item.str = NULL;
	}
	unlock();
	if(str_item.str) {
		delete str_item.str;
	}
	return(rslt);
}

const char *cStringCache::getStr(u_int32_t id) {
	if(!id) {
		return(NULL);
	}
	const char *rslt = NULL;
	lock();
	map<u_int32_t, cItem>::iterator iter = map_ids.find(id);
	if(iter != map_ids.end()) {
		rslt = iter->second.str->c_str();
	}
	unlock();
	return(rslt);
}

void cStringCache::clear() {
	lock();
	map<u_int32_t, cItem>::iterator iter;
	for(iter = map_ids.begin(); iter != map_ids.end(); iter++) {
		delete iter->second.str;
	}
	map_items.clear();
	map_ids.clear();
	unlock();
}


void cEvalFormula::sValue::setFromField(void *_field) {
	SqlDb_row::SqlDb_rowField *field = (SqlDb_row::SqlDb_rowField*)_field;
	null();
	switch(field->ifv.type) {
	case SqlDb_row::_ift_int:
		v_type = _v_int;
		v._int = field->ifv.v._int;
		break;
	case SqlDb_row::_ift_int_u:
		v_type = _v_int;
		v._int = field->ifv.v._int_u;
		break;
	case SqlDb_row::_ift_double:
		v_type = _v_float;
		v._float = field->ifv.v._double;
		break;
	case SqlDb_row::_ift_ip:
		if(field->ifv.v_ip.is_v6()) {
			v_type = _v_ip;
			v._ip = &field->ifv.v_ip;
		} else {
			v_type = _v_int;
			v._int = field->ifv.v_ip.ip.v4.n;
		}
		break;
	default:
		v_type = _v_string;
		v._string = &field->content;
		break;
	}
	if(field->null) {
		v_null = true;
	}
}

void cEvalFormula::sValue::setFromDbString(sDbString *dbString) {
	null();
	switch(dbString->flags) {
	case SqlDb_row::_ift_int:
		v_type = _v_int;
		v._int = atoll(dbString->str);
		break;
	case SqlDb_row::_ift_int_u:
		v_type = _v_int;
		v._int = atoll(dbString->str);
		break;
	case SqlDb_row::_ift_double:
		v_type = _v_float;
		v._float = atof(dbString->str);
		break;
	case SqlDb_row::_ift_ip:
		{
		vmIP ip;
		ip.setFromString(dbString->str);
		if(ip.is_v6()) {
			v_type = _v_ip;
			v._ip = &ip;
		} else {
			v_type = _v_int;
			v._int = ip.ip.v4.n;
		}
		}
		break;
	case SqlDb_row::_ift_calldate:
		// TODO
		break;
	case SqlDb_row::_ift_null:
		v_type = _v_int;
		v._int = 0;
		v_null = true;
		break;
	default:
		*this = sValue(dbString->str);
		break;
	}
}

cEvalFormula::sValue cEvalFormula::sValue::arithm(sValue &v2, string oper) {
	sValue rslt;
	if(this->v_type != _v_na && v2.v_type != _v_na) {
		if(this->v_type == v2.v_type) {
			rslt.v_type = this->v_type;
			if(oper == "*") {
				switch(this->v_type) {
				case _v_int:
					rslt.v._int = this->v._int * v2.v._int;
					break;
				case _v_float:
					rslt.v._float = this->v._float * v2.v._float;
					break;
				default:
					break;
				}
			} else if(oper == "/") {
				switch(this->v_type) {
				case _v_int:
					if(v2.v._int) {
						rslt.v._int = this->v._int / v2.v._int;
					}
					break;
				case _v_float:
					if(v2.v._float) {
						rslt.v._float = this->v._float / v2.v._float;
					}
					break;
				default:
					break;
				}
			} else if(oper == "+") {
				switch(this->v_type) {
				case _v_int:
					rslt.v._int = this->v._int + v2.v._int;
					break;
				case _v_float:
					rslt.v._float = this->v._float + v2.v._float;
					break;
				default:
					break;
				}
			} else if(oper == "-") {
				switch(this->v_type) {
				case _v_int:
					rslt.v._int = this->v._int - v2.v._int;
					break;
				case _v_float:
					rslt.v._float = this->v._float - v2.v._float;
					break;
				default:
					break;
				}
			}
		} else {
			if(oper == "*") {
				rslt.v._float = this->getFloat() * v2.getFloat();
				rslt.v_type = _v_float;
			} else if(oper == "/") {
				if(v2.getFloat()) {
					rslt.v._float = this->getFloat() / v2.getFloat();
					rslt.v_type = _v_float;
				}
			} else if(oper == "+") {
				rslt.v._float = this->getFloat() + v2.getFloat();
				rslt.v_type = _v_float;
			} else if(oper == "-") {
				rslt.v._float = this->getFloat() - v2.getFloat();
				rslt.v_type = _v_float;
			}
		}
	}
	return(rslt);
}

cEvalFormula::sValue cEvalFormula::sValue::like(sValue &pattern_v) {
	if(pattern_v.v_type == _v_string && pattern_v.v._string) {
		unsigned pattern_v_length = pattern_v.v._string->length();
		if(pattern_v_length) {
			if(!pattern_v.v_str_wildcard) {
				pattern_v.v_str_wildcard = (pattern_v.v._string->find('_') != string::npos) ? 2 : 1;
				size_t pos_escape = 0;
				while((pos_escape = pattern_v.v._string->find("\\%", pos_escape)) != string::npos) {
					pattern_v.v._string->erase(pos_escape, 1);
					++pos_escape;
					--pattern_v_length;
				}
			}
			bool rslt;
			string str = this->getString().c_str();
			if((*pattern_v.v._string)[0] == '%') {
				if((*pattern_v.v._string)[pattern_v_length - 1] == '%') {
					rslt = strcasestr(str.c_str(), pattern_v.v._string->substr(1, pattern_v_length - 2).c_str()) != NULL;
				} else {
					rslt = str.length() >= pattern_v_length - 1 &&
					       !(pattern_v.v_str_wildcard == 2 ?
						  strncasecmp_wildcard(str.c_str() + str.length() - (pattern_v_length - 1), pattern_v.v._string->substr(1).c_str(), pattern_v_length - 1, "_") :
						  strncasecmp(str.c_str() + str.length() - (pattern_v_length - 1), pattern_v.v._string->substr(1).c_str(), pattern_v_length - 1));
				}
			} else if((*pattern_v.v._string)[pattern_v_length - 1] == '%') {
				rslt = !(pattern_v.v_str_wildcard == 2 ?
					  strncasecmp_wildcard(str.c_str(), pattern_v.v._string->c_str(), pattern_v_length - 1, "_") :
					  strncasecmp(str.c_str(), pattern_v.v._string->c_str(), pattern_v_length - 1));
			} else {
				rslt = !(pattern_v.v_str_wildcard == 2 ?
					  strcasecmp_wildcard(str.c_str(), pattern_v.v._string->c_str(), "_") :
					  strcasecmp(str.c_str(), pattern_v.v._string->c_str()));
			}
			return(sValue(rslt));
		}
	}
	return(sValue(false));
}

cEvalFormula::sValue cEvalFormula::e(const char *formula, unsigned pos, unsigned length, unsigned level, sSplitOperands *splitOperands,
				     int operator_level_lt, int *pos_return) {
	if(!length) {
		length = strlen(formula + pos);
	}
	unsigned pos_max = pos + length - 1;
	sValue operand1;
	while(pos <= pos_max) {
		if(debug) debug_output(level, string("*** ") + (formula + pos));
		unsigned pos_operand1_end = 0;
		sOperator *operand1_u_operator = NULL;
		sValueStr operand1_bb;
		sSplitOperands *splitOperand1 = NULL;
		if(operand1.isEmpty()) {
			operand1 = getOperand(formula, pos, pos_max, &pos_operand1_end, &operand1_u_operator, splitOperands ? &splitOperand1 : NULL);
			if(!operand1.isEmpty()) {
				if(splitOperands) {
					splitOperands->addOperand(splitOperand1);
				}
			} else {
				operand1_bb = getBracketsBlock(formula, pos, pos_max, &pos_operand1_end, &operand1_u_operator);
			}
		} else {
			pos_operand1_end = pos;
		}
		if(debug) {
			if(!operand1.isEmpty()) {
				debug_output(level, "operand_1: " + operand1.getString());
			} else if(!operand1_bb.isEmpty()) {
				debug_output(level, "operand_1: (" + operand1_bb.getString() + ")");
			}
		}
		if(!operand1_bb.isEmpty()) {
			if(specEvalBB(&operand1_bb, &operand1, level, splitOperands ? &splitOperand1 : NULL)) {
				if(splitOperands) {
					splitOperands->addOperand(splitOperand1);
				}
				if(debug) debug_output(level, "operand_1_rslt: " + operand1.getString());
			} else {
				if(splitOperands) {
					splitOperand1 = new FILE_LINE(0) sSplitOperands(0);
				}
				operand1 = e(operand1_bb.str, operand1_bb.pos, operand1_bb.length, level + 1, splitOperands ? splitOperand1 : NULL);
				if(splitOperands) {
					splitOperands->addOperand(splitOperand1);
				}
				if(debug) debug_output(level, "operand_1_rslt: " + operand1.getString());
			}
		}
		if(operand1.isEmpty()) {
			return(sValue());
		} else if(operand1_u_operator) {
			operand1 = e_u_operator(operand1, operand1_u_operator);
			if(splitOperands) {
				splitOperands->u_operators[splitOperands->operands_count - 1] = operand1_u_operator->e_oper;
			}
			if(debug) debug_output(level, "operand_1_rslt: (" + string(operand1_u_operator->oper) + ") " + operand1.getString());
		}
		unsigned pos_operator1_end = 0;
		sOperator *operator1 = getB_Operator(formula, pos_operand1_end, pos_max, &pos_operator1_end);
		if(!operator1) {
			return(operand1);
		} else {
			if(pos_return &&
			   operator_level_lt >= 0 &&
			   operator1->level >= (unsigned)operator_level_lt) {
				 *pos_return = pos_operand1_end;
				 if(debug) debug_output(level, "<-");
				 return(operand1);
			}
			if(splitOperands) {
				splitOperands->b_operators[splitOperands->operands_count - 1] = operator1->e_oper;
			}
			if(debug) debug_output(level, "operator_1: " + string(operator1->oper) + " / " + intToString(operator1->level));
		}
		if(!splitOperands &&
		   (((operator1->flags & sOperator::_short_eval_and) && !operand1.getBool()) ||
		    ((operator1->flags & sOperator::_short_eval_or) && operand1.getBool()))) {
			if(debug) debug_output(level, "RSLT (short eval): " + operand1.getString());
			return(operand1);
		}
		unsigned pos_operand2_end = 0;
		sOperator *operand2_u_operator = NULL;
		sValueStr operand2_bb;
		sSplitOperands *splitOperand2 = NULL;
		sValue operand2 = getOperand(formula, pos_operator1_end, pos_max, &pos_operand2_end, &operand2_u_operator, splitOperands ? &splitOperand2 : NULL);
		if(operand2.isEmpty()) {
			operand2_bb = getBracketsBlock(formula, pos_operator1_end, pos_max, &pos_operand2_end, &operand2_u_operator);
		}
		if(operand2.isEmpty() && operand2_bb.isEmpty()) {
			return(operand1);
		}
		if(debug) {
			if(!operand2.isEmpty()) {
				debug_output(level, "operand_2: " + operand2.getString());
			} else if(!operand2_bb.isEmpty()) {
				debug_output(level, "operand_2: (" + operand2_bb.getString() + ")");
			}
		}
		unsigned pos_operator2_end = 0; 
		sOperator *operator2 = getB_Operator(formula, pos_operand2_end, pos_max, &pos_operator2_end);
		if(!(operator2 && operator2->level < operator1->level)) {
			if(!operand2_bb.isEmpty()) {
				if(specEvalBB(&operand2_bb, &operand2, level, splitOperands ? &splitOperand2 : NULL)) {
					if(splitOperands) {
						splitOperands->addOperand(splitOperand2);
					}
					if(debug) debug_output(level, "operand_2_rslt: " + operand2.getString());
				} else {
					if(splitOperands) {
						splitOperand2 = new FILE_LINE(0) sSplitOperands(0);
					}
					operand2 = e(operand2_bb.str, operand2_bb.pos, operand2_bb.length, level + 1, splitOperands ? splitOperand2 : NULL);
					if(splitOperands) {
						splitOperands->addOperand(splitOperand2);
					}
					if(debug) debug_output(level, "operand_2_rslt: " + operand2.getString());
				}
			} else {
				if(splitOperands && splitOperand2) {
					splitOperands->addOperand(splitOperand2);
				}
			}
			if(operand2_u_operator) {
				operand2 = e_u_operator(operand2, operand2_u_operator);
				if(splitOperands) {
					splitOperands->u_operators[splitOperands->operands_count - 1] = operand2_u_operator->e_oper;
				}
				if(debug) debug_output(level, "operand_2_rslt: (" + string(operand2_u_operator->oper) + ") " + operand2.getString());
			}
		}
		if(operator2) {
			if(debug) debug_output(level, "operator_2: " + string(operator2->oper) + " / " + intToString(operator2->level));
			if(operator2->level < operator1->level) {
				if(splitOperands) {
					if(splitOperand2) {
						delete splitOperand2;
					}
					splitOperand2 = new FILE_LINE(0) sSplitOperands(0);
				}
				int pos_return = -1;
				operand2 = e(formula, pos_operator1_end, 0, level + 1, splitOperands ? splitOperand2 : NULL,
					     operator1->level, &pos_return);
				if(splitOperands) {
					splitOperands->addOperand(splitOperand2);
				}
				sValue rslt = e_b_operator(operand1, operand2, operator1);
				if(debug) debug_output(level, "RSLT: " + rslt.getString());
				if(pos_return != -1) {
					operand1 = rslt;
					pos = pos_return;
				} else {
					return(rslt);
				}
			} else {
				operand1 = e_b_operator(operand1, operand2, operator1);
				pos = pos_operand2_end;
			}
		} else {
			sValue rslt = e_b_operator(operand1, operand2, operator1);
			if(debug) debug_output(level, "RSLT: " + rslt.getString());
			return(rslt);
		}
	}
	return(sValue());
}

cEvalFormula::sValue cEvalFormula::e(sSplitOperands *splitOperands) {
	return(splitOperands->e(this));
}

bool cEvalFormula::e_opt(sSplitOperands *splitOperands) {
	bool existsSpecType = false;
	bool opt = false;
	splitOperands->e_opt(this, 0, &existsSpecType, &opt);
	return(opt);
}

#define DEBUG_SO_E_OPT false

cEvalFormula::sValue cEvalFormula::sSplitOperands::e_opt(cEvalFormula *f, unsigned level, bool *existsSpecType, bool *opt) {
	if(existsSpecType) *existsSpecType = false;
	if(opt) *opt = false;
	if(type == 0) {
		if(operands_count) {
			sValue rslt, operand, *operand_pt;
			for(unsigned i = 0; i < operands_count; i++) {
				operand_pt = NULL;
				#if EVAL_FORMULA_FAST_CHILD_CHECK
				if(child_types[i] == 0 && !child_op_counts[i]) {
				#else
				if(operands[i]->type == 0 &&
				   !operands[i]->operands_count) {
				#endif
					operand_pt = &operands[i]->value;
					if(u_operators[i]) {
						operand = f->e_u_operator(*operand_pt, u_operators[i]);
						operand_pt = NULL;
						u_operators[i] = _o_na;
						operands[i]->value = operand;
					}
				} else {
					bool _existsSpecType;
					bool _opt;
					operand = operands[i]->e_opt(f, level + 1, &_existsSpecType, &_opt);
					#if EVAL_FORMULA_FAST_CHILD_CHECK
					child_op_counts[i] = operands[i]->operands_count;
					#endif
					if(_existsSpecType) {
						if(existsSpecType) *existsSpecType = true;
					}
					if(_opt) {
						if(opt) *opt = true;
					}
				}
				#if DEBUG_SO_E_OPT
				if(f->debug) f->debug_output(level, "operand: " + (operand_pt ? operand_pt : &operand)->getString());
				#endif
				if(u_operators[i]) {
					operand = f->e_u_operator(operand, u_operators[i]);
					#if DEBUG_SO_E_OPT
					if(f->debug) f->debug_output(level, "operand_rslt: (" + intToString(u_operators[i]) + ") " + operand.getString());
					#endif
				}
				if(i == 0) {
					if(operand_pt) {
						rslt = *operand_pt;
					} else {
						rslt.moveFrom(&operand);
					}
				} else {
					if(operand_pt) {
						rslt = f->e_b_operator(rslt, *operand_pt, b_operators[i - 1]);
					} else {
						rslt = f->e_b_operator(rslt, operand, b_operators[i - 1]);
					}
					#if DEBUG_SO_E_OPT
					if(f->debug) {
						f->debug_output(level, "operator: " + intToString(b_operators[i - 1]));
						f->debug_output(level, "rslt: " + rslt.getString());
					}
					#endif
				}
			}
			if(existsSpecType && !*existsSpecType) {
				value = rslt;
				clearOperands();
				if(opt) *opt = true;
			}
			#if DEBUG_SO_E_OPT
			if(f->debug) f->debug_output(level, "RSLT: " + rslt.getString());
			#endif
			return(rslt);
		} else {
			return(value);
		}
	} else if(type == 1) {
		sValue value;
		if(f->sql_data) {
			if(subType == _st_field) {
				value = 1;
				#if DEBUG_SO_E_OPT
				if(f->debug) f->debug_output(level, "subst: " + table + "." + column + " -> " + value.getString());
				#endif
				if(existsSpecType) *existsSpecType = true;
				return(value);
			} else if(subType == _st_subselect) {
				f->evalSqlSubselect(&table, &column, &cond, columnType, &value, level, 
						    &cond_s);
				#if DEBUG_SO_E_OPT
				if(f->debug) f->debug_output(level, "subselect rslt: " + value.getString());
				#endif
				if(existsSpecType) *existsSpecType = true;
				return(value);
			}
		}
		value.v_null = true;
		if(existsSpecType) *existsSpecType = false;
		return(value);
	}
	sValue value;
	value.v_null = true;
	return(value);
}

#define DEBUG_SO_E false

cEvalFormula::sValue cEvalFormula::sSplitOperands::e(cEvalFormula *f, unsigned level) {
	if(type == 0) {
		if(operands_count) {
			sValue rslt, operand, *operand_pt;
			for(unsigned i = 0; i < operands_count; i++) {
				if(i > 0 && b_operators[i - 1] &&
				   ((b_operators[i - 1] == _o_and && !rslt.getBool()) ||
				    (b_operators[i - 1] == _o_or && rslt.getBool()))) {
					break;
				}
				operand_pt = NULL;
				#if EVAL_FORMULA_FAST_CHILD_CHECK
				if(child_types[i] == 0 && !child_op_counts[i]) {
				#else
				if(operands[i]->type == 0 &&
				   !operands[i]->operands_count) {
				#endif
					operand_pt = &operands[i]->value;
					if(u_operators[i]) {
						operand = f->e_u_operator(*operand_pt, u_operators[i]);
						operand_pt = NULL;
						u_operators[i] = _o_na;
						operands[i]->value = operand;
					}
				} else {
					operand = operands[i]->e(f, level + 1);
				}
				#if DEBUG_SO_E
				if(f->debug) f->debug_output(level, "operand: " + (operand_pt ? operand_pt : &operand)->getString());
				#endif
				if(u_operators[i]) {
					operand = f->e_u_operator(operand, u_operators[i]);
					#if DEBUG_SO_E
					if(f->debug) f->debug_output(level, "operand_rslt: (" + intToString(u_operators[i]) + ") " + operand.getString());
					#endif
				}
				if(i == 0) {
					if(operand_pt) {
						rslt = *operand_pt;
					} else {
						rslt.moveFrom(&operand);
					}
				} else {
					if(operand_pt) {
						if((b_operators[i - 1] == _o_or || b_operators[i - 1] == _o_sql_eq) && rslt.v_type == _v_int && operand_pt->v_type == _v_int) {
							rslt.v._int = b_operators[i - 1] == _o_or ?
								       rslt.v._int || operand_pt->v._int :
								       rslt.v._int == operand_pt->v._int;
						} else {
							rslt = f->e_b_operator(rslt, *operand_pt, b_operators[i - 1]);
						}
					} else {
						if((b_operators[i - 1] == _o_or || b_operators[i - 1] == _o_sql_eq) && rslt.v_type == _v_int && operand.v_type == _v_int) {
							rslt.v._int = b_operators[i - 1] == _o_or ?
								       rslt.v._int || operand.v._int :
								       rslt.v._int == operand.v._int;
						} else {
							rslt = f->e_b_operator(rslt, operand, b_operators[i - 1]);
						}
					}
					#if DEBUG_SO_E
					if(f->debug) {
						f->debug_output(level, "operator: " + intToString(b_operators[i - 1]));
						f->debug_output(level, "rslt: " + rslt.getString());
					}
					#endif
				}
			}
			#if DEBUG_SO_E
			if(f->debug) f->debug_output(level, "RSLT: " + rslt.getString());
			#endif
			return(rslt);
		} else {
			return(value);
		}
	} else if(type == 1) {
		sValue value;
		if(f->sql_data) {
			if(subType == _st_field) {
				map<u_int32_t, sValue> *value_map = &((sChartsCacheCallData*)f->sql_data2)->value_map;
				if(ord.u.i) {
					ord.u.s.child_index = f->sql_child_index;
					map<u_int32_t, sValue>::iterator iter = value_map->find(ord.u.i);
					if(iter != value_map->end()) {
						return(iter->second);
					}
				}
				if(f->sql_data_type == _estd_call &&
				   (((sChartsCallData*)(f->sql_data))->type == sChartsCallData::_call ?
				    ((sChartsCallData*)(f->sql_data))->call()->sqlFormulaOperandReplace(&value, &table, &column, f->sql_data2,
													f->sql_child_table ? f->sql_child_table : NULL, f->sql_child_index, NULL) :
				    Call::sqlFormulaOperandReplace(((sChartsCallData*)(f->sql_data))->tables_content(),
								   &value, &table, &column, f->sql_data2,
								   f->sql_child_table ? f->sql_child_table : NULL, f->sql_child_index, NULL))) {
					#if DEBUG_SO_E
					if(f->debug) f->debug_output(level, "subst: " + table + "." + column + " -> " + value.getString());
					#endif
					if(ord.u.i) {
						(*value_map)[ord.u.i] = value;
					}
					return(value);
				}
			} else if(subType == _st_subselect) {
				f->evalSqlSubselect(&table, &column, &cond, columnType, &value, level, 
						    &cond_s);
				#if DEBUG_SO_E
				if(f->debug) f->debug_output(level, "subselect rslt: " + value.getString());
				#endif
				return(value);
			}
		}
		value.v_null = true;
		return(value);
	}
	sValue value;
	value.v_null = true;
	return(value);
}

void cEvalFormula::sSplitOperands::addOperand(sSplitOperands *operand) {
	sSplitOperands** operands_new = new FILE_LINE(0) sSplitOperands*[operands_count + 1];
	eOperator *u_operators_new = new FILE_LINE(0) eOperator[operands_count + 1];
	eOperator *b_operators_new = new FILE_LINE(0) eOperator[operands_count + 1];
	#if EVAL_FORMULA_FAST_CHILD_CHECK
	int *child_types_new = new FILE_LINE(0) int[operands_count + 1];
	unsigned *child_op_counts_new = new FILE_LINE(0) unsigned[operands_count + 1];
	#endif
	for(unsigned i = 0; i < operands_count; i++) {
		operands_new[i] = operands[i];
		u_operators_new[i] = u_operators[i];
		b_operators_new[i] = b_operators[i];
		#if EVAL_FORMULA_FAST_CHILD_CHECK
		child_types_new[i] = child_types[i];
		child_op_counts_new[i] = child_op_counts[i];
		#endif
	}
	operands_new[operands_count] = operand;
	u_operators_new[operands_count] = _o_na;
	b_operators_new[operands_count] = _o_na;
	#if EVAL_FORMULA_FAST_CHILD_CHECK
	child_types_new[operands_count] = operand->type;
	child_op_counts_new[operands_count] = operand->operands_count;
	#endif
	++operands_count;
	if(operands) delete [] operands;
	operands = operands_new;
	if(u_operators) delete [] u_operators;
	u_operators = u_operators_new;
	if(b_operators) delete [] b_operators;
	b_operators = b_operators_new;
	#if EVAL_FORMULA_FAST_CHILD_CHECK
	if(child_types) delete [] child_types;
	child_types = child_types_new;
	if(child_op_counts) delete [] child_op_counts;
	child_op_counts = child_op_counts_new;
	#endif
}

void cEvalFormula::sSplitOperands::clearOperands() {
	if(operands) {
		for(unsigned i = 0; i < operands_count; i++) {
			delete operands[i];
		}
		delete [] operands;
		operands = NULL;
	}
	if(u_operators) {
		delete [] u_operators;
		u_operators = NULL;
	}
	if(b_operators) {
		delete [] b_operators;
		b_operators = NULL;
	}
	#if EVAL_FORMULA_FAST_CHILD_CHECK
	if(child_types) {
		delete [] child_types;
		child_types = NULL;
	}
	if(child_op_counts) {
		delete [] child_op_counts;
		child_op_counts = NULL;
	}
	#endif
	operands_count = 0;
}

cEvalFormula::sValue cEvalFormula::e_u_operator(sValue &operand, eOperator oper) {
	switch(oper) {
	case _o_not:
		return(!operand);
	case _o_sql_inet_aton:
	case _o_sql_inet6_aton:
		{
		vmIP ip;
		ip.setFromString(operand.getString().c_str());
		if(ip.is_v6()) {
			return(sValue(ip));
		} else  {
			return(sValue(ip.ip.v4.n));
		}
		}
		break;
	case _o_sql_coalesce:
		if(operand.v_type == _v_list) {
			if(operand.v._list && EF_VECTOR_VALUES(operand.v._list)->size() > 0) {
				for(unsigned i = 0; i < EF_VECTOR_VALUES(operand.v._list)->size(); i++) {
					if(!(*EF_VECTOR_VALUES(operand.v._list))[i].v_null) {
						return((*EF_VECTOR_VALUES(operand.v._list))[i]);
					}
				}
			} else {
				sValue rslt;
				rslt.v_null = true;
				return(rslt);
			}
		} else {
			return(operand);
		}
		break;
	case _o_sql_greatest:
	case _o_sql_least:
		if(operand.v_type == _v_list) {
			if(operand.v._list && EF_VECTOR_VALUES(operand.v._list)->size() > 0) {
				sValue rslt = (*EF_VECTOR_VALUES(operand.v._list))[0];
				for(unsigned i = 1; i < EF_VECTOR_VALUES(operand.v._list)->size(); i++) {
					if((oper == _o_sql_greatest ? (*EF_VECTOR_VALUES(operand.v._list))[i] > rslt : (*EF_VECTOR_VALUES(operand.v._list))[i] < rslt).getBool()) {
						rslt = (*EF_VECTOR_VALUES(operand.v._list))[i];
					}
					return(rslt);
				}
			} else {
				sValue rslt;
				rslt.v_null = true;
				return(rslt);
			}
		} else {
			return(operand);
		}
		break;
	case _o_sql_if:
		if(operand.v_type == _v_list && operand.v._list && EF_VECTOR_VALUES(operand.v._list)->size() == 3) {
			return((*EF_VECTOR_VALUES(operand.v._list))[0].getBool() ? (*EF_VECTOR_VALUES(operand.v._list))[1] : (*EF_VECTOR_VALUES(operand.v._list))[2]);
		} else {
			sValue rslt;
			rslt.v_null = true;
			return(rslt);
		}
		break;
	default:
		break;
	}
	return(sValue());
}

cEvalFormula::sValue cEvalFormula::e_u_operator(sValue &operand, sOperator *oper) {
	return(e_u_operator(operand, oper->e_oper));
}

cEvalFormula::sValue cEvalFormula::e_b_operator(sValue &operand1, sValue &operand2, eOperator oper) {
	switch(oper) {
	case _o_shift_l:
		return(operand1 << operand2);
	case _o_shift_r:
		return(operand1 >> operand2);
	case _o_b_and:
		return(operand1 & operand2);
	case _o_b_or:
		return(operand1 | operand2);
	case _o_mult:
		return(operand1 * operand2);
	case _o_div:
		return(operand1 / operand2);
	case _o_add:
		return(operand1 + operand2);
	case _o_sub:
		return(operand1 - operand2);
	case _o_cmp_lt:
		return(operand1 < operand2);
	case _o_cmp_le:
		return(operand1 <= operand2);
	case _o_cmp_gt:
		return(operand1 > operand2);
	case _o_cmp_ge:
		return(operand1 >= operand2);
	case _o_cmp_eq:
		return(operand1 == operand2);
	case _o_cmp_neq:
		return(operand1 != operand2);
	case _o_like:
		return(operand1.like(operand2));
	case _o_not_like:
		{
		sValue rslt_like = operand1.like(operand2);
		return(!rslt_like);
		}
	case _o_and:
		return(operand1 && operand2);
	case _o_or:
		return(operand1 || operand2);
	case _o_sql_div:
		if(operand1.v_type == _v_int && operand2.v_type == _v_int && operand2.v._int) {
			sValue rslt;
			rslt.v_type = _v_float;
			rslt.v._float = (double)operand1.v._int / operand2.v._int;
		}
		return(operand1 / operand2);
	case _o_sql_eq:
		return(operand1 == operand2);
	case _o_sql_is:
		return(sValue(operand1.v_null == operand2.v_null));
	case _o_sql_is_not:
		return(sValue(operand1.v_null != operand2.v_null));
	case _o_sql_in:
	case _o_sql_not_in:
		if(operand2.v_type == _v_list && operand2.v._list) {
			for(unsigned i = 0; i < EF_VECTOR_VALUES(operand2.v._list)->size(); i++) {
				if((operand1 == (*EF_VECTOR_VALUES(operand2.v._list))[i]).getBool()) {
					if(oper == _o_sql_in) {
						return(sValue(true));
					}
				}
			}
		} else if((operand1 == operand2).getBool()) {
			return(sValue(oper == _o_sql_in));
		}
		return(sValue(oper == _o_sql_not_in));
	case _o_sql_comma:
		{
		sValue rslt;
		if(operand1.v_type == _v_list) {
			rslt = operand1;
		} else {
			rslt.v_type = _v_list;
			rslt.v._list =  new FILE_LINE(0) vector<sValue>;
			rslt.v_dyn = true;
			EF_VECTOR_VALUES(rslt.v._list)->push_back(operand1);
		}
		EF_VECTOR_VALUES(rslt.v._list)->push_back(operand2);
		return(rslt);
		}
	default:
		break;
	}
	return(sValue());
}

cEvalFormula::sValue cEvalFormula::e_b_operator(sValue &operand1, sValue &operand2, sOperator *oper) {
	return(e_b_operator(operand1, operand2, oper->e_oper));
}

cEvalFormula::sValue cEvalFormula::getOperand(const char *formula, unsigned pos, unsigned pos_max, unsigned *pos_end, sOperator **u_operator, sSplitOperands **splitOperands) {
 	while(pos <= pos_max && isSpace(formula[pos])) {
		++pos;
	}
	unsigned _pos_end = 0;
	*u_operator = getU_Operator(formula, pos, pos_max, &_pos_end);
	if(*u_operator) {
		pos = _pos_end;
	}
 	while(pos <= pos_max && isSpace(formula[pos])) {
		++pos;
	}
	char typeOperand = 0;
	if(isDigit(formula[pos])) {
		typeOperand = 'n';
	} else if(formula[pos] == '"' || formula[pos] == '\'') {
		typeOperand = 's';
	} else if(enableSqlOperandReplace()) {
		typeOperand = 'r';
	} else {
		return(sValue());
	}
	unsigned length = 0;
	for(unsigned i = 0; (pos + i) <= pos_max; i++) {
		bool end = false;
		switch(typeOperand) {
		case 'n':
			if(isDigit(formula[pos + i])) {
				++length;
			} else {
				end = true;;
			}
			break;
		case 's':
			++length;
			if(i > 0 && formula[pos + i] == formula[pos]) {
				end = true;
			}
			break;
		case 'r':
			if(isOperandChar(formula[pos + i], i)) {
				++length;
			} else {
				end = true;
			}
			break;
		}
		if(end) {
			break;
		}
	}
	if(length) {
		if(typeOperand == 'r') {
			sValue v;
			if(sqlOperandReplace(&v, string(formula + pos, length), splitOperands)) {
				*pos_end = pos + length;
				return(v);
			}
		} else {
			sValue v;
			v = typeOperand == 'n' ?
			     (string(formula + pos, length).find('.') != string::npos ? 
			       sValue(atof(string(formula + pos, length).c_str())) :
			       sValue((int64_t)atoll(string(formula + pos, length).c_str()))) :
			     sValue(string(formula + pos + 1, length - 2));
			*pos_end = pos + length;
			if(splitOperands) {
				*splitOperands = new FILE_LINE(0) sSplitOperands(0);
				(*splitOperands)->value = v;
			}
			return(v);
		}
	}
	return(sValue());
}

cEvalFormula::sValueStr cEvalFormula::getBracketsBlock(const char *formula, unsigned pos, unsigned pos_max, unsigned *pos_end, sOperator **u_operator) {
 	while(pos <= pos_max && isSpace(formula[pos])) {
		++pos;
	}
	if(!isLeftBracket(formula[pos])) {
		unsigned _pos_end = 0;
		*u_operator = getU_Operator(formula, pos, pos_max, &_pos_end);
		if(*u_operator) {
			pos = _pos_end;
		}
	} else {
		*u_operator = NULL;
	}
 	while(pos <= pos_max && isSpace(formula[pos])) {
		++pos;
	}
	unsigned length = 0;
	int brackets = 0;
	for(unsigned i = 0; (pos + i) <= pos_max; i++) {
		if(brackets == 0 && length == 0 && isLeftBracket(formula[pos + i])) {
			brackets = 1;
			++length;
		} else if(isLeftBracket(formula[pos + i])) {
			++brackets;
			++length;
		} else if(isRightBracket(formula[pos + i])) {
			--brackets;
			++length;
			if(brackets == 0) {
				break;
			}
		} else {
			++length;
		}
	}
	if(length && brackets == 0) {
		*pos_end = pos + length;
		return(sValueStr(formula, pos + 1, length - 2));
	} else {
		return(sValueStr());
	}
}

cEvalFormula::sOperator *cEvalFormula::getU_Operator(const char *formula, unsigned pos, unsigned pos_max, unsigned *pos_end) {
 	while(pos <= pos_max && isSpace(formula[pos])) {
		++pos;
	}
	sOperator *oper;
	if(!isEndOperator(*(formula + pos)) &&
	   isOperator_u(formula + pos, &oper)) {
		*pos_end = pos + oper->length;
		return(oper);
	}
	return(NULL);
}

cEvalFormula::sOperator *cEvalFormula::getB_Operator(const char *formula, unsigned pos, unsigned pos_max, unsigned *pos_end) {
 	while(pos <= pos_max && isSpace(formula[pos])) {
		++pos;
	}
	sOperator *oper;
	if(!isEndOperator(*(formula + pos)) &&
	   isOperator_b(formula + pos, &oper)) {
		*pos_end = pos + oper->length;
		return(oper);
	}
	return(NULL);
}

bool cEvalFormula::isOperator_u(const char *try_operator, sOperator **oper) {
	if(evalSpecType == _est_sql) {
		_isOperator(u_operators_sql, try_operator, oper);
		if(*oper != NULL) {
			return(true);
		}
	}
	_isOperator(u_operators, try_operator, oper);
	return(*oper != NULL);
}

bool cEvalFormula::isOperator_b(const char *try_operator, sOperator **oper) {
	if(evalSpecType == _est_sql) {
		_isOperator(b_operators_sql, try_operator, oper);
		if(*oper != NULL) {
			return(true);
		}
	}
	_isOperator(b_operators, try_operator, oper);
	return(*oper != NULL);
}

void cEvalFormula::_isOperator(sOperator *table, const char *try_operator, sOperator **oper) {
	if(!table[0].length) {
		for(unsigned i = 0; table[i].oper; i++) {
			table[i].length = strlen(table[i].oper);
		}
	}
	*oper = NULL;
	unsigned length = 0;
	for(unsigned i = 0; table[i].oper; i++) {
		if(!strncasecmp(try_operator, table[i].oper, table[i].length) &&
		   (!(table[i].flags & sOperator::_need_end) || isEndOperator(*(try_operator + table[i].length))) &&
		   (!length || table[i].length > length)) {
			*oper = &table[i];
		}
	}
}

bool cEvalFormula::specEvalBB(sValueStr *bb, sValue *bb_rslt, unsigned level, sSplitOperands **splitOperands) {
	if(evalSpecType == _est_sql) {
		const char *posToTable;
		const char *posToCond;
		if(!strncasecmp(bb->str_pos(), "select ", 7) &&
		   (posToTable = strncasestr(bb->str_pos(), " from ", bb->length)) != NULL &&
		   (posToCond = strncasestr(bb->str_pos(), " where ", bb->length)) != NULL) {
			string column;
			string table;
			string cond;
			column = strlwr(string(bb->str_pos() + 7, posToTable - bb->str_pos() - 7));
			sSplitOperands::eColumnType column_type = column == "cdr_id" ? sSplitOperands::_ct_id :
								  column == "count(*)" ? sSplitOperands::_ct_count : 
								  column.find("max(") != string::npos ? sSplitOperands::_ct_max :
								  column.find("min(") != string::npos ? sSplitOperands::_ct_min :
								  sSplitOperands::_ct_na;
			if(column_type == sSplitOperands::_ct_max || column_type == sSplitOperands::_ct_min) {
				size_t pos_end = column.find(')');
				if(pos_end != string::npos) {
					column = column.substr(4, pos_end - 4);
				}
			}
			posToTable += 6;
			const char *posEndTable = posToTable;
			while(!isSpace(*posEndTable)) {
				++posEndTable;
			}
			table = strlwr(string(posToTable, posEndTable - posToTable));
			cond = string(posToCond + 7, bb->length - (posToCond - bb->str_pos()) - 7);
			if(splitOperands) {
				sSplitOperands *splitSqlOperands = new FILE_LINE(0) sSplitOperands(1);
				splitSqlOperands->subType = sSplitOperands::_st_subselect;
				splitSqlOperands->columnType = column_type;
				splitSqlOperands->table = table;
				splitSqlOperands->column = column;
				splitSqlOperands->cond = cond;
				*splitOperands = splitSqlOperands;
			}
			evalSqlSubselect(&table, &column, &cond, column_type, bb_rslt, level, NULL);
			return(true);
		}
	}
	return(false);
}

bool cEvalFormula::sqlOperandReplace(sValue *value, string operand, sSplitOperands **splitOperands) {
	if(!strcasecmp(operand.c_str(), "null")) {
		*value = sValue(0);
		value->v_null = true;
		if(splitOperands) {
			*splitOperands = new FILE_LINE(0) sSplitOperands(0);
			(*splitOperands)->value = *value;
		}
		return(true);
	}
	if(sql_data_type == _estd_call && sql_data) {
		string table;
		string column;
		size_t tableSeparatorPos = operand.find('.');
		if(tableSeparatorPos != string::npos) {
			table = operand.substr(0, tableSeparatorPos);
			column = operand.substr(tableSeparatorPos + 1);
		} else {
			column = operand;
		}
		if(!table.empty() && table[0] == '`' && table[table.length() - 1] == '`') {
			table = table.substr(1, table.length() - 2);
		}
		if(column[0] == '`' && column[column.length() - 1] == '`') {
			column = column.substr(1, column.length() - 2);
		}
		transform(table.begin(), table.end(), table.begin(), ::tolower);
		transform(column.begin(), column.end(), column.begin(), ::tolower);
		sOperandReplaceData ord;
		if(((sChartsCallData*)sql_data)->type == sChartsCallData::_call ?
		    ((sChartsCallData*)sql_data)->call()->sqlFormulaOperandReplace(value, &table, &column, sql_data2, 
										   sql_child_table ? sql_child_table : NULL, sql_child_index, &ord) :
		    Call::sqlFormulaOperandReplace(((sChartsCallData*)sql_data)->tables_content(),
						   value, &table, &column, sql_data2, 
						   sql_child_table ? sql_child_table : NULL, sql_child_index, &ord)) {
			if(splitOperands) {
				sSplitOperands *splitSqlOperands = new FILE_LINE(0) sSplitOperands(1);
				splitSqlOperands->subType = sSplitOperands::_st_field;
				splitSqlOperands->table = table;
				splitSqlOperands->column = column;
				splitSqlOperands->ord = ord;
				*splitOperands = splitSqlOperands;
			}
			return(true);
		}
	}
	*value = sValue(operand);
	if(splitOperands) {
		*splitOperands = new FILE_LINE(0) sSplitOperands(0);
		(*splitOperands)->value = *value;
	}
	return(true);
}

bool cEvalFormula::evalSqlSubselect(string *table, string *column, string *cond, sSplitOperands::eColumnType column_type, sValue *rslt, unsigned level,
				    cEvalFormula::sSplitOperands **cond_s) {
	int childTableSize = 0;
	if(((sChartsCallData*)sql_data)->type == sChartsCallData::_call) {
		childTableSize = ((sChartsCallData*)sql_data)->call()->sqlChildTableSize(table, sql_data2);
	} else {
		childTableSize = ((sChartsCallData*)sql_data)->tables_content()->getCountRows(table->c_str());
	}
	if(childTableSize > 0) {
		unsigned count = 0;
		sValue rslt_value;
		for(int i = 0; i < childTableSize; i++) {
			setSqlChildIndex(table, i);
			sValue rslt_cond;
			if(!cond_s) {
				rslt_cond = e(cond->c_str(), 0, 0, level + 1);
			} else {
				if(!*cond_s) {
					*cond_s = new FILE_LINE(0) cEvalFormula::sSplitOperands(0);
					rslt_cond = e(cond->c_str(), 0, 0, level + 1, *cond_s);
				} else {
					rslt_cond = e(*cond_s);
				}
			}
			if(rslt_cond.getBool()) {
				++count;
				if(column_type == sSplitOperands::_ct_id) {
					break;
				}
				if(column_type == sSplitOperands::_ct_max || column_type == sSplitOperands::_ct_min) {
					sValue rslt_column;
					if(((sChartsCallData*)sql_data)->type == sChartsCallData::_call) {
						((sChartsCallData*)sql_data)->call()->sqlFormulaOperandReplace(&rslt_column, table, column, sql_data2, 
													       sql_child_table ? sql_child_table : NULL, sql_child_index, NULL);
					} else {
						Call::sqlFormulaOperandReplace(((sChartsCallData*)sql_data)->tables_content(), 
									       &rslt_column, table, column, sql_data2,
									       sql_child_table ? sql_child_table : NULL, sql_child_index, NULL);
					}
					if(count == 1) {
						rslt_value = rslt_column;
					} else {
						if((column_type == sSplitOperands::_ct_max ? rslt_column > rslt_value : rslt_column < rslt_value).getBool()) {
							rslt_value = rslt_column;
						}
					}
				}
			}
		}
		clearSqlChildIndex();
		if(count > 0) {
			switch(column_type) {
			case sSplitOperands::_ct_id:
				*rslt = sValue(1);
				rslt->v_id = true;
				break;
			case sSplitOperands::_ct_count:
				*rslt = sValue(count);
				break;
			case sSplitOperands::_ct_max:
			case sSplitOperands::_ct_min:
				*rslt = rslt_value;
				break;
			default:
				break;
			}
			return(true);
		} else {
			*rslt = sValue(false);
		}
	} else {
		*rslt = sValue(false);
	}
	return(false);
}

cEvalFormula::sOperator cEvalFormula::b_operators[] = {
	{  5, "<<", _o_shift_l }, { 5, ">>", _o_shift_r },
	{ 10, "&", _o_b_and }, { 10, "|", _o_b_or },
	{ 20, "*", _o_mult }, { 20, "/", _o_div },
	{ 30, "+", _o_add }, { 30, "-", _o_sub },
	{ 40, "<", _o_cmp_lt }, { 40, "<=", _o_cmp_le }, { 40, ">", _o_cmp_gt }, { 40, ">=", _o_cmp_ge }, { 40, "==", _o_cmp_eq }, { 40, "!=", _o_cmp_neq }, { 40, "<>", _o_cmp_neq }, 
	{ 40, "like", _o_like, sOperator::_need_end }, { 40, "not like", _o_not_like, sOperator::_need_end },
	{ 50, "&&", _o_and, sOperator::_short_eval_and },
	{ 60, "||", _o_or, sOperator::_short_eval_or },
	{ 70, "and", _o_and, sOperator::_short_eval_and | sOperator::_need_end },
	{ 80, "or", _o_or, sOperator::_short_eval_or | sOperator::_need_end },
	{  0, NULL, _o_na }
};

cEvalFormula::sOperator cEvalFormula::u_operators[] = {
	{ 0, "not", _o_not, sOperator::_need_end },
	{ 0, NULL, _o_na }
};

cEvalFormula::sOperator cEvalFormula::b_operators_sql[] = {
	{  20, "/", _o_sql_div },
	{  41, "is", _o_sql_is, sOperator::_need_end }, {  41, "is not", _o_sql_is_not, sOperator::_need_end },
	{  42, "=", _o_sql_eq }, 
	{  42, "in", _o_sql_in, sOperator::_need_end }, {  42, "not in", _o_sql_not_in, sOperator::_need_end },
	{ 100, ",", _o_sql_comma },
	{   0, NULL, _o_na }
};

cEvalFormula::sOperator cEvalFormula::u_operators_sql[] = {
	{ 0, "inet_aton", _o_sql_inet_aton, sOperator::_need_end }, 
	{ 0, "inet6_aton", _o_sql_inet6_aton, sOperator::_need_end },
	{ 0, "coalesce", _o_sql_coalesce, sOperator::_need_end },
	{ 0, "greatest", _o_sql_greatest, sOperator::_need_end },
	{ 0, "least", _o_sql_least, sOperator::_need_end },
	{ 0, "if", _o_sql_if, sOperator::_need_end },
	{ 0, NULL, _o_na }
};


bool matchResponseCode(int code, int size, int testCode) {
	if(testCode > 0) {
		int lrn = testCode;
		while(lrn && (log10int(lrn) + 1) > size) {
			lrn /= 10;
		}
		if(lrn == code) {
			return(true);
		}
	} else if(testCode == 0 && code == 0) {
		return(true);
	}
	return(false);
}

bool matchResponseCodes(std::vector<pair<int, int> > & sipInfoCodes, int testCode) {
	for (uint i = 0; i < sipInfoCodes.size(); i++) {
		if (matchResponseCode(sipInfoCodes.at(i).first, sipInfoCodes.at(i).second, testCode)) {
			return(true);
		}
	}
	return(false);
}

std::vector<pair<int,int> > getResponseCodeSizes(std::vector<int> & Codes) {
	std::vector<pair<int, int> > elems;
	for (uint i = 0; i < Codes.size(); i++) {
		if (Codes.at(i) > 0) {
			elems.push_back(make_pair(Codes.at(i), log10int(Codes.at(i)) + 1));
		} else {
			elems.push_back(make_pair(Codes.at(i),1));
		}
	}
	return(elems);
}

int log10int(int v) {
    return (v >= 1000000000) ? 9 : (v >= 100000000) ? 8 :
        (v >= 10000000) ? 7 : (v >= 1000000) ? 6 :
        (v >= 100000) ? 5 : (v >= 10000) ? 4 :
        (v >= 1000) ? 3 : (v >= 100) ? 2 : (v >= 10) ? 1 : 0;
}

int log10int(long int v) {
	if (v <= 0) {
		return(0);
	}
	int l = 0;
	while(v > 0) {
		v /= 10;
		++l;
	}
	return(l - 1);
}


unsigned RTPSENSOR_VERSION_INT() {
	unsigned version_num = 0;
	vector<string> version_split = split(string(RTPSENSOR_VERSION), '.');
	if(version_split.size()) {
		for(unsigned i = 0; i < min((unsigned)version_split.size(), 3u); i++) {
			version_num += atoi(version_split[i].c_str()) * (i == 0 ? 1000000 : i == 1 ? 1000 : 1);
		}
	}
	return(version_num);
}


#define RSS_PURGE_MIN_INTERVAL 10

void rss_purge() {
	#ifndef FREEBSD
		malloc_trim(0);
		if(sverb.malloc_trim) {
			syslog(LOG_NOTICE, "malloc trim");
		}
	#endif
		
	#if HAVE_LIBTCMALLOC
		MallocExtension::instance()->ReleaseFreeMemory();
		if(sverb.malloc_trim) {
			syslog(LOG_NOTICE, "tcmalloc release free memory");
		}
	#endif
		
	#if HAVE_LIBJEMALLOC
		size_t mib[3];
		size_t miblen = sizeof(mib)/sizeof(size_t);
		mallctlnametomib("arena.0.purge", mib, &miblen);
		mib[1] = MALLCTL_ARENAS_ALL; //(size_t)arena_ind
		mallctlbymib(mib, miblen, NULL, NULL, NULL, 0);
		if(sverb.malloc_trim) {
			syslog(LOG_NOTICE, "jemalloc purge memory");
		}
	#endif
}

int rss_purge_needed(bool full_period) {
#if HAVE_LIBTCMALLOC
	extern int opt_memory_purge_if_release_gt;
	size_t tcm_pageheap_free_bytes = 0;
	MallocExtension::instance()->GetNumericProperty("tcmalloc.pageheap_free_bytes", &tcm_pageheap_free_bytes);
	int64_t threshold;
	if(full_period) {
		threshold = (int64_t)MIN(opt_memory_purge_if_release_gt * 1024 * 1024, getTotalMemory() / 20);
	} else {
		threshold = (int64_t)(getTotalMemory() / 10);
	}
	return((int64_t)tcm_pageheap_free_bytes > threshold ? 1 : 0);
}
#else
	return(-1);
}
#endif

void rss_purge_check() {
	extern int opt_memory_purge_interval;
	extern bool opt_hugepages_anon;
	extern int opt_hugepages_max;
	extern int opt_hugepages_overcommit_max;
	extern unsigned long __last_memory_purge;
	extern unsigned long __last_memory_purge_test;
	bool hugepages_enabled = opt_hugepages_max || opt_hugepages_overcommit_max;
	if(hugepages_enabled && !opt_hugepages_anon) {
		return;
	}
	static volatile int _rss_purge_check_sync = 0;
	unsigned long now_s = getTimeS_rdtsc();
	bool test_tick = false;
	bool full_tick = false;
	__SYNC_LOCK(_rss_purge_check_sync);
	if(!__last_memory_purge || !__last_memory_purge_test) {
		__last_memory_purge = now_s;
		__last_memory_purge_test = now_s;
	} else {
		if(RSS_PURGE_MIN_INTERVAL < opt_memory_purge_interval &&
		   now_s >= __last_memory_purge_test + RSS_PURGE_MIN_INTERVAL) {
			test_tick = true;
			__last_memory_purge_test = now_s;
		}
		if(opt_memory_purge_interval &&
		   now_s >= __last_memory_purge + opt_memory_purge_interval) {
			full_tick = true;
			__last_memory_purge = now_s;
		}
	}
	__SYNC_UNLOCK(_rss_purge_check_sync);
	if(test_tick || full_tick) {
		int rslt = rss_purge_needed(full_tick);
		if((full_tick && (rslt == 1 || rslt == -1)) ||
		   (test_tick && rslt == 1)) {
			rss_purge();
		}
	}
}


void parse_cmd_str(const char *cmd_str, vector<string> *args) {
	char *ptr_cmd_str = (char*)cmd_str;
	char *ptr_arg = NULL;
	char border = 0;
	while(*ptr_cmd_str) {
		if(*ptr_cmd_str == ' ' || *ptr_cmd_str == '\t') {
			if(!border && ptr_arg) {
				args->push_back(string(ptr_arg, ptr_cmd_str - ptr_arg));
				ptr_arg = NULL;
			}
		} else if(*ptr_cmd_str == '"' || *ptr_cmd_str == '\'') {
			if(*ptr_cmd_str == border) {
				args->push_back(string(ptr_arg, ptr_cmd_str - ptr_arg));
				ptr_arg = NULL;
				border = 0;
			} else {
				ptr_arg = ptr_cmd_str + 1;
				border = *ptr_cmd_str;
			}
		} else if(!ptr_arg) {
			ptr_arg = ptr_cmd_str;
		}
		++ptr_cmd_str;
	}
	if(ptr_arg) {
		args->push_back(string(ptr_arg, ptr_cmd_str - ptr_arg));
	}
}

string tmpnam() {
	char tmpfilename_buffer[TMP_MAX];
	u_int64_t ns;
	struct stat sbuf;
	for (int i = 0; i < 3; i++) {
		ns = getTimeNS();
		snprintf(tmpfilename_buffer, sizeof(tmpfilename_buffer), "%s/VM%i_%lu", P_tmpdir, get_unix_tid(), ns);
		if (stat(tmpfilename_buffer, &sbuf) < 0 && errno == ENOENT) {
			return(tmpfilename_buffer);
		}
	}
	return("");
}

bool file_get_contents(const char *filename, SimpleBuffer *content, string *error) {
	FILE *file = fopen(filename, "r");
	if(!file) {
		if(error) {
			*error = string("failed open file: ") + filename;
		}
		return(false);
	}
	char buffer[10000];
	unsigned length;
	while((length = fread(buffer, 1, sizeof(buffer), file)) > 0) {
		content->add(buffer, length);
	}
	fclose(file);
	return(true);
}

bool file_put_contents(const char *filename, SimpleBuffer *content, string *error) {
	FILE *file = fopen(filename, "w");
	if(!file) {
		if(error) {
			*error = string("failed open file for write: ") + filename;
		}
		return(false);
	}
	unsigned write_length = 0;
	while(write_length < content->size()) {
		unsigned _write_length = fwrite(content->data() + write_length, 1, content->size() - write_length, file);
		if(_write_length > 0) {
			write_length += _write_length;
		} else {
			if(error) {
				*error = string("failed write to: ") + filename;
			}
			fclose(file);
			return(false);
		}
	}
	fclose(file);
	return(true);
}

int count_cores_on_node(int node, string *error) {
	if(error) *error = "";
	char path[1024];
	sprintf(path, "/sys/devices/system/node/node%d/cpulist", node);
	FILE *fp = fopen(path, "r");
	if(!fp) {
		if(error) *error = string("failed to open file - ") + strerror(errno);
		return -1;
	}
	char *line = NULL;
	size_t len = 0;
	if(getline(&line, &len, fp) == -1) {
		if(error) *error = string("failed to read file - ") + strerror(errno);
		free(line);
		fclose(fp);
		return -1;
	}
	int count = 0;
	vector<string> cpus = split(line, ",");
	for(unsigned i = 0; i < cpus.size(); i++) {
		string cpus_i = trim(cpus[i]);
		if(cpus_i.find('-') != string::npos) {
			int start, end;
			sscanf(cpus_i.c_str(), "%d-%d", &start, &end);
			count += end - start + 1;
		} else {
			count++;
		}
	}
	free(line);
	fclose(fp);
	return count;
}

#ifndef FREEBSD

bool set_eth_ringparam(const char *ifname, string *log) {
	if(log) *log = "";
	int sock = socket(AF_INET, SOCK_DGRAM, 0);
	if(sock < 0) {
		if(log) *log = "cannot open socket";
		return(false);
	}
	ifreq ifr;
	ethtool_ringparam ringparam;
	memset(&ifr, 0, sizeof(ifr));
	memset(&ringparam, 0, sizeof(ringparam));
	ringparam.cmd = ETHTOOL_GRINGPARAM;
	strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);
	ifr.ifr_data = (caddr_t)&ringparam;
	if(ioctl(sock, SIOCETHTOOL, &ifr) < 0) {
		if(log) *log = string("failed ioctl (get) - ") + strerror(errno);
		close(sock);
		return(false);
	}
	if(ringparam.rx_pending < ringparam.rx_max_pending) {
		ringparam.cmd = ETHTOOL_SRINGPARAM;
		ringparam.rx_pending = ringparam.rx_max_pending;
		string log_set = "set rx_pending " + intToString(ringparam.rx_pending);
		if(ioctl(sock, SIOCETHTOOL, &ifr) < 0) {
			if(log) *log = "failed ioctl (" + log_set + ") - " + strerror(errno) +
				" (This is not a fatal error. Some NICs don't support it.)";
			close(sock);
			return(false);
		} else {
			if(log) *log = "OK " + log_set;
		}
	} else {
		string log_ok = "rx_pending " + intToString(ringparam.rx_pending);
		if(log) *log = "OK " + log_ok;
	}
	close(sock);
	return(true);
}

bool set_eth_coalesce(const char *ifname, string *log) {
	if(log) *log = "";
	int sock = socket(AF_INET, SOCK_DGRAM, 0);
	if(sock < 0) {
		if(log) *log = "cannot open socket";
		return(false);
	}
	ifreq ifr;
	ethtool_coalesce coalesce;
	memset(&ifr, 0, sizeof(ifr));
	memset(&coalesce, 0, sizeof(coalesce));
	coalesce.cmd = ETHTOOL_GCOALESCE;
	strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);
	ifr.ifr_data = (caddr_t)&coalesce;
	if(ioctl(sock, SIOCETHTOOL, &ifr) < 0) {
		if(log) *log = string("failed ioctl (get) - ") + strerror(errno);
		close(sock);
		return(false);
	}
	if(coalesce.rx_coalesce_usecs < 500) {
		coalesce.cmd = ETHTOOL_SCOALESCE;
		coalesce.rx_coalesce_usecs = 1022;
		string log_set = "set rx_coalesce_usecs " + intToString(coalesce.rx_coalesce_usecs);
		if(ioctl(sock, SIOCETHTOOL, &ifr) < 0) {
			if(log) *log = "failed ioctl (" + log_set + ") - " + strerror(errno) + 
				" (This is not a fatal error. Some NICs don't support it.)";
			close(sock);
			return(false);
		} else {
			if(log) *log = "OK " + log_set;
		}
	} else {
		string log_ok = "rx_coalesce_usecs " + intToString(coalesce.rx_coalesce_usecs);
		if(log) *log = "OK " + log_ok;
	}
	close(sock);
	return(true);
}

#ifdef ETHTOOL_GCHANNELS
bool set_eth_channels(const char *ifname, unsigned limit, string *log) {
	if(log) *log = "";
	int sock = socket(AF_INET, SOCK_DGRAM, 0);
	if(sock < 0) {
		if(log) *log = "cannot open socket";
		return(false);
	}
	ifreq ifr;
	ethtool_channels channels;
	memset(&ifr, 0, sizeof(ifr));
	memset(&channels, 0, sizeof(channels));
	channels.cmd = ETHTOOL_GCHANNELS;
	strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);
	ifr.ifr_data = (caddr_t)&channels;
	if(ioctl(sock, SIOCETHTOOL, &ifr) < 0) {
		if(log) *log = string("failed ioctl (get) - ") + strerror(errno);
		close(sock);
		return(false);
	}
	if(channels.rx_count > limit ||
	   channels.tx_count > limit ||
	   channels.combined_count > limit) {
		channels.cmd = ETHTOOL_SCHANNELS;
		string log_set = "set ";
		int count_set = 0;
		if(channels.rx_count > limit) {
			channels.rx_count = limit;
			log_set += "rx_count " + intToString(channels.rx_count);
			++count_set;
		}
		if(channels.tx_count > limit) {
			channels.tx_count = limit;
			if(count_set) log_set += ", ";
			log_set += "tx_count " + intToString(channels.tx_count);
			++count_set;
		}
		if(channels.combined_count > limit) {
			channels.combined_count = limit;
			if(count_set) log_set += ", ";
			log_set += "combined_count " + intToString(channels.combined_count);
			++count_set;
		}
		if(ioctl(sock, SIOCETHTOOL, &ifr) < 0) {
			if(log) *log = "failed ioctl (" + log_set + ") - " + strerror(errno) +
				" (This is not a fatal error. Some NICs don't support it.)";
			close(sock);
			return(false);
		} else {
			if(log) *log = "OK " + log_set;
		}
	} else {
		string log_ok;
		int count_ok = 0;
		if(channels.rx_count > 0) {
			log_ok += "rx_count " + intToString(channels.rx_count);
			++count_ok;
		}
		if(channels.tx_count > 0) {
			if(count_ok) log_ok += ", ";
			log_ok += "tx_count " + intToString(channels.tx_count);
			++count_ok;
		}
		if(channels.combined_count > 0) {
			if(count_ok) log_ok += ", ";
			log_ok += "combined_count " + intToString(channels.combined_count);
			++count_ok;
		}
		if(log) *log = "OK " + log_ok;
	}
	close(sock);
	return(true);
}
#endif

#endif

void handleInterfaceOptions(void) {
	vector<string> interfaces;
	extern char ifname[1024];
	PcapQueue_readFromInterface::getInterfaces(ifname, &interfaces);
	if(!interfaces.size()) {
		return;
	}
	#ifndef FREEBSD
	extern int opt_eth_max_channels;
	int max_channels = opt_eth_max_channels;
	if(max_channels > 0) {
		int cores_on_node = count_cores_on_node(0, NULL);
		if(cores_on_node > 0) {
			if(max_channels > cores_on_node / 2) {
				max_channels = max(cores_on_node / 2, 1);
			}
		} else {
			if(max_channels > sysconf(_SC_NPROCESSORS_ONLN) / 2) {
				max_channels = max((int)(sysconf(_SC_NPROCESSORS_ONLN) / 2), 1);
			}
		}
	}
	for(vector<string>::iterator iface = interfaces.begin(); iface != interfaces.end(); iface++) {
		string log;
		set_eth_ringparam(iface->c_str(), &log);
		syslog(LOG_NOTICE, "%s - set_eth_ringparam: %s", iface->c_str(), log.c_str());
		set_eth_coalesce(iface->c_str(), &log);
		syslog(LOG_NOTICE, "%s - set_eth_coalesce: %s", iface->c_str(), log.c_str());
		#ifdef ETHTOOL_GCHANNELS
		if(max_channels > 0) {
			set_eth_channels(iface->c_str(), max_channels, &log);
			syslog(LOG_NOTICE, "%s - set_eth_channels: %s", iface->c_str(), log.c_str());
		}
		#endif
	}
	#endif
	/* obsolete
	if(!isEthtoolInstalled()) {
		printf("ethtool binary is not installed - NIC's parameters can't be set. This is not a fatal error.\n");
		syslog(LOG_NOTICE, "ethtool binary is not installed - NIC's parameters can't be set. This is not a fatal error.");
		return;
	}
	for(std::vector<string>::iterator iface = ifnamev.begin(); iface != ifnamev.end(); iface++) {
		string rslt;
		rslt = getInterfaceOption("-g", "RX:", (*iface).c_str());
		if(!rslt.empty()) {
			int maxval = atoi(rslt.c_str());
			if (maxval > 0) {
				setInterfaceOption("-G", "rx", (*iface).c_str(), maxval);
			}
		}
		rslt = getInterfaceOption("-c", "rx-usecs:", (*iface).c_str());
		if(!rslt.empty()) {
			int curval = atoi(rslt.c_str());
			if(curval < 500) {
				setInterfaceOption("-C", "rx-usecs", (*iface).c_str(), 1022);
			}
		}
	}
	*/
}

long getSwapUsage(int pid) {
	char buff[128];
	snprintf(buff, sizeof(buff), "/proc/%i/smaps", pid);
	FILE *smaps = fopen(buff, "r");
	if(!smaps) {
		if(errno == EACCES) {
			return(-2);
		}
		syslog(LOG_ERR, "Can't open smaps file %s: errno %i", buff, errno);
		return(-1);
	}
	long swapSize = 0;
	while(fgets(buff, sizeof(buff), smaps)) {
		if(strstr(buff, "Swap:")) {
			char *p = strchr(buff, ' ');
			if (p) {
				unsigned int i = atoi(p);
				swapSize += i;
			}
		}
	}
	fclose(smaps);
	return(swapSize);
}

pid_t findMysqlProcess(void) {
	#if PREFER_VM_PEXEC
	for(int i = 0; i < 2; i++) {
		SimpleBuffer out;
		if(vm_pexec((string("pgrep '") + (i == 0 ? "mysqld" : "mariadbd") + "$'").c_str(), &out) && out.size()) {
			int mysql_pid = atoi((char*)out);
			if(mysql_pid > 0) {
				return(mysql_pid);
			}
		}
	}
	return(0);
	#else
	int mysql_pid = 0;
	for(int i = 0; i < 2 && !mysql_pid; i++) {
		FILE *cmd_pipe = popen((string("pgrep '") + (i == 0 ? "mysqld" : "mariadbd") + "$' 2>&1").c_str(), "r");
		if(cmd_pipe) {
			char buff[256];
			int lines = 0;
			while(fgets(buff, sizeof(buff), cmd_pipe)) {
				++lines;
				if(lines == 1) {
					mysql_pid = atoi(buff);
				}
			}
			pclose(cmd_pipe);
		}
	}
	return(mysql_pid);
	#endif
}

/* we have 10sec loop */
#define SEVEN_DAYS 60480
#define ONE_HOUR 360
void checkMysqlSwapUsage(void) {
	extern int swapMysqlDelayCount;
	if(!mysqlPid) {
		mysqlPid = findMysqlProcess();
		if(!mysqlPid) {
			syslog(LOG_INFO, "Mysql's pid not found so mysql's swap usage will not be checked for next seven days.");
			swapMysqlDelayCount = SEVEN_DAYS;
			return;
		}
	}
	long swapSize = getSwapUsage(mysqlPid);
	if(swapSize == -1) { /* mysql restart ?! zero pid  */
		mysqlPid = 0;
	} else if(swapSize == -2) {
		mysqlPid = 0;
		syslog(LOG_INFO, "I don't have privileges to read mysql's smaps file so mysql's swap usage will not be checkedi for next seven days.");
		swapMysqlDelayCount = SEVEN_DAYS;
	} else if (swapSize > 0) {
		char note[256];
		snprintf(note, sizeof(note), "The mysql's memory is in the swap (%li KB). This can lead to performance degradation. Please consider to disable the swap. For more info see http://www.voipmonitor.org/doc/Swap", swapSize);
		cLogSensor::log(cLogSensor::notice, note);
		swapMysqlDelayCount = SEVEN_DAYS;
	} else {
		swapMysqlDelayCount = ONE_HOUR;
	}
}

void checkSwapUsage(void) {
	extern int swapDelayCount;
	pid_t pid = getpid();
	long swapSize = getSwapUsage(pid);
	if (swapSize > 0) {
		char note[256];
		snprintf(note, sizeof(note), "The sensor's memory is in the swap (%li KB). This can lead to performance degradation. Please consider to disable the swap. For more info see http://www.voipmonitor.org/doc/Swap", swapSize);
		cLogSensor::log(cLogSensor::notice, note);
		swapDelayCount = SEVEN_DAYS;
	} else {
		swapDelayCount = ONE_HOUR;
	}
}


cTimer::cTimer(void *data) {
	this->data = data;
	timer_thread = 0;
	every_ms = 0;
}

cTimer::~cTimer() {
	stop();
}

void cTimer::setEveryMS(unsigned every_ms) {
	this->every_ms = every_ms;
}

void cTimer::start() {
	if(timer_thread) {
		return;
	}
	terminating = false;
	vm_pthread_create("timer", &timer_thread, NULL, cTimer::_timerFce, this, __FILE__, __LINE__);
}

void cTimer::stop() {
	if(timer_thread) {
		terminating = true;
		pthread_join(timer_thread, NULL);
		timer_thread = 0;
		terminating = false;
	}
}

void *cTimer::_timerFce(void *arg) {
	((cTimer*)arg)->timerFce();
	return(NULL);
}

void cTimer::timerFce() {
	u_int64_t last_time_us = 0;
	u_int32_t last_time_s = 0;
	u_int32_t last_time_m = 0;
	while(!terminating) {
		u_int64_t time_us = getTimeUS();
		if(every_ms) {
			if(last_time_us) {
				if(time_us / 1000 >= last_time_us / 1000 + every_ms) {
					evTimer(0, _tt_every_ms, data);
					last_time_us = time_us;
				}
			} else {
				last_time_us = time_us;
			}
			usleep(min((int)(1000000 - time_us % 1000000), every_ms < 10 ? 1000 : 10000));
		} else {
			u_int32_t time_s = time_us / 1000000;
			u_int32_t time_m = time_s / 60;
			if(last_time_us) {
				int typeChangeTime = 0;
				if(time_s > last_time_s) {
					typeChangeTime |= _tt_sec;
					last_time_s = time_s;
					if(time_m > last_time_m) {
						typeChangeTime |= _tt_min;
						last_time_m = time_m;
					}
				}
				if(typeChangeTime) {
					evTimer(time_s, typeChangeTime, data);
				}
			} else {
				last_time_s = time_s;
				last_time_m = time_m;
			}
			last_time_us = time_us;
			usleep(min((int)(1000000 - time_us % 1000000), 10000));
		}
	}
}


cWsCalls::cWsCalls() {
	csv = NULL;
}

cWsCalls::~cWsCalls() {
	delete csv;
}

void cWsCalls::load(const char *filename) {
	csv = new FILE_LINE(0) cCsv;
	csv->setFirstRowContainFieldNames();
	csv->load(filename);
	//cout << csv.getRowsCount() << endl;
	for(unsigned i = 1; i <= csv->getRowsCount(); i++) {
		map<string, string> row;
		csv->getRow(i, &row);
		if(row["Call-ID"].empty()) {
			continue;
		}
		if(row["Info"].substr(0, 7) != "Request" && row["Info"].substr(0, 6) != "Status") {
			cout << " * bad csv row (err 1) with Call-ID: " << row["Call-ID"] 
			     << " / " 
			     << "Info: " << row["Info"] << endl;
			continue;
		}
		vector<string> Call_ID;
		vector<string> Request_Line;
		vector<string> Status_Line;
		vector<string> CSeq;
		vector<string> Info;
		if(row["Call-ID"].find(',') != string::npos) {
			Call_ID = split(row["Call-ID"].c_str(), ",", true);
			Request_Line = split(row["Request-Line"].c_str(), ",", true);
			Status_Line = split(row["Status-Line"].c_str(), ",", true);
			CSeq = split(row["CSeq"].c_str(), ",", true);
			Info = split(row["Info"].c_str(), "|", true);
		} else {
			Call_ID.push_back(row["Call-ID"]);
			Request_Line.push_back(row["Request-Line"]);
			Status_Line.push_back(row["Status-Line"]);
			CSeq.push_back(row["CSeq"]);
			Info.push_back(row["Info"]);
		}
		if(!(Call_ID.size() == CSeq.size() &&
		     Call_ID.size() == Info.size() &&
		     Call_ID.size() == (!row["Request-Line"].empty() ? Request_Line.size() : Status_Line.size()))) {
			cout << " * bad csv row (err 2) with Call-ID: " << row["Call-ID"] 
			     << " / "
			     << "Request-Line: " << row["Request-Line"] << " / "
			     << "Status-Line: " << row["Status-Line"] << " / "
			     << "CSeq: " << row["CSeq"] << " / "
			     << "Info: " << row["Info"] << endl;
			continue;
		}
		//cout << row["Call-ID"] << endl;
		//cout << row["Request-Line"] << endl;
		//cout << row["Status-Line"] << endl;
		for(unsigned i = 0; i < Call_ID.size(); i++) {
			sCall *call;
			map<string, sCall>::iterator iter = calls.find(Call_ID[i]);
			if(iter != calls.end()) {
				call = &iter->second;
			} else {
				call = &calls[Call_ID[i]];
				call->callid = Call_ID[i];
			}
			sSip sip;
			sip.info = Info[i];
			sip.request = !row["Request-Line"].empty();
			sip.str = !row["Request-Line"].empty() ? Request_Line[i] : Status_Line[i];
			if(!parse_sip_method(sip.str.c_str(), sip.str.length(), true, NULL)) {
				cout << " * bad csv row (err 3) with Call-ID: " << row["Call-ID"] 
				     << " / " 
				     << "sip.str: " << sip.str << endl;
				continue;
			}
			sip.cseq = CSeq[i];
			sip.src = row["Source"];
			sip.src_port = row["Source Port"];
			sip.dst = row["Destination"];
			sip.dst_port = row["Destination Port"];
			bool dupl = false;
			if(call->sip.size()) {
				for(unsigned i = 0; i < call->sip.size(); i++) {
					if(call->sip[i] == sip) {
						dupl = true;
						break;
					}
				}
			}
			if(!dupl) {
				call->sip.push_back(sip);
			}
		}
	}
	cout << "wireshark csv load finished (" << calls.size() << " calls)" << endl;
}

void cWsCalls::setConfirm(const char *callid, bool request, const char *str, const char *cseq) {
	map<string, sCall>::iterator iter = calls.find(callid);
	if(iter != calls.end()) {
		for(vector<sSip>::iterator iter2 = iter->second.sip.begin(); iter2 != iter->second.sip.end(); iter2++) {
			if(!iter2->confirm &&
			   iter2->request == request &&
			   iter2->str == str &&
			   iter2->cseq == cseq) {
				iter2->confirm = true;
				break;
			}
		}
	}
}

string cWsCalls::printUnconfirmed() {
	ostringstream out;
	unsigned counter = 0;
	for(map<string, sCall>::iterator iter = calls.begin(); iter != calls.end(); iter++) {
		if(!iter->second.isConfirmed()) {
			out << (++counter) << "  - " << iter->first
			    << endl;
			for(unsigned i = 0; i < iter->second.sip.size(); i++) {
				out << "   "
				    << (iter->second.sip[i].confirm ? " " : "*")
				    << " " << (i + 1) 
				    << " " << iter->second.sip[i].str
				    << " " << iter->second.sip[i].cseq
				    << " (" << iter->second.sip[i].info << ")"
				    << endl;
				out << "     "
				    << "     ( filter: "
				    << "ip" << (iter->second.sip[i].src.find(':') != string::npos ? "v6" : "") << ".addr == " << iter->second.sip[i].src << " && "
				    << "ip" << (iter->second.sip[i].dst.find(':') != string::npos ? "v6" : "") << ".addr == " << iter->second.sip[i].dst << " && "
				    << "tcp.port == " << iter->second.sip[i].src_port << " && "
				    << "tcp.port == " << iter->second.sip[i].dst_port << " )"
				    << endl;
			}
		}
	}
	return(out.str());
}


#if HAVE_LIBJEMALLOC
string jeMallocStat(bool full) {
	string rslt;
	string tempFileName = tmpnam();
	if(tempFileName.empty()) {
		syslog(LOG_ERR, "Can't get tmp filename in the jeMallocStat.");
		return(rslt);
	}
	char *tempFileNamePointer = (char*)tempFileName.c_str();
	mallctl("prof.dump", NULL, NULL, &tempFileNamePointer, sizeof(char*));
	FILE *jeout = fopen(tempFileName.c_str(), "rt");
	if(jeout) {
		char *buff = new FILE_LINE(42067) char[10000];
		while(fgets(buff, 10000, jeout)) {
			if(full) {
				rslt += buff;
			} else {
				if(reg_match(buff, "MAPPED_LIBRARIES", __FILE__, __LINE__)) {
					break;
				}
				if(*buff) {
					if(reg_match(buff, "^[0-9]+: [0-9]+", __FILE__, __LINE__)) {
						char *pointerToSizeSeparator = strchr(buff, ':');
						if(pointerToSizeSeparator &&
						   atoll(buff) * atoll(pointerToSizeSeparator + 2) > sverb.memory_stat_ignore_limit) {
							rslt += buff;
						}
					} else {
						rslt += buff;
					}
				}
			}
		}
		delete [] buff;
		fclose(jeout);
	}
	unlink(tempFileName.c_str());
	return(rslt);
}
#else
string jeMallocStat(bool /*full*/) {
	return("");
}
#endif //HAVE_LIBJEMALLOC

#if HAVE_LIBJEMALLOC
void jeMallocStat_save() {
	string stat = jeMallocStat(true);
	if(!stat.length()) {
		return;
	}
	time_t act_time = time(NULL);
	tm act_time_local = time_r(&act_time);
	char hourFolder[50];
	strftime(hourFolder, sizeof(hourFolder), "%Y-%m-%d/%H", &act_time_local);
	char minuteSecondFile[50];
	strftime(minuteSecondFile, sizeof(minuteSecondFile), "%M-%S", &act_time_local);
	extern string opt_jemalloc_stat_full_folder;
	string folder = opt_jemalloc_stat_full_folder + "/" + hourFolder;
	if(!file_exists(folder)) {
		mkdir_r(folder, 0777);
	}
	FileZipHandler *fileZipHandler =  new FILE_LINE(0) FileZipHandler(8 * 1024, 0, FileZipHandler::gzip);
	if(fileZipHandler->open(tsf_na, (folder + "/mm_" + minuteSecondFile + ".gz").c_str())) {
		fileZipHandler->write((char*)stat.c_str(), stat.length());
		fileZipHandler->close();
	}
	delete fileZipHandler;
}
#else
void jeMallocStat_save() {
}
#endif //HAVE_LIBJEMALLOC


#if defined(__x86_64__)
void cpuid(int info[4], int infoType, int ecxValue) {
	__asm__ __volatile__(
		"cpuid":
		"=a"(info[0]), "=b"(info[1]), "=c"(info[2]), "=d"(info[3]) :
		"a"(infoType), "c"(ecxValue)
	);
}

int check_sse3() {
	int info[4];
	cpuid(info, 1, 0);
	return (info[2] & (1 << 0)) != 0;
}

int check_ssse3() {
	int info[4];
	cpuid(info, 1, 0);
	return (info[2] & (1 << 9)) != 0;
}

int check_avx() {
	int info[4];
	cpuid(info, 1, 0);
	return (info[2] & (1 << 28)) != 0;
}

int check_f16c() {
	int info[4];
	cpuid(info, 1, 0);
	return (info[2] & (1 << 29)) != 0;
}

int check_fma() {
	int info[4];
	cpuid(info, 1, 0);
	return (info[2] & (1 << 12)) != 0;
}

int check_avx2() {
	int info[4];
	cpuid(info, 0, 0);
	if(info[0] >= 7) {
		cpuid(info, 7, 0);
		return (info[1] & (1 << 5)) != 0;
	}
	return 0;
}

#include <cpuid.h>
bool check_vmware_cpuid() {
	unsigned int eax, ebx, ecx, edx;
	// Kontrola přítomnosti hypervizoru
	if(!__get_cpuid(1, &eax, &ebx, &ecx, &edx)) {
		// Instrukce CPUID není podporována
		return false;
	}
	if(!(ecx & (1 << 31))) {
		// Bit 31 v registru ECX není nastaven, hypervizor není přítomen
		return false;
	}
	// Získání Hypervisor Vendor ID
	__cpuid(0x40000000, eax, ebx, ecx, edx);
	char hyper_vendor[13];
	memcpy(hyper_vendor, &ebx, 4);
	memcpy(hyper_vendor + 4, &ecx, 4);
	memcpy(hyper_vendor + 8, &edx, 4);
	hyper_vendor[12] = '\0';
	if(strcmp(hyper_vendor, "VMwareVMware") == 0) {
		return true;
	}
	return false;
}
bool check_vmware_dmi() {
	const char* dmi_paths[] = {
		"/sys/class/dmi/id/sys_vendor",
		"/sys/class/dmi/id/product_name",
		"/sys/class/dmi/id/board_vendor",
		"/sys/class/dmi/id/bios_vendor"
	};
	for(unsigned i = 0; i < sizeof(dmi_paths) / sizeof(dmi_paths[0]); i++) {
		std::ifstream file(dmi_paths[i]);
		if(file.is_open()) {
			std::string content;
			std::getline(file, content);
			if(content.find("VMware") != std::string::npos) {
				return true;
			}
		}
	}
	return false;
}
bool check_vmware_cpuinfo() {
	std::ifstream file("/proc/cpuinfo");
	if(file.is_open()) {
		std::string line;
		while(std::getline(file, line)) {
			if(line.find("vendor_id") != std::string::npos &&
			   line.find("VMware") != std::string::npos) {
				return true;
			}
		}
	}
	return false;
}
bool is_vmware() {
	return(check_vmware_cpuid() ||
	       check_vmware_dmi() ||
	       check_vmware_cpuinfo());
}
#endif

cRegExp *number2Regex(const char *number) {
	string reg = string(number);
	bool addStart = false;
	bool addEnd = false;
	if(reg[0] == '[') {
		reg.erase(0, 1);
	}
	if(reg[reg.length() - 1] == ']') {
		reg.erase(reg.length() - 1, 1);
	}
	if(reg[0] == '%') {
		reg.erase(0, 1);
		addEnd = true;
	}
	if(reg[reg.length() - 1] == '%') {
		reg.erase(reg.length() - 1, 1);
		addStart = true;
	}
	if(reg.find('_', 0) != string::npos) {
		addEnd = true;
		addStart = true;
		replace(reg.begin(), reg.end(), '_', '.');
	}
	if(addStart) {
		reg.insert(reg.begin(), 1, '^');
	}
	if(addEnd) {
		reg.append(1, '$');
	}
	if(check_regexp(reg.c_str())) {
		cRegExp *regexp = new FILE_LINE(0) cRegExp(reg.c_str());
		return(regexp);
	}
	return(NULL);
}


string format_metric(double value, int sig_digits, const char *zero) {
	if(!value) return(zero);
	const char *prefixes[]  = {"", "k", "M", "G", "T"};
	const int exponents[] = {  0,   3,   6,   9,  12 };
	int magnitude = (int)floor(log10(fabs(value)));
	int shift = magnitude - (sig_digits - 1);
	double factor = pow(10.0, shift);
	value = round(value / factor) * factor;
	if(!value) return(zero);
	int exponent_id = 0;
	double absval = fabs(value);
	for(int i = 1; i < (int)(sizeof(exponents) / sizeof(exponents[0])); ++i) {
		if(absval >= pow(10.0, exponents[i])) {
			exponent_id = i;
		} else {
			break;
		}
	}
	double scaled = value / pow(10.0, exponents[exponent_id]);
	if(fabs(scaled) >= 1000.0 && exponent_id + 1 < (int)(sizeof(exponents) / sizeof(exponents[0]))) {
		scaled /= 1000.0;
		++exponent_id;
	}
	int int_digits;
	if(scaled == 0) {
		int_digits = 1;
	} else {
		int_digits = (int)floor(log10(fabs(scaled))) + 1;
		if(int_digits < 1) {
			int_digits = 1;
		}
	}
	int dec_places = sig_digits - int_digits;
	if(dec_places < 0) {
		dec_places = 0;
	}
	char out[256];
	snprintf(out, sizeof(out), "%.*f%s", dec_places, scaled, prefixes[exponent_id]);
	return(out);
}

bool files_name_cmp(const string &a, const string &b) {
	if(isdigit(a[0]) && isdigit(b[0])) {
		return(atoi(a.c_str()) < atoi(b.c_str()));
	} else {
		return(strcmp(a.c_str(), b.c_str()) < 0);
	}
}


cPiiMasking::cKey::cKey(const char *secret) {
	#ifdef HAVE_OPENSSL
	unsigned char hash[SHA256_DIGEST_LENGTH];
	SHA256_CTX sha256;
	SHA256_Init(&sha256);
	SHA256_Update(&sha256, secret, strlen(secret));
	SHA256_Final(hash, &sha256);
	memcpy(key, hash, sizeof(key));
	memcpy(iv, hash + 16, sizeof(iv));
	#else
	memset(key, 0, sizeof(key));
	memset(iv, 0, sizeof(iv));
	#endif
}

cPiiMasking::cPiiMasking(eMaskingMode mode, const char *secret, bool do_normalize, cKey *key) {
	this->mode = mode;
	if(secret) {
		this->secret = secret;
	}
	this->do_normalize = do_normalize;
	this->redact_mode = _redact_char;
	this->redact_char = 'X';
	this->redact_text = "REDACTED";
	this->hash_prefix = "piih_";
	this->encrypt_prefix = "piie_";
	this->key = key;
	this->key_is_ext = key != NULL;
}

cPiiMasking::~cPiiMasking() {
	if(key && !key_is_ext) {
		delete key;
	}
}

void cPiiMasking::setRedactChar(char c) {
	redact_mode = _redact_char;
	redact_char = c;
}

void cPiiMasking::setRedactText(const char *text) {
	redact_mode = _redact_text;
	redact_text = text;
}

void cPiiMasking::setHashPrefix(const char *prefix) {
	hash_prefix = prefix;
}

void cPiiMasking::setEncryptPrefix(const char *prefix) {
	encrypt_prefix = prefix;
}

string cPiiMasking::normalize(const char *number) {
	string result;
	bool has_plus = false;
	const char *p = number;
	while(*p) {
		if(*p == '+' && !has_plus && result.empty()) {
			result += '+';
			has_plus = true;
		} else if(isdigit(*p)) {
			result += *p;
		} else if(!has_plus && result.empty() && *p == '0' && *(p+1) == '0') {
			result += '+';
			has_plus = true;
			p++;
		}
		p++;
	}
	return(result);
}

string cPiiMasking::mask(const char *number) {
	switch(mode) {
	case _mode_redact:
		return(redact(number));
	case _mode_hash:
		return(hash(number));
	case _mode_encrypt:
		return(encrypt(number));
	}
	return(redact(number));
}

string cPiiMasking::unmask(const char *masked) {
	if(isEncrypted(masked)) {
		return(decrypt(masked));
	}
	return(masked);
}

string cPiiMasking::redact(const char *number) {
	if(redact_mode == _redact_text) {
		return(redact_text);
	}
	size_t len = strlen(number);
	return(string(len, redact_char));
}

string cPiiMasking::hash(const char *number) {
	string input = do_normalize ? normalize(number) : number;
	return(hash_prefix + hmacSha256(input.c_str()));
}

string cPiiMasking::encrypt(const char *number) {
	string input = do_normalize ? normalize(number) : number;
	return(encrypt_prefix + aesEncrypt(input.c_str()));
}

string cPiiMasking::decrypt(const char *encrypted) {
	if(!isEncrypted(encrypted)) {
		return(encrypted);
	}
	return(aesDecrypt(encrypted + encrypt_prefix.length()));
}

bool cPiiMasking::isEncrypted(const char *str) {
	return(!strncmp(str, encrypt_prefix.c_str(), encrypt_prefix.length()));
}

void cPiiMasking::initKey() {
	if(key) {
		return;
	}
	key = new cKey(secret.c_str());
}

cPiiMasking::cKey *cPiiMasking::getKey() {
	initKey();
	return(key);
}

string cPiiMasking::hmacSha256(const char *data) {
	#ifdef HAVE_OPENSSL
	unsigned char hash[EVP_MAX_MD_SIZE];
	unsigned int hash_len;
	HMAC(EVP_sha256(), secret.c_str(), secret.length(),
	     (unsigned char*)data, strlen(data), hash, &hash_len);
	return(toBase64Url(hash, 12));
	#else
	(void)data;
	return("");
	#endif
}

string cPiiMasking::aesEncrypt(const char *data) {
	#ifdef HAVE_OPENSSL
	cKey *k = getKey();
	int data_len = strlen(data);
	unsigned char *buf = new unsigned char[data_len];
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	EVP_EncryptInit_ex(ctx, EVP_aes_128_ctr(), NULL, k->getKey(), k->getIv());
	int out_len = 0;
	EVP_EncryptUpdate(ctx, buf, &out_len, (unsigned char*)data, data_len);
	EVP_CIPHER_CTX_free(ctx);
	string encoded = toBase64Url(buf, out_len);
	delete[] buf;
	return(encoded);
	#else
	(void)data;
	return("");
	#endif
}

string cPiiMasking::aesDecrypt(const char *data) {
	#ifdef HAVE_OPENSSL
	size_t decoded_len;
	string decoded = fromBase64Url(data, &decoded_len);
	if(decoded_len < 1) {
		return("");
	}
	cKey *k = getKey();
	unsigned char *buf = new unsigned char[decoded_len];
	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	EVP_DecryptInit_ex(ctx, EVP_aes_128_ctr(), NULL, k->getKey(), k->getIv());
	int out_len = 0;
	EVP_DecryptUpdate(ctx, buf, &out_len, (unsigned char*)decoded.data(), decoded_len);
	EVP_CIPHER_CTX_free(ctx);
	string result((char*)buf, out_len);
	delete[] buf;
	return(result);
	#else
	(void)data;
	return("");
	#endif
}

string cPiiMasking::toBase64Url(const unsigned char *data, size_t len) {
	string b64 = base64_encode(data, len);
	for(size_t i = 0; i < b64.length(); i++) {
		if(b64[i] == '+') b64[i] = '-';
		else if(b64[i] == '/') b64[i] = '_';
	}
	while(!b64.empty() && b64[b64.length() - 1] == '=') {
		b64.erase(b64.length() - 1);
	}
	return(b64);
}

string cPiiMasking::fromBase64Url(const char *data, size_t *out_len) {
	string b64 = data;
	for(size_t i = 0; i < b64.length(); i++) {
		if(b64[i] == '-') b64[i] = '+';
		else if(b64[i] == '_') b64[i] = '/';
	}
	while(b64.length() % 4 != 0) {
		b64 += '=';
	}
	int dst_len;
	u_char *decoded = base64decode(b64.c_str(), &dst_len);
	string result((char*)decoded, dst_len);
	delete[] decoded;
	*out_len = dst_len;
	return(result);
}

string pii_masking(const char *number) {
	if(!number || !*number) {
		return("");
	}
	extern bool opt_pii_enable;
	extern cPiiMasking *pii_mask;
	if(!opt_pii_enable || !pii_mask) {
		return(number);
	}
	return(pii_mask->mask(number));
}

string cPiiMaskingSipPacket::mask(const char *sip_content, size_t len, const char **headers) {
	extern bool opt_pii_enable;
	if(!opt_pii_enable) {
		return(string(sip_content, len));
	}
	size_t header_end = len;
	for(size_t i = 0; i + 1 < len; i++) {
		if((sip_content[i] == '\n' && sip_content[i+1] == '\n') ||
		   (i + 3 < len &&
		    sip_content[i] == '\r' && sip_content[i+1] == '\n' &&
		    sip_content[i+2] == '\r' && sip_content[i+3] == '\n')) {
			header_end = (sip_content[i] == '\n') ? i + 2 : i + 4;
			break;
		}
	}
	string result;
	result.reserve(len + 256);
	size_t i = 0;
	bool first_line = true;
	while(i < header_end) {
		size_t line_start = i;
		while(i < header_end && sip_content[i] != '\r' && sip_content[i] != '\n') {
			i++;
		}
		size_t line_end = i;
		size_t line_len = line_end - line_start;
		bool is_auth_header = anonymize_username && line_len > 14 &&
				      (((sip_content[line_start] == 'a' || sip_content[line_start] == 'A') &&
					!strncasecmp(sip_content + line_start + 1, "uthorization:", 13)) ||
				       (line_len > 20 &&
					(sip_content[line_start] == 'p' || sip_content[line_start] == 'P') &&
					!strncasecmp(sip_content + line_start + 1, "roxy-authorization:", 19)));
		if(first_line || lineMatchesHeader(sip_content + line_start, line_len, headers)) {
			string masked = maskLine(sip_content + line_start, line_len);
			if(is_auth_header) {
				string masked_username = maskUsername(masked.c_str(), masked.length());
				if(!masked_username.empty()) {
					masked = masked_username;
				}
			}
			result += masked;
		} else if(is_auth_header) {
			string masked_username = maskUsername(sip_content + line_start, line_len);
			if(!masked_username.empty()) {
				result += masked_username;
			} else {
				result.append(sip_content + line_start, line_len);
			}
		} else {
			result.append(sip_content + line_start, line_len);
		}
		while(i < header_end && (sip_content[i] == '\r' || sip_content[i] == '\n')) {
			result += sip_content[i++];
		}
		first_line = false;
	}
	if(header_end < len) {
		result.append(sip_content + header_end, len - header_end);
	}
	return(result);
}

void cPiiMaskingSipPacket::setHeaders(const char *headers_str) {
	headers.clear();
	all_headers = false;
	if(!headers_str || !*headers_str) {
		return;
	}
	if(!strcasecmp(headers_str, "all")) {
		all_headers = true;
		return;
	}
	vector<string> h = split(headers_str, split(",|;| ", "|"), true);
	for(size_t i = 0; i < h.size(); i++) {
		if(!h[i].empty()) {
			string header = h[i];
			if(header[header.length() - 1] != ':') {
				header += ':';
			}
			headers.push_back(header);
		}
	}
}

bool cPiiMaskingSipPacket::lineMatchesHeader(const char *line_start, size_t line_len, const char **headers) {
	if(!headers || !headers[0]) {
		return(true);
	}
	for(size_t h = 0; headers[h]; h++) {
		size_t hdr_len = strlen(headers[h]);
		if(hdr_len <= line_len && !strncasecmp(line_start, headers[h], hdr_len)) {
			return(true);
		}
	}
	return(false);
}

string cPiiMaskingSipPacket::maskLine(const char *line, size_t len) {
	string result;
	result.reserve(len + 64);
	size_t i = 0;
	string callername;
	bool in_quotes = false;
	size_t callername_start = 0;
	size_t callername_result_pos = 0;
	while(i < len) {
		if(anonymize_callername && line[i] == '"') {
			if(!in_quotes) {
				in_quotes = true;
				callername_start = i + 1;
				result += line[i++];
				callername_result_pos = result.length();
			} else {
				callername.assign(line + callername_start, i - callername_start);
				in_quotes = false;
				result += line[i++];
			}
			continue;
		}
		if(in_quotes) {
			result += line[i++];
			continue;
		}
		bool found_angle_sip = (line[i] == '<' && isSipUri(line, len, i + 1));
		bool found_angle_tel = (line[i] == '<' && isTelUri(line, len, i + 1));
		if(anonymize_callername && (found_angle_sip || found_angle_tel)) {
			if(!callername.empty()) {
				string masked_cname = maskCallername(callername);
				result.replace(callername_result_pos, callername.length(), masked_cname);
				callername.clear();
			} else {
				size_t end_pos = result.length();
				while(end_pos > 0 && result[end_pos - 1] == ' ') {
					end_pos--;
				}
				if(end_pos > 0) {
					size_t colon_pos = result.rfind(':');
					size_t start_pos = 0;
					if(colon_pos != string::npos && colon_pos < end_pos) {
						start_pos = colon_pos + 1;
						while(start_pos < end_pos && result[start_pos] == ' ') {
							start_pos++;
						}
					}
					if(start_pos < end_pos) {
						string unquoted_cname = result.substr(start_pos, end_pos - start_pos);
						if(strcasecmp(unquoted_cname.c_str(), "sip") != 0 &&
						   strcasecmp(unquoted_cname.c_str(), "tel") != 0 &&
						   strcasecmp(unquoted_cname.c_str(), "urn") != 0 &&
						   unquoted_cname.find(':') == string::npos) {
							string masked_cname = maskCallername(unquoted_cname);
							result.replace(start_pos, end_pos - start_pos, masked_cname);
						}
					}
				}
			}
		}
		bool found_sip = found_angle_sip || isSipUri(line, len, i);
		bool found_tel = found_angle_tel || isTelUri(line, len, i);
		if(found_sip) {
			if(found_angle_sip) {
				result += line[i++];
			}
			result += maskUriUserPart(line, len, i, true);
		} else if(found_tel) {
			if(found_angle_tel) {
				result += line[i++];
			}
			result += maskUriUserPart(line, len, i, false);
		} else {
			size_t block_start = i++;
			while(i < len &&
			      line[i] != '"' && line[i] != '<' &&
			      !isSipUri(line, len, i) && !isTelUri(line, len, i)) {
				i++;
			}
			result.append(line + block_start, i - block_start);
		}
	}
	return(result);
}

string cPiiMaskingSipPacket::maskCallername(const string &cname) {
	const char *cname_str = cname.c_str();
	size_t cname_length = cname.length();
	bool has_uri = false;
	for(size_t i = 0; i + 4 <= cname_length; i++) {
		if(isSipUri(cname_str, cname_length, i) || isTelUri(cname_str, cname_length, i)) {
			has_uri = true;
			break;
		}
	}
	if(!has_uri) {
		return(pii_masking(cname_str));
	}
	string result;
	result.reserve(cname_length + 32);
	size_t i = 0;
	while(i < cname_length) {
		if(isSipUri(cname_str, cname_length, i)) {
			result += maskUriUserPart(cname_str, cname_length, i, true);
		} else if(isTelUri(cname_str, cname_length, i)) {
			result += maskUriUserPart(cname_str, cname_length, i, false);
		} else {
			size_t block_start = i++;
			while(i < cname_length && !isSipUri(cname_str, cname_length, i) && !isTelUri(cname_str, cname_length, i)) {
				i++;
			}
			result.append(cname_str + block_start, i - block_start);
		}
	}
	return(result);
}

string cPiiMaskingSipPacket::maskUsername(const char *line, size_t len) {
	const char *found = strncasestr(line, "username=\"", len);
	if(!found) {
		return("");
	}
	string result;
	result.reserve(len + 32);
	size_t pos = 0;
	while(found) {
		size_t found_pos = found - line;
		result.append(line + pos, found_pos - pos + 10);
		pos = found_pos + 10;
		size_t username_start = pos;
		while(pos < len && line[pos] != '"') {
			pos++;
		}
		if(pos > username_start) {
			string username(line + username_start, pos - username_start);
			result += pii_masking(username.c_str());
		}
		if(pos < len) {
			found = strncasestr(line + pos, "username=\"", len - pos);
		} else {
			found = NULL;
		}
	}
	if(pos < len) {
		result.append(line + pos, len - pos);
	}
	return(result);
}

string cPiiMaskingSipPacket::maskUriUserPart(const char *s, size_t len, size_t &pos, bool is_sip) {
	string result;
	result.append(s + pos, 4);
	pos += 4;
	if(is_sip) {
		size_t at_pos = pos;
		while(at_pos < len && s[at_pos] != '@' && s[at_pos] != '>' && s[at_pos] != ' ' && s[at_pos] != '\r' && s[at_pos] != '\n') {
			at_pos++;
		}
		if(at_pos < len && s[at_pos] == '@') {
			size_t user_end = pos;
			while(user_end < at_pos && s[user_end] != ';') {
				user_end++;
			}
			string user_part(s + pos, user_end - pos);
			result += pii_masking(user_part.c_str());
			pos = user_end;
		}
	} else {
		size_t num_start = pos;
		while(pos < len && s[pos] != ';' && s[pos] != '>' && s[pos] != ' ' && s[pos] != '\r' && s[pos] != '\n') {
			pos++;
		}
		if(pos > num_start) {
			string num_part(s + num_start, pos - num_start);
			result += pii_masking(num_part.c_str());
		}
	}
	return(result);
}

vector<string> cPiiMaskingSipPacket::headers;
bool cPiiMaskingSipPacket::all_headers = false;
bool cPiiMaskingSipPacket::anonymize_callername = true;
bool cPiiMaskingSipPacket::anonymize_username = true;

string pii_sip_packet_masking(const char *sip_content, size_t len) {
	return(pii_sip_packet_masking(sip_content, len, cPiiMaskingSipPacket::getHeaders()));
}

string pii_sip_packet_masking(const char *sip_content, size_t len, const char **headers) {
	return(cPiiMaskingSipPacket::mask(sip_content, len, headers));
}

string pii_sip_packet_masking(const char *sip_content, size_t len, vector<string> *headers) {
	if(!headers || headers->empty()) {
		return(cPiiMaskingSipPacket::mask(sip_content, len, NULL));
	}
	const char *h[headers->size() + 1];
	for(size_t i = 0; i < headers->size(); i++) {
		h[i] = (*headers)[i].c_str();
	}
	h[headers->size()] = NULL;
	return(cPiiMaskingSipPacket::mask(sip_content, len, h));
}
