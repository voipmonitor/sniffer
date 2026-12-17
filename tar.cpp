#include "voipmonitor.h"

#ifdef FREEBSD
#include <sys/types.h>
#include <netinet/in.h>
#endif

#include <regex.h>
#include <sys/time.h>
#include <string.h>
#include <net/ethernet.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <net/if.h>
#include <syslog.h>
#include <sys/ioctl.h>
#include <sys/syscall.h>
#include <sys/statvfs.h>
#include <cerrno>
#include <json.h>
#include <iomanip>
#ifdef HAVE_OPENSSL
#include <openssl/sha.h>
#endif
#include <fcntl.h>
#include <pwd.h>
#include <grp.h>
#include <stdio.h>
#include <fts.h>

#ifdef FREEBSD
#include <sys/uio.h>
#include <sys/thr.h>
#else
#include <sys/sysmacros.h>
#include <sys/sendfile.h>
#endif

#include <algorithm> // for std::min
#include <iostream>

#include "tools_dynamic_buffer.h"
#include "calltable.h"
#include "rtp.h"
#include "tools.h"
#include "md5.h"
#include "pcap_queue.h"
#include "sql_db.h"
#include "tar.h"
#include "tools.h"
#include "config.h"
#include "cleanspool.h"
#include "manager.h"


using namespace std;


volatile unsigned int glob_tar_queued_files;

extern bool opt_pcap_dump_tar_use_hash_instead_of_long_callid;
extern int opt_pcap_dump_tar_compress_sip;
extern int opt_pcap_dump_tar_sip_level_gzip;
extern int opt_pcap_dump_tar_sip_level_lzma;
extern int opt_pcap_dump_tar_sip_level_zstd;
extern int opt_pcap_dump_tar_compress_rtp;
extern int opt_pcap_dump_tar_rtp_level_gzip;
extern int opt_pcap_dump_tar_rtp_level_lzma;
extern int opt_pcap_dump_tar_rtp_level_zstd;
extern int opt_pcap_dump_tar_compress_graph;
extern int opt_pcap_dump_tar_graph_level_gzip;
extern int opt_pcap_dump_tar_graph_level_lzma;
extern int opt_pcap_dump_tar_graph_level_zstd;
extern int opt_pcap_dump_tar_compress_audiograph;
extern int opt_pcap_dump_tar_audiograph_level_gzip;
extern int opt_pcap_dump_tar_audiograph_level_lzma;
extern int opt_pcap_dump_tar_audiograph_level_zstd;
extern int opt_pcap_dump_tar_threads;
extern int absolute_timeout;

extern int opt_pcap_dump_tar_sip_zstdstrategy;
extern int opt_pcap_dump_tar_rtp_zstdstrategy;
extern int opt_pcap_dump_tar_graph_zstdstrategy;
extern int opt_pcap_dump_tar_audiograph_zstdstrategy;

extern int opt_filesclean;
extern int opt_nocdr;
extern int verbosity;

extern MySqlStore *sqlStore;
extern int opt_blocktarwrite;

extern int terminated_async;
extern int terminated_tar_flush_queue[2];
extern int terminated_tar[2];

extern int opt_tar_move;
extern string opt_tar_move_destination_path;


void data_tar::set(int typeSpoolFile, Call_abstract *call, const char *fileName) {
	this->sensorName = call->get_sensordir();
	struct tm t = time_r(call->first_packet_time_us);
	this->year = t.tm_year + 1900;
	this->mon = t.tm_mon + 1;
	this->day = t.tm_mday;
	this->hour = t.tm_hour;
	this->minute = t.tm_min;
	this->typeSpoolFile = typeSpoolFile;
	const char *file = strrchr(fileName, '/');
	this->filename = file ? (file + 1) : fileName;
}


/* magic, version, and checksum */
void
Tar::th_finish()
{
	int i, sum = 0;

	strncpy(tar.th_buf.magic, "ustar", 6);
	#if __GNUC__ >= 8
	#pragma GCC diagnostic push
	#pragma GCC diagnostic ignored "-Wstringop-truncation"
	#endif
	strncpy(tar.th_buf.version, "  ", 2);
	#if __GNUC__ >= 8
	#pragma GCC diagnostic pop
	#endif
//	strncpy(tar.th_buf.magic, "ustar  ", 8);

	for (i = 0; i < T_BLOCKSIZE; i++)
		sum += ((unsigned char *)(&(tar.th_buf)))[i];
	for (i = 0; i < 8; i++)
		sum += (' ' - (unsigned char)tar.th_buf.chksum[i]);
	int_to_oct(sum, tar.th_buf.chksum, 8);
}

/* encode file path */
void
Tar::th_set_path(char *pathname, bool partSuffix)
{
#ifdef DEBUG
	printf("in th_set_path(th, pathname=\"%s\")\n", pathname);
#endif  

	if (tar.th_buf.gnu_longname != NULL)
		free(tar.th_buf.gnu_longname);
	tar.th_buf.gnu_longname = NULL;
	
	/* classic tar format */
	
	if(opt_pcap_dump_tar_use_hash_instead_of_long_callid && strlen(pathname) > TAR_FILENAME_RESERVE_LIMIT) {
		strcpy(tar.th_buf.name, get_hashcomb_long_filename(pathname).c_str());
	} else {
		snprintf(tar.th_buf.name, TAR_FILENAME_LENGTH, "%s", pathname);
	}
	
	/*
	map<string, u_int32_t>::iterator it = partCounter.find(pathname);
	if(it == partCounter.end()) {
		partCounter[pathname] = 1;
		++partCounterSize;
	} else {
		++partCounter[pathname];
	}
	*/
	++partCounter;
	if(partSuffix) {
		char suffix[20];
		snprintf(suffix, sizeof(suffix), "#%lu", partCounter);
		if(strlen(tar.th_buf.name) + strlen(suffix) > TAR_FILENAME_LENGTH - 1) {
			tar.th_buf.name[TAR_FILENAME_LENGTH - 1 - strlen(suffix)] = 0;
		}
		strcat(tar.th_buf.name, suffix);
	}
	       
#ifdef DEBUG   
	puts("returning from th_set_path()...");
#endif 
}

/* map a file mode to a typeflag */
void
Tar::th_set_type(mode_t /*mode*/)
{       
	tar.th_buf.typeflag = 0; // regular file
}


/* encode device info */
void
Tar::th_set_device(dev_t device)
{
#ifdef DEBUG
	printf("th_set_device(): major = %d, minor = %d\n",
	       major(device), minor(device));
#endif 
	int_to_oct(major(device), tar.th_buf.devmajor, 8);
	int_to_oct(minor(device), tar.th_buf.devminor, 8);
}


/* encode user info */
void
Tar::th_set_user(uid_t uid)
{
	/*  slow function getpwuid - disabled
	struct passwd *pw;

	pw = getpwuid(uid);
	if (pw != NULL)
		*((char *)mempcpy(tar.th_buf.uname, pw->pw_name, sizeof(tar.th_buf.uname))) = '\0';
	*/

	int_to_oct(uid, tar.th_buf.uid, 8);
}


/* encode group info */
void
Tar::th_set_group(gid_t gid)
{

/*
	struct group *gr;

	gr = getgrgid(gid);
	if (gr != NULL)
		*((char *)mempcpy(tar.th_buf.gname, gr->gr_name, sizeof(tar.th_buf.gname))) = '\0';
*/

	int_to_oct(gid, tar.th_buf.gid, 8);
}


/* encode file mode */
void
Tar::th_set_mode( mode_t fmode)
{      
	int_to_oct(fmode, tar.th_buf.mode, 8);
}


/* calculate header checksum */
int    
Tar::th_crc_calc()
{
	int i, sum = 0;

	for (i = 0; i < T_BLOCKSIZE; i++)
		sum += ((unsigned char *)(&(tar.th_buf)))[i];
	for (i = 0; i < 8; i++)
		sum += (' ' - (unsigned char)tar.th_buf.chksum[i]);
       
	return sum;
}      

	       
/* string-octal to integer conversion */
int
Tar::oct_to_int(char *oct)
{
	int i;
       
	sscanf(oct, "%o", &i);

	return i;
}


/* integer to string-octal conversion, no NULL */
void   
Tar::int_to_oct_nonull(u_int64_t num, char *oct, size_t octlen)
{      
	snprintf(oct, octlen, "%*llo", (int)octlen - 1, (unsigned long long)num);
	oct[octlen - 1] = ' ';
}

int
Tar::tar_init(int oflags, int options)
{
	memset(&tar, 0, sizeof(TAR));
	tar.fd = -1;
	
	tar.options = options;
//	tar.type = (type ? type : &default_type);
	tar.oflags = oflags;

/*
	if ((oflags & O_ACCMODE) == O_RDONLY)
		tar.h = libtar_hash_new(256, (libtar_hashfunc_t)path_hashfunc);
	else
		tar.h = libtar_hash_new(16, (libtar_hashfunc_t)dev_hash);
*/
	return 0;
}

/* open a new tarfile handle */
int     
Tar::tar_open(string pathname, int oflags, int options)
{       
	this->pathname = pathname;
	this->open_flags = oflags;
	if (tar_init(oflags, options) == -1)
		return -1;

	if ((options & TAR_NOOVERWRITE) && (oflags & O_CREAT))
		oflags |= O_EXCL;

	if((oflags & O_CREAT) && file_exists(pathname)) {
		int i = 1;
		while(i < 100) {
			stringstream newpathname;
			newpathname << this->pathname;
			newpathname << "." << i;
			if(file_exists(newpathname.str())) {
				++i;
				continue;
			} else {
				if(rename(pathname.c_str(), newpathname.str().c_str()) == 0) {
					if(sverb.tar) {
						syslog(LOG_NOTICE, "tar: renaming %s -> %s", pathname.c_str(), newpathname.str().c_str());
					}
				} else {
					syslog(LOG_ERR, "tar: failed renaming %s -> %s (errno %d)", pathname.c_str(), newpathname.str().c_str(), errno);
				}
				break;
			}
		}
	}
	tar.fd = open((char*)this->pathname.c_str(), 
		      oflags | 
		      #ifndef FREEBSD
		      O_LARGEFILE
		      #else
		      0
		      #endif
		      , spooldir_file_permission());
	if (tar.fd == -1)
	{
		return -1;
	}
	if(oflags & O_CREAT) {
		spooldir_chown(tar.fd);
	}
	return 0;
}

/* write a header block */
int
Tar::th_write()
{
	int i;
	th_finish();
	i = tar_block_write((const char*)&(tar.th_buf), T_BLOCKSIZE);
	if (i != T_BLOCKSIZE)
	{	       
//		if (i != -1)    
//			errno = EINVAL;
		return -1;
	}
		
#ifdef DEBUG    
	puts("th_write(): returning 0");
#endif	       
	return 0;      
}		       

/* add file contents to a tarchive */
int
Tar::tar_append_buffer(ChunkBuffer *buffer, size_t lenForProceed)
{
	buffer->chunkIterate(this, true, true, lenForProceed);
	return 0;
}

void 
Tar::chunkbuffer_iterate_ev(char *data, u_int32_t len, u_int32_t pos) {
	if(data) {
		tar_block_write(data, len);
	} else if(pos % T_BLOCKSIZE) {
		char zeroblock[T_BLOCKSIZE];
		memset(zeroblock, 0, T_BLOCKSIZE - pos % T_BLOCKSIZE);
		tar_block_write(zeroblock, T_BLOCKSIZE - pos % T_BLOCKSIZE);
	}
}

void
Tar::tar_read(const char *filename, u_int64_t recordId, const char *tableType, const char *tarPosString) {
	if(tar.fd < 0) {
		this->readData.null();
		this->readData.error = true;
		return;
	}
	bool enableDetectTarPos = true;
	if(!reg_match(this->pathname.c_str(), "tar\\.gz", __FILE__, __LINE__) &&
	   !reg_match(this->pathname.c_str(), "tar\\.xz", __FILE__, __LINE__) &&
	   !reg_match(this->pathname.c_str(), "tar\\.zst", __FILE__, __LINE__)) {
		if(this->readData.send_parameters) {
			this->readData.send_parameters->zip = false;
		}
	} else {
		enableDetectTarPos = false;
		if(flushTar(this->pathname.c_str())) {
			syslog(LOG_NOTICE, "flush %s in tar_read", this->pathname.c_str());
		}
	}
	this->readData.null();
	this->readData.filename = filename;
	this->readData.hash_filename = opt_pcap_dump_tar_use_hash_instead_of_long_callid && strlen(filename) > TAR_FILENAME_RESERVE_LIMIT ?
					get_hashcomb_long_filename(filename) :
					"";
	this->readData.init(T_BLOCKSIZE * 64);
	CompressStream *decompressStream = new FILE_LINE(34001) CompressStream(
									reg_match(this->pathname.c_str(), "tar\\.gz", __FILE__, __LINE__) ?
									 CompressStream::gzip :
									reg_match(this->pathname.c_str(), "tar\\.xz", __FILE__, __LINE__) ?
									 CompressStream::lzma :
									reg_match(this->pathname.c_str(), "tar\\.zst", __FILE__, __LINE__) ?
									 CompressStream::zstd :
									 CompressStream::compress_na,
									this->readData.bufferBaseSize, 0);
	u_int64_t read_position = 0;
	char *read_buffer = new FILE_LINE(34002) char[T_BLOCKSIZE];
	bool decompressFailed = false;
	list<u_int64_t> tarPos;
	if(tarPosString && *tarPosString && *tarPosString != 'x') {
		vector<string> tarPosStr = split(tarPosString, ",");
		for(size_t i = 0; i < tarPosStr.size(); i++) {
			tarPos.push_back(atoll(tarPosStr[i].c_str()));
		}
	} else {
		if(recordId && tableType && !strcmp(tableType, "cdr") &&
		   enableDetectTarPos) {
			extern sExistsColumns existsColumns;
			SqlDb *sqlDb = createSqlObject();
			sqlDb->setMaxQueryPass(2);
			SqlDb_row row;
			char queryBuff[1000];
			int tarType = strstr(this->pathname.c_str(), "/SIP/") ? 1 :
				      strstr(this->pathname.c_str(), "/RTP/") ? 2 :
				      strstr(this->pathname.c_str(), "/GRAPH/") ? 3 :
				      strstr(this->pathname.c_str(), "/AUDIOGRAPH/") ? 4 : 0;
			bool doQueryPos = false;
			if(existsColumns.cdr_tar_part_calldate) {
				snprintf(queryBuff, sizeof(queryBuff), "SELECT calldate FROM cdr where id = %llu", (unsigned long long)recordId);
				sqlDb->query(queryBuff);
				if((row = sqlDb->fetchRow())) {
					snprintf(queryBuff, sizeof(queryBuff),
						"SELECT pos FROM cdr_tar_part where cdr_id = %llu and calldate = '%s' and type = %i",
						(unsigned long long)recordId, row["calldate"].c_str(), tarType);
					doQueryPos = true;
				}
			} else {
				snprintf(queryBuff, sizeof(queryBuff),
					"SELECT pos FROM cdr_tar_part where cdr_id = %llu and type = %i",
					(unsigned long long)recordId, tarType);
				doQueryPos = true;
			}
			if(doQueryPos) {
				sqlDb->query(queryBuff);
				while((row = sqlDb->fetchRow())) {
					cout << "fetch tar position: " << atoll(row["pos"].c_str()) << endl;
					tarPos.push_back(atoll(row["pos"].c_str()));
				}
			}
			delete sqlDb;
		}
	}
	if(tarPos.size()) {
		for(list<u_int64_t>::iterator it = tarPos.begin(); it != tarPos.end(); it++) {
			if(!lseek(tar.fd, *it)) {
				this->readData.error = true;
			}
			if(this->readData.error) {
				break;
			}
			read_position = *it;
			this->readData.oneFile = true;
			this->readData.end = false;
			this->readData.position = 0;
			this->readData.fileSize = 0;
			this->readData.bufferLength = 0;
			this->readData.nullFileHeader();
			while(!this->readData.end && !this->readData.error) {
				ssize_t read_ret;
				do {
					read_ret = read(tar.fd, read_buffer, T_BLOCKSIZE);
				} while(read_ret < 0 && errno == EINTR);
				if(read_ret < 0) {
					this->readData.error = true;
					break;
				}
				if(read_ret == 0) {
					break;
				}
				size_t read_size = (size_t)read_ret;
				read_position += read_size;
				u_int32_t use_len = 0;
				unsigned int counter_pass = 0;
				while(use_len < read_size && !this->readData.end && !this->readData.error) {
					if(counter_pass) {
						decompressStream->termDecompress();
					}
					u_int32_t _use_len = 0;
					if(!decompressStream->decompress(read_buffer + use_len, read_size - use_len, 0, false, this, &_use_len)) {
						decompressFailed = true;
						break;
					}
					if(counter_pass && !_use_len) {
						break;
					}
					use_len += _use_len;
					++counter_pass;
				}
				if(decompressFailed) {
					break;
				}
			}
			if(decompressFailed || this->readData.error) {
				break;
			}
			if(this->readData.check_exists && this->readData.existsFound) {
				break;
			}
		}
	} else {
		bool tryNextDecompressBlock = false;
		while(!this->readData.end && !this->readData.error) {
			ssize_t read_ret;
			do {
				read_ret = read(tar.fd, read_buffer, T_BLOCKSIZE);
			} while(read_ret < 0 && errno == EINTR);
			if(read_ret < 0) {
				this->readData.error = true;
				break;
			}
			if(read_ret == 0) {
				break;
			}
			size_t read_size = (size_t)read_ret;
			bool findNextDecompressBlock = false;
			size_t read_size_for_decompress = read_size;
			size_t stripped = 0;
			if(decompressStream->getTypeCompress() == CompressStream::gzip) {
				while(read_size_for_decompress > GZIP_HEADER_LENGTH + GZIP_HEADER_CHECK_LENGTH &&
				      GZIP_HEADER_CHECK(read_buffer, 0) &&
				      GZIP_HEADER_CHECK(read_buffer, GZIP_HEADER_LENGTH)) {
					memmove(read_buffer, read_buffer + GZIP_HEADER_LENGTH, read_size_for_decompress - GZIP_HEADER_LENGTH);
					read_size_for_decompress -= GZIP_HEADER_LENGTH;
					stripped += GZIP_HEADER_LENGTH;
				}
				if(read_size_for_decompress > GZIP_HEADER_CHECK_LENGTH) {
					for(size_t pos = 1; pos + GZIP_HEADER_CHECK_LENGTH <= read_size_for_decompress; pos++) {
						if(GZIP_HEADER_CHECK(read_buffer, pos)) {
							read_size_for_decompress = pos;
							read_size = stripped + pos;
							lseek(tar.fd, read_position + read_size);
							findNextDecompressBlock = true;
							break;
						}
					}
				}
			}
			read_position += read_size;
			u_int32_t use_len = 0;
			unsigned int counter_pass = 0;
			while(use_len < read_size_for_decompress && !this->readData.end && !this->readData.error) {
				if(counter_pass) {
					decompressStream->termDecompress();
					if(decompressFailed && tryNextDecompressBlock) {
						decompressStream->clearError();
						decompressFailed = false;
						tryNextDecompressBlock = false;
						--counter_pass;
					}
				}
				u_int32_t _use_len = 0;
				if(decompressStream->decompress(read_buffer + use_len, read_size_for_decompress - use_len, 0, false, this, &_use_len)) {
					if(counter_pass && !_use_len) {
						break;
					}
					use_len += _use_len;
				} else {
					decompressFailed = true;
					if(counter_pass || !tryNextDecompressBlock || this->readData.error) {
						break;
					}
				}
				++counter_pass;
			}
			if(decompressFailed && decompressStream->getTypeCompress() != CompressStream::gzip) {
				break;
			}
			tryNextDecompressBlock = findNextDecompressBlock;
		}
		if(!decompressFailed && !this->readData.error &&
		   decompressStream->getTypeCompress() == CompressStream::zstd &&
		   this->readData.fileSize < this->readData.fileHeader.get_size()) {
			decompressStream->decompress((char*)"\x01\x00\x00", 3, 0, false, this);
		}
		if(!decompressFailed && !this->readData.error && !this->readData.end) {
			char headerName[TAR_FILENAME_LENGTH + 1];
			size_t headerNameLen = strnlen(this->readData.fileHeader.name, TAR_FILENAME_LENGTH);
			memcpy(headerName, this->readData.fileHeader.name, headerNameLen);
			headerName[headerNameLen] = '\0';
			if(((this->readData.filename.length() > TAR_FILENAME_LENGTH - 1 ?
			      !strncmp(headerName, this->readData.filename.c_str(), TAR_FILENAME_LENGTH - 1) :
			      headerName == this->readData.filename) ||
			    (!this->readData.hash_filename.empty() && headerName == this->readData.hash_filename))) {
				this->tar_read_file_ev(this->readData.fileHeader, NULL, 0, 0);
			}
		}
	}
	if(decompressFailed) {
		this->readData.error = true;
		this->readData.end = false;
	}
	delete [] read_buffer;
	delete decompressStream;
	if(this->readData.compressStreamToGzip) {
		if(!this->readData.error) {
			this->readData.compressStreamToGzip->compress(NULL, 0, true, &this->readData);
		}
		if(this->readData.compressStreamToGzip->isError()) {
			this->readData.error = true;
			this->readData.end = false;
		}
	}
	if(this->readData.error) {
		this->readData.end = false;
	}
	this->readData.term();
}

void 
Tar::tar_read_send_parameters(Mgmt_params *mgmt_params) {
	this->readData.send_parameters = mgmt_params;
}

void 
Tar::tar_read_save_parameters(FILE *output_file_handle) {
	this->readData.output_file_handle = output_file_handle;
}

void 
Tar::tar_read_check_exists() {
	this->readData.check_exists = true;
}

bool 
Tar::decompress_ev(char *data, u_int32_t len) {
	if(len == T_BLOCKSIZE && !this->readData.bufferLength) {
		this->tar_read_block_ev(data);
		this->readData.position += T_BLOCKSIZE;
		return(!this->readData.error);
	}
	u_int32_t offset = 0;
	while(offset < len && !this->readData.error) {
		size_t avail = (this->readData.bufferBaseSize + T_BLOCKSIZE) - this->readData.bufferLength;
		size_t copyLen = min((size_t)(len - offset), avail);
		memcpy_heapsafe(this->readData.buffer + this->readData.bufferLength, this->readData.buffer,
				data + offset, data,
				copyLen,
				__FILE__, __LINE__);
		this->readData.bufferLength += copyLen;
		offset += copyLen;
		if(this->readData.bufferLength >= T_BLOCKSIZE) {
			size_t fullBlocks = this->readData.bufferLength / T_BLOCKSIZE;
			for(size_t i = 0; i < fullBlocks; i++) {
				this->tar_read_block_ev(this->readData.buffer + i * T_BLOCKSIZE);
				this->readData.position += T_BLOCKSIZE;
			}
			size_t remainder = this->readData.bufferLength % T_BLOCKSIZE;
			if(remainder) {
				memmove(this->readData.buffer,
					this->readData.buffer + fullBlocks * T_BLOCKSIZE,
					remainder);
				this->readData.bufferLength = remainder;
			} else {
				this->readData.bufferLength = 0;
			}
		}
	}
	return(!this->readData.error);
}

void 
Tar::tar_read_block_ev(char *data) {
	if(this->readData.end || this->readData.error) {
		return;
	}
	u_int64_t headerSize = this->readData.fileHeader.get_size();
	if(this->readData.position &&
	   this->readData.fileSize < headerSize) {
		size_t len = this->readData.fileSize + T_BLOCKSIZE > headerSize ?
			      (size_t)(headerSize - this->readData.fileSize) :
			      T_BLOCKSIZE;
		this->tar_read_file_ev(this->readData.fileHeader, data, this->readData.fileSize, len);
		this->readData.fileSize += len;
		if(this->readData.oneFile && !this->readData.error && this->readData.fileSize >= headerSize) {
			this->tar_read_file_ev(this->readData.fileHeader, NULL, this->readData.fileSize, 0);
			this->readData.end = true;
		}
	} else {
		if(this->readData.position) {
			this->tar_read_file_ev(this->readData.fileHeader, NULL, this->readData.fileSize, 0);
			this->readData.nullFileHeader();
		}
		memcpy(&this->readData.fileHeader, data, min((u_int32_t)T_BLOCKSIZE, (u_int32_t)sizeof(this->readData.fileHeader)));
		/*
		cout << "tar_read_block_ev - header - file "
		     << this->readData.fileHeader.name
		     << " size "
		     << this->readData.fileHeader.get_size() << endl;
		*/
		this->readData.fileSize = 0;
		if(this->readData.oneFile && this->readData.fileHeader.get_size() == 0) {
			this->tar_read_file_ev(this->readData.fileHeader, NULL, 0, 0);
			this->readData.end = true;
		}
	}
}

void 
Tar::tar_read_file_ev(tar_header fileHeader, char *data, u_int64_t /*pos*/, u_int32_t len) {
	char headerName[TAR_FILENAME_LENGTH + 1];
	size_t headerNameLen = strnlen(fileHeader.name, TAR_FILENAME_LENGTH);
	memcpy(headerName, fileHeader.name, headerNameLen);
	headerName[headerNameLen] = '\0';
	bool exactMatch = (headerNameLen > 0 && headerName == this->readData.filename) ||
			  (!this->readData.hash_filename.empty() && headerName == this->readData.hash_filename);
	size_t cmpLengthNameInTar = headerNameLen;
	size_t strippedSuffixLen = 0;
	if(!exactMatch) {
		const char *part_separator = NULL;
		const char *p = strrchr(headerName, '#');
		if(p) part_separator = p;
		p = strrchr(headerName, '_');
		if(p && (!part_separator || p > part_separator)) part_separator = p;
		if(part_separator) {
			size_t l_part = headerNameLen - (size_t)(part_separator - headerName) - 1;
			if(l_part > 0 && l_part <= (*part_separator == '#' ? 10u : 6u) && isdigit((unsigned char)*(part_separator + 1))) {
				p = part_separator + 1;
				bool ok_only_digit = true;
				while(*p) {
					if(!isdigit((unsigned char)*p)) {
						ok_only_digit = false;
						break;
					}
					++p;
				}
				if(ok_only_digit) {
					strippedSuffixLen = l_part + 1;
					cmpLengthNameInTar -= strippedSuffixLen;
				}
			}
		}
	}
	bool nameMatches = exactMatch;
	if(!nameMatches && cmpLengthNameInTar > 0) {
		size_t maxStoredLen = strippedSuffixLen ?
				       (TAR_FILENAME_LENGTH - 1 > strippedSuffixLen ? TAR_FILENAME_LENGTH - 1 - strippedSuffixLen : 0) :
				       (headerNameLen == TAR_FILENAME_LENGTH ? (size_t)TAR_FILENAME_LENGTH : (size_t)(TAR_FILENAME_LENGTH - 1));
		size_t expectedPrefixLen = min(this->readData.filename.length(), maxStoredLen);
		if(cmpLengthNameInTar == expectedPrefixLen &&
		   !strncmp(headerName, this->readData.filename.c_str(), cmpLengthNameInTar)) {
			nameMatches = true;
		} else if(!this->readData.hash_filename.empty()) {
			size_t expectedHashPrefixLen = min(this->readData.hash_filename.length(), maxStoredLen);
			if(cmpLengthNameInTar == expectedHashPrefixLen &&
			   !strncmp(headerName, this->readData.hash_filename.c_str(), cmpLengthNameInTar)) {
				nameMatches = true;
			}
		}
	}
	if(nameMatches) {
		if(len) {
			if(!this->readData.decompressStreamFromLzo) {
				this->readData.decompressStreamFromLzo = new FILE_LINE(34004) CompressStream(CompressStream::compress_auto, 0, 0);
				this->readData.decompressStreamFromLzo->enableAutoPrefixFile();
				this->readData.decompressStreamFromLzo->enableForceStream();
			}
			if(!this->readData.compressStreamToGzip) {
				this->readData.compressStreamToGzip = new FILE_LINE(34005) CompressStream(this->readData.send_parameters && this->readData.send_parameters->zip ? 
													   CompressStream::gzip : 
													   CompressStream::compress_na,
													  0, 0);
			}
			if(this->readData.decompressStreamFromLzo->isError() ||
			   this->readData.compressStreamToGzip->isError()) {
				this->readData.error = true;
			} else {
				this->readData.decompressStreamFromLzo->decompress(data, len, 0, false, &this->readData);
				if(this->readData.decompressStreamFromLzo->isError() ||
				   this->readData.compressStreamToGzip->isError()) {
					this->readData.error = true;
				}
			}
		} else if(headerName[0]) {
			cout << "tar_read_block_ev - header - file "
			     << headerName
			     << " size "
			     << fileHeader.get_size() << endl;
			if(this->readData.check_exists) {
				cout << "EXISTS" << endl;
				this->readData.existsFound = true;
				this->readData.end = true;
			}
		}
		if(headerName[0] && !len) {
			if((this->readData.filename.length() > TAR_FILENAME_LENGTH - 1 ?
			     headerNameLen >= TAR_FILENAME_LENGTH - 1 &&
			     headerNameLen <= this->readData.filename.length() &&
			     !strncmp(headerName, this->readData.filename.c_str(), headerNameLen) :
			     headerName == this->readData.filename) ||
			   (!this->readData.hash_filename.empty() && headerName == this->readData.hash_filename)) {
				this->readData.end = true;
				cout << "tar_read_block_ev - end" << endl;
			}
		}
	}
}

bool
Tar::writeAll(const void *buf, size_t len) {
	if(this->writeError || tar.fd < 0) {
		this->writeError = true;
		return(false);
	}
	const char *p = (const char*)buf;
	size_t remaining = len;
	while(remaining > 0) {
		ssize_t written = ::write(tar.fd, p, remaining);
		if(written < 0) {
			if(errno == EINTR) {
				continue;
			}
			if(!this->writeError) {
				syslog(LOG_ERR, "tar: write failed for %s (errno %d)", pathname.c_str(), errno);
				this->writeError = true;
			}
			return(false);
		}
		if(written == 0) {
			if(!this->writeError) {
				syslog(LOG_ERR, "tar: zero-byte write for %s", pathname.c_str());
				this->writeError = true;
			}
			return(false);
		}
		p += written;
		remaining -= (size_t)written;
	}
	return(true);
}

int    
Tar::initZip() {
	if(!this->zipStream) {
		this->zipStream =  new FILE_LINE(34006) z_stream;
		this->zipStream->zalloc = Z_NULL;
		this->zipStream->zfree = Z_NULL;
		this->zipStream->opaque = Z_NULL;
		if(deflateInit2(this->zipStream, gziplevel, Z_DEFLATED, MAX_WBITS + 16, 8, Z_DEFAULT_STRATEGY) != Z_OK) {
			delete this->zipStream;
			this->zipStream = NULL;
			//this->setError("zip initialize failed");
			return(false);
		} else {
			this->compressBufferLength = 8192*4;
			this->compressBuffer = new FILE_LINE(34007) char[this->compressBufferLength];
		}
	}
	return(true);
}
       
bool
Tar::flushZip() {
	if(!writeCounter || writeCounterFlush >= writeCounter || !this->zipStream || !this->compressBuffer) {
		return(false);
	}
	this->zipStream->avail_in = 0;
	this->zipStream->next_in = Z_NULL;
	int ret = Z_OK;
	do {
		this->zipStream->avail_out = this->compressBufferLength;
		this->zipStream->next_out = (unsigned char*)this->compressBuffer;
		ret = deflate(this->zipStream, Z_FINISH);
		if(ret == Z_OK || ret == Z_STREAM_END) {
			int have = this->compressBufferLength - this->zipStream->avail_out;
			if(have > 0 && !this->writeAll(this->compressBuffer, (size_t)have)) {
				return(false);
			}
		} else {
			this->writeError = true;
			return(false);
		}
	} while(ret != Z_STREAM_END);
	writeCounterFlush = writeCounter;
	return(true);
}	

int
Tar::writeZip(const void *buf, size_t len) {
	int flush = 0;
	if(!this->initZip()) {
		return(false);
	}      
	__SYNC_INC(writeCounter);
	this->zipStream->avail_in = len;
	this->zipStream->next_in = (unsigned char*)buf;
	do {
		this->zipStream->avail_out = this->compressBufferLength;
		this->zipStream->next_out = (unsigned char*)this->compressBuffer;

		if(deflate(this->zipStream, flush ? Z_FINISH : Z_NO_FLUSH) != Z_STREAM_ERROR) {
			int have = this->compressBufferLength - this->zipStream->avail_out;
			if(have > 0 && !this->writeAll(this->compressBuffer, (size_t)have)) {
				return(false);
			}
		} else {
			//this->setError("zip deflate failed");
			return(false);
		}      
	} while(this->zipStream->avail_out == 0);
	return(true);
}      

#ifdef HAVE_LIBLZMA
int
Tar::initLzma() {
	if(!this->lzmaStream) {
		/* initialize xz encoder */
		//uint32_t preset = LZMA_COMPRESSION_LEVEL | (LZMA_COMPRESSION_EXTREME ? LZMA_PRESET_EXTREME : 0);
		lzma_stream lzstmp = LZMA_STREAM_INIT;
		lzmaStream = new FILE_LINE(34008) lzma_stream;
		*lzmaStream = lzstmp;

		int ret_xz = lzma_easy_encoder (this->lzmaStream, lzmalevel, LZMA_CHECK_CRC64);
		if (ret_xz != LZMA_OK) {
			fprintf (stderr, "lzma_easy_encoder error: %d\n", (int) ret_xz);
			lzma_end(this->lzmaStream);
			delete this->lzmaStream;
			this->lzmaStream = NULL;
			return(false);
		} else {
			this->compressBufferLength = 8192*4;
			this->compressBuffer = new FILE_LINE(34009) char[this->compressBufferLength];
		}
	}
	return(true);
}

bool 
Tar::flushLzma() {
	if(!writeCounter || writeCounterFlush >= writeCounter || !this->lzmaStream || !this->compressBuffer) {
		return(false);
	}
	int ret_xz;
	this->lzmaStream->next_in = NULL;
	this->lzmaStream->avail_in = 0;
	do {
		this->lzmaStream->avail_out = this->compressBufferLength;
		this->lzmaStream->next_out = (unsigned char*)this->compressBuffer;
		ret_xz = lzma_code(this->lzmaStream, LZMA_FINISH);
		if(ret_xz == LZMA_OK || ret_xz == LZMA_STREAM_END) {
			int have = this->compressBufferLength - this->lzmaStream->avail_out;
			if(have > 0 && !this->writeAll(this->compressBuffer, (size_t)have)) {
				return(false);
			}
		} else {
			fprintf(stderr, "lzma_code finish error: %d\n", (int)ret_xz);
			this->writeError = true;
			return(false);
		}
	} while(ret_xz != LZMA_STREAM_END);
	writeCounterFlush = writeCounter;
	return(true);
}	

int
Tar::writeLzma(const void *buf, size_t len) {
	int ret_xz;
	if(!this->initLzma()) {
		return(false);
	}
	__SYNC_INC(writeCounter);
	this->lzmaStream->next_in = (const uint8_t*)buf;
	this->lzmaStream->avail_in = len;
	do {
		this->lzmaStream->next_out = (unsigned char*)this->compressBuffer;
		this->lzmaStream->avail_out = this->compressBufferLength;

		/* compress data */
		ret_xz = lzma_code(lzmaStream, LZMA_RUN);

		if ((ret_xz != LZMA_OK) && (ret_xz != LZMA_STREAM_END)) {
			fprintf (stderr, "lzma_code error: %d\n", (int) ret_xz);
			return(false);
		} else {
			int have = this->compressBufferLength - this->lzmaStream->avail_out;
			if(have > 0 && !this->writeAll(this->compressBuffer, (size_t)have)) {
				return(false);
			}
		}
	} while(this->lzmaStream->avail_out == 0);
	return(true);
}      
#endif

#ifdef HAVE_LIBZSTD
int
Tar::initZstd() {
	if(!this->zstdCtx) {
		this->zstdCtx = ZSTD_createCCtx();
		if(!this->zstdCtx) {
			//this->setError("zstd initialize failed");
			return(false);
		} else {
			size_t rslt;
			rslt = ZSTD_CCtx_setParameter(this->zstdCtx, ZSTD_c_strategy, zstdstrategy);
			if(ZSTD_isError(rslt)) {
				syslog(LOG_NOTICE, "bad zstd strategy %i", zstdstrategy);
			}
			rslt = ZSTD_CCtx_setParameter(this->zstdCtx, ZSTD_c_compressionLevel, zstdlevel);
			if(ZSTD_isError(rslt)) {
				syslog(LOG_NOTICE, "bad zstd level %i", zstdlevel);
			}
			this->compressBufferLength = 8192*4;
			this->compressBuffer = new FILE_LINE(34009) char[this->compressBufferLength];
		}
	}
	return(this->zstdCtx != NULL);
}

bool 
Tar::flushZstd() {
	if(!writeCounter || writeCounterFlush >= writeCounter || !this->zstdCtx || !this->compressBuffer) {
		return(false);
	}
	size_t remaining = 0;
        do {
		ZSTD_outBuffer outBuffer = { this->compressBuffer, (size_t)this->compressBufferLength, 0 };
		remaining = ZSTD_flushStream(zstdCtx, &outBuffer);
		if(!ZSTD_isError(remaining)) {
			if(outBuffer.pos > 0) {
				if(!this->writeAll(this->compressBuffer, outBuffer.pos)) {
					return(false);
				}
			}
		} else {
			//this->setError("zstd deflate failed");
			this->writeError = true;
			return(false);
		}
        } while(remaining);
	writeCounterFlush = writeCounter;
	return(true);
}

bool 
Tar::endZstd() {
	if(!this->zstdCtx || !this->compressBuffer) {
		return(false);
	}
	size_t remaining = 0;
        do {
		ZSTD_outBuffer outBuffer = { this->compressBuffer, (size_t)this->compressBufferLength, 0 };
		remaining = ZSTD_endStream(zstdCtx, &outBuffer);
		if(!ZSTD_isError(remaining)) {
			if(outBuffer.pos > 0) {
				if(!this->writeAll(this->compressBuffer, outBuffer.pos)) {
					return(false);
				}
			}
		} else {
			//this->setError("zstd deflate failed");
			return(false);
		}
        } while(remaining);
	return(true);
}

int
Tar::writeZstd(const void *buf, size_t len) {
	if(!this->initZstd()) {
		return(false);
	}
	__SYNC_INC(writeCounter);
	ZSTD_inBuffer inBuffer = { buf, len, 0 };
        do {
		ZSTD_outBuffer outBuffer = { this->compressBuffer, (size_t)this->compressBufferLength, 0 };
		size_t const rslt = ZSTD_compressStream(zstdCtx, &outBuffer , &inBuffer);
		if(!ZSTD_isError(rslt)) {
			if(outBuffer.pos > 0) {
				if(!this->writeAll(this->compressBuffer, outBuffer.pos)) {
					return(false);
				}
			}
		} else {
			//this->setError("zstd deflate failed");
			return(false);
		}
        } while(inBuffer.pos < inBuffer.size);
	return(true);
}      
#endif

bool
Tar::flush() {
	tarlock();
	if(this->writeError) {
		tarunlock();
		return(false);
	}
	bool _flush = false;
#ifdef HAVE_LIBLZMA
	if(this->lzmaStream) {
		if(this->flushLzma()) {
			lzma_end(this->lzmaStream);
			delete this->lzmaStream;
			delete [] this->compressBuffer;
			this->lzmaStream = NULL;
			this->compressBuffer = NULL;
			this->initLzma();
			_flush = true;
		}
	}
#endif
#ifdef HAVE_LIBZSTD
	if(this->zstdCtx) {
		if(this->flushZstd()) {
			_flush = true;
		}
	}
#endif
	if(this->zipStream) {
		if(this->flushZip()) {
			deflateEnd(this->zipStream);
			delete this->zipStream;
			delete [] this->compressBuffer;
			this->zipStream = NULL;
			this->compressBuffer = NULL;
			this->initZip();
			_flush = true;
		}
	}
	if(_flush && sverb.tar) {
		syslog(LOG_NOTICE, "force flush %s", this->pathname.c_str());
	}
	tarunlock();
	return(_flush);
}

int
Tar::tar_block_write(const char *buf, u_int32_t len){
	while(opt_blocktarwrite) {
		sleep(1);
	}
	if(this->writeError) {
		return(-1);
	}
	bool zip = false;
	bool lzma = false;
	bool zstd = false;
	switch(tar.qtype) {
	case 1:
		switch(Tar::checkCompressType(opt_pcap_dump_tar_compress_sip)) {
		case _gzip_force:
			gziplevel = opt_pcap_dump_tar_sip_level_gzip;
			zip = true;
			break;
		case _lzma:
			lzmalevel = opt_pcap_dump_tar_sip_level_lzma;
			lzma = true;
			break;
		case _zstd:
			zstdlevel = opt_pcap_dump_tar_sip_level_zstd;
			zstdstrategy = opt_pcap_dump_tar_sip_zstdstrategy != INT_MIN ? opt_pcap_dump_tar_sip_zstdstrategy : 0;
			zstd = true;
			break;
		default:
			break;
		}
		break;
	case 2:
		switch(Tar::checkCompressType(opt_pcap_dump_tar_compress_rtp)) {
		case _gzip_force:
			gziplevel = opt_pcap_dump_tar_rtp_level_gzip;
			zip = true;
			break;
		case _lzma:
			lzmalevel = opt_pcap_dump_tar_rtp_level_lzma;
			lzma = true;
			break;
		case _zstd:
			zstdlevel = opt_pcap_dump_tar_rtp_level_zstd;
			zstdstrategy = opt_pcap_dump_tar_rtp_zstdstrategy != INT_MIN ? opt_pcap_dump_tar_rtp_zstdstrategy : 0;
			zstd = true;
			break;
		default:
			break;
		}
		break;
	case 3:
		switch(Tar::checkCompressType(opt_pcap_dump_tar_compress_graph)) {
		case _gzip_force:
			gziplevel = opt_pcap_dump_tar_graph_level_gzip;
			zip = true;
			break;
		case _lzma:
			lzmalevel = opt_pcap_dump_tar_graph_level_lzma;
			lzma = true;
			break;
		case _zstd:
			zstdlevel = opt_pcap_dump_tar_graph_level_zstd;
			zstdstrategy = opt_pcap_dump_tar_graph_zstdstrategy != INT_MIN ? opt_pcap_dump_tar_graph_zstdstrategy : 0;
			zstd = true;
			break;
		default:
			break;
		}
		break;
	case 4:
		switch(Tar::checkCompressType(opt_pcap_dump_tar_compress_audiograph)) {
		case _gzip_force:
			gziplevel = opt_pcap_dump_tar_audiograph_level_gzip;
			zip = true;
			break;
		case _lzma:
			lzmalevel = opt_pcap_dump_tar_audiograph_level_lzma;
			lzma = true;
			break;
		case _zstd:
			zstdlevel = opt_pcap_dump_tar_audiograph_level_zstd;
			zstdstrategy = opt_pcap_dump_tar_audiograph_zstdstrategy != INT_MIN ? opt_pcap_dump_tar_audiograph_zstdstrategy : 0;
			zstd = true;
			break;
		default:
			break;
		}
		break;
	}
	
	bool ok = true;
	if(zip) {
		ok = writeZip((char *)(buf), len) != 0;
	} else if(lzma){
		#ifdef HAVE_LIBLZMA
		ok = writeLzma((char *)(buf), len) != 0;
		#else
		ok = this->writeAll(buf, len);
		#endif //HAVE_LIBLZMA
	} else if(zstd){
		#ifdef HAVE_LIBZSTD
		ok = writeZstd((char *)(buf), len) != 0;
		if(ok && !this->tarLength) {
			ok = flushZstd();
		}
		#endif //HAVE_LIBZSTD
	} else {
		ok = this->writeAll(buf, len);
	}
	if(!ok) {
		this->writeError = true;
		return(-1);
	}
	
	this->lastWriteTime = getTimeS();
	this->tarLength += len;
	
	return(len);
};

void Tar::tar_close() {
	if(tar.fd < 0) {
		return;
	}
	if((this->open_flags & O_ACCMODE) != O_RDONLY) {
		if(!this->writeError) {
			char zeroblock[T_BLOCKSIZE];
			memset(zeroblock, 0, T_BLOCKSIZE);
			if(tar_block_write(zeroblock, T_BLOCKSIZE) == T_BLOCKSIZE) {
				tar_block_write(zeroblock, T_BLOCKSIZE);
			}
		}
		if(this->zipStream) {
			if(!this->writeError) {
				flushZip();
			}
			deflateEnd(this->zipStream);
			delete this->zipStream;
			this->zipStream = NULL;
		}
	#ifdef HAVE_LIBLZMA
		if(this->lzmaStream) {
			if(!this->writeError) {
				flushLzma();
			}
			lzma_end(this->lzmaStream);
			delete this->lzmaStream;
			this->lzmaStream = NULL;
		}
	#endif
	#ifdef HAVE_LIBZSTD
		if(this->zstdCtx) {
			if(!this->writeError) {
				endZstd();
			}
			ZSTD_freeCCtx(this->zstdCtx);
			this->zstdCtx = NULL;
		}
	#endif
		if(this->compressBuffer) {
			delete [] this->compressBuffer;
			this->compressBuffer = NULL;
		}
		close(tar.fd);
		tar.fd = -1;
		addtofilesqueue();
		if(sverb.tar) { 
			syslog(LOG_NOTICE, "tar %s destroyd (destructor)\n", pathname.c_str());
		}
	} else {
		close(tar.fd);
		tar.fd = -1;
	}
}

string Tar::get_hashcomb_long_filename(const char *filename) {
	unsigned filename_orig_length = TAR_FILENAME_RESERVE_LIMIT - TAR_FILENAME_HASH_LENGTH;
	string hash = TAR_FILENAME_HASH_PREFIX + GetStringMD5(filename + filename_orig_length);
	return(string(filename, filename_orig_length) + hash);
}

void Tar::addtofilesqueue() {
	if(opt_filesclean && !opt_nocdr && isSqlDriver("mysql") && CleanSpool::isSetCleanspoolParameters(spoolIndex)) {
		long long size = 0;
		size = GetFileSizeDU(pathname.c_str(), typeSpoolFile, spoolIndex);
		if(size == (long long)-1) {
			//error or file does not exists
			char buf[4092];
			buf[0] = '\0';
			const char *errstr = strerror_r(errno, buf, sizeof(buf));
			if(!errstr || !errstr[0]) {
				errstr = "unknown error";
			}
			syslog(LOG_ERR, "addtofilesqueue ERROR file[%s] - error[%d][%s]", pathname.c_str(), errno, errstr);
		} else {
			if(size == 0) {
				// if the file has 0 size we still need to add it to cleaning procedure
				size = 1;
			}
			extern CleanSpool *cleanSpool[2];
			if(cleanSpool[spoolIndex]) {
				char sdirname[12];
				snprintf(sdirname, 11, "%04d%02d%02d%02d", time.year, time.mon, time.day, time.hour);
				sdirname[11] = 0;
				cleanSpool[spoolIndex]->addFile(sdirname, this->typeSpoolFile, pathname.c_str(), size);
			}
		}
	}
	
	extern TarCopy *tarCopy;
	if(tarCopy) {
		tarCopy->addTar(pathname);
	}
}

Tar::~Tar() {
	tar_close();
}

bool Tar::ReadData::decompress_ev(char *data, u_int32_t len) {
	if(!this->compressStreamToGzip->compress(data, len, false, this)) {
		this->error = true;
		return(false);
	}
	return(true);
}

bool Tar::ReadData::compress_ev(char *data, u_int32_t len, u_int32_t /*decompress_len*/, bool /*format_data*/) {
	if(this->output_file_handle) {
		if(len && fwrite(data, len, 1, this->output_file_handle) != 1) {
			this->error = true;
			if(this->compressStreamToGzip) {
				this->compressStreamToGzip->setError("write error");
			}
			return(false);
		}
	} else if(this->send_parameters) {
		if(len && this->send_parameters->sendString(data, len) == -1) {
			this->error = true;
			if(this->compressStreamToGzip) {
				this->compressStreamToGzip->setError("send error");
			}
			return(false);
		}
	}
	return(true);
}

string Tar::getTarCompressConfigValues() {
	vector<string> configOptions;
	configOptions.push_back("zip:" + intToString(_gzip_to_zstd));
	configOptions.push_back("z:" + intToString(_gzip_to_zstd));
	configOptions.push_back("gzip:" + intToString(_gzip_to_zstd));
	configOptions.push_back("g:" + intToString(_gzip_to_zstd));
	configOptions.push_back("gzipforce:" + intToString(_gzip_force));
	#if HAVE_LIBLZMA
	configOptions.push_back("lzma:" + intToString(_lzma));
	configOptions.push_back("l:" + intToString(_lzma));
	#endif
	#if HAVE_LIBZSTD
	configOptions.push_back("zstd:" + intToString(_zstd));
	#endif
	configOptions.push_back("no:" + intToString(_no_compress));
	configOptions.push_back("n:" + intToString(_no_compress));
	configOptions.push_back("0:" + intToString(_no_compress));
	return(implode(configOptions, "|"));
}

Tar::eTarCompressType Tar::checkCompressType(int compressType) {
	switch(compressType) {
	case _gzip_to_zstd:
		#if HAVE_LIBZSTD
		return(_zstd);
		#else
		return(_gzip_force);
		#endif
	case _lzma:
		#if HAVE_LIBLZMA
		return(_lzma);
		#else
		return(_gzip_force);
		#endif
	default:
		return((Tar::eTarCompressType)compressType);
	}
}

void			   
TarQueue::add(data_tar *tar_data, ChunkBuffer *buffer, unsigned int time){
	data_t data;
	data.setDataTar(tar_data);
	data.buffer = buffer;
	data.time = time;
	int queue_data_index = -1;
	switch(data.typeSpoolFile) {
	case tsf_sip:
	case tsf_reg:
	case tsf_skinny:
	case tsf_mgcp:
	case tsf_ss7:
		queue_data_index = 1;
		break;
	case tsf_rtp:
		queue_data_index = 2;
		break;
	case tsf_graph:
		queue_data_index = 3;
		break;
	case tsf_audiograph:
		queue_data_index = 4;
		break;
	}
	if(queue_data_index >= 0) {
		__SYNC_INC(glob_tar_queued_files);
		lock();
		if(queue_data[queue_data_index].find(data) == queue_data[queue_data_index].end()) {
			queue_data[queue_data_index][data] = new FILE_LINE(0) vector<data_t>;
		}
		queue_data[queue_data_index][data]->push_back(data);
		//if(sverb.tar) syslog(LOG_NOTICE, "adding tar %s len:%u\n", filename.c_str(), buffer->len);
		unlock();
	} else {
		syslog(LOG_ERR, "tar: unhandled typeSpoolFile %i for %s", data.typeSpoolFile, data.filename.c_str());
	}
}      

string
qtype2str(int qtype) {
	if(qtype == 1) return "sip";
	else if(qtype == 2) return "rtp";
	else if(qtype == 3) return "graph";
	else if(qtype == 4) return "audiograph";
	else return "all";
}

string
qtype2strC(int qtype) {
	if(qtype == 1) return "SIP";
	else if(qtype == 2) return "RTP";
	else if(qtype == 3) return "GRAPH";
	else if(qtype == 4) return "AUDIOGRAPH";
	else return "ALL";
}

eTypeSpoolFile
qtype2typeSpoolFile(int qtype) {
	if(qtype == 1) return tsf_sip;
	else if(qtype == 2) return tsf_rtp;
	else if(qtype == 3) return tsf_graph;
	else if(qtype == 4) return tsf_audiograph;
	else return tsf_all;
}


string
TarQueue::getTarPathname(int qtype, data_tar *data, string *tar_dir_output) {
	stringstream tar_dir, tar_name;
	eTypeSpoolFile typeSpoolFile = qtype2typeSpoolFile(qtype);
	tar_dir << getSpoolDir(typeSpoolFile) << "/";
	if(!data->sensorName.empty()) {
		tar_dir << data->sensorName << "/";
	}
	tar_dir << setfill('0')
		<< setw(4) << data->year << setw(1) << "-" << setw(2) << data->mon << setw(1) << "-" << setw(2) << data->day << setw(1) << "/"
		<< setw(2) << data->hour << setw(1) << "/"
		<< setw(2) << data->minute << setw(1) << "/"
		<< setw(0) << qtype2strC(qtype);
	tar_name << tar_dir.str() << "/"
		 << qtype2str(qtype) << "_";
	if(!data->sensorName.empty()) {
		tar_name << data->sensorName << "_";
	}
	tar_name << setfill('0')
		 << setw(4) << data->year << setw(1) << "-" << setw(2) << data->mon << setw(1) << "-" << setw(2) << data->day << setw(1) << "-"
		 << setw(2) << data->hour << setw(1) << "-" << setw(2) << data->minute << ".tar";
	switch(qtype) {
	case 1:
		switch(Tar::checkCompressType(opt_pcap_dump_tar_compress_sip)) {
		case Tar::_gzip_force:
			tar_name << ".gz";
			break;
		case Tar::_lzma:
			tar_name << ".xz";
			break;
		case Tar::_zstd:
			tar_name << ".zst";
			break;
		default:
			break;
		}
		break;
	case 2:
		switch(Tar::checkCompressType(opt_pcap_dump_tar_compress_rtp)) {
		case Tar::_gzip_force:
			tar_name << ".gz";
			break;
		case Tar::_lzma:
			tar_name << ".xz";
			break;
		case Tar::_zstd:
			tar_name << ".zst";
			break;
		default:
			break;
		}
		break;
	case 3:
		switch(Tar::checkCompressType(opt_pcap_dump_tar_compress_graph)) {
		case Tar::_gzip_force:
			tar_name << ".gz";
			break;
		case Tar::_lzma:
			tar_name << ".xz";
			break;
		case Tar::_zstd:
			tar_name << ".zst";
			break;
		default:
			break;
		}
		break;
	case 4:
		switch(Tar::checkCompressType(opt_pcap_dump_tar_compress_audiograph)) {
		case Tar::_gzip_force:
			tar_name << ".gz";
			break;
		case Tar::_lzma:
			tar_name << ".xz";
			break;
		case Tar::_zstd:
			tar_name << ".zst";
			break;
		default:
			break;
		}
		break;
	}
	if(tar_dir_output) {
		*tar_dir_output = tar_dir.str();
	}
	return(tar_name.str());
}

int
TarQueue::write(int qtype, data_t data, bool notify) {
	eTypeSpoolFile typeSpoolFile = qtype2typeSpoolFile(qtype);
	string tar_dir;
	string tar_name = getTarPathname(qtype, &data, &tar_dir);
	spooldir_mkdir(tar_dir);
	//printf("tar_name %s\n", tar_name.c_str());

	int target_thread_id = 0;
	pthread_mutex_lock(&tarslock);
	map<string, Tar*>::iterator tar_it = tars.find(tar_name);
	if(tar_it == tars.end()) {
		pthread_mutex_unlock(&tarslock);
		u_int32_t time_s = getTimeS();
		Tar *tar = new FILE_LINE(34010) Tar;
		tar->typeSpoolFile = typeSpoolFile;
		tar->time = data;
		tar->created_at[0] = data.time;
		tar->created_at[1] = time_s;
		tar->last_write_at = time_s;
		tar->spoolIndex = spoolIndex;
		tar->sensorName = data.sensorName;
		if(tar->tar_open(tar_name, O_WRONLY | O_CREAT | O_APPEND, TAR_GNU) == -1) {
			syslog(LOG_ERR, "tar: failed to open %s (errno %d)", tar_name.c_str(), errno);
			delete tar;
			target_thread_id = tarThreadCounter[qtype] % maxthreads;
		} else {
			tar->tar.qtype = qtype;
			tar->thread_id = tarThreadCounter[qtype] % maxthreads;
			++tarThreadCounter[qtype];
			target_thread_id = tar->thread_id;
			if(sverb.tar) {
				syslog(LOG_NOTICE, "new tar %s\n", tar_name.c_str());
				syslog(LOG_NOTICE, "add tar pointer %lx\n", (long)tar);
				syslog(LOG_NOTICE, "tar %s to thread %i", tar->pathname.c_str(), tar->thread_id);
			}
			pthread_mutex_lock(&tarslock);
			map<string, Tar*>::iterator existing_it = tars.find(tar_name);
			if(existing_it == tars.end()) {
				lock_okTarPointers();
				okTarPointers[tar] = time_s;
				unlock_okTarPointers();
				tars[tar_name] = tar;
				pthread_mutex_unlock(&tarslock);
			} else {
				existing_it->second->last_write_at = time_s;
				target_thread_id = existing_it->second->thread_id;
				pthread_mutex_unlock(&tarslock);
				delete tar;
			}
		}
	} else {
		Tar *tar = tar_it->second;
		tar->last_write_at = getTimeS_rdtsc();
		target_thread_id = tar->thread_id;
		pthread_mutex_unlock(&tarslock);
	}
     
	tarthreads[target_thread_id].qlock();
//	printf("push id:%u\n", target_thread_id);
	std::map<string, tarthreads_tq*>::iterator qit = tarthreads[target_thread_id].queue_data.find(tar_name);
	tarthreads_tq *tq;
	if(qit == tarthreads[target_thread_id].queue_data.end()) {
		tq = new FILE_LINE(0) tarthreads_tq;
		tarthreads[target_thread_id].queue_data[tar_name] = tq;
	} else {
		tq = qit->second;
	}
	tq->push_back(data);
	if(notify) {
		__SYNC_INC(tarthreads[target_thread_id]._enq_seq);
	}
	tarthreads[target_thread_id].qunlock();
	if(notify) {
		tarthreads[target_thread_id]._wake.notify();
	}
	return target_thread_id;
}

#if TAR_PROF
unsigned long long __prof_processData_sum_1 = 0;
unsigned long long __prof_processData_sum_2 = 0;
unsigned long long __prof_processData_sum_3 = 0;
unsigned long long __prof_processData_sum_4 = 0;
unsigned long long __prof_processData_sum_5 = 0;
#endif

void *TarQueue::tarthreadworker(void *arg) {
	TarQueue *this2 = ((tarthreadworker_arg*)arg)->tq;
	tarthreads_t *tarthread = &this2->tarthreads[((tarthreadworker_arg*)arg)->i];
	tarthread->thread_id = ((tarthreadworker_arg*)arg)->i;
	delete (tarthreadworker_arg*)arg;

	tarthread->threadId = get_unix_tid();

	while(1) {
		int terminate_pass = terminated_tar_flush_queue[this2->spoolIndex];
		uint32_t seen_seq = 0;
		while(1) {
			seen_seq = ATOMIC_LOAD(tarthread->_enq_seq);
			bool doProcessData = false;
			size_t total_scanned = 0;
			size_t total_processed = 0;
			bool hasPendingClosed = false;
			tarthread->qlock();
			bool queueEmpty = tarthread->queue_data.empty();
			tarthread->qunlock();
			if(queueEmpty) {
				if(this2->terminate) {
					tarthread->threadEnd = true;
					return NULL;
				}
			} else {
				/*
				Tar *maxTar = tarthread->getTarWithMaxLen(2, false);
				if(!maxTar) {
					maxTar = tarthread->getTarWithMaxLen(false, false);
				}
				if(!maxTar) {
					break;
				}
				Tar *processTar = maxtar;
				*/
				
				#if TAR_PROF
				static unsigned counter;
				++counter;
				unsigned long long __prof_begin = rdtsc();
				unsigned long long __prof_sum_1 = 0;
				unsigned long long __prof_sum_2 = 0;
				unsigned long long __prof_sum_3 = 0;
				unsigned long long __prof_sum_4 = 0;
				unsigned long long __prof_sum_5 = 0;
				unsigned long long __prof_sum_6 = 0;
				__prof_processData_sum_1 = 0;
				__prof_processData_sum_2 = 0;
				__prof_processData_sum_3 = 0;
				__prof_processData_sum_4 = 0;
				__prof_processData_sum_5 = 0;
				#endif
				
				tarthread->qlock();
				list<string> listTars;
				std::map<string, tarthreads_tq*>::iterator it = tarthread->queue_data.begin();
				while(it != tarthread->queue_data.end()) {
					listTars.push_back(it->first);
					++it;
				}
				tarthread->qunlock();
				for(list<string>::iterator itTars = listTars.begin();  itTars != listTars.end(); itTars++) {
					const string &processTarName = *itTars;
					tarthread->qlock();
					std::map<string, tarthreads_tq*>::iterator iter_queue_data = tarthread->queue_data.find(processTarName);
					if(iter_queue_data == tarthread->queue_data.end()) {
						tarthread->qunlock();
						continue;
					}
					tarthreads_tq *processTarQueue = iter_queue_data->second;
					size_t length_list = processTarQueue->size();
					std::list<data_t>::iterator begin_list = processTarQueue->begin();
					tarthread->qunlock();
					bool doProcessDataTar = false;
					size_t index_list = 0;
					size_t count_empty = 0;
					unsigned int maxLastAddTime = 0;
					unsigned int nowRdtscS = getTimeS_rdtsc();
					std::list<data_t>::iterator pf_it = begin_list;
					size_t pf_idx = 0;
					while(pf_idx < 4 && pf_idx + 1 < length_list) {
						++pf_it;
						++pf_idx;
					}
					for(std::list<data_t>::iterator it = begin_list; index_list < length_list;) {
						if(index_list++) ++it;
						if(pf_idx < length_list) {
							ChunkBuffer *pf_buf = pf_it->buffer;
							if(pf_buf) {
								__builtin_prefetch(pf_buf->getHotScanAddr(), 0, 1);
							}
							if(++pf_idx < length_list) {
								++pf_it;
								__builtin_prefetch(&(*pf_it), 0, 1);
								__builtin_prefetch((const char*)&(*pf_it) + 64, 0, 1);
							}
						}
						ChunkBuffer *buffer = it->buffer;
						if(!buffer) {
							++count_empty;
							continue;
						}
						++total_scanned;
						if((total_scanned & 4095) == 0) {
							nowRdtscS = getTimeS_rdtsc();
						}
						data_t &data = *it;
						bool isClosed = buffer->isClosed();
						if(buffer->isDecompressError()) {
							if(isClosed) {
								this2->decreaseTartimemap(&data, buffer->getName_c_str());
								it->buffer = NULL;
								delete buffer;
								++count_empty;
								__SYNC_DEC(glob_tar_queued_files);
							} else if(buffer->isForceFlush()) {
								buffer->setForceFlushDone();
							}
							continue;
						}
						if(!doProcessDataTar) {
							unsigned int addTime = buffer->getLastAddTime();
							if(addTime > maxLastAddTime) {
								maxLastAddTime = addTime;
							}
						}
						bool forceFlush = buffer->isForceFlush();
						bool isFull = (!isClosed && !forceFlush) ? buffer->isFull() : false;
						if(!isClosed && !forceFlush &&
						   !buffer->isNewLastAddTimeForTar() &&
						   !isFull) {
							continue;
						}
						buffer->copyLastAddTimeToTar();
						unsigned int bufferLastTarTime = buffer->getLastTarTime();
						if(!isClosed && !forceFlush &&
						   bufferLastTarTime && nowRdtscS > 3 && bufferLastTarTime > nowRdtscS - 3 &&
						   !isFull) {
							continue;
						}
						buffer->setLastTarTime(nowRdtscS);
						#if TAR_PROF
						unsigned long long __prof_begin2 = rdtsc();
						#endif
						size_t lenForProceed = buffer->getChunkIterateLenForProceed();
						if(isClosed && lenForProceed > 0 &&
						   buffer->getTypeCompress() != CompressStream::compress_na &&
						   buffer->allChunksIsEmpty()) {
							lenForProceed = 0;
						}
						if(isClosed || forceFlush || isFull || lenForProceed > TAR_CHUNK_KB * 1024) {
							#if TAR_PROF
							unsigned long long __prof_i1 = rdtsc();
							#endif
							size_t lenForProceedSafe = isClosed ?
										    lenForProceed :
										    buffer->getChunkIterateSafeLimitLength(lenForProceed);
							#if TAR_PROF
							unsigned long long __prof_i2 = rdtsc();
							#endif
							if(isClosed || forceFlush ||
							   (isFull && lenForProceedSafe > 0) ||
							   lenForProceedSafe > TAR_CHUNK_KB * 1024) {
								doProcessData = true;
								doProcessDataTar = true;
								++total_processed;
								#if TAR_PROF
								unsigned long long __prof_i21 = rdtsc();
								#endif
								bool bufferDeleted = tarthread->processData(this2, processTarName.c_str(),
													    &data, isClosed, lenForProceed, lenForProceedSafe);
								#if TAR_PROF
								unsigned long long __prof_i22 = rdtsc();
								__prof_sum_5 += __prof_i22 - __prof_i21;
								#endif
								if(forceFlush && !isClosed && !bufferDeleted) {
									buffer->setForceFlushDone();
								}
								if(bufferDeleted) {
									it->buffer = NULL;
									++count_empty;
								} else if(isClosed) {
									hasPendingClosed = true;
								}
								nowRdtscS = getTimeS_rdtsc();
								#if TAR_PROF
								unsigned long long __prof_i23 = rdtsc();
								__prof_sum_6 += __prof_i23 - __prof_i22;
								#endif
							}
						}
						#if TAR_PROF
						unsigned long long __prof_end2 = rdtsc();
						__prof_sum_1 += __prof_end2 - __prof_begin2;
						__prof_sum_2 += __prof_i1 - __prof_begin2;
						__prof_sum_3 += __prof_i2 - __prof_i1;
						__prof_sum_4 += __prof_end2 - __prof_i2;
						#endif
					}
					tarthreads_tq *eraseTarQueue = NULL;
					tarthread->qlock();
					size_t currentQueueSize = processTarQueue->size();
					tarthread->qunlock();
					if(currentQueueSize == count_empty) {
						pthread_mutex_lock(&this2->tarslock);
						if(this2->tars.find(processTarName) == this2->tars.end()) {
							tarthread->qlock();
							bool processTarQueueIsEmpty = true;
							for(std::list<data_t>::iterator it = processTarQueue->begin(); it != processTarQueue->end(); it++) {
								if(it->buffer) {
									processTarQueueIsEmpty = false;
									break;
								}
							}
							if(processTarQueueIsEmpty) {
								std::map<string, tarthreads_tq*>::iterator iter_erase = tarthread->queue_data.find(processTarName);
								if(iter_erase != tarthread->queue_data.end() && iter_erase->second == processTarQueue) {
									eraseTarQueue = iter_erase->second;
									tarthread->queue_data.erase(iter_erase);
								}
							}
							tarthread->qunlock();
						}
						pthread_mutex_unlock(&this2->tarslock);
						if(eraseTarQueue) {
							delete eraseTarQueue;
						}
					}
					if(!eraseTarQueue) {
						if(count_empty > currentQueueSize / 5) {
							tarthread->qlock();
							for(std::list<data_t>::iterator it = processTarQueue->begin(); it != processTarQueue->end();) {
								if(!it->buffer) {
									processTarQueue->erase(it++);
								} else {
									it++;
								}
							}
							tarthread->qunlock();
						}
					}
					if(!doProcessDataTar) {
						unsigned int lastAddTime = maxLastAddTime;
						unsigned int nowRdtscS = getTimeS_rdtsc();
						if(!eraseTarQueue &&
						   (!lastAddTime || (nowRdtscS > 30 && lastAddTime < nowRdtscS - 30)) &&
						   currentQueueSize > length_list) {
							tarthread->qlock();
							lastAddTime = processTarQueue->getLastAddTime();
							tarthread->qunlock();
						}
						if(!lastAddTime || 
						   (nowRdtscS > 30 && lastAddTime < nowRdtscS - 30)) {
							pthread_mutex_lock(&this2->tarslock);
							map<string, Tar*>::iterator flush_it = this2->tars.find(processTarName);
							if(flush_it != this2->tars.end()) {
								Tar *processTar = flush_it->second;
								unsigned int nowS = getTimeS();
								if(processTar->lastWriteTime &&
								   nowS > 30 && processTar->lastWriteTime < nowS - 30 &&
								   processTar->lastFlushTime < processTar->lastWriteTime) {
									processTar->flush();
									processTar->lastFlushTime = nowS;
								}
							}
							pthread_mutex_unlock(&this2->tarslock);
						}
					}
				}
				#if TAR_PROF
				unsigned long long __prof_end = rdtsc();
				if(100 * __prof_sum_1 / (__prof_end - __prof_begin)) {
					cout << "**** " << counter << " : "
					     << (100 * __prof_sum_1 / (__prof_end - __prof_begin)) << "% " 
					     << (100 * __prof_sum_2 / (__prof_end - __prof_begin)) << "% " 
					     << (100 * __prof_sum_3 / (__prof_end - __prof_begin)) << "% " 
					     << (100 * __prof_sum_4 / (__prof_end - __prof_begin)) << "% " 
					     << (100 * __prof_sum_5 / (__prof_end - __prof_begin)) << "% " 
					     << (100 * __prof_sum_6 / (__prof_end - __prof_begin)) << "% " 
					     << " - "
					     << (100 * __prof_processData_sum_1 / (__prof_end - __prof_begin)) << "% " 
					     << (100 * __prof_processData_sum_2 / (__prof_end - __prof_begin)) << "% " 
					     << (100 * __prof_processData_sum_3 / (__prof_end - __prof_begin)) << "% " 
					     << (100 * __prof_processData_sum_4 / (__prof_end - __prof_begin)) << "% " 
					     << (100 * __prof_processData_sum_5 / (__prof_end - __prof_begin)) << "% " 
					     << endl;
				}
				#endif
			}
			if(!doProcessData ||
			   (!terminate_pass && !this2->terminate && !is_terminating() && !hasPendingClosed &&
			    total_processed < 1000 && total_processed * 10 < total_scanned)) {
				break;
			}
		}
		// queue is empty - wait adaptively before next run (wakes immediately on write/terminate)
		if(terminate_pass || this2->terminate) {
			break;
		}
		{
			uint32_t wake_tok = tarthread->_wake.prepare_sleep();
			if(ATOMIC_LOAD(tarthread->_enq_seq) == seen_seq &&
			   !this2->terminate && !terminated_tar_flush_queue[this2->spoolIndex]) {
				tarthread->_wake.sleep_if_marked(wake_tok, is_terminating() ? 20000 : 250000);
			} else {
				tarthread->_wake.cancel_sleep();
			}
		}
	}
	tarthread->threadEnd = true;
	return NULL;
}

inline bool
TarQueue::tarthreads_t::processData(TarQueue *tarQueue, const char *tarName,
				    data_t *data, bool isClosed, size_t lenForProceed, size_t lenForProceedSafe) {
 
	#if TAR_PROF
	unsigned long long __prof_begin = rdtsc();
	unsigned long long __prof_i1 = __prof_begin;
	unsigned long long __prof_i2 = __prof_begin;
	#endif
 
	Tar *tar = NULL;
	pthread_mutex_lock(&tarQueue->tarslock);
	map<string, Tar*>::iterator tars_it = tarQueue->tars.find(tarName);
	if(tars_it == tarQueue->tars.end()) {
		if(!data->buffer->get_warning_try_write_to_closed_tar()) {
			string data_buffer_dump = data->buffer->dump();
			syslog(LOG_ERR,
			       "try write [%s] to closed tar: %s, "
			       "isClosed: %i, "
			       "lenForProceed: %" int_64_format_prefix "lu, "
			       "lenForProceedSafe: %" int_64_format_prefix "lu, "
			       "data: %s",
			       data->buffer->getName_c_str(),
			       tarName,
			       isClosed,
			       lenForProceed,
			       lenForProceedSafe,
			       data_buffer_dump.c_str());
			data->buffer->set_warning_try_write_to_closed_tar();
		}
	} else {
		tar = tars_it->second;
		tar->tarlock();
	}
	pthread_mutex_unlock(&tarQueue->tarslock);
	
	if(tar) {
	 
		if(tar->time != data->buffer->getTarTime()) {
			syslog(LOG_ERR, "BAD TAR (processData) time: %s vs chunkbuffer time: %s in tar: %s",
			       tar->time.getTimeString().c_str(), data->buffer->getTarTime().getTimeString().c_str(),
			       tar->pathname.c_str());
		}
	 
		if(lenForProceedSafe) {
			tar->writing = 1;
			u_int64_t startTarPos = tar->tarLength;
		 
			//reset and set header
			memset(&(tar->tar.th_buf), 0, sizeof(struct Tar::tar_header));
			tar->th_set_type(0); //s->st_mode, 0 is regular file
			tar->th_set_user(0); //st_uid
			tar->th_set_group(0); //st_gid
			tar->th_set_mode(0444); //s->st_mode
			tar->th_set_mtime(data->time);
			tar->th_set_size(lenForProceedSafe);
			tar->th_set_path((char*)data->filename.c_str(), !isClosed);
			
			#if TAR_PROF
			__prof_i1 = rdtsc();
			#endif
		       
			// write header
			if (tar->th_write() == 0) {
				data->buffer->addTarPosInCall(startTarPos);
				// if it's a regular file, write the contents as well
			 
				#if TAR_PROF
				__prof_i2 = rdtsc();
				#endif
			 
				tar->tar_append_buffer(data->buffer, lenForProceedSafe);
				
				if(sverb.chunk_buffer > 2) {
					cout << " *** " << data->buffer->getName() << " " << lenForProceedSafe << endl;
				}
			} else {
				// Drain buffer on header write failure to prevent infinite retry / OOM / shutdown hang
				data->buffer->chunkIterate(NULL, true, true, lenForProceedSafe);
			}
			tar->writing = 0;
		}
	} else if(lenForProceedSafe) {
		data->buffer->chunkIterate(NULL, true, true, lenForProceedSafe);
	}
	
	#if TAR_PROF
	unsigned long long __prof_i3 = rdtsc();
	#endif
	
	bool bufferDeleted = false;
	if(isClosed) {
		size_t remLen = lenForProceed ? data->buffer->getChunkIterateLenForProceed() : 0;
		if(remLen > 0 &&
		   data->buffer->getTypeCompress() != CompressStream::compress_na &&
		   data->buffer->allChunksIsEmpty()) {
			remLen = 0;
		}
		if(!remLen || data->buffer->isDecompressError()) {
			tarQueue->decreaseTartimemap(data, data->buffer->getName_c_str());
			if(sverb.tar > 2 && tar) {
				syslog(LOG_NOTICE, "tartimemap decrease1: %s %s %s", 
				       tar->pathname.c_str(),
				       data->buffer->getName().c_str(), 
				       tar->time.getTimeString().c_str());
			}
			ChunkBuffer *delBuf = data->buffer;
			data->buffer = NULL;
			delete delBuf;
			bufferDeleted = true;
			__SYNC_DEC(glob_tar_queued_files);
		}
	}
	
	if(tar) {
		tar->tarunlock();
	}
	
	#if TAR_PROF
	unsigned long long __prof_end = rdtsc();
	__prof_processData_sum_1 += __prof_end - __prof_begin;
	__prof_processData_sum_2 += __prof_i1 - __prof_begin;
	__prof_processData_sum_3 += __prof_i2 - __prof_i1;
	__prof_processData_sum_4 += __prof_i3 - __prof_i2;
	__prof_processData_sum_5 += __prof_end - __prof_i3;
	#endif
	return(bufferDeleted);
}

void
TarQueue::cleanTars(int terminate_pass) {
	// check if tar can be removed from map (check if there are still calls in memory) 
	if(!terminate_pass &&
	   (last_flushTars + 10) > getTimeS()) {
		// clean only each >10 seconds 
		return;
	}
	//if(sverb.tar) syslog(LOG_NOTICE, "cleanTars()");
	last_flushTars = getTimeS();
	map<string, Tar*>::iterator tars_it;
	pthread_mutex_lock(&tarslock);
	for(tars_it = tars.begin(); tars_it != tars.end();) {
		// walk through all tars
		Tar *tar = tars_it->second;
		// find the tar in tartimemap 
		u_int32_t time_s = getTimeS();
		if(!tar->_sync_lock) {
			u_int32_t lastActivity = max(max(tar->created_at[0], tar->created_at[1]),
						     max(tar->last_write_at, tar->lastWriteTime));
			if((!checkTartimemap(&tar->time) ||
			    time_s > (lastActivity + (u_int32_t)absolute_timeout * 2)) &&
			   (terminate_pass ||
			    (time_s > (tar->created_at[1] + 60 + 10) && // +10 seconds more in new period to be sure nothing is in buffers
			     time_s > (max(tar->last_write_at, tar->lastWriteTime) + 10)))) {
				// there are no calls in this start time - clean it
				if(tars_it->second->writing) {
					syslog(LOG_NOTICE, "fatal error! trying to close tar %s in the middle of writing data", tars_it->second->pathname.c_str());
				}
				if(sverb.tar) {
					syslog(LOG_NOTICE, "destroying tar %s / %lx - (no calls in mem)\n", tars_it->second->pathname.c_str(), (long)tar);
				}
				lock_okTarPointers();
				if(okTarPointers.find(tars_it->second) != okTarPointers.end()) {
					if(sverb.tar) {
						syslog(LOG_NOTICE, "delete tar pointer %lx\n", (long)tars_it->second);
					}
					okTarPointers.erase(tars_it->second);
				}
				if(sverb.tar <= 1) {
					delete tars_it->second;
				} else {
					tars_it->second->tar_close();
				}
				unlock_okTarPointers();
				tars.erase(tars_it++);
				continue;
			}
		}
		tars_it++;
	}
	pthread_mutex_unlock(&tarslock);
}

void   
TarQueue::flushQueue() {
	pthread_mutex_lock(&flushlock);
	// get candidate vector which has the biggest datalen in all files 
	int winner_qtype = 0;
	
	vector<data_t> *winner;
	data_tar_time winnertime;
	size_t maxlen = 0;
	map<data_tar_time, vector<data_t>* >::iterator it;
	// walk all maps

	while(1) {
		lock();
		winner = NULL;
		maxlen = 0;
		for(unsigned i = 0; i < (sizeof(queue_data) / sizeof(queue_data[0])); i++) {
			//walk map
			for(it = queue_data[i].begin(); it != queue_data[i].end(); it++) {
				vector<data_t>::iterator itv;
				size_t sum = 0;
				for(itv = it->second->begin(); itv != it->second->end(); itv++) {
					sum += itv->buffer->getLen();
				}       
				if(!winner || sum > maxlen) {
					maxlen = sum;
					winnertime = it->first;
					winner = it->second;
					winner_qtype = i;
				}       
			}       
		}       

		if(winner) {
			queue_data[winner_qtype].erase(winnertime);
			unlock();
			bool notify_threads[TARQMAXTHREADS];
			memset(notify_threads, 0, sizeof(notify_threads));
			vector<data_t>::iterator itv;
			for(itv = winner->begin(); itv != winner->end(); itv++) {
				int tid = this->write(winner_qtype, *itv, false);
				if(tid >= 0 && tid < TARQMAXTHREADS) {
					notify_threads[tid] = true;
				}
			}
			for(int tid = 0; tid < maxthreads; tid++) {
				if(notify_threads[tid]) {
					__SYNC_INC(tarthreads[tid]._enq_seq);
					tarthreads[tid]._wake.notify();
				}
			}
			delete winner;
			cleanTars();
			continue;
		} else {
			unlock();
			cleanTars();
			break;
		}
	}
	pthread_mutex_unlock(&flushlock);
}

int
TarQueue::queuelen() {
	int len = 0;
	lock();
	for(unsigned i = 0; i < (sizeof(queue_data) / sizeof(queue_data[0])); i++) {
		len += queue_data[i].size();
	}
	unlock();
	return len;
}

TarQueue::~TarQueue() {
	if(sverb.chunk_buffer > 1) { 
		cout << "destroy tar queue" << endl;
	}
	terminate = true;
	for(int i = 0; i < maxthreads; i++) {
		tarthreads[i]._wake.notify_all();
	}
	for(int i = 0; i < maxthreads; i++) { 
		pthread_join(tarthreads[i].thread, NULL);
	}

	pthread_mutex_destroy(&mutexlock);
	pthread_mutex_destroy(&flushlock);
	pthread_mutex_destroy(&tarslock);

	// destroy all tars
	for(map<string, Tar*>::iterator it = tars.begin(); it != tars.end(); it++) {
		delete(it->second);
	}
	
	// destroy all queue_data
	for(unsigned i = 0; i < sizeof(queue_data) / sizeof(queue_data[0]); i++) {
		for(map<data_tar_time, vector<data_t>* >::iterator it = queue_data[i].begin(); it != queue_data[i].end(); it++) {
			if(it->second) {
				for(vector<data_t>::iterator itv = it->second->begin(); itv != it->second->end(); ++itv) {
					if(itv->buffer && itv->buffer->isClosed()) {
						delete itv->buffer;
						itv->buffer = NULL;
					}
				}
				delete(it->second);
			}
		}
	}

	pthread_mutex_destroy(&tartimemaplock);
}      

TarQueue::TarQueue(int spoolIndex) {
 
	this->spoolIndex = spoolIndex;

	terminate = false;
	maxthreads = opt_pcap_dump_tar_threads;
	if(maxthreads < 1) {
		maxthreads = 1;
	} else if(maxthreads > TARQMAXTHREADS) {
		maxthreads = TARQMAXTHREADS;
	}
	
	for(unsigned i = 0; i < (sizeof(tarThreadCounter) / sizeof(tarThreadCounter[0])); i++) {
		tarThreadCounter[i] = i;
	}

	pthread_mutex_init(&mutexlock, NULL);
	pthread_mutex_init(&flushlock, NULL);
	pthread_mutex_init(&tarslock, NULL);
	_sync_okTarPointers = 0;
	pthread_mutex_init(&tartimemaplock, NULL);
	last_flushTars = 0;
	for(int i = 0; i < maxthreads; i++) {
		tarthreads[i].tarQueue = this;
		tarthreads[i].threadEnd = false;
		tarthreads[i].threadId = 0;
		tarthreads[i].cpuPeak = 0;
		tarthreads[i]._sync_lock = 0;
		memset(this->tarthreads[i].threadPstatData, 0, sizeof(this->tarthreads[i].threadPstatData));
		this->tarthreads[i].counter = 0;
		tarthreadworker_arg *arg = new FILE_LINE(34011) tarthreadworker_arg;
		arg->i = i;
		arg->tq = this;
		vm_pthread_create("tar",
				  &tarthreads[i].thread, NULL, &TarQueue::tarthreadworker, arg, __FILE__, __LINE__);
	}
	
	// create tarthreads
	
};	      

void TarQueue::preparePstatData(int threadIndex, int pstatDataIndex) {
	if(this->tarthreads[threadIndex].threadId) {
		if(this->tarthreads[threadIndex].threadPstatData[pstatDataIndex][0].cpu_total_time) {
			this->tarthreads[threadIndex].threadPstatData[pstatDataIndex][1] = this->tarthreads[threadIndex].threadPstatData[pstatDataIndex][0];
		}
		pstat_get_data(this->tarthreads[threadIndex].threadId, this->tarthreads[threadIndex].threadPstatData[pstatDataIndex]);
	}
}

double TarQueue::getCpuUsagePerc(int threadIndex, int pstatDataIndex, bool preparePstatData) {
	if(preparePstatData) {
		this->preparePstatData(threadIndex, pstatDataIndex);
	}
	if(this->tarthreads[threadIndex].threadId) {
		double ucpu_usage, scpu_usage;
		if(this->tarthreads[threadIndex].threadPstatData[pstatDataIndex][0].cpu_total_time && this->tarthreads[threadIndex].threadPstatData[pstatDataIndex][1].cpu_total_time) {
			pstat_calc_cpu_usage_pct(
				&this->tarthreads[threadIndex].threadPstatData[pstatDataIndex][0], &this->tarthreads[threadIndex].threadPstatData[pstatDataIndex][1],
				&ucpu_usage, &scpu_usage);
			double rslt = ucpu_usage + scpu_usage;
			if(rslt > this->tarthreads[threadIndex].cpuPeak) {
				this->tarthreads[threadIndex].cpuPeak = rslt;
			}
			return(rslt);
		}
	}
	return(-1);
}

bool TarQueue::allThreadsEnds() {
	for(int i = 0; i < maxthreads; i++) {
		if(!tarthreads[i].threadEnd) {
			return(false);
		}
	}
	return(true);
}

bool TarQueue::flushTar(const char *tarName) {
	bool rslt = false;
	string tarNameStr = find_and_replace(tarName, "//", "/");
	map<string, Tar*>::iterator tars_it;
	pthread_mutex_lock(&tarslock);
	for(tars_it = tars.begin(); tars_it != tars.end(); tars_it++) {
		Tar *tar = tars_it->second;
		if(tar->pathname.find(tarNameStr) != string::npos) {
			if(tar->flush()) {
				tar->lastFlushTime = getTimeS();
				rslt = true;
			}
		}
	}
	pthread_mutex_unlock(&tarslock);
	return(rslt);
}

unsigned TarQueue::flushAllTars() {
	unsigned countFlush = 0;
	map<string, Tar*>::iterator tars_it;
	pthread_mutex_lock(&tarslock);
	for(tars_it = tars.begin(); tars_it != tars.end(); tars_it++) {
		Tar *tar = tars_it->second;
		if(tar->flush()) {
			tar->lastFlushTime = getTimeS();
			++countFlush;
		}
	}
	pthread_mutex_unlock(&tarslock);
	return(countFlush);
}

u_int64_t TarQueue::sumSizeOpenTars() {
	u_int64_t sumSize = 0;
	map<string, Tar*>::iterator tars_it;
	pthread_mutex_lock(&tarslock);
	for(tars_it = tars.begin(); tars_it != tars.end(); tars_it++) {
		Tar *tar = tars_it->second;
		long long fileSize = GetFileSizeDU(tar->pathname.c_str(), tar->typeSpoolFile, tar->spoolIndex);
		if(fileSize > 0) {
			sumSize += (u_int64_t)fileSize;
		}
	}
	pthread_mutex_unlock(&tarslock);
	return(sumSize);
}

list<string> TarQueue::listOpenTars() {
	list<string> listTars;
	map<string, Tar*>::iterator tars_it;
	pthread_mutex_lock(&tarslock);
	for(tars_it = tars.begin(); tars_it != tars.end(); tars_it++) {
		Tar *tar = tars_it->second;
		listTars.push_back(tar->pathname);
	}
	pthread_mutex_unlock(&tarslock);
	return(listTars);
}

list<string> TarQueue::listTartimemap(bool pcapsContent) {
	list<string> listTartimemap;
	pthread_mutex_lock(&tartimemaplock);
	#if TAR_TIMEMAP_BY_FILENAME
	map<string, tartimemap_item*>::iterator tartimemap_it;
	for(tartimemap_it = tartimemap.begin(); tartimemap_it != tartimemap.end(); tartimemap_it++) {
		if(pcapsContent) {
			listTartimemap.push_back("*** " + tartimemap_it->first);
			tartimemap_item *pcaps_counter = tartimemap_it->second;
			for(map<string, int>::iterator it_pcaps = pcaps_counter->pcaps.begin(); it_pcaps != pcaps_counter->pcaps.end(); it_pcaps++) {
				listTartimemap.push_back(it_pcaps->first);
			}
		} else {
			listTartimemap.push_back(tartimemap_it->first);
		}
	}
	#else
	map<data_tar_time, int>::iterator tartimemap_it;
	for(tartimemap_it = tartimemap.begin(); tartimemap_it != tartimemap.end(); tartimemap_it++) {
		data_tar_time t_data = tartimemap_it->first;
		listTartimemap.push_back(t_data.getTimeString());
	}
	#endif
	pthread_mutex_unlock(&tartimemaplock);
	return(listTartimemap);
}

void TarQueue::decreaseTartimemap(data_tar *t_data, const char *pcap) {
	// decrease tartimemap
	pthread_mutex_lock(&tartimemaplock);
	#if TAR_TIMEMAP_BY_FILENAME
	map<string, tartimemap_item*>::iterator tartimemap_it = tartimemap.find(t_data->getTypeTimeString());
	if(tartimemap_it != tartimemap.end()) {
		tartimemap_item *pcaps_counter = tartimemap_it->second;
		pcaps_counter->counter--;
		map<string, int>::iterator it_pcaps = pcaps_counter->pcaps.find(pcap);
		if(it_pcaps != pcaps_counter->pcaps.end()) {
			it_pcaps->second--;
			if(it_pcaps->second == 0) {
				pcaps_counter->pcaps.erase(it_pcaps);
			}
		} else {
			if(sverb.tar > 2 || verbosity > 0) {
				 syslog(LOG_NOTICE, "tartimemap decrease %s - failed remove pcap %s",
					t_data->getTypeTimeString().c_str(),
					pcap);
			}
		}
		/*
		if(pcaps_counter->counter != pcaps_counter->pcaps.size()) {
			if(sverb.tar > 2 || verbosity > 0) {
				 syslog(LOG_NOTICE, "tartimemap decrease %s - inconsistence counters",
					t_data->getTypeTimeString().c_str());
			}
		}
		*/
		if(pcaps_counter->counter == 0) {
			delete tartimemap_it->second;
			tartimemap.erase(tartimemap_it);
		}
	} else {
		if(sverb.tar > 2 || verbosity > 0) {
			 syslog(LOG_NOTICE, "tartimemap decrease %s - redundant decrease", 
				t_data->getTypeTimeString().c_str());
		}
	}
	#else
	map<data_tar_time, int>::iterator tartimemap_it = tartimemap.find(*t_data);
	if(tartimemap_it != tartimemap.end()) {
		tartimemap_it->second--;
		if(sverb.tar > 2) {
			syslog(LOG_NOTICE, "tartimemap decrease to: %s %i", 
			       t_data->getTimeString().c_str(), tartimemap_it->second);
		}
		if(tartimemap_it->second <= 0){
			tartimemap.erase(tartimemap_it);
		}
	}
	#endif
	pthread_mutex_unlock(&tartimemaplock);
}

void TarQueue::increaseTartimemap(data_tar *t_data, const char *pcap) {
	pthread_mutex_lock(&tartimemaplock);
	#if TAR_TIMEMAP_BY_FILENAME
	map<string, tartimemap_item*>::iterator tartimemap_it = tartimemap.find(t_data->getTypeTimeString());
	if(tartimemap_it != tartimemap.end()) {
		tartimemap_item *pcaps_counter = tartimemap_it->second;
		pcaps_counter->counter++;
		map<string, int>::iterator it_pcaps = pcaps_counter->pcaps.find(pcap);
		if(it_pcaps != pcaps_counter->pcaps.end()) {
			it_pcaps->second++;
			if(sverb.tar > 2 || verbosity > 0) {
				 syslog(LOG_NOTICE, "tartimemap increase %s - duplicity pcap %s",
					t_data->getTypeTimeString().c_str(),
					pcap);
			}
		} else {
			pcaps_counter->pcaps[pcap] = 1;
		}
		/*
		if(pcaps_counter->counter != pcaps_counter->pcaps.size()) {
			if(sverb.tar > 2 || verbosity > 0) {
				 syslog(LOG_NOTICE, "tartimemap increase %s - inconsistence counters", 
					t_data->getTypeTimeString().c_str());
			}
		}
		*/
	} else {
		tartimemap_item *pcaps_counter = new tartimemap_item();
		pcaps_counter->counter = 1;
		pcaps_counter->pcaps[pcap] = 1;
		tartimemap[t_data->getTypeTimeString()] = pcaps_counter;
	}
	#else
	map<data_tar_time, int>::iterator tartimemap_it = tartimemap.find(*t_data);
	if(tartimemap_it != tartimemap.end()) {
		tartimemap_it->second++;
		if(sverb.tar > 2) {
			syslog(LOG_NOTICE, "tartimemap increase to: %s %i", 
			       t_data->getTimeString().c_str(), tartimemap_it->second);
		}
	} else {
		tartimemap[*t_data] = 1;
		if(sverb.tar > 2) {
			syslog(LOG_NOTICE, "tartimemap increase set: %s %i", 
			       t_data->getTimeString().c_str(), 1);
		}
	}
	#endif
	pthread_mutex_unlock(&tartimemaplock);
}

bool TarQueue::checkTartimemap(data_tar *t_data) {
	bool exists = false;
	pthread_mutex_lock(&tartimemaplock);
	#if TAR_TIMEMAP_BY_FILENAME
	if(tartimemap.find(t_data->getTypeTimeString()) != tartimemap.end()) {
		exists = true;
	}
	#else
	if(tartimemap.find(*t_data) != tartimemap.end()) {
		exists = true;
	}
	#endif
	pthread_mutex_unlock(&tartimemaplock);
	return(exists);
}

void *TarQueueThread(void *_tarQueue) {
	// run each second flushQueue
	TarQueue *tarQueue = (TarQueue*)_tarQueue;
	while(1) {
		if(terminated_tar_flush_queue[tarQueue->getSpoolIndex()]) {
			if(tarQueue->allThreadsEnds()) {
				tarQueue->cleanTars(true);
				terminated_tar[tarQueue->getSpoolIndex()] = 1;
				syslog(LOG_NOTICE, "terminated - tar");
				break;
			}
		} else {
			extern int terminated_storing;
			int do_terminated_tar_flush_queue = terminated_async;
			int do_terminated_storing = terminated_storing;
			tarQueue->flushQueue();
			extern int opt_pcap_dump_asyncwrite;
			if(do_terminated_tar_flush_queue ||
			   (!opt_pcap_dump_asyncwrite && do_terminated_storing)) {
				 terminated_tar_flush_queue[tarQueue->getSpoolIndex()] = 1;
				 for(int i = 0; i < tarQueue->maxthreads; i++) {
					 tarQueue->tarthreads[i]._wake.notify_all();
				 }
				 syslog(LOG_NOTICE, "terminated - tar - flush queue");
			}
		}
		if(is_terminating()) {
			USLEEP(100000);
		} else {
			sleep(1);
		}
	}      
	return NULL;
}

TarCopy::TarCopy() {
	move = false;
	max_threads = 1;
	stop = false;
	_sync_tar_queue = 0;
	_sync_copy_threads = 0;
}

TarCopy::~TarCopy() {
	stop_threads();
}

void TarCopy::setDestination(string destinationPath) {
	this->destinationPath = destinationPath;
}

void TarCopy::setTrimSrcPath(string trimSrcPath) {
	this->trimSrcPath = trimSrcPath;
}

void TarCopy::setMove(bool move) {
	this->move = move;
}

void TarCopy::setMaxThreads(unsigned max_threads) {
	this->max_threads = max_threads;
}

void TarCopy::addTarsFromSpool() {
	map<string, bool> spooldirs;
	for(int spoolIndex = 0; spoolIndex < 2; spoolIndex++) {
		if(spoolIndex == 1 &&
		   opt_tar_move && !opt_tar_move_destination_path.empty() &&
		   opt_tar_move_destination_path == getSpoolDir(tsf_main, spoolIndex)) {
			break;
		}
		for(int typeSpoolFile = tsf_na + 1; typeSpoolFile <= MAX_TYPE_SPOOL_FILE; typeSpoolFile++) {
			string spooldir = getSpoolDir((eTypeSpoolFile)typeSpoolFile, spoolIndex);
			if(!spooldir.empty() && spooldirs.find(spooldir) == spooldirs.end()) {
				spooldirs[spooldir] = true;
			}
		}
	}
	if(spooldirs.size() == 1 && trimSrcPath.empty()) {
		trimSrcPath = spooldirs.begin()->first;
	}
	for(map<string, bool>::iterator spooldirs_iter = spooldirs.begin(); spooldirs_iter != spooldirs.end(); spooldirs_iter++) {
		string spooldir = spooldirs_iter->first;
		char *fts_path[2] = { (char*)spooldir.c_str(), NULL };
		FTS *tree = fts_open(fts_path, FTS_COMFOLLOW | FTS_NOCHDIR, 0);
		if(!tree) {
			continue;
		}
		FTSENT *node;
		while((node = fts_read(tree)) && !is_terminating()) {
			if(node->fts_info == FTS_F && strcasestr(node->fts_name, ".tar")) {
				addTar(node->fts_path, false);
			}
		}
		fts_close(tree);
	}
}

void TarCopy::addTar(string filePathName, bool startThread) {
	if(is_terminating() || stop) {
		return;
	}
	sTar tar;
	tar.filePathName = filePathName;
	tar_queue_lock();
	tar_queue.push_back(tar);
	tar_queue_unlock();
	if(startThread) {
		start_thread();
	}
}

void TarCopy::start_threads() {
	stop = false;
	for(unsigned i = 0; i < max_threads && queueLength() > 0; i++) {
		if(i) {
			USLEEP(10000);
		}
		start_thread();
	}
}

void TarCopy::reap_finished_threads() {
	vector<sCopyThread*> to_join;
	copy_threads_lock();
	for(vector<sCopyThread*>::iterator iter = copy_threads.begin(); iter != copy_threads.end();) {
		if((*iter)->finished) {
			to_join.push_back(*iter);
			iter = copy_threads.erase(iter);
		} else {
			++iter;
		}
	}
	copy_threads_unlock();
	for(size_t i = 0; i < to_join.size(); i++) {
		pthread_join(to_join[i]->thread, NULL);
		delete to_join[i];
	}
}

void TarCopy::stop_threads() {
	stop = true;
	vector<sCopyThread*> to_join;
	copy_threads_lock();
	to_join.swap(copy_threads);
	copy_threads_unlock();
	for(size_t i = 0; i < to_join.size(); i++) {
		pthread_join(to_join[i]->thread, NULL);
		delete to_join[i];
	}
}

void TarCopy::start_thread() {
	if(is_terminating() || stop) {
		return;
	}
	reap_finished_threads();
	copy_threads_lock();
	if(is_terminating() || stop) {
		copy_threads_unlock();
		return;
	}
	tar_queue_lock();
	unsigned active_threads = 0;
	for(size_t i = 0; i < copy_threads.size(); i++) {
		if(!copy_threads[i]->finished) {
			++active_threads;
		}
	}
	if(active_threads < max_threads && tar_queue.size()) {
		sCopyThread *copy_thread = new FILE_LINE(0) sCopyThread();
		copy_thread->me = this;
		copy_threads.push_back(copy_thread);
		if(vm_pthread_create("tar copy",
				     &copy_thread->thread, NULL, &TarCopy::thread_fce, copy_thread, __FILE__, __LINE__) != 0) {
			copy_threads.pop_back();
			delete copy_thread;
		}
	}
	tar_queue_unlock();
	copy_threads_unlock();
}

void *TarCopy::thread_fce(void *arg) {
	((sCopyThread*)arg)->tid = get_unix_tid();
	((TarCopy*)((sCopyThread*)arg)->me)->thread_fce((sCopyThread*)arg);
	return(NULL);
}

void TarCopy::thread_fce(sCopyThread *copy_thread) {
	while(!is_terminating() && !stop) {
		sTar tar;
		tar_queue_lock();
		if(tar_queue.size()) {
			tar = tar_queue.front();
			tar_queue.pop_front();
		}
		tar_queue_unlock();
		if(!tar.filePathName.empty()) {
			if(!copy(tar.filePathName)) {
				tar_queue_lock();
				tar_queue.push_front(tar);
				tar_queue_unlock();
				break;
			}
		} else {
			// Re-check queue atomically with marking finished so addTar()/start_thread() cannot miss a wakeup
			copy_threads_lock();
			tar_queue_lock();
			if(!is_terminating() && !stop && tar_queue.size()) {
				tar = tar_queue.front();
				tar_queue.pop_front();
				tar_queue_unlock();
				copy_threads_unlock();
				if(!copy(tar.filePathName)) {
					tar_queue_lock();
					tar_queue.push_front(tar);
					tar_queue_unlock();
					break;
				}
				continue;
			}
			copy_thread->finished = true;
			tar_queue_unlock();
			copy_threads_unlock();
			return;
		}
	}
	copy_threads_lock();
	copy_thread->finished = true;
	copy_threads_unlock();
}

bool TarCopy::copy(string src_filePathName) {
	bool stripPrefix = false;
	if(!trimSrcPath.empty() && src_filePathName.length() > trimSrcPath.length() &&
	   !strncmp(src_filePathName.c_str(), trimSrcPath.c_str(), trimSrcPath.length())) {
		if(trimSrcPath[trimSrcPath.length() - 1] == '/' ||
		   src_filePathName[trimSrcPath.length()] == '/') {
			stripPrefix = true;
		}
	}
	string dst_filePathName = 
		destinationPath +
		(stripPrefix ?
		  src_filePathName.substr(trimSrcPath.length()) : 
		  src_filePathName);
	return(copy(src_filePathName, dst_filePathName));
}

bool TarCopy::copy(string src_filePathName, string dst_filePathName) {
	string syserror;
	string dst_filePathName_tmp;
	if(move) {
		dst_filePathName_tmp = dst_filePathName + "_tmp_move";
	}
	int64_t rslt_copy = copy_file(src_filePathName.c_str(),
				      move ? dst_filePathName_tmp.c_str() : dst_filePathName.c_str(),
				      false, true, &syserror);
	bool rename_ok = true;
	if(move) {
		if(rslt_copy >= 0) {
			if(rename(dst_filePathName_tmp.c_str(), dst_filePathName.c_str()) == 0) {
				unlink(src_filePathName.c_str());
			} else {
				int rename_errno = errno;
				unlink(dst_filePathName_tmp.c_str());
				rename_ok = false;
				syserror = string("rename failed (errno ") + intToString(rename_errno) + ")";
			}
		} else if(rslt_copy != _copyfile_src_missing) {
			unlink(dst_filePathName_tmp.c_str());
		}
	}
	syslog(LOG_NOTICE, "tar %s %s : %s -> %s",
	       move ? 
		"move" : 
		"copy",
	       (rslt_copy >= 0 && rename_ok) ?
		"success" : 
		("failed (" + (rslt_copy < 0 ? copy_file_err_type_str(rslt_copy) : string("rename")) + (!syserror.empty() ? ", error: " + syserror : "") + ")").c_str(),
	       src_filePathName.c_str(),
	       dst_filePathName.c_str());
	return((rslt_copy >= 0 && rename_ok) || rslt_copy == _copyfile_src_missing);
}

int untar_gui(const char *args) {
	char tarFile[1024] = "";
	char destFile[1024] = "";
	char outputFile[1024] = "";
	char tarPos[100 * 1024] = "";
	
	if(sscanf(args, "%1023s %1023s %102399s %1023s", tarFile, destFile, tarPos, outputFile) != 4) {
		cerr << "untar: bad arguments" << endl;
		return(1);
	}
	
	cout << tarFile << endl;
	cout << destFile << endl;
	cout << tarPos << endl;
	cout << outputFile << endl;
	
	Tar tar;
	if(tar.tar_open(tarFile, O_RDONLY) == -1) {
		cerr << "untar: open file " << tarFile << " failed" << endl;
		return(1);
	}
	FILE *outputFileHandle = NULL;
	if(strcmp(outputFile, "check_exists")) {
		outputFileHandle = fopen(outputFile, "wb");
		if(!outputFileHandle) {
			cerr << "untar: open output file " << outputFile << " failed" << endl;
			return(1);
		}
		tar.tar_read_save_parameters(outputFileHandle);
	} else {
		tar.tar_read_check_exists();
	}
	string destFile_conv = destFile;
	prepare_string_to_filename(&destFile_conv);
	tar.tar_read(destFile_conv.c_str(), 0, NULL, tarPos);
	bool writeError = false;
	if(outputFileHandle) {
		if(ferror(outputFileHandle)) {
			writeError = true;
		}
		if(fclose(outputFileHandle) != 0) {
			writeError = true;
		}
	}
	
	return(tar.isReadError() || writeError ? 1 : 0);
 
}

class c_unlzo_gui_compress_to_gzip : public CompressStream_baseEv {
public:
	c_unlzo_gui_compress_to_gzip(FILE *outputFileHandle) {
		this->outputFileHandle = outputFileHandle;
		this->writeError = false;
	}
	bool compress_ev(char *data, u_int32_t len, u_int32_t /*decompress_len*/, bool /*format_data*/) {
		if(len && fwrite(data, 1, len, outputFileHandle) != len) {
			this->writeError = true;
			return(false);
		}
		return(true);
	}
	bool hasWriteError() const {
		return(this->writeError);
	}
private:
	FILE *outputFileHandle;
	bool writeError;
};

class c_unlzo_gui_decompress_from_lzo : public CompressStream_baseEv {
public:
	c_unlzo_gui_decompress_from_lzo(CompressStream *compressStreamToGzip,
					c_unlzo_gui_compress_to_gzip *unlzo_gui_compress_to_gzip) {
		this->compressStreamToGzip = compressStreamToGzip;
		this->unlzo_gui_compress_to_gzip = unlzo_gui_compress_to_gzip;
	}
	bool decompress_ev(char *data, u_int32_t len) {
		return(compressStreamToGzip->compress(data, len, false, unlzo_gui_compress_to_gzip));
	}
private:
	CompressStream *compressStreamToGzip;
	c_unlzo_gui_compress_to_gzip *unlzo_gui_compress_to_gzip;
};

int unlzo_gui(const char *args) {
	char lzoFile[1024] = "";
	char outputFile[1024] = "";
	
	if(sscanf(args, "%1023s %1023s", lzoFile, outputFile) != 2) {
		cerr << "unlzo: bad arguments" << endl;
		return(1);
	}
	
	cout << lzoFile << endl;
	cout << outputFile << endl;
	
	FILE *lzoFileHandle = fopen(lzoFile, "rb");
	if(!lzoFileHandle) {
		cerr << "unlzo: open lzo file " << lzoFile << " failed" << endl;
		return(1);
	}
	FILE *outputFileHandle = fopen(outputFile, "wb");
	if(!outputFileHandle) {
		fclose(lzoFileHandle);
		cerr << "unlzo: open output file " << outputFile << " failed" << endl;
		return(1);
	}
	CompressStream *decompressStreamFromLzo = new FILE_LINE(34012) CompressStream(CompressStream::lzo, 1024 * 8, 0);
	decompressStreamFromLzo->enableForceStream();
	CompressStream *compressStreamToGzip = new FILE_LINE(34013) CompressStream(CompressStream::gzip, 1024 * 8, 0);
	c_unlzo_gui_compress_to_gzip *unlzo_gui_compress_to_gzip = new FILE_LINE(34014) c_unlzo_gui_compress_to_gzip(outputFileHandle);
	c_unlzo_gui_decompress_from_lzo *unlzo_gui_decompress_from_lzo = new FILE_LINE(34015) c_unlzo_gui_decompress_from_lzo(compressStreamToGzip, unlzo_gui_compress_to_gzip);
	while(!feof(lzoFileHandle)) {
		char buff[1024 * 8];
		size_t readSize = fread(buff, 1, sizeof(buff), lzoFileHandle);
		if(readSize) {
			if(!decompressStreamFromLzo->decompress(buff, readSize, 0, false, unlzo_gui_decompress_from_lzo)) {
				break;
			}
		} else {
			break;
		}
	}
	bool hadError = ferror(lzoFileHandle) != 0;
	if(!hadError && !decompressStreamFromLzo->isError() && !compressStreamToGzip->isError()) {
		decompressStreamFromLzo->decompress(NULL, 0, 0, true, unlzo_gui_decompress_from_lzo);
		compressStreamToGzip->compress(NULL, 0, true, unlzo_gui_compress_to_gzip);
	}
	if(decompressStreamFromLzo->isError() || compressStreamToGzip->isError() || unlzo_gui_compress_to_gzip->hasWriteError()) {
		hadError = true;
	}
	delete unlzo_gui_decompress_from_lzo;
	delete unlzo_gui_compress_to_gzip;
	delete decompressStreamFromLzo;
	delete compressStreamToGzip;
	fclose(lzoFileHandle);
	if(ferror(outputFileHandle)) {
		hadError = true;
	}
	if(fclose(outputFileHandle) != 0) {
		hadError = true;
	}
	
	return(hadError ? 1 : 0);
}

bool flushTar(const char *tarName) {
	extern TarQueue *tarQueue[2];
	bool useFlush = false;
	for(int i = 0; i < 2; i++) {
		if(tarQueue[i] &&
		   tarQueue[i]->flushTar(tarName)) {
			useFlush = true;
		}
	}
	return(useFlush);
}

unsigned flushAllTars() {
	extern TarQueue *tarQueue[2];
	unsigned countFlush = 0;
	for(int i = 0; i < 2; i++) {
		if(tarQueue[i]) {
			countFlush += tarQueue[i]->flushAllTars();
		}
	}
	return(countFlush);
}
