#ifndef TOOLS_DYNAMIC_BUFFER_H
#define TOOLS_DYNAMIC_BUFFER_H

#include <list>
#include <string.h>
#include <string>
#include <iostream>
#include <sys/types.h>
#include <algorithm>
#include <zlib.h>
#ifdef HAVE_LIBLZMA
#include <lzma.h>
#endif //HAVE_LIBLZMA
#ifdef HAVE_LIBZSTD
#include <zstd.h>
#endif //HAVE_LIBZSTD
#ifdef HAVE_LIBLZ4
#include <lz4.h>
#endif //HAVE_LIBLZ4
#ifdef HAVE_LIBLZO
#include <lzo/lzo1x.h>
#endif //HAVE_LIBLZO
#include <snappy-c.h>
#include "sync.h"
#include "sync_modern.h"

#include "tar_data.h"


using namespace std;


#define GZIP_HEADER_LENGTH 10
#define GZIP_HEADER_CHECK_LENGTH 4
#define GZIP_HEADER_CHECK(buff, offset) ((u_char)buff[offset+0] == 0x1F && (u_char)buff[offset+1] == 0x8B && (u_char)buff[offset+2] == 0x08 && (u_char)buff[offset+3] == 0x00)


class CompressStream_baseEv {
public:
	virtual ~CompressStream_baseEv() {}
	virtual bool compress_ev(char */*data*/, u_int32_t /*len*/, u_int32_t /*decompress_len*/, bool /*format_data*/ = false) { return(true); }
	virtual bool decompress_ev(char */*data*/, u_int32_t /*len*/) { return(true); }
};

class CompressStream : public CompressStream_baseEv {
public:
	enum eTypeCompress {
		compress_na,
		zip,
		gzip,
		lzma,
		zstd,
		snappy,
		lzo,
		lz4,
		lz4_stream,
		compress_auto
	};
	struct sChunkSizeInfo {
		u_int32_t size;
		u_int32_t compress_size;
	};
public:
	CompressStream(eTypeCompress typeCompress, u_int32_t compressBufferLength, u_int32_t maxDataLength);
	virtual ~CompressStream();
	void setCompressLevel(int compressLevel);
	void setCompressZstdStrategy(int compressZstdStrategy);
	void enableAutoPrefixFile();
	void enableForceStream();
	void setSendParameters(class Mgmt_params *mgmt_params);
	void initCompress();
	void initDecompress(u_int32_t dataLen);
	void termCompress();
	void termDecompress();
	bool compress(char *data, u_int32_t len, bool flush, CompressStream_baseEv *baseEv);
	bool decompress(char *data, u_int32_t len, u_int32_t decompress_len, bool flush, CompressStream_baseEv *baseEv, 
			u_int32_t *use_len = NULL, u_int32_t *decompress_len_out = NULL);
	bool isNativeStream() {
		return(typeCompress == compress_na ||
		       typeCompress == zip ||
		       typeCompress == gzip ||
		       typeCompress == lzma ||
		       typeCompress == zstd);
	}
	void setError(const char *errorString) {
		if(errorString && *errorString) {
			this->errorString = errorString;
			this->hasError = true;
		}
	}
	void setError(string errorString) {
		setError(errorString.c_str());
	}
	bool isOk() {
		return(!this->hasError);
	}
	bool isError() {
		return(this->hasError);
	}
	void clearError() {
		errorString = "";
		this->hasError = false;
	}
	string getErrorString() {
		return(errorString);
	}
	void setTypeCompress(eTypeCompress typeCompress) {
		this->typeCompress = typeCompress;
	}
	eTypeCompress getTypeCompress() {
		return(typeCompress);
	}
	static eTypeCompress convTypeCompress(const char *typeCompress);
	static const char *convTypeCompress(eTypeCompress typeCompress);
	static string getConfigMenuString();
private:
	void createCompressBuffer();
	void createDecompressBuffer(u_int32_t bufferLen);
	bool compress_ev(char *data, u_int32_t len, u_int32_t decompress_len, bool format_data = false);
private:
	eTypeCompress typeCompress;
	char *compressBuffer;
	u_int32_t compressBufferLength;
	u_int32_t compressBufferBoundLength;
	char *decompressBuffer;
	u_int32_t decompressBufferLength;
	u_int32_t maxDataLength;
	z_stream *zipStream;
	z_stream *zipStreamDecompress;
	#ifdef HAVE_LIBLZMA
	lzma_stream *lzmaStream;
	lzma_stream *lzmaStreamDecompress;
	#endif //HAVE_LIBLZMA
	#ifdef HAVE_LIBZSTD
	ZSTD_CCtx *zstdCtx;
	ZSTD_DCtx *zstdCtxDecompress;
	#endif //HAVE_LIBZSTD
	#ifdef HAVE_LIBLZ4
	LZ4_stream_t *lz4Stream;
	LZ4_streamDecode_t *lz4StreamDecode;
	class SimpleBuffer *lz4DecompressData;
	char *lz4DictBuffer;
	char *lz4DecodeDictBuffer;
	int lz4DecodeDictSize;
	#endif //HAVE_LIBLZ4
	#ifdef HAVE_LIBLZO
	u_char *lzoWrkmem;
	u_char *lzoWrkmemDecompress;
	class SimpleBuffer *lzoDecompressData;
	#endif //HAVE_LIBLZO
	class SimpleBuffer *snappyDecompressData;
	string errorString;
	volatile bool hasError;
	int compressLevel;
	int compressZstdStrategy;
	bool autoPrefixFile;
	bool forceStream;
	bool compressFinished;
	bool decompressFinished;
	bool decompressPrefixChecked;
	u_int64_t processed_len;
	Mgmt_params *sendParameters;
friend class ChunkBuffer;
};

class RecompressStream : public CompressStream {
public:
	RecompressStream(eTypeCompress typeDecompress = compress_na, eTypeCompress typeCompress = compress_na);
	~RecompressStream();
	void setTypeDecompress(eTypeCompress typeDecompress, bool enableForceStream = false);
	void setTypeCompress(eTypeCompress typeCompress);
	void setSendParameters(Mgmt_params *mgmt_params);
	void processData(char *data, u_int32_t len);
	void end();
	bool isError();
protected:
	virtual bool decompress_ev(char *data, u_int32_t len);
private:
	CompressStream *compressStream;
};

class ChunkBuffer_baseIterate {
public:
	virtual void chunkbuffer_iterate_ev(char */*data*/, u_int32_t /*len*/, u_int32_t /*pos*/) {}
};

class ChunkBuffer : public CompressStream_baseEv {
public:
	enum eAddMethod {
		add_na,
		add_fill_fix_len,
		add_simple,
		add_fill_chunks,
		add_compress
	};
	struct sChunkLen {
		sChunkLen() {
			len = 0;
			decompress_len = 0;
		}
		u_int32_t len;
		u_int32_t decompress_len;
	};
	struct sChunk : sChunkLen {
		sChunk() {
			len = 0;
			decompress_len = 0;
			chunk = NULL;
			chunk_capacity = 0;
			from_pool = false;
		}
		void deleteChunk(ChunkBuffer *chunkBuffer) {
			if(chunk) {
				cFixedBufferPool::release(chunk, chunk_capacity, from_pool);
				chunk = NULL;
				from_pool = false;
				__SYNC_SUB(chunkBuffer->chunk_buffer_size, len);
				__SYNC_SUB(ChunkBuffer::chunk_buffers_sumsize, len);
				__SYNC_SUB(ChunkBuffer::chunk_buffers_sumcapacity, chunk_capacity);
			}
		}
		char *chunk;
		u_int32_t chunk_capacity;
		bool from_pool;
	};
	struct sChunkIterateCompleteBufferInfo {
		sChunkIterateCompleteBufferInfo() {
			buffer = NULL;
			init();
		}
		~sChunkIterateCompleteBufferInfo() {
			freeBuffer();
		}
		void freeBuffer() {
			if(buffer && buffer != (char*)&chunkLenBuff) {
				delete [] buffer;
			}
			buffer = NULL;
		}
		void init() {
			freeBuffer();
			bufferLen = 0;
			bufferPos = 0;
			counter = 0;
			allPos = 0;
			chunkPos = 0;
			chunkIndex = 0;
		}
		void addPos(u_int32_t add) {
			allPos += add;
			chunkPos += add;
		}
		char *buffer;
		u_int32_t bufferLen;
		u_int32_t bufferPos;
		u_int32_t counter;
		sChunkLen chunkLen;
		sChunkLen chunkLenBuff;
		u_int64_t allPos;
		u_int32_t chunkPos;
		u_int32_t chunkIndex;
	};
public:
	ChunkBuffer(int time, data_tar_time tar_time, bool need_tar_pos,
		    u_int32_t chunk_fix_len = 0, class Call_abstract *call = NULL, int typeContent = 0, int indexContent = 0,
		    const char *name = NULL);
	virtual ~ChunkBuffer();
	void setTypeCompress(CompressStream::eTypeCompress typeCompress, u_int32_t compressBufferLength, u_int32_t maxDataLength);
	void setCompressLevel(int compressLevel);
	CompressStream::eTypeCompress getTypeCompress();
	int getTime() {
		return(time);
	}
	data_tar_time getTarTime() {
		return(tar_time);
	}
	string getName() {
		return(this->name);
	}
	const char *getName_c_str() {
		return(this->name.c_str());
	}
	string dump();
	void add(char *data, u_int32_t len, bool flush = false, u_int32_t decompress_len = 0, bool directAdd = false);
	bool adoptPoolBuffer(char *buf, u_int32_t datalen, u_int32_t capacity);
	void close();
	bool isClosed() {
		return(ATOMIC_LOAD(closed));
	}
	bool isDecompressError() {
		return(decompressError);
	}
	u_int64_t getLen() {
		return(this->compressStream ? compress_orig_data_len : len);
	}
	u_int64_t getChunkIterateProceedLen() {
		return(this->chunkIterateProceedLen);
	}
	u_int64_t getChunkIterateLenForProceed() {
		u_int64_t curLen = this->compressStream ? compress_orig_data_len : len;
		u_int64_t procLen = this->chunkIterateProceedLen;
		return(curLen > procLen ? curLen - procLen : 0);
	}
	unsigned int getLastAddTime() {
		return(last_add_time);
	}
	void setLastTarTime(unsigned int time) {
		last_tar_time = time;
	}
	unsigned int getLastTarTime() {
		return(last_tar_time);
	}
	void copyLastAddTimeToTar() {
		last_add_time_tar = last_add_time;
	}
	bool isNewLastAddTimeForTar() {
		return(last_add_time >= last_add_time_tar);
	}
	virtual bool compress_ev(char *data, u_int32_t len, u_int32_t decompress_len, bool format_data = false);
	virtual bool decompress_ev(char *data, u_int32_t len);
	void chunkIterate(ChunkBuffer_baseIterate *chunkbufferIterateEv, bool freeChunks = false, bool enableContinue = false, u_int64_t limitLength = 0);
	bool allChunksIsEmpty();
	u_int64_t getChunkIterateSafeLimitLength(u_int64_t limitLength, bool isClosed = false);
	void forceCreateNewEmptyChunk();
	void lock_chunkBuffer() {
		__SYNC_LOCK(this->_sync_chunkBuffer);
	}
	void unlock_chunkBuffer() {
		__SYNC_UNLOCK(this->_sync_chunkBuffer);
	}
	void lock_compress() {
		__SYNC_LOCK(this->_sync_compress);
	}
	void unlock_compress() {
		__SYNC_UNLOCK(this->_sync_compress);
	}
	void addTarPosInCall(u_int64_t pos);
	inline const void *getHotScanAddr() const {
		return((const void*)&this->closed);
	}
	bool isFull() {
		extern int opt_pcap_dump_tar_chunkbuffer_max_kb;
		if(opt_pcap_dump_tar_chunkbuffer_max_kb <= 0 || this->decompressError) {
			return(false);
		}
		u_int64_t maxBytes = (u_int64_t)opt_pcap_dump_tar_chunkbuffer_max_kb * 1024ULL;
		if(this->chunk_buffer_size <= maxBytes) {
			return(false);
		}
		if(this->chunk_fix_len && this->chunk_buffer_size <= this->chunk_fix_len) {
			return(false);
		}
		if(this->compressStream && this->compressStream->isNativeStream()) {
			return(false);
		}
		return(true);
	}
	static u_int64_t getChunkBuffersSumsize() {
		return(chunk_buffers_sumsize);
	}
	static u_int64_t getChunkBuffersSumcapacity() {
		return(chunk_buffers_sumcapacity);
	}
	inline bool get_warning_try_write_to_closed_tar() {
		return(warning_try_write_to_closed_tar);
	}
	inline void set_warning_try_write_to_closed_tar() {
		warning_try_write_to_closed_tar = true;
	}
	void setForceFlush(volatile bool *donePtr) {
		lock_chunkBuffer();
		if(force_flush_done_ptr && force_flush_done_ptr != donePtr) {
			*force_flush_done_ptr = true;
		}
		force_flush_done_ptr = donePtr;
		force_flush = true;
		unlock_chunkBuffer();
	}
	bool isForceFlush() {
		return(force_flush);
	}
	void setForceFlushDone() {
		lock_chunkBuffer();
		if(force_flush_done_ptr) {
			*force_flush_done_ptr = true;
			force_flush_done_ptr = NULL;
		}
		force_flush = false;
		unlock_chunkBuffer();
	}
private:
	void strange_log(const char *error);
private:
	int time;
	data_tar_time tar_time;
	bool need_tar_pos;
	Call_abstract *call;
	int typeContent;
	int indexContent;
	string name;
	string fbasename;
	list<sChunk> chunkBuffer;
	volatile unsigned int chunkBuffer_countItems;
	volatile u_int64_t len;
	u_int32_t chunk_fix_len;
	volatile u_int64_t compress_orig_data_len;
	sChunk *lastChunk;
	CompressStream *compressStream;
	ChunkBuffer_baseIterate *decompress_chunkbufferIterateEv;
	u_int64_t decompress_pos;
	sChunkIterateCompleteBufferInfo chunkIterateCompleteBufferInfo;
	volatile u_int64_t chunkIterateProceedLen;
	volatile bool closed;
	volatile bool decompressError;
	volatile int _sync_chunkBuffer;
	volatile int _sync_compress;
	unsigned int last_add_time;
	unsigned int last_add_time_tar;
	unsigned int last_tar_time;
	volatile u_int64_t chunk_buffer_size;
	u_int64_t created_at;
	bool warning_try_write_to_closed_tar;
	volatile bool force_flush;
	volatile bool *force_flush_done_ptr;
static volatile u_int64_t chunk_buffers_sumsize;
static volatile u_int64_t chunk_buffers_sumcapacity;
};      


#endif
