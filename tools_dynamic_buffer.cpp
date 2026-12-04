#include <syslog.h>

#include "voipmonitor.h"
#include "tools.h"
#include "calltable.h"

#include "tools_dynamic_buffer.h"
#include "manager.h"

#define MIN(x,y) ((x) < (y) ? (x) : (y))


extern int opt_pcap_dump_tar_sip_use_pos;
extern int opt_pcap_dump_tar_rtp_use_pos;
extern int opt_pcap_dump_tar_graph_use_pos;


bool lzo_1_11_compress = true;


CompressStream::CompressStream(eTypeCompress typeCompress, u_int32_t compressBufferLength, u_int32_t maxDataLength) {
	this->typeCompress = typeCompress;
	this->compressBufferLength = compressBufferLength;
	this->compressBufferBoundLength = 0;
	this->compressBuffer = NULL;
	this->decompressBufferLength = compressBufferLength;
	this->decompressBuffer = NULL;
	this->maxDataLength = maxDataLength;
	this->zipStream = NULL;
	this->zipStreamDecompress = NULL;
	#ifdef HAVE_LIBLZMA
	this->lzmaStream = NULL;
	this->lzmaStreamDecompress = NULL;
	#endif //HAVE_LIBLZMA
	#ifdef HAVE_LIBZSTD
	this->zstdCtx = NULL;
	this->zstdCtxDecompress = NULL;
	#endif //HAVE_LIBZSTD
	#ifdef HAVE_LIBLZ4
	this->lz4Stream = NULL;
	this->lz4StreamDecode = NULL;
	this->lz4DecompressData = NULL;
	this->lz4DictBuffer = NULL;
	this->lz4DecodeDictBuffer = NULL;
	this->lz4DecodeDictSize = 0;
	#endif //HAVE_LIBLZ4
	#ifdef HAVE_LIBLZO
	this->lzoWrkmem = NULL;
	this->lzoWrkmemDecompress = NULL;
	this->lzoDecompressData = NULL;
	#endif //HAVE_LIBLZO
	this->snappyDecompressData = NULL;
	this->hasError = false;
	this->compressLevel = INT_MIN;
	this->compressZstdStrategy = INT_MIN;
	this->autoPrefixFile = false;
	this->forceStream = false;
	this->compressFinished = false;
	this->decompressFinished = false;
	this->decompressPrefixChecked = false;
	this->processed_len = 0;
	this->sendParameters = NULL;
}

CompressStream::~CompressStream() {
	this->termCompress();
	this->termDecompress();
}

void CompressStream::setCompressLevel(int compressLevel) {
	this->compressLevel = compressLevel;
}

void CompressStream::setCompressZstdStrategy(int compressZstdStrategy) {
	this->compressZstdStrategy = compressZstdStrategy;
}

void CompressStream::enableAutoPrefixFile() {
	this->autoPrefixFile = true;
}

void CompressStream::enableForceStream() {
	this->forceStream = true;
}

void CompressStream::setSendParameters(Mgmt_params *mgmt_params) {
	this->sendParameters = mgmt_params;
}

void CompressStream::initCompress() {
	switch(this->typeCompress) {
	case compress_na:
		break;
	case zip:
	case gzip:
		if(!this->zipStream) {
			this->zipStream =  new FILE_LINE(40001) z_stream;
			this->zipStream->zalloc = Z_NULL;
			this->zipStream->zfree = Z_NULL;
			this->zipStream->opaque = Z_NULL;
			int zipLevel = this->compressLevel != INT_MIN ? this->compressLevel : Z_DEFAULT_COMPRESSION;
			if((this->typeCompress == zip ?
			     deflateInit(this->zipStream, zipLevel) :
			     deflateInit2(this->zipStream, zipLevel, Z_DEFLATED, MAX_WBITS + 16, 8, Z_DEFAULT_STRATEGY)) == Z_OK) {
				createCompressBuffer();
			} else {
				delete this->zipStream;
				this->zipStream = NULL;
				this->setError("zip initialize failed");
				break;
			}
		}
		break;
	case lzma:
		#ifdef HAVE_LIBLZMA
		if(!this->lzmaStream) {
			this->lzmaStream = new FILE_LINE(40002) lzma_stream;
			memset_heapsafe(this->lzmaStream, 0, sizeof(lzma_stream));
			uint32_t lzmaLevel = this->compressLevel != INT_MIN && this->compressLevel >= 0 ? (uint32_t)this->compressLevel : LZMA_PRESET_DEFAULT;
			int ret = lzma_easy_encoder(this->lzmaStream, lzmaLevel, LZMA_CHECK_CRC64);
			if(ret == LZMA_OK) {
				createCompressBuffer();
			} else {
				lzma_end(this->lzmaStream);
				delete this->lzmaStream;
				this->lzmaStream = NULL;
				char error[1024];
				snprintf(error, sizeof(error), "lzma_easy_encoder error: %d", (int) ret);
				this->setError(error);
				break;
			}
		}
		#else
		this->setError("lzma compress not supported");
		#endif
		break;
	case zstd:
		#ifdef HAVE_LIBZSTD
		if(!this->zstdCtx) {
			this->zstdCtx = ZSTD_createCCtx();
			if(this->zstdCtx) {
				int zstdLevel = this->compressLevel != INT_MIN ? this->compressLevel : ZSTD_CLEVEL_DEFAULT;
				int zstdStrategy = this->compressZstdStrategy != INT_MIN ? this->compressZstdStrategy : 0;
				size_t rslt;
				rslt = ZSTD_CCtx_setParameter(this->zstdCtx, ZSTD_c_strategy, zstdStrategy);
				if(ZSTD_isError(rslt)) {
					syslog(LOG_NOTICE, "bad zstd strategy %i", zstdStrategy);
				}
				rslt = ZSTD_CCtx_setParameter(this->zstdCtx, ZSTD_c_compressionLevel, zstdLevel);
				if(ZSTD_isError(rslt)) {
					syslog(LOG_NOTICE, "bad zstd level %i", zstdLevel);
				}
				createCompressBuffer();
			} else {
				this->setError("zstd initialize failed");
			}
		}
		#endif
		break;
	case snappy:
		if(!this->compressBuffer) {
			createCompressBuffer();
		}
		break;
	case lzo:
		#ifdef HAVE_LIBLZO
		if(!this->lzoWrkmem) {
			this->lzoWrkmem = new FILE_LINE(40003) u_char[lzo_1_11_compress ? LZO1X_1_11_MEM_COMPRESS : LZO1X_1_MEM_COMPRESS];
			createCompressBuffer();
		}
		#endif //HAVE_LIBLZO
		break;
	case lz4:
		if(!this->compressBuffer) {
			createCompressBuffer();
		}
		break;
	case lz4_stream:
		#ifdef HAVE_LIBLZ4
		if(!this->lz4Stream) {
			this->lz4Stream = LZ4_createStream();
			if(!this->lz4Stream) {
				this->setError("lz4 initialize failed");
				break;
			}
			if(!this->lz4DictBuffer) {
				this->lz4DictBuffer = new FILE_LINE(40010) char[65536];
			}
			createCompressBuffer();
		}
		#endif //HAVE_LIBLZ4
		break;
	case compress_auto:
		break;
	}
}

void CompressStream::initDecompress(u_int32_t dataLen) {
	switch(this->typeCompress) {
	case compress_na:
		break;
	case zip:
	case gzip:
		if(!this->zipStreamDecompress) {
			this->zipStreamDecompress =  new FILE_LINE(40004) z_stream;
			this->zipStreamDecompress->zalloc = Z_NULL;
			this->zipStreamDecompress->zfree = Z_NULL;
			this->zipStreamDecompress->opaque = Z_NULL;
			this->zipStreamDecompress->avail_in = 0;
			this->zipStreamDecompress->next_in = Z_NULL;
			if((this->typeCompress == zip ?
			     inflateInit(this->zipStreamDecompress) :
			     inflateInit2(this->zipStreamDecompress, MAX_WBITS + 16)) == Z_OK) {
				createDecompressBuffer(this->decompressBufferLength);
			} else {
				delete this->zipStreamDecompress;
				this->zipStreamDecompress = NULL;
				this->setError("unzip initialize failed");
			}
		}
		break;
	case lzma:
		#ifdef HAVE_LIBLZMA
		if(!this->lzmaStreamDecompress) {
			this->lzmaStreamDecompress = new FILE_LINE(40005) lzma_stream;
			memset_heapsafe(this->lzmaStreamDecompress, 0, sizeof(lzma_stream));
			int ret = lzma_stream_decoder(this->lzmaStreamDecompress, UINT64_MAX, LZMA_CONCATENATED);
			if(ret == LZMA_OK) {
				createDecompressBuffer(this->decompressBufferLength);
			} else {
				lzma_end(this->lzmaStreamDecompress);
				delete this->lzmaStreamDecompress;
				this->lzmaStreamDecompress = NULL;
				char error[1024];
				snprintf(error, sizeof(error), "lzma_stream_decoder error: %d", (int) ret);
				this->setError(error);
			}
		}
		#else
		this->setError("lzma decompress not supported");
		#endif
		break;
	case zstd:
		#ifdef HAVE_LIBZSTD
		if(!this->zstdCtxDecompress) {
			this->zstdCtxDecompress = ZSTD_createDCtx();
			if(this->zstdCtxDecompress) {
				createDecompressBuffer(this->decompressBufferLength);
			} else {
				this->setError("zstd initialize failed");
			}
		}
		#endif
		break;
	case snappy:
		if(!this->snappyDecompressData && this->forceStream) {
			this->snappyDecompressData = new FILE_LINE(40006) SimpleBuffer();
		}
		createDecompressBuffer(dataLen);
		break;
	case lzo:
		#ifdef HAVE_LIBLZO
		if(!this->lzoWrkmemDecompress) {
			this->lzoWrkmemDecompress = new FILE_LINE(40007) u_char[LZO1X_1_MEM_COMPRESS];
		}
		if(!this->lzoDecompressData && this->forceStream) {
			this->lzoDecompressData = new FILE_LINE(40008) SimpleBuffer();
		}
		createDecompressBuffer(dataLen);
		#endif //HAVE_LIBLZO
		break;
	case lz4:
		#ifdef HAVE_LIBLZ4
		if(!this->lz4DecompressData && this->forceStream) {
			this->lz4DecompressData = new FILE_LINE(0) SimpleBuffer();
		}
		createDecompressBuffer(dataLen);
		#endif //HAVE_LIBLZ4
		break;
	case lz4_stream:
		#ifdef HAVE_LIBLZ4
		if(!this->lz4StreamDecode) {
			this->lz4StreamDecode = LZ4_createStreamDecode();
			if(!this->lz4StreamDecode) {
				this->setError("lz4 decompress initialize failed");
				break;
			}
			if(!this->lz4DecodeDictBuffer) {
				this->lz4DecodeDictBuffer = new FILE_LINE(40012) char[65536];
				this->lz4DecodeDictSize = 0;
			}
		}
		createDecompressBuffer(dataLen);
		#endif //HAVE_LIBLZ4
		break;
	case compress_auto:
		break;
	}
}

void CompressStream::termCompress() {
	if(this->zipStream) {
		deflateEnd(this->zipStream);
		delete this->zipStream;
		this->zipStream = NULL;
	}
	#ifdef HAVE_LIBLZMA
	if(this->lzmaStream) {
		lzma_end(this->lzmaStream);
		delete this->lzmaStream;
		this->lzmaStream = NULL;
	}
	#endif //ifdef HAVE_LIBLZMA
	#ifdef HAVE_LIBZSTD
	if(this->zstdCtx) {
		ZSTD_freeCCtx(this->zstdCtx);
		this->zstdCtx = NULL;
	}
	#endif //ifdef HAVE_LIBZSTD
	#ifdef HAVE_LIBLZO
	if(this->lzoWrkmem) {
		delete [] this->lzoWrkmem;
		this->lzoWrkmem = NULL;
	}
	#endif //HAVE_LIBLZO
	#ifdef HAVE_LIBLZ4
	if(this->lz4Stream) {
		LZ4_freeStream(this->lz4Stream);
		this->lz4Stream = NULL;
	}
	if(this->lz4DictBuffer) {
		delete [] this->lz4DictBuffer;
		this->lz4DictBuffer = NULL;
	}
	#endif //ifdef HAVE_LIBLZ4
	if(this->compressBuffer) {
		delete [] this->compressBuffer;
		this->compressBuffer = NULL;
	}
	this->compressFinished = false;
}

void CompressStream::termDecompress() {
	if(this->zipStreamDecompress) {
		inflateEnd(this->zipStreamDecompress);
		delete this->zipStreamDecompress;
		this->zipStreamDecompress = NULL;
	}
	#ifdef HAVE_LIBLZMA
	if(this->lzmaStreamDecompress) {
		lzma_end(this->lzmaStreamDecompress);
		delete this->lzmaStreamDecompress;
		this->lzmaStreamDecompress = NULL;
	}
	#endif //ifdef HAVE_LIBLZMA
	#ifdef HAVE_LIBZSTD
	if(this->zstdCtxDecompress) {
		ZSTD_freeDCtx(this->zstdCtxDecompress);
		this->zstdCtxDecompress = NULL;
	}
	#endif //ifdef HAVE_LIBZSTD
	if(this->snappyDecompressData) {
		delete this->snappyDecompressData;
		this->snappyDecompressData = NULL;
	}
	#ifdef HAVE_LIBLZO
	if(this->lzoDecompressData) {
		delete this->lzoDecompressData;
		this->lzoDecompressData = NULL;
	}
	if(this->lzoWrkmemDecompress) {
		delete [] this->lzoWrkmemDecompress;
		this->lzoWrkmemDecompress = NULL;
	}
	#endif //HAVE_LIBLZO
	#ifdef HAVE_LIBLZ4
	if(this->lz4DecompressData) {
		delete this->lz4DecompressData;
		this->lz4DecompressData = NULL;
	}
	if(this->lz4StreamDecode) {
		LZ4_freeStreamDecode(this->lz4StreamDecode);
		this->lz4StreamDecode = NULL;
	}
	if(this->lz4DecodeDictBuffer) {
		delete [] this->lz4DecodeDictBuffer;
		this->lz4DecodeDictBuffer = NULL;
		this->lz4DecodeDictSize = 0;
	}
	#endif //HAVE_LIBLZ4
	if(this->decompressBuffer) {
		delete [] this->decompressBuffer;
		this->decompressBuffer = NULL;
	}
	this->decompressFinished = false;
	this->decompressPrefixChecked = false;
}

bool CompressStream::compress(char *data, u_int32_t len, bool flush, CompressStream_baseEv *baseEv) {
	if(this->isError()) {
		return(false);
	}
	if(!len && flush && this->compressFinished) {
		return(true);
	}
	if(!(len || (flush && this->processed_len))) {
		return(true);
	}
	switch(this->typeCompress) {
	case compress_na:
		if(len) {
			if(!baseEv->compress_ev(data, len, len)) {
				this->setError("compress_ev failed");
				return(false);
			}
			this->processed_len += len;
		}
		break;
	case zip: 
	case gzip: {
		if(!this->zipStream) {
			this->initCompress();
			if(this->isError()) {
				return(false);
			}
		}
		this->zipStream->avail_in = len;
		this->zipStream->next_in = (unsigned char*)data;
		int deflateRslt = Z_OK;
		do {
			this->zipStream->avail_out = this->compressBufferLength;
			this->zipStream->next_out = (unsigned char*)this->compressBuffer;
			deflateRslt = deflate(this->zipStream, flush ? Z_FINISH : Z_NO_FLUSH);
			if(deflateRslt == Z_OK || deflateRslt == Z_STREAM_END) {
				u_int32_t have = this->compressBufferLength - this->zipStream->avail_out;
				if(have > 0) {
					if(!baseEv->compress_ev(this->compressBuffer, have, 0)) {
						this->setError("zip compress_ev failed");
						return(false);
					}
				}
			} else {
				this->setError(string("zip compress failed") + 
					       (this->zipStream->msg ?
						 string(" ") + this->zipStream->msg :
						 ""));
				return(false);
			}
		} while(deflateRslt == Z_OK && (this->zipStream->avail_out == 0 || flush));
		this->processed_len += len;
		if(flush) {
			this->compressFinished = true;
		}
		}
		break;
	case lzma:
		#ifdef HAVE_LIBLZMA
		if(!this->lzmaStream) {
			this->initCompress();
			if(this->isError()) {
				return(false);
			}
		}
		this->lzmaStream->avail_in = len;
		this->lzmaStream->next_in = (unsigned char*)data;
		{
		int rslt = LZMA_OK;
		do {
			this->lzmaStream->avail_out = this->compressBufferLength;
			this->lzmaStream->next_out = (unsigned char*)this->compressBuffer;
			rslt = lzma_code(this->lzmaStream, flush ? LZMA_FINISH : LZMA_RUN);
			if(rslt == LZMA_OK || rslt == LZMA_STREAM_END) {
				u_int32_t have = this->compressBufferLength - this->lzmaStream->avail_out;
				if(have > 0) {
					if(!baseEv->compress_ev(this->compressBuffer, have, 0)) {
						this->setError("lzma compress_ev failed");
						return(false);
					}
				}
			} else {
				this->setError("lzma compress failed");
				return(false);
			}
		} while(rslt == LZMA_OK && (this->lzmaStream->avail_out == 0 || flush));
		}
		this->processed_len += len;
		if(flush) {
			this->compressFinished = true;
		}
		#else
		this->setError("lzma compress not supported");
		return(false);
		#endif
		break;
	case zstd:
		#ifdef HAVE_LIBZSTD
		if(!this->zstdCtx) {
			this->initCompress();
			if(this->isError()) {
				return(false);
			}
		}
		{
		ZSTD_inBuffer inBuffer = { data, len, 0 };
		size_t remaining = 0;
		do {
			ZSTD_outBuffer outBuffer = { this->compressBuffer, (size_t)this->compressBufferLength, 0 };
			remaining = ZSTD_compressStream2(zstdCtx, &outBuffer , &inBuffer, flush ? ZSTD_e_end : ZSTD_e_continue);
			if(!ZSTD_isError(remaining)) {
				if(outBuffer.pos > 0) {
					if(!baseEv->compress_ev(this->compressBuffer, outBuffer.pos, 0)) {
						this->setError("zstd compress_ev failed");
						return(false);
					}
				}
			} else {
				this->setError("zstd compress failed");
				return(false);
			}
		} while(flush ? remaining : inBuffer.pos < inBuffer.size);
		}
		this->processed_len += len;
		if(flush) {
			this->compressFinished = true;
		}
		#endif
		break;
	case snappy: {
		if(!this->compressBuffer) {
			this->initCompress();
			if(this->isError()) {
				return(false);
			}
		}
		size_t chunk_offset = 0;
		while(chunk_offset < len) {
			size_t chunk_len = min((size_t)this->compressBufferLength, (size_t)(len - chunk_offset));
			size_t compressLength = this->compressBufferBoundLength;
			snappy_status snappyRslt = snappy_compress(data + chunk_offset, chunk_len, this->compressBuffer, &compressLength);
			switch(snappyRslt) {
			case SNAPPY_OK:
				if(!this->processed_len && this->autoPrefixFile) {
					if(!baseEv->compress_ev((char*)"SNA", 3, 0, true)) {
						this->setError("snappy compress_ev failed");
						return(false);
					}
				}
				if(this->forceStream) {
					sChunkSizeInfo sizeInfo;
					sizeInfo.compress_size = compressLength;
					sizeInfo.size = chunk_len;
					if(!baseEv->compress_ev((char*)&sizeInfo, sizeof(sizeInfo), 0, true)) {
						this->setError("snappy compress_ev failed");
						return(false);
					}
				}
				if(baseEv->compress_ev(this->compressBuffer, compressLength, chunk_len)) {
					this->processed_len += chunk_len;
				} else {
					this->setError("snappy compress_ev failed");
					return(false);
				}
				break;
			case SNAPPY_INVALID_INPUT:
				this->setError("snappy compress failed - invalid input");
				return(false);
			case SNAPPY_BUFFER_TOO_SMALL:
				this->setError("snappy compress failed - buffer is too small");
				return(false);
			default:
				this->setError("snappy compress failed -  unknown error");
				return(false);
			}
			chunk_offset += chunk_len;
		}
		}
		break;
	case lzo: {
		#ifdef HAVE_LIBLZO
		if(!this->compressBuffer) {
			this->initCompress();
			if(this->isError()) {
				return(false);
			}
		}
		size_t chunk_offset = 0;
		while(chunk_offset < len) {
			size_t chunk_len = min((size_t)this->compressBufferLength, (size_t)(len - chunk_offset));
			lzo_uint compressLength = this->compressBufferBoundLength;
			int lzoRslt = lzo_1_11_compress ?
				       lzo1x_1_11_compress((const u_char*)data + chunk_offset, chunk_len, (u_char*)this->compressBuffer, &compressLength, this->lzoWrkmem) :
				       lzo1x_1_compress((const u_char*)data + chunk_offset, chunk_len, (u_char*)this->compressBuffer, &compressLength, this->lzoWrkmem);
			if(lzoRslt == LZO_E_OK) {
				extern unsigned int HeapSafeCheck;
				if(!this->processed_len && this->autoPrefixFile) {
					if(!baseEv->compress_ev(HeapSafeCheck & _HeapSafeErrorBeginEnd ? 
								 (char*)SimpleBuffer((char*)"LZO", 3).data() : 
								 (char*)"LZO", 
								3, 0, true)) {
						this->setError("lzo compress_ev failed");
						return(false);
					}
				}
				if(this->forceStream) {
					sChunkSizeInfo sizeInfo;
					sizeInfo.compress_size = compressLength;
					sizeInfo.size = chunk_len;
					if(!baseEv->compress_ev(HeapSafeCheck & _HeapSafeErrorBeginEnd ? 
								 (char*)SimpleBuffer(&sizeInfo, sizeof(sizeInfo)).data() :
								 (char*)&sizeInfo, 
								sizeof(sizeInfo), 0, true)) {
						this->setError("lzo compress_ev failed");
						return(false);
					}
				}
				if(baseEv->compress_ev(this->compressBuffer, compressLength, chunk_len)) {
					this->processed_len += chunk_len;
				} else {
					this->setError("lzo compress_ev failed");
					return(false);
				}
			} else {
				this->setError("lzo compress failed");
				return(false);
			}
			chunk_offset += chunk_len;
		}
		#endif //HAVE_LIBLZO
		}
		break;
	case lz4: {
		#ifdef HAVE_LIBLZ4
		if(!this->compressBuffer) {
			this->initCompress();
			if(this->isError()) {
				return(false);
			}
		}
		size_t chunk_offset = 0;
		while(chunk_offset < len) {
			size_t chunk_len = min((size_t)this->compressBufferLength, (size_t)(len - chunk_offset));
			int compressLength = this->compressBufferBoundLength;
			compressLength = LZ4_compress_default(data + chunk_offset, this->compressBuffer, chunk_len, compressLength);
			if(compressLength > 0) {
				extern unsigned int HeapSafeCheck;
				if(!this->processed_len && this->autoPrefixFile) {
					if(!baseEv->compress_ev(HeapSafeCheck & _HeapSafeErrorBeginEnd ? 
								 (char*)SimpleBuffer((char*)"LZ4", 3).data() : 
								 (char*)"LZ4", 
								3, 0, true)) {
						this->setError("lz4 compress_ev failed");
						return(false);
					}
				}
				if(this->forceStream) {
					sChunkSizeInfo sizeInfo;
					sizeInfo.compress_size = compressLength;
					sizeInfo.size = chunk_len;
					if(!baseEv->compress_ev(HeapSafeCheck & _HeapSafeErrorBeginEnd ? 
								 (char*)SimpleBuffer(&sizeInfo, sizeof(sizeInfo)).data() :
								 (char*)&sizeInfo, 
								sizeof(sizeInfo), 0, true)) {
						this->setError("lz4 compress_ev failed");
						return(false);
					}
				}
				if(baseEv->compress_ev(this->compressBuffer, compressLength, chunk_len)) {
					this->processed_len += chunk_len;
				} else {
					this->setError("lz4 compress_ev failed");
					return(false);
				}
			} else {
				this->setError("lz4 compress failed");
				return(false);
			}
			chunk_offset += chunk_len;
		}
		#endif //HAVE_LIBLZ4
		}
		break;
	case lz4_stream: {
		#ifdef HAVE_LIBLZ4
		if(!this->lz4Stream) {
			this->initCompress();
			if(this->isError()) {
				return(false);
			}
		}
		u_int32_t pos = 0;
		while(pos < len) {
			u_int32_t inputLen = min(this->compressBufferLength, len - pos);
			int have = LZ4_compress_fast_continue(this->lz4Stream, data + pos, this->compressBuffer, (int)inputLen, (int)this->compressBufferBoundLength, 1);
			if(have > 0) {
				LZ4_saveDict(this->lz4Stream, this->lz4DictBuffer, 65536);
				if(!baseEv->compress_ev(this->compressBuffer, (u_int32_t)have, inputLen)) {
					this->setError("lz4 compress_ev failed");
					return(false);
				}
			} else {
				this->setError("lz4 compress failed");
				return(false);
			}
			pos += inputLen;
			this->processed_len += inputLen;
		}
		#endif //HAVE_LIBLZ4
		}
		break;
	case compress_auto:
		break;
	}
	return(true);
}

bool CompressStream::decompress(char *data, u_int32_t len, u_int32_t decompress_len, bool flush, CompressStream_baseEv *baseEv,
				u_int32_t *use_len, u_int32_t *decompress_len_out) {
	if(sverb.chunk_buffer > 2) {
		cout << "decompress data " << len << " " << decompress_len << endl;
		for(u_int32_t i = 0; i < min(len, (u_int32_t)max(sverb.chunk_buffer, 200)); i++) {
			cout << (int)(unsigned char)data[i] << ",";
		}
		cout << endl;
	}
	if(this->isError()) {
		return(false);
	}
	if(!len && flush && this->decompressFinished) {
		if(use_len) {
			*use_len = 0;
		}
		if(decompress_len_out) {
			*decompress_len_out = 0;
		}
		return(true);
	}
	u_int32_t orig_len = len;
	if(len && this->typeCompress == compress_auto && this->autoPrefixFile) {
		if(len >= 4 && !memcmp(data, "\x28\xb5\x2f\xfd", 4)) {
			this->typeCompress = zstd;
		} else if(len >= 3 && !memcmp(data, "SNA", 3)) {
			this->typeCompress = snappy;
			data += 3;
			len -= 3;
			this->decompressPrefixChecked = true;
		} else if(len >= 3 && !memcmp(data, "LZO", 3)) {
			this->typeCompress = lzo;
			data += 3;
			len -= 3;
			this->decompressPrefixChecked = true;
		} else if(len >= 3 && !memcmp(data, "LZ4", 3)) {
			this->typeCompress = lz4;
			data += 3;
			len -= 3;
			this->decompressPrefixChecked = true;
		} else {
			this->typeCompress = compress_na;
		}
	}
	if(!len) {
		bool needEmptyFlush = flush && (
			#ifdef HAVE_LIBLZMA
			(this->typeCompress == lzma && this->lzmaStreamDecompress) ||
			#endif
			(this->forceStream && (this->typeCompress == snappy || this->typeCompress == lzo || this->typeCompress == lz4))
		);
		if(!needEmptyFlush) {
			if(use_len) {
				*use_len = orig_len;
			}
			if(decompress_len_out) {
				*decompress_len_out = 0;
			}
			return(true);
		}
	}
	u_int32_t have_sum = 0;
	switch(this->typeCompress) {
	case compress_na:
		if(!baseEv->decompress_ev(data, len)) {
			this->setError("decompress_ev failed");
			return(false);
		}
		have_sum = len;
		if(use_len) {
			*use_len = orig_len;
		}
		if(decompress_len_out) {
			*decompress_len_out = have_sum;
		}
		break;
	case zip:
	case gzip:
		if(!this->zipStreamDecompress) {
			this->initDecompress(0);
			if(this->isError()) {
				return(false);
			}
		}
		this->zipStreamDecompress->avail_in = len;
		this->zipStreamDecompress->next_in = (unsigned char*)data;
		do {
			this->zipStreamDecompress->avail_out = this->decompressBufferLength;
			this->zipStreamDecompress->next_out = (unsigned char*)this->decompressBuffer;
			int inflateRslt = inflate(this->zipStreamDecompress, Z_NO_FLUSH);
			if(inflateRslt == Z_OK || inflateRslt == Z_STREAM_END || inflateRslt == Z_BUF_ERROR) {
				u_int32_t have = this->decompressBufferLength - this->zipStreamDecompress->avail_out;
				have_sum += have;
				if(have > 0) {
					if(!baseEv->decompress_ev(this->decompressBuffer, have)) {
						this->setError("zip decompress_ev failed");
						return(false);
					}
				}
			} else {
				this->setError(string("zip decompress failed") + 
					       (this->zipStreamDecompress->msg ?
						 string(" ") + this->zipStreamDecompress->msg :
						 ""));
				return(false);
			}
		} while(this->zipStreamDecompress->avail_out == 0);
		if(use_len) {
			*use_len = len - this->zipStreamDecompress->avail_in;
		}
		if(decompress_len_out) {
			*decompress_len_out = have_sum;
		}
		break;
	case lzma:
		#ifdef HAVE_LIBLZMA
		if(!this->lzmaStreamDecompress) {
			this->initDecompress(0);
			if(this->isError()) {
				return(false);
			}
		}
		this->lzmaStreamDecompress->avail_in = len;
		this->lzmaStreamDecompress->next_in = (unsigned char*)data;
		{
		int rslt = LZMA_OK;
		do {
			this->lzmaStreamDecompress->avail_out = this->decompressBufferLength;
			this->lzmaStreamDecompress->next_out = (unsigned char*)this->decompressBuffer;
			rslt = lzma_code(this->lzmaStreamDecompress, flush ? LZMA_FINISH : LZMA_RUN);
			if(rslt == LZMA_OK || rslt == LZMA_STREAM_END) {
				u_int32_t have = this->decompressBufferLength - this->lzmaStreamDecompress->avail_out;
				have_sum += have;
				if(have > 0) {
					if(!baseEv->decompress_ev(this->decompressBuffer, have)) {
						this->setError("lzma decompress_ev failed");
						return(false);
					}
				}
			} else {
				this->setError("lzma decompress failed");
				return(false);
			}
		} while(rslt == LZMA_OK && (this->lzmaStreamDecompress->avail_out == 0 || flush));
		if(flush && rslt == LZMA_STREAM_END) {
			this->decompressFinished = true;
		}
		}
		if(use_len) {
			*use_len = len - this->lzmaStreamDecompress->avail_in;
		}
		if(decompress_len_out) {
			*decompress_len_out = have_sum;
		}
		#else
		this->setError("lzma decompress not supported");
		return(false);
		#endif
		break;
	case zstd:
		#ifdef HAVE_LIBZSTD
		if(!this->zstdCtxDecompress) {
			this->initDecompress(0);
			if(this->isError()) {
				return(false);
			}
		}
		{
		ZSTD_inBuffer inBuffer = { data, len, 0 };
		size_t rslt = 0;
		ZSTD_outBuffer outBuffer = { this->decompressBuffer, this->decompressBufferLength, 0 };
		do {
			outBuffer.dst = this->decompressBuffer;
			outBuffer.size = this->decompressBufferLength;
			outBuffer.pos = 0;
			rslt = ZSTD_decompressStream(zstdCtxDecompress, &outBuffer , &inBuffer);
			if(!ZSTD_isError(rslt)) {
				if(outBuffer.pos > 0) {
					have_sum += outBuffer.pos;
					if(!baseEv->decompress_ev(this->decompressBuffer, outBuffer.pos)) {
						this->setError("zstd decompress_ev failed");
						return(false);
					}
				}
			} else {
				this->setError(string("zstd decompress failed - ") + ZSTD_getErrorName(rslt));
				return(false);
			}
		} while(inBuffer.pos < inBuffer.size || (outBuffer.pos == outBuffer.size && rslt > 0));
		}
		if(use_len) {
			*use_len = orig_len;
		}
		if(decompress_len_out) {
			*decompress_len_out = have_sum;
		}
		#endif
		break;
	case snappy: {
		if(this->forceStream) {
			this->initDecompress(0);
			if(this->isError()) {
				return(false);
			}
			if(len) {
				this->snappyDecompressData->add(data, len);
			}
			if(!this->decompressPrefixChecked && this->snappyDecompressData->size() >= 3) {
				this->decompressPrefixChecked = true;
				if(!memcmp(this->snappyDecompressData->data(), "SNA", 3)) {
					this->snappyDecompressData->removeDataFromLeft(3);
				}
			}
		} else {
			this->initDecompress(decompress_len);
			if(this->isError()) {
				return(false);
			}
		}
		while(!this->forceStream ||
		      (this->snappyDecompressData->size() >= sizeof(sChunkSizeInfo) &&
		       ((sChunkSizeInfo*)this->snappyDecompressData->data())->compress_size <= this->snappyDecompressData->size() - sizeof(sChunkSizeInfo))) {
			u_int32_t expectedSize = this->forceStream ?
						  ((sChunkSizeInfo*)this->snappyDecompressData->data())->size :
						  decompress_len;
			u_int32_t compressedSize = this->forceStream ?
						    ((sChunkSizeInfo*)this->snappyDecompressData->data())->compress_size :
						    len;
			if(!compressedSize || !expectedSize || (this->forceStream && expectedSize > 256u * 1024u * 1024u)) {
				this->setError("snappy decompress failed - invalid chunk header");
				return(false);
			}
			if(this->forceStream) {
				this->initDecompress(expectedSize);
				if(this->isError()) {
					return(false);
				}
			}
			if(!this->decompressBuffer) {
				this->setError("snappy decompress failed - null buffer");
				return(false);
			}
			size_t decompressLength = expectedSize;
			snappy_status snappyRslt = snappy_uncompress(this->forceStream ?
								      (const char*)(this->snappyDecompressData->data() + sizeof(sChunkSizeInfo)) :
								      data, 
								     compressedSize,
								     this->decompressBuffer, 
								     &decompressLength);
			if(snappyRslt == SNAPPY_OK && 
			   decompressLength == expectedSize) {
				have_sum += decompressLength;
				if(!baseEv->decompress_ev(this->decompressBuffer, decompressLength)) {
					this->setError("snappy decompress_ev failed");
					return(false);
				}
			} else {
				switch(snappyRslt) {
				case SNAPPY_INVALID_INPUT:
					this->setError("snappy decompress failed - invalid input");
					return(false);
				case SNAPPY_BUFFER_TOO_SMALL:
					this->setError("snappy decompress failed - buffer is too small");
					return(false);
				default:
					this->setError("snappy decompress failed - unknown error");
					return(false);
				}
			}
			if(this->snappyDecompressData) {
				this->snappyDecompressData->removeDataFromLeft(sizeof(sChunkSizeInfo) + compressedSize);
			} else {
				break;
			}
		}
		if(use_len) {
			*use_len = orig_len;
		}
		if(decompress_len_out) {
			*decompress_len_out = have_sum;
		}
		}
		break;
	case lzo: {
		#ifdef HAVE_LIBLZO
		if(this->forceStream) {
			this->initDecompress(0);
			if(this->isError()) {
				return(false);
			}
			if(len) {
				this->lzoDecompressData->add(data, len);
			}
			if(!this->decompressPrefixChecked && this->lzoDecompressData->size() >= 3) {
				this->decompressPrefixChecked = true;
				if(!memcmp(this->lzoDecompressData->data(), "LZO", 3)) {
					this->lzoDecompressData->removeDataFromLeft(3);
				}
			}
		} else {
			this->initDecompress(decompress_len);
			if(this->isError()) {
				return(false);
			}
		}
		while(!this->forceStream ||
		      (this->lzoDecompressData->size() >= sizeof(sChunkSizeInfo) &&
		       ((sChunkSizeInfo*)this->lzoDecompressData->data())->compress_size <= this->lzoDecompressData->size() - sizeof(sChunkSizeInfo))) {
			u_int32_t expectedSize = this->forceStream ?
						  ((sChunkSizeInfo*)this->lzoDecompressData->data())->size :
						  decompress_len;
			u_int32_t compressedSize = this->forceStream ?
						    ((sChunkSizeInfo*)this->lzoDecompressData->data())->compress_size :
						    len;
			if(!compressedSize || !expectedSize || (this->forceStream && expectedSize > 256u * 1024u * 1024u)) {
				this->setError("lzo decompress failed - invalid chunk header");
				return(false);
			}
			if(this->forceStream) {
				this->initDecompress(expectedSize);
				if(this->isError()) {
					return(false);
				}
			}
			if(!this->decompressBuffer) {
				this->setError("lzo decompress failed - null buffer");
				return(false);
			}
			lzo_uint decompressLength = expectedSize;
			int lzoRslt = lzo1x_decompress_safe(this->forceStream ?
							     this->lzoDecompressData->data() + sizeof(sChunkSizeInfo) :
							     (u_char*)data, 
							    compressedSize,
							    (u_char*)this->decompressBuffer, 
							    &decompressLength, 
							    this->lzoWrkmemDecompress);
			if(lzoRslt == LZO_E_OK && 
			   decompressLength == expectedSize) {
				have_sum += decompressLength;
				if(!baseEv->decompress_ev(this->decompressBuffer, decompressLength)) {
					this->setError("lzo decompress_ev failed");
					return(false);
				}
			} else {
				this->setError("lzo decompress failed");
				return(false);
			}
			if(this->lzoDecompressData) {
				this->lzoDecompressData->removeDataFromLeft(sizeof(sChunkSizeInfo) + compressedSize);
			} else {
				break;
			}
		}
		if(use_len) {
			*use_len = orig_len;
		}
		if(decompress_len_out) {
			*decompress_len_out = have_sum;
		}
		#endif //HAVE_LIBLZO
		}
		break;
	case lz4:
		#ifdef HAVE_LIBLZ4
		if(this->forceStream) {
			this->initDecompress(0);
			if(this->isError()) {
				return(false);
			}
			if(len) {
				this->lz4DecompressData->add(data, len);
			}
			if(!this->decompressPrefixChecked && this->lz4DecompressData->size() >= 3) {
				this->decompressPrefixChecked = true;
				if(!memcmp(this->lz4DecompressData->data(), "LZ4", 3)) {
					this->lz4DecompressData->removeDataFromLeft(3);
				}
			}
		} else {
			this->initDecompress(decompress_len);
			if(this->isError()) {
				return(false);
			}
		}
		while(!this->forceStream ||
		      (this->lz4DecompressData->size() >= sizeof(sChunkSizeInfo) &&
		       ((sChunkSizeInfo*)this->lz4DecompressData->data())->compress_size <= this->lz4DecompressData->size() - sizeof(sChunkSizeInfo))) {
			u_int32_t expectedSize = this->forceStream ?
						  ((sChunkSizeInfo*)this->lz4DecompressData->data())->size :
						  decompress_len;
			u_int32_t compressedSize = this->forceStream ?
						    ((sChunkSizeInfo*)this->lz4DecompressData->data())->compress_size :
						    len;
			if(!compressedSize || !expectedSize ||
			   compressedSize > (u_int32_t)INT_MAX || expectedSize > (u_int32_t)INT_MAX ||
			   (this->forceStream && expectedSize > 256u * 1024u * 1024u)) {
				this->setError("lz4 decompress failed - invalid chunk header");
				return(false);
			}
			if(this->forceStream) {
				this->initDecompress(expectedSize);
				if(this->isError()) {
					return(false);
				}
			}
			if(!this->decompressBuffer) {
				this->setError("lz4 decompress failed - null buffer");
				return(false);
			}
			int decompress_rslt = LZ4_decompress_safe(this->forceStream ?
								   (const char*)(this->lz4DecompressData->data() + sizeof(sChunkSizeInfo)) :
								   data, 
								  this->decompressBuffer, 
								  (int)compressedSize,
								  (int)expectedSize);
			if(decompress_rslt >= 0 && (u_int32_t)decompress_rslt == expectedSize) {
				have_sum += expectedSize;
				if(!baseEv->decompress_ev(this->decompressBuffer, expectedSize)) {
					this->setError("lz4 decompress_ev failed");
					return(false);
				}
			} else {
				this->setError("lz4 decompress failed");
				return(false);
			}
			if(this->lz4DecompressData) {
				this->lz4DecompressData->removeDataFromLeft(sizeof(sChunkSizeInfo) + compressedSize);
			} else {
				break;
			}
		}
		if(use_len) {
			*use_len = orig_len;
		}
		if(decompress_len_out) {
			*decompress_len_out = have_sum;
		}
		#endif //HAVE_LIBLZ4
		break;
	case lz4_stream:
		#ifdef HAVE_LIBLZ4
		if(!decompress_len || len > (u_int32_t)INT_MAX || decompress_len > (u_int32_t)INT_MAX) {
			this->setError("lz4 decompress failed - invalid length");
			return(false);
		}
		if(!this->lz4StreamDecode) {
			this->initDecompress(decompress_len);
			if(this->isError()) {
				return(false);
			}
		} else {
			this->createDecompressBuffer(decompress_len);
		}
		if(!this->decompressBuffer) {
			this->setError("lz4 decompress failed - null buffer");
			return(false);
		}
		{
		LZ4_setStreamDecode(this->lz4StreamDecode, this->lz4DecodeDictBuffer, this->lz4DecodeDictSize);
		int decompress_rslt = LZ4_decompress_safe_continue(this->lz4StreamDecode, data, this->decompressBuffer, (int)len, (int)this->decompressBufferLength);
		if(decompress_rslt >= 0 && (u_int32_t)decompress_rslt == decompress_len) {
			if(decompress_rslt >= 65536) {
				memcpy(this->lz4DecodeDictBuffer, this->decompressBuffer + (decompress_rslt - 65536), 65536);
				this->lz4DecodeDictSize = 65536;
			} else {
				if(this->lz4DecodeDictSize + decompress_rslt > 65536) {
					int keep = 65536 - decompress_rslt;
					memmove(this->lz4DecodeDictBuffer, this->lz4DecodeDictBuffer + (this->lz4DecodeDictSize - keep), keep);
					this->lz4DecodeDictSize = keep;
				}
				memcpy(this->lz4DecodeDictBuffer + this->lz4DecodeDictSize, this->decompressBuffer, decompress_rslt);
				this->lz4DecodeDictSize += decompress_rslt;
			}
			have_sum = (u_int32_t)decompress_rslt;
			if(!baseEv->decompress_ev(this->decompressBuffer, (u_int32_t)decompress_rslt)) {
				this->setError("lz4 decompress_ev failed");
				return(false);
			}
		} else {
			this->setError("lz4 decompress failed");
			return(false);
		}
		}
		if(use_len) {
			*use_len = orig_len;
		}
		if(decompress_len_out) {
			*decompress_len_out = have_sum;
		}
		#endif //HAVE_LIBLZ4
		break;
	case compress_auto:
		break;
	}
	return(true);
}

void CompressStream::createCompressBuffer() {
	if(this->compressBuffer) {
		return;
	}
	switch(this->typeCompress) {
	case compress_na:
		break;
	case zip:
	case gzip:
	case lzma:
	case zstd:
		if(!this->compressBufferLength) {
			this->compressBufferLength = 8 * 1024;
		}
		this->compressBuffer = new FILE_LINE(40009) char[this->compressBufferLength];
		break;
	case snappy:
	case lzo:
	case lz4:
	case lz4_stream:
		if(this->maxDataLength > this->compressBufferLength) {
			this->compressBufferLength = this->maxDataLength;
		}
		if(!this->compressBufferLength) {
			this->compressBufferLength = 8 * 1024;
		}
		switch(this->typeCompress) {
		case snappy:
			this->compressBufferBoundLength = snappy_max_compressed_length(this->compressBufferLength);
			break;
		case lzo:
			this->compressBufferBoundLength = this->compressBufferLength + this->compressBufferLength/16 + 64 + 3;
			break;
		case lz4:
		case lz4_stream:
			#ifdef HAVE_LIBLZ4
			this->compressBufferBoundLength = LZ4_compressBound(this->compressBufferLength);
			#endif //HAVE_LIBLZ4
			break;
		default:
			break;
		}
		if(this->compressBufferBoundLength) {
			this->compressBuffer = new FILE_LINE(40010) char[this->compressBufferBoundLength];
		}
		break;
	case compress_auto:
		break;
	}
}

void CompressStream::createDecompressBuffer(u_int32_t bufferLen) {
	if(this->decompressBuffer) {
		if(this->decompressBufferLength >= max(this->maxDataLength, bufferLen)) {
			return;
		} else {
			delete [] this->decompressBuffer;
			this->decompressBuffer = NULL;
		}
	}
	switch(this->typeCompress) {
	case compress_na:
		break;
	case zip:
	case gzip:
	case lzma:
	case zstd:
		if(!this->decompressBufferLength) {
			this->decompressBufferLength = 8 * 1024;
		}
		this->decompressBuffer = new FILE_LINE(40011) char[this->decompressBufferLength];
		break;	
	case snappy:
	case lzo:
	case lz4:
	case lz4_stream:
		if(max(this->maxDataLength, bufferLen) > this->decompressBufferLength) {
			this->decompressBufferLength = max(this->maxDataLength, bufferLen);
		}
		if(this->decompressBufferLength) {
			this->decompressBuffer = new FILE_LINE(40012) char[this->decompressBufferLength];
		}
		break;
	case compress_auto:
		break;
	}
}

bool CompressStream::compress_ev(char *data, u_int32_t len, u_int32_t /*decompress_len*/, bool /*format_data*/) {
	if(this->sendParameters) {
		if(this->sendParameters->sendString(data, len) == -1) {
			this->setError("send error");
			return(false);
		}
	}
	return(true);
}

CompressStream::eTypeCompress CompressStream::convTypeCompress(const char *typeCompress) {
	if(!typeCompress) {
		return(CompressStream::compress_na);
	}
	char _compress_method[20];
	strcpy_null_term(_compress_method, typeCompress);
	strlwr(_compress_method, sizeof(_compress_method));
	if(!strcasecmp(_compress_method, "zip")) {
		return(CompressStream::zip);
	} else if(!strcasecmp(_compress_method, "gzip")) {
		return(CompressStream::gzip);
	} 
	#ifdef HAVE_LIBLZMA
	else if(!strcasecmp(_compress_method, "lzma")) {
		return(CompressStream::lzma);
	}
	#endif //HAVE_LIBLZMA
	#ifdef HAVE_LIBZSTD
	else if(!strcasecmp(_compress_method, "zstd")) {
		return(CompressStream::zstd);
	}
	#endif //HAVE_LIBZSTD
	else if(!strcasecmp(_compress_method, "snappy")) {
		return(CompressStream::snappy);
	} 
	else if(!strcasecmp(_compress_method, "lzo")) {
		return(CompressStream::lzo);
	} 
	#ifdef HAVE_LIBLZ4
	else if(!strcasecmp(_compress_method, "lz4")) {
		return(CompressStream::lz4);
	} else if(!strcasecmp(_compress_method, "lz4_stream")) {
		return(CompressStream::lz4_stream);
	}
	#endif //HAVE_LIBLZ4
	return(CompressStream::compress_na);
}

const char *CompressStream::convTypeCompress(eTypeCompress typeCompress) {
	switch(typeCompress) {
	case zip:
		return("zip");
	case gzip:
		return("gzip");
	#ifdef HAVE_LIBLZMA
	case lzma:
		return("lzma");
	#endif //HAVE_LIBLZMA
	#ifdef HAVE_LIBZSTD
	case zstd:
		return("zstd");
	#endif //HAVE_LIBZSTD
	case snappy:
		return("snappy");
	case lzo:
		return("lzo");
	#ifdef HAVE_LIBLZ4
	case lz4:
		return("lz4");
	case lz4_stream:
		return("lz4_stream");
	#endif //HAVE_LIBLZ4
	default:
		return("no");
	}
	return("no");
}

string CompressStream::getConfigMenuString() {
	ostringstream outStr;
	outStr << convTypeCompress(zip) << ':' << zip << '|'
	       << convTypeCompress(gzip) << ':' << gzip << '|'
	       #ifdef HAVE_LIBLZMA
	       << convTypeCompress(lzma) << ':' << lzma << '|'
	       #endif //HAVE_LIBLZMA
	       #ifdef HAVE_LIBZSTD
	       << convTypeCompress(zstd) << ':' << zstd << '|'
	       #endif //HAVE_LIBZSTD
	       << convTypeCompress(snappy) << ':' << snappy << '|'
	       << convTypeCompress(lzo) << ':' << lzo << '|'
	       #ifdef HAVE_LIBLZ4
	       << convTypeCompress(lz4) << ':' << lz4 << '|'
	       << convTypeCompress(lz4_stream) << ':' << lz4_stream << '|'
	       #endif //HAVE_LIBLZ4
	       << "no:0";
	return(outStr.str());
}

RecompressStream::RecompressStream(eTypeCompress typeDecompress, eTypeCompress typeCompress) 
 : CompressStream(typeDecompress, 1024, 0) {
	this->compressStream = new FILE_LINE(0) CompressStream(typeCompress, 1024, 0);
}

RecompressStream::~RecompressStream() {
	this->end();
	delete this->compressStream;
}

void RecompressStream::setTypeDecompress(eTypeCompress typeDecompress, bool enableForceStream) {
	this->CompressStream::setTypeCompress(typeDecompress);
	if(enableForceStream) {
		this->enableForceStream();
	}
}

void RecompressStream::setTypeCompress(eTypeCompress typeCompress) {
	this->compressStream->setTypeCompress(typeCompress);
}

void RecompressStream::setSendParameters(Mgmt_params *mgmt_params) {
	this->compressStream->setSendParameters(mgmt_params);
}

void RecompressStream::processData(char *data, u_int32_t len) {
	this->decompress(data, len, 0, false, this);
}

void RecompressStream::end() {
	if(this->isError()) {
		return;
	}
	this->decompress(NULL, 0, 0, true, this);
	if(!this->isError()) {
		this->compressStream->compress(NULL, 0, true, this->compressStream);
	}
}

bool RecompressStream::isError() {
	return(this->CompressStream::isError() || this->compressStream->isError());
}

bool RecompressStream::decompress_ev(char *data, u_int32_t len) {
	return(this->compressStream->compress(data, len, false, this->compressStream));
}

ChunkBuffer::ChunkBuffer(int time, data_tar_time tar_time, bool need_tar_pos,
			 u_int32_t chunk_fix_len, Call_abstract *call, int typeContent, int indexContent,
			 const char *name) {
	this->time = time;
	this->tar_time = tar_time;
	this->need_tar_pos = need_tar_pos;
	this->call = call;
	this->typeContent = typeContent;
	this->indexContent =indexContent;
	if(name) this->name = name;
	if(call) this->fbasename = call->fbasename;
	this->chunkBuffer_countItems = 0;
	this->len = 0;
	this->chunk_fix_len = chunk_fix_len;
	this->compress_orig_data_len = 0;
	this->lastChunk = NULL;
	this->compressStream = NULL;
	this->decompress_chunkbufferIterateEv = NULL;
	this->decompress_pos = 0;
	this->chunkIterateProceedLen = 0;
	this->closed = false;
	this->decompressError = false;
	this->_sync_chunkBuffer = 0;
	this->_sync_compress = 0;
	this->last_add_time = 0;
	this->last_add_time_tar = 0;
	this->last_tar_time = 0;
	this->chunk_buffer_size = 0;
	this->created_at = getTimeUS();
	this->warning_try_write_to_closed_tar = false;
	this->force_flush = false;
	this->force_flush_done_ptr = NULL;
	if(call) {
		#if DEBUG_ASYNC_TAR_WRITE
		if(!call->incChunkBuffers(typeContent - 1 + indexContent, this, this->name.c_str())) {
			strange_log("error inc chunk in create ChunkBuffer");
		}
		#else
		call->incChunkBuffers();
		#endif
	}
}

ChunkBuffer::~ChunkBuffer() {
	this->setForceFlushDone();
	if(sverb.tar > 2) {
		syslog(LOG_NOTICE, "chunkbufer destroy: %s %lx %s", 
		       this->getName().c_str(), (long)this,
		       this->tar_time.getTimeString().c_str());
	}
	for(list<sChunk>::iterator it = chunkBuffer.begin(); it != chunkBuffer.end(); it++) {
		it->deleteChunk(this);
	}
	if(this->compressStream) {
		delete this->compressStream;
	}
	if(call) {
		#if DEBUG_ASYNC_TAR_WRITE
		if(call->isAllocFlagOK() && call->isChunkBuffersCountSyncOK_wait()) {
			if(call->created_at > this->created_at) {
				strange_log("overtaking in time in ~ChunkBuffer");
			} else if(call->fbasename != this->fbasename) {
				strange_log("mismatch fbasename in ~ChunkBuffer");
			} else if(call->decChunkBuffers(typeContent - 1 + indexContent, this, this->name.c_str())) {
				call->addPFlag(typeContent - 1 + indexContent, Call_abstract::_p_flag_destroy_tar_buffer);
			} else {
				strange_log("error dec chunk in ~ChunkBuffer");
			}
		} else {
			strange_log("access to strange call in ~ChunkBuffer");
		}
		#else
		if(call->isAllocFlagOK()) {
			if(call->created_at > this->created_at) {
				strange_log("overtaking in time in ~ChunkBuffer");
			} else if(call->fbasename != this->fbasename) {
				strange_log("mismatch fbasename in ~ChunkBuffer");
			}
		} else {
			strange_log("access to strange call in ~ChunkBuffer");
		}
		call->decChunkBuffers();
		#endif
	}
}

void ChunkBuffer::setTypeCompress(CompressStream::eTypeCompress typeCompress, u_int32_t compressBufferLength, u_int32_t maxDataLength) {
	if(typeCompress > CompressStream::compress_na) {
		this->compressStream = new FILE_LINE(40013) CompressStream(typeCompress, compressBufferLength, maxDataLength);
	}
}

void ChunkBuffer::setCompressLevel(int compressLevel) {
	if(this->compressStream) {
		this->compressStream->setCompressLevel(compressLevel);
	}
}

CompressStream::eTypeCompress ChunkBuffer::getTypeCompress() {
	return(compressStream ?
		compressStream->typeCompress :
		CompressStream::compress_na);
}

#include <stdio.h>

string ChunkBuffer::dump() {
	this->lock_chunkBuffer();
	size_t chunkBufferSize = chunkBuffer.size();
	this->unlock_chunkBuffer();
	ostringstream outStr;
	outStr << "time: " << sqlDateTimeString(time) << ", "
	       << "need_tar_pos: " << need_tar_pos << ", "
	       << "call: " << hex << call << dec << ", "
	       << "typeContent: " << typeContent << ", "
	       << "indexContent: " << indexContent << ", "
	       << "name: " << name << ", "
	       << "fbasename: " << fbasename << ", "
	       << "chunkBuffer.size(): " << chunkBufferSize << ", "
	       << "chunkBuffer_countItems: " << chunkBuffer_countItems << ", "
	       << "len: " << len << ", "
	       << "chunk_fix_len: " << chunk_fix_len << ", "
	       << "compress_orig_data_len: " << compress_orig_data_len << ", "
	       << "lastChunk: " << hex << lastChunk << dec << ", "
	       << "compressStream: " << hex << compressStream << dec << ", "
	       << "decompress_chunkbufferIterateEv: " << hex << decompress_chunkbufferIterateEv << dec << ", "
	       << "decompress_pos: " << decompress_pos << ", "
	       << "chunkIterateCompleteBufferInfo.bufferLen: " << chunkIterateCompleteBufferInfo.bufferLen << ", "
	       << "chunkIterateCompleteBufferInfo.bufferPos: " << chunkIterateCompleteBufferInfo.bufferPos << ", "
	       << "chunkIterateCompleteBufferInfo.counter: " << chunkIterateCompleteBufferInfo.counter << ", "
	       << "chunkIterateCompleteBufferInfo.chunkLen.len: " << chunkIterateCompleteBufferInfo.chunkLen.len << ", "
	       << "chunkIterateCompleteBufferInfo.chunkLen.decompress_len: " << chunkIterateCompleteBufferInfo.chunkLen.decompress_len << ", "
	       << "chunkIterateCompleteBufferInfo.chunkLenBuff.len: " << chunkIterateCompleteBufferInfo.chunkLenBuff.len << ", "
	       << "chunkIterateCompleteBufferInfo.chunkLenBuff.decompress_len: " << chunkIterateCompleteBufferInfo.chunkLenBuff.decompress_len << ", "
	       << "chunkIterateCompleteBufferInfo.allPos: " << chunkIterateCompleteBufferInfo.allPos << ", "
	       << "chunkIterateCompleteBufferInfo.chunkPos: " << chunkIterateCompleteBufferInfo.chunkPos << ", "
	       << "chunkIterateCompleteBufferInfo.chunkIndex: " << chunkIterateCompleteBufferInfo.chunkIndex << ", "
	       << "chunkIterateProceedLen: " << chunkIterateProceedLen << ", "
	       << "closed: " << closed << ", "
	       << "decompressError: " << decompressError << ", "
	       << "_sync_chunkBuffer: " << _sync_chunkBuffer << ", "
	       << "_sync_compress: " << _sync_compress << ", "
	       << "last_add_time: " << sqlDateTimeString(last_add_time) << ", "
	       << "last_add_time_tar: " << sqlDateTimeString(last_add_time_tar) << ", "
	       << "last_tar_time: " << sqlDateTimeString(last_tar_time) << ", "
	       << "chunk_buffer_size: " << chunk_buffer_size << ", "
	       << "created_at: " << sqlDateTimeString(TIME_US_TO_S(created_at)) << ", "
	       << "warning_try_write_to_closed_tar: " << warning_try_write_to_closed_tar;
	return(outStr.str());
}

void ChunkBuffer::add(char *data, u_int32_t datalen, bool flush, u_int32_t decompress_len, bool directAdd) {
	if(!directAdd && this->decompressError) {
		return;
	}
	if(!datalen && !(flush && !directAdd && this->compressStream)) {
		return;
	}
	if(sverb.chunk_buffer > 2) {
		if(directAdd) {
			cout << "add compress data " << datalen << endl;
			for(u_int32_t i = 0; i < min(datalen, (u_int32_t)max(sverb.chunk_buffer, 200)); i++) {
				cout << (int)(unsigned char)data[i] << ",";
			}
			cout << endl;
		} else {
			cout << "add source data " << datalen << endl;
			for(u_int32_t i = 0; i < min(datalen, (u_int32_t)max(sverb.chunk_buffer, 200)); i++) {
				cout << (int)(unsigned char)data[i] << ",";
			}
			cout << endl;
		}
	}
	eAddMethod addMethod = add_na;
	if(directAdd) {
		if(this->chunk_fix_len) {
			if(!this->compressStream || this->compressStream->isNativeStream()) {
				addMethod = add_fill_fix_len;
			} else {
				addMethod = add_fill_chunks;
			}
		} else {
			addMethod = add_simple;
		}
	} else {
		if(this->compressStream) {
			addMethod = add_compress;
		} else if(this->chunk_fix_len) {
			addMethod = add_fill_fix_len;
		} else {
			addMethod = add_simple;
		}
	}
	if(addMethod == add_compress) {
		this->lock_compress();
		bool isNative = this->compressStream->isNativeStream();
		bool compressOk = this->compressStream->compress(data, datalen, isNative ? false : flush, this);
		if(compressOk && datalen && isNative) {
			this->compress_orig_data_len += datalen;
		}
		this->unlock_compress();
		return;
	}
	this->lock_chunkBuffer();
	switch(addMethod) {
	case add_simple: {
		sChunk chunk;
		chunk.chunk = new FILE_LINE(40015) char[datalen];
		chunk.chunk_capacity = datalen;
		__SYNC_ADD(ChunkBuffer::chunk_buffers_sumcapacity, datalen);
		memcpy_heapsafe(chunk.chunk, data, datalen,
				__FILE__, __LINE__);
		chunk.len = datalen;
		chunk.decompress_len = decompress_len;
		this->chunkBuffer.push_back(chunk);
		this->lastChunk = &(*(--this->chunkBuffer.end()));
		__SYNC_ADD(this->chunk_buffer_size, datalen);
		__SYNC_ADD(ChunkBuffer::chunk_buffers_sumsize, datalen);
		this->len += datalen;
		if(directAdd && decompress_len) {
			this->compress_orig_data_len += decompress_len;
		}
		__SYNC_INC(this->chunkBuffer_countItems);
		}
		break;
	case add_fill_chunks: {
		if(sverb.chunk_buffer > 1) {
			cout << "chunkpos_add " << (this->lastChunk ? this->lastChunk->len : 0) << " / " << this->chunkBuffer_countItems << endl;
		}
		for(int i = 0; i < 2; i++) {
			char *_data;
			u_int32_t _len;
			sChunkLen chunkLen;
			if(i == 0) {
				chunkLen.len = datalen;
				chunkLen.decompress_len = decompress_len;
				_data = (char*)&chunkLen;
				_len = sizeof(chunkLen);
			} else {
				_data = data;
				_len = datalen;
			}
			u_int32_t pos = 0;
			while(pos < _len) {
				if(!this->lastChunk ||
				   this->lastChunk->len >= this->lastChunk->chunk_capacity) {
					sChunk chunk;
					chunk.chunk = cFixedBufferPool::alloc(this->chunk_fix_len, &chunk.from_pool);
					chunk.chunk_capacity = this->chunk_fix_len;
					__SYNC_ADD(ChunkBuffer::chunk_buffers_sumcapacity, this->chunk_fix_len);
					chunk.len = 0;
					chunk.decompress_len = (u_int32_t)-1;
					this->chunkBuffer.push_back(chunk);
					this->lastChunk = &(*(--this->chunkBuffer.end()));
					__SYNC_INC(this->chunkBuffer_countItems);
				}
				u_int32_t curLen = this->lastChunk->len;
				u_int32_t copied = min(_len - pos, this->lastChunk->chunk_capacity - curLen);
				memcpy_heapsafe(this->lastChunk->chunk + curLen, this->lastChunk->chunk,
						_data + pos, i ? _data : NULL,
						copied,
						__FILE__, __LINE__);
				__SYNC_ADD(this->chunk_buffer_size, copied);
				__SYNC_ADD(ChunkBuffer::chunk_buffers_sumsize, copied);
				this->len += copied;
				VM_ATOMIC_STORE_RELEASE(this->lastChunk->len, curLen + copied);
				pos += copied;
			}
		}
		if(directAdd && decompress_len) {
			this->compress_orig_data_len += decompress_len;
		}
		}
		break;
	case add_fill_fix_len: {
		u_int32_t copied = 0;
		do {
			if(!this->lastChunk || this->lastChunk->len >= this->lastChunk->chunk_capacity) {
				sChunk chunk;
				chunk.chunk = cFixedBufferPool::alloc(this->chunk_fix_len, &chunk.from_pool);
				chunk.chunk_capacity = this->chunk_fix_len;
				u_int32_t whattocopy = MIN(chunk.chunk_capacity, datalen - copied);
				memcpy_heapsafe(chunk.chunk, chunk.chunk,
						data + copied, data,
						whattocopy,
						__FILE__, __LINE__);
				chunk.len = whattocopy;
				chunk.decompress_len = 0;
				__SYNC_ADD(ChunkBuffer::chunk_buffers_sumcapacity, this->chunk_fix_len);
				this->chunkBuffer.push_back(chunk);
				this->lastChunk = &(*(--this->chunkBuffer.end()));
				__SYNC_ADD(this->chunk_buffer_size, whattocopy);
				__SYNC_ADD(ChunkBuffer::chunk_buffers_sumsize, whattocopy);
				this->len += whattocopy;
				__SYNC_INC(this->chunkBuffer_countItems);
				copied += whattocopy;
			} else {
				u_int32_t curLen = this->lastChunk->len;
				u_int32_t whattocopy = MIN(this->lastChunk->chunk_capacity - curLen, datalen - copied);
				memcpy_heapsafe(this->lastChunk->chunk + curLen, this->lastChunk->chunk,
						data + copied, data,
						whattocopy,
						__FILE__, __LINE__);
				__SYNC_ADD(this->chunk_buffer_size, whattocopy);
				__SYNC_ADD(ChunkBuffer::chunk_buffers_sumsize, whattocopy);
				this->len += whattocopy;
				VM_ATOMIC_STORE_RELEASE(this->lastChunk->len, curLen + whattocopy);
				copied += whattocopy;
			}
		} while(datalen > copied);
		}
		break;
	case add_compress:
	case add_na:
		break;
	}
	this->unlock_chunkBuffer();
	this->last_add_time = getTimeS_rdtsc();
}

bool ChunkBuffer::adoptPoolBuffer(char *buf, u_int32_t datalen, u_int32_t capacity) {
	if(!buf || !datalen || this->compressStream || this->closed || this->decompressError || !cFixedBufferPool::supports(capacity)) {
		return(false);
	}
	this->lock_chunkBuffer();
	if(this->closed) {
		this->unlock_chunkBuffer();
		return(false);
	}
	sChunk chunk;
	chunk.chunk = buf;
	chunk.len = datalen;
	chunk.chunk_capacity = capacity;
	chunk.decompress_len = 0;
	chunk.from_pool = true;
	this->chunkBuffer.push_back(chunk);
	this->lastChunk = &(*(--this->chunkBuffer.end()));
	this->len += datalen;
	__SYNC_ADD(this->chunk_buffer_size, datalen);
	__SYNC_ADD(ChunkBuffer::chunk_buffers_sumsize, datalen);
	__SYNC_ADD(ChunkBuffer::chunk_buffers_sumcapacity, capacity);
	// Release-publish the new chunk item AFTER all chunk fields and totals are visible
	__SYNC_INC(this->chunkBuffer_countItems);
	this->unlock_chunkBuffer();
	this->last_add_time = getTimeS_rdtsc();
	return(true);
}

void ChunkBuffer::close() {
	if(sverb.tar > 2) {
		syslog(LOG_NOTICE, "chunkbufer close: %s %lx %s", 
		       this->getName().c_str(), (long)this,
		       this->tar_time.getTimeString().c_str());
	}
	if(this->compressStream && !this->decompressError) {
		this->lock_compress();
		this->compressStream->compress(NULL, 0, true, this);
		this->unlock_compress();
	}
	VM_ATOMIC_STORE_RELEASE(this->closed, true);
}

bool ChunkBuffer::compress_ev(char *data, u_int32_t len, u_int32_t decompress_len, bool /*format_data*/) {
	this->add(data, len, false, decompress_len, true);
	return(true);
}

bool ChunkBuffer::decompress_ev(char *data, u_int32_t len) {
	if(decompress_chunkbufferIterateEv) {
		decompress_chunkbufferIterateEv->chunkbuffer_iterate_ev(data, len, (u_int32_t)this->decompress_pos);
	}
	this->decompress_pos += len;
	if(sverb.chunk_buffer > 2) {
		cout << "decompress ev " << len << " " << this->decompress_pos << " " << endl;
		for(u_int32_t i = 0; i < min(len, (u_int32_t)max(sverb.chunk_buffer, 200)); i++) {
			cout << (int)(unsigned char)data[i] << ",";
		}
		cout << endl;
	}
	return(true);
}

void ChunkBuffer::chunkIterate(ChunkBuffer_baseIterate *chunkbufferIterateEv, bool freeChunks, bool enableContinue, u_int64_t limitLength) {
	if(sverb.chunk_buffer > 1) {
		cout << "### start chunkIterate " << this->chunkIterateProceedLen << endl;
	}
	if(!enableContinue) {
		this->chunkIterateProceedLen = 0;
		if(sverb.chunk_buffer > 1) {
			cout << "### reset chunkIterateProceedLen" << endl;
		}
	}
	size_t counterIterator = 0;
	bool is_closed = ATOMIC_LOAD(this->closed);
	size_t sizeChunkBuffer = ATOMIC_LOAD(chunkBuffer_countItems);
	u_int64_t chunkIterateProceedLen_start = this->chunkIterateProceedLen;
	if(this->compressStream) {
		this->decompress_chunkbufferIterateEv = chunkbufferIterateEv;
		this->decompress_pos = 0;
		if(!enableContinue) {
			this->chunkIterateCompleteBufferInfo.init();
		}
		bool _break = false;
		for(list<sChunk>::iterator it = chunkBuffer.begin(); counterIterator < sizeChunkBuffer && !_break;) {
			if(counterIterator++) ++it;
			if(!it->chunk || counterIterator <= this->chunkIterateCompleteBufferInfo.chunkIndex) {
				continue;
			}
			if(sverb.chunk_buffer > 1) {
				cout << "### chunkIterate 01" << endl;
			}
			if(it->decompress_len == (u_int32_t)-1) {
				u_int32_t curLen = ATOMIC_LOAD(it->len);
				while(this->chunkIterateCompleteBufferInfo.chunkPos < curLen && !_break) {
					if(!this->chunkIterateCompleteBufferInfo.counter) {
						if(curLen - this->chunkIterateCompleteBufferInfo.chunkPos < sizeof(sChunkLen)) {
							break;
						}
						memcpy(&this->chunkIterateCompleteBufferInfo.chunkLen,
						       it->chunk + this->chunkIterateCompleteBufferInfo.chunkPos,
						       sizeof(sChunkLen));
						++this->chunkIterateCompleteBufferInfo.counter;
						this->chunkIterateCompleteBufferInfo.bufferLen = this->chunkIterateCompleteBufferInfo.chunkLen.len;
						this->chunkIterateCompleteBufferInfo.bufferPos = 0;
						this->chunkIterateCompleteBufferInfo.addPos(sizeof(sChunkLen));
						if(this->chunkIterateCompleteBufferInfo.chunkPos >= curLen) {
							break;
						}
					}
					if(!this->chunkIterateCompleteBufferInfo.bufferPos) {
						if(this->chunkIterateCompleteBufferInfo.bufferLen <= curLen - this->chunkIterateCompleteBufferInfo.chunkPos) {
							if(this->chunkIterateCompleteBufferInfo.counter % 2) {
								if(sverb.chunk_buffer > 1) {
									cout << "chunkpos_dec " << this->chunkIterateCompleteBufferInfo.chunkPos << " / " << counterIterator << endl;
								}
								if(!this->compressStream->decompress(it->chunk + this->chunkIterateCompleteBufferInfo.chunkPos, 
												     this->chunkIterateCompleteBufferInfo.chunkLen.len, 
												     this->chunkIterateCompleteBufferInfo.chunkLen.decompress_len, 
												     is_closed && counterIterator == sizeChunkBuffer &&
												      this->chunkIterateCompleteBufferInfo.allPos + this->chunkIterateCompleteBufferInfo.chunkLen.len == this->len,
												     this)) {
									syslog(LOG_ERR, "chunkbuffer decompress error in %s", this->getName().c_str());
									this->decompressError = true;
									return;
								}
								this->chunkIterateProceedLen += this->chunkIterateCompleteBufferInfo.chunkLen.decompress_len;
								this->chunkIterateCompleteBufferInfo.bufferLen = sizeof(sChunkLen);
								this->chunkIterateCompleteBufferInfo.addPos(this->chunkIterateCompleteBufferInfo.chunkLen.len);
								if(sverb.chunk_buffer > 1) { 
									cout << " d1 " << this->chunkIterateProceedLen - chunkIterateProceedLen_start << endl;
								}
							} else {
								memcpy(&this->chunkIterateCompleteBufferInfo.chunkLen,
								       it->chunk + this->chunkIterateCompleteBufferInfo.chunkPos,
								       sizeof(sChunkLen));
								this->chunkIterateCompleteBufferInfo.bufferLen = this->chunkIterateCompleteBufferInfo.chunkLen.len;
								this->chunkIterateCompleteBufferInfo.addPos(sizeof(sChunkLen));
								if(sverb.chunk_buffer > 1) { 
									cout << "chunkLen " << this->chunkIterateCompleteBufferInfo.chunkLen.len << " / " << this->chunkIterateCompleteBufferInfo.chunkLen.decompress_len << endl;
									cout << "chunkpos_len " << this->chunkIterateCompleteBufferInfo.chunkPos << " / " << counterIterator << endl;
								}
							}
							++this->chunkIterateCompleteBufferInfo.counter;
							this->chunkIterateCompleteBufferInfo.bufferPos = 0;
						} else {
							if(!this->chunkIterateCompleteBufferInfo.bufferLen) {
								syslog(LOG_ERR, "chunkbuffer zero bufferLen in %s", this->getName().c_str());
								this->decompressError = true;
								return;
							}
							u_int32_t copied = min(curLen - this->chunkIterateCompleteBufferInfo.chunkPos,
									       this->chunkIterateCompleteBufferInfo.bufferLen);
							if(!copied) {
								break;
							}
							this->chunkIterateCompleteBufferInfo.freeBuffer();
							this->chunkIterateCompleteBufferInfo.buffer = 
								this->chunkIterateCompleteBufferInfo.counter % 2 ?
								 new FILE_LINE(40018) char[this->chunkIterateCompleteBufferInfo.bufferLen] :
								 (char*)&(this->chunkIterateCompleteBufferInfo.chunkLenBuff);
							if(sverb.chunk_buffer > 1) { 
								cout << (this->chunkIterateCompleteBufferInfo.counter % 2 ? "chunkpos_decI " : "chunkpos_lenI ")
								     << this->chunkIterateCompleteBufferInfo.chunkPos << " / " << this->chunkIterateCompleteBufferInfo.bufferPos << " / " << counterIterator << endl;
							}
							memcpy_heapsafe(this->chunkIterateCompleteBufferInfo.buffer, 
									this->chunkIterateCompleteBufferInfo.buffer != (char*)&(this->chunkIterateCompleteBufferInfo.chunkLenBuff) ?
										this->chunkIterateCompleteBufferInfo.buffer : NULL,
									it->chunk + this->chunkIterateCompleteBufferInfo.chunkPos, it->chunk,
									copied,
									__FILE__, __LINE__);
							this->chunkIterateCompleteBufferInfo.bufferPos += copied;
							this->chunkIterateCompleteBufferInfo.addPos(copied);
						}
					} else {
						u_int32_t copied = min(curLen - this->chunkIterateCompleteBufferInfo.chunkPos,
								       this->chunkIterateCompleteBufferInfo.bufferLen - this->chunkIterateCompleteBufferInfo.bufferPos);
						if(sverb.chunk_buffer > 1) { 
							cout << (this->chunkIterateCompleteBufferInfo.counter % 2 ? "chunkpos_dec2 " : "chunkpos_len2 ")
							     << this->chunkIterateCompleteBufferInfo.chunkPos << " / " << this->chunkIterateCompleteBufferInfo.bufferPos << " / " << counterIterator << endl;
						}
						memcpy_heapsafe(this->chunkIterateCompleteBufferInfo.buffer + this->chunkIterateCompleteBufferInfo.bufferPos, 
								this->chunkIterateCompleteBufferInfo.buffer != (char*)&(this->chunkIterateCompleteBufferInfo.chunkLenBuff) ?
									this->chunkIterateCompleteBufferInfo.buffer : NULL,
								it->chunk + this->chunkIterateCompleteBufferInfo.chunkPos, it->chunk,
								copied,
								__FILE__, __LINE__);
						this->chunkIterateCompleteBufferInfo.bufferPos += copied;
						this->chunkIterateCompleteBufferInfo.addPos(copied);
						if(this->chunkIterateCompleteBufferInfo.bufferPos == this->chunkIterateCompleteBufferInfo.bufferLen) {
							 if(this->chunkIterateCompleteBufferInfo.counter % 2) {
								if(!this->compressStream->decompress(this->chunkIterateCompleteBufferInfo.buffer, 
												     this->chunkIterateCompleteBufferInfo.chunkLen.len, 
												     this->chunkIterateCompleteBufferInfo.chunkLen.decompress_len, 
												     is_closed && counterIterator == sizeChunkBuffer &&
												      this->chunkIterateCompleteBufferInfo.allPos == this->len,
												     this)) {
									this->chunkIterateCompleteBufferInfo.freeBuffer();
									syslog(LOG_ERR, "chunkbuffer decompress error in %s", this->getName().c_str());
									this->decompressError = true;
									return;
								}
								this->chunkIterateProceedLen += this->chunkIterateCompleteBufferInfo.chunkLen.decompress_len;
								this->chunkIterateCompleteBufferInfo.bufferLen = sizeof(sChunkLen);
								if(sverb.chunk_buffer > 1) { 
									cout << " d2 " << this->chunkIterateProceedLen - chunkIterateProceedLen_start << endl;
								}
								
							} else {
								memcpy(&this->chunkIterateCompleteBufferInfo.chunkLen,
								       this->chunkIterateCompleteBufferInfo.buffer,
								       sizeof(sChunkLen));
								this->chunkIterateCompleteBufferInfo.bufferLen = this->chunkIterateCompleteBufferInfo.chunkLen.len;
								if(sverb.chunk_buffer > 1) { 
									cout << "chunkLen " << this->chunkIterateCompleteBufferInfo.chunkLen.len << " / " << this->chunkIterateCompleteBufferInfo.chunkLen.decompress_len << endl;
								}
							}
							++this->chunkIterateCompleteBufferInfo.counter;
							this->chunkIterateCompleteBufferInfo.bufferPos = 0;
							this->chunkIterateCompleteBufferInfo.freeBuffer();
						}
					}
					if(!(this->chunkIterateCompleteBufferInfo.counter % 2) &&
					   limitLength && 
					   this->chunkIterateProceedLen - chunkIterateProceedLen_start >= limitLength) {
						if(sverb.chunk_buffer > 1) { 
							cout << "break" << endl;
						}
						_break = true;
					}
				}
				if(this->chunkIterateCompleteBufferInfo.chunkPos >= curLen &&
				   (curLen == this->chunk_fix_len ||
				    (is_closed && counterIterator == sizeChunkBuffer && !this->chunkIterateCompleteBufferInfo.bufferPos))) {
					++this->chunkIterateCompleteBufferInfo.chunkIndex;
					this->chunkIterateCompleteBufferInfo.chunkPos = 0;
					if(freeChunks) {
						it->deleteChunk(this);
					}
				}
			} else {
				if(!is_closed && counterIterator >= sizeChunkBuffer) {
					break;
				}
				u_int64_t proceedDelta = this->chunkIterateProceedLen - chunkIterateProceedLen_start;
				if(limitLength && proceedDelta >= limitLength) {
					break;
				}
				if(limitLength && it->decompress_len && proceedDelta + it->decompress_len > limitLength) {
					break;
				}
				u_int32_t curLen = ATOMIC_LOAD(it->len);
				u_int32_t decompress_len = 0;
				if(!this->compressStream->decompress(it->chunk, curLen, it->decompress_len,
								     is_closed && counterIterator == sizeChunkBuffer,
								     this,
								     NULL, &decompress_len)) {
					syslog(LOG_ERR, "chunkbuffer decompress error in %s", this->getName().c_str());
					this->decompressError = true;
					return;
				}
				this->chunkIterateProceedLen += (u_int64_t)(it->decompress_len ? it->decompress_len : decompress_len);
				if(freeChunks) {
					it->deleteChunk(this);
				}
				if(limitLength && 
				   this->chunkIterateProceedLen - chunkIterateProceedLen_start >= limitLength) {
					break;
				}
			}
		}
		if(chunkbufferIterateEv) {
			chunkbufferIterateEv->chunkbuffer_iterate_ev(NULL, 0, (u_int32_t)this->decompress_pos);
		}
		if(!enableContinue) {
			this->compressStream->termDecompress();
		}
	} else {
		u_int64_t pos = 0;
		for(list<sChunk>::iterator it = chunkBuffer.begin(); counterIterator < sizeChunkBuffer;) {
			if(counterIterator++) ++it;
			if(!is_closed && counterIterator >= sizeChunkBuffer) {
				break;
			}
			if(!it->chunk) {
				continue;
			}
			u_int64_t proceedDelta = this->chunkIterateProceedLen - chunkIterateProceedLen_start;
			if(limitLength && proceedDelta >= limitLength) {
				break;
			}
			u_int32_t curLen = ATOMIC_LOAD(it->len);
			if(limitLength && proceedDelta + curLen > limitLength) {
				break;
			}
			if(chunkbufferIterateEv) {
				chunkbufferIterateEv->chunkbuffer_iterate_ev(it->chunk, curLen, (u_int32_t)pos);
			}
			this->chunkIterateProceedLen += curLen;
			if(freeChunks) {
				it->deleteChunk(this);
			}
			pos += curLen;
		}
		if(chunkbufferIterateEv) {
			chunkbufferIterateEv->chunkbuffer_iterate_ev(NULL, 0, (u_int32_t)pos);
		}
	}
	if(sverb.chunk_buffer > 1) { 
		cout << "### end chunkIterate " << this->chunkIterateProceedLen << endl;
	}
}

bool ChunkBuffer::allChunksIsEmpty() {
	size_t counterIterator = 0;
	size_t sizeChunkBuffer = ATOMIC_LOAD(chunkBuffer_countItems);
	for(list<sChunk>::iterator it = chunkBuffer.begin(); counterIterator < sizeChunkBuffer;) {
		if(counterIterator++) ++it;
		if(it->chunk) {
			return(false);
		}
	}
	return(true);
}

u_int64_t ChunkBuffer::getChunkIterateSafeLimitLength(u_int64_t limitLength, bool isClosed) {
	u_int64_t safeLimitLength = 0;
	size_t counterIterator = 0;
	size_t sizeChunkBuffer = ATOMIC_LOAD(chunkBuffer_countItems);
	if(this->compressStream) {
		for(list<sChunk>::iterator it = chunkBuffer.begin(); counterIterator < sizeChunkBuffer;) {
			if(counterIterator++) ++it;
			if(!it->chunk) {
				continue;
			}
			if(it->decompress_len == (u_int32_t)-1) {
				return(limitLength);
			} else {
				if(!isClosed && counterIterator >= sizeChunkBuffer) {
					break;
				}
				if(safeLimitLength + it->decompress_len > limitLength) {
					break;
				}
				safeLimitLength += it->decompress_len;
			}
		}
	} else {
		for(list<sChunk>::iterator it = chunkBuffer.begin(); counterIterator < sizeChunkBuffer;) {
			if(counterIterator++) ++it;
			if(!isClosed && counterIterator >= sizeChunkBuffer) {
				break;
			}
			if(!it->chunk) {
				continue;
			}
			u_int32_t curLen = ATOMIC_LOAD(it->len);
			if(safeLimitLength + curLen > limitLength) {
				break;
			}
			safeLimitLength += curLen;
		}
	}
	return(safeLimitLength);
}

void ChunkBuffer::forceCreateNewEmptyChunk() {
	this->lock_chunkBuffer();
	if(!this->compressStream && !this->closed && this->chunk_fix_len &&
	   this->lastChunk && this->lastChunk->len > 0) {
		sChunk chunk;
		chunk.chunk = cFixedBufferPool::alloc(this->chunk_fix_len, &chunk.from_pool);
		chunk.chunk_capacity = this->chunk_fix_len;
		__SYNC_ADD(ChunkBuffer::chunk_buffers_sumcapacity, this->chunk_fix_len);
		this->chunkBuffer.push_back(chunk);
		this->lastChunk = &(*(--this->chunkBuffer.end()));
		__SYNC_INC(this->chunkBuffer_countItems);
	}
	this->unlock_chunkBuffer();
}

void ChunkBuffer::addTarPosInCall(u_int64_t pos) {
	if(call &&
	   (need_tar_pos || DEBUG_ASYNC_TAR_WRITE)) {
		#if DEBUG_ASYNC_TAR_WRITE
		if(call->isAllocFlagOK() && call->isChunkBuffersCountSyncOK_wait()) {
			call->addPFlag(typeContent - 1 + indexContent, Call_abstract::_p_flag_chb_add_tar_pos);
			call->addTarPos(pos, typeContent);
		} else {
			strange_log("access to strange call in ChunkBuffer::addTarPosInCall");
		}
		#else
		call->addTarPos(pos, typeContent);
		#endif
	}
}

void ChunkBuffer::strange_log(const char *error) {
	#if DEBUG_ASYNC_TAR_WRITE
	string dci;
	extern cDestroyCallsInfo *destroy_calls_info;
	if(destroy_calls_info) {
		dci = destroy_calls_info->find(this->fbasename, typeContent - 1 + indexContent);
	}
	#endif
	syslog(LOG_NOTICE, 
	       "%s : "
	       "chunk: %p, "
	       "chunk->fbasename: %s, "
	       "chunk->name: %s, "
	       "chunk->type: %i/%i, "
	       "chunk->created_at: %" int_64_format_prefix "lu, "
	       "call: %p, "
	       "call->fbasename: %s, "
	       "call->isAllocFlagOK(): %i/%i, "
	       #if DEBUG_ASYNC_TAR_WRITE
	       "call->isChunkBuffersCountSyncOK(): %i/%i, "
	       #endif
	       "call->created_at: %" int_64_format_prefix "lu, "
	       "time: %" int_64_format_prefix "lu"
	       #if DEBUG_ASYNC_TAR_WRITE
	       ", dci: %s"
	       #endif
	       ,
	       error,
	       this,
	       this->fbasename.c_str(),
	       this->name.c_str(),
	       this->typeContent,
	       this->indexContent,
	       this->created_at,
	       call,
	       call ? call->fbasename : "(null)",
	       call ? call->isAllocFlagOK() : 0, call ? call->alloc_flag : 0,
	       #if DEBUG_ASYNC_TAR_WRITE
	       call ? call->isChunkBuffersCountSyncOK_wait() : 0, call ? call->chunkBuffersCount_sync : 0,
	       #endif
	       call ? call->created_at : (u_int64_t)0,
	       getTimeUS()
	       #if DEBUG_ASYNC_TAR_WRITE
	       ,dci.c_str()
	       #endif
	       );
}

volatile u_int64_t ChunkBuffer::chunk_buffers_sumsize = 0;
volatile u_int64_t ChunkBuffer::chunk_buffers_sumcapacity = 0;
