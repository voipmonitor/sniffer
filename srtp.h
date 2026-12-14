#ifndef VM_SRTP_H
#define VM_SRTP_H

#include <string>
#include <vector>

#if HAVE_LIBSRTP
#include <srtp2/srtp.h>
#endif

#if HAVE_OPENSSL
#include <openssl/evp.h>
#include <openssl/hmac.h>
#endif

#include "dtls.h"

class RTPsecure {
public:
	enum eError {
		err_na,
		err_unsupported_suite,
		err_bad_sdes_length,
		err_bad_sdes_content,
		err_bad_tag_size,
		err_cipher_open,
		err_md_open,
		err_set_key
	};
	enum eMode {
		mode_native,
		mode_libsrtp
	};
	enum eDeriveLabel {
		SRTP_CRYPT,
		SRTP_AUTH,
		SRTP_SALT,
		SRTCP_CRYPT,
		SRTCP_AUTH,
		SRTCP_SALT
	};
	struct sCryptoConfig {
		sCryptoConfig() {
			error = err_na;
			attempts_rtp = 0;
			attempts_rtcp = 0;
		}
		bool init();
		bool keyDecode();
		inline unsigned sdes_ok_length() {
			if(is_aead) {
				return(key_size == 128 ? 40 : 60);
			} else {
				return(key_size == 128 ? 40 : 64);
			}
		}
		inline unsigned key_len() {
			if(is_aead) {
				return(key_size == 128 ? 16 : 32);
			} else {
				return(key_size == 128 ? 16 : 32);
			}
		}
		inline unsigned salt_len() {
			return(is_aead ? 12 : 14);
		}
		unsigned tag;
		std::string suite;
		std::string sdes;
		u_int64_t from_time_us;
		u_char key_salt[46];
		u_char key[32];
		u_char salt[14];
		unsigned tag_size;
		unsigned key_size;
		bool is_aead;
		eError error;
		int attempts_rtp;
		int attempts_rtcp;
	};
	struct sDecrypt {
		sDecrypt() {
			#if ENABLE_SRTP_WINDOW_CHECK
			window = 0;
			#endif
			for(unsigned i = 0; i < sizeof(salt) / sizeof(salt[0]); i++) {
				salt[i] = 0;
			}
			counter_packets = 0;
			#if HAVE_OPENSSL
			ctx = NULL;
			hmac_ctx = NULL;
			#endif
			#if HAVE_LIBSRTP
			srtp_ctx = NULL;
			memset(&policy, 0, sizeof(policy));
			memset(policy_key, 0, sizeof(policy_key));
			#endif
		}
		~sDecrypt() {
			#if HAVE_OPENSSL
			if(ctx) {
				EVP_CIPHER_CTX_free(ctx);
			}
			if(hmac_ctx) {
				#if OPENSSL_VERSION_NUMBER < 0x10100000L
				HMAC_CTX_cleanup(hmac_ctx);
				free(hmac_ctx);
				#else
				HMAC_CTX_free(hmac_ctx);
				#endif
			}
			#endif
			#if HAVE_LIBSRTP
			if(srtp_ctx) {
				srtp_dealloc(srtp_ctx);
			}
			#endif
		}
		#if ENABLE_SRTP_WINDOW_CHECK
		uint64_t window;
		#endif
		uint32_t salt[4];
		uint64_t counter_packets;
		#if HAVE_OPENSSL
		EVP_CIPHER_CTX *ctx;
		HMAC_CTX *hmac_ctx;
		u_char digest[EVP_MAX_MD_SIZE];
		u_char session_key[32];
		u_char session_salt[14];
		#endif
		#if HAVE_LIBSRTP
		srtp_t srtp_ctx;
		srtp_policy_t policy;
		u_char policy_key[46];
		#endif
	};
public:
	RTPsecure(eMode mode, class Call *call, class CallBranch *c_branch, int index_ip_port, bool local = false, bool verify_only = false);
	~RTPsecure();
	bool setCryptoConfig(u_int64_t time_us);
	bool addCryptoConfig(unsigned tag, const char *suite, const char *sdes, u_int64_t from_time_us);
	bool existsNewerCryptoConfig(u_int64_t time_us);
	inline bool need_prepare_decrypt() {
		return(!cryptoConfigVector.size());
	}
	void prepare_decrypt(vmIP saddr, vmIP daddr, vmPort sport, vmPort dport, bool callFromRtcp, u_int64_t time_us);
	bool is_dtls();
	bool decrypt_rtp(u_char *data, unsigned *data_len, u_char *payload, unsigned *payload_len, u_int64_t time_us,
			 vmIP saddr, vmIP daddr, vmPort sport, vmPort dport, class RTP *stream);
	bool decrypt_rtp_native(u_char *data, unsigned *data_len, u_char *payload, unsigned *payload_len);
	bool decrypt_rtp_libsrtp(u_char *data, unsigned *data_len, u_char *payload, unsigned *payload_len);
	bool decrypt_rtcp(u_char *data, unsigned *data_len, u_int64_t time_us,
			  vmIP saddr = 0, vmIP daddr = 0, vmPort sport = 0, vmPort dport = 0);
	bool decrypt_rtcp_native(u_char *data, unsigned *data_len);
	bool decrypt_rtcp_libsrtp(u_char *data, unsigned *data_len);
	void setError(eError error);
	void clearError();
	bool isOK() {
		return(error == err_na);
	}
	bool isVerifyOnly() {
		return(verify_only);
	}
	void setVerifyOnly(bool verify_only) {
		if(this->verify_only != verify_only && mode == mode_libsrtp) {
			term();
		}
		if(this->verify_only && !verify_only) {
			if(!(local && rtp_seq_init && mode == mode_native)) {
				rtp_seq_init = false;
				rtp_seq = 0;
				rtp_roc = 0;
			}
			rtp_roc_ok.clear();
			rtp_find_roc_attempts.clear();
		}
		this->verify_only = verify_only;
	}
	inline void trackRtpSeq(uint16_t seq) {
		if(local && rtp_seq_init && mode == mode_native) {
			uint16_t delta = (uint16_t)(seq - rtp_seq);
			if(delta > 0 && delta < 3000) {
				if(seq < rtp_seq) {
					++rtp_roc;
				}
				rtp_seq = seq;
			}
		}
	}
	bool isOK_decrypt_rtp(unsigned failed_tolerance = 0) {
		return(decrypt_rtp_ok > 0 || decrypt_rtp_failed <= failed_tolerance);
	}
	bool isOK_decrypt_rtcp() {
		return(decrypt_rtcp_ok > 0 || decrypt_rtcp_failed == 0);
	}
	static bool isOkCryptoSuite(const char *crypto_suite);
	static int getTagSize(const char *crypto_suite);
private:
	bool init();
	bool init_native();
	bool init_libsrtp();
	void term();
	bool rtpDecrypt(u_char *payload, unsigned payload_len, uint16_t seq, uint32_t ssrc);
	bool rtcpDecrypt(u_char *data, unsigned data_len);
	bool rtpDecryptAead(u_char *data, unsigned data_len, u_char *payload, unsigned payload_len, 
			    uint16_t seq, uint32_t ssrc, uint32_t roc,
			    u_char *decrypted, unsigned *decrypted_len);
	bool rtcpDecryptAead(u_char *data, unsigned data_len,
			     u_char *decrypted, unsigned *decrypted_len);
	int rtp_decrypt(u_char *data, unsigned data_len, uint32_t ssrc, uint32_t roc, uint16_t seq);
	int rtcp_decrypt(u_char *data, unsigned data_len, uint32_t ssrc, uint32_t index);
	uint32_t compute_rtp_roc(uint16_t seq);
	u_char *rtp_digest(u_char *data, size_t data_len, uint32_t roc);
	u_char *rtcp_digest(u_char *data, size_t data_len);
	#if HAVE_OPENSSL
	int do_derive(EVP_CIPHER_CTX *ctx, u_char *r, unsigned rlen, uint8_t label, u_char *out, unsigned outlen);
	int do_ctr_crypt(EVP_CIPHER_CTX *ctx, u_char *ctr, u_char *data, unsigned len);
	void derive_key_aead(u_char *master_key, u_char *master_salt, uint8_t label, u_char *out, unsigned out_len);
	void compute_aead_iv(u_char *salt, uint32_t ssrc, uint16_t seq, uint32_t roc, u_char *out_iv);
	void compute_aead_iv_rtcp(u_char *salt, uint32_t ssrc, uint32_t index, u_char *out_iv);
	#endif
	uint16_t get_seq_rtp(u_char *data) {
		return(htons(*(uint16_t*)(data + 2)));
	}
	uint32_t get_ssrc_rtp(u_char *data) {
		return(htonl(*(uint32_t*)(data + 8)));
	}
	uint32_t get_ssrc_rtcp(u_char *data) {
		return(htonl(*(uint32_t*)(data + 4)));
	}
	unsigned tag_size() {
	       return(cryptoConfigVector[cryptoConfigActiveIndex].tag_size);
	}
	unsigned rtcp_tag_size() {
	       return(!is_aead() && tag_size() == 4 ? 10 : tag_size());
	}
	unsigned key_size() {
	       return(cryptoConfigVector[cryptoConfigActiveIndex].key_size);
	}
	u_char *key_salt() {
	       return(cryptoConfigVector[cryptoConfigActiveIndex].key_salt);
	}
	u_char *key() {
	       return(cryptoConfigVector[cryptoConfigActiveIndex].key);
	}
	u_char *salt() {
	       return(cryptoConfigVector[cryptoConfigActiveIndex].salt);
	}
	unsigned key_len() {
	       return(cryptoConfigVector[cryptoConfigActiveIndex].key_len());
	}
	unsigned salt_len() {
	       return(cryptoConfigVector[cryptoConfigActiveIndex].salt_len());
	}
	bool is_aead() {
	       return(cryptoConfigVector[cryptoConfigActiveIndex].is_aead);
	}
	bool is_aead_aes_256_gcm() {
		return is_aead() && key_size() == 256;
	}
	static void missingOpensslLogForAead();
	static void missingLibSrtpLog();
private:
	eMode mode;
	Call *call;
	CallBranch *c_branch;
	int index_ip_port;
	bool local;
	bool verify_only;
	vector<sCryptoConfig> cryptoConfigVector;
	unsigned cryptoConfigCallVersion;
	unsigned cryptoConfigActiveIndex;
	uint32_t rtcp_index;
	uint32_t rtp_roc;
	map<int, bool> rtp_roc_ok;
	uint16_t rtp_find_roc_max;
	map<int, uint16_t> rtp_find_roc_attempts;
	uint16_t rtp_find_roc_attempts_max;
	uint16_t rtp_seq;
	uint16_t rtp_rcc;
	bool rtp_seq_init;
	sDecrypt *rtp;
	sDecrypt *rtcp;
	eError error;
	int rtcp_unencrypt_header_len;
	int rtcp_unencrypt_footer_len;
	unsigned decrypt_rtp_ok;
	unsigned decrypt_rtp_failed;
	unsigned decrypt_rtcp_ok;
	unsigned decrypt_rtcp_failed;
	u_int64_t last_client_random_at_us;
	unsigned last_client_random_attempts;
friend class RTP;
friend class Call;
};


#endif //VM_SRTP_H
