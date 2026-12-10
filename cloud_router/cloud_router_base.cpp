#include "cloud_router_base.h"

#include <netdb.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <iostream>
#include <sstream>
#include <syslog.h>
#include <stdio.h>
#include <stdarg.h>
#include <errno.h>
#include <sys/poll.h>
#include <sys/socket.h>


extern bool CR_TERMINATE();
extern void CR_SET_TERMINATE();
extern sCloudRouterVerbose& CR_VERBOSE();
extern bool opt_socket_use_poll;
extern cResolver resolver;

extern void hexdump(u_char *data, unsigned size);

cRsa::cRsa() {
	#if defined(HAVE_OPENSSL) && OPENSSL_VERSION_NUMBER >= 0x10100000L
	priv_pkey = NULL;
	pub_pkey = NULL;
	padding = RSA_PKCS1_PADDING;
	#elif defined(HAVE_OPENSSL)
	priv_rsa = NULL;
	pub_rsa = NULL;
	padding = RSA_PKCS1_PADDING;
	#else
	priv_rsa = NULL;
	pub_rsa = NULL;
	padding = 0;
	#endif
}

cRsa::cRsa(const cRsa &other) {
	priv_key = other.priv_key;
	pub_key_gener = other.pub_key_gener;
	pub_key = other.pub_key;
	padding = other.padding;
	#if defined(HAVE_OPENSSL) && OPENSSL_VERSION_NUMBER >= 0x10100000L
	priv_pkey = (other.priv_pkey && EVP_PKEY_up_ref(other.priv_pkey) == 1) ? other.priv_pkey : NULL;
	pub_pkey = (other.pub_pkey && EVP_PKEY_up_ref(other.pub_pkey) == 1) ? other.pub_pkey : NULL;
	#else
	priv_rsa = NULL;
	pub_rsa = NULL;
	#endif
}

cRsa &cRsa::operator=(const cRsa &other) {
	if(this != &other) {
		clear();
		priv_key = other.priv_key;
		pub_key_gener = other.pub_key_gener;
		pub_key = other.pub_key;
		padding = other.padding;
		#if defined(HAVE_OPENSSL) && OPENSSL_VERSION_NUMBER >= 0x10100000L
		if(other.priv_pkey && EVP_PKEY_up_ref(other.priv_pkey) == 1) {
			priv_pkey = other.priv_pkey;
		}
		if(other.pub_pkey && EVP_PKEY_up_ref(other.pub_pkey) == 1) {
			pub_pkey = other.pub_pkey;
		}
		#endif
	}
	return(*this);
}

cRsa::~cRsa() {
	clear();
}

void cRsa::clear() {
	#if defined(HAVE_OPENSSL) && OPENSSL_VERSION_NUMBER >= 0x10100000L
	if(priv_pkey) {
		EVP_PKEY_free(priv_pkey);
		priv_pkey = NULL;
	}
	if(pub_pkey) {
		EVP_PKEY_free(pub_pkey);
		pub_pkey = NULL;
	}
	#elif defined(HAVE_OPENSSL)
	if(priv_rsa) {
		RSA_free(priv_rsa);
		priv_rsa = NULL;
	}
	if(pub_rsa) {
		RSA_free(pub_rsa);
		pub_rsa = NULL;
	}
	#endif
	if(!priv_key.empty()) {
		#ifdef HAVE_OPENSSL
		OPENSSL_cleanse(&priv_key[0], priv_key.size());
		#endif
		priv_key.clear();
	}
	pub_key_gener.clear();
	pub_key.clear();
}

void cRsa::setPubKey(string pub_key) {
	#if defined(HAVE_OPENSSL) && OPENSSL_VERSION_NUMBER >= 0x10100000L
	if(pub_pkey) {
		EVP_PKEY_free(pub_pkey);
		pub_pkey = NULL;
	}
	#elif defined(HAVE_OPENSSL)
	if(pub_rsa) {
		RSA_free(pub_rsa);
		pub_rsa = NULL;
	}
	#endif
	this->pub_key = pub_key;
}

void cRsa::generate_keys(unsigned keylen) {
	#if defined(HAVE_OPENSSL) && OPENSSL_VERSION_NUMBER >= 0x10100000L
	ERR_clear_error();
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
	if(!ctx) {
		return;
	}
	EVP_PKEY *pkey = NULL;
	if(EVP_PKEY_keygen_init(ctx) <= 0 ||
	   EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, (int)keylen) <= 0 ||
	   EVP_PKEY_keygen(ctx, &pkey) <= 0 || !pkey) {
		EVP_PKEY_CTX_free(ctx);
		return;
	}
	EVP_PKEY_CTX_free(ctx);
	clear();
	// priv key
	BIO *priv_key_bio = BIO_new(BIO_s_mem());
	if(priv_key_bio) {
		if(PEM_write_bio_PrivateKey(priv_key_bio, pkey, NULL, NULL, 0, NULL, NULL) == 1) {
			int priv_key_length = BIO_pending(priv_key_bio);
			if(priv_key_length > 0) {
				priv_key.resize((size_t)priv_key_length);
				int read_len = BIO_read(priv_key_bio, &priv_key[0], priv_key_length);
				if(read_len > 0) {
					priv_key.resize((size_t)read_len);
				} else {
					priv_key.clear();
				}
			}
		}
		BIO_free_all(priv_key_bio);
	}
	// pub key (SubjectPublicKeyInfo: -----BEGIN PUBLIC KEY-----)
	BIO *pub_key_bio = BIO_new(BIO_s_mem());
	if(pub_key_bio) {
		if(PEM_write_bio_PUBKEY(pub_key_bio, pkey) == 1) {
			int pub_key_length = BIO_pending(pub_key_bio);
			if(pub_key_length > 0) {
				pub_key_gener.resize((size_t)pub_key_length);
				int read_len = BIO_read(pub_key_bio, &pub_key_gener[0], pub_key_length);
				if(read_len > 0) {
					pub_key_gener.resize((size_t)read_len);
					pub_key = pub_key_gener;
				} else {
					pub_key_gener.clear();
				}
			}
		}
		BIO_free_all(pub_key_bio);
	}
	if(priv_key.empty() || pub_key.empty()) {
		EVP_PKEY_free(pkey);
		clear();
		return;
	}
	priv_pkey = pkey;
	if(EVP_PKEY_up_ref(pkey) == 1) {
		pub_pkey = pkey;
	}
	#elif defined(HAVE_OPENSSL)
	#if __GNUC__ >= 8
	#pragma GCC diagnostic push
	#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
	#endif
	RSA *rsa = RSA_generate_key(keylen, RSA_F4, 0, 0);
	#if __GNUC__ >= 8
	#pragma GCC diagnostic pop
	#endif
	if(!rsa) {
		return;
	}
	clear();
	// priv key
	BIO *priv_key_bio = BIO_new(BIO_s_mem());
	if(priv_key_bio) {
		PEM_write_bio_RSAPrivateKey(priv_key_bio, rsa, NULL, NULL, 0, NULL, NULL);
		int priv_key_length = BIO_pending(priv_key_bio);
		if(priv_key_length > 0) {
			char *priv_key_buffer = new FILE_LINE(0) char[priv_key_length];
			BIO_read(priv_key_bio, priv_key_buffer, priv_key_length);
			priv_key = string(priv_key_buffer, priv_key_length);
			delete [] priv_key_buffer;
		}
		BIO_free_all(priv_key_bio);
	}
	// pub key
	BIO *pub_key_bio = BIO_new(BIO_s_mem());
	if(pub_key_bio) {
		PEM_write_bio_RSA_PUBKEY(pub_key_bio, rsa);
		int pub_key_length = BIO_pending(pub_key_bio);
		if(pub_key_length > 0) {
			char *pub_key_buffer = new FILE_LINE(0) char[pub_key_length];
			BIO_read(pub_key_bio, pub_key_buffer, pub_key_length);
			pub_key_gener = string(pub_key_buffer, pub_key_length);
			pub_key = pub_key_gener;
			delete [] pub_key_buffer;
		}
		BIO_free_all(pub_key_bio);
	}
	RSA_free(rsa);
	#endif
}

#if defined(HAVE_OPENSSL) && OPENSSL_VERSION_NUMBER >= 0x10100000L
EVP_PKEY *cRsa::create_pkey(const char *key, eTypeKey typeKey) {
	if(!key || !*key) {
		return(NULL);
	}
	BIO *key_bio = BIO_new_mem_buf((void*)key, -1);
	if(!key_bio) {
		return(NULL);
	}
	EVP_PKEY *pkey = NULL;
	if(typeKey == _private) {
		pkey = PEM_read_bio_PrivateKey(key_bio, NULL, NULL, NULL);
	} else {
		pkey = PEM_read_bio_PUBKEY(key_bio, NULL, NULL, NULL);
	}
	BIO_free_all(key_bio);
	return(pkey);
}

EVP_PKEY *cRsa::create_pkey(eTypeKey typeKey) {
	EVP_PKEY *pkey = create_pkey(typeKey == _private ? priv_key.c_str() : pub_key.c_str(), typeKey);
	if(pkey) {
		if(typeKey == _private) {
			if(priv_pkey) {
				EVP_PKEY_free(priv_pkey);
			}
			priv_pkey = pkey;
		} else {
			if(pub_pkey) {
				EVP_PKEY_free(pub_pkey);
			}
			pub_pkey = pkey;
		}
	}
	return(pkey);
}
#else
RSA *cRsa::create_rsa(const char *key, eTypeKey typeKey) {
	#ifdef HAVE_OPENSSL
	if(!key || !*key) {
		return(NULL);
	}
	BIO *key_bio = BIO_new_mem_buf((void*)key, -1);
	if(!key_bio) {
		return(NULL);
	}
	RSA *rsa = NULL;
	if(typeKey == _private) {
		rsa = PEM_read_bio_RSAPrivateKey(key_bio, &rsa, NULL, NULL);
	} else {
		rsa = PEM_read_bio_RSA_PUBKEY(key_bio, &rsa, NULL, NULL);
	}
	BIO_free_all(key_bio);
	return(rsa);
	#else
	return(NULL);
	#endif
}

RSA *cRsa::create_rsa(eTypeKey typeKey) {
	#ifdef HAVE_OPENSSL
	RSA *rsa = create_rsa(typeKey == _private ? priv_key.c_str() : pub_key.c_str(), typeKey);
	if(rsa) {
		if(typeKey == _private) {
			if(priv_rsa) {
				RSA_free(priv_rsa);
			}
			priv_rsa = rsa;
		} else {
			if(pub_rsa) {
				RSA_free(pub_rsa);
			}
			pub_rsa = rsa;
		}
	}
	return(rsa);
	#else
	return(NULL);
	#endif
}
#endif

bool cRsa::public_encrypt(u_char **data, size_t *datalen, bool destroyOldData) {
	if(!data || !*data || !datalen || !*datalen) {
		return(false);
	}
	#if defined(HAVE_OPENSSL) && OPENSSL_VERSION_NUMBER >= 0x10100000L
	ERR_clear_error();
	if(!pub_pkey && !create_pkey(_public)) {
		return(false);
	}
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pub_pkey, NULL);
	if(!ctx) {
		return(false);
	}
	size_t outlen = 0;
	if(EVP_PKEY_encrypt_init(ctx) <= 0 ||
	   EVP_PKEY_CTX_set_rsa_padding(ctx, padding) <= 0 ||
	   EVP_PKEY_encrypt(ctx, NULL, &outlen, *data, *datalen) <= 0 ||
	   outlen == 0) {
		EVP_PKEY_CTX_free(ctx);
		return(false);
	}
	u_char *data_enc = new FILE_LINE(0) u_char[outlen];
	if(EVP_PKEY_encrypt(ctx, data_enc, &outlen, *data, *datalen) <= 0 || outlen == 0) {
		EVP_PKEY_CTX_free(ctx);
		delete [] data_enc;
		return(false);
	}
	EVP_PKEY_CTX_free(ctx);
	if(destroyOldData) {
		delete [] *data;
	}
	*data = data_enc;
	*datalen = outlen;
	return(true);
	#elif defined(HAVE_OPENSSL)
	if(!pub_rsa) {
		if(!create_rsa(_public)) {
			return(false);
		}
	}
	u_char *data_enc = new FILE_LINE(0) u_char[*datalen * 2 + 1000];
	int data_enc_len = RSA_public_encrypt(*datalen, *data, data_enc, pub_rsa, padding);
	if(data_enc_len <= 0) {
		delete [] data_enc;
		return(false);
	}
	if(destroyOldData) {
		delete [] *data;
	}
	*data  = data_enc;
	*datalen = data_enc_len;
	return(true);
	#else
	return(false);
	#endif
}

bool cRsa::private_decrypt(u_char **data, size_t *datalen, bool destroyOldData) {
	if(!data || !*data || !datalen || !*datalen) {
		return(false);
	}
	#if defined(HAVE_OPENSSL) && OPENSSL_VERSION_NUMBER >= 0x10100000L
	ERR_clear_error();
	if(!priv_pkey && !create_pkey(_private)) {
		return(false);
	}
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(priv_pkey, NULL);
	if(!ctx) {
		return(false);
	}
	size_t outlen = 0;
	if(EVP_PKEY_decrypt_init(ctx) <= 0 ||
	   EVP_PKEY_CTX_set_rsa_padding(ctx, padding) <= 0 ||
	   EVP_PKEY_decrypt(ctx, NULL, &outlen, *data, *datalen) <= 0 ||
	   outlen == 0) {
		EVP_PKEY_CTX_free(ctx);
		return(false);
	}
	u_char *data_dec = new FILE_LINE(0) u_char[outlen];
	if(EVP_PKEY_decrypt(ctx, data_dec, &outlen, *data, *datalen) <= 0 || outlen == 0) {
		EVP_PKEY_CTX_free(ctx);
		delete [] data_dec;
		return(false);
	}
	EVP_PKEY_CTX_free(ctx);
	if(destroyOldData) {
		delete [] *data;
	}
	*data = data_dec;
	*datalen = outlen;
	return(true);
	#elif defined(HAVE_OPENSSL)
	if(!priv_rsa) {
		if(!create_rsa(_private)) {
			return(false);
		}
	}
	u_char *data_dec = new FILE_LINE(0) u_char[*datalen * 2 + 1000];
	int data_dec_len = RSA_private_decrypt(*datalen, *data, data_dec, priv_rsa, padding);
	if(data_dec_len <= 0) {
		delete [] data_dec;
		return(false);
	}
	if(destroyOldData) {
		delete [] *data;
	}
	*data  = data_dec;
	*datalen = data_dec_len;
	return(true);
	#else
	return(false);
	#endif
}
 
bool cRsa::private_encrypt(u_char **data, size_t *datalen, bool destroyOldData) {
	if(!data || !*data || !datalen || !*datalen) {
		return(false);
	}
	#if defined(HAVE_OPENSSL) && OPENSSL_VERSION_NUMBER >= 0x10100000L
	ERR_clear_error();
	if(!priv_pkey && !create_pkey(_private)) {
		return(false);
	}
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(priv_pkey, NULL);
	if(!ctx) {
		return(false);
	}
	size_t outlen = 0;
	if(EVP_PKEY_sign_init(ctx) <= 0 ||
	   EVP_PKEY_CTX_set_rsa_padding(ctx, padding) <= 0 ||
	   EVP_PKEY_sign(ctx, NULL, &outlen, *data, *datalen) <= 0 ||
	   outlen == 0) {
		EVP_PKEY_CTX_free(ctx);
		return(false);
	}
	u_char *data_enc = new FILE_LINE(0) u_char[outlen];
	if(EVP_PKEY_sign(ctx, data_enc, &outlen, *data, *datalen) <= 0 || outlen == 0) {
		EVP_PKEY_CTX_free(ctx);
		delete [] data_enc;
		return(false);
	}
	EVP_PKEY_CTX_free(ctx);
	if(destroyOldData) {
		delete [] *data;
	}
	*data = data_enc;
	*datalen = outlen;
	return(true);
	#elif defined(HAVE_OPENSSL)
	if(!priv_rsa) {
		if(!create_rsa(_private)) {
			return(false);
		}
	}
	u_char *data_enc = new FILE_LINE(0) u_char[*datalen * 2 + 1000];
	int data_enc_len = RSA_private_encrypt(*datalen, *data, data_enc, priv_rsa, padding);
	if(data_enc_len <= 0) {
		delete [] data_enc;
		return(false);
	}
	if(destroyOldData) {
		delete [] *data;
	}
	*data  = data_enc;
	*datalen = data_enc_len;
	return(true);
	#else
	return(false);
	#endif
}

bool cRsa::public_decrypt(u_char **data, size_t *datalen, bool destroyOldData) {
	if(!data || !*data || !datalen || !*datalen) {
		return(false);
	}
	#if defined(HAVE_OPENSSL) && OPENSSL_VERSION_NUMBER >= 0x10100000L
	ERR_clear_error();
	if(!pub_pkey && !create_pkey(_public)) {
		return(false);
	}
	EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(pub_pkey, NULL);
	if(!ctx) {
		return(false);
	}
	size_t outlen = 0;
	if(EVP_PKEY_verify_recover_init(ctx) <= 0 ||
	   EVP_PKEY_CTX_set_rsa_padding(ctx, padding) <= 0 ||
	   EVP_PKEY_verify_recover(ctx, NULL, &outlen, *data, *datalen) <= 0 ||
	   outlen == 0) {
		EVP_PKEY_CTX_free(ctx);
		return(false);
	}
	u_char *data_dec = new FILE_LINE(0) u_char[outlen];
	if(EVP_PKEY_verify_recover(ctx, data_dec, &outlen, *data, *datalen) <= 0 || outlen == 0) {
		EVP_PKEY_CTX_free(ctx);
		delete [] data_dec;
		return(false);
	}
	EVP_PKEY_CTX_free(ctx);
	if(destroyOldData) {
		delete [] *data;
	}
	*data = data_dec;
	*datalen = outlen;
	return(true);
	#elif defined(HAVE_OPENSSL)
	if(!pub_rsa) {
		if(!create_rsa(_public)) {
			return(false);
		}
	}
	u_char *data_dec = new FILE_LINE(0) u_char[*datalen * 2 + 1000];
	int data_dec_len = RSA_public_decrypt(*datalen, *data, data_dec, pub_rsa, padding);
	if(data_dec_len <= 0) {
		delete [] data_dec;
		return(false);
	}
	if(destroyOldData) {
		delete [] *data;
	}
	*data  = data_dec;
	*datalen = data_dec_len;
	return(true);
	#else
	return(false);
	#endif
}

string cRsa::getError() {
	#ifdef HAVE_OPENSSL
	#if OPENSSL_VERSION_NUMBER < 0x10100000L
	ERR_load_crypto_strings();
	#endif
	char error_buffer[256];
	ERR_error_string_n(ERR_get_error(), error_buffer, sizeof(error_buffer));
	return(string(error_buffer));
	#else
	return("openssl library is not present");
	#endif
}


void cAesKey::generate_keys() {
	static const char alphabet[] = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
	const unsigned alphabet_len = sizeof(alphabet) - 1;
	u_char rnd[48];
	bool ok_rnd = false;
	#ifdef HAVE_OPENSSL
	ok_rnd = (RAND_bytes(rnd, sizeof(rnd)) == 1);
	#endif
	if(!ok_rnd) {
		unsigned int seed = (unsigned int)(getTimeUS() ^ ((u_int64_t)get_unix_tid() << 16));
		for(size_t i = 0; i < sizeof(rnd); i++) {
			rnd[i] = (u_char)(rand_r(&seed) & 0xFF);
		}
	}
	ckey.resize(32);
	for(int i = 0; i < 32; i++) {
		ckey[i] = alphabet[rnd[i] % alphabet_len];
	}
	ivec.resize(16);
	for(int i = 0; i < 16; i++) {
		ivec[i] = alphabet[rnd[32 + i] % alphabet_len];
	}
}

cAes::cAes() {
	ctx_enc = NULL;
	ctx_dec = NULL;
}

cAes::cAes(const cAes &other) {
	ctx_enc = NULL;
	ctx_dec = NULL;
	key = other.key;
	cipher = other.cipher;
}

cAes &cAes::operator=(const cAes &other) {
	if(this != &other) {
		destroyCtxEnc();
		destroyCtxDec();
		key = other.key;
		cipher = other.cipher;
	}
	return(*this);
}

cAes::~cAes() {
	destroyCtxEnc();
	destroyCtxDec();
}

#ifdef HAVE_OPENSSL
const EVP_CIPHER *cAes::getCipher() {
	const EVP_CIPHER *rslt = NULL;
	if(!cipher.empty()) {
		rslt = EVP_get_cipherbyname(cipher.c_str());
	}
	if(!rslt) {
		rslt = EVP_aes_128_cbc();
	}
	return(rslt);
}

static bool aesInitCtx(EVP_CIPHER_CTX **ctx, const EVP_CIPHER *c, const cAesKey &key, bool encrypt) {
	if(!c) {
		return(false);
	}
	int key_len = EVP_CIPHER_key_length(c);
	int iv_len = EVP_CIPHER_iv_length(c);
	if(key_len < 0 || key_len > EVP_MAX_KEY_LENGTH || iv_len < 0 || iv_len > EVP_MAX_IV_LENGTH ||
	   (key_len > 0 && key.ckey.empty()) || (iv_len > 0 && key.ivec.empty())) {
		return(false);
	}
	*ctx = EVP_CIPHER_CTX_new();
	if(!*ctx) {
		return(false);
	}
	u_char key_buf[EVP_MAX_KEY_LENGTH];
	u_char iv_buf[EVP_MAX_IV_LENGTH];
	memset(key_buf, 0, sizeof(key_buf));
	memset(iv_buf, 0, sizeof(iv_buf));
	if(key_len > 0) {
		memcpy(key_buf, key.ckey.data(), min<size_t>(key.ckey.size(), (size_t)key_len));
	}
	if(iv_len > 0) {
		memcpy(iv_buf, key.ivec.data(), min<size_t>(key.ivec.size(), (size_t)iv_len));
	}
	int ok = encrypt ? EVP_EncryptInit_ex(*ctx, c, NULL, key_len > 0 ? key_buf : NULL, iv_len > 0 ? iv_buf : NULL)
			 : EVP_DecryptInit_ex(*ctx, c, NULL, key_len > 0 ? key_buf : NULL, iv_len > 0 ? iv_buf : NULL);
	OPENSSL_cleanse(key_buf, sizeof(key_buf));
	OPENSSL_cleanse(iv_buf, sizeof(iv_buf));
	if(!ok) {
		ERR_clear_error();
		EVP_CIPHER_CTX_free(*ctx);
		*ctx = NULL;
		return(false);
	}
	return(true);
}
#endif

bool cAes::encrypt(u_char *data, size_t datalen, u_char **data_enc, size_t *datalen_enc, bool final) {
	#ifdef HAVE_OPENSSL
	*data_enc = NULL;
	*datalen_enc = 0;
	ERR_clear_error();
	if(!ctx_enc) {
		if(!data && final) {
			return(true);
		}
		if(!aesInitCtx(&ctx_enc, getCipher(), key, true)) {
			return(false);
		}
	}
	*data_enc = new FILE_LINE(0) u_char[datalen + 64];
	int datalen_enc_part1 = 0;
	int datalen_enc_part2 = 0;
	if(datalen) {
		if(!EVP_EncryptUpdate(ctx_enc, *data_enc, &datalen_enc_part1, data, datalen)) {
			ERR_clear_error();
			delete [] *data_enc;
			*data_enc = NULL;
			destroyCtxEnc();
			return(false);
		}
	}
	if(final) {
		if(!EVP_EncryptFinal_ex(ctx_enc, *data_enc + datalen_enc_part1, &datalen_enc_part2)) {
			ERR_clear_error();
			delete [] *data_enc;
			*data_enc = NULL;
			destroyCtxEnc();
			return(false);
		}
		destroyCtxEnc();
	}
	*datalen_enc = datalen_enc_part1 + datalen_enc_part2;
	if(!*datalen_enc) {
		delete [] *data_enc;
		*data_enc = NULL;
	}
	return(true);
	#else
	return(false);
	#endif
}

bool cAes::decrypt(u_char *data, size_t datalen, u_char **data_dec, size_t *datalen_dec, bool final) {
	#ifdef HAVE_OPENSSL
	*data_dec = NULL;
	*datalen_dec = 0;
	ERR_clear_error();
	if(!ctx_dec) {
		if(!data && final) {
			return(true);
		}
		if(!aesInitCtx(&ctx_dec, getCipher(), key, false)) {
			return(false);
		}
	}
	*data_dec = new FILE_LINE(0) u_char[datalen + 64];
	int datalen_dec_part1 = 0;
	int datalen_dec_part2 = 0;
	if(datalen) {
		if(!EVP_DecryptUpdate(ctx_dec, *data_dec, &datalen_dec_part1, data, datalen)) {
			unsigned long err_code = ERR_get_error();
			if(err_code) {
				char err_msg[256];
				ERR_error_string_n(err_code, err_msg, sizeof(err_msg));
				syslog(LOG_ERR, "Error in decrypt: %s (%lu)\n", err_msg, err_code);
			}
			ERR_clear_error();
			delete [] *data_dec;
			*data_dec = NULL;
			destroyCtxDec();
			return(false);
		}
	}
	if(final) {
		if(!EVP_DecryptFinal_ex(ctx_dec, *data_dec + datalen_dec_part1, &datalen_dec_part2)) {
			unsigned long err_code = ERR_get_error();
			if(err_code) {
				char err_msg[256];
				ERR_error_string_n(err_code, err_msg, sizeof(err_msg));
				syslog(LOG_ERR, "Error in decrypt: %s (%lu)\n", err_msg, err_code);
			}
			ERR_clear_error();
			delete [] *data_dec;
			*data_dec = NULL;
			destroyCtxDec();
			return(false);
		}
		destroyCtxDec();
	}
	*datalen_dec = datalen_dec_part1 + datalen_dec_part2;
	if(!*datalen_dec) {
		delete [] *data_dec;
		*data_dec = NULL;
	}
	return(true);
	#else
	return(false);
	#endif
}

string cAes::getError() {
	#ifdef HAVE_OPENSSL
	char *error_buffer = new FILE_LINE(0) char[1000];
	ERR_load_crypto_strings();
	ERR_error_string(ERR_get_error(), error_buffer);
	string error = error_buffer;
	delete [] error_buffer;
	return(error);
	#else
	return("openssl library is not present");
	#endif
}

void cAes::destroyCtxEnc() {
	#ifdef HAVE_OPENSSL
	if(ctx_enc) {
		EVP_CIPHER_CTX_free(ctx_enc);
		ctx_enc = NULL;
	}
	#endif
}

void cAes::destroyCtxDec() {
	#ifdef HAVE_OPENSSL
	if(ctx_dec) {
		EVP_CIPHER_CTX_free(ctx_dec);
		ctx_dec = NULL;
	}
	#endif
}


void sHosts::parse(bool ifEmptyHosts) {
	if(!isSet()) {
		return;
	}
	if(ifEmptyHosts && size() > 0) {
		return;
	}
	vector<string> hosts_v = split(hosts_str.c_str(), split(",|;", "|"), true);
	hosts.clear();
	for(unsigned i = 0; i < hosts_v.size(); i++) {
		sHost host;
		host.host = hosts_v[i].find('/') != string::npos ? hosts_v[i].substr(0, hosts_v[i].find('/')) : hosts_v[i];
		hosts.push_back(host);
	}
}

void sHosts::resolve() {
	for(unsigned i = 0; i < hosts.size(); i++) {
		resolver.resolve(hosts[i].host.c_str(), &hosts[i].ips);
	}
}


cSocket::cSocket(const char *name, bool autoClose) {
	if(name) {
		this->name = name;
	}
	this->autoClose = autoClose;
	port = 0;
	udp = false;
	need_local_ip_port = false;
	ip.clear();
	handle = -1;
	enableWriteReconnect = false;
	terminate = false;
	error = _se_na;
	writeEncPos = 0;
	readDecPos = 0;
	lastTimeOkRead = 0;
	lastTimeOkWrite = 0;
}

cSocket::~cSocket() {
	if(autoClose) {
		close();
	}
}

void cSocket::setHostPort(string host, u_int16_t port) {
	this->host = host.find('/') != string::npos ? host.substr(0, host.find('/')) : host;
	this->port = port;
}

void cSocket::setHostsPort(sHosts hosts, u_int16_t port) {
	this->hosts = hosts;
	this->port = port;
}

void cSocket::setUdp(bool udp) {
	this->udp = udp;
}

void cSocket::setNeedLocalIpPort(bool need_local_ip_port) {
	this->need_local_ip_port = need_local_ip_port;
}

void cSocket::setXorKey(string xor_key) {
	this->xor_key = xor_key;
}

bool cSocket::connect(unsigned loopSleepS) {
	if(CR_VERBOSE().socket_connect) {
		ostringstream verbstr;
		verbstr << "try connect (" << name << ")"
			<< " - " << getHostPort();
		syslog(LOG_INFO, "%s", verbstr.str().c_str());
	}
	hosts.parse(true);
	bool rslt = true;
	unsigned passCounter = 0;
	do {
		++passCounter;
		if(passCounter > 1 && loopSleepS) {
			sleep(loopSleepS);
		}
		vector<vmIP> ips_failed;
		bool ok_connect = false;
		bool ok_resolve = false;
		for(uint host_i = 0; host_i < (hosts.isSet() ? hosts.size() : 1) && !ok_connect; host_i++) {
			string _host = hosts.isSet() ? hosts.hosts[host_i].host : host;
			std::vector<vmIP> ips;
			string ip_scope;
			resolver.resolve(_host.c_str(), &ips, 0, cResolver::_typeResolve_default, 0, &ip_scope);
			if(ips.size()) {
				ok_resolve = true;
			} else {
				continue;
			}
			for(uint ip_i = 0; ip_i < ips.size() && !ok_connect; ip_i++) {
				clearError();
				ip = ips[ip_i];
				int pass_call_socket_create = 0;
				do {
					handle = socket_create(ip, !udp ? SOCK_STREAM : SOCK_DGRAM, !udp ? IPPROTO_TCP : IPPROTO_UDP);
					++pass_call_socket_create;
				} while(handle == 0 && pass_call_socket_create < 5);
				if(handle == -1) {
					if(CR_VERBOSE().socket_connect) {
						ostringstream verbstr;
						verbstr << "cannot create socket (" << name << ")";
						syslog(LOG_ERR, "%s", verbstr.str().c_str());
					}
				} else if(socket_connect(handle, ip, port, ip_scope.c_str()) == -1) {
					if(CR_VERBOSE().socket_connect) {
						ostringstream verbstr;
						verbstr << "failed to connect to server [" << _host << "] resolved to ip "
							<< ip.getString() << " error:[" << strerror(errno) << "] (" << name << ")";
						syslog(LOG_ERR, "%s", verbstr.str().c_str());
					}
					ips_failed.push_back(ip);
					close();
				} else {
					ok_connect = true;
					if(hosts.isSet()) {
						hosts.active_host_index = host_i;
					}
				}
			}
		}
		if(!ok_resolve) {
			setError("failed resolve %s %s", 
				 getHostsNumber() > 1 ? "hosts" : "host",
				 getHosts().c_str());
			rslt = false;
			continue;
		}
		if(ok_connect) {
			if(!udp) {
				int on = 1;
				setsockopt(handle, IPPROTO_TCP, TCP_NODELAY, &on, sizeof(int));
				setsockopt(handle, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof(int));
				int flags = fcntl(handle, F_GETFL, 0);
				if(flags >= 0) {
					fcntl(handle, F_SETFL, flags | O_NONBLOCK);
				}
			}
			if(CR_VERBOSE().socket_connect) {
				ostringstream verbstr;
				verbstr << "OK connect (" << name << ")"
					<< " - " << getHostPort()
					<< " handle " << handle
					<< " local ip:port " << getLocalIPL().getString() << " : " << getLocalPort().getString();
				syslog(LOG_INFO, "%s", verbstr.str().c_str());
			}
			rslt = true;
		} else {
			string ips_failed_str;
			for(uint i = 0; i < ips_failed.size(); i++) {
				if(i > 0) {
					ips_failed_str += ",";
				}
				ips_failed_str += ips_failed[i].getString();
			}
			setError("failed connection to %s (%s) of the %s %s : last error:[%s]", 
				 ips_failed.size() > 1 ? "all possible ips" : "ip",
				 ips_failed_str.c_str(), 
				 getHostsNumber() > 1 ? "servers" : "server",
				 getHosts().c_str(),
				 strerror(errno));
			rslt = false;
		}
	} while(!rslt && loopSleepS && !(terminate || CR_TERMINATE()));
	return(rslt);
	return(false);
}

bool cSocket::listen() {
	string ip_scope;
	if(!ip.isSet() && !host.empty()) {
		ip = resolver.resolve(host.c_str(), NULL, 0, cResolver::_typeResolve_default, 0, &ip_scope);
		if(!ip.isSet() &&
		   !(ip.is_v6() ? host == "::" : host == "0.0.0.0")) {
			setError("failed resolve host name %s", host.c_str());
			return(false);
		}
	}
	if((handle = socket_create(ip, !udp ? SOCK_STREAM : SOCK_DGRAM, !udp ? IPPROTO_TCP : IPPROTO_UDP)) == -1) {
		setError("cannot create socket");
		return(false);
	}
	int flags = fcntl(handle, F_GETFL, 0);
	if(flags >= 0) {
		fcntl(handle, F_SETFL, flags | O_NONBLOCK);
	}
	int on = 1;
	setsockopt(handle, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));
	if(udp && need_local_ip_port) {
		if(ip.is_v6()) {
			setsockopt(handle, IPPROTO_IPV6, IPV6_RECVPKTINFO, &on, sizeof(on));
		} else {
			setsockopt(handle, IPPROTO_IP, IP_PKTINFO, &on, sizeof(on));
		}
	}
	int rsltListen;
	do {
		while(socket_bind(handle, ip, port, ip_scope.c_str()) == -1 && !terminate && !CR_TERMINATE()) {
			clearError();
			setError("cannot bind to port [%d] error:[%s] - trying again after 5 seconds", port, strerror(errno));
			sleep(5);
		}
		if(terminate || CR_TERMINATE()) {
			close();
			return(false);
		}
		if(!udp) {
			rsltListen = ::listen(handle, 512);
			if(rsltListen == -1) {
				clearError();
				setError("listen failed - trying again after 5 seconds");
				sleep(5);
			}
		} else {
			break;
		}
	} while(rsltListen == -1);
	clearError();
	return(true);
}

void cSocket::close() {
	if(okHandle()) {
		if(CR_VERBOSE().socket_connect) {
			ostringstream verbstr;
			verbstr << "close (" << name << ")"
				<< " - " << getHostPort()
				<< " handle " << handle;
			syslog(LOG_INFO, "%s", verbstr.str().c_str());
		}
		::close(handle);
		handle = -1;
	}
}

bool cSocket::await(cSocket **clientSocket) {
	if(isError() || !okHandle()) {
		setError(_se_bad_connection, "await");
		return(false);
	}
	int clientHandle = -1;
	if(clientSocket) {
		*clientSocket = NULL;
	}
	while(clientHandle < 0 && !terminate) {
		bool doAccept = false;
		if(opt_socket_use_poll) {
			pollfd fds[2];
			memset(fds, 0 , sizeof(fds));
			fds[0].fd = handle;
			fds[0].events = POLLIN;
			if(poll(fds, 1, timeouts.await * 1000) > 0) {
				doAccept = true;
			}
		} else {
			fd_set rfds;
			FD_ZERO(&rfds);
			FD_SET(handle, &rfds);
			struct timeval tv;
			tv.tv_sec = timeouts.await;
			tv.tv_usec = 0;
			if(select(handle + 1, &rfds, (fd_set *) 0, (fd_set *) 0, &tv) > 0) {
				doAccept = true;
			}
		}
		if(doAccept && !terminate) {
			vmIP clientIP;
			vmPort clientPort;
			clientHandle = socket_accept(handle, &clientIP, &clientPort);
			if(clientHandle >= 0) {
				int flags = fcntl(clientHandle, F_GETFL, 0);
				if(flags >= 0) {
					fcntl(clientHandle, F_SETFL, flags | O_NONBLOCK);
				}
				if(clientSocket) {
					*clientSocket = new FILE_LINE(0) cSocket("client/await");
					(*clientSocket)->host = clientIP.getString();
					(*clientSocket)->port = clientPort;
					(*clientSocket)->ip = clientIP;
					(*clientSocket)->handle = clientHandle;
				}
			}
		}
	}
	return(clientHandle >= 0);
}

void cSocket::setKeepAlive(int idle_s, int interval_s, int count) {
	if(!okHandle() || udp) {
		return;
	}
	int on = 1;
	setsockopt(handle, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof(on));
	setsockopt(handle, IPPROTO_TCP, TCP_KEEPIDLE, &idle_s, sizeof(idle_s));
	setsockopt(handle, IPPROTO_TCP, TCP_KEEPINTVL, &interval_s, sizeof(interval_s));
	setsockopt(handle, IPPROTO_TCP, TCP_KEEPCNT, &count, sizeof(count));
}

bool cSocket::write(u_char *data, size_t dataLen) {
	if(isError() || !okHandle()) {
		setError(_se_bad_connection, "write");
		return(false);
	}
	size_t dataLenWrited = 0;
	while(dataLenWrited < dataLen && !terminate) {
		size_t _dataLen = dataLen - dataLenWrited;
		if(!_write(data + dataLenWrited, &_dataLen)) {
			if(enableWriteReconnect) {
				close();
				while(!terminate && !connect()) {
					sleep(1);
				}
			} else {
				return(false);
			}
		} else {
			dataLenWrited += _dataLen;
		}
	}
	lastTimeOkWrite = getTimeUS();
	return(dataLenWrited == dataLen);
}

bool cSocket::write(const char *data) {
	return(write((u_char*)data, strlen(data)));
}

bool cSocket::write(string &data) {
	return(write((u_char*)data.c_str(), data.length()));
}

bool cSocket::_write(u_char *data, size_t *dataLen) {
	if(isError() || !okHandle()) {
		*dataLen = 0;
		setError(_se_bad_connection, "_write");
		return(false);
	}
	bool doWrite = false;
	if(opt_socket_use_poll) {
		pollfd fds[2];
		memset(fds, 0 , sizeof(fds));
		fds[0].fd = handle;
		fds[0].events = POLLOUT;
		int rsltPool = poll(fds, 1, timeouts.write * 1000);
		if(rsltPool < 0) {
			if(errno == EINTR) {
				*dataLen = 0;
				return(true);
			}
			*dataLen = 0;
			setError(_se_loss_connection, "failed poll()");
			perror("poll()");
			return(false);
		}
		if(rsltPool > 0 && fds[0].revents) {
			doWrite = true;
		}
	} else {
		fd_set wfds;
		FD_ZERO(&wfds);
		FD_SET(handle, &wfds);
		struct timeval tv;
		tv.tv_sec = timeouts.write;
		tv.tv_usec = 0;
		int rsltSelect = select(handle + 1, (fd_set *) 0, &wfds, (fd_set *) 0, &tv);
		if(rsltSelect < 0) {
			if(errno == EINTR) {
				*dataLen = 0;
				return(true);
			}
			*dataLen = 0;
			setError(_se_loss_connection, "failed select()");
			perror("select()");
			return(false);
		}
		if(rsltSelect > 0 && FD_ISSET(handle, &wfds)) {
			doWrite = true;
		}
	}
	if(doWrite) {
		ssize_t sendLen = send(handle, data, *dataLen, MSG_NOSIGNAL);
		if(sendLen > 0) {
			*dataLen = sendLen;
		} else if(sendLen < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) {
			*dataLen = 0;
			return(true);
		} else {
			*dataLen = 0;
			return(false);
		}
	} else {
		*dataLen = 0;
	}
	return(true);
}

bool cSocket::read(u_char *data, size_t *dataLen, bool quietEwouldblock, bool debug, vmIP *ip, vmPort *port, vmIP *local_ip, vmPort *local_port) {
	if(isError() || !okHandle()) {
		if(debug) {
			cout << "cSocket::read " << handle
			     << " " << (isError() ? "error" : "bad handle") << "->skip" << endl;
		}
		*dataLen = 0;
		setError(_se_bad_connection, "read");
		return(false);
	}
	bool doRead = false;
	if(opt_socket_use_poll) {
		pollfd fds[2];
		memset(fds, 0 , sizeof(fds));
		fds[0].fd = handle;
		fds[0].events = POLLIN;
		int rsltPool = poll(fds, 1, timeouts.read * 1000);
		if(debug) {
			cout << "cSocket::read " << handle
			     << " pool rslt " << rsltPool
			     << " fds[0].revents " << fds[0].revents << endl;
		}
		if(rsltPool < 0) {
			if(errno == EINTR) {
				*dataLen = 0;
				return(true);
			}
			*dataLen = 0;
			setError(_se_loss_connection, "failed poll()");
			perror("poll()");
			return(false);
		}
		if(rsltPool > 0 && fds[0].revents) {
			doRead = true;
		}
	} else {
		fd_set rfds;
		FD_ZERO(&rfds);
		FD_SET(handle, &rfds);
		struct timeval tv;
		tv.tv_sec = timeouts.read;
		tv.tv_usec = 0;
		int rsltSelect = select(handle + 1, &rfds, (fd_set *) 0, (fd_set *) 0, &tv);
		if(rsltSelect < 0) {
			if(errno == EINTR) {
				*dataLen = 0;
				return(true);
			}
			*dataLen = 0;
			setError(_se_loss_connection, "failed select()");
			perror("select()");
			return(false);
		}
		if(rsltSelect > 0 && FD_ISSET(handle, &rfds)) {
			doRead = true;
		}
	}
	if(doRead) {
		errno = 0;
		ssize_t recvLen;
		if(local_ip || local_port) {
			sockaddr_storage src_addr;
			struct iovec iov;
			iov.iov_base = data;
			iov.iov_len = *dataLen;
			char control_buf[CMSG_SPACE(sizeof(struct in6_pktinfo))];
			struct msghdr msg;
			memset(&msg, 0, sizeof(msg));
			msg.msg_name = &src_addr;
			msg.msg_namelen = sizeof(src_addr);
			msg.msg_iov = &iov;
			msg.msg_iovlen = 1;
			msg.msg_control = control_buf;
			msg.msg_controllen = sizeof(control_buf);
			recvLen = recvmsg(handle, &msg, 0);
			if(recvLen > 0) {
				if(ip || port) {
					if(src_addr.ss_family == AF_INET) {
						sockaddr_in *addr_in = (sockaddr_in*)&src_addr;
						if(ip) {
							ip->setIPv4(addr_in->sin_addr.s_addr, true);
						}
						if(port) {
							port->setPort(addr_in->sin_port, true);
						}
					}
					else if(src_addr.ss_family == AF_INET6) {
						sockaddr_in6 *addr_in6 = (sockaddr_in6*)&src_addr;
						if(ip) {
							ip->setIPv6(addr_in6->sin6_addr, true);
						}
						if(port) {
							port->setPort(addr_in6->sin6_port, true);
						}
					}
				}
				for(struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg); cmsg != NULL; cmsg = CMSG_NXTHDR(&msg, cmsg)) {
					if(cmsg->cmsg_level == IPPROTO_IP && cmsg->cmsg_type == IP_PKTINFO) {
						struct in_pktinfo *pktinfo = (struct in_pktinfo*)CMSG_DATA(cmsg);
						if(local_ip) {
							local_ip->setIPv4(pktinfo->ipi_addr.s_addr, true);
						}
						break;
					}
					else if(cmsg->cmsg_level == IPPROTO_IPV6 && cmsg->cmsg_type == IPV6_PKTINFO) {
						struct in6_pktinfo *pktinfo = (struct in6_pktinfo*)CMSG_DATA(cmsg);
						if(local_ip) {
							local_ip->setIPv6(pktinfo->ipi6_addr, true);
						}
						break;
					}
				}
				if(local_port) {
					sockaddr_storage local_addr;
					socklen_t local_addr_len = sizeof(local_addr);
					if(getsockname(handle, (sockaddr*)&local_addr, &local_addr_len) == 0) {
						if(local_addr.ss_family == AF_INET) {
							sockaddr_in *addr_in = (sockaddr_in*)&local_addr;
							local_port->setPort(addr_in->sin_port, true);
						}
						else if(local_addr.ss_family == AF_INET6) {
							sockaddr_in6 *addr_in6 = (sockaddr_in6*)&local_addr;
							local_port->setPort(addr_in6->sin6_port, true);
						}
					}
				}
			}
		} else if(ip || port) {
			sockaddr_in6 cliaddr;
			socklen_t cliaddr_len = sizeof(cliaddr);
			recvLen = recvfrom(handle, data, *dataLen, 0,
					   (sockaddr*)&cliaddr, &cliaddr_len);
			if((cliaddr.sin6_family == AF_INET6 && VM_IPV6) ||
			   cliaddr.sin6_family == AF_INET) {
				if(ip) {
					if(cliaddr.sin6_family == AF_INET6) {
						ip->setIPv6(cliaddr.sin6_addr, true);
					} else {
						ip->setIPv4(((sockaddr_in*)&cliaddr)->sin_addr.s_addr, true);
					}
				}
				if(port) {
					port->setPort(cliaddr.sin6_port, true);
				}
			}
		} else {
			recvLen = recv(handle, data, *dataLen, 0);
		}
		if(debug) {
			cout << "cSocket::read " << handle
			     << " recvLen " << recvLen << endl;
		}
		if(recvLen > 0) {
			*dataLen = recvLen;
			#ifdef CLOUD_ROUTER_CLIENT
			if(debug) {
				hexdump(data, recvLen);
			}
			#endif
		} else {
			*dataLen = 0;
			if(debug) {
				cout << "cSocket::read " << handle
				     << " errno " << errno << endl;
			}
			if(recvLen == 0 && !udp) {
				if(!(isTerminate() || CR_TERMINATE())) {
					setError(_se_loss_connection, "peer closed connection", false);
				}
				return(false);
			}
			if(errno != EWOULDBLOCK && errno != EAGAIN && errno != EINTR) {
				if(errno != 0 && !quietEwouldblock && !(isTerminate() || CR_TERMINATE())) {
					setError(_se_loss_connection, "failed read()");
				}
				return(false);
			}
		}
	} else {
		*dataLen = 0;
	}
	lastTimeOkRead = getTimeUS();
	return(true);
}

bool cSocket::writeXorKeyEnc(u_char *data, size_t dataLen) {
	u_char *dataEnc = new FILE_LINE(0) u_char[dataLen];
	memcpy(dataEnc, data, dataLen);
	encodeXorKeyWriteBuffer(dataEnc, dataLen);
	bool rsltWrite = write(dataEnc, dataLen);
	delete [] dataEnc;
	if(rsltWrite) {
		writeEncPos += dataLen;
	}
	return(rsltWrite);
}

bool cSocket::readXorKeyDec(u_char *data, size_t *dataLen) {
	bool rsltRead = read(data, dataLen);
	if(rsltRead && *dataLen) {
		decodeXorKeyReadBuffer(data, *dataLen);
	}
	return(rsltRead);
}

bool cSocket::writeAesEnc(u_char *data, size_t dataLen, bool final) {
	u_char *data_enc;
	size_t data_enc_len;
	if(!encodeAesWriteBuffer(data, dataLen, &data_enc, &data_enc_len, final)) {
		return(false);
	}
	bool rsltWrite = true;
	if(data_enc_len) {
		rsltWrite = write(data_enc, data_enc_len);
		delete [] data_enc;
	}
	return(rsltWrite);
}

void cSocket::encodeXorKeyWriteBuffer(u_char *data, size_t dataLen) {
	xorData(data, dataLen, xor_key.c_str(), xor_key.length(), writeEncPos);
}

void cSocket::decodeXorKeyReadBuffer(u_char *data, size_t dataLen) {
	xorData(data, dataLen, xor_key.c_str(), xor_key.length(), readDecPos);
	readDecPos += dataLen;
}

bool cSocket::encodeAesWriteBuffer(u_char *data, size_t dataLen, u_char **data_enc, size_t *dataLenEnc, bool final) {
	return(aes.encrypt(data, dataLen, data_enc, dataLenEnc, final));
}

bool cSocket::decodeAesReadBuffer(u_char *data, size_t dataLen, u_char **data_dec, size_t *dataLenDec, bool final) {
	return(aes.decrypt(data, dataLen, data_dec, dataLenDec, final));
}

bool cSocket::checkHandleRead(bool peek) {
	if(!okHandle()) {
		return(false);
	}
	bool doRead = false;
	if(opt_socket_use_poll) {
		pollfd fds[2];
		memset(fds, 0 , sizeof(fds));
		fds[0].fd = handle;
		fds[0].events = POLLIN;
		int rsltPool = poll(fds, 1, 100);
		if(rsltPool < 0) {
			return(errno == EINTR);
		}
		if(rsltPool > 0 && fds[0].revents) {
			if(fds[0].revents & (POLLERR | POLLNVAL)) {
				return(false);
			}
			doRead = true;
		}
	} else {
		fd_set rfds;
		FD_ZERO(&rfds);
		FD_SET(handle, &rfds);
		struct timeval tv;
		tv.tv_sec = 0;
		tv.tv_usec = 100000;
		int rsltSelect = select(handle + 1, &rfds, (fd_set *) 0, (fd_set *) 0, &tv);
		if(rsltSelect < 0) {
			return(errno == EINTR);
		}
		if(rsltSelect > 0 && FD_ISSET(handle, &rfds)) {
			doRead = true;
		}
	}
	if(doRead) {
		u_char buffer[10];
		errno = 0;
		ssize_t recvLen = recv(handle, buffer, peek ? 1 : sizeof(buffer), peek ? MSG_PEEK : 0);
		if(recvLen == 0 || (recvLen < 0 && errno != EWOULDBLOCK && errno != EAGAIN && errno != EINTR)) {
			return(false);
		}
	}
	return(true);
	
}

bool cSocket::checkHandleWrite() {
	if(!okHandle()) {
		return(false);
	}
	if(opt_socket_use_poll) {
		pollfd fds[1];
		fds[0].fd = handle;
		fds[0].events = POLLOUT;
		fds[0].revents = 0;
		int rsltPoll = poll(fds, 1, 1);
		if(rsltPoll < 0) {
			return(errno == EINTR);
		}
		if(rsltPoll > 0 && (fds[0].revents & (POLLERR | POLLHUP | POLLNVAL))) {
			return(false);
		}
		return(true);
	}
	if(handle >= FD_SETSIZE) {
		return(false);
	}
	fd_set wfds;
	FD_ZERO(&wfds);
	FD_SET(handle, &wfds);
	struct timeval tv;
	tv.tv_sec = 0;
	tv.tv_usec = 1000;
	int rsltSelect = select(handle + 1, (fd_set *) 0, &wfds, (fd_set *) 0, &tv);
	if(rsltSelect < 0) {
		return(errno == EINTR);
	}
	return(true);
	
}

vmIP cSocket::getLocalIPL() {
	vmIP local_ip;
	if(handle < 0) {
		return(local_ip);
	}
	sockaddr_storage local_addr;
	socklen_t addr_len = sizeof(local_addr);
	if(getsockname(handle, (sockaddr*)&local_addr, &addr_len) < 0) {
		return(local_ip);
	}
	if(local_addr.ss_family == AF_INET) {
		sockaddr_in *addr_in = (sockaddr_in*)&local_addr;
		local_ip.setIPv4(addr_in->sin_addr.s_addr, true);
	}
	else if(local_addr.ss_family == AF_INET6) {
		sockaddr_in6 *addr_in6 = (sockaddr_in6*)&local_addr;
		local_ip.setIPv6(addr_in6->sin6_addr, true);
	}
	return(local_ip);
}

vmPort cSocket::getLocalPort() {
	vmPort local_port;
	if(handle < 0) {
		return(local_port);
	}
	sockaddr_storage local_addr;
	socklen_t addr_len = sizeof(local_addr);
	if(getsockname(handle, (sockaddr*)&local_addr, &addr_len) < 0) {
		return(local_port);
	}
	if(local_addr.ss_family == AF_INET) {
		sockaddr_in *addr_in = (sockaddr_in*)&local_addr;
		local_port.setPort(addr_in->sin_port, true);
	}
	else if(local_addr.ss_family == AF_INET6) {
		sockaddr_in6 *addr_in6 = (sockaddr_in6*)&local_addr;
		local_port.setPort(addr_in6->sin6_port, true);
	}
	return(local_port);
}

void cSocket::setError(eSocketError error, const char *descr, bool log) {
	if(isError()) {
		return;
	}
	this->error = error;
	this->error_descr = descr ? descr : "";
	if(log) {
		logError();
	}
}

void cSocket::setError(const char *formatError, ...) {
	if(isError()) {
		return;
	}
	error = _se_error_str;
	char error_buffer[4096];
	va_list args;
	va_start(args, formatError);
	vsnprintf(error_buffer, sizeof(error_buffer), formatError, args);
	va_end(args);
	error_str = error_buffer;
	logError();
}

void cSocket::logError() {
	if(isError()) {
		string logStr;
		if((error == _se_bad_connection || error == _se_loss_connection) &&
		   !errorTypeStrings[error].empty()) {
			logStr = errorTypeStrings[error];
		} else {
			if(!name.empty()) {
				logStr += name + " - ";
			}
			logStr += getHostPort() + " - ";
			logStr += getError();
		}
		syslog(LOG_ERR, "%s", logStr.c_str());
	}
}

void cSocket::clearError() {
	error = _se_na;
	error_str.resize(0);
	error_descr.resize(0);
}

void cSocket::sleep(int s) {
	int sx10 = s * 10;
	while(sx10 > 0 && !terminate) {
		USLEEP(100000);
		sx10 -= 1;
	}
}


cSocketBlock::cSocketBlock(const char *name, bool autoClose)
 : cSocket(name, autoClose) {
	block_header_string = NULL;
}

cSocketBlock::~cSocketBlock() {
	if(block_header_string) {
		delete [] block_header_string;
	}
}

void cSocketBlock::setBlockHeaderString(const char *block_header_string) {
	if(this->block_header_string) {
		delete [] this->block_header_string;
		this->block_header_string = NULL;
	}
	if(block_header_string) {
		this->block_header_string = new FILE_LINE(0) char[strlen(block_header_string) + 1];
		strcpy(this->block_header_string, block_header_string);
	}
}

bool cSocketBlock::writeBlock(u_char *data, size_t dataLen, eTypeEncode typeEncode, string xor_key) {
	unsigned int data_sum = dataSum(data, dataLen);
	u_char *xor_key_data = NULL;
	u_char *rsa_data = NULL;
	u_char *aes_data = NULL;
	if(typeEncode == _te_xor && !xor_key.empty()) {
		xor_key_data = new FILE_LINE(0) u_char[dataLen];
		memcpy(xor_key_data, data, dataLen);
		xorData(xor_key_data, dataLen, xor_key.c_str(), xor_key.length(), 0);
		data = xor_key_data;
	} else if(typeEncode == _te_rsa) {
		if(!rsa.isSetPubKey()) {
			return(false);
		}
		rsa_data = data;
		size_t rsa_data_len = dataLen;
		if(rsa.public_encrypt(&rsa_data, &rsa_data_len, false)) {
			data = rsa_data;
			dataLen = rsa_data_len;
		} else {
			#ifdef HAVE_OPENSSL
			ERR_clear_error();
			#endif
			return(false);
		}
	} else if(typeEncode == _te_aes) {
		size_t aes_data_len;
		if(aes.encrypt(data, dataLen, &aes_data, &aes_data_len, true)) {
			data = aes_data;
			dataLen = aes_data_len;
		} else {
			return(false);
		}
	}
	u_char *block = new FILE_LINE(0) u_char[sizeof(sBlockHeader) + dataLen];
	((sBlockHeader*)block)->init(block_header_string);
	((sBlockHeader*)block)->length = dataLen;
	((sBlockHeader*)block)->sum = data_sum;
	memcpy(block + sizeof(sBlockHeader), data, dataLen);
	if(xor_key_data) {
		delete [] xor_key_data;
	}
	if(rsa_data) {
		delete [] rsa_data;
	}
	if(aes_data) {
		delete [] aes_data;
	}
	bool rsltWrite = write(block, sizeof(sBlockHeader) + dataLen);
	delete [] block;
	return(rsltWrite);
}

bool cSocketBlock::writeBlock(string str, eTypeEncode typeEncode, string xor_key) {
	return(writeBlock((u_char*)str.c_str(), str.length(), typeEncode, xor_key));
}

u_char *cSocketBlock::readBlock(size_t *dataLen, eTypeEncode typeEncode, string xor_key, bool quietEwouldblock, u_int16_t timeout, size_t bufferIncLength) {
	if(!timeout) {
		timeout = timeouts.readblock;
	}
	size_t maxReadLength = 10 * 1024;
	bool rsltRead = true;
	readBlockError = _sbe_na;
	readBuffer.clear();
	size_t readLength = sizeof(sBlockHeader);
	bool blockHeaderOK = false;
	u_int64_t startTime = getTimeUS();
	do {
		#ifdef CLOUD_ROUTER_SERVER
		if(terminate || CR_TERMINATE()) {
		#else
		if(terminate) {
		#endif
			rsltRead = false;
			readBlockError = _sbe_timeout;
			break;
		}
		readBuffer.needFreeSize(readLength, bufferIncLength);
		rsltRead = read(readBuffer.buffer + readBuffer.length, &readLength, quietEwouldblock);
		if(rsltRead) {
			if(readLength) {
				readBuffer.incLength(readLength);
				if(!blockHeaderOK) {
					if(readBuffer.length >= sizeof(sBlockHeader)) {
						u_int32_t maxBlockLength = (typeEncode == _te_rsa) ? (16u * 1024u) : (256u * 1024u * 1024u);
						if(readBuffer.okBlockHeader(block_header_string) &&
						   readBuffer.lengthBlockHeader() <= maxBlockLength) {
							blockHeaderOK = true;
						} else {
							rsltRead = false;
							readBlockError = _sbe_bad_block_header;
							break;
						}
					}
				}
				if(blockHeaderOK) {
					if(readBuffer.length >= readBuffer.lengthBlockHeader(true)) {
						if(typeEncode == _te_xor && !xor_key.empty()) {
							xorData(readBuffer.buffer + sizeof(sBlockHeader), readBuffer.lengthBlockHeader(), xor_key.c_str(), xor_key.length(), 0);
						} else if(typeEncode == _te_rsa) {
							if(!rsa.isSetPrivKey()) {
								rsltRead = false;
								readBlockError = _sbe_failed_private_decrypt;
							} else {
								u_char *rsa_data = readBuffer.buffer + sizeof(sBlockHeader);
								size_t rsa_data_len = readBuffer.lengthBlockHeader();
								if(rsa.private_decrypt(&rsa_data, &rsa_data_len, false)) {
									size_t new_buffer_length = rsa_data_len + sizeof(sBlockHeader);
									u_char *new_buffer = new FILE_LINE(0) u_char[new_buffer_length];
									memcpy(new_buffer, readBuffer.buffer, sizeof(sBlockHeader));
									((sBlockHeader*)new_buffer)->length = rsa_data_len;
									memcpy(new_buffer + sizeof(sBlockHeader), rsa_data, rsa_data_len);
									readBuffer.set(new_buffer, new_buffer_length);
									delete [] rsa_data;
								} else {
									#ifdef HAVE_OPENSSL
									ERR_clear_error();
									#endif
									rsltRead = false;
									readBlockError = _sbe_failed_private_decrypt;
								}
							}
						} else if(typeEncode == _te_aes) {
							u_char *aes_data;
							size_t aes_data_len;
							if(aes.decrypt(readBuffer.buffer + sizeof(sBlockHeader), readBuffer.lengthBlockHeader(), &aes_data, &aes_data_len, true)) {
								size_t new_buffer_length = aes_data_len + sizeof(sBlockHeader);
								u_char *new_buffer = new FILE_LINE(0) u_char[new_buffer_length];
								memcpy(new_buffer, readBuffer.buffer, sizeof(sBlockHeader));
								((sBlockHeader*)new_buffer)->length = aes_data_len;
								memcpy(new_buffer + sizeof(sBlockHeader), aes_data, aes_data_len);
								readBuffer.set(new_buffer, new_buffer_length);
								delete [] aes_data;
							} else  {
								rsltRead = false;
								readBlockError = _sbe_failed_aes_decrypt;
							}
						}
						if(rsltRead && !checkSumReadBuffer()) {
							rsltRead = false;
							readBlockError = _sbe_bad_checksum;
						}
						break;
					}
				}
			} else {
				USLEEP(1000);
				#ifdef CLOUD_ROUTER_SERVER
				if((timeout && getTimeUS() > startTime + timeout * 1000000ull) || terminate || CR_TERMINATE()) {
				#else
				if((timeout && getTimeUS() > startTime + timeout * 1000000ull) || terminate) {
				#endif
					rsltRead = false;
					readBlockError = _sbe_timeout;
					break;
				}
			}
			readLength = blockHeaderOK ?
				      min(maxReadLength, readBuffer.lengthBlockHeader(true) - readBuffer.length) :
				      min(maxReadLength, sizeof(sBlockHeader) - readBuffer.length);
		} else {
			readBlockError = _sbe_read_failed;
		}
	} while(rsltRead);
	if(rsltRead) {
		*dataLen = readBuffer.lengthBlockHeader();
		return(readBuffer.buffer + sizeof(sBlockHeader));
	} else {
		*dataLen = 0;
		return(NULL);
	}
}

bool cSocketBlock::readBlock(string *str, eTypeEncode typeEncode, string xor_key, bool quietEwouldblock, u_int16_t timeout) {
	u_char *data;
	size_t dataLen;
	data = readBlock(&dataLen, typeEncode, xor_key, quietEwouldblock, timeout);
	if(data && !isError()) {
		*str = string((char*)data, dataLen);
		return(true);
	} else {
		return(false);
	}
}

string cSocketBlock::readLine(u_char **remainder, size_t *remainder_length, u_int16_t timeout) {
	static const size_t maxLineLength = 4 * 1024 * 1024;
	string line;
	size_t bufferLength = 10 * 1024;
	u_char *buffer = new FILE_LINE(0) u_char[bufferLength];
	bool rsltRead = true;
	bool foundEndLine = false;
	readBuffer.clear();
	size_t readLength = bufferLength;
	u_int64_t startTime = getTimeUS();
	while(!terminate && !CR_TERMINATE() && (rsltRead = read(buffer, &readLength))) {
		if(readLength) {
			size_t endLinePos = 0;
			for(size_t i = 0; i < readLength; i++) {
				if(buffer[i] == '\n') {
					endLinePos = i;
					foundEndLine = true;
					break;
				}
			}
			if(foundEndLine) {
				if(remainder) {
					size_t pos = endLinePos + 1;
					if(pos < readLength) {
						size_t _remainder_length = readLength - pos;
						*remainder = new FILE_LINE(0) u_char[_remainder_length];
						memcpy(*remainder, buffer + pos, _remainder_length);
						if(remainder_length) {
							*remainder_length = _remainder_length;
						}
					}
				}
				line.append((char*)buffer, endLinePos);
				if(!line.empty() && line[line.length() - 1] == '\r') {
					line.erase(line.length() - 1);
				}
				break;
			}
			line.append((char*)buffer, readLength);
			if(line.length() > maxLineLength) {
				line.clear();
				break;
			}
		} else {
			USLEEP(1000);
		}
		if(timeout && getTimeUS() > startTime + timeout * 1000000ull) {
			line.clear();
			break;
		}
		readLength = bufferLength;
	}
	if(!foundEndLine) {
		line.clear();
	}
	delete [] buffer;
	return(line);
}

void cSocketBlock::readDecodeAesAndResendTo(cSocketBlock *dest, u_char *remainder, size_t remainder_length, u_int16_t timeout,
					    SimpleBuffer *rsltBuffer,
					    cAesKey *resend_aes_key, const char *resend_aes_cipher) {
	string verb_str;
	if(!timeout) {
		timeout = timeouts.readblock;
	}
	u_int64_t startTime = getTimeUS();
	cAes *resend_aes = NULL;
	if(resend_aes_key && resend_aes_key->isSetKeys()) {
		resend_aes = new FILE_LINE(0) cAes();
		resend_aes->setKeys(resend_aes_key);
		if(resend_aes_cipher && *resend_aes_cipher) {
			resend_aes->setCipher(resend_aes_cipher);
		}
		dest->write((u_char*)"aes:", 4);
	}
	if(remainder) {
		u_char *data_dec;
		size_t data_dec_len;
		this->decodeAesReadBuffer(remainder, remainder_length, &data_dec, &data_dec_len, false);
		if(data_dec_len) {
			if(resend_aes) {
				u_char *data_enc;
				size_t datalen_enc;
				if(resend_aes->encrypt(data_dec, data_dec_len, &data_enc, &datalen_enc, false)) {
					dest->write(data_enc, datalen_enc);
					delete [] data_enc;
				}
			} else {
				dest->write(data_dec, data_dec_len);
			}
			if(rsltBuffer) {
				rsltBuffer->add(data_dec, data_dec_len);
			}
		}
		if(data_dec) {
			delete [] data_dec;
		}
		if(CR_VERBOSE().socket_decode) {
			verb_str += "header: " + intToString(remainder_length) + "/d:" + intToString(data_dec_len) + "; ";
		}
	}
	size_t bufferLen = 10000;
	u_char *buffer = new FILE_LINE(0) u_char[bufferLen];
	unsigned counter = 0;
	while(!CR_TERMINATE() && !this->isTerminate() && !(dest && dest->isTerminate())) {
		size_t len = bufferLen;
		if(this->read(buffer, &len, counter > 0 || remainder)) {
			if(len) {
				u_char *data_dec;
				size_t data_dec_len;
				this->decodeAesReadBuffer(buffer, len, &data_dec, &data_dec_len, false);
				bool writeOk = true;
				if(data_dec_len) {
					if(resend_aes) {
						u_char *data_enc;
						size_t datalen_enc;
						if(resend_aes->encrypt(data_dec, data_dec_len, &data_enc, &datalen_enc, false)) {
							writeOk = dest->write(data_enc, datalen_enc);
							delete [] data_enc;
						}
					} else {
						writeOk = dest->write(data_dec, data_dec_len);
					}
					if(rsltBuffer) {
						rsltBuffer->add(data_dec, data_dec_len);
					}
				}
				if(data_dec) {
					delete [] data_dec;
				}
				if(CR_VERBOSE().socket_decode) {
					verb_str += "data: " + intToString(len) + "/d:" + intToString(data_dec_len) + "; ";
				}
				if(!writeOk && !rsltBuffer) {
					break;
				}
			} else {
				USLEEP(200);
			}
		} else {
			u_char *data_dec;
			size_t data_dec_len;
			this->decodeAesReadBuffer(NULL, 0, &data_dec, &data_dec_len, true);
			if(data_dec_len) {
				if(resend_aes) {
					u_char *data_enc;
					size_t datalen_enc;
					if(resend_aes->encrypt(data_dec, data_dec_len, &data_enc, &datalen_enc, false)) {
						dest->write(data_enc, datalen_enc);
						delete [] data_enc;
					}
				} else {
					dest->write(data_dec, data_dec_len);
				}
				if(rsltBuffer) {
					rsltBuffer->add(data_dec, data_dec_len);
				}
			}
			if(data_dec) {
				delete [] data_dec;
			}
			if(CR_VERBOSE().socket_decode) {
				verb_str += "rest: d:" + intToString(data_dec_len) + "; ";
			}
			break;
		}
		++counter;
		if(timeout && getTimeUS() > startTime + timeout * 1000000ull) {
			break;
		}
	}
	delete [] buffer;
	if(remainder) {
		delete [] remainder;
	}
	if(resend_aes) {
		if(!CR_TERMINATE() && !this->isTerminate() && !(dest && dest->isTerminate())) {
			u_char *data_enc;
			size_t datalen_enc;
			if(resend_aes->encrypt((u_char*)"", 0, &data_enc, &datalen_enc, true)) {
				dest->write(data_enc, datalen_enc);
				delete [] data_enc;
			}
		}
		delete resend_aes;
	}
	if(CR_VERBOSE().socket_decode) {
		syslog(LOG_INFO, "decode %s", verb_str.c_str());
	}
}

const char *cSocketBlock::getSocketBlockErrorStr(eSocketBlockError error) {
	switch(error) {
	case _sbe_timeout: return("timeout");
	case _sbe_bad_block_header: return("bad block header");
	case _sbe_failed_private_decrypt: return("failed private decrypt");
	case _sbe_failed_aes_decrypt: return("failed aes decrypt");
	case _sbe_bad_checksum: return("bad checksum");
	case _sbe_read_failed: return("read failed");
	case _sbe_na: return("na");
	}
	return("na");
}

bool cSocketBlock::checkSumReadBuffer() {
	return(readBuffer.sumBlockHeader() ==
	       dataSum(readBuffer.buffer + sizeof(sBlockHeader), readBuffer.length - sizeof(sBlockHeader)));
}

u_int32_t cSocketBlock::dataSum(u_char *data, size_t dataLen) {
	u_int32_t sum = 0;
	for(size_t i = 0; i < dataLen; i++) {
		sum += data[i];
	}
	return(sum);
}


cServer::cServer(eListenProtocol listen_protocol) {
	this->listen_protocol = listen_protocol;
	this->simple_read = false;
	this->need_local_ip_port = false;
	this->disable_verbose_connect_from = false;
	for(unsigned i = 0; i < MAX_LISTEN_SOCKETS; i++) {
		listen_socket[i] = NULL;
		listen_thread[i] = 0;
	}
}

cServer::~cServer() {
	listen_stop_all();
}

bool cServer::listen_start(const char *name, string host, u_int16_t port, unsigned index) {
	switch(listen_protocol) {
	case _lp_tcp:
		return(_listen_start(name, host, port, false, index));
	case _lp_udp:
		return(_listen_start(name, host, port, true, index));
	case _lp_both:
		return(_listen_start(name, host, port, false, index) &&
		       _listen_start(name, host, port, true, index + 1, false));
	}
	return(false);
}

bool cServer::_listen_start(const char *name, string host, u_int16_t port, bool udp, unsigned index, bool verbose_start) {
	listen_socket[index] = new FILE_LINE(0) cSocketBlock(name);
	listen_socket[index]->setHostPort(host, port);
	if(udp) {
		listen_socket[index]->setUdp(true);
	}
	if(need_local_ip_port) {
		listen_socket[index]->setNeedLocalIpPort(true);
	}
	if(!listen_socket[index]->listen()) {
		delete listen_socket[index];
		listen_socket[index] = NULL;
		return(false);
	}
	sListenParams *listenParams = new sListenParams;
	listenParams->server = this;
	listenParams->index = index;
	listenParams->verbose_start = verbose_start;
	vm_pthread_create((string("cServer::listen_start (") + (name ? string(name) + "/" : "") + (udp ? "udp" : "tcp") + ")").c_str(), 
			  &listen_thread[index], NULL, cServer::listen_process, listenParams, __FILE__, __LINE__);
	return(true);
}


void cServer::listen_stop(unsigned index) {
	if(listen_socket[index]) {
		listen_socket[index]->setTerminate();
		int fd = listen_socket[index]->getHandle();
		if(fd >= 0) {
			::shutdown(fd, SHUT_RDWR);
		}
		if(listen_thread[index]) {
			pthread_join(listen_thread[index], NULL);
			listen_thread[index] = 0;
		}
		listen_socket[index]->close();
		delete listen_socket[index];
		listen_socket[index] = NULL;
	}
}

void cServer::listen_stop_all() {
	for(unsigned i = 0; i < MAX_LISTEN_SOCKETS; i++) {
		listen_stop(i);
	}
}

void *cServer::listen_process(void *arg) {
	if(CR_VERBOSE().start_server && ((sListenParams*)arg)->verbose_start) {
		ostringstream verbstr;
		verbstr << (((sListenParams*)arg)->server->startVerbString.empty() ? 
			     "START SERVER LISTEN" : 
			     ((sListenParams*)arg)->server->startVerbString);
		syslog(LOG_INFO, "%s", verbstr.str().c_str());
	}
	((sListenParams*)arg)->server->listen_process(((sListenParams*)arg)->index);
	delete (sListenParams*)arg;
	return(NULL);
}

void cServer::listen_process(int index) {
	if(!listen_socket[index]->isUdp()) {
		cSocket *clientSocket;
		while(!((listen_socket[index] && listen_socket[index]->isTerminate()) || CR_TERMINATE())) {
			if(listen_socket[index]->await(&clientSocket)) {
				#ifdef CLOUD_ROUTER_SERVER
				extern cBlockIP blockIP;
				if(blockIP.isBlocked(clientSocket->getIPL())) {
					clientSocket->close();
					delete clientSocket;
				} else 
				#endif
				if(!CR_TERMINATE() && !(listen_socket[index] && listen_socket[index]->isTerminate())) {
					if(CR_VERBOSE().connect_info && !disable_verbose_connect_from) {
						ostringstream verbstr;
						verbstr << "NEW CONNECTION FROM: " 
							<< clientSocket->getIP() << " : " << clientSocket->getPort()
							<< " / " << clientSocket->getHandle();
						syslog(LOG_INFO, "%s", verbstr.str().c_str());
					}
					createConnection(clientSocket);
				} else {
					clientSocket->close();
					delete clientSocket;
				}
			}
		}
	} else {
		size_t dataLen;
		size_t dataLen_max = 0xFFFF;
		u_char *data = new FILE_LINE(0) u_char[dataLen_max];
		while(!((listen_socket[index] && listen_socket[index]->isTerminate()) || CR_TERMINATE())) {
			dataLen = dataLen_max;
			vmIP ip, local_ip;
			vmPort port, local_port;
			if(!listen_socket[index]->read(data, &dataLen, false, false, 
						       &ip, &port,
						       need_local_ip_port ? &local_ip : NULL, need_local_ip_port ? &local_port : NULL) && 
			   listen_socket[index]->isError()) {
				break;
			}
			if(dataLen > 0) {
				evData(data, dataLen, ip, port, local_ip, local_port, listen_socket[index]);
			} else {
				USLEEP(1000);
			}
		}
		delete [] data;
	}
}

void cServer::createConnection(cSocket *socket) {
	cServerConnection *connection = new FILE_LINE(0) cServerConnection(socket, simple_read);
	if(!connection->connection_start()) {
		delete connection;
	}
}

void cServer::evData(u_char */*data*/, size_t /*dataLen*/, vmIP /*ip*/, vmPort /*port*/, vmIP /*local_ip*/, vmPort /*local_port*/, cSocket */*socket*/) {
}

void cServer::setStartVerbString(const char *startVerbString) {
	this->startVerbString = startVerbString ? startVerbString : "";
}


cServerConnection::cServerConnection(cSocket *socket, bool simple_read) {
	this->socket = new FILE_LINE(0) cSocketBlock(NULL);
	this->simple_read = simple_read;
	*(cSocket*)this->socket = *socket;
	delete socket;
	begin_time_ms = getTimeMS();
}

cServerConnection::~cServerConnection() {
	if(socket) {
		socket->close();
		delete socket;
	}
}

bool cServerConnection::connection_start() {
	return(vm_pthread_create_autodestroy("cServerConnection::connection_start", &thread, NULL, cServerConnection::connection_process, this, __FILE__, __LINE__) == 0);
}

void *cServerConnection::connection_process(void *arg) {
	((cServerConnection*)arg)->connection_process();
	return(NULL);
}

void cServerConnection::connection_process() {
	u_char *data = NULL;
	size_t dataLen;
	size_t dataLen_max = 0xFFFF;
	if(simple_read) {
		data = new FILE_LINE(0) u_char[dataLen_max];
	}
	while(!((socket && socket->isTerminate()) || CR_TERMINATE())) {
		if(simple_read) {
			dataLen = dataLen_max;
			if(!socket->read(data, &dataLen) && socket->isError()) {
				break;
			}
		} else {
			data = socket->readBlock(&dataLen);
		}
		if(data && dataLen > 0) {
			evData(data, dataLen);
		} else {
			USLEEP(1000);
		}
	}
	if(simple_read) {
		delete [] data;
	}
}

void cServerConnection::evData(u_char */*data*/, size_t /*dataLen*/) {
}

void cServerConnection::setTerminateSocket() {
	if(socket) {
		socket->setTerminate();
	}
}


cReceiver::cReceiver() {
	receive_socket = NULL;
	receive_thread = 0;
	start_ok = false;
	send_stop = 0;
	use_encode_data = false;
	maxFirstConnectAttempts = 0;
}

cReceiver::~cReceiver() {
	receive_stop();
}

bool cReceiver::receive_start(string host, u_int16_t port) {
	if(!_connect(host, port, 5)) {
		return(false);
	}
	_receive_start();
	return(true);
}

void cReceiver::receive_stop() {
	if(receive_socket) {
		send_stop = 1;
		for(int i = 0; i < (5 + 2) * 10 && send_stop < 2 && !isSetTerminating(); i++) {
			usleep(100000);
		}
		if(receive_socket) {
			receive_socket->setTerminate();
			receive_socket->close();
			if(receive_thread) {
				pthread_join(receive_thread, NULL);
				receive_thread = 0;
			}
			delete receive_socket;
			receive_socket = NULL;
		}
	}
}

bool cReceiver::_connect(string host, u_int16_t port, unsigned loopSleepS) {
	if(!receive_socket) {
		receive_socket = new FILE_LINE(0) cSocketBlock("receiver");
		for(map<cSocket::eSocketError, string>::iterator iter = errorTypeStrings.begin(); iter != errorTypeStrings.end(); iter++) {
			receive_socket->setErrorTypeString(iter->first, iter->second.c_str());
		}
		receive_socket->setHostPort(host, port);
		if(!receive_socket->connect(loopSleepS)) {
			_close();
			return(false);
		}
	}
	return(true);
}

bool cReceiver::_connect(sHosts hosts, u_int16_t port, unsigned loopSleepS) {
	if(!receive_socket) {
		receive_socket = new FILE_LINE(0) cSocketBlock("receiver");
		for(map<cSocket::eSocketError, string>::iterator iter = errorTypeStrings.begin(); iter != errorTypeStrings.end(); iter++) {
			receive_socket->setErrorTypeString(iter->first, iter->second.c_str());
		}
		receive_socket->setHostsPort(hosts, port);
		if(!receive_socket->connect(loopSleepS)) {
			_close();
			return(false);
		}
	}
	return(true);
}

void cReceiver::_close() {
	if(receive_socket) {
		receive_socket->close();
		delete receive_socket;
		receive_socket = NULL;
	}
}

void cReceiver::_receive_start() {
	vm_pthread_create("cReceiver::receive_start", &receive_thread, NULL, cReceiver::receive_process, this, __FILE__, __LINE__);
}

void *cReceiver::receive_process(void *arg) {
	((cReceiver*)arg)->receive_process();
	return(NULL);
}

void cReceiver::receive_process() {
	int firstConnectAttempts = 0;
	while(!(receive_socket && receive_socket->isTerminate()) && !isSetTerminating()) {
		if(!start_ok) {
			++firstConnectAttempts;
		}
		int rslt = receive_process_loop_begin();
		if(rslt > 0) {
			start_ok = true;
			u_char *data;
			size_t dataLen;
			data = receive_socket->readBlockTimeout(&dataLen, receive_socket->getTimeouts().readblock_receiver, 
								use_encode_data ? cSocket::_te_aes : cSocket::_te_na, "", false, 1024 * 1024);
			if(data) {
				if(string((char*)data, dataLen) != "ping") {
					evData(data, dataLen);
				} else {
					receive_socket->writeBlock(send_stop ? "stop" : "pong");
					if(send_stop) {
						send_stop = 2;
						break;
					}
				}
			} else if(!((receive_socket && receive_socket->isTerminate()) || CR_TERMINATE())) {
				receive_socket->setError(receive_socket->getSocketBlockErrorStr(receive_socket->getReadBlockError()));
			}
		} else if(rslt == 0) {
			sleep(1);
		} else if(rslt < 0) {
			if(!start_ok && maxFirstConnectAttempts > 0) {
				if(firstConnectAttempts < maxFirstConnectAttempts) {
					sleep(1);
				} else {
					evSetTerminating();
					break;
				}
			} else {
				sleep(1);
			}
		}
	}
}

int cReceiver::receive_process_loop_begin() {
	return(true);
}

void cReceiver::evData(u_char *data, size_t dataLen) {
}

void cReceiver::evSetTerminating() {
}

bool cReceiver::isSetTerminating() {
	return(false);
}


cClient::cClient() {
	client_socket = NULL;
	buffer = NULL;
}

cClient::~cClient() {
	if(client_socket) {
		client_socket->close();
		delete client_socket;
		client_socket = NULL;
	}
	if(buffer) {
		delete buffer;
	}
}

bool cClient::client_start(string host, u_int16_t port) {
	if(!_connect(host, port)) {
		return(false);
	}
	_client_start();
	return(true);
}

bool cClient::_connect(string host, u_int16_t port) {
	if(!client_socket) {
		client_socket = new FILE_LINE(0) cSocketBlock("client");
		client_socket->setHostPort(host, port);
		if(!client_socket->connect()) {
			delete client_socket;
			client_socket = NULL;
			return(false);
		}
	}
	return(true);
}

void cClient::_client_start() {
	vm_pthread_create_autodestroy("cClient::client_start", &client_thread, NULL, cClient::client_process, this, __FILE__, __LINE__);
}

void *cClient::client_process(void *arg) {
	((cClient*)arg)->client_process();
	return(NULL);
}

void cClient::client_process() {
}

bool cClient::write(u_char *data, size_t dataLen) {
	if(buffer) {
		buffer->add(data, dataLen);
		return(true);
	} else {
		return(client_socket->write(data, dataLen));
	}
}

bool cClient::writeXorKeyEnc(u_char *data, size_t dataLen, const char *key) {
	if(buffer) {
		buffer->add(data, dataLen);
		return(true);
	} else {
		client_socket->setXorKey(key);
		return(client_socket->writeXorKeyEnc(data, dataLen));
	}
}

bool cClient::writeAesEnc(u_char *data, size_t dataLen, const char *ckey, const char *ivec) {
	if(buffer) {
		buffer->add(data, dataLen);
		return(true);
	} else {
		client_socket->set_aes_keys(ckey, ivec);
		return(client_socket->writeAesEnc(data, dataLen, false));
	}
}

bool cClient::writeFinal() {
	if(buffer) {
		return(true);
	} else {
		return(client_socket->writeAesEnc(NULL, 0, true));
	}
}

void cClient::writeToBuffer() {
	buffer = new SimpleBuffer;
}
