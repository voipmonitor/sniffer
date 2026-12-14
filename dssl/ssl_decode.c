/*
** This file is a part of DSSL library.
**
** Copyright (C) 2005-2009, Atomic Labs, Inc.
**
** This program is free software; you can redistribute it and/or modify
** it under the terms of the GNU General Public License as published by
** the Free Software Foundation; either version 2 of the License, or
** (at your option) any later version.
**
** This program is distributed in the hope that it will be useful,
** but WITHOUT ANY WARRANTY; without even the implied warranty of
** MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
** GNU General Public License for more details.
**
** You should have received a copy of the GNU General Public License
** along with this program; if not, write to the Free Software
** Foundation, Inc., 59 Temple Place - Suite 330, Boston, MA 02111-1307, USA.
**
*/
#include <string.h>
#include "stdinc.h"
#include "ssl_session.h"
#include "ssl_decode_hs.h"
#include "ssl_decode.h"
#include "session.h"
#include "decoder_stack.h"
#include "compression.h"
#include "ciphersuites.h"

#include "tls-ext.h"


int ssl3_change_cipher_spec_decoder( void* decoder_stack, NM_PacketDir dir,
		u_char* data, uint32_t len, uint32_t* processed )
{
	dssl_decoder_stack* stack = (dssl_decoder_stack*) decoder_stack;

	/* unused parameters */
	//dir;

	/* check packet data to comply to CSS protocol */
	if( len != 1 ) return NM_ERROR( NM_ERROR( DSSL_E_SSL_INVALID_RECORD_LENGTH ) );
	if(data[0] != 1 ) return NM_ERROR( DSSL_E_SSL_PROTOCOL_ERROR );

	*processed = 1;

	return dssl_decoder_stack_flip_cipher( stack );
}


int ssl_application_data_decoder( void* decoder_stack, NM_PacketDir dir,
		u_char* data, uint32_t len, uint32_t* processed )
{
	dssl_decoder_stack* stack = (dssl_decoder_stack*) decoder_stack;
	DSSL_Session* sess;
	
	sess = stack->sess;
	if ( sess->data_callback )
	{
		sess->data_callback( dir, sess->user_data, data, len, sess->last_packet);
	}

	*processed = len;
	return DSSL_RC_OK;
}


int ssl3_alert_decoder( void* decoder_stack, NM_PacketDir dir,
		u_char* data, uint32_t len, uint32_t* processed )
{
	dssl_decoder_stack* stack = (dssl_decoder_stack*) decoder_stack;

	//UNUSED_PARAM(dir);

	if( len != 2 ) return NM_ERROR( NM_ERROR( DSSL_E_SSL_INVALID_RECORD_LENGTH ) );

	if( data[0] == 2 )
	{
		stack->state = SS_FatalAlert;
	}

	/* Close notify? */
	if( data[1] == 0 )
	{
		stack->state = SS_SeenCloseNotify;
	}

#ifdef NM_TRACE_SSL_RECORD
	DEBUG_TRACE2( "\nAlert received: %s (%d)", 
			( (stack->state == SS_FatalAlert) ? "fatal alert" : 
			((stack->state == SS_SeenCloseNotify) ? "close_notify alert" : "unknown alert")), 
			(int) MAKE_UINT16( data[0], data[1] ) );
#endif

		(*processed) = len;
	return DSSL_RC_OK;
}


static int ssl_decrypt_record( dssl_decoder_stack* stack, u_char* data, uint32_t len, 
					  u_char** out, uint32_t* out_len, int *buffer_aquired,
					  uint8_t record_type, uint16_t record_version, uint8_t is_from_server)
{
	u_char* buf = NULL;
	uint32_t buf_len = len;
	int rc = DSSL_RC_OK;
	int block_size;
	const EVP_CIPHER* c = NULL;


	_ASSERT( stack );
	_ASSERT( stack->sess );
	_ASSERT( stack->cipher || stack->sess->tls_session );

	rc = ssls_get_decrypt_buffer( stack->sess, &buf, buf_len );
	if( rc != DSSL_RC_OK ) return rc;

	if( stack->sess->tls_session && 
	    (stack->sess->version == TLS1_3_VERSION || stack->sess->version == TLS1_2_VERSION || 
	     ((stack->sess->version == TLS1_1_VERSION || stack->sess->version == TLS1_VERSION) && stack->sess->tls_12_sessionkey_via_ws)) )
	{
		if( stack->sess->version == TLS1_3_VERSION && (record_type == SSL3_RT_HANDSHAKE || record_type == SSL3_RT_CHANGE_CIPHER_SPEC) )
		{
			*out = NULL;
			*out_len = 0;
			return(DSSL_RC_TLS_OK);
		} 
		if( tls_decrypt_record(stack->sess, data, len, record_type, record_version, is_from_server, buf, buf_len, &buf_len) )
		{
			if( stack->sess->version == TLS1_3_VERSION )
			{
				while(buf_len > 0 && buf[buf_len - 1] == 0) --buf_len;
				if(buf_len == 0 || buf[buf_len - 1] != SSL3_RT_APPLICATION_DATA)
				{
					*out = NULL;
					*out_len = 0;
					return(DSSL_RC_TLS_OK);
				}
				--buf_len;
			}
			*out = buf;
			*out_len = buf_len;
			return(DSSL_RC_TLS_OK);
		}
		else
		{
			*out = NULL;
			*out_len = 0;
			return(DSSL_E_TLS_DECRYPT_RECORD);
		}
	}
	
	*buffer_aquired = 1;

	c = EVP_CIPHER_CTX_cipher( stack->cipher );
	block_size = EVP_CIPHER_block_size( c );

	DEBUG_TRACE3( "using cipher %s (mode=%u, block=%u)\n", EVP_CIPHER_name(c), stack->sess->cipher_mode, block_size );
	if( block_size != 1 )
	{
		if( len == 0 || (len % block_size) != 0 )
		{
			return NM_ERROR( DSSL_E_SSL_DECRYPTION_ERROR );
		}
	}

	DEBUG_TRACE_BUF("encrypted", data, len);
	
	if ( EVP_CIPH_GCM_MODE == stack->sess->cipher_mode || EVP_CIPH_CCM_MODE == stack->sess->cipher_mode )
	{
		if ( len < EVP_GCM_TLS_EXPLICIT_IV_LEN )
		{
			return NM_ERROR( DSSL_E_SSL_DECRYPTION_ERROR );
		}

		if ( EVP_CIPH_GCM_MODE == stack->sess->cipher_mode )
		{
			/* set 'explicit_nonce' part from message bytes */
			rc = EVP_CIPHER_CTX_ctrl(stack->cipher, EVP_CTRL_GCM_SET_IV_INV, EVP_GCM_TLS_EXPLICIT_IV_LEN, data);
		}
		else
		{
			/* 4 bytes write_iv, 8 bytes explicit_nonce, 4 bytes counter */
			u_char ccm_nonce[EVP_GCM_TLS_TAG_LEN] = { 0 };		
			rc = EVP_CIPHER_CTX_ctrl(stack->cipher, EVP_CTRL_CCM_GET_TAG, sizeof(ccm_nonce), ccm_nonce);
			if( rc != DSSL_RC_OK ) return rc;
			
			/* overwrite exlicit_nonce part with packet data */
			memcpy(ccm_nonce + 1 + EVP_GCM_TLS_FIXED_IV_LEN, data, EVP_GCM_TLS_EXPLICIT_IV_LEN);
			rc = EVP_CIPHER_CTX_ctrl(stack->cipher, EVP_CTRL_CCM_SET_TAG, sizeof(ccm_nonce), ccm_nonce);
			if( rc != DSSL_RC_OK ) return rc;
		}
		data += EVP_GCM_TLS_EXPLICIT_IV_LEN;
		len -= EVP_GCM_TLS_EXPLICIT_IV_LEN;
	}
	rc = EVP_Cipher(stack->cipher, buf, data, len );

	buf_len = len;

	/* For encrypt_then_mac with CBC and TLS 1.1+, skip the decrypted IV from output */
	if( (stack->sess->flags & SSF_ENCRYPT_THEN_MAC) && EVP_CIPH_CBC_MODE == stack->sess->cipher_mode &&
	    stack->sess->version >= TLS1_1_VERSION )
	{
		int ivl = EVP_CIPHER_iv_length( c );
		if( ivl <= (int)buf_len )
		{
			/* Skip the IV in the decrypted output */
			memmove(buf, buf + ivl, buf_len - ivl);
			buf_len -= ivl;
		}
	}

	/* strip the padding */
	if( block_size != 1 )
	{
		if( buf_len == 0 || buf[buf_len-1] >= buf_len ) return NM_ERROR( DSSL_E_SSL_DECRYPTION_ERROR );
		buf_len -= buf[buf_len-1] + 1;
	}
	
	DEBUG_TRACE_BUF("decrypted", buf, buf_len);
	
	/* ignore auth tag, which is 16 (for CCM/GCM) or 8 (for CCM-8) bytes */
	if ( EVP_CIPH_GCM_MODE == stack->sess->cipher_mode || EVP_CIPH_CCM_MODE == stack->sess->cipher_mode )
	{
		size_t tag_len = (NULL == stack->sess->dssl_cipher_suite->extra_info) ?
			EVP_GCM_TLS_TAG_LEN : (size_t)stack->sess->dssl_cipher_suite->extra_info;
		if( buf_len < tag_len ) return NM_ERROR( DSSL_E_SSL_DECRYPTION_ERROR );
		buf_len -= tag_len;
	}

	*out = buf;
	*out_len = buf_len;

	return DSSL_RC_OK;
}

static int ssl_decompress_record( dssl_decoder_stack* stack, u_char* data, uint32_t len, 
					  u_char** out, uint32_t* out_len, int *buffer_aquired )
{
	int rc = DSSL_RC_OK;
	u_char* buf = NULL;
	/* always require the maximum decompressed record size possible */
	uint32_t buf_len = DSSL_MAX_RECORD_LENGTH;

	_ASSERT( stack );
	_ASSERT( stack->sess );

	rc = ssls_get_decompress_buffer( stack->sess, &buf, buf_len );
	if( rc != DSSL_RC_OK ) return rc;

	*buffer_aquired = 1;

	rc = dssl_decompress( stack->compression_method, stack->compression_data,
			data, len, buf, &buf_len );

	if( rc == DSSL_RC_OK ) 
	{
		*out = buf;
		*out_len = buf_len;
	}

	return rc;
}


int ssl3_record_layer_decoder( void* decoder_stack, NM_PacketDir dir,
		u_char* data, uint32_t len, uint32_t* processed )
{
	int rc = DSSL_E_UNSPECIFIED_ERROR;
	uint32_t recLen = 0, totalRecLen = 0;
	uint8_t record_type = 0;
	uint16_t record_version = 0;
	dssl_decoder_stack* stack = (dssl_decoder_stack*) decoder_stack;
	dssl_decoder* next_decoder = NULL;
	int decrypt_buffer_aquired = 0;
	int decompress_buffer_aquired = 0;

	_ASSERT( stack );
	_ASSERT( processed );
	_ASSERT( stack->sess );

	if( stack->state > SS_Established )
	{
#ifdef NM_TRACE_SSL_RECORD
		DEBUG_TRACE1( "[!]Unexpected SSL record after %s", 
			( (stack->state == SS_FatalAlert) ? "fatal alert" : "close_notify alert") );
#endif
		return NM_ERROR( DSSL_E_SSL_UNEXPECTED_TRANSMISSION );
	}

	/* special case for a first client hello */
	if( stack->sess->version == 0 )
	{
		_ASSERT( dir == ePacketDirFromClient );
		rc = ssl_decode_first_client_hello( stack->sess, data, len, processed );
		if(stack->sess->handshake_data) 
		{
			ssls_handshake_data_free(stack->sess);
		}
		if(rc == DSSL_RC_OK &&
		   (stack->sess->flags & SSF_TLS_CLIENT_EXTENDED_MASTER_SECRET) &&
		   *processed > SSL3_HEADER_LEN) 
		{
			ssls_handshake_data_append(stack->sess, data + SSL3_HEADER_LEN, *processed - SSL3_HEADER_LEN);
		}
		return rc;
	}

	if( len < SSL3_HEADER_LEN ) return NM_ERROR( DSSL_E_SSL_INVALID_RECORD_LENGTH );
	if( data[1] != 3) return NM_ERROR( DSSL_E_SSL_PROTOCOL_ERROR );

	/* Decode record type */
	record_type = data[0];
	record_version = MAKE_UINT16( data[1], data[2] );
	totalRecLen = recLen = MAKE_UINT16( data[3], data[4] );

	data += SSL3_HEADER_LEN;
	len -= SSL3_HEADER_LEN;

#ifdef NM_TRACE_SSL_RECORD
	DEBUG_TRACE3( "\n==>Decoding SSL v3 Record from %s, type: %d, len: %d\n{\n", ((dir == ePacketDirFromClient)?"client":"server"), (int) record_type, (int) recLen );
#endif

	rc = DSSL_RC_OK;
	if( len < recLen ) { rc = DSSL_RC_WOULD_BLOCK; }

	/* MAC verification and data modification if encrypted_then_mac is not set */
	if( rc == DSSL_RC_OK && stack->md && (stack->sess->flags & SSF_ENCRYPT_THEN_MAC) &&
	    (EVP_CIPH_CBC_MODE == stack->sess->cipher_mode || EVP_CIPH_STREAM_CIPHER == stack->sess->cipher_mode) )
	{
		u_char mac[EVP_MAX_MD_SIZE*2];
		u_char* rec_mac = NULL;
		int mac_size = EVP_MD_size( stack->md );
		uint32_t encrypted_len;

		if( (int)recLen < mac_size )
		{
			return NM_ERROR( DSSL_E_SSL_INVALID_RECORD_LENGTH );
		}

		rec_mac = data + recLen - mac_size;
		encrypted_len = recLen - mac_size;

		memset(mac, 0, sizeof(mac) );

		if( !stack->sess->ignore_error_invalid_mac )
		{
			rc = stack->sess->caclulate_mac_proc( stack, record_type, data, encrypted_len, mac );

			if( rc == DSSL_RC_OK )
			{
				rc = memcmp( mac, rec_mac, mac_size ) == 0 ? DSSL_RC_OK : NM_ERROR( DSSL_E_SSL_INVALID_MAC );
			}

			if( rc != DSSL_RC_OK )
			{
				return rc;
			}
		}

		recLen = encrypted_len;
	}

	if( rc == DSSL_RC_OK )
	{
		int use_tls_ws = stack->sess->tls_session &&
		                 (stack->sess->version == TLS1_3_VERSION || stack->sess->version == TLS1_2_VERSION ||
		                  ((stack->sess->version == TLS1_1_VERSION || stack->sess->version == TLS1_VERSION) && stack->sess->tls_12_sessionkey_via_ws));
		if( use_tls_ws && stack->sess->version != TLS1_3_VERSION && !stack->tls_session_active )
		{
			if( record_type == SSL3_RT_HANDSHAKE )
			{
				*processed = totalRecLen + SSL3_HEADER_LEN;
				return DSSL_RC_OK;
			}
			else if( record_type == SSL3_RT_APPLICATION_DATA )
			{
				stack->tls_session_active = 1;
			}
			else
			{
				use_tls_ws = 0;
			}
		}
		if( stack->cipher || use_tls_ws )
		{
			rc = ssl_decrypt_record( stack, data, recLen, &data, &recLen, &decrypt_buffer_aquired, record_type, record_version, dir != ePacketDirFromClient );
			if( rc == DSSL_RC_TLS_OK )
			{
				*processed = totalRecLen + SSL3_HEADER_LEN;
				if( data && record_type == SSL3_RT_APPLICATION_DATA )
				{
					dssl_decoder_process( &stack->dappdata, dir, data, recLen );
				}
				return(DSSL_RC_OK);
			}
			else if( rc == DSSL_E_TLS_DECRYPT_RECORD )
			{
				// need continue / next attempt for next packets
				*processed = totalRecLen + SSL3_HEADER_LEN;
				return(DSSL_RC_OK);
			}
		}
	}

	/* check if the record length is still within bounds (failed decryption, etc) */
	if( rc == DSSL_RC_OK && (recLen > RFC_2246_MAX_COMPRESSED_LENGTH || 
		recLen > len || (stack->sess->version < TLS1_2_VERSION && stack->md && !(stack->sess->flags & SSF_ENCRYPT_THEN_MAC) && recLen < EVP_MD_size(stack->md))) )
	{
		rc = NM_ERROR(DSSL_E_SSL_INVALID_RECORD_LENGTH);
	}

	/* MAC verification and data modification if encrypted_then_mac is not set */
	if( rc == DSSL_RC_OK && stack->md && !(stack->sess->flags & SSF_ENCRYPT_THEN_MAC) )
	{
		u_char mac[EVP_MAX_MD_SIZE*2];
		u_char* rec_mac = NULL;
		int mac_size = EVP_MD_size( stack->md );
		int ivl = stack->cipher ? EVP_CIPHER_iv_length( EVP_CIPHER_CTX_cipher( stack->cipher ) ) : 0;

		if ( EVP_CIPH_CBC_MODE == stack->sess->cipher_mode || EVP_CIPH_STREAM_CIPHER == stack->sess->cipher_mode )
		{
			if( mac_size < 0 || recLen < (uint32_t)mac_size )
			{
				rc = NM_ERROR(DSSL_E_SSL_INVALID_RECORD_LENGTH);
			}
			else
			{
				recLen -= mac_size;
				rec_mac = data + recLen;
			}
		}

		if( rc == DSSL_RC_OK )
		{
			memset(mac, 0, sizeof(mac) );
			
			/* TLS 1.1 and later: remove explicit IV for non-stream ciphers */
			if ( EVP_CIPH_CBC_MODE == stack->sess->cipher_mode )
			{
				if (stack->sess->version >= TLS1_1_VERSION )
				{
					if (ivl < 0 || recLen < (uint32_t)ivl)
					{
						rc = NM_ERROR(DSSL_E_SSL_INVALID_RECORD_LENGTH);
					}
					else
					{
						recLen -= ivl;
						data += ivl;
					}
				}
			}
		}

		/* AEAD ciphers have no mac */
		if ( rc == DSSL_RC_OK && !stack->sess->ignore_error_invalid_mac &&
		     (EVP_CIPH_CBC_MODE == stack->sess->cipher_mode || EVP_CIPH_STREAM_CIPHER == stack->sess->cipher_mode) )
		{
			rc = stack->sess->caclulate_mac_proc( stack, record_type, data, recLen, mac );

			if( rc == DSSL_RC_OK )
			{
				rc = memcmp( mac, rec_mac, mac_size ) == 0 ? DSSL_RC_OK : NM_ERROR( DSSL_E_SSL_INVALID_MAC );
			}
		}
	}

	if( rc == DSSL_RC_OK && stack->compression_method != 0 )
	{
		rc = ssl_decompress_record( stack, data, recLen, &data, &recLen, &decompress_buffer_aquired );
	}
	
	DEBUG_TRACE_BUF("decompressed", data, recLen);

	if( rc == DSSL_RC_OK )
	{
		switch( record_type )
		{
			case SSL3_RT_HANDSHAKE:
				next_decoder = &stack->dhandshake;
				break;

			case SSL3_RT_CHANGE_CIPHER_SPEC:
				next_decoder = &stack->dcss;
				break;

			case SSL3_RT_APPLICATION_DATA:
				next_decoder = &stack->dappdata;
				break;
			case SSL3_RT_ALERT:
				next_decoder = &stack->dalert;
				break;

			default:
				rc = NM_ERROR( DSSL_E_SSL_PROTOCOL_ERROR );
		}
	}

	if( rc == DSSL_RC_OK )
	{
		_ASSERT( next_decoder != NULL );
		rc = dssl_decoder_process( next_decoder, dir, data, recLen );
	}

	if( rc == DSSL_RC_OK )
	{
		*processed = totalRecLen + SSL3_HEADER_LEN;
	}

	if( decrypt_buffer_aquired )
	{
		ssls_release_decrypt_buffer( stack->sess );
	}

	if( decompress_buffer_aquired )
	{
		ssls_release_decompress_buffer( stack->sess );
	}

#ifdef NM_TRACE_SSL_RECORD
	DEBUG_TRACE1( "\n} rc: %d\n", (int) rc);
#endif

	if( stack->state == SS_SeenCloseNotify )
	{
		stack->sess->flags |= SSF_CLOSE_NOTIFY_RECEIVED;
	} else if ( stack->state == SS_FatalAlert )
	{
		stack->sess->flags |= SSF_FATAL_ALERT_RECEIVED;
	}

	return rc;
}
