/*
 * Asterisk -- An open source telephony toolkit.
 *
 * Copyright (C) 1999 - 2005, Digium, Inc.
 *
 * Mark Spencer <markster@digium.com>
 *
 * Goertzel routines are borrowed from Steve Underwood's tremendous work on the
 * DTMF detector.
 *
 * See http://www.asterisk.org for more information about
 * the Asterisk project. Please do not directly contact
 * any of the maintainers of this project for assistance;
 * the project provides a web site, mailing lists and IRC
 * channels for your use.
 *
 * This program is free software, distributed under the terms of
 * the GNU General Public License Version 2. See the LICENSE file
 * at the top of the source tree.
 */

/*! \file
 *
 * \brief Convenience Signal Processing routines
 *
 * \author Mark Spencer <markster@digium.com>
 * \author Steve Underwood <steveu@coppice.org>
 */

/*! \li \ref dsp.c uses the configuration file \ref dsp.conf
 * \addtogroup configuration_file Configuration Files
 */

/*!
 * \page dsp.conf dsp.conf
 * \verbinclude dsp.conf.sample
 */

/* Some routines from tone_detect.c by Steven Underwood as published under the zapata library */
/*
	tone_detect.c - General telephony tone detection, and specific
					detection of DTMF.

	Copyright (C) 2001  Steve Underwood <steveu@coppice.org>

	Despite my general liking of the GPL, I place this code in the
	public domain for the benefit of all mankind - even the slimy
	ones who might try to proprietize my work and use it to my
	detriment.
*/

/*** MODULEINFO
	<support_level>core</support_level>
 ***/


#include <math.h>
#include <math.h>
#include <stdlib.h>
#include <stdio.h>
#include <unistd.h>
#include <syslog.h>
#include <stdarg.h>
#include <string.h>
#include "jitterbuffer/asterisk/frame.h"

#include "dsp.h"
#include "voipmonitor_define.h"
#include "codecs.h"
#include "codec_alaw.h"
#include "codec_ulaw.h"
#include "sync.h"

#if HEAPSAFE
	#define FILE_LINE(alloc_number) (__FILE__, __LINE__, alloc_number)
	void * operator new(size_t sizeOfObject, const char *memory_type1, int memory_type2 = 0, int alloc_number = 0);
	void * operator new[](size_t sizeOfObject, const char *memory_type1, int memory_type2 = 0, int alloc_number = 0);
#else
	#define FILE_LINE(alloc_number)
#endif

#define ARRAY_LEN(a) (size_t) (sizeof(a) / sizeof(0[a]))

int dspdebug = 0;

/*
#include "asterisk/format_cache.h"
#include "asterisk/channel.h"
#include "asterisk/dsp.h"
#include "asterisk/ulaw.h"
#include "asterisk/alaw.h"
#include "asterisk/utils.h"
#include "asterisk/options.h"
#include "asterisk/config.h"
*/

static struct progalias {
	const char *name;
	enum prog_mode mode;
} aliases[] = {
	{ "us", PROG_MODE_NA },
	{ "ca", PROG_MODE_NA },
	{ "cr", PROG_MODE_CR },
	{ "br", PROG_MODE_CR },
	{ "uk", PROG_MODE_UK },
};

static struct progress {
	enum gsamp_size size;
	int freqs[10];
} modes[] = {
	{ GSAMP_SIZE_NA, { 350, 400, 425, 440, 450, 480, 620, 950, 1400, 1800 } },	/*!< North America */
	{ GSAMP_SIZE_CR, { 425 } },					/*!< Costa Rica, Brazil */
	{ GSAMP_SIZE_UK, { 350, 400, 440 } },				/*!< UK */
};

/*!
 * \brief The default silence threshold we will use if an alternate
 * configured value is not present or is invalid.
 */
static const int DEFAULT_SILENCE_THRESHOLD = 256;

#define CONFIG_FILE_NAME "dsp.conf"

static const float dtmf_row[] = {
	697.0,  770.0,  852.0,  941.0
};
static const float dtmf_col[] = {
	1209.0, 1336.0, 1477.0, 1633.0
};
static const float mf_tones[] = {
	700.0, 900.0, 1100.0, 1300.0, 1500.0, 1700.0
};
static const char dtmf_positions[] = "123A" "456B" "789C" "*0#D";
static const char bell_mf_positions[] = "1247C-358A--69*---0B----#";
static int thresholds[THRESHOLD_MAX] = { DEFAULT_SILENCE_THRESHOLD };
static float dtmf_normal_twist = DEF_DTMF_NORMAL_TWIST;		/* AT&T = 8dB */
static float dtmf_reverse_twist = DEF_DTMF_REVERSE_TWIST;	/* AT&T = 4dB */
static float relax_dtmf_normal_twist = DEF_RELAX_DTMF_NORMAL_TWIST;	/* AT&T = 8dB */
static float relax_dtmf_reverse_twist = DEF_RELAX_DTMF_REVERSE_TWIST;	/* AT&T = 6dB */
static int dtmf_hits_to_begin = DEF_DTMF_HITS_TO_BEGIN;		/* How many successive hits needed to consider begin of a digit */
static int dtmf_misses_to_end = DEF_DTMF_MISSES_TO_END;		/* How many successive misses needed to consider end of a digit */

template <int N>
struct goertzel4_coeffs_t {
	float c[N];
	float u2[N];
	float u3[N];
	float u4[N];
};

struct fax8_coeffs_t {
	float c[2];
	float u2[2];
	float u3[2];
	float u4[2];
	float u5[2];
	float u6[2];
	float u7[2];
	float u8[2];
};

static goertzel4_coeffs_t<8> dtmf_coeffs_8k __attribute__((aligned(32)));
static goertzel4_coeffs_t<8> mf_coeffs_8k __attribute__((aligned(32)));
static goertzel4_coeffs_t<12> prog_coeffs_8k[3] __attribute__((aligned(32)));
static fax8_coeffs_t fax_coeffs_8k __attribute__((aligned(32)));
static tone_detect_state_t default_cng_state_8k;
static tone_detect_state_t default_ced_state_8k;
static volatile int dsp_tables_initialized = 0;
static volatile int dsp_tables_init_sync = 0;

static inline float goertzel_fac_d(double freq, unsigned int sample_rate)
{
	return (float)(2.0 * cos(2.0 * M_PI * freq / (double)sample_rate));
}

template <int N>
static inline void fill_goertzel4_from_fac(goertzel4_coeffs_t<N> *out, const float *fac, int active_count)
{
	for (int k = 0; k < N; k++) {
		double c = (k < active_count) ? (double)fac[k] : 0.0;
		double u2 = c * c - 1.0;
		double u3 = c * u2 - c;
		double u4 = c * u3 - u2;
		out->c[k] = (float)c;
		out->u2[k] = (float)u2;
		out->u3[k] = (float)u3;
		out->u4[k] = (float)u4;
	}
}

static inline float goertzel_result_f(float v2, float v3, float fac)
{
	float r = v3 * v3 + v2 * v2 - v2 * v3 * fac;
	return r > 0.0f ? r : 0.0f;
}

static inline float sum_sq_f(const float *fdata, int count)
{
	float s[8] = {0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f, 0.0f};
	int i = 0;
	for (; i + 8 <= count; i += 8) {
		for (int k = 0; k < 8; k++) {
			float x = fdata[i + k];
			s[k] += x * x;
		}
	}
	float sum = ((s[0] + s[1]) + (s[2] + s[3])) + ((s[4] + s[5]) + (s[6] + s[7]));
	for (; i < count; i++) {
		float x = fdata[i];
		sum += x * x;
	}
	return sum;
}

template <int N>
static inline void goertzel_step_4(float * __restrict__ v2, float * __restrict__ v3,
				   const float * __restrict__ c, const float * __restrict__ u2,
				   const float * __restrict__ u3, const float * __restrict__ u4,
				   const float * __restrict__ fdata, int count)
{
	float lv2[N];
	float lv3[N];
	for (int k = 0; k < N; k++) {
		lv2[k] = v2[k];
		lv3[k] = v3[k];
	}
	int i = 0;
	for (; i + 4 <= count; i += 4) {
		float x0 = fdata[i + 0];
		float x1 = fdata[i + 1];
		float x2 = fdata[i + 2];
		float x3 = fdata[i + 3];
		for (int k = 0; k < N; k++) {
			float ck = c[k];
			float u2k = u2[k];
			float u3k = u3[k];
			float u4k = u4[k];
			float d0 = x0 - lv2[k];
			float cur = lv3[k];
			float s2 = u2k * d0 + ck * x1 + x2;
			float s3 = u3k * d0 + u2k * x1 + ck * x2 + x3;
			lv2[k] = u3k * cur + s2;
			lv3[k] = u4k * cur + s3;
		}
	}
	for (; i < count; i++) {
		float x = fdata[i];
		for (int k = 0; k < N; k++) {
			float v1 = lv2[k];
			float cur = lv3[k];
			lv2[k] = cur;
			lv3[k] = c[k] * cur - v1 + x;
		}
	}
	for (int k = 0; k < N; k++) {
		v2[k] = lv2[k];
		v3[k] = lv3[k];
	}
}

static inline void goertzel_step_4_single(float *pv2, float *pv3, float c, const float *fdata, int count)
{
	float v2 = *pv2;
	float v3 = *pv3;
	float u2 = c * c - 1.0f;
	float u3 = c * u2 - c;
	float u4 = c * u3 - u2;
	int i = 0;
	for (; i + 4 <= count; i += 4) {
		float x0 = fdata[i + 0];
		float x1 = fdata[i + 1];
		float x2 = fdata[i + 2];
		float x3 = fdata[i + 3];
		float d0 = x0 - v2;
		float s2 = u2 * d0 + c * x1 + x2;
		float s3 = u3 * d0 + u2 * x1 + c * x2 + x3;
		v2 = u3 * v3 + s2;
		v3 = u4 * v3 + s3;
	}
	for (; i < count; i++) {
		float v1 = v2;
		v2 = v3;
		v3 = c * v2 - v1 + fdata[i];
	}
	*pv2 = v2;
	*pv3 = v3;
}

static inline void goertzel_step_8_fax(float *cng_v2, float *cng_v3, float *ced_v2, float *ced_v3,
				       const float *fdata, int count)
{
	float v2a = *cng_v2, v3a = *cng_v3;
	float v2b = *ced_v2, v3b = *ced_v3;
	const float ca = fax_coeffs_8k.c[0], u2a = fax_coeffs_8k.u2[0], u3a = fax_coeffs_8k.u3[0], u4a = fax_coeffs_8k.u4[0];
	const float u5a = fax_coeffs_8k.u5[0], u6a = fax_coeffs_8k.u6[0], u7a = fax_coeffs_8k.u7[0], u8a = fax_coeffs_8k.u8[0];
	const float cb = fax_coeffs_8k.c[1], u2b = fax_coeffs_8k.u2[1], u3b = fax_coeffs_8k.u3[1], u4b = fax_coeffs_8k.u4[1];
	const float u5b = fax_coeffs_8k.u5[1], u6b = fax_coeffs_8k.u6[1], u7b = fax_coeffs_8k.u7[1], u8b = fax_coeffs_8k.u8[1];
	int i = 0;
	for (; i + 8 <= count; i += 8) {
		float x0 = fdata[i + 0], x1 = fdata[i + 1], x2 = fdata[i + 2], x3 = fdata[i + 3];
		float x4 = fdata[i + 4], x5 = fdata[i + 5], x6 = fdata[i + 6], x7 = fdata[i + 7];

		float d0a = x0 - v2a;
		float s6a = ((u6a * d0a + u5a * x1) + (u4a * x2 + u3a * x3)) + ((u2a * x4 + ca * x5) + x6);
		float s7a = ((u7a * d0a + u6a * x1) + (u5a * x2 + u4a * x3)) + ((u3a * x4 + u2a * x5) + (ca * x6 + x7));
		v2a = u7a * v3a + s6a;
		v3a = u8a * v3a + s7a;

		float d0b = x0 - v2b;
		float s6b = ((u6b * d0b + u5b * x1) + (u4b * x2 + u3b * x3)) + ((u2b * x4 + cb * x5) + x6);
		float s7b = ((u7b * d0b + u6b * x1) + (u5b * x2 + u4b * x3)) + ((u3b * x4 + u2b * x5) + (cb * x6 + x7));
		v2b = u7b * v3b + s6b;
		v3b = u8b * v3b + s7b;
	}
	for (; i < count; i++) {
		float x = fdata[i];
		float v1a = v2a;
		v2a = v3a;
		v3a = ca * v2a - v1a + x;
		float v1b = v2b;
		v2b = v3b;
		v3b = cb * v2b - v1b + x;
	}
	*cng_v2 = v2a;
	*cng_v3 = v3a;
	*ced_v2 = v2b;
	*ced_v3 = v3b;
}

static inline void goertzel_init(goertzel_state_t *s, float freq, unsigned int sample_rate)
{
	s->v2 = 0.0f;
	s->v3 = 0.0f;
	s->fac = goertzel_fac_d((double)freq, sample_rate);
}

static inline void goertzel_reset(goertzel_state_t *s)
{
	s->v2 = 0.0f;
	s->v3 = 0.0f;
}

#if 0
static void mute_fragment(struct dsp *dsp, fragment_t *fragment)
{
	if (dsp->mute_fragments >= ARRAY_LEN(dsp->mute_data)) {
		syslog(LOG_ERR, "Too many fragments to mute. Ignoring\n");
		return;
	}

	dsp->mute_data[dsp->mute_fragments++] = *fragment;
}
#endif

static void tone_detect_init(tone_detect_state_t *s, int freq, int duration, int amp, unsigned int sample_rate)
{
	int duration_samples;
	float x;
	int periods_in_block;

	s->freq = freq;

	/* Desired tone duration in samples */
	duration_samples = duration * sample_rate / 1000;
	/* We want to allow 10% deviation of tone duration */
	duration_samples = duration_samples * 9 / 10;

	/* If we want to remove tone, it is important to have block size not
	   to exceed frame size. Otherwise by the moment tone is detected it is too late
	   to squelch it from previous frames. Block size is 20ms at the given sample rate.*/
	s->block_size = (20 * sample_rate) / 1000;

	periods_in_block = s->block_size * freq / sample_rate;

	/* Make sure we will have at least 5 periods at target frequency for analisys.
	   This may make block larger than expected packet and will make squelching impossible
	   but at least we will be detecting the tone */
	if (periods_in_block < 5) {
		periods_in_block = 5;
	}

	/* Now calculate final block size. It will contain integer number of periods */
	s->block_size = periods_in_block * sample_rate / freq;

	/* tone_detect is currently only used to detect fax tones and we
	   do not need squelching the fax tones */
	s->squelch = 0;

	/* Account for the first and the last block to be incomplete
	   and thus no tone will be detected in them */
	s->hits_required = (duration_samples - (s->block_size - 1)) / s->block_size;

	goertzel_init(&s->tone, freq, sample_rate);

	s->samples_pending = s->block_size;
	s->mute_samples = 0;
	s->hit_count = 0;
	s->nohit_count = 0;
	s->lhit = 0;
	s->energy = 0.0f;
	s->zero_state = true;

	/* We want tone energy to be amp decibels above the rest of the signal (the noise).
	   According to Parseval's theorem the energy computed in time domain equals to energy
	   computed in frequency domain. So subtracting energy in the frequency domain (Goertzel result)
	   from the energy in the time domain we will get energy of the remaining signal (without the tone
	   we are detecting). We will be checking that
		10*syslog(Ew / (Et - Ew)) > amp
	   Calculate threshold so that we will be actually checking
		Ew > Et * threshold
	*/

	x = pow(10.0, amp / 10.0);
	s->threshold = x / (x + 1);

	if(dspdebug) syslog(1, "Setup tone %d Hz, %d ms, block_size=%d, hits_required=%d\n", freq, duration, s->block_size, s->hits_required);
}

static void dsp_init_tables(void)
{
	if (VM_ATOMIC_LOAD_ACQUIRE(dsp_tables_initialized)) {
		return;
	}
	__SYNC_LOCK(dsp_tables_init_sync);
	if (!dsp_tables_initialized) {
		alaw_init();
		ulaw_init();

		float dtmf_fac[8];
		for (int i = 0; i < 4; i++) {
			dtmf_fac[i] = goertzel_fac_d((double)dtmf_row[i], DEFAULT_SAMPLE_RATE);
			dtmf_fac[4 + i] = goertzel_fac_d((double)dtmf_col[i], DEFAULT_SAMPLE_RATE);
		}
		fill_goertzel4_from_fac<8>(&dtmf_coeffs_8k, dtmf_fac, 8);

		float mf_fac[8];
		for (int i = 0; i < 6; i++) {
			mf_fac[i] = goertzel_fac_d((double)mf_tones[i], DEFAULT_SAMPLE_RATE);
		}
		mf_fac[6] = 0.0f;
		mf_fac[7] = 0.0f;
		fill_goertzel4_from_fac<8>(&mf_coeffs_8k, mf_fac, 6);

		for (unsigned int m = 0; m < ARRAY_LEN(modes); m++) {
			float pfac[12];
			int max = 0;
			memset(pfac, 0, sizeof(pfac));
			for (unsigned int x = 0; x < ARRAY_LEN(modes[m].freqs); x++) {
				if (modes[m].freqs[x]) {
					pfac[x] = goertzel_fac_d((double)modes[m].freqs[x], DEFAULT_SAMPLE_RATE);
					max = (int)(x + 1);
				}
			}
			fill_goertzel4_from_fac<12>(&prog_coeffs_8k[m], pfac, max);
		}

		const double fax_freqs[2] = { (double)FAX_TONE_CNG_FREQ, (double)FAX_TONE_CED_FREQ };
		for (int j = 0; j < 2; j++) {
			double c = 2.0 * cos(2.0 * M_PI * fax_freqs[j] / (double)DEFAULT_SAMPLE_RATE);
			double u2 = c * c - 1.0;
			double u3 = c * u2 - c;
			double u4 = c * u3 - u2;
			double u5 = c * u4 - u3;
			double u6 = c * u5 - u4;
			double u7 = c * u6 - u5;
			double u8 = c * u7 - u6;
			fax_coeffs_8k.c[j] = (float)c;
			fax_coeffs_8k.u2[j] = (float)u2;
			fax_coeffs_8k.u3[j] = (float)u3;
			fax_coeffs_8k.u4[j] = (float)u4;
			fax_coeffs_8k.u5[j] = (float)u5;
			fax_coeffs_8k.u6[j] = (float)u6;
			fax_coeffs_8k.u7[j] = (float)u7;
			fax_coeffs_8k.u8[j] = (float)u8;
		}

		memset(&default_cng_state_8k, 0, sizeof(default_cng_state_8k));
		memset(&default_ced_state_8k, 0, sizeof(default_ced_state_8k));
		tone_detect_init(&default_cng_state_8k, FAX_TONE_CNG_FREQ, FAX_TONE_CNG_DURATION, FAX_TONE_CNG_DB, DEFAULT_SAMPLE_RATE);
		tone_detect_init(&default_ced_state_8k, FAX_TONE_CED_FREQ, FAX_TONE_CED_DURATION, FAX_TONE_CED_DB, DEFAULT_SAMPLE_RATE);

		VM_ATOMIC_STORE_RELEASE(dsp_tables_initialized, 1);
	}
	__SYNC_UNLOCK(dsp_tables_init_sync);
}

static void fax_detect_init(struct dsp *s)
{
	if (s->sample_rate == DEFAULT_SAMPLE_RATE) {
		dsp_init_tables();
		s->cng_tone_state = default_cng_state_8k;
		s->ced_tone_state = default_ced_state_8k;
	} else {
		tone_detect_init(&s->cng_tone_state, FAX_TONE_CNG_FREQ, FAX_TONE_CNG_DURATION, FAX_TONE_CNG_DB, s->sample_rate);
		tone_detect_init(&s->ced_tone_state, FAX_TONE_CED_FREQ, FAX_TONE_CED_DURATION, FAX_TONE_CED_DB, s->sample_rate);
	}
	if (s->faxmode & DSP_FAXMODE_DETECT_SQUELCH) {
		s->cng_tone_state.squelch = 1;
		s->ced_tone_state.squelch = 1;
	}

}

static void dtmf_detect_init(dtmf_detect_state_t *s, unsigned int sample_rate)
{
	memset(s->v2, 0, sizeof(s->v2));
	memset(s->v3, 0, sizeof(s->v3));
	if (sample_rate == DEFAULT_SAMPLE_RATE) {
		dsp_init_tables();
		memcpy(s->fac, dtmf_coeffs_8k.c, sizeof(s->fac));
	} else {
		for (int i = 0; i < 4; i++) {
			s->fac[i] = goertzel_fac_d((double)dtmf_row[i], sample_rate);
			s->fac[4 + i] = goertzel_fac_d((double)dtmf_col[i], sample_rate);
		}
	}
	s->lasthit = 0;
	s->current_hit = 0;
	s->energy = 0.0f;
	s->current_sample = 0;
	s->hits = 0;
	s->misses = 0;
	s->zero_state = true;
}

static void mf_detect_init(mf_detect_state_t *s, unsigned int sample_rate)
{
	memset(s->v2, 0, sizeof(s->v2));
	memset(s->v3, 0, sizeof(s->v3));
	if (sample_rate == DEFAULT_SAMPLE_RATE) {
		dsp_init_tables();
		memcpy(s->fac, mf_coeffs_8k.c, sizeof(s->fac));
	} else {
		for (int i = 0; i < 6; i++) {
			s->fac[i] = goertzel_fac_d((double)mf_tones[i], sample_rate);
		}
		s->fac[6] = 0.0f;
		s->fac[7] = 0.0f;
	}
	s->hits[0] = s->hits[1] = s->hits[2] = s->hits[3] = s->hits[4] = 0;
	s->current_sample = 0;
	s->current_hit = 0;
	s->zero_state = true;
}

static void digit_detect_init(digit_detect_state_t *s, int mf, unsigned int sample_rate)
{
	s->current_digits = 0;
	s->detected_digits = 0;
	s->lost_digits = 0;
	s->digits[0] = '\0';

	if (mf) {
		mf_detect_init(&s->td.mf, sample_rate);
	} else {
		dtmf_detect_init(&s->td.dtmf, sample_rate);
	}
}

static inline int tone_detect_finish_block(tone_detect_state_t *s, float tone_energy, int nohit_limit)
{
	int hit = 0;
	int res = 0;

	/* Scale to make comparable */
	tone_energy *= 2.0f;
	s->energy *= (float)s->block_size;

	//if(dspdebug) syslog(10, "tone %d, Ew=%.2E, Et=%.2E, s/n=%10.2f\n", s->freq, tone_energy, s->energy, tone_energy / (s->energy - tone_energy));
	if (tone_energy > s->energy * s->threshold) {
		if(dspdebug) syslog(10, "Hit! count=%d\n", s->hit_count);
		hit = 1;
	}

	if (s->hit_count) {
		s->hit_count++;
	}

	if (hit == s->lhit) {
		if (!hit) {
			++s->nohit_count;
			if (s->nohit_count >= nohit_limit) {
				/* (nohit_limit + 1) successive misses. Tone ended */
				s->hit_count = 0;
			}
		} else if (!s->hit_count) {
			s->hit_count++;
			s->nohit_count = 0;
		}
	}

	if (s->hit_count == s->hits_required) {
		if(dspdebug) syslog(1, "%d Hz done detected\n", s->freq);
		res = 1;
	}

	s->lhit = hit;

	/* Reinitialise the detector for the next block */
	goertzel_reset(&s->tone);
	s->zero_state = true;
	s->energy = 0.0f;
	s->samples_pending = s->block_size;

	return res;
}

static int tone_detect_f(struct dsp */*dsp*/, tone_detect_state_t *s, const float *amp, int samples, int nohit_limit)
{
	int limit;
	int res = 0;
	int start, end;
	fragment_t mute = {0, 0};

	if (s->squelch && s->mute_samples > 0) {
		mute.end = (s->mute_samples < samples) ? s->mute_samples : samples;
		s->mute_samples -= mute.end;
	}

	for (start = 0; start < samples; start = end) {
		/* Process in blocks. */
		limit = samples - start;
		if (limit > s->samples_pending) {
			limit = s->samples_pending;
		}
		end = start + limit;

		float blk_e = sum_sq_f(amp + start, limit);
		s->energy += blk_e;
		if (!(s->zero_state && blk_e == 0.0f)) {
			goertzel_step_4_single(&s->tone.v2, &s->tone.v3, s->tone.fac, amp + start, limit);
			s->zero_state = false;
		}

		s->samples_pending -= limit;

		if (s->samples_pending) {
			/* Finished incomplete (last) block */
			break;
		}

		float tone_energy = s->zero_state ? 0.0f : goertzel_result_f(s->tone.v2, s->tone.v3, s->tone.fac);
		if (tone_detect_finish_block(s, tone_energy, nohit_limit)) {
			res = 1;
		}
	}

	return res;
}

static int fax_detect_both_f(struct dsp *dsp, const float *amp, int samples)
{
	tone_detect_state_t *cng = &dsp->cng_tone_state;
	tone_detect_state_t *ced = &dsp->ced_tone_state;
	int res_cng = 0;
	int res_ced = 0;
	int start, end;

	if (cng->squelch && cng->mute_samples > 0) {
		int m = (cng->mute_samples < samples) ? cng->mute_samples : samples;
		cng->mute_samples -= m;
	}
	if (ced->squelch && ced->mute_samples > 0) {
		int m = (ced->mute_samples < samples) ? ced->mute_samples : samples;
		ced->mute_samples -= m;
	}

	for (start = 0; start < samples; start = end) {
		int limit = samples - start;
		if (limit > cng->samples_pending) {
			limit = cng->samples_pending;
		}
		end = start + limit;

		float blk_e = sum_sq_f(amp + start, limit);
		cng->energy += blk_e;
		ced->energy += blk_e;

		if (!(cng->zero_state && ced->zero_state && blk_e == 0.0f)) {
			goertzel_step_8_fax(&cng->tone.v2, &cng->tone.v3, &ced->tone.v2, &ced->tone.v3, amp + start, limit);
			cng->zero_state = false;
			ced->zero_state = false;
		}

		cng->samples_pending -= limit;
		ced->samples_pending -= limit;

		if (cng->samples_pending) {
			break;
		}

		float cng_e = cng->zero_state ? 0.0f : goertzel_result_f(cng->tone.v2, cng->tone.v3, fax_coeffs_8k.c[0]);
		float ced_e = ced->zero_state ? 0.0f : goertzel_result_f(ced->tone.v2, ced->tone.v3, fax_coeffs_8k.c[1]);

		if (tone_detect_finish_block(cng, cng_e, 1)) {
			res_cng = 1;
		}
		if (tone_detect_finish_block(ced, ced_e, 2)) {
			res_ced = 1;
		}
	}

	if (res_ced) {
		return 'e';
	}
	if (res_cng) {
		return 'f';
	}
	return 0;
}

static void store_digit(digit_detect_state_t *s, char digit)
{
	s->detected_digits++;
	if (s->current_digits < MAX_DTMF_DIGITS) {
		s->digitlen[s->current_digits] = 0;
		s->digits[s->current_digits++] = digit;
		s->digits[s->current_digits] = '\0';
	} else {
		syslog(4, "Digit lost due to full buffer");
		s->lost_digits++;
	}
}

static int dtmf_detect_f(struct dsp *dsp, digit_detect_state_t *s, const float *amp, int samples, int /*squelch*/, int relax)
{
	float row_energy[4];
	float col_energy[4];
	int i;
	int sample;
	int best_row;
	int best_col;
	int hit;
	int limit;
	dtmf_detect_state_t *dtmf = &s->td.dtmf;
	goertzel4_coeffs_t<8> custom_coeffs;
	const goertzel4_coeffs_t<8> *coeffs;

	if (dsp->sample_rate == DEFAULT_SAMPLE_RATE) {
		coeffs = &dtmf_coeffs_8k;
	} else {
		fill_goertzel4_from_fac<8>(&custom_coeffs, dtmf->fac, 8);
		coeffs = &custom_coeffs;
	}

	hit = 0;
	for (sample = 0; sample < samples; sample = limit) {
		/* DTMF_GSIZE is optimised to meet the DTMF specs. */
		int chunk = samples - sample;
		int rem = DTMF_GSIZE - dtmf->current_sample;
		if (chunk > rem) {
			chunk = rem;
		}
		limit = sample + chunk;

		float blk_e = sum_sq_f(amp + sample, chunk);
		dtmf->energy += blk_e;

		bool skipped_goertzel = false;
		if (dtmf->current_sample == 0 && chunk == DTMF_GSIZE && blk_e < 750000.0f) {
			/* Cauchy-Schwarz: 102 * 750000 = 7.65e7 < DTMF_THRESHOLD (8.0e7) */
			skipped_goertzel = true;
		} else if (dtmf->zero_state && blk_e == 0.0f) {
			skipped_goertzel = true;
		} else {
			goertzel_step_4<8>(dtmf->v2, dtmf->v3, coeffs->c, coeffs->u2, coeffs->u3, coeffs->u4, amp + sample, chunk);
			dtmf->zero_state = false;
		}

		dtmf->current_sample += chunk;
		if (dtmf->current_sample < DTMF_GSIZE) {
			continue;
		}

		/* We are at the end of a DTMF detection block */
		hit = 0;
		if (!skipped_goertzel) {
			/* Find the peak row and the peak column */
			row_energy[0] = goertzel_result_f(dtmf->v2[0], dtmf->v3[0], dtmf->fac[0]);
			col_energy[0] = goertzel_result_f(dtmf->v2[4], dtmf->v3[4], dtmf->fac[4]);

			for (best_row = best_col = 0, i = 1; i < 4; i++) {
				row_energy[i] = goertzel_result_f(dtmf->v2[i], dtmf->v3[i], dtmf->fac[i]);
				if (row_energy[i] > row_energy[best_row]) {
					best_row = i;
				}
				col_energy[i] = goertzel_result_f(dtmf->v2[4 + i], dtmf->v3[4 + i], dtmf->fac[4 + i]);
				if (col_energy[i] > col_energy[best_col]) {
					best_col = i;
				}
			}
			/* Basic signal level test and the twist test */
			if (row_energy[best_row] >= DTMF_THRESHOLD &&
			    col_energy[best_col] >= DTMF_THRESHOLD &&
			    col_energy[best_col] < row_energy[best_row] * (relax ? relax_dtmf_reverse_twist : dtmf_reverse_twist) &&
			    row_energy[best_row] < col_energy[best_col] * (relax ? relax_dtmf_normal_twist : dtmf_normal_twist)) {
				/* Relative peak test */
				for (i = 0; i < 4; i++) {
					if ((i != best_col &&
					    col_energy[i] * DTMF_RELATIVE_PEAK_COL > col_energy[best_col]) ||
					    (i != best_row
					     && row_energy[i] * DTMF_RELATIVE_PEAK_ROW > row_energy[best_row])) {
						break;
					}
				}
				/* ... and fraction of total energy test */
				if (i >= 4 &&
				    (row_energy[best_row] + col_energy[best_col]) > DTMF_TO_TOTAL_ENERGY * dtmf->energy) {
					/* Got a hit */
					hit = dtmf_positions[(best_row << 2) + best_col];
				}
			}
		}

		if (dtmf->current_hit) {
			/* We are in the middle of a digit already */
			if (hit != dtmf->current_hit) {
				dtmf->misses++;
				if (dtmf->misses == dtmf_misses_to_end) {
					/* There were enough misses to consider digit ended */
					dtmf->current_hit = 0;
				}
			} else {
				dtmf->misses = 0;
				/* Current hit was same as last, so increment digit duration (of last digit) */
				if (s->current_digits > 0) {
					s->digitlen[s->current_digits - 1] += DTMF_GSIZE;
				}
			}
		}

		/* Look for a start of a new digit no matter if we are already in the middle of some
		   digit or not. This is because hits_to_begin may be smaller than misses_to_end
		   and we may find begin of new digit before we consider last one ended. */

		if (hit != dtmf->lasthit) {
			dtmf->lasthit = hit;
			dtmf->hits = 0;
		}
		if (hit && hit != dtmf->current_hit) {
			dtmf->hits++;
			if (dtmf->hits == dtmf_hits_to_begin) {
				store_digit(s, hit);
				if (s->current_digits > 0) {
					s->digitlen[s->current_digits - 1] = dtmf_hits_to_begin * DTMF_GSIZE;
				}
				dtmf->current_hit = hit;
				dtmf->misses = 0;
			}
		}

		/* Reinitialise the detector for the next block */
		if (!dtmf->zero_state) {
			memset(dtmf->v2, 0, sizeof(dtmf->v2));
			memset(dtmf->v3, 0, sizeof(dtmf->v3));
			dtmf->zero_state = true;
		}
		dtmf->energy = 0.0f;
		dtmf->current_sample = 0;
	}

	return (dtmf->current_hit);	/* return the debounced hit */
}

static int mf_detect_f(struct dsp *dsp, digit_detect_state_t *s, const float *amp,
		int samples, int /*squelch*/, int /*relax*/)
{
	float energy[6];
	int best;
	int second_best;
	int i;
	int sample;
	int hit;
	int limit;
	mf_detect_state_t *mf = &s->td.mf;
	goertzel4_coeffs_t<8> custom_coeffs;
	const goertzel4_coeffs_t<8> *coeffs;

	if (dsp->sample_rate == DEFAULT_SAMPLE_RATE) {
		coeffs = &mf_coeffs_8k;
	} else {
		fill_goertzel4_from_fac<8>(&custom_coeffs, mf->fac, 6);
		coeffs = &custom_coeffs;
	}

	hit = 0;
	for (sample = 0; sample < samples; sample = limit) {
		/* 80 is optimised to meet the MF specs. */
		/* XXX So then why is MF_GSIZE defined as 120? */
		int chunk = samples - sample;
		int rem = MF_GSIZE - mf->current_sample;
		if (chunk > rem) {
			chunk = rem;
		}
		limit = sample + chunk;

		float blk_e = sum_sq_f(amp + sample, chunk);
		bool skipped_goertzel = false;
		if (mf->current_sample == 0 && chunk == MF_GSIZE && blk_e < 1.2e7f) {
			/* Cauchy-Schwarz: 120 * 1.2e7 = 1.44e9 < BELL_MF_THRESHOLD (1.6e9) */
			skipped_goertzel = true;
		} else if (mf->zero_state && blk_e == 0.0f) {
			skipped_goertzel = true;
		} else {
			goertzel_step_4<8>(mf->v2, mf->v3, coeffs->c, coeffs->u2, coeffs->u3, coeffs->u4, amp + sample, chunk);
			mf->zero_state = false;
		}

		mf->current_sample += chunk;
		if (mf->current_sample < MF_GSIZE) {
			continue;
		}
		/* We're at the end of an MF detection block.  */
		hit = 0;
		if (!skipped_goertzel) {
			energy[0] = goertzel_result_f(mf->v2[0], mf->v3[0], mf->fac[0]);
			energy[1] = goertzel_result_f(mf->v2[1], mf->v3[1], mf->fac[1]);
			if (energy[0] > energy[1]) {
				best = 0;
				second_best = 1;
			} else {
				best = 1;
				second_best = 0;
			}
			for (i = 2; i < 6; i++) {
				energy[i] = goertzel_result_f(mf->v2[i], mf->v3[i], mf->fac[i]);
				if (energy[i] >= energy[best]) {
					second_best = best;
					best = i;
				} else if (energy[i] >= energy[second_best]) {
					second_best = i;
				}
			}
			/* Basic signal level and twist tests */
			if (energy[best] >= BELL_MF_THRESHOLD && energy[second_best] >= BELL_MF_THRESHOLD
			    && energy[best] < energy[second_best]*BELL_MF_TWIST
			    && energy[best] * BELL_MF_TWIST > energy[second_best]) {
				/* Relative peak test */
				hit = -1;
				for (i = 0; i < 6; i++) {
					if (i != best && i != second_best) {
						if (energy[i]*BELL_MF_RELATIVE_PEAK >= energy[second_best]) {
							/* The best two are not clearly the best */
							hit = 0;
							break;
						}
					}
				}
			}
			if (hit) {
				/* Get the values into ascending order */
				if (second_best < best) {
					i = best;
					best = second_best;
					second_best = i;
				}
				best = best * 5 + second_best - 1;
				hit = bell_mf_positions[best];
				if (hit == mf->hits[4] && hit == mf->hits[3] &&
				   ((hit != '*' && hit != mf->hits[2] && hit != mf->hits[1])||
				    (hit == '*' && hit == mf->hits[2] && hit != mf->hits[1] &&
				    hit != mf->hits[0]))) {
					store_digit(s, hit);
				}
			}
		}

		if (hit != mf->hits[4] && hit != mf->hits[3]) {
			/* Two successive block without a hit terminate current digit */
			mf->current_hit = 0;
		}

		mf->hits[0] = mf->hits[1];
		mf->hits[1] = mf->hits[2];
		mf->hits[2] = mf->hits[3];
		mf->hits[3] = mf->hits[4];
		mf->hits[4] = hit;

		/* Reinitialise the detector for the next block */
		if (!mf->zero_state) {
			memset(mf->v2, 0, sizeof(mf->v2));
			memset(mf->v3, 0, sizeof(mf->v3));
			mf->zero_state = true;
		}
		mf->current_sample = 0;
	}

	return (mf->current_hit); /* return the debounced hit */
}

static inline int pair_there(float p1, float p2, float i1, float i2, float e)
{
	/* See if p1 and p2 are there, relative to i1 and i2 and total energy */
	/* Make sure absolute levels are high enough */
	if ((p1 < TONE_MIN_THRESH) || (p2 < TONE_MIN_THRESH)) {
		return 0;
	}
	/* Amplify ignored stuff */
	i2 *= TONE_THRESH;
	i1 *= TONE_THRESH;
	e *= TONE_THRESH;
	/* Check first tone */
	if ((p1 < i1) || (p1 < i2) || (p1 < e)) {
		return 0;
	}
	/* And second */
	if ((p2 < i1) || (p2 < i2) || (p2 < e)) {
		return 0;
	}
	/* Guess it's there... */
	return 1;
}

static int __dsp_call_progress_f(struct dsp *dsp, const float *s, int len)
{
	int y;
	int pass;
	int res = 0;
	goertzel4_coeffs_t<12> custom_coeffs;
	const goertzel4_coeffs_t<12> *coeffs;

	if (dsp->sample_rate == DEFAULT_SAMPLE_RATE && (unsigned int)dsp->progmode < ARRAY_LEN(modes)) {
		coeffs = &prog_coeffs_8k[dsp->progmode];
	} else {
		fill_goertzel4_from_fac<12>(&custom_coeffs, dsp->freqs_fac, dsp->freqcount);
		coeffs = &custom_coeffs;
	}

	while (len > 0) {
		/* Take the lesser of the number of samples we need and what we have */
		pass = len;
		if (pass > dsp->gsamp_size - dsp->gsamps) {
			pass = dsp->gsamp_size - dsp->gsamps;
		}
		float blk_e = sum_sq_f(s, pass);
		dsp->genergy += blk_e;

		bool skipped_goertzel = false;
		if (dsp->gsamps == 0 && pass == dsp->gsamp_size && blk_e < 500000.0f) {
			/* Cauchy-Schwarz: 188 * 500000 = 9.4e7 < TONE_MIN_THRESH (1e8) */
			skipped_goertzel = true;
		} else if (dsp->gzero && blk_e == 0.0f) {
			skipped_goertzel = true;
		} else {
			if (dsp->freqcount <= 4) {
				goertzel_step_4<4>(dsp->freqs_v2, dsp->freqs_v3, coeffs->c, coeffs->u2, coeffs->u3, coeffs->u4, s, pass);
			} else {
				goertzel_step_4<12>(dsp->freqs_v2, dsp->freqs_v3, coeffs->c, coeffs->u2, coeffs->u3, coeffs->u4, s, pass);
			}
			dsp->gzero = false;
		}

		s += pass;
		dsp->gsamps += pass;
		len -= pass;
		if (dsp->gsamps == dsp->gsamp_size) {
			int newstate = DSP_TONE_STATE_SILENCE;
			switch (dsp->progmode) {
			case PROG_MODE_NA:
				if (skipped_goertzel) {
					newstate = DSP_TONE_STATE_SILENCE;
				} else {
					float hz[10];
					for (y = 0; y < 10; y++) {
						hz[y] = goertzel_result_f(dsp->freqs_v2[y], dsp->freqs_v3[y], dsp->freqs_fac[y]);
					}
					if (pair_there(hz[HZ_480], hz[HZ_620], hz[HZ_350], hz[HZ_440], dsp->genergy)) {
						newstate = DSP_TONE_STATE_BUSY;
					} else if (pair_there(hz[HZ_440], hz[HZ_480], hz[HZ_350], hz[HZ_620], dsp->genergy)) {
						newstate = DSP_TONE_STATE_RINGING;
					} else if (pair_there(hz[HZ_350], hz[HZ_440], hz[HZ_480], hz[HZ_620], dsp->genergy)) {
						newstate = DSP_TONE_STATE_DIALTONE;
					} else if (pair_there(hz[HZ_400], hz[HZ_450], hz[HZ_350], hz[HZ_620], dsp->genergy) &&
						   hz[HZ_400] > TONE_MIN_THRESH * TONE_THRESH &&
						   hz[HZ_450] > TONE_MIN_THRESH * TONE_THRESH) {
						//UK RINGING
						//both tones must also reach the minimum level of the 425Hz branch,
						//pair_there alone accepts 10x weaker tones and fading speech
						//harmonics near 425Hz then complete a ringing run (false FAS)
						newstate = DSP_TONE_STATE_RINGING;
					} else if (hz[HZ_425] > TONE_MIN_THRESH * TONE_THRESH &&
						   hz[HZ_425] > dsp->genergy * TONE_THRESH &&
						   hz[HZ_425] > hz[HZ_350] * TONE_THRESH &&
						   hz[HZ_425] > hz[HZ_620] * TONE_THRESH) {
						//CZECH / europe RINGING
						//the 425Hz tone must dominate total block energy and the
						//neighbour bands (as pair_there requires), otherwise speech
						//harmonics near 425Hz classify as ringing (false FAS)
						newstate = DSP_TONE_STATE_RINGING;
					} else if (hz[HZ_950] > TONE_MIN_THRESH * TONE_THRESH) {
						newstate = DSP_TONE_STATE_SPECIAL1;
					} else if (hz[HZ_1400] > TONE_MIN_THRESH * TONE_THRESH) {
						/* End of SPECIAL1 or middle of SPECIAL2 */
						if (dsp->tstate == DSP_TONE_STATE_SPECIAL1 || dsp->tstate == DSP_TONE_STATE_SPECIAL2) {
							newstate = DSP_TONE_STATE_SPECIAL2;
						}
					} else if (hz[HZ_1800] > TONE_MIN_THRESH * TONE_THRESH) {
						/* End of SPECIAL2 or middle of SPECIAL3 */
						if (dsp->tstate == DSP_TONE_STATE_SPECIAL2 || dsp->tstate == DSP_TONE_STATE_SPECIAL3) {
							newstate = DSP_TONE_STATE_SPECIAL3;
						}
					} else if (dsp->genergy > TONE_MIN_THRESH * TONE_THRESH) {
						newstate = DSP_TONE_STATE_TALKING;
					} else {
						newstate = DSP_TONE_STATE_SILENCE;
					}
				}
				break;
#if 0
			case PROG_MODE_CR:
				if (hz[HZ_425] > TONE_MIN_THRESH * TONE_THRESH) {
					newstate = DSP_TONE_STATE_RINGING;
				} else if (dsp->genergy > TONE_MIN_THRESH * TONE_THRESH) {
					newstate = DSP_TONE_STATE_TALKING;
				} else {
					newstate = DSP_TONE_STATE_SILENCE;
				}
				break;
			case PROG_MODE_UK:
				if (hz[HZ_400UK] > TONE_MIN_THRESH * TONE_THRESH) {
					newstate = DSP_TONE_STATE_HUNGUP;
				} else if (pair_there(hz[HZ_350UK], hz[HZ_440UK], hz[HZ_400UK], hz[HZ_400UK], dsp->genergy)) {
					newstate = DSP_TONE_STATE_DIALTONE;
				}
				break;
#endif
			default:
				syslog(LOG_WARNING, "Can't process in unknown prog mode '%u'\n", dsp->progmode);
			}
			if (newstate == dsp->tstate) {
				dsp->tcount++;
				if (dsp->ringtimeout) {
					dsp->ringtimeout++;
				}
				switch (dsp->tstate) {
				case DSP_TONE_STATE_RINGING:
					if ((dsp->features & DSP_PROGRESS_RINGING) &&
					    (dsp->tcount == THRESH_RING)) {
						res = AST_CONTROL_RINGING;
						dsp->ringtimeout = 1;
					}
					break;
				case DSP_TONE_STATE_BUSY:
					if ((dsp->features & DSP_PROGRESS_BUSY) &&
					    (dsp->tcount == THRESH_BUSY)) {
						res = AST_CONTROL_BUSY;
						dsp->features &= ~DSP_FEATURE_CALL_PROGRESS;
					}
					break;
				case DSP_TONE_STATE_TALKING:
					if ((dsp->features & DSP_PROGRESS_TALK) &&
					    (dsp->tcount == THRESH_TALK)) {
						res = AST_CONTROL_ANSWER;
						dsp->features &= ~DSP_FEATURE_CALL_PROGRESS;
					}
					break;
				case DSP_TONE_STATE_SPECIAL3:
					if ((dsp->features & DSP_PROGRESS_CONGESTION) &&
					    (dsp->tcount == THRESH_CONGESTION)) {
						res = AST_CONTROL_CONGESTION;
						dsp->features &= ~DSP_FEATURE_CALL_PROGRESS;
					}
					break;
				case DSP_TONE_STATE_HUNGUP:
					if ((dsp->features & DSP_FEATURE_CALL_PROGRESS) &&
					    (dsp->tcount == THRESH_HANGUP)) {
						res = AST_CONTROL_HANGUP;
						dsp->features &= ~DSP_FEATURE_CALL_PROGRESS;
					}
					break;
				}
				if (dsp->ringtimeout == THRESH_RING2ANSWER) {
					if(dspdebug) syslog(1, "Consider call as answered because of timeout after last ring\n");
					res = AST_CONTROL_ANSWER;
					dsp->features &= ~DSP_FEATURE_CALL_PROGRESS;
				}
			} else {
				if(dspdebug) syslog(5, "Stop state %d with duration %d\n", dsp->tstate, dsp->tcount);
				if(dspdebug) syslog(5, "Start state %d\n", newstate);
				dsp->tstate = newstate;
				dsp->tcount = 1;
			}

			/* Reset goertzel */
			if (!dsp->gzero) {
				memset(dsp->freqs_v2, 0, sizeof(dsp->freqs_v2));
				memset(dsp->freqs_v3, 0, sizeof(dsp->freqs_v3));
				dsp->gzero = true;
			}
			dsp->gsamps = 0;
			dsp->genergy = 0.0f;
		}
	}

	return res;
}

int dsp_call_progress(struct dsp *dsp, short *data, int samples)
{
	if (!dsp || !data || samples <= 0) {
		return 0;
	}
	float fdata_stack[1024];
	float *fdata = (samples <= 1024) ? fdata_stack : new FILE_LINE(3003) float[samples];
	if (!fdata) {
		return 0;
	}
	for (int i = 0; i < samples; i++) {
		fdata[i] = (float)data[i];
	}
	int res = __dsp_call_progress_f(dsp, fdata, samples);
	if (fdata != fdata_stack) {
		delete [] fdata;
	}
	return res;
}

static inline int __dsp_silence_noise_finish(struct dsp *dsp, int len, u_int64_t accum, int *totalsilence, int *totalnoise, u_int16_t *frames_energy, bool track_busy)
{
	int res = 0;

	if (len == 160) {
		dsp->received += 1;
	} else {
		dsp->received += len / 160;
	}

	if(dsp->counter >= 159 and dsp->counter <= 195) { // tolerance 159-195 frames for 20ms 
		// 20ms (8khz) silence - count loss and reset counter;
		dsp->loss++;  // number of consecutive silence 20ms frames 
		//if(dsp->counter > 161) printf("hit los %u ++ %d\n", dsp->counter, dsp->loss);
		dsp->counter = 0;
	} else {
		if(dsp->loss) {
			if(dsp->loss <= 3) {
				// store loss only if there were max 3 consecutive lost silence frames
				dsp->loss_hist[dsp->loss]++;
				dsp->loss = 0;
			} else {
				// any consecutive loss > 2 resets loss counter to 0
				dsp->loss = 0;
			}
		}
		dsp->loss = 0;
	}

	unsigned int avg_energy;
	if (len == 160) {
		avg_energy = (unsigned int)accum / 160U;
	} else if (len <= 65535) {
		avg_energy = (unsigned int)accum / (unsigned int)len;
	} else {
		avg_energy = (unsigned int)(accum / (u_int64_t)len);
	}

	int frame_ms = (dsp->sample_rate == DEFAULT_SAMPLE_RATE)
		? (len >> 3)
		: ((dsp->sample_rate >= 1000) ? (int)(len / (dsp->sample_rate / 1000)) : 0);

	if ((int)avg_energy < dsp->threshold) {
		/* Silent */
		dsp->totalsilence += frame_ms;
		if (dsp->totalnoise && track_busy) {
			/* Move and save history */
			if (dsp->busycount > 1) {
				memmove(dsp->historicnoise + DSP_HISTORY - dsp->busycount, dsp->historicnoise + DSP_HISTORY - dsp->busycount + 1, (dsp->busycount - 1) * sizeof(dsp->historicnoise[0]));
			}
			dsp->historicnoise[DSP_HISTORY - 1] = dsp->totalnoise;
/* we don't want to check for busydetect that frequently */
#if 0
			dsp->busymaybe = 1;
#endif
		}
		dsp->totalnoise = 0;
		res = 1;
	} else {
		/* Not silent */
		dsp->totalnoise += frame_ms;
		if (dsp->totalsilence && track_busy) {
			int silence1 = dsp->historicsilence[DSP_HISTORY - 1];
			int silence2 = dsp->historicsilence[DSP_HISTORY - 2];
			/* Move and save history */
			if (dsp->busycount > 1) {
				memmove(dsp->historicsilence + DSP_HISTORY - dsp->busycount, dsp->historicsilence + DSP_HISTORY - dsp->busycount + 1, (dsp->busycount - 1) * sizeof(dsp->historicsilence[0]));
			}
			dsp->historicsilence[DSP_HISTORY - 1] = dsp->totalsilence;
			/* check if the previous sample differs only by BUSY_PERCENT from the one before it */
			if (silence1 < silence2) {
				if (silence1 + silence1 * BUSY_PERCENT / 100 >= silence2) {
					dsp->busymaybe = 1;
				} else {
					dsp->busymaybe = 0;
				}
			} else {
				if (silence1 - silence1 * BUSY_PERCENT / 100 <= silence2) {
					dsp->busymaybe = 1;
				} else {
					dsp->busymaybe = 0;
				}
			}
		}
		dsp->totalsilence = 0;
	}
	if (totalsilence) {
		*totalsilence = dsp->totalsilence;
	}
	if (totalnoise) {
		*totalnoise = dsp->totalnoise;
	}
	if (frames_energy) {
		*frames_energy = (u_int16_t)avg_energy;
	}
	return res;
}

static int __dsp_silence_noise(struct dsp *dsp, short *s, int len, int *totalsilence, int *totalnoise, u_int16_t *frames_energy, bool track_busy)
{
	if (len <= 0) {
		return 0;
	}
	int zero_threshold = dsp->codec == PAYLOAD_PCMA ? 8 : 0;
	u_int64_t accum = 0;

	if (len <= 65535) {
		unsigned int a = 0;
		for (int x = 0; x < len; x++) {
			int v = s[x];
			a += (unsigned int)(v < 0 ? -v : v);
		}
		accum = a;
	} else {
		for (int x = 0; x < len; x++) {
			int v = s[x];
			accum += (unsigned int)(v < 0 ? -v : v);
		}
	}

	int last_abs = s[len - 1] < 0 ? -(int)s[len - 1] : (int)s[len - 1];
	if (last_abs > zero_threshold) {
		dsp->counter = 0;
		dsp->last_zero = false;
	} else {
		int k = len - 2;
		while (k >= 0) {
			int av = s[k] < 0 ? -(int)s[k] : (int)s[k];
			if (av > zero_threshold) {
				break;
			}
			k--;
		}
		if (k < 0) {
			dsp->counter += dsp->last_zero ? (unsigned int)len : (unsigned int)(len - 1);
		} else {
			dsp->counter = (unsigned int)(len - k - 2);
		}
		dsp->last_zero = true;
	}

	return __dsp_silence_noise_finish(dsp, len, accum, totalsilence, totalnoise, frames_energy, track_busy);
}

static int __dsp_silence_noise_g711(struct dsp *dsp, const unsigned char *payload, int len, int codec, int *totalsilence, int *totalnoise, u_int16_t *frames_energy, bool track_busy)
{
	if (len <= 0) {
		return 0;
	}
	const unsigned short *abs_lut = (codec == PAYLOAD_PCMA) ? __alaw_abs : __ulaw_abs;
	unsigned char zero_val = (codec == PAYLOAD_PCMA) ? 0x55 : 0x7F;
	u_int64_t accum = 0;

	if (len <= 65535) {
		unsigned int a0 = 0, a1 = 0, a2 = 0, a3 = 0;
		int x = 0;
		for (; x + 4 <= len; x += 4) {
			a0 += abs_lut[payload[x + 0]];
			a1 += abs_lut[payload[x + 1]];
			a2 += abs_lut[payload[x + 2]];
			a3 += abs_lut[payload[x + 3]];
		}
		unsigned int a = a0 + a1 + a2 + a3;
		for (; x < len; x++) {
			a += abs_lut[payload[x]];
		}
		accum = a;
	} else {
		for (int x = 0; x < len; x++) {
			accum += abs_lut[payload[x]];
		}
	}

	if ((payload[len - 1] & 0x7F) != zero_val) {
		dsp->counter = 0;
		dsp->last_zero = false;
	} else if (accum == (codec == PAYLOAD_PCMA ? (u_int64_t)len * 8ULL : 0ULL)) {
		dsp->counter += dsp->last_zero ? (unsigned int)len : (unsigned int)(len - 1);
		dsp->last_zero = true;
	} else {
		int k = len - 2;
		while (k >= 0 && (payload[k] & 0x7F) == zero_val) {
			k--;
		}
		dsp->counter = (unsigned int)(len - k - 2);
		dsp->last_zero = true;
	}

	return __dsp_silence_noise_finish(dsp, len, accum, totalsilence, totalnoise, frames_energy, track_busy);
}

int dsp_busydetect(struct dsp *dsp)
{
	int res = 0, x;
#ifndef BUSYDETECT_TONEONLY
	int avgsilence = 0, hitsilence = 0;
#endif
	int avgtone = 0, hittone = 0;

	/* if we have a 4 length pattern, the way busymaybe is set doesn't help us. */
	if (dsp->busy_cadence.length != 4) {
		if (!dsp->busymaybe) {
			return res;
		}
	}

	for (x = DSP_HISTORY - dsp->busycount; x < DSP_HISTORY; x++) {
#ifndef BUSYDETECT_TONEONLY
		avgsilence += dsp->historicsilence[x];
#endif
		avgtone += dsp->historicnoise[x];
	}
#ifndef BUSYDETECT_TONEONLY
	avgsilence /= dsp->busycount;
#endif
	avgtone /= dsp->busycount;
	for (x = DSP_HISTORY - dsp->busycount; x < DSP_HISTORY; x++) {
#ifndef BUSYDETECT_TONEONLY
		if (avgsilence > dsp->historicsilence[x]) {
			if (avgsilence - (avgsilence * BUSY_PERCENT / 100) <= dsp->historicsilence[x]) {
				hitsilence++;
			}
		} else {
			if (avgsilence + (avgsilence * BUSY_PERCENT / 100) >= dsp->historicsilence[x]) {
				hitsilence++;
			}
		}
#endif
		if (avgtone > dsp->historicnoise[x]) {
			if (avgtone - (avgtone * BUSY_PERCENT / 100) <= dsp->historicnoise[x]) {
				hittone++;
			}
		} else {
			if (avgtone + (avgtone * BUSY_PERCENT / 100) >= dsp->historicnoise[x]) {
				hittone++;
			}
		}
	}
#ifndef BUSYDETECT_TONEONLY
	if ((hittone >= dsp->busycount - 1) && (hitsilence >= dsp->busycount - 1) &&
	    (avgtone >= BUSY_MIN && avgtone <= BUSY_MAX) &&
	    (avgsilence >= BUSY_MIN && avgsilence <= BUSY_MAX)) {
#else
	if ((hittone >= dsp->busycount - 1) && (avgtone >= BUSY_MIN && avgtone <= BUSY_MAX)) {
#endif
#ifdef BUSYDETECT_COMPARE_TONE_AND_SILENCE
		if (avgtone > avgsilence) {
			if (avgtone - avgtone*BUSY_PERCENT/100 <= avgsilence) {
				res = 1;
			}
		} else {
			if (avgtone + avgtone*BUSY_PERCENT/100 >= avgsilence) {
				res = 1;
			}
		}
#else
		res = 1;
#endif
	}

	/* If we have a 4-length pattern, we can go ahead and just check it in a different way. */
	if (dsp->busy_cadence.length == 4) {
		int x;
		int errors = 0;
		int errors_max = ((4 * dsp->busycount) / 100.0) * (double)BUSY_PAT_PERCENT;

		for (x = DSP_HISTORY - (dsp->busycount & ~1); x + 1 < DSP_HISTORY; x += 2) {
			int temp_error;
			temp_error = abs(dsp->historicnoise[x] - dsp->busy_cadence.pattern[0]);
			if ((temp_error * 100) / dsp->busy_cadence.pattern[0] > BUSY_PERCENT) {
				errors++;
			}

			temp_error = abs(dsp->historicnoise[x + 1] - dsp->busy_cadence.pattern[2]);
			if ((temp_error * 100) / dsp->busy_cadence.pattern[2] > BUSY_PERCENT) {
				errors++;
			}

			temp_error = abs(dsp->historicsilence[x] - dsp->busy_cadence.pattern[1]);
			if ((temp_error * 100) / dsp->busy_cadence.pattern[1] > BUSY_PERCENT) {
				errors++;
			}

			temp_error = abs(dsp->historicsilence[x + 1] - dsp->busy_cadence.pattern[3]);
			if ((temp_error * 100) / dsp->busy_cadence.pattern[3] > BUSY_PERCENT) {
				errors++;
			}
		}

		if(dspdebug) syslog(5, "errors = %d  max = %d\n", errors, errors_max);

		if (errors <= errors_max) {
			return 1;
		}
	}

	/* If we know the expected busy tone length, check we are in the range */
	if (res && (dsp->busy_cadence.pattern[0] > 0)) {
		if (abs(avgtone - dsp->busy_cadence.pattern[0]) > MAX(dsp->busy_cadence.pattern[0]*BUSY_PAT_PERCENT/100, 20)) {
#ifdef BUSYDETECT_DEBUG
			if(dspdebug) syslog(5, "busy detector: avgtone of %d not close enough to desired %d\n",
				avgtone, dsp->busy_cadence.pattern[0]);
#endif
			res = 0;
		}
	}
#ifndef BUSYDETECT_TONEONLY
	/* If we know the expected busy tone silent-period length, check we are in the range */
	if (res && (dsp->busy_cadence.pattern[1] > 0)) {
		if (abs(avgsilence - dsp->busy_cadence.pattern[1]) > MAX(dsp->busy_cadence.pattern[1]*BUSY_PAT_PERCENT/100, 20)) {
#ifdef BUSYDETECT_DEBUG
		if(dspdebug) syslog(5, "busy detector: avgsilence of %d not close enough to desired %d\n",
			avgsilence, dsp->busy_cadence.pattern[1]);
#endif
			res = 0;
		}
	}
#endif
#if !defined(BUSYDETECT_TONEONLY) && defined(BUSYDETECT_DEBUG)
	if (res) {
		if(dspdebug) syslog(5, "dsp_busydetect detected busy, avgtone: %d, avgsilence %d\n", avgtone, avgsilence);
	} else {
		if(dspdebug) syslog(5, "busy detector: FAILED with avgtone: %d, avgsilence %d\n", avgtone, avgsilence);
	}
#endif
	return res;
}

static int dsp_silence_noise_with_energy(struct dsp *dsp, short *data, int len, int *total, u_int16_t *frames_energy, int noise)
{
	if (noise) {
		return __dsp_silence_noise(dsp, data, len, NULL, total, frames_energy, true);
	} else {
		return __dsp_silence_noise(dsp, data, len, total, NULL, frames_energy, true);
	}
}

int dsp_silence_with_energy(struct dsp *dsp, short *data, int len, int *totalsilence, u_int16_t *frames_energy)
{
	return dsp_silence_noise_with_energy(dsp, data, len, totalsilence, frames_energy, 0);
}

int dsp_silence(struct dsp *dsp, short *data, int len, int *totalsilence)
{
	return dsp_silence_noise_with_energy(dsp, data, len, totalsilence, NULL, 0);
}

int dsp_noise(struct dsp *dsp, short *data, int len, int *totalnoise)
{
	return dsp_silence_noise_with_energy(dsp, data, len, totalnoise, NULL, 1);
}

static int dsp_process_goertzel_f(struct dsp *dsp, const float *fdata, int len, int res, char *event_digit, int *event_len, int *res_call_progress)
{
	int digit = 0, fax_digit = 0;

	if ((dsp->features & DSP_FEATURE_FAX_DETECT)) {
		if ((dsp->faxmode & DSP_FAXMODE_DETECT_ALL) == DSP_FAXMODE_DETECT_ALL &&
		    dsp->sample_rate == DEFAULT_SAMPLE_RATE &&
		    dsp->cng_tone_state.block_size == 160 && dsp->ced_tone_state.block_size == 160 &&
		    dsp->cng_tone_state.samples_pending == dsp->ced_tone_state.samples_pending) {
			fax_digit = fax_detect_both_f(dsp, fdata, len);
		} else {
			if ((dsp->faxmode & DSP_FAXMODE_DETECT_CNG) && tone_detect_f(dsp, &dsp->cng_tone_state, fdata, len, 1)) {
				fax_digit = 'f';
			}

			if ((dsp->faxmode & DSP_FAXMODE_DETECT_CED) && tone_detect_f(dsp, &dsp->ced_tone_state, fdata, len, 2)) {
				fax_digit = 'e';
			}
		}
	}

	if (dsp->features & (DSP_FEATURE_DIGIT_DETECT | DSP_FEATURE_BUSY_DETECT)) {
		if (dsp->digitmode & DSP_DIGITMODE_MF) {
			digit = mf_detect_f(dsp, &dsp->digit_state, fdata, len, (dsp->digitmode & DSP_DIGITMODE_NOQUELCH) == 0, (dsp->digitmode & DSP_DIGITMODE_RELAXDTMF));
		} else {
			digit = dtmf_detect_f(dsp, &dsp->digit_state, fdata, len, (dsp->digitmode & DSP_DIGITMODE_NOQUELCH) == 0, (dsp->digitmode & DSP_DIGITMODE_RELAXDTMF));
		}

		if (dsp->digit_state.current_digits) {
			int event = 0;
			char dig = 0;
			int dlen = 0;

			if (!dsp->dtmf_began) {
				/* We have not reported DTMF_BEGIN for anything yet */

				if (dsp->features & DSP_FEATURE_DIGIT_DETECT) {
					event = AST_FRAME_DTMF_BEGIN;
					dig = dsp->digit_state.digits[0];
				}
				dsp->dtmf_began = 1;

			} else if (dsp->digit_state.current_digits > 1 || digit != dsp->digit_state.digits[0]) {
				/* Digit changed. This means digit we have reported with DTMF_BEGIN ended */
				if (dsp->features & DSP_FEATURE_DIGIT_DETECT) {
					event = AST_FRAME_DTMF_END;
					dig = dsp->digit_state.digits[0];
					dlen = dsp->digit_state.digitlen[0] * 1000 / dsp->sample_rate;
				}
				memmove(&dsp->digit_state.digits[0], &dsp->digit_state.digits[1], dsp->digit_state.current_digits);
				memmove(&dsp->digit_state.digitlen[0], &dsp->digit_state.digitlen[1], dsp->digit_state.current_digits * sizeof(dsp->digit_state.digitlen[0]));
				dsp->digit_state.current_digits--;
				dsp->dtmf_began = 0;

				if (dsp->features & DSP_FEATURE_BUSY_DETECT) {
					/* Reset Busy Detector as we have some confirmed activity */
					memset(dsp->historicsilence, 0, sizeof(dsp->historicsilence));
					memset(dsp->historicnoise, 0, sizeof(dsp->historicnoise));
					if(dspdebug) syslog(1, "DTMF Detected - Reset busydetector\n");
				}
			}

			if (event_len) {
				*event_len = dlen;
			}
			if (event_digit) {
				*event_digit = dig;
			}

			if (event == AST_FRAME_DTMF_END) {
				if(dspdebug) syslog(LOG_DEBUG, "[%p] event[%u] digit[%c] len[%u]\n", dsp, event, dig, dlen);
				res |= DSP_PROCESS_RES_DTMF;
			}
		}
	}

	if (fax_digit) {
		/* Fax was detected - digit is either 'f' or 'e' */
		if (event_digit) {
			*event_digit = fax_digit;
		}
		res |= DSP_PROCESS_RES_FAX; // fax
	}

	if ((dsp->features & DSP_FEATURE_CALL_PROGRESS)) {
		int _res_call_progress = __dsp_call_progress_f(dsp, fdata, len);
		if (_res_call_progress) {
			switch (_res_call_progress) {
			case AST_CONTROL_ANSWER:
			case AST_CONTROL_BUSY:
			case AST_CONTROL_RINGING:
			case AST_CONTROL_CONGESTION:
			case AST_CONTROL_HANGUP:
				if (res_call_progress) {
					*res_call_progress = _res_call_progress;
				}
				break;
			default:
				if (res_call_progress) {
					*res_call_progress = _res_call_progress;
				}
				syslog(LOG_WARNING, "Don't know how to represent call progress message %d\n", res);
			}
			res |= DSP_PROCESS_RES_CALL_PROGRESSS;
		}
	}
	
	if ((dsp->features & DSP_FEATURE_WAITDIALTONE)) {
		int _res_call_progress = __dsp_call_progress_f(dsp, fdata, len);
		if(_res_call_progress) {
			if(res_call_progress && !*res_call_progress) {
				*res_call_progress = _res_call_progress;
			}
			res |= DSP_PROCESS_RES_WAITDIALTONE;
		}
	}

	return res;
}

int dsp_process(struct dsp *dsp, short *shortdata, int len, char *event_digit, int *event_len, int *silence, int *totalsilence, int *totalnoise, int *res_call_progress, u_int16_t *energylevel)
{
	int res = 0;

	if(event_len) {
		*event_len = 0;
	}
	if(event_digit) {
		*event_digit = 0;
	}
	if(res_call_progress) {
		*res_call_progress = 0;
	}
	if (!dsp || !shortdata || len <= 0) {
		return 0;
	}
	
	/* Initially we do not want to mute anything */
	dsp->mute_fragments = 0;

	/* Need to run the silence detection stuff for silence suppression and busy detection */
	int is_silence = 0;
	if (dsp->features & (DSP_FEATURE_SILENCE_SUPPRESS | DSP_FEATURE_BUSY_DETECT | DSP_FEATURE_ENERGYLEVEL)) {
		is_silence = __dsp_silence_noise(dsp, shortdata, len, totalsilence, totalnoise, energylevel, (dsp->features & DSP_FEATURE_BUSY_DETECT) != 0);
		if (silence) {
			*silence = is_silence;
		}
	}

	if ((dsp->features & DSP_FEATURE_SILENCE_SUPPRESS) && is_silence) {
		res |= DSP_PROCESS_RES_SILENCE; //silence
	}

	if ((dsp->features & DSP_FEATURE_BUSY_DETECT) && dsp_busydetect(dsp)) {
		if(dspdebug) syslog(1, "busy tone was detected");
		res |= DSP_PROCESS_RES_BUSY; // busy detected
	}

	const int goertzel_mask = DSP_FEATURE_FAX_DETECT | DSP_FEATURE_DIGIT_DETECT | DSP_FEATURE_BUSY_DETECT | DSP_FEATURE_CALL_PROGRESS | DSP_FEATURE_WAITDIALTONE;
	if (!(dsp->features & goertzel_mask)) {
		return res;
	}

	float fdata_stack[1024];
	float *fdata = (len <= 1024) ? fdata_stack : new FILE_LINE(3002) float[len];
	if (!fdata) {
		return res;
	}
	for (int i = 0; i < len; i++) {
		fdata[i] = (float)shortdata[i];
	}

	res = dsp_process_goertzel_f(dsp, fdata, len, res, event_digit, event_len, res_call_progress);

	if (fdata != fdata_stack) {
		delete [] fdata;
	}
	return res;
}

int dsp_process_g711(struct dsp *dsp, const unsigned char *payload, int len, int codec, char *event_digit, int *event_len, int *silence, int *totalsilence, int *totalnoise, int *res_call_progress, u_int16_t *energylevel)
{
	int res = 0;

	if(event_len) {
		*event_len = 0;
	}
	if(event_digit) {
		*event_digit = 0;
	}
	if(res_call_progress) {
		*res_call_progress = 0;
	}
	if (!dsp || !payload || len <= 0 || (codec != PAYLOAD_PCMU && codec != PAYLOAD_PCMA)) {
		return 0;
	}

	dsp->codec = codec;
	dsp->mute_fragments = 0;

	int is_silence = 0;
	if (dsp->features & (DSP_FEATURE_SILENCE_SUPPRESS | DSP_FEATURE_BUSY_DETECT | DSP_FEATURE_ENERGYLEVEL)) {
		is_silence = __dsp_silence_noise_g711(dsp, payload, len, codec, totalsilence, totalnoise, energylevel, (dsp->features & DSP_FEATURE_BUSY_DETECT) != 0);
		if (silence) {
			*silence = is_silence;
		}
	}

	if ((dsp->features & DSP_FEATURE_SILENCE_SUPPRESS) && is_silence) {
		res |= DSP_PROCESS_RES_SILENCE;
	}

	if ((dsp->features & DSP_FEATURE_BUSY_DETECT) && dsp_busydetect(dsp)) {
		if(dspdebug) syslog(1, "busy tone was detected");
		res |= DSP_PROCESS_RES_BUSY;
	}

	const int goertzel_mask = DSP_FEATURE_FAX_DETECT | DSP_FEATURE_DIGIT_DETECT | DSP_FEATURE_BUSY_DETECT | DSP_FEATURE_CALL_PROGRESS | DSP_FEATURE_WAITDIALTONE;
	if (!(dsp->features & goertzel_mask)) {
		return res;
	}

	float fdata_stack[1024];
	float *fdata = (len <= 1024) ? fdata_stack : new FILE_LINE(3002) float[len];
	if (!fdata) {
		return res;
	}
	const float *flut = (codec == PAYLOAD_PCMA) ? __alaw_f : __ulaw_f;
	for (int i = 0; i < len; i++) {
		fdata[i] = flut[payload[i]];
	}

	res = dsp_process_goertzel_f(dsp, fdata, len, res, event_digit, event_len, res_call_progress);

	if (fdata != fdata_stack) {
		delete [] fdata;
	}
	return res;
}

static void dsp_prog_reset(struct dsp *dsp)
{
	int max = 0;
	unsigned int x;

	dsp->gsamp_size = modes[dsp->progmode].size;
	dsp->gsamps = 0;
	dsp->genergy = 0.0f;
	memset(dsp->freqs_v2, 0, sizeof(dsp->freqs_v2));
	memset(dsp->freqs_v3, 0, sizeof(dsp->freqs_v3));
	dsp->gzero = true;

	if (dsp->sample_rate == DEFAULT_SAMPLE_RATE) {
		dsp_init_tables();
		memcpy(dsp->freqs_fac, prog_coeffs_8k[dsp->progmode].c, sizeof(dsp->freqs_fac));
		for (x = 0; x < ARRAY_LEN(modes[dsp->progmode].freqs); x++) {
			if (modes[dsp->progmode].freqs[x]) {
				max = (int)(x + 1);
			}
		}
	} else {
		memset(dsp->freqs_fac, 0, sizeof(dsp->freqs_fac));
		for (x = 0; x < ARRAY_LEN(modes[dsp->progmode].freqs); x++) {
			if (modes[dsp->progmode].freqs[x]) {
				dsp->freqs_fac[x] = goertzel_fac_d((double)modes[dsp->progmode].freqs[x], dsp->sample_rate);
				max = (int)(x + 1);
			}
		}
	}
	dsp->freqcount = max;
	dsp->ringtimeout = 0;
}

unsigned int dsp_get_sample_rate(const struct dsp *dsp)
{
	return dsp->sample_rate;
}

static struct dsp *__dsp_new(unsigned int sample_rate)
{
	extern int opt_silencethreshold;
	if (!VM_ATOMIC_LOAD_ACQUIRE(dsp_tables_initialized)) {
		dsp_init_tables();
	}
	dsp *dsp_new = new FILE_LINE(3001) dsp;

	if (dsp_new) {
		memset(dsp_new, 0, sizeof(dsp));
		dsp_new->threshold = opt_silencethreshold;
		dsp_new->features = DSP_FEATURE_DIGIT_DETECT | DSP_FEATURE_FAX_DETECT | DSP_FEATURE_SILENCE_SUPPRESS;
		dsp_new->busycount = DSP_HISTORY;
		dsp_new->digitmode = DSP_DIGITMODE_DTMF;
		dsp_new->faxmode = DSP_FAXMODE_DETECT_ALL;
		dsp_new->sample_rate = sample_rate;
		/* Initialize digit detector */
		digit_detect_init(&dsp_new->digit_state, dsp_new->digitmode & DSP_DIGITMODE_MF, dsp_new->sample_rate);
		dsp_new->display_inband_dtmf_warning = 1;
		/* Initialize initial DSP progress detect parameters */
		dsp_prog_reset(dsp_new);
		/* Initialize fax detector */
		fax_detect_init(dsp_new);
	}
	return dsp_new;
}

struct dsp *dsp_new(void)
{
	return __dsp_new(DEFAULT_SAMPLE_RATE);
}

struct dsp *dsp_new_with_rate(unsigned int sample_rate)
{
	return __dsp_new(sample_rate);
}

void dsp_free(struct dsp *dsp)
{
	delete dsp;
}

void dsp_set_threshold(struct dsp *dsp, int threshold)
{
	dsp->threshold = threshold;
}

void dsp_set_busy_count(struct dsp *dsp, int cadences)
{
	if (cadences < 4) {
		cadences = 4;
	}
	if (cadences > DSP_HISTORY) {
		cadences = DSP_HISTORY;
	}
	dsp->busycount = cadences;
}

void dsp_set_busy_pattern(struct dsp *dsp, const struct dsp_busy_pattern *cadence)
{
	dsp->busy_cadence = *cadence;
	if(dspdebug) syslog(1, "dsp busy pattern set to %d,%d,%d,%d\n", cadence->pattern[0], cadence->pattern[1], (cadence->length == 4) ? cadence->pattern[2] : 0, (cadence->length == 4) ? cadence->pattern[3] : 0);
}

void dsp_digitreset(struct dsp *dsp)
{
	dsp->dtmf_began = 0;
	if (dsp->digitmode & DSP_DIGITMODE_MF) {
		mf_detect_state_t *s = &dsp->digit_state.td.mf;
		/* Reinitialise the detector for the next block */
		memset(s->v2, 0, sizeof(s->v2));
		memset(s->v3, 0, sizeof(s->v3));
		s->zero_state = true;
		s->hits[4] = s->hits[3] = s->hits[2] = s->hits[1] = s->hits[0] = 0;
		s->current_hit = 0;
		s->current_sample = 0;
	} else {
		dtmf_detect_state_t *s = &dsp->digit_state.td.dtmf;
		/* Reinitialise the detector for the next block */
		memset(s->v2, 0, sizeof(s->v2));
		memset(s->v3, 0, sizeof(s->v3));
		s->zero_state = true;
		s->lasthit = 0;
		s->current_hit = 0;
		s->energy = 0.0f;
		s->current_sample = 0;
		s->hits = 0;
		s->misses = 0;
	}

	dsp->digit_state.digits[0] = '\0';
	dsp->digit_state.current_digits = 0;
}

void dsp_reset(struct dsp *dsp)
{
	dsp->totalsilence = 0;
	dsp->gsamps = 0;
	dsp->genergy = 0.0f;
	memset(dsp->freqs_v2, 0, sizeof(dsp->freqs_v2));
	memset(dsp->freqs_v3, 0, sizeof(dsp->freqs_v3));
	dsp->gzero = true;
	memset(dsp->historicsilence, 0, sizeof(dsp->historicsilence));
	memset(dsp->historicnoise, 0, sizeof(dsp->historicnoise));
	dsp->ringtimeout = 0;
}

int dsp_set_digitmode(struct dsp *dsp, int digitmode)
{
	int new1;
	int old;

	old = dsp->digitmode & (DSP_DIGITMODE_DTMF | DSP_DIGITMODE_MF | DSP_DIGITMODE_MUTECONF | DSP_DIGITMODE_MUTEMAX);
	new1 = digitmode & (DSP_DIGITMODE_DTMF | DSP_DIGITMODE_MF | DSP_DIGITMODE_MUTECONF | DSP_DIGITMODE_MUTEMAX);
	if (old != new1) {
		/* Must initialize structures if switching from MF to DTMF or vice-versa */
		digit_detect_init(&dsp->digit_state, new1 & DSP_DIGITMODE_MF, dsp->sample_rate);
	}
	dsp->digitmode = digitmode;
	return 0;
}

int dsp_set_faxmode(struct dsp *dsp, int faxmode)
{
	if (dsp->faxmode != faxmode) {
		dsp->faxmode = faxmode;
		fax_detect_init(dsp);
	}
	return 0;
}

int dsp_set_call_progress_zone(struct dsp *dsp, char *zone)
{
	unsigned int x;

	for (x = 0; x < ARRAY_LEN(aliases); x++) {
		if (!strcasecmp(aliases[x].name, zone)) {
			dsp->progmode = aliases[x].mode;
			dsp_prog_reset(dsp);
			return 0;
		}
	}
	return -1;
}

int dsp_was_muted(struct dsp *dsp)
{
	return (dsp->mute_fragments > 0);
}

int dsp_get_tstate(struct dsp *dsp)
{
	return dsp->tstate;
}

int dsp_get_tcount(struct dsp *dsp)
{
	return dsp->tcount;
}

static int _dsp_init(int /*reload*/)
{
	dsp_init_tables();
	thresholds[THRESHOLD_SILENCE] = DEFAULT_SILENCE_THRESHOLD;
	dtmf_normal_twist = DEF_DTMF_NORMAL_TWIST;
	dtmf_reverse_twist = DEF_DTMF_REVERSE_TWIST;
	relax_dtmf_normal_twist = DEF_RELAX_DTMF_NORMAL_TWIST;
	relax_dtmf_reverse_twist = DEF_RELAX_DTMF_REVERSE_TWIST;
        dtmf_hits_to_begin = DEF_DTMF_HITS_TO_BEGIN;
        dtmf_misses_to_end = DEF_DTMF_MISSES_TO_END;

#if 0
	if (cfg == CONFIG_STATUS_FILEMISSING || cfg == CONFIG_STATUS_FILEINVALID) {
		return 0;
	}

	for (v = variable_browse(cfg, "default"); v; v = v->next) {
		if (!strcasecmp(v->name, "silencethreshold")) {
			if (sscanf(v->value, "%30d", &cfg_threshold) < 1) {
				syslog(LOG_WARNING, "Unable to convert '%s' to a numeric value.\n", v->value);
			} else if (cfg_threshold < 0) {
				syslog(LOG_WARNING, "Invalid silence threshold '%d' specified, using default\n", cfg_threshold);
			} else {
				thresholds[THRESHOLD_SILENCE] = cfg_threshold;
			}
		} else if (!strcasecmp(v->name, "dtmf_normal_twist")) {
			if (sscanf(v->value, "%30f", &cfg_twist) < 1) {
				syslog(LOG_WARNING, "Unable to convert '%s' to a numeric value.\n", v->value);
			} else if ((cfg_twist < 2.0) || (cfg_twist > 100.0)) {		/* < 3.0dB or > 20dB */
				syslog(LOG_WARNING, "Invalid dtmf_normal_twist value '%.2f' specified, using default of %.2f\n", cfg_twist, dtmf_normal_twist);
			} else {
				dtmf_normal_twist = cfg_twist;
			}
		} else if (!strcasecmp(v->name, "dtmf_reverse_twist")) {
			if (sscanf(v->value, "%30f", &cfg_twist) < 1) {
				syslog(LOG_WARNING, "Unable to convert '%s' to a numeric value.\n", v->value);
			} else if ((cfg_twist < 2.0) || (cfg_twist > 100.0)) {		/* < 3.0dB or > 20dB */
				syslog(LOG_WARNING, "Invalid dtmf_reverse_twist value '%.2f' specified, using default of %.2f\n", cfg_twist, dtmf_reverse_twist);
			} else {
				dtmf_reverse_twist = cfg_twist;
			}
		} else if (!strcasecmp(v->name, "relax_dtmf_normal_twist")) {
			if (sscanf(v->value, "%30f", &cfg_twist) < 1) {
				syslog(LOG_WARNING, "Unable to convert '%s' to a numeric value.\n", v->value);
			} else if ((cfg_twist < 2.0) || (cfg_twist > 100.0)) {		/* < 3.0dB or > 20dB */
				syslog(LOG_WARNING, "Invalid relax_dtmf_normal_twist value '%.2f' specified, using default of %.2f\n", cfg_twist, relax_dtmf_normal_twist);
			} else {
				relax_dtmf_normal_twist = cfg_twist;
			}
		} else if (!strcasecmp(v->name, "relax_dtmf_reverse_twist")) {
			if (sscanf(v->value, "%30f", &cfg_twist) < 1) {
				syslog(LOG_WARNING, "Unable to convert '%s' to a numeric value.\n", v->value);
			} else if ((cfg_twist < 2.0) || (cfg_twist > 100.0)) {		/* < 3.0dB or > 20dB */
				syslog(LOG_WARNING, "Invalid relax_dtmf_reverse_twist value '%.2f' specified, using default of %.2f\n", cfg_twist, relax_dtmf_reverse_twist);
			} else {
				relax_dtmf_reverse_twist = cfg_twist;
			}
		} else if (!strcasecmp(v->name, "dtmf_hits_to_begin")) {
			if (sscanf(v->value, "%30d", &cfg_threshold) < 1) {
				syslog(LOG_WARNING, "Unable to convert '%s' to a numeric value.\n", v->value);
			} else if (cfg_threshold < 1) {		/* must be 1 or greater */
				syslog(LOG_WARNING, "Invalid dtmf_hits_to_begin value '%d' specified, using default of %d\n", cfg_threshold, dtmf_hits_to_begin);
			} else {
				dtmf_hits_to_begin = cfg_threshold;
			}
		} else if (!strcasecmp(v->name, "dtmf_misses_to_end")) {
			if (sscanf(v->value, "%30d", &cfg_threshold) < 1) {
				syslog(LOG_WARNING, "Unable to convert '%s' to a numeric value.\n", v->value);
			} else if (cfg_threshold < 1) {		/* must be 1 or greater */
				syslog(LOG_WARNING, "Invalid dtmf_misses_to_end value '%d' specified, using default of %d\n", cfg_threshold, dtmf_misses_to_end);
			} else {
				dtmf_misses_to_end = cfg_threshold;
			}
		}
	}
	config_destroy(cfg);
#endif

	return 0;
}

int dsp_get_threshold_from_settings(enum threshold which)
{
	return thresholds[which];
}

int dsp_init(void)
{
	return _dsp_init(0);
}

int dsp_reload(void)
{
	return _dsp_init(1);
}
