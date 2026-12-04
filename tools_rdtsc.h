#ifndef TOOLS_RDTSC_H
#define TOOLS_RDTSC_H


#include <unistd.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include <math.h>
#include <sstream>

#include "sync.h"

#ifdef CLOUD_ROUTER_CLIENT
#include "common.h"
#endif


#if defined(__i386__)
#define HAVE_RDTSC
__inline__ unsigned long long rdtsc(void)
{
    unsigned long long int x;
    __asm__ volatile (".byte 0x0f, 0x31" : "=A" (x));
    return x;
}
#elif defined(__x86_64__)
#define HAVE_RDTSC
__inline__ unsigned long long rdtsc(void)
{
    unsigned hi, lo;
    __asm__ __volatile__ ("rdtsc" : "=a"(lo), "=d"(hi));
    return ( (unsigned long long)lo)|( ((unsigned long long)hi)<<32 );
}
#else
__inline__ unsigned long long rdtsc(void)
{
    return(0);
}
#endif


extern u_int64_t rdtsc_by_250ms;


class cRdtscTime {
public:
	static const unsigned int MS_SHIFT = 48u;

	struct sCalibration {
		volatile uint32_t seq;
		u_int64_t ticks_per_250ms;
		u_int64_t max_diff_10s;
		u_int64_t ms_mul;
		u_int64_t us_per_tick_bits;
	};

	static inline sCalibration &calibration() {
		static sCalibration cal = { 0, 0, 0, 0, 0 };
		return(cal);
	}

	static inline volatile unsigned char &calLock() {
		static volatile unsigned char lock = 0;
		return(lock);
	}

	static inline void lockCalibration() {
		volatile unsigned char &lock = calLock();
		while(VM_ATOMIC_TEST_AND_SET_ACQUIRE(lock)) {
			#if defined(__x86_64__) || defined(__i386__)
			__asm__ __volatile__ ("pause" ::: "memory");
			#endif
		}
	}

	static inline void unlockCalibration() {
		VM_ATOMIC_CLEAR_RELEASE(calLock());
	}

	static inline void writeCalibrationLocked(sCalibration &cal, u_int64_t ticks_per_250ms) {
		u_int64_t new_max_diff_10s = 0;
		u_int64_t new_ms_mul = 0;
		u_int64_t new_us_bits = 0;
		if(ticks_per_250ms) {
			new_max_diff_10s = ticks_per_250ms * 40ULL;
			double us_per_tick = 250000.0 / (double)ticks_per_250ms;
			memcpy(&new_us_bits, &us_per_tick, sizeof(new_us_bits));
			#ifdef __SIZEOF_INT128__
			new_ms_mul = (u_int64_t)((((__uint128_t)250ULL << MS_SHIFT) + (ticks_per_250ms / 2)) / ticks_per_250ms);
			#else
			new_ms_mul = 1ULL;
			#endif
		}
		uint32_t cur_seq = VM_ATOMIC_LOAD_RELAXED(cal.seq);
		VM_ATOMIC_STORE_RELEASE(cal.seq, cur_seq + 1u);
		VM_ATOMIC_FENCE_RELEASE();
		VM_ATOMIC_STORE_RELAXED(cal.ticks_per_250ms, ticks_per_250ms);
		VM_ATOMIC_STORE_RELAXED(cal.max_diff_10s, new_max_diff_10s);
		VM_ATOMIC_STORE_RELAXED(cal.ms_mul, new_ms_mul);
		VM_ATOMIC_STORE_RELAXED(cal.us_per_tick_bits, new_us_bits);
		VM_ATOMIC_STORE_RELEASE(cal.seq, cur_seq + 2u);
	}

	static inline void setCalibration(u_int64_t ticks_per_250ms) {
		lockCalibration();
		sCalibration &cal = calibration();
		if(!ticks_per_250ms) {
			VM_ATOMIC_STORE_RELEASE(rdtsc_by_250ms, (u_int64_t)0);
			if(VM_ATOMIC_LOAD_RELAXED(cal.ticks_per_250ms) != 0 ||
			   VM_ATOMIC_LOAD_RELAXED(cal.ms_mul) != 0) {
				writeCalibrationLocked(cal, 0);
			}
			unlockCalibration();
			return;
		}
		if(VM_ATOMIC_LOAD_RELAXED(cal.ticks_per_250ms) != ticks_per_250ms ||
		   VM_ATOMIC_LOAD_RELAXED(cal.ms_mul) == 0) {
			writeCalibrationLocked(cal, ticks_per_250ms);
		}
		VM_ATOMIC_STORE_RELEASE(rdtsc_by_250ms, ticks_per_250ms);
		unlockCalibration();
	}

	static inline void syncFromGlobal() {
		lockCalibration();
		sCalibration &cal = calibration();
		u_int64_t cur_ext = VM_ATOMIC_LOAD_ACQUIRE(rdtsc_by_250ms);
		if(cur_ext != VM_ATOMIC_LOAD_RELAXED(cal.ticks_per_250ms) ||
		   (cur_ext != 0 && VM_ATOMIC_LOAD_RELAXED(cal.ms_mul) == 0)) {
			writeCalibrationLocked(cal, cur_ext);
		}
		unlockCalibration();
	}

	static inline void init() {
		#ifdef HAVE_RDTSC
		u_int64_t rdtsc_by_250ms_v[2] = { 0, 0 };
		for(int i = 0; i < 5; i++) {
			timespec ts1, ts2;
			clock_gettime(CLOCK_MONOTONIC, &ts1);
			u_int64_t _rdtsc_1 = rdtsc();
			usleep(50000);
			clock_gettime(CLOCK_MONOTONIC, &ts2);
			u_int64_t _rdtsc_2 = rdtsc();
			int64_t elapsed_ns_signed = (int64_t)(ts2.tv_sec - ts1.tv_sec) * 1000000000LL +
						    (int64_t)(ts2.tv_nsec - ts1.tv_nsec);
			u_int64_t elapsed_ns = elapsed_ns_signed > 0 ? (u_int64_t)elapsed_ns_signed : 0ULL;
			u_int64_t scaled_250ms = 0;
			if(_rdtsc_2 > _rdtsc_1 && elapsed_ns >= 10000000ULL) {
				u_int64_t delta_tsc = _rdtsc_2 - _rdtsc_1;
				#ifdef __SIZEOF_INT128__
				scaled_250ms = (u_int64_t)((((__uint128_t)delta_tsc * 250000000ULL) + (elapsed_ns / 2)) / elapsed_ns);
				#else
				scaled_250ms = (u_int64_t)((double)delta_tsc * 250000000.0 / (double)elapsed_ns + 0.5);
				#endif
			}
			#ifdef CLOUD_ROUTER_CLIENT
			extern sVerbose sverb;
			if(sverb.rdtsc) {
				std::ostringstream ostr;
				ostr << _rdtsc_1 << " / "
				     << _rdtsc_2 << " // "
				     << elapsed_ns << "ns // "
				     << scaled_250ms;
				syslog(LOG_NOTICE, "init_rdtsc_interval iter %i : %s", (i + 1), ostr.str().c_str());
			}
			#endif
			if(scaled_250ms) {
				rdtsc_by_250ms_v[0] = rdtsc_by_250ms_v[1];
				rdtsc_by_250ms_v[1] = scaled_250ms;
				if(rdtsc_by_250ms_v[0] && rdtsc_by_250ms_v[1] &&
				   fabs(1.0 - (double)rdtsc_by_250ms_v[0] / (double)rdtsc_by_250ms_v[1]) < 0.01) {
					setCalibration((rdtsc_by_250ms_v[0] + rdtsc_by_250ms_v[1]) / 2);
					#ifdef CLOUD_ROUTER_CLIENT
					if(sverb.rdtsc) {
						std::ostringstream ostr;
						ostr << VM_ATOMIC_LOAD_RELAXED(rdtsc_by_250ms)
						     << " (ms_mul=" << VM_ATOMIC_LOAD_RELAXED(calibration().ms_mul) << ")";
						syslog(LOG_NOTICE, "init_rdtsc_interval set: %s", ostr.str().c_str());
					}
					#endif
					break;
				}
			}
		}
		#endif
	}

	#ifdef HAVE_RDTSC
	static inline u_int64_t getTimeMSSlow(u_int64_t *last_time, u_int64_t *last_rdtsc) __attribute__((noinline, cold)) {
		u_int64_t ext_ticks = VM_ATOMIC_LOAD_ACQUIRE(rdtsc_by_250ms);
		if(ext_ticks != VM_ATOMIC_LOAD_ACQUIRE(calibration().ticks_per_250ms)) {
			syncFromGlobal();
		}
		timespec time;
		clock_gettime(CLOCK_REALTIME, &time);
		u_int64_t now_ms = (u_int64_t)time.tv_sec * 1000ull + (u_int64_t)time.tv_nsec / 1000000;
		*last_time = now_ms;
		*last_rdtsc = rdtsc();
		return(now_ms);
	}
	#endif

	static inline u_int64_t getTimeMS() {
		#ifdef HAVE_RDTSC
		static __thread u_int64_t last_time = 0;
		static __thread u_int64_t last_rdtsc = 0;
		#ifdef __SIZEOF_INT128__
		const sCalibration &cal = calibration();
		uint32_t seq1 = VM_ATOMIC_LOAD_ACQUIRE(cal.seq);
		u_int64_t ms_mul = VM_ATOMIC_LOAD_RELAXED(cal.ms_mul);
		u_int64_t max_diff_10s = VM_ATOMIC_LOAD_RELAXED(cal.max_diff_10s);
		VM_ATOMIC_FENCE_ACQUIRE();
		uint32_t seq2 = VM_ATOMIC_LOAD_RELAXED(cal.seq);
		if(__builtin_expect(!(seq1 & 1u) && seq1 == seq2 && ms_mul && last_rdtsc, 1)) {
			u_int64_t act_rdtsc = rdtsc();
			u_int64_t diff_rdtsc = act_rdtsc - last_rdtsc;
			if(__builtin_expect(diff_rdtsc < max_diff_10s, 1)) {
				return(last_time + (u_int64_t)(((__uint128_t)diff_rdtsc * ms_mul) >> MS_SHIFT));
			}
		}
		#else
		u_int64_t ticks_250ms = VM_ATOMIC_LOAD_ACQUIRE(rdtsc_by_250ms);
		if(ticks_250ms && last_rdtsc) {
			u_int64_t act_rdtsc = rdtsc();
			u_int64_t diff_rdtsc = act_rdtsc - last_rdtsc;
			if(diff_rdtsc < ticks_250ms * 40ULL) {
				return(last_time + diff_rdtsc * 250ULL / ticks_250ms);
			}
		}
		#endif
		return(getTimeMSSlow(&last_time, &last_rdtsc));
		#else
		timespec time;
		clock_gettime(CLOCK_REALTIME, &time);
		return((u_int64_t)time.tv_sec * 1000ull + (u_int64_t)time.tv_nsec / 1000000);
		#endif
	}

	static inline u_int32_t getTimeS() {
		return((u_int32_t)(getTimeMS() / 1000));
	}

	static inline double toUs(u_int64_t ticks) {
		const sCalibration &cal = calibration();
		for(unsigned retry = 0; retry < 4; ++retry) {
			uint32_t seq1 = VM_ATOMIC_LOAD_ACQUIRE(cal.seq);
			if(__builtin_expect(seq1 & 1u, 0)) {
				#if defined(__x86_64__) || defined(__i386__)
				__asm__ __volatile__ ("pause" ::: "memory");
				#endif
				continue;
			}
			u_int64_t ms_mul = VM_ATOMIC_LOAD_RELAXED(cal.ms_mul);
			u_int64_t us_bits = VM_ATOMIC_LOAD_RELAXED(cal.us_per_tick_bits);
			VM_ATOMIC_FENCE_ACQUIRE();
			uint32_t seq2 = VM_ATOMIC_LOAD_RELAXED(cal.seq);
			if(__builtin_expect(seq1 == seq2, 1)) {
				if(__builtin_expect(ms_mul != 0, 1)) {
					double us_per_tick;
					memcpy(&us_per_tick, &us_bits, sizeof(us_per_tick));
					return((double)ticks * us_per_tick);
				}
				break;
			}
		}
		u_int64_t ticks_250ms = VM_ATOMIC_LOAD_ACQUIRE(rdtsc_by_250ms);
		return(ticks_250ms ? (double)ticks * 250000.0 / (double)ticks_250ms : 0.0);
	}

	static inline u_int64_t overhead() {
		#ifdef HAVE_RDTSC
		u_int64_t min_ticks = 0;
		for(unsigned i = 0; i < 1000; i++) {
			u_int64_t begin = rdtsc();
			u_int64_t ticks = rdtsc() - begin;
			if(!i || ticks < min_ticks) {
				min_ticks = ticks;
			}
		}
		return(min_ticks);
		#else
		return(0);
		#endif
	}
};


inline void init_rdtsc_interval() {
	cRdtscTime::init();
}

inline u_int64_t getTimeMS_rdtsc() {
	return(cRdtscTime::getTimeMS());
}

inline u_int32_t getTimeS_rdtsc() {
	return(cRdtscTime::getTimeS());
}

inline double rdtsc_to_us(u_int64_t ticks) {
	return(cRdtscTime::toUs(ticks));
}

inline u_int64_t rdtsc_overhead() {
	return(cRdtscTime::overhead());
}


#endif
