#ifndef SYNC_H
#define SYNC_H


#if defined(__x86_64__) || defined(__i386__)
	#define __ASM_PAUSE __asm__ volatile ("pause")
#elif defined(__aarch64__) || defined(__arm__)
	#define __ASM_PAUSE __asm__ volatile ("yield")
#else
	#define __ASM_PAUSE
#endif

#define __SYNC_LOCK_WHILE(vint) while(__sync_lock_test_and_set(&(vint), 1))
#define __SYNC_LOCK_QUICK(vint) while(__sync_lock_test_and_set(&(vint), 1));
#define __SYNC_LOCK(vint) while(__sync_lock_test_and_set(&(vint), 1)) { __ASM_PAUSE; };
#define __SYNC_LOCK_USLEEP(vint, us_sleep) { if(us_sleep) { unsigned c = 0; while(__sync_lock_test_and_set(&(vint), 1)) { USLEEP_C(us_sleep, c++); } } else { __SYNC_LOCK(vint); } }
#define __SYNC_UNLOCK(vint) __sync_lock_release(&(vint));
#define __SYNC_TEST_LOCK(vint) (__sync_lock_test_and_set(&(vint), 1))

#if defined __ATOMIC_RELEASE
#define __SYNC_NULL(vint) __atomic_store_n(&(vint), 0, __ATOMIC_RELEASE)
#define __SYNC_SET(vint) __atomic_store_n(&(vint), 1, __ATOMIC_RELEASE)
#define __SYNC_SET_TO(vint, to) __atomic_store_n(&(vint), to, __ATOMIC_RELEASE)
#else
#define __SYNC_NULL(vint) __sync_lock_release(&(vint)) 
#define __SYNC_SET(vint) ((void)__sync_lock_test_and_set(&(vint), 1))
#define __SYNC_SET_TO(vint, to) ((void)__sync_lock_test_and_set(&(vint), to))
#endif

#define __SYNC_SET_TO_LOCK(vint, to, lock) { __SYNC_LOCK(lock); __SYNC_SET_TO(vint, to); __SYNC_UNLOCK(lock); }

#define __SYNC_INC(vint) __sync_add_and_fetch(&(vint), 1)
#define __SYNC_DEC(vint) __sync_sub_and_fetch(&(vint), 1)
#define __SYNC_ADD(vint, add) __sync_add_and_fetch(&(vint), add)
#define __SYNC_SUB(vint, sub) __sync_sub_and_fetch(&(vint), sub)
#define __SYNC_FETCH_AND_NULL(vint) __sync_fetch_and_and(&(vint), 0)
#define __SYNC_INCR(vint, length) if((vint + 1) == length) { __SYNC_NULL(vint); } else { __SYNC_INC(vint); }

#if defined __ATOMIC_RELAXED
#define ATOMIC_INC_RELAXED(vint) __atomic_add_fetch(&(vint), 1, __ATOMIC_RELAXED)
#else
#define ATOMIC_INC_RELAXED(vint) __SYNC_INC(vint)
#endif

#if defined __ATOMIC_ACQUIRE
#define ATOMIC_LOAD(vint) __atomic_load_n(&(vint), __ATOMIC_ACQUIRE)
#else
#define ATOMIC_LOAD(vint) (vint)
#endif

#if defined __ATOMIC_RELAXED
#define ATOMIC_LOAD_RELAXED(vint) __atomic_load_n(&(vint), __ATOMIC_RELAXED)
#else
#define ATOMIC_LOAD_RELAXED(vint) (vint)
#endif

#if defined __ATOMIC_SEQ_CST
#define SAFE_ATOMIC_LOAD(vint) __atomic_load_n(&(vint), __ATOMIC_SEQ_CST)
#else
#define SAFE_ATOMIC_LOAD(vint) __sync_val_compare_and_swap(&(vint), 0, 0)
#endif

#if defined(__ATOMIC_RELAXED)
#define VM_ATOMIC_LOAD_RELAXED(v) __atomic_load_n(&(v), __ATOMIC_RELAXED)
#define VM_ATOMIC_LOAD_ACQUIRE(v) __atomic_load_n(&(v), __ATOMIC_ACQUIRE)
#define VM_ATOMIC_LOAD_SEQ_CST(v) __atomic_load_n(&(v), __ATOMIC_SEQ_CST)
#define VM_ATOMIC_STORE_RELAXED(v, val) __atomic_store_n(&(v), (val), __ATOMIC_RELAXED)
#define VM_ATOMIC_STORE_RELEASE(v, val) __atomic_store_n(&(v), (val), __ATOMIC_RELEASE)
#define VM_ATOMIC_STORE_SEQ_CST(v, val) __atomic_store_n(&(v), (val), __ATOMIC_SEQ_CST)
#define VM_ATOMIC_EXCHANGE_RELAXED(v, val) __atomic_exchange_n(&(v), (val), __ATOMIC_RELAXED)
#define VM_ATOMIC_TEST_AND_SET_ACQUIRE(v) __atomic_test_and_set(&(v), __ATOMIC_ACQUIRE)
#define VM_ATOMIC_CLEAR_RELEASE(v) __atomic_clear(&(v), __ATOMIC_RELEASE)
#define VM_ATOMIC_FENCE_ACQUIRE() __atomic_thread_fence(__ATOMIC_ACQUIRE)
#define VM_ATOMIC_FENCE_RELEASE() __atomic_thread_fence(__ATOMIC_RELEASE)
#else
#if defined(__x86_64__) || defined(__i386__)
#define _VM_ATOMIC_ACQ_REL_BARRIER() __asm__ __volatile__("" ::: "memory")
#else
#define _VM_ATOMIC_ACQ_REL_BARRIER() __sync_synchronize()
#endif
#define VM_ATOMIC_LOAD_RELAXED(v) (*(const volatile __typeof__(v) *)&(v))
#define VM_ATOMIC_LOAD_ACQUIRE(v) ({ __typeof__(v) _vm_val = (*(const volatile __typeof__(v) *)&(v)); _VM_ATOMIC_ACQ_REL_BARRIER(); _vm_val; })
#define VM_ATOMIC_LOAD_SEQ_CST(v) ({ __sync_synchronize(); __typeof__(v) _vm_val = (*(const volatile __typeof__(v) *)&(v)); __sync_synchronize(); _vm_val; })
#define VM_ATOMIC_STORE_RELAXED(v, val) do { (*(volatile __typeof__(v) *)&(v)) = (val); } while(0)
#define VM_ATOMIC_STORE_RELEASE(v, val) do { _VM_ATOMIC_ACQ_REL_BARRIER(); (*(volatile __typeof__(v) *)&(v)) = (val); } while(0)
#define VM_ATOMIC_STORE_SEQ_CST(v, val) do { __sync_synchronize(); (*(volatile __typeof__(v) *)&(v)) = (val); __sync_synchronize(); } while(0)
#ifdef __cplusplus
template<typename V>
static inline bool _vm_sync_exchange_relaxed(volatile bool *p, V val) {
	return(__sync_lock_test_and_set((volatile unsigned char *)p, (unsigned char)(val ? 1 : 0)) != 0);
}
template<typename T, typename V>
static inline T _vm_sync_exchange_relaxed(volatile T *p, V val) {
	return(__sync_lock_test_and_set(p, (T)val));
}
#define VM_ATOMIC_EXCHANGE_RELAXED(v, val) _vm_sync_exchange_relaxed(&(v), (val))
#else
#define VM_ATOMIC_EXCHANGE_RELAXED(v, val) __sync_lock_test_and_set(&(v), (val))
#endif
#define VM_ATOMIC_TEST_AND_SET_ACQUIRE(v) __sync_lock_test_and_set((volatile unsigned char *)&(v), 1)
#define VM_ATOMIC_CLEAR_RELEASE(v) __sync_lock_release((volatile unsigned char *)&(v))
#define VM_ATOMIC_FENCE_ACQUIRE() _VM_ATOMIC_ACQ_REL_BARRIER()
#define VM_ATOMIC_FENCE_RELEASE() _VM_ATOMIC_ACQ_REL_BARRIER()
#endif

#ifdef __cplusplus
#include <pthread.h>
#include <syslog.h>
struct sSyncRecursive {
	sSyncRecursive() {
		sync = 0;
		owner = 0;
		depth = 0;
	}
	volatile int sync;
	volatile pthread_t owner;
	volatile int depth;
};
#define __SYNC_LOCK_RECURSIVE(s) do { \
	pthread_t _sync_self = pthread_self(); \
	if(ATOMIC_LOAD((s).sync) && ATOMIC_LOAD((s).owner) == _sync_self) { \
		__SYNC_SET_TO((s).depth, (s).depth + 1); \
	} else { \
		__SYNC_LOCK((s).sync); \
		__SYNC_SET_TO((s).owner, _sync_self); \
		__SYNC_SET_TO((s).depth, 1); \
	} \
} while(0)
#define __SYNC_UNLOCK_RECURSIVE(s) do { \
	if(ATOMIC_LOAD((s).depth) <= 0 || ATOMIC_LOAD((s).owner) != pthread_self()) { \
		syslog(LOG_ERR, "invalid __SYNC_UNLOCK_RECURSIVE - depth %i", (s).depth); \
	} else { \
		__SYNC_SET_TO((s).depth, (s).depth - 1); \
		if((s).depth == 0) { \
			__SYNC_NULL((s).owner); \
			__SYNC_UNLOCK((s).sync); \
		} \
	} \
} while(0)
#endif //__cplusplus

#if defined(__arm__) || defined(__aarch64__)
    #define IS_ARM true
#else
    #define IS_ARM false
#endif

#if IS_ARM
#define __SYNC_LOCK_ARM_ONLY(vint)  __SYNC_LOCK(vint)
#define __SYNC_UNLOCK_ARM_ONLY(vint)  __SYNC_UNLOCK(vint)
#define MEMORY_BARRIER_ARM __sync_synchronize()
#else
#define __SYNC_LOCK_ARM_ONLY(vint)
#define __SYNC_UNLOCK_ARM_ONLY(vint)
#define MEMORY_BARRIER_ARM
#endif

#endif //SYNC_H
