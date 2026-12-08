#ifndef TOOLS_DEFINE_H
#define TOOLS_DEFINE_H


#if ( defined( __FreeBSD__ ) || defined ( __NetBSD__ ) )
# ifndef FREEBSD
#  define FREEBSD
# endif
#else
# ifndef NO_FREEBSD
#  define NO_FREEBSD
# endif
#endif


#if (defined(__SIZEOF_POINTER__) && (__SIZEOF_POINTER__ == 8)) || \
    (!defined(__SIZEOF_POINTER__) && (defined(__LP64__) || defined(__x86_64__) || defined(__aarch64__)))
	#define SIZEOF_POINTER_IS_8 1
#endif

#if (defined(__SIZEOF_LONG__) && (__SIZEOF_LONG__ == 8)) || \
    (!defined(__SIZEOF_LONG__) && (defined(__LP64__) || defined(__x86_64__) || defined(__aarch64__)))
	#define SIZEOF_LONG_IS_8 1
#endif

#ifndef if_likely
#define if_likely(x) __builtin_expect(!!(x), 1)
#endif
#ifndef if_unlikely
#define if_unlikely(x) __builtin_expect(!!(x), 0)
#endif


#endif
