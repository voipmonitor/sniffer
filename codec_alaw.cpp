#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "codec_alaw.h"
#include "sync.h"

short __alaw[256];
unsigned short __alaw_abs[256];
float __alaw_f[256];
static volatile int __alaw_initialized = 0;
static volatile int __alaw_init_sync = 0;

static inline short int alaw2linear (unsigned char alaw)
{
    int i;
    int seg;

    alaw ^= AMI_MASK;
    i = ((alaw & 0x0F) << 4) + 8 /* rounding error */;
    seg = (((int) alaw & 0x70) >> 4);
    if (seg)
        i = (i + 0x100) << (seg - 1);
    return (short int) ((alaw & 0x80)  ?  i  :  -i);
}

void alaw_init(void)
{
        if (VM_ATOMIC_LOAD_ACQUIRE(__alaw_initialized)) {
                return;
        }
        __SYNC_LOCK(__alaw_init_sync);
        if (!__alaw_initialized) {
                int i;
                /*
                 *  Set up a-law conversion table
                 */
                for(i = 0;i < 256;i++) {
                        short v = alaw2linear(i);
                        __alaw[i] = v;
                        __alaw_abs[i] = (unsigned short)(v < 0 ? -v : v);
                        __alaw_f[i] = (float)v;
                }
                VM_ATOMIC_STORE_RELEASE(__alaw_initialized, 1);
        }
        __SYNC_UNLOCK(__alaw_init_sync);
}
