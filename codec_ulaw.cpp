#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "codec_ulaw.h"
#include "sync.h"

short __ulaw[256];
unsigned short __ulaw_abs[256];
float __ulaw_f[256];
static volatile int __ulaw_initialized = 0;
static volatile int __ulaw_init_sync = 0;

void ulaw_init(void)
{
        if (VM_ATOMIC_LOAD_ACQUIRE(__ulaw_initialized)) {
                return;
        }
        __SYNC_LOCK(__ulaw_init_sync);
        if (!__ulaw_initialized) {
                int i;
                for (i = 0; i < 256; i++) {
                        short mu, e, f, y;
                        static short etab[] = {0,132,396,924,1980,4092,8316,16764};

                        mu = 255 - i;
                        e = (mu & 0x70) / 16;
                        f = mu & 0x0f;
                        y = f * (1 << (e + 3));
                        y += etab[e];
                        if (mu & 0x80)
                                y = -y;
                        __ulaw[i] = y;
                        __ulaw_abs[i] = (unsigned short)(y < 0 ? -y : y);
                        __ulaw_f[i] = (float)y;
                }
                VM_ATOMIC_STORE_RELEASE(__ulaw_initialized, 1);
        }
        __SYNC_UNLOCK(__ulaw_init_sync);
}

