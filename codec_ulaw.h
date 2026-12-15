#ifndef CODEC_ULAW_H
#define CODEC_ULAW_H


#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern short __ulaw[256];
extern unsigned short __ulaw_abs[256];
extern float __ulaw_f[256];

#define ULAW(a) (__ulaw[(a)])
#define ULAW_ABS(a) (__ulaw_abs[(unsigned char)(a)])
#define ULAW_F(a) (__ulaw_f[(unsigned char)(a)])

//static inline short int alaw2linear (unsigned char alaw);
void ulaw_init(void);


#endif //CODEC_ULAW_H
