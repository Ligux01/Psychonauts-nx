#define _POSIX_C_SOURCE 200809L
#include "clock.h"
#include <stdio.h>
#include <stdlib.h>
#include <time.h>
int main(int argc,char **argv) {
    if(argc==2) {
        uint64_t q=17,t=19,n=strtoull(argv[1],NULL,0);
        int status=startup_clock_convert(n,&q,&t);
        printf("%d %llu %llu\n",status,(unsigned long long)q,(unsigned long long)t);
        return 0;
    }
    struct timespec delay={0,1000000};
    uint64_t previous=0;
    for(unsigned i=0;i<3;i++) {
        uint64_t n,q,t;
        if(startup_clock_read(&n,&q,&t) || (i && n<=previous))return 1;
        printf("%llu %llu %llu\n",(unsigned long long)n,(unsigned long long)q,(unsigned long long)t);
        previous=n;nanosleep(&delay,NULL);
    }
    return 0;
}
