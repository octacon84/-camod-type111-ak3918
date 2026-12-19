/* Passive capture at the existing OTA INFO serializer. No message is changed.
 * Include in huinfo.c after native_info_capture() and before huinfo_init().
 * The launcher must separately pin the app MD5; this guard checks the pinned
 * ELF header, size, disk instructions and live instructions before patching.
 * Body bytes here are serialized, not evidence of send/receive/authentication.
 */
#ifndef NATIVEINFO111_H
#define NATIVEINFO111_H
#define NATIVEINFO111_ONPATH "/usr/data/diag/huinfo.native.on"
#define NATIVEINFO111_OFFPATH "/usr/data/diag/huinfo.native.off"

#if defined(__arm__) && !defined(HUINFO_HOST)
#define NI111_SITE 0x00059eb4u
#define NI111_STOCK 0xe2501000u
#define NI111_CALLER 0x0005c594u

/* The callback preserves errno, uses the existing trylock and fixed slots. */
__attribute__((used,noinline)) static void native_info_capture(
    const char *body, int length, unsigned connection, unsigned session);

/* Original helper frame: 5-register push (20 B) plus 28 B locals.
 * At NI111_SITE: r0=serialized body, [sp+20]=length, r6=connection,
 * r7=dict, [sp+32]=caller's r5 (the INFO session), [sp+44]=caller LR.
 * Reexecute the displaced SUBS after observation to reproduce its flags.
 * LDR PC returns without changing any register or the resulting flags.
 */
__attribute__((naked,used)) static void nativeinfo111_trampoline(void)
{
    __asm__ volatile(
        "push {r0-r3, r12, lr}\n"
        "add r0, sp, #24\n"
        "ldr r1, [r0, #44]\n"
        "ldr r2, 2f\n"
        "cmp r1, r2\n"
        "bne 1f\n"
        "ldr r1, [r0, #20]\n"
        "ldr r3, [r0, #32]\n"
        "mov r2, r6\n"
        "ldr r0, [sp]\n"
        "bl native_info_capture\n"
        "1: pop {r0-r3, r12, lr}\n"
        "subs r1, r0, #0\n"
        "ldr pc, 3f\n"
        "2: .word 0x0005c594\n"
        "3: .word 0x00059eb8\n");
}

static long nativeinfo111_sys(long n,long a,long b,long c,long d,long e,long f)
{
    register long r0 __asm__("r0")=a;
    register long r1 __asm__("r1")=b;
    register long r2 __asm__("r2")=c;
    register long r3 __asm__("r3")=d;
    register long r4 __asm__("r4")=e;
    register long r5 __asm__("r5")=f;
    register long r7 __asm__("r7")=n;
    __asm__ volatile("svc 0" : "+r"(r0), "+r"(r1), "+r"(r2), "+r"(r3),
                     "+r"(r4), "+r"(r5), "+r"(r7) : : "memory","cc");
    return r0;
}

struct nativeinfo111_anchor { unsigned va, word; };
static const struct nativeinfo111_anchor nativeinfo111_anchors[] = {
    {0x59e04u,0xe92d40f0u}, /* push r4-r7,lr */
    {0x59e10u,0xe24dd01cu}, /* sub sp,sp,#28 */
    {0x59ea4u,0xe28d1014u}, /* serializer length at sp+20 */
    {0x59eacu,0xe1a00007u}, /* serializer dict = r7 */
    {0x59eb0u,0xeb00cc7au}, /* BL 8d0a0 */
    {0x59eb4u,NI111_STOCK},
    {0x59eb8u,0x1a00000eu}, /* BNE 59ef8 */
    {0x59f00u,0xe59d3014u}, /* send length = sp+20 */
    {0x59f08u,0xe1a00006u}, /* send connection = r6 */
    {0x5c354u,0xe1a05001u}, /* caller r5 = session */
    {0x5c580u,0xe1a01005u}, /* send session = r5 */
    {0x5c588u,0xe1a02009u}, /* send dictionary = sb */
    {0x5c58cu,0xe59000acu},
    {0x5c590u,0xebfff61bu}, /* BL 59e04, LR = 5c594 */
    {0x5c594u,0xe3590000u}, /* original caller resumes here */
};

static int nativeinfo111_flag(const char *path)
{
    int fd=(int)nativeinfo111_sys(5,(long)path,0,0,0,0,0);
    if(fd<0)return 0;
    nativeinfo111_sys(6,fd,0,0,0,0,0);return 1;
}

static int nativeinfo111_identity(void)
{
    static const unsigned char prefix[20]={
        0x7f,0x45,0x4c,0x46,1,1,1,0,0,0,0,0,0,0,0,0,2,0,40,0};
    unsigned char h[20]; unsigned i,word; int fd,ok=0,n; char exe[160];
    n=(int)nativeinfo111_sys(85,(long)"/proc/self/exe",(long)exe,sizeof exe,0,0,0);
    if(n<8||n>(int)sizeof exe)return 0;
    for(i=0;i<8;i++)if(exe[n-8+i]!="sdDongle"[i])return 0;
    fd=(int)nativeinfo111_sys(5,(long)"/proc/self/exe",0,0,0,0,0);
    if(fd<0)return 0;
    if(nativeinfo111_sys(19,fd,0,2,0,0,0)!=1158284)goto done;
    if(nativeinfo111_sys(19,fd,0,0,0,0,0)!=0)goto done;
    if(nativeinfo111_sys(3,fd,(long)h,sizeof h,0,0,0)!=sizeof h)goto done;
    for(i=0;i<sizeof h;i++)if(h[i]!=prefix[i])goto done;
    for(i=0;i<sizeof nativeinfo111_anchors/sizeof nativeinfo111_anchors[0];i++){
        const struct nativeinfo111_anchor *a=&nativeinfo111_anchors[i];
        if(nativeinfo111_sys(19,fd,a->va-0x10000u,0,0,0,0)!=(long)(a->va-0x10000u))goto done;
        if(nativeinfo111_sys(3,fd,(long)&word,4,0,0,0)!=4||word!=a->word)goto done;
    }
    /* The on-disk ELF matched before fixed-address memory was inspected. */
    for(i=0;i<sizeof nativeinfo111_anchors/sizeof nativeinfo111_anchors[0];i++){
        const struct nativeinfo111_anchor *a=&nativeinfo111_anchors[i];
        if(*(volatile unsigned *)a->va!=a->word) {
            /* Disk identity remains strictly stock above. In memory, only
             * our sibling's exact owned INFO-result hook may replace CMP. */
            if(a->va==NI111_CALLER) {
                extern void *dlsym(void*,const char*);
                int (*compatible)(void)=(int(*)(void))dlsym((void*)0,"native111_info_result_hook_matches");
                if(compatible&&compatible())continue;
            }
            goto done;
        }
    }
    ok=1;
done:
    nativeinfo111_sys(6,fd,0,0,0,0,0);return ok;
}

/* Return: 0 disabled; 1 installed; negative = rejected/failed. Only a single
 * live instruction is changed; an ordinary hinted mmap never replaces memory.
 * The DSO constructor runs before application threads start. */
static int nativeinfo111_init(void)
{
    unsigned *stub; long address,delta; volatile unsigned *site=(volatile unsigned *)NI111_SITE;
    if(!armed||!nativeinfo111_flag(NATIVEINFO111_ONPATH)||nativeinfo111_flag(NATIVEINFO111_OFFPATH))return 0;
    if(!nativeinfo111_identity())return -1;
    address=nativeinfo111_sys(192,0x00800000,4096,3,0x22,-1,0);
    if((unsigned long)address>=0xfffff001ul)return -2;
    delta=address-(long)(NI111_SITE+8u);
    if(address<4096||(address&3)||delta< -0x02000000l||delta>0x01fffffcl){
        nativeinfo111_sys(91,address,4096,0,0,0,0);return -3;
    }
    stub=(unsigned *)address;stub[0]=0xe51ff004u;
    stub[1]=(unsigned)(usize)&nativeinfo111_trampoline;
    if(nativeinfo111_sys(0x0f0002,address,address+8,0,0,0,0)||
       nativeinfo111_sys(125,address,4096,5,0,0,0)){
        nativeinfo111_sys(91,address,4096,0,0,0,0);return -4;
    }
    if(nativeinfo111_sys(125,NI111_SITE&~4095u,4096,7,0,0,0)){
        nativeinfo111_sys(91,address,4096,0,0,0,0);return -5;
    }
    *site=0xea000000u|(((unsigned)delta>>2)&0x00ffffffu);
    if(nativeinfo111_sys(0x0f0002,NI111_SITE,NI111_SITE+4u,0,0,0,0)){
        *site=NI111_STOCK;
        nativeinfo111_sys(0x0f0002,NI111_SITE,NI111_SITE+4u,0,0,0,0);
        nativeinfo111_sys(125,NI111_SITE&~4095u,4096,5,0,0,0);
        /* Retain the RX stub if cache invalidation failed: no dangling target. */
        return -6;
    }
    if(nativeinfo111_sys(125,NI111_SITE&~4095u,4096,5,0,0,0)){
        *site=NI111_STOCK;
        nativeinfo111_sys(0x0f0002,NI111_SITE,NI111_SITE+4u,0,0,0,0);
        nativeinfo111_sys(125,NI111_SITE&~4095u,4096,5,0,0,0);
        return -7;
    }
    return 1;
}
#else
static int nativeinfo111_init(void){return 0;}
#endif
#endif
