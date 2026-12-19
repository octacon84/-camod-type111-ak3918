/* Experimental native HU grant probe. Included by type111_arm.c, keeping the
 * agreed 16-source production profile. Default OFF. It never advertises a
 * display, publishes a phone port, opens a second connection or sends video.
 * One attempt per boot follows a matching successful stock 110 completion.
 * Completion ownership is the native message + its retained connection.
 * HU acceptance was observed once on this MIB2 (21-11-2026). Shared stock CSeq
 * concurrency and end-to-end phone/video compatibility remain unverified. */
#ifndef HU_NATIVE111_H
#define HU_NATIVE111_H
extern int p111_cluster_uuid(const unsigned char *,int,char *,unsigned);
extern int s111_build_vc(const unsigned char *,int,unsigned char *,int,const char *,uint64_t);
extern int plan111_reply_headers(const char *,unsigned,unsigned,unsigned,unsigned *);
extern int *__errno_location(void);
#define HN_ON "/usr/data/diag/hu111.native.on"
#define HN_OFF "/usr/data/diag/hu111.native.off"
#define HN_LOG "/usr/data/diag/hu111.native.events"
#define HN_RAM "/tmp/type111-native-hu"
#define HN_CSEQ ((volatile unsigned *)0x13a7e8u)
#define HN_CONN (*(void *volatile *)0x13bf28u)
struct hn_context {
    void *connection,*main_message,*message;
    int phase,enabled,fd,base_length;
    unsigned sequence,main_sequence,port,started;
    unsigned last_counter,reservation_attempts;
    int reservation_rc;
    unsigned reply_status,reply_error,reply_header_length,reply_body_length;
    uint64_t cid;
    struct plan111_ep peer;
    unsigned char base[2048];
    char uuid[37];
#ifdef NATIVE111_BRIDGE
    unsigned char grant_key[16];
#endif
};
static struct hn_context hn;
static volatile unsigned hn_busy;
/* Aligned ARM word loads/stores plus compiler barriers; this target is the
 * single-core ARM926. GCC's generic atomic builtins require libatomic here. */
static int hn_phase(void) { int v;__asm__ volatile("ldr %0,[%1]":"=r"(v):"r"(&hn.phase):"memory");return v; }
static void hn_phase_set(int value) { __asm__ volatile("str %1,[%0]"::"r"(&hn.phase),"r"(value):"memory"); }
static long hn_sys(long n,long a,long b,long c,long d,long e,long f)
{
    register long r0 __asm__("r0")=a,r1 __asm__("r1")=b,r2 __asm__("r2")=c;
    register long r3 __asm__("r3")=d,r4 __asm__("r4")=e,r5 __asm__("r5")=f,r7 __asm__("r7")=n;
    __asm__ volatile("svc 0":"+r"(r0),"+r"(r1),"+r"(r2),"+r"(r3),"+r"(r4),"+r"(r5),"+r"(r7)::"memory","cc");return r0;
}
static int hn_lock(void) { unsigned old,one=1;__asm__ volatile("swp %0,%2,[%1]":"=&r"(old):"r"(&hn_busy),"r"(one):"memory");return !old; }
static void hn_unlock(void) { __asm__ volatile("":::"memory");hn_busy=0; }
static unsigned hn_word(const void *p,unsigned off) { return *(const unsigned *)((const char *)p+off); }
static void hn_set(void *p,unsigned off,unsigned v) { *(unsigned *)((char *)p+off)=v; }
static void hn_copy(void *v,const void *s,unsigned n) { unsigned i;for(i=0;i<n;i++)((unsigned char *)v)[i]=((const unsigned char *)s)[i]; }
static void hn_release(void *p) { if(p)((void(*)(void*))0x82c78u)(p); }
static void hn_retain(void *p) { ((void*(*)(void*))0x82c74u)(p); }
static unsigned hn_ms(void) { unsigned t[2]={0,0};if(hn_sys(263,1,(long)t,0,0,0,0)<0)return 0;return t[0]*1000u+t[1]/1000000u; }
static char *hn_text(char *p,const char *s) { while(*s)*p++=*s++;return p; }
static char *hn_hex(char *p,unsigned v) { const char*h="0123456789abcdef";int i;p=hn_text(p,"0x");for(i=28;i>=0;i-=4)*p++=h[(v>>i)&15];return p; }
static char *hn_uint(char *p,unsigned v) { char b[10];int n=0;do{b[n++]=(char)('0'+v%10);v/=10;}while(v);while(n)*p++=b[--n];return p; }
/* Eight fixed 512-byte records bound diagnostics to 4096 bytes, including
 * multiple processes. A record is evidence, never the source of a grant. */
static int hn_event(unsigned slot,const char *name)
{
#ifdef TYPE111_QUIET
    (void)name;return slot>=8?-1:0;
#endif
    char b[512],*p=b;int fd,result=-1;unsigned i;
    if(slot>=8)return -1;
    p=hn_text(p,"t=");p=hn_uint(p,hn_ms());p=hn_text(p," pid=");p=hn_uint(p,(unsigned)hn_sys(20,0,0,0,0,0,0));
    p=hn_text(p," event=");p=hn_text(p,name);p=hn_text(p," phase=");p=hn_uint(p,(unsigned)hn.phase);
    p=hn_text(p," cseq=");p=hn_uint(p,hn.sequence);p=hn_text(p," main_cseq=");p=hn_uint(p,hn.main_sequence);p=hn_text(p," port=");p=hn_uint(p,hn.port);
    p=hn_text(p," cid_hi=");p=hn_hex(p,(unsigned)(hn.cid>>32));p=hn_text(p," cid_lo=");p=hn_hex(p,(unsigned)hn.cid);
    p=hn_text(p," conn=");p=hn_hex(p,(unsigned)(usize)hn.connection);p=hn_text(p," msg=");p=hn_hex(p,(unsigned)(usize)hn.message);
    p=hn_text(p," next=");p=hn_uint(p,*HN_CSEQ);
    p=hn_text(p," seen=");p=hn_uint(p,hn.last_counter);
    p=hn_text(p," tries=");p=hn_uint(p,hn.reservation_attempts);
    p=hn_text(p," cas=");p=hn_hex(p,(unsigned)hn.reservation_rc);
    p=hn_text(p," status=");p=hn_uint(p,hn.reply_status);p=hn_text(p," error=");p=hn_hex(p,hn.reply_error);
    p=hn_text(p," hlen=");p=hn_uint(p,hn.reply_header_length);p=hn_text(p," blen=");p=hn_uint(p,hn.reply_body_length);
    for(i=(unsigned)(p-b);i<511;i++)b[i]=' ';b[511]='\n';
    fd=(int)hn_sys(5,(long)HN_LOG,0x41,0600,0,0,0);if(fd<0)return -1;
    if(hn_sys(19,fd,(long)(slot*512u),0,0,0,0)==(long)(slot*512u)&&hn_sys(4,fd,(long)b,512,0,0,0)==512)result=0;
    if(hn_sys(6,fd,0,0,0,0,0))result=-1;return result;
}
static int hn_peer(void *conn,int *fd,struct plan111_ep *ep)
{
    unsigned char sa[28];unsigned n=sizeof sa,i;int f=(int)hn_word(conn,0x44);
    for(i=0;i<sizeof sa;i++)sa[i]=0;
    for(i=0;i<sizeof *ep;i++)((unsigned char*)ep)[i]=0;
    if(f<0||hn_sys(287,f,(long)sa,(long)&n,0,0,0)||plan111_peer(sa,n,ep))return -1;
    *fd=f;return 0;
}
static int hn_same_peer(void)
{
    struct plan111_ep ep;int fd;unsigned i;
    if(HN_CONN!=hn.connection||hn_peer(hn.connection,&fd,&ep)||fd!=hn.fd||
       ep.family!=hn.peer.family||ep.scope!=hn.peer.scope||ep.port!=hn.peer.port)return 0;
    for(i=0;i<16;i++)if(ep.addr[i]!=hn.peer.addr[i])return 0;return 1;
}
static int hn_uuid_file(char *out)
{
    static unsigned char config[30721];int fd,n,rc=-1;
    fd=(int)hn_sys(5,(long)"/tmp/nativeDict.plist",0,0,0,0,0);if(fd<0)return -1;
    n=(int)hn_sys(3,fd,(long)config,sizeof config,0,0,0);hn_sys(6,fd,0,0,0,0,0);
    if(n>0&&n<=30720)rc=p111_cluster_uuid(config,n,out,37);return rc;
}
static const struct plan111_response_fw hn_response={
    (void*(*)(const void*,unsigned,int*))0x8e414u,(unsigned(*)(void))0x82ca8u,
    (unsigned(*)(void))0x83564u,(void*(*)(void*,const void*,unsigned,int*))0x945c8u,
    (unsigned(*)(void*))0x82e58u,(void*(*)(void*,unsigned,unsigned,int*))0x9347cu,
    (uint64_t(*)(void*,const void*,int*))0x943ccu,(void(*)(void*))0x82c78u};
static int hn_observed_sequence(const char *h,unsigned n)
{
    unsigned i,j,k,value,count=0;int answer=-1;
    for(i=0;i+6<n;i++)if((!i||(i>=2&&h[i-2]=='\r'&&h[i-1]=='\n'))&&
       (h[i]=='C'||h[i]=='c')&&(h[i+1]=='S'||h[i+1]=='s')&&
       (h[i+2]=='E'||h[i+2]=='e')&&(h[i+3]=='Q'||h[i+3]=='q')&&h[i+4]==':') {
        if(count++)return -1;j=i+5;while(j<n&&(h[j]==' '||h[j]=='\t'))++j;value=0;k=0;
        while(j<n&&h[j]>='0'&&h[j]<='9') { unsigned d=(unsigned)(h[j]-'0');if(value>214748364u||(value==214748364u&&d>7))return -1;value=value*10+d;++j;++k; }
        while(j<n&&(h[j]==' '||h[j]=='\t'))++j;
        if(!k||j+1>=n||h[j]!='\r'||h[j+1]!='\n')return -1;answer=(int)value;
    }
    return answer;
}
static void hn_dump_reply(void *msg)
{
#ifdef TYPE111_QUIET
    return;
#endif
    unsigned h=hn_word(msg,0x410),n=hn_word(msg,0x4a0),end=0,i;
    const char *header=(const char*)msg+0x10,*body=(const char*)(usize)hn_word(msg,0x49c);
    int fd,journal,ok=0,observed;char b[512],*p=b;
    if(h<12||h>1024||n>8192||(n&&!body)||
       !((header[0]=='R'&&header[1]=='T'&&header[2]=='S'&&header[3]=='P'&&header[4]=='/')||
         (header[0]=='H'&&header[1]=='T'&&header[2]=='T'&&header[3]=='P'&&header[4]=='/')))return;
    for(i=0;i+3<h;i++)if(header[i]=='\r'&&header[i+1]=='\n'&&header[i+2]=='\r'&&header[i+3]=='\n') { end=i+4;break; }
    if(!end||end+n>30720)return;observed=hn_observed_sequence(header,end);
    fd=(int)hn_sys(5,(long)"/usr/data/diag/capture111/huinfo_14.bin",0xc1,0600,0,0,0);if(fd<0)return;
    if(hn_sys(4,fd,(long)header,end,0,0,0)==end&&hn_sys(4,fd,(long)body,n,0,0,0)==n)ok=1;
    if(hn_sys(6,fd,0,0,0,0,0))ok=0;
    p=hn_text(p,"t=");p=hn_uint(p,hn_ms());p=hn_text(p," DUMP native_hu_reply fd=-1 len=");p=hn_uint(p,end+n);
    p=hn_text(p," hdr=");p=hn_uint(p,end);p=hn_text(p," plist=");p=hn_uint(p,n>=8&&body[0]=='b'&&body[1]=='p'&&body[2]=='l'&&body[3]=='i'&&body[4]=='s'&&body[5]=='t'&&body[6]=='0'&&body[7]=='0');
    p=hn_text(p," req=0 clen=");p=hn_uint(p,n);
    p=hn_text(p," file=14 status=");p=hn_text(p,ok?"OK":"FAIL");p=hn_text(p," info_match=0 cseq=");if(observed<0)p=hn_text(p,"-1");else p=hn_uint(p,(unsigned)observed);
    p=hn_text(p," native_hu_reply=1 request_cseq=");p=hn_uint(p,hn.sequence);p=hn_text(p," role=car_native");
    for(i=(unsigned)(p-b);i<511;i++)b[i]=' ';b[511]='\n';
    journal=(int)hn_sys(5,(long)"/usr/data/diag/capture111/capture.results",0x41,0600,0,0,0);
    if(journal>=0) { if(hn_sys(19,journal,14*512,0,0,0,0)==14*512)hn_sys(4,journal,(long)b,512,0,0,0);hn_sys(6,journal,0,0,0,0,0); }
}
static void hn_fail(const char *reason)
{
    void *connection=hn.connection;hn_phase_set(5);hn.port=0;hn_event(4,reason);hn.connection=0;hn.message=0;hn_release(connection);
}
__attribute__((used,noinline)) static void hn_complete(void *msg)
{
    int *error=__errno_location(),saved=*error;unsigned end=0,port=0;
    if(!hn_lock()) { *error=saved;return; }
    if(hn.phase!=3||msg!=hn.message||hn_word(msg,0x8fc)!=(unsigned)(usize)&hn) { hn_unlock();*error=saved;return; }
    hn.reply_status=hn_word(msg,0x478);hn.reply_error=hn_word(msg,0x8e8);
    hn.reply_header_length=hn_word(msg,0x410);hn.reply_body_length=hn_word(msg,0x4a0);hn_dump_reply(msg);
    if(!exists(HN_OFF)&&hn_word(msg,0x8ec)==(unsigned)(usize)hn.connection&&
       !hn_word(msg,0x8e8)&&hn_word(msg,0x478)==200&&hn_ms()-hn.started<=5000&&hn_same_peer()&&
       !plan111_reply_headers((const char*)msg+0x10,hn_word(msg,0x410),hn.sequence,hn_word(msg,0x4a0),&end)&&
       !plan111_response_port(&hn_response,(void*)(usize)hn_word(msg,0x49c),hn_word(msg,0x4a0),
            (void*)0xf329du,(void*)0xf32c3u,(void*)0xf6416u,&port)) {
        hn.port=port;hn_phase_set(4);hn_event(4,"GRANT_RESPONSE_VALIDATED");
        /* A live experimental bridge may retain this lease. The default
         * probe still releases it and never opens the phone gate. */
#ifdef NATIVE111_BRIDGE
        if(!br111_granted())
#endif
        { void *connection=hn.connection;hn.connection=0;hn.message=0;hn_release(connection); }
    } else hn_fail("REPLY_REJECTED_OR_STALE");
    hn_unlock();*error=saved;
}
__attribute__((used,noinline)) static void hn_capture(void *conn,void *msg)
{
    int *error=__errno_location(),saved=*error,sequence;unsigned n,h;
    if(!hn.enabled||hn_phase()||!hn_lock()) { *error=saved;return; }
    if(hn.phase||exists(HN_OFF)||!conn||conn!=HN_CONN||!msg||
       hn_word(msg,0x904)!=0x2ec7c||hn_word(msg,0x8ec)!=(unsigned)(usize)conn)goto done;
    /* This hook runs inside native enqueue, AFTER it retained message and
     * connection and assigned msg->connection, but BEFORE scheduling its job.
     * The message therefore owns conn across the snapshot and our retain. */
    h=hn_word(msg,0x410);if(h<12||h>1024)goto done;
    sequence=hn_observed_sequence((char*)msg+0x10,h);if(sequence<1)goto done;
    n=hn_word(msg,0x4a0);
    if(!n||n>sizeof hn.base||!hn_word(msg,0x49c)||hn_uuid_file(hn.uuid)||
       hn_peer(conn,&hn.fd,&hn.peer))goto done;
    hn.sequence=*HN_CSEQ;hn.main_sequence=(unsigned)sequence;
    if(hn.sequence<=hn.main_sequence||hn.sequence>=2147483647u)goto done;
    hn_copy(hn.base,(void*)(usize)hn_word(msg,0x49c),n);hn.base_length=(int)n;
#ifdef NATIVE111_BRIDGE
    if(br111_opted())hn_copy(hn.grant_key,(void*)SESSION_AES_KEY,16);
#endif
    hn.connection=conn;hn.main_message=msg;hn_phase_set(1);hn_retain(conn);hn_event(1,"MAIN_REQUEST_CAPTURED");
done:hn_unlock();*error=saved;
}
/* Allocate no objects and perform no diagnostics in this bounded reservation.
 * The main request's sequence identifies its reply; it is not a reservation
 * of the next sequence across parsing, allocations and flash diagnostics.
 * Stock non-atomic writers still need a separate concurrency audit. */
static int hn_reserve_sequence(void)
{
    unsigned i,next;
    for(i=0;i<4;i++) {
        next=*HN_CSEQ;hn.last_counter=next;++hn.reservation_attempts;
        if(next<=hn.main_sequence||next>=2147483647u)return -2;
        hn.reservation_rc=((int(*)(unsigned,unsigned,volatile unsigned*))0xffff0fc0u)(next,next+1,HN_CSEQ);
        if(!hn.reservation_rc) { hn.sequence=next;return 0; }
    }
    return -1;
}
__attribute__((used,noinline)) static void hn_after_main(void *msg,unsigned port)
{
    int *error=__errno_location(),saved=*error,fd,n,rc;const char *failure="PREPARE_FAILED";void *own=0,*body=0;unsigned end=0;unsigned char random[8];unsigned i;
    typedef int(*new_fn)(void**);typedef int(*init_fn)(void*,const char*,const char*,const char*);
    typedef int(*field_fn)(void*,const char*,const char*,unsigned);typedef int(*body_fn)(void*,const char*,void*,unsigned);
    typedef int(*enqueue_fn)(void*,void*);
    if(!hn.enabled||hn_phase()!=1||!hn_lock()) { *error=saved;return; }
    if(hn.phase!=1||msg!=hn.main_message)goto done;
    if(exists(HN_OFF)||!port||port>65535||hn_word(msg,0x8ec)!=(unsigned)(usize)hn.connection||
       hn_word(msg,0x8e8)||hn_word(msg,0x478)!=200||!hn_same_peer()||
       plan111_reply_headers((const char*)msg+0x10,hn_word(msg,0x410),hn.main_sequence,hn_word(msg,0x4a0),&end)) {
        hn_fail("MAIN_REPLY_OR_CONNECTION_REJECTED");goto done;
    }
    fd=(int)hn_sys(5,(long)HN_RAM "/attempt.lock",0xc1,0600,0,0,0);
    if(fd<0) { hn_fail("BOOT_ATTEMPT_ALREADY_CLAIMED");goto done; } hn_sys(6,fd,0,0,0,0,0);
    fd=(int)hn_sys(5,(long)"/dev/urandom",0,0,0,0,0);if(fd<0) { hn_fail("NO_RANDOM_SOURCE");goto done; }
    n=(int)hn_sys(3,fd,(long)random,8,0,0,0);hn_sys(6,fd,0,0,0,0,0);
    if(n!=8) { hn_fail("RANDOM_READ_FAILED");goto done; }
    hn.cid=0;for(i=0;i<8;i++)hn.cid|=(uint64_t)random[i]<<(i*8);
    if(!hn.cid) { hn_fail("RANDOM_READ_FAILED");goto done; }
    body=((void*(*)(unsigned))0x18914u)(2048);
    if(!body) { hn_fail("BODY_ALLOCATION_FAILED");goto done; }
    n=s111_build_vc(hn.base,hn.base_length,body,2048,hn.uuid,hn.cid);
    if(n<1||((new_fn)0xa6d08u)(&own)||!own)goto prepare_failed;
    if(((init_fn)0xa9710u)((char*)own+0x10,"SETUP","/NoUse","RTSP/1.0"))goto prepare_failed;
    if(((body_fn)0xa6dc8u)(own,"application/x-apple-binary-plist",body,(unsigned)n))goto prepare_failed;
    body=0; /* The native message owns the malloc buffer from this point. */
    hn_set(own,0x904,(unsigned)(usize)&hn_complete);hn_set(own,0x8fc,(unsigned)(usize)&hn);
    hn.message=own;hn_phase_set(2);hn_event(2,"PREPARED_NOT_QUEUED");
    hn.started=hn_ms();if(!hn.started) { failure="MONOTONIC_CLOCK_FAILED";goto prepare_failed; }
    if(exists(HN_OFF)) { failure="BRAKE_DURING_PREPARE";goto prepare_failed; }
    if(!hn_same_peer()) { failure="CONNECTION_CHANGED_DURING_PREPARE";goto prepare_failed; }
    rc=hn_reserve_sequence();
    if(rc) { failure=rc==-2?"CSEQ_RANGE_OR_RESET":"CSEQ_CONTENTION_LIMIT";goto prepare_failed; }
    /* No flash diagnostics between the fresh reservation and native enqueue.
     * A subsequent field/enqueue failure may consume a sequence without a
     * request, which is safer than reusing an already reserved sequence. */
    if(((field_fn)0xa9e00u)((char*)own+0x10,"CSeq","%u",hn.sequence)) {
        failure="CSEQ_HEADER_FAILED";goto prepare_failed;
    }
    hn_phase_set(3);
    hn_unlock();
    rc=((enqueue_fn)0xa6974u)(hn.connection,own); /* Never dispatch inline. */
    hn_release(own);own=0;
    if(hn_lock()) { if(rc&&hn.phase==3)hn_fail("NATIVE_ENQUEUE_RETURNED_ERROR");hn_event(3,rc?"ENQUEUE_ERROR":"ENQUEUE_RETURN_ZERO_NOT_ACK");hn_unlock(); }
    *error=saved;return;
prepare_failed:
    if(body)((void(*)(void*))0x1802cu)(body);hn_release(own);hn_fail(failure);
done:hn_unlock();*error=saved;
}
/* The two replaced instructions do not set flags. Preserve the caller's
 * flags and all volatile registers before reexecuting each instruction. */
__attribute__((naked,used)) static void hn_pre_trampoline(void)
{
    __asm__ volatile("push {r0-r3,r12,lr}\n mrs r12,cpsr\n push {r12,lr}\n mov r0,r6\n mov r1,r4\n bl hn_capture\n pop {r12,lr}\n msr cpsr_f,r12\n pop {r0-r3,r12,lr}\n mov r1,r4\n ldr pc,1f\n 1: .word 0xa6a68\n");
}
__attribute__((naked,used)) static void hn_post_trampoline(void)
{
    __asm__ volatile("push {r0-r3,r12,lr}\n mrs r12,cpsr\n push {r12,lr}\n mov r0,r6\n mov r1,r7\n bl hn_after_main\n pop {r12,lr}\n msr cpsr_f,r12\n pop {r0-r3,r12,lr}\n ldr r0,[r3,#0x30]\n ldr pc,1f\n 1: .word 0x2ee74\n");
}
struct hn_anchor { unsigned va,word; };
static const struct hn_anchor hn_anchors[]={
    {0xa6a64,0xe1a01004},{0xa6a60,0xe08f2002},{0xa6a68,0xe5960008},{0xa6a6c,0xebffeba3},
    {0x2fba0,0xe58168fc},{0x2fbac,0xe5930000},
    {0x2f9f8,0xe3a0206e},{0x2fb90,0xe5813904},{0x2edcc,0xe350006e},{0x2edd4,0x1affffed},
    {0x2ee68,0xe59638fc},{0x2ee6c,0xe5837004},{0x2ee70,0xe5930030},{0x2ee74,0xeb01c92f},
    {0xa6d08,0xe92d4030},{0xa6e38,0xe58488ac},{0xa6e3c,0xe584849c},{0xa6e40,0xe58474a0},
    {0xa6a5c,0xe58468ec},{0x2f844,0xe5932000},{0x2f850,0xe5831000}
};
static int hn_identity(void)
{
    static const unsigned char prefix[20]={0x7f,0x45,0x4c,0x46,1,1,1,0,0,0,0,0,0,0,0,0,2,0,40,0};
    unsigned char h[20];unsigned i,word;int fd,ok=0;
    fd=(int)hn_sys(5,(long)"/proc/self/exe",0,0,0,0,0);if(fd<0)return 0;
    if(hn_sys(19,fd,0,2,0,0,0)!=1158284||hn_sys(19,fd,0,0,0,0,0)||hn_sys(3,fd,(long)h,20,0,0,0)!=20)goto done;
    for(i=0;i<20;i++)if(h[i]!=prefix[i])goto done;
    for(i=0;i<sizeof hn_anchors/sizeof hn_anchors[0];i++) {
        if(hn_sys(19,fd,hn_anchors[i].va-0x10000u,0,0,0,0)!=(long)(hn_anchors[i].va-0x10000u)||
           hn_sys(3,fd,(long)&word,4,0,0,0)!=4||word!=hn_anchors[i].word)goto done;
    }
    for(i=0;i<sizeof hn_anchors/sizeof hn_anchors[0];i++)if(*(volatile unsigned*)hn_anchors[i].va!=hn_anchors[i].word)goto done;
    ok=1;
done:hn_sys(6,fd,0,0,0,0,0);return ok;
}
static void hn_init(void)
{
    unsigned i,j,*stub,words[2],sites[2]={0xa6a64,0x2ee70},stock[2]={0xe1a01004,0xe5930030};
    long memory;unsigned patched=0;
    if(!exists(HN_ON)||exists(HN_OFF)||!exists("/usr/data/diag/huinfo.on")||
       exists(ARMEDPATH)||exists("/usr/data/diag/keepdisp.on")||exists(HN_LOG))return;
    /* The package pins the full OTA MD5. These live instruction guards are
     * checked only after type111_init has checked /proc/self/exe's name. */
    if(!hn_identity())return;
    /* A fresh private directory is required. Existing paths decline the
     * probe for this boot instead of relying on architecture-specific flags. */
    if(hn_sys(39,(long)HN_RAM,0700,0,0,0,0))return;
    if(hn_event(0,"PROBE_STARTING"))return;
    memory=hn_sys(192,0x900000,4096,3,0x22,-1,0);if((unsigned long)memory>=0xfffff001ul)return;
    stub=(unsigned*)memory;stub[0]=0xe51ff004;stub[1]=(unsigned)(usize)&hn_pre_trampoline;
    stub[4]=0xe51ff004;stub[5]=(unsigned)(usize)&hn_post_trampoline;
    for(i=0;i<2;i++) { long d=memory+(long)(i*16)-(long)(sites[i]+8);if((d&3)||d< -0x2000000L||d>0x1fffffcL)goto reject;words[i]=0xea000000|(((unsigned)d>>2)&0xffffff); }
    if(hn_sys(0xf0002,memory,memory+32,0,0,0,0)||hn_sys(125,memory,4096,5,0,0,0))goto reject;
    for(i=0;i<2;i++)if(hn_sys(125,sites[i]&~4095u,4096,7,0,0,0)) { for(j=0;j<i;j++)hn_sys(125,sites[j]&~4095u,4096,5,0,0,0);goto reject; }
    for(i=0;i<2;i++) { *(volatile unsigned*)sites[i]=words[i];++patched;if(hn_sys(0xf0002,sites[i],sites[i]+4,0,0,0,0))goto rollback; }
    for(i=0;i<2;i++)if(hn_sys(125,sites[i]&~4095u,4096,5,0,0,0))goto rollback;
    hn.enabled=1;if(hn_event(0,"PROBE_HOOKS_INSTALLED"))hn.enabled=0;return;
rollback:
    for(i=0;i<2;i++) {
        if(i<patched&&hn_sys(125,sites[i]&~4095u,4096,7,0,0,0)==0) {
            *(volatile unsigned*)sites[i]=stock[i];hn_sys(0xf0002,sites[i],sites[i]+4,0,0,0,0);
        }
        hn_sys(125,sites[i]&~4095u,4096,5,0,0,0);
    }
    /* Keep an allocated stub if any instruction may still reference it. */
    hn_event(0,"PROBE_PATCH_REJECTED");return;
reject:hn_sys(91,memory,4096,0,0,0,0);
}
#endif
