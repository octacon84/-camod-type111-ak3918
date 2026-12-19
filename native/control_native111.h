/* Native cluster control bridge. Included after bridge_native111.h.
 * Two latest-state slots (8 KiB), three completion contexts, one detached
 * ordinary-priority pthread with an explicitly bounded 128 KiB stack.
 * Only the live HU address and its exact cluster UUID can submit controls.
 * The app's SendCommand creates/fragments/encrypts/queues the RTSP message.
 * This code neither writes encrypted control sockets nor forges peer ACKs. */
#ifndef CONTROL_NATIVE111_H
#define CONTROL_NATIVE111_H
#include "control111_wire.h"
#define CTL111_LOG "/usr/data/diag/control111.native.events"
#define CTL111_TTL 30000u
struct ctl111_pending { unsigned length,version,received,cseq;unsigned char body[4096]; };
struct ctl111_job { volatile unsigned done;unsigned active,epoch,version,kind;int result;void *session; };
static struct {
 volatile unsigned enabled,thread_created;
 unsigned initialized,worker_pid;
 unsigned epoch;
 void *phone;
 struct ctl111_pending pending[2];
 struct ctl111_job jobs[2];
 unsigned sent_version[2],sent_epoch[2];
 unsigned ack_version[2],ack_epoch[2];
 void *cap_connection;
 unsigned cap_cseq,cap_pending,cap_bits;
 unsigned char cap_key[16];
 void *volatile keyframe_requested;unsigned keyframe_sent;struct ctl111_job keyframe_job;
 void *observed_control_session[2];unsigned observed_control_epoch[2];
 void *accepted_advisory_session;unsigned accepted_advisory_epoch;
 /* Append only: diagnostic/emulator offsets above remain stable. */
 unsigned pending_hu_epoch[2],cap_epoch;
 int cap_fd;struct plan111_ep cap_peer;
 unsigned keyframe_ui_version,keyframe_ui_epoch;
} ctl111;
extern void *dlsym(void *,const char *);
extern int p111_car_tokens(const unsigned char *,int);
extern int sf_native_merge(void *,unsigned);
/* The video child uses neither control state nor the HU capability key.
 * Wipe these inherited copies without CF, allocation or pthread calls. */
static void ctl111_after_fork_child(void)
{ br111_wipe(&ctl111,sizeof ctl111); }
static volatile unsigned ctl111_busy;
static int ctl111_lock(void) { unsigned old,one=1;__asm__ volatile("swp %0,%2,[%1]":"=&r"(old):"r"(&ctl111_busy),"r"(one):"memory");return !old; }
static void ctl111_unlock(void) { __asm__ volatile("":::"memory");ctl111_busy=0; }
/* Called under hn's lock by the display/setup gates. A lost capability
 * observation must fall back to stock, never advertise an unnegotiated VC. */
static int ctl111_ready(void)
{
 unsigned i;
 if(!ctl111.enabled||exists("/usr/data/diag/setupfeat.off")||ctl111.worker_pid!=(unsigned)hn_sys(20,0,0,0,0,0,0)||!(ctl111.cap_bits&1)||ctl111.cap_connection!=hn.connection)return 0;
 for(i=0;i<16;i++)if(ctl111.cap_key[i]!=hn.grant_key[i])return 0;return 1;
}
/* Correlated capabilities allow retaining HU controls before media SETUP.
 * They do NOT allow advertising111: the real2697 vehicle capture shows the
 * phone can immediately request111, before main110 produces a HU lease. */
static int ctl111_capability_ready(void)
{
 unsigned i,nonzero=0;int fd;struct plan111_ep peer;
 if(!ctl111.initialized||!br111.enabled||br111.cancel||!br111_opted()||
    !hn.enabled||!exists(HN_ON)||exists(HN_OFF)||exists("/usr/data/diag/setupfeat.off")||
    hn.phase==7||!(ctl111.cap_bits&1)||!ctl111.cap_connection||
    ctl111.cap_connection!=HN_CONN||*(volatile unsigned*)0x13a7e4u||
    hn_peer(ctl111.cap_connection,&fd,&peer)||fd!=ctl111.cap_fd||peer.family!=ctl111.cap_peer.family||
    peer.port!=ctl111.cap_peer.port||peer.scope!=ctl111.cap_peer.scope)return 0;
 for(i=0;i<16;i++)if(peer.addr[i]!=ctl111.cap_peer.addr[i])return 0;
 for(i=0;i<16;i++) { unsigned char v=((volatile unsigned char*)SESSION_AES_KEY)[i];if(ctl111.cap_key[i]!=v)return 0;nonzero|=v; }
 return nonzero!=0;
}
/* A real pre-grant listener now accepts111 before main110. Its child waits
 * on an anonymous shared page for the validated HU target; no keys/ports are
 * invented. Keep the existing strict granted path when110 arrives first. */
static unsigned ctl111_hu_generation(void) { return ctl111.cap_epoch; }
static int ctl111_advert_ready(void)
{
 if(!ctl111_capability_ready())return 0;
 /* The pre-grant111 SETUP now binds/publishes a real listener, which waits
  * for main110's actual target. Unlike2697 this offer can be serviced even
  * if the phone selects111 before it sets up110 on the control connection. */
 if(hn.phase<4)return !br111.session||(br111_handoff&&br111_handoff->state<3);
 return ctl111_ready()&&(hn.phase==4||hn.phase==6)&&hn.connection&&hn_same_peer()&&br111_key_current();
}
static void ctl111_event(unsigned slot,const char *event,unsigned kind,int result,unsigned epoch)
{
#ifdef TYPE111_QUIET
    return;
#endif
 char b[512],*p=b;unsigned i;int fd;if(slot>=16)return;
 p=hn_text(p,"t=");p=hn_uint(p,hn_ms());p=hn_text(p," event=");p=hn_text(p,event);
 p=hn_text(p," kind=");p=hn_uint(p,kind);p=hn_text(p," result=");p=hn_hex(p,(unsigned)result);
 p=hn_text(p," epoch=");p=hn_uint(p,epoch);p=hn_text(p," pid=");p=hn_uint(p,(unsigned)hn_sys(20,0,0,0,0,0,0));
 if(kind==3) { p=hn_text(p," ui_version=");p=hn_uint(p,ctl111.keyframe_ui_version); }
 for(i=(unsigned)(p-b);i<511;i++)b[i]=' ';b[511]='\n';
 fd=(int)hn_sys(5,(long)CTL111_LOG,0x41,0600,0,0,0);
 if(fd>=0) { if(hn_sys(19,fd,slot*512u,0,0,0,0)==(long)(slot*512u))hn_sys(4,fd,(long)b,512,0,0,0);hn_sys(6,fd,0,0,0,0,0); }
}
/* The fixed journal retains the last genuine cluster URI/view selection,
 * even after general capture slots fill. Hex avoids log-field injection;
 * prefixes are explicitly bounded, and never become control input. */
static void ctl111_control_event(unsigned kind,const struct ctl111_pending *pending,const char *uuid)
{
#ifdef TYPE111_QUIET
    return;
#endif
 static const char hex[]="0123456789abcdef";struct control111_detail d;char b[512],*p=b;unsigned i,n;int fd;
 if(control111_detail(pending->body,pending->length,uuid,&d)!=(int)kind) { ctl111_event(kind,"HU_CONTROL_RETAINED",kind,0,ctl111.epoch);return; }
 p=hn_text(p,"t=");p=hn_uint(p,hn_ms());p=hn_text(p," event=HU_CONTROL_RETAINED kind=");p=hn_uint(p,kind);
 p=hn_text(p," result=0x00000000 epoch=");p=hn_uint(p,ctl111.epoch);p=hn_text(p," version=");p=hn_uint(p,pending->version);
 p=hn_text(p," cseq=");p=hn_uint(p,pending->cseq);p=hn_text(p," uuid=");p=hn_text(p,uuid);
 if(kind==1) {
  n=d.url_length>96?96:d.url_length;p=hn_text(p," url_len=");p=hn_uint(p,d.url_length);p=hn_text(p," url_prefix_bytes=");p=hn_uint(p,n);p=hn_text(p," url_hex=");
  for(i=0;i<n;i++) { *p++=hex[d.url[i]>>4];*p++=hex[d.url[i]&15]; }
 } else { p=hn_text(p," view_area=");p=hn_uint(p,d.view_area); }
 for(i=(unsigned)(p-b);i<511;i++)b[i]=' ';b[511]='\n';fd=(int)hn_sys(5,(long)CTL111_LOG,0x41,0600,0,0,0);
 if(fd>=0) { if(hn_sys(19,fd,kind*512u,0,0,0,0)==(long)(kind*512u))hn_sys(4,fd,(long)b,512,0,0,0);hn_sys(6,fd,0,0,0,0,0); }
}
/* Slot12 shares latest metadata with keyframe-send diagnostics. The final
 * owner-close record remains independent within the16-record budget. */
static void ctl111_partial_teardown(unsigned type)
{ ctl111_event(12,"PHONE_PARTIAL_TEARDOWN_111_RETAINED",type,0,ctl111.epoch); }
/* One fixed record, once per live phone epoch, records that native idle was
 * inhibited by real111 media. No heartbeat writes or synthetic peer packets. */
static unsigned ctl111_idle_logged_epoch;
static void ctl111_live_idle_retained(void)
{
 if(ctl111_idle_logged_epoch!=ctl111.epoch) {
  ctl111_idle_logged_epoch=ctl111.epoch;
  ctl111_event(15,"NATIVE_IDLE_PREVENTED_BY_LIVE111",111,0,ctl111.epoch);
 }
}

/* Observe only the first of each command per session/Started epoch.
 * This is diagnostic metadata, not an ACK, a policy decision or a new URL.
 * The original native delegate still runs and returns its original result.
 * Slots14/15 were already included in the existing16-record log budget. */
__attribute__((used,noinline)) static void ctl111_phone_control_seen(void *session,void *command,void *params)
{
 static const unsigned char suggest[] __attribute__((aligned(4)))={0x56,7,1,0,255,255,255,127,'s','u','g','g','e','s','t','U','I',0};
 static const unsigned char view[] __attribute__((aligned(4)))={0x56,7,1,0,255,255,255,127,'r','e','q','u','e','s','t','V','i','e','w','A','r','e','a',0};
 int kind=-1,*err=__errno_location(),saved=*err;
 if(!ctl111.enabled||!br111.enabled||br111.cancel||!session||!command)goto out;
 if(((int(*)(void*,const void*))0x82c7cu)(command,suggest))kind=0;
 else if(((int(*)(void*,const void*))0x82c7cu)(command,view))kind=1;
 if(kind<0||!br111_opted()||!ctl111_lock())goto out;
 if((!ctl111.phone||ctl111.phone==session)&&
    (ctl111.observed_control_session[kind]!=session||ctl111.observed_control_epoch[kind]!=ctl111.epoch)) {
  ctl111.observed_control_session[kind]=session;ctl111.observed_control_epoch[kind]=ctl111.epoch;
  ctl111_event(14u+(unsigned)kind,kind?"PHONE_VIEWAREA_DELEGATE_ENTERED":"PHONE_SUGGEST_UI_DELEGATE_ENTERED",(unsigned)kind+1u,0,ctl111.epoch);
 }
 ctl111_unlock();
out:*err=saved;
}
/* suggestUI is an advisory list, not a request to execute showUI. The
 * vehicle568 capture proves it reaches the pinned delegate while111 is live.
 * Stock has no secondary presenter and returns -6714. Match the published
 * MHI2 private-presenter policy only for this bridge's exact active owner.
 * Do not forward URLs, fabricate a HU reply or alter any other command/error.
 * The stock delegate always executes first. */
__attribute__((used,noinline)) static int ctl111_phone_control_result(int result,void *session,void *command)
{
 static const unsigned char suggest[] __attribute__((aligned(4)))={0x56,7,1,0,255,255,255,127,'s','u','g','g','e','s','t','U','I',0};
 int *err=__errno_location(),saved=*err,accepted=0;unsigned epoch=0;
 if(result!=-6714||!session||!command||!ctl111.enabled||!br111.enabled||br111.cancel||!br111_opted()||!exists(HN_ON)||exists(HN_OFF))goto out;
 if(!((int(*)(void*,const void*))0x82c7cu)(command,suggest))goto out;
 if(!ctl111_lock())goto out;
 accepted=ctl111.phone==session;epoch=ctl111.epoch;ctl111_unlock();
 if(!accepted||!hn_lock()) { accepted=0;goto out; }
 accepted=hn.phase==6&&br111.session==session&&br111.child>0&&(!BR_PHONE||BR_PHONE==session)&&
          hn.connection&&hn_same_peer()&&br111_key_current()&&ctl111_ready();
 hn_unlock();
 if(accepted&&ctl111_lock()) {
  if(ctl111.phone==session&&ctl111.epoch==epoch&&
     (ctl111.accepted_advisory_session!=session||ctl111.accepted_advisory_epoch!=epoch)) {
   ctl111.accepted_advisory_session=session;ctl111.accepted_advisory_epoch=epoch;
   ctl111_event(14,"PHONE_SUGGEST_UI_LOCAL_ADVISORY_ACCEPTED stock_result=-6714 effective_result=0",1,0,epoch);
  }
  ctl111_unlock();
 }
out:*err=saved;return accepted?0:result;
}
/* Called by the exact Started delegate, not by a guessed INFO dictionary
 * pointer or a modes global which is not yet populated during initial setup. */
__attribute__((used,noinline)) static void ctl111_phone_started(void *session)
{
 void *old=0;int *err=__errno_location(),saved=*err;
 if(ctl111.initialized&&br111.enabled&&!br111.cancel&&session&&br111_opted()&&ctl111_lock()) {
  if(ctl111.phone!=session) { hn_retain(session);old=ctl111.phone;ctl111.phone=session;++ctl111.epoch; }
  ctl111_event(3,"PHONE_STARTED_OBSERVED",0,0,ctl111.epoch);ctl111_unlock();
 }
 hn_release(old);*err=saved;
}
static void ctl111_phone_closed(void *session)
{
 void *old=0;
 if(session&&ctl111_lock()) {
  if(session==ctl111.phone) { old=ctl111.phone;ctl111.phone=0;++ctl111.epoch;ctl111_event(7,"PHONE_CONTROL_SESSION_CLOSED",0,0,ctl111.epoch); }
  ctl111_unlock();
 }
 hn_release(old);
}
static int ctl111_tracks_phone(void *session)
{
 int match=0;if(ctl111_lock()) { match=session&&ctl111.phone==session;ctl111_unlock(); }return match;
}
/* Exposed only to the sibling huinfo shim. Its fd-role label is deliberately
 * ignored: the accepted HU event socket has a different port than hn.fd. */
static int ctl111_ingest(int native,int fd,const unsigned char *body,unsigned length,unsigned cseq)
{
 unsigned char sa[28];char uuid[37];unsigned n=sizeof sa,i,generation;struct plan111_ep peer,car;int kind,actual,accepted=0;
 int *err=__errno_location(),saved=*err;
 if(!ctl111.initialized||!br111.enabled||br111.cancel||!body||length>4096||!br111_opted()||!hn_lock())goto out;
 if(!ctl111_capability_ready()||hn_peer(ctl111.cap_connection,&actual,&car)) { hn_unlock();goto out; }
 if(!native&&(hn_sys(287,fd,(long)sa,(long)&n,0,0,0)||plan111_peer(sa,n,&peer)||!br111_same_address(&peer,&car))) { hn_unlock();goto out; }
 /* The actual HU INFO cache exists before main110 capture populates hn.uuid.
  * hn_uuid_file's bounded shared scratch buffer is protected by this lock. */
 if(hn.phase==4||hn.phase==6) { for(i=0;i<37;i++)uuid[i]=hn.uuid[i]; }
 else if(hn_uuid_file(uuid)) { hn_unlock();goto out; }
 generation=ctl111.cap_epoch;
 kind=control111_wire(body,length,uuid);if(kind==2&&!(ctl111.cap_bits&2))kind=0;
 hn_unlock();if(!kind||!ctl111_lock())goto out;
 {
  struct ctl111_pending *p=&ctl111.pending[kind-1];
  /* Only a KNOWN identical RTSP CSeq identifies a duplicate. The native
   * decoded dictionary has no CSeq (zero); a later identical showUI can be
   * a legitimate re-entry request and must remain deliverable. */
  if(cseq&&p->version&&ctl111.pending_hu_epoch[kind-1]==generation&&p->cseq==cseq&&p->length==length) {
   for(i=0;i<length&&p->body[i]==body[i];i++) {} if(i==length) { accepted=1;ctl111_unlock();goto out; }
  }
  for(i=0;i<length;i++)p->body[i]=body[i];p->length=length;p->cseq=cseq;p->received=hn_ms();++p->version;
  ctl111.pending_hu_epoch[kind-1]=generation;accepted=1;
  ctl111_control_event((unsigned)kind,p,uuid);
 }
 ctl111_unlock();if(accepted)br111_handoff_event("HU_control");
out:*err=saved;return accepted;
}
/* Retained as a bounded fd-verified entry point; huinfo does NOT call this
 * for commands. Essential control enters at the native event dispatcher,
 * independently of the diagnostic accumulator's try-lock and file slots. */
__attribute__((visibility("default"))) void native111_control_ingest(int fd,const unsigned char *body,unsigned length,unsigned cseq)
{ ctl111_ingest(0,fd,body,length,cseq); }
__attribute__((used,noinline)) static int ctl111_native_command(void *dict,void *stock_phone)
{
 unsigned length=0;unsigned char *body;int accepted=0,*err=__errno_location(),saved=*err;(void)stock_phone;
 /* Handle only the validated secondary commands. The trampoline suppresses
  * stock's immediate3621c send for these; the worker owns their single send
  * after the real HU grant. Every other dictionary keeps stock routing. */
 if(!dict||!ctl111.initialized||!br111.enabled||br111.cancel||!br111_opted())goto out;
 body=((unsigned char*(*)(void*,unsigned*,unsigned))0x8d0a0u)(dict,&length,0);
 if(body) { if(length<=4096)accepted=ctl111_ingest(1,-1,body,length,0);((void(*)(void*))0x1802cu)(body); }
out:*err=saved;return accepted;
}
__attribute__((used,noinline)) static void ctl111_info_send_result(int result,void *info_context)
{
 int *err=__errno_location(),saved=*err;(void)info_context;
 if(ctl111.initialized&&br111.enabled)ctl111_event(13,"NATIVE_INFO_SEND_RETURN_NOT_PHONE_ACK",0,result,ctl111.epoch);
 *err=saved;
}
/* Correlated initial SETUP request/reply from the existing bounded shim.
 * Capabilities belong to this native HU connection and its current key. */
__attribute__((visibility("default"))) void native111_hu_setup(int fd,const unsigned char *body,unsigned length,unsigned cseq,int response)
{
 int actual,bits;unsigned i;struct plan111_ep peer;void *conn;
 int *err=__errno_location(),saved=*err;
 if(!ctl111.initialized||!br111.enabled||!br111_opted()||!body||length>4096||!hn_lock())goto out;
 conn=HN_CONN;if(!conn||hn_peer(conn,&actual,&peer)||actual!=fd) { hn_unlock();goto out; }
 if(!response) {
  ++ctl111.cap_epoch;ctl111.cap_connection=conn;ctl111.cap_cseq=cseq;ctl111.cap_pending=1;ctl111.cap_bits=0;
  ctl111.cap_fd=actual;ctl111.cap_peer=peer;
 } else if(ctl111.cap_pending&&ctl111.cap_connection==conn&&ctl111.cap_cseq==cseq) {
  ctl111.cap_pending=0;bits=p111_car_tokens(body,(int)length);ctl111.cap_bits=(unsigned)bits&3;
  for(i=0;i<16;i++)ctl111.cap_key[i]=((volatile unsigned char*)SESSION_AES_KEY)[i];
  ctl111_event(5,"CORRELATED_HU_FEATURES",ctl111.cap_bits,0,ctl111.epoch);
 }
 hn_unlock();
out:*err=saved;
}
__attribute__((used,noinline)) static void ctl111_setup_features(void *dict)
{
 unsigned bits=0;int rc,*err=__errno_location(),saved=*err;
 if(hn_lock()) {
  if(ctl111_advert_ready())bits=ctl111.cap_bits;
  hn_unlock();
 }
 if(bits) { rc=sf_native_merge(dict,bits);ctl111_event(6,"PHONE_SETUP_FEATURES_MERGE",bits,rc,ctl111.epoch); }
 *err=saved;
}
/* OTA 0x61c50..0x61c64 calls completion(error, borrowed response, context).
 * Native SendCommand retains its own session until that completion returns.
 * A callback never waits for a lock held by this SCHED_OTHER worker. */
__attribute__((used,noinline)) static void ctl111_completion(int error,void *response,void *context)
{
 struct ctl111_job *job=context;int *err=__errno_location(),saved=*err;(void)response;
 if(job==&ctl111.jobs[0]||job==&ctl111.jobs[1]||job==&ctl111.keyframe_job) {
  job->result=error;ctl111_event(8+job->kind,"PHONE_CONTROL_COMPLETION",job->kind,error,job->epoch);
  __asm__ volatile("":::"memory");job->done=1;
 }
 *err=saved;
}
/* One worker iteration, also exercised directly by ARM emulation. A retained
 * session protects object lifetime; the native API checks active state and
 * serializes the send on its own queue. A failed send is not blindly retried.
 * Latest pending state can be delivered to a new Started generation while
 * the same HU lease remains live. No ciphertext/nonce is replayed. */
__attribute__((used,noinline)) static int ctl111_step(void)
{
 unsigned kind,epoch,version,length,i,generation;unsigned char body[4096];void *phone=0,*dict;int status=0,rc;
 struct ctl111_job *job;
 for(kind=0;kind<2;kind++) {
  job=&ctl111.jobs[kind];
  if(job->active) { if(!job->done)continue;__asm__ volatile("":::"memory");
   if(!job->result) { ctl111.ack_epoch[kind]=job->epoch;ctl111.ack_version[kind]=job->version; }job->active=0;
  }
  if(!ctl111_lock())return 0;
  if(!ctl111.phone||!ctl111.pending[kind].version||ctl111.pending_hu_epoch[kind]!=ctl111.cap_epoch||
    (ctl111.sent_epoch[kind]==ctl111.epoch&&ctl111.sent_version[kind]==ctl111.pending[kind].version)||
    (unsigned)(hn_ms()-ctl111.pending[kind].received)>CTL111_TTL) { ctl111_unlock();continue; }
  /* Preserve showUI-before-viewArea ordering when both states are pending. */
  if(kind&&ctl111.pending[0].version&&ctl111.pending_hu_epoch[0]==ctl111.cap_epoch&&
     (unsigned)(hn_ms()-ctl111.pending[0].received)<=CTL111_TTL&&
     (ctl111.ack_epoch[0]!=ctl111.epoch||ctl111.ack_version[0]!=ctl111.pending[0].version)) { ctl111_unlock();continue; }
  phone=ctl111.phone;hn_retain(phone);epoch=ctl111.epoch;generation=ctl111.pending_hu_epoch[kind];version=ctl111.pending[kind].version;length=ctl111.pending[kind].length;
  for(i=0;i<length;i++)body[i]=ctl111.pending[kind].body[i];ctl111_unlock();
  if(!hn_lock()) { hn_release(phone);return 0; }
  rc=generation==ctl111.cap_epoch&&br111.enabled&&!br111.cancel&&br111_opted()&&ctl111_ready()&&(hn.phase==4||hn.phase==6)&&hn.connection&&hn_same_peer()&&br111_key_current()&&
     (!br111.session||br111.session==phone);
  hn_unlock();
  /* These are the actual prerequisites checked by673e0/617bc. Waiting for
   * them does not consume pending state or generate a premature command. */
  if(!rc||!((volatile unsigned char*)phone)[0x3ce]||!hn_word(phone,0x3d4)||!hn_word(phone,0x3dc)) { hn_release(phone);continue; }
  dict=((void*(*)(const void*,unsigned,int*))0x8e414u)(body,length,&status);
  if(!dict||status) { hn_release(dict);hn_release(phone);return -1; }
  if(!ctl111_lock()) { hn_release(dict);hn_release(phone);return 0; }
  if(ctl111.phone!=phone||ctl111.epoch!=epoch||ctl111.cap_epoch!=generation) { ctl111_unlock();hn_release(dict);hn_release(phone);continue; }
  ctl111.sent_epoch[kind]=epoch;ctl111.sent_version[kind]=version;ctl111_unlock();
  job->epoch=epoch;job->version=version;job->kind=kind+1;job->session=phone;job->result=0;job->done=0;job->active=1;
  rc=((int(*)(void*,void*,void*,void*))0x673e0u)(phone,dict,ctl111_completion,job);
  ctl111_event(4,"NATIVE_PHONE_SEND_RETURN",kind+1,rc,epoch);
  if(rc) { job->result=rc;__asm__ volatile("":::"memory");job->done=1; }
  hn_release(dict);hn_release(phone);return rc? -1:1;
 }
 return 0;
}
static void ctl111_request_keyframe(void *session)
{
 if(session) { ctl111.keyframe_requested=session;__asm__ volatile("":::"memory"); }
}
/* Native dispatch_sync runs only from this SCHED_OTHER worker, after the
 * current showUI/viewArea completions and successful111 port publication. */
__attribute__((used,noinline)) static int ctl111_keyframe_step(void)
{
 static const unsigned char pattern[]={98,112,108,105,115,116,48,48,210,1,2,3,4,84,116,121,112,101,86,112,97,114,97,109,115,93,102,111,114,99,101,75,101,121,70,114,97,109,101,209,5,6,84,117,117,105,100,95,16,36,48,48,48,48,48,48,48,48,45,48,48,48,48,45,48,48,48,48,45,48,48,48,48,45,48,48,48,48,48,48,48,48,48,48,48,48,8,13,18,25,39,42,47,0,0,0,0,0,0,1,1,0,0,0,0,0,0,0,7,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,86};
 unsigned char body[sizeof pattern];void *phone,*dict;unsigned epoch,i,ui_version,fresh_ui,generation;int rc,status=0;
 if(!ctl111_lock())return 0;
 if(ctl111.keyframe_job.active) {
  if(!ctl111.keyframe_job.done) { ctl111_unlock();return 0; }
  __asm__ volatile("":::"memory");ctl111.keyframe_job.active=0;
 }
 phone=ctl111.phone;epoch=ctl111.epoch;generation=ctl111.cap_epoch;
 ui_version=ctl111.pending[0].version;
 fresh_ui=ui_version&&ctl111.pending_hu_epoch[0]==ctl111.cap_epoch&&(unsigned)(hn_ms()-ctl111.pending[0].received)<=CTL111_TTL;
 if(!phone||ctl111.keyframe_requested!=phone||
    (ctl111.keyframe_sent&&ctl111.keyframe_ui_epoch==epoch&&(!fresh_ui||ctl111.keyframe_ui_version==ui_version))) { ctl111_unlock();return 0; }
 /* Expired or foreign-HU controls can no longer be sent, so they cannot
  * block recovery. Fresh controls must finish through the real native ACK. */
 for(i=0;i<2;i++)if(ctl111.pending[i].version&&ctl111.pending_hu_epoch[i]==ctl111.cap_epoch&&
    (unsigned)(hn_ms()-ctl111.pending[i].received)<=CTL111_TTL&&
    (ctl111.ack_epoch[i]!=epoch||ctl111.ack_version[i]!=ctl111.pending[i].version)) { ctl111_unlock();return 0; }
 hn_retain(phone);ctl111_unlock();
 if(!hn_lock()) { hn_release(phone);return 0; }
 rc=br111.enabled&&!br111.cancel&&br111_opted()&&ctl111_ready()&&hn.phase==6&&br111.session==phone&&hn_same_peer()&&br111_key_current();
 if(rc) { for(i=0;i<sizeof pattern;i++)body[i]=pattern[i];for(i=0;i<36;i++)body[50+i]=(unsigned char)hn.uuid[i]; }
 hn_unlock();
 if(!rc||!((volatile unsigned char*)phone)[0x3ce]||!hn_word(phone,0x3d4)||!hn_word(phone,0x3dc)) { hn_release(phone);return 0; }
 dict=((void*(*)(const void*,unsigned,int*))0x8e414u)(body,sizeof body,&status);
 if(!dict||status) { hn_release(dict);hn_release(phone);return -1; }
 if(!ctl111_lock()) { hn_release(dict);hn_release(phone);return 0; }
 if(ctl111.phone!=phone||ctl111.epoch!=epoch||ctl111.cap_epoch!=generation||ctl111.keyframe_requested!=phone||ctl111.pending[0].version!=ui_version) { ctl111_unlock();hn_release(dict);hn_release(phone);return 0; }
 ctl111.keyframe_sent=1;ctl111.keyframe_ui_epoch=epoch;ctl111.keyframe_ui_version=ui_version;
 ctl111.keyframe_job.epoch=epoch;ctl111.keyframe_job.version=ui_version;ctl111.keyframe_job.kind=3;ctl111.keyframe_job.session=phone;ctl111.keyframe_job.active=1;ctl111.keyframe_job.done=0;ctl111_unlock();
 rc=((int(*)(void*,void*,void*,void*))0x673e0u)(phone,dict,ctl111_completion,&ctl111.keyframe_job);
 ctl111_event(12,"KEYFRAME_NATIVE_SEND_RETURN",3,rc,epoch);
 br111_handoff_event("keyframe_send");
 if(rc) { ctl111.keyframe_job.result=rc;ctl111.keyframe_job.done=1; }
 hn_release(dict);hn_release(phone);return rc?-1:1;
}
static void *ctl111_worker(void *unused)
{
 unsigned delay[2]={0,100000000u};void *old=0;(void)unused;
 io111_drop_realtime();
 if(hn_sys(157,0,0,0,0,0,0)!=0) { ctl111_event(0,"CONTROL_WORKER_PRIORITY_FAILED",0,-1,0);return 0; }
 ctl111.enabled=1;ctl111_event(0,"CONTROL_WORKER_READY",0,0,0);
 while(br111.enabled&&!br111.cancel&&br111_opted()) { br111_deferred_step();ctl111_step();ctl111_keyframe_step();hn_sys(162,(long)delay,0,0,0,0,0); }
 ctl111.enabled=0;
 if(ctl111_lock()) { old=ctl111.phone;ctl111.phone=0;++ctl111.epoch;ctl111_unlock(); }hn_release(old);return 0;
}
static struct {
 int(*init)(void*);int(*destroy)(void*);int(*stack)(void*,unsigned);int(*detach)(void*,int);
 int(*inherit)(void*,int);int(*policy)(void*,int);int(*param)(void*,const void*);int(*create)(void*,const void*,void*(*)(void*),void*);
} ctl111_api;
/* Constructors run before the vendor's app fork. Resolve functions here,
 * but create no thread until the actual HU grant callback in the child. */
__attribute__((used,noinline)) static void ctl111_init(void)
{
 if(!br111.enabled||!br111_opted()||exists(CTL111_LOG))return;
 if(*(volatile unsigned*)0x673e0u!=0xe92d407fu||*(volatile unsigned*)0x617bcu!=0xe5903000u)return;
 ctl111_api.init=dlsym((void*)0,"pthread_attr_init");ctl111_api.destroy=dlsym((void*)0,"pthread_attr_destroy");
 ctl111_api.stack=dlsym((void*)0,"pthread_attr_setstacksize");ctl111_api.detach=dlsym((void*)0,"pthread_attr_setdetachstate");
 ctl111_api.inherit=dlsym((void*)0,"pthread_attr_setinheritsched");ctl111_api.policy=dlsym((void*)0,"pthread_attr_setschedpolicy");ctl111_api.param=dlsym((void*)0,"pthread_attr_setschedparam");ctl111_api.create=dlsym((void*)0,"pthread_create");
 if(!ctl111_api.init||!ctl111_api.destroy||!ctl111_api.stack||!ctl111_api.detach||!ctl111_api.inherit||!ctl111_api.policy||!ctl111_api.param||!ctl111_api.create) { ctl111_event(0,"CONTROL_PTHREAD_API_MISSING",0,-1,0);return; }
 ctl111.initialized=1;
}
__attribute__((used,noinline)) static int ctl111_start_worker(void)
{
 union { unsigned long align[32];unsigned char bytes[128]; } attr;
 unsigned long thread;int rc,priority=0;unsigned stage=1,i,pid=(unsigned)hn_sys(20,0,0,0,0,0,0);
 if(!ctl111.initialized||!br111.enabled||!br111_opted())return 0;
 if(ctl111.thread_created)return ctl111.worker_pid==pid;
 ctl111.worker_pid=pid;
 for(i=0;i<128;i++)attr.bytes[i]=0;
 rc=ctl111_api.init(&attr);
 if(rc) { ctl111_event(0,"CONTROL_WORKER_CREATE_FAILED",stage,rc,0);return 0; }
 stage=2;rc=ctl111_api.stack(&attr,131072u);
 if(!rc) { stage=3;rc=ctl111_api.detach(&attr,1); }
 if(!rc) { stage=4;rc=ctl111_api.inherit(&attr,1); }
 if(!rc) { stage=5;rc=ctl111_api.policy(&attr,0); }
 /* uClibc can otherwise combine SCHED_OTHER with the parent's FIFO50
  * priority at pthread_create, returning EINVAL despite attr priority0.
  * Mark both policy AND priority explicit; never demote the calling thread. */
 if(!rc) { stage=6;rc=ctl111_api.param(&attr,&priority); }
 if(!rc) { stage=7;rc=ctl111_api.create(&thread,&attr,ctl111_worker,0); }
 ctl111_api.destroy(&attr);
 if(rc)ctl111_event(0,"CONTROL_WORKER_CREATE_FAILED",stage,rc,0);else ctl111.thread_created=1;
 return !rc;
}
__attribute__((naked,used)) static void ctl111_command_trampoline(void)
{
 __asm__ volatile("push {r0-r3,r12,lr}\n mrs r12,cpsr\n push {r12,lr}\n mov r1,r0\n mov r0,r8\n bl ctl111_native_command\n cmp r0,#0\n bne 3f\n pop {r12,lr}\n msr cpsr_f,r12\n pop {r0-r3,r12,lr}\n ldreq pc,1f\n ldr pc,2f\n 3: pop {r12,lr}\n msr cpsr_f,r12\n pop {r0-r3,r12,lr}\n ldr pc,1f\n 1: .word 0x363d0\n 2: .word 0x3621c\n");
}
__attribute__((naked,used)) static void ctl111_phone_control_trampoline(void)
{
 /* At3788c r0=session, r1=command, r3=params. Preserve all arguments,
  * flags and the displaced eight-register push before native37890. */
 /* Keep the caller's arguments/LR in a separate aligned24-byte frame.
  * Native37890 uses r0-r3 and its own displaced32-byte frame, and reads no
  * caller stack argument. Its original POP returns to2, then the policy
  * receives the actual native result. All callee-saved registers survive. */
 __asm__ volatile("push {r0-r3,r12,lr}\n mrs r12,cpsr\n push {r12,lr}\n mov r2,r3\n bl ctl111_phone_control_seen\n pop {r12,lr}\n msr cpsr_f,r12\n pop {r0-r3,r12,lr}\n push {r0-r3,r12,lr}\n adr lr,2f\n push {r4-r10,lr}\n ldr pc,1f\n 1: .word 0x37890\n 2: ldr r1,[sp]\n ldr r2,[sp,#4]\n bl ctl111_phone_control_result\n add sp,sp,#20\n pop {pc}\n");
}
__attribute__((naked,used)) static void ctl111_info_result_trampoline(void)
{
 __asm__ volatile("push {r0-r3,r12,lr}\n mov r1,r5\n bl ctl111_info_send_result\n pop {r0-r3,r12,lr}\n cmp r9,#0\n ldr pc,1f\n 1: .word 0x5c598\n");
}
__attribute__((naked,used)) static void ctl111_started_trampoline(void)
{
 __asm__ volatile("push {r0-r3,r12,lr}\n mrs r12,cpsr\n push {r12,lr}\n bl ctl111_phone_started\n pop {r12,lr}\n msr cpsr_f,r12\n pop {r0-r3,r12,lr}\n push {r4-r7,lr}\n ldr pc,1f\n 1: .word 0x38148\n");
}
__attribute__((naked,used)) static void ctl111_features_trampoline(void)
{
 /* The displaced instruction is BL 59e04. Preserve its original return
  * address so the stock LDR at5ed98 executes AFTER the original sender. */
 __asm__ volatile("push {r0-r3,r12,lr}\n mrs r12,cpsr\n push {r12,lr}\n mov r0,r2\n bl ctl111_setup_features\n pop {r12,lr}\n msr cpsr_f,r12\n pop {r0-r3,r12,lr}\n ldr lr,1f\n ldr pc,2f\n 1: .word 0x5ed98\n 2: .word 0x59e04\n");
}
#endif
