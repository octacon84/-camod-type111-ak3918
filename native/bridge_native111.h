/* SPDX-License-Identifier: GPL-3.0-or-later */
/* Experimental live bridge for the pinned OTA, independently default OFF.
 * It consumes the in-memory native HU grant, never car111.port/cid files.
 * No end-to-end functionality is implied by compilation or local tests. */
#ifndef BRIDGE_NATIVE111_H
#define BRIDGE_NATIVE111_H
#define BR_ON "/usr/data/diag/bridge111.native.on"
#define BR_OFF "/usr/data/diag/bridge111.native.off"
#define BR_LOG "/usr/data/diag/bridge111.native.events"
enum { BR111_HOOK_COUNT=10 };
static int ctl111_ready(void);
static int ctl111_advert_ready(void);
static int ctl111_capability_ready(void);
static unsigned ctl111_hu_generation(void);
static int ctl111_tracks_phone(void *session);
static void ctl111_after_fork_child(void);
static int ctl111_start_worker(void);
static void ctl111_request_keyframe(void *);
static void ctl111_phone_closed(void *);
static void ctl111_partial_teardown(unsigned);
static void ctl111_live_idle_retained(void);
static void ctl111_started_trampoline(void);
static void ctl111_features_trampoline(void);
static void ctl111_command_trampoline(void);
static void ctl111_info_result_trampoline(void);
static void ctl111_phone_control_trampoline(void);
#define BR_PHONE (*(void *volatile *)0x13ae0cu)
static struct {
    volatile unsigned enabled,cancel;
    void *session;
    int child;
    unsigned frames;
    uint64_t phone_cid;
    unsigned char phone_key[32],car_key[16],car_iv[16];
    struct plan111_ep phone_peer;
} br111;
/* Only the pre-grant path needs a handoff. One anonymous shared page lets the
 * child bind a real phone listener before main110 obtains the actual HU lease.
 * It contains no guessed target/keys. State0 waits,1 transfers the validated
 * target,2 confirms actual HU connection/service start,3 is terminal failure.
 * ARM926 is uniprocessor; SWP publishes preceding stores across scheduling. */
struct br111_handoff {
    volatile unsigned state;unsigned generation;struct plan111_ep peer;unsigned port;
    unsigned char key[16],iv[16];
    volatile unsigned listener_port,frames,last_video_ms,configs,idrs,reports,error,stats_forwarded;
};
static struct br111_handoff *br111_handoff;
static void *br111_handoff_connection;
static void br111_end_locked(void);
static void br111_publish_state(volatile unsigned *p,unsigned value)
{ unsigned old;__asm__ volatile("swp %0,%2,[%1]":"=&r"(old):"r"(p),"r"(value):"memory"); }
/* Sibling huinfo may initialize after us. Permit its stock caller anchor
 * only through this exact installed, owned post-INFO trampoline. */
static unsigned br111_stub_base,br111_info_branch;
__attribute__((visibility("default"))) int native111_info_result_hook_matches(void)
{
    unsigned *stub;
    if(!br111.enabled||!br111_stub_base||!br111_info_branch)return 0;
    stub=(unsigned*)(usize)(br111_stub_base+7u*16u);
    return *(volatile unsigned*)0x5c594u==br111_info_branch&&stub[0]==0xe51ff004u&&
        stub[1]==(unsigned)(usize)ctl111_info_result_trampoline;
}
static unsigned br111_last_size;
static int br111_last_result;
static unsigned br111_unclaimed_finalizations,br111_foreign_seen;
static unsigned br111_setup_seen;
/* Child-only transport metadata: no packet bytes or keys. */
static unsigned br111_phone_connected,br111_rx_bytes,br111_header_used,br111_stop_reason;
static long br111_io_result;
static unsigned br111_packet_word,br111_geometry[6],br111_reports,br111_first_header_used;
static unsigned char br111_first_header[128];
static unsigned br111_write_deadline;
static void br111_header_metadata(const unsigned char *h)
{
    static const unsigned off[6]={16,20,32,36,40,44};unsigned i,j;
    br111_packet_word=0;for(j=0;j<4;j++)br111_packet_word|=(unsigned)h[4+j]<<(j*8);
    for(i=0;i<6;i++) { br111_geometry[i]=0;for(j=0;j<4;j++)br111_geometry[i]|=(unsigned)h[off[i]+j]<<(j*8); }
}
static void *br111_finalized_session;
static int br111_opted(void) { return exists(BR_ON)&&!exists(BR_OFF)&&!exists(OFFPATH); }
static void br111_wipe(void *p,unsigned n) { volatile unsigned char *v=p;while(n--)*v++=0; }
static int br111_key_current(void)
{
    unsigned i,any=0;
    for(i=0;i<16;i++) { any|=hn.grant_key[i];if(hn.grant_key[i]!=((volatile unsigned char*)SESSION_AES_KEY)[i])return 0; }
    return any!=0;
}
/* Separate bounded journal: eight records, never keys or unbounded app logs. */
static void br111_event(unsigned slot,const char *name)
{
#ifdef TYPE111_QUIET
    return;
#endif
    char b[512],*p=b;unsigned i;int fd;
    if(slot>=8)return;
    p=hn_text(p,"t=");p=hn_uint(p,hn_ms());p=hn_text(p," event=");p=hn_text(p,name);
    p=hn_text(p," pid=");p=hn_uint(p,(unsigned)hn_sys(20,0,0,0,0,0,0));
    p=hn_text(p," phase=");p=hn_uint(p,(unsigned)hn_phase());p=hn_text(p," cancel=");p=hn_uint(p,br111.cancel);
    p=hn_text(p," child=");p=hn_uint(p,(unsigned)br111.child);p=hn_text(p," frames=");p=hn_uint(p,br111.frames);
    p=hn_text(p," phone_cid_hi=");p=hn_hex(p,(unsigned)(br111.phone_cid>>32));p=hn_text(p," phone_cid_lo=");p=hn_hex(p,(unsigned)br111.phone_cid);
    p=hn_text(p," body_bytes=");p=hn_uint(p,br111_last_size);p=hn_text(p," result=");p=hn_hex(p,(unsigned)br111_last_result);
    p=hn_text(p," unclaimed_fin=");p=hn_uint(p,br111_unclaimed_finalizations);p=hn_text(p," finalized_session=");p=hn_hex(p,(unsigned)(usize)br111_finalized_session);
    p=hn_text(p," connected=");p=hn_uint(p,br111_phone_connected);
    p=hn_text(p," rx_bytes=");p=hn_uint(p,br111_rx_bytes);
    p=hn_text(p," header_used=");p=hn_uint(p,br111_header_used);
    p=hn_text(p," stop_reason=");p=hn_uint(p,br111_stop_reason);
    p=hn_text(p," io_result=");p=hn_hex(p,(unsigned)br111_io_result);
    p=hn_text(p," pkt=");p=hn_hex(p,br111_packet_word);
    p=hn_text(p," geo=");for(i=0;i<6;i++) { if(i)p=hn_text(p,",");p=hn_hex(p,br111_geometry[i]); }
    p=hn_text(p," reports=");p=hn_uint(p,br111_reports);
    for(i=(unsigned)(p-b);i<511;i++)b[i]=' ';b[511]='\n';
    fd=(int)hn_sys(5,(long)BR_LOG,0x41,0600,0,0,0);
    if(fd>=0) { if(hn_sys(19,fd,(long)(slot*512u),0,0,0,0)==(long)(slot*512u))hn_sys(4,fd,(long)b,512,0,0,0);hn_sys(6,fd,0,0,0,0,0); }
}
/* Compact stream journal replaces only slot6; at most one write at each
 * power-of-two progress threshold. It does not dump NAL data or keys. */
/* One bounded metadata snapshot replaces first-phone-header slot4 only
 * after a nonempty codec configuration was fully written. No video or keys. */
static unsigned br111_codec_logged;
static void br111_codec_event(const struct relay111_car *car)
{
#ifdef TYPE111_QUIET
    return;
#endif
    static const char hex[]="0123456789abcdef";char b[512],*p=b;unsigned i,n;int fd;
    if(br111_codec_logged||!car->config_size)return;
    p=hn_text(p,"event=CODEC_CONFIG_WRITTEN len=");p=hn_uint(p,car->config_size);
    p=hn_text(p," word=");p=hn_hex(p,car->config_word);p=hn_text(p," hu_geo=");
    for(i=0;i<6;i++) { if(i)*p++=',';p=hn_hex(p,car->config_geometry[i]); }
    n=car->config_size<64?car->config_size:64;
    p=hn_text(p," prefix_bytes=");p=hn_uint(p,n);p=hn_text(p," prefix=");
    for(i=0;i<n;i++) { *p++=hex[car->config_prefix[i]>>4];*p++=hex[car->config_prefix[i]&15]; }
    for(i=(unsigned)(p-b);i<511;i++)b[i]=' ';b[511]='\n';
    fd=(int)hn_sys(5,(long)BR_LOG,0x41,0600,0,0,0);
    if(fd>=0) { if(hn_sys(19,fd,4*512u,0,0,0,0)==4*512u&&hn_sys(4,fd,(long)b,512,0,0,0)==512)br111_codec_logged=1;hn_sys(6,fd,0,0,0,0,0); }
}
static void br111_stream_event(const struct service111 *svc)
{
#ifdef TYPE111_QUIET
    return;
#endif
    char b[512],*p=b;unsigned i;int fd;
    br111_codec_event(&svc->car);
    p=hn_text(p,"t=");p=hn_uint(p,hn_ms());p=hn_text(p,svc->frames?" event=AUTHENTICATED_VIDEO_FORWARDED pid=":" event=VIDEO_NOT_FORWARDED pid=");p=hn_uint(p,(unsigned)hn_sys(20,0,0,0,0,0,0));
    p=hn_text(p," frames=");p=hn_uint(p,(unsigned)svc->frames);
    p=hn_text(p," authenticated=");p=hn_uint(p,svc->car.authenticated);
    p=hn_text(p," dropped=");p=hn_uint(p,svc->car.dropped);
    p=hn_text(p," config=");p=hn_uint(p,svc->car.have_config);
    p=hn_text(p," cfg_cached=");p=hn_uint(p,svc->car.cached_config_size);
    p=hn_text(p," cfg_replays=");p=hn_uint(p,svc->car.config_replays);
    p=hn_text(p," cfg_records=");p=hn_uint(p,svc->car.config_records);
    p=hn_text(p," idr_frames=");p=hn_uint(p,svc->car.idr_frames);
    p=hn_text(p," stats_fwd=");p=hn_uint(p,svc->car.forwarded_stats);
    p=hn_text(p," idr=");p=hn_uint(p,svc->car.have_idr);
    p=hn_text(p," rx_bytes=");p=hn_uint(p,br111_rx_bytes);
    p=hn_text(p," reports=");p=hn_uint(p,svc->phone.relay.discarded_controls);
    p=hn_text(p," empty_cfg=");p=hn_uint(p,svc->phone.relay.empty_configs);
    p=hn_text(p," hu_cipher_mode=");p=hn_uint(p,*(volatile unsigned*)0x13a7e4u);
    p=hn_text(p," io_result=");p=hn_hex(p,(unsigned)br111_io_result);
    for(i=(unsigned)(p-b);i<511;i++)b[i]=' ';b[511]='\n';
    fd=(int)hn_sys(5,(long)BR_LOG,0x41,0600,0,0,0);
    if(fd>=0) { if(hn_sys(19,fd,6*512u,0,0,0,0)==6*512u)hn_sys(4,fd,(long)b,512,0,0,0);hn_sys(6,fd,0,0,0,0,0); }
}
/* Existing control-journal slot8 was unused. Snapshot shared metadata under
 * the parent's lock, never dereference a concurrently unmapped handoff. */
static void br111_handoff_event_locked(const char *reason)
{
#ifdef TYPE111_QUIET
    return;
#endif
    struct br111_handoff *s=br111_handoff;char b[512],*p=b;unsigned i;int fd;if(!s)return;
    p=hn_text(p,"t=");p=hn_uint(p,hn_ms());p=hn_text(p," event=LIVE111_STATE reason=");p=hn_text(p,reason);
    p=hn_text(p," state=");p=hn_uint(p,s->state);p=hn_text(p," port=");p=hn_uint(p,s->listener_port);
    p=hn_text(p," frames=");p=hn_uint(p,s->frames);p=hn_text(p," last_video_ms=");p=hn_uint(p,s->last_video_ms);
    p=hn_text(p," cfg_records=");p=hn_uint(p,s->configs);p=hn_text(p," idr_frames=");p=hn_uint(p,s->idrs);
    p=hn_text(p," reports=");p=hn_uint(p,s->reports);p=hn_text(p," stats_fwd=");p=hn_uint(p,s->stats_forwarded);
    p=hn_text(p," error=");p=hn_hex(p,s->error);
    for(i=(unsigned)(p-b);i<511;i++)b[i]=' ';b[511]='\n';
    fd=(int)hn_sys(5,(long)"/usr/data/diag/control111.native.events",0x41,0600,0,0,0);
    if(fd>=0) { if(hn_sys(19,fd,8*512u,0,0,0,0)==8*512u)hn_sys(4,fd,(long)b,512,0,0,0);hn_sys(6,fd,0,0,0,0,0); }
}
static void br111_handoff_event(const char *reason)
{ if(br111_handoff&&hn_lock()) { br111_handoff_event_locked(reason);hn_unlock(); } }
/* Caller owns hn's lock; only the real completed HU request supplies these
 * bytes. The generation and connection must still be the original capability. */
static int br111_handoff_prepare(void)
{
    char kl[48],ivl[48];struct br111_handoff *p=br111_handoff;unsigned i;
    if(!p||p->state!=0||p->generation!=ctl111_hu_generation()||
       br111_handoff_connection!=hn.connection||!ctl111_capability_ready()||
       !hn_same_peer()||!br111_key_current()||!hn.port||
       plan111_labels(hn.cid,kl,sizeof kl,ivl,sizeof ivl))return 0;
    p->peer=hn.peer;p->port=hn.port;
    ((derive_fn)FW_DERIVE)(hn.grant_key,16,kl,slen(kl),ivl,slen(ivl),p->key,p->iv);
    if(!ctl111_capability_ready()||!hn_same_peer()||!br111_key_current()) {
        for(i=0;i<16;i++)p->key[i]=p->iv[i]=0;return 0;
    }
    br111_publish_state(&p->state,1);br111_event(2,"HU_TARGET_HANDED_TO_WAITING_PHONE");return 1;
}
/* The ordinary-priority parent worker observes actual child startup. Until
 * state2 no keyframe is requested and the lease is not marked media-active. */
__attribute__((used,noinline)) static void br111_deferred_step(void)
{
    struct br111_handoff *p;if(!br111_handoff||!hn_lock())return;p=br111_handoff;
    if(p&&br111.session&&!br111.cancel) {
        if(p->state==3||p->generation!=ctl111_hu_generation()||!ctl111_capability_ready()) {
            br111.cancel=1;br111_event(5,"DEFERRED_RECEIVER_FAILED_OR_STALE");br111_end_locked();
        } else if(p->state==2&&hn.phase==4&&hn_same_peer()&&br111_key_current()) {
            hn_phase_set(6);br111_event(2,"DEFERRED_MEDIA_SERVICE_READY");
        }
    }
    hn_unlock();
}
/* SDK634c0 counts allocated native100/102/110 streams, not frames. Count
 * our owned111 transport too: a real listening port waiting for ignition is
 * not an idle/abandoned phone session. No HU target/key or authenticated video
 * is invented. After a grant the existing8s first-media watchdog still runs.
 * Explicit whole-session teardown, closed child and stale HU remain terminal. */
__attribute__((used,noinline)) static unsigned br111_native_idle(void *session,unsigned stock_idle)
{
    int *error=__errno_location(),saved=*error,status=0;long child_state;
    unsigned answer=stock_idle,retained=0;struct br111_handoff *p;
    if(stock_idle&&session&&br111.enabled&&!br111.cancel&&br111_opted()&&hn_lock()) {
        p=br111_handoff;
        /* The native modes global may still be null before ignition. The
         * exact SDK session that allocated this receiver owns it already.
         * Idle accounting also does not wait for the control pthread to run. */
        if(session==br111.session&&(!BR_PHONE||BR_PHONE==session)&&br111.child>0&&ctl111_capability_ready()) {
            /* Reap only our own child, once; never retain a dead receiver or
             * leave a reaped PID available for a later kill on PID reuse. */
            child_state=hn_sys(114,br111.child,(long)&status,1,0,0,0);
            if(child_state==br111.child||child_state==-10) /* ECHILD: no owned PID remains. */ {
                br111.child=0;br111.cancel=1;br111_end_locked();
            } else if(child_state==0) {
                if(p) {
                    if(p->state<3&&!p->error&&p->listener_port&&p->generation==ctl111_hu_generation()) {
                        if(p->state==0&&hn.phase<4)retained=1;
                        else if((p->state==1||p->state==2)&&(hn.phase==4||hn.phase==6)&&
                                hn_same_peer()&&br111_key_current())retained=1;
                    }
                } else if(hn.phase==6&&hn_same_peer()&&br111_key_current()) {
                    /* Main110-first setup publishes the checked child port
                     * synchronously. Its live PID is the private stream owner. */
                    retained=1;
                }
            }
            if(retained)answer=0;
        }
        hn_unlock();
    }
    if(retained)ctl111_live_idle_retained();
    *error=saved;return answer;
}
__attribute__((naked,used)) static void br111_idle_trampoline(void)
{
    __asm__ volatile("push {r0-r3,r12,lr}\n mrs r12,cpsr\n push {r12,lr}\n mov r1,r5\n bl br111_native_idle\n mov r5,r0\n pop {r12,lr}\n msr cpsr_f,r12\n pop {r0-r3,r12,lr}\n and r2,r5,#255\n ldr pc,1f\n 1: .word 0x634fc\n");
}
/* Called with hn's try-lock. It transfers no ownership to a file or caller. */
static int br111_granted(void)
{
    /* Pinned stock0x3005c selects a different KDF/cipher for nonzero.
     * This bridge implements only the AES branch; never advertise a lease
     * that would be sent using the wrong cipher. No session key is logged. */
    if(*(volatile unsigned*)0x13a7e4u) { br111_event(1,"HU_CIPHER_UNSUPPORTED");return 0; }
    if(!br111.enabled||br111.cancel||!br111_opted()||!br111_key_current())return 0;
    if(!ctl111_start_worker())return 0;
    if(br111_handoff&&!br111_handoff_prepare()) {
        br111.cancel=1;br111_event(5,"DEFERRED_HU_HANDOFF_REJECTED");br111_end_locked();return 0;
    }
    br111_event(1,"LIVE_HU_LEASE_READY");return 1;
}
static void br111_end_locked(void)
{
    void *connection=hn.connection;
    if(br111.child>0) { hn_sys(37,br111.child,9,0,0,0,0);hn_sys(114,br111.child,0,1,0,0,0);br111.child=0; }
    if(br111_handoff) {
        br111_publish_state(&br111_handoff->state,3);br111_wipe((char*)br111_handoff+4,4092);
        hn_sys(91,(long)br111_handoff,4096,0,0,0,0);br111_handoff=0;br111_handoff_connection=0;
    }
    hn.connection=0;hn.message=0;hn.port=0;hn_phase_set(7);
    br111.session=0;hn_release(connection);
    br111_wipe(br111.phone_key,32);br111_wipe(br111.car_key,16);br111_wipe(br111.car_iv,16);br111_wipe(hn.grant_key,16);
}
__attribute__((used,noinline)) static void br111_clear(void *session)
{
    int *error=__errno_location(),saved=*error;
    ctl111_phone_closed(session);
    if(!br111.enabled||!session) { *error=saved;return; }
    /* The native finalized delegate receives the exact session in r0. A
     * closure before anyone claimed the HU lease is not its owner closing.
     * Allow one unclaimed reconnect; a second failure falls back to stock
     * displays rather than making CarPlay retry indefinitely. */
    if(br111.session&&session==br111.session) {
        br111.cancel=1;__asm__ volatile("":::"memory");
        if(hn_lock()) { br111_finalized_session=session;br111_handoff_event_locked("owner_end");br111_end_locked();br111_event(5,"OWNER_PHONE_SESSION_CLEARED");hn_unlock(); }
    } else if(hn_lock()) {
        br111_finalized_session=session;
        if(br111.session) {
            if(!br111_foreign_seen) { br111_foreign_seen=1;br111_event(5,"FOREIGN_PHONE_FINALIZED_IGNORED"); }
        } else if(hn.phase==4&&hn.connection) {
            ++br111_unclaimed_finalizations;
            if(!hn_same_peer()||!br111_key_current()) {
                br111.cancel=1;br111_event(5,"UNCLAIMED_HU_LEASE_STALE");br111_end_locked();
            } else if(br111_unclaimed_finalizations>=2) {
                br111.cancel=1;br111_event(4,"UNCLAIMED_RETRY_BUDGET_EXHAUSTED");br111_end_locked();
            } else br111_event(5,"UNCLAIMED_PHONE_FINALIZED_LEASE_KEPT");
        }
        hn_unlock();
    }
    *error=saved;
}
/* Native67420 always dispatches PlatformControl(tearDownStreams,request)
 * at67504, before its own stream classifier. Platform handles that command
 * internally, so the app delegate cannot observe it. Hook67420 directly.
 * Mirror the native missing/empty-array
 * whole-session meaning, while managing the private111 outside stock's
 *110/audio objects. No CF request is changed and no native response forged. */
__attribute__((used,noinline)) static void br111_phone_teardown(void *session,void *request)
{
    static const unsigned char streams[] __attribute__((aligned(4)))={0x56,7,1,0,255,255,255,127,'s','t','r','e','a','m','s',0};
    static const unsigned char type[] __attribute__((aligned(4)))={0x56,7,1,0,255,255,255,127,'t','y','p','e',0};
    int *error=__errno_location(),saved=*error,status=0;unsigned count,i,first=0;void *array,*entry;uint64_t value;
    const char *reason="PHONE_FULL_TEARDOWN_111_CLOSING";
    if(!br111.enabled||!session||(session!=br111.session&&!ctl111_tracks_phone(session)))goto out;
    if(!request)goto close;
    array=((void*(*)(void*,const void*,unsigned,int*))0x945c8u)(request,streams,((unsigned(*)(void))0x82ca8u)(),&status);
    if(!array)goto close;
    count=((unsigned(*)(void*))0x82e58u)(array);if(!count)goto close;
    reason="PHONE_TEARDOWN_INVALID_111_CLOSING";if(count>32)goto close;
    for(i=0;i<count;i++) {
        status=0;entry=((void*(*)(void*,unsigned,unsigned,int*))0x9347cu)(array,i,((unsigned(*)(void))0x83564u)(),&status);
        if(!entry||status)goto close;
        value=((uint64_t(*)(void*,const void*,int*))0x943ccu)(entry,type,&status);
        if(status||value>0x7fffffffu)goto close;
        if(!i)first=(unsigned)value;
        if(value==111) { reason="PHONE_111_TEARDOWN_CLOSING";goto close; }
    }
    if(br111.cancel||!br111_opted()) { reason="PHONE_TEARDOWN_BRAKED_111_CLOSING";goto close; }
    ctl111_partial_teardown(first);goto out;
close:
    if(session==br111.session) { br111_event(1,reason);br111_clear(session); }
    else ctl111_phone_closed(session); /* Early Started may precede any111 owner. */
out:*error=saved;
}
/* The whole-session API supplies the original request in r1. Its own
 * classifier still performs every requested stock cleanup after this hook. */
__attribute__((used,noinline)) static void br111_teardown(void *session,void *request)
{ br111_phone_teardown(session,request); }
__attribute__((used,noinline)) static int br111_display_ready(void)
{
    int *error=__errno_location(),saved=*error,ready=0;
    if(br111.enabled&&!br111.cancel&&br111_opted()&&hn_lock()) {
        ready=ctl111_advert_ready();
        if(hn.phase==6&&BR_PHONE&&BR_PHONE!=br111.session)ready=0;
        hn_unlock();
    }
    *error=saved;return ready;
}
/* Stock3b390 removes every secondary display from the SHARED cached array.
 * A pre-grant INFO would then poison later INFO even after the lease exists.
 * Copy only the stock primary entry into an owned temporary array instead.
 * No UUID/geometry/capability is invented or changed. The caller receives
 * one owned reference, just like the native CopyProperty getter contract.
 * This is only a display-list view; it cannot allocate or promise a111 port. */
__attribute__((used,noinline)) static void *br111_primary_display_copy(void *cache)
{
    static const unsigned char displays[] __attribute__((aligned(4)))={0x56,7,1,0,255,255,255,127,'d','i','s','p','l','a','y','s',0};
    void *array,*item,*fresh=0,*answer=0,*cls;int status=0,*error=__errno_location(),saved=*error;
    array=((void*(*)(void*,const void*,unsigned,int*))0x945c8u)(cache,displays,((unsigned(*)(void))0x82ca8u)(),&status);
    if(!array||status)goto out;
    if(!((unsigned(*)(void*))0x82e58u)(array)) { hn_retain(array);answer=array;goto out; }
    item=((void*(*)(void*,unsigned,unsigned,int*))0x9347cu)(array,0,((unsigned(*)(void))0x83564u)(),&status);
    if(!item||status)goto out;
    cls=*(void*volatile*)0x13671cu;if(!cls)goto out;
    fresh=((void*(*)(void*,void*,void*))0x82e10u)(0,0,cls);if(!fresh)goto out;
    if(((int(*)(void*,void*))0x82fc0u)(fresh,item)) { hn_release(fresh);goto out; }
    answer=fresh;
out:*error=saved;return answer;
}
static int br111_same_address(struct plan111_ep *a,struct plan111_ep *b)
{
    unsigned i;
    /* A dual-stack listener reports an IPv4 phone as ::ffff:a.b.c.d. */
    if(a->family==10) {
        int mapped=1;for(i=0;i<10;i++)if(a->addr[i])mapped=0;
        if(mapped&&a->addr[10]==255&&a->addr[11]==255) { for(i=0;i<4;i++)a->addr[i]=a->addr[i+12];a->family=2;a->scope=0; }
    }
    if(b->family==10) {
        int mapped=1;for(i=0;i<10;i++)if(b->addr[i])mapped=0;
        if(mapped&&b->addr[10]==255&&b->addr[11]==255) { for(i=0;i<4;i++)b->addr[i]=b->addr[i+12];b->family=2;b->scope=0; }
    }
    if(a->family!=b->family||a->scope!=b->scope)return 0;
    for(i=0;i<(a->family==2?4u:16u);i++)if(a->addr[i]!=b->addr[i])return 0;
    return 1;
}
static int br111_accept(void *ctx,int listener,long timeout)
{
    int fd=op_accept(ctx,listener,timeout);unsigned char sa[28];unsigned n=sizeof sa;struct plan111_ep ep;
    if(fd<0)return fd;
    if(hn_sys(287,fd,(long)sa,(long)&n,0,0,0)||plan111_peer(sa,n,&ep)||!br111_same_address(&ep,&br111.phone_peer)) {
        io111_close(fd);return -2;
    }
    br111_phone_connected=1;return fd;
}
static long br111_read(void *ctx,int fd,void *buf,size_t n,long timeout)
{
    long got=op_read(ctx,fd,buf,n,timeout);br111_io_result=got;
    if(got>0) {
        unsigned add=(unsigned)got,i,take=128u-br111_first_header_used;
        br111_rx_bytes=add>~0u-br111_rx_bytes?~0u:br111_rx_bytes+add;
        if(take) { if(take>add)take=add;
            for(i=0;i<take;i++)br111_first_header[br111_first_header_used+i]=((const unsigned char*)buf)[i];
            br111_first_header_used+=take;
            if(br111_first_header_used==128) { br111_header_metadata(br111_first_header);br111_event(4,"FIRST_PHONE_HEADER_OBSERVED"); }
        }
    }
    return got;
}
/* One owned child and fixed buffers: backpressure is a pause, not EOF.
 * Preserve the existing socket, ciphertext and partial-write cursor. Never
 * reconnect/restart CTR. Whole-session teardown kills this exact child;
 * parent death and shared handoff cancellation are checked each bounded poll.
 * A silent peer may retain this one child for the life of its owner. */
static int br111_write_parent;
static long br111_write(void *ctx,int fd,const void *buf,size_t n)
{
    struct pollfd_ pollfd;long rc;int budget;(void)ctx;
    for(;;) {
        if(br111_write_parent<=1||hn_sys(64,0,0,0,0,0,0)!=br111_write_parent||
           (br111_handoff&&br111_handoff->state!=1&&br111_handoff->state!=2)) {
            br111_io_result=-125;return -125;
        }
        /* Keep the original bounded startup before the first forwarded frame.
         * The long pause policy applies only to an established media stream. */
        budget=br111.frames?1000:(int)(br111_write_deadline-hn_ms());
        if(budget<=0) { br111_io_result=-2;return -2; }
        pollfd.fd=fd;pollfd.events=4;pollfd.revents=0;
        rc=hn_sys(168,(long)&pollfd,1,budget,0,0,0);
        if(rc==-4)continue;
        if(rc==0) { if(br111.frames)continue;br111_io_result=-2;return -2; }
        if(rc<0) { br111_io_result=rc;return rc; }
        if(pollfd.revents&0x38) { br111_io_result=-32;return -32; }
        rc=hn_sys(289,fd,(long)buf,n,0x4040,0,0);
        if(rc==-11||rc==-4)continue;
        br111_io_result=rc;return rc;
    }
}
/* The child uses only direct syscalls and the pure-C receiver. No allocator,
 * firmware pairing/KDF, CF release, dispatch queue or libc lock is called. */
static int br111_reserved_listener=-1;
static uint16_t br111_reserved_port;
static unsigned br111_early_published;
static int br111_child_listen(void *ctx,uint16_t *port)
{
    int fd;if(!br111_early_published)return op_listen(ctx,port);
    fd=br111_reserved_listener;if(fd<0||!port)return -1;
    br111_reserved_listener=-1;*port=br111_reserved_port;return fd;
}
static int br111_child_publish(void *ctx,unsigned type,uint16_t port)
{
    if(br111_early_published)return type==111&&port==br111_reserved_port?0:-1;
    return child_publish(ctx,type,port);
}
static void br111_child(int pipe_out,int parent,const struct plan111_ep *ep,unsigned port,uint64_t cid)
{
    unsigned limit[2]={0,0},i,next_progress=1,next_config_progress=1;
    unsigned delay[2]={0,100000000u};int fd;struct service111 svc;uint16_t bound=0;
    struct plan111_ep endpoint;
    static const struct service111_ops ops={br111_child_listen,br111_accept,br111_read,br111_write,op_close,op_now,0};
    br111_write_parent=parent;
    ctl111_after_fork_child(); /* No control thread survives this raw fork. */
    br111_last_result=-101;
    if(hn_sys(172,1,9,0,0,0,0)||hn_sys(64,0,0,0,0,0,0)!=parent||hn_sys(191,7,(long)limit,0,0,0,0)||limit[0]>65536u||limit[0]<3u)goto fail;
    if(limit[1]>65536u||limit[1]<limit[0])goto fail;
    for(i=0;i<limit[1];i++)if((int)i!=pipe_out)hn_sys(6,i,0,0,0,0,0);
    /* A fork copies the try-lock as busy; it is never used in this child. */
    br111_last_result=-103;io111_drop_realtime();if(hn_sys(157,0,0,0,0,0,0)!=0)goto fail;
    g_pipe_out=pipe_out;
    if(br111_handoff) {
        /* Bind first. The iPhone can complete111 SETUP and proceed with110
         * while its TCP data waits in the real listener's bounded backlog. */
        br111_last_result=-106;br111_reserved_listener=io111_listen(&br111_reserved_port);
        if(br111_reserved_listener<0||child_publish(0,111,br111_reserved_port))goto fail;
        br111_early_published=1;br111_handoff->listener_port=br111_reserved_port;
        br111_event(3,"PHONE_LISTENER_WAITING_FOR_HU");
        while(br111_handoff->state==0) {
            /* Door power can precede ignition by minutes. This is waiting
             * for a native grant, not missing video after a grant. One child
             * and one listener remain bounded. The live parent validates the
             * HU/session generation; owner teardown, stale HU or parent death
             * cancels the wait. The8s no-first-video watchdog is unchanged. */
            if(hn_sys(64,0,0,0,0,0,0)!=parent)goto fail;
            hn_sys(162,(long)delay,0,0,0,0,0);
        }
        __asm__ volatile("":::"memory");
        if(br111_handoff->state!=1||!br111_handoff->port)goto fail;
        endpoint=br111_handoff->peer;ep=&endpoint;port=br111_handoff->port;
        for(i=0;i<16;i++) { br111.car_key[i]=br111_handoff->key[i];br111.car_iv[i]=br111_handoff->iv[i]; }
        br111_wipe(br111_handoff->key,16);br111_wipe(br111_handoff->iv,16);
        if(br111_handoff->state!=1)goto fail;
    }
    br111_last_result=-104;fd=io111_connect_ep(ep,(uint16_t)port);if(fd<0)goto fail;
    for(i=0;i<sizeof svc;i++)((unsigned char*)&svc)[i]=0;
    br111_last_result=-105;
    if(service111_start_key(&svc,111,cid,br111.phone_key,br111.car_key,br111.car_iv,fd,
       g_body,g_plain,g_scratch,IO_CAPACITY,g_rx,sizeof g_rx,&ops,br111_child_publish,0,&bound))goto fail;
    br111_wipe(br111.phone_key,32);br111_wipe(br111.car_key,16);br111_wipe(br111.car_iv,16);br111_wipe(hn.grant_key,16);
    svc.car.require_idr=1;
    if(br111_handoff)br111_publish_state(&br111_handoff->state,2);
    br111_last_result=0;br111_event(6,"CHILD_LISTENING");
    for(;;) {
        enum service111_step step;
        br111_write_deadline=hn_ms()+1000u;step=service111_step(&svc,250);
        br111.frames=(unsigned)svc.frames;
        if(br111_handoff) {
            br111_handoff->frames=(unsigned)svc.frames;br111_handoff->last_video_ms=svc.last_frame_ms;
            br111_handoff->reports=svc.phone.relay.discarded_controls;
            br111_handoff->configs=svc.car.config_records;br111_handoff->idrs=svc.car.idr_frames;
            br111_handoff->stats_forwarded=svc.car.forwarded_stats;
        }
        if(svc.phone.relay.discarded_controls!=br111_reports) {
            unsigned first=br111_reports==0;br111_reports=svc.phone.relay.discarded_controls;
            if(first) { br111_packet_word=svc.phone.relay.last_control_word;br111_event(1,"NONVIDEO_PACKET_CONSUMED"); }
        }
        if(step==SERVICE111_STEP_FRAME&&((unsigned)svc.frames>=next_progress||svc.car.config_replays>=next_config_progress)) {
            br111_stream_event(&svc);
            while(next_progress<=(unsigned)svc.frames) { if(next_progress>=0x80000000u) { next_progress=~0u;break; }next_progress<<=1; }
            while(next_config_progress<=svc.car.config_replays) {
                if(next_config_progress>=0x80000000u) { next_config_progress=~0u;break; }next_config_progress<<=1;
            }
        }
        if(step==SERVICE111_STEP_CLOSED||step==SERVICE111_STEP_ERROR) {
            /*1startup timeout,2steady inactivity,3relay/auth error,4I/O. */
            br111_stop_reason=step==SERVICE111_STEP_CLOSED?(svc.frames?2u:1u):(svc.car.failed?4u:svc.phone.relay.failed?3u:4u);
            br111_header_used=(unsigned)svc.phone.relay.header_used;
            if(step==SERVICE111_STEP_ERROR&&svc.phone.relay.header_used==128)br111_header_metadata(svc.phone.relay.header);break;
        }
    }
    br111.frames=(unsigned)svc.frames;br111_last_size=(unsigned)svc.phone.relay.body_size;br111_last_result=svc.phone.relay.failed?svc.phone.relay.failed:svc.failed?-5:0;
    br111_stream_event(&svc);service111_close(&svc);br111_event(7,"CHILD_ENDED");
    if(br111_handoff) { br111_handoff->error=br111_stop_reason;br111_publish_state(&br111_handoff->state,3); }
    hn_sys(1,0,0,0,0,0,0);
fail:
    if(br111_handoff) { br111_handoff->error=(unsigned)br111_last_result;br111_publish_state(&br111_handoff->state,3);br111_wipe(br111_handoff->key,16);br111_wipe(br111_handoff->iv,16); }
    if(br111_reserved_listener>=0)hn_sys(6,br111_reserved_listener,0,0,0,0,0);
    br111_wipe(br111.phone_key,32);br111_wipe(br111.car_key,16);br111_wipe(br111.car_iv,16);br111_wipe(hn.grant_key,16);
    br111_event(7,"CHILD_START_FAILED");hn_sys(1,1,0,0,0,0,0);
}
__attribute__((used,noinline)) static void br111_setup(unsigned type,void *session,void *dict,void *response)
{
    int *error=__errno_location(),saved=*error,status=0,fds[2]={-1,-1},pid,port=0,parent,first;
    uint64_t cid;void *pair;unsigned i,deferred;long memory;uint8_t pb[2];char kl[48],ivl[48];struct pollfd_ pf;
    struct plan111_ep car;
    if(!br111.enabled||type!=111||!hn_lock()) { *error=saved;return; }
    first=!br111_setup_seen;br111_setup_seen=1;
    /* r4 is borrowed from this live native _ScreenSetup invocation, whose
     * pairing object the KDF validates. gAirPlaySession is only filled by
     * _AirPlayHandleModesChanged; it may legitimately still be null here. */
    if(br111.cancel||!br111_opted()||!ctl111_capability_ready()) { if(first)br111_event(2,"PHONE_111_REJECTED_BRAKE");goto done; }
    deferred=hn.phase<4;
    if(br111.session||hn.phase==5||hn.phase>=6||
       (!deferred&&(!hn.connection||!ctl111_ready()))) { if(first)br111_event(2,"PHONE_111_REJECTED_NO_LEASE");goto done; }
    if(!session||(BR_PHONE&&session!=BR_PHONE)) { if(first)br111_event(2,"PHONE_111_REJECTED_SESSION");goto done; }
    if(!dict||!response) { if(first)br111_event(2,"PHONE_111_REJECTED_FRAMES");goto done; }
    if(!deferred&&(!hn_same_peer()||!br111_key_current())) { if(first)br111_event(2,"PHONE_111_REJECTED_STALE_HU");goto done; }
    pair=pair_from_session(session);if(!pair) { if(first)br111_event(2,"PHONE_111_REJECTED_NO_PAIR");goto done; }
    cid=((get_u64_fn)FW_GET_U64)(dict,(const char*)CF_KEY_CID,&status);if(status||!cid) { if(first)br111_event(2,"PHONE_111_REJECTED_CID");goto done; }
    for(i=0;i<sizeof br111.phone_peer;i++)((unsigned char*)&br111.phone_peer)[i]=0;
    if(plan111_peer((char*)session+0x8c,28,&br111.phone_peer)||
       (!deferred&&plan111_labels(hn.cid,kl,sizeof kl,ivl,sizeof ivl))) { if(first)br111_event(2,"PHONE_111_REJECTED_PEER_OR_LABEL");goto done; }
    /* Claim exactly once before deriving or opening any port. Failures consume
     * the grant: neither a phone nonce nor an HU CTR may be reused for retry. */
    br111.session=session;br111.phone_cid=cid;if(!deferred)hn_phase_set(6);br111_event(2,"PHONE_SETUP_CLAIMED");
    if(relay111_derive_phone_key(pair,cid,(relay111_derive_fn)KDF_VA,br111.phone_key))goto fail;
    if(deferred) {
        memory=hn_sys(192,0,4096,3,0x21,-1,0);if((unsigned long)memory>=0xfffff001ul)goto fail;
        br111_handoff=(struct br111_handoff*)memory;br111_wipe(br111_handoff,4096);
        br111_handoff->generation=ctl111_hu_generation();br111_handoff_connection=HN_CONN;
    } else ((derive_fn)FW_DERIVE)(hn.grant_key,16,kl,slen(kl),ivl,slen(ivl),br111.car_key,br111.car_iv);
    if(br111.cancel||(BR_PHONE&&BR_PHONE!=session)||!ctl111_capability_ready()||
       (!deferred&&(!hn_same_peer()||!br111_key_current())))goto fail;
    car=hn.peer;port=(int)hn.port;parent=(int)hn_sys(20,0,0,0,0,0,0);
    if(hn_sys(42,(long)fds,0,0,0,0,0))goto fail;
    pid=(int)hn_sys(2,0,0,0,0,0,0);
    if(pid==0)br111_child(fds[1],parent,&car,(unsigned)port,cid);
    br111_wipe(br111.phone_key,32);br111_wipe(br111.car_key,16);br111_wipe(br111.car_iv,16);
    if(pid<0)goto fail;br111.child=pid;
    hn_sys(6,fds[1],0,0,0,0,0);fds[1]=-1;
    pf.fd=fds[0];pf.events=POLLIN;pf.revents=0;port=0;
    /* The main110 reply can arrive while the child binds. Never hold hn's
     * lock through this wait: its native completion must deliver the target. */
    if(deferred)hn_unlock();
    if(hn_sys(168,(long)&pf,1,500,0,0,0)>0&&hn_sys(3,fds[0],(long)pb,2,0,0,0)==2)port=pb[0]|(pb[1]<<8);
    hn_sys(6,fds[0],0,0,0,0,0);fds[0]=-1;
    if(deferred&&!hn_lock()) {
        br111.cancel=1;if(br111.child>0)hn_sys(37,br111.child,9,0,0,0,0);
        *error=saved;return; /* Fail closed without touching another lock owner's lease. */
    }
    if(!port||br111.cancel||(BR_PHONE&&BR_PHONE!=session)||!ctl111_capability_ready()||
       (deferred&&(!br111_handoff||br111_handoff->state>2||br111_handoff->generation!=ctl111_hu_generation()||br111_handoff_connection!=HN_CONN))||
       (!deferred&&(!hn_same_peer()||!br111_key_current()))||
       plan111_publish(&g_publish_fw,response,dict,111,(unsigned)port,(void*)CF_KEY_TYPE,(void*)CF_KEY_DATAPORT))goto fail;
    br111_event(3,"PHONE_111_PORT_PUBLISHED");ctl111_request_keyframe(session);goto done;
fail:if(fds[0]>=0)hn_sys(6,fds[0],0,0,0,0,0);if(fds[1]>=0)hn_sys(6,fds[1],0,0,0,0,0);
    br111.cancel=1;br111_event(4,"BRIDGE_SETUP_REJECTED");br111_end_locked();
done:hn_unlock();*error=saved;
}
__attribute__((naked,used)) static void br111_setup_trampoline(void)
{
    __asm__ volatile("push {r0-r3,r12,lr}\n mov r1,r4\n mov r2,r6\n ldr r3,[sp,#0x38]\n bl br111_setup\n pop {r0-r3,r12,lr}\n ldr r3,[fp]\n cmp r3,#0x32\n ldrgt pc,1f\n ldr pc,2f\n 1: .word 0x6ad10\n 2: .word 0x6d604\n");
}
__attribute__((naked,used)) static void br111_clear_trampoline(void)
{
    __asm__ volatile("push {r0-r3,r12,lr}\n mrs r12,cpsr\n push {r12,lr}\n bl br111_clear\n pop {r12,lr}\n msr cpsr_f,r12\n pop {r0-r3,r12,lr}\n push {r4,r5,r6,lr}\n ldr pc,1f\n 1: .word 0x38300\n");
}
__attribute__((naked,used)) static void br111_teardown_trampoline(void)
{
    __asm__ volatile("push {r0-r3,r12,lr}\n mrs r12,cpsr\n push {r12,lr}\n bl br111_teardown\n pop {r12,lr}\n msr cpsr_f,r12\n pop {r0-r3,r12,lr}\n push {r4-r11,lr}\n ldr pc,1f\n 1: .word 0x67424\n");
}
__attribute__((naked,used)) static void br111_display_trampoline(void)
{
    /* The original Z flag identifies a different property. Keep its native
     * route even when111 is ready; readiness concerns displays only. */
    __asm__ volatile("push {r0-r3,r12,lr}\n mrs r12,cpsr\n push {r12,lr}\n bl br111_display_ready\n cmp r0,#0\n bne 1f\n pop {r12,lr}\n msr cpsr_f,r12\n pop {r0-r3,r12,lr}\n ldreq pc,2f\n push {r0-r3,r12,lr}\n ldr r0,[r5]\n bl br111_primary_display_copy\n mov r4,r0\n pop {r0-r3,r12,lr}\n cmp r4,#0\n ldreq pc,3f\n ldr pc,5f\n 1: pop {r12,lr}\n msr cpsr_f,r12\n pop {r0-r3,r12,lr}\n ldreq pc,2f\n ldr pc,4f\n 2: .word 0x3b454\n 3: .word 0x3b2d8\n 4: .word 0x3b2c4\n 5: .word 0x3b7f8\n");
}
__attribute__((used,noinline)) static void br111_init(void)
{
    static const unsigned sites[BR111_HOOK_COUNT]={0x6d5f8,0x67420,0x382fc,0x3b38c,0x38144,0x5ed94,0x36218,0x5c594,0x3788c,0x634f8};
    static const unsigned stock[BR111_HOOK_COUNT]={0xe59b3000,0xe92d4ff0,0xe92d4070,0x0a000030,0xe92d40f0,0xebffec1a,0x0a00006c,0xe3590000,0xe92d47f0,0xe20520ff};
    const void *functions[BR111_HOOK_COUNT]={br111_setup_trampoline,br111_teardown_trampoline,br111_clear_trampoline,br111_display_trampoline,ctl111_started_trampoline,ctl111_features_trampoline,ctl111_command_trampoline,ctl111_info_result_trampoline,ctl111_phone_control_trampoline,br111_idle_trampoline};
    unsigned *stub,words[BR111_HOOK_COUNT],i,j,patched=0;long memory;
    if(!br111_opted()||!hn.enabled||exists(ARMEDPATH)||exists("/usr/data/diag/keepdisp.on")||exists(BR_LOG))return;
    for(i=0;i<BR111_HOOK_COUNT;i++)if(*(volatile unsigned*)sites[i]!=stock[i])return;
    /* Setter/clear and native display lookup contract, additional to the
     * native HU identity guards and the launcher's full pinned OTA hash. */
    if(*(volatile unsigned*)0x38140!=0xe59f2114||*(volatile unsigned*)0x5ed98!=0xe59d105c||
       *(volatile unsigned*)0x5ed8c!=0xe59d2060||*(volatile unsigned*)0x5ed90!=0xe59000ac||
       *(volatile unsigned*)0x37c74!=0xe5876000||*(volatile unsigned*)0x38300!=0xe59f4134||
       *(volatile unsigned*)0x66a90!=0xe1a00004||*(volatile unsigned*)0x66a94!=0xe12fff33||
       *(volatile unsigned*)0x6d5fc!=0xe3530032||*(volatile unsigned*)0x6d600!=0xcafff5c2||
       *(volatile unsigned*)0x3b2c4!=0xe1a01004||*(volatile unsigned*)0x3b2c8!=0xe5950000||
       *(volatile unsigned*)0x3b2cc!=0xeb0120fa||*(volatile unsigned*)0x3b7ec!=0xeb011d20)return;
    /* Pinned whole-session teardown must dispatch tearDownStreams before cleanup. */
    if(*(volatile unsigned*)0x67420!=0xe92d4ff0u||*(volatile unsigned*)0x674fc!=0xe3a01001u||*(volatile unsigned*)0x67500!=0xe1a00004u||*(volatile unsigned*)0x67504!=0xeb0052e2u)return;
    /* Owned primary-only view must use these exact native CFL primitives
     * and resume at success WITHOUT the cached-array CFRetain, or at the
     * native missing-property path on allocation/type failure. */
    if(*(volatile unsigned*)0x82e10!=0xe92d4007u||*(volatile unsigned*)0x82fc0!=0xea000df6u||
       *(volatile unsigned*)0x945c8!=0xe92d4070u||*(volatile unsigned*)0x9347c!=0xe92d4070u||
       *(volatile unsigned*)0x82ca8!=0xea000ccdu||*(volatile unsigned*)0x83564!=0xea001298u||
       *(volatile unsigned*)0x3b2d8!=0xe59f3548u||*(volatile unsigned*)0x3b7f8!=0xe3a03000u)return;
    /* Exact native idle predicate and its partial-teardown caller. */
    if(*(volatile unsigned*)0x634c0!=0xe92d4ff0u||*(volatile unsigned*)0x634c4!=0xe59053f4u||*(volatile unsigned*)0x634e0!=0xe5902b94u||*(volatile unsigned*)0x634ec!=0x05d2589cu||*(volatile unsigned*)0x63500!=0xe5d023e9u||*(volatile unsigned*)0x6350c!=0xe5d023e8u||*(volatile unsigned*)0x63514!=0xe152000cu||*(volatile unsigned*)0x63518!=0x0a00027au||*(volatile unsigned*)0x676ac!=0xebffef83u)return;
    memory=hn_sys(192,0xa00000,4096,3,0x22,-1,0);if((unsigned long)memory>=0xfffff001ul)return;stub=(unsigned*)memory;
    for(i=0;i<BR111_HOOK_COUNT;i++) {
        long d=memory+i*16-(long)(sites[i]+8);if((d&3)||d< -0x2000000L||d>0x1fffffcL)goto reject;
        words[i]=0xea000000|(((unsigned)d>>2)&0xffffff);stub[i*4]=0xe51ff004;stub[i*4+1]=(unsigned)(usize)functions[i];
    }
    if(hn_sys(0xf0002,memory,memory+BR111_HOOK_COUNT*16,0,0,0,0)||hn_sys(125,memory,4096,5,0,0,0))goto reject;
    for(i=0;i<BR111_HOOK_COUNT;i++)if(hn_sys(125,sites[i]&~4095u,4096,7,0,0,0)) { for(j=0;j<i;j++)hn_sys(125,sites[j]&~4095u,4096,5,0,0,0);goto reject; }
    for(i=0;i<BR111_HOOK_COUNT;i++) { *(volatile unsigned*)sites[i]=words[i];patched++;if(hn_sys(0xf0002,sites[i],sites[i]+4,0,0,0,0))goto rollback; }
    for(i=0;i<BR111_HOOK_COUNT;i++)if(hn_sys(125,sites[i]&~4095u,4096,5,0,0,0))goto rollback;
    br111_stub_base=(unsigned)memory;br111_info_branch=words[7];
    br111.enabled=1;br111_event(0,"BRIDGE_HOOKS_INSTALLED");return;
rollback:
    for(i=0;i<BR111_HOOK_COUNT;i++) {
        if(i<patched&&!hn_sys(125,sites[i]&~4095u,4096,7,0,0,0)) { *(volatile unsigned*)sites[i]=stock[i];hn_sys(0xf0002,sites[i],sites[i]+4,0,0,0,0); }
        hn_sys(125,sites[i]&~4095u,4096,5,0,0,0);
    }
    /* A disabled stub remains allocated if a failed restore may reference it. */
    return;
reject:hn_sys(91,memory,4096,0,0,0,0);
}
#endif
