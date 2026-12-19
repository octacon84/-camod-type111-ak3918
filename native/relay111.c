/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "relay111.h"
#include "chacha64.h"
#define CW111_PARSER_ONLY
#include "control111_wire.h"
#undef CW111_PARSER_ONLY

/* Stock AK sender0x2ea90 emits plaintext opcode5 with these four numeric
 * statistics. Preserve real phone values, never synthesize FPS/rtt metrics.
 * Bound/validate the complete bplist before forwarding it to the live HU. */
static int relay111_stats_valid(const uint8_t *p,size_t n)
{
    static const char *keys[]={"sentFramesAvg","encoderCurrentFPS","queuedFramesAvg","rttAvg"};
    struct cw111 x;const unsigned char *t;unsigned i,id,at;
    if(!p||n<40||n>4096)return 0;
    for(i=0;i<8;i++)if(p[i]!=(unsigned char)"bplist00"[i])return 0;
    t=p+n-32;for(i=0;i<6;i++)if(t[i])return 0;
    for(i=8;i<12;i++)if(t[i]||t[i+8]||t[i+16])return 0;
    x.p=p;x.n=(unsigned)n;x.os=t[6];x.rs=t[7];x.count=cw111_be(t+12,4);x.top=cw111_be(t+20,4);x.table=cw111_be(t+28,4);
    if(x.os<1||x.os>2||x.rs<1||x.rs>2||!x.count||x.count>256||x.top>=x.count||x.table<8||x.table>n-32||x.count*x.os!=n-32-x.table)return 0;
    for(i=0;i<256;i++)x.visit[i]=0;
    if(!cw111_node(&x,x.top,0))return 0;
    for(i=0;i<4;i++) {
        if(cw111_dict(&x,x.top,keys[i],&id)!=1)return 0;at=cw111_off(&x,id);
        if((p[at]>>4)!=1&&(p[at]>>4)!=2)return 0;
    }
    return 1;
}

static uint32_t get_le32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 |
           (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24;
}

int relay111_derive_phone_key(void *pair, uint64_t stream_id,
    relay111_derive_fn derive, uint8_t key[32])
{
    static const char prefix[] = "DataStream-Salt";
    static const char info[] = "DataStream-Output-Encryption-Key";
    char salt[sizeof(prefix) - 1 + 20], digits[20];
    size_t n = 0, i, len = sizeof(prefix) - 1;
    uint32_t hi = (uint32_t)(stream_id >> 32), lo = (uint32_t)stream_id;
    int rc;
    if (!key) return -1;
    for (i = 0; i < 32; ++i) key[i] = 0;
    if (!pair || !derive || !stream_id) return -1;
    for (i = 0; i < len; ++i) salt[i] = prefix[i];
    while (hi || lo) {
        uint32_t qhi = 0, qlo = 0, rem = 0;
        int bit;
        /* Long division avoids a 64-bit division runtime on ARM926. */
        for (bit = 31; bit >= 0; --bit) {
            rem = (rem << 1) | ((hi >> bit) & 1u);
            if (rem >= 10) { rem -= 10; qhi |= (uint32_t)1 << bit; }
        }
        for (bit = 31; bit >= 0; --bit) {
            rem = (rem << 1) | ((lo >> bit) & 1u);
            if (rem >= 10) { rem -= 10; qlo |= (uint32_t)1 << bit; }
        }
        digits[n++] = (char)('0' + rem);
        hi = qhi; lo = qlo;
    }
    while (n) salt[len++] = digits[--n];
    rc = derive(pair, salt, len, info, sizeof(info) - 1, 32, key);
    if (rc) for (i = 0; i < 32; ++i) key[i] = 0;
    return rc;
}

int relay111_chacha64_open(void *ctx, const uint8_t nonce[8],
    const uint8_t header[RELAY111_HEADER_SIZE], const uint8_t *ciphertext,
    size_t length, const uint8_t tag[RELAY111_TAG_SIZE], uint8_t *plaintext)
{
    if (!ctx) return -1;
    return alt111_chacha64_open((const uint8_t *)ctx, nonce, header,
        RELAY111_HEADER_SIZE, ciphertext, length, tag, plaintext);
}

int relay111_init(struct relay111 *r, uint8_t *body, uint8_t *plain,
    size_t capacity, relay111_open_fn open, void *open_ctx,
    relay111_emit_fn emit, void *emit_ctx)
{
    size_t i;
    if (!r || !body || !plain || body == plain || !capacity ||
        capacity > RELAY111_MAX_BODY || !open || !emit)
        return RELAY111_BAD_FRAME;
    for (i = 0; i < sizeof(*r); ++i) ((uint8_t *)r)[i] = 0;
    r->body = body;
    r->plain = plain;
    r->capacity = capacity;
    r->open = open;
    r->emit = emit;
    r->open_ctx = open_ctx;
    r->emit_ctx = emit_ctx;
    return RELAY111_OK;
}

void relay111_phone_close(struct relay111_phone *phone)
{
    size_t i;
    volatile uint8_t *key;
    if (!phone || phone->state == RELAY111_PHONE_NEW ||
        phone->state == RELAY111_PHONE_CLOSED) return;
    if (phone->connection >= 0) phone->close(phone->io_ctx, phone->connection);
    if (phone->listener >= 0) phone->close(phone->io_ctx, phone->listener);
    phone->connection = phone->listener = -1;
    key = phone->key;
    for (i = 0; i < sizeof(phone->key); ++i) key[i] = 0;
    phone->state = RELAY111_PHONE_CLOSED;
}

int relay111_phone_setup(struct relay111_phone *phone, unsigned type,
    void *pair, uint64_t stream_id, relay111_derive_fn derive,
    uint8_t *body, uint8_t *plain, size_t capacity,
    relay111_emit_fn emit, void *emit_ctx,
    relay111_listen_fn listen, relay111_close_fn close, void *io_ctx,
    uint16_t *port)
{
    int rc, fd;
    uint16_t bound = 0;
    if (port) *port = 0;
    if (!phone || phone->state != RELAY111_PHONE_NEW || type != 111 ||
        !listen || !close || !port) return RELAY111_BAD_FRAME;
    phone->listener = phone->connection = -1;
    phone->close = close;
    phone->io_ctx = io_ctx;
    /* Mark single-use before derivation, even on failure. */
    phone->state = RELAY111_PHONE_LISTENING;
    rc = relay111_derive_phone_key(pair, stream_id, derive, phone->key);
    if (rc) goto fail;
    rc = relay111_init(&phone->relay, body, plain, capacity,
                       relay111_chacha64_open, phone->key, emit, emit_ctx);
    if (rc) goto fail;
    fd = listen(io_ctx, &bound);
    if (fd < 0) { rc = RELAY111_OUTPUT_FAILED; goto fail; }
    phone->listener = fd;
    if (!bound) { rc = RELAY111_OUTPUT_FAILED; goto fail; }
    *port = bound;
    return RELAY111_OK;
fail:
    relay111_phone_close(phone);
    return rc;
}

int relay111_phone_setup_response(struct relay111_phone *phone, unsigned type,
    void *pair, uint64_t stream_id, relay111_derive_fn derive,
    uint8_t *body, uint8_t *plain, size_t capacity,
    relay111_emit_fn emit, void *emit_ctx,
    relay111_listen_fn listen, relay111_close_fn close, void *io_ctx,
    relay111_publish_fn publish, void *response_ctx)
{
    uint16_t port;
    int rc;
    if (!publish) return RELAY111_BAD_FRAME;
    rc = relay111_phone_setup(phone, type, pair, stream_id, derive, body, plain,
                              capacity, emit, emit_ctx, listen, close, io_ctx, &port);
    if (rc) return rc;
    rc = publish(response_ctx, type, port);
    if (rc) {
        relay111_phone_close(phone);
        return rc;
    }
    return RELAY111_OK;
}

int relay111_phone_connected(struct relay111_phone *phone, int fd)
{
    if (!phone || phone->state != RELAY111_PHONE_LISTENING || fd < 0 ||
        fd == phone->listener) return RELAY111_BAD_FRAME;
    phone->connection = fd;
    phone->close(phone->io_ctx, phone->listener);
    phone->listener = -1;
    phone->state = RELAY111_PHONE_CONNECTED;
    return RELAY111_OK;
}

int relay111_phone_feed(struct relay111_phone *phone, const uint8_t *data, size_t length)
{
    int rc;
    if (!phone || phone->state != RELAY111_PHONE_CONNECTED) return RELAY111_BAD_FRAME;
    rc = relay111_feed(&phone->relay, data, length);
    if (rc) relay111_phone_close(phone);
    return rc;
}

static int next_nonce(uint8_t *nonce)
{
    unsigned i;
    for (i = 0; i < 8; ++i) {
        nonce[i]++;
        if (nonce[i]) return RELAY111_OK;
    }
    return RELAY111_NONCE_EXHAUSTED;
}

static int finish(struct relay111 *r)
{
    uint8_t opcode = r->header[4];
    size_t n = r->body_size;
    int rc;
    /* Stock phone receiver consumes2,4,5. The separate HU sender also emits
     * opcode5 at0x2ec08..0x2ec38. An opted-in live service bridges only a
     * validated original statistics dictionary; never advances video crypto. */
    /* Stock type1 allows a zero body (0x71e70..0x71e78); the observed
     * first packet has no geometry or codec bytes. Consume it locally:
     * no emit/config-ready/IDR/nonce/CTR or watchdog progress. */
    if(opcode==1&&!n) {
        if(r->empty_configs!=~0u)++r->empty_configs;
    } else if(opcode==2||opcode==4||opcode==5) {
        if(r->discarded_controls!=~0u)++r->discarded_controls;
        r->last_control_word=get_le32(r->header+4);
        if(opcode==5&&r->forward_stats&&relay111_stats_valid(r->body,n)&&
           r->emit(r->emit_ctx,r->header,r->body,n))return RELAY111_OUTPUT_FAILED;
    } else if (opcode == 0) {
        n -= RELAY111_TAG_SIZE;
        if (r->open(r->open_ctx, r->nonce, r->header, r->body, n,
                    r->body + n, r->plain) != 0)
            return RELAY111_AUTH_FAILED;
        rc = next_nonce(r->nonce);
        if (rc != RELAY111_OK) return rc;
        /* Emit a fresh clear-frame header: its size is plaintext, not the
         * phone ciphertext+tag length, while authenticated AAD remains the
         * untouched received header above. */
        r->header[0] = (uint8_t)n; r->header[1] = (uint8_t)(n >> 8);
        r->header[2] = (uint8_t)(n >> 16); r->header[3] = (uint8_t)(n >> 24);
        if (r->emit(r->emit_ctx, r->header, r->plain, n) != 0)
            return RELAY111_OUTPUT_FAILED;
    } else if (r->emit(r->emit_ctx, r->header, r->body, n) != 0) {
        return RELAY111_OUTPUT_FAILED;
    }
    r->header_used = r->body_used = r->body_size = 0;
    return RELAY111_OK;
}

int relay111_car_init(struct relay111_car *car, uint8_t *scratch, size_t capacity,
    relay111_encrypt_fn encrypt, void *encrypt_ctx,
    relay111_write_fn write, void *write_ctx)
{
    if (!car || !scratch || !capacity || capacity > RELAY111_MAX_BODY ||
        !encrypt || !write) return RELAY111_BAD_FRAME;
    car->scratch = scratch;
    car->capacity = capacity;
    car->encrypt = encrypt;
    car->encrypt_ctx = encrypt_ctx;
    car->write = write;
    car->write_ctx = write_ctx;
    car->failed = 0;
    car->config_size=car->config_word=0;
    car->nal_length_bytes=4;
    car->cached_config_size=car->config_replays=0;
    car->config_records=car->idr_frames=car->forwarded_stats=0;
    car->require_idr=car->have_config=car->have_idr=car->dropped=car->authenticated=car->last_forwarded=0;
    return RELAY111_OK;
}

static int car_write_all(struct relay111_car *car, const uint8_t *p, size_t n)
{
    while (n) {
        long written = car->write(car->write_ctx, p, n);
        if (written <= 0 || (size_t)written > n) return -1;
        p += (size_t)written;
        n -= (size_t)written;
    }
    return 0;
}

/* Nonnegative IEEE754 pixels to conservative Q16 units. All ranges here
 * fit32bits; no soft-float runtime or untrusted arithmetic overflow. */
static uint32_t geom_units(uint32_t u,int up)
{
    unsigned e=(u>>23)&255u,shift;uint32_t m=u&0x7fffffu;
    if(!e)e=1;else m|=0x800000u;
    if(e>=134)return m<<(e-134);
    shift=134-e;if(shift>=32)return up&&m?1u:0u;
    return (m>>shift)+(up&&(m&(((uint32_t)1<<shift)-1u)));
}
int relay111_car_header(uint8_t out[128],const uint8_t phone[128],size_t length)
{
    static const unsigned off[6]={16,20,32,36,40,44};
    uint32_t v[6],q[6];unsigned i,j,zero=0;
    if(!out||!phone||out==phone||get_le32(phone)!=length||length>RELAY111_MAX_BODY||
       (phone[4]!=0&&phone[4]!=1&&phone[4]!=5))return -1;
    if(phone[4]==1) {
        for(i=0;i<6;i++) { v[i]=get_le32(phone+off[i]);if((v[i]&0x7fffffffu)==0)v[i]=0;
            if((v[i]&0x80000000u)||(v[i]&0x7f800000u)==0x7f800000u||v[i]>0x46000000u)return -1; }
        if(v[0]<0x41800000u||v[1]<0x41800000u)return -1;
        for(i=2;i<6;i++)zero|=v[i];
        /* No view rectangle supplied: use the valid source canvas itself. */
        if(!zero) { v[4]=v[0];v[5]=v[1]; }
        if(!v[4]||!v[5])return -1;
        for(i=0;i<6;i++)q[i]=geom_units(v[i],i>=2);
        if(q[2]+q[4]>q[0]||q[3]+q[5]>q[1])return -1;
    }
    for(i=0;i<128;i++)out[i]=0;
    for(i=0;i<4;i++)out[i]=(uint8_t)(length>>(8*i));out[4]=phone[4];
    if(phone[4]==1)for(i=0;i<6;i++)for(j=0;j<4;j++)out[off[i]+j]=(uint8_t)(v[i]>>(8*j));
    return 0;
}

/* Read only the AVC framing contract, without decoding SPS or inventing
 * codec parameters. Older opaque configuration records keep the established
 * four-byte framing. A recognized avcC record must be structurally complete.
 * ISO/IEC14496-15 permits NAL length prefixes of one, two or four bytes. */
static unsigned car_avcc_length(const uint8_t *p,size_t n)
{
    size_t at=6,k;unsigned groups,count,kind,width;
    if(n<5||p[0]!=1||(p[4]&0xfcu)!=0xfcu)return 4;
    width=(p[4]&3u)+1u;
    if(width==3||n<7||(p[5]&0xe0u)!=0xe0u)return 0;
    for(groups=0;groups<2;groups++) {
        if(!groups) { count=p[5]&31u;kind=7; }
        else { if(at>=n)return 0;count=p[at++];kind=8; }
        if(!count)return 0;
        while(count--) {
            if(n-at<2)return 0;k=(size_t)p[at]<<8|p[at+1];at+=2;
            if(!k||k>n-at||(p[at]&0x80u)||(p[at]&31u)!=kind)return 0;at+=k;
        }
    }
    /* This helper establishes NAL framing, not complete codec conformance.
     * The real41B iPhone record which produced a visible VC image has four
     * opaque bytes after PPS (02000000). Preserve every trailing byte rather
     * than treating vendor metadata as a malformed standard extension. */
    return width;
}

/* Full AVCC NAL walk: do not accept an IDR marker in a truncated frame. */
static int car_has_idr(const uint8_t *p,size_t n,unsigned width)
{
    unsigned found=0,i;size_t pos=0;
    if(width!=1&&width!=2&&width!=4)return 0;
    while(pos<n) { uint32_t k=0;if(n-pos<width+1u)return 0;
        for(i=0;i<width;i++)k=(k<<8)|p[pos+i];
        if(!k||k>n-pos-width||(p[pos+width]&0x80u))return 0;
        if((p[pos+width]&31u)==5u)found=1;pos+=width+k; }
    return found!=0;
}
int relay111_car_emit(void *ctx, const uint8_t header[RELAY111_HEADER_SIZE],
    const uint8_t *body, size_t length)
{
    struct relay111_car *car = ctx;
    const uint8_t *out = body;
    unsigned nal_width=4,idr=0;
    uint8_t fresh_header[RELAY111_HEADER_SIZE];
    if (!car || car->failed) return -1;
    if (!header || (!body && length) || get_le32(header) != length ||
        (header[4] != 0 && header[4] != 1 && header[4] != 5) ||
        (header[4] == 0 && length > car->capacity)) goto fail;
    car->last_forwarded=0;
    if(header[4]==5&&!relay111_stats_valid(body,length))goto fail;
    if(header[4]==0) {
        if(car->authenticated!=~0u)++car->authenticated;
        if(car->have_config)idr=(unsigned)car_has_idr(body,length,car->nal_length_bytes);
        if(car->require_idr&&(!car->have_config||(!car->have_idr&&!idr))) {
            if(car->dropped!=~0u)++car->dropped;return 0;
        }
    }
    if(header[4]==1) { nal_width=car_avcc_length(body,length);if(!nal_width)goto fail; }
    if(relay111_car_header(fresh_header,header,length))goto fail;
    /* A presenter/decoder may have been replaced by the native map source.
     * An authenticated later IDR can recover a fresh decoder only with SPS/
     * PPS. Repeat the exact last HU config before that IDR, never P frames,
     * and never reset or consume AES-CTR bytes for plaintext configuration.
     * The initial IDR already follows its config, so do not duplicate it. */
    if(header[4]==0&&idr&&car->have_idr&&car->cached_config_size) {
        if(car_write_all(car,car->cached_config_header,RELAY111_HEADER_SIZE)||
           car_write_all(car,car->cached_config_body,car->cached_config_size))goto fail;
        if(car->config_replays!=~0u)++car->config_replays;
    }
    if (header[4] == 0 && length) {
        if (car->encrypt(car->encrypt_ctx, body, car->scratch, length)) goto fail;
        out = car->scratch;
    }
    if (car_write_all(car, fresh_header, RELAY111_HEADER_SIZE) ||
        car_write_all(car, out, length)) goto fail;
    if(header[4]==1) {
        static const unsigned off[6]={16,20,32,36,40,44};unsigned i;
        car->cached_config_size=0;
        if(length<=RELAY111_CONFIG_CACHE_MAX) {
            for(i=0;i<RELAY111_HEADER_SIZE;i++)car->cached_config_header[i]=fresh_header[i];
            for(i=0;i<length;i++)car->cached_config_body[i]=body[i];
            car->cached_config_size=(unsigned)length;
        }
        car->have_config=1;car->have_idr=0;car->config_size=(unsigned)length;
        if(car->config_records!=~0u)++car->config_records;
        car->config_word=get_le32(header+4);car->nal_length_bytes=nal_width;
        for(i=0;i<6;i++)car->config_geometry[i]=get_le32(fresh_header+off[i]);
        for(i=0;i<64;i++)car->config_prefix[i]=i<length?body[i]:0;
    }
    else if(header[4]==0) { car->last_forwarded=1;car->have_idr=1;if(idr&&car->idr_frames!=~0u)++car->idr_frames; }
    else if(car->forwarded_stats!=~0u)++car->forwarded_stats;
    return 0;
fail:
    car->failed = 1;
    return -1;
}

int relay111_feed(struct relay111 *r, const uint8_t *data, size_t length)
{
    size_t n, i;
    int rc;
    if (!r || (!data && length)) return RELAY111_BAD_FRAME;
    if (r->failed) return r->failed;
    while (length) {
        if (r->header_used < RELAY111_HEADER_SIZE) {
            n = RELAY111_HEADER_SIZE - r->header_used;
            if (n > length) n = length;
            for (i = 0; i < n; ++i) r->header[r->header_used + i] = data[i];
            r->header_used += n; data += n; length -= n;
            if (r->header_used < RELAY111_HEADER_SIZE) continue;
            r->body_size = get_le32(r->header);
            if (r->body_size > r->capacity ||
                (r->header[4] != 0 && r->header[4] != 1 && r->header[4] != 2 && r->header[4] != 4 && r->header[4] != 5) ||
                (r->header[4] == 0 && r->body_size < RELAY111_TAG_SIZE)) {
                r->failed = RELAY111_BAD_FRAME;
                return r->failed;
            }
        }
        n = r->body_size - r->body_used;
        if (n > length) n = length;
        for (i = 0; i < n; ++i) r->body[r->body_used + i] = data[i];
        r->body_used += n; data += n; length -= n;
        if (r->body_used == r->body_size) {
            rc = finish(r);
            if (rc != RELAY111_OK) { r->failed = rc; return rc; }
        }
    }
    return RELAY111_OK;
}
