/* SPDX-License-Identifier: GPL-3.0-or-later
 * Lector/emisor minimo de plist binario (bplist00) para el descriptor 111.
 * Ver native/altinfo.h.  Sin libc: sin memcpy/strlen.
 */
#include "altinfo.h"

typedef struct {
    const uint8_t *base;
    size_t len;
    const uint8_t *off;      /* tabla de offsets */
    unsigned n;              /* numObjects */
    unsigned osz, rsz;       /* tamanos de offset y de referencia */
    unsigned top;
} bp;

static int eq(const uint8_t *a, const uint8_t *b, unsigned n)
{
    unsigned i;
    for (i = 0; i < n; i++)
        if (a[i] != b[i])
            return 0;
    return 1;
}

static unsigned long be(const uint8_t *p, unsigned n)
{
    unsigned long v = 0;
    unsigned i;
    for (i = 0; i < n; i++)
        v = (v << 8) | p[i];
    return v;
}

static unsigned long take(const uint8_t **p, unsigned n)
{
    unsigned long v = be(*p, n);
    *p += n;
    return v;
}

long altinfo_find_bplist(const uint8_t *p, size_t length)
{
    size_t i;
    if (!p || length < 8)
        return -1;
    for (i = 0; i + 8 <= length; i++)
        if (eq(p + i, (const uint8_t *)"bplist00", 8))
            return (long)i;
    return -1;
}

static int bp_open(bp *b, const uint8_t *p, size_t length)
{
    const uint8_t *t;
    if (!p || length < 8 + 32 || !eq(p, (const uint8_t *)"bplist00", 8))
        return -1;
    t = p + length - 32;
    b->base = p;
    b->len = length;
    b->osz = t[6];
    b->rsz = t[7];
    b->n = (unsigned)be(t + 8, 8);
    b->top = (unsigned)be(t + 16, 8);
    if (b->osz < 1 || b->osz > 4 || b->rsz < 1 || b->rsz > 4)
        return -1;
    if (b->n == 0 || b->top >= b->n)
        return -1;
    b->off = p + be(t + 24, 8);
    if (b->off < p + 8 || (size_t)(b->off - p) + (size_t)b->n * b->osz > length)
        return -1;
    return 0;
}

static const uint8_t *bp_obj(const bp *b, unsigned idx)
{
    unsigned long off;
    if (idx >= b->n)
        return 0;
    off = be(b->off + (size_t)idx * b->osz, b->osz);
    if (off < 8 || off >= b->len)
        return 0;
    return b->base + off;
}

/* Cuenta de un contenedor/coleccion; deja `body` en el primer byte util. */
static int bp_count(const uint8_t *obj, unsigned *count, const uint8_t **body)
{
    unsigned c;
    if (!obj)
        return -1;
    c = obj[0] & 0x0fu;
    if (c != 0x0f) {
        *count = c;
        *body = obj + 1;
        return 0;
    }
    if ((obj[1] & 0xf0u) != 0x10u)
        return -1;
    {
        unsigned n = 1u << (obj[1] & 0x0fu);
        if (n > 8)
            return -1;
        c = (unsigned)be(obj + 2, n);
    }
    *count = c;
    *body = obj + 2 + (1u << (obj[1] & 0x0fu));
    return 0;
}

static int bp_ref(const bp *b, const uint8_t **p, unsigned *idx)
{
    if (!b->rsz)
        return -1;
    *idx = (unsigned)take(p, b->rsz);
    return *idx < b->n ? 0 : -1;
}

static int bp_uint(const uint8_t *obj, unsigned long *v)
{
    unsigned n;
    if (!obj || (obj[0] & 0xf0u) != 0x10u)
        return -1;
    n = 1u << (obj[0] & 0x0fu);
    if (n > 8)
        return -1;
    *v = be(obj + 1, n);
    return 0;
}

static int bp_i32(const uint8_t *obj, int32_t *v)
{
    unsigned long u;
    if (bp_uint(obj, &u))
        return -1;
    *v = (int32_t)u;
    return 0;
}

static int ascii_eq(const uint8_t *obj, const char *key)
{
    unsigned count, i;
    const uint8_t *body;
    if (!obj || (obj[0] & 0xf0u) != 0x50u)
        return 0;
    if (bp_count(obj, &count, &body))
        return 0;
    for (i = 0; i < count; i++)
        if (!key[i] || (uint8_t)key[i] != body[i])
            return 0;
    return key[count] == '\0';
}

static int bp_str(const uint8_t *obj, char *dst, size_t cap)
{
    unsigned count, i;
    const uint8_t *body;
    if (!obj || (obj[0] & 0xf0u) != 0x50u || cap == 0)
        return -1;
    if (bp_count(obj, &count, &body) || count + 1 > cap)
        return -1;
    for (i = 0; i < count; i++)
        dst[i] = (char)body[i];
    dst[count] = '\0';
    return 0;
}

/* Indice del valor de `key` en el diccionario `dict`, o -1. */
static long bp_get(const bp *b, const uint8_t *dict, const char *key)
{
    unsigned n, i;
    const uint8_t *body, *p;
    if (!dict || (dict[0] & 0xf0u) != 0xd0u)
        return -1;
    if (bp_count(dict, &n, &body))
        return -1;
    p = body;
    for (i = 0; i < n; i++) {
        unsigned k;
        if (bp_ref(b, &p, &k))
            return -1;
        if (ascii_eq(bp_obj(b, k), key)) {
            unsigned v;
            p = body + (size_t)n * b->rsz + (size_t)i * b->rsz;
            if (bp_ref(b, &p, &v))
                return -1;
            return (long)v;
        }
    }
    return -1;
}

static long bp_get_idx(const bp *b, unsigned dict_idx, const char *key)
{
    return bp_get(b, bp_obj(b, dict_idx), key);
}

static int bp_get_u32(const bp *b, unsigned dict_idx, const char *key, uint32_t *out)
{
    long v = bp_get_idx(b, dict_idx, key);
    unsigned long u;
    if (v < 0 || bp_uint(bp_obj(b, (unsigned)v), &u))
        return -1;
    *out = (uint32_t)u;
    return 0;
}

static void clear_screen(altinfo_screen *s)
{
    uint8_t *p = (uint8_t *)s;
    size_t i;
    for (i = 0; i < sizeof(*s); i++)
        p[i] = 0;
}

static int load_view(const bp *b, unsigned idx, altinfo_view *v)
{
    uint8_t *p = (uint8_t *)v;
    size_t i;
    for (i = 0; i < sizeof(*v); i++)
        p[i] = 0;
    if (bp_get_u32(b, idx, "widthPixels", &v->width) ||
        bp_get_u32(b, idx, "heightPixels", &v->height))
        return -1;
    if (bp_get_u32(b, idx, "originXPixels", &v->origin_x) ||
        bp_get_u32(b, idx, "originYPixels", &v->origin_y))
        return -1;
    {
        long safe = bp_get_idx(b, idx, "safeArea");
        if (safe >= 0 && bp_get_u32(b, (unsigned)safe, "widthPixels", &v->safe_w) == 0 &&
            bp_get_u32(b, (unsigned)safe, "heightPixels", &v->safe_h) == 0) {
            if (bp_get_u32(b, (unsigned)safe, "originXPixels", &v->safe_x) ||
                bp_get_u32(b, (unsigned)safe, "originYPixels", &v->safe_y))
                return -1;
        }
    }
    return 0;
}

static int load_screen(const bp *b, unsigned dict, altinfo_screen *out)
{
    long v;
    int32_t tmp;
    clear_screen(out);
    out->present = 1;
    if (bp_get_u32(b, dict, "widthPixels", &out->width) ||
        bp_get_u32(b, dict, "heightPixels", &out->height))
        return -1;
    if (bp_get_u32(b, dict, "maxFPS", &out->fps))
        out->fps = 0;
    if (bp_get_u32(b, dict, "features", &out->features))
        out->features = 0;
    v = bp_get_idx(b, dict, "type");
    if (v >= 0 && bp_i32(bp_obj(b, (unsigned)v), &tmp) == 0)
        out->type = (int)tmp;
    v = bp_get_idx(b, dict, "primaryInputDevice");
    if (v >= 0 && bp_i32(bp_obj(b, (unsigned)v), &tmp) == 0)
        out->primary_input = tmp;
    else
        out->primary_input = -1;
    v = bp_get_idx(b, dict, "initialViewArea");
    if (v >= 0 && bp_i32(bp_obj(b, (unsigned)v), &tmp) == 0)
        out->initial_view_area = tmp;
    else
        out->initial_view_area = -1;
    v = bp_get_idx(b, dict, "uuid");
    if (v < 0 || bp_str(bp_obj(b, (unsigned)v), out->uuid, sizeof(out->uuid)))
        return -1;
    v = bp_get_idx(b, dict, "initialURL");
    if (v >= 0)
        (void)bp_str(bp_obj(b, (unsigned)v), out->initial_url, sizeof(out->initial_url));
    v = bp_get_idx(b, dict, "viewAreas");
    if (v >= 0) {
        const uint8_t *arr = bp_obj(b, (unsigned)v);
        unsigned count, i;
        const uint8_t *body, *p;
        if (arr && (arr[0] & 0xf0u) == 0xa0u && bp_count(arr, &count, &body) == 0) {
            p = body;
            for (i = 0; i < count && i < ALTINFO_MAX_VIEWS; i++) {
                unsigned ref;
                if (bp_ref(b, &p, &ref))
                    break;
                if (load_view(b, ref, &out->view[out->views]) == 0)
                    out->views++;
            }
        }
    }
    return 0;
}

int altinfo_display(const uint8_t *p, size_t length, int index, altinfo_screen *out)
{
    bp b;
    long displays;
    const uint8_t *arr;
    unsigned count;
    const uint8_t *body;
    unsigned ref;

    if (!out)
        return -1;
    clear_screen(out);
    if (bp_open(&b, p, length))
        return -1;
    displays = bp_get_idx(&b, b.top, "displays");
    if (displays < 0)
        return -2;
    arr = bp_obj(&b, (unsigned)displays);
    if (!arr || (arr[0] & 0xf0u) != 0xa0u || bp_count(arr, &count, &body))
        return -1;
    if (index < 0 || (unsigned)index >= count)
        return -2;
    body += (size_t)index * b.rsz;
    if (bp_ref(&b, &body, &ref))
        return -1;
    return load_screen(&b, ref, out);
}

int altinfo_from_plist(const uint8_t *p, size_t length, altinfo_screen *out)
{
    bp b;
    if (!out)
        return -1;
    clear_screen(out);
    if (bp_open(&b, p, length))
        return -1;
    return load_screen(&b, b.top, out);
}

int altinfo_has_key(const uint8_t *p, size_t length, const char *key)
{
    bp b;
    if (bp_open(&b, p, length))
        return 0;
    return bp_get_idx(&b, b.top, key) >= 0 ? 1 : 0;
}

int altinfo_is_cluster(const altinfo_screen *s)
{
    return s && s->present && s->type == 111;
}

/* ------------------------------ emisor ---------------------------------- */

typedef struct {
    uint8_t *out;
    size_t cap;
    uint8_t blob[200][176];
    unsigned blen[200];
    unsigned n;
} bw;

static int bw_add(bw *w, const uint8_t *data, unsigned len)
{
    if (w->n >= 200 || len > 176)
        return -1;
    {
        unsigned i;
        for (i = 0; i < len; i++)
            w->blob[w->n][i] = data[i];
    }
    w->blen[w->n] = len;
    return (int)w->n++;
}

static int bw_int(bw *w, unsigned long v)
{
    uint8_t t[9];
    unsigned n, i;
    if (v <= 0xffu)
        n = 1;
    else if (v <= 0xffffu)
        n = 2;
    else
        n = 4;
    t[0] = (uint8_t)(0x10u | (n == 1 ? 0 : (n == 2 ? 1 : 2)));
    for (i = 0; i < n; i++)
        t[1 + i] = (uint8_t)(v >> (8 * (n - 1 - i)));
    return bw_add(w, t, n + 1);
}

static unsigned slen(const char *s)
{
    unsigned n = 0;
    while (s[n])
        n++;
    return n;
}

/* Una cadena ASCII es UN objeto: marcador (+ contador) y los bytes. */
static int bw_str(bw *w, const char *s)
{
    uint8_t t[176];
    unsigned n = slen(s);
    unsigned hdr, i;
    if (n < 15) {
        t[0] = (uint8_t)(0x50u | n);
        hdr = 1;
    } else if (n <= 0xfdu) {
        t[0] = 0x5fu;
        t[1] = 0x10;
        t[2] = (uint8_t)n;
        hdr = 3;
    } else {
        return -1;
    }
    if (hdr + n > sizeof(t))
        return -1;
    for (i = 0; i < n; i++)
        t[hdr + i] = (uint8_t)s[i];
    return bw_add(w, t, hdr + n);
}

static int bw_arr(bw *w, unsigned n, const int *refs)
{
    uint8_t t[16];
    unsigned i;
    if (n >= 15)
        return -1;
    t[0] = (uint8_t)(0xa0u | n);
    for (i = 0; i < n; i++)
        t[1 + i] = (uint8_t)refs[i];
    return bw_add(w, t, n + 1);
}

static int bw_dict(bw *w, unsigned n, const int *keys, const int *vals)
{
    uint8_t t[32];
    unsigned i;
    if (n >= 15)
        return -1;
    t[0] = (uint8_t)(0xd0u | n);
    for (i = 0; i < n; i++) {
        t[1 + i] = (uint8_t)keys[i];
        t[1 + n + i] = (uint8_t)vals[i];
    }
    return bw_add(w, t, 1 + 2 * n);
}

long altinfo_emit(const altinfo_screen *s, uint8_t *out, size_t cap)
{
    bw w;
    int keys[12], vals[12], nk = 0;
    int uuid, wpx, hpx, fps, feat, type, pin, iva, url, views;
    unsigned written = 0;
    unsigned i;
    static const uint8_t head[8] = {'b', 'p', 'l', 'i', 's', 't', '0', '0'};

    if (!s || !out || cap < 64)
        return -1;
    w.out = out;
    w.cap = cap;
    w.n = 0;

    uuid = bw_str(&w, s->uuid);
    wpx = bw_int(&w, s->width);
    hpx = bw_int(&w, s->height);
    if (uuid < 0 || wpx < 0 || hpx < 0)
        return -1;
    keys[0] = bw_str(&w, "uuid");
    vals[0] = uuid;
    keys[1] = bw_str(&w, "widthPixels");
    vals[1] = wpx;
    keys[2] = bw_str(&w, "heightPixels");
    vals[2] = hpx;
    nk = 3;
    if (s->fps) {
        fps = bw_int(&w, s->fps);
        keys[nk] = bw_str(&w, "maxFPS");
        vals[nk++] = fps;
    }
    if (s->features) {
        feat = bw_int(&w, s->features);
        keys[nk] = bw_str(&w, "features");
        vals[nk++] = feat;
    }
    if (s->type) {
        type = bw_int(&w, (unsigned)s->type);
        keys[nk] = bw_str(&w, "type");
        vals[nk++] = type;
    }
    if (s->primary_input >= 0) {
        pin = bw_int(&w, (unsigned)s->primary_input);
        keys[nk] = bw_str(&w, "primaryInputDevice");
        vals[nk++] = pin;
    }
    if (s->initial_view_area >= 0) {
        iva = bw_int(&w, (unsigned)s->initial_view_area);
        keys[nk] = bw_str(&w, "initialViewArea");
        vals[nk++] = iva;
    }
    if (s->initial_url[0]) {
        url = bw_str(&w, s->initial_url);
        keys[nk] = bw_str(&w, "initialURL");
        vals[nk++] = url;
    }
    if (s->views > 0) {
        int refs[ALTINFO_MAX_VIEWS];
        unsigned vcount = 0;
        for (i = 0; i < (unsigned)s->views && i < ALTINFO_MAX_VIEWS; i++) {
            const altinfo_view *v = &s->view[i];
            int vk[6], vv[6];
            vk[0] = bw_str(&w, "widthPixels");
            vv[0] = bw_int(&w, v->width);
            vk[1] = bw_str(&w, "heightPixels");
            vv[1] = bw_int(&w, v->height);
            vk[2] = bw_str(&w, "originXPixels");
            vv[2] = bw_int(&w, v->origin_x);
            vk[3] = bw_str(&w, "originYPixels");
            vv[3] = bw_int(&w, v->origin_y);
            {
                int sk[4], sv[4];
                sk[0] = bw_str(&w, "widthPixels");
                sv[0] = bw_int(&w, v->safe_w);
                sk[1] = bw_str(&w, "heightPixels");
                sv[1] = bw_int(&w, v->safe_h);
                sk[2] = bw_str(&w, "originXPixels");
                sv[2] = bw_int(&w, v->safe_x);
                sk[3] = bw_str(&w, "originYPixels");
                sv[3] = bw_int(&w, v->safe_y);
                vk[4] = bw_str(&w, "safeArea");
                vv[4] = bw_dict(&w, 4, sk, sv);
            }
            refs[vcount++] = bw_dict(&w, 5, vk, vv);
        }
        views = bw_arr(&w, vcount, refs);
        keys[nk] = bw_str(&w, "viewAreas");
        vals[nk++] = views;
    }
    {
        int root = bw_dict(&w, (unsigned)nk, keys, vals);
        unsigned off[200];
        unsigned last, i2;
        if (root < 0)
            return -1;
        for (i2 = 0; i2 < 8; i2++)
            out[written++] = head[i2];
        for (i2 = 0; i2 < w.n; i2++) {
            unsigned k;
            off[i2] = written;
            if (written + w.blen[i2] + 200 * 2 + 32 > cap)
                return -1;
            for (k = 0; k < w.blen[i2]; k++)
                out[written + k] = w.blob[i2][k];
            written += w.blen[i2];
        }
        last = written;
        for (i2 = 0; i2 < w.n; i2++) {
            out[written++] = (uint8_t)(off[i2] >> 8);
            out[written++] = (uint8_t)off[i2];
        }
        /* trailer de 32 B: 5 ceros, sortVersion, offsetSize, refSize,
         * numObjects(8), topObject(8), offsetTableOffset(8). */
        for (i2 = 0; i2 < 6; i2++)
            out[written++] = 0;
        out[written++] = 2;            /* offsetIntSize */
        out[written++] = 1;            /* objectRefSize */
        for (i2 = 0; i2 < 7; i2++)
            out[written++] = 0;
        out[written++] = (uint8_t)w.n;
        for (i2 = 0; i2 < 7; i2++)
            out[written++] = 0;
        out[written++] = (uint8_t)root;
        for (i2 = 0; i2 < 4; i2++)
            out[written++] = 0;
        out[written++] = (uint8_t)(last >> 24);
        out[written++] = (uint8_t)(last >> 16);
        out[written++] = (uint8_t)(last >> 8);
        out[written++] = (uint8_t)last;
    }
    return (long)written;
}

/* Bounded read-only selector for incoming SETUP capture. These helpers check
 * object lengths before following refs; a string or bool is not a stream type.
 * It does not infer stream delivery, pairing or a successful SETUP response. */
static int bs_count(const bp *b, const uint8_t *obj, unsigned *count,
                    const uint8_t **body)
{
    unsigned n, i;
    unsigned long value;
    if (!obj || obj < b->base + 8 || obj >= b->off) return -1;
    if ((obj[0] & 15) != 15) {
        *count = obj[0] & 15;
        *body = obj + 1;
        return 0;
    }
    if ((size_t)(b->off - obj) < 2 || (obj[1] & 0xf0) != 0x10) return -1;
    n = 1u << (obj[1] & 15);
    if (n > 8 || (size_t)(b->off - obj) < 2u + n) return -1;
    for (i = 0; i + 4 < n; ++i) if (obj[2 + i]) return -1;
    value = be(obj + 2, n);
    if (value > 0xffffffffUL) return -1;
    *count = (unsigned)value;
    *body = obj + 2 + n;
    return 0;
}

static int bs_key(const bp *b, const uint8_t *obj, const char *key)
{
    unsigned count, i;
    const uint8_t *body;
    if (!obj || (obj[0] & 0xf0) != 0x50 || bs_count(b, obj, &count, &body) ||
        (size_t)(b->off - body) < count) return 0;
    for (i = 0; i < count; ++i) if (!key[i] || body[i] != (uint8_t)key[i]) return 0;
    return key[count] == 0;
}

static long bs_get(const bp *b, unsigned dict, const char *key)
{
    const uint8_t *obj = bp_obj(b, dict), *body, *p;
    unsigned count, i, idx;
    if (!obj || obj >= b->off || (obj[0] & 0xf0) != 0xd0 ||
        bs_count(b, obj, &count, &body) ||
        count > (size_t)(b->off - body) ||
        (size_t)count * (2u * b->rsz) > (size_t)(b->off - body)) return -1;
    for (i = 0; i < count; ++i) {
        p = body + i * b->rsz;
        if (bp_ref(b, &p, &idx)) return -1;
        obj = bp_obj(b, idx);
        if (obj && obj < b->off && bs_key(b, obj, key)) {
            p = body + (count + i) * b->rsz;
            return bp_ref(b, &p, &idx) ? -1 : (long)idx;
        }
    }
    return -1;
}

int altinfo_has_stream_type(const uint8_t *p, size_t length, uint32_t type)
{
    bp b;
    const uint8_t *trailer, *array, *body, *next, *obj;
    unsigned i, count, index, n;
    unsigned long value;
    long streams, value_index;
    if (!p || length < 40 || length > 65536) return 0;
    trailer = p + length - 32;
    /* Reject 64-bit fields that cannot fit this ARMv5 parser before bp_open
     * performs pointer arithmetic; table must precede the trailer. */
    for (i = 0; i < 4; ++i)
        if (trailer[8 + i] || trailer[16 + i] || trailer[24 + i]) return 0;
    value = be(trailer + 24, 8);
    if (value < 8 || value > length - 32) return 0;
    if (bp_open(&b, p, length) || b.n > length ||
        (size_t)b.n * b.osz > length - 32 - value) return 0;
    streams = bs_get(&b, b.top, "streams");
    if (streams < 0) return 0;
    array = bp_obj(&b, (unsigned)streams);
    if (!array || array >= b.off || (array[0] & 0xf0) != 0xa0 ||
        bs_count(&b, array, &count, &body) ||
        count > (size_t)(b.off - body) ||
        (size_t)count * b.rsz > (size_t)(b.off - body)) return 0;
    for (i = 0; i < count; ++i) {
        next = body + i * b.rsz;
        if (bp_ref(&b, &next, &index)) return 0;
        value_index = bs_get(&b, index, "type");
        if (value_index < 0) continue;
        obj = bp_obj(&b, (unsigned)value_index);
        if (!obj || obj >= b.off || (obj[0] & 0xf0) != 0x10) continue;
        n = 1u << (obj[0] & 15);
        if (n > 8 || (size_t)(b.off - obj) < 1u + n) continue;
        if (n > 4) {
            unsigned k;
            int upper_nonzero = 0;
            for (k = 0; k + 4 < n; ++k) if (obj[1 + k]) upper_nonzero = 1;
            if (upper_nonzero) continue;
        }
        if (be(obj + 1, n) == type) return 1;
    }
    return 0;
}
