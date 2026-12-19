/* setup111.c - anade la SEGUNDA entrada (el cuadro) al cuerpo del SETUP de
 * pantalla que la app manda al HU, dejando la entrada del 110 byte a byte.
 *
 * El cuerpo que manda la app es un bplist (ver logs/setup110_body.bin):
 *
 *   { streams: [ { latencyMs:25, uuid:"e5f7a68d-...", type:110,
 *                  streamConnectionID:<64 bits> } ] }
 *
 * No se reescribe nada de lo que ya hay: se copia el fichero entero hasta la
 * tabla de offsets (cabecera + los 12 objetos tal cual) y se anaden CINCO
 * objetos nuevos al final:
 *
 *   12  "b7e6c5a0-2222-4000-8000-000000000002"   (uuid del cuadro)
 *   13  111                                     (type del cuadro)
 *   14  { latencyMs:<el del 110>, uuid:12, type:13,
 *         streamConnectionID:<el del 110> }      (entrada nueva, comparte
 *                                                  los objetos 8 y 11)
 *   15  [ 3, 14 ]                                (streams con DOS entradas)
 *   16  { streams:15 }                           (raiz nueva)
 *
 * y se recalcula la tabla de offsets y el trailer.  Los objetos originales
 * conservan su indice y su contenido: la entrada 110 es exactamente la misma.
 *
 * Devuelve el tamano del cuerpo nuevo, o -1 si el cuerpo no tiene la forma
 * esperada (mejor no tocar nada que adivinar).
 */

#include <stdint.h>

#define S111_MAXOBJ 64
/* El emisor usa offsets de hasta 2 bytes. Limitar antes de sumar tamaÃ±os. */
#define S111_MAX_INPUT 65000

/* Sin libc: el mismo fichero compila en el PC y en el dongle (freestanding). */
static int s_len(const char *s) { int n = 0; while (s[n]) n++; return n; }
static int s_eq(const unsigned char *a, const char *b, int n)
{
    int i;
    for (i = 0; i < n; ++i) if (a[i] != (unsigned char)b[i]) return 0;
    return 1;
}
static void s_mv(unsigned char *d, const unsigned char *s, int n)
{
    int i;
    for (i = 0; i < n; ++i) d[i] = s[i];
}
static void s_zero(unsigned char *d, int n)
{
    int i;
    for (i = 0; i < n; ++i) d[i] = 0;
}


static unsigned be(const unsigned char *p, int n)
{
    unsigned v = 0;
    while (n-- > 0) v = (v << 8) | *p++;
    return v;
}

static void put_be(unsigned char *p, unsigned v, int n)
{
    int i;
    for (i = n - 1; i >= 0; --i) { p[i] = (unsigned char)(v & 0xffu); v >>= 8; }
}

struct bpl {
    const unsigned char *b;
    int n, offsz, refsz, nobj, tbl;
    unsigned top;
};

static int bpl_open(struct bpl *x, const unsigned char *b, int n)
{
    const unsigned char *t;

    if (!b || n < 48 || n > S111_MAX_INPUT || !s_eq(b, "bplist00", 8)) return 0;
    t = b + n - 32;
    x->b = b;
    x->n = n;
    x->offsz = t[6];
    x->refsz = t[7];
    /* No truncar silenciosamente los 32 bits altos de campos de 64 bits. */
    if (be(t + 8, 4) || be(t + 16, 4) || be(t + 24, 4)) return 0;
    x->nobj  = (int)be(t + 12, 4);
    x->top   = be(t + 20, 4);
    x->tbl   = (int)be(t + 28, 4);
    if (x->offsz < 1 || x->offsz > 4 || x->refsz != 1) return 0;
    if (x->nobj <= 0 || x->nobj > S111_MAXOBJ) return 0;
    if (x->tbl <= 8 || x->tbl >= n) return 0;
    if (x->tbl + x->nobj * x->offsz > n - 32) return 0;
    if (x->top >= (unsigned)x->nobj) return 0;
    {
        int i;
        for (i = 0; i < x->nobj; ++i) {
            unsigned o = be(b + x->tbl + i * x->offsz, x->offsz);
            if (o < 8 || o >= (unsigned)x->tbl) return 0;
        }
    }
    return 1;
}

static int bpl_off(const struct bpl *x, int i)
{
    if (i < 0 || i >= x->nobj) return -1;
    return (int)be(x->b + x->tbl + i * x->offsz, x->offsz);
}

/* dict (0xdn) o array (0xan) de hasta max elementos.  Para un array solo se
 * rellenan vals.  Conteo extendido (n=0xf) no se soporta: -1. */
static int bpl_container(const struct bpl *x, int i, int *keys, int *vals,
                         int max, int *is_dict)
{
    int o = bpl_off(x, i), m, c, j;

    /* El offset se valida ANTES de leer el marcador: un bplist manipulado no
     * puede hacer que se lea fuera del buffer. */
    if (o < 8 || o >= x->tbl) return -1;
    m = x->b[o];
    c = m & 0x0f;
    if (c == 0x0f) return -1;
    if (m >> 4 == 0xd) {
        if (c > max || o + 1 + 2 * c > x->tbl) return -1;
        for (j = 0; j < c; ++j) keys[j] = x->b[o + 1 + j];
        for (j = 0; j < c; ++j) vals[j] = x->b[o + 1 + c + j];
        *is_dict = 1;
        return c;
    }
    if (m >> 4 == 0xa) {
        if (c > max || o + 1 + c > x->tbl) return -1;
        for (j = 0; j < c; ++j) vals[j] = x->b[o + 1 + j];
        *is_dict = 0;
        return c;
    }
    return -1;
}

static int obj_is_str(const struct bpl *x, int i, const char *s)
{
    int o = bpl_off(x, i), len, hl;
    const unsigned char *p;

    if (o < 8 || o >= x->tbl || (x->b[o] >> 4) != 0x5) return 0;
    if ((x->b[o] & 0x0f) != 0x0f) { len = x->b[o] & 0x0f; hl = 1; }
    else {
        if (o + 2 >= x->tbl || x->b[o + 1] != 0x10) return 0;
        len = x->b[o + 2];
        hl = 3;
    }
    p = x->b + o + hl;
    if (o + hl + len > x->tbl) return 0;
    return len == s_len(s) && s_eq(p, s, len);
}

static int bpl_u64(const struct bpl *x, int index, uint64_t *value)
{
    int o = bpl_off(x, index), bytes, i;
    uint64_t v = 0;
    if (o < 8 || o >= x->tbl || (x->b[o] & 0xf0) != 0x10 ||
        (x->b[o] & 0x0f) > 3) return 0;
    bytes = 1 << (x->b[o] & 0x0f);
    if (o + 1 + bytes > x->tbl) return 0;
    for (i = 0; i < bytes; ++i) v = (v << 8) | x->b[o + 1 + i];
    *value = v;
    return 1;
}

/* `cid111` != 0: la entrada del cuadro lleva su PROPIO streamConnectionID en
 * vez de compartir el del 110.  Hace falta cuando las dos entradas viajan en
 * el mismo SETUP (el relay del telefono deriva su clave de ese CID, y el coche
 * la del suyo): dos flujos con el mismo CID colisionan.  Con 0 se mantiene el
 * comportamiento historico (compartido), que es lo que usa s111_build_vc como
 * paso intermedio. */
static int s111_add_impl(const unsigned char *in, int n, unsigned char *out, int cap,
                         const char *uuid, uint64_t cid111)
{
    struct bpl x;
    int keys[8], vals[8], ekeys[8], evals[8];
    int isd = 0, cnt, ecnt, i;
    int ref_streams = -1, ref_arr = -1, ref_entry = -1;
    int k_lat = -1, k_uuid = -1, k_type = -1, k_conn = -1;
    int v_lat = -1, v_conn = -1, v_type = -1;
    uint64_t original_cid, original_type;
    int offs[S111_MAXOBJ + 9], nn, newstr, newint, newcid = -1, newdict, newarr, newroot;
    int ulen, hlen, o, end, offsz, pos, i2;

    if (!in || !out || !uuid || cap <= 0 || !bpl_open(&x, in, n)) return -1;
    if ((uintptr_t)out >= (uintptr_t)in ?
        (uintptr_t)out - (uintptr_t)in < (uintptr_t)n :
        (uintptr_t)in - (uintptr_t)out < (uintptr_t)cap) return -1;

    cnt = bpl_container(&x, (int)x.top, keys, vals, 8, &isd);
    if (cnt != 1 || !isd) return -1;   /* la raiz es { streams: [...] } y nada mas:
                                        * reescribirla con mas claves las perderia */
    for (i = 0; i < cnt; ++i)
        if (obj_is_str(&x, keys[i], "streams")) { ref_streams = keys[i]; ref_arr = vals[i]; break; }
    if (ref_streams < 0) return -1;

    cnt = bpl_container(&x, ref_arr, keys, vals, 8, &isd);
    if (cnt != 1 || isd) return -1;
    ref_entry = vals[0];

    ecnt = bpl_container(&x, ref_entry, ekeys, evals, 8, &isd);
    if (ecnt != 4 || !isd) return -1;
    for (i = 0; i < ecnt; ++i) {
        if (evals[i] >= x.nobj) return -1;
        if (obj_is_str(&x, ekeys[i], "latencyMs")) {
            if (k_lat >= 0) return -1;
            k_lat = ekeys[i]; v_lat = evals[i];
        } else if (obj_is_str(&x, ekeys[i], "uuid")) {
            if (k_uuid >= 0) return -1;
            k_uuid = ekeys[i];
        } else if (obj_is_str(&x, ekeys[i], "type")) {
            if (k_type >= 0) return -1;
            k_type = ekeys[i]; v_type = evals[i];
        } else if (obj_is_str(&x, ekeys[i], "streamConnectionID")) {
            if (k_conn >= 0) return -1;
            k_conn = ekeys[i]; v_conn = evals[i];
        } else return -1;
    }
    if (k_lat < 0 || k_uuid < 0 || k_type < 0 || k_conn < 0) return -1;
    if (v_lat < 0 || v_conn < 0 || v_type < 0 ||
        !bpl_u64(&x, v_type, &original_type) || original_type != 110 ||
        !bpl_u64(&x, v_conn, &original_cid) || !original_cid ||
        (cid111 && cid111 == original_cid)) return -1;

    /* Los cinco objetos nuevos van detras de los 12 del stock. */
    for (ulen = 0; ulen <= 255 && uuid[ulen]; ++ulen) {}
    if (ulen <= 0 || ulen > 255) return -1;
    /* La segunda entrada comparte el CID del 110: s111_build_vc usa este
     * cuerpo como paso intermedio y despues se queda solo con la entrada 111
     * dandole un CID nuevo (ver su comentario). */
    newstr = x.nobj;
    newint = newstr + 1;
    if (cid111) newcid = newint + 1;
    newdict = newint + (cid111 ? 2 : 1);
    newarr = newdict + 1;
    newroot = newarr + 1;
    nn = newroot + 1;
    if (nn > 255) return -1;                     /* refsz = 1 */

    hlen = ulen < 15 ? 1 : 3;
    o = x.tbl;                                   /* donde acaban los objetos */
    offs[newstr] = o; o += hlen + ulen;
    offs[newint] = o; o += 2;                    /* 0x10, 111            */
    if (cid111) { offs[newcid] = o; o += 9; }    /* 0x13 + 8 B del CID    */
    offs[newdict] = o; o += 1 + 8;               /* 0xd4 + 4 claves + 4  */
    offs[newarr] = o; o += 3;                    /* 0xa2 + 2 refs        */
    offs[newroot] = o; o += 3;                   /* 0xd1 + clave + valor */
    end = o;
    offsz = end < 256 ? 1 : 2;

    if (end + nn * offsz + 32 > cap) return -1;

    s_mv(out, in, x.tbl);            /* cabecera + objetos 0..11 */
    for (i = 0; i < x.nobj; ++i) offs[i] = bpl_off(&x, i);

    /* 12: uuid del cuadro */
    pos = offs[newstr];
    if (ulen < 15) { out[pos++] = (unsigned char)(0x50 | ulen); }
    else { out[pos++] = 0x5f; out[pos++] = 0x10; out[pos++] = (unsigned char)ulen; }
    s_mv(out + pos, (const unsigned char *)uuid, ulen);
    /* 13: type 111 */
    pos = offs[newint];  out[pos++] = 0x10; out[pos++] = 111;
    /* 14 (solo con CID propio): streamConnectionID del cuadro */
    if (cid111) {
        pos = offs[newcid]; out[pos++] = 0x13;
        for (i = 0; i < 8; ++i) out[pos++] = (unsigned char)(cid111 >> (56 - 8 * i));
    }
    /* 14/15: entrada del cuadro (comparte latencyMs; uuid y type nuevos) */
    pos = offs[newdict]; out[pos++] = 0xd4;
    out[pos++] = (unsigned char)k_lat;  out[pos++] = (unsigned char)k_uuid;
    out[pos++] = (unsigned char)k_type; out[pos++] = (unsigned char)k_conn;
    out[pos++] = (unsigned char)v_lat;  out[pos++] = (unsigned char)newstr;
    out[pos++] = (unsigned char)newint;
    out[pos++] = (unsigned char)(cid111 ? newcid : v_conn);
    /* 15: streams con las DOS entradas: la del 110 intacta + la nueva */
    pos = offs[newarr]; out[pos++] = 0xa2;
    out[pos++] = (unsigned char)ref_entry; out[pos++] = (unsigned char)newdict;
    /* 16: raiz { streams:15 } */
    pos = offs[newroot]; out[pos++] = 0xd1;
    out[pos++] = (unsigned char)ref_streams; out[pos++] = (unsigned char)newarr;

    for (i2 = 0; i2 < nn; ++i2) put_be(out + end + i2 * offsz, (unsigned)offs[i2], offsz);

    s_zero(out + end + nn * offsz, 32);
    {
        unsigned char *t = out + end + nn * offsz;
        t[6] = (unsigned char)offsz;
        t[7] = 1;
        put_be(t + 8, (unsigned)nn, 8);
        put_be(t + 16, (unsigned)newroot, 8);
        put_be(t + 24, (unsigned)end, 8);
    }
    return end + nn * offsz + 32;
}

int s111_add_vc(const unsigned char *in, int n, unsigned char *out, int cap,
                const char *uuid)
{
    return s111_add_impl(in, n, out, cap, uuid, 0);
}

/* Igual, pero la entrada del cuadro recibe su propio CID: es la forma que va
 * en el SETUP con dos entradas (110 + 111). */
int s111_add_vc_cid(const unsigned char *in, int n, unsigned char *out, int cap,
                    const char *uuid, uint64_t cid111)
{
    if (!cid111) return -1;
    return s111_add_impl(in, n, out, cap, uuid, cid111);
}

/* Construye un plist de UNA sola entrada 111 a partir del SETUP 110.
 * No modifica la entrada original ni comparte su CID.  No envia nada. */
int s111_build_vc(const unsigned char *in, int n, unsigned char *out, int cap,
                  const char *uuid, uint64_t cid)
{
    struct bpl x, y;
    int keys[8], vals[8], isd, count, i, arr = -1, entry, cidref = -1;
    int table, top, old_count, offset, width, new_size, found_type = 0;
    uint64_t old_cid = 0;
    unsigned char *trailer;

    if (!in || !out || !uuid || !cid || n <= 0 || cap <= 0) return -1;
    /* Rechazar tambien buffers parcialmente solapados. */
    if ((uintptr_t)out >= (uintptr_t)in ?
        (uintptr_t)out - (uintptr_t)in < (uintptr_t)n :
        (uintptr_t)in - (uintptr_t)out < (uintptr_t)cap) return -1;
    if (!bpl_open(&x, in, n)) return -1;
    /* The captured stock request starts with object0, a one-entry root dict.
     * AirTunes210.81 receivers may read byte8 as the root, ignoring the
     * trailer top-object index. Refuse other input layouts rather than leave
     * an old type110 root active for such a receiver. */
    if (x.top != 0 || bpl_off(&x, 0) != 8 || in[8] != 0xd1) return -1;
    count = bpl_container(&x, (int)x.top, keys, vals, 8, &isd);
    if (count != 1 || !isd || !obj_is_str(&x, keys[0], "streams")) return -1;
    arr = vals[0];
    count = bpl_container(&x, arr, keys, vals, 8, &isd);
    if (count != 1 || isd) return -1;
    entry = vals[0];
    count = bpl_container(&x, entry, keys, vals, 8, &isd);
    if (count != 4 || !isd) return -1;
    for (i = 0; i < count; ++i) {
        if (obj_is_str(&x, keys[i], "streamConnectionID")) {
            if (cidref >= 0) return -1;
            cidref = vals[i];
        }
        if (obj_is_str(&x, keys[i], "type")) {
            int t = bpl_off(&x, vals[i]);
            if (t <= 0 || t + 2 > x.tbl || in[t] != 0x10 || in[t + 1] != 110)
                return -1;
            ++found_type;
        }
    }
    if (found_type != 1 || cidref < 0 || cidref >= x.nobj) return -1;
    offset = bpl_off(&x, cidref);
    if (offset <= 0 || offset >= x.tbl || in[offset] != 0x13 || offset + 9 > x.tbl)
        return -1;
    for (i = 0; i < 8; ++i) old_cid = (old_cid << 8) | in[offset + 1 + i];
    if (!old_cid || old_cid == cid) return -1;

    new_size = s111_add_vc(in, n, out, cap, uuid);
    if (new_size < 0 || !bpl_open(&y, out, new_size)) return -1;
    old_count = x.nobj;
    /* El array temporal contiene [110,111]; se deja solo 111 y se anade
     * un objeto entero nuevo para el CID, antes de la tabla de offsets. */
    offset = bpl_off(&y, old_count + 3);
    if (offset <= 0 || offset + 3 > y.tbl || out[offset] != 0xa2) return -1;
    out[offset] = 0xa1;
    out[offset + 1] = (unsigned char)(old_count + 2);
    offset = bpl_off(&y, old_count + 2);
    if (offset <= 0 || offset + 9 > y.tbl || out[offset] != 0xd4) return -1;
    out[offset + 8] = (unsigned char)y.nobj;
    table = y.tbl;
    width = table + 9 < 256 ? 1 : 2;
    if (y.nobj + 1 > 255 || table + 9 + (int)(y.nobj + 1) * width + 32 > cap)
        return -1;
    /* Guardar los offsets antes de sobrescribir la tabla anterior. */
    {
        unsigned offsets[S111_MAXOBJ + 9];
        for (i = 0; i < y.nobj; ++i) offsets[i] = (unsigned)bpl_off(&y, i);
        offsets[y.nobj] = (unsigned)table;
        out[table] = 0x13;
        for (i = 0; i < 8; ++i) out[table + 1 + i] = (unsigned char)(cid >> (56 - 8 * i));
        top = table + 9;
        for (i = 0; i <= y.nobj; ++i) put_be(out + top + i * width, offsets[i], width);
    }
    trailer = out + top + (y.nobj + 1) * width;
    s_zero(trailer, 32);
    trailer[6] = (unsigned char)width;
    trailer[7] = 1;
    put_be(trailer + 8, (unsigned)y.nobj + 1, 8);
    /* Both a standards-compliant reader and a byte8-root reader must see
     * the sole type111 stream. Only the private output root is redirected;
     * input bytes, original stream110 object and its CID remain untouched. */
    out[8] = 0xd1;
    out[9] = in[9];
    out[10] = (unsigned char)(old_count + 3);
    put_be(trailer + 16, 0, 8);
    put_be(trailer + 24, (unsigned)top, 8);
    return (int)(trailer - out) + 32;
}

/* Entero no negativo de un objeto del bplist (marcador 0x10..0x13). */
static int bpl_uint(const struct bpl *x, int i, unsigned *out)
{
    int o = bpl_off(x, i);
    unsigned char m;

    if (o < 8 || o >= x->tbl) return 0;
    m = x->b[o];
    if ((m & 0xf0) != 0x10) return 0;
    switch (m & 0x0f) {
    case 1: if (o + 2 >= x->tbl) return 0; *out = be(x->b + o + 1, 2); return 1;
    case 2: if (o + 4 >= x->tbl) return 0; *out = be(x->b + o + 1, 4); return 1;
    case 0: if (o + 1 >= x->tbl) return 0; *out = x->b[o + 1]; return 1;
    }
    return 0;
}

/* Lee la respuesta del HU a un SETUP de pantalla:
 *   { streams: [ { dataPort:<n>, type:<n> }, ... ] }
 * Devuelve 1 si encontro al menos un dataPort, y deja en p110/p111 el de cada
 * tipo (0 si ese tipo no vino).  Es el mismo parser que usa el transformador,
 * asi que no hay un segundo decodificador que pueda discrepar. */
int s111_ports(const unsigned char *in, int n, unsigned *p110, unsigned *p111)
{
    struct bpl x;
    int keys[8], vals[8], ek[8], ev[8];
    int i, k, cnt, ec, isd, ref_arr = -1, found = 0;

    *p110 = 0;
    *p111 = 0;
    if (!bpl_open(&x, in, n)) return 0;
    cnt = bpl_container(&x, (int)x.top, keys, vals, 8, &isd);
    if (cnt < 1 || !isd) return 0;
    for (i = 0; i < cnt; ++i)
        if (obj_is_str(&x, keys[i], "streams")) { ref_arr = vals[i]; break; }
    if (ref_arr < 0) return 0;
    cnt = bpl_container(&x, ref_arr, keys, vals, 8, &isd);
    if (cnt <= 0 || isd) return 0;
    for (i = 0; i < cnt; ++i) {
        unsigned port = 0, type = 0;
        int has_port = 0, has_type = 0;

        ec = bpl_container(&x, vals[i], ek, ev, 8, &isd);
        if (ec <= 0 || !isd) continue;
        for (k = 0; k < ec; ++k) {
            if (obj_is_str(&x, ek[k], "dataPort")) has_port = bpl_uint(&x, ev[k], &port);
            else if (obj_is_str(&x, ek[k], "type")) has_type = bpl_uint(&x, ev[k], &type);
        }
        if (!has_port || !has_type || port == 0) continue;
        if (type == 110) { *p110 = port; found = 1; }
        else if (type == 111) { *p111 = port; found = 1; }
    }
    return found;
}
