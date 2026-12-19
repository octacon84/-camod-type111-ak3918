/* phone111.c - traslada al /info del iPhone el descriptor del cuadro que
 * publica el coche.
 *
 * METODO (el del V851, `capture_car_info` + `augment_info`):
 *   el coche declara el cuadro en el array `displays` de SU /info (entrada con
 *   `type` 111, su uuid, su geometria y sus `viewAreas`).  El dongle guarda esa
 *   entrada y la publica en el /info que manda al telefono.  No se reconstruye
 *   a mano ni se rellenan huecos: si el cuadro cambia de areas, de resolucion o
 *   de URL, viaja tal cual.  Este modulo hace la copia por BYTES, no por
 *   campos: recorre el subgrafo de objetos de la entrada (dicts, arrays,
 *   cadenas, enteros, dicts anidados...) y lo reemite en el plist de salida
 *   remapeando las referencias.  Todo lo que el coche ponga dentro del
 *   descriptor llega al telefono, aunque este codigo no sepa que existe.
 *
 *   Las CAPABILITIES van aparte, como en el V851 (`merge_features`): son los
 *   tokens que el receptor acepta (`enabledFeatures`) y se declaran por su
 *   nombre, no se deducen del descriptor.  Aqui solo se anaden los que el
 *   coche concedio en SU respuesta de SETUP (`p111_car_tokens`), nunca una
 *   pareja fija: si el coche no los dio, no se inventan.
 *
 * Que NO se toca:
 *   - los objetos que ya trae el /info (se copian uno a uno, mismo orden), asi
 *     que la pantalla principal del dongle sale identica;
 *   - si `displays` ya trae una entrada type 111, no se anade nada;
 *   - sin captura del /info del coche no se hace NADA (no hay descriptor que
 *     trasladar y no se inventa uno).
 *
 * Anchos: el numero de objetos decide el ancho de las referencias y de la
 * tabla.  Se construye primero con 1 byte y, si el total pasa de 255 objetos
 * (o de 255 B de offsets), se reemite todo con 2 bytes.  No basta con cambiar
 * el trailer: hay que reemitir TODOS los contenedores del original.
 *
 * Sin libc: el mismo fichero compila en el PC y en el dongle.
 *
 *   int p111_car_tokens(const unsigned char *car, int cn);
 *      bit0 = el coche concede `altScreen`, bit1 = `viewAreas`.  0 si no hay
 *      `enabledFeatures` o no se entiende el plist.
 *
 *   int p111_parse_tokens(const char *s, int n);
 *      los mismos bits, pero desde TEXTO de `/usr/data/diag/car111.tokens`
 *      (banco: con el iPhone en casa no hay coche que los conceda).  Acepta
 *      los nombres (`altScreen`, `viewAreas`) o un decimal 0..3; 0 si no hay.
 *
 *   int p111_info(const unsigned char *phone, int pn,
 *                 const unsigned char *car, int cn, int tokens,
 *                 unsigned char *out, int cap);
 *      > 0  cuerpo nuevo en `out` (longitud devuelta)
 *        0  nada que hacer (ya anuncia el cuadro y las capabilities, o no hay
 *           descriptor del coche que trasladar)
 *       -1  no aplicable (no es un /info, no cabe, plist raro, ...)
 */
#define P111_MAXOBJ   1024
#define P111_MAXW    12288              /* descriptor real del coche (~2,4 KB) */
#define P111_MAXNEW    512
#define P111_TOK_ALT      1             /* bit0: altScreen  */
#define P111_TOK_VIEWS    2             /* bit1: viewAreas  */

struct pb {
    const unsigned char *b;
    int n;
    int offsz;
    int refsz;
    unsigned nobj;
    unsigned top;
    unsigned tbl;
};

static int p111_len(const char *s) { int n = 0; while (s[n]) n++; return n; }

/* Entero de 8 bytes big-endian del trailer (los valores caben en unsigned). */
static unsigned rd64(const unsigned char *p)
{
    return ((unsigned)p[4] << 24) | ((unsigned)p[5] << 16) |
           ((unsigned)p[6] << 8) | (unsigned)p[7];
}

static int pb_open(struct pb *x, const unsigned char *b, int n)
{
    const unsigned char *t;
    if (!b || n < 48) return 0;
    if (!(b[0] == 'b' && b[1] == 'p' && b[2] == 'l' && b[3] == 'i' &&
          b[4] == 's' && b[5] == 't' && b[6] == '0' && b[7] == '0')) return 0;
    t = b + n - 32;
    x->b = b;
    x->n = n;
    x->offsz = t[6];
    x->refsz = t[7];
    x->nobj = rd64(t + 8);
    x->top  = rd64(t + 16);
    x->tbl  = rd64(t + 24);
    if (x->offsz < 1 || x->offsz > 4) return 0;
    if (x->refsz < 1 || x->refsz > 2) return 0;
    if (x->nobj < 1 || x->nobj > P111_MAXOBJ) return 0;
    if (x->top >= x->nobj) return 0;
    if (x->tbl < 8 || x->tbl + x->nobj * (unsigned)x->offsz > (unsigned)n) return 0;
    return 1;
}

static unsigned pb_off(const struct pb *x, unsigned i)
{
    const unsigned char *p = x->b + x->tbl + i * (unsigned)x->offsz;
    unsigned v = 0;
    int k;
    for (k = 0; k < x->offsz; k++) v = (v << 8) | p[k];
    return v;
}

static unsigned rd_ref(const struct pb *x, const unsigned char *p)
{
    unsigned v = 0;
    int k;
    for (k = 0; k < x->refsz; k++) v = (v << 8) | p[k];
    return v;
}

/* Cabecera del contenedor o de la cadena extendida: bytes de cabecera y
 * cuenta.  La cuenta extendida es un objeto entero (0x10/0x11/0x12), asi que
 * puede ocupar 1, 2 o 4 bytes de valor: el oemIcon real son 4410 B. */
static int pb_count(const struct pb *x, unsigned o, unsigned *cnt)
{
    unsigned p, v = 0, k;
    if ((x->b[o] & 15) != 15) { *cnt = x->b[o] & 15; return 1; }
    if (o + 2 >= (unsigned)x->n) return -1;
    if ((x->b[o + 1] >> 4) != 0x1) return -1;
    p = (unsigned)(x->b[o + 1] & 15) + 1u;
    if (p > 4) return -1;
    if (o + 2 + p > (unsigned)x->n) return -1;
    for (k = 0; k < p; k++) v = (v << 8) | x->b[o + 2 + k];
    *cnt = v;
    return (int)(2 + p);
}

/* Tipo y longitud del objeto i.  kind: 0 copia literal, 1 array, 2 dict. */
static int obj_info(const struct pb *x, unsigned i, int *kind, unsigned *cnt, int *hl)
{
    unsigned o = pb_off(x, i);
    unsigned char m;
    int len, h;

    if (o >= (unsigned)x->n) return -1;
    m = x->b[o];
    *kind = 0; *cnt = 0; *hl = 0;
    switch (m >> 4) {
    case 0x0: len = 1; break;                       /* null / false / true */
    case 0x1: {                                     /* entero */
        int p = 1 << (m & 15);                      /* 1, 2, 4 u 8 bytes */
        if (p > 8) return -1;
        len = 1 + p;
        break;
    }
    case 0x2: {                                     /* real */
        int p = 1 << (m & 15);
        len = 1 + p;
        break;
    }
    case 0x3: len = 9; break;                       /* fecha */
    case 0x4: case 0x5: case 0x6: {                 /* data / ascii / utf16 */
        h = pb_count(x, o, cnt);
        if (h < 0) return -1;
        *hl = h;
        len = h + (int)(*cnt) * ((m >> 4) == 6 ? 2 : 1);
        break;
    }
    case 0x8: len = 2 + (m & 15); break;            /* uid */
    case 0xa: case 0xc: {                           /* array / set */
        h = pb_count(x, o, cnt);
        if (h < 0) return -1;
        *kind = 1; *hl = h;
        len = h + (int)(*cnt) * x->refsz;
        break;
    }
    case 0xd: {                                     /* dict */
        h = pb_count(x, o, cnt);
        if (h < 0) return -1;
        *kind = 2; *hl = h;
        len = h + (int)(*cnt) * 2 * x->refsz;
        break;
    }
    default: return -1;
    }
    if (o + (unsigned)len > (unsigned)x->n) return -1;
    return len;
}

/* ¿el objeto i es la cadena ascii `want`?  (unica comparacion que se usa) */
static int pb_str_eq(const struct pb *x, unsigned i, const char *want)
{
    unsigned o = pb_off(x, i), l;
    int hl, k, wl = p111_len(want);
    if (i >= x->nobj || o >= (unsigned)x->n || (x->b[o] >> 4) != 0x5) return 0;
    hl = pb_count(x, o, &l);
    if (hl < 0 || (int)l != wl) return 0;
    if (o + (unsigned)hl + l > (unsigned)x->n) return 0;
    for (k = 0; k < wl; k++)
        if (x->b[o + (unsigned)hl + (unsigned)k] != (unsigned char)want[k]) return 0;
    return 1;
}

/* Valor del objeto i si es un entero que cabe en int. */
static int pb_int(const struct pb *x, unsigned i, int *v)
{
    unsigned o = pb_off(x, i), n;
    int k;
    if (i >= x->nobj || o >= (unsigned)x->n || (x->b[o] >> 4) != 0x1) return 0;
    n = 1u << (x->b[o] & 15);
    if (n > 4 || o + 1 + n > (unsigned)x->n) return 0;
    *v = 0;
    for (k = 0; k < (int)n; k++) *v = (*v << 8) | x->b[o + 1 + (unsigned)k];
    return 1;
}

/* Referencias de un array (part 0) o de un dict (1 = claves, 2 = valores). */
static int pb_refs(const struct pb *x, unsigned i, unsigned *out, int max, int part)
{
    unsigned o = pb_off(x, i), cnt;
    int hl, k;
    unsigned char kind;
    if (i >= x->nobj || o >= (unsigned)x->n) return -1;
    kind = x->b[o] >> 4;
    if (kind != 0xa && kind != 0xd) return -1;
    if (kind == 0xa && part != 0) return -1;
    hl = pb_count(x, o, &cnt);
    if (hl < 0) return -1;
    if ((int)cnt > max) return -1;
    if (o + (unsigned)hl + cnt * (kind == 0xd ? 2u : 1u) * (unsigned)x->refsz >
        (unsigned)x->n) return -1;
    for (k = 0; k < (int)cnt; k++) {
        const unsigned char *p = x->b + o + (unsigned)hl +
            ((kind == 0xd && part == 2) ? cnt * (unsigned)x->refsz : 0u) +
            (unsigned)k * (unsigned)x->refsz;
        out[k] = rd_ref(x, p);
    }
    return (int)cnt;
}

/* --- escritor de los objetos nuevos ------------------------------------- */

/* Estatico a proposito: con el buffer y la tabla de offsets son ~13 KB y no
 * conviene tenerlo en la pila del proceso.  Es de un solo uso, no reentrante. */
struct w {
    unsigned char buf[P111_MAXW];
    int len;
    unsigned base;
    unsigned nadd;
    unsigned offs[P111_MAXNEW];
    int refsz;                         /* ancho con el que se escriben las refs */
    int fail;
};

static int w_new(struct w *w)
{
    if (w->fail || w->nadd >= P111_MAXNEW) { w->fail = 1; return -1; }
    w->offs[w->nadd] = (unsigned)w->len;
    return (int)(w->base + w->nadd++);
}

static void w_put(struct w *w, const unsigned char *p, int n)
{
    int k;
    if (w->fail) return;
    if (n < 0 || w->len + n > (int)sizeof w->buf) { w->fail = 1; return; }
    for (k = 0; k < n; k++) w->buf[w->len + k] = p[k];
    w->len += n;
}

static void w_ref(struct w *w, unsigned v)
{
    unsigned char c[2];
    int k;
    for (k = w->refsz - 1; k >= 0; k--) { c[k] = (unsigned char)v; v >>= 8; }
    w_put(w, c, w->refsz);
}

static int w_str(struct w *w, const char *s)
{
    unsigned char t[3];
    int n = p111_len(s), idx = w_new(w);
    if (idx < 0) return -1;
    if (n < 15) { t[0] = (unsigned char)(0x50 | n); w_put(w, t, 1); }
    else { t[0] = 0x5f; t[1] = 0x10; t[2] = (unsigned char)n; w_put(w, t, 3); }
    w_put(w, (const unsigned char *)s, n);
    return w->fail ? -1 : idx;
}

static int w_hdr(struct w *w, unsigned char marker, unsigned cnt)
{
    unsigned char t[3];
    int idx = w_new(w);
    if (idx < 0) return -1;
    if (cnt < 15) { t[0] = (unsigned char)(marker | cnt); w_put(w, t, 1); }
    else { t[0] = (unsigned char)(marker | 15); t[1] = 0x10; t[2] = (unsigned char)cnt;
           w_put(w, t, 3); }
    return w->fail ? -1 : idx;
}

static int w_arr(struct w *w, const unsigned *refs, int cnt)
{
    int idx = w_hdr(w, 0xa0, (unsigned)cnt), i;
    if (idx < 0) return -1;
    for (i = 0; i < cnt; i++) w_ref(w, refs[i]);
    return w->fail ? -1 : idx;
}

static int w_dict(struct w *w, const unsigned *keys, const unsigned *vals, int cnt)
{
    int idx = w_hdr(w, 0xd0, (unsigned)cnt), i;
    if (idx < 0) return -1;
    for (i = 0; i < cnt; i++) w_ref(w, keys[i]);
    for (i = 0; i < cnt; i++) w_ref(w, vals[i]);
    return w->fail ? -1 : idx;
}

static void put_be(unsigned char *p, unsigned v, int sz)
{
    int k;
    for (k = sz - 1; k >= 0; k--) { p[k] = (unsigned char)v; v >>= 8; }
}

/* --- copia del descriptor real del coche --------------------------------
 *
 * Copia el subgrafo de objetos alcanzable desde `idx` (del plist del coche) al
 * espacio nuevo del plist de salida, y devuelve su indice nuevo.  Los escalares
 * (enteros, cadenas, data, fechas, bool, uid) se copian byte a byte; los
 * contenedores se reemiten con referencias al espacio nuevo.  `memo` evita
 * duplicar objetos compartidos (las claves de un dict, por ejemplo).
 */
static unsigned g_graft_old[P111_MAXNEW], g_graft_new[P111_MAXNEW];
static int g_graft_n;

#define P111_GRAFT_REFS 160

static int graft(struct pb *x, struct w *w, unsigned idx, int depth)
{
    unsigned o, cnt;
    int kind, hl, len, k, nref, j, q, refpos;
    int child[P111_GRAFT_REFS];

    if (idx >= x->nobj || depth > 8 || w->fail) return -1;
    for (k = 0; k < g_graft_n; k++)
        if (g_graft_old[k] == idx) return (int)g_graft_new[k];

    len = obj_info(x, idx, &kind, &cnt, &hl);
    if (len < 0) return -1;
    o = pb_off(x, idx);
    k = w_new(w);
    if (k < 0) return -1;
    if (g_graft_n >= (int)(sizeof g_graft_old / sizeof g_graft_old[0])) { w->fail = 1; return -1; }
    g_graft_old[g_graft_n] = idx;
    g_graft_new[g_graft_n] = (unsigned)k;
    g_graft_n++;

    if (kind == 0) {
        w_put(w, x->b + o, len);
        return w->fail ? -1 : k;
    }
    /* Contenedor: la cabecera va tal cual (la cuenta ya viene dentro) y, JUSTO
     * detras, las referencias.  Su sitio se RESERVA antes de bajar a los hijos:
     * cada hijo se escribe al final del buffer, asi que si se escribieran las
     * referencias despues de recorrerlos, quedarian detras de los hijos y el
     * objeto seria cabecera + hijos + referencias (basura al decodificar). */
    nref = kind == 1 ? (int)cnt : (int)cnt * 2;
    if (nref > P111_GRAFT_REFS) return -1;
    w_put(w, x->b + o, hl);
    refpos = w->len;
    {
        static const unsigned char zero = 0;
        for (j = 0; j < nref * w->refsz; j++) w_put(w, &zero, 1);
    }
    if (w->fail) return -1;
    for (j = 0; j < nref; j++) {
        unsigned c = rd_ref(x, x->b + o + (unsigned)hl + (unsigned)j * (unsigned)x->refsz);
        child[j] = graft(x, w, c, depth + 1);
        if (child[j] < 0) return -1;
    }
    for (j = 0; j < nref; j++) {              /* ya se sabe cada indice */
        unsigned v = (unsigned)child[j];
        for (q = w->refsz - 1; q >= 0; q--) {
            w->buf[refpos + j * w->refsz + q] = (unsigned char)v;
            v >>= 8;
        }
    }
    return k;
}

/* Indice de la entrada del cuadro en el plist del coche, o -1.
 * Es la entrada de `displays` cuyo `type` es 111: el cuadro, no la pantalla
 * principal (que no lleva `type`). */
static int car_cluster_display(struct pb *x, unsigned *out)
{
    unsigned keys[96], vals[96], refs[96];
    int cnt, i, j;

    cnt = pb_refs(x, x->top, keys, 96, 1);
    if (cnt < 1) return -1;
    if (pb_refs(x, x->top, vals, 96, 2) != cnt) return -1;
    for (i = 0; i < cnt; i++) {
        int nv;
        if (!pb_str_eq(x, keys[i], "displays")) continue;
        nv = pb_refs(x, vals[i], refs, 96, 0);
        if (nv < 0) return -1;
        for (j = 0; j < nv; j++) {
            unsigned ek[32], ev[32];
            int ec = pb_refs(x, refs[j], ek, 32, 1), t, q;
            if (ec < 0) continue;
            if (pb_refs(x, refs[j], ev, 32, 2) != ec) continue;
            for (q = 0; q < ec; q++)
                if (pb_str_eq(x, ek[q], "type") && pb_int(x, ev[q], &t) && t == 111) {
                    *out = refs[j];
                    return 1;
                }
        }
        return 0;                       /* displays sin type 111 */
    }
    return -1;
}

/* --- capabilities: lo que el coche concedio en SU respuesta de SETUP ----- */
/* Busca `pat` (minusculas) en `s` sin distinguir mayusculas. */
static int p111_has_word(const char *s, int n, const char *pat)
{
    int pl = 0, i, k;

    while (pat[pl]) pl++;
    if (pl <= 0 || n < pl) return 0;
    for (i = 0; i + pl <= n; i++) {
        for (k = 0; k < pl; k++) {
            char a = s[i + k];
            if (a >= 'A' && a <= 'Z') a = (char)(a - 'A' + 'a');
            if (a != pat[k]) break;
        }
        if (k == pl) return 1;
    }
    return 0;
}

int p111_parse_tokens(const char *s, int n)
{
    int i = 0, bits = 0, v = 0, d = 0;

    if (!s || n <= 0) return 0;
    if (p111_has_word(s, n, "altscreen")) bits |= P111_TOK_ALT;
    if (p111_has_word(s, n, "viewareas")) bits |= P111_TOK_VIEWS;
    if (bits) return bits;
    /* Tambien vale un numero: 1 = altScreen, 2 = viewAreas, 3 = los dos. */
    while (i < n && (s[i] == ' ' || s[i] == '\t')) i++;
    for (; i < n; i++) {
        if (s[i] < '0' || s[i] > '9') break;
        v = v * 10 + (s[i] - '0');
        if (++d > 3) return 0;
    }
    if (!d || v < 0 || v > 3) return 0;
    return v;
}

int p111_car_tokens(const unsigned char *car, int cn)
{
    struct pb c;
    unsigned keys[96], vals[96], fr[24];
    int cnt, i, j, bits = 0;

    if (!pb_open(&c, car, cn)) return 0;
    cnt = pb_refs(&c, c.top, keys, 96, 1);
    if (cnt < 1) return 0;
    if (pb_refs(&c, c.top, vals, 96, 2) != cnt) return 0;
    for (i = 0; i < cnt; i++) {
        int fn;
        if (!pb_str_eq(&c, keys[i], "enabledFeatures")) continue;
        fn = pb_refs(&c, vals[i], fr, 24, 0);
        if (fn < 0) continue;
        for (j = 0; j < fn; j++) {
            if (pb_str_eq(&c, fr[j], "altScreen")) bits |= P111_TOK_ALT;
            if (pb_str_eq(&c, fr[j], "viewAreas")) bits |= P111_TOK_VIEWS;
        }
    }
    return bits;
}

/* --- construccion del cuerpo nuevo --------------------------------------
 *
 * `need_disp`: hay que anadir el descriptor del coche a `displays`.
 * `need_feat`: hay que anadir capabilities a `enabledFeatures`.
 */
static int build_out(struct pb *x, struct pb *c, struct w *w,
                     int need_disp, int need_feat, int tokens)
{
    unsigned keys[128], vals[128], rkeys[128], rvals[128];
    unsigned refs[96], nrefs[96], feats[24], frefs[24];
    int cnt, i, j, dval = -1, eval = -1, fn, has_a, has_v, arr;

    cnt = pb_refs(x, x->top, keys, 128, 1);
    if (cnt < 1) return -1;
    if (pb_refs(x, x->top, vals, 128, 2) != cnt) return -1;
    for (i = 0; i < cnt; i++) {
        if (pb_str_eq(x, keys[i], "displays")) dval = (int)vals[i];
        if (pb_str_eq(x, keys[i], "enabledFeatures")) eval = (int)vals[i];
    }
    if (dval < 0) return -1;                  /* sin displays no es el /info */
    for (i = 0; i < cnt; i++) { rkeys[i] = keys[i]; rvals[i] = vals[i]; }

    if (need_disp) {
        unsigned car_idx;
        int nv, vc;
        if (car_cluster_display(c, &car_idx) != 1) return -1;
        nv = pb_refs(x, (unsigned)dval, refs, 96, 0);
        /* Keep one slot for the descriptor appended below. */
        if (nv < 0 || nv >= (int)(sizeof nrefs / sizeof nrefs[0])) return -1;
        vc = graft(c, w, car_idx, 0);
        if (vc < 0) return -1;
        for (i = 0; i < nv; i++) nrefs[i] = refs[i];
        nrefs[nv] = (unsigned)vc;
        arr = w_arr(w, nrefs, nv + 1);
        if (arr < 0) return -1;
        for (i = 0; i < cnt; i++)
            if (pb_str_eq(x, keys[i], "displays")) rvals[i] = (unsigned)arr;
    }

    if (need_feat) {
        fn = 0;
        has_a = has_v = 0;
        if (eval >= 0) {
            fn = pb_refs(x, (unsigned)eval, frefs, 24, 0);
            if (fn < 0) return -1;
            for (j = 0; j < fn; j++) {
                if (pb_str_eq(x, frefs[j], "altScreen")) has_a = 1;
                if (pb_str_eq(x, frefs[j], "viewAreas")) has_v = 1;
            }
        }
        /* The source array may already fill every slot. Reserve both additions
         * before allocating objects or writing the temporary references. */
        if ((unsigned)fn + (((tokens & P111_TOK_ALT) && !has_a) ? 1u : 0u) +
            (((tokens & P111_TOK_VIEWS) && !has_v) ? 1u : 0u) >
            sizeof feats / sizeof feats[0]) return -1;
        if (eval < 0 && cnt >= (int)(sizeof rkeys / sizeof rkeys[0])) return -1;
        for (j = 0; j < fn; j++) feats[j] = frefs[j];
        if ((tokens & P111_TOK_ALT) && !has_a) {
            int s = w_str(w, "altScreen");
            if (s < 0) return -1;
            feats[fn++] = (unsigned)s;
        }
        if ((tokens & P111_TOK_VIEWS) && !has_v) {
            int s = w_str(w, "viewAreas");
            if (s < 0) return -1;
            feats[fn++] = (unsigned)s;
        }
        if (fn <= 0) return -1;
        arr = w_arr(w, feats, fn);
        if (arr < 0) return -1;
        if (eval >= 0) {
            for (i = 0; i < cnt; i++)
                if (pb_str_eq(x, keys[i], "enabledFeatures")) rvals[i] = (unsigned)arr;
        } else {
            int k = w_str(w, "enabledFeatures");
            if (k < 0) return -1;
            rkeys[cnt] = (unsigned)k;
            rvals[cnt] = (unsigned)arr;
            cnt++;
        }
    }
    return w_dict(w, rkeys, rvals, cnt);
}

/* > 0: cuerpo nuevo (longitud), 0: nada que hacer, -1: no aplicable. */
int p111_info(const unsigned char *phone, int pn,
              const unsigned char *car, int cn, int tokens,
              unsigned char *out, int cap)
{
    static struct pb x;
    static struct pb c;
    static struct w w;
    static unsigned offs[P111_MAXOBJ];
    unsigned keys[128], vals[128], refs[96];
    int cnt, i, need_disp = 1, need_feat = 1, root, nadd, refsz2, nn, end, k, r;

    if (!out || cap < 8) return -1;
    if (!pb_open(&x, phone, pn)) return -1;
    cnt = pb_refs(&x, x.top, keys, 128, 1);
    if (cnt < 1) return -1;
    if (pb_refs(&x, x.top, vals, 128, 2) != cnt) return -1;
    {
        int dval = -1, eval = -1, nv;
        for (i = 0; i < cnt; i++) {
            if (pb_str_eq(&x, keys[i], "displays")) dval = (int)vals[i];
            if (pb_str_eq(&x, keys[i], "enabledFeatures")) eval = (int)vals[i];
        }
        if (dval < 0) return -1;              /* sin displays no es el /info */
        nv = pb_refs(&x, (unsigned)dval, refs, 96, 0);
        if (nv < 0) return -1;
        /* El descriptor: solo se anade si el telefono NO lo tiene ya. */
        need_disp = 1;
        for (i = 0; i < nv; i++) {
            unsigned ek[32], ev[32];
            int ec = pb_refs(&x, refs[i], ek, 32, 1), t, q;
            if (ec < 0) continue;
            if (pb_refs(&x, refs[i], ev, 32, 2) != ec) continue;
            for (q = 0; q < ec; q++)
                if (pb_str_eq(&x, ek[q], "type") && pb_int(&x, ev[q], &t) && t == 111)
                    need_disp = 0;
        }
        /* Las capabilities: solo las que el coche concedio. */
        need_feat = 0;
        if (tokens) {
            int ha = 0, hv = 0, fn;
            if (eval >= 0) {
                unsigned fr[24];
                fn = pb_refs(&x, (unsigned)eval, fr, 24, 0);
                if (fn < 0) return -1;
                for (i = 0; i < fn; i++) {
                    if (pb_str_eq(&x, fr[i], "altScreen")) ha = 1;
                    if (pb_str_eq(&x, fr[i], "viewAreas")) hv = 1;
                }
            }
            need_feat = (((tokens & P111_TOK_ALT) && !ha) ||
                         ((tokens & P111_TOK_VIEWS) && !hv));
        }
    }
    if (!need_disp && !need_feat) return 0;
    /* Sin el descriptor real del coche no se inventa nada: si falta, no se
     * toca el /info (mejor el stock que una pantalla de mentira). */
    if (need_disp && !pb_open(&c, car, cn)) return 0;
    if (need_disp) {
        unsigned car_idx;
        if (car_cluster_display(&c, &car_idx) != 1) return 0;
    }

    w.len = 0; w.nadd = 0; w.fail = 0;
    w.base = x.nobj;
    w.refsz = 1;
    g_graft_n = 0;
    root = build_out(&x, &c, &w, need_disp, need_feat, tokens);
    if (root < 0) return -1;
    nadd = (int)w.nadd;
    refsz2 = (int)x.nobj + nadd > 255 ? 2 : 1;
    if (refsz2 != 1) {
        w.len = 0; w.nadd = 0; w.fail = 0;
        w.refsz = refsz2;
        g_graft_n = 0;
        root = build_out(&x, &c, &w, need_disp, need_feat, tokens);
        if (root < 0 || (int)w.nadd != nadd) return -1;
    }

    nn = (int)x.nobj + nadd;
    end = 8;
    for (k = 0; k < 8; k++) out[k] = phone[k];
    for (i = 0; i < (int)x.nobj; i++) {
        int kind, hl, len;
        unsigned c2, o = pb_off(&x, (unsigned)i);
        len = obj_info(&x, (unsigned)i, &kind, &c2, &hl);
        if (len < 0) return -1;
        offs[i] = (unsigned)end;
        if (end + len > cap) return -1;
        if (kind == 0) {
            for (k = 0; k < len; k++) out[end + k] = phone[o + (unsigned)k];
            end += len;
        } else {
            int nref = kind == 1 ? (int)c2 : (int)c2 * 2, j;
            for (k = 0; k < hl; k++) out[end + k] = phone[o + (unsigned)k];
            end += hl;
            if (end + nref * refsz2 > cap) return -1;
            for (j = 0; j < nref; j++) {
                unsigned v = rd_ref(&x, phone + o + (unsigned)hl + (unsigned)j * (unsigned)x.refsz);
                put_be(out + end, v, refsz2);
                end += refsz2;
            }
        }
    }
    {
        int base_new = end;
        if (end + w.len > cap) return -1;
        for (k = 0; k < w.len; k++) out[end + k] = w.buf[k];
        end += w.len;
        for (i = 0; i < nadd; i++) offs[(int)x.nobj + i] = (unsigned)base_new + w.offs[i];
    }
    r = end < 256 ? 1 : 2;
    if (end > 0xffff) return -1;
    if (end + nn * r + 32 > cap) return -1;
    for (i = 0; i < nn; i++) put_be(out + end + i * r, offs[i], r);
    {
        unsigned char *t = out + end + nn * r;
        for (k = 0; k < 32; k++) t[k] = 0;
        t[6] = (unsigned char)r;
        t[7] = (unsigned char)refsz2;
        put_be(t + 8, (unsigned)nn, 8);
        put_be(t + 16, (unsigned)root, 8);
        put_be(t + 24, (unsigned)end, 8);
        return end + nn * r + 32;
    }
}

/* Copy the uniquely declared native HU Type111 UUID. Never reads old port/CID
 * files or fabricates a display; output remains unchanged on failure. */
int p111_cluster_uuid(const unsigned char *data,int n,char *out,unsigned cap)
{
    struct pb x;
    unsigned keys[96],values[96],refs[96],ek[32],ev[32],array=0,display=0;
    unsigned offset,count,i;
    int roots,k,m,j,found_array=0,found_display=0,found_uuid=0,h;
    char uuid[37];
    if(!data||!out||cap<37||n<48||n>30720)return -1;
    for(i=0;i<4;i++)if(data[n-32+8+i]||data[n-32+16+i]||data[n-32+24+i])return -1;
    if(!pb_open(&x,data,n)||x.tbl>(unsigned)n-32||
       x.nobj*x.offsz!=(unsigned)n-32-x.tbl)return -1;
    roots=pb_refs(&x,x.top,keys,96,1);
    if(roots<1||pb_refs(&x,x.top,values,96,2)!=roots)return -1;
    for(k=0;k<roots;k++)if(pb_str_eq(&x,keys[k],"displays")) { array=values[k];++found_array; }
    if(found_array!=1)return -1;
    m=pb_refs(&x,array,refs,96,0);if(m<1)return -1;
    for(k=0;k<m;k++) {
        int ec=pb_refs(&x,refs[k],ek,32,1),matches=0;
        if(ec<0||pb_refs(&x,refs[k],ev,32,2)!=ec)return -1;
        for(j=0;j<ec;j++)if(pb_str_eq(&x,ek[j],"type")) {
            int type;
            if(!pb_int(&x,ev[j],&type))return -1;
            if(type==111)++matches;
        }
        if(matches>1)return -1;
        if(matches) { display=refs[k];++found_display; }
    }
    if(found_display!=1)return -1;
    k=pb_refs(&x,display,ek,32,1);
    if(k<1||pb_refs(&x,display,ev,32,2)!=k)return -1;
    offset=0;
    for(j=0;j<k;j++)if(pb_str_eq(&x,ek[j],"uuid")) { offset=pb_off(&x,ev[j]);++found_uuid; }
    if(found_uuid!=1||offset<8||offset>=x.tbl||data[offset]>>4!=5)return -1;
    h=pb_count(&x,offset,&count);
    if(h<1||count!=36||offset+(unsigned)h+count>x.tbl)return -1;
    for(i=0;i<36;i++) {
        unsigned char c=data[offset+(unsigned)h+i];
        if(i==8||i==13||i==18||i==23) { if(c!='-')return -1; }
        else if(!((c>='0'&&c<='9')||(c>='a'&&c<='f')||(c>='A'&&c<='F')))return -1;
        uuid[i]=(char)c;
    }
    uuid[36]=0;for(i=0;i<37;i++)out[i]=uuid[i];return 0;
}
