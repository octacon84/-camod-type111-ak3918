/* SPDX-License-Identifier: GPL-3.0-or-later */
#include "plan111.h"

static char *copy_literal(char *p, const char *s)
{
    while (*s) *p++ = *s++;
    return p;
}

static char *decimal(char *p, uint64_t v)
{
    char t[20];
    int n = 0;
    if (!v) { *p++ = '0'; return p; }
    while (v) { t[n++] = (char)('0' + (uint64_t)(v % 10u)); v /= 10u; }
    while (n) *p++ = t[--n];
    return p;
}

int plan111_labels(uint64_t cid, char *key, size_t key_cap,
    char *iv, size_t iv_cap)
{
    char *k, *i, *end;

    if (!cid || !key || !iv) return -1;
    /* El prefijo mas 20 digitos y el terminador: 21 + 20 + 1. */
    if (key_cap < sizeof(PLAN111_KEY_PREFIX) + 20u) return -1;
    if (iv_cap < sizeof(PLAN111_IV_PREFIX) + 20u) return -1;

    k = copy_literal(key, PLAN111_KEY_PREFIX);
    k = decimal(k, cid);
    end = k;
    *end = '\0';

    i = copy_literal(iv, PLAN111_IV_PREFIX);
    i = decimal(i, cid);
    *i = '\0';
    return 0;
}

/* Crea el numero, lo fija en el dict y suelta la referencia temporal.  Devuelve
 * 0 solo si 0x836dc acepto el valor; 0x96b00 no sirve porque descarta ese
 * estado (0x96b78 devuelve 0 aunque el set falle). */
static int set_u64(const struct plan111_fw *fw, void *dict, const void *key,
    unsigned lo, unsigned hi)
{
    void *value = fw->number(lo, hi);
    int rc;

    if (!value) return -1;
    rc = fw->set(dict, key, value);
    fw->release(value);
    return rc == 0 ? 0 : -1;
}

int plan111_publish(const struct plan111_fw *fw, void *response,
    void *stream_dict, unsigned type, unsigned port,
    const void *type_key, const void *port_key)
{
    void *entry;
    int rc;

    if (!fw || !fw->new_dict || !fw->number || !fw->set || !fw->append ||
        !fw->release)
        return -1;
    if (!response || !stream_dict || !type_key || !port_key) return -1;

    /* La entrada del 110 se crea vacia con 0x83568 en 0x6d208; no se clona el
     * dict del flujo (0x82e10 fabrica un array, no un diccionario). */
    entry = fw->new_dict(0, 0, fw->key_cb, fw->value_cb);
    if (!entry) return -1;
    /* Si no se pueden fijar los dos campos, la entrada no se publica: un 111
     * sin dataPort dejaria al telefono esperando un puerto que no existe. */
    if (set_u64(fw, entry, type_key, type, 0) != 0 ||
        set_u64(fw, entry, port_key, port, 0) != 0) {
        fw->release(entry);
        return -1;
    }
    rc = fw->append(response, entry);
    fw->release(entry);
    return rc == 0 ? 0 : -1;
}

int plan111_response_port(const struct plan111_response_fw *fw,
    const void *data, unsigned len, const void *streams_key,
    const void *type_key, const void *port_key, unsigned *port)
{
    void *root, *array, *item;
    unsigned i, count, found = 0, result = 0;
    uint64_t type, value;
    int status = 0, rc = -1;

    if (!fw || !fw->parse || !fw->array_type || !fw->dict_type ||
        !fw->get_typed || !fw->array_count || !fw->array_at ||
        !fw->get_int || !fw->release || !data || !len || !streams_key ||
        !type_key || !port_key || !port || len > 8192u) return -1;

    root = fw->parse(data, len, &status);
    if (!root) return -1;
    if (status) goto done;
    array = fw->get_typed(root, streams_key, fw->array_type(), &status);
    if (!array || status) goto done;
    count = fw->array_count(array);
    if (!count || count > 32) goto done;
    for (i = 0; i < count; ++i) {
        status = 0;
        item = fw->array_at(array, i, fw->dict_type(), &status);
        if (!item || status) goto done;
        type = fw->get_int(item, type_key, &status);
        if (status) goto done;
        if (type != 111) continue;
        if (found++) goto done;
        value = fw->get_int(item, port_key, &status);
        if (status || !value || value > 65535) goto done;
        result = (unsigned)value;
    }
    if (found == 1) { *port = result; rc = 0; }
done:
    fw->release(root);
    return rc;
}

/* Offsets del mensaje del OTA 072a49a35ef94668f379f65b9fd39a7c; solo ARM32. */
#if UINTPTR_MAX == 0xffffffffu
static void plan111_queue_complete(void *message);

/* DESCARTADO POR LA AUDITORIA DE CONCURRENCIA. No conectar al dongle.
 *
 * Evita la cola de despacho (0xa1900) y la creacion de hilo (0x9fec8), pero no
 * la carrera que importa: 0xa6040 enlaza en conn+0x49c/+0x4a0 y entra en
 * 0xa53fc sin cerrojo, y el bombeo de recepcion (0xa616c, via 0x9fe8c desde el
 * runner 0xa058c en un worker del pool 0x9fb54) toca los mismos campos y la
 * misma maquina. Ni el mutex global (soltado en 0x9fc90, antes del blx de
 * 0x9fc9c) ni el de la cola (soltado en 0xa0638, antes del blx de 0xa0668)
 * cubren los callbacks, y 0xa4c18 no es atomico. Ver docs/FASE2_SETUP_111.md,
 * "Auditoria de concurrencia del despacho inline".
 *
 * Se conserva solo como pieza experimental para native/test_car_exchange.py:
 * ejecuta `dispatch` en el hilo llamante para caracterizar 0xa6040, 0xa4c18 y
 * 0xa4d7c en ARM aislado. Rechaza las entradas de despacho conocidas por si el
 * llamante intenta pasar una. */
int plan111_queue_start_inline(struct plan111_queue *ctx,
    const struct plan111_queue_fw *fw, void *connection, void *message)
{
    unsigned char *msg = (unsigned char *)message;
    uintptr_t entry;
    if (!ctx || !fw || !fw->dispatch || !fw->retain || !fw->release ||
        !fw->connection_state || !fw->response || !fw->streams_key ||
        !fw->type_key || !fw->port_key || !connection || !message || ctx->state ||
        ((uintptr_t)message & 3u)) return -1;
    /* Se rechazan las entradas que usan la cola de despacho; 0xa6040 (el job
     * stock) y cualquier otro cuerpo equivalente son admisibles. */
    entry = (uintptr_t)fw->dispatch;
    if (entry == 0x000a6974u || entry == 0x000a1900u || entry == 0x0009fec8u)
        return -1;
    /* Propiedad: no se toma un mensaje ya usado, en particular el 110 stock. */
    if (*(void **)(msg + 0x8fc) || *(void (**)(void *))(msg + 0x904)) return -1;
    /* Una conexion terminal o desconocida no entregaria el resultado. */
    if (fw->connection_state(connection) != 0) return -1;
    fw->retain(connection);
    fw->retain(message);
    ctx->fw = fw;
    ctx->message = message;
    ctx->port = 0;
    ctx->error = 0;
    ctx->state = 1;
    *(void **)(msg + 0x8ec) = connection;
    *(void **)(msg + 0x8fc) = ctx;
    *(void (**)(void *))(msg + 0x904) = plan111_queue_complete;
    fw->dispatch(message);
    /* 0xa6040 no puede fallar: siempre enlaza y arranca el transporte. Si el
     * completion ya corrio (error inmediato del transporte), el estado dejo de
     * ser 1 y el resultado ya esta en ctx. */
    return ctx->state == 1 ? 0 : 1;
}

/* Completion instalado en el mensaje. Lee el puerto de la respuesta y no
 * toca el mensaje despues de retornar: el OTA lo libera al salir. */
static void plan111_queue_complete(void *message)
{
    unsigned char *msg = (unsigned char *)message;
    struct plan111_queue *ctx;
    const struct plan111_queue_fw *fw;
    unsigned port = 0;
    int error;
    if (!msg) return;
    ctx = *(struct plan111_queue **)(msg + 0x8fc);
    if (!ctx || ctx->message != message || !ctx->fw) return;
    *(void **)(msg + 0x8fc) = 0;
    if (ctx->state == 4) {
        ctx->message = 0;
        ctx->state = 5;
        return;
    }
    if (ctx->state != 1) return;
    fw = ctx->fw;
    error = *(int *)(msg + 0x8e8);
    if (!error && plan111_response_port(fw->response,
            *(void **)(msg + 0x49c), *(unsigned *)(msg + 0x4a0),
            fw->streams_key, fw->type_key, fw->port_key, &port) == 0) {
        ctx->port = port;
        ctx->state = 2;
    } else {
        ctx->error = error ? error : -1;
        ctx->state = 3;
    }
    ctx->message = 0;
}

int plan111_queue_expire(struct plan111_queue *ctx)
{
    if (!ctx || ctx->state != 1 || !ctx->message) return -1;
    ctx->port = 0;
    ctx->state = 4;
    return 0;
}

int plan111_queue_reset(struct plan111_queue *ctx)
{
    /* Solo bajo el cerrojo externo y cuando el callback haya retornado. */
    if (!ctx || (ctx->state != 2 && ctx->state != 3 && ctx->state != 5) ||
        ctx->message) return -1;
    ctx->fw = 0;
    ctx->port = 0;
    ctx->error = 0;
    ctx->state = 0;
    return 0;
}
#endif

int plan111_peer(const void *sa, size_t size, struct plan111_ep *out)
{
    const uint8_t *p = (const uint8_t *)sa;
    unsigned family, port, i, zero = 0;

    if (!sa || !out || size < 2u) return -1;
    family = (unsigned)p[0] | ((unsigned)p[1] << 8);
    /* getpeername devuelve 16 B en IPv4 y 28 B en IPv6. Validar la longitud
     * de esa familia antes de leer puerto, direccion o scope. */
    if (family == 2) {
        if (size < 16u) return -1;
    } else if (family == 10) {
        if (size < PLAN111_SA_SIZE) return -1;
    } else {
        return -1;
    }
    port = ((unsigned)p[2] << 8) | p[3];

    out->scope = 0;
    out->port = (uint16_t)port;
    if (family == 2) {                      /* AF_INET */
        for (i = 0; i < 4; ++i) {
            out->addr[i] = p[4 + i];
            if (p[4 + i]) zero = 1;
        }
        out->family = 2;
    } else if (family == 10) {              /* AF_INET6 */
        for (i = 0; i < 16; ++i) {
            out->addr[i] = p[8 + i];
            if (p[8 + i]) zero = 1;
        }
        out->scope = (uint32_t)p[24] | ((uint32_t)p[25] << 8) |
                     ((uint32_t)p[26] << 16) | ((uint32_t)p[27] << 24);
        out->family = 10;
    } else {
        return -1;                          /* vacio, AF_UNIX, etc. */
    }
    return zero && port ? 0 : -1;           /* sin puerto no hay dataPort */
}

/* Validate the native HTTPMessage response header without inventing framing.
 * Returns the observed header boundary; bytes following it are not headers.
 * No transport, authentication or connection ownership is established here. */
static int hn_eq(const char *p, unsigned n, const char *s)
{
    unsigned i=0;
    while(s[i]) { char a,b; if(i>=n)return 0; a=p[i];b=s[i];
        if(a>='A'&&a<='Z')a=(char)(a+32);
        if(b>='A'&&b<='Z')b=(char)(b+32);
        if(a!=b)return 0; ++i; }
    return i==n;
}
static int hn_number(const char *p,unsigned n,unsigned *out)
{
    unsigned i,v=0;
    if(!n)return -1;
    for(i=0;i<n;i++) {
        unsigned d=(unsigned char)p[i]-(unsigned)'0';
        if(d>9||v>214748364u||(v==214748364u&&d>7u))return -1;
        v=v*10u+d;
    }
    *out=v;return 0;
}
int plan111_reply_headers(const char *p,unsigned n,unsigned expected_cseq,
    unsigned body_len,unsigned *header_len)
{
    unsigned i=0,j,k,a,b,seq=0,length=0,have_seq=0,have_len=0,have_type=0;
    if(!p||!header_len||n<16||n>1024||!expected_cseq||
       expected_cseq>2147483647u||!body_len||body_len>8192)return -1;
    while(i+1<n && !(p[i]=='\r'&&p[i+1]=='\n'))++i;
    if(i+1>=n||i<12)return -1;
    if(!(hn_eq(p,8,"RTSP/1.0")||hn_eq(p,8,"HTTP/1.0")||hn_eq(p,8,"HTTP/1.1"))||
       p[8]!=' '||p[9]!='2'||p[10]!='0'||p[11]!='0'||(i>12&&p[12]!=' '))return -1;
    i+=2;
    while(i+1<n) {
        if(p[i]=='\r'&&p[i+1]=='\n') {
            if(have_seq!=1||have_len!=1||have_type!=1||seq!=expected_cseq||length!=body_len)return -1;
            *header_len=i+2;return 0;
        }
        if(p[i]==' '||p[i]=='\t')return -1;
        j=i;while(j+1<n&&!(p[j]=='\r'&&p[j+1]=='\n')) {
            if((unsigned char)p[j]<32&&p[j]!='\t')return -1;
            ++j;
        }
        if(j+1>=n)return -1;
        k=i;while(k<j&&p[k]!=':') { if((unsigned char)p[k]<=32||(unsigned char)p[k]>=127)return -1; ++k; }
        if(k==j||k==i)return -1;
        a=k+1;while(a<j&&(p[a]==' '||p[a]=='\t'))++a;
        b=j;while(b>a&&(p[b-1]==' '||p[b-1]=='\t'))--b;
        if(hn_eq(p+i,k-i,"CSeq")) { if(have_seq++||hn_number(p+a,b-a,&seq))return -1; }
        else if(hn_eq(p+i,k-i,"Content-Length")) { if(have_len++||hn_number(p+a,b-a,&length))return -1; }
        else if(hn_eq(p+i,k-i,"Content-Type")) { if(have_type++||!hn_eq(p+a,b-a,"application/x-apple-binary-plist"))return -1; }
        else if(hn_eq(p+i,k-i,"Transfer-Encoding"))return -1;
        i=j+2;
    }
    return -1;
}
