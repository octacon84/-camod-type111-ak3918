/* native/setup_features.c - declara en la respuesta del SETUP al iPhone las
 * capabilities (enabledFeatures) que el COCHE ha concedido, y nada mas.
 *
 * Que hace y que NO hace:
 *   - comprueba las anclas del OTA fijado (md5 072a49a35ef94668f379f65b9fd39a7c);
 *   - si existe /usr/data/diag/setupfeat.on, cambia UNA instruccion: en
 *     0x5ed94 el `bl 0x59e04` (enviar la respuesta del SETUP) pasa a
 *     `bl sf_hook`;
 *   - /usr/data/diag/setupfeat.off frena la inyeccion aunque el .on este
 *     puesto (gana siempre, igual que type111.off);
 *   - sf_hook salva r0-r3/r12/lr, entrega el diccionario de la respuesta (r2)
 *     a sf_inject_c, restaura los registros y salta al 0x59e04 original;
 *   - sf_inject_c trabaja SOLO sobre dict["enabledFeatures"]: anade las
 *     cadenas CFL del binario (viewAreas, altScreen) que el coche concedio,
 *     sin duplicar, y crea el array si falta (solo con esas).  Si el coche no
 *     concedio ninguna, el mensaje sale byte a byte como el stock;
 *   - `streams` (el 110 que se acaba de conceder) NO se toca nunca: es otro
 *     valor del mismo diccionario y la respuesta del 110 tiene que salir
 *     intacta;
 *   - no crea hilos, no abre sockets, no toca el SETUP del coche (0x2f9f8) ni
 *     el resto del mensaje.
 *
 * Las capabilities NO se inventan aqui: las entrega observe.c con
 * sf_set_car_tokens(), sacadas de la respuesta de SETUP del propio coche.
 *
 * El sitio 0x5ed94 se alcanza desde las dos ramas del manejador del SETUP del
 * telefono (0x5ed0c salta a 0x5ed80, que es donde esta el envio), asi que la
 * inyeccion cubre tambien el caso en que el propio firmware no pone la clave.
 *
 * Las funciones CFL usadas son las mismas que emplea 0x652d4 (el
 * "CFArrayEnsureCreatedAndAppend" del firmware) para el array `streams`:
 *   0x945c8(dict, clave, typeid, int *err) -> valor si existe y es de ese tipo
 *   0x82e10(0, 0, clase)                  -> contenedor mutable vacio
 *   0x82fc0(contenedor, valor)            -> anade el valor
 *   0x836dc(dict, clave, valor)           -> fija la clave (retiene el valor)
 *   0x9347c(contenedor, i, typeid, err*)  -> elemento i (0 al salir del array)
 *   0x82c34(objeto)                       -> typeid del objeto
 *
 * Verificado en local con native/test_setup_features.py (Unicorn sobre el OTA
 * fijado): crea el diccionario con 0x83568, recorre la misma secuencia que el
 * hook, serializa con 0x8d0a0 y comprueba el plist resultante; ademas aplica
 * este mismo `bl` sobre 0x5ed94 y comprueba que el diccionario llega intacto a
 * la rutina de envio. Nada de esto se instala en el aparato.
 *
 * Sin libc: solo syscalls y llamadas internas del propio sdDongle (ET_EXEC, sin
 * PIE: sus direcciones son fijas y se comprobaron una a una).
 */
typedef unsigned int u32;
typedef unsigned long usize;

#define SYS_write     4
#define SYS_open      5
#define SYS_close     6
#define SYS_getpid   20
#define SYS_readlink 85
#define SYS_mprotect 125

#include "logcap.h"

#define LOGPATH  "/usr/data/diag/type111.log"
#define FLAGPATH "/usr/data/diag/setupfeat.on"
#define OFFPATH  "/usr/data/diag/setupfeat.off"

/* --- anclas del OTA 072a49a35ef94668f379f65b9fd39a7c --------------------- */
#define SEND_SITE     0x0005ed94u
#define SEND_W        0xebffec1au   /* bl 0x59e04          */
#define SEND_PREV     0x0005ed90u
#define SEND_PREV_W   0xe59000acu   /* ldr r0, [r0, #0xac] */
#define SEND_DICT     0x0005ed8cu
#define SEND_DICT_W   0xe59d2060u   /* ldr r2, [sp, #0x60] */
/* El parche ocupa dos palabras (salto absoluto + destino), asi que la
 * instruccion siguiente se ejecuta en el trampolin y el retorno va a
 * SEND_RESUME, no a SEND_NEXT. */
#define SEND_NEXT     0x0005ed98u
#define SEND_NEXT_W   0xe59d105cu   /* ldr r1, [sp, #0x5c] */
#define SEND_RESUME   0x0005ed9cu
#define SEND_RESUME_W 0xe3510000u   /* cmp r1, #0          */
#define SEND_FN       0x00059e04u   /* (conn, fp, dict, cseq) -> int */

/* --- objetos CFL del binario (cabecera 56 07 01 00 ff ff ff 7f + texto) -- */
#define KEY_ENABLED    ((const void *)0x000febf3u)  /* "enabledFeatures" */
#define KEY_VIEWAREAS  ((const void *)0x000feb58u)  /* "viewAreas"       */
#define KEY_ALTSCREEN  ((const void *)0x000f34eau)  /* "altScreen"       */

/* --- funciones internas -------------------------------------------------- */
#define FW_TYPEID       0x00082c34u  /* (obj) -> int typeid                 */
#define FW_ARRAY_TYPEID 0x00082ca8u  /* () -> 1                             */
#define FW_GET_TYPED    0x000945c8u  /* (dict, clave, typeid, err) -> valor */
#define FW_NEW_ARRAY    0x00082e10u  /* (0, 0, clase) -> array vacio        */
#define FW_APPEND       0x00082fc0u  /* (array, valor) -> int               */
#define FW_SET          0x000836dcu  /* (dict, clave, valor) -> valor       */
#define FW_RELEASE      0x00082c78u  /* (obj)                               */
#define FW_AT           0x0009347cu  /* (array, i, typeid, err) -> elemento */
#define ARRAY_CLASS_SLOT 0x0013671cu /* [slot] = clase mutable de array     */

typedef int (*typeid_fn)(const void *);
typedef int (*arraytype_fn)(void);
typedef void *(*get_typed_fn)(const void *, const void *, int, int *);
typedef void *(*new_array_fn)(void *, void *, const void *);
typedef int (*append_fn)(void *, void *);
typedef void *(*set_fn)(void *, const void *, void *);
typedef void (*release_fn)(const void *);
typedef void *(*at_fn)(const void *, long, int, int *);

/* --- syscalls (ARM EABI v5) --------------------------------------------- */
static int sys5(int n, int a, int b, int c, int d, int e)
{
    register int r0 __asm__("r0") = a;
    register int r1 __asm__("r1") = b;
    register int r2 __asm__("r2") = c;
    register int r3 __asm__("r3") = d;
    register int r4 __asm__("r4") = e;
    register int r7 __asm__("r7") = n;
    __asm__ volatile("svc 0" : "+r"(r0)
                     : "r"(r1), "r"(r2), "r"(r3), "r"(r4), "r"(r7) : "memory");
    return r0;
}
static int sys1(int n, int a) { return sys5(n, a, 0, 0, 0, 0); }
static int sys3(int n, int a, int b, int c) { return sys5(n, a, b, c, 0, 0); }

static char *put(char *p, const char *s)
{
    while (*s) *p++ = *s++;
    return p;
}
static char *puthex(char *p, unsigned v)
{
    static const char hx[] = "0123456789abcdef";
    int i;
    *p++ = '0'; *p++ = 'x';
    for (i = 28; i >= 0; i -= 4) *p++ = hx[(v >> i) & 15];
    return p;
}

/* Tope de lineas por proceso: escribir en jffs2 sin limite deja sin CPU a
 * hostapd/lighttpd (la app corre con chrt -f 50 en un solo nucleo). */
static int budget = 64;

static void logln(char *buf, int n)
{
#ifdef TYPE111_QUIET
    return;
#endif
    int fd;
    if (budget-- <= 0) return;
    fd = sys3(SYS_open, (int)LOGPATH, 0x441 /*WRONLY|CREAT|APPEND*/, 0644);
    if (fd < 0) return;
    if (logcap(fd)) logcap_mark(fd);
    sys3(SYS_write, fd, (int)buf, n);
    sys1(SYS_close, fd);
}

static void logmsg(const char *a)
{
#ifdef TYPE111_QUIET
    return;
#endif
    char buf[128];
    char *p = put(buf, a);
    *p++ = '\n';
    logln(buf, (int)(p - buf));
}

static void loghex(const char *a, unsigned v)
{
#ifdef TYPE111_QUIET
    return;
#endif
    char buf[96];
    char *p = put(buf, a);
    p = puthex(p, v);
    *p++ = '\n';
    logln(buf, (int)(p - buf));
}

static void log2(const char *a, const char *b)
{
#ifdef TYPE111_QUIET
    return;
#endif
    char buf[128];
    char *p = put(buf, a);
    p = put(p, b);
    *p++ = '\n';
    logln(buf, (int)(p - buf));
}

/* --- inyeccion ---------------------------------------------------------- */

/* El array ya trae la cadena? Se compara el puntero del objeto CFL, que es el
 * mismo que el firmware guarda al anadir estas constantes del binario. */
static int contains(void *arr, void *val)
{
    int i, err, typeid = ((typeid_fn)FW_TYPEID)(val);

    for (i = 0; i < 32; i++) {
        void *e;
        err = 0;
        e = ((at_fn)FW_AT)(arr, i, typeid, &err);
        if (!e) return 0;
        if (e == val) return 1;
    }
    return 1;   /* array anormalmente largo: no seguir anadiendo */
}

static int flag_exists(const char *path);

static void add_one(void *arr, void *val, const char *name)
{
    if (contains(arr, val)) return;
    if (((append_fn)FW_APPEND)(arr, val) != 0) log2("SETUPFEAT append fallo ", name);
}

/* --- capabilities: solo las que el coche concedio ----------------------
 *
 * `enabledFeatures` NO se rellena con una pareja fija: son las capacidades que
 * el receptor acepta, y el unico que las concede en esta cadena es el coche,
 * en SU respuesta de SETUP.  observe.c la ve pasar, saca los tokens con
 * p111_car_tokens() y deja aqui el mapa de bits.  Si el coche no concedio
 * `altScreen`, no se anade `altScreen`: inventarlo solo cambia la forma del
 * mensaje y no lo respalda ninguna capacidad real.
 */
#define TOK_ALT    1        /* el coche concede altScreen */
#define TOK_VIEWS  2        /* el coche concede viewAreas */

static int car_tokens;

void sf_set_car_tokens(int bits)
{
    car_tokens = bits & (TOK_ALT | TOK_VIEWS);
}

/* Lo que hay que anadir a la respuesta del SETUP: tokens que el coche dio y
 * que el array aun no tiene.  Devuelve cuantos son. */
void sf_inject_c(void *dict)
{
    void *arr, *fresh, *cls;
    void *rc;
    int err = 0, want = 0;

    /* Igual que 0x885f8: el primer byte de un contenedor CFL es 'V'. */
    if (!dict || *(const unsigned char *)dict != 'V') {
        logmsg("SETUPFEAT dict no CFL");
        return;
    }

    /* La respuesta lleva `streams` con el 110 que el dongle acaba de conceder.
     * Ese valor NO se toca nunca: aqui solo se mira `enabledFeatures`, que es
     * otro valor del mismo diccionario.  Si los tokens del coche no incluyen
     * ninguno de los dos, el mensaje sale byte a byte como el stock. */
    if (!car_tokens) {
        logmsg("SETUPFEAT sin tokens del coche: mensaje intacto");
        return;
    }

    arr = ((get_typed_fn)FW_GET_TYPED)(dict, KEY_ENABLED,
                                       ((arraytype_fn)FW_ARRAY_TYPEID)(), &err);
    if (arr) {
        if ((car_tokens & TOK_VIEWS) && !contains(arr, (void *)KEY_VIEWAREAS)) {
            add_one(arr, (void *)KEY_VIEWAREAS, "viewAreas");
            want++;
        }
        if ((car_tokens & TOK_ALT) && !contains(arr, (void *)KEY_ALTSCREEN)) {
            add_one(arr, (void *)KEY_ALTSCREEN, "altScreen");
            want++;
        }
        if (want) logmsg("SETUPFEAT enabledFeatures ampliado (tokens del coche)");
        else      logmsg("SETUPFEAT enabledFeatures ya completo");
        return;
    }

    /* El array NO existe: se crea SOLO con los tokens que el coche concedio,
     * con las primitivas del propio firmware (clase del slot 0x13671c, igual
     * que el stock crea `streams`).  Si algo falla se suelta y el mensaje sale
     * intacto. */
    if (flag_exists("/usr/data/diag/setupfeat.nocreate.on")) {
        logmsg("SETUPFEAT sin enabledFeatures: intacto (nocreate)");
        return;
    }
    cls = *(void *const *)ARRAY_CLASS_SLOT;
    if (!cls) { logmsg("SETUPFEAT sin clase de array"); return; }
    fresh = ((new_array_fn)FW_NEW_ARRAY)(0, 0, cls);
    if (!fresh) { logmsg("SETUPFEAT array nuevo no creado"); return; }
    if ((car_tokens & TOK_ALT) && ((append_fn)FW_APPEND)(fresh, (void *)KEY_ALTSCREEN) != 0) {
        logmsg("SETUPFEAT append altScreen fallo");
        ((release_fn)FW_RELEASE)(fresh);
        return;
    }
    if ((car_tokens & TOK_VIEWS) && ((append_fn)FW_APPEND)(fresh, (void *)KEY_VIEWAREAS) != 0) {
        logmsg("SETUPFEAT append viewAreas fallo");
        ((release_fn)FW_RELEASE)(fresh);
        return;
    }
    rc = ((set_fn)FW_SET)(dict, (const void *)KEY_ENABLED, fresh);
    if (rc)
        loghex("SETUPFEAT enabledFeatures CREADO tokens=", (unsigned)car_tokens);
    else
        logmsg("SETUPFEAT set del array nuevo fallo");
    ((release_fn)FW_RELEASE)(fresh);      /* el dict ya la retiene */
}

/* Native bridge path: copy-on-write merge, returns0 on success. The caller
 * supplies only capabilities from a correlated live HU SETUP reply. Never
 * mutate a borrowed/constant array; preserve every existing token/stream. */
static int sf_native_contains(void *array,const void *value)
{
    unsigned i,n=((unsigned(*)(void*))0x82e58u)(array);int error=0;void *item;
    if(n>64)return 0;
    for(i=0;i<n;i++) { item=((at_fn)FW_AT)(array,i,7,&error);
        if(error||!item)return 0;
        if(item==value||((int(*)(const void*,const void*))0x82c7cu)(item,value))return 1; }
    return 0;
}
int sf_native_merge(void *dict,unsigned bits)
{
    void *old,*fresh,*item,*cls;unsigned i,n=0;int error=0,rc=-1;
    if(!dict||((typeid_fn)FW_TYPEID)(dict)!=5||!(bits&3))return -1;
    old=((void*(*)(void*,const void*))0x836bcu)(dict,KEY_ENABLED);
    if(old) { if(((typeid_fn)FW_TYPEID)(old)!=((arraytype_fn)FW_ARRAY_TYPEID)())return -2;
        n=((unsigned(*)(void*))0x82e58u)(old);if(n>64)return -3; }
    cls=*(void*const*)ARRAY_CLASS_SLOT;if(!cls)return -4;
    fresh=((new_array_fn)FW_NEW_ARRAY)(0,0,cls);if(!fresh)return -5;
    for(i=0;i<n;i++) { item=((at_fn)FW_AT)(old,i,7,&error);
        if(error||!item||((append_fn)FW_APPEND)(fresh,item))goto done; }
    if((bits&TOK_ALT)&&!sf_native_contains(fresh,KEY_ALTSCREEN)&&((append_fn)FW_APPEND)(fresh,(void*)KEY_ALTSCREEN))goto done;
    if((bits&TOK_VIEWS)&&!sf_native_contains(fresh,KEY_VIEWAREAS)&&((append_fn)FW_APPEND)(fresh,(void*)KEY_VIEWAREAS))goto done;
    rc=(int)(usize)((set_fn)FW_SET)(dict,KEY_ENABLED,fresh);
done:((release_fn)FW_RELEASE)(fresh);return rc;
}

/* --- trampolin ---------------------------------------------------------- */
/* Sustituye el `bl 0x59e04` de 0x5ed94.  NO se puede usar un `bl`: el .so se
 * precarga en la zona alta (0xb6xxxxxx) y el salto relativo del ARM solo llega
 * a +-32 MB de 0x5ed94 (en el aparato dio 0xb6f17a38 de distancia).  Se usa el
 * mismo idioma que alt111_hook.c: `ldr pc, [pc, #-4]` con la direccion
 * absoluta en la palabra siguiente.
 *
 * Eso ocupa DOS palabras, asi que se lleva por delante 0x5ed98
 * (`ldr r1, [sp, #0x5c]`).  El trampolin reproduce la secuencia exacta del
 * binario: envia, y SOLO DESPUES ejecuta el `ldr` desplazado y sigue en
 * 0x5ed9c, el `cmp r1, #0` original (que NO se parchea: esta en 0x5ed9c).  El
 * orden es obligatorio: 0x59e04 puede pisar r1, y adelantar el `ldr` hacia que
 * el `cmp` decidiera con un valor viejo; el `beq` de 0x5eda4 cerraba entonces
 * la sesion del iPhone y CarPlay no arrancaba.
 *
 * El envio se llama con `blx r12` y no con `ldr pc`: asi lr queda apuntando a
 * la instruccion SIGUIENTE dentro del trampolin, que es justo el `ldr`
 * desplazado.  Saltarse el `cmp` (ir directo a 0x5eda0) tambien estaria mal:
 * el `beq` usaria banderas viejas. */
extern void sf_hook(void);
extern void sf_inject_c(void *dict);

__asm__(
    ".text\n"
    ".arm\n"
    ".global sf_hook\n"
    ".type sf_hook, %function\n"
    "sf_hook:\n"
    "    push {r0, r1, r2, r3, r12, lr}\n"
    "    ldr  r0, [sp, #8]\n"          /* r2 guardado = diccionario */
    "    bl   sf_inject_c\n"
    "    pop  {r0, r1, r2, r3, r12, lr}\n"
    "    ldr  r12, [pc, #8]\n"         /* direccion del envio original */
    "    blx  r12\n"                   /* el envio enlaza al `ldr` de abajo   */
    "    ldr  r1, [sp, #0x5c]\n"       /* instruccion desplazada, YA de vuelta */
    "    ldr  pc, [pc, #0]\n"          /* ...y llegar al cmp r1,#0 (0x5ed9c) */
    "    .word 0x00059e04\n"
    "    .word 0x0005ed9c\n"
    ".size sf_hook, . - sf_hook\n"
);

/* --- parcheo ------------------------------------------------------------ */
static int patch_send(void)
{
    volatile u32 *site = (volatile u32 *)SEND_SITE;
    u32 w = site[0];
    int page, rc;

    if (w != SEND_W) { loghex("SETUPFEAT ancla envio w=", w); return 0; }
    if (*(volatile u32 *)SEND_DICT != SEND_DICT_W ||
        *(volatile u32 *)SEND_PREV != SEND_PREV_W) {
        loghex("SETUPFEAT ancla previa w=", *(volatile u32 *)SEND_PREV);
        return 0;
    }
    if (*(volatile u32 *)SEND_NEXT != SEND_NEXT_W) {
        loghex("SETUPFEAT ancla siguiente w=", *(volatile u32 *)SEND_NEXT);
        return 0;
    }
    if (*(volatile u32 *)SEND_RESUME != SEND_RESUME_W) {
        loghex("SETUPFEAT ancla retorno w=", *(volatile u32 *)SEND_RESUME);
        return 0;
    }

    page = (int)(SEND_SITE & ~0xfffu);
    rc = sys3(SYS_mprotect, page, 0x1000, 7 /*RWX*/);
    if (rc != 0) { loghex("SETUPFEAT mprotect rw fallo=", (unsigned)(-rc)); return 0; }
    site[1] = (u32)(usize)&sf_hook;   /* primero el destino...        */
    site[0] = 0xe51ff004u;            /* ...y luego `ldr pc,[pc,#-4]` */
    sys3(SYS_mprotect, page, 0x1000, 5 /*R-X*/);

    loghex("SETUPFEAT enganchado envio SETUP, hook=", (unsigned)(usize)&sf_hook);
    return 1;
}

static int flag_exists(const char *path)
{
    int fd = sys3(SYS_open, (int)path, 0 /*O_RDONLY*/, 0);
    if (fd < 0) return 0;
    sys1(SYS_close, fd);
    return 1;
}

/* El lanzador hace `LD_PRELOAD=... chrt -f 50 sdDongle`, asi que el .so se
 * carga tambien en chrt y en los procesos auxiliares, donde 0x5ed94 es otra
 * instruccion cualquiera.  Solo se actua (y solo se escribe el log) cuando el
 * ejecutable es la app: asi el ancla del SETUP no deja ruido de procesos que
 * nunca iban a enganchar.  Mismo criterio que rev110.c. */
static int running_sdDongle(void)
{
    char buf[128];
    static const char tail[] = "sdDongle";
    int n, i;

    n = sys3(SYS_readlink, (int)"/proc/self/exe", (int)buf, (int)sizeof(buf) - 1);
    if (n <= 0) return 0;
    buf[n] = '\0';
    if (n < 8) return 0;
    for (i = 0; i < 8; i++)
        if (buf[n - 8 + i] != tail[i]) return 0;
    return 1;
}

__attribute__((constructor)) static void sf_init(void)
{
    if (!running_sdDongle()) return;   /* chrt u otro proceso: ni log ni parche */

    logmsg("SETUPFEAT shim up");
    if (flag_exists(OFFPATH)) {
        log2("SETUPFEAT frenado (", OFFPATH);
        return;
    }
    if (!flag_exists(FLAGPATH)) {
        log2("SETUPFEAT sin armar (", FLAGPATH);
        return;
    }
    if (!patch_send()) return;
    logmsg("SETUPFEAT armado: declarara lo que conceda el coche (nada fijo)");
}
