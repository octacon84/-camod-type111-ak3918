#!/bin/bash
# Compila native111.so para el dongle AnYKA AK3918.
#
#   ARM926EJ-S / ARMv5TE, EABI v5, soft-float, uClibc-ng 1.0.31
#
# Se usa Zig como compilador cruzado (no hace falta toolchain):
#   py -m pip install ziglang
#
# -nostdlib es obligatorio: el aparato no lleva musl ni glibc, y un .so
# enlazado contra musl no cargaria en un proceso de uClibc.  Sin libc el .so
# no tiene DT_NEEDED y el loader de uClibc lo acepta; si en el futuro hace
# falta libc, las funciones se declaran extern y las resuelve el proceso.
set -e
HERE=$(cd "$(dirname "$0")" && pwd)
PY=${PY:-py}
mkdir -p "$HERE/out"

# Fuentes del shim.  Por defecto solo las trazas (trace.c); para el observador
# del type 111:
#   SRCS="alt111_hook.c" ./build.sh
SRCS=${SRCS:-trace.c}
OUT=${OUT:-$HERE/out/native111.so}
mkdir -p "$(dirname "$OUT")"

# Marca de build: se graba dentro del .so y sale en observe.log / type111.log,
# asi un solo viaje dice QUE binario esta corriendo.  Por defecto es el hash de
# las fuentes (mismo codigo -> misma marca); BUILD_TAG=... la sobrescribe.
TAG=${BUILD_TAG:-}
if [ -z "$TAG" ]; then
    TAG=$( (for f in $SRCS; do md5sum "$HERE/$f"; done) | md5sum | cut -c1-8 )
fi
echo "BUILD_TAG=$TAG"
# Zig para Windows falla (CacheCheckFailed / unable to open output directory)
# cuando la ruta lleva espacios y es absoluta; se pasa todo relativo al
# directorio actual, que es lo mismo para el compilador.
rel() { realpath --relative-to="$PWD" "$1" 2>/dev/null || printf '%s' "$1"; }
FILES=()
for f in $SRCS; do FILES+=("$(rel "$HERE/$f")"); done
case "$OUT" in /*) OUT=$(rel "$OUT") ;; esac

# trace.c instrumenta accept/recv/close para saber quien cierra la sesion
# AirPlay del iPhone. Compila sin libc: solo syscalls, como spy.c.
#
# Por defecto NO se engancha close(), que es el unico hook que puede afectar a
# todo el proceso; con accept/recv ya se ve quien cierra la sesion. Para la
# variante completa:  WITH_CLOSE=1 ./build.sh
if [ "${WITH_CLOSE:-0}" = "1" ]; then HOOKS=""; else HOOKS="-DNO_CLOSE_HOOK"; fi
if [ "${KEEP_SYMBOLS:-0}" = "1" ]; then STRIP=""; else STRIP="-s"; fi
# EXTRA=-DNO_S111_REWRITE compila el build que solo captura: sin la ruta que
# reescribe el SETUP en el cable.
"$PY" -m ziglang cc \
    -target arm-linux-musleabi -mcpu=arm926ej_s -mfloat-abi=soft \
    -shared -fPIC -nostdlib -O2 $STRIP -Wall -Wextra \
    -fno-stack-protector -fno-builtin -fno-unwind-tables \
    -DBUILD_TAG="\"$TAG\"" \
    $HOOKS ${EXTRA:-} \
    -Wl,-soname,"${SONAME:-native111.so}" \
    -o "$OUT" \
    "${FILES[@]}"

ls -l "$OUT"
md5sum "$OUT"
