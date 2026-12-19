#!/usr/bin/env python3
"""Check an AK3918 sdDongle image and a local ALT111-stage1 candidate.

  py native/verify_anchors.py .tmp/v2/sdDongle .tmp/alt111-stage1.so

The checks are against the OTA build ak_202610081659 (MD5
072a49a35ef94668f379f65b9fd39a7c), not the older July stock binary.
"""
import struct
import sys

ANCHORS = [
    (0x0002EC7C, 0xE59014A0, "HU SETUP handler: ldr r1,[r0,#0x4a0]"),
    (0x0002EC80, 0xE92D4FF0, "handler prologue: push {r4-r11,lr}"),
    (0x0002EDCC, 0xE350006E, "video type filter: cmp r0,#0x6e"),
    (0x0002F9F8, 0xE3A0206E, "main display SETUP: mov r2,#0x6e"),
    # Enlaces que usa native/type111_arm.c
    (0x0006D5F8, 0xE59B3000, "phone SETUP dispatch: ldr r3,[fp]"),
    (0x0006D5FC, 0xE3530032, "phone SETUP dispatch: cmp r3,#0x32"),
    (0x0006D600, 0xCAFFF5C2, "phone SETUP dispatch: bgt 0x6ad10"),
    (0x00060A20, 0xE92D4030, "main ScreenTearDown only: push {r4,r5,lr}"),
    (0x00067420, 0xE92D4FF0, "whole-session TearDown request: push {r4-r11,lr}"),
    # Traza por flujo del SETUP (native/type111_arm.c)
    (0x0006AD9C, 0xE2403064, "SETUP dispatch: sub r3,r0,#0x64"),
    (0x000652D4, 0xE92D43F0, "streams publish: push {r4-r9,lr}"),
    # keepdisp.c: poda displays del cache de /tmp/nativeDict.plist.
    (0x0003B388, 0xE3500000, "keepdisp: cmp r0,#0"),
    (0x0003B38C, 0x0A000030, "keepdisp: beq del borrado (stock)"),
    (0x0003B390, 0xE59F0498, "keepdisp: inicio del bloque de poda"),
    (0x0003B2C4, 0xE1A01004, "keepdisp lookup: mov r1,r4"),
    (0x0003B2C8, 0xE5950000, "keepdisp lookup: ldr r0,[r5]"),
    (0x0003B2CC, 0xEB0120FA, "keepdisp lookup: bl 0x836bc"),
    (0x0003B2D0, 0xE2504000, "keepdisp lookup: subs r4,r0,#0"),
    (0x0003B7EC, 0xEB011D20, "keepdisp return: bl 0x82c74 (retain)"),
    # Sondas pasivas de la fase 1 (native/f1_probe.c)
    (0x00073E84, 0xE92D47F0, "f1 derive 110: push {r4-r8,sb,sl,lr}"),
    (0x0002B884, 0xE92D4FF0, "f1 derive coche: push {r4-r11,lr}"),
    (0x0007CA74, 0xE92D4070, "f1 instala clave/IV: push {r4,r5,r6,lr}"),
    (0x0005C2EC, 0xE5902008, "f1 /info: ldr r2,[r0,#8]"),
    (0x0005D26C, 0xE92D4FF0, "f1 entrada RTSP: push {r4-r8,sb,sl,fp,lr}"),
    (0x000275EC, 0xE5950000, "f1 alt screen HU: ldr r0,[r5]"),
    (0x0002F6B8, 0xE92D4FF0, "f1 setup de pantalla al HU: push {r4-r8,sb,sl,fp,lr}"),
    (0x0002EDCC, 0xE350006E, "f1 tipo por entrada de streams: cmp r0,#0x6e"),
]
# The OTA ELF uses a base address of 0x10000 for .text/.rodata file offsets.
KEYS = [(0x000F329D, b"streams"), (0x000F32C3, b"type"), (0x000F6416, b"dataPort")]
CFL_PREFIX = bytes.fromhex("56070100ffffff7f")
# Trampolin del enganche del SETUP: push {r0-r3,ip,lr} / mov r1,r4 / mov r2,r6.
# El de la traza por flujo empieza igual.
TRAMPOLINE = bytes.fromhex("0f502de9" "0410a0e1" "0620a0e1")
# Trampolin de la publicacion: push {r0-r3,ip,lr} / mov r0,r1 (entrada).
APPEND_TRAMPOLINE = bytes.fromhex("0f502de9" "0100a0e1")
# Puerta del servicio: type111_setup empieza comparando con 111.
GATE_TYPE111 = bytes.fromhex("6f0050e3")   # cmp r0, #0x6f en LE


def sections(d):
    shoff = struct.unpack_from("<I", d, 0x20)[0]
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", d, 0x2E)
    secs = []
    for i in range(shnum):
        o = shoff + i * shentsize
        f = struct.unpack_from("<10I", d, o)
        secs.append(dict(name=f[0], type=f[1], addr=f[3], off=f[4], size=f[5],
                         link=f[6], ent=f[9]))
    strtab = secs[shstrndx]
    for s in secs:
        p = strtab["off"] + s["name"]
        s["sname"] = d[p:d.index(b"\0", p)].decode()
    return secs


def va2off(secs, va):
    for s in secs:
        if s["type"] != 8 and s["addr"] and s["addr"] <= va < s["addr"] + s["size"]:
            return s["off"] + (va - s["addr"])
    raise SystemExit(f"vaddr {va:#x} fuera de toda seccion")


def check_app(path):
    d = open(path, "rb").read()
    secs = sections(d)
    ok = True
    print(f"== OTA anchors in {path}")
    for va, want, what in ANCHORS:
        got = struct.unpack_from("<I", d, va2off(secs, va))[0]
        good = got == want
        ok &= good
        print(f"  {'OK ' if good else 'MAL'} {va:#08x} {got:#010x} == {want:#010x}  {what}")
    print("== claves CFL")
    for va, name in KEYS:
        o = va2off(secs, va)
        pre = d[o:o + 8]
        text = d[o + 8:o + 8 + len(name) + 1]
        good = pre == CFL_PREFIX and text == name + b"\0"
        ok &= good
        print(f"  {'OK ' if good else 'MAL'} {va:#08x} {name.decode()} ({text!r})")
    return ok


def check_shim(path):
    d = open(path, "rb").read()
    secs = sections(d)
    ok = True
    print(f"== candidate {path} ({len(d)} B)")
    found = TRAMPOLINE in d
    ok &= found
    print(f"  {'OK ' if found else 'MAL'} trampolin del SETUP (push / mov r1,r4 / mov r2,r6)")
    gate = GATE_TYPE111 in d
    ok &= gate
    print(f"  {'OK ' if gate else 'MAL'} puerta del type 111 (cmp r0,#0x6f)")
    pub = APPEND_TRAMPOLINE in d
    ok &= pub
    print(f"  {'OK ' if pub else 'MAL'} trampolin de la publicacion (mov r0,r1)")
    needed = []
    for s in secs:
        if s["sname"] == ".dynamic":
            for i in range(s["off"], s["off"] + s["size"], 8):
                tag, val = struct.unpack_from("<iI", d, i)
                if tag == 0:
                    break
                if tag == 1:
                    dynstr = next(x for x in secs if x["type"] == 3)
                    p = dynstr["off"] + val
                    needed.append(d[p:d.index(b"\0", p)].decode())
    ok &= not needed
    print(f"  {'OK ' if not needed else 'MAL'} DT_NEEDED = {needed or 'ninguno'}")
    undef = []
    for s in secs:
        if s["type"] == 11:
            st = secs[s["link"]]
            for j in range(s["size"] // (s["ent"] or 16)):
                o = s["off"] + j * s["ent"]
                nm, val, sz, info, other, shndx = struct.unpack_from("<IIIBBH", d, o)
                if shndx == 0 and nm:
                    p = st["off"] + nm
                    undef.append(d[p:d.index(b"\0", p)].decode())
    # dlsym/__errno_location los resuelve el proceso (uClibc) al precargar:
    # son las unicas importaciones admitidas (igual que en native/test.sh).
    bad_undef = [u for u in undef if u not in ("dlsym", "__errno_location")]
    ok &= not bad_undef
    print(f"  {'OK ' if not bad_undef else 'MAL'} simbolos indefinidos = {bad_undef or 'ninguno'}")
    e_flags = struct.unpack_from("<I", d, 36)[0]
    eabi5 = (e_flags >> 24) & 0xFF == 5
    ok &= eabi5
    print(f"  {'OK ' if eabi5 else 'MAL'} e_flags={e_flags:#x} (EABI5)")
    return ok


def main():
    app, shim = sys.argv[1], sys.argv[2]
    ok = check_app(app) and check_shim(shim)
    print("RESULTADO:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
