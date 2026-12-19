"""ELF32/ARM checks for the AK3918 build. Standard library only."""
import hashlib
import struct
from pathlib import Path


class InvalidElf(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise InvalidElf(message)


class Elf:
    def __init__(self, path):
        self.path = Path(path)
        self.d = self.path.read_bytes()
        d = self.d
        require(len(d) >= 52 and d[:7] == b'\x7fELF\x01\x01\x01',
                'expected ELF32 little-endian version 1')
        h = struct.unpack_from('<HHIIIIIHHHHHH', d, 16)
        (self.type, self.machine, version, self.entry, self.phoff, self.shoff,
         self.flags, ehsize, phsize, phnum, shsize, shnum, shstr) = h
        require(version == 1 and ehsize == 52, 'invalid ELF header')
        require(phsize == 32 and 0 < phnum < 1024, 'invalid program header table')
        require(shsize == 40 and 0 < shnum < 65536 and shstr < shnum,
                'invalid section header table')
        self.chunk(self.phoff, phnum * phsize)
        self.chunk(self.shoff, shnum * shsize)
        self.ph = []
        for i in range(phnum):
            v = struct.unpack_from('<8I', d, self.phoff + i * 32)
            p = dict(zip(('type', 'off', 'va', 'pa', 'filesz', 'memsz', 'flags', 'align'), v))
            self.chunk(p['off'], p['filesz'])
            require(p['filesz'] <= p['memsz'] or p['type'] not in (1, 2),
                    'segment file size exceeds memory size')
            require(p['va'] + p['memsz'] <= 0x100000000, 'segment address overflow')
            if p['type'] == 1:
                a = p['align']
                require(a in (0, 1) or (a & (a - 1) == 0 and p['off'] % a == p['va'] % a),
                        'invalid PT_LOAD alignment')
                require(p['flags'] & 7 != 7, 'writable executable PT_LOAD')
            if p['type'] == 0x6474e551:
                require(not p['flags'] & 1, 'executable stack')
            self.ph.append(p)
        self.loads = [p for p in self.ph if p['type'] == 1]
        require(self.loads and any(p['flags'] & 1 for p in self.loads), 'no executable PT_LOAD')
        ordered = sorted(self.loads, key=lambda p: p['va'])
        require(self.loads == ordered, 'PT_LOAD not sorted by virtual address')
        for a, b in zip(ordered, ordered[1:]):
            require(a['va'] + a['memsz'] <= b['va'], 'overlapping PT_LOAD segments')
        self.sections = []
        for i in range(shnum):
            v = struct.unpack_from('<10I', d, self.shoff + i * 40)
            s = dict(zip(('nameoff', 'type', 'flags', 'va', 'off', 'size', 'link', 'info', 'align', 'ent'), v))
            if s['type'] != 8:
                self.chunk(s['off'], s['size'])
            require(s['align'] in (0, 1) or s['align'] & (s['align'] - 1) == 0,
                    'invalid section alignment')
            self.sections.append(s)
        names = self.sections[shstr]
        require(names['type'] == 3, 'invalid section name table')
        for s in self.sections:
            s['name'] = self.string(names, s['nameoff'])
            if s['flags'] & 2 and s['size']:
                self.map(s['va'], s['size'], memory=s['type'] == 8)
        dynamic = [p for p in self.ph if p['type'] == 2]
        require(len(dynamic) == 1 and dynamic[0]['filesz'] % 8 == 0, 'expected one PT_DYNAMIC')
        p = dynamic[0]
        require(self.map(p['va'], p['filesz']) == p['off'], 'PT_DYNAMIC is not loaded consistently')
        ds = self.sec('.dynamic')
        require(ds and ds['type'] == 6 and ds['va'] == p['va'] and
                ds['off'] == p['off'] and ds['size'] == p['filesz'], '.dynamic/PT_DYNAMIC mismatch')
        self.tags = []
        terminated = False
        for o in range(p['off'], p['off'] + p['filesz'], 8):
            tag, value = struct.unpack_from('<iI', d, o)
            if tag == 0:
                terminated = True
                break
            self.tags.append((tag, value))
        require(terminated, 'PT_DYNAMIC has no DT_NULL terminator')
        self.dynstr = self.sec('.dynstr')
        self.dynsym = self.sec('.dynsym')
        require(self.dynstr and self.dynstr['type'] == 3, 'missing .dynstr')
        require(self.dynsym and self.dynsym['type'] == 11, 'missing .dynsym')
        require(self.one(5) == self.dynstr['va'] and self.one(10) == self.dynstr['size'],
                'DT_STRTAB/DT_STRSZ mismatch')
        require(self.one(6) == self.dynsym['va'] and self.one(11) == 16,
                'DT_SYMTAB/DT_SYMENT mismatch')
        require(self.sections[self.dynsym['link']] is self.dynstr
                if self.dynsym['link'] < shnum else False, 'invalid dynsym string table link')
        require(any(t in (4, 0x6ffffef5) for t, _ in self.tags), 'missing dynamic symbol hash table')
        self.dynamic_symbols = self.symbols(self.dynsym)
        self.static_symbols = self.symbols(self.sec('.symtab')) if self.sec('.symtab') else []
        # Keep a SysV hash table for the old uClibc loader and check its indices.
        hash_va = self.one(4)
        hash_section = self.sec('.hash')
        require(hash_section and hash_section['va'] == hash_va and hash_section['type'] == 5,
                'SysV symbol hash table mismatch')
        off = self.map(hash_va, 8)
        buckets, chains = struct.unpack_from('<II', d, off)
        require(buckets > 0 and chains == len(self.dynamic_symbols), 'invalid SysV hash dimensions')
        size = 8 + 4 * (buckets + chains)
        require(size == hash_section['size'], 'SysV hash size mismatch')
        self.map(hash_va, size)
        values = struct.unpack_from('<%dI' % (buckets + chains), d, off + 8)
        require(all(v < chains for v in values), 'SysV hash symbol index out of bounds')
        for first in values[:buckets]:
            seen = set()
            while first:
                require(first not in seen, 'cyclic SysV symbol hash chain')
                seen.add(first)
                first = values[buckets + first]

    def chunk(self, offset, size):
        require(0 <= offset <= len(self.d) and 0 <= size <= len(self.d) - offset,
                'file range out of bounds')
        return self.d[offset:offset + size]

    def map(self, va, size=1, memory=False, flags=0):
        for p in self.loads:
            end = p['va'] + (p['memsz'] if memory else p['filesz'])
            if p['va'] <= va <= end and 0 <= size <= end - va and p['flags'] & flags == flags:
                return p['off'] + va - p['va']
        raise InvalidElf('address is outside a suitable PT_LOAD: %#x/%d' % (va, size))

    def sec(self, name):
        found = [s for s in self.sections if s.get('name') == name]
        require(len(found) <= 1, 'duplicate section ' + name)
        return found[0] if found else None

    def string(self, section, index):
        require(0 <= index < section['size'], 'string offset outside string table')
        data = self.chunk(section['off'], section['size'])
        end = data.find(b'\0', index)
        require(end >= 0, 'unterminated string table entry')
        return data[index:end].decode('utf-8', errors='strict')

    def one(self, tag, optional=False):
        found = [v for t, v in self.tags if t == tag]
        require(len(found) == 1 or (optional and not found), 'missing/duplicate dynamic tag %d' % tag)
        return found[0] if found else None

    def symbols(self, section):
        require(section['type'] in (2, 11) and section['ent'] == 16 and
                section['size'] % 16 == 0 and section['link'] < len(self.sections),
                'invalid symbol table')
        strings = self.sections[section['link']]
        require(strings['type'] == 3, 'symbol string table has wrong type')
        result = []
        for o in range(section['off'], section['off'] + section['size'], 16):
            name, va, size, info, other, index = struct.unpack_from('<IIIBBH', self.d, o)
            require(index < len(self.sections) or index >= 0xff00, 'invalid symbol section index')
            result.append(dict(name=self.string(strings, name), va=va, size=size,
                               type=info & 15, bind=info >> 4, visibility=other & 3, index=index))
        return result

    def arm_attributes(self):
        s = self.sec('.ARM.attributes')
        require(s is not None, 'missing ARM build attributes')
        d = self.chunk(s['off'], s['size'])
        require(d[:1] == b'A', 'invalid ARM attributes format')
        result = {}

        def uleb(pos, end):
            value, shift = 0, 0
            while pos < end and shift < 35:
                b = d[pos]; pos += 1
                value |= (b & 127) << shift
                if b < 128:
                    return value, pos
                shift += 7
            raise InvalidElf('invalid ARM attribute integer')

        pos = 1
        while pos < len(d):
            require(pos + 4 <= len(d), 'truncated ARM vendor block')
            size = struct.unpack_from('<I', d, pos)[0]
            end = pos + size
            require(size >= 5 and end <= len(d), 'invalid ARM vendor block')
            vendor_end = d.find(b'\0', pos + 4, end)
            require(vendor_end >= 0, 'unterminated ARM vendor')
            vendor = d[pos + 4:vendor_end]
            cur = vendor_end + 1
            while cur < end:
                sub_start = cur
                kind, cur = uleb(cur, end)
                require(cur + 4 <= end, 'truncated ARM attribute subsection')
                sub_size = struct.unpack_from('<I', d, cur)[0]; cur += 4
                sub_end = sub_start + sub_size
                require(cur <= sub_end <= end, 'invalid ARM attribute subsection')
                if vendor == b'aeabi' and kind == 1:
                    while cur < sub_end:
                        tag, cur = uleb(cur, sub_end)
                        if tag in (4, 5, 65, 67) or tag >= 32 and tag & 1:
                            z = d.find(b'\0', cur, sub_end)
                            require(z >= 0, 'unterminated ARM string attribute')
                            result[tag] = d[cur:z].decode('ascii'); cur = z + 1
                        elif tag == 32:
                            value, cur = uleb(cur, sub_end)
                            z = d.find(b'\0', cur, sub_end)
                            require(z >= 0, 'unterminated ARM compatibility attribute')
                            result[tag] = value; cur = z + 1
                        else:
                            result[tag], cur = uleb(cur, sub_end)
                cur = sub_end
            pos = end
        return result

    def validate(self, soname, symbols, constructors):
        require(self.type == 3 and self.machine == 40 and self.entry == 0,
                'expected ARM shared library')
        require(self.flags == 0x05000200, 'expected EABI5 soft-float flags 0x05000200')
        require(not any(p['type'] in (3, 7) for p in self.ph), 'unexpected interpreter/TLS segment')
        require(not any(t in (1, 15, 29, 22) for t, _ in self.tags), 'DT_NEEDED/RPATH/RUNPATH/TEXTREL forbidden')
        require(not (self.one(30, True) or 0) & 4, 'DF_TEXTREL forbidden')
        require(self.string(self.dynstr, self.one(14)) == soname, 'unexpected SONAME')
        require(bool(self.static_symbols) == symbols, 'unexpected .symtab presence')
        undefined = sorted({s['name'] for s in self.dynamic_symbols if s['name'] and s['index'] == 0})
        require(set(undefined) <= {'dlsym', '__errno_location'}, 'unexpected imports: ' + ', '.join(undefined))
        attributes = self.arm_attributes()
        require(attributes.get(6) in (1, 2, 3, 4, 5), 'CPU architecture is not ARMv5-compatible')
        require(attributes.get(10, 0) == 0 and attributes.get(12, 0) == 0 and
                attributes.get(28, 0) == 0 and attributes.get(9, 0) <= 1,
                'unexpected FPU/SIMD/VFP ABI/Thumb2 requirement')
        array = self.sec('.init_array')
        require(array and array['type'] == 14 and array['size'] == constructors * 4,
                'unexpected constructor array')
        require(self.one(25) == array['va'] and self.one(27) == array['size'],
                'DT_INIT_ARRAY mismatch')
        entries = struct.unpack('<%dI' % constructors, self.chunk(array['off'], array['size']))
        for va in entries:
            require(va & 1 == 0, 'unexpected Thumb constructor')
            self.map(va, 4, flags=1)
        relocations = 0
        for s in self.sections:
            if s['type'] not in (4, 9):
                continue
            require(s['type'] == 9 and s['ent'] == 8 and s['size'] % 8 == 0,
                    'unexpected relocation table format')
            require(s['link'] < len(self.sections) and self.sections[s['link']] is self.dynsym,
                    'relocations do not refer to .dynsym')
            for o in range(s['off'], s['off'] + s['size'], 8):
                va, info = struct.unpack_from('<II', self.d, o)
                kind, sym = info & 255, info >> 8
                require(kind in (0, 21, 22, 23) and sym < len(self.dynamic_symbols),
                        'unsupported ARM relocation')
                if kind:
                    self.map(va, 4, memory=True, flags=2)
                if kind == 23:
                    require(sym == 0, 'R_ARM_RELATIVE has a symbol')
                relocations += 1
        for ptr_tag, size_tag, section_name in [(17, 18, '.rel.dyn'), (23, 2, '.rel.plt')]:
            ptr, size = self.one(ptr_tag, True), self.one(size_tag, True)
            s = self.sec(section_name)
            if ptr is not None or size is not None or s is not None:
                require(ptr is not None and size is not None and s is not None and
                        ptr == s['va'] and size == s['size'], 'dynamic relocation table mismatch')
                self.map(ptr, size)
        if self.one(23, True) is not None:
            require(self.one(20) == 17, 'PLT relocation format is not REL')
        return dict(elf_class=32, byte_order='little', machine='ARM', type='ET_DYN',
                    e_flags='0x05000200', soname=soname, undefined=undefined,
                    needed=[], constructors=constructors, symtab=symbols,
                    arm_attributes={str(k): v for k, v in attributes.items()}, relocations=relocations)

    def loaded_signature(self):
        result = []
        for p in self.loads:
            data = bytearray(self.chunk(p['off'], p['filesz']))
            if p['off'] == 0 and len(data) >= 52:
                # Section table location/count are bookkeeping for stripped files.
                data[32:36] = b'\0' * 4
                data[48:52] = b'\0' * 4
            result.append((p['va'], p['filesz'], p['memsz'], p['flags'], p['align'], bytes(data)))
        return result


def verify_pair(prod, debug, soname, names):
    a, b = Elf(prod), Elf(debug)
    details = a.validate(soname, False, len(names))
    b.validate(soname, True, len(names))
    require(a.loaded_signature() == b.loaded_signature(), 'loaded bytes differ between stripped/debug artifacts')
    attrs_a, attrs_b = a.sec('.ARM.attributes'), b.sec('.ARM.attributes')
    require(a.chunk(attrs_a['off'], attrs_a['size']) == b.chunk(attrs_b['off'], attrs_b['size']),
            'ARM attributes differ between artifacts')
    section = a.sec('.init_array')
    entries = struct.unpack('<%dI' % len(names), a.chunk(section['off'], section['size']))
    expected = []
    for name in names:
        hit = [s for s in b.static_symbols if s['name'] == name and s['type'] == 2 and s['index']]
        require(len(hit) == 1, 'missing/ambiguous constructor: ' + name)
        expected.append(hit[0]['va'])
    require(list(entries) == expected, 'constructor names/order mismatch')
    hooks = ('read', 'recv', 'recvfrom', 'send', 'sendto', 'write', 'writev', 'sendmsg')
    if soname == 'native111.so':
        hooks += ('accept', 'shutdown', 'close')
    for name in hooks:
        hit = [s for s in a.dynamic_symbols if s['name'] == name and s['index'] and
               s['type'] == 2 and s['bind'] in (1, 2) and s['visibility'] == 0]
        require(len(hit) == 1, 'required public hook missing: ' + name)
    return details


def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()
