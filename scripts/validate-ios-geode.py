#!/usr/bin/env python3
"""Validate the packaged iOS Geode binary before CI uploads it."""

import json
import struct
import sys
import zipfile
from pathlib import Path

PACKAGE = Path(sys.argv[1] if len(sys.argv) > 1 else "build-ios/aliaky.auto-pathing-tool.geode")
EXPECTED_ID = "aliaky.auto-pathing-tool"
EXPECTED_GEODE = "6.1.0"
EXPECTED_GD = "2.2091"
USER_IOS_MAX = (15, 8, 8)

LC_LOAD_DYLIB = 0xC
LC_ID_DYLIB = 0xD
LC_DYSYMTAB = 0xB
LC_BUILD_VERSION = 0x32
MH_DYLIB = 6
CPU_TYPE_ARM64 = 0x0100000C
PLATFORM_IOS = 2


def fail(message):
    raise SystemExit(f"iOS package validation failed: {message}")


def read_c_string(data, start, end):
    if start < 0 or start >= end:
        fail("invalid Mach-O string offset")
    return data[start:end].split(b"\0", 1)[0].decode("utf-8", "replace")


def version_tuple(value):
    return (value >> 16, (value >> 8) & 0xFF, value & 0xFF)


def parse_macho(data):
    if len(data) < 32:
        fail("binary is shorter than a 64-bit Mach-O header")
    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved = struct.unpack_from(
        "<IiiIIIII", data, 0
    )
    if magic != 0xFEEDFACF:
        fail(f"unexpected Mach-O magic 0x{magic:08x}; expected little-endian 64-bit")
    if cputype != CPU_TYPE_ARM64:
        fail(f"wrong CPU type 0x{cputype & 0xFFFFFFFF:08x}; expected ARM64")
    if filetype != MH_DYLIB:
        fail(f"wrong Mach-O file type {filetype}; expected dynamic library")

    commands = []
    offset = 32
    for _ in range(ncmds):
        if offset + 8 > len(data):
            fail("truncated Mach-O load command")
        cmd, cmdsize = struct.unpack_from("<II", data, offset)
        if cmdsize < 8 or offset + cmdsize > len(data):
            fail("invalid Mach-O load-command size")
        commands.append((cmd, offset, cmdsize))
        offset += cmdsize

    if offset > 32 + sizeofcmds or 32 + sizeofcmds > len(data):
        fail("Mach-O load-command table is malformed")

    platform = None
    minos = None
    install_name = None
    dependencies = []
    rpaths = []
    symtab = None
    dysymtab = None

    for cmd, off, size in commands:
        if cmd == LC_BUILD_VERSION:
            platform, min_value, sdk_value, ntools = struct.unpack_from("<IIII", data, off + 8)
            minos = version_tuple(min_value)
        elif cmd in (LC_LOAD_DYLIB, LC_ID_DYLIB):
            name_offset = struct.unpack_from("<I", data, off + 8)[0]
            name = read_c_string(data, off + name_offset, off + size)
            if cmd == LC_ID_DYLIB:
                install_name = name
            else:
                dependencies.append(name)
        elif cmd == 0x8000001C:  # LC_RPATH
            path_offset = struct.unpack_from("<I", data, off + 8)[0]
            rpaths.append(read_c_string(data, off + path_offset, off + size))
        elif cmd == 0x2:  # LC_SYMTAB
            symoff, nsyms, stroff, strsize = struct.unpack_from("<IIII", data, off + 8)
            symtab = (symoff, nsyms, stroff, strsize)
        elif cmd == LC_DYSYMTAB:
            _, _, _, _, first_undefined, undefined_count = struct.unpack_from(
                "<IIIIII", data, off + 8
            )
            dysymtab = (first_undefined, undefined_count)

    if platform != PLATFORM_IOS:
        fail(f"binary platform is {platform}, expected iOS ({PLATFORM_IOS})")
    if minos is None or minos > USER_IOS_MAX:
        fail(f"minimum iOS version {minos} is not compatible with iOS 15.8.8")
    if not install_name or not install_name.startswith("@rpath/"):
        fail(f"unexpected dylib install name: {install_name!r}")
    if "@rpath/Geode.ios.dylib" not in dependencies:
        fail("Geode.ios.dylib dependency is missing")
    if symtab is None or dysymtab is None:
        fail("Mach-O symbol tables are missing")

    symoff, nsyms, stroff, strsize = symtab
    if stroff + strsize > len(data) or symoff + nsyms * 16 > len(data):
        fail("Mach-O symbol or string table is out of bounds")
    strings = data[stroff:stroff + strsize]
    exported = set()
    for index in range(nsyms):
        string_index, n_type, n_sect, n_desc, n_value = struct.unpack_from(
            "<IBBHQ", data, symoff + index * 16
        )
        # N_EXT plus a non-UNDF type means this is a defined external symbol.
        if string_index >= len(strings) or not (n_type & 0x01) or (n_type & 0x0E) == 0:
            continue
        name = read_c_string(strings, string_index, len(strings))
        if name:
            exported.add(name)
    if "_geodeImplicitEntry" not in exported:
        fail("Geode entrypoint _geodeImplicitEntry is not exported")

    first_undefined, undefined_count = dysymtab
    if first_undefined + undefined_count > nsyms:
        fail("Mach-O undefined-symbol table is out of bounds")
    undefined = []
    for index in range(first_undefined, first_undefined + undefined_count):
        string_index, n_type, n_sect, n_desc, n_value = struct.unpack_from(
            "<IBBHQ", data, symoff + index * 16
        )
        if string_index >= len(strings) or not (n_type & 0x01) or (n_type & 0x0E) != 0:
            continue
        name = read_c_string(strings, string_index, len(strings))
        if name:
            undefined.append(name)

    # The 2.2091 iOS bindings do not define dispatchKeyboardMSG for
    # CCKeyboardDispatcher. Leaving that symbol imported makes dlopen fail.
    bad_keyboard_symbols = [name for name in undefined if "dispatchKeyboardMSG" in name]
    if bad_keyboard_symbols:
        fail("unsupported iOS keyboard-dispatcher imports remain: " + ", ".join(bad_keyboard_symbols))

    return {
        "minos": ".".join(map(str, minos)),
        "install_name": install_name,
        "dependencies": dependencies,
        "undefined_count": len(undefined),
        "rpaths": rpaths,
        "size": len(data),
    }


def main():
    if not PACKAGE.is_file():
        fail(f"package not found: {PACKAGE}")
    with zipfile.ZipFile(PACKAGE) as package:
        names = package.namelist()
        dylibs = [name for name in names if name.endswith(".ios.dylib")]
        manifests = [name for name in names if name.endswith("mod.json")]
        if len(dylibs) != 1:
            fail(f"expected exactly one .ios.dylib, found {len(dylibs)}")
        if len(manifests) != 1:
            fail(f"expected exactly one mod.json, found {len(manifests)}")
        manifest = json.loads(package.read(manifests[0]))
        if manifest.get("id") != EXPECTED_ID:
            fail(f"unexpected mod id: {manifest.get('id')!r}")
        if manifest.get("geode") != EXPECTED_GEODE:
            fail(f"unexpected Geode SDK requirement: {manifest.get('geode')!r}")
        if manifest.get("gd", {}).get("ios") != EXPECTED_GD:
            fail(f"unexpected iOS Geometry Dash target: {manifest.get('gd', {}).get('ios')!r}")
        report = parse_macho(package.read(dylibs[0]))

    print("iOS package validation passed")
    print(f"  Mod: {EXPECTED_ID}")
    print(f"  Geometry Dash: iOS {EXPECTED_GD}")
    print(f"  Minimum iOS: {report['minos']}")
    print(f"  Mach-O: ARM64 dynamic library ({report['size']:,} bytes)")
    print(f"  Install name: {report['install_name']}")
    print(f"  Geode dependency: present")
    print(f"  Entrypoint: exported")
    print(f"  Undefined imports: {report['undefined_count']} (unsupported keyboard hook absent)")
    for path in report["rpaths"]:
        print(f"  RPATH: {path}")


if __name__ == "__main__":
    main()
