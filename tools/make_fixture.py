#!/usr/bin/env python3
"""Generate a synthetic QNX-like ELF fixture for tests and the demo.

This is NOT a QNX binary and was not produced by QNX SDP.  It contains the
metadata qnx-image-audit is designed to inspect: an ldqnx interpreter,
DT_NEEDED entries, a .QNX.command.line section, QNX_usage, dynamic symbols,
GNU_STACK and GNU_RELRO program headers.
"""

from __future__ import annotations

import argparse
import struct
from pathlib import Path


def _pad(data: bytearray, alignment: int = 8) -> None:
    while len(data) % alignment:
        data.append(0)


def build_fixture(
    *,
    machine: int = 62,
    interpreter: bytes = b"/usr/lib/ldqnx-64.so.2\x00",
    needed: tuple[bytes, ...] = (b"libc.so.3",),
    command_line: tuple[bytes, ...] = (
        b"-Vgcc_ntox86_64",
        b"-O2",
        b"-fstack-protector-strong",
        b"main.c",
    ),
    executable_stack: bool = False,
) -> bytes:
    dynstr = bytearray(b"\x00")
    offsets: dict[bytes, int] = {}
    for value in needed:
        offsets[value] = len(dynstr)
        dynstr += value + b"\x00"

    symbol_names = [b"", b"main", b"__stack_chk_fail", b"strcpy"]
    dynsym_str = bytearray()
    symbol_offsets = []
    for name in symbol_names:
        symbol_offsets.append(len(dynsym_str))
        dynsym_str += name + b"\x00"

    qnx_command = b"\x00".join(command_line) + b"\x00"
    qnx_usage = b"synthetic fixture for qnx-image-audit\x00"
    section_names = [
        b"",
        b".interp",
        b".dynstr",
        b".dynamic",
        b".dynsym",
        b".QNX.command.line",
        b"QNX_usage",
        b".strtab",
        b".shstrtab",
    ]
    shstr = bytearray()
    sh_name_offsets = []
    for name in section_names:
        sh_name_offsets.append(len(shstr))
        shstr += name + b"\x00"

    ehsize = 64
    phnum = 5
    phentsize = 56
    cursor = ehsize + phnum * phentsize

    def place(blob: bytes, alignment: int = 8) -> tuple[int, bytes]:
        nonlocal cursor
        if cursor % alignment:
            cursor += alignment - (cursor % alignment)
        offset = cursor
        cursor += len(blob)
        return offset, blob

    interp_off, _ = place(interpreter)
    dynstr_off, _ = place(bytes(dynstr))
    # Dynamic entries are filled after dynstr address is known.
    dynamic_count = len(needed) + 5
    dynamic_off, _ = place(b"\x00" * (dynamic_count * 16))
    dynsym_count = len(symbol_names)
    dynsym_off, _ = place(b"\x00" * (dynsym_count * 24))
    dynsym_str_off, _ = place(bytes(dynsym_str))
    qnx_cmd_off, _ = place(qnx_command)
    qnx_usage_off, _ = place(qnx_usage)
    shstr_off, _ = place(bytes(shstr))
    if cursor % 8:
        cursor += 8 - (cursor % 8)
    shoff = cursor
    shnum = len(section_names)
    total = shoff + shnum * 64
    base = 0x400000

    data = bytearray(total)
    ident = b"\x7fELF" + bytes([2, 1, 1, 0, 0]) + b"\x00" * 7
    data[:16] = ident
    struct.pack_into(
        "<HHIQQQIHHHHHH",
        data,
        16,
        3,  # ET_DYN
        machine,
        1,
        base + interp_off,
        ehsize,
        shoff,
        0,
        ehsize,
        phentsize,
        phnum,
        64,
        shnum,
        shnum - 1,
    )

    programs = [
        # type, flags, offset, vaddr, paddr, filesz, memsz, align
        (1, 5, 0, base, base, total, total, 0x1000),  # PT_LOAD R+X
        (3, 4, interp_off, base + interp_off, base + interp_off, len(interpreter), len(interpreter), 1),
        (2, 6, dynamic_off, base + dynamic_off, base + dynamic_off, dynamic_count * 16, dynamic_count * 16, 8),
        (0x6474E552, 4, dynamic_off, base + dynamic_off, base + dynamic_off, dynamic_count * 16, dynamic_count * 16, 8),
        (0x6474E551, 7 if executable_stack else 6, 0, 0, 0, 0, 0, 16),
    ]
    for index, program in enumerate(programs):
        struct.pack_into("<IIQQQQQQ", data, ehsize + index * phentsize, *program)

    data[interp_off : interp_off + len(interpreter)] = interpreter
    data[dynstr_off : dynstr_off + len(dynstr)] = dynstr
    dynamic_entries: list[tuple[int, int]] = [(1, offsets[value]) for value in needed]
    dynamic_entries.extend(
        [
            (5, base + dynstr_off),  # DT_STRTAB
            (10, len(dynstr)),  # DT_STRSZ
            (24, 0),  # DT_BIND_NOW
            (30, 0x8),  # DT_FLAGS DF_BIND_NOW
            (0, 0),
        ]
    )
    for index, (tag, value) in enumerate(dynamic_entries):
        struct.pack_into("<qQ", data, dynamic_off + index * 16, tag, value)

    for index, name_off in enumerate(symbol_offsets):
        struct.pack_into(
            "<IBBHQQ",
            data,
            dynsym_off + index * 24,
            name_off,
            0x12,
            0,
            1,
            base + interp_off,
            0,
        )
    data[dynsym_str_off : dynsym_str_off + len(dynsym_str)] = dynsym_str
    data[qnx_cmd_off : qnx_cmd_off + len(qnx_command)] = qnx_command
    data[qnx_usage_off : qnx_usage_off + len(qnx_usage)] = qnx_usage
    data[shstr_off : shstr_off + len(shstr)] = shstr

    # name, type, flags, addr, offset, size, link, info, align, entsize
    sections = [
        (0, 0, 0, 0, 0, 0, 0, 0, 0, 0),
        (sh_name_offsets[1], 1, 2, base + interp_off, interp_off, len(interpreter), 0, 0, 1, 0),
        (sh_name_offsets[2], 3, 2, base + dynstr_off, dynstr_off, len(dynstr), 0, 0, 1, 0),
        (sh_name_offsets[3], 6, 3, base + dynamic_off, dynamic_off, dynamic_count * 16, 2, 0, 8, 16),
        (sh_name_offsets[4], 11, 2, base + dynsym_off, dynsym_off, dynsym_count * 24, 7, 1, 8, 24),
        (sh_name_offsets[5], 1, 0, 0, qnx_cmd_off, len(qnx_command), 0, 0, 1, 0),
        (sh_name_offsets[6], 1, 0, 0, qnx_usage_off, len(qnx_usage), 0, 0, 1, 0),
        (sh_name_offsets[7], 3, 0, 0, dynsym_str_off, len(dynsym_str), 0, 0, 1, 0),
        (sh_name_offsets[8], 3, 0, 0, shstr_off, len(shstr), 0, 0, 1, 0),
    ]
    for index, section in enumerate(sections):
        struct.pack_into("<IIQQQQIIQQ", data, shoff + index * 64, *section)
    return bytes(data)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output")
    parser.add_argument("--arch", choices=["x86_64", "aarch64"], default="x86_64")
    parser.add_argument("--executable-stack", action="store_true")
    args = parser.parse_args()
    machine = 62 if args.arch == "x86_64" else 183
    variant = b"-Vgcc_ntox86_64" if args.arch == "x86_64" else b"-Vgcc_ntoaarch64le"
    blob = build_fixture(
        machine=machine,
        command_line=(variant, b"-O2", b"-fstack-protector-strong", b"main.c"),
        executable_stack=args.executable_stack,
    )
    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    Path(args.output).write_bytes(blob)
    print(args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
