"""Small, dependency-free ELF reader tuned for QNX 8.0 release auditing.

The parser deliberately reads only metadata.  It never executes, maps, or
loads the audited file, which makes it safe to point at an untrusted staging
tree or an extracted QNX image.
"""

from __future__ import annotations

import hashlib
import struct
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

ELF_MAGIC = b"\x7fELF"

PT_LOAD = 1
PT_DYNAMIC = 2
PT_INTERP = 3
PT_GNU_EH_FRAME = 0x6474E550
PT_GNU_STACK = 0x6474E551
PT_GNU_RELRO = 0x6474E552

SHT_SYMTAB = 2
SHT_STRTAB = 3
SHT_DYNAMIC = 6
SHT_NOTE = 7
SHT_DYNSYM = 11

DT_NULL = 0
DT_NEEDED = 1
DT_STRSZ = 10
DT_STRTAB = 5
DT_SONAME = 14
DT_RPATH = 15
DT_SYMBOLIC = 16
DT_REL = 17
DT_TEXTREL = 22
DT_BIND_NOW = 24
DT_RUNPATH = 29
DT_FLAGS = 30
DT_FLAGS_1 = 0x6FFFFFFB

DF_BIND_NOW = 0x8
DF_1_NOW = 0x1
DF_1_PIE = 0x8000000

MACHINES = {
    3: "x86",
    20: "ppc",
    21: "ppc64",
    40: "arm",
    62: "x86_64",
    183: "aarch64",
    243: "riscv",
}
QNX_8_MACHINES = {"x86_64", "aarch64"}
TYPE_NAMES = {0: "none", 1: "relocatable", 2: "executable", 3: "shared-object", 4: "core"}


class ELFError(ValueError):
    """Raised when a file claims to be ELF but cannot be parsed safely."""


@dataclass
class Section:
    name: str
    type: int
    flags: int
    addr: int
    offset: int
    size: int
    link: int
    info: int
    align: int
    entsize: int


@dataclass
class ProgramHeader:
    type: int
    flags: int
    offset: int
    vaddr: int
    paddr: int
    filesz: int
    memsz: int
    align: int


@dataclass
class ELFFile:
    path: Path
    data: bytes = field(repr=False)
    bits: int = 0
    endian: str = "little"
    osabi: int = 0
    abi_version: int = 0
    type: int = 0
    machine_id: int = 0
    entry: int = 0
    sections: list[Section] = field(default_factory=list)
    programs: list[ProgramHeader] = field(default_factory=list)
    dynamic: list[tuple[int, int]] = field(default_factory=list)
    needed: list[str] = field(default_factory=list)
    soname: str | None = None
    rpath: str | None = None
    runpath: str | None = None
    interpreter: str | None = None
    symbols: list[str] = field(default_factory=list)
    qnx_command_line: list[str] = field(default_factory=list)
    build_id: str | None = None

    @property
    def machine(self) -> str:
        return MACHINES.get(self.machine_id, f"machine-{self.machine_id}")

    @property
    def type_name(self) -> str:
        return TYPE_NAMES.get(self.type, f"type-{self.type}")

    @property
    def section_names(self) -> list[str]:
        return [s.name for s in self.sections if s.name]

    def section(self, name: str) -> Section | None:
        return next((s for s in self.sections if s.name == name), None)

    def section_bytes(self, section: Section) -> bytes:
        return _slice(self.data, section.offset, section.size, f"section {section.name}")

    @property
    def dynamic_values(self) -> dict[int, list[int]]:
        out: dict[int, list[int]] = {}
        for tag, value in self.dynamic:
            out.setdefault(tag, []).append(value)
        return out

    @property
    def is_pie(self) -> bool:
        flags1 = self.dynamic_values.get(DT_FLAGS_1, [0])[0]
        return self.type == 3 and bool(self.interpreter or flags1 & DF_1_PIE)

    @property
    def has_relro(self) -> bool:
        return any(p.type == PT_GNU_RELRO for p in self.programs)

    @property
    def bind_now(self) -> bool:
        values = self.dynamic_values
        flags = values.get(DT_FLAGS, [0])[0]
        flags1 = values.get(DT_FLAGS_1, [0])[0]
        return DT_BIND_NOW in values or bool(flags & DF_BIND_NOW) or bool(flags1 & DF_1_NOW)

    @property
    def executable_stack(self) -> bool | None:
        for program in self.programs:
            if program.type == PT_GNU_STACK:
                return bool(program.flags & 0x1)
        return None

    @property
    def text_relocations(self) -> bool:
        return DT_TEXTREL in self.dynamic_values

    @property
    def stripped(self) -> bool:
        return not any(s.type == SHT_SYMTAB for s in self.sections)

    @property
    def qnx_markers(self) -> list[str]:
        markers: list[str] = []
        if self.interpreter and "ldqnx" in self.interpreter:
            markers.append(f"interpreter:{self.interpreter}")
        for name in self.section_names:
            if name.startswith(".QNX") or name.startswith("QNX_"):
                markers.append(f"section:{name}")
        return markers

    @property
    def looks_like_qnx(self) -> bool:
        return bool(self.qnx_markers)

    def summary(self, display_path: str) -> dict[str, Any]:
        return {
            "path": display_path,
            "size": len(self.data),
            "sha256": hashlib.sha256(self.data).hexdigest(),
            "elf": {
                "bits": self.bits,
                "endian": self.endian,
                "osabi": self.osabi,
                "type": self.type_name,
                "machine": self.machine,
                "machine_id": self.machine_id,
                "entry": hex(self.entry),
                "interpreter": self.interpreter,
                "soname": self.soname,
                "needed": self.needed,
                "rpath": self.rpath,
                "runpath": self.runpath,
                "sections": self.section_names,
                "symbols": self.symbols,
                "qnx_command_line": self.qnx_command_line,
                "qnx_markers": self.qnx_markers,
                "build_id": self.build_id,
                "hardening": {
                    "pie": self.is_pie,
                    "relro": self.has_relro,
                    "bind_now": self.bind_now,
                    "full_relro": self.has_relro and self.bind_now,
                    "executable_stack": self.executable_stack,
                    "text_relocations": self.text_relocations,
                    "stack_canary_symbol": any("__stack_chk" in s for s in self.symbols),
                    "fortify_symbols": sorted(s for s in self.symbols if s.endswith("_chk")),
                    "stripped": self.stripped,
                },
            },
        }


def _slice(data: bytes, offset: int, size: int, what: str) -> bytes:
    if offset < 0 or size < 0 or offset + size > len(data):
        raise ELFError(f"{what} extends past end of file")
    return data[offset : offset + size]


def _cstring(data: bytes, offset: int) -> str:
    if offset < 0 or offset >= len(data):
        return ""
    end = data.find(b"\x00", offset)
    if end < 0:
        end = len(data)
    return data[offset:end].decode("utf-8", "replace")


def is_elf(path: Path) -> bool:
    try:
        with path.open("rb") as handle:
            return handle.read(4) == ELF_MAGIC
    except OSError:
        return False


def parse_elf(path: str | Path) -> ELFFile:
    path = Path(path)
    data = path.read_bytes()
    if len(data) < 16 or data[:4] != ELF_MAGIC:
        raise ELFError("not an ELF file")
    elf_class = data[4]
    encoding = data[5]
    if elf_class not in (1, 2):
        raise ELFError(f"unsupported ELF class {elf_class}")
    if encoding not in (1, 2):
        raise ELFError(f"unsupported ELF encoding {encoding}")
    bits = 32 if elf_class == 1 else 64
    endian = "little" if encoding == 1 else "big"
    prefix = "<" if endian == "little" else ">"

    elf = ELFFile(path=path, data=data, bits=bits, endian=endian, osabi=data[7], abi_version=data[8])
    try:
        if bits == 64:
            header = struct.unpack_from(prefix + "HHIQQQIHHHHHH", data, 16)
            (
                elf.type,
                elf.machine_id,
                _version,
                elf.entry,
                phoff,
                shoff,
                _flags,
                _ehsize,
                phentsize,
                phnum,
                shentsize,
                shnum,
                shstrndx,
            ) = header
        else:
            header = struct.unpack_from(prefix + "HHIIIIIHHHHHH", data, 16)
            (
                elf.type,
                elf.machine_id,
                _version,
                elf.entry,
                phoff,
                shoff,
                _flags,
                _ehsize,
                phentsize,
                phnum,
                shentsize,
                shnum,
                shstrndx,
            ) = header
    except struct.error as exc:
        raise ELFError("truncated ELF header") from exc

    # Program headers.
    for index in range(phnum):
        offset = phoff + index * phentsize
        try:
            if bits == 64:
                p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align = struct.unpack_from(
                    prefix + "IIQQQQQQ", data, offset
                )
            else:
                p_type, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_flags, p_align = struct.unpack_from(
                    prefix + "IIIIIIII", data, offset
                )
        except struct.error as exc:
            raise ELFError("truncated program header") from exc
        elf.programs.append(
            ProgramHeader(p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align)
        )

    # Section headers first without names, then resolve shstrtab.
    raw_sections: list[tuple[int, Section]] = []
    for index in range(shnum):
        offset = shoff + index * shentsize
        try:
            if bits == 64:
                name_off, s_type, s_flags, s_addr, s_offset, s_size, s_link, s_info, s_align, s_entsize = struct.unpack_from(
                    prefix + "IIQQQQIIQQ", data, offset
                )
            else:
                name_off, s_type, s_flags, s_addr, s_offset, s_size, s_link, s_info, s_align, s_entsize = struct.unpack_from(
                    prefix + "IIIIIIIIII", data, offset
                )
        except struct.error as exc:
            raise ELFError("truncated section header") from exc
        raw_sections.append(
            (name_off, Section("", s_type, s_flags, s_addr, s_offset, s_size, s_link, s_info, s_align, s_entsize))
        )
    if 0 <= shstrndx < len(raw_sections):
        shstr = raw_sections[shstrndx][1]
        shstr_data = _slice(data, shstr.offset, shstr.size, "section string table")
    else:
        shstr_data = b""
    for name_off, section in raw_sections:
        section.name = _cstring(shstr_data, name_off)
        elf.sections.append(section)

    for program in elf.programs:
        if program.type == PT_INTERP:
            elf.interpreter = _cstring(_slice(data, program.offset, program.filesz, "interpreter"), 0)

    _parse_dynamic(elf, prefix)
    _parse_symbols(elf, prefix)
    _parse_qnx_sections(elf)
    _parse_notes(elf, prefix)
    return elf


def _vaddr_to_offset(elf: ELFFile, vaddr: int) -> int | None:
    for program in elf.programs:
        if program.type != PT_LOAD:
            continue
        if program.vaddr <= vaddr < program.vaddr + program.filesz:
            return program.offset + (vaddr - program.vaddr)
    # Some linkers use file offsets directly in synthetic/stripped files.
    if 0 <= vaddr < len(elf.data):
        return vaddr
    return None


def _parse_dynamic(elf: ELFFile, prefix: str) -> None:
    dynamic_section = next((s for s in elf.sections if s.type == SHT_DYNAMIC), None)
    dynamic_program = next((p for p in elf.programs if p.type == PT_DYNAMIC), None)
    if dynamic_section is not None:
        offset, size = dynamic_section.offset, dynamic_section.size
    elif dynamic_program is not None:
        offset, size = dynamic_program.offset, dynamic_program.filesz
    else:
        return
    entry_size = 16 if elf.bits == 64 else 8
    fmt = prefix + ("qQ" if elf.bits == 64 else "iI")
    for pos in range(offset, offset + size - entry_size + 1, entry_size):
        try:
            tag, value = struct.unpack_from(fmt, elf.data, pos)
        except struct.error:
            break
        elf.dynamic.append((tag, value))
        if tag == DT_NULL:
            break

    values = elf.dynamic_values
    strtab = b""
    if dynamic_section is not None and 0 <= dynamic_section.link < len(elf.sections):
        linked = elf.sections[dynamic_section.link]
        if linked.type == SHT_STRTAB:
            strtab = elf.section_bytes(linked)
    if not strtab and DT_STRTAB in values:
        str_offset = _vaddr_to_offset(elf, values[DT_STRTAB][0])
        str_size = values.get(DT_STRSZ, [0])[0]
        if str_offset is not None and str_size:
            strtab = _slice(elf.data, str_offset, str_size, "dynamic string table")

    def dyn_string(tag: int) -> list[str]:
        return [_cstring(strtab, value) for value in values.get(tag, []) if _cstring(strtab, value)]

    elf.needed = dyn_string(DT_NEEDED)
    sonames = dyn_string(DT_SONAME)
    elf.soname = sonames[0] if sonames else None
    rpaths = dyn_string(DT_RPATH)
    elf.rpath = rpaths[0] if rpaths else None
    runpaths = dyn_string(DT_RUNPATH)
    elf.runpath = runpaths[0] if runpaths else None


def _parse_symbols(elf: ELFFile, prefix: str) -> None:
    names: set[str] = set()
    for section in elf.sections:
        if section.type not in (SHT_SYMTAB, SHT_DYNSYM) or not section.entsize:
            continue
        if not (0 <= section.link < len(elf.sections)):
            continue
        strtab = elf.section_bytes(elf.sections[section.link])
        count = section.size // section.entsize
        for index in range(count):
            offset = section.offset + index * section.entsize
            try:
                if elf.bits == 64:
                    name_off = struct.unpack_from(prefix + "I", elf.data, offset)[0]
                else:
                    name_off = struct.unpack_from(prefix + "I", elf.data, offset)[0]
            except struct.error:
                break
            name = _cstring(strtab, name_off)
            if name:
                names.add(name.split("@")[0])
    elf.symbols = sorted(names)


def _parse_qnx_sections(elf: ELFFile) -> None:
    section = elf.section(".QNX.command.line")
    if section is not None:
        raw = elf.section_bytes(section)
        elf.qnx_command_line = [
            part.decode("utf-8", "replace") for part in raw.split(b"\x00") if part.strip()
        ]


def _parse_notes(elf: ELFFile, prefix: str) -> None:
    for section in elf.sections:
        if section.type != SHT_NOTE:
            continue
        raw = elf.section_bytes(section)
        pos = 0
        while pos + 12 <= len(raw):
            namesz, descsz, note_type = struct.unpack_from(prefix + "III", raw, pos)
            pos += 12
            name = raw[pos : pos + namesz].rstrip(b"\x00")
            pos += (namesz + 3) & ~3
            desc = raw[pos : pos + descsz]
            pos += (descsz + 3) & ~3
            if name == b"GNU" and note_type == 3 and desc:
                elf.build_id = desc.hex()
