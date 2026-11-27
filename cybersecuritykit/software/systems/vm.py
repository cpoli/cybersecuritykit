"""A toy virtual machine for memory-safety bugs, with switchable mitigations.

The machine has four 16-bit registers ``r0``-``r3``, a stack pointer, and 64 KiB
of byte-addressed little-endian memory split into regions: program text at
``0x1000``, writable data at ``0x3000``, a toy libc at ``0x4000`` and a stack
below ``0xEF00``. Programs are written in a small assembly language (see
:func:`assemble`) and start in libc's ``_start``, which calls ``main``, so the
stack holds a return address into libc as on a real system.

The instruction set is closed. Its only input and output are two in-memory
tapes, ``stdin`` and ``output``; ``SHELL`` merely records its argument and stops
the machine, standing in for the privileged action an attacker wants. Nothing
in it can reach the host: there is no system call, file or network instruction,
and an unknown opcode is an illegal-instruction fault.

The mitigations follow their originals at toy scale: StackGuard canaries
(Cowan et al., 1998), W^X (OpenBSD 3.3, 2003), PaX-style ASLR (2001) of the libc
base and stack top, and control-flow integrity (Abadi et al., 2005) as a
shadow stack for returns plus ``ENTRY`` labels for indirect calls.
"""

from __future__ import annotations

import ast
import functools
import random
import re

from cybersecuritykit import _validation
from cybersecuritykit.constants import DEFAULT_SEED
from cybersecuritykit.software.core.base import (
    Instruction,
    Layout,
    Mitigations,
    Program,
    Region,
    VMResult,
)

__all__: list[str] = [
    "DATA_BASE",
    "LIBC_BASE",
    "OPCODES",
    "STACK_TOP",
    "TEXT_BASE",
    "assemble",
    "disassemble",
    "memory_map",
    "run",
    "toy_libc",
]

TEXT_BASE = 0x1000
"""int: Load address of a program's text."""
DATA_BASE = 0x3000
"""int: Load address of a program's data."""
LIBC_BASE = 0x4000
"""int: Load address of the toy libc without ASLR."""
STACK_TOP = 0xEF00
"""int: Top of the stack without ASLR; 256 bytes above it stay mapped, like argv."""

_MEMORY = 0x10000
_STACK_START, _STACK_END = 0xD000, 0xF000
_SLIDE = 0x10
_MAX_ENVIRONMENT = 0x100
_MAX_STRING = 64

OPCODES: dict[str, tuple[int, str]] = {
    "HALT": (0x01, ""),
    "MOVI": (0x02, "ri"),
    "MOV": (0x03, "rr"),
    "ADD": (0x04, "rr"),
    "SUB": (0x05, "rr"),
    "LT": (0x06, "rr"),
    "LDB": (0x07, "rr"),
    "STB": (0x08, "rr"),
    "LDW": (0x09, "rr"),
    "STW": (0x0B, "rr"),
    "PUSH": (0x0C, "r"),
    "POP": (0x0D, "r"),
    "JMP": (0x0E, "i"),
    "JZ": (0x0F, "ri"),
    "JNZ": (0x10, "ri"),
    "CALL": (0x11, "i"),
    "CALLR": (0x12, "r"),
    "RET": (0x13, ""),
    "GETSP": (0x14, "r"),
    "ALLOC": (0x15, "i"),
    "FREE": (0x16, "i"),
    "GETS": (0x17, "r"),
    "READ": (0x18, "rr"),
    "WRITE": (0x19, "rr"),
    "PRINTF": (0x1B, "r"),
    "SHELL": (0x1C, "r"),
    "CANARY": (0x1D, ""),
    "CHECK": (0x1E, ""),
    "ENTRY": (0x1F, ""),
    "ABORT": (0x20, ""),
    "NOP": (0x90, ""),
}
"""dict: Every instruction, as ``mnemonic: (opcode, operand kinds)``.

Kinds are ``r`` (a register byte, 0-3) and ``i`` (a 16-bit little-endian
immediate). ``LT rd, rs`` sets ``rd`` to 1 when ``rd < rs`` (unsigned), else 0.
``LDB``/``LDW rd, rs`` load from address ``rs``; ``STB``/``STW rd, rs`` store
``rs`` at address ``rd``. ``GETS r`` copies a line of input to address ``r``
with no bound, like C's ``gets``; ``READ rd, rn`` copies at most ``rn`` bytes and
sets ``rn`` to the count; ``WRITE rs, rn`` outputs ``rn`` bytes; ``PRINTF r``
formats the string at ``r`` with arguments taken from the stack. Opcode
``0x0A`` (newline) is deliberately unused.
"""

_DECODE = {opcode: (name, kinds) for name, (opcode, kinds) in OPCODES.items()}
_TRANSFERS = {"JMP", "JZ", "JNZ", "CALL", "CALLR", "RET"}

_LIBC_SOURCE = """
_start:
    PUSH r0
    CALL main
    HALT
system:
    ENTRY
    GETSP r1
    MOVI r2, 2
    ADD r1, r2
    LDW r0, r1
shell_call:
    SHELL r0
pop_pop_ret:
    POP r1
    POP r0
    RET
add_ret:
    ADD r0, r1
    RET
binsh:
    .string "/bin/sh"
"""

_R, _W, _X = 1, 2, 4


def _size(kinds: str) -> int:
    return 1 + sum(1 if k == "r" else 2 for k in kinds)


def _strip_comment(line: str) -> str:
    quoted = False
    for i, c in enumerate(line):
        if c == '"':
            quoted = not quoted
        elif c == ";" and not quoted:
            return line[:i].strip()
    return line.strip()


_TERM = re.compile(r"\s*([+-]?)\s*([A-Za-z_][A-Za-z_0-9]*|0[xX][0-9a-fA-F]+|\d+)\s*")


def _value(text: str, symbols: dict[str, int], lineno: int) -> int:
    total, position = 0, 0
    text = text.strip()
    while position < len(text):
        match = _TERM.match(text, position)
        if match is None or (position and not match.group(1)):
            raise ValueError(f"line {lineno}: cannot parse {text!r}")
        sign, token = match.groups()
        if token[0].isdigit():
            number = int(token, 0)
        elif token in symbols:
            number = symbols[token]
        else:
            raise ValueError(f"line {lineno}: unknown label {token!r}")
        total += -number if sign == "-" else number
        position = match.end()
    if not text:
        raise ValueError(f"line {lineno}: missing operand")
    return total & 0xFFFF


def _string(text: str, lineno: int) -> bytes:
    try:
        value = ast.literal_eval(text)
    except (ValueError, SyntaxError):
        value = None
    if not isinstance(value, str):
        raise ValueError(f"line {lineno}: .string needs a quoted string")
    return value.encode("latin-1") + b"\x00"


def _assemble(
    source: str, text_base: int, data_base: int, externs: tuple[tuple[str, int], ...]
) -> Program:
    items: list[tuple[str, int, str, str]] = []  # section, lineno, op, operands
    labels: dict[str, tuple[str, int]] = {}
    offsets = {"text": 0, "data": 0}
    section = "text"
    for lineno, raw in enumerate(source.splitlines(), 1):
        line = _strip_comment(raw)
        while (match := re.match(r"([A-Za-z_][A-Za-z_0-9]*):\s*", line)) is not None:
            name = match.group(1)
            if name in labels:
                raise ValueError(f"line {lineno}: duplicate label {name!r}")
            labels[name] = (section, offsets[section])
            line = line[match.end() :]
        if not line:
            continue
        op, _, operands = line.partition(" ")
        op, operands = op.strip(), operands.strip()
        if op in (".text", ".data"):
            section = op[1:]
            continue
        if op == ".byte":
            size = len(operands.split(","))
        elif op == ".word":
            size = 2 * len(operands.split(","))
        elif op == ".zero":
            size = _value(operands, {}, lineno)
        elif op == ".string":
            size = len(_string(operands, lineno))
        elif op.upper() in OPCODES:
            size = _size(OPCODES[op.upper()][1])
        else:
            raise ValueError(f"line {lineno}: unknown instruction {op!r}")
        items.append((section, lineno, op, operands))
        offsets[section] += size
    bases = {"text": text_base, "data": data_base}
    symbols = dict(externs)
    symbols.update({name: bases[sec] + offset for name, (sec, offset) in labels.items()})
    code = {"text": bytearray(), "data": bytearray()}
    for sec, lineno, op, operands in items:
        out = code[sec]
        if op == ".byte":
            out.extend(_value(v, symbols, lineno) & 0xFF for v in operands.split(","))
        elif op == ".word":
            for v in operands.split(","):
                out.extend(_value(v, symbols, lineno).to_bytes(2, "little"))
        elif op == ".zero":
            out.extend(bytes(_value(operands, {}, lineno)))
        elif op == ".string":
            out.extend(_string(operands, lineno))
        else:
            opcode, kinds = OPCODES[op.upper()]
            args = [a.strip() for a in operands.split(",")] if operands else []
            if len(args) != len(kinds):
                raise ValueError(f"line {lineno}: {op} takes {len(kinds)} operand(s)")
            out.append(opcode)
            for kind, arg in zip(kinds, args, strict=True):
                if kind == "r":
                    if re.fullmatch(r"r[0-3]", arg) is None:
                        raise ValueError(f"line {lineno}: {arg!r} is not a register r0-r3")
                    out.append(int(arg[1]))
                else:
                    out.extend(_value(arg, symbols, lineno).to_bytes(2, "little"))
    return Program(
        text=bytes(code["text"]),
        data=bytes(code["data"]),
        text_base=text_base,
        data_base=data_base,
        symbols=tuple(sorted((n, v) for n, v in symbols.items() if n in labels)),
    )


def assemble(source: str) -> Program:
    """Assemble toy-VM source into a program loaded at :data:`TEXT_BASE`.

    Each line holds optional ``label:`` prefixes and one instruction or
    directive; ``;`` starts a comment. Operands are registers ``r0``-``r3`` or
    expressions of numbers and labels joined by ``+`` and ``-``. Directives:
    ``.text`` and ``.data`` choose the section (text by default), ``.byte``,
    ``.word``, ``.zero n`` and ``.string "..."`` (NUL-terminated) emit data.
    A runnable program defines ``main``.

    Parameters
    ----------
    source : str
        The assembly text.

    Returns
    -------
    Program
        Text, data and every label's address.

    Raises
    ------
    ValueError
        An unknown instruction (there is no system call to name), a bad
        operand, or an unknown or duplicate label.

    Examples
    --------
    >>> from cybersecuritykit import software
    >>> program = software.assemble("main: MOVI r0, 7\\n HALT")
    >>> program.text.hex(), hex(program.address("main"))
    ('0200070001', '0x1000')
    """
    if not isinstance(source, str):
        raise TypeError("source must be a str")
    return _assemble(source, TEXT_BASE, DATA_BASE, ())


@functools.lru_cache(maxsize=512)
def _libc(base: int) -> Program:
    return _assemble(_LIBC_SOURCE, base, 0, (("main", TEXT_BASE),))


def toy_libc(base: int = LIBC_BASE) -> Program:
    """Return the toy libc as it would be loaded at ``base``.

    It holds ``_start`` (which calls ``main``), ``system`` (which passes its
    stack argument to ``SHELL``), two short routines that end in ``RET`` and
    the string ``"/bin/sh"``: the pieces that return-into-libc and
    return-oriented programming reuse.

    Parameters
    ----------
    base : int
        Load address; ASLR moves it in steps of 16 bytes.

    Returns
    -------
    Program
        Its code in ``text`` and its labels.

    Examples
    --------
    >>> from cybersecuritykit import software
    >>> hex(software.toy_libc().address("system"))
    '0x4006'
    """
    _validation.integer(base, "base")
    if base > _MEMORY - 0x100:
        raise ValueError("base must leave room for libc in 64 KiB")
    return _libc(base)


def _layout(mitigations: Mitigations, seed: int) -> Layout:
    rng = random.Random(seed)
    canary = rng.randrange(1, 0x10000)
    span = 1 << mitigations.aslr_bits
    libc_slide, stack_slide = rng.randrange(span), rng.randrange(span)
    return Layout(LIBC_BASE + _SLIDE * libc_slide, STACK_TOP - _SLIDE * stack_slide, canary)


def _check_inputs(program: Program, mitigations: Mitigations, seed: int) -> None:
    if not isinstance(program, Program):
        raise TypeError("program must be a Program")
    if not isinstance(mitigations, Mitigations):
        raise TypeError("mitigations must be Mitigations")
    _validation.seed(seed)


def memory_map(
    program: Program, mitigations: Mitigations | None = None, seed: int = DEFAULT_SEED
) -> tuple[Region, ...]:
    """Return the mapped regions of a run and their permissions.

    Without W^X every mapped byte is readable, writable and executable, as on
    the machines of the 1990s; with it, code is ``r-x`` and data ``rw-``.

    Parameters
    ----------
    program : Program
        The program to load.
    mitigations : Mitigations, optional
        Defences; ASLR moves the libc and stack regions.
    seed : int, optional
        Seed of the run's layout.

    Returns
    -------
    tuple of Region
        Text, data, libc and stack, in address order.

    Examples
    --------
    >>> from cybersecuritykit import software
    >>> program = software.assemble("main: HALT")
    >>> [r.permissions for r in software.memory_map(program, software.Mitigations(wx=True))]
    ['r-x', 'rw-', 'r-x', 'rw-']
    """
    mitigations = Mitigations() if mitigations is None else mitigations
    _check_inputs(program, mitigations, seed)
    return _regions(program, mitigations, _layout(mitigations, seed))


def _regions(program: Program, mitigations: Mitigations, layout: Layout) -> tuple[Region, ...]:
    code, data = ("r-x", "rw-") if mitigations.wx else ("rwx", "rwx")
    libc = _libc(layout.libc_base)
    return (
        Region("text", program.text_base, program.text_base + max(len(program.text), 1), code),
        Region("data", program.data_base, program.data_base + max(len(program.data), 1), data),
        Region("libc", layout.libc_base, layout.libc_base + len(libc.text), code),
        Region("stack", _STACK_START, _STACK_END, data),
    )


def _decode(memory: bytes | bytearray, address: int) -> Instruction | None:
    if address >= len(memory) or memory[address] not in _DECODE:
        return None
    name, kinds = _DECODE[memory[address]]
    size = _size(kinds)
    if address + size > len(memory):
        return None
    operands: list[int] = []
    parts: list[str] = []
    position = address + 1
    for kind in kinds:
        if kind == "r":
            if memory[position] > 3:
                return None
            operands.append(memory[position])
            parts.append(f"r{memory[position]}")
            position += 1
        else:
            value = memory[position] | memory[position + 1] << 8
            operands.append(value)
            parts.append(f"0x{value:04x}")
            position += 2
    return Instruction(address, name, tuple(operands), size, f"{name} {', '.join(parts)}".rstrip())


def disassemble(program: Program) -> tuple[Instruction, ...]:
    """Decode a program's text from its first byte to its last.

    Bytes that are not an instruction (such as strings) decode as ``.byte``.

    Parameters
    ----------
    program : Program
        An assembled program, or :func:`toy_libc`.

    Returns
    -------
    tuple of Instruction
        One per instruction, with absolute addresses.

    Examples
    --------
    >>> from cybersecuritykit import software
    >>> [i.text for i in software.disassemble(software.assemble("main: MOVI r1, 5\\n RET"))]
    ['MOVI r1, 0x0005', 'RET']
    """
    if not isinstance(program, Program):
        raise TypeError("program must be a Program")
    memory = bytes(program.text_base) + program.text
    found: list[Instruction] = []
    address = program.text_base
    while address < len(memory):
        instruction = _decode(memory, address)
        if instruction is None:
            instruction = Instruction(
                address, ".byte", (memory[address],), 1, f".byte 0x{memory[address]:02x}"
            )
        found.append(instruction)
        address += instruction.size
    return tuple(found)


class _Stop(Exception):
    def __init__(self, outcome: str, reason: str, mitigation: str | None = None) -> None:
        super().__init__(reason)
        self.outcome, self.reason, self.mitigation = outcome, reason, mitigation


class _Machine:
    def __init__(
        self, program: Program, stdin: bytes, mitigations: Mitigations, layout: Layout
    ) -> None:
        self.memory = bytearray(_MEMORY)
        self.perm = bytearray(_MEMORY + 2)  # a word read at 0xFFFF faults
        self.mitigations, self.layout = mitigations, layout
        libc = _libc(layout.libc_base)
        for region in _regions(program, mitigations, layout):
            flags = sum(
                f for f, c in zip((_R, _W, _X), region.permissions, strict=True) if c != "-"
            )
            self.perm[region.start : region.end] = bytes([flags]) * (region.end - region.start)
        for base, blob in (
            (program.text_base, program.text),
            (program.data_base, program.data),
            (layout.libc_base, libc.text),
        ):
            self.memory[base : base + len(blob)] = blob
        self.stdin, self.position = stdin, 0
        self.output = bytearray()
        self.regs = [0, 0, 0, 0]
        self.sp = layout.stack_top
        self.shadow: list[int] = []
        self.coverage: set[tuple[int, int]] = set()
        self.pc = libc.address("_start")
        self.command: bytes | None = None

    # memory -----------------------------------------------------------------
    def _check(self, address: int, n: int, flag: int, verb: str) -> None:
        for a in range(address, address + n):
            if not self.perm[a]:
                raise _Stop("fault", f"segmentation fault: {verb} at 0x{a:04x}")
            if not self.perm[a] & flag:
                raise _Stop("fault", f"W^X: {verb} non-{verb}able memory at 0x{a:04x}", "wx")

    def read(self, address: int, n: int) -> bytes:
        self._check(address, n, _R, "read")
        return bytes(self.memory[address : address + n])

    def write(self, address: int, blob: bytes) -> None:
        self._check(address, len(blob), _W, "write")
        self.memory[address : address + len(blob)] = blob

    def word(self, address: int) -> int:
        return int.from_bytes(self.read(address, 2), "little")

    def string(self, address: int) -> bytes:
        out = bytearray()
        while len(out) < _MAX_STRING and (b := self.read(address + len(out), 1)) != b"\x00":
            out += b
        return bytes(out)

    def push(self, value: int) -> None:
        self.sp = (self.sp - 2) & 0xFFFF
        self.write(self.sp, value.to_bytes(2, "little"))

    def pop(self) -> int:
        value = self.word(self.sp)
        self.sp = (self.sp + 2) & 0xFFFF
        return value

    # execution --------------------------------------------------------------
    def step(self) -> None:
        pc = self.pc
        if not self.perm[pc]:
            raise _Stop("fault", f"segmentation fault: execute at 0x{pc:04x}")
        if not self.perm[pc] & _X:
            raise _Stop("fault", f"W^X: execute non-executable memory at 0x{pc:04x}", "wx")
        instruction = _decode(self.memory, pc)
        if instruction is None:
            raise _Stop("fault", f"illegal instruction 0x{self.memory[pc]:02x} at 0x{pc:04x}")
        self.pc = (pc + instruction.size) & 0xFFFF
        getattr(self, "op_" + instruction.mnemonic)(*instruction.operands)
        if instruction.mnemonic in _TRANSFERS:
            self.coverage.add((pc, self.pc))

    def op_HALT(self) -> None:
        raise _Stop("exit", "halted")

    def op_MOVI(self, r: int, value: int) -> None:
        self.regs[r] = value

    def op_MOV(self, d: int, s: int) -> None:
        self.regs[d] = self.regs[s]

    def op_ADD(self, d: int, s: int) -> None:
        self.regs[d] = (self.regs[d] + self.regs[s]) & 0xFFFF

    def op_SUB(self, d: int, s: int) -> None:
        self.regs[d] = (self.regs[d] - self.regs[s]) & 0xFFFF

    def op_LT(self, d: int, s: int) -> None:
        self.regs[d] = int(self.regs[d] < self.regs[s])

    def op_LDB(self, d: int, s: int) -> None:
        self.regs[d] = self.read(self.regs[s], 1)[0]

    def op_STB(self, d: int, s: int) -> None:
        self.write(self.regs[d], bytes([self.regs[s] & 0xFF]))

    def op_LDW(self, d: int, s: int) -> None:
        self.regs[d] = self.word(self.regs[s])

    def op_STW(self, d: int, s: int) -> None:
        self.write(self.regs[d], self.regs[s].to_bytes(2, "little"))

    def op_PUSH(self, r: int) -> None:
        self.push(self.regs[r])

    def op_POP(self, r: int) -> None:
        self.regs[r] = self.pop()

    def op_JMP(self, target: int) -> None:
        self.pc = target

    def op_JZ(self, r: int, target: int) -> None:
        if self.regs[r] == 0:
            self.pc = target

    def op_JNZ(self, r: int, target: int) -> None:
        if self.regs[r] != 0:
            self.pc = target

    def _call(self, target: int) -> None:
        self.push(self.pc)
        self.shadow.append(self.pc)
        self.pc = target

    def op_CALL(self, target: int) -> None:
        self._call(target)

    def op_CALLR(self, r: int) -> None:
        target = self.regs[r]
        if self.mitigations.cfi and self.memory[target] != OPCODES["ENTRY"][0]:
            raise _Stop("fault", f"CFI: indirect call to 0x{target:04x} is not an ENTRY", "cfi")
        self._call(target)

    def op_RET(self) -> None:
        target = self.pop()
        if self.mitigations.cfi:
            if self.shadow[-1:] != [target]:
                raise _Stop(
                    "fault", f"CFI: return to 0x{target:04x} does not match the shadow stack", "cfi"
                )
            self.shadow.pop()
        self.pc = target

    def op_GETSP(self, r: int) -> None:
        self.regs[r] = self.sp

    def op_ALLOC(self, n: int) -> None:
        self.sp = (self.sp - n) & 0xFFFF

    def op_FREE(self, n: int) -> None:
        self.sp = (self.sp + n) & 0xFFFF

    def op_GETS(self, r: int) -> None:
        end = self.stdin.find(b"\n", self.position)
        stop = len(self.stdin) if end < 0 else end
        line = self.stdin[self.position : stop]
        self.position = stop + (end >= 0)
        self.write(self.regs[r], line + b"\x00")

    def op_READ(self, d: int, n: int) -> None:
        chunk = self.stdin[self.position : self.position + self.regs[n]]
        self.position += len(chunk)
        self.write(self.regs[d], chunk)
        self.regs[n] = len(chunk)

    def op_WRITE(self, s: int, n: int) -> None:
        self.output += self.read(self.regs[s], self.regs[n])

    def op_PRINTF(self, r: int) -> None:
        fmt, printed, index, i = self.string(self.regs[r]), bytearray(), 0, 0
        while i < len(fmt):
            c = fmt[i : i + 1]
            i += 1
            if c != b"%":
                printed += c
                continue
            spec = re.match(rb"(?:(\d{1,2})\$)?(\d{0,4})([xns%])", fmt[i:])
            if spec is None:
                printed += c
                continue
            i += spec.end()
            position, width, conversion = spec.groups()
            if conversion == b"%":
                printed += b"%"
                continue
            if position is not None:
                slot = int(position) - 1
            else:
                slot, index = index, index + 1
            argument = self.word((self.sp + 2 * slot) & 0xFFFF)
            if conversion == b"x":
                text = b"%04x" % argument
            elif conversion == b"s":
                text = self.string(argument)
            else:
                self.write(argument, (len(printed) & 0xFFFF).to_bytes(2, "little"))
                continue
            printed += text.rjust(int(width or 0))
        self.output += printed

    def op_SHELL(self, r: int) -> None:
        self.command = self.string(self.regs[r])
        raise _Stop("shell", f"SHELL ran {self.command!r}")

    def op_CANARY(self) -> None:
        self.push(self.layout.canary if self.mitigations.canary else 0)

    def op_CHECK(self) -> None:
        value = self.pop()
        if self.mitigations.canary and value != self.layout.canary:
            raise _Stop("fault", "stack smashing detected: the canary changed", "canary")

    def op_ENTRY(self) -> None:
        pass

    def op_ABORT(self) -> None:
        raise _Stop("abort", f"ABORT at 0x{(self.pc - 1) & 0xFFFF:04x}")

    def op_NOP(self) -> None:
        pass


def run(
    program: Program,
    stdin: bytes = b"",
    mitigations: Mitigations | None = None,
    seed: int = DEFAULT_SEED,
    *,
    environment: bytes = b"",
    max_steps: int = 10_000,
) -> VMResult:
    """Run a program on the toy VM until it halts, faults or runs out of steps.

    Parameters
    ----------
    program : Program
        From :func:`assemble`; it must define ``main``.
    stdin : bytes, optional
        The input tape.
    mitigations : Mitigations, optional
        Defences to switch on; none by default.
    seed : int, optional
        Seeds the canary and the ASLR slides. Runs with the same seed share
        them, like the children of a forking server.
    environment : bytes, optional
        Bytes placed at the top of the stack before ``_start``, shifting every
        frame down, as environment variables do (at most 256 bytes).
    max_steps : int, optional
        Instruction budget; a run that exceeds it times out.

    Returns
    -------
    VMResult
        Outcome, output, the ``SHELL`` argument if any, steps, edge coverage,
        layout and the mitigation that fired.

    Examples
    --------
    >>> from cybersecuritykit import software
    >>> program = software.assemble("main: MOVI r0, 0\\n LDB r1, r0\\n HALT")
    >>> software.run(program).reason
    'segmentation fault: read at 0x0000'
    """
    mitigations = Mitigations() if mitigations is None else mitigations
    _check_inputs(program, mitigations, seed)
    _validation.byte_string(stdin, "stdin")
    _validation.byte_string(environment, "environment")
    _validation.integer(max_steps, "max_steps", 1)
    if len(environment) > _MAX_ENVIRONMENT:
        raise ValueError(f"environment must be at most {_MAX_ENVIRONMENT} bytes")
    program.address("main")
    layout = _layout(mitigations, seed)
    machine = _Machine(program, stdin, mitigations, layout)
    machine.sp -= len(environment)
    machine.memory[machine.sp : layout.stack_top] = environment
    steps = 0
    try:
        while True:
            if steps == max_steps:
                raise _Stop("timeout", f"no halt within {max_steps} steps")
            steps += 1
            machine.step()
    except _Stop as stop:
        outcome, reason, mitigation = stop.outcome, stop.reason, stop.mitigation
    return VMResult(
        outcome=outcome,
        reason=reason,
        output=bytes(machine.output),
        shell_command=machine.command,
        steps=steps,
        coverage=frozenset(machine.coverage),
        layout=layout,
        mitigation=mitigation,
    )
