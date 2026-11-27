"""Frozen result dataclasses for :mod:`cybersecuritykit.software`."""

from dataclasses import dataclass

from cybersecuritykit import _validation

__all__: list[str] = [
    "ASLRResult",
    "ConcolicResult",
    "FuzzResult",
    "Gadget",
    "HeartbleedResult",
    "Instruction",
    "Layout",
    "Mitigations",
    "Program",
    "QueryResult",
    "Region",
    "SmashResult",
    "SymbolicPath",
    "VMResult",
    "XSSResult",
]

MAX_ASLR_BITS = 8


@dataclass(frozen=True)
class Mitigations:
    """Switchable defences of the toy VM.

    Attributes
    ----------
    canary : bool
        StackGuard canaries: ``CANARY`` pushes a secret word and ``CHECK`` aborts
        when it changed. Off, the slot is still reserved but holds zero.
    wx : bool
        W^X: code is readable and executable, data and stack readable and
        writable, never both. Off, every mapped byte is all three.
    aslr_bits : int
        Bits of randomization (0 to 8) of the toy libc base and the stack top,
        in steps of 16 bytes.
    cfi : bool
        Control-flow integrity: returns must match a shadow stack and indirect
        calls must land on an ``ENTRY`` label.
    """

    canary: bool = False
    wx: bool = False
    aslr_bits: int = 0
    cfi: bool = False

    def __post_init__(self) -> None:
        for name in ("canary", "wx", "cfi"):
            if type(getattr(self, name)) is not bool:
                raise TypeError(f"{name} must be a bool")
        _validation.integer(self.aslr_bits, "aslr_bits")
        if self.aslr_bits > MAX_ASLR_BITS:
            raise ValueError(f"aslr_bits must be at most {MAX_ASLR_BITS}")


@dataclass(frozen=True)
class Instruction:
    """One decoded toy-VM instruction.

    Attributes
    ----------
    address : int
        Where it starts.
    mnemonic : str
        Its name, such as ``"MOVI"``.
    operands : tuple of int
        Register numbers and 16-bit immediates, in source order.
    size : int
        Its length in bytes.
    text : str
        Assembly text, such as ``"MOVI r0, 0x3000"``.
    """

    address: int
    mnemonic: str
    operands: tuple[int, ...]
    size: int
    text: str


@dataclass(frozen=True)
class Program:
    """An assembled toy-VM program.

    Attributes
    ----------
    text : bytes
        Code (and read-only strings), loaded at ``text_base``.
    data : bytes
        Writable globals, loaded at ``data_base``.
    text_base, data_base : int
        Load addresses.
    symbols : tuple of tuple
        Every label and its address, sorted by name.
    """

    text: bytes
    data: bytes
    text_base: int
    data_base: int
    symbols: tuple[tuple[str, int], ...]

    def address(self, name: str) -> int:
        """Return the address of label ``name``.

        Raises
        ------
        ValueError
            The program has no such label.
        """
        for label, value in self.symbols:
            if label == name:
                return value
        raise ValueError(f"no label {name!r}")


@dataclass(frozen=True)
class Layout:
    """Where one run placed the randomized parts of memory.

    Attributes
    ----------
    libc_base : int
        Load address of the toy libc.
    stack_top : int
        Highest stack address; the environment sits just below it.
    canary : int
        The run's canary word, used only when canaries are on.
    """

    libc_base: int
    stack_top: int
    canary: int


@dataclass(frozen=True)
class Region:
    """A mapped region of toy-VM memory.

    Attributes
    ----------
    name : str
        ``"text"``, ``"data"``, ``"libc"`` or ``"stack"``.
    start, end : int
        Half-open address range.
    permissions : str
        ``"rwx"``-style flags, such as ``"r-x"``.
    """

    name: str
    start: int
    end: int
    permissions: str


@dataclass(frozen=True)
class VMResult:
    """How a toy-VM run ended.

    Attributes
    ----------
    outcome : str
        ``"exit"`` (``HALT``), ``"shell"`` (the toy privileged action ran),
        ``"abort"`` (a planted ``ABORT``), ``"fault"`` or ``"timeout"``.
    reason : str
        A human-readable explanation of the outcome.
    output : bytes
        Everything written to the output tape.
    shell_command : bytes or None
        The string passed to ``SHELL``, when it ran.
    steps : int
        Instructions executed.
    coverage : frozenset of tuple
        Control-flow edges ``(from, to)`` taken by jumps, branches, calls and returns.
    layout : Layout
        The run's libc base, stack top and canary.
    mitigation : str or None
        ``"canary"``, ``"wx"`` or ``"cfi"`` when that defence stopped the run.
    """

    outcome: str
    reason: str
    output: bytes
    shell_command: bytes | None
    steps: int
    coverage: frozenset[tuple[int, int]]
    layout: Layout
    mitigation: str | None

    @property
    def crashed(self) -> bool:
        """Whether the run ended in an ``abort`` or a ``fault``."""
        return self.outcome in ("abort", "fault")


@dataclass(frozen=True)
class SmashResult:
    """Repeated stack smashing against a stack shifted by unknown environment sizes.

    Attributes
    ----------
    sled_length : int
        NOPs in front of the shellcode.
    jitter : int
        Largest environment size; each trial draws one uniformly from 0 to it.
    trials : int
        Attempts made.
    successes : int
        Attempts that reached ``SHELL``.
    success_rate : float
        ``successes / trials``.
    expected_rate : float
        The landing probability ``(min(sled, jitter) + 1) / (jitter + 1)``.
    environment_sizes : tuple of int
        The size drawn for each trial.
    target_address : int
        The return address the attacker wrote: the buffer's address with an
        empty environment.
    """

    sled_length: int
    jitter: int
    trials: int
    successes: int
    success_rate: float
    expected_rate: float
    environment_sizes: tuple[int, ...]
    target_address: int


@dataclass(frozen=True)
class Gadget:
    """A short instruction sequence ending in ``RET``, reusable in a ROP chain.

    Attributes
    ----------
    address : int
        Where it starts; it need not be an instruction boundary of the program.
    instructions : tuple of Instruction
        The decoded sequence, ``RET`` last.
    text : str
        The sequence as assembly, joined with ``"; "``.
    """

    address: int
    instructions: tuple[Instruction, ...]
    text: str


@dataclass(frozen=True)
class ASLRResult:
    """Outcome of :func:`~cybersecuritykit.software.systems.aslr.aslr_brute_force`.

    Attributes
    ----------
    bits : int
        Bits of libc randomization.
    rerandomize : bool
        Whether every attempt met a freshly randomized target.
    attempts : int
        Attacks sent, the successful one included.
    success : bool
        Whether one of them reached ``system("/bin/sh")``.
    libc_base : int or None
        The libc base that worked, or ``None``.
    """

    bits: int
    rerandomize: bool
    attempts: int
    success: bool
    libc_base: int | None


@dataclass(frozen=True)
class HeartbleedResult:
    """Outcome of :func:`~cybersecuritykit.software.systems.heartbleed.heartbleed`.

    Attributes
    ----------
    payload : bytes
        Bytes the heartbeat request actually carried.
    claimed_length : int
        Length the request claimed.
    response : bytes
        What the server echoed back.
    leaked : bytes
        The part of the response beyond the payload: memory the client never sent.
    """

    payload: bytes
    claimed_length: int
    response: bytes
    leaked: bytes


@dataclass(frozen=True)
class FuzzResult:
    """A fuzzing campaign against one toy program.

    Attributes
    ----------
    executions : int
        Inputs run.
    crashes : int
        Runs that ended in an ``abort`` or a ``fault``.
    first_crash : bytes or None
        The first crashing input.
    first_crash_at : int or None
        Its 1-based execution number.
    coverage_history : tuple of int
        Distinct control-flow edges seen after each execution.
    corpus : tuple of bytes
        Seeds and inputs kept because they reached new edges; empty for random fuzzing.
    """

    executions: int
    crashes: int
    first_crash: bytes | None
    first_crash_at: int | None
    coverage_history: tuple[int, ...]
    corpus: tuple[bytes, ...]


@dataclass(frozen=True)
class SymbolicPath:
    """One feasible path, found by symbolic execution.

    From :func:`~cybersecuritykit.software.systems.symbolic.symbolic_execute`.

    Attributes
    ----------
    constraints : tuple of str
        The path condition, one branch decision per entry, over input bytes
        ``in[0]``, ``in[1]``, ... (arithmetic is modulo 2**16).
    outcome : str
        ``"exit"``, ``"abort"`` or ``"timeout"``.
    example : bytes
        An input that satisfies the path condition.
    """

    constraints: tuple[str, ...]
    outcome: str
    example: bytes


@dataclass(frozen=True)
class ConcolicResult:
    """A DART-style directed test run.

    From :func:`~cybersecuritykit.software.systems.symbolic.concolic_test`.

    Attributes
    ----------
    inputs : tuple of bytes
        Every input executed, in order; the first is random.
    paths : tuple of tuple of str
        The path condition each input followed.
    crash : bytes or None
        The first input that reached ``ABORT``.
    """

    inputs: tuple[bytes, ...]
    paths: tuple[tuple[str, ...], ...]
    crash: bytes | None


@dataclass(frozen=True)
class QueryResult:
    """A login attempt on the toy query language.

    From :func:`~cybersecuritykit.software.systems.web.login`.

    Attributes
    ----------
    sql : str
        The statement the page sent.
    rows : tuple of tuple of str
        The ``(name, role)`` rows it returned.
    user : str or None
        The account logged in as: the first row's name, or None.
    """

    sql: str
    rows: tuple[tuple[str, ...], ...]
    user: str | None


@dataclass(frozen=True)
class XSSResult:
    """A rendered page, from :func:`~cybersecuritykit.software.systems.web.reflected_xss`.

    Attributes
    ----------
    page : str
        The HTML sent to the victim's browser.
    scripts : tuple of str
        Every script body the page would run.
    injected : tuple of str
        The scripts the page's template did not contain.
    """

    page: str
    scripts: tuple[str, ...]
    injected: tuple[str, ...]
