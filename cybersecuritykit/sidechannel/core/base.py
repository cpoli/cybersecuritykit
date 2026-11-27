"""Frozen result dataclasses for :mod:`cybersecuritykit.sidechannel`."""

from dataclasses import dataclass

__all__: list[str] = [
    "DFAResult",
    "DRAMBank",
    "EmanationResult",
    "ExponentRecoveryResult",
    "FactorRecoveryResult",
    "FaultyEncryption",
    "HammerResult",
    "KeyByteResult",
    "KeystrokeResult",
    "Lucky13Result",
    "PowerTraces",
    "PrimeProbeResult",
    "ProbingResult",
    "TVLAResult",
    "Templates",
    "TransientLeakResult",
]


@dataclass(frozen=True)
class ExponentRecoveryResult:
    """A private exponent recovered from a side channel.

    Attributes
    ----------
    exponent : int
        The recovered exponent.
    success : bool
        Whether it decrypts correctly under the public key, a check the
        attacker can run without knowing the true key.
    queries : int
        Device runs observed.
    operations : str
        The square (``"S"``) and multiply (``"M"``) sequence read off the
        channel, empty for attacks that never see it.
    margins : tuple[float, ...]
        Per-bit decision statistic, in bit order from the top: positive
        values favoured a 1.
    """

    exponent: int
    success: bool
    queries: int
    operations: str = ""
    margins: tuple[float, ...] = ()


@dataclass(frozen=True)
class FactorRecoveryResult:
    """A secret RSA prime recovered from a side channel or a fault.

    Attributes
    ----------
    factor : int
        The recovered factor (``1`` when the attack failed).
    success : bool
        Whether ``factor`` is a non-trivial divisor of the modulus.
    queries : int
        Device runs observed.
    margins : tuple[float, ...]
        Per-bit decision statistic, from the top bit down; positive values
        favoured a 1.
    """

    factor: int
    success: bool
    queries: int
    margins: tuple[float, ...] = ()


@dataclass(frozen=True)
class PowerTraces:
    """Simulated power traces of an AES device, one per plaintext.

    Samples ``0..15`` leak the AddRoundKey output byte by byte, samples
    ``16..31`` the SubBytes output, and the remaining samples are unrelated
    switching activity. A masked device leaks the output mask at ``0..15``
    and the masked SubBytes output at ``16..31`` instead.

    Attributes
    ----------
    plaintexts : tuple[bytes, ...]
        The 16-byte inputs.
    traces : tuple[tuple[float, ...], ...]
        One trace per plaintext.
    """

    plaintexts: tuple[bytes, ...]
    traces: tuple[tuple[float, ...], ...]

    @property
    def count(self) -> int:
        """Number of traces."""
        return len(self.traces)

    @property
    def samples(self) -> int:
        """Samples per trace."""
        return len(self.traces[0])

    def head(self, count: int) -> "PowerTraces":
        """The first ``count`` traces, to study how an attack scales."""
        return PowerTraces(self.plaintexts[:count], self.traces[:count])


@dataclass(frozen=True)
class KeyByteResult:
    """Scores of the 256 guesses for one key byte.

    Attributes
    ----------
    key_byte : int
        The best-scoring guess.
    scores : tuple[float, ...]
        Score of every guess, higher is better.
    traces : int
        Traces or measurements used.
    """

    key_byte: int
    scores: tuple[float, ...]
    traces: int

    def rank(self, value: int) -> int:
        """Rank of ``value`` among the guesses: ``0`` means the attack chose it."""
        return sum(s > self.scores[value] for s in self.scores)


@dataclass(frozen=True)
class Templates:
    """Gaussian templates profiled on a device whose key the attacker controls.

    Attributes
    ----------
    byte : int
        Key-byte position the templates model.
    points : tuple[int, ...]
        Sample indices of the points of interest.
    means : tuple[tuple[float, ...], ...]
        Mean vector at ``points`` for each of the 256 intermediate values.
    precision : tuple[tuple[float, ...], ...]
        Inverse of the pooled covariance matrix.
    profiling_traces : int
        Traces spent building the templates.
    """

    byte: int
    points: tuple[int, ...]
    means: tuple[tuple[float, ...], ...]
    precision: tuple[tuple[float, ...], ...]
    profiling_traces: int


@dataclass(frozen=True)
class ProbingResult:
    """Exhaustive check of a masked gadget in the Ishai-Sahai-Wagner probing model.

    Attributes
    ----------
    gadget : str
        ``"isw"`` or ``"naive"``.
    shares : int
        Number of shares per input.
    probes : int
        Number of wires the adversary may read.
    secure : bool
        Whether every set of ``probes`` wires has the same joint distribution
        for every secret input.
    probe_sets : int
        Probe sets examined.
    leaking_set : tuple[str, ...]
        The first leaking probe set found, empty when secure.
    """

    gadget: str
    shares: int
    probes: int
    secure: bool
    probe_sets: int
    leaking_set: tuple[str, ...] = ()


@dataclass(frozen=True)
class TVLAResult:
    """Fixed-versus-random Welch t-test per sample (Goodwill et al., 2011).

    Attributes
    ----------
    t : tuple[float, ...]
        Welch's t statistic at every sample.
    threshold : float
        The pass/fail bound, 4.5 by convention.
    """

    t: tuple[float, ...]
    threshold: float

    @property
    def max_abs_t(self) -> float:
        """Largest :math:`|t|` over the trace."""
        return max(abs(v) for v in self.t)

    @property
    def leaks(self) -> bool:
        """Whether any sample exceeds the threshold."""
        return self.max_abs_t > self.threshold


@dataclass(frozen=True)
class PrimeProbeResult:
    """High key nibbles recovered by Osvik-Shamir-Tromer prime+probe.

    Attributes
    ----------
    nibbles : tuple[int, ...]
        Recovered high nibble of each of the 16 key bytes.
    scores : tuple[tuple[float, ...], ...]
        For each byte, how often each of the 16 candidate nibbles predicted a
        cache set that was seen accessed.
    measurements : int
        Encryptions observed.
    """

    nibbles: tuple[int, ...]
    scores: tuple[tuple[float, ...], ...]
    measurements: int


@dataclass(frozen=True)
class FaultyEncryption:
    """One plaintext encrypted twice, once correctly and once with an injected fault.

    Attributes
    ----------
    plaintext, ciphertext, faulty : bytes
        The 16-byte input, the correct output and the faulty output.
    """

    plaintext: bytes
    ciphertext: bytes
    faulty: bytes


@dataclass(frozen=True)
class DFAResult:
    """Outcome of differential fault analysis on the last AES round.

    Attributes
    ----------
    key : bytes or None
        The AES-128 master key, or ``None`` while candidates remain.
    candidates : tuple[tuple[int, ...], ...]
        The surviving guesses for each byte of the last round key.
    faults : int
        Faulty encryptions used.
    """

    key: bytes | None
    candidates: tuple[tuple[int, ...], ...]
    faults: int


@dataclass(frozen=True)
class Lucky13Result:
    """Plaintext recovered by the Lucky Thirteen timing attack.

    Attributes
    ----------
    plaintext : bytes
        The recovered trailing bytes of the target block.
    queries : int
        Records sent to the receiver.
    """

    plaintext: bytes
    queries: int


@dataclass(frozen=True)
class KeystrokeResult:
    """Candidate passwords ranked by the likelihood of observed keystroke timings.

    Attributes
    ----------
    candidates : tuple[str, ...]
        Dictionary words, most likely first.
    log_likelihoods : tuple[float, ...]
        Log-likelihood of each, in the same order.
    """

    candidates: tuple[str, ...]
    log_likelihoods: tuple[float, ...]

    def rank(self, word: str) -> int:
        """Zero-based position of ``word`` in the ranking."""
        return self.candidates.index(word)


@dataclass(frozen=True)
class EmanationResult:
    """A screen image rebuilt from a simulated electromagnetic emanation.

    Attributes
    ----------
    line_period : int
        Estimated samples per raster line, blanking included.
    image : tuple[tuple[float, ...], ...]
        Rebuilt rows, averaged over every captured frame.
    autocorrelation : tuple[float, ...]
        Normalized autocorrelation of the signal at lags ``0..max_lag``.
    """

    line_period: int
    image: tuple[tuple[float, ...], ...]
    autocorrelation: tuple[float, ...]


@dataclass(frozen=True)
class DRAMBank:
    """A simulated DRAM bank: rows of cells, each with a disturbance threshold.

    Attributes
    ----------
    thresholds : tuple[tuple[float, ...], ...]
        Neighbouring-row activations within one refresh window that flip
        each cell; ``inf`` for cells that never flip.
    """

    thresholds: tuple[tuple[float, ...], ...]

    @property
    def rows(self) -> int:
        """Number of rows."""
        return len(self.thresholds)

    @property
    def columns(self) -> int:
        """Cells per row."""
        return len(self.thresholds[0])


@dataclass(frozen=True)
class HammerResult:
    """Bit flips caused by hammering aggressor rows.

    Attributes
    ----------
    aggressors : tuple[int, ...]
        Rows that were activated.
    activations : int
        Activations of each aggressor.
    flips : tuple[tuple[int, int], ...]
        ``(row, column)`` of every flipped cell.
    """

    aggressors: tuple[int, ...]
    activations: int
    flips: tuple[tuple[int, int], ...]


@dataclass(frozen=True)
class TransientLeakResult:
    """Bytes leaked through a toy CPU's transient execution and a cache covert channel.

    Attributes
    ----------
    leaked : bytes
        The recovered bytes.
    probe : tuple[float, ...]
        Simulated reload latency of each of the 256 probe lines for the first
        leaked byte; the hit marks its value.
    """

    leaked: bytes
    probe: tuple[float, ...]
