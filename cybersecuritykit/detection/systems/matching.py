"""Exact string matching: Aho-Corasick for many patterns, Boyer-Moore for one.

A signature engine spends most of its time here. Aho and Corasick (1975)
compile every keyword into one automaton that reads each byte of the text
once; Boyer and Moore (1977) compare one pattern right to left and skip
ahead on a mismatch, so a long pattern reads only a fraction of the text.
Both report the work done, so the cost can be measured against the naive
search.
"""

from collections import deque
from collections.abc import Iterable

from cybersecuritykit import _validation
from cybersecuritykit.detection.core.base import Match, PatternAutomaton, SearchResult

__all__ = [
    "aho_corasick",
    "aho_corasick_search",
    "bad_character_table",
    "boyer_moore",
    "good_suffix_table",
    "naive_search",
]


def _check_pattern(pattern: bytes, name: str = "pattern") -> None:
    _validation.byte_string(pattern, name, allow_empty=False)


def naive_search(pattern: bytes, text: bytes) -> SearchResult:
    """Every occurrence of ``pattern``, trying each alignment left to right.

    The baseline: up to ``len(pattern)`` comparisons at each of the
    ``len(text) - len(pattern) + 1`` alignments.

    Examples
    --------
    >>> from cybersecuritykit import detection
    >>> result = detection.naive_search(b"aa", b"aaaa")
    >>> result.starts, result.steps
    ((0, 1, 2), 6)
    """
    _check_pattern(pattern)
    _validation.byte_string(text, "text")
    m, n = len(pattern), len(text)
    matches, steps = [], 0
    for s in range(n - m + 1):
        j = 0
        while j < m:
            steps += 1
            if pattern[j] != text[s + j]:
                break
            j += 1
        if j == m:
            matches.append(Match(s, pattern))
    return SearchResult(tuple(matches), steps, n)


def bad_character_table(pattern: bytes) -> dict[int, int]:
    """The rightmost index of each byte in ``pattern``.

    On a mismatch against text byte ``c`` at pattern index ``j``, the
    bad-character rule shifts the window by ``j - table.get(c, -1)``.

    Examples
    --------
    >>> from cybersecuritykit import detection
    >>> detection.bad_character_table(b"abca")
    {97: 3, 98: 1, 99: 2}
    """
    _check_pattern(pattern)
    return {byte: i for i, byte in enumerate(pattern)}


def good_suffix_table(pattern: bytes) -> tuple[int, ...]:
    """The strong good-suffix shifts of ``pattern``.

    Entry ``j`` (``0 <= j <= len(pattern)``) is the shift once the suffix
    ``pattern[j:]`` has matched and ``pattern[j - 1]`` has not. Entry 0 is
    the shift after a full match, the period of the pattern.

    Examples
    --------
    >>> from cybersecuritykit import detection
    >>> detection.good_suffix_table(b"abab")
    (2, 2, 2, 4, 1)
    """
    _check_pattern(pattern)
    m = len(pattern)
    shift = [0] * (m + 1)
    border = [0] * (m + 1)
    i, j = m, m + 1
    border[i] = j
    while i > 0:
        while j <= m and pattern[i - 1] != pattern[j - 1]:
            if shift[j] == 0:
                shift[j] = j - i
            j = border[j]
        i -= 1
        j -= 1
        border[i] = j
    j = border[0]
    for i in range(m + 1):
        if shift[i] == 0:
            shift[i] = j
        if i == j:
            j = border[j]
    return tuple(shift)


def boyer_moore(pattern: bytes, text: bytes) -> SearchResult:
    """Every occurrence of ``pattern`` in ``text``, by Boyer and Moore's rules.

    The pattern is compared right to left. On a mismatch the window moves by
    the larger of the bad-character shift (:func:`bad_character_table`) and
    the good-suffix shift (:func:`good_suffix_table`). After a match it moves
    by the pattern's period, so overlapping occurrences are found.

    Parameters
    ----------
    pattern : bytes
        Non-empty.
    text : bytes
        The haystack, such as a packet payload.

    Returns
    -------
    SearchResult
        ``steps`` counts byte comparisons.

    References
    ----------
    R. S. Boyer and J S. Moore, "A fast string searching algorithm",
    *Communications of the ACM* 20(10), 762-772, 1977.

    Examples
    --------
    >>> from cybersecuritykit import detection
    >>> text = b"HERE IS A SIMPLE EXAMPLE"
    >>> result = detection.boyer_moore(b"EXAMPLE", text)
    >>> result.starts, result.steps < len(text)
    ((17,), True)
    """
    _check_pattern(pattern)
    _validation.byte_string(text, "text")
    last = bad_character_table(pattern)
    shift = good_suffix_table(pattern)
    m, n = len(pattern), len(text)
    matches, steps, s = [], 0, 0
    while s <= n - m:
        j = m - 1
        while j >= 0:
            steps += 1
            if pattern[j] != text[s + j]:
                break
            j -= 1
        if j < 0:
            matches.append(Match(s, pattern))
            s += shift[0]
        else:
            s += max(shift[j + 1], j - last.get(text[s + j], -1))
    return SearchResult(tuple(matches), steps, n)


def aho_corasick(patterns: Iterable[bytes]) -> PatternAutomaton:
    """Compile keywords into Aho and Corasick's pattern-matching machine.

    The goto function is the trie of the keywords. The failure function,
    built breadth first, sends a state to the longest proper suffix of its
    string that is also in the trie. Each state's output inherits the output
    of its failure state.

    Parameters
    ----------
    patterns : iterable of bytes
        Distinct, non-empty keywords; at least one.

    Returns
    -------
    PatternAutomaton

    References
    ----------
    A. V. Aho and M. J. Corasick, "Efficient string matching: an aid to
    bibliographic search", *Communications of the ACM* 18(6), 333-340, 1975.

    Examples
    --------
    >>> from cybersecuritykit import detection
    >>> machine = detection.aho_corasick([b"he", b"she", b"his", b"hers"])
    >>> machine.states
    10
    """
    keywords = tuple(patterns)
    if not keywords:
        raise ValueError("patterns must not be empty")
    for keyword in keywords:
        _check_pattern(keyword, "patterns")
    if len(set(keywords)) != len(keywords):
        raise ValueError("patterns must be distinct")
    goto: list[dict[int, int]] = [{}]
    output: list[list[int]] = [[]]
    for index, keyword in enumerate(keywords):
        state = 0
        for byte in keyword:
            if byte not in goto[state]:
                goto.append({})
                output.append([])
                goto[state][byte] = len(goto) - 1
            state = goto[state][byte]
        output[state].append(index)
    fail = [0] * len(goto)
    queue = deque(goto[0].values())
    while queue:
        r = queue.popleft()
        for byte, s in goto[r].items():
            queue.append(s)
            state = fail[r]
            while state and byte not in goto[state]:
                state = fail[state]
            fail[s] = goto[state].get(byte, 0)
            output[s].extend(output[fail[s]])
    return PatternAutomaton(keywords, tuple(goto), tuple(fail), tuple(map(tuple, output)))


def aho_corasick_search(automaton: PatternAutomaton, text: bytes) -> SearchResult:
    """Every occurrence of every keyword, reading ``text`` once.

    ``steps`` counts goto and failure transitions. Each failure move undoes
    at least one earlier goto move, so ``steps <= 2 * len(text)`` however
    many keywords there are.

    Examples
    --------
    >>> from cybersecuritykit import detection
    >>> machine = detection.aho_corasick([b"he", b"she", b"his", b"hers"])
    >>> result = detection.aho_corasick_search(machine, b"ushers")
    >>> [(m.start, m.pattern) for m in result.matches]
    [(1, b'she'), (2, b'he'), (2, b'hers')]
    """
    if not isinstance(automaton, PatternAutomaton):
        raise TypeError("automaton must come from aho_corasick()")
    _validation.byte_string(text, "text")
    matches: list[Match] = []
    state = steps = 0
    for i, byte in enumerate(text):
        while state and byte not in automaton.goto[state]:
            state = automaton.fail[state]
            steps += 1
        state = automaton.goto[state].get(byte, 0)
        steps += 1
        found = [automaton.patterns[k] for k in automaton.output[state]]
        for pattern in sorted(found, key=len, reverse=True):
            matches.append(Match(i - len(pattern) + 1, pattern))
    return SearchResult(tuple(matches), steps, len(text))
