"""Injection on toy web pieces: SQL injection (1998) and cross-site scripting (2000).

Both bugs mix data into a language. rain.forest.puppy's "NT Web Technology
Vulnerabilities" (*Phrack* 54, article 8, 1998) showed that a web page which
pastes form input into a SQL string lets the input close the string and add
its own clauses. CERT Advisory CA-2000-02, "Malicious HTML Tags Embedded in
Client Web Requests" (2000), described the same flaw in HTML: a page that
echoes a request parameter runs any ``<script>`` the parameter carries, in the
site's own origin. The fixes are the same idea too: keep data out of the
grammar, with bound parameters for queries and escaping for HTML.

The query language is a tiny SQL subset over one in-memory table; the template
engine substitutes ``{{ name }}`` fields; the "browser" only lists the scripts
a page would run. Nothing here opens a socket or talks to a real database.
"""

from __future__ import annotations

import re

from cybersecuritykit.constants import EXAMPLE_DOMAIN
from cybersecuritykit.software.core.base import QueryResult, XSSResult

__all__: list[str] = [
    "escape_html",
    "login",
    "page_scripts",
    "query",
    "render",
    "reflected_xss",
    "sql_injection",
    "USERS",
]

USERS: tuple[tuple[str, str, str, str], ...] = (
    ("admin", "correct horse", "admin", f"admin@{EXAMPLE_DOMAIN}"),
    ("alice", "rabbit hole", "user", f"alice@{EXAMPLE_DOMAIN}"),
    ("bob", "builder", "user", f"bob@{EXAMPLE_DOMAIN}"),
)
"""The toy ``users`` table: ``name``, ``password``, ``role``, ``email``."""

_COLUMNS = ("name", "password", "role", "email")
_TOKEN = re.compile(
    r"\s*(?:(?P<comment>--.*)|(?P<string>'(?:[^']|'')*')|(?P<number>\d+)"
    r"|(?P<word>[A-Za-z_][A-Za-z_0-9]*)|(?P<symbol>[=(),*?]))"
)
_KEYWORDS = {"SELECT", "FROM", "WHERE", "AND", "OR"}

# A token is (kind, value); bound parameters arrive as ("value", text).
_Token = tuple[str, str]


def _tokenize(sql: str, parameters: tuple[str, ...]) -> list[_Token]:
    tokens: list[_Token] = []
    position = 0
    bound = iter(parameters)
    while position < len(sql.rstrip()):
        match = _TOKEN.match(sql, position)
        if match is None:
            raise ValueError(f"unexpected character at {position}: {sql[position:].strip()!r}")
        position = match.end()
        kind = match.lastgroup
        text = match.group(kind or "")
        if kind == "comment":
            break
        if kind == "string":
            tokens.append(("value", text[1:-1].replace("''", "'")))
        elif kind == "number":
            tokens.append(("value", text))
        elif kind == "word" and text.upper() in _KEYWORDS:
            tokens.append(("keyword", text.upper()))
        elif kind == "word":
            tokens.append(("column", text.lower()))
        elif text == "?":
            value = next(bound, None)
            if value is None:
                raise ValueError("more placeholders than parameters")
            tokens.append(("value", value))
        else:
            tokens.append(("symbol", text))
    if next(bound, None) is not None:
        raise ValueError("more parameters than placeholders")
    return tokens


class _Parser:
    """Recursive descent over ``SELECT cols FROM users [WHERE expr]``."""

    def __init__(self, tokens: list[_Token]) -> None:
        self.tokens = tokens
        self.index = 0

    def peek(self) -> _Token | None:
        return self.tokens[self.index] if self.index < len(self.tokens) else None

    def take(self, kind: str, value: str | None = None) -> str:
        token = self.peek()
        if token is None or token[0] != kind or (value is not None and token[1] != value):
            expected = value or kind
            raise ValueError(f"expected {expected}, found {token[1] if token else 'end'}")
        self.index += 1
        return token[1]

    def accept(self, kind: str, value: str) -> bool:
        if self.peek() == (kind, value):
            self.index += 1
            return True
        return False

    def column(self) -> str:
        name = self.take("column")
        if name not in _COLUMNS:
            raise ValueError(f"no such column: {name}")
        return name

    def select(self) -> tuple[list[str], list[_Token]]:
        self.take("keyword", "SELECT")
        if self.accept("symbol", "*"):
            columns = list(_COLUMNS)
        else:
            columns = [self.column()]
            while self.accept("symbol", ","):
                columns.append(self.column())
        self.take("keyword", "FROM")
        if self.take("column") != "users":
            raise ValueError("the only table is users")
        where: list[_Token] = []
        if self.accept("keyword", "WHERE"):
            where, self.index = self.tokens[self.index :], len(self.tokens)
        self.end()
        return columns, where

    def end(self) -> None:
        token = self.peek()
        if token is not None:
            raise ValueError(f"unexpected {token[1]}")

    # expr := term (OR term)*; term := factor (AND factor)*;
    # factor := operand = operand | ( expr ); operand := column | value
    def expression(self, row: dict[str, str]) -> bool:
        result = self.term(row)
        while self.accept("keyword", "OR"):
            result = self.term(row) or result
        return result

    def term(self, row: dict[str, str]) -> bool:
        result = self.factor(row)
        while self.accept("keyword", "AND"):
            result = self.factor(row) and result
        return result

    def factor(self, row: dict[str, str]) -> bool:
        if self.accept("symbol", "("):
            result = self.expression(row)
            self.take("symbol", ")")
            return result
        left = self.operand(row)
        self.take("symbol", "=")
        return left == self.operand(row)

    def operand(self, row: dict[str, str]) -> str:
        token = self.peek()
        if token is not None and token[0] == "value":
            self.index += 1
            return token[1]
        return row[self.column()]


def query(sql: str, parameters: tuple[str, ...] = ()) -> tuple[tuple[str, ...], ...]:
    """Run a statement of the toy query language against :data:`USERS`.

    The language is ``SELECT cols FROM users [WHERE expr] [-- comment]``,
    where ``expr`` combines ``a = b`` comparisons of columns, ``'strings'``
    (``''`` is a quote) and numbers with ``AND``, ``OR`` and parentheses.
    Each ``?`` is replaced by the next of ``parameters`` *after*
    tokenizing, so a bound value is always a single value.

    Parameters
    ----------
    sql : str
        The statement.
    parameters : tuple of str, optional
        Values bound to the ``?`` placeholders, in order.

    Returns
    -------
    tuple of tuple of str
        The selected columns of every matching row, in table order.

    Examples
    --------
    >>> from cybersecuritykit import software
    >>> software.query("SELECT email FROM users WHERE name = ?", ("bob",))
    (('bob@example.test',),)
    """
    if not isinstance(sql, str):
        raise TypeError("sql must be a str")
    if not isinstance(parameters, tuple) or not all(isinstance(p, str) for p in parameters):
        raise TypeError("parameters must be a tuple of str")
    parser = _Parser(_tokenize(sql, parameters))
    columns, where = parser.select()
    rows: list[tuple[str, ...]] = []
    for values in USERS:
        row = dict(zip(_COLUMNS, values, strict=True))
        if where:
            condition = _Parser(where)
            matched = condition.expression(row)
            condition.end()
            if not matched:
                continue
        rows.append(tuple(row[c] for c in columns))
    return tuple(rows)


def _text(value: str, name: str) -> None:
    if not isinstance(value, str):
        raise TypeError(f"{name} must be a str")


def login(name: str, password: str, parameterized: bool = False) -> QueryResult:
    """Check a login form the way a 1998 web page did, or with bound parameters.

    The vulnerable page builds
    ``SELECT name, role FROM users WHERE name = '<name>' AND password = '<password>'``
    by pasting the form fields into the string; the fixed page sends the same
    statement with ``?`` placeholders.

    Parameters
    ----------
    name, password : str
        The form fields.
    parameterized : bool, optional
        Bind the fields as parameters instead of pasting them.

    Returns
    -------
    QueryResult
        The statement, the rows and the account logged in as (the first row).

    Examples
    --------
    >>> from cybersecuritykit import software
    >>> software.login("alice", "rabbit hole").user
    'alice'
    """
    _text(name, "name")
    _text(password, "password")
    if type(parameterized) is not bool:
        raise TypeError("parameterized must be a bool")
    template = "SELECT name, role FROM users WHERE name = {} AND password = {}"
    if parameterized:
        sql = template.format("?", "?")
        rows = query(sql, (name, password))
    else:
        sql = template.format(f"'{name}'", f"'{password}'")
        rows = query(sql)
    return QueryResult(sql, rows, rows[0][0] if rows else None)


def sql_injection(parameterized: bool = False) -> QueryResult:
    """Log in as the first user without a password: ``admin' --``.

    The quote closes the name string and ``--`` comments out the password
    check, so the statement keeps only ``name = 'admin'``.

    Parameters
    ----------
    parameterized : bool, optional
        Attack the fixed page instead, where the name is just an odd name.

    Returns
    -------
    QueryResult
        From :func:`login`.

    Examples
    --------
    >>> from cybersecuritykit import software
    >>> software.sql_injection().user, software.sql_injection(parameterized=True).user
    ('admin', None)
    """
    return login("admin' --", "anything", parameterized=parameterized)


_FIELD = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z_0-9]*)\s*\}\}")
_ESCAPES = {"&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#x27;"}
_SCRIPT = re.compile(r"<script\b[^>]*>(.*?)</script\s*>", re.IGNORECASE | re.DOTALL)


def escape_html(text: str) -> str:
    """Replace the five characters that can change HTML structure by entities.

    Parameters
    ----------
    text : str
        Untrusted text.

    Returns
    -------
    str
        Text that renders as itself inside an element or a quoted attribute.

    Examples
    --------
    >>> from cybersecuritykit import software
    >>> software.escape_html("<b>&'\\"")
    '&lt;b&gt;&amp;&#x27;&quot;'
    """
    _text(text, "text")
    return "".join(_ESCAPES.get(c, c) for c in text)


def render(template: str, context: dict[str, str], autoescape: bool = False) -> str:
    """Fill the ``{{ field }}`` slots of a toy template.

    Parameters
    ----------
    template : str
        HTML with ``{{ name }}`` fields.
    context : dict of str to str
        A value for every field.
    autoescape : bool, optional
        Pass every value through :func:`escape_html` first.

    Returns
    -------
    str
        The page.

    Examples
    --------
    >>> from cybersecuritykit import software
    >>> software.render("<p>{{ who }}</p>", {"who": "<i>"}, autoescape=True)
    '<p>&lt;i&gt;</p>'
    """
    _text(template, "template")
    if not isinstance(context, dict) or not all(
        isinstance(k, str) and isinstance(v, str) for k, v in context.items()
    ):
        raise TypeError("context must be a dict of str to str")
    if type(autoescape) is not bool:
        raise TypeError("autoescape must be a bool")

    def fill(match: re.Match[str]) -> str:
        field = match.group(1)
        if field not in context:
            raise KeyError(f"no value for field {field!r}")
        return escape_html(context[field]) if autoescape else context[field]

    return _FIELD.sub(fill, template)


def page_scripts(page: str) -> tuple[str, ...]:
    """List the bodies of the ``<script>`` elements a toy browser would run.

    Parameters
    ----------
    page : str
        HTML.

    Returns
    -------
    tuple of str
        Script bodies, in page order.

    Examples
    --------
    >>> from cybersecuritykit import software
    >>> software.page_scripts("<p>hi</p><script>greet()</script>")
    ('greet()',)
    """
    _text(page, "page")
    return tuple(_SCRIPT.findall(page))


_SEARCH_PAGE = (
    "<html><body><h1>shop." + EXAMPLE_DOMAIN + "</h1>"
    "<script>analytics()</script>"
    "<p>Results for {{ query }}</p></body></html>"
)


def reflected_xss(
    payload: str = "<script>steal(document.cookie)</script>", autoescape: bool = False
) -> XSSResult:
    """Send ``payload`` as the search term of a page that echoes it.

    Parameters
    ----------
    payload : str, optional
        The search term from the attacker's link.
    autoescape : bool, optional
        Render the page with escaping, the fix.

    Returns
    -------
    XSSResult
        The page, its scripts and the ones the page's author did not write.

    Examples
    --------
    >>> from cybersecuritykit import software
    >>> software.reflected_xss().injected
    ('steal(document.cookie)',)
    >>> software.reflected_xss(autoescape=True).injected
    ()
    """
    page = render(_SEARCH_PAGE, {"query": payload}, autoescape=autoescape)
    scripts = page_scripts(page)
    own = page_scripts(_SEARCH_PAGE)
    return XSSResult(page, scripts, tuple(s for s in scripts if s not in own))
