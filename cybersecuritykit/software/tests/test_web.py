"""SQL injection on a toy query language and XSS on a toy template engine."""

import pytest

import cybersecuritykit as csk

software = csk.software


def test_select_where_filters_rows():
    rows = software.query("SELECT name, role FROM users WHERE role = 'admin'")
    assert rows == (("admin", "admin"),)


def test_query_language_precedence_quotes_numbers_and_comments():
    # AND binds tighter than OR, as in SQL.
    assert software.query(
        "SELECT name FROM users WHERE name = 'bob' OR name = 'alice' AND role = 'admin'"
    ) == (("bob",),)
    assert software.query(
        "SELECT name FROM users WHERE (name = 'bob' OR name = 'alice') AND role = 'user'"
    ) == (("alice",), ("bob",))
    assert software.query("SELECT name FROM users WHERE 1 = 1 -- all") == (
        ("admin",),
        ("alice",),
        ("bob",),
    )
    assert software.query("SELECT name FROM users WHERE name = 'o''brien'") == ()
    assert len(software.query("SELECT * FROM users")[0]) == 4
    assert all(row[0].endswith(".test") for row in software.query("SELECT email FROM users"))


def test_login_accepts_the_right_password_only():
    assert software.login("alice", "rabbit hole").user == "alice"
    assert software.login("alice", "wrong").user is None
    assert software.login("alice", "rabbit hole", parameterized=True).user == "alice"


def test_sql_injection_comments_out_the_password_check():
    result = software.sql_injection()
    assert result.sql.endswith("name = 'admin' --' AND password = 'anything'")
    assert result.user == "admin" and result.rows == (("admin", "admin"),)


def test_tautology_logs_in_as_the_first_row():
    result = software.login("x", "' OR '1' = '1")
    assert result.user == "admin" and len(result.rows) == 3


def test_bound_parameters_stop_every_injection():
    assert software.sql_injection(parameterized=True).user is None
    assert software.login("x", "' OR '1' = '1", parameterized=True).rows == ()
    assert software.query("SELECT name FROM users WHERE name = ?", ("admin' --",)) == ()


def test_malformed_statements_are_rejected():
    cases = {
        "SELECT name FROM users WHERE name = 'a": "unexpected character",
        "SELECT name FROM accounts": "the only table is users",
        "SELECT salary FROM users": "no such column: salary",
        "SELECT name FROM users WHERE name 'a'": "expected =",
        "SELECT name FROM users WHERE (name = 'a'": "expected \\)",
        "SELECT name FROM users WHERE name = 'a' 'b'": "unexpected b",
        "SELECT name FROM users name": "unexpected name",
        "SELECT name": "expected FROM, found end",
        "DROP users": "expected SELECT",
    }
    for sql, message in cases.items():
        with pytest.raises(ValueError, match=message):
            software.query(sql)
    with pytest.raises(ValueError, match="more placeholders"):
        software.query("SELECT name FROM users WHERE name = ?")
    with pytest.raises(ValueError, match="more parameters"):
        software.query("SELECT name FROM users", ("x",))


def test_web_inputs_are_type_checked():
    with pytest.raises(TypeError, match="sql must be a str"):
        software.query(b"SELECT")
    with pytest.raises(TypeError, match="parameters must be a tuple of str"):
        software.query("SELECT name FROM users", ["x"])
    with pytest.raises(TypeError, match="password must be a str"):
        software.login("a", None)
    with pytest.raises(TypeError, match="parameterized must be a bool"):
        software.login("a", "b", parameterized=1)
    with pytest.raises(TypeError, match="context must be a dict"):
        software.render("{{ a }}", {"a": 1})
    with pytest.raises(TypeError, match="autoescape must be a bool"):
        software.render("x", {}, autoescape="yes")
    with pytest.raises(KeyError, match="no value for field 'b'"):
        software.render("{{ b }}", {})


def test_escaping_matches_the_stdlib():
    import html

    text = "<a href=\"x\" onclick='y'>&</a>"
    assert software.escape_html(text) == html.escape(text)
    assert html.unescape(software.escape_html(text)) == text


def test_reflected_xss_runs_the_attackers_script():
    result = software.reflected_xss()
    assert result.scripts == ("analytics()", "steal(document.cookie)")
    assert result.injected == ("steal(document.cookie)",)
    assert ".test" in result.page


def test_escaping_the_reflection_stops_it():
    result = software.reflected_xss(autoescape=True)
    assert result.scripts == ("analytics()",) and result.injected == ()
    assert "&lt;script&gt;" in result.page


def test_a_harmless_search_injects_nothing():
    result = software.reflected_xss("shoes")
    assert result.injected == () and "Results for shoes" in result.page


def test_page_scripts_finds_attributes_and_mixed_case():
    page = '<SCRIPT type="text/javascript">a()</SCRIPT><p>x</p><script>\nb()\n</script >'
    assert software.page_scripts(page) == ("a()", "\nb()\n")
