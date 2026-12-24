from depsentinel.risk import score
from depsentinel.static import analyze_source

# The samples below are only parsed, never run. The hidden text is just print(1).
HIDDEN = 'import base64\nexec(base64.b64decode("cHJpbnQoMSk="))\n'


def categories(source):
    return {f["category"] for f in analyze_source(source, "setup.py")}


def test_import_aliases_are_followed():
    assert categories("import subprocess as sp\nsp.run(['ls'])") == {"process"}
    assert categories("from os import system as s\ns('ls')") == {"process"}


def test_hidden_code_in_setup_py_is_high_risk():
    total, verdict, _ = score(analyze_source(HIDDEN, "setup.py"), [], [])
    assert (total, verdict) == (80, "HIGH RISK")


def test_plain_code_is_low_risk():
    assert score(analyze_source("print('hello')", "a.py"), [], [])[:2] == (0, "LOW RISK")