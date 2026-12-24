"""Read Python source as a syntax tree (AST) and note suspicious operations. Nothing is run."""

import ast
import re
import warnings
from pathlib import Path

CALLS = {
    "dynamic_exec": {"exec", "eval"},
    "decoding": {"base64.b64decode", "base64.b32decode", "base64.b85decode", "marshal.loads", "bytes.fromhex"},
    "process": {"os.system", "os.popen", "subprocess.run", "subprocess.call", "subprocess.Popen",
                "subprocess.check_call", "subprocess.check_output", "subprocess.getoutput"},
    "network": {"socket.socket", "urllib.request.urlopen", "urllib.request.urlretrieve",
                "requests.get", "requests.post", "httpx.get", "httpx.post"},
    "env_access": {"os.getenv"},
    "dynamic_import": {"__import__", "importlib.import_module"},
}
SENSITIVE = re.compile(r"\.ssh\b|id_rsa|\.aws[/\\]|\.pypirc|\.npmrc|\.netrc|/etc/passwd")
MAX_SOURCE = 2 * 1024 * 1024


def _full_name(node, aliases):
    """Turn a node such as sp.run into 'subprocess.run', following import aliases."""
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        base = _full_name(node.value, aliases)
        return f"{base}.{node.attr}" if base else None
    return None


def analyze_source(source, filename):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        tree = ast.parse(source)
    nodes, aliases, findings = list(ast.walk(tree)), {}, []
    for node in nodes:
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.asname:
                    aliases[a.asname] = a.name
        elif isinstance(node, ast.ImportFrom) and node.level == 0:
            for a in node.names:
                aliases[a.asname or a.name] = f"{node.module}.{a.name}"

    def add(category, node, evidence):
        findings.append({"category": category, "file": filename, "line": node.lineno, "evidence": evidence})

    for node in nodes:
        if isinstance(node, ast.Call):
            name = _full_name(node.func, aliases)
            for category, names in CALLS.items():
                if name in names:
                    add(category, node, name)
        elif isinstance(node, ast.Attribute) and _full_name(node, aliases) == "os.environ":
            add("env_access", node, "os.environ")
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            if len(node.value) < 200 and SENSITIVE.search(node.value):
                add("sensitive_path", node, node.value)
    return findings


def analyze_folder(folder):
    findings, unparsed = [], []
    for path in sorted(Path(folder).rglob("*.py")):
        name = path.relative_to(folder).as_posix()
        try:
            if path.stat().st_size > MAX_SOURCE:
                unparsed.append(name)
                continue
            findings += analyze_source(path.read_bytes(), name)
        except (SyntaxError, ValueError, RecursionError, MemoryError, OSError):
            unparsed.append(name)
    return findings, unparsed