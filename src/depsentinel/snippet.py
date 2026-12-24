"""Turn a package into the short text CodeBERT reads. Must match the training script exactly."""

import ast
import warnings

from depsentinel.static import analyze_source

MAX_CHARS = 2000


def clean(source):
    """Remove comments and docstrings, so the model learns code rather than writing style."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        tree = ast.parse(source)
    for node in ast.walk(tree):
        body = getattr(node, "body", None)
        if isinstance(body, list) and body and isinstance(body[0], ast.Expr):
            if isinstance(body[0].value, ast.Constant) and isinstance(body[0].value.value, str):
                node.body = body[1:] or [ast.Pass()]
    return ast.unparse(tree)


def make_snippet(files, package):
    """CodeBERT reads only a little text, so keep the most suspicious lines, setup.py first."""
    ranked = []
    for name, source in files:
        try:
            code = clean(source)
            findings = analyze_source(code, name)
        except (SyntaxError, ValueError, RecursionError, MemoryError):
            continue
        is_setup = name.split("/")[-1] == "setup.py"
        ranked.append((is_setup, len({f["category"] for f in findings}), code, findings))
    ranked.sort(key=lambda t: (t[0], t[1]), reverse=True)
    parts = []
    for _, _, code, findings in ranked:
        lines = code.split("\n")
        wanted = sorted({i for f in findings for i in range(f["line"] - 4, f["line"] + 3)
                         if 0 <= i < len(lines)}) or range(min(30, len(lines)))
        parts.append("\n".join(lines[i][:200] for i in wanted))
        if sum(map(len, parts)) >= MAX_CHARS:
            break
    # Hide the package name, so the model cannot memorise which names are famous.
    text = "\n".join(parts)[:MAX_CHARS]
    return text.replace(package, "PKG").replace(package.replace("-", "_"), "PKG")