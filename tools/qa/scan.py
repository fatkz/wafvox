import io
import math
import re
import subprocess
import tokenize
from pathlib import Path

SECRET_PATTERNS = [
    ("private-key", re.compile(r"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----")),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("stripe-key", re.compile(r"\b[sr]k_(?:live|test)_[0-9A-Za-z]{16,}\b")),
    ("paddle-key", re.compile(r"\bpdl_(?:live|sdbx)_[A-Za-z0-9_]{20,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("bearer", re.compile(r"\bBearer\s+[A-Za-z0-9._~+/-]{24,}=*")),
]
ASSIGNMENT = re.compile(
    r"(?i)\b([a-z0-9_.-]*(?:password|passwd|secret|token|api[_-]?key|private[_-]?key)[a-z0-9_.-]*)[\"']?\s*[:=]\s*[\"']?([A-Za-z0-9+/=_-]{20,})"
)
FORBIDDEN_NAMES = re.compile(r"(?:^|/)(?:\.env|\.env\.local|id_rsa|id_ed25519|[^/]+\.pem|[^/]+\.key|[^/]+\.p12|[^/]+\.pfx)$")
BINARY_SUFFIXES = {".zip", ".png", ".jpg", ".jpeg", ".gif", ".ico", ".woff", ".woff2", ".pdf", ".gz", ".tgz"}
HASH_STYLE = {".sh", ".yml", ".yaml", ".conf", ".env", ".toml", ".example", ".tpl", ".cfg", ".ini"}
HASH_NAMES = {"Makefile", "Dockerfile", ".gitignore", ".dockerignore", ".editorconfig", ".prettierignore", ".helmignore"}
SLASH_STYLE = {".go", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".css"}


def entropy(text):
    if not text:
        return 0.0
    counts = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values())


def repository_files(root):
    out = subprocess.run(
        ["git", "ls-files", "-co", "--exclude-standard", "-z"], cwd=root, capture_output=True, check=True
    ).stdout.decode("utf-8")
    return sorted(p for p in out.split("\0") if p and (Path(root) / p).is_file())


def read_text(path):
    try:
        return Path(path).read_text(encoding="utf-8")
    except (UnicodeDecodeError, OSError):
        return None


def secret_findings(root, files):
    found = []
    for rel in files:
        if FORBIDDEN_NAMES.search(rel):
            found.append((rel, 0, "forbidden-file-name"))
            continue
        if Path(rel).suffix.lower() in BINARY_SUFFIXES:
            continue
        text = read_text(Path(root) / rel)
        if text is None:
            continue
        for number, line in enumerate(text.splitlines(), 1):
            for name, pattern in SECRET_PATTERNS:
                if pattern.search(line):
                    found.append((rel, number, name))
            for match in ASSIGNMENT.finditer(line):
                value = match.group(2)
                if entropy(value) >= 3.6 and not value.lower().startswith(("sha256", "sha512", "example", "changeme")):
                    found.append((rel, number, "assigned-secret-value"))
    return found


def slash_comments(text, go):
    found = []
    state = None
    number = 1
    i = 0
    line_start = 0
    while i < len(text):
        ch = text[i]
        nxt = text[i + 1] if i + 1 < len(text) else ""
        if ch == "\n":
            number += 1
            line_start = i + 1
            if state in ('"', "'"):
                state = None
            i += 1
            continue
        if state is None:
            if ch == "/" and nxt == "/":
                end = text.find("\n", i)
                end = len(text) if end < 0 else end
                body = text[i:end]
                directive = go and i == line_start and re.match(r"//go:[a-z]+", body)
                if not directive:
                    found.append(number)
                i = end
                continue
            if ch == "/" and nxt == "*":
                found.append(number)
                end = text.find("*/", i + 2)
                end = len(text) if end < 0 else end + 2
                number += text.count("\n", i, end)
                i = end
                continue
            if ch in ('"', "'", "`"):
                state = ch
        else:
            if ch == "\\" and not (go and state == "`"):
                i += 2
                continue
            if ch == state:
                state = None
        i += 1
    return found


def python_comments(text):
    found = []
    try:
        for token in tokenize.generate_tokens(io.StringIO(text).readline):
            if token.type == tokenize.COMMENT and not (token.start[0] == 1 and token.string.startswith("#!")):
                found.append(token.start[0])
    except (tokenize.TokenError, IndentationError, SyntaxError):
        found.append(0)
    return found


def hash_comments(text, name):
    found = []
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.lstrip()
        if not stripped.startswith("#"):
            continue
        if number == 1 and stripped.startswith("#!"):
            continue
        if name.startswith("Dockerfile") or name.endswith(".Dockerfile"):
            if re.match(r"#\s*(syntax|escape|check)=", stripped):
                continue
        found.append(number)
    return found


def sql_comments(text):
    found = []
    for number, line in enumerate(text.splitlines(), 1):
        stripped = line.lstrip()
        if stripped.startswith("--") or stripped.startswith("/*"):
            found.append(number)
    return found


def comment_lines(rel, text):
    path = Path(rel)
    suffix = path.suffix.lower()
    name = path.name
    if suffix in SLASH_STYLE:
        return slash_comments(text, suffix == ".go")
    if suffix == ".py":
        return python_comments(text)
    if suffix == ".sql":
        return sql_comments(text)
    if suffix in HASH_STYLE or name in HASH_NAMES or name.startswith("Dockerfile") or name.endswith(".Dockerfile") or name.startswith(".env"):
        return hash_comments(text, name)
    return []


def comment_findings(root, files):
    found = []
    for rel in files:
        if Path(rel).suffix.lower() in BINARY_SUFFIXES:
            continue
        text = read_text(Path(root) / rel)
        if text is None:
            continue
        for number in comment_lines(rel, text):
            found.append((rel, number))
    return found


TURKISH_LETTERS = re.compile("[\u00e7\u011f\u0131\u00f6\u015f\u00fc\u00c7\u011e\u0130\u00d6\u015e\u00dc]")
LANGUAGE_EXEMPT = re.compile(
    r"^(?:web/locales/tr\.json$|tools/qa/data/turkish_words\.txt$|tests/ai/dataset/turkish_[a-z_]+\.jsonl$"
    r"|(?:.*/)?(?:lexicon|locale)/(?:tr|turkish_[a-z_]+)\.json$|(?:.*/)?testdata/)"
)
LANGUAGE_SKIPPED_NAMES = {"package-lock.json", "go.sum"}
_WORDS = {}


def turkish_words():
    if "list" not in _WORDS:
        path = Path(__file__).resolve().parent / "data" / "turkish_words.txt"
        _WORDS["list"] = [line.strip() for line in path.read_text(encoding="utf-8").split("\n") if line.strip()]
        _WORDS["pattern"] = re.compile(r"(?<![A-Za-z0-9_])(?:" + "|".join(_WORDS["list"]) + r")(?![A-Za-z0-9_])", re.IGNORECASE)
    return _WORDS["list"]


def language_lines(rel, text):
    turkish_words()
    found = []
    for number, line in enumerate(text.split("\n"), 1):
        if TURKISH_LETTERS.search(line) or _WORDS["pattern"].search(line):
            found.append(number)
    return found


def language_findings_for(rel, text):
    if LANGUAGE_EXEMPT.search(rel) or Path(rel).name in LANGUAGE_SKIPPED_NAMES:
        return []
    return [(rel, number) for number in language_lines(rel, text)]


def language_findings(root, files):
    found = []
    for rel in files:
        if Path(rel).suffix.lower() in BINARY_SUFFIXES:
            continue
        text = read_text(Path(root) / rel)
        if text is None:
            continue
        found.extend(language_findings_for(rel, text))
    return found

