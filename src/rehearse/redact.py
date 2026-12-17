"""Redaction of secrets in recorded requests.

Everything the capture proxy records passes through here before it is kept,
written to disk or printed. A redacted value becomes "[redacted N chars]".
"""

import base64
import json
import re
from urllib.parse import parse_qsl, quote, unquote_plus, urlsplit, urlunsplit

# One rule decides whether a name (header, JSON/form/multipart field, query parameter, flag, key=value,
# environment variable) holds a secret. The name is normalised first: camelCase, kebab-case, dots and spaces
# all become snake_case words ("X-Amz-Signature" -> x_amz_signature, "clientSecret" -> client_secret).
# It is a secret name when
#   - the whole name is in SENSITIVE_NAMES, or
#   - any word is in SECRET_ANYWHERE ("aws_secret_access_key", "password_hash"), or
#   - the last word (ignoring trailing numbers) is in SECRET_LAST ("accessToken", "X-Auth", "privateKey").
# Words like "token" or "key" count only at the end, so "max_tokens" and "token_count" stay visible.
SENSITIVE_NAMES = {
    "password", "passwd", "pwd", "pass", "passphrase",
    "token", "secret", "api_key", "apikey", "api_token",
    "access_token", "refresh_token", "id_token", "auth_token", "bearer",
    "client_secret", "private_key", "secret_key", "authorization", "auth",
    "session", "sessionid", "session_id", "cookie", "credentials", "otp",
    "x_api_key", "proxy_authorization", "set_cookie",
}
SECRET_ANYWHERE = {"password", "passwd", "passphrase", "secret", "secrets", "apikey", "credential", "credentials"}
SECRET_LAST = {
    "token", "key", "secret", "password", "passwd", "pwd", "pass", "passphrase", "passcode", "auth",
    "authorization", "authentication", "cookie", "signature", "sig", "session", "sessionid", "otp", "bearer",
    "apikey", "privatekey", "credential", "credentials",
}

KEEP_BYTES = 64 * 1024        # stored body size per request
PARSE_LIMIT = 8 * 1024 * 1024  # largest body we parse as JSON/form before falling back to regex


def mask(value):
    return "[redacted %d chars]" % len(value)


_CAMEL_1 = re.compile(r"([A-Z]+)([A-Z][a-z])")
_CAMEL_2 = re.compile(r"([a-z0-9])([A-Z])")
_NON_WORD = re.compile(r"[^a-z0-9]+")


def name_words(name):
    """'X-Amz-Signature' -> ['x', 'amz', 'signature']; 'clientSecret' -> ['client', 'secret']."""
    n = _CAMEL_2.sub(r"\1_\2", _CAMEL_1.sub(r"\1_\2", name.strip()))
    return [w for w in _NON_WORD.split(n.lower()) if w]


def is_secret_name(name):
    """The single name rule used for headers, fields, query parameters, flags and key=value pairs."""
    if not isinstance(name, str):
        return False
    words = name_words(name)
    if not words:
        return False
    if "_".join(words) in SENSITIVE_NAMES:
        return True
    if any(w in SECRET_ANYWHERE for w in words):
        return True
    while len(words) > 1 and words[-1].isdigit():  # X-Hub-Signature-256
        words = words[:-1]
    return words[-1] in SECRET_LAST


def is_sensitive_header(name):
    return is_secret_name(name)


def is_sensitive_field(name):
    return is_secret_name(name)


def redact_headers(pairs):
    """pairs: list of (name, value). Returns a new list of [name, value]."""
    out = []
    for name, value in pairs:
        value = "" if value is None else str(value)
        out.append([name, mask(value) if is_sensitive_header(name) else value])
    return out


def redact_json_value(obj):
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if is_sensitive_field(k) and v is not None:
                out[k] = mask(v if isinstance(v, str) else json.dumps(v, ensure_ascii=False))
            else:
                out[k] = redact_json_value(v)
        return out
    if isinstance(obj, list):
        return [redact_json_value(v) for v in obj]
    return obj


def redact_form(text):
    """application/x-www-form-urlencoded: keep the raw pairs, mask sensitive values."""
    parts = []
    for pair in text.split("&"):
        if "=" in pair:
            k, v = pair.split("=", 1)
            if is_sensitive_field(unquote_plus(k)):
                v = mask(unquote_plus(v))
            parts.append(k + "=" + v)
        else:
            parts.append(pair)
    return "&".join(parts)


_JSON_PAIR = re.compile(r'"([A-Za-z0-9_\-]{1,64})"(\s*:\s*)"((?:[^"\\]|\\.)*)"')
_KV_PAIR = re.compile(r'(?<![A-Za-z0-9_\-])([A-Za-z0-9_\-]{1,64})=([^&\s"\']+)')
_MULTIPART = re.compile(
    r'(name="([^"]{1,64})"[^\r\n]*\r?\n(?:[^\r\n]+\r?\n)*\r?\n)(.*?)(\r?\n--)', re.DOTALL)


def redact_text_fallback(text):
    """Regex pass for bodies we could not parse (truncated JSON, multipart, plain text)."""
    text = _MULTIPART.sub(
        lambda m: m.group(1) + (mask(m.group(3)) if is_sensitive_field(m.group(2)) else m.group(3)) + m.group(4),
        text)
    text = _JSON_PAIR.sub(
        lambda m: '"%s"%s"%s"' % (m.group(1), m.group(2), mask(m.group(3)) if is_sensitive_field(m.group(1)) else m.group(3)),
        text)
    text = _KV_PAIR.sub(
        lambda m: m.group(1) + "=" + (mask(m.group(2)) if is_sensitive_field(m.group(1)) else m.group(2)),
        text)
    return text


def redact_body_text(text, content_type):
    """Return (redacted_text, how). how is 'json', 'form' or 'text'."""
    ct = (content_type or "").lower()
    stripped = text.lstrip()
    if len(text) <= PARSE_LIMIT and ("json" in ct or stripped.startswith(("{", "["))):
        try:
            obj = json.loads(text)
        except ValueError:
            pass
        else:
            return json.dumps(redact_json_value(obj), ensure_ascii=False), "json"
    if len(text) <= PARSE_LIMIT and "x-www-form-urlencoded" in ct:
        return redact_form(text), "form"
    return redact_text_fallback(text), "text"


def prepare_body(body, content_type, true_length):
    """Redact and trim a request body for storage.

    Returns a dict with body (text) or body_base64 (binary), body_length (true size),
    body_stored (bytes kept) and body_truncated.
    """
    out = {"body_length": true_length}
    if not body:
        out.update(body=None, body_stored=0, body_truncated=bool(true_length))
        return out
    try:
        text = body.decode("utf-8")
        binary = "\x00" in text[:8192]
    except UnicodeDecodeError:
        binary = True
    if binary:
        kept = body[:KEEP_BYTES]
        out.update(body=None, body_base64=base64.b64encode(kept).decode("ascii"), binary=True,
                   body_stored=len(kept), body_truncated=true_length > len(kept),
                   note="binary body: stored as base64, not redacted")
        return out
    red, how = redact_body_text(text, content_type)
    red = _AUTH_SCHEME.sub(lambda m: m.group(1) + m.group(2) + mask(m.group(3)), red)
    red = _USERINFO.sub(lambda m: m.group(1) + mask(m.group(2)) + "@", red)
    encoded = red.encode("utf-8")
    truncated = len(encoded) > KEEP_BYTES or true_length > len(body)
    if len(encoded) > KEEP_BYTES:
        red = encoded[:KEEP_BYTES].decode("utf-8", errors="ignore")
    out.update(body=red, body_stored=len(red.encode("utf-8")), body_truncated=truncated, body_parsed_as=how)
    return out


# ----------------------------------------------------------------------------- commands and output
#
# Command lines and program output are free text, so this part is pattern based. It catches the
# common shapes (headers, flags, key=value, quoted pairs, Bearer/Basic tokens, URL userinfo) and
# can miss a secret printed with no recognisable context. `scrub_literals` then removes every
# secret value found in the command line wherever else it shows up.

MIN_LITERAL = 6  # shorter values found in a command line are not scrubbed as literals elsewhere

_HEADER_LINE = re.compile(r"(?<![\w-])([A-Za-z][A-Za-z0-9_-]{1,63}):[ \t]*([^\r\n\"']+)")
_QUOTED_PAIR = re.compile(r"([\"'])([A-Za-z0-9_\-]{1,64})\1(\s*[:=]\s*)([\"'])((?:(?!\4)[^\\]|\\.)*)\4")
_KWARG = re.compile(r"(?<![\w-])([A-Za-z_][A-Za-z0-9_\-]{0,63})(\s*=\s*)([\"'])((?:(?!\3)[^\\]|\\.)*)\3")
_AUTH_SCHEME = re.compile(r"\b(Bearer|Basic|Digest|Token)(\s+)([A-Za-z0-9._~+/=\-]{6,})", re.IGNORECASE)
_USERINFO = re.compile(r"\b([A-Za-z][A-Za-z0-9+.\-]*://)([^/\s@:\"']+:[^/\s@\"']*)@")
_PATH_TOKEN = re.compile(r"(?i)(/bot)(\d{3,}:[A-Za-z0-9_\-]{6,})")  # /bot123456:AAE.../sendMessage
_MYSQL_PASSWORD = re.compile(r"(?i)(\b(?:mysql|mysqldump|mysqladmin|mysqlimport|mysqlshow|mysqlcheck|mariadb|"
                             r"mariadb-dump|mariadb-admin)(?:\.exe)?\b[^\n|;&]*?\s)-p([^\s\"']+)")
MYSQL_PROGRAMS = {"mysql", "mysqldump", "mysqladmin", "mysqlimport", "mysqlshow", "mysqlcheck", "mariadb",
                  "mariadb-dump", "mariadb-admin"}
_FLAG = re.compile(r"(?<!\S)(--?[A-Za-z][A-Za-z0-9_-]*)(=|\s+)(\"[^\"]*\"|'[^']*'|[^\s\"']+)")
USER_FLAGS = {"-u", "--user", "--proxy-user", "-U"}
AUTH_SCHEMES = {"bearer", "basic", "digest", "token"}


def _sensitive_name(name):
    return is_secret_name(name)


def _flag_is_sensitive(flag):
    return flag in USER_FLAGS or is_sensitive_field(flag.lstrip("-"))


def _mask_flag_value(flag, value, found):
    quote = value[0] if value[:1] in ("'", '"') and value[-1:] == value[:1] and len(value) > 1 else ""
    inner = value[1:-1] if quote else value
    if flag in USER_FLAGS:
        if ":" not in inner:
            return value
        user, secret = inner.split(":", 1)
        found.append(secret)
        return quote + user + ":" + mask(secret) + quote
    found.append(inner)
    return quote + mask(inner) + quote


def redact_patterns(text, found=None):
    """Mask secrets in free text. Secret values that were masked are appended to `found`."""
    if not text:
        return text
    found = [] if found is None else found

    def keep(value):
        found.append(value)
        scheme = _AUTH_SCHEME.match(value)
        if scheme:  # also remember the bare token, in case it is printed on its own later
            found.append(scheme.group(3))
        return mask(value)

    def header(m):
        value = m.group(2).strip()
        if not is_sensitive_header(m.group(1)) or not value or value.lower() in AUTH_SCHEMES:
            return m.group(0)  # "Authorization: Bearer " + variable: nothing secret in the text itself
        return m.group(1) + ": " + keep(value)

    text = _HEADER_LINE.sub(header, text)
    text = _QUOTED_PAIR.sub(
        lambda m: (m.group(1) + m.group(2) + m.group(1) + m.group(3) + m.group(4) + keep(m.group(5)) + m.group(4))
        if _sensitive_name(m.group(2)) and not m.group(5).startswith("[redacted") else m.group(0), text)
    text = _KWARG.sub(
        lambda m: (m.group(1) + m.group(2) + m.group(3) + keep(m.group(4)) + m.group(3))
        if is_sensitive_field(m.group(1)) and not m.group(4).startswith("[redacted") else m.group(0), text)
    text = _FLAG.sub(
        lambda m: m.group(1) + m.group(2) + _mask_flag_value(m.group(1), m.group(3), found)
        if _flag_is_sensitive(m.group(1)) and "[redacted" not in m.group(3) else m.group(0), text)
    text = _KV_PAIR.sub(
        lambda m: m.group(1) + "=" + keep(m.group(2)) if is_sensitive_field(m.group(1)) else m.group(0), text)
    text = _AUTH_SCHEME.sub(lambda m: m.group(1) + m.group(2) + keep(m.group(3)), text)
    text = _USERINFO.sub(lambda m: m.group(1) + keep(m.group(2)) + "@", text)
    text = _PATH_TOKEN.sub(lambda m: m.group(1) + keep(m.group(2)), text)
    text = _MYSQL_PASSWORD.sub(lambda m: m.group(1) + "-p" + keep(m.group(2)), text)
    return text


def _program(token):
    base = token.replace("\\", "/").rsplit("/", 1)[-1].lower()
    return base[:-4] if base.endswith(".exe") else base


def redact_argv(argv):
    """Return (redacted copy of argv, secret values found). The real argv is never changed."""
    out, found = [], []
    pending_flag = None
    mysql = False
    for arg in argv:
        if pending_flag is not None:
            out.append(_mask_flag_value(pending_flag, arg, found))
            pending_flag = None
            continue
        if _program(arg) in MYSQL_PROGRAMS:
            mysql = True
        elif mysql and arg.startswith("-p") and len(arg) > 2 and not arg.startswith("-p="):
            found.append(arg[2:])  # mysql -pPASSWORD: the password is glued to the flag
            out.append("-p" + mask(arg[2:]))
            continue
        if arg.startswith("-") and "=" not in arg and _flag_is_sensitive(arg):
            out.append(arg)
            pending_flag = arg
            continue
        if arg.startswith("-") and "=" in arg:
            flag, value = arg.split("=", 1)
            if _flag_is_sensitive(flag):
                out.append(flag + "=" + _mask_flag_value(flag, value, found))
                continue
        out.append(redact_patterns(arg, found))
    return out, [f for f in found if f]


def scrub_literals(value, secrets):
    """Replace every occurrence of the given secret strings inside value (str, list or dict, recursively)."""
    secrets = sorted({s for s in secrets if isinstance(s, str) and len(s) >= MIN_LITERAL}, key=len, reverse=True)
    if not secrets:
        return value

    def scrub(v):
        if isinstance(v, str):
            for s in secrets:
                if s in v:
                    v = v.replace(s, mask(s))
            return v
        if isinstance(v, list):
            return [scrub(x) for x in v]
        if isinstance(v, dict):
            return {k: scrub(x) for k, x in v.items()}
        return v

    return scrub(value)


def redact_output(text, secrets=()):
    """Pattern pass plus literal scrub, for stdout/stderr of the rehearsed command."""
    return scrub_literals(redact_patterns(text), secrets)


def redact_url(url):
    """Mask sensitive query parameters and any user:password in the URL."""
    try:
        parts = urlsplit(url)
    except ValueError:
        return url
    netloc = parts.netloc
    if "@" in netloc:
        userinfo, host = netloc.rsplit("@", 1)
        netloc = mask(userinfo) + "@" + host
    query = parts.query
    if query:
        pairs = parse_qsl(query, keep_blank_values=True)
        if any(is_secret_name(k) for k, _ in pairs):
            query = "&".join(
                quote(k, safe="") + "=" + (mask(v) if is_secret_name(k) else quote(v, safe=""))
                for k, v in pairs)
    path = _PATH_TOKEN.sub(lambda m: m.group(1) + mask(m.group(2)), parts.path)
    return urlunsplit((parts.scheme, netloc, path, query, parts.fragment))
