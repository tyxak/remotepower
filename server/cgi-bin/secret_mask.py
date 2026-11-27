"""RemotePower: mask the secrets in the configuration of a host.

One helper for everything that reads configuration off a host and then shows it, stores it or sends it on: the IaC Generator, in which the agent masks on the host
as it collects and the server masks again when it stores the answer and when it builds the request for the AI provider, and the host configuration export.

What it masks, in text and in the strings of a JSON tree:
  * a private key block (-----BEGIN ... PRIVATE KEY-----, to its END line or to the end of the text)
  * NAME=value, wherever it sits: an environment file, a crontab line, a command line, an option list, a container's Env
  * `key: value` of a YAML or header line, a "key": "value" pair of JSON text, and `--flag value` of a command line
  * the password (or the user, for a token) of a URL such as https://user:password@host/
  * Authorization and API key headers, and the shapes of well known tokens (GitHub, GitLab, Slack, AWS, Stripe, JWT)
  * in a JSON tree, every value under a key whose name says secret, whatever the value holds, and the value after a bare `--password` in a list
  * the body of an SSH public key (the type, the options and the comment stay), unless the caller asks to keep keys
A name says secret when it holds pass, pwd, secret, token, key, auth, cred, private, bearer, community, psk, cookie or signature, except the names that mean a public
thing by nature (a repository's gpgkey, signed-by, key ids, key types, authorized_keys). The marker that replaces a value is SECRET_MASK.

The Linux agent carries an identical copy of the block between the BEGIN and END lines, because it cannot import server modules.
tests/test_v802_correct_iac_masking.py compares the two byte for byte and runs the agent's copy.
"""

import re

# === BEGIN secret_mask (the Linux agent carries an identical copy down to the END line) ===
SECRET_MASK = "<REDACTED_BY_REMOTEPOWER>"

_SM_WORDS = "pass|pwd|secret|token|key|auth|cred|private|bearer|community|psk|cookie|signature"
_SM_WORD = re.compile(_SM_WORDS, re.I)
# names that look like a secret's and are public by nature (ssh_keys is the IaC category of the authorized_keys lines)
_SM_OPEN = re.compile(
    r"(?:[a-z0-9_.\-]*(?:keyring|keyid|key[_.\-]?id|fingerprint|keyserver|pubkey|public[_.\-]?key|authorized[_.\-]?key"
    r"|known[_.\-]?host|gpg[_.\-]?key|signed[_.\-]?by|key[_.\-]?(?:type|size|bits|length|usage|algorithm|file|path|dir))s?"
    r"|ssh[_.\-]?keys?)",
    re.I,
)
_SM_PRIVATE_KEY = re.compile(
    r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----.*?(?:-----END (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----|\Z)",
    re.S,
)
_SM_URL = re.compile(
    r"([A-Za-z][A-Za-z0-9+.\-]{1,20}://)([^\s/:@'\"<>`]*)(?::([^\s/@'\"<>`]*))?@(?=[^\s/@'\"<>`])"
)
_SM_HEADER = re.compile(
    r"((?:proxy-)?authorization|x-api-key|x-auth-token|x-access-token|api-key)([ \t]*[:=][ \t]*)"
    r"(?:((?:bearer|basic|token|digest|negotiate)[ \t]+)([^\s\"'<>,;]+)|(?!(?:bearer|basic|token|digest|negotiate)\b)([^\s\"'<>,;]+))",
    re.I,
)
_SM_TOKEN = re.compile(
    r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_\-]{16,}|xox[abprs]-[A-Za-z0-9\-]{10,}"
    r"|AKIA[0-9A-Z]{16}|sk_(?:live|test)_[A-Za-z0-9]{16,}|AIza[0-9A-Za-z_\-]{35}"
    r"|eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,})"
)
_SM_JSON_PAIR = re.compile(
    r"(\"[A-Za-z0-9_.\-]+\")([ \t]*:[ \t]*)(\"(?:[^\"\\\n]|\\.)*\"|[^\s,}\]\"]+)"
)
_SM_LINE_ASSIGN = re.compile(
    r"^([ \t]*(?:(?:export|declare|set|setenv)[ \t]+(?:-[a-zA-Z]+[ \t]+)?|-[ \t]+)?)(['\"]?[A-Za-z0-9_.\-]+['\"]?)([ \t]*=[ \t]*)(.*?)(\r?\n?)$"
)
_SM_LINE_YAML = re.compile(
    r"^([ \t]*(?:-[ \t]+)?)(['\"]?[A-Za-z0-9_.\-]+['\"]?)([ \t]*:[ \t]+)(\S.*?)(\r?\n?)$"
)
_SM_LINE_SPACE = re.compile(
    r"^([ \t]*)(wpa-psk|wpa-passphrase|wpa-password|password|passwd|passphrase|secret|token|psk|apikey|api-key|community)([ \t]+)(\S.*?)(\r?\n?)$",
    re.I,
)
# only a name that holds a secret word is matched, so the value of any other assignment (username=u,password=x) is still scanned
_SM_ASSIGN = re.compile(
    r"(?<![A-Za-z0-9_.\-])(?=[A-Za-z0-9_.\-]*(?:"
    + _SM_WORDS
    + r"))([A-Za-z0-9_.\-]*[A-Za-z0-9_])(=)(\"(?:[^\"\\\n]|\\.)*\"|'[^'\n]*'|[^\s\"']+)",
    re.I,
)
_SM_FLAG = re.compile(
    r"(?<![A-Za-z0-9_.\-])(?=--[A-Za-z0-9_.\-]*(?:"
    + _SM_WORDS
    + r"))(--[A-Za-z0-9][A-Za-z0-9_.\-]*)([ \t]+)(\"[^\"\n]*\"|'[^'\n]*'|[^\s\"'\-][^\s\"']*)",
    re.I,
)
_SM_BARE_FLAG = re.compile(r"--[A-Za-z0-9][A-Za-z0-9_.\-]*")
# the password of a command whose option does not say so: sshpass -p X, mysql -pX, docker login -p X, redis-cli -a X, curl -u user:X, smbclient -U user%X, openssl -pass pass:X.
# The scan back to the command name is bounded, so a long line of repeats stays linear.
_SM_CMD_PASSWORD = re.compile(
    r"(?P<pre>(?<![\w\-])sshpass\b[^\n|;&]{0,200}?\s-p[ \t]*"
    r"|(?<![\w\-])(?:mysql|mysqldump|mysqladmin|mysqlcheck|mariadb|mariadb-dump)\b[^\n|;&]{0,200}?\s-p"
    r"|(?<![\w\-])(?:docker|podman)[ \t]+login\b[^\n|;&]{0,200}?\s-p[ \t]+"
    r"|(?<![\w\-])redis-cli\b[^\n|;&]{0,200}?\s-a[ \t]+"
    r"|(?<![\w\-])(?:-u|--user|--proxy-user)[ \t]+[^\s:'\"]+:"
    r"|(?<![\w\-])-U[ \t]+[^\s%'\"]+%"
    r"|(?<![\w\-])-pass(?:in|out)?[ \t]+pass:)"
    r"(?P<val>'[^']*'|\"[^\"]*\"|[^\s'\"]+)"
)
_SM_SSH_PUB = re.compile(
    r"\b((?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com))([ \t]+)[A-Za-z0-9+/=]{20,}"
)
_SM_BLOCK_SCALARS = ("|", ">", "|-", ">-", "|+", ">+")
_SM_MAX_DEPTH = 50


def _sm_secret_name(name):
    """True when a name (an environment variable, an option, a JSON key) says secret."""
    n = str(name).strip("\"'").lstrip("-").lower()
    return bool(_SM_WORD.search(n)) and not _SM_OPEN.fullmatch(n)


def _sm_url(m):
    scheme, user, password = m.group(1), m.group(2), m.group(3)
    if password:
        return f"{scheme}{user}:{SECRET_MASK}@"
    if user and scheme.lower() in ("http://", "https://"):
        return f"{scheme}{SECRET_MASK}@"  # a token in the place of the user name
    return m.group(0)


def _sm_header(m):
    if m.group(4) is not None:
        return f"{m.group(1)}{m.group(2)}{m.group(3)}{SECRET_MASK}"
    return f"{m.group(1)}{m.group(2)}{SECRET_MASK}"


def _sm_json_pair(m):
    value = m.group(3)
    if (
        SECRET_MASK in value
        or value in ("true", "false", "null", '""')
        or not _sm_secret_name(m.group(1))
    ):
        return m.group(0)
    return f'{m.group(1)}{m.group(2)}"{SECRET_MASK}"'


def _sm_assign(m):
    if SECRET_MASK in m.group(3) or not _sm_secret_name(m.group(1)):
        return m.group(0)
    return f"{m.group(1)}={SECRET_MASK}"


def _sm_flag(m):
    if SECRET_MASK in m.group(3) or not _sm_secret_name(m.group(1)):
        return m.group(0)
    return f"{m.group(1)}{m.group(2)}{SECRET_MASK}"


def _sm_cmd_password(m):
    if SECRET_MASK in m.group("val"):
        return m.group(0)
    return m.group("pre") + SECRET_MASK


def _sm_lines(text):
    """The line shapes: NAME=value to the end of the line, `key: value`, and `option value` of a few option files. A YAML block scalar under a secret key is masked line by line."""
    out = []
    block_indent = None
    for line in text.splitlines(True):
        if block_indent is not None:
            stripped = line.strip()
            indent = len(line) - len(line.lstrip(" \t"))
            if not stripped or indent > block_indent:
                if stripped:
                    out.append(line[:indent] + SECRET_MASK + line[len(line.rstrip("\r\n")) :])
                else:
                    out.append(line)
                continue
            block_indent = None
        m = _SM_LINE_ASSIGN.match(line)
        if m and m.group(4) and SECRET_MASK not in m.group(4) and _sm_secret_name(m.group(2)):
            out.append(f"{m.group(1)}{m.group(2)}{m.group(3)}{SECRET_MASK}{m.group(5)}")
            continue
        m = _SM_LINE_YAML.match(line)
        if m and SECRET_MASK not in m.group(4) and _sm_secret_name(m.group(2)):
            if m.group(4).strip() in _SM_BLOCK_SCALARS:
                block_indent = len(m.group(1).replace("-", " ").replace("\t", "    "))
                out.append(line)
            else:
                out.append(f"{m.group(1)}{m.group(2)}{m.group(3)}{SECRET_MASK}{m.group(5)}")
            continue
        m = _SM_LINE_SPACE.match(line)
        if m and SECRET_MASK not in m.group(4):
            out.append(f"{m.group(1)}{m.group(2)}{m.group(3)}{SECRET_MASK}{m.group(5)}")
            continue
        out.append(line)
    return "".join(out)


def mask_secrets_in_text(text, ssh_keys=True):
    """`text` with its secrets replaced by SECRET_MASK. Pass ssh_keys=False to keep the body of public SSH keys. Never raises: a text that cannot be read is withheld."""
    if not isinstance(text, str) or not text:
        return text
    try:
        text = _SM_PRIVATE_KEY.sub(SECRET_MASK, text)
        text = _SM_URL.sub(_sm_url, text)
        text = _SM_HEADER.sub(_sm_header, text)
        text = _SM_TOKEN.sub(SECRET_MASK, text)
        text = _SM_JSON_PAIR.sub(_sm_json_pair, text)
        text = _sm_lines(text)
        text = _SM_ASSIGN.sub(_sm_assign, text)
        text = _SM_FLAG.sub(_sm_flag, text)
        text = _SM_CMD_PASSWORD.sub(_sm_cmd_password, text)
        if ssh_keys:
            text = _SM_SSH_PUB.sub(lambda m: f"{m.group(1)}{m.group(2)}{SECRET_MASK}", text)
        return text
    except Exception:
        return SECRET_MASK


def _sm_hide(obj, depth):
    """Every scalar of a subtree that sits under a secret's name, with the structure kept."""
    if depth > _SM_MAX_DEPTH:
        return SECRET_MASK
    if isinstance(obj, dict):
        return {k: _sm_hide(v, depth + 1) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_sm_hide(v, depth + 1) for v in obj]
    if isinstance(obj, bool) or obj is None or obj == "":
        return obj
    if isinstance(obj, (str, int, float)):
        return SECRET_MASK
    return obj


def mask_secrets_in_tree(obj, ssh_keys=True, _depth=0):
    """A copy of a JSON-like tree with its secrets masked: the strings through mask_secrets_in_text, and every value under a key whose name says secret. A node nested deeper than 50
    levels is withheld, not passed through."""
    if _depth > _SM_MAX_DEPTH:
        return SECRET_MASK
    if isinstance(obj, dict):
        out = {}
        for k, v in obj.items():
            if _sm_secret_name(k):
                out[k] = _sm_hide(v, _depth + 1)
            else:
                out[k] = mask_secrets_in_tree(v, ssh_keys, _depth + 1)
        return out
    if isinstance(obj, list):
        out_list = []
        hide_next = False
        for item in obj:
            if hide_next and isinstance(item, str) and item and not item.startswith("-"):
                out_list.append(SECRET_MASK)  # the value of the bare --password before it
                hide_next = False
                continue
            hide_next = (
                isinstance(item, str)
                and bool(_SM_BARE_FLAG.fullmatch(item))
                and _sm_secret_name(item)
            )
            out_list.append(mask_secrets_in_tree(item, ssh_keys, _depth + 1))
        return out_list
    if isinstance(obj, str):
        return mask_secrets_in_text(obj, ssh_keys)
    return obj


# === END secret_mask ===
