#!/usr/bin/env python3
"""The manifest that the dependency watcher and the control-plane SBOM read lists every third-party package the server and its daemons import.

`packaging/requirements-server.txt` is the one manifest in the tree that GitHub's dependency graph, Dependabot (`.github/dependabot.yml` points its pip watcher at it) and
`tools/gen-self-sbom.py` read. It listed ten of the twelve third-party packages that the server and its daemons import, counted by syntax tree: it had neither `asyncssh`,
which the SSH gateway and the web terminal import and exit without, nor `ldap3`, which the LDAP sign-in imports. The Docker image and the installers carried asyncssh, so
nothing failed; the one library that faces the network on a public port was simply not in the supply-chain record, and the AUR package did not list it either. This is the same
omission `tests/test_v702_push_dependency.py` found for `websockets` in 7.0.2 and closed for the push, flow, syslog and KMIP daemons only: the rule had been applied to four
of the six daemons.

What is held, by syntax tree and not by grep (an import inside `try:` or a function counts, and a word in a comment does not):

  * every third-party module that `server/cgi-bin`, the `remotepower-passwd` and `remotepower-tls-check` scripts and the six daemons (push, flow, syslog, kmip, sshgw, webterm) import
    is a line of `requirements-server.txt`, under the name PyPI knows it by (`dns` is dnspython, `saml2` is pysaml2);
  * the AUR package names each of them as `python-<name>` (a hard dependency or an optional one), and its `.SRCINFO` says the same as the `PKGBUILD`;
  * the census itself finds what it should (a census that finds nothing passes everything).

Not held here: whether the Docker image installs each one. It does not install `ldap3`, so the LDAP sign-in is hidden in a container unless the operator adds it; that is a decision
about the image, not an omission of a record, and it is on the open list of the 8.0.2 component review.
"""
import ast
import functools
import re
import sys
import unittest
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent

# the PyPI name where it differs from the import name
_DIST = {"dns": "dnspython", "saml2": "pysaml2"}

_DAEMON_DIRS = ("push", "flow", "syslog", "kmip", "sshgw", "webterm")


def _sources():
    out = []
    out += sorted((_ROOT / "server" / "cgi-bin").glob("*.py"))
    out += [_ROOT / "server" / "cgi-bin" / "remotepower-tls-check", _ROOT / "server" / "remotepower-passwd"]
    for d in _DAEMON_DIRS:
        out += sorted((_ROOT / "server" / d).glob("*.py"))
    return [p for p in out if p.is_file()]


def _local_names():
    names = {p.stem for p in (_ROOT / "server" / "cgi-bin").glob("*.py")}
    for d in _DAEMON_DIRS:
        names |= {p.stem for p in (_ROOT / "server" / d).glob("*.py")}
    return names | {"storage", "storage_pg", "api", "wsgi"}


@functools.lru_cache(maxsize=1)
def third_party_imports():
    """{import name: {the area of the tree that imports it}}, from the syntax trees (read once: api.py alone is 2.5 MB)."""
    std, local = set(sys.stdlib_module_names), _local_names()
    found = {}
    for path in _sources():
        try:
            tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
        except SyntaxError:
            continue
        area = path.parent.name if path.parent.name != "server" else "scripts"
        for node in ast.walk(tree):
            mods = []
            if isinstance(node, ast.Import):
                mods = [a.name.split(".")[0] for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                mods = [node.module.split(".")[0]]
            for m in mods:
                if m not in std and m not in local:
                    found.setdefault(m, set()).add(area)
    return found


def _dist(import_name):
    return _DIST.get(import_name, import_name)


def _manifest_names():
    path = _ROOT / "packaging" / "requirements-server.txt"
    names = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if line:
            names.add(re.split(r"[\s<>=!~\[;]", line)[0].lower())
    return names


def _pkgbuild_packages(text):
    return set(re.findall(r"['\"]?(python-[a-z0-9_.-]+)", text))


class TestTheCensusFindsWhatItShould(unittest.TestCase):
    def test_it_sees_the_known_imports_in_the_right_places(self):
        found = third_party_imports()
        self.assertGreaterEqual(len(found), 10, f"too few third-party imports were found: {sorted(found)}")
        self.assertIn("sshgw", found.get("asyncssh", set()))
        self.assertIn("webterm", found.get("asyncssh", set()))
        self.assertIn("push", found.get("websockets", set()))
        self.assertIn("cgi-bin", found.get("flask", set()))
        self.assertIn("cgi-bin", found.get("ldap3", set()))
        self.assertIn("scripts", found.get("bcrypt", set()), "remotepower-passwd imports bcrypt")

    def test_the_standard_library_and_the_tree_itself_are_not_counted(self):
        found = third_party_imports()
        for name in ("os", "json", "asyncio", "ssl", "api", "storage", "safe_opener", "request_models"):
            self.assertNotIn(name, found, name)


@unittest.skipUnless((_ROOT / "packaging" / "requirements-server.txt").is_file(), "packaging is not in this tree")
class TestEveryImportIsInTheRecords(unittest.TestCase):
    def test_the_manifest_lists_every_package_that_is_imported(self):
        names = _manifest_names()
        missing = sorted(f"{imp} ({_dist(imp)}), imported in {', '.join(sorted(areas))}" for imp, areas in third_party_imports().items() if _dist(imp).lower() not in names)
        self.assertEqual(missing, [], "packaging/requirements-server.txt lacks these packages (the dependency watcher and the SBOM do not see them)")

    def test_the_manifest_lists_nothing_that_nothing_uses(self):
        """gunicorn is the launcher (nothing imports it); every other name must still be imported somewhere."""
        wanted = {_dist(i).lower() for i in third_party_imports()} | {"gunicorn"}
        self.assertEqual(sorted(_manifest_names() - wanted), [], "the manifest names a package that no shipped file imports")

    def test_the_aur_package_names_every_package_that_is_imported(self):
        pkgbuild = (_ROOT / "packaging" / "aur" / "remotepower-server" / "PKGBUILD").read_text(encoding="utf-8")
        have = _pkgbuild_packages(pkgbuild)
        missing = sorted(f"python-{_dist(imp)}" for imp in third_party_imports() if f"python-{_dist(imp)}" not in have)
        self.assertEqual(missing, [], "the AUR PKGBUILD lacks these (a hard dependency or an optdepends line)")

    def test_srcinfo_says_what_the_pkgbuild_says(self):
        base = _ROOT / "packaging" / "aur" / "remotepower-server"
        pkg = _pkgbuild_packages((base / "PKGBUILD").read_text(encoding="utf-8"))
        info_text = (base / ".SRCINFO").read_text(encoding="utf-8")
        info = set(re.findall(r"(?:depends|optdepends) = (python-[a-z0-9_.-]+)", info_text))
        self.assertEqual(sorted(pkg - info), [], ".SRCINFO lacks packages that the PKGBUILD names (regenerate it with makepkg --printsrcinfo)")
        self.assertEqual(sorted(info - pkg), [], ".SRCINFO names packages that the PKGBUILD does not")


if __name__ == "__main__":
    unittest.main()
