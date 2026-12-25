#!/usr/bin/env python3
"""The Windows installers fetch a Python that python.org still builds an installer for, and the two copies of the script name the same one.

The Windows agent has two installers that fall back to a download from python.org when winget is missing: `client/install-windows.ps1`, and the template the server hands out
at `/install.ps1` (`_AGENT_INSTALL_PS1` in api.py), which is the one most hosts reach through the one-line install. Both pin the version in `$ver`. It said 3.12.7, three security
releases behind. python.org builds a Windows installer for a 3.12 release only up to 3.12.10 (3.12.11 and later are source only, so that URL answers 404), and 3.12.10 is also the
newest release winget carries. The pin was first moved in the client file only: the server's copy is held to the client's here.

What is held:

  * the population: every script of the shipped folders that downloads Python from python.org is one of those two, so a third copy cannot be added without this test seeing it;
  * the two pins are equal, and they are 3.12.10; the winget id above the download names the same minor line;
  * both scripts parse, in the real PowerShell parser where `pwsh` is installed (the runners have it), because the edit sits inside a script that no other test runs.

If the project moves the installer to another Python line (3.13 and later have installers for as long as they are in bug-fix support), change the two scripts and the constants
below together, and say in the commit why the Windows agent was tested on the new line.
"""
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent

# The newest 3.12 that python.org built a Windows installer for. 3.12.11 to 3.12.16 (checked 2026-11-26) have source files only.
PIN = '3.12.10'
WINGET_LINE = 'Python.Python.3.12'

_SKIP_DIRS = {'.git', '__pycache__', 'node_modules', 'vendor', 'tests', 'docs', '.claude', 'worktrees'}
_SUFFIXES = {'.ps1', '.sh', '.py', '.service', '.yml', '.yaml', '.txt', '.toml', '.cfg', '.conf', ''}


def _server_template():
    text = (_ROOT / 'server' / 'cgi-bin' / 'api.py').read_text(encoding='utf-8')
    start = text.index("_AGENT_INSTALL_PS1 = r'''") + len("_AGENT_INSTALL_PS1 = r'''")
    return text[start:text.index("'''", start)]


def _client_script():
    return (_ROOT / 'client' / 'install-windows.ps1').read_text(encoding='utf-8')


def _scripts_that_download_python():
    """Every file under the shipped folders whose text names python.org/ftp/python. The scan is by content, so a renamed or new script is found too."""
    found = []
    for base, dirs, files in os.walk(_ROOT):
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS and not d.startswith('.')]
        if Path(base).parent == _ROOT / 'packaging' / 'aur':   # what makepkg leaves beside a PKGBUILD is build output, not the product
            dirs[:] = [d for d in dirs if d not in ('src', 'pkg')]
        for name in files:
            p = Path(base) / name
            if p.suffix.lower() not in _SUFFIXES or name in ('CHANGELOG.md',):
                continue
            try:
                if p.stat().st_size > 8_000_000:
                    continue
                if 'python.org/ftp/python' in p.read_text(encoding='utf-8', errors='replace'):
                    found.append(p.relative_to(_ROOT).as_posix())
            except OSError:
                continue
    return sorted(found)


class TestTheTwoWindowsInstallersAgree(unittest.TestCase):
    def setUp(self):
        if not (_ROOT / 'client' / 'install-windows.ps1').is_file() or not (_ROOT / 'server' / 'cgi-bin' / 'api.py').is_file():
            self.skipTest('installers are not in this tree')
        self.sources = {'client/install-windows.ps1': _client_script(), "the server's /install.ps1": _server_template()}

    def test_the_download_population_is_the_two_scripts(self):
        found = _scripts_that_download_python()
        self.assertEqual(found, ['client/install-windows.ps1', 'server/cgi-bin/api.py'],
                         'a script that downloads Python from python.org must be listed here and hold the same pin')

    def test_both_pins_are_the_newest_release_with_an_installer(self):
        for label, text in self.sources.items():
            with self.subTest(script=label):
                pins = re.findall(r"\$ver\s*=\s*'([0-9]+\.[0-9]+\.[0-9]+)'", text)
                self.assertEqual(pins, [PIN], f'{label} should pin Python {PIN} once')

    def test_the_winget_line_and_the_download_are_the_same_minor_line(self):
        minor = '.'.join(PIN.split('.')[:2])
        for label, text in self.sources.items():
            with self.subTest(script=label):
                ids = re.findall(r'--id\s+(Python\.Python\.[0-9.]+)', text)
                self.assertEqual(ids, [WINGET_LINE], label)
                self.assertTrue(WINGET_LINE.endswith(minor), f'{WINGET_LINE} is not the line of {PIN}')

    def test_the_download_url_is_built_from_the_pin(self):
        """The version is named once and the URL is built from it: a literal version in the URL would be a second pin."""
        for label, text in self.sources.items():
            with self.subTest(script=label):
                self.assertIn('https://www.python.org/ftp/python/$ver/python-$ver-amd64.exe', text)
                self.assertNotRegex(text, r'python\.org/ftp/python/[0-9]', f'{label} names a literal version in the URL')

    def test_the_installer_is_checked_before_it_is_run(self):
        for label, text in self.sources.items():
            with self.subTest(script=label):
                sig = text.index('Get-AuthenticodeSignature')
                run = text.index('Start-Process -FilePath $exe') if 'Start-Process -FilePath $exe' in text else text.index('Start-Process -FilePath $dl')
                self.assertLess(sig, run)
                self.assertIn('Python Software Foundation', text)


@unittest.skipUnless(shutil.which('pwsh'), 'PowerShell is not installed')
class TestBothScriptsParse(unittest.TestCase):
    def _errors(self, path):
        # The path travels in the environment: with -Command, a trailing argument is appended to the command text and $args is empty.
        script = ('$t=$null;$e=$null;[void][System.Management.Automation.Language.Parser]::ParseFile($env:RP_PS1_PATH,[ref]$t,[ref]$e);'
                  'if($e.Count){$e|ForEach-Object{"line "+$_.Extent.StartLineNumber+": "+$_.Message};exit 1}')
        r = subprocess.run(['pwsh', '-NoProfile', '-NonInteractive', '-Command', script], capture_output=True, text=True, timeout=120,
                           env=dict(os.environ, RP_PS1_PATH=str(path)))
        return r.returncode, (r.stdout + r.stderr).strip()

    def test_the_client_script_parses(self):
        code, out = self._errors(_ROOT / 'client' / 'install-windows.ps1')
        self.assertEqual(code, 0, out)

    def test_the_server_template_parses(self):
        with tempfile.TemporaryDirectory(prefix='rp-ps1-') as d:
            p = Path(d) / 'install.ps1'
            p.write_text(_server_template(), encoding='utf-8')
            code, out = self._errors(p)
            self.assertEqual(code, 0, out)

    def test_the_parser_is_not_blind(self):
        """A control: a script with a real syntax error is reported, so a green parse above means something."""
        with tempfile.TemporaryDirectory(prefix='rp-ps1-') as d:
            p = Path(d) / 'broken.ps1'
            p.write_text("if ($x -eq 1 {\n  Write-Host 'x'\n", encoding='utf-8')
            code, out = self._errors(p)
            self.assertNotEqual(code, 0, 'the parser accepted a broken script')
            # A refusal for the wrong reason (an unreadable path) would also be non-zero: the report has to be a parse error on a line of the script.
            self.assertRegex(out, r'line [12]: ')
            self.assertNotIn('could not be read', out)


if __name__ == '__main__':
    unittest.main()
