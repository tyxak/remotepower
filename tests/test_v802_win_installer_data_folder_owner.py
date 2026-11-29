#!/usr/bin/env python3
"""8.0.2: the Windows installers do not take a data folder that a standard user owns.

The agent runs as SYSTEM and reads its server address, its CA and its keys from `%ProgramData%\\RemotePower`. A standard user may create that folder before the first install and then owns it, and an
owner can give itself access again whatever the ACL says: `icacls /inheritance:r` removes inherited rights and leaves the owner's WRITE_DAC and DELETE_CHILD. Both installers (the file
`client/install-windows.ps1` and the one-liner that the server generates, `_AGENT_INSTALL_PS1`) look at a folder that exists before they write into it: a link or a junction stops the install, and so does an
owner who is not SYSTEM, the Administrators group, a service, a member of the Administrators group or the administrator who runs the installer (a re-install). A folder the installer makes is given to the
Administrators group.

What can be run here, with a real PowerShell (`pwsh`): the function that judges an owner (extracted from each script, with the call that names the running user replaced by a variable and
`Get-LocalGroupMember` replaced by a stub), and the parse of both scripts. Windows itself (the ACL calls) was not run: the review says so.
"""
import os
import pathlib
import re
import shutil
import subprocess
import sys
import tempfile
import unittest

_ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(_ROOT / 'server' / 'cgi-bin'))
os.environ.setdefault('RP_DATA_DIR', tempfile.mkdtemp(prefix='rp-win-owner-'))
PWSH = shutil.which('pwsh')


def _file_script():
    return (_ROOT / 'client' / 'install-windows.ps1').read_text(encoding='utf-8')


def _generated_script():
    import importlib
    api = importlib.import_module('api')
    return api._AGENT_INSTALL_PS1.replace('@@SERVER@@', 'https://rp.example').replace('@@TOKEN@@', 'tok')


def _function(text):
    m = re.search(r'^function Test-RpOwnerTrusted\(\[string\]\$Sid\) \{\n.*?\n\}\n', text, re.S | re.M)
    return m.group(0) if m else None


class TestBothInstallersCheckTheOwner(unittest.TestCase):
    def test_each_script_has_the_function_the_link_check_and_the_ownership_step(self):
        for name, text in (('install-windows.ps1', _file_script()), ('the generated installer', _generated_script())):
            self.assertIsNotNone(_function(text), name + ': the owner function')
            self.assertIn('[IO.FileAttributes]::ReparsePoint', text, name + ': a link or a junction is refused')
            self.assertIn("GetOwner([Security.Principal.SecurityIdentifier])", text, name + ': the owner is read')
            self.assertIn("/setowner '*S-1-5-32-544'", text, name + ': a folder the installer makes belongs to the Administrators group')
            check = text.index('Test-RpOwnerTrusted $ownerSid')
            create = text.index('New-Item -ItemType Directory -Force -Path $installDir, $dataDir')
            self.assertLess(check, create, name + ': the folder is judged before anything is written into it')

    def test_the_two_copies_of_the_function_are_the_same(self):
        self.assertEqual(_function(_file_script()), _function(_generated_script()))

    def test_each_script_takes_the_inherited_rights_off_the_folder_before_anything_is_written_into_it(self):
        # the one-liner of the server lacked the step that the file installer has had since 7.5.0, so a local user could put a file into the new folder until the agent saved its credentials
        lock = "/inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F'"
        for name, text, first_write in (('install-windows.ps1', _file_script(), "$caPath = Join-Path $dataDir 'ca.crt'"),
                                        ('the generated installer', _generated_script(), '--enroll --server')):
            self.assertIn(lock, text, name + ': the inherited rights are removed and SYSTEM and Administrators are the only ones granted')
            create = text.index('New-Item -ItemType Directory -Force -Path $installDir, $dataDir')
            locked = text.index(lock)
            written = text.index(first_write)
            self.assertLess(create, locked, name + ': after the folder exists')
            self.assertLess(locked, written, name + ': before the first write into it')


@unittest.skipUnless(PWSH, 'PowerShell (pwsh) is not installed')
class TestWithARealPowerShell(unittest.TestCase):
    def _run(self, script):
        p = subprocess.run([PWSH, '-NoProfile', '-NonInteractive', '-Command', script], capture_output=True, text=True, timeout=120)
        return p.returncode, p.stdout.strip(), p.stderr.strip()

    def test_both_scripts_parse(self):
        for name, text in (('install-windows.ps1', _file_script()), ('the generated installer', _generated_script())):
            d = pathlib.Path(tempfile.mkdtemp(prefix='rp-win-parse-'))
            self.addCleanup(shutil.rmtree, d, True)
            f = d / 'x.ps1'
            f.write_text(text, encoding='utf-8')
            code, out, err = self._run("$e = $null; [void][System.Management.Automation.Language.Parser]::ParseFile('%s', [ref]$null, [ref]$e); if ($e) { $e | ForEach-Object { $_.Message }; exit 3 } else { 'ok' }" % f)
            self.assertEqual((code, out), (0, 'ok'), '%s does not parse: %s %s' % (name, out, err))

    def _judge(self, sid, me='S-1-5-21-1-2-3-1001', members=('S-1-5-21-1-2-3-1001', 'S-1-5-21-1-2-3-1003'), members_throw=False):
        fn = _function(_file_script())
        fn = fn.replace('[Security.Principal.WindowsIdentity]::GetCurrent().User.Value', '$env:RP_TEST_ME')
        stub = 'function Get-LocalGroupMember { param($SID, $ErrorAction) %s }' % ("throw 'no module'" if members_throw else ' '.join("[pscustomobject]@{SID = [pscustomobject]@{Value = '%s'}};" % m for m in members))
        code, out, err = self._run("$env:RP_TEST_ME = '%s'; %s %s (Test-RpOwnerTrusted '%s')" % (me, stub, fn, sid))
        self.assertEqual(code, 0, err)
        return out == 'True'

    def test_the_owners_that_are_taken(self):
        for sid in ('S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'):
            self.assertTrue(self._judge(sid), sid)
        self.assertTrue(self._judge('S-1-5-21-1-2-3-1001'), 'the administrator who runs the installer made the folder on an earlier run')
        self.assertTrue(self._judge('S-1-5-21-1-2-3-1003'), 'another member of the Administrators group')

    def test_the_owners_that_are_refused(self):
        self.assertFalse(self._judge('S-1-5-21-1-2-3-1002'), 'a standard user')
        self.assertFalse(self._judge('S-1-5-32-545'), 'the Users group')
        self.assertFalse(self._judge('S-1-1-0'), 'Everyone')
        self.assertFalse(self._judge('S-1-5-21-1-2-3-1002', members_throw=True), 'a host where the group cannot be listed does not take a stranger on trust')
        self.assertTrue(self._judge('S-1-5-21-1-2-3-1001', members_throw=True), 'the running administrator is still taken when the group cannot be listed')


if __name__ == '__main__':
    unittest.main()
