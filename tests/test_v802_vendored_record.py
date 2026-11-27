#!/usr/bin/env python3
"""server/html/static/vendor/VENDORED.md says what each vendored library is; this file holds it to the files.

The file asks, in its second sentence, that "when you update a lib, update this table in the same commit". Nothing held it to that, and the table said Swagger UI 5.33.1 for
three releases after the bundle was 5.34.1: an operator or an advisory check that read the table was told a version the files were not. The version of each library that
names itself is read out of its own file here and must be the version of its row; every vendored folder has a row; and every folder ships the text of the licence it is
under, which Apache-2.0 and MIT both ask of whoever passes the files on.

What names itself: the Swagger UI bundle (`PACKAGE_VERSION:"x.y.z"`), the two xterm files (the jsDelivr banner that names the npm file they were copied from) and noVNC (its
own VENDORED.md). The qrcode library and the fonts carry no version in their bytes, so their rows are held by the sha256 of their licence texts and, for the fonts, by
`tests/test_v750_font_licences.py` and `tests/test_v749_typeface_font.py`.
"""
import hashlib
import re
import unittest
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_VENDOR = _ROOT / 'server' / 'html' / 'static' / 'vendor'
_RECORD = _VENDOR / 'VENDORED.md'

# Licence texts shipped beside the files, copied from the npm package of the version on disk (the qrcode text from the library's repository at its tag
# js2.0.4: the npm package carries none). Each tarball was checked against the registry's sha512 before anything was read from it.
_LICENCES = {
    'swagger-ui/LICENSE.txt': ('cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30', 'Apache License'),
    'swagger-ui/NOTICE.txt': ('0d20d1adef18aee3f40dd258172155521ce702ac445cb5f7b7d60ed32dad2fb2', 'SmartBear Software'),
    'swagger-ui/swagger-ui-bundle.js.LICENSE.txt': ('37eb6e7e59aed57b2c1acf076574b818ea07b74265717e0bd67b59e0baf9abbb', 'DOMPurify'),
    'xterm/LICENSE.txt': ('b569f629d00f2626a8100df2a1798210535621e42164dfd426a6fe5aac7b0ccd', 'The xterm.js authors'),
    'xterm-addon-fit/LICENSE.txt': ('e256f01188af527e4d06d21d06fbf785ae9c50d4b328bf03cbe0ba7f0aa4228f', 'The xterm.js authors'),
    'qrcode-generator/LICENSE.txt': ('3a850fa5f08101db6f40676c2786e10bd2cd5fff7b12ffdf1e0c434d4e49d90c', 'Kazuhiko Arase'),
    # Code that is copied into RemotePower's own files (no folder of its own): the texts are the upstream repositories' own, read on 2026-11-26.
    'embedded/LICENSE-lucide.txt': ('b495047bd93a9b06913511076f504daba17d5bbeb3e0650f3bb53a4220329c57', 'Lucide Icons and Contributors'),
    'embedded/LICENSE-qr-code-generator-nayuki.txt': ('d4d51dea56542855286d707b0000e3e46966cb6a71489375be7413dbcd1622ac', 'Project Nayuki'),
    'embedded/LICENSE-tweetnacl.txt': ('88d9b4eb60579c191ec391ca04c16130572d7eedc4a86daa58bf28c6e14c9bcd', 'public domain'),
}

# Third-party code that sits inside a file of RemotePower: {source file: [(what the file says it copied, the text that has to be on file)]}. The marker is the word the
# source itself uses, so an entry whose marker has gone from the file is stale and fails (the library was removed, or the file stopped saying where its code came from).
_COPIED = {
    'server/html/static/js/wg-access.js': [('Nayuki', 'embedded/LICENSE-qr-code-generator-nayuki.txt'), ('TweetNaCl', 'embedded/LICENSE-tweetnacl.txt')],
    'server/html/static/js/app.js': [('lucide.dev/icons', 'embedded/LICENSE-lucide.txt')],
    'server/html/static/js/status.js': [('Lucide-style', 'embedded/LICENSE-lucide.txt')],
}
# What a file says in a header when it carries someone else's code. A script outside `_COPIED` that says one of these has code that nobody wrote a notice for.
_ATTRIBUTION = re.compile(r'MIT License|Apache License|ISC License|BSD[- ][23]-Clause|public domain|The Unlicense|SPDX-License-Identifier|Copyright \(c\) \d{4}', re.I)


def _rows():
    """{folder: the whole table row} for each `| `folder/` | ...` line of VENDORED.md."""
    out = {}
    for line in _RECORD.read_text(encoding='utf-8').splitlines():
        m = re.match(r'\|\s*`([a-z0-9-]+)/`\s*\|', line)
        if m:
            out[m.group(1)] = line
    return out


def _version_in_files():
    """{folder: version} for the libraries whose own bytes name their version."""
    found = {}
    bundle = (_VENDOR / 'swagger-ui' / 'swagger-ui-bundle.min.js').read_text(encoding='utf-8', errors='replace')
    m = re.search(r'PACKAGE_VERSION:"(\d+\.\d+\.\d+)"', bundle)
    if m:
        found['swagger-ui'] = m.group(1)
    for folder, fname, npm in (('xterm', 'xterm.min.js', '@xterm/xterm'), ('xterm-addon-fit', 'addon-fit.min.js', '@xterm/addon-fit')):
        head = (_VENDOR / folder / fname).read_text(encoding='utf-8', errors='replace')[:600]
        m = re.search(r'/npm/' + re.escape(npm) + r'@(\d+\.\d+\.\d+)/', head)
        if m:
            found[folder] = m.group(1)
    m = re.search(r'Version:\s*v?(\d+\.\d+\.\d+)', (_VENDOR / 'novnc' / 'VENDORED.md').read_text(encoding='utf-8'))
    if m:
        found['novnc'] = m.group(1)
    return found


class TestTheRecordMatchesTheFiles(unittest.TestCase):
    def test_every_vendored_folder_has_a_row(self):
        rows = _rows()
        folders = sorted(p.name for p in _VENDOR.iterdir() if p.is_dir())
        self.assertGreaterEqual(len(folders), 6, folders)
        self.assertEqual([f for f in folders if f not in rows], [], 'a vendored folder has no row in VENDORED.md')
        self.assertEqual([r for r in rows if r not in folders], [], 'VENDORED.md has a row for a folder that is gone')

    def test_the_version_a_file_names_is_the_version_of_its_row(self):
        rows, found = _rows(), _version_in_files()
        self.assertGreaterEqual(len(found), 4, f'the version of too few libraries could be read out of their files: {found}')
        for folder, version in sorted(found.items()):
            with self.subTest(folder=folder):
                self.assertTrue(re.search(r'(?<![\d.])' + re.escape(version) + r'(?![\d.])', rows[folder]),
                                f'{folder}/ is {version} by its own bytes; its row says: {rows[folder]}')


class TestEveryFolderShipsItsLicence(unittest.TestCase):
    def test_the_licence_texts_are_the_ones_that_were_checked(self):
        for rel, (digest, holder) in sorted(_LICENCES.items()):
            with self.subTest(file=rel):
                path = _VENDOR / rel
                self.assertTrue(path.is_file(), f'{rel} is missing')
                self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(), digest, f'{rel} is not the text that was checked in')
                self.assertIn(holder, path.read_text(encoding='utf-8'))

    def test_the_bundle_header_points_at_a_licence_file_that_is_there(self):
        """The Swagger bundle starts with `For license information please see swagger-ui-bundle.js.LICENSE.txt`: the file has to be beside it under that name."""
        head = (_VENDOR / 'swagger-ui' / 'swagger-ui-bundle.min.js').read_text(encoding='utf-8', errors='replace')[:300]
        m = re.search(r'please see (\S+\.LICENSE\.txt)', head)
        self.assertTrue(m, 'the bundle no longer names a licence file: has the file changed shape?')
        self.assertTrue((_VENDOR / 'swagger-ui' / m.group(1)).is_file(), f'{m.group(1)} is not beside the bundle')

    def test_every_folder_has_a_licence_text(self):
        """Population: the folders on disk, not a list kept here. A new vendored library without its licence text fails."""
        missing = []
        folders = sorted(p for p in _VENDOR.iterdir() if p.is_dir())
        self.assertGreaterEqual(len(folders), 6)
        for folder in folders:
            texts = [f for f in folder.rglob('*') if f.is_file() and re.search(r'(^LICENSE|OFL)\S*$', f.name)]
            if not texts:
                missing.append(folder.name)
        self.assertEqual(missing, [], 'these vendored folders ship no licence text')


class TestCodeCopiedIntoOwnFilesHasItsLicence(unittest.TestCase):
    """Lucide's icon markup and the ports in wg-access.js are in RemotePower's own files, so a folder-by-folder check never saw them."""

    def test_each_library_a_source_says_it_copied_has_its_text(self):
        for rel, copied in sorted(_COPIED.items()):
            text = (_ROOT / rel).read_text(encoding='utf-8', errors='replace')
            for marker, licence in copied:
                with self.subTest(source=rel, library=marker):
                    self.assertIn(marker, text, f'{rel} no longer says "{marker}": the entry in _COPIED is stale, or the file stopped saying where its code came from')
                    self.assertTrue((_VENDOR / licence).is_file(), f'{rel} carries code from {marker} and {licence} is missing')

    def test_a_script_that_carries_a_licence_header_is_one_of_those(self):
        """Population: every script and page outside vendor/. A new copied library names its licence in its header; one that is not listed has no notice."""
        known = {rel for rel in _COPIED}
        found, unlisted = [], []
        scripts = sorted((_ROOT / 'server' / 'html' / 'static' / 'js').glob('*.js')) + sorted((_ROOT / 'server' / 'html').glob('*.html'))
        self.assertGreater(len(scripts), 60, 'the scripts were not found: the scan measures nothing')
        for p in scripts:
            rel = p.relative_to(_ROOT).as_posix()
            if _ATTRIBUTION.search(p.read_text(encoding='utf-8', errors='replace')):
                found.append(rel)
                if rel not in known:
                    unlisted.append(rel)
        self.assertIn('server/html/static/js/wg-access.js', found, 'the control did not see the one file that is known to carry a licence header')
        self.assertEqual(unlisted, [], 'these files say they carry licensed code and are not in _COPIED: add the text under vendor/embedded/ and an entry')

    def test_the_table_has_one_row_for_the_texts(self):
        self.assertIn('embedded', _rows())


if __name__ == '__main__':
    unittest.main()
