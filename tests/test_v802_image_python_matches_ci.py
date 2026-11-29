#!/usr/bin/env python3
"""8.0.2: the container images run the Python version that the gate and prod CI run.

The images were moved to Python 3.15 by a Dependabot change in 8.0.1 while CI, `make ci-parity` and the machine that runs the gate stayed on 3.14, so the next release would have shipped an interpreter that
no test had run on. A run of the suite on 3.15 (`make ci-parity CI_PY=3.15`) found, among a few things in tests, that `import saml2.config` fails there ("can't get version 17.0.0 from module"):
single sign-on does not start in such a container. Production (8.0.0) ran 3.14. The images are back on 3.14, and this holds the two together: the version of every `FROM python:` line is the version of
`.github/workflows/ci.yml` and of `CI_PY` in the Makefile. Moving to a newer Python means moving all of them in one commit, after a green parity run.
"""
import pathlib
import re
import unittest

_ROOT = pathlib.Path(__file__).resolve().parent.parent


def _from_lines():
    out = {}
    for name in ('Dockerfile', 'Dockerfile.agent'):
        f = _ROOT / name
        if f.exists():
            out[name] = re.findall(r'^FROM python:(\d+\.\d+)', f.read_text(encoding='utf-8'), re.M)
    return out


class TestTheImagesRunTheVersionTheGateRuns(unittest.TestCase):
    def test_each_image_is_one_python_version(self):
        lines = _from_lines()
        self.assertTrue(lines, 'the control: the Dockerfiles are in this tree (%r)' % lines)
        for name, versions in lines.items():
            self.assertEqual(len(versions), 1, '%s names one Python base image (%r)' % (name, versions))

    def test_the_makefile_parity_target_runs_the_same_version(self):
        mk = (_ROOT / 'Makefile').read_text(encoding='utf-8')
        m = re.search(r'^CI_PY\s*:=\s*(\d+\.\d+)', mk, re.M)
        self.assertIsNotNone(m, 'CI_PY is in the Makefile')
        for name, versions in _from_lines().items():
            self.assertEqual(versions, [m.group(1)], '%s runs Python %s, `make ci-parity` runs %s: move them together, after a green `make ci-parity CI_PY=<new>`' % (name, versions, m.group(1)))

    @unittest.skipUnless((_ROOT / '.github' / 'workflows' / 'ci.yml').exists(), 'the workflows are not in the release tarball')
    def test_the_ci_workflow_runs_the_same_version(self):
        ci = (_ROOT / '.github' / 'workflows' / 'ci.yml').read_text(encoding='utf-8')
        versions = set(re.findall(r'python-version:\s*"?(\d+\.\d+)"?', ci))
        self.assertEqual(len(versions), 1, 'one Python version in ci.yml (%r)' % versions)
        for name, v in _from_lines().items():
            self.assertEqual(v, sorted(versions), '%s and ci.yml run different Pythons' % name)


if __name__ == '__main__':
    unittest.main()
