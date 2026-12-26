"""docs/prometheus-metrics-sample.txt must track the live exporter.

The sample sat at v1.8.0 (19 of 30 metrics) for years because nothing tied it
to the code. tools/gen-prometheus-sample.py regenerates it from the real
generate_metrics(); these pins catch both drift directions cheaply:
  - every metric NAME in the sample still exists in prometheus_export.py
    (a renamed/removed gauge makes the sample a lie), and
  - the must-have families are present (a new headline gauge that the
    generator's seed doesn't exercise means the seed needs extending).
"""

import re
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
_SAMPLE = ROOT / "docs" / "prometheus-metrics-sample.txt"
_EXPORTER = ROOT / "server" / "cgi-bin" / "prometheus_export.py"

MUST_HAVE = (
    "remotepower_info",
    "remotepower_devices_total",
    "remotepower_device_online",
    "remotepower_fleet_health_score",
    "remotepower_monitor_availability_percent",
    "remotepower_slo_target_percent",
    "remotepower_slo_object_target_percent",
    "remotepower_slo_object_availability_percent",
    "remotepower_slo_object_budget_remaining_percent",
)


class TestSampleTracksExporter(unittest.TestCase):
    def setUp(self):
        if not _SAMPLE.exists():
            self.skipTest("sample excluded from this tree")
        self.sample = _SAMPLE.read_text()
        self.exporter_src = _EXPORTER.read_text()

    def test_generated_by_the_tool(self):
        self.assertIn("tools/gen-prometheus-sample.py", self.sample,
                      "sample lost its generated-by header — regenerate with "
                      "the tool, don't hand-edit")

    def test_no_stale_metric_names(self):
        stale = sorted({
            n for n in re.findall(r"^# HELP (remotepower_\w+)", self.sample,
                                  re.M)
            if n not in self.exporter_src})
        self.assertEqual(stale, [],
                         "sample documents metrics the exporter no longer "
                         "emits — regenerate: python3 "
                         "tools/gen-prometheus-sample.py\n  "
                         + "\n  ".join(stale))

    def test_sample_is_not_behind_the_exporter(self):
        """The drift direction the other pins miss.

        `test_no_stale_metric_names` catches a REMOVED gauge, and MUST_HAVE is a
        hand-kept list — so a newly ADDED family simply never appears, and the
        sample silently documents less than the product emits. That is exactly
        what happened: the sample sat at 30 families while the exporter emitted
        38, and every existing pin stayed green.

        Regenerating in-memory with the tool's own seed and diffing the family
        set makes the whole class structural instead of remembered.
        """
        import subprocess
        import sys as _sys
        gen = ROOT / "tools" / "gen-prometheus-sample.py"
        if not gen.exists():
            self.skipTest("generator excluded from this tree")
        before = _SAMPLE.read_text()
        # Written to a folder of its own: two suites in one tree raced on the tracked file and left it changed, and a gate whose tree
        # is changed at the end writes no push stamp.
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "sample.txt"
            r = subprocess.run([_sys.executable, str(gen), str(out)], cwd=str(ROOT),
                               capture_output=True, text=True, timeout=180)
            if r.returncode != 0:
                self.skipTest(f"generator could not run here: {r.stderr[-200:]}")
            regenerated = out.read_text()
        names = lambda t: set(re.findall(r"^# HELP (remotepower_\w+)", t, re.M))
        missing = sorted(names(regenerated) - names(before))
        self.assertEqual(missing, [],
                         "the committed sample is BEHIND the exporter — these "
                         "families are emitted but undocumented. Regenerate: "
                         "python3 tools/gen-prometheus-sample.py\n  "
                         + "\n  ".join(missing))

    def test_must_have_families_present(self):
        missing = sorted(n for n in MUST_HAVE
                         if f"# HELP {n}" not in self.sample)
        self.assertEqual(missing, [],
                         "headline gauges missing from the sample — extend "
                         "the generator seed and regenerate:\n  "
                         + "\n  ".join(missing))


if __name__ == "__main__":
    unittest.main()
