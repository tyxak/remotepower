#!/usr/bin/env python3
"""The counts of docs/security-review-8.0.2.md are derived from the document itself and agree everywhere it quotes them.

The review lists its findings round by round. A finding is one bullet under "### High", "### Medium" or "### Low" of the round's section, and the round's table of
areas, where it has one, says the same numbers. The table of rounds at the top of the review sums them. A count that is typed by hand drifts the day a finding is
added, so this module reads the numbers back out of the text:

* the bullets of each round equal the columns of its table of areas;
* the table of rounds at the top equals the sections, row by row, and its last row is the sum;
* the first two runs and the last read are read from their own table and prose, and the table of rounds quotes them;
* the checker is shown to see a wrong count (a copy of the text with one number changed, and one with a bullet taken out), so a check of nothing cannot pass as a clean one.

The older pins (the sentences of the first run, the seven rows of its table) are in tests/test_v802.py.
"""
import re
import unittest
from pathlib import Path

DOC = Path(__file__).resolve().parent.parent / "docs" / "security-review-8.0.2.md"

ROUNDS = {
    "The penetration test": "The penetration test",
    "The access findings": "The access findings",
    "The scanners and the lists made from the code": "What the scanners and the lists made from the code found",
    "The guides and the data checked against the code": "Found while the guides and the data were checked against the code",
    "The read after the penetration test": "The read after the penetration test",
    "The read of the fixes": "The read of the fixes",
    "The second read of the fixes": "The second read of the fixes",
    "The third read of the fixes": "The third read of the fixes",
    "The fourth read of the fixes": "The fourth read of the fixes",
    "The fifth read of the fixes": "The fifth read of the fixes",
    "The sixth read of the fixes": "The sixth read of the fixes",
    "The seventh read of the fixes": "The seventh read of the fixes",
    "The eighth read of the fixes": "The eighth read of the fixes",
    "The ninth read of the fixes": "The ninth read of the fixes",
    "The tenth read of the fixes": "The tenth read of the fixes",
    "The eleventh read of the fixes": "The eleventh read of the fixes",
    "The twelfth read of the fixes": "The twelfth read of the fixes",
    "The thirteenth read of the fixes": "The thirteenth read of the fixes",
    "The fourteenth read of the fixes": "The fourteenth read of the fixes",
    "The fifteenth read of the fixes": "The fifteenth read of the fixes",
    "The sixteenth read of the fixes": "The sixteenth read of the fixes",
    "The seventeenth read of the fixes": "The seventeenth read of the fixes",
    "The eighteenth read of the fixes": "The eighteenth read of the fixes",
    "The nineteenth read of the fixes": "The nineteenth read of the fixes",
    "The twentieth read of the fixes": "The twentieth read of the fixes",
    "The twenty-first read of the fixes": "The twenty-first read of the fixes",
    "The twenty-second read of the fixes": "The twenty-second read of the fixes",
}


def _section(lines, title):
    start = next(i for i, ln in enumerate(lines) if ln.strip() == "## " + title)
    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("## ")), len(lines))
    return lines[start:end]


def _bullets(sec):
    out = {"High": 0, "Medium": 0, "Low": 0}
    cur = None
    for ln in sec:
        m = re.match(r"^### (High|Medium|Low)\s*$", ln)
        if m:
            cur = m.group(1)
        elif ln.startswith("#"):
            cur = None
        elif cur and ln.startswith("- **"):
            out[cur] += 1
    return (out["High"], out["Medium"], out["Low"])


def _areas(sec):
    tot, rows = [0, 0, 0], 0
    for ln in sec:
        m = re.match(r"^\| [^|]+ \| (\d+) / (\d+) / (\d+) \|", ln)
        if m:
            rows += 1
            for i in range(3):
                tot[i] += int(m.group(i + 1))
    return tuple(tot), rows


def check(text):
    """The problems of a review text, as a list of sentences; empty when every count agrees. Also returns what it counted."""
    lines = text.splitlines()
    problems, counted = [], {}
    for label, title in ROUNDS.items():
        sec = _section(lines, title)
        counted[label] = _bullets(sec)
        table, rows = _areas(sec)
        if not rows:
            continue
        if table != counted[label]:
            problems.append(f"{label}: the table of areas says {table}, the bullets are {counted[label]}")
    table, _rows = _areas(_section(lines, "What was found"))
    counted["The first run and the second"] = table
    prose = re.sub(r"\s+", " ", " ".join(_section(lines, "The last read")))
    m1 = re.search(r"It was (\d+) findings: (\d+) Medium, (\d+) Low to Medium and (\d+) Low", prose)
    m2 = re.search(r"found 16 more, (\d+) of them Medium and (\d+) Low", prose)
    if m1 and m2:
        counted["The last read and the second read"] = (0, int(m1.group(2)) + int(m2.group(1)), int(m1.group(3)) + int(m1.group(4)) + int(m2.group(2)))
    else:
        problems.append("the numbers of the last read could not be read")
    top = {}
    for ln in lines[:70]:
        m = re.match(r"^\| ([^|]+?) \| (\d+) / (\d+) / (\d+) \|$", ln)
        if m:
            top[m.group(1)] = (int(m.group(2)), int(m.group(3)), int(m.group(4)))
    total = [0, 0, 0]
    for label, vals in counted.items():
        if top.get(label) != vals:
            problems.append(f"the table of rounds says {top.get(label)} for {label}, the review has {vals}")
        for i in range(3):
            total[i] += vals[i]
    if top.get("All of them") != tuple(total):
        problems.append(f"the last row of the table of rounds says {top.get('All of them')}, the rounds sum to {tuple(total)}")
    return problems, counted, top


class TestTheCountsOfTheReviewAgree(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.text = DOC.read_text(encoding="utf-8")

    def test_every_count_agrees(self):
        problems, _counted, _top = check(self.text)
        self.assertEqual(problems, [], "; ".join(problems))

    def test_the_check_read_something(self):
        """A check of an empty population passes. The review has six rounds in its table, several dozen findings in the four sections that list them one by one, and numbers for the last read."""
        problems, counted, top = check(self.text)
        self.assertEqual(sorted(top), sorted(list(counted) + ["All of them"]))
        self.assertGreaterEqual(sum(sum(v) for k, v in counted.items() if k in ROUNDS), 40)
        self.assertGreater(sum(counted["The last read and the second read"]), 30)
        self.assertGreater(sum(counted["The first run and the second"]), 50)

    def test_nothing_rated_medium_or_higher_is_in_the_open_section(self):
        lines = self.text.splitlines()
        open_part = "\n".join(_section(lines, "Open"))
        self.assertEqual(re.findall(r"(?i)\b(medium|high|critical)\b", open_part), [])

    def test_a_wrong_number_is_found(self):
        """The planted fault: one number of the table of rounds changed, and one finding taken out of its section."""
        wrong = re.sub(r"^(\| The access findings \| \d+ / )(\d+)( / \d+ \|)$", lambda m: m.group(1) + str(int(m.group(2)) + 1) + m.group(3), self.text, count=1, flags=re.M)
        self.assertNotEqual(wrong, self.text, "the planted fault did not apply")
        self.assertTrue(check(wrong)[0], "a changed number was not found")
        lines = self.text.splitlines()
        start = next(i for i, ln in enumerate(lines) if ln.strip() == "## The access findings")
        drop = next(i for i in range(start, len(lines)) if lines[i].startswith("- **A tenant's administrator could silence"))
        removed = "\n".join(lines[:drop] + lines[drop + 1:])
        self.assertTrue(check(removed)[0], "a finding taken out was not found")


if __name__ == "__main__":
    unittest.main()
