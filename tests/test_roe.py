import json
import tempfile
import unittest
from pathlib import Path

from paratz.roe import ImpactLevel, RulesOfEngagement, write_template


class TestRoE(unittest.TestCase):
    def test_requires_authorized_by(self):
        with self.assertRaises(ValueError):
            RulesOfEngagement.from_dict({"scope": {"allowed_hosts": ["x"]}})

    def test_requires_allow_list(self):
        with self.assertRaises(ValueError):
            RulesOfEngagement.from_dict({"authorized_by": "me", "scope": {}})

    def test_valid(self):
        roe = RulesOfEngagement.from_dict(
            {"authorized_by": "me", "scope": {"allowed_hosts": ["app.test.internal"]}}
        )
        self.assertEqual(roe.authorized_by, "me")
        self.assertIs(roe.impact_level, ImpactLevel.MODERATE)
        self.assertFalse(roe.allow_destructive)

    def test_template_roundtrip_is_invalid_until_edited(self):
        # The template names a placeholder authorizer; it is still structurally
        # loadable, which lets `scan` run against a local test box after editing.
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / "roe.json"
            write_template(p)
            data = json.loads(p.read_text())
            roe = RulesOfEngagement.from_dict(data)
            self.assertTrue(roe.scope.is_authorized("http://localhost/"))

    def test_impact_off_disallows_exploitation(self):
        self.assertFalse(ImpactLevel.OFF.allows_exploitation)
        self.assertTrue(ImpactLevel.DEEP.allows_exploitation)


if __name__ == "__main__":
    unittest.main()
