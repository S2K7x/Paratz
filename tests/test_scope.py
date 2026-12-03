import unittest

from paratz.scope import Scope


class TestScope(unittest.TestCase):
    def test_allows_exact_host(self):
        s = Scope(allowed_hosts=["app.test.internal"])
        self.assertTrue(s.is_authorized("https://app.test.internal/login"))

    def test_wildcard_host(self):
        s = Scope(allowed_hosts=["*.test.internal"])
        self.assertTrue(s.is_authorized("https://api.test.internal/"))
        self.assertFalse(s.is_authorized("https://api.example.com/"))

    def test_deny_overrides_allow(self):
        s = Scope(allowed_hosts=["*.test.internal"], denied_hosts=["secret.test.internal"])
        self.assertFalse(s.is_authorized("https://secret.test.internal/"))

    def test_denied_path(self):
        s = Scope(allowed_hosts=["app.test.internal"], denied_paths=["/admin/*"])
        self.assertTrue(s.is_authorized("https://app.test.internal/public"))
        self.assertFalse(s.is_authorized("https://app.test.internal/admin/users"))

    def test_cidr(self):
        s = Scope(allowed_cidrs=["10.0.0.0/24"])
        self.assertTrue(s.is_authorized("http://10.0.0.5/"))
        self.assertFalse(s.is_authorized("http://10.0.1.5/"))

    def test_default_deny(self):
        s = Scope()
        self.assertFalse(s.is_authorized("https://anything/"))

    def test_decision_reason(self):
        s = Scope(allowed_hosts=["app.test.internal"])
        d = s.authorize("https://evil.example.com/")
        self.assertFalse(d.allowed)
        self.assertIn("scope", d.reason)


if __name__ == "__main__":
    unittest.main()
