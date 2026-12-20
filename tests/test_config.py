import unittest

from postpatch import config
from postpatch.bundle import Bundle
from tests.helpers import TempBundle

STATIC = """<configuration><system.web>
<machineKey validationKey="AAAA1111BBBB2222" decryptionKey="CCCC3333DDDD4444" />
</system.web></configuration>"""

GENERATED = """<configuration><system.web>
<machineKey validationKey="AutoGenerate,IsolateApps" decryptionKey="AutoGenerate,IsolateApps" />
</system.web></configuration>"""

SECRET = """<configuration>
<connectionStrings><add name="db" connectionString="Server=sql;User Id=app;Password=SuperSecret123;" /></connectionStrings>
<system.web><customErrors mode="Off" /></system.web></configuration>"""


class TestConfig(unittest.TestCase):
    def _analyze(self, text):
        tmp = TempBundle(files={"webroot/Default.aspx": "ok", "config/web.config": text})
        try:
            bundle = Bundle.load(tmp.path)
            return config.analyze(bundle), bundle
        finally:
            self._keep = getattr(self, "_keep", [])
            self._keep.append(tmp)

    def test_static_key(self):
        findings, _ = self._analyze(STATIC)
        self.assertIn("PP-KEY-001", [f.rule_id for f in findings])

    def test_generated_key_is_quiet(self):
        findings, _ = self._analyze(GENERATED)
        self.assertNotIn("PP-KEY-001", [f.rule_id for f in findings])

    def test_plaintext_password_is_masked(self):
        findings, _ = self._analyze(SECRET)
        secret = [f for f in findings if f.rule_id == "PP-SECRET-001"][0]
        joined = " ".join(secret.evidence)
        self.assertNotIn("SuperSecret123", joined)
        self.assertIn("masked", joined.lower().replace("****", "masked"))

    def test_verbose_errors(self):
        findings, _ = self._analyze(SECRET)
        self.assertIn("PP-CONFIG-001", [f.rule_id for f in findings])

    def test_integrated_security_is_not_a_secret(self):
        text = ('<configuration><connectionStrings><add name="db" connectionString='
                '"Server=sql;Integrated Security=SSPI;" /></connectionStrings></configuration>')
        findings, _ = self._analyze(text)
        self.assertNotIn("PP-SECRET-001", [f.rule_id for f in findings])

    def test_static_machine_key_helper(self):
        _, bundle = self._analyze(STATIC)
        self.assertTrue(config.static_machine_key(bundle)[0])
        _, generated = self._analyze(GENERATED)
        self.assertFalse(config.static_machine_key(generated)[0])

    def tearDown(self):
        for tmp in getattr(self, "_keep", []):
            tmp.cleanup()
        self._keep = []
