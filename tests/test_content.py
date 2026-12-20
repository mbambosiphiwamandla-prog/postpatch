import unittest

from postpatch import content
from postpatch.bundle import Bundle
from tests.helpers import TempBundle

SHELL = """<%@ Page Language="C#" %>
<%
    string c = Request["cmd"];
    // Process.Start would run here in a real shell
%>
"""

BENIGN = """<%@ Page Language="C#" %>
<html><body><% Response.Write("ok"); %></body></html>
"""


def analyze(files, host=None):
    tmp = TempBundle(files=files, host=host)
    try:
        bundle = Bundle.load(tmp.path)
        return content.analyze(bundle)
    finally:
        tmp.cleanup()


class TestContent(unittest.TestCase):
    def test_shell_page_fires_critical(self):
        findings = analyze({"webroot/shell.aspx": SHELL})
        self.assertIn("PP-SHELL-001", [f.rule_id for f in findings])

    def test_benign_page_is_quiet(self):
        self.assertEqual(analyze({"webroot/Default.aspx": BENIGN}), [])

    def test_request_input_without_sink_is_quiet(self):
        page = "<%@ Page Language=\"C#\" %><% string id = Request[\"id\"]; %>"
        self.assertEqual(analyze({"webroot/item.aspx": page}), [])

    def test_base64_decode_and_load(self):
        page = ("<%@ Page Language=\"C#\" %>\n<% byte[] b = Convert.FromBase64String(x);"
                " Assembly.Load(b); %>")
        ids = [f.rule_id for f in analyze({"webroot/x.aspx": page})]
        self.assertIn("PP-SHELL-002", ids)

    def test_obfuscation_signals(self):
        page = ("<%@ Page Language=\"C#\" %>\n<%"
                " var a = (char)65 + char(66) + char(67) + char(68) + char(69);"
                " var b = \"\\x41\\x42\\x43\\x44\";"
                " var thisIsAnExtremelyLongIdentifierName = a; %>")
        ids = [f.rule_id for f in analyze({"webroot/o.aspx": page})]
        self.assertIn("PP-SHELL-003", ids)

    def test_double_extension(self):
        findings = analyze({"webroot/photo.jpg.aspx": BENIGN})
        self.assertIn("PP-SHELL-004", [f.rule_id for f in findings])

    def test_script_in_upload_directory(self):
        findings = analyze({"webroot/uploads/handler.ashx": BENIGN})
        self.assertIn("PP-SHELL-004", [f.rule_id for f in findings])

    def test_new_shell_after_patch(self):
        findings = analyze({"webroot/uploads/new.aspx": ("2026-12-12T10:00:00Z", SHELL)})
        ids = [f.rule_id for f in findings]
        self.assertIn("PP-SHELL-005", ids)

    def test_benign_page_after_patch_does_not_fire_timeline_rule(self):
        findings = analyze({"webroot/Default.aspx": ("2026-12-12T10:00:00Z", BENIGN)})
        self.assertNotIn("PP-SHELL-005", [f.rule_id for f in findings])

    def test_static_file_with_server_script_block(self):
        page = "<html><script runat=\"server\">Response.Write(1);</script></html>"
        findings = analyze({"webroot/index.html": page})
        self.assertIn("PP-SHELL-001", [f.rule_id for f in findings])

    def test_entropy_measure(self):
        self.assertAlmostEqual(content.shannon_entropy("aaaaaaaa"), 0.0, places=4)
        self.assertGreater(content.shannon_entropy("aB3$kL9!qW2@"), 3.0)

    def test_evidence_never_contains_the_payload(self):
        findings = analyze({"webroot/shell.aspx": SHELL})
        text = " ".join(e for f in findings for e in f.evidence)
        self.assertNotIn("Request[\"cmd\"]", text)
        self.assertIn("request input", text)
