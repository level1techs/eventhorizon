"""Filtering Platform Connection is audited for failures only by default.

Success auditing of that subcategory logs every permitted connection and port
bind (events 5156 and 5158). On a test workstation that was about 265,000
events an hour, which no retention setting can carry; Sysmon event 3 already
records permitted connections with the process behind them. The generated
script offers -IncludeAllowedConnections for the high-volume opt-in.
"""
import re
import unittest

from app import windows_helper
from tests import helper_renders

SUBCATEGORY = "Filtering Platform Connection"
FAILURE_ONLY_LOOP = "foreach ($sub in @('Filtering Platform Connection')) {\n    Set-AuditSubcategory $sub -FailureOnly\n}"
OPT_IN_BLOCK = "if ($IncludeAllowedConnections) {\n    Set-AuditSubcategory 'Filtering Platform Connection'\n}"
# Loops that enable success and failure auditing.
SUCCESS_LOOP = re.compile(r"foreach \(\$sub in @\((.*?)\)\) \{\n    Set-AuditSubcategory \$sub\n\}", re.S)


class FailureOnlyAuditTest(unittest.TestCase):
    def test_the_lists_keep_it_out_of_success_auditing(self):
        self.assertIn(SUBCATEGORY, windows_helper.FAILURE_ONLY_AUDIT_SUBCATEGORIES)
        self.assertNotIn(SUBCATEGORY, windows_helper.BASELINE_AUDIT_SUBCATEGORIES)
        self.assertNotIn(SUBCATEGORY, windows_helper.ACCOUNT_LOGON_SUBCATEGORIES)

    def test_every_setup_script_sets_it_for_failures_only(self):
        renders = {**helper_renders.windows_scripts(), **helper_renders.laptop_scripts()}
        for key, text in renders.items():
            with self.subTest(render=key):
                self.assertIn(FAILURE_ONLY_LOOP, text)
                loops = SUCCESS_LOOP.findall(text)
                self.assertTrue(loops, "the success-and-failure loops were not found")
                for loop in loops:
                    self.assertNotIn(SUBCATEGORY, loop)

    def test_failure_only_turns_success_auditing_off(self):
        script = next(iter(helper_renders.windows_scripts().values()))
        function = helper_renders.function_text(script, "Set-AuditSubcategory")
        self.assertIn("[switch]$FailureOnly", function)
        self.assertIn("$success = '/success:disable'", function)
        self.assertIn("$success /failure:enable", function)

    def test_the_verification_expects_failures_only(self):
        for key, text in helper_renders.windows_scripts().items():
            with self.subTest(render=key):
                self.assertIn("{0CCE9226-69AE-11D9-BED3-505054503030}", text)
                self.assertIn("expected 2 (Failure only)", text)

    def test_every_setup_script_offers_the_opt_in(self):
        renders = {**helper_renders.windows_scripts(), **helper_renders.laptop_scripts()}
        for key, text in renders.items():
            with self.subTest(render=key):
                self.assertIn("[switch]$IncludeAllowedConnections", text)
                self.assertIn(OPT_IN_BLOCK, text)

    def test_the_verification_follows_the_opt_in(self):
        for key, text in helper_renders.windows_scripts().items():
            with self.subTest(render=key):
                self.assertIn("elseif ($IncludeAllowedConnections) {", text)
                self.assertIn(
                    "expected 3 (Success and Failure; -IncludeAllowedConnections)", text
                )

    def test_the_parameter_is_documented_in_both_scripts(self):
        renders = {**helper_renders.windows_scripts(), **helper_renders.laptop_scripts()}
        for key, text in renders.items():
            with self.subTest(render=key):
                self.assertIn(".PARAMETER IncludeAllowedConnections", text)
                self.assertIn("High volume", text)


if __name__ == "__main__":
    unittest.main()
