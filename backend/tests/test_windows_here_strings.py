"""Generated PowerShell here-strings expand only the variables they are meant to.

PowerShell is not available in this test environment, so these checks read
the rendered script text.
"""
import re
import unittest

from app.laptop_helper import generate_laptop_script
from app.windows_helper import FORWARDERS, generate_windows_script

# An expandable here-string: @" on its own line ... "@ at the start of a line.
EXPANDABLE_HERE_STRING = re.compile(r'@"\s*\n(.*?)\n\s*"@', re.S)
UNESCAPED_VARIABLE = re.compile(r"(?<!`)\$(?:\{[^}]+\}|[A-Za-z_][A-Za-z0-9_:]*)")
# Variables the script defines on purpose for expansion into agent configs.
INTENDED = {"$Token"}


def scripts():
    rendered = {
        forwarder: generate_windows_script(collector_ip="192.0.2.10", token_required=True, forwarder=forwarder)
        for forwarder in FORWARDERS
    }
    rendered["laptop"] = generate_laptop_script(collector_ip="192.0.2.10", token_required=True)
    return rendered


class HereStringExpansionTest(unittest.TestCase):
    def test_only_intended_variables_expand_into_agent_configs(self):
        for name, script in scripts().items():
            with self.subTest(script=name):
                found = {
                    var
                    for body in EXPANDABLE_HERE_STRING.findall(script)
                    for var in UNESCAPED_VARIABLE.findall(body)
                }
                self.assertLessEqual(found, INTENDED)

    def test_nxlog_field_names_reach_the_config(self):
        script = scripts()["nxlog"]
        exec_line = next(line for line in script.splitlines() if line.strip().startswith("Exec "))
        for field in ("source_computer", "Computer", "channel", "EventID", "Message"):
            self.assertIn("`$" + field, exec_line)


if __name__ == "__main__":
    unittest.main()
