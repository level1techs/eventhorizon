"""Generated PowerShell enables TLS 1.2 before any web request.

PowerShell is not available in this test environment, so these checks read
the rendered script text.
"""
import re
import unittest

from app.laptop_helper import generate_laptop_script
from app.windows_helper import FORWARDERS, generate_windows_script

TLS12 = "[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12"
WEB_REQUEST = re.compile(r"Invoke-(?:WebRequest|RestMethod)|\[System\.Net\.WebRequest\]::Create")


def scripts():
    rendered = {
        forwarder: generate_windows_script(collector_ip="192.0.2.10", token_required=True, forwarder=forwarder)
        for forwarder in FORWARDERS
    }
    rendered["laptop"] = generate_laptop_script(collector_ip="192.0.2.10", token_required=True)
    return rendered


class Tls12Test(unittest.TestCase):
    def test_enabled_before_the_first_web_request(self):
        for name, script in scripts().items():
            with self.subTest(script=name):
                first_request = WEB_REQUEST.search(script)
                self.assertIsNotNone(first_request)
                self.assertIn(TLS12, script)
                self.assertLess(script.index(TLS12), first_request.start())

    def test_the_scheduled_forwarder_enables_it_too(self):
        script = generate_windows_script(collector_ip="192.0.2.10", forwarder="powershell")
        task_code = script[script.index("$forwardCode = @'"):]
        task_code = task_code[: task_code.index("\n'@")]
        self.assertIn(TLS12, task_code)
        self.assertLess(task_code.index(TLS12), WEB_REQUEST.search(task_code).start())


if __name__ == "__main__":
    unittest.main()
