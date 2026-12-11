"""The agent forwarders are refused on https and labelled as untested.

The generated nxlog, Fluent Bit and Winlogbeat configurations carry no TLS
trust settings (Fluent Bit did not even enable TLS), so against an https
collector they either spoke plain HTTP to the TLS port or could not verify
the collector. Until agent TLS is supported, an https collector gets a block
that reports this instead of a configuration that cannot work.
"""
import unittest

from app.windows_helper import AGENT_FORWARDERS, get_forwarder_step
from tests import helper_renders


class AgentHttpsTest(unittest.TestCase):
    def test_https_collectors_get_a_clear_refusal(self):
        for agent in AGENT_FORWARDERS:
            with self.subTest(agent=agent):
                script = helper_renders.windows_scripts()[f"windows/{agent}/standard/https/token"]
                block = helper_renders.forwarder_block(script, agent)
                self.assertIn(f"Add-Failure 'forwarder-{agent}' ", block)
                self.assertIn("cannot be configured for an https collector yet", block)
                for configured in ("WriteAllText", "Bearer", "Register-ScheduledTask", "Restart-Service"):
                    self.assertNotIn(configured, block)

    def test_http_collectors_still_get_the_configuration(self):
        for agent in AGENT_FORWARDERS:
            with self.subTest(agent=agent):
                script = helper_renders.windows_scripts()[f"windows/{agent}/standard/http/token"]
                block = helper_renders.forwarder_block(script, agent)
                self.assertIn("WriteAllText", block)
                self.assertNotIn("cannot be configured for an https collector yet", block)

    def test_the_ui_step_is_marked_unavailable_on_https(self):
        for agent in AGENT_FORWARDERS:
            with self.subTest(agent=agent):
                https = get_forwarder_step(agent, "https://collector.example:8443",
                                           "collector.example", "8443", True)
                self.assertIs(https["available"], False)
                self.assertIn("https collector", https["warning"])
                http = get_forwarder_step(agent, "http://192.0.2.10:8000", "192.0.2.10", "8000", True)
                self.assertIs(http["available"], True)
                self.assertEqual(http["warning"], "")


class AgentUntestedLabelTest(unittest.TestCase):
    def test_agent_notes_say_the_configuration_is_untested(self):
        for agent in AGENT_FORWARDERS:
            with self.subTest(agent=agent):
                step = get_forwarder_step(agent, "http://192.0.2.10:8000", "192.0.2.10", "8000")
                self.assertIn("has not been tested on a Windows host yet", step["note"])
        for forwarder in ("powershell", "wef"):
            step = get_forwarder_step(forwarder, "http://192.0.2.10:8000", "192.0.2.10", "8000")
            self.assertNotIn("has not been tested", step["note"])


if __name__ == "__main__":
    unittest.main()
