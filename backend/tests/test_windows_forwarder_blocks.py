"""Each forwarder block holds one forwarder and runs on its own.

The setup script carries the selected forwarder's block at step 8 between
BEGIN/END markers, and the helper API also returns each block on its own
(forwarder_step.command) for operators who paste it into a runbook. The
native WEF block on its own called three helpers (New-EhStagingDir,
Test-CollectorCa, Remove-EhStagingDir) that its shims did not define, so its
CA step failed and was reported as a failure.
"""
import re
import unittest

from tests import helper_renders

FUNCTION = re.compile(r"^\s*function ([A-Za-z][\w-]*) \{", re.M)
HERE_STRING = re.compile(r"@'\r?\n(.*?)\r?\n'@", re.S)
WEF_HELPERS = ("New-EhStagingDir", "Remove-EhStagingDir", "Test-CollectorCa")


def helper_functions():
    """Every function a generated PowerShell text defines."""
    names = set()
    for text in helper_renders.powershell_renders().values():
        names.update(FUNCTION.findall(text))
    return names


def undefined_calls(text, names):
    """Helpers that ``text`` uses without defining them where they run.

    A single-quoted here-string is a separate script (forward-events.ps1) or
    an agent configuration, so its body is checked on its own.
    """
    units = [HERE_STRING.sub("@''@", text)] + HERE_STRING.findall(text)
    missing = set()
    for unit in units:
        code = "\n".join(line for line in unit.splitlines() if not line.lstrip().startswith("#"))
        defined = set(FUNCTION.findall(code))
        for name in names - defined:
            if re.search(r"(?<![\w-])" + re.escape(name) + r"(?![\w-])", code):
                missing.add(name)
    return sorted(missing)

# Names and files that only one forwarder's block has a reason to mention.
# The words "PowerShell" and "WEF" are not among them: every block is
# PowerShell, and the agent blocks point at those forwarders on https.
DISTINCTIVE = {
    "powershell": ("forward-events.ps1", "EventHorizon-PowerShellForward"),
    "winlogbeat": ("winlogbeat",),
    "nxlog": ("nxlog",),
    "fluentbit": ("fluent-bit", "fluentbit", "fluent bit"),
    "wef": ("subscriptionmanager", "wecutil", "wecsvc"),
}


def sections():
    """(forwarder, text) for every marker-delimited section and every snippet."""
    found = {}
    for key, script in helper_renders.windows_scripts().items():
        forwarder = key.split("/")[1]
        found[key] = (forwarder, helper_renders.forwarder_block(script, forwarder))
    for key, snippet in helper_renders.forwarder_snippets().items():
        found[key] = (key.split("/")[1], snippet)
    return found


class ForwarderSectionTest(unittest.TestCase):
    def test_no_section_names_another_forwarder(self):
        for key, (forwarder, text) in sections().items():
            lowered = text.lower()
            leaked = [
                token
                for other, tokens in DISTINCTIVE.items() if other != forwarder
                for token in tokens if token.lower() in lowered
            ]
            with self.subTest(section=key):
                self.assertEqual(leaked, [])

    def test_each_forwarder_section_names_its_own_forwarder(self):
        # Keeps the list above honest: every token set is in use.
        for forwarder, tokens in DISTINCTIVE.items():
            script = helper_renders.windows_scripts()[f"windows/{forwarder}/standard/http/token"]
            block = helper_renders.forwarder_block(script, forwarder).lower()
            with self.subTest(forwarder=forwarder):
                self.assertTrue(any(token.lower() in block for token in tokens))


class StandaloneBlockTest(unittest.TestCase):
    def test_a_block_on_its_own_defines_every_helper_it_calls(self):
        names = helper_functions()
        for key, snippet in helper_renders.forwarder_snippets().items():
            with self.subTest(snippet=key):
                self.assertEqual(undefined_calls(snippet, names), [])

    def test_a_complete_script_defines_every_helper_it_calls(self):
        names = helper_functions()
        for key, script in helper_renders.windows_scripts().items():
            with self.subTest(script=key):
                self.assertEqual(undefined_calls(script, names), [])

    def test_the_check_finds_a_missing_helper(self):
        names = {"Add-Failure", "Test-CollectorCa"}
        self.assertEqual(undefined_calls("$p = Test-CollectorCa $a $b $c\n", names), ["Test-CollectorCa"])
        self.assertEqual(undefined_calls("# Test-CollectorCa in a comment\n", names), [])
        # A function defined in the outer script does not exist inside a
        # script written from a here-string, and the other way round.
        text = "function Add-Failure {\n}\n$code = @'\nAdd-Failure 'x' 'y'\n'@\n"
        self.assertEqual(undefined_calls(text, names), ["Add-Failure"])

    def test_the_wef_shims_are_the_real_helpers(self):
        script = helper_renders.windows_scripts()["windows/wef/standard/https/open"]
        snippet = helper_renders.forwarder_snippets()["snippet/wef/https/open"]
        for name in WEF_HELPERS:
            with self.subTest(helper=name):
                self.assertIn(f"if (-not (Get-Command {name} -ErrorAction SilentlyContinue)) {{", snippet)
        # Copied from the setup functions, so they cannot drift apart.
        for name in ("Remove-EhStagingDir", "Test-CollectorCa"):
            with self.subTest(helper=name):
                real = helper_renders.function_text(script, name)
                self.assertIsNotNone(real)
                self.assertIn("\n".join("    " + line if line else line for line in real.splitlines()),
                              snippet)

    def test_the_wef_block_on_its_own_never_creates_the_protected_folder(self):
        snippet = helper_renders.forwarder_snippets()["snippet/wef/https/open"]
        self.assertIn("if (-not $EhDir) { $EhDir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) "
                      "'EventHorizon' }", snippet)
        shim = snippet[snippet.index("function New-EhStagingDir {"):]
        refuse = shim.index("if (-not [System.IO.Directory]::Exists($EhDir)) {")
        self.assertLess(refuse, shim.index("CreateDirectory"))
        self.assertIn("run the complete setup script", shim[refuse:shim.index("CreateDirectory")])

    def test_only_the_wef_block_carries_the_staging_shims(self):
        for key, snippet in helper_renders.forwarder_snippets().items():
            with self.subTest(snippet=key):
                if "/wef/" in key:
                    self.assertIn("function New-EhStagingDir {", snippet)
                else:
                    self.assertNotIn("New-EhStagingDir", snippet)


if __name__ == "__main__":
    unittest.main()
