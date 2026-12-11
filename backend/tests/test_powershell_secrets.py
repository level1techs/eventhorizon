"""No secret in generated PowerShell reaches a cmdlet, a function or a pipe.

Module logging (event 4103) records every cmdlet and function parameter and
pipeline input as text, and the forwarders ship that log to the collector.
The scripts therefore touch the ingest token, the PFX password and the agent
configurations that contain the token only with .NET calls and language
constructs. A SecureString is safe to pass to a cmdlet (it is logged by type
name), so the password may go to Import-PfxCertificate.

This is a line-based check that runs everywhere. test_powershell_renders also
checks the same rule on the syntax tree when pwsh is available.
"""
import re
import unittest

from tests import helper_renders

# Variables that hold a secret in plain text.
PLAINTEXT = ("Token", "t", "ch", "plainBytes", "EhToken", "EhTokenText",
             "nxlogCfg", "fluentCfg", "beatCfg")
# Variables that hold a SecureString.
SECURE = ("pw",)
SECRET = re.compile(r"\$(?:script:)?(" + "|".join(PLAINTEXT + SECURE) + r")\b", re.I)
PLAINTEXT_LOWER = {name.lower() for name in PLAINTEXT}
# The commands the fix plan names explicitly, plus any pipe.
NAMED = re.compile(r"\b(?:Set-Content|Out-File|Add-Content|ConvertTo-SecureString|Write-[A-Za-z]+)\b", re.I)
# Any cmdlet or function call (Verb-Noun).
COMMAND = re.compile(r"\b[A-Z][a-z]+-[A-Z][A-Za-z]+\b")


def logical_lines(text):
    """Code lines with backtick continuations joined; comment lines dropped."""
    pending = ""
    for line in text.splitlines():
        if line.rstrip().endswith("`"):
            pending += line.rstrip()[:-1] + " "
            continue
        full = pending + line
        pending = ""
        if full.lstrip().startswith("#"):
            continue
        yield full


def violations(text):
    found = []
    for line in logical_lines(text):
        names = [match.group(1) for match in SECRET.finditer(line)]
        if not names:
            continue
        plaintext = any(name.lower() in PLAINTEXT_LOWER for name in names)
        if "|" in line:
            found.append(("pipe", line))
        if NAMED.search(line):
            found.append(("named cmdlet", line))
        if "New-Object" in line:
            after = line[line.index("New-Object"):]
            if SECRET.search(after):
                found.append(("New-Object argument", line))
        if plaintext and COMMAND.search(line):
            found.append(("command argument", line))
    return found


class SecretRuleTest(unittest.TestCase):
    def test_no_render_hands_a_secret_to_a_command_or_pipe(self):
        renders = helper_renders.powershell_renders()
        checked = 0
        for key, text in renders.items():
            with self.subTest(render=key):
                self.assertEqual(violations(text), [])
            checked += bool(SECRET.search(text))
        # The rule must actually see secrets: most renders hold one.
        self.assertGreater(checked, 50)

    def test_the_rule_catches_what_it_should(self):
        bad = [
            "Set-Content -Path $NxlogConf -Value $nxlogCfg -Encoding ASCII",
            "$pw = ConvertTo-SecureString -String $t -AsPlainText -Force",
            "$x = New-Object System.Net.NetworkCredential('', $t)",
            "$Token | Out-File $path",
            "Write-Host ('token ' + $Token)",
            "Invoke-WebRequest -Uri $u -Headers @{ Authorization = 'Bearer ' + $script:EhToken }",
            "Install-Something -Value `\n    $Token",
        ]
        for line in bad:
            with self.subTest(line=line):
                self.assertNotEqual(violations(line), [])
        good = [
            "$t = [System.IO.File]::ReadAllText($Source).Trim()",
            "[System.IO.File]::WriteAllText($NxlogConf, $nxlogCfg + [Environment]::NewLine, [System.Text.Encoding]::ASCII)",
            "if ($script:EhToken) { $req.Headers.Add('Authorization', 'Bearer ' + $script:EhToken) }",
            "$pw = New-Object System.Security.SecureString",
            "$cert = Import-PfxCertificate -FilePath $PfxPath -CertStoreLocation Cert:\\LocalMachine\\My -Password $pw",
            "$TokenFile = Join-Path $EhDir 'ingest.token'",
        ]
        for line in good:
            with self.subTest(line=line):
                self.assertEqual(violations(line), [])


class AgentConfigAclTest(unittest.TestCase):
    """Agent configs hold the token: restricted before it is written, never via Set-Content."""

    CONFIGS = {"nxlog": ("$NxlogConf", "$nxlogCfg"), "fluentbit": ("$FluentConf", "$fluentCfg"),
               "winlogbeat": ("$BeatConf", "$beatCfg")}

    def test_acl_is_set_and_read_back_before_the_token_is_written(self):
        for agent, (path, content) in self.CONFIGS.items():
            with self.subTest(agent=agent):
                script = helper_renders.windows_scripts()[f"windows/{agent}/standard/http/token"]
                block = helper_renders.forwarder_block(script, agent)
                protect = block.index(f"if (Protect-AgentConfig {path} 'forwarder-{agent}') {{")
                write = block.index(f"[System.IO.File]::WriteAllText({path}, {content} + "
                                    "[Environment]::NewLine, [System.Text.Encoding]::ASCII)")
                self.assertLess(protect, write)
                self.assertNotIn("Set-Content", block)
                function = helper_renders.function_text(block, "Protect-AgentConfig")
                self.assertIn("/inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F'", function)
                self.assertIn("if (-not $acl.AreAccessRulesProtected) { $bad += 'inherits' }", function)
                self.assertIn("GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])",
                              function)


if __name__ == "__main__":
    unittest.main()
