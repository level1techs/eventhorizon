"""Every generated PowerShell text is pure ASCII and parses as Windows PowerShell 5.1.

Windows PowerShell 5.1 reads a script file without a byte order mark in the
ANSI code page, and the UTF-8 encoding of a typographic dash contains a byte
that 5.1 treats as a quotation mark, so one such character can break the whole
script. ASCII is checked here on every render.

The parse check needs ``pwsh`` and is skipped without it. pwsh is PowerShell 7,
which accepts syntax that 5.1 rejects; the check therefore also fails on the
7-only constructs (ternary, pipeline chains, ``??``, ``??=`` and
null-conditional access). On the same syntax tree it enforces the secret rule
of test_powershell_secrets: no secret variable inside a command's arguments
or a pipeline's input. The project runs it in a container with pwsh.
"""
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from tests import helper_renders

PWSH = shutil.which("pwsh")
ALLOWED = re.compile(r"[^\t\r\n\x20-\x7e]")

CHECKER = r"""
param([string]$Dir)
$problems = New-Object System.Collections.Generic.List[string]
$bannedAst = @('TernaryExpressionAst', 'PipelineChainAst')
$bannedTokens = @('QuestionQuestion', 'QuestionQuestionEquals', 'QuestionDot', 'QuestionLBracket', 'AndAnd', 'OrOr')
# Secrets (see test_powershell_secrets): never a command argument or pipeline
# input. A SecureString may go to Import-PfxCertificate.
$plaintext = @('token', 't', 'ch', 'plainbytes', 'ehtoken', 'ehtokentext', 'nxlogcfg', 'fluentcfg', 'beatcfg')
$secure = @('pw')
function Get-SecretNames {
    param($Node)
    $names = @()
    foreach ($v in $Node.FindAll({ param($n) $n -is [System.Management.Automation.Language.VariableExpressionAst] }, $true)) {
        $name = $v.VariablePath.UserPath.ToLowerInvariant()
        if ($name.StartsWith('script:')) { $name = $name.Substring(7) }
        if ($plaintext -contains $name -or $secure -contains $name) { $names += $name }
    }
    return ,$names
}
foreach ($file in [System.IO.Directory]::GetFiles($Dir, '*.ps1')) {
    $name = [System.IO.Path]::GetFileName($file)
    $text = [System.IO.File]::ReadAllText($file)
    $tokens = $null
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseInput($text, [ref]$tokens, [ref]$errors)
    foreach ($e in $errors) {
        $problems.Add($name + ':' + $e.Extent.StartLineNumber + ': parse error: ' + $e.Message)
    }
    foreach ($t in $tokens) {
        if ($bannedTokens -contains [string]$t.Kind) {
            $problems.Add($name + ':' + $t.Extent.StartLineNumber + ': PowerShell 7 only token ' + [string]$t.Kind)
        }
    }
    foreach ($n in $ast.FindAll({ param($node) $bannedAst -contains $node.GetType().Name }, $true)) {
        $problems.Add($name + ':' + $n.Extent.StartLineNumber + ': PowerShell 7 only syntax ' + $n.GetType().Name)
    }
    foreach ($cmd in $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.CommandAst] }, $true)) {
        $commandName = [string]$cmd.GetCommandName()
        for ($i = 1; $i -lt $cmd.CommandElements.Count; $i++) {
            foreach ($secret in (Get-SecretNames $cmd.CommandElements[$i])) {
                if ($secure -contains $secret -and $commandName -eq 'Import-PfxCertificate') { continue }
                $problems.Add($name + ':' + $cmd.Extent.StartLineNumber + ': secret $' + $secret + ' passed to ' + $commandName)
            }
        }
    }
    foreach ($pipe in $ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.PipelineAst] }, $true)) {
        for ($i = 0; $i -lt $pipe.PipelineElements.Count - 1; $i++) {
            foreach ($secret in (Get-SecretNames $pipe.PipelineElements[$i])) {
                $problems.Add($name + ':' + $pipe.Extent.StartLineNumber + ': secret $' + $secret + ' in a pipeline')
            }
        }
    }
}
foreach ($p in $problems) { [Console]::Out.WriteLine($p) }
if ($problems.Count -gt 0) { exit 1 }
exit 0
"""


class PowerShellAsciiTest(unittest.TestCase):
    def test_every_powershell_render_is_printable_ascii(self):
        renders = helper_renders.powershell_renders()
        self.assertGreater(len(renders), 50)
        for key, text in renders.items():
            with self.subTest(render=key):
                match = ALLOWED.search(text)
                if match:
                    line = text.count("\n", 0, match.start()) + 1
                    self.fail("%s line %d has %r" % (key, line, match.group(0)))


FUNCTION = re.compile(r"^(\s*)function ([\w-]+) \{\n(.*?)^\1\}$", re.S | re.M)
PARAMS = re.compile(r"param\(([^)]*)\)", re.S)
ASSIGNED = re.compile(r"(?<![\w:])\$([A-Za-z_]\w*)\s*(?:=|\+=|-=)(?!=)")
LOOP_VARIABLE = re.compile(r"foreach\s*\(\s*\$([A-Za-z_]\w*)\s+in\b", re.I)


def shadowed_parameters(text):
    """(function, variable, parameter) where a local differs from a parameter only in case.

    PowerShell variable names are case-insensitive, so `$sha256 = ...` inside
    a function with a `$Sha256` parameter silently overwrites the parameter.
    """
    found = []
    for match in FUNCTION.finditer(text):
        name, body = match.group(2), match.group(3)
        declared = PARAMS.search(body)
        params = re.findall(r"\$([A-Za-z_]\w*)", declared.group(1)) if declared else []
        by_lower = {param.lower(): param for param in params}
        for variable in ASSIGNED.findall(body) + LOOP_VARIABLE.findall(body):
            param = by_lower.get(variable.lower())
            if param and variable != param:
                found.append((name, variable, param))
    return found


class PowerShellNamesTest(unittest.TestCase):
    def test_no_local_variable_overwrites_a_parameter_by_case(self):
        for key, text in helper_renders.powershell_renders().items():
            with self.subTest(render=key):
                self.assertEqual(shadowed_parameters(text), [])

    def test_the_check_finds_the_mistake(self):
        sample = "function F {\n    param([string]$Sha256)\n    $sha256 = 1\n}\n"
        self.assertEqual(shadowed_parameters(sample), [("F", "sha256", "Sha256")])


@unittest.skipUnless(PWSH, "pwsh is not installed; the project runs this check in a container")
class PowerShellParseTest(unittest.TestCase):
    def test_every_powershell_render_parses_without_7_only_syntax(self):
        renders = helper_renders.powershell_renders()
        names = {}
        with tempfile.TemporaryDirectory() as tmp:
            for index, (key, text) in enumerate(sorted(renders.items())):
                name = "r%03d.ps1" % index
                names[name] = key
                Path(tmp, name).write_text(text, encoding="ascii")
            # The scan is not recursive, so a subdirectory keeps the checker
            # itself out of the scanned set.
            os.mkdir(os.path.join(tmp, "runner"))
            script = os.path.join(tmp, "runner", "check.ps1")
            Path(script).write_text(CHECKER, encoding="ascii")
            result = subprocess.run(
                [PWSH, "-NoProfile", "-NonInteractive", "-File", script, "-Dir", tmp],
                capture_output=True, text=True, timeout=600,
            )
        problems = []
        for line in result.stdout.splitlines():
            name, _, rest = line.partition(":")
            problems.append("%s:%s" % (names.get(name, name), rest))
        self.assertEqual(result.returncode, 0, "\n".join(problems) or result.stderr)


if __name__ == "__main__":
    unittest.main()
