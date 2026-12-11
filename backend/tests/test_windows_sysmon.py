"""The Sysmon binary is verified before anything runs it.

The scripts downloaded Sysmon.zip into %TEMP%, extracted whatever archive was
there when the download failed, only printed a warning on a bad signature, and
never checked an installed copy again. Under SYSTEM, %TEMP% is a folder any
user can write to, so a planted archive ran as SYSTEM.
"""
import asyncio
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from app import database
from app.config import settings
from app.database import init_db
from app.laptop_helper import generate_laptop_script
from app.main import app
from app.windows_helper import generate_windows_script
from tests import helper_renders

# The reviewed check, verbatim. "Signer Microsoft" alone rejects the genuine
# binary (its signer is Microsoft Windows Publisher) or accepts any program
# signed by any Microsoft certificate, so the check pins the Microsoft roots,
# the product name and a minimum version.
TEST_SYSMON_BINARY = r"""function Test-SysmonBinary {
    param([string]$Path)       # returns '' when acceptable, else the reason
    $sig = Get-AuthenticodeSignature -LiteralPath $Path
    if ([string]$sig.Status -ne 'Valid') { return ('Authenticode status ' + [string]$sig.Status) }
    $leaf = $sig.SignerCertificate
    if ($null -eq $leaf) { return 'no signer certificate' }
    $extra = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection
    $extra.Import($Path)                                   # certificates embedded in the signature
    $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
    $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::NoCheck
    $chain.ChainPolicy.VerificationFlags = [System.Security.Cryptography.X509Certificates.X509VerificationFlags]::IgnoreNotTimeValid
    [void]$chain.ChainPolicy.ExtraStore.AddRange($extra)
    $built = $chain.Build($leaf)
    $root = $chain.ChainElements[$chain.ChainElements.Count - 1].Certificate
    $detail = 'signer "' + $leaf.Subject + '" [' + $leaf.Thumbprint + '], root "' + $root.Subject + '" [' + $root.Thumbprint + ']'
    if (-not $built) { return ('chain did not build: ' + $detail) }
    if ($MsRoots -notcontains $root.Thumbprint) { return ('root is not a Microsoft root: ' + $detail) }
    if ($leaf.Subject -notmatch '(^|, )O=Microsoft Corporation(,|$)') { return ('signer is not Microsoft Corporation: ' + $detail) }
    $vi = (Get-Item -LiteralPath $Path).VersionInfo
    if ($vi.ProductName -ne 'Sysinternals Sysmon') { return ('not Sysmon: ProductName "' + $vi.ProductName + '"') }
    if ($vi.FileMajorPart -lt 15) { return ('Sysmon ' + $vi.FileVersion + ' is older than 15.0') }
    return ''
}"""

MS_ROOTS = (
    "$MsRoots = @('3B1EFD3A66EA28B16697394703A72CA340A05BD5',   # Microsoft Root Certificate Authority 2010\n"
    "             '8F43288AD272F3103B6FB1428485EA3014C0BCFE')   # Microsoft Root Certificate Authority 2011"
)
STEP_1 = "Write-Step 'Enabling audit policy subcategories'"


def scripts():
    out = dict(helper_renders.windows_scripts())
    out.update(helper_renders.laptop_scripts())
    return out


class BinaryCheckTest(unittest.TestCase):
    def test_every_script_uses_the_reviewed_check(self):
        for key, script in scripts().items():
            with self.subTest(script=key):
                self.assertEqual(helper_renders.function_text(script, "Test-SysmonBinary"),
                                 TEST_SYSMON_BINARY)
                self.assertIn(MS_ROOTS, script)


class DownloadTest(unittest.TestCase):
    def setUp(self):
        script = helper_renders.windows_scripts()["windows/wef/standard/http/open"]
        self.install = helper_renders.function_text(script, "Install-SysmonBinary")
        self.script = script

    def test_download_is_staged_in_the_protected_folder_and_removed(self):
        self.assertIn("$stage = New-EhStagingDir", self.install)
        self.assertIn("Remove-EhStagingDir $stage", self.install)
        self.assertLess(self.install.index("} finally {\n        Remove-EhStagingDir $stage"),
                        len(self.install))
        staging = helper_renders.function_text(self.script, "New-EhStagingDir")
        self.assertIn("Join-Path (Join-Path $EhDir 'staging') ([guid]::NewGuid().ToString('N'))", staging)

    def test_only_sysmon64_exe_is_extracted_and_it_is_checked_twice(self):
        self.assertIn("$archive = [System.IO.Compression.ZipFile]::OpenRead($zip)", self.install)
        self.assertIn("[string]::Equals($candidate.FullName, 'Sysmon64.exe', "
                      "[System.StringComparison]::OrdinalIgnoreCase)", self.install)
        self.assertIn("[System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $staged, $true)",
                      self.install)
        check = self.install.index("$problem = Test-SysmonBinary $staged")
        copy = self.install.index("[System.IO.File]::Copy($staged, $Destination, $true)")
        self.assertLess(check, copy)
        self.assertIn("return (Test-SysmonBinary $Destination)", self.install)

    def test_nothing_is_staged_in_temp_or_extracted_wholesale(self):
        for key, script in scripts().items():
            with self.subTest(script=key):
                self.assertNotIn("Expand-Archive", script)
                self.assertNotIn("Join-Path $env:TEMP 'Sysmon.zip'", script)

    def test_staging_leftovers_are_removed_before_step_1(self):
        cleanup = self.script.index("Remove-EhStagingDir (Join-Path $EhDir 'staging')")
        self.assertLess(self.script.index("if (-not (Initialize-EhDirectory $EhDir)) {"), cleanup)
        self.assertLess(cleanup, self.script.index(STEP_1))


class InstallStepTest(unittest.TestCase):
    def setUp(self):
        script = helper_renders.windows_scripts()["windows/powershell/standard/http/open"]
        self.step = script[script.index("# ---- Step 4: Sysmon"):script.index("# ---- Step 5:")]
        self.script = script

    def test_arm64_is_refused_clearly(self):
        self.assertIn("if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') {", self.step)
        self.assertIn("installs only the x64 Sysmon64.exe", self.step)

    def test_the_installed_copy_is_checked_every_run_and_replaced_once(self):
        check = self.step.index("try { $sysmonProblem = Test-SysmonBinary $sysmonExe }")
        delete = self.step.index("try { [System.IO.File]::Delete($sysmonExe) } catch { }")
        download = self.step.index("if ($sysmonProblem) { $sysmonProblem = Install-SysmonBinary $sysmonExe }")
        self.assertLess(check, delete)
        self.assertLess(delete, download)
        self.assertEqual(self.step.count("Install-SysmonBinary"), 1)
        self.assertIn("Add-Failure 'sysmon-binary' ($sysmonProblem + ' - Sysmon was not installed or updated')",
                      self.step)
        self.assertIn("if ($sysmonReady) {", self.step)
        self.assertNotIn("WARNING: Sysmon64.exe Authenticode status", self.step)

    def test_config_is_applied_with_the_service_image_after_the_same_check(self):
        image = self.step.index("$serviceImage = Get-SysmonServiceImage")
        check = self.step.index("try { $imageProblem = Test-SysmonBinary $serviceImage }")
        apply = self.step.index("& $serviceImage -c $ConfigPath | Out-Null")
        self.assertLess(image, check)
        self.assertLess(check, apply)
        lookup = helper_renders.function_text(self.script, "Get-SysmonServiceImage")
        self.assertIn("Get-CimInstance -ClassName Win32_Service -Filter \"Name='Sysmon64'\"", lookup)


class ConfigPinTest(unittest.TestCase):
    """The expected config hash is embedded when the script is generated.

    Fetching it at run time from the collector that also serves the config
    caught corruption, not a config replaced on the way.
    """

    def test_scripts_embed_the_hash_and_fetch_none(self):
        for key, script in scripts().items():
            with self.subTest(script=key):
                self.assertIn("$SysmonConfigSha256 = '" + helper_renders.SYSMON_SHA256 + "'", script)
                self.assertNotIn("hash=1", script)
                self.assertNotIn("ConfigMetaUrl", script)
                self.assertIn("$expectedSha256 = $SysmonConfigSha256", script)

    def test_a_mismatch_says_to_generate_a_new_script(self):
        script = helper_renders.windows_scripts()["windows/powershell/standard/http/open"]
        self.assertIn("Generate a new script from the collector: its config changed after this "
                      "script was made, or the download was altered", script)

    def test_an_unusable_hash_refuses_the_config_step(self):
        for value in ("", "xyz", "0" * 63, "g" * 64):
            with self.subTest(value=value):
                script = generate_windows_script(collector_ip="192.0.2.10", sysmon_sha256=value)
                self.assertIn("$SysmonConfigSha256 = ''", script)
                self.assertIn("this script carries no expected hash for the Sysmon config", script)
        upper = generate_laptop_script(collector_ip="192.0.2.10", sysmon_sha256="AB" * 32)
        self.assertIn("$SysmonConfigSha256 = '" + "ab" * 32 + "'", upper)


class ConfigPinRouteTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self._saved = {name: getattr(settings, name) for name in ("auth_mode", "public_url", "ingest_token")}
        self._old_db_path = database.DB_PATH
        database.DB_PATH = str(Path(self.tmp.name) / "events.db")
        asyncio.run(init_db())
        settings.auth_mode = "none"
        settings.public_url = "http://192.0.2.10:8000"
        settings.ingest_token = ""
        self.client = TestClient(app)

    def tearDown(self):
        self.client.close()
        for name, value in self._saved.items():
            setattr(settings, name, value)
        database.DB_PATH = self._old_db_path
        self.tmp.cleanup()

    def test_routes_embed_the_hash_of_the_vendored_config(self):
        for profile in ("standard", "hardened"):
            expected = self.client.get("/api/v1/config/sysmon-config",
                                       params={"profile": profile, "hash": 1}).json()["sha256"]
            for path in ("/api/v1/helper/windows", "/api/v1/config/laptop-script"):
                with self.subTest(profile=profile, path=path):
                    script = self.client.get(path, params={"profile": profile}).json()["script"]
                    self.assertIn("$SysmonConfigSha256 = '" + expected + "'", script)


if __name__ == "__main__":
    unittest.main()
