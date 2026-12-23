"""Contract tests for the generated native-WEF setup block.

These tests pin the two live regressions found on 2026-12-10:

* the SubscriptionManager policy value must carry the ``Server=`` prefix and a
  resolved ``IssuerCA=`` fingerprint, and must be validated before and after
  the registry write;
* the imported client certificate's private key must be found in either key
  store, granted to NETWORK SERVICE, and the grant read back.

They also pin how the PFX password is handled: read only from the file next
to the PFX and turned into a SecureString with .NET calls, because command
lines and cmdlet parameters are logged.
"""
from __future__ import annotations

import re
import unittest

from app.windows_helper import build_forwarding_section, generate_windows_script

HOST = "192.0.2.10"
CA_HEX = "A1B2C3D4E5F60718293A4B5C6D7E8F9012345678"
CA_COLON = ":".join(CA_HEX[i : i + 2] for i in range(0, 40, 2))
VALUE_RE = r"^Server=https?://[^,]+,\s*Refresh=\d+(,\s*IssuerCA=[0-9A-Fa-f]{40})?$"


def _wef(ca_sha1: str = CA_HEX) -> str:
    return build_forwarding_section(
        "wef",
        collector_base=f"http://{HOST}:8000",
        host=HOST,
        port="8000",
        token_required=False,
        ca_sha1=ca_sha1,
    )


class SubscriptionManagerValueTest(unittest.TestCase):
    def test_wef_constructs_one_canonical_prefixed_value(self):
        script = _wef()
        self.assertIn("$wefUrl = 'Server=https://' + $WefHost", script)
        self.assertIn(":5986/wsman/SubscriptionManager/WEC,Refresh=60", script)
        # No assignment may build a bare URL (the live Event 107 regression).
        self.assertIsNone(re.search(r"\$wefUrl\s*=\s*'https?://", script))
        # The value carries a single Server= prefix.
        self.assertEqual(script.count("'Server=https://'"), 1)

    def test_wef_validates_before_writing_and_does_not_write_on_failure(self):
        script = _wef()
        self.assertIn(VALUE_RE, script, "pre-write validation regex is missing")
        self.assertIn("SubscriptionManager value failed validation", script)
        # Set-RegValue must only run inside the valid-value branch.
        self.assertIsNotNone(re.search(
            r"if \(\$wefValueOk\) \{\s*\n\s*Set-RegValue -Path \$wefRegPath", script))

    def test_wef_read_back_asserts_prefix_host_and_issuer(self):
        script = _wef()
        self.assertIn("StartsWith('Server='", script)
        self.assertIn("IssuerCA=[0-9A-F]{40}", script)
        self.assertIn("$WefHost", script)
        self.assertIn("SubscriptionManager read-back mismatch", script)

    def test_wef_requires_issuer_ca_and_uses_the_dedicated_message(self):
        script = _wef(ca_sha1="")
        message = (
            "This script carries no collector CA SHA-1, so the client certificate "
            "cannot be selected; enable TLS on the collector and generate a new script."
        )
        self.assertIn(message, script)
        # IssuerCA is the pinned client CA SHA-1, not a value fetched at run time.
        self.assertIn("$WefIssuerCa = $WefClientCaSha1", script)
        self.assertIn("$WefClientCaSha1 = ''", script)
        self.assertNotIn("/api/v1/config/ca-info", script)

    def test_python_fallback_is_uppercase_hex_without_colons(self):
        self.assertIn(f"'{CA_HEX}'", _wef(CA_HEX.lower()))
        self.assertIn(f"'{CA_HEX}'", _wef(CA_COLON.lower()))
        self.assertNotIn("'" + CA_HEX + "'", _wef("not-a-fingerprint"))


class ClientCertificateKeyTest(unittest.TestCase):
    def test_wef_probes_both_private_key_locations_and_verifies_grant(self):
        script = _wef()
        self.assertIn(r"Microsoft\Crypto\RSA\MachineKeys", script)
        self.assertIn(r"Microsoft\Crypto\Keys", script)
        # By SID: account names are localized.
        self.assertIn("$WefKeyPath /grant '*S-1-5-20:R'", script)
        self.assertNotIn("'NETWORK SERVICE:R'", script)
        # The grant must be read back, not assumed from icacls' exit code, and
        # by SID as well.
        self.assertIn("$WefKeyAcl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier])",
                      script)
        self.assertIn("$r.IdentityReference.Value -eq 'S-1-5-20'", script)
        self.assertIn("read access is missing after icacls", script)

    def test_wef_grants_event_log_readers_before_wecutil_qc(self):
        script = _wef()
        add = script.index("& (Join-Path $SystemDir 'net.exe') localgroup $group $networkService /add")
        qc = script.index("& (Join-Path $SystemDir 'wecutil.exe') qc /q")
        self.assertLess(add, qc, "Event Log Readers grant must run before wecutil qc")
        # Read the group back explicitly; a silent membership failure leaves the
        # Security channel unreadable while the rest of WEF looks healthy.
        self.assertIn("missing from Event Log Readers (", script)
        self.assertIn("('add NETWORK SERVICE (' + $networkService", script)
        # The output must be joined before -notmatch: against an array PowerShell
        # returns the non-matching members, making the membership test always true.
        self.assertIn("-join", script)

    def test_non_wef_forwarders_are_untouched(self):
        for forwarder in ("powershell", "winlogbeat", "nxlog", "fluentbit"):
            script = build_forwarding_section(
                forwarder,
                collector_base=f"http://{HOST}:8000",
                host=HOST,
                port="8000",
                token_required=False,
                ca_sha1=CA_HEX,
            )
            self.assertNotIn("SubscriptionManager", script)
            self.assertNotIn("Server=", script)


class LocalizedNamesTest(unittest.TestCase):
    def test_group_and_account_names_are_translated_from_sids(self):
        script = _wef()
        self.assertIn("(New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-32-573')"
                      ".Translate([System.Security.Principal.NTAccount]).Value.Split('\\')[-1]", script)
        self.assertIn("(New-Object System.Security.Principal.SecurityIdentifier 'S-1-5-20')"
                      ".Translate([System.Security.Principal.NTAccount]).Value.Split('\\')[-1]", script)
        self.assertIn("if ($members -notmatch [regex]::Escape($networkService)) {", script)
        # English hosts keep running the commands they ran before.
        self.assertIn("$group = 'Event Log Readers'", script)
        self.assertIn("$networkService = 'NETWORK SERVICE'", script)


class OurSubscriptionManagerEntryTest(unittest.TestCase):
    """Another collector's SubscriptionManager entry is never overwritten."""

    def test_our_entry_is_updated_in_place_or_the_next_free_number_used(self):
        script = _wef()
        for needle in (
            "if ($valueText -match '^\\s*Server=https?://([^:/,]+)') {",
            "if ($Matches[1] -eq $WefHost) { $wefName = $valueName }",
            "while ($wefTaken -contains $wefIndex) { $wefIndex++ }",
            "Set-RegValue -Path $wefRegPath -Name $wefName -Value $wefUrl",
            "(Get-ItemProperty -Path $wefRegPath -Name $wefName -ErrorAction Stop).$wefName",
        ):
            with self.subTest(needle=needle):
                self.assertIn(needle, script)
        self.assertNotIn("-Name '1'", script)
        self.assertLess(script.index("$wefName = ''"), script.index("Set-RegValue -Path $wefRegPath"))


class RemotingSessionTest(unittest.TestCase):
    def test_winrm_is_not_restarted_from_inside_a_remoting_session(self):
        script = _wef()
        guard = script.index("if ($null -ne $PSSenderInfo) {")
        restart = script.index("Restart-Service -Name 'WinRM' -Force -ErrorAction Stop")
        self.assertLess(guard, restart)
        # Skipping it is a failed step, with the command to run.
        message = script[guard:restart]
        self.assertIn("Add-Failure 'forwarder-wef'", message)
        self.assertIn("run on this host: Restart-Service WinRM -Force", message)


class PfxPasswordTest(unittest.TestCase):
    def setUp(self):
        self.block = _wef()
        self.script = generate_windows_script(collector_ip=HOST, forwarder="wef", ca_sha1=CA_HEX)

    def test_there_is_no_password_parameter(self):
        self.assertNotIn("WefClientPfxPassword", self.script)
        self.assertIn(
            "    [string]$WefClientPfx = '',\n"
            "    [switch]$IncludeAllowedConnections = $false\n)",
            self.script,
        )

    def test_the_password_becomes_a_securestring_through_dotnet_calls(self):
        self.assertNotIn("ConvertTo-SecureString", self.script)
        self.assertIn("$pw = New-Object System.Security.SecureString", self.block)
        self.assertIn(
            "foreach ($ch in [System.IO.File]::ReadAllText($PfxPasswordFile).Trim().ToCharArray()) "
            "{ $pw.AppendChar($ch) }", self.block)
        self.assertIn("$pw.MakeReadOnly()", self.block)
        self.assertLess(self.block.index("$pw.MakeReadOnly()"),
                        self.block.index("Import-PfxCertificate"))

    def test_import_failures_are_caught(self):
        self.assertIn("-Password $pw -ErrorAction Stop", self.block)


class InstalledCertificateTest(unittest.TestCase):
    """Re-runs work without the .pfx, which is deleted once imported."""

    def setUp(self):
        self.block = _wef()

    def test_the_ca_is_trusted_before_the_certificate_step(self):
        self.assertLess(self.block.index("$WefCaSha1 = '"), self.block.index("$WefScriptDir = $PSScriptRoot"))
        self.assertLess(self.block.index("Test-CollectorCa $WefCaPath"), self.block.index("Import-PfxCertificate"))

    def test_an_installed_certificate_that_chains_to_the_pinned_ca_is_used(self):
        for needle in (
            "$_.HasPrivateKey -and $_.NotAfter -gt $now.AddDays(14) -and",
            "($_.EnhancedKeyUsageList | Where-Object { $_.ObjectId -eq '1.3.6.1.5.5.7.3.2' })",
            "$c.ChainPolicy.RevocationMode = 'NoCheck'",
            "$c.ChainElements[$c.ChainElements.Count - 1].Certificate.Thumbprint -eq $WefClientCaSha1",
            "} | Sort-Object NotAfter -Descending | Select-Object -First 1",
            "OK: using the installed WEF client certificate",
        ):
            with self.subTest(needle=needle):
                self.assertIn(needle, self.block)
        # The installed certificate is only looked for when there is no .pfx.
        self.assertLess(self.block.index("if (Test-Path -Path $PfxPath) {"),
                        self.block.index("$WefExisting = Get-ChildItem Cert:\\LocalMachine\\My"))
        self.assertIn("no installed certificate for this machine that chains to the collector CA",
                      self.block)

    def test_pfx_and_password_are_deleted_only_after_import_and_verification(self):
        verified = self.block.index("$WefCertVerified = $true")
        guard = self.block.index("if ($WefImported -and $WefCertVerified) {")
        delete = self.block.index("[System.IO.File]::Delete($WefSecretFile)")
        self.assertLess(verified, guard)
        self.assertLess(guard, delete)
        self.assertIn("foreach ($WefSecretFile in @($PfxPath, $PfxPasswordFile)) {", self.block)
        self.assertIn("could not be deleted; delete it by hand", self.block)
        self.assertIn("copies may remain where it was downloaded", self.block)

    def test_expiry_within_30_days_is_warned_about(self):
        self.assertIn("if ($WefInstalled.NotAfter -lt (Get-Date).AddDays(30)) {", self.block)
        self.assertIn("issue a new one in Windows Helper -> Windows agentless (native WEF)", self.block)


if __name__ == "__main__":
    unittest.main()
