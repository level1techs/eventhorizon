"""One send function posts events for the scheduled forwarder and the laptop script.

The forwarder posted with Invoke-RestMethod and a string body, which Windows
PowerShell 5.1 encodes as ISO-8859-1 (so any other character arrived as "?"),
passed the token to a cmdlet in a header hashtable, and sent one request of
any size, which the collector refuses above 8 MiB. The laptop script had its
own copy with the same encoding problem.
"""
import re
import unittest

from app.windows_helper import get_forwarder_step, get_instructions
from tests import helper_renders

SEND_FUNCTIONS = ("ConvertTo-EhBody", "Limit-EhEvent", "Send-EhBody", "Send-EhRange", "Send-EhEvents")


def forwarder(state="token"):
    return helper_renders.forwarder_scripts()[
        f"windows/powershell/standard/http/{state}/forward-events.ps1"]


def laptop():
    return helper_renders.laptop_scripts()["laptop/standard/http/token"]


class SharedSendFunctionTest(unittest.TestCase):
    def test_forwarder_and_laptop_share_one_copy(self):
        for name in SEND_FUNCTIONS:
            with self.subTest(function=name):
                source = helper_renders.function_text(forwarder(), name)
                self.assertIsNotNone(source)
                self.assertEqual(source, helper_renders.function_text(laptop(), name))

    def test_body_is_utf8_with_a_charset(self):
        body = helper_renders.function_text(forwarder(), "ConvertTo-EhBody")
        self.assertIn("$json = ConvertTo-Json -InputObject $Batch -Depth 6 -Compress", body)
        # The comma keeps PowerShell from writing every byte to the pipeline.
        self.assertIn("return ,([System.Text.Encoding]::UTF8.GetBytes($json))", body)
        post = helper_renders.function_text(forwarder(), "Send-EhBody")
        self.assertIn("$req = [System.Net.WebRequest]::Create($IngestUrl)", post)
        self.assertIn("$req.ContentType = 'application/json; charset=utf-8'", post)
        self.assertIn("$req.ContentLength = $Body.Length", post)

    def test_token_header_is_added_by_a_dotnet_call(self):
        post = helper_renders.function_text(forwarder(), "Send-EhBody")
        self.assertIn(
            "if ($script:EhToken) { $req.Headers.Add('Authorization', 'Bearer ' + $script:EhToken) }",
            post)

    def test_requests_stay_under_4_mib_and_413_splits_the_batch(self):
        self.assertIn("$script:EhMaxBatchBytes = 4194304", forwarder())
        send_range = helper_renders.function_text(forwarder(), "Send-EhRange")
        for needle in (
            "if ($body.Length -le $script:EhMaxBatchBytes) {",
            "if ($code -ne 413) { return $false }",
            "$half = [int][Math]::Floor($Count / 2)",
            "if (-not (Send-EhRange $Events $Start $half)) { return $false }",
            "if ($item.ContainsKey('truncated')) {",
            "Limit-EhEvent $item",
        ):
            with self.subTest(needle=needle):
                self.assertIn(needle, send_range)

    def test_a_single_oversized_event_is_shortened_and_marked(self):
        limit = helper_renders.function_text(forwarder(), "Limit-EhEvent")
        self.assertIn("$Item['truncated'] = $true", limit)
        self.assertIn("$Item['original_message_length'] = $text.Length", limit)
        self.assertIn("$text.Substring(0, 65536) + ' [truncated by the forwarder]'", limit)
        self.assertIn("$Item['raw_json'] = ''", limit)

    def test_only_what_may_succeed_later_is_retried(self):
        post = helper_renders.function_text(forwarder(), "Send-EhBody")
        self.assertIn("foreach ($delay in @(0, 2, 4, 8)) {", post)
        self.assertIn("if ($code -ne 0 -and $code -ne 429 -and $code -lt 500) { return $code }", post)

    def test_no_cmdlet_posts_events_or_carries_the_token(self):
        for name, text in (("forwarder", forwarder()), ("laptop", laptop())):
            with self.subTest(script=name):
                self.assertNotIn("AuthHeaders", text)
                self.assertNotIn("Send-Batch", text)
                self.assertNotIn("-Method Post", text)


class ForwarderEventsTest(unittest.TestCase):
    def test_events_carry_record_id_and_the_numeric_level(self):
        text = forwarder()
        for needle in (
            "$item = [System.Collections.Generic.Dictionary[string,object]]::new([System.StringComparer]::Ordinal)",
            "$item['record_id'] = $record.RecordId",
            "$item['level'] = $levelName",
            "$item['Level'] = $numericLevel",
        ):
            with self.subTest(needle=needle):
                self.assertIn(needle, text)

    def test_no_script_block_or_command_runs_per_event(self):
        text = forwarder()
        for cmdlet in ("ForEach-Object", "Where-Object", "Sort-Object", "Select-Object"):
            self.assertNotIn(cmdlet, text)
        loop = text[text.index("foreach ($record in $records) {"):text.index("$batch.Add($item)")]
        self.assertIsNone(re.search(r"\b[A-Z][a-z]+-[A-Z][A-Za-z]+\b", loop))
        # JSON once per request (ConvertTo-EhBody), and once per run for the
        # status and for the cursor.
        self.assertEqual(text.count("ConvertTo-Json"), 3)

    def test_cursor_moves_only_after_every_event_was_accepted(self):
        text = forwarder()
        send = text.index("if (-not (Send-EhEvents $batch)) {")
        cursor = text.index("[System.IO.File]::WriteAllText($CursorFile, ")
        self.assertLess(send, cursor)
        self.assertIn("exit 1", text[send:cursor])

    def test_the_lossy_cap_is_stated(self):
        text = forwarder()
        self.assertIn("-MaxEvents 500", text)
        self.assertIn("this\n# forwarder is not lossless. Native WEF is the evidence-grade path.", text)


class ForwardStatusTest(unittest.TestCase):
    """The scheduled task has no output: each run leaves forward-status.json."""

    def test_every_exit_records_the_outcome(self):
        lines = [line.strip() for line in forwarder().splitlines() if line.strip()]
        exits = [i for i, line in enumerate(lines) if re.fullmatch(r"exit \d", line)]
        self.assertEqual(len(exits), 4)
        for index in exits:
            with self.subTest(exit=lines[index]):
                self.assertTrue(lines[index - 1].startswith("Save-ForwardStatus "), lines[index - 1])

    def test_status_names_capped_channels_and_errors(self):
        text = forwarder()
        self.assertIn("$StatusFile = Join-Path $StateDir 'forward-status.json'", text)
        self.assertIn("$script:ChannelStatus[$channel] = [ordered]@{ read = $read.Count; "
                      "capped = ($read.Count -ge 500) }", text)
        self.assertIn("Save-ForwardStatus 'error' 0 $script:EhSendError", text)

    def test_the_setup_shows_the_first_runs_status(self):
        script = helper_renders.windows_scripts()["windows/powershell/standard/http/token"]
        self.assertIn("$statusPath = Join-Path $ForwardDir 'forward-status.json'", script)
        self.assertIn("ended with result ' + $smokeResult + ' (0x' + $smokeResult.ToString('X') + ')' "
                      "+ $smokeStatus)", script)


class DeliveryPromiseTest(unittest.TestCase):
    """The UI text for the PowerShell forwarder matches what it does."""

    def test_no_promise_of_lossless_or_once_only_delivery(self):
        step = get_forwarder_step("powershell", "http://192.0.2.10:8000", "192.0.2.10", "8000")
        text = step["note"] + "\n" + "\n".join(get_instructions("powershell"))
        for promise in ("not sent twice", "sent once", "survive restarts"):
            self.assertNotIn(promise, text)
        self.assertIn("not lossless", text)
        self.assertIn("evidence-grade", text)
        self.assertIn("may be stored twice", text)


class LaptopEventsTest(unittest.TestCase):
    def test_events_carry_record_id_and_the_numeric_level(self):
        converter = helper_renders.function_text(laptop(), "Convert-ToEventObject")
        self.assertIn("$item['record_id'] = $recordId", converter)
        self.assertIn("$item['Level'] = $numericLevel", converter)
        self.assertIn("$item['level'] = (Convert-Level $Record)", converter)
        self.assertIn("return $item", converter)

    def test_batches_go_through_the_shared_function(self):
        text = laptop()
        self.assertIn("$batch = $converted.GetRange($offset, [Math]::Min($BatchSize, "
                      "$converted.Count - $offset))", text)
        self.assertIn("if (Send-EhEvents $batch) {", text)
        self.assertIn("may be stored twice", text)


if __name__ == "__main__":
    unittest.main()
