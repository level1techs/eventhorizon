"""The scheduled PowerShell forwarder keeps one cursor per channel.

forward-events.ps1 kept a single cursor, the newest TimeCreated it had
sent, and read every channel with Get-WinEvent's StartTime set to it.
StartTime is inclusive, so the newest event was read and sent again on every
run, even on a quiet machine, and the collector stored every copy. One time
for all channels also skipped the events of a slower channel that were older
than another channel's newest. And Get-WinEvent reads a StartTime back as
local clock text, so the cursor, a UTC time, moved by the UTC offset. Now
each channel resumes from the TimeCreated and RecordId of the newest event
sent from it, the query names that time in UTC, and a record at or before
both was sent already.

Neither PowerShell nor a Windows host is available to the test suite, so
these checks read the generated text.
"""
import re
import unittest

from tests import helper_renders


def forwarder():
    return helper_renders.forwarder_scripts()[
        "windows/powershell/standard/http/token/forward-events.ps1"]


def channel_loop(text):
    return text[text.index("foreach ($channel in $channels) {"):text.index("if ($records.Count -eq 0) {")]


class PerChannelCursorTest(unittest.TestCase):
    def test_every_channel_is_read_from_its_own_cursor(self):
        for key, text in helper_renders.forwarder_scripts().items():
            with self.subTest(render=key):
                loop = channel_loop(text)
                self.assertIn("$last = $cursor[$channel]", loop)
                self.assertIn(
                    "$startUtc = $last.time.ToString(\"yyyy-MM-dd'T'HH:mm:ss.fff'Z'\", "
                    "[System.Globalization.CultureInfo]::InvariantCulture)", loop)
                self.assertIn(
                    "Get-WinEvent -LogName $channel -FilterXPath "
                    "(\"*[System[TimeCreated[@SystemTime>='\" + $startUtc + \"']]]\") "
                    "-MaxEvents 500 -ErrorAction SilentlyContinue", loop)
                # No single time shared by every channel any more.
                self.assertNotIn("$since", text)
                self.assertNotIn("$latest", text)

    def test_the_start_time_is_never_handed_over_as_a_date(self):
        # Get-WinEvent turns a StartTime into local clock text, to the second,
        # and reads it back as local time, so a UTC time moved by the UTC
        # offset: east of UTC every run read hours again, west of UTC it
        # started hours late and lost the events in between.
        for key, text in helper_renders.forwarder_scripts().items():
            code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
            with self.subTest(render=key):
                self.assertNotIn("StartTime", code)
                self.assertNotIn("FilterHashtable", code)

    def test_a_record_sent_already_is_skipped(self):
        loop = channel_loop(forwarder())
        skip = loop.index(
            "if ($created -le $last.time -and $record.RecordId -le $last.record_id) { continue }")
        self.assertLess(skip, loop.index("$records.Add($record)"))
        # Both must hold: a cleared log restarts its RecordIds, but its new
        # events are newer than the cursor's time, so none is skipped.
        self.assertNotIn("-or $record.RecordId -le", loop)

    def test_the_cursor_moves_to_the_newest_time_and_record_id_read(self):
        loop = channel_loop(forwarder())
        for needle in (
            "$newestTime = $last.time",
            "if ($created -gt $newestTime) { $newestTime = $created }",
            "if ($null -eq $newestRecord -or $record.RecordId -gt $newestRecord) "
            "{ $newestRecord = $record.RecordId }",
            "if ($null -ne $newestRecord) { $cursor[$channel] = @{ time = $newestTime; "
            "record_id = $newestRecord } }",
        ):
            with self.subTest(needle=needle):
                self.assertIn(needle, loop)

    def test_the_skip_runs_no_command_per_event(self):
        loop = channel_loop(forwarder())
        per_event = loop[loop.index("foreach ($record in $read) {"):loop.index("$records.Add($record)")]
        self.assertIsNone(re.search(r"\b[A-Z][a-z]+-[A-Z][A-Za-z]+\b", per_event))

    def test_the_cursor_is_saved_as_ascii_json_once_the_batch_was_accepted(self):
        text = forwarder()
        self.assertIn("$CursorFile = Join-Path $StateDir 'forward-cursor.json'", text)
        send = text.index("if (-not (Send-EhEvents $batch)) {")
        write = text.index(
            "[System.IO.File]::WriteAllText($CursorFile, (ConvertTo-Json -InputObject $cursorState "
            "-Depth 4), [System.Text.Encoding]::ASCII)")
        self.assertLess(send, write)
        self.assertIn("exit 1", text[send:write])
        self.assertIn("$cursorState.channels[$channel] = [ordered]@{ time_utc = "
                      "$cursor[$channel].time.ToString('o'); record_id = $cursor[$channel].record_id }",
                      text)

    def test_a_channel_without_a_cursor_starts_ten_minutes_back(self):
        text = forwarder()
        self.assertIn("$defaultStart = (Get-Date).ToUniversalTime().AddMinutes(-10)", text)
        self.assertIn("$last = @{ time = $defaultStart; record_id = 0 }", channel_loop(text))

    def test_the_single_time_of_an_earlier_version_starts_every_channel(self):
        text = forwarder()
        self.assertIn("$LegacyCursorFile = Join-Path $StateDir 'last-forward.txt'", text)
        current = text.index("if ([System.IO.File]::Exists($CursorFile)) {")
        legacy = text.index("} elseif ([System.IO.File]::Exists($LegacyCursorFile)) {")
        self.assertLess(current, legacy)
        self.assertIn("try { $defaultStart = [datetime]::Parse($raw).ToUniversalTime() } catch { }",
                      text[legacy:legacy + 300])
        # Removed once the new cursor is written, so it is never read again.
        self.assertLess(text.index("[System.IO.File]::WriteAllText($CursorFile, "),
                        text.index("[System.IO.File]::Delete($LegacyCursorFile)"))

    def test_the_cursor_is_read_with_windows_powershell_5_1(self):
        text = forwarder()
        self.assertIn(
            "$saved = ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText($CursorFile))", text)
        self.assertIn("foreach ($entry in $saved.channels.PSObject.Properties) {", text)
        self.assertIn("[System.Globalization.DateTimeStyles]::RoundtripKind", text)
        self.assertNotIn("-AsHashtable", text)


if __name__ == "__main__":
    unittest.main()
