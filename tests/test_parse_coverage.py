import io
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from core.parser import PickleParser
import run_final_evaluation as ev

# 段 1：PROTO 4 / NONE / STOP（STOP 位于偏移 3）
FIRST = b'\x80\x04N.'
# 段 2：PROTO 4 / SHORT_BINUNICODE 'hello' / MEMOIZE / STOP
SECOND = b'\x80\x04\x8c\x05hello\x94.'


class ParseCoverageTest(unittest.TestCase):
    def test_parser_stops_at_first_stop_and_records_trailing(self):
        parser = PickleParser(io.BytesIO(FIRST + SECOND))
        self.assertTrue(parser.parse())
        self.assertEqual([o['name'] for o in parser.ops], ['PROTO', 'NONE', 'STOP'])
        self.assertEqual(parser.stop_offset, 3)
        self.assertEqual(parser.trailing_len, len(SECOND))

    def test_single_segment_has_no_trailing(self):
        parser = PickleParser(io.BytesIO(FIRST))
        self.assertTrue(parser.parse())
        self.assertEqual(parser.trailing_len, 0)

    def test_scan_marks_unanalysed_trailing_segment(self):
        _, meta = ev.scan_bytes_with_ours(FIRST + SECOND, 'synthetic', ev.empty_meta())
        self.assertEqual(meta['analysis_status'], 'incomplete')
        self.assertIn('TRAILING_DATA_UNANALYZED', meta['reason_codes'])
        self.assertEqual(meta['op_count'], 3)
        self.assertEqual(meta['trailing_bytes'], len(SECOND))

    def test_single_segment_scan_is_complete(self):
        _, meta = ev.scan_bytes_with_ours(FIRST, 'synthetic', ev.empty_meta())
        self.assertEqual(meta['analysis_status'], 'complete')
        self.assertNotIn('TRAILING_DATA_UNANALYZED', meta['reason_codes'])


if __name__ == '__main__':
    unittest.main()
