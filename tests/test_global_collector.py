import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import global_collector as gc

NONE = ',-0- '
ROW1 = '36,"AEROCARIBBEAN AIRLINES",-0- ,"CUBA] [CUBA-EO14404"' + NONE * 7 + ',"a.k.a. \'X\'."\r\n'
ROW2 = '99,"DOE, John","individual","SDGT","Director"' + NONE * 7 + '\r\n'
SOURCE = {'id': 'ofac-sdn', 'name': 'OFAC', 'org': 'OFAC', 'method': 'csv_ofac', 'url': 'https://example.test/sdn.csv'}


def blob(*rows, end='\x1a'):
    return (''.join(rows) + end).encode()


class OfacTests(unittest.TestCase):
    def test_parses_rows_and_null_markers(self):
        entity, person = gc.parse_ofac_csv(blob(ROW1, ROW2))
        self.assertEqual((entity['entity_type'], entity['program'], entity['title']), ('Entity', 'CUBA; CUBA-EO14404', ''))
        self.assertEqual((person['name'], person['entity_type'], person['title']), ('DOE, John', 'Individual', 'Director'))

    def test_rejects_incomplete_or_invalid_files(self):
        for bad in (blob(ROW1, end=''), blob(), b'<html>error</html>\x1a'):
            with self.assertRaises(gc.FetchError):
                gc.parse_ofac_csv(bad)

    def test_refresh_replaces_list_and_retains_it_on_failure(self):
        with tempfile.TemporaryDirectory() as folder, patch.object(gc, 'OUT', Path(folder)), patch.object(gc, 'SOURCES', [SOURCE]):
            def run(content):
                with patch.object(gc, 'fetch_bytes', return_value=(content, '', '', {})):
                    gc.refresh()
                return [r['ref_number'] for r in json.loads((Path(folder) / 'ofac.json').read_text(encoding='utf-8'))]
            self.assertEqual(run(blob(ROW1, ROW2)), ['36', '99'])
            self.assertEqual(run(blob(ROW2)), ['99'])
            self.assertEqual(run(b'broken'), ['99'])
            self.assertFalse((Path(folder) / 'sanctions.json').exists())


if __name__ == '__main__':
    unittest.main()
