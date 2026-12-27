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


class OfacActionsTests(unittest.TestCase):
    source = {'id': 'ofac-recent-actions', 'name': 'OFAC Recent Actions', 'org': 'OFAC', 'method': 'json_ofac_actions',
              'url': 'https://ofac.treasury.gov/recent-actions/index.json'}

    def test_actions_become_dated_sanctions_news(self):
        def item(title, date, url):
            return {'title': title, 'date': date, 'url': url, 'category_label': 'Sanctions List Updates'}
        rows = gc.parse_ofac_actions(json.dumps([
            item('Older action', '2026-12-01', '/recent-actions/20261201/'),
            item('Cyber-related Designations', '2026-12-15', '/recent-actions/20261215/'),
            item('Repeated link', '2026-12-15', '/recent-actions/20261215/'),
            item('Other site', '2026-12-16', 'https://example.test/x'),
            item('Undated', '', '/recent-actions/undated/'),
        ]).encode(), self.source)
        self.assertEqual([r['headline'] for r in rows], ['Cyber-related Designations', 'Older action'])
        self.assertEqual(rows[0]['url'], 'https://ofac.treasury.gov/recent-actions/20261215/')
        self.assertEqual((rows[0]['published_date'], rows[0]['primary_category']), ('2026-12-15', 'Sanctions'))
        self.assertTrue(rows[0]['cyber_relevance'] and rows[0]['aml_cft_relevance'])

    def test_categories_follow_shared_rules_then_ofac_type(self):
        def category(title, kind, label):
            return gc.parse_ofac_actions(json.dumps([{'title': title, 'date': '2026-12-01', 'url': '/recent-actions/x/',
                                                      'category': kind, 'category_label': label}]).encode(), self.source)[0]
        self.assertEqual(category('Notice', 'regulations-and-guidance', 'Regulations and Guidance')['primary_category'], 'Regulatory Developments')
        licence = category('Issuance of Iran-related General License', 'general-licenses', 'General Licenses')
        self.assertEqual(licence['primary_category'], 'Regulatory Developments')
        self.assertEqual(licence['secondary_tags'], ['Sanctions', 'AML/CFT'])
        self.assertEqual(category('Settlement Agreement', 'enforcement-actions', 'Enforcement Actions')['primary_category'], 'Sanctions')

    def test_rejects_invalid_index(self):
        for bad in (b'<html>', b'{}', b'[]'):
            with self.assertRaises(gc.FetchError):
                gc.parse_ofac_actions(bad, self.source)


if __name__ == '__main__':
    unittest.main()
