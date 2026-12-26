import unittest, json
from intel import canonical, record, merge, seed_records, sources
from collector import date_of, parse_html, feed_items, parse_kev, parse_cve, parse_nvd, parse_epss, parse_ghsa, parse_x_posts, collect_source, parse_table, special_listing
S={s['id']:s for s in sources()}
class CollectorTests(unittest.TestCase):
    def test_seeds(self):
        r=seed_records()
        self.assertGreaterEqual(len(r),38)
        self.assertEqual(len({x['id'] for x in r}),len(r))
    def test_canonical(self):
        self.assertEqual(canonical('https://www.example.com/a/?utm_source=s&x=1'),'https://www.example.com/a?x=1')
    def test_dates(self):
        self.assertEqual(date_of('11-12-2026'),'2026-12-11')
        self.assertEqual(date_of('2026-12-09T00:00:00Z'),'2026-12-09')
        self.assertEqual(date_of('Dec 18/2026 7 min read'),'2026-12-18')
        self.assertEqual(date_of('24 Disember 2026'),'2026-12-24')
        self.assertEqual(date_of('/2026/12/11/article'),'2026-12-11')
        self.assertEqual(date_of('Fri, 11 Dec 2026 10:00:00 GMT'),'2026-12-11')
    def test_html(self):
        html=b'<a href="/alertAdvisory-detail/NC4-ALR-2026-000019">Critical vulnerability CVE-2026-142748</a><a href="/contact">Contact us here today</a><a href="https://evil.example/alertAdvisory-detail/fake">Fake malicious threat alert</a>'
        rows,_,_=parse_html(html,S['nc4'],S['nc4']['url'])
        self.assertEqual(len(rows),1);self.assertEqual(rows[0]['cves'],['CVE-2026-142748']);self.assertTrue(rows[0]['malaysia'])
    def test_feed(self):
        blob=b'<rss><channel><item><title>Microsoft IIS vulnerability CVE-2026-105519</title><link>https://thehackernews.com/2026/12/iis.html</link><pubDate>Fri, 11 Dec 2026 10:00:00 GMT</pubDate></item></channel></rss>'
        rows=feed_items(blob,S['thn'])
        self.assertEqual(len(rows),1); self.assertEqual(rows[0]['date'],'2026-12-11')
    def test_kev(self):
        rows=parse_kev(json.dumps({'vulnerabilities':[{'cveID':'CVE-2026-131530','vendorProject':'Cisco','product':'Email Gateway','vulnerabilityName':'Code injection','dateAdded':'2026-12-09'}]}).encode(),S['cisa'],[])
        self.assertTrue(rows[0]['kev']); self.assertEqual(rows[0]['priority'],'Review now'); self.assertEqual(rows[0]['date_kind'],'KEV added')
    def test_cve(self):
        c={'cveMetadata':{'state':'PUBLISHED','datePublished':'2026-12-09T00:00:00Z'},'containers':{'cna':{'title':'Cisco issue','metrics':[{'cvssV3_1':{'baseScore':9.8}}]}}}
        rows=parse_cve(json.dumps(c).encode(),S['cve'],'CVE-2026-131530')
        self.assertEqual(rows[0]['cvss'],9.8)
    def test_unverified_priority(self):
        r=record(S['nc4'],'Actively exploited critical CVE-2026-142748','https://www.nc4.gov.my/alertAdvisory-detail/test',provenance='user supplied')
        self.assertNotEqual(r['priority'],'Review now')
    def test_dedup(self):
        a=record(S['thn'],'A long vulnerability headline','https://thehackernews.com/2026/12/a.html?utm_medium=email')
        b=record(S['thn'],'A long vulnerability headline','https://thehackernews.com/2026/12/a.html')
        self.assertEqual(len(merge([a],[b])),1)
    def test_nvd(self):
        data={'vulnerabilities':[{'cve':{'id':'CVE-2026-12345','published':'2026-12-25T00:00:00','vulnStatus':'Analyzed','descriptions':[{'lang':'en','value':'A test security vulnerability'}],'metrics':{'cvssMetricV31':[{'source':'nvd@nist.gov','cvssData':{'baseScore':8.2}}]}}}]}
        rows=parse_nvd(data,S['nvd'])
        self.assertEqual(rows[0]['cvss'],8.2);self.assertEqual(rows[0]['cvss_provider'],'nvd@nist.gov')
    def test_epss(self):
        payload={'data':[{'cve':'CVE-2026-12345','epss':'0.1','percentile':'0.9','date':'2026-12-25'},{'cve':'CVE-2026-12346','epss':'8','percentile':'0.1'}]}
        rows=parse_epss(payload,S['epss'])
        self.assertEqual(len(rows),1);self.assertEqual(rows[0]['epss'],.1);self.assertFalse(rows[0]['kev'])
    def test_ghsa(self):
        rows=parse_ghsa([{'ghsa_id':'GHSA-abcd-efgh-1234','html_url':'https://github.com/advisories/GHSA-abcd-efgh-1234','summary':'Test dependency advisory','cve_id':'CVE-2026-12345','published_at':'2026-12-25T00:00:00Z','cvss':{'score':7.3}}],S['ghsa'])
        self.assertEqual(rows[0]['cvss'],7.3);self.assertEqual(rows[0]['cves'],['CVE-2026-12345'])
    def test_social_opt_in(self):
        x={'id':'x-mycert','name':'MyCERT on X','tier':'Social signal','region':'Malaysia','url':'https://x.com/mycert','mode':'x','handle':'mycert'}
        self.assertEqual(collect_source(x,[])[1]['status'],'Watchlist only')
        data={'data':[{'id':'123','text':'Alert: critical CVE-2026-12345 exploited in the wild. Example raw text','created_at':'2026-12-25T00:00:00Z'},{'id':'124','text':'Good morning'}]}
        rows=parse_x_posts(data,x)
        self.assertEqual(len(rows),1);self.assertEqual(rows[0]['priority'],'Monitor');self.assertNotIn('Example raw text',json.dumps(rows[0]))
    def test_table(self):
        html=b'<table><tr><td>2026</td><td>Cybersecurity banking guidance</td><td>25 Dec 2026</td><td><a href="/document.pdf">Download</a></td></tr></table>'
        self.assertEqual(len(parse_table(html,S['aibim'],S['aibim']['url'])),1)
    def test_public_listing_metadata(self):
        html=b'<h5>Cyber Security Best Practices</h5><div>25 December 2026</div><a href="/portal-main/advisories-details/123abc">Read more</a>'
        r=special_listing(html,S['cyber999'],S['cyber999']['url'])
        self.assertEqual(r[0]['date'],'2026-12-25')
        sc_blob=b'{"Page Name":"Cybersecurity Alert for Finance","Page Address":"resources/media/media-release/cybersecurity-alert","Display Date 2":"24 December 2026"}'
        self.assertEqual(len(special_listing(sc_blob,S['sc'],S['sc']['url'])),1)
if __name__=='__main__': unittest.main()
