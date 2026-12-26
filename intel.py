"""Data model and transparent, non-diagnostic intelligence triage."""
from __future__ import annotations
import hashlib, json, re
from pathlib import Path
from datetime import datetime, timezone
from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode

ROOT = Path(__file__).resolve().parent
CVERE = re.compile(r'\bCVE-\d{4}-\d{4,}\b', re.I)
OFFICIAL = {'Government advisory','Vendor advisory','Official vulnerability record','Regulatory announcement'}
TOPICS = {
    'Vulnerability': r'\bcve-\d|vulnerabilit|zero.day|security update|patch|\brce\b',
    'AI threats': r'\bai\b|artificial intelligence|agentic|artex|\bllm\b',
    'Ransomware': r'ransomware|extortion',
    'Data breach': r'data breach|data leak|data theft|compromis|ketirisan data|pelanggaran data',
    'Fraud & phishing': r'phishing|scam|fraud|credential|account takeover|penipuan|pancingan data',
    'DDoS & disruption': r'\bddos\b|denial.of.service|disruption|web attacks',
    'Malware & intrusion': r'malware|backdoor|intrusion|espionage|hacktivis',
    'Security guidance': r'guidance|recommend|vigilant|readiness|mitigat|security alert',
}
FINANCE = re.compile(r'\bbank(?:ing|s|er)?\b|financ(?:e|ial)|fintech|payments?|remittance|money service|money chang|insurance|credit union|investment',re.I)
MALAYSIA = re.compile(r'malaysia|malaysian|mycert|\bnc4\b|nacsa|\bbnm\b|tabung haji|kuala lumpur',re.I)
CYBER = re.compile(r'cyber|security|hack|malware|ransom|phish|breach|vulnerab|cve-|attack|scam|credential|fraud|exploit|threat|ddos|espionage|siber|penipuan|keselamatan|kebocoran data|ketirisan data|pelanggaran data|perlindungan data|serangan|threat level|digital payment.*(?:safeguard|precaution)|precaution.*(?:payment|bank)|investor alert|resilien.*system|safe.*reliable access',re.I)
EXPLOITED = re.compile(r'actively exploited|active exploitation|exploited in the wild|known exploited|hackers exploit',re.I)
CRITICAL = re.compile(r'\bcritical\b|emergency patch|zero.day|urgent|\brce\b|remote code execution',re.I)
def now(): return datetime.now(timezone.utc).isoformat(timespec='seconds')
def sources(): return json.loads((ROOT/'sources.json').read_text(encoding='utf-8'))
def canonical(url):
    p=urlsplit(url)
    if p.scheme not in ('http','https') or not p.hostname: return ''
    q=[(k,v) for k,v in parse_qsl(p.query,keep_blank_values=True) if not (k.lower().startswith('utm_') or k.lower() in {'fbclid','gclid','hl','lang'})]
    return urlunsplit(('https',p.netloc.lower(),p.path.rstrip('/') or '/',urlencode(sorted(q)),''))
def record(source,title,url,date='',provenance='collected',text='',date_kind='Publication',kev=False,cvss=None,extra_cves=()):
    title=' '.join(title.split())[:350]
    data=title+' '+text+' '+url
    cves=sorted(set(x.upper() for x in CVERE.findall(data))|set(extra_cves))
    topics=[k for k,v in TOPICS.items() if re.search(v,data,re.I)] or ['General security']
    region=bool(MALAYSIA.search(data) or source['id'] in {'nc4','mycert','nacsa','cyber999'})
    finance=bool(FINANCE.search(data) or source.get('sector')=='Finance')
    official=source['tier'] in OFFICIAL
    # The priority is a reading queue, not CVSS or an organisation's risk rating.
    if source['mode']=='x': priority='Monitor'; why='Social signal — verify against original official source'
    elif source['mode']=='epss': priority='Monitor'; why='EPSS prediction, not confirmed exploitation'
    elif kev: priority='Review now'; why='CISA KEV entry'
    elif official and EXPLOITED.search(data) and provenance!='user supplied': priority='Review now'; why='Official exploitation language'
    elif (EXPLOITED.search(data) or CRITICAL.search(data)) and provenance!='user supplied': priority='High attention'; why='Headline or source wording; verify applicability'
    elif cves or finance or region: priority='Monitor'; why='CVE or sector/geography relevance'
    else: priority='Informational'; why='General intelligence'
    key=canonical(url)
    # Generic source listings and timeline entries can refer to different records.
    if key==canonical(source['url']) or source['id']=='carnegie' or (source['id']=='mycert' and '/portal/advisory?' not in key):
        key+='|'+title.lower()
    return dict(id=hashlib.sha256(key.encode()).hexdigest()[:20],source_id=source['id'],source=source['name'],tier=source['tier'],
        title=title,url=url,date=date,date_kind=date_kind,provenance=provenance,topics=topics,cves=cves,
        malaysia=region,malaysia_publisher=source['region']=='Malaysia',finance=finance,priority=priority,priority_reason=why,
        kev=kev,cvss=cvss,exploitation_language=bool(EXPLOITED.search(data)),collected_at=now() if provenance=='collected' else '')
def seed_records():
    by={s['id']:s for s in sources()}
    raw=json.loads((ROOT/'data/seed_references.json').read_text(encoding='utf-8'))
    return [record(by[s],t,u,d,p) for s,t,u,d,p in raw]
def load_snapshot():
    path=ROOT/'data/snapshot.json'
    if path.exists():
        try:
            data=json.loads(path.read_text(encoding='utf-8'))
            if isinstance(data.get('records'),list): return data
        except (ValueError, OSError): pass
    return dict(updated_at='',records=seed_records(),health=[],mode='Seed references')
def merge(old,new,limit=7500):
    merged={r['id']:r for r in old}
    for item in new:
        prev=merged.get(item['id'])
        if prev and not item['date'] and prev['date']: item={**item,'date':prev['date'],'date_kind':prev['date_kind']}
        if prev and prev['provenance'] in ('confirmed listing','collected'):
            item={**item,'cves':sorted(set(prev['cves'])|set(item['cves'])),
                  'topics':sorted(set(prev['topics'])|set(item['topics']))}
            if item['cvss'] is None and prev['cvss'] is not None: item['cvss']=prev['cvss']
        merged[item['id']]=item
    rows=sorted(merged.values(),key=lambda r:(r['date'] or '',r['collected_at'] or '',r['title']),reverse=True)
    # Keep all KEV evidence and seed references where possible alongside recent reports.
    if len(rows)>limit:
        keep=[r for r in rows if r['kev'] or r['provenance']!='collected']
        seen={r['id'] for r in keep}
        rows=sorted((keep+[r for r in rows if r['id'] not in seen][:max(0,limit-len(keep))]),key=lambda r:(r['date'],r['collected_at']),reverse=True)
    return rows
