"""Public-feed collector: bounded fetches, robots compliance, no logins or exploit checks."""
from __future__ import annotations
import argparse, concurrent.futures, email.utils, json, os, re, time
from datetime import datetime, timedelta, timezone
from html.parser import HTMLParser
from pathlib import Path
from urllib.error import HTTPError
from urllib.parse import urljoin, urlsplit, urlencode, quote
from urllib.request import Request, urlopen, build_opener, HTTPRedirectHandler
from urllib.robotparser import RobotFileParser
import xml.etree.ElementTree as ET
from intel import ROOT, CYBER, CVERE, canonical, load_snapshot, merge, now, record, seed_records, sources, TOPICS

UA='MYSENTRY/2.0 (public cybersecurity advisory reader)'
MAX_BYTES=16_000_000
MAX_LINKS=45
TIMEOUT=12

def date_of(value):
    if not value: return ''
    value=' '.join(str(value).split())
    for mal,en in {'Januari':'January','Februari':'February','Mac':'March','Mei':'May','Jun':'June','Julai':'July','Ogos':'August','September':'September','Oktober':'October','November':'November','Disember':'December'}.items():
        value=re.sub(r'\b'+mal+r'\b',en,value,flags=re.I)
    match=re.search(r'\b(20\d\d)[-/](\d\d)[-/](\d\d)(?!\d)',value)
    if match:
        try: return datetime(*map(int,match.groups())).date().isoformat()
        except ValueError: pass
    match=re.search(r'\b(\d{2})[-/](\d{2})[-/](20\d{2})\b',value)
    if match:
        try:
            d,m,y=map(int,match.groups()); return datetime(y,m,d).date().isoformat()
        except ValueError: pass
    human=re.search(r'\b([A-Z][a-z]{2,8})\s+(\d{1,2})[,/]?\s*(20\d{2})\b',value)
    if human:
        for form in ('%b %d %Y','%B %d %Y'):
            try: return datetime.strptime(' '.join(human.groups()),form).date().isoformat()
            except ValueError: pass
    human=re.search(r'\b(\d{1,2})\s+([A-Z][a-z]{2,8})\s+(20\d{2})\b',value)
    if human:
        for form in ('%d %b %Y','%d %B %Y'):
            try: return datetime.strptime(' '.join(human.groups()),form).date().isoformat()
            except ValueError: pass
    try: return email.utils.parsedate_to_datetime(value).date().isoformat()
    except (ValueError, TypeError, OverflowError): pass
    for form in ('%B %d, %Y','%d %B %Y','%b %d, %Y','%d %b %Y'):
        try: return datetime.strptime(value,form).date().isoformat()
        except ValueError: pass
    return ''

class Page(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True); self.links=[]; self.feeds=[]; self.headers=[]
        self.anchor=None; self.heading=None; self.table_row=None; self.table_rows=[]
    def handle_starttag(self,tag,attrs):
        a=dict(attrs)
        if tag=='tr': self.table_row=[[],[]]
        if tag=='a' and a.get('href') and self.table_row is not None: self.table_row[1].append(a['href'])
        if tag=='a' and a.get('href'): self.anchor=[a['href'],[],a.get('title',''),[]]
        if tag=='link' and a.get('href') and ('rss' in a.get('type','') or 'atom' in a.get('type','')): self.feeds.append(a['href'])
        if tag in ('h2','h3','h4'): self.heading=[tag,[],a.get('id','')]
    def handle_data(self,d):
        if self.table_row is not None: self.table_row[0].append(d)
        if self.anchor: self.anchor[1].append(d)
        if self.heading: self.heading[1].append(d)
    def handle_endtag(self,tag):
        if tag=='tr' and self.table_row is not None:
            self.table_rows.append(self.table_row); self.table_row=None
        if tag=='a' and self.anchor:
            href,parts,title,headings=self.anchor; raw=' '.join(' '.join(parts).split()); self.links.append((href,' '.join(headings) or raw or title,raw));self.anchor=None
        if self.heading and tag==self.heading[0]:
            _,parts,ident=self.heading; heading=' '.join(' '.join(parts).split()); self.headers.append((heading,ident));
            if self.anchor and heading: self.anchor[3].append(heading)
            self.heading=None

class PublicFetcher:
    def __init__(self): self.cache={};self.last={}
    def raw(self,url):
        if urlsplit(url).scheme!='https': raise ValueError('Only HTTPS sources are accepted')
        req=Request(url,headers={'User-Agent':UA,'Accept':'application/rss+xml, application/atom+xml, application/json, text/html, */*'})
        with urlopen(req,timeout=TIMEOUT) as response:
            if urlsplit(response.geturl()).scheme!='https': raise ValueError('Non-HTTPS redirect')
            blob=response.read(MAX_BYTES+1)
            if len(blob)>MAX_BYTES: raise ValueError('Response exceeds download limit')
            return blob,response.geturl(),response.headers.get('Content-Type','')
    def get(self,url):
        parts=urlsplit(url)
        root=f'{parts.scheme}://{parts.netloc}'
        if root not in self.cache:
            p=RobotFileParser(root+'/robots.txt')
            try:
                blob,_,_=self.raw(root+'/robots.txt')
                p.parse(blob.decode('utf-8','replace').splitlines())
            except HTTPError as e:
                if e.code==404: p.parse([])
                else: raise PermissionError(f'robots.txt returned HTTP {e.code}; collection skipped') from None
            except Exception as e:
                raise RuntimeError(f'Cannot verify robots.txt ({type(e).__name__}); collection skipped') from None
            self.cache[root]=p
        p=self.cache[root]
        if not p.can_fetch(UA,url): raise PermissionError('robots.txt disallows collection')
        delay=max(1,p.crawl_delay(UA) or p.crawl_delay('*') or 1)
        if delay>15: raise PermissionError('Crawl delay exceeds collector budget')
        time.sleep(max(0,delay-(time.monotonic()-self.last.get(root,0))))
        try: return self.raw(url)
        finally: self.last[root]=time.monotonic()

def same_site(a,b):
    return (urlsplit(a).hostname or '').removeprefix('www.')==(urlsplit(b).hostname or '').removeprefix('www.')

def allowed_site(link,source,base=None):
    host=(urlsplit(link).hostname or '').removeprefix('www.')
    return same_site(link,source['url']) or (base and same_site(link,base)) or host in source.get('allowed_hosts',[])

def descendants(element,local):
    return [e for e in element.iter() if e.tag.split('}')[-1].lower()==local]
def val(el,*names):
    for name in names:
        elements=descendants(el,name)
        for e in elements:
            if e.text and e.text.strip(): return e.text.strip()
    return ''

def feed_items(blob,source):
    root=ET.fromstring(blob)
    rows=[]
    entries=descendants(root,'item')+descendants(root,'entry')
    for el in entries[:MAX_LINKS*2]:
        title=val(el,'title'); link=val(el,'link')
        if not link:
            for l in descendants(el,'link'):
                if l.get('href') and l.get('rel','alternate')=='alternate': link=l.get('href');break
        if not title or not link or not allowed_site(link,source): continue
        if not re.search(source.get('match','.'),link,re.I): continue
        if source.get('exclude') and re.search(source['exclude'],link,re.I): continue
        if source.get('cyber_filter') and not CYBER.search(title): continue
        date=date_of(val(el,'pubdate','published','updated','date')) or date_of(urlsplit(link).path)
        # Use publisher titles and links only. No republication of full feed descriptions.
        rows.append(record(source,title,link,date,extra_cves=[v.upper() for v in CVERE.findall(val(el,'description','summary'))]))
        if len(rows)>=MAX_LINKS: break
    return rows

def parse_html(blob,source,base):
    doc=Page();doc.feed(blob.decode('utf-8','replace'))
    rows=[]
    for href,title,raw in doc.links:
        link=urljoin(base,href)
        if not allowed_site(link,source,base) or not re.search(source.get('match','^$'),link,re.I): continue
        if source.get('exclude') and re.search(source['exclude'],link,re.I): continue
        if source['id']=='nc4': title=re.split(r'\s+The National Cyber Coordination',title,maxsplit=1)[0]
        if source['id']=='socprime':
            title=re.sub(r'^\w{3}\s+\d{1,2}/20\d{2}\s+\d+\s+min read\s+(?:CVEs\s+)?','',title)
            title=re.split(r'\s+by SOC Prime',title,maxsplit=1)[0]
        # Reject navigation, buttons, archive pages and links without a descriptive title.
        if len(title)<18 or len(title)>350 or title.lower() in ('read more','learn more','view all','see all','complete article'): continue
        if re.match(r'^(read more|learn more|view more|view all|see all|download|subscribe|click here)\b',title,re.I): continue
        if source.get('cyber_filter') and not CYBER.search(title): continue
        if canonical(link)==canonical(source['url']): continue
        date=date_of(raw) or date_of(urlsplit(link).path)
        rows.append(record(source,title,link,date))
    # Multiple visual links often lead to the same article. Keep most descriptive title.
    unique={}
    for item in rows:
        if item['id'] not in unique or len(item['title'])>len(unique[item['id']]['title']): unique[item['id']]=item
    return list(unique.values())[:MAX_LINKS],doc.feeds,doc

def parse_kev(blob,source,tracked):
    d=json.loads(blob); entries=d['vulnerabilities']
    entries=sorted(entries,key=lambda x:x.get('dateAdded',''),reverse=True)
    rows=[]
    for i,v in enumerate(entries):
        c=v.get('cveID','')
        if i>=180 and c not in tracked: continue
        if not CVERE.fullmatch(c): continue
        title=f"{c}: {v.get('vendorProject','')} {v.get('product','')} — {v.get('vulnerabilityName','')}"
        url=source['url']+'?search_api_fulltext='+c
        rows.append(record(source,title,url,date_of(v.get('dateAdded','')),date_kind='KEV added',kev=True,extra_cves=[c]))
    return rows

def parse_cve(blob,source,cve):
    d=json.loads(blob); meta=d.get('cveMetadata',{})
    if meta.get('state')!='PUBLISHED': return []
    cna=d.get('containers',{}).get('cna',{}); title=cna.get('title')
    if not title:
        affected=cna.get('affected') or [{}]; title=' '.join(str(affected[0].get(k,'')) for k in ('vendor','product')).strip() or 'Published vulnerability record'
    score=None
    for container in [cna]+d.get('containers',{}).get('adp',[]):
        for m in container.get('metrics',[]):
            for key,val_ in m.items():
                if key.lower().startswith('cvss') and isinstance(val_,dict) and isinstance(val_.get('baseScore'),(int,float)):
                    score=val_['baseScore']; break
            if score is not None: break
        if score is not None: break
    return [record(source,f'{cve}: {title}',f'https://www.cve.org/CVERecord?id={cve}',date_of(meta.get('datePublished','')),cvss=score,extra_cves=[cve])]

def health_report(source,status,error='',items=0,method=None):
    return dict(source_id=source['id'],source=source['name'],checked_at=now(),status=status,items=items,method=method or source['mode'],error=error)

def parse_table(blob,source,base):
    doc=Page();doc.feed(blob.decode('utf-8','replace')); rows=[]
    for parts,hrefs in doc.table_rows:
        text=' '.join(' '.join(parts).split())
        if not CYBER.search(text) or len(text)<18: continue
        for href in hrefs:
            link=urljoin(base,href)
            if allowed_site(link,source,base) and re.search(source.get('match','^$'),link,re.I):
                rows.append(record(source,text[:200],link,date_of(text)))
    return merge([],rows)[:MAX_LINKS]

class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None

def api_json(url, token=None):
    # Only fixed, documented public API endpoints. X token is never forwarded through redirects.
    if urlsplit(url).scheme!='https': raise ValueError('HTTPS API required')
    headers={'User-Agent':UA,'Accept':'application/json'}
    if token:
        if urlsplit(url).hostname!='api.x.com': raise ValueError('Token restricted to X API')
        headers['Authorization']='Bearer '+token
    req=Request(url,headers=headers)
    with build_opener(NoRedirect()).open(req,timeout=TIMEOUT) as response:
        blob=response.read(MAX_BYTES+1)
        if len(blob)>MAX_BYTES: raise ValueError('API response exceeds download limit')
        return json.loads(blob)

def parse_nvd(payload,source):
    result=[]
    for wrapper in payload.get('vulnerabilities',[]):
        c=wrapper.get('cve',{}); ident=c.get('id','')
        if not CVERE.fullmatch(ident) or c.get('vulnStatus','').lower()=='rejected': continue
        description=next((a.get('value','') for a in c.get('descriptions',[]) if a.get('lang')=='en'),'Published vulnerability')
        score=None; provider=''
        for family in ('cvssMetricV40','cvssMetricV31','cvssMetricV30','cvssMetricV2'):
            vals=c.get('metrics',{}).get(family,[])
            if vals:
                score=vals[0].get('cvssData',{}).get('baseScore'); provider=vals[0].get('source','NVD'); break
        # NVD public descriptions: keep a compact, clearly labelled excerpt only.
        title=ident+': '+description[:150]+('…' if len(description)>150 else '')
        row=record(source,title,'https://nvd.nist.gov/vuln/detail/'+ident,date_of(c.get('published','')),cvss=score,extra_cves=[ident])
        row['cvss_provider']=provider or 'NVD';result.append(row)
    return sorted(result,key=lambda a:(a['date'],a.get('cvss') or -1),reverse=True)[:80]

def parse_epss(payload,source):
    rows=[]
    for item in payload.get('data',[]):
        c=item.get('cve','')
        if not CVERE.fullmatch(c): continue
        try:
            probability=float(item['epss']);percentile=float(item['percentile'])
            if not 0<=probability<=1 or not 0<=percentile<=1: continue
        except (KeyError,ValueError,TypeError): continue
        row=record(source,c+' — FIRST EPSS daily estimate',source['api']+'?cve='+c,date_of(item.get('date','')),date_kind='EPSS score date',extra_cves=[c])
        row.update(epss=probability,epss_percentile=percentile)
        rows.append(row)
    return rows

def parse_ghsa(payload,source):
    rows=[]
    for item in payload if isinstance(payload,list) else []:
        ghsa=item.get('ghsa_id',''); u=item.get('html_url','')
        if not re.fullmatch(r'GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}',ghsa,re.I) or not u.startswith('https://github.com/advisories/'): continue
        ident=item.get('cve_id') or ''
        title=ghsa+': '+(item.get('summary') or 'Reviewed software advisory')[:180]
        score=(item.get('cvss') or {}).get('score')
        if not isinstance(score,(int,float)):score=None
        row=record(source,title,u,date_of(item.get('published_at','')),cvss=score,extra_cves=[ident] if CVERE.fullmatch(ident) else [])
        row['cvss_provider']='GitHub Advisory Database';rows.append(row)
    return rows[:40]

def parse_x_posts(payload,source):
    handle=source['handle'];rows=[]
    for post in payload.get('data',[]):
        ident=str(post.get('id',''));body=post.get('text','')
        if not ident.isdigit() or not CYBER.search(body): continue
        tags=[key for key,pattern in TOPICS.items() if re.search(pattern,body,re.I)]
        cves=sorted(set(x.upper() for x in CVERE.findall(body)))
        # Retain transparent, derived metadata and link, not raw post text or private data.
        title='@'+handle+' — '+', '.join(tags[:3] or ['Cybersecurity signal'])+(' · '+', '.join(cves[:3]) if cves else '')
        row=record(source,title,'https://x.com/'+handle+'/status/'+ident,date_of(post.get('created_at','')),text=body,date_kind='Social post',extra_cves=cves)
        row['social_handle']=handle;rows.append(row)
    return rows

def collect_x(source,token):
    handle=source['handle']
    if not re.fullmatch(r'[A-Za-z0-9_]{1,15}',handle): raise ValueError('Invalid configured handle')
    identity=api_json('https://api.x.com/2/users/by/username/'+quote(handle),token)
    ident=str(identity.get('data',{}).get('id',''))
    if not ident.isdigit(): raise ValueError('Account ID unavailable')
    params=urlencode({'max_results':10,'tweet.fields':'created_at','exclude':'retweets,replies'})
    posts=api_json('https://api.x.com/2/users/'+ident+'/tweets?'+params,token)
    return parse_x_posts(posts,source)

def special_listing(blob,source,base):
    """Extract only explicitly published listing metadata, not hidden/private endpoints."""
    import html
    q=blob.decode('utf-8','replace');out=[]
    if source['id']=='cyber999':
        # The public article title is in h5 and its button is labelled "Read more".
        pattern=r'<h5[^>]*>(.*?)</h5>(?:(?!<h5).){0,3000}?href=["\']([^"\']*/portal-main/advisories-details/[^"\']+|/portal-main/advisories-details/[^"\']+)["\']'
        for m in re.finditer(pattern,q,re.S|re.I):
            title=html.unescape(re.sub(r'<[^>]+>',' ',m[1]))
            link=urljoin(base,html.unescape(m[2]))
            if allowed_site(link,source,base):out.append(record(source,title,link,date_of(html.unescape(re.sub(r'<[^>]+>',' ',m[0])))))
    elif source['id']=='sc':
        # SC's server-rendered listing embeds public Page Name / Page Address metadata.
        dec=json.JSONDecoder()
        for m in re.finditer(r'\{"Page Name":',q):
            try: item,_=dec.raw_decode(q[m.start():])
            except (ValueError,TypeError):continue
            title=item.get('Page Name','');path=item.get('Page Address','')
            if not isinstance(title,str) or not isinstance(path,str) or not CYBER.search(title):continue
            link=urljoin('https://www.sc.com.my/',path)
            if allowed_site(link,source,base) and re.search(source['match'],link,re.I):out.append(record(source,title,link,date_of(item.get('Display Date 2',''))))
    elif source['id']=='paynet':
        # The public page exposes canonical path/title metadata inside its rendered configuration.
        raw=q.replace(r'\"','"')
        pattern=r'"(about-us/media-centre/press-release/[a-z0-9-]+)"\s*:\s*\{\s*"title"\s*:\s*"([^"]{10,200})"'
        for m in re.finditer(pattern,raw,re.I):
            title=html.unescape(m[2])
            if CYBER.search(title):out.append(record(source,title,urljoin('https://paynet.my/',m[1]+'.html')))
    elif source['id']=='aibim':
        # Public page embeds HTML for its displayed release tables in a data-page attribute.
        class Embedded(HTMLParser):
            def __init__(self):super().__init__(convert_charrefs=True);self.payloads=[]
            def handle_starttag(self,tag,attrs):
                for k,v in attrs:
                    if k=='data-page' and v:
                        try:self.payloads.append(json.loads(v))
                        except ValueError:pass
        doc=Embedded();doc.feed(q)
        def walk(value):
            if isinstance(value,dict):
                for item in value.values():yield from walk(item)
            elif isinstance(value,list):
                for item in value:yield from walk(item)
            elif isinstance(value,str) and '<table' in value:yield value
        for payload in doc.payloads:
            for table in walk(payload):out.extend(parse_table(table.encode(),source,base))
    return merge([],out)[:MAX_LINKS]

def collect_source(source,tracked,include_x=False):
    fetch=PublicFetcher();rows=[]; errors=[]; methods=[]
    def attempt(url,parser,method):
        try:
            blob,base,_=fetch.get(url)
            found=parser(blob,base); rows.extend(found); methods.append(method)
            return True
        except Exception as e:
            errors.append(f'{method}: {type(e).__name__}: {str(e)[:180]}')
            return False
    mode=source['mode']
    if mode=='reference':
        return [],health_report(source,'Reference only','Manual lookup resource; no automated extraction configured.')
    if mode=='x':
        if not include_x: return [],health_report(source,'Watchlist only','Authorized X API is optional; enable explicitly.')
        token=os.environ.get('X_BEARER_TOKEN','').strip()
        if not token: return [],health_report(source,'API not configured','Set X_BEARER_TOKEN in environment or GitHub Actions secret.')
        try:
            rows=collect_x(source,token)
            return rows,health_report(source,'OK' if rows else 'No items','',len(rows),'X API v2')
        except HTTPError as e:
            return [],health_report(source,'Unavailable',f'X API HTTP {e.code}; check access tier, permissions and rate limits.',0,'X API v2')
        except Exception as e:
            return [],health_report(source,'Unavailable',f'X API {type(e).__name__}; no token or response content logged.',0,'X API v2')
    if mode in {'nvd','epss','ghsa'}:
        try:
            if mode=='nvd':
                end=datetime.now(timezone.utc); begin=end-timedelta(days=5)
                q=urlencode({'pubStartDate':begin.strftime('%Y-%m-%dT%H:%M:%S.000'),'pubEndDate':end.strftime('%Y-%m-%dT%H:%M:%S.000'),'resultsPerPage':200})
                rows=parse_nvd(api_json(source['api']+'?'+q),source)
            elif mode=='epss':
                ids=tracked[:25]
                rows=parse_epss(api_json(source['api']+'?'+urlencode({'cve':','.join(ids)})),source) if ids else []
            else:
                rows=parse_ghsa(api_json(source['api']+'?'+urlencode({'type':'reviewed','sort':'published','direction':'desc','per_page':40})),source)
            return rows,health_report(source,'OK' if rows else 'No items','',len(rows),mode.upper()+' API')
        except HTTPError as e: return [],health_report(source,'Unavailable',f'API HTTP {e.code}; no retries in this run.',0,mode.upper()+' API')
        except Exception as e: return [],health_report(source,'Unavailable',f'{type(e).__name__}: {str(e)[:160]}',0,mode.upper()+' API')
    if mode=='table':
        attempt(source['url'],lambda blob,base:parse_table(blob,source,base)+special_listing(blob,source,base),'HTML table')
    elif mode=='kev':
        attempt(source['feed'],lambda b,_:parse_kev(b,source,tracked),'KEV JSON')
        if not rows and source.get('mirror'):
            attempt(source['mirror'],lambda b,_:parse_kev(b,source,tracked),'Official CISA GitHub mirror')
    elif mode=='cve':
        for cve in tracked[:15]:
            attempt(source['api']+cve,lambda b,_,c=cve:parse_cve(b,source,c),'CVE record')
    elif mode=='timeline':
        def timeline(b,base):
            doc=Page();doc.feed(b.decode('utf-8','replace'))
            result=[]
            excluded=re.compile(r'timeline of|learn more|about|related|subscribe|incident|target|actor|description|method|filter|explore|research',re.I)
            for title,ident in doc.headers:
                if len(title)>10 and not excluded.fullmatch(title) and not re.search(r'timeline of|learn more|related content|subscribe',title,re.I):
                    # A timeline heading is not proof of an incident; present only as dataset reference.
                    if re.search(r'hack|breach|attack|ransom|theft|fraud|cyber|heist|malware',title,re.I):
                        result.append(record(source,title,base+('#'+ident if ident else ''),date_kind='Historical dataset'))
            return result[:MAX_LINKS]
        attempt(source['url'],timeline,'Timeline headings')
    else:
        if source.get('feed'): attempt(source['feed'],lambda b,_:feed_items(b,source),'RSS')
        if not rows or source.get('extra'):
            for url in [source['url']]+source.get('extra',[])+([source['fallback']] if source.get('fallback') else []):
                if rows and url==source.get('fallback'): continue
                def listing(b,base):
                    found,feeds,_=parse_html(b,source,base)
                    found.extend(special_listing(b,source,base))
                    if mode=='auto' and not found:
                        for href in feeds[:2]:
                            f=urljoin(base,href)
                            if not same_site(f,source['url']): continue
                            try: found.extend(feed_items(fetch.get(f)[0],source));methods.append('Discovered RSS')
                            except Exception as e: errors.append('RSS discovery: '+str(e)[:140])
                    return found
                attempt(url,listing,'HTML listing')
    rows=merge([],rows)
    status='OK' if rows and not errors else 'Partial' if rows else 'No items' if methods else 'Unavailable'
    return rows,dict(source_id=source['id'],source=source['name'],checked_at=now(),status=status,items=len(rows),method=', '.join(sorted(set(methods))) or mode,error='; '.join(errors[:3]) or ('' if rows else 'No matching records; check listing markup, JS rendering or source filters.'))

def refresh(only=None,include_x=False):
    previous=load_snapshot()
    old=merge(seed_records(),previous['records'])
    seed_ids=[c for r in seed_records() for c in r['cves']]
    recent_ids=[c for r in old if r['source_id'] not in ('cisa','epss','nvd') for c in r['cves']]
    tracked=list(dict.fromkeys(seed_ids+recent_ids))[:40]
    selected=[s for s in sources() if not only or s['id'] in only]
    all_new=[];health={h['source_id']:h for h in previous.get('health',[])}
    if not include_x:
        selected=[s for s in selected if s['mode']!='x' or s['id'] not in health]
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futures={pool.submit(collect_source,s,tracked,include_x):s for s in selected}
        for future in concurrent.futures.as_completed(futures):
            s=futures[future]
            try: rows,report=future.result()
            except Exception as e: rows=[];report=dict(source_id=s['id'],source=s['name'],checked_at=now(),status='Unavailable',items=0,method=s['mode'],error=str(e)[:200])
            all_new.extend(rows);health[s['id']]=report
            print(f"{s['name']}: {report['status']} ({len(rows)})",flush=True)
    result=dict(updated_at=now(),records=merge(old,all_new),health=list(health.values()),mode='Collection attempted')
    target=ROOT/'data/snapshot.json'
    temp=target.with_suffix('.tmp'); temp.write_text(json.dumps(result,ensure_ascii=False,indent=2),encoding='utf-8');temp.replace(target)
    return result

if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--only',nargs='+',choices=[s['id'] for s in sources()])
    p.add_argument('--include-x',action='store_true',help='Explicitly opt in to authorized, potentially billable X API requests.')
    options=p.parse_args()
    r=refresh(options.only,options.include_x)
    print(f"Snapshot: {len(r['records'])} records")
