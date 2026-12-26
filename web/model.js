export const PRIORITIES=['Review now','High attention','Monitor','Informational'];
export const PRIORITY_COLORS={'Review now':'#fa8391','High attention':'#ffc857','Monitor':'#76b7fa','Informational':'#829bb3'};
export const OFFICIAL=new Set(['Government advisory','Regulatory announcement','Vendor advisory']);
export const list=x=>Array.isArray(x)?x:[];
export const clean=x=>String(x??'');
export const unique=x=>[...new Set(x)];
export const isMalaysia=r=>Boolean(r.malaysia||r.malaysia_publisher);
export const dayKey=(d=new Date())=>new Intl.DateTimeFormat('en-CA',{year:'numeric',month:'2-digit',day:'2-digit',timeZone:'Asia/Kuala_Lumpur'}).format(d);
export const validDate=d=>/^\d{4}-\d{2}-\d{2}$/.test(d??'')&&!Number.isNaN(Date.parse(d));
export function cutoffDays(days,now=new Date()){
 const day=dayKey(now),d=new Date(day+'T00:00:00Z');d.setUTCDate(d.getUTCDate()-Number(days));return d.toISOString().slice(0,10);
}
export function filterRecords(records,filters={},page='overview',now=new Date()){
 const q=clean(filters.query).trim().toLowerCase(),cut=filters.period&&filters.period!=='all'?cutoffDays(filters.period,now):null;
 return records.filter(r=>{
  if(r.source_id==='epss')return false;
  if(r.tier==='Social signal'&&!filters.social&&page!=='social')return false;
  if(r.provenance==='user supplied'&&!filters.unverified)return false;
  if(r.source_id==='carnegie'&&!filters.history)return false;
  if(cut&&(!validDate(r.date)||r.date<cut||r.date>dayKey(now)))return false;
  if(filters.publisher&&r.source!==filters.publisher)return false;
  if(filters.priority&&r.priority!==filters.priority)return false;
  return !q||[r.title,r.source,r.url,...list(r.cves),...list(r.topics)].map(clean).join(' ').toLowerCase().includes(q);
 });
}
export function cveCount(records){return new Set(records.flatMap(r=>list(r.cves))).size}
export function countsBy(records,key){
 const counts=new Map();for(const r of records)for(const k of (Array.isArray(key(r))?key(r):[key(r)])){if(k)counts.set(k,(counts.get(k)||0)+1)}
 return [...counts].sort((a,b)=>b[1]-a[1]||a[0].localeCompare(b[0]));
}
export const byDate=(a,b)=>clean(b.date).localeCompare(clean(a.date))||clean(b.collected_at).localeCompare(clean(a.collected_at))||clean(a.title).localeCompare(clean(b.title));
export const byPriority=(a,b)=>{const ap=PRIORITIES.indexOf(a.priority),bp=PRIORITIES.indexOf(b.priority);return (ap<0?4:ap)-(bp<0?4:bp)||byDate(a,b)};
export function cveGroups(records,allRecords=records){
 const group=new Map(),epss=new Map();
 for(const r of allRecords.filter(r=>r.source_id==='epss'&&Number.isFinite(r.epss)))for(const id of list(r.cves)){
  if(!epss.has(id)||clean(r.date)>clean(epss.get(id).date))epss.set(id,r);
 }
 for(const r of records)for(const id of list(r.cves))if(/^CVE-\d{4}-\d{4,}$/i.test(id)){
  if(!group.has(id))group.set(id,[]);group.get(id).push(r);
 }
 return [...group].map(([id,references])=>{
  const rank={cve:0,nvd:1,ghsa:2};
  const score=references.filter(r=>Number.isFinite(r.cvss)).sort((a,b)=>(rank[a.source_id]??3)-(rank[b.source_id]??3)||byDate(a,b))[0];
  const e=epss.get(id);
  return {id,references,publishers:new Set(references.map(r=>r.source)).size,kev:references.some(r=>r.kev),
   exploited:references.some(r=>OFFICIAL.has(r.tier)&&r.exploitation_language),
   cvss:score?.cvss??null,cvssProvider:score?.cvss_provider||score?.source||'',epss:e?.epss??null,percentile:e?.epss_percentile??null,epssDate:e?.date||'',epssURL:e?.url||'',
   latest:references.map(r=>clean(r.date)).sort().at(-1)||''};
 }).sort((a,b)=>Number(b.kev)-Number(a.kev)||Number(b.exploited)-Number(a.exploited)||b.references.length-a.references.length||a.id.localeCompare(b.id));
}
export function timeline(records,days=14){
 const dated=records.filter(r=>r.date_kind==='Publication'&&validDate(r.date));
 if(!dated.length)return [];
 const end=dated.map(r=>r.date).sort().at(-1),last=new Date(end+'T00:00:00Z'),counts=new Map();
 for(const r of dated)counts.set(r.date,(counts.get(r.date)||0)+1);
 return Array.from({length:days},(_,i)=>{const date=new Date(last);date.setUTCDate(last.getUTCDate()-days+1+i);const key=date.toISOString().slice(0,10);return {date:key,count:counts.get(key)||0}});
}
export function getSourceRows(sources,health){
 const byId=new Map(health.map(h=>[h.source_id,h]));
 return sources.map(s=>{
  const h=byId.get(s.id)||{};
  const group=s.mode==='x'?'Social watchlist':s.mode==='reference'?'Manual reference':['epss','nvd','ghsa','kev','cve'].includes(s.mode)?'Data API':'Web / feed';
  return {id:s.id,name:s.name,tier:s.tier,region:s.region,group,status:h.status||(s.mode==='x'?'Watchlist only':s.mode==='reference'?'Reference only':'Not collected'),items:h.items??0,checked:h.checked_at||'',method:h.method||s.mode,details:h.error||s.note||'',url:s.url,handle:s.handle||'',identity:s.identity_reference||''};
 });
}
export const TECH=['Microsoft IIS','ASP.NET','Windows Server','Windows Server 2012','Microsoft Exchange','Cisco','Fortinet','Palo Alto','VMware','Apache','OpenSSL','SQL Server','VPN','Firewall','Backup'];
const terms={'Microsoft IIS':['microsoft iis','internet information services','nemesiis','iis2bleed'],'ASP.NET':['asp.net','nemesiis'],'Windows Server 2012':['windows server 2012'],'Windows Server':['windows server','microsoft iis','internet information services'],'Microsoft Exchange':['microsoft exchange'],'Cisco':['cisco']};
export function matchTechnology(records,picks,keyword=''){
 const needles=[...picks.flatMap(p=>terms[p]||[p.toLowerCase()]),...([keyword.trim().toLowerCase()].filter(Boolean))];
 return records.filter(r=>needles.some(n=>(clean(r.title)+' '+clean(r.url)).toLowerCase().includes(n)));
}
export function safeURL(raw){
 try{const u=new URL(raw);return ['https:','http:'].includes(u.protocol)&&!u.username&&!u.password?u.href:null}catch{return null}
}
export function csvText(rows,columns){
 const quote=x=>{
  let v=Array.isArray(x)?x.join('; '):clean(x);
  if((typeof x==='string'||Array.isArray(x))&&/^[\s\uFEFF]*[=+\-@]/.test(v))v="'"+v;
  return '"'+v.replace(/"/g,'""')+'"';
 };
 return '\uFEFF'+[columns.map(c=>quote(c.label||c.key)).join(','),...rows.map(row=>columns.map(c=>quote(row[c.key])).join(','))].join('\r\n');
}
