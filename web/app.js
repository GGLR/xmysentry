import {PRIORITIES,PRIORITY_COLORS,OFFICIAL,list,clean,unique,isMalaysia,filterRecords,cveCount,countsBy,byDate,byPriority,cveGroups,timeline,getSourceRows,TECH,matchTechnology,safeURL,csvText} from './model.js';
const $=id=>document.getElementById(id);
const num=n=>new Intl.NumberFormat('en-MY').format(n);
const stamp=s=>{if(!s)return '—';const d=new Date(s);return Number.isNaN(+d)?s:new Intl.DateTimeFormat('en-MY',{dateStyle:'medium',timeStyle:'short',timeZone:'Asia/Kuala_Lumpur'}).format(d)+' MYT'};
const E=(tag,cls,content)=>{const e=document.createElement(tag);if(cls)e.className=cls;if(content!==undefined)e.textContent=content;return e};
const A=(text,url,cls='outside-link')=>{const href=safeURL(url);if(!href)return E('span',cls,text);const a=E('a',cls,text);a.href=href;a.target='_blank';a.rel='noopener noreferrer';return a};
const B=(text,fn,cls='button secondary')=>{const b=E('button',cls,text);b.type='button';b.addEventListener('click',fn);return b};
const svg=(tag,atts={})=>{const e=document.createElementNS('http://www.w3.org/2000/svg',tag);for(const [k,v] of Object.entries(atts))e.setAttribute(k,v);return e};
const paths={
 overview:'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
 malaysia:'M12 22s7-6 7-13a7 7 0 0 0-14 0c0 7 7 13 7 13z M12 6a3 3 0 1 0 0 6 3 3 0 0 0 0-6',
 vulnerabilities:'M12 22C4 18 3 14 3 5l9-3 9 3c0 9-1 13-9 17z M12 7v5 M12 16h.01',
 finance:'M3 9l9-6 9 6 M4 10h16 M6 12v6 M12 12v6 M18 12v6 M3 21h18',
 technology:'M4 4h16v12H4z M8 20h8 M12 16v4',
 feed:'M4 4h16v16H4z M8 8h8 M8 12h8 M8 16h5',
 social:'M21 11.5a8 8 0 0 1-8 8H9l-5 2 1-5a8 8 0 0 1-2-5 8.5 8.5 0 0 1 9-8.5 8.5 8.5 0 0 1 9 8.5z M8 11h.01 M12 11h.01 M16 11h.01',
 sources:'M4 4h16v5H4z M4 15h16v5H4z M7 6.5h.01 M7 17.5h.01 M12 9v6'
};
const routes=[
 ['overview','Overview','Cyber intelligence overview','A consolidated view of public advisories, vulnerabilities and emerging cybersecurity reporting.'],
 ['malaysia','Malaysia Watch','Malaysia watch','Prioritise Malaysia-related and Malaysian-publisher intelligence without treating publisher origin as proof of local impact.'],
 ['vulnerabilities','CVE Tracker','Vulnerability intelligence','Review CVE references, exploitation evidence, reported CVSS and available EPSS enrichment.'],
 ['finance','Financial Sector','Financial sector watch','Cybersecurity intelligence relevant to banks, payments, money services and financial institutions.'],
 ['technology','Technology Watch','Technology watch','Match public intelligence to your technology keywords. Matches are not evidence that your environment is affected.'],
 ['feed','Threat Feed','Threat intelligence feed','Browse public-source references with dates, provenance and review priorities.'],
 ['social','Social Watch','Social intelligence watch','Follow identified public accounts and distinguish optional social signals from verified advisories.'],
 ['sources','Source Monitor','Source health & coverage','Check collector results, source provenance and coverage before interpreting intelligence.']
];
let data={records:[],health:[],updated_at:''},sources=[],ready=false,route='overview',topic='',tech=new Set(['Microsoft IIS','Windows Server','Cisco']),keyword='',sourceSearch='',sourceGroup='',sourceStatus='',searchTimer;
const page=$('page');
function icon(id){const s=svg('svg',{viewBox:'0 0 24 24',fill:'none',stroke:'currentColor','stroke-width':'1.65','stroke-linecap':'round','stroke-linejoin':'round','aria-hidden':'true'});s.append(svg('path',{d:paths[id]}));let span=E('span','nav-icon');span.append(s);return span}
for(const [id,label] of routes){const a=E('a','nav-link');a.href='#'+id;a.dataset.route=id;a.append(icon(id),E('span','',label));$('nav').append(a)}
function currentRoute(){return routes.some(r=>r[0]===location.hash.slice(1))?location.hash.slice(1):'overview'}
function closeMenu(){$('sidebar').classList.remove('open');$('menu-toggle').setAttribute('aria-expanded','false')}
$('menu-toggle').onclick=()=>{const open=$('sidebar').classList.toggle('open');$('menu-toggle').setAttribute('aria-expanded',String(open))};
$('nav').addEventListener('click',closeMenu);
window.addEventListener('hashchange',()=>{if(location.hash==='#content')return;route=currentRoute();closeMenu();render()});
function filters(){return {query:$('query').value,period:$('period').value,publisher:$('publisher').value,priority:$('priority').value,history:$('history').checked,social:$('social').checked,unverified:$('unverified').checked}}
for(const id of ['period','publisher','priority','history','social','unverified'])$(id).addEventListener('change',render);
$('query').addEventListener('input',()=>{clearTimeout(searchTimer);searchTimer=setTimeout(render,160)});
$('reset').onclick=()=>{for(const id of ['query','publisher','priority'])$(id).value='';$('period').value='all';for(const id of ['history','social','unverified'])$(id).checked=false;topic='';render()};
$('close-dialog').onclick=()=>$('detail-dialog').close();
function notice(text,tone=''){const n=E('div','notice '+tone);n.append(E('span','dot '+(tone==='warning'?'amber':tone==='error'?'red':'')),E('span','',text));return n}
function metrics(items){const grid=E('div','metric-grid'+(items.length<=3?' three':''));for(const [label,value,note,tone] of items){const box=E('div','metric tone-'+(tone||'neutral'));box.append(E('div','metric-label',label),E('div','metric-value',typeof value==='number'?num(value):value),E('div','metric-note',note));grid.append(box)}return grid}
function panel(title,subtitle,...children){const box=E('section','panel panel-pad');const head=E('div','panel-head');const titleBox=E('div');titleBox.append(E('h2','',title));if(subtitle)titleBox.append(E('p','',subtitle));head.append(titleBox);box.append(head,...children);return box}
function grid(...children){const g=E('div','dashboard-grid');g.append(...children);return g}
function chartBars(entries){if(!entries.length)return E('div','empty-state','No matching records.');const wrap=E('div','bar-list');const max=Math.max(...entries.map(a=>a[1]),1);for(const [label,number] of entries){const item=E('div','bar-row'),l=E('span','bar-label',label);l.title=label;const track=E('div','bar-track'),fill=E('div','bar-fill');fill.style.width=String(100*number/max)+'%';track.append(fill);item.append(l,track,E('span','bar-value',num(number)));wrap.append(item)}return wrap}
function priorities(rows){const count=Object.fromEntries(PRIORITIES.map(p=>[p,rows.filter(r=>r.priority===p).length]));const total=Object.values(count).reduce((a,b)=>a+b,0),box=E('div'),bar=E('div','segmented-bar');const legend=E('div','priority-summary');for(const p of PRIORITIES){const seg=E('span','segment');seg.style.width=total?100*count[p]/total+'%':'0';seg.style.backgroundColor=PRIORITY_COLORS[p];seg.title=p+': '+count[p];bar.append(seg);const item=E('div','legend-item');const dot=E('span','dot');dot.style.backgroundColor=PRIORITY_COLORS[p];item.append(dot,E('span','',p),E('strong','',num(count[p])));legend.append(item)}box.append(bar,legend,E('p','chart-note','Triage labels are MYSENTRY review suggestions, not CVSS scores or confirmed incidents.'));return box}
function activity(rows){const t=timeline(rows);if(!t.length)return E('div','empty-state','No exact publication dates in this selection.');const w=600,h=202,left=37,bottom=164,top=20,width=w-left-10,step=width/t.length,max=Math.max(4,...t.map(x=>x.count)),scale=Math.ceil(max/4)*4;
const s=svg('svg',{viewBox:'0 0 '+w+' '+h,class:'timeline',role:'img','aria-label':'Publication counts over '+t.length+' days ending '+t.at(-1).date});
for(let i=0;i<=4;i++){const y=bottom-(bottom-top)*i/4;s.append(svg('line',{x1:left,x2:w-10,y1:y,y2:y,class:'chart-grid'}));const a=svg('text',{x:left-7,y:y+3,'text-anchor':'end'});a.textContent=String(scale*i/4);s.append(a)}
for(let i=0;i<t.length;i++){const {date,count}=t[i];const height=(bottom-top)*count/scale;const x=left+i*step+step*.13;const r=svg('rect',{x,y:bottom-height,width:step*.74,height:Math.max(0,height),rx:3,class:'chart-bar'});const title=svg('title');title.textContent=date+': '+count+' publications';r.append(title);s.append(r);if(i%3===0||i===t.length-1){const tx=svg('text',{x:x+step*.37,y:182,'text-anchor':'middle'});tx.textContent=date.slice(5);s.append(tx)}}
const box=E('div');box.append(s,E('div','chart-note','14 days ending '+t.at(-1).date+'; publication dates only. Catalog and historical dates excluded.'));return box}
function tag(text,tone='unknown'){return E('span','tag '+tone,text)}
const pTone={'Review now':'review','High attention':'high','Monitor':'monitor','Informational':'unknown'};
const sTone={'OK':'ok','Partial':'partial','Unavailable':'unavailable','No items':'partial','Watchlist only':'monitor','Reference only':'unknown','Not collected':'unknown'};
function tags(items){const t=E('div','tag-list');items.forEach(x=>t.append(typeof x==='string'?tag(x):x));return t}
function exportCSV(rows,fields,file){const blob=new Blob([csvText(rows,fields)],{type:'text/csv;charset=utf-8'}),url=URL.createObjectURL(blob);const a=E('a');a.href=url;a.download=file;document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),1000)}
const recordFields=[['title','Title'],['date','Date'],['date_kind','Date type'],['source','Source'],['tier','Source tier'],['provenance','Provenance'],['priority','Triage priority'],['priority_reason','Priority reason'],['cves','CVEs'],['topics','Topics'],['malaysia','Malaysia mentioned'],['malaysia_publisher','Malaysian publisher'],['finance','Finance'],['url','Source URL']].map(([key,label])=>({key,label}));
function table(title,subtitle,rows,cols,options={}){
 const section=E('section','panel table-panel'),head=E('div','table-header'),copy=E('div'),actions=E('div','table-header-actions');
 copy.append(E('h2','',title));if(subtitle)copy.append(E('p','',subtitle));head.append(copy,actions);section.append(head);
 if(options.fields)actions.append(B('Export CSV',()=>exportCSV(options.exportRows||rows,options.fields,options.file||'mysentry.csv')));
 if(!rows.length){section.append(E('div','empty-state',options.empty||'No matching records. Adjust your filters.'));return section}
 const wrap=E('div','table-wrap'),tbl=E('table'),thead=E('thead'),tr=E('tr');tbl.setAttribute('aria-label',title);for(const col of cols){const th=E('th','',col.label);th.scope='col';tr.append(th)}thead.append(tr);const tbody=E('tbody');tbl.append(thead,tbody);wrap.append(tbl);section.append(wrap);
 let p=0;const limit=options.limit||12,end=E('div','pagination'),count=E('span'),buttons=E('div','pager-controls'),pre=B('Previous',()=>{p--;draw()}),next=B('Next',()=>{p++;draw()});buttons.append(pre,next);end.append(count,buttons);section.append(end);
 function draw(){tbody.replaceChildren();const first=p*limit;for(const row of rows.slice(first,first+limit)){const tr=E('tr');for(const col of cols){const td=E('td',col.cls||'');const val=col.get(row);if(val instanceof Node)td.append(val);else td.textContent=val===null||val===undefined||val===''?'—':String(val);tr.append(td)}tbody.append(tr)}count.textContent=num(first+1)+'–'+num(Math.min(rows.length,first+limit))+' of '+num(rows.length)+' records';pre.disabled=p===0;next.disabled=first+limit>=rows.length}
 draw();return section
}
function cveButton(id){return B(id,()=>showCVE(id),'cv-tag')}
function recordTitle(r){const div=E('div');div.append(A(r.title,r.url,'news-title'),E('span','news-meta',r.tier+' · '+r.provenance));const cs=list(r.cves);if(cs.length){const v=E('div','tag-list');cs.slice(0,5).forEach(id=>v.append(cveButton(id)));if(cs.length>5)v.append(E('span','news-meta','+'+(cs.length-5)+' more'));div.append(v)}return div}
function recordsTable(title,subtitle,rows,opts={}){
 const cols=[{label:'Intelligence',cls:'title-cell',get:recordTitle},{label:'Date',cls:'muted',get:r=>{const x=E('div','',r.date||'Undated');if(r.date_kind)x.append(E('span','news-meta',r.date_kind));return x}},{label:'Publisher',get:r=>r.source},{label:'Triage',get:r=>{const n=E('div');n.append(tag(r.priority||'Unknown',pTone[r.priority]));n.append(E('span','news-meta',r.priority_reason||''));return n}},{label:'Context',get:r=>tags([...list(r.topics).slice(0,2),...(r.malaysia?[tag('Malaysia','ok')]:[]),...(r.finance?[tag('Finance','monitor')]:[])])}];
 return table(title,subtitle,rows,cols,{fields:recordFields,file:'MYSENTRY_'+route+'.csv',...opts})
}
function field(label,control){const d=E('div');const l=E('label','field-label',label);if(!control.id)control.id='control-'+label.toLowerCase().replace(/[^a-z]+/g,'-');l.htmlFor=control.id;d.append(l,control);return d}
function selector(options,value,onChange){const s=E('select','control');for(const opt of options){const [v,label]=Array.isArray(opt)?opt:[opt,opt];const o=E('option','',label);o.value=v;s.append(o)}s.value=value;s.onchange=()=>onChange(s.value);return s}
function input(value,placeholder,onChange){const x=E('input','control');x.type='search';x.value=value;x.placeholder=placeholder;x.onchange=()=>onChange(x.value);return x}
function checkItems(strs){const u=E('ul','checklist');for(const str of strs)u.append(E('li','',str));return u}
function attention(rows){return rows.filter(r=>['Review now','High attention'].includes(r.priority)).sort(byPriority)}
function overview(rows){
 const health=getSourceRows(sources,data.health);const ok=health.filter(h=>h.status==='OK').length,mal=rows.filter(isMalaysia);
 page.append(metrics([['Intelligence records',rows.length,'Current filtered view','teal'],['Review now',rows.filter(r=>r.priority==='Review now').length,'Priority review queue','rose'],['Malaysia-related',mal.length,'Mentions or local publisher','amber'],['Unique CVEs',cveCount(rows),'Distinct CVE identifiers','blue'],['Source checks OK',ok,health.length+' directory entries','teal']]));
 const p1=panel('Publication activity','Exact publication dates',activity(rows)),p2=panel('Triage distribution','Records by priority',priorities(rows),E('h3','field-label','Top topics'),chartBars(countsBy(rows,r=>r.topics).slice(0,6)));
 page.append(grid(p1,p2),recordsTable('Priority review queue','Review now and high-attention references; open original publications for context.',attention(rows),{limit:8}),grid(panel('Top publishers','References in current view',chartBars(countsBy(rows,r=>r.source).slice(0,7))),panel('Source health','Last recorded collection results; see Source Monitor for gaps.',chartBars(countsBy(health,h=>h.status)))));
}
function malaysia(rows){
 const rel=rows.filter(isMalaysia),mentions=rel.filter(r=>r.malaysia),publishers=rel.filter(r=>r.malaysia_publisher),official=rel.filter(r=>OFFICIAL.has(r.tier));
 page.append(metrics([['Local intelligence',rel.length,'Malaysia-related or publisher','teal'],['Malaysia mentions',mentions.length,'Content flags','amber'],['Local publisher',publishers.length,'May cover global events','blue'],['Government / regulatory / vendor',official.length,'Source classification','teal'],['Review now',rel.filter(r=>r.priority==='Review now').length,'Review priority','rose']]));
 page.append(notice('Local publisher and Malaysia mentions are separate indicators, not confirmation of a Malaysian incident.'),grid(panel('Malaysia topics','Number of references per topic',chartBars(countsBy(rel,r=>r.topics).slice(0,7))),panel('Local triage','Review priority profile',priorities(rel))),recordsTable('Malaysia intelligence','Official, research and media references, sorted by review priority.',rel.sort(byPriority)));
}
function vulnerabilities(rows){
 const groups=cveGroups(rows,data.records);
 page.append(metrics([['Unique CVEs',groups.length,'Distinct identifiers','teal'],['KEV in view',groups.filter(g=>g.kev).length,'CISA Known Exploited Vulnerabilities','rose'],['Official exploitation language',groups.filter(g=>g.exploited).length,'Advisories with exploitation wording','amber'],['CVSS available',groups.filter(g=>g.cvss!==null).length,'Reported scores','blue'],['EPSS enrichment',groups.filter(g=>g.epss!==null).length,'Latest retained score','teal']]));
 page.append(notice('KEV and exploitation wording reflect captured evidence only. No match does not establish that a CVE is unexploited. EPSS estimates probability; CVSS reports severity.'));
 const fields=[['id','CVE'],['publishers','Publishers'],['kev','KEV in view'],['exploited','Official exploitation language'],['cvss','CVSS'],['cvssProvider','CVSS source'],['epss','EPSS probability'],['epssDate','EPSS date'],['latest','Latest reference']].map(([key,label])=>({key,label}));
 page.append(table('CVE tracker','Click a CVE to inspect references and source links.',groups,[{label:'CVE',get:g=>B(g.id,()=>showCVE(g.id),'cve-name')},{label:'Evidence',get:g=>tags([g.kev?tag('KEV','review'):tag('KEV not in view'),...(g.exploited?[tag('Official wording','high')]:[])])},{label:'CVSS',get:g=>g.cvss==null?'—':g.cvss.toFixed(1)+' · '+g.cvssProvider},{label:'EPSS',get:g=>g.epss==null?'—':(g.epss*100).toFixed(2)+'%'},{label:'References',get:g=>g.references.length+' / '+g.publishers+' publishers'},{label:'Latest date',get:g=>g.latest}],{fields,file:'MYSENTRY_CVE_tracker.csv'}));
}
function showCVE(id){
 const matches=data.records.filter(r=>r.source_id!=='epss'&&list(r.cves).includes(id));const g=cveGroups(matches,data.records).find(g=>g.id===id);if(!g)return;
 $('detail-title').textContent=id+' · Evidence';const body=$('detail-body');body.replaceChildren();
 const actions=E('div','dialog-actions');actions.append(A('CVE Program','https://www.cve.org/CVERecord?id='+encodeURIComponent(id),'button secondary'),A('NVD record','https://nvd.nist.gov/vuln/detail/'+encodeURIComponent(id),'button secondary'));if(g.epssURL)actions.append(A('EPSS source',g.epssURL,'button secondary'));body.append(actions);
 body.append(metrics([['References',g.references.length,'All retained evidence','teal'],['CVSS',g.cvss==null?'—':g.cvss.toFixed(1),g.cvssProvider||'Not captured','blue'],['EPSS',g.epss==null?'—':(g.epss*100).toFixed(2)+'%',g.epssDate||'Not captured','amber']]));
 body.append(notice('Evidence includes all retained references for this CVE, including any user-supplied or historical entries; inspect the provenance of each item.'),recordsTable('Evidence references','Source publications and vulnerability records.',matches.sort(byPriority),{limit:8,file:id+'_references.csv'}));
 if(!$('detail-dialog').open)$('detail-dialog').showModal();
}
function finance(rows){
 const f=rows.filter(r=>r.finance),local=f.filter(isMalaysia),official=f.filter(r=>OFFICIAL.has(r.tier));
 page.append(metrics([['Finance references',f.length,'Sector keyword match','teal'],['Malaysia-related',local.length,'Mention or local publisher','amber'],['Official sources',official.length,'Government, regulator, vendor','blue'],['Unique CVEs',cveCount(f),'Mentioned identifiers','blue'],['Review now',f.filter(r=>r.priority==='Review now').length,'Priority review','rose']]));
 page.append(grid(panel('Sector themes','References by topic',chartBars(countsBy(f,r=>r.topics).slice(0,7))),panel('Defensive review checklist','For financial institutions and MSB operations',checkItems(['Check advisory applicability against your inventory and vendor guidance.','Review external-facing service exposure and access logs.','Confirm backup restoration and incident escalation readiness.','Track regulatory communication and reporting requirements through official channels.','Record action owner, due date and source evidence.']))),recordsTable('Financial sector intelligence','Finance flags are keyword-based, not proof of sector compromise.',f.sort(byPriority)));
}
function technology(rows){
 const results=matchTechnology(rows,[...tech],keyword);
 const chips=E('div','watch-chips');for(const name of TECH){const label=E('label','watch-chip'),c=E('input');c.type='checkbox';c.checked=tech.has(name);c.onchange=()=>{if(c.checked)tech.add(name);else tech.delete(name);render()};label.append(c,E('span','',name));chips.append(label)}
 const controls=E('div','controls-row');controls.append(field('Additional keyword',input(keyword,'e.g. network appliance',v=>{keyword=v;render()})),B('Apply keyword',()=>{keyword=controls.querySelector('input').value;render()}),B('Clear watchlist',()=>{tech.clear();keyword='';render()}));
 page.append(metrics([['Watchlist matches',results.length,'Title and link keyword matches','teal'],['Unique CVEs',cveCount(results),'Mentioned CVEs','blue'],['Review now',results.filter(r=>r.priority==='Review now').length,'Review priority','rose']]));
 const p=panel('Technology watchlist','Choose technologies or add a keyword; selections are combined with OR.',controls,chips);p.classList.add('full');page.append(p,notice('Keyword matches require manual validation of product, version, configuration, and remediation. They do not establish vulnerability of a deployed system.'),recordsTable('Matching intelligence','Selected technologies and keyword matches.',results.sort(byPriority)));
}
function feed(rows){
 const topics=unique(rows.flatMap(r=>list(r.topics))).sort();if(topic&&!topics.includes(topic))topic='';
 const controls=E('div','controls-row');controls.append(field('Topic',selector([['','All topics'],...topics],topic,v=>{topic=v;render()})));const f=topic?rows.filter(r=>list(r.topics).includes(topic)):rows;page.append(controls,recordsTable('All references','Sorted by recorded date; source status and date type are retained.',f.sort(byDate),{limit:15}));
}
function social(rows){
 const accounts=sources.filter(s=>s.mode==='x');const signals=rows.filter(r=>r.tier==='Social signal');
 page.append(metrics([['X watchlist',accounts.length,'Public accounts','teal'],['Captured signals',signals.length,'In the current view','blue'],['Review now',signals.filter(r=>r.priority==='Review now').length,'Unverified social leads','amber']]),notice('X collection is optional and requires authorized API access. Watchlist entries do not mean posts have been collected or authenticated. Confirm claims through original sources.','warning'));
 page.append(table('X public account watchlist','Review the public profile and available identity reference.',accounts,[{label:'Account',get:r=>A(r.name,r.url)},{label:'Handle',get:r=>'@'+r.handle},{label:'Region',get:r=>r.region},{label:'Identity reference',get:r=>A('View reference',r.identity_reference)},{label:'Status',get:r=>tag(data.health.find(h=>h.source_id===r.id)?.status||'Watchlist only','monitor')}],{limit:10}),recordsTable('Captured social signals','Social signals are leads, not verified incidents.',signals.sort(byDate)));
}
function sourceMonitor(){
 const r=getSourceRows(sources,data.health),ok=r.filter(s=>s.status==='OK').length,gaps=r.filter(s=>['Unavailable','No items','Partial','Not collected'].includes(s.status)).length;
 page.append(metrics([['Directory entries',r.length,'All monitored and manual sources','teal'],['OK',ok,'Successful last recorded check','teal'],['Coverage gaps',gaps,'Partial, unavailable or no results','amber'],['Social watchlist',r.filter(s=>s.group==='Social watchlist').length,'Optional collection','blue'],['Manual references',r.filter(s=>s.group==='Manual reference').length,'Not automatically harvested','blue']]));
 page.append(grid(panel('Collection status','Latest source checks',chartBars(countsBy(r,h=>h.status))),panel('Collection methods','Configured source directory',chartBars(countsBy(r,h=>h.group)))));
 const controls=E('div','controls-row');controls.append(field('Search sources',input(sourceSearch,'Publisher or region',v=>{sourceSearch=v;render()})),field('Collection type',selector([['','All types'],...unique(r.map(h=>h.group)).sort()],sourceGroup,v=>{sourceGroup=v;render()})),field('Check status',selector([['','All statuses'],...unique(r.map(h=>h.status)).sort()],sourceStatus,v=>{sourceStatus=v;render()})),B('Apply search',()=>{sourceSearch=controls.querySelector('input').value;render()}));page.append(controls);
 const filtered=r.filter(h=>(!sourceGroup||h.group===sourceGroup)&&(!sourceStatus||h.status===sourceStatus)&&(!sourceSearch||[h.name,h.region,h.tier,h.method].join(' ').toLowerCase().includes(sourceSearch.toLowerCase())));
 const fields=['name','region','tier','group','status','items','checked','method','details','url'].map(key=>({key,label:key}));
 page.append(table('Source directory & health','The check status describes collector results, not publisher reliability or site security.',filtered,[{label:'Publisher',get:h=>{const a=E('div');a.append(A(h.name,h.url),E('span','news-meta',h.region+' · '+h.tier));return a}},{label:'Type',get:h=>h.group},{label:'Status',get:h=>tag(h.status,sTone[h.status])},{label:'Items',get:h=>num(h.items)},{label:'Last check',get:h=>stamp(h.checked)},{label:'Method / notes',cls:'details-cell',get:h=>{const a=E('div','source-details');a.append(E('strong','',h.method),E('span','',h.details||'—'));return a}}],{fields,file:'MYSENTRY_source_health.csv',limit:15}));
}
const pages={overview,malaysia,vulnerabilities,finance,technology,feed,social,sources:sourceMonitor};
function render(){
 route=currentRoute();const meta=routes.find(r=>r[0]===route);$('breadcrumb-current').textContent=meta[1];
 document.title='MYSENTRY | '+meta[1];
 for(const n of $('nav').children){const active=n.dataset.route===route;n.classList.toggle('active',active);if(active)n.setAttribute('aria-current','page');else n.removeAttribute('aria-current')}
 const header=E('div'),h=E('h1','',meta[2]);h.id='page-title';header.append(h,E('p','',meta[3]));const aside=E('div','heading-aside');aside.append(E('strong','','PUBLIC INTELLIGENCE'),E('div','','Malaysia · Global'));$('page-heading').replaceChildren(header,aside);
 $('global-filters').hidden=route==='sources';
 if(!ready){page.replaceChildren(E('div','loading','Loading public intelligence…'));return}
 const rows=filterRecords(data.records,filters(),route);$('filter-total').textContent=num(rows.length)+' of '+num(data.records.length)+' retained records';page.replaceChildren();pages[route](rows);
}
async function load(){
 $('reload').disabled=true;$('status').replaceChildren();try{
 const [a,b]=await Promise.all([fetch('./data/snapshot.json',{cache:'no-store'}),fetch('./data/sources.json',{cache:'no-store'})]);
 if(!a.ok||!b.ok)throw Error('Snapshot request failed');const [next,dir]=await Promise.all([a.json(),b.json()]);if(!Array.isArray(next.records)||!Array.isArray(next.health)||!Array.isArray(dir))throw Error('Invalid snapshot format');
 data=next;sources=dir;ready=true;const old=$('publisher').value;const select=$('publisher');select.replaceChildren();const all=E('option','','All publishers');all.value='';select.append(all);for(const publisher of unique(data.records.map(r=>r.source)).sort()){const o=E('option','',publisher);o.value=publisher;select.append(o)}select.value=[...select.options].some(o=>o.value===old)?old:'';
 $('snapshot-badge').replaceChildren(E('span','dot'),E('span','','Snapshot: '+stamp(data.updated_at)));
 const checks=getSourceRows(sources,data.health);const successful=checks.filter(h=>h.status==='OK').length;
 $('side-health').replaceChildren(E('div','legend-item','',''),E('strong','',num(successful)+' / '+num(sources.length)+' sources OK'),E('div','news-meta','Last refresh: '+stamp(data.updated_at)));$('side-health').firstChild.append(E('span','dot'),E('span','','Source coverage'));
 render();
 }catch(e){$('status').append(notice('Unable to reload the published snapshot. '+(ready?'The previously loaded records remain visible.':'Try Reload data again.'),'error'));if(!ready)page.replaceChildren(E('div','empty-state','Snapshot not available.'))}
 finally{$('reload').disabled=false}
}
route=currentRoute();render();$('reload').onclick=load;load();
