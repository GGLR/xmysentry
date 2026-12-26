import test from 'node:test';
import assert from 'node:assert/strict';
import {filterRecords,cveCount,cveGroups,timeline,getSourceRows,matchTechnology,safeURL,csvText,cutoffDays} from '../web/model.js';
const base={title:'Microsoft IIS CVE-2026-105519',url:'https://example.com/a',source:'MSRC',source_id:'cve',cves:['CVE-2026-105519'],topics:['Vulnerability'],date:'2026-12-26',date_kind:'Publication',tier:'Vendor advisory',provenance:'collected',priority:'Review now',cvss:8.1,kev:true};
test('filters exclude enrichment, optional user references, history and social signals',()=>{
 const rows=[base,{...base,source_id:'epss'},{...base,source_id:'carnegie'},{...base,tier:'Social signal'},{...base,provenance:'user supplied'}];
 assert.equal(filterRecords(rows).length,1);
 assert.equal(filterRecords(rows,{history:true,unverified:true}).length,3);
 assert.equal(filterRecords(rows,{history:true,social:true,unverified:true}).length,3);
});
test('search, date and priorities',()=>{
 const d=new Date('2026-12-26T15:00:00Z');
 assert.equal(cutoffDays(7,d),'2026-12-19');
 assert.equal(filterRecords([base,{...base,date:''}],{period:'7',query:'iis',priority:'Review now'},'overview',d).length,1);
 assert.equal(filterRecords([base],{query:'not there'}).length,0);
});
test('unique CVEs and evidence scores',()=>{
 const all=[base,{...base,source_id:'epss',epss:.3,epss_percentile:.75},{...base,source_id:'nvd',cvss:7.1,kev:false}];
 assert.equal(cveCount(all),1);
 const [g]=cveGroups(filterRecords(all),all);
 assert.equal(g.cvss,8.1);assert.equal(g.epss,.3);assert.equal(g.kev,true);assert.equal(g.references.length,2);
});
test('the publication timeline excludes catalogs and has zero days',()=>{
 const t=timeline([base,{...base,date_kind:'KEV added'},{...base,date:'2026-12-24'}],3);
 assert.deepEqual(t.map(x=>x.count),[1,0,1]);
});
test('source health distinguishes manual references',()=>{
 const rows=getSourceRows([{id:'a',mode:'reference',name:'A',url:'https://example.com'}],[]);
 assert.equal(rows[0].status,'Reference only');assert.equal(rows[0].group,'Manual reference');
});
test('technology keyword matches',()=>assert.equal(matchTechnology([base],['Microsoft IIS']).length,1));
test('URL allowlist and CSV formula injection',()=>{
 assert.equal(safeURL('javascript:alert(1)'),null);assert.equal(safeURL('https://example.com/a'),'https://example.com/a');
 assert.match(csvText([{title:'=cmd("bad")'}],[{key:'title'}]),/"'=cmd\(""bad""\)"/);
});
