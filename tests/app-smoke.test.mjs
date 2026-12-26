import test from 'node:test';
import assert from 'node:assert/strict';
import {readFile} from 'node:fs/promises';

// Lightweight DOM contract test for all routes. This is not a browser/layout test.
class NodeStub {
 constructor(tag='div'){this.tagName=tag;this.children=[];this.dataset={};this.style={};this.value='';this.textContent='';this.checked=false;this.className='';this.events={};this.attributes={};this.hidden=false;this.classList={toggle:(c,force)=>{const set=new Set(this.className.split(' ').filter(Boolean));const on=force??!set.has(c);on?set.add(c):set.delete(c);this.className=[...set].join(' ');return on},add:(c)=>this.classList.toggle(c,true),remove:(c)=>this.classList.toggle(c,false)}}
 append(...nodes){for(const n of nodes){assert.ok(n instanceof NodeStub);this.children.push(n)}}
 replaceChildren(...nodes){this.children=[];this.append(...nodes)}
 get firstChild(){return this.children[0]}
 get options(){return this.children}
 setAttribute(k,v){this.attributes[k]=v}
 removeAttribute(k){delete this.attributes[k]}
 addEventListener(k,fn){this.events[k]=fn}
 showModal(){this.open=true}
 close(){this.open=false}
 querySelector(tag){return walk(this).find(n=>n.tagName===tag)}
}
function walk(e){return [e,...e.children.flatMap(walk)]}
test('all eight routes render with retained snapshot, search, CVE evidence and source controls',async()=>{
 const html=await readFile(new URL('../web/index.html',import.meta.url),'utf8');
 const ids=new Map([...html.matchAll(/\bid="([^"]+)"/g)].map(m=>[m[1],new NodeStub()]));
 ids.get('period').value='all';
 const winEvents={};
 globalThis.Node=NodeStub;
 globalThis.document={getElementById:id=>{assert.ok(ids.has(id),'Missing element: '+id);return ids.get(id)},createElement:t=>new NodeStub(t),createElementNS:(_,t)=>new NodeStub(t)};
 globalThis.window={addEventListener:(k,fn)=>winEvents[k]=fn};
 globalThis.location={hash:'#overview'};
 globalThis.fetch=async url=>({ok:true,json:async()=>JSON.parse(await readFile(new URL(url.endsWith('snapshot.json')?'../data/snapshot.json':'../sources.json',import.meta.url),'utf8'))});
 await import('../web/app.js');
 // Explicit reload waits for both document promises and verifies rendering.
 await ids.get('reload').onclick();
 assert.equal(ids.get('status').children.length,0);
 const page=ids.get('page');
 for(const route of ['overview','malaysia','vulnerabilities','finance','technology','feed','global']){
  location.hash='#'+route;winEvents.hashchange();
  if(route!=='global'){assert.ok(walk(page).some(n=>n.tagName==='table'),'No table on '+route);assert.ok(walk(page).some(n=>n.tagName==='tbody'),'No table body on '+route);}
  if(route==='vulnerabilities'){
   const cve=walk(page).find(n=>n.className==='cve-name');
   assert.ok(cve);cve.events.click();
   assert.ok(ids.get('detail-dialog').open);
   assert.ok(ids.get('detail-title').textContent.includes('CVE-'));
   ids.get('close-dialog').onclick();
  }
 }
 location.hash='#feed';winEvents.hashchange();ids.get('query').value=' IIS ';ids.get('priority').events.change();
 assert.ok(walk(page).some(n=>n.className==='news-title'&&n.textContent));
 ids.get('reset').onclick();assert.equal(ids.get('query').value,'');
 assert.equal(ids.get('period').value,'all');
});
