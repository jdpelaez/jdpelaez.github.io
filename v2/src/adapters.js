/* Fixed, bounded public metadata adapters. No sample acquisition or automated IOC harvesting. */
const ATTACK_URL='https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json';
let attackPromise=null;
async function fetchJSON(url,options={},timeout=15000){
 const c=new AbortController(),parent=options.signal;const abort=()=>c.abort();if(parent?.aborted)c.abort();else parent?.addEventListener('abort',abort,{once:true});
 const timer=setTimeout(abort,timeout);
 try{const res=await fetch(url,{...options,signal:c.signal,redirect:'error'});let body=null;try{body=await res.json()}catch{}return {status:res.status,ok:res.ok,body}}
 finally{clearTimeout(timer);parent?.removeEventListener('abort',abort)}
}
const active=o=>o&&!o.revoked&&!o.x_mitre_deprecated;
const externalId=o=>o.external_references?.find(r=>r.source_name==='mitre-attack')?.external_id;
function attackContext(bundle,q){
 if(!Array.isArray(bundle?.objects))throw Error('Invalid ATT&CK dataset');
 const objects=bundle.objects.filter(active),byId=new Map(objects.map(o=>[o.id,o]));
 const known=FAMILIES.find(f=>sameFamily(f.name,q));
 const software=objects.filter(o=>o.type==='malware'&&(known?externalId(o)===known.id:[o.name,...(o.x_mitre_aliases||[]),...(o.aliases||[])].some(n=>norm(n)===norm(q))));
 const ids=new Set(software.map(o=>o.id));
 const techniques=objects.filter(o=>o.type==='relationship'&&o.relationship_type==='uses'&&ids.has(o.source_ref)).map(r=>{
  const t=byId.get(r.target_ref),id=t&&externalId(t);if(t?.type!=='attack-pattern'||!/^T\d{4}(?:\.\d{3})?$/.test(id||''))return null;
  return {id,name:str(t.name,160),tactics:(t.kill_chain_phases||[]).filter(p=>p.kill_chain_name==='mitre-attack').map(p=>p.phase_name).join(', '),source:'MITRE ATT&CK',software:byId.get(r.source_ref)?.name,software_id:externalId(byId.get(r.source_ref)),modified:r.modified||null,relationship:r.id,reference:'https://attack.mitre.org/techniques/'+id.replace('.','/')+'/',status:'Documented software–technique relationship'};
 }).filter(Boolean);
 return {software:software.map(o=>({name:o.name,id:externalId(o),aliases:o.x_mitre_aliases||o.aliases||[],modified:o.modified,platforms:(o.x_mitre_platforms||[]).filter(x=>typeof x==='string'),description:str(o.description,500)})),techniques:distinct(techniques,t=>t.id+'|'+t.software)};
}
async function attackLookup(q){
 if(!attackPromise)attackPromise=fetchJSON(ATTACK_URL,{credentials:'omit'},25000).then(r=>{if(!r.ok||!Array.isArray(r.body?.objects))throw Error('ATT&CK unavailable');return r.body}).catch(e=>{attackPromise=null;throw e});
 const bundle=await attackPromise;return {...attackContext(bundle,q),retrieved_at:new Date().toISOString(),dataset_reference:ATTACK_URL,bundle_id:bundle.id||null};
}
function paperResults(data,q){
 if(!Array.isArray(data?.message?.items))throw Error('Invalid Crossref response');
 const aliases=[canonical(q),q,...(FAMILIES.find(f=>sameFamily(f.name,q))?.aliases||[])].map(norm).filter(Boolean);
 return distinct(data.message.items.filter(x=>['journal-article','proceedings-article','posted-content','book-chapter'].includes(x.type)).map(x=>{
  const title=str(x.title?.[0],400),doi=str(x.DOI,200);if(!title||!/^10\.\d{4,9}\/\S+$/i.test(doi))return null;
  const titleNorm=' '+norm(title)+' ';const hasAlias=aliases.some(a=>titleNorm.includes(' '+a+' '));const hasContext=/\b(ransomware|malware|cybersecurity|cyber security|cyber attack|cyberattack)\b/.test(titleNorm);
  const specific=hasAlias&&hasContext;
  return {title,doi,authors:(x.author||[]).slice(0,8).map(a=>str([a.given,a.family].filter(Boolean).join(' '),100)).join(', '),venue:str(x['container-title']?.[0]),year:x.published?.['date-parts']?.[0]?.[0]||null,type:x.type,reference:'https://doi.org/'+encodeURI(doi),relevance:specific?'Family and security terms in title':'Bibliographic candidate — review relevance'};
 }).filter(Boolean),x=>x.doi.toLowerCase());
}
async function papersLookup(q,signal){
 const url='https://api.crossref.org/works?rows=12&query.bibliographic='+encodeURIComponent(canonical(q)+' malware cybersecurity')+'&select=DOI,title,author,container-title,published,type';
 const r=await fetchJSON(url,{credentials:'omit',signal});if(!r.ok)throw Error('Crossref HTTP '+r.status);return paperResults(r.body,q);
}
async function vtLookup(q,signal){
 const endpoint=protectedEdition?'/api/vt/report':'https://malware2cti-research.jpela.workers.dev/api/public/vt/report';
 const r=await fetchJSON(endpoint,{method:'POST',credentials:protectedEdition?'same-origin':'omit',cache:'no-store',headers:{'Content-Type':'application/json'},body:JSON.stringify({hash:q}),signal},25000);
 if(!r.ok)return {provider:'VirusTotal',status:r.status===404?'No report':r.status===429?'Rate limited':r.status===401?'Authentication error':'Unavailable',detail:r.body?.code||'HTTP '+r.status};
 const x=r.body;if(x?.source!=='VirusTotal'||!matchesHash(x,q))throw Error('Digest mismatch');
 const digests=getDigests(x.digests);
 return {...x,digests,provider:'VirusTotal',status:'Live API — exact digest',retrieved_at:x.retrieved_at};
}
async function circlLookup(q,signal){
 const k=digestType(q);const r=await fetchJSON('https://hashlookup.circl.lu/lookup/'+k+'/'+q.toUpperCase(),{credentials:'omit',signal},10000);
 if(!r.ok)return {provider:'CIRCL Hashlookup',status:r.status===404?'No report':r.status===429?'Rate limited':'Unavailable',detail:'HTTP '+r.status};
 const a=r.body||{};const raw={md5:a.MD5??a.md5,sha1:a.SHA1??a['SHA-1']??a.sha1,sha256:a.SHA256??a['SHA-256']??a.sha256};const digests=getDigests(raw);
 if(!matchesHash({digests},q))throw Error('Digest mismatch');
 return {provider:'CIRCL Hashlookup',status:'Live API — exact digest',digests,detail:'Known-file metadata, not a safety verdict.',file:{size:Number.isSafeInteger(a.FileSize)?a.FileSize:null,type:null},retrieved_at:new Date().toISOString()};
}

async function mbLookup(q,signal){
 const endpoint=protectedEdition?'/api/mb/report':'https://malware2cti-research.jpela.workers.dev/api/public/mb/report';
 const r=await fetchJSON(endpoint,{method:'POST',credentials:protectedEdition?'same-origin':'omit',cache:'no-store',headers:{'Content-Type':'application/json'},body:JSON.stringify({hash:q}),signal},15000);
 if(!r.ok)return {provider:'MalwareBazaar',status:r.status===404?'No report':r.status===429?'Rate limited':r.status===503?'Not configured':'Unavailable',detail:r.body?.code||'HTTP '+r.status};
 const x=r.body;if(x?.source!=='MalwareBazaar'||!matchesHash(x,q))throw Error('Digest mismatch');
 // Retain only the requested identifier, not additional sample locators.
 return {provider:'MalwareBazaar',status:'Live API — exact digest',digests:{[digestType(q)]:q},classification:x.classification||'',observed_date:x.observed_date||'',file:x.file||null,retrieved_at:x.retrieved_at,detail:'Reputation metadata only; no binary access.'};
}

async function mbFamilyStats(q,signal){
 const family=canonical(q);
 const endpoint=protectedEdition?'/api/mb/family-summary':'https://malware2cti-research.jpela.workers.dev/api/public/mb/family-summary';
 const r=await fetchJSON(endpoint,{method:'POST',credentials:protectedEdition?'same-origin':'omit',cache:'no-store',headers:{'Content-Type':'application/json'},body:JSON.stringify({family}),signal},15000);
 if(!r.ok)return {status:r.status===429?'Rate limited':r.status===503?'Not configured':r.status===401||r.status===403?'Access rejected':'Unavailable',detail:r.body?.code||'HTTP '+r.status};
 const x=r.body;
 if(x?.source!=='MalwareBazaar'||x.family!==family||!['Live aggregate','No matching tag'].includes(x.status)||!Number.isSafeInteger(x.count)||x.count<0||x.count>50||x.limit!==50)throw Error('Invalid summary');
 const types={};let sum=0;for(const k of ['Windows executable','ELF','Other','Unknown']){const n=x.types?.[k];if(!Number.isSafeInteger(n)||n<0||n>50)throw Error('Invalid category');types[k]=n;sum+=n}
 if(sum!==x.count)throw Error('Inconsistent count');
 if(!Array.isArray(x.rows)||x.rows.length!==x.count)throw Error('Missing display rows');
 const label=v=>typeof v==='string'&&/^[A-Za-z0-9][A-Za-z0-9 ._+()-]{0,39}$/.test(v)&&!/[a-f0-9]{12,}/i.test(v)&&!/\b(?:www\.|https?\b)/i.test(v)?v:null;
 const rows=x.rows.map(r=>{
  if(!r||typeof r!=='object')throw Error('Invalid display row');
  return {date:typeof r.date==='string'&&/^\d{4}-\d{2}-\d{2}$/.test(r.date)?r.date:null,display_id:typeof r.display_id==='string'&&/^[a-f0-9]{4}…$/.test(r.display_id)?r.display_id:null,type:label(r.type),signature:label(r.signature),tags:Array.isArray(r.tags)?r.tags.slice(0,12).map(label).filter(Boolean):[]};
 });
 return {source:'MalwareBazaar',family,status:x.status,count:x.count,limit:x.limit,types,rows,retrieved_at:str(x.retrieved_at,40)};
}


/* The Worker returns only normalized defensive context, never raw provider responses. */
async function contextLookup(provider,q,signal){
 const family=canonical(q);
 const root=protectedEdition?'/api/':'https://malware2cti-research.jpela.workers.dev/api/public/';
 const r=await fetchJSON(root+'context/'+provider,{method:'POST',credentials:protectedEdition?'same-origin':'omit',cache:'no-store',headers:{'Content-Type':'application/json'},body:JSON.stringify({family}),signal},26000);
 if(!r.ok)return {status:r.status===429?'Rate limited':r.status===503?'Not configured':r.status===401||r.status===403?'Access rejected':'Unavailable',detail:r.body?.code||'HTTP '+r.status};
 const x=r.body;if(x?.family!==family||x.provider!==provider||typeof x.status!=='string')throw Error('Invalid context response');
 const label=v=>typeof v==='string'?v.replace(/[a-f0-9]{12,}/ig,'[redacted]').replace(/https?:\/\/\S+/ig,'[link omitted]').trim().slice(0,200):'';
 if(provider==='threatfox'){
  if(!Number.isSafeInteger(x.count)||x.count<0||x.count>50||x.limit!==50)throw Error('Invalid IOC count');
  const types={};let sum=0;for(const k of ['IP / port','Domain','URL','File hash','Other']){const n=x.types?.[k];if(!Number.isSafeInteger(n)||n<0||n>50)throw Error('Invalid IOC types');types[k]=n;sum+=n}
  if(sum!==x.count)throw Error('Invalid IOC total');return {status:x.status,count:x.count,limit:x.limit,types,retrieved_at:label(x.retrieved_at)};
 }
 if(!Array.isArray(x.items)||x.items.length>30)throw Error('Invalid context items');
 const items=provider==='malpedia'?x.items.map(v=>({name:label(v.name),aliases:Array.isArray(v.aliases)?v.aliases.slice(0,20).map(label).filter(Boolean):[]})).filter(v=>v.name):x.items.map(v=>({title:label(v.title),year:/^\d{4}$/.test(String(v.year))?String(v.year):''})).filter(v=>v.title);
 return {status:x.status,items,retrieved_at:label(x.retrieved_at)};
}
const malpediaContext=(q,s)=>contextLookup('malpedia',q,s);
const threatminerContext=(q,s)=>contextLookup('threatminer',q,s);
const threatfoxContext=(q,s)=>contextLookup('threatfox',q,s);

function dblpResults(payload,q){
 const hits=payload?.result?.hits;if(!hits||!Number.isFinite(Number(hits['@total'])))throw Error('Invalid DBLP response');
 const rows=Array.isArray(hits.hit)?hits.hit:hits.hit?[hits.hit]:[];
 return distinct(rows.slice(0,20).map(x=>{
 const a=x.info||{},title=str(a.title,400),doi=str(a.doi,200),url=str(a.url,400);
 if(!title||!/^https:\/\/dblp\.org\/rec\//.test(url))return null;
 const authors=a.authors?.author||[],list=Array.isArray(authors)?authors:[authors];
 return {title,doi,authors:list.slice(0,12).map(x=>str(typeof x==='string'?x:x?.text,100)).join(', '),venue:str(a.venue),year:Number(a.year)||null,type:str(a.type),reference:url,relevance:'Bibliographic candidate — review relevance',source:'DBLP'};
 }).filter(Boolean),x=>x.doi?.toLowerCase()||x.reference);
}
async function dblpLookup(q,signal){
 const r=await fetchJSON('https://dblp.org/search/publ/api?format=json&h=20&q='+encodeURIComponent(canonical(q)+' malware'),{credentials:'omit',signal},12000);
 if(!r.ok)throw Error('DBLP HTTP '+r.status);return {status:'Live metadata',items:dblpResults(r.body,q)};
}
