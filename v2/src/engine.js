
const protectedEdition=typeof document!=='undefined'&&!!document.querySelector?.('meta[name="malware2cti-protected"]');
const registry=[
 ['MalwareBazaar','family hash','File records',(q,s,m)=>m==='family'?mbFamilyStats(q,s):mbLookup(q,s),'https://bazaar.abuse.ch/api/'],
 ['VirusTotal','hash','File reports',vtLookup,'https://docs.virustotal.com/reference/overview'],
 ['ThreatFox','family','IoCs',threatfoxContext,'https://threatfox.abuse.ch/api/'],
 ['Malpedia','family','Family profiles',malpediaContext,'https://malpedia.caad.fkie.fraunhofer.de/usage/api'],
 ['Ransomware.live','family','Group profiles',(q,s)=>contextLookup('ransomwarelive',q,s),'https://www.ransomware.live/'],
 ['ThreatMiner','family','Report candidates',threatminerContext,'https://www.threatminer.org/api.php'],
 ['MITRE ATT&CK','family','TTPs',async q=>({status:'Live metadata',...await attackLookup(q)}),'https://attack.mitre.org/'],
 ['Crossref','family','Bibliographic candidates',async(q,s)=>({status:'Live metadata',items:await papersLookup(q,s)}),'https://www.crossref.org/documentation/retrieve-metadata/rest-api/'],
 ['DBLP','family','Bibliographic candidates',dblpLookup,'https://dblp.org/faq/How%2Bto%2Buse%2Bthe%2Bdblp%2Bsearch%2BAPI.html'],
 ['CIRCL Hashlookup','hash','File reports',circlLookup,'https://hashlookup.circl.lu/']
].map(([name,modes,kind,run,reference])=>({name,modes:modes.split(' '),kind,run,reference}));
const planned=['ANY.RUN','ANY.RUN Malware Trends','Recorded Future Triage','VirusTotal Intelligence','Hybrid Analysis','Joe Sandbox','FileScan.IO','InQuest','AlienVault OTX','Maltiverse','SOCRadar','OpenAlex','Semantic Scholar','arXiv','PubMed','IEEE Xplore','ACM Digital Library','Microsoft Threat Intelligence','Securelist','Unit 42','Cisco Talos','ESET WeLiveSecurity','Trend Micro','Sophos','FortiGuard Labs','Google Threat Intelligence','Mandiant','SOREL-20M','EMBER','EMBER2024','Stratosphere Malware Capture Facility','IoT-23','CICMalDroid'];
function parseQuery(raw,mode){const q=String(raw).trim();if(digestType(q))return {mode:'hash',query:q.toLowerCase()};if(mode==='hash'||q.length<2||q.length>80||! /^[A-Za-z0-9][A-Za-z0-9 ._-]+$/.test(q))throw Error('Enter a valid family or MD5, SHA-1 or SHA-256.');return {mode:'family',query:q}}
function countResult(v,mode){if(!v)return null;if(Number.isSafeInteger(v.count)&&v.count>=0)return v.count;if(Array.isArray(v.techniques))return v.techniques.length;if(Array.isArray(v.items))return v.items.length;if(mode==='hash'&&v.digests)return 1;if(v.status==='No report')return 0;return null}
function makeSearch(p,enabled,local,filters){
 const family=p.mode==='family'?canonical(p.query):null,date=x=>withinDates(x.date||x.observed_date||x.analysis_date||x.publication_date,filters.from,filters.to);
 const confidence=x=>!filters.confidence||norm(x.confidence||'Unassessed')===norm(filters.confidence);
 const imported=local.reports.filter(x=>date(x)&&(family?sameFamily(x.family,family):matchesHash(x,p.query)));
 const evidence=local.evidence.filter(x=>date(x)&&confidence(x)&&(family?sameFamily(x.family,family):matchesHash(x,p.query)));
 const jobs=registry.filter(x=>x.modes.includes(p.mode)).map(x=>({...x,enabled:enabled.has(x.name)}));
 return {...p,family,filters,docs:family?familyReferences(family):{families:[],documents:[]},files:family?documentedFileRecords(family,filters.from,filters.to):DOCUMENTED_FILE_RECORDS.filter(x=>matchesHash(x,p.query)&&withinDates(x.publication_date,filters.from,filters.to)),imported,evidence,created:new Date().toISOString(),results:{},provenance:{},states:Object.fromEntries(jobs.map(x=>[x.name,x.enabled?'Queued':'Disabled'])),jobs};
}

async function runSearch(s,signal,update){
 const jobs=s.jobs.filter(x=>x.enabled);let i=0;
 async function next(){while(i<jobs.length&&!signal.aborted){
  const p=jobs[i++],started=new Date().toISOString();s.states[p.name]='Searching';s.provenance[p.name]={started,query:s.mode==='family'?canonical(s.query):s.query};update();
  try{const v=await p.run(s.query,signal,s.mode);if(signal.aborted)return;if(!v||typeof v!=='object')throw Error('Invalid provider response');s.results[p.name]=v;s.states[p.name]=v.status||'Returned';}
  catch{if(signal.aborted)return;s.states[p.name]='Unavailable';}
  s.provenance[p.name].finished=new Date().toISOString();s.provenance[p.name].status=s.states[p.name];update();
 }}
 await Promise.all(Array.from({length:Math.min(3,jobs.length)},next));
 if(!signal.aborted)s.completed=new Date().toISOString();
}
function dataRows(s){const rows=s.jobs.map(p=>{const v=s.results[p.name];return {source:p.name,query:s.family||s.query,kind:s.mode==='hash'?'File reports':p.kind,count:countResult(v,s.mode),limit:v?.limit||null,status:s.states[p.name],reference:p.reference,retrieved_at:v?.retrieved_at||s.provenance[p.name]?.finished||'',started_at:s.provenance[p.name]?.started||'',detail:v?.detail||'',breakdown:v?.types?Object.entries(v.types).filter(([,n])=>n>0).map(([k,n])=>k+': '+n).join(' · '):''}});
 for(const source of [...new Set(s.docs.documents.map(x=>x.source))])rows.push({source,query:s.family,kind:'Indexed references',count:s.docs.documents.filter(x=>x.source===source).length,status:'Indexed',reference:s.docs.documents.find(x=>x.source===source&&x.status!=='Unverified link')?.url||'',reference_kind:'Document',breakdown:''});
 for(const source of [...new Set(s.files.map(x=>x.source))])rows.push({source,query:s.family||s.query,kind:'Published file indicators',count:s.files.filter(x=>x.source===source).length,status:'Indexed',reference:s.files.find(x=>x.source===source)?.reference||'',reference_kind:'Document',breakdown:''});
 for(const source of [...new Set(s.evidence.filter(x=>x.kind==='sample').map(x=>x.source))])rows.push({source,query:s.family||s.query,kind:'Imported file evidence',count:s.evidence.filter(x=>x.kind==='sample'&&x.source===source).length,status:'Imported',reference:'',breakdown:''});
 for(const source of [...new Set(s.imported.map(x=>x.provider))])rows.push({source,query:s.family||s.query,kind:'Imported reports',count:s.imported.filter(x=>x.provider===source).length,status:'Imported',reference:'',breakdown:''});return rows}
function dataset(s){const reviewed=s.files.map(x=>({source:x.source,digests:x.digests,family:x.family,type:x.file_type||'',platform:x.platform||'',date:x.first_seen||('Published '+x.publication_date),reference:x.reference,evidence:x.evidence,confidence:x.confidence,status:x.status}));return distinct([...reviewed,...sampleRows(s.evidence,s.imported)],x=>JSON.stringify([x.source,x.digests,x.family,x.reference,x.status])).filter(x=>(!s.filters.type||norm(x.type).includes(norm(s.filters.type)))&&(!s.filters.confidence||norm(x.confidence||'Unassessed')===norm(s.filters.confidence))&&(!s.filters.platform||norm(x.platform).includes(norm(s.filters.platform))))}
const reportSet=s=>distinct([...s.imported,...Object.values(s.results)].filter(x=>matchesHash(x,s.query)),x=>JSON.stringify([x.provider,x.digests,x.status,x.analysis_date,x.observed_date,x.reference,x.classification,x.stats]));
const inertIndicator=x=>String(x??'').replace(/https?:/ig,m=>m.toLowerCase()==='https:'?'hxxps:':'hxxp:').replace(/\./g,'[.]');
function exportSnapshot(s){return {version:VERSION,query:s.query,mode:s.mode,created:s.created,completed:s.completed||null,filters:s.filters,provenance:s.provenance,sources:dataRows(s),dataset:dataset(s),results:s.results,publications:publications(s),behaviors:behaviorRows(s),documented:s.docs,imported:s.imported,evidence:s.evidence}}


function publications(s){
 const merged=[...(s.results.Crossref?.items||[]).map(x=>({...x,source:'Crossref'})),...(s.results.DBLP?.items||[])];
 const rows=[],doiIndex=new Map(),titleIndex=new Map();
 for(const x of merged){
  const doi=str(x.doi).toLowerCase(),key=norm(x.title)+'|'+String(x.year||'');
  let i=doi?doiIndex.get(doi):undefined;
  if(i===undefined&&titleIndex.has(key)){const j=titleIndex.get(key);if(!doi||!rows[j].doi||str(rows[j].doi).toLowerCase()===doi)i=j}
  if(i===undefined){i=rows.length;rows.push({...x});}else{const r=rows[i];r.source=[...new Set(r.source.split(' / ').concat(x.source))].join(' / ');if(!r.doi&&doi)r.doi=x.doi;if(!r.authors&&x.authors)r.authors=x.authors;}
  if(doi)doiIndex.set(doi,i);if(!titleIndex.has(key))titleIndex.set(key,i);
 }
 const relevant=x=>String(x.relevance||'').startsWith('Family');
 return rows.filter(x=>(!s.filters.from||x.year>=Number(s.filters.from.slice(0,4)))&&(!s.filters.to||x.year<=Number(s.filters.to.slice(0,4)))).sort((a,b)=>Number(relevant(b))-Number(relevant(a))||(b.year||0)-(a.year||0));
}
function behaviorRows(s){
 const local=s.evidence.filter(x=>x.kind==='iob').map(x=>({behavior:x.value,category:x.category||'—',technique:'',source:x.source,evidence:x.evidence,reference:x.reference||'',scope:'Imported observation — unverified',date:x.date,confidence:x.confidence}));
 const documented=s.mode==='family'?(s.results['MITRE ATT&CK']?.techniques||[]).map(x=>({behavior:x.name,category:x.tactics,technique:x.id,source:x.source,evidence:x.software+' · '+x.software_id,reference:x.reference,scope:'Family-level documented technique — not a sample observation',date:x.modified,confidence:'Source documented'})):[];
 return distinct([...local,...documented],x=>JSON.stringify([x.behavior,x.category,x.technique,x.source,x.evidence,x.scope]));
}
function technicalRows(s){
 const docs=s.docs.documents.filter(x=>/cisa|cert|mitre|unit 42|securelist|microsoft|talos|eset|sophos|fortinet|trend micro|mandiant|check point|ncsc|europol|department of justice|any\.run/i.test(x.source));
 return [...docs.map(x=>({title:x.title,source:x.source,status:x.status,reference:x.url,date:'',scope:'Indexed reference'})),...(s.results.ThreatMiner?.items||[]).map(x=>({title:x.title,source:'ThreatMiner',status:'Report candidate — review relevance',reference:'',date:x.year,scope:'Live report index'}))];
}
function iocRows(s){return s.evidence.filter(x=>x.kind==='ioc'&&(!s.filters.ioc||norm(x.category).includes(norm(s.filters.ioc)))).map(x=>[x.category,inertIndicator(x.value),x.source,x.date,x.evidence,x.confidence])}
function csvRecords(s,section){
 if(section==='sources')return dataRows(s);
 if(section==='dataset')return dataset(s).map(x=>({source:x.source,md5:x.digests.md5||'',sha1:x.digests.sha1||'',sha256:x.digests.sha256||'',family:x.family,type:x.type,platform:x.platform,date:x.date,evidence:x.evidence||'',reference:x.reference||'',status:x.status,confidence:x.confidence}));
 if(section==='papers')return publications(s);
 if(section==='techniques')return [...(s.results['MITRE ATT&CK']?.techniques||[]).map(x=>({...x,scope:'Family-level documented relationship'})),...s.evidence.filter(x=>x.kind==='ttp').map(x=>({id:x.value,tactics:x.category,source:x.source,reference:x.reference,evidence:x.evidence,scope:'Imported — unverified'}))];
 if(section==='behaviors')return behaviorRows(s);
 if(section==='reports')return technicalRows(s);
 if(section==='providers')return reportSet(s).map(x=>({...x,digests:JSON.stringify(x.digests),stats:JSON.stringify(x.stats||{}),file:JSON.stringify(x.file||{})}));
 if(section==='indicators')return iocRows(s).map(([type,indicator,source,date,evidence,confidence])=>({type,indicator,source,date,evidence,confidence}));
 return [];
}
function csvText(rows){if(!rows.length)return '';const h=[...new Set(rows.flatMap(x=>Object.keys(x)))];return [h.map(csvCell).join(','),...rows.map(r=>h.map(k=>csvCell(r[k])).join(','))].join('\n')}
