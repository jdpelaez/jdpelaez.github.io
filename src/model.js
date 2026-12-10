/* Evidence model and pure research functions. No networking. */
const VERSION='1.0.10';
const PROVIDERS=['VirusTotal','ANY.RUN','Hybrid Analysis','Joe Sandbox','Recorded Future Triage','FileScan.IO','MalwareBazaar','CIRCL Hashlookup','Malpedia','ThreatFox','ThreatMiner','AlienVault OTX','Other'];
const norm=s=>String(s??'').trim().toLowerCase().replace(/[^a-z0-9]+/g,' ').trim();
const str=(v,n=250)=>typeof v==='string'?v.trim().slice(0,n):'';
const digestType=h=>typeof h==='string'&&/^[a-f0-9]+$/i.test(h)?({32:'md5',40:'sha1',64:'sha256'}[h.length]||null):null;
const canonical=q=>FAMILIES.find(f=>[f.name,...f.aliases].some(a=>norm(a)===norm(q)))?.name||str(q,120);
const sameFamily=(a,b)=>!!norm(a)&&norm(canonical(a))===norm(canonical(b));
const sourceName=id=>SOURCES.find(s=>s.id===id)?.name||id;
const distinct=(items,key)=>[...new Map(items.map(x=>[key(x),x])).values()];
function familyReferences(q){
 const f=FAMILIES.filter(x=>sameFamily(x.name,q));
 const rows=REFERENCES.filter(x=>sameFamily(x.family,q)).map(x=>({...x,source:sourceName(x.source),status:x.unverified?'Unverified link':'Indexed document'}));
 return {families:f,documents:distinct([...rows,...f.map(x=>({source:'MITRE ATT&CK',title:x.name+' software profile '+x.id,url:'https://attack.mitre.org/software/'+x.id+'/',status:'Indexed document'}))],x=>x.url)};
}
function getDigests(raw,id){
 const out={};for(const k of ['md5','sha1','sha256']){if(raw[k]===undefined||raw[k]===null||raw[k]==='')continue;if(digestType(raw[k])!==k)throw Error('Invalid '+k);out[k]=raw[k].toLowerCase();}
 if(digestType(id)==='sha256'){if(out.sha256&&out.sha256!==id.toLowerCase())throw Error('Conflicting SHA-256');out.sha256=id.toLowerCase();}
 if(!Object.keys(out).length)throw Error('Explicit digest required');
 return out;
}
const matchesHash=(r,q)=>!!digestType(q)&&Object.values(r.digests||{}).includes(q.toLowerCase());
function importReport(obj,provider,family){
 if(!obj||typeof obj!=='object'||Array.isArray(obj)||!PROVIDERS.includes(provider))throw Error('Unsupported report');
 let native=provider==='VirusTotal'&&obj.data?.type==='file'&&obj.data.attributes&&typeof obj.data.attributes==='object';
 let a=native?obj.data.attributes:obj;const digests=getDigests(a.digests||a,native?obj.data.id:undefined);
 const counts=native?a.last_analysis_stats:a.stats;const stats={};for(const k of ['malicious','suspicious','harmless','undetected','timeout','failure','type-unsupported','confirmed-timeout']){let n=counts?.[k];if(Number.isSafeInteger(n)&&n>=0)stats[k]=n}
 const cls=native?a.popular_threat_classification?.suggested_threat_label:a.classification;
 const iso=n=>typeof n==='number'&&Number.isFinite(n)&&n>0&&n<253402300800?new Date(n*1000).toISOString():str(n,40);
 return {provider,digests,family:str(family||a.family,120),classification:str(cls),analysis_date:iso(native?a.last_analysis_date:a.analysis_date),stats,reference:str(a.reference,500),status:'Imported — origin unverified'};
}
function importEvidence(obj){
 if(!obj||typeof obj!=='object'||Array.isArray(obj))throw Error('Evidence object required');
 const kind=str(obj.kind,20);if(!['sample','ioc','iob','ttp'].includes(kind))throw Error('Unknown evidence kind');
 const family=str(obj.family,120),source=str(obj.source,150),evidence=str(obj.evidence,1000);if(!family||!source||!evidence)throw Error('Family, source and evidence required');
 const r={kind,family,source,evidence,reference:str(obj.reference,500),date:str(obj.date,40),confidence:str(obj.confidence,30)||'Unassessed',status:'Imported — origin unverified'};
 if(kind==='sample'){r.digests=getDigests(obj.digests||obj);r.file_type=str(obj.file_type,100)}
 else {r.value=str(obj.value,500);if(!r.value)throw Error('Value required');r.category=str(obj.category,80);if(kind==='ttp'&&!/^T\d{4}(?:\.\d{3})?$/.test(r.value))throw Error('Invalid ATT&CK ID');}
 return r;
}
function correlate(reports,q){
 const rows=reports.filter(r=>matchesHash(r,q));const identities={};for(const k of ['md5','sha1','sha256'])identities[k]=[...new Set(rows.map(r=>r.digests[k]).filter(Boolean))];
 return {reportCount:rows.length,providers:[...new Set(rows.map(r=>r.provider))],identities,conflicts:Object.keys(identities).filter(k=>identities[k].length>1),classifications:[...new Set(rows.map(r=>r.classification).filter(Boolean))]};
}
function metrics(tp,fp,fn){
 if([tp,fp,fn].some(x=>!Number.isSafeInteger(x)||x<0))throw Error('Counts must be non-negative integers');
 return {precision:tp+fp?tp/(tp+fp):null,recall:tp+fn?tp/(tp+fn):null,f1:2*tp+fp+fn?2*tp/(2*tp+fp+fn):null};
}
function csvCell(v){let s=String(v??'');if(/^\s*[=+\-@]|^[\t\r\n]/.test(s))s="'"+s;return '"'+s.replace(/"/g,'""')+'"';}
function validDate(v){return /^\d{4}-\d{2}-\d{2}/.test(v||'')?v.slice(0,10):''}
function withinDates(date,from,to){let d=validDate(date);return (!from&&!to)||!!d&&(!from||d>=from)&&(!to||d<=to)}

/* Parse already-obtained MalwareBazaar metadata only. No external requests or binary links. */
function bazaarRecords(payload,declaredFamily=''){
 if(!payload||typeof payload!=='object')throw Error('Expected JSON metadata');
 if(payload.query_status!==undefined&&payload.query_status!=='ok')throw Error('Source returned non-success status');
 const list=Array.isArray(payload)?payload:Array.isArray(payload.data)?payload.data:[payload];
 if(list.length>100)throw Error('Maximum 100 metadata records per file');
 const reports=[];let rejected=0;
 for(const x of list){
  try{
   if(!x||typeof x!=='object'||Array.isArray(x))throw Error('Invalid row');
   const d=getDigests({md5:x.md5_hash??x.md5,sha1:x.sha1_hash??x.sha1,sha256:x.sha256_hash??x.sha256});
   const signature=str(x.signature,120),provided=str(declaredFamily,120);
   const tags=Array.isArray(x.tags)?x.tags.filter(t=>typeof t==='string').slice(0,20).map(t=>str(t,80)):[];
   const family=signature||provided;
   const sourceDate=str(x.first_seen,40),fileType=str(x.file_type,100);
   const r={provider:'MalwareBazaar',digests:d,family,classification:signature,analysis_date:'',observed_date:sourceDate,stats:{},file:{type:fileType,size:Number.isSafeInteger(x.file_size)&&x.file_size>=0?x.file_size:null},tags,reference:'MalwareBazaar metadata provided by researcher',status:'Imported — origin unverified',detail:provided&&signature&&!sameFamily(provided,signature)?'Declared family differs from source signature; retained source signature.':signature?'Family attribution from imported signature.':'No source signature; family label is researcher-declared.'};
   reports.push(r);
  }catch{rejected++}
 }
 return {reports,rejected};
}

/* Parse a locally supplied OTX pulse as separate, unverified file-indicator mentions.
   The investigator must explicitly label the family. Never infer identity across hashes. */
function otxRecords(payload,declaredFamily=''){
 const family=str(declaredFamily,120);
 if(!family)throw Error('Explicit family label required for OTX pulse import');
 const pulses=Array.isArray(payload?.results)?payload.results:[payload];
 if(pulses.length>25)throw Error('Maximum 25 pulses per file');
 const reports=[];let rejected=0,seen=0;
 const alg={'FileHash-MD5':'md5','FileHash-SHA1':'sha1','FileHash-SHA256':'sha256'};
 for(const pulse of pulses){
  if(!Array.isArray(pulse?.indicators))throw Error('Invalid pulse indicators');
  const title=str(pulse.name,150)||'Untitled pulse';
  for(const item of pulse.indicators){
   const type=alg[item?.type];if(!type){rejected++;continue}
   if(++seen>100){rejected++;continue}
   try{
    if(digestType(item.indicator)!==type)throw Error('Invalid hash');
    const digests=getDigests({[type]:item.indicator});
    reports.push({provider:'AlienVault OTX',digests,family,classification:'',stats:{},analysis_date:'',observed_date:str(item.created||pulse.created,40),reference:'Researcher-provided OTX pulse: '+title,status:'Imported — origin unverified',detail:'Single file-indicator mention; researcher-declared family. No inferred file identity or independent attribution.'});
   }catch{rejected++}
  }
 }
 return {reports,rejected};
}

function sampleRows(local,reports){
 const rows=[...local.filter(x=>x.kind==='sample').map(x=>({source:x.source,digests:x.digests,family:x.family,type:x.file_type||'',date:x.date,reference:[x.reference,x.evidence].filter(Boolean).join('\n'),status:x.status,confidence:x.confidence||'Unassessed'})),...reports.map(x=>({source:x.provider,digests:x.digests,family:x.family,type:x.file?.type||'',date:x.observed_date||x.analysis_date||'',reference:x.reference||'',status:x.status,confidence:'Unassessed'}))];
 return distinct(rows,r=>JSON.stringify([r.source,r.digests,r.family,r.type,r.date,r.reference,r.status,r.confidence]));
}

function fileAdvisories(q,from='',to=''){return FILE_ADVISORIES.filter(r=>sameFamily(r.family,q)&&withinDates(r.publication_date,from,to))}

function documentedFileRecords(q,from='',to=''){
 return DOCUMENTED_FILE_RECORDS.filter(x=>sameFamily(x.family,q)&&withinDates(x.publication_date,from,to)).map(x=>({...x,digests:getDigests(x.digests)}));
}


const EVIDENCE_SOURCES=[
 ['MalwareBazaar','Live tag metadata','https://bazaar.abuse.ch/api/'],
 ['ANY.RUN','Report import; live access not configured','https://any.run/api-documentation/'],
 ['Recorded Future Triage','Report import; live access not configured','https://tria.ge/'],
 ['VirusTotal Intelligence','Premium entitlement not established','https://docs.virustotal.com/docs/virustotal-intelligence-introduction'],
 ['ThreatFox','Live bounded defensive IOC summary','https://threatfox.abuse.ch/api/'],
 ['Malpedia','Public family profiles','https://malpedia.caad.fkie.fraunhofer.de/usage/api'],
 ['AlienVault OTX','Protected report candidate search; requires own authorized key','https://otx.alienvault.com/api'],
 ['CISA StopRansomware','Documentary advisory references','https://www.cisa.gov/stopransomware'],
 ['Ransomware.live','Live group catalogue adapter; indexed group context','https://www.ransomware.live/'],
 ['ThreatMiner','Public report index','https://www.threatminer.org/api.php'],
 ['Hybrid Analysis','Authorized report import; API access not established','https://www.hybrid-analysis.com/docs/api/v2'],
 ['Joe Sandbox','Authorized report import; API access not established','https://www.joesandbox.com/'],
 ['FileScan.IO','Authorized report import; API access not established','https://www.filescan.io/']
];
function sourceCoverage(r){
 const reports=r.familyReports||[], docs=r.index?.documents||[];
 return EVIDENCE_SOURCES.map(([source,capability,url])=>{
  const n=reports.filter(x=>x.provider===source).length;
  let status=/not configured|not established/i.test(capability)?'Access not established / import only':'Not queried',files='Unknown',types='—',other='—';
  if(source==='MalwareBazaar'){
   const v=r.mbSummary;status=v?.status||'Not queried';
   if(Number.isSafeInteger(v?.count)){files=String(v.count)+(v.count===v.limit?' (cap)':'');types=Object.entries(v.types||{}).filter(([k,n])=>n>0).map(([k,n])=>k+': '+n).join('; ')||'—'}
  }
  if(source==='ThreatFox'){
   const v=r.threatfox;status=v?.status||'Not queried';
   if(Number.isSafeInteger(v?.count)){other=v.count+' IOC records'+(v.count===v.limit?' (cap)':'');types=Object.entries(v.types||{}).filter(([k,n])=>n>0).map(([k,n])=>k+': '+n).join('; ')||'—'}
  }
  if(source==='Malpedia'){status=r.malpedia?.status||'Not queried';if(Array.isArray(r.malpedia?.items))other=r.malpedia.items.length+' family profiles'}
  if(source==='ThreatMiner'){status=r.threatminer?.status||'Not queried';if(Array.isArray(r.threatminer?.items))other=r.threatminer.items.length+' report references'}
  if(source==='CISA StopRansomware'){const m=docs.filter(x=>/cisa/i.test(x.source));status=m.length?'Indexed advisory references':'No indexed advisory';other=m.length+' references'}
  if(source==='Ransomware.live'){const m=docs.filter(x=>/ransomware\.live/i.test(x.source));status=r.ransomwarelive?.status||'Not queried';other=m.length+' indexed references'+(Array.isArray(r.ransomwarelive?.items)?' · '+r.ransomwarelive.items.length+' group matches':'')}
  if(source==='AlienVault OTX'){status=r.otx?.status||'Not queried';if(Array.isArray(r.otx?.items))other=r.otx.items.length+' report candidates'}
  return {source,capability,url,status,files,types,other,imported:n,query:canonical(r.query||'')};
 });
}

function coverageDisplay(r){
 return sourceCoverage(r).map(x=>{
  let tone='neutral',label=x.status;
  if(/^Live\b/i.test(x.status)){tone='live';label='Live'}
  else if(/Indexed advisory/i.test(x.status)){tone='indexed';label='Indexed'}
  else if(/No (matching|exact|report|IOC)/i.test(x.status)){tone='neutral';label='No match'}
  else if(/Unavailable|Rate limited|Access rejected|Not configured/i.test(x.status)){tone='warning'}
  else if(/Searching/i.test(x.status)){label='Searching…'}
  else if(/Access not established/i.test(x.status)){label='Import only'}
  else if(/Private edition/i.test(x.status)){label='Sign-in only'}
  const hasData=x.files!=='Unknown'||x.other!=='—'||x.imported>0;
  let result=x.files!=='Unknown'?x.files+' file records':x.other!=='—'?x.other:'—';
  if(x.imported)result+=(result==='—'?'': ' · ')+x.imported+' imported reports';
  if(result.startsWith('—')&&x.imported)result=result.slice(1).trim();
  return {...x,tone,label,hasData,result};
 });
}
