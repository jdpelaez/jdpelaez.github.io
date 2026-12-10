/* Interface state and rendering. All untrusted fields are rendered as text. */
const $=id=>document.getElementById(id);
const E=(tag,txt,cls)=>{let n=document.createElement(tag);if(txt!==undefined)n.textContent=String(txt);if(cls)n.className=cls;return n};
const link=(url,txt)=>{try{let u=new URL(url);if(u.protocol!=='https:')throw Error();let a=E('a',txt);a.href=u.href;a.target='_blank';a.rel='noopener noreferrer';return a}catch{return E('span',txt)}};
const protectedEdition=!!document.querySelector('meta[name="malware2cti-protected"][content="true"]');
let mode='family',advanced=false,sequence=0,controller=null,localReports=[],localEvidence=[],last=null;
const cache=new Map();
const section=(title,desc)=>{let s=E('section',undefined,'panel');s.append(E('h2',title));if(desc)s.append(E('p',desc,'muted'));return s};
const note=(s,txt)=>s.append(E('p',txt,'muted'));
const table=(heads,rows)=>{let wrap=E('div',undefined,'tablewrap'),t=E('table'),h=E('thead'),tr=E('tr');for(const v of heads)tr.append(E('th',v));h.append(tr);t.append(h);let b=E('tbody');for(const row of rows){let r=E('tr');for(const v of row){let cell=E('td');if(typeof v==='object'&&v!==null)cell.append(v);else cell.textContent=String(v??'—');r.append(cell)}b.append(r)}t.append(b);wrap.append(t);return wrap};
function sync(){
 document.body.dataset.advanced=String(advanced);$('quick').setAttribute('aria-pressed',String(!advanced));$('advanced').setAttribute('aria-pressed',String(advanced));$('family').setAttribute('aria-pressed',String(mode==='family'));$('hash').setAttribute('aria-pressed',String(mode==='hash'));
 $('query').placeholder=mode==='family'?'Enter family or alias':'Enter MD5, SHA-1 or SHA-256';
 $('queryLabel').textContent=mode==='family'?'Malware family':'File digest';
 $('privacy').textContent=mode==='family'?'Searches enabled public metadata services.':'Searches enabled metadata providers. Use non-confidential digests only.';
 $('otxOption').hidden=!protectedEdition||mode!=='family';$('vtOption').hidden=mode!=='hash';$('mbOption').hidden=false;$('edition').textContent='';
}
function reset(){sequence++;controller?.abort();last=null;$('results').replaceChildren();$('status').textContent='';document.body.dataset.searched='false';$('export').disabled=true}
function setMode(m){if(mode!==m){mode=m;reset();$('query').value='';sync()}}
function localMatches(q){return localEvidence.filter(r=>sameFamily(r.family,q)&&withinDates(r.date,$('from').value,$('to').value))}
function evidenceSection(title,items,kind){
 let s=section(title+(items.length?' · '+items.length:''),items.length?'Session-only authorized corpus. Imported attribution is not independently verified.':null);if(!items.length)s.className='panel compact';
 if(items.length)s.append(table(kind==='sample'?['Identity','Source','Date / confidence','Evidence / reference']:['Value / category','Source','Date / confidence','Evidence / reference'],items.map(r=>[kind==='sample'?Object.entries(r.digests).map(([k,v])=>k.toUpperCase()+': '+v).join('\n'):[r.value,r.category].filter(Boolean).join(' · '),r.source,[r.date,r.confidence].filter(Boolean).join(' · '),[r.evidence,r.reference].filter(Boolean).join('\n')])));
 else note(s,'No local evidence imported. External coverage is not established by this count.');
 return s;
}
function renderFamily(r){
 const root=$('results');root.replaceChildren();let top=section(canonical(r.query),'Family / campaign context — not a file identity assertion.');
 if(r.index.families.length)for(const f of r.index.families)top.append(E('p','Aliases: '+(f.aliases.join(', ')||'None indexed')+' · '+f.id,'muted'));
 if(r.attack?.software?.length)note(top,'ATT&CK live software matches: '+r.attack.software.map(x=>x.name).join(', '));
 if(r.malpedia?.items?.length)top.append(table(['Malpedia family profile','Aliases'],r.malpedia.items.map(x=>[x.name,x.aliases.join(', ')])));
 if(r.ransomwarelive?.items?.length)top.append(table(['Ransomware.live group (not malware attribution)'],r.ransomwarelive.items.map(x=>[x.title])));else note(top,'Ransomware.live: '+(r.ransomwarelive?.status||'Not queried'));
 root.append(top);
 const samples=sampleRows(r.local,r.familyReports||[]);
 const publicRows=r.documentedFiles||[];
 const metadata=section('Sample Evidence','File records, defensive indicators and documentary context. Counts from different providers are not additive.');
 metadata.className='panel evidence-panel';
 const live=r.mbSummary,coverage=coverageDisplay(r);
 const kpis=E('div',undefined,'evidence-kpis');
 const metric=(value,label,detail)=>{const box=E('div',undefined,'evidence-kpi');box.append(E('strong',value),E('span',label),E('small',detail));return box};
 kpis.append(metric(Number.isSafeInteger(live?.count)?String(live.count)+(live.count===live.limit?'+':''):'—','MalwareBazaar file records','Returned tag records · not unique samples'),metric(Number.isSafeInteger(r.threatfox?.count)?String(r.threatfox.count):'—','ThreatFox indicators','IOC records · not sample counts'),metric(String(publicRows.length+samples.length),'Documented / imported records','Published and local evidence'));
 metadata.append(kpis);
 metadata.append(E('h3','Source overview'));
 const available=coverage.filter(x=>x.hasData),pending=coverage.filter(x=>!x.hasData);
 const renderCoverage=items=>{
  const result=table(['Source','Results','Breakdown','Status'],items.map(x=>{
   const name=E('div',undefined,'source-name');name.append(E('strong',x.source),link(x.url,'Documentation'));
   const state=E('div',undefined,'source-state');state.append(E('span',x.label,'status-pill '+x.tone));if(x.label!==x.status)state.append(E('small',x.status));
   return [name,x.result,x.types,state];
  }));
  result.className='tablewrap coverage-table';return result;
 };
 if(available.length)metadata.append(renderCoverage(available));else note(metadata,'No provider has returned counted evidence yet.');
 if(pending.length){const d=E('details',undefined,'evidence-details');d.dataset.evidenceKey='pending';d.append(E('summary','Other sources · '+pending.length+' (pending, unavailable or not queried)'),renderCoverage(pending));metadata.append(d)}
 note(metadata,'Query: '+canonical(r.query)+' · A dash means no count available, not zero.');
 const heads=['Source','MD5','SHA-1','SHA-256','Family','File type','First seen / date','Evidence / reference','Status / confidence'];
 const rows=[...publicRows.map(x=>[x.source,x.digests.md5||'—',x.digests.sha1||'—',x.digests.sha256||'—',x.family,x.file_type||'Not reported',x.first_seen||('Published '+x.publication_date),link(x.reference,x.evidence),[x.status,x.confidence].join(' · ')]),...samples.map(x=>[x.source,x.digests.md5||'—',x.digests.sha1||'—',x.digests.sha256||'—',x.family,x.type||'Not reported',x.date||'Not reported',x.reference||'—',[x.status,x.confidence].join(' · ')])];
 if(rows.length){const d=E('details',undefined,'evidence-details');d.dataset.evidenceKey='documented';d.append(E('summary','Published and imported file evidence · '+rows.length),table(heads,rows));metadata.append(d)}
 else note(metadata,'No individual published or imported file evidence for this family.');
 const liveDetails=E('details',undefined,'evidence-details');liveDetails.dataset.evidenceKey='live';
 liveDetails.append(E('summary','MalwareBazaar — live tag results'+(Number.isSafeInteger(live?.count)?' · '+live.count:'')));
 if(!live)note(liveDetails,'Waiting for provider response.');
 else if(live.status==='Live aggregate'||live.status==='No matching tag'){
  if(live.count){
   const t=table(['Date (UTC)','SHA-256 (short)','Type','Signature','Tags','Attribution'],live.rows.map(x=>[x.date||'Not reported',x.display_id||'—',x.type||'—',x.signature||'—',x.tags.join(', ')||'—',x.signature&&sameFamily(x.signature,live.family)?'Signature match':'Tag only — unverified']));
   t.className='tablewrap live-table';liveDetails.append(t);
  }else note(liveDetails,'No matching tag records returned.');
  note(liveDetails,'Retrieved '+live.retrieved_at+' · Maximum '+live.limit+' records per query. Display identifiers are abbreviated and non-unique. Tag matches do not establish family attribution.');
 }else note(liveDetails,live.status+(live.detail?' · '+live.detail:''));
 metadata.append(liveDetails);
 root.append(metadata);
 let t=section('TTPs — MITRE ATT&CK','Documented software relationships, not observed in a specific sample.');
 const ts=r.attack?.techniques||[];if(ts.length)t.append(table(['Technique','Tactic','Software / source','Reference'],ts.map(x=>[x.id+' · '+x.name,x.tactics,x.software+' · '+x.source,link(x.reference,x.id)])));
 else note(t,r.attackStatus||'Loading ATT&CK…');
 const imported=r.local.filter(x=>x.kind==='ttp');if(imported.length)t.append(evidenceSection('Imported technique evidence',imported,'ttp'));root.append(t,evidenceSection('Indicators of Compromise (IoCs)',r.local.filter(x=>x.kind==='ioc'),'ioc'),evidenceSection('Indicators of Behavior (IoBs)',r.local.filter(x=>x.kind==='iob'),'iob'));
 let papers=section('Scientific publications','Crossref bibliographic candidates; title matching is not full-text review.');
 const pp=(r.papers||[]).filter(x=>{const from=$('from').value,to=$('to').value;return (!from&&!to)||!!x.year&&(!from||x.year>=Number(from.slice(0,4)))&&(!to||x.year<=Number(to.slice(0,4))) });
 if(pp.length)papers.append(table(['Title / DOI','Authors','Venue / year','Relevance'],pp.map(x=>[link(x.reference,x.title+' · '+x.doi),x.authors,[x.venue,x.year].filter(Boolean).join(' · '),x.relevance])));
 else note(papers,r.paperStatus||'Loading Crossref…');root.append(papers);
 let docs=section('Technical reports · '+r.index.documents.length,'Inherited documentary references; pending links are explicitly marked.');
 if(r.index.documents.length)docs.append(table(['Source','Document','Status'],r.index.documents.map(x=>[x.source,link(x.url,x.title),x.status])));else note(docs,'No indexed document. Coverage is not exhaustive.');docs.append(E('h3','ThreatMiner — report candidates'));if(r.threatminer?.items?.length)docs.append(table(['Indexed report title','Year'],r.threatminer.items.map(x=>[x.title,x.year||'—'])));else note(docs,r.threatminer?.status||'Not queried');docs.append(E('h3','AlienVault OTX — report candidates'));if(r.otx?.items?.length)docs.append(table(['Pulse title','Year'],r.otx.items.map(x=>[x.title,x.year||'—'])));else note(docs,r.otx?.status||'Not queried');root.append(docs);
}
function renderProvider(r){
 let s=section(r.provider,r.status);if(r.detail)note(s,r.detail);
 if(r.stats&&Object.keys(r.stats).length){let grid=E('div',undefined,'metrics');for(const k of ['malicious','suspicious','harmless','undetected']){let m=E('div',undefined,'metric '+k);m.append(E('strong',r.stats[k]??'—'),E('span',k,'muted'));grid.append(m)}s.append(grid);const other=['timeout','failure','type-unsupported','confirmed-timeout'];note(s,'Other reported outcomes: '+other.filter(k=>r.stats[k]!==undefined).map(k=>k+' '+r.stats[k]).join(' · '));}
 if(r.classification)s.append(E('p','Classification: '+r.classification));
 if(r.digests)s.append(E('pre',Object.entries(r.digests).map(([k,v])=>k.toUpperCase()+': '+v).join('\n')));
 if(r.analysis_date)note(s,'Last analysis: '+r.analysis_date);if(r.retrieved_at)note(s,'Retrieved: '+r.retrieved_at);if(r.file)note(s,[r.file.type,Number.isSafeInteger(r.file.size)?r.file.size+' bytes':null,r.file.first_seen?'First submission '+r.file.first_seen:null,r.file.last_seen?'Last submission '+r.file.last_seen:null].filter(Boolean).join(' · '));
 if(r.observed_date)note(s,'First seen (source metadata): '+r.observed_date);if(r.tags?.length)note(s,'Tags: '+r.tags.join(', '));if(r.reference)note(s,'Declared reference: '+r.reference);
 if(r.digests)note(s,'Exact digest match is not a ground-truth verdict. No binary availability claim.');
 return s;
}
function renderHash(r){
 const root=$('results');root.replaceChildren();
 const ordered=['VirusTotal','ANY.RUN','Hybrid Analysis','Joe Sandbox','Recorded Future Triage','FileScan.IO','MalwareBazaar','CIRCL Hashlookup'];
 const visible=[...ordered,...PROVIDERS.filter(p=>!ordered.includes(p))];
 for(const p of visible){
  const found=r.reports.filter(x=>x.provider===p);const state=r.states[p];if(found.length){for(const x of found)root.append(renderProvider(x));if(state&&state.status!=='Live API — exact digest')root.append(renderProvider(state));}
  else if(state)root.append(renderProvider(state));
 }
 const c=correlate(r.reports,r.query),con=section('Consolidated results',c.reportCount+' exact-digest report(s) across '+c.providers.length+' declared provider(s).');
 if(c.conflicts.length)con.append(E('p','Identity conflict: '+c.conflicts.join(', '),'warning'));else note(con,'No conflicting digest values in matching reports. This does not independently verify their origin.');
 if(c.classifications.length)note(con,'Reported classifications: '+c.classifications.join(' · '));
 const e=r.corpus||[];if(e.length)con.append(evidenceSection('Corpus identity',e,'sample'));
 root.append(con);const pending=visible.filter(p=>!r.states[p]&&!r.reports.some(x=>x.provider===p));if(pending.length){const d=E('details');d.append(E('summary','Other providers · '+pending.length+' not queried'),E('p',pending.join(', ')+'. No live adapter enabled; authorized report import supported.','muted'));root.append(d)}
}
let evidenceOpen=new Map(),evidenceSearch=null;
function draw(){if(!last)return;
 if(evidenceSearch===last){for(const d of $('results').querySelectorAll('details[data-evidence-key]'))evidenceOpen.set(d.dataset.evidenceKey,d.open);}
 else {evidenceOpen=new Map();evidenceSearch=last;}
 last.mode==='family'?renderFamily(last):renderHash(last);
 for(const d of $('results').querySelectorAll('details[data-evidence-key]'))if(evidenceOpen.has(d.dataset.evidenceKey))d.open=evidenceOpen.get(d.dataset.evidenceKey);const root=$('results');const panels=Array.from(root.children).filter(x=>x.tagName==='SECTION');if(panels.length>1){const nav=E('nav',undefined,'result-nav');nav.setAttribute('aria-label','Result sections');panels.forEach((p,i)=>{p.id='result-section-'+i;const a=E('a',p.firstChild?.textContent?.split(' · ')[0]||'Result '+(i+1));a.href='#'+p.id;nav.append(a)});root.prepend(nav)}$('export').disabled=false}
function finish(id,fn){if(id===sequence){fn();draw()}}
async function search(e){
 e?.preventDefault();const q=$('query').value.trim();if($('from').value&&$('to').value&&$('from').value>$('to').value){reset();$('status').textContent='Start date must not be after end date.';return}if((mode==='hash'&&!digestType(q))||(mode==='family'&&(q.length<2||q.length>120))){reset();$('status').textContent='Enter a valid '+(mode==='hash'?'MD5, SHA-1 or SHA-256.':'family name.');return}
 controller?.abort();controller=new AbortController();const signal=controller.signal,id=++sequence,selected=mode;document.body.dataset.searched='true';$('status').textContent='Searching available sources…';
 if(selected==='family'){
 last={mode,query:q,utc:new Date().toISOString(),index:familyReferences(q),fileAdvisories:fileAdvisories(q,$('from').value,$('to').value),documentedFiles:documentedFileRecords(q,$('from').value,$('to').value),local:localMatches(q),familyReports:localReports.filter(r=>sameFamily(r.family,q)&&withinDates(r.analysis_date||r.observed_date,$('from').value,$('to').value)),ransomwarelive:{status:$('useRansomwareLive').checked?'Searching…':'Disabled'},otx:{status:!protectedEdition?'Private edition only':$('useOTX').checked?'Searching…':'Disabled'},threatfox:{status:$('useThreatFox').checked?'Searching…':'Disabled'},malpedia:{status:$('useMalpedia').checked?'Searching…':'Disabled'},threatminer:{status:$('useThreatMiner').checked?'Searching…':'Disabled'},mbSummary:$('useMB').checked?{status:'Searching…'}:{status:'Disabled'},attackStatus:$('useAttack').checked?'Loading ATT&CK…':'ATT&CK disabled',paperStatus:$('usePapers').checked?'Loading Crossref…':'Crossref disabled'};draw();
 const jobs=[];if($('useRansomwareLive').checked)jobs.push(contextLookup('ransomwarelive',q,signal).then(a=>finish(id,()=>last.ransomwarelive=a)).catch(()=>finish(id,()=>last.ransomwarelive={status:'Unavailable (network or schema)'})));if(protectedEdition&&$('useOTX').checked)jobs.push(contextLookup('otx',q,signal).then(a=>finish(id,()=>last.otx=a)).catch(()=>finish(id,()=>last.otx={status:'Unavailable (network or schema)'})));if($('useThreatFox').checked)jobs.push(threatfoxContext(q,signal).then(a=>finish(id,()=>last.threatfox=a)).catch(()=>finish(id,()=>last.threatfox={status:'Unavailable'})));if($('useMalpedia').checked)jobs.push(malpediaContext(q,signal).then(a=>finish(id,()=>last.malpedia=a)).catch(()=>finish(id,()=>last.malpedia={status:'Unavailable (server response or network)'})));if($('useThreatMiner').checked)jobs.push(threatminerContext(q,signal).then(a=>finish(id,()=>last.threatminer=a)).catch(()=>finish(id,()=>last.threatminer={status:'Unavailable (server response or network)'})));if($('useMB').checked)jobs.push(mbFamilyStats(q,signal).then(a=>finish(id,()=>{last.mbSummary=a})).catch(()=>finish(id,()=>last.mbSummary={status:'Unavailable',detail:'Network failure or inconsistent response'})));if($('useAttack').checked)jobs.push(attackLookup(q).then(a=>finish(id,()=>{last.attack=a;last.attackStatus=a.techniques.length?'':'No matching documented software techniques in returned data.'})).catch(()=>finish(id,()=>last.attackStatus='ATT&CK unavailable; indexed references remain.')));
 if($('usePapers').checked)jobs.push(papersLookup(q,signal).then(a=>finish(id,()=>{last.papers=a;last.paperStatus='No bibliographic candidates in returned results.'})).catch(()=>finish(id,()=>last.paperStatus='Crossref unavailable.')));
 await Promise.all(jobs);
 }else{
 const digest=q.toLowerCase();last={mode,query:digest,utc:new Date().toISOString(),reports:localReports.filter(r=>matchesHash(r,digest)&&withinDates(r.analysis_date||r.observed_date,$('from').value,$('to').value)),states:{},corpus:localEvidence.filter(x=>x.kind==='sample'&&matchesHash(x,digest)&&withinDates(x.date,$('from').value,$('to').value))};
 const jobs=[];
 const run=(provider,enabled,fn)=>{if(!enabled)return;last.states[provider]={provider,status:'Searching…'};jobs.push((async()=>{try{let key=provider+'|'+digest,hit=cache.get(key),r;if(hit&&Date.now()-hit.at<300000){r={...hit.r,detail:[hit.r.detail,'Session cache; original retrieval time preserved.'].filter(Boolean).join(' ')};}else{r=await fn(digest,signal);if(r.digests){if(cache.size>=50)cache.delete(cache.keys().next().value);cache.set(key,{at:Date.now(),r});}}finish(id,()=>{last.states[provider]=r;if(r.digests)last.reports.push(r)})}catch{finish(id,()=>last.states[provider]={provider,status:'Unavailable',detail:'Network failure, timeout or inconsistent response; not a negative result.'})}})())};
 run('VirusTotal',$('useVT').checked,vtLookup);run('MalwareBazaar',$('useMB').checked,mbLookup);run('CIRCL Hashlookup',$('useCircl').checked,circlLookup);draw();await Promise.all(jobs);
 }
 if(id===sequence)$('status').textContent='Search completed · '+new Date().toLocaleTimeString()+' · unavailable sources do not imply absence.';
}
function download(name,text,type){const u=URL.createObjectURL(new Blob([text],{type})),a=E('a');a.href=u;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(u),500)}
async function importFiles(files,kind){
 let added=0,rejected=0,duplicates=0;
 const provider=$('provider').value,family=$('importFamily').value;
 const all=Array.from(files);rejected+=Math.max(0,all.length-100);
 const add=(arr,r)=>{if(arr.some(a=>JSON.stringify(a)===JSON.stringify(r))){duplicates++;return}if(arr.length>=1000){rejected++;return}arr.push(r);added++};
 for(const f of all.slice(0,100)){
  try{
   if(f.size>2000000)throw Error('Too large');
   const x=JSON.parse(await f.text());
   if(kind==='report'&&provider==='MalwareBazaar'){
    const parsed=bazaarRecords(x,family);rejected+=parsed.rejected;for(const r of parsed.reports)add(localReports,r);continue;
   }
   if(kind==='report'&&provider==='AlienVault OTX'&&(Array.isArray(x?.indicators)||Array.isArray(x?.results))){const parsed=otxRecords(x,family);rejected+=parsed.rejected;for(const r of parsed.reports)add(localReports,r);continue;}
   const rows=Array.isArray(x)?x:[x];rejected+=Math.max(0,rows.length-100);
   for(const v of rows.slice(0,100)){try{if(kind==='report')add(localReports,importReport(v,provider,family));else add(localEvidence,importEvidence(v))}catch{rejected++}}
  }catch{rejected++}
 }
 $('importStatus').textContent=added+' added · '+duplicates+' duplicates · '+rejected+' rejected · '+localReports.length+' reports / '+localEvidence.length+' evidence records in session. Run Search to refresh.';
}
$('form').onsubmit=search;$('family').onclick=()=>setMode('family');$('hash').onclick=()=>setMode('hash');$('quick').onclick=()=>{advanced=false;$('from').value='';$('to').value='';sync()};$('advanced').onclick=()=>{advanced=true;sync()};
$('export').onclick=()=>{if(last)download('malware2cti-investigation.json',JSON.stringify({version:VERSION,...last},null,2),'application/json')};
$('exportCsv').onclick=()=>{if(!last)return;const rows=last.mode==='family'?[...last.local,...last.familyReports,...(last.documentedFiles||[])]:last.reports;const keys=['kind','provider','family','source','status','digests','classification','observed_date','analysis_date','publication_date','first_seen','file_type','confidence','file','tags','value','reference','evidence'];download('malware2cti-evidence.csv',[keys.join(','),...rows.map(r=>keys.map(k=>csvCell(typeof r[k]==='object'?JSON.stringify(r[k]):r[k])).join(','))].join('\r\n'),'text/csv')};
$('reports').onchange=e=>importFiles(e.target.files,'report');$('evidence').onchange=e=>importFiles(e.target.files,'evidence');$('clearLocal').onclick=()=>{localReports=[];localEvidence=[];cache.clear();reset();$('importStatus').textContent='Session evidence cleared.'};
$('calculate').onclick=()=>{const out=$('metricResult');out.replaceChildren();if(!$('groundTruth').checked){note(out,'Confirm validated ground truth before calculating accuracy metrics.');return}try{const vals=['tp','fp','fn'].map(id=>{const s=$(id).value.trim();if(!/^\d+$/.test(s))throw Error();return Number(s)});const m=metrics(...vals);note(out,$('method').value+' · '+Object.entries(m).map(([k,v])=>k+': '+(v===null?'undefined':(v*100).toFixed(2)+'%')).join(' · '));}catch{note(out,'Enter valid non-negative integer counts.')}};
for(const p of PROVIDERS){const o=E('option',p);o.value=p;$('provider').append(o)}
const sc=$('sourceCatalog');sc.append(table(['API','Integration / access','Documentation'],EVIDENCE_SOURCES.map(([p,c,u])=>[p,c,link(u,'Provider documentation')])));sc.append(table(['Provider','Access / capability'],[['VirusTotal','Exact-hash API; public endpoint subject to quota'],['CIRCL Hashlookup','Public known-file metadata; production availability unverified'],['MITRE ATT&CK','Bundled references + live STIX candidate adapter'],['Crossref','Public bibliographic candidate adapter'],['MalwareBazaar','Live bounded tag result metadata, exact-hash API and native JSON import; requires server key'],...SOURCES.filter(s=>!['VirusTotal','CIRCL Hashlookup','MITRE ATT&CK','MalwareBazaar'].includes(s.name)).map(s=>[s.name,REFERENCES.some(r=>r.source===s.id)?'Inherited document index; not a live API':'Authorized report/evidence import only'])]));
sync();
