
let mode='family',advanced=false,current=null,controller=null,seq=0;const local={reports:[],evidence:[]},enabled=new Set(registry.map(x=>x.name)),root=$('results');
for(const p of registry){const lab=E('label'),c=E('input');c.type='checkbox';c.checked=true;c.onchange=()=>c.checked?enabled.add(p.name):enabled.delete(p.name);lab.append(c,document.createTextNode(' '+p.name));$('sources').append(lab)}
function sync(){document.body.dataset.advanced=String(advanced);$('quick').setAttribute('aria-pressed',String(!advanced));$('advanced').setAttribute('aria-pressed',String(advanced));$('family').setAttribute('aria-pressed',String(mode==='family'));$('hash').setAttribute('aria-pressed',String(mode==='hash'));$('q').placeholder=mode==='hash'?'Enter MD5, SHA-1 or SHA-256':'Enter a malware family or alias'}
$('quick').onclick=()=>{advanced=false;sync()};$('advanced').onclick=()=>{advanced=true;sync()};$('family').onclick=()=>{mode='family';sync()};$('hash').onclick=()=>{mode='hash';sync()};
function resetHome(){
 controller?.abort();controller=null;seq++;current=null;
 mode='family';advanced=false;delete document.body.dataset.searched;
 for(const id of ['q','from','to','type','confidence','ioc','platform'])$(id).value='';
 for(const id of ['status','activeFilters'])$(id).textContent='';
 root.replaceChildren();
 for(const id of ['cancel','export','csv'])$(id).disabled=true;
 $('csvSection').value='sources';
 sync();
 if(typeof history!=='undefined'&&typeof location!=='undefined'&&location.hash)history.replaceState(null,'',location.pathname+location.search);
 if(typeof window!=='undefined')window.scrollTo(0,0);
 $('q').focus?.();
}
$('home').onclick=e=>{if(e.ctrlKey||e.metaKey||e.shiftKey||e.altKey||e.button>0)return;e.preventDefault();resetHome()};
$('search').onsubmit=async e=>{e.preventDefault();let p;try{p=parseQuery($('q').value,mode);if($('from').value&&$('to').value&&$('from').value>$('to').value)throw Error('Invalid date range.')}catch(err){$('status').textContent=err.message;return}
 controller?.abort();controller=new AbortController();const id=++seq,signal=controller.signal;mode=p.mode;sync();document.body.dataset.searched='true';current=makeSearch(p,enabled,local,{from:$('from').value,to:$('to').value,type:$('type').value,confidence:$('confidence').value,ioc:$('ioc').value,platform:$('platform').value});const s=current;root.replaceChildren();$('cancel').disabled=false;const active=Object.entries(s.filters).filter(([,v])=>v).map(([k,v])=>k+': '+v);$('activeFilters').textContent=active.length?'Active filters: '+active.join(' · '):'No local filters';
 const update=()=>{if(id!==seq||signal.aborted)return;const open=new Set([...root.querySelectorAll('details[data-key]')].filter(x=>x.open).map(x=>x.dataset.key));render(s,root,open);$('status').textContent=Object.values(s.states).filter(x=>x==='Queued'||x==='Searching').length+' provider requests pending';$('export').disabled=false;$('csv').disabled=false};update();await runSearch(s,signal,update);if(id===seq){update();$('status').textContent='Search completed · '+new Date().toLocaleTimeString();$('cancel').disabled=true}};
function save(name,body,type){const url=URL.createObjectURL(new Blob([body],{type}));const a=E('a');a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000)}
$('export').onclick=()=>{if(current)save('malware2cti-results.json',JSON.stringify(exportSnapshot(current),null,2),'application/json')};
$('csv').onclick=()=>{if(current){const section=$('csvSection').value;save('malware2cti-'+section+'.csv',csvText(csvRecords(current,section)),'text/csv')}};
$('cancel').onclick=()=>{controller?.abort();seq++;if(current){for(const k of Object.keys(current.states))if(['Queued','Searching'].includes(current.states[k]))current.states[k]='Cancelled';render(current,root)}$('status').textContent='Search cancelled';$('cancel').disabled=true};
$('import').onchange=async()=>{let accepted=0,rejected=0;for(const f of [...$('import').files].slice(0,20)){try{if(f.size>2000000)throw Error();const raw=JSON.parse(await f.text());if(($('provider').value==='MalwareBazaar'&&raw.query_status)||($('provider').value==='AlienVault OTX'&&(raw.indicators||raw.results))){const r=$('provider').value==='AlienVault OTX'?otxRecords(raw,$('declared').value):bazaarRecords(raw,$('declared').value);for(const x of r.reports){if(local.reports.length+local.evidence.length>=1000){rejected++;continue}local.reports.push(x);accepted++}rejected+=r.rejected;continue}for(const x of (Array.isArray(raw)?raw:[raw]).slice(0,100)){try{if(local.reports.length+local.evidence.length>=1000)throw Error();if(x.kind)local.evidence.push(importEvidence(x));else local.reports.push(importReport(x,x.provider||$('provider').value,$('declared').value));accepted++}catch{rejected++}}}catch{rejected++}}$('importStatus').textContent=accepted+' accepted · '+rejected+' rejected. Search again to refresh.'};
for(const p of PROVIDERS){const o=E('option',p);o.value=p;$('provider').append(o)}sync();
