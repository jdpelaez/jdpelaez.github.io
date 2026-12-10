// Malware2CTI private research edition. No credential belongs in this file.
const UI='https://raw.githubusercontent.com/jdpelaez/jdpelaez.github.io/2d387fdcc27f22f4e3565f43eb64eac5a1080649/malware2cti/';
const CURRENT=UI+'index.html';
const PREVIEW=UI+'preview/index.html';
const VT='https://www.virustotal.com/api/v3/files/';
const MB='https://mb-api.abuse.ch/api/v1/';
const PUBLIC_ORIGIN='https://jdpelaez.github.io';
const HEADERS={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Referrer-Policy':'no-referrer','X-Frame-Options':'DENY'};
function json(status,value,extra={}){return new Response(JSON.stringify(value),{status,headers:{...HEADERS,'Content-Type':'application/json; charset=utf-8',...extra}})}
function text(status,value,extra={}){return new Response(value,{status,headers:{...HEADERS,'Content-Type':'text/plain; charset=utf-8',...extra}})}
const digestType=h=>typeof h==='string'&&/^[a-f0-9]+$/i.test(h)?({32:'md5',40:'sha1',64:'sha256'}[h.length]||null):null;
async function equal(a,b){const enc=new TextEncoder();const x=new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode(a)));const y=new Uint8Array(await crypto.subtle.digest('SHA-256',enc.encode(b)));let d=0;for(let i=0;i<x.length;i++)d|=x[i]^y[i];return d===0}
async function authorized(request,env){
 const auth=request.headers.get('Authorization')||'';
 if(!auth.startsWith('Basic ')||auth.length>1024)return false;
 try{return await equal(atob(auth.slice(6)),'researcher:'+env.RESEARCH_PASSWORD)}catch{return false}
}
function normalizeReport(payload,hash){
 const data=payload?.data,a=data?.attributes;
 if(data?.type!=='file'||!a||typeof a!=='object')throw Error('Invalid report');
 const digests={};
 for(const k of ['md5','sha1','sha256']){
  if(a[k]===undefined)continue;
  if(digestType(a[k])!==k)throw Error('Invalid digest');
  digests[k]=a[k].toLowerCase();
 }
 if(digestType(data.id)==='sha256'){
  const id=data.id.toLowerCase();if(digests.sha256&&digests.sha256!==id)throw Error('Conflicting identity');digests.sha256=id;
 }
 if(digests[digestType(hash)]!==hash)throw Error('Digest mismatch');
 const stats={};for(const k of ['malicious','suspicious','harmless','undetected','timeout','failure','type-unsupported','confirmed-timeout']){
  const n=a.last_analysis_stats?.[k];if(Number.isSafeInteger(n)&&n>=0)stats[k]=n;
 }
 const iso=timestamp=>typeof timestamp==='number'&&Number.isFinite(timestamp)&&timestamp>0&&timestamp<253402300800?new Date(timestamp*1000).toISOString():null;
 const analysis_date=iso(a.last_analysis_date);
 const file={size:Number.isSafeInteger(a.size)&&a.size>=0?a.size:null,type:typeof a.type_description==='string'?a.type_description.slice(0,160):null,first_seen:iso(a.first_submission_date),last_seen:iso(a.last_submission_date)};
 const label=a.popular_threat_classification?.suggested_threat_label;
 return {source:'VirusTotal',retrieved_at:new Date().toISOString(),digests,stats,analysis_date,file,classification:typeof label==='string'?label.slice(0,200):null};
}

async function readDigest(request,familyMode=false){
 if(!/^application\/json(?:;|$)/i.test(request.headers.get('Content-Type')||''))return {status:415,error:'JSON required'};
 if(Number(request.headers.get('Content-Length')||0)>256)return {status:413,error:'Request too large'};
 const reader=request.body?.getReader();if(!reader)return {status:400,error:'Missing input'};
 let chunks=[],size=0;for(;;){const {done,value}=await reader.read();if(done)break;size+=value.byteLength;if(size>256){await reader.cancel();return {status:413,error:'Request too large'}}chunks.push(value)}
 let raw=new Uint8Array(size),offset=0;for(const c of chunks){raw.set(c,offset);offset+=c.byteLength}
 let body;try{body=JSON.parse(new TextDecoder().decode(raw))}catch{return {status:400,error:'Invalid JSON'}}
 if(familyMode){if(!body||Object.keys(body).length!==1||typeof body.family!=='string'||! /^[A-Za-z0-9][A-Za-z0-9 ._-]{1,79}$/.test(body.family))return {status:400,error:'One valid family label required'};return {family:body.family};}
 if(!body||Object.keys(body).length!==1||!digestType(body.hash))return {status:400,error:'One valid file digest required'};
 return {hash:body.hash.toLowerCase()};
}
function normalizeMB(payload,hash){
 if(payload?.query_status!=='ok'||!Array.isArray(payload.data))throw Error('Invalid metadata');
 const k=digestType(hash),field={md5:'md5_hash',sha1:'sha1_hash',sha256:'sha256_hash'}[k];
 const row=payload.data.find(x=>typeof x?.[field]==='string'&&x[field].toLowerCase()===hash);
 if(!row)throw Error('Digest mismatch');
 const safe=(v,n)=>typeof v==='string'?v.slice(0,n):null;
 return {source:'MalwareBazaar',digests:{[k]:hash},classification:safe(row.signature,120),observed_date:safe(row.first_seen,40),file:{type:safe(row.file_type,100),size:Number.isSafeInteger(row.file_size)&&row.file_size>=0?row.file_size:null},retrieved_at:new Date().toISOString()};
}
// Public display metadata only. Never return complete sample identifiers or arbitrary upstream fields.
function mbDisplayLabel(value){
 if(typeof value!=='string')return null;
 const s=value.trim();
 return /^[A-Za-z0-9][A-Za-z0-9 ._+()-]{0,39}$/.test(s)&&!/[a-f0-9]{12,}/i.test(s)&&!/\b(?:www\.|https?\b)/i.test(s)?s:null;
}
function mbDisplayRow(item){
 const d=typeof item.first_seen==='string'&&/^\d{4}-\d{2}-\d{2}(?:[ T]\d{2}:\d{2}:\d{2}Z?)?$/.test(item.first_seen)?item.first_seen.slice(0,10):null;
 const h=typeof item.sha256_hash==='string'&&digestType(item.sha256_hash)==='sha256'?item.sha256_hash.slice(0,4).toLowerCase()+'…':null;
 const tags=Array.isArray(item.tags)?[...new Set(item.tags.slice(0,30).map(mbDisplayLabel).filter(Boolean))].slice(0,12):[];
 return {date:d,display_id:h,type:mbDisplayLabel(item.file_type),signature:mbDisplayLabel(item.signature),tags};
}
function summarizeMB(payload,family){
 const types={'Windows executable':0,'ELF':0,'Other':0,'Unknown':0};
 const base={source:'MalwareBazaar',family,limit:50,retrieved_at:new Date().toISOString()};
 if(['tag_not_found','no_results'].includes(payload?.query_status))return {...base,status:'No matching tag',count:0,types,rows:[]};
 if(payload?.query_status!=='ok'||!Array.isArray(payload.data)||payload.data.length>50)throw Error('Invalid aggregate response');
 for(const item of payload.data){
  if(!item||typeof item!=='object'||Array.isArray(item))throw Error('Invalid record');
  const t=typeof item.file_type==='string'?item.file_type.toLowerCase():'';
  const group=['exe','dll','pe','pe32','pe64','sys'].includes(t)?'Windows executable':t==='elf'?'ELF':t?'Other':'Unknown';
  types[group]++;
 }
 return {...base,status:'Live aggregate',count:payload.data.length,types,rows:payload.data.map(mbDisplayRow)};
}

const CONTEXT_PROVIDERS=['malpedia','threatminer','threatfox','ransomwarelive','otx'];
const contextLabel=v=>typeof v==='string'?v.replace(/[a-f0-9]{12,}/ig,'[redacted]').replace(/https?:\/\/\S+/ig,'[link omitted]').trim().slice(0,200):'';
const familyNorm=s=>String(s??'').toLowerCase().replace(/[^a-z0-9]/g,'');
let profileCache=null;
function normalizeProfiles(payload){
 if(!payload||typeof payload!=='object'||Array.isArray(payload))throw Error('Invalid profile index');
 const entries=Object.entries(payload).filter(([id,v])=>v&&typeof v==='object'&&typeof v.common_name==='string');
 if(!entries.length)throw Error('Unexpected profile schema');
 return entries.map(([id,v])=>({name:contextLabel(v.common_name),aliases:(Array.isArray(v.alt_names)?v.alt_names:[]).slice(0,20).map(contextLabel).filter(Boolean)})).filter(x=>x.name);
}
function profileMatches(items,family){const key=familyNorm(family);return items.filter(x=>[x.name,...x.aliases].some(v=>familyNorm(v)===key)).slice(0,20)}
function normalizeReports(payload){
 if(String(payload?.status_code)==='404')return [];
 if(String(payload?.status_code)!=='200'||!Array.isArray(payload.results))throw Error('Unexpected report schema');
 return [...new Map(payload.results.slice(0,30).map(x=>({title:contextLabel(x?.filename),year:/^\d{4}$/.test(String(x?.year))?String(x.year):''})).filter(x=>x.title).map(x=>[x.title+'|'+x.year,x])).values()];
}
function summarizeFox(payload){
 const types={'IP / port':0,'Domain':0,'URL':0,'File hash':0,'Other':0};
 if(['no_result','no_results','malware_not_found'].includes(payload?.query_status))return {status:'No IOC records returned',count:0,limit:50,types};
 if(payload?.query_status!=='ok'||!Array.isArray(payload.data)||payload.data.length>50)throw Error('Unexpected IOC schema');
 for(const item of payload.data){const t=item?.ioc_type;types[t==='ip:port'||t==='ip'?'IP / port':t==='domain'?'Domain':t==='url'?'URL':t==='md5_hash'||t==='sha256_hash'||t==='sha1_hash'?'File hash':'Other']++}
 return {status:'Live IOC summary',count:payload.data.length,limit:50,types};
}
async function boundedJSON(url,options={},max=12000000){
 const r=await fetch(url,{...options,redirect:'manual',signal:AbortSignal.timeout(18000)});
 if(!r.ok)return {status:r.status,body:null};
 if(Number(r.headers.get('Content-Length')||0)>max)throw Error('Response too large');
 const reader=r.body?.getReader();if(!reader)throw Error('Missing response');
 const decoder=new TextDecoder();let size=0,txt='';for(;;){const {done,value}=await reader.read();if(done)break;size+=value.byteLength;if(size>max){await reader.cancel();throw Error('Response too large')}txt+=decoder.decode(value,{stream:true})}txt+=decoder.decode();return {status:r.status,body:JSON.parse(txt)};
}
let ransomGroupCache=null;
function normalizeRansomGroups(payload){
 const list=Array.isArray(payload)?payload:payload?.groups;
 if(!Array.isArray(list))throw Error('Unexpected group catalogue schema');
 if(list.length>10000)throw Error('Too many groups');
 const items=list.map(x=>typeof x==='string'?x:x?.name||x?.group||x?.group_name).filter(x=>typeof x==='string'&&x.trim()).map(contextLabel).filter(Boolean);
 if(list.length&&!items.length)throw Error('Group names missing');
 return [...new Set(items)];
}
function normalizeOTXPulses(payload){
 if(!Array.isArray(payload?.results))throw Error('Unexpected OTX search schema');
 return [...new Map(payload.results.slice(0,25).map(x=>({title:contextLabel(x?.name),year:/^\d{4}-\d{2}-\d{2}/.test(String(x?.created))?String(x.created).slice(0,4):''})).filter(x=>x.title).map(x=>[x.title+'|'+x.year,x])).values()];
}
async function contextProvider(provider,family,env){
 const base={provider,family,retrieved_at:new Date().toISOString()};
 if(provider==='ransomwarelive'){
  if(!ransomGroupCache||Date.now()-ransomGroupCache.at>600000){
   const r=await boundedJSON('https://api.ransomware.live/v2/groups',{headers:{Accept:'application/json'}},6000000);
   if(r.status!==200)return {error:r.status===429?429:502,code:'RANSOMWARELIVE_UPSTREAM_'+r.status};
   ransomGroupCache={at:Date.now(),items:normalizeRansomGroups(r.body)};
  }
  const key=familyNorm(family);
  const items=ransomGroupCache.items.filter(n=>familyNorm(n)===key).slice(0,20).map(title=>({title,year:''}));
  return {...base,retrieved_at:new Date(ransomGroupCache.at).toISOString(),status:items.length?'Live group-name match (not sample attribution)':'No exact group-name match',items};
 }
 if(provider==='otx'){
  const key=env.OTX_API_KEY;if(typeof key!=='string'||!key.trim())return {error:503,code:'OTX_KEY_NOT_CONFIGURED'};
  const u=new URL('https://otx.alienvault.com/api/v1/search/pulses');
  u.search=new URLSearchParams({q:family,page:'1',limit:'25'}).toString();
  const r=await boundedJSON(u.href,{headers:{'X-OTX-API-KEY':key.trim(),Accept:'application/json'}},5000000);
  if(r.status!==200)return {error:[401,403,429].includes(r.status)?r.status:502,code:'OTX_UPSTREAM_'+r.status};
  const items=normalizeOTXPulses(r.body);
  return {...base,status:items.length?'Live report candidates (not file attribution)':'No report candidates returned',items};
 }
 if(provider==='malpedia'){
  if(!profileCache||Date.now()-profileCache.at>600000){const r=await boundedJSON('https://malpedia.caad.fkie.fraunhofer.de/api/get/families');if(r.status!==200)return {error:r.status===429?429:502,code:'MALPEDIA_UPSTREAM_'+r.status};profileCache={at:Date.now(),items:normalizeProfiles(r.body)};}
  const items=profileMatches(profileCache.items,family);return {...base,retrieved_at:new Date(profileCache.at).toISOString(),status:items.length?'Live family metadata':'No exact family name / alias match',items};
 }
 if(provider==='threatminer'){
  const r=await boundedJSON('https://api.threatminer.org/v2/reports.php?q='+encodeURIComponent(family)+'&rt=1',{},2000000);
  if(r.status!==200)return {error:r.status===429?429:502,code:'THREATMINER_UPSTREAM_'+r.status};
  const items=normalizeReports(r.body);return {...base,status:items.length?'Live report candidates':'No report candidates returned',items};
 }
 if(provider==='threatfox'){
  const key=env.TF_API_KEY||env.MB_API_KEY;if(typeof key!=='string'||!key.trim())return {error:503,code:'TF_KEY_NOT_CONFIGURED'};
  const r=await boundedJSON('https://threatfox-api.abuse.ch/api/v1/',{method:'POST',headers:{'Auth-Key':key.trim(),'Content-Type':'application/json'},body:JSON.stringify({query:'malwareinfo',malware:family,limit:50})},4000000);
  if(r.status!==200)return {error:[401,403,429].includes(r.status)?r.status:502,code:'THREATFOX_UPSTREAM_'+r.status};
  return {...base,...summarizeFox(r.body)};
 }
 throw Error('Unknown provider');
}
export default {async fetch(request,env){
 let cors={};
 try{
 const u=new URL(request.url);
 if(u.protocol!=='https:')return text(400,'HTTPS required');
 const contextMatch=u.pathname.match(/^\/api\/(public\/)?context\/(malpedia|threatminer|threatfox|ransomwarelive|otx)$/);
 const context=contextMatch?.[2];
 if(context==='otx'&&contextMatch?.[1])return json(403,{code:'PRIVATE_PROVIDER'});
 const publicRoute=!!contextMatch?.[1]||['/api/public/vt/report','/api/public/mb/report','/api/public/mb/family-summary'].includes(u.pathname);
 const api=!!context||publicRoute||['/api/vt/report','/api/mb/report','/api/mb/family-summary'].includes(u.pathname);
 if(publicRoute){
  if(request.headers.get('Origin')!==PUBLIC_ORIGIN)return json(403,{code:'ORIGIN_DENIED'});
  cors={'Access-Control-Allow-Origin':PUBLIC_ORIGIN,'Vary':'Origin'};
  if(request.method==='OPTIONS'){
   if(request.headers.get('Access-Control-Request-Method')!=='POST')return json(405,{code:'METHOD_DENIED'},cors);
   return new Response(null,{status:204,headers:{...HEADERS,...cors,'Access-Control-Allow-Methods':'POST, OPTIONS','Access-Control-Allow-Headers':'Content-Type','Access-Control-Max-Age':'600'}});
  }
 }else{
  if(typeof env.RESEARCH_PASSWORD!=='string'||env.RESEARCH_PASSWORD.length<32)return json(503,{code:'NOT_CONFIGURED',error:'Service not configured'});
  if(!await authorized(request,env))return text(401,'Sign-in required',{'WWW-Authenticate':'Basic realm="Malware2CTI", charset="UTF-8"'});
 }
 if(api){
  const reply=(status,data,extra={})=>json(status,data,{...cors,...extra});
  if(request.method!=='POST')return reply(405,{code:'METHOD_DENIED'},{Allow:'POST'});
  if(!publicRoute&&request.headers.get('Origin')!==u.origin)return reply(403,{code:'ORIGIN_DENIED'});
  const mb=u.pathname.includes('/mb/'),key=mb?env.MB_API_KEY:env.VT_API_KEY;
  if(!context&&(typeof key!=='string'||!key.trim()))return reply(503,{code:mb?'MB_KEY_NOT_CONFIGURED':'VT_KEY_NOT_CONFIGURED'});
  const familyMode=!!context||u.pathname.endsWith('/family-summary');
  const input=await readDigest(request,familyMode);if(!input.hash&&!input.family)return reply(input.status,{error:input.error});
  const hash=input.hash;
  if(!env.VT_LIMITER||typeof env.VT_LIMITER.limit!=='function')return reply(503,{code:'LIMITER_UNAVAILABLE'});
  // Shared per-location limit, applied before every upstream request.
  if(!(await env.VT_LIMITER.limit({key:'researcher'})).success)return reply(429,{code:'LOCAL_LIMIT'},{'Retry-After':'60'});
  if(publicRoute){
   const ip=request.headers.get('CF-Connecting-IP');if(!ip)return reply(503,{code:'CLIENT_LIMIT_UNAVAILABLE'});
   if(!(await env.VT_LIMITER.limit({key:'public:'+ip})).success)return reply(429,{code:'LOCAL_LIMIT'},{'Retry-After':'60'});
  }
  if(context){const value=await contextProvider(context,input.family,env);return value.error?reply(value.error,{code:value.code}):reply(200,value);}
  if(familyMode){
   const upstream=await fetch(MB,{method:'POST',headers:{'Auth-Key':key.trim(),'Content-Type':'application/x-www-form-urlencoded',Accept:'application/json'},body:new URLSearchParams({query:'get_taginfo',tag:input.family,limit:'50'}).toString(),redirect:'manual',signal:AbortSignal.timeout(12000)});
   if(!upstream.ok)return reply([401,403,429].includes(upstream.status)?upstream.status:502,{code:'MB_UPSTREAM_ERROR'});
   return reply(200,summarizeMB(await upstream.json(),input.family));
  }
  if(mb){
   const upstream=await fetch(MB,{method:'POST',headers:{'Auth-Key':key.trim(),'Content-Type':'application/x-www-form-urlencoded',Accept:'application/json'},body:new URLSearchParams({query:'get_info',hash}).toString(),redirect:'manual',signal:AbortSignal.timeout(12000)});
   if(!upstream.ok)return reply([401,403,429].includes(upstream.status)?upstream.status:502,{code:'MB_UPSTREAM_ERROR'});
   const payload=await upstream.json();
   if(payload?.query_status==='hash_not_found')return reply(404,{code:'MB_NOT_FOUND'});
   if(payload?.query_status!=='ok')return reply(502,{code:'MB_UPSTREAM_ERROR'});
   return reply(200,normalizeMB(payload,hash));
  }
  const upstream=await fetch(VT+hash,{headers:{'x-apikey':key.trim(),Accept:'application/json'},redirect:'manual',signal:AbortSignal.timeout(20000)});
  if(!upstream.ok){const codes={401:'VT_AUTH',403:'VT_FORBIDDEN',404:'VT_NOT_FOUND',429:'VT_LIMIT'};return reply(codes[upstream.status]?upstream.status:502,{code:codes[upstream.status]||'VT_UNAVAILABLE'})}
  const parsed=normalizeReport(await upstream.json(),hash);
  if(publicRoute)parsed.digests={[digestType(hash)]:hash};
  return reply(200,parsed);
 }
 if(request.method!=='GET')return text(405,'GET required',{Allow:'GET'});
 if(u.pathname==='/')return new Response(null,{status:302,headers:{...HEADERS,Location:'/malware2cti/'}});
 const assets={'/malware2cti/':'current','/malware2cti/index.html':'current','/malware2cti/legacy/':'legacy/index.html','/malware2cti/legacy/index.html':'legacy/index.html','/malware2cti/legacy/workspace.html':'legacy/workspace.html','/malware2cti/workspace.html':'workspace.html','/malware2cti/preview/':'preview','/malware2cti/preview/index.html':'preview'};
 if(!Object.hasOwn(assets,u.pathname))return text(404,'Not found');
 const upstream=await fetch(assets[u.pathname]==='current'?CURRENT:assets[u.pathname]==='preview'?PREVIEW:UI+assets[u.pathname],{redirect:'manual',signal:AbortSignal.timeout(20000)});
 if(!upstream.ok)return text(502,'Interface unavailable');
 let html=await upstream.text();
 if(['index.html','legacy/index.html','preview','current'].includes(assets[u.pathname]))html=html.replace(/<head>/i,'<head><meta name="malware2cti-protected" content="true">');
 return new Response(html,{headers:{...HEADERS,'Content-Type':'text/html; charset=utf-8','Content-Security-Policy':"frame-ancestors 'none'; base-uri 'none'; form-action 'self'"}});
 }catch{return json(502,{error:'Service unavailable or inconsistent report'},cors)}
}};
