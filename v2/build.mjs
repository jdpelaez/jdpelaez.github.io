import {readFileSync,writeFileSync} from 'node:fs';
const read=p=>readFileSync(new URL(p,import.meta.url),'utf8');
const js="'use strict';\n"+["catalog.js","model.js","adapters.js","engine.js","view.js","app.js"].map(x=>read('src/'+x)).join('\n');
writeFileSync(new URL('index.html',import.meta.url),read('src/template.html').replace('/* BUNDLE */',()=>js));
