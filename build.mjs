import './v2/build.mjs';
import {copyFileSync} from 'node:fs';
copyFileSync(new URL('v2/index.html',import.meta.url),new URL('index.html',import.meta.url));
