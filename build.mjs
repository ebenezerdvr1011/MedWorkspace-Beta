import {rm, mkdir, cp} from 'node:fs/promises';
await rm('dist',{recursive:true,force:true});await mkdir('dist');
for(const path of ['index.html','beta-core.js','rc-core.js','beta-storage.js','beta-workspace.js','beta.css','offline.html','icons','manifest.webmanifest','pwa.js','sw.js','fornas-1199-2025.pdf']) await cp(path,'dist/'+path,{recursive:true});
console.log('MedWorkspace v1.0 RC1: static assets prepared. Auth config is never copied into dist.');
