#!/usr/bin/env node
import {loadAll, JSON_SCHEMA} from 'js-yaml';
import {pathToFileURL} from 'node:url';
import {readBound, requireThat} from './trust.mjs';

function sorted(value){
  if(Array.isArray(value))return value.map(sorted);
  if(value && typeof value==='object')return Object.fromEntries(Object.keys(value).sort().map(key=>[key,sorted(value[key])]));
  return value;
}
function resources(raw, regularOnly){
  return loadAll(raw,{schema:JSON_SCHEMA}).filter(x=>x && (!regularOnly || !x.metadata?.annotations?.['helm.sh/hook'])).map(x=>JSON.stringify(sorted(x))).sort();
}
export function sameResources(expected,actual,regularOnly=false){
  const a=resources(expected,regularOnly), b=resources(actual,false);
  requireThat(a.length>0 && a.length===b.length && a.every((x,i)=>x===b[i]),'Helm output differs from approved release resources');
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  try {
    const approved = await readBound(process.env.ZASP_APPROVED_RENDER, 32 * 1024 ** 2);
    const chunks = [];
    let size = 0;
    for await (const chunk of process.stdin) {
      size += chunk.length;
      requireThat(size <= 32 * 1024 ** 2, 'Unexpected Helm render size');
      chunks.push(chunk);
    }
    const bytes = Buffer.concat(chunks);
    sameResources(approved.toString('utf8'), bytes.toString('utf8'), true);
    process.stdout.write(bytes);
  } catch {
    console.error('Helm output differs from the signed release manifest');
    process.exitCode = 1;
  }
}
