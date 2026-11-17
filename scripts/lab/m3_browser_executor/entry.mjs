import net from 'node:net';
import fs from 'node:fs';
import assert from 'node:assert/strict';
import {dirname} from 'node:path';
import {spawnSync} from 'node:child_process';
import {pathToFileURL} from 'node:url';
const cfg=JSON.parse(fs.readFileSync('/executor/config.json','utf8'));
const sockets=new Set();let bridge;
function command(args){const r=spawnSync('certutil',args,{timeout:10000,maxBuffer:4096});if(r.status!==0)throw Error('NSS setup refused');}
function close(){for(const s of sockets)s.destroy();if(bridge)bridge.close();}
try{
 const db='/home/browser-test/.local/share/pki/nssdb';fs.mkdirSync(db,{recursive:true,mode:0o700});
 command(['-N','--empty-password','-d','sql:'+db]);command(['-A','-d','sql:'+db,'-n','m3-scoped-server-ca','-t','C,,','-i',cfg.ca_file]);
 bridge=net.createServer(local=>{
  if(sockets.size+2>128){local.destroy();return;}
  sockets.add(local);local.on('close',()=>sockets.delete(local));
  const remote=net.connect({host:'host.docker.internal',port:cfg.port});sockets.add(remote);
  remote.setTimeout(15000,()=>remote.destroy());remote.on('connect',()=>remote.setTimeout(0));
  remote.on('close',()=>{sockets.delete(remote);local.destroy()});local.on('close',()=>remote.destroy());
  remote.on('error',()=>local.destroy());local.on('error',()=>remote.destroy());local.pipe(remote);remote.pipe(local);
 });
 await new Promise((done,fail)=>{bridge.once('error',fail);bridge.listen(cfg.port,'127.0.0.1',done)});
 const {serve,BrowserAdapter,readPrivate}=await import(pathToFileURL('/executor/persistent_workflow_browser.mjs'));
 const adapter=new BrowserAdapter();const phase=adapter.phase.bind(adapter);
 adapter.phase=async(path,nonce)=>{
  assert(dirname(path)===cfg.work_dir,'request outside owned work directory');
  const q=await readPrivate(path);assert(q.origin===cfg.origin&&q.ca_file===cfg.ca_file,'origin or CA differs');
  assert.deepEqual(Object.values(q.profiles).map(p=>p.state_dir).sort(),[...cfg.profiles].sort(),'profile mounts differ');
  return phase(path,nonce);
 };
 await serve(process.stdin,process.stdout,adapter);
}catch{process.stderr.write('Scoped browser executor failed.\n');process.exitCode=1;}finally{close();}
