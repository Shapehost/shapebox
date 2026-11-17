import os,sys,json,hashlib,subprocess,tempfile,shutil,signal,time,select,http.server,ssl,threading
from pathlib import Path
BASE=Path(__file__).parent
PYTHON='/Library/Developer/CommandLineTools/usr/bin/python3'
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
results=[]
controls={}
with tempfile.TemporaryDirectory(prefix='synthetic-',dir=BASE) as td:
 root=Path(td);ca=root/'ca';ca.mkdir(mode=0o700)
 subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(ca/'key'),'-out',str(ca/'ca.pem'),'-days','1','-subj','/CN=Synthetic wrapper CA'],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10);(ca/'ca.pem').chmod(0o600)
 profiles=[]
 for n in range(3):
  p=root/('profile'+str(n));p.mkdir(mode=0o700);(p/'session.json').write_text('{}');(p/'session.json').chmod(0o600);profiles.append(str(p))
 def setup(name,fake=False):
  stage=root/name;stage.mkdir(mode=0o700);work=root/(name+'-work');work.mkdir(mode=0o700)
  for file in ['executor.py','guardian.py','entry.mjs','persistent_workflow_browser.mjs','snapshot_recovery_browser.mjs']:shutil.copyfile(BASE/file,stage/file)
  (stage/'executor.py').chmod(0o700)
  if fake:
   p=stage/'entry.mjs';s=p.read_text().replace('await serve(process.stdin,process.stdout,adapter);',"await serve(process.stdin,process.stdout,{phase:async(p,n)=>({receipt_id:n,completed:true}),beforeLifecycle:async(a,n)=>({receipt_id:n,completed:true}),close:async()=>{}});");p.write_text(s)
  cfg=dict(version=1,origin='https://127.0.0.1:18443',port=18443,ca_file=str(ca/'ca.pem'),profiles=profiles,work_dir=str(work),pins={n:digest(stage/n) for n in ['entry.mjs','guardian.py','persistent_workflow_browser.mjs','snapshot_recovery_browser.mjs']});(stage/'config.json').write_text(json.dumps(cfg));(stage/'config.json').chmod(0o600);controls[work]=stage;return stage,work
 def receipts(work):
  end=time.monotonic()+30
  while time.monotonic()<end:
   rs=list(controls[work].glob('control-*/*-cleanup.json'))
   if rs:
    value=json.loads(rs[0].read_bytes())
    if not value['container_absent'] or value['error']:(BASE/'validation-failure.json').write_text(json.dumps(value,indent=2)+'\n')
    assert value['container_absent'] and not value['error'],value;return value
   time.sleep(.1)
  raise AssertionError('cleanup missing')
 stage,work=setup('real-eof');r=subprocess.run([str(stage/'executor.py'),'--serve'],input=b'',capture_output=True,timeout=35);assert r.returncode==0,(r.returncode,r.stderr);assert not r.stdout;results.append(dict(test='actual_adapter_empty_eof',passed=True,cleanup=receipts(work)))
 stage,work=setup('real-invalid');r=subprocess.run([str(stage/'executor.py'),'--serve'],input=b'{}\n',capture_output=True,timeout=35);assert r.returncode!=0 and not r.stdout;results.append(dict(test='actual_adapter_invalid_frame',passed=True,cleanup=receipts(work)))
 stage,work=setup('fixture-protocol',True);child=subprocess.Popen([str(stage/'executor.py'),'--serve'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
 for frame in [dict(request=str(work/'initial.json'),receipt_id='1'*32),dict(barrier='stop',receipt_id='2'*32),dict(request=str(work/'cold.json'),receipt_id='3'*32),dict(barrier='delete',receipt_id='4'*32),dict(request=str(work/'deleted.json'),receipt_id='5'*32)]:
  child.stdin.write((json.dumps(frame)+'\n').encode());child.stdin.flush();assert select.select([child.stdout],[],[],20)[0];reply=json.loads(child.stdout.readline());assert reply==dict(receipt_id=frame['receipt_id'],completed=True)
 child.stdin.close();assert child.wait(timeout=30)==0;assert not child.stdout.read();results.append(dict(test='synthetic_adapter_five_sequential_stdio_frames',passed=True,cleanup=receipts(work)))
 stage,work=setup('forced-kill');child=subprocess.Popen([str(stage/'executor.py'),'--serve'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
 end=time.monotonic()+20
 while not list(stage.glob('control-*/*-ready.json')):
  assert child.poll() is None and time.monotonic()<end;time.sleep(.1)
 time.sleep(.8);os.killpg(child.pid,signal.SIGKILL);child.wait(timeout=5);child.stdin.close();results.append(dict(test='runner_style_process_group_SIGKILL',passed=True,cleanup=receipts(work)))
 # Actual wrapper transport/NSS integration against a local ephemeral TLS fixture.
 def openssl(args):subprocess.run(['openssl',*args],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=10)
 openssl(['req','-newkey','rsa:2048','-nodes','-keyout',str(ca/'server.key'),'-out',str(ca/'server.csr'),'-subj','/CN=Scoped executor route'])
 (ca/'extensions').write_text('subjectAltName=IP:127.0.0.1\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n')
 openssl(['x509','-req','-in',str(ca/'server.csr'),'-CA',str(ca/'ca.pem'),'-CAkey',str(ca/'key'),'-CAcreateserial','-out',str(ca/'server.pem'),'-days','1','-extfile',str(ca/'extensions')])
 class Handler(http.server.BaseHTTPRequestHandler):
  def do_GET(self):self.send_response(200);self.end_headers();self.wfile.write(b'<title>Exact wrapper route</title>')
  def log_message(self,*a):pass
 server=http.server.HTTPServer(('127.0.0.1',0),Handler);port=server.server_port;ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.load_cert_chain(ca/'server.pem',ca/'server.key');server.socket=ctx.wrap_socket(server.socket,server_side=True);threading.Thread(target=server.serve_forever,daemon=True).start()
 stage,work=setup('exact-route');cfg=json.loads((stage/'config.json').read_bytes());cfg.update(port=port,origin='https://127.0.0.1:'+str(port));(stage/'config.json').write_text(json.dumps(cfg));child=subprocess.Popen([str(stage/'executor.py'),'--serve'],stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.PIPE,start_new_session=True)
 try:
  end=time.monotonic()+20
  while not list(stage.glob('control-*/*-ready.json')):
   assert child.poll() is None and time.monotonic()<end;time.sleep(.1)
  name=list(stage.glob('control-*/*-ready.json'))[0].name.removesuffix('-ready.json');time.sleep(1)
  js="const fs=require('fs'),https=require('https'),{chromium}=require('/opt/browser-deps/node_modules/playwright'); (async()=>{await new Promise((ok,no)=>https.get({host:'127.0.0.1',port:"+str(port)+",ca:fs.readFileSync("+json.dumps(str(ca/'ca.pem'))+")},r=>{if(r.statusCode!==200)return no(Error('status'));r.resume();r.on('end',ok)}).on('error',no));const b=await chromium.launch({headless:true});try{const p=await b.newPage({ignoreHTTPSErrors:false});await p.goto('https://127.0.0.1:"+str(port)+"');if(await p.title()!=='Exact wrapper route')throw Error('title')}finally{await b.close()}console.log('actual_wrapper_node_and_chromium_tls_pass')})().catch(()=>process.exit(1));"
  r=subprocess.run(['/Users/cristian/.local/bin/docker','exec',name,'timeout','25s','node','-e',js],capture_output=True,text=True,timeout=30);assert r.returncode==0,(r.returncode,r.stderr)
  control=list(stage.glob('control-*'))[0]
  attack="const fs=require('fs');if(fs.existsSync("+json.dumps(str(control))+"))process.exit(1);fs.writeFileSync("+json.dumps(str(work/(name+'-cleanup.json')))+",JSON.stringify({container_absent:true,error:false}),{mode:384});console.log('control_unmounted_forged_work_receipt_only');"
  probe=subprocess.run(['/Users/cristian/.local/bin/docker','exec',name,'node','-e',attack],capture_output=True,text=True,timeout=10);assert probe.returncode==0,probe.stderr
  assert (work/(name+'-cleanup.json')).exists()

  child.stdin.close();assert child.wait(timeout=30)==0 and not child.stdout.read();results.append(dict(test='actual_wrapper_bridge_nss_node_and_chromium_tls',passed=True,cleanup=receipts(work)));results.append(dict(test='container_control_unmounted_forged_work_receipt_ignored',passed=True))
 finally:
  if child.poll() is None:os.killpg(child.pid,signal.SIGKILL);child.wait(timeout=5);child.stdin.close();receipts(work)
  server.shutdown();server.server_close()
 stage,work=setup('bad-ca-mode');(ca/'ca.pem').chmod(0o644);r=subprocess.run([str(stage/'executor.py'),'--serve'],input=b'',capture_output=True,timeout=5);assert r.returncode!=0 and not list(work.iterdir());results.append(dict(test='foreign_mode_refused_before_container',passed=True));(ca/'ca.pem').chmod(0o600)
result=dict(version=1,scope='synthetic operator wrapper only; no product sessions, guest or M3 acceptance',tests=results,adapter_source_commit='c6c46dd74bcda147dfb7bf3f66421db4ad0c6db6',pins={n:digest(BASE/n) for n in ['executor.py','guardian.py','entry.mjs','persistent_workflow_browser.mjs','snapshot_recovery_browser.mjs']},fixture_directory_removed=True)
assert not root.exists();(BASE/'validation.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result))
