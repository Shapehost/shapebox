#!/usr/bin/env python3
"""Build a separately labeled lab server; production source/config is unchanged."""
import argparse, hashlib, json, os, pathlib, subprocess, tempfile, re
def overlay(source):
    replacements = [
        ('"github.com/shapehost/shapebox/internal/auth"', '"github.com/shapehost/shapebox/internal/auth"\n "github.com/shapehost/shapebox/scripts/lab/checkpointackbarrier"\n "github.com/shapehost/shapebox/scripts/lab/labidentity"'),
        ('flag.Parse()', 'ackDirectory := flag.String("checkpoint-ack-directory", "", "private lab ACK barrier directory")\n flag.Parse()'),
        ('\tserver := &http.Server{Addr: cfg.Listen, Handler: handler,',
         '\tif *ackDirectory == "" || cfg.DevLoopback || nodeStore == nil || executionSigner == nil || *previewEnabled || *desktopEnabled || *terminalEnabled || *fileStreamEnabled { return errors.New("lab ACK server requires isolated node TLS authority") }\n'
         '\tif !labidentity.Allowed() { return errors.New("wrong lab host") }\n'
         '\tackBarrier,err:=checkpointackbarrier.New(handler,*ackDirectory);if err!=nil{return errors.New("invalid private lab barrier")};defer ackBarrier.Close();handler=ackBarrier\n'
         '\tserver := &http.Server{Addr: cfg.Listen, Handler: handler,')
    ]
    for before,after in replacements:
        if source.count(before)!=1:raise ValueError('production startup anchor changed')
        source=source.replace(before,after)
    return source
def main():
    a=argparse.ArgumentParser();a.add_argument('--go',required=True);a.add_argument('--output',required=True);a.add_argument('--source-commit');a.add_argument('--goarch',choices=['amd64','arm64'],default='amd64');x=a.parse_args()
    root=pathlib.Path(__file__).resolve().parents[2];original=root/'cmd/control-plane/main.go'
    out=pathlib.Path(x.output).resolve();out.parent.mkdir(parents=True,exist_ok=True)
    if out.exists() or pathlib.Path(str(out)+'.provenance.json').exists():raise ValueError('output exists')
    commit=x.source_commit or subprocess.check_output(['git','rev-parse','HEAD'],cwd=root,text=True).strip()
    if not re.fullmatch('[a-f0-9]{40}',commit):raise ValueError('invalid source commit')
    raw=original.read_bytes();patched=overlay(raw.decode()).encode()
    with tempfile.TemporaryDirectory(prefix='checkpoint-ack-overlay-') as td:
        d=pathlib.Path(td);replacement=d/'main.go';replacement.write_bytes(patched)
        mapping=d/'overlay.json';mapping.write_text(json.dumps({'Replace':{str(original):str(replacement)}}))
        env=os.environ.copy();env.update(GOOS='linux',GOARCH=x.goarch,CGO_ENABLED='0')
        subprocess.run([x.go,'build','-trimpath','-buildvcs=false','-overlay',str(mapping),'-o',str(out),'./cmd/control-plane'],cwd=root,env=env,check=True)
    provenance={'lab_only':True,'lab_identity_sha256':hashlib.sha256((root/'scripts/lab/labidentity/identity.go').read_bytes()).hexdigest(),'production_main_sha256':hashlib.sha256(raw).hexdigest(),'overlay_main_sha256':hashlib.sha256(patched).hexdigest(),'binary_sha256':hashlib.sha256(out.read_bytes()).hexdigest(),'goarch':x.goarch,'source_commit':commit}
    with open(str(out)+'.provenance.json','x') as f:json.dump(provenance,f,indent=2);f.write('\n')
if __name__=='__main__':main()
