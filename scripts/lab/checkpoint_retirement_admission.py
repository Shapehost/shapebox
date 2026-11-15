"""Retry only explicit, rolled-back retirement non-admission; never guest exec."""
import json
import re
import time

ENVELOPE=dict(error='exec_retirement_pending',admission_status='not_admitted',retryable=True)
ACTIONS={'suspend','resume','checkpoint-delete','stop','delete'}

def unique(pairs):
    value={}
    for key,item in pairs:
        if key in value:raise ValueError('Duplicate admission field')
        value[key]=item
    return value

def pending(value):
    return type(value) is dict and set(value)==set(ENVELOPE) and value.get('error')==ENVELOPE['error'] and value.get('admission_status')=='not_admitted' and value.get('retryable') is True

def pause(deadline,progress,action):
    progress['not_admitted_retries']=progress.get('not_admitted_retries',0)+1
    progress['last_action']=action
    if time.monotonic()>=deadline:raise RuntimeError('Retirement admission remained pending before deadline; original identity retained')
    time.sleep(min(.5,max(0,deadline-time.monotonic())))
    if time.monotonic()>=deadline:raise RuntimeError('Retirement admission deadline reached; original identity retained')

def retry_cli(call,*,action,deadline,progress):
    while True:
        result=call()
        if action not in ACTIONS or result.returncode!=75 or result.stdout!=b'' or not isinstance(result.stderr,bytes) or len(result.stderr)>1024:return result
        try:body=json.loads(result.stderr,object_pairs_hook=unique)
        except (ValueError,UnicodeError):return result
        if not pending(body):return result
        pause(deadline,progress,action)

def request_adapter(call,*,deadline,progress):
    def request(path,body=None,**kwargs):
        allowed=bool(re.fullmatch(r'/v1/projects/[0-9a-f]{32}/machines/[0-9a-f]{32}/(stop|delete)',path)) and type(body) is dict and set(body)=={'key'} and isinstance(body['key'],str)
        original=json.dumps(body,sort_keys=True,separators=(',',':')) if allowed else None
        while True:
            result=call(path,body,**kwargs)
            if not allowed or result[0]!=409 or not pending(result[1]):return result
            if json.dumps(body,sort_keys=True,separators=(',',':'))!=original:raise RuntimeError('Lifecycle request identity changed during non-admission')
            pause(deadline,progress,path.rsplit('/',1)[1])
    return request
