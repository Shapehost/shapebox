import test from 'node:test';
import assert from 'node:assert/strict';
import vm from 'node:vm';
import {validateHandoff,validateRoute,validateWSClosure,makeRunCode} from './preview_idle_browser.mjs';
const h={origin:'https://console.control.test:4443',preview_base_origin:'https://preview.test:4444',project_id:'a'.repeat(32),machine_id:'b'.repeat(32),receipt_id:'c'.repeat(32),generation:2,phase:'wake',required_checks:['same_key_retry'],marker:'owned-app'};
const route={id:'d'.repeat(32),expected_host:'e'.repeat(32)+'.preview.test',discovery:{project_id:h.project_id,machine_id:h.machine_id,machine_generation:2,assignment_epoch:1,assignment_id:'f'.repeat(32),start_operation_id:'1'.repeat(32)}};
test('private handoff fixes local audiences and exact phase binding',()=>{
 assert.equal(validateHandoff(h),h);
 for(const delta of [{origin:'https://foreign.test:4443'},{preview_base_origin:'https://preview.test:4444/path'},{phase:'cold'},{generation:0},{required_checks:['same','same']},{marker:'unsafe\nmarker'}])assert.throws(()=>validateHandoff({...h,...delta}));
});
test('warm route requires new assignment and start while permitting preserved guest epochs',()=>{
 const previous={...structuredClone(route),id:'2'.repeat(32),expected_host:'3'.repeat(32)+'.preview.test'};
 previous.discovery.assignment_id='4'.repeat(32);previous.discovery.start_operation_id='5'.repeat(32);previous.discovery.machine_generation=1;
 assert.equal(validateRoute(route,h,previous),route);
 for(const field of ['assignment_id','start_operation_id']){const bad=structuredClone(route);bad.discovery[field]=previous.discovery[field];assert.throws(()=>validateRoute(bad,h,previous));}
 for(const delta of [{machine_generation:1},{machine_id:'6'.repeat(32)},{project_id:'7'.repeat(32)},{assignment_epoch:2}])assert.throws(()=>validateRoute({...route,discovery:{...route.discovery,...delta}},h));
});
test('generated CLI code compiles without credential literals or implicit console approval',()=>{
 const code=makeRunCode('/private/fixture/handoff.json');new vm.Script('('+code+')');
 assert.ok(code.includes('operator_checks_required'));assert.ok(!code.includes('checks.console_clean=true'));
 assert.throws(()=>makeRunCode('relative.json'));
});

test('closure proof rejects relay-idle gaps and client or fixture deadlines',()=>{
 const proof={path:'/idle-ws',client_max_ms:480000,client_timeout:false,opened_at:'2026-11-15T00:00:00.000Z',last_echo_at:'2026-11-15T00:01:15.000Z',closed_at:'2026-11-15T00:01:16.000Z',echo_count:16,close_code:1006,close_reason_class:'empty'};
 assert.equal(validateWSClosure(proof),proof);
 for(const delta of [{client_timeout:true},{echo_count:1},{last_echo_at:'2026-11-15T00:00:30.000Z'},{closed_at:'2026-11-15T00:08:00.000Z'},{close_reason_class:'raw upstream text'},{closed_at:null}])assert.throws(()=>validateWSClosure({...proof,...delta}));
});
