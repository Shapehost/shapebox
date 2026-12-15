import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

globalThis.window = {};
const bundle = ['account_ui.js','membership_ui.js'].map(file => readFileSync(new URL(file,import.meta.url),'utf8')).join('\n');
const {MembershipUI} = await import('data:text/javascript;base64,' + Buffer.from(bundle).toString('base64'));
const owner = {id:'1'.repeat(32), email:'owner@example.org'};
const other = {id:'2'.repeat(32), email:'other@example.org'};
const project = {id:'3'.repeat(32), name:'<project>'};
const project2 = {id:'4'.repeat(32), name:'Second'};
const membersPath = '/v1/admin/projects/' + project.id + '/members';
const page = (entries, truncated=false) => ({entries,truncated});
const initial = [{...owner,role:'owner'}];

function setup() {
  const elements = new Map(), calls = [], queue = [];
  let refreshed = 0;
  function element(id) {
    if (!elements.has(id)) elements.set(id,{
      value:'',children:[],textContent:'',focus(){},
      addEventListener(event,fn){this[event]=fn;},
      append(item){this.children.push(item);},
      replaceChildren(...items){this.children=items;this.value='';}
    });
    return elements.get(id);
  }
  const get = name => element('membership-'+name);
  const request = async (path, method, body) => {
    calls.push({path,method,body});
    const reply = queue.shift();
    if (reply instanceof Error) throw reply;
    return reply;
  };
  const ui = new MembershipUI({element,request,textNode:(tag,textContent)=>({tag,textContent}),
    refreshAccess:async()=>{refreshed++;}});
  async function change(name,value) {
    get(name).value = value;
    await get(name).change();
  }
  async function open(members=initial, users=[owner,other]) {
    ui.enable(owner.id);
    queue.push(page([project,project2]), page(users), page(members));
    await get('open').click();
    await change('project',project.id);
    await change('user',other.id);
  }
  return {ui,get,section:element('admin-memberships'),queue,calls,change,open,refreshed:()=>refreshed};
}

test('inactive editor makes no requests and closing clears identity data',async()=>{
  const h=setup();
  assert.ok(h.section.hidden);
  await h.get('open').click();
  assert.equal(h.calls.length,0);
  await h.open();
  assert.equal(h.section.hidden,false);
  h.get('save').click();
  h.get('close').click();
  assert.ok(h.get('editor').hidden);
  assert.equal(h.get('description').textContent,'');
  for(const name of ['members','user','project']) assert.deepEqual(h.get(name).children,[]);
  await h.get('confirm').click();
  assert.equal(h.calls.length,3);
});

test('each inventory follows its own cursor before enabling edits',async()=>{
  const h=setup();
  h.ui.enable(owner.id);
  h.queue.push(page([project],true),page([project2]),page([owner],true),page([other]),
    page(initial,true),page([{...other,role:'operator'}]));
  await h.get('open').click();
  await h.change('project',project.id);
  assert.deepEqual(h.calls.map(c=>c.path),[
    '/v1/admin/projects','/v1/admin/projects?after='+project.id,'/v1/admin/users',
    '/v1/admin/users?after='+owner.id,membersPath,membersPath+'?after='+owner.id]);
  assert.equal(h.get('members').children.length,2);
  await h.change('user',other.id);
  assert.equal(h.get('role').value,'operator');
  assert.ok(h.get('save').disabled);
  await h.change('role','admin');
  h.get('save').click();
  const description=h.get('description').textContent;
  for(const value of ['operator','admin',project.name,project.id,other.email,other.id]) assert.ok(description.includes(value));
  h.get('cancel').click();
  await h.get('confirm').click();
  h.get('save').click();
  await h.change('role','owner');
  await h.get('confirm').click();
  assert.equal(h.calls.length,6);
});

test('one confirmed add generates a key and refreshes the selected project',async()=>{
  const h=setup();
  await h.open();
  assert.equal(h.get('role').value,'viewer');
  assert.ok(h.get('remove').disabled);
  h.get('save').click();
  assert.equal(h.calls.length,3);
  const deferred=Promise.withResolvers();
  h.queue.push(deferred.promise,page([...initial,{...other,role:'viewer'}]));
  const pending=h.get('confirm').click();
  await h.get('confirm').click();
  assert.equal(h.calls.length,4);
  assert.ok(h.get('close').disabled);
  const {path,method,body}=h.calls[3];
  assert.equal(path,membersPath+'/'+other.id);
  assert.equal(method,'POST');
  assert.match(body.key,/^[a-f0-9]{32}$/);
  assert.deepEqual(body.spec,{role:'viewer',expected_role:'absent'});
  deferred.resolve({id:'5'.repeat(32),project_id:project.id,user_id:other.id,action:'member.set',role:'viewer'});
  await pending;
  assert.equal(h.calls[4].path,membersPath);
  assert.equal(h.get('user').value,'');
  assert.equal(h.get('members').children.length,2);
  assert.match(h.get('status').textContent,/saved/);
  assert.equal(h.refreshed(),0);
});

test('disabled owners cannot receive roles or enable last-owner removal',async()=>{
  const h=setup();
  await h.open([...initial,{...other,disabled:true,role:'owner'}],[owner,{...other,disabled:true}]);
  assert.ok(h.get('role').disabled);
  assert.ok(h.get('save').disabled);
  assert.equal(h.get('remove').disabled,false);
  h.get('remove').click();
  await h.change('user',owner.id);
  assert.ok(h.get('confirmation').hidden);
  await h.change('role','viewer');
  assert.ok(h.get('remove').disabled && h.get('save').disabled);
  h.get('remove').click();
  h.get('save').click();
  await h.get('confirm').click();
  assert.equal(h.calls.length,3);
});

test('ownerless projects permit repair by granting owner only',async()=>{
  const h=setup();
  await h.open([]);
  assert.ok(h.get('save').disabled);
  await h.change('role','owner');
  assert.equal(h.get('save').disabled,false);
});

test('self removal with another owner refreshes personal access',async()=>{
  const h=setup();
  await h.open([...initial,{...other,role:'owner'}]);
  await h.change('user',owner.id);
  h.get('remove').click();
  h.queue.push({id:'5'.repeat(32),action:'member.remove',user_id:owner.id,project_id:project.id},page([{...other,role:'owner'}]));
  await h.get('confirm').click();
  assert.deepEqual(h.calls[3].body.spec,{expected_role:'owner'});
  assert.equal(h.calls[3].path,membersPath+'/'+owner.id+'/remove');
  assert.equal(h.refreshed(),1);
  assert.match(h.get('status').textContent,/removed/);
});

test('conflicts, transport errors and unrelated receipts require a fresh inventory',async()=>{
  for (const reply of [Object.assign(Error('raw'),{status:409}), Error('raw'),
      {id:'5'.repeat(32),action:'member.set',user_id:owner.id,project_id:project.id,role:'viewer'}]) {
    const h=setup();
    await h.open();
    h.get('save').click();
    h.queue.push(reply);
    await h.get('confirm').click();
    await h.get('confirm').click();
    assert.equal(h.calls.length,4);
    assert.ok(h.get('save').disabled && h.get('remove').disabled);
    assert.match(h.get('status').textContent,/Refresh/);
    assert.doesNotMatch(h.get('status').textContent,/raw/);
  }
});

test('invalid, inconsistent or non-progressing inventories fail closed',async()=>{
  for (const reply of [page([],true),page(initial),page([{...other,disabled:true,role:'owner'}]),
      page([{...other,role:'unknown'}]),page([{...other,id:'bad',role:'viewer'}]),{entries:[]}]){
    const h=setup();
    h.ui.enable(owner.id);
    h.queue.push(page([project]),page([owner,other]),page(initial,true),reply);
    await h.get('open').click();
    await h.change('project',project.id);
    assert.ok(h.get('save').disabled && h.get('user').disabled);
    assert.match(h.get('status').textContent,/Refresh/);
    assert.equal(h.get('members').children.length,0);
  }
});

test('project switch and session reset discard late inventory pages',async()=>{
  const h=setup();
  await h.open();
  const old=Promise.withResolvers(), late=Promise.withResolvers();
  h.queue.push(old.promise,page([{...other,role:'owner'}]),late.promise);
  const pending=h.change('project',project.id);
  await h.change('project',project2.id);
  old.resolve(page(initial,true));
  await pending;
  assert.ok(h.get('members').children[0].textContent.includes(other.email));
  const refresh=h.get('refresh').click();
  h.ui.reset();
  late.resolve(page([project],true));
  await refresh;
  assert.equal(h.calls.length,6);
  assert.ok(h.section.hidden);
  assert.equal(h.get('project').children.length,0);
});

test('late successful write cannot repopulate accounts after signing out',async()=>{
  const h=setup();
  await h.open([...initial,{...other,role:'owner'}]);
  await h.change('user',owner.id);
  h.get('remove').click();
  const deferred=Promise.withResolvers();
  h.queue.push(deferred.promise);
  const pending=h.get('confirm').click();
  h.ui.reset();
  deferred.resolve({id:'5'.repeat(32),action:'member.remove',user_id:owner.id,project_id:project.id});
  await pending;
  assert.equal(h.calls.length,4);
  assert.equal(h.refreshed(),0);
  assert.equal(h.get('status').textContent,'');
  assert.equal(h.get('members').children.length,0);
  assert.ok(h.section.hidden);
});
