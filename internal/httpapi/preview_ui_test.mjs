import test from "node:test";
import { createHash, webcrypto } from "node:crypto";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";
const source = readFileSync(
  new URL("./preview_ui.js", import.meta.url),
  "utf8",
).replace("export class PreviewUI", "class PreviewUI");
const project = "1".repeat(32), machine = "2".repeat(32);
const uuid = "deadbeef-1234-4321-8123-456789abcdef";
const key = uuid.replaceAll("-", "");
const routeHost = requestKey => createHash("sha256")
  .update(`["agents-cloud-preview-origin-v1","${project}","${machine}","${requestKey}"]`)
  .digest("hex").slice(0, 32) + ".preview.example";
const id = "a".repeat(32),
  host = routeHost(key),
  origin = "https://" + host;
const admission = (address = origin) => ({
  origin: address,
  preview: {
    id, expected_host: host, phase: "ready", user_id: "user",
    discovery: {
      route_id: id, project_id: project, machine_id: machine, port: 8080,
      protocol: "http-v1", machine_generation: 1,
    },
  },
});
function harness(api, subtle = webcrypto.subtle) {
  const elements = new Map(),
    timers = [];
  const el = (id) => {
    if (!elements.has(id))
      elements.set(id, {
        value: id === "preview-port" ? "8080" : "",
        listeners: {},
        addEventListener(k, f) {
          this.listeners[k] = f;
        },
        removeEventListener(k) {
          delete this.listeners[k];
        },
        removeAttribute(k) {
          delete this[k];
        },
      });
    return elements.get(id);
  };
  const ctx = vm.createContext({
    window: {},
    URL,
    Date,
    TextEncoder,
    crypto: { randomUUID: () => uuid, subtle },
    setTimeout: (f) => {
      timers.push(f);
      return timers.length;
    },
    clearTimeout: () => {},
  });
  vm.runInContext(source, ctx);
  return {
    ui: new ctx.window.AgentsPreviewUI({
      element: el,
      api,
      project,
      machine,
      onDismiss() {},
    }),
    el,
    timers,
  };
}
const ticket = (address = origin) => ({
  ticket: "secret",
  origin: address,
  bootstrap_url: address + "/_agents/bootstrap",
  expires_at: new Date(Date.now() + 29000).toISOString(),
});
test("two-step form contains ticket only in POST body and expires", async () => {
  const h = harness(async (path) =>
    path.endsWith("/previews") ? admission() : ticket(),
  );
  await h.ui.prepare();
  assert.equal(h.el("preview-open-form").action, origin + "/_agents/bootstrap");
  assert.equal(h.el("preview-ticket").value, "secret");
  assert.equal(h.el("preview-open").disabled, false);
  h.timers.at(-1)();
  assert.equal(h.el("preview-ticket").value, "");
  assert.equal(h.el("preview-open").disabled, true);
  h.ui.dispose();
});
test("deferred submit cleanup cannot erase a refreshed ticket", async () => {
  let issued = 0;
  const h = harness(async path => {
    if (path.endsWith("/previews")) return admission();
    if (path.endsWith("/bootstrap-tickets"))
      return { ...ticket(), ticket: "ticket-" + ++issued };
    return admission().preview;
  });
  await h.ui.prepare();
  const form = h.el("preview-open-form");
  assert.equal(h.el("preview-ticket").value, "ticket-1");
  form.listeners.submit({ preventDefault: () => assert.fail("submit blocked") });
  const clearSubmitted = h.timers.at(-1);
  await h.ui.refresh();
  clearSubmitted();
  assert.equal(h.ui.ticket, "ticket-2");
  assert.equal(h.el("preview-ticket").value, "ticket-2");
  assert.equal(form.action, origin + "/_agents/bootstrap");
  assert.equal(h.el("preview-open").disabled, false);
  form.listeners.submit({ preventDefault: () => assert.fail("submit blocked") });
  h.timers.at(-1)();
  assertClosed(h);
  h.ui.dispose();
});
test("lost admission retries same key and port", async () => {
  const calls = [];
  const h = harness(async (path, method, body) => {
    if (path.endsWith("/previews")) {
      calls.push({ ...body });
      if (calls.length === 1) throw Error();
      return admission();
    }
    return ticket();
  });
  await h.ui.prepare();
  h.el("preview-port").value = "9999";
  await h.ui.prepare();
  assert.deepEqual(calls[0], calls[1]);
  assert.equal(calls[1].port, 8080);
  h.ui.dispose();
});
test("coherent admission for another key is refused before a same-key retry", async () => {
  const calls = [];
  const address = origin + ":8443";
  let tickets = 0;
  const wrongHost = routeHost("f".repeat(32));
  const h = harness(async (path, method, body) => {
    if (!path.endsWith("/previews")) {
      tickets++;
      return ticket(address);
    }
    calls.push({ ...body });
    if (calls.length > 1) return admission(address);
    const wrong = admission("https://" + wrongHost + ":8443");
    wrong.preview.expected_host = wrongHost;
    return wrong;
  });
  await h.ui.prepare();
  assert.equal(h.ui.route, null);
  assertClosed(h);
  assert.equal(tickets, 0);
  await h.ui.prepare();
  assert.equal(tickets, 1);
  assert.deepEqual(calls, [{ key, port: 8080 }, { key, port: 8080 }]);
  assert.equal(h.el("preview-open-form").action, address + "/_agents/bootstrap");
  assert.equal(h.el("preview-ticket").value, "secret");
  h.ui.dispose();
});
test("dismissal during route digest cannot issue a ticket", async () => {
  let entered, resume, calls = 0;
  const started = new Promise(resolve => { entered = resolve; });
  const gate = new Promise(resolve => { resume = resolve; });
  const h = harness(async () => {
    calls++;
    return admission();
  }, {
    async digest(...args) {
      entered();
      await gate;
      return webcrypto.subtle.digest(...args);
    },
  });
  const pending = h.ui.prepare();
  await started;
  h.ui.dispose();
  resume();
  await pending;
  assert.equal(calls, 1);
  assert.equal(h.ui.route, null);
  assert.equal(h.el("preview-ticket").value, "");
  assert.equal(h.el("preview-open-form").action, undefined);
});
test("disposed request cannot reveal late ticket", async () => {
  let resolve;
  const h = harness(() => new Promise((r) => (resolve = r)));
  const p = h.ui.prepare();
  h.ui.dispose();
  resolve(admission());
  await p;
  assert.equal(h.el("preview-ticket").value, "");
  assert.equal(h.el("preview-open").disabled, true);
});
test("reject untrusted bootstrap path, origin mismatch and expired ticket", async () => {
  for (const change of [
    { bootstrap_url: origin + "/bad" },
    { bootstrap_url: "https://other.example/_agents/bootstrap" },
    { expires_at: new Date(0).toISOString() },
  ]) {
    const h = harness(async (path) =>
      path.endsWith("/previews")
        ? admission()
        : { ...ticket(), ...change },
    );
    await h.ui.prepare();
    assert.equal(h.el("preview-ticket").value, "");
    assert.equal(h.el("preview-open").disabled, true);
    h.ui.dispose();
  }
});
function assertClosed(h) {
  assert.equal(h.ui.ticket, null);
  assert.equal(h.el("preview-ticket").value, "");
  assert.equal(h.el("preview-open-form").action, undefined);
  assert.equal(h.el("preview-open").disabled, true);
  let prevented = false;
  h.el("preview-open-form").listeners.submit({preventDefault() { prevented = true; }});
  assert.equal(prevented, true);
}
test("admission requires a canonical HTTPS origin for the expected host and target", async () => {
  for (const change of [
    {origin: undefined}, {origin: "http://" + host}, {origin: origin + ":0"},
    {origin: "https://other.example"}, {origin: origin + "/"},
    {origin: "https://user@" + host}, {origin: origin + "?"},
    {preview: {...admission().preview, expected_host: undefined}},
    {preview: {...admission().preview, phase: "pending_discovery"}},
    {preview: {...admission().preview, user_id: undefined}},
    {preview: {...admission().preview, discovery: {...admission().preview.discovery, port: 8081}}},
  ]) {
    let calls = 0;
    const h = harness(async () => { calls++; return {...admission(), ...change}; });
    await h.ui.prepare();
    assert.equal(calls, 1);
    assert.equal(h.ui.route, null);
    assertClosed(h);
    h.ui.dispose();
  }
});
test("matching ticket URL and origin cannot replace the admitted host or port", async () => {
  for (const other of ["https://other.example", origin + ":8443"]) {
    const h = harness(async path => path.endsWith("/previews") ? admission() : ticket(other));
    await h.ui.prepare();
    assert.equal(h.ui.route.id, id);
    assertClosed(h);
    h.ui.dispose();
  }
});
test("changed route metadata clears the old ticket and prevents renewal", async () => {
  const {preview} = admission();
  for (const change of [
    {id: "c".repeat(32)}, {expected_host: "other.example"}, {expected_host: undefined},
    {origin: origin + ":8443"}, {user_id: "other"}, {phase: "revoked"},
    {discovery: {...preview.discovery, machine_generation: 2}},
    {discovery: {...preview.discovery, port: 8081}},
  ]) {
    let tickets = 0;
    const h = harness(async path => {
      if (path.endsWith("/previews")) return admission();
      if (path.endsWith("/bootstrap-tickets")) { tickets++; return ticket(); }
      return {...preview, ...change};
    });
    await h.ui.prepare();
    assert.equal(h.el("preview-open").disabled, false);
    await h.ui.refresh();
    assert.equal(tickets, 1);
    assertClosed(h);
    h.ui.dispose();
  }
});
test("HTTPS gateway port survives refresh and a refused renewal", async () => {
  const address = origin + ":8443";
  let tickets = 0;
  const h = harness(async path => {
    if (path.endsWith("/previews")) return admission(address);
    if (path.endsWith("/bootstrap-tickets")) {
      tickets++;
      return tickets === 2 ? ticket() : {...ticket(address), ticket: "ticket-" + tickets};
    }
    return admission(address).preview;
  });
  await h.ui.prepare();
  assert.equal(h.el("preview-ticket").value, "ticket-1");
  await h.ui.refresh();
  assertClosed(h);
  await h.ui.refresh();
  assert.equal(h.el("preview-ticket").value, "ticket-3");
  assert.equal(h.el("preview-open-form").action, address + "/_agents/bootstrap");
  assert.equal(h.el("preview-open").disabled, false);
  h.ui.dispose();
});
test("revoke clears ticket and waits for explicit revoked response", async () => {
  const h = harness(async (path) =>
    path.endsWith("/previews")
      ? admission()
      : path.endsWith("/revoke")
        ? { ...admission().preview, phase: "revoked" }
        : ticket(),
  );
  await h.ui.prepare();
  await h.ui.revoke();
  assert.equal(h.el("preview-ticket").value, "");
  assert.equal(h.el("preview-status").textContent, "Preview revoked.");
  h.ui.dispose();
});
test("dashboard role, current generation and project fences dispose panel", () => {
  const assets = readFileSync(new URL("./assets.go", import.meta.url), "utf8");
  const functions = assets.slice(
    assets.indexOf("function previewMachineAllowed"),
    assets.indexOf("function fileStreamMachineAllowed"),
  );
  let disposed = 0;
  const elements = {};
  const ctx = vm.createContext({
    previewEnabled: true,
    canManage: true,
    projectID: "p",
    previewTarget: { project: "p", machine: "m", generation: 1, node: "n" },
    previewPanel: {
      dispose() {
        disposed++;
      },
    },
    machines: [
      {
        id: "m",
        generation: 2,
        node_id: "n",
        desired_state: "running",
        observed_state: "running",
        runtime_current: true,
      },
    ],
    el: (id) => (elements[id] ??= {}),
  });
  vm.runInContext(functions, ctx);
  assert.equal(
    vm.runInContext("previewMachineAllowed(machines[0])", ctx),
    true,
  );
  vm.runInContext("canManage=false", ctx);
  assert.equal(
    vm.runInContext("previewMachineAllowed(machines[0])", ctx),
    false,
  );
  vm.runInContext("canManage=true;syncPreviewPanel()", ctx);
  assert.equal(disposed, 1);
  assert.equal(elements["preview-panel"].hidden, true);
  assert.match(
    assets,
    /method="post" target="_blank" rel="noopener"/,
  );
});
test("late bootstrap reply after dismissal never populates native form", async () => {
  let resolve, notify;
  const entered = new Promise((r) => (notify = r));
  const h = harness(async (path) =>
    path.endsWith("/previews")
      ? admission()
      : new Promise((r) => {
          resolve = r;
          notify();
        }),
  );
  const pending = h.ui.prepare();
  await entered;
  assert.equal(typeof resolve, "function");
  h.ui.dispose();
  resolve(ticket());
  await pending;
  assert.equal(h.el("preview-ticket").value, "");
  assert.equal(h.el("preview-open-form").action, undefined);
});

test("native bootstrap form uses gateway token field", () => {
  const assets = readFileSync(new URL("./assets.go", import.meta.url), "utf8");
  assert.match(assets, /id="preview-ticket" type="hidden" name="token"/);
  assert.doesNotMatch(assets, /id="preview-ticket"[^>]*name="ticket"/);
  const gateway = readFileSync(new URL("../previewgateway/gateway.go", import.meta.url), "utf8");
  assert.match(gateway, /r.PostForm.Get\("token"\)/);
});

test("preview bootstrap keeps opener isolation without suppressing Origin", () => {
  const assets = readFileSync(new URL("./assets.go", import.meta.url), "utf8");
  assert.match(assets, /id="preview-open-form" method="post" target="_blank" rel="noopener"/);
  assert.doesNotMatch(assets, /id="preview-open-form"[^>]*noreferrer/);
});

test("preview admission wake retries exact spec only after current runtime",async()=>{
 const calls=[];let creates=0;
 const h=harness(async(path,method,body)=>{
  calls.push({path,method,body});
  if(path.endsWith('/previews'))return ++creates===1?{status:'resuming'}:admission();
  if(path.endsWith('/machines?id='+machine))return {machines:[{id:machine,runtime_current:true,desired_state:'running',observed_state:'running'}]};
  return {bootstrap_url:origin+'/_agents/bootstrap',origin,ticket:'one-use',expires_at:new Date(Date.now()+20000).toISOString()};
 });
 await h.ui.prepare();
 assert.equal(creates,2);assert.deepEqual(calls[0].body,calls[2].body);
 assert.equal(calls.filter(c=>c.path.includes('bootstrap-tickets')).length,1);
 assert.equal(h.ui.route.id,id);
});
test("preview wake refusal creates no route or ticket",async()=>{
 for(const reason of ['resume_required','capacity_unavailable']){
  let calls=0;const h=harness(async()=>{calls++;throw Error(reason)});
  await h.ui.prepare();assert.equal(calls,1);assert.equal(h.ui.route,null);
  assert.match(h.el('preview-status').textContent,reason==='resume_required'?/Resume required/:/capacity/);
 }
});
