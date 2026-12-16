import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import vm from "node:vm";
import {
  PUBLISH_REFUSED,
  REFUSED_BEFORE_OPEN,
  TRANSFER_CLOSE_MESSAGES,
} from "./file_stream_controller.js";
const source = readFileSync(
  new URL("./file_stream_ui.js", import.meta.url),
  "utf8",
)
  .replace(/^import .*;\n/, "")
  .replace("export class FileStreamUI", "class FileStreamUI");
function harness() {
  const elements = new Map(),
    calls = [],
    revoked = [],
    downloads = [];
  let controller;
  const el = (id) => {
    if (!elements.has(id))
      elements.set(id, {
        value: "",
        files: [],
        disabled: false,
        textContent: "",
        listeners: {},
        addEventListener(k, f) {
          this.listeners[k] = f;
        },
        removeEventListener(k, f) {
          if (this.listeners[k] === f) delete this.listeners[k];
        },
      });
    return elements.get(id);
  };
  class Controller {
    constructor(options) {
      this.options = options;
      controller = this;
    }
    async upload(q) {
      calls.push(["upload", q]);
      if (this.failWith) throw this.failWith;
      this.options.onChange({
        phase: "sending",
        transferId: "transfer",
        bytes: 1,
        total: 2,
      });
    }
    async download(q) {
      calls.push(["download", q]);
      if (this.failWith) throw this.failWith;
    }
    async retry() {
      calls.push(["retry"]);
    }
    async recover() {
      calls.push(["recover"]);
    }
    async cancel() {
      calls.push(["cancel"]);
    }
    reset() {
      calls.push(["reset"]);
      this.options.onChange({ phase: "idle" });
    }
  }
  const window = {};
  vm.runInNewContext(source, {
    window,
    FileStreamController: Controller,
    PUBLISH_REFUSED,
    REFUSED_BEFORE_OPEN,
    TRANSFER_CLOSE_MESSAGES,
    Blob,
    crypto: { randomUUID: () => "a-b-c" },
    URL: {
      createObjectURL: () => "blob:verified",
      revokeObjectURL: (u) => revoked.push(u),
    },
    document: {
      createElement: () => ({
        click() {
          downloads.push(this);
        },
      }),
    },
  });
  const ui = new window.AgentsFileStreamUI({
    element: el,
    api: async () => ({}),
    project: "p",
    machine: "m",
  });
  return { ui, el, calls, revoked, downloads, controller };
}
for (const [action, method] of [
  ["put", "upload"],
  ["get", "download"],
]) {
  test(`${method} validates the workspace filename without trimming`, async () => {
    const h = harness();
    const field = h.el("file-transfer-name");
    h.el("file-transfer-input").files = [{ size: 1 }];
    for (const edge of [" ", "\t", "\u00a0", "\uFEFF"]) {
      for (const name of [edge + "report.txt", "report.txt" + edge]) {
        field.value = name;
        await h.ui.start(action);
        assert.equal(h.calls.length, 0, JSON.stringify(name));
        assert.equal(field.value, name);
        assert.match(h.el("file-transfer-status").textContent, /workspace filename/);
      }
    }
    const valid = "Report_1-".padEnd(124, "a") + ".txt";
    field.value = valid;
    await h.ui.start(action);
    assert.equal(h.calls.length, 1);
    assert.equal(h.calls[0][0], method);
    assert.equal(h.calls[0][1].name, valid);
  });
}
test("workspace basename and64MiB limit rejectbeforecontroller", async () => {
  const h = harness();
  h.el("file-transfer-name").value = "../secret";
  h.el("file-transfer-input").files = [{ size: 1 }];
  await h.ui.start("put");
  assert.equal(h.calls.length, 0);
  h.el("file-transfer-name").value = "safe";
  h.el("file-transfer-input").files = [{ size: 64 * 1024 * 1024 + 1 }];
  await h.ui.start("put");
  assert.equal(h.calls.length, 0);
  h.el("file-transfer-input").files = [{ size: 0 }];
  await h.ui.start("put");
  assert.equal(h.calls[0][0], "upload");
  assert.equal(h.calls[0][1].key, "abc");
});
test("activeprogress preventsreplacement andexposes cancel", async () => {
  const h = harness();
  h.el("file-transfer-name").value = "safe";
  h.el("file-transfer-input").files = [{ size: 2 }];
  await h.ui.start("put");
  assert.equal(h.el("file-transfer-upload").disabled, true);
  assert.equal(h.el("file-transfer-cancel").disabled, false);
  assert.match(h.el("file-transfer-progress").textContent, /1 \/ 2/);
  await h.ui.start("get");
  assert.equal(h.calls.length, 1);
  h.controller.options.onChange({
    phase: "needs_attention",
    transferId: "transfer",
  });
  assert.equal(h.el("file-transfer-retry").disabled, false);
  assert.equal(h.el("file-transfer-status-check").disabled, false);
  h.el("file-transfer-retry").listeners.click();
  await Promise.resolve();
  assert.equal(h.calls.at(-1)[0], "retry");
});
test("verifiedBlob requires explicitsave andurlrevoked ondispose", () => {
  const h = harness();
  h.controller.options.onDownload(new Blob(["verified"]), "safe.bin");
  assert.equal(h.downloads.length, 0);
  h.ui.save();
  assert.equal(h.downloads.length, 1);
  assert.equal(h.downloads[0].download, "safe.bin");
  h.ui.dispose();
  assert.deepEqual(h.revoked, ["blob:verified"]);
  h.controller.options.onDownload(new Blob(["late"]), "late.bin");
  h.ui.save();
  assert.equal(h.downloads.length, 1);
  assert.equal(h.el("file-transfer-input").value, "");
});
test("teardown rejects latecallbacks andclearslisteners", () => {
  const h = harness();
  h.ui.changed({ phase: "sending", transferId: "secret" });
  h.ui.dispose();
  h.controller.options.onChange({ phase: "complete", transferId: "late" });
  assert.equal(h.el("file-transfer-id").textContent, "");
  assert.deepEqual(Object.keys(h.el("file-transfer-upload").listeners), []);
  assert.equal(h.calls.at(-1)[0], "reset");
});

const dashboard = readFileSync(new URL("./assets.go", import.meta.url), "utf8")
  .split("const script = `")[1]
  .split("`")[0];
test("dashboard capability/role/incarnation gates andteardown", async () => {
  const elements = new Map();
  class E {
    constructor() {
      this.value = "";
      this.children = [];
      this.textContent = "";
    }
    addEventListener() {}
    replaceChildren(...x) {
      this.children = x;
    }
    append(...x) {
      this.children.push(...x);
    }
    setAttribute() {}
  }
  const el = (id) => {
    if (!elements.has(id)) elements.set(id, new E());
    return elements.get(id);
  };
  let disposed = 0;
  const context = vm.createContext({
    AbortController,
    document: { getElementById: el, createElement: () => new E() },
    window: {
      addEventListener() {},
      AgentsFileStreamUI: class {
        dispose() {
          disposed++;
        }
      },
    },
    location: { pathname: "/login" },
    history: { replaceState() {} },
    setTimeout: () => 1,
    clearTimeout() {},
    crypto: { randomUUID: () => "key" },
    fetch: async () => ({
      status: 401,
      ok: false,
      json: async () => ({ error: "unauthorized" }),
    }),
  });
  vm.runInContext(dashboard, context);
  await new Promise((r) => setImmediate(r));
  const run = (s) => vm.runInContext(s, context);
  run(
    "projectID='p';machines=[{id:'m',node_id:'n',generation:1,desired_state:'running',observed_state:'running',runtime_current:true}];canManage=true",
  );
  assert.equal(run("fileStreamMachineAllowed(machines[0])"), false);
  run("fileStreamEnabled=true");
  assert.equal(run("fileStreamMachineAllowed(machines[0])"), true);
  run("canManage=false");
  assert.equal(run("fileStreamMachineAllowed(machines[0])"), false);
  run(
    "canManage=true;openFileStreamPanel(machines[0]);machines[0].generation=2;syncFileStreamPanel()",
  );
  assert.equal(disposed, 1);
  assert.equal(el("file-transfer-panel").hidden, true);
  run("openFileStreamPanel(machines[0]);clearMachines()");
  assert.equal(disposed, 2);
});

test("late upload failure cannot overwrite newer successful cancellation", async () => {
  const h = harness();
  let rejectUpload;
  h.controller.upload = () =>
    new Promise((resolve, reject) => {
      rejectUpload = reject;
      h.controller.options.onChange({ phase: "sending", transferId: "owned" });
    });
  h.controller.cancel = async () => {
    h.controller.options.onChange({ phase: "released", transferId: "owned" });
  };
  h.el("file-transfer-name").value = "safe.bin";
  h.el("file-transfer-input").files = [{ size: 1 }];
  const uploading = h.ui.start("put");
  await h.ui.invoke(() => h.controller.cancel());
  rejectUpload(new Error("stream closed by cancellation"));
  await uploading;
  assert.equal(h.ui.phase, "released");
  assert.equal(h.el("file-transfer-status").textContent, "Transfer released.");
  assert.equal(h.el("file-transfer-save").disabled, true);
  assert.equal(h.el("file-transfer-upload").disabled, false);
  assert.equal(h.el("file-transfer-retry").disabled, true);
  assert.equal(h.el("file-transfer-id").textContent, "Transfer owned");
});

test("a typed close reason explains needs_attention and keeps the recovery advice", async () => {
  for (const [closeReason, cause] of [
    ["attachment_busy", TRANSFER_CLOSE_MESSAGES.attachment_busy],
    ["unauthorized", TRANSFER_CLOSE_MESSAGES.unauthorized],
    ["refused_before_open", REFUSED_BEFORE_OPEN],
  ]) {
    const h = harness();
    h.el("file-transfer-name").value = "report.txt";
    h.controller.failWith = Object.assign(new Error("closed"), { closeReason });
    await h.ui.start("get");
    const text = h.el("file-transfer-status").textContent;
    assert.ok(text.startsWith(cause + " "), text);
    assert.match(text, /Check status or retry the same transfer/);
  }
  const h = harness();
  h.el("file-transfer-name").value = "report.txt";
  h.controller.failWith = Object.assign(new Error("closed"), { closeReason: "<b>forged</b>" });
  await h.ui.start("get");
  assert.match(h.el("file-transfer-status").textContent, /^Transfer outcome needs checking/);
});
// BRW-83: a publish the guest refused because the name exists is terminal:
// the message says so and a new upload may start at once.
test("refused publish is terminal and names the existing file", async () => {
  const h = harness();
  const refused = new Error(PUBLISH_REFUSED);
  refused.publishRefused = "target_exists";
  h.controller.failWith = refused;
  h.el("file-transfer-input").files = [new Blob(["upload"])];
  h.el("file-transfer-name").value = "taken.txt";
  h.el("file-transfer-upload").listeners.click();
  await new Promise((r) => setTimeout(r));
  assert.equal(h.el("file-transfer-status").textContent, PUBLISH_REFUSED);
  assert.equal(h.el("file-transfer-retry").disabled, true);
  assert.equal(h.el("file-transfer-upload").disabled, false);
  h.controller.failWith = null;
  h.el("file-transfer-upload").listeners.click();
  await new Promise((r) => setTimeout(r));
  assert.equal(h.calls.filter((c) => c[0] === "upload").length, 2);
});

test("terminal transfers cannot re-enter recovery after the controller drops them", async () => {
  for (const phase of ["complete", "released", "committed", "canceled", "target_exists"]) {
    const h = harness();
    h.ui.changed({ phase, transferId: "original" });
    if (phase === "target_exists") assert.equal(h.el("file-transfer-status").textContent, PUBLISH_REFUSED);
    assert.equal(h.el("file-transfer-status-check").disabled, true, phase);
    assert.equal(h.el("file-transfer-id").textContent, "Transfer original");
    for (const action of ["status-check", "cancel", "retry"])
      h.el("file-transfer-" + action).listeners.click();
    assert.deepEqual(h.calls, []);
    h.el("file-transfer-name").value = "next.txt";
    await h.ui.start("get");
    assert.equal(h.calls[0][0], "download");
  }
});

test("recovery buttons stay locked during status, retry and release requests", () => {
  for (const phase of ["checking", "preparing", "canceling"]) {
    const h = harness();
    h.ui.changed({ phase, transferId: "original" });
    for (const action of ["status-check", "retry", "upload", "download"]) {
      const button = h.el("file-transfer-" + action);
      assert.equal(button.disabled, true, phase + " " + action);
      button.listeners.click();
    }
    const cancel = h.el("file-transfer-cancel");
    assert.equal(cancel.disabled, phase === "canceling");
    if (cancel.disabled) cancel.listeners.click();
    assert.deepEqual(h.calls, []);
  }
});


test("release without retained download bytes only advises a status check", () => {
  const h = harness();
  h.ui.changed({ phase: "releasing", transferId: "owned" });
  assert.equal(h.el("file-transfer-status").textContent, "Release is pending. Check status again.");
  assert.equal(h.el("file-transfer-save").disabled, true);
  assert.equal(h.el("file-transfer-status-check").disabled, false);
});
