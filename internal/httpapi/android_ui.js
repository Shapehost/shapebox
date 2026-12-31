import { FileStreamController } from "/file-stream-controller.js";

const key = () => "exec-v2-" + Math.floor(Date.now() / 1000) + "-" + crypto.randomUUID().replaceAll("-", "");
const LIMIT = 64 * 1024 * 1024;
// Only this local mismatch can surface a specific text error. Service,
// transport and parser diagnostics may include the user's literal input.
class TextRuntimeMismatch extends Error {}
// Server-provided template statements are rendered only as text. A missing or
// unrecognized block is shown as unqualified rather than silently omitted.
export function androidLimitationLines(l) {
  if (!l || l.version !== 1 || !Array.isArray(l.statements) || l.raw_adb !== false) return ["Android limitations unavailable; treat this template as unqualified."];
  const lines = l.statements.filter(v => typeof v === "string" && v.length > 0 && v.length <= 512).slice(0, 16);
  return lines.length ? lines : ["Android limitations unavailable; treat this template as unqualified."];
}
export function androidForkDisclosureText(d) {
  if (!d || d.version !== 1 || typeof d.summary !== "string" || !d.summary || d.summary.length > 2048 || !Array.isArray(d.copied) || !Array.isArray(d.reset)) return "Fork disclosure unavailable: assume a fork copies all app data, Android identifiers and app credentials.";
  return d.summary;
}
// A typed pre-install refusal: the API's android_refusal must agree with the
// guest's typed result, and nothing may be reported as installed.
export function androidInstallRefusalText(record, decoded) {
  const r = record?.android_refusal;
  if (!r && !decoded?.refusal) return null;
  if (!r || r.code !== "apk_native_abi_unsupported" || decoded?.refusal !== r.code || r.installed !== false || decoded.installed_sha256 || typeof r.message !== "string" || !r.message || r.message.length > 1024 || r.package !== decoded.package || !Array.isArray(r.apk_native_abis) || r.apk_native_abis.length === 0 || r.apk_native_abis.join() !== (decoded.apk_native_abis || []).join()) throw Error("Install refusal mismatch");
  return "Install refused (" + r.code + "): " + r.message;
}
// Match androidops.Binding.Valid before a describe result can enable actions.
// RegExp.test coerces arrays to strings, so check wire types first.
const hexID = value => typeof value === "string" && /^[0-9a-f]{32}$/.test(value);
const digest = value => typeof value === "string" && /^[0-9a-f]{64}$/.test(value);
function validRuntimeBinding(b) {
  return b?.version === 2 && typeof b.guest_boot_id === "string" &&
    /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/.test(b.guest_boot_id) &&
    hexID(b.agent_epoch) && digest(b.profile_sha256) && digest(b.container_id) && digest(b.container_epoch);
}

function validText(text) {
  if (typeof text !== "string" || !text || text.includes("\0")) return false;
  const bytes = new TextEncoder().encode(text);
  // A leading U+FEFF is literal input. Preserve it when checking for unpaired surrogates.
  return bytes.length <= 4096 && text === new TextDecoder("utf-8", {fatal:true, ignoreBOM:true}).decode(bytes);
}

// Only the pinned guest's pre-dispatch failures for these two commands
// have an untyped terminal result. Require the exact request and wire shape.
function displayRefusal(p, record) {
  if (!validRuntimeBinding(p.binding) || !hexID(p.display_epoch) ||
      p.transfer_id !== undefined || p.package !== undefined || p.upload !== undefined) return false;
  const valid = p.action === "text" ? validText(p.text) && p.orientation === undefined :
    p.action === "orientation" && ["portrait", "landscape"].includes(p.orientation) && p.text === undefined;
  const x = record.result;
  return valid && record.status === "completed" && record.android_refusal === undefined &&
    x?.version === 1 && x.exec_id === record.id && x.command_sha256 === record.command_sha256 &&
    x.status === record.status && x.exit_code === 1 && x.timed_out === false && x.canceled === false && x.truncated === false &&
    (x.retirement_version === undefined || x.retirement_version === 1) &&
    [x.stdout, x.stderr, x.error_code].every(v => v === undefined || v === "");
}

export class AndroidUI {
  constructor({ root, api, project, machine, startOperationID, onDisplayChange, limitations, forkDisclosure }) {
    this.onDisplayChange=onDisplayChange; this.display=null;
    this.root = root; this.api = api; this.project = project; this.machine = machine;
    this.startOperationID = startOperationID; this.inputAdmission = null;
    this.base = `/v1/projects/${project}/machines/${machine}/android/actions`;
    this.dead = false; this.pending = null; this.binding = null;
    root.replaceChildren();
    const add = (tag, text) => { const n = document.createElement(tag); n.textContent = text; root.append(n); return n; };
    add("h3", "Android applications");
    add("h4", "Template limitations");
    const limits = add("ul", ""); limits.setAttribute("aria-label", "Android template limitations");
    for (const line of androidLimitationLines(limitations)) { const item = document.createElement("li"); item.textContent = line; limits.append(item); }
    add("p", "Snapshot and fork: " + androidForkDisclosureText(forkDisclosure));
    add("p", "Upload one APK up to 64 MiB, install it, then select its package to launch. Pending or unknown operations must be checked before another action.");
    this.status = add("p", "Connect to verify this Android runtime."); this.status.setAttribute("role", "status");
    this.file = add("input", ""); this.file.type = "file"; this.file.accept = ".apk,application/vnd.android.package-archive";
    this.packages = add("select", ""); this.packages.setAttribute("aria-label", "Installed Android package");
    this.buttons = [];
    const button = (text, fn) => { const b = add("button", text); b.type = "button"; b.onclick = () => this.invoke(fn); this.buttons.push(b); return b; };
    this.connect = button("Connect", () => this.submit("describe"));
    this.install = button("Upload and install APK", () => this.upload());
    this.list = button("Refresh packages", () => this.submit("list"));
    this.launch = button("Launch package", () => this.submit("launch", {package: this.packages.value}));
    this.logs = add("pre", ""); this.logs.setAttribute("aria-label", "Android main log");
    this.logcat = button("Read recent Android log", () => this.submit("logcat"));
    this.uninstall = button("Uninstall selected package and remove its app data", () => this.submit("uninstall", {package: this.packages.value}));
    this.text = add("textarea", ""); this.text.maxLength = 4096; this.text.autocomplete = "off"; this.text.spellcheck = false; this.text.setAttribute("aria-label", "Text for focused Android field");
    add("p", "Focus a field in Android, then send up to 4096 UTF-8 bytes of literal text, including Unicode and percent signs. Input is retained privately with the operation.");
    this.sendText = button("Send text to focused Android field", () => this.submitText());
    this.portrait = button("Rotate to portrait", () => this.rotate("portrait"));
    this.landscape = button("Rotate to landscape", () => this.rotate("landscape"));
    this.check = button("Check same operation", () => this.recover());
    this.retryUpload = button("Retry same APK upload and install", () => this.resumeUpload("retry"));
    this.cancelUpload = button("Cancel APK upload and skip install", () => this.resumeUpload("cancel"));
    this.transfer = new FileStreamController({request: (path, body) => this.request(path, body), onChange: s => {
      if (this.dead) return; this.transferID = s.transferId || this.transferID;
      if (["committed", "complete"].includes(s.phase)) this.uploadCommitted = true;
      this.status.textContent = "APK upload: " + s.phase;
    }});
    this.render();
  }
  request(path, body) { if (this.dead) throw Error("Panel closed"); return this.api(path, body === undefined ? "GET" : "POST", body); }
  render() {
    const locked = !!this.busy || this.dead;
    const active = this.transfer.active;
    const blocked = locked || !!this.pending || !!active;
    for (const b of this.buttons) b.disabled = blocked || !this.binding;
    this.file.disabled = blocked;
    this.packages.disabled = blocked;
    this.portrait.disabled ||= !this.display;
    this.landscape.disabled ||= !this.display;
    this.sendText.disabled ||= !this.display?.ready;
    this.uninstall.disabled ||= !this.packages.value;
    this.launch.disabled ||= !this.packages.value;
    this.connect.disabled = blocked;
    this.check.disabled = locked || (!this.pending && !active?.path);
    this.retryUpload.disabled = locked || !active?.input || !!this.skipInstall;
    this.cancelUpload.disabled = locked || !active;
  }
  async invoke(fn) {
    if (this.busy || this.dead) return;
    this.busy = true; this.render();
    try { await fn(); }
    catch (e) {
      if (this.dead) return;
      const active = this.transfer.active;
      let advice = "";
      if (this.pending) advice = " Check the same operation; do not submit a replacement.";
      else if (active && !active.input) advice = " Cancel the upload and select a readable APK.";
      else if (active) advice = this.skipInstall ? " Retry cancellation to confirm release." : " Retry the same APK upload or cancel it.";
      const message = this.pending?.action !== "text" ? e.message :
        e instanceof TextRuntimeMismatch ? "Text runtime binding mismatch" : "Text input outcome is unresolved";
      this.status.textContent = message + "." + advice;
    } finally { this.busy = false; this.render(); }
  }
  async resumeUpload(method) {
    if (this.pending || !this.transfer.active || this.dead) return;
    // A lost cancellation reply must never turn a later status check into an install.
    if (method === "cancel") this.skipInstall = true;
    if (method === "retry" && this.skipInstall) return;
    await this.transfer[method]();
    if (this.dead || this.transfer.active || !this.uploadCommitted) return;
    if (this.skipInstall) {
      this.status.textContent = "APK upload already committed. Installation skipped.";
      return;
    }
    await this.submit("install", {transfer_id: this.transferID});
  }
  async submit(action, extra = {}) {
    if (this.pending || this.transfer.active) throw Error("An operation is unresolved");
    if (action !== "describe" && !this.binding) throw Error("Connect first");
    if (this.logs) this.logs.textContent = "";
    this.pending = { key: key(), action, ...(action === "describe" ? {} : {binding: this.binding}), ...extra };
    await this.recover();
  }
  async recover() {
    if (!this.pending && this.transfer.active) {
      await this.resumeUpload("recover");
      return;
    }
    const pending = this.pending;
    if (!pending) return;
    if (!this.operationID && !this.inputAdmission) {
      const op = (await this.request(this.base, pending))?.operation;
      if (this.dead || pending !== this.pending) return;
      this.operationID = op?.id;
      if (pending.action === "text" || pending.action === "orientation") {
        // Preserve the POST identity across pending reads and lost replies.
        // Never retain an admission's private result or send these pins back.
        const {id, project_id, machine_id, start_operation_id, command_sha256} = op || {};
        const pendingOnly = op?.status === "pending" && op.result === undefined && op.android_refusal === undefined;
        const refused = op?.status === "completed" && displayRefusal(pending, op);
        this.inputAdmission = {id, project_id, machine_id, start_operation_id, command_sha256,
          action:pending.action, key:pending.key, pendingOnly, refused};
      }
    }
    const op = this.inputAdmission;
    // Legacy ID-only responses can still supply a typed success, never a bare refusal.
    const bound = op && [op.project_id, op.machine_id, op.start_operation_id, op.command_sha256].some(v => v !== undefined);
    if (!hexID(this.operationID)) throw Error("Invalid operation identity");
    if (bound && (op.id !== this.operationID || op.action !== pending.action || op.key !== pending.key ||
        !hexID(op.project_id) || op.project_id !== this.project || !hexID(op.machine_id) || op.machine_id !== this.machine ||
        !hexID(op.start_operation_id) || (this.startOperationID !== undefined && op.start_operation_id !== this.startOperationID) ||
        !digest(op.command_sha256))) throw Error("Operation admission mismatch");
    const r = await this.request(this.base + "/" + this.operationID);
    if (this.dead || pending !== this.pending) return;
    const result = r.result;
    if (bound && (r.id !== op.id || r.project_id !== op.project_id || r.machine_id !== op.machine_id ||
        r.start_operation_id !== op.start_operation_id || r.command_sha256 !== op.command_sha256 ||
        (result != null && (result.exec_id !== op.id || result.status !== r.status || result.command_sha256 !== op.command_sha256)))) {
      throw Error("Operation identity mismatch");
    }
    if (r.status === "pending") {
      this.status.textContent = "Android " + pending.action + ": pending";
      return;
    }
    const refused = bound && displayRefusal(pending, r);
    // A replayed POST can already contain the terminal response. Do not
    // release controls if it conflicts with the later GET. A bare exit
    // also needs the selected inventory row's independent start ID.
    if ((op?.refused && !refused) ||
        (refused && ((!op.pendingOnly && !op.refused) || op.start_operation_id !== this.startOperationID))) {
      throw Error("Input result differs from the original admission or runtime");
    }
    if (refused) {
      if (pending.action === "orientation") {
        this.display = null;
        await this.onDisplayChange?.({ready:false});
        if (this.dead || pending !== this.pending) return;
        this.status.textContent = "Rotation refused because the display changed. Connect again to refresh the display.";
      } else {
        this.status.textContent = "Text input refused. No editor was ready. Focus a field before sending new text.";
      }
      this.pending = null; this.operationID = null; this.inputAdmission = null;
      return;
    }
    if (r.status !== "completed" || result?.exit_code !== 0 || result.timed_out || result.canceled || result.truncated) {
      this.status.textContent = "Android " + pending.action + " outcome is unresolved. This panel will not repeat the action.";
      return;
    }
    const decoded = JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(result.stdout), c => c.charCodeAt(0))));
    if (decoded.operation_id !== this.operationID || decoded.device_id !== this.machine || decoded.action !== this.pending.action) throw Error("Operation identity mismatch");
    const describing = this.pending.action === "describe";
    if (describing && (decoded.version !== 1 || !hexID(decoded.operation_id) || !hexID(decoded.device_id) || !validRuntimeBinding(decoded.binding))) throw Error("Invalid runtime binding");
    if (["describe","orientation"].includes(this.pending.action) && decoded.display != null) {
      const d=decoded.display, dimensions=d.orientation==="portrait"?[720,1280]:d.orientation==="landscape"?[1280,720]:[];
      if (!dimensions.length||!hexID(d.epoch)||typeof d.ready!=="boolean"||d.width!==dimensions[0]||d.height!==dimensions[1]) throw Error("Display identity mismatch");
      if(this.pending.action==="orientation"&&(!d.ready||d.orientation!==this.pending.orientation||d.epoch===this.pending.display_epoch||!decoded.binding||Object.keys(this.pending.binding).some(k=>decoded.binding[k]!==this.pending.binding[k]))) throw Error("Rotation result mismatch");
      await this.onDisplayChange?.(d);
      if (this.dead) return;
      this.display = d;
    } else if (this.pending.action === "orientation") throw Error("Missing rotation result");
    else if (describing) {
      // A desktop can outlive this panel. Invalidate it even on the first describe.
      await this.onDisplayChange?.({ready:false});
      if (this.dead) return;
      this.display = null;
    }
    if (describing) {
      if (this.binding && (Object.keys(this.binding).length !== Object.keys(decoded.binding).length ||
          Object.keys(this.binding).some(k => this.binding[k] !== decoded.binding[k]))) {
        this.packages.replaceChildren();
        this.text.value = "";
        this.file.value = "";
      }
      this.binding = decoded.binding;
    }
    if (this.pending.action === "text" && (!decoded.binding || Object.keys(this.pending.binding).some(k => decoded.binding[k] !== this.pending.binding[k]))) throw new TextRuntimeMismatch("Text runtime binding mismatch");
    if (this.pending.action === "logcat") {
      if ((!decoded.binding || Object.keys(this.pending.binding).some(k => decoded.binding[k] !== this.pending.binding[k]) || Object.keys(decoded.binding).length !== Object.keys(this.pending.binding).length) || typeof (decoded.log ?? "") !== "string" || new TextEncoder().encode(decoded.log || "").length > 1024) throw Error("Log binding or size mismatch");
      this.logs.textContent = (decoded.log_truncated ? "[Tail limited to 1 KiB]\n" : "") + (decoded.log || "[No recent main-buffer entries]");
    }
    if (this.pending.action === "uninstall") {
      if (decoded.package !== this.pending.package || !decoded.binding || Object.keys(this.pending.binding).some(k => decoded.binding[k] !== this.pending.binding[k])) throw Error("Uninstalled package identity mismatch");
      for (const option of [...this.packages.options]) if (option.value === decoded.package) option.remove();
    }
    if (this.pending.action === "install") {
      const refusal = androidInstallRefusalText(r, decoded);
      if (refusal) { this.status.textContent = refusal; this.pending = null; this.operationID = null; return; }
    }
    if (this.pending.action === "list") {
      this.packages.replaceChildren(); for (const p of decoded.packages || []) { const option = document.createElement("option"); option.value = p; option.textContent = p; this.packages.append(option); }
    }
    this.status.textContent = "Android " + this.pending.action + " completed." + (decoded.installed_sha256 ? " Verified installed package: " + decoded.package + ". Installed APK SHA-256: " + decoded.installed_sha256 + ". Refresh packages to select the application." : "");
    if (describing && !this.display) this.status.textContent = "Connected without a display. Connect again to check display readiness.";
    else if (describing && !this.display.ready) this.status.textContent = "Connected. The display is not ready. Rotate to recover the display or connect again to check readiness.";
    if (this.pending.action === "text") this.status.textContent = "Text input command completed. Verify the focused Android field; application delivery is not confirmed by this receipt.";
    this.pending = null; this.operationID = null; this.inputAdmission = null;
  }
  async rotate(orientation) {
    if(this.pending||!this.binding||!this.display||!["portrait","landscape"].includes(orientation))throw Error("Connect and resolve the current operation first");
    await this.onDisplayChange?.({...this.display,orientation,ready:false});
    if(this.dead)return;
    await this.submit("orientation",{orientation,display_epoch:this.display.epoch});
  }
  async submitText() {
    const text = this.text.value;
    if (!validText(text)) {
      throw Error("Use 1–4096 UTF-8 bytes without NUL or malformed Unicode");
    }
    if (this.pending || !this.binding || !this.display?.ready) throw Error("Connect and resolve the current operation first");
    this.text.value = "";
    await this.submit("text", {text,display_epoch:this.display.epoch});
  }
  async upload() {
    const file = this.file.files?.[0]; if (!file || file.size < 1 || file.size > LIMIT) throw Error("Select an APK between 1 byte and 64 MiB");
    this.skipInstall = false; this.uploadCommitted = false; this.transferID = null;
    await this.transfer.upload({project: this.project, machine: this.machine, file, name: "apk-" + crypto.randomUUID() + ".apk", key: crypto.randomUUID()});
    if (this.dead) return;
    if (!this.uploadCommitted || !this.transferID) throw Error("Upload is not committed");
    await this.submit("install", {transfer_id: this.transferID});
  }
  dispose() { this.dead = true; this.transfer.reset(); this.root.replaceChildren(); }
}
if (typeof window !== "undefined") window.AgentsAndroidUI = AndroidUI;
