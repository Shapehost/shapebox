import { FileStreamController, PUBLISH_REFUSED, REFUSED_BEFORE_OPEN, TRANSFER_CLOSE_MESSAGES } from "/file-stream-controller.js";

const LIMIT = 64 * 1024 * 1024;
const activePhases = new Set([
  "preparing",
  "checking",
  "sending",
  "receiving",
  "canceling",
  "reconnecting",
]);
const terminalPhases = new Set([
  "complete",
  "committed",
  "released",
  "canceled",
  "target_exists",
]);
const downloadReadyMessage = "Download verified. Choose Save verified file.";
const names = {
  idle: "Choose a file to upload, or enter a workspace filename to download.",
  preparing: "Preparing transfer…",
  checking: "Checking transfer status…",
  canceling: "Canceling and releasing transfer…",
  sending: "Uploading…",
  receiving: "Downloading and verifying…",
  reconnecting: "Host connection is renewing. Retrying the same request…",
  complete: "Transfer verified.",
  committed: "Upload committed.",
  released: "Transfer released.",
  canceled: "Transfer canceled before dispatch.",
  target_exists: PUBLISH_REFUSED,
  pending_discovery: "Waiting for the guest. Retry the same transfer.",
  ready: "Guest ready. Retry the same transfer to prepare the file.",
  allocated: "Upload reserved; bytes are not verified yet.",
  prepared: "Bytes prepared. Use Retry same transfer to finish.",
  releasing: "Release is pending. Check status again.",
  needs_attention:
    "Transfer outcome needs checking. Check status or retry the same transfer; do not create a replacement.",
};
export class FileStreamUI {
  constructor({ element, api, project, machine, onDismiss = () => {} }) {
    this.el = element;
    this.project = project;
    this.machine = machine;
    this.dead = false;
    this.operation = 0;
    this.phase = "idle";
    this.transferId = "";
    this.saved = null;
    this.handlers = [];
    this.last = null;
    this.controller = new FileStreamController({
      request: (path, body) => {
        if (this.dead) throw Error("Panel closed");
        return api(path, body === undefined ? "GET" : "POST", body);
      },
      onChange: (s) => this.changed(s),
      onDownload: (blob, name) => this.downloadReady(blob, name),
    });
    this.bind("file-transfer-upload", () => this.start("put"));
    this.bind("file-transfer-download", () => this.start("get"));
    this.bind("file-transfer-cancel", () =>
      this.invoke(() => this.controller.cancel()),
    );
    this.bind("file-transfer-status-check", () =>
      this.invoke(() => this.controller.recover()),
    );
    this.bind("file-transfer-retry", () =>
      this.invoke(() => this.controller.retry()),
    );
    this.bind("file-transfer-save", () => this.save());
    this.bind("file-transfer-dismiss", onDismiss);
    this.changed({ phase: "idle" });
  }
  bind(id, fn) {
    const f = () => {
      if (!this.dead && !this.el(id).disabled) fn();
    };
    this.el(id).addEventListener("click", f);
    this.handlers.push([id, f]);
  }
  changed(s) {
    if (this.dead) return;
    this.phase = s.phase;
    this.transferId = s.transferId || this.transferId;
    const busy = activePhases.has(s.phase),
      unresolved = !terminalPhases.has(s.phase) && s.phase !== "idle";
    // A typed close reason explains why attention is needed; the advice to
    // check status or retry the same transfer stays.
    const cause =
      s.phase === "needs_attention" && typeof s.closeReason === "string"
        ? s.closeReason === "refused_before_open"
          ? REFUSED_BEFORE_OPEN
          : Object.hasOwn(TRANSFER_CLOSE_MESSAGES, s.closeReason)
            ? TRANSFER_CLOSE_MESSAGES[s.closeReason]
            : ""
        : "";
    this.el("file-transfer-status").textContent =
      s.recoveredDownload && this.saved
        ? downloadReadyMessage
        : s.phase === "releasing" && s.pendingDownload
          ? "Release is pending. Check status again or retry the same transfer."
          : (cause ? cause + " " : "") +
            (names[s.phase] || "Transfer status: " + String(s.phase));
    this.el("file-transfer-id").textContent = this.transferId
      ? "Transfer " + this.transferId
      : "";
    const known =
      Number.isSafeInteger(s.bytes) &&
      Number.isSafeInteger(s.total) &&
      s.bytes >= 0 &&
      s.bytes <= s.total &&
      s.total <= LIMIT;
    this.el("file-transfer-progress").textContent = known
      ? s.bytes.toLocaleString() + " / " + s.total.toLocaleString() + " bytes"
      : "";
    for (const id of [
      "file-transfer-upload",
      "file-transfer-download",
      "file-transfer-input",
      "file-transfer-name",
    ])
      this.el(id).disabled = busy || unresolved;
    this.el("file-transfer-cancel").disabled =
      !unresolved || s.phase === "canceling";
    this.el("file-transfer-status-check").disabled =
      busy || !unresolved || !this.transferId;
    this.el("file-transfer-retry").disabled = busy || !unresolved;
    this.el("file-transfer-save").disabled = !this.saved;
  }
  async invoke(fn) {
    const operation = ++this.operation;
    try {
      await fn();
    } catch (error) {
      if (!this.dead && operation === this.operation && error?.publishRefused) {
        // A definitive publish refusal is terminal (BRW-83): the transfer
        // is released and a new upload may start.
        this.phase = "target_exists";
        this.changed({ phase: "target_exists" });
      } else if (!this.dead && operation === this.operation) {
        this.phase = "needs_attention";
        this.changed({
          phase: "needs_attention",
          ...(typeof error?.closeReason === "string" && error.closeReason
            ? { closeReason: error.closeReason }
            : {}),
        });
      }
    }
  }
  async start(action) {
    if (
      this.dead ||
      activePhases.has(this.phase) ||
      (!terminalPhases.has(this.phase) && this.phase !== "idle")
    )
      return;
    const name = this.el("file-transfer-name").value.trim(),
      file = this.el("file-transfer-input").files?.[0];
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(name)) {
      this.el("file-transfer-status").textContent =
        "Enter one workspace filename using letters, numbers, dots, underscores or hyphens.";
      return;
    }
    if (
      action === "put" &&
      (!file ||
        !Number.isSafeInteger(file.size) ||
        file.size < 0 ||
        file.size > LIMIT)
    ) {
      this.el("file-transfer-status").textContent =
        "Choose a file of at most 64 MiB.";
      return;
    }
    this.clearDownload();
    this.transferId = "";
    const q = {
      project: this.project,
      machine: this.machine,
      name,
      key: crypto.randomUUID().replaceAll("-", ""),
    };
    if (file && action === "put") q.file = file;
    this.last = q;
    await this.invoke(() =>
      action === "put"
        ? this.controller.upload(q)
        : this.controller.download(q),
    );
  }
  downloadReady(blob, name) {
    if (this.dead) return;
    if (
      !(blob instanceof Blob) ||
      blob.size > LIMIT ||
      !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(name)
    ) {
      this.changed({ phase: "needs_attention" });
      return;
    }
    this.clearDownload();
    this.saved = { blob, name, url: URL.createObjectURL(blob) };
    this.el("file-transfer-save").disabled = false;
    this.el("file-transfer-status").textContent = downloadReadyMessage;
  }
  save() {
    if (this.dead || !this.saved) return;
    const link = document.createElement("a");
    link.href = this.saved.url;
    link.download = this.saved.name;
    link.rel = "noopener";
    link.click();
  }
  clearDownload() {
    if (this.saved) URL.revokeObjectURL(this.saved.url);
    this.saved = null;
    this.el("file-transfer-save").disabled = true;
  }
  dispose() {
    if (this.dead) return;
    this.dead = true;
    this.operation++;
    this.controller.reset();
    this.clearDownload();
    this.last = null;
    this.el("file-transfer-input").value = "";
    this.el("file-transfer-name").value = "";
    this.el("file-transfer-id").textContent = "";
    this.el("file-transfer-progress").textContent = "";
    for (const [id, fn] of this.handlers)
      this.el(id).removeEventListener("click", fn);
    this.handlers = [];
  }
}
window.AgentsFileStreamUI = FileStreamUI;
