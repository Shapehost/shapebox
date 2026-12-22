(function (root) {
  "use strict";
  const MAX_INPUT = 4096, MAX_QUEUE = 32768, MAX_READ = 16384;
  const hex32 = /^[a-f0-9]{32}$/, hex64 = /^[a-f0-9]{64}$/;
  const integer = n => Number.isSafeInteger(n) && n >= 0;
  // A ticket request is safe to repeat: issuing one does not touch the shell.
  // The control plane answers 503 node_relay_reconnecting while the node's
  // relay connection is being replaced (for example certificate rotation),
  // and 503 node_relay_timeout when the node's live relay did not answer the
  // discovery in time (busy with earlier requests). Only those answers are
  // retried, at most RELAY_RETRIES times with backoff.
  const RELAY_RETRIES = 2;
  const relayReconnecting = error => error?.status === 503 && (error?.message === "node_relay_reconnecting" || error?.message === "node_relay_timeout");
  function relayRetryDelay(error, attempt) { const advertised = Number(error?.retryAfter); const base = Number.isFinite(advertised) && advertised > 0 && advertised <= 5 ? advertised : 1; return Math.min(base * 1000 * 2 ** attempt, 4000); }
  function attachFailure(error) {
    if (error?.status === 401) return "Sign in again to reconnect to this terminal.";
    if (error?.status === 403) return "Terminal access denied. Verify your project permissions before reconnecting.";
    if (error?.status === 409 && error.message === "quota_exceeded")
      return "Terminal ticket limit reached. Unused tickets expire within 60 seconds. Reconnect explicitly. The shell may expire while you wait.";
    if (relayReconnecting(error)) return error.message === "node_relay_timeout"
      ? "The host did not respond in time. Reconnect to the same terminal shortly."
      : "The host connection is still renewing. Reconnect to the same terminal shortly.";
    if (error?.status === 503) return "The terminal service is unavailable. Reconnect to the same terminal shortly.";
    return "Could not connect to the terminal. Check your connection and reconnect to the same terminal.";
  }
  // Typed gateway close reasons (docs/operator/stream-close-reasons.md). A
  // reason counts only with its documented code. Each maps to the controller
  // status it leaves and a message; only attachment_busy is retried, once.
  const STREAM_CLOSE_CODES = Object.freeze({session_ended:4000,idle_timeout:4001,invalid_message:4002,relay_ended:4003,unauthorized:4401,revoked:4403,attachment_busy:4409,ticket_expired:4410,ticket_used:4411,generation_mismatch:4412,session_unavailable:4422,capacity:4429,server_error:4500,node_unavailable:4503,node_timeout:4504,server_shutdown:1001});
  const CLOSE_STATES = Object.freeze({
    session_ended: ["closed", "The terminal session has ended or expired. Start a new shell explicitly if needed."],
    idle_timeout: ["disconnected", "Disconnected after 60 seconds without terminal traffic. Reconnect explicitly."],
    invalid_message: ["error", "The terminal gateway refused a message. Reconnect explicitly."],
    relay_ended: ["disconnected", "The terminal stream ended. Reconnect explicitly."],
    unauthorized: ["error", "Terminal access is not authorized. Sign in again or ask a project owner for access."],
    revoked: ["error", "Terminal access lapsed or was revoked. Reconnect explicitly."],
    attachment_busy: ["disconnected", "Another browser tab or client is attached to this terminal. Disconnect it, then reconnect."],
    ticket_expired: ["disconnected", "The terminal ticket expired before it was used. Reconnect explicitly."],
    ticket_used: ["disconnected", "The terminal ticket was already used. Reconnect explicitly."],
    generation_mismatch: ["closed", "The machine restarted or moved since this shell was created. Start a new shell explicitly if needed."],
    session_unavailable: ["uncertain", "The terminal is not in an attachable state. Reconnect explicitly to recover this session."],
    capacity: ["disconnected", "The machine's terminal relay is busy. Reconnect shortly."],
    server_error: ["error", "The control plane could not attach the terminal. Reconnect explicitly."],
    node_unavailable: ["disconnected", "The machine host is unavailable or reconnecting. Reconnect shortly."],
    node_timeout: ["disconnected", "The machine host is busy and did not answer in time; its other streams continue. Reconnect shortly."],
    server_shutdown: ["disconnected", "The control plane is restarting. Reconnect explicitly."]
  });
  const REFUSED_BEFORE_OPEN = "The terminal gateway refused the connection before it opened (sign-in, access, rate limit or capacity). Reconnect explicitly.";
  const BUSY_RETRY_MS = 3000, BUSY_RETRIES = 1, BUSY_TICKET_MS = 60000;
  const closeReason = event => { const reason = typeof event?.reason === "string" ? event.reason : ""; return Object.hasOwn(STREAM_CLOSE_CODES, reason) && STREAM_CLOSE_CODES[reason] === event?.code ? reason : ""; };
  function encode(bytes) { let s = ""; for (const b of bytes) s += String.fromCharCode(b); return btoa(s); }
  function decode(s) { if (typeof s !== "string" || s.length > 21848 || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(s)) throw Error("Invalid terminal bytes"); const text = atob(s); const b = Uint8Array.from(text, c => c.charCodeAt(0)); if (b.length > MAX_READ || encode(b) !== s) throw Error("Invalid terminal bytes"); return b; }
  class TerminalController {
    constructor({api, socketFactory, render, timers = root, socketURL}) {
      this.api = api; this.socketFactory = socketFactory; this.render = render; this.timers = timers; this.socketURL = socketURL;
      this.idleTimeoutMS = 60000; this.status = "disconnected"; this.endObserved = false; this.generation = 0; this.cursor = 0; this.queue = []; this.queuedBytes = 0; this.pendingMutation = null; this.outstanding = null; this.epoch = null; this.nextSequence = null; this.disposed = false; this.closing = false; this.busyRetries = 0; this.retryTimer = undefined; this.busyTicketUntil = 0;
    }
    state(status, message = "") { this.status = status; this.render.state({status, terminalID: this.terminalID, creationPending: !!this.pendingCreate && !this.terminalID, message}); }
    cancelTimer() { if (this.timer !== undefined) this.timers.clearTimeout(this.timer); this.timer = undefined; }
    cancelRetry() { if (this.retryTimer !== undefined) this.timers.clearTimeout(this.retryTimer); this.retryTimer = undefined; }
    detach() {
      // Close has no sequence number. Never replay it on a new attachment.
      const closePending = this.outstanding?.op === "close";
      const notice = closePending ? " Close was not confirmed. Reconnect to check the shell before closing it again."
        : this.closing ? " Close was not sent."
        : this.queue.length ? " Unsent input and resize requests were discarded." : "";
      this.closing = false; this.queue = []; this.queuedBytes = this.pendingMutation?.bytes || 0;
      this.generation++; this.cancelTimer(); this.cancelRetry(); this.outstanding = null; this.rendering = false;
      const ws = this.ws; this.ws = null;
      if (ws) { ws.onopen = ws.onmessage = ws.onerror = ws.onclose = null; ws.close(); }
      return {closePending, notice};
    }
    disconnect() {
      if (this.disposed) return;
      const {closePending, notice} = this.detach();
      const message = this.pendingCreate && !this.terminalID ? "Creation is unresolved. Retry the same request explicitly."
        : this.pendingMutation ? "A mutation may have completed. Explicit reconnect preserves its exact sequence."
        : `Disconnected; shell availability is unconfirmed. Idle timeout: ${Math.ceil(this.idleTimeoutMS / 1000)} seconds without guest activity. Reconnect explicitly.`;
      this.state(this.pendingMutation || closePending ? "uncertain" : "disconnected", message + notice);
    }
    dispose() { this.detach(); this.disposed = true; this.queue = []; this.queuedBytes = 0; this.pendingMutation = null; this.pendingCreate = null; }
    // A typed close keeps an unconfirmed mutation uncertain; a session that
    // can no longer be attached is closed so New shell is offered.
    closed(event) {
      const reason = closeReason(event);
      if (!reason) { this.disconnect(); return; }
      const {closePending, notice} = this.detach();
      let [status, message] = CLOSE_STATES[reason];
      // A busy refusal leaves its ticket unused for up to 60 seconds.
      // Disconnect cancels the timer but does not restore that ticket slot.
      // Keep only the deadline. A new ticket is required on every attach.
      const busy = reason === "attachment_busy", now = Date.now();
      const twoTickets = busy && now < this.busyTicketUntil;
      if (busy) this.busyTicketUntil = now + BUSY_TICKET_MS;
      if (twoTickets) message = "The previous connection is still attached. Unused terminal tickets may take up to 60 seconds to expire. Reconnect explicitly. The shell may expire while you wait.";
      if (busy && !twoTickets && this.busyRetries < BUSY_RETRIES && !this.pendingMutation && !closePending) {
        this.busyRetries++; this.state("connecting", message + notice + " Retrying once in 3 seconds…");
        const generation = this.generation;
        this.retryTimer = this.timers.setTimeout(() => { this.retryTimer = undefined; if (generation === this.generation && !this.disposed) this.reconnect({automatic: true}); }, BUSY_RETRY_MS);
        return;
      }
      if (this.pendingMutation && status !== "closed") { status = "uncertain"; message += " A mutation may have completed; explicit reconnect preserves its exact sequence."; }
      if (closePending && status !== "closed") status = "uncertain";
      this.state(status, message + (closePending && status === "closed" ? "" : notice));
    }
    fail(message, uncertain = false) { const {closePending, notice} = this.detach(); this.state(uncertain || this.pendingMutation || closePending ? "uncertain" : "error", message + notice); }
    async connect({project, machine, openSpec, key} = {}) {
      if (this.disposed || this.terminalID || this.status === "connecting") return false;
      if (!hex32.test(project) || !hex32.test(machine)) { this.state("error", "Select a valid machine."); return false; }
      const spec = openSpec || this.pendingCreate?.spec || {rows:24, cols:80, idle_timeout_ms:60000, max_lifetime_ms:3600000};
      const immutableSpec = {rows:spec.rows,cols:spec.cols,idle_timeout_ms:spec.idle_timeout_ms,max_lifetime_ms:spec.max_lifetime_ms};
      if (this.pendingCreate) {
        const previous = this.pendingCreate;
        if (project !== previous.project || machine !== previous.machine || (key !== undefined && key !== previous.key) || JSON.stringify(immutableSpec) !== JSON.stringify(previous.spec)) {
          this.state("error", "An earlier create request is unresolved. Retry the same machine and settings or dismiss the panel."); return false;
        }
      } else {
        this.pendingCreate = Object.freeze({project,machine,spec:Object.freeze(immutableSpec),key:key || root.crypto.randomUUID()});
      }
      const pending = this.pendingCreate;
      this.project = project; this.machine = machine; this.idleTimeoutMS = pending.spec.idle_timeout_ms; this.state("connecting"); const generation = ++this.generation;
      try {
        // A lost create response retains this immutable idempotency key. Only an
        // explicit user retry repeats it, including after disconnect.
        let created = await this.api.create(pending.project, pending.machine, pending.spec, pending.key);
        if (generation !== this.generation || this.disposed) return false;
        if (created.status === "resuming") {
          this.state("connecting", "Waking from the saved checkpoint…");
          if (typeof this.api.waitRunning !== "function") throw Error("wake_pending");
          const ready = await this.api.waitRunning(pending.project,pending.machine,()=>generation===this.generation&&!this.disposed);
          if (!ready || generation!==this.generation || this.disposed) return false;
          created = await this.api.create(pending.project,pending.machine,pending.spec,pending.key);
        }
        if (created.status && !created.terminal) throw Error(created.status);
        if (generation !== this.generation || this.disposed) return false;
        const terminal = created.terminal || created;
        if (!hex32.test(terminal.id)) throw Error("Invalid terminal identity");
        this.terminalID = terminal.id; this.pendingCreate = null;
        return await this.attach(generation);
      } catch (error) { if (generation === this.generation) this.fail(error?.message==="resume_required"?"Resume required. Explicit user or maximum-runtime suspension cannot wake automatically.":error?.message==="capacity_unavailable"?"Wake capacity is unavailable. The checkpoint remains suspended.":"Terminal creation was not confirmed. Retry the same request explicitly."); return false; }
    }
    async reconnect({automatic = false} = {}) {
      if (this.disposed || !this.terminalID || this.status === "closed" || (this.status === "connecting" && !automatic)) return false;
      if (!automatic) this.busyRetries = 0;
      const {notice} = this.detach(); this.state("connecting", "Reconnecting to the original terminal." + notice); return this.attach(this.generation);
    }
    async ticket(generation) {
      for (let attempt = 0; ; attempt++) {
        try { return await this.api.ticket(this.project, this.machine, this.terminalID); }
        catch (error) {
          if (attempt >= RELAY_RETRIES || !relayReconnecting(error) || generation !== this.generation || this.disposed) throw error;
          this.state("connecting", error.message === "node_relay_timeout"
            ? "The host did not respond in time. Retrying the same terminal…"
            : "Host connection is renewing. Retrying the same terminal…");
          await new Promise(resolve => this.timers.setTimeout(resolve, relayRetryDelay(error, attempt)));
          if (generation !== this.generation || this.disposed) throw Error("Attach superseded");
        }
      }
    }
    async attach(generation) {
      try {
        const issued = await this.ticket(generation);
        if (generation !== this.generation || this.disposed) return false;
        if (typeof issued.ticket !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(issued.ticket)) throw Error("Invalid ticket");
        const path = `/v1/projects/${this.project}/machines/${this.machine}/terminals/${this.terminalID}/attach`;
        const url = this.socketURL ? this.socketURL(this.project, this.machine, this.terminalID) : this.api.socketURL ? this.api.socketURL(this.project, this.machine, this.terminalID) : `${root.location.protocol === "https:" ? "wss:" : "ws:"}//${root.location.host}${path}`;
        const ws = this.socketFactory(url, "shapebox-terminal-v1"); this.ws = ws;
        this.outstanding = {op:"open", initial:true};
        const alive = () => generation === this.generation && this.ws === ws && !this.disposed;
        let opened = false;
        ws.onopen = () => { if (!alive()) return; opened = true; try { ws.send(JSON.stringify({ticket:issued.ticket})); issued.ticket = ""; } catch (_) { this.fail("Terminal connection failed."); } };
        ws.onmessage = event => { if (alive()) this.receive(event.data, generation); };
        ws.onerror = () => { if (alive()) this.fail(opened ? "Terminal transport failed; reconnect explicitly." : REFUSED_BEFORE_OPEN); };
        ws.onclose = event => { if (alive()) this.closed(event); };
        this.armTimeout(generation);
        return true;
      } catch (error) {
        if (generation !== this.generation) return false;
        this.fail(attachFailure(error) +
          (this.pendingMutation ? " Your last terminal action is unconfirmed. Reconnect to check the result before repeating it." : ""));
        return false;
      }
    }
    armTimeout(generation) { this.cancelTimer(); this.timer = this.timers.setTimeout(() => { if (generation === this.generation) this.fail("Terminal response timed out. Reconnect explicitly."); }, 15000); }
    send(frame) {
      if (!this.ws || this.outstanding || (this.status !== "connected" && !(this.status === "draining" && frame.op === "read"))) return false;
      this.outstanding = frame; this.armTimeout(this.generation);
      try { this.ws.send(JSON.stringify(frame)); return true; } catch (_) { this.fail("Terminal send failed."); return false; }
    }
    input(text) {
      if (this.status !== "connected" || this.closing || typeof text !== "string") return false;
      // UTF-8 needs at least one byte per UTF-16 code unit. Reject oversized
      // pastes before allocating encoded bytes, including the pending mutation.
      if (text.length > MAX_QUEUE - this.queuedBytes) { this.render.state({status:this.status, terminalID:this.terminalID, message:"Input queue is full; input was not sent."}); return false; }
      const all = new TextEncoder().encode(text); if (all.length === 0) return true;
      if (all.length + this.queuedBytes > MAX_QUEUE) { this.render.state({status:this.status, terminalID:this.terminalID, message:"Input queue is full; input was not sent."}); return false; }
      // Split only between code points; each command carries at most 4KiB UTF-8.
      let chunk = [], length = 0; const chunks = [];
      for (const point of text) { const b = new TextEncoder().encode(point); if (length + b.length > MAX_INPUT) { chunks.push(Uint8Array.from(chunk)); chunk = []; length = 0; } chunk.push(...b); length += b.length; }
      if (length) chunks.push(Uint8Array.from(chunk));
      // Adjacent unsent keystrokes share a frame. Never alter the in-flight
      // mutation (whose exact bytes/sequence may already have reached the guest)
      // or move input across a queued resize boundary.
      const tail = this.queue.at(-1);
      let merge = null;
      if (tail?.op === "input" && chunks.length && tail.bytes + chunks[0].length <= MAX_INPUT) {
        const previous = decode(tail.data), next = chunks.shift();
        const joined = new Uint8Array(previous.length + next.length); joined.set(previous); joined.set(next, previous.length);
        merge = {op:"input",data:encode(joined),bytes:joined.length};
      }
      if (this.queue.length + chunks.length > 128) { this.render.state({status:this.status,terminalID:this.terminalID,message:"Input queue is full; input was not sent."}); return false; }
      if (merge) this.queue[this.queue.length - 1] = merge;
      for (const bytes of chunks) this.queue.push({op:"input", data:encode(bytes), bytes:bytes.length}); this.queuedBytes += all.length; this.pump(); return true;
    }
    resize(rows, cols) {
      if (this.status !== "connected" || this.closing || !Number.isInteger(rows) || !Number.isInteger(cols) || rows < 1 || cols < 1 || rows > 512 || cols > 512) return false;
      // Input is interpreted at the geometry ahead of it. Only consecutive
      // unsent resizes are interchangeable, even while a read is stalled.
      if (this.queue.at(-1)?.op === "resize") this.queue.pop();
      if (this.queue.length >= 128) { this.render.state({status:this.status,terminalID:this.terminalID,message:"Input queue is full; resize was not sent."}); return false; }
      this.queue.push({op:"resize", rows, cols, bytes:0}); this.pump(); return true;
    }
    close() { if (this.status !== "connected") return false; this.closing = true; this.queue = []; this.queuedBytes = this.pendingMutation?.bytes || 0; this.pump(); return true; }
    pump() {
      if (this.outstanding || !this.ws) return;
      if (this.status === "draining") { this.send({op:"read", cursor:this.cursor, max_bytes:MAX_READ}); return; }
      if (this.status !== "connected") return;
      this.cancelTimer();
      if (this.pendingMutation) { this.send(this.pendingMutation.frame); return; }
      if (this.closing) { this.send({op:"close"}); return; }
      if (this.queue.length) {
        if (!integer(this.nextSequence) || this.nextSequence < 1 || this.nextSequence >= Number.MAX_SAFE_INTEGER) { this.fail("Terminal sequence exhausted."); return; }
        const item = this.queue.shift(); const {bytes, ...frame} = item; frame.sequence = this.nextSequence;
        this.pendingMutation = {frame, bytes}; this.send(frame); return;
      }
      this.send({op:"read", cursor:this.cursor, max_bytes:MAX_READ});
    }
    startDrain() {
      if (this.status === "draining") return;
      this.endObserved = true;
      const dropped = this.queue.length;
      this.queue = []; this.queuedBytes = 0; this.closing = false;
      this.state("draining", "The shell ended. Reading final output." + (dropped ? " Unsent input and resize requests were discarded." : ""));
    }
    receive(raw, generation) {
      try {
        if (typeof raw !== "string" || raw.length > 32768 || !this.outstanding || this.rendering) throw Error("Unexpected terminal response");
        const r = JSON.parse(raw), frame = this.outstanding;
        const fields = new Set(["version","session_id","agent_epoch","request_sha256","status","error_code","writer_lease","next_sequence","first_offset","next_offset","data","rows","cols","exit_code","closed"]);
        if (r && Object.keys(r).some(k => !fields.has(k))) throw Error("Unexpected response field");
        if (!r || Array.isArray(r) || r.version !== 1 || r.session_id !== this.terminalID || !hex32.test(r.agent_epoch) || !hex64.test(r.request_sha256) || r.writer_lease) throw Error("Invalid terminal response");
        if (this.epoch && r.agent_epoch !== this.epoch) throw Error("Terminal epoch changed; shell recovery is unavailable");
        if (!["running","gap","exited","closed","unknown","rejected"].includes(r.status)) throw Error("Invalid terminal status");
        const first = r.first_offset, next = r.next_offset, sequence = r.next_sequence || 0;
        if (!integer(first) || !integer(next) || first > next || !integer(sequence)) throw Error("Invalid terminal offsets");
        const bytes = r.data === undefined ? new Uint8Array() : decode(r.data);
        if ((r.rows !== undefined || r.cols !== undefined) && (!Number.isInteger(r.rows) || !Number.isInteger(r.cols) || r.rows<1 || r.rows>512 || r.cols<1 || r.cols>512)) throw Error("Invalid geometry");
        if (r.status === "running" && (r.error_code || r.closed || r.exit_code !== undefined)) throw Error("Invalid running status");
        if (r.status === "closed" && (r.closed !== true || r.error_code || r.exit_code !== undefined)) throw Error("Invalid closed status");
        if (r.status === "exited" && (r.error_code || !Number.isSafeInteger(r.exit_code))) throw Error("Invalid exit status");
        if (r.status === "unknown" || r.status === "rejected") { if (bytes.length || sequence || first || next) throw Error("Invalid failed terminal response"); this.fail("Terminal outcome is uncertain or access was denied. Reconnect explicitly.", true); return; }
        this.cancelTimer();
        if (frame.initial) {
          if (r.status === "closed" || r.status === "exited") {
            if (bytes.length || next < this.cursor) throw Error("Invalid ended shell proof");
            const unseen = next > this.cursor ? ` Display of ${next - this.cursor} byte${next - this.cursor === 1 ? "" : "s"} of final output was not confirmed.` : "";
            this.epoch = r.agent_epoch; this.pendingMutation = null; this.queue = []; this.queuedBytes = 0; this.closing = false;
            const end = r.status === "exited" ? `Terminal exited with status ${r.exit_code}.` : "The original shell has ended. Its cause is not reported.";
            this.detach(); this.state("closed", end + unseen + " Start a new shell explicitly if needed."); return;
          }
          if (this.endObserved || r.status !== "running" || sequence < 1 || bytes.length) throw Error("Original shell is no longer running");
          this.epoch = r.agent_epoch;
          if (this.pendingMutation) { const seq = this.pendingMutation.frame.sequence; if (sequence !== seq && sequence !== seq + 1) throw Error("Pending mutation cannot be safely replayed"); }
          this.nextSequence = sequence; this.outstanding = null; this.state("connected"); this.pump(); return;
        }
        if (frame.op === "input" || frame.op === "resize") {
          if (bytes.length || r.status !== "running" || sequence !== frame.sequence + 1) throw Error("Mutation acknowledgement mismatch");
          this.nextSequence = sequence; this.queuedBytes -= this.pendingMutation.bytes; this.pendingMutation = null; this.outstanding = null; this.pump(); return;
        }
        const ended = r.status === "closed" || r.status === "exited";
        const endMessage = r.status === "exited" ? `Terminal exited with status ${r.exit_code}.` : "Terminal closed.";
        if (frame.op === "close") {
          if (!ended || bytes.length) throw Error("Close was not confirmed");
          this.detach(); this.state("closed", endMessage); return;
        }
        if (frame.op !== "read") throw Error("Unexpected operation");
        if (this.status === "draining" && !ended && r.status !== "gap") throw Error("Terminal end changed during output drain");
        if (r.status === "gap") {
          if (bytes.length || r.error_code !== "output_gap" || frame.cursor >= first || first !== next ||
              r.exit_code !== undefined || (r.closed !== undefined && typeof r.closed !== "boolean")) throw Error("Invalid output gap");
          // The guest retains the closed bit when an expired cursor hides
          // the final status. Only a read may follow that gap.
          if (r.closed) this.startDrain();
          this.render.gap({from:this.cursor,to:first,message:"Earlier terminal output is no longer available."}); this.cursor = first; this.outstanding = null; this.pump(); return;
        }
        if (first > frame.cursor || next !== frame.cursor + bytes.length) throw Error("Terminal read cursor mismatch");
        // An ended read may still contain buffered output. Prevent a queued
        // mutation or close from overtaking the remaining reads.
        if (ended && bytes.length) this.startDrain();
        const complete = () => {
          if (generation !== this.generation || this.disposed) return;
          this.rendering = false; this.cursor = next; this.outstanding = null;
          if (ended && !bytes.length) { this.detach(); this.state("closed", endMessage); return; }
          if (bytes.length || this.queue.length || this.closing) this.pump();
          else this.timer = this.timers.setTimeout(() => { this.timer = undefined; if (generation === this.generation) this.pump(); }, 100);
        };
        if (bytes.length) { this.rendering = true; this.armTimeout(generation); let called = false; this.render.write(bytes, () => { if (!called) { called = true; complete(); } }); } else complete();
      } catch (_) { this.fail("Terminal response could not be verified. Reconnect explicitly."); }
    }
  }
  root.AgentsTerminalController = TerminalController;
})(typeof window !== "undefined" ? window : globalThis);
