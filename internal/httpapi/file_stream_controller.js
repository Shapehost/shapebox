// Bounded browser transport. A verified download intentionally retains at most
// 64 MiB of file bytes for a Blob; this is not streaming directly to disk.
const MAX = 64 * 1024 * 1024,
  CHUNK = 65536;
const fail = () => {
  throw new Error("Invalid file transfer response");
};
const hex = (b) =>
  Array.from(b, (x) => x.toString(16).padStart(2, "0")).join("");
export class SHA256 {
  constructor() {
    this.h = new Uint32Array([
      0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c,
      0x1f83d9ab, 0x5be0cd19,
    ]);
    this.b = new Uint8Array(64);
    this.n = 0;
    this.size = 0;
  }
  update(data) {
    this.size += data.length;
    for (let p = 0; p < data.length; ) {
      const n = Math.min(64 - this.n, data.length - p);
      this.b.set(data.subarray(p, p + n), this.n);
      this.n += n;
      p += n;
      if (this.n === 64) {
        this.block(this.b);
        this.n = 0;
      }
    }
    return this;
  }
  block(b) {
    const k = [
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
      0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
      0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
      0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
      0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
      0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
      0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
      0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
      0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    const r = (x, n) => (x >>> n) | (x << (32 - n)),
      w = new Uint32Array(64),
      v = new DataView(b.buffer, b.byteOffset, 64);
    for (let i = 0; i < 16; i++) w[i] = v.getUint32(i * 4);
    for (let i = 16; i < 64; i++) {
      let x = w[i - 15],
        y = w[i - 2];
      w[i] =
        w[i - 16] +
        (r(x, 7) ^ r(x, 18) ^ (x >>> 3)) +
        w[i - 7] +
        (r(y, 17) ^ r(y, 19) ^ (y >>> 10));
    }
    let [a, c, d, e, f, g, h, j] = this.h;
    for (let i = 0; i < 64; i++) {
      let t =
          (j +
            (r(f, 6) ^ r(f, 11) ^ r(f, 25)) +
            ((f & g) ^ (~f & h)) +
            k[i] +
            w[i]) >>>
          0,
        u =
          ((r(a, 2) ^ r(a, 13) ^ r(a, 22)) + ((a & c) ^ (a & d) ^ (c & d))) >>>
          0;
      j = h;
      h = g;
      g = f;
      f = (e + t) >>> 0;
      e = d;
      d = c;
      c = a;
      a = (t + u) >>> 0;
    }
    [a, c, d, e, f, g, h, j].forEach((x, i) => (this.h[i] += x));
  }
  digest() {
    const n = this.size,
      tail = new Uint8Array(this.n < 56 ? 64 - this.n : 128 - this.n);
    tail[0] = 128;
    new DataView(tail.buffer).setBigUint64(tail.length - 8, BigInt(n) * 8n);
    this.update(tail);
    const out = new Uint8Array(32);
    this.h.forEach((x, i) => new DataView(out.buffer).setUint32(i * 4, x));
    return hex(out);
  }
}
export function frame(offset, bytes = new Uint8Array()) {
  const out = new Uint8Array(12 + bytes.length),
    v = new DataView(out.buffer);
  v.setBigUint64(0, BigInt(offset));
  v.setUint32(8, bytes.length);
  out.set(bytes, 12);
  return out;
}
export class PayloadReader {
  constructor(descriptor) {
    this.d = descriptor;
    this.pending = new Uint8Array();
    this.parts = [];
    this.offset = 0;
    this.hash = new SHA256();
    this.terminal = false;
    this.status = null;
  }
  push(bytes) {
    if (!(bytes instanceof Uint8Array) || bytes.length > CHUNK || this.status)
      fail();
    const all = new Uint8Array(this.pending.length + bytes.length);
    all.set(this.pending);
    all.set(bytes, this.pending.length);
    this.pending = all;
    while (!this.terminal && this.pending.length >= 12) {
      const v = new DataView(this.pending.buffer, this.pending.byteOffset),
        offset = v.getBigUint64(0),
        n = v.getUint32(8);
      if (
        offset !== BigInt(this.offset) ||
        n > CHUNK ||
        this.offset + n > this.d.size
      )
        fail();
      if (this.pending.length < 12 + n) return;
      const chunk = this.pending.slice(12, 12 + n);
      this.pending = this.pending.slice(12 + n);
      if (!n) {
        if (
          this.offset !== this.d.size ||
          this.hash.digest() !== this.d.content_sha256
        )
          fail();
        this.terminal = true;
      } else {
        this.parts.push(chunk);
        this.hash.update(chunk);
        this.offset += n;
      }
    }
    if (this.terminal && this.pending.length >= 4) {
      const n = new DataView(
        this.pending.buffer,
        this.pending.byteOffset,
      ).getUint32(0);
      if (!n || n > 16384 || this.pending.length > n + 4) fail();
      if (this.pending.length === n + 4) {
        this.status = JSON.parse(
          new TextDecoder("utf-8", { fatal: true }).decode(
            this.pending.subarray(4),
          ),
        );
        this.pending = new Uint8Array();
      }
    }
  }
}
const equal = (a, b) => {
  if (a === b) return true;
  if (!a || !b || typeof a !== "object" || typeof b !== "object") return false;
  const ak = Object.keys(a),
    bk = Object.keys(b);
  return (
    ak.length === bk.length &&
    ak.every((k) => Object.hasOwn(b, k) && equal(a[k], b[k]))
  );
};
const descriptorHash = (d) =>
  new SHA256()
    .update(
      new TextEncoder().encode(
        JSON.stringify({
          version: d.version,
          transfer_id: d.transfer_id,
          command_sha256: d.command_sha256,
          size: d.size,
          content_sha256: d.content_sha256,
        }),
      ),
    )
    .digest();
function receipt(r, d, state) {
  if (
    !r ||
    r.version !== 2 ||
    r.state !== state ||
    r.transfer_id !== d.transfer_id ||
    r.command_sha256 !== d.command_sha256 ||
    r.descriptor_sha256 !== descriptorHash(d) ||
    typeof r.completed_at !== "string" ||
    !Number.isFinite(Date.parse(r.completed_at))
  )
    fail();
}
const id = (x) => typeof x === "string" && /^[0-9a-f]{32}$/.test(x);
// The control plane answers 503 node_relay_reconnecting (Retry-After) when the
// node relay connection carrying a request ended, for example during the
// node's certificate rotation, and 503 node_relay_timeout (Retry-After) when
// the node's live relay did not answer the request in time (busy with earlier
// requests; the connection and the node's other streams continue). Only requests that are safe to repeat for the
// same transfer are retried, at most RELAY_RETRIES times: status reads,
// prepare (which looks up an acknowledged guest stage first) and stream
// tickets. Admission, commit and release are never retried automatically.
export const RELAY_RETRIES = 2;
export const relayReconnecting = (error) =>
  error?.status === 503 &&
  (error?.message === "node_relay_reconnecting" ||
    error?.message === "node_relay_timeout");
export function relayRetryDelay(error, attempt) {
  const advertised = Number(error?.retryAfter);
  const base =
    Number.isFinite(advertised) && advertised > 0 && advertised <= 5
      ? advertised
      : 1;
  return Math.min(base * 1000 * 2 ** attempt, 4000);
}
// Typed gateway close reasons (docs/operator/stream-close-reasons.md). A
// reason counts only with its documented code. Transfers are never retried
// automatically: every reason leaves the transfer for an explicit status
// check or retry of the same transfer.
export const STREAM_CLOSE_CODES = Object.freeze({session_ended:4000,idle_timeout:4001,invalid_message:4002,relay_ended:4003,unauthorized:4401,revoked:4403,attachment_busy:4409,ticket_expired:4410,ticket_used:4411,generation_mismatch:4412,session_unavailable:4422,capacity:4429,server_error:4500,node_unavailable:4503,node_timeout:4504,server_shutdown:1001});
export const TRANSFER_CLOSE_MESSAGES = Object.freeze({
  session_ended: "The transfer has ended, expired or was canceled.",
  idle_timeout: "The transfer connection was idle for too long.",
  invalid_message: "The gateway refused the transfer request.",
  relay_ended: "The transfer stream ended before the transfer completed.",
  unauthorized: "Transfer access is not authorized. Sign in again or ask a project owner for access.",
  revoked: "Transfer access lapsed or was revoked.",
  attachment_busy: "Another connection is attached to this transfer. Wait for it to finish.",
  ticket_expired: "The transfer ticket expired before it was used.",
  ticket_used: "The transfer ticket was already used.",
  generation_mismatch: "The machine restarted or moved since this transfer was created.",
  session_unavailable: "The transfer is not ready for a connection.",
  capacity: "The transfer gateway is at capacity. Retry shortly.",
  server_error: "The control plane could not attach the transfer.",
  node_unavailable: "The machine host is unavailable or reconnecting.",
  node_timeout: "The machine host is busy and did not answer in time; its other streams continue.",
  server_shutdown: "The control plane is restarting.",
});
export const REFUSED_BEFORE_OPEN = "The transfer gateway refused the connection before it opened (sign-in, access, rate limit or capacity).";
export function streamCloseReason(event) {
  const reason = typeof event?.reason === "string" ? event.reason : "";
  return Object.hasOwn(STREAM_CLOSE_CODES, reason) &&
    STREAM_CLOSE_CODES[reason] === event?.code
    ? reason
    : "";
}
export const PUBLISH_REFUSED =
  "A file with this name already exists in the workspace. Nothing was uploaded and the transfer is released; upload again under another name.";
function attention(error) {
  return typeof error?.closeReason === "string" && error.closeReason
    ? { closeReason: error.closeReason }
    : {};
}
function closedError(event, opened) {
  const reason = streamCloseReason(event);
  const error = new Error(
    reason
      ? TRANSFER_CLOSE_MESSAGES[reason]
      : opened
        ? "Transfer disconnected; inspect status"
        : REFUSED_BEFORE_OPEN,
  );
  error.closeReason = reason || (opened ? "" : "refused_before_open");
  return error;
}
export class FileStreamController {
  constructor({
    request,
    webSocket,
    onChange = () => {},
    onDownload = () => {},
    sleep = (ms) => new Promise((r) => setTimeout(r, ms)),
  }) {
    this.request = request;
    this.sleep = sleep;
    this.factory = webSocket || ((url, p) => new WebSocket(url, p));
    this.onChange = onChange;
    this.onDownload = onDownload;
    this.epoch = 0;
    this.active = null;
  }
  emit(phase, extra = {}) {
    this.onChange({ phase, transferId: this.active?.record?.id, ...extra });
  }
  reset() {
    this.epoch++;
    this.socket?.close();
    this.socket = null;
    this.active = null;
    this.emit("idle");
  }
  check(e) {
    if (e !== this.epoch) throw new Error("Transfer canceled");
  }
  async call(path, body, e, idempotent = false) {
    for (let attempt = 0; ; attempt++) {
      let result;
      try {
        result = await this.request(path, body);
      } catch (error) {
        if (
          !idempotent ||
          attempt >= RELAY_RETRIES ||
          !relayReconnecting(error) ||
          e !== this.epoch
        )
          throw error;
        this.emit("reconnecting", { attempt: attempt + 1 });
        await this.sleep(relayRetryDelay(error, attempt));
        this.check(e);
        continue;
      }
      this.check(e);
      return result;
    }
  }
  async upload({ project, machine, file, name, key }) {
    return this.start({ project, machine, file, name, key, action: "put" });
  }
  async download({ project, machine, name, key }) {
    return this.start({ project, machine, name, key, action: "get" });
  }
  async start(q) {
    if (
      this.active ||
      !id(q.project) ||
      !id(q.machine) ||
      !q.name ||
      q.name.length > 255 ||
      /[\\/\x00]/.test(q.name)
    )
      throw new Error("Invalid transfer selection");
    if (q.file && (!Number.isSafeInteger(q.file.size) || q.file.size > MAX))
      fail();
    const e = ++this.epoch;
    this.active = { q };
    this.emit("preparing");
    try {
      let digest = "";
      if (q.action === "put") {
        const hash = new SHA256();
        for (let p = 0; p < q.file.size; p += CHUNK) {
          hash.update(
            new Uint8Array(await q.file.slice(p, p + CHUNK).arrayBuffer()),
          );
          this.check(e);
        }
        digest = hash.digest();
      }
      const base = `/v1/projects/${q.project}/machines/${q.machine}/file-transfers`;
      this.active.base = base;
      this.active.input = {
        key: q.key,
        action: q.action,
        name: q.name,
        size: q.file?.size || 0,
        content_sha256: digest,
        max_bytes: q.action === "get" ? MAX : 0,
      };
      const admitted = await this.call(base, this.active.input, e);
      if (!id(admitted.transfer?.id)) fail();
      this.active.record = admitted.transfer;
      const path = base + "/" + admitted.transfer.id;
      this.active.path = path;
      const prepared = await this.call(path + "/prepare", {}, e, true);
      this.validatePending(prepared);
      this.active.record = prepared;
      await this.transfer(prepared, e);
      this.check(e);
      this.emit("complete");
      this.active = null;
    } catch (error) {
      if (e === this.epoch)
        this.emit(
          error?.publishRefused ? "target_exists" : "needs_attention",
          attention(error),
        );
      throw error;
    }
  }
  async transfer(record, e) {
    const a = this.active,
      d = record.descriptor;
    if (
      !d ||
      d.version !== 2 ||
      d.transfer_id !== record.id ||
      !Number.isSafeInteger(d.size) ||
      d.size < 0 ||
      d.size > MAX ||
      !/^[0-9a-f]{64}$/.test(d.content_sha256)
    )
      fail();
    const ticket = await this.call(a.path + "/tickets", {}, e, true);
    const url = new URL(
      a.path + "/stream",
      globalThis.location?.href || "https://localhost",
    );
    url.protocol = "wss:";
    const ws = this.factory(url.href, "shapebox-file-stream-v2");
    this.socket = ws;
    ws.binaryType = "arraybuffer";
    const reader = a.q.action === "get" ? new PayloadReader(d) : null;
    let metadata = new Uint8Array();
    const status = await new Promise((resolve, reject) => {
      let settled = false;
      const finish = (err, value) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        err ? reject(err) : resolve(value);
      };
      const timer = setTimeout(() => {
        ws.close();
        finish(new Error("Transfer deadline exceeded"));
      }, 240000);
      // A typed close is final; an error event without one is a transport
      // failure (or, before open, an HTTP refusal of the upgrade).
      let opened = false;
      ws.onclose = (event) => finish(closedError(event, opened));
      ws.onerror = () =>
        finish(
          opened
            ? new Error("Transfer connection failed")
            : closedError(null, false),
        );
      ws.onmessage = (event) => {
        try {
          this.check(e);
          if (!(event.data instanceof ArrayBuffer)) fail();
          const b = new Uint8Array(event.data);
          if (reader) {
            reader.push(b);
            this.emit("receiving", { bytes: reader.offset, total: d.size });
            if (reader.status) finish(null, reader.status);
          } else {
            if (b.length > CHUNK || metadata.length + b.length > 16388) fail();
            const next = new Uint8Array(metadata.length + b.length);
            next.set(metadata);
            next.set(b, metadata.length);
            metadata = next;
            if (metadata.length >= 4) {
              const n = new DataView(metadata.buffer).getUint32(0);
              if (!n || n > 16384 || metadata.length > 4 + n) fail();
              if (metadata.length === 4 + n)
                finish(
                  null,
                  JSON.parse(
                    new TextDecoder("utf-8", { fatal: true }).decode(
                      metadata.subarray(4),
                    ),
                  ),
                );
            }
          }
        } catch (error) {
          ws.close();
          finish(error);
        }
      };
      ws.onopen = async () => {
        opened = true;
        try {
          this.check(e);
          if (ws.protocol !== "shapebox-file-stream-v2") fail();
          ws.send(JSON.stringify({ ticket: ticket.ticket }));
          if (a.q.action === "put") {
            for (let p = 0; p < d.size; p += CHUNK) {
              this.check(e);
              while (ws.bufferedAmount > 2 * CHUNK) {
                await new Promise((r) => setTimeout(r, 10));
                this.check(e);
                if (ws.readyState !== 1) throw new Error("Transfer closed");
              }
              const chunk = new Uint8Array(
                await a.q.file.slice(p, p + CHUNK).arrayBuffer(),
              );
              this.check(e);
              const data = frame(p, chunk);
              ws.send(data.subarray(0, 12));
              ws.send(data.subarray(12));
              this.emit("sending", { bytes: p + chunk.length, total: d.size });
            }
            ws.send(frame(d.size));
          }
        } catch (error) {
          ws.close();
          finish(error);
        }
      };
    });
    ws.close();
    this.socket = null;
    this.check(e);
    if (
      status.state !== (a.q.action === "put" ? "prepared" : "streamed") ||
      !equal(status.descriptor, d) ||
      !equal(status.command, record.command)
    )
      fail();
    if (reader) {
      receipt(status.receipt, d, "streamed");
      // Keep the verified bytes in this panel until the release is confirmed.
      this.check(e);
      a.download = new Blob(reader.parts, { type: "application/octet-stream" });
      this.finishDownload(a, await this.call(a.path + "/release", {}, e), e);
    } else {
      const result = await this.commit(a, e);
      if (
        result.id !== record.id ||
        result.phase !== "committed" ||
        !equal(result.descriptor, d) ||
        !equal(result.command, record.command)
      )
        fail();
      receipt(result.receipt, d, "committed");
      a.record = result;
    }
  }
  // commit publishes a staged upload. When the guest definitively refused the
  // publish (409 conflict, reason "target_exists": the name already exists in
  // the workspace), nothing was published and the transfer is released: the
  // released record is read back and verified, and the error carries
  // publishRefused so that no retry of the same transfer is offered.
  async commit(a, e) {
    try {
      return await this.call(a.path + "/commit", {}, e);
    } catch (error) {
      if (error?.status !== 409 || error?.reason !== "target_exists") throw error;
      const r = await this.call(a.path, undefined, e, true);
      if (r.phase !== "released" || r.receipt?.failure !== "target_exists") throw error;
      this.validateTerminal(r);
      a.record = r;
      this.active = null;
      const refused = new Error(PUBLISH_REFUSED);
      refused.publishRefused = "target_exists";
      throw refused;
    }
  }
  validatePending(record) {
    const known = this.active.record;
    if (
      !id(known?.id) ||
      record?.id !== known.id ||
      !["pending_discovery", "ready", "allocated", "prepared", "releasing"].includes(record.phase) ||
      (known.command && !equal(known.command, record.command)) ||
      (known.descriptor && !equal(known.descriptor, record.descriptor)) ||
      (record.command && record.command.transfer_id !== known.id) ||
      (record.descriptor && record.descriptor.transfer_id !== known.id)
    )
      fail();
  }
  // Return the UI outcome separately from the durable phase. A lost commit
  // reply can leave the release receipt as the only evidence of a refusal.
  validateTerminal(record) {
    const active = this.active;
    const expectedID = active?.record?.id || active?.path?.split("/").at(-1);
    if (!id(expectedID) || record.id !== expectedID) fail();
    if (active.record?.command && !equal(record.command, active.record.command))
      fail();
    if (record.phase === "canceled") {
      if (record.command || record.receipt || record.descriptor) fail();
      return record.phase;
    }
    const command = record.command,
      descriptor = record.descriptor,
      proof = record.receipt;
    if (
      !command ||
      command.transfer_id !== expectedID ||
      !proof ||
      proof.version !== 2 ||
      proof.transfer_id !== expectedID ||
      proof.state !== record.phase ||
      !/^[0-9a-f]{64}$/.test(proof.command_sha256) ||
      !Number.isFinite(Date.parse(proof.completed_at))
    )
      fail();
    if (
      active.record?.descriptor &&
      proof.command_sha256 !== active.record.descriptor.command_sha256
    )
      fail();
    if (
      active.input?.action &&
      (command.action !== active.input.action ||
        command.name !== active.input.name ||
        command.size !== active.input.size ||
        command.max_bytes !== active.input.max_bytes ||
        (command.content_sha256 || "") !== active.input.content_sha256)
    )
      fail();
    if (descriptor) {
      if (
        descriptor.transfer_id !== expectedID ||
        descriptor.command_sha256 !== proof.command_sha256
      )
        fail();
      if (
        active.record?.descriptor &&
        !equal(descriptor, active.record.descriptor)
      )
        fail();
      if (
        active.input?.action === "put" &&
        (descriptor.size !== active.input.size ||
          descriptor.content_sha256 !== active.input.content_sha256)
      )
        fail();
      receipt(proof, descriptor, record.phase);
    } else if (record.phase !== "released" || proof.descriptor_sha256) fail();
    if (proof.failure !== undefined && proof.failure !== "") {
      if (
        proof.failure !== "target_exists" ||
        record.phase !== "released" ||
        command.action !== "put" ||
        active.q?.action !== "put" ||
        !descriptor
      )
        fail();
      return "target_exists";
    }
    return record.phase;
  }
  finishDownload(a, record, e) {
    this.check(e);
    if (this.active !== a || !a.download || record.phase !== "released" ||
        !record.descriptor || record.receipt?.failure) fail();
    this.validateTerminal(record);
    const blob = a.download;
    delete a.download;
    this.onDownload(blob, a.q.name);
  }
  async retry() {
    const a = this.active;
    if (!a?.input) throw new Error("No recoverable request");
    const e = ++this.epoch;
    this.socket?.close();
    this.emit("preparing");
    try {
      if (!a.path) {
        const admitted = await this.call(a.base, a.input, e);
        if (!id(admitted.transfer?.id)) fail();
        a.record = admitted.transfer;
        a.path = a.base + "/" + a.record.id;
      }
      let r = await this.call(a.path, undefined, e, true);
      if (a.download) {
        if (r.phase !== "released") {
          this.validatePending(r);
          r = await this.call(a.path + "/release", {}, e);
        }
        this.finishDownload(a, r, e);
        this.check(e);
        this.emit("complete", { recoveredDownload: true });
        this.active = null;
        return;
      }
      if (r.phase === "committed") {
        this.validateTerminal(r);
        if (!r.descriptor) fail();
        receipt(r.receipt, r.descriptor, "committed");
        this.emit("complete");
        this.active = null;
        return;
      }
      if (["released", "canceled", "releasing"].includes(r.phase)) {
        let outcome = r.phase;
        if (r.phase === "releasing") this.validatePending(r);
        else outcome = this.validateTerminal(r);
        a.record = r;
        this.emit(outcome);
        if (r.phase !== "releasing") this.active = null;
        return;
      }
      this.validatePending(r);
      a.record = r;
      r = await this.call(a.path + "/prepare", {}, e, true);
      this.validatePending(r);
      a.record = r;
      if (r.phase === "prepared" && a.q.action === "put") {
        const committed = await this.commit(a, e);
        this.validateTerminal(committed);
        if (
          committed.phase !== "committed" ||
          !equal(committed.descriptor, r.descriptor)
        )
          fail();
        receipt(committed.receipt, r.descriptor, "committed");
      } else {
        await this.transfer(r, e);
      }
      this.check(e);
      this.emit("complete");
      this.active = null;
    } catch (error) {
      if (e === this.epoch)
        this.emit(
          error?.publishRefused ? "target_exists" : "needs_attention",
          attention(error),
        );
      throw error;
    }
  }
  async cancel() {
    const a = this.active;
    if (!a) return;
    const e = ++this.epoch;
    this.socket?.close();
    this.socket = null;
    delete a.download;
    this.emit("canceling");
    if (!a.path && !a.input) {
      this.active = null;
      this.emit("canceled");
      return;
    }
    try {
      if (!a.path) {
        const admitted = await this.call(a.base, a.input, e);
        if (!id(admitted.transfer?.id)) fail();
        a.record = admitted.transfer;
        a.path = a.base + "/" + a.record.id;
      }
      const r = await this.call(a.path + "/release", {}, e);
      if (!["released", "canceled", "committed"].includes(r.phase))
        throw new Error("Release pending");
      this.emit(this.validateTerminal(r));
      this.active = null;
    } catch (error) {
      if (e === this.epoch)
        this.emit(
          error?.publishRefused ? "target_exists" : "needs_attention",
          attention(error),
        );
      throw error;
    }
  }
  async recover() {
    const a = this.active;
    if (!a?.path) throw new Error("No admitted transfer");
    const e = ++this.epoch;
    this.emit("checking");
    const record = await this.call(a.path, undefined, e, true);
    this.check(e);
    const terminal = ["released", "canceled", "committed"].includes(record.phase);
    const heldDownload = !!a.download;
    let outcome = record.phase;
    if (!terminal) this.validatePending(record);
    else if (heldDownload) {
      this.finishDownload(a, record, e);
      this.check(e);
    } else outcome = this.validateTerminal(record);
    a.record = record;
    this.emit(outcome, {
      recoveredDownload: terminal && heldDownload,
      pendingDownload: !terminal && heldDownload,
    });
    if (terminal) this.active = null;
    return a.record;
  }
}
