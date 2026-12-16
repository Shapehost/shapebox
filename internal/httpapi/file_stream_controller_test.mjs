import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  SHA256,
  PayloadReader,
  frame,
  FileStreamController,
  STREAM_CLOSE_CODES,
  TRANSFER_CLOSE_MESSAGES,
  streamCloseReason,
} from "./file_stream_controller.js";
const hash = (b) => createHash("sha256").update(b).digest("hex");
test("incremental SHA matches independent implementation across padding/chunk boundaries", () => {
  for (const n of [0, 1, 55, 56, 63, 64, 65, 65536, 140001]) {
    const b = Uint8Array.from({ length: n }, (_, i) => i % 251),
      h = new SHA256();
    for (let p = 0; p < n; p += 37) h.update(b.subarray(p, p + 37));
    assert.equal(h.digest(), hash(b));
  }
});
test("fragmented payload verifies before exposing status and rejects corrupt or excess data", () => {
  const b = new Uint8Array([1, 2, 3]),
    d = { size: 3, content_sha256: hash(b) },
    r = new PayloadReader(d);
  const status = new TextEncoder().encode('{"state":"streamed"}'),
    meta = new Uint8Array(status.length + 4);
  new DataView(meta.buffer).setUint32(0, status.length);
  meta.set(status, 4);
  for (const packet of [frame(0, b), frame(3), meta])
    for (const x of packet) r.push(Uint8Array.of(x));
  assert.equal(r.status.state, "streamed");
  assert.throws(() => r.push(Uint8Array.of(1)));
  const bad = new PayloadReader(d);
  bad.push(frame(0, new Uint8Array([1, 2, 4])));
  assert.throws(() => bad.push(frame(3)));
  assert.throws(() => new PayloadReader(d).push(frame(1, b)));
});
test("reset fences late admission and does not start transport", async () => {
  let release;
  const c = new FileStreamController({
    request: () => new Promise((r) => (release = r)),
    webSocket: () => assert.fail("late websocket"),
  });
  const pending = c.download({
    project: "a".repeat(32),
    machine: "b".repeat(32),
    name: "test",
    key: "same",
  });
  c.reset();
  release({ transfer: { id: "c".repeat(32) } });
  await assert.rejects(pending, /canceled/);
  assert.equal(c.active, null);
});
test("cancel retains ambiguous transfer for explicit recovery", async () => {
  const c = new FileStreamController({
    request: async () => {
      throw Error("lost reply");
    },
  });
  c.active = { path: "/owned", record: { id: "a".repeat(32) } };
  await assert.rejects(c.cancel());
  assert.equal(c.active.record.id, "a".repeat(32));
});
test("cancel recovers lost admission with same immutable request before release", async () => {
  const input = { key: "stable", action: "put" },
    calls = [];
  const c = new FileStreamController({
    request: async (path, body) => {
      calls.push([path, body]);
      return path === "/collection"
        ? { transfer: { id: "c".repeat(32) } }
        : { id: "c".repeat(32), phase: "canceled" };
    },
  });
  c.active = { base: "/collection", input, q: {} };
  await c.cancel();
  assert.deepEqual(calls[0], ["/collection", input]);
  assert.equal(calls[1][0], "/collection/" + "c".repeat(32) + "/release");
  assert.equal(c.active, null);
});
test("retry prepared upload commits exact stage without reopening byte stream", async () => {
  const command = { transfer_id: "c".repeat(32) },
    d = {
      version: 2,
      transfer_id: "c".repeat(32),
      command_sha256: "a".repeat(64),
      size: 0,
      content_sha256: hash(new Uint8Array()),
    };
  const dh = hash(Buffer.from(JSON.stringify(d)));
  const r = { id: "c".repeat(32), phase: "prepared", descriptor: d, command };
  const calls = [];
  const c = new FileStreamController({
    request: async (path) => {
      calls.push(path);
      return path.endsWith("/commit")
        ? {
            ...r,
            phase: "committed",
            receipt: {
              version: 2,
              transfer_id: d.transfer_id,
              command_sha256: d.command_sha256,
              descriptor_sha256: dh,
              state: "committed",
              completed_at: "2026-11-14T00:00:00Z",
            },
          }
        : r;
    },
    webSocket: () => assert.fail("must not resend"),
  });
  c.active = { path: "/owned", record: { id: "c".repeat(32) }, input: { key: "same" }, q: { action: "put" } };
  await c.retry();
  assert.deepEqual(calls, ["/owned", "/owned/prepare", "/owned/commit"]);
  assert.equal(c.active, null);
});
for (const corrupt of [null, "streamed", "released", "release-id", "lost-check", "lost-retry", "lost-pending", "lost-releasing", "lost-cancel", "lost-reset", "lost-bad", "lost-refusal"]) {
  test(`download verifies both receipts before Blob offer: ${corrupt || "valid"}`, async () => {
    const bytes = Uint8Array.of(4, 5, 6),
      id = "c".repeat(32),
      command = { version: 2, transfer_id: id, action: "get", name: "safe.bin", size: 0, max_bytes: 64 * 1024 * 1024 },
      d = {
        version: 2,
        transfer_id: id,
        command_sha256: "a".repeat(64),
        size: 3,
        content_sha256: hash(bytes),
      },
      dh = hash(Buffer.from(JSON.stringify(d)));
    const receipt = (state) => ({
      version: 2,
      transfer_id: id,
      command_sha256: d.command_sha256,
      descriptor_sha256: state === corrupt ? "0".repeat(64) : dh,
      state,
      ...(corrupt === "lost-refusal" && state === "released" ? { failure: "target_exists" } : {}),
      completed_at: "2026-11-14T00:00:00Z",
    });
    const events = [], releaseCalls = [];
    let streams = 0, offered = 0,
      released = false;
    const c = new FileStreamController({
      request: async (path, body) => {
        if (path.endsWith("/tickets")) return { ticket: "private" };
        if (path.endsWith("/release") || (released && path.endsWith(id))) {
          releaseCalls.push(body === undefined ? "status" : "release");
          if (!released && corrupt?.startsWith("lost-")) {
            released = true;
            throw Error("reply lost");
          }
          if (corrupt === "lost-releasing" && path.endsWith(id))
            return { id, phase: "releasing", command, descriptor: d };
          if (corrupt === "lost-pending" && path.endsWith(id))
            return { id, phase: "prepared", command, descriptor: d };
          released = true;
          return {
            id: corrupt === "release-id" ? "f".repeat(32) : id,
            phase: "released",
            command,
            descriptor: d,
            receipt: corrupt === "lost-bad" ? receipt("streamed") : receipt("released"),
          };
        }
        if (path.endsWith("/prepare")) return { id, phase: "prepared", command, descriptor: d };
        return { transfer: { id } };
      },
      webSocket: () => {
        streams++;
        const ws = {
          protocol: "shapebox-file-stream-v2",
          readyState: 1,
          bufferedAmount: 0,
          close() {
            this.readyState = 3;
          },
          send() {
            queueMicrotask(() => {
              const status = new TextEncoder().encode(
                  JSON.stringify({
                    command,
                    descriptor: d,
                    state: "streamed",
                    receipt: receipt("streamed"),
                  }),
                ),
                meta = new Uint8Array(4 + status.length);
              new DataView(meta.buffer).setUint32(0, status.length);
              meta.set(status, 4);
              for (const packet of [frame(0, bytes), frame(3), meta])
                ws.onmessage({ data: packet.buffer });
            });
          },
        };
        queueMicrotask(() => ws.onopen());
        return ws;
      },
      onChange: (event) => events.push(event),
      onDownload: (blob) => {
        assert.equal(released, true);
        assert.equal(blob.size, 3);
        offered++;
      },
    });
    const downloading = c.download({
      project: "a".repeat(32),
      machine: "b".repeat(32),
      name: "safe.bin",
      key: "same",
    });
    if (corrupt) {
      await assert.rejects(downloading);
      assert.equal(offered, 0);
      assert.ok(c.active);
      if (corrupt.startsWith("lost-")) {
        if (corrupt === "lost-bad" || corrupt === "lost-refusal") {
          await assert.rejects(c.recover());
          await assert.rejects(c.retry());
          assert.ok(!events.some(s => s.phase === "target_exists"));
          assert.equal(offered, 0);
          return;
        }
        if (corrupt === "lost-reset") c.reset();
        else if (corrupt === "lost-cancel") await c.cancel();
        else if (corrupt === "lost-check") await c.recover();
        else if (corrupt === "lost-releasing") {
          await c.recover();
          assert.equal(events.at(-1).phase, "releasing");
          assert.equal(offered, 0);
          assert.deepEqual(releaseCalls, ["release", "status"]);
          await c.retry();
          assert.deepEqual(releaseCalls, ["release", "status", "status", "release"]);
        } else await c.retry();
        assert.equal(!!events.at(-1).recoveredDownload, offered === 1);
        assert.equal(c.active, null);
        await assert.rejects(c.recover());
        await assert.rejects(c.retry());
        assert.equal(streams, 1);
        assert.equal(offered, ["lost-reset", "lost-cancel"].includes(corrupt) ? 0 : 1);
      }
    } else {
      await downloading;
      assert.equal(offered, 1);
    }
  });
}

test("upload waits for bounded send queue and commits only verified prepared reply", async () => {
  const bytes = new Uint8Array(70000).fill(7),
    identifier = "c".repeat(32);
  const command = { version: 2, transfer_id: identifier };
  const descriptor = {
    version: 2,
    transfer_id: identifier,
    command_sha256: "a".repeat(64),
    size: bytes.length,
    content_sha256: hash(bytes),
  };
  const record = { id: identifier, phase: "allocated", command, descriptor };
  let ws,
    binary = 0,
    sawBlocked = false,
    committed = false;
  const c = new FileStreamController({
    request: async (path) => {
      if (path.endsWith("/tickets")) return { ticket: "private" };
      if (path.endsWith("/prepare")) return record;
      if (path.endsWith("/commit")) {
        committed = true;
        return {
          ...record,
          phase: "committed",
          receipt: {
            version: 2,
            transfer_id: identifier,
            command_sha256: descriptor.command_sha256,
            descriptor_sha256: hash(Buffer.from(JSON.stringify(descriptor))),
            state: "committed",
            completed_at: "2026-11-14T00:00:00Z",
          },
        };
      }
      return { transfer: { id: identifier } };
    },
    webSocket: () => {
      ws = {
        protocol: "shapebox-file-stream-v2",
        readyState: 1,
        bufferedAmount: 3 * 65536,
        close() {
          this.readyState = 3;
        },
        send(value) {
          if (typeof value === "string") {
            setTimeout(() => {
              assert.equal(binary, 0);
              sawBlocked = true;
              ws.bufferedAmount = 0;
            }, 1);
            return;
          }
          assert.ok(sawBlocked);
          assert.ok(value.length <= 65536);
          binary++;
          if (
            value.length === 12 &&
            new DataView(value.buffer, value.byteOffset, 12).getUint32(8) === 0
          ) {
            const body = new TextEncoder().encode(
                JSON.stringify({ state: "prepared", command, descriptor }),
              ),
              packet = new Uint8Array(body.length + 4);
            new DataView(packet.buffer).setUint32(0, body.length);
            packet.set(body, 4);
            queueMicrotask(() => ws.onmessage({ data: packet.buffer }));
          }
        },
      };
      queueMicrotask(() => ws.onopen());
      return ws;
    },
  });
  await c.upload({
    project: "a".repeat(32),
    machine: "b".repeat(32),
    file: new Blob([bytes]),
    name: "safe.bin",
    key: "same",
  });
  assert.equal(binary, 5);
  assert.equal(committed, true);
});

for (const method of ["cancel", "recover", "retry"]) {
  test(`${method} retains identity when terminal response changes transfer`, async () => {
    const c = new FileStreamController({
      request: async () => ({ id: "b".repeat(32), phase: "canceled" }),
    });
    c.active = {
      path: "/owned/" + "a".repeat(32),
      record: { id: "a".repeat(32) },
      input: { key: "same" },
      q: { action: "put" },
    };
    await assert.rejects(c[method]());
    assert.equal(c.active.record.id, "a".repeat(32));
  });
}
test("partial release accepts absent verified descriptor only with empty receipt digest", async () => {
  const identifier = "a".repeat(32),
    command = { transfer_id: identifier },
    descriptor = { command_sha256: "c".repeat(64) };
  for (const digest of ["", "d".repeat(64)]) {
    const c = new FileStreamController({
      request: async () => ({
        id: identifier,
        phase: "released",
        command,
        receipt: {
          version: 2,
          transfer_id: identifier,
          command_sha256: "c".repeat(64),
          state: "released",
          completed_at: "2026-11-14T00:00:00Z",
          ...(digest ? { descriptor_sha256: digest } : {}),
        },
      }),
    });
    c.active = {
      path: "/owned/" + identifier,
      record: { id: identifier, command, descriptor },
    };
    if (digest) {
      await assert.rejects(c.cancel());
      assert.ok(c.active);
    } else {
      await c.cancel();
      assert.equal(c.active, null);
    }
  }
});

for (const changed of ["id", "command"]) {
  test(`prepared retry rejects changed committed ${changed}`, async () => {
    const identifier = "c".repeat(32),
      command = { transfer_id: identifier },
      descriptor = {
        version: 2,
        transfer_id: identifier,
        command_sha256: "a".repeat(64),
        size: 0,
        content_sha256: hash(new Uint8Array()),
      };
    const prepared = { id: identifier, command, descriptor, phase: "prepared" };
    const committed = {
      ...prepared,
      phase: "committed",
      receipt: {
        version: 2,
        transfer_id: identifier,
        command_sha256: descriptor.command_sha256,
        descriptor_sha256: hash(Buffer.from(JSON.stringify(descriptor))),
        state: "committed",
        completed_at: "2026-11-14T00:00:00Z",
      },
    };
    if (changed === "id") committed.id = "d".repeat(32);
    else committed.command = { ...command, name: "different" };
    const c = new FileStreamController({
      request: async (path) =>
        path.endsWith("/commit") ? committed : prepared,
      webSocket: () => assert.fail("must not resend"),
    });
    c.active = {
      path: "/owned/" + identifier,
      record: prepared,
      input: { key: "same" },
      q: { action: "put" },
    };
    await assert.rejects(c.retry());
    assert.equal(c.active.record.id, identifier);
    assert.deepEqual(c.active.record.command, command);
  });
}
const reconnecting = () =>
  Object.assign(new Error("node_relay_reconnecting"), {
    status: 503,
    retryAfter: "1",
  });
test("idempotent calls retry node_relay_reconnecting with bounded backoff", async () => {
  const sleeps = [],
    phases = [];
  let failures = 2,
    calls = 0;
  const c = new FileStreamController({
    request: async () => {
      calls++;
      if (failures-- > 0) throw reconnecting();
      return { ok: true };
    },
    sleep: async (ms) => sleeps.push(ms),
    onChange: (s) => phases.push(s.phase),
  });
  assert.deepEqual(await c.call("/p/prepare", {}, c.epoch, true), { ok: true });
  assert.equal(calls, 3);
  assert.deepEqual(sleeps, [1000, 2000]);
  assert.deepEqual(phases, ["reconnecting", "reconnecting"]);
  failures = 3;
  calls = 0;
  await assert.rejects(
    c.call("/p/prepare", {}, c.epoch, true),
    /node_relay_reconnecting/,
  );
  assert.equal(calls, 3, "retries are bounded");
});
test("idempotent calls retry node_relay_timeout (live but busy node) with its Retry-After", async () => {
  const sleeps = [];
  let failures = 1,
    calls = 0;
  const c = new FileStreamController({
    request: async () => {
      calls++;
      if (failures-- > 0)
        throw Object.assign(new Error("node_relay_timeout"), { status: 503, retryAfter: "2" });
      return { ok: true };
    },
    sleep: async (ms) => sleeps.push(ms),
  });
  assert.deepEqual(await c.call("/p/prepare", {}, c.epoch, true), { ok: true });
  assert.equal(calls, 2);
  assert.deepEqual(sleeps, [2000]);
  calls = 0;
  failures = 1;
  await assert.rejects(c.call("/p/commit", {}, c.epoch, false), /node_relay_timeout/);
  assert.equal(calls, 1, "a non-idempotent call is not retried");
});
test("non-idempotent calls and other errors are never retried", async () => {
  let calls = 0;
  const failWith = (error) =>
    new FileStreamController({
      request: async () => {
        calls++;
        throw error;
      },
      sleep: async () => assert.fail("slept"),
    });
  for (const [error, idempotent] of [
    [reconnecting(), false],
    [Object.assign(new Error("file_stream_unavailable"), { status: 503 }), true],
    [Object.assign(new Error("conflict"), { status: 409 }), true],
    [Object.assign(new Error("node_relay_reconnecting"), { status: 409 }), true],
  ]) {
    calls = 0;
    const c = failWith(error);
    await assert.rejects(c.call("/p", {}, c.epoch, idempotent));
    assert.equal(calls, 1);
  }
});
test("cancel during backoff stops the retry", async () => {
  let wake,
    calls = 0;
  const c = new FileStreamController({
    request: async () => {
      calls++;
      throw reconnecting();
    },
    sleep: () => new Promise((r) => (wake = r)),
  });
  const pending = c.call("/p/prepare", {}, c.epoch, true);
  await new Promise((r) => setImmediate(r));
  c.reset();
  wake();
  await assert.rejects(pending, /canceled/);
  assert.equal(calls, 1);
});
test("download repeats the same prepare across a relay reconnect; admission is not repeated", async () => {
  const id = "c".repeat(32),
    paths = [];
  let prepares = 0;
  const descriptor = {
    version: 2,
    transfer_id: id,
    command_sha256: "d".repeat(64),
    size: 3,
    content_sha256: "e".repeat(64),
  };
  const c = new FileStreamController({
    request: async (path, body) => {
      paths.push(path);
      if (path.endsWith("/file-transfers")) return { transfer: { id } };
      if (path.endsWith("/prepare") && prepares++ === 0) throw reconnecting();
      if (path.endsWith("/prepare"))
        return { id, phase: "allocated", descriptor, command: { transfer_id: id } };
      if (path.endsWith("/tickets")) return { ticket: "t" };
      assert.fail("unexpected " + path);
    },
    sleep: async () => {},
    webSocket: () => {
      throw new Error("stop after ticket");
    },
  });
  await assert.rejects(
    c.download({
      project: "a".repeat(32),
      machine: "b".repeat(32),
      name: "report.txt",
      key: "same",
    }),
    /stop after ticket/,
  );
  const base = `/v1/projects/${"a".repeat(32)}/machines/${"b".repeat(32)}/file-transfers`;
  assert.deepEqual(paths, [
    base,
    `${base}/${id}/prepare`,
    `${base}/${id}/prepare`,
    `${base}/${id}/tickets`,
  ]);
});
test("commit is not retried on node_relay_reconnecting", async () => {
  const id = "c".repeat(32),
    paths = [];
  const descriptor = {
    version: 2,
    transfer_id: id,
    command_sha256: "d".repeat(64),
    size: 3,
    content_sha256: "e".repeat(64),
  };
  const c = new FileStreamController({
    request: async (path) => {
      paths.push(path);
      if (path.endsWith("/prepare"))
        return { id, phase: "prepared", descriptor, command: { transfer_id: id } };
      if (path.endsWith("/commit")) throw reconnecting();
      return { id, phase: "allocated" };
    },
    sleep: async () => assert.fail("commit retried"),
  });
  c.active = {
    q: { action: "put" },
    input: { action: "put" },
    base: "/b",
    path: "/b/" + id,
    record: { id },
  };
  await assert.rejects(c.retry(), /node_relay_reconnecting/);
  assert.equal(paths.filter((p) => p.endsWith("/commit")).length, 1);
});

// Typed close reasons (stream_close.go, docs/operator/stream-close-reasons.md).
function streamFixture() {
  const id = "c".repeat(32),
    sockets = [],
    events = [],
    paths = [];
  const descriptor = {
    version: 2,
    transfer_id: id,
    command_sha256: "d".repeat(64),
    size: 3,
    content_sha256: "e".repeat(64),
  };
  const c = new FileStreamController({
    request: async (path) => {
      paths.push(path);
      if (path.endsWith("/file-transfers")) return { transfer: { id } };
      if (path.endsWith("/prepare"))
        return { id, phase: "prepared", descriptor, command: { transfer_id: id } };
      if (path.endsWith("/tickets")) return { ticket: "t" };
      assert.fail("unexpected " + path);
    },
    sleep: async () => assert.fail("no automatic retry"),
    onChange: (event) => events.push(event),
    webSocket: (url, protocol) => {
      const ws = { url, protocol, sent: [], send(v) { this.sent.push(v); }, close() { this.closed = true; } };
      sockets.push(ws);
      return ws;
    },
  });
  const start = () =>
    c.download({ project: "a".repeat(32), machine: "b".repeat(32), name: "report.txt", key: "same" });
  return { c, sockets, events, paths, start };
}
const tick = () => new Promise((r) => setImmediate(r));
test("the transfer close-code table is the documented set with one message each", () => {
  assert.deepEqual({ ...STREAM_CLOSE_CODES }, {
    session_ended: 4000, idle_timeout: 4001, invalid_message: 4002, relay_ended: 4003,
    unauthorized: 4401, revoked: 4403, attachment_busy: 4409, ticket_expired: 4410,
    ticket_used: 4411, generation_mismatch: 4412, session_unavailable: 4422, capacity: 4429,
    server_error: 4500, node_unavailable: 4503, node_timeout: 4504, server_shutdown: 1001,
  });
  assert.deepEqual(Object.keys(TRANSFER_CLOSE_MESSAGES).sort(), Object.keys(STREAM_CLOSE_CODES).sort());
  assert.equal(new Set(Object.values(TRANSFER_CLOSE_MESSAGES)).size, Object.keys(STREAM_CLOSE_CODES).length);
  assert.equal(streamCloseReason({ code: 4409, reason: "attachment_busy" }), "attachment_busy");
  for (const event of [{ code: 1000, reason: "attachment_busy" }, { code: 4409, reason: "busy" }, { code: 4401, reason: "revoked" }, null])
    assert.equal(streamCloseReason(event), "");
});
for (const reason of ["attachment_busy", "unauthorized", "revoked", "ticket_expired"]) {
  test(`${reason} close fails the transfer with its reason and no automatic retry`, async () => {
    const f = streamFixture();
    const pending = f.start();
    await tick();
    const ws = f.sockets[0];
    ws.onopen();
    ws.onclose({ code: STREAM_CLOSE_CODES[reason], reason });
    await assert.rejects(pending, (error) => error.closeReason === reason && error.message === TRANSFER_CLOSE_MESSAGES[reason]);
    assert.deepEqual(f.events.at(-1), { phase: "needs_attention", transferId: "c".repeat(32), closeReason: reason });
    assert.equal(f.sockets.length, 1);
    assert.equal(f.paths.filter((p) => p.endsWith("/tickets")).length, 1);
  });
}
test("an untyped close and an upgrade refused over HTTP stay distinguishable", async () => {
  const f = streamFixture();
  let pending = f.start();
  await tick();
  f.sockets[0].onopen();
  f.sockets[0].onclose({ code: 1006, reason: "" });
  await assert.rejects(pending, (error) => error.closeReason === "" && /inspect status/.test(error.message));
  assert.deepEqual(f.events.at(-1), { phase: "needs_attention", transferId: "c".repeat(32) });
  const g = streamFixture();
  pending = g.start();
  await tick();
  g.sockets[0].onerror();
  await assert.rejects(pending, (error) => error.closeReason === "refused_before_open" && /refused the connection before it opened/.test(error.message));
});
// BRW-83: a commit the guest definitively refused because the name exists in
// the workspace is terminal. The released record is verified, no retry is
// offered, and anything else refused 409 stays needs_attention.
for (const variant of ["target_exists", "other_conflict", "unreleased", "recover", "retry", "cancel"]) {
  test(`retry commit refused by the guest: ${variant}`, async () => {
    const id = "c".repeat(32),
      input = { key: "same", action: "put", name: "taken.txt", size: 0, max_bytes: 0, content_sha256: hash(new Uint8Array()) },
      command = { transfer_id: id, action: "put", name: input.name, size: 0, max_bytes: 0, content_sha256: input.content_sha256 },
      d = {
        version: 2,
        transfer_id: id,
        command_sha256: "a".repeat(64),
        size: 0,
        content_sha256: hash(new Uint8Array()),
      };
    const dh = hash(Buffer.from(JSON.stringify(d)));
    const prepared = { id, phase: "prepared", descriptor: d, command };
    const released = {
      ...prepared,
      phase: variant === "unreleased" ? "prepared" : "released",
      receipt: {
        version: 2,
        transfer_id: id,
        command_sha256: d.command_sha256,
        descriptor_sha256: dh,
        state: "released",
        completed_at: "2026-11-14T00:00:00Z",
        failure: "target_exists",
      },
    };
    const calls = [],
      events = [];
    const lost = ["recover", "retry", "cancel"].includes(variant);
    let reads = 0;
    const c = new FileStreamController({
      request: async (path) => {
        calls.push(path);
        if (path.endsWith("/commit")) {
          if (lost) throw Error("reply lost");
          const error = new Error("conflict");
          error.status = 409;
          error.reason = variant === "other_conflict" ? "other" : "target_exists";
          throw error;
        }
        if (path === "/owned/release") return released;
        if (path === "/owned") return reads++ === 0 ? prepared : released;
        return prepared;
      },
      onChange: (s) => events.push(s.phase),
      webSocket: () => assert.fail("must not resend"),
    });
    c.active = { path: "/owned", record: { id }, input, q: { action: "put" } };
    if (lost) {
      await assert.rejects(c.retry(), /reply lost/);
      assert.equal(events.at(-1), "needs_attention");
      const result = await c[variant]();
      if (variant === "recover") assert.equal(result.phase, "released");
      assert.deepEqual(calls, [
        "/owned", "/owned/prepare", "/owned/commit",
        variant === "cancel" ? "/owned/release" : "/owned",
      ]);
      assert.equal(c.active, null);
      assert.equal(events.at(-1), "target_exists");
    } else if (variant === "target_exists") {
      await assert.rejects(c.retry(), (e) => e.publishRefused === "target_exists");
      assert.deepEqual(calls, ["/owned", "/owned/prepare", "/owned/commit", "/owned"]);
      assert.equal(c.active, null);
      assert.equal(events.at(-1), "target_exists");
    } else {
      await assert.rejects(c.retry(), (e) => !e.publishRefused);
      assert.notEqual(c.active, null);
      assert.equal(events.at(-1), "needs_attention");
    }
  });
}

for (const method of ["recover", "retry", "cancel"]) {
  test(`${method} accepts only a verified PUT release as a publish refusal`, async () => {
    const id = "c".repeat(32);
    const descriptor = {
      version: 2, transfer_id: id, command_sha256: "a".repeat(64),
      size: 0, content_sha256: hash(new Uint8Array()),
    };
    for (const variant of ["get", "missing", "digest", "unknown", "canceled", "released"]) {
      const action = variant === "get" ? "get" : "put";
      const input = {
        action, name: "taken.txt", size: 0,
        max_bytes: action === "get" ? 64 * 1024 * 1024 : 0,
        content_sha256: action === "get" ? "" : descriptor.content_sha256,
      };
      const command = { ...input, transfer_id: id };
      const receipt = {
        version: 2, transfer_id: id, command_sha256: descriptor.command_sha256,
        state: "released", completed_at: "2026-11-14T00:00:00Z",
        descriptor_sha256: hash(Buffer.from(JSON.stringify(descriptor))),
        failure: "target_exists",
      };
      const response = { id, phase: "released", command, descriptor, receipt };
      if (variant === "missing") {
        delete response.descriptor;
        delete receipt.descriptor_sha256;
      }
      if (variant === "digest") receipt.descriptor_sha256 = "0".repeat(64);
      if (variant === "unknown") receipt.failure = "unknown";
      if (variant === "released") delete receipt.failure;
      const events = [];
      const c = new FileStreamController({
        request: async () => variant === "canceled" ? { id, phase: "canceled" } : response,
        onChange: s => events.push(s.phase),
        onDownload: () => assert.fail("unexpected download"),
      });
      const record = variant === "canceled" ? { id } : { id, command, descriptor };
      c.active = { path: "/owned", q: { action }, input, record };
      if (variant === "canceled" || variant === "released") {
        await c[method]();
        assert.equal(events.at(-1), variant);
        assert.equal(c.active, null);
      } else {
        await assert.rejects(c[method](), /Invalid file transfer response/, variant);
        assert.equal(c.active.record, record);
      }
      assert.ok(!events.includes("target_exists"), variant);
    }
  });
}

test("status checks cannot replace an interrupted transfer or masquerade as local completion", async () => {
  const id = "a".repeat(32);
  const known = { id, phase: "allocated", command: { transfer_id: id }, descriptor: { transfer_id: id } };
  for (const change of [
    { id: "b".repeat(32) }, { phase: "complete" }, { phase: "idle" }, { phase: "unknown" },
    { command: { transfer_id: "b".repeat(32) } }, { descriptor: null },
  ]) {
    const c = new FileStreamController({ request: async () => ({ ...known, ...change }) });
    c.active = { path: "/owned/" + id, record: known };
    await assert.rejects(c.recover(), /Invalid file transfer response/);
    assert.equal(c.active.record, known);
  }
});

test("a delayed status check cannot regress a newer status or a cancellation", async () => {
  for (const action of ["recover", "cancel", "retry"]) {
    const id = "a".repeat(32), events = [];
    let release, calls = 0;
    const c = new FileStreamController({
      request: async () => {
        if (++calls === 1) return new Promise(resolve => { release = resolve; });
        return { id, phase: "canceled" };
      },
      onChange: s => events.push(s.phase),
    });
    c.active = { path: "/owned/" + id, record: { id }, input: { key: "same" } };
    const pending = c.recover();
    await c[action]();
    release({ id, phase: "ready" });
    await assert.rejects(pending, /canceled/);
    assert.deepEqual(events, ["checking", {recover:"checking",cancel:"canceling",retry:"preparing"}[action], "canceled"]);
    assert.equal(c.active, null);
  }
});

test("foreign retry and preparation replies stop before tickets or commit", async () => {
  for (const stage of ["prepare", "retry-status", "retry-prepare"]) {
    const id = "a".repeat(32), other = "b".repeat(32), calls = [];
    const c = new FileStreamController({
      request: async path => {
        calls.push(path);
        if (path.endsWith("/file-transfers")) return { transfer: { id } };
        if (stage === "retry-prepare" && !path.endsWith("/prepare"))
          return { id, phase: "ready" };
        return {
          id: other, phase: "prepared", command: { transfer_id: other },
          descriptor: { transfer_id: other, version: 2, size: 0, content_sha256: hash(new Uint8Array()) },
        };
      },
    });
    if (stage === "prepare") {
      await assert.rejects(c.download({ project: id, machine: other, key: "same", name: "test" }));
    } else {
      c.active = { path: "/owned/" + id, record: { id }, input: { key: "same" }, q: { action: "put" } };
      await assert.rejects(c.retry());
    }
    assert.equal(c.active.record.id, id);
    assert.equal(calls.length, stage === "retry-status" ? 1 : 2);
    assert.equal(calls.some(p => /\/(tickets|commit)$/.test(p)), false);
  }
});

test("matching interrupted transfer status remains available for retry or release", async () => {
  const id = "c".repeat(32);
  for (const phase of ["pending_discovery", "ready", "allocated", "prepared", "releasing"]) {
    const record = { id, phase };
    const c = new FileStreamController({ request: async () => record });
    c.active = { path: "/owned/" + id, record: { id } };
    assert.equal(await c.recover(), record);
    assert.equal(c.active.record, record);
  }
});
