import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  SHA256,
  PayloadReader,
  frame,
  FileStreamController,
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
  c.active = { path: "/owned", input: { key: "same" }, q: { action: "put" } };
  await c.retry();
  assert.deepEqual(calls, ["/owned", "/owned/prepare", "/owned/commit"]);
  assert.equal(c.active, null);
});
for (const corrupt of [null, "streamed", "released"]) {
  test(`download verifies both receipts before Blob offer: ${corrupt || "valid"}`, async () => {
    const bytes = Uint8Array.of(4, 5, 6),
      id = "c".repeat(32),
      command = { version: 2, transfer_id: id },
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
      completed_at: "2026-11-14T00:00:00Z",
    });
    let offered = 0,
      released = false;
    const c = new FileStreamController({
      request: async (path, body) => {
        if (path.endsWith("/tickets")) return { ticket: "private" };
        if (path.endsWith("/release")) {
          released = true;
          return {
            phase: "released",
            command,
            descriptor: d,
            receipt: receipt("released"),
          };
        }
        if (path.endsWith("/prepare")) return { id, command, descriptor: d };
        return { transfer: { id } };
      },
      webSocket: () => {
        const ws = {
          protocol: "agents-cloud-file-stream-v2",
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
      onDownload: async (blob) => {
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
  const record = { id: identifier, command, descriptor };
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
        protocol: "agents-cloud-file-stream-v2",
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
        return { id, phase: "allocated", descriptor, command: {} };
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
        return { id, phase: "prepared", descriptor, command: {} };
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
