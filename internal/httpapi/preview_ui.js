export class PreviewUI {
  constructor({ element, api, project, machine, onDismiss }) {
    this.el = element;
    this.api = api;
    this.base =
      "/v1/projects/" + project + "/machines/" + machine + "/previews";
    this.dead = false;
    this.serial = 0;
    this.pending = null;
    this.route = null;
    this.busy = false;
    this.timer = null;
    this.handlers = [];
    for (const [id, fn] of [
      ["preview-prepare", () => this.prepare()],
      ["preview-refresh", () => this.refresh()],
      ["preview-revoke", () => this.revoke()],
      ["preview-dismiss", onDismiss],
    ]) {
      this.el(id).addEventListener("click", fn);
      this.handlers.push([id, "click", fn]);
    }
    const submit = (e) => {
      if (this.dead || !this.ticket || Date.now() >= this.expires) {
        e.preventDefault();
        this.clearTicket();
        return;
      }
      setTimeout(() => this.clearTicket(), 0);
    };
    this.el("preview-open-form").addEventListener("submit", submit);
    this.handlers.push(["preview-open-form", "submit", submit]);
    this.clearTicket();
    this.render();
  }
  clearTicket() {
    clearTimeout(this.timer);
    this.timer = null;
    this.ticket = null;
    this.el("preview-ticket").value = "";
    this.el("preview-open-form").removeAttribute("action");
    this.el("preview-open").disabled = true;
  }
  render() {
    this.el("preview-prepare").disabled = this.busy || !!this.route;
    this.el("preview-port").disabled =
      this.busy || !!this.pending || !!this.route;
    this.el("preview-refresh").disabled = this.busy || !this.route;
    this.el("preview-revoke").disabled = this.busy || !this.route;
  }
  async act(fn) {
    if (this.dead || this.busy) return;
    const serial = ++this.serial;
    this.busy = true;
    this.clearTicket();
    this.render();
    try {
      await fn(serial);
    } catch {
      if (!this.dead && serial === this.serial)
        this.el("preview-status").textContent =
          "Request outcome needs checking. Retry the same request or refresh status.";
    } finally {
      if (!this.dead && serial === this.serial) {
        this.busy = false;
        this.render();
      }
    }
  }
  current(s) {
    return !this.dead && s === this.serial;
  }
  async prepare() {
    return this.act(async (s) => {
      if (!this.pending) {
        const port = Number(this.el("preview-port").value);
        if (!Number.isInteger(port) || port < 1 || port > 65535)
          throw Error("port");
        this.pending = { key: crypto.randomUUID().replaceAll("-", ""), port };
      }
      const r = await this.api(this.base, "POST", this.pending);
      if (!this.current(s)) return;
      if (!/^[a-f0-9]{32}$/.test(r.preview?.id)) throw Error("route");
      this.route = r.preview;
      await this.issue(s);
    });
  }
  async issue(s) {
    const r = await this.api(
      this.base + "/" + this.route.id + "/bootstrap-tickets",
      "POST",
      {},
    );
    if (!this.current(s)) return;
    const u = new URL(r.bootstrap_url),
      o = new URL(r.origin);
    if (
      u.protocol !== "https:" ||
      u.origin !== o.origin ||
      o.pathname !== "/" ||
      u.pathname !== "/_agents/bootstrap" ||
      u.search ||
      u.hash ||
      u.username ||
      u.password ||
      o.search ||
      o.hash ||
      o.username ||
      o.password ||
      typeof r.ticket !== "string" ||
      r.ticket.length < 1 ||
      r.ticket.length > 512
    )
      throw Error("destination");
    const expiry = Date.parse(r.expires_at);
    if (
      !Number.isFinite(expiry) ||
      expiry <= Date.now() ||
      expiry > Date.now() + 31000
    )
      throw Error("expiry");
    this.ticket = r.ticket;
    this.expires = expiry;
    this.el("preview-open-form").action = u.href;
    this.el("preview-ticket").value = r.ticket;
    this.el("preview-open").disabled = false;
    this.el("preview-status").textContent =
      "Ready. Open preview within 30 seconds.";
    this.timer = setTimeout(() => {
      this.clearTicket();
      if (!this.dead)
        this.el("preview-status").textContent =
          "Opening link expired. Refresh to prepare another.";
    }, expiry - Date.now());
  }
  async refresh() {
    return this.act(async (s) => {
      const r = await this.api(this.base + "/" + this.route.id);
      if (!this.current(s)) return;
      if (r.id !== this.route.id) throw Error("route");
      this.route = r;
      if (r.phase === "revoked") {
        this.el("preview-status").textContent = "Preview revoked.";
        return;
      }
      await this.issue(s);
    });
  }
  async revoke() {
    return this.act(async (s) => {
      const r = await this.api(
        this.base + "/" + this.route.id + "/revoke",
        "POST",
        {},
      );
      if (!this.current(s)) return;
      if (r.id !== this.route.id || r.phase !== "revoked")
        throw Error("revoke");
      this.route = r;
      this.el("preview-status").textContent = "Preview revoked.";
    });
  }
  dispose() {
    this.dead = true;
    this.serial++;
    this.clearTicket();
    for (const [id, event, fn] of this.handlers)
      this.el(id).removeEventListener(event, fn);
    this.pending = null;
    this.route = null;
    this.el("preview-status").textContent = "";
  }
}
if (typeof window !== "undefined") window.AgentsPreviewUI = PreviewUI;
