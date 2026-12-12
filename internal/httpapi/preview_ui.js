export class PreviewUI {
  constructor({ element, api, project, machine, onDismiss }) {
    this.el = element;
    this.api = api;
    this.project=project;this.machine=machine;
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
    } catch (error) {
      if (!this.dead && serial === this.serial)
        this.el("preview-status").textContent =
          error?.message==="resume_required"?"Resume required. User and maximum-runtime suspensions do not wake automatically.":error?.message==="capacity_unavailable"?"Wake capacity is unavailable. The checkpoint remains suspended.":"Request outcome needs checking. Retry the same request or refresh status.";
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
      let r = await this.api(this.base, "POST", this.pending);
      if(!this.current(s))return;
      if(r.status==="resuming"){
        this.el("preview-status").textContent="Waking from the saved checkpoint…";
        if(!await this.waitRunning(s))return;
        r=await this.api(this.base,"POST",this.pending);
      }
      if(r.status&&!r.preview)throw Error(r.status);
      if (!this.current(s)) return;
      if (!/^[a-f0-9]{32}$/.test(r.preview?.id)) throw Error("route");
      this.route = r.preview;
      await this.issue(s);
    });
  }
  async waitRunning(s) {
    const deadline=Date.now()+90000;
    for(let i=0;i<45&&Date.now()<deadline;i++){
      if(!this.current(s))return false;
      const result=await this.api("/v1/projects/"+this.project+"/machines?id="+encodeURIComponent(this.machine));
      if(!this.current(s))return false;
      const m=result.machines?.find(v=>v.id===this.machine);
      if(m?.runtime_current===true&&m.desired_state==="running"&&m.observed_state==="running")return true;
      await new Promise(r=>setTimeout(r,2000));
    }
    throw Error("wake_pending");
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
