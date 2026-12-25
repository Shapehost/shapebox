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
      const serial = this.serial;
      setTimeout(() => {
        if (this.current(serial)) this.clearTicket();
      }, 0);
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
      // Match previeworigin.Policy.RouteHost for this exact admission,
      // including retries after a lost response or a checkpoint wake.
      const input = JSON.stringify([
        "agents-cloud-preview-origin-v1", this.project, this.machine, this.pending.key,
      ]);
      const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input));
      if (!this.current(s)) return;
      const label = Array.from(new Uint8Array(digest, 0, 16),
        b => b.toString(16).padStart(2, "0")).join("");
      const route = r.preview, origin = new URL(r.origin);
      const d = route?.discovery;
      if (
        typeof route?.id !== "string" || !/^[a-f0-9]{32}$/.test(route.id) ||
        !["ready", "revoked"].includes(route.phase) ||
        typeof route.user_id !== "string" || !route.user_id ||
        origin.protocol !== "https:" || origin.origin !== r.origin ||
        origin.hostname !== route.expected_host || origin.port === "0" ||
        !origin.hostname.startsWith(label + ".") || origin.hostname === label + "." ||
        d?.route_id !== route.id || d.project_id !== this.project ||
        d.machine_id !== this.machine || d.port !== this.pending.port ||
        d.protocol !== "http-v1"
      ) throw Error("route");
      // Admission supplies the HTTPS origin, including any gateway port.
      // Status and ticket responses must never replace that destination.
      this.route = { ...route, discovery: { ...d }, origin: r.origin };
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
  checkRoute(r) {
    const route = this.route;
    if (
      r.id !== route.id || r.expected_host !== route.expected_host ||
      r.user_id !== route.user_id ||
      (Object.hasOwn(r, "origin") && r.origin !== route.origin) ||
      Object.keys(route.discovery).some(k => r.discovery?.[k] !== route.discovery[k])
    ) throw Error("route");
  }
  async issue(s) {
    if (this.route.phase === "revoked") {
      this.el("preview-status").textContent = "Preview revoked.";
      return;
    }
    const r = await this.api(
      this.base + "/" + this.route.id + "/bootstrap-tickets",
      "POST",
      {},
    );
    if (!this.current(s)) return;
    const destination = this.route.origin + "/_agents/bootstrap";
    if (
      r.origin !== this.route.origin ||
      r.bootstrap_url !== destination ||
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
    this.el("preview-open-form").action = destination;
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
      this.checkRoute(r);
      if (r.phase === "revoked") this.route.phase = "revoked";
      else if (r.phase !== "ready") throw Error("route");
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
      this.checkRoute(r);
      if (r.phase !== "revoked") throw Error("revoke");
      this.route.phase = "revoked";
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
