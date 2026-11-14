const messages = {
  resume_required: "Resume required. User and maximum-runtime suspensions do not wake automatically.",
  capacity_unavailable: "Wake capacity is unavailable. The checkpoint remains suspended; retry when capacity is available.",
  unauthorized: "Access is no longer available.",
};
export function idleError(error) {
  return messages[error?.message] || "The request could not be confirmed. Refresh status before retrying.";
}
export async function wakeForAccess({ api, project, machine, current, pause = ms => new Promise(r => setTimeout(r, ms)), attempts = 45 }) {
  const base = "/v1/projects/" + project;
  const value = await api(base + "/machines/" + machine + "/wake", "POST", {});
  if (!current()) return null;
  if (!["running", "resuming"].includes(value.status)) throw new Error(value.status || "invalid_response");
  const deadline = Date.now() + 90000;
  for (let i = 0; i < attempts && Date.now() < deadline; i++) {
    if (!current()) return null;
    const result = await api(base + "/machines");
    if (!current()) return null;
    const fresh = result.machines?.find(m => m.id === machine);
    if (fresh?.desired_state === "running" && fresh.observed_state === "running" && fresh.runtime_current === true) return fresh;
    if (fresh?.desired_state === "deleted" || fresh?.observed_state === "deleted") throw new Error("invalid_response");
    await pause(2000);
  }
  throw new Error("wake_pending");
}
export class IdleUI {
  constructor({ root, api, project, machine, manage = false }) {
    Object.assign(this, { root, api, project, machine, manage });
    this.base = "/v1/projects/" + project + "/machines/" + machine;
    this.dead = false; this.serial = 0; this.busy = false; this.pendingKey = null; this.lifecycleKeys={};
    this.make();
    this.refresh();
  }
  node(tag, text) { const n = document.createElement(tag); n.textContent = text; return n; }
  button(text, action) { const b = this.node("button", text); b.type = "button"; b.className = "secondary"; b.onclick = action; return b; }
  make() {
    this.root.replaceChildren();
    this.root.append(this.node("h3", "Idle and wake policy"));
    this.note = this.node("p", "Loading policy…"); this.note.setAttribute("role", "status");
    this.state = this.node("pre", "");
    this.root.append(this.note, this.state, this.button("Refresh policy", () => this.refresh()));
    if (!this.manage) return;
    this.controls = document.createElement("fieldset");
    this.idle = this.input("Idle seconds (0 disables)", 0, 86400);
    this.maximum = this.input("Maximum running interval seconds (0 disables)", 0, 604800);
    this.ttl = this.input("Keepalive seconds (30–300)", 60, 300); this.ttl.min = "30";
    this.controls.append(this.button("Save policy", () => this.mutate("/idle-policy", {version:1,idle_seconds:Number(this.idle.value),max_runtime_seconds:Number(this.maximum.value)})),
      this.button("Acquire keepalive", () => {
        this.pendingKey ||= crypto.randomUUID();
        return this.mutate("/keepalive-leases", {key:this.pendingKey,ttl_seconds:Number(this.ttl.value)}, true);
      }), this.button("Wake", () => this.mutate("/wake", {})), ...["suspend","resume"].map(action=>this.button(action==="suspend"?"Suspend explicitly":"Resume explicitly",()=>{this.lifecycleKeys[action] ||= crypto.randomUUID();return this.mutate("/"+action,{key:this.lifecycleKeys[action]});})));
    this.leases = document.createElement("div"); this.controls.append(this.leases);this.root.append(this.controls);
  }
  input(text, value, max) {
    const label = this.node("label", text), input = document.createElement("input");
    input.type="number";input.min="0";input.max=String(max);input.value=String(value);label.append(input);this.controls.append(label);return input;
  }
  async refresh() {
    if(this.dead || this.busy) return;
    const serial=++this.serial;
    try {
      const state=await this.api(this.base+"/idle-policy");
      if(this.dead || serial!==this.serial)return;
      this.state.textContent=JSON.stringify({
        policy:state.policy,suspension_reason:state.suspension_reason||"none",
        last_activity_at:state.last_activity_at,idle_deadline:state.idle_deadline,
        max_runtime_deadline:state.max_runtime_deadline,wake_operation_id:state.wake_operation_id||null,
        leases:state.leases||[]
      },null,2);
      this.note.textContent="Status refresh does not count as activity. Keepalive cannot extend maximum runtime.";
      if(this.manage){
        this.idle.value=String(state.policy?.idle_seconds||0);this.maximum.value=String(state.policy?.max_runtime_seconds||0);this.leases.replaceChildren();
        for(const lease of state.leases||[]){
          const row=this.node("p",lease.id+" · generation "+lease.generation+" · expires "+lease.expires_at);
          if(!lease.released_at){row.append(this.button("Renew",()=>this.mutate("/keepalive-leases/"+lease.id+"/renew",{ttl_seconds:Number(this.ttl.value)})),this.button("Release",()=>this.mutate("/keepalive-leases/"+lease.id+"/release",{})));}
          this.leases.append(row);
        }
      }
    } catch(error){if(!this.dead&&serial===this.serial)this.note.textContent=idleError(error);}
  }
  async mutate(path, body, acquisition=false) {
    if(this.dead||this.busy||!this.manage)return;
    this.busy=true;this.serial++;this.controls.disabled=true;
    let note;
    try {
      const value=await this.api(this.base+path,"POST",body);
      if(this.dead)return;
      if(acquisition)this.pendingKey=null;
      if(path==="/suspend"||path==="/resume")delete this.lifecycleKeys[path.slice(1)];
      note=value.status==="resuming"?"Wake admitted. Refresh machine state for progress.":"Change accepted.";
    } catch(error){if(this.dead)return;note=idleError(error);}
    finally {this.busy=false;if(!this.dead)this.controls.disabled=false;}
    if(this.dead)return;
    await this.refresh();if(!this.dead)this.note.textContent=note;
  }
  dispose(){this.dead=true;this.serial++;this.pendingKey=null;this.root.replaceChildren();}
}
if(typeof window!=="undefined"){window.AgentsIdleUI=IdleUI;window.AgentsWakeForAccess=wakeForAccess;window.AgentsIdleError=idleError;}
