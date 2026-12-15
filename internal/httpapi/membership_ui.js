const roles = ['viewer', 'operator', 'admin', 'owner'];
const validID = id => typeof id === 'string' && /^[a-f0-9]{32}$/.test(id);
const label = entry => (entry.email || entry.name) + ' (' + entry.id + ')' + (entry.disabled ? ' · disabled' : '');

export class MembershipUI {
  constructor({element, request, textNode, refreshAccess}) {
    this.el = key => element('membership-' + key);
    this.section = element('admin-memberships');
    this.request = request;
    this.textNode = textNode;
    this.refreshAccess = refreshAccess;
    this.revision = 0;
    this.reset();
    const click = (key, fn) => this.el(key).addEventListener('click', fn);
    click('open', () => this.load());
    click('refresh', () => this.load());
    click('close', () => { if (!this.saving) this.close(); });
    this.el('project').addEventListener('change', () => this.loadMembers());
    this.el('user').addEventListener('change', () => this.selectUser());
    this.el('role').addEventListener('change', () => this.cancel());
    click('save', () => this.review(false));
    click('remove', () => this.review(true));
    click('cancel', () => this.cancel());
    click('confirm', () => this.submit());
  }

  reset() {
    this.actor = '';
    this.section.hidden = true;
    this.close();
  }

  enable(actor) {
    this.reset();
    if (!validID(actor)) return;
    this.actor = actor;
    this.section.hidden = false;
  }

  close() {
    this.revision++;
    this.saving = false;
    this.el('open').hidden = false;
    this.el('editor').hidden = true;
    this.clearInventory('');
  }

  clearInventory(message) {
    this.projects = new Map();
    this.users = new Map();
    this.el('project').replaceChildren();
    this.clearMembers(message);
  }

  clearMembers(message) {
    this.project = null;
    this.members = new Map();
    this.el('user').replaceChildren();
    this.el('members').replaceChildren();
    this.el('status').textContent = message;
    this.selectUser();
  }

  selectUser() {
    this.el('role').value = this.members.get(this.el('user').value)?.role || 'viewer';
    this.cancel();
  }

  cancel() {
    this.pending = null;
    this.el('confirmation').hidden = true;
    this.el('description').textContent = '';
    this.controls();
  }

  selection() {
    const user = this.project && this.users.get(this.el('user').value);
    const previous = this.members.get(user?.id)?.role;
    const role = this.el('role').value;
    const otherOwner = [...this.members.values()].some(m => m.role === 'owner' && !m.disabled && m.id !== user?.id);
    const canSet = user && !user.disabled && roles.includes(role) && role !== previous && (role === 'owner' || otherOwner);
    const canRemove = previous && otherOwner;
    return {user, previous, role, otherOwner, canSet, canRemove};
  }

  controls() {
    const {user, previous, otherOwner, canSet, canRemove} = this.selection();
    const busy = this.saving;
    this.el('refresh').disabled = this.el('close').disabled = busy;
    this.el('project').disabled = busy || !this.projects.size;
    this.el('user').disabled = busy || !this.project;
    this.el('role').disabled = busy || !user || !!user.disabled;
    this.el('save').disabled = busy || !!this.pending || !canSet;
    this.el('remove').disabled = busy || !!this.pending || !canRemove;
    this.el('confirm').disabled = busy || !this.pending;
    this.el('guidance').textContent = !user ? '' :
      user.disabled ? 'Disabled accounts cannot receive roles.' :
      !otherOwner && previous === 'owner' ? 'Assign another enabled owner before changing the last enabled owner.' :
      !otherOwner ? 'Assign an enabled owner to repair this project first.' :
      previous ? 'Current role is ' + previous + '.' : 'This account has no project role.';
  }

  async inventory(path, kind, revision) {
    const rows = new Map();
    let after = '';
    // A partial inventory cannot establish the existing role or owner count.
    for (let page = 0; page < 200; page++) {
      const data = await this.request(path + (after ? '?after=' + after : ''));
      if (revision !== this.revision) return;
      if (!Array.isArray(data.entries) || data.entries.length > 256 || typeof data.truncated !== 'boolean' ||
          (!data.entries.length && data.truncated)) throw Error();
      for (const row of data.entries) {
        const name = kind === 'projects' ? row.name : row.email;
        if (!validID(row.id) || row.id <= after || typeof name !== 'string' || !name.trim() ||
            (row.disabled !== undefined && typeof row.disabled !== 'boolean')) throw Error();
        if (kind === 'members') {
          const user = this.users.get(row.id);
          if (!roles.includes(row.role) || user?.email !== row.email || !!user.disabled !== !!row.disabled) throw Error();
        }
        after = row.id;
        rows.set(row.id, row);
      }
      if (!data.truncated) return rows;
    }
    throw Error();
  }

  options(key, placeholder, rows) {
    const select = this.el(key);
    const first = this.textNode('option', placeholder);
    first.value = '';
    select.replaceChildren(first);
    for (const row of rows.values()) {
      const option = this.textNode('option', label(row));
      option.value = row.id;
      select.append(option);
    }
    select.value = '';
  }

  async load() {
    if (!this.actor || this.saving) return;
    const revision = ++this.revision;
    this.el('open').hidden = true;
    this.el('editor').hidden = false;
    this.clearInventory('Loading projects and accounts…');
    try {
      const projects = await this.inventory('/v1/admin/projects', 'projects', revision);
      if (revision !== this.revision) return;
      const users = await this.inventory('/v1/admin/users', 'users', revision);
      if (revision !== this.revision) return;
      this.projects = projects;
      this.users = users;
      this.options('project', 'Choose a project', projects);
      this.el('status').textContent = projects.size ? 'Choose a project to see its members.' : 'No projects available.';
      this.controls();
    } catch {
      if (revision === this.revision) this.clearInventory('Could not load the complete inventory. Refresh to try again.');
    }
  }

  async loadMembers(result = '') {
    if (!this.actor || this.saving) return;
    const revision = ++this.revision;
    const project = this.projects.get(this.el('project').value);
    this.clearMembers(project ? 'Loading members…' : '');
    if (!project) return;
    try {
      const members = await this.inventory('/v1/admin/projects/' + project.id + '/members', 'members', revision);
      if (revision !== this.revision) return;
      this.project = project;
      this.members = members;
      for (const member of members.values()) {
        this.el('members').append(this.textNode('li', label(member) + ' · ' + member.role));
      }
      this.options('user', 'Choose an account', this.users);
      this.el('status').textContent = result || (members.size ? 'Choose an account to edit access.' : 'No members. Assign an owner.');
      this.controls();
    } catch {
      if (revision === this.revision) this.clearInventory(result + ' Could not load all members. Refresh the inventory.');
    }
  }

  review(remove) {
    if (this.saving || this.pending || !this.project) return;
    const {user, previous, role, canSet, canRemove} = this.selection();
    if (!(remove ? canRemove : canSet)) return;
    this.pending = {user, previous, role, remove, project: this.project};
    const action = remove ? 'Remove ' + previous + ' access' : previous ? 'Change ' + previous + ' to ' + role : 'Add as ' + role;
    this.el('description').textContent = action + ' for ' + label(user) + ' in ' + label(this.project) + '?';
    this.el('confirmation').hidden = false;
    this.controls();
    this.el('cancel').focus();
  }

  async submit() {
    if (!this.pending || this.saving || !this.actor) return;
    const {user, previous, role, remove, project} = this.pending;
    const current = this.selection();
    if (user !== current.user || role !== current.role || project.id !== this.el('project').value ||
        !(remove ? current.canRemove : current.canSet)) return this.cancel();
    const revision = this.revision;
    this.saving = true;
    this.cancel();
    this.el('status').textContent = 'Saving membership…';
    let result = '';
    try {
      const key = crypto.randomUUID().replaceAll('-', '');
      if (!validID(key)) throw Error();
      const path = '/v1/admin/projects/' + project.id + '/members/' + user.id + (remove ? '/remove' : '');
      const spec = {expected_role: previous || 'absent'};
      if (!remove) spec.role = role;
      const receipt = await this.request(path, 'POST', {key, spec});
      if (!validID(receipt.id) || receipt.action !== (remove ? 'member.remove' : 'member.set') ||
          receipt.project_id !== project.id || receipt.user_id !== user.id ||
          receipt.role !== (remove ? undefined : role)) throw Error();
      result = remove ? 'Membership removed.' : 'Membership saved.';
    } catch (error) {
      if (revision !== this.revision) return;
      this.clearInventory(error?.status === 409 ? 'Membership conflict. Refresh and check the current role and enabled owners.' :
        'Change could not be confirmed. Refresh and check membership before trying again.');
    }
    if (revision !== this.revision) return;
    if (user.id === this.actor) await this.refreshAccess();
    if (revision !== this.revision) return;
    this.saving = false;
    if (result) await this.loadMembers(result);
    else this.controls();
  }
}
window.AgentsMembershipUI = MembershipUI;
