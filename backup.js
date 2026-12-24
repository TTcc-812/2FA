// Easy2FA v1 文件：8 字节标识、16 字节盐、12 字节 IV、带认证标签的密文。
const Easy2FABackup = (() => {
  'use strict';
  const encoder = new TextEncoder();
  const header = encoder.encode('Easy2FA1');
  const plainHeader = encoder.encode('Easy2FAP1\n');
  function plainBackup(data) {
    return new Blob([plainHeader, JSON.stringify(data)], { type: 'application/octet-stream' });
  }
  async function identify(file) {
    if (!file || file.size > limit) throw Error('请选择不超过 16 MB 的 .2fa 备份文件');
    const prefix = new Uint8Array(await file.slice(0, plainHeader.length).arrayBuffer());
    if (plainHeader.every((v, i) => prefix[i] === v)) return 'plain';
    if (header.every((v, i) => prefix[i] === v) && file.size >= 52) return 'encrypted';
    throw Error('文件格式或版本不支持');
  }
  async function readPlain(file) {
    if (await identify(file) !== 'plain') throw Error('请选择普通备份文件');
    try {
      const bytes = await file.slice(plainHeader.length).arrayBuffer();
      return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
    } catch (_) { throw Error('普通备份文件损坏，未修改本地数据'); }
  }
  const limit = 16 * 1024 * 1024;
  async function derive(password, salt) {
    const base = await crypto.subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', hash: 'SHA-256', iterations: 600000, salt }, base,
      { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }
  async function encrypt(data, password) {
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const key = await derive(password, salt);
    const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, encoder.encode(JSON.stringify(data)));
    return new Blob([header, salt, iv, ciphertext], { type: 'application/octet-stream' });
  }
  async function decrypt(file, password) {
    if (!file || file.size > limit) throw Error('请选择不超过 16 MB 的 .2fa 备份文件');
    const bytes = new Uint8Array(await file.arrayBuffer());
    if (bytes.length < 52 || !header.every((v, i) => bytes[i] === v)) throw Error('文件格式或版本不支持');
    const key = await derive(password, bytes.slice(8, 24));
    try {
      const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: bytes.slice(24, 36) }, key, bytes.subarray(36));
      return JSON.parse(new TextDecoder().decode(plain));
    } catch (_) { throw Error('密码错误或文件损坏，未修改本地数据'); }
  }

  // 分组下独立维护环境。账号单独排列，以保留跨组手动排序。
  function snapshot({ groups, accounts, envsOf, gid, prefs }) {
    const sections = [...groups, { id: '', name: '未分组' }].map(({ id, name }) =>
      ({ id, name, envs: envsOf(id).map(e => ({ ...e })) }));
    const rows = accounts.map(a => {
      const groupId = gid(a);
      const envs = sections.find(g => g.id === groupId).envs;
      // 旧版移动过分组的账号可能还引用旧环境，保留该标记。
      if (a.env && !envs.some(e => e.id === a.env)) {
        const old = sections.flatMap(g => g.envs).find(e => e.id === a.env);
        envs.push({ id: a.env, name: old?.name || a.env });
      }
      return { ...a, groupId };
    });
    return { full: true, sections, rows, prefs: structuredClone(prefs) };
  }
  function validate(data, decode) {
    const named = v => v && typeof v.name === 'string' && v.name.trim() &&
      typeof v.id === 'string' && /^[a-zA-Z0-9_-]+$/.test(v.id) && !(v.id in Object.prototype);
    function check(ok) { if (!ok) throw Error('备份内容无效，未修改本地数据'); }
    check(data && typeof data.full === 'boolean' && Array.isArray(data.sections) && Array.isArray(data.rows));
    const ids = new Map();
    for (const g of data.sections) {
      check(g && (named(g) || (g.id === '' && g.name === '未分组')) && !ids.has(g.id) && Array.isArray(g.envs));
      const envs = new Set();
      for (const e of g.envs) {
        check(named(e) && !envs.has(e.id));
        envs.add(e.id);
      }
      ids.set(g.id, envs);
    }
    for (const a of data.rows) {
      check(a && typeof a.secret === 'string' && decode(a.secret) && typeof (a.label ?? '') === 'string' &&
        ids.has(a.groupId) && (!a.env || ids.get(a.groupId).has(a.env)) &&
        (a.used == null || Number.isFinite(a.used)) && (a.fav == null || typeof a.fav === 'boolean'));
    }
    if (data.full) {
      const p = data.prefs;
      check(ids.has('') && p && typeof p.filter === 'string' && ['custom','recent','name'].includes(p.sort) &&
        typeof p.mask === 'boolean' && p.envBy && typeof p.envBy === 'object' &&
        Object.values(p.envBy).every(v => typeof v === 'string'));
    }
    return data;
  }

  // 同名分组内再匹配同名环境，不能跨组复用 prod/test 或其他 ID。
  function merge(local, incoming) {
    const result = structuredClone(local);
    const mapping = new Map();
    function match(list, item, prefix) {
      let target = list.find(x => x.id && x.name === item.name);
      if (!target) {
        const id = list.some(x => x.id === item.id) ? prefix + crypto.getRandomValues(new Uint32Array(4)).join('-') : item.id;
        target = { id, name: item.name };
        list.push(target);
      }
      return target;
    }
    for (const g of incoming.sections) {
      const dest = g.id ? match(result.sections, g, 'g') : result.sections.find(x => !x.id);
      dest.envs ||= [];
      const envs = new Map(g.envs.map(e => [e.id, match(dest.envs, e, 'e').id]));
      mapping.set(g.id, { id: dest.id, envs });
    }
    const identity = a => JSON.stringify([a.groupId, a.env || '', a.label || '', a.secret]);
    const seen = new Set(result.rows.map(identity));
    for (const row of incoming.rows) {
      const dest = mapping.get(row.groupId);
      const a = { ...row, groupId: dest.id };
      if (a.env) a.env = dest.envs.get(a.env);
      if (!seen.has(identity(a))) {
        result.rows.push(a);
        seen.add(identity(a));
      }
    }
    return result;
  }

  const keys = ['groups', 'envs', 'v2prefs', 'board', 'defaultGroupsV1', 'envDetectV1'].map(k => 'simple2fa.' + k);
  const read = () => keys.map(k => localStorage.getItem(k));
  function persist(data, before) {
    if (read().some((v, i) => v !== before[i])) throw Error('本地数据已变化，请刷新页面后重试');
    const values = [
      data.sections.filter(g => g.id).map(({ id, name }) => ({ id, name })),
      Object.fromEntries(data.sections.map(g => [g.id, g.envs])), data.prefs, data.rows, 1, 1
    ].map(v => JSON.stringify(v));
    const changed = [];
    try {
      // 先写体积缩小的项，失败时逆序还原。
      const delta = i => values[i].length - (before[i] || '').length;
      for (const i of keys.map((_, i) => i).sort((a, b) => delta(a) - delta(b))) {
        if (values[i] === before[i]) continue;
        localStorage.setItem(keys[i], values[i]);
        changed.push(i);
      }
    } catch (_) {
      for (const i of changed.reverse()) {
        if (before[i] === null) localStorage.removeItem(keys[i]);
        else localStorage.setItem(keys[i], before[i]);
      }
      throw Error('写入失败，请检查浏览器存储空间和权限');
    }
  }

  function selection(box, local, el, status) {
    function choice(parent, title, count) {
      const label = el('label');
      const input = el('input');
      input.type = 'checkbox';
      input.checked = true;
      label.append(input, el('span', '', title), el('small', '', count));
      parent.append(label);
      return input;
    }
    const all = choice(box, '全部数据', local.rows.length);
    const tree = el('div', 'backup-tree');
    box.append(tree);
    const nodes = local.sections.map(g => {
      const rows = local.rows.filter(a => a.groupId === g.id);
      const section = el('div');
      tree.append(section);
      const parent = choice(section, g.name, rows.length);
      const leaves = [...g.envs, { id: '', name: '未标记环境' }].map(e => ({
        id: e.id, input: choice(section, e.name, rows.filter(a => (a.env || '') === e.id).length)
      }));
      parent.onchange = () => { for (const leaf of leaves) leaf.input.checked = parent.checked; };
      return { g, parent, leaves };
    });
    const inputs = nodes.flatMap(n => n.leaves.map(l => l.input));
    all.onchange = () => { for (const input of inputs) input.checked = all.checked; };
    function sync(parent, children) {
      parent.checked = children.every(c => c.checked);
      parent.indeterminate = !parent.checked && children.some(c => c.checked);
    }
    function selected() {
      if (all.checked) return local;
      const chosen = new Map();
      const sections = [];
      for (const { g, leaves } of nodes) {
        const ids = new Set(leaves.filter(l => l.input.checked).map(l => l.id));
        if (!ids.size) continue;
        chosen.set(g.id, ids);
        sections.push({ ...g, envs: g.envs.filter(e => ids.has(e.id)) });
      }
      const rows = local.rows.filter(a => chosen.get(a.groupId)?.has(a.env || ''));
      return { full: false, sections, rows };
    }
    box.onchange = () => {
      for (const n of nodes) sync(n.parent, n.leaves.map(l => l.input));
      sync(all, inputs);
      status.textContent = all.checked ? '完整备份包含所有账号、分组、环境和新版显示设置。' :
        '部分备份 · 已选 ' + selected().rows.length + ' 个账号，仅支持合并恢复。';
    };
    box.onchange();
    return selected;
  }

  function open(action, ctx) {
    const { root, el, toast, b32decode } = ctx;
    const restore = action === 'restore';
    const local = snapshot(ctx);
    let before;
    try { before = read(); } catch (_) { return toast('无法访问本地存储', true); }
    const dlg = el('dialog', 'n-dlg n-backup');
    dlg.setAttribute('aria-labelledby', 'backup-title');
    dlg.innerHTML = `
      <div class="n-dlg-head"><h3 id="backup-title"></h3></div>
      <div class="n-dlg-body">
        <div class="backup-options"></div>
        <p class="n-hint" role="status"></p>
        <div class="backup-fields"></div>
        <div class="n-err" role="alert" hidden></div>
      </div>
      <div class="n-dlg-foot"><button class="n-btn">取消</button><button class="n-btn n-primary"></button></div>`;
    const find = s => dlg.querySelector(s);
    const options = find('.backup-options'), fields = find('.backup-fields');
    const hint = find('[role=status]'), error = find('[role=alert]'), submit = find('.n-primary');
    find('h3').textContent = restore ? '恢复备份' : '导出备份';
    find('button').onclick = () => dlg.close();
    dlg.onclose = () => { dlg.remove(); dlg.replaceChildren(); };
    function field(title, type, placeholder) {
      const label = el('label', 'n-field');
      const input = el('input', 'n-input');
      input.type = type;
      input.placeholder = placeholder || '';
      if (type === 'password') input.autocomplete = restore ? 'current-password' : 'new-password';
      label.append(el('span', 'n-label', title), input);
      fields.append(label);
      return input;
    }
    let file, toggle, repeat, selected, incoming, merged, mode, kind;
    if (restore) {
      hint.textContent = '选择 .2fa 文件，自动识别普通或加密备份。旧书签请使用「批量导入密钥」。';
      file = field('备份文件', 'file');
      file.accept = '.2fa';
    } else {
      selected = selection(options, local, el, hint);
      const label = el('label', 'n-check');
      toggle = el('input');
      toggle.type = 'checkbox';
      toggle.checked = false;
      label.append(toggle, '加密备份');
      fields.append(label);
    }
    const note = el('p', 'n-hint');
    fields.append(note);
    const password = field('备份密码', 'password', restore ? '输入导出时设置的密码' : '至少 12 个字符');
    if (!restore) repeat = field('确认密码', 'password', '再次输入备份密码');
    function setKind(value) {
      kind = value;
      const encrypted = kind === 'encrypted';
      error.hidden = true;
      for (const input of [password, repeat].filter(Boolean)) {
        input.value = '';
        input.disabled = !encrypted;
        input.parentElement.hidden = !encrypted;
      }
      note.hidden = !kind;
      note.textContent = encrypted
        ? (restore ? '已识别加密备份，请输入密码。' : '请单独保存密码，忘记后无法恢复。')
        : (restore ? '已识别普通备份，无需密码。请只恢复可信来源的文件。'
                   : '普通备份含明文密钥，拿到文件的人可以生成验证码。请妥善保管。');
      submit.textContent = restore ? (encrypted ? '解密并预览' : '预览备份') : (encrypted ? '加密并下载' : '下载普通备份');
      submit.disabled = !kind || (encrypted && !crypto.subtle);
      if (encrypted && !crypto.subtle) {
        error.textContent = '请通过 HTTPS 或 localhost 使用加密备份';
        error.hidden = false;
      }
    }
    if (restore) {
      setKind(null);
      file.onchange = async () => {
        setKind(null);
        const chosen = file.files[0];
        if (!chosen) return;
        try {
          const type = await identify(chosen);
          if (chosen === file.files[0]) setKind(type);
        } catch (e) {
          if (chosen !== file.files[0]) return;
          error.textContent = e.message;
          error.hidden = false;
        }
      };
    } else {
      toggle.onchange = () => setKind(toggle.checked ? 'encrypted' : 'plain');
      toggle.onchange();
    }
    function preview() {
      fields.replaceChildren();
      merged = merge(local, incoming);
      const added = merged.rows.length - local.rows.length;
      const count = incoming.sections.filter(g => g.id).length;
      options.append(el('strong', '', (incoming.full ? '完整备份' : '部分备份') + ' · ' + count + ' 个分组 · ' + incoming.rows.length + ' 个账号'));
      const list = el('div', 'backup-tree');
      for (const g of incoming.sections) {
        const rows = incoming.rows.filter(a => a.groupId === g.id);
        list.append(el('div', '', g.name + '（' + rows.length + '）'));
        for (const e of [...g.envs, { id: '', name: '未标记环境' }]) {
          const n = rows.filter(a => (a.env || '') === e.id).length;
          if (n || e.id) list.append(el('small', '', e.name + ' · ' + n));
        }
      }
      options.append(list);
      mode = el('select', 'n-input');
      mode.setAttribute('aria-label', '恢复方式');
      mode.add(new Option('合并恢复（保留本机数据）', 'merge'));
      if (incoming.full) mode.add(new Option('覆盖恢复（替换全部账号和新版设置）', 'replace'));
      // 空白设备也会初始化默认分组，完整替换可还原用户删除过的默认项。
      if (incoming.full && !local.rows.length) mode.value = 'replace';
      fields.append(mode);
      mode.onchange = () => {
        hint.textContent = mode.value === 'replace' ?
          '将替换本机的 ' + local.rows.length + ' 个账号、所有分组、环境和新版设置。建议先备份本机数据。' :
          '按分组名和环境名合并。新增 ' + added + ' 个账号，跳过 ' + (incoming.rows.length - added) + ' 个同环境同名同密钥账号。';
        submit.textContent = mode.value === 'replace' ? '覆盖恢复' : '合并恢复';
      };
      mode.onchange();
    }
    submit.onclick = async () => {
      error.hidden = true;
      submit.disabled = true;
      const control = file || toggle;
      control.disabled = true;
      try {
        if (incoming) {
          const replace = mode.value === 'replace';
          if (replace && !confirm('确认用完整备份替换本机全部账号、分组、环境和新版设置？此操作不可撤销。')) return;
          persist(replace ? incoming : merged, before);
          location.reload();
          return;
        }
        if (kind === 'encrypted' && !password.value) throw Error('请输入备份密码');
        if (restore) {
          const data = kind === 'encrypted' ? await decrypt(file.files[0], password.value) : await readPlain(file.files[0]);
          if (!dlg.open) return;
          incoming = validate(data, b32decode);
          password.value = '';
          preview();
        } else {
          const data = selected();
          if (!data.sections.length) throw Error('请至少选择一个分组或环境');
          const encrypted = kind === 'encrypted';
          if (encrypted && password.value.length < 12) throw Error('备份密码至少需要 12 个字符');
          if (encrypted && password.value !== repeat.value) throw Error('两次输入的密码不一致');
          validate(data, b32decode);
          const blob = encrypted ? await encrypt(data, password.value) : plainBackup(data);
          if (!dlg.open) return;
          if (blob.size > limit) throw Error('文件超过 16 MB，请分组导出');
          const link = el('a');
          link.href = URL.createObjectURL(blob);
          link.download = 'Easy2FA-' + (encrypted ? 'encrypted-' : 'plain-') + (data.full ? 'full-' : 'partial-') + new Date().toISOString().slice(0, 10) + '.2fa';
          link.click();
          setTimeout(() => URL.revokeObjectURL(link.href), 60000);
          dlg.close();
          toast('已请求下载' + (encrypted ? '加密' : '普通') + '备份，请检查下载目录');
        }
      } catch (e) {
        error.textContent = e.message;
        error.hidden = false;
      } finally { control.disabled = false; submit.disabled = false; }
    };
    root.append(dlg);
    dlg.showModal();
    (file || toggle).focus({ preventScroll: true });
  }
  return { open };
})();
