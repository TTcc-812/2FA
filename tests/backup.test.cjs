// node --test tests/backup.test.cjs (Node 22+)
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const source = fs.readFileSync(path.join(__dirname, '../backup.js'), 'utf8');
const storage = new Map();
const localStorage = {
  getItem: k => storage.get(k) ?? null,
  setItem: (k,v) => storage.set(k,v),
  removeItem: k => storage.delete(k)
};
const api = Function('localStorage', source.replace('return { open };',
  'return { identify, plainBackup, readPlain, encrypt, decrypt, validate, snapshot, merge, persist, read, selection };') +
  '\nreturn Easy2FABackup;')(localStorage);
const data = api.snapshot({
  groups: [{id: 'g1', name: '甲'}, {id: 'g2', name: '乙'}],
  envsOf: g => g ? [{id:'prod', name:'正式'}, {id:'test', name:'测试'}] : [],
  accounts: [
    {groupId:'g2', env:'prod', label:'乙账号', secret:'MZXW6YTB'},
    {groupId:'g1', env:'test', label:'甲账号', secret:'MZXW6YTB', fav:true, used:123},
    {groupId:'', label:'未标记', secret:'MZXW6YTB'}
  ],
  gid: a => a.groupId,
  prefs: {mask:true, sort:'custom', filter:'all', envBy:{'g:g1':'test'}}
});

test('encrypted round trip, randomized output, wrong password and damaged file', async () => {
  const pw = 'unit test password';
  const a = await api.encrypt(data, pw);
  const b = await api.encrypt(data, pw);
  const bytes = new Uint8Array(await a.arrayBuffer());
  assert.notDeepEqual(bytes, new Uint8Array(await b.arrayBuffer()));
  assert(!Buffer.from(bytes).includes('MZXW6YTB'));
  assert.deepEqual(api.validate(await api.decrypt(a,pw), Boolean), data);
  await assert.rejects(api.decrypt(a,'incorrect'));
  bytes[40] ^= 1;
  await assert.rejects(api.decrypt(new Blob([bytes]),pw));
});

test('nested selection handles shared environment IDs and ungrouped accounts', () => {
  function el() { return {children:[], append(...items) { this.children.push(...items); }}; }
  const box = el();
  const select = api.selection(box, data, el, {});
  assert.deepEqual(select(),data);
  const [all,tree] = box.children;
  const input = label => label.children[0];
  input(all).checked = false;
  input(all).onchange();
  input(tree.children[0].children[2]).checked = true;
  box.onchange();
  assert(input(all).indeterminate);
  assert.deepEqual(select().rows,[data.rows[1]]);
  assert.equal(select().sections[0].envs.length,1);
  assert.equal(select().full,false);
  input(tree.children[2].children[1]).checked = true;
  box.onchange();
  assert.deepEqual(select().rows,data.rows.slice(1));
});

test('merge maps names within group, handles ID collisions and repeated restore', () => {
  const other = structuredClone(data);
  other.sections[0].name = '丙';
  other.sections[1].envs[0].name = '预发';
  const merged = api.merge(data,other);
  assert.equal(merged.rows.length,5);
  assert.notEqual(merged.rows[3].env,'prod');
  assert.notEqual(merged.rows[4].groupId,'g1');
  assert.deepEqual(api.merge(merged,other),merged);
  assert.equal(data.rows.length,3);
});

test('invalid references and stale backups cannot overwrite data', () => {
  const bad = structuredClone(data);
  bad.rows[0].env = 'missing';
  assert.throws(() => api.validate(bad, Boolean));
  const before = api.read();
  storage.set('simple2fa.board','[]');
  assert.throws(() => api.persist(data,before));
  assert.equal(storage.get('simple2fa.board'),'[]');
});

test('rollback failed writes and restore exact order, flags and display preferences', () => {
  const before = api.read();
  const save = localStorage.setItem;
  localStorage.setItem = (k,v) => {
    if (k === 'simple2fa.board') throw Error('quota');
    save(k,v);
  };
  assert.throws(() => api.persist(data,before));
  assert.deepEqual(api.read(),before);
  localStorage.setItem = save;
  api.persist(data,before);
  assert.deepEqual(JSON.parse(storage.get('simple2fa.board')),data.rows);
  assert.deepEqual(JSON.parse(storage.get('simple2fa.v2prefs')),data.prefs);
  assert.equal(storage.get('simple2fa.envDetectV1'),'1');
});

test('new devices default to v2 and explicit legacy selection survives reload', () => {
  const html = fs.readFileSync(path.join(__dirname, '../index.html'), 'utf8');
  const boot = html.match(/<script>([\s\S]*?)<\/script>/)[1];
  for (const [saved, expected] of [[null, 'v2'], ['v1', 'v1'], ['v2', 'v2']]) {
    let actual;
    Function('document', 'localStorage', boot)({
      documentElement: {setAttribute: (key, v) => { actual = v; }}
    }, {getItem: () => saved});
    assert.equal(actual,expected);
  }
});

test('plain full and partial files round trip without passwords', async () => {
  for (const backup of [data, { full:false, sections:data.sections.slice(0,1), rows:[data.rows[1]] }]) {
    const file = api.plainBackup(backup);
    assert.equal(await api.identify(file), 'plain');
    assert.deepEqual(api.validate(await api.readPlain(file), Boolean), backup);
  }
});

test('detect encrypted files by content and reject malformed input', async () => {
  const encrypted = await api.encrypt(data, 'test-password');
  assert.equal(await api.identify(encrypted), 'encrypted');
  await assert.rejects(api.readPlain(encrypted));
  await assert.rejects(api.identify(new Blob(['unknown'])));
  await assert.rejects(api.identify(encrypted.slice(0, 32)));
  await assert.rejects(api.readPlain(api.plainBackup(data).slice(0, -1)));
  assert.throws(() => api.validate({ full:true, sections:[], rows:[] }, Boolean));
});
