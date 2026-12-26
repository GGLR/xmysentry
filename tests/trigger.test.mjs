import test from 'node:test';
import assert from 'node:assert/strict';
import handler from '../api/trigger.js';

function mockRes() {
  const res = { statusCode: 0, body: undefined, headers: {} };
  res.setHeader = (k, v) => { res.headers[k] = v; };
  res.status = (c) => { res.statusCode = c; return res; };
  res.json = (o) => { res.body = o; return res; };
  return res;
}
function mockFetch(status, capture) {
  const original = globalThis.fetch;
  globalThis.fetch = async (url, opts) => { if (capture) capture({ url, opts }); return { status }; };
  return () => { globalThis.fetch = original; };
}
function setEnv(token, pass) {
  const saved = { token: process.env.GH_TRIGGER_TOKEN, pass: process.env.TRIGGER_PASSPHRASE };
  process.env.GH_TRIGGER_TOKEN = token;
  process.env.TRIGGER_PASSPHRASE = pass;
  return () => {
    if (saved.token === undefined) delete process.env.GH_TRIGGER_TOKEN; else process.env.GH_TRIGGER_TOKEN = saved.token;
    if (saved.pass === undefined) delete process.env.TRIGGER_PASSPHRASE; else process.env.TRIGGER_PASSPHRASE = saved.pass;
  };
}

test('trigger handler', async (t) => {
  const restoreEnv = setEnv('tok', 'secret');
  t.after(restoreEnv);

  await t.test('wrong passphrase is rejected without calling GitHub', async () => {
    let called = false;
    const restore = mockFetch(204, () => { called = true; });
    try {
      const res = mockRes();
      await handler({ method: 'POST', body: { passphrase: 'wrong' } }, res);
      assert.equal(res.statusCode, 401);
      assert.equal(called, false);
    } finally { restore(); }
  });

  await t.test('correct passphrase dispatches refresh.yml on main', async () => {
    let captured = null;
    const restore = mockFetch(204, (arg) => { captured = arg; });
    try {
      const res = mockRes();
      await handler({ method: 'POST', body: { passphrase: 'secret' } }, res);
      assert.equal(res.statusCode, 200);
      assert.equal(res.body.ok, true);
      assert.equal(captured.url, 'https://api.github.com/repos/GGLR/xmysentry/actions/workflows/refresh.yml/dispatches');
      assert.deepEqual(JSON.parse(captured.opts.body), { ref: 'main' });
    } finally { restore(); }
  });

  await t.test('GET is rejected', async () => {
    const restore = mockFetch(204);
    try {
      const res = mockRes();
      await handler({ method: 'GET', body: null }, res);
      assert.equal(res.statusCode, 405);
    } finally { restore(); }
  });

  await t.test('missing token returns 500', async () => {
    const restore = mockFetch(204);
    const saved = process.env.GH_TRIGGER_TOKEN;
    delete process.env.GH_TRIGGER_TOKEN;
    try {
      const res = mockRes();
      await handler({ method: 'POST', body: { passphrase: 'secret' } }, res);
      assert.equal(res.statusCode, 500);
    } finally {
      restore();
      process.env.GH_TRIGGER_TOKEN = saved;
    }
  });
});