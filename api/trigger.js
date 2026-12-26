import { timingSafeEqual } from 'node:crypto';

const OWNER = 'GGLR';
const REPO = 'xmysentry';
const WORKFLOW = 'refresh.yml';
const REF = 'main';

export default async function handler(req, res) {
  if (req.method !== 'POST') {
    res.setHeader('Allow', 'POST');
    return res.status(405).json({ ok: false, error: 'Method not allowed' });
  }
  const token = process.env.GH_TRIGGER_TOKEN;
  const passphrase = process.env.TRIGGER_PASSPHRASE;
  if (!token || !passphrase) {
    return res.status(500).json({ ok: false, error: 'Trigger is not configured on the server.' });
  }
  let body = req.body;
  if (typeof body === 'string') {
    try { body = JSON.parse(body); } catch { body = {}; }
  }
  const supplied = body && typeof body === 'object' && typeof body.passphrase === 'string' ? body.passphrase : '';
  const a = Buffer.from(supplied, 'utf8');
  const b = Buffer.from(passphrase, 'utf8');
  if (a.length !== b.length || !timingSafeEqual(a, b)) {
    return res.status(401).json({ ok: false, error: 'Unauthorized.' });
  }
  try {
    const r = await fetch(`https://api.github.com/repos/${OWNER}/${REPO}/actions/workflows/${WORKFLOW}/dispatches`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${token}`,
        Accept: 'application/vnd.github+json',
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({ ref: REF })
    });
    if (r.status === 204) return res.status(200).json({ ok: true, message: 'Collector workflow started.' });
    if (r.status === 401 || r.status === 403) return res.status(500).json({ ok: false, error: 'GitHub token rejected; check its Actions permission.' });
    if (r.status === 422) return res.status(500).json({ ok: false, error: 'Workflow dispatch rejected; check the workflow/ref.' });
    return res.status(502).json({ ok: false, error: 'GitHub dispatch failed with status ' + r.status });
  } catch {
    return res.status(502).json({ ok: false, error: 'Could not reach GitHub.' });
  }
}