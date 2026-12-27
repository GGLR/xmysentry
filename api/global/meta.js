import { neon } from '@neondatabase/serverless';

const sql = neon(process.env.DATABASE_URL || process.env.POSTGRES_URL || '');

export default async function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Cache-Control', 'public, max-age=60, must-revalidate');
  try {
    const rows = await sql`SELECT * FROM snapshot_meta WHERE key='current' ORDER BY updated_at_ts DESC LIMIT 1`;
    const out = rows.length ? rows[0] : null;
    res.status(200).json(out);
  } catch (err) {
    res.status(500).json({ error: String(err.message || err) });
  }
}
