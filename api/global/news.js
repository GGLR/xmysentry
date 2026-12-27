import { neon } from '@neondatabase/serverless';

const sql = neon(process.env.DATABASE_URL || process.env.POSTGRES_URL || '');

export default async function handler(req, res) {
  res.setHeader('Access-Control-Allow-Origin', '*');
  res.setHeader('Cache-Control', 'public, max-age=60, must-revalidate');
  try {
    const rows = await sql`SELECT * FROM news_records ORDER BY published_date DESC NULLS LAST`;
    res.status(200).json(rows);
  } catch (err) {
    res.status(500).json({ error: String(err.message || err) });
  }
}
