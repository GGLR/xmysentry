-- MYSENTRY Neon DB Schema
-- Run: psql $NEON_DATABASE_URL -f db/schema.sql

CREATE TABLE IF NOT EXISTS news_records (
  id TEXT PRIMARY KEY,
  source_id TEXT,
  source TEXT,
  org TEXT,
  headline TEXT,
  summary TEXT,
  url TEXT,
  canonical_url TEXT,
  published_date TEXT,
  first_seen TEXT,
  collected_at TEXT,
  country TEXT,
  region TEXT,
  asia_asean BOOLEAN DEFAULT FALSE,
  malaysia BOOLEAN DEFAULT FALSE,
  primary_category TEXT,
  secondary_tags TEXT[],
  aml_cft_relevance BOOLEAN DEFAULT FALSE,
  cyber_relevance BOOLEAN DEFAULT FALSE,
  review_priority TEXT,
  classification_reason TEXT,
  guid TEXT,
  image_url TEXT,
  content_type TEXT,
  source_type TEXT,
  collection_method TEXT,
  tier TEXT,
  provenance TEXT,
  topics TEXT[],
  cves TEXT[],
  priority_reason TEXT,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  updated_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS sanctions_records (
  id TEXT PRIMARY KEY,
  ref_number TEXT,
  name TEXT,
  entity_type TEXT,
  country TEXT,
  region TEXT,
  address TEXT,
  function TEXT,
  document TEXT,
  summary TEXT,
  source TEXT,
  org TEXT,
  source_type TEXT,
  collection_method TEXT,
  url TEXT,
  canonical_url TEXT,
  first_seen TEXT,
  collected_at TEXT,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  updated_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS ofac_records (
  id TEXT PRIMARY KEY,
  ref_number TEXT,
  name TEXT,
  entity_type TEXT,
  program TEXT,
  title TEXT,
  vessel_flag TEXT,
  remarks TEXT,
  source TEXT,
  org TEXT,
  source_type TEXT,
  collection_method TEXT,
  url TEXT,
  canonical_url TEXT,
  first_seen TEXT,
  collected_at TEXT,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  updated_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS monitor_rows (
  source_id TEXT PRIMARY KEY,
  source TEXT,
  org TEXT,
  url TEXT,
  method TEXT,
  priority TEXT,
  status TEXT,
  last_attempted TEXT,
  last_success TEXT,
  total_collected INTEGER DEFAULT 0,
  new_records INTEGER DEFAULT 0,
  duplicates_excluded INTEGER DEFAULT 0,
  latest_error TEXT,
  next_refresh TEXT,
  note TEXT,
  manual_reason TEXT,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  updated_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS fatf_jurisdictions (
  id TEXT PRIMARY KEY,
  jurisdiction TEXT,
  status TEXT,
  statement_date TEXT,
  effective_date TEXT,
  statement_url TEXT,
  source TEXT,
  org TEXT,
  source_type TEXT,
  collection_method TEXT,
  first_seen TEXT,
  collected_at TEXT,
  notes TEXT,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  updated_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS fatf_history (
  id TEXT PRIMARY KEY,
  jurisdiction TEXT,
  status TEXT,
  statement_date TEXT,
  effective_date TEXT,
  statement_url TEXT,
  source TEXT,
  org TEXT,
  source_type TEXT,
  collection_method TEXT,
  first_seen TEXT,
  collected_at TEXT,
  notes TEXT,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  updated_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS snapshot_meta (
  key TEXT PRIMARY KEY DEFAULT 'current',
  updated_at TEXT,
  next_refresh TEXT,
  latest_success TEXT,
  collector TEXT,
  notes TEXT,
  counts JSONB,
  updated_at_ts TIMESTAMPTZ DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_news_published_date ON news_records(published_date);
CREATE INDEX IF NOT EXISTS idx_news_source ON news_records(source);
CREATE INDEX IF NOT EXISTS idx_news_org ON news_records(org);
CREATE INDEX IF NOT EXISTS idx_news_primary_category ON news_records(primary_category);
CREATE INDEX IF NOT EXISTS idx_news_country ON news_records(country);
CREATE INDEX IF NOT EXISTS idx_sanctions_country ON sanctions_records(country);
CREATE INDEX IF NOT EXISTS idx_ofac_name ON ofac_records(name);
CREATE INDEX IF NOT EXISTS idx_monitor_status ON monitor_rows(status);
