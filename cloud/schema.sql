CREATE TABLE IF NOT EXISTS reports (
  fp TEXT NOT NULL,
  pw TEXT NOT NULL,
  hits INTEGER NOT NULL DEFAULT 1,
  first_seen INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending',
  PRIMARY KEY (fp, pw)
);
CREATE TABLE IF NOT EXISTS report_sources (
  fp TEXT NOT NULL,
  pw TEXT NOT NULL,
  src TEXT NOT NULL,
  day TEXT NOT NULL,
  PRIMARY KEY (fp, pw, src, day)
);
CREATE INDEX IF NOT EXISTS idx_report_sources_src_day ON report_sources (src, day);
