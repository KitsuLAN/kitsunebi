PRAGMA busy_timeout=2000;
PRAGMA journal_mode=WAL;
PRAGMA synchronous=NORMAL;
CREATE TABLE IF NOT EXISTS traffic (
  issuer TEXT NOT NULL,
  day INTEGER NOT NULL,
  incoming INTEGER NOT NULL CHECK(incoming >= 0),
  outgoing INTEGER NOT NULL CHECK(outgoing >= 0),
  PRIMARY KEY (issuer, day)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS traffic_by_day ON traffic(day) WHERE day>=0;
