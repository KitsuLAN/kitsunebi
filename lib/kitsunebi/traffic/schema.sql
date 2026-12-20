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

-- '*' is the node, '' is shared public traffic. Rates are bytes per second.
CREATE TABLE IF NOT EXISTS bandwidth (
  issuer TEXT PRIMARY KEY,
  incoming INTEGER,
  outgoing INTEGER,
  weight INTEGER NOT NULL,
  policy TEXT NOT NULL DEFAULT 'weighted' CHECK(policy IN ('weighted','equal','strict'))
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS bandwidth_slots (
  direction TEXT NOT NULL,
  issuer TEXT NOT NULL,
  slot INTEGER NOT NULL,
  used INTEGER NOT NULL,
  granted INTEGER NOT NULL,
  waiting INTEGER NOT NULL,
  PRIMARY KEY(direction, issuer)
) WITHOUT ROWID;
