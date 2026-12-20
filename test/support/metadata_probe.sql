-- object_chunks
ALTER TABLE object_chunks RENAME TO previous_parts;
CREATE TABLE object_chunks (
  ns INTEGER NOT NULL, object BLOB NOT NULL, idx INTEGER NOT NULL,
  chunk BLOB NOT NULL, start INTEGER NOT NULL, PRIMARY KEY(ns, object, idx)
) WITHOUT ROWID;
INSERT INTO object_chunks(ns,object,idx,chunk,start)
  SELECT ns,object,idx,chunk,start FROM previous_parts ORDER BY ns,object,idx;
DROP TABLE previous_parts;
CREATE INDEX object_chunks_by_start ON object_chunks(ns,object,start);

-- outboards
ALTER TABLE outboards RENAME TO previous_trees;
CREATE TABLE outboards(hash BLOB NOT NULL PRIMARY KEY, size INTEGER NOT NULL) WITHOUT ROWID;
INSERT INTO outboards(hash,size) SELECT hash,size FROM previous_trees ORDER BY hash;
DROP TABLE previous_trees;

-- snapshot_objects
ALTER TABLE snapshot_objects RENAME TO previous_holds;
CREATE TABLE snapshot_objects (
  ns INTEGER NOT NULL, branch TEXT NOT NULL, hash BLOB NOT NULL,
  PRIMARY KEY(hash, ns, branch)
) WITHOUT ROWID;
INSERT INTO snapshot_objects(ns,branch,hash)
  SELECT ns,branch,hash FROM previous_holds ORDER BY hash,ns,branch;
DROP TABLE previous_holds;
