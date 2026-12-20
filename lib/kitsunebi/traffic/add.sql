INSERT INTO traffic(issuer, day, incoming, outgoing)
VALUES (?1, ?2, ?3, ?4), (?1, -1, ?3, ?4)
ON CONFLICT(issuer,day) DO UPDATE SET
  incoming=incoming+excluded.incoming, outgoing=outgoing+excluded.outgoing
