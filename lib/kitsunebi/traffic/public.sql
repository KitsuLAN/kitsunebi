SELECT DISTINCT p.issuer FROM objects o JOIN public_namespaces p ON p.ns=o.ns
WHERE o.hash=?1 AND o.refs>0 LIMIT 2
