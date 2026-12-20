-- One atomic statement for both servers. ?1 issuer, ?2 direction,
-- ?3 optional test clock (50 ms slots), ?4 bytes requested.
-- Sample time after acquiring the SQLite write lock.
WITH
clock AS MATERIALIZED (
  SELECT coalesce(?3, cast(strftime('%s','now') AS INTEGER)*20
    + cast(substr(strftime('%f','now'),4) AS INTEGER)/50) AS tick
),
active AS MATERIALIZED (
  SELECT issuer, CASE WHEN slot=tick THEN used ELSE 0 END AS spent,
         CASE WHEN waiting=0 THEN used END AS demand
  FROM bandwidth_slots,clock
  WHERE direction=?2 AND slot BETWEEN tick-1 AND tick AND issuer<>?1
  UNION ALL
  SELECT ?1, coalesce((SELECT used FROM bandwidth_slots,clock
    WHERE direction=?2 AND issuer=?1 AND slot=tick),0), NULL
),
rates AS MATERIALIZED (
  SELECT issuer, weight, policy, (CASE ?2 WHEN 'in' THEN incoming ELSE outgoing END)/20 AS cap
  FROM bandwidth
),
node AS (SELECT (SELECT cap FROM rates WHERE issuer='*') AS budget,
                (SELECT policy FROM rates WHERE issuer='*') AS mode),
peers AS MATERIALIZED (
  SELECT issuer, spent, CASE WHEN mode='equal' THEN 1 ELSE coalesce(weight,1) END AS w,
    CASE WHEN demand IS NULL THEN cap ELSE min(demand,coalesce(cap,demand)) END AS ceiling
  FROM active LEFT JOIN rates USING(issuer) CROSS JOIN node
),
-- Under strict priority, reserve capacity for higher weights before
-- sharing the remainder among publishers of the same priority.
target AS (SELECT w AS priority FROM peers WHERE issuer=?1),
available AS (
  SELECT CASE WHEN mode='strict' THEN max(0,budget-coalesce(
    (SELECT sum(coalesce(ceiling,budget)) FROM peers WHERE w>priority),0))
    ELSE budget END AS pool
  FROM node,target
),
contenders AS (
  SELECT peers.* FROM peers,node,target WHERE mode IS NOT 'strict' OR w=priority
),
-- Weighted max-min allocation. Remove the lowest ceiling/weight ratios first
-- and redistribute unused shares among the remaining publishers.
ranked AS (
  SELECT sum(coalesce(ceiling,pool,0)) OVER win AS removed, sum(w) OVER win AS weights
  FROM contenders,available
  WINDOW win AS (ORDER BY ceiling IS NULL, ceiling*1.0/w, issuer
                 ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING)
),
share AS (
  SELECT max((pool-coalesce(removed,0))*1.0 /
    ((SELECT sum(w) FROM contenders)-coalesce(weights,0))) AS unit
  FROM ranked,available
),
allocation AS MATERIALIZED (
  SELECT spent, max(0,min(?4,
    coalesce(ceiling-spent,?4),
    coalesce(budget-(SELECT sum(spent) FROM peers),?4),
    coalesce(min(pool,max(1,cast(unit*w AS INTEGER)))-spent,?4))) AS amount
  FROM peers,node,share,available WHERE issuer=?1
)
INSERT INTO bandwidth_slots(direction,issuer,slot,used,granted,waiting)
SELECT ?2,?1,tick,spent+amount,amount,amount<?4 FROM allocation,clock WHERE true
ON CONFLICT(direction,issuer) DO UPDATE SET
  slot=excluded.slot, used=excluded.used, granted=excluded.granted, waiting=excluded.waiting
RETURNING granted
