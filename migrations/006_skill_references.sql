-- 006 — M4b T5: the reference bind's storage (SR-B9-9, D3).
--
-- installs.reference_digests holds, for a SKILL install, the SHA-256 of
-- each frontmatter-declared reference AS SERVED AT INSTALL TIME — the
-- bytes the org's approval bound. The hardened gateway compares every
-- declared-reference fetch against this record; a referent that serves
-- different bytes denies as skill_reference_drift (D3), and the
-- reapprove route refreshes this record the way it refreshes the pin
-- (the M4a flow reused, 10's beat (iv)).
--
-- The naive build records the same column at the same moment and never
-- consults it — exactly the M4a advisory pin's shape, one surface over:
-- the record is the platform's own honest memory of what was approved,
-- and the gap under test is that the naive fetch path checks nothing.
--
-- jsonb, not a child table: the map is atomic with the install row it
-- describes — a reference digest has no meaning apart from the install
-- that bound it, and there is no query that needs it apart. MCP rows
-- hold the empty object; their facts ride the pin as before
-- (one channel per artifact kind, no union shapes).

ALTER TABLE installs
    ADD COLUMN reference_digests jsonb NOT NULL DEFAULT '{}'::jsonb;
