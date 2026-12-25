# gate-tests snapshot

Test files for the serverless v13 prototype candidate in the
parent directory (`../v13.py`); `v13.py` in this directory is a
byte-identical copy of that candidate so the tests import the
exact code under test. Run one file with
`python3 -m unittest -v <module>` from this directory.

This README is the fixture `test_v133.V133Test.
test_address_policy_note` reads beside the test file; it was
missing from this snapshot (restored 2026-12-25). The policy
below is the one `_valid_addr` in `v13.py` implements and
documents; the full prototype README lives two directories up
(`../../README.md`).

- Address policy: `_valid_addr` rejects unspecified/multicast/
  link-local (incl. cloud metadata)/reserved/broadcast, and phone
  beacons/receipts must use ports >=1024. Loopback and private/LAN
  addresses are deliberately allowed for this localhost/LAN
  simulation -- that is NOT a production SSRF policy. Production
  must additionally reject loopback/private (incl. CGNAT shared
  space) destinations unless explicitly paired locally, and
  allowlist meeting-point addresses.
