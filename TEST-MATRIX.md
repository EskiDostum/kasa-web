# Requirements Traceability Matrix

| Req ID | Requirement | ISO/IEC 25010 quality | ISTQB level | Test |
|---|---|---|---|---|
| AUTH-01 | Password hashes use valid salted PBKDF2 parameters | security/authenticity | component | `new password verifiers are salted PBKDF2 hashes` |
| AUTH-02 | Incorrect passwords fail consistently | security/authenticity | integration | `wrong login credentials do not disclose account existence` |
| AUTH-03 | Setup/recovery codes require at least 32 bytes and timing-safe comparison | security/authenticity | component | `setup code comparison requires a minimum length` |
| DEV-01 | Device challenge is bound to username, device, purpose, and public key | security/authenticity | component | `ECDSA challenge accepts only...` |
| DEV-02 | Device challenge cannot be reused | security/authenticity | component | `device challenge is single-use` |
| VAULT-01 | Vault salt/payload and envelope fields are validated | security/integrity | component | `writeVault rejects malformed...` |
| VAULT-02 | Concurrent writes do not overwrite revisions | security/integrity | component | `concurrent vault changes prevent...` |
| VAULT-03 | Password rotation updates vault and verifier consistently | security/integrity/authenticity | component | `vault and password verifier update...` |
| VAULT-04 | Conflict resolution publishes local copy | security/integrity | static+component | `local conflict resolution requires...` |
| VAULT-05 | Historical snapshots remain tied to compatible passwords | confidentiality/integrity | component | `vault history cannot be restored...` |
| VAULT-06 | History restore rejects incompatible password encryption | confidentiality/integrity | static+component | `history restore and snapshot routes...` |
| WEB-01 | Mutating routes enforce exact Origin | security/authorization | integration | `mutating requests require exact Origin` |
| WEB-02 | Static/API responses include restrictive security headers | security/confidentiality | integration | `health endpoint`, `static shell` |
| WEB-03 | Sensitive API responses are never cached | confidentiality | integration | `health endpoint`, `unknown API routes` |
| DATA-01 | New schema contains history, session, failure, and recovery tables | reliability/data | quality | `fresh schema includes...` |
| DATA-02 | Existing vault schema can be migrated safely | maintainability/compatibility | quality | `existing vault schema migration...` |
| OPS-01 | Production rejects HTTP origin and placeholder secrets | security/deployability | component | `production runtime rejects...` |
| OPS-02 | Oversized/malformed JSON is rejected safely | reliability/security | integration | `oversized challenge JSON`, `malformed JSON` |

## Evidence

Test evidence is command output from `npm test`, including test names, pass/fail counts, and exit status. Failures must be reproduced without production credentials.
