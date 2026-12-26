# Security policy

Postry is an early local prototype. Keep HTTP and SMTP listeners on loopback and use synthetic mail only. Public SMTP interoperability and real deliverability have not been tested.

The independent audit of commit `334964d54c127eae773303a9f1f87dc9466a26f5` reported 8 HIGH findings. Remediation is in progress on `fix/independent-security-audit`; the current candidate is **NOT_READY**. In particular, sender-domain ownership is not enforced yet. Do not use Postry for multi-tenant outbound delivery or sensitive production mail.

The tracked security evidence and finding-by-finding status are under [`docs/remediation/`](docs/remediation/). These records describe executed local checks only and do not claim certification or compliance. CodeQL and Semgrep have CI configuration but no recorded run on the current candidate. Legal approval for a distribution license is also pending; package metadata remains `UNLICENSED` and private.

There is no designated security contact or response-time commitment. Report findings privately to the project owner through an agreed channel rather than publishing exploit details.
