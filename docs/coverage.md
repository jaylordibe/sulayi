<!-- Generated from internal/catalog/catalog.go by `go test ./internal/catalog -update`. Do not edit. -->

# Weakness classes

Every class a Sulayi report accounts for. A report names each class no check in that run
assessed, under `classesNotAssessed`, and names a class a check covers only in part with
what was not looked at. "—" in Checks means Sulayi does not assess the class natively.

| Class | OWASP | WSTG | Checks | Extent |
|---|---|---|---|---|
| CWE-306 missing authentication for a protected operation | API2:2023 Broken Authentication | WSTG-ATHN-04 | `declared-auth-not-enforced` | assessed only for operations a specification, access policy or framework adapter declares as requiring authentication |
| CWE-284 broken access control (object level, BOLA/IDOR) | API1:2023 Broken Object Level Authorization | WSTG-ATHZ-04 | `cross-owner-resource-read`, `cross-owner-resource-write` | only the fixtures, identities and roles a run declares |
| CWE-285 broken function-level authorization | API5:2023 Broken Function Level Authorization | WSTG-ATHZ-02, WSTG-ATHZ-03 | `cross-role-read` | only the fixtures, identities and roles a run declares |
| CWE-639 authorization bypass through user-controlled key | API1:2023 Broken Object Level Authorization | WSTG-ATHZ-04 | `cross-owner-resource-read`, `cross-owner-resource-write` | only the fixtures, identities and roles a run declares |
| CWE-89 SQL injection | A03:2021 Injection | WSTG-INPV-05 | `sql-injection-boolean` | assessed only in query and path parameters of GET operations; request bodies, headers and other methods were not tested |
| CWE-79 cross-site scripting | A03:2021 Injection | WSTG-INPV-01, WSTG-INPV-02, WSTG-CLNT-01 | `reflected-xss` | reflected only, in query and path parameters of GET operations; stored and DOM-based XSS and request bodies were not tested |
| CWE-1336 server-side template injection | A03:2021 Injection | WSTG-INPV-18 | `template-injection` | assessed only in query and path parameters of GET operations; request bodies, headers and other methods were not tested |
| CWE-601 open redirect | A01:2021 Broken Access Control | WSTG-CLNT-04 | `open-redirect` | assessed only in query and path parameters of GET operations; request bodies, headers and other methods were not tested |
| CWE-942 permissive cross-origin resource sharing | API8:2023 Security Misconfiguration | WSTG-CLNT-07 | `cors-credentialed-origin` | assessed only for credentialed reflection of an arbitrary origin on signed-in GET operations |
| CWE-209 error messages disclosing internals | API8:2023 Security Misconfiguration | WSTG-ERRH-01, WSTG-ERRH-02 | `stack-trace-disclosure` | assessed only for stack traces provoked through query and path parameters of GET operations |
| CWE-918 server-side request forgery | API7:2023 Server Side Request Forgery | WSTG-INPV-19 | — | not assessed |
| CWE-22 path traversal | A01:2021 Broken Access Control | WSTG-ATHZ-01 | — | not assessed |
| CWE-352 cross-site request forgery | A01:2021 Broken Access Control | WSTG-SESS-05 | — | not assessed |
| CWE-770 missing rate limiting | API4:2023 Unrestricted Resource Consumption | WSTG-BUSL-05 | — | not assessed |
| CWE-915 mass assignment | API3:2023 Broken Object Property Level Authorization | WSTG-INPV-20 | — | not assessed |
| business logic and workflow abuse | API6:2023 Unrestricted Access to Sensitive Business Flows | WSTG-BUSL-01, WSTG-BUSL-06 | — | not assessed |
| multi-tenant isolation | API1:2023 Broken Object Level Authorization | WSTG-ATHZ-04 | — | not assessed |
| CWE-78 OS command injection | A03:2021 Injection | WSTG-INPV-12 | — | not assessed |
| CWE-943 NoSQL injection | A03:2021 Injection | WSTG-INPV-05 | — | not assessed |
| CWE-611 XML external entities | A05:2021 Security Misconfiguration | WSTG-INPV-07 | — | not assessed |
| CWE-434 unrestricted file upload | A04:2021 Insecure Design | WSTG-BUSL-08, WSTG-BUSL-09 | — | not assessed |
| CWE-613 session not invalidated on sign-out or expiry | API2:2023 Broken Authentication | WSTG-SESS-06, WSTG-SESS-07 | — | not assessed |
| CWE-347 token signature not verified (JWT forgery) | API2:2023 Broken Authentication | WSTG-SESS-10 | — | not assessed |
| CWE-362 race conditions | API6:2023 Unrestricted Access to Sensitive Business Flows | WSTG-BUSL-04 | — | not assessed |
| CWE-693 missing security response headers | API8:2023 Security Misconfiguration | WSTG-CONF-07, WSTG-CONF-12, WSTG-CLNT-09 | — | not assessed |
| CWE-614 session cookie without Secure or HttpOnly | API8:2023 Security Misconfiguration | WSTG-SESS-02 | — | not assessed |
| CWE-327 weak transport security (deprecated TLS, a certificate that does not verify or is expiring) | API8:2023 Security Misconfiguration | WSTG-CRYP-01 | `tls-configuration` | assessed only for the target's own origin, for TLS 1.0 and 1.1 with the cipher suites Go offers, and for the leaf certificate; weak cipher suites within TLS 1.2 are not enumerated |
| CWE-1395 known vulnerable component or misconfiguration (CVE/technology templates) | A06:2021 Vulnerable and Outdated Components | WSTG-INFO-08 | — | not assessed |
