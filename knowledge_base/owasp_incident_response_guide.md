# Defensive Incident Response & OWASP Security Reference

## 1. Brute-Force & Credential Stuffing Mitigation (OWASP Authentication Cheat Sheet)
- Enforce multi-factor authentication (MFA) across SSH, VPN, and administrative portals.
- Apply progressive rate limiting and temporary account/IP lockouts after repeated failed login attempts.
- Require strong, unique passwords hashed with Argon2id and never log plaintext credentials.
- Alert analysts when a single source IP fails authentication against multiple distinct usernames.

## 2. SQL Injection Defense (OWASP SQL Injection Prevention Cheat Sheet)
- Use parameterized queries or prepared statements for all database access; never concatenate untrusted input.
- Validate and strictly type-check incoming request parameters on the server side.
- Configure Web Application Firewalls (WAF) in detection or human-approved blocking mode for `UNION SELECT`, boolean tautologies, and stacked-query indicators.

## 3. Incident Response Lifecycle (NIST SP 800-61)
1. **Preparation**: Maintain centralized UTC-normalized logging, baseline anomaly models, and RBAC controls.
2. **Detection & Analysis**: Correlate rule-based alerts with Isolation Forest anomaly scores and verify raw log evidence before escalating.
3. **Containment, Eradication & Recovery**: Obtain explicit human analyst/admin approval before isolating hosts, revoking sessions, or updating firewall rules.
4. **Post-Incident Activity**: Document timeline, root cause, and lessons learned in the incident report.
