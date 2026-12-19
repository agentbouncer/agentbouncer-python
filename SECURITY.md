# Security Policy

If you discover a potential security vulnerability in AgentBouncer or its official SDKs, please report it privately. **Do not publish secrets or exploitation details in public GitHub issues or pull requests.**

- **Security Contact:** [security@agentbouncer.io](mailto:security@agentbouncer.io)
- **Report Languages:** English and Russian
- **Full Web Policy:** [https://agentbouncer.io/en/security](https://agentbouncer.io/en/security)

## Supported Versions

Security fixes are released as patch updates on the latest minor release line:

| Package | Version | Supported |
| --- | --- | --- |
| `@agentbouncer/sdk` (npm) | `1.1.x` | Yes |
| `@agentbouncer/sdk` (npm) | `< 1.1.0` | No (please upgrade to `>= 1.1.1`) |
| `agentbouncer-sdk` (PyPI) | `1.1.x` | Yes |
| `agentbouncer-sdk` / `agentbouncer-signer` (PyPI) | `< 1.1.0` | No (please upgrade to `agentbouncer-sdk >= 1.1.1`) |

---

## 1. Reports We Accept

We accept reports of potential vulnerabilities in `agentbouncer.io`, the `app.agentbouncer.io` dashboard, AgentBouncer APIs, and the official `@agentbouncer/sdk` (npm) and `agentbouncer-sdk` / `agentbouncer-signer` (PyPI) packages.

Particularly useful reports concern project isolation failures, authentication or authorization bypasses, signature or passport verification flaws, replay protection bypasses, exposed secrets, and unauthorized changes to policies or balances.

Customer systems and third-party providers are outside the scope of this policy. A third-party service using AgentBouncer does not grant permission to test that service.

## 2. What to Include

Email **security@agentbouncer.io** with the subject `[Security] Short issue description`. Include enough information for safe reproduction:

- The affected URL, API endpoint, or package name and version.
- A brief description, prerequisites, and potential impact.
- Minimal reproduction steps or a small code example.
- Expected and actual behavior.
- Redacted logs, HTTP examples, or screenshots where useful.
- A reply contact and your attribution preferences for any potential publication.

## 3. Research Safety

This policy explains how to submit reports. It does not authorize scanning, exploitation, or other testing of production infrastructure. Active testing requires prior written agreement through **security@agentbouncer.io**.

For SDK issues, prefer a local environment, your own keys, and synthetic data. Account usage must remain within the permissions granted to you.

- Do not perform DoS/DDoS, load attacks, password guessing, phishing, or social engineering.
- Do not access other users’ accounts or projects, or modify or delete their data.
- Do not use real payment transactions to test bypasses without separate agreement.
- If you accidentally encounter another party’s data or secrets, stop testing and report it. Do not continue accessing, copy, or share that information.
- Do not send passwords, private keys, active tokens, full session cookies, or personal data. Replace them with placeholders.

## 4. Review and Coordinated Disclosure

We review submitted reports and may request additional information. Priority depends on confirmed impact and user risk. This policy does not establish fixed response or remediation deadlines.

Please coordinate disclosure and allow reasonable time for investigation and remediation before publishing technical details that enable exploitation. Publication timing and scope are discussed by email.

If you receive no acknowledgment, you may follow up at **security@agentbouncer.io** and then **hello@agentbouncer.io**, referencing the original report date without resending sensitive material.

## 5. Rewards and Other Inquiries

This policy is not a bug bounty program and does not promise financial compensation. Any payment or public acknowledgment requires separate agreement; researcher attribution requires their consent.

For general support, non-security bugs, billing, or personal data requests, contact **hello@agentbouncer.io**.