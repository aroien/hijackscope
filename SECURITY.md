# Security Policy

hijackscope is a security tool, so a vulnerability in it can hurt the people who use it. Thank you for reporting
problems responsibly.

## Supported versions

hijackscope is in early development. Only the latest commit on `main` receives security fixes until v0.1.0 is
released; after that, the latest minor release will be supported.

## Reporting a vulnerability

**Do not open a public issue, pull request or discussion for a security problem.**

Report it privately with GitHub's form:
**[Report a vulnerability](https://github.com/aroien/hijackscope/security/advisories/new)**
(or open the repository's **Security** tab and choose **Report a vulnerability**).

Please include:

- what the problem is and what an attacker could do with it
- steps to reproduce, ideally against the bundled mock targets
- the affected version or commit
- any suggested fix

Never include real credentials, personal data or another organization's data in a report. Use synthetic values.

## What to expect

hijackscope is maintained by one person, so timelines are goals rather than guarantees:

- acknowledgement within 7 days
- an initial assessment within 14 days
- a fix or mitigation plan agreed with you before anything is disclosed

You will be credited in the advisory unless you ask not to be.

## Scope

In scope: the hijackscope code in this repository, its CLI, the bundled example agents, CI workflows and release
artifacts. Examples: hijackscope sending requests to hosts it should not, executing a tool or command during a scan,
leaking secrets into reports or logs, or unsafe handling of target responses.

Out of scope: weaknesses in third-party agents or models that hijackscope finds. Report those to their owners.
The example agent in `examples/vulnerable-agent/` is **deliberately vulnerable**; its intended weaknesses are not
bugs, but a way to escape it and affect the host machine is.

## Testing rules

Only test hijackscope on systems you own or are authorized to test. Do not run probes against third-party services
without permission.
