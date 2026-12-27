# `gnark` Security Policy

## Overview

This document explains the gnark team's process for handling issues reported and what to expect in return.

## Reporting a Security Bug

All security bugs in `gnark` should be reported by email to gnark-security-report@consensys.com. For **critical** vulnerabilities, you may also open a private report via [GitHub Private Vulnerability Reporting](https://github.com/Consensys-Incorporated/gnark/security/advisories/new) in addition to emailing us.

Before submitting a report, please review our security documentation:

* [Threat Model](docs/security/threat_model.md) — scope, trust boundaries, severity rubric, and known tradeoffs
* [Report Guidelines](docs/security/report_guidelines.md) — recommended report structure and reproducer expectations
* [Patch Guidelines](docs/security/patch_guidelines.md) — guidance for preparing candidate fixes

Your report will be acknowledged within 7 days, and you'll be kept up to date with the progress until resolution. Your issue will be fixed or made public within 90 days. Please keep it private during this time, unless we agree on an earlier date with you.

If you have not received a reply within 7 days, please follow up with the gnark team again at gnark-security-report@consensys.com.

Note that we do not currently run any bug bounty program.

## Tracks

Depending on the nature of your issue, it will be categorized as an issue in the **PUBLIC**, **PRIVATE**, or **URGENT** track.

The track depends on how exploitable the issue is in practice: who can trigger it, under which conditions, and what they gain. Severity, following the rubric in our [Threat Model](docs/security/threat_model.md), sets the priority of the fix. The two often go together, but a severe issue that needs an unusual setup can be handled in public, and a less severe one that is easy to exploit can be handled in private. These are guidelines, and the maintainers may deviate from them when it makes sense.

### PUBLIC

Issues in the **PUBLIC** track are hard to exploit in practice, affect niche configurations, have limited impact, or are already widely known. This usually includes crashes and excessive memory use on malformed serialized input.

**PUBLIC** track issues are merged directly into `master` as-is. Merging a PUBLIC fix does not imply an immediate release; the fix is included in the next regular release.

### PRIVATE

Issues in the **PRIVATE** track are violations of committed security properties that can realistically be exploited.

**PRIVATE** track issues are fixed in private, merged into `master`, and usually followed by a new release. We do not issue pre-announcements.

### URGENT

**URGENT** track issues are a threat to the gnark ecosystem's integrity, or are being actively exploited in the wild leading to severe damage.

**URGENT** track issues are fixed in private, merged into `master`, and immediately followed by a release and a published [GitHub Security Advisory (GHSA)][advisories] on this repository, with no pre-announcement.

## Security Advisories

The release notes describe security fixes and what users need to do. Outside the **URGENT** track we do not publish a [GHSA][advisories] by default. We may publish one to document an issue, or when a reporter has opened one that is valid, in scope and not a duplicate. The reporter is then credited.

We usually do not publish advisories for issues that are:

* out of scope in our [Threat Model](docs/security/threat_model.md), or crashes and excessive memory use on malformed serialized input
* duplicates of an earlier report (we may credit a later reporter who adds something new)
* already fixed in a release when we receive the report

## Flagging Existing Issues as Security-related

If you believe that an existing issue is security-related, send an email to gnark-security-report@consensys.com with the issue link and a short description of why it should be handled under this policy.

## Disclosure Process

* Once a security report is received, it is assigned a primary handler to coordinate triage, fixes, and disclosure.
* The issue is confirmed and affected components (including sibling code paths) are identified.
* Fixes are merged into `master`. For **PRIVATE** and **URGENT** issues, we typically cut a new release after merging. See [Security Advisories](#security-advisories) for when we publish a GHSA. We do not guarantee backports to older releases.

This process can take time, especially when coordinating across downstream projects or upstream dependencies. Every effort is made to handle reports promptly and consistently.

## Receiving Security Updates & Downstream Responsibility

[GitHub Releases][releases] are the authoritative source for security fixes in `gnark`. Some fixes also have a repository-level [GitHub Security Advisory (GHSA)][advisories], but not all of them.

* **Downstream dependents and users are solely responsible for tracking releases and repository GHSAs** (for example, by watching this repository on GitHub with **Custom → Releases & Security alerts** enabled, or subscribing to its Atom/RSS feeds) and updating their dependencies promptly.
* **Do not rely solely on Dependabot alerts:** Dependabot depends on GitHub reviewing and publishing advisories into the global GitHub Advisory Database, which can lag significantly behind repository-level GHSAs or not happen at all.
* **No pre-announcements or individual notifications:** We do not publish advance pre-announcements and cannot guarantee direct outreach to downstream projects. Any direct notification is strictly best-effort.

[advisories]: https://github.com/Consensys-Incorporated/gnark/security/advisories
[releases]: https://github.com/Consensys-Incorporated/gnark/releases
