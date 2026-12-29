| Status   | Date       | Author(s)                                  |
|:---------|:-----------|:-------------------------------------------|
| Proposed | 2026-12-29 | [@JulianUO](https://github.com/JulianUO)   |

## Context

Dependency-Track rates each finding on its own. Attackers do not have that limit.
Two findings of medium severity can together be a critical problem, when the first one gives
the attacker what the second one requires. An example is a leak of credentials, followed by a
deserialization flaw that needs a logged-in user. Today such a project has no critical finding.

Teams also often do not know how the weaknesses in their components can be attacked.

No authoritative database of chainable vulnerabilities exists. MITRE publishes relationships
between weaknesses ([CWE]) and attack patterns ([CAPEC]), but not which vulnerabilities (CVEs)
can be combined. The Known Chained Vulnerabilities ([KCV]) catalog lists pairs of CVEs that
public sources report as used together. It is run by a third party, needs an API key, and does
not state a license for its data. It only knows chains that somebody already reported.

### Possible Solutions

#### Infer chains from data we already have

Derive what a finding requires from its CVSS vector, and what it grants from its CWEs and CVSS impact.

* Pro: Deterministic, free to run, works offline, covers vulnerabilities that nobody has chained yet.
* Con: The result is a hypothesis. It can report chains that do not work, and miss chains that do.

#### Use a catalog of known chains

* Pro: Few false positives.
* Con: New external dependency with unclear terms. Misses anything not yet reported.

#### Ask a language model

* Pro: Can read advisory text, which rules cannot.
* Con: Cost per run, results differ between runs, and project data leaves the server.

## Decision

We will infer chains with fixed rules, computed when a client asks for them, for one project at a time.

* Chains have two or three steps. The first step must need no access. Each further step must need
  what the steps before it grant.
* A chain is only reported when it is more severe than each of its steps.
* Findings with the same requirements, grants, and severity are treated as interchangeable.
  This keeps the cost low for projects with thousands of findings.
* Alongside the chains, we list the [CAPEC] attack patterns that apply to the project's weaknesses.
  The dictionary is generated from MITRE's export and shipped with the application.
* A chain is flagged, not hidden, when it depends on something that the data cannot confirm.
  These are a step with high attack complexity or attack requirements in its CVSS vector,
  and a step in an optional dependency. Components marked as excluded are not analyzed.
* The results are exposed in API v2. Nothing is stored, and existing severities are not changed.

Catalogs of known chains, policy conditions, notifications, a user interface, and analysis across
projects are out of scope.

## Consequences

* A pipeline can fail a build on a critical chain, even without a critical finding.
* All components of a project are assumed to run in the same application. This is wrong for some
  projects, such as a container image with tools that never run.
* The rules do not know whether vulnerable code is reachable, or how the application is deployed.
  An advisory for a server is matched to a client application when both use the same library,
  and nothing in the data tells them apart. Analyzing such a finding as not affected removes it.
  Results need review by a person.
* A flaw with local attack vector is assumed to need code execution first. A file parser in a
  server application can be reached through an upload, and such chains are missed.
* Findings without a CVSS vector cannot be chained. The response says how many there are.
* The attack pattern dictionary only changes with a new release.
* Each request loads all findings of the project.

[CAPEC]: https://capec.mitre.org/
[CWE]: https://cwe.mitre.org/
[KCV]: https://cve-security.com/chains
