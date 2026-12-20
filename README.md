# `pingam-scanner`

Detection-only triage for `PingAM` `CVE-2026-133146` (`CVSS 4.0 9.5`, `CWE-184` incomplete list of disallowed inputs): in default, unhardened self-hosted platform deployments where self-service registration journeys are exposed in the top-level realm, an unauthenticated attacker can register a username matching a reserved identity and gain temporary, unintended elevated access. `CISA KEV` added `2026-12-17`, federal due date `2026-12-20`, forensic triage required. The `CVE` record names no fixed version and the vendor advisory `SECADV202609` is login-walled, so this scanner grades version and the registration precondition separately, labels the only candidate fixed builds as inferred, and refuses to grade the widely copied `7.5.4` claim as a `PingAM` fix, because `7.5.4` is a `PingIDM` build. Nothing here registers an account, submits a reserved username, or logs in.

## `What it checks`

* `CVE-2026-133146` — improper validation in self-service registration. Scope per `Ping`'s revised description (`2026-12-18 17:50 UTC`): default, unhardened self-hosted platform deployments of `PingAM`, including deployments where `PingIDM` is configured for user management, as well as `ForgeOps` deployments, when self-service registration journeys are exposed in the top-level realm. `Ping` has not said publicly whether standalone `PingAM` without `PingIDM` is in scope, so this tool never grades that case safe. `PingOne` cloud is not the affected product here; this is the self-hosted platform.
* Exploitation is confirmed, not theoretical: `CISA` added it to `KEV` on `2026-12-17`, the day the record published, with a three-day federal deadline of `2026-12-20` and a forensic triage requirement. No public exploit code was reported in the sources checked.

Affected ranges, per the `CVE` record:

| `Train` | `Affected` | `First build outside range` |
| --- | --- | --- |
| `7.0` | `7.0.0-7.0.2` | none confirmed |
| `7.1` | `7.1.0-7.1.4` | none confirmed |
| `7.2` | `7.2.0-7.2.2` | none confirmed |
| `7.3` | `7.3.0-7.3.3` | none confirmed |
| `7.4` | `7.4.0-7.4.2` | none confirmed |
| `7.5` | `7.5.0-7.5.3` | none confirmed |
| `8.0` | `8.0.0-8.0.2` | `8.0.3` (inferred, see traps) |
| `8.1` | `8.1.0-8.1.1` | `8.1.2` (inferred, see traps) |

Mitigation first, patch second: disable self-service registration in the top-level realm (legacy `User Self-Service` and any journey there that creates identities), keep public registration only in a sub-realm, and review top-level-realm registration and authentication logs for reserved-identity collisions. Updating does not remove an account already created.

## `Usage`

```bash
# grade a version plus the precondition that decides exposure
python3 pingam_scanner.py --version 8.1.1 --top-level-registration yes   # VULNERABLE_EXPOSED
python3 pingam_scanner.py --version 7.5.3 --top-level-registration no    # VULNERABLE_NOT_EXPOSED, never PATCHED
python3 pingam_scanner.py --version 7.5.4 --top-level-registration yes   # UNKNOWN, the PingIDM trap
python3 pingam_scanner.py --version 8.1.2 --top-level-registration yes   # FIXED_INFERRED

# read the version out of a local file, surface registration log lines
python3 pingam_scanner.py --local version.txt --top-level-registration unknown
python3 pingam_scanner.py --version 8.1.1 --top-level-registration yes --logs am.log

# a live host: one plain GET, markers only, version stays UNKNOWN
python3 pingam_scanner.py --url https://am.example.com

# a whole fleet at once, machine output, the affected-range table
python3 pingam_scanner.py --inventory-json fleet.example.json
python3 pingam_scanner.py --version 8.1.1 --top-level-registration yes --json
python3 pingam_scanner.py --list
```

`--pingidm` and `--forgeops` record the deployment shape in the output; they never downgrade a verdict, because the standalone-without-`PingIDM` question is publicly unanswered. `--url` does one plain `GET` and reports product markers only. There is no verified remote version or realm signal in the public sources, so remote mode says `UNKNOWN` instead of inventing an endpoint, and it never tests registration by creating an identity. `--logs` surfaces registration-looking lines for a human to review; volume alone proves nothing and no reserved names are guessed.

Exit codes: `0` not exposed / inferred fixed, `1` vulnerable and exposed or precondition unconfirmed, `2` unknown, `3` usage error.

Self-hosted `PingAM` often sits behind a proxy with an internal certificate, so `--url` skips `TLS` verification. It never sends credentials over that channel — it never sends any.

## `Traps`

* The `7.5.4` trap, the reason this scanner exists. Secondary write-ups claim `7.5.4` fixes `PingAM`. `Ping`'s own `PingAM` release notes list `7.5.3` as the latest `7.5` build. Builds `7.5.4` and `7.5.5` are `PingIDM`, from the `2026-12-02` `PingIDM` advisory for `CVE-2026-80325` / `CVE-2026-80326`, whose fixed set (`8.1.2` / `8.0.3` / `7.5.4` plus an `access.json` config change) is exactly what got copied onto `PingAM`. That config-change-after-upgrade claim is the `PingIDM` one, not evidence for `PingAM`, and the reserved-username validation in the `PingIDM 7.5.5` notes is an `IDM`-side change. `7.5.4` grades `UNKNOWN` here, mitigation stays.
* The inferred-fix trap. `8.1.2` and `8.0.3` are the first builds outside the affected ranges, but the `CVE` record names no fixed version and `Ping`'s public release notes do not name this fix. They grade `FIXED_INFERRED`, labelled that way in every output, never plain `FIXED`. One tracker even recommends upgrading to `8.0.2`, which is inside the affected range. Read the ranges, not the headline.
* The no-`7.x`-fix trap. No public fixed build is confirmed for any `7.x` train. A `7.x` host does not get to wait for a patch number; the registration mitigation is the control until `Ping` support says otherwise.
* The precondition trap, in both directions. An affected version with no top-level-realm registration grades `VULNERABLE_NOT_EXPOSED`, never patched, because exposing a registration journey in that realm later re-opens it. And an affected version where nobody has checked the realm posture grades exposed-until-proven-otherwise, because the check is a configuration read, not an account registration test.
* The scope trap. The revised description scopes the flaw to default, unhardened self-hosted platform deployments, including `PingIDM`-managed and `ForgeOps` deployments. It does not say standalone `PingAM` without `PingIDM` is safe. This scanner records `--pingidm` / `--forgeops` and never uses them to clear a host.
* The patch-is-not-enough trap. Exploitation was confirmed the day this disclosed, and `CISA` flagged forensic triage. Closing registration stops new collisions; it does not remove an identity already created or sessions already elevated. Review the logs.
* The unlisted-train trap. Trains outside the record (`6.x`, `8.2+`, `9.x`) grade `UNKNOWN`. Absence from the affected list is not a clean bill.

## `Sources`

* `CVE` record for `CVE-2026-133146` (`Ping Identity` `CNA`, published `2026-12-17`, description revised `2026-12-18 17:50 UTC`: `CVSS 4.0 9.5`, `CWE-184`, affected ranges, no fixed version named, advisory `SECADV202609` login-walled)
* `CISA KEV` — added `2026-12-17`, federal due date `2026-12-20`, forensic triage required; `ENISA EUVD` records exploitation since `2026-12-17`
* `Ping Identity` public release notes — `PingAM 7.5.3` latest on `7.5`, `8.1.2` / `8.0.3` current on `8.x`, no fix named for this `CVE`; `PingIDM 7.5.4` / `7.5.5` notes for the separate `IDM` advisory
* `Patronum`, `Corgea` — affected ranges, inferred `8.1.2` / `8.0.3`, no public `7.x` fix, revised scope wording
* `ThreatAft` — the lone `7.5.4` fixed-build claim, checked against `Ping`'s release notes and not followed, for the reasons in the traps
* `SecurityWeek`, `The Hacker News`, `Cyber Security News` via secondary coverage (`2026-12-18`)

Where sources disagree, this scanner follows the `CVE` record and `Ping`'s own release notes and says so. Live disagreements carried, not resolved by guessing: the score (`9.5` `CVSS 4.0` from the `CNA`, `9.8` `CVSS 3.1` on `NVD`, and lower figures on some trackers — the `9.5` is the headline here); the fixed version (none named in the record, `8.1.2` / `8.0.3` inferred from the ranges, `7.5.4` claimed by one secondary source and rejected as a `PingIDM` build); and the standalone-without-`PingIDM` scope question, which `Ping` has not answered publicly.

## `Related work`

No template for this `CVE` existed in `projectdiscovery/nuclei-templates` as of `2026-12-20` (checked live, code search `0`), and no existing `foxcornlab` repo covered `PingAM`. A safe remote check is hard to write honestly here: the only direct test is registering a reserved identity, which is the exploit. This scanner is the defensive half: version grading against the record's ranges, the registration precondition graded separately, the `7.5.4` and inferred-fix traps named, and log lines surfaced for triage. It sends no exploit traffic.

## `Thanks to`

* `Ping Identity` — for the `CVE` record and the revised scope wording
* `CISA` — for the `KEV` listing and the forensic triage flag
* `Patronum` and `Corgea` — for publishing the ranges and the missing-fix problem instead of just the headline

Educational and defensive use only. This tool detects exposure, it does not exploit anything. If you run self-hosted `PingAM`, take registration out of the top-level realm today, then review who registered there before you did.

> Research by `Vineeth Kumar` (`foxcornlab`). Found a bug or want a feature, open an `issue`.
