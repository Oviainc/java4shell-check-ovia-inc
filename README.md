# Java4Shell Check, an OVIA original

Check whether a Java runtime is exposed to CVE-2026-114938 (Java4Shell), the OpenJDK HotSpot Base64 heap overflow that only fires where AVX-512 and BMI2 meet.

Sample output, manual mode on an affected runtime (trimmed):

```text
CVE: CVE-2026-114938 (Java4Shell)
Java version checked: 17.0.21.0.3
Version class: affected
Architecture: x86_64
VERDICT: EXPOSED
Reason: Affected Java version on x86-64 with all four required processor features present: avx512f, avx512bw, avx512vbmi, bmi2.
```

Run it: `python3 java4shell_check.py --input "version=17.0.21.0.3; arch=x86_64; flags=avx512f,avx512bw,avx512vbmi,bmi2"`

## OVIA Inc Studio Lab

OVIA is a studio and a lab that designs, builds and runs technology for anyone, in any domain: systems that answer, learn, create, immerse, secure and last, all of it managed end to end.

This repository carries the Java4Shell exposure checker, built by OVIA from the CVE watch: a local, offline checker for CVE-2026-114938 that answers one question for a machine or an inventory line, whether the vulnerable OpenJDK Base64 path can be reached there. The checker runs on the operator's own estate, makes no network calls, and nothing supplied to it leaves the machine.

This checker is the free front door. Licensed estate coverage, with updated builds and triage across a full estate, is the paid layer behind it.

## Story

CVE-2026-114938 was disclosed on November 17, 2026: a heap overflow in the OpenJDK HotSpot Base64 decoder, present only where an x86-64 processor exposes AVX-512F, AVX-512BW, AVX-512VBMI and BMI2 together, so the application code around the decoder can be entirely correct while the runtime underneath stays exposed. The nightly CVE watch verified and ranked the disclosure, and the checker was built on November 19, 2026 as the first tool of the OVIA checker fleet: exposure answered from facts the operator supplies, with both published scores kept on the record where scoring sources disagree.

# Java4Shell Exposure Checker — CVE-2026-114938

A local, offline checker for CVE-2026-114938, nicknamed Java4Shell.
The checker answers one question for a machine or for a server inventory
line: can the vulnerable Base64 path be reached there?

No network access happens during a check. No data leaves the machine.
The script uses only the Python 3 standard library and runs on Linux
and, in manual mode, on Windows.

## The vulnerability in brief

CVE-2026-114938, disclosed November 17, 2026, is a heap overflow in the
OpenJDK HotSpot Base64 decoder. The flawed code is an optimized decoder
routine emitted only for x86-64 processors that expose four features
together: AVX-512F, AVX-512BW, AVX-512VBMI and BMI2. A short, badly
formed Base64 value can corrupt memory in a running Java service, and
the application code around the decoder can be entirely correct while
the runtime underneath stays exposed.

Scoring sources disagree, and both scores stay on the record: Calif,
the research firm behind the disclosure, rates the CVE at CVSS 4.0
**9.2**; Oracle rates the CVE at CVSS 3.1 **8.1**.

Demonstrated pre-authentication remote code execution, against default
installs, covers Keycloak, Jira, Confluence, JFrog Artifactory, Jenkins
and PingFederate.

Status as of November 18, 2026: no exploitation in the wild on record,
and no listing in the CISA Known Exploited Vulnerabilities catalog.
Reports from the checker never claim otherwise.

## Usage

Local check — every Java runtime the checker can find, plus local
processor flags on Linux:

```bash
python3 java4shell_check.py
```

Manual check — one supplied inventory line, for a remote server or a
spreadsheet row:

```bash
python3 java4shell_check.py --input "version=17.0.21.0.3; arch=x86_64; flags=avx512f,avx512bw,avx512vbmi,bmi2"
```

Manual check — separate options:

```bash
python3 java4shell_check.py --input 17.0.10 --arch x86_64 --cpu-flags "avx512f avx512bw avx512vbmi bmi2"
```

Machine-readable output, plus an extra Java path in local mode:

```bash
python3 java4shell_check.py --json
python3 java4shell_check.py --java-path /opt/jdk/bin/java
```

Exit code: `1` when any checked runtime returns EXPOSED, otherwise `0`.

Local mode details:

- Java detection uses the `java` found on PATH and any runtime under
  `JAVA_HOME`, parses `java -version` output, and checks each distinct
  runtime found.
- Processor flags come from `/proc/cpuinfo` on Linux. Windows and macOS
  expose no standard-library route to the four AVX flags, so local mode
  on those systems returns UNKNOWN-NEEDS-MANUAL-CHECK for an affected
  version until flags arrive through `--cpu-flags` or `--input`.
- Manual mode never touches the local machine: version, architecture
  and flags all come from the supplied line.

## Logic

Affected versions encoded in the checker:

- OpenJDK 17.0.6 and later in the 17 line, up to the patched build
- Oracle Java SE builds 8u511b33-perf, 17.0.21.0.3, 21.0.13.0.3,
  25.0.5.0.3, 27.0.1.0.3, plus the matching pre-patch builds in the
  21, 25 and 27 lines

Patched builds encoded in the checker:

- Oracle builds ending in .1 for the November 2026 patch line:
  17.0.21.1, 21.0.13.1, 25.0.5.1, 27.0.1.1
- Oracle Java 8 build 8u513

Vulnerable processors: x86-64 with AVX-512F + AVX-512BW + AVX-512VBMI +
BMI2 — Intel Xeon from Ice Lake, Sapphire Rapids, Emerald Rapids and
Granite Rapids, and AMD EPYC / Ryzen from Zen 4 onward. ARM64 and
x86-64 processors without AVX-512VBMI are not affected through this
path.

| Java version class | Processor state | Verdict |
|---|---|---|
| Patched build (.1 line, or 8u513) | Any | PATCHED |
| Affected version | x86-64, all four required features present | EXPOSED |
| Affected version | x86-64, any required feature missing | NOT EXPOSED VIA THIS PATH |
| Affected version | ARM64 | NOT EXPOSED VIA THIS PATH |
| Version outside the affected builds | Any | NOT EXPOSED VIA THIS PATH |
| Affected version | Flags or architecture never measured | UNKNOWN-NEEDS-MANUAL-CHECK |
| Version outside the encoded facts, or unparsable | Any | UNKNOWN-NEEDS-MANUAL-CHECK |

Builds past the patched build in an encoded line also return
UNKNOWN-NEEDS-MANUAL-CHECK: a distributor fix is likely there, and
proof belongs to the distributor advisory rather than to a guess.

Remediation attached to each verdict:

- **EXPOSED** — upgrade to a patched build (Oracle 17.0.21.1,
  21.0.13.1, 25.0.5.1, 27.0.1.1 or 8u513, or the fixed build from the
  distributor in use), restart every affected service, and re-run the
  checker. When patching must wait, add `-XX:-UseBASE64Intrinsics` to
  the JVM options of every affected service and restart each service
  as an interim measure only.
- **PATCHED** — no action required for CVE-2026-114938; keep the
  distributor advisory on file and stay on the normal patch cycle.
- **NOT EXPOSED VIA THIS PATH** — no urgent action for the AVX-512
  VBMI path; apply the vendor Java patch on the normal cycle anyway,
  because the verdict covers only the CVE-2026-114938 processor path.
- **UNKNOWN-NEEDS-MANUAL-CHECK** — confirm the exact Java build
  against the Oracle November 2026 Critical Patch Update or the
  distributor advisory, confirm processor flags from `/proc/cpuinfo`
  or the inventory record, then re-run with `--input`. When exposure
  cannot be ruled out and patching must wait, apply
  `-XX:-UseBASE64Intrinsics` as an interim measure.

## Tests

Offline unit tests live in `test_java4shell_check.py` and cover, among
other cases: a vulnerable version on a VBMI processor returns EXPOSED;
a patched .1 build returns PATCHED; a vulnerable version without
VBMI returns NOT EXPOSED VIA THIS PATH; ARM64 returns NOT EXPOSED VIA
THIS PATH; an unknown version returns UNKNOWN-NEEDS-MANUAL-CHECK.

```bash
python3 -m unittest test_java4shell_check -v
```

## Sources

- NVD entry for CVE-2026-114938:
  https://nvd.nist.gov/vuln/detail/CVE-2026-114938
- Oracle November 2026 Critical Patch Update (Java SE fix builds and
  the Oracle CVSS 3.1 score of 8.1)
- Calif disclosure of Java4Shell, November 17, 2026, as covered by
  Security Boulevard (Calif CVSS 4.0 score of 9.2, affected processor
  generations, demonstrated products, and the interim workaround flag)

Got questions?

## The checker fleet

Twelve single-purpose checkers, each one free to run and read, each one the front door of a managed OVIA review:

- [agent-skill-vet](https://github.com/Oviainc/agent-skill-vet-ovia-inc): vet an agent skill before install, without running it.
- [java4shell-check](https://github.com/Oviainc/java4shell-check-ovia-inc): find Log4Shell exposure in Java estates.
- [sam-mcp-check](https://github.com/Oviainc/sam-mcp-check-ovia-inc): check an MCP server configuration before it is trusted.
- [fuxa-check](https://github.com/Oviainc/fuxa-check-ovia-inc): check a FUXA SCADA deployment for exposed surfaces.
- [gt13-checkpoint-check](https://github.com/Oviainc/gt13-checkpoint-check-ovia-inc): check Check Point gateway posture.
- [nfs2root-check](https://github.com/Oviainc/nfs2root-check-ovia-inc): find NFS exports that hand out root.
- [checkout-skimmer-scan](https://github.com/Oviainc/checkout-skimmer-scan-ovia-inc): scan a checkout page for skimmer injections.
- [cicd-posture-check](https://github.com/Oviainc/cicd-posture-check-ovia-inc): check CI/CD pipeline posture.
- [pqc-inventory-check](https://github.com/Oviainc/pqc-inventory-check-ovia-inc): inventory cryptography for the post-quantum move.
- [router-exposure-check](https://github.com/Oviainc/router-exposure-check-ovia-inc): check router exposure from the outside.
- [netscaler-check](https://github.com/Oviainc/netscaler-check-ovia-inc): check NetScaler posture against current advisories.
- [estate-posture-check](https://github.com/Oviainc/estate-posture-check-ovia-inc): score a whole estate security posture from an operator-supplied inventory.

Licensing: Free to run and read. Anyone may download, run and read this checker, including inside a company, at no charge. Redistribution, resale, hosting as a service, and embedding in a paid product need a written OVIA licence. Licensed estate coverage, updated builds and triage across a full estate are paid. Copyright OVIA. All other rights reserved.
