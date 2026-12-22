#!/usr/bin/env python3
# Copyright (c) 2026 OVIA. All rights reserved.
# Free to run and read. Anyone may download, run and read this checker,
# including inside a company, at no charge. Redistribution, resale,
# hosting as a service, and embedding in a paid product need a written
# OVIA licence. Licensed estate coverage, updated builds and triage
# across a full estate are paid. Copyright OVIA. All other rights
# reserved.
"""
Java4Shell exposure checker -- CVE-2026-114938.

Checks one simple question: can the AVX-512 VBMI Base64 path described in
CVE-2026-114938 be reached on a given machine or inventory line?

Encoded facts (verified Nov 18-19, 2026; sources in README.md):
  - Heap overflow in the OpenJDK HotSpot Base64 decoder, reachable only on
    x86-64 processors that expose AVX-512F, AVX-512BW, AVX-512VBMI and BMI2.
  - Scoring disagreement stays visible: Calif rates CVSS 4.0 9.2, Oracle
    rates CVSS 3.1 8.1. Both values belong in any report of the score.
  - Affected: OpenJDK 17.0.6 and later in the 17 line up to the patched
    build, and Oracle Java SE builds 8u511b33-perf, 17.0.21.0.3,
    21.0.13.0.3, 25.0.5.0.3 and 27.0.1.0.3.
  - Patched Oracle builds: 17.0.21.1, 21.0.13.1, 25.0.5.1, 27.0.1.1 and
    8u513. The patched builds in the 17 / 21 / 25 / 27 lines end in .1.
  - ARM64 and x86-64 processors without AVX-512VBMI are not affected
    through this path.
  - Temporary workaround when patching must wait: -XX:-UseBASE64Intrinsics
  - Demonstrated pre-authentication remote code execution against default
    installs of Keycloak, Jira, Confluence, JFrog Artifactory, Jenkins and
    PingFederate.
  - As of Nov 18, 2026: no exploitation in the wild on record, and the CVE
    does not appear in the CISA Known Exploited Vulnerabilities catalog.
    No report from the checker claims otherwise.

Standard library only. Runs offline. No network access happens at any
point during a check.
"""

import argparse
import json
import os
import platform
import re
import shutil
import subprocess
import sys

CVE_ID = "CVE-2026-114938"
WORKAROUND_FLAG = "-XX:-UseBASE64Intrinsics"

REQUIRED_CPU_FLAGS = ("avx512f", "avx512bw", "avx512vbmi", "bmi2")

PATCHED_ORACLE_BUILDS = ("17.0.21.1", "21.0.13.1", "25.0.5.1", "27.0.1.1")
PATCHED_8_BUILD = "8u513"

AFFECTED_ORACLE_BUILDS = (
    "17.0.21.0.3",
    "21.0.13.0.3",
    "25.0.5.0.3",
    "27.0.1.0.3",
)
AFFECTED_8_BUILD = "8u511b33-perf"

# Highest pre-patch release in each encoded Oracle line. Builds past the
# patched build in the same line get an honest UNKNOWN rather than a
# guessed verdict, because distributor fix status needs manual proof.
LINE_PATCH_BASE = {
    17: (17, 0, 21),
    21: (21, 0, 13),
    25: (25, 0, 5),
    27: (27, 0, 1),
}

VERDICT_EXPOSED = "EXPOSED"
VERDICT_NOT_EXPOSED = "NOT EXPOSED VIA THIS PATH"
VERDICT_PATCHED = "PATCHED"
VERDICT_UNKNOWN = "UNKNOWN-NEEDS-MANUAL-CHECK"

REMEDIATION = {
    VERDICT_EXPOSED: (
        "Upgrade the Java runtime to a patched build now (Oracle: "
        "17.0.21.1, 21.0.13.1, 25.0.5.1, 27.0.1.1 or 8u513, or the fixed "
        "build from the distributor in use), restart every affected "
        "service, then run the checker again. When patching must wait, "
        "add " + WORKAROUND_FLAG + " to the JVM options of every affected "
        "service and restart each service as an interim measure only."
    ),
    VERDICT_PATCHED: (
        "No action required for CVE-2026-114938 on the checked runtime. "
        "Keep the distributor advisory for the patched build on file and "
        "stay on the normal patch cycle."
    ),
    VERDICT_NOT_EXPOSED: (
        "No urgent action for this specific AVX-512 VBMI path. Apply the "
        "vendor Java patch on the normal cycle anyway, because the "
        "verdict covers only the CVE-2026-114938 processor path and no "
        "other vulnerability."
    ),
    VERDICT_UNKNOWN: (
        "Confirm two facts by hand, then re-run the checker with --input: "
        "(1) the exact Java build, checked against the Oracle November "
        "2026 Critical Patch Update or the advisory from the distributor "
        "in use; (2) the processor flags, from /proc/cpuinfo on Linux or "
        "the server inventory record. When exposure cannot be ruled out "
        "and patching must wait, apply " + WORKAROUND_FLAG + " as an "
        "interim measure."
    ),
}


def normalize_flag(flag):
    """Normalize a CPU flag name: lowercase, underscores and dashes removed."""
    return re.sub(r"[_\-\s]", "", flag.strip().lower())


def normalize_flag_set(flags):
    if not flags:
        return set()
    if isinstance(flags, str):
        parts = re.split(r"[,\s]+", flags)
    else:
        parts = list(flags)
    return {normalize_flag(part) for part in parts if part.strip()}


def missing_required_flags(flags):
    present = normalize_flag_set(flags)
    return [name for name in REQUIRED_CPU_FLAGS if name not in present]


def parse_version_numbers(raw):
    """
    Return a tuple of ints for the first dotted version in raw, or None.

    Handles forms such as 17.0.21.0.3, 17.0.21.1, 21.0.13 and 17.0.6.
    Java 8 update forms are handled by classify_version before any call
    here needs to interpret them.
    """
    if not raw:
        return None
    match = re.search(r"\d+(?:\.\d+){1,4}", raw)
    if not match:
        single = re.search(r"(?<!\d)(\d{1,3})(?!\d)", raw)
        if not single:
            return None
        return (int(single.group(1)),)
    return tuple(int(part) for part in match.group(0).split("."))


def _pad(numbers, length=4):
    values = list(numbers or ())
    while len(values) < length:
        values.append(0)
    return tuple(values)


def classify_version(raw):
    """
    Classify a Java version string.

    Returns one of: patched, affected, not_affected, unknown.
    Only the builds and lines named in the header facts get a firm class.
    Everything else returns unknown on purpose.
    """
    if raw is None:
        return "unknown"
    text = str(raw).strip()
    if not text:
        return "unknown"
    lowered = text.lower().replace(" ", "")

    # Java 8 update forms: 8u511b33-perf affected, 8u513 patched.
    match_8u = re.search(r"8u(\d+)", lowered)
    legacy_8 = re.search(r"1\.8\.0_(\d+)", lowered)
    if match_8u or legacy_8:
        update = int((match_8u or legacy_8).group(1))
        if update == 513:
            return "patched"
        if update == 511 and ("perf" in lowered or "b33" in lowered):
            return "affected"
        if match_8u or legacy_8:
            # Only the 8u511b33-perf build appears in the affected facts.
            return "not_affected"

    numbers = parse_version_numbers(text)
    if numbers is None:
        return "unknown"
    dotted = ".".join(str(part) for part in numbers)

    if dotted in PATCHED_ORACLE_BUILDS:
        return "patched"
    if dotted in AFFECTED_ORACLE_BUILDS:
        return "affected"

    major = numbers[0]
    if major in LINE_PATCH_BASE:
        base = LINE_PATCH_BASE[major]
        head = _pad(numbers, 3)[:3]
        if major == 17 and _pad(numbers, 3) < (17, 0, 6):
            return "not_affected"
        if head <= base:
            return "affected"
        # Past the patched build in an encoded line: a distributor fix
        # is likely, but proof belongs to a manual advisory check.
        return "unknown"

    if major < 8:
        return "unknown"
    if major == 8:
        return "not_affected"
    # Majors outside the encoded facts (9-16, 18-20, 22-24, 26, 28+)
    # get no guessed verdict.
    return "unknown"


def normalize_arch(arch):
    if not arch:
        return ""
    value = str(arch).strip().lower()
    aliases = {
        "amd64": "x86_64",
        "x86-64": "x86_64",
        "x64": "x86_64",
        "aarch64": "arm64",
        "arm64": "arm64",
    }
    return aliases.get(value, value)


def evaluate(version_raw, arch="", cpu_flags=None, cpu_flags_known=False):
    """
    Core verdict logic. Pure function, fully testable offline.

    version_raw: version string, for example 17.0.21.0.3 or 8u511b33-perf
    arch: processor architecture, for example x86_64 or arm64
    cpu_flags: iterable or string of CPU flag names, when known
    cpu_flags_known: False means the flag list was never measured, so a
        vulnerable version on x86-64 cannot be settled either way.
    """
    reasons = []
    version_class = classify_version(version_raw)
    arch_norm = normalize_arch(arch)

    if version_class == "unknown":
        verdict = VERDICT_UNKNOWN
        reasons.append(
            "Java version "
            + repr(str(version_raw))
            + " falls outside the builds and lines encoded from the "
            "verified facts, or no version could be parsed."
        )
    elif version_class == "patched":
        verdict = VERDICT_PATCHED
        reasons.append(
            "Java build matches a patched build for CVE-2026-114938."
        )
    elif version_class == "not_affected":
        verdict = VERDICT_NOT_EXPOSED
        reasons.append(
            "Java version falls outside the affected builds and lines "
            "encoded for CVE-2026-114938."
        )
    else:  # affected version: the processor decides the path
        if arch_norm in ("arm64", "arm"):
            verdict = VERDICT_NOT_EXPOSED
            reasons.append(
                "Affected Java version on ARM64: the vulnerable code "
                "path exists only in the x86-64 AVX-512 decoder."
            )
        elif arch_norm == "x86_64":
            if not cpu_flags_known:
                verdict = VERDICT_UNKNOWN
                reasons.append(
                    "Affected Java version on x86-64, but processor "
                    "flags were never measured, so reachability of the "
                    "AVX-512 VBMI path stays unproven."
                )
            else:
                missing = missing_required_flags(cpu_flags)
                if not missing:
                    verdict = VERDICT_EXPOSED
                    reasons.append(
                        "Affected Java version on x86-64 with all four "
                        "required processor features present: avx512f, "
                        "avx512bw, avx512vbmi, bmi2."
                    )
                else:
                    verdict = VERDICT_NOT_EXPOSED
                    reasons.append(
                        "Affected Java version on x86-64, but required "
                        "processor features are missing: "
                        + ", ".join(missing)
                        + "."
                    )
        elif arch_norm:
            verdict = VERDICT_NOT_EXPOSED
            reasons.append(
                "Affected Java version on architecture "
                + arch_norm
                + ": the vulnerable path requires x86-64."
            )
        else:
            verdict = VERDICT_UNKNOWN
            reasons.append(
                "Affected Java version, but processor architecture was "
                "never supplied or detected."
            )

    return {
        "cve": CVE_ID,
        "version_input": str(version_raw),
        "version_class": version_class,
        "arch": arch_norm,
        "cpu_flags_known": bool(cpu_flags_known),
        "missing_required_flags": (
            missing_required_flags(cpu_flags) if cpu_flags_known else []
        ),
        "verdict": verdict,
        "reasons": reasons,
        "remediation": REMEDIATION[verdict],
    }


def parse_java_version_output(output):
    """Extract the version string from java -version output text."""
    if not output:
        return None
    quoted = re.search(r'version\s+"([^"]+)"', output)
    if quoted:
        return quoted.group(1)
    update = re.search(r"\b(8u\d+[^\s\"]*)", output)
    if update:
        return update.group(1)
    plain = re.search(r"\b(\d+(?:\.\d+){1,4})\b", output)
    if plain:
        return plain.group(1)
    return None


def find_java_installations(extra_path=None):
    """Return a list of dicts describing each Java runtime found locally."""
    candidates = []
    if extra_path:
        candidates.append(extra_path)
    found = shutil.which("java")
    if found:
        candidates.append(found)
    java_home = os.environ.get("JAVA_HOME", "").strip()
    if java_home:
        for name in ("java", "java.exe"):
            candidate = os.path.join(java_home, "bin", name)
            if os.path.exists(candidate):
                candidates.append(candidate)

    seen = set()
    installations = []
    for candidate in candidates:
        key = os.path.realpath(candidate)
        if key in seen:
            continue
        seen.add(key)
        entry = {"path": candidate, "version": None, "raw_output": ""}
        try:
            proc = subprocess.run(
                [candidate, "-version"],
                capture_output=True,
                text=True,
                timeout=10,
            )
            combined = (proc.stderr or "") + "\n" + (proc.stdout or "")
            entry["raw_output"] = combined.strip()
            entry["version"] = parse_java_version_output(combined)
        except (OSError, subprocess.SubprocessError):
            entry["raw_output"] = "execution failed"
        installations.append(entry)
    return installations


def read_cpu_flags_linux(cpuinfo_path="/proc/cpuinfo"):
    """
    Read CPU flags from /proc/cpuinfo on Linux.

    Returns (flags_set, known_bool). On non-Linux systems, or when the
    file cannot be read, known stays False and no guess gets made.
    """
    if not os.path.exists(cpuinfo_path):
        return set(), False
    try:
        with open(cpuinfo_path, "r", encoding="utf-8", errors="replace") as handle:
            content = handle.read()
    except OSError:
        return set(), False
    flags = set()
    for line in content.splitlines():
        lowered = line.lower()
        if lowered.startswith("flags") or lowered.startswith("features"):
            _, _, rest = line.partition(":")
            flags.update(normalize_flag_set(rest))
    return flags, bool(flags)


def local_cpu_state(cpuinfo_path="/proc/cpuinfo"):
    """Return (arch, flags_set, flags_known) for the local machine."""
    arch = normalize_arch(platform.machine())
    if sys.platform.startswith("linux"):
        flags, known = read_cpu_flags_linux(cpuinfo_path)
        return arch, flags, known
    # Windows and macOS expose no stdlib route to the four AVX flags, so
    # the honest state is unknown until flags arrive through --input or
    # --cpu-flags.
    return arch, set(), False


def parse_input_value(value):
    """
    Parse an --input value.

    Accepted forms:
      17.0.21.0.3
      version=17.0.21.0.3; arch=x86_64; flags=avx512f,avx512bw,avx512vbmi,bmi2
    Keys: version, arch, flags (cpu and cpu_flags also accepted).
    """
    result = {"version": None, "arch": "", "flags": None}
    text = (value or "").strip()
    if "=" in text:
        for pair in re.split(r"[;]+", text):
            if "=" not in pair:
                continue
            key, _, raw = pair.partition("=")
            key = key.strip().lower()
            raw = raw.strip()
            if key == "version":
                result["version"] = raw
            elif key == "arch":
                result["arch"] = raw
            elif key in ("flags", "cpu", "cpu_flags", "cpu-flags"):
                result["flags"] = raw
    else:
        result["version"] = text
    return result


def print_human(result):
    print("CVE: " + result["cve"] + " (Java4Shell)")
    print("Java version checked: " + result["version_input"])
    print("Version class: " + result["version_class"])
    print("Architecture: " + (result["arch"] or "not supplied"))
    print("VERDICT: " + result["verdict"])
    for reason in result["reasons"]:
        print("Reason: " + reason)
    print("Remediation: " + result["remediation"])
    print(
        "Status note: as of Nov 18, 2026, no exploitation in the wild "
        "and no CISA KEV listing on record for CVE-2026-114938."
    )


def build_parser():
    parser = argparse.ArgumentParser(
        description=(
            "Java4Shell (CVE-2026-114938) exposure checker. Default mode "
            "checks Java runtimes found on the local machine. Manual "
            "mode checks one supplied inventory line."
        )
    )
    parser.add_argument(
        "--input",
        dest="input_value",
        default=None,
        help=(
            "Manual mode: a Java version, or key pairs such as "
            "version=17.0.21.0.3; arch=x86_64; "
            "flags=avx512f,avx512bw,avx512vbmi,bmi2"
        ),
    )
    parser.add_argument(
        "--cpu-flags",
        dest="cpu_flags",
        default=None,
        help="Space or comma separated CPU flags for manual mode.",
    )
    parser.add_argument(
        "--arch",
        dest="arch",
        default=None,
        help="Architecture for manual mode, for example x86_64 or arm64.",
    )
    parser.add_argument(
        "--java-path",
        dest="java_path",
        default=None,
        help="Extra java executable path to check in local mode.",
    )
    parser.add_argument(
        "--cpuinfo",
        dest="cpuinfo",
        default="/proc/cpuinfo",
        help="Alternate cpuinfo file to read on Linux (testing aid).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit results as JSON.",
    )
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    results = []

    if args.input_value is not None:
        parsed = parse_input_value(args.input_value)
        version = parsed["version"]
        arch = args.arch or parsed["arch"] or ""
        flags_raw = args.cpu_flags or parsed["flags"]
        flags_known = flags_raw is not None
        flags = normalize_flag_set(flags_raw) if flags_known else set()
        results.append(evaluate(version, arch=arch, cpu_flags=flags,
                                cpu_flags_known=flags_known))
    else:
        arch, local_flags, local_known = local_cpu_state(args.cpuinfo)
        if args.cpu_flags is not None:
            local_flags = normalize_flag_set(args.cpu_flags)
            local_known = True
        if args.arch:
            arch = normalize_arch(args.arch)
        installations = find_java_installations(args.java_path)
        if not installations:
            results.append(
                evaluate(
                    "not found",
                    arch=arch,
                    cpu_flags=local_flags,
                    cpu_flags_known=local_known,
                )
            )
        for entry in installations:
            result = evaluate(
                entry["version"] or "not found",
                arch=arch,
                cpu_flags=local_flags,
                cpu_flags_known=local_known,
            )
            result["java_path"] = entry["path"]
            results.append(result)

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        for index, result in enumerate(results):
            if index:
                print("-" * 60)
            if result.get("java_path"):
                print("Java executable: " + result["java_path"])
            print_human(result)

    if any(item["verdict"] == VERDICT_EXPOSED for item in results):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
