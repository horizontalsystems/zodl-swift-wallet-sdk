#!/usr/bin/env python3
"""Upload the seal benchmark to the device lab, run it, wait and collect the results.

Used by .github/workflows/device-farm-seal-bench.yml; runs anywhere the AWS CLI v2 has
credentials for the device lab project, in the region of the environment variable AWS_REGION.

    device_farm_seal_bench.py run --project ARN --pool ARN --ipa FILE --tests ZIP \
        --out DIR [--run-arn-file FILE] [--job-timeout 20] [--wait-minutes 60]
    device_farm_seal_bench.py run --test-type BUILTIN_FUZZ --project ARN --pool ARN --ipa FILE --out DIR
        (no XCTest: the DEBUG host app benchmarks itself at launch and logs the same line; for
        devices XCTest cannot attach to, e.g. iOS 16 under the farm's newer Xcode)
    device_farm_seal_bench.py stop --run-arn-file FILE

The XCTest bundle prints one `ZODL_SEAL_BENCH <json>` line per device. `run` scans every log
artifact of every job for it, writes `<out>/results.json` and a Markdown table (`<out>/summary.md`,
budget deltas included) and exits non-zero when the run did not pass, a device reported nothing or
a device is over a budget.
Standard library only.
"""

import argparse
import io
import json
import os
import subprocess
import sys
import time
import urllib.request
import zipfile

REGION = os.environ.get("AWS_REGION", "")
MARKER = "ZODL_SEAL_BENCH "
KINDS = ["classic_inline", "hybrid_inline", "hybrid_pooled", "hybrid_prepare"]
# The sealing budget (p50 at most +3 ms, p95 at most +5 ms over classic, low-end devices), in ns.
SEAL_P50_NS = 3_000_000
SEAL_P95_NS = 5_000_000
# The verification budget (version 2 envelope verification at most 40 ms p95) and the acceptance
# budget (CPU part: at most
# +45 ms on a cold start without a cached envelope), in ns.
VERIFY_P95_NS = 40_000_000
ACCEPT_CPU_NS = 45_000_000


def aws(*args):
    out = subprocess.run(
        ["aws", "devicefarm", "--region", REGION, "--output", "json", *args],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return json.loads(out) if out.strip() else {}


def log(message):
    print(message, flush=True)


def upload(project, path, kind):
    name = os.path.basename(path)
    created = aws("create-upload", "--project-arn", project, "--name", name, "--type", kind)["upload"]
    with open(path, "rb") as handle:
        body = handle.read()
    request = urllib.request.Request(
        created["url"],
        data=body,
        method="PUT",
        headers={"Content-Type": "application/octet-stream"},
    )
    with urllib.request.urlopen(request, timeout=600) as response:
        if response.status not in (200, 201):
            raise SystemExit(f"upload of {name} returned HTTP {response.status}")
    for _ in range(120):
        state = aws("get-upload", "--arn", created["arn"])["upload"]
        if state["status"] == "SUCCEEDED":
            log(f"uploaded {name} ({kind})")
            return created["arn"]
        if state["status"] == "FAILED":
            raise SystemExit(f"the device lab rejected {name}: {state.get('metadata') or state.get('message')}")
        time.sleep(5)
    raise SystemExit(f"upload of {name} was not processed in 10 minutes")


def fetch(url, path):
    """Streams the artifact to `path` (device syslogs reach 100 MB)."""
    with urllib.request.urlopen(url, timeout=300) as response, open(path, "wb") as handle:
        while True:
            chunk = response.read(1 << 20)
            if not chunk:
                return
            handle.write(chunk)


def texts_of(path):
    """Line streams of the artifact, or of each member when it is a zip."""
    with open(path, "rb") as handle:
        is_zip = handle.read(4) == b"PK\x03\x04"
    if is_zip:
        try:
            with zipfile.ZipFile(path) as archive:
                for info in archive.infolist():
                    with archive.open(info) as member:
                        yield io.TextIOWrapper(member, encoding="utf-8", errors="replace")
            return
        except zipfile.BadZipFile:
            pass
    with open(path, encoding="utf-8", errors="replace") as handle:
        yield handle


def reports_in(text):
    """`text`: a string or any iterable of lines."""
    for line in (text.splitlines() if isinstance(text, str) else text):
        at = line.find(MARKER)
        if at < 0:
            continue
        payload = line[at + len(MARKER):].strip()
        # NSLog and some loggers escape or wrap; take the outermost JSON object.
        payload = payload[payload.find("{"): payload.rfind("}") + 1].replace('\\"', '"')
        try:
            report = json.loads(payload)
        except json.JSONDecodeError:
            continue
        if isinstance(report, dict) and "dist" in report and "loop" in report:
            yield report


def ms(ns):
    return f"{ns / 1e6:.3f}"


def summary(results):
    """The Markdown table of `results`, and whether every device is within the budgets."""
    failed = False
    lines = [
        "| Device | OS | kind | p50 ms | p95 ms | p99 ms | max ms | loop p50 | loop p95 |",
        "|---|---|---|---|---|---|---|---|---|",
    ]
    gate = []
    for device, report in results.items():
        for kind in KINDS:
            dist = report["dist"][kind]
            loop = report["loop"][kind]
            lines.append(
                f"| {device} ({report['hw']}) | {report['os']} | {kind} | {ms(dist['p50'])} | "
                f"{ms(dist['p95'])} | {ms(dist['p99'])} | {ms(dist['max'])} | {ms(loop[0])} | {ms(loop[1])} |"
            )
        classic = report["dist"]["classic_inline"]
        for kind in ("hybrid_inline", "hybrid_pooled"):
            dist = report["dist"][kind]
            d50, d95 = dist["p50"] - classic["p50"], dist["p95"] - classic["p95"]
            verdict = "pass" if d50 <= SEAL_P50_NS and d95 <= SEAL_P95_NS else "FAIL"
            failed = failed or verdict == "FAIL"
            gate.append(f"| {device} | {kind} | {ms(d50)} | {ms(d95)} | {verdict} |")
    lines += [
        "",
        f"Sealing budget (p50 at most +{SEAL_P50_NS / 1e6:g} ms, p95 at most +{SEAL_P95_NS / 1e6:g} ms over classic inline; "
        "the gate applies to the low-end device, the pooled path is the one the SDK uses when its pool is warm):",
        "",
        "| Device | kind | delta p50 ms | delta p95 ms | budget |",
        "|---|---|---|---|---|",
        *gate,
    ]
    envelope = [(device, report["envelope"]) for device, report in results.items() if report.get("envelope")]
    if envelope:
        lines += [
            "",
            "Version 2 envelope (a synthetic envelope signed with test keys; verify = both signatures; cold/restart acceptance = keys, "
            "verification, anti-rollback state read and written, key selection; first = the first acceptance of the process):",
            "",
            "| Device | measurement | p50 ms | p95 ms | p99 ms | max ms |",
            "|---|---|---|---|---|---|",
        ]
        verdicts = []
        for device, env in envelope:
            for name in ("verify", "coldAccept", "restartAccept"):
                d = env[name]
                lines.append(f"| {device} | {name} (n={env['verifyIterations'] if name == 'verify' else env['acceptIterations']}) | "
                             f"{ms(d['p50'])} | {ms(d['p95'])} | {ms(d['p99'])} | {ms(d['max'])} |")
            lines.append(f"| {device} | firstAccept (n=1) | {ms(env['firstAccept'])} | | | |")
            verify = "pass" if env["verify"]["p95"] <= VERIFY_P95_NS else "FAIL"
            worst = max(env["firstAccept"], env["coldAccept"]["p95"])
            accept = "pass" if worst <= ACCEPT_CPU_NS else "FAIL"
            failed = failed or "FAIL" in (verify, accept)
            verdicts.append(f"| {device} | {ms(env['verify']['p95'])} | {verify} | {ms(worst)} | {accept} |")
        lines += [
            "",
            f"Verification budget (verify p95 at most {VERIFY_P95_NS / 1e6:g} ms) and acceptance budget (first or cold acceptance p95, whichever is "
            f"larger, at most +{ACCEPT_CPU_NS / 1e6:g} ms; an upper bound of the added cost, version 1 acceptance being one "
            "Ed25519 verification):",
            "",
            "| Device | verify p95 ms | verification | cold acceptance ms | acceptance |",
            "|---|---|---|---|---|",
            *verdicts,
        ]
    return "\n".join(lines) + "\n", failed


def run(args):
    # The time of the whole run counts from here, the uploads included: the caller's credentials
    # last a fixed time, and the run must be stopped (and its results collected) within it.
    deadline = time.monotonic() + args.wait_minutes * 60
    ipa = upload(args.project, args.ipa, "IOS_APP")
    if args.test_type == "XCTEST":
        if not args.tests:
            raise SystemExit("--tests is required for XCTEST")
        test = {"type": "XCTEST", "testPackageArn": upload(args.project, args.tests, "XCTEST_TEST_PACKAGE")}
    else:
        # The app runs the benchmark on its own; the fuzz events only keep the app up for
        # event_count x throttle ms.
        test = {"type": "BUILTIN_FUZZ", "parameters": {"event_count": str(args.fuzz_events), "throttle": str(args.fuzz_throttle_ms)}}
    scheduled = aws(
        "schedule-run",
        "--project-arn", args.project,
        "--app-arn", ipa,
        "--device-pool-arn", args.pool,
        "--name", args.name,
        "--test", json.dumps(test),
        "--execution-configuration", json.dumps({"jobTimeoutMinutes": args.job_timeout}),
    )["run"]
    run_arn = scheduled["arn"]
    if args.run_arn_file:
        with open(args.run_arn_file, "w") as handle:
            handle.write(run_arn)
    log(f"scheduled {run_arn}")

    while True:
        state = aws("get-run", "--arn", run_arn)["run"]
        if state["status"] == "COMPLETED":
            break
        if time.monotonic() > deadline:
            aws("stop-run", "--arn", run_arn)
            raise SystemExit(f"run not finished after {args.wait_minutes} min; stopped")
        log(f"run {state['status']} ({state.get('completedJobs', 0)}/{state.get('totalJobs', '?')} jobs)")
        time.sleep(30)
    minutes = state.get("deviceMinutes", {})
    log(f"run {state['result']}; device minutes metered {minutes.get('metered', '?')}")

    os.makedirs(args.out, exist_ok=True)
    results, missing = {}, []
    for job in aws("list-jobs", "--arn", run_arn)["jobs"]:
        device = job["device"]["name"]
        label = f"{device} iOS {job['device']['os']}"
        found = None
        for kind in ("FILE", "LOG"):
            for artifact in aws("list-artifacts", "--arn", job["arn"], "--type", kind).get("artifacts", []):
                safe = "".join(c if c.isalnum() or c in "-._" else "_" for c in f"{label}-{artifact['name']}")
                path = os.path.join(args.out, f"{safe}-{artifact['arn'].rsplit('/', 1)[-1][:8]}.{artifact.get('extension') or 'txt'}")
                fetch(artifact["url"], path)
                for text in texts_of(path):
                    for report in reports_in(text):
                        found = report
        log(f"{label}: job {job['result']}, report {'found' if found else 'MISSING'}")
        if found:
            results[label] = found
        else:
            missing.append(label)

    with open(os.path.join(args.out, "results.json"), "w") as handle:
        json.dump({"run": run_arn, "result": state["result"], "deviceMinutes": minutes, "devices": results}, handle, indent=2)
    table, over = summary(results) if results else ("No device reported a benchmark line.\n", False)
    with open(os.path.join(args.out, "summary.md"), "w") as handle:
        handle.write(table)
    print(table)
    # A fuzz run's own verdict (random taps) is irrelevant; the report lines are the result.
    if (state["result"] != "PASSED" and args.test_type == "XCTEST") or missing:
        raise SystemExit(f"run result {state['result']}; no report from: {', '.join(missing) or 'none'}")
    if over:
        raise SystemExit("a device is over a budget (see the table)")


def stop(args):
    if not os.path.exists(args.run_arn_file):
        log("no run was scheduled")
        return
    with open(args.run_arn_file) as handle:
        run_arn = handle.read().strip()
    aws("stop-run", "--arn", run_arn)
    log(f"stopped {run_arn}")


def main():
    if not REGION:
        raise SystemExit("AWS_REGION is not set")
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = parser.add_subparsers(dest="command", required=True)
    r = sub.add_parser("run")
    r.add_argument("--project", required=True)
    r.add_argument("--pool", required=True)
    r.add_argument("--ipa", required=True)
    r.add_argument("--tests")
    r.add_argument("--test-type", choices=["XCTEST", "BUILTIN_FUZZ"], default="XCTEST")
    # The benchmark itself takes about 2 min on an iPhone 8; fuzz events pace at well over the
    # throttle on iOS (3000 events did not finish in 20 min), so keep this small.
    r.add_argument("--fuzz-events", type=int, default=300)
    r.add_argument("--fuzz-throttle-ms", type=int, default=100)
    r.add_argument("--out", required=True)
    r.add_argument("--name", default="seal-bench")
    r.add_argument("--run-arn-file")
    r.add_argument("--job-timeout", type=int, default=20)
    r.add_argument("--wait-minutes", type=int, default=60)
    s = sub.add_parser("stop")
    s.add_argument("--run-arn-file", required=True)
    args = parser.parse_args()
    {"run": run, "stop": stop}[args.command](args)


if __name__ == "__main__":
    try:
        main()
    except subprocess.CalledProcessError as error:
        sys.exit(f"aws failed: {' '.join(error.cmd[:4])}...: {error.stderr.strip()}")
