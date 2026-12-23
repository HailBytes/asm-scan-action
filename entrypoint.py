#!/usr/bin/env python3
"""GitHub Action entrypoint for HailBytes ASM.

Two modes:
* trigger - start a scan and (optionally) wait for SARIF.
* ingest  - POST a JSON payload to /api/v1/webhooks/assets/.

We hit only three HailBytes endpoints and emit GitHub Actions output
variables via the $GITHUB_OUTPUT file when present, falling back to the
deprecated `::set-output` syntax for older runners.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
import time
import uuid
from collections import Counter
from pathlib import Path

import requests


def _emit(key: str, value: str) -> None:
    out = os.environ.get('GITHUB_OUTPUT')
    if out:
        with open(out, 'a', encoding='utf-8') as fh:
            fh.write(f'{key}={value}\n')
    else:
        # Legacy fallback for runners that pre-date GITHUB_OUTPUT.
        print(f'::set-output name={key}::{value}')


def _http_error_hint(status_code: int) -> str:
    """Map a failing HTTP status to actionable troubleshooting guidance."""
    if status_code == 401:
        return ('invalid or missing API key. Verify the api-key input is '
                'correct and not expired.')
    if status_code == 403:
        return ('API key lacks the required permissions. Check the ASM role '
                'attached to this key.')
    if status_code == 404:
        return ('endpoint not found. Verify the api-url input points at your '
                'HailBytes ASM deployment.')
    if status_code == 429:
        return 'rate limited. Wait before retrying.'
    if status_code >= 500:
        return 'server error. Retry shortly or contact support if it persists.'
    return 'check the request inputs and try again.'


def _rule_descriptor(result: dict, rules: list) -> dict | None:
    """Find the reportingDescriptor a result refers to, or None.

    SARIF 2.1.0 3.27.6 (ruleIndex) and 3.27.7 (rule) index into
    tool.driver.rules. The ruleId fallback is NOT in the spec's lookup
    procedure; it is a deliberate extension for producers that emit only
    ruleId.
    """
    ref = result.get('rule') or {}
    index = ref.get('index', result.get('ruleIndex'))
    if isinstance(index, int) and 0 <= index < len(rules):
        return rules[index]
    rule_id = ref.get('id') or result.get('ruleId')
    if rule_id:
        for descriptor in rules:
            if descriptor.get('id') == rule_id:
                return descriptor
    return None


def _effective_level(result: dict, run: dict) -> str:
    """SARIF 2.1.0 3.27.9 kind and 3.27.10 level, resolved as the spec says.

    A present level is returned unchanged. An absent level with kind other
    than "fail" is "none". An absent level with kind "fail" (or no kind) is
    the rule's defaultConfiguration.level, else "warning".
    """
    level = (result.get('level') or '').lower()
    if level:
        return level
    if (result.get('kind') or 'fail') != 'fail':
        return 'none'
    rules = ((run.get('tool') or {}).get('driver') or {}).get('rules') or []
    descriptor = _rule_descriptor(result, rules) or {}
    default = (descriptor.get('defaultConfiguration') or {}).get('level')
    return (default or 'warning').lower()


def _result_severity(result: dict) -> str:
    """Best-effort SARIF result → severity string."""
    sev = (result.get('properties', {}) or {}).get('severity', '').lower()
    if sev in ('critical', 'high', 'medium', 'low', 'info'):
        return sev
    level = (result.get('level') or '').lower()
    if level == 'error':
        return 'high'
    if level == 'warning':
        return 'medium'
    if level == 'none':
        # SARIF: "none" means severity does not apply (kind != "fail").
        return 'none'
    return 'info'


def _result_fingerprint(result: dict) -> str:
    """Stable identifier for a SARIF result so diffs survive re-scans.

    SARIF supports partialFingerprints natively; if the upstream provided
    one we use it. Fall back to (ruleId, locations[0].physicalLocation.
    artifactLocation.uri) which is stable across scans of the same asset.
    """
    fp = result.get('partialFingerprints') or {}
    if fp:
        # Pick any deterministic value (sorted by key for stability).
        for key in sorted(fp):
            return f'fp:{key}={fp[key]}'
    rule = result.get('ruleId') or ''
    uri = ''
    locs = result.get('locations') or []
    if locs:
        physical = (locs[0].get('physicalLocation') or {})
        uri = (physical.get('artifactLocation') or {}).get('uri', '')
    return f'rule:{rule}|uri:{uri}'


def _collect_results(sarif_text: str) -> list[dict]:
    payload = json.loads(sarif_text)
    out = []
    for run in payload.get('runs', []):
        for result in run.get('results', []):
            resolved = dict(result)
            resolved['level'] = _effective_level(result, run)
            out.append(resolved)
    return out


class BaselineUnavailable(RuntimeError):
    """Baseline lookup failed (not the same as 'no baseline exists')."""


def _fetch_baseline_sarif(args) -> str | None:
    """Pull the previous successful scan's SARIF, if one exists.

    Used when fail-on-new-only=true and no explicit --baseline-sarif file
    was provided. Querying the same export endpoint with
    `previous_scan=true` returns the SARIF for the most recent prior
    successful scan against the target.
    """
    base = args.api_url.rstrip('/')
    try:
        resp = requests.get(
            f'{base}/api/v1/vulnerability/export/',
            headers={
                'X-API-Key': args.api_key,
                'Accept': 'application/sarif+json',
            },
            params={
                'project': args.project,
                'target': args.target,
                'format': 'sarif',
                'previous_scan': 'true',
            },
            timeout=60,
        )
    except requests.RequestException as exc:
        raise BaselineUnavailable(f'could not fetch baseline SARIF: {exc}')
    if resp.status_code == 404:
        return None
    if resp.status_code >= 400:
        raise BaselineUnavailable(
            f'baseline SARIF fetch returned HTTP {resp.status_code}')
    return resp.text


def _fail_on_severities(args, sarif_text: str) -> int:
    if not args.fail_on:
        return 0
    threshold = {
        s.strip().lower() for s in args.fail_on.split(',') if s.strip()
    }
    new_only = (args.fail_on_new_only or '').lower() == 'true'

    current_results = _collect_results(sarif_text)

    blocking_results = current_results
    if new_only:
        baseline_text = None
        if args.baseline_sarif and Path(args.baseline_sarif).is_file():
            baseline_text = Path(args.baseline_sarif).read_text(
                encoding='utf-8')
        if baseline_text is None:
            try:
                baseline_text = _fetch_baseline_sarif(args)
            except BaselineUnavailable as exc:
                print(f'::error title=HailBytes ASM::{exc}; cannot tell '
                      'net-new findings, failing closed')
                return 1

        if baseline_text is None:
            # No baseline at all - first scan ever for this target. Be
            # permissive and don't block; the user will have a baseline
            # by the next run.
            print(
                '::notice title=HailBytes ASM::no baseline SARIF available '
                '(first scan?). fail-on-new-only is permissive; not blocking.')
            _emit('new-finding-count', str(len(current_results)))
            return 0

        # Multiset diff: each baseline finding absorbs one current finding
        # with the same fingerprint. Extra copies are new.
        baseline_counts = Counter(
            _result_fingerprint(r) for r in _collect_results(baseline_text)
        )
        blocking_results = []
        for r in current_results:
            fp = _result_fingerprint(r)
            if baseline_counts[fp] > 0:
                baseline_counts[fp] -= 1
            else:
                blocking_results.append(r)
        _emit('new-finding-count', str(len(blocking_results)))
    else:
        _emit('new-finding-count', str(len(current_results)))

    severities = {_result_severity(r) for r in blocking_results}
    hits = severities & threshold
    if hits:
        title = (
            'HailBytes ASM (net-new only)' if new_only
            else 'HailBytes ASM'
        )
        print(
            f'::error title={title}::scan returned blocking severities: '
            f'{sorted(hits)} ({len(blocking_results)} finding(s))')
        return 1
    return 0


def trigger(args) -> int:
    if not (args.target and args.project):
        print('::error::trigger mode requires --target and --project')
        return 2
    wait = args.wait.strip().lower()
    if wait not in ('true', 'false'):
        print(f'::error::wait must be "true" or "false", got {args.wait!r}')
        return 2

    # Parse timeout before POSTing: a bad value must not start a scan that
    # this step then crashes on without ever emitting scan-status.
    try:
        timeout_minutes = int(args.timeout_minutes or '30')
    except ValueError:
        print(f'::error::timeout-minutes must be a whole number, got {args.timeout_minutes!r}')
        return 2

    if (wait == 'true'
            and (args.fail_on_new_only or '').lower() == 'true'
            and args.baseline_sarif
            and not Path(args.baseline_sarif).is_file()):
        print(
            f'::error title=HailBytes ASM::baseline-sarif "{args.baseline_sarif}" '
            'is not a file inside the action container. Host paths such as '
            '${{ github.workspace }} are not mounted; use a path relative to '
            'the workspace. Not starting a scan that cannot be gated.')
        return 2

    headers = {'X-API-Key': args.api_key, 'Content-Type': 'application/json'}
    base = args.api_url.rstrip('/')

    body = {'target': args.target, 'project': args.project}
    if args.engine:
        body['engine'] = args.engine

    resp = requests.post(
        f'{base}/api/v1/action/initiate-scan/',
        headers=headers, json=body, timeout=30,
    )
    if resp.status_code >= 400:
        print(
            f'::error::initiate-scan failed (HTTP {resp.status_code}) at '
            f'{base}/api/v1/action/initiate-scan/: '
            f'{_http_error_hint(resp.status_code)} '
            f'Response: {resp.text[:300]}')
        return 1
    payload = resp.json() or {}
    scan_id = (
        payload.get('scan_id') or payload.get('id') or payload.get('scan', {}).get('id')
    )
    if scan_id is None:
        print(f'::warning::scan started but the API did not return an id: {payload}')
        scan_id = ''
    _emit('scan-id', str(scan_id))

    if wait == 'false':
        _emit('scan-status', 'queued')
        return 0
    if not scan_id:
        print('::error::wait=true but no scan id was returned')
        return 1

    status = _poll_until_complete(base, headers, scan_id, timeout_minutes)
    _emit('scan-status', status)
    if status == 'timeout':
        print('::error::scan exceeded timeout-minutes')
        return 1
    if status != 'success':
        # The scan itself failed or was aborted. There is no trustworthy
        # SARIF to gate on, so fail the step instead of silently evaluating
        # a partial/empty report as if the scan had passed.
        print(
            '::error title=HailBytes ASM::scan did not complete successfully '
            f'(status={status}); not evaluating findings. Check the scan in '
            'the HailBytes UI for the failure reason.')
        return 1

    sarif_resp = requests.get(
        f'{base}/api/v1/vulnerability/export/',
        headers={'X-API-Key': args.api_key, 'Accept': 'application/sarif+json'},
        params={'scan_id': scan_id, 'format': 'sarif'},
        timeout=120,
    )
    if sarif_resp.status_code >= 400:
        print(
            f'::error::SARIF export failed (HTTP {sarif_resp.status_code}) at '
            f'{base}/api/v1/vulnerability/export/: '
            f'{_http_error_hint(sarif_resp.status_code)} '
            f'Response: {sarif_resp.text[:300]}')
        return 1
    out_path = Path(args.sarif_output)
    out_path.write_text(sarif_resp.text, encoding='utf-8')
    _emit('sarif-path', str(out_path))

    return _fail_on_severities(args, sarif_resp.text)


def _poll_until_complete(base, headers, scan_id, timeout_minutes) -> str:
    """Poll /api/v1/scan/<id>/live/ until the scan reaches a terminal state.

    scan_status int codes (from startScan): -1=pending, 0=failed,
    1=running, 2=success, 3=aborted, 4=in-progress.
    """
    deadline = time.time() + int(timeout_minutes) * 60
    while time.time() < deadline:
        try:
            resp = requests.get(
                f'{base}/api/v1/scan/{scan_id}/live/',
                headers=headers, timeout=15,
            )
        except requests.RequestException as exc:
            # A dropped connection or read timeout is transient: keep polling.
            print(f'::warning::scan status poll failed, retrying: {exc}')
            time.sleep(15)
            continue
        if resp.status_code == 200:
            try:
                body = resp.json() or {}
            except ValueError as exc:
                # e.g. a proxy or login page returned HTML with a 200.
                print(f'::warning::scan status response was not JSON, retrying: {exc}')
                time.sleep(15)
                continue
            if body.get('is_terminal'):
                code = body.get('scan_status')
                if code == 2:
                    return 'success'
                return 'failed'
        elif resp.status_code >= 400 and resp.status_code != 429:
            # Auth/permission/not-found errors will not clear by waiting.
            print(f'::error::scan status poll failed (HTTP {resp.status_code}): '
                  f'{_http_error_hint(resp.status_code)}')
            return 'failed'
        time.sleep(15)
    return 'timeout'


def ingest(args) -> int:
    if not (args.ingest_file and args.credential_id):
        print('::error::ingest mode requires --ingest-file and --credential-id')
        return 2
    body = Path(args.ingest_file).read_bytes()
    secret = args.api_key  # the asset webhook signs with the credential's
    # provider secret; we accept the API key here as a convenience for
    # users who set their CloudCredential's secret to the same value as
    # their HailBytes API key. Override with $HAILBYTES_WEBHOOK_SECRET
    # for stricter setups.
    secret = os.environ.get('HAILBYTES_WEBHOOK_SECRET') or secret
    if not secret:
        print('::error::ingest mode requires a non-empty api-key (or HAILBYTES_WEBHOOK_SECRET)')
        return 2
    sig = 'sha256=' + hmac.new(
        secret.encode(), body, hashlib.sha256,
    ).hexdigest()

    resp = requests.post(
        args.api_url.rstrip('/') + '/api/v1/webhooks/assets/',
        data=body,
        headers={
            'Content-Type': 'application/json',
            'X-HailBytes-Credential-Id': str(args.credential_id),
            'X-HailBytes-Signature': sig,
            'X-HailBytes-Event-Id': os.environ.get('GITHUB_RUN_ID') or str(uuid.uuid4()),
        },
        timeout=30,
    )
    if resp.status_code >= 400:
        print(
            f'::error::asset webhook failed (HTTP {resp.status_code}) at '
            f'{args.api_url.rstrip("/")}/api/v1/webhooks/assets/: '
            f'{_http_error_hint(resp.status_code)} '
            f'Response: {resp.text[:300]}')
        return 1
    try:
        body_resp = resp.json()
    except ValueError:
        print(f'::warning::asset webhook accepted (HTTP {resp.status_code}) but the response body is not JSON; ingest-count not set.')
        return 0
    _emit('ingest-count', str(body_resp.get('count', 0)))
    return 0


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(prog='hailbytes-asm-action')
    parser.add_argument('--api-url', required=True)
    parser.add_argument('--api-key', required=True)
    parser.add_argument('--mode', default='trigger', choices=['trigger', 'ingest'])
    parser.add_argument('--project', default='')
    parser.add_argument('--target', default='')
    parser.add_argument('--engine', default='')
    parser.add_argument('--wait', default='true')
    parser.add_argument('--timeout-minutes', default='30')
    parser.add_argument('--sarif-output', default='hailbytes-asm.sarif')
    parser.add_argument('--fail-on', default='critical,high')
    parser.add_argument('--fail-on-new-only', default='false')
    parser.add_argument('--baseline-sarif', default='')
    parser.add_argument('--ingest-file', default='')
    parser.add_argument('--credential-id', default='')
    args = parser.parse_args(argv)
    # The runner applies an action.yml default only when the key is absent,
    # so an explicit empty string arrives here; restore the default.
    if not args.sarif_output:
        args.sarif_output = 'hailbytes-asm.sarif'

    if args.mode == 'trigger':
        return trigger(args)
    if args.mode == 'ingest':
        return ingest(args)
    print(f'::error::unknown mode {args.mode}')
    return 2


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
