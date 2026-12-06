#!/usr/bin/env python3
"""Bounded read-only CDB-GAUP-002 run-count evidence. Never authorizes execution."""
import argparse
import json
import subprocess
import time
from datetime import datetime, timedelta, timezone

# Immutable IDs verified in the destination account on 2026-12-06.
SCOPE = {
    1153718081: 'CYBERDUDEBIVASH-THREAT-INTEL-PLATFORM',
    1216849478: 'cyberdudebivash-blog',
    1199805918: 'cyberdudebivash-ai-security-hub',
    1144050704: 'CYBERDUDEBIVASH-ENTERPRISE-PRODUCTION',
    1341095156: 'CYBERDUDEBIVASH-SENTINEL-APEX',
    1321330450: 'CYBERDUDEBIVASH-SENTINEL-APEX-ACADEMY',
    1306745374: 'cyberdudebivash-tools-store',
    1330510694: 'CYBERDUDEBIVASH-TRUSTX-IDENTITY-THREAT-DEFENSE',
}
OWNER = 'cdbsentinelapex'
DAILY, HOURLY, WARN, CONTAIN = 60, 10, 30, 48
MAX_SECONDS = 90


def stamp(t):
    return t.astimezone(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def gh_get(path, fields, timeout):
    cmd = ['gh', 'api', '--hostname', 'github.com', '-X', 'GET', path]
    for key, value in fields.items():
        cmd.extend(['-f', f'{key}={value}'])
    # No shell, no token values in arguments or output; existing gh auth only.
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=False)
    if r.returncode:
        raise ValueError('github_get_failed')
    def unique(pairs):
        out = {}
        for k, v in pairs:
            if k in out:
                raise ValueError('duplicate_json_key')
            out[k] = v
        return out
    return json.loads(r.stdout, object_pairs_hook=unique)


def count(body):
    if not isinstance(body, dict):
        raise ValueError('invalid_count_response')
    n = body.get('total_count')
    runs = body.get('workflow_runs')
    if type(n) is not int or n < 0 or not isinstance(runs, list) or len(runs) != min(n, 1):
        raise ValueError('invalid_count_response')
    return n


def assess(rows, candidate_runs):
    if type(candidate_runs) is not int or not 0 <= candidate_runs <= HOURLY:
        raise ValueError('candidate_runs must be an integer between 0 and 10')
    if set(rows) != set(SCOPE):
        return {'state': 'HOLD_INCOMPLETE_SCOPE', 'authorized_new_runs': 0}
    for v in rows.values():
        if not isinstance(v, dict) or any(type(v.get(k)) is not int or v[k] < 0 for k in ('day', 'hour')) or v['hour'] > v['day']:
            return {'state': 'HOLD_INVALID_COUNTS', 'authorized_new_runs': 0}
    day = sum(v['day'] for v in rows.values())
    hour = sum(v['hour'] for v in rows.values())
    pd, ph = day + candidate_runs, hour + candidate_runs
    state = ('HOLD_CEILING' if pd >= DAILY or ph >= HOURLY else
             'HOLD_CONTAINMENT' if pd >= CONTAIN else
             'HOLD_WARNING_REVIEW' if pd >= WARN else 'BELOW_WARNING_NOT_ADMISSION')
    return {'state': state, 'day': day, 'hour': hour, 'projected_day': pd, 'projected_hour': ph,
            'candidate_runs': candidate_runs, 'authorized_new_runs': 0}


def collect(get=gh_get, *, now=None, candidate_runs=0, clock=time.monotonic):
    now = now or datetime.now(timezone.utc)
    if now.tzinfo is None:
        raise ValueError('timezone required')
    if type(candidate_runs) is not int or not 0 <= candidate_runs <= HOURLY:
        raise ValueError('invalid candidate count')
    end = clock() + MAX_SECONDS
    rows, failures = {}, {}
    requests = 0
    def request(path, fields):
        nonlocal requests
        remaining = end - clock()
        if remaining <= 0:
            raise TimeoutError('snapshot_deadline')
        requests += 1
        return get(path, fields, min(8, remaining))
    for rid, name in SCOPE.items():
        full = f'{OWNER}/{name}'
        try:
            meta = request(f'repositories/{rid}', {})
            if (not isinstance(meta, dict) or type(meta.get('id')) is not int or meta['id'] != rid
                    or str(meta.get('full_name', '')).casefold() != full.casefold()
                    or meta.get('archived') is not False):
                raise ValueError('repository_identity_mismatch')
            values = []
            for hours in (24, 1):
                data = request(f'repos/{full}/actions/runs', {'created': f'{stamp(now-timedelta(hours=hours))}..{stamp(now)}', 'per_page': '1'})
                values.append(count(data))
            if values[1] > values[0]:
                raise ValueError('inconsistent_windows')
            rows[rid] = {'day': values[0], 'hour': values[1]}
        except (ValueError, TypeError, OSError, TimeoutError, subprocess.SubprocessError):
            # Don't expose subprocess diagnostics (may contain credentials).
            failures[rid] = 'identity_or_count_unavailable'
            if clock() >= end:
                break
    verdict = assess(rows, candidate_runs)
    return {'as_of_utc': stamp(now), 'scope': 'eight migrated repositories only', 'expected_repos': len(SCOPE),
            'complete_repos': len(rows), 'requests': requests, 'rows': rows, 'failures': failures,
            'excluded_or_other_account_activity': 'not_measured',
            'provider_eligibility': 'not_verified', 'billing_capacity': 'not_verified',
            'exclusive_writer': 'not_verified', 'execution_authority': 'not_granted', **verdict}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--candidate-runs', type=int, default=0, choices=range(11), help='Projected workflow runs, including CI/SAST fan-out (not runner jobs)')
    args = parser.parse_args()
    report = collect(candidate_runs=args.candidate_runs)
    print(json.dumps(report, indent=2, sort_keys=True))
    # Evidence collector, not a release gate: never return a dispatch admission.
    return 2 if report['state'].startswith('HOLD') else 0

if __name__ == '__main__':
    raise SystemExit(main())
