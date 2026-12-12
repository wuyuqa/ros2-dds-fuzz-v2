#!/usr/bin/env python3
"""Rerun one saved S1 pair/action-program capsule; never regenerate its input.

--verify audits persisted replay artifacts without starting ROS.
"""
import argparse
import json
import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'src'))
from r2f.campaign.replay import audit_replay, replay_cell
from r2f.campaign.runner import RUNTIME_BOUNDARIES
from r2f.modules.s1.discovery_fuzz import (
    audit_s1_disc_replay,
    is_s1_disc_capsule,
    is_s1_disc_replay_report,
    replay_s1_disc_capsule,
)
from r2f.modules.s2.runner import (
    audit_s2_replay,
    is_s2_capsule,
    is_s2_replay_report,
    replay_s2_capsule,
)
from r2f.modules.s3.runner import (
    audit_s3_replay,
    is_s3_capsule,
    is_s3_replay_report,
    replay_s3_capsule,
)
from r2f.modules.s4.runner import (
    audit_s4_replay,
    is_s4_capsule,
    is_s4_replay_report,
    replay_s4_capsule,
)
from r2f.modules.s5.runner import (
    audit_s5_replay,
    is_s5_capsule,
    is_s5_replay_report,
    replay_s5_capsule,
)
from r2f.modules.s6.runner import (
    audit_s6_replay,
    is_s6_capsule,
    is_s6_replay_report,
    replay_s6_capsule,
)
from r2f.modules.s8.runner import (
    audit_s8_replay,
    is_s8_capsule,
    is_s8_replay_report,
    replay_s8_capsule,
)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('capsule', nargs='?', type=Path)
    parser.add_argument('--output', '--output-dir', dest='output', type=Path)
    parser.add_argument('--domain', type=int)
    parser.add_argument('--runtime-boundary', choices=RUNTIME_BOUNDARIES, default=None,
                        help='execution route only; defaults to host, not evidence qualification')
    parser.add_argument('--episode-checkpoint', help='reconstruct a declared topology checkpoint in a fresh runtime before suffix actions; not DDS memory restoration')
    parser.add_argument('--verify', type=Path, metavar='REPLAY_REPORT', help='read-only artifact and comparison audit')
    parser.add_argument('--allow-dirty-source', action='store_true',
                        help='exploratory opt-in: allow dirty working tree while still checking behavior_tree_sha256 match')
    args = parser.parse_args(argv)
    if args.allow_dirty_source:
        os.environ['R2F_EXPLORATORY_ALLOW_DIRTY'] = '1'
    if args.verify:
        if (args.capsule is not None or args.output is not None or args.domain is not None
                or args.runtime_boundary is not None or args.episode_checkpoint is not None):
            parser.error('--verify cannot be combined with execution arguments')
        if is_s1_disc_replay_report(args.verify):
            result = audit_s1_disc_replay(args.verify)
        elif is_s2_replay_report(args.verify):
            result = audit_s2_replay(args.verify)
        elif is_s3_replay_report(args.verify):
            result = audit_s3_replay(args.verify)
        elif is_s4_replay_report(args.verify):
            result = audit_s4_replay(args.verify)
        elif is_s5_replay_report(args.verify):
            result = audit_s5_replay(args.verify)
        elif is_s6_replay_report(args.verify):
            result = audit_s6_replay(args.verify)
        elif is_s8_replay_report(args.verify):
            result = audit_s8_replay(args.verify)
        else:
            result = audit_replay(args.verify)
        code = 0 if result['valid'] else 2
    else:
        if args.capsule is None or args.output is None or args.domain is None:
            parser.error('execution requires capsule, --output and --domain')
        try:
            if is_s1_disc_capsule(args.capsule):
                result = replay_s1_disc_capsule(args.capsule, output_dir=args.output, domain_id=args.domain)
            elif is_s2_capsule(args.capsule):
                result = replay_s2_capsule(args.capsule, output_dir=args.output, domain_id=args.domain)
            elif is_s3_capsule(args.capsule):
                result = replay_s3_capsule(args.capsule, output_dir=args.output, domain_id=args.domain)
            elif is_s4_capsule(args.capsule):
                result = replay_s4_capsule(args.capsule, output_dir=args.output, domain_id=args.domain)
            elif is_s5_capsule(args.capsule):
                result = replay_s5_capsule(args.capsule, output_dir=args.output, domain_id=args.domain)
            elif is_s6_capsule(args.capsule):
                result = replay_s6_capsule(args.capsule, output_dir=args.output, domain_id=args.domain)
            elif is_s8_capsule(args.capsule):
                result = replay_s8_capsule(args.capsule, output_dir=args.output, domain_id=args.domain)
            else:
                result = replay_cell(args.capsule, output_dir=args.output, domain_id=args.domain,
                                     runtime_boundary=args.runtime_boundary or 'host',
                                     episode_checkpoint=args.episode_checkpoint)
        except (ValueError, OSError) as exc:
            result = {'status': 'fail_artifact', 'failure_reason': f'{type(exc).__name__}: {exc}', 'report_path': None}
        code = 0 if result['status'] == 'pass' else 2
    print(json.dumps(result, sort_keys=True, indent=2, ensure_ascii=False))
    return code


if __name__ == '__main__':
    raise SystemExit(main())
