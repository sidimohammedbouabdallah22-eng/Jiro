"""Build isolated diagnostic variants; never modify the selected WAF candidate.

FULL is a historical control, not a power-loss durability recommendation.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess


def replace_once(source, old, new):
    if source.count(old) != 1:
        raise ValueError('experiment_source_anchor_changed: ' + old)
    return source.replace(old, new)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    args = parser.parse_args()
    repo = Path(__file__).resolve().parents[1]
    out = args.out.resolve(strict=True)
    if out.parent != repo / 'artifacts' or not out.name.startswith('m4-commit-strategies-'):
        raise ValueError('isolated_artifact_directory_required')
    base = repo / 'artifacts/rule-candidate-m4-admin-tls-20261109/source'
    package = base.parent / 'openwaf-rule-candidate-linux-amd64.tar.gz'
    expected = 'd8414dc620a25eb5336c119a2b3a73cd96dc51be5629f7230c23c816cdecde64'
    if hashlib.sha256(package.read_bytes()).hexdigest() != expected:
        raise ValueError('selected_candidate_changed')
    files = ['go.mod', 'go.sum', 'third_party/coraza/go.mod',
             'internal/eventstore/store.go', 'internal/eventstore/export.go',
             'internal/eventcollector/collector.go']
    report = dict(completed=False, qualification_performed=False, selected_candidate_changed=False,
                  candidate_package_sha256=expected, variants=[],
                  base_source_sha256={p: hashlib.sha256((base/p).read_bytes()).hexdigest() for p in files})
    env = dict(os.environ, GOOS='linux', GOARCH='amd64', CGO_ENABLED='0')
    for variant, sync, window in [('delete-full-10', 'FULL', 10),
                                  ('delete-extra-10', 'EXTRA', 10),
                                  ('delete-extra-100', 'EXTRA', 100)]:
        target = out / variant
        target.mkdir()
        for name in files:
            dest = target/name
            dest.parent.mkdir(parents=True, exist_ok=True)
            source = (base/name).read_text(encoding='utf-8')
            if name in ('internal/eventstore/store.go', 'internal/eventcollector/collector.go'):
                source = replace_once(source, 'PRAGMA synchronous=FULL', 'PRAGMA synchronous='+sync)
            if name == 'internal/eventstore/store.go':
                source = replace_once(source, 'time.NewTimer(10 * time.Millisecond)',
                                      f'time.NewTimer({window} * time.Millisecond)')
            dest.write_text(source, encoding='utf-8', newline='\n')
        for name in ('main.go', 'io_pressure.go'):
            dest = target/'tools/eventstore-probe'/name
            dest.parent.mkdir(parents=True, exist_ok=True)
            source = (repo/'tools/eventstore-probe'/name).read_text(encoding='utf-8')
            if name == 'main.go':
                source = replace_once(source, 'type profile struct {',
                    'type profile struct {\n\tExperiment map[string]any `json:"experiment"`')
                source = replace_once(source, '\tresult.SeedCommitMax = store.Status().MaxCommitMilliseconds',
                    '\tresult.Experiment = map[string]any{"sender": store.ExperimentSettings(), "receiver": receiver.ExperimentSettings(), "window_ms": '+str(window)+'}\n\tresult.SeedCommitMax = store.Status().MaxCommitMilliseconds')
            dest.write_text(source, encoding='utf-8', newline='\n')
        for pkg, receiver in [('eventstore', 'Store'), ('eventcollector', 'Collector')]:
            # Read the actual live connections, not a new connection with defaults.
            original = (target/f'internal/{pkg}'/('store.go' if pkg=='eventstore' else 'collector.go')).read_text()
            if f'type {receiver} struct' not in original:
                raise ValueError('experiment_receiver_changed')
            overlay = f'''package {pkg}
func (s *{receiver}) ExperimentSettings() map[string]any {{
 var journal string
 var sync, page, pages int
 for query, value := range map[string]any{{"PRAGMA journal_mode": &journal, "PRAGMA synchronous": &sync, "PRAGMA page_size": &page, "PRAGMA max_page_count": &pages}} {{
  if err := s.db.QueryRow(query).Scan(value); err != nil {{ panic(err) }}
 }}
 if journal != "delete" || sync != {2 if sync=='FULL' else 3} || page != 4096 || pages != 32768 {{ panic("experiment effective settings mismatch") }}
 return map[string]any{{"journal_mode":journal,"synchronous":sync,"page_size":page,"max_page_count":pages}}
}}
'''
            (target/f'internal/{pkg}/experiment_probe.go').write_text(overlay, newline='\n')
        binary = target/'eventstore-probe-linux-amd64'
        with (target/'build.log').open('w') as log:
            subprocess.run(['go', 'build', '-mod=readonly', '-trimpath', '-o', str(binary), './tools/eventstore-probe'],
                           cwd=target, env=env, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=180)
        report['variants'].append(dict(name=variant, synchronization=sync, batch_window_ms=window,
            binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
            source_sha256={p.relative_to(target).as_posix():hashlib.sha256(p.read_bytes()).hexdigest()
                           for p in target.rglob('*') if p.is_file() and p.suffix in ('.go','.mod','.sum')}))
        (out/'build-result.json').write_text(json.dumps(report, indent=2)+'\n')
    if hashlib.sha256(package.read_bytes()).hexdigest() != expected:
        raise ValueError('selected_candidate_changed')
    report['completed'] = True
    (out/'build-result.json').write_text(json.dumps(report, indent=2)+'\n')
    print(out/'build-result.json')


if __name__ == '__main__':
    main()
