"""Build bounded DELETE/EXTRA and PERSIST/EXTRA diagnostic copies of M4 core.

No production settings, dependency pins, deadlines or batch sizes are changed.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess

BASE = 'rule-candidate-m4-connection-policy-20261114'
PACKAGE_SHA = '321ef2cb18811b6f5c85d412c12fa68ad1f5f9061701b2b1b92187bcfd8446d0'
MODES = ('delete', 'persist')


def once(source, old, new):
    if source.count(old) != 1:
        raise ValueError('journal_experiment_source_anchor_changed: ' + old)
    return source.replace(old, new)


def core_overlay(source, package, mode):
    if mode not in MODES:
        raise ValueError('bounded_journal_mode_required')
    receiver = 'Store' if package == 'eventstore' else 'Collector'
    source = once(source, f'type {receiver} struct {{',
                  f'type {receiver} struct {{\n experimentCommits experimentCounter')
    source = once(source, 'PRAGMA journal_mode=DELETE', 'PRAGMA journal_mode='+mode.upper())
    source = once(source, 'journalMode != "delete"', f'journalMode != "{mode}"')
    source = once(source, 'requires DELETE journaling', 'requires '+mode.upper()+' journaling')
    if package == 'eventstore':
        source = once(source, '\tif err = s.commit(tx); err != nil {',
                      '\texperimentCommitStart := time.Now()\n\tif err = s.commit(tx); err != nil {')
        source = once(source, '\ts.rows.Store(count)',
                      '\ts.experimentCommits.observe(time.Since(experimentCommitStart))\n\ts.rows.Store(count)')
    elif '\treturn tx.Commit()\n' in source:
        source = once(source, '\treturn tx.Commit()', '''
 experimentCommitStart := time.Now()
 if err := tx.Commit(); err != nil { return err }
 c.experimentCommits.observe(time.Since(experimentCommitStart))
 return nil''')
    else:
        commit = '\tif err := tx.Commit(); err != nil {\n\t\treturn err\n\t}'
        source = once(source, commit, '\texperimentCommitStart := time.Now()\n'+commit+
                      '\n\tc.experimentCommits.observe(time.Since(experimentCommitStart))')
    return source


def settings_overlay(package, receiver, mode):
    return f'''package {package}
import ("sync/atomic"; "time")
type experimentCounter struct {{ count atomic.Uint64; max atomic.Int64 }}
func (c *experimentCounter) observe(d time.Duration) {{
 c.count.Add(1)
 for old := c.max.Load(); int64(d)>old; old=c.max.Load() {{ if c.max.CompareAndSwap(old,int64(d)) {{break}} }}
}}
func (s *{receiver}) ExperimentSettings() map[string]any {{
 var journal string
 var sync, page, pages, limit int
 for query, value := range map[string]any{{"PRAGMA journal_mode": &journal,"PRAGMA synchronous":&sync,"PRAGMA page_size":&page,"PRAGMA max_page_count":&pages,"PRAGMA journal_size_limit":&limit}} {{
  if err := s.db.QueryRow(query).Scan(value); err != nil {{ panic(err) }}
 }}
 if journal!="{mode}" || sync!=3 || page!=4096 || pages!=32768 || limit!=1048576 {{ panic("journal experiment effective settings mismatch") }}
 stats:=s.db.Stats()
 return map[string]any{{"journal_mode":journal,"synchronous":sync,"page_size":page,"max_page_count":pages,"journal_size_limit":limit,"successful_commits":s.experimentCommits.count.Load(),"commit_call_max_ns":s.experimentCommits.max.Load(),"connection_wait_count":stats.WaitCount,"connection_wait_ns":int64(stats.WaitDuration)}}
}}
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--trace-profile', action='store_true', help='Build only the 3500-record profile for separate sync-count diagnostics')
    args = parser.parse_args()
    repo = Path(__file__).resolve().parents[1]
    out = args.out.resolve(strict=True)
    if out.parent != repo/'artifacts' or not out.name.startswith('m4-journal-experiment-'):
        raise ValueError('isolated_journal_artifact_directory_required')
    base = repo/'artifacts'/BASE/'source'
    package = base.parent/'openwaf-rule-candidate-linux-amd64.tar.gz'
    if hashlib.sha256(package.read_bytes()).hexdigest() != PACKAGE_SHA:
        raise ValueError('frozen_candidate_package_changed')
    identities = json.loads((base.parent/'source-identity.json').read_text())['source_sha256']
    names = ['go.mod','go.sum','third_party/coraza/go.mod',
             'tools/eventstore-probe/main.go','tools/eventstore-probe/io_pressure.go',
             'tools/eventstore-probe/main_test.go']
    for pkg in ['eventstore','eventcollector','sqlitepolicy']:
        names += [p.relative_to(base).as_posix() for p in sorted((base/'internal'/pkg).glob('*.go'))]
    for name in names:
        if hashlib.sha256((base/name).read_bytes()).hexdigest() != identities[name]:
            raise ValueError('frozen_candidate_source_changed: '+name)
    report = dict(completed=False,qualification_performed=False,selected_candidate_changed=False,
                  profile_seeds=[3500] if args.trace_profile else [3500,10000],
                  candidate_package_sha256=PACKAGE_SHA,variants=[],
                  base_source_sha256={name:identities[name] for name in names})
    for mode in MODES:
        target = out/(mode+'-extra-10')
        target.mkdir()
        for name in names:
            source = (base/name).read_text(encoding='utf-8')
            if name in ['internal/eventstore/store.go','internal/eventcollector/collector.go']:
                source = core_overlay(source,name.split('/')[1],mode)
            elif name == 'internal/sqlitepolicy/connection.go':
                source = once(source, '\treturn conn, nil', '''
 if _,err := query.ExecContext(ctx,"PRAGMA journal_mode='''+mode.upper()+'''",nil); err!=nil {return nil,err}
 if _,err := query.ExecContext(ctx,"PRAGMA journal_size_limit=1048576",nil); err!=nil {return nil,err}
 return conn, nil''')
            elif name.endswith('/durability_test.go'):
                if source.count('mode != "delete"') != 2:
                    raise ValueError('effective_mode_test_anchor_changed')
                source = source.replace('mode != "delete"',f'mode != "{mode}"')
            elif name == 'tools/eventstore-probe/main.go':
                if args.trace_profile:
                    source=once(source,'range []int{3500, 10000}','range []int{3500}')
                source = once(source,'type profile struct {','type profile struct {\n ExperimentStart map[string]any `json:"experiment_start"`\n ExperimentEnd map[string]any `json:"experiment_end"`\n JournalFiles map[string]int64 `json:"journal_files_before_close"`')
                source = once(source,'\tresult.SeedCommitMax = store.Status().MaxCommitMilliseconds',
                              '\tresult.ExperimentStart=map[string]any{"sender":store.ExperimentSettings(),"receiver":receiver.ExperimentSettings()}\n\tresult.SeedCommitMax = store.Status().MaxCommitMilliseconds')
                source = once(source,'\tresult.Drained = err == nil', '''
 result.ExperimentEnd=map[string]any{"sender":store.ExperimentSettings(),"receiver":receiver.ExperimentSettings()}
 result.JournalFiles=map[string]int64{}
 for _,name:=range []string{"events.db-journal","collector.db-journal"} {
  info,e:=os.Stat(filepath.Join(root,name)); if e==nil {result.JournalFiles[name]=info.Size()} else if !errors.Is(e,os.ErrNotExist) {panic(e)}
 }
 result.Drained = err == nil''')
            dest = target/name
            dest.parent.mkdir(parents=True,exist_ok=True)
            dest.write_text(source,encoding='utf-8',newline='\n')
        for pkg, receiver in [('eventstore','Store'),('eventcollector','Collector')]:
            (target/f'internal/{pkg}/experiment_probe.go').write_text(settings_overlay(pkg,receiver,mode),newline='\n')
        subprocess.run(['gofmt','-w','internal','tools/eventstore-probe'],cwd=target,check=True,timeout=30)
        if not args.trace_profile:
            with (target/'windows-persistence-tests.log').open('w') as log:
                subprocess.run(['go','test','./internal/...','./tools/...'],cwd=target,stdout=log,stderr=subprocess.STDOUT,check=True,timeout=180)
        binary = target/'eventstore-probe-linux-amd64'
        with (target/'build.log').open('w') as log:
            subprocess.run(['go','build','-mod=readonly','-trimpath','-o',str(binary),'./tools/eventstore-probe'],cwd=target,
                           env=dict(os.environ,GOOS='linux',GOARCH='amd64',CGO_ENABLED='0'),stdout=log,stderr=subprocess.STDOUT,check=True,timeout=180)
        report['variants'].append(dict(name=target.name,journal_mode=mode,synchronous=3,journal_size_limit=1048576,
            binary_sha256=hashlib.sha256(binary.read_bytes()).hexdigest(),
            source_sha256={p.relative_to(target).as_posix():hashlib.sha256(p.read_bytes()).hexdigest() for p in target.rglob('*') if p.is_file() and p.suffix in ['.go','.mod','.sum']}))
        (out/'build-result.json').write_text(json.dumps(report,indent=2)+'\n')
    report['completed'] = True
    if hashlib.sha256(package.read_bytes()).hexdigest()!=PACKAGE_SHA:
        raise ValueError('frozen_candidate_package_changed')
    (out/'build-result.json').write_text(json.dumps(report,indent=2)+'\n')
    print(out/'build-result.json')


if __name__ == '__main__':
    main()
