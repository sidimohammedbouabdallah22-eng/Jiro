"""Validate deployment-bound operator reviews and bounded live pilot-entry checks.

Review files are local operator attestations, not signatures or proof that a
human/physical-host test occurred. Hash binding prevents accidental substitution.
"""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import re
import sys
import time
import urllib.parse

import pilot

MAX_FILE = 4 << 20
MAX_BUNDLE = 32 << 20
MAX_REPORT_AGE = 3600
MAX_REVIEW_AGE = 30 * 86400
GATES = {
    'host_stability': {'continuous_availability_reviewed','endurance_passed','no_unresolved_platform_failure'},
    'capacity': {'representative_workload_passed','abuse_fairness_passed','headroom_accepted','event_accounting_exact'},
    'tls_identity': {'dns_verified','trusted_chain_verified','wrong_name_rejected','identity_configuration_reviewed'},
    'administrator_recovery': {'local_mfa_enforced','local_recovery_passed','recovery_credential_tested','credential_rotation_tested'},
    'business_recovery': {'waf_and_application_restore_passed','tls_and_factors_restored','upgrade_rollback_passed','restore_destination_reviewed'},
    'operator_alerts': {'fault_and_recovery_delivered','human_receipt_confirmed'},
    'offhost_supervision': {'sampler_and_watchdog_loss_detected','observer_host_verified','separate_failure_domain_confirmed'},
    'independent_review': {'external_reviewer','no_open_blocking_findings','engine_patch_maintenance_owned'},
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def pairs(items):
    result={}
    for key,value in items:
        if key in result: raise ValueError('duplicate_json_field')
        result[key]=value
    return result


def document(data):
    try:
        return json.loads(data.decode('utf-8'),object_pairs_hook=pairs,
                          parse_constant=lambda _: (_ for _ in ()).throw(ValueError('nonfinite_json')))
    except RecursionError as error: raise ValueError('json_nesting_exceeded') from error


def read(path):
    if path.is_symlink() or not path.is_file() or path.stat().st_size>MAX_FILE:
        raise ValueError('unsafe_or_oversized_file')
    with path.open('rb') as stream:
        data=stream.read(MAX_FILE+1)
    if len(data)>MAX_FILE: raise ValueError('oversized_file')
    return data


def text(value,limit=200):
    return isinstance(value,str) and 0<len(value.strip())<=limit and 'replace' not in value.casefold() and not any(ord(c)<32 for c in value)


def digest_value(value):
    return isinstance(value,str) and bool(re.fullmatch(r'[a-f0-9]{64}',value)) and value!='0'*64


def origin(value):
    if not isinstance(value,str) or any(ord(c)<=32 for c in value): raise ValueError('invalid_origin')
    pilot.url(value)
    parsed=urllib.parse.urlsplit(value)
    if parsed.scheme!='https' or parsed.path not in ('','/'):
        raise ValueError('https_origin_required')
    # Access .port to reject malformed/out-of-range ports too.
    host=parsed.hostname.lower();host='['+host+']' if ':' in host else host
    return 'https://'+host+(':'+str(parsed.port) if parsed.port not in (None,443) else '')


def collector_scope(config):
    return {key:value for key,value in config.items() if key!='readiness'}


def binding(plan,config):
    return pilot.digest(dict(deployment={key:value for key,value in plan.items() if key!='evidence'},collector=collector_scope(config)))


def load_plan(path):
    raw=read(path);plan=document(raw)
    required={'schema','deployment_id','operator','scope','package_sha256','server_sha256','policy_sha256',
              'policy_revision','host','management_origin','applications','oidc_issuer','alert_destination_id','observer','evidence'}
    if set(plan)!=required or type(plan['schema']) is not int or plan['schema']!=1:
        raise ValueError('invalid_deployment_plan')
    if not re.fullmatch(r'[a-zA-Z0-9_-]{1,64}',plan['deployment_id']) or not text(plan['operator']):
        raise ValueError('invalid_deployment_identity')
    if plan['scope'] not in ['deployment','lab','synthetic']: raise ValueError('invalid_plan_scope')
    for name in ['package_sha256','server_sha256','policy_sha256']:
        if not digest_value(plan[name]): raise ValueError('concrete_artifact_digest_required')
    if type(plan['policy_revision']) is not int or plan['policy_revision']<1: raise ValueError('invalid_policy_revision')
    if set(plan['host'])!={'name','identity_sha256','failure_domain'} or not text(plan['host']['name']):
        raise ValueError('invalid_host_subject')
    if set(plan['observer'])!={'identity_sha256','failure_domain'}: raise ValueError('invalid_observer_subject')
    for subject in [plan['host'],plan['observer']]:
        if not digest_value(subject['identity_sha256']) or not text(subject['failure_domain']):
            raise ValueError('concrete_host_identity_required')
    origin(plan['management_origin'])
    if plan['oidc_issuer']:
        pilot.url(plan['oidc_issuer'])
        if urllib.parse.urlsplit(plan['oidc_issuer']).scheme!='https': raise ValueError('https_issuer_required')
    if not text(plan['alert_destination_id']): raise ValueError('alert_destination_required')
    if not isinstance(plan['applications'],list) or not 1<=len(plan['applications'])<=8: raise ValueError('invalid_application_set')
    ids=set();origins=set()
    for app in plan['applications']:
        if set(app)!={'application_id','origin'} or not re.fullmatch(r'[a-zA-Z0-9_-]{1,64}',app['application_id']):
            raise ValueError('invalid_application_subject')
        address=origin(app['origin'])
        if app['application_id'] in ids or address in origins: raise ValueError('duplicate_application_subject')
        ids.add(app['application_id']);origins.add(address)
    if not isinstance(plan['evidence'],dict) or set(plan['evidence'])-set(GATES): raise ValueError('invalid_evidence_set')
    return plan,sha(raw)


def referenced(base,reference,budget=None):
    if not isinstance(reference,dict) or set(reference)!={'path','sha256'} or not digest_value(reference['sha256']):
        raise ValueError('invalid_evidence_reference')
    relative=Path(reference['path'])
    if relative.is_absolute() or '..' in relative.parts or relative.suffix.lower() not in ['.json','.md','.txt','.pdf']:
        raise ValueError('unsafe_evidence_reference')
    candidate=base/relative
    if not candidate.resolve().is_relative_to(base.resolve()): raise ValueError('unsafe_evidence_reference')
    # Disallow linked components, including links whose target remains in-base.
    if any(part.is_symlink() for part in [candidate,*candidate.parents] if part!=base.parent):
        raise ValueError('linked_evidence_reference')
    if budget is not None and (budget[0]>=MAX_BUNDLE or candidate.stat().st_size>MAX_BUNDLE-budget[0]):
        raise ValueError('evidence_bundle_too_large')
    data=read(candidate)
    if budget is not None:
        budget[0]+=len(data)
        if budget[0]>MAX_BUNDLE: raise ValueError('evidence_bundle_too_large')
    if sha(data)!=reference['sha256']: raise ValueError('evidence_digest_changed')
    return candidate,data


def review_gate(name,plan,scope_hash,base,now,budget):
    if name not in plan['evidence']: return 'review_missing'
    try:
        path,raw=referenced(base,plan['evidence'][name],budget);record=document(raw)
        expected={'schema','gate','scope','deployment_sha256','observed_at','reviewed_by','review_reference','observations','blocking_findings','attachments'}
        if set(record)!=expected or type(record['schema']) is not int or record['schema']!=1 or record['gate']!=name: return 'invalid_review_record'
        if record['scope']!='deployment': return 'review_is_not_deployment_evidence'
        if record['deployment_sha256']!=scope_hash: return 'review_subject_changed'
        stamp=record['observed_at']
        if type(stamp) not in [int,float] or not math.isfinite(stamp) or not 0<=now-stamp<=MAX_REVIEW_AGE: return 'review_stale_or_future'
        if not text(record['reviewed_by']) or not text(record['review_reference'],1000): return 'review_identity_missing'
        if name=='independent_review' and record['reviewed_by'].strip().casefold()==plan['operator'].strip().casefold(): return 'independent_reviewer_required'
        if record['blocking_findings']!=[]: return 'blocking_findings_open'
        checks=GATES[name] | ({'provider_outage_recovery_passed'} if name=='administrator_recovery' and plan['oidc_issuer'] else set())
        if not isinstance(record['observations'],dict) or set(record['observations'])!=checks or not all(value is True for value in record['observations'].values()):
            return 'required_observations_missing'
        if not isinstance(record['attachments'],list) or not 1<=len(record['attachments'])<=8: return 'review_attachments_missing'
        for reference in record['attachments']:
            attachment,content=referenced(path.parent,reference,budget)
            if attachment.suffix.lower()=='.json':
                summary=document(content)
                for facts in [summary,summary.get('drill',{})] if isinstance(summary,dict) else []:
                    if not isinstance(facts,dict): continue
                    if (facts.get('scope') in ['lab','synthetic'] or facts.get('qualification_performed') is False
                        or facts.get('actual_deployment_qualified') is False): return 'attachment_is_not_deployment_evidence'
                    if facts.get('passed') is False or facts.get('evidence_valid') is False: return 'attachment_reports_failure'
                    rejected={'host_stability':['platform_stability_qualified'],'capacity':['capacity_qualification'],
                        'operator_alerts':['real_operator_delivery_qualified'],'offhost_supervision':['offhost_supervision_qualified'],
                        'independent_review':['independent_external_review_complete']}.get(name,[])
                    if any(facts.get(key) is False for key in rejected): return 'attachment_disclaims_required_gate'
                    if name=='capacity' and facts.get('functional_only') is True: return 'attachment_is_functional_only'
        return None
    except (OSError,ValueError,TypeError,KeyError,AttributeError):
        return 'review_file_invalid_or_changed'


def assess(plan,plan_hash,config,base,now,live=False):
    scope_hash=binding(plan,config);gates={}
    def gate(name,reason): gates[name]=dict(ok=reason is None,reason=reason)
    gate('deployment_scope',None if plan['scope']=='deployment' else 'lab_or_synthetic_plan')
    matched=(config['schema']==2 and config['pilot_id']==plan['deployment_id'] and config['owner']==plan['operator']
             and config['host']==plan['host']['name'] and origin(config['management_url'])==origin(plan['management_origin'])
             and config.get('oidc_issuer','')==plan['oidc_issuer'] and config['policy_revision']==plan['policy_revision']
             and set(config['application_ids'])=={app['application_id'] for app in plan['applications']})
    canary_origins={origin(urllib.parse.urlunsplit((*urllib.parse.urlsplit(item['url'])[:2],'','',''))) for item in config['canaries']}
    matched=matched and canary_origins=={origin(item['origin']) for item in plan['applications']}
    gate('collector_subject',None if matched else 'collector_does_not_match_deployment')
    different=(plan['observer']['identity_sha256']!=plan['host']['identity_sha256'] and
               plan['observer']['failure_domain']!=plan['host']['failure_domain'])
    gate('observer_separation',None if different else 'observer_shares_host_or_failure_domain')
    budget=[0]
    for name in GATES: gate(name,review_gate(name,plan,scope_hash,base,now,budget))
    offline_ready=all(item['ok'] for item in gates.values())
    live_ok=False;live_checks={}
    if live and offline_ready:
        try:
            healthy,detail=pilot.bounded_probe(config);live_ok=healthy is True
            for name,result in detail.get('checks',{}).items():
                category='business_canary' if name.startswith('canary_') else name
                if category in {'monitoring_credential','gateway_health','metrics','deployed_applications','business_canary','identity_provider','collector_deadline','collector_configuration','collector_worker'}:
                    live_checks[category]=live_checks.get(category,True) and result.get('ok') is True
        except Exception: live_ok=False
    gate('live_probes',None if live_ok else ('live_probe_failed' if live and offline_ready else 'live_probes_not_run'))
    return dict(schema=1,kind='deployment-preflight',generated_at=now,expires_at=now+MAX_REPORT_AGE,
        plan_sha256=plan_hash,deployment_sha256=scope_hash,collector_sha256=pilot.digest(collector_scope(config)),
        ready_for_pilot=offline_ready and live_ok,offline_reviews_ready=offline_ready,gates=gates,
        live_checks=live_checks,
        production_ready=False,pilot_started=False,review_trust='local-operator-attestations-not-independently-authenticated')


def entry_integrity(config):
    reference=config['readiness'];plan_path=Path(reference['plan_file']);report_path=Path(reference['report_file'])
    plan_raw=read(plan_path);report_raw=read(report_path)
    if sha(plan_raw)!=reference['plan_sha256'] or sha(report_raw)!=reference['report_sha256']:
        raise ValueError('entry_reference_changed')
    plan,plan_hash=load_plan(plan_path);report=document(report_raw)
    if not isinstance(report,dict): raise ValueError('invalid_entry_report')
    if (report.get('schema')!=1 or report.get('kind')!='deployment-preflight' or report.get('ready_for_pilot') is not True
        or report.get('production_ready') is not False or report.get('pilot_started') is not False
        or report.get('plan_sha256')!=plan_hash or report.get('deployment_sha256')!=binding(plan,config)
        or report.get('collector_sha256')!=pilot.digest(collector_scope(config))):
        raise ValueError('entry_report_not_applicable')
    budget=[0]
    for reference in plan['evidence'].values():
        path,raw=referenced(plan_path.parent,reference,budget);record=document(raw)
        for attachment in record['attachments']: referenced(path.parent,attachment,budget)
    return plan,report


def require_entry(config,now):
    plan,report=entry_integrity(config)
    stamp=report['generated_at'];expiry=report['expires_at']
    if (type(stamp) not in [int,float] or type(expiry) not in [int,float] or not math.isfinite(stamp)
        or not math.isfinite(expiry) or not 0<=now-stamp<=MAX_REPORT_AGE or not stamp<expiry<=stamp+MAX_REPORT_AGE or now>expiry):
        raise ValueError('fresh_preflight_required')
    current=assess(plan,report['plan_sha256'],config,Path(config['readiness']['plan_file']).parent,now)
    if not current['offline_reviews_ready']: raise ValueError('deployment_reviews_no_longer_ready')
    if (not isinstance(report.get('gates'),dict) or set(report['gates'])!=set(current['gates'])
        or not all(isinstance(item,dict) and item.get('ok') is True for item in report['gates'].values())):
        raise ValueError('entry_gates_incomplete')
    # Recheck live health at entry rather than trusting a copied success flag.
    # The database must not be created if the selected deployment changed.
    if pilot.bounded_probe(config)[0] is not True:
        raise ValueError('current_live_probes_failed')
    return dict(report_sha256=config['readiness']['report_sha256'],deployment_sha256=report['deployment_sha256'],recorded_at=now)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plan',type=Path,required=True);parser.add_argument('--manifest',type=Path,required=True)
    parser.add_argument('--out',type=Path);parser.add_argument('--live',action='store_true');parser.add_argument('--binding-only',action='store_true')
    args=parser.parse_args();plan,plan_hash=load_plan(args.plan);config=pilot.load_manifest(args.manifest)
    if args.binding_only: print(binding(plan,config));return 0
    result=assess(plan,plan_hash,config,args.plan.parent,time.time(),live=args.live)
    if args.out:
        descriptor=os.open(args.out,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
        with os.fdopen(descriptor,'w',encoding='utf-8') as output: json.dump(result,output,indent=2);output.write('\n')
    print(json.dumps(result,indent=2));return 0 if result['ready_for_pilot'] else 1


if __name__=='__main__':
    try:raise SystemExit(main())
    except (OSError,ValueError,TypeError,KeyError,AttributeError):
        print('Deployment preflight input invalid; inspect the plan and bounded evidence references.',file=sys.stderr)
        raise SystemExit(2)
