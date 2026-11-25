"""Reconcile cold security-event captures without confusing retention with loss."""
from collections import Counter
import re


def assess_delivery(before, after, requests):
    gates=dict(baseline_reconciled=False, final_reconciled=False, retained_sender_delivered=False,
               receipt_history_preserved=False, new_sender_receiver_identical=False,
               acknowledgement_delta=False, exact_events=False, integrity=False)
    result=dict(passed=False,gates=gates,expected={},actual={})
    try:
        for capture in (before,after):
            if not re.fullmatch(r'[a-f0-9]{32}',capture['source_id']):return result
            for collection in ('sender','receiver'):
                for identifier,value in capture[collection].items():
                    if (not identifier or not re.fullmatch(r'[a-f0-9]{64}',value['digest'])
                            or type(value['occurrences']) is not int or value['occurrences']<1):return result
        def reconciled(capture):
            return (capture['foreign_sources']==0 and capture['outbox_records']==0
                    and capture['acked_records']==len(capture['receiver'])==capture['collector_totals']['records']
                    and capture['acked_occurrences']==sum(v['occurrences'] for v in capture['receiver'].values())
                    ==capture['collector_totals']['occurrences'])
        def matches(sender,receiver):
            return sender['digest']==receiver['digest'] and sender['occurrences']==receiver['occurrences']
        gates['baseline_reconciled']=reconciled(before)
        gates['final_reconciled']=reconciled(after) and before['source_id']==after['source_id']
        gates['integrity']=all(c[k]['quick_check']=='ok' for c in (before,after) for k in ('event_db','collector_db'))
        gates['retained_sender_delivered']=all(identifier in c['receiver'] and matches(value,c['receiver'][identifier])
            for c in (before,after) for identifier,value in c['sender'].items())
        gates['receipt_history_preserved']=all(identifier in after['receiver'] and value==after['receiver'][identifier]
                                              for identifier,value in before['receiver'].items())
        sender={key:value for key,value in after['sender'].items() if key not in before['sender']}
        receiver={key:value for key,value in after['receiver'].items() if key not in before['receiver']}
        gates['new_sender_receiver_identical']=(sender.keys()==receiver.keys()
            and all(matches(value,receiver[key]) for key,value in sender.items()))
        gates['acknowledgement_delta']=(after['acked_records']-before['acked_records']==len(sender)
            and after['acked_occurrences']-before['acked_occurrences']==sum(v['occurrences'] for v in sender.values()))
        expected=Counter(row['application']+':'+str(row['status']) for row in requests if row.get('security_refusal') is True)
        actual=Counter()
        for value in sender.values():actual[value['application']+':'+str(value['status'])]+=value['occurrences']
        gates['exact_events']=bool(expected) and expected==actual
        result.update(expected=dict(expected),actual=dict(actual))
    except (KeyError,ValueError,TypeError,AttributeError):return result
    result['passed']=all(gates.values())
    return result
