import copy
import unittest
from reference_event_accounting import assess_delivery


def fixture():
    historical={str(i):dict(digest='a'*64,occurrences=1) for i in range(6)}
    before=dict(source_id='a'*32,sender={},receiver=historical,foreign_sources=0,outbox_records=0,
                acked_records=6,acked_occurrences=6,collector_totals=dict(records=6,occurrences=6),
                event_db=dict(quick_check='ok'),collector_db=dict(quick_check='ok'))
    after=copy.deepcopy(before)
    for i in range(2):
        key='new'+str(i)
        after['sender'][key]=dict(digest='b'*64,occurrences=1,application='dolibarr',status=403)
        after['receiver'][key]=dict(digest='b'*64,occurrences=1)
    after.update(acked_records=8,acked_occurrences=8,collector_totals=dict(records=8,occurrences=8))
    rows=[dict(application='dolibarr',status=403,security_refusal=True) for _ in range(2)]
    return before,after,rows


class DeliveryAccounting(unittest.TestCase):
    def test_expired_local_rows_do_not_erase_acknowledged_receipts(self):
        result=assess_delivery(*fixture())
        self.assertTrue(result['passed'],result)
        self.assertEqual(result['actual'],{'dolibarr:403':2})

    def test_lost_changed_extra_or_unacknowledged_records_fail(self):
        for field in ['lost','changed','extra','unacknowledged','historical_loss','foreign','outbox','occurrences']:
            before,after,rows=fixture()
            if field=='lost':del after['receiver']['new0']
            elif field=='changed':after['receiver']['new0']['digest']='c'*64
            elif field=='extra':after['receiver']['extra']=dict(digest='d'*64,occurrences=1)
            elif field=='unacknowledged':after['acked_records']=7
            elif field=='historical_loss':del after['receiver']['0']
            elif field=='foreign':after['foreign_sources']=1
            elif field=='outbox':after['outbox_records']=1
            else:after['receiver']['new0']['occurrences']=2
            with self.subTest(field=field):self.assertFalse(assess_delivery(before,after,rows)['passed'])

    def test_wrong_source_status_totals_or_integrity_fail(self):
        for field in ['source','status','baseline','integrity']:
            before,after,rows=fixture()
            if field=='source':after['source_id']='b'*32
            elif field=='status':rows[0]['status']=429
            elif field=='baseline':before['acked_records']=5
            else:after['collector_db']['quick_check']='corrupt'
            with self.subTest(field=field):self.assertFalse(assess_delivery(before,after,rows)['passed'])

    def test_preexisting_receipt_cannot_be_counted_as_new_delivery(self):
        before,after,rows=fixture()
        before['receiver']['new0']=after['receiver']['new0']
        before.update(acked_records=7,acked_occurrences=7,collector_totals=dict(records=7,occurrences=7))
        self.assertFalse(assess_delivery(before,after,rows)['passed'])


if __name__=='__main__':unittest.main()
