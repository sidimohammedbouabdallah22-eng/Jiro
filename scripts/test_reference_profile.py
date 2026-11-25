import unittest

from m4_reference_profile_guest import acceptable,p95,security_refusal


class ProfileAcceptance(unittest.TestCase):
    def test_response_side_block_is_a_security_refusal(self):
        self.assertTrue(security_refusal(403,b'Response blocked by security policy\n',None))

    def test_upstream_403_is_not_a_waf_security_event(self):
        self.assertFalse(security_refusal(403,b'<html>Application CSRF refusal</html>',None))
        self.assertTrue(security_refusal(403,b'Request blocked by security policy\n',None))
        self.assertTrue(security_refusal(429,b'Client rate limit', '1'))
        self.assertFalse(security_refusal(503,b'Application unavailable',None))

    def test_small_sample_percentile_does_not_hide_the_slow_request(self):
        self.assertEqual(p95([100,11000]),11000)

    def test_missing_workflows_or_invalid_responses_cannot_pass(self):
        navigation=[dict(role='navigation',valid=True,duration_ms=100)]
        uploads=[dict(passed=True,duration_ms=200)]
        self.assertTrue(acceptable(navigation,uploads))
        self.assertFalse(acceptable([],uploads))
        self.assertFalse(acceptable(navigation,[]))
        self.assertFalse(acceptable(navigation,[dict(passed=False,duration_ms=200)]))
        self.assertFalse(acceptable([*navigation,dict(role='attack',valid=False)],uploads))

    def test_latency_budgets_are_required_even_with_successful_statuses(self):
        uploads=[dict(passed=True,duration_ms=200)]
        self.assertFalse(acceptable([dict(role='navigation',valid=True,duration_ms=2001)],uploads))
        self.assertFalse(acceptable([dict(role='navigation',valid=True,duration_ms=100)],
            [dict(passed=True,duration_ms=10001)]))


if __name__=='__main__':unittest.main()
