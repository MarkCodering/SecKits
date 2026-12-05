import copy
import datetime as dt
import importlib.util
import pathlib
import unittest

spec = importlib.util.spec_from_file_location('gate', pathlib.Path(__file__).resolve().parents[1] / 'scripts/check_adoption.py')
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)
NOW = dt.datetime(2026,12,5,5,30,tzinfo=dt.timezone.utc)
REV = 'a'*40


def fixture():
    t = NOW.isoformat()
    return dict(policy_version=gate.POLICY['version'], revision=REV, reviewed_at=t, author='engineer', profile='standard', scope='fixture only', threat_model='fixture', residual_risk='fixture', migration_rollback='fixture', uses=[dict(purpose='aead',algorithm='AES-256-GCM',location='fixture',provider='fixture',provider_version='1.2.3',parameters='fixture',protocol_context='fixture')], packages=[dict(ecosystem='PyPI',name='fixture',version='1.2.3')], reviews={k:dict(status='clear',checked_at=t,urls=['https://example.com/test'],finding='synthetic fixture') for k in gate.POLICY['required_reviews']}, controls={k:dict(status='pass',evidence='synthetic fixture') for k in gate.POLICY['required_controls']}, approval=dict(reviewer='security-owner',revision=REV,status='approved',approved_at=t,reference='fixture'))


class TestGate(unittest.TestCase):
    def check(self, r, clean=True, query=lambda p: []):
        return gate.validate(r, REV, clean, NOW, query)
    def test_eligible(self): self.assertEqual(self.check(fixture()), [])
    def test_dirty(self): self.assertTrue(self.check(fixture(),False))
    def test_wrong_revision(self):
        r=fixture();r['revision']='b'*40;self.assertTrue(self.check(r))
    def test_unapproved_algorithm(self):
        r=fixture();r['uses'][0]['algorithm']='RC4';self.assertTrue(self.check(r))
    def test_wrong_purpose(self):
        r=fixture();r['uses'][0]['purpose']='signature';self.assertTrue(self.check(r))
    def test_high_profile(self):
        r=fixture();r['profile']='high';r['uses'][0]['algorithm']='ChaCha20-Poly1305';self.assertTrue(self.check(r))
    def test_stale(self):
        r=fixture();r['reviews']['cryptanalysis']['checked_at']='2026-12-01T00:00:00Z';self.assertTrue(self.check(r))
    def test_missing_control(self):
        r=fixture();del r['controls']['randomness_and_nonce'];self.assertTrue(self.check(r))
    def test_self_approval(self):
        r=fixture();r['approval']['reviewer']='Engineer';self.assertTrue(self.check(r))
    def test_vulnerability(self): self.assertTrue(self.check(fixture(),query=lambda p:['TEST-CVE']))
    def test_network_failure(self):
        def fail(p): raise TimeoutError()
        self.assertTrue(self.check(fixture(),query=fail))
    def test_unpinned(self):
        r=fixture();r['packages'][0]['version']='latest';self.assertTrue(self.check(r))
    def test_tls_missing_group(self):
        r=fixture();r['uses'][0].update(purpose='transport',algorithm='TLS1.3');self.assertTrue(self.check(r))
    def test_missing_package_inventory(self):
        r=fixture();r['packages']=[];self.assertTrue(self.check(r))

if __name__=='__main__':unittest.main()
