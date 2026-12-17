"""Service accounts without a mail claim, and why a refused sign-in was refused.

Caldera keys a SAML user by its email claim. On 2026-12-16 a pentest service
account the organization will not give a mail address signed in to Entra,
reached /saml/acs with a valid assertion and a Red group, and got an opaque 403
with nothing in the log: _apply_group_role refused it for a missing email,
exactly as it would refuse a replayed assertion or a missing role.

``email_from_name_id`` lists the EXACT NameIDs that may use their NameID as
their email. Anything else with no email claim is still refused, and every
refusal now logs its reason.
"""
import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest

from test_four_group_roles import service

PARAM_ENV = 'CALDERA_SAML_EMAIL_FROM_NAME_ID_PARAM'
SVC_ID = 'svc_pentest@example.org'


class _Log:
    def __init__(self):
        self.lines = []

    def _record(self, level):
        def log(msg, *args, **_kw):
            self.lines.append((level, msg % args if args else msg))
        return log

    def __getattr__(self, level):
        return self._record(level)


def _svc(listed=(), **up):
    svc, auth = service()
    svc.log = _Log()
    svc._saml_config['user_provisioning'].update(up)
    if listed:
        svc._saml_config['user_provisioning']['email_from_name_id'] = list(listed)
    return svc, auth


def _info(svc, identity, name_id=SVC_ID):
    return svc._extract_user_info_from_identity(identity, SimpleNamespace(text=name_id))


@pytest.fixture(autouse=True)
def _no_param(monkeypatch):
    monkeypatch.delenv(PARAM_ENV, raising=False)


def test_a_listed_name_id_becomes_the_email_when_the_claim_is_missing():
    svc, _ = _svc([SVC_ID.upper()])
    info = _info(svc, {'groups': ['R']})
    assert info['email'] == SVC_ID
    assert info['email_source'] == 'name_id'
    assert any(level == 'info' and SVC_ID in line for level, line in svc.log.lines)


def test_an_unlisted_name_id_gets_no_email():
    svc, _ = _svc(['someone-else@example.org'])
    info = _info(svc, {'groups': ['R']})
    assert info['email'] is None
    assert 'email_source' not in info


def test_an_email_claim_is_never_replaced():
    svc, _ = _svc([SVC_ID])
    info = _info(svc, {'email': ['real@example.org'], 'groups': ['R']})
    assert info['email'] == 'real@example.org'
    assert 'email_source' not in info


@pytest.mark.parametrize('name_id', ['opaque-persistent-id', 'a@b@example.org', 'x @example.org',
                                     '', 'a@' + 'b' * 300 + '.org'])
def test_only_email_shaped_name_ids_qualify(name_id):
    svc, _ = _svc([name_id, SVC_ID])
    assert _info(svc, {'groups': ['R']}, name_id=name_id)['email'] is None


def test_malformed_and_excess_list_entries_are_ignored():
    svc, _ = _svc([None, 42, '', 'not an email', ' padded@example.org '])
    assert svc._email_from_name_id_subjects() == {'padded@example.org'}
    many = [f'svc{i}@example.org' for i in range(60)]
    svc, _ = _svc(many)
    assert len(svc._email_from_name_id_subjects()) == 50


class _Ssm:
    def __init__(self, value=None, error=None):
        self.value, self.error, self.calls = value, error, 0

    def get_parameter(self, Name):
        self.calls += 1
        if self.error:
            raise self.error
        return {'Parameter': {'Value': self.value}}


def _with_ssm(monkeypatch, ssm):
    import boto3
    seen = {}

    def client(name, **kwargs):
        seen.update(kwargs, service=name)
        return ssm
    monkeypatch.setattr(boto3, 'client', client)
    monkeypatch.setenv(PARAM_ENV, '/caldera/saml/email-from-name-id')
    return seen


@pytest.mark.parametrize('value', [f'["{SVC_ID}"]', f'{{"version": 1, "subjects": ["{SVC_ID}"]}}'])
def test_the_parameter_lists_subjects_and_is_cached(monkeypatch, value):
    ssm = _Ssm(value)
    seen = _with_ssm(monkeypatch, ssm)
    svc, _ = _svc()
    assert _info(svc, {'groups': ['R']})['email'] == SVC_ID
    assert _info(svc, {'groups': ['R']})['email'] == SVC_ID
    assert ssm.calls == 1
    assert seen['service'] == 'ssm'


def test_the_parameter_is_not_read_when_the_email_claim_is_present(monkeypatch):
    ssm = _Ssm(f'["{SVC_ID}"]')
    _with_ssm(monkeypatch, ssm)
    svc, _ = _svc()
    _info(svc, {'email': ['real@example.org']})
    assert ssm.calls == 0


@pytest.mark.parametrize('ssm', [_Ssm(error=RuntimeError('AccessDenied')), _Ssm('not json'),
                                 _Ssm('{"subjects": "svc_pentest@example.org"}'), _Ssm('7')])
def test_an_unreadable_parameter_admits_no_one(monkeypatch, ssm):
    _with_ssm(monkeypatch, ssm)
    svc, _ = _svc()
    assert _info(svc, {'groups': ['R']})['email'] is None


def test_a_parameter_failure_still_honours_the_static_list(monkeypatch):
    _with_ssm(monkeypatch, _Ssm(error=RuntimeError('throttled')))
    svc, _ = _svc([SVC_ID])
    assert _info(svc, {'groups': ['R']})['email'] == SVC_ID
    assert any(level == 'warning' and 'could not read' in line for level, line in svc.log.lines)


def _acs(svc, identity, name_id=SVC_ID):
    from aiohttp import web
    response = SimpleNamespace(get_identity=lambda: identity,
                               get_subject=lambda: SimpleNamespace(text=name_id))
    svc._get_saml2_client = lambda: SimpleNamespace(parse_authn_request_response=lambda *a: response)
    svc._claim_assertion = lambda assertion: True
    request = SimpleNamespace(method='POST', path='/saml/acs',
                              post=AsyncMock(return_value={'SAMLResponse': 'verified'}))
    try:
        return asyncio.run(svc.saml_acs_handler(request))
    except web.HTTPFound as redirect:
        return redirect


def test_a_listed_service_account_reaches_the_role_picker():
    svc, auth = _svc([SVC_ID])
    result = _acs(svc, {'groups': ['R']})
    assert result.location.startswith('/saml/role-select?token=')
    assert SVC_ID in auth.user_map


def test_an_unlisted_account_without_email_is_refused_and_says_why():
    svc, auth = _svc()
    result = _acs(svc, {'groups': ['R']})
    assert result.status == 403
    assert SVC_ID not in auth.user_map
    warnings = [line for level, line in svc.log.lines if level == 'warning']
    assert any(SVC_ID in line and 'no email claim' in line for line in warnings), warnings


def test_no_role_refusals_say_why():
    svc, _ = _svc()
    result = _acs(svc, {'email': ['a@example.org'], 'groups': ['unmapped-1', 'unmapped-2']},
                  name_id='a@example.org')
    assert result.status == 403
    assert any(level == 'warning' and 'none of its 2 asserted groups' in line
               for level, line in svc.log.lines)


def test_a_reused_assertion_says_why():
    svc, _ = _svc()
    response = SimpleNamespace(get_identity=lambda: {}, get_subject=lambda: None)
    svc._get_saml2_client = lambda: SimpleNamespace(parse_authn_request_response=lambda *a: response)
    svc._claim_assertion = lambda assertion: False
    request = SimpleNamespace(method='POST', path='/saml/acs',
                              post=AsyncMock(return_value={'SAMLResponse': 'verified'}))
    from aiohttp import web
    with pytest.raises(web.HTTPException) as refused:
        asyncio.run(svc.saml_acs_handler(request))
    assert refused.value.status == 403
    assert any(level == 'warning' and 'already used' in line for level, line in svc.log.lines)


def test_restores_log_refusals_quietly():
    svc, _ = _svc()
    assert svc._role_refused({'name_id': SVC_ID}, 'reason-x', False) is False
    assert svc.log.lines == [('debug', f"SAML sign-in refused for '{SVC_ID}': reason-x")]
    assert svc._role_refused({'name_id': SVC_ID}, 'reason-y', True) is False
    assert svc.log.lines[-1][0] == 'warning'



# ── review fixes (saml#17 / caldera-deployalt#671) ───────────────────────────

@pytest.mark.parametrize('name_id', [SVC_ID.upper(), 'Svc_Pentest@Example.org', f'  {SVC_ID} '])
def test_every_casing_of_a_listed_name_id_is_one_account(name_id):
    # Caldera usernames are case-sensitive: return the listed entry, not the
    # asserted spelling, or each casing provisions its own account.
    svc, _ = _svc([SVC_ID.upper()])
    assert _info(svc, {'groups': ['R']}, name_id=name_id)['email'] == SVC_ID


def test_an_expanding_case_fold_admits_no_one():
    # casefold('straße') == 'strasse': a listed 'straße' must not admit the
    # distinct identity 'strasse', nor a listed ASCII entry a lookalike NameID.
    svc, _ = _svc(['straße@example.org', 'svc@example.org', 'kvc@example.org'])
    assert svc._email_from_name_id_subjects() == {'svc@example.org', 'kvc@example.org'}
    assert _info(svc, {'groups': ['R']}, name_id='strasse@example.org')['email'] is None
    assert _info(svc, {'groups': ['R']}, name_id='straße@example.org')['email'] is None
    assert _info(svc, {'groups': ['R']}, name_id='ſvc@example.org')['email'] is None  # long s
    assert _info(svc, {'groups': ['R']}, name_id='Kvc@example.org')['email'] is None  # Kelvin


def test_the_acs_reads_the_parameter_off_the_event_loop(monkeypatch):
    import threading
    threads = []

    class Ssm(_Ssm):
        def get_parameter(self, Name):
            threads.append(threading.current_thread())
            return super().get_parameter(Name)

    ssm = Ssm(f'["{SVC_ID}"]')
    _with_ssm(monkeypatch, ssm)
    svc, auth = _svc()
    loop_threads = []
    real = svc._extract_user_info_from_identity

    def extract(identity, subject):
        loop_threads.append(threading.current_thread())
        return real(identity, subject)
    svc._extract_user_info_from_identity = extract
    result = _acs(svc, {'groups': ['R']})
    assert result.location.startswith('/saml/role-select?token=')
    assert ssm.calls == 1
    assert threads and loop_threads and threads[0] is not loop_threads[0]
    assert SVC_ID in auth.user_map


def test_the_acs_does_not_read_the_parameter_for_an_email_claim(monkeypatch):
    ssm = _Ssm(f'["{SVC_ID}"]')
    _with_ssm(monkeypatch, ssm)
    svc, _ = _svc()
    _acs(svc, {'email': ['a@example.org'], 'groups': ['R']}, name_id='a@example.org')
    assert ssm.calls == 0


def _saml_module(svc):
    import sys
    return sys.modules[type(svc).__module__]


def test_clients_use_the_instance_role_not_the_ambient_profile(monkeypatch):
    # AWS_PROFILE may name the cross-account inference role; the session table
    # and the SSM parameter live in this account, under the instance role.
    from botocore.credentials import Credentials, InstanceMetadataProvider
    svc, _ = _svc()
    saml = _saml_module(svc)
    monkeypatch.setenv('AWS_PROFILE', 'no-such-inference-profile')
    monkeypatch.setattr(InstanceMetadataProvider, 'load',
                        lambda self: Credentials('INSTANCEROLE', 'secret', 'token'))
    import boto3
    monkeypatch.setattr(boto3, 'client', lambda *a, **k: pytest.fail('default chain used'))
    client = saml._instance_role_client('ssm', 'us-west-2', None)
    assert client._request_signer._credentials.access_key == 'INSTANCEROLE'


def test_off_ec2_the_default_chain_is_used(monkeypatch):
    from botocore.credentials import InstanceMetadataProvider
    svc, _ = _svc()
    saml = _saml_module(svc)
    monkeypatch.setattr(InstanceMetadataProvider, 'load', lambda self: None)
    import boto3
    sentinel = object()
    monkeypatch.setattr(boto3, 'client', lambda service, **k: sentinel)
    assert saml._instance_role_client('ssm', 'us-west-2', None) is sentinel


def test_the_session_store_and_the_parameter_share_the_instance_role_client(monkeypatch):
    svc, _ = _svc()
    saml = _saml_module(svc)
    built = []
    monkeypatch.setattr(saml, '_instance_role_client',
                        lambda service, region, config: built.append(service) or _Ssm('[]'))
    saml.SessionGrantStore('caldera-saml-sessions', 'us-west-2')._dynamodb()
    monkeypatch.setenv(PARAM_ENV, '/caldera/saml/email-from-name-id')
    svc._email_from_name_id_param('/caldera/saml/email-from-name-id')
    assert built == ['dynamodb', 'ssm']


# ── the delegated-identity hop (2026-12-17) ──────────────────────────────────

def _sign_in_and_choose(svc, auth, identity, name_id, role='red'):
    """ACS, then the role picker's POST, through the real _authenticate_user."""
    import sys
    import types
    from unittest.mock import patch
    from aiohttp import web
    picker = _acs(svc, identity, name_id=name_id)
    token = picker.location.split('token=', 1)[1]

    async def core_login(request, username):
        raise web.HTTPFound('/')
    auth.handle_successful_login = core_login

    async def post():
        return {'token': token, 'role': role}
    sessions = types.ModuleType('aiohttp_session')
    sessions.get_session = AsyncMock(return_value={})
    with patch.dict(sys.modules, {'aiohttp_session': sessions}):
        try:
            return asyncio.run(svc.saml_role_select_handler(
                SimpleNamespace(method='POST', post=post, path='/saml/role-select')))
        except web.HTTPFound as landing:
            return landing


def test_an_account_admitted_by_its_name_id_skips_the_identity_hop():
    # A sign-in worker following Cognito and Entra again cannot finish, and
    # must not: the account lands straight in Caldera instead.
    svc, auth = _svc([SVC_ID])
    landing = _sign_in_and_choose(svc, auth, {'groups': ['R']}, SVC_ID)
    assert landing.location == '/'


def test_an_account_with_an_email_claim_still_takes_the_identity_hop():
    svc, auth = _svc([SVC_ID])
    landing = _sign_in_and_choose(svc, auth, {'email': ['a@example.org'], 'groups': ['R']},
                                  'a@example.org')
    assert landing.location.startswith(svc.AGENTCORE_IDENTITY_CHAIN + '?soft=1&next=')
