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

