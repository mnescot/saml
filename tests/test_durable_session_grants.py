"""Durable session grants (policy ``session_store``): a selected-role session
survives a restart, and nothing a restart restores is broader than what the
live process would still allow.

The DynamoDB client is a fake holding items in memory. Its failures are the
real botocore exception types and error shapes, so the code under test sees
what a throttled, unreachable or conditional-failure call raises. No network,
no AWS.
"""
import asyncio
import copy
import json
import sys
import types
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

import pytest
from aiohttp import web
from botocore.exceptions import ClientError, EndpointConnectionError

from test_four_group_roles import POLICY, service
from test_role_picker import SAML

STORE = {'table': 'caldera-saml-sessions', 'region': 'us-west-2'}
EMAIL = 'a@example.org'
TYPING = {'X-Caldera-Input-Idle-Seconds': '0', 'Accept': 'application/json'}


class Clock:
    def __init__(self, now=1_800_000_000.0):
        self.now = now

    def __call__(self):
        return self.now


def throttled(operation):
    return ClientError({'Error': {'Code': 'ProvisionedThroughputExceededException',
                                  'Message': 'Rate of requests exceeds the allowed throughput.'}},
                       operation)


def unreachable(_operation):
    return EndpointConnectionError(endpoint_url='https://dynamodb.us-west-2.amazonaws.com/')


class FakeDynamo:
    """The low-level DynamoDB client surface the store uses."""

    def __init__(self):
        self.items = {}
        self.calls = []
        # (operation, pk prefix or None) -> exception factory
        self.failures = {}

    def _enter(self, operation, key):
        assert self.table == STORE['table']
        self.calls.append((operation, key))
        for (op, prefix), make in self.failures.items():
            if op == operation and (prefix is None or key.startswith(prefix)):
                raise make({'get_item': 'GetItem', 'put_item': 'PutItem', 'update_item': 'UpdateItem',
                            'delete_item': 'DeleteItem'}[operation])

    def get_item(self, TableName, Key, ConsistentRead=False):
        self.table = TableName
        assert ConsistentRead is True
        self._enter('get_item', Key['pk']['S'])
        item = self.items.get(Key['pk']['S'])
        return {'Item': copy.deepcopy(item)} if item is not None else {}

    def put_item(self, TableName, Item):
        self.table = TableName
        self._enter('put_item', Item['pk']['S'])
        self.items[Item['pk']['S']] = copy.deepcopy(Item)
        return {}

    def update_item(self, TableName, Key, UpdateExpression, ConditionExpression,
                    ExpressionAttributeValues):
        self.table = TableName
        self._enter('update_item', Key['pk']['S'])
        assert (UpdateExpression, ConditionExpression) == ('SET last_activity = :a',
                                                           'attribute_exists(pk)')
        if Key['pk']['S'] not in self.items:
            raise ClientError({'Error': {'Code': 'ConditionalCheckFailedException',
                                         'Message': 'The conditional request failed'}}, 'UpdateItem')
        self.items[Key['pk']['S']]['last_activity'] = ExpressionAttributeValues[':a']
        return {}

    def delete_item(self, TableName, Key):
        self.table = TableName
        self._enter('delete_item', Key['pk']['S'])
        self.items.pop(Key['pk']['S'], None)
        return {}

    def grants(self):
        return {k: v for k, v in self.items.items() if k.startswith('GRANT#')}

    def count(self, operation, prefix=''):
        return sum(1 for op, key in self.calls if op == operation and key.startswith(prefix))


def stored_service(fake, *, policy=None, provisioning=True):
    """A fresh process: empty user_map, no grants in memory, the shared store."""
    svc, auth = service()
    svc._saml_config['group_role_policy'] = {**(policy or POLICY), 'session_store': dict(STORE)}
    svc._saml_config['user_provisioning']['enabled'] = provisioning
    svc._session_store_cache = ((STORE['table'], STORE['region']),
                                SAML.SessionGrantStore(STORE['table'], STORE['region'], client=fake))
    return svc, auth


def sign_in(svc, clock, *, role='red', groups=('A', 'R'), email=EMAIL, name_id='stable-subject'):
    """A completed SSO and role selection; returns the browser's cookie."""
    info = {'email': email, 'name_id': name_id, 'groups': list(groups)}
    cookie = {'AIOHTTP_SECURITY': email}      # set by core's remember()
    sessions = types.ModuleType('aiohttp_session')
    sessions.get_session = AsyncMock(return_value=cookie)
    with patch('time.time', clock), patch.dict(sys.modules, {'aiohttp_session': sessions}):
        assert asyncio.run(svc._apply_group_role(info, role))
        canonical = svc._group_role_identities[email]
        asyncio.run(svc._bind_group_session(SimpleNamespace(), info, canonical))
    return cookie


class _Cookie(dict):
    def __init__(self, backing):
        super().__init__(backing)
        self._backing = backing

    def invalidate(self):
        self._backing.clear()
        self.clear()


def request(svc, auth, cookie, clock, *, path='/plugins/infosec_agent/api/status', headers=None):
    """One request through the real guard. Core resolves the cookie's identity
    only while the account is in user_map, as DictionaryAuthorizationPolicy does."""
    async def authorized_userid(_request):
        identity = cookie.get('AIOHTTP_SECURITY')
        return identity if identity in auth.user_map else None

    security = types.ModuleType('aiohttp_security')
    security.authorized_userid = authorized_userid
    sessions = types.ModuleType('aiohttp_session')
    sessions.get_session = AsyncMock(side_effect=lambda _r: _Cookie(cookie))

    async def handler(_request):
        # Core's authentication middleware, after the guard.
        if await authorized_userid(_request) is None:
            return web.Response(status=401)
        return web.Response(text='ok')

    req = SimpleNamespace(path=path, method='GET', headers=headers or {'Accept': 'application/json'})
    with patch('time.time', clock), \
            patch.dict(sys.modules, {'aiohttp_security': security, 'aiohttp_session': sessions}):
        response = asyncio.run(svc.guard_group_session(req, handler))
    return response.status


def selected(svc, cookie, clock):
    """The verified grant this cookie carries, or None."""
    async def authorized_userid(_request):
        return cookie.get('AIOHTTP_SECURITY')

    security = types.ModuleType('aiohttp_security')
    security.authorized_userid = authorized_userid
    sessions = types.ModuleType('aiohttp_session')
    sessions.get_session = AsyncMock(side_effect=lambda _r: _Cookie(cookie))
    with patch('time.time', clock), \
            patch.dict(sys.modules, {'aiohttp_security': security, 'aiohttp_session': sessions}):
        return asyncio.run(svc._session_group_identity(SimpleNamespace(headers={})))


def restart(fake, clock, **kw):
    clock.now += 5
    return stored_service(fake, **kw)


# ── survival ─────────────────────────────────────────────────────────────────
def test_a_session_survives_a_restart_with_its_selected_role():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    cookie = sign_in(svc, clock, role='red')
    svc2, auth2 = restart(fake, clock)
    assert EMAIL not in auth2.user_map
    assert request(svc2, auth2, cookie, clock) == 200
    grant = selected(svc2, cookie, clock)
    assert grant is not None and grant['selected_role'] == 'red'
    # The objects a sign-in builds, related as a sign-in relates them.
    canonical = svc2._group_role_identities[EMAIL]
    binding = svc2._group_role_accounts[EMAIL]
    assert binding[0] == 'stable-subject' and binding[1] is auth2.user_map[EMAIL]
    assert set(auth2.user_map[EMAIL].permissions) == {'red', 'blue', 'app'}
    assert svc2._group_role_session_markers[EMAIL][cookie['saml_assertion_marker']] is grant
    assert grant['groups'] == canonical['groups'] and svc2.current_group_identity(grant)
    with pytest.raises(TypeError):
        grant['selected_role'] = 'admin'


def test_the_raw_marker_is_never_stored():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    cookie = sign_in(svc, clock)
    assert cookie['saml_assertion_marker'] not in json.dumps(fake.items)
    assert len(fake.grants()) == 1


def test_two_browsers_both_survive_and_a_new_sign_in_after_restart_keeps_them():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    first, second = sign_in(svc, clock), sign_in(svc, clock)
    svc2, auth2 = restart(fake, clock)
    third = sign_in(svc2, clock)                # unchanged claims continue the stored identity
    for cookie in (first, second, third):
        assert request(svc2, auth2, cookie, clock) == 200


# ── each acceptance check refuses when violated ──────────────────────────────
def _tamper(fake, cookie, **fields):
    key = SAML.SessionGrantStore.grant_key(cookie['saml_assertion_marker'])
    fake.items[key].update(fields)


def test_past_the_ceiling_is_not_restored():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    cookie = sign_in(svc, clock)
    clock.now += 8 * 3600 + 1
    svc2, auth2 = stored_service(fake)
    assert request(svc2, auth2, cookie, clock) == 401
    assert EMAIL not in auth2.user_map


def test_a_deadline_beyond_the_ceiling_is_not_restored():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    cookie = sign_in(svc, clock)
    _tamper(fake, cookie, expires_at={'N': str(clock.now + 9 * 3600)})
    svc2, auth2 = restart(fake, clock)
    assert request(svc2, auth2, cookie, clock) == 401


def test_an_idle_session_is_not_restored():
    fake, clock = FakeDynamo(), Clock()
    idle = {**POLICY, 'session_idle_timeout_seconds': 3600}
    svc, _ = stored_service(fake, policy=idle)
    cookie = sign_in(svc, clock)
    clock.now += 3601
    svc2, auth2 = stored_service(fake, policy=idle)
    assert request(svc2, auth2, cookie, clock) == 401
    clock.now -= 2                               # inside the window, a fresh copy restores
    fresh = sign_in(svc, clock)
    svc3, auth3 = restart(fake, clock, policy=idle)
    assert request(svc3, auth3, fresh, clock) == 200


def test_future_activity_is_not_trusted():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    cookie = sign_in(svc, clock)
    _tamper(fake, cookie, last_activity={'N': str(clock.now + 3600)})
    svc2, auth2 = restart(fake, clock)
    assert request(svc2, auth2, cookie, clock) == 401


def test_a_cookie_for_another_identity_is_not_restored():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    cookie = sign_in(svc, clock)
    svc2, auth2 = restart(fake, clock)
    assert request(svc2, auth2, {**cookie, 'AIOHTTP_SECURITY': 'other@example.org'}, clock) == 401
    assert EMAIL not in auth2.user_map
    _tamper(fake, cookie, subject={'S': 'other@example.org'})
    svc3, auth3 = restart(fake, clock)
    assert request(svc3, auth3, cookie, clock) == 401


def test_changed_groups_end_the_stored_sessions():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    old = sign_in(svc, clock, groups=('A', 'R'))
    svc2, _ = restart(fake, clock)
    sign_in(svc2, clock, role='blue', groups=('B',))       # a later sign-in, fewer groups
    svc3, auth3 = restart(fake, clock)
    assert request(svc3, auth3, old, clock) == 401


def test_tampered_grant_claims_are_not_restored():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    cookie = sign_in(svc, clock, role='blue', groups=('B',))
    _tamper(fake, cookie, groups={'L': [{'S': 'A'}, {'S': 'B'}]}, selected_role={'S': 'admin'})
    svc2, auth2 = restart(fake, clock)
    assert request(svc2, auth2, cookie, clock) == 401


def test_a_revocation_before_the_restart_holds():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    cookie = sign_in(svc, clock)
    svc._revoke_owned_group_account({'email': EMAIL, 'name_id': 'stable-subject', 'groups': []})
    assert 'SUBJECT#' + EMAIL not in fake.items
    svc2, auth2 = restart(fake, clock)
    assert request(svc2, auth2, cookie, clock) == 401


def test_a_revocation_by_a_process_that_never_saw_the_session_holds():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    cookie = sign_in(svc, clock)
    svc2, _ = restart(fake, clock)              # no memory of the session at all
    svc2._revoke_owned_group_account({'email': EMAIL, 'name_id': 'stable-subject', 'groups': []})
    svc3, auth3 = restart(fake, clock)
    assert request(svc3, auth3, cookie, clock) == 401


def test_a_rename_ends_the_old_usernames_stored_sessions():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    old = sign_in(svc, clock)
    svc2, _ = restart(fake, clock)
    sign_in(svc2, clock, email='renamed@example.org')    # same subject, new username
    svc3, auth3 = restart(fake, clock)
    assert request(svc3, auth3, old, clock) == 401


def test_an_in_memory_denial_blocks_a_restore():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    cookie = sign_in(svc, clock)
    svc2, auth2 = restart(fake, clock)
    svc2._group_role_denials = {EMAIL: object()}
    assert request(svc2, auth2, cookie, clock) == 401
    assert fake.count('get_item', 'GRANT#') == 0


def test_a_role_the_current_policy_no_longer_grants_is_not_restored():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    cookie = sign_in(svc, clock, role='red')
    narrowed = {**POLICY, 'groups': {**POLICY['groups'], 'red': ['someone-else']}}
    svc2, auth2 = restart(fake, clock, policy=narrowed)
    assert request(svc2, auth2, cookie, clock) == 401


def test_provisioning_off_does_not_recreate_the_account():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    cookie = sign_in(svc, clock)
    svc2, auth2 = restart(fake, clock, provisioning=False)
    assert request(svc2, auth2, cookie, clock) == 401
    assert EMAIL not in auth2.user_map


# ── deletes ──────────────────────────────────────────────────────────────────
def test_logout_deletes_the_stored_session():
    fake, clock = FakeDynamo(), Clock()
    svc, auth = stored_service(fake)
    cookie = sign_in(svc, clock)
    assert request(svc, auth, cookie, clock, path='/logout') == 200
    assert fake.grants() == {}
    svc2, auth2 = restart(fake, clock)
    assert request(svc2, auth2, cookie, clock) == 401


def test_an_idle_end_deletes_the_stored_session():
    fake, clock = FakeDynamo(), Clock()
    svc, auth = stored_service(fake, policy={**POLICY, 'session_idle_timeout_seconds': 3600})
    cookie = sign_in(svc, clock)
    clock.now += 3601
    assert request(svc, auth, cookie, clock) == 401
    assert fake.grants() == {}


def test_signing_in_again_in_the_same_browser_replaces_its_stored_session():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    cookie = sign_in(svc, clock)
    first = SAML.SessionGrantStore.grant_key(cookie['saml_assertion_marker'])
    sessions = types.ModuleType('aiohttp_session')
    sessions.get_session = AsyncMock(return_value=cookie)
    with patch('time.time', clock), patch.dict(sys.modules, {'aiohttp_session': sessions}):
        asyncio.run(svc._bind_group_session(SimpleNamespace(), {
            'email': EMAIL, 'name_id': 'stable-subject', 'groups': ['A', 'R'],
            'selected_role': 'red', 'authn_expires_at': clock.now + 3600},
            svc._group_role_identities[EMAIL]))
    assert first not in fake.items and len(fake.grants()) == 1


# ── fail closed ──────────────────────────────────────────────────────────────
@pytest.mark.parametrize('prefix', ['NAMEID#', 'SUBJECT#'])
def test_sign_in_fails_closed_when_the_identity_cannot_be_recorded(prefix):
    fake, clock = FakeDynamo(), Clock()
    fake.failures[('put_item', prefix)] = throttled
    svc, _ = stored_service(fake)
    info = {'email': EMAIL, 'name_id': 'stable-subject', 'groups': ['A']}
    with patch('time.time', clock):
        assert not asyncio.run(svc._apply_group_role(info, 'admin'))


def test_sign_in_fails_closed_when_the_session_cannot_be_recorded():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    info = {'email': EMAIL, 'name_id': 'stable-subject', 'groups': ['A']}
    with patch('time.time', clock):
        assert asyncio.run(svc._apply_group_role(info, 'admin'))
    fake.failures[('put_item', 'GRANT#')] = unreachable
    cookie = {'AIOHTTP_SECURITY': EMAIL}
    sessions = types.ModuleType('aiohttp_session')
    sessions.get_session = AsyncMock(return_value=cookie)
    with patch('time.time', clock), patch.dict(sys.modules, {'aiohttp_session': sessions}), \
            pytest.raises(web.HTTPForbidden):
        asyncio.run(svc._bind_group_session(SimpleNamespace(), info, svc._group_role_identities[EMAIL]))
    assert 'saml_assertion_marker' not in cookie
    assert svc._group_role_session_markers[EMAIL] == {}


def test_a_malformed_store_entry_fails_sign_in_closed():
    for config in ({'table': 'x', 'region': 'us-west-2'}, {'table': STORE['table'], 'region': 'nowhere'},
                   'caldera-saml-sessions'):
        svc, _ = service()
        svc._saml_config['group_role_policy'] = {**POLICY, 'session_store': config}
        info = {'email': EMAIL, 'name_id': 'stable-subject', 'groups': ['A']}
        assert not asyncio.run(svc._apply_group_role(info, 'admin')), config


# ── activity ─────────────────────────────────────────────────────────────────
def test_activity_writes_are_throttled_and_restore_the_idle_clock():
    fake, clock = FakeDynamo(), Clock()
    idle = {**POLICY, 'session_idle_timeout_seconds': 3600}
    svc, auth = stored_service(fake, policy=idle)
    cookie = sign_in(svc, clock)
    for _ in range(12):                          # input every 10 s for two minutes
        clock.now += 10
        assert request(svc, auth, cookie, clock, headers=TYPING) == 200
    assert fake.count('update_item') == 2
    stored = fake.grants()[SAML.SessionGrantStore.grant_key(cookie['saml_assertion_marker'])]
    assert float(stored['last_activity']['N']) == clock.now
    # Restored with that activity: an hour from it, not from sign-in.
    clock.now += 3590
    svc2, auth2 = stored_service(fake, policy=idle)
    assert request(svc2, auth2, cookie, clock) == 200


def test_an_activity_write_never_recreates_a_deleted_session():
    fake, clock = FakeDynamo(), Clock()
    svc, auth = stored_service(fake)
    cookie = sign_in(svc, clock)
    fake.items.clear()
    clock.now += 61
    request(svc, auth, cookie, clock, headers=TYPING)
    assert fake.grants() == {}


# ── store errors ─────────────────────────────────────────────────────────────
def test_a_store_read_error_restores_nothing():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    cookie = sign_in(svc, clock)
    fake.failures[('get_item', None)] = unreachable
    svc2, auth2 = restart(fake, clock)
    assert request(svc2, auth2, dict(cookie), clock) == 401
    assert EMAIL not in auth2.user_map


def test_a_store_read_error_keeps_memorys_decision():
    fake, clock = FakeDynamo(), Clock()
    svc, auth = stored_service(fake, policy={**POLICY, 'session_idle_timeout_seconds': 3600})
    cookie = sign_in(svc, clock)
    fake.failures[('get_item', None)] = throttled
    clock.now += 120
    assert request(svc, auth, cookie, clock, headers=TYPING) == 200     # live in memory
    clock.now += 3601
    assert request(svc, auth, cookie, clock) == 401                     # idle in memory


def test_restores_are_rate_limited_per_session():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    cookie = sign_in(svc, clock)
    fake.failures[('get_item', None)] = throttled
    svc2, auth2 = restart(fake, clock)
    assert request(svc2, auth2, dict(cookie), clock) == 401
    reads = fake.count('get_item')
    fake.failures.clear()
    clock.now += 10
    assert request(svc2, auth2, dict(cookie), clock) == 401           # not retried yet
    assert fake.count('get_item') == reads
    clock.now += 21
    assert request(svc2, auth2, dict(cookie), clock) == 200


def test_a_sign_out_on_another_instance_ends_the_session_here():
    fake, clock = FakeDynamo(), Clock()
    blue, blue_auth = stored_service(fake)
    cookie = sign_in(blue, clock)
    green, green_auth = restart(fake, clock)
    assert request(green, green_auth, cookie, clock) == 200          # restored on green
    assert request(blue, blue_auth, dict(cookie), clock, path='/logout') == 200
    clock.now += 30
    assert request(green, green_auth, dict(cookie), clock) == 200    # rechecked once a minute
    clock.now += 31
    assert request(green, green_auth, dict(cookie), clock) == 401


def test_a_revocation_on_another_instance_ends_the_session_here():
    fake, clock = FakeDynamo(), Clock()
    blue, _ = stored_service(fake)
    cookie = sign_in(blue, clock)
    green, green_auth = restart(fake, clock)
    assert request(green, green_auth, cookie, clock) == 200
    blue._revoke_owned_group_account({'email': EMAIL, 'name_id': 'stable-subject', 'groups': []})
    clock.now += 61
    assert request(green, green_auth, dict(cookie), clock) == 401


# ── no store configured ──────────────────────────────────────────────────────
def test_without_a_session_store_nothing_touches_boto3_or_a_store():
    class Poisoned(types.ModuleType):
        def __getattr__(self, name):
            raise AssertionError('boto3 used without a session_store')

    clock = Clock()
    svc, auth = service()
    with patch.dict(sys.modules, {'boto3': Poisoned('boto3')}), \
            patch.object(SAML.SessionGrantStore, '_call',
                         side_effect=AssertionError('store call without a session_store')):
        assert svc._session_store() is None
        cookie = sign_in(svc, clock, role='admin', groups=('A',))
        clock.now += 61
        assert request(svc, auth, cookie, clock, headers=TYPING) == 200
        assert request(svc, auth, cookie, clock, path='/logout') == 200
        svc._revoke_owned_group_account({'email': EMAIL, 'name_id': 'stable-subject', 'groups': []})
    assert not hasattr(svc, '_session_store_cache')
