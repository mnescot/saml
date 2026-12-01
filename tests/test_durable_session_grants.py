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
import functools
import json
import logging
import sys
import time
import threading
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
WRITES = ('put_item', 'update_item', 'delete_item', 'transact_write_items')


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
        self.threads = []
        # pk prefix -> callable run once, right after that item is read
        self.after_read = {}
        # (operation, pk prefix or None) -> exception factory
        self.failures = {}
        # pk prefix -> the reason a transaction writing that item is cancelled
        # (TransactionConflict, ThrottlingError, ...)
        self.cancel = {}
        # the item keys of each committed transaction
        self.transactions = []

    def _enter(self, operation, key):
        assert self.table == STORE['table']
        self.calls.append((operation, key))
        self.threads.append(threading.current_thread().name)
        for (op, prefix), make in self.failures.items():
            if op == operation and (prefix is None or key.startswith(prefix)):
                raise make({'get_item': 'GetItem', 'put_item': 'PutItem', 'update_item': 'UpdateItem',
                            'delete_item': 'DeleteItem',
                            'transact_write_items': 'TransactWriteItems'}[operation])

    def get_item(self, TableName, Key, ConsistentRead=False):
        self.table = TableName
        assert ConsistentRead is True
        self._enter('get_item', Key['pk']['S'])
        item = self.items.get(Key['pk']['S'])
        result = {'Item': copy.deepcopy(item)} if item is not None else {}
        for prefix in [p for p in self.after_read if Key['pk']['S'].startswith(p)]:
            self.after_read.pop(prefix)()
        return result

    @staticmethod
    def _failed(operation):
        return ClientError({'Error': {'Code': 'ConditionalCheckFailedException',
                                      'Message': 'The conditional request failed'}}, operation)

    @staticmethod
    def _put_holds(current, ConditionExpression=None, ExpressionAttributeValues=None):
        if ConditionExpression == 'attribute_not_exists(pk)':
            return current is None
        if ConditionExpression == 'generation = :g':
            return current is not None and current.get('generation') == ExpressionAttributeValues[':g']
        if ConditionExpression == 'attribute_not_exists(username)':
            return current is None or 'username' not in current
        if ConditionExpression == 'username = :o':
            return current is not None and current.get('username') == ExpressionAttributeValues[':o']
        assert ConditionExpression is None, ConditionExpression
        return True

    def put_item(self, TableName, Item, ConditionExpression=None, ExpressionAttributeValues=None):
        self.table = TableName
        self._enter('put_item', Item['pk']['S'])
        if not self._put_holds(self.items.get(Item['pk']['S']), ConditionExpression,
                               ExpressionAttributeValues):
            raise self._failed('PutItem')
        self.items[Item['pk']['S']] = copy.deepcopy(Item)
        return {}

    @staticmethod
    def cancelled(reasons):
        """The ClientError botocore raises for a cancelled transaction: the
        modeled CancellationReasons, one per item in request order, beside
        Error (checked against botocore's own parser)."""
        message = ('Transaction cancelled, please refer cancellation reasons for specific '
                   'reasons [' + ', '.join(reason['Code'] for reason in reasons) + ']')
        return ClientError({'Error': {'Code': 'TransactionCanceledException', 'Message': message},
                            'Message': message, 'CancellationReasons': reasons},
                           'TransactWriteItems')

    def transact_write_items(self, TransactItems):
        """All or nothing. No TableName at the top level (the API has none);
        each item names it. Put and unconditional Delete items: a
        ConditionCheck item needs dynamodb:ConditionCheckItem, which the
        instance role is not granted."""
        keys, reasons = [], []
        for entry in TransactItems:
            (kind, spec), = entry.items()
            assert kind != 'ConditionCheck', 'needs dynamodb:ConditionCheckItem, which is not granted'
            assert kind in ('Put', 'Delete'), kind
            assert kind == 'Put' or 'ConditionExpression' not in spec
            self.table = spec['TableName']
            key = (spec['Item'] if kind == 'Put' else spec['Key'])['pk']['S']
            assert key not in keys, 'one transaction cannot write an item twice'
            keys.append(key)
            self._enter('transact_write_items', key)
            injected = [code for prefix, code in self.cancel.items() if key.startswith(prefix)]
            if injected:
                reasons.append({'Code': injected[0], 'Message': injected[0]})
            elif not self._put_holds(self.items.get(key), spec.get('ConditionExpression'),
                                     spec.get('ExpressionAttributeValues')):
                reasons.append({'Code': 'ConditionalCheckFailed',
                                'Message': 'The conditional request failed'})
            else:
                reasons.append({'Code': 'None'})
        if any(reason['Code'] != 'None' for reason in reasons):
            raise self.cancelled(reasons)
        for entry in TransactItems:
            if 'Put' in entry:
                item = entry['Put']['Item']
                self.items[item['pk']['S']] = copy.deepcopy(item)
            else:
                self.items.pop(entry['Delete']['Key']['pk']['S'], None)
        self.transactions.append(keys)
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

    def delete_item(self, TableName, Key, ConditionExpression=None, ExpressionAttributeValues=None):
        self.table = TableName
        self._enter('delete_item', Key['pk']['S'])
        current = self.items.get(Key['pk']['S'])
        if ConditionExpression is not None:
            assert ConditionExpression == 'last_activity <= :c', ConditionExpression
            cutoff = float(ExpressionAttributeValues[':c']['N'])
            if current is None or float(current['last_activity']['N']) > cutoff:
                raise self._failed('DeleteItem')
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
    svc._store_drain()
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
    svc._store_drain()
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
    assert EMAIL not in auth2.user_map          # refused before anything was rebuilt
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
    before = fake.items['SUBJECT#' + EMAIL]['generation']
    svc2, _ = restart(fake, clock)
    sign_in(svc2, clock, role='blue', groups=('B',))       # a later sign-in, fewer groups
    assert fake.items['SUBJECT#' + EMAIL]['generation'] != before
    svc3, auth3 = restart(fake, clock)
    assert request(svc3, auth3, old, clock) == 401


def test_tampered_grant_claims_are_not_restored():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    cookie = sign_in(svc, clock, role='blue', groups=('B',))
    _tamper(fake, cookie, groups={'L': [{'S': 'A'}, {'S': 'B'}]}, selected_role={'S': 'admin'})
    svc2, auth2 = restart(fake, clock)
    assert request(svc2, auth2, cookie, clock) == 401
    assert EMAIL not in auth2.user_map
    assert fake.items['SUBJECT#' + EMAIL]['groups'] == {'L': [{'S': 'B'}]}    # not rewritten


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
    assert 'SUBJECT#' + EMAIL not in fake.items
    assert not [k for k in fake.items if k.startswith('NAMEID#')]
    svc3, auth3 = restart(fake, clock)
    assert request(svc3, auth3, cookie, clock) == 401


def test_a_revocation_holds_when_the_owner_record_cannot_be_read():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    sign_in(svc, clock)
    fake.failures[('get_item', 'NAMEID#')] = throttled
    svc._revoke_owned_group_account({'email': EMAIL, 'name_id': 'stable-subject', 'groups': []})
    assert 'SUBJECT#' + EMAIL not in fake.items     # the in-memory binding still names it


def test_a_sign_in_after_a_revocation_does_not_revive_earlier_sessions():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    old = sign_in(svc, clock)
    fake.failures[('delete_item', 'GRANT#')] = throttled     # the old grant survives the revoke
    svc._revoke_owned_group_account({'email': EMAIL, 'name_id': 'stable-subject', 'groups': []})
    fake.failures.clear()
    svc2, _ = restart(fake, clock)
    sign_in(svc2, clock)                            # same claims, after the revocation
    svc3, auth3 = restart(fake, clock)
    assert request(svc3, auth3, old, clock) == 401


def test_a_restore_continues_the_stored_generation_over_a_stale_local_one():
    # Blue/green: green remembers an older sign-in; blue's newer one (changed
    # claims) is the stored identity. Green restores blue's cookie under the
    # stored generation, writes nothing, and its own superseded session ends.
    fake, clock = FakeDynamo(), Clock()
    green, green_auth = stored_service(fake)
    green_cookie = sign_in(green, clock, groups=('A', 'R'))
    blue, _ = stored_service(fake)
    blue_cookie = sign_in(blue, clock, role='blue', groups=('B',))
    subject = copy.deepcopy(fake.items['SUBJECT#' + EMAIL])
    writes = sum(fake.count(op) for op in WRITES)
    assert request(green, green_auth, dict(blue_cookie), clock) == 200
    assert fake.items['SUBJECT#' + EMAIL] == subject
    assert sum(fake.count(op) for op in WRITES) == writes
    assert green._identity_generations()[EMAIL] == subject['generation']['S']
    assert request(green, green_auth, dict(green_cookie), clock) == 401
    svc3, auth3 = restart(fake, clock)
    assert request(svc3, auth3, dict(blue_cookie), clock) == 200
    assert request(svc3, auth3, dict(green_cookie), clock) == 401


def test_a_rename_ends_the_old_usernames_stored_sessions():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    old = sign_in(svc, clock)
    stale = copy.deepcopy(fake.items['SUBJECT#' + EMAIL])
    svc2, _ = restart(fake, clock)
    sign_in(svc2, clock, email='renamed@example.org')    # same subject, new username
    assert 'SUBJECT#' + EMAIL not in fake.items          # deleted with the rename
    # Even a surviving old SUBJECT (one written back by a racing instance)
    # restores nothing: the moved NAMEID ends it.
    fake.items['SUBJECT#' + EMAIL] = stale
    svc3, auth3 = restart(fake, clock)
    assert request(svc3, auth3, old, clock) == 401
    assert EMAIL not in auth3.user_map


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
    fake.failures[('transact_write_items', prefix)] = throttled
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
def test_a_store_read_error_restores_nothing_and_keeps_the_cookie():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    cookie = sign_in(svc, clock)
    fake.failures[('get_item', None)] = unreachable
    svc2, auth2 = restart(fake, clock)
    assert request(svc2, auth2, cookie, clock) == 503
    assert EMAIL not in auth2.user_map
    assert 'saml_assertion_marker' in cookie                 # retried, not signed out
    fake.failures.clear()
    clock.now += 6
    assert request(svc2, auth2, cookie, clock) == 200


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
    # An outage is retried after 5 s (503 meanwhile, no reads); a refusal
    # after 30 s.
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    cookie = sign_in(svc, clock)
    fake.failures[('get_item', None)] = throttled
    svc2, auth2 = restart(fake, clock)
    assert request(svc2, auth2, dict(cookie), clock) == 503
    reads = fake.count('get_item')
    fake.failures.clear()
    clock.now += 3
    assert request(svc2, auth2, dict(cookie), clock) == 503
    assert fake.count('get_item') == reads
    clock.now += 3
    assert request(svc2, auth2, dict(cookie), clock) == 200
    refused = {**cookie, 'saml_assertion_marker': 'not-a-stored-session'}
    svc3, auth3 = restart(fake, clock)
    assert request(svc3, auth3, dict(refused), clock) == 401
    reads = fake.count('get_item')
    clock.now += 10
    request(svc3, auth3, dict(refused), clock)
    assert fake.count('get_item') == reads
    clock.now += 21
    request(svc3, auth3, dict(refused), clock)
    assert fake.count('get_item') > reads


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


def test_the_session_status_endpoint_restores_too():
    # /saml/session bypasses the guard; after a restart the console may call it first.
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    cookie = sign_in(svc, clock)
    svc2, auth2 = restart(fake, clock)

    async def authorized_userid(_request):
        identity = cookie.get('AIOHTTP_SECURITY')
        return identity if identity in auth2.user_map else None

    security = types.ModuleType('aiohttp_security')
    security.authorized_userid = authorized_userid
    sessions = types.ModuleType('aiohttp_session')
    sessions.get_session = AsyncMock(side_effect=lambda _r: _Cookie(cookie))
    with patch('time.time', clock), \
            patch.dict(sys.modules, {'aiohttp_security': security, 'aiohttp_session': sessions}):
        response = asyncio.run(svc2.saml_session_status_handler(SimpleNamespace(headers={})))
    assert json.loads(response.text)['authenticated'] is True


def test_a_rename_elsewhere_ends_the_old_username_here():
    fake, clock = FakeDynamo(), Clock()
    blue, _ = stored_service(fake)
    cookie = sign_in(blue, clock)
    green, green_auth = restart(fake, clock)
    assert request(green, green_auth, cookie, clock) == 200
    fake.failures[('delete_item', None)] = throttled    # only the NAMEID moves
    sign_in(blue, clock, email='renamed@example.org')
    fake.failures.clear()
    clock.now += 61
    assert request(green, green_auth, dict(cookie), clock) == 401


def test_a_changed_claims_sign_in_elsewhere_ends_the_session_here():
    fake, clock = FakeDynamo(), Clock()
    blue, _ = stored_service(fake)
    cookie = sign_in(blue, clock)
    green, green_auth = restart(fake, clock)
    assert request(green, green_auth, cookie, clock) == 200
    fake.failures[('delete_item', 'GRANT#')] = throttled     # the grant itself survives
    sign_in(blue, clock, role='blue', groups=('B',))
    fake.failures.clear()
    clock.now += 61
    assert request(green, green_auth, dict(cookie), clock) == 401


# ── each refusal, directly: every check holds on its own ────────────────────
def _grant(now, **changes):
    grant = {'subject': EMAIL, 'name_id': 'n', 'groups': ('A', 'R'), 'generation': 'g',
             'selected_role': 'red', 'expires_at': now + 3600, 'last_activity': now - 10}
    grant.update(changes)
    return grant


@pytest.mark.parametrize('grant_changes, stored, owner, reason', [
    ({}, {'name_id': 'n', 'groups': ('A', 'R'), 'generation': 'g'}, EMAIL, None),
    ({'subject': 'x@example.org'}, None, EMAIL, 'stored for another subject'),
    ({'expires_at': -1}, None, EMAIL, 'maximum lifetime reached'),
    ({'expires_at': 'later'}, None, EMAIL, 'maximum lifetime reached'),
    ({'last_activity': -1}, None, EMAIL, 'idle for'),
    ({}, None, EMAIL, 'no stored identity'),
    ({}, {'name_id': 'n', 'groups': ('A', 'R'), 'generation': 'g'}, None, 'another username'),
    ({}, {'name_id': 'n', 'groups': ('A', 'R'), 'generation': 'g'}, 'b@example.org', 'another username'),
    ({}, {'name_id': 'n', 'groups': ('A', 'R'), 'generation': 'h'}, EMAIL, 'superseded'),
    ({'generation': ''}, {'name_id': 'n', 'groups': ('A', 'R'), 'generation': ''}, EMAIL, 'superseded'),
    ({}, {'name_id': 'm', 'groups': ('A', 'R'), 'generation': 'g'}, EMAIL, 'claims changed'),
    ({}, {'name_id': 'n', 'groups': ('A',), 'generation': 'g'}, EMAIL, 'claims changed'),
    ({'selected_role': 'blue'}, {'name_id': 'n', 'groups': ('A', 'R'), 'generation': 'g'}, EMAIL,
     'role no longer granted'),
])
def test_each_restore_refusal(grant_changes, stored, owner, reason):
    clock = Clock()
    svc, _ = stored_service(FakeDynamo(), policy={**POLICY, 'session_idle_timeout_seconds': 3600})
    grant = _grant(clock.now, **grant_changes)
    if grant['expires_at'] == -1:
        grant['expires_at'] = clock.now - 1
    if grant['last_activity'] == -1:
        grant['last_activity'] = clock.now - 3601
    if grant['expires_at'] == 'later':
        grant['expires_at'] = clock.now + 1
        clock.now += 2
    with patch('time.time', clock):
        got = svc._stored_grant_refusal(grant, stored, owner, EMAIL, clock.now)
    assert (got is None) if reason is None else (got is not None and reason in got), got


def test_a_restore_writes_nothing():
    # Codex P1 on #15: a restore's writes could reinstate an identity another
    # instance had replaced since the restore read it.
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    cookie = sign_in(svc, clock)
    svc2, auth2 = restart(fake, clock)
    fake.failures[('put_item', None)] = throttled
    fake.failures[('transact_write_items', None)] = throttled
    puts = fake.count('put_item') + fake.count('transact_write_items')
    assert request(svc2, auth2, cookie, clock) == 200
    assert fake.count('put_item') + fake.count('transact_write_items') == puts


# ── Codex on #15 ─────────────────────────────────────────────────────────────
def test_a_revocation_elsewhere_is_not_undone_by_a_sign_in_here():
    # P1: green remembered the identity, so its next sign-in skipped the store
    # and re-recorded the revoked generation, reviving green's own grant.
    fake, clock = FakeDynamo(), Clock()
    blue, _ = stored_service(fake)
    sign_in(blue, clock)
    green, green_auth = restart(fake, clock)
    green_cookie = sign_in(green, clock)          # green issues its own session
    blue._revoke_owned_group_account({'email': EMAIL, 'name_id': 'stable-subject', 'groups': []})
    assert SAML.SessionGrantStore.grant_key(green_cookie['saml_assertion_marker']) in fake.items
    sign_in(green, clock)                         # unchanged claims, after the revocation
    fresh, fresh_auth = restart(fake, clock)
    assert request(fresh, fresh_auth, green_cookie, clock) == 401


def test_a_sign_in_continues_the_generation_another_instance_recorded():
    # The store, not this process's memory, carries the generation all
    # instances' sessions share.
    fake, clock = FakeDynamo(), Clock()
    blue, _ = stored_service(fake)
    blue_cookie = sign_in(blue, clock)
    green, green_auth = restart(fake, clock)
    sign_in(green, clock)
    assert request(green, green_auth, dict(blue_cookie), clock) == 200


def test_a_sign_in_fails_closed_when_the_stored_identity_cannot_be_read():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    sign_in(svc, clock)
    fake.failures[('get_item', 'SUBJECT#')] = throttled
    info = {'email': EMAIL, 'name_id': 'stable-subject', 'groups': ['A', 'R']}
    with patch('time.time', clock):
        assert not asyncio.run(svc._apply_group_role(info, 'red'))


def test_logout_as_the_first_request_after_a_restart_deletes_the_stored_session():
    # P1: the account is not provisioned yet, so core resolves no user, and
    # /logout is excluded from restoration.
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    cookie = sign_in(svc, clock)
    copy_of_cookie = dict(cookie)
    svc2, auth2 = restart(fake, clock)
    request(svc2, auth2, cookie, clock, path='/logout')   # no account here yet
    assert EMAIL not in auth2.user_map
    assert fake.grants() == {}
    svc3, auth3 = restart(fake, clock)
    assert request(svc3, auth3, copy_of_cookie, clock) == 401


def test_logout_needs_the_cookies_own_core_identity():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    cookie = sign_in(svc, clock)
    svc2, auth2 = restart(fake, clock)
    request(svc2, auth2, {**cookie, 'AIOHTTP_SECURITY': 'other@example.org'}, clock, path='/logout')
    assert len(fake.grants()) == 1


def test_signing_in_again_after_a_restart_replaces_the_browsers_stored_session():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    cookie = sign_in(svc, clock)
    old = SAML.SessionGrantStore.grant_key(cookie['saml_assertion_marker'])
    copy_of_cookie = dict(cookie)
    svc2, _ = restart(fake, clock)
    sessions = types.ModuleType('aiohttp_session')
    sessions.get_session = AsyncMock(return_value=cookie)
    info = {'email': EMAIL, 'name_id': 'stable-subject', 'groups': ['A', 'R']}
    with patch('time.time', clock), patch.dict(sys.modules, {'aiohttp_session': sessions}):
        assert asyncio.run(svc2._apply_group_role(info, 'red'))
        asyncio.run(svc2._bind_group_session(SimpleNamespace(), info, svc2._group_role_identities[EMAIL]))
    svc2._store_drain()
    assert old not in fake.items
    svc3, auth3 = restart(fake, clock)
    assert request(svc3, auth3, copy_of_cookie, clock) == 401


def test_no_store_call_runs_on_the_event_loop_thread():
    # P2: revocation, the claims-change reset and session-end deletes were
    # synchronous boto3 calls on the loop.
    fake, clock = FakeDynamo(), Clock()
    svc, auth = stored_service(fake, policy={**POLICY, 'session_idle_timeout_seconds': 3600})
    cookie = sign_in(svc, clock)
    sign_in(svc, clock, role='blue', groups=('B',))          # claims change: old grants reset
    cookie = sign_in(svc, clock, role='blue', groups=('B',))
    clock.now += 3601
    request(svc, auth, cookie, clock)                          # idle end in current_group_identity
    cookie = sign_in(svc, clock, role='blue', groups=('B',))
    request(svc, auth, cookie, clock, path='/logout')
    sign_in(svc, clock, role='blue', groups=('B',))

    async def revoke_in_a_handler():
        svc._revoke_owned_group_account({'email': EMAIL, 'name_id': 'stable-subject', 'groups': []})

    asyncio.run(revoke_in_a_handler())
    svc._store_drain()
    assert fake.count('delete_item', 'SUBJECT#') and fake.count('delete_item', 'GRANT#')
    assert set(fake.threads) == {'saml-session-store_0'}, set(fake.threads)



def test_an_identity_this_process_invalidated_does_not_continue_the_stored_generation():
    fake, clock = FakeDynamo(), Clock()
    svc, auth = stored_service(fake)
    sign_in(svc, clock)
    generation = fake.items['SUBJECT#' + EMAIL]['generation']['S']
    svc._group_role_denials = {EMAIL: auth.user_map[EMAIL]}      # denied here
    stored = svc._session_store().get_subject(EMAIL)
    with patch('time.time', clock):
        svc._remember_group_identity({'email': EMAIL, 'name_id': 'stable-subject',
                                      'groups': ['A', 'R']}, stored)
    assert svc._identity_generations()[EMAIL] != generation



# ── Codex on #15, second review ──────────────────────────────────────────────
def test_a_restore_cannot_undo_a_downgrade_completed_while_it_ran():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    admin_cookie = sign_in(svc, clock, role='admin', groups=('A',))
    green, green_auth = restart(fake, clock)

    def blue_downgrades():
        # Blue completes a blue-only sign-in after green read the records.
        blue, _ = stored_service(fake)
        sign_in(blue, clock, role='blue', groups=('B',))

    fake.after_read['NAMEID#'] = blue_downgrades
    assert request(green, green_auth, dict(admin_cookie), clock) == 401
    stored = fake.items['SUBJECT#' + EMAIL]
    assert stored['groups'] == {'L': [{'S': 'B'}]}
    fresh, fresh_auth = restart(fake, clock)
    assert request(fresh, fresh_auth, dict(admin_cookie), clock) == 401


def test_a_sign_in_cannot_overwrite_an_identity_changed_since_it_read_it():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    sign_in(svc, clock)
    # A revocation on another instance lands between this sign-in's read
    # and its write.
    fake.after_read['SUBJECT#'] = lambda: fake.items.pop('SUBJECT#' + EMAIL)
    info = {'email': EMAIL, 'name_id': 'stable-subject', 'groups': ['A', 'R']}
    with patch('time.time', clock):
        assert not asyncio.run(svc._apply_group_role(info, 'red'))
    svc._store_drain()
    assert 'SUBJECT#' + EMAIL not in fake.items


IDLE = {**POLICY, 'session_idle_timeout_seconds': 3600}


def test_activity_elsewhere_keeps_the_session_alive_here():
    # Codex P2 on #15: blue's stale local clock ended a session green kept active.
    fake, clock = FakeDynamo(), Clock()
    blue, blue_auth = stored_service(fake, policy=IDLE)
    cookie = sign_in(blue, clock)
    green, green_auth = restart(fake, clock, policy=IDLE)
    assert request(green, green_auth, dict(cookie), clock) == 200
    for _ in range(5):                                   # green only, 4 h of work
        clock.now += 50 * 60
        assert request(green, green_auth, dict(cookie), clock, headers=TYPING) == 200
    assert request(blue, blue_auth, dict(cookie), clock) == 200
    assert len(fake.grants()) == 1


def test_near_its_idle_limit_an_instance_checks_the_store_before_ending():
    fake, clock = FakeDynamo(), Clock()
    blue, blue_auth = stored_service(fake, policy=IDLE)
    cookie = sign_in(blue, clock)
    green, green_auth = restart(fake, clock, policy=IDLE)
    assert request(green, green_auth, dict(cookie), clock) == 200
    clock.now += 3590
    assert request(blue, blue_auth, dict(cookie), clock) == 200      # rechecked just now
    clock.now += 5
    assert request(green, green_auth, dict(cookie), clock, headers=TYPING) == 200
    clock.now += 15                                                 # inside blue's recheck interval
    assert request(blue, blue_auth, dict(cookie), clock) == 200


def test_an_idle_end_here_keeps_a_grant_active_elsewhere():
    fake, clock = FakeDynamo(), Clock()
    blue, blue_auth = stored_service(fake, policy=IDLE)
    cookie = sign_in(blue, clock)
    green, green_auth = restart(fake, clock, policy=IDLE)
    assert request(green, green_auth, dict(cookie), clock) == 200
    clock.now += 3000
    assert request(green, green_auth, dict(cookie), clock, headers=TYPING) == 200
    clock.now += 700
    fake.failures[('get_item', None)] = throttled                  # blue cannot recheck
    assert request(blue, blue_auth, dict(cookie), clock) == 401     # idle by blue's own clock
    fake.failures.clear()
    assert len(fake.grants()) == 1                                  # but active on green
    assert request(green, green_auth, dict(cookie), clock) == 200


def test_a_restore_cannot_complete_for_a_username_renamed_while_it_ran():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    cookie = sign_in(svc, clock)
    green, green_auth = restart(fake, clock)

    def blue_renames():
        stale = copy.deepcopy(fake.items['SUBJECT#' + EMAIL])
        blue, _ = stored_service(fake)
        sign_in(blue, clock, email='renamed@example.org')
        fake.items['SUBJECT#' + EMAIL] = stale              # the old SUBJECT stays

    fake.after_read['NAMEID#'] = blue_renames
    assert request(green, green_auth, dict(cookie), clock) == 401
    assert 'SUBJECT#' + EMAIL in fake.items                 # only the owner moved


def test_a_ceiling_end_deletes_the_grant_however_recent_its_activity():
    # The sweep in current_group_identity ends every session of the subject
    # past its ceiling; that delete must not wait for the grant to look idle.
    fake, clock = FakeDynamo(), Clock()
    svc, auth = stored_service(fake, policy=IDLE)
    first = sign_in(svc, clock)
    first_key = SAML.SessionGrantStore.grant_key(first['saml_assertion_marker'])
    for _ in range(4):                     # the first in use for 3 h 20 min
        clock.now += 50 * 60
        assert request(svc, auth, first, clock, headers=TYPING) == 200
    second = sign_in(svc, clock)
    for _ in range(6):                     # both in use until past the first's ceiling
        clock.now += 50 * 60
        request(svc, auth, first, clock, headers=TYPING)
        assert request(svc, auth, second, clock, headers=TYPING) == 200
    assert first_key not in fake.items and len(fake.grants()) == 1
    assert set(fake.threads) == {'saml-session-store_0'}       # never on the event loop


def test_a_restore_cannot_complete_across_a_revocation_and_new_sign_in_while_it_ran():
    # Same claims and owner afterwards; only the generation tells them apart.
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    cookie = sign_in(svc, clock)
    green, green_auth = restart(fake, clock)

    def blue_revokes_and_signs_in_again():
        blue, _ = stored_service(fake)
        blue._revoke_owned_group_account({'email': EMAIL, 'name_id': 'stable-subject', 'groups': []})
        blue._store_drain()
        sign_in(blue, clock)

    fake.after_read['NAMEID#'] = blue_revokes_and_signs_in_again
    assert request(green, green_auth, dict(cookie), clock) == 401


def test_a_failed_second_read_restores_nothing():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    cookie = sign_in(svc, clock)
    green, green_auth = restart(fake, clock)
    fake.after_read['NAMEID#'] = lambda: fake.failures.__setitem__(('get_item', 'SUBJECT#'), throttled)
    assert request(green, green_auth, dict(cookie), clock) == 503
    assert cookie['saml_assertion_marker'] not in green._group_role_session_markers.get(EMAIL, {})


# ── Codex on #15, third review ───────────────────────────────────────────────
def test_a_refused_restore_deletes_nothing_for_a_rename_completed_while_it_ran():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    cookie = sign_in(svc, clock)
    green, green_auth = restart(fake, clock)

    def blue_renames():
        fake.failures[('delete_item', None)] = throttled
        blue, _ = stored_service(fake)
        sign_in(blue, clock, email='renamed@example.org')
        fake.failures.clear()

    fake.after_read['NAMEID#'] = blue_renames
    assert request(green, green_auth, dict(cookie), clock) == 401
    assert 'SUBJECT#renamed@example.org' in fake.items       # the newer identity survives


def test_a_restore_that_cannot_rebuild_the_account_revokes_nothing_durable():
    fake, clock = FakeDynamo(), Clock()
    blue, blue_auth = stored_service(fake)
    cookie = sign_in(blue, clock)
    green, green_auth = restart(fake, clock, provisioning=False)
    assert request(green, green_auth, dict(cookie), clock) == 401
    assert 'SUBJECT#' + EMAIL in fake.items and [k for k in fake.items if k.startswith('NAMEID#')]
    clock.now += 61
    assert request(blue, blue_auth, dict(cookie), clock) == 200


def test_a_sign_in_here_during_a_restore_is_not_reconciled_away():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    cookie = sign_in(svc, clock)
    green, green_auth = restart(fake, clock)
    newer = types.MappingProxyType({'subject': EMAIL, 'name_id': 'stable-subject', 'groups': ('B',)})

    def green_signs_in():                        # its own sign-in completes meanwhile
        green._group_role_identities = {**getattr(green, '_group_role_identities', {}), EMAIL: newer}
        green._identity_generations()[EMAIL] = 'newer-generation'

    fake.after_read['NAMEID#'] = green_signs_in
    assert request(green, green_auth, dict(cookie), clock) == 401
    assert green._group_role_identities[EMAIL] is newer
    assert green._identity_generations()[EMAIL] == 'newer-generation'


def test_a_revocation_here_during_a_restore_is_not_undone():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    cookie = sign_in(svc, clock)
    green, green_auth = restart(fake, clock)
    fake.after_read['NAMEID#'] = lambda: green._revoke_owned_group_account(
        {'email': EMAIL, 'name_id': 'stable-subject', 'groups': []}, durable=False)
    assert request(green, green_auth, dict(cookie), clock) == 401
    assert EMAIL not in green_auth.user_map


def _concurrent(svc, auth, cookie, clock, count):
    """``count`` requests with one cookie through the real guard, at once."""
    async def authorized_userid(_request):
        identity = cookie.get('AIOHTTP_SECURITY')
        return identity if identity in auth.user_map else None

    async def handler(_request):
        if await authorized_userid(_request) is None:
            return web.Response(status=401)
        return web.Response(text='ok')

    security = types.ModuleType('aiohttp_security')
    security.authorized_userid = authorized_userid
    sessions = types.ModuleType('aiohttp_session')
    sessions.get_session = AsyncMock(side_effect=lambda _r: _Cookie(cookie))

    async def run():
        requests = [SimpleNamespace(path='/plugins/infosec_agent/api/status', method='GET',
                                    headers={'Accept': 'application/json'}) for _ in range(count)]
        return await asyncio.gather(*(svc.guard_group_session(r, handler) for r in requests))

    with patch('time.time', clock), \
            patch.dict(sys.modules, {'aiohttp_security': security, 'aiohttp_session': sessions}):
        responses = asyncio.run(run())
    svc._store_drain()
    return [r.status for r in responses]


def test_concurrent_requests_with_one_cookie_share_one_restore():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    cookie = sign_in(svc, clock)
    green, green_auth = restart(fake, clock)
    grants_read = fake.count('get_item', 'GRANT#')
    # The first restore pauses in its re-read, the account already rebuilt.
    reads = {'subject': 0}

    def slow_second_subject_read():
        reads['subject'] += 1
        time.sleep(0.3)

    fake.after_read['NAMEID#'] = lambda: fake.after_read.__setitem__('SUBJECT#', slow_second_subject_read)
    assert _concurrent(green, green_auth, cookie, clock, 3) == [200, 200, 200]
    assert 'saml_assertion_marker' in cookie
    assert fake.count('get_item', 'GRANT#') - grants_read == 1


def test_the_session_status_endpoint_asks_for_a_retry_during_an_outage():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    cookie = sign_in(svc, clock)
    svc2, auth2 = restart(fake, clock)
    fake.failures[('get_item', None)] = unreachable

    async def authorized_userid(_request):
        return None

    security = types.ModuleType('aiohttp_security')
    security.authorized_userid = authorized_userid
    sessions = types.ModuleType('aiohttp_session')
    sessions.get_session = AsyncMock(side_effect=lambda _r: _Cookie(cookie))
    with patch('time.time', clock), \
            patch.dict(sys.modules, {'aiohttp_security': security, 'aiohttp_session': sessions}):
        response = asyncio.run(svc2.saml_session_status_handler(
            SimpleNamespace(method='GET', headers={'Accept': 'application/json'})))
    assert response.status == 503 and response.headers['Retry-After'] == '5'


def test_an_outage_answers_a_page_load_with_a_retrying_page():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    cookie = sign_in(svc, clock)
    svc2, auth2 = restart(fake, clock)
    fake.failures[('get_item', None)] = unreachable
    assert request(svc2, auth2, cookie, clock, path='/', headers={'Accept': 'text/html'}) == 503
    assert 'saml_assertion_marker' in cookie


def test_a_restore_evicts_only_locally():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    first, second = sign_in(svc, clock), sign_in(svc, clock)
    green, green_auth = restart(fake, clock)
    green._MAX_GROUP_SESSIONS = 1
    assert request(green, green_auth, dict(first), clock) == 200
    assert request(green, green_auth, dict(second), clock) == 200     # evicts the first here
    assert len(fake.grants()) == 2


def test_an_outage_answer_does_not_carry_over_to_the_next_request_on_a_connection():
    # aiohttp serves a keep-alive connection's requests in one task, so a
    # context variable set by one request is still set for the next.
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    cookie = sign_in(svc, clock)
    svc2, auth2 = restart(fake, clock)
    fake.failures[('get_item', None)] = unreachable
    cookies = [dict(cookie), {}]                # then a request with no SAML session

    async def authorized_userid(_request):
        identity = _request.cookie.get('AIOHTTP_SECURITY')
        return identity if identity in auth2.user_map else None

    async def handler(_request):
        return web.Response(status=401 if await authorized_userid(_request) is None else 200)

    security = types.ModuleType('aiohttp_security')
    security.authorized_userid = authorized_userid
    sessions = types.ModuleType('aiohttp_session')
    sessions.get_session = AsyncMock(side_effect=lambda r: _Cookie(r.cookie))

    async def one_connection():
        statuses = []
        for jar in cookies:
            req = SimpleNamespace(path='/plugins/infosec_agent/api/status', method='GET',
                                  headers={'Accept': 'application/json'}, cookie=jar)
            statuses.append((await svc2.guard_group_session(req, handler)).status)
        return statuses

    with patch('time.time', clock), \
            patch.dict(sys.modules, {'aiohttp_security': security, 'aiohttp_session': sessions}):
        assert asyncio.run(one_connection()) == [503, 401]



def test_a_sign_out_during_an_outage_takes_effect_once_the_store_is_back():
    fake, clock = FakeDynamo(), Clock()
    svc, auth = stored_service(fake)
    cookie = sign_in(svc, clock)
    copy_of_cookie = dict(cookie)
    fake.failures[('delete_item', None)] = unreachable
    request(svc, auth, cookie, clock, path='/logout')
    assert len(fake.grants()) == 1
    deletes = fake.count('delete_item')
    for _ in range(5):                                  # still down: at +10 s and +40 s only
        clock.now += 10
        request(svc, auth, {}, clock)
    assert fake.count('delete_item') - deletes == 2
    fake.failures.clear()
    clock.now += 31
    request(svc, auth, {}, clock)                      # any later request retries it
    assert fake.grants() == {}
    assert set(fake.threads) == {'saml-session-store_0'}
    svc2, auth2 = restart(fake, clock)
    assert request(svc2, auth2, copy_of_cookie, clock) == 401


def test_forced_rechecks_are_throttled_during_an_outage():
    fake, clock = FakeDynamo(), Clock()
    svc, auth = stored_service(fake, policy=IDLE)
    cookie = sign_in(svc, clock)
    clock.now += 3590                                  # near the idle limit: forced rechecks
    fake.failures[('get_item', None)] = throttled
    reads = fake.count('get_item')
    for _ in range(4):
        clock.now += 1
        request(svc, auth, dict(cookie), clock)
    assert fake.count('get_item') - reads == 1
    clock.now += 5
    request(svc, auth, dict(cookie), clock)
    assert fake.count('get_item') - reads == 2


# ── Codex on #15, fourth review ──────────────────────────────────────────────
def _concurrent_cookies(svc, auth, cookies, clock):
    """One request per cookie through the real guard, all at once."""
    async def authorized_userid(_request):
        identity = _request.cookie.get('AIOHTTP_SECURITY')
        return identity if identity in auth.user_map else None

    async def handler(_request):
        return web.Response(status=401 if await authorized_userid(_request) is None else 200)

    security = types.ModuleType('aiohttp_security')
    security.authorized_userid = authorized_userid
    sessions = types.ModuleType('aiohttp_session')
    sessions.get_session = AsyncMock(side_effect=lambda r: _Cookie(r.cookie))

    async def run():
        requests = [SimpleNamespace(path='/plugins/infosec_agent/api/status', method='GET',
                                    headers={'Accept': 'application/json'}, cookie=jar)
                    for jar in cookies]
        return await asyncio.gather(*(svc.guard_group_session(r, handler) for r in requests))

    with patch('time.time', clock), \
            patch.dict(sys.modules, {'aiohttp_security': security, 'aiohttp_session': sessions}):
        responses = asyncio.run(run())
    svc._store_drain()
    return [r.status for r in responses]


def _pause_first_reread(fake):
    # The first restore pauses in its re-read, the account already rebuilt,
    # while the second browser's restore takes its snapshot and reads.
    fake.after_read['NAMEID#'] = lambda: fake.after_read.__setitem__(
        'SUBJECT#', lambda: time.sleep(0.3))


def test_two_browsers_restoring_at_once_both_keep_their_sessions():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    first, second = sign_in(svc, clock), sign_in(svc, clock)
    green, green_auth = restart(fake, clock)
    _pause_first_reread(fake)
    assert _concurrent_cookies(green, green_auth, [first, second], clock) == [200, 200]
    assert 'saml_assertion_marker' in first and 'saml_assertion_marker' in second


def test_a_changed_claims_sign_in_here_during_a_restore_still_stands_it_down():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    cookie = sign_in(svc, clock)
    green, green_auth = restart(fake, clock)

    def green_signs_in_with_other_claims():
        newer = types.MappingProxyType({'subject': EMAIL, 'name_id': 'stable-subject', 'groups': ('B',)})
        green._group_role_identities = {**getattr(green, '_group_role_identities', {}), EMAIL: newer}
        green._group_role_accounts = {EMAIL: ('stable-subject', green_auth.User(EMAIL, 'x', ('blue', 'app')), True)}
        green_auth.user_map[EMAIL] = green._group_role_accounts[EMAIL][1]
        green._identity_generations()[EMAIL] = fake.items['SUBJECT#' + EMAIL]['generation']['S']

    fake.after_read['NAMEID#'] = green_signs_in_with_other_claims
    assert request(green, green_auth, dict(cookie), clock) == 401


def _appears_here_during_reads(fake, green, green_auth, *, username=EMAIL, groups=('A', 'R'),
                               generation=None):
    """A live identity for the subject's NameID appears on green mid-restore."""
    def sign_in_here():
        identity = types.MappingProxyType({'subject': username, 'name_id': 'stable-subject',
                                           'groups': groups})
        user = green_auth.User(username, 'x', ('red', 'blue', 'app'))
        green_auth.user_map[username] = user
        green._group_role_accounts = {username: ('stable-subject', user, True)}
        green._group_role_identities = {username: identity}
        green._group_role_session_markers = {username: {}}      # as a sign-in leaves it
        green._identity_generations()[username] = (
            generation or fake.items['SUBJECT#' + EMAIL]['generation']['S'])
    fake.after_read['NAMEID#'] = sign_in_here


def test_a_same_claims_sign_in_here_under_a_new_generation_still_stands_a_restore_down():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    cookie = sign_in(svc, clock)
    green, green_auth = restart(fake, clock)
    _appears_here_during_reads(fake, green, green_auth, generation='a-newer-generation')
    assert request(green, green_auth, dict(cookie), clock) == 401
    assert green._identity_generations()[EMAIL] == 'a-newer-generation'


def test_a_rename_here_during_a_restore_still_stands_it_down():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    cookie = sign_in(svc, clock)
    green, green_auth = restart(fake, clock)
    _appears_here_during_reads(fake, green, green_auth, username='renamed@example.org')
    assert request(green, green_auth, dict(cookie), clock) == 401
    assert 'renamed@example.org' in green._group_role_identities


def test_the_same_identity_appearing_here_during_a_restore_is_compatible():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    cookie = sign_in(svc, clock)
    green, green_auth = restart(fake, clock)
    _appears_here_during_reads(fake, green, green_auth)
    assert request(green, green_auth, dict(cookie), clock) == 200



# ── AWS Security Agent (MEDIUM) on caldera-deployalt#594 ─────────────────────
SHORT = {**POLICY, 'session_max_lifetime_seconds': 3600}


def test_a_shortened_lifetime_refuses_restores_with_a_longer_deadline():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)                      # signed in under the 8 h policy
    cookie = sign_in(svc, clock)
    svc2, auth2 = restart(fake, clock, policy=SHORT)   # the operator shortens it to 1 h
    assert request(svc2, auth2, dict(cookie), clock) == 401
    assert EMAIL not in auth2.user_map


def test_a_restore_under_a_shortened_lifetime_keeps_a_deadline_that_fits():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    cookie = sign_in(svc, clock)
    stored = float(fake.grants()[SAML.SessionGrantStore.grant_key(
        cookie['saml_assertion_marker'])]['expires_at']['N'])
    clock.now += 7.5 * 3600                            # 30 min left, inside the new 1 h
    _tamper(fake, cookie, last_activity={'N': str(clock.now - 60)})   # in use until now
    svc2, auth2 = stored_service(fake, policy=SHORT)
    assert request(svc2, auth2, dict(cookie), clock) == 200
    restored = svc2._group_role_session_markers[EMAIL][cookie['saml_assertion_marker']]
    assert restored['expires_at'] == stored and restored['expires_at'] <= clock.now + 3600


def test_a_lifetime_shortened_while_running_ends_longer_sessions_at_the_recheck():
    fake, clock = FakeDynamo(), Clock()
    svc, auth = stored_service(fake)
    cookie = sign_in(svc, clock)
    svc._saml_config['group_role_policy'] = {**SHORT, 'session_store': dict(STORE)}
    clock.now += 30
    assert request(svc, auth, dict(cookie), clock) == 200   # rechecked once a minute
    clock.now += 31
    assert request(svc, auth, dict(cookie), clock) == 401


# ── Codex P2 on #15: a sign-in's NAMEID and SUBJECT change together ─────────
RENAMED = 'renamed@example.org'
IDENTITY = {'email': EMAIL, 'name_id': 'stable-subject', 'groups': ['A', 'R']}
NAME_KEY = SAML.SessionGrantStore._name_key('stable-subject')


def _rename_elsewhere_after_read(fake, clock):
    """Green completes a rename (same subject, new username) right after the
    sign-in under test read its SUBJECT. Holds green's cookie once it ran."""
    green = {}

    def green_renames():
        svc, _ = stored_service(fake)
        green['cookie'] = sign_in(svc, clock, email=RENAMED)

    fake.after_read['SUBJECT#' + EMAIL] = green_renames
    return green


def _role_select(svc, clock):
    """The browser submits the role picker; the sign-in completes there."""
    with patch('time.time', clock):
        token = svc._store_pending_auth(dict(IDENTITY))
        post = SimpleNamespace(method='POST', post=AsyncMock(return_value={'token': token, 'role': 'red'}))
        return asyncio.run(svc.saml_role_select_handler(post)).status


def _acs(svc, clock):
    """A verified assertion arrives; the sign-in is reconciled before any picker."""
    response = SimpleNamespace(
        get_identity=lambda: {'email': [EMAIL], 'groups': list(IDENTITY['groups'])},
        get_subject=lambda: SimpleNamespace(text=IDENTITY['name_id']))
    svc._get_saml2_client = lambda: SimpleNamespace(parse_authn_request_response=lambda *a: response)
    svc._claim_assertion = lambda assertion: True
    request = SimpleNamespace(method='POST', path='/saml/acs',
                              post=AsyncMock(return_value={'SAMLResponse': 'verified'}))
    with patch('time.time', clock):
        try:
            return asyncio.run(svc.saml_acs_handler(request)).status
        except web.HTTPException as exc:
            return exc.status


def _assert_rename_stands(fake, clock, green):
    assert fake.items[NAME_KEY]['username'] == {'S': RENAMED}
    assert 'SUBJECT#' + RENAMED in fake.items and 'SUBJECT#' + EMAIL not in fake.items
    fresh, fresh_auth = restart(fake, clock)
    assert request(fresh, fresh_auth, dict(green['cookie']), clock) == 200


def test_a_sign_in_records_owner_and_identity_in_one_transaction():
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    sign_in(svc, clock)
    assert fake.transactions == [[NAME_KEY, 'SUBJECT#' + EMAIL]]
    assert not fake.count('put_item', 'NAMEID#') and not fake.count('put_item', 'SUBJECT#')
    assert fake.items[NAME_KEY]['username'] == {'S': EMAIL}
    assert fake.items['SUBJECT#' + EMAIL]['generation'] == {'S': svc._identity_generations()[EMAIL]}
    svc2, _ = restart(fake, clock)                       # an uncontested rename moves both
    renamed = sign_in(svc2, clock, email=RENAMED)
    # The old username's SUBJECT goes in the same transaction (AWS on deployalt#602).
    assert fake.transactions[-1] == [NAME_KEY, 'SUBJECT#' + RENAMED, 'SUBJECT#' + EMAIL]
    assert not fake.count('delete_item', 'SUBJECT#')
    assert fake.items[NAME_KEY]['username'] == {'S': RENAMED}
    assert 'SUBJECT#' + EMAIL not in fake.items
    svc3, auth3 = restart(fake, clock)
    assert request(svc3, auth3, dict(renamed), clock) == 200


def test_a_stale_sign_in_cannot_undo_a_rename_completed_while_it_ran():
    # Blue read the old username's SUBJECT; green then completed a rename.
    # Blue's conditional SUBJECT write fails, and its NAMEID write must not
    # land without it: the new username's sessions keep restoring.
    fake, clock = FakeDynamo(), Clock()
    blue, _ = stored_service(fake)
    sign_in(blue, clock)
    green = _rename_elsewhere_after_read(fake, clock)
    with patch('time.time', clock):
        assert not asyncio.run(blue._apply_group_role(dict(IDENTITY), 'red'))
    blue._store_drain()
    assert green['cookie']
    _assert_rename_stands(fake, clock, green)


@pytest.mark.parametrize('complete', [_role_select, _acs])
def test_a_stale_sign_in_refused_at_the_handler_revokes_nothing_in_the_store(complete):
    # The handlers revoke a refused sign-in's subject; a refusal that lost a
    # race must not delete the SUBJECT and NAMEID the rename just recorded.
    fake, clock = FakeDynamo(), Clock()
    blue, blue_auth = stored_service(fake)
    sign_in(blue, clock)
    green = _rename_elsewhere_after_read(fake, clock)
    assert complete(blue, clock) == 403
    blue._store_drain()
    assert EMAIL not in blue_auth.user_map               # refused here
    _assert_rename_stands(fake, clock, green)


@pytest.mark.parametrize('reason', ['ThrottlingError', 'TransactionConflict'])
@pytest.mark.parametrize('complete', [_role_select, _acs])
def test_a_sign_in_refused_by_a_store_failure_still_revokes_in_the_store(complete, reason):
    # A throttled or conflicting transaction is cancelled too, but it is a
    # failure, not a lost race (nothing newer was written): the refusal
    # revokes the subject's stored identity as before, so a downgraded
    # account's old grants cannot be restored (AWS review on deployalt#602).
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    old = sign_in(svc, clock)
    fake.cancel['SUBJECT#'] = reason
    assert complete(svc, clock) == 403
    svc._store_drain()
    fake.cancel.clear()
    assert 'SUBJECT#' + EMAIL not in fake.items and NAME_KEY not in fake.items
    fresh, fresh_auth = restart(fake, clock)
    assert request(fresh, fresh_auth, dict(old), clock) == 401


@pytest.mark.parametrize('reason, expected, outcome', [
    ('ConditionalCheckFailed', 'stale', False),           # the SUBJECT changed since read
    ('TransactionConflict', 'current', SAML.SessionStoreError),   # contention, not a newer record
    ('ThrottlingError', 'current', SAML.SessionStoreError),
    ('ValidationError', 'current', SAML.SessionStoreError),
])
def test_a_cancelled_transaction_leaves_the_nameid_and_subject_unchanged(reason, expected, outcome):
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    sign_in(svc, clock, email=RENAMED)                   # NAMEID -> renamed, its SUBJECT
    sign_in(svc, clock, name_id='other-subject')         # SUBJECT#EMAIL, another subject's
    before = copy.deepcopy(fake.items)
    generation = fake.items['SUBJECT#' + EMAIL]['generation']['S']
    if reason != 'ConditionalCheckFailed':
        fake.cancel['NAMEID#'] = reason
    store = svc._session_store()
    # Move stable-subject's NAMEID to EMAIL and overwrite EMAIL's SUBJECT.
    write = functools.partial(store.record_identity, EMAIL, 'stable-subject', ('A', 'R'), 'g-new',
                              clock.now + 3600, generation if expected == 'current' else 'g-stale',
                              expected_owner=RENAMED)
    if outcome is False:
        assert write() is False
    else:
        with pytest.raises(outcome) as raised:
            write()
        assert str(raised.value) == 'TransactionCanceledException'
    assert fake.items == before
    assert fake.items[NAME_KEY]['username'] == {'S': RENAMED}


def test_the_fake_raises_what_botocore_raises_for_a_cancelled_transaction():
    # The shape record_identity reads, as botocore's JSON parser and modeled
    # error fields produce it from DynamoDB's wire response.
    import botocore.session
    from botocore.endpoint import Endpoint
    from botocore.parsers import create_parser
    reasons = [{'Code': 'None'}, {'Code': 'ConditionalCheckFailed',
                                  'Message': 'The conditional request failed'}]
    client = botocore.session.get_session().create_client(
        'dynamodb', region_name='us-west-2', aws_access_key_id='x', aws_secret_access_key='y')
    operation = client.meta.service_model.operation_model('TransactWriteItems')
    wire = {'status_code': 400, 'headers': {}, 'body': json.dumps({
        '__type': 'com.amazonaws.dynamodb.v20120810#TransactionCanceledException',
        'Message': FakeDynamo.cancelled(reasons).response['Message'],
        'CancellationReasons': reasons}).encode()}
    parser = create_parser('json')
    parsed = parser.parse(wire, operation.output_shape)
    Endpoint._add_modeled_error_fields(None, wire, parsed, operation, parser)
    parsed.pop('ResponseMetadata', None)
    assert parsed == FakeDynamo.cancelled(reasons).response


THIRD = 'third@example.org'


@pytest.mark.parametrize('complete', ['apply', _role_select, _acs])
def test_a_rename_that_lost_a_race_deletes_nothing_the_winner_wrote(complete):
    # AWS on deployalt#602: a refused rename used to delete the store's
    # owner's SUBJECT before its transaction failed, so the instance that won
    # the race lost its sessions. Blue signed in as EMAIL; a restarted blue
    # signs the same subject in as RENAMED, and green completes a rename to
    # THIRD right after blue read the NAMEID.
    fake, clock = FakeDynamo(), Clock()
    first, _ = stored_service(fake)
    sign_in(first, clock)
    blue, blue_auth = restart(fake, clock)
    green = {}

    def green_renames():
        svc, _ = stored_service(fake)
        green['cookie'] = sign_in(svc, clock, email=THIRD)
        green['items'] = copy.deepcopy(fake.items)

    fake.after_read['NAMEID#'] = green_renames
    identity = dict(IDENTITY, email=RENAMED)
    if complete == 'apply':
        with patch('time.time', clock):
            assert asyncio.run(blue._apply_group_role(identity, 'red')) is SAML._SUPERSEDED
    else:
        IDENTITY_BEFORE = dict(IDENTITY)
        IDENTITY.update(identity)
        try:
            assert complete(blue, clock) == 403
        finally:
            IDENTITY.clear()
            IDENTITY.update(IDENTITY_BEFORE)
    blue._store_drain()
    assert green['cookie']
    assert fake.items == green['items']                  # nothing deleted or written
    assert fake.items[NAME_KEY]['username'] == {'S': THIRD}
    if complete != 'apply':
        assert RENAMED not in blue_auth.user_map         # the handler refused it here
    fresh, fresh_auth = restart(fake, clock)
    assert request(fresh, fresh_auth, dict(green['cookie']), clock) == 200


def test_a_nameid_record_without_a_username_does_not_block_sign_in():
    # get_name_owner reads it as no owner; the transaction's condition must
    # agree, or the NameID could never sign in again.
    fake, clock = FakeDynamo(), Clock()
    fake.items[NAME_KEY] = {'pk': {'S': NAME_KEY}, 'ttl': {'N': '1'}}
    svc, auth = stored_service(fake)
    cookie = sign_in(svc, clock)
    assert fake.items[NAME_KEY]['username'] == {'S': EMAIL}
    fresh, fresh_auth = restart(fake, clock)
    assert request(fresh, fresh_auth, dict(cookie), clock) == 200


@pytest.mark.parametrize('cancel', [None, 'ThrottlingError'])
def test_a_refused_identity_write_logs_the_idp_username_escaped(caplog, cancel):
    # AWS on deployalt#602: the username is the IdP's email claim; a CR/LF in
    # it must not forge a log line.
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    svc.log = logging.getLogger('saml-under-test')
    forged = 'a@example.org\nSAML auth succeeded for admin@example.org'
    svc._group_role_identities = {forged: {'subject': forged, 'name_id': 'n', 'groups': ('A',)}}
    svc._identity_generations()[forged] = 'g'
    fake.items['SUBJECT#' + forged] = {'pk': {'S': 'SUBJECT#' + forged}, 'generation': {'S': 'other'}}
    if cancel:
        fake.cancel['SUBJECT#'] = cancel
    with caplog.at_level(logging.ERROR), patch('time.time', clock):
        outcome = asyncio.run(svc._persist_subject(forged, {'generation': 'stale'}, None))
    assert outcome is (False if cancel else SAML._SUPERSEDED)
    messages = [r.getMessage() for r in caplog.records if 'SAML identity' in r.getMessage()]
    assert messages and all('\n' not in m and repr(forged) in m for m in messages)


@pytest.mark.parametrize('change', [{'groups': ('R',)}, {'email': RENAMED}])
def test_a_completed_sign_in_still_deletes_the_grants_it_replaced(change):
    # The deletes a sign-in defers until its transaction commits (AWS on
    # deployalt#602) still run when it does: changed claims end the old
    # identity's stored sessions, and an in-process rename the old username's.
    fake, clock = FakeDynamo(), Clock()
    svc, _ = stored_service(fake)
    sign_in(svc, clock)
    replaced = [k for k in fake.items if k.startswith('GRANT#')]
    assert replaced
    sign_in(svc, clock, **change)
    assert not [k for k in replaced if k in fake.items]
    assert [k for k in fake.items if k.startswith('GRANT#')]      # the new session's
