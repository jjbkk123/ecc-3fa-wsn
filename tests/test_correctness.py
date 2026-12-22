"""Functional correctness: the protocol works for honest parties (both variants)."""
import pytest

from tfake import AuthError, authenticate
from tfake import fuzzy


def test_session_key_agreement(world):
    sk_u, sk_s, _ = authenticate(world.alice, world.gw, world.s1)
    assert sk_u == sk_s
    assert len(sk_u) == 32


def test_repeated_sessions_rotate_identity_and_key(world):
    keys, tids = set(), set()
    for _ in range(5):
        sk_u, sk_s, (m1, *_r) = authenticate(world.alice, world.gw, world.s1)
        assert sk_u == sk_s
        keys.add(sk_u)
        tids.add(m1.TID)
    assert len(keys) == 5, "session keys must be fresh"
    assert len(tids) == 5, "TID must change every session (anonymity/unlinkability)"


def test_multiple_users_and_sensors(world):
    for user in (world.alice, world.bob):
        for sensor in (world.s1, world.s2):
            sk_u, sk_s, _ = authenticate(user, world.gw, sensor)
            assert sk_u == sk_s


def test_list_counter_increments(world):
    for _ in range(3):
        authenticate(world.alice, world.gw, world.s1)
    m1, _ = world.alice.a1()          # current TID of alice
    assert world.gw.users[m1.TID].List == 3


def test_noisy_biometric_accepted(world):
    # up to (REP-1)//2 = 3 flipped bits per 7-bit block are corrected
    noisy = fuzzy.noisy(world.alice.bio, 3)
    m1, us = world.alice.a1(bio=noisy)
    m2, gs = world.gw.a2(m1, world.s1.SID)
    m4 = world.gw.a4(gs, world.s1.a3(m2))
    assert world.alice.a5(us, m4) == world.s1.last_session_key


def test_password_update_then_login_enhanced(enh):
    enh.alice.change_password("correct horse", "new secret", enh.gw)
    sk_u, sk_s, _ = authenticate(enh.alice, enh.gw, enh.s1)
    assert sk_u == sk_s


def test_logout_revokes_card(world):
    authenticate(world.alice, world.gw, world.s1)
    m1, _ = world.alice.a1()
    tid = m1.TID
    world.alice.logout(world.gw)
    assert tid not in world.gw.users
    with pytest.raises(AuthError):
        world.alice.a1()


def test_other_users_unaffected_by_logout(world):
    world.alice.logout(world.gw)
    sk_u, sk_s, _ = authenticate(world.bob, world.gw, world.s1)
    assert sk_u == sk_s
