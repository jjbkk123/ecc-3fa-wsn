"""Attack simulations. Passing these tests means the attack is *detected in our
simulation*; it is functional evidence, not a proof of security."""
import secrets

import pytest

from tfake import AuthError, User, authenticate
from tfake import fuzzy
from tfake.primitives import OPS, Scalar
from tfake.protocol import DELTA_T, M1, M2, M3, M4


# ---------------------------------------------------------------- factor checks
def test_wrong_password_rejected_by_card(world):
    # B2 is only 8 bits (n0 = 256): a wrong password passes the card 1/256 of the
    # time; then the gateway rejects it (see test_fuzzy_verifier_false_accept).
    with pytest.raises(AuthError) as e:
        m1, _ = world.alice.a1(PW="wrong password")
        world.gw.a2(m1, world.s1.SID)
    assert e.value.step in ("A1", "A2")


def test_other_persons_biometric_rejected(world):
    with pytest.raises(AuthError):
        m1, _ = world.alice.a1(bio=fuzzy.new_template())
        world.gw.a2(m1, world.s1.SID)


def test_too_noisy_biometric_rejected(world):
    with pytest.raises(AuthError):
        m1, _ = world.alice.a1(bio=fuzzy.noisy(world.alice.bio, 4))
        world.gw.a2(m1, world.s1.SID)


def test_stolen_card_without_biometric(world):
    """Attacker holds alice's card and even knows ID and password, but not the biometric."""
    thief = User("alice", "correct horse", fuzzy.new_template(), world.clock, world.variant)
    thief.card = dict(world.alice.card)
    with pytest.raises(AuthError):
        m1, _ = thief.a1()
        world.gw.a2(m1, world.s1.SID)


def test_fuzzy_verifier_false_accept(world):
    """Find a wrong password that passes the card's 8-bit B2 check, and show that the
    gateway still rejects the login (D3 mismatch). Illustrates the n0 trade-off."""
    for i in range(20_000):
        guess = f"guess-{i}"
        try:
            m1, _ = world.alice.a1(PW=guess)
        except AuthError:
            continue
        with pytest.raises(AuthError) as e:
            world.gw.a2(m1, world.s1.SID)
        assert e.value.step == "A2"
        return
    pytest.fail("no B2 collision found")


# ---------------------------------------------------------------- impersonation
def test_unregistered_user_rejected(world):
    mallory = User("mallory", "pw", fuzzy.new_template(), world.clock, world.variant)
    other_gw_card = dict(world.alice.card)  # copy layout, garbage content
    mallory.card = {k: (secrets.token_bytes(len(v)) if isinstance(v, bytes) else v)
                    for k, v in other_gw_card.items()}
    with pytest.raises(AuthError):
        m1, _ = mallory.a1()
        world.gw.a2(m1, world.s1.SID)


def test_registered_user_cannot_use_other_identity(world):
    """Bob (a legitimate user) replays Alice's TID with his own secrets."""
    m_alice, _ = world.alice.a1()
    m_bob, _ = world.bob.a1()
    forged = M1(m_bob.Ru, m_bob.D2, m_bob.D3, m_alice.TID, m_bob.T1)
    with pytest.raises(AuthError):
        world.gw.a2(forged, world.s1.SID)


def test_fake_gateway_rejected_by_sensor(world):
    m1, _ = world.alice.a1()
    m2, _ = world.gw.a2(m1, world.s1.SID)
    fake = M2(m2.Ru, m2.Rg, secrets.token_bytes(32), m2.D5, m2.D6, secrets.token_bytes(32), m2.T2)
    with pytest.raises(AuthError) as e:
        world.s1.a3(fake)
    assert e.value.step == "A3"


def test_fake_sensor_rejected_by_gateway(world):
    m1, _ = world.alice.a1()
    m2, gs = world.gw.a2(m1, world.s1.SID)
    rs = Scalar.random()
    fake = M3(rs.times_P(), secrets.token_bytes(32), secrets.token_bytes(32), world.clock.now())
    with pytest.raises(AuthError) as e:
        world.gw.a4(gs, fake)
    assert e.value.step == "A4"


def test_message_for_other_sensor_rejected(world):
    """M2 built for S1 is delivered to S2: S2 cannot verify D7 (different x_j)."""
    m1, _ = world.alice.a1()
    m2, _ = world.gw.a2(m1, world.s1.SID)
    with pytest.raises(AuthError):
        world.s2.a3(m2)


# ---------------------------------------------------------------- tampering (MITM)
def _random_point():
    return Scalar.random().times_P()


def _tamper(value):
    if isinstance(value, int):
        return value + 1
    if len(value) == 33:               # EC point: substitute attacker's own point
        return _random_point()
    b = bytearray(value)
    b[secrets.randbelow(len(b))] ^= 1 << secrets.randbelow(8)
    return bytes(b)


def _run_with_tamper(world, which, field):
    u, gw, s = world.alice, world.gw, world.s1
    m1, us = u.a1()
    if which == "M1":
        setattr(m1, field, _tamper(getattr(m1, field)))
    m2, gs = gw.a2(m1, s.SID)
    if which == "M2":
        setattr(m2, field, _tamper(getattr(m2, field)))
    m3 = s.a3(m2)
    if which == "M3":
        setattr(m3, field, _tamper(getattr(m3, field)))
    m4 = gw.a4(gs, m3)
    if which == "M4":
        setattr(m4, field, _tamper(getattr(m4, field)))
    return u.a5(us, m4)


CASES = ([("M1", f) for f in ("Ru", "D2", "D3", "TID", "T1")]
         + [("M2", f) for f in ("Ru", "Rg", "D4", "D5", "D6", "D7", "T2")]
         + [("M3", f) for f in ("Rs", "D9", "D10", "T3")]
         + [("M4", f) for f in ("Rs", "ep", "D10", "D11", "D12", "D13", "D14", "T4")])


@pytest.mark.parametrize("which,field", CASES, ids=[f"{m}.{f}" for m, f in CASES])
def test_any_modified_field_is_detected(world, which, field):
    with pytest.raises(AuthError):
        _run_with_tamper(world, which, field)


# ---------------------------------------------------------------- replay
def test_replay_after_delta_t_rejected(world):
    m1, _ = world.alice.a1()
    world.clock.advance(DELTA_T + 1)
    with pytest.raises(AuthError) as e:
        world.gw.a2(m1, world.s1.SID)
    assert "timestamp" in e.value.reason


def test_replay_of_completed_session_rejected(world):
    sk_u, sk_s, (m1, m2, m3, m4) = authenticate(world.alice, world.gw, world.s1)
    with pytest.raises(AuthError):
        world.gw.a2(m1, world.s1.SID)


def test_replay_within_delta_t_original_accepted(orig):
    """ORIGINAL: timestamps alone do not stop a replay inside the Delta-T window.
    The replayed M1 is accepted by GWN (List is increased and M2 is sent to the
    sensor), although the attacker still cannot compute the session key."""
    m1, _ = orig.alice.a1()
    orig.gw.a2(m1, orig.s1.SID)
    orig.gw.a2(m1, orig.s1.SID)          # replay accepted
    assert orig.gw.users[m1.TID].List == 2


def test_replay_within_delta_t_enhanced_rejected(enh):
    m1, _ = enh.alice.a1()
    enh.gw.a2(m1, enh.s1.SID)
    with pytest.raises(AuthError) as e:
        enh.gw.a2(m1, enh.s1.SID)
    assert "replay" in e.value.reason


# ---------------------------------------------------------------- privacy / keys
def test_identity_never_sent_in_clear(world):
    _, _, msgs = authenticate(world.alice, world.gw, world.s1)
    for m in msgs:
        for v in vars(m).values():
            if isinstance(v, bytes):
                assert b"alice" not in v


def test_known_session_key_does_not_reveal_other_keys(world):
    """Denning-Sacco style sanity check: keys of different sessions are unrelated."""
    k1, _, _ = authenticate(world.alice, world.gw, world.s1)
    k2, _, _ = authenticate(world.alice, world.gw, world.s1)
    assert k1 != k2
    assert bin(int.from_bytes(k1, "big") ^ int.from_bytes(k2, "big")).count("1") > 64
