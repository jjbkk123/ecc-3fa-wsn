"""Problems found in the paper while implementing it (ORIGINAL), and the effect of
our fixes (ENHANCED). See docs/implementation_notes.md, items F1-F3."""
import pytest

from tfake import AuthError, authenticate


# F1 ---------------------------------------------------------------------------
def test_F1_password_update_breaks_next_login_original(orig):
    """P1-P2 only update the smart card. GWN still stores the old HPW_i, so the
    next login fails at A2 (D3 mismatch): the user is locked out."""
    authenticate(orig.alice, orig.gw, orig.s1)
    orig.alice.change_password("correct horse", "new secret")
    with pytest.raises(AuthError) as e:
        authenticate(orig.alice, orig.gw, orig.s1)
    assert e.value.step == "A2"


def test_F1_fixed_by_P3_enhanced(enh):
    authenticate(enh.alice, enh.gw, enh.s1)
    enh.alice.change_password("correct horse", "new secret", enh.gw)
    sk_u, sk_s, _ = authenticate(enh.alice, enh.gw, enh.s1)
    assert sk_u == sk_s


def test_F1_old_password_no_longer_works_enhanced(enh):
    enh.alice.change_password("correct horse", "new secret", enh.gw)
    with pytest.raises(AuthError):
        m1, _ = enh.alice.a1(PW="correct horse")
        enh.gw.a2(m1, enh.s1.SID)


# F2 ---------------------------------------------------------------------------
def _session_with_lost_m4(w):
    m1, us = w.alice.a1()
    m2, gs = w.gw.a2(m1, w.s1.SID)
    m3 = w.s1.a3(m2)
    w.gw.a4(gs, m3)            # GWN updates TID -> TID' ...
    # ... but M4 is dropped by the attacker / network: the card is not updated.


def test_F2_desynchronisation_original(orig):
    _session_with_lost_m4(orig)
    with pytest.raises(AuthError) as e:
        authenticate(orig.alice, orig.gw, orig.s1)
    assert e.value.reason == "unknown TID"          # permanent denial of service


def test_F2_fixed_enhanced(enh):
    _session_with_lost_m4(enh)
    sk_u, sk_s, _ = authenticate(enh.alice, enh.gw, enh.s1)
    assert sk_u == sk_s


def test_F2_enhanced_table_stays_bounded(enh):
    for _ in range(5):
        _session_with_lost_m4(enh)
        authenticate(enh.alice, enh.gw, enh.s1)
    m1, _ = enh.alice.a1()
    rec = enh.gw.users[m1.TID]
    assert len(rec.tids) <= 2


# F3 ---------------------------------------------------------------------------
def test_F3_long_term_rg_disclosed_original(orig):
    """D4 and D11 mask r_g, but the sensor and the user unmask it. Since r_g is the
    gateway's long-term private key (R_g = r_g.P is stored on every smart card),
    every sensor and every user learns it, in every session."""
    rg = orig.gw.rg.to_bytes()
    authenticate(orig.alice, orig.gw, orig.s1)
    authenticate(orig.bob, orig.gw, orig.s2)
    assert orig.s1.last_rg_seen == rg
    assert orig.alice.last_rg_seen == rg
    assert orig.s2.last_rg_seen == rg
    assert orig.bob.last_rg_seen == rg


def test_F3_consequence_insider_unmasks_ep(orig):
    """With r_g, a curious sensor (or user) computes D0 = r_g.R_u for *any* session
    it eavesdrops, and so strips D0 from e_i' = x_i' XOR D0 XOR K_i'. We found no
    complete attack from this, but it breaks the paper's freshness assumption
    #(r_g) (BAN A6/A8) and the protection D0 is meant to give."""
    from tfake.primitives import Scalar, xor
    authenticate(orig.bob, orig.gw, orig.s2)               # insider S2 learns r_g
    stolen_rg = Scalar.from_bytes(orig.s2.last_rg_seen)
    _, _, (m1, _m2, _m3, m4) = authenticate(orig.alice, orig.gw, orig.s1)
    D0 = stolen_rg.times(m1.Ru)
    leaked = xor(m4.ep, D0)                                  # = x_i' XOR K_i'
    from tfake.primitives import h
    # verify against the gateway's ground truth
    m1b, _ = orig.alice.a1()                                 # current TID == TID'
    xip = h(m1b.TID, orig.gw.KG)
    Kip = h(m1b.TID, orig.gw.users[m1b.TID].HPW)
    assert leaked == xor(xip, Kip)


def test_F3_fixed_enhanced(enh):
    rg = enh.gw.rg.to_bytes()
    seen = set()
    for _ in range(3):
        authenticate(enh.alice, enh.gw, enh.s1)
        assert enh.s1.last_rg_seen != rg
        assert enh.s1.last_rg_seen == enh.alice.last_rg_seen   # both agree on n_g
        seen.add(enh.s1.last_rg_seen)
    assert len(seen) == 3                                     # fresh per session
