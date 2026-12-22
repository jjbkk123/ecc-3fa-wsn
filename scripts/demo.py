"""Step-by-step demonstration for the video (about 2 minutes of screen time).

Usage:  python scripts/demo.py            # everything
        python scripts/demo.py --part 1   # 1 protocol run, 2 attacks, 3 paper findings
"""
from __future__ import annotations

import argparse
import os
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from tfake import ENHANCED, ORIGINAL, AuthError, Clock, Gateway, User, authenticate  # noqa: E402
from tfake import fuzzy  # noqa: E402
from tfake.protocol import DELTA_T  # noqa: E402

G, R, Y, B, D, X = "\033[32m", "\033[31m", "\033[33m", "\033[1m", "\033[2m", "\033[0m"
PAUSE = 0.0


def title(s):
    print(f"\n{B}{'=' * 70}\n {s}\n{'=' * 70}{X}")
    time.sleep(PAUSE)


def show(label, v):
    if isinstance(v, bytes):
        v = v.hex()
        v = v if len(v) <= 40 else v[:40] + "…"
    print(f"   {label:<10} {D}{v}{X}")


def ok(s):
    print(f" {G}✔ {s}{X}")


def bad(s):
    print(f" {R}✘ {s}{X}")


def expect_fail(desc, fn):
    try:
        fn()
        bad(f"{desc}: NOT detected")
    except AuthError as e:
        ok(f"{desc}: rejected at {e.step} ({e.reason})")


def world(variant):
    c = Clock()
    gw = Gateway(c, variant)
    s1 = gw.register_sensor("S1-temperature")
    u = User("alice", "correct horse", fuzzy.new_template(), c, variant)
    u.register(gw)
    return c, gw, s1, u


def part1():
    title("Part 1  Registration + authentication and key agreement (A1-A5)")
    c, gw, s1, u = world(ORIGINAL)
    print(" System init: GWN picks K_G, r_g; publishes P-256, P, h=SHA-256")
    show("R_g", gw.Rg)
    print(" Node registration: x_j = h(SID_j || K_G) written into S1")
    show("SID_j", s1.SID)
    print(" User registration R1-R3: smart card holds {R_g, e_i, B1, B2, beta_i}")
    for k in ("e", "B1", "B2"):
        show(k, u.card[k])

    print(f"\n{B} A1  user -> GWN{X}  (card checks B2, then builds M1)")
    m1, us = u.a1()
    for k, v in vars(m1).items():
        show(k, v)
    c.advance(5)
    print(f"{B} A2  GWN -> S_j{X}  (GWN verifies D3)")
    m2, gs = gw.a2(m1, s1.SID)
    for k, v in vars(m2).items():
        show(k, v)
    c.advance(5)
    print(f"{B} A3  S_j -> GWN{X}  (sensor verifies D7, computes SK_s)")
    m3 = s1.a3(m2)
    for k, v in vars(m3).items():
        show(k, v)
    c.advance(5)
    print(f"{B} A4  GWN -> user{X}  (GWN verifies D9)")
    m4 = gw.a4(gs, m3)
    for k, v in vars(m4).items():
        show(k, v)
    c.advance(5)
    print(f"{B} A5  user{X}  (verifies D14 and D10, computes SK_u)")
    sku = u.a5(us, m4)
    show("SK_u", sku)
    show("SK_s", s1.last_session_key)
    (ok if sku == s1.last_session_key else bad)("SK_u == SK_s : mutual authentication and key agreement succeeded")
    sizes = [m.size_bytes() for m in (m1, m2, m3, m4)]
    print(f" Message sizes (bytes): M1={sizes[0]} M2={sizes[1]} M3={sizes[2]} M4={sizes[3]}  total={sum(sizes)}")

    print("\n Three more sessions: TID and SK change every time")
    for i in range(3):
        a, b, (m1, *_r) = authenticate(u, gw, s1)
        print(f"   session {i + 2}: TID={m1.TID.hex()[:16]}…  SK={a.hex()[:16]}…  match={a == b}")


def part2():
    title("Part 2  Attack simulations")
    c, gw, s1, u = world(ORIGINAL)
    expect_fail("Wrong password", lambda: gw.a2(u.a1(PW="123456")[0], s1.SID))
    expect_fail("Another person's fingerprint", lambda: gw.a2(u.a1(bio=fuzzy.new_template())[0], s1.SID))
    m1, us = u.a1(bio=fuzzy.noisy(u.bio, 3))
    m2, gs = gw.a2(m1, s1.SID)
    sk = u.a5(us, gw.a4(gs, s1.a3(m2)))
    (ok if sk == s1.last_session_key else bad)(
        "Same finger with noise (3 bit errors per 7-bit block): full login succeeds")
    thief = User("alice", "correct horse", fuzzy.new_template(), c, ORIGINAL)
    thief.card = dict(u.card)
    expect_fail("Stolen card + known ID/password, no biometric",
                lambda: gw.a2(thief.a1()[0], s1.SID))

    m1, _ = u.a1()
    c.advance(DELTA_T + 1)
    expect_fail(f"Replay M1 after Delta-T={DELTA_T} ms", lambda: gw.a2(m1, s1.SID))

    def tamper():
        m1, us = u.a1()
        m2, gs = gw.a2(m1, s1.SID)
        m2.D5 = bytes([m2.D5[0] ^ 1]) + m2.D5[1:]
        gw.a4(gs, s1.a3(m2))
    expect_fail("MITM flips one bit of D5 in M2", tamper)

    def fake_gw():
        m1, _ = u.a1()
        m2, _ = gw.a2(m1, s1.SID)
        m2.D7 = os.urandom(32)
        s1.a3(m2)
    expect_fail("Fake gateway (forged D7)", fake_gw)
    print(f" {D}(run `pytest -v` for all 100+ cases, including every field of every message){X}")


def part3():
    title("Part 3  Problems found in the paper, and our fixes")
    for V in (ORIGINAL, ENHANCED):
        print(f"\n{B}--- variant: {V.name} ---{X}")
        # F1 password update
        c, gw, s1, u = world(V)
        authenticate(u, gw, s1)
        u.change_password("correct horse", "new secret", gw if V.sync_password_update else None)
        try:
            authenticate(u, gw, s1)
            ok("F1  login after password update: works")
        except AuthError as e:
            bad(f"F1  login after password update FAILS at {e.step}: {e.reason}  -> user locked out")
        # F2 desynchronisation
        c, gw, s1, u = world(V)
        m1, us = u.a1(); m2, gs = gw.a2(m1, s1.SID); gw.a4(gs, s1.a3(m2))   # M4 dropped
        try:
            authenticate(u, gw, s1)
            ok("F2  M4 dropped by attacker, next login: works")
        except AuthError as e:
            bad(f"F2  M4 dropped by attacker, next login FAILS: {e.reason}  -> permanent DoS")
        # F3 r_g exposure
        c, gw, s1, u = world(V)
        authenticate(u, gw, s1)
        if s1.last_rg_seen == gw.rg.to_bytes():
            bad("F3  sensor and user recover the gateway's LONG-TERM private key r_g")
        else:
            ok("F3  sensor and user only see a fresh per-session nonce n_g")
        # E4 replay inside window
        c, gw, s1, u = world(V)
        m1, _ = u.a1(); gw.a2(m1, s1.SID)
        try:
            gw.a2(m1, s1.SID)
            print(f" {Y}!  replay of M1 inside Delta-T accepted by GWN (no SK leaks, but List is inflated){X}")
        except AuthError as e:
            ok(f"E4  replay of M1 inside Delta-T rejected ({e.reason})")


def main():
    global PAUSE
    ap = argparse.ArgumentParser()
    ap.add_argument("--part", type=int, choices=[1, 2, 3])
    ap.add_argument("--slow", action="store_true", help="pause between sections (for recording)")
    a = ap.parse_args()
    PAUSE = 1.5 if a.slow else 0.0
    for i, f in ((1, part1), (2, part2), (3, part3)):
        if a.part in (None, i):
            f()
    print()


if __name__ == "__main__":
    main()
