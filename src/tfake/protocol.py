"""Implementation of Huang (2024), "ECC-based three-factor authentication and key
agreement scheme for wireless sensor networks", Scientific Reports 14:1787.
DOI 10.1038/s41598-024-52134-z.

Parties: user U_i (with smart card SC_i), gateway GWN, sensor node S_j.
Phases:  system init, node registration, user registration (R1-R3),
         authentication & key agreement (A1-A5), password update (P1-P2),
         smart-card logout (S1-S2).

Two variants are provided:
  Variant.ORIGINAL  - the scheme as written in the paper (with the minimum
                      interpretation needed to make it run; see
                      docs/implementation_notes.md, items N1-N9).
  Variant.ENHANCED  - our fixes for the problems found while implementing it:
                      E1 password update synchronised with GWN (new step P3),
                      E2 desynchronisation resistance (GWN keeps the previous TID),
                      E3 per-session gateway nonce n_g instead of sending the
                         long-term secret r_g to every sensor and user,
                      E4 replay cache for M1 within the Delta-T window.

Variable names follow the paper. `*` suffixes become `_s`, primes become `p`.
"""
from __future__ import annotations

from dataclasses import dataclass, field, fields

from . import fuzzy
from .primitives import OPS, L, Scalar, b2i, h, rand_bytes, ts_bytes, xor

N0 = 256          # modulus n0 of the fuzzy verifier B2 (not defined in the paper)
DELTA_T = 2_000   # maximum transmission delay Delta-T, milliseconds


class AuthError(Exception):
    """Raised when any verification in the protocol fails."""

    def __init__(self, step: str, reason: str) -> None:
        super().__init__(f"[{step}] {reason}")
        self.step, self.reason = step, reason


@dataclass(frozen=True)
class Variant:
    name: str
    sync_password_update: bool   # E1
    keep_previous_tid: bool      # E2
    session_nonce: bool          # E3
    replay_cache: bool           # E4


ORIGINAL = Variant("original", False, False, False, False)
ENHANCED = Variant("enhanced", True, True, True, True)


class Clock:
    """Simulated clock (milliseconds) shared by all parties, so tests can move time."""

    def __init__(self, start_ms: int = 1_766_000_000_000) -> None:
        self.t = start_ms

    def now(self) -> int:
        return self.t

    def advance(self, ms: int) -> None:
        self.t += ms


def _fresh(step: str, t_recv: int, t_sent: int) -> None:
    if abs(t_recv - t_sent) > DELTA_T:
        raise AuthError(step, f"timestamp outside Delta-T ({t_recv - t_sent} ms)")


def _b2(*parts: bytes) -> int:
    return b2i(h(*parts)) % N0


# ---------------------------------------------------------------------------
# Messages (public channel). Field sizes are used for communication-cost tables.
# ---------------------------------------------------------------------------
@dataclass
class Msg:
    def size_bytes(self) -> int:
        total = 0
        for f in fields(self):
            v = getattr(self, f.name)
            total += 8 if isinstance(v, int) else len(v)
        return total


@dataclass
class M1(Msg):      # U_i -> GWN
    Ru: bytes
    D2: bytes
    D3: bytes
    TID: bytes
    T1: int


@dataclass
class M2(Msg):      # GWN -> S_j
    Ru: bytes
    Rg: bytes
    D4: bytes
    D5: bytes
    D6: bytes
    D7: bytes
    T2: int


@dataclass
class M3(Msg):      # S_j -> GWN
    Rs: bytes
    D9: bytes
    D10: bytes
    T3: int


@dataclass
class M4(Msg):      # GWN -> U_i
    Rs: bytes
    ep: bytes
    D10: bytes
    D11: bytes
    D12: bytes
    D13: bytes
    D14: bytes
    T4: int


@dataclass
class LogoutMsg(Msg):
    TID: bytes
    Lo: bytes
    T1: int


@dataclass
class PwSyncMsg(Msg):  # E1, our addition
    TID: bytes
    V: bytes
    W: bytes
    T: int


# ---------------------------------------------------------------------------
# Sensor node S_j
# ---------------------------------------------------------------------------
class Sensor:
    def __init__(self, SID: bytes, x: bytes, clock: Clock) -> None:
        self.SID, self.x, self.clock = SID, x, clock
        self.last_session_key: bytes | None = None
        self.last_rg_seen: bytes | None = None   # what the sensor learns as "r_g"

    def a3(self, m: M2) -> M3:
        with OPS.as_actor("Sj"):
            T3 = self.clock.now()
            _fresh("A3", T3, m.T2)
            rs = Scalar.random()
            Rs = rs.times_P()
            T2b = ts_bytes(m.T2)
            rg_s = xor(m.D4, h(self.SID, self.x, T2b))
            Cu_s = xor(m.D5, h(rg_s, self.x))
            TIDp_s = xor(m.D6, h(self.SID, rg_s))
            D7_s = h(TIDp_s, self.SID, Cu_s, rg_s, self.x, T2b)
            if D7_s != m.D7:
                raise AuthError("A3", "D7 mismatch: gateway not authenticated")
            Cs = h(Rs, self.x)
            Rsu = rs.times(m.Ru)
            SKs = h(self.SID, rg_s, Rsu, Cu_s, Cs, TIDp_s)
            D8 = rs.times(m.Rg)
            D9 = h(self.SID, rg_s, D8, self.x, Cs, ts_bytes(T3))
            D10 = h(self.SID, SKs, rg_s, TIDp_s)
            self.last_session_key, self.last_rg_seen = SKs, rg_s
            return M3(Rs, D9, D10, T3)


# ---------------------------------------------------------------------------
# Gateway GWN
# ---------------------------------------------------------------------------
@dataclass
class _UserRecord:
    HPW: bytes
    List: int = 0
    tids: set = field(default_factory=set)


@dataclass
class _GwnSession:
    sensor: Sensor
    TID: bytes
    TIDp: bytes
    HPW: bytes
    xip: bytes
    D0: bytes
    g: bytes          # value used as "r_g" in this session (r_g, or n_g under E3)
    record: _UserRecord


class Gateway:
    def __init__(self, clock: Clock, variant: Variant = ORIGINAL) -> None:
        self.clock, self.variant = clock, variant
        with OPS.as_actor("setup"):
            self.KG = rand_bytes()
            self.rg = Scalar.random()
            self.Rg = self.rg.times_P()
        self.users: dict[bytes, _UserRecord] = {}
        self.sensors: dict[bytes, Sensor] = {}
        self._seen_D3: dict[bytes, int] = {}

    # -- node registration ------------------------------------------------
    def register_sensor(self, name: str) -> Sensor:
        with OPS.as_actor("setup"):
            SID = name.encode().ljust(L, b"\0")[:L]
            x = h(SID, self.KG)
            s = Sensor(SID, x, self.clock)
            self.sensors[SID] = s
            return s

    # -- user registration, R2 -----------------------------------------------
    def r2(self, TID: bytes, HPW: bytes, Ri: bytes) -> dict:
        with OPS.as_actor("GWN"):
            xi = h(TID, self.KG)
            Ki = h(TID, HPW)
            Rig = self.rg.times(Ri)
            ei = xor(xi, Rig, Ki)
            rec = _UserRecord(HPW=HPW, List=0, tids={TID})
            self.users[TID] = rec
            return {"Rg": self.Rg, "e": ei}

    # -- authentication, A2 ---------------------------------------------------
    def a2(self, m: M1, SID: bytes) -> tuple[M2, _GwnSession]:
        with OPS.as_actor("GWN"):
            T2 = self.clock.now()
            _fresh("A2", T2, m.T1)
            if self.variant.replay_cache:
                self._seen_D3 = {k: t for k, t in self._seen_D3.items() if T2 - t <= DELTA_T}
                if m.D3 in self._seen_D3:
                    raise AuthError("A2", "replayed M1 (D3 already seen)")
            rec = self.users.get(m.TID)
            if rec is None:
                raise AuthError("A2", "unknown TID")
            D0 = self.rg.times(m.Ru)
            xi = h(m.TID, self.KG)
            D1 = h(D0, m.TID, rec.HPW)
            TIDp = xor(m.D2, h(D1, xi))
            Ki = h(m.TID, rec.HPW)
            if h(TIDp, D0, xi, Ki, ts_bytes(m.T1)) != m.D3:
                raise AuthError("A2", "D3 mismatch: user not authenticated")
            if self.variant.replay_cache:
                self._seen_D3[m.D3] = T2
            rec.List += 1
            if self.variant.keep_previous_tid:
                # the user proved possession of m.TID, so any other pending TID is stale
                for t in list(rec.tids - {m.TID}):
                    self.users.pop(t, None)
                rec.tids = {m.TID}
            sensor = self.sensors.get(SID)
            if sensor is None:
                raise AuthError("A2", "unknown sensor")
            xj = sensor.x
            xip = h(TIDp, self.KG)
            Cu = h(m.Ru, xip)
            g = rand_bytes() if self.variant.session_nonce else self.rg.to_bytes()
            T2b = ts_bytes(T2)
            D4 = xor(g, h(SID, xj, T2b))
            D5 = xor(Cu, h(g, xj))
            D6 = xor(TIDp, h(SID, g))
            D7 = h(TIDp, SID, Cu, g, xj, T2b)
            sess = _GwnSession(sensor, m.TID, TIDp, rec.HPW, xip, D0, g, rec)
            return M2(m.Ru, self.Rg, D4, D5, D6, D7, T2), sess

    # -- authentication, A4 ---------------------------------------------------
    def a4(self, s: _GwnSession, m: M3) -> M4:
        with OPS.as_actor("GWN"):
            T4 = self.clock.now()
            _fresh("A4", T4, m.T3)
            SID, xj, g = s.sensor.SID, s.sensor.x, s.g
            Cs = h(m.Rs, xj)
            D8 = self.rg.times(m.Rs)
            if h(SID, g, D8, xj, Cs, ts_bytes(m.T3)) != m.D9:
                raise AuthError("A4", "D9 mismatch: sensor not authenticated")
            T4b = ts_bytes(T4)
            D11 = xor(g, h(s.D0, s.xip, T4b))
            D12 = xor(Cs, h(s.xip, g))
            D13 = xor(SID, h(D12, s.xip, g))
            Kip = h(s.TIDp, s.HPW)
            Rug = s.D0                       # N3: R_ug = r_g . R_u = D0
            eip = xor(s.xip, Rug, Kip)
            D14 = h(s.TIDp, s.xip, Kip, g, Cs, SID, s.D0, T4b)
            # update {TID', K', List}
            self.users[s.TIDp] = s.record
            s.record.tids.add(s.TIDp)
            if not self.variant.keep_previous_tid:
                self.users.pop(s.TID, None)
                s.record.tids.discard(s.TID)
            return M4(m.Rs, eip, m.D10, D11, D12, D13, D14, T4)

    # -- smart-card logout, S2 -------------------------------------------------
    def s2(self, m: LogoutMsg) -> None:
        with OPS.as_actor("GWN"):
            _fresh("S2", self.clock.now(), m.T1)
            rec = self.users.get(m.TID)
            if rec is None:
                raise AuthError("S2", "unknown TID")
            Kp = h(m.TID, rec.HPW)
            xi_s = xor(m.Lo, h(Kp, ts_bytes(m.T1)))
            if xi_s != h(m.TID, self.KG):
                raise AuthError("S2", "x_i mismatch")
            for t in rec.tids:
                self.users.pop(t, None)

    # -- password synchronisation, P3 (our enhancement E1) ---------------------
    def p3(self, m: PwSyncMsg) -> bytes:
        with OPS.as_actor("GWN"):
            T = self.clock.now()
            _fresh("P3", T, m.T)
            rec = self.users.get(m.TID)
            if rec is None:
                raise AuthError("P3", "unknown TID")
            xi = h(m.TID, self.KG)
            Ki = h(m.TID, rec.HPW)
            Tb = ts_bytes(m.T)
            HPWnew = xor(m.V, h(xi, Ki, Tb))
            if h(m.TID, HPWnew, xi, Ki, Tb) != m.W:
                raise AuthError("P3", "W mismatch")
            rec.HPW = HPWnew
            return h(HPWnew, xi, Tb, b"ack")


# ---------------------------------------------------------------------------
# User U_i with smart card SC_i
# ---------------------------------------------------------------------------
@dataclass
class _UserSession:
    ID: bytes
    PW: bytes
    alpha: bytes
    HPW: bytes
    ru: Scalar
    Ru: bytes
    D0: bytes
    TIDp: bytes


class User:
    def __init__(self, ID: str, PW: str, bio: bytes, clock: Clock,
                 variant: Variant = ORIGINAL) -> None:
        self.ID, self.PW, self.bio = ID.encode(), PW.encode(), bio
        self.clock, self.variant = clock, variant
        self.card: dict[str, bytes | int] = {}
        self.last_session_key: bytes | None = None
        self.last_rg_seen: bytes | None = None

    # -- registration R1, R3 --------------------------------------------------
    def register(self, gw: Gateway) -> None:
        with OPS.as_actor("Ui"):
            ri = Scalar.random()
            Ri = ri.times_P()
            alpha, beta = fuzzy.gen(self.bio)
            TID = h(self.ID, alpha, ri.to_bytes())
            HPW = h(self.PW, alpha)
        sc = gw.r2(TID, HPW, Ri)                  # secure channel
        with OPS.as_actor("Ui"):
            Ki = h(TID, HPW)
            Rig = ri.times(sc["Rg"])
            xi = xor(sc["e"], Rig, Ki)            # recovered x_i (not stored)
            del xi
            B1 = xor(h(self.ID, alpha, self.PW), ri.to_bytes())
            B2 = _b2(HPW, self.ID, alpha, ri.to_bytes())
            self.card = {"Rg": sc["Rg"], "e": sc["e"], "B1": B1, "B2": B2, "beta": beta}

    # -- card-side check shared by A1, P1, S1 ----------------------------------
    def _unlock(self, step: str, ID: bytes, PW: bytes, bio: bytes):
        c = self.card
        if not c:
            raise AuthError(step, "no smart card")
        alpha = fuzzy.rep(bio, c["beta"])
        r = xor(c["B1"], h(ID, alpha, PW))
        HPW = h(PW, alpha)
        if _b2(HPW, ID, alpha, r) != c["B2"]:
            raise AuthError(step, "smart card rejected ID/password/biometric (B2 mismatch)")
        try:
            r_sc = Scalar.from_bytes(r)
        except ValueError:
            raise AuthError(step, "recovered r out of range") from None
        TID = h(ID, alpha, r)
        Ki = h(TID, HPW)
        Rig = r_sc.times(c["Rg"])
        xi = xor(c["e"], Rig, Ki)
        return alpha, r_sc, HPW, TID, Ki, Rig, xi

    # -- authentication A1 ------------------------------------------------------
    def a1(self, PW: str | None = None, bio: bytes | None = None,
           ID: str | None = None) -> tuple[M1, _UserSession]:
        ID_b = ID.encode() if ID is not None else self.ID
        PW_b = PW.encode() if PW is not None else self.PW
        bio = bio if bio is not None else self.bio
        with OPS.as_actor("Ui"):
            alpha, _ri, HPW, TID, Ki, _Rig, xi = self._unlock("A1", ID_b, PW_b, bio)
            ru = Scalar.random()
            Ru = ru.times_P()
            TIDp = h(ID_b, alpha, ru.to_bytes())
            D0 = ru.times(self.card["Rg"])
            D1 = h(D0, TID, HPW)
            D2 = xor(TIDp, h(D1, xi))                 # N2
            T1 = self.clock.now()
            D3 = h(TIDp, D0, xi, Ki, ts_bytes(T1))
            return M1(Ru, D2, D3, TID, T1), _UserSession(ID_b, PW_b, alpha, HPW, ru, Ru, D0, TIDp)

    # -- authentication A5 ------------------------------------------------------
    def a5(self, s: _UserSession, m: M4) -> bytes:
        with OPS.as_actor("Ui"):
            T5 = self.clock.now()
            _fresh("A5", T5, m.T4)
            T4b = ts_bytes(m.T4)
            Kip = h(s.TIDp, s.HPW)
            xip = xor(m.ep, s.D0, Kip)                # R_ug = D0 (N3)
            Cu = h(s.Ru, xip)                         # N1: C_u first computable here
            rg_s = xor(m.D11, h(s.D0, xip, T4b))
            Cs = xor(m.D12, h(xip, rg_s))
            SID = xor(m.D13, h(m.D12, xip, rg_s))
            if h(s.TIDp, xip, Kip, rg_s, Cs, SID, s.D0, T4b) != m.D14:
                raise AuthError("A5", "D14 mismatch: gateway not authenticated")
            Rus = s.ru.times(m.Rs)
            SKu = h(SID, rg_s, Rus, Cu, Cs, s.TIDp)
            if h(SID, SKu, rg_s, s.TIDp) != m.D10:
                raise AuthError("A5", "D10 mismatch: sensor not authenticated")
            B1 = xor(h(s.ID, s.alpha, s.PW), s.ru.to_bytes())
            B2 = _b2(s.HPW, s.ID, s.alpha, s.ru.to_bytes())
            self.card.update({"B1": B1, "B2": B2, "e": m.ep})
            self.last_session_key, self.last_rg_seen = SKu, rg_s
            return SKu

    # -- password update P1, P2 (+ P3 under E1) ---------------------------------
    def change_password(self, old_PW: str, new_PW: str, gw: Gateway | None = None) -> None:
        with OPS.as_actor("Ui"):
            alpha, r, _HPW, TID, Ki, Rig, xi = self._unlock(
                "P1", self.ID, old_PW.encode(), self.bio)
            PWn = new_PW.encode()
            HPWn = h(PWn, alpha)
            Kin = h(TID, HPWn)
            en = xor(Rig, Kin, xi)
            B1n = xor(h(self.ID, alpha, PWn), r.to_bytes())
            B2n = _b2(HPWn, self.ID, alpha, r.to_bytes())
        if self.variant.sync_password_update:
            if gw is None:
                raise ValueError("enhanced variant needs the gateway for P3")
            with OPS.as_actor("Ui"):
                T = self.clock.now()
                Tb = ts_bytes(T)
                V = xor(HPWn, h(xi, Ki, Tb))
                W = h(TID, HPWn, xi, Ki, Tb)
            ack = gw.p3(PwSyncMsg(TID, V, W, T))
            with OPS.as_actor("Ui"):
                if ack != h(HPWn, xi, Tb, b"ack"):
                    raise AuthError("P3", "gateway acknowledgement invalid")
        self.card.update({"e": en, "B1": B1n, "B2": B2n})
        self.PW = PWn

    # -- smart-card logout S1 ----------------------------------------------------
    def logout(self, gw: Gateway) -> None:
        with OPS.as_actor("Ui"):
            _a, _r, _HPW, TID, Ki, _Rig, xi = self._unlock("S1", self.ID, self.PW, self.bio)
            T1 = self.clock.now()
            Lo = xor(xi, h(Ki, ts_bytes(T1)))
        gw.s2(LogoutMsg(TID, Lo, T1))
        self.card = {}


# ---------------------------------------------------------------------------
# Convenience: run one complete authentication and return (SKu, SKs, messages)
# ---------------------------------------------------------------------------
def authenticate(user: User, gw: Gateway, sensor: Sensor, hop_ms: int = 5):
    m1, us = user.a1()
    user.clock.advance(hop_ms)
    m2, gs = gw.a2(m1, sensor.SID)
    user.clock.advance(hop_ms)
    m3 = sensor.a3(m2)
    user.clock.advance(hop_ms)
    m4 = gw.a4(gs, m3)
    user.clock.advance(hop_ms)
    sk_u = user.a5(us, m4)
    return sk_u, sensor.last_session_key, (m1, m2, m3, m4)
