import pytest

from tfake import ENHANCED, ORIGINAL, Clock, Gateway, User
from tfake import fuzzy


class World:
    def __init__(self, variant):
        self.variant = variant
        self.clock = Clock()
        self.gw = Gateway(self.clock, variant)
        self.s1 = self.gw.register_sensor("S1-temperature")
        self.s2 = self.gw.register_sensor("S2-humidity")
        self.alice = self.new_user("alice", "correct horse")
        self.bob = self.new_user("bob", "battery staple")

    def new_user(self, ID, PW):
        u = User(ID, PW, fuzzy.new_template(), self.clock, self.variant)
        u.register(self.gw)
        return u


@pytest.fixture(params=[ORIGINAL, ENHANCED], ids=["original", "enhanced"])
def world(request):
    return World(request.param)


@pytest.fixture
def orig():
    return World(ORIGINAL)


@pytest.fixture
def enh():
    return World(ENHANCED)
