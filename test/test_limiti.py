import unittest

from app.limiti import Limitatore


class TestLimiti(unittest.TestCase):
    def test_finestra_10_minuti(self):
        l = Limitatore(per_10min=2, per_giorno=10)
        self.assertTrue(l.consenti("1.2.3.4", 0))
        self.assertTrue(l.consenti("1.2.3.4", 1))
        self.assertFalse(l.consenti("1.2.3.4", 2))
        self.assertTrue(l.consenti("1.2.3.4", 700))

    def test_tetto_giornaliero(self):
        l = Limitatore(per_10min=100, per_giorno=3)
        for t in range(3):
            self.assertTrue(l.consenti("x", t))
        self.assertFalse(l.consenti("x", 10))
        self.assertTrue(l.consenti("x", 90_000))

    def test_ip_non_in_chiaro(self):
        l = Limitatore(1, 1)
        l.consenti("198.51.100.1", 0)
        self.assertNotIn(b"198.51.100.1", b"".join(l._eventi.keys()))
