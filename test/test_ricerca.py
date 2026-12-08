"""Test della ricerca. Il test di accettazione E20 richiede l'indice locale (indice/indice.sqlite,
non nel repo): senza indice viene saltato."""
import sqlite3
import unittest
from pathlib import Path

from app.ricerca import SCHEMA, VERSIONE_INDICE, apri, cerca, espressione_fts, parole_chiave

INDICE = Path(__file__).resolve().parent.parent / "indice" / "indice.sqlite"


class TestQuery(unittest.TestCase):
    def test_codici_brevi_sopravvivono(self):
        self.assertIn("e20", parole_chiave("Errore E20 sulla pompa"))

    def test_parole_vuote_tolte(self):
        self.assertEqual(parole_chiave("cosa significa il"), [])

    def test_nessun_operatore_fts_dall_esterno(self):
        espr = espressione_fts(parole_chiave('AND OR NOT NEAR("x" *) " ; DROP TABLE -- ^col:'))
        # solo termini fra virgolette uniti da OR: nessuna virgoletta, parentesi, ':' o '^' dell'utente
        for termine in espr.split(" OR "):
            self.assertRegex(termine, r'^"[0-9a-zà-ÿ]+"\*?$')

    def test_limite_parole(self):
        self.assertLessEqual(len(parole_chiave(" ".join(f"parola{i}" for i in range(100)))), 28)

    def test_sinonimi_parole_comuni(self):
        self.assertIn("acs", parole_chiave("non esce acqua calda dalla doccia"))

    def test_domanda_vuota(self):
        db = sqlite3.connect(":memory:")
        db.executescript(SCHEMA)
        self.assertEqual(cerca(db, "   ?!  "), [])


@unittest.skipUnless(INDICE.exists(), "indice locale assente")
class TestAccettazione(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.db = apri(INDICE)

    def test_e20_tabella_errori_small(self):
        pagine = cerca(self.db, "Sulla pompa compare «E20 errore flussostato circuito DHW», cosa devo fare?")
        prima = pagine[0]
        self.assertEqual(prima.doc_id, "sherpa-small-uso")
        self.assertEqual(prima.etichetta, "IT-37")
        self.assertEqual(prima.pagina, 53)
        self.assertEqual(prima.lingua, "it")

    def test_acqua_calda_in_parole_comuni(self):
        pagine = cerca(self.db, "non esce più l'acqua calda dalla doccia")
        self.assertTrue(pagine)
        self.assertTrue(any("acs" in p.testo.lower() or "sanitaria" in p.testo.lower() for p in pagine[:3]))

    def test_indice_aperto_in_sola_lettura(self):
        with self.assertRaises(sqlite3.OperationalError):
            self.db.execute("DELETE FROM pagine")

    def test_versione(self):
        self.assertEqual(VERSIONE_INDICE, 1)


if __name__ == "__main__":
    unittest.main()
