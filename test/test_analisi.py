"""Test dell'analizzatore delle proposte (antivirus simulato, qpdf/poppler veri).
Gira nell'immagine dell'analizzatore (condominio-analisi); altrove viene saltato."""
import importlib
import json
import os
import shutil
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest import mock

RADICE = Path(__file__).resolve().parent.parent
CAMPIONE = RADICE / "manuali" / "fancoil-catalogo.pdf"     # 2 pagine, ~170 KB
PRONTO = shutil.which("qpdf") and shutil.which("pdftotext") and CAMPIONE.is_file()


@unittest.skipUnless(PRONTO, "qpdf/poppler o PDF di prova assenti")
class TestAnalisi(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        t = Path(self.tmp.name)
        self.t = t
        for c in ("q/arrivi", "q/esiti", "q/decisioni", "aggiunti", "manuali", "indice"):
            (t / c).mkdir(parents=True)
        # catalogo di base minimo: un solo documento (indice veloce), già ripulito come in produzione
        import sys
        sys.path.insert(0, str(RADICE / "strumenti"))
        import pulizia
        (t / "pulizia").mkdir()
        pulizia.pulisci(CAMPIONE, t / "manuali" / "base-uno.pdf", t / "pulizia", None)
        base = t / "manuali" / "base-uno.pdf"
        (t / "manuali" / "catalogo.json").write_text(json.dumps([{
            "id": "base-uno", "titolo": "Base", "gruppo": "Fancoil Bi2 SMART", "ai": True, "pagine": 2,
            "byte": base.stat().st_size, "sha256": pulizia.sha256(base)}]))
        env = {"QUARANTENA": str(t / "q"), "CARTELLA_MANUALI": str(t / "manuali"),
               "CARTELLA_AGGIUNTI": str(t / "aggiunti"), "INDICE": str(t / "indice" / "indice.sqlite"),
               "VIETATE_FILE": str(t / "nessuno")}
        self.patch_env = mock.patch.dict(os.environ, env, clear=False)
        self.patch_env.start()
        import analisi.lavoratore as lav
        self.lav = importlib.reload(lav)
        self.lav.ricostruisci_indice()

    def tearDown(self):
        self.patch_env.stop()
        self.tmp.cleanup()

    def arriva(self, contenuto: bytes, id_="a" * 32):
        (self.t / "q/arrivi" / f"{id_}.pdf").write_bytes(contenuto)
        (self.t / "q/arrivi" / f"{id_}.json").write_text(json.dumps(
            {"id": id_, "ricevuto": "2026-12-08", "titolo": "Forno", "gruppo": "Altri apparecchi", "nota": ""}))
        return id_

    def esito(self, id_):
        return json.loads((self.t / "q/esiti" / f"{id_}.json").read_text())

    def test_doppione_scartato_e_originale_cancellato(self):
        # lo stesso PDF del manuale già pubblicato: ripulito, coincide → riconosciuto come doppione
        id_ = self.arriva(CAMPIONE.read_bytes(), "b" * 32)
        with mock.patch.object(self.lav, "scansiona", return_value=None):
            self.lav.analizza(id_, None)
        e = self.esito(id_)
        self.assertEqual(e["stato"], "scartato")
        self.assertIn("già pubblicato", e["motivo"])
        self.assertEqual(list((self.t / "q/arrivi").iterdir()), [])

    def test_pdf_nuovo_pronto_poi_approvato_e_ritirato(self):
        diverso = self.t / "diverso.pdf"
        # un PDF diverso: solo la prima pagina del campione
        os.system(f"qpdf --empty --pages {CAMPIONE} 1 -- {diverso}")
        id_ = self.arriva(diverso.read_bytes(), "c" * 32)
        with mock.patch.object(self.lav, "scansiona", return_value=None):
            self.lav.analizza(id_, None)
        e = self.esito(id_)
        self.assertEqual(e["stato"], "pronto", e)
        self.assertEqual(e["pagine"], 1)
        self.assertFalse((self.t / "q/arrivi" / f"{id_}.pdf").exists())
        # approvazione
        (self.t / "q/decisioni" / f"{id_}.json").write_text(json.dumps(
            {"azione": "approva", "titolo": "Pagina uno", "gruppo": "Cucina", "ai": True}))
        self.lav.applica(self.t / "q/decisioni" / f"{id_}.json")
        pub = "agg-" + id_[:16]
        self.assertTrue((self.t / "aggiunti" / f"{pub}.pdf").is_file())
        cat = json.loads((self.t / "aggiunti" / "catalogo.json").read_text())
        self.assertEqual([(v["id"], v["titolo"], v["ai"]) for v in cat], [(pub, "Pagina uno", True)])
        db = sqlite3.connect(self.t / "indice" / "indice.sqlite")
        self.assertEqual({r[0] for r in db.execute("SELECT id FROM documenti")}, {"base-uno", pub})
        self.assertGreater(db.execute("SELECT COUNT(*) FROM pagine WHERE doc_id=?", (pub,)).fetchone()[0], 0)
        db.close()
        self.assertFalse((self.t / "q/esiti" / f"{id_}.pdf").exists())
        self.assertTrue(self.lav.indice_aggiornato())
        # ritiro
        (self.t / "q/decisioni" / f"{pub}.json").write_text(json.dumps({"azione": "ritira"}))
        self.lav.applica(self.t / "q/decisioni" / f"{pub}.json")
        self.assertFalse((self.t / "aggiunti" / f"{pub}.pdf").exists())
        db = sqlite3.connect(self.t / "indice" / "indice.sqlite")
        self.assertEqual({r[0] for r in db.execute("SELECT id FROM documenti")}, {"base-uno"})
        db.close()

    def test_virus_non_pdf_cifrato(self):
        with mock.patch.object(self.lav, "scansiona", return_value="Eicar-Test-Signature"):
            self.lav.analizza(self.arriva(CAMPIONE.read_bytes(), "d" * 32), None)
        self.assertIn("minaccia", self.esito("d" * 32)["motivo"])
        with mock.patch.object(self.lav, "scansiona", return_value=None):
            self.lav.analizza(self.arriva(b"MZ\x90\x00 non sono un pdf", "e" * 32), None)
            self.assertIn("non è un PDF", self.esito("e" * 32)["motivo"])
            cifrato = self.t / "cifrato.pdf"
            os.system(f"qpdf --encrypt utente prop 256 -- {CAMPIONE} {cifrato}")
            self.lav.analizza(self.arriva(cifrato.read_bytes(), "f" * 32), None)
            self.assertIn("protetto", self.esito("f" * 32)["motivo"])
            self.lav.analizza(self.arriva(b"%PDF-1.7\nspazzatura", "1" * 32), None)
            self.assertIn("danneggiato", self.esito("1" * 32)["motivo"])
        for f in ("d", "e", "f", "1"):
            self.assertFalse((self.t / "q/esiti" / f"{f * 32}.pdf").exists())
        self.assertEqual(list((self.t / "q/arrivi").iterdir()), [])

    def test_antivirus_assente_lascia_in_attesa(self):
        id_ = self.arriva(CAMPIONE.read_bytes(), "2" * 32)
        with mock.patch.object(self.lav, "scansiona", side_effect=self.lav.AntivirusNonDisponibile("x")):
            with self.assertRaises(self.lav.AntivirusNonDisponibile):
                self.lav.analizza(id_, None)
        self.assertTrue((self.t / "q/arrivi" / f"{id_}.pdf").exists())
        self.assertFalse((self.t / "q/esiti" / f"{id_}.json").exists())

    def test_file_che_blocca_l_analisi_viene_scartato(self):
        id_ = self.arriva(CAMPIONE.read_bytes(), "3" * 32)
        (self.t / "q/arrivi" / f"{id_}.tentativo").touch()     # come dopo un crash a metà analisi
        self.lav.analizza(id_, None)
        self.assertIn("bloccato", self.esito(id_)["motivo"])
        self.assertEqual(list((self.t / "q/arrivi").iterdir()), [])

    def test_errore_antivirus_su_un_file_non_ferma_la_coda(self):
        id_ = self.arriva(CAMPIONE.read_bytes(), "4" * 32)
        with mock.patch.object(self.lav, "_clamd", return_value=b"INSTREAM size limit exceeded. ERROR"):
            self.lav.analizza(id_, None)
        self.assertIn("non è riuscito", self.esito(id_)["motivo"])

    def test_indice_non_ricostruibile_non_cambia_nulla(self):
        diverso = self.t / "diverso.pdf"
        os.system(f"qpdf --empty --pages {CAMPIONE} 1 -- {diverso}")
        id_ = self.arriva(diverso.read_bytes(), "5" * 32)
        with mock.patch.object(self.lav, "scansiona", return_value=None):
            self.lav.analizza(id_, None)
        self.assertEqual(self.esito(id_)["stato"], "pronto")
        (self.t / "q/decisioni" / f"{id_}.json").write_text(json.dumps(
            {"azione": "approva", "titolo": "Pagina uno", "gruppo": "Cucina", "ai": True}))
        with mock.patch.object(self.lav, "costruisci", side_effect=SystemExit("pagine diverse")):
            self.lav.applica(self.t / "q/decisioni" / f"{id_}.json")      # niente eccezione che esce
        self.assertFalse((self.t / "aggiunti" / "catalogo.json").exists())
        self.assertFalse((self.t / "aggiunti" / f"agg-{id_[:16]}.pdf").exists())
        self.assertTrue(self.lav.indice_aggiornato())                     # indice precedente intatto

    def test_firme_vecchie_bloccano(self):
        with mock.patch.object(self.lav, "_clamd", return_value=b"ClamAV 1.5.5/27000/Mon Jan  5 08:00:00 2026"):
            with self.assertRaises(self.lav.AntivirusNonDisponibile):
                self.lav.controlla_firme()


if __name__ == "__main__":
    unittest.main()
