import os
import shutil
import tempfile
import time
import unittest

import numpy as np
from PIL import Image

from nulltrack import core
from nulltrack.cli import main
from nulltrack.core import (
    CapacityError, ExpiredError, NoMessageError, NullTrackError, Secret,
)


def make_image(path, w=200, h=150, mode="RGB", seed=1):
    rng = np.random.default_rng(seed)
    channels = 4 if mode == "RGBA" else 3
    arr = rng.integers(0, 256, size=(h, w, channels), dtype=np.uint8)
    Image.fromarray(arr, mode).save(path)
    return arr


class Base(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        self.cover = os.path.join(self.dir, "cover.png")
        self.out = os.path.join(self.dir, "stego.png")
        self.cover_arr = make_image(self.cover)

    def tearDown(self):
        shutil.rmtree(self.dir, ignore_errors=True)


class CoreTests(Base):
    def test_text_roundtrip(self):
        core.encode(self.cover, self.out, Secret.text("hello world \u2713"), "pw")
        got = core.decode(self.out, "pw")
        self.assertEqual(got.kind, core.KIND_TEXT)
        self.assertEqual(got.data.decode("utf-8"), "hello world \u2713")

    def test_empty_message(self):
        core.encode(self.cover, self.out, Secret.text(""), "pw")
        self.assertEqual(core.decode(self.out, "pw").data, b"")

    def test_wrong_password(self):
        core.encode(self.cover, self.out, Secret.text("secret"), "right")
        with self.assertRaises(NoMessageError):
            core.decode(self.out, "wrong")

    def test_clean_image_has_no_message(self):
        with self.assertRaises(NoMessageError):
            core.decode(self.cover, "pw")

    def test_binary_file_roundtrip(self):
        data = os.urandom(3000)
        core.encode(self.cover, self.out, Secret.file("dir/archive.zip", data), "pw")
        got = core.decode(self.out, "pw")
        self.assertEqual(got.kind, core.KIND_FILE)
        self.assertEqual(got.name, "archive.zip")
        self.assertEqual(got.data, data)

    def test_compression_allows_large_repetitive_text(self):
        text = "abc " * 100_000  # 400 KB, far above raw capacity of the image
        core.encode(self.cover, self.out, Secret.text(text), "pw")
        self.assertEqual(core.decode(self.out, "pw").data.decode(), text)

    def test_capacity_error(self):
        with self.assertRaises(CapacityError):
            core.encode(self.cover, self.out, Secret.file("x.bin", os.urandom(50_000)), "pw")

    def test_expiry(self):
        t0 = time.time()
        core.encode(self.cover, self.out, Secret.text("temp"), "pw", expires_in=60, now=t0)
        self.assertEqual(core.decode(self.out, "pw", now=t0 + 30).data, b"temp")
        with self.assertRaises(ExpiredError):
            core.decode(self.out, "pw", now=t0 + 61)

    def test_decoy(self):
        core.encode(
            self.cover, self.out, Secret.text("REAL"), "real-pw",
            decoy=Secret.text("dinner at 7"), decoy_password="fake-pw",
        )
        self.assertEqual(core.decode(self.out, "real-pw").data, b"REAL")
        self.assertEqual(core.decode(self.out, "fake-pw").data, b"dinner at 7")
        with self.assertRaises(NoMessageError):
            core.decode(self.out, "other")

    def test_decoy_many_runs(self):
        # slot assignment is random; both orders must work
        for _ in range(6):
            core.encode(
                self.cover, self.out, Secret.text("REAL"), "a",
                decoy=Secret.text("FAKE"), decoy_password="b",
            )
            self.assertEqual(core.decode(self.out, "a").data, b"REAL")
            self.assertEqual(core.decode(self.out, "b").data, b"FAKE")

    def test_decoy_password_must_differ(self):
        with self.assertRaises(NullTrackError):
            core.encode(self.cover, self.out, Secret.text("a"), "pw",
                        decoy=Secret.text("b"), decoy_password="pw")

    def test_only_lsb_changes_and_scatter(self):
        core.encode(self.cover, self.out, Secret.text("x" * 200), "pw")
        stego = np.array(Image.open(self.out).convert("RGB")).astype(int)
        diff = np.abs(stego - self.cover_arr.astype(int))
        self.assertLessEqual(diff.max(), 1)
        changed = np.flatnonzero(diff.reshape(-1))
        self.assertGreater(len(changed), 0)
        total = diff.size
        # data is scattered across the whole image, not packed at the start
        self.assertGreater(changed.max(), total * 0.9)
        self.assertGreater(changed.min(), -1)
        in_last_half = np.count_nonzero(changed >= total // 2)
        self.assertGreater(in_last_half, len(changed) * 0.3)

    def test_different_password_different_positions(self):
        out2 = os.path.join(self.dir, "stego2.png")
        core.encode(self.cover, self.out, Secret.text("same"), "one")
        core.encode(self.cover, out2, Secret.text("same"), "two")
        a = np.array(Image.open(self.out)).astype(int) - self.cover_arr
        b = np.array(Image.open(out2)).astype(int) - self.cover_arr
        set_a = set(np.flatnonzero(a.reshape(-1)))
        set_b = set(np.flatnonzero(b.reshape(-1)))
        overlap = len(set_a & set_b) / max(1, len(set_a))
        self.assertLess(overlap, 0.2)

    def test_rgba_alpha_preserved(self):
        rgba = os.path.join(self.dir, "rgba.png")
        arr = make_image(rgba, mode="RGBA")
        core.encode(rgba, self.out, Secret.text("alpha ok"), "pw")
        stego = np.array(Image.open(self.out))
        self.assertEqual(stego.shape[2], 4)
        self.assertTrue(np.array_equal(stego[..., 3], arr[..., 3]))
        self.assertEqual(core.decode(self.out, "pw").data, b"alpha ok")

    def test_jpeg_cover_and_palette_cover(self):
        jpg = os.path.join(self.dir, "c.jpg")
        Image.open(self.cover).convert("RGB").save(jpg, quality=95)
        core.encode(jpg, self.out, Secret.text("from jpeg"), "pw")
        self.assertEqual(core.decode(self.out, "pw").data, b"from jpeg")
        pal = os.path.join(self.dir, "p.png")
        Image.open(self.cover).convert("P").save(pal)
        core.encode(pal, self.out, Secret.text("from palette"), "pw")
        self.assertEqual(core.decode(self.out, "pw").data, b"from palette")

    def test_bmp_and_tiff_outputs(self):
        for ext in (".bmp", ".tiff"):
            out = os.path.join(self.dir, "o" + ext)
            core.encode(self.cover, out, Secret.text("fmt"), "pw")
            self.assertEqual(core.decode(out, "pw").data, b"fmt")

    def test_lossy_output_rejected(self):
        with self.assertRaises(NullTrackError):
            core.encode(self.cover, os.path.join(self.dir, "o.jpg"), Secret.text("a"), "pw")

    def test_cannot_overwrite_cover(self):
        with self.assertRaises(NullTrackError):
            core.encode(self.cover, self.cover, Secret.text("a"), "pw")

    def test_empty_password_rejected(self):
        with self.assertRaises(NullTrackError):
            core.encode(self.cover, self.out, Secret.text("a"), "")

    def test_missing_image(self):
        with self.assertRaises(NullTrackError):
            core.decode(os.path.join(self.dir, "nope.png"), "pw")

    def test_save_secret_sanitises_name(self):
        out_dir = os.path.join(self.dir, "out")
        path = core.save_secret(Secret(core.KIND_FILE, "../../evil.txt", b"x"), out_dir)
        self.assertEqual(os.path.dirname(path), out_dir)
        second = core.save_secret(Secret(core.KIND_FILE, "evil.txt", b"y"), out_dir)
        self.assertNotEqual(path, second)

    def test_tiny_image_capacity_error(self):
        tiny = os.path.join(self.dir, "tiny.png")
        make_image(tiny, 4, 4)
        with self.assertRaises(CapacityError):
            core.encode(tiny, self.out, Secret.text("this will not fit in 4x4"), "pw")
        with self.assertRaises(NoMessageError):
            core.decode(tiny, "pw")

    def test_parse_duration(self):
        self.assertEqual(core.parse_duration("30s"), 30)
        self.assertEqual(core.parse_duration("2h"), 7200)
        self.assertEqual(core.parse_duration("1h30m"), 5400)
        self.assertEqual(core.parse_duration("1w"), 604800)
        for bad in ("", "abc", "10", "0s", "5x"):
            with self.assertRaises(NullTrackError):
                core.parse_duration(bad)


class CliTests(Base):
    def test_cli_text_roundtrip(self):
        self.assertEqual(main(["encode", "-i", self.cover, "-o", self.out, "-m", "cli msg", "-p", "pw"]), 0)
        self.assertEqual(main(["decode", "-i", self.out, "-p", "pw"]), 0)
        self.assertEqual(main(["decode", "-i", self.out, "-p", "bad"]), 1)

    def test_cli_file_and_decoy(self):
        doc = os.path.join(self.dir, "doc.pdf")
        with open(doc, "wb") as handle:
            handle.write(b"%PDF-1.4 fake" + os.urandom(500))
        code = main(["encode", "-i", self.cover, "-o", self.out, "-f", doc, "-p", "real",
                     "--decoy-message", "hi", "--decoy-password", "fake"])
        self.assertEqual(code, 0)
        out_dir = os.path.join(self.dir, "extracted")
        self.assertEqual(main(["decode", "-i", self.out, "-p", "real", "-o", out_dir]), 0)
        with open(doc, "rb") as a, open(os.path.join(out_dir, "doc.pdf"), "rb") as b:
            self.assertEqual(a.read(), b.read())
        self.assertEqual(main(["decode", "-i", self.out, "-p", "fake"]), 0)

    def test_cli_expiry_and_capacity(self):
        self.assertEqual(main(["encode", "-i", self.cover, "-o", self.out, "-m", "x",
                               "-p", "pw", "--expires", "1h"]), 0)
        self.assertEqual(main(["decode", "-i", self.out, "-p", "pw"]), 0)
        self.assertEqual(main(["capacity", "-i", self.cover]), 0)
        self.assertEqual(main(["encode", "-i", self.cover, "-o", self.out, "-m", "x",
                               "-p", "pw", "--expires", "bogus"]), 1)


if __name__ == "__main__":
    unittest.main()
