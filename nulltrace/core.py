"""NullTrack core engine: keyed scatter LSB steganography."""

from __future__ import annotations

import hashlib
import os
import re
import secrets
import struct
import time
import zlib
from dataclasses import dataclass
from typing import Optional

import numpy as np
from PIL import Image

from . import crypto

KIND_TEXT = 0
KIND_FILE = 1

LENGTH_BITS = 32
MIN_BLOB = crypto.NONCE_SIZE + crypto.TAG_SIZE + 1

MODE_FULL = 0    # single message, whole image
MODE_SLOT_A = 1  # first half of the image (dual-message mode)
MODE_SLOT_B = 2  # second half of the image (dual-message mode)

LOSSLESS_FORMATS = {".png": "PNG", ".bmp": "BMP", ".tif": "TIFF", ".tiff": "TIFF"}

_DURATION_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400, "w": 604800}


class NullTrackError(Exception):
    """Base class for all expected NullTrack errors."""


class CapacityError(NullTrackError):
    """The payload does not fit into the cover image."""


class NoMessageError(NullTrackError):
    """No message could be recovered (wrong password or nothing hidden)."""


class ExpiredError(NullTrackError):
    """The message was found but its expiry time has passed."""


@dataclass
class Secret:
    kind: int
    name: str
    data: bytes

    @classmethod
    def text(cls, message: str) -> "Secret":
        return cls(KIND_TEXT, "", message.encode("utf-8"))

    @classmethod
    def file(cls, name: str, data: bytes) -> "Secret":
        name = os.path.basename(name.replace("\\", "/"))
        if len(name.encode("utf-8")) > 255:
            raise NullTrackError("File name is too long (max 255 bytes).")
        return cls(KIND_FILE, name, data)


# --------------------------------------------------------------------------
# Payload packing: header + data -> optional zlib -> AES-256-GCM
# --------------------------------------------------------------------------

def _pack(secret: Secret, expires_at: int) -> bytes:
    name = secret.name.encode("utf-8")
    inner = struct.pack(">QBH", expires_at, secret.kind, len(name)) + name + secret.data
    packed = zlib.compress(inner, 9)
    if len(packed) < len(inner):
        return b"\x01" + packed
    return b"\x00" + inner


def _unpack(payload: bytes) -> tuple:
    try:
        flag, body = payload[0], payload[1:]
        inner = zlib.decompress(body) if flag == 1 else body
        expires_at, kind, name_len = struct.unpack(">QBH", inner[:11])
        name = inner[11:11 + name_len].decode("utf-8")
        data = inner[11 + name_len:]
    except (zlib.error, struct.error, UnicodeDecodeError, IndexError) as exc:
        raise NullTrackError("Recovered data is corrupt.") from exc
    return expires_at, Secret(kind, name, data)


def _build_stream(keys: crypto.Keys, payload: bytes) -> bytes:
    blob = crypto.encrypt(keys.aes_key, payload)
    mask = int.from_bytes(keys.len_mask, "big")
    return struct.pack(">I", len(blob) ^ mask) + blob


# --------------------------------------------------------------------------
# Carrier image
# --------------------------------------------------------------------------

class Carrier:
    """An image viewed as a flat array of RGB channel bytes (alpha untouched)."""

    def __init__(self, image: Image.Image):
        has_alpha = image.mode in ("RGBA", "LA", "PA") or (
            image.mode == "P" and "transparency" in image.info
        )
        converted = image.convert("RGBA" if has_alpha else "RGB")
        self.arr = np.array(converted, dtype=np.uint8)
        self.height, self.width = self.arr.shape[:2]
        self.flat = np.ascontiguousarray(self.arr[..., :3]).reshape(-1)

    @classmethod
    def open(cls, path: str) -> "Carrier":
        try:
            with Image.open(path) as image:
                image.load()
                return cls(image)
        except FileNotFoundError:
            raise NullTrackError(f"Image not found: {path}") from None
        except OSError as exc:
            raise NullTrackError(f"Cannot open image '{path}': {exc}") from exc

    def salt(self) -> bytes:
        """Image-bound salt computed from everything except the LSBs.

        Embedding only changes LSBs, so the salt is identical before and after
        embedding and never has to be stored inside the image.
        """
        digest = hashlib.sha256()
        digest.update(b"NullTrack-v1")
        digest.update(struct.pack(">II", self.width, self.height))
        digest.update(np.bitwise_and(self.flat, 0xFE).tobytes())
        return digest.digest()

    def region(self, mode: int) -> tuple:
        total = self.flat.size
        if mode == MODE_FULL:
            return 0, total
        half = total // 2
        if mode == MODE_SLOT_A:
            return 0, half
        return half, total - half

    def max_plaintext(self, mode: int) -> int:
        """Approximate largest packed payload (before compression) in bytes."""
        _, size = self.region(mode)
        blob = (size - LENGTH_BITS) // 8
        return max(0, blob - crypto.NONCE_SIZE - crypto.TAG_SIZE - 1 - 11)

    def embed(self, keys: crypto.Keys, stream: bytes, mode: int) -> None:
        start, size = self.region(mode)
        nbits = len(stream) * 8
        if nbits > size:
            raise CapacityError(
                f"Payload needs {nbits // 8} bytes but only {size // 8} are available "
                f"in this image. Use a larger image or a smaller payload."
            )
        order = crypto.permutation(keys.perm_key, mode, size)[:nbits] + start
        bits = np.unpackbits(np.frombuffer(stream, dtype=np.uint8))
        self.flat[order] = (self.flat[order] & 0xFE) | bits

    def extract(self, keys: crypto.Keys, mode: int) -> Optional[bytes]:
        start, size = self.region(mode)
        if size < LENGTH_BITS + 8 * MIN_BLOB:
            return None
        order = crypto.permutation(keys.perm_key, mode, size)
        head = np.packbits(self.flat[order[:LENGTH_BITS] + start] & 1).tobytes()
        length = int.from_bytes(head, "big") ^ int.from_bytes(keys.len_mask, "big")
        if length < MIN_BLOB or LENGTH_BITS + 8 * length > size:
            return None
        idx = order[LENGTH_BITS:LENGTH_BITS + 8 * length] + start
        return np.packbits(self.flat[idx] & 1).tobytes()

    def to_image(self) -> Image.Image:
        self.arr[..., :3] = self.flat.reshape(self.height, self.width, 3)
        return Image.fromarray(self.arr)


# --------------------------------------------------------------------------
# Public API
# --------------------------------------------------------------------------

def parse_duration(text: str) -> int:
    """Parse '90s', '15m', '2h', '7d', '1w' or combinations like '1h30m'."""
    cleaned = text.strip().lower().replace(" ", "")
    parts = re.findall(r"(\d+)([smhdw])", cleaned)
    if not parts or "".join(f"{n}{u}" for n, u in parts) != cleaned:
        raise NullTrackError(
            f"Invalid duration '{text}'. Use e.g. 30s, 15m, 2h, 7d, 1w or 1h30m."
        )
    seconds = sum(int(n) * _DURATION_UNITS[u] for n, u in parts)
    if seconds <= 0:
        raise NullTrackError("Duration must be greater than zero.")
    return seconds


def _check_output(path: str) -> str:
    ext = os.path.splitext(path)[1].lower()
    if ext not in LOSSLESS_FORMATS:
        raise NullTrackError(
            "Output must use a lossless format (.png, .bmp, .tif, .tiff). "
            "Lossy formats such as JPEG would destroy the hidden data."
        )
    folder = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(folder):
        raise NullTrackError(f"Output folder does not exist: {folder}")
    return LOSSLESS_FORMATS[ext]


def encode(
    cover_path: str,
    output_path: str,
    secret: Secret,
    password: str,
    *,
    decoy: Optional[Secret] = None,
    decoy_password: Optional[str] = None,
    expires_in: Optional[int] = None,
    now: Optional[float] = None,
) -> dict:
    """Hide ``secret`` (and optionally a decoy) in ``cover_path``.

    ``expires_in`` (seconds) applies to the main secret only.
    """
    if not password:
        raise NullTrackError("Password must not be empty.")
    if decoy is not None:
        if not decoy_password:
            raise NullTrackError("A decoy message requires a decoy password.")
        if decoy_password == password:
            raise NullTrackError("The decoy password must differ from the real password.")
    if expires_in is not None and expires_in <= 0:
        raise NullTrackError("Expiry must be greater than zero seconds.")
    if os.path.exists(output_path) and os.path.samefile(cover_path, output_path):
        raise NullTrackError("Output must not overwrite the cover image.")
    fmt = _check_output(output_path)

    carrier = Carrier.open(cover_path)
    salt = carrier.salt()
    current = time.time() if now is None else now
    expires_at = 0 if expires_in is None else int(current + expires_in)

    keys = crypto.derive_keys(password, salt)
    stream = _build_stream(keys, _pack(secret, expires_at))

    if decoy is None:
        carrier.embed(keys, stream, MODE_FULL)
        dual = False
    else:
        slot_main = secrets.choice([MODE_SLOT_A, MODE_SLOT_B])
        slot_decoy = MODE_SLOT_B if slot_main == MODE_SLOT_A else MODE_SLOT_A
        decoy_keys = crypto.derive_keys(decoy_password, salt)
        decoy_stream = _build_stream(decoy_keys, _pack(decoy, 0))
        carrier.embed(keys, stream, slot_main)
        carrier.embed(decoy_keys, decoy_stream, slot_decoy)
        dual = True

    carrier.to_image().save(output_path, format=fmt)
    return {
        "bytes_embedded": len(stream),
        "dual": dual,
        "expires_at": expires_at or None,
        "width": carrier.width,
        "height": carrier.height,
    }


def decode(stego_path: str, password: str, *, now: Optional[float] = None) -> Secret:
    """Recover the message unlocked by ``password``."""
    if not password:
        raise NullTrackError("Password must not be empty.")
    carrier = Carrier.open(stego_path)
    keys = crypto.derive_keys(password, carrier.salt())
    current = time.time() if now is None else now

    for mode in (MODE_FULL, MODE_SLOT_A, MODE_SLOT_B):
        blob = carrier.extract(keys, mode)
        if blob is None:
            continue
        try:
            payload = crypto.decrypt(keys.aes_key, blob)
        except crypto.InvalidTag:
            continue
        expires_at, secret = _unpack(payload)
        if expires_at and current >= expires_at:
            raise ExpiredError("Message Expired!")
        return secret

    raise NoMessageError(
        "No hidden message found. The password is wrong, or the image contains no "
        "NullTrack data (or was modified/recompressed after encoding)."
    )


def capacity(path: str) -> dict:
    carrier = Carrier.open(path)
    return {
        "width": carrier.width,
        "height": carrier.height,
        "single": carrier.max_plaintext(MODE_FULL),
        "per_slot": carrier.max_plaintext(MODE_SLOT_A),
    }


def save_secret(secret: Secret, out_dir: str, force: bool = False) -> str:
    """Write a recovered file to ``out_dir`` safely and return its path."""
    name = os.path.basename(secret.name.replace("\\", "/")).strip().strip(".")
    if not name:
        name = "extracted.bin"
    os.makedirs(out_dir, exist_ok=True)
    target = os.path.join(out_dir, name)
    if not force and os.path.exists(target):
        stem, ext = os.path.splitext(name)
        counter = 1
        while os.path.exists(target):
            target = os.path.join(out_dir, f"{stem}_{counter}{ext}")
            counter += 1
    with open(target, "wb") as handle:
        handle.write(secret.data)
    return target
