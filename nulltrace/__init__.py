"""NullTrack - keyed scatter steganography with encryption, expiry and decoys."""

from .core import (
    CapacityError,
    ExpiredError,
    NoMessageError,
    NullTrackError,
    Secret,
    capacity,
    decode,
    encode,
    parse_duration,
    save_secret,
)

__version__ = "1.0.0"

__all__ = [
    "CapacityError", "ExpiredError", "NoMessageError", "NullTrackError", "Secret",
    "capacity", "decode", "encode", "parse_duration", "save_secret", "__version__",
]
