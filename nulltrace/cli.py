"""Command line interface for NullTrack."""

from __future__ import annotations

import argparse
import getpass
import os
import sys
import time
from typing import Optional, Sequence

from . import __version__, core
from .core import ExpiredError, NullTrackError, Secret


def _ask_password(prompt: str, confirm: bool = False) -> str:
    password = getpass.getpass(prompt)
    if confirm and getpass.getpass("Confirm password: ") != password:
        raise NullTrackError("Passwords do not match.")
    return password


def _load_secret(message: Optional[str], file_path: Optional[str]) -> Secret:
    if message is not None:
        return Secret.text(message)
    if not os.path.isfile(file_path):
        raise NullTrackError(f"File not found: {file_path}")
    with open(file_path, "rb") as handle:
        return Secret.file(file_path, handle.read())


def _human(size: int) -> str:
    value = float(size)
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{size} B"


def cmd_encode(args: argparse.Namespace) -> int:
    secret = _load_secret(args.message, args.file)
    password = args.password or _ask_password("Password: ", confirm=True)

    decoy = decoy_password = None
    if args.decoy_message is not None or args.decoy_file is not None:
        decoy = _load_secret(args.decoy_message, args.decoy_file)
        decoy_password = args.decoy_password or _ask_password("Decoy password: ", confirm=True)
    elif args.decoy_password:
        raise NullTrackError("--decoy-password requires --decoy-message or --decoy-file.")

    expires_in = core.parse_duration(args.expires) if args.expires else None
    info = core.encode(
        args.image, args.output, secret, password,
        decoy=decoy, decoy_password=decoy_password, expires_in=expires_in,
    )
    print(f"Saved stego image: {args.output}")
    print(f"  Image size : {info['width']}x{info['height']}")
    print(f"  Embedded   : {_human(info['bytes_embedded'])} (compressed + encrypted)")
    print(f"  Mode       : {'dual message (decoy enabled)' if info['dual'] else 'single message'}")
    if info["expires_at"]:
        stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(info["expires_at"]))
        print(f"  Expires    : {stamp} (local time)")
    return 0


def cmd_decode(args: argparse.Namespace) -> int:
    password = args.password or _ask_password("Password: ")
    try:
        secret = core.decode(args.image, password)
    except ExpiredError:
        print("Message Expired!")
        return 2
    if secret.kind == core.KIND_TEXT:
        print(secret.data.decode("utf-8", errors="replace"))
    else:
        path = core.save_secret(secret, args.output_dir, force=args.force)
        print(f"Hidden file extracted: {path} ({_human(len(secret.data))})")
    return 0


def cmd_capacity(args: argparse.Namespace) -> int:
    info = core.capacity(args.image)
    print(f"Image size            : {info['width']}x{info['height']}")
    print(f"Single message limit  : ~{_human(info['single'])} (before compression)")
    print(f"Dual mode, per message: ~{_human(info['per_slot'])} (before compression)")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nulltrack",
        description="Hide encrypted text or files inside images.",
    )
    parser.add_argument("--version", action="version", version=f"NullTrack {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    enc = sub.add_parser("encode", help="hide a message or file inside an image")
    enc.add_argument("-i", "--image", required=True, help="cover image (PNG, BMP, JPEG, ...)")
    enc.add_argument("-o", "--output", required=True, help="output stego image (.png, .bmp, .tiff)")
    source = enc.add_mutually_exclusive_group(required=True)
    source.add_argument("-m", "--message", help="text message to hide")
    source.add_argument("-f", "--file", help="file to hide (PDF, ZIP, audio, image, ...)")
    enc.add_argument("-p", "--password", help="password (prompted securely if omitted)")
    enc.add_argument("--expires", help="expiry, e.g. 30s, 15m, 2h, 7d, 1w, 1h30m")
    decoy = enc.add_mutually_exclusive_group()
    decoy.add_argument("--decoy-message", help="harmless decoy text revealed by the decoy password")
    decoy.add_argument("--decoy-file", help="harmless decoy file revealed by the decoy password")
    enc.add_argument("--decoy-password", help="password for the decoy (prompted if omitted)")
    enc.set_defaults(func=cmd_encode)

    dec = sub.add_parser("decode", help="recover a hidden message or file")
    dec.add_argument("-i", "--image", required=True, help="stego image")
    dec.add_argument("-p", "--password", help="password (prompted securely if omitted)")
    dec.add_argument("-o", "--output-dir", default=".", help="folder for extracted files (default: .)")
    dec.add_argument("--force", action="store_true", help="overwrite an existing file")
    dec.set_defaults(func=cmd_decode)

    cap = sub.add_parser("capacity", help="show how much an image can hold")
    cap.add_argument("-i", "--image", required=True)
    cap.set_defaults(func=cmd_capacity)
    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except NullTrackError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nAborted.", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
