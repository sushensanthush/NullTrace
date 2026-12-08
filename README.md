# NullTrack

NullTrack is a command-line steganography tool written in Python. It hides text or arbitrary files inside lossless images (PNG, BMP, TIFF) using password-keyed scatter placement, compression and AES-256-GCM encryption. It also supports expiring messages and a decoy message for plausible deniability.

## Features

1. **Scatter / randomized pixel placement.** Instead of writing bits into the first pixels of an image, NullTrack uses a key-derived pseudo-random permutation to choose where each bit is stored. Without the password, the positions of the hidden data cannot be determined, and the changes are spread evenly across the whole image rather than concentrated in one region.
2. **Compression plus AES-256 encryption.** The payload is compressed with zlib (when it reduces size) and then encrypted with AES-256-GCM. Anyone who extracts the raw least-significant bits sees only random-looking data.
3. **Self-destruct expiry timer.** A message can be given a lifetime such as `30m`, `2h` or `7d`. The expiry timestamp is stored inside the encrypted payload, so it cannot be edited. After it passes, the decoder prints `Message Expired!` and does not output the data.
4. **Decoy message (plausible deniability).** One image can hold two messages protected by two different passwords. The decoy password reveals a harmless message; the real password reveals the secret one. The two are indistinguishable from the outside.
5. **Hide files, not just text.** PDFs, ZIP archives, audio clips, other images or any binary file can be hidden. The original file name is preserved and restored on extraction.

## Requirements

* Python 3.9 or newer
* Pillow, NumPy and cryptography (listed in `requirements.txt`)

## Installation

```bash
git clone https://github.com/sushensanthush/NullTrack.git
cd NullTrack

python -m venv .venv
# Linux / macOS
source .venv/bin/activate
# Windows (PowerShell)
.venv\Scripts\Activate.ps1

pip install -r requirements.txt
```

Optionally install the `nulltrack` command system-wide inside the virtual environment:

```bash
pip install -e .
```

After that, `nulltrack ...` can be used instead of `python -m nulltrack ...`.

## Usage

All examples use `python -m nulltrack`. Run `python -m nulltrack --help` or `python -m nulltrack <command> --help` for the full option list.

If `-p/--password` is omitted, NullTrack prompts for the password without echoing it. This is recommended, because passwords passed on the command line can be stored in shell history.

### Check how much an image can hold

```bash
python -m nulltrack capacity -i cover.png
```

### Hide a text message

```bash
python -m nulltrack encode -i cover.png -o stego.png -m "Meet at the library at 6"
```

### Recover a text message

```bash
python -m nulltrack decode -i stego.png
```

### Hide a file

```bash
python -m nulltrack encode -i cover.png -o stego.png -f report.pdf
```

### Recover a file

```bash
python -m nulltrack decode -i stego.png -o extracted/
```

The file is written to the given folder under its original name. Existing files are never overwritten unless `--force` is given.

### Expiring message

```bash
python -m nulltrack encode -i cover.png -o stego.png -m "Valid for two hours" --expires 2h
```

Accepted durations: seconds (`30s`), minutes (`15m`), hours (`2h`), days (`7d`), weeks (`1w`) and combinations such as `1h30m`. After the deadline, decoding prints `Message Expired!` and exits with status code 2.

### Decoy message (two passwords, two messages)

```bash
python -m nulltrack encode -i cover.png -o stego.png \
    -m "The real secret" -p real-password \
    --decoy-message "Hey, dinner at 7?" --decoy-password fake-password
```

```bash
python -m nulltrack decode -i stego.png -p fake-password   # prints: Hey, dinner at 7?
python -m nulltrack decode -i stego.png -p real-password   # prints: The real secret
```

The decoy can also be a file (`--decoy-file`). The expiry option applies to the real message only.

### Python API

```python
from nulltrack import Secret, encode, decode

encode("cover.png", "stego.png", Secret.text("hello"), "my-password")
print(decode("stego.png", "my-password").data.decode())
```

### Exit codes

| Code | Meaning |
|------|---------|
| 0 | Success |
| 1 | Error (wrong password, no message found, invalid input, capacity exceeded) |
| 2 | Message expired |

## How it works

1. **Key derivation.** The password is run through scrypt (N = 2^15, r = 8, p = 1) together with an image-bound salt. The salt is a SHA-256 hash of the image dimensions and all pixel data with the least-significant bits cleared. Embedding only changes least-significant bits, so the same salt is recomputed at decode time and nothing has to be stored in the image. 68 bytes of key material are derived: a 32-byte AES key, a 32-byte permutation key and a 4-byte length mask.
2. **Payload.** The packed payload contains the expiry timestamp, the data type (text or file), the file name and the data. It is compressed with zlib if that makes it smaller, then encrypted with AES-256-GCM using a random 96-bit nonce. GCM authenticates the data, so a wrong password or a modified image is detected reliably.
3. **Length field.** A 32-bit length is stored in front of the encrypted blob, XOR-masked with key-derived bytes, so no plain structure is visible in the stored bits.
4. **Scatter placement.** A ChaCha20 keystream produces one sort key per RGB channel byte. Sorting these keys yields a password-specific permutation of all channel positions. Bit `n` of the stream is stored in the least-significant bit of the channel at permutation position `n`. Only the standard cryptography library and a stable sort are used, so results do not depend on the NumPy version.
5. **Decoy mode.** The channel positions are split into two halves. The real message and the decoy message are each placed in one half (chosen randomly during encoding) using their own keys. During decoding the tool tries the whole image and both halves with the supplied password; AES-GCM authentication decides which attempt is valid.
6. **Alpha channels.** For images with transparency, only the RGB channels are used and the alpha channel is preserved unchanged.

## Capacity

Each RGB channel byte stores one bit, so a W x H image holds roughly W x H x 3 / 8 bytes. A 1920x1080 image holds about 777 KB. In decoy mode each message gets half of that. Compression often allows more than this raw figure for text and other compressible data. The `capacity` command shows the exact limits for your image. Noisy, photographic images are better covers than flat graphics or screenshots.

Memory use grows with image size (the permutation needs roughly 16 to 20 bytes per channel byte). Images up to about 12 megapixels work comfortably on a normal laptop.

## Security notes and limitations

* **Use lossless formats.** The output must be PNG, BMP or TIFF. Converting the stego image to JPEG, resizing it, or uploading it to a service that recompresses images destroys the hidden data. Many messaging apps recompress images; send the file as a document instead.
* **Scatter placement reduces, but does not eliminate, statistical detectability.** Spreading changes across the whole image makes simple sequential-LSB detectors and Chi-Square tests less effective, but advanced steganalysis may still flag LSB embedding. Smaller payloads in larger images are harder to detect.
* **Expiry is enforced by the tool.** The timestamp is encrypted and tamper-proof, but a person who holds both the password and a modified copy of the software could ignore it. Expiry is a convenience and a policy mechanism, not a cryptographic guarantee that the data is erased. Delete the stego image if the data must truly disappear.
* **Plausible deniability has limits.** The two messages are indistinguishable without their passwords, but an adversary who knows NullTrack's design knows that a second message may exist. Choose a believable decoy.
* **Password strength matters.** The scrypt KDF slows brute-force attacks, but weak passwords remain weak. Use a long passphrase.
* **No password recovery.** If the password is lost, the data cannot be recovered.

This project is provided for learning, privacy and legitimate personal use. You are responsible for complying with the laws that apply to you.

## Running the tests

```bash
python -m unittest discover -s tests -v
```

The test suite covers round trips for text and binary files, wrong passwords, compression, capacity limits, expiry, decoy mode, scatter distribution, alpha-channel preservation, output format validation, filename sanitization and the command-line interface.

## Project structure

```
NullTrack/
  nulltrack/
    __init__.py      public API
    __main__.py      enables "python -m nulltrack"
    cli.py           command-line interface
    core.py          embedding, extraction, payload format
    crypto.py        scrypt, AES-256-GCM, keyed permutation
  tests/
    test_nulltrack.py
  requirements.txt
  pyproject.toml
  LICENSE
  README.md
```

## License

Released under the MIT License. See `LICENSE` for details.
