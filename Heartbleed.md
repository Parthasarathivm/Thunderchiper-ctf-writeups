# Heartbleed CTF Writeup — ThunderCipher

**Challenge:** Heartbleed
**Category:** Cryptography
**Points:** 150

## Challenge Description

SecureVault Corp ran a TLS endpoint with a "heartbeat" keep-alive feature.
A bug bounty researcher discovered it leaked server memory if you asked it
the right way, fuzzed it, and captured several raw responses before the
service was decommissioned. The task: dig through the researcher's captures,
recover the leaked private key, and use it to decrypt an intercepted message.

## Files Provided

- `capture_01.bin` – `capture_06.bin` — raw heartbeat response captures
- `case_notes.txt` — researcher's notes
- `server_public.pem` — the server's RSA public key
- `flag.enc` — an RSA-encrypted message

## Approach

This is a classic **Heartbleed (CVE-2014-0160)** style challenge. The bug
allows an attacker to request more data back from a heartbeat than they
sent, causing the server to leak adjacent heap memory — including, in the
worst case, fragments of the private key.

### Step 1 — Inspect the captures

Each `capture_XX.bin` file represents a raw leaked memory response. Since
Heartbleed leaks whatever happens to be sitting in memory at the time, each
capture contains a different (sometimes overlapping) slice of server memory.

```bash
strings -n 6 capture_01.bin
strings -n 6 capture_02.bin
...
Running strings across all captures showed that a couple of them
(capture_02.bin and capture_04.bin) happened to contain a complete
PEM-encoded RSA private key block, from -----BEGIN RSA PRIVATE KEY-----
to -----END RSA PRIVATE KEY-----.

Step 2 — Extract the private key

data = open('capture_04.bin', 'rb').read()
start = data.find(b'-----BEGIN RSA PRIVATE KEY-----')
end = data.find(b'-----END RSA PRIVATE KEY-----') + len(b'-----END RSA PRIVATE KEY-----')
key = data[start:end]
open('recovered_key.pem', 'wb').write(key + b'\n')

Step 3 — Verify the key against the public key

from cryptography.hazmat.primitives import serialization

priv = serialization.load_pem_private_key(open('recovered_key.pem','rb').read(), password=None)
pub  = serialization.load_pem_public_key(open('server_public.pem','rb').read())

assert priv.private_numbers().public_numbers.n == pub.public_numbers().n
assert priv.private_numbers().public_numbers.e == pub.public_numbers().e

Step 4 — Decrypt the intercepted message

flag.enc was 256 bytes, matching a 2048-bit RSA key size, so it was a
single-block RSA ciphertext. Tried standard padding schemes:

from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes

ct = open('flag.enc', 'rb').read()

pt = priv.decrypt(
    ct,
    padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA1()),
        algorithm=hashes.SHA1(),
        label=None
    )
)
print(pt)

RSA-OAEP with SHA-1 succeeded and returned the flag.

Flag
ThunderCipher{h34rtbl33d_l3aks_m3m0ry_n0t_ju5t_byt3s}

Takeaways
Heartbleed-style leaks can expose sensitive material like private keys
purely through repeated, unpredictable memory reads — no direct file
access needed.
Always verify a recovered key against the known public key before trusting
it (n and e must match).
When decrypting RSA ciphertext, try the standard padding schemes
(PKCS1v15, OAEP-SHA1, OAEP-SHA256) if the scheme isn't specified —
ciphertext length is a useful hint for matching key size.
