# schnorr.py
# Minimal Schnorr identification (toy parameters) + helpers.
# Standard library only.

from dataclasses import dataclass
import secrets

def modinv(a: int, m: int) -> int:
    return pow(a, -1, m)

@dataclass
class Params:
    p: int  # prime modulus
    q: int  # subgroup order (prime, q | p-1)
    g: int  # generator of subgroup of order q

@dataclass
class Keypair:
    x: int  # secret
    y: int  # public g^x mod p

def toy_params() -> Params:
    # Insecure classroom parameters (verify by hand)
    return Params(p=23, q=11, g=2)

def gen_key(params: Params, x: int | None = None) -> Keypair:
    q = params.q
    x = secrets.randbelow(q) if x is None else x % q
    y = pow(params.g, x, params.p)
    return Keypair(x=x, y=y)

def commit(params: Params, r: int | None = None) -> tuple[int, int]:
    q = params.q
    r = secrets.randbelow(q) if r is None else r % q
    t = pow(params.g, r, params.p)
    return r, t

def respond(params: Params, r: int, c: int, x: int) -> int:
    return (r + (c % params.q) * (x % params.q)) % params.q

def verify(params: Params, t: int, c: int, s: int, y: int) -> bool:
    left = pow(params.g, s, params.p)
    right = (t * pow(y, c, params.p)) % params.p
    return left == right

def simulate_transcript(params: Params, y: int) -> tuple[int, int, int]:
    # Zero-knowledge simulator: choose random (c,s), define t accordingly
    c = secrets.randbelow(params.q)
    s = secrets.randbelow(params.q)
    y_to_c = pow(y, c, params.p)
    inv_yc = modinv(y_to_c, params.p)
    t = (pow(params.g, s, params.p) * inv_yc) % params.p
    return t, c, s

def nonce_reuse_recover_x(params: Params, c1: int, s1: int, c2: int, s2: int) -> int:
    q = params.q
    num = (s1 - s2) % q
    den = (c1 - c2) % q
    return (num * modinv(den, q)) % q
