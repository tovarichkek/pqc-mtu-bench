"""Three-message toy exchange and the seven benchmark configurations."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING

from .kdf import confirmation_tag, derive_keys, verify_confirmation

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.asymmetric import x25519

X25519_KEY_LEN = 32
CONFIRM_LEN = 32


@dataclass(frozen=True)
class Kem:
    name: str
    public_bytes: int
    ciphertext_bytes: int
    secret_bytes: int

    def keygen(self) -> tuple[bytes, bytes]:
        from .oqs_backend import load_oqs

        with load_oqs().KeyEncapsulation(self.name) as kem:
            public_key = kem.generate_keypair()
            return public_key, kem.export_secret_key()

    def encapsulate(self, public_key: bytes) -> tuple[bytes, bytes]:
        from .oqs_backend import load_oqs

        _check_length("ML-KEM public key", public_key, self.public_bytes)
        with load_oqs().KeyEncapsulation(self.name) as kem:
            return kem.encap_secret(public_key)

    def decapsulate(self, secret_key: bytes, ciphertext: bytes) -> bytes:
        from .oqs_backend import load_oqs

        _check_length("ML-KEM private key", secret_key, self.secret_bytes)
        _check_length("ML-KEM ciphertext", ciphertext, self.ciphertext_bytes)
        with load_oqs().KeyEncapsulation(self.name, secret_key=secret_key) as kem:
            return kem.decap_secret(ciphertext)


ML_KEM_512 = Kem("ML-KEM-512", 800, 768, 1632)
ML_KEM_768 = Kem("ML-KEM-768", 1184, 1088, 2400)
ML_KEM_1024 = Kem("ML-KEM-1024", 1568, 1568, 3168)


@dataclass(frozen=True)
class ClientState:
    x_key: x25519.X25519PrivateKey | None
    kem_key: bytes
    hello: bytes


@dataclass(frozen=True)
class ServerState:
    session_key: bytes
    expected_confirmation: bytes


@dataclass(frozen=True)
class Mode:
    name: str
    uses_x25519: bool
    kem: Kem | None = None

    @property
    def message_sizes(self) -> tuple[int, int, int]:
        x_bytes = X25519_KEY_LEN if self.uses_x25519 else 0
        return (
            x_bytes + (self.kem.public_bytes if self.kem else 0),
            x_bytes + (self.kem.ciphertext_bytes if self.kem else 0),
            CONFIRM_LEN,
        )

    def client_hello(self) -> tuple[ClientState, bytes]:
        x_key, x_public = x25519_keypair() if self.uses_x25519 else (None, b"")
        kem_public, kem_key = self.kem.keygen() if self.kem else (b"", b"")
        hello = x_public + kem_public
        return ClientState(x_key, kem_key, hello), hello

    def server_flight(self, hello: bytes) -> tuple[ServerState, bytes]:
        _check_length("M1", hello, self.message_sizes[0])
        x_public = x_secret = kem_secret = ciphertext = b""
        if self.uses_x25519:
            x_key, x_public = x25519_keypair()
            x_secret = x25519_exchange(x_key, hello[:X25519_KEY_LEN])
        if self.kem:
            offset = X25519_KEY_LEN if self.uses_x25519 else 0
            ciphertext, kem_secret = self.kem.encapsulate(hello[offset:])
        reply = x_public + ciphertext
        session_key, confirm_key, transcript = derive_keys(
            self.name, x_secret + kem_secret, hello, reply
        )
        return ServerState(session_key, confirmation_tag(confirm_key, transcript)), reply

    def client_finish(self, state: ClientState, reply: bytes) -> tuple[bytes, bytes]:
        _check_length("M2", reply, self.message_sizes[1])
        x_secret = kem_secret = b""
        if state.x_key is not None:
            x_secret = x25519_exchange(state.x_key, reply[:X25519_KEY_LEN])
        if self.kem:
            offset = X25519_KEY_LEN if self.uses_x25519 else 0
            kem_secret = self.kem.decapsulate(state.kem_key, reply[offset:])
        session_key, confirm_key, transcript = derive_keys(
            self.name, x_secret + kem_secret, state.hello, reply
        )
        return session_key, confirmation_tag(confirm_key, transcript)

    def server_finish(self, state: ServerState, confirmation: bytes) -> bytes:
        _check_length("M3", confirmation, CONFIRM_LEN)
        verify_confirmation(state.expected_confirmation, confirmation)
        return state.session_key

    def handshake(self) -> tuple[bytes, bytes, bytes]:
        client, hello = self.client_hello()
        server, reply = self.server_flight(hello)
        client_key, confirmation = self.client_finish(client, reply)
        if self.server_finish(server, confirmation) != client_key:
            raise RuntimeError(f"{self.name}: session keys differ")
        return hello, reply, confirmation


MODES = (
    Mode("x25519", True),
    Mode("ml-kem-768", False, ML_KEM_768),
    Mode("x25519+ml-kem-768", True, ML_KEM_768),
    Mode("ml-kem-512", False, ML_KEM_512),
    Mode("x25519+ml-kem-512", True, ML_KEM_512),
    Mode("ml-kem-1024", False, ML_KEM_1024),
    Mode("x25519+ml-kem-1024", True, ML_KEM_1024),
)
MODE_NAMES = tuple(mode.name for mode in MODES)


def make_mode(name: str) -> Mode:
    for mode in MODES:
        if mode.name == name:
            return mode
    raise ValueError(f"unknown mode: {name}")


def x25519_keypair() -> tuple[x25519.X25519PrivateKey, bytes]:
    from cryptography.hazmat.primitives.asymmetric import x25519

    key = x25519.X25519PrivateKey.generate()
    return key, key.public_key().public_bytes_raw()


def x25519_exchange(key: x25519.X25519PrivateKey, peer: bytes) -> bytes:
    from cryptography.hazmat.primitives.asymmetric import x25519

    return key.exchange(x25519.X25519PublicKey.from_public_bytes(peer))


def _check_length(label: str, payload: bytes, expected: int) -> None:
    if len(payload) != expected:
        raise ValueError(f"{label}: expected {expected} bytes, got {len(payload)}")
