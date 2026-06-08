# Copyright 2026 DGT NETWORK INC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
# ------------------------------------------------------------------------------

import binascii
import hashlib
import hmac
import importlib
import struct

from dgt_signing.core import Context
from dgt_signing.core import ParseError
from dgt_signing.core import PrivateKey
from dgt_signing.core import PublicKey
from dgt_signing.core import SigningError


DEFAULT_PQC_SIGNATURE_ALGORITHM = "ML-DSA-65"
DEFAULT_PQC_KEM_ALGORITHM = "ML-KEM-768"
HYBRID_PQC_ALGORITHM = "hybrid-pqc-v1"

_PQC_PRIVATE_MAGIC = b"DGT-PQC-PRIV-v1\0"
_PQC_PUBLIC_MAGIC = b"DGT-PQC-PUB-v1\0"
_PQC_SIGNATURE_MAGIC = b"DGT-PQC-SIG-v1\0"
_PQC_KEM_PRIVATE_MAGIC = b"DGT-PQC-KEM-PRIV-v1\0"
_PQC_KEM_PUBLIC_MAGIC = b"DGT-PQC-KEM-PUB-v1\0"
_HYBRID_PRIVATE_MAGIC = b"DGT-HYBRID-PRIV-v1\0"
_HYBRID_PUBLIC_MAGIC = b"DGT-HYBRID-PUB-v1\0"
_HYBRID_SIGNATURE_MAGIC = b"DGT-HYBRID-SIG-v1\0"


def normalize_pqc_algorithm(algorithm_name=None):
    if algorithm_name in (None, "", "secp256k1", "pqc"):
        return DEFAULT_PQC_SIGNATURE_ALGORITHM

    aliases = {
        "mldsa44": "ML-DSA-44",
        "ml-dsa-44": "ML-DSA-44",
        "mldsa65": "ML-DSA-65",
        "ml-dsa-65": "ML-DSA-65",
        "mldsa87": "ML-DSA-87",
        "ml-dsa-87": "ML-DSA-87",
        "slhdsa": "SLH-DSA-SHA2-128s",
        "slh-dsa": "SLH-DSA-SHA2-128s",
        "falcon512": "Falcon-512",
        "falcon-512": "Falcon-512",
        "fn-dsa-512": "Falcon-512",
        "fndsa512": "Falcon-512",
        "falcon1024": "Falcon-1024",
        "falcon-1024": "Falcon-1024",
        "fn-dsa-1024": "Falcon-1024",
        "fndsa1024": "Falcon-1024",
    }
    return aliases.get(str(algorithm_name).lower(), algorithm_name)


def normalize_pqc_kem_algorithm(algorithm_name=None):
    if algorithm_name in (None, "", "pqc", "kyber"):
        return DEFAULT_PQC_KEM_ALGORITHM

    aliases = {
        "kyber512": "ML-KEM-512",
        "kyber-512": "ML-KEM-512",
        "mlkem512": "ML-KEM-512",
        "ml-kem-512": "ML-KEM-512",
        "kyber768": "ML-KEM-768",
        "kyber-768": "ML-KEM-768",
        "mlkem768": "ML-KEM-768",
        "ml-kem-768": "ML-KEM-768",
        "kyber1024": "ML-KEM-1024",
        "kyber-1024": "ML-KEM-1024",
        "mlkem1024": "ML-KEM-1024",
        "ml-kem-1024": "ML-KEM-1024",
    }
    return aliases.get(str(algorithm_name).lower(), algorithm_name)


def _load_oqs():
    try:
        return importlib.import_module("oqs")
    except Exception as exc:
        raise SigningError(
            "Unable to load liboqs-python module 'oqs'. Install liboqs and "
            "liboqs-python, or use the 'bitcoin'/'openssl' crypto backend: "
            "{}".format(exc))


def _load_secp256k1_signing():
    try:
        from dgt_signing.secp256k1 import Secp256k1Context
        from dgt_signing.secp256k1 import Secp256k1PrivateKey
        from dgt_signing.secp256k1 import Secp256k1PublicKey
        return Secp256k1Context, Secp256k1PrivateKey, Secp256k1PublicKey
    except Exception as exc:
        raise SigningError(
            "Unable to load secp256k1 signing support required by "
            "hybrid-pqc backend: {}".format(exc))


def _pack_fields(magic, *fields):
    payload = bytearray(magic)
    for field in fields:
        if isinstance(field, str):
            field = field.encode("utf-8")
        payload.extend(struct.pack(">I", len(field)))
        payload.extend(field)
    return bytes(payload)


def _unpack_fields(data, magic, expected_fields):
    if not data.startswith(magic):
        raise ParseError("Invalid encoded data: missing magic {}".format(magic))

    fields = []
    offset = len(magic)
    for _ in range(expected_fields):
        if offset + 4 > len(data):
            raise ParseError("Invalid encoded data: truncated length")
        field_len = struct.unpack(">I", data[offset:offset + 4])[0]
        offset += 4
        if offset + field_len > len(data):
            raise ParseError("Invalid encoded data: truncated field")
        fields.append(data[offset:offset + field_len])
        offset += field_len

    if offset != len(data):
        raise ParseError("Invalid encoded data: trailing bytes")
    return fields


class PQCPrivateKey(PrivateKey):
    def __init__(self, algorithm, public_key, secret_key):
        self._algorithm = normalize_pqc_algorithm(algorithm)
        self._public_key = public_key
        self._secret_key = secret_key

    def get_algorithm_name(self):
        return self._algorithm

    def as_hex(self):
        return binascii.hexlify(self.as_bytes()).decode()

    def as_bytes(self):
        return _pack_fields(
            _PQC_PRIVATE_MAGIC,
            self._algorithm,
            self._public_key,
            self._secret_key)

    @property
    def public_key_bytes(self):
        return self._public_key

    @property
    def secret_key_bytes(self):
        return self._secret_key

    @staticmethod
    def from_hex(hex_str):
        try:
            data = binascii.unhexlify(hex_str)
            algorithm, public_key, secret_key = _unpack_fields(
                data, _PQC_PRIVATE_MAGIC, 3)
            return PQCPrivateKey(
                algorithm.decode("utf-8"),
                public_key,
                secret_key)
        except (TypeError, ValueError, ParseError) as exc:
            raise ParseError("Unable to parse PQC private key: {}".format(exc))


class PQCPublicKey(PublicKey):
    def __init__(self, algorithm, public_key):
        self._algorithm = normalize_pqc_algorithm(algorithm)
        self._public_key = public_key

    def get_algorithm_name(self):
        return self._algorithm

    def as_hex(self):
        return binascii.hexlify(self.as_bytes()).decode()

    def as_bytes(self):
        return _pack_fields(_PQC_PUBLIC_MAGIC, self._algorithm, self._public_key)

    @property
    def public_key_bytes(self):
        return self._public_key

    @staticmethod
    def from_hex(hex_str, default_algorithm=DEFAULT_PQC_SIGNATURE_ALGORITHM):
        try:
            data = binascii.unhexlify(hex_str)
            if data.startswith(_PQC_PUBLIC_MAGIC):
                algorithm, public_key = _unpack_fields(
                    data, _PQC_PUBLIC_MAGIC, 2)
                return PQCPublicKey(algorithm.decode("utf-8"), public_key)
            return PQCPublicKey(default_algorithm, data)
        except (TypeError, ValueError, ParseError) as exc:
            raise ParseError("Unable to parse PQC public key: {}".format(exc))


class PQCContext(Context):
    def __init__(self, algorithm=DEFAULT_PQC_SIGNATURE_ALGORITHM):
        self._algorithm = normalize_pqc_algorithm(algorithm)

    def get_algorithm_name(self):
        return self._algorithm

    def sign(self, message, private_key):
        if not isinstance(private_key, PQCPrivateKey):
            raise SigningError("PQCContext requires a PQCPrivateKey")
        try:
            oqs = _load_oqs()
            with oqs.Signature(
                    private_key.get_algorithm_name(),
                    private_key.secret_key_bytes) as signer:
                signature = signer.sign(message)
            packed = _pack_fields(
                _PQC_SIGNATURE_MAGIC,
                private_key.get_algorithm_name(),
                signature)
            return packed.hex()
        except SigningError:
            raise
        except Exception as exc:
            raise SigningError("Unable to sign message with PQC: {}".format(exc))

    def verify(self, signature, message, public_key):
        if not isinstance(public_key, PQCPublicKey):
            return False
        try:
            sig_bytes = bytes.fromhex(signature)
            if sig_bytes.startswith(_PQC_SIGNATURE_MAGIC):
                algorithm, raw_signature = _unpack_fields(
                    sig_bytes, _PQC_SIGNATURE_MAGIC, 2)
                algorithm = algorithm.decode("utf-8")
            else:
                algorithm = public_key.get_algorithm_name()
                raw_signature = sig_bytes

            if algorithm != public_key.get_algorithm_name():
                return False

            oqs = _load_oqs()
            with oqs.Signature(algorithm) as verifier:
                return verifier.verify(
                    message,
                    raw_signature,
                    public_key.public_key_bytes)
        except Exception:
            return False

    def new_random_private_key(self):
        try:
            oqs = _load_oqs()
            with oqs.Signature(self._algorithm) as signer:
                public_key = signer.generate_keypair()
                secret_key = signer.export_secret_key()
            return PQCPrivateKey(self._algorithm, public_key, secret_key)
        except SigningError:
            raise
        except Exception as exc:
            raise SigningError(
                "Unable to generate PQC private key: {}".format(exc))

    def new_random(self):
        return self.new_random_private_key()

    def get_public_key(self, private_key):
        if not isinstance(private_key, PQCPrivateKey):
            raise ParseError("PQCContext requires a PQCPrivateKey")
        return PQCPublicKey(
            private_key.get_algorithm_name(),
            private_key.public_key_bytes)

    def from_hex(self, hex_str):
        return PQCPrivateKey.from_hex(hex_str)

    def from_wif(self, hex_str):
        raise ParseError("Unable to parse PQC private key from WIF")

    def pub_from_hex(self, hex_str):
        return PQCPublicKey.from_hex(hex_str, self._algorithm)

    def create_x509_certificate(self, subject_info, priv, after=None, before=None):
        raise SigningError(
            "X.509 certificate generation for PQC keys is not implemented. "
            "Use the DGT PQC key registry/xcert extension instead.")

    def load_x509_certificate(self, cert_pem):
        raise SigningError(
            "X.509 certificate loading is not supported by PQCContext")


class PQCKeyEncapsulationPrivateKey(PrivateKey):
    def __init__(self, algorithm, public_key, secret_key):
        self._algorithm = normalize_pqc_kem_algorithm(algorithm)
        self._public_key = public_key
        self._secret_key = secret_key

    def get_algorithm_name(self):
        return self._algorithm

    def as_hex(self):
        return binascii.hexlify(self.as_bytes()).decode()

    def as_bytes(self):
        return _pack_fields(
            _PQC_KEM_PRIVATE_MAGIC,
            self._algorithm,
            self._public_key,
            self._secret_key)

    @property
    def public_key_bytes(self):
        return self._public_key

    @property
    def secret_key_bytes(self):
        return self._secret_key

    @staticmethod
    def from_hex(hex_str):
        try:
            data = binascii.unhexlify(hex_str)
            algorithm, public_key, secret_key = _unpack_fields(
                data, _PQC_KEM_PRIVATE_MAGIC, 3)
            return PQCKeyEncapsulationPrivateKey(
                algorithm.decode("utf-8"),
                public_key,
                secret_key)
        except (TypeError, ValueError, ParseError) as exc:
            raise ParseError(
                "Unable to parse PQC KEM private key: {}".format(exc))


class PQCKeyEncapsulationPublicKey(PublicKey):
    def __init__(self, algorithm, public_key):
        self._algorithm = normalize_pqc_kem_algorithm(algorithm)
        self._public_key = public_key

    def get_algorithm_name(self):
        return self._algorithm

    def as_hex(self):
        return binascii.hexlify(self.as_bytes()).decode()

    def as_bytes(self):
        return _pack_fields(
            _PQC_KEM_PUBLIC_MAGIC,
            self._algorithm,
            self._public_key)

    @property
    def public_key_bytes(self):
        return self._public_key

    @staticmethod
    def from_hex(hex_str, default_algorithm=DEFAULT_PQC_KEM_ALGORITHM):
        try:
            data = binascii.unhexlify(hex_str)
            if data.startswith(_PQC_KEM_PUBLIC_MAGIC):
                algorithm, public_key = _unpack_fields(
                    data, _PQC_KEM_PUBLIC_MAGIC, 2)
                return PQCKeyEncapsulationPublicKey(
                    algorithm.decode("utf-8"),
                    public_key)
            return PQCKeyEncapsulationPublicKey(default_algorithm, data)
        except (TypeError, ValueError, ParseError) as exc:
            raise ParseError(
                "Unable to parse PQC KEM public key: {}".format(exc))


class PQCKeyEncapsulationContext:
    def __init__(self, algorithm=DEFAULT_PQC_KEM_ALGORITHM):
        self._algorithm = normalize_pqc_kem_algorithm(algorithm)

    def get_algorithm_name(self):
        return self._algorithm

    def new_random_private_key(self):
        try:
            oqs = _load_oqs()
            with oqs.KeyEncapsulation(self._algorithm) as kem:
                public_key = kem.generate_keypair()
                secret_key = kem.export_secret_key()
            return PQCKeyEncapsulationPrivateKey(
                self._algorithm,
                public_key,
                secret_key)
        except SigningError:
            raise
        except Exception as exc:
            raise SigningError(
                "Unable to generate PQC KEM keypair: {}".format(exc))

    def new_random(self):
        return self.new_random_private_key()

    def get_public_key(self, private_key):
        if not isinstance(private_key, PQCKeyEncapsulationPrivateKey):
            raise ParseError(
                "PQCKeyEncapsulationContext requires a "
                "PQCKeyEncapsulationPrivateKey")
        return PQCKeyEncapsulationPublicKey(
            private_key.get_algorithm_name(),
            private_key.public_key_bytes)

    def from_hex(self, hex_str):
        return PQCKeyEncapsulationPrivateKey.from_hex(hex_str)

    def pub_from_hex(self, hex_str):
        return PQCKeyEncapsulationPublicKey.from_hex(hex_str, self._algorithm)

    def encapsulate(self, public_key):
        if not isinstance(public_key, PQCKeyEncapsulationPublicKey):
            raise SigningError(
                "PQCKeyEncapsulationContext requires a "
                "PQCKeyEncapsulationPublicKey")
        try:
            oqs = _load_oqs()
            with oqs.KeyEncapsulation(
                    public_key.get_algorithm_name()) as kem:
                ciphertext, shared_secret = kem.encap_secret(
                    public_key.public_key_bytes)
            return ciphertext.hex(), shared_secret
        except SigningError:
            raise
        except Exception as exc:
            raise SigningError(
                "Unable to encapsulate PQC shared secret: {}".format(exc))

    def decapsulate(self, ciphertext, private_key):
        if not isinstance(private_key, PQCKeyEncapsulationPrivateKey):
            raise SigningError(
                "PQCKeyEncapsulationContext requires a "
                "PQCKeyEncapsulationPrivateKey")
        try:
            ciphertext_bytes = (
                bytes.fromhex(ciphertext)
                if isinstance(ciphertext, str)
                else ciphertext)
            oqs = _load_oqs()
            with oqs.KeyEncapsulation(
                    private_key.get_algorithm_name(),
                    private_key.secret_key_bytes) as kem:
                return kem.decap_secret(ciphertext_bytes)
        except SigningError:
            raise
        except Exception as exc:
            raise SigningError(
                "Unable to decapsulate PQC shared secret: {}".format(exc))


def derive_pqc_channel_key(shared_secret, transcript=b"", salt=None, length=32):
    if isinstance(transcript, str):
        transcript = transcript.encode("utf-8")
    if salt is None:
        salt = b"DGT-PQC-CHANNEL-v1"

    prk = hmac.new(salt, shared_secret, hashlib.sha3_256).digest()
    okm = bytearray()
    previous = b""
    counter = 1
    while len(okm) < length:
        previous = hmac.new(
            prk,
            previous + transcript + bytes([counter]),
            hashlib.sha3_256).digest()
        okm.extend(previous)
        counter += 1
    return bytes(okm[:length])


class HybridPQCPrivateKey(PrivateKey):
    def __init__(self, classic_private_key, pqc_private_key):
        self._classic_private_key = classic_private_key
        self._pqc_private_key = pqc_private_key

    def get_algorithm_name(self):
        return HYBRID_PQC_ALGORITHM

    def as_hex(self):
        return binascii.hexlify(self.as_bytes()).decode()

    def as_bytes(self):
        return _pack_fields(
            _HYBRID_PRIVATE_MAGIC,
            self._classic_private_key.as_bytes(),
            self._pqc_private_key.as_bytes())

    @property
    def classic_private_key(self):
        return self._classic_private_key

    @property
    def pqc_private_key(self):
        return self._pqc_private_key

    @staticmethod
    def from_hex(hex_str):
        try:
            _, Secp256k1PrivateKey, _ = _load_secp256k1_signing()
            data = binascii.unhexlify(hex_str)
            classic_private, pqc_private = _unpack_fields(
                data, _HYBRID_PRIVATE_MAGIC, 2)
            return HybridPQCPrivateKey(
                Secp256k1PrivateKey.from_hex(classic_private.hex()),
                PQCPrivateKey.from_hex(pqc_private.hex()))
        except (TypeError, ValueError, ParseError) as exc:
            raise ParseError(
                "Unable to parse hybrid PQC private key: {}".format(exc))


class HybridPQCPublicKey(PublicKey):
    def __init__(self, classic_public_key, pqc_public_key):
        self._classic_public_key = classic_public_key
        self._pqc_public_key = pqc_public_key

    def get_algorithm_name(self):
        return HYBRID_PQC_ALGORITHM

    def as_hex(self):
        return binascii.hexlify(self.as_bytes()).decode()

    def as_bytes(self):
        return _pack_fields(
            _HYBRID_PUBLIC_MAGIC,
            self._classic_public_key.as_bytes(),
            self._pqc_public_key.as_bytes())

    @property
    def classic_public_key(self):
        return self._classic_public_key

    @property
    def pqc_public_key(self):
        return self._pqc_public_key

    @staticmethod
    def from_hex(hex_str):
        try:
            _, _, Secp256k1PublicKey = _load_secp256k1_signing()
            data = binascii.unhexlify(hex_str)
            classic_public, pqc_public = _unpack_fields(
                data, _HYBRID_PUBLIC_MAGIC, 2)
            return HybridPQCPublicKey(
                Secp256k1PublicKey.from_hex(classic_public.hex()),
                PQCPublicKey.from_hex(pqc_public.hex()))
        except (TypeError, ValueError, ParseError) as exc:
            raise ParseError(
                "Unable to parse hybrid PQC public key: {}".format(exc))


class HybridPQCContext(Context):
    def __init__(self, pqc_algorithm=DEFAULT_PQC_SIGNATURE_ALGORITHM):
        Secp256k1Context, _, _ = _load_secp256k1_signing()
        self._classic_context = Secp256k1Context()
        self._pqc_context = PQCContext(pqc_algorithm)

    def get_algorithm_name(self):
        return HYBRID_PQC_ALGORITHM

    def sign(self, message, private_key):
        if not isinstance(private_key, HybridPQCPrivateKey):
            raise SigningError("HybridPQCContext requires a HybridPQCPrivateKey")
        classic_signature = bytes.fromhex(self._classic_context.sign(
            message,
            private_key.classic_private_key))
        pqc_signature = bytes.fromhex(self._pqc_context.sign(
            message,
            private_key.pqc_private_key))
        return _pack_fields(
            _HYBRID_SIGNATURE_MAGIC,
            classic_signature,
            pqc_signature).hex()

    def verify(self, signature, message, public_key):
        if not isinstance(public_key, HybridPQCPublicKey):
            return False
        try:
            classic_signature, pqc_signature = _unpack_fields(
                bytes.fromhex(signature),
                _HYBRID_SIGNATURE_MAGIC,
                2)
            return (
                self._classic_context.verify(
                    classic_signature.hex(),
                    message,
                    public_key.classic_public_key) and
                self._pqc_context.verify(
                    pqc_signature.hex(),
                    message,
                    public_key.pqc_public_key))
        except Exception:
            return False

    def new_random_private_key(self):
        return HybridPQCPrivateKey(
            self._classic_context.new_random_private_key(),
            self._pqc_context.new_random_private_key())

    def new_random(self):
        return self.new_random_private_key()

    def get_public_key(self, private_key):
        if not isinstance(private_key, HybridPQCPrivateKey):
            raise ParseError("HybridPQCContext requires a HybridPQCPrivateKey")
        return HybridPQCPublicKey(
            self._classic_context.get_public_key(
                private_key.classic_private_key),
            self._pqc_context.get_public_key(private_key.pqc_private_key))

    def from_hex(self, hex_str):
        return HybridPQCPrivateKey.from_hex(hex_str)

    def from_wif(self, hex_str):
        raise ParseError("Unable to parse hybrid PQC private key from WIF")

    def pub_from_hex(self, hex_str):
        return HybridPQCPublicKey.from_hex(hex_str)

    def create_x509_certificate(self, subject_info, priv, after=None, before=None):
        raise SigningError(
            "X.509 certificate generation for hybrid PQC keys is not "
            "implemented. Use the DGT PQC key registry/xcert extension instead.")

    def load_x509_certificate(self, cert_pem):
        raise SigningError(
            "X.509 certificate loading is not supported by HybridPQCContext")
