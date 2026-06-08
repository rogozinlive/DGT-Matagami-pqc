# Copyright 2026 DGT NETWORK INC
#
# Licensed under the Apache License, Version 2.0 (the "License")
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http:#www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
# ------------------------------------------------------------------------------

import hashlib
import hmac
import sys
import types
import unittest


class _FakeSecpPublicKey:
    def __init__(self, public_key=None, ctx=None):
        self._public_key = public_key

    def deserialize(self, public_key):
        return public_key

    def serialize(self):
        return self._public_key

    def ecdsa_deserialize_compact(self, signature):
        return signature

    def ecdsa_verify(self, message, signature):
        secret_key = _FakeSecpPrivateKey._keys.get(self._public_key)
        if secret_key is None:
            return False
        expected = hmac.new(secret_key, message, hashlib.sha512).digest()
        return hmac.compare_digest(expected, signature)


class _FakeSecpPrivateKey:
    _counter = 0
    _keys = {}

    def __init__(self, private_key=None, ctx=None):
        if private_key is None:
            _FakeSecpPrivateKey._counter += 1
            seed = "secp256k1:{}".format(
                _FakeSecpPrivateKey._counter).encode()
            private_key = hashlib.sha256(seed).digest()
        self.private_key = private_key
        public_key = hashlib.sha256(private_key).digest()[:33]
        _FakeSecpPrivateKey._keys[public_key] = private_key
        self.pubkey = _FakeSecpPublicKey(public_key)

    def ecdsa_sign(self, message):
        return hmac.new(self.private_key, message, hashlib.sha512).digest()

    def ecdsa_serialize_compact(self, signature):
        return signature


class _FakeSecpBase:
    def __init__(self, ctx=None, flags=None):
        self.ctx = object()


class _FakeOqsSignature:
    _counter = 0
    _keys = {}

    def __init__(self, alg_name, secret_key=None):
        self._alg_name = alg_name
        self._secret_key = secret_key

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return None

    def generate_keypair(self):
        _FakeOqsSignature._counter += 1
        seed = "{}:{}".format(
            self._alg_name,
            _FakeOqsSignature._counter).encode()
        self._secret_key = hashlib.sha512(seed).digest()
        public_key = hashlib.sha256(self._secret_key).digest()
        _FakeOqsSignature._keys[public_key] = self._secret_key
        return public_key

    def export_secret_key(self):
        return self._secret_key

    def sign(self, message):
        return hmac.new(self._secret_key, message, hashlib.sha512).digest()

    def verify(self, message, signature, public_key):
        secret_key = _FakeOqsSignature._keys.get(public_key)
        if secret_key is None:
            return False
        expected = hmac.new(secret_key, message, hashlib.sha512).digest()
        return hmac.compare_digest(expected, signature)


class _FakeOqsKeyEncapsulation:
    _counter = 0
    _keys = {}
    _ciphertexts = {}

    def __init__(self, alg_name, secret_key=None):
        self._alg_name = alg_name
        self._secret_key = secret_key

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_value, traceback):
        return None

    def generate_keypair(self):
        _FakeOqsKeyEncapsulation._counter += 1
        seed = "kem:{}:{}".format(
            self._alg_name,
            _FakeOqsKeyEncapsulation._counter).encode()
        self._secret_key = hashlib.sha512(seed).digest()
        public_key = hashlib.sha256(self._secret_key + b"pub").digest()
        _FakeOqsKeyEncapsulation._keys[public_key] = self._secret_key
        return public_key

    def export_secret_key(self):
        return self._secret_key

    def encap_secret(self, public_key):
        secret_key = _FakeOqsKeyEncapsulation._keys[public_key]
        ciphertext = hmac.new(
            secret_key,
            b"ciphertext",
            hashlib.sha512).digest()
        shared_secret = hmac.new(
            secret_key,
            b"shared-secret",
            hashlib.sha512).digest()
        _FakeOqsKeyEncapsulation._ciphertexts[
            (secret_key, ciphertext)] = shared_secret
        return ciphertext, shared_secret

    def decap_secret(self, ciphertext):
        return _FakeOqsKeyEncapsulation._ciphertexts[
            (self._secret_key, ciphertext)]


sys.modules["secp256k1"] = types.SimpleNamespace(
    ALL_FLAGS=1,
    Base=_FakeSecpBase,
    PrivateKey=_FakeSecpPrivateKey,
    PublicKey=_FakeSecpPublicKey)
sys.modules["oqs"] = types.SimpleNamespace(
    Signature=_FakeOqsSignature,
    KeyEncapsulation=_FakeOqsKeyEncapsulation)

from dgt_signing import CryptoFactory
from dgt_signing import create_context
from dgt_signing.pqc import derive_pqc_channel_key
from dgt_signing.pqc import HYBRID_PQC_ALGORITHM
from dgt_signing.pqc import normalize_pqc_algorithm
from dgt_signing.pqc import PQCKeyEncapsulationContext


class PQCSigningTest(unittest.TestCase):
    def test_pqc_signing_round_trip(self):
        context = create_context("secp256k1", backend="pqc")
        self.assertEqual(context.get_algorithm_name(), "ML-DSA-65")

        private_key = context.new_random_private_key()
        public_key = context.get_public_key(private_key)

        signature = context.sign(b"pqc-message", private_key)
        self.assertTrue(context.verify(signature, b"pqc-message", public_key))
        self.assertFalse(context.verify(signature, b"wrong-message", public_key))

        reloaded_private = context.from_hex(private_key.as_hex())
        reloaded_public = context.pub_from_hex(public_key.as_hex())
        reloaded_signature = context.sign(b"reloaded", reloaded_private)
        self.assertTrue(
            context.verify(reloaded_signature, b"reloaded", reloaded_public))

    def test_pqc_factory_signer(self):
        context = create_context("ML-DSA-44", backend="pqc")
        signer = CryptoFactory(context).new_signer(
            context.new_random_private_key())
        signature = signer.sign(b"factory-message")
        self.assertTrue(signer.verify(
            signature,
            b"factory-message",
            signer.get_public_key()))

    def test_hybrid_pqc_requires_both_signatures(self):
        context = create_context("secp256k1", backend="hybrid-pqc")
        self.assertEqual(context.get_algorithm_name(), HYBRID_PQC_ALGORITHM)

        private_key = context.new_random_private_key()
        public_key = context.get_public_key(private_key)

        signature = context.sign(b"hybrid-message", private_key)
        self.assertTrue(context.verify(signature, b"hybrid-message", public_key))
        self.assertFalse(context.verify(signature, b"wrong-message", public_key))

        reloaded_private = context.from_hex(private_key.as_hex())
        reloaded_public = context.pub_from_hex(public_key.as_hex())
        reloaded_signature = context.sign(b"reloaded-hybrid", reloaded_private)
        self.assertTrue(context.verify(
            reloaded_signature,
            b"reloaded-hybrid",
            reloaded_public))

    def test_pqc_kem_round_trip_and_channel_key_derivation(self):
        context = PQCKeyEncapsulationContext("kyber768")
        self.assertEqual(context.get_algorithm_name(), "ML-KEM-768")

        private_key = context.new_random_private_key()
        public_key = context.get_public_key(private_key)

        ciphertext, client_secret = context.encapsulate(public_key)
        server_secret = context.decapsulate(ciphertext, private_key)
        self.assertEqual(client_secret, server_secret)

        client_channel_key = derive_pqc_channel_key(
            client_secret,
            transcript=b"dgt-session")
        server_channel_key = derive_pqc_channel_key(
            server_secret,
            transcript=b"dgt-session")
        self.assertEqual(client_channel_key, server_channel_key)
        self.assertEqual(len(client_channel_key), 32)
        self.assertNotEqual(
            client_channel_key,
            derive_pqc_channel_key(client_secret, transcript=b"other"))

        reloaded_private = context.from_hex(private_key.as_hex())
        reloaded_public = context.pub_from_hex(public_key.as_hex())
        reloaded_ciphertext, reloaded_client_secret = context.encapsulate(
            reloaded_public)
        self.assertEqual(
            reloaded_client_secret,
            context.decapsulate(reloaded_ciphertext, reloaded_private))

    def test_pqc_signature_algorithm_aliases(self):
        self.assertEqual(normalize_pqc_algorithm("mldsa65"), "ML-DSA-65")
        self.assertEqual(normalize_pqc_algorithm("slh-dsa"),
                         "SLH-DSA-SHA2-128s")
        self.assertEqual(normalize_pqc_algorithm("fn-dsa-512"), "Falcon-512")


if __name__ == "__main__":
    unittest.main()
