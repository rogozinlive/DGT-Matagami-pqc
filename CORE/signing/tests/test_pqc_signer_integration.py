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
#
# Integration tests for the PQC signing backend. Unlike ``test_pqc_signer.py``
# (which mocks ``oqs`` and ``secp256k1``), this module exercises the *real*
# liboqs-python bindings and the real secp256k1 library when they are
# installed, and skips otherwise. It also asserts that produced key,
# signature, and ciphertext lengths match the FIPS 203 / FIPS 204 reference
# parameter sets, so any mismatch with the linked liboqs build is caught.
#
# To run only this file:
#     python -m unittest tests.test_pqc_signer_integration -v
#
# Note on test isolation: ``test_pqc_signer.py`` registers fake ``oqs`` and
# ``secp256k1`` namespaces in ``sys.modules`` at import time. To keep the two
# files independent of discovery order, ``setUpModule``/``tearDownModule``
# below save the pre-existing entries (possibly the fakes), install the real
# libraries while these tests run, and restore the previous state afterwards.

import importlib
import sys
import unittest


def _probe_real(name):
    """Return True iff ``name`` can be imported as a real module, without
    leaving sys.modules state mutated."""
    pre = sys.modules.get(name)
    if pre is not None and getattr(pre, "__file__", None):
        return True
    if pre is not None:
        sys.modules.pop(name, None)
    try:
        importlib.import_module(name)
        return True
    except Exception:                                   # pragma: no cover
        return False
    finally:
        if pre is not None:
            sys.modules[name] = pre
        else:
            sys.modules.pop(name, None)


OQS_AVAILABLE = _probe_real("oqs")
SECP256K1_AVAILABLE = _probe_real("secp256k1")


_SAVED_MODULES = {}


def setUpModule():
    """Swap any sibling-test mocks of ``oqs``/``secp256k1`` out for the
    real implementations while this module's tests run."""
    for name in ("oqs", "secp256k1"):
        _SAVED_MODULES[name] = sys.modules.get(name)
        sys.modules.pop(name, None)
        try:
            importlib.import_module(name)
        except Exception:
            if _SAVED_MODULES[name] is not None:
                sys.modules[name] = _SAVED_MODULES[name]


def tearDownModule():
    """Restore whatever was in sys.modules before us (mock or absent),
    so the sibling unit-test module remains independent of run order."""
    for name in ("oqs", "secp256k1"):
        saved = _SAVED_MODULES.get(name)
        if saved is not None:
            sys.modules[name] = saved
        else:
            sys.modules.pop(name, None)


# Importing dgt_signing.pqc is safe at module load: it only imports
# ``importlib`` and calls ``importlib.import_module("oqs")`` lazily from
# inside ``_load_oqs``, which runs after setUpModule().
from dgt_signing.pqc import (                          # noqa: E402
    DEFAULT_PQC_KEM_ALGORITHM,
    DEFAULT_PQC_SIGNATURE_ALGORITHM,
    HybridPQCContext,
    PQCContext,
    PQCKeyEncapsulationContext,
    _PQC_SIGNATURE_MAGIC,
    _unpack_fields,
    derive_pqc_channel_key,
)


# FIPS 204 (ML-DSA): public/secret/signature byte lengths are fixed by the
# standard; ML-DSA signatures are fixed-size in the final FIPS 204 (Aug 2024).
ML_DSA_PARAMS = {
    "ML-DSA-44": {"pk": 1312, "sk": 2560, "sig": 2420},
    "ML-DSA-65": {"pk": 1952, "sk": 4032, "sig": 3309},
    "ML-DSA-87": {"pk": 2592, "sk": 4896, "sig": 4627},
}

# FIPS 203 (ML-KEM): ciphertext is fixed, shared secret is always 32 bytes.
ML_KEM_PARAMS = {
    "ML-KEM-512":  {"pk":  800, "sk": 1632, "ct":  768, "ss": 32},
    "ML-KEM-768":  {"pk": 1184, "sk": 2400, "ct": 1088, "ss": 32},
    "ML-KEM-1024": {"pk": 1568, "sk": 3168, "ct": 1568, "ss": 32},
}


def _sig_enabled(alg):
    if not OQS_AVAILABLE:
        return False
    oqs = sys.modules["oqs"]
    try:
        return alg in oqs.get_enabled_sig_mechanisms()
    except AttributeError:
        try:
            with oqs.Signature(alg):
                return True
        except Exception:
            return False


def _kem_enabled(alg):
    if not OQS_AVAILABLE:
        return False
    oqs = sys.modules["oqs"]
    try:
        return alg in oqs.get_enabled_kem_mechanisms()
    except AttributeError:
        try:
            with oqs.KeyEncapsulation(alg):
                return True
        except Exception:
            return False


@unittest.skipUnless(OQS_AVAILABLE, "liboqs-python (oqs) not installed")
class PQCSignatureIntegrationTest(unittest.TestCase):
    def _check_round_trip(self, alg):
        if not _sig_enabled(alg):
            self.skipTest("liboqs build does not enable {}".format(alg))
        params = ML_DSA_PARAMS[alg]

        context = PQCContext(alg)
        priv = context.new_random_private_key()
        pub = context.get_public_key(priv)

        self.assertEqual(len(priv.public_key_bytes), params["pk"])
        self.assertEqual(len(priv.secret_key_bytes), params["sk"])
        self.assertEqual(len(pub.public_key_bytes), params["pk"])

        message = b"DGT integration test message for " + alg.encode()
        sig_hex = context.sign(message, priv)
        self.assertTrue(context.verify(sig_hex, message, pub))
        self.assertFalse(context.verify(sig_hex, message + b"!", pub))

        algorithm_field, raw_sig = _unpack_fields(
            bytes.fromhex(sig_hex), _PQC_SIGNATURE_MAGIC, 2)
        self.assertEqual(algorithm_field.decode("utf-8"), alg)
        # ML-DSA in FIPS 204 produces fixed-size signatures.
        self.assertEqual(len(raw_sig), params["sig"])

        reloaded_priv = context.from_hex(priv.as_hex())
        reloaded_pub = context.pub_from_hex(pub.as_hex())
        self.assertTrue(context.verify(
            context.sign(message, reloaded_priv),
            message,
            reloaded_pub))

    def test_ml_dsa_44_round_trip(self):
        self._check_round_trip("ML-DSA-44")

    def test_ml_dsa_65_round_trip(self):
        self._check_round_trip("ML-DSA-65")

    def test_ml_dsa_87_round_trip(self):
        self._check_round_trip("ML-DSA-87")

    def test_default_signature_algorithm_is_ml_dsa_65(self):
        self.assertEqual(DEFAULT_PQC_SIGNATURE_ALGORITHM, "ML-DSA-65")

    def test_cross_algorithm_verification_fails(self):
        if not (_sig_enabled("ML-DSA-44") and _sig_enabled("ML-DSA-65")):
            self.skipTest("Need both ML-DSA-44 and ML-DSA-65 enabled")
        ctx44 = PQCContext("ML-DSA-44")
        ctx65 = PQCContext("ML-DSA-65")
        priv44 = ctx44.new_random_private_key()
        pub65 = ctx65.get_public_key(ctx65.new_random_private_key())
        sig = ctx44.sign(b"msg", priv44)
        self.assertFalse(ctx65.verify(sig, b"msg", pub65))


@unittest.skipUnless(OQS_AVAILABLE, "liboqs-python (oqs) not installed")
class PQCKEMIntegrationTest(unittest.TestCase):
    def _check_round_trip(self, alg):
        if not _kem_enabled(alg):
            self.skipTest("liboqs build does not enable {}".format(alg))
        params = ML_KEM_PARAMS[alg]

        context = PQCKeyEncapsulationContext(alg)
        priv = context.new_random_private_key()
        pub = context.get_public_key(priv)

        self.assertEqual(len(priv.public_key_bytes), params["pk"])
        self.assertEqual(len(priv.secret_key_bytes), params["sk"])
        self.assertEqual(len(pub.public_key_bytes), params["pk"])

        ct_hex, client_secret = context.encapsulate(pub)
        ciphertext_bytes = bytes.fromhex(ct_hex)
        self.assertEqual(len(ciphertext_bytes), params["ct"])
        self.assertEqual(len(client_secret), params["ss"])

        server_secret = context.decapsulate(ct_hex, priv)
        self.assertEqual(client_secret, server_secret)

        key_a = derive_pqc_channel_key(client_secret, transcript=b"dgt")
        key_b = derive_pqc_channel_key(server_secret, transcript=b"dgt")
        self.assertEqual(key_a, key_b)
        self.assertEqual(len(key_a), 32)
        self.assertNotEqual(
            key_a,
            derive_pqc_channel_key(client_secret, transcript=b"other"))

    def test_ml_kem_512(self):
        self._check_round_trip("ML-KEM-512")

    def test_ml_kem_768(self):
        self._check_round_trip("ML-KEM-768")

    def test_ml_kem_1024(self):
        self._check_round_trip("ML-KEM-1024")

    def test_default_kem_algorithm_is_ml_kem_768(self):
        self.assertEqual(DEFAULT_PQC_KEM_ALGORITHM, "ML-KEM-768")


@unittest.skipUnless(
    OQS_AVAILABLE and SECP256K1_AVAILABLE,
    "liboqs-python and/or secp256k1 not installed")
class HybridPQCIntegrationTest(unittest.TestCase):
    def setUp(self):
        if not _sig_enabled(DEFAULT_PQC_SIGNATURE_ALGORITHM):
            self.skipTest(
                "liboqs build does not enable {}".format(
                    DEFAULT_PQC_SIGNATURE_ALGORITHM))

    def test_hybrid_round_trip_with_real_libraries(self):
        context = HybridPQCContext(DEFAULT_PQC_SIGNATURE_ALGORITHM)
        priv = context.new_random_private_key()
        pub = context.get_public_key(priv)

        sig = context.sign(b"hybrid-real", priv)
        self.assertTrue(context.verify(sig, b"hybrid-real", pub))
        self.assertFalse(context.verify(sig, b"tampered", pub))

    def test_hybrid_signature_carries_both_components(self):
        if not _sig_enabled("ML-DSA-44"):
            self.skipTest("liboqs build does not enable ML-DSA-44")
        context = HybridPQCContext("ML-DSA-44")
        priv = context.new_random_private_key()
        pub = context.get_public_key(priv)
        sig_bytes = bytes.fromhex(context.sign(b"x", priv))
        # Concatenation hybrid must be larger than the PQC component alone
        # (classical secp256k1 sig adds ~70 bytes; we use a loose lower bound).
        self.assertGreater(
            len(sig_bytes),
            ML_DSA_PARAMS["ML-DSA-44"]["sig"])

        # Corrupting the PQC half must break verification even if the
        # classical half is still valid.
        tampered = bytearray(sig_bytes)
        tampered[-1] ^= 0x01
        self.assertFalse(
            context.verify(tampered.hex(), b"x", pub))


if __name__ == "__main__":
    unittest.main()