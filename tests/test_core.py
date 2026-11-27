"""Tests for AP2 Mandate Ledger Verifier."""
import unittest
from ap2_mandate_ledger_verifier.core import (
    AP2VerificationError,
    CartItem,
    MandateLedgerVerifier,
    create_signed_cart_mandate,
    create_signed_intent_mandate,
    create_signed_payment_mandate,
)


class TestAP2MandateVerifier(unittest.TestCase):
    def setUp(self):
        self.user_key = b"user-hmac-key"
        self.merchant_key = b"merchant-hmac-key"
        self.verifier = MandateLedgerVerifier(self.user_key, {"acme": self.merchant_key})

    def test_valid_chain_and_replay_rejection(self):
        intent = create_signed_intent_mandate("i1", "usd", 10000, ["acme"], self.user_key, now=100.0)
        cart = create_signed_cart_mandate("c1", "i1", "acme", "usd", [CartItem("item-a", 2, 2500)], self.merchant_key, now=100.0)
        pay = create_signed_payment_mandate("p1", "i1", "c1", "usd", 5000, "tok-1", self.user_key, now=100.0)
        receipt = self.verifier.verify_and_settle(intent, cart, pay, now=105.0)
        self.assertEqual(receipt.settled_amount_cents, 5000)
        with self.assertRaises(AP2VerificationError):
            self.verifier.verify_and_settle(intent, cart, pay, now=106.0)

    def test_spend_cap_and_merchant_allowlist_violation(self):
        intent = create_signed_intent_mandate("i2", "USD", 3000, ["acme"], self.user_key, now=100.0)
        cart_over = create_signed_cart_mandate("c2", "i2", "acme", "USD", [CartItem("x", 1, 5000)], self.merchant_key, now=100.0)
        pay_over = create_signed_payment_mandate("p2", "i2", "c2", "USD", 5000, "tok", self.user_key, now=100.0)
        with self.assertRaises(AP2VerificationError):
            self.verifier.verify_and_settle(intent, cart_over, pay_over, now=101.0)

        verifier2 = MandateLedgerVerifier(self.user_key, {"acme": self.merchant_key, "rogue": b"rogue-key"})
        cart_rogue = create_signed_cart_mandate("c3", "i2", "rogue", "USD", [CartItem("x", 1, 1000)], b"rogue-key", now=100.0)
        pay_rogue = create_signed_payment_mandate("p3", "i2", "c3", "USD", 1000, "tok", self.user_key, now=100.0)
        with self.assertRaises(AP2VerificationError):
            verifier2.verify_and_settle(intent, cart_rogue, pay_rogue, now=101.0)

    def test_tampered_cart_signature_rejected(self):
        intent = create_signed_intent_mandate("i4", "USD", 10000, ["acme"], self.user_key, now=100.0)
        cart = create_signed_cart_mandate("c4", "i4", "acme", "USD", [CartItem("x", 1, 2000)], self.merchant_key, now=100.0)
        cart.total_amount_cents = 1000
        pay = create_signed_payment_mandate("p4", "i4", "c4", "USD", 1000, "tok", self.user_key, now=100.0)
        with self.assertRaises(AP2VerificationError):
            self.verifier.verify_and_settle(intent, cart, pay, now=101.0)

    def test_expired_mandate_rejected(self):
        intent = create_signed_intent_mandate("i5", "USD", 5000, ["acme"], self.user_key, ttl_seconds=10.0, now=100.0)
        cart = create_signed_cart_mandate("c5", "i5", "acme", "USD", [CartItem("x", 1, 1000)], self.merchant_key, now=100.0)
        pay = create_signed_payment_mandate("p5", "i5", "c5", "USD", 1000, "tok", self.user_key, now=100.0)
        with self.assertRaises(AP2VerificationError):
            self.verifier.verify_and_settle(intent, cart, pay, now=120.0)
