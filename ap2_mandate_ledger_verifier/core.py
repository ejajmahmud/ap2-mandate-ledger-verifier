"""Core AP2 Intent, Cart, and Payment Mandate signer and chain verifier."""
import hashlib
import hmac
import json
import time
from dataclasses import asdict, dataclass
from typing import Dict, List, Optional, Set


class AP2VerificationError(ValueError):
    """Raised when an AP2 mandate signature, chain link, policy, or replay check fails."""


def _canonical_sign(payload: Dict, key: bytes) -> str:
    body = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(key, body, hashlib.sha256).hexdigest()


def _canonical_verify(payload: Dict, signature: str, key: bytes) -> bool:
    expected = _canonical_sign(payload, key)
    return hmac.compare_digest(expected, signature)


@dataclass
class CartItem:
    sku: str
    quantity: int
    unit_price_cents: int


@dataclass
class IntentMandate:
    mandate_id: str
    currency: str
    max_amount_cents: int
    allowed_merchants: List[str]
    expires_at: float
    signature: str

    def signable_payload(self) -> Dict:
        return {
            "type": "IntentMandate",
            "mandate_id": self.mandate_id,
            "currency": self.currency,
            "max_amount_cents": self.max_amount_cents,
            "allowed_merchants": sorted(self.allowed_merchants),
            "expires_at": self.expires_at,
        }


@dataclass
class CartMandate:
    mandate_id: str
    intent_id: str
    merchant_id: str
    currency: str
    items: List[CartItem]
    total_amount_cents: int
    expires_at: float
    signature: str

    def signable_payload(self) -> Dict:
        return {
            "type": "CartMandate",
            "mandate_id": self.mandate_id,
            "intent_id": self.intent_id,
            "merchant_id": self.merchant_id,
            "currency": self.currency,
            "items": [asdict(i) for i in self.items],
            "total_amount_cents": self.total_amount_cents,
            "expires_at": self.expires_at,
        }


@dataclass
class PaymentMandate:
    mandate_id: str
    intent_id: str
    cart_id: str
    currency: str
    amount_cents: int
    payment_token: str
    expires_at: float
    signature: str

    def signable_payload(self) -> Dict:
        return {
            "type": "PaymentMandate",
            "mandate_id": self.mandate_id,
            "intent_id": self.intent_id,
            "cart_id": self.cart_id,
            "currency": self.currency,
            "amount_cents": self.amount_cents,
            "payment_token": self.payment_token,
            "expires_at": self.expires_at,
        }


@dataclass
class SettlementReceipt:
    intent_id: str
    cart_id: str
    payment_id: str
    merchant_id: str
    currency: str
    settled_amount_cents: int
    chain_digest: str
    settled_at: float


def create_signed_intent_mandate(
    mandate_id: str,
    currency: str,
    max_amount_cents: int,
    allowed_merchants: List[str],
    user_key: bytes,
    ttl_seconds: float = 600.0,
    now: Optional[float] = None,
) -> IntentMandate:
    current = time.time() if now is None else now
    m = IntentMandate(
        mandate_id=mandate_id,
        currency=currency.upper(),
        max_amount_cents=max_amount_cents,
        allowed_merchants=sorted(allowed_merchants),
        expires_at=current + ttl_seconds,
        signature="",
    )
    m.signature = _canonical_sign(m.signable_payload(), user_key)
    return m


def create_signed_cart_mandate(
    mandate_id: str,
    intent_id: str,
    merchant_id: str,
    currency: str,
    items: List[CartItem],
    merchant_key: bytes,
    ttl_seconds: float = 300.0,
    now: Optional[float] = None,
) -> CartMandate:
    current = time.time() if now is None else now
    total = sum(i.quantity * i.unit_price_cents for i in items)
    m = CartMandate(
        mandate_id=mandate_id,
        intent_id=intent_id,
        merchant_id=merchant_id,
        currency=currency.upper(),
        items=list(items),
        total_amount_cents=total,
        expires_at=current + ttl_seconds,
        signature="",
    )
    m.signature = _canonical_sign(m.signable_payload(), merchant_key)
    return m


def create_signed_payment_mandate(
    mandate_id: str,
    intent_id: str,
    cart_id: str,
    currency: str,
    amount_cents: int,
    payment_token: str,
    user_key: bytes,
    ttl_seconds: float = 120.0,
    now: Optional[float] = None,
) -> PaymentMandate:
    current = time.time() if now is None else now
    m = PaymentMandate(
        mandate_id=mandate_id,
        intent_id=intent_id,
        cart_id=cart_id,
        currency=currency.upper(),
        amount_cents=amount_cents,
        payment_token=payment_token,
        expires_at=current + ttl_seconds,
        signature="",
    )
    m.signature = _canonical_sign(m.signable_payload(), user_key)
    return m


class MandateLedgerVerifier:
    """Verifies AP2 mandate chain signatures, policy constraints, and settlement uniqueness."""

    def __init__(self, user_key: bytes, merchant_keys: Dict[str, bytes]):
        self._user_key = user_key
        self._merchant_keys = dict(merchant_keys)
        self._settled_payment_ids: Set[str] = set()
        self._settled_cart_ids: Set[str] = set()

    def verify_and_settle(
        self,
        intent: IntentMandate,
        cart: CartMandate,
        payment: PaymentMandate,
        now: Optional[float] = None,
    ) -> SettlementReceipt:
        current = time.time() if now is None else now

        if payment.mandate_id in self._settled_payment_ids or cart.mandate_id in self._settled_cart_ids:
            raise AP2VerificationError("Mandate replay detected: payment or cart already settled")

        if current > intent.expires_at or current > cart.expires_at or current > payment.expires_at:
            raise AP2VerificationError("One or more AP2 mandates have expired")

        if not _canonical_verify(intent.signable_payload(), intent.signature, self._user_key):
            raise AP2VerificationError("Invalid IntentMandate signature")

        merchant_key = self._merchant_keys.get(cart.merchant_id)
        if merchant_key is None:
            raise AP2VerificationError(f"Unknown merchant key for '{cart.merchant_id}'")
        if not _canonical_verify(cart.signable_payload(), cart.signature, merchant_key):
            raise AP2VerificationError("Invalid CartMandate signature")

        if not _canonical_verify(payment.signable_payload(), payment.signature, self._user_key):
            raise AP2VerificationError("Invalid PaymentMandate signature")

        if cart.intent_id != intent.mandate_id or payment.intent_id != intent.mandate_id:
            raise AP2VerificationError("Mandate chain intent_id mismatch")
        if payment.cart_id != cart.mandate_id:
            raise AP2VerificationError("PaymentMandate cart_id does not match CartMandate")

        if cart.merchant_id not in intent.allowed_merchants:
            raise AP2VerificationError(f"Merchant '{cart.merchant_id}' not in IntentMandate allowlist")

        if not (intent.currency == cart.currency == payment.currency):
            raise AP2VerificationError("Currency mismatch across AP2 mandate chain")

        computed_total = sum(i.quantity * i.unit_price_cents for i in cart.items)
        if not cart.items or any(i.quantity <= 0 or i.unit_price_cents < 0 for i in cart.items):
            raise AP2VerificationError("CartMandate contains invalid item quantities or prices")
        if computed_total != cart.total_amount_cents:
            raise AP2VerificationError("CartMandate total_amount_cents does not match itemized sum")
        if payment.amount_cents != cart.total_amount_cents:
            raise AP2VerificationError("PaymentMandate amount_cents does not match CartMandate total")
        if payment.amount_cents <= 0 or payment.amount_cents > intent.max_amount_cents:
            raise AP2VerificationError("Payment amount exceeds IntentMandate spend cap")

        chain_raw = f"{intent.signature}:{cart.signature}:{payment.signature}".encode("ascii")
        chain_digest = hashlib.sha256(chain_raw).hexdigest()

        self._settled_payment_ids.add(payment.mandate_id)
        self._settled_cart_ids.add(cart.mandate_id)
        return SettlementReceipt(
            intent_id=intent.mandate_id,
            cart_id=cart.mandate_id,
            payment_id=payment.mandate_id,
            merchant_id=cart.merchant_id,
            currency=payment.currency,
            settled_amount_cents=payment.amount_cents,
            chain_digest=chain_digest,
            settled_at=current,
        )
