"""CLI for AP2 Mandate Ledger Verifier."""
import argparse
import json
from dataclasses import asdict
from .core import (
    CartItem,
    MandateLedgerVerifier,
    create_signed_cart_mandate,
    create_signed_intent_mandate,
    create_signed_payment_mandate,
)


def main():
    parser = argparse.ArgumentParser(description="AP2 Mandate Ledger Verifier CLI")
    parser.add_argument("--cap", type=int, default=10000, help="Intent cap in cents")
    parser.add_argument("--price", type=int, default=4500, help="Item price in cents")
    args = parser.parse_args()

    u_key, m_key = b"demo-user-key", b"demo-merchant-key"
    intent = create_signed_intent_mandate("int-demo", "USD", args.cap, ["cloud-shop"], u_key)
    cart = create_signed_cart_mandate("cart-demo", "int-demo", "cloud-shop", "USD", [CartItem("gpu-hr", 1, args.price)], m_key)
    payment = create_signed_payment_mandate("pay-demo", "int-demo", "cart-demo", "USD", args.price, "tok_demo", u_key)
    verifier = MandateLedgerVerifier(u_key, {"cloud-shop": m_key})
    receipt = verifier.verify_and_settle(intent, cart, payment)
    print(json.dumps(asdict(receipt), indent=2))


if __name__ == "__main__":
    main()
