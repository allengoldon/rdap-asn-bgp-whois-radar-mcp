"""Unit tests for PPE billing ledger ($0.005 actor-start, $0.005 rdap-asn-query, $0.002 record)."""

from __future__ import annotations

import math
import unittest

from src.billing import (
    EVENT_ACTOR_START,
    EVENT_RDAP_ASN_QUERY,
    EVENT_RECORD_EMITTED,
    BillingLedger,
    get_pricing_plan_dict,
    normalize_budget_micro_usd,
)


class BillingLedgerTests(unittest.TestCase):
    def test_ppe_pricing_rates_and_exact_arithmetic(self) -> None:
        plan = get_pricing_plan_dict()
        rates = {ev["eventName"]: ev["priceUsd"] for ev in plan["events"]}
        self.assertEqual(
            rates,
            {
                "actor-start": 0.005,
                "rdap-asn-query": 0.005,
                "domain-asn-record-emitted": 0.002,
            },
        )

        ledger = BillingLedger()
        self.assertTrue(ledger.is_unlimited)
        self.assertTrue(ledger.charge(EVENT_ACTOR_START, 1))
        self.assertTrue(ledger.charge(EVENT_RDAP_ASN_QUERY, 4))
        self.assertTrue(ledger.charge(EVENT_RECORD_EMITTED, 3))
        self.assertAlmostEqual(ledger.total_usd, 0.031, places=6)
        self.assertEqual(ledger.total_micro_usd, 31_000)

    def test_infinite_and_nan_budget_do_not_overflow(self) -> None:
        self.assertIsNone(normalize_budget_micro_usd(float("inf")))
        self.assertIsNone(normalize_budget_micro_usd(float("nan")))
        ledger = BillingLedger(max_budget_usd=math.inf)
        self.assertTrue(ledger.is_unlimited)
        self.assertTrue(ledger.charge(EVENT_ACTOR_START, 1))

    def test_soft_budget_cap_stops_cleanly(self) -> None:
        ledger = BillingLedger(max_budget_usd=0.012)
        self.assertTrue(ledger.charge(EVENT_ACTOR_START, 1))       # $0.005
        self.assertTrue(ledger.charge(EVENT_RDAP_ASN_QUERY, 1))    # $0.010
        self.assertFalse(ledger.charge(EVENT_RDAP_ASN_QUERY, 1))   # would be $0.015 > $0.012
        self.assertTrue(ledger.budget_stopped)
        self.assertAlmostEqual(ledger.total_usd, 0.010, places=6)


if __name__ == "__main__":
    unittest.main()
