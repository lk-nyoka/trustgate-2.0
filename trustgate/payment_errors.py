"""How a payment attempt can end badly, kept apart because the budget treats them differently.

PaymentDeclined: the provider definitively refused BEFORE any money could move (bad credentials, a validation
refusal on create). Only this releases the budget.
PaymentOutcomeUnknown: the money may or may not have moved (timeout, 5xx after retries, an order that is not
COMPLETED, a read-back that failed or disagrees). The amount STAYS RESERVED until a human reconciles it.
Anything else raised by a payment adapter is treated as unknown: fail closed.
"""


class PaymentError(Exception):
    """Base class for adapter failures."""


class PaymentDeclined(PaymentError):
    """Definitive refusal before any money moved."""


class PaymentOutcomeUnknown(PaymentError):
    """The result cannot be established; funds stay reserved."""
