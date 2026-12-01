from decimal import Decimal, ROUND_HALF_UP

VAT = Decimal("0.081")


def _cents(amount: Decimal) -> Decimal:
    return amount.quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


def total(lines):
    """Invoice total in CHF, VAT included."""
    return sum(_cents(Decimal(str(line)) * (1 + VAT)) for line in lines)
