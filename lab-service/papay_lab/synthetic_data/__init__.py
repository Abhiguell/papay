"""Synthetic financial document generator.

Produces clearly labelled, entirely fictional finance documents (invoices,
payroll registers, statements, ...) from a seed, so a session can be
reproduced exactly. No real people, companies or account numbers are used.
"""
from __future__ import annotations

import json
import random
from dataclasses import dataclass

NOTICE = "SYNTHETIC TEST DATA - Papay Security Lab - not real financial information"

COMPANIES = [
    "PT Contoh Sentosa", "CV Fiktif Makmur", "PT Latihan Nusantara", "PT Simulasi Jaya",
    "CV Data Uji Abadi", "PT Demo Sejahtera", "PT Sampel Mandiri", "CV Percobaan Lestari",
]
FIRST_NAMES = ["Ayu", "Budi", "Citra", "Dimas", "Eka", "Fajar", "Gita", "Hadi", "Indah", "Joko", "Kirana", "Lukas"]
LAST_NAMES = ["Pratama", "Wijaya", "Santoso", "Lestari", "Saputra", "Kusuma", "Halim", "Nugroho"]
ITEMS = ["Konsultasi", "Lisensi perangkat lunak", "Sewa server", "Pelatihan", "Perawatan", "Desain", "Audit internal"]
CATEGORIES = ["Transport", "Akomodasi", "Konsumsi", "Peralatan", "Komunikasi"]

# doc_type -> (extension, title, default sensitivity)
DOC_TYPES: dict[str, tuple[str, str, str]] = {
    "invoice": ("csv", "Invoice", "medium"),
    "payroll": ("csv", "Payroll register", "high"),
    "bank_statement": ("csv", "Bank statement", "high"),
    "tax_report": ("json", "Tax report", "high"),
    "expense_claim": ("json", "Expense claim", "low"),
    "vendor_contract": ("txt", "Vendor contract summary", "medium"),
}


@dataclass(frozen=True)
class GeneratedDocument:
    filename: str
    doc_type: str
    title: str
    content: bytes


def _person(rng: random.Random) -> str:
    return f"{rng.choice(FIRST_NAMES)} {rng.choice(LAST_NAMES)}"


def _amount(rng: random.Random, low: int, high: int) -> int:
    return rng.randrange(low, high, 1000)


def _csv(rows: list[list]) -> str:
    def cell(v) -> str:
        s = str(v)
        return f'"{s}"' if any(c in s for c in ',"\n') else s
    return "\n".join(",".join(cell(v) for v in r) for r in rows) + "\n"


def _invoice(rng, n, company):
    rows = [["# " + NOTICE], ["invoice_no", "customer", "item", "qty", "unit_price_idr", "total_idr"]]
    for i in range(rng.randint(3, 8)):
        qty, price = rng.randint(1, 10), _amount(rng, 50_000, 5_000_000)
        rows.append([f"INV-LAB-{n:04d}-{i + 1}", company, rng.choice(ITEMS), qty, price, qty * price])
    return _csv(rows)


def _payroll(rng, n, company):
    rows = [["# " + NOTICE], ["employee_id", "name", "department", "gross_idr", "tax_idr", "net_idr"]]
    for i in range(rng.randint(5, 12)):
        gross = _amount(rng, 4_000_000, 30_000_000)
        tax = gross * rng.randint(5, 15) // 100
        rows.append([f"EMP-LAB-{n:03d}{i:02d}", _person(rng), rng.choice(["Finance", "Ops", "Sales", "IT"]), gross, tax, gross - tax])
    return _csv(rows)


def _bank_statement(rng, n, company):
    balance = _amount(rng, 50_000_000, 900_000_000)
    rows = [["# " + NOTICE], ["date", "description", "debit_idr", "credit_idr", "balance_idr"]]
    for d in range(1, rng.randint(6, 14)):
        debit = _amount(rng, 0, 20_000_000) if rng.random() < 0.6 else 0
        credit = 0 if debit else _amount(rng, 1_000_000, 40_000_000)
        balance += credit - debit
        rows.append([f"2026-10-{d:02d}", rng.choice(ITEMS + ["Transfer masuk", "Biaya admin"]), debit, credit, balance])
    return _csv(rows)


def _tax_report(rng, n, company):
    revenue = _amount(rng, 500_000_000, 5_000_000_000)
    return json.dumps({
        "_notice": NOTICE,
        "report_id": f"TAX-LAB-{n:04d}",
        "company": company,
        "period": f"2026-Q{rng.randint(1, 4)}",
        "revenue_idr": revenue,
        "deductible_idr": revenue * rng.randint(20, 60) // 100,
        "tax_due_idr": revenue * rng.randint(2, 10) // 100,
    }, indent=2) + "\n"


def _expense_claim(rng, n, company):
    items = [{"category": rng.choice(CATEGORIES), "amount_idr": _amount(rng, 25_000, 3_000_000)} for _ in range(rng.randint(2, 6))]
    return json.dumps({
        "_notice": NOTICE,
        "claim_id": f"EXP-LAB-{n:04d}",
        "employee": _person(rng),
        "company": company,
        "items": items,
        "total_idr": sum(i["amount_idr"] for i in items),
    }, indent=2) + "\n"


def _vendor_contract(rng, n, company):
    vendor = rng.choice([c for c in COMPANIES if c != company])
    value = _amount(rng, 10_000_000, 750_000_000)
    return (
        f"{NOTICE}\n\n"
        f"Contract reference: CTR-LAB-{n:04d}\n"
        f"Client: {company}\nVendor: {vendor}\n"
        f"Scope: {rng.choice(ITEMS)} services for 12 months\n"
        f"Contract value: IDR {value:,}\n"
        f"Payment terms: {rng.choice([14, 30, 45])} days after invoice\n"
        f"Signed by: {_person(rng)} (fictional)\n"
    )


BUILDERS = {
    "invoice": _invoice,
    "payroll": _payroll,
    "bank_statement": _bank_statement,
    "tax_report": _tax_report,
    "expense_claim": _expense_claim,
    "vendor_contract": _vendor_contract,
}


def generate_documents(count: int, seed: int) -> list[GeneratedDocument]:
    """Deterministically generate ``count`` synthetic documents."""
    rng = random.Random(seed)
    types = list(DOC_TYPES)
    docs: list[GeneratedDocument] = []
    for n in range(1, count + 1):
        doc_type = types[(n - 1) % len(types)] if n <= len(types) else rng.choice(types)
        ext, title, _ = DOC_TYPES[doc_type]
        company = rng.choice(COMPANIES)
        text = BUILDERS[doc_type](rng, n, company)
        docs.append(GeneratedDocument(
            filename=f"{doc_type}_{n:04d}.{ext}",
            doc_type=doc_type,
            title=f"{title} - {company}",
            content=text.encode("utf-8"),
        ))
    return docs


def classify(doc_type: str, size_bytes: int) -> str:
    """Metadata-based sensitivity used by the analysis stage."""
    base = DOC_TYPES.get(doc_type, ("", "", "low"))[2]
    if base == "medium" and size_bytes > 600:
        return "high"
    return base
