import time

from kavach.catalog import Catalog
from kavach.identity import verify


def test_valid_spoofed_missing_forged(catalog_dir):
    cat = Catalog(catalog_dir)
    assert verify(cat, "Bearer rotated-finance-7f3a9c", "finance").agent == "finance"
    assert verify(cat, "Bearer rotated-finance-7f3a9c", "hr").agent is None  # token of another agent
    assert verify(cat, "", "finance").agent is None
    assert verify(cat, "Bearer forged-abc", "finance").agent is None
    assert verify(cat, "Bearer rotated-finance-7f3a9c", None).agent is None  # claim required


def test_development_tokens_are_not_hard_coded(catalog_dir):
    cat = Catalog(catalog_dir)
    assert verify(cat, "Bearer dev-token-finance", "finance").agent is None


def test_rotation_and_onboarding_apply_without_restart(catalog_dir):
    cat = Catalog(catalog_dir)
    assert verify(cat, "Bearer rotated-hr-7f3a9c", "hr").verified
    path = catalog_dir / "agents.yaml"
    text = path.read_text().replace("rotated-hr-7f3a9c", "rotated-hr-NEW")
    text += '\nlegal:\n  name: "Legal Agent"\n  dev_token: "legal-token-123"\n  duties: "Reviews contracts."\n'
    time.sleep(0.01)
    path.write_text(text)
    time.sleep(0.12)  # catalogue changes apply within 100 ms
    assert not verify(cat, "Bearer rotated-hr-7f3a9c", "hr").verified
    assert verify(cat, "Bearer rotated-hr-NEW", "hr").verified
    assert verify(cat, "Bearer legal-token-123", "legal").agent == "legal"


def test_shared_token_is_refused(catalog_dir):
    path = catalog_dir / "agents.yaml"
    path.write_text(path.read_text().replace("rotated-hr-7f3a9c", "rotated-finance-7f3a9c"))
    cat = Catalog(catalog_dir)
    assert verify(cat, "Bearer rotated-finance-7f3a9c", "finance").agent is None
