from app.assessment.website.technology import identify_technology


def test_technology_identification():
    findings = identify_technology({"Server": "nginx"}, "<meta name='generator' content='WordPress'>", {})
    names = {f.check_name for f in findings}
    assert "server_banner" in names
    assert "technology_hints" in names
