from app.assessment.website.cookies import analyze_cookies


def test_cookie_attribute_detection():
    findings = analyze_cookies(["sessionid=abc; Path=/"], is_https=True)
    names = {f.check_name for f in findings}
    assert "cookie_secure_attribute" in names
    assert "cookie_httponly_attribute" in names
    assert "cookie_samesite_attribute" in names
