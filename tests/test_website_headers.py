from app.assessment.website.headers import analyze_headers


def test_headers_missing_security_headers():
    findings = analyze_headers({}, is_https=True)
    names = {f.check_name for f in findings}
    assert "security_header_csp" in names
    assert "security_header_hsts" in names
    assert "security_header_x_frame_options" in names
    assert "security_header_x_content_type_options" in names
