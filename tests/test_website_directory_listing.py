from app.assessment.website.directory_listing import analyze_directory_listing


def test_directory_listing_detection():
    findings = analyze_directory_listing("/", "<title>Index of /</title>", 200)
    assert len(findings) == 1
    assert findings[0].check_name == "directory_listing"
