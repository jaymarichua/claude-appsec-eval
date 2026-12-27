from claude_appsec_eval.mapping.controls import map_cwe


def test_sql_injection_maps_to_owasp_injection_and_cps234() -> None:
    mapping = map_cwe("CWE-89")
    assert mapping.owasp_id == "A03:2021"
    assert mapping.owasp_name == "Injection"
    ids = {item["id"] for item in mapping.cps234}
    assert "CPS 234 para 21" in ids
    assert "CPS 234 para 27" in ids
    assert mapping.essential_eight == ()


def test_iam_wildcard_maps_to_restrict_administrative_privileges() -> None:
    mapping = map_cwe("269")
    assert mapping.cwe == "CWE-269"
    assert mapping.owasp_id == "A01:2021"
    titles = {item["title"] for item in mapping.essential_eight}
    assert "Restrict administrative privileges" in titles


def test_ssrf_maps_to_owasp_a10() -> None:
    mapping = map_cwe("CWE-918")
    assert mapping.owasp_id == "A10:2021"
