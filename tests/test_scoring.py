from bounty_radar.scope.scoring import score_hit


def test_base_only():
    s, reasons = score_hit("www.example.com", "example.com", offers_bounty=False, bounty_eligible=False, wildcard=False)
    assert s == 20 and reasons == ["base +20"]


def test_keywords_capped_at_45():
    s, _ = score_hit("jenkins-staging.dev.admin.qa.example.com", "example.com",
                     offers_bounty=False, bounty_eligible=False, wildcard=False)
    # 20 + 45 (capped) + 5 (deep host: 4 labels)
    assert s == 70


def test_keyword_with_digits():
    s, reasons = score_hit("staging2.example.com", "example.com", offers_bounty=False, bounty_eligible=False,
                           wildcard=False)
    assert s == 35 and any("staging" in r for r in reasons)


def test_all_bonuses_clamped():
    s, _ = score_hit("api.dev.staging.admin.a.example.com", "example.com", offers_bounty=True, bounty_eligible=True,
                     wildcard=True)
    assert s == 100


def test_random_label_penalty():
    s, reasons = score_hit("a8f3k2l9q0w8e7r6t5y4u3.example.com", "example.com", offers_bounty=False,
                           bounty_eligible=False, wildcard=False)
    assert s == 0 and any("random" in r for r in reasons)


def test_regdomain_label_not_a_keyword():
    s, _ = score_hit("www.api.com", "api.com", offers_bounty=False, bounty_eligible=False, wildcard=False)
    assert s == 20
