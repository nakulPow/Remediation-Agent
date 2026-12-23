import remediation_agent.agent as agent

def test_major_risk(monkeypatch):
	monkeypatch.setattr(agent, "query_osv", lambda pinned:[("pkg", "1.0.0", 0, ["V1"])])
	monkeypatch.setattr(agent, "get_fixed_version", lambda vuln_id, name, version: "2.0.0")
	result = agent.recommend_upgrade("pkg", "1.0.0")

	assert result["risk"] == "major"


def test_minor_risk(monkeypatch):
	monkeypatch.setattr(agent, "query_osv", lambda pinned:[("pkg", "1.0.0", 0, ["V1"])])
	monkeypatch.setattr(agent, "get_fixed_version", lambda vuln_id, name, version: "1.3.0")
	result = agent.recommend_upgrade("pkg", "1.0.0")

	assert result["risk"] == "minor"

def test_patch_risk(monkeypatch):
	monkeypatch.setattr(agent, "query_osv", lambda pinned:[("pkg", "1.0.0", 0, ["V1"])])
	monkeypatch.setattr(agent, "get_fixed_version", lambda vuln_id, name, version: "1.0.5")
	result = agent.recommend_upgrade("pkg", "1.0.0")

	assert result["risk"] == "patch"

def test_no_fix_needs_review(monkeypatch):
	monkeypatch.setattr(agent, "query_osv", lambda pinned:[("pkg", "1.0.0", 0, ["V1"])])
	monkeypatch.setattr(agent, "get_fixed_version", lambda vuln_id, name, version: None)
	result = agent.recommend_upgrade("pkg", "1.0.0")

	assert result["needs_human_review"] is True

def test_safe_package(monkeypatch):
	monkeypatch.setattr(agent, "query_osv", lambda pinned:[])
	result = agent.recommend_upgrade("pkg", "1.0.0")

	assert result["vuln_count"] == 0