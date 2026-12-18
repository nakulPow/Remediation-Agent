import requests
from packaging.version import Version, InvalidVersion

def query_osv(pinned):
	findings = []
	try:
		payload = {}
		payload["queries"] = []
		for el in pinned:
			payload["queries"].append({"package":{"name":el[0],"ecosystem":"PyPI"},"version":el[1]}) 
		
		
		response = requests.post("https://api.osv.dev/v1/querybatch", json=payload, timeout=15)
		response.raise_for_status()
		results = response.json()["results"]

		for (name, version,ln), result in zip(pinned, results):
			ids = []
			for v in result.get("vulns",[]):
				ids.append(v["id"])
			if ids:
				findings.append((name, version, ln, ids))   # ids = the list for THIS package

		return findings
	except requests.RequestException as e:
		print(f"Connection Error: {e}")
		raise SystemExit(1)

def get_fixed_version(vuln_id, package_name, current_version):
	try:
		response = requests.get(f"https://api.osv.dev/v1/vulns/{vuln_id}", timeout=15)
		response.raise_for_status()
		data = response.json()
		fixes = []
		for affected_data in data.get("affected",[]):
			pkg = affected_data["package"]
			osv_name = pkg["name"].lower().replace("_", "-").replace(".", "-")
			if pkg["ecosystem"] != "PyPI" or osv_name != package_name:
				continue
			for ranges in affected_data.get("ranges",[]):
				if ranges.get("type") != "ECOSYSTEM":
					continue
				else:
					
					for evnt in ranges.get("events",[]):
						if "fixed" in evnt:
							fixes.append(evnt["fixed"])
							
		newer = []
		
		for f in fixes:
			try:
				if Version(f) > Version(current_version):
					newer.append(f)
			except InvalidVersion:
				continue
		return min(newer, key=Version) if newer else None

	except requests.RequestException as e:
		print(f"Connection Error: {e}")
		raise SystemExit(1)