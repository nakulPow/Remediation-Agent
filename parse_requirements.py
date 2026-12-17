import argparse
import re
import requests
from packaging.version import Version, InvalidVersion

def parse_requirements(path):
	skipped = []
	pinned = []
	try:
		with open(path, "r", encoding="utf-8") as file:
			for ln_number, line in enumerate(file, start=1):
				clean_line = line.strip()

				if "#" in clean_line:
					clean_line = clean_line.partition("#")[0].strip()
					
				if ";" in clean_line:
					clean_line = clean_line.partition(";")[0].strip()	

				

				if not clean_line:
					continue
				elif "==" in clean_line:
					version = clean_line.partition("==")
					name = re.sub(r"\[.*","", version[0]).strip().lower().replace("_","-").replace(".","-")
					pinned.append((name, version[2].strip(), ln_number))
				else:
					skipped.append(clean_line)

		return skipped, pinned
	except FileNotFoundError:
		print(f"File not found: {path}")
		raise SystemExit(1)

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

if __name__ == "__main__":
	parser = argparse.ArgumentParser(description="Read a file ignoring blanks and comments.")
	parser.add_argument("filepath", help="Path to the input file")
	args = parser.parse_args()

	skipped, pinned = parse_requirements(args.filepath)

	if skipped:
		print("Not checked (not pinned): ", skipped)
	
	findings = query_osv(pinned)
	
	for (package_name, current_version, ln, vulns) in findings:
		fixes = []
		for v in vulns:
			fix = get_fixed_version(v, package_name, current_version)
			fixes.append(fix)
		fixes.append(None)
		if None in fixes:
			print("{0} {1} -> needs human review (no fix for some vulns)".format(package_name, current_version))	
		else:
			suggested_upgrade = max(fixes, key=Version)
			print("{0} {1} -> {2} ({3} Vulns)".format(package_name, current_version, suggested_upgrade, len(fixes)))
