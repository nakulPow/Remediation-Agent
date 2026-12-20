from remediation_agent.parser import parse_requirements
from remediation_agent.osv import query_osv, get_fixed_version
from packaging.version import Version
import argparse
import requests

if __name__ == "__main__":
	parser = argparse.ArgumentParser(description="Read a file ignoring blanks and comments.")
	parser.add_argument("filepath", help="Path to the input file")
	args = parser.parse_args()

	
	skipped, pinned = parse_requirements(args.filepath)

	if skipped:
		print("Not checked (not pinned): ", skipped)
	
	try:	
		findings = query_osv(pinned)

	
		for (package_name, current_version, ln, vulns) in findings:
			fixes = []
			for v in vulns:
				fix = get_fixed_version(v, package_name, current_version)
				fixes.append(fix)
			
			if None in fixes:
				print("{0} {1} -> needs human review (no fix for some vulns)".format(package_name, current_version))	
			else:
				suggested_upgrade = max(fixes, key=Version)
				print("{0} {1} -> {2} ({3} Vulns)".format(package_name, current_version, suggested_upgrade, len(fixes)))

	except requests.RequestException as e:
		print(f"Connection Error: {e}")
		raise SystemExit(1)