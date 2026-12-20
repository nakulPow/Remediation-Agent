from remediation_agent.osv import query_osv, get_fixed_version
from packaging.version import Version

def check_vulnerabilities(packages):
	upgrade_result = []
	pinned = [(package["name"], package["version"], 0) for package in packages]
	results = query_osv(pinned)
	
	for result in results:
		upgrade_result.append({"name":result[0], "version":result[1], "vuln_count":len(result[3])})

	return upgrade_result

def recommend_upgrade(name, version):
	pinned = [(name, version, 0)]
	result = query_osv(pinned)
	

	if not result:
		return {"name":name, "current":version, "upgrade_to":None, "vuln_count":0}

	vuln_ids = result[0][3]
	fixes = []
	
	for vuln_id in vuln_ids:
		fix = get_fixed_version(vuln_id, name, version)
		fixes.append(fix)

	if None in fixes:
		return {"name":name, "current":version, "needs_human_review":True}	
	else:
		suggested_upgrade = max(fixes, key=Version)
		return {"name":name, "current":version, "upgrade_to":suggested_upgrade, "vuln_count":len(fixes)}


# TOOLS = [{
# 	"type":"function",
# 	"function":
# 	{
# 		"name":"check_vulnerabilities", 
# 		"description":"A function to list vulnerability ids for a specific python package",
# 		"parameter":{
# 			"type": "object",
# 			"properties":[{"name": "string", "version": "string"},],
# 			"required":["name","version"]

# 		}
# 	}		
# }]

if __name__ == "__main__":
	print(check_vulnerabilities([
	{"name": "django", "version": "3.2.0"},
	{"name": "requests", "version": "2.25.0"},
	{"name": "requests", "version": "2.33.0"},
	]))
	print(recommend_upgrade("django", "3.2.0"))
	print(recommend_upgrade("requests", "2.33.0"))
	print(recommend_upgrade("Django", "3.2.0"))