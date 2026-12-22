from remediation_agent.parser import parse_requirements
from remediation_agent.osv import query_osv, get_fixed_version
from packaging.version import Version
from dotenv import load_dotenv
from openai import OpenAI
import json
import argparse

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
		if Version(version).major != Version(suggested_upgrade).major:
			risk = "major"
		elif Version(version).minor != Version(suggested_upgrade).minor:
			risk = "minor"
		else:
			risk = "patch"
		
		
		return {"name":name, "current":version, "upgrade_to":suggested_upgrade, "vuln_count":len(fixes), "risk":risk}

def ask(messages):

	return client.chat.completions.create(model=MODEL, messages=messages, tools=TOOLS,reasoning_effort="none")

def main(message):
	
	messages = [
	    {"role": "system", "content": "You are a dependency remediation agent. Check packages for vulnerabilities, then recommend the smallest safe upgrade for each vulnerable one. Use the risk field from recommend_upgrade. Any 'major' risk or needs_human_review must be flagged for human review."},
	    {"role": "user", "content": message},
	]

	for rnd in range(10):
		resp = ask(messages)
		msg = resp.choices[0].message
		messages.append(msg)

		if not msg.tool_calls:
			print("Final:", msg.content)
			break

		for call in msg.tool_calls:
			name = call.function.name
			args = json.loads(call.function.arguments)
			print(f"Round {rnd}: {name}({args})")
			try:
				result = FUNCS[name](**args)
			except Exception as e:
				result = {"error": str(e)}
			messages.append({"role": "tool", "tool_call_id": call.id,
				"content": json.dumps(result)})

	else:
		print("Stopped after 10 rounds")

TOOLS = [{
	"type":"function",
	"function":
	{
		"name":"check_vulnerabilities", 
		"description":"A function that returns vulnerability counts for the packages.",
		"parameters":{
			"type": "object",
			"properties": {
			    "packages": {
			        "type": "array",
			        "items": {
			            "type": "object",
			            "properties": {
			                "name":    {"type": "string"},
			                "version": {"type": "string"},
			            },
			            "required": ["name", "version"],
			        },
			    },
			},
			"required": ["packages"],
		}
	}		
},
{
	"type":"function",
	"function":{
		"name":"recommend_upgrade",
		"description":"Function takes in the name and current version and return the version that needs to be upgraded to along with vulnerability count if it has any fixes available, else it would add needs_human_review key for user to check.Also returns risk: 'major', 'minor' or 'patch', based on the size of the version change.",
		"parameters":{
			"type":"object",
			"properties":{
				"name":{"type":"string"},
				"version": {"type":"string"},
			},
			"required":["name","version"],
		}
	}
}]

load_dotenv()
client = OpenAI()
MODEL = "gpt-5.6-terra"

FUNCS = {"check_vulnerabilities": check_vulnerabilities, "recommend_upgrade": recommend_upgrade}



if __name__ == "__main__":
	parser = argparse.ArgumentParser(description="Read a file ignoring blanks and comments.")
	parser.add_argument("filepath", help="Path to the input file")
	args = parser.parse_args()

	
	skipped, pinned = parse_requirements(args.filepath)
	
	custom_pinned = ["{0}=={1}".format(pin[0],pin[1]) for pin in pinned]
	custom_pinned = ", ".join(custom_pinned)
	message = "Not checked (not pinned): {0}.Check these pinned packages and tell me what to upgrade: {1}".format(skipped, custom_pinned)

	main(message)
	# print(check_vulnerabilities([
	# {"name": "django", "version": "3.2.0"},
	# {"name": "requests", "version": "2.25.0"},
	# {"name": "requests", "version": "2.33.0"},
	# ]))
	# print(recommend_upgrade("django", "3.2.0"))
	# print(recommend_upgrade("requests", "2.33.0"))
	# print(recommend_upgrade("Django", "3.2.0"))
	