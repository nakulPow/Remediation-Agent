import re
from packaging.requirements import InvalidRequirement, Requirement
from packaging.utils import canonicalize_name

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
				try:
					req = Requirement(clean_line)
					specs = list(req.specifier)
					
					if len(specs) == 1 and "==" == specs[0].operator and not specs[0].version.endswith('.*'):
							name = canonicalize_name(req.name)
							version = specs[0].version
							pinned.append((name, version, ln_number))
					else:
							skipped.append(clean_line)
				except InvalidRequirement:
					skipped.append(clean_line)
				# elif "==" in clean_line:
				# 	version = clean_line.partition("==")
				# 	name = re.sub(r"\[.*","", version[0]).strip().lower().replace("_","-").replace(".","-")
				# 	pinned.append((name, version[2].strip(), ln_number))
				

		return skipped, pinned
	except FileNotFoundError:
		print(f"File not found: {path}")
		raise SystemExit(1)