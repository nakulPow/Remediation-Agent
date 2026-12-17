import argparse
import re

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


if __name__ == "__main__":
	parser = argparse.ArgumentParser(description="Read a file ignoring blanks and comments.")
	parser.add_argument("filepath", help="Path to the input file")
	args = parser.parse_args()

	result = parse_requirements(args.filepath)
	print(result)



