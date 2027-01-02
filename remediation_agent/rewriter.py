import re
def rewrite_pins(text, upgrades):
	lines = text.splitlines(keepends=True)

	for line_number, old, new in upgrades:
		if not 1 <= line_number <= len(lines):
			raise ValueError(f"line {line_number}: expected =={old}")
		else:
			line = lines[line_number - 1]
			pattern = r"(==\s*)" + re.escape(old) + r"(?=[\s;#]|$)"
			new_line, count = re.subn(pattern, r"\g<1>" + new, line, count=1)
			if count != 1:
				raise ValueError(f"line {line_number}: expected =={old}")
			lines[line_number-1] = new_line

		# 1. build the pattern (the port example, with == instead of port=)
		# 2. new_line, count = re.subn(...)
		# 3. if count isn't 1, raise ValueError
		# 4. put new_line back into lines at the same position

	return "".join(lines)