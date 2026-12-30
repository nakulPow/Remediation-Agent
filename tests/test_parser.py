from remediation_agent.parser import parse_requirements


def test_inline_comment_is_stripped(tmp_path):
	tmp_fl_path = tmp_path/"sample_requirements.txt"
	tmp_fl_path.write_text("Django==3.2.0 # comment\n")
	skipped,pinned = parse_requirements(tmp_fl_path)

	assert pinned == [("django", "3.2.0", 1)]
	assert skipped == []

def test_spaces_around_equals(tmp_path):
	tmp_fl_path = tmp_path/"sample_requirements.txt"
	tmp_fl_path.write_text("requests == 2.25.0\n")
	skipped,pinned = parse_requirements(tmp_fl_path)

	assert pinned == [("requests", "2.25.0", 1)]
	assert skipped == []

def test_extras_are_removed(tmp_path):
	tmp_fl_path = tmp_path/"sample_requirements.txt"
	tmp_fl_path.write_text("requests[security]==2.25.0\n")
	skipped,pinned = parse_requirements(tmp_fl_path)

	assert pinned == [("requests", "2.25.0", 1)]
	assert skipped == []

def test_environment_marker_is_cut(tmp_path):
	tmp_fl_path = tmp_path/"sample_requirements.txt"
	tmp_fl_path.write_text("pywin32==306; sys_platform == 'win32'\n")
	skipped,pinned = parse_requirements(tmp_fl_path)

	assert pinned == [("pywin32", "306", 1)]
	assert skipped == []

def test_unpinned_lines_are_skipped(tmp_path):
	tmp_fl_path = tmp_path/"sample_requirements.txt"
	tmp_fl_path.write_text("flask>=2.0\n-r other.txt\n")
	skipped,pinned = parse_requirements(tmp_fl_path)

	assert pinned == []
	assert skipped == ["flask>=2.0","-r other.txt"]

def test_line_numbers_count_comments_and_blanks(tmp_path):
	tmp_fl_path = tmp_path/"sample_requirements.txt"
	tmp_fl_path.write_text("#comment\n \nDjango==3.2.0\n")
	skipped,pinned = parse_requirements(tmp_fl_path)

	assert pinned == [("django", "3.2.0", 3)]
	assert skipped == []

def test_doesntendswith_number_is_stripped(tmp_path):
	tmp_fl_path = tmp_path/"sample_requirements.txt"
	tmp_fl_path.write_text("django==3.2.*\n")
	skipped,pinned = parse_requirements(tmp_fl_path)

	assert pinned == []
	assert skipped == ["django==3.2.*"]

def test_extra_equals_is_skipped(tmp_path):
	tmp_fl_path = tmp_path/"sample_requirements.txt"
	tmp_fl_path.write_text("django===3.2.0\n")
	skipped,pinned = parse_requirements(tmp_fl_path)

	assert pinned == []
	assert skipped == ["django===3.2.0"]

def test_specs_len_more_than_one_is_stripped(tmp_path):
	tmp_fl_path = tmp_path/"sample_requirements.txt"
	tmp_fl_path.write_text("django==3.2.0,<4\n")
	skipped,pinned = parse_requirements(tmp_fl_path)

	assert pinned == []
	assert skipped == ["django==3.2.0,<4"]

def test_hash_exists_inline_is_stripped(tmp_path):
	tmp_fl_path = tmp_path/"sample_requirements.txt"
	tmp_fl_path.write_text("requests==2.25.0 --hash=sha256:abc\n")
	skipped,pinned = parse_requirements(tmp_fl_path)

	assert pinned == []
	assert skipped == ["requests==2.25.0 --hash=sha256:abc"]

def test_bare_string_is_stripped(tmp_path):
	tmp_fl_path = tmp_path/"sample_requirements.txt"
	tmp_fl_path.write_text("flask\n")
	skipped,pinned = parse_requirements(tmp_fl_path)

	assert pinned == []
	assert skipped == ["flask"]

