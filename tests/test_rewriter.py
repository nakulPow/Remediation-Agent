from remediation_agent.rewriter import rewrite_pins
import pytest

def test_comment_is_unchanged():
	result = rewrite_pins("foo==1.0  # was 1.0\n", [(1, "1.0", "1.0.5")])
	assert result == "foo==1.0.5  # was 1.0\n"

def test_raising_value_error():
	with pytest.raises(ValueError):
		result = rewrite_pins("a==1.0.5\n",[(1, "1.0", "1.1")])

def test_other_lines_are_kept():
	result = rewrite_pins("# web\na==1.0\nb==2.0\n", [(2, "1.0", "1.1")])
	assert result == "# web\na==1.1\nb==2.0\n"

def test_line_zero_raises():
	with pytest.raises(ValueError):
		result = rewrite_pins("a==1.0\n", [(0, "1.0", "1.1")])

def test_line_past_end_raises():
	with pytest.raises(ValueError):
		result = rewrite_pins("a==1.0\n", [(9, "1.0", "1.1")])

def test_extras_are_kept():
	result = rewrite_pins("requests[security] == 2.25.0\n", [(1, "2.25.0", "2.33.0")])
	assert result == "requests[security] == 2.33.0\n"

def test_marker_is_kept():
	result = rewrite_pins("foo==3.8; python_version == '3.8'\n", [(1, "3.8", "3.9")])
	assert result == "foo==3.9; python_version == '3.8'\n"

def test_crlf_is_kept():
	result = rewrite_pins("a==1.0\r\nb==2.0\r\n", [(2, "2.0", "2.1")])
	assert result == "a==1.0\r\nb==2.1\r\n"

def test_no_upgrades_changes_nothing():
	result = rewrite_pins("a==1.0\n", [])
	assert result == "a==1.0\n"

def test_lookahead_hash_changes():
	result = rewrite_pins("a==1.0# c\n", [(1, "1.0", "1.1")])
	assert result == "a==1.1# c\n"

def test_regex_escaping_raises():
	with pytest.raises(ValueError):
		result = rewrite_pins("a==110\n", [(1, "1.0", "1.1")])
		