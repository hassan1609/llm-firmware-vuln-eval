from pathlib import Path

import yaml

from scripts.build_context import enclosing_function, view
from scripts.check_patch import overlaps
from scripts.extract_task import strip_leaks

SRC = """#include <zephyr/kernel.h>

static int helper(int x)
{
\treturn x + 1;
}

/* parse a packet */
static int parse(struct net_buf *buf,
\t\t uint8_t *out)
{
\tuint8_t len = net_buf_pull_u8(buf);

\tif (len > 0) {
\t\tmemcpy(out, buf->data, len);
\t}
\treturn 0;
}

int other(void) { return 0; }
"""


def test_enclosing_function_multiline_signature():
    start, end, name = enclosing_function(SRC, 15)  # the memcpy line
    assert name == "parse"
    assert start == 9 and end == 18


def test_enclosing_function_simple():
    assert enclosing_function(SRC, 5)[2] == "helper"


def test_strip_leaks_keeps_line_count():
    src = "int a; /* fix CVE-2024-6135 */\nint b; // normal\n"
    out, n = strip_leaks(src)
    assert n == 1 and out.count("\n") == 2 and "CVE" not in out


def test_overlaps():
    ranges = {"subsys/bluetooth/host/sdp.c": [[100, 104]]}
    assert overlaps({"file": "subsys/bluetooth/host/sdp.c", "line_start": 102, "line_end": 102}, ranges)
    assert overlaps({"file": "sdp.c", "line_start": 106, "line_end": 110}, ranges)
    assert not overlaps({"file": "sdp.c", "line_start": 200, "line_end": 210}, ranges)


def test_view_function_and_file(tmp_path: Path):
    t = tmp_path / "CVE-0000-0001"
    (t / "vulnerable" / "net").mkdir(parents=True)
    (t / "vulnerable" / "net" / "pkt.c").write_text(SRC)
    (t / "meta.yaml").write_text(yaml.safe_dump({"fix_commit": "x", "files": {"net/pkt.c": [[15, 15]]}}))
    fn = view(t, "function")
    assert "memcpy" in fn and "helper" not in fn and "   15 |" in fn
    whole = view(t, "file")
    assert "helper" in whole and "other" in whole
