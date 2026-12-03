"""The markers of the escaping checks (T-121, T-216), without any test engine: the fuzz harness (`_fuzz.py`) and the
browser suite `test_escaping_browser.py` (which runs without Hypothesis) share them.

Each marker turns into an element or an attribute named `zq…` once a page puts it out as markup — in the server's HTML
(the fuzz target `templates`) or in the live DOM a page's script builds (the browser suite)."""

#: An element or attribute named `zq…` in a page came out of the input.
MARKERS = (
    "<zq>",
    '" zqa=1 x="',
    "' zqb=1 x='",
    "</script><zqs>",
    "</style><zqt>",
    "--><zqc>",
    "<zq/onx=1>",
    "</textarea><zqx>",
    "]]><zqd>",
)
