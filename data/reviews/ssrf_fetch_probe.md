# ssrf_fetch_probe

Asks whether a URL parameter makes the server fetch an address it was not given.

**The doubt it settles:** a parameter that takes a URL may be fetched by the
server, and no existing check answers that with evidence a reviewer can check.
`ssrf_v7` compares each candidate against a control, but when both sides fail it
calls them equal, so its silence proves nothing.

**How it answers:** one GET per candidate address, one GET for a same-length
control whose host cannot resolve (`c.invalid`), and a finding only on a
difference the candidate caused - a status class, a body length gap beyond the
tolerance, or a metadata marker the control body does not carry. Each finding
keeps the proof pair: request bytes and response bytes for the candidate and for
its control.

**Cost:** two requests per candidate, four candidates, eight requests, declared
before the first one; the tool refuses to run when the candidate set would cost
more than `--max-requests`.

**Control:** `engine/controls.py` serves a page that fetches whatever address it
is handed and a control host that answers without fetching. The tool fires on
the first and stays silent on the second.
