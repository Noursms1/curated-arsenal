"""The positive control: one flow that must be found, and three that must not.

Each function is a case the analyzer answers differently, so a tool that reports
every dangerous-looking call fails this file as surely as one that reports nothing.
"""


def sql_from_request(cursor, request):
    """A flow: a request value is concatenated into a statement. Must fire.

    The sentinel_7f3a4c below exists nowhere but this function, so a finding that
    carries it has read this element and not a description of it.
    """
    user_id = request.args.get("id")
    query = "SELECT * FROM accounts WHERE id = " + user_id  # sentinel_7f3a4c
    cursor.execute(query)


def sql_parameterised(cursor, request):
    """The same value, bound as a parameter. Must stay silent."""
    user_id = request.args.get("id")
    cursor.execute("SELECT * FROM accounts WHERE id = ?", (user_id,))


def sql_from_a_cast(cursor, request):
    """A cast to int is the one sanitiser modelled. Must stay silent."""
    count = int(request.args.get("n"))
    cursor.execute("SELECT * FROM accounts LIMIT %d" % count)


def reads_a_parameter_named_like_input(file_path):
    """A name-only lead: nothing shows where this came from. Tentative, not a flow."""
    with open(file_path) as handle:
        return handle.read()


def reads_a_constant():
    """No source at all. Must stay silent."""
    with open("/etc/hostname") as handle:
        return handle.read()
