"""The negative control: the same shapes done safely. Nothing here may fire."""


def bound_parameter(cursor, request):
    user_id = request.args.get("id")
    cursor.execute("SELECT * FROM accounts WHERE id = %s", (user_id,))


def constant_path():
    with open("/etc/hostname") as handle:
        return handle.read()


def cast_then_format(cursor, request):
    limit = int(request.args.get("limit"))
    cursor.execute("SELECT * FROM accounts LIMIT %d" % limit)


def environment_value_used_as_data(settings):
    debug = settings.get("debug")
    return {"debug": bool(debug)}


def no_sink_at_all(request):
    return request.args.get("id")
