"""A refusal says which list refused, because the installer tells the guard.

The party work made a refusal name who refused. It did not make it name what
refused: the sentence said "this run's authorised targets" whatever list the
guard had been given, so a reader sent to check the run's targets when the
program's scope was what refused. The guard cannot work that out for itself - it
holds entries, not their provenance - so the installer names the list, and there
is one test per name.
"""

import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from engine import net_guard, runner  # noqa: E402


@pytest.fixture(autouse=True)
def _put_the_guard_back():
    """install() is process-wide, so a test that installs it must restore it.

    Without this, every request later in the same pytest process is judged
    against this test's scope: eleven files failed in a single-process run and
    passed one at a time.
    """
    state = net_guard.snapshot()
    try:
        yield
    finally:
        net_guard.restore(state)


def _refused_sentence(name, entries, scope_list):
    net_guard.install(entries=list(entries), allowlist=[], expected=[],
                      scope_list=scope_list)
    with pytest.raises(net_guard.OutOfScope) as raised:
        net_guard.check("out-of-scope.test", 443, list(entries), [])
    return str(raised.value)


def test_the_program_s_scope_is_named_when_it_is_the_list_that_refused():
    sentence = _refused_sentence("chain", ["in-scope.test"], net_guard.PROGRAM_SCOPE_LIST)
    assert net_guard.PROGRAM_SCOPE_LIST == "the program's scope"
    assert "the program's scope does not include it" in sentence
    assert "this run's target list" not in sentence


def test_the_run_s_target_list_is_named_when_it_is_the_list_that_refused():
    sentence = _refused_sentence("scan", ["in-scope.test"], net_guard.TARGET_LIST)
    assert net_guard.TARGET_LIST == "this run's target list"
    assert "this run's target list does not include it" in sentence


def test_the_plan_s_scope_is_named_when_it_is_the_list_that_refused():
    sentence = _refused_sentence("plan", ["10.0.0.5"], net_guard.PLAN_LIST)
    assert net_guard.PLAN_LIST == "the plan's scope"
    assert "the plan's scope does not include it" in sentence


def test_an_installer_that_names_no_list_gets_a_sentence_that_says_so():
    """The guard cannot know whose list it holds, so it does not claim to."""
    sentence = _refused_sentence("unnamed", ["in-scope.test"], None)
    assert net_guard.UNNAMED_LIST in sentence
    assert "the program's scope" not in sentence
    assert "this run's target list" not in sentence


def test_the_name_reaches_the_child_through_the_environment():
    env = net_guard.env_for(["in-scope.test"], scope_list=net_guard.PROGRAM_SCOPE_LIST)
    assert env[net_guard.LIST_ENV] == "the program's scope"
    env = net_guard.env_for(["in-scope.test"])
    assert env[net_guard.LIST_ENV] == net_guard.UNNAMED_LIST


def test_the_runner_will_not_install_a_scope_without_naming_it():
    """The caller that installs the list is the caller that knows what it is."""
    with pytest.raises(runner.ArgError):
        runner.run_tool("data/scripts/cidr_subnet_calculator.py", [],
                        scope_hosts=["in-scope.test"])


def test_the_guard_installs_when_it_is_imported_the_way_the_bootstrap_imports_it():
    """The child does `import net_guard`, not `from engine import net_guard`.

    A relative import at this module's top raised there, the bootstrap swallowed
    the error, and every child ran with no guard: the failure read as a clean
    install and only the tests that make a connection noticed.
    """
    import subprocess

    engine_dir = os.path.join(ROOT, "engine")
    probe = (
        "import net_guard;"
        "net_guard.install(entries=['in-scope.test'], allowlist=[],"
        " scope_list=net_guard.PROGRAM_SCOPE_LIST);"
        "print(net_guard.list_name())"
    )
    env = {"PATH": "/usr/local/bin:/usr/bin:/bin", "PYTHONPATH": engine_dir}
    done = subprocess.run([sys.executable, "-c", probe], capture_output=True, text=True,
                          env=env, timeout=30)
    assert done.returncode == 0, done.stderr[-400:]
    assert done.stdout.strip() == "the program's scope"
