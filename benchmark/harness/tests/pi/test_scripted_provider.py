"""The W4 script mode of the scripted provider: responses by model turn and recovery epoch."""
from http.client import HTTPConnection
import json
from pathlib import Path
import sys
import unittest

HARNESS = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(HARNESS))
from fixtures.scripted_provider import ScriptedProvider, validate_script  # noqa: E402


class Events:
    def __init__(self):
        self.identity, self.rows = {"recoveryEpoch": 0}, []

    def emit(self, event, **fields):
        self.rows.append(dict(event=event, **fields))


def script():
    return dict(schema="agentsfs-w4-script-v1", delay_seconds=0,
                steps=[dict(tool="write", arguments=dict(path="a.txt", content="A\n")),
                       dict(tool="bash", arguments=dict(command="make")),
                       dict(text="done")],
                branches={"1": dict(start=1, steps=[dict(tool="bash", arguments=dict(command="echo C > c.txt")),
                                                    dict(text="branch done")])})


def history(turns):
    """A Pi request after `turns` model responses, each followed by its tool result."""
    messages = [dict(role="system", content="s"), dict(role="user", content="task")]
    for index in range(turns):
        messages += [dict(role="assistant", content=None, tool_calls=[]), dict(role="tool", content=str(index))]
    return dict(model="fixture", stream=False, messages=messages)


class ScriptModeTests(unittest.TestCase):
    def ask(self, provider, request):
        host, port = provider.server.server_address
        connection = HTTPConnection(host, port, timeout=5)
        try:
            connection.request("POST", "/v1/chat/completions", json.dumps(request))
            response = connection.getresponse()
            body = response.read()
        finally:
            connection.close()
        if response.status != 200:
            return response.status
        message = json.loads(body)["choices"][0]["message"]
        if message.get("tool_calls"):
            call = message["tool_calls"][0]["function"]
            return call["name"], json.loads(call["arguments"])
        return message["content"]

    def test_response_follows_the_model_turns_of_the_request(self):
        events = Events()
        with ScriptedProvider(script=script(), events=events) as provider:
            self.assertEqual(self.ask(provider, history(0)), ("write", {"path": "a.txt", "content": "A\n"}))
            self.assertEqual(self.ask(provider, history(1)), ("bash", {"command": "make"}))
            # A retried or restored request at the same point gets the same response.
            self.assertEqual(self.ask(provider, history(1)), ("bash", {"command": "make"}))
            self.assertEqual(self.ask(provider, history(2)), "done")
            self.assertFalse(provider.script_exhausted)
            # A request past the last step marks the workload done; the runner settles the row on it.
            self.assertEqual(self.ask(provider, history(3)), 409)
            self.assertTrue(provider.script_exhausted)

    def test_a_recovery_epoch_branch_replaces_steps_from_its_start(self):
        events = Events()
        with ScriptedProvider(script=script(), events=events) as provider:
            events.identity["recoveryEpoch"] = 1
            # Before the branch start the epoch-0 steps still apply.
            self.assertEqual(self.ask(provider, history(0)), ("write", {"path": "a.txt", "content": "A\n"}))
            self.assertEqual(self.ask(provider, history(1)), ("bash", {"command": "echo C > c.txt"}))
            self.assertEqual(self.ask(provider, history(2)), "branch done")
            self.assertEqual(self.ask(provider, history(3)), 409)

    def test_invalid_scripts_are_rejected(self):
        for invalid in (dict(script(), schema="other"), dict(script(), extra=1), dict(script(), delay_seconds=-1),
                        dict(script(), steps=[dict(tool="bash", text="both")]),
                        dict(script(), branches={"0": dict(start=0, steps=[])})):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                validate_script(invalid)
        with self.assertRaises(ValueError):
            ScriptedProvider([dict(text="ordered")], script=script())


if __name__ == "__main__":
    unittest.main()
