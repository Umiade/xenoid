#!/usr/bin/env python3
from __future__ import annotations

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Thread
import unittest


ROOT = Path(__file__).resolve().parent
CREDENTIAL = "f" * 32


class AutomationTest(unittest.TestCase):
    def run_task(self, code, *, execute=None):
        with TemporaryDirectory() as folder:
            script = Path(folder) / "task.mjs"
            script.write_text(code, encoding="utf-8")
            if execute is None:
                command = [sys.executable, str(ROOT / "automation-plan.py"), str(script)]
            else:
                command = ["node", str(ROOT / "xenoid-js-runner.mjs"), str(script), "--execute",
                           "--endpoint=http://127.0.0.1:" + str(execute)]
            completed = subprocess.run(
                command, input=CREDENTIAL if execute is not None else "", text=True,
                capture_output=True, timeout=5,
            )
            self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
            return json.loads(completed.stdout)

    def test_plan_observes_control_flow_and_snapshots_selector_arguments(self):
        result = self.run_task("""
          export default async function task(xenoid, {ui, device}) {
            console.log('diagnostic outside JSON');
            const selector = {text: 'initial'};
            if (await ui.exists(selector)) throw new Error('unexpected live node');
            for (const label of ['open', 'confirm']) {
              selector.text = label;
              await ui.tap(selector);
            }
            if (await xenoid.ui.waitFor({desc: 'dialog'}, 150) === null) await device.back();
            return {ok: true};
          }
        """)
        self.assertTrue(result["ok"])
        self.assertEqual(result["count"], 5)
        self.assertEqual(result["calls"], [
            {"op": "ui.exists", "selector": {"text": "initial"}},
            {"op": "ui.tap", "selector": {"text": "open"}},
            {"op": "ui.tap", "selector": {"text": "confirm"}},
            {"op": "ui.waitFor", "selector": {"desc": "dialog"}, "timeoutMs": 150},
            {"op": "device.back", "name": "back"},
        ])

    def test_execute_returns_live_nodes_and_uses_the_authenticated_driver(self):
        received = []

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                received.append((self.path, body))
                if self.headers.get("X-Xenoid-Token") != CREDENTIAL:
                    status, result = 401, {"ok": False}
                elif self.path == "/ui/action" and body["op"] == "find":
                    status, result = 200, {"ok": True, "node": {"text": "Account", "enabled": True}}
                else:
                    status, result = 200, {"ok": True}
                wire = json.dumps(result).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Length", str(len(wire)))
                self.end_headers()
                self.wfile.write(wire)

        with ThreadingHTTPServer(("127.0.0.1", 0), Handler) as server:
            serving = Thread(target=server.serve_forever, args=(0.01,), daemon=True)
            serving.start()
            try:
                result = self.run_task("""
                  export default async ({ui, device}) => {
                    const selector = {id: 'test:id/account'};
                    const node = await ui.find(selector);
                    if (node?.enabled !== true) throw new Error('missing live node');
                    await ui.longPress(selector, 750);
                    await ui.inputText(selector, node.text);
                    await ui.scroll('down');
                    await device.key('enter');
                    await device.home();
                    return node.text;
                  };
                """, execute=server.server_port)
            finally:
                server.shutdown()
                serving.join()
        self.assertEqual(result["result"], "Account")
        selector = {"id": "test:id/account"}
        self.assertEqual(received, [
            ("/ui/action", {"op": "find", "selector": selector}),
            ("/ui/action", {"op": "longPress", "selector": selector, "durationMs": 750}),
            ("/ui/action", {"op": "inputText", "selector": selector, "text": "Account"}),
            ("/ui/action", {"op": "scroll", "direction": "down"}),
            ("/input/key", {"keyCode": 28}),
            ("/input/key", {"keyCode": 172}),
        ])


if __name__ == "__main__":
    unittest.main()
