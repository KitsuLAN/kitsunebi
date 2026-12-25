# SPDX-License-Identifier: AGPL-3.0-or-later
"""Run inside the peer image with networking disabled."""
from contextlib import redirect_stdout, redirect_stderr
from io import StringIO
import os
import unittest
from unittest.mock import Mock, patch

os.environ["KITSUNEBI_PEER_TOKEN"] = "test-only"
import peer


class Logs(unittest.TestCase):
    def test_errors_do_not_echo_address_or_tracker(self):
        message = "192.0.2.1 /swarm/SECRET/announce"
        handle = Mock()
        handle.connect_peer.side_effect = ValueError(message)
        alert = Mock()
        alert.category.return_value = peer.lt.alert.category_t.error_notification
        alert.message.return_value = message
        done = Mock()
        done.is_set.side_effect = [False, True]
        output = StringIO()
        with redirect_stdout(output), redirect_stderr(output), patch.object(peer, "session") as session:
            session.pop_alerts.return_value = [alert]
            peer.connect(handle, [("192.0.2.1", 6881)])
            peer.drain_alerts(done)
            peer.PeerServer.handle_error(None, None, ("192.0.2.1", 6881))
        self.assertIn("ValueError", output.getvalue())
        alert.message.assert_not_called()
        self.assertNotIn("192.0.2.1", output.getvalue())
        self.assertNotIn("SECRET", output.getvalue())

    def test_bad_request_does_not_echo_input(self):
        handler = Mock()
        handler.parts.return_value = ["probe"]
        handler.body.side_effect = ValueError("192.0.2.1")
        peer.Handler.do_POST(handler)
        handler.json.assert_called_once_with(400, {"error": "bad_request", "detail": "ValueError"})


if __name__ == "__main__":
    unittest.main()
