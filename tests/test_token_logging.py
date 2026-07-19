import json
import unittest
from unittest.mock import patch

from mcp_server_twitter_noauth.server import TwitterClient


class SuccessfulTokenResponse:
    def raise_for_status(self):
        return None

    def json(self):
        return {
            "access_token": "secret-access-token",
            "expires_in": 7200,
            "refresh_token": "secret-refresh-token",
            "scope": "tweet.read users.read",
        }


class TokenLoggingTests(unittest.TestCase):
    @patch("mcp_server_twitter_noauth.server.requests.post")
    def test_refresh_does_not_log_tokens(self, post):
        post.return_value = SuccessfulTokenResponse()
        client = TwitterClient(refresh_token="old-secret-refresh-token")

        with self.assertLogs(
            "mcp_server_twitter_noauth", level="DEBUG"
        ) as captured:
            result = json.loads(client.refresh_token(client_id="public-client"))

        self.assertEqual(result["status"], "success")
        self.assertEqual(result["access_token"], "secret-access-token")
        self.assertEqual(result["refresh_token"], "secret-refresh-token")
        logs = "\n".join(captured.output)
        self.assertIn("Token refresh succeeded", logs)
        self.assertNotIn("secret-access-token", logs)
        self.assertNotIn("secret-refresh-token", logs)
        self.assertNotIn("old-secret-refresh-token", logs)


if __name__ == "__main__":
    unittest.main()
