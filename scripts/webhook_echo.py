import hashlib
import hmac
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer


class WebhookEchoHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        print("Request headers:")
        print(self.headers)
        try:
            print("JSON body:")
            print(json.dumps(json.loads(body), indent=2, sort_keys=True))
        except (json.JSONDecodeError, UnicodeDecodeError):
            print("Body is not valid JSON:")
            print(body.decode("utf-8", errors="replace"))

        secret = os.environ.get("WEBHOOK_SECRET", "")
        if secret:
            expected = (
                "sha256="
                + hmac.new(
                    secret.encode("utf-8"),
                    body,
                    hashlib.sha256,
                ).hexdigest()
            )
            received = self.headers.get("X-GridWatch-Signature", "")
            print(f"Signature valid: {hmac.compare_digest(received, expected)}")

        self.send_response(200)
        self.end_headers()
        self.wfile.write(b"ok\n")


if __name__ == "__main__":
    print("Webhook echo server listening on http://127.0.0.1:9000/")
    HTTPServer(("127.0.0.1", 9000), WebhookEchoHandler).serve_forever()
